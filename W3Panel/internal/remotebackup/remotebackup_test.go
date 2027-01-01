package remotebackup

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"w3panel/internal/proxyconf"
	"w3panel/internal/secret"
	"w3panel/internal/site"
	"w3panel/internal/store"
	"w3panel/internal/system"
	"w3panel/internal/taskstate"
)

var ctx = context.Background()

type fixture struct {
	svc  *Service
	run  *system.Fake
	db   *store.DB
	dbOK int
	// exportFails : copie de sûreté de la base shop en échec (OPS-04, G-374).
	exportFails bool
}

func setup(t *testing.T) *fixture {
	t.Helper()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO site (id, created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache) VALUES (1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', 'www.a.test', 'htdocs/www.a.test', 'alice', 0, 'server { }', 0, 0)`,
		`INSERT INTO php_settings (site_id, created_at, updated_at, php_version, memory_limit, max_execution_time, max_input_time, max_input_vars, post_max_size, upload_max_file_size, additional_configuration, pool_port) VALUES (1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', '8.3', '512M', '60', '60', '10000', '64M', '64M', 'date.timezone=UTC;', 17000)`,
		`INSERT INTO site (id, created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache) VALUES (2, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'static', 'b.test', 'htdocs/b.test', 'bob', 0, 'x', 0, 0)`,
		`INSERT INTO site (id, created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache) VALUES (3, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'static', 'c.test', 'htdocs/c.test', 'carol', 0, 'x', 0, 0)`,
		`INSERT INTO config ("key", value) VALUES ('timezone', 'Europe/Paris')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err, q)
		}
	}
	f := &fixture{run: &system.Fake{Responses: map[string]system.FakeResponse{}}, db: db}
	now := time.Date(2026, 11, 13, 3, 15, 0, 0, time.UTC)
	f.svc = &Service{DB: db, System: f.run, Now: func() time.Time { return now }, LockFile: filepath.Join(t.TempDir(), "lock"),
		DBBackup: func(context.Context) error { f.dbOK++; return nil }}
	return f
}

func s3Input() Input {
	return Input{Settings: Settings{Provider: AmazonS3, Enabled: true, Frequency: "daily", ExecutionTime: 2, Retention: 7, StorageDirectory: " /backups/ ",
		Bucket: "my-bucket", Region: "eu-west-3", AccessKey: "AKIAIOSFODNN7EXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"},
		ExcludesText: "/home/alice/htdocs/www.a.test/cache/\n\n /home/bob \n"}
}

func (f *fixture) config(t *testing.T) map[string]string {
	t.Helper()
	rows, err := f.db.Query(`SELECT "key", value FROM config WHERE "key" LIKE 'remote_backup_%'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		rows.Scan(&k, &v)
		out[k] = v
	}
	return out
}

func written(calls []system.Cmd, path string) (string, bool) {
	w, ok := system.Written(calls, path)
	return string(w.Content), ok
}

func TestRenderConfig(t *testing.T) {
	for _, c := range []struct {
		st   Settings
		want string
	}{
		{Settings{Provider: AmazonS3, Region: "eu-west-3", AccessKey: "AK", SecretAccessKey: "SK"},
			"[remote]\ntype = s3\nprovider = AWS\nenv_auth = true\nacl = bucket-owner-full-control\nstorage_class = STANDARD\nregion = eu-west-3\naccess_key_id = AK\nsecret_access_key = SK\n"},
		{Settings{Provider: Wasabi, Region: "eu-central-2", AccessKey: "AK", SecretAccessKey: "SK"},
			"[remote]\ntype = s3\nprovider = Wasabi\nenv_auth = true\nacl = private\nendpoint = s3.eu-central-2.wasabisys.com\naccess_key_id = AK\nsecret_access_key = SK\n"},
		{Settings{Provider: DigitalOceanSpaces, SpaceEndpoint: "fra1.digitaloceanspaces.com", AccessKey: "AK", SecretAccessKey: "SK"},
			"[remote]\ntype = s3\nprovider = DigitalOcean\nacl = bucket-owner-full-control\nendpoint = fra1.digitaloceanspaces.com\naccess_key_id = AK\nsecret_access_key = SK\n"},
		{Settings{Provider: GoogleDrive, ServiceAccount: "{\n  \"type\": \"service_account\",\n  \"private_key\": \"-----BEGIN\\nX\\n\"\n}"},
			"[remote]\ntype = drive\nscope = drive\nservice_account_credentials = {\"private_key\":\"-----BEGIN\\nX\\n\",\"type\":\"service_account\"}\n"},
		{Settings{Provider: SFTP, Host: "10.0.0.1", User: "backup", AuthMethod: "password", Password: "obsc", Port: "22"},
			"[remote]\ntype = sftp\nshell_type = unix\ndisable_hashcheck = true\nhost = 10.0.0.1\nuser = backup\npass = obsc\nport = 22\n"},
		{Settings{Provider: SFTP, Host: "h.test", User: "backup", AuthMethod: "key", KeyFile: "/root/.config/rclone/keys/id", Port: "2222"},
			"[remote]\ntype = sftp\nshell_type = unix\ndisable_hashcheck = true\nhost = h.test\nuser = backup\nkey_file = /root/.config/rclone/keys/id\nport = 2222\n"},
	} {
		got, err := RenderConfig(&c.st)
		if err != nil || got != c.want {
			t.Errorf("%s : %v\n%q\n%q", c.st.Provider, err, got, c.want)
		}
	}
	if _, err := RenderConfig(&Settings{Provider: AmazonS3, AccessKey: "AK\nprovider = Other"}); err == nil {
		t.Fatal("saut de ligne accepté dans rclone.conf")
	}
	if RenderCron("daily", 2) != "MAILTO=\"\"\n0 2 * * * wpanel /usr/bin/nice -n 10 /usr/bin/ionice -c2 -n7 /usr/bin/wpanelctl remote-backup:create --delay=true 2>&1 | /usr/bin/systemd-cat -t w3panel-cron\n" ||
		!strings.Contains(RenderCron("6", 0), "\n0 */6 * * * wpanel ") {
		t.Fatal(RenderCron("daily", 2))
	}
}

func TestSaveAmazonS3(t *testing.T) {
	f := setup(t)
	bad := s3Input()
	bad.AccessKey = "AK\nprovider = Other"
	bad.Bucket = "Bad_Bucket"
	bad.Region = "mars-1"
	bad.ExcludesText = "/etc/shadow\n/home/nobody/x\n/home/alice/../bob"
	bad.Frequency = "1"
	v, _, err := f.svc.Save(ctx, bad, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"accessKey", "bucket", "region", "frequency"} {
		if len(v[field]) == 0 {
			t.Errorf("%s accepté", field)
		}
	}
	if strings.Join(v["excludes"], "|") != "/etc/shadow is not valid.|/home/nobody/x is not valid.|/home/alice/../bob is not valid." {
		t.Errorf("exclusions : %q", v["excludes"])
	}
	if len(f.run.Calls) != 0 {
		t.Fatal("commande lancée malgré des erreurs de saisie")
	}

	// Identifiants refusés par le stockage : rien n'est écrit.
	f.run.Responses["rclone test"] = system.FakeResponse{Err: &system.Error{Name: "rclone test", Code: 1}}
	v, _, err = f.svc.Save(ctx, s3Input(), false)
	if err != nil || strings.Join(v["accessKey"], "") != MsgCredentials || len(f.run.Calls) != 1 || len(f.config(t)) != 0 {
		t.Fatalf("%v %v %v", v, err, f.run.Names())
	}
	// L184 : identifiants bons, dossier de stockage impossible à écrire (code 3) : refus sur le
	// champ du dossier, rien n'est écrit.
	f.run.Responses["rclone test"] = system.FakeResponse{Err: &system.Error{Name: "rclone test", Code: system.RcloneTestWriteRefused}}
	v, _, err = f.svc.Save(ctx, s3Input(), false)
	if err != nil || strings.Join(v["storageDirectory"], "") != MsgStorageNotWritable || len(v["accessKey"]) != 0 || len(f.config(t)) != 0 {
		t.Fatalf("dossier non inscriptible : %v %v", v, err)
	}
	f.run.Calls = nil
	delete(f.run.Responses, "rclone test")
	f.run.Calls = nil

	v, st, err := f.svc.Save(ctx, s3Input(), false)
	if err != nil || len(v) > 0 {
		t.Fatal(v, err)
	}
	test := f.run.Calls[0]
	if test.Program != system.ProgRclone || strings.Join(test.Args, " ") != "test my-bucket/ - my-bucket/backups" || !strings.Contains(string(test.Stdin), "secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY") || strings.Contains(strings.Join(test.Args, " "), "wJalrXUtnFEMI") {
		t.Fatalf("essai : %+v", test)
	}
	if conf, ok := written(f.run.Calls, ConfigFile); !ok || !strings.Contains(conf, "region = eu-west-3") {
		t.Fatalf("rclone.conf : %q %v", conf, f.run.Names())
	}
	if cron, ok := written(f.run.Calls, CronFile); !ok || !strings.HasPrefix(cron, "MAILTO=\"\"\n0 2 * * *") {
		t.Fatalf("cron : %q", cron)
	}
	cfg := f.config(t)
	want := map[string]string{"remote_backup_storage_provider": "amazon-s3", "remote_backup_enabled": "1", "remote_backup_frequency": "daily",
		"remote_backup_execution_time": "2", "remote_backup_retention_period": "7", "remote_backup_bucket": "my-bucket", "remote_backup_region": "eu-west-3",
		"remote_backup_access_key": "AKIAIOSFODNN7EXAMPLE", "remote_backup_secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "remote_backup_storage_directory": "/backups/",
		"remote_backup_excludes": `["\/home\/alice\/htdocs\/www.a.test\/cache\/","\/home\/bob"]`}
	for k, w := range want {
		if cfg[k] != w {
			t.Errorf("%s = %q, attendu %q", k, cfg[k], w)
		}
	}
	if len(cfg) != len(want) || st.StorageDirectory != "/backups/" {
		t.Errorf("clés : %v", cfg)
	}

	// Modification : secret vide = secret enregistré, revérifié auprès du stockage.
	f.run.Calls = nil
	edit := s3Input()
	edit.SecretAccessKey = ""
	edit.Enabled = false
	edit.Frequency = "12"
	if v, _, err := f.svc.Save(ctx, edit, true); err != nil || len(v) > 0 {
		t.Fatal(v, err)
	}
	if !strings.Contains(string(f.run.Calls[0].Stdin), "secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY") || f.config(t)["remote_backup_enabled"] != "0" {
		t.Fatal("secret non conservé")
	}
	if cron, _ := written(f.run.Calls, CronFile); !strings.Contains(cron, "0 */12 * * *") {
		t.Fatal(cron)
	}
	if d := EventData(st); d["frequency"] != "daily" || d["bucket"] != "my-bucket" || d["remoteBackupEnabled"] != 1 || d["secretAccessKey"] != nil {
		t.Fatalf("%v", d)
	}
}

func TestSaveSFTPPasswordNeverInArguments(t *testing.T) {
	f := setup(t)
	f.run.Responses["rclone obscure"] = system.FakeResponse{Result: system.Result{Stdout: []byte("OBSCURED\n")}}
	in := Input{Settings: Settings{Provider: SFTP, Enabled: true, Frequency: "3", Retention: 3, StorageDirectory: "backups", AuthMethod: "password",
		Host: "backup.example.com", User: "backup", Port: "22", HostKey: testHostKey(t)}, PlainPassword: "pa ss"}
	if v, _, err := f.svc.Save(ctx, in, false); err != nil || len(v) > 0 {
		t.Fatal(v, err)
	}
	for _, c := range f.run.Calls {
		if strings.Contains(strings.Join(c.Args, " "), "pa ss") {
			t.Fatalf("mot de passe en argument : %+v", c)
		}
	}
	test := lastCall(f.run, "rclone test")
	if string(f.run.Calls[0].Stdin) != "pa ss" || !strings.Contains(string(test.Stdin), "pass = OBSCURED") || test.Args[1] != "" {
		t.Fatalf("%+v", f.run.Calls)
	}
	if f.config(t)["remote_backup_password"] != "OBSCURED" {
		t.Fatal("mot de passe obscurci non enregistré")
	}
	// Modification sans mot de passe : forme obscurcie conservée, rclone obscure non relancé.
	f.run.Calls = nil
	in.PlainPassword = ""
	if v, _, err := f.svc.Save(ctx, in, true); err != nil || len(v) > 0 {
		t.Fatal(v, err)
	}
	if strings.Contains(strings.Join(f.run.Names(), ","), "rclone obscure") || !strings.Contains(string(lastCall(f.run, "rclone test").Stdin), "pass = OBSCURED") {
		t.Fatalf("%v", f.run.Names())
	}
	// Création par clé : chemin absolu exigé.
	key := in
	key.AuthMethod, key.KeyFile = "key", "id_rsa"
	if v, _, _ := f.svc.Save(ctx, key, false); len(v["keyFile"]) == 0 {
		t.Fatal("chemin de clé relatif accepté")
	}
	// G-265 (LP-AUDIT-142) : clé sous /root/.config/rclone/keys seulement ; une clé de root
	// (/root/.ssh) ou un sous-dossier sont refusés, sans rien lancer.
	f.run.Calls = nil
	for _, bad := range []string{"/root/.ssh/id_ed25519", "/root/.config/rclone/keys/a/b", "/root/.config/rclone/keys/../rclone.conf", "/etc/ssh/ssh_host_ed25519_key"} {
		key.KeyFile = bad
		if v, _, _ := f.svc.Save(ctx, key, false); strings.Join(v["keyFile"], "") != MsgKeyFilePath {
			t.Errorf("%s accepté : %v", bad, v)
		}
	}
	if len(f.run.Calls) != 0 {
		t.Fatalf("commandes lancées : %v", f.run.Names())
	}
	if !ValidKeyFile("/root/.config/rclone/keys/backup") || !ValidKeyFile("/root/.config/rclone/keys/id_ed25519.migrated") {
		t.Fatal("clé du dossier refusée")
	}
	in.Port = "70000"
	if v, _, _ := f.svc.Save(ctx, in, true); len(v["port"]) == 0 {
		t.Fatal("port invalide accepté")
	}
}

func TestSaveGoogleDriveDropboxCustom(t *testing.T) {
	f := setup(t)
	gd := Input{Settings: Settings{Provider: GoogleDrive, Enabled: true, Frequency: "daily", Retention: 7, StorageDirectory: "backups",
		Email: "admin@example.com", ServiceAccount: `{"type":"user"}`}}
	if v, _, _ := f.svc.Save(ctx, gd, false); len(v["serviceAccount"]) == 0 {
		t.Fatal("compte de service invalide accepté")
	}
	gd.ServiceAccount = `{"type": "service_account", "client_email": "x@y.iam"}`
	if v, _, err := f.svc.Save(ctx, gd, false); err != nil || len(v) > 0 {
		t.Fatal(v, err)
	}
	if c := f.run.Calls[0]; strings.Join(c.Args, " ") != "test  admin@example.com /backups" {
		t.Fatalf("%+v", c)
	}

	dbx := Input{Settings: Settings{Provider: Dropbox, Enabled: true, Frequency: "daily", Retention: 7, StorageDirectory: "backups"}, AccessCode: "abc"}
	f.run.Calls = nil
	if v, _, _ := f.svc.Save(ctx, dbx, false); !strings.Contains(strings.Join(v["accessCode"], ""), "relay") || len(f.run.Calls) != 0 {
		t.Fatalf("Dropbox : %v %v", v, f.run.Names())
	}
	// Configuration Dropbox reprise du PHP : modifiable, jeton conservé, rclone.conf intact.
	f.db.Exec(`DELETE FROM config WHERE "key" LIKE 'remote_backup_%'`)
	f.db.Exec(`INSERT INTO config ("key", value) VALUES ('remote_backup_storage_provider', 'dropbox'), ('remote_backup_refresh_token', 'rt')`)
	if v, _, err := f.svc.Save(ctx, dbx, true); err != nil || len(v) > 0 {
		t.Fatal(v, err)
	}
	if _, ok := written(f.run.Calls, ConfigFile); ok || f.config(t)["remote_backup_refresh_token"] != "rt" {
		t.Fatal("Dropbox : rclone.conf réécrit ou jeton perdu")
	}

	custom := Input{Settings: Settings{Provider: CustomRclone, Enabled: true, Frequency: "daily", Retention: 7, StorageDirectory: "backups"}}
	f.run.Calls = nil
	f.run.Responses["rclone ls"] = system.FakeResponse{Err: &system.Error{Name: "rclone ls", Code: 1}}
	if v, _, _ := f.svc.Save(ctx, custom, false); len(v["storageDirectory"]) == 0 {
		t.Fatal("configuration personnalisée absente acceptée")
	}
	delete(f.run.Responses, "rclone ls")
	if v, _, err := f.svc.Save(ctx, custom, false); err != nil || len(v) > 0 {
		t.Fatal(v, err)
	}
	if _, ok := written(f.run.Calls, ConfigFile); ok {
		t.Fatal("rclone.conf de l'administrateur écrasé")
	}
	f.run.Calls = nil
	if err := f.svc.Delete(ctx); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(f.run.Names(), ","), "rclone.conf") || len(f.config(t)) != 0 {
		t.Fatalf("suppression : %v %v", f.run.Names(), f.config(t))
	}
}

func TestDeleteRemovesConfig(t *testing.T) {
	f := setup(t)
	if v, _, err := f.svc.Save(ctx, s3Input(), false); err != nil || len(v) > 0 {
		t.Fatal(v, err)
	}
	f.run.Calls = nil
	if err := f.svc.Delete(ctx); err != nil {
		t.Fatal(err)
	}
	var targets []string
	for _, c := range f.run.Calls {
		targets = append(targets, c.Args[len(c.Args)-1])
	}
	if strings.Join(targets, ",") != CronFile+","+LegacyCreds+","+KnownHostsFile+","+KnownHostsCandidate+","+ConfigFile || len(f.config(t)) != 0 {
		t.Fatalf("%v %v", targets, f.config(t))
	}
}

func TestRunBacksUpSitesAndRotates(t *testing.T) {
	f := setup(t)
	if v, _, err := f.svc.Save(ctx, s3Input(), false); err != nil || len(v) > 0 {
		t.Fatal(v, err)
	}
	// Pare-feu applicatif d'alice (G-102) : archivé avec ses réglages ; carol n'en a pas.
	if _, err := f.svc.DB.Exec(`INSERT INTO w3panel_site_waf (site_id, created_at, updated_at, mode, profile) VALUES (1, '2026-11-17 00:00:00', '2026-11-17 00:00:00', 'blocking', 'wordpress')`); err != nil {
		t.Fatal(err)
	}
	f.svc.DB.Exec(`INSERT INTO w3panel_site_waf_exclusion (site_id, created_at, rule_id, path, note) VALUES (1, '2026-11-17 00:00:00', 942100, '/wp-admin/', 'éditeur')`)
	f.run.Calls = nil
	f.run.Responses["sauvegarde distante de c.test"] = system.FakeResponse{Err: errors.New("quota exceeded")}
	f.run.Responses["rclone ls"] = system.FakeResponse{Result: system.Result{Stdout: []byte(
		`[{"Name":"2026-11-05","IsDir":true},{"Name":"2026-11-06","IsDir":true},{"Name":"2026-11-07","IsDir":true},{"Name":"now","IsDir":true},{"Name":"last month","IsDir":true},{"Name":"@0","IsDir":true},{"Name":"2026-11-01-keep","IsDir":true}]`)}}
	err := f.svc.Run(ctx)
	if err == nil {
		t.Fatal("échec d'un site non signalé")
	}
	if f.dbOK != 1 {
		t.Fatal("bases non sauvegardées avant l'envoi")
	}
	var sitesSent, purged []string
	for _, c := range f.run.Calls {
		if c.Program == system.ProgRclone && c.Args[0] == "site" {
			sitesSent = append(sitesSent, strings.Join(c.Args, " "))
		}
		if c.Program == system.ProgRclone && c.Args[0] == "purge" {
			purged = append(purged, c.Args[1])
		}
	}
	// bob exclu entièrement ; heure du fuseau configuré (Europe/Paris : 04.15).
	if len(sitesSent) != 2 || sitesSent[0] != "site alice www.a.test my-bucket/backups/2026-11-13/04.15/home/alice/ - - htdocs/www.a.test/cache" ||
		!strings.HasPrefix(sitesSent[1], "site carol c.test ") {
		t.Fatalf("envois : %q", sitesSent)
	}
	// Un site a échoué : pas de rotation (L234 : la dernière bonne archive de ce site serait
	// partie au bout de la durée de conservation), notification.
	if len(purged) != 0 {
		t.Fatalf("rotation malgré un échec : %q", purged)
	}
	var skipped int
	f.svc.DB.QueryRow(`SELECT COUNT(*) FROM notification WHERE subject = 'Remote Backup cleanup skipped.'`).Scan(&skipped)
	if skipped != 1 {
		t.Errorf("notification de rotation suspendue : %d", skipped)
	}
	// Passe entièrement réussie : rotation.
	delete(f.run.Responses, "sauvegarde distante de c.test")
	f.run.Calls = nil
	if err := f.svc.Run(ctx); err != nil {
		t.Fatal(err)
	}
	purged = nil
	for _, c := range f.run.Calls {
		if c.Program == system.ProgRclone && c.Args[0] == "purge" {
			purged = append(purged, c.Args[1])
		}
	}
	if strings.Join(purged, ",") != "my-bucket/backups/2026-11-05/,my-bucket/backups/2026-11-06/" {
		t.Fatalf("rotation : %q", purged)
	}
	// LP-AUDIT-186 : description du site passée au script sur son entrée standard, jamais écrite
	// dans le dossier du client.
	sentSettings := func(domain string) (string, bool) {
		for _, c := range f.run.Calls {
			if c.Program == system.ProgRclone && c.Args[0] == "site" && c.Args[2] == domain {
				head, rest, ok := strings.Cut(string(c.Stdin), "\n")
				n, err := strconv.Atoi(head)
				if !ok || err != nil || n > len(rest) {
					return "", false
				}
				return rest[:n], true
			}
		}
		return "", false
	}
	settings, ok := sentSettings("www.a.test")
	if !ok || !strings.Contains(settings, "\"phpSettings\": {\n        \"version\": \"8.3\"") || !strings.Contains(settings, `"rootDirectory": "htdocs\/www.a.test"`) {
		t.Fatalf("site-settings.json : %q", settings)
	}
	for _, want := range []string{`"wafSettings": {`, `"mode": "blocking"`, `"profile": "wordpress"`, `"ruleId": 942100`, `"path": "\/wp-admin\/"`} {
		if !strings.Contains(settings, want) {
			t.Errorf("site-settings.json : %q absent\n%s", want, settings)
		}
	}
	for _, c := range f.run.Calls {
		if c.Program == system.ProgRclone && c.Args[0] == "site" && !strings.Contains(string(c.Stdin), "wafSettings") && c.Args[1] == "alice" {
			t.Error("pare-feu du site absent de la description")
		}
		if c.Program == system.ProgRclone && c.Args[0] == "site" && c.Args[1] == "carol" && strings.Contains(string(c.Stdin), "wafSettings") {
			t.Error("site sans pare-feu : wafSettings archivé")
		}
		if c.Program == system.ProgInstall && strings.HasPrefix(c.Args[len(c.Args)-1], "/home/") {
			t.Fatalf("fichier écrit dans un dossier de site : %+v", c)
		}
	}
	var subject string
	f.db.QueryRow(`SELECT subject FROM notification WHERE severity = 3`).Scan(&subject)
	if subject != "Remote Backup failed: c.test" {
		t.Fatalf("notification : %q", subject)
	}
}

func TestRunDisabledAndLock(t *testing.T) {
	f := setup(t)
	if err := f.svc.Run(ctx); err != nil || len(f.run.Calls) != 0 || f.dbOK != 0 {
		t.Fatal("sauvegarde lancée sans configuration")
	}
	in := s3Input()
	in.Enabled = false
	f.svc.Save(ctx, in, false)
	f.run.Calls = nil
	if err := f.svc.Run(ctx); err != nil || len(f.run.Calls) != 0 {
		t.Fatal("sauvegarde désactivée lancée")
	}
	unlock, err := f.svc.lock()
	if err != nil {
		t.Fatal(err)
	}
	if err := f.svc.Run(ctx); !errors.Is(err, ErrBusy) {
		t.Fatalf("deux sauvegardes simultanées : %v", err)
	}
	if err := f.svc.Start(nil); !errors.Is(err, ErrBusy) {
		t.Fatalf("Start : %v", err)
	}
	unlock()
	// ARC2-074 : le bouton lance la sauvegarde même planification coupée, sans rien effacer au
	// loin (une archive ancienne est pourtant là) ; planification active : la rotation a lieu.
	f.run.Responses["rclone ls"] = system.FakeResponse{Result: system.Result{Stdout: []byte(`[{"Name":"2020-01-01","IsDir":true}]`)}}
	for _, enabled := range []bool{false, true} {
		if _, err := f.db.Exec(`UPDATE config SET value = ? WHERE "key" = 'remote_backup_enabled'`, map[bool]string{true: "1", false: "0"}[enabled]); err != nil {
			t.Fatal(err)
		}
		f.run.Calls, f.dbOK = nil, 0
		var runErr error
		f.svc.Spawn = func(work func(context.Context)) { work(ctx) }
		if err := f.svc.Start(func(err error) { runErr = err }); err != nil || runErr != nil {
			t.Fatal(err, runErr)
		}
		sites, purges := 0, 0
		for _, c := range f.run.Calls {
			switch {
			case c.Program == system.ProgRclone && c.Args[0] == "site":
				sites++
			case c.Program == system.ProgRclone && (c.Args[0] == "purge" || c.Args[0] == "ls"):
				purges++
			}
		}
		if sites == 0 || f.dbOK != 1 || (purges > 0) != enabled {
			t.Fatalf("planification %v : %d sites, %d bases, %d appels de rotation", enabled, sites, f.dbOK, purges)
		}
		u, err := f.svc.lock()
		if err != nil {
			t.Fatalf("verrou gardé : %v", err)
		}
		u()
	}
}

func TestDestinationAndExcludes(t *testing.T) {
	when := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	if d := Destination(&Settings{Provider: Dropbox, StorageDirectory: "/b/"}, when, "u"); d != "b/2026-01-02/03.04/home/u/" {
		t.Fatal(d)
	}
	if d := Destination(&Settings{Provider: SFTP, StorageDirectory: "b"}, when, "u"); d != "/b/2026-01-02/03.04/home/u/" {
		t.Fatal(d)
	}
	ex, rel := SiteExcludes([]string{"/home/u/a/", "/home/u2/x", "/home/u/", "/home/uu"}, "u")
	if !ex || rel != nil {
		t.Fatal(ex, rel)
	}
	ex, rel = SiteExcludes([]string{"/home/u/a/", "/home/u2/x", "/home/u/b/c"}, "u")
	if ex || strings.Join(rel, ",") != "a,b/c" {
		t.Fatal(ex, rel)
	}
}

// G-205 (AG-10) : secrets de la sauvegarde distante chiffrés en base par le secret applicatif ;
// rien en clair ; la lecture les rend ; une valeur d'avant G-205 (en clair) est lue puis chiffrée
// tout de suite ; valeur chiffrée sans secret applicatif : refus explicite.
func TestSecretsEncryptedAtRest(t *testing.T) {
	f := setup(t)
	c, err := secret.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	f.svc.Cipher = c
	st := s3Input().Settings
	if err := f.svc.store(ctx, &st); err != nil {
		t.Fatal(err)
	}
	conf := f.config(t)
	if v := conf["remote_backup_secret_access_key"]; !strings.HasPrefix(v, encPrefix) || strings.Contains(v, "wJalrXUtnFEMI") {
		t.Fatalf("clé S3 en base : %q", v)
	}
	if conf["remote_backup_access_key"] != "AKIAIOSFODNN7EXAMPLE" {
		t.Fatal("réglage non secret chiffré")
	}
	got, err := f.svc.Load(ctx)
	if err != nil || got.SecretAccessKey != "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" {
		t.Fatalf("lecture : %+v %v", got, err)
	}
	// Valeur d'avant G-205 : lue, puis chiffrée.
	f.db.Exec(`UPDATE config SET value = 'ancien-secret' WHERE "key" = 'remote_backup_secret_access_key'`)
	if got, err := f.svc.Load(ctx); err != nil || got.SecretAccessKey != "ancien-secret" {
		t.Fatalf("valeur en clair : %+v %v", got, err)
	}
	if v := f.config(t)["remote_backup_secret_access_key"]; !strings.HasPrefix(v, encPrefix) {
		t.Fatalf("valeur en clair non chiffrée à la lecture : %q", v)
	}
	// Secret applicatif illisible : refus explicite, pas de valeur chiffrée prise pour la clé.
	f.svc.Cipher = nil
	if _, err := f.svc.Load(ctx); !errors.Is(err, ErrSecretUnavailable) {
		t.Fatalf("sans secret applicatif : %v", err)
	}
}

// Clés des stockages S3 et compte de service Google (24 nov. 2026) : format contrôlé à
// l'enregistrement, message avec un exemple ; rien n'est lancé.
func TestKeyFormats(t *testing.T) {
	f := setup(t)
	for _, tc := range []struct {
		name, field, msg string
		edit             func(*Input)
	}{
		{"clé d'accès trop courte", "accessKey", MsgAccessKeyFormat, func(in *Input) { in.AccessKey = "AKIA" }},
		{"clé d'accès avec espace", "accessKey", MsgAccessKeyFormat, func(in *Input) { in.AccessKey = "AKIA IOSFODNN7EXAMPLE" }},
		{"clé secrète trop courte", "secretAccessKey", MsgSecretKeyFormat, func(in *Input) { in.SecretAccessKey = "s3cret" }},
		{"clé secrète, caractère interdit", "secretAccessKey", MsgSecretKeyFormat, func(in *Input) { in.SecretAccessKey = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLE-KEY" }},
		{"Wasabi", "accessKey", MsgAccessKeyFormat, func(in *Input) { in.Provider, in.Region, in.AccessKey = Wasabi, "eu-central-1", "clé" }},
		{"compte de service Google", "serviceAccount", MsgServiceAccount, func(in *Input) {
			in.Provider, in.Email, in.ServiceAccount = GoogleDrive, "bob@example.com", `{"type": "authorized_user"}`
		}},
	} {
		in := s3Input()
		tc.edit(&in)
		v, _, err := f.svc.Save(ctx, in, false)
		if err != nil || len(v[tc.field]) != 1 || v[tc.field][0] != tc.msg {
			t.Errorf("%s : %v %v", tc.name, v, err)
		}
	}
	if len(f.run.Calls) != 0 {
		t.Fatalf("commandes lancées : %v", f.run.Names())
	}
	for _, m := range []string{MsgAccessKeyFormat, MsgSecretKeyFormat, MsgServiceAccount} {
		if !strings.Contains(m, "for example") {
			t.Errorf("exemple absent : %q", m)
		}
	}
}

// G-267 (LP-AUDIT-008, décision 5 de l'utilisateur) : sauvegarde système à chaque passe. Sans
// clé age : rien d'envoyé, notification (pas un échec : la rotation a lieu) ; avec une clé :
// envoyée chiffrée dans <date>/<heure>/system/, à côté des sites ; son échec empêche la
// rotation.
func TestRunSendsSystemBackup(t *testing.T) {
	f := setup(t)
	if v, _, err := f.svc.Save(ctx, s3Input(), false); err != nil || len(v) > 0 {
		t.Fatal(v, err)
	}
	f.run.Calls = nil
	f.run.Responses["rclone ls"] = system.FakeResponse{Result: system.Result{Stdout: []byte(`[]`)}}
	if err := f.svc.Run(ctx); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.run.Calls {
		if c.Program == system.ProgRclone && c.Args[0] == "system" {
			t.Fatal("sauvegarde système envoyée sans clé age")
		}
	}
	var subject string
	f.db.QueryRow(`SELECT subject FROM notification WHERE subject = ?`, SystemBackupSkippedSubject).Scan(&subject)
	if subject == "" {
		t.Fatal("absence de clé age non notifiée")
	}
	// LP-AUDIT-205 : sans clé age, l'archive système n'est pas comptée comme faite.
	if _, ok, _ := taskstate.Last(ctx, f.db, taskstate.SystemBackup); ok {
		t.Fatal("archive système comptée comme faite sans clé age")
	}
	recipient := "age1" + strings.Repeat("q", 58)
	f.db.Exec(`INSERT INTO config ("key", value) VALUES ('remote_backup_age_recipient', ?) ON CONFLICT("key") DO UPDATE SET value = excluded.value`, recipient)
	f.run.Calls = nil
	if err := f.svc.Run(ctx); err != nil {
		t.Fatal(err)
	}
	var sent string
	for _, c := range f.run.Calls {
		if c.Program == system.ProgRclone && c.Args[0] == "system" {
			sent = strings.Join(c.Args, " ")
		}
	}
	if sent != "system my-bucket/backups/2026-11-13/04.15/system/ - "+recipient {
		t.Fatalf("sauvegarde système : %q", sent)
	}
	if _, ok, _ := taskstate.Last(ctx, f.db, taskstate.SystemBackup); !ok {
		t.Fatal("archive système faite mais pas enregistrée")
	}
	f.run.Responses["sauvegarde système"] = system.FakeResponse{Err: errors.New("quota")}
	f.run.Calls = nil
	if err := f.svc.Run(ctx); err == nil {
		t.Fatal("échec de la sauvegarde système non rendu")
	}
	for _, c := range f.run.Calls {
		if c.Program == system.ProgRclone && c.Args[0] == "purge" {
			t.Fatal("rotation malgré l'échec de la sauvegarde système")
		}
	}
}

// LP-AUDIT-187 : conservation « jamais supprimées par le panneau » (0) acceptée, et aucune
// commande de rotation lancée : la conservation est confiée au stockage, dont les identifiants
// peuvent alors ne pas avoir le droit de suppression.
func TestNoPurgeRetention(t *testing.T) {
	f := setup(t)
	in := s3Input()
	in.Retention = 0
	v := Violations{}
	if err := f.svc.validateCommon(ctx, &in, v); err != nil || len(v["retentionPeriod"]) != 0 {
		t.Fatalf("conservation 0 refusée : %v %v", err, v)
	}
	f.run.Calls = nil
	if err := f.svc.clean(ctx, &Settings{Provider: AmazonS3, Bucket: "my-bucket", Retention: 0, StorageDirectory: "backups"}); err != nil || len(f.run.Calls) != 0 {
		t.Fatalf("rotation lancée : %v %+v", err, f.run.Calls)
	}
}

// G-490 : la configuration d'un reverse proxy part dans la description du site, telle qu'elle est
// enregistrée (« wpanelctl site:reverse-proxy:apply » la relit) ; un site jamais réglé n'a que son
// adresse.
func TestSettingsCarryTheReverseProxyConfiguration(t *testing.T) {
	f := setup(t)
	if _, err := f.svc.DB.Exec(`UPDATE site SET type = 'reverse-proxy', reverse_proxy_url = 'http://192.0.2.10:8080' WHERE id = 3`); err != nil {
		t.Fatal(err)
	}
	read := func() (out struct {
		ReverseProxySettings struct {
			URL           string
			Configuration json.RawMessage
		}
	}) {
		si, err := site.Repo{DB: f.svc.DB}.ByID(ctx, 3)
		if err != nil {
			t.Fatal(err)
		}
		text, err := f.svc.siteSettingsJSON(ctx, si)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(text), &out); err != nil {
			t.Fatalf("%v\n%s", err, text)
		}
		return out
	}
	if got := read().ReverseProxySettings; got.URL != "http://192.0.2.10:8080" || got.Configuration != nil {
		t.Fatalf("site simple : %+v", got)
	}
	c, err := proxyconf.FromSimpleURL("http://192.0.2.10:8080/app/")
	if err != nil {
		t.Fatal(err)
	}
	c.Rules[0].Headers = []proxyconf.Header{{Action: "add", Name: "X-Note", Value: "a/b <é> \\ &"}}
	doc, _ := c.Encode()
	if _, err := f.svc.DB.Exec(`INSERT INTO w3panel_site_proxy (site_id, document, previous, updated_by, created_at, updated_at) VALUES (3, ?, '', 'admin', '2027-01-01 00:00:00', '2027-01-01 00:00:00')`, string(doc)); err != nil {
		t.Fatal(err)
	}
	back, err := proxyconf.Parse(read().ReverseProxySettings.Configuration)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := back.Encode(); string(again) != string(doc) {
		t.Errorf("configuration archivée : %s\nenregistrée : %s", again, doc)
	}
}
