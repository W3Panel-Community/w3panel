package remotebackup

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"w3panel/internal/system"
)

// testIdentity : clé privée age de test (forme valide).
const testIdentity = "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"

// testRecipient : clé publique age de test (forme valide).
const testRecipient = "age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"

// testHostKey : clé publique ed25519 « ssh-ed25519 <base64> » fixe.
func testHostKey(t *testing.T) string {
	t.Helper()
	pub := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)).Public()
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(k.Marshal())
}

// lastCall : dernière commande de ce nom.
func lastCall(f *system.Fake, name string) system.Cmd {
	calls := f.Snapshot()
	for i := len(calls) - 1; i >= 0; i-- {
		if calls[i].Name == name {
			return calls[i]
		}
	}
	return system.Cmd{}
}

// fakeAge : programme age simulé (présence vérifiée par Save).
func fakeAge(t *testing.T) string {
	p := filepath.Join(t.TempDir(), "age")
	os.WriteFile(p, []byte("#!/bin/true\n"), 0o755)
	return p
}

// Chiffrement : clé publique contrôlée, age exigé, clé enregistrée et passée au script ; les
// archives deviennent backup.tar.age.
func TestSaveAndRunWithAgeEncryption(t *testing.T) {
	f := setup(t)
	f.svc.AgePath = filepath.Join(t.TempDir(), "absent")
	in := s3Input()
	in.AgeRecipient = "age1notakey"
	if v, _, _ := f.svc.Save(ctx, in, false); len(v["ageRecipient"]) == 0 || v["ageRecipient"][0] != MsgAgeRecipient {
		t.Fatalf("clé publique invalide acceptée : %v", v)
	}
	in.AgeRecipient = " " + testRecipient + " "
	if v, _, _ := f.svc.Save(ctx, in, false); len(v["ageRecipient"]) == 0 || v["ageRecipient"][0] != MsgAgeMissing {
		t.Fatalf("age absent accepté : %v", v)
	}
	// Une clé privée collée par erreur dans le champ de la clé publique est refusée.
	in.AgeRecipient = testIdentity
	f.svc.AgePath = fakeAge(t)
	if v, _, _ := f.svc.Save(ctx, in, false); len(v["ageRecipient"]) == 0 {
		t.Fatal("clé privée acceptée comme clé publique")
	}
	in.AgeRecipient = testRecipient
	v, st, err := f.svc.Save(ctx, in, false)
	if err != nil || len(v) > 0 {
		t.Fatal(v, err)
	}
	if f.config(t)["remote_backup_age_recipient"] != testRecipient || EventData(st)["encrypted"] != true {
		t.Fatalf("clé non enregistrée : %v", f.config(t))
	}
	f.run.Calls = nil
	f.run.Responses["rclone ls"] = system.FakeResponse{Result: system.Result{Stdout: []byte("[]")}}
	if err := f.svc.Run(ctx); err != nil {
		t.Fatal(err)
	}
	c := lastCall(f.run, "sauvegarde distante de c.test")
	if strings.Join(c.Args[:6], " ") != "site carol c.test my-bucket/backups/2026-11-13/04.15/home/carol/ - "+testRecipient {
		t.Fatalf("envoi chiffré : %q", c.Args)
	}
	// Chiffrement retiré à la modification : archives en clair.
	in.AgeRecipient = ""
	if v, _, err := f.svc.Save(ctx, in, true); err != nil || len(v) > 0 {
		t.Fatal(v, err)
	}
	if _, ok := f.config(t)["remote_backup_age_recipient"]; ok {
		t.Fatal("clé gardée après son retrait")
	}
}

// SFTP : clé du serveur exigée et contrôlée, écrite dans known_hosts (copie candidate pendant
// la vérification), known_hosts_file dans rclone.conf.
func TestSaveSFTPPinsHostKey(t *testing.T) {
	f := setup(t)
	f.run.Responses["rclone obscure"] = system.FakeResponse{Result: system.Result{Stdout: []byte("OBSCURED\n")}}
	in := Input{Settings: Settings{Provider: SFTP, Enabled: true, Frequency: "daily", Retention: 7, StorageDirectory: "home/backup/b", AuthMethod: "password",
		Host: "backup.example.com", User: "backup", Port: "2222"}, PlainPassword: "pw"}
	if v, _, _ := f.svc.Save(ctx, in, false); len(v["hostKey"]) == 0 || v["hostKey"][0] != MsgHostKey {
		t.Fatalf("clé absente acceptée : %v", v)
	}
	in.HostKey = "ssh-ed25519 AAAA"
	if v, _, _ := f.svc.Save(ctx, in, false); len(v["hostKey"]) == 0 || v["hostKey"][0] != MsgHostKeyBad {
		t.Fatalf("clé invalide acceptée : %v", v)
	}
	if len(f.run.Calls) != 0 {
		t.Fatalf("commandes lancées avant validation : %v", f.run.Names())
	}
	key := testHostKey(t)
	in.HostKey = "\n  " + key + " commentaire\r\n" + key + "\n"
	v, st, err := f.svc.Save(ctx, in, false)
	if err != nil || len(v) > 0 {
		t.Fatal(v, err)
	}
	if st.HostKey != key || f.config(t)["remote_backup_host_key"] != key {
		t.Fatalf("clé normalisée : %q", st.HostKey)
	}
	names := strings.Join(f.run.Names(), ",")
	cand, ok := written(f.run.Calls, KnownHostsCandidate)
	if !ok || cand != "[backup.example.com]:2222 "+key+"\n" {
		t.Fatalf("known_hosts candidat : %q", cand)
	}
	test := lastCall(f.run, "rclone test")
	if !strings.Contains(string(test.Stdin), "known_hosts_file = "+KnownHostsCandidate+"\n") {
		t.Fatalf("configuration candidate : %s", test.Stdin)
	}
	final, ok := written(f.run.Calls, KnownHostsFile)
	conf, _ := written(f.run.Calls, ConfigFile)
	if !ok || final != cand || !strings.Contains(conf, "known_hosts_file = "+KnownHostsFile+"\n") {
		t.Fatalf("known_hosts : %q ; rclone.conf : %q", final, conf)
	}
	// La copie candidate est retirée après la vérification, avant l'écriture définitive.
	if i, j := strings.Index(names, "rclone test"), strings.LastIndex(names, "rm"); i < 0 || j < i {
		t.Fatalf("copie candidate non retirée : %s", names)
	}
	// Vérification refusée (clé du serveur différente) : known_hosts et rclone.conf intacts.
	f.run.Calls = nil
	f.run.Responses["rclone test"] = system.FakeResponse{Err: &system.Error{Name: "rclone test", Code: 1}}
	if v, _, _ := f.svc.Save(ctx, in, true); len(v) == 0 {
		t.Fatal("échec de la vérification non signalé")
	}
	if _, ok := written(f.run.Calls, KnownHostsFile); ok {
		t.Fatal("known_hosts réécrit malgré l'échec")
	}
	if fp := HostKeyFingerprints(key); len(fp) != 1 || !strings.HasPrefix(fp[0], "ssh-ed25519 SHA256:") {
		t.Fatalf("empreinte : %q", fp)
	}
}

func TestFetchHostKeys(t *testing.T) {
	f := setup(t)
	key := testHostKey(t)
	f.run.Responses["rclone hostkey"] = system.FakeResponse{Result: system.Result{Stdout: []byte("# backup.example.com:22 SSH-2.0-OpenSSH_9.6\n[backup.example.com]:2222 " + key + "\nbackup ssh-ed25519 AAAA\n")}}
	got, err := f.svc.FetchHostKeys(ctx, "backup.example.com", "2222")
	if err != nil || got != key {
		t.Fatalf("%q %v", got, err)
	}
	if c := lastCall(f.run, "rclone hostkey"); strings.Join(c.Args, " ") != "hostkey backup.example.com 2222" || c.As != system.AsRoot {
		t.Fatalf("%+v", c)
	}
	f.run.Responses["rclone hostkey"] = system.FakeResponse{Result: system.Result{Stdout: []byte("")}}
	if _, err := f.svc.FetchHostKeys(ctx, "backup.example.com", "22"); !errors.Is(err, ErrNoHostKey) {
		t.Fatal(err)
	}
	// ssh-keyscan sans aucune clé (port fermé, essai VM) : code 1, rien sur stderr → message
	// clair ; un refus du script (code 2, message) ou un délai dépassé gardent leur erreur.
	f.run.Responses["rclone hostkey"] = system.FakeResponse{Result: system.Result{Code: 1}, Err: &system.Error{Name: "rclone hostkey", Code: 1}}
	if _, err := f.svc.FetchHostKeys(ctx, "backup.example.com", "2222"); !errors.Is(err, ErrNoHostKey) {
		t.Fatalf("port fermé : %v", err)
	}
	for _, e := range []*system.Error{{Name: "rclone hostkey", Code: 2, Stderr: "w3panel-rclone: hôte invalide"}, {Name: "rclone hostkey", TimedOut: true},
		{Name: "rclone hostkey", Code: 1, Stderr: "w3panel-rclone: ssh-keyscan absent"}} {
		f.run.Responses["rclone hostkey"] = system.FakeResponse{Result: system.Result{Code: e.Code}, Err: e}
		if _, err := f.svc.FetchHostKeys(ctx, "backup.example.com", "22"); errors.Is(err, ErrNoHostKey) || !errors.As(err, new(*system.Error)) {
			t.Errorf("%+v : %v", e, err)
		}
	}
	for _, c := range [][2]string{{"-oProxyCommand=id", "22"}, {"backup.example.com", "x"}, {"backup.example.com", "0"}} {
		if _, err := f.svc.FetchHostKeys(ctx, c[0], c[1]); err == nil {
			t.Errorf("%v accepté", c)
		}
	}
}

// catalogue : lsjson récursif sur le dossier de stockage ; noms inattendus ignorés.
const catalogueJSON = `[
 {"Path":"2026-11-13/04.15/home/alice/backup.tar","Size":1000,"IsDir":false},
 {"Path":"2026-11-13/04.15/home/carol/backup.tar.age","Size":2000,"IsDir":false},
 {"Path":"2026-11-13/04.15/home/gone/backup.tar","Size":10,"IsDir":false},
 {"Path":"2026-11-14/04.15/home/alice/backup.tar.age","Size":1100,"IsDir":false},
 {"Path":"2026-11-14/04.15/home/alice/backup.tar","Size":1100,"IsDir":false},
 {"Path":"2026-11-14/04.15/home/../backup.tar","Size":1,"IsDir":false},
 {"Path":"notes/backup.tar","Size":1,"IsDir":false}
]`

func s3Configured(t *testing.T, f *fixture) {
	t.Helper()
	if v, _, err := f.svc.Save(ctx, s3Input(), false); err != nil || len(v) > 0 {
		t.Fatal(v, err)
	}
	f.run.Responses["rclone catalog"] = system.FakeResponse{Result: system.Result{Stdout: []byte(catalogueJSON)}}
	f.run.Calls = nil
}

func TestCatalogue(t *testing.T) {
	f := setup(t)
	if _, err := f.svc.Catalogue(ctx); !errors.Is(err, ErrNotConfigured) {
		t.Fatal(err)
	}
	s3Configured(t, f)
	sets, err := f.svc.Catalogue(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if c := lastCall(f.run, "rclone catalog"); strings.Join(c.Args, " ") != "catalog my-bucket/backups/ -" || c.As != system.AsRoot {
		t.Fatalf("%+v", c)
	}
	if len(sets) != 2 || sets[0].Date != "2026-11-14" || sets[1].Date != "2026-11-13" || len(sets[0].Archives) != 2 || len(sets[1].Archives) != 3 {
		t.Fatalf("%+v", sets)
	}
	a := sets[1].Archives
	if a[0].User != "gone" || a[0].Domain != "" || a[1].Domain != "c.test" || !a[1].Encrypted || a[2].Domain != "www.a.test" ||
		a[2].Path != "my-bucket/backups/2026-11-13/04.15/home/alice/backup.tar" || a[2].Size != 1000 {
		t.Fatalf("%+v", a)
	}
	// Archive en double (chiffrement activé dans la journée) : la chiffrée est choisie.
	_, arch, err := f.svc.FindArchive(ctx, "www.a.test", "2026-11-14", "04.15")
	if err != nil || !arch.Encrypted {
		t.Fatalf("%+v %v", arch, err)
	}
	if _, _, err := f.svc.FindArchive(ctx, "b.test", "2026-11-14", "04.15"); !errors.Is(err, ErrArchiveNotFound) {
		t.Fatal(err)
	}
	if _, _, err := f.svc.FindArchive(ctx, "nope.test", "2026-11-14", "04.15"); !errors.Is(err, ErrSiteNotFound) {
		t.Fatal(err)
	}
	// Stockage SFTP : dossier pris depuis la racine (comme la sauvegarde, L184).
	if r := storageRoot(&Settings{Provider: SFTP, StorageDirectory: "home/b/x/"}); r != "/home/b/x/" {
		t.Fatal(r)
	}
}

func TestLatestDumps(t *testing.T) {
	got := LatestDumps([]string{
		"backups/databases/shop/2026-11-12/shop_1762900000.sql.gz",
		"backups/databases/shop/2026-11-13/shop_1762990000.sql.gz",
		"backups/databases/shop/2026-11-13/shop_1762950000.sql.gz",
		"backups/databases/blog/2026-11-01/blog.sql",
		"backups/databases/x/notadate/x_1.sql.gz",
	})
	if len(got) != 2 || got["shop"] != "backups/databases/shop/2026-11-13/shop_1762990000.sql.gz" || got["blog"] != "backups/databases/blog/2026-11-01/blog.sql" {
		t.Fatalf("%v", got)
	}
}

// restoreFixture : sauvegarde S3 configurée, catalogue simulé, deux bases pour www.a.test.
func restoreFixture(t *testing.T) (*fixture, *[]string) {
	t.Helper()
	f := setup(t)
	f.db.Exec(`INSERT INTO "database" (site_id, database_server_id, created_at, updated_at, name) VALUES (1, NULL, '2024-01-01', '2024-01-01', 'shop'), (1, NULL, '2024-01-01', '2024-01-01', 'blog'), (2, NULL, '2024-01-01', '2024-01-01', 'other')`)
	s3Configured(t, f)
	imports := &[]string{}
	f.svc.ImportDump = func(_ context.Context, database string, serverID int64, user, file string) error {
		*imports = append(*imports, strings.Join([]string{database, user, file}, " "))
		if database == "blog" && strings.Contains(file, "broken") {
			return errors.New("ERROR 1064")
		}
		return nil
	}
	// Copies de sûreté (OPS-04, G-374) notées comme les imports, préfixées « export ».
	f.svc.ExportDump = func(_ context.Context, database string, serverID int64, user, file string) error {
		*imports = append(*imports, strings.Join([]string{"export", database, user, file}, " "))
		if database == "shop" && f.exportFails {
			return errors.New("Disk quota exceeded")
		}
		return nil
	}
	return f, imports
}

// runAndWait lance la restauration et attend sa fin.
func runAndWait(t *testing.T, f *fixture, req RestoreRequest) RestoreJob {
	t.Helper()
	done := make(chan RestoreJob, 1)
	if _, err := f.svc.StartRestore(ctx, req, func(j RestoreJob) { done <- j }); err != nil {
		t.Fatal(err)
	}
	select {
	case j := <-done:
		return j
	case <-time.After(10 * time.Second):
		t.Fatal("restauration non terminée")
	}
	return RestoreJob{}
}

func TestRestoreEncryptedSite(t *testing.T) {
	f, imports := restoreFixture(t)
	report := `{"entries":12,"ignored":["etc/nginx/sites-enabled/www.a.test.conf"],"refused":["htdocs/x -> /etc"],"vhost":"server { }","settings":"{}",
		"dumps":["backups/databases/shop/2026-11-14/shop_1763090000.sql.gz","backups/databases/shop/2026-11-13/shop_1763000000.sql.gz","backups/databases/old/2026-11-14/old_1.sql.gz"]}`
	f.run.Responses["rclone fetch"] = system.FakeResponse{Result: system.Result{Stdout: []byte(report)}}
	f.run.Responses["restore-files swap"] = system.FakeResponse{Result: system.Result{Stdout: []byte(`{"replaced":[".bashrc","htdocs"],"kept":["backups"]}`)}}
	var fetchStdin []byte
	f.run.OnRun = func(c system.Cmd) {
		if c.Name == "rclone fetch" {
			fetchStdin = append([]byte(nil), c.Stdin...)
		}
	}

	// Archive chiffrée sans clé, ou clé invalide : refus avant tout lancement.
	for _, id := range []string{"", "AGE-SECRET-KEY-1abc"} {
		_, err := f.svc.StartRestore(ctx, RestoreRequest{Domain: "www.a.test", Date: "2026-11-14", Time: "04.15", Identity: []byte(id)}, nil)
		if !errors.Is(err, ErrIdentityRequired) && !errors.Is(err, ErrIdentityInvalid) {
			t.Fatalf("%q : %v", id, err)
		}
	}
	if strings.Contains(strings.Join(f.run.Names(), ","), "fetch") {
		t.Fatal("téléchargement lancé sans clé")
	}

	pasted := []byte("# created: 2026-11-14\n# public key: " + testRecipient + "\n" + testIdentity + "\n")
	job := runAndWait(t, f, RestoreRequest{Domain: "www.a.test", Date: "2026-11-14", Time: "04.15", Identity: pasted})
	if job.Status != "success" || job.Step != "cleanup" || !job.Encrypted || job.User != "alice" {
		t.Fatalf("%+v", job)
	}
	// La clé n'a voyagé que par l'entrée standard du script, puis toutes les copies sont effacées.
	fetch := lastCall(f.run, "rclone fetch")
	if string(fetchStdin) != testIdentity+"\n" || strings.Join(fetch.Args, " ") != "fetch alice my-bucket/backups/2026-11-14/04.15/home/alice/backup.tar.age - age" || fetch.As != system.AsRoot {
		t.Fatalf("%q %+v", fetchStdin, fetch.Args)
	}
	if bytes.Contains(fetch.Stdin, []byte("AGE-SECRET")) || bytes.Contains(pasted, []byte("AGE-SECRET")) {
		t.Fatal("copie de la clé privée non effacée")
	}
	for _, c := range f.run.Snapshot() {
		if strings.Contains(strings.Join(c.Args, " "), "AGE-SECRET") {
			t.Fatalf("clé en argument : %+v", c)
		}
	}
	raw, _ := f.svc.configValue(ctx, restoreJobKey)
	if strings.Contains(raw, "AGE-SECRET") {
		t.Fatal("clé enregistrée dans l'état")
	}
	var notes []string
	rows, _ := f.db.Query(`SELECT message FROM notification`)
	for rows.Next() {
		var m string
		rows.Scan(&m)
		notes = append(notes, m)
	}
	rows.Close()
	if strings.Contains(strings.Join(notes, "|"), "AGE-SECRET") {
		t.Fatal("clé dans une notification")
	}

	// Ordre : extraction, copie des bases, remplacement (sous l'identité du site), bases,
	// nettoyage ; restauration réussie : plus rien en suspens.
	inOrder(t, strings.Join(f.run.Names(), ","), "rclone fetch", "mkdir", "restore-files swap", "rm")
	if lo, _ := f.svc.leftover(ctx, "alice"); lo != nil {
		t.Fatalf("restauration restée en suspens : %+v", lo)
	}
	swap := lastCall(f.run, "restore-files swap")
	// Chemin exclu de la sauvegarde du site passé au remplacement (G-267, LP-AUDIT-147).
	if swap.As != "alice" || strings.Join(swap.Args, " ") != "swap alice htdocs/www.a.test/cache" || swap.Program != system.ProgRestoreFiles {
		t.Fatalf("%+v", swap)
	}
	rm := lastCall(f.run, "rm")
	if rm.As != "alice" || strings.Join(rm.Args, " ") != "-rf --one-file-system -- /home/alice/.w3panel-restore" {
		t.Fatalf("nettoyage : %+v", rm)
	}
	// OPS-04 (G-374) : copie de la base qui sera rechargée, avant l'échange des fichiers.
	if strings.Join(*imports, "|") != "export shop alice /home/alice/.w3panel-restore/pre-db/shop.sql.gz|shop alice /home/alice/.w3panel-restore/files/backups/databases/shop/2026-11-14/shop_1763090000.sql.gz" {
		t.Fatalf("imports : %q", *imports)
	}
	want := []string{"blog: no dump in this backup, not changed", "shop: restored from shop_1763090000.sql.gz", "old: dump in the backup, but the database no longer exists (not restored)"}
	if strings.Join(job.Databases, "|") != strings.Join(want, "|") {
		t.Fatalf("bases : %q", job.Databases)
	}
	if strings.Join(job.Replaced, ",") != ".bashrc,htdocs" || strings.Join(job.Kept, ",") != "backups" || job.Vhost != "server { }" || len(job.Notes) != 2 {
		t.Fatalf("%+v", job)
	}
	st, err := f.svc.RestoreStatus(ctx)
	if err != nil || st.Status != "success" || st.Finished == "" {
		t.Fatalf("%+v %v", st, err)
	}
}

func TestRestoreFailures(t *testing.T) {
	f, imports := restoreFixture(t)
	// Téléchargement ou extraction en échec : rien n'est remplacé, dossier de travail supprimé.
	f.run.Responses["rclone fetch"] = system.FakeResponse{Err: &system.Error{Name: "rclone fetch", Code: 1, Stderr: "unsafe archive: absolute path"}}
	job := runAndWait(t, f, RestoreRequest{Domain: "www.a.test", Date: "2026-11-13", Time: "04.15"})
	if job.Status != "failed" || !strings.Contains(job.Message, "unsafe archive") || job.Step != "download" {
		t.Fatalf("%+v", job)
	}
	if lastCall(f.run, "restore-files swap").Name != "" || len(*imports) != 0 || lastCall(f.run, "rm").As != "alice" {
		t.Fatalf("étapes lancées après l'échec : %v", f.run.Names())
	}
	if c := lastCall(f.run, "rclone fetch"); c.Args[4] != "plain" || len(c.Stdin) != 0 {
		t.Fatalf("archive en clair : %+v", c)
	}
	var n int
	f.db.QueryRow(`SELECT COUNT(*) FROM notification WHERE severity = 3 AND subject = 'Restore failed: www.a.test'`).Scan(&n)
	if n != 1 {
		t.Fatal("échec non notifié")
	}
	// OPS-04 (G-374, décision A1) : base en échec : les autres bases sont rechargées, puis
	// retour arrière automatique : échange des fichiers défait, bases rechargées remises depuis
	// leur copie ; dossier de travail supprimé, rien en suspens.
	f.run.Calls = nil
	f.run.Responses["rclone fetch"] = system.FakeResponse{Result: system.Result{Stdout: []byte(`{"entries":1,"dumps":["backups/databases/blog/2026-11-13/broken_1.sql.gz","backups/databases/shop/2026-11-13/shop_1.sql.gz"]}`)}}
	f.run.Responses["restore-files swap"] = system.FakeResponse{Result: system.Result{Stdout: []byte(`{"replaced":["htdocs"],"kept":[]}`)}}
	job = runAndWait(t, f, RestoreRequest{Domain: "www.a.test", Date: "2026-11-13", Time: "04.15"})
	if job.Status != "failed" || !strings.Contains(job.Message, "database restore failed: blog") || !strings.Contains(job.Message, "put back as it was before the restore") || job.Step != "rollback" {
		t.Fatalf("%+v", job)
	}
	pre := "/home/alice/.w3panel-restore/pre-db/"
	want := []string{"export blog alice " + pre + "blog.sql.gz", "export shop alice " + pre + "shop.sql.gz",
		"blog alice /home/alice/.w3panel-restore/files/backups/databases/blog/2026-11-13/broken_1.sql.gz",
		"shop alice /home/alice/.w3panel-restore/files/backups/databases/shop/2026-11-13/shop_1.sql.gz",
		"blog alice " + pre + "blog.sql.gz", "shop alice " + pre + "shop.sql.gz"}
	if strings.Join(*imports, "|") != strings.Join(want, "|") {
		t.Fatalf("copies, imports et retour arrière :\n%s", strings.Join(*imports, "\n"))
	}
	inOrder(t, strings.Join(f.run.Names(), ","), "restore-files swap", "restore-files rollback", "rm")
	if lo, _ := f.svc.leftover(ctx, "alice"); lo != nil {
		t.Fatalf("retour arrière réussi, restauration restée en suspens : %+v", lo)
	}
	// Une clé fournie pour une archive en clair n'est pas transmise.
	f.run.Calls = nil
	*imports = nil
	runAndWait(t, f, RestoreRequest{Domain: "www.a.test", Date: "2026-11-13", Time: "04.15", Identity: []byte(testIdentity)})
	if c := lastCall(f.run, "rclone fetch"); len(c.Stdin) != 0 {
		t.Fatal("clé transmise pour une archive en clair")
	}
}

// Une seule restauration ou sauvegarde à la fois ; un état « running » sans restauration en
// cours (panneau redémarré) est montré comme interrompu.
func TestRestoreLockAndInterrupted(t *testing.T) {
	f, _ := restoreFixture(t)
	unlock, err := f.svc.lock()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.StartRestore(ctx, RestoreRequest{Domain: "www.a.test", Date: "2026-11-13", Time: "04.15"}, nil); !errors.Is(err, ErrRestoreBusy) {
		t.Fatal(err)
	}
	unlock()
	b, _ := json.Marshal(RestoreJob{Domain: "www.a.test", Status: "running", Step: "files"})
	f.svc.saveJob(ctx, RestoreJob{})
	f.db.Exec(`UPDATE config SET value = ? WHERE "key" = ?`, string(b), restoreJobKey)
	if j, _ := f.svc.RestoreStatus(ctx); j.Status != "interrupted" || j.Running() {
		t.Fatalf("%+v", j)
	}
	// G-267 (LP-AUDIT-173) : restauration lancée par un autre processus (API) qui tient encore
	// le verrou : toujours « running », pas « interrupted ».
	other := &Service{DB: f.db, LockFile: f.svc.LockFile}
	held, err := other.lock()
	if err != nil {
		t.Fatal(err)
	}
	if j, _ := f.svc.RestoreStatus(ctx); !j.Running() {
		t.Fatalf("restauration d'un autre processus vue interrompue : %+v", j)
	}
	held()
	// Pendant une restauration, la sauvegarde est refusée.
	release := make(chan struct{})
	f.run.OnRun = func(c system.Cmd) {
		if c.Name == "rclone fetch" {
			<-release
		}
	}
	done := make(chan RestoreJob, 1)
	if _, err := f.svc.StartRestore(ctx, RestoreRequest{Domain: "www.a.test", Date: "2026-11-13", Time: "04.15"}, func(j RestoreJob) { done <- j }); err != nil {
		t.Fatal(err)
	}
	if j, _ := f.svc.RestoreStatus(ctx); !j.Running() {
		t.Fatalf("%+v", j)
	}
	if err := f.svc.Run(ctx); !errors.Is(err, ErrBusy) {
		t.Fatalf("sauvegarde pendant la restauration : %v", err)
	}
	close(release)
	<-done
}

// OPS-03 (G-372) : reprise d'un serveur perdu : rclone.conf et known_hosts réécrits depuis les
// réglages enregistrés (mot de passe déchiffré, mêmes fichiers qu'à l'enregistrement), sans
// vérification ni écriture en base ; la tâche cron à part. Custom Rclone : rclone.conf de
// l'administrateur jamais écrit. Sans réglages : ErrNotConfigured.
func TestRestoreConfigFilesAndSchedule(t *testing.T) {
	f := setup(t)
	if err := f.svc.RestoreConfigFiles(ctx); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("sans réglages : %v", err)
	}
	if err := f.svc.RestoreSchedule(ctx); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("sans réglages : %v", err)
	}
	f.run.Responses["rclone obscure"] = system.FakeResponse{Result: system.Result{Stdout: []byte("OBSCURED\n")}}
	key := testHostKey(t)
	in := Input{Settings: Settings{Provider: SFTP, Enabled: true, Frequency: "daily", ExecutionTime: 4, Retention: 7, StorageDirectory: "home/backup/b", AuthMethod: "password",
		Host: "backup.example.com", User: "backup", Port: "2222", HostKey: key}, PlainPassword: "pw"}
	if v, _, err := f.svc.Save(ctx, in, false); err != nil || len(v) > 0 {
		t.Fatal(v, err)
	}
	savedConf, _ := written(f.run.Calls, ConfigFile)
	savedKnown, _ := written(f.run.Calls, KnownHostsFile)
	f.run.Calls = nil
	if err := f.svc.RestoreConfigFiles(ctx); err != nil {
		t.Fatal(err)
	}
	conf, okConf := written(f.run.Calls, ConfigFile)
	known, okKnown := written(f.run.Calls, KnownHostsFile)
	if !okConf || !okKnown || conf != savedConf || known != savedKnown || !strings.Contains(conf, "pass = OBSCURED\n") {
		t.Fatalf("rclone.conf %q (%q), known_hosts %q (%q)", conf, savedConf, known, savedKnown)
	}
	if _, ok := written(f.run.Calls, CronFile); ok {
		t.Fatal("tâche cron écrite avec les fichiers rclone")
	}
	for _, n := range f.run.Names() {
		if strings.Contains(n, "rclone test") || strings.Contains(n, "rclone obscure") {
			t.Fatalf("vérification ou obscurcissement relancé : %v", f.run.Names())
		}
	}
	f.run.Calls = nil
	if err := f.svc.RestoreSchedule(ctx); err != nil {
		t.Fatal(err)
	}
	if cron, ok := written(f.run.Calls, CronFile); !ok || cron != RenderCron("daily", 4) {
		t.Fatalf("tâche cron : %q", cron)
	}
	f.db.Exec(`UPDATE config SET value = 'custom-rclone' WHERE "key" = 'remote_backup_storage_provider'`)
	f.run.Calls = nil
	if err := f.svc.RestoreConfigFiles(ctx); err != nil || len(f.run.Calls) != 0 {
		t.Fatalf("Custom Rclone : %v %v", err, f.run.Names())
	}
}

// inOrder : les noms apparaissent dans names (liste séparée par des virgules) dans cet ordre.
func inOrder(t *testing.T, names string, want ...string) {
	t.Helper()
	pos := 0
	for _, w := range want {
		i := strings.Index(names[pos:], w)
		if i < 0 {
			t.Fatalf("%q absent ou hors d'ordre dans %s", w, names)
		}
		pos += i + len(w)
	}
}

// OPS-04 (G-374) : copie d'une base impossible (quota) : arrêt avant toute modification
// (ni échange, ni import), dossier de travail supprimé, rien en suspens.
func TestRestoreStopsWhenSafetyCopyFails(t *testing.T) {
	f, imports := restoreFixture(t)
	f.exportFails = true
	f.run.Responses["rclone fetch"] = system.FakeResponse{Result: system.Result{Stdout: []byte(`{"entries":1,"dumps":["backups/databases/shop/2026-11-13/shop_1.sql.gz"]}`)}}
	job := runAndWait(t, f, RestoreRequest{Domain: "www.a.test", Date: "2026-11-13", Time: "04.15"})
	if job.Status != "failed" || job.Step != "safety-copy" || !strings.Contains(job.Message, "nothing was changed") || !strings.Contains(job.Message, "quota") {
		t.Fatalf("%+v", job)
	}
	names := strings.Join(f.run.Names(), ",")
	if strings.Contains(names, "swap") || strings.Contains(names, "rollback") || len(*imports) != 1 || lastCall(f.run, "rm").As != "alice" {
		t.Fatalf("après la copie en échec : %s %q", names, *imports)
	}
	if lo, _ := f.svc.leftover(ctx, "alice"); lo != nil {
		t.Fatalf("en suspens : %+v", lo)
	}
}

// OPS-04 (G-374) : échange des fichiers en échec : retour arrière des seuls fichiers (aucune
// base n'a été touchée).
func TestRestoreRollsBackFailedSwap(t *testing.T) {
	f, imports := restoreFixture(t)
	f.run.Responses["rclone fetch"] = system.FakeResponse{Result: system.Result{Stdout: []byte(`{"entries":1,"dumps":["backups/databases/shop/2026-11-13/shop_1.sql.gz"]}`)}}
	f.run.Responses["restore-files swap"] = system.FakeResponse{Err: &system.Error{Name: "restore-files swap", Code: 1, Stderr: "excluded path x not put back"}}
	job := runAndWait(t, f, RestoreRequest{Domain: "www.a.test", Date: "2026-11-13", Time: "04.15"})
	if job.Status != "failed" || !strings.Contains(job.Message, "files not replaced") || !strings.Contains(job.Message, "put back as it was") {
		t.Fatalf("%+v", job)
	}
	if strings.Join(*imports, "|") != "export shop alice /home/alice/.w3panel-restore/pre-db/shop.sql.gz" {
		t.Fatalf("bases touchées : %q", *imports)
	}
	if c := lastCall(f.run, "restore-files rollback"); c.As != "alice" || strings.Join(c.Args, " ") != "rollback alice" {
		t.Fatalf("retour arrière : %+v", c)
	}
}

// OPS-04 (G-374, décision B) : retour arrière en échec : dossier de travail gardé, restauration
// en suspens, la suivante refusée ; site:restore:rollback la défait (fichiers et toutes les
// bases copiées), site:restore:discard l'abandonne ; sans restauration en suspens : refus.
func TestRestoreLeftoverSettled(t *testing.T) {
	f, imports := restoreFixture(t)
	fail := func() {
		f.run.Calls, *imports = nil, nil
		f.run.Responses["rclone fetch"] = system.FakeResponse{Result: system.Result{Stdout: []byte(`{"entries":1,"dumps":["backups/databases/blog/2026-11-13/broken_1.sql.gz","backups/databases/shop/2026-11-13/shop_1.sql.gz"]}`)}}
		f.run.Responses["restore-files swap"] = system.FakeResponse{Result: system.Result{Stdout: []byte(`{"replaced":["htdocs"],"kept":[]}`)}}
		f.run.Responses["restore-files rollback"] = system.FakeResponse{Err: &system.Error{Name: "restore-files rollback", Code: 1, Stderr: "htdocs: cannot be put back"}}
		job := runAndWait(t, f, RestoreRequest{Domain: "www.a.test", Date: "2026-11-13", Time: "04.15"})
		if job.Status != "failed" || !strings.Contains(job.Message, "automatic rollback failed") || !strings.Contains(job.Message, "site:restore:rollback --domainName=www.a.test") {
			t.Fatalf("%+v", job)
		}
		if lastCall(f.run, "rm").Name != "" {
			t.Fatal("dossier de travail supprimé malgré le retour arrière en échec")
		}
		lo, _ := f.svc.leftover(ctx, "alice")
		if lo == nil || len(lo.Databases) != 2 || lo.Domain != "www.a.test" {
			t.Fatalf("restauration en suspens : %+v", lo)
		}
	}
	fail()
	if _, err := f.svc.StartRestore(ctx, RestoreRequest{Domain: "www.a.test", Date: "2026-11-13", Time: "04.15"}, nil); !errors.Is(err, ErrRestorePending) {
		t.Fatalf("restauration suivante : %v", err)
	}
	// Retour arrière à la main, encore en échec : rien n'est retiré.
	if err := f.svc.RollbackLeftover(ctx, "www.a.test"); err == nil {
		t.Fatal("échec du retour arrière non rendu")
	}
	if lo, _ := f.svc.leftover(ctx, "alice"); lo == nil {
		t.Fatal("restauration en suspens retirée après un échec")
	}
	delete(f.run.Responses, "restore-files rollback")
	f.run.Calls, *imports = nil, nil
	if err := f.svc.RollbackLeftover(ctx, "www.a.test"); err != nil {
		t.Fatal(err)
	}
	pre := "/home/alice/.w3panel-restore/pre-db/"
	if strings.Join(*imports, "|") != "blog alice "+pre+"blog.sql.gz|shop alice "+pre+"shop.sql.gz" {
		t.Fatalf("bases remises : %q", *imports)
	}
	inOrder(t, strings.Join(f.run.Names(), ","), "restore-files rollback", "rm")
	if lo, _ := f.svc.leftover(ctx, "alice"); lo != nil {
		t.Fatal("restauration encore en suspens")
	}
	if err := f.svc.RollbackLeftover(ctx, "www.a.test"); !errors.Is(err, ErrNoLeftover) {
		t.Fatalf("rien à défaire : %v", err)
	}
	// Abandon : dossier de travail supprimé, aucune base touchée.
	fail()
	f.run.Calls, *imports = nil, nil
	if err := f.svc.DiscardLeftover(ctx, "www.a.test"); err != nil {
		t.Fatal(err)
	}
	if names := strings.Join(f.run.Names(), ","); names != "rm" || len(*imports) != 0 {
		t.Fatalf("abandon : %s %q", names, *imports)
	}
	if lo, _ := f.svc.leftover(ctx, "alice"); lo != nil {
		t.Fatal("restauration encore en suspens après l'abandon")
	}
}
