package panel

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"w3panel/internal/remotebackup"
	"w3panel/internal/system"
	"w3panel/internal/taskstate"
)

const (
	panelTestIdentity  = "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"
	panelTestRecipient = "age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"
)

// configureS3 enregistre une sauvegarde S3 (chiffrée si recipient) directement en base.
func configureS3(t *testing.T, e *env, recipient string) {
	t.Helper()
	for k, v := range map[string]string{"storage_provider": "amazon-s3", "enabled": "1", "frequency": "daily", "execution_time": "2", "retention_period": "7",
		"bucket": "my-bucket", "region": "eu-west-3", "access_key": "AKIA", "secret_access_key": "s3cret", "storage_directory": "backups", "age_recipient": recipient} {
		if _, err := e.p.DB.Exec(`INSERT INTO config ("key", value) VALUES (?, ?)`, "remote_backup_"+k, v); err != nil {
			t.Fatal(err)
		}
	}
}

// tokenAttr : valeur d'un attribut data-token de la page.
func tokenAttr(t *testing.T, body string) string {
	t.Helper()
	m := regexp.MustCompile(`data-host-key data-url="/admin/remote-backup/host-key" data-token="([^"]+)"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatal("jeton de la clé SFTP absent")
	}
	return m[1]
}

// SFTP : champ et bouton de la clé du serveur, lecture des clés (JSON, jeton exigé), épinglage
// à l'enregistrement ; champ du chiffrement sur tous les formulaires.
func TestRemoteBackupSFTPHostKeyAndAge(t *testing.T) {
	e, run := remoteBackupEnv(t)
	pub := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, 32)).Public()
	k, _ := ssh.NewPublicKey(pub)
	key := "ssh-ed25519 " + base64.StdEncoding.EncodeToString(k.Marshal())

	_, body := e.get(t, "/admin/remote-backup/new/sftp")
	for _, want := range []string{`id="admin_remote_backup_sftp_hostKey"`, `data-host-input="admin_remote_backup_sftp_host"`, `data-host-key-fetch`, `id="admin_remote_backup_sftp_ageRecipient"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("formulaire SFTP : %q absent", want)
		}
	}
	if _, b := e.get(t, "/admin/remote-backup/new/wasabi"); !strings.Contains(b, `id="admin_remote_backup_wasabi_ageRecipient"`) || strings.Contains(b, "hostKey") {
		t.Fatal("formulaire Wasabi")
	}
	tok := tokenAttr(t, body)
	if resp := e.post(t, "/admin/remote-backup/host-key", url.Values{"_token": {"faux"}, "host": {"backup.example.test"}, "port": {"22"}}); resp.StatusCode != 403 {
		t.Fatalf("jeton faux : %d", resp.StatusCode)
	}
	if len(run.Snapshot()) != 0 {
		t.Fatal("ssh-keyscan lancé sans jeton")
	}
	run.Responses["rclone hostkey"] = system.FakeResponse{Result: system.Result{Stdout: []byte("backup.example.test " + key + "\n")}}
	resp, out := e.postForm(t, "/admin/remote-backup/host-key", url.Values{"_token": {tok}, "host": {"backup.example.test"}, "port": {"2222"}})
	var data struct {
		OK           bool
		Keys         string
		Fingerprints []string
	}
	if err := json.Unmarshal([]byte(out), &data); err != nil || resp.StatusCode != 200 || !data.OK || data.Keys != key || len(data.Fingerprints) != 1 || !strings.HasPrefix(data.Fingerprints[0], "ssh-ed25519 SHA256:") {
		t.Fatalf("%d %s", resp.StatusCode, out)
	}
	if c := run.Snapshot()[0]; strings.Join(c.Args, " ") != "hostkey backup.example.test 2222" {
		t.Fatalf("%+v", c)
	}
	run.Responses["rclone hostkey"] = system.FakeResponse{Result: system.Result{}}
	if resp, out := e.postForm(t, "/admin/remote-backup/host-key", url.Values{"_token": {tok}, "host": {"backup.example.test"}, "port": {"22"}}); resp.StatusCode != 502 || !strings.Contains(out, "did not present") {
		t.Fatalf("aucune clé : %d %s", resp.StatusCode, out)
	}

	// Enregistrement sans clé : refus expliqué ; avec la clé : known_hosts écrit, empreinte affichée.
	v := url.Values{"admin_remote_backup_sftp[_token]": {formToken(t, body, "admin_remote_backup_sftp")}}
	for k, val := range map[string]string{"enableRemoteBackup": "1", "frequency": "daily", "executionTime": "3", "authenticationMethod": "password", "host": "backup.example.test",
		"user": "backup", "password": "pw", "port": "2222", "storageDirectory": "home/backup/b", "retentionPeriod": "7"} {
		v.Set("admin_remote_backup_sftp["+k+"]", val)
	}
	_, out = e.postForm(t, "/admin/remote-backup/new/sftp", v)
	if !strings.Contains(out, remotebackup.MsgHostKey) {
		t.Fatal("clé absente acceptée")
	}
	run.Calls = nil
	v.Set("admin_remote_backup_sftp[_token]", formToken(t, out, "admin_remote_backup_sftp"))
	v.Set("admin_remote_backup_sftp[hostKey]", key)
	run.Responses["rclone obscure"] = system.FakeResponse{Result: system.Result{Stdout: []byte("OBSCURED\n")}}
	if resp, _ := e.postForm(t, "/admin/remote-backup/new/sftp", v); resp.Header.Get("Location") != "/admin/remote-backup/edit/sftp" {
		t.Fatalf("enregistrement : %d", resp.StatusCode)
	}
	if known, ok := system.Written(run.Snapshot(), remotebackup.KnownHostsFile); !ok || string(known.Content) != "[backup.example.test]:2222 "+key+"\n" {
		t.Fatalf("known_hosts : %q", known.Content)
	}
	_, body = e.get(t, "/admin/remote-backup/edit/sftp")
	if !strings.Contains(body, key+"</textarea>") || !strings.Contains(body, "<li>ssh-ed25519 SHA256:") || !strings.Contains(body, `href="/admin/remote-backup/backups"`) {
		t.Fatal("page de modification SFTP")
	}
}

func TestRemoteBackupBackupsPageAndRestore(t *testing.T) {
	e, run := remoteBackupEnv(t)
	if resp, _ := e.get(t, "/admin/remote-backup/backups"); resp.Header.Get("Location") != "/admin/remote-backup" {
		t.Fatal("page des sauvegardes sans configuration")
	}
	configureS3(t, e, panelTestRecipient)
	e.p.RemoteBackup.ImportDump = func(context.Context, string, int64, string, string) error { return nil }
	run.Responses["rclone catalog"] = system.FakeResponse{Result: system.Result{Stdout: []byte(`[{"Path":"2026-11-14/02.00/home/aexampletest/backup.tar.age","Size":2048},{"Path":"2026-11-14/02.00/home/gone/backup.tar","Size":10}]`)}}
	_, body := e.get(t, "/admin/remote-backup/backups")
	// LP-AUDIT-205 : dernières réussites affichées (jamais, puis la date enregistrée).
	if !strings.Contains(body, "data-backup-last") || !strings.Contains(body, "Last complete backup") || strings.Count(body, ">Never<") != 2 {
		t.Errorf("dernières réussites : %s", body)
	}
	taskstate.Succeeded(context.Background(), e.p.DB, taskstate.RemoteBackup, time.Date(2026, 11, 29, 3, 0, 0, 0, time.UTC))
	if _, b := e.get(t, "/admin/remote-backup/backups"); !strings.Contains(b, "2026-11-29 03:00 UTC") {
		t.Errorf("dernière sauvegarde complète non affichée")
	}
	if !strings.Contains(body, `data-fetch-html="/admin/remote-backup/backups/load"`) || !strings.Contains(body, "New backups are encrypted with age.") || strings.Contains(body, "data-job-running") {
		t.Fatal("page des sauvegardes")
	}
	var load map[string]string
	if err := json.Unmarshal([]byte(e.xhr(t, "/admin/remote-backup/backups/load")), &load); err != nil {
		t.Fatal(err)
	}
	list := load["backupsHtml"]
	restoreURL := "/admin/remote-backup/restore?date=2026-11-14&amp;domain=a.example.test&amp;time=02.00"
	if !strings.Contains(list, "a.example.test") || !strings.Contains(list, "2.0 KiB") || !strings.Contains(list, "gone (site deleted)") || !strings.Contains(list, restoreURL) || strings.Count(list, ">Restore<") != 1 {
		t.Fatalf("catalogue : %s %v", list, load)
	}
	run.Responses["rclone catalog"] = system.FakeResponse{Err: &system.Error{Name: "rclone catalog", Code: 1, Stderr: "bucket not found"}}
	if out := e.xhr(t, "/admin/remote-backup/backups/load"); !strings.Contains(out, "errorMessage") || !strings.Contains(out, "bucket not found") {
		t.Fatalf("erreur du catalogue : %s", out)
	}
	run.Responses["rclone catalog"] = system.FakeResponse{Result: system.Result{Stdout: []byte(`[{"Path":"2026-11-14/02.00/home/aexampletest/backup.tar.age","Size":2048}]`)}}

	// Formulaire : domaine à retaper, clé privée exigée pour une archive chiffrée.
	path := "/admin/remote-backup/restore?date=2026-11-14&time=02.00&domain=a.example.test"
	_, body = e.get(t, path)
	if !strings.Contains(body, `id="admin_remote_backup_restore_identity"`) || !strings.Contains(body, ".ssh, logs, tmp, backups, .wpanel-cache, .varnish-cache") {
		t.Fatal("formulaire de restauration")
	}
	if resp, _ := e.get(t, "/admin/remote-backup/restore?date=2026-11-15&time=02.00&domain=a.example.test"); resp.Header.Get("Location") != "/admin/remote-backup/backups" {
		t.Fatal("sauvegarde inexistante acceptée")
	}
	post := func(confirm, identity string) (int, string, string) {
		_, page := e.get(t, path)
		v := url.Values{"admin_remote_backup_restore[_token]": {formToken(t, page, "admin_remote_backup_restore")},
			"admin_remote_backup_restore[confirmDomain]": {confirm}, "admin_remote_backup_restore[identity]": {identity}}
		resp, out := e.postForm(t, path, v)
		return resp.StatusCode, resp.Header.Get("Location"), out
	}
	if _, _, out := post("b.example.test", panelTestIdentity); !strings.Contains(out, MsgRestoreConfirm) || strings.Contains(out, panelTestIdentity) {
		t.Fatal("confirmation erronée acceptée, ou clé réaffichée")
	}
	if _, _, out := post("a.example.test", "nope"); !strings.Contains(out, remotebackup.ErrIdentityRequired.Error()) {
		t.Fatal("clé absente acceptée")
	}
	for _, c := range run.Snapshot() {
		if c.Name == "rclone fetch" {
			t.Fatal("restauration lancée avant confirmation")
		}
	}
	run.Responses["rclone fetch"] = system.FakeResponse{Result: system.Result{Stdout: []byte(`{"entries":3,"vhost":"server { listen 443; }"}`)}}
	run.Responses["restore-files swap"] = system.FakeResponse{Result: system.Result{Stdout: []byte(`{"replaced":["htdocs"],"kept":[".ssh"]}`)}}
	if _, loc, _ := post("a.example.test", "# public key: "+panelTestRecipient+"\n"+panelTestIdentity); loc != "/admin/remote-backup/backups" {
		t.Fatalf("lancement : %q", loc)
	}
	if eventCount(e, remotebackup.EventRestore) != 1 {
		t.Fatal("événement d'audit absent")
	}
	var data string
	e.p.DB.QueryRow(`SELECT event_data FROM event WHERE event_name = ?`, remotebackup.EventRestore).Scan(&data)
	if !strings.Contains(data, "a.example.test") || strings.Contains(data, "AGE-SECRET") {
		t.Fatalf("données d'audit : %s", data)
	}
	// Attente de la fin (état relu comme la page).
	deadline := time.Now().Add(10 * time.Second)
	for {
		out := e.xhr(t, "/admin/remote-backup/restore/status")
		if strings.Contains(out, `"running":false`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("restauration non terminée : %s", out)
		}
		time.Sleep(20 * time.Millisecond)
	}
	_, body = e.get(t, "/admin/remote-backup/backups")
	if !strings.Contains(body, "completed") || !strings.Contains(body, "server { listen 443; }") || !strings.Contains(body, "htdocs") {
		t.Fatal("compte rendu de la restauration")
	}
	for _, c := range run.Snapshot() {
		if strings.Contains(strings.Join(c.Args, " "), "AGE-SECRET") {
			t.Fatalf("clé en argument : %+v", c)
		}
		if c.Name == "rclone fetch" && (strings.Join(c.Args, " ") != "fetch aexampletest my-bucket/backups/2026-11-14/02.00/home/aexampletest/backup.tar.age - age" || bytes.Contains(c.Stdin, []byte("AGE-SECRET"))) {
			t.Fatalf("fetch : %+v (clé non effacée après usage ?)", c.Args)
		}
	}
}
