package panel

import (
	"context"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/remotebackup"
	"w3panel/internal/system"
	"w3panel/internal/taskstate"
)

func remoteBackupEnv(t *testing.T) (*env, *system.Fake) {
	t.Helper()
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "")
	e.addSite(t, "a.example.test")
	e.login(t, "admin", "admin123!")
	run := &system.Fake{Responses: map[string]system.FakeResponse{}}
	e.p.RemoteBackup = &remotebackup.Service{DB: e.p.DB, System: run, Now: time.Now, LockFile: filepath.Join(t.TempDir(), "lock")}
	return e, run
}

func TestRemoteBackupPages(t *testing.T) {
	e, run := remoteBackupEnv(t)
	// Aucun fournisseur : choix du fournisseur.
	resp, body := e.get(t, "/admin/remote-backup")
	if resp.StatusCode != 200 || !strings.Contains(body, `<option value="custom-rclone">Custom Rclone Config</option>`) {
		t.Fatalf("%d", resp.StatusCode)
	}
	// Encart (24 nov. 2026) : ce que sauvegarde la page, exports locaux, instantanés de la machine.
	for _, want := range []string{"What does this page back up?", `data-backup-about open`, "Database exports on this server", "Snapshots of the whole machine", `href="/admin/cloud-snapshots"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("encart, absent : %q", want)
		}
	}
	if _, body := e.get(t, "/admin/remote-backup/new/sftp"); !strings.Contains(body, "data-backup-about>") {
		t.Fatal("encart fermé absent de la page d'un fournisseur")
	}
	resp, _ = e.postForm(t, "/admin/remote-backup", url.Values{"admin_remote_backup_storage_provider[_token]": {formToken(t, body, "admin_remote_backup_storage_provider")},
		"admin_remote_backup_storage_provider[storageProvider]": {"amazon-s3"}})
	if resp.Header.Get("Location") != "/admin/remote-backup/new/amazon-s3" {
		t.Fatal(resp.Header.Get("Location"))
	}
	if resp, _ := e.get(t, "/admin/remote-backup/new/ftp"); resp.Header.Get("Location") != "/admin/remote-backup" {
		t.Fatal("fournisseur inconnu accepté")
	}
	if resp, _ := e.get(t, "/admin/remote-backup/edit/amazon-s3"); resp.Header.Get("Location") != "/admin/remote-backup" {
		t.Fatal("modification sans configuration")
	}

	_, body = e.get(t, "/admin/remote-backup/new/amazon-s3")
	for _, want := range []string{`id="admin_remote_backup_amazon_s3_enableRemoteBackup"`, `checked="checked"`, `<option value="2" selected="selected">02:00</option>`,
		`<option value="us-east-1" selected="selected">US East (N. Virginia)</option>`, `value="backups"`, `<option value="7" selected="selected">7</option>`} {
		if !strings.Contains(body, want) {
			t.Fatalf("formulaire : %q absent", want)
		}
	}
	values := func(token string, extra map[string]string) url.Values {
		v := url.Values{"admin_remote_backup_amazon_s3[_token]": {token}}
		base := map[string]string{"enableRemoteBackup": "1", "frequency": "daily", "executionTime": "3", "accessKey": "AKIAIOSFODNN7EXAMPLE", "secretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
			"bucket": "my-bucket", "region": "eu-west-3", "storageDirectory": "backups", "retentionPeriod": "14", "excludes": "/etc/passwd"}
		for k, val := range extra {
			base[k] = val
		}
		for k, val := range base {
			v.Set("admin_remote_backup_amazon_s3["+k+"]", val)
		}
		return v
	}
	resp, out := e.postForm(t, "/admin/remote-backup/new/amazon-s3", values(formToken(t, body, "admin_remote_backup_amazon_s3"), nil))
	if resp.StatusCode != 200 || !strings.Contains(out, "/etc/passwd is not valid.") || len(run.Snapshot()) != 0 {
		t.Fatalf("exclusion hors site acceptée : %d", resp.StatusCode)
	}
	run.Responses["rclone test"] = system.FakeResponse{Err: &system.Error{Name: "rclone test", Code: 1}}
	_, out = e.postForm(t, "/admin/remote-backup/new/amazon-s3", values(formToken(t, out, "admin_remote_backup_amazon_s3"), map[string]string{"excludes": "/home/aexampletest/htdocs/cache"}))
	if !strings.Contains(out, remotebackup.MsgCredentials) {
		t.Fatal("identifiants refusés non signalés")
	}
	delete(run.Responses, "rclone test")
	resp, _ = e.postForm(t, "/admin/remote-backup/new/amazon-s3", values(formToken(t, out, "admin_remote_backup_amazon_s3"), map[string]string{"excludes": "/home/aexampletest/htdocs/cache"}))
	if resp.Header.Get("Location") != "/admin/remote-backup/edit/amazon-s3" || eventCount(e, remotebackup.EventCreate) != 1 {
		t.Fatalf("enregistrement : %q", resp.Header.Get("Location"))
	}
	if resp, _ := e.get(t, "/admin/remote-backup"); resp.Header.Get("Location") != "/admin/remote-backup/edit/amazon-s3" {
		t.Fatal("index sans redirection vers la modification")
	}
	if resp, _ := e.get(t, "/admin/remote-backup/edit/wasabi"); resp.Header.Get("Location") != "/admin/remote-backup" {
		t.Fatal("modification d'un autre fournisseur acceptée")
	}

	// Modification : valeurs réaffichées, secret jamais réaffiché.
	_, body = e.get(t, "/admin/remote-backup/edit/amazon-s3")
	if !strings.Contains(body, "Remote Backup Settings have been saved.") || !strings.Contains(body, `value="AKIAIOSFODNN7EXAMPLE"`) || strings.Contains(body, "wJalrXUtnFEMI") ||
		!strings.Contains(body, "/home/aexampletest/htdocs/cache</textarea>") || !strings.Contains(body, `<option value="14" selected="selected">14</option>`) {
		t.Fatal("page de modification")
	}
	v := url.Values{"admin_remote_backup_amazon_s3_edit[_token]": {formToken(t, body, "admin_remote_backup_amazon_s3_edit")}}
	for k, val := range map[string]string{"frequency": "6", "executionTime": "0", "accessKey": "AKIAIOSFODNN7EXAMPLE", "bucket": "my-bucket", "region": "eu-west-3",
		"storageDirectory": "backups", "retentionPeriod": "3"} {
		v.Set("admin_remote_backup_amazon_s3_edit["+k+"]", val)
	}
	run.Calls = nil
	if resp, _ := e.postForm(t, "/admin/remote-backup/edit/amazon-s3", v); resp.Header.Get("Location") != "/admin/remote-backup/edit/amazon-s3" || eventCount(e, remotebackup.EventEdit) != 1 {
		t.Fatal("modification")
	}
	if !strings.Contains(string(run.Calls[0].Stdin), "secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY") {
		t.Fatal("secret non conservé")
	}
	st, _ := e.p.RemoteBackup.Load(context.Background())
	if st.Enabled || st.Frequency != "6" || st.Retention != 3 {
		t.Fatalf("%+v", st)
	}

	// Lancement manuel et suppression : jetons exigés.
	if resp, _ := e.action(t, "/admin/remote-backup/create", "faux"); resp.StatusCode != 403 {
		t.Fatal("lancement sans jeton")
	}
	_, body = e.get(t, "/admin/remote-backup/edit/amazon-s3")
	createURL, createTok := actionForm(body, "/admin/remote-backup/create")
	delURL, delTok := actionForm(body, "/admin/remote-backup/delete")
	if createURL == "" || delURL == "" {
		t.Fatal("boutons absents")
	}
	// Planification coupée : le bouton lance quand même la sauvegarde, notée au journal (ARC2-074).
	e.p.RemoteBackup.Spawn = func(work func(context.Context)) { work(context.Background()) }
	e.action(t, createURL, createTok)
	if _, done, err := taskstate.Last(context.Background(), e.p.DB, taskstate.RemoteBackup); err != nil || !done || eventCount(e, remotebackup.EventRun) != 1 {
		t.Fatalf("sauvegarde non faite ou non notée : %v %v", done, err)
	}
	if _, body := e.get(t, "/admin/remote-backup/edit/amazon-s3"); !strings.Contains(body, "The backup will be started in the background shortly.") {
		t.Fatal("lancement")
	}
	if resp, _ := e.action(t, "/admin/remote-backup/delete", "faux"); resp.StatusCode != 403 {
		t.Fatal("suppression sans jeton")
	}
	if resp, _ := e.action(t, delURL, delTok); resp.Header.Get("Location") != "/admin/remote-backup" || eventCount(e, remotebackup.EventDelete) != 1 {
		t.Fatal("suppression")
	}
	if st, _ := e.p.RemoteBackup.Load(context.Background()); st != nil {
		t.Fatal("réglages conservés")
	}
}

func TestRemoteBackupProviderForms(t *testing.T) {
	e, _ := remoteBackupEnv(t)
	for provider, fields := range map[string][]string{
		"wasabi":               {"accessKey", "secretAccessKey", "bucket", "region"},
		"digital-ocean-spaces": {"accessKey", "secretAccessKey", "space", "spaceEndpoint"},
		"google-drive":         {"email", "serviceAccount"},
		"dropbox":              {"accessCode"},
		"sftp":                 {"authenticationMethod", "host", "user", "password", "keyFile", "port"},
		"custom-rclone":        {"storageDirectory"},
	} {
		resp, body := e.get(t, "/admin/remote-backup/new/"+provider)
		name := "admin_remote_backup_" + strings.ReplaceAll(provider, "-", "_")
		if resp.StatusCode != 200 {
			t.Fatalf("%s : %d", provider, resp.StatusCode)
		}
		for _, f := range fields {
			if !strings.Contains(body, `id="`+name+`_`+f+`"`) {
				t.Errorf("%s : champ %s absent", provider, f)
			}
		}
	}
	// Dropbox : relais de l'éditeur désactivé, refus explicite.
	_, body := e.get(t, "/admin/remote-backup/new/dropbox")
	v := url.Values{"admin_remote_backup_dropbox[_token]": {formToken(t, body, "admin_remote_backup_dropbox")}}
	for k, val := range map[string]string{"enableRemoteBackup": "1", "frequency": "daily", "executionTime": "2", "accessCode": "abc", "storageDirectory": "backups", "retentionPeriod": "7"} {
		v.Set("admin_remote_backup_dropbox["+k+"]", val)
	}
	if _, out := e.postForm(t, "/admin/remote-backup/new/dropbox", v); !strings.Contains(out, "authorization relay") {
		t.Fatal("Dropbox accepté sans relais")
	}
}
