package remotebackup

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"w3panel/internal/system"
)

// API des sauvegardes (G-154, docs/doc_api.md) : sauvegarde d'un seul site, archives
// d'un site, téléchargement, suppression, restauration dans l'appel.

func TestBackupSite(t *testing.T) {
	f := setup(t)
	if _, err := f.svc.BackupSite(ctx, "www.a.test"); !errors.Is(err, ErrNotConfigured) {
		t.Fatal(err)
	}
	s3Configured(t, f)
	var dbUsers []string
	f.svc.SiteDBBackup = func(_ context.Context, user string) error { dbUsers = append(dbUsers, user); return nil }
	got, err := f.svc.BackupSite(ctx, "www.a.test")
	if err != nil || got.Date != "2026-11-13" || got.Time != "04.15" || got.User != "alice" || got.DatabasesError != "" || got.Encrypted {
		t.Fatalf("%+v %v", got, err)
	}
	// Bases du seul site, puis son archive ; ni sauvegarde de toutes les bases, ni rotation.
	if strings.Join(dbUsers, ",") != "alice" || f.dbOK != 0 {
		t.Fatalf("bases : %v, db:backup complet %d", dbUsers, f.dbOK)
	}
	names := strings.Join(f.run.Names(), ",")
	if strings.Contains(names, "rclone ls") || strings.Contains(names, "rclone purge") || strings.Count(names, "sauvegarde distante de ") != 1 {
		t.Fatalf("commandes : %s", names)
	}
	if c := lastCall(f.run, "sauvegarde distante de www.a.test"); c.Args[3] != "my-bucket/backups/2026-11-13/04.15/home/alice/" {
		t.Fatalf("%+v", c)
	}

	// Refus avant toute commande : site inconnu, site exclu, sauvegarde désactivée, verrou pris.
	f.run.Calls = nil
	if _, err := f.svc.BackupSite(ctx, "nope.test"); !errors.Is(err, ErrSiteNotFound) {
		t.Fatal(err)
	}
	if _, err := f.svc.BackupSite(ctx, "b.test"); !errors.Is(err, ErrSiteExcluded) {
		t.Fatal(err)
	}
	unlock, err := f.svc.lock()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.BackupSite(ctx, "www.a.test"); !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
	unlock()
	if len(f.run.Snapshot()) != 0 || len(dbUsers) != 1 {
		t.Fatalf("commandes lancées malgré le refus : %v", f.run.Names())
	}
	f.db.Exec(`UPDATE config SET value = '0' WHERE "key" = 'remote_backup_enabled'`)
	if _, err := f.svc.BackupSite(ctx, "www.a.test"); !errors.Is(err, ErrDisabled) {
		t.Fatal(err)
	}
	f.db.Exec(`UPDATE config SET value = '1' WHERE "key" = 'remote_backup_enabled'`)

	// Bases en échec : archive envoyée quand même, échec rendu et alerte ; envoi en échec : erreur et alerte.
	f.svc.SiteDBBackup = func(context.Context, string) error { return errors.New("dump de shop : code 2") }
	if got, err := f.svc.BackupSite(ctx, "www.a.test"); err != nil || !strings.Contains(got.DatabasesError, "shop") {
		t.Fatalf("%+v %v", got, err)
	}
	f.run.Responses["sauvegarde distante de www.a.test"] = system.FakeResponse{Err: &system.Error{Name: "rclone", Code: 1}}
	if _, err := f.svc.BackupSite(ctx, "www.a.test"); err == nil {
		t.Fatal("échec de l'envoi non rendu")
	}
	var alerts int
	f.db.QueryRow(`SELECT COUNT(*) FROM notification WHERE subject LIKE 'Remote Backup%www.a.test'`).Scan(&alerts)
	if alerts != 2 {
		t.Fatalf("%d alertes", alerts)
	}
}

func TestSiteArchivesDownloadDelete(t *testing.T) {
	f := setup(t)
	s3Configured(t, f)
	list, err := f.svc.SiteArchives(ctx, "www.a.test")
	if err != nil || len(list) != 3 || list[0].Date != "2026-11-14" || list[2].Date != "2026-11-13" {
		t.Fatalf("%+v %v", list, err)
	}
	for _, a := range list {
		if a.User != "alice" {
			t.Fatalf("archive d'un autre site : %+v", a)
		}
	}
	if _, err := f.svc.SiteArchives(ctx, "nope.test"); !errors.Is(err, ErrSiteNotFound) {
		t.Fatal(err)
	}

	// Téléchargement : archive telle quelle (la chiffrée, écrite en dernier), en flux.
	si, a, err := f.svc.FindArchive(ctx, "www.a.test", "2026-11-14", "04.15")
	if err != nil {
		t.Fatal(err)
	}
	f.run.Responses["rclone download"] = system.FakeResponse{Result: system.Result{Stdout: []byte("ARCHIVE")}}
	var out bytes.Buffer
	if err := f.svc.Download(ctx, si, a, &out); err != nil || out.String() != "ARCHIVE" {
		t.Fatalf("%q %v", out.String(), err)
	}
	if c := lastCall(f.run, "rclone download"); strings.Join(c.Args, " ") != "download alice my-bucket/backups/2026-11-14/04.15/home/alice/backup.tar.age -" || c.As != system.AsRoot {
		t.Fatalf("%+v", c)
	}

	// Suppression : les deux formes de la même sauvegarde ; verrou pris ; archive absente.
	unlock, _ := f.svc.lock()
	if _, err := f.svc.DeleteArchives(ctx, "www.a.test", "2026-11-14", "04.15"); !errors.Is(err, ErrRestoreBusy) {
		t.Fatal(err)
	}
	unlock()
	f.run.Calls = nil
	deleted, err := f.svc.DeleteArchives(ctx, "www.a.test", "2026-11-14", "04.15")
	if err != nil || len(deleted) != 2 {
		t.Fatalf("%+v %v", deleted, err)
	}
	var paths []string
	for _, c := range f.run.Snapshot() {
		if c.Name == "rclone delete" {
			paths = append(paths, c.Args[2])
		}
	}
	if strings.Join(paths, ",") != "my-bucket/backups/2026-11-14/04.15/home/alice/backup.tar,my-bucket/backups/2026-11-14/04.15/home/alice/backup.tar.age" {
		t.Fatalf("supprimées : %v", paths)
	}
	if _, err := f.svc.DeleteArchives(ctx, "www.a.test", "2026-11-12", "04.15"); !errors.Is(err, ErrArchiveNotFound) {
		t.Fatal(err)
	}
	if _, err := f.svc.DeleteArchives(ctx, "nope.test", "2026-11-14", "04.15"); !errors.Is(err, ErrSiteNotFound) {
		t.Fatal(err)
	}
}

// Restore : même restauration que celle du panneau, rendue à sa fin, verrou libéré ensuite.
func TestRestoreInCall(t *testing.T) {
	f, imports := restoreFixture(t)
	f.run.Responses["rclone fetch"] = system.FakeResponse{Result: system.Result{Stdout: []byte(`{"entries":1,"dumps":["backups/databases/shop/2026-11-13/shop_1.sql.gz"]}`)}}
	f.run.Responses["restore-files swap"] = system.FakeResponse{Result: system.Result{Stdout: []byte(`{"replaced":["htdocs"],"kept":[]}`)}}
	job, err := f.svc.Restore(ctx, RestoreRequest{Domain: "www.a.test", Date: "2026-11-13", Time: "04.15"})
	if err != nil || job.Status != "success" || job.Step != "cleanup" || len(*imports) != 2 { // copie de sûreté (G-374), puis import
		t.Fatalf("%+v %v %v", job, err, *imports)
	}
	if st, _ := f.svc.RestoreStatus(ctx); st.Status != "success" {
		t.Fatalf("état du panneau : %+v", st)
	}
	unlock, err := f.svc.lock()
	if err != nil {
		t.Fatalf("verrou gardé : %v", err)
	}
	unlock()
	if _, err := f.svc.Restore(ctx, RestoreRequest{Domain: "www.a.test", Date: "2026-11-14", Time: "04.15"}); !errors.Is(err, ErrIdentityRequired) {
		t.Fatal(err)
	}
}
