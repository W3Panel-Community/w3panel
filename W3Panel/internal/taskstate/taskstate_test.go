package taskstate

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/notify"
	"w3panel/internal/store"
)

var ctx = context.Background()

func open(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	return db
}

// G-267 (LP-AUDIT-016) : premier contrôle, les tâches jamais vues commencent à être suivies sans
// alerte ; une tâche réussie dans les 2 jours ne donne rien ; au-delà, une notification par
// tâche (pas répétée tant qu'elle n'est pas lue) ; la sauvegarde distante n'est suivie que si
// elle est activée.
func TestCheck(t *testing.T) {
	db := open(t)
	now := time.Date(2026, 11, 26, 7, 0, 0, 0, time.UTC)
	if stale, err := Check(ctx, db, now); err != nil || len(stale) != 0 {
		t.Fatalf("premier contrôle : %v %v", stale, err)
	}
	Succeeded(ctx, db, DatabaseDumps, now.Add(-time.Hour))
	Succeeded(ctx, db, PanelDBBackup, now.Add(-72*time.Hour))
	later := now.Add(49 * time.Hour)
	stale, err := Check(ctx, db, later)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, s := range stale {
		names = append(names, s.Task.Name)
	}
	// database_dumps réussie 50 h avant : en retard aussi ; les tâches jamais réussies depuis
	// le premier contrôle (49 h) aussi.
	if strings.Join(names, ",") != "database_dumps,panel_db_backup,certificates_renew,web_access_pass,ftps_users_sync" {
		t.Fatalf("en retard : %v", names)
	}
	list, _ := notify.List(ctx, db)
	if len(list) != 5 || list[0].Severity != notify.SeverityWarning {
		t.Fatalf("notifications : %+v", list)
	}
	if _, err := Check(ctx, db, later.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if list, _ := notify.List(ctx, db); len(list) != 5 {
		t.Fatalf("notifications répétées : %d", len(list))
	}
	// Sauvegarde distante activée : suivie à son tour.
	db.Exec(`INSERT INTO config ("key", value) VALUES ('remote_backup_enabled', '1'), ('remote_backup_storage_provider', 'sftp')`)
	Check(ctx, db, later)
	if stale, _ := Check(ctx, db, later.Add(49*time.Hour)); len(stale) == 0 || stale[0].Task.Name != RemoteBackup {
		t.Fatalf("sauvegarde distante non suivie : %+v", stale)
	}
	if last, ok, _ := Last(ctx, db, DatabaseDumps); !ok || !last.Equal(now.Add(-time.Hour)) {
		t.Fatalf("dernière réussite : %v %v", last, ok)
	}
}

// LP-AUDIT-205 : ni sauvegarde distante ni instantanés automatiques : avertissement ; G-411 :
// pas répété avant l'intervalle de rappel (6 h), rappelé au-delà (le lendemain), lu ou non ;
// l'un ou l'autre activé : rien, et « Resolved ».
func TestCheckOffServer(t *testing.T) {
	db := open(t)
	now := time.Date(2026, 11, 29, 7, 0, 0, 0, time.UTC)
	keys := []string{"hetzner_automatic_snapshots", "aws_automatic_images"}
	count := func() int {
		var n int
		db.QueryRow(`SELECT COUNT(*) FROM notification WHERE subject = ?`, NoOffServerSubject).Scan(&n)
		return n
	}
	if none, err := CheckOffServer(ctx, db, now, keys); err != nil || !none || count() != 1 {
		t.Fatalf("rien hors du serveur : %v %v %d", none, err, count())
	}
	CheckOffServer(ctx, db, now.Add(time.Hour), keys)
	if count() != 1 {
		t.Errorf("avertissement répété avant l'intervalle : %d", count())
	}
	db.Exec(`UPDATE notification SET is_read = 1`)
	CheckOffServer(ctx, db, now.Add(24*time.Hour), keys)
	if count() != 2 {
		t.Errorf("pas de rappel le lendemain : %d", count())
	}
	db.Exec(`INSERT INTO config ("key", value) VALUES ('aws_automatic_images', '1')`)
	if none, err := CheckOffServer(ctx, db, now.Add(48*time.Hour), keys); err != nil || none {
		t.Errorf("instantanés automatiques ignorés : %v %v", none, err)
	}
	var resolved int
	db.QueryRow(`SELECT COUNT(*) FROM notification WHERE subject = ?`, "Resolved: "+NoOffServerSubject).Scan(&resolved)
	if resolved != 1 {
		t.Errorf("pas de Resolved : %d", resolved)
	}
	db.Exec(`DELETE FROM config WHERE "key" = 'aws_automatic_images'`)
	db.Exec(`INSERT INTO config ("key", value) VALUES ('remote_backup_enabled', '1'), ('remote_backup_storage_provider', 'amazon-s3')`)
	if none, err := CheckOffServer(ctx, db, now, keys); err != nil || none {
		t.Errorf("sauvegarde distante ignorée : %v %v", none, err)
	}
	// Archive système suivie à part, seulement avec la sauvegarde distante activée.
	found := false
	for _, tk := range Tasks {
		if tk.Name == SystemBackup {
			found = tk.Applies != nil && tk.Applies(ctx, db)
		}
	}
	if !found {
		t.Error("archive système non suivie")
	}
}
