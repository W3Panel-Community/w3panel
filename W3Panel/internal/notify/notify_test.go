package notify

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"w3panel/internal/store"
)

var ctx = context.Background()

func newDB(t *testing.T) *store.DB {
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

// subjects : sujets des notifications, dans l'ordre de création.
func subjects(t *testing.T, db *store.DB) []string {
	t.Helper()
	rows, err := db.Query(`SELECT subject FROM notification ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		rows.Scan(&s)
		out = append(out, s)
	}
	return out
}

func markAllRead(t *testing.T, db *store.DB) {
	t.Helper()
	if _, err := db.Exec(`UPDATE notification SET is_read = 1`); err != nil {
		t.Fatal(err)
	}
}

// Contrat (G-411, ARC-30) : un événement n'est pas notifié deux fois dans l'intervalle de
// rappel, lu ou non ; au-delà, il l'est de nouveau, lu ou non. Avant, une notification non lue
// étouffait toutes les suivantes, et la lire en relançait une au passage suivant.
func TestAddEventWindow(t *testing.T) {
	db := newDB(t)
	t0 := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	if ok, err := Add(ctx, db, SeverityCritical, "Backup failed", "x", t0); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if ok, _ := Add(ctx, db, SeverityCritical, "Backup failed", "x", t0.Add(time.Hour)); ok {
		t.Fatal("doublon dans la fenêtre")
	}
	markAllRead(t, db)
	if ok, _ := Add(ctx, db, SeverityCritical, "Backup failed", "x", t0.Add(2*time.Hour)); ok {
		t.Fatal("lue : doublon dans la fenêtre")
	}
	// Non lue, mais hors de la fenêtre (6 h par défaut) : notifiée.
	if ok, _ := Add(ctx, db, SeverityCritical, "Backup failed", "x", t0.Add(6*time.Hour+time.Second)); !ok {
		t.Fatal("hors de la fenêtre : étouffée")
	}
	// Intervalle réglé à 1 h.
	if err := SetRepeatHours(ctx, db, 1); err != nil {
		t.Fatal(err)
	}
	if ok, _ := Add(ctx, db, SeverityCritical, "Backup failed", "x", t0.Add(7*time.Hour+time.Minute)); !ok {
		t.Fatal("intervalle d'1 h ignoré")
	}
	for _, bad := range []int{0, MaxRepeatHours + 1} {
		if SetRepeatHours(ctx, db, bad) == nil {
			t.Errorf("%d h accepté", bad)
		}
	}
	db.Exec(`UPDATE config SET value = 'n' WHERE "key" = ?`, RepeatKey)
	if RepeatHours(ctx, db) != DefaultRepeat {
		t.Fatal("valeur illisible : défaut attendu")
	}
}

// Contrat : AddTransition ajoute toujours ; AddResolved lie le retour à la dernière
// notification du sujet d'origine ; AddLocal marque la ligne locale.
func TestAddTransitionResolvedLocal(t *testing.T) {
	db := newDB(t)
	t0 := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	AddTransition(ctx, db, SeverityCritical, "Site down: a.test", "x", t0)
	if ok, _ := AddTransition(ctx, db, SeverityCritical, "Site down: a.test", "y", t0.Add(time.Minute)); !ok {
		t.Fatal("transition étouffée")
	}
	if ok, _ := AddResolved(ctx, db, "Site back up: a.test", "z", "Site down: a.test", t0.Add(2*time.Minute)); !ok {
		t.Fatal("retour non ajouté")
	}
	var resolves, sev int64
	db.QueryRow(`SELECT resolves, severity FROM notification WHERE subject = 'Site back up: a.test'`).Scan(&resolves, &sev)
	var last int64
	db.QueryRow(`SELECT MAX(id) FROM notification WHERE subject = 'Site down: a.test'`).Scan(&last)
	if resolves != last || sev != SeverityInfo {
		t.Fatalf("resolves=%d (attendu %d), gravité %d", resolves, last, sev)
	}
	// Sans origine : simple Info, resolves NULL.
	AddResolved(ctx, db, "Resolved: inconnu", "z", "inconnu", t0)
	var n int
	db.QueryRow(`SELECT COUNT(*) FROM notification WHERE subject = 'Resolved: inconnu' AND resolves IS NULL`).Scan(&n)
	if n != 1 {
		t.Fatal("retour sans origine")
	}
	AddLocal(ctx, db, SeverityWarning, "Alert delivery failed (e-mail)", "x", t0)
	if ok, _ := AddLocal(ctx, db, SeverityWarning, "Alert delivery failed (e-mail)", "x", t0.Add(time.Hour)); ok {
		t.Fatal("locale : fenêtre ignorée")
	}
	db.QueryRow(`SELECT COUNT(*) FROM notification WHERE local_only = 1`).Scan(&n)
	if n != 1 {
		t.Fatal("ligne locale absente")
	}
	// Origine purgée : resolves mis à NULL (pas d'erreur de clé étrangère).
	if _, err := db.Exec(`DELETE FROM notification WHERE subject = 'Site down: a.test'`); err != nil {
		t.Fatal(err)
	}
}

// Contrat (G-411) : un problème qui dure est notifié à son apparition, rappelé après
// l'intervalle (lu ou non), fermé par « Resolved » après closeAfter passages sans lui ; revenu
// après sa fermeture, il est notifié tout de suite ; un passage ne ferme que sa source.
func TestSyncConditions(t *testing.T) {
	db := newDB(t)
	t0 := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	step := 5 * time.Minute
	mariadb := Condition{Severity: SeverityCritical, Subject: "Service not running: mariadb", Message: "down"}
	other := Condition{Severity: SeverityWarning, Subject: "Some task is late"}
	if _, err := Sync(ctx, db, "tasks", []Condition{other}, 1, t0); err != nil {
		t.Fatal(err)
	}
	rep, err := Sync(ctx, db, "monitor", []Condition{mariadb, mariadb}, 2, t0)
	if err != nil || len(rep.Opened) != 1 {
		t.Fatal(rep, err)
	}
	// Toujours là, lue : rien de nouveau avant l'intervalle (avant G-411 : une nouvelle à
	// chaque passage après lecture).
	markAllRead(t, db)
	for i := 1; i <= 3; i++ {
		if rep, _ := Sync(ctx, db, "monitor", []Condition{mariadb}, 2, t0.Add(time.Duration(i)*step)); len(rep.Opened)+len(rep.Reminded) != 0 {
			t.Fatal("notifiée de nouveau avant l'intervalle", rep)
		}
	}
	// Rappel après 6 h.
	if rep, _ := Sync(ctx, db, "monitor", []Condition{mariadb}, 2, t0.Add(6*time.Hour)); len(rep.Reminded) != 1 {
		t.Fatal("pas de rappel", rep)
	}
	tr := t0.Add(6*time.Hour + step)
	// Absent un passage : pas encore fermé (service qui redémarre en boucle).
	if rep, _ := Sync(ctx, db, "monitor", nil, 2, tr); len(rep.Resolved) != 0 {
		t.Fatal("fermé après un seul passage", rep)
	}
	// Revenu au passage suivant : compteur remis à zéro, pas de nouvelle alerte.
	if rep, _ := Sync(ctx, db, "monitor", []Condition{mariadb}, 2, tr.Add(step)); len(rep.Opened)+len(rep.Resolved) != 0 {
		t.Fatal(rep)
	}
	Sync(ctx, db, "monitor", nil, 2, tr.Add(2*step))
	rep, _ = Sync(ctx, db, "monitor", nil, 2, tr.Add(3*step))
	if len(rep.Resolved) != 1 {
		t.Fatal("non fermé", rep)
	}
	// Le retour est lié au rappel, la dernière notification du problème.
	var resolves, reminder int64
	db.QueryRow(`SELECT resolves FROM notification WHERE subject = ?`, ResolvedPrefix+mariadb.Subject).Scan(&resolves)
	db.QueryRow(`SELECT MAX(id) FROM notification WHERE subject = ?`, mariadb.Subject).Scan(&reminder)
	if resolves != reminder {
		t.Fatalf("resolves %d, rappel %d", resolves, reminder)
	}
	// Deuxième panne alors que la première n'est pas lue : nouvelle alerte tout de suite.
	db.Exec(`UPDATE notification SET is_read = 0`)
	if rep, _ := Sync(ctx, db, "monitor", []Condition{mariadb}, 2, tr.Add(4*step)); len(rep.Opened) != 1 {
		t.Fatal("deuxième panne étouffée", rep)
	}
	// La source « tasks » n'a pas été fermée par les passages de « monitor ».
	var n int
	db.QueryRow(`SELECT COUNT(*) FROM alert_condition WHERE source = 'tasks'`).Scan(&n)
	if n != 1 {
		t.Fatal("problème d'une autre source fermé")
	}
	want := []string{"Some task is late", "Service not running: mariadb", "Service not running: mariadb", "Resolved: Service not running: mariadb", "Service not running: mariadb"}
	if got := subjects(t, db); len(got) != len(want) {
		t.Fatalf("%q", got)
	} else {
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("%q", got)
			}
		}
	}
}

// Contrat : même clé, sujet changé (disque « low » puis « critical ») : notifié tout de suite,
// sans « Resolved » entre les deux ; le retour porte le dernier sujet.
func TestSyncSubjectChangeKeepsCondition(t *testing.T) {
	db := newDB(t)
	t0 := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	low := Condition{Key: "disk:/", Severity: SeverityWarning, Subject: "Disk space low on /"}
	crit := Condition{Key: "disk:/", Severity: SeverityCritical, Subject: "Disk space critical on /"}
	Sync(ctx, db, "monitor", []Condition{low}, 1, t0)
	rep, _ := Sync(ctx, db, "monitor", []Condition{crit}, 1, t0.Add(time.Minute))
	if len(rep.Opened) != 1 || len(rep.Resolved) != 0 {
		t.Fatal(rep)
	}
	rep, _ = Sync(ctx, db, "monitor", nil, 1, t0.Add(2*time.Minute))
	if len(rep.Resolved) != 1 || rep.Resolved[0] != crit.Subject {
		t.Fatal(rep)
	}
}
