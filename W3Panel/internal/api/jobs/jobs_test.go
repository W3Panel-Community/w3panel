package jobs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"w3panel/internal/sitelock"
	"w3panel/internal/store"
)

func newManager(t *testing.T, max int) (*Manager, context.CancelFunc) {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "api.sq3"), Create: true, BusyTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	m := &Manager{DB: db, Max: max}
	run, cancel := context.WithCancel(ctx)
	if err := m.Start(run); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); m.Wait() })
	return m, cancel
}

func waitStatus(t *testing.T, m *Manager, id, want string) *Job {
	t.Helper()
	// Échéance plutôt qu'un nombre d'essais : une machine chargée ne fait pas échouer l'essai
	// (AX-44).
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		j, err := m.Get(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		if j.Status == want {
			return j
		}
		time.Sleep(10 * time.Millisecond)
	}
	j, _ := m.Get(context.Background(), id)
	t.Fatalf("tâche %s : %s (attendu %s)", id, j.Status, want)
	return nil
}

// lockedBuffer : journal du serveur lu par l'essai pendant que les tâches y écrivent.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// Audit de l'API, API-6 : une tâche arrêtée par une erreur interne (commande système, base,
// panique) rend un message générique avec son identifiant ; le texte de l'erreur, qui peut
// nommer une commande ou un chemin du serveur, ne va qu'au journal du serveur. Une erreur
// métier (*Error) garde son code et son message, écrits pour le client.
func TestInternalErrorIsNotExposed(t *testing.T) {
	m, _ := newManager(t, 2)
	var log lockedBuffer
	m.Log = slog.New(slog.NewTextHandler(&log, nil))
	const secret = "w3panel-root account add : exit status 1 : useradd: /home/secret-site existe"
	plain, _ := m.Submit("site.create", "a.example.test", "k1", "front", func(context.Context, func(string, ...any)) (any, error) {
		return nil, errors.New(secret)
	})
	wrapped, _ := m.Submit("site.create", "b.example.test", "k1", "front", func(context.Context, func(string, ...any)) (any, error) {
		return nil, fmt.Errorf("création : %w", errors.New(secret))
	})
	panicked, _ := m.Submit("site.create", "c.example.test", "k1", "front", func(context.Context, func(string, ...any)) (any, error) {
		panic(secret)
	})
	business, _ := m.Submit("site.create", "d.example.test", "k1", "front", func(context.Context, func(string, ...any)) (any, error) {
		return nil, fmt.Errorf("étape : %w", &Error{Code: "SITE_EXISTS", Message: "le site existe déjà"})
	})
	for _, id := range []string{plain.ID, wrapped.ID, panicked.ID} {
		j := waitStatus(t, m, id, Failed)
		if j.Error == nil || j.Error.Code != "JOB_FAILED" || j.Error.Message != FailedMessage(id) || !strings.Contains(j.Error.Message, id) ||
			strings.Contains(j.Error.Message, "secret") || strings.Contains(j.Error.Message, "w3panel-root") {
			t.Fatalf("%+v", j.Error)
		}
		// Rien de l'erreur non plus dans le journal de la tâche, lisible par le client.
		lines, _ := m.Logs(context.Background(), id)
		for _, l := range lines {
			if strings.Contains(l.Line, "secret") {
				t.Fatalf("erreur interne dans le journal de la tâche : %+v", lines)
			}
		}
		// Le détail est dans le journal du serveur, retrouvable par l'identifiant de la tâche.
		if out := log.String(); !strings.Contains(out, id) || strings.Count(out, "secret-site") < 1 {
			t.Fatalf("journal du serveur sans le détail de %s : %s", id, out)
		}
	}
	if n := strings.Count(log.String(), "secret-site"); n != 3 {
		t.Fatalf("%d lignes de détail au journal du serveur, 3 attendues", n)
	}
	if j := waitStatus(t, m, business.ID, Failed); j.Error.Code != "SITE_EXISTS" || j.Error.Message != "le site existe déjà" {
		t.Fatalf("erreur métier : %+v", j.Error)
	}
}

func TestLifecycle(t *testing.T) {
	m, _ := newManager(t, 2)
	j, err := m.Submit("site.create", "www.example.test", "k1", "front", func(ctx context.Context, logf func(string, ...any)) (any, error) {
		logf("étape %d", 1)
		logf("étape %d", 2)
		return map[string]string{"domainName": "www.example.test"}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if j.Status != Pending || len(j.ID) != 16 {
		t.Fatalf("%+v", j)
	}
	done := waitStatus(t, m, j.ID, Completed)
	if string(done.Result) != `{"domainName":"www.example.test"}` || done.StartedAt == nil || done.FinishedAt == nil || done.KeyName != "front" {
		t.Fatalf("%+v", done)
	}
	logs, _ := m.Logs(context.Background(), j.ID)
	if len(logs) != 2 || logs[1].Line != "étape 2" {
		t.Fatalf("%+v", logs)
	}
	// Échec métier (code conservé) et erreur quelconque.
	f1, _ := m.Submit("a", "x", "k1", "front", func(context.Context, func(string, ...any)) (any, error) {
		return nil, &Error{Code: "SITE_EXISTS", Message: "existe"}
	})
	f2, _ := m.Submit("b", "x", "k1", "front", func(context.Context, func(string, ...any)) (any, error) { panic("boum") })
	if j := waitStatus(t, m, f1.ID, Failed); j.Error.Code != "SITE_EXISTS" {
		t.Fatalf("%+v", j.Error)
	}
	if j := waitStatus(t, m, f2.ID, Failed); j.Error.Code != "JOB_FAILED" || strings.Contains(j.Error.Message, "boum") {
		t.Fatalf("%+v", j.Error)
	}
	// Site tenu par une autre opération : code propre, le client peut relancer (ARC2-043).
	f3, _ := m.Submit("c", "x", "k1", "front", func(context.Context, func(string, ...any)) (any, error) {
		return nil, fmt.Errorf("site : %w", sitelock.ErrBusy)
	})
	if j := waitStatus(t, m, f3.ID, Failed); j.Error.Code != "SITE_BUSY" {
		t.Fatalf("%+v", j.Error)
	}
	if _, err := m.Get(context.Background(), "absent"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if err := m.Cancel(j.ID); !errors.Is(err, ErrFinished) {
		t.Fatal(err)
	}
}

// Même opération sur la même cible : refusée tant que la première tourne ; autre cible : permise.
func TestNoDoubleExecution(t *testing.T) {
	m, _ := newManager(t, 4)
	release := make(chan struct{})
	block := func(ctx context.Context, logf func(string, ...any)) (any, error) {
		select {
		case <-release:
		case <-ctx.Done():
		}
		return nil, nil
	}
	j1, err := m.Submit("site.create", "a.test", "k", "n", block)
	if err != nil {
		t.Fatal(err)
	}
	_, err = m.Submit("site.create", "a.test", "k", "n", block)
	var dup *DuplicateError
	if !errors.As(err, &dup) || dup.ID != j1.ID {
		t.Fatalf("doublon : %v", err)
	}
	if _, err := m.Submit("site.create", "b.test", "k", "n", block); err != nil {
		t.Fatal(err)
	}
	close(release)
	waitStatus(t, m, j1.ID, Completed)
	m.Wait()
	if _, err := m.Submit("site.create", "a.test", "k", "n", block); err != nil {
		t.Fatalf("après la fin : %v", err)
	}
}

func TestCancelAndQueue(t *testing.T) {
	m, _ := newManager(t, 1)
	started := make(chan struct{})
	long := func(ctx context.Context, logf func(string, ...any)) (any, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	j1, _ := m.Submit("x", "1", "k", "n", long)
	<-started
	// Une seule place : la deuxième attend, puis est annulée avant de démarrer.
	j2, _ := m.Submit("x", "2", "k", "n", func(ctx context.Context, logf func(string, ...any)) (any, error) { return nil, nil })
	time.Sleep(50 * time.Millisecond)
	if j, _ := m.Get(context.Background(), j2.ID); j.Status != Pending {
		t.Fatalf("file d'attente : %s", j.Status)
	}
	if err := m.Cancel(j2.ID); err != nil {
		t.Fatal(err)
	}
	if j := waitStatus(t, m, j2.ID, Cancelled); j.StartedAt != nil {
		t.Fatal("tâche annulée démarrée")
	}
	if err := m.Cancel(j1.ID); err != nil {
		t.Fatal(err)
	}
	waitStatus(t, m, j1.ID, Cancelled)
	list, _ := m.List(context.Background(), "k", 10)
	other, _ := m.List(context.Background(), "autre", 10)
	if len(list) != 2 || len(other) != 0 {
		t.Fatalf("%d %d", len(list), len(other))
	}
}

// Redémarrage : les tâches restées en cours deviennent failed/INTERRUPTED.
func TestInterruptedOnRestart(t *testing.T) {
	m, _ := newManager(t, 1)
	m.DB.Exec(`INSERT INTO api_job (id, kind, target, status, key_id, key_name, created_at) VALUES ('old', 'x', 'y', 'running', 'k', 'n', '2026-11-13 10:00:00')`)
	m2 := &Manager{DB: m.DB}
	if err := m2.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	j, _ := m2.Get(context.Background(), "old")
	if j.Status != Failed || j.Error.Code != "INTERRUPTED" {
		t.Fatalf("%+v", j)
	}
}

// TestPurgeFinished : seules les tâches terminées avant la date sont supprimées, avec leurs
// journaux ; une tâche en cours est gardée (audit AM-8).
func TestPurgeFinished(t *testing.T) {
	m, _ := newManager(t, 1)
	old, recent := store.FormatTime(time.Now().AddDate(0, 0, -100)), store.FormatTime(time.Now())
	for _, row := range [][]any{
		{"ancienne", Completed, old, old},
		{"recente", Completed, recent, recent},
		{"en-cours", Running, old, nil},
	} {
		if _, err := m.DB.Exec(`INSERT INTO api_job (id, kind, target, status, key_id, key_name, created_at, finished_at) VALUES (?, 'k', 't', ?, 'k1', 'cle', ?, ?)`, row...); err != nil {
			t.Fatal(err)
		}
		m.DB.Exec(`INSERT INTO api_job_log (job_id, created_at, line) VALUES (?, ?, 'ligne')`, row[0], row[2])
	}
	n, err := PurgeFinished(m.DB, time.Now().AddDate(0, 0, -90))
	if err != nil || n != 1 {
		t.Fatalf("%d %v", n, err)
	}
	var jobsLeft, logsLeft int
	m.DB.QueryRow(`SELECT COUNT(*) FROM api_job`).Scan(&jobsLeft)
	m.DB.QueryRow(`SELECT COUNT(*) FROM api_job_log`).Scan(&logsLeft)
	if jobsLeft != 2 || logsLeft != 2 {
		t.Fatalf("restent %d tâches, %d lignes", jobsLeft, logsLeft)
	}
}

// G-122 : nombre de tâches en attente ou en cours (attente de la mise à jour) ; table absente : 0.
func TestActive(t *testing.T) {
	ctx := context.Background()
	empty, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "vide.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer empty.Close()
	if n, err := Active(ctx, empty); err != nil || n != 0 {
		t.Fatalf("base sans table : %d %v", n, err)
	}
	m, cancel := newManager(t, 1)
	defer cancel()
	for i, status := range []string{Pending, Running, Running, Completed, Failed, Cancelled} {
		if _, err := m.DB.Exec(`INSERT INTO api_job (id, kind, target, status, key_id, key_name, created_at) VALUES (?, 'essai', '', ?, 'k', 'cle', '2026-11-18 00:00:00')`, fmt.Sprint("j", i), status); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := Active(ctx, m.DB); err != nil || n != 3 {
		t.Fatalf("tâches actives : %d %v", n, err)
	}
}

// Étape et progression (audit de l'API, API-13) : annoncées par Report, lisibles pendant la
// tâche ; 100 à la réussite ; gardées telles quelles après un échec ; sans effet hors tâche.
func TestProgress(t *testing.T) {
	m, stop := newManager(t, 2)
	defer stop()
	Report(context.Background(), "hors tâche", 50) // ne fait rien, ne panique pas
	reached, release := make(chan struct{}), make(chan struct{})
	j, err := m.Submit("backup.restore", "a.test", "k1", "clé", func(ctx context.Context, logf func(string, ...any)) (any, error) {
		Report(ctx, "download", 10)
		Report(ctx, "files", 250) // borné à 100
		Report(ctx, "databases", -1)
		close(reached)
		<-release
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	<-reached
	got, _ := m.Get(context.Background(), j.ID)
	if got.Step != "databases" || got.Progress == nil || *got.Progress != 100 {
		t.Fatalf("pendant la tâche : étape %q, avancement %v", got.Step, got.Progress)
	}
	close(release)
	if done := waitStatus(t, m, j.ID, Completed); done.Progress == nil || *done.Progress != 100 || done.Step != "databases" {
		t.Fatalf("fin : %q %v", done.Step, done.Progress)
	}
	// Échec à mi-chemin : l'avancement atteint reste, pas 100.
	f, _ := m.Submit("backup.restore", "b.test", "k1", "clé", func(ctx context.Context, logf func(string, ...any)) (any, error) {
		Report(ctx, "files", 50)
		return nil, &Error{Code: "RESTORE_FAILED", Message: "x"}
	})
	if failed := waitStatus(t, m, f.ID, Failed); failed.Step != "files" || failed.Progress == nil || *failed.Progress != 50 {
		t.Fatalf("échec : %q %v", failed.Step, failed.Progress)
	}
	// Tâche qui n'annonce rien : pas d'étape, 100 à la réussite.
	q, _ := m.Submit("site.create", "c.test", "k1", "clé", func(context.Context, func(string, ...any)) (any, error) { return nil, nil })
	if done := waitStatus(t, m, q.ID, Completed); done.Step != "" || done.Progress == nil || *done.Progress != 100 {
		t.Fatalf("sans annonce : %q %v", done.Step, done.Progress)
	}
}

// Base créée avant l'étape et la progression : Migrate ajoute les colonnes, sans perdre les tâches.
func TestMigrateAddsProgressColumns(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "api.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	old := strings.Replace(Schema, ",\n\tstep TEXT DEFAULT NULL,\n\tprogress INTEGER DEFAULT NULL", "", 1)
	if old == Schema {
		t.Fatal("ancien schéma non reconstruit")
	}
	if _, err := db.Exec(old); err != nil {
		t.Fatal(err)
	}
	db.Exec(`INSERT INTO api_job (id, kind, target, status, key_id, key_name, created_at) VALUES ('j1', 'site.create', 'a.test', 'completed', 'k', 'n', '2026-11-20 10:00:00')`)
	for range 2 { // deux passages : le second ne refait rien
		if err := Migrate(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	m := &Manager{DB: db}
	if j, err := m.Get(ctx, "j1"); err != nil || j.Kind != "site.create" || j.Step != "" || j.Progress != nil {
		t.Fatalf("%+v %v", j, err)
	}
}

// blocker : tâche qui attend release ou l'annulation de son contexte.
func blocker(release <-chan struct{}) Func {
	return func(ctx context.Context, _ func(string, ...any)) (any, error) {
		select {
		case <-release:
			return nil, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// AX-6 (audit du 22 nov. 2026) : ressources partagées ou exclusives entre opérations
// différentes ; libérées à la fin de la tâche.
func TestResourceLocks(t *testing.T) {
	m, _ := newManager(t, 4)
	release := make(chan struct{})
	shared, err := m.SubmitLocked("database.export", "db1", "k", "k", []Lock{Shared("site:a"), Shared("db:db1")}, blocker(release))
	if err != nil {
		t.Fatal(err)
	}
	// Autre tâche partagée du même site : acceptée ; suppression du site (exclusive) : refusée.
	other, err := m.SubmitLocked("certificate.renew", "a", "k", "k", []Lock{Shared("site:a")}, blocker(release))
	if err != nil {
		t.Fatalf("partage refusé : %v", err)
	}
	var dup *DuplicateError
	if _, err := m.SubmitLocked("site.delete", "a", "k", "k", []Lock{Exclusive("site:a")}, blocker(release)); !errors.As(err, &dup) || dup.Resource != "site:a" || (dup.ID != shared.ID && dup.ID != other.ID) {
		t.Fatalf("suppression pendant un export : %v", err)
	}
	// Import (exclusif sur la base) pendant l'export : refusé ; autre base : acceptée.
	if _, err := m.SubmitLocked("database.import", "db1", "k", "k", []Lock{Shared("site:a"), Exclusive("db:db1")}, blocker(release)); !errors.As(err, &dup) || dup.Resource != "db:db1" {
		t.Fatalf("import pendant un export : %v", err)
	}
	if _, err := m.SubmitLocked("database.import", "db2", "k", "k", []Lock{Shared("site:a"), Exclusive("db:db2")}, blocker(release)); err != nil {
		t.Fatalf("autre base : %v", err)
	}
	close(release)
	waitStatus(t, m, shared.ID, Completed)
	waitStatus(t, m, other.ID, Completed)
	m.Wait()
	// Ressources libérées : la suppression passe ; pendant elle, plus rien sur le site.
	hold := make(chan struct{})
	del, err := m.SubmitLocked("site.delete", "a", "k", "k", []Lock{Exclusive("site:a")}, blocker(hold))
	if err != nil {
		t.Fatalf("après libération : %v", err)
	}
	if _, err := m.SubmitLocked("backup.site", "a", "k", "k", []Lock{Shared("site:a")}, blocker(hold)); !errors.As(err, &dup) || dup.ID != del.ID {
		t.Fatalf("sauvegarde pendant la suppression : %v", err)
	}
	close(hold)
	waitStatus(t, m, del.ID, Completed)
}

// AX-9 : une clé n'occupe pas plus de PerKey places ; la tâche d'une autre clé passe devant ;
// au-delà de MaxQueued tâches, Submit refuse.
func TestFairnessAndQueueLimit(t *testing.T) {
	m, _ := newManager(t, 4)
	m.PerKey, m.MaxQueued = 2, 6
	release := make(chan struct{})
	var mine []*Job
	for i := 0; i < 5; i++ {
		j, err := m.Submit("site.backup", fmt.Sprint(i), "gourmande", "gourmande", blocker(release))
		if err != nil {
			t.Fatal(err)
		}
		mine = append(mine, j)
	}
	other, err := m.Submit("site.backup", "x", "autre", "autre", blocker(release))
	if err != nil {
		t.Fatal(err)
	}
	waitStatus(t, m, other.ID, Running)
	countRunning := func() int {
		n := 0
		for _, j := range mine {
			if g, _ := m.Get(context.Background(), j.ID); g.Status == Running {
				n++
			}
		}
		return n
	}
	// Deux tâches de la clé démarrent (échéance : machine chargée), jamais plus.
	for deadline := time.Now().Add(10 * time.Second); countRunning() < 2 && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if n := countRunning(); n != 2 {
		t.Fatalf("%d tâches de la même clé en cours, attendu 2", n)
	}
	if _, err := m.Submit("site.backup", "y", "autre", "autre", blocker(release)); !errors.Is(err, ErrTooManyJobs) {
		t.Fatalf("file pleine : %v", err)
	}
	close(release)
	for _, j := range append(mine, other) {
		waitStatus(t, m, j.ID, Completed)
	}
	if _, err := m.Submit("site.backup", "z", "autre", "autre", func(context.Context, func(string, ...any)) (any, error) { return nil, nil }); err != nil {
		t.Fatalf("file libérée : %v", err)
	}
}

// AX-10 : à l'arrêt, une tâche qui finit dans le délai termine normalement ; une tâche encore
// en cours après le délai est interrompue (failed/INTERRUPTED, pas cancelled), comme celle qui
// attendait sa place ; plus aucune tâche n'est acceptée.
func TestShutdownGrace(t *testing.T) {
	m, _ := newManager(t, 1)
	quick := make(chan struct{})
	never := make(chan struct{})
	j1, _ := m.Submit("a", "1", "k1", "k1", blocker(quick))
	// j2 après le démarrage de j1 : soumises ensemble, j2 pouvait prendre la seule place.
	waitStatus(t, m, j1.ID, Running)
	j2, _ := m.Submit("a", "2", "k2", "k2", blocker(never))
	go func() { time.Sleep(50 * time.Millisecond); close(quick) }()
	start := time.Now()
	m.Shutdown(300 * time.Millisecond)
	if time.Since(start) > 3*time.Second {
		t.Fatal("arrêt trop long")
	}
	if j, _ := m.Get(context.Background(), j1.ID); j.Status != Completed {
		t.Fatalf("tâche finie dans le délai : %s", j.Status)
	}
	j, _ := m.Get(context.Background(), j2.ID)
	if j.Status != Failed || j.Error == nil || j.Error.Code != "INTERRUPTED" {
		t.Fatalf("tâche interrompue par l'arrêt : %s %+v", j.Status, j.Error)
	}
	if _, err := m.Submit("a", "3", "k", "k", blocker(never)); !errors.Is(err, ErrStopping) {
		t.Fatalf("tâche acceptée pendant l'arrêt : %v", err)
	}
}

// AX-28 : une écriture en base refusée à la soumission libère la place réservée.
func TestSubmitReleasesOnInsertError(t *testing.T) {
	m, _ := newManager(t, 1)
	m.MaxQueued = 1
	m.DB.Exec(`DROP TABLE api_job`)
	if _, err := m.SubmitLocked("a", "1", "k", "k", []Lock{Exclusive("site:a")}, blocker(nil)); err == nil {
		t.Fatal("erreur attendue")
	}
	m.mu.Lock()
	queued, active, locks := m.queued, len(m.active), len(m.locks)
	m.mu.Unlock()
	if queued != 0 || active != 0 || locks != 0 {
		t.Fatalf("réservation gardée : file %d, cibles %d, ressources %d", queued, active, locks)
	}
}
