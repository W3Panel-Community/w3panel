package cronjobs

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"w3panel/internal/site"
	"w3panel/internal/sitelock"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

var ctx = context.Background()

func setup(t *testing.T) (*Service, *system.Fake, *site.Site, *site.Site) {
	t.Helper()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	store.Migrate(ctx, db, time.Now())
	for _, d := range []string{"www.example.com", "other.org"} {
		db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
			VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', ?, ?, ?, 0, 'x', 0, 0)`, d, d+"/public", map[string]string{"www.example.com": "example", "other.org": "other"}[d])
	}
	run := &system.Fake{}
	n := 0
	svc := &Service{DB: db, Run: run, Now: func() time.Time { n++; return time.Date(2026, 1, 1, 0, 0, n, 0, time.UTC) }}
	a, _ := site.Repo{DB: db}.ByDomain(ctx, "www.example.com")
	b, _ := site.Repo{DB: db}.ByDomain(ctx, "other.org")
	return svc, run, a, b
}

func lastWrite(run *system.Fake, path string) string {
	w, _ := system.Written(run.Snapshot(), path)
	return string(w.Content)
}

func TestValidate(t *testing.T) {
	ok := Job{Minute: "*/5", Hour: "1,13", Day: "*", Month: "1-6", Weekday: "1-5", Command: "/usr/bin/php8.3 /home/example/htdocs/cron.php"}
	if v := Validate(ok); len(v) > 0 {
		t.Fatal(v)
	}
	bad := Job{Minute: "61", Hour: "24", Day: "0", Month: "*1", Weekday: "8", Command: "sudo -u root rm"}
	want := Violations{"minute": {"This value is not valid."}, "hour": {"This value is not valid."}, "day": {"This value is not valid."},
		"month": {"This value is not valid."}, "weekday": {"This value is not valid."}, "command": {"This value is not valid."}}
	if v := Validate(bad); !reflect.DeepEqual(v, want) {
		t.Fatalf("%v", v)
	}
	for _, c := range []string{"", "echo a\rb", "x\ny"} {
		if v := Validate(Job{Minute: "*", Hour: "*", Day: "*", Month: "*", Weekday: "*", Command: c}); len(v["command"]) == 0 {
			t.Errorf("%q accepté", c)
		}
	}
	if got := CleanCommand(` php \n script.php\r `); got != "php  script.php" {
		t.Fatalf("%q", got)
	}
}

func TestDefaultCommand(t *testing.T) {
	s := &site.Site{Type: site.TypePHP, User: "example", RootDirectory: "www.example.com/public/"}
	if got := DefaultCommand(s, "8.3"); got != "/usr/bin/php8.3 /home/example/htdocs/www.example.com/public/script.php" {
		t.Fatal(got)
	}
	s.Type = site.TypeNodejs
	// Lancé par bash : un site converti n'a pas le bit d'exécution hors des zones (G-262).
	if got := DefaultCommand(s, ""); got != "/bin/bash /home/example/htdocs/www.example.com/public/script.sh" {
		t.Fatal(got)
	}
}

func TestCronLifecycle(t *testing.T) {
	svc, run, s, other := setup(t)
	j1, v, err := svc.Add(ctx, s, Job{Minute: "0", Hour: "4", Day: "*", Month: "*", Weekday: "*", Command: "/home/example/a.sh"})
	if err != nil || len(v) > 0 {
		t.Fatal(v, err)
	}
	j2, _, _ := svc.Add(ctx, s, Job{Minute: "*/5", Hour: "*", Day: "*", Month: "*", Weekday: "*", Command: "/home/example/b.sh"})
	want := "MAILTO=\"\"\n*/5 * * * * example /home/example/b.sh\n0 4 * * * example /home/example/a.sh\n"
	if got := lastWrite(run, "/etc/cron.d/example"); got != want {
		t.Fatalf("%q", got)
	}
	for _, c := range run.Snapshot() {
		// AE-7, lot 3 : plus d'install en root, le fichier cron passe par w3panel-root.
		if c.Program == system.ProgInstall || c.Program == system.ProgMv {
			t.Fatalf("fichier cron écrit sans w3panel-root : %+v", c)
		}
	}
	if _, _, err := svc.Update(ctx, other, Job{ID: j1.ID, Minute: "1", Hour: "*", Day: "*", Month: "*", Weekday: "*", Command: "x"}); !errors.Is(err, ErrNotFound) {
		t.Fatal("modification depuis un autre site")
	}
	j1.Minute = "30"
	if _, v, err := svc.Update(ctx, s, j1); err != nil || len(v) > 0 {
		t.Fatal(v, err)
	}
	if got := lastWrite(run, "/etc/cron.d/example"); got != "MAILTO=\"\"\n*/5 * * * * example /home/example/b.sh\n30 4 * * * example /home/example/a.sh\n" {
		t.Fatalf("%q", got)
	}
	if _, err := svc.Delete(ctx, other, j2.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("suppression depuis un autre site")
	}
	if d, err := svc.Delete(ctx, s, j2.ID); err != nil || d.Command != "/home/example/b.sh" {
		t.Fatal(err)
	}
	// Écriture refusée (ARCH-3) : le fichier est écrit après la validation ; la tâche reste
	// enregistrée, l'erreur le dit, et la passe de nuit réécrira le fichier (TestSync).
	run.Responses = map[string]system.FakeResponse{"écriture de example": {Err: errors.New("disque plein")}}
	if _, _, err := svc.Add(ctx, s, Job{Minute: "*", Hour: "*", Day: "*", Month: "*", Weekday: "*", Command: "/x"}); !errors.Is(err, ErrFileNotWritten) || !strings.Contains(err.Error(), "disque plein") {
		t.Fatalf("erreur attendue : %v", err)
	}
	jobs, _ := listJobs(ctx, svc.DB, s.ID)
	if len(jobs) != 2 || jobs[0].Command != "/x" {
		t.Fatalf("%+v", jobs)
	}
}

// ARCH-3 : l'écriture root se fait hors de la transaction ; pendant qu'elle dure, un autre
// processus peut écrire dans la base.
func TestFileWrittenAfterCommit(t *testing.T) {
	svc, run, s, _ := setup(t)
	other, err := store.Open(ctx, store.Options{Path: svc.DB.Path, BusyTimeout: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	var during error
	run.OnRun = func(system.Cmd) {
		if _, err := other.ExecContext(ctx, `INSERT INTO notification (created_at, updated_at, hash, severity, subject, message, is_read) VALUES ('2026-01-01 00:00:00', '2026-01-01 00:00:00', 'h', 1, 's', 'm', 0)`); err != nil && during == nil {
			during = err
		}
	}
	if _, _, err := svc.Add(ctx, s, Job{Minute: "0", Hour: "4", Day: "*", Month: "*", Weekday: "*", Command: "/home/example/a.sh"}); err != nil {
		t.Fatal(err)
	}
	if during != nil {
		t.Fatalf("base verrouillée pendant l'écriture du fichier cron : %v", during)
	}
}

// ARCH-3 : passe de nuit cron:files:sync. Fichier différent de la base : réécrit ; identique :
// rien ; site sans tâche ni fichier : rien ; site sans tâche avec un fichier : vidé.
func TestSync(t *testing.T) {
	svc, run, a, b := setup(t)
	files := map[string]string{}
	ReadFile = func(p string) ([]byte, error) {
		c, ok := files[p]
		if !ok {
			return nil, fs.ErrNotExist
		}
		return []byte(c), nil
	}
	t.Cleanup(func() { ReadFile = os.ReadFile })
	if _, _, err := svc.Add(ctx, a, Job{Minute: "0", Hour: "4", Day: "*", Month: "*", Weekday: "*", Command: "/home/example/a.sh"}); err != nil {
		t.Fatal(err)
	}
	want := lastWrite(run, CronDir+"/example")
	files[CronDir+"/example"] = "MAILTO=\"\"\n" // fichier resté à l'état d'avant
	run.Calls = nil
	rep, err := svc.Sync(ctx)
	if err != nil || len(rep.Written) != 1 || rep.Written[0] != "example" || len(rep.Failed) != 0 || lastWrite(run, CronDir+"/example") != want {
		t.Fatalf("%+v %v", rep, err)
	}
	files[CronDir+"/example"] = want
	run.Calls = nil
	if rep, err := svc.Sync(ctx); err != nil || len(rep.Written) != 0 || len(run.Calls) != 0 {
		t.Fatalf("fichiers à jour : %+v %v, %d appels", rep, err, len(run.Calls))
	}
	files[CronDir+"/other"] = "MAILTO=\"\"\n* * * * * other /old\n" // tâche retirée de la base
	rep, err = svc.Sync(ctx)
	if err != nil || len(rep.Written) != 1 || rep.Written[0] != "other" || lastWrite(run, CronDir+"/other") != "MAILTO=\"\"\n" {
		t.Fatalf("%+v %v", rep, err)
	}
	_ = b
}

// LP-AUDIT-181 : fichier cron du site réécrit depuis la base (reconstruction) ; site sans tâche :
// rien n'est écrit.
func TestRewrite(t *testing.T) {
	svc, run, a, b := setup(t)
	if _, v, err := svc.Add(ctx, a, Job{Minute: "5", Hour: "*", Day: "*", Month: "*", Weekday: "*", Command: "php /home/example/cron.php"}); err != nil || len(v) != 0 {
		t.Fatalf("%v %v", v, err)
	}
	run.Calls = nil
	if err := svc.Rewrite(ctx, a); err != nil {
		t.Fatal(err)
	}
	if got := lastWrite(run, CronDir+"/example"); !strings.Contains(got, "5 * * * * example php /home/example/cron.php") {
		t.Fatalf("fichier cron : %q", got)
	}
	run.Calls = nil
	if err := svc.Rewrite(ctx, b); err != nil || len(run.Calls) != 0 {
		t.Fatalf("site sans tâche : %v %d", err, len(run.Calls))
	}
}

// OPS-07 (G-376) : une tâche ajoutée à un site supprimé entre-temps (attente de son verrou) est
// refusée sans écrire /etc/cron.d/<compte>, qui réservait le nom du compte pour toujours.
func TestAddToDeletedSiteWritesNothing(t *testing.T) {
	svc, run, s, _ := setup(t)
	svc.DB.Exec(`DELETE FROM site WHERE id = ?`, s.ID)
	if _, _, err := svc.Add(ctx, s, Job{Minute: "0", Hour: "4", Day: "*", Month: "*", Weekday: "*", Command: "/home/example/a.sh"}); !errors.Is(err, sitelock.ErrGone) {
		t.Fatalf("site supprimé : %v", err)
	}
	if _, ok := system.Written(run.Snapshot(), "/etc/cron.d/example"); ok {
		t.Fatal("fichier cron écrit pour un site supprimé")
	}
}
