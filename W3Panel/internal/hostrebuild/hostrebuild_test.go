package hostrebuild

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/remotebackup"
	"w3panel/internal/site"
	"w3panel/internal/sitecreate"
	"w3panel/internal/store"
	"w3panel/internal/system"
	"w3panel/internal/waf"
)

var ctx = context.Background()

// fakeSites : comptes présents ; une reconstruction crée le compte (sauf reprise), puis rend
// l'issue prévue.
type fakeSites struct {
	accounts map[string]bool
	outcome  map[string]error
	calls    []string // « compte » ou « compte+reprise »
	before   func()   // appelée au début de chaque reconstruction (ordre des étapes)
}

func (f *fakeSites) AccountExists(user string) bool { return f.accounts[user] }

func (f *fakeSites) RebuildSite(_ context.Context, s *site.Site, resume bool) error {
	if f.before != nil {
		f.before()
	}
	if resume {
		f.calls = append(f.calls, s.User+"+reprise")
	} else {
		if f.accounts[s.User] {
			return sitecreate.ErrAccountExists
		}
		f.calls = append(f.calls, s.User)
		f.accounts[s.User] = true
	}
	return f.outcome[s.User]
}

type fakeBackup struct {
	sets        []remotebackup.BackupSet
	catalogErr  error
	restored    []string
	fail        map[string]bool // « domaine@date »
	configFiles int
	schedules   int
}

func (f *fakeBackup) RestoreConfigFiles(context.Context) error { f.configFiles++; return nil }
func (f *fakeBackup) Catalogue(context.Context) ([]remotebackup.BackupSet, error) {
	return f.sets, f.catalogErr
}
func (f *fakeBackup) RestoreSchedule(context.Context) error { f.schedules++; return nil }

// Restore efface la clé reçue, comme remotebackup (prepareRestore).
func (f *fakeBackup) Restore(_ context.Context, r remotebackup.RestoreRequest) (remotebackup.RestoreJob, error) {
	f.restored = append(f.restored, r.Domain+"@"+r.Date+"/"+string(r.Identity))
	for i := range r.Identity {
		r.Identity[i] = 0
	}
	if f.fail[r.Domain+"@"+r.Date] {
		return remotebackup.RestoreJob{Status: "failed", Message: "archive illisible"}, nil
	}
	return remotebackup.RestoreJob{Status: "success"}, nil
}

func setup(t *testing.T, sites ...[2]string) (*store.DB, string) {
	t.Helper()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, s := range sites {
		if _, err := db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
			VALUES ('2024-01-01 00:00:00','2024-01-01 00:00:00','static',?,?,?,0,'',0,0)`, s[0], s[0], s[1]); err != nil {
			t.Fatal(err)
		}
	}
	machine := filepath.Join(t.TempDir(), "machine-id")
	if err := os.WriteFile(machine, []byte("machine-a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return db, machine
}

func summary(rep Report) string {
	var got []string
	for _, res := range rep.Sites {
		got = append(got, res.Domain+":"+res.Status+":"+res.Restored+":"+map[bool]string{true: "erreur", false: ""}[res.RestoreErr != nil])
	}
	return strings.Join(got, "|")
}

func journalOf(t *testing.T, db *store.DB) string {
	t.Helper()
	v, err := store.ConfigValue(ctx, db, JournalKey)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func set(date string, users ...string) remotebackup.BackupSet {
	s := remotebackup.BackupSet{Date: date, Time: "03.00"}
	for _, u := range users {
		s.Archives = append(s.Archives, remotebackup.Archive{Date: date, Time: "03.00", User: u})
	}
	return s
}

// LP-AUDIT-181, OPS-03 (G-372) : chaque site de la base, dans l'ordre de création : recréé,
// sauté (compte présent, inconnu du journal) ou en échec ; puis l'archive de chaque site recréé
// est restaurée (rattachée par le nom du compte, de la plus récente à la plus ancienne), avec la
// clé age donnée à chaque restauration ; une archive en échec se replie sur la précédente,
// 3 archives au plus ; sans archive : site laissé vide. Avec des échecs, la sauvegarde distante
// n'est pas replanifiée et le journal reste.
func TestRun(t *testing.T) {
	db, machine := setup(t, [2]string{"a.test", "monsite"}, [2]string{"b.test", "btest"}, [2]string{"c.test", "ctest"},
		[2]string{"d.test", "dtest"}, [2]string{"e.test", "etest"}, [2]string{"f.test", "ftest"})
	sites := &fakeSites{accounts: map[string]bool{"btest": true}, outcome: map[string]error{"ctest": errors.New("vhost : nginx -t refusé")}}
	backup := &fakeBackup{
		fail: map[string]bool{"e.test@2026-11-29": true, "f.test@2026-11-29": true, "f.test@2026-11-28": true, "f.test@2026-11-27": true},
		sets: []remotebackup.BackupSet{
			set("2026-11-29", "etest", "ftest"),
			set("2026-11-28", "monsite", "etest", "ftest"),
			set("2026-11-27", "ftest"),
			set("2026-11-26", "ftest"),
		}}
	r := &Rebuilder{DB: db, Sites: sites, Backup: backup, MachineIDFile: machine}
	rep, err := r.Run(ctx, Options{Restore: true, Identity: []byte("CLE")})
	if err == nil {
		t.Fatal("échecs non rendus")
	}
	want := "a.test:rebuilt:2026-11-28 03.00:|b.test:present::|c.test:failed::|d.test:rebuilt::|e.test:rebuilt:2026-11-28 03.00:|f.test:rebuilt::erreur"
	if got := summary(rep); got != want {
		t.Fatalf("résultats :\n%s\nattendu :\n%s", got, want)
	}
	if got := strings.Join(backup.restored, ","); got != "a.test@2026-11-28/CLE,e.test@2026-11-29/CLE,e.test@2026-11-28/CLE,f.test@2026-11-29/CLE,f.test@2026-11-28/CLE,f.test@2026-11-27/CLE" {
		t.Fatalf("restaurations (clé à chaque essai, 3 archives au plus) : %v", got)
	}
	if e := rep.Sites[4]; len(e.Skipped) != 1 || !strings.Contains(e.Skipped[0], "2026-11-29 03.00") {
		t.Errorf("archive écartée de e.test : %v", e.Skipped)
	}
	if backup.configFiles != 1 || backup.schedules != 0 || rep.Schedule || rep.ScheduleNote == "" {
		t.Errorf("fichiers %d, planification %d %v %q", backup.configFiles, backup.schedules, rep.Schedule, rep.ScheduleNote)
	}
	if j := journalOf(t, db); !strings.Contains(j, `"ctest":{"state":"started"}`) || !strings.Contains(j, `"ftest":{"state":"rebuilt"}`) || strings.Contains(j, "btest") {
		t.Errorf("journal : %s", j)
	}
}

// OPS-03 (G-372) : stockage distant illisible : arrêt avant toute reconstruction, avec un
// message qui dit quoi faire ; rien n'est recréé ni écrit au journal.
func TestRunStopsWhenStorageUnreadable(t *testing.T) {
	db, machine := setup(t, [2]string{"a.test", "atest"})
	sites := &fakeSites{accounts: map[string]bool{}}
	backup := &fakeBackup{catalogErr: errors.New("rclone : couldn't find section in config file")}
	r := &Rebuilder{DB: db, Sites: sites, Backup: backup, MachineIDFile: machine}
	_, err := r.Run(ctx, Options{Restore: true})
	if err == nil || !strings.Contains(err.Error(), "rien n'a été recréé") || !strings.Contains(err.Error(), "--no-restore") {
		t.Fatalf("erreur : %v", err)
	}
	if len(sites.calls) != 0 || journalOf(t, db) != "" || backup.schedules != 0 {
		t.Fatalf("reconstruction lancée : %v, journal %q", sites.calls, journalOf(t, db))
	}
}

// OPS-03 (G-372) : relance après un passage interrompu : le site commencé est repris (compte
// gardé), les sites restaurés ne sont plus touchés ; tout fini : sauvegarde distante
// replanifiée et journal retiré ; une nouvelle relance saute tous les sites.
func TestRunResumes(t *testing.T) {
	db, machine := setup(t, [2]string{"a.test", "atest"}, [2]string{"b.test", "btest"})
	sites := &fakeSites{accounts: map[string]bool{}, outcome: map[string]error{"btest": errors.New("interrompu")}}
	backup := &fakeBackup{sets: []remotebackup.BackupSet{set("2026-11-29", "atest", "btest")}}
	r := &Rebuilder{DB: db, Sites: sites, Backup: backup, MachineIDFile: machine}
	if _, err := r.Run(ctx, Options{Restore: true}); err == nil {
		t.Fatal("échec non rendu")
	}
	delete(sites.outcome, "btest")
	sites.calls, backup.restored = nil, nil
	rep, err := r.Run(ctx, Options{Restore: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := summary(rep); got != "a.test:done:2026-11-29 03.00:|b.test:resumed:2026-11-29 03.00:" {
		t.Fatalf("relance : %s", got)
	}
	if strings.Join(sites.calls, ",") != "btest+reprise" || strings.Join(backup.restored, ",") != "b.test@2026-11-29/" {
		t.Fatalf("relance : reconstructions %v, restaurations %v", sites.calls, backup.restored)
	}
	if !rep.Schedule || backup.schedules != 1 || journalOf(t, db) != "" {
		t.Fatalf("fin : planification %v (%d), journal %q", rep.Schedule, backup.schedules, journalOf(t, db))
	}
	sites.calls, backup.restored = nil, nil
	rep, err = r.Run(ctx, Options{Restore: true})
	if err != nil || summary(rep) != "a.test:present::|b.test:present::" || len(sites.calls)+len(backup.restored) != 0 {
		t.Fatalf("après la fin : %v %s %v %v", err, summary(rep), sites.calls, backup.restored)
	}
}

// OPS-03 (G-372) : --no-restore : sites recréés sans toucher au stockage, pas de
// replanification ; une relance avec restauration ne restaure que (pas de reconstruction).
func TestRunRestoreOnly(t *testing.T) {
	db, machine := setup(t, [2]string{"a.test", "atest"})
	sites := &fakeSites{accounts: map[string]bool{}}
	backup := &fakeBackup{sets: []remotebackup.BackupSet{set("2026-11-29", "atest")}}
	r := &Rebuilder{DB: db, Sites: sites, Backup: backup, MachineIDFile: machine}
	rep, err := r.Run(ctx, Options{})
	if err != nil || summary(rep) != "a.test:rebuilt::" {
		t.Fatalf("--no-restore : %v %s", err, summary(rep))
	}
	if backup.configFiles != 0 || len(backup.restored) != 0 || backup.schedules != 0 || rep.ScheduleNote == "" {
		t.Fatalf("--no-restore : fichiers %d, restaurations %v, planification %d %q", backup.configFiles, backup.restored, backup.schedules, rep.ScheduleNote)
	}
	sites.calls = nil
	rep, err = r.Run(ctx, Options{Restore: true})
	if err != nil || summary(rep) != "a.test:pending:2026-11-29 03.00:" || len(sites.calls) != 0 || !rep.Schedule {
		t.Fatalf("restauration seule : %v %s %v %v", err, summary(rep), sites.calls, rep.Schedule)
	}
}

// OPS-03 (G-372) : journal d'une autre machine (archive système d'un serveur lui-même
// reconstruit) : ignoré, les sites présents sont sautés.
func TestRunIgnoresJournalOfAnotherMachine(t *testing.T) {
	db, machine := setup(t, [2]string{"a.test", "atest"})
	if _, err := db.Exec(`INSERT INTO config ("key", value) VALUES (?, ?)`, JournalKey, `{"machine":"machine-b","sites":{"atest":{"state":"rebuilt"}}}`); err != nil {
		t.Fatal(err)
	}
	sites := &fakeSites{accounts: map[string]bool{"atest": true}}
	backup := &fakeBackup{sets: []remotebackup.BackupSet{set("2026-11-29", "atest")}}
	r := &Rebuilder{DB: db, Sites: sites, Backup: backup, MachineIDFile: machine}
	rep, err := r.Run(ctx, Options{Restore: true})
	if err != nil || summary(rep) != "a.test:present::" || len(backup.restored) != 0 {
		t.Fatalf("%v %s %v", err, summary(rep), backup.restored)
	}
}

// cancelSites : annule le contexte pendant la reconstruction d'un compte (Ctrl-C).
type cancelSites struct {
	*fakeSites
	at     string
	cancel context.CancelFunc
}

func (c *cancelSites) RebuildSite(ctx context.Context, s *site.Site, resume bool) error {
	err := c.fakeSites.RebuildSite(ctx, s, resume)
	if s.User == c.at {
		c.cancel()
		return context.Canceled
	}
	return err
}

// OPS-03 (G-372) : Ctrl-C pendant la reconstruction d'un site : le passage s'arrête (les sites
// suivants ne sont pas touchés) avec un message qui dit de relancer ; le site coupé reste
// « commencé » et la relance le reprend.
func TestRunStopsWhenInterrupted(t *testing.T) {
	db, machine := setup(t, [2]string{"a.test", "atest"}, [2]string{"b.test", "btest"}, [2]string{"c.test", "ctest"})
	base := &fakeSites{accounts: map[string]bool{}}
	cctx, cancel := context.WithCancel(ctx)
	r := &Rebuilder{DB: db, Sites: &cancelSites{fakeSites: base, at: "btest", cancel: cancel}, Backup: &fakeBackup{}, MachineIDFile: machine}
	rep, err := r.Run(cctx, Options{})
	if err == nil || !strings.Contains(err.Error(), "relancer w3panel-rebuild") {
		t.Fatalf("erreur : %v", err)
	}
	if strings.Join(base.calls, ",") != "atest,btest" || summary(rep) != "a.test:rebuilt::|b.test:failed::" {
		t.Fatalf("après l'interruption : %v %s", base.calls, summary(rep))
	}
	if j := journalOf(t, db); !strings.Contains(j, `"btest":{"state":"started"}`) || strings.Contains(j, "ctest") {
		t.Fatalf("journal : %s", j)
	}
	base.calls = nil
	r.Sites = base
	rep, err = r.Run(ctx, Options{})
	if err != nil || summary(rep) != "a.test:pending::|b.test:resumed::|c.test:rebuilt::" || strings.Join(base.calls, ",") != "btest+reprise,ctest" {
		t.Fatalf("relance : %v %s %v", err, summary(rep), base.calls)
	}
}

// Un site supprimé depuis le passage précédent sort du journal : le journal peut finir.
func TestRunForgetsDeletedSites(t *testing.T) {
	db, machine := setup(t, [2]string{"a.test", "atest"})
	if _, err := db.Exec(`INSERT INTO config ("key", value) VALUES (?, ?)`, JournalKey, `{"machine":"machine-a","sites":{"atest":{"state":"rebuilt"},"gone":{"state":"started"}}}`); err != nil {
		t.Fatal(err)
	}
	backup := &fakeBackup{sets: []remotebackup.BackupSet{set("2026-11-29", "atest")}}
	r := &Rebuilder{DB: db, Sites: &fakeSites{accounts: map[string]bool{"atest": true}}, Backup: backup, MachineIDFile: machine}
	rep, err := r.Run(ctx, Options{Restore: true})
	if err != nil || summary(rep) != "a.test:pending:2026-11-29 03.00:" || !rep.Schedule || journalOf(t, db) != "" {
		t.Fatalf("%v %s %v journal %q", err, summary(rep), rep.Schedule, journalOf(t, db))
	}
}

// G-384 (essai de reprise d'adebian vers aubuntu, 4 déc. 2026) : le vhost enregistré d'un site
// analysé par le pare-feu applicatif inclut le fichier du site dans modsecurity/active ; nginx -t
// refusait le vhost, écrit avant ce fichier. Le fichier est maintenant écrit et chargé avant la
// reconstruction du site ; un site sans pare-feu n'y touche pas.
func TestRunAppliesWAFBeforeVhost(t *testing.T) {
	db, machine := setup(t, [2]string{"a.test", "atest"}, [2]string{"b.test", "btest"})
	if _, err := db.Exec(`INSERT INTO w3panel_site_waf (site_id, created_at, updated_at, mode, profile)
		SELECT id, '2026-12-01 00:00:00', '2026-12-01 00:00:00', 'blocking', 'none' FROM site WHERE domain_name = 'a.test'`); err != nil {
		t.Fatal(err)
	}
	fake := &system.Fake{Responses: map[string]system.FakeResponse{
		"pare-feu applicatif : status": {Result: system.Result{Stdout: []byte("loaded nginx=1.26.3 modsecurity=3.0.14 crs=4.30.0\n")}},
	}}
	written := map[string]bool{}
	sites := &fakeSites{accounts: map[string]bool{}}
	sites.before = func() {
		_, ok := system.Written(fake.Calls, system.WAFSiteFile("atest"))
		written[strings.Join(sites.calls, ",")] = ok
	}
	r := &Rebuilder{DB: db, Sites: sites, WAF: &waf.Service{DB: db, Run: fake}, Backup: &fakeBackup{}, MachineIDFile: machine}
	if _, err := r.Run(ctx, Options{}); err != nil {
		t.Fatal(err)
	}
	if !written[""] {
		t.Fatal("fichier du pare-feu de a.test écrit après sa reconstruction")
	}
	// Site d'avant G-358 (fichiers au nom du domaine) : fichier sous le nom du compte, comme tout
	// ce que la reconstruction recrée.
	if _, ok := system.Written(fake.Calls, system.WAFSiteFile("a.test")); ok {
		t.Fatal("fichier du pare-feu au nom du domaine")
	}
	if _, ok := system.Written(fake.Calls, system.WAFSiteFile("btest")); ok {
		t.Fatal("fichier du pare-feu écrit pour un site sans pare-feu")
	}
}
