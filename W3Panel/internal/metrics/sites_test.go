package metrics

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// statLine construit une ligne /proc/<pid>/stat avec utime, stime et starttime donnés.
func statLine(comm string, utime, stime, start int) string {
	f := make([]string, 50)
	for i := range f {
		f[i] = "0"
	}
	f[0] = "S" // champ 3
	f[11] = itoa(utime)
	f[12] = itoa(stime)
	f[19] = itoa(start)
	return "42 (" + comm + ") " + strings.Join(f, " ") + "\n"
}

// itoa : entier en texte.
func itoa(n int) string { return strconv.Itoa(n) }

// Contrat : le nom du programme peut contenir espaces et parenthèses ; les champs sont
// comptés après la dernière parenthèse.
func TestParseProcessStat(t *testing.T) {
	start, ticks, err := ParseProcessStat([]byte(statLine("php-fpm: pool (x) y", 7, 3, 12345)))
	if err != nil || start != 12345 || ticks != 10 {
		t.Fatal(start, ticks, err)
	}
	for _, bad := range []string{"", "42 php 1 2 3", "42 (x) S 1 2", "42 (x) " + strings.Repeat("a ", 30)} {
		if _, _, err := ParseProcessStat([]byte(bad)); err == nil {
			t.Errorf("%q accepté", bad)
		}
	}
}

func TestParseProcessStatus(t *testing.T) {
	uid, rss, err := ParseProcessStatus([]byte("Name:\tphp\nUid:\t1001\t0\t0\t0\nVmRSS:\t   2048 kB\n"))
	// UID réel (premier champ), pas l'UID effectif.
	if err != nil || uid != 1001 || rss != 2048*1024 {
		t.Fatal(uid, rss, err)
	}
	// Fil du noyau : pas de VmRSS.
	if uid, rss, err := ParseProcessStatus([]byte("Name:\tkthreadd\nUid:\t0\t0\t0\t0\n")); err != nil || uid != 0 || rss != 0 {
		t.Fatal(uid, rss, err)
	}
	for _, bad := range []string{"Name:\tx\n", "Uid:\tx\t0\n", "Uid:\t1\nVmRSS:\tx kB\n", "Uid:\t1\nVmRSS:\t5 MB\n"} {
		if _, _, err := ParseProcessStatus([]byte(bad)); err == nil {
			t.Errorf("%q accepté", bad)
		}
	}
}

// writeProc écrit un faux processus dans root.
func writeProc(t *testing.T, root, pid, stat, status string) {
	t.Helper()
	dir := filepath.Join(root, pid)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if stat != "" {
		os.WriteFile(filepath.Join(dir, "stat"), []byte(stat), 0o644)
	}
	if status != "" {
		os.WriteFile(filepath.Join(dir, "status"), []byte(status), 0o644)
	}
}

// Contrat : seuls les dossiers numériques sont lus ; un processus illisible ou incomplet
// est ignoré sans faire échouer le relevé ; aucun lien n'est suivi.
func TestProcProcessesReadsFakeTree(t *testing.T) {
	root := t.TempDir()
	writeProc(t, root, "1", statLine("systemd", 100, 50, 1), "Uid:\t0\t0\t0\t0\nVmRSS:\t10 kB\n")
	writeProc(t, root, "200", statLine("php-fpm: pool www", 30, 20, 900), "Uid:\t1001\t1001\t1001\t1001\nVmRSS:\t4 kB\n")
	writeProc(t, root, "201", statLine("bash", 1, 1, 950), "")             // status absent : ignoré
	writeProc(t, root, "202", "garbage", "Uid:\t1001\t1001\t1001\t1001\n") // stat illisible : ignoré
	writeProc(t, root, "net", "", "")                                      // non numérique
	// Lien « self » vers un processus : non numérique, jamais suivi.
	os.Symlink(filepath.Join(root, "200"), filepath.Join(root, "self"))
	// Lien numérique cassé : ignoré.
	os.Symlink(filepath.Join(root, "absent"), filepath.Join(root, "300"))
	procs, err := Proc{Root: root}.Processes()
	if err != nil {
		t.Fatal(err)
	}
	if len(procs) != 2 {
		t.Fatalf("%+v", procs)
	}
	want := map[int]ProcessStat{
		1:   {PID: 1, UID: 0, StartTime: 1, Ticks: 150, RSSBytes: 10240},
		200: {PID: 200, UID: 1001, StartTime: 900, Ticks: 50, RSSBytes: 4096},
	}
	for _, p := range procs {
		if want[p.PID] != p {
			t.Errorf("%+v", p)
		}
	}
	if _, err := (Proc{Root: filepath.Join(root, "absent")}).Processes(); err == nil {
		t.Error("/proc absent accepté")
	}
}

// fakeProcs : relevés de processus programmés, un par appel.
type fakeProcs struct {
	snaps [][]ProcessStat
	calls int
}

// Processes renvoie le relevé suivant, ou une erreur quand il n'y en a plus.
func (f *fakeProcs) Processes() ([]ProcessStat, error) {
	i := f.calls
	f.calls++
	if i >= len(f.snaps) {
		return nil, errors.New("plus de relevé")
	}
	return f.snaps[i], nil
}

// Contrat : le CPU d'un site est la somme des écarts utime+stime de ses processus (PID et
// date de démarrage), rapportée au temps écoulé de tous les processeurs ; un processus
// nouveau compte en entier ; un PID réutilisé n'est pas soustrait de l'ancien ; les
// processus des autres comptes ne comptent pas ; la mémoire est la somme des RSS.
func TestSiteCollectorCPUAndMemory(t *testing.T) {
	src := &fakeSource{cpu: []CPUTimes{{User: 1000}, {User: 1300, Idle: 300}, {User: 1300, Idle: 300}}}
	procs := &fakeProcs{snaps: [][]ProcessStat{
		{
			{PID: 1, UID: 0, StartTime: 1, Ticks: 500, RSSBytes: 1 << 20},
			{PID: 100, UID: 1001, StartTime: 5, Ticks: 50, RSSBytes: 100},
			{PID: 200, UID: 1002, StartTime: 7, Ticks: 400, RSSBytes: 300},
		},
		{
			{PID: 1, UID: 0, StartTime: 1, Ticks: 600, RSSBytes: 1 << 20},
			{PID: 100, UID: 1001, StartTime: 5, Ticks: 110, RSSBytes: 100}, // +60
			{PID: 101, UID: 1001, StartTime: 80, Ticks: 30, RSSBytes: 50},  // nouveau : 30
			{PID: 200, UID: 1002, StartTime: 90, Ticks: 6, RSSBytes: 70},   // PID réutilisé : 6
		},
		{},
	}}
	c := &SiteCollector{Src: src, Procs: procs}
	accounts := []SiteAccount{{SiteID: 1, User: "a", UID: 1001}, {SiteID: 2, User: "b", UID: 1002}, {SiteID: 3, User: "c", UID: 1003}}
	c.Prime()
	got := c.Collect(accounts)
	if len(got) != 3 {
		t.Fatalf("%+v", got)
	}
	// Temps écoulé : 600 tops. Site 1 : 90/600 = 15 % ; site 2 : 6/600 = 1 %.
	for i, w := range []struct {
		cpu float64
		mem int64
	}{{15, 150}, {1, 70}, {0, 0}} {
		if got[i].CPU == nil || *got[i].CPU != w.cpu || got[i].Memory != w.mem || got[i].SiteID != accounts[i].SiteID {
			t.Errorf("site %d : %+v (cpu %v)", i+1, got[i], deref(got[i].CPU))
		}
	}
	// Total du processeur inchangé : aucun intervalle, pas de CPU.
	if got := c.Collect(accounts); len(got) != 3 || got[0].CPU != nil {
		t.Fatalf("%+v", got)
	}
	// Processus illisibles : aucune mesure de site.
	if got := c.Collect(accounts); got != nil {
		t.Fatalf("%+v", got)
	}
}

// deref : valeur d'un réel facultatif (−1 si absent), pour les messages.
func deref(p *float64) float64 {
	if p == nil {
		return -1
	}
	return *p
}

// Contrat : sans relevé initial, pas de CPU (seulement la mémoire) ; part bornée à 100 %.
func TestSiteCollectorFirstSampleAndCap(t *testing.T) {
	src := &fakeSource{cpu: []CPUTimes{{User: 10}, {User: 20}}}
	procs := &fakeProcs{snaps: [][]ProcessStat{
		{{PID: 5, UID: 1001, StartTime: 1, Ticks: 0, RSSBytes: 8}},
		{{PID: 5, UID: 1001, StartTime: 1, Ticks: 50, RSSBytes: 8}},
	}}
	c := &SiteCollector{Src: src, Procs: procs}
	acc := []SiteAccount{{SiteID: 1, UID: 1001}}
	if got := c.Collect(acc); len(got) != 1 || got[0].CPU != nil || got[0].Memory != 8 {
		t.Fatalf("%+v", got)
	}
	// 50 tops pour 10 écoulés (relevé incohérent) : 100 %.
	if got := c.Collect(acc); got[0].CPU == nil || *got[0].CPU != 100 {
		t.Fatalf("%+v", got)
	}
	if got := c.Collect(nil); got != nil {
		t.Fatal("aucun compte : aucune mesure")
	}
}

// Contrat : un compte inconnu ou d'UID système n'est jamais mesuré.
func TestSiteAccountsSkipsSystemAndUnknownUsers(t *testing.T) {
	db := testDB(t)
	for _, u := range []string{"web1", "ghost", "rooty"} {
		if _, err := db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
			VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', ?, 'public', ?, 0, '', 0, 0)`, u+".test", u); err != nil {
			t.Fatal(err)
		}
	}
	c := &SiteCollector{LookupUID: func(name string) (uint32, error) {
		switch name {
		case "web1":
			return 1001, nil
		case "rooty":
			return 0, nil
		}
		return 0, errors.New("inconnu")
	}}
	acc, err := c.Accounts(context.Background(), db)
	if err != nil || len(acc) != 1 || acc[0].User != "web1" || acc[0].UID != 1001 || acc[0].SiteID != 1 {
		t.Fatalf("%+v %v", acc, err)
	}
}

// Contrat : le démon écrit les mesures des sites dans la même minute que celles du serveur ;
// un site supprimé entre-temps est ignoré sans perdre la minute ; les lignes partent avec le
// site (clé étrangère).
func TestDaemonWritesSiteMetrics(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	if ok, err := SiteTablesPresent(ctx, db); !ok || err != nil {
		t.Fatal("tables de la migration 0008 absentes", err)
	}
	for _, u := range []string{"web1", "web2"} {
		db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
			VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', ?, 'public', ?, 0, '', 0, 0)`, u+".test", u)
	}
	src := newSource()
	procs := &fakeProcs{snaps: [][]ProcessStat{
		{{PID: 10, UID: 1001, StartTime: 1, Ticks: 0, RSSBytes: 4096}},
		{{PID: 10, UID: 1001, StartTime: 1, Ticks: 25, RSSBytes: 8192}, {PID: 11, UID: 1002, StartTime: 2, Ticks: 0, RSSBytes: 1024}},
	}}
	sites := &SiteCollector{Src: &fakeSource{cpu: []CPUTimes{{User: 0}, {User: 50, Idle: 50}}}, Procs: procs,
		LookupUID: func(n string) (uint32, error) { return map[string]uint32{"web1": 1001, "web2": 1002}[n], nil }}
	now := time.Date(2026, 11, 13, 10, 0, 30, 0, time.UTC)
	d := &Daemon{DB: db, Collector: &Collector{Src: src}, Sites: sites, Now: func() time.Time { return now }}
	d.Prime()
	// Site 2 supprimé après la lecture des comptes, avant l'écriture.
	s := d.Collector.Collect(now)
	acc, _ := sites.Accounts(ctx, db)
	s.Sites = sites.Collect(acc)
	db.Exec(`DELETE FROM site WHERE user = 'web2'`)
	if err := Write(ctx, db, s); err != nil {
		t.Fatal(err)
	}
	var cpu float64
	var mem, n int64
	if err := db.QueryRow(`SELECT value FROM w3panel_site_cpu WHERE site_id = 1 AND created_at = '2026-11-13 10:00:00'`).Scan(&cpu); err != nil || cpu != 25 {
		t.Fatal(cpu, err)
	}
	db.QueryRow(`SELECT value FROM w3panel_site_memory WHERE site_id = 1`).Scan(&mem)
	db.QueryRow(`SELECT COUNT(*) FROM w3panel_site_memory`).Scan(&n)
	if mem != 8192 || n != 1 {
		t.Fatal(mem, n)
	}
	db.QueryRow(`SELECT COUNT(*) FROM instance_memory`).Scan(&n)
	if n != 1 {
		t.Fatal("mesure du serveur perdue")
	}
	db.Exec(`DELETE FROM site WHERE user = 'web1'`)
	db.QueryRow(`SELECT (SELECT COUNT(*) FROM w3panel_site_cpu) + (SELECT COUNT(*) FROM w3panel_site_memory)`).Scan(&n)
	if n != 0 {
		t.Fatalf("%d mesures d'un site supprimé", n)
	}
}
