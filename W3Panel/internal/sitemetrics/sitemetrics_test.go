package sitemetrics

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"w3panel/internal/dashboard"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

var ctx = context.Background()

// testDB ouvre une base migrée avec deux sites (web1 : id 1, web2 : id 2).
func testDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"web1", "web2"} {
		if _, err := db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
			VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', ?, 'public', ?, 0, '', 0, 0)`, u+".example.test", u); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

func TestParseDu(t *testing.T) {
	if n, err := ParseDu([]byte("123456\t/home/web1\n"), "/home/web1"); err != nil || n != 123456 {
		t.Fatal(n, err)
	}
	for _, bad := range []string{"", "x\t/home/web1\n", "-1\t/home/web1\n", "1\t/home/web2\n", "1 /home/web1\n", "1\t/home/web1/a\n2\t/home/web1\n"} {
		if _, err := ParseDu([]byte(bad), "/home/web1"); err == nil {
			t.Errorf("%q accepté", bad)
		}
	}
}

// Contrat : du est lancé sous l'identité du site (jamais root), sans suivre les liens (-P),
// sur un seul système de fichiers (-x), en octets alloués ; un site en échec n'arrête pas
// les autres ; rien n'est écrit pour lui.
func TestDiskCollectorRunsDuAsSiteUser(t *testing.T) {
	db := testDB(t)
	fake := &system.Fake{Responses: map[string]system.FakeResponse{
		"du web1": {Result: system.Result{Stdout: []byte("5368709120\t/home/web1\n")}},
		"du web2": {Err: errors.New("délai dépassé")},
	}}
	now := time.Date(2026, 11, 14, 3, 40, 0, 0, time.UTC)
	c := &DiskCollector{DB: db, Run: fake, Now: func() time.Time { return now }}
	rep, err := c.Collect(ctx)
	if err != nil || rep.Measured != 1 || !slices.Equal(rep.Failed, []string{"web2"}) {
		t.Fatalf("%+v %v", rep, err)
	}
	calls := fake.Snapshot()
	if len(calls) != 2 {
		t.Fatalf("%d commandes", len(calls))
	}
	for i, u := range []string{"web1", "web2"} {
		c := calls[i]
		if c.As != u || c.Program != system.ProgDu || !slices.Equal(c.Args, []string{"-s", "-x", "-P", "-B1", "--", "/home/" + u}) || !slices.Contains(c.OKCodes, 1) || c.Timeout <= 0 {
			t.Errorf("%+v", c)
		}
	}
	var v int64
	var at time.Time
	var n int
	db.QueryRow(`SELECT value, created_at FROM w3panel_site_disk_usage WHERE site_id = 1`).Scan(&v, &at)
	db.QueryRow(`SELECT COUNT(*) FROM w3panel_site_disk_usage`).Scan(&n)
	if v != 5<<30 || !at.Equal(now) || n != 1 {
		t.Fatal(v, at, n)
	}
	// Compte refusé par le catalogue (compte système) : jamais lancé.
	if _, err := system.SiteDiskUsage("root"); err == nil {
		t.Error("du sous root accepté")
	}
	if _, err := system.SiteDiskUsage("../x"); err == nil {
		t.Error("compte invalide accepté")
	}
}

// Contrat : même rétention que les tables instance_* (24 h), sauf la dernière mesure du
// disque de chaque site, gardée quel que soit son âge.
func TestCleanKeepsLatestDiskMeasure(t *testing.T) {
	db := testDB(t)
	for _, q := range []string{
		`INSERT INTO w3panel_site_cpu (site_id, created_at, value) VALUES (1, '2026-11-12 11:00:00', 1), (1, '2026-11-13 13:00:00', 2)`,
		`INSERT INTO w3panel_site_memory (site_id, created_at, value) VALUES (1, '2026-11-12 11:00:00', 1), (2, '2026-11-13 13:00:00', 2)`,
		`INSERT INTO w3panel_site_disk_usage (site_id, created_at, value) VALUES (1, '2026-11-10 03:40:00', 1), (1, '2026-11-11 03:40:00', 2), (2, '2026-11-09 03:40:00', 3), (2, '2026-11-13 13:00:00', 4)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if err := Clean(ctx, db, time.Date(2026, 11, 12, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	count := func(q string) (n int) { db.QueryRow(q).Scan(&n); return }
	if count(`SELECT COUNT(*) FROM w3panel_site_cpu`) != 1 || count(`SELECT COUNT(*) FROM w3panel_site_memory`) != 1 {
		t.Fatal("mesures anciennes gardées")
	}
	var kept []int64
	rows, _ := db.Query(`SELECT value FROM w3panel_site_disk_usage ORDER BY value`)
	for rows.Next() {
		var v int64
		rows.Scan(&v)
		kept = append(kept, v)
	}
	rows.Close()
	if !slices.Equal(kept, []int64{2, 4}) {
		t.Fatalf("disque gardé : %v", kept)
	}
}

// Contrat : mêmes tranches que le tableau de bord ; CPU et mémoire moyennés par tranche ;
// disque : dernière valeur connue à la fin de chaque tranche (mesure quotidienne) ; les
// mesures d'un autre site ne comptent pas.
func TestLoadSeries(t *testing.T) {
	db := testDB(t)
	now := time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)
	w := dashboard.NewWindow(dashboard.LastThirtyMinutes, now) // 11:30 → 12:00, pas de 5 min
	for _, q := range []string{
		`INSERT INTO w3panel_site_cpu (site_id, created_at, value) VALUES (1, '2026-11-13 11:56:00', 2.5), (1, '2026-11-13 11:57:00', 3.5), (2, '2026-11-13 11:57:00', 90)`,
		`INSERT INTO w3panel_site_memory (site_id, created_at, value) VALUES (1, '2026-11-13 11:58:00', 104857600), (2, '2026-11-13 11:58:00', 1)`,
		`INSERT INTO w3panel_site_disk_usage (site_id, created_at, value) VALUES (1, '2026-11-12 03:40:00', 1073741824), (1, '2026-11-13 11:42:00', 2147483648)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	s, err := Load(ctx, db, 1, w)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.CPU) != 7 || len(s.Memory) != 7 || len(s.Disk) != 7 {
		t.Fatalf("%+v", s)
	}
	if s.CPU[6] != 3 || s.CPU[5] != 0 || s.Memory[6] != 100 {
		t.Fatalf("CPU %v mémoire %v", s.CPU, s.Memory)
	}
	// 11:30, 11:35, 11:40 : 1 Gio (mesure de la veille) ; à partir de 11:45 : 2 Gio.
	if !slices.Equal(s.Disk, []float64{1, 1, 1, 2, 2, 2, 2}) {
		t.Fatalf("disque %v", s.Disk)
	}
	if s.LastDisk == nil || s.LastDisk.Value != 2<<30 || !s.LastDisk.At.Equal(time.Date(2026, 11, 13, 11, 42, 0, 0, time.UTC)) {
		t.Fatalf("%+v", s.LastDisk)
	}
	if s, _ := Load(ctx, db, 2, w); s.LastDisk != nil || s.Disk[6] != 0 || s.CPU[6] != 90 {
		t.Fatalf("site 2 : %+v", s)
	}
}

// G-298 : séries de plusieurs sites additionnées tranche par tranche (tableau de bord d'un
// client) ; seuls les sites demandés comptent.
func TestLoadTotal(t *testing.T) {
	db := testDB(t)
	if _, err := db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', 'web3.example.test', 'public', 'web3', 0, '', 0, 0)`); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)
	w := dashboard.NewWindow(dashboard.LastThirtyMinutes, now)
	for _, q := range []string{
		`INSERT INTO w3panel_site_cpu (site_id, created_at, value) VALUES (1, '2026-11-13 11:57:00', 2.5), (2, '2026-11-13 11:57:00', 10.25), (3, '2026-11-13 11:57:00', 80)`,
		`INSERT INTO w3panel_site_memory (site_id, created_at, value) VALUES (1, '2026-11-13 11:58:00', 104857600), (2, '2026-11-13 11:58:00', 52428800), (3, '2026-11-13 11:58:00', 1073741824)`,
		`INSERT INTO w3panel_site_disk_usage (site_id, created_at, value) VALUES (1, '2026-11-13 03:00:00', 1073741824), (2, '2026-11-13 04:00:00', 2147483648), (3, '2026-11-13 05:00:00', 8589934592)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	s, err := LoadTotal(ctx, db, []int64{1, 2}, w)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.CPU) != 7 || s.CPU[6] != 12.75 || s.CPU[5] != 0 || s.Memory[6] != 150 || s.Disk[6] != 3 {
		t.Fatalf("CPU %v mémoire %v disque %v", s.CPU, s.Memory, s.Disk)
	}
	if s.LastDisk == nil || s.LastDisk.Value != 3<<30 || !s.LastDisk.At.Equal(time.Date(2026, 11, 13, 4, 0, 0, 0, time.UTC)) {
		t.Fatalf("%+v", s.LastDisk)
	}
	// Sans site : séries à zéro, aucun disque.
	if s, err := LoadTotal(ctx, db, nil, w); err != nil || len(s.CPU) != 7 || s.CPU[6] != 0 || s.LastDisk != nil {
		t.Fatalf("%+v %v", s, err)
	}
}

// Contrat : classement du plus gourmand au moins gourmand selon la clé choisie, sur la
// plage seulement ; un site sans mesure figure avec des zéros.
func TestRanking(t *testing.T) {
	db := testDB(t)
	db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', 'idle.example.test', 'public', 'idle', 0, '', 0, 0)`)
	for _, q := range []string{
		`INSERT INTO w3panel_site_cpu (site_id, created_at, value) VALUES (1, '2026-11-13 11:50:00', 10), (1, '2026-11-13 11:51:00', 20), (2, '2026-11-13 11:50:00', 5), (2, '2026-11-13 08:00:00', 99)`,
		`INSERT INTO w3panel_site_memory (site_id, created_at, value) VALUES (1, '2026-11-13 11:50:00', 100), (2, '2026-11-13 11:50:00', 500)`,
		`INSERT INTO w3panel_site_disk_usage (site_id, created_at, value) VALUES (1, '2026-11-13 03:40:00', 7000), (2, '2026-11-13 03:40:00', 3000)`,
	} {
		db.Exec(q)
	}
	from, to := time.Date(2026, 11, 13, 11, 30, 0, 0, time.UTC), time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)
	order := func(sortBy string) []string {
		r, err := Ranking(ctx, db, from, to, sortBy)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, u := range r {
			out = append(out, u.User)
		}
		return out
	}
	if got := order(SortCPU); !slices.Equal(got, []string{"web1", "web2", "idle"}) {
		t.Fatalf("cpu : %v", got)
	}
	if got := order(SortMemory); !slices.Equal(got, []string{"web2", "web1", "idle"}) {
		t.Fatalf("mémoire : %v", got)
	}
	if got := order(SortDisk); !slices.Equal(got, []string{"web1", "web2", "idle"}) {
		t.Fatalf("disque : %v", got)
	}
	r, _ := Ranking(ctx, db, from, to, SortCPU)
	if r[0].CPU != 15 || r[0].CPUMax != 20 || r[0].Memory != 100 || r[0].Disk != 7000 || r[0].DiskAt == nil || r[1].CPUMax != 5 || r[2].DiskAt != nil {
		t.Fatalf("%+v", r)
	}
	if ParseSort("memory") != SortMemory || ParseSort("x") != SortCPU || ParseSort("disk") != SortDisk {
		t.Fatal("ParseSort")
	}
}

func TestHumanBytes(t *testing.T) {
	for n, want := range map[int64]string{0: "0 B", 2048: "2 KB", 5 << 20: "5.0 MB", 3 << 29: "1.50 GB"} {
		if got := HumanBytes(n); got != want {
			t.Errorf("%d : %q", n, got)
		}
	}
}
