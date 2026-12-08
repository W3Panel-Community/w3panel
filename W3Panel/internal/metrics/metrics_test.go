package metrics

import (
	"context"
	"errors"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"w3panel/internal/dashboard"
	"w3panel/internal/store"
)

func TestParseStat(t *testing.T) {
	b := []byte("cpu  100 5 50 800 20 3 2 1 7 0\ncpu0 50 2 25 400 10 1 1 0 0 0\nintr 1 2\n")
	got, err := ParseStat(b)
	want := CPUTimes{User: 100, Nice: 5, System: 50, Idle: 800, IOWait: 20, IRQ: 3, SoftIRQ: 2, Steal: 1}
	if err != nil || got != want {
		t.Fatalf("%+v %v", got, err)
	}
	// guest (7) exclu du total : déjà compté dans user.
	if got.Total() != 981 {
		t.Fatal(got.Total())
	}
	// Noyau ancien : colonnes manquantes à zéro.
	if got, err := ParseStat([]byte("cpu 1 2 3 4\n")); err != nil || got != (CPUTimes{User: 1, Nice: 2, System: 3, Idle: 4}) {
		t.Fatalf("%+v %v", got, err)
	}
	for _, bad := range []string{"", "cpu0 1 2 3 4\n", "cpu 1 2 3\n", "cpu 1 x 3 4\n", "cpu 1 -2 3 4\n"} {
		if _, err := ParseStat([]byte(bad)); err == nil {
			t.Errorf("%q accepté", bad)
		}
	}
}

func TestParseMeminfo(t *testing.T) {
	b := []byte("MemTotal:       16000000 kB\nMemFree:  1000 kB\nMemAvailable:   12000000 kB\nBuffers: 5 kB\n")
	m, err := ParseMeminfo(b)
	if err != nil || m != (Memory{TotalKiB: 16000000, AvailableKiB: 12000000}) {
		t.Fatalf("%+v %v", m, err)
	}
	for _, bad := range []string{"MemTotal: 10 kB\n", "MemAvailable: 10 kB\n", "MemTotal: x kB\nMemAvailable: 1 kB\n"} {
		if _, err := ParseMeminfo([]byte(bad)); err == nil {
			t.Errorf("%q accepté", bad)
		}
	}
}

func TestParseLoadavg(t *testing.T) {
	l, err := ParseLoadavg([]byte("0.52 1.25 3.00 2/345 6789\n"))
	if err != nil || l != (Load{0.52, 1.25, 3}) {
		t.Fatalf("%+v %v", l, err)
	}
	for _, bad := range []string{"", "0.1 0.2", "0.1 x 0.3", "-1 0 0"} {
		if _, err := ParseLoadavg([]byte(bad)); err == nil {
			t.Errorf("%q accepté", bad)
		}
	}
}

// Contrat : le CPU compte tout le temps occupé (user, system, irq…), pas seulement user ;
// iowait compte comme attente.
func TestCPUPercentCountsAllBusyTime(t *testing.T) {
	before := CPUTimes{User: 100, System: 100, Idle: 800}
	after := CPUTimes{User: 110, System: 140, Idle: 830, IOWait: 20}
	// occupé 50 sur 100 (le seul temps user aurait donné 10 %).
	if p, ok := CPUPercent(before, after); !ok || p != 50 {
		t.Fatal(p, ok)
	}
	if _, ok := CPUPercent(after, after); ok {
		t.Error("intervalle vide accepté")
	}
	if _, ok := CPUPercent(after, before); ok {
		t.Error("compteurs reculés acceptés")
	}
	if _, ok := CPUPercent(CPUTimes{Idle: 10}, CPUTimes{User: 20, Idle: 5}); ok {
		t.Error("temps inactif reculé accepté")
	}
}

func TestMemoryAndDiskPercent(t *testing.T) {
	if p, ok := MemoryPercent(Memory{TotalKiB: 1000, AvailableKiB: 245}); !ok || p != 76 {
		t.Fatal(p, ok)
	}
	if _, ok := MemoryPercent(Memory{}); ok {
		t.Error("total nul accepté")
	}
	if _, ok := MemoryPercent(Memory{TotalKiB: 1, AvailableKiB: 2}); ok {
		t.Error("disponible > total accepté")
	}
	// Réserve root comptée comme occupée (blocs − libres).
	if p, ok := DiskPercent(Disk{Blocks: 400, Free: 300}); !ok || p != 25 {
		t.Fatal(p, ok)
	}
	if _, ok := DiskPercent(Disk{}); ok {
		t.Error("disque vide accepté")
	}
}

func TestMinuteIsUTC(t *testing.T) {
	paris := time.FixedZone("CET", 3600)
	got := Minute(time.Date(2026, 11, 13, 10, 7, 42, 5, paris))
	if !got.Equal(time.Date(2026, 11, 13, 9, 7, 0, 0, time.UTC)) || got.Location() != time.UTC {
		t.Fatal(got)
	}
}

// Lecture réelle du système de la machine de test.
func TestProcReadsHost(t *testing.T) {
	if _, err := os.Stat("/proc/stat"); err != nil {
		t.Skip("pas de /proc")
	}
	p := Proc{}
	if _, err := p.CPU(); err != nil {
		t.Error(err)
	}
	if m, err := p.Memory(); err != nil || m.TotalKiB == 0 {
		t.Error(m, err)
	}
	if _, err := p.Load(); err != nil {
		t.Error(err)
	}
	if d, err := p.Disk("/"); err != nil || d.Blocks == 0 {
		t.Error(d, err)
	}
	if _, err := p.Disk("/chemin/absent"); err == nil {
		t.Error("disque absent accepté")
	}
}

func TestProcRoot(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{"stat": "cpu 1 0 1 8 0 0 0 0\n", "meminfo": "MemTotal: 100 kB\nMemAvailable: 40 kB\n", "loadavg": "1.00 0.50 0.25 1/1 1\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	p := Proc{Root: dir}
	if c, err := p.CPU(); err != nil || c.Total() != 10 {
		t.Error(c, err)
	}
	if m, _ := p.Memory(); m.AvailableKiB != 40 {
		t.Error(m)
	}
	if l, _ := p.Load(); l.Fifteen != 0.25 {
		t.Error(l)
	}
	if _, err := (Proc{Root: t.TempDir()}).CPU(); err == nil {
		t.Error("fichier absent accepté")
	}
}

// fakeSource : relevés programmés ; chaque appel CPU avance les compteurs.
type fakeSource struct {
	cpu      []CPUTimes
	mem      Memory
	load     Load
	disks    map[string]Disk
	memErr   error
	cpuCalls int
}

func (f *fakeSource) CPU() (CPUTimes, error) {
	i := f.cpuCalls
	f.cpuCalls++
	if i >= len(f.cpu) {
		return CPUTimes{}, errors.New("plus de relevé")
	}
	return f.cpu[i], nil
}
func (f *fakeSource) Memory() (Memory, error) { return f.mem, f.memErr }
func (f *fakeSource) Load() (Load, error)     { return f.load, nil }
func (f *fakeSource) Disk(p string) (Disk, error) {
	d, ok := f.disks[p]
	if !ok {
		return Disk{}, errors.New("absent")
	}
	return d, nil
}

func newSource() *fakeSource {
	return &fakeSource{
		cpu: []CPUTimes{
			{User: 0, Idle: 0},
			{User: 30, Idle: 70},   // 30 %
			{User: 100, Idle: 100}, // 70 %
		},
		mem:   Memory{TotalKiB: 1000, AvailableKiB: 600},
		load:  Load{0.5, 1.256, 2},
		disks: map[string]Disk{"/": {Blocks: 100, Free: 58}, "/home": {Blocks: 100, Free: 10}},
	}
}

func testDB(t *testing.T) *store.DB {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestCollectorFirstMinuteNeedsPrime(t *testing.T) {
	src := newSource()
	c := &Collector{Src: src}
	at := time.Date(2026, 11, 13, 10, 0, 0, 0, time.UTC)
	// Sans relevé initial : pas de CPU, le reste est mesuré.
	s := c.Collect(at)
	if s.CPU != nil || s.Memory == nil || *s.Memory != 40 || s.Load == nil || s.Disks["/"] != 42 || s.Disks["/home"] != 90 {
		t.Fatalf("%+v", s)
	}
	s = c.Collect(at.Add(time.Minute))
	if s.CPU == nil || *s.CPU != 30 {
		t.Fatalf("%+v", s)
	}
	// Mesure illisible : omise, les autres restent.
	src.memErr = errors.New("illisible")
	delete(src.disks, "/home")
	s = c.Collect(at.Add(2 * time.Minute))
	if s.Memory != nil || s.CPU == nil || *s.CPU != 70 || len(s.Disks) != 1 {
		t.Fatalf("%+v", s)
	}
}

// Contrat de bout en bout : ce que le démon écrit est lu par le tableau de bord.
func TestWriteIsReadByDashboard(t *testing.T) {
	ctx := context.Background()
	db := testDB(t)
	c := &Collector{Src: newSource()}
	c.Prime()
	base := time.Date(2026, 11, 13, 9, 56, 30, 0, time.UTC)
	for i := 0; i < 2; i++ {
		if err := Write(ctx, db, c.Collect(base.Add(time.Duration(i)*time.Minute))); err != nil {
			t.Fatal(err)
		}
	}
	// Format et types écrits.
	var at, typ string
	var v float64
	if err := db.QueryRowContext(ctx, `SELECT created_at || '', value, typeof(value) FROM instance_load_average WHERE period = 5 ORDER BY id LIMIT 1`).Scan(&at, &v, &typ); err != nil {
		t.Fatal(err)
	}
	if at != "2026-11-13 09:56:00" || v != 1.26 || typ != "real" {
		t.Fatal(at, v, typ)
	}
	counts := map[string]int{"instance_cpu": 2, "instance_memory": 2, "instance_load_average": 6, "instance_disk_usage": 4}
	for table, want := range counts {
		var n int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&n); err != nil || n != want {
			t.Errorf("%s : %d lignes (%v)", table, n, err)
		}
	}
	w := dashboard.NewWindow(dashboard.LastThirtyMinutes, time.Date(2026, 11, 13, 10, 0, 0, 0, time.UTC))
	series, err := dashboard.Load(ctx, db, w)
	if err != nil {
		t.Fatal(err)
	}
	last := len(series.CPU) - 1
	if series.CPU[last] != 50 || series.Memory[last] != 40 || series.Disk["/"][last] != 42 || series.Disk["/home"][last] != 90 || series.Load[5][last] != 1.26 {
		t.Fatalf("%+v", series)
	}
}

func TestWriteEmptySampleWritesNothing(t *testing.T) {
	db := testDB(t)
	if err := Write(context.Background(), db, Sample{At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	var n int
	_ = db.QueryRow(`SELECT COUNT(*) FROM instance_memory`).Scan(&n)
	if n != 0 {
		t.Fatal(n)
	}
}

// Une écriture concurrente (panneau, wpanelctl) fait attendre le démon : busy_timeout, sans
// erreur ni perte de la minute (pas d'arrêt sur « database is locked »).
func TestWriteWaitsForConcurrentWriter(t *testing.T) {
	ctx := context.Background()
	db := testDB(t)
	other, err := store.Open(ctx, store.Options{Path: db.Path, BusyTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	tx, err := other.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`DELETE FROM instance_cpu`); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	cpu := int64(12)
	go func() { done <- Write(ctx, db, Sample{At: time.Now(), CPU: &cpu}) }()
	time.Sleep(200 * time.Millisecond)
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	var n int
	_ = db.QueryRow(`SELECT COUNT(*) FROM instance_cpu`).Scan(&n)
	if n != 1 {
		t.Fatal(n)
	}
}

func TestCheckTables(t *testing.T) {
	ctx := context.Background()
	db := testDB(t)
	if err := CheckTables(ctx, db); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DROP TABLE instance_memory`); err != nil {
		t.Fatal(err)
	}
	if err := CheckTables(ctx, db); err == nil || !strings.Contains(err.Error(), "instance_memory") {
		t.Fatal(err)
	}
}

// Le démon écrit à chaque minute pleine, ignore une minute déjà écrite, continue après
// une erreur d'écriture et s'arrête proprement à l'annulation.
func TestDaemonRun(t *testing.T) {
	db := testDB(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	now := time.Date(2026, 11, 13, 10, 0, 17, 0, time.UTC)
	var waits []time.Time
	src := newSource()
	src.cpu = nil
	for i := uint64(0); i < 10; i++ {
		src.cpu = append(src.cpu, CPUTimes{User: 10 * i, Idle: 30 * i})
	}
	d := &Daemon{
		DB:        db,
		Collector: &Collector{Src: src},
		Now:       func() time.Time { return now },
		Wait: func(ctx context.Context, until time.Time) error {
			waits = append(waits, until)
			switch len(waits) {
			case 2:
				// Réveil en avance (horloge ajustée) : même minute que la précédente.
				now = until.Add(-time.Minute).Add(time.Second)
				return nil
			case 3:
				// La table disparaît : erreur journalisée, la boucle continue.
				if _, err := db.Exec(`ALTER TABLE instance_cpu RENAME TO x`); err != nil {
					t.Fatal(err)
				}
			case 4:
				if _, err := db.Exec(`ALTER TABLE x RENAME TO instance_cpu`); err != nil {
					t.Fatal(err)
				}
			case 5:
				cancel()
				return ctx.Err()
			}
			now = until.Add(2 * time.Second)
			return nil
		},
	}
	if err := d.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if !waits[0].Equal(time.Date(2026, 11, 13, 10, 1, 0, 0, time.UTC)) {
		t.Fatal(waits)
	}
	rows, err := db.Query(`SELECT created_at || '', value FROM instance_memory ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var at string
		var v int
		_ = rows.Scan(&at, &v)
		got = append(got, at+"="+strconv.Itoa(v))
	}
	// 10:01 écrite ; doublon de 10:01 ignoré ; 10:02 échouée (transaction annulée, aucune
	// ligne) ; 10:03 écrite.
	want := []string{"2026-11-13 10:01:00=40", "2026-11-13 10:03:00=40"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("%v", got)
	}
}

// Contrat ADR (doc_decisions.md G-034) : le démon de métriques n'envoie rien à l'extérieur.
// Aucun fichier du paquet ni de cmd/w3paneld n'importe de paquet réseau, et w3paneld
// n'importe que la configuration, la base et ce paquet.
func TestNoNetworkImports(t *testing.T) {
	forbidden := []string{"net", "net/http", "net/url", "net/smtp", "crypto/tls", "os/exec"}
	allowedInternal := map[string]bool{"w3panel/internal/config": true, "w3panel/internal/store": true, "w3panel/internal/metrics": true}
	for _, dir := range []string{".", "../../cmd/w3paneld"} {
		files, _ := filepath.Glob(filepath.Join(dir, "*.go"))
		if len(files) == 0 {
			t.Fatalf("%s : aucun fichier", dir)
		}
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			af, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.ImportsOnly)
			if err != nil {
				t.Fatal(err)
			}
			for _, imp := range af.Imports {
				p, _ := strconv.Unquote(imp.Path.Value)
				for _, bad := range forbidden {
					if p == bad {
						t.Errorf("%s importe %s", f, p)
					}
				}
				if strings.HasPrefix(p, "w3panel/") && !allowedInternal[p] {
					t.Errorf("%s importe %s", f, p)
				}
			}
		}
	}
}
