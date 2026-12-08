package monitor

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/notify"
	"w3panel/internal/store"
)

var ctx = context.Background()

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
	return db
}

// G-267 (LP-AUDIT-014, 015) : disque de / à 96 % (critique), inodes de /home à 91 %
// (avertissement), mémoire disponible sous 5 %, nginx en échec (critique), MariaDB absent
// (rien), PHP-FPM actif (rien). Second passage : rien de répété.
func TestCheck(t *testing.T) {
	db := testDB(t)
	c := &Checker{DB: db, Now: func() time.Time { return time.Date(2026, 11, 26, 8, 0, 0, 0, time.UTC) },
		Statfs: func(p string) (Usage, error) {
			if p == "/" {
				return Usage{Blocks: 100, BlocksFree: 4, Inodes: 1000, InodesFree: 900}, nil
			}
			return Usage{Blocks: 200, BlocksFree: 150, Inodes: 1000, InodesFree: 90}, nil
		},
		Meminfo: func() (Memory, error) {
			return Memory{TotalKiB: 2000000, AvailableKiB: 50000, SwapTotalKiB: 0}, nil
		},
		UnitState: func(u string) (string, string, error) {
			switch u {
			case "nginx":
				return "loaded", "failed", nil
			case "mariadb":
				return "not-found", "inactive", nil
			case "proftpd":
				return "", "", errors.New("systemctl absent")
			}
			return "loaded", "active", nil
		},
		PHPVersions: func() []string { return []string{"8.4"} },
	}
	found, err := c.Check(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var subjects []string
	for _, f := range found {
		subjects = append(subjects, f.Subject)
	}
	want := "Disk space critical on /,Inodes low on /home,Memory almost full,Service not running: nginx"
	if strings.Join(subjects, ",") != want {
		t.Fatalf("alertes :\n%s\nattendu :\n%s", strings.Join(subjects, ","), want)
	}
	list, _ := notify.List(ctx, db)
	if len(list) != 4 {
		t.Fatalf("notifications : %d", len(list))
	}
	c.Check(ctx)
	if list, _ := notify.List(ctx, db); len(list) != 4 {
		t.Fatalf("notifications répétées : %d", len(list))
	}
}

// /home sur la même partition que / : une seule alerte ; sous les seuils : rien.
func TestCheckSamePartitionAndQuiet(t *testing.T) {
	db := testDB(t)
	c := &Checker{DB: db,
		Statfs:      func(string) (Usage, error) { return Usage{Blocks: 100, BlocksFree: 8, Inodes: 10, InodesFree: 9}, nil },
		Meminfo:     func() (Memory, error) { return Memory{TotalKiB: 1000, AvailableKiB: 500}, nil },
		UnitState:   func(string) (string, string, error) { return "loaded", "active", nil },
		PHPVersions: func() []string { return nil },
	}
	found, _ := c.Check(ctx)
	if len(found) != 1 || found[0].Subject != "Disk space low on /" {
		t.Fatalf("%+v", found)
	}
}

func TestParseMeminfo(t *testing.T) {
	m := ParseMeminfo([]byte("MemTotal:        2014580 kB\nMemFree:  100 kB\nMemAvailable:     902000 kB\nSwapTotal:  524284 kB\nSwapFree:   500000 kB\n"))
	if m != (Memory{TotalKiB: 2014580, AvailableKiB: 902000, SwapTotalKiB: 524284, SwapFreeKiB: 500000}) {
		t.Fatalf("%+v", m)
	}
}

// G-268 : le service PHP-FPM de chaque site est surveillé.
func TestCheckSitePHPUnits(t *testing.T) {
	db := testDB(t)
	res, _ := db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01', '2024-01-01', 'php', 'shop.test', '', 'shop', 0, 'x', 0, 0)`)
	id, _ := res.LastInsertId()
	db.Exec(`INSERT INTO php_settings (site_id, created_at, updated_at, php_version, pool_port, memory_limit, max_execution_time, max_input_time, max_input_vars, post_max_size, upload_max_file_size)
		VALUES (?, '2024-01-01', '2024-01-01', '8.4', 1, '512M', '60', '60', '10000', '64M', '64M')`, id)
	c := &Checker{DB: db,
		Statfs:  func(string) (Usage, error) { return Usage{Blocks: 100, BlocksFree: 50}, nil },
		Meminfo: func() (Memory, error) { return Memory{TotalKiB: 100, AvailableKiB: 50}, nil },
		UnitState: func(u string) (string, string, error) {
			if u == "w3panel-php-fpm@8.4-shop.test" {
				return "loaded", "failed", nil
			}
			return "loaded", "active", nil
		},
		PHPVersions: func() []string { return nil },
	}
	found, _ := c.Check(ctx)
	if len(found) != 1 || found[0].Subject != "Service not running: w3panel-php-fpm@8.4-shop.test" {
		t.Fatalf("%+v", found)
	}
}

// Lot 4 de l'audit du 29 nov. 2026 : services du panneau et cron surveillés s'ils sont
// activés (188) ; ssh arrêté mais lancé par ssh.socket : sain (203) ; mémoire vive comptée sans
// l'échange, charge, processus tués par manque de mémoire depuis le passage précédent (204).
func TestCheckLot4(t *testing.T) {
	db := testDB(t)
	oom := uint64(3)
	c := &Checker{DB: db,
		Statfs: func(string) (Usage, error) { return Usage{Blocks: 100, BlocksFree: 50}, nil },
		Meminfo: func() (Memory, error) {
			return Memory{TotalKiB: 1000, AvailableKiB: 30, SwapTotalKiB: 4000, SwapFreeKiB: 4000}, nil
		},
		UnitState: func(u string) (string, string, error) {
			switch u {
			case "w3panel", "cron", "ssh", "w3panel-api":
				return "loaded", "inactive", nil
			}
			return "loaded", "active", nil
		},
		UnitEnabled:  func(u string) bool { return u == "w3panel" || u == "cron" || u == "w3paneld" },
		SocketActive: func(n string) bool { return n == "ssh" },
		LoadAvg:      func() (float64, error) { return 9.5, nil },
		CPUs:         func() int { return 4 },
		OOMKills:     func() (uint64, error) { return oom, nil },
		PHPVersions:  func() []string { return nil },
	}
	found, err := c.Check(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var subjects []string
	for _, f := range found {
		subjects = append(subjects, f.Subject)
	}
	// Échange plein de place, mémoire vive à 3 % : alerte ; w3panel-api désactivé : rien ;
	// premier compteur oom_kill : référence sans alerte.
	want := "Memory almost full,Load high,Service not running: w3panel,Service not running: cron"
	if strings.Join(subjects, ",") != want {
		t.Fatalf("alertes :\n%s\nattendu :\n%s", strings.Join(subjects, ","), want)
	}
	oom = 5
	found, _ = c.Check(ctx)
	got := ""
	for _, f := range found {
		if f.Subject == "Processes killed for lack of memory" {
			got = f.Message
		}
	}
	if !strings.Contains(got, "killed 2 process(es)") {
		t.Fatalf("processus tués non signalés : %+v", found)
	}
	// ssh arrêté sans socket : panne.
	c.SocketActive = func(string) bool { return false }
	found, _ = c.Check(ctx)
	ok := false
	for _, f := range found {
		ok = ok || f.Subject == "Service not running: ssh"
	}
	if !ok {
		t.Error("ssh arrêté sans socket non signalé")
	}
}

// G-411 (ARC-30) : une alerte lue n'est pas recréée au passage suivant tant que le problème
// dure ; nginx revenu deux passages de suite : « Resolved » ; il retombe alors que le
// « Resolved » n'est pas lu : nouvelle alerte tout de suite ; processus tués : fait ponctuel.
func TestCheckConditionsLifecycle(t *testing.T) {
	db := testDB(t)
	now := time.Date(2026, 12, 5, 8, 0, 0, 0, time.UTC)
	nginx := "failed"
	var oom uint64 = 3
	c := &Checker{DB: db, Now: func() time.Time { return now },
		Statfs: func(string) (Usage, error) {
			return Usage{Blocks: 100, BlocksFree: 80, Inodes: 100, InodesFree: 80}, nil
		},
		Meminfo:     func() (Memory, error) { return Memory{TotalKiB: 100, AvailableKiB: 80}, nil },
		LoadAvg:     func() (float64, error) { return 0.1, nil },
		CPUs:        func() int { return 1 },
		OOMKills:    func() (uint64, error) { return oom, nil },
		PHPVersions: func() []string { return nil },
		UnitEnabled: func(string) bool { return false },
		UnitState: func(u string) (string, string, error) {
			if u == "nginx" {
				return "loaded", nginx, nil
			}
			return "loaded", "active", nil
		},
	}
	pass := func() []string {
		t.Helper()
		if _, err := c.Check(ctx); err != nil {
			t.Fatal(err)
		}
		now = now.Add(5 * time.Minute)
		list, _ := notify.List(ctx, db)
		var out []string
		for i := len(list) - 1; i >= 0; i-- {
			out = append(out, list[i].Subject)
		}
		return out
	}
	pass()
	db.Exec(`UPDATE notification SET is_read = 1`)
	if got := pass(); len(got) != 1 {
		t.Fatalf("alerte lue recréée : %q", got)
	}
	nginx = "active"
	oom = 5
	pass()
	got := pass()
	want := "Service not running: nginx|Processes killed for lack of memory|Resolved: Service not running: nginx"
	if strings.Join(got, "|") != want {
		t.Fatalf("%q", got)
	}
	nginx = "failed"
	if got := pass(); len(got) != 4 || got[3] != "Service not running: nginx" {
		t.Fatalf("deuxième panne : %q", got)
	}
}
