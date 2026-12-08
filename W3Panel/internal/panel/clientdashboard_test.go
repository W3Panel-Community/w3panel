package panel

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"w3panel/internal/account"
	"w3panel/internal/instance"
)

func TestCPUOfAllocation(t *testing.T) {
	for _, c := range []struct {
		machine   float64
		cores     int
		allocated int
		want      float64
	}{
		{25, 2, 200, 25},      // 25 % de 2 cœurs = 50 % d'un cœur = 25 % d'un quota de 200 %
		{15.5, 4, 300, 20.67}, // 62 % d'un cœur sur 300 %
		{50, 4, 100, 200},     // deux budgets par site (L343) : au-dessus de 100 %
		{10, 4, 0, 0}, {10, 0, 100, 0},
	} {
		if got := cpuOfAllocation(c.machine, c.cores, c.allocated); got != c.want {
			t.Errorf("%v %% × %d / %d : %v, attendu %v", c.machine, c.cores, c.allocated, got, c.want)
		}
	}
}

// G-298 : un client voit le tableau de bord de ses seuls sites, additionnés et rapportés aux
// ressources allouées ; rien du serveur. Administrateur et gestionnaire de sites gardent la
// vue du serveur.
func TestClientDashboard(t *testing.T) {
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "AAAAAAAAAAAAAAAA")
	e.addUser(t, "manager", "manager1!", account.RoleSiteManager, false, "MMMMMMMMMMMMMMMM")
	bob := e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "BBBBBBBBBBBBBBBB")
	alice := e.addUser(t, "alice", "alice123!", account.RoleUser, false, "CCCCCCCCCCCCCCCC")
	e.addUser(t, "carol", "carol123!", account.RoleUser, false, "DDDDDDDDDDDDDDDD")
	e.p.Instance = func(context.Context) (instance.Info, error) {
		return instance.Info{Hostname: "srv1", OSName: "Debian", OSVersion: "13", Cores: 4, MemoryBytes: 8 << 30, IPv4: "203.0.114.7"}, nil
	}
	ids := map[string]int64{}
	for _, d := range []string{"a.example.test", "b.example.test", "c.example.test"} {
		e.addSite(t, d)
		var id int64
		if err := e.p.DB.QueryRow(`SELECT id FROM site WHERE domain_name = ?`, d).Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids[d] = id
	}
	// bob : a (limites propres) et b (limites par défaut) ; alice : c, très gourmand.
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO user_sites (user_id, site_id) VALUES (?, ?), (?, ?), (?, ?)`, []any{bob, ids["a.example.test"], bob, ids["b.example.test"], alice, ids["c.example.test"]}},
		{`INSERT INTO w3panel_site_limits (site_id, memory_mb, cpu_percent, tasks_max, updated_at) VALUES (?, 2048, 200, 300, '2026-11-28 00:00:00')`, []any{ids["a.example.test"]}},
	} {
		if _, err := e.p.DB.Exec(q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	e.seedSiteMetrics(t, ids["a.example.test"], 10.5, 256<<20)
	e.seedSiteMetrics(t, ids["b.example.test"], 5, 128<<20)
	e.seedSiteMetrics(t, ids["c.example.test"], 90, 2048<<20)

	c := e.otherClient()
	c.login(t, "bob", "bob12345!")
	resp, body := c.get(t, "/dashboard")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "data-client-dashboard") {
		t.Fatalf("client : %d", resp.StatusCode)
	}
	if strings.Count(body, "data-chart ") != 3 {
		t.Fatalf("%d graphiques, 3 attendus", strings.Count(body, "data-chart "))
	}
	for _, want := range []string{
		">2<",     // sites
		"3.00 GB", // mémoire allouée : 2048 + 1024 Mio
		"3 Cores", // processeur alloué : 200 + 100 %
		">500<",   // processus : 300 + 200
		"6.00 GB", // disque : 3 + 3 Gio
		"20.67",   // (10,5 + 5) % de 4 cœurs = 62 % d'un cœur, sur 300 % alloués
		"384",     // mémoire : 256 + 128 Mio
		"3072",    // ligne de la mémoire allouée
		"dashed",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("client : %q absent", want)
		}
	}
	// Rien du serveur ni du site d'un autre client.
	for _, bad := range []string{"srv1", "203.0.114.7", "Debian", "Load Average", "8 GB Memory", "2432", "c.example.test", "a.example.test"} {
		if strings.Contains(body, bad) {
			t.Errorf("client : %q visible", bad)
		}
	}

	// Client sans site : message, aucun graphique.
	carol := e.otherClient()
	carol.login(t, "carol", "carol123!")
	if resp, body := carol.get(t, "/dashboard"); resp.StatusCode != http.StatusOK || strings.Contains(body, "data-chart ") ||
		!strings.Contains(body, "No site is attached to your account yet.") || strings.Contains(body, "srv1") {
		t.Fatalf("client sans site : %d", resp.StatusCode)
	}

	// Administrateur et gestionnaire de sites : vue du serveur.
	for _, who := range [][2]string{{"admin", "admin123!"}, {"manager", "manager1!"}} {
		o := e.otherClient()
		o.login(t, who[0], who[1])
		resp, body := o.get(t, "/dashboard")
		if resp.StatusCode != http.StatusOK || strings.Contains(body, "data-client-dashboard") || !strings.Contains(body, `data-copy="srv1"`) || strings.Count(body, "data-chart ") != 4 {
			t.Errorf("%s : vue du serveur attendue (%d)", who[0], resp.StatusCode)
		}
	}
}

// G-303 : quota de disque dépassé (état relevé par quota:check) : bandeau sur les pages du site
// et sur le tableau de bord du client ; disque alloué et ligne du seuil (en plus de celle de la
// mémoire) quand tous ses sites
// en ont un ; sous 90 % ou quotas inactifs, rien.
func TestDiskQuotaBanners(t *testing.T) {
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "AAAAAAAAAAAAAAAA")
	bob := e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "BBBBBBBBBBBBBBBB")
	ids := map[string]int64{}
	for _, d := range []string{"a.example.test", "b.example.test"} {
		e.addSite(t, d)
		var id int64
		e.p.DB.QueryRow(`SELECT id FROM site WHERE domain_name = ?`, d).Scan(&id)
		ids[d] = id
		e.p.DB.Exec(`INSERT INTO user_sites (user_id, site_id) VALUES (?, ?)`, bob, id)
	}
	// a : plein ; b : sous son seuil. Seuils de 1 et 2 Gio.
	e.p.DB.Exec(`INSERT INTO w3panel_site_limits (site_id, memory_mb, cpu_percent, tasks_max, disk_mb, updated_at) VALUES (?, 1024, 100, 200, 1024, '2026-11-28 00:00:00'), (?, 1024, 100, 200, 2048, '2026-11-28 00:00:00')`,
		ids["a.example.test"], ids["b.example.test"])
	e.p.DB.Exec(`INSERT INTO w3panel_site_disk_quota (site_id, used_kib, soft_kib, hard_kib, grace_until, level, alerted_level, updated_at)
		VALUES (?, 1310720, 1048576, 1310720, '2026-12-05 12:00:00', 3, 3, '2026-11-28 12:00:00'), (?, 10, 2097152, 2359296, NULL, 0, 0, '2026-11-28 12:00:00')`,
		ids["a.example.test"], ids["b.example.test"])

	e.login(t, "admin", "admin123!")
	_, body := e.get(t, "/site/a.example.test/settings")
	if !strings.Contains(body, `data-disk-quota-banner="full"`) || !strings.Contains(body, "Disk space full") || !strings.Contains(body, "1.25 GB used") {
		t.Fatalf("page du site plein :\n%s", body)
	}
	if _, body = e.get(t, "/site/b.example.test/settings"); strings.Contains(body, "data-disk-quota-banner") {
		t.Fatal("bandeau d'un site sous son seuil")
	}
	// Seuil dépassé, marge en cours : fin de la marge datée.
	e.p.DB.Exec(`UPDATE w3panel_site_disk_quota SET level = 2, used_kib = 1100000 WHERE site_id = ?`, ids["a.example.test"])
	if _, body = e.get(t, "/site/a.example.test/settings"); !strings.Contains(body, `data-disk-quota-banner="over"`) || !strings.Contains(body, "2026-12-05 12:00 UTC") {
		t.Fatalf("marge en cours :\n%s", body)
	}
	e.p.DB.Exec(`UPDATE w3panel_site_disk_quota SET level = 3 WHERE site_id = ?`, ids["a.example.test"])

	e.login(t, "bob", "bob12345!")
	_, body = e.get(t, "/dashboard")
	if !strings.Contains(body, `data-disk-quota-banner="full"`) || !strings.Contains(body, "a.example.test: Disk space full") || strings.Contains(body, "b.example.test: Disk") {
		t.Fatalf("bandeaux du client :\n%s", body)
	}
	if !strings.Contains(body, "3.00 GB") || strings.Count(body, `&#34;dashed&#34;:true`) != 2 || !strings.Contains(body, "measured every 5 minutes") {
		t.Fatalf("disque alloué :\n%s", body)
	}
	// Un site sans seuil : disque « Unlimited », plus que la ligne de la mémoire.
	e.p.DB.Exec(`UPDATE w3panel_site_limits SET disk_mb = 0 WHERE site_id = ?`, ids["b.example.test"])
	if _, body = e.get(t, "/dashboard"); !strings.Contains(body, "Unlimited") || strings.Count(body, `&#34;dashed&#34;:true`) != 1 {
		t.Fatalf("site illimité :\n%s", body)
	}
	// Quotas inactifs (table vide) : aucun bandeau.
	e.p.DB.Exec(`DELETE FROM w3panel_site_disk_quota`)
	if _, body = e.get(t, "/dashboard"); strings.Contains(body, "data-disk-quota-banner") || !strings.Contains(body, "measured once a day") {
		t.Fatalf("quotas inactifs :\n%s", body)
	}
}
