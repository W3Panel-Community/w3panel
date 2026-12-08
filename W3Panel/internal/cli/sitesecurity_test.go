package cli

import (
	"errors"
	"strings"
	"testing"

	"w3panel/internal/system"
)

// G-109 : site:security:apply réécrit le vhost des seuls sites à basic auth active qui ont des
// IP ou des robots bloqués (omis par les vhosts écrits jusqu'à la 0.4.17) ; root seulement.
func TestSiteSecurityApply(t *testing.T) {
	m := newMaint(t)
	m.db.Exec(`UPDATE site SET vhost_template = ? WHERE id = 2`, "server {\n  listen 443 ssl http2;\n{{server_name}}\n{{settings}}\n}\n")
	// b.test : basic auth active, une IP et un robot bloqués → réécrit.
	res, _ := m.db.Exec(`INSERT INTO basic_auth (created_at, updated_at, is_active, user_name, password, whitelisted_ips) VALUES ('2026-11-18 00:00:00', '2026-11-18 00:00:00', 1, 'john', 'x', '203.0.113.9')`)
	ba, _ := res.LastInsertId()
	m.db.Exec(`UPDATE site SET basic_auth_id = ? WHERE id = 2`, ba)
	m.db.Exec(`INSERT INTO blocked_ip (site_id, created_at, updated_at, ip) VALUES (2, '2026-11-18 00:00:00', '2026-11-18 00:00:00', '192.0.2.55')`)
	m.db.Exec(`INSERT INTO blocked_bot (site_id, created_at, updated_at, name) VALUES (2, '2026-11-18 00:00:00', '2026-11-18 00:00:00', 'BadBot')`)
	// www.a.test : IP bloquée sans basic auth → déjà écrite, pas touché.
	m.db.Exec(`INSERT INTO blocked_ip (site_id, created_at, updated_at, ip) VALUES (1, '2026-11-18 00:00:00', '2026-11-18 00:00:00', '192.0.2.56')`)

	if code, _ := m.exec("bob", "site:security:apply"); code != 1 {
		t.Fatal("commande accessible à un utilisateur de site")
	}
	if code, _ := m.exec("wpanel", "site:security:apply"); code != 1 {
		t.Fatal("commande accessible au compte du panneau")
	}
	m.run.Calls = nil
	code, out := m.exec("root", "site:security:apply")
	if code != 0 || out != "1 site(s) updated.\n" {
		t.Fatalf("%d %q", code, out)
	}
	w, ok := system.Written(m.run.Snapshot(), "/etc/nginx/sites-enabled/b.test.conf")
	if !ok || !strings.Contains(string(w.Content), `if ($remote_addr ~ "^(192.0.2.55)$")`) || !strings.Contains(string(w.Content), "return 444;") || !strings.Contains(string(w.Content), "auth_basic") {
		t.Fatalf("vhost de b.test : %q", w.Content)
	}
	if _, ok := system.Written(m.run.Snapshot(), "/etc/nginx/sites-enabled/www.a.test.conf"); ok {
		t.Fatal("vhost d'un site sans basic auth réécrit")
	}
	if names := strings.Join(m.run.Names(), ","); !strings.Contains(names, "nginx -t") {
		t.Fatalf("pas de contrôle de nginx : %s", names)
	}
	// nginx refuse : erreur signalée, code 1.
	m.run.Responses = map[string]system.FakeResponse{"nginx -t": {Err: errors.New("refus")}}
	if code, out := m.exec("root", "site:security:apply"); code != 1 || !strings.Contains(out, "b.test:") || !strings.Contains(out, "0 site(s) updated.") {
		t.Fatalf("refus de nginx : %d %q", code, out)
	}
}
