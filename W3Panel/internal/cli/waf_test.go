package cli

import (
	"errors"
	"strings"
	"testing"

	"w3panel/internal/system"
)

// waf:mode et waf:status (G-104) : mode appliqué par le cas d'usage du panneau (fichier du
// site, sync, vhost), profil gardé s'il n'est pas donné ; erreurs de saisie et site inconnu
// refusés sans rien lancer ; module absent signalé ; utilisateur de site refusé.
func TestWAFCommands(t *testing.T) {
	m := newMaint(t)
	m.db.Exec(`UPDATE site SET vhost_template = ? WHERE id = 2`, "server {\n  listen 443 ssl http2;\n{{server_name}}\n{{settings}}\n}\n")
	m.run.Responses["pare-feu applicatif : status"] = system.FakeResponse{Result: system.Result{Stdout: []byte("loaded nginx=1.30.6 modsecurity=3.0.17 crs=4.25.2\n")}}

	if code, out := m.exec("root", "waf:mode", "--domainName=nope.test", "--mode=blocking"); code != 1 || out != "Site \"nope.test\" does not exist.\n" {
		t.Fatalf("site inconnu : %d %q", code, out)
	}
	if code, out := m.exec("root", "waf:mode", "--domainName=b.test", "--mode=on"); code != 1 || !strings.Contains(out, "the firewall mode is invalid") {
		t.Fatalf("mode invalide : %d %q", code, out)
	}
	if code, _ := m.exec("bob", "waf:mode", "--domainName=b.test", "--mode=blocking"); code != 1 {
		t.Fatal("waf:mode accessible à un utilisateur de site")
	}
	if names := strings.Join(m.run.Names(), ","); strings.Contains(names, "sync") {
		t.Fatalf("commandes lancées pour une saisie refusée : %s", names)
	}

	if code, out := m.exec("root", "waf:mode", "--domainName=b.test", "--mode=detection", "--profile=wordpress"); code != 0 || out != "Application firewall of b.test: mode detection, profile wordpress.\n" {
		t.Fatalf("activation : %d %q", code, out)
	}
	if names := strings.Join(m.run.Names(), ","); !strings.Contains(names, "pare-feu applicatif : sync") || !strings.Contains(names, "nginx -t") {
		t.Fatalf("commandes : %s", names)
	}
	// Profil gardé.
	if code, out := m.exec("root", "waf:mode", "--domainName=b.test", "--mode=blocking"); code != 0 || !strings.Contains(out, "mode blocking, profile wordpress") {
		t.Fatalf("changement : %d %q", code, out)
	}
	if code, out := m.exec("wpanel", "waf:status"); code != 0 || out != "loaded nginx=1.30.6 modsecurity=3.0.17 crs=4.25.2\nb.test mode=blocking profile=wordpress exclusions=0\n" {
		t.Fatalf("waf:status : %d %q", code, out)
	}
	if code, _ := m.exec("bob", "waf:status"); code != 1 {
		t.Fatal("waf:status accessible à un utilisateur de site")
	}

	// Module absent : refus, réglages gardés.
	m.run.Responses["pare-feu applicatif : status"] = system.FakeResponse{Result: system.Result{Stdout: []byte("unavailable Pas de module\n")}}
	if code, out := m.exec("root", "waf:mode", "--domainName=www.a.test", "--mode=blocking"); code != 1 || !strings.Contains(out, "not available on this server") {
		t.Fatalf("module absent : %d %q", code, out)
	}
	m.run.Responses["pare-feu applicatif : status"] = system.FakeResponse{Err: errors.New("sudo")}
	if code, _ := m.exec("root", "waf:status"); code != 1 {
		t.Fatal("état illisible : code 0")
	}
}
