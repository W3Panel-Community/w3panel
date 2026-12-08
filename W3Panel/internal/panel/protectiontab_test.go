package panel

import (
	"strings"
	"testing"
)

// Protection du serveur en onglet de Security (G-111, G-114) : l'administrateur la trouve dans
// les onglets de Security (entrée Security active, plus d'entrée Protection à part dans la barre
// latérale) ; le gestionnaire de sites n'y a plus accès (G-115).
func TestProtectionSecurityTab(t *testing.T) {
	e, _, _ := matrixSetup(t)
	for _, path := range []string{"/protection", "/protection/modsecurity", "/protection/new-sites", "/protection/sites"} {
		matrixLogin(t, e, "admin")
		_, body := e.get(t, path)
		for _, want := range []string{`<a class="tab" href="/protection" aria-current="page">Application Firewall (WAF)</a>`, `<a class="tab" href="/admin/firewall">Network Firewall</a>`,
			"data-protection-nav"} {
			if !strings.Contains(body, want) {
				t.Errorf("admin %s : %s absent", path, want)
			}
		}
		if strings.Contains(sidebarPart(body), `href="/protection"`) || !strings.Contains(sidebarPart(body), `href="/admin/firewall" aria-current="page"`) {
			t.Errorf("admin %s : entrée Protection encore dans la barre latérale", path)
		}
	}
	// Onglet présent aussi sur les pages du pare-feu réseau et de Basic Auth.
	for _, path := range []string{"/admin/firewall", "/admin/basic-auth"} {
		if _, body := e.get(t, path); !strings.Contains(body, `<a class="tab" href="/protection">Application Firewall (WAF)</a>`) {
			t.Errorf("%s : onglet Protection absent", path)
		}
	}
	// Gestionnaire de sites, même avec les clés des anciens droits (G-115) : pages fermées,
	// aucun lien.
	matrixLogin(t, e, "samWAF")
	resp, _ := e.get(t, "/protection")
	if resp.StatusCode != 302 || resp.Header.Get("Location") != "/" {
		t.Errorf("gestionnaire de sites : %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if _, home := e.get(t, "/"); strings.Contains(sidebarPart(home), `href="/protection"`) {
		t.Error("gestionnaire de sites : lien Protection dans la barre latérale")
	}
}

// sidebarPart : barre latérale de la page.
func sidebarPart(body string) string {
	i := strings.Index(body, `<aside id="sidebar"`)
	if i < 0 {
		return ""
	}
	return body[i : i+strings.Index(body[i:], "</aside>")]
}
