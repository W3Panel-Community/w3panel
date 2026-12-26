package panel

import (
	"net"
	"net/http"
	"os"
	"strings"
	"testing"

	"w3panel/internal/account"
	"w3panel/internal/extmodule"
)

// configSetup : module « demo » avec une page de réglages, deux routes d'API et un lien.
func configSetup(t *testing.T) *extPagesWorld {
	t.Helper()
	w := extPagesSetup(t)
	m := strings.Replace(extPagesManifest, `"hooks":[`, `"links":[{"label":{"en":"Guide <b>"},"url":"https://docs.example.org/"}],
"api":[{"method":"POST","path":"sites","scope":"write","min_role":"site_manager","summary":{"en":"Create <b>"}},{"method":"GET","path":"options","scope":"read","min_role":"admin"}],
"hooks":[{"type":"settings_page","route":"config"},`, 1)
	if err := os.WriteFile(w.p.ExtModules.FSRoot+extmodule.CurrentLink("demo")+"/module.json", []byte(m), 0o644); err != nil {
		t.Fatal(err)
	}
	return w
}

// G-448 : quatre onglets ; seul celui des réglages contacte le module.
func TestModuleConfigTabs(t *testing.T) {
	w := configSetup(t)
	w.login(t, "admin", "admin123!")
	const path = "/admin/modules/demo"
	expect := func(tab string, wants ...string) {
		t.Helper()
		r, body := w.get(t, path+tab)
		if r.StatusCode != 200 || strings.Contains(body, "<b>") {
			t.Errorf("%q : %d, ou texte non échappé", tab, r.StatusCode)
		}
		for _, s := range wants {
			if !strings.Contains(body, s) {
				t.Errorf("%q : %q absent", tab, s)
			}
		}
	}
	expect("", `data-ext-config-page="demo/settings"`, "H &lt;b&gt;", `action="/admin/modules/demo"`, `href="/admin/modules/external" class="btn`, `href="/admin/modules/demo?tab=api"`)
	if len(w.requests) != 1 || w.requests[0].URL.Path != "/ui/config" || w.requests[0].Header.Get("W3P-User-Role") != "admin" {
		t.Fatalf("requête au module : %v", w.requests)
	}
	expect("?tab=api", "data-ext-api-stopped", "/api/v1/modules/demo/options", "/api/v1/modules/demo/sites", "Create &lt;b&gt;", "demo:read", "demo:write", "Site Manager")
	expect("?tab=permissions", "Create sites, with the limits of an ordinary creation")
	expect("?tab=autre", `data-ext-config-page="demo/settings"`)
	n := len(w.requests)
	w.get(t, path+"?tab=api")
	if len(w.requests) != n {
		t.Error("module contacté pour l'onglet API")
	}
	expect("?tab=info", "w3panel-mod-demo", "/var/lib/w3panel-mod-demo", "128 MB of memory, 50% of a processor, 64 processes", "Guide &lt;b&gt;", `href="https://docs.example.org/"`)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	w.p.APIListen = l.Addr().String()
	if _, body := w.get(t, path+"?tab=api"); strings.Contains(body, "data-ext-api-stopped") {
		t.Error("API en marche annoncée arrêtée")
	}
	for _, p := range []string{"/admin/modules/absent", "/admin/modules/git"} {
		if r, _ := w.get(t, p); r.StatusCode != http.StatusNotFound {
			t.Errorf("%s : %d", p, r.StatusCode)
		}
	}
}

// Réglages : même jeton et même définition signée que les autres pages.
func TestModuleConfigActions(t *testing.T) {
	w := configSetup(t)
	w.login(t, "admin", "admin123!")
	const path = "/admin/modules/demo"
	_, body := w.get(t, path)
	v := w.formValues(t, body)
	token := v.Get("_token")
	v.Set("_token", "faux")
	if r, _ := w.postForm(t, path, v); r.StatusCode != http.StatusForbidden || len(w.posts) != 0 {
		t.Errorf("CSRF : %d", r.StatusCode)
	}
	v.Set("_token", token)
	if r, _ := w.postForm(t, "/site/new/demo", v); r.StatusCode != http.StatusFound || len(w.posts) != 0 {
		t.Errorf("définition des réglages acceptée ailleurs : %d", r.StatusCode)
	}
	w.reply = `{"redirect":"config","flash":{"level":"success","text":"Gardé"}}`
	if r, _ := w.postForm(t, path, v); r.Header.Get("Location") != path || len(w.posts) != 1 {
		t.Errorf("enregistrement : %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if _, body = w.get(t, path); !strings.Contains(body, "Gardé") {
		t.Error("message absent")
	}
	w.srv.Close()
	if r, body := w.get(t, path); r.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, "data-module-unavailable") || !strings.Contains(body, "?tab=api") {
		t.Errorf("module arrêté : %d", r.StatusCode)
	}
	w.p.DB.Exec(`UPDATE w3panel_extmodule SET enabled = 0`)
	if r, body := w.get(t, path); r.StatusCode != 200 || !strings.Contains(body, "data-ext-config-disabled") {
		t.Errorf("désactivé : %d", r.StatusCode)
	}
	if r, _ := w.postForm(t, path, v); r.StatusCode != http.StatusFound {
		t.Errorf("envoi à un module désactivé : %d", r.StatusCode)
	}
}

// Un gestionnaire n'a ni la page, ni un lien vers elle.
func TestModuleConfigRoles(t *testing.T) {
	w := configSetup(t)
	w.page = `{"ui":1,"title":"T","blocks":[{"type":"link","page":"config","label":"Réglages"}]}`
	w.addUser(t, "manager", "manager123!", account.RoleSiteManager, false, "CBCDEFGHIJKLMNOP")
	w.login(t, "manager", "manager123!")
	if r, _ := w.get(t, "/admin/modules/demo"); r.StatusCode == 200 || len(w.requests) != 0 {
		t.Errorf("page ouverte au gestionnaire : %d", r.StatusCode)
	}
	if _, body := w.get(t, "/site/new/demo"); strings.Contains(body, "Réglages") {
		t.Error("lien montré au gestionnaire")
	}
}
