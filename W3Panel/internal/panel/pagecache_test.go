package panel

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"w3panel/internal/pagecache"
	"w3panel/internal/site"
	"w3panel/internal/system"
)

// zonesInput : entrée du dernier « w3panel-root cache zones ».
func zonesInput(run *system.Fake) (string, bool) {
	for i := len(run.Calls) - 1; i >= 0; i-- {
		if run.Calls[i].Name == "zones du cache de pages" {
			return string(run.Calls[i].Stdin), true
		}
	}
	return "", false
}

// Onglet Cache (todo_cache-nginx.md, lot C4b) : réglages, activation (zone puis vhost), taille
// propre au site réservée à l'administrateur, purge de pages et du site entier, ancienne adresse
// de l'onglet Varnish redirigée, site sans cache renvoyé à la liste.
func TestPageCachePages(t *testing.T) {
	e, run := accountsEnv(t)
	e.p.ResourcesDir = "../../resources"
	st, _ := site.Repo{DB: e.p.DB}.ByDomain(t.Context(), "www.example.test")
	token := strings.Repeat("ab", 32)
	if err := pagecache.Insert(t.Context(), e.p.DB, st.ID, &pagecache.Settings{Controller: "wordpress", Token: token, Lifetime: 604800,
		Excludes: []string{"^/wp-admin/"}, ExcludedParams: []string{"__SID"}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if resp, _ := e.get(t, "/site/www.example.test/varnish-cache"); resp.StatusCode != http.StatusMovedPermanently || resp.Header.Get("Location") != "/site/www.example.test/cache" {
		t.Fatalf("ancienne adresse : %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	_, body := e.get(t, "/site/www.example.test/cache")
	if !strings.Contains(body, `value="604800"`) || !strings.Contains(body, "^/wp-admin/</textarea>") || !strings.Contains(body, `name="site_page_cache_settings[sizeMiB]"`) ||
		!strings.Contains(body, `placeholder="256"`) || strings.Contains(body, "site_page_cache_purge[value]") || !strings.Contains(body, "#redis") {
		t.Fatalf("page (cache coupé, administrateur) : %s", body)
	}
	stok := formToken(t, body, "site_page_cache_settings")
	_, body = e.postForm(t, "/site/www.example.test/cache", url.Values{"site_page_cache_settings[isEnabled]": {"1"}, "site_page_cache_settings[cacheLifetime]": {"1h"},
		"site_page_cache_settings[_token]": {stok}})
	if !strings.Contains(body, "This value is not valid.") {
		t.Fatal("durée invalide acceptée")
	}
	run.Calls = nil
	resp, _ := e.postForm(t, "/site/www.example.test/cache", url.Values{"site_page_cache_settings[isEnabled]": {"1"}, "site_page_cache_settings[cacheLifetime]": {"3600"},
		"site_page_cache_settings[excludedParams]": {"__SID"}, "site_page_cache_settings[excludes]": {"^/wp-admin/"}, "site_page_cache_settings[sizeMiB]": {"512"},
		"site_page_cache_settings[_token]": {stok}})
	if resp.StatusCode != 302 || eventCount(e, EventPageCacheSettings) != 1 {
		t.Fatalf("réglages : %d", resp.StatusCode)
	}
	// Clé (site non migré : son domaine), domaine, taille, jeton (G-358).
	if z, ok := zonesInput(run); !ok || z != "www.example.test www.example.test 512 "+token+"\n" {
		t.Errorf("zones : %q %v", z, ok)
	}
	if w, ok := system.Written(run.Calls, pagecache.SettingsFile(st.User)); !ok || !strings.Contains(string(w.Content), `"enabled": true`) {
		t.Errorf("réglages du contrôleur : %v %s", ok, w.Content)
	}
	// Purge de pages : adresse d'un autre site refusée, adresses du site purgées.
	_, body = e.get(t, "/site/www.example.test/cache")
	ptok := formToken(t, body, "site_page_cache_purge")
	run.Calls = nil
	_, body = e.postForm(t, "/site/www.example.test/cache", url.Values{"site_page_cache_purge[value]": {"https://other.org/"}, "site_page_cache_purge[_token]": {ptok}})
	if !strings.Contains(body, "Value: This value is not valid.") || len(run.Calls) != 0 {
		t.Fatal("adresse d'un autre site purgée")
	}
	resp, _ = e.postForm(t, "/site/www.example.test/cache", url.Values{"site_page_cache_purge[value]": {"https://www.example.test/a"}, "site_page_cache_purge[_token]": {ptok}})
	if resp.StatusCode != 302 || len(run.Calls) != 1 || strings.Join(run.Calls[0].Args, " ") != "cache purge www.example.test www.example.test /a" || eventCount(e, EventPageCachePurge) != 1 {
		t.Fatalf("purge d'une page : %d %+v", resp.StatusCode, run.Calls)
	}
	// Site entier : jeton exigé, bouton relié à son formulaire (G-290).
	_, body = e.get(t, "/site/www.example.test/cache")
	purgeURL, purgeTok := actionForm(body, "/site/www.example.test/cache/purge")
	if purgeURL == "" || purgeTok == "" || !strings.Contains(body, `form="page-cache-purge-all-form"`) {
		t.Fatal("bouton de purge complète sans jeton ou non relié à son formulaire")
	}
	if resp, _ := e.action(t, "/site/www.example.test/cache/purge", ""); resp.StatusCode != 403 {
		t.Fatal("purge sans jeton")
	}
	run.Calls = nil
	if resp, _ := e.action(t, purgeURL, purgeTok); resp.Header.Get("Location") != "/site/www.example.test/cache" || len(run.Calls) != 1 || strings.Join(run.Calls[0].Args, " ") != "cache purge www.example.test" {
		t.Fatalf("purge complète : %+v", run.Calls)
	}
	// PageSpeed retiré (G-039) : ni réglages, ni lien, ni route de purge.
	_, body = e.get(t, "/site/www.example.test/settings")
	if strings.Contains(body, "page-speed") || strings.Contains(body, "site_page_speed_settings") {
		t.Fatal("réglages ou purge PageSpeed encore affichés")
	}
	if resp, _ := e.get(t, "/site/www.example.test/page-speed/purge"); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("route de purge PageSpeed : %d", resp.StatusCode)
	}
	// Site sans cache de pages : liste des sites.
	e.p.DB.Exec(`DELETE FROM w3panel_site_page_cache`)
	if resp, _ := e.get(t, "/site/www.example.test/cache"); resp.Header.Get("Location") != "/" {
		t.Fatal("onglet d'un site sans cache de pages")
	}
}

// Paramètres > Nginx : taille par défaut des zones bornée, zones réécrites.
func TestNginxPageCacheDefaultSize(t *testing.T) {
	e, run := accountsEnv(t)
	_, body := e.get(t, "/admin/settings/nginx")
	if !strings.Contains(body, `name="size" value="256"`) {
		t.Fatalf("taille par défaut : %s", body)
	}
	m := regexp.MustCompile(`id="nginx-page-cache-form">\s*<input type="hidden" name="_token" value="([^"]+)"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("formulaire de la taille du cache : %s", body)
	}
	tok := m[1]
	if resp, _ := e.postForm(t, "/admin/settings/nginx/page-cache", url.Values{"size": {"8"}, "_token": {tok}}); resp.StatusCode != 302 {
		t.Fatal(resp.StatusCode)
	}
	if _, ok := zonesInput(run); ok {
		t.Fatal("taille hors bornes appliquée")
	}
	if resp, _ := e.postForm(t, "/admin/settings/nginx/page-cache", url.Values{"size": {"1024"}, "_token": {tok}}); resp.StatusCode != 302 || eventCount(e, EventPageCacheDefaultSize) != 1 {
		t.Fatal(resp.StatusCode)
	}
	if _, ok := zonesInput(run); !ok {
		t.Fatal("zones non réécrites")
	}
	if _, body = e.get(t, "/admin/settings/nginx"); !strings.Contains(body, `name="size" value="1024"`) {
		t.Fatal("nouvelle taille non affichée")
	}
	if resp, _ := e.postForm(t, "/admin/settings/nginx/page-cache", url.Values{"size": {"512"}, "_token": {"x"}}); resp.StatusCode != 403 {
		t.Fatal("jeton CSRF non contrôlé")
	}
}
