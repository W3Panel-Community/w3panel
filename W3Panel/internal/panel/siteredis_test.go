package panel

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"w3panel/internal/site"
	"w3panel/internal/siteredis"

	"w3panel/internal/account"
	"w3panel/internal/system"
)

// G-083, G-089 : section Redis des réglages d'un site : avertissement si le Redis commun tourne,
// limite fixée par l'administrateur affichée (pas de champ), activation avec cette limite
// (unité, audit, socket et lignes pour wp-config.php), désactivation.
func TestSiteRedisSettings(t *testing.T) {
	e := setup(t)
	fake := &system.Fake{Responses: map[string]system.FakeResponse{"systemctl is-active": {Result: system.Result{Stdout: []byte("active\n")}}}}
	e.p.System = fake
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.seedSite(t)
	e.login(t, "admin", "admin123!")
	const page = "/site/www.example.test/settings"

	_, body := e.get(t, page)
	if !strings.Contains(body, `name="site_redis_settings[isEnabled]"`) || !strings.Contains(body, "The shared Redis server (127.0.0.1:6379) is running without a password") {
		t.Fatal("section Redis ou avertissement du Redis commun absents")
	}
	if strings.Contains(body, `name="site_redis_settings[maxMemory]"`) || !strings.Contains(body, "Memory Limit (MB) : 64") || !strings.Contains(body, `href="/admin/settings/redis"`) {
		t.Fatal("limite saisissable, ou limite de l'administrateur non affichée")
	}
	if strings.Contains(body, "WP_REDIS_PATH") {
		t.Fatal("lignes wp-config affichées sans Redis activé")
	}
	post := func(v url.Values) (int, string, string) {
		_, b := e.get(t, page)
		v.Set("site_redis_settings[_token]", formToken(t, b, "site_redis_settings"))
		resp, body := e.postForm(t, page, v)
		return resp.StatusCode, resp.Header.Get("Location"), body
	}

	// Activation : limite de l'administrateur, une limite envoyée par le formulaire est ignorée.
	fake.Calls = nil
	_, loc, _ := post(url.Values{"site_redis_settings[isEnabled]": {"1"}, "site_redis_settings[maxMemory]": {"1024"}})
	if loc != page {
		t.Fatalf("activation : redirection %q", loc)
	}
	var conf string
	for _, c := range fake.Snapshot() {
		if strings.HasPrefix(c.Name, "écriture de ") {
			conf = string(c.Stdin)
		}
	}
	if names := strings.Join(fake.Names(), ","); !strings.Contains(names, "systemctl enable --now") || conf != "MAXMEMORY=64mb\n" {
		t.Fatalf("unité ou limite : %s %q", names, conf)
	}
	var ev string
	e.p.DB.QueryRow(`SELECT event_data FROM event WHERE event_name = ?`, EventSiteRedisUpdate).Scan(&ev)
	if !strings.Contains(ev, `"redisEnabled":true`) || !strings.Contains(ev, `"maxMemoryMb":64`) || !strings.Contains(ev, `"site":"www.example.test"`) {
		t.Fatalf("audit : %q", ev)
	}
	_, body = e.get(t, page)
	for _, want := range []string{"Redis Settings have been saved.", "/run/w3panel-redis/example/redis.sock", "define('WP_REDIS_PATH', '/run/w3panel-redis/example/redis.sock');"} {
		if !strings.Contains(body, want) {
			t.Errorf("page après activation : %q absent", want)
		}
	}

	// Désactivation (case décochée).
	fake.Calls = nil
	if _, loc, _ := post(url.Values{}); loc != page {
		t.Fatalf("désactivation : redirection %q", loc)
	}
	if names := strings.Join(fake.Names(), ","); !strings.Contains(names, "systemctl disable --now") {
		t.Fatalf("unité non arrêtée : %s", names)
	}
	var n int
	e.p.DB.QueryRow(`SELECT COUNT(*) FROM w3panel_site_redis`).Scan(&n)
	if n != 0 {
		t.Fatal("Redis encore enregistré")
	}
}

// G-089, G-094 : Paramètres > Redis : liste des sites, maximum par défaut appliqué aussitôt aux sites qui
// le suivent, limite propre d'un site, retour au défaut, valeur hors bornes refusée, jeton exigé.
func TestAdminServerRedis(t *testing.T) {
	e := setup(t)
	fake := &system.Fake{Responses: map[string]system.FakeResponse{"systemctl is-active": {Result: system.Result{Stdout: []byte("active\n")}}}}
	e.p.System = fake
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	siteID := e.seedSite(t)
	e.login(t, "admin", "admin123!")
	svc := e.p.siteRedis()
	if err := svc.Enable(context.Background(), &site.Site{ID: siteID, User: "example", DomainName: "www.example.test"}); err != nil {
		t.Fatal(err)
	}
	_, body := e.get(t, "/admin/settings/redis")
	if !strings.Contains(body, `href="/admin/settings/redis" aria-current="page"`) || !strings.Contains(body, `name="default_max_memory" value="64"`) ||
		!strings.Contains(body, `data-redis-site="www.example.test"`) || !strings.Contains(body, `placeholder="64"`) {
		t.Fatal("page Paramètres > Redis")
	}
	// Ancienne adresse (page Serveur) : redirigée ; l'onglet n'y est plus.
	if resp, _ := e.get(t, "/admin/instance/redis"); resp.StatusCode != http.StatusMovedPermanently || resp.Header.Get("Location") != "/admin/settings/redis" {
		t.Fatalf("ancienne adresse : %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if _, services := e.get(t, "/admin/services"); strings.Contains(services, `href="/admin/settings/redis"`) || strings.Contains(services, `href="/admin/instance/redis"`) {
		t.Fatal("onglet Redis encore dans la page Serveur")
	}
	tok := regexp.MustCompile(`name="_token" value="([^"]+)"`).FindStringSubmatch(body)[1]
	if resp := e.post(t, "/admin/settings/redis", url.Values{"default_max_memory": {"96"}}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("sans jeton : %d", resp.StatusCode)
	}
	fake.Calls = nil
	if resp := e.post(t, "/admin/settings/redis", url.Values{"_token": {tok}, "default_max_memory": {"96"}}); resp.Header.Get("Location") != "/admin/settings/redis" {
		t.Fatalf("défaut : %d", resp.StatusCode)
	}
	if !strings.Contains(strings.Join(fake.Names(), ","), "systemctl restart w3panel-redis@example") {
		t.Fatalf("défaut non appliqué au site : %v", fake.Names())
	}
	if d, _ := svc.DefaultLimit(context.Background()); d != 96 || eventCount(e, EventRedisDefaultLimit) != 1 {
		t.Fatalf("défaut enregistré : %d", d)
	}
	// Limite propre du site, puis retour au défaut (valeur vide).
	if resp := e.post(t, "/admin/settings/redis/site/www.example.test", url.Values{"_token": {tok}, "max_memory": {"512"}}); resp.Header.Get("Location") != "/admin/settings/redis" {
		t.Fatalf("limite du site : %d", resp.StatusCode)
	}
	if mb, custom, _ := svc.Limit(context.Background(), siteID); mb != 512 || !custom || eventCount(e, EventSiteRedisLimit) != 1 {
		t.Fatalf("limite propre : %d %v", mb, custom)
	}
	if _, body := e.get(t, "/admin/settings/redis"); !strings.Contains(body, `name="max_memory" value="512"`) {
		t.Fatal("limite propre non affichée")
	}
	e.post(t, "/admin/settings/redis/site/www.example.test", url.Values{"_token": {tok}, "max_memory": {""}})
	if mb, custom, _ := svc.Limit(context.Background(), siteID); mb != 96 || custom {
		t.Fatalf("retour au défaut : %d %v", mb, custom)
	}
	// Hors bornes : refusé, message affiché.
	e.post(t, "/admin/settings/redis", url.Values{"_token": {tok}, "default_max_memory": {"5"}})
	if _, body := e.get(t, "/admin/settings/redis"); !strings.Contains(body, siteredis.ErrMaxMemory.Error()) {
		t.Fatal("valeur hors bornes non signalée")
	}
	if d, _ := svc.DefaultLimit(context.Background()); d != 96 {
		t.Fatalf("défaut modifié par une valeur refusée : %d", d)
	}
}
