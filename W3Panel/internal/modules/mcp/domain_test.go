package mcp

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"w3panel/internal/panel"
	"w3panel/internal/system"
	"w3panel/internal/web"
)

// domainEnv : panneau qui écrit les vhosts (commandes simulées), et rpc par le domaine d'un site,
// comme nginx la transmet.
type domainEnv struct {
	*env
	fake *system.Fake
	h    http.Handler
}

func setupDomain(t *testing.T) *domainEnv {
	t.Helper()
	d := &domainEnv{fake: &system.Fake{}}
	var p *panel.Panel
	d.env = setupWith(t, func(pp *panel.Panel) { p = pp; p.System, p.VhostDir = d.fake, t.TempDir() })
	d.h = web.NewSiteMCP(p.SiteMCPHandler(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if _, err := d.db.Exec(`UPDATE site SET type = 'static', vhost_template = ? WHERE id = ?`, "server {\n  listen 443 ssl;\n  {{server_name}}\n{{settings}}\n}\n", d.site); err != nil {
		t.Fatal(err)
	}
	return d
}

func (d *domainEnv) through(ip, site, path, token string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", path, strings.NewReader(ping))
	r.Host = domain
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+token)
	if ip != "" {
		r.Header.Set("X-Real-IP", ip)
	}
	if site != "" {
		r.Header.Set(system.SiteMCPHeader, site)
	}
	w := httptest.NewRecorder()
	d.h.ServeHTTP(w, r)
	return w
}

// Par le domaine d'un site (G-504) : seul un jeton de ce site passe, l'adresse du client est celle
// que nginx donne, et l'adresse du panneau ne croit toujours aucun en-tête.
func TestSiteDomainEndpoint(t *testing.T) {
	d := setupDomain(t)
	d.enable()
	tok := d.create(d.login("client"), "claude", 30)
	here := strconv.FormatInt(d.site, 10)
	for _, c := range []struct {
		name, ip, site, path string
		want                 int
	}{
		{"ce site", "203.0.113.7", here, "/mcp", 200},
		{"autre site", "203.0.113.8", strconv.FormatInt(d.site+1, 10), "/mcp", 401},
		{"sans site", "203.0.113.7", "", "/mcp", 400},
		{"site illisible", "203.0.113.7", "1x", "/mcp", 400},
		{"sans adresse", "", here, "/mcp", 400},
		{"adresse illisible", "localhost", here, "/mcp", 400},
		{"autre page du panneau", "203.0.113.7", here, "/login", 404},
		{"sous /mcp", "203.0.113.7", here, "/mcp/", 404},
	} {
		if w := d.through(c.ip, c.site, c.path, tok); w.Code != c.want {
			t.Errorf("%s : %d, attendu %d (%s)", c.name, w.Code, c.want, w.Body)
		}
	}
	// Journal des appels : adresse du client, pas celle de nginx.
	r := httptest.NewRequest("POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_site_info","arguments":{}}}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+tok)
	r.Header.Set("X-Real-IP", "203.0.113.7")
	r.Header.Set(system.SiteMCPHeader, here)
	d.h.ServeHTTP(httptest.NewRecorder(), r)
	if n := d.count(`SELECT COUNT(*) FROM w3panel_mcp_log WHERE ip = '203.0.113.7'`); n != 1 {
		t.Errorf("%d appel(s) au journal avec l'adresse du client", n)
	}
	// Adresse du panneau : en-tête du site ignoré, jeton accepté comme avant.
	if resp, _ := d.rpc(tok, "/mcp", ping, system.SiteMCPHeader, "999", "X-Real-IP", "1.2.3.4"); resp.StatusCode != 200 {
		t.Errorf("adresse du panneau : %d", resp.StatusCode)
	}
}

// Les refus par le domaine d'un site se comptent par adresse et par site : le jeton expiré d'un
// utilisateur du chat de Claude ne coupe ni les autres sites ni l'adresse du panneau.
func TestFailuresPerSite(t *testing.T) {
	var l limiter
	now := time.Unix(1_800_000_000, 0)
	shared := "160.79.106.1"
	for range failuresMax {
		l.fail(client{shared, 1}, now)
	}
	for c, want := range map[client]bool{{shared, 1}: true, {shared, 2}: false, {shared, 0}: false, {"198.51.100.1", 1}: false} {
		if got, _ := l.blocked(c, now); got != want {
			t.Errorf("%+v : bloqué %v, attendu %v", c, got, want)
		}
	}
}

// Onglet : accès coupé par défaut, ouvert à un client qui a accès au site, adresse du site devant
// celle du panneau, avertissements, journal d'audit ; un refus dit pourquoi et n'enregistre rien.
func TestSiteDomainSetting(t *testing.T) {
	d := setupDomain(t)
	d.enable()
	c := d.login("client")
	tab := "/site/" + domain + "/mcp"
	const own = "https://" + domain + "/mcp"
	on := func() int { return d.count(`SELECT COUNT(*) FROM w3panel_site_mcp_domain`) }
	set := func(v string) (string, string) {
		t.Helper()
		_, body := d.get(c, tab)
		if resp := d.post(c, tab+"/domain", url.Values{"enabled": {v}}); resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != tab {
			t.Fatalf("réglage : %d %s", resp.StatusCode, resp.Header.Get("Location"))
		}
		_, page := d.get(c, tab)
		return body, page
	}
	if resp, err := c.PostForm(d.srv.URL+tab+"/domain", url.Values{"_token": {"faux"}, "enabled": {"1"}}); err != nil || resp.StatusCode != http.StatusForbidden || on() != 0 {
		t.Fatalf("jeton CSRF faux : %v %v", resp, err)
	}
	// Vhost modifié, sans {{settings}}.
	d.db.Exec(`UPDATE site SET vhost_template = replace(vhost_template, '{{settings}}', '')`)
	if _, page := set("1"); !strings.Contains(page, "no longer contains {{settings}}") || on() != 0 {
		t.Error("vhost sans {{settings}} : refus non expliqué, ou accès enregistré")
	}
	d.db.Exec(`UPDATE site SET vhost_template = replace(vhost_template, 'ssl;', 'ssl;{{settings}}')`)
	d.db.Exec(`INSERT INTO blocked_bot (created_at, updated_at, site_id, name) VALUES ('2027-01-02 00:00:00', '2027-01-02 00:00:00', ?, 'Claude')`, d.site)

	before, page := set("1")
	if !strings.Contains(before, `data-mcp-domain="off"`) || strings.Contains(before, `value="`+own+`"`) || strings.Contains(before, "data-mcp-blocked-bot") {
		t.Error("accès coupé : page inattendue")
	}
	if on() != 1 || !strings.Contains(page, `data-mcp-domain="on"`) || !strings.Contains(page, `value="`+own+`" readonly data-mcp-endpoint`) ||
		!strings.Contains(page, "data-mcp-panel-endpoint") || !strings.Contains(page, "data-mcp-blocked-bot") || strings.Contains(page, "data-mcp-untrusted") {
		t.Errorf("accès activé : %d ligne(s), page inattendue", on())
	}
	// Jeton créé : commande sur l'adresse du site, aide du chat de Claude à côté.
	resp := d.post(c, tab+"/tokens", url.Values{"name": {"chat"}, "days": {"30"}, "access": {"read"}})
	_, created := d.get(c, resp.Header.Get("Location"))
	for _, want := range []string{"claude mcp add --transport http w3panel-www-example-test " + own + " ", "https://claude.ai/customize/connectors", "Sign-in method", "not in a chat"} {
		if !strings.Contains(created, want) {
			t.Errorf("jeton créé : %q absent", want)
		}
	}
	if _, page := set("0"); on() != 0 || !strings.Contains(page, `data-mcp-domain="off"`) {
		t.Error("accès non coupé")
	}
	for _, e := range []string{EventDomainEnabled, EventDomainDisabled} {
		if n := d.count(`SELECT COUNT(*) FROM event WHERE event_name = ? AND user_name = 'client'`, e); n != 1 {
			t.Errorf("%s : %d événement(s)", e, n)
		}
	}
}

// G-506 (audit du 2 janv. 2027, SEC2-02) : le domaine d'un site est entre les mains de son
// client. Par ce domaine, le jeton d'un administrateur ou d'un gestionnaire de sites est donc
// refusé, même pour ce site ; il reste accepté par l'adresse du panneau. Leur onglet garde
// l'adresse du panneau, dans le champ et dans la commande, et dit pourquoi.
func TestSiteDomainCustomerOnly(t *testing.T) {
	d := setupDomain(t)
	d.enable()
	tab := "/site/" + domain + "/mcp"
	const own = "https://" + domain + "/mcp"
	const why = "only accepts the tokens of the customer of the site"
	client := d.login("client")
	if resp := d.post(client, tab+"/domain", url.Values{"enabled": {"1"}}); resp.StatusCode != http.StatusFound {
		t.Fatalf("activation : %d", resp.StatusCode)
	}
	here := strconv.FormatInt(d.site, 10)
	for i, name := range []string{"admin", "manager", "client"} {
		c := d.login(name)
		resp := d.post(c, tab+"/tokens", url.Values{"name": {"tok-" + name}, "days": {"30"}, "access": {"full"}})
		_, created := d.get(c, resp.Header.Get("Location"))
		m := regexp.MustCompile(`id="mcp_new_token" class="font-mono" value="(lpmcp_[0-9a-f]{12}_[A-Za-z0-9_-]{43})"`).FindStringSubmatch(created)
		if m == nil {
			t.Fatalf("%s : jeton non montré", name)
		}
		tok := m[1]
		customer := name == "client"
		want := 401
		if customer {
			want = 200
		}
		if w := d.through("203.0.113."+strconv.Itoa(20+i), here, "/mcp", tok); w.Code != want {
			t.Errorf("%s par le domaine du site : %d, attendu %d", name, w.Code, want)
		}
		if resp, _ := d.rpc(tok, "/mcp", ping); resp.StatusCode != 200 {
			t.Errorf("%s par l'adresse du panneau : %d", name, resp.StatusCode)
		}
		// Onglet : adresse du site devant pour le client seulement.
		_, page := d.get(c, tab)
		ownFirst := strings.Contains(page, `value="`+own+`" readonly data-mcp-endpoint`)
		ownCmd := strings.Contains(created, " "+own+" --header")
		values := strings.Contains(created, "Sign-in method")
		if ownFirst != customer || ownCmd != customer || values != customer || strings.Contains(page, "data-mcp-panel-endpoint") != customer {
			t.Errorf("%s : adresse du site devant %v, dans la commande %v, valeurs du chat %v", name, ownFirst, ownCmd, values)
		}
		if !strings.Contains(page, why) || strings.Contains(created, "data-mcp-claude-customer-only") == customer {
			t.Errorf("%s : explication absente de l'onglet, ou mal placée près du jeton", name)
		}
		if !strings.Contains(page, `data-mcp-domain="on"`) {
			t.Errorf("%s : carte de l'accès par le domaine absente", name)
		}
	}
	// Jeton d'un gestionnaire refusé par le domaine : rien au journal des appels, refus compté.
	if n := d.count(`SELECT COUNT(*) FROM w3panel_mcp_log WHERE ip IN ('203.0.113.20', '203.0.113.21')`); n != 0 {
		t.Errorf("%d appel(s) au journal pour un jeton refusé", n)
	}
}

// blocksClaude : noms de robots qui arrêtent aussi le chat de Claude.
func TestBlocksClaude(t *testing.T) {
	for name, want := range map[string]bool{"Claude": true, "claude-user": true, "python": true, "HTTPX": true, "ClaudeBot": false, "AhrefsBot": false, " ": false} {
		if got := blocksClaude([]string{"SemrushBot", name}) != ""; got != want {
			t.Errorf("%q : %v, attendu %v", name, got, want)
		}
	}
}
