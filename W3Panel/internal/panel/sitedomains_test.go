package panel

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"w3panel/internal/account"
	"w3panel/internal/site"
	"w3panel/internal/system"
)

// domainsToken : jeton CSRF des formulaires de la carte Domains.
func domainsToken(t *testing.T, body string) string {
	t.Helper()
	m := regexp.MustCompile(`data-site-domains-add>\s*<input type="hidden" name="_token" value="([^"]+)"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatal("formulaire d'ajout de la carte Domains absent")
	}
	// G-356 : champs de la carte stylés comme ceux du panneau (form-modern), sans form-control.
	if !strings.Contains(body, `class="form-modern flex flex-wrap items-center gap-3" data-site-domains-add`) ||
		strings.Contains(body, `class="form-control max-w-xs font-mono"`) {
		t.Fatal("formulaire de la carte Domains hors de form-modern")
	}
	return m[1]
}

// G-345 : carte Domains de l'onglet Settings : domaine principal et forme redirigée, ajout d'un
// alias (vhost appliqué, message, audit), alias redirigé en 301, conflit nommé à
// l'administrateur seulement, jeton faux refusé sans rien lancer, suppression.
func TestSiteDomainsCard(t *testing.T) {
	e := setup(t)
	fake := &system.Fake{}
	e.p.System, e.p.VhostDir, e.p.PHPDir = fake, t.TempDir(), t.TempDir()
	// Mise à jour du certificat (G-346) remplacée : jamais Let's Encrypt dans les tests.
	var certCalls []string
	e.p.AliasCerts = func(_ context.Context, s *site.Site) { certCalls = append(certCalls, s.DomainName) }
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	bobID := e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "BBBBBBBBBBBBBBBB")
	siteID := e.seedSite(t)
	e.p.DB.Exec(`UPDATE site SET type = 'static', vhost_template = 'server { {{server_name}} {{root}} }' WHERE id = ?`, siteID)
	e.p.DB.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'static', 'other.test', '', 'other', 0, '', 0, 0)`)
	e.p.DB.Exec(`INSERT INTO user_sites (user_id, site_id) VALUES (?, ?)`, bobID, siteID)
	e.login(t, "admin", "admin123!")

	// Vhost sans bloc de redirection : la carte n'annonce pas une forme que rien ne sert (G-501).
	if _, page := e.get(t, "/site/www.example.test/settings"); strings.Contains(page, ">example.test<") {
		t.Error("forme sans www annoncée redirigée alors que le vhost ne la sert pas")
	}
	e.p.DB.Exec(`UPDATE site SET vhost_template = 'server { {{server_name}} {{root}} }
server {
  server_name example.test;
  return 301 https://www.example.test$request_uri;
}' WHERE id = ?`, siteID)
	_, body := e.get(t, "/site/www.example.test/settings")
	for _, want := range []string{`id="domains"`, "www.example.test", "Primary domain", ">example.test<", "Redirected to the primary domain", "0 / 10"} {
		if !strings.Contains(body, want) {
			t.Errorf("carte Domains : absent %q", want)
		}
	}
	tok := domainsToken(t, body)
	post := func(v url.Values) string {
		t.Helper()
		resp, _ := e.postForm(t, "/site/www.example.test/domains", v)
		if resp.StatusCode != 302 || resp.Header.Get("Location") != "/site/www.example.test/settings#domains" {
			t.Fatalf("réponse %d %s", resp.StatusCode, resp.Header.Get("Location"))
		}
		_, page := e.get(t, "/site/www.example.test/settings")
		return page
	}
	// Jeton faux : refusé, rien n'est lancé.
	if resp, _ := e.postForm(t, "/site/www.example.test/domains", url.Values{"_token": {"faux"}, "action": {"add"}, "name": {"shop.example.net"}}); resp.StatusCode != 403 || len(changes(fake)) != 0 {
		t.Fatalf("jeton faux : %d, %d commandes", resp.StatusCode, len(changes(fake)))
	}
	page := post(url.Values{"_token": {tok}, "action": {"add"}, "name": {"Shop.Example.net"}})
	if !strings.Contains(page, "The domain shop.example.net has been added.") || !strings.Contains(page, `data-site-domain="shop.example.net"`) {
		t.Fatal("ajout : message ou ligne absents")
	}
	// Certificat Let's Encrypt actif (seedSite) : message d'information, mise à jour lancée ; tant
	// qu'elle n'a pas abouti, la carte signale le nom non couvert.
	if !strings.Contains(page, "The certificate of the site is being updated with its domains in the background.") || strings.Join(certCalls, " ") != "www.example.test" {
		t.Errorf("mise à jour du certificat : %v", certCalls)
	}
	if !strings.Contains(page, "Not covered by the active certificate:") || !strings.Contains(page, `<span class="font-mono">shop.example.net</span>`) {
		t.Error("nom non couvert non signalé")
	}
	if c := changes(fake); len(c) == 0 || !strings.Contains(string(c[0].Stdin), "server_name www.example.test shop.example.net;") {
		t.Fatalf("vhost écrit sans l'alias : %v", c)
	}
	var ev string
	e.p.DB.QueryRow(`SELECT event_data FROM event WHERE event_name = 'SITE_DOMAIN_ADD'`).Scan(&ev)
	if !strings.Contains(ev, `"domain":"shop.example.net"`) {
		t.Errorf("audit : %q", ev)
	}
	page = post(url.Values{"_token": {tok}, "action": {"add"}, "name": {"example.org"}, "redirect": {"1"}})
	if !strings.Contains(page, "301 redirect to the primary domain</span>") || !strings.Contains(page, "2 / 10") {
		t.Error("alias redirigé : badge ou compteur absents")
	}
	// Conflit : le site en cause est nommé à l'administrateur.
	if page = post(url.Values{"_token": {tok}, "action": {"add"}, "name": {"www.other.test"}}); !strings.Contains(page, "This domain is already used by the site other.test.") {
		t.Error("conflit : site non nommé à l'administrateur")
	}
	// Liste des sites : « +2 » et noms en info-bulle (G-345).
	if _, list := e.get(t, "/"); strings.Count(list, `data-site-aliases title="example.org, shop.example.net">+2</span>`) != 2 {
		t.Error("liste des sites : « +2 » absent (cartes et tableau)")
	}
	page = post(url.Values{"_token": {tok}, "action": {"delete"}, "name": {"example.org"}})
	if !strings.Contains(page, "The domain example.org has been removed.") || strings.Contains(page, `data-site-domain="example.org"`) {
		t.Error("suppression : message absent ou ligne restante")
	}

	// Client du site : même carte (droits de la page Certificates), conflit sans nom de site.
	e.c.Jar, _ = cookiejar.New(nil)
	e.login(t, "bob", "bob12345!")
	_, body = e.get(t, "/site/www.example.test/settings")
	tok = domainsToken(t, body)
	if page = post(url.Values{"_token": {tok}, "action": {"add"}, "name": {"www.other.test"}}); !strings.Contains(page, "This value already exists.") || strings.Contains(page, "other.test.") {
		t.Error("conflit : le client voit le site en cause")
	}
}

// G-361 : « Make primary » dans la carte Domains : bouton absent tant que le site n'est pas migré,
// puis domaine associé devenu principal (page suivante sous le nouveau nom, ancien nom redirigé
// en 301, audit, certificat mis à jour) ; ancienne adresse du panneau redirigée.
func TestSiteDomainsMakePrimary(t *testing.T) {
	e := setup(t)
	fake := &system.Fake{}
	e.p.System, e.p.VhostDir, e.p.PHPDir = fake, t.TempDir(), t.TempDir()
	var certCalls []string
	e.p.AliasCerts = func(_ context.Context, s *site.Site) { certCalls = append(certCalls, s.DomainName) }
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	siteID := e.seedSite(t)
	e.p.DB.Exec(`UPDATE site SET type = 'static', vhost_template = 'server { {{server_name}} {{root}} }' WHERE id = ?`, siteID)
	e.p.DB.Exec(`INSERT INTO w3panel_site_domain (site_id, name, redirect, created_at) VALUES (?, 'shop.example.net', 0, '2026-12-03 00:00:00')`, siteID)
	e.login(t, "admin", "admin123!")
	_, body := e.get(t, "/site/www.example.test/settings")
	if strings.Contains(body, "data-site-domain-primary") {
		t.Fatal("bouton présent pour un site non migré")
	}
	e.p.DB.Exec(`UPDATE site SET names_by_account = 1 WHERE id = ?`, siteID)
	_, body = e.get(t, "/site/www.example.test/settings")
	if !strings.Contains(body, "data-site-domain-primary") {
		t.Fatal("bouton absent")
	}
	tok := domainsToken(t, body)
	resp, _ := e.postForm(t, "/site/www.example.test/domains", url.Values{"_token": {tok}, "action": {"primary"}, "name": {"shop.example.net"}})
	if resp.StatusCode != 302 || resp.Header.Get("Location") != "/site/shop.example.net/settings#domains" {
		t.Fatalf("réponse %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	_, page := e.get(t, "/site/shop.example.net/settings")
	if !strings.Contains(page, "shop.example.net is now the primary domain of the site.") || !strings.Contains(page, `data-site-domain="www.example.test"`) {
		t.Fatal("message ou ancien nom absents de la carte")
	}
	if strings.Join(certCalls, " ") != "shop.example.net" {
		t.Errorf("certificat : %v", certCalls)
	}
	var ev string
	e.p.DB.QueryRow(`SELECT event_data FROM event WHERE event_name = 'SITE_DOMAIN_PRIMARY'`).Scan(&ev)
	if !strings.Contains(ev, `"previous":"www.example.test"`) {
		t.Errorf("audit : %q", ev)
	}
	// Ancienne adresse : même page sous le nouveau nom (GET seulement).
	if r, _ := e.get(t, "/site/www.example.test/databases?x=1"); r.StatusCode != http.StatusMovedPermanently || r.Header.Get("Location") != "/site/shop.example.net/databases?x=1" {
		t.Fatalf("ancienne adresse : %d %s", r.StatusCode, r.Header.Get("Location"))
	}
}
