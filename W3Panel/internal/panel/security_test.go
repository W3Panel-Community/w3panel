package panel

import (
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"w3panel/internal/account"
	"w3panel/internal/sitesecurity"
	"w3panel/internal/system"
)

func securityEnv(t *testing.T) (*env, *system.Fake) {
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	id := e.seedSite(t)
	e.p.DB.Exec(`INSERT INTO php_settings (site_id, created_at, updated_at, php_version, pool_port, memory_limit, max_execution_time, max_input_time, max_input_vars, post_max_size, upload_max_file_size, additional_configuration)
		VALUES (?, '2024-01-01 00:00:00', '2024-01-01 00:00:00', '8.3', 17001, '512M', '60', '60', '10000', '64M', '64M', '')`, id)
	run := &system.Fake{}
	e.p.System = run
	e.p.VhostDir = t.TempDir()
	e.login(t, "admin", "admin123!")
	return e, run
}

func eventCount(e *env, name string) int {
	var n int
	e.p.DB.QueryRow(`SELECT COUNT(*) FROM event WHERE event_name = ?`, name).Scan(&n)
	return n
}

// Formulaires de l'ancienne page Security, répartis depuis G-108 (lot R2) dans les rubriques
// Protected Access et IP Addresses de l'onglet Protection ; mêmes adresses POST, retour à la
// rubrique.
func TestSecurityPageForms(t *testing.T) {
	e, run := securityEnv(t)
	_, body := e.get(t, "/site/www.example.test/protection/access")
	_, ipPage := e.get(t, "/site/www.example.test/protection/ip-addresses")
	if !strings.Contains(ipPage, `id="site_cloudflare_allowTrafficFromCloudflareOnly"`) {
		t.Fatal("formulaire Cloudflare absent de la rubrique IP Addresses")
	}
	if !strings.Contains(body, `<input type="text" id="site_basic_auth_password" name="site_basic_auth[password]" class="form-control form-control-lg" placeholder="********" />`) ||
		!strings.Contains(body, `action="/site/www.example.test/security"`) {
		t.Fatalf("formulaires : %s", body)
	}
	// Bouton « ajouter mon IP » à côté des IP de confiance : cible le champ, valeur = adresse
	// du client (127.0.0.1 pour le serveur de test).
	if !strings.Contains(body, `id="site_basic_auth_whitelistedIps"`) || !strings.Contains(body, `data-append-to="site_basic_auth_whitelistedIps" data-append-value="127.0.0.1"`) {
		t.Fatal("bouton « ajouter mon IP » absent")
	}
	baTok := formToken(t, body, "site_basic_auth")
	cfTok := formToken(t, ipPage, "site_cloudflare")
	_, body = e.postForm(t, "/site/www.example.test/security", url.Values{"site_basic_auth[isActive]": {"1"}, "site_basic_auth[userName]": {""},
		"site_basic_auth[password]": {"pw"}, "site_basic_auth[whitelistedIps]": {"1.2.3.4/24;deny all"}, "site_basic_auth[_token]": {baTok}})
	if !strings.Contains(body, "User Name: This value is not valid.") || !strings.Contains(body, "Whitelisted IPs: This value is not valid.") || len(run.Calls) != 0 {
		t.Fatalf("violations : %v", run.Names())
	}
	if strings.Contains(body, `name="site_basic_auth[password]" class="form-control form-control-lg" placeholder="********" value=`) {
		t.Fatal("mot de passe réaffiché")
	}
	resp, _ := e.postForm(t, "/site/www.example.test/security", url.Values{"site_basic_auth[isActive]": {"1"}, "site_basic_auth[userName]": {"john"},
		"site_basic_auth[password]": {"s3cret!"}, "site_basic_auth[whitelistedIps]": {""}, "site_basic_auth[_token]": {baTok}})
	if resp.StatusCode != 302 || resp.Header.Get("Location") != "/site/www.example.test/protection/access" || eventCount(e, "SITE_BASIC_AUTHENTIFICATION_SETTINGS") != 1 {
		t.Fatalf("basic auth : %d", resp.StatusCode)
	}
	if _, wrote := system.Written(run.Snapshot(), "/etc/nginx/basic-auth/www.example.test"); !wrote {
		t.Fatal("fichier de mots de passe non écrit")
	}
	_, body = e.get(t, "/site/www.example.test/protection/access")
	if !strings.Contains(body, "Basic Authentication settings have been saved.") || !strings.Contains(body, `value="john"`) || strings.Contains(body, "s3cret!") {
		t.Fatal("page après enregistrement")
	}
	resp, _ = e.postForm(t, "/site/www.example.test/security", url.Values{"site_cloudflare[allowTrafficFromCloudflareOnly]": {"1"}, "site_cloudflare[_token]": {cfTok}})
	if resp.StatusCode != 302 || resp.Header.Get("Location") != "/site/www.example.test/protection/ip-addresses" || eventCount(e, "EVENT_SITE_CLOUDFLARE_SETTINGS") != 1 {
		t.Fatal("Cloudflare")
	}
	var cf bool
	e.p.DB.QueryRow(`SELECT allow_traffic_from_cloudflare_only FROM site WHERE domain_name = 'www.example.test'`).Scan(&cf)
	if !cf {
		t.Fatal("Cloudflare non enregistré")
	}
}

// IP et robots bloqués : ajout depuis les rubriques IP Addresses et Bots (mêmes adresses POST
// qu'avant G-108), refus des saisies invalides affiché dans la rubrique, retraits par lien GET
// avec jeton (ancien) et par formulaire POST (rubriques), jeton exigé dans les deux cas.
func TestBlockedIPAndBotPages(t *testing.T) {
	e, _ := securityEnv(t)
	_, body := e.get(t, "/site/www.example.test/protection/ip-addresses")
	tok := formToken(t, body, "site_blocked_ip")
	_, body = e.postForm(t, "/site/www.example.test/security/blocked/ip/new", url.Values{"site_blocked_ip[ip]": {"198.51.100.0/24"}, "site_blocked_ip[_token]": {tok}})
	if !strings.Contains(body, "IP: This value is not valid.") || !strings.Contains(body, "data-protection-ips") {
		t.Fatal("plage CIDR acceptée, ou erreur hors de la rubrique")
	}
	resp, _ := e.postForm(t, "/site/www.example.test/security/blocked/ip/new", url.Values{"site_blocked_ip[ip]": {"2001:DB8::9"}, "site_blocked_ip[_token]": {tok}})
	if resp.StatusCode != 302 || resp.Header.Get("Location") != "/site/www.example.test/protection/ip-addresses" || eventCount(e, "SITE_BLOCKED_IP_ADD") != 1 {
		t.Fatalf("ajout : %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	_, body = e.get(t, "/site/www.example.test/protection/bots")
	btok := formToken(t, body, "site_blocked_bot")
	_, body = e.postForm(t, "/site/www.example.test/security/blocked/bot/new", url.Values{"site_blocked_bot[name]": {"x) { return 200; }"}, "site_blocked_bot[_token]": {btok}})
	if !strings.Contains(body, "Bot Name: This value is not valid.") || !strings.Contains(body, "data-protection-bots") {
		t.Fatal("injection acceptée, ou erreur hors de la rubrique")
	}
	resp, _ = e.postForm(t, "/site/www.example.test/security/blocked/bot/new", url.Values{"site_blocked_bot[name]": {"FatBot"}, "site_blocked_bot[_token]": {btok}})
	if resp.Header.Get("Location") != "/site/www.example.test/protection/bots" {
		t.Fatalf("ajout du robot : %s", resp.Header.Get("Location"))
	}
	_, body = e.get(t, "/site/www.example.test/protection/bots") // message flash : sur la page suivante
	_, ipBody := e.get(t, "/site/www.example.test/protection/ip-addresses")
	if !strings.Contains(ipBody, "2001:db8::9") || !strings.Contains(body, "FatBot") || !strings.Contains(body, "Bot has been added.") {
		t.Fatal("listes")
	}
	// Retraits par formulaire POST (rubriques) : jeton exigé, retour à la rubrique.
	for _, c := range []struct{ kind, page, section, event string }{
		{"ip", ipBody, "ip-addresses", "SITE_BLOCKED_IP_DELETE"}, {"bot", body, "bots", "SITE_BLOCKED_BOT_DELETE"},
	} {
		m := regexp.MustCompile(`<form method="post" action="(/site/www\.example\.test/security/blocked/` + c.kind + `/delete/\d+)"[^>]*data-protection-delete>\s*<input type="hidden" name="_token" value="([^"]+)"`).FindStringSubmatch(c.page)
		if m == nil {
			t.Fatalf("formulaire de retrait %s absent", c.kind)
		}
		if resp := e.post(t, m[1], url.Values{"_token": {"faux"}}); resp.StatusCode != 403 || eventCount(e, c.event) != 0 {
			t.Fatalf("retrait %s sans jeton valide : %d", c.kind, resp.StatusCode)
		}
		if resp := e.post(t, m[1], url.Values{"_token": {m[2]}}); resp.Header.Get("Location") != "/site/www.example.test/protection/"+c.section || eventCount(e, c.event) != 1 {
			t.Fatalf("retrait %s : %s", c.kind, resp.Header.Get("Location"))
		}
	}
	// Ancien lien GET avec jeton : toujours accepté (favoris, anciennes pages en cache).
	e.postForm(t, "/site/www.example.test/security/blocked/ip/new", url.Values{"site_blocked_ip[ip]": {"192.0.2.77"}, "site_blocked_ip[_token]": {tok}})
	var id int64
	e.p.DB.QueryRow(`SELECT id FROM blocked_ip WHERE ip = '192.0.2.77'`).Scan(&id)
	_, ipBody = e.get(t, "/site/www.example.test/protection/ip-addresses")
	legacy := regexp.MustCompile(`name="_token" value="([^"]+)"`).FindAllStringSubmatch(ipBody, -1)
	var ipDeleteTok string
	for _, m := range legacy {
		ipDeleteTok = m[1] // dernier formulaire de la page : retrait de la seule IP
	}
	// POST seulement (G-198) : le formulaire de retrait de la page, jeton du formulaire.
	if resp, _ := e.action(t, "/site/www.example.test/security/blocked/ip/delete/"+itoa(id), html.UnescapeString(ipDeleteTok)); resp.Header.Get("Location") != "/site/www.example.test/protection/ip-addresses" || eventCount(e, "SITE_BLOCKED_IP_DELETE") != 2 {
		t.Fatalf("retrait : %s", resp.Header.Get("Location"))
	}
	if resp, _ := e.action(t, "/site/www.example.test/security/blocked/ip/delete/1", ""); resp.StatusCode != 403 {
		t.Fatal("suppression sans jeton")
	}
}

// Anciennes pages GET de Security (G-108, lot R2) : redirigées vers les rubriques de l'onglet
// Protection.
func TestSecurityLegacyPagesRedirect(t *testing.T) {
	e, run := securityEnv(t)
	for from, to := range map[string]string{
		"/site/www.example.test/security":                 "/site/www.example.test/protection",
		"/site/www.example.test/security/blocked/ip/new":  "/site/www.example.test/protection/ip-addresses",
		"/site/www.example.test/security/blocked/bot/new": "/site/www.example.test/protection/bots",
	} {
		if resp, _ := e.get(t, from); resp.StatusCode != 302 || resp.Header.Get("Location") != to {
			t.Errorf("%s : %d vers %q, attendu %q", from, resp.StatusCode, resp.Header.Get("Location"), to)
		}
	}
	if len(run.Calls) != 0 {
		t.Fatal("commande lancée par une redirection")
	}
}

// TestCloudflareOnlyRefusedWithoutIPList (G-063) : liste des adresses de Cloudflare vide et
// impossible à télécharger : le panneau refuse l'activation avec un message, sans toucher au
// vhost ni à la base.
func TestCloudflareOnlyRefusedWithoutIPList(t *testing.T) {
	e, run := securityEnv(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	file := filepath.Join(t.TempDir(), "ips")
	os.WriteFile(file, nil, 0o644)
	e.p.Cloudflare = &sitesecurity.Cloudflare{Run: run, URLs: []string{srv.URL + "/v4", srv.URL + "/v6"}, File: file}
	_, page := e.get(t, "/site/www.example.test/protection/ip-addresses")
	cfTok := formToken(t, page, "site_cloudflare")
	resp, body := e.postForm(t, "/site/www.example.test/security", url.Values{"site_cloudflare[allowTrafficFromCloudflareOnly]": {"1"}, "site_cloudflare[_token]": {cfTok}})
	if resp.StatusCode != 200 || eventCount(e, "EVENT_SITE_CLOUDFLARE_SETTINGS") != 0 || len(run.Calls) != 0 {
		t.Fatalf("activation acceptée : %d %v", resp.StatusCode, run.Names())
	}
	var cf bool
	e.p.DB.QueryRow(`SELECT allow_traffic_from_cloudflare_only FROM site WHERE domain_name = 'www.example.test'`).Scan(&cf)
	if cf {
		t.Fatal("Cloudflare enregistré malgré une liste vide")
	}
	if !strings.Contains(html.UnescapeString(body), "list of Cloudflare IP addresses is empty") || !strings.Contains(body, "data-protection-origin") {
		t.Fatal("message absent")
	}
}
