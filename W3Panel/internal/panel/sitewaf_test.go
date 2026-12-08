package panel

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"w3panel/internal/account"
	"w3panel/internal/session"
	"w3panel/internal/sitesecurity"
	"w3panel/internal/system"
	"w3panel/internal/waf"
)

const (
	wafPage       = "/site/www.example.test/firewall"
	wafStatusOK   = "loaded nginx=1.30.6 modsecurity=3.0.17 crs=4.25.2\n"
	wafStatusNone = "unavailable Pas de module ModSecurity livré pour ce système : pare-feu applicatif indisponible.\n"
	// Droit du pare-feu visible dans la navigation : entrée du pare-feu applicatif (adresse
	// « modsecurity ») de la sous-navigation de l'onglet Protection (G-108, G-141).
	wafTabLink = `href="/site/www.example.test/protection/modsecurity"`
	// Rubriques de l'onglet Protection (G-108, lot R3) : les formulaires sont toujours envoyés à
	// wafPage, la page GET y redirige.
	wafSettingsPage = "/site/www.example.test/protection/modsecurity"
	wafEventsPage   = "/site/www.example.test/protection/events"
)

// wafSetup : site statique dont le vhost a {{settings}} dans son bloc 443 (rendu possible),
// faux système qui répond « module et règles chargés ».
func wafSetup(t *testing.T) (*env, *system.Fake, int64) {
	t.Helper()
	e := setup(t)
	fake := &system.Fake{Responses: map[string]system.FakeResponse{"pare-feu applicatif : status": {Result: system.Result{Stdout: []byte(wafStatusOK)}}}}
	e.p.System = fake
	e.p.VhostDir = t.TempDir()
	siteID := e.seedSite(t)
	if _, err := e.p.DB.Exec(`UPDATE site SET type = 'static', varnish_cache = 0, vhost_template = ? WHERE id = ?`,
		"server {\n  listen 443 ssl http2;\n{{server_name}}\n{{settings}}\n}\n", siteID); err != nil {
		t.Fatal(err)
	}
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	return e, fake, siteID
}

// wafEvent : données du dernier événement d'audit de ce nom.
func wafEvent(t *testing.T, e *env, name string) string {
	t.Helper()
	var ev string
	e.p.DB.QueryRow(`SELECT event_data FROM event WHERE event_name = ? ORDER BY id DESC LIMIT 1`, name).Scan(&ev)
	return ev
}

// G-102 : onglet du pare-feu pour l'administrateur : réglages appliqués (fichier du site,
// sync, vhost), audit ; exclusions ajoutées (saisies contrôlées) et retirées (jeton exigé).
func TestSiteWAFAdmin(t *testing.T) {
	e, fake, siteID := wafSetup(t)
	e.login(t, "admin", "admin123!")
	if _, body := e.get(t, "/site/www.example.test/protection"); !strings.Contains(body, wafTabLink) {
		t.Fatal("onglet absent pour l'administrateur")
	}
	resp, body := e.get(t, wafSettingsPage)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `name="site_waf_settings[mode]"`) || !strings.Contains(body, `name="site_waf_exclusion[ruleId]"`) ||
		!strings.Contains(body, `href="`+protectionPage+`" aria-current="page"`) || !strings.Contains(body, `href="`+wafSettingsPage+`" aria-current="page"`) || strings.Contains(body, "data-waf-unavailable") {
		t.Fatalf("page : %d", resp.StatusCode)
	}
	post := func(form string, v url.Values) *http.Response {
		_, b := e.get(t, wafSettingsPage)
		v.Set(form+"[_token]", formToken(t, b, form))
		r, _ := e.postForm(t, wafPage, v)
		return r
	}

	// Activation en Detection avec le profil WordPress.
	fake.Calls = nil
	if r := post("site_waf_settings", url.Values{"site_waf_settings[mode]": {"detection"}, "site_waf_settings[profile]": {"wordpress"}}); r.Header.Get("Location") != wafSettingsPage {
		t.Fatalf("réglages : %d %q", r.StatusCode, r.Header.Get("Location"))
	}
	names := strings.Join(fake.Names(), " | ")
	if !strings.Contains(names, "pare-feu applicatif : sync") || !strings.Contains(names, "nginx -t | systemctl reload nginx") {
		t.Fatalf("commandes : %s", names)
	}
	if conf, ok := system.Written(fake.Snapshot(), system.WAFSiteFile("www.example.test")); !ok ||
		!strings.Contains(string(conf.Content), "SecRuleEngine DetectionOnly") || !strings.Contains(string(conf.Content), "wordpress-rule-exclusions-plugin_enabled=1") {
		t.Fatalf("fichier du site : %q", conf.Content)
	}
	if ev := wafEvent(t, e, EventSiteWAFUpdate); !strings.Contains(ev, `"mode":"detection"`) || !strings.Contains(ev, `"profile":"wordpress"`) || !strings.Contains(ev, `"site":"www.example.test"`) {
		t.Fatalf("audit : %q", ev)
	}
	if _, body = e.get(t, wafSettingsPage); !strings.Contains(body, "Application Firewall settings have been saved.") || !strings.Contains(body, `<option value="detection" selected="selected">`) {
		t.Fatal("page après enregistrement")
	}

	// Exclusions : saisies refusées sans rien lancer, puis ajout.
	fake.Calls = nil
	for _, c := range []struct{ rule, path, want string }{
		{"10001", "", "the rule ID must be"},
		{"94210a", "", "the rule ID must be"},
		{"942100", `/x" "id:1,phase:1,deny`, "the path must start with /"},
		{"942100", "/a b", "the path must start with /"},
	} {
		post("site_waf_exclusion", url.Values{"site_waf_exclusion[ruleId]": {c.rule}, "site_waf_exclusion[path]": {c.path}})
		if _, b := e.get(t, wafSettingsPage); strings.Contains(b, "The exclusion has been added.") {
			t.Errorf("%q %q accepté", c.rule, c.path)
		}
	}
	_, b := e.get(t, wafSettingsPage)
	v := url.Values{"site_waf_exclusion[_token]": {formToken(t, b, "site_waf_exclusion")}, "site_waf_exclusion[ruleId]": {"10001"}}
	if _, page := e.postForm(t, wafPage, v); !strings.Contains(page, "the rule ID must be a rule of the OWASP Core Rule Set") {
		t.Error("message de saisie absent")
	}
	if n := len(fake.Snapshot()); n != 0 && strings.Contains(strings.Join(fake.Names(), ","), "sync") {
		t.Errorf("saisie refusée : commandes lancées %v", fake.Names())
	}
	if r := post("site_waf_exclusion", url.Values{"site_waf_exclusion[ruleId]": {"942100"}, "site_waf_exclusion[path]": {"/wp-admin/"}, "site_waf_exclusion[note]": {"éditeur"}}); r.Header.Get("Location") != wafSettingsPage {
		t.Fatalf("ajout : %d", r.StatusCode)
	}
	if ev := wafEvent(t, e, EventSiteWAFExclusionAdd); !strings.Contains(ev, `"ruleId":942100`) || !strings.Contains(ev, `"path":"/wp-admin/"`) {
		t.Fatalf("audit de l'ajout : %q", ev)
	}
	cur, _ := (&waf.Service{DB: e.p.DB}).Get(context.Background(), siteID)
	if len(cur.Exclusions) != 1 || cur.Exclusions[0].Path != "/wp-admin/" || cur.Mode != waf.ModeDetection || cur.Profile != waf.ProfileWordPress {
		t.Fatalf("enregistré : %+v", cur)
	}
	_, body = e.get(t, wafSettingsPage)
	if !strings.Contains(body, "/wp-admin/") || !strings.Contains(body, "éditeur") {
		t.Fatal("exclusion non affichée")
	}

	// Même règle pour tout le site : seule l'exclusion désignée (règle et chemin) sera retirée.
	if r := post("site_waf_exclusion", url.Values{"site_waf_exclusion[ruleId]": {"942100"}}); r.Header.Get("Location") != wafSettingsPage {
		t.Fatalf("ajout pour tout le site : %d", r.StatusCode)
	}
	_, body = e.get(t, wafSettingsPage)

	// Suppression : jeton exigé.
	tok := regexp.MustCompile(`name="_token" value="([^"]+)"`).FindStringSubmatch(body)
	if tok == nil {
		t.Fatal("jeton de suppression absent")
	}
	del := url.Values{"ruleId": {"942100"}, "path": {"/wp-admin/"}}
	if r := e.post(t, wafPage+"/exclusion/delete", del); r.StatusCode != http.StatusForbidden {
		t.Fatalf("sans jeton : %d", r.StatusCode)
	}
	del.Set("_token", tok[1])
	if r := e.post(t, wafPage+"/exclusion/delete", del); r.Header.Get("Location") != wafSettingsPage {
		t.Fatalf("suppression : %d", r.StatusCode)
	}
	if ev := wafEvent(t, e, EventSiteWAFExclusionDelete); !strings.Contains(ev, `"ruleId":942100`) {
		t.Fatalf("audit de la suppression : %q", ev)
	}
	if cur, _ = (&waf.Service{DB: e.p.DB}).Get(context.Background(), siteID); len(cur.Exclusions) != 1 || cur.Exclusions[0].Path != "" {
		t.Fatalf("exclusions restantes : %+v", cur.Exclusions)
	}
}

// Droits (G-120, G-121) : pare-feu du site à l'administrateur, au gestionnaire de sites et à
// l'Utilisateur rattaché au site ; Utilisateur d'un autre site refusé (cloisonnement). Refus :
// retour à l'accueil, onglet caché, rien lancé, rien enregistré.
func TestSiteWAFRights(t *testing.T) {
	e, fake, siteID := wafSetup(t)
	e.addUser(t, "sam", "sam12345!", account.RoleSiteManager, false, "SSSSSSSSSSSSSSSS")
	bob := e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "BBBBBBBBBBBBBBBB")
	e.addUser(t, "eve", "eve12345!", account.RoleUser, false, "EEEEEEEEEEEEEEEE")
	if _, err := e.p.DB.Exec(`INSERT INTO user_sites (user_id, site_id) VALUES (?, ?)`, bob, siteID); err != nil {
		t.Fatal(err)
	}
	e.login(t, "eve", "eve12345!")
	if _, body := e.get(t, "/site/www.example.test/protection"); strings.Contains(body, wafTabLink) {
		t.Error("autre client : onglet affiché")
	}
	fake.Calls = nil // la page des réglages lit l'état de Redis
	for _, resp := range requestAs(t, e, wafPage) {
		if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/" {
			t.Errorf("autre client : %s → %d %q", wafPage, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
	if resp := e.post(t, wafPage+"/exclusion/delete", url.Values{"ruleId": {"942100"}}); resp.StatusCode == http.StatusOK {
		t.Errorf("autre client : suppression → %d", resp.StatusCode)
	}
	if n := len(fake.Snapshot()); n != 0 {
		t.Errorf("autre client : %d commande(s) lancée(s)", n)
	}

	// Gestionnaire de sites puis Utilisateur rattaché : onglet, enregistrement, audit à son rôle.
	for _, c := range []struct {
		user, pass, role string
		mode             waf.Mode
	}{
		{"sam", "sam12345!", account.RoleSiteManager, waf.ModeBlocking},
		{"bob", "bob12345!", account.RoleUser, waf.ModeDetection},
	} {
		e.login(t, c.user, c.pass)
		if _, body := e.get(t, "/site/www.example.test/protection"); !strings.Contains(body, wafTabLink) {
			t.Errorf("%s : onglet caché", c.user)
		}
		fake.Calls = nil
		_, body := e.get(t, wafSettingsPage)
		v := url.Values{"site_waf_settings[_token]": {formToken(t, body, "site_waf_settings")}, "site_waf_settings[mode]": {string(c.mode)}, "site_waf_settings[profile]": {"none"}}
		if r, _ := e.postForm(t, wafPage, v); r.Header.Get("Location") != wafSettingsPage {
			t.Fatalf("%s : %d", c.user, r.StatusCode)
		}
		if cur, _ := (&waf.Service{DB: e.p.DB}).Get(context.Background(), siteID); cur.Mode != c.mode {
			t.Fatalf("%s : réglages non enregistrés : %+v", c.user, cur)
		}
		var role string
		e.p.DB.QueryRow(`SELECT user_role FROM event WHERE event_name = ? ORDER BY id DESC LIMIT 1`, EventSiteWAFUpdate).Scan(&role)
		if role != c.role {
			t.Errorf("%s : audit au rôle %q", c.user, role)
		}
	}
}

// Module absent : avertissement sur la page ; activation refusée, rien d'enregistré.
func TestSiteWAFUnavailable(t *testing.T) {
	e, fake, siteID := wafSetup(t)
	fake.Responses["pare-feu applicatif : status"] = system.FakeResponse{Result: system.Result{Stdout: []byte(wafStatusNone)}}
	e.login(t, "admin", "admin123!")
	_, body := e.get(t, wafSettingsPage)
	if !strings.Contains(body, "data-waf-unavailable") || !strings.Contains(body, "Pas de module ModSecurity livré") {
		t.Fatal("avertissement absent")
	}
	v := url.Values{"site_waf_settings[_token]": {formToken(t, body, "site_waf_settings")}, "site_waf_settings[mode]": {"blocking"}, "site_waf_settings[profile]": {"none"}}
	_, page := e.postForm(t, wafPage, v)
	if !strings.Contains(page, "the application firewall is not available on this server") {
		t.Error("message d'erreur absent")
	}
	if cur, _ := (&waf.Service{DB: e.p.DB}).Get(context.Background(), siteID); cur.Mode != waf.ModeOff {
		t.Errorf("enregistré : %+v", cur)
	}
	if strings.Contains(strings.Join(fake.Names(), ","), "sync") {
		t.Errorf("commandes : %v", fake.Names())
	}
}

// G-103 : derniers événements (journal réel lu par « audit ») : affichés échappés, plus récent
// d'abord ; exclusion d'une règle depuis un événement (site, chemin), bouton retiré une fois
// la règle exclue ; blocage de l'adresse (jeton exigé, audit, retour à l'onglet).
func TestSiteWAFEvents(t *testing.T) {
	e, fake, siteID := wafSetup(t)
	logData, err := os.ReadFile("../waf/testdata/audit-blocking.log")
	if err != nil {
		t.Fatal(err)
	}
	fake.Responses["pare-feu applicatif : audit"] = system.FakeResponse{Result: system.Result{Stdout: logData}}
	e.login(t, "admin", "admin123!")
	_, body := e.get(t, wafEventsPage)
	if strings.Contains(body, "<script>alert") || !strings.Contains(body, "&lt;script&gt;alert") {
		t.Fatal("données de l'événement non échappées")
	}
	if strings.Count(body, "data-waf-event>") != 7 || !strings.Contains(body, "Blocked 403") || !strings.Contains(body, "/download?file=../../../../etc/passwd") ||
		strings.Index(body, "/upload") > strings.Index(body, "/download?file") {
		t.Fatal("événements absents ou dans le désordre")
	}
	if strings.Contains(body, `name="site_waf_exclusion[ruleId]" value="949110"`) {
		t.Fatal("règle d'évaluation proposée à l'exclusion")
	}
	var audit []string
	for _, c := range fake.Snapshot() {
		if c.Name == "pare-feu applicatif : audit" {
			audit = append(audit, strings.Join(c.Args, " "))
		}
	}
	if strings.Join(audit, ",") != "audit www.example.test" {
		t.Fatalf("lecture du journal : %v", audit)
	}

	// Exclusion de 913100 (scanner) pour tout le site, depuis l'événement.
	tok := formToken(t, body, "site_waf_exclusion")
	v := url.Values{"site_waf_exclusion[_token]": {tok}, "site_waf_exclusion[ruleId]": {"913100"}, "site_waf_exclusion[note]": {"Event Tue Nov 17 19:22:27 2026"}}
	if r, _ := e.postForm(t, wafPage, v); r.Header.Get("Location") != wafSettingsPage {
		t.Fatalf("exclusion depuis un événement : %d", r.StatusCode)
	}
	cur, _ := (&waf.Service{DB: e.p.DB}).Get(context.Background(), siteID)
	if len(cur.Exclusions) != 1 || cur.Exclusions[0].RuleID != 913100 || cur.Exclusions[0].Path != "" || cur.Exclusions[0].Note != "Event Tue Nov 17 19:22:27 2026" {
		t.Fatalf("exclusion : %+v", cur.Exclusions)
	}
	_, body = e.get(t, wafEventsPage)
	if strings.Contains(body, `name="site_waf_exclusion[ruleId]" value="913100"`) {
		t.Error("règle exclue encore proposée")
	}
	// Exclusion par chemin proposée pour /download (chemin sans encodage), pas pour l'URL
	// encodée de la page d'accueil (chemin « / » accepté).
	if !strings.Contains(body, `name="site_waf_exclusion[path]" value="/download"`) || !strings.Contains(body, `name="site_waf_exclusion[path]" value="/"`) {
		t.Error("exclusion par chemin non proposée")
	}

	// Blocage de l'adresse : jeton exigé, puis enregistré, audité, retour à l'onglet.
	blockTok := regexp.MustCompile(`action="/site/www.example.test/firewall/block-ip"[^>]*>\s*<input type="hidden" name="_token" value="([^"]+)"`).FindStringSubmatch(body)
	if blockTok == nil {
		t.Fatal("bouton de blocage absent")
	}
	if r := e.post(t, wafPage+"/block-ip", url.Values{"ip": {"203.0.113.7"}}); r.StatusCode != http.StatusForbidden {
		t.Fatalf("sans jeton : %d", r.StatusCode)
	}
	if r := e.post(t, wafPage+"/block-ip", url.Values{"_token": {blockTok[1]}, "ip": {"203.0.113.7"}}); r.Header.Get("Location") != wafEventsPage {
		t.Fatalf("blocage : %d", r.StatusCode)
	}
	var ip string
	e.p.DB.QueryRow(`SELECT ip FROM blocked_ip WHERE site_id = ?`, siteID).Scan(&ip)
	if ip != "203.0.113.7" || !strings.Contains(wafEvent(t, e, "SITE_BLOCKED_IP_ADD"), `"ip":"203.0.113.7"`) {
		t.Fatalf("adresse bloquée : %q", ip)
	}
	if r := e.post(t, wafPage+"/block-ip", url.Values{"_token": {blockTok[1]}, "ip": {"pas une adresse"}}); r.Header.Get("Location") != wafEventsPage {
		t.Fatalf("adresse invalide : %d", r.StatusCode)
	}
	if _, body = e.get(t, wafEventsPage); !strings.Contains(body, "This value is not valid.") {
		t.Error("adresse invalide : message absent")
	}

	// Site réservé à Cloudflare (G-107) : l'adresse du journal est celle du visiteur (real_ip),
	// le blocage reste proposé.
	e.p.DB.Exec(`UPDATE site SET allow_traffic_from_cloudflare_only = 1 WHERE id = ?`, siteID)
	if _, body = e.get(t, wafEventsPage); !strings.Contains(body, "data-waf-block-ip") {
		t.Error("Cloudflare seulement : bouton de blocage absent")
	}

	// Journal abîmé : lignes ignorées signalées ; lecture impossible : message.
	fake.Responses["pare-feu applicatif : audit"] = system.FakeResponse{Result: system.Result{Stdout: append([]byte("{coupé\n"), logData...)}}
	if _, body = e.get(t, wafEventsPage); !strings.Contains(body, "1 unreadable lines were skipped.") || strings.Count(body, "data-waf-event>") != 7 {
		t.Error("journal abîmé")
	}
	fake.Responses["pare-feu applicatif : audit"] = system.FakeResponse{Err: errors.New("code 2")}
	if _, body = e.get(t, wafEventsPage); !strings.Contains(body, "The firewall log could not be read.") {
		t.Error("lecture impossible : message absent")
	}
}

// Blocage depuis l'onglet : refusé (sans rien enregistrer) au gestionnaire sans le droit et à
// l'Utilisateur du site.
func TestSiteWAFBlockIPRights(t *testing.T) {
	e, _, siteID := wafSetup(t)
	e.addUser(t, "sam", "sam12345!", account.RoleSiteManager, false, "SSSSSSSSSSSSSSSS")
	bob := e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "BBBBBBBBBBBBBBBB")
	e.p.DB.Exec(`INSERT INTO user_sites (user_id, site_id) VALUES (?, ?)`, bob, siteID)
	// Gestionnaire de sites et Utilisateur rattaché (droit sur le pare-feu du site, G-120, G-121) :
	// arrêtés par le jeton CSRF absent ; rien n'est bloqué.
	for _, u := range [][2]string{{"sam", "sam12345!"}, {"bob", "bob12345!"}} {
		e.login(t, u[0], u[1])
		if r := e.post(t, wafPage+"/block-ip", url.Values{"ip": {"203.0.113.7"}}); r.StatusCode != http.StatusForbidden {
			t.Errorf("%s sans jeton : %d", u[0], r.StatusCode)
		}
	}
	var n int
	e.p.DB.QueryRow(`SELECT COUNT(*) FROM blocked_ip`).Scan(&n)
	if n != 0 {
		t.Fatalf("%d adresse(s) bloquée(s)", n)
	}
}

// G-107 (L237), pour tous les sites : adresse du visiteur = celle du journal (real_ip) ;
// CF-Connecting-IP seulement pour une ligne dont l'adresse est encore celle de Cloudflare
// (journal d'avant la 0.4.16) ; en-tête forgé par une connexion directe ignoré (l'adresse de
// connexion est bloquable) ; Cloudflare sans en-tête : adresse inconnue, pas de blocage.
func TestSiteWAFEventsCloudflare(t *testing.T) {
	e, fake, _ := wafSetup(t)
	ips := filepath.Join(t.TempDir(), "ips")
	os.WriteFile(ips, []byte("allow 173.245.48.0/20;\ndeny all;\n"), 0o644)
	e.p.Cloudflare = &sitesecurity.Cloudflare{File: ips}
	line := func(client, header, uri string) string {
		return `{"transaction":{"client_ip":"` + client + `","time_stamp":"Tue Nov 17 19:22:27 2026","is_interrupted":true,"request":{"method":"GET","uri":"` + uri + `","headers":{"CF-Connecting-IP":"` + header + `"}},"response":{"http_code":403},"messages":[{"message":"SQL Injection Attack Detected via libinjection","details":{"ruleId":"942100","data":"x"}}]}}` + "\n"
	}
	fake.Responses["pare-feu applicatif : audit"] = system.FakeResponse{Result: system.Result{Stdout: []byte(
		line("203.0.113.5", "198.51.100.1", "/forge") + line("173.245.48.10", "198.51.100.2", "/ancien") +
			line("198.51.100.3", "198.51.100.3", "/realip") + line("173.245.48.11", "", "/sans-entete"))}}
	e.login(t, "admin", "admin123!")
	_, body := e.get(t, wafEventsPage)
	for _, ip := range []string{"203.0.113.5", "198.51.100.2", "198.51.100.3"} {
		if strings.Count(body, `name="ip" value="`+ip+`"`) != 1 {
			t.Errorf("blocage de %s absent", ip)
		}
	}
	if strings.Count(body, "data-waf-block-ip") != 3 || strings.Contains(body, `value="198.51.100.1"`) || strings.Contains(body, `value="173.245.48.`) {
		t.Fatalf("blocage : %d bouton(s)", strings.Count(body, "data-waf-block-ip"))
	}
	if strings.Count(body, "unknown visitor") != 1 || strings.Count(body, "via Cloudflare") != 3 || !strings.Contains(body, "via Cloudflare 173.245.48.10") {
		t.Error("passage par Cloudflare mal signalé")
	}
}

// G-104, G-108, G-115 : page Protection du serveur réservée à l'administrateur (état, règles,
// mode des nouveaux sites, sites analysés) ; rubrique Rights retirée et redirigée ; gestionnaire
// de sites et Utilisateur refusés partout, même avec les clés des anciens droits en base et un
// jeton valide ; lien du menu caché.
func TestWAFAdminPage(t *testing.T) {
	e, fake, siteID := wafSetup(t)
	sam := e.addUser(t, "sam", "sam12345!", account.RoleSiteManager, false, "SSSSSSSSSSSSSSSS")
	bob := e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "BBBBBBBBBBBBBBBB")
	e.p.DB.Exec(`INSERT INTO w3panel_site_waf (site_id, created_at, updated_at, mode, profile) VALUES (?, '2026-11-17 00:00:00', '2026-11-17 00:00:00', 'blocking', 'wordpress')`, siteID)
	// Formulaires envoyés à l'ancienne adresse (traitement inchangé) ; pages : rubriques de la
	// page Protection du serveur (G-108, lot R4).
	const page = "/application-firewall"
	const (
		general  = "/protection"
		rules    = "/protection/modsecurity"
		newSites = "/protection/new-sites"
		sites    = "/protection/sites"
		rights   = "/protection/rights"
	)

	e.login(t, "admin", "admin123!")
	if r, _ := e.get(t, page); r.Header.Get("Location") != general {
		t.Fatalf("ancienne page : %q", r.Header.Get("Location"))
	}
	if r, _ := e.get(t, rights); r.Header.Get("Location") != general {
		t.Fatalf("ancienne rubrique Rights : %q", r.Header.Get("Location"))
	}
	resp, body := e.get(t, general)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "4.25.2") || !strings.Contains(body, `href="/protection" aria-current="page"`) || !strings.Contains(body, "data-protection-server-cloudflare") ||
		strings.Contains(body, `href="/protection/rights"`) || strings.Contains(body, "Site managers") {
		t.Fatalf("rubrique General de l'administrateur : %d", resp.StatusCode)
	}
	if _, b := e.get(t, sites); !strings.Contains(b, `href="/site/www.example.test/protection/modsecurity"`) || !strings.Contains(b, ">WordPress</td>") {
		t.Fatal("rubrique Sites")
	}
	if _, b := e.get(t, "/admin/firewall"); !strings.Contains(b, ">Network Firewall</a>") {
		t.Error("onglet Network Firewall")
	}
	_, body = e.get(t, rules)
	if !strings.Contains(body, `name="waf_global[paranoia]"`) || strings.Contains(body, `name="waf_default_mode[mode]"`) || strings.Contains(body, "managers") {
		t.Fatal("rubrique ModSecurity")
	}
	v := url.Values{"waf_global[_token]": {formToken(t, body, "waf_global")}, "waf_global[paranoia]": {"2"}, "waf_global[inbound]": {"10"}, "waf_global[outbound]": {"4"}}
	fake.Calls = nil
	if r, _ := e.postForm(t, page, v); r.Header.Get("Location") != rules {
		t.Fatalf("réglages globaux : %d %q", r.StatusCode, r.Header.Get("Location"))
	}
	if w, ok := system.Written(fake.Snapshot(), waf.SettingsFile); !ok || !strings.Contains(string(w.Content), "blocking_paranoia_level=2") {
		t.Fatalf("settings.conf : %q", w.Content)
	}
	if ev := wafEvent(t, e, EventWAFGlobalUpdate); !strings.Contains(ev, `"paranoiaLevel":2`) || strings.Contains(ev, "managers") {
		t.Fatalf("audit : %q", ev)
	}
	// Retour hostile : rubrique par défaut.
	v.Set("waf_global[paranoia]", "3")
	v.Set("_return", "https://exemple.invalid/")
	if r, _ := e.postForm(t, page, v); r.Header.Get("Location") != rules {
		t.Fatalf("_return hostile : %q", r.Header.Get("Location"))
	}
	e.p.DB.Exec(`UPDATE config SET value = '2' WHERE "key" = ?`, waf.ConfigParanoiaKey)
	// Valeur hors liste : refusée.
	_, body = e.get(t, rules)
	v = url.Values{"waf_global[_token]": {formToken(t, body, "waf_global")}, "waf_global[paranoia]": {"9"}, "waf_global[inbound]": {"10"}, "waf_global[outbound]": {"4"}}
	e.postForm(t, page, v)
	if g, _ := waf.GetGlobal(context.Background(), e.p.DB); g.Paranoia != 2 {
		t.Fatalf("valeur hors liste enregistrée : %+v", g)
	}
	// Mode des nouveaux sites (administrateur) ; Blocking jamais d'office.
	_, body = e.get(t, newSites)
	if r, _ := e.postForm(t, page, url.Values{"waf_default_mode[_token]": {formToken(t, body, "waf_default_mode")}, "waf_default_mode[mode]": {"detection"}}); r.Header.Get("Location") != newSites {
		t.Fatalf("mode des nouveaux sites : %d", r.StatusCode)
	}
	if ev := wafEvent(t, e, EventWAFDefaultModeUpdate); !strings.Contains(ev, `"mode":"detection"`) {
		t.Fatalf("audit : %q", ev)
	}
	_, body = e.get(t, newSites)
	e.postForm(t, page, url.Values{"waf_default_mode[_token]": {formToken(t, body, "waf_default_mode")}, "waf_default_mode[mode]": {"blocking"}})
	if g, _ := waf.GetGlobal(context.Background(), e.p.DB); g.DefaultMode != waf.ModeDetection {
		t.Fatalf("Blocking accepté : %+v", g)
	}

	// Gestionnaire et Utilisateur : refusés partout, même avec les clés des anciens droits.
	e.p.DB.Exec(`INSERT INTO config ("key", value) VALUES ('waf_site_managers', '1'), ('waf_default_mode_managers', '1')`)
	for _, u := range []struct {
		name, pass string
		id         int64
	}{{"sam", "sam12345!", sam}, {"bob", "bob12345!", bob}} {
		e.login(t, u.name, u.pass)
		for _, r := range requestAs(t, e, page) {
			if r.StatusCode != http.StatusFound || r.Header.Get("Location") != "/" {
				t.Errorf("%s : %d %q", u.name, r.StatusCode, r.Header.Get("Location"))
			}
		}
		// Rubriques : GET seulement (POST : 405, comme toute route).
		for _, path := range []string{general, rules, newSites, sites, rights} {
			if r, _ := e.get(t, path); r.StatusCode != http.StatusFound || r.Header.Get("Location") != "/" {
				t.Errorf("%s %s : %d %q", u.name, path, r.StatusCode, r.Header.Get("Location"))
			}
		}
		if _, home := e.get(t, "/"); strings.Contains(home, `href="/protection"`) {
			t.Errorf("%s : lien affiché", u.name)
		}
		e.postForm(t, page, url.Values{"waf_global[_token]": {forgedToken(t, e, u.id, "waf_global")}, "waf_global[paranoia]": {"4"}, "waf_global[inbound]": {"100"}, "waf_global[outbound]": {"100"}})
		e.postForm(t, page, url.Values{"waf_default_mode[_token]": {forgedToken(t, e, u.id, "waf_default_mode")}, "waf_default_mode[mode]": {"off"}})
		if g, _ := waf.GetGlobal(context.Background(), e.p.DB); g.Paranoia != 2 || g.DefaultMode != waf.ModeDetection {
			t.Fatalf("%s : réglages modifiés : %+v", u.name, g)
		}
	}
}

// forgedToken : jeton CSRF valide du formulaire id pour la session du compte uid (requête
// forgée par un compte qui n'a pas ce formulaire sur sa page).
func forgedToken(t *testing.T, e *env, uid int64, id string) string {
	t.Helper()
	rows, err := e.p.DB.Query(`SELECT data FROM w3panel_session`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		rows.Scan(&raw)
		var d session.Data
		if json.Unmarshal([]byte(raw), &d) == nil && d.UserID == uid {
			return (&session.Session{Data: d}).CSRFToken(id)
		}
	}
	t.Fatalf("session du compte %d introuvable", uid)
	return ""
}

// G-139 : libellés de la page ModSecurity lisibles par un novice. Le champ demande
// l'application du site, le choix sans profil ne s'appelle plus « None » (pris pour « pas de
// protection »), et l'aide dit que la protection reste active dans tous les cas.
func TestSiteWAFLabelsForNovices(t *testing.T) {
	e, _, _ := wafSetup(t)
	e.login(t, "admin", "admin123!")
	_, body := e.get(t, wafSettingsPage)
	start := strings.Index(body, "data-protection-waf-settings")
	if start < 0 {
		t.Fatalf("formulaire absent :\n%s", body)
	}
	form := body[start : start+strings.Index(body[start:], "</section>")]
	for _, want := range []string{">Site Application<", `<option value="none" selected`, ">Other application or custom site</option>", ">WordPress</option>",
		"Choose the application installed on this site.", "Protection against attacks stays active in every case.",
		"Start with detection, check the events, then switch to blocking."} {
		if !strings.Contains(form, want) {
			t.Errorf("%q absent :\n%s", want, form)
		}
	}
	for _, gone := range []string{"Application Profile", ">None</option>", "anomaly threshold", "(403)", "Rule exclusions of the OWASP Core Rule Set for a known application"} {
		if strings.Contains(form, gone) {
			t.Errorf("%q encore affiché", gone)
		}
	}
	// Même nom du champ sur la page General de Protection.
	if _, general := e.get(t, protectionPage); !strings.Contains(general, "Site Application") || strings.Contains(general, "Application Profile") {
		t.Error("page General de Protection : ancien nom du champ")
	}
}
