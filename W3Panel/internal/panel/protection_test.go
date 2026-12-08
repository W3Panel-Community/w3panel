package panel

import (
	"errors"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"w3panel/internal/system"
	"w3panel/internal/waf"
)

const protectionPage = matrixSite + "/protection"

// protectionAuditLine : transaction du journal d'audit (bloquée ou seulement journalisée).
func protectionAuditLine(client, uri string, blocked bool) string {
	code := 403
	if !blocked {
		code = 200
	}
	return fmt.Sprintf(`{"transaction":{"client_ip":%q,"time_stamp":"Tue Nov 17 19:22:27 2026","is_interrupted":%v,"request":{"method":"GET","uri":%q,"headers":{}},"response":{"http_code":%d},"messages":[{"message":"SQL Injection Attack Detected via libinjection","details":{"ruleId":"942100","data":"x"}}]}}`+"\n",
		client, blocked, uri, code)
}

// G-108, lot R1 : rubrique Général de l'onglet Protection. Administrateur : toutes les cartes
// (pare-feu avec mode, profil, exclusions ; IP et Cloudflare ; robots ; accès protégé ; trois
// derniers blocages, le plus récent d'abord, échappés), avertissement C93 quand l'accès protégé
// neutralise les blocages. Utilisateur du site et gestionnaire sans droit : cartes de la page
// Security seulement, aucune commande du pare-feu lancée pour eux. Onglet dans la navigation du
// site pour tous.
func TestSiteProtectionGeneral(t *testing.T) {
	e, siteID, _ := matrixSetup(t)
	fake := e.p.System.(*system.Fake)
	db := e.p.DB
	db.Exec(`INSERT INTO w3panel_site_waf (site_id, created_at, updated_at, mode, profile) VALUES (?, '2026-11-18 00:00:00', '2026-11-18 00:00:00', 'blocking', 'wordpress')`, siteID)
	for _, r := range []int{942100, 913100} {
		db.Exec(`INSERT INTO w3panel_site_waf_exclusion (site_id, created_at, rule_id, path, note) VALUES (?, '2026-11-18 00:00:00', ?, '', '')`, siteID, r)
	}
	db.Exec(`INSERT INTO blocked_ip (site_id, created_at, updated_at, ip) VALUES (?, '2026-11-18 00:00:00', '2026-11-18 00:00:00', '192.0.2.55')`, siteID)
	db.Exec(`INSERT INTO blocked_bot (site_id, created_at, updated_at, name) VALUES (?, '2026-11-18 00:00:00', '2026-11-18 00:00:00', 'BadBot')`, siteID)
	// Journal : du plus ancien au plus récent (ParseEvents rend le plus récent d'abord).
	log := protectionAuditLine("198.51.100.1", "/un", true) + protectionAuditLine("198.51.100.2", "/deux", true) +
		protectionAuditLine("198.51.100.3", "/journalise", false) + protectionAuditLine("198.51.100.4", "/trois", true) +
		protectionAuditLine("198.51.100.5", "/<script>alert(1)</script>", true)
	fake.Responses["pare-feu applicatif : audit"] = system.FakeResponse{Result: system.Result{Stdout: []byte(log)}}

	matrixLogin(t, e, "admin")
	resp, body := e.get(t, protectionPage)
	if resp.StatusCode != 200 {
		t.Fatalf("administrateur : %d", resp.StatusCode)
	}
	for _, want := range []string{`data-protection-card="waf"`, `data-protection-card="ips"`, `data-protection-card="bots"`, `data-protection-card="access"`,
		`data-protection-card="latest"`, `data-protection-nav`, ">Blocking</span>", ">WordPress</dd>", `href="` + protectionPage + `" aria-current="page"`} {
		if !strings.Contains(body, want) {
			t.Errorf("administrateur : %q absent", want)
		}
	}
	if strings.Contains(body, "data-protection-blocking-ignored") || strings.Contains(body, "data-waf-unavailable") {
		t.Error("avertissement sans raison")
	}
	if strings.Count(body, "data-protection-blocked>") != 3 || strings.Contains(body, "/journalise") || strings.Contains(body, "/un<") {
		t.Fatalf("derniers blocages : %d", strings.Count(body, "data-protection-blocked>"))
	}
	if i, j := strings.Index(body, "198.51.100.5"), strings.Index(body, "198.51.100.2"); i < 0 || j < 0 || i > j {
		t.Error("ordre des derniers blocages")
	}
	if strings.Contains(body, "<script>alert(1)") || !strings.Contains(body, "&lt;script&gt;") {
		t.Error("URL non échappée")
	}

	// Accès protégé actif avec des blocages.
	res, _ := db.Exec(`INSERT INTO basic_auth (created_at, updated_at, is_active, user_name, password, whitelisted_ips) VALUES ('2026-11-18 00:00:00', '2026-11-18 00:00:00', 1, 'john', 'x', '')`)
	baID, _ := res.LastInsertId()
	db.Exec(`UPDATE site SET basic_auth_id = ? WHERE id = ?`, baID, siteID)
	// G-109 : les blocages s'appliquent sous l'accès protégé ; plus d'avertissement (C93), la
	// rubrique Protected Access dit qu'ils passent avant.
	if _, body = e.get(t, protectionPage); strings.Contains(body, "data-protection-blocking-ignored") {
		t.Error("avertissement de C93 encore affiché")
	}
	if _, body = e.get(t, protectionPage+"/access"); !strings.Contains(body, "refused before the login is asked") {
		t.Error("Protected Access : information sur les blocages absente")
	}

	// Module indisponible : signalé.
	fake.Responses["pare-feu applicatif : status"] = system.FakeResponse{Result: system.Result{Stdout: []byte(wafStatusNone)}}
	if _, body = e.get(t, protectionPage); !strings.Contains(body, "data-waf-unavailable") {
		t.Error("module indisponible non signalé")
	}
	fake.Responses["pare-feu applicatif : status"] = system.FakeResponse{Result: system.Result{Stdout: []byte(wafStatusOK)}}

	// Utilisateur du site : onglet Protection dans la navigation du site (G-121 : pare-feu compris).
	matrixLogin(t, e, "bob")
	if _, body = e.get(t, matrixSite+"/settings"); !strings.Contains(body, `href="`+protectionPage+`"`) {
		t.Error("bob : onglet Protection absent de la navigation du site")
	}
	// Administrateur, gestionnaire de sites (G-120) et Utilisateur du site (G-121) : carte du pare-feu.
	for _, profile := range []string{"admin", "sam", "bob"} {
		matrixLogin(t, e, profile)
		if _, body = e.get(t, protectionPage); !strings.Contains(body, `data-protection-card="waf"`) {
			t.Errorf("%s : carte du pare-feu absente", profile)
		}
	}
}

// G-108, lot R3 : rubriques ModSecurity et Events (WordPress retirée, G-141) ; formulaires envoyés aux adresses
// POST de l'ancien onglet (traitements inchangés), retour à la rubrique désignée par « _return »
// (liste fermée : une valeur inconnue revient à la rubrique par défaut, jamais ailleurs).
func TestSiteProtectionWAFRubrics(t *testing.T) {
	e, siteID, _ := matrixSetup(t)
	fake := e.p.System.(*system.Fake)
	db := e.p.DB
	db.Exec(`INSERT INTO w3panel_site_waf (site_id, created_at, updated_at, mode, profile) VALUES (?, '2026-11-18 00:00:00', '2026-11-18 00:00:00', 'off', 'drupal')`, siteID)
	settings := func() (string, string) {
		var mode, profile string
		db.QueryRow(`SELECT mode, profile FROM w3panel_site_waf WHERE site_id = ?`, siteID).Scan(&mode, &profile)
		return mode, profile
	}
	hidden := regexp.MustCompile(`name="([^"]+)" value="([^"]*)"`)
	formValues := func(body, marker string) url.Values {
		i := strings.Index(body, marker)
		if i < 0 {
			t.Fatalf("formulaire %s absent", marker)
		}
		j := strings.Index(body[i:], "</form>")
		v := url.Values{}
		for _, m := range hidden.FindAllStringSubmatch(body[i:i+j], -1) {
			v.Set(html.UnescapeString(m[1]), html.UnescapeString(m[2]))
		}
		return v
	}
	matrixLogin(t, e, "admin")

	// Mode depuis Général : profil gardé, retour à Général.
	_, body := e.get(t, protectionPage)
	v := formValues(body, "data-protection-mode")
	v.Set("site_waf_settings[mode]", "detection")
	if r := e.post(t, wafPage, v); r.Header.Get("Location") != protectionPage {
		t.Fatalf("mode depuis Général : %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if mode, profile := settings(); mode != "detection" || profile != "drupal" || eventCount(e, EventSiteWAFUpdate) != 1 {
		t.Fatalf("mode depuis Général : %s %s", mode, profile)
	}

	// G-141 : rubrique WordPress retirée. Son adresse renvoie à la rubrique du pare-feu applicatif,
	// la navigation ne la propose plus, la rubrique « modsecurity » s'affiche « Application
	// Firewall », et « _return=wordpress » n'est plus une rubrique connue (rubrique par défaut).
	if r, _ := e.get(t, protectionPage+"/wordpress"); r.Header.Get("Location") != protectionPage+"/modsecurity" {
		t.Fatalf("ancienne rubrique WordPress : %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	for _, page := range []string{"", "/bots", "/ip-addresses", "/modsecurity", "/events", "/access"} {
		_, b := e.get(t, protectionPage+page)
		if strings.Contains(b, protectionPage+"/wordpress") || strings.Contains(b, "ModSecurity</a>") || strings.Count(b, "Application Firewall</a>") != 2 {
			t.Fatalf("navigation de %q : rubrique WordPress ou libellé ModSecurity", page)
		}
	}
	// Application du site choisie dans la rubrique du pare-feu : WordPress remplace Drupal.
	_, body = e.get(t, protectionPage+"/modsecurity")
	if !strings.Contains(body, "| Application Firewall</title>") {
		t.Fatal("rubrique du pare-feu : titre de la page")
	}
	wp := url.Values{"site_waf_settings[_token]": {formToken(t, body, "site_waf_settings")}, "site_waf_settings[mode]": {"detection"},
		"site_waf_settings[profile]": {"wordpress"}, "_return": {"wordpress"}}
	if r := e.post(t, wafPage, wp); r.Header.Get("Location") != protectionPage+"/modsecurity" {
		t.Fatalf("WordPress choisi : %s", r.Header.Get("Location"))
	}
	if mode, profile := settings(); mode != "detection" || profile != "wordpress" {
		t.Fatalf("WordPress choisi : %s %s", mode, profile)
	}

	// Événements : exclusion et blocage depuis un événement, retour aux événements.
	fake.Responses["pare-feu applicatif : audit"] = system.FakeResponse{Result: system.Result{Stdout: []byte(protectionAuditLine("198.51.100.4", "/wp-admin/x", true))}}
	_, body = e.get(t, protectionPage+"/events")
	ex := formValues(body, `action="`+wafPage+`"`)
	if ex.Get("_return") != "events" || ex.Get("site_waf_exclusion[ruleId]") != "942100" {
		t.Fatalf("exclusion préremplie : %v", ex)
	}
	if r := e.post(t, wafPage, ex); r.Header.Get("Location") != protectionPage+"/events" {
		t.Fatalf("exclusion depuis un événement : %s", r.Header.Get("Location"))
	}
	var n int
	db.QueryRow(`SELECT COUNT(*) FROM w3panel_site_waf_exclusion WHERE site_id = ? AND rule_id = 942100`, siteID).Scan(&n)
	if n != 1 {
		t.Fatal("exclusion non enregistrée")
	}
	_, body = e.get(t, protectionPage+"/events")
	if r := e.post(t, wafPage+"/block-ip", formValues(body, "data-waf-block-ip")); r.Header.Get("Location") != protectionPage+"/events" {
		t.Fatalf("blocage depuis un événement : %s", r.Header.Get("Location"))
	}
	db.QueryRow(`SELECT COUNT(*) FROM blocked_ip WHERE site_id = ? AND ip = '198.51.100.4'`, siteID).Scan(&n)
	if n != 1 {
		t.Fatal("adresse non bloquée")
	}

	// « _return » inconnu : rubrique par défaut, jamais une adresse fournie par le client.
	_, body = e.get(t, protectionPage+"/modsecurity")
	for _, bad := range []string{"https://exemple.invalid/", "../../admin", "general/../../x"} {
		sv := url.Values{"site_waf_settings[_token]": {formToken(t, body, "site_waf_settings")}, "site_waf_settings[mode]": {"detection"},
			"site_waf_settings[profile]": {"none"}, "_return": {bad}}
		if r := e.post(t, wafPage, sv); r.Header.Get("Location") != protectionPage+"/modsecurity" {
			t.Fatalf("_return %q : %s", bad, r.Header.Get("Location"))
		}
	}

	// Exclusion refusée : rubrique ModSecurity avec le formulaire déplié et le message.
	_, page := e.postForm(t, wafPage, url.Values{"site_waf_exclusion[_token]": {formToken(t, body, "site_waf_exclusion")}, "site_waf_exclusion[ruleId]": {"10010"}})
	if !strings.Contains(page, "the rule ID must be a rule of the OWASP Core Rule Set") || !regexp.MustCompile(`<details[^>]* open data-protection-exclusion-add`).MatchString(page) {
		t.Fatal("exclusion refusée : formulaire replié ou message absent")
	}

	// Site non PHP : même renvoi de l'ancienne adresse.
	db.Exec(`UPDATE site SET type = 'static' WHERE id = ?`, siteID)
	if r, _ := e.get(t, protectionPage+"/wordpress"); r.Header.Get("Location") != protectionPage+"/modsecurity" {
		t.Fatalf("site statique : %s", r.Header.Get("Location"))
	}
}

// G-108 (R5, choix A) : dernier échec du mode des nouveaux sites affiché dans les rubriques New
// Sites et General de la page Protection du serveur (site, date, détail échappé, lien vers la
// rubrique ModSecurity du site) ; plus rien une fois effacé.
func TestServerProtectionDefaultModeError(t *testing.T) {
	e, _, _ := matrixSetup(t)
	if err := waf.RecordDefaultMode(t.Context(), e.p.DB, "new.example.test", errors.New("module absent <script>x</script>"), time.Date(2026, 11, 18, 10, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	for _, profile := range []string{"admin"} {
		matrixLogin(t, e, profile)
		for _, page := range []string{"/protection/new-sites", "/protection"} {
			_, body := e.get(t, page)
			if !strings.Contains(body, "data-protection-default-mode-error") || !strings.Contains(body, "new.example.test (2026-11-18 10:00:00 UTC)") ||
				!strings.Contains(body, `href="/site/new.example.test/protection/modsecurity"`) || strings.Contains(body, "<script>x") || !strings.Contains(body, "&lt;script&gt;") {
				t.Errorf("%s %s : échec non affiché ou non échappé", profile, page)
			}
		}
	}
	waf.RecordDefaultMode(t.Context(), e.p.DB, "", nil, time.Now())
	if _, body := e.get(t, "/protection/new-sites"); strings.Contains(body, "data-protection-default-mode-error") {
		t.Error("échec affiché après effacement")
	}
}
