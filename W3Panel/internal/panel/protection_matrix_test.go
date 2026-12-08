package panel

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"w3panel/internal/account"
	"w3panel/internal/waf"
)

// Refonte « Protection » (G-108) : matrice des droits sur les pages de protection d'un site et
// du serveur, posée avant la refonte (lot R0) et tenue à jour à chaque lot. Elle fixe qui ouvre
// quoi, et qu'un compte sans droit ne modifie rien même avec un jeton valide pour sa session.
//
// Profils : administrateur ; gestionnaire de sites (pare-feu des sites permis depuis G-120,
// jamais la page du serveur ; de même pour l'Utilisateur rattaché au site depuis G-121) ; gestionnaire avec les clés de configuration des anciens droits du
// pare-feu encore en base (`waf_site_managers`, `waf_default_mode_managers`, retirés par G-115 :
// mêmes droits qu'un gestionnaire ordinaire) ; Utilisateur rattaché au site ; Utilisateur d'un
// autre site (cloisonnement entre clients).

const matrixSite = "/site/www.example.test"

// protectionPages : pages GET et profils qui les ouvrent (les autres sont renvoyés ailleurs,
// jamais servis).
var protectionPages = []struct {
	path    string
	allowed []string
}{
	{matrixSite + "/protection", []string{"admin", "sam", "samWAF", "samDefault", "bob"}},
	{matrixSite + "/protection/bots", []string{"admin", "sam", "samWAF", "samDefault", "bob"}},
	{matrixSite + "/protection/ip-addresses", []string{"admin", "sam", "samWAF", "samDefault", "bob"}},
	{matrixSite + "/protection/access", []string{"admin", "sam", "samWAF", "samDefault", "bob"}},
	{matrixSite + "/protection/login", []string{"admin", "sam", "samWAF", "samDefault", "bob"}}, // G-142
	{matrixSite + "/protection/modsecurity", []string{"admin", "sam", "samWAF", "samDefault", "bob"}},
	{matrixSite + "/protection/events", []string{"admin", "sam", "samWAF", "samDefault", "bob"}},
	{matrixSite + "/protection/antivirus", []string{"admin", "sam", "samWAF", "samDefault", "bob"}}, // G-221
	{"/protection", []string{"admin"}},
	{"/protection/modsecurity", []string{"admin"}},
	{"/protection/new-sites", []string{"admin"}},
	{"/protection/sites", []string{"admin"}},
}

// legacyPages : anciennes pages GET redirigées (G-108) : vers leur rubrique pour les profils qui
// y ont accès, jamais pour les autres.
var legacyPages = []struct {
	path, to string
	allowed  []string
}{
	{matrixSite + "/security", matrixSite + "/protection", []string{"admin", "sam", "samWAF", "samDefault", "bob"}},
	{matrixSite + "/security/blocked/ip/new", matrixSite + "/protection/ip-addresses", []string{"admin", "sam", "samWAF", "samDefault", "bob"}},
	{matrixSite + "/security/blocked/bot/new", matrixSite + "/protection/bots", []string{"admin", "sam", "samWAF", "samDefault", "bob"}},
	{matrixSite + "/firewall", matrixSite + "/protection/modsecurity", []string{"admin", "sam", "samWAF", "samDefault", "bob"}},
	{matrixSite + "/protection/wordpress", matrixSite + "/protection/modsecurity", []string{"admin", "sam", "samWAF", "samDefault", "bob"}}, // rubrique retirée (G-141)
	{"/application-firewall", "/protection", []string{"admin"}},
	{"/protection/rights", "/protection", []string{"admin"}}, // rubrique retirée (G-115)
}

// matrixLogin : connexion du profil (droits globaux du pare-feu posés selon le profil).
func matrixLogin(t *testing.T, e *env, profile string) {
	t.Helper()
	sites, def := "0", "0"
	switch profile {
	case "samWAF":
		sites = "1"
	case "samDefault":
		def = "1"
	}
	for k, v := range map[string]string{"waf_site_managers": sites, "waf_default_mode_managers": def} {
		if _, err := e.p.DB.Exec(`INSERT INTO config ("key", value) VALUES (?, ?) ON CONFLICT("key") DO UPDATE SET value = excluded.value`, k, v); err != nil {
			t.Fatal(err)
		}
	}
	user := map[string]string{"admin": "admin", "sam": "sam", "samWAF": "sam", "samDefault": "sam", "bob": "bob", "eve": "eve"}[profile]
	pass := user + "12345!"
	if user == "admin" {
		pass = "admin123!" // compte créé par wafSetup
	}
	e.login(t, user, pass)
}

func matrixSetup(t *testing.T) (*env, int64, map[string]int64) {
	t.Helper()
	e, _, siteID := wafSetup(t)
	ids := map[string]int64{
		"sam": e.addUser(t, "sam", "sam12345!", account.RoleSiteManager, false, "SSSSSSSSSSSSSSSS"),
		"bob": e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "BBBBBBBBBBBBBBBB"),
		"eve": e.addUser(t, "eve", "eve12345!", account.RoleUser, false, "EEEEEEEEEEEEEEEE"),
	}
	e.p.DB.Exec(`INSERT INTO user_sites (user_id, site_id) VALUES (?, ?)`, ids["bob"], siteID)
	// Site PHP (vhost de wafSetup gardé, réglages PHP pour son rendu).
	e.p.DB.Exec(`UPDATE site SET type = 'php' WHERE id = ?`, siteID)
	e.p.DB.Exec(`INSERT INTO php_settings (site_id, created_at, updated_at, php_version, pool_port, memory_limit, max_execution_time, max_input_time, max_input_vars, post_max_size, upload_max_file_size, additional_configuration)
		VALUES (?, '2024-01-01 00:00:00', '2024-01-01 00:00:00', '8.3', 17001, '512M', '60', '60', '10000', '64M', '64M', '')`, siteID)
	return e, siteID, ids
}

func TestProtectionAccessMatrix(t *testing.T) {
	e, _, _ := matrixSetup(t)
	for _, profile := range []string{"admin", "sam", "samWAF", "samDefault", "bob", "eve"} {
		matrixLogin(t, e, profile)
		for _, pg := range protectionPages {
			want := false
			for _, a := range pg.allowed {
				want = want || a == profile
			}
			resp, body := e.get(t, pg.path)
			got := resp.StatusCode == http.StatusOK
			if got != want {
				t.Errorf("%s %s : servi %v (code %d), attendu %v", profile, pg.path, got, resp.StatusCode, want)
			}
			if !want && strings.Contains(body, "<form") && resp.StatusCode == http.StatusOK {
				t.Errorf("%s %s : formulaire servi sans droit", profile, pg.path)
			}
		}
		for _, lg := range legacyPages {
			want := false
			for _, a := range lg.allowed {
				want = want || a == profile
			}
			resp, _ := e.get(t, lg.path)
			if got := resp.StatusCode == http.StatusFound && resp.Header.Get("Location") == lg.to; got != want {
				t.Errorf("%s %s : redirigé vers %q (code %d), vers la rubrique attendu %v", profile, lg.path, resp.Header.Get("Location"), resp.StatusCode, want)
			}
		}
	}
}

// Cloisonnement entre clients (G-108, lot R2) : un Utilisateur d'un autre site envoie les
// formulaires de la protection du site (ajout et retrait d'IP et de robots, authentification
// HTTP, Cloudflare seulement) avec un jeton valide pour sa session : rien n'est modifié.
func TestProtectionOtherClient(t *testing.T) {
	e, siteID, ids := matrixSetup(t)
	db := e.p.DB
	db.Exec(`INSERT INTO blocked_ip (site_id, created_at, updated_at, ip) VALUES (?, '2026-11-18 00:00:00', '2026-11-18 00:00:00', '192.0.2.55')`, siteID)
	db.Exec(`INSERT INTO blocked_bot (site_id, created_at, updated_at, name) VALUES (?, '2026-11-18 00:00:00', '2026-11-18 00:00:00', 'BadBot')`, siteID)
	var ipID, botID int64
	db.QueryRow(`SELECT id FROM blocked_ip WHERE site_id = ?`, siteID).Scan(&ipID)
	db.QueryRow(`SELECT id FROM blocked_bot WHERE site_id = ?`, siteID).Scan(&botID)
	matrixLogin(t, e, "eve")
	tok := func(id string) string { return forgedToken(t, e, ids["eve"], id) }
	e.post(t, matrixSite+"/security/blocked/ip/new", url.Values{"site_blocked_ip[_token]": {tok("site_blocked_ip")}, "site_blocked_ip[ip]": {"203.0.113.1"}})
	e.post(t, matrixSite+"/security/blocked/bot/new", url.Values{"site_blocked_bot[_token]": {tok("site_blocked_bot")}, "site_blocked_bot[name]": {"Other"}})
	e.post(t, matrixSite+"/security/blocked/ip/delete/"+itoa(ipID), url.Values{"_token": {tok("ip-delete")}})
	e.post(t, matrixSite+"/security/blocked/bot/delete/"+itoa(botID), url.Values{"_token": {tok("bot-delete")}})
	e.post(t, matrixSite+"/security", url.Values{"site_basic_auth[_token]": {tok("site_basic_auth")}, "site_basic_auth[isActive]": {"1"},
		"site_basic_auth[userName]": {"eve"}, "site_basic_auth[password]": {"pirate-123"}})
	e.post(t, matrixSite+"/security", url.Values{"site_cloudflare[_token]": {tok("site_cloudflare")}, "site_cloudflare[allowTrafficFromCloudflareOnly]": {"1"}})
	var ips, bots, ba, cf int
	db.QueryRow(`SELECT (SELECT COUNT(*) FROM blocked_ip WHERE site_id = ?), (SELECT COUNT(*) FROM blocked_bot WHERE site_id = ?),
		(SELECT COUNT(*) FROM basic_auth), (SELECT allow_traffic_from_cloudflare_only FROM site WHERE id = ?)`, siteID, siteID, siteID).Scan(&ips, &bots, &ba, &cf)
	if ips != 1 || bots != 1 || ba != 0 || cf != 0 {
		t.Fatalf("site d'un autre client modifié : %d IP, %d robots, %d basic auth, cloudflare %d", ips, bots, ba, cf)
	}
}

// Actions envoyées par un compte sans droit, avec un jeton valide pour sa session : pare-feu
// du site par l'Utilisateur d'un autre site ; réglages du serveur par l'Utilisateur et le
// gestionnaire de sites. Rien n'est modifié (mode, exclusions, adresses bloquées, réglages
// globaux), aucune commande lancée.
func TestProtectionForgedActions(t *testing.T) {
	e, siteID, ids := matrixSetup(t)
	for _, profile := range []string{"sam", "samWAF", "samDefault", "bob", "eve"} {
		matrixLogin(t, e, profile)
		uid := ids[map[string]string{"sam": "sam", "samWAF": "sam", "samDefault": "sam", "bob": "bob", "eve": "eve"}[profile]]
		// Pare-feu du site : seulement l'Utilisateur d'un autre site (l'Utilisateur rattaché et le
		// gestionnaire y ont droit, G-120, G-121).
		if profile == "eve" {
			e.post(t, matrixSite+"/firewall", url.Values{"site_waf_settings[_token]": {forgedToken(t, e, uid, "site_waf_settings")},
				"site_waf_settings[mode]": {"blocking"}, "site_waf_settings[profile]": {"wordpress"}})
			e.post(t, matrixSite+"/firewall", url.Values{"site_waf_exclusion[_token]": {forgedToken(t, e, uid, "site_waf_exclusion")},
				"site_waf_exclusion[ruleId]": {"942100"}})
			e.post(t, matrixSite+"/firewall/block-ip", url.Values{"_token": {forgedToken(t, e, uid, wafBlockIPToken)}, "ip": {"203.0.113.9"}})
			var n int
			e.p.DB.QueryRow(`SELECT (SELECT COUNT(*) FROM w3panel_site_waf WHERE site_id = ?) + (SELECT COUNT(*) FROM w3panel_site_waf_exclusion WHERE site_id = ?) + (SELECT COUNT(*) FROM blocked_ip WHERE site_id = ?)`,
				siteID, siteID, siteID).Scan(&n)
			if n != 0 {
				t.Fatalf("%s : %d modification(s) du pare-feu du site", profile, n)
			}
		}
		// Réglages du serveur : administrateur seulement.
		e.post(t, "/application-firewall", url.Values{"waf_global[_token]": {forgedToken(t, e, uid, "waf_global")},
			"waf_global[paranoia]": {"4"}, "waf_global[inbound]": {"100"}, "waf_global[outbound]": {"100"}})
		e.post(t, "/application-firewall", url.Values{"waf_default_mode[_token]": {forgedToken(t, e, uid, "waf_default_mode")}, "waf_default_mode[mode]": {"detection"}})
		if g, _ := waf.GetGlobal(t.Context(), e.p.DB); g.Paranoia != 1 || g.DefaultMode != waf.ModeOff {
			t.Fatalf("%s : réglages globaux modifiés", profile)
		}
	}
}
