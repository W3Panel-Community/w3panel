package panel

import (
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"w3panel/internal/system"
	"w3panel/internal/vhost"
)

const loginPage = protectionPage + "/login"

// G-142 : rubrique Login de l'onglet Protection. Formulaire (case, adresse, nombre de
// tentatives par minute) ; enregistrement : vhost écrit avec la limite, base, journal d'audit,
// message ; saisie refusée : rubrique réaffichée avec l'erreur, rien d'enregistré ni de lancé.
func TestSiteProtectionLogin(t *testing.T) {
	e, siteID, _ := matrixSetup(t)
	fake := e.p.System.(*system.Fake)
	db := e.p.DB
	vhostFile := filepath.Join(e.p.VhostDir, "www.example.test.conf")
	stored := func() (bool, string, int, int) {
		var on bool
		var path string
		var attempts, n int
		db.QueryRow(`SELECT COUNT(*) FROM w3panel_site_login_limit WHERE site_id = ?`, siteID).Scan(&n)
		db.QueryRow(`SELECT enabled, path, attempts FROM w3panel_site_login_limit WHERE site_id = ?`, siteID).Scan(&on, &path, &attempts)
		return on, path, attempts, n
	}
	matrixLogin(t, e, "admin")

	// Sans réglage : case décochée, adresse vide, 5 tentatives proposées ; entrée de la navigation.
	resp, body := e.get(t, loginPage)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "data-protection-login") || !strings.Contains(body, `href="`+loginPage+`" aria-current="page"`) ||
		!strings.Contains(body, "| Login</title>") || strings.Contains(body, " checked") {
		t.Fatalf("rubrique Login : %d", resp.StatusCode)
	}
	for _, want := range []string{`name="site_login_limit[enabled]"`, `name="site_login_limit[path]"`, `name="site_login_limit[attempts]"`, `value="5"`, `min="1"`, `max="60"`, "{{settings}}"} {
		if !strings.Contains(body, want) {
			t.Errorf("rubrique Login : %q absent", want)
		}
	}
	for _, page := range []string{"", "/bots", "/ip-addresses", "/modsecurity", "/events", "/access"} {
		if _, b := e.get(t, protectionPage+page); strings.Count(b, `href="`+loginPage+`"`) < 2 {
			t.Errorf("navigation de %q : entrée Login absente", page)
		}
	}
	form := func(enabled bool, path, attempts string) url.Values {
		_, b := e.get(t, loginPage)
		v := url.Values{"site_login_limit[_token]": {formToken(t, b, "site_login_limit")}, "site_login_limit[path]": {path}, "site_login_limit[attempts]": {attempts}}
		if enabled {
			v.Set("site_login_limit[enabled]", "1")
		}
		return v
	}

	// Saisies refusées : erreur sous le champ, valeurs saisies gardées, rien d'enregistré.
	fake.Calls = nil
	for name, tc := range map[string]struct {
		v    url.Values
		want string
	}{
		"activée sans adresse": {form(true, "", "5"), "This value should not be blank."},
		"adresse invalide":     {form(true, `/x" $y;`, "5"), "This value is not valid."},
		"adresse complète":     {form(true, "https://www.example.test/admin", "5"), "This value is not valid."},
		"nombre trop grand":    {form(true, "/admin", "61"), "This value should be between 1 and 60."},
		"nombre illisible":     {form(true, "/admin", "beaucoup"), "This value should be between 1 and 60."},
	} {
		r, page := e.postForm(t, loginPage, tc.v)
		if r.StatusCode != http.StatusOK || !strings.Contains(page, tc.want) || !strings.Contains(page, "data-protection-login") {
			t.Errorf("%s : %d, message %q absent", name, r.StatusCode, tc.want)
		}
	}
	// G-145 : en français, les messages sous les champs sont traduits (ils sortaient en anglais).
	for want, v := range map[string]url.Values{
		"Cette valeur doit être comprise entre 1 et 60.": form(true, "/admin", "61"),
		"Cette valeur ne doit pas être vide.":            form(true, "", "5"),
		"est pas valide.":                                form(true, "admin", "5"),
	} {
		if _, page := e.postForm(t, loginPage+"?locale=fr", v); !strings.Contains(page, want+"</li>") || strings.Contains(page, "This value") {
			t.Errorf("message français %q absent, ou message anglais affiché", want)
		}
	}
	e.get(t, loginPage+"?locale=en")
	bad := form(true, "/admin", "5")
	bad.Set("site_login_limit[_token]", "faux")
	e.postForm(t, loginPage, bad)
	if _, _, _, n := stored(); n != 0 || len(fake.Snapshot()) != 0 || eventCount(e, EventSiteLoginLimitUpdate) != 0 {
		t.Fatalf("saisie refusée : %d ligne(s), %d commande(s)", n, len(fake.Snapshot()))
	}

	// Enregistrement : adresse normalisée, vhost avec la limite, audit, message.
	if r := e.post(t, loginPage, form(true, " /wp-login.php/ ", "5")); r.StatusCode != http.StatusFound || r.Header.Get("Location") != loginPage {
		t.Fatalf("enregistrement : %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if on, path, attempts, n := stored(); !on || path != "/wp-login.php" || attempts != 5 || n != 1 {
		t.Fatalf("base : %v %q %d", on, path, attempts)
	}
	zone := vhost.LoginLimitZone("www.example.test")
	if conf, ok := system.Written(fake.Snapshot(), vhostFile); !ok || !strings.Contains(string(conf.Content), `"~^POST /wp-login\.php/?$" $binary_remote_addr;`) ||
		!strings.Contains(string(conf.Content), "limit_req zone="+zone+" burst=4 nodelay;") {
		t.Fatalf("vhost : %q", conf.Content)
	}
	if ev := wafEvent(t, e, EventSiteLoginLimitUpdate); !strings.Contains(ev, `"path":"/wp-login.php"`) || !strings.Contains(ev, `"attempts":5`) || !strings.Contains(ev, `"enabled":"1"`) {
		t.Fatalf("audit : %s", ev)
	}
	_, body = e.get(t, loginPage)
	if !strings.Contains(body, "Login attempt limit settings have been saved.") || !strings.Contains(body, `value="/wp-login.php"`) || !strings.Contains(body, " checked") {
		t.Fatal("rubrique après l'enregistrement")
	}

	// Carte du résumé (rubrique Général) : état, adresse, nombre.
	if _, b := e.get(t, protectionPage); !regexpMatch(`(?s)data-protection-card="login".*?>Enabled</span>.*?/wp-login\.php.*?>5</dd>`, b) {
		t.Error("carte Login de la rubrique Général")
	}

	// Refus de nginx : message, réglages gardés.
	fake.Responses["nginx -t"] = system.FakeResponse{Err: errString("nginx: [emerg] refus")}
	_, page := e.postForm(t, loginPage, form(true, "/admin/login", "9"))
	if !strings.Contains(page, "An error has occurred") {
		t.Error("refus de nginx : message absent")
	}
	if _, path, attempts, _ := stored(); path != "/wp-login.php" || attempts != 5 {
		t.Fatalf("refus de nginx : base modifiée (%q, %d)", path, attempts)
	}
	delete(fake.Responses, "nginx -t")

	// Désactivée : vhost sans limite, adresse et nombre gardés.
	e.post(t, loginPage, form(false, "/wp-login.php", "5"))
	if conf, _ := system.Written(fake.Snapshot(), vhostFile); strings.Contains(string(conf.Content), "limit_req") {
		t.Fatalf("désactivée : %q", conf.Content)
	}
	if on, path, _, _ := stored(); on || path != "/wp-login.php" {
		t.Fatalf("désactivée : %v %q", on, path)
	}
}

// G-142 : droits de la rubrique Login. Accès au site : administrateur, gestionnaire de sites,
// Utilisateur rattaché. L'Utilisateur d'un autre site n'ouvre pas la rubrique, et son envoi avec
// un jeton valide pour sa session ne modifie rien et ne lance rien.
func TestSiteProtectionLoginRights(t *testing.T) {
	e, siteID, ids := matrixSetup(t)
	fake := e.p.System.(*system.Fake)
	count := func() (n int) {
		e.p.DB.QueryRow(`SELECT COUNT(*) FROM w3panel_site_login_limit WHERE site_id = ? AND enabled = 1`, siteID).Scan(&n)
		return n
	}
	matrixLogin(t, e, "eve")
	fake.Calls = nil
	if r, body := e.get(t, loginPage); r.StatusCode == http.StatusOK && strings.Contains(body, "data-protection-login") {
		t.Fatal("rubrique servie à l'Utilisateur d'un autre site")
	}
	e.post(t, loginPage, url.Values{"site_login_limit[_token]": {forgedToken(t, e, ids["eve"], "site_login_limit")}, "site_login_limit[enabled]": {"1"},
		"site_login_limit[path]": {"/admin"}, "site_login_limit[attempts]": {"5"}})
	if count() != 0 || len(fake.Snapshot()) != 0 {
		t.Fatal("site d'un autre client modifié")
	}
	for _, profile := range []string{"sam", "bob"} {
		matrixLogin(t, e, profile)
		_, body := e.get(t, loginPage)
		e.post(t, loginPage, url.Values{"site_login_limit[_token]": {formToken(t, body, "site_login_limit")}, "site_login_limit[enabled]": {"1"},
			"site_login_limit[path]": {"/" + profile}, "site_login_limit[attempts]": {"5"}})
		var path string
		e.p.DB.QueryRow(`SELECT path FROM w3panel_site_login_limit WHERE site_id = ?`, siteID).Scan(&path)
		if path != "/"+profile {
			t.Fatalf("%s : limite non enregistrée (%q)", profile, path)
		}
	}
}

// regexpMatch : le texte contient-il le motif ?
func regexpMatch(pattern, text string) bool { return regexp.MustCompile(pattern).MatchString(text) }

// errString : erreur simulée d'une commande.
type errString string

func (e errString) Error() string { return string(e) }
