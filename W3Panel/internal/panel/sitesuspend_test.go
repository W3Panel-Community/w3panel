package panel

import (
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"w3panel/internal/account"
	"w3panel/internal/system"
	"w3panel/internal/vhost"
)

// suspendToken : jeton CSRF du bouton Suspend ou Reactivate de la liste des sites.
func suspendToken(t *testing.T, body, action string) string {
	t.Helper()
	m := regexp.MustCompile(`action="/admin/site/www\.example\.test/` + action + `" class="contents"><input type="hidden" name="_token" value="([^"]+)"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("bouton %s absent de la liste des sites", action)
	}
	return m[1]
}

// G-412 : suspension depuis la liste des sites (D1). L'administrateur suspend (vhost réécrit avec
// le bloc 503, état en base, audit SITE_SUSPENDED, badge, bouton Reactivate), recommence sans
// effet, réactive (audit SITE_REACTIVATED) ; un jeton faux ne lance rien ; le gestionnaire de sites
// et le client voient le badge et le bandeau (D4), jamais les boutons, et leurs POST sont refusés
// sans rien lancer.
func TestSiteSuspendFromList(t *testing.T) {
	e := setup(t)
	fake := &system.Fake{}
	e.p.System, e.p.VhostDir, e.p.PHPDir = fake, t.TempDir(), t.TempDir()
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.addUser(t, "manager", "manager123!", account.RoleSiteManager, false, "CCCCCCCCCCCCCCCC")
	bobID := e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "BBBBBBBBBBBBBBBB")
	siteID := e.seedSite(t)
	e.p.DB.Exec(`UPDATE site SET type = 'static', vhost_template = 'server {
  {{server_name}}
  {{root}}
}
' WHERE id = ?`, siteID)
	e.p.DB.Exec(`INSERT INTO user_sites (user_id, site_id) VALUES (?, ?)`, bobID, siteID)
	e.login(t, "admin", "admin123!")

	_, body := e.get(t, "/")
	tok := suspendToken(t, body, "suspend")
	if strings.Contains(body, "data-site-suspended") {
		t.Fatal("badge sur un site actif")
	}
	if resp, _ := e.postForm(t, "/admin/site/www.example.test/suspend", url.Values{"_token": {"faux"}}); resp.StatusCode != 403 || len(changes(fake)) != 0 {
		t.Fatalf("jeton faux : %d, %v", resp.StatusCode, changes(fake))
	}
	resp, _ := e.postForm(t, "/admin/site/www.example.test/suspend", url.Values{"_token": {tok}})
	if resp.StatusCode != 302 || resp.Header.Get("Location") != "/" {
		t.Fatalf("suspension : %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	c := changes(fake)
	if len(c) == 0 || !strings.Contains(string(c[0].Stdin), vhost.SuspendedBlock) {
		t.Fatalf("vhost suspendu non écrit : %v", fake.Names())
	}
	var by string
	e.p.DB.QueryRow(`SELECT suspended_by FROM site WHERE id = ? AND suspended_at IS NOT NULL`, siteID).Scan(&by)
	if by != "admin" {
		t.Fatalf("état : %q", by)
	}
	var ev string
	e.p.DB.QueryRow(`SELECT event_data FROM event WHERE event_name = 'SITE_SUSPENDED'`).Scan(&ev)
	if !strings.Contains(ev, `"result":"ok"`) || !strings.Contains(ev, "www.example.test") {
		t.Fatalf("audit : %s", ev)
	}
	_, body = e.get(t, "/")
	if !strings.Contains(body, "has been suspended") || !strings.Contains(body, "data-site-suspended") {
		t.Fatal("message ou badge absent")
	}
	tok = suspendToken(t, body, "reactivate")
	// Déjà suspendu : rien de lancé, message d'information.
	fake.Reset()
	e.postForm(t, "/admin/site/www.example.test/suspend", url.Values{"_token": {tok}})
	if len(changes(fake)) != 0 {
		t.Fatal("suspension répétée : commandes lancées")
	}
	if _, body = e.get(t, "/"); !strings.Contains(body, "is already suspended") {
		t.Fatal("message « déjà suspendu » absent")
	}
	if _, body = e.get(t, "/site/www.example.test/settings"); !strings.Contains(body, "data-site-suspended-banner") {
		t.Fatal("bandeau absent pour l'administrateur")
	}

	// Gestionnaire de sites et client : badge et bandeau, ni bouton ni action.
	for _, who := range [][2]string{{"manager", "manager123!"}, {"bob", "bob12345!"}} {
		e.c.Jar, _ = cookiejar.New(nil)
		e.login(t, who[0], who[1])
		fake.Reset()
		_, body = e.get(t, "/")
		if !strings.Contains(body, "data-site-suspended") || strings.Contains(body, "/admin/site/") {
			t.Fatalf("%s : badge absent ou bouton visible", who[0])
		}
		if _, body = e.get(t, "/site/www.example.test/settings"); !strings.Contains(body, "data-site-suspended-banner") {
			t.Fatalf("%s : bandeau absent", who[0])
		}
		for _, action := range []string{"suspend", "reactivate"} {
			resp, _ := e.postForm(t, "/admin/site/www.example.test/"+action, url.Values{"_token": {tok}})
			if resp.StatusCode == 200 || strings.HasPrefix(resp.Header.Get("Location"), "/admin") || len(changes(fake)) != 0 {
				t.Fatalf("%s : %s accepté (%d, %v)", who[0], action, resp.StatusCode, fake.Names())
			}
		}
	}
	var n int
	e.p.DB.QueryRow(`SELECT COUNT(*) FROM event WHERE event_name IN ('SITE_SUSPENDED', 'SITE_REACTIVATED')`).Scan(&n)
	if n != 1 {
		t.Fatalf("%d événements, 1 attendu", n)
	}

	// Réactivation par l'administrateur.
	e.c.Jar, _ = cookiejar.New(nil)
	e.login(t, "admin", "admin123!")
	_, body = e.get(t, "/")
	fake.Reset()
	e.postForm(t, "/admin/site/www.example.test/reactivate", url.Values{"_token": {suspendToken(t, body, "reactivate")}})
	if c := changes(fake); len(c) == 0 || strings.Contains(string(c[0].Stdin), "503") {
		t.Fatalf("vhost réactivé : %v", fake.Names())
	}
	e.p.DB.QueryRow(`SELECT COUNT(*) FROM site WHERE id = ? AND suspended_at IS NULL AND suspended_by IS NULL`, siteID).Scan(&n)
	if n != 1 {
		t.Fatal("état non effacé")
	}
	e.p.DB.QueryRow(`SELECT event_data FROM event WHERE event_name = 'SITE_REACTIVATED'`).Scan(&ev)
	if !strings.Contains(ev, `"result":"ok"`) {
		t.Fatalf("audit : %s", ev)
	}
	if _, body = e.get(t, "/"); strings.Contains(body, "data-site-suspended") || !strings.Contains(body, "has been reactivated") {
		t.Fatal("badge resté ou message absent")
	}
}
