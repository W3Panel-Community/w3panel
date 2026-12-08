package panel

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"w3panel/internal/account"
)

// Onglet Theme du compte (G-112) : 8 thèmes avec aperçu, choix enregistré pour le seul compte
// connecté et posé sur <html data-skin> de toutes ses pages, jeton CSRF exigé, thème inconnu
// refusé, thème par défaut sans attribut, page fermée sans session.
func TestUserTheme(t *testing.T) {
	e := setup(t)
	if resp, _ := e.get(t, "/settings/theme"); resp.StatusCode != http.StatusFound {
		t.Fatalf("sans session : %d", resp.StatusCode)
	}
	e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "BBBBBBBBBBBBBBBB")
	e.addUser(t, "eve", "eve12345!", account.RoleUser, false, "EEEEEEEEEEEEEEEE")
	e.login(t, "bob", "bob12345!")
	_, body := e.get(t, "/settings/theme")
	if n := strings.Count(body, `name="skin" value="`); n != 8 || !strings.Contains(body, `value="nordique" class="peer sr-only" checked`) ||
		!strings.Contains(body, `<a class="tab" href="/settings/theme" aria-current="page">Theme</a>`) || strings.Contains(body, "data-skin=\"nordique\" data-skin-choice") == false {
		t.Fatalf("page Theme : %d thèmes", n)
	}
	if strings.Contains(body[:strings.Index(body, "<head>")], "data-skin") {
		t.Fatal("thème par défaut : attribut data-skin sur <html>")
	}
	tok := regexp.MustCompile(`name="_token" value="([^"]+)"`).FindStringSubmatch(body)[1]
	if resp := e.post(t, "/settings/theme", url.Values{"skin": {"ocean"}, "_token": {"faux"}}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("sans CSRF : %d", resp.StatusCode)
	}
	if resp := e.post(t, "/settings/theme", url.Values{"skin": {"ocean"}, "_token": {tok}}); resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/settings/theme" {
		t.Fatalf("enregistrement : %d", resp.StatusCode)
	}
	_, body = e.get(t, "/settings/theme")
	if !strings.Contains(body, `<html lang="en" class="h-full" data-skin="ocean">`) || !strings.Contains(body, `value="ocean" class="peer sr-only" checked`) ||
		!strings.Contains(body, "The theme has been saved.") {
		t.Fatal("thème non appliqué")
	}
	if _, other := e.get(t, "/settings"); !strings.Contains(other, `data-skin="ocean">`) {
		t.Fatal("thème absent des autres pages")
	}
	e.post(t, "/settings/theme", url.Values{"skin": {`ocean" onload="x`}, "_token": {tok}})
	if _, body = e.get(t, "/settings/theme"); !strings.Contains(body, `data-skin="ocean">`) || strings.Contains(body, "onload") {
		t.Fatal("thème inconnu accepté")
	}
	// Autre compte : thème par défaut.
	e.login(t, "eve", "eve12345!")
	if _, body = e.get(t, "/settings"); strings.Contains(body[:strings.Index(body, "<head>")], "data-skin") {
		t.Fatal("thème d'un autre compte appliqué")
	}
}
