package panel

import (
	"context"
	"regexp"
	"strings"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/databases"
	"w3panel/internal/mysqladmin"
	"w3panel/internal/secret"
)

// Contrôle du HTML d'une page de la nouvelle interface (G-038) : rien que le CSP
// strict bloquerait, et le JS/CSS du build Vite chargés.
var (
	inlineScriptRe = regexp.MustCompile(`(?i)<script(?:\s[^>]*)?>`)
	onAttrRe       = regexp.MustCompile(`(?i)\son[a-z]+\s*=`)
	styleAttrRe    = regexp.MustCompile(`(?i)\sstyle\s*=`)
	styleTagRe     = regexp.MustCompile(`(?i)<style[\s>]`)
)

func checkModernHTML(t *testing.T, page, body string) {
	t.Helper()
	for _, tag := range inlineScriptRe.FindAllString(body, -1) {
		if !strings.Contains(tag, ` src="/assets/build/`) {
			t.Errorf("%s : script hors build Vite : %s", page, tag)
		}
	}
	for name, re := range map[string]*regexp.Regexp{"attribut on*": onAttrRe, "attribut style": styleAttrRe, "balise <style>": styleTagRe} {
		if m := re.FindString(body); m != "" {
			t.Errorf("%s : %s interdit par le CSP : %q", page, name, m)
		}
	}
	if strings.Contains(body, "javascript:") || strings.Contains(body, "bootstrap") || strings.Contains(body, "jquery") {
		t.Errorf("%s : javascript:, Bootstrap ou jQuery présent", page)
	}
	if !strings.Contains(body, `<script type="module" src="/assets/build/main-`) || !strings.Contains(body, `<link rel="stylesheet" href="/assets/build/main-`) {
		t.Errorf("%s : build Vite non chargé", page)
	}
}

// Pages de la nouvelle interface (toutes depuis le retrait de l'ancienne, F8) : CSP strict
// et HTML compatible.
func TestModernPagesCSP(t *testing.T) {
	e := setup(t)
	c, _ := secret.New([]byte("app-secret"))
	fa := &panelFakeAdmin{}
	e.p.Databases = &databases.Service{DB: e.p.DB, Cipher: c, Now: time.Now, Open: func(context.Context, mysqladmin.Server) (databases.Admin, error) { return fa, nil }}
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.seedSite(t)

	resp, body := e.get(t, "/login")
	if resp.Header.Get("Content-Security-Policy") != ModernCSP {
		t.Fatalf("/login : CSP %q", resp.Header.Get("Content-Security-Policy"))
	}
	checkModernHTML(t, "/login", body)

	e.login(t, "admin", "admin123!")
	for _, page := range []string{"/", "/site/www.example.test/databases"} {
		resp, body := e.get(t, page)
		if resp.StatusCode != 200 {
			t.Fatalf("%s : %d", page, resp.StatusCode)
		}
		if resp.Header.Get("Content-Security-Policy") != ModernCSP {
			t.Errorf("%s : CSP %q", page, resp.Header.Get("Content-Security-Policy"))
		}
		checkModernHTML(t, page, body)
	}
	// Administration (F6) : nouvelle interface, CSP strict.
	if resp, body := e.get(t, "/admin/users"); resp.Header.Get("Content-Security-Policy") != ModernCSP {
		t.Error("/admin/users : CSP absent")
	} else {
		checkModernHTML(t, "/admin/users", body)
	}
	for _, d := range []string{"script-src 'self'", "style-src 'self'", "object-src 'none'", "frame-ancestors 'self'"} {
		if !strings.Contains(ModernCSP, d) || strings.Contains(ModernCSP, "unsafe") {
			t.Errorf("CSP : %q absent ou directive unsafe présente", d)
		}
	}
}

// Nouvelle interface : barre latérale selon le rôle, entrée active, onglet actif du site,
// suppressions confirmées (data-confirm) avec jeton dans le lien, avatar sans service tiers.
func TestModernLayoutContent(t *testing.T) {
	e := setup(t)
	c, _ := secret.New([]byte("app-secret"))
	e.p.Databases = &databases.Service{DB: e.p.DB, Cipher: c, Now: time.Now, Open: func(context.Context, mysqladmin.Server) (databases.Admin, error) { return &panelFakeAdmin{}, nil }}
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.addUser(t, "jdoe", "user1234!", account.RoleUser, false, "QRSTUVWXYZ234567")
	e.seedSite(t)

	e.login(t, "admin", "admin123!")
	_, body := e.get(t, "/")
	for _, want := range []string{`href="/admin/users"`, `href="/" aria-current="page"`, `data-dropdown-toggle="user-menu"`} {
		if !strings.Contains(body, want) {
			t.Errorf("/ (admin) : %q absent", want)
		}
	}
	if strings.Contains(body, "gravatar.com") {
		t.Error("avatar chargé depuis gravatar.com")
	}
	_, body = e.get(t, "/site/www.example.test/databases")
	if !regexp.MustCompile(`href="/site/www.example.test/databases" aria-current="page"`).MatchString(body) {
		t.Error("onglet Bases non actif")
	}
	if !regexp.MustCompile(`<form method="post" action="/site/www.example.test/database/delete/shopdb" class="contents"><input type="hidden" name="_token" value="[^"]+"><button type="submit"[^>]*\sdata-confirm="Delete the database shopdb and all its data\? This cannot be undone. Its users are kept, blocked until they have a database again." data-confirm-label="Delete"`).MatchString(body) {
		t.Error("suppression de base sans confirmation ou sans jeton")
	}
	e.get(t, "/logout")

	e.login(t, "jdoe", "user1234!")
	_, body = e.get(t, "/")
	if strings.Contains(body, `href="/admin/users"`) || strings.Contains(body, "/site/new") {
		t.Error("utilisateur simple : entrées d'administration ou d'ajout de site visibles")
	}
	if !strings.Contains(body, `>JD</span>`) {
		t.Error("initiales de l'avatar absentes")
	}
}

// Version du panneau jamais montrée sans session, même sous /admin (création du premier
// administrateur, page publique tant que la base est vide).
func TestFooterVersionHiddenWhenAnonymous(t *testing.T) {
	e := setup(t)
	resp, body := e.get(t, "/admin/user/creation")
	if resp.StatusCode != 200 || !strings.Contains(body, "© ") {
		t.Fatalf("%d", resp.StatusCode)
	}
	if strings.Contains(body, "· v") {
		t.Error("version affichée sans session")
	}
	if _, login := e.get(t, "/login"); strings.Contains(login, "· v") {
		t.Error("version affichée sur la page de connexion")
	}
}
