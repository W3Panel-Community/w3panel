package panel

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"w3panel/internal/account"
	"w3panel/internal/routes"
	"w3panel/internal/system"
)

// routeParamRe : paramètres des chemins de la table des routes ({domainName}, {id}…).
var routeParamRe = regexp.MustCompile(`\{([^}]+)\}`)

// concretePath remplit les paramètres d'un chemin : le domaine du site d'essai, et une
// valeur quelconque pour les autres.
func concretePath(path string) string {
	return routeParamRe.ReplaceAllStringFunc(path, func(m string) string {
		if m == "{domainName}" {
			return "www.example.test"
		}
		return "1"
	})
}

// muxPatternRe : chemins déclarés au ServeMux du panneau (mux.HandleFunc("GET /chemin", …)).
var muxPatternRe = regexp.MustCompile(`mux\.Handle(?:Func)?\("(?:[A-Z]+ )?(/[^"]*)"`)

// muxPaths : chemins réellement servis par le panneau, lus dans les fichiers du paquet (G-276,
// LP-AUDIT-163 : la table des routes héritée ne contient pas les pages récentes).
func muxPaths(t *testing.T) []string {
	t.Helper()
	files, _ := filepath.Glob("*.go")
	var out []string
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range muxPatternRe.FindAllStringSubmatch(string(b), -1) {
			if !slices.Contains(out, m[1]) {
				out = append(out, m[1])
			}
		}
	}
	if len(out) < 140 {
		t.Fatalf("chemins du panneau : %d", len(out))
	}
	return out
}

// requestAs envoie GET puis POST (formulaire vide) sur le chemin et renvoie les réponses.
func requestAs(t *testing.T, e *env, path string) []*http.Response {
	t.Helper()
	resp, _ := e.get(t, path)
	post, _ := e.postForm(t, path, url.Values{"x": {"1"}})
	return []*http.Response{resp, post}
}

// TestAdminRoutesRefuseNonAdmins : revue AI-16. Toute route de l'administration (table des
// routes, plus les pages propres à W3Panel) refuse le gestionnaire de sites et le rôle
// Utilisateur, sans rien lancer sur le système.
func TestAdminRoutesRefuseNonAdmins(t *testing.T) {
	e := setup(t)
	fake := &system.Fake{}
	e.p.System = fake
	e.seedSite(t)
	e.addUser(t, "sam", "sam12345!", account.RoleSiteManager, false, "SSSSSSSSSSSSSSSS")
	e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "BBBBBBBBBBBBBBBB")
	paths := []string{"/admin/api-keys", "/admin/api-keys/revoke", "/admin/api-keys/ips",
		"/admin/zfs/settings", "/admin/zfs/snapshots", "/admin/zfs/snapshots/load", "/admin/zfs/snapshot/create", "/admin/zfs/snapshot/delete/w3panel-x",
		"/admin/php-versions", "/admin/php-versions/status", "/admin/php-versions/install/8.2", "/admin/php-versions/remove/8.4", "/admin/php-versions/offer/8.4",
		"/admin/postgresql/status", "/admin/postgresql/install", "/admin/postgresql/client",
		"/admin/settings/alerts", "/admin/settings/smtp", "/admin/settings/redis", "/admin/settings/ssh", "/admin/settings/applications", "/admin/settings/redis/site/www.example.test", "/admin/instance/redis", "/admin/instance/php", "/admin/php-versions/extensions/forbid", "/admin/php-versions/extensions/allow", "/admin/settings/alerts/test/email", "/admin/settings/alerts/test/webhook", "/admin/settings/smtp/test", "/admin/cloud-snapshots", "/admin/cloud-snapshots/provider",
		"/admin/remote-backup/host-key", "/admin/remote-backup/backups", "/admin/remote-backup/backups/load",
		"/admin/remote-backup/restore?date=2026-11-14&time=02.00&domain=www.example.test", "/admin/remote-backup/restore/status"}
	for _, r := range routes.All() {
		if strings.HasPrefix(r.Path, "/admin/") && r.Path != "/admin/user/creation" {
			paths = append(paths, concretePath(r.Path))
		}
	}
	// Toutes les pages d'administration du ServeMux (G-276), sauf la création du premier
	// administrateur et la consommation des sites (lecture ouverte au gestionnaire, essayée à part).
	for _, mp := range muxPaths(t) {
		if p := concretePath(mp); strings.HasPrefix(mp, "/admin/") && mp != "/admin/user/creation" && mp != "/admin/site-usage" && !slices.Contains(paths, p) {
			paths = append(paths, p)
		}
	}
	if len(paths) < 80 {
		t.Fatalf("%d routes d'administration seulement", len(paths))
	}
	for _, u := range [][2]string{{"sam", "sam12345!"}, {"bob", "bob12345!"}} {
		e.login(t, u[0], u[1])
		for _, p := range paths {
			for _, resp := range requestAs(t, e, p) {
				if resp.StatusCode != http.StatusFound || strings.HasPrefix(resp.Header.Get("Location"), "/admin") {
					t.Errorf("%s : %s → %d %q", u[0], p, resp.StatusCode, resp.Header.Get("Location"))
				}
			}
		}
	}
	if n := len(fake.Snapshot()); n != 0 {
		t.Fatalf("%d commande(s) système lancée(s) par un non-administrateur", n)
	}
}

// La consommation des sites est ouverte en lecture au gestionnaire de sites (lien dans le menu),
// pas au rôle Utilisateur ; un POST reste refusé au gestionnaire (demande du 17 nov. 2026).
func TestSiteUsageOpenToSiteManager(t *testing.T) {
	e := setup(t)
	e.p.System = &system.Fake{}
	e.seedSite(t)
	e.addUser(t, "sam", "sam12345!", account.RoleSiteManager, false, "SSSSSSSSSSSSSSSS")
	e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "BBBBBBBBBBBBBBBB")
	e.login(t, "sam", "sam12345!")
	resp, body := e.get(t, "/admin/site-usage")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `href="/admin/site-usage"`) {
		t.Fatalf("gestionnaire : %d", resp.StatusCode)
	}
	if post, _ := e.postForm(t, "/admin/site-usage", url.Values{"x": {"1"}}); post.StatusCode != http.StatusFound || strings.HasPrefix(post.Header.Get("Location"), "/admin") {
		t.Fatalf("POST du gestionnaire : %d %q", post.StatusCode, post.Header.Get("Location"))
	}
	if _, home := e.get(t, "/"); !strings.Contains(home, `href="/admin/site-usage"`) || strings.Contains(home, "/admin/users") {
		t.Fatal("menu du gestionnaire : lien de consommation absent, ou administration visible")
	}
	e.login(t, "bob", "bob12345!")
	if resp, _ := e.get(t, "/admin/site-usage"); resp.StatusCode != http.StatusFound || strings.HasPrefix(resp.Header.Get("Location"), "/admin") {
		t.Fatalf("Utilisateur : %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if _, home := e.get(t, "/"); strings.Contains(home, `href="/admin/site-usage"`) {
		t.Fatal("lien de consommation montré au rôle Utilisateur")
	}
}

// TestSiteRoutesRefuseUnassignedUser : revue AI-16. Toute route d'un site refuse un compte
// Utilisateur qui n'est pas rattaché au site, sans rien lancer sur le système.
func TestSiteRoutesRefuseUnassignedUser(t *testing.T) {
	e := setup(t)
	fake := &system.Fake{}
	e.p.System = fake
	e.seedSite(t)
	e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "BBBBBBBBBBBBBBBB")
	e.login(t, "bob", "bob12345!")
	// Table des routes héritée et chemins du ServeMux (G-276 : pages récentes comprises, comme
	// …/file-manager/permissions et l'API du gestionnaire de fichiers).
	var paths []string
	for _, r := range routes.All() {
		if strings.Contains(r.Path, "{domainName}") {
			paths = append(paths, concretePath(r.Path))
		}
	}
	for _, mp := range muxPaths(t) {
		if p := concretePath(mp); strings.Contains(mp, "{domainName}") && !slices.Contains(paths, p) {
			paths = append(paths, p)
		}
	}
	// LP-AUDIT-210 : le refus doit venir du contrôle du site (redirection vers « / » de loadSite,
	// 404 ou 405), jamais d'un autre contrôle : un POST sans jeton CSRF reçu un 403 « jeton
	// invalide » masquait un gestionnaire qui aurait oublié loadSite.
	for _, p := range paths {
		for _, resp := range requestAs(t, e, p) {
			switch {
			case resp.StatusCode == http.StatusFound && resp.Header.Get("Location") == "/":
			case resp.StatusCode == http.StatusNotFound, resp.StatusCode == http.StatusMethodNotAllowed:
			// API du gestionnaire de fichiers : son contrôle du site (opened) répond 403 en JSON.
			case resp.StatusCode == http.StatusForbidden && strings.Contains(p, "/file-manager/backend"):
			default:
				t.Errorf("%s %s : %d %q, refus du contrôle du site attendu", resp.Request.Method, p, resp.StatusCode, resp.Header.Get("Location"))
			}
		}
	}
	if len(paths) < 60 { // 63 au 26 nov. 2026
		t.Fatalf("%d routes de site seulement", len(paths))
	}
	if c := len(fake.Snapshot()); c != 0 {
		t.Fatalf("%d commande(s) système lancée(s) pour un site non rattaché", c)
	}
}
