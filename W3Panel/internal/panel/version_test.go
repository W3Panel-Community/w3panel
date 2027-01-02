package panel

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"w3panel/internal/account"
	"w3panel/internal/versioncheck"
)

// Contrôle de version (G-116) : réservé aux administrateurs ; sans adresse, désactivé sans
// requête ; sinon comparaison à la version du binaire (2.5.5 dans les tests) sur le canal
// configuré, dernière version renvoyée.
func TestAppVersionCheck(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/v2":
			io.WriteString(w, "2.5.5")
		case "/v2-test":
			io.WriteString(w, "2.6.0-rc1\n")
		}
	}))
	defer srv.Close()

	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "")
	e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "ABCDEFGHIJKLMNOP")
	e.login(t, "bob", "bob12345!")
	if resp, _ := e.get(t, "/admin/app/version/check"); resp.StatusCode == 200 {
		t.Fatal("contrôle ouvert à un utilisateur")
	}
	e.get(t, "/logout")
	e.login(t, "admin", "admin123!")

	if _, body := e.get(t, "/admin/app/version/check"); strings.TrimSpace(body) != `{"current":"2.5.5","enabled":false,"latest":"","updateAvailable":false}` {
		t.Fatalf("désactivé : %q", body)
	}
	e.p.VersionCheck = &versioncheck.Checker{URL: srv.URL + "/v2", HTTP: srv.Client()}
	if _, body := e.get(t, "/admin/app/version/check"); strings.TrimSpace(body) != `{"current":"2.5.5","enabled":true,"latest":"2.5.5","updateAvailable":false}` {
		t.Fatalf("même version : %q", body)
	}
	e.p.DB.Exec(`INSERT INTO config ("key", value) VALUES ('release_channel', 'test') ON CONFLICT("key") DO UPDATE SET value = 'test'`)
	if _, body := e.get(t, "/admin/app/version/check"); strings.TrimSpace(body) != `{"current":"2.5.5","enabled":true,"latest":"2.6.0-rc1","updateAvailable":true}` {
		t.Fatalf("canal test : %q", body)
	}
	if hits.Load() != 2 {
		t.Fatalf("%d requêtes", hits.Load())
	}
	if resp, _ := e.postForm(t, "/admin/app/version/check", nil); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatal("POST accepté")
	}
}

// Pied de page : numéro de version sur toutes les pages pour un utilisateur connecté, quel que
// soit son rôle (demande du 17 nov. 2026) ; plus de contrôle de mise à jour (G-116 : Paramètres >
// General).
func TestFooterAdminAreaByPath(t *testing.T) {
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "")
	e.login(t, "admin", "admin123!")
	if _, body := e.get(t, "/admin/users"); strings.Contains(body, `data-version-check`) || !strings.Contains(body, "· v2.5.5") {
		t.Fatal("pied de page de l'administration : contrôle de version, ou version absente")
	}
	if _, body := e.get(t, "/?q=admin"); strings.Contains(body, "/admin/app/version/check") || !strings.Contains(body, "· v2.5.5") {
		t.Fatal("« admin » dans l'URI pris pour la zone d'administration, ou version absente hors administration")
	}
	e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "BBBBBBBBBBBBBBBB")
	e.login(t, "bob", "bob12345!")
	if _, body := e.get(t, "/"); !strings.Contains(body, "· v2.5.5") || strings.Contains(body, "/admin/app/version/check") {
		t.Fatal("version absente pour le rôle Utilisateur, ou contrôle de mise à jour montré")
	}
}

// Carte « W3Panel Version » de Paramètres > General (G-116) : administrateurs seulement,
// commande de mise à jour tirée de l'adresse du contrôle, message si le contrôle est coupé.
func TestSettingsVersionCard(t *testing.T) {
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "")
	e.addUser(t, "sam", "sam12345!", account.RoleSiteManager, false, "SSSSSSSSSSSSSSSS")
	e.login(t, "sam", "sam12345!")
	if resp, _ := e.get(t, "/admin/settings"); resp.StatusCode == 200 {
		t.Fatal("Paramètres ouverts au gestionnaire de sites")
	}
	e.login(t, "admin", "admin123!")
	_, body := e.get(t, "/admin/settings")
	if !strings.Contains(body, `data-version-state="disabled"`) || !strings.Contains(body, "version_check_url is empty") || strings.Contains(body, "data-update-command") {
		t.Fatal("contrôle coupé")
	}
	e.p.VersionCheck = &versioncheck.Checker{URL: "https://w3panel.siladel.fr/release/LATEST"}
	_, body = e.get(t, "/admin/settings")
	if !strings.Contains(body, `data-version-check="/admin/app/version/check" data-version-state="loading"`) ||
		!strings.Contains(body, `data-update-command>sudo w3panel-update</code>`) ||
		!strings.Contains(body, `<dd class="mt-1 font-mono font-medium">2.5.5</dd>`) {
		t.Fatal("carte de version")
	}
}

// Commande de mise à jour : seulement pour une adresse HTTPS en …/LATEST, sans caractère du shell.
func TestUpdateCommand(t *testing.T) {
	for in, want := range map[string]string{
		"https://w3panel.siladel.fr/release/LATEST": "sudo w3panel-update",
		"https://miroir.example/release/LATEST":     "curl -fsSL https://miroir.example/release/install | sudo bash -s -- --update",
		"https://example.com/version":               "",
		"http://example.com/release/LATEST":         "",
		"https://x.example/$(id)/LATEST":            "",
		"":                                          "",
	} {
		if got := updateCommand(in); got != want {
			t.Errorf("%q : %q", in, got)
		}
	}
}
