package panel

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/databases"
	"w3panel/internal/mysqladmin"
	"w3panel/internal/secret"
)

// dbEnv : service des bases du panneau, sans serveur joignable (essai de connexion refusé).
func dbEnv(t *testing.T, e *env) {
	t.Helper()
	c, _ := secret.New([]byte("app-secret"))
	e.p.Databases = &databases.Service{DB: e.p.DB, Cipher: c, Now: time.Now, Probe: func(context.Context, mysqladmin.Server) (string, string, error) {
		return "", "", errors.New("Access denied")
	}, Open: func(context.Context, mysqladmin.Server) (databases.Admin, error) {
		// Jamais le vrai serveur SQL de la machine de développement.
		return nil, errors.New("serveur SQL non joignable dans les tests")
	}}
}

// dialogPart : contenu de la fenêtre <dialog id> de la page.
func dialogPart(t *testing.T, body, id string) string {
	t.Helper()
	i := strings.Index(body, `<dialog id="`+id+`"`)
	if i < 0 {
		t.Fatalf("fenêtre %s absente", id)
	}
	return body[i : i+strings.Index(body[i:], "</dialog>")]
}

// Formulaires d'ajout en fenêtre (serveur SQL, compte, clé d'API) : fenêtre fermée au chargement,
// bouton qui l'ouvre ; envoi refusé : liste réaffichée avec la fenêtre ouverte, les messages
// dedans et la saisie (jamais le mot de passe d'un serveur SQL) ; pages d'ajout seules gardées quand elles
// existent.
func TestAddDialogs(t *testing.T) {
	e, _ := securityEnv(t)
	dbEnv(t, e)
	for _, c := range []struct{ list, id, page string }{
		{"/admin/database-servers", "database-server-dialog", "/admin/database-server/add"},
		{"/admin/users", "user-dialog", "/admin/user/new"},
	} {
		_, body := e.get(t, c.list)
		if d := dialogPart(t, body, c.id); strings.Contains(d, "data-dialog-show") || !strings.Contains(body, `data-dialog-open="`+c.id+`"`) {
			t.Errorf("%s : fenêtre ouverte au chargement ou bouton absent", c.list)
		}
		if resp, b := e.get(t, c.page); resp.StatusCode != http.StatusOK || strings.Contains(b, `<dialog id="`+c.id+`"`) {
			t.Errorf("%s : page d'ajout seule", c.page)
		}
	}

	// Serveur SQL refusé (hôte vide) : fenêtre rouverte, erreur, mot de passe non réaffiché.
	_, body := e.get(t, "/admin/database-servers")
	resp, body := e.postForm(t, "/admin/database-server/add", url.Values{"admin_database_server[_token]": {formToken(t, body, "admin_database_server")},
		"admin_database_server[engine]": {"mysql"}, "admin_database_server[host]": {""}, "admin_database_server[port]": {"3306"},
		"admin_database_server[userName]": {"admin"}, "admin_database_server[password]": {"secret-pw-123"}})
	d := dialogPart(t, body, "database-server-dialog")
	if resp.StatusCode != http.StatusOK || !strings.Contains(d, "data-dialog-show") || !strings.Contains(d, "alert-danger") || strings.Contains(body, "secret-pw-123") || !strings.Contains(d, `value="admin"`) {
		t.Fatalf("serveur SQL refusé : %d", resp.StatusCode)
	}

	// Compte refusé (nom vide) : fenêtre rouverte avec l'erreur, sites et mot de passe absent.
	_, body = e.get(t, "/admin/users")
	resp, body = e.postForm(t, "/admin/user/new", url.Values{"admin_user[_token]": {formToken(t, body, "admin_user")}, "admin_user[userName]": {""},
		"admin_user[email]": {"x@example.com"}, "admin_user[firstName]": {"Ann"}, "admin_user[lastName]": {"Doe"}, "admin_user[plainPassword]": {"user-pw-12345"},
		"admin_user[status]": {"1"}, "admin_user[role]": {account.RoleUser}})
	d = dialogPart(t, body, "user-dialog")
	if resp.StatusCode != http.StatusOK || !strings.Contains(d, "data-dialog-show") || !strings.Contains(d, "alert-danger") || !strings.Contains(d, `value="x@example.com"`) || !strings.Contains(d, `id="site-selection-container"`) {
		t.Fatalf("compte refusé : %d", resp.StatusCode)
	}
	// Utilisateur SQL d'un site refusé (nom vide) : page Databases, fenêtre rouverte avec
	// l'erreur, mot de passe à ressaisir ; page d'ajout seule gardée.
	_, body = e.get(t, "/site/www.example.test/databases")
	if d := dialogPart(t, body, "database-user-dialog"); strings.Contains(d, "data-dialog-show") || !strings.Contains(body, `data-dialog-open="database-user-dialog"`) {
		t.Error("utilisateur SQL : fenêtre ouverte au chargement ou bouton absent")
	}
	resp, body = e.postForm(t, "/site/www.example.test/database/user/new", url.Values{"site_database_user[_token]": {formToken(t, body, "site_database_user")},
		"site_database_user[userName]": {""}, "site_database_user[password]": {"db-pw-12345"}, "site_database_user[permissions]": {"read-write"}})
	d = dialogPart(t, body, "database-user-dialog")
	if resp.StatusCode != http.StatusOK || !strings.Contains(d, "data-dialog-show") || !strings.Contains(d, "alert-danger") || strings.Contains(body, "db-pw-12345") {
		t.Fatalf("utilisateur SQL refusé : %d", resp.StatusCode)
	}
	if resp, b := e.get(t, "/site/www.example.test/database/user/new"); resp.StatusCode != http.StatusOK || strings.Contains(b, `<dialog id="database-user-dialog"`) {
		t.Error("page d'ajout seule de l'utilisateur SQL")
	}

	// Le mot de passe d'un compte est un champ texte visible (bouton « Generate new password ») : il
	// est gardé après un refus, comme sur la page « New User » ; seul celui du serveur SQL est masqué.
}

// G-424 : bloc des utilisateurs SQL seulement quand le site a une base MariaDB ou PostgreSQL.
func TestDatabaseUsersOnlyWithSQLDatabase(t *testing.T) {
	e, _ := securityEnv(t)
	dbEnv(t, e)
	if _, body := e.get(t, "/site/www.example.test/databases"); !strings.Contains(body, "Database Users") {
		t.Fatal("bloc absent avec une base MySQL")
	}
	e.p.DB.Exec(`DELETE FROM database_user`)
	e.p.DB.Exec(`DELETE FROM "database"`)
	if _, body := e.get(t, "/site/www.example.test/databases"); strings.Contains(body, "Database Users") || !strings.Contains(body, "No databases found.") {
		t.Fatal("bloc affiché sans base SQL")
	}
}

// G-424 : onglet Paramètres : PHP et Redis en accordéon, fermés au chargement.
func TestSettingsAccordions(t *testing.T) {
	e, _ := securityEnv(t)
	_, body := e.get(t, "/site/www.example.test/settings")
	for _, want := range []string{`data-settings-accordion="php">`, `id="redis" data-settings-accordion="redis">`} {
		if !strings.Contains(body, want) {
			t.Errorf("%q absent", want)
		}
	}
}
