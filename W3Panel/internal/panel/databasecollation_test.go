package panel

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// Interclassement d'une nouvelle base (MySQL/MariaDB) : liste fermée avec « Server default » ;
// valeur hors de la liste refusée par le formulaire, rien de créé.
func TestNewDatabaseCollation(t *testing.T) {
	e, _ := securityEnv(t)
	dbEnv(t, e)
	_, body := e.get(t, "/site/www.example.test/database/new")
	for _, want := range []string{`name="site_database[collation]"`, `<option value="" selected="selected">Server default</option>`,
		`<option value="utf8mb4_unicode_ci">utf8mb4_unicode_ci</option>`, `<option value="utf8mb4_uca1400_ai_ci">`} {
		if !strings.Contains(body, want) {
			t.Errorf("formulaire : %s absent", want)
		}
	}
	resp, page := e.postForm(t, "/site/www.example.test/database/new", url.Values{"site_database[_token]": {formToken(t, body, "site_database")},
		"site_database[name]": {"collatedb"}, "site_database[userName]": {"collateuser"}, "site_database[userPassword]": {"Password-1234"},
		"site_database[collation]": {"utf8mb4_unicode_ci; DROP DATABASE mysql"}})
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, "The selected choice is invalid.") {
		t.Fatalf("interclassement hors liste : %d", resp.StatusCode)
	}
	var n int
	e.p.DB.QueryRow(`SELECT COUNT(*) FROM "database" WHERE name = 'collatedb'`).Scan(&n)
	if n != 0 {
		t.Fatal("base créée avec un interclassement hors liste")
	}
}
