package routes

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"w3panel/internal/account"
	"w3panel/internal/api"
	"w3panel/internal/api/apikey"
	"w3panel/internal/api/jobs"
)

// Clés rattachées à un utilisateur du panneau (audit de l'API, API-1 ; G-158 ;
// docs/doc_api.md, Conventions) : la clé a les droits de son utilisateur dans le panneau, limités par ses portées.

// accessEnv : deux sites avec chacun une base ; alice (Utilisateur) est rattachée au premier.
func accessEnv(t *testing.T) *testEnv {
	t.Helper()
	e, _ := dbSetup(t) // site shop.example.test, serveur SQL
	e.panel.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', 'blog.example.test', 'public', 'blog', 0, 'server { }', 0, 0)`)
	for i, d := range []string{"shop.example.test", "blog.example.test"} {
		e.panel.Exec(`INSERT INTO "database" (site_id, database_server_id, created_at, updated_at, name) SELECT id, 1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', ? FROM site WHERE domain_name = ?`,
			[]string{"shopdb", "blogdb"}[i], d)
	}
	for _, u := range [][2]string{{"alice", account.RoleUser}, {"marc", account.RoleSiteManager}, {"root-admin", account.RoleAdmin}} {
		if _, err := e.panel.Exec(`INSERT INTO user (timezone_id, created_at, updated_at, user_name, first_name, last_name, email, password, role, mfa, mfa_secret, status)
			VALUES (1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', ?, 'A', 'B', ?, 'x', ?, 0, ?, 1)`, u[0], u[0]+"@example.test", u[1], "SECRET"+u[0]); err != nil {
			t.Fatal(err)
		}
	}
	e.panel.Exec(`INSERT INTO user_sites (user_id, site_id) SELECT u.id, s.id FROM user u, site s WHERE u.user_name = 'alice' AND s.domain_name = 'shop.example.test'`)
	return e
}

// userToken : clé de portée admin rattachée à un utilisateur (seul le rôle limite).
func (e *testEnv) userToken(user string) string {
	e.t.Helper()
	tok, _, err := e.keys.CreateForUser(context.Background(), "cle-"+user, "", user, []string{apikey.ScopeAdmin}, testAllowedIPs, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	return tok
}

func TestKeyOfRestrictedUser(t *testing.T) {
	e := accessEnv(t)
	alice := e.userToken("alice")
	// Listes : seulement son site et sa base.
	var sites []SiteSummary
	e.data("GET", "/api/v1/sites", alice, "", 200, &sites)
	var dbs []Database
	e.data("GET", "/api/v1/databases", alice, "", 200, &dbs)
	if len(sites) != 1 || sites[0].DomainName != "shop.example.test" || len(dbs) != 1 || dbs[0].Name != "shopdb" {
		t.Fatalf("listes : %+v %+v", sites, dbs)
	}
	// Son site et sa base : accessibles.
	e.data("GET", "/api/v1/sites/shop.example.test", alice, "", 200, nil)
	e.data("GET", "/api/v1/databases/shopdb", alice, "", 200, nil)
	// Site et base d'un autre : 404, comme s'ils n'existaient pas (chemin ou corps).
	before := len(e.fake.Snapshot())
	for _, c := range []struct{ method, path, body, code string }{
		{"GET", "/api/v1/sites/blog.example.test", "", "SITE_NOT_FOUND"},
		{"GET", "/api/v1/sites/blog.example.test/php", "", "SITE_NOT_FOUND"},
		{"PATCH", "/api/v1/sites/blog.example.test/php", `{"phpVersion":"8.3"}`, "SITE_NOT_FOUND"},
		{"GET", "/api/v1/sites/blog.example.test/vhost", "", "SITE_NOT_FOUND"},
		{"GET", "/api/v1/sites/blog.example.test/permissions", "", "SITE_NOT_FOUND"},
		{"POST", "/api/v1/sites/blog.example.test/actions?confirm=blog.example.test", `{"action":"reset-permissions"}`, "SITE_NOT_FOUND"},
		{"POST", "/api/v1/sites/blog.example.test/actions", `{"action":"purge-cache"}`, "SITE_NOT_FOUND"},
		{"GET", "/api/v1/sites/blog.example.test/cron-jobs", "", "SITE_NOT_FOUND"},
		{"POST", "/api/v1/sites/blog.example.test/cron-jobs", `{"schedule":"* * * * *","command":"/usr/bin/true"}`, "SITE_NOT_FOUND"},
		{"DELETE", "/api/v1/sites/blog.example.test/cron-jobs/1", "", "SITE_NOT_FOUND"},
		{"GET", "/api/v1/sites/blog.example.test/metrics", "", "SITE_NOT_FOUND"},
		{"GET", "/api/v1/sites/blog.example.test/logs", "", "SITE_NOT_FOUND"},
		{"GET", "/api/v1/sites/blog.example.test/certificates", "", "SITE_NOT_FOUND"},
		{"POST", "/api/v1/sites/blog.example.test/certificates", `{"type":"letsencrypt"}`, "SITE_NOT_FOUND"},
		{"GET", "/api/v1/sites/blog.example.test/certificates/uid-x", "", "SITE_NOT_FOUND"},
		{"PATCH", "/api/v1/sites/blog.example.test/certificates/uid-x", `{"active":true}`, "SITE_NOT_FOUND"},
		{"DELETE", "/api/v1/sites/blog.example.test/certificates/uid-x", "", "SITE_NOT_FOUND"},
		{"POST", "/api/v1/sites/blog.example.test/certificates/uid-x/actions", `{"action":"renew"}`, "SITE_NOT_FOUND"},
		{"POST", "/api/v1/databases", `{"site":"blog.example.test","name":"blogdbx","userName":"bloguserx","userPassword":"Str0ng-pass!"}`, "SITE_NOT_FOUND"},
		{"GET", "/api/v1/databases/blogdb", "", "DATABASE_NOT_FOUND"},
		{"DELETE", "/api/v1/databases/blogdb?confirm=blogdb", "", "DATABASE_NOT_FOUND"},
		{"GET", "/api/v1/databases/blogdb/users", "", "DATABASE_NOT_FOUND"},
		{"POST", "/api/v1/databases/blogdb/users", `{"userName":"intrus","password":"Str0ng-pass!x","permissions":"read-write"}`, "DATABASE_NOT_FOUND"},
		{"PUT", "/api/v1/databases/blogdb/users/bloguser", `{"password":"Str0ng-pass!x","permissions":"read-write"}`, "DATABASE_NOT_FOUND"},
		{"DELETE", "/api/v1/databases/blogdb/users/bloguser?confirm=bloguser", "", "DATABASE_NOT_FOUND"},
		{"POST", "/api/v1/databases/blogdb/exports", `{"file":"x.sql.gz"}`, "DATABASE_NOT_FOUND"},
		{"POST", "/api/v1/databases/blogdb/imports?confirm=blogdb", `{"file":"x.sql.gz"}`, "DATABASE_NOT_FOUND"},
	} {
		if status, env := e.call(c.method, c.path, alice, c.body); status != 404 || errCode(env) != c.code {
			t.Errorf("%s %s : %d %s", c.method, c.path, status, env["error"])
		}
	}
	if n := len(e.fake.Snapshot()) - before; n != 0 {
		t.Errorf("%d commandes système lancées pour des sites d'un autre", n)
	}
	// Même réponse pour un site qui n'existe pas : rien ne distingue les deux cas.
	_, foreign := e.call("GET", "/api/v1/sites/blog.example.test", alice, "")
	_, missing := e.call("GET", "/api/v1/sites/nope.example.test", alice, "")
	strip := func(env map[string]json.RawMessage) string {
		var b struct{ Code, Message string }
		json.Unmarshal(env["error"], &b)
		return b.Code + "|" + strings.NewReplacer("blog.example.test", "X", "nope.example.test", "X").Replace(b.Message)
	}
	if strip(foreign) != strip(missing) {
		t.Errorf("site d'un autre %q, site inconnu %q", strip(foreign), strip(missing))
	}
	// Réservé aux gestionnaires ou aux administrateurs : 403, même avec la portée admin.
	for _, c := range [][3]string{
		{"POST", "/api/v1/sites", `{"type":"static","domainName":"n.example.test","siteUser":"nodesite","siteUserPassword":"S3cret-pass!x"}`},
		// Suppression d'un site, même le sien (G-213, AG-31).
		{"DELETE", "/api/v1/sites/shop.example.test?confirm=shop.example.test", ""},
		{"DELETE", "/api/v1/sites/blog.example.test?confirm=blog.example.test", ""},
		{"PUT", "/api/v1/sites/shop.example.test/vhost", `{"template":"server { }"}`},
		{"GET", "/api/v1/host/vhost-templates", ""},
		{"GET", "/api/v1/users", ""},
		{"GET", "/api/v1/host/info", ""},
		{"GET", "/api/v1/host/health", ""},
		{"GET", "/api/v1/host/security", ""},
		{"GET", "/api/v1/host/events", ""},
		{"GET", "/api/v1/host/notifications", ""},
		{"PATCH", "/api/v1/host/notifications/1", `{"read":true}`},
		{"GET", "/api/v1/host/database-servers", ""},
		{"GET", "/api/v1/host/database-servers/1/credentials", ""},
		{"GET", "/api/v1/host/domain", ""},
		{"GET", "/api/v1/host/snapshots", ""},
		{"GET", "/api/v1/host/backup-types", ""},
		{"GET", "/api/v1/host/backups", ""},
		{"POST", "/api/v1/host/backups", ""},
		{"POST", "/api/v1/sites/shop.example.test/backups", ""},
		{"GET", "/api/v1/sites/shop.example.test/backups", ""},
		{"GET", "/api/v1/sites/shop.example.test/backups/2026-11-20T04.15", ""},
		{"GET", "/api/v1/sites/shop.example.test/backups/2026-11-20T04.15/archive", ""},
		{"POST", "/api/v1/sites/shop.example.test/restores?confirm=shop.example.test", `{"backup":"2026-11-20T04.15"}`},
		{"POST", "/api/v1/host/services/nginx/actions", `{"action":"restart"}`},
	} {
		if status, env := e.call(c[0], c[1], alice, c[2]); status != 403 || errCode(env) != "INSUFFICIENT_ROLE" {
			t.Errorf("%s %s : %d %s", c[0], c[1], status, env["error"])
		}
	}
	// Événement d'audit au nom de la clé et de son utilisateur.
	e.data("POST", "/api/v1/databases/shopdb/users", alice, `{"userName":"shopreader","password":"Str0ng-pass!x","permissions":"read-only"}`, 201, nil)
	var actor string
	e.panel.QueryRow(`SELECT user_name FROM event ORDER BY id DESC LIMIT 1`).Scan(&actor)
	if actor != "api:cle-alice@alice" {
		t.Errorf("auteur de l'événement : %q", actor)
	}
}

func TestKeyOfManagerAndAdmin(t *testing.T) {
	e := accessEnv(t)
	marc, admin := e.userToken("marc"), e.userToken("root-admin")
	// Gestionnaire : tous les sites, création, vhost, modèles ; ni utilisateurs, ni serveur, ni sauvegardes.
	var sites []SiteSummary
	e.data("GET", "/api/v1/sites", marc, "", 200, &sites)
	if len(sites) != 2 {
		t.Fatalf("sites du gestionnaire : %+v", sites)
	}
	e.data("GET", "/api/v1/sites/blog.example.test", marc, "", 200, nil)
	e.data("GET", "/api/v1/databases/blogdb", marc, "", 200, nil)
	e.data("GET", "/api/v1/host/vhost-templates", marc, "", 200, nil)
	e.data("GET", "/api/v1/host/php", marc, "", 200, nil)
	if status, env := e.call("POST", "/api/v1/sites", marc, `{"type":"static","domainName":"pas un domaine","siteUser":"pasund","siteUserPassword":"court"}`); status != 422 {
		t.Errorf("création par le gestionnaire : %d %s", status, env["error"]) // 422 : le rôle passe, la saisie est refusée
	}
	for _, path := range []string{"/api/v1/users", "/api/v1/host/info", "/api/v1/host/backups", "/api/v1/host/security", "/api/v1/host/services", "/api/v1/host/logs", "/api/v1/host/database-servers", "/api/v1/host/database-servers/1/credentials"} {
		if status, env := e.call("GET", path, marc, ""); status != 403 || errCode(env) != "INSUFFICIENT_ROLE" {
			t.Errorf("gestionnaire, %s : %d %s", path, status, env["error"])
		}
	}
	if status, env := e.call("POST", "/api/v1/host/vhost-templates", marc, `{"name":"X","content":"server { }"}`); status != 403 {
		t.Errorf("modèle créé par le gestionnaire : %d %s", status, env["error"])
	}
	// Administrateur : tout.
	e.data("GET", "/api/v1/users", admin, "", 200, nil)
	e.data("GET", "/api/v1/host/info", admin, "", 200, nil)
	// Clé sans utilisateur : droits d'administrateur, comme avant.
	e.data("GET", "/api/v1/users", e.admin, "", 200, nil)
}

// Utilisateur désactivé, supprimé, ou dont le rôle baisse : la clé suit aussitôt.
func TestKeyFollowsItsUser(t *testing.T) {
	e := accessEnv(t)
	marc := e.userToken("marc")
	e.data("GET", "/api/v1/sites/blog.example.test", marc, "", 200, nil)
	e.panel.Exec(`UPDATE user SET role = ? WHERE user_name = 'marc'`, account.RoleUser)
	if status, env := e.call("GET", "/api/v1/sites/blog.example.test", marc, ""); status != 404 || errCode(env) != "SITE_NOT_FOUND" {
		t.Fatalf("rôle baissé : %d %s", status, env["error"])
	}
	e.panel.Exec(`UPDATE user SET status = 0 WHERE user_name = 'marc'`)
	if status, env := e.call("GET", "/api/v1/sites", marc, ""); status != 403 || errCode(env) != "KEY_USER_DISABLED" {
		t.Fatalf("désactivé : %d %s", status, env["error"])
	}
	e.panel.Exec(`DELETE FROM user WHERE user_name = 'marc'`)
	if status, env := e.call("GET", "/api/v1/users/me", marc, ""); status != 403 || errCode(env) != "KEY_USER_DISABLED" {
		t.Fatalf("supprimé : %d %s", status, env["error"])
	}
}

// AX-3 (audit du 22 nov. 2026) : une clé suit l'identifiant de son compte, pas son nom. Une clé
// d'avant (sans identifiant) est rattachée à sa première utilisation ; un renommage la garde ;
// un compte qui reprend le nom d'un compte supprimé n'hérite pas de ses clés ; supprimer un
// compte par l'API révoque ses clés (en les effaçant, G-428).
func TestKeyBoundToUserID(t *testing.T) {
	e := accessEnv(t)
	ctx := context.Background()
	var aliceID, marcID int64
	e.panel.QueryRow(`SELECT id FROM user WHERE user_name = 'alice'`).Scan(&aliceID)
	e.panel.QueryRow(`SELECT id FROM user WHERE user_name = 'marc'`).Scan(&marcID)
	keyOf := func(name string) *apikey.Key {
		list, _ := e.keys.List(ctx)
		for _, k := range list {
			if k.Name == name {
				return k
			}
		}
		t.Fatalf("clé %s absente", name)
		return nil
	}
	// Clé d'avant : rattachée au premier appel.
	alice := e.userToken("alice")
	e.data("GET", "/api/v1/users/me", alice, "", 200, nil)
	if k := keyOf("cle-alice"); k.UserID != aliceID {
		t.Fatalf("clé d'avant non rattachée : %d, attendu %d", k.UserID, aliceID)
	}
	// Renommage : la clé suit le compte, son nom affiché aussi.
	e.panel.Exec(`UPDATE user SET user_name = 'alice-b' WHERE id = ?`, aliceID)
	e.data("GET", "/api/v1/sites/shop.example.test", alice, "", 200, nil)
	if k := keyOf("cle-alice"); k.UserName != "alice-b" || k.UserID != aliceID {
		t.Fatalf("après renommage : %+v", k)
	}
	// Un autre compte reprend le nom « alice » : la clé ne le suit pas.
	e.panel.Exec(`INSERT INTO user (timezone_id, created_at, updated_at, user_name, first_name, last_name, email, password, role, mfa, mfa_secret, status)
		VALUES (1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'alice', 'A', 'B', 'alice2@example.test', 'x', ?, 0, 'SECRETalice2', 1)`, account.RoleAdmin)
	if status, _ := e.call("GET", "/api/v1/users", alice, ""); status != 403 {
		t.Fatalf("clé d'alice-b avec les droits du nouvel « alice » administrateur : %d", status)
	}
	// Compte supprimé puis nom repris par un administrateur : la clé reste refusée.
	tok, _, err := e.keys.CreateForUserID(ctx, "cle-marc", "", marcID, "marc", []string{apikey.ScopeAdmin}, testAllowedIPs, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.panel.Exec(`DELETE FROM user WHERE id = ?`, marcID)
	e.panel.Exec(`INSERT INTO user (timezone_id, created_at, updated_at, user_name, first_name, last_name, email, password, role, mfa, mfa_secret, status)
		VALUES (1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'marc', 'M', 'B', 'marc2@example.test', 'x', ?, 0, 'SECRETmarc2', 1)`, account.RoleAdmin)
	for _, path := range []string{"/api/v1/users", "/api/v1/host/database-servers/1/credentials"} {
		if status, env := e.call("GET", path, tok, ""); status != 403 || errCode(env) != "KEY_USER_DISABLED" {
			t.Fatalf("%s avec la clé de l'ancien marc : %d %s", path, status, env["error"])
		}
	}
	// Suppression par l'API : clés du compte révoquées.
	var newMarc int64
	e.panel.QueryRow(`SELECT id FROM user WHERE user_name = 'marc'`).Scan(&newMarc)
	if _, _, err := e.keys.CreateForUserID(ctx, "cle-marc2", "", newMarc, "marc", []string{apikey.ScopeSitesRead}, testAllowedIPs, nil); err != nil {
		t.Fatal(err)
	}
	if status, env := e.call("DELETE", fmt.Sprintf("/api/v1/users/%d?confirm=%d", newMarc, newMarc), e.admin, ""); status != 204 {
		t.Fatalf("suppression : %d %s", status, env["error"])
	}
	// G-428 : révoquée = effacée.
	if list, _ := e.keys.List(ctx); slices.ContainsFunc(list, func(k *apikey.Key) bool { return k.Name == "cle-marc2" }) {
		t.Fatal("clé du compte supprimé non effacée")
	}
}

// AX-4 (audit du 22 nov. 2026) : la portée admin d'une clé d'Utilisateur ou de gestionnaire de
// sites ne donne pas les tâches des autres clés ; celle d'un administrateur, si.
func TestAllJobsOnlyForAdminUsers(t *testing.T) {
	e := accessEnv(t)
	var j jobs.Job
	e.data("POST", "/api/v1/sites", e.admin, staticBody, 202, &j)
	e.waitJob(j.ID)
	for _, user := range []string{"alice", "marc"} {
		tok := e.userToken(user)
		var list []jobs.Job
		e.data("GET", "/api/v1/jobs", tok, "", 200, &list)
		if len(list) != 0 {
			t.Errorf("%s : %d tâche(s) d'autres clés", user, len(list))
		}
		for _, call := range [][3]string{{"GET", "/api/v1/jobs/" + j.ID, ""}, {"GET", "/api/v1/jobs/" + j.ID + "/logs", ""}, {"POST", "/api/v1/jobs/" + j.ID + "/actions", `{"action":"cancel"}`}} {
			if status, env := e.call(call[0], call[1], tok, call[2]); status != 404 || errCode(env) != "JOB_NOT_FOUND" {
				t.Errorf("%s %s %s : %d %s", user, call[0], call[1], status, env["error"])
			}
		}
	}
	var all []jobs.Job
	e.data("GET", "/api/v1/jobs", e.userToken("root-admin"), "", 200, &all)
	if len(all) != 1 || all[0].ID != j.ID {
		t.Fatalf("administrateur : %d tâche(s)", len(all))
	}
}

// AX-6 (audit du 22 nov. 2026) : une tâche qui tient un site seule (suppression, restauration)
// bloque les autres tâches de ce site, bases comprises ; 409 JOB_ALREADY_RUNNING avec la tâche
// et la ressource en cause.
func TestJobsLockTheirSite(t *testing.T) {
	e := accessEnv(t)
	release := make(chan struct{})
	defer close(release)
	hold, err := e.deps.Jobs.SubmitLocked("site.delete", "shop.example.test", "autre", "autre", []jobs.Lock{siteLock("shop.example.test", true)},
		func(ctx context.Context, _ func(string, ...any)) (any, error) {
			select {
			case <-release:
			case <-ctx.Done():
			}
			return nil, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	for _, call := range [][2]string{
		{"/api/v1/databases/shopdb/exports", `{"file":"backups/a.sql.gz"}`},
		{"/api/v1/databases/shopdb/imports?confirm=shopdb", `{"file":"backups/a.sql.gz"}`},
		{"/api/v1/sites/shop.example.test/actions?confirm=shop.example.test", `{"action":"reset-permissions"}`},
	} {
		status, env := e.call("POST", call[0], e.admin, call[1])
		f := errFields(env)
		if status != 409 || errCode(env) != "JOB_ALREADY_RUNNING" || len(f["jobId"]) != 1 || f["jobId"][0] != hold.ID || len(f["resource"]) != 1 || f["resource"][0] != "site:shop.example.test" {
			t.Errorf("%s : %d %s", call[0], status, env["error"])
		}
	}
}

// Classement des routes par rôle minimal : liste fermée de ce qui est ouvert aux gestionnaires
// et aux utilisateurs ; toute autre route, et toute route nouvelle, est réservée aux
// administrateurs tant qu'elle n'est pas ajoutée ici.
func TestRouteAccessLevels(t *testing.T) {
	e := newEnv(t)
	user := "GET /users/me, GET /jobs, GET /jobs/{job}, GET /jobs/{job}/logs, POST /jobs/{job}/actions, GET /sites, GET /sites/{site}, " +
		"GET /sites/{site}/php, PATCH /sites/{site}/php, GET /host/php, " +
		"GET /sites/{site}/vhost, GET /sites/{site}/permissions, POST /sites/{site}/actions, " +
		"GET /sites/{site}/accounts, GET /sites/{site}/accounts/{account}, PATCH /sites/{site}/accounts/{account}, " +
		"DELETE /sites/{site}/accounts/{account}, PUT /sites/{site}/accounts/{account}/password, GET /sites/{site}/accounts/{account}/ssh-keys, " +
		"PUT /sites/{site}/accounts/{account}/ssh-keys, GET /sites/{site}/login, PUT /sites/{site}/login, " +
		"GET /sites/{site}/ftp-accounts, GET /sites/{site}/ftp-accounts/{name}, POST /sites/{site}/ftp-accounts, PATCH /sites/{site}/ftp-accounts/{name}, DELETE /sites/{site}/ftp-accounts/{name}, " +
		"GET /sites/{site}/cron-jobs, POST /sites/{site}/cron-jobs, GET /sites/{site}/cron-jobs/{cronJob}, PATCH /sites/{site}/cron-jobs/{cronJob}, " +
		"DELETE /sites/{site}/cron-jobs/{cronJob}, GET /sites/{site}/metrics, GET /sites/{site}/logs, " +
		"GET /sites/{site}/security, PATCH /sites/{site}/security, GET /sites/{site}/security/firewall, PATCH /sites/{site}/security/firewall, " +
		"GET /sites/{site}/certificates, POST /sites/{site}/certificates, GET /sites/{site}/certificates/{cert}, PATCH /sites/{site}/certificates/{cert}, " +
		"DELETE /sites/{site}/certificates/{cert}, POST /sites/{site}/certificates/{cert}/actions, " +
		// Domaines associés (G-347) : mêmes droits que les certificats.
		"GET /sites/{site}/domains, GET /sites/{site}/domains/{name}, POST /sites/{site}/domains, PATCH /sites/{site}/domains/{name}, DELETE /sites/{site}/domains/{name}, POST /sites/{site}/domains/{name}/primary, " +
		"GET /databases, GET /databases/{database}, POST /databases, DELETE /databases/{database}, GET /databases/{database}/users, POST /databases/{database}/users, " +
		"PUT /databases/{database}/users/{user}, DELETE /databases/{database}/users/{user}, POST /databases/{database}/exports, POST /databases/{database}/imports, " +
		"GET /sites/{site}/database-users, DELETE /sites/{site}/database-users/{user}, " + // G-465
		"GET /sites/{site}/reverse-proxy, " + // G-490
		"GET /sites/{site}/antivirus, POST /sites/{site}/antivirus/scans" // G-224
	manager := "POST /sites, DELETE /sites/{site}, PUT /sites/{site}/vhost, " + // DELETE : G-213, AG-31
		"PUT /sites/{site}/reverse-proxy, POST /sites/{site}/reverse-proxy/cache/purge, " + // G-490
		"GET /host/vhost-templates, GET /host/vhost-templates/{name}, GET /host/site-types, GET /host/site-types/{type}, " +
		// Antivirus (G-224) : restaurer reste réservé aux administrateurs.
		"PATCH /sites/{site}/antivirus, POST /sites/{site}/antivirus/findings/{finding}/quarantine, " +
		"POST /sites/{site}/antivirus/findings/{finding}/ignore, DELETE /sites/{site}/antivirus/findings/{finding}/quarantine"
	want := map[string]string{}
	for _, r := range strings.Split(user, ", ") {
		want[r] = api.AccessUser
	}
	for _, r := range strings.Split(manager, ", ") {
		want[r] = api.AccessManager
	}
	seen := 0
	for _, rt := range e.srv.Routes() {
		id := rt.Method + " " + rt.Path
		if rt.Access != want[id] {
			t.Errorf("%s : accès %q, attendu %q", id, rt.Access, want[id])
		}
		if want[id] != "" {
			seen++
		}
	}
	if seen != len(want) {
		t.Errorf("%d routes classées trouvées sur %d", seen, len(want))
	}
}

// AX-44 (audit du 22 nov. 2026) : chaque route à portée refuse une clé qui ne l'a pas (403
// INSUFFICIENT_SCOPE), avant tout travail ; toutes les routes, pas un échantillon.
func TestEveryRouteChecksItsScope(t *testing.T) {
	e := newEnv(t)
	param := regexp.MustCompile(`\{[A-Za-z0-9_]+\}`)
	tokens := map[string]string{}
	for _, rt := range e.srv.Routes() {
		if rt.Scope == "" {
			continue
		}
		other := apikey.ScopeEventsRead
		if rt.Scope == other {
			other = apikey.ScopeJobsRead
		}
		tok, ok := tokens[other]
		if !ok {
			tok = e.token(other)
			tokens[other] = tok
		}
		before := len(e.fake.Snapshot())
		path := "/api/v1" + param.ReplaceAllString(rt.Path, "x")
		if status, env := e.call(rt.Method, path, tok, `{}`); status != 403 || errCode(env) != "INSUFFICIENT_SCOPE" {
			t.Errorf("%s %s sans %s : %d %s", rt.Method, rt.Path, rt.Scope, status, env["error"])
		}
		if n := len(e.fake.Snapshot()) - before; n != 0 {
			t.Errorf("%s %s : %d commande(s) lancée(s) malgré le refus", rt.Method, rt.Path, n)
		}
	}
}

// AX-44 : annulation réussie d'une tâche par l'API (seuls les refus étaient essayés).
func TestJobCancelledThroughAPI(t *testing.T) {
	e := newEnv(t)
	tok := e.token(apikey.ScopeJobsRead, apikey.ScopeJobsWrite)
	key, err := e.keys.Verify(context.Background(), tok)
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	j, err := e.deps.Jobs.Submit("site.backup", "x", key.ID, key.Name, func(ctx context.Context, _ func(string, ...any)) (any, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	<-started
	var view Job
	e.data("POST", "/api/v1/jobs/"+j.ID+"/actions", tok, `{"action":"cancel"}`, 200, &view)
	if done := e.waitJob(j.ID); done.Status != jobs.Cancelled {
		t.Fatalf("tâche après annulation : %s", done.Status)
	}
}

// G-276 (LP-AUDIT-163) : sonde anti-IDOR générée depuis toutes les routes déclarées, pas une
// liste écrite à la main : une route ajoutée est essayée d'office. Clé de portée admin d'un
// Utilisateur (alice, rattachée à shop seulement) :
//   - route qui nomme un site ou une base : le site ou la base d'un autre (blog, blogdb) reçoit
//     exactement la réponse d'un site ou d'une base qui n'existe pas (404, ou 422 si le corps est
//     refusé avant), jamais une réponse utile ;
//   - autre route qui n'est pas ouverte aux Utilisateurs : 403 ;
//
// et aucune commande système n'est lancée.
func TestEveryRouteRefusesOtherSite(t *testing.T) {
	e := accessEnv(t)
	alice := e.userToken("alice")
	param := regexp.MustCompile(`\{([A-Za-z0-9_]+)\}`)
	foreign := map[string]string{"site": "blog.example.test", "database": "blogdb"}
	missing := map[string]string{"site": "nope.example.test", "database": "nopedb"}
	build := func(rt api.Route, values map[string]string) string {
		path := param.ReplaceAllStringFunc(rt.Path, func(m string) string {
			if v, ok := values[m[1:len(m)-1]]; ok {
				return v
			}
			return "x"
		})
		if rt.Confirm != "" {
			c := values[rt.Confirm]
			if c == "" {
				c = "x"
			}
			path += "?confirm=" + c
		}
		return "/api/v1" + path
	}
	answer := func(status int, env map[string]json.RawMessage) string {
		var b struct{ Code string }
		json.Unmarshal(env["error"], &b)
		return fmt.Sprintf("%d %s", status, b.Code)
	}
	probed := 0
	for _, rt := range e.srv.Routes() {
		scoped := strings.Contains(rt.Path, "{site}") || strings.Contains(rt.Path, "{database}")
		if !scoped && rt.Access == api.AccessUser {
			continue // listes et fiches propres à la clé : filtrées, essayées ailleurs
		}
		before := len(e.fake.Snapshot())
		status, env := e.call(rt.Method, build(rt, foreign), alice, `{}`)
		probed++
		if status < 400 {
			t.Errorf("%s %s : %d, site ou base d'un autre servi", rt.Method, rt.Path, status)
		}
		switch {
		case scoped && rt.Access == api.AccessUser:
			st2, env2 := e.call(rt.Method, build(rt, missing), alice, `{}`)
			if got, want := answer(status, env), answer(st2, env2); got != want || (status != 404 && status != 422) {
				t.Errorf("%s %s : site d'un autre %q, site inconnu %q", rt.Method, rt.Path, got, want)
			}
		case status != 403 && status != 404:
			t.Errorf("%s %s : %d %s, attendu 403 (route fermée aux Utilisateurs)", rt.Method, rt.Path, status, env["error"])
		}
		if n := len(e.fake.Snapshot()) - before; n != 0 {
			t.Errorf("%s %s : %d commande(s) lancée(s)", rt.Method, rt.Path, n)
		}
	}
	if probed < 100 {
		t.Fatalf("routes essayées : %d", probed)
	}
}
