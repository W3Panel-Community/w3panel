package routes

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"w3panel/internal/account"
	"w3panel/internal/api/apikey"
	"w3panel/internal/auth"
	"w3panel/internal/session"
)

// userURL : adresse d'un utilisateur par son identifiant stable.
func userURL(u User) string { return "/api/v1/users/" + strconv.FormatInt(u.ID, 10) }

func TestUsersLifecycle(t *testing.T) {
	e := newEnv(t)
	e.panel.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', 'shop.example.test', 'public', 'shop', 0, '', 0, 0)`)

	var jane, u User
	e.data("POST", "/api/v1/users", e.admin, `{"userName":"Jane.Doe","email":"JANE@example.test","firstName":"jane","lastName":"doe","password":"Passw0rd-long","role":"admin","timezone":"Europe/Paris"}`, 201, &jane)
	if jane.ID == 0 || jane.UserName != "jane.doe" || jane.Email != "jane@example.test" || jane.Role != "admin" || !jane.Active || jane.Timezone != "Europe/Paris" || len(jane.Sites) != 0 {
		t.Fatalf("%+v", jane)
	}
	// ROLE_USER : sites obligatoires et existants.
	status, env := e.call("POST", "/api/v1/users", e.admin, `{"userName":"bob","email":"bob@example.test","firstName":"Bob","lastName":"Bee","password":"Passw0rd-long","role":"user","sites":["absent.test"]}`)
	if status != 422 || !strings.Contains(string(env["error"]), `"sites"`) {
		t.Fatalf("%d %s", status, env["error"])
	}
	// 201 : l'utilisateur créé et son adresse, par son identifiant.
	r := httptest.NewRequest("POST", "https://api.test/api/v1/users", strings.NewReader(`{"userName":"bob","email":"bob@example.test","firstName":"Bob","lastName":"Bee","password":"Passw0rd-long","role":"ROLE_USER","sites":["shop.example.test"]}`))
	r.Header.Set("Authorization", "Bearer "+e.admin)
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	var created struct{ Data User }
	json.Unmarshal(w.Body.Bytes(), &created)
	bobUser := created.Data
	if w.Code != 201 || bobUser.ID == 0 || bobUser.ID == jane.ID || bobUser.Role != "user" || strings.Join(bobUser.Sites, ",") != "shop.example.test" || bobUser.Timezone != "UTC" ||
		w.Header().Get("Location") != userURL(bobUser) {
		t.Fatalf("%d %s (Location %q)", w.Code, w.Body.String(), w.Header().Get("Location"))
	}
	bobURL := userURL(bobUser)
	// Doublon, mot de passe court, rôle et fuseau inconnus : champs nommés comme l'API.
	status, env = e.call("POST", "/api/v1/users", e.admin, `{"userName":"bob","email":"x@example.test","firstName":"Bo","lastName":"Bo","password":"court","role":"chef","timezone":"Mars/Base"}`)
	if f := errFields(env); status != 422 || len(f["userName"]) == 0 || len(f["password"]) == 0 || len(f["role"]) == 0 || len(f["timezone"]) == 0 {
		t.Fatalf("%d %+v", status, f)
	}
	var list []User
	e.data("GET", "/api/v1/users", e.token(apikey.ScopeUsersRead), "", 200, &list)
	if len(list) != 2 {
		t.Fatalf("%+v", list)
	}
	// Filtre par rôle ; rôle inconnu refusé.
	e.data("GET", "/api/v1/users?role=ROLE_USER", e.admin, "", 200, &list)
	if len(list) != 1 || list[0].ID != bobUser.ID {
		t.Fatalf("filtre role : %+v", list)
	}
	if status, env := e.call("GET", "/api/v1/users?role=chef", e.admin, ""); status != 422 || errCode(env) != "INVALID_FILTER" {
		t.Fatalf("%d %s", status, env["error"])
	}
	// Le nom n'est plus une adresse : seul l'identifiant désigne un utilisateur.
	for _, path := range []string{"/api/v1/users/bob", "/api/v1/users/0", "/api/v1/users/999", "/api/v1/users/01", "/api/v1/users/-1", "/api/v1/users/1e0"} {
		if status, env := e.call("GET", path, e.admin, ""); status != 404 || errCode(env) != "USER_NOT_FOUND" {
			t.Errorf("%s : %d %s", path, status, env["error"])
		}
	}
	// PATCH partiel : seuls les champs donnés changent.
	e.data("PATCH", bobURL, e.admin, `{"firstName":"Robert"}`, 200, &u)
	if u.ID != bobUser.ID || u.FirstName != "Robert" || u.LastName != "Bee" || strings.Join(u.Sites, ",") != "shop.example.test" {
		t.Fatalf("%+v", u)
	}
	if n := countEvents(e, "ADMIN_USER_UPDATE"); n != 1 {
		t.Fatalf("événements %d", n)
	}
	// Le nom change, l'adresse reste : l'identifiant est stable.
	e.data("PATCH", bobURL, e.admin, `{"userName":"robert"}`, 200, &u)
	if u.ID != bobUser.ID || u.UserName != "robert" {
		t.Fatalf("renommage : %+v", u)
	}
	e.data("GET", bobURL, e.admin, "", 200, &u)
	if u.UserName != "robert" || u.FirstName != "Robert" {
		t.Fatalf("après renommage : %+v", u)
	}
	// Mot de passe : sessions fermées, nouveau mot de passe valable ; 204 sans corps.
	bob, _ := account.Repo{DB: e.panel}.ByID(context.Background(), bobUser.ID)
	st := session.NewStore(e.panel)
	sess, _ := st.New()
	sess.UserID = bob.ID
	sess.MarkDirty()
	st.Save(context.Background(), sess)
	e.data("PUT", bobURL+"/password", e.admin, `{"password":"N3w-password!"}`, 204, nil)
	var nsess int
	e.panel.QueryRow(`SELECT COUNT(*) FROM w3panel_session WHERE json_extract(data, '$.uid') = ?`, bob.ID).Scan(&nsess)
	bob, _ = account.Repo{DB: e.panel}.ByID(context.Background(), bobUser.ID)
	if ok, _, _ := auth.VerifyPassword(bob.Password, "N3w-password!"); !ok || nsess != 0 {
		t.Fatalf("mot de passe %v, sessions %d", ok, nsess)
	}
	// Retrait de la double authentification (API-5) : confirmation exigée, puis 204.
	e.panel.Exec(`UPDATE user SET mfa = 1 WHERE id = ?`, bobUser.ID)
	for _, path := range []string{bobURL + "/mfa", bobURL + "/mfa?confirm=robert", bobURL + "/mfa?confirm=" + strconv.FormatInt(jane.ID, 10)} {
		if status, env := e.call("DELETE", path, e.admin, ""); status != 428 || errCode(env) != "CONFIRMATION_REQUIRED" {
			t.Fatalf("%s : %d %s", path, status, env["error"])
		}
	}
	e.data("GET", bobURL, e.admin, "", 200, &u)
	if !u.MFA {
		t.Fatal("MFA retirée sans confirmation")
	}
	e.data("DELETE", bobURL+"/mfa?confirm="+strconv.FormatInt(bobUser.ID, 10), e.admin, "", 204, nil)
	e.data("GET", bobURL, e.admin, "", 200, &u)
	if u.MFA {
		t.Fatal("MFA toujours active")
	}
	// Suppression : confirmation par l'identifiant, 204.
	if status, env := e.call("DELETE", bobURL+"?confirm=robert", e.admin, ""); status != 428 || errCode(env) != "CONFIRMATION_REQUIRED" {
		t.Fatalf("%d %s", status, env["error"])
	}
	e.data("DELETE", bobURL+"?confirm="+strconv.FormatInt(bobUser.ID, 10), e.admin, "", 204, nil)
	if status, env := e.call("GET", bobURL, e.admin, ""); status != 404 || errCode(env) != "USER_NOT_FOUND" {
		t.Fatalf("%d %s", status, env["error"])
	}
	if countEvents(e, "ADMIN_USER_ADD") != 2 || countEvents(e, "ADMIN_USER_DELETE") != 1 {
		t.Fatal("événements d'audit")
	}
}

// GET /users/me (à la place de /keys/self) : la clé, son utilisateur et ce qu'il voit ; aucune
// portée requise ; jamais de secret.
func TestUsersMe(t *testing.T) {
	e := accessEnv(t)
	var me Me
	// Clé sans utilisateur : user null, droits d'administrateur.
	status, env := e.call("GET", "/api/v1/users/me", e.token(apikey.ScopeSitesRead), "")
	json.Unmarshal(env["data"], &me)
	if status != 200 || me.User != nil || !strings.Contains(string(env["data"]), `"user":null`) || me.Key.Name != "sites-read" || strings.Join(me.Key.Scopes, ",") != "sites:read" ||
		len(me.Key.AllowedIPs) != len(testAllowedIPs) || me.Key.AllowedIPs[0] != "127.0.0.0/8" || me.Key.ID == "" || me.Key.CreatedAt.IsZero() {
		t.Fatalf("%d %s", status, env["data"])
	}
	if strings.Contains(string(env["data"]), "lpk_") || strings.Contains(strings.ToLower(string(env["data"])), "secret") {
		t.Fatalf("secret rendu : %s", env["data"])
	}
	// Utilisateur limité à ses sites.
	e.data("GET", "/api/v1/users/me", e.userToken("alice"), "", 200, &me)
	if me.User == nil || me.User.ID == 0 || me.User.UserName != "alice" || me.User.Role != "user" || me.User.AllSites || strings.Join(me.User.Sites, ",") != "shop.example.test" ||
		me.Key.Name != "cle-alice" || me.Key.ExpiresAt != nil {
		t.Fatalf("%+v %+v", me.User, me.Key)
	}
	// Gestionnaire : tous les sites, liste vide.
	e.data("GET", "/api/v1/users/me", e.userToken("marc"), "", 200, &me)
	if me.User == nil || me.User.Role != "site-manager" || !me.User.AllSites || len(me.User.Sites) != 0 {
		t.Fatalf("%+v", me.User)
	}
	// « me » n'est pas un identifiant d'utilisateur pour les autres routes ; l'ancienne adresse est retirée.
	if status, env := e.call("DELETE", "/api/v1/users/me?confirm=me", e.admin, ""); status != 404 || errCode(env) != "USER_NOT_FOUND" {
		t.Fatalf("DELETE /users/me : %d %s", status, env["error"])
	}
	if status, env := e.call("GET", "/api/v1/keys/self", e.admin, ""); status != 404 || errCode(env) != "NOT_FOUND" {
		t.Fatalf("%d %s", status, env["error"])
	}
}

// Le dernier administrateur actif ne peut être ni rétrogradé, ni désactivé, ni supprimé.
func TestLastAdminProtected(t *testing.T) {
	e := newEnv(t)
	var root User
	e.data("POST", "/api/v1/users", e.admin, `{"userName":"root.admin","email":"a@example.test","firstName":"Ada","lastName":"Admin","password":"Passw0rd-long","role":"admin"}`, 201, &root)
	rootURL, confirm := userURL(root), "?confirm="+strconv.FormatInt(root.ID, 10)
	for _, body := range []string{`{"role":"user","sites":[]}`, `{"active":false}`, `{"role":"site-manager"}`} {
		if status, env := e.call("PATCH", rootURL, e.admin, body); status != 409 || errCode(env) != "LAST_ADMIN" {
			if !(status == 422 && strings.Contains(body, `"user"`)) { // ROLE_USER sans site : refus de validation d'abord
				t.Errorf("%s : %d %s", body, status, env["error"])
			}
		}
	}
	if status, env := e.call("DELETE", rootURL+confirm, e.admin, ""); status != 409 || errCode(env) != "LAST_ADMIN" {
		t.Fatalf("%d %s", status, env["error"])
	}
	// Avec un second administrateur, la suppression passe.
	e.data("POST", "/api/v1/users", e.admin, `{"userName":"second","email":"s@example.test","firstName":"Sam","lastName":"Second","password":"Passw0rd-long","role":"admin"}`, 201, nil)
	e.data("DELETE", rootURL+confirm, e.admin, "", 204, nil)
}

func countEvents(e *testEnv, name string) int {
	var n int
	e.panel.QueryRow(`SELECT COUNT(*) FROM event WHERE event_name = ? AND user_name = 'api:admin'`, name).Scan(&n)
	return n
}

// TestUsersWriteCannotTouchAdmins : avec users:write sans admin, une clé gère les comptes non
// administrateurs mais ne peut ni créer, ni promouvoir, ni modifier, ni supprimer un
// administrateur, ni changer son mot de passe, ni retirer sa double authentification
// (audit AE-2).
func TestUsersWriteCannotTouchAdmins(t *testing.T) {
	e := newEnv(t)
	e.panel.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', 'shop.example.test', 'public', 'shop', 0, '', 0, 0)`)
	var boss, bob User
	e.data("POST", "/api/v1/users", e.admin, `{"userName":"boss","email":"boss@example.test","firstName":"Ada","lastName":"Boss","password":"Passw0rd-long","role":"admin"}`, 201, &boss)
	bossURL, bossConfirm := userURL(boss), "?confirm="+strconv.FormatInt(boss.ID, 10)
	w := e.token(apikey.ScopeUsersWrite)
	denied := func(method, path, body string) {
		t.Helper()
		if status, env := e.call(method, path, w, body); status != 403 || errCode(env) != "INSUFFICIENT_SCOPE" {
			t.Errorf("%s %s : %d %s", method, path, status, env["error"])
		}
	}
	denied("POST", "/api/v1/users", `{"userName":"evil","email":"evil@example.test","firstName":"Eve","lastName":"Vil","password":"Passw0rd-long","role":"admin"}`)
	denied("PATCH", bossURL, `{"firstName":"Mallory"}`)
	denied("PUT", bossURL+"/password", `{"password":"Passw0rd-other"}`)
	denied("DELETE", bossURL+"/mfa"+bossConfirm, "")
	denied("DELETE", bossURL+bossConfirm, "")
	// Comptes non administrateurs : gérés avec users:write, mais pas promus.
	e.data("POST", "/api/v1/users", w, `{"userName":"bob","email":"bob@example.test","firstName":"Bob","lastName":"Bee","password":"Passw0rd-long","role":"user","sites":["shop.example.test"]}`, 201, &bob)
	denied("PATCH", userURL(bob), `{"role":"admin"}`)
	e.data("PUT", userURL(bob)+"/password", w, `{"password":"Passw0rd-other"}`, 204, nil)
	// AX-22 : un gestionnaire de sites se gère aussi avec la portée admin seulement (ni création,
	// ni promotion, ni mot de passe, ni double authentification, ni suppression).
	var marc User
	e.data("POST", "/api/v1/users", e.admin, `{"userName":"marc","email":"marc@example.test","firstName":"Marc","lastName":"Gest","password":"Passw0rd-long","role":"site-manager"}`, 201, &marc)
	marcConfirm := "?confirm=" + strconv.FormatInt(marc.ID, 10)
	denied("POST", "/api/v1/users", `{"userName":"gest2","email":"gest2@example.test","firstName":"Gé","lastName":"Rant","password":"Passw0rd-long","role":"site-manager"}`)
	denied("PATCH", userURL(bob), `{"role":"site-manager"}`)
	denied("PUT", userURL(marc)+"/password", `{"password":"Passw0rd-other"}`)
	denied("DELETE", userURL(marc)+"/mfa"+marcConfirm, "")
	denied("DELETE", userURL(marc)+marcConfirm, "")
	var n int
	e.panel.QueryRow(`SELECT COUNT(*) FROM user WHERE role = 'ROLE_ADMIN'`).Scan(&n)
	if n != 1 {
		t.Fatalf("%d administrateurs", n)
	}
}
