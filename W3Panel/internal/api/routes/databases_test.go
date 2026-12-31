package routes

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"w3panel/internal/api/apikey"
	"w3panel/internal/api/jobs"
	"w3panel/internal/databases"
	"w3panel/internal/mysqladmin"
	"w3panel/internal/system"
)

// fakeAdmin : serveur MySQL simulé (opérations enregistrées).
type fakeAdmin struct {
	mu  sync.Mutex
	ops []string
	dbs map[string]bool
}

func (f *fakeAdmin) rec(s string) { f.mu.Lock(); f.ops = append(f.ops, s); f.mu.Unlock() }
func (f *fakeAdmin) HasDatabase(_ context.Context, n string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dbs[n], nil
}
func (f *fakeAdmin) CreateDatabase(_ context.Context, n string) error {
	f.rec("create " + n)
	f.mu.Lock()
	f.dbs[n] = true
	f.mu.Unlock()
	return nil
}
func (f *fakeAdmin) DropDatabase(_ context.Context, n string) error { f.rec("drop " + n); return nil }
func (f *fakeAdmin) CreateUser(_ context.Context, u, _, perm, d string) error {
	f.rec("user " + u + " " + perm + " " + d)
	return nil
}
func (f *fakeAdmin) DropUser(_ context.Context, u, _ string) error {
	f.rec("dropuser " + u)
	return nil
}
func (f *fakeAdmin) SuspendUser(_ context.Context, u string) error {
	f.rec("suspend " + u)
	return nil
}
func (f *fakeAdmin) ReplaceUser(_ context.Context, u, _, perm, d string) error {
	f.rec("replace " + u + " " + perm + " " + d)
	return nil
}
func (f *fakeAdmin) Close() error { return nil }

// dbSetup : site « shop.example.test » (utilisateur shop) et serveur SQL actif simulé.
func dbSetup(t *testing.T) (*testEnv, *fakeAdmin) {
	e := newEnv(t)
	fa := &fakeAdmin{dbs: map[string]bool{}}
	svc := e.deps.Services.Databases
	svc.Open = func(context.Context, mysqladmin.Server) (databases.Admin, error) { return fa, nil }
	enc, _ := svc.Cipher.Encrypt("master-pw")
	e.panel.Exec(`INSERT INTO database_server (created_at, updated_at, is_active, is_default, engine, version, host, user_name, password, port)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 1, 1, 'MySQL', '8.4', '127.0.0.1', 'root', ?, 3306)`, enc)
	e.panel.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', 'shop.example.test', 'public', 'shop', 0, '', 0, 0)`)
	return e, fa
}

// newDB : corps de POST /databases.
func newDB(site, name, user, password string) string {
	return `{"site":"` + site + `","name":"` + name + `","userName":"` + user + `","userPassword":"` + password + `"}`
}

func TestDatabasesLifecycle(t *testing.T) {
	e, fa := dbSetup(t)
	// 201 : la base créée et son adresse ; ses utilisateurs sont rendus par leur nom.
	r := httptest.NewRequest("POST", "https://api.test/api/v1/databases", strings.NewReader(newDB("shop.example.test", "shopdb", "shopuser", "Str0ng-pass!")))
	r.Header.Set("Authorization", "Bearer "+e.admin)
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	var created struct{ Data Database }
	json.Unmarshal(w.Body.Bytes(), &created)
	db := created.Data
	if w.Code != 201 || db.Name != "shopdb" || db.Site != "shop.example.test" || db.Server != "127.0.0.1:3306" || db.Engine != "mysql" || strings.Join(db.Users, ",") != "shopuser" ||
		w.Header().Get("Location") != "/api/v1/databases/shopdb" {
		t.Fatalf("%d %s (Location %q)", w.Code, w.Body.String(), w.Header().Get("Location"))
	}
	// Validation de W3Panel, champs nommés comme ceux du corps.
	status, env := e.call("POST", "/api/v1/databases", e.admin, newDB("shop.example.test", "shopdb", "x y", "court"))
	if f := errFields(env); status != 422 || len(f["name"]) == 0 || len(f["userName"]) == 0 || len(f["userPassword"]) == 0 {
		t.Fatalf("%d %s", status, env["error"])
	}
	// Noms choisis librement, 6 à 12 caractères (G-341, G-357).
	status, env = e.call("POST", "/api/v1/databases", e.admin, newDB("shop.example.test", "blogdatabase1", "bloguseracc12", "Str0ng-pass!"))
	if f := errFields(env); status != 422 || len(f["name"]) != 1 || f["name"][0] != "This value is too long. It should have 12 characters or less." || len(f["userName"]) != 1 {
		t.Fatalf("longueur de 13 caractères : %d %s", status, env["error"])
	}
	status, env = e.call("POST", "/api/v1/databases", e.admin, newDB("shop.example.test", "blogd", "blogu", "Str0ng-pass!"))
	if f := errFields(env); status != 422 || len(f["name"]) != 1 || f["name"][0] != "This value is too short. It should have 6 characters or more." ||
		len(f["userName"]) != 1 || f["userName"][0] != "This value is too short. It should have 6 characters or more." {
		t.Fatalf("longueur de 5 caractères : %d %s", status, env["error"])
	}
	if status, env := e.call("POST", "/api/v1/databases", e.admin, newDB("absent.test", "absentdb", "absentus", "Str0ng-pass!")); status != 404 || errCode(env) != "SITE_NOT_FOUND" {
		t.Fatalf("%d %s", status, env["error"])
	}
	// Les anciens noms de champs sont inconnus : corps refusé.
	if status, env := e.call("POST", "/api/v1/databases", e.admin, `{"domainName":"shop.example.test","databaseName":"x1","databaseUserName":"x1user","databaseUserPassword":"Str0ng-pass!"}`); status != 400 || errCode(env) != "INVALID_JSON" {
		t.Fatalf("%d %s", status, env["error"])
	}
	// Utilisateurs SQL : sous-ressource de la base ; droits read-write et read-only.
	users := "/api/v1/databases/shopdb/users"
	var u DatabaseUser
	e.data("POST", users, e.admin, `{"userName":"shoprd","password":"Str0ng-pass!","permissions":"read-only"}`, 201, &u)
	if u != (DatabaseUser{UserName: "shoprd", Permissions: "read-only"}) {
		t.Fatalf("%+v", u)
	}
	// rw et ro, les valeurs de la base du panneau, ne sont pas celles de l'API.
	for _, perm := range []string{"ro", "rw", "", "admin"} {
		status, env := e.call("POST", users, e.admin, `{"userName":"shopot","password":"Str0ng-pass!","permissions":"`+perm+`"}`)
		if status != 422 || len(errFields(env)["permissions"]) != 1 {
			t.Errorf("droits %q : %d %s", perm, status, env["error"])
		}
	}
	var list []DatabaseUser
	status, env = e.call("GET", users, e.token(apikey.ScopeDatabasesRead), "")
	json.Unmarshal(env["data"], &list)
	if status != 200 || len(list) != 2 || list[0] != (DatabaseUser{"shoprd", "read-only"}) || list[1] != (DatabaseUser{"shopuser", "read-write"}) ||
		strings.Contains(string(env["data"]), "assword") || !strings.Contains(string(env["meta"]), `"total":2`) {
		t.Fatalf("%d %s %s", status, env["data"], env["meta"])
	}
	e.data("PUT", users+"/shoprd", e.admin, `{"password":"An0ther-pass!","permissions":"read-write"}`, 200, &u)
	if u != (DatabaseUser{UserName: "shoprd", Permissions: "read-write"}) {
		t.Fatalf("%+v", u)
	}
	if status, env := e.call("PUT", users+"/shoprd", e.admin, `{"password":"An0ther-pass!","permissions":"rw"}`); status != 422 || len(errFields(env)["permissions"]) != 1 {
		t.Fatalf("%d %s", status, env["error"])
	}
	if status, env := e.call("PUT", users+"/nobody", e.admin, `{"password":"An0ther-pass!","permissions":"read-write"}`); status != 404 || errCode(env) != "DATABASE_USER_NOT_FOUND" {
		t.Fatalf("%d %s", status, env["error"])
	}
	if status, env := e.call("DELETE", users+"/shoprd", e.admin, ""); status != 428 || errCode(env) != "CONFIRMATION_REQUIRED" {
		t.Fatalf("%d %s", status, env["error"])
	}
	e.data("DELETE", users+"/shoprd?confirm=shoprd", e.admin, "", 204, nil)
	var dbs []Database
	e.data("GET", "/api/v1/databases?site=shop.example.test", e.token(apikey.ScopeDatabasesRead), "", 200, &dbs)
	if len(dbs) != 1 || strings.Join(dbs[0].Users, ",") != "shopuser" {
		t.Fatalf("%+v", dbs)
	}
	e.data("GET", "/api/v1/databases?site=autre.example.test", e.admin, "", 200, &dbs)
	if len(dbs) != 0 {
		t.Fatalf("filtre site : %+v", dbs)
	}
	// Export : chemin relatif au dossier de l'utilisateur du site ; absolu, vide ou « .. » : refusé.
	for _, bad := range []string{`{"file":"/etc/passwd"}`, `{"file":"/home/shop/backup/x.sql"}`, `{"file":"../root/x.sql"}`, `{"file":"backup/../../root/x.sql"}`, `{"file":""}`, `{"file":"."}`} {
		for _, kind := range []string{"exports", "imports"} {
			if status, env := e.call("POST", "/api/v1/databases/shopdb/"+kind+"?confirm=shopdb", e.admin, bad); status != 422 || len(errFields(env)["file"]) != 1 {
				t.Errorf("%s %s : %d %s", kind, bad, status, env["error"])
			}
		}
	}
	var j jobs.Job
	// Q9 : espaces autour du chemin retirées avant les contrôles (le chemin nettoyé est celui utilisé).
	e.data("POST", "/api/v1/databases/shopdb/exports", e.admin, `{"file":" backup//shopdb.sql.gz "}`, 202, &j)
	done := e.waitJob(j.ID)
	var dump DumpFile
	if done.Status != jobs.Completed || done.Kind != "database.export" || json.Unmarshal(done.Result, &dump) != nil || dump.File != "backup/shopdb.sql.gz" {
		t.Fatalf("%+v %s", done, done.Result)
	}
	found := false
	for _, c := range e.fake.Snapshot() {
		found = found || strings.HasSuffix(c.Program, "w3panel-db-export") && strings.Contains(strings.Join(c.Args, " "), "shopdb /home/shop/backup/shopdb.sql.gz shop gz")
	}
	if !found {
		t.Fatalf("export non lancé : %v", e.fake.Names())
	}
	// Les anciennes adresses n'existent plus.
	for _, old := range []string{"/api/v1/databases/shopdb/export", "/api/v1/databases/shopdb/import"} {
		if status, env := e.call("POST", old, e.admin, `{"file":"x.sql"}`); status != 404 || errCode(env) != "NOT_FOUND" {
			t.Errorf("%s : %d %s", old, status, env["error"])
		}
	}
	// Suppression : 204 sans corps.
	e.data("DELETE", "/api/v1/databases/shopdb?confirm=shopdb", e.admin, "", 204, nil)
	if status, env := e.call("GET", "/api/v1/databases/shopdb", e.admin, ""); status != 404 || errCode(env) != "DATABASE_NOT_FOUND" {
		t.Fatalf("%d %s", status, env["error"])
	}
	if !strings.Contains(strings.Join(fa.ops, "|"), "create shopdb|user shopuser rw shopdb") || !strings.Contains(strings.Join(fa.ops, "|"), "user shoprd ro shopdb") ||
		!strings.Contains(strings.Join(fa.ops, "|"), "replace shoprd rw shopdb") || !strings.Contains(strings.Join(fa.ops, "|"), "drop shopdb") {
		t.Fatalf("opérations MySQL : %v", fa.ops)
	}
	if countEvents(e, "SITE_DATABASE_ADD") != 1 || countEvents(e, "SITE_DATABASE_DELETE") != 1 || countEvents(e, "SITE_DATABASE_USER_ADD") != 1 ||
		countEvents(e, "SITE_DATABASE_USER_EDIT") != 1 || countEvents(e, "SITE_DATABASE_USER_DELETE") != 1 {
		t.Fatal("événements d'audit")
	}
}

// Utilisateur SQL d'une autre base du même site : 404 sous la base qui n'est pas la sienne, et
// rien n'est modifié (le service le retrouvait par le site seulement).
func TestDatabaseUserOfAnotherDatabase(t *testing.T) {
	e, fa := dbSetup(t)
	e.data("POST", "/api/v1/databases", e.admin, newDB("shop.example.test", "shopdb", "shopuser", "Str0ng-pass!"), 201, nil)
	e.data("POST", "/api/v1/databases", e.admin, newDB("shop.example.test", "shopbl", "shopbu", "Str0ng-pass!"), 201, nil)
	before := len(fa.ops)
	for _, c := range [][3]string{
		{"PUT", "/api/v1/databases/shopdb/users/shopbu", `{"password":"An0ther-pass!","permissions":"read-only"}`},
		{"DELETE", "/api/v1/databases/shopdb/users/shopbu?confirm=shopbu", ""},
	} {
		if status, env := e.call(c[0], c[1], e.admin, c[2]); status != 404 || errCode(env) != "DATABASE_USER_NOT_FOUND" {
			t.Errorf("%s %s : %d %s", c[0], c[1], status, env["error"])
		}
	}
	var list []DatabaseUser
	e.data("GET", "/api/v1/databases/shopbl/users", e.admin, "", 200, &list)
	if len(fa.ops) != before || len(list) != 1 || list[0] != (DatabaseUser{"shopbu", "read-write"}) {
		t.Fatalf("utilisateur d'une autre base touché : %v, %+v", fa.ops[before:], list)
	}
	// Sous sa base : modifié.
	e.data("PUT", "/api/v1/databases/shopbl/users/shopbu", e.admin, `{"password":"An0ther-pass!","permissions":"read-only"}`, 200, nil)
}

// Import d'un dump (audit de l'API, API-8) : tâche, fichier relatif au dossier du site, lu
// sous l'identité du site ; événement d'audit à la réussite.
func TestDatabaseImport(t *testing.T) {
	e, _ := dbSetup(t)
	e.data("POST", "/api/v1/databases", e.admin, newDB("shop.example.test", "shopdb", "shopuser", "Str0ng-pass!"), 201, nil)
	// AX-20 : l'import se confirme par le nom de la base.
	if status, env := e.call("POST", "/api/v1/databases/shopdb/imports", e.admin, `{"file":"x.sql"}`); status != 428 || errCode(env) != "CONFIRMATION_REQUIRED" {
		t.Fatalf("import sans confirmation : %d %s", status, env["error"])
	}
	if status, env := e.call("POST", "/api/v1/databases/absente/imports?confirm=absente", e.admin, `{"file":"x.sql"}`); status != 404 || errCode(env) != "DATABASE_NOT_FOUND" {
		t.Fatalf("%d %s", status, env["error"])
	}
	if status, env := e.call("POST", "/api/v1/databases/shopdb/imports?confirm=shopdb", e.token(apikey.ScopeDatabasesRead), `{"file":"x.sql"}`); status != 403 || errCode(env) != "INSUFFICIENT_SCOPE" {
		t.Fatalf("%d %s", status, env["error"])
	}
	before := len(e.fake.Snapshot())
	var j jobs.Job
	e.data("POST", "/api/v1/databases/shopdb/imports?confirm=shopdb", e.admin, `{"file":"backup/shopdb.sql.gz"}`, 202, &j)
	done := e.waitJob(j.ID)
	var dump DumpFile
	if j.Kind != "database.import" || j.Target != "shopdb" || done.Status != jobs.Completed || json.Unmarshal(done.Result, &dump) != nil || dump.File != "backup/shopdb.sql.gz" {
		t.Fatalf("%+v %s %+v", done, done.Result, done.Error)
	}
	cmds := cmdLines(e.fake, before)
	if !strings.Contains(cmds, "test -r /home/shop/backup/shopdb.sql.gz") || !strings.Contains(cmds, "w3panel-db-import shopdb /home/shop/backup/shopdb.sql.gz shop gz") {
		t.Fatalf("commandes de l'import :\n%s", cmds)
	}
	for _, c := range e.fake.Snapshot()[before:] {
		if strings.HasSuffix(c.Program, "/test") && c.As != "shop" {
			t.Fatalf("fichier lu hors de l'identité du site : %+v", c)
		}
	}
	if ev := e.panelEvents("SITE_DATABASE_IMPORT"); len(ev) != 1 || !strings.Contains(ev[0], `"database":"shopdb"`) || !strings.Contains(ev[0], `"file":"backup/shopdb.sql.gz"`) {
		t.Fatalf("audit : %v", ev)
	}
	// Fichier absent ou illisible pour le site : tâche en échec, code stable, rien d'importé.
	readable, _ := system.Readable("/x", "shop")
	e.fake.Responses = map[string]system.FakeResponse{readable.Name: {Err: &system.Error{Name: readable.Name, Code: 1}}}
	before = len(e.fake.Snapshot())
	e.data("POST", "/api/v1/databases/shopdb/imports?confirm=shopdb", e.admin, `{"file":"absent.sql"}`, 202, &j)
	if done := e.waitJob(j.ID); done.Status != jobs.Failed || done.Error == nil || done.Error.Code != "FILE_NOT_FOUND" || !strings.Contains(done.Error.Message, "absent.sql") ||
		strings.Contains(done.Error.Message, "/home/") {
		t.Fatalf("%+v %+v", done, done.Error)
	}
	if strings.Contains(cmdLines(e.fake, before), "w3panel-db-import") || len(e.panelEvents("SITE_DATABASE_IMPORT")) != 1 {
		t.Fatal("import lancé ou inscrit malgré le fichier absent")
	}
}

// Moteur d'une nouvelle base (G-052) : PostgreSQL refusé (409) sans serveur PostgreSQL
// actif, accepté ensuite (base rattachée à ce serveur, moteur dans la réponse) ; moteur
// inconnu refusé ; sans moteur, MySQL/MariaDB comme avant.
func TestDatabaseEngine(t *testing.T) {
	e, _ := dbSetup(t)
	body := func(name, engine string) string {
		return `{"site":"shop.example.test","name":"` + name + `","userName":"` + name + `u","userPassword":"Str0ng-pass!","engine":"` + engine + `"}`
	}
	if status, env := e.call("POST", "/api/v1/databases", e.admin, body("shoppg", "postgresql")); status != 409 || errCode(env) != "NO_ACTIVE_DATABASE_SERVER" {
		t.Fatalf("sans serveur PostgreSQL : %d %s", status, errCode(env))
	}
	if status, _ := e.call("POST", "/api/v1/databases", e.admin, body("shopor", "oracle")); status != 422 {
		t.Fatalf("moteur inconnu : %d", status)
	}
	enc, _ := e.deps.Services.Databases.Cipher.Encrypt("pg-pw")
	e.panel.Exec(`INSERT INTO database_server (created_at, updated_at, is_active, is_default, engine, version, host, user_name, password, port)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 1, 0, 'PostgreSQL', '18.4', '127.0.0.1', 'w3panel', ?, 5432)`, enc)
	var db Database
	e.data("POST", "/api/v1/databases", e.admin, body("shoppg", "postgresql"), 201, &db)
	if db.Engine != "postgresql" || db.Server != "127.0.0.1:5432" {
		t.Fatalf("réponse : %+v", db)
	}
	e.data("POST", "/api/v1/databases", e.admin, newDB("shop.example.test", "shopmy", "shopmu", "Str0ng-pass!"), 201, &db)
	if db.Engine != "mysql" || db.Server != "127.0.0.1:3306" {
		t.Fatalf("base MySQL par défaut : %+v", db)
	}
}

// G-465 : supprimer une base garde ses utilisateurs, listés par site ; ils sont rattachés à une autre
// base sans mot de passe, ou supprimés avec confirmation ; un autre site ne les voit pas.
func TestDatabaseUsersKept(t *testing.T) {
	e, fa := dbSetup(t)
	const free = "/api/v1/sites/shop.example.test/database-users"
	e.data("POST", "/api/v1/databases", e.admin, newDB("shop.example.test", "shopdb", "shopuser", "Str0ng-pass!"), 201, nil)
	e.data("DELETE", "/api/v1/databases/shopdb"+"?confirm=shopdb", e.admin, "", 204, nil)
	var list []FreeDatabaseUser
	e.data("GET", free, e.token(apikey.ScopeDatabasesRead), "", 200, &list)
	if len(list) != 1 || list[0] != (FreeDatabaseUser{UserName: "shopuser", Permissions: "read-write", Engine: "mysql", LastDatabase: "shopdb"}) {
		t.Fatalf("%+v", list)
	}
	e.data("POST", "/api/v1/databases", e.admin, newDB("shop.example.test", "blogdb", "bloguser", "Str0ng-pass!"), 201, nil)
	fa.ops = nil
	e.data("POST", "/api/v1/databases/blogdb/users", e.admin, `{"userName":"shopuser","permissions":"read-only"}`, 201, nil)
	if got := strings.Join(fa.ops, "|"); got != "replace shopuser ro blogdb" {
		t.Fatalf("rattachement : %s", got)
	}
	e.data("GET", free, e.admin, "", 200, &list)
	if len(list) != 0 {
		t.Fatalf("encore sans base : %+v", list)
	}
	e.data("DELETE", "/api/v1/databases/blogdb"+"?confirm=blogdb", e.admin, "", 204, nil)
	if status, _ := e.call("DELETE", free+"/shopuser", e.admin, ""); status != 428 {
		t.Fatalf("suppression sans confirmation : %d", status)
	}
	fa.ops = nil
	e.data("DELETE", free+"/shopuser?confirm=shopuser", e.admin, "", 204, nil)
	if strings.Join(fa.ops, "|") != "dropuser shopuser" {
		t.Fatalf("suppression : %v", fa.ops)
	}
	if status, env := e.call("DELETE", free+"/shopuser?confirm=shopuser", e.admin, ""); status != 404 || errCode(env) != "DATABASE_USER_NOT_FOUND" {
		t.Fatalf("utilisateur inconnu : %d %s", status, env["error"])
	}
}
