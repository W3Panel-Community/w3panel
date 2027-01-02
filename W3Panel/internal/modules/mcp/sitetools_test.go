package mcp

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"w3panel/internal/databases"
	"w3panel/internal/mysqladmin"
	"w3panel/internal/panel"
	"w3panel/internal/secret"
	"w3panel/internal/sqlserver"
	"w3panel/internal/system"
)

// recorder : commandes système notées, toutes réussies (ls rend deux journaux) ; fail : nom de
// commande (préfixe) qui échoue.
type recorder struct {
	mu   sync.Mutex
	cmds []system.Cmd
	fail string
}

func (r *recorder) Run(_ context.Context, c system.Cmd) (system.Result, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cmds = append(r.cmds, c)
	if r.fail != "" && strings.HasPrefix(c.Name, r.fail) {
		return system.Result{Code: 1}, &system.Error{Name: c.Name, Code: 1}
	}
	if c.Program == system.ProgLs {
		return system.Result{Stdout: []byte("access.log\nerror.log\n")}, nil
	}
	return system.Result{Stdout: []byte("line 1\nline 2")}, nil
}

func (r *recorder) names() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, c := range r.cmds {
		out = append(out, c.Name)
	}
	return strings.Join(out, " | ")
}

// sqlFake : serveur SQL d'essai (administration et connexions de données).
type sqlFake struct {
	mu      sync.Mutex
	events  []string // « create <user> <perm> », « drop <user> », « dropdb <base> », « exec … », « query … »
	execErr error
	dropped bool // base supprimée par le SQL : HasDatabase répond non
}

func (f *sqlFake) log(e string) { f.mu.Lock(); f.events = append(f.events, e); f.mu.Unlock() }
func (f *sqlFake) all() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.events, " | ")
}

type fakeAdmin struct{ f *sqlFake }

func (a fakeAdmin) HasDatabase(_ context.Context, n string) (bool, error) {
	return n == "shopdb" && !a.f.dropped, nil
}
func (a fakeAdmin) CreateDatabase(_ context.Context, n string) error {
	a.f.log("createdb " + n)
	return nil
}
func (a fakeAdmin) DropDatabase(_ context.Context, n string) error {
	a.f.log("dropdb " + n)
	return nil
}
func (a fakeAdmin) CreateUser(_ context.Context, u, _, perm, db string) error {
	if strings.HasPrefix(u, "lpmcp-") {
		u = "tmp"
	}
	a.f.log("create " + u + " " + perm + " " + db)
	return nil
}
func (a fakeAdmin) DropUser(_ context.Context, u, _ string) error {
	if strings.HasPrefix(u, "lpmcp-") {
		u = "tmp"
	}
	a.f.log("drop " + u)
	return nil
}
func (a fakeAdmin) SuspendUser(_ context.Context, u string) error {
	a.f.log("suspend " + u)
	return nil
}
func (a fakeAdmin) ReplaceUser(context.Context, string, string, string, string) error { return nil }
func (a fakeAdmin) Close() error                                                      { return nil }

type fakeConn struct{ f *sqlFake }

func (c fakeConn) Query(_ context.Context, q string, maxRows, maxBytes int) (sqlserver.QueryResult, error) {
	c.f.log("query " + q)
	return sqlserver.QueryResult{Columns: []string{"id", "name"}, Rows: [][]any{{"1", "alice"}, {"2", nil}}}, nil
}
func (c fakeConn) Execute(_ context.Context, s string) (int64, error) {
	c.f.log("exec " + s)
	if c.f.execErr != nil {
		return 0, c.f.execErr
	}
	return 3, nil
}
func (c fakeConn) Close() error { return nil }

type siteEnv struct {
	*filesEnv
	rec   *recorder
	sql   *sqlFake
	admin string // jeton de l'administrateur
}

func siteSetup(t *testing.T) *siteEnv {
	t.Helper()
	rec, fake := &recorder{}, &sqlFake{}
	c, _ := secret.New([]byte("mcp-g425-secret"))
	e := setupWith(t, func(p *panel.Panel) {
		p.System = rec
		p.VhostDir = t.TempDir()
		p.Databases = &databases.Service{DB: p.DB, Cipher: c, Now: time.Now,
			Open: func(context.Context, mysqladmin.Server) (databases.Admin, error) { return fakeAdmin{fake}, nil },
			OpenData: func(_ context.Context, s sqlserver.Server, db string, multi bool) (databases.DataConn, error) {
				fake.log("open " + db)
				return fakeConn{fake}, nil
			}}
	})
	e.enable()
	enc, _ := c.Encrypt("root-pw")
	res, err := e.db.Exec(`INSERT INTO database_server (created_at, updated_at, is_active, is_default, engine, version, host, user_name, password, port)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 1, 1, 'MariaDB', '11.8', '127.0.0.1', 'root', ?, 3306)`, enc)
	if err != nil {
		t.Fatal(err)
	}
	sv, _ := res.LastInsertId()
	e.db.Exec(`INSERT INTO "database" (site_id, database_server_id, created_at, updated_at, name) VALUES (?, ?, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'shopdb')`, e.site, sv)
	// Base d'un autre site : jamais atteinte.
	r2, _ := e.db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', 'other.example.test', 'public', 'other', 0, 'server { }', 0, 0)`)
	other, _ := r2.LastInsertId()
	e.db.Exec(`INSERT INTO "database" (site_id, database_server_id, created_at, updated_at, name) VALUES (?, ?, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'otherdb')`, other, sv)
	f := &filesEnv{env: e}
	f.tok = e.create(e.login("client"), "laptop", 30)
	return &siteEnv{filesEnv: f, rec: rec, sql: fake, admin: e.create(e.login("admin"), "admin-laptop", 30)}
}

func (s *siteEnv) toolAs(tok, name string, args map[string]any) (string, bool, string) {
	s.t.Helper()
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": name, "arguments": args}})
	_, body := s.rpc(tok, "/mcp", string(b))
	r := decode(s.t, body)
	var logged string
	s.db.QueryRow(`SELECT result FROM w3panel_mcp_log ORDER BY id DESC LIMIT 1`).Scan(&logged)
	if r.Error != nil {
		return r.Error.Message, true, logged
	}
	c := r.Result["content"].([]any)[0].(map[string]any)
	return c["text"].(string), r.Result["isError"].(bool), logged
}

func (s *siteEnv) toolNames(tok string) string {
	_, body := s.rpc(tok, "/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	var names []string
	for _, tl := range decode(s.t, body).Result["tools"].([]any) {
		names = append(names, tl.(map[string]any)["name"].(string))
	}
	return strings.Join(names, ",")
}

// G-506 : le vhost se lit et se modifie avec le jeton d'un client comme avec celui de
// l'administrateur ; le reverse proxy reste à l'administrateur et au gestionnaire de sites. Les
// consignes disent ce que le jeton permet.
func TestSiteToolsRights(t *testing.T) {
	s := siteSetup(t)
	if got := s.toolNames(s.tok); !strings.Contains(got, "read_logs,read_vhost,update_vhost,get_site_info") || strings.Contains(got, "reverse_proxy") || !strings.Contains(got, "execute_sql") || !strings.Contains(got, "read_logs") {
		t.Fatalf("outils du client : %s", got)
	}
	if got := s.toolNames(s.admin); !strings.Contains(got, "read_logs,read_vhost,update_vhost,get_site_info,set_nodejs_version,set_redis,read_reverse_proxy,update_reverse_proxy") {
		t.Fatalf("outils de l'administrateur : %s", got)
	}
	for _, name := range []string{"read_reverse_proxy", "update_reverse_proxy"} {
		if text, isErr, logged := s.toolAs(s.tok, name, map[string]any{"template": "server { }"}); !isErr || logged != "unknown_tool" {
			t.Errorf("%s par un client : %q %v %q", name, text, isErr, logged)
		}
	}
	for who, tok := range map[string]string{"client": s.tok, "administrateur": s.admin} {
		if text, isErr, _ := s.toolAs(tok, "read_vhost", nil); isErr || text != "server { }" {
			t.Errorf("read_vhost (%s) : %q %v", who, text, isErr)
		}
	}
	_, body := s.rpc(s.tok, "/mcp", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	if in := decode(t, body).Result["instructions"].(string); !strings.Contains(in, "can be read and changed (update_vhost), within limits") || !strings.Contains(in, "backed up") {
		t.Errorf("consignes du client : %s", in)
	}
}

// G-425 : execute_sql sauvegarde la base d'abord (dump sous le compte du site, nom « _mcp »),
// puis exécute avec un compte temporaire « data » supprimé ensuite ; sauvegarde impossible :
// rien n'est exécuté, aucun compte créé. Base d'un autre site : introuvable. Audit noté.
func TestExecuteSQLBacksUpFirst(t *testing.T) {
	s := siteSetup(t)
	text, isErr, _ := s.toolAs(s.tok, "execute_sql", map[string]any{"database": "shopdb", "sql": "UPDATE t SET a = 1"})
	if isErr || !strings.Contains(text, "3 row(s) changed") || !strings.Contains(text, "/home/example/backups/databases/shopdb/") || !strings.Contains(text, "_mcp.sql.gz") {
		t.Fatalf("execute_sql : %q %v", text, isErr)
	}
	if got := s.rec.names(); !strings.Contains(got, "dump de shopdb") {
		t.Errorf("pas de dump : %s", got)
	}
	if got := s.sql.all(); got != "create tmp data shopdb | open shopdb | exec UPDATE t SET a = 1 | drop tmp" {
		t.Errorf("serveur SQL : %s", got)
	}
	var data string
	s.db.QueryRow(`SELECT event_data FROM event WHERE event_name = 'SITE_DATABASE_SQL'`).Scan(&data)
	if !strings.Contains(data, `"mcp":true`) || !strings.Contains(data, "UPDATE t SET a = 1") || !strings.Contains(data, "_mcp.sql.gz") {
		t.Errorf("audit : %s", data)
	}

	// Sauvegarde en échec : rien d'exécuté.
	s.sql.events, s.rec.fail = nil, "dump de"
	text, isErr, logged := s.toolAs(s.tok, "execute_sql", map[string]any{"database": "shopdb", "sql": "DELETE FROM t"})
	if !isErr || logged != "backup_failed" || s.sql.all() != "" {
		t.Errorf("sauvegarde en échec : %q %v %q, SQL %q", text, isErr, logged, s.sql.all())
	}
	s.rec.fail = ""

	// Base d'un autre site.
	if text, isErr, logged := s.toolAs(s.tok, "execute_sql", map[string]any{"database": "otherdb", "sql": "DELETE FROM t"}); !isErr || logged != "not_found" || s.sql.all() != "" {
		t.Errorf("autre site : %q %v %q", text, isErr, logged)
	}

	// Refus du serveur SQL (droits du compte temporaire) : message rendu, avec la sauvegarde.
	s.sql.execErr = errors.New("x")
	if text, isErr, _ := s.toolAs(s.tok, "execute_sql", map[string]any{"database": "shopdb", "sql": "DROP TABLE t"}); !isErr || strings.Contains(text, "row(s) changed") {
		t.Errorf("refus SQL : %q %v", text, isErr)
	}
	if got := s.sql.all(); !strings.HasSuffix(got, "drop tmp") {
		t.Errorf("compte temporaire non supprimé : %s", got)
	}
}

// G-462 : change_tables sauvegarde la base d'abord, puis exécute avec un compte temporaire
// « tables » supprimé ensuite ; sauvegarde impossible, base d'un autre site : rien n'est exécuté.
// Base supprimée par le SQL lui-même : recréée vide, et dit.
func TestChangeTables(t *testing.T) {
	s := siteSetup(t)
	const q = "CREATE TABLE n (a INT); DROP TABLE t"
	args := map[string]any{"database": "shopdb", "sql": q}
	text, isErr, _ := s.toolAs(s.tok, "change_tables", args)
	if isErr || !strings.Contains(text, "/home/example/backups/databases/shopdb/") || !strings.Contains(text, "_mcp.sql.gz") {
		t.Fatalf("change_tables : %q %v", text, isErr)
	}
	if got := s.rec.names(); !strings.Contains(got, "dump de shopdb") {
		t.Errorf("pas de dump : %s", got)
	}
	if got := s.sql.all(); got != "create tmp tables shopdb | open shopdb | exec "+q+" | drop tmp" {
		t.Errorf("serveur SQL : %s", got)
	}
	audit := func() string {
		var data string
		s.db.QueryRow(`SELECT event_data FROM event WHERE event_name = 'SITE_DATABASE_SQL' ORDER BY id DESC LIMIT 1`).Scan(&data)
		return data
	}
	if data := audit(); !strings.Contains(data, `"tables":true`) || !strings.Contains(data, q) || strings.Contains(data, `"error"`) {
		t.Errorf("audit : %s", data)
	}

	// Sauvegarde en échec : rien d'exécuté.
	s.sql.events, s.rec.fail = nil, "dump de"
	if text, isErr, logged := s.toolAs(s.tok, "change_tables", args); !isErr || logged != "backup_failed" || s.sql.all() != "" {
		t.Errorf("sauvegarde en échec : %q %v %q, SQL %q", text, isErr, logged, s.sql.all())
	}
	s.rec.fail = ""
	if text, isErr, logged := s.toolAs(s.tok, "change_tables", map[string]any{"database": "otherdb", "sql": q}); !isErr || logged != "not_found" || s.sql.all() != "" {
		t.Errorf("autre site : %q %v %q", text, isErr, logged)
	}
	if text, isErr, logged := s.toolAs(s.tok, "change_tables", map[string]any{"database": "shopdb", "sql": " "}); !isErr || s.sql.all() != "" {
		t.Errorf("SQL vide : %q %v %q", text, isErr, logged)
	}

	// Refus du serveur SQL : message et sauvegarde rendus, refus dans l'audit.
	s.sql.execErr = &mysql.MySQLError{Number: 1050, Message: "Table 'n' already exists"}
	if text, isErr, _ := s.toolAs(s.tok, "change_tables", args); !isErr || !strings.Contains(text, "already exists") || !strings.Contains(text, "_mcp.sql.gz") {
		t.Errorf("refus SQL : %q %v", text, isErr)
	}
	if data := audit(); !strings.Contains(data, `"error"`) {
		t.Errorf("audit du refus : %s", data)
	}

	// La base elle-même supprimée par le SQL.
	s.sql.events, s.sql.execErr, s.sql.dropped = nil, nil, true
	if text, isErr, _ := s.toolAs(s.tok, "change_tables", args); !isErr || !strings.Contains(text, "created again, empty") || !strings.Contains(text, "_mcp.sql.gz") {
		t.Errorf("base supprimée : %q %v", text, isErr)
	}
	if got := s.sql.all(); !strings.HasSuffix(got, "drop tmp | createdb shopdb") {
		t.Errorf("base non recréée : %s", got)
	}
}

// G-425 : query_database lit avec un compte en lecture seule ; delete_database sauvegarde puis
// supprime, et ne supprime rien si la sauvegarde échoue.
func TestQueryAndDeleteDatabase(t *testing.T) {
	s := siteSetup(t)
	text, isErr, _ := s.toolAs(s.tok, "query_database", map[string]any{"database": "shopdb", "sql": "SELECT * FROM t"})
	if isErr || !strings.Contains(text, `"alice"`) || !strings.Contains(text, "null") {
		t.Fatalf("query_database : %q %v", text, isErr)
	}
	if got := s.sql.all(); got != "create tmp ro shopdb | open shopdb | query SELECT * FROM t | drop tmp" {
		t.Errorf("serveur SQL : %s", got)
	}

	s.sql.events, s.rec.fail = nil, "dump de"
	if _, isErr, logged := s.toolAs(s.tok, "delete_database", map[string]any{"database": "shopdb"}); !isErr || logged != "backup_failed" || s.sql.all() != "" {
		t.Errorf("suppression sans sauvegarde : %v %q %q", isErr, logged, s.sql.all())
	}
	s.rec.fail = ""
	text, isErr, _ = s.toolAs(s.tok, "delete_database", map[string]any{"database": "shopdb"})
	var n int
	s.db.QueryRow(`SELECT COUNT(*) FROM "database" WHERE name = 'shopdb'`).Scan(&n)
	if isErr || n != 0 || !strings.Contains(s.sql.all(), "dropdb shopdb") || !strings.Contains(text, "_mcp.sql.gz") {
		t.Errorf("suppression : %q %v, reste %d, SQL %q", text, isErr, n, s.sql.all())
	}
	// G-465 : l'utilisateur de la base est gardé, et retrouvé avec elle.
	s.sql.events = nil
	for _, args := range []map[string]any{{"name": "keepdb", "user": "keepuser", "password": "Secret-pass-42"}, nil, {"name": "keepdb"}} {
		tool := "create_database"
		if args == nil {
			tool, args = "delete_database", map[string]any{"database": "keepdb"}
		}
		if text, isErr, _ := s.toolAs(s.tok, tool, args); isErr {
			t.Fatalf("%s : %q", tool, text)
		}
		text, _, _ := s.toolAs(s.tok, "list_databases", map[string]any{})
		if kept := strings.Contains(text, `"deleted_database": "keepdb"`); kept != (tool == "delete_database") || !strings.Contains(text, "keepuser") {
			t.Errorf("après %s : %q", tool, text)
		}
	}
	if got := s.sql.all(); !strings.Contains(got, "dropdb keepdb | suspend keepuser") {
		t.Errorf("SQL : %s", got)
	}
	if _, isErr, logged := s.toolAs(s.tok, "delete_database", map[string]any{"database": "otherdb"}); !isErr || logged != "not_found" {
		t.Errorf("base d'un autre site supprimée : %v %q", isErr, logged)
	}
}

// G-425 : création d'une base et d'un utilisateur, mot de passe jamais au journal MCP ni dans
// l'audit.
func TestCreateDatabaseAndUser(t *testing.T) {
	s := siteSetup(t)
	if text, isErr, _ := s.toolAs(s.tok, "create_database", map[string]any{"name": "blogdb", "user": "bloguser", "password": "Secret-pass-42"}); isErr {
		t.Fatalf("create_database : %q", text)
	}
	if text, isErr, _ := s.toolAs(s.tok, "create_database_user", map[string]any{"database": "blogdb", "user": "blogread", "password": "Other-pass-42", "read_only": true}); isErr {
		t.Fatalf("create_database_user : %q", text)
	}
	if got := s.sql.all(); !strings.Contains(got, "create bloguser rw blogdb") || !strings.Contains(got, "create blogread ro blogdb") {
		t.Errorf("serveur SQL : %s", got)
	}
	var leaks int
	s.db.QueryRow(`SELECT COUNT(*) FROM w3panel_mcp_log WHERE path LIKE '%pass-42%'`).Scan(&leaks)
	var events int
	s.db.QueryRow(`SELECT COUNT(*) FROM event WHERE event_data LIKE '%pass-42%'`).Scan(&events)
	if leaks+events != 0 {
		t.Errorf("mot de passe journalisé : %d %d", leaks, events)
	}
	if _, isErr, logged := s.toolAs(s.tok, "create_database_user", map[string]any{"database": "otherdb", "user": "intrude", "password": "Other-pass-42"}); !isErr || logged != "not_found" {
		t.Errorf("utilisateur sur la base d'un autre site : %v %q", isErr, logged)
	}
}

// G-425 : journaux sous le compte du site ; service inconnu refusé ; nombre de lignes borné.
func TestReadLogs(t *testing.T) {
	s := siteSetup(t)
	text, isErr, _ := s.toolAs(s.tok, "read_logs", map[string]any{"service": "nginx"})
	if isErr || !strings.Contains(text, "access.log") {
		t.Fatalf("liste : %q %v", text, isErr)
	}
	if text, isErr, _ := s.toolAs(s.tok, "read_logs", map[string]any{"service": "nginx", "file": "access.log", "lines": 50}); isErr || !strings.Contains(text, "line 2") {
		t.Errorf("lecture : %q %v", text, isErr)
	}
	for _, args := range []map[string]any{{"service": "ssh"}, {"service": "nginx", "file": "../../etc/shadow"}, {"service": "nginx", "file": "access.log", "lines": 10000}} {
		if _, isErr, logged := s.toolAs(s.tok, "read_logs", args); !isErr || logged != "invalid_arguments" {
			t.Errorf("%v : %v %q", args, isErr, logged)
		}
	}
	s.rec.mu.Lock()
	for _, c := range s.rec.cmds {
		if c.As != "example" {
			t.Errorf("%s lancé sous %q", c.Name, c.As)
		}
	}
	s.rec.mu.Unlock()
}

// G-506 (audit du 2 janv. 2027, SEC2-01) : update_vhost pour tout jeton à accès complet, du client
// comme de l'administrateur, derrière le contrôle fermé du cœur (internal/vhostguard, qui a ses
// propres essais). Ici, à travers le vrai outil : chaque contournement de l'audit est refusé avant
// toute copie et toute commande, et le vhost ne change pas ; un changement permis est copié puis
// enregistré.
func TestUpdateVhost(t *testing.T) {
	s := siteSetup(t)
	const tpl = "server {\n  listen 443 ssl;\n  server_name www.example.test;\n  {{root}}\n  {{settings}}\n  location / {\n    try_files $uri $uri/ =404;\n  }\n}\n"
	s.db.Exec(`UPDATE site SET type = 'static', vhost_template = ? WHERE id = ?`, tpl, s.site)
	stored := func() string {
		var got string
		if err := s.db.QueryRow(`SELECT vhost_template FROM site WHERE id = ?`, s.site).Scan(&got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	add := func(lines string) string {
		return strings.Replace(tpl, "  location / {", lines+"  location / {", 1)
	}
	for who, tok := range map[string]string{"client": s.tok, "administrateur": s.admin} {
		for next, code := range map[string]string{
			add("  location /x/ {\n    al{{ }}ias /home/other/htdocs/;\n  }\n"):                         "placeholders_changed",
			add("  location /x/ {\n    fastcgi{{ }}_pass unix:/run/php/other.sock;\n  }\n"):             "placeholders_changed",
			add("  ro{{ }}ot /home/other/htdocs;\n"):                                                    "placeholders_changed",
			strings.Replace(tpl, "  {{settings}}\n", "", 1):                                             "placeholders_changed",
			strings.Replace(tpl, "  {{settings}}\n", "  location = /never {\n  {{settings}}\n  }\n", 1): "placeholders_changed",
			"upstream lpph_x {\n  server unix:/run/php/other.sock;\n}\n" + tpl:                          "invalid_vhost",
			add("  location /x/ {\n    try_files /$arg_f =404;\n  }\n"):                                 "invalid_vhost",
			add("  location /x/ {\n    rewrite ^ /$arg_f break;\n  }\n"):                                "invalid_vhost",
			add("  location /x/ {\n    alias /home/other/htdocs/;\n  }\n"):                              "invalid_vhost",
			add("  location /x/ {\n    proxy_pass http://127.0.0.1:3000;\n  }\n"):                       "invalid_vhost",
			add("  listen 8080;\n"): "invalid_vhost",
			strings.Replace(tpl, "server_name www.example.test;", "server_name www.other.test;", 1): "invalid_vhost",
			add("  server_name www.other.test;\n"):                                                  "invalid_vhost",
			add("  return 200 ok;\n"):                                                               "invalid_vhost",
			add("  location /x/ {\n    auth_basic off;\n  }\n"):                                     "invalid_vhost",
			add("  location ~ \"^/x/a(\\.\\.)b/(.*)$\" {\n    try_files /$1/$1/$1/$2 =404;\n  }\n"): "invalid_vhost",
			add("  location ~ ^/x(?<wpanel_cloudflare>y)$ {\n    return 404;\n  }\n"):               "invalid_vhost",
			strings.Replace(tpl, "server {", "\"server\" {", 1):                                     "invalid_vhost",
		} {
			before := len(s.rec.cmds)
			text, isErr, logged := s.toolAs(tok, "update_vhost", map[string]any{"template": next})
			if !isErr || logged != code || len(s.rec.cmds) != before || stored() != tpl {
				t.Errorf("%s, %q : %q %v %q (commandes %d → %d)", who, next, text, isErr, logged, before, len(s.rec.cmds))
			}
		}
	}
	// Site suspendu : rien ne change avant sa réactivation, même un changement permis.
	s.db.Exec(`UPDATE site SET suspended_at = '2027-01-02 00:00:00' WHERE id = ?`, s.site)
	before := len(s.rec.cmds)
	if text, isErr, logged := s.toolAs(s.tok, "update_vhost", map[string]any{"template": add("  add_header X-Test 1;\n")}); !isErr || logged != "invalid_vhost" || !strings.Contains(text, "suspended") || len(s.rec.cmds) != before || stored() != tpl {
		t.Errorf("site suspendu : %q %v %q", text, isErr, logged)
	}
	s.db.Exec(`UPDATE site SET suspended_at = NULL WHERE id = ?`, s.site)
	// Changement permis, par le jeton du client : copie de l'ancien vhost sous le compte du site,
	// puis enregistrement.
	next := add("  location ~* \\.(css|js)$ {\n    expires 30d;\n  }\n")
	text, isErr, logged := s.toolAs(s.tok, "update_vhost", map[string]any{"template": next})
	if isErr || !strings.Contains(text, "/home/example/backups/vhost/vhost_") || stored() != next {
		t.Fatalf("changement permis : %q %v %q ; enregistré :\n%s", text, isErr, logged, stored())
	}
	if text, isErr, _ := s.toolAs(s.tok, "read_vhost", nil); isErr || text != next {
		t.Errorf("read_vhost après le changement : %q %v", text, isErr)
	}
	if n := s.count(`SELECT COUNT(*) FROM event WHERE event_name = 'SITE_VHOST_UPDATE' AND user_name = 'client'`); n != 1 {
		t.Errorf("%d événement(s) SITE_VHOST_UPDATE au nom du client", n)
	}
}

// G-427 : jeton en lecture seule. Seuls les outils de lecture sont listés (avec readOnlyHint) et
// appelables ; un outil d'écriture est refusé comme un outil inconnu, sans rien changer. Les
// consignes le disent ; l'onglet montre l'accès de chaque jeton, la lecture seule est choisie d'office ;
// l'audit note le mode ; un jeton à accès complet garde tous ses outils.
func TestReadOnlyToken(t *testing.T) {
	s := siteSetup(t)
	client, admin := s.login("client"), s.login("admin")
	_, page := s.get(client, tabURL(domain))
	if !strings.Contains(page, `<option value="read" selected>Read only</option><option value="write">Read and Write</option><option value="full">Full access</option>`) {
		t.Fatalf("choix de l'accès, lecture seule d'office :\n%s", page)
	}
	ro := s.createWith(client, url.Values{"name": {"reader"}, "days": {"30"}, "access": {"read"}})
	roAdmin := s.createWith(admin, url.Values{"name": {"admin-reader"}, "days": {"30"}, "access": {"read"}})
	const reads = "list_files,get_file_info,read_file,download_file,list_databases,query_database,read_logs"
	if got := s.toolNames(ro); got != reads+",read_vhost,get_site_info" {
		t.Fatalf("outils du client en lecture seule : %s", got)
	}
	if got := s.toolNames(roAdmin); got != reads+",read_vhost,get_site_info,read_reverse_proxy" {
		t.Fatalf("outils de l'administrateur en lecture seule : %s", got)
	}
	_, body := s.rpc(ro, "/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	for _, tl := range decode(t, body).Result["tools"].([]any) {
		if a, _ := tl.(map[string]any)["annotations"].(map[string]any); a["readOnlyHint"] != true {
			t.Errorf("readOnlyHint absent : %v", tl)
		}
	}
	// Le jeton complet garde les outils d'écriture, sans readOnlyHint sur eux.
	_, body = s.rpc(s.tok, "/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	for _, tl := range decode(t, body).Result["tools"].([]any) {
		m := tl.(map[string]any)
		_, hint := m["annotations"]
		if read := strings.Contains(","+reads+",read_vhost,get_site_info,", ","+m["name"].(string)+","); hint != read {
			t.Errorf("annotation de %s : %v", m["name"], hint)
		}
	}
	if got := s.toolNames(s.tok); !strings.Contains(got, "write_file") || !strings.Contains(got, "execute_sql,change_tables") || !strings.Contains(got, "set_redis") {
		t.Fatalf("outils du jeton complet : %s", got)
	}
	writes := map[string]map[string]any{
		"write_file":           {"path": "x.txt", "content": "x"},
		"upload_file":          {"path": "x.bin", "content": "eA=="},
		"create_directory":     {"path": "d"},
		"change_permissions":   {"path": "index.php", "mode": "0600"},
		"create_database":      {"name": "newdb1", "user": "newus1", "password": "Some-pass-42"},
		"create_database_user": {"database": "shopdb", "user": "newus1", "password": "Some-pass-42"},
		"execute_sql":          {"database": "shopdb", "sql": "DELETE FROM t"},
		"change_tables":        {"database": "shopdb", "sql": "DROP TABLE t"},
		"delete_database":      {"database": "shopdb"},
		"update_vhost":         {"template": "server { }"},
		"set_nodejs_version":   {"version": "22"},
		"set_redis":            {"enabled": true},
	}
	for name, args := range writes {
		for _, tok := range []string{ro, roAdmin} {
			if text, isErr, logged := s.toolAs(tok, name, args); !isErr || logged != "unknown_tool" {
				t.Errorf("%s en lecture seule : %q %v %q", name, text, isErr, logged)
			}
		}
	}
	if got := s.sql.all(); got != "" {
		t.Errorf("base touchée en lecture seule : %s", got)
	}
	if text, isErr, _ := s.toolAs(ro, "list_databases", nil); isErr || !strings.Contains(text, "shopdb") {
		t.Errorf("list_databases en lecture seule : %q", text)
	}
	_, body = s.rpc(ro, "/mcp", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	if in := decode(t, body).Result["instructions"].(string); !strings.Contains(in, "read-only") || strings.Contains(in, "created, read, changed") {
		t.Errorf("consignes en lecture seule : %s", in)
	}
	_, page = s.get(client, tabURL(domain))
	if !strings.Contains(page, `data-mcp-access-mode="read"`) || !strings.Contains(page, `data-mcp-access-mode="full"`) {
		t.Errorf("accès des jetons non montré :\n%s", page)
	}
	var data string
	s.db.QueryRow(`SELECT event_data FROM event WHERE event_name = ? AND user_name = 'client' ORDER BY id DESC LIMIT 1`, EventTokenCreated).Scan(&data)
	if !strings.Contains(data, `"access":"read"`) {
		t.Errorf("audit : %q", data)
	}
}

// G-463 : jeton en lecture et écriture. Il change les fichiers et les lignes des bases, rien
// d'autre : tables, bases, utilisateurs SQL et réglages du site sont refusés comme des outils
// inconnus, sans rien changer, même pour un administrateur. Les consignes, l'onglet et l'audit le
// disent.
func TestReadWriteToken(t *testing.T) {
	s := siteSetup(t)
	client, admin := s.login("client"), s.login("admin")
	rw := s.createWith(client, url.Values{"name": {"editor"}, "days": {"30"}, "access": {"write"}})
	rwAdmin := s.createWith(admin, url.Values{"name": {"admin-editor"}, "days": {"30"}, "access": {"write"}})
	const files = "list_files,get_file_info,read_file,write_file,upload_file,download_file,rename_file,rename_directory,create_directory,delete_file,delete_directory,change_permissions"
	if got := s.toolNames(rw); got != files+",list_databases,query_database,execute_sql,read_logs,read_vhost,get_site_info" {
		t.Fatalf("outils du client en lecture et écriture : %s", got)
	}
	if got := s.toolNames(rwAdmin); got != files+",list_databases,query_database,execute_sql,read_logs,read_vhost,get_site_info,read_reverse_proxy" {
		t.Fatalf("outils de l'administrateur en lecture et écriture : %s", got)
	}
	for name, args := range map[string]map[string]any{
		"create_database":      {"name": "newdb1", "user": "newus1", "password": "Some-pass-42"},
		"create_database_user": {"database": "shopdb", "user": "newus1", "password": "Some-pass-42"},
		"change_tables":        {"database": "shopdb", "sql": "DROP TABLE t"},
		"delete_database":      {"database": "shopdb"},
		"update_vhost":         {"template": "server { }"},
		"set_nodejs_version":   {"version": "22"},
		"set_redis":            {"enabled": true},
	} {
		for _, tok := range []string{rw, rwAdmin} {
			if text, isErr, logged := s.toolAs(tok, name, args); !isErr || logged != "unknown_tool" {
				t.Errorf("%s en lecture et écriture : %q %v %q", name, text, isErr, logged)
			}
		}
	}
	if got := s.sql.all(); got != "" {
		t.Errorf("base touchée : %s", got)
	}
	if text, isErr, logged := s.toolAs(rw, "execute_sql", map[string]any{"database": "shopdb", "sql": "DELETE FROM t"}); isErr {
		t.Errorf("execute_sql en lecture et écriture : %q %q", text, logged)
	}
	_, body := s.rpc(rw, "/mcp", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	if in := decode(t, body).Result["instructions"].(string); !strings.Contains(in, "cannot create, change or delete tables") || strings.Contains(in, "change_tables") || strings.Contains(in, "Redis of the site can be changed") {
		t.Errorf("consignes en lecture et écriture : %s", in)
	}
	if _, page := s.get(client, tabURL(domain)); !strings.Contains(page, `data-mcp-access-mode="write"><span class="badge badge-amber">Read and Write</span>`) {
		t.Errorf("accès du jeton non montré :\n%s", page)
	}
	var data string
	s.db.QueryRow(`SELECT event_data FROM event WHERE event_name = ? AND user_name = 'client' ORDER BY id DESC LIMIT 1`, EventTokenCreated).Scan(&data)
	if !strings.Contains(data, `"access":"write"`) {
		t.Errorf("audit : %q", data)
	}
	// Accès absent ou inconnu : aucun jeton.
	for _, access := range []string{"", "admin"} {
		if loc := s.post(client, tabURL(domain)+"/tokens", url.Values{"name": {"x"}, "days": {"30"}, "access": {access}}).Header.Get("Location"); strings.Contains(loc, "created=") {
			t.Errorf("jeton créé avec l'accès %q", access)
		}
	}
}

// G-463 : un outil sans marque est réservé à l'accès complet (oubli sans danger), et un jeton dont
// l'accès n'est pas connu n'a que la lecture.
func TestToolAllowed(t *testing.T) {
	for _, c := range []struct {
		tool Tool
		want string // accès permis
	}{{Tool{}, "full"}, {Tool{Write: true}, "write,full"}, {Tool{ReadOnly: true}, "read,write,full,?"}, {Tool{Managers: true}, ""}} {
		var got []string
		for _, a := range []Access{AccessRead, AccessWrite, AccessFull, "?"} {
			if c.tool.allowed(&Client{Token: &Token{Access: a}}) {
				got = append(got, string(a))
			}
		}
		if strings.Join(got, ",") != c.want {
			t.Errorf("%+v : %v, attendu %s", c.tool, got, c.want)
		}
	}
	if (Tool{Write: true}).allowed(&Client{}) {
		t.Error("écriture permise sans jeton")
	}
}

// G-463, migration 4 : les jetons d'avant gardent leur accès ; read_only reste à 1 pour un jeton
// en lecture et écriture, qu'une version d'avant ne tient donc jamais pour complet.
func TestAccessMigration(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	for _, q := range []string{migration0001, migration0003,
		`INSERT INTO w3panel_mcp_token (site_id, user_id, public_id, secret_hash, name, created_at, expires_at, read_only) VALUES (1, 1, 'a', '', 'ro', '', '', 1), (1, 1, 'b', '', 'full', '', '', 0)`,
		migration0004} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	var got string
	if err := db.QueryRow(`SELECT group_concat(name || '=' || access) FROM w3panel_mcp_token`).Scan(&got); err != nil || got != "ro=read,full=full" {
		t.Errorf("accès après la migration : %q %v", got, err)
	}
	s := siteSetup(t)
	for access, want := range map[Access]int{AccessRead: 1, AccessWrite: 1, AccessFull: 0} {
		_, tk, err := (&Store{DB: s.db}).Create(context.Background(), s.site, s.users["client"], "t", 30, access)
		if err != nil {
			t.Fatal(err)
		}
		var ro int
		s.db.QueryRow(`SELECT read_only FROM w3panel_mcp_token WHERE id = ?`, tk.ID).Scan(&ro)
		if ro != want {
			t.Errorf("read_only d'un jeton %s : %d", access, ro)
		}
	}
}
