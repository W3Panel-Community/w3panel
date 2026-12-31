package sitestaging

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"w3panel/internal/backup"
	"w3panel/internal/databases"
	"w3panel/internal/module"
	"w3panel/internal/mysqladmin"
	"w3panel/internal/phpfpm"
	"w3panel/internal/secret"
	"w3panel/internal/sitecreate"
	"w3panel/internal/siteops"
	"w3panel/internal/sitesecurity"
	"w3panel/internal/sqlserver"
	"w3panel/internal/stagingfiles"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

var ctx = context.Background()

// prodPassword : mot de passe SQL de la production.
const prodPassword = "Prod-Secret-42x"

// server : machine simulée. Les commandes qui touchent aux dossiers des sites et aux bases ont leur
// vrai effet, dans un dossier temporaire ; les autres sont seulement notées.
type server struct {
	t    *testing.T
	root string // tient lieu de /
	mu   sync.Mutex
	// calls : commandes reçues.
	calls []system.Cmd
	sql   map[string]string // base → contenu
	users map[string]string // utilisateur SQL → base
	wp    map[string]string // « compte nom » → valeur de wp-config.php
	// hook est appelé avant chaque commande, hors verrou ; une erreur la fait échouer. Il se change
	// par setHook : après un arrêt simulé, la lecture de la production peut encore tourner.
	hook func(system.Cmd) error
	// real : vrai effet d'une commande de base ou de wp-cli (real_test.go), au lieu de l'effet simulé.
	real func(c system.Cmd, out io.Writer) (int, error)
}

func (m *server) path(p string) string { return filepath.Join(m.root, p) }

func (m *server) setHook(hook func(system.Cmd) error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.hook = hook
}

func (m *server) Run(ctx context.Context, c system.Cmd) (system.Result, error) {
	m.mu.Lock()
	hook := m.hook
	m.mu.Unlock()
	if hook != nil {
		if err := hook(c); err != nil {
			return system.Result{}, err
		}
	}
	m.mu.Lock()
	m.calls = append(m.calls, c)
	m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return system.Result{}, err
	}
	var out bytes.Buffer
	code, err := m.do(c, &out)
	if err != nil {
		return system.Result{}, &system.Error{Name: c.Name, Code: 1, Stderr: err.Error()}
	}
	if code != 0 && !slices.Contains(c.OKCodes, code) {
		return system.Result{Code: code}, &system.Error{Name: c.Name, Code: code}
	}
	return system.Result{Stdout: out.Bytes(), Code: code}, nil
}

func (m *server) do(c system.Cmd, out io.Writer) (int, error) {
	last := func(n int) string { return m.path(c.Args[len(c.Args)-n]) }
	home := m.path("/home/" + c.As)
	reply := func(v any, err error) (int, error) {
		if err != nil {
			return 1, err
		}
		return 0, json.NewEncoder(out).Encode(v)
	}
	if m.real != nil && slices.Contains([]string{system.ProgDBExport, system.ProgDBImport, system.ProgPGExport, system.ProgPGImport, system.ProgWp}, c.Program) {
		return m.real(c, out)
	}
	switch {
	case strings.HasPrefix(c.Name, "useradd "):
		return 0, os.MkdirAll(m.path("/home/"+c.Args[len(c.Args)-1]+"/htdocs"), 0o755)
	case strings.HasPrefix(c.Name, "userdel "):
		return 0, os.RemoveAll(m.path("/home/" + strings.TrimPrefix(c.Name, "userdel ")))
	case c.Name == "mkdir" && c.Program == system.ProgInstall:
		return 0, os.MkdirAll(last(1), 0o755)
	case c.Name == "rm" && c.Program == system.ProgRm:
		return 0, os.RemoveAll(last(1))
	case c.Program == system.ProgMv && strings.Contains(c.Args[len(c.Args)-1], stagingfiles.WorkName):
		return 0, os.Rename(last(2), last(1))
	case c.Name == "test -r":
		if _, err := os.Stat(last(1)); err != nil {
			return 1, nil
		}
		return 0, nil
	case c.Program == system.ProgRestoreFiles:
		var req stagingfiles.Request
		if len(c.Stdin) > 0 {
			if err := json.Unmarshal(c.Stdin, &req); err != nil {
				return 1, err
			}
		}
		a := append(c.Args[2:], "")
		switch c.Args[0] {
		case "staging-scan":
			return reply(stagingfiles.Scan(home, req))
		case "staging-pack":
			return 0, stagingfiles.Pack(c.Output, home, c.As, req)
		case "staging-unpack":
			return reply(stagingfiles.Unpack(c.Input, home, c.As, a[0]))
		case "staging-swap":
			return reply(stagingfiles.Swap(home, a[0], a[1]))
		case "staging-rollback":
			return 0, stagingfiles.Rollback(home, a[0])
		case "staging-sql":
			return 0, stagingfiles.StripDefiners(home, a[0], a[1])
		}
	case c.Program == system.ProgDBExport, c.Program == system.ProgPGExport:
		m.mu.Lock()
		defer m.mu.Unlock()
		body, ok := m.sql[c.Args[0]]
		if !ok {
			return 1, fmt.Errorf("base %s absente", c.Args[0])
		}
		var b bytes.Buffer
		zw := gzip.NewWriter(&b)
		io.WriteString(zw, body)
		zw.Close()
		return 0, os.WriteFile(m.path(c.Args[1]), b.Bytes(), 0o600)
	case c.Program == system.ProgDBImport, c.Program == system.ProgPGImport:
		b, err := os.ReadFile(m.path(c.Args[1]))
		if err != nil {
			return 1, err
		}
		zr, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return 1, err
		}
		body, err := io.ReadAll(zr)
		if err != nil {
			return 1, err
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if cur, ok := m.sql[c.Args[0]]; !ok || cur != "" {
			return 1, fmt.Errorf("base %s absente ou pas vide", c.Args[0])
		}
		m.sql[c.Args[0]] = string(body)
	case c.Program == system.ProgWp:
		return m.runWP(c, out)
	}
	return 0, nil
}

// runWP : « config get » répond d'après wp ; « config create » écrit le fichier.
func (m *server) runWP(c system.Cmd, out io.Writer) (int, error) {
	i := slices.IndexFunc(c.Args, func(a string) bool { return !strings.HasPrefix(a, "--") })
	a := c.Args[i:]
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case a[0] == "config" && a[1] == "get":
		v, ok := m.wp[c.As+" "+a[2]]
		if !ok {
			return 1, nil
		}
		fmt.Fprintln(out, v)
	case a[0] == "config" && a[1] == "set":
		m.wp[c.As+" "+a[2]] = a[3]
	case a[0] == "config" && a[1] == "create":
		for _, o := range a[2:] {
			if v, ok := strings.CutPrefix(o, "--dbname="); ok {
				m.wp[c.As+" DB_NAME"] = v
			}
			if v, ok := strings.CutPrefix(o, "--dbprefix="); ok {
				m.wp[c.As+" table_prefix"] = v
			}
		}
		return 0, os.WriteFile(m.path(strings.TrimPrefix(c.Args[0], "--path=")+"/wp-config.php"), []byte("staging"), 0o600)
	case a[0] == "search-replace":
		db := m.wp[c.As+" DB_NAME"]
		m.sql[db] = strings.ReplaceAll(m.sql[db], a[1], a[2])
	}
	return 0, nil
}

// admin : serveur SQL simulé.
type admin struct{ m *server }

func (a admin) HasDatabase(_ context.Context, n string) (bool, error) {
	a.m.mu.Lock()
	defer a.m.mu.Unlock()
	_, ok := a.m.sql[n]
	return ok, nil
}
func (a admin) CreateDatabase(_ context.Context, n string) error {
	a.m.mu.Lock()
	defer a.m.mu.Unlock()
	if _, ok := a.m.sql[n]; !ok {
		a.m.sql[n] = ""
	}
	return nil
}
func (a admin) DropDatabase(_ context.Context, n string) error {
	a.m.mu.Lock()
	defer a.m.mu.Unlock()
	delete(a.m.sql, n)
	return nil
}
func (a admin) CreateUser(_ context.Context, u, _, _, d string) error {
	a.m.mu.Lock()
	defer a.m.mu.Unlock()
	if _, ok := a.m.users[u]; ok {
		return errors.New("utilisateur déjà là")
	}
	a.m.users[u] = d
	return nil
}
func (a admin) DropUser(_ context.Context, u, _ string) error {
	a.m.mu.Lock()
	defer a.m.mu.Unlock()
	delete(a.m.users, u)
	return nil
}
func (a admin) SuspendUser(_ context.Context, u string) error {
	return fmt.Errorf("compte de Staging %s gardé", u)
}
func (a admin) ReplaceUser(ctx context.Context, u, p, perm, d string) error {
	_ = a.DropUser(ctx, u, d)
	return a.CreateUser(ctx, u, p, perm, d)
}
func (a admin) Close() error { return nil }

type fixture struct {
	*Service
	m *server
	t *testing.T
}

const vhostTpl = "server {\n  {{settings}}\n  {{server_name}}\n  {{root}}\n  {{basic_auth}}\n  {{ssl_certificate}}\n}\n"

// emptyDB : base du panneau migrée, préparée une fois et recopiée pour chaque essai.
var emptyDB = sync.OnceValue(func() []byte {
	dir, err := os.MkdirTemp("", "w3panel-staging-test")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(dir, "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		panic(err)
	}
	if _, err := store.Migrate(ctx, db, time.Now()); err != nil {
		panic(err)
	}
	if _, err := db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		panic(err)
	}
	db.Close()
	b, err := os.ReadFile(filepath.Join(dir, "db.sq3"))
	if err != nil {
		panic(err)
	}
	return b
})

// noSync : pas d'écriture forcée sur le disque, sur chacune des connexions de la réserve. Les
// essais d'échec à chaque étape font des milliers de transactions.
func noSync(t *testing.T, db *store.DB) {
	t.Helper()
	db.SetMaxIdleConns(4)
	for range 4 {
		c, err := db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if _, err := c.ExecContext(ctx, `PRAGMA synchronous=OFF`); err != nil {
			t.Fatal(err)
		}
	}
}

func setup(t *testing.T) fixture {
	t.Helper()
	file := filepath.Join(t.TempDir(), "db.sq3")
	if err := os.WriteFile(file, emptyDB(), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(ctx, store.Options{Path: file, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	noSync(t, db)
	res, php, bin := t.TempDir(), t.TempDir(), t.TempDir()
	for p, body := range map[string]string{"nginx/vhost_template/redirect": "", "nginx/vhost_template/redirect-http3": "", "etc/logrotate/template": "{{user}}"} {
		os.MkdirAll(filepath.Dir(filepath.Join(res, p)), 0o755)
		os.WriteFile(filepath.Join(res, p), []byte(body), 0o644)
	}
	os.MkdirAll(phpfpm.PoolDir(php, "8.3"), 0o755)
	os.WriteFile(filepath.Join(phpfpm.PoolDir(php, "8.3"), "www.conf"), []byte(phpfpm.Build(phpfpm.Pool{Name: "www", Socket: "/run/php/php-fpm.sock", User: "www-data", Group: "www-data", WebUser: "www-data"})), 0o644)
	os.WriteFile(filepath.Join(bin, "python3.11"), nil, 0o755)
	m := &server{t: t, root: t.TempDir(), sql: map[string]string{}, users: map[string]string{}, wp: map[string]string{}}
	now := func() time.Time { return time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC) }
	cipher, _ := secret.New([]byte("app-secret"))
	ops := &siteops.Ops{DB: db, Run: m, VhostDir: t.TempDir(), PHPRoot: php, FPMDir: php, Now: now, Cipher: cipher, PortInUse: func(p int) bool { return p == 3001 }}
	dbs := &databases.Service{DB: db, Cipher: cipher, Now: now, Open: func(context.Context, mysqladmin.Server) (databases.Admin, error) { return admin{m}, nil }}
	f := fixture{m: m, t: t, Service: &Service{DB: db, Run: m, Ops: ops, Databases: dbs, Now: now,
		Sites: &sitecreate.Creator{Ops: ops, ResourcesDir: res, BinDir: bin, KeyBits: 1024, SystemFileDirs: []string{t.TempDir()},
			LookupUser: func(n string) bool { _, err := os.Stat(m.path("/home/" + n)); return err == nil }},
		Dumps:     &backup.Dumps{DB: db, Databases: dbs, Run: m},
		Security:  &sitesecurity.Service{Ops: ops, Now: now},
		FreeSpace: func(string) (uint64, error) { return 1 << 40, nil }}}
	ops.OnDelete = append(ops.OnDelete, SiteDeleted(db))
	for _, name := range []string{"Generic", "WordPress", "Static", "Nodejs", "Python"} {
		f.exec(`INSERT INTO vhost_template (created_at, updated_at, name, template, root_directory, php_version, type) VALUES ('2026-01-01 00:00:00', '2026-01-01 00:00:00', ?, ?, '', '8.3', 1)`, name, vhostTpl)
	}
	enc, _ := cipher.Encrypt("root-pass")
	for i, engine := range []string{sqlserver.EngineMariaDB, sqlserver.EnginePostgreSQL} {
		f.exec(`INSERT INTO database_server (created_at, updated_at, is_active, is_default, engine, version, host, user_name, password, port) VALUES ('2026-01-01 00:00:00','2026-01-01 00:00:00',1,?,?,'11','127.0.0.1','w3panel',?,?)`, i == 0, engine, enc, []int{3306, 5432}[i])
	}
	return f
}

func (f fixture) exec(q string, args ...any) int64 {
	f.t.Helper()
	res, err := f.DB.Exec(q, args...)
	if err != nil {
		f.t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	return id
}

// site ajoute une production example.com (compte example) du type donné et ses fichiers.
func (f fixture) site(kind, application, root string, files map[string]string) int64 {
	f.t.Helper()
	id := f.exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, application, allow_traffic_from_cloudflare_only, varnish_cache, names_by_account, fpm_by_account)
		VALUES ('2026-01-01 00:00:00', '2026-01-01 00:00:00', ?, 'example.com', ?, 'example', 0, '', ?, 0, 0, 1, 1)`, kind, root, application)
	if kind == "php" {
		f.exec(`INSERT INTO php_settings (site_id, created_at, updated_at, php_version, pool_port, memory_limit, max_execution_time, max_input_time, max_input_vars, post_max_size, upload_max_file_size)
			VALUES (?, '2026-01-01 00:00:00', '2026-01-01 00:00:00', '8.3', 0, '512M', '60', '60', '10000', '64M', '64M')`, id)
	}
	for name, body := range files {
		p := f.m.path("/home/example/htdocs/example.com/" + name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			f.t.Fatal(err)
		}
	}
	return id
}

// database ajoute une base et son utilisateur à la production ; server : 1 MariaDB, 2 PostgreSQL.
func (f fixture) database(siteID, server int64, name, user, body string) {
	f.t.Helper()
	id := f.exec(`INSERT INTO "database" (site_id, database_server_id, created_at, updated_at, name) VALUES (?, ?, '2026-01-01 00:00:00', '2026-01-01 00:00:00', ?)`, siteID, server, name)
	enc, _ := f.Databases.Cipher.Encrypt(prodPassword)
	f.exec(`INSERT INTO database_user (database_id, created_at, updated_at, user_name, password, permissions) VALUES (?, '2026-01-01 00:00:00', '2026-01-01 00:00:00', ?, ?, 'rw')`, id, user, enc)
	f.m.sql[name], f.m.users[user] = body, name
}

func createRequest(id int64) module.StagingCreate {
	return module.StagingCreate{ProductionID: id, AuthUser: "staging", AuthPassword: "auth-password-1"}
}

// tree : fichiers sous /home/<user>, chemin → contenu.
func (f fixture) tree(user string) map[string]string {
	f.t.Helper()
	out := map[string]string{}
	root := f.m.path("/home/" + user)
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		b, err := os.ReadFile(p)
		out[rel] = string(b)
		return err
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		f.t.Fatal(err)
	}
	return out
}

// state : tout ce qu'une copie peut changer.
type state struct {
	prod, staging, sql, users map[string]string
	rows                      string
}

func (f fixture) state() state {
	f.t.Helper()
	st := state{prod: f.tree("example"), staging: f.tree("staging-example"), sql: maps.Clone(f.m.sql), users: maps.Clone(f.m.users)}
	for _, q := range []string{`SELECT domain_name || user FROM site ORDER BY 1`, `SELECT name || site_id FROM "database" ORDER BY 1`, `SELECT user_name FROM database_user ORDER BY 1`,
		`SELECT "key" FROM config WHERE "key" LIKE 'staging%'`} {
		rows, err := f.DB.Query(q)
		if err != nil {
			f.t.Fatal(err)
		}
		for rows.Next() {
			var v string
			rows.Scan(&v)
			st.rows += v + "\n"
		}
		rows.Close()
	}
	return st
}

// diff : différences entre deux états, vide s'ils sont identiques.
func (a state) diff(b state) string {
	var out []string
	for _, c := range []struct {
		name string
		x, y map[string]string
	}{{"production", a.prod, b.prod}, {"staging", a.staging, b.staging}, {"sql", a.sql, b.sql}, {"utilisateurs SQL", a.users, b.users}} {
		if !maps.Equal(c.x, c.y) {
			out = append(out, fmt.Sprintf("%s : %v / %v", c.name, c.x, c.y))
		}
	}
	if a.rows != b.rows {
		out = append(out, a.rows+" / "+b.rows)
	}
	return strings.Join(out, "\n")
}
