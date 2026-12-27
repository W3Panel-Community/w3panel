package sitestaging

import (
	"context"
	"errors"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"w3panel/internal/module"
	"w3panel/internal/site"
	"w3panel/internal/sitelock"
	"w3panel/internal/siteops"
	"w3panel/internal/system"
)

const dumpSQL = "CREATE TABLE t;\n/*!50013 DEFINER=`wpus01`@`%` SQL SECURITY DEFINER */\nhttps://example.com info@example.com\n"

// phpSite : production PHP avec une base MariaDB et une base PostgreSQL.
func phpSite(f fixture) int64 {
	id := f.site("php", "Generic", "example.com/public", map[string]string{"public/index.php": "<?php", "src/a.php": "a", ".env": "DB_PASSWORD=" + prodPassword,
		".git/HEAD": "ref", "cache/config.php": "'" + prodPassword + "'", "uploads/x.jpg": "img"})
	f.database(id, 1, "shopdb", "shopus", dumpSQL)
	f.database(id, 2, "statdb", "status", "pg\n")
	return id
}

func refused(t *testing.T, err error, words string) {
	t.Helper()
	var e *module.StagingError
	if !errors.As(err, &e) || !strings.Contains(e.Error(), words) {
		t.Errorf("refus attendu (%s) : %v", words, err)
	}
}

func TestCreateCopiesProduction(t *testing.T) {
	t.Parallel()
	f := setup(t)
	id := phpSite(f)
	before := f.state()
	plan, err := f.Plan(ctx, id, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Domain != "staging.example.com" || plan.SiteUser != "staging-example" || !slices.Equal(plan.EnvFiles, []string{".env"}) ||
		!slices.Equal(plan.Folders, []string{"cache", "public", "src", "uploads"}) || len(plan.Databases) != 2 || plan.Databases[0].Staging != "staging-shopdb" {
		t.Fatalf("plan : %+v", plan)
	}
	if d := before.diff(f.state()); d != "" {
		t.Fatalf("le plan a changé quelque chose : %s", d)
	}
	r := createRequest(id)
	r.Excludes = []string{"uploads"}
	var linked int64
	var steps []string
	r.Created = func(_ context.Context, sid int64) error { linked = sid; return nil }
	r.Step = func(s string) { steps = append(steps, s) }
	res, err := f.Create(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	after := f.state()
	if !maps.Equal(before.prod, after.prod) || after.sql["shopdb"] != before.sql["shopdb"] || after.sql["statdb"] != before.sql["statdb"] {
		t.Fatal("production modifiée")
	}
	if want := map[string]string{"htdocs/staging.example.com/public/index.php": "<?php", "htdocs/staging.example.com/src/a.php": "a"}; !maps.Equal(after.staging, want) {
		t.Fatalf("fichiers : %v", after.staging)
	}
	if after.sql["staging-shopdb"] != strings.Replace(dumpSQL, "DEFINER=`wpus01`@`%` ", "", 1) || after.sql["staging-statdb"] != "pg\n" {
		t.Fatalf("bases : %q", after.sql)
	}
	if after.users["staging-shopus"] != "staging-shopdb" || after.users["staging-status"] != "staging-statdb" {
		t.Fatalf("utilisateurs : %v", after.users)
	}
	if res.StagingID != linked || !slices.Equal(res.EnvFiles, []string{".env"}) || !slices.Equal(res.SecretFiles, []string{"cache/config.php"}) || len(res.Warnings) != 0 || res.WordPress {
		t.Fatalf("compte rendu : %+v", res)
	}
	if got := strings.Join(steps, " "); got != "site export files swap databases" {
		t.Fatalf("étapes : %s", got)
	}
	var root, app, php string
	var active bool
	f.DB.QueryRow(`SELECT s.root_directory, s.application, p.php_version, b.is_active FROM site s JOIN php_settings p ON p.site_id = s.id JOIN basic_auth b ON b.id = s.basic_auth_id WHERE s.id = ?`, linked).Scan(&root, &app, &php, &active)
	if root != "staging.example.com/public" || app != "Generic" || php != "8.3" || !active {
		t.Fatalf("site : %s %s %s %v", root, app, php, active)
	}
	conns, err := f.Connections(ctx, linked)
	if err != nil || len(conns) != 2 || conns[0].Database != "staging-shopdb" || len(conns[0].Password) != 20 || conns[0].Password == prodPassword {
		t.Fatalf("connexions : %+v %v", conns, err)
	}
	if conns, _ := f.Connections(ctx, id); conns != nil {
		t.Fatal("identifiants de la production rendus")
	}
	f.checkCommands(conns[0].Password)
}

// checkCommands : aucun mot de passe en argument, aucune commande git, aucune lecture des fichiers
// d'un compte par l'autre.
func (f fixture) checkCommands(secrets ...string) {
	f.t.Helper()
	for _, c := range f.m.calls {
		line := c.Program + " " + strings.Join(c.Args, " ")
		for _, s := range append(secrets, prodPassword, "auth-password-1") {
			if strings.Contains(line, s) {
				f.t.Errorf("secret en argument : %s", c.Name)
			}
		}
		if strings.Contains(c.Program, "git") {
			f.t.Errorf("commande git : %s", line)
		}
		if c.As == "example" && strings.Contains(line, "/home/staging-example") || c.As == "staging-example" && strings.Contains(line, "/home/example/") && c.Program != system.ProgWp {
			f.t.Errorf("%s touche à l'autre site : %s", c.As, line)
		}
		if c.As == "example" && !slices.Contains([]string{"staging-scan", "staging-pack", "test -r"}, c.Name) && !strings.HasPrefix(c.Name, "wp config get ") {
			f.t.Errorf("commande en production : %s", line)
		}
	}
}

func TestRefreshReplacesAndKeeps(t *testing.T) {
	t.Parallel()
	f := setup(t)
	id := phpSite(f)
	res, err := f.Create(ctx, createRequest(id))
	if err != nil {
		t.Fatal(err)
	}
	live := "/home/staging-example/htdocs/staging.example.com/"
	f.write(live+".env", "STAGING")
	f.write(live+"src/a.php", "modifié")
	f.write(live+"uploads/mine.jpg", "s")
	f.write("/home/example/htdocs/example.com/src/a.php", "a2")
	f.m.sql["shopdb"], f.m.sql["staging-shopdb"] = "nouveau", "modifié + table en trop"
	f.database(id, 1, "newbase", "newuser", "neuf")
	plan, err := f.Plan(ctx, id, res.StagingID, nil)
	if err != nil || plan.Domain != "staging.example.com" || plan.SiteUser != "staging-example" || len(plan.Databases) == 0 || len(plan.EnvFiles) == 0 {
		t.Fatalf("aperçu : %+v %v", plan, err)
	}
	if _, err := f.Plan(ctx, id, id, nil); err == nil {
		t.Fatal("aperçu accepté avec la production comme Staging")
	}
	out, err := f.Refresh(ctx, module.StagingRefresh{ProductionID: id, StagingID: res.StagingID, Excludes: []string{"uploads"}})
	if err != nil {
		t.Fatal(err)
	}
	st := f.state()
	want := map[string]string{".env": "STAGING", "public/index.php": "<?php", "src/a.php": "a2", "uploads/mine.jpg": "s", "uploads/x.jpg": "img"}
	for k, v := range want {
		if st.staging["htdocs/staging.example.com/"+k] != v {
			t.Errorf("%s : %q", k, st.staging["htdocs/staging.example.com/"+k])
		}
	}
	if len(st.staging) != len(want) || st.sql["staging-shopdb"] != "nouveau" || st.sql["staging-newbase"] != "neuf" || !slices.Equal(out.Added, []string{"newbase"}) {
		t.Fatalf("%+v\n%v", st, out)
	}
	if strings.Contains(st.rows, "staging_pending") {
		t.Fatal("note restée")
	}
}

func (f fixture) write(p, body string) {
	f.t.Helper()
	if err := os.WriteFile(f.m.path(p), []byte(body), 0o644); err != nil {
		os.MkdirAll(f.m.path(p[:strings.LastIndex(p, "/")]), 0o755)
		if err := os.WriteFile(f.m.path(p), []byte(body), 0o644); err != nil {
			f.t.Fatal(err)
		}
	}
}

func TestOtherTypes(t *testing.T) {
	t.Parallel()
	t.Run("statique", func(t *testing.T) {
		t.Parallel()
		f := setup(t)
		if _, err := f.Create(ctx, createRequest(f.site("static", "", "example.com", map[string]string{"index.html": "h"}))); err != nil {
			t.Fatal(err)
		}
		if got := f.tree("staging-example")["htdocs/staging.example.com/index.html"]; got != "h" {
			t.Fatal(got)
		}
	})
	t.Run("Node.js en mode port", func(t *testing.T) {
		t.Parallel()
		f := setup(t)
		id := f.site("nodejs", "", "example.com", map[string]string{"app.js": "x"})
		f.exec(`INSERT INTO nodejs_settings (site_id, created_at, updated_at, nodejs_version, port, app_socket) VALUES (?, '2026-01-01 00:00:00', '2026-01-01 00:00:00', '16', 3000, 0)`, id)
		if p, err := f.Plan(ctx, id, 0, nil); err != nil || p.AppPort != 3002 || p.AppSocket { // 3001 est en écoute
			t.Fatalf("%+v %v", p, err)
		}
		res, err := f.Create(ctx, createRequest(id))
		if err != nil {
			t.Fatal(err)
		}
		if p, err := f.Plan(ctx, id, res.StagingID, nil); err != nil || p.AppPort != 3002 || p.AppSocket {
			t.Fatalf("aperçu d'une actualisation : %+v %v", p, err)
		}
		var v string
		var port int
		f.DB.QueryRow(`SELECT nodejs_version, port FROM nodejs_settings WHERE site_id <> ?`, id).Scan(&v, &port)
		if v != "16" || port != 3002 {
			t.Fatalf("%s %d", v, port)
		}
	})
	t.Run("Python en mode socket", func(t *testing.T) {
		t.Parallel()
		f := setup(t)
		id := f.site("python", "", "example.com", map[string]string{"app.py": "x", "venv/pyvenv.cfg": "", "venv/bin/python": ""})
		f.exec(`INSERT INTO python_settings (site_id, created_at, updated_at, python_version, port, app_socket) VALUES (?, '2026-01-01 00:00:00', '2026-01-01 00:00:00', '3.11', 0, 1)`, id)
		if _, err := f.Create(ctx, createRequest(id)); err != nil {
			t.Fatal(err)
		}
		tree := f.tree("staging-example")
		if len(tree) != 1 || tree["htdocs/staging.example.com/app.py"] != "x" {
			t.Fatal(tree)
		}
	})
}

func TestRefusals(t *testing.T) {
	t.Parallel()
	f := setup(t)
	id := phpSite(f)
	before := f.state()
	try := func(words string, change func(r *module.StagingCreate), setup, undo string) {
		t.Helper()
		if setup != "" {
			f.exec(setup)
		}
		r := createRequest(id)
		if change != nil {
			change(&r)
		}
		_, err := f.Create(ctx, r)
		refused(t, err, words)
		if undo != "" {
			f.exec(undo)
		}
		if d := before.diff(f.state()); d != "" {
			t.Fatalf("%s : changé malgré le refus : %s", words, d)
		}
	}
	try("cannot be excluded: ../x", func(r *module.StagingCreate) { r.Excludes = []string{"../x"} }, "", "")
	try("password are required", func(r *module.StagingCreate) { r.AuthPassword = "" }, "", "")
	try("nothing to copy", nil, `UPDATE site SET type = 'reverse-proxy'`, `UPDATE site SET type = 'php'`)
	try("is a staging site", nil, `UPDATE site SET user = 'staging-abc'`, `UPDATE site SET user = 'example'`)
	try("too long", nil, `UPDATE site SET user = 'averyveryverylongaccountname'`, `UPDATE site SET user = 'example'`)
	try("too long", nil, `UPDATE database_user SET user_name = 'averyveryverylongusername1' WHERE id = 1`, `UPDATE database_user SET user_name = 'shopus' WHERE id = 1`)
	try("name staging-shopdb is already used", nil, `UPDATE "database" SET name = 'staging-shopdb' WHERE id = 2`, `UPDATE "database" SET name = 'statdb' WHERE id = 2`)
	try("staging.example.com is not available", nil, `INSERT INTO w3panel_site_domain (site_id, name, created_at) VALUES (1, 'staging.example.com', '2026-01-01 00:00:00')`, `DELETE FROM w3panel_site_domain`)
	f.FreeSpace = func(string) (uint64, error) { return 1 << 20, nil }
	try("Not enough disk space", nil, "", "")
	f.FreeSpace = func(string) (uint64, error) { return 1 << 40, nil }
	for _, tc := range []struct {
		files   int64
		refresh bool
		ok      bool
	}{{99 << 20, false, true}, {100 << 20, false, false}, {60 << 20, true, false}, {40 << 20, true, true}} {
		err := f.checkSpace(ctx, &source{Site: &site.Site{ID: id}}, tc.files, siteops.Limits{DiskMiB: 100}, tc.refresh)
		if (err == nil) != tc.ok || (err != nil && !strings.Contains(err.Error(), "disk quota")) {
			t.Errorf("quota, %+v : %v", tc, err)
		}
	}

	// Un seul Staging par production ; il n'a pas lui-même de Staging ; un autre site n'est jamais
	// pris pour lui.
	res, err := f.Create(ctx, createRequest(id))
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.Create(ctx, createRequest(id))
	refused(t, err, "not available")
	_, err = f.Create(ctx, createRequest(res.StagingID))
	refused(t, err, "is a staging site")
	before = f.state()
	_, err = f.Refresh(ctx, module.StagingRefresh{ProductionID: id, StagingID: id})
	refused(t, err, "no longer exists")
	_, err = f.Refresh(ctx, module.StagingRefresh{ProductionID: res.StagingID, StagingID: id})
	refused(t, err, "is a staging site")
	if d := before.diff(f.state()); d != "" {
		t.Fatal(d)
	}
}

// Le client de la production reçoit le Staging.
func TestClientIsCopied(t *testing.T) {
	t.Parallel()
	f := setup(t)
	id := f.site("static", "", "example.com", map[string]string{"i": "x"})
	uid := f.exec(`INSERT INTO user (created_at, updated_at, user_name, first_name, last_name, email, password, role, status, mfa, mfa_secret) VALUES ('2026-01-01 00:00:00','2026-01-01 00:00:00','client','c','c','c@example.com','x','ROLE_USER',1,0,'')`)
	f.exec(`INSERT INTO user_sites (user_id, site_id) VALUES (?, ?)`, uid, id)
	if _, err := f.Create(ctx, createRequest(id)); err != nil {
		t.Fatal(err)
	}
	var n int
	f.DB.QueryRow(`SELECT COUNT(*) FROM user_sites WHERE user_id = ?`, uid).Scan(&n)
	if n != 2 {
		t.Fatalf("%d sites", n)
	}
}

// Production sur un sous-domaine : « staging-blog.example.com » (G-455). Un Staging créé avant, en
// « staging.blog.example.com », garde son nom et s'actualise toujours.
func TestSubdomain(t *testing.T) {
	t.Parallel()
	f := setup(t)
	id := f.site("php", "WordPress", "example.com", map[string]string{"index.php": "wp", "wp-config.php": "production " + prodPassword, "wp-includes/version.php": "7"})
	f.exec(`UPDATE site SET domain_name = 'blog.example.com' WHERE id = ?`, id)
	f.database(id, 1, "wpdb01", "wpus01", `https://blog.example.com "https:\/\/blog.example.com" https://example.com`)
	f.m.wp["example DB_NAME"], f.m.wp["example table_prefix"] = "wpdb01", "abc_"
	res, err := f.Create(ctx, createRequest(id))
	if err != nil {
		t.Fatal(err)
	}
	check := func(host string) {
		t.Helper()
		if got, want := f.m.sql["staging-wpdb01"], `https://`+host+` "https:\/\/`+host+`" https://example.com`; got != want {
			t.Fatalf("base : %s", got)
		}
		var domain string
		f.DB.QueryRow(`SELECT domain_name FROM site WHERE id = ?`, res.StagingID).Scan(&domain)
		if domain != host {
			t.Fatalf("domaine : %s", domain)
		}
	}
	check("staging-blog.example.com")
	f.exec(`UPDATE site SET domain_name = 'staging.blog.example.com' WHERE id = ?`, res.StagingID)
	if _, err := f.Refresh(ctx, module.StagingRefresh{ProductionID: id, StagingID: res.StagingID}); err != nil {
		t.Fatal(err)
	}
	check("staging.blog.example.com")
}

func TestWordPress(t *testing.T) {
	t.Parallel()
	f := setup(t)
	id := f.site("php", "WordPress", "example.com", map[string]string{"index.php": "wp", "wp-config.php": "production " + prodPassword, "wp-includes/version.php": "7"})
	f.database(id, 1, "wpdb01", "wpus01", `https://example.com http://www.example.com "https:\/\/example.com" info@example.com /home/example/htdocs/example.com/wp-content`)
	f.m.wp["example DB_NAME"], f.m.wp["example table_prefix"] = "wpdb01", "abc_"
	res, err := f.Create(ctx, createRequest(id))
	if err != nil {
		t.Fatal(err)
	}
	const adapted = `https://staging.example.com http://staging.example.com "https:\/\/staging.example.com" info@example.com /home/staging-example/htdocs/staging.example.com/wp-content`
	check := func(conf string) {
		t.Helper()
		if got := f.m.sql["staging-wpdb01"]; got != adapted {
			t.Fatalf("base : %s", got)
		}
		if got := f.tree("staging-example")["htdocs/staging.example.com/wp-config.php"]; got != conf {
			t.Fatalf("wp-config.php : %s", got)
		}
	}
	check("staging")
	if !res.WordPress || len(res.Warnings) != 0 || f.m.wp["staging-example table_prefix"] != "abc_" || f.m.wp["staging-example WP_ENVIRONMENT_TYPE"] != "staging" {
		t.Fatalf("%+v %v", res, f.m.wp)
	}
	// Actualisation : wp-config.php du Staging gardé, adresse remplacée de nouveau.
	f.write("/home/staging-example/htdocs/staging.example.com/wp-config.php", "réglé à la main")
	r := module.StagingRefresh{ProductionID: id, StagingID: res.StagingID}
	if _, err := f.Refresh(ctx, r); err != nil {
		t.Fatal(err)
	}
	check("réglé à la main")
	// wp-config.php branché sur la production : rien n'y est écrit.
	f.m.wp["staging-example DB_NAME"] = "wpdb01"
	prod := f.m.sql["wpdb01"]
	out, err := f.Refresh(ctx, r)
	if err != nil || len(out.Warnings) != 1 || f.m.sql["wpdb01"] != prod {
		t.Fatalf("%v %+v", err, out)
	}
	f.checkCommands()
	// Base inconnue du panneau : signalé, le reste est copié.
	f.m.wp["example DB_NAME"] = "ailleurs"
	if out, err := f.Refresh(ctx, r); err != nil || len(out.Warnings) != 1 {
		t.Fatalf("%v %+v", err, out)
	}
}

// Deux opérations sur le même Staging : la seconde est refusée, et la reprise ne défait pas une
// création en cours.
func TestConcurrentOperations(t *testing.T) {
	old := sitelock.Dir
	sitelock.Dir = t.TempDir()
	t.Cleanup(func() { sitelock.Dir = old })
	f := setup(t)
	id := phpSite(f)
	var second error
	f.m.setHook(func(c system.Cmd) error {
		if c.Name == "staging-swap" {
			f.m.setHook(nil)
			_, second = f.Create(ctx, createRequest(id))
		}
		return nil
	})
	if _, err := f.Create(ctx, createRequest(id)); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(second, sitelock.ErrBusy) {
		t.Fatalf("seconde création : %v", second)
	}
}

// Access : droits du panneau, compte désactivé refusé.
func TestAccess(t *testing.T) {
	t.Parallel()
	f := setup(t)
	id := phpSite(f)
	user := func(name, role string, status int) int64 {
		res, err := f.DB.Exec(`INSERT INTO user (timezone_id, created_at, updated_at, user_name, first_name, last_name, email, password, role, mfa, mfa_secret, status)
			VALUES (1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', ?, 'A', 'B', ?, 'x', ?, 0, ?, ?)`, name, name+"@example.test", role, "S"+name, status)
		if err != nil {
			t.Fatal(err)
		}
		n, _ := res.LastInsertId()
		return n
	}
	check := func(what string, user, site int64, want bool) {
		t.Helper()
		ref, ok, err := f.Access(ctx, user, site)
		if err != nil || ok != want || (ref.Domain != "") != want {
			t.Errorf("%s : %+v %v %v", what, ref, ok, err)
		}
	}
	client := user("acclient", "ROLE_USER", 1)
	check("administrateur", user("acadmin", "ROLE_ADMIN", 1), id, true)
	check("administrateur désactivé", user("acoff", "ROLE_ADMIN", 0), id, false)
	check("client sans le site", client, id, false)
	if _, err := f.DB.Exec(`INSERT INTO user_sites (user_id, site_id) VALUES (?, ?)`, client, id); err != nil {
		t.Fatal(err)
	}
	check("client du site", client, id, true)
	check("site inconnu", client, id+1000, false)
	check("compte inconnu", client+1000, id, false)
}
