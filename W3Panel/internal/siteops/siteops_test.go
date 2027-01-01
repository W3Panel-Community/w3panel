package siteops

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/module"
	"w3panel/internal/phpfpm"
	"w3panel/internal/site"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

var ctx = context.Background()

const tpl = "server {\n  {{server_name}}\n  {{root}}\n{{settings}}\n  fastcgi_pass 127.0.0.1:{{php_fpm_port}};\n  fastcgi_param PHP_VALUE \"{{php_settings}}\";\n  {{varnish_proxy_pass}}\n}\n"

type fixture struct {
	ops  *Ops
	fake *system.Fake
	site *site.Site
}

func setup(t *testing.T, varnish bool) fixture {
	t.Helper()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	store.Migrate(ctx, db, time.Now())
	res, _ := db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', 'www.example.com', '', 'example', 0, ?, 0, ?)`, tpl, varnish)
	id, _ := res.LastInsertId()
	db.Exec(`INSERT INTO php_settings (site_id, created_at, updated_at, php_version, pool_port, memory_limit, max_execution_time, max_input_time, max_input_vars, post_max_size, upload_max_file_size, additional_configuration)
		VALUES (?, '2024-01-01 00:00:00', '2024-01-01 00:00:00', '8.3', 17005, '512M', '60', '60', '10000', '64M', '64M', '')`, id)
	db.Exec(`INSERT INTO blocked_ip (site_id, created_at, updated_at, ip) VALUES (?, '2024-01-01 00:00:00', '2024-01-01 00:00:00', '9.9.9.9')`, id)
	// /etc/php (pools de la distribution, www.conf) et dossier des pools des sites (G-268).
	phpRoot, fpmDir := t.TempDir(), t.TempDir()
	for _, v := range []string{"8.3", "8.4"} {
		dir := filepath.Join(phpRoot, v, "fpm", "pool.d")
		os.MkdirAll(dir, 0o755)
		os.MkdirAll(filepath.Join(fpmDir, v), 0o755)
		os.WriteFile(filepath.Join(dir, "www.conf"), []byte(phpfpm.Build(phpfpm.Pool{Name: "www", Socket: "/run/php/php-fpm.sock", User: "www-data", Group: "www-data", WebUser: "www-data"})), 0o644)
	}
	os.WriteFile(phpfpm.PoolFile(fpmDir, "8.4", "other.test"), []byte(phpfpm.Build(phpfpm.Pool{Name: "other.test", Socket: phpfpm.SocketPath("o", "8.4"), User: "o", Group: "o", WebUser: "www-data"})), 0o644)
	vhostDir := t.TempDir()
	os.WriteFile(filepath.Join(vhostDir, "www.example.com.conf"), []byte("ancien vhost\n"), 0o644)
	fake := &system.Fake{Responses: map[string]system.FakeResponse{}}
	s, _ := site.Repo{DB: db}.ByDomain(ctx, "www.example.com")
	// Compte du site présent (ARC2-038 : la suppression lit ce fichier, jamais celui de la machine d'essai).
	passwd := filepath.Join(t.TempDir(), "passwd")
	os.WriteFile(passwd, []byte("root:x:0:0::/root:/bin/bash\nexample:x:1001:1001::/home/example:/bin/bash\n"), 0o644)
	return fixture{ops: &Ops{DB: db, Run: fake, VhostDir: vhostDir, PHPRoot: phpRoot, FPMDir: fpmDir, PasswdFile: passwd, Now: func() time.Time { return time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC) }}, fake: fake, site: s}
}

func TestUpdateRootDirectory(t *testing.T) {
	f := setup(t, false)
	if err := f.ops.UpdateRootDirectory(ctx, f.site, "public"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.fake.Names(), " | "); got != "écriture de www.example.com.conf | nginx -t | systemctl reload nginx" {
		t.Fatalf("commandes : %s", got)
	}
	written := string(f.fake.Calls[0].Stdin)
	for _, want := range []string{"server_name www.example.com;", "root /home/example/htdocs/public;", "fastcgi_pass unix:/run/php/w3panel-example-8.3.sock;",
		"if ($remote_addr ~ \"^(9.9.9.9)$\")", "  {{varnish_proxy_pass}}\n}\n\n"} {
		if !strings.Contains(written, want) {
			t.Errorf("vhost écrit : absent %q\n%s", want, written)
		}
	}
	var root string
	f.ops.DB.QueryRow(`SELECT root_directory FROM site`).Scan(&root)
	if root != "public" {
		t.Fatalf("base : %q", root)
	}
}

// G-262 (N-08) : sur un site servi par ACL, le changement de racine web repose tout de suite
// les ACL de nginx, avec la nouvelle racine ; sur un site lu par son groupe, rien de plus.
func TestUpdateRootDirectoryReappliesACLs(t *testing.T) {
	f := setup(t, false)
	f.ops.GroupFile = filepath.Join(t.TempDir(), "group")
	os.WriteFile(f.ops.GroupFile, []byte("example:x:1001:\n"), 0o644)
	if err := f.ops.UpdateRootDirectory(ctx, f.site, "public"); err != nil {
		t.Fatal(err)
	}
	var apply *system.Cmd
	for i, c := range f.fake.Calls {
		if c.Name == "accès de nginx par ACL" {
			apply = &f.fake.Calls[i]
		}
	}
	if apply == nil || apply.Args[len(apply.Args)-1] != "htdocs/public" {
		t.Fatalf("ACL non reposées avec la nouvelle racine : %v", f.fake.Names())
	}
	g := setup(t, false)
	g.ops.GroupFile = filepath.Join(t.TempDir(), "group")
	os.WriteFile(g.ops.GroupFile, []byte("example:x:1001:www-data\n"), 0o644)
	if err := g.ops.UpdateRootDirectory(ctx, g.site, "public"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(g.fake.Names(), " | "); got != "écriture de www.example.com.conf | nginx -t | systemctl reload nginx" {
		t.Fatalf("site lu par son groupe : %s", got)
	}
}

func TestNginxTestFailureRestoresOldVhost(t *testing.T) {
	f := setup(t, false)
	f.fake.Responses["nginx -t"] = system.FakeResponse{Err: &system.Error{Name: "nginx -t", Code: 1, Stderr: "nginx: [emerg] invalid"}}
	err := f.ops.UpdateRootDirectory(ctx, f.site, "public")
	if err == nil || !strings.Contains(err.Error(), "invalid") {
		t.Fatalf("erreur attendue : %v", err)
	}
	names := f.fake.Names()
	if len(names) != 3 || names[2] != "écriture de www.example.com.conf" || string(f.fake.Calls[2].Stdin) != "ancien vhost\n" {
		t.Fatalf("restauration : %v", names)
	}
	var root string
	f.ops.DB.QueryRow(`SELECT root_directory FROM site`).Scan(&root)
	if root != "" {
		t.Fatal("base modifiée malgré l'échec")
	}
}

func phpNext(cur site.PHPSettings, version string) site.PHPSettings {
	n := cur
	n.PHPVersion, n.MemoryLimit, n.AdditionalConfiguration = version, "1G", "display_errors=on;"
	return n
}

func TestPHPVersionChangeOrder(t *testing.T) {
	f := setup(t, false)
	cur, _ := site.Repo{DB: f.ops.DB}.PHPSettingsOf(ctx, f.site.ID)
	if err := f.ops.UpdatePHPSettings(ctx, f.site, phpNext(*cur, "8.4")); err != nil {
		t.Fatal(err)
	}
	// Nouveau pool dans son service (G-268 : dossier, pool, unité propre au site, service lancé
	// et rechargé, limites), bascule du vhost, puis service de l'ancienne version arrêté, son pool
	// et son unité propre retirés (todo_sites-autonomes.md). G-358 : le nouveau pool prend le nom
	// du compte (décision 7), l'ancien garde celui du domaine jusqu'à son retrait.
	want := "mkdir | écriture de example.conf | unité w3panel-php-fpm@8.4-example.service | systemctl enable --now | systemctl reload w3panel-php-fpm@8.4-example.service | limites de w3panel-php-fpm@8.4-example.service | " +
		"écriture de www.example.com.conf | nginx -t | systemctl reload nginx | " +
		"systemctl disable --now | rm | unité w3panel-php-fpm@8.3-www.example.com.service"
	if got := strings.Join(f.fake.Names(), " | "); got != want {
		t.Fatalf("ordre :\n%s\nattendu :\n%s", got, want)
	}
	pool := string(f.fake.Calls[1].Stdin)
	if !strings.Contains(pool, "listen = /run/php/w3panel-example-8.4.sock\nlisten.owner = www-data\n") || !strings.Contains(pool, "\npm.max_children = 4\n") {
		t.Fatalf("pool : socket de la version 8.4 attendu (AC-3)\n%s", pool)
	}
	if args := strings.Join(f.fake.Calls[5].Args, " "); args != "service limits w3panel-php-fpm@8.4-example.service 1024 100 200" {
		t.Fatalf("limites : %s", args)
	}
	if args := strings.Join(f.fake.Calls[9].Args, " "); args != "service disable-now w3panel-php-fpm@8.3-www.example.com.service" {
		t.Fatalf("ancien service : %s", args)
	}
	vh := string(f.fake.Calls[6].Stdin)
	if !strings.Contains(vh, "fastcgi_pass unix:/run/php/w3panel-example-8.4.sock;") || !strings.Contains(vh, "memory_limit=1G;") || !strings.Contains(vh, "display_errors=on;") {
		t.Fatalf("vhost : %s", vh)
	}
	if op, paths, ok := system.RootFile(f.fake.Calls[10]); !ok || op != "remove" || !strings.HasSuffix(paths[0], "/8.3/www.example.com.conf") {
		t.Fatalf("ancien pool supprimé : %v", f.fake.Calls[10].Args)
	}
	var v string
	var port int
	f.ops.DB.QueryRow(`SELECT php_version, pool_port FROM php_settings`).Scan(&v, &port)
	if v != "8.4" || port != 17005 { // port conservé, inutilisé : le pool est sur socket (AC-3)
		t.Fatalf("base : %s %d", v, port)
	}
	if !strings.HasPrefix(pool, "[example]\n") {
		t.Fatalf("nom du pool : %q", pool[:20])
	}
	var byAccount bool
	f.ops.DB.QueryRow(`SELECT fpm_by_account FROM site`).Scan(&byAccount)
	if !byAccount || !f.site.FPMByAccount {
		t.Fatal("PHP-FPM non marqué au nom du compte après le changement de version")
	}
	// Changement suivant : déjà au nom du compte, l'ancien pool aussi.
	f.fake.Calls = nil
	cur, _ = site.Repo{DB: f.ops.DB}.PHPSettingsOf(ctx, f.site.ID)
	if err := f.ops.UpdatePHPSettings(ctx, f.site, phpNext(*cur, "8.3")); err != nil {
		t.Fatal(err)
	}
	if names := strings.Join(f.fake.Names(), " | "); !strings.Contains(names, "unité w3panel-php-fpm@8.3-example.service") || !strings.HasSuffix(names, "unité w3panel-php-fpm@8.4-example.service") {
		t.Fatalf("second changement : %s", names)
	}
}

func TestPHPVersionChangeRollsBackNewPool(t *testing.T) {
	f := setup(t, false)
	f.fake.Responses["nginx -t"] = system.FakeResponse{Err: errors.New("emerg")}
	cur, _ := site.Repo{DB: f.ops.DB}.PHPSettingsOf(ctx, f.site.ID)
	if err := f.ops.UpdatePHPSettings(ctx, f.site, phpNext(*cur, "8.4")); err == nil {
		t.Fatal("erreur attendue")
	}
	names := f.fake.Names()
	last := f.fake.Calls[len(f.fake.Calls)-3:]
	if strings.Join(last[0].Args, " ") != "service disable-now w3panel-php-fpm@8.4-example.service" || names[len(names)-2] != "rm" ||
		strings.Join(last[2].Args, " ") != "unit remove w3panel-php-fpm@8.4-example.service" ||
		strings.Contains(strings.Join(names, ","), "8.3-www.example.com") {
		t.Fatalf("le nouveau pool doit être retiré, l'ancien conservé : %v", names)
	}
	var v string
	var byAccount bool
	f.ops.DB.QueryRow(`SELECT php_version FROM php_settings`).Scan(&v)
	f.ops.DB.QueryRow(`SELECT fpm_by_account FROM site`).Scan(&byAccount)
	if v != "8.3" || byAccount || f.site.FPMByAccount {
		t.Fatal("base modifiée malgré l'échec")
	}
}

// L27 : le site tourne déjà sur la nouvelle version quand l'ancien pool est supprimé ; un
// échec à cette étape ne doit plus laisser la base sur l'ancienne version.
func TestPHPVersionChangeKeepsSettingsWhenOldPoolStays(t *testing.T) {
	f := setup(t, false)
	f.fake.Responses["rm"] = system.FakeResponse{Err: errors.New("occupé")}
	cur, _ := site.Repo{DB: f.ops.DB}.PHPSettingsOf(ctx, f.site.ID)
	err := f.ops.UpdatePHPSettings(ctx, f.site, phpNext(*cur, "8.4"))
	if err == nil || !OnlyOldPoolLeft(err) {
		t.Fatalf("avertissement OldPoolNotRemovedError attendu : %v", err)
	}
	var v, mem string
	f.ops.DB.QueryRow(`SELECT php_version, memory_limit FROM php_settings`).Scan(&v, &mem)
	if v != "8.4" || mem != "1G" {
		t.Fatalf("base : %s %s, réglages attendus enregistrés", v, mem)
	}
	if OnlyOldPoolLeft(errors.Join(errors.New("base"), err)) {
		t.Fatal("une erreur de base jointe ne doit pas passer pour un simple avertissement")
	}
}

// cancelAfter : exécuteur qui annule l'opération juste après la commande name (navigateur
// fermé à ce moment-là).
type cancelAfter struct {
	*system.Fake
	name   string
	cancel context.CancelFunc
}

func (r cancelAfter) Run(c context.Context, cmd system.Cmd) (system.Result, error) {
	res, err := r.Fake.Run(c, cmd)
	if cmd.Name == r.name {
		r.cancel()
	}
	return res, err
}

// ARC2-041 : requête annulée juste après l'application du vhost (pendant le retrait de l'ancien
// pool, qui dure plusieurs secondes). La base suit quand même le vhost, en entier, et l'ancien
// pool est retiré : le vhost visait sinon la nouvelle version et la base l'ancienne.
func TestPHPVersionChangeSurvivesCancelAfterVhost(t *testing.T) {
	f := setup(t, false)
	c, cancel := context.WithCancel(ctx)
	defer cancel()
	f.ops.Run = cancelAfter{Fake: f.fake, name: "systemctl reload nginx", cancel: cancel}
	cur, _ := site.Repo{DB: f.ops.DB}.PHPSettingsOf(ctx, f.site.ID)
	if err := f.ops.UpdatePHPSettings(c, f.site, phpNext(*cur, "8.4")); err != nil {
		t.Fatalf("annulation après le vhost : %v", err)
	}
	if c.Err() == nil {
		t.Fatal("montage : la requête devrait être annulée")
	}
	var v, mem string
	var byAccount bool
	f.ops.DB.QueryRow(`SELECT php_version, memory_limit FROM php_settings`).Scan(&v, &mem)
	f.ops.DB.QueryRow(`SELECT fpm_by_account FROM site`).Scan(&byAccount)
	if v != "8.4" || mem != "1G" || !byAccount || !f.site.FPMByAccount {
		t.Fatalf("base : version %s, mémoire %s, nom du compte %v : elle doit suivre le vhost appliqué", v, mem, byAccount)
	}
	if names := strings.Join(f.fake.Names(), " | "); !strings.HasSuffix(names, "systemctl disable --now | rm | unité w3panel-php-fpm@8.3-www.example.com.service") {
		t.Fatalf("ancien pool non retiré après l'annulation : %s", names)
	}
}

// Requête coupée, ou service refusé, à n'importe quelle étape de la création du nouveau pool : le
// site reste sur l'ancienne version et rien ne reste du nouveau pool (vu sur aubuntu le 30 déc.
// 2026 : coupure à 1 s, service inutile laissé en marche).
func TestPHPVersionChangeRemovesNewPoolWhenCreationFails(t *testing.T) {
	const unit = "w3panel-php-fpm@8.4-example.service"
	check := func(t *testing.T, f fixture, err error) {
		t.Helper()
		if err == nil {
			t.Fatal("erreur attendue")
		}
		var args []string
		for _, c := range f.fake.Calls {
			args = append(args, strings.Join(c.Args, " "))
			if strings.Contains(c.Name, "nginx") {
				t.Fatalf("nginx touché alors que le pool n'est pas créé : %s", c.Name)
			}
		}
		got := strings.Join(args, " | ")
		n := len(f.fake.Calls)
		if n < 3 || args[n-3] != "service disable-now "+unit || args[n-1] != "unit remove "+unit {
			t.Fatalf("nouveau pool non retiré : %s", got)
		}
		if op, paths, ok := system.RootFile(f.fake.Calls[n-2]); !ok || op != "remove" || paths[0] != f.ops.PoolPath("8.4", "example") {
			t.Fatalf("fichier du nouveau pool non retiré : %s", args[n-2])
		}
		if strings.Contains(got, "8.3-www.example.com") {
			t.Fatalf("pool en service touché : %s", got)
		}
		var v string
		f.ops.DB.QueryRow(`SELECT php_version FROM php_settings`).Scan(&v)
		if v != "8.3" || f.site.FPMByAccount {
			t.Fatalf("base : version %s, attendue 8.3", v)
		}
	}
	for _, step := range []string{"écriture de example.conf", "unité " + unit, "systemctl enable --now", "systemctl reload " + unit} {
		t.Run("coupure après "+step, func(t *testing.T) {
			f := setup(t, false)
			c, cancel := context.WithCancel(ctx)
			defer cancel()
			f.ops.Run = strictCancel{cancelAfter{Fake: f.fake, name: step, cancel: cancel}}
			cur, _ := site.Repo{DB: f.ops.DB}.PHPSettingsOf(ctx, f.site.ID)
			err := f.ops.UpdatePHPSettings(c, f.site, phpNext(*cur, "8.4"))
			if c.Err() == nil {
				t.Fatalf("montage : étape %q jamais lancée (%v)", step, f.fake.Names())
			}
			check(t, f, err)
		})
	}
	t.Run("service refusé", func(t *testing.T) {
		f := setup(t, false)
		f.fake.Responses["systemctl enable --now"] = system.FakeResponse{Err: errors.New("failed")}
		cur, _ := site.Repo{DB: f.ops.DB}.PHPSettingsOf(ctx, f.site.ID)
		check(t, f, f.ops.UpdatePHPSettings(ctx, f.site, phpNext(*cur, "8.4")))
	})
}

// strictCancel : comme le vrai exécuteur, ne lance rien sous un contexte annulé.
type strictCancel struct{ cancelAfter }

func (r strictCancel) Run(c context.Context, cmd system.Cmd) (system.Result, error) {
	if err := c.Err(); err != nil {
		return system.Result{}, err
	}
	return r.cancelAfter.Run(c, cmd)
}

// ARC2-041 : la base refuse l'écriture après l'application du vhost. Le vhost d'avant est
// remis, le nouveau pool retiré, l'ancien gardé : disque et base disent la même chose.
func TestPHPVersionChangeRollsBackWhenDatabaseFails(t *testing.T) {
	f := setup(t, false)
	cur, _ := site.Repo{DB: f.ops.DB}.PHPSettingsOf(ctx, f.site.ID)
	f.fake.OnRun = func(c system.Cmd) {
		if c.Name == "systemctl reload nginx" && f.fake.OnRun != nil {
			f.fake.OnRun = nil
			if _, err := f.ops.DB.Exec(`ALTER TABLE php_settings RENAME TO php_settings_absent`); err != nil {
				t.Error(err)
			}
		}
	}
	if err := f.ops.UpdatePHPSettings(ctx, f.site, phpNext(*cur, "8.4")); err == nil {
		t.Fatal("erreur attendue")
	}
	names := strings.Join(f.fake.Names(), " | ")
	want := "écriture de www.example.com.conf | nginx -t | systemctl reload nginx | " + // nouveau vhost
		"écriture de www.example.com.conf | nginx -t | systemctl reload nginx | " + // vhost d'avant remis
		"systemctl disable --now | rm | unité w3panel-php-fpm@8.4-example.service" // nouveau pool retiré
	if !strings.HasSuffix(names, want) || strings.Contains(names, "8.3-www.example.com") {
		t.Fatalf("retour arrière :\n%s\nfin attendue :\n%s", names, want)
	}
	var restored string
	for _, c := range f.fake.Calls {
		if c.Name == "écriture de www.example.com.conf" {
			restored = string(c.Stdin)
		}
	}
	if !strings.Contains(restored, "fastcgi_pass unix:/run/php/w3panel-example-8.3.sock;") || strings.Contains(restored, "memory_limit=1G;") {
		t.Fatalf("vhost remis : socket et réglages d'avant attendus\n%s", restored)
	}
	var byAccount bool
	f.ops.DB.QueryRow(`SELECT fpm_by_account FROM site`).Scan(&byAccount)
	if byAccount || f.site.FPMByAccount {
		t.Fatal("nom du pool changé en base malgré l'échec : les deux écritures vont ensemble")
	}
}

func TestVarnishSettingsReadAsSiteUser(t *testing.T) {
	f := setup(t, true)
	f.fake.Responses["lecture des réglages Varnish"] = system.FakeResponse{Result: system.Result{Stdout: []byte(`{"enabled": true, "server": "127.0.0.1:6081"}`)}}
	vs, err := f.ops.VhostSite(ctx, f.site)
	if err != nil {
		t.Fatal(err)
	}
	if vs.Varnish == nil || !vs.Varnish.Enabled || vs.Varnish.Server != "127.0.0.1:6081" {
		t.Fatalf("réglages Varnish : %+v", vs.Varnish)
	}
	c := f.fake.Calls[0]
	if c.As != "example" || c.Program != system.ProgCat || c.Args[1] != "/home/example/.varnish-cache/settings.json" {
		t.Fatalf("lecture : %+v", c)
	}
	// Fichier illisible : ignoré, comme le PHP.
	f.fake.Responses["lecture des réglages Varnish"] = system.FakeResponse{Err: errors.New("absent")}
	vs, _ = f.ops.VhostSite(ctx, f.site)
	if vs.Varnish != nil {
		t.Fatal("réglages inventés")
	}
}

func TestNormalizeRootDirectory(t *testing.T) {
	for in, want := range map[string][2]string{
		"public/":            {"public", ""},
		"web/app":            {"web/app", ""},
		"/":                  {"", ""},
		"":                   {"", "This value should not be null."},
		"x; alias /etc/":     {"", "This value is not valid."},
		"../../etc":          {"", "This value is not valid."},
		"a/../b":             {"", "This value is not valid."},
		"public\ninclude /x": {"", "This value is not valid."},
	} {
		got, msg := NormalizeRootDirectory(in)
		if got != want[0] || msg != want[1] {
			t.Errorf("%q : %q %q", in, got, msg)
		}
	}
}

func TestNormalizeAdditionalConfiguration(t *testing.T) {
	if got := NormalizeAdditionalConfiguration("  date.timezone=\"UTC\"\n\n display_errors=off;  \n"); got != "date.timezone='UTC';\ndisplay_errors=off;" {
		t.Fatalf("%q", got)
	}
	if got := NormalizeAdditionalConfiguration(""); got != "" {
		t.Fatal(got)
	}
}

// TestVhostRollbackWhenReloadFails : nginx -t réussit mais le rechargement échoue : l'ancien
// vhost est remis, nginx rechargé à nouveau, le modèle n'est pas enregistré (rollback).
func TestVhostRollbackWhenReloadFails(t *testing.T) {
	f := setup(t, false)
	reloads := 0
	f.fake.Responses["systemctl reload nginx"] = system.FakeResponse{Err: &system.Error{Name: "systemctl reload nginx", Code: 1}}
	f.fake.OnRun = func(c system.Cmd) {
		if c.Name == "systemctl reload nginx" {
			if reloads++; reloads == 2 {
				delete(f.fake.Responses, "systemctl reload nginx") // le rechargement de l'ancien réussit
			}
		}
	}
	before := f.site.VhostTemplate
	if _, err := f.ops.UpdateVhostTemplate(ctx, f.site, "server { listen 80; }"); err == nil {
		t.Fatal("erreur attendue")
	}
	names := strings.Join(f.fake.Names(), " | ")
	want := "écriture de www.example.com.conf | nginx -t | systemctl reload nginx | " +
		"écriture de www.example.com.conf | systemctl reload nginx"
	if names != want || string(f.fake.Calls[3].Stdin) != "ancien vhost\n" {
		t.Fatalf("rollback :\n%s", names)
	}
	var stored string
	f.ops.DB.QueryRow(`SELECT vhost_template FROM site`).Scan(&stored)
	if stored != before {
		t.Fatal("modèle enregistré malgré l'échec")
	}
}

// TestVhostRollbackRemovesNewFile : sans ancien fichier, un vhost refusé par nginx -t est
// retiré (il casserait nginx au prochain rechargement).
func TestVhostRollbackRemovesNewFile(t *testing.T) {
	f := setup(t, false)
	os.Remove(f.ops.VhostFile(f.site.DomainName))
	f.fake.Responses["nginx -t"] = system.FakeResponse{Err: &system.Error{Name: "nginx -t", Code: 1, Stderr: "invalid"}}
	if _, err := f.ops.UpdateVhostTemplate(ctx, f.site, "server { bad }"); err == nil {
		t.Fatal("erreur attendue")
	}
	last := f.fake.Calls[len(f.fake.Calls)-1]
	if op, paths, ok := system.RootFile(last); !ok || op != "remove" || paths[0] != f.ops.VhostFile(f.site.DomainName) {
		t.Fatalf("fichier refusé laissé en place : %v", f.fake.Names())
	}
}

// AE-7, lot 3 : un vhost refusé par w3panel-root (contenu qui ferait agir root sur un
// fichier du système) revient à l'éditeur comme un vhost invalide, avec le motif et la ligne,
// pour l'administrateur aussi ; rien n'est écrit, ni nginx contrôlé ou rechargé, ni la base
// modifiée.
func TestVhostRefusedByRootHelper(t *testing.T) {
	f := setup(t, false)
	f.fake.Responses["écriture de www.example.com.conf"] = system.FakeResponse{Err: &system.Error{Name: "écriture de www.example.com.conf",
		Code: system.RootRefusedCode, Stderr: "w3panel-root : www.example.com.conf : refusé : vhost, ligne 2 : include n'accepte que fastcgi_params"}}
	before := f.site.VhostTemplate
	_, err := f.ops.UpdateVhostTemplate(ctx, f.site, "server {\n  include /etc/shadow;\n}")
	if !errors.Is(err, ErrInvalidVhost) || !strings.Contains(err.Error(), "vhost, ligne 2 : include") || strings.Contains(err.Error(), "w3panel-root :") {
		t.Fatalf("erreur : %v", err)
	}
	if names := strings.Join(f.fake.Names(), " | "); names != "écriture de www.example.com.conf" {
		t.Fatalf("commandes après le refus : %s", names)
	}
	var stored string
	f.ops.DB.QueryRow(`SELECT vhost_template FROM site`).Scan(&stored)
	if stored != before {
		t.Fatal("modèle enregistré malgré le refus")
	}
	// Une autre panne de l'écriture (disque plein) n'est pas un vhost invalide.
	f.fake.Calls = nil
	f.fake.Responses["écriture de www.example.com.conf"] = system.FakeResponse{Err: &system.Error{Name: "écriture de www.example.com.conf", Code: 1, Stderr: "no space left on device"}}
	if _, err := f.ops.UpdateVhostTemplate(ctx, f.site, "server { listen 80; }"); err == nil || errors.Is(err, ErrInvalidVhost) {
		t.Fatalf("panne d'écriture prise pour un vhost invalide : %v", err)
	}
}

// TestVhostRollbackWhenDatabaseFails : vhost appliqué mais enregistrement en base en échec :
// l'ancien vhost est remis en service (fichier et base ne divergent pas).
func TestVhostRollbackWhenDatabaseFails(t *testing.T) {
	f := setup(t, false)
	f.fake.OnRun = func(c system.Cmd) {
		if c.Name == "systemctl reload nginx" {
			f.ops.DB.Exec(`DROP TRIGGER IF EXISTS w3panel_test_block`)
			f.ops.DB.Exec(`CREATE TRIGGER w3panel_test_block BEFORE UPDATE ON site BEGIN SELECT RAISE(ABORT, 'base indisponible'); END`)
		}
	}
	if _, err := f.ops.UpdateVhostTemplate(ctx, f.site, "server { listen 80; }"); err == nil || !strings.Contains(err.Error(), "base indisponible") {
		t.Fatalf("erreur attendue : %v", err)
	}
	calls := f.fake.Calls
	if len(calls) != 6 || !strings.HasPrefix(calls[3].Name, "écriture de") || string(calls[3].Stdin) == string(calls[0].Stdin) ||
		!strings.Contains(string(calls[0].Stdin), "listen 80;") || calls[5].Name != "systemctl reload nginx" {
		t.Fatalf("ancien vhost non remis : %v", f.fake.Names())
	}
	f.ops.DB.Exec(`DROP TRIGGER w3panel_test_block`)
	var stored string
	f.ops.DB.QueryRow(`SELECT vhost_template FROM site`).Scan(&stored)
	if stored == "server { listen 80; }" {
		t.Fatal("modèle enregistré malgré l'échec")
	}
}

// AM-22 : la séquence « écrire le vhost, nginx -t, recharger » attend le verrou commun de la
// configuration de nginx : tant qu'une autre opération le tient, rien n'est écrit ; libéré, la
// modification se fait.
func TestApplyVhostWaitsForNginxLock(t *testing.T) {
	f := setup(t, false)
	lock := filepath.Join(t.TempDir(), "nginx.lock")
	os.WriteFile(lock, nil, 0o660)
	old := system.NginxLockFile
	system.NginxLockFile = lock
	defer func() { system.NginxLockFile = old }()
	unlock, err := system.LockFile(ctx, lock, false, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- f.ops.UpdateRootDirectory(ctx, f.site, "public") }()
	select {
	case err := <-done:
		t.Fatalf("modification faite pendant que le verrou était tenu : %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if n := len(f.fake.Snapshot()); n != 0 {
		t.Fatalf("%d commande(s) lancée(s) sous le verrou d'un autre", n)
	}
	unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("modification jamais faite après la libération du verrou")
	}
	if n := len(f.fake.Snapshot()); n == 0 {
		t.Fatal("aucune commande après la libération du verrou")
	}
}

// G-268 : limites d'un site. Défaut sans ligne ; changées : enregistrées, pool réécrit avec des
// processus proportionnés (2048 Mio, memory_limit 512M : 8), limites posées sur le service
// PHP-FPM du site et sur sa tranche utilisateur ; hors bornes : refus, rien de lancé.
func TestSetSiteLimits(t *testing.T) {
	f := setup(t, false)
	if l, err := f.ops.SiteLimits(ctx, f.site.ID); err != nil || l != DefaultSiteLimits {
		t.Fatalf("défaut : %+v %v", l, err)
	}
	if err := f.ops.SetSiteLimits(ctx, f.site, Limits{MemoryMiB: 2048, CPUPercent: 200, Tasks: 400}); err != nil {
		t.Fatal(err)
	}
	if l, _ := f.ops.SiteLimits(ctx, f.site.ID); l != (Limits{MemoryMiB: 2048, CPUPercent: 200, Tasks: 400}) {
		t.Fatalf("enregistrées : %+v", l)
	}
	w, ok := system.Written(f.fake.Calls, f.ops.PoolPath("8.3", "www.example.com"))
	if !ok || !strings.Contains(string(w.Content), "\npm.max_children = 8\n") {
		t.Fatalf("pool : %q", w.Content)
	}
	var got []string
	for _, c := range f.fake.Calls {
		got = append(got, strings.Join(c.Args, " "))
	}
	all := strings.Join(got, "\n")
	for _, want := range []string{"service limits w3panel-php-fpm@8.3-www.example.com.service 2048 200 400", "account site-limits example 2048 200 400"} {
		if !strings.Contains(all, want) {
			t.Errorf("absent : %s\n%s", want, all)
		}
	}
	f.fake.Calls = nil
	if err := f.ops.SetSiteLimits(ctx, f.site, Limits{MemoryMiB: 64, CPUPercent: 100, Tasks: 200}); !errors.Is(err, ErrLimits) || len(f.fake.Calls) != 0 {
		t.Fatalf("hors bornes : %v %v", err, f.fake.Names())
	}
}

// G-280 (LP-AUDIT-169) : pool refusé au rechargement (php-fpm -t dans ExecReload) : l'ancien pool
// est remis sur le disque, l'erreur est rendue.
func TestCreatePoolRollback(t *testing.T) {
	f := setup(t, false)
	path := f.ops.PoolPath("8.3", "www.example.com")
	os.WriteFile(path, []byte("ancien pool\n"), 0o644)
	f.fake.Responses["systemctl reload w3panel-php-fpm@8.3-www.example.com.service"] = system.FakeResponse{Err: errors.New("php-fpm -t refusé")}
	err := f.ops.CreatePool(ctx, f.site, "8.3", phpfpm.Limits{})
	if err == nil || !strings.Contains(err.Error(), "ancien pool remis") {
		t.Fatalf("erreur : %v", err)
	}
	var writes []string
	for _, c := range f.fake.Calls {
		if c.Name == "écriture de www.example.com.conf" {
			writes = append(writes, string(c.Stdin))
		}
	}
	if len(writes) != 2 || writes[1] != "ancien pool\n" || !strings.Contains(writes[0], "[www.example.com]") {
		t.Fatalf("écritures : %q", writes)
	}
	// Pas d'ancien pool (site neuf) : rien à remettre.
	os.Remove(path)
	f.fake.Calls = nil
	if err := f.ops.CreatePool(ctx, f.site, "8.3", phpfpm.Limits{}); err == nil || strings.Contains(err.Error(), "ancien pool remis") {
		t.Fatalf("site neuf : %v", err)
	}
}

// G-286 : limites par défaut lues dans config ; valeur illisible ou hors bornes : celle de
// l'installation.
func TestDefaultLimitsConfig(t *testing.T) {
	f := setup(t, false)
	if l, _ := f.ops.DefaultLimits(ctx); l != DefaultSiteLimits {
		t.Fatalf("installation : %+v", l)
	}
	f.ops.DB.Exec(`INSERT INTO config ("key", value) VALUES (?, '2048'), (?, 'x'), (?, '10')`, ConfigDefaultMemory, ConfigDefaultCPU, ConfigDefaultTasks)
	if l, _ := f.ops.DefaultLimits(ctx); l != (Limits{MemoryMiB: 2048, CPUPercent: DefaultSiteLimits.CPUPercent, Tasks: DefaultSiteLimits.Tasks}) {
		t.Fatalf("config : %+v", l)
	}
	if _, err := f.ops.SetDefaultLimits(ctx, Limits{MemoryMiB: 64, CPUPercent: 100, Tasks: 200}); err != ErrLimits {
		t.Fatalf("hors bornes : %v", err)
	}
}

// G-344 : VhostSite charge les domaines associés (servis directement ou redirigés), et le vhost
// écrit les sert après le domaine principal.
func TestVhostSiteAliases(t *testing.T) {
	f := setup(t, false)
	for _, a := range []struct {
		name     string
		redirect bool
	}{{"shop.example.net", false}, {"example.org", true}, {"blog.example.net", false}} {
		if _, err := f.ops.DB.Exec(`INSERT INTO w3panel_site_domain (site_id, name, redirect, created_at) VALUES (?, ?, ?, '2026-12-02 00:00:00')`, f.site.ID, a.name, a.redirect); err != nil {
			t.Fatal(err)
		}
	}
	vs, err := f.ops.VhostSite(ctx, f.site)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(vs.Aliases, " ") != "blog.example.net shop.example.net" || strings.Join(vs.RedirectAliases, " ") != "example.org" {
		t.Fatalf("alias %v, redirigés %v", vs.Aliases, vs.RedirectAliases)
	}
	if err := f.ops.UpdateRootDirectory(ctx, f.site, "public"); err != nil {
		t.Fatal(err)
	}
	if written := string(f.fake.Calls[0].Stdin); !strings.Contains(written, "server_name www.example.com blog.example.net shop.example.net;") {
		t.Errorf("vhost écrit sans les domaines associés :\n%s", written)
	}
}

// SEC-07 (audit du 3 déc. 2026) : vhost et pool de chaque site passés à « w3panel-root file
// perm » (0640 root:wpanel) ; fichier absent sauté (ici le vhost du panneau et le pool d'un site
// sans fichier).
func TestApplyConfigModes(t *testing.T) {
	f := setup(t, false)
	pool := f.ops.PoolPath("8.3", "www.example.com")
	os.WriteFile(pool, []byte("pool\n"), 0o644)
	done, err := f.ops.ApplyConfigModes(ctx)
	vhost := f.ops.VhostFile("www.example.com")
	if err != nil || strings.Join(done, ",") != vhost+","+pool {
		t.Fatalf("%v %v", done, err)
	}
	var got []string
	for _, c := range f.fake.Calls {
		got = append(got, strings.Join(c.Args, " "))
	}
	if strings.Join(got, "|") != "file perm "+vhost+"|file perm "+pool {
		t.Fatalf("appels : %v", got)
	}
}

// G-480 : le vhost d'un reverse proxy tenu par un module (site coché pour « advproxy ») ne se
// modifie plus à la main et son adresse ne se règle plus : refus avant toute commande, base
// inchangée. Le même site, rendu au cœur, se règle de nouveau.
func TestHeldVhostIsNotEditedByHand(t *testing.T) {
	f := setup(t, false)
	const held = "# tenu\nserver {\n  {{server_name}}\n  location / { proxy_pass http://192.0.2.10:8080; }\n}\n"
	if _, err := f.ops.DB.Exec(`UPDATE site SET type = 'reverse-proxy', reverse_proxy_url = 'http://192.0.2.10:8080', vhost_template = ? WHERE id = ?`, held, f.site.ID); err != nil {
		t.Fatal(err)
	}
	f.site, _ = site.Repo{DB: f.ops.DB}.ByID(ctx, f.site.ID)
	if _, err := f.ops.DB.Exec(`INSERT INTO w3panel_site_proxy (site_id, document, created_at, updated_at) VALUES (?, '{}', '2027-01-01 00:00:00', '2027-01-01 00:00:00')`, f.site.ID); err != nil {
		t.Fatal(err)
	}
	var rej ErrVhostRejected
	if _, err := f.ops.UpdateVhostTemplate(ctx, f.site, "server { listen 80; }"); !errors.As(err, &rej) || rej.Reason != MsgVhostManaged {
		t.Fatalf("éditeur de vhost sur un vhost tenu : %v", err)
	}
	if err := f.ops.UpdateReverseProxyURL(ctx, f.site, "http://192.0.2.77:9000"); !errors.Is(err, ErrProxyManaged) {
		t.Fatalf("adresse d'un vhost tenu : %v", err)
	}
	if len(f.fake.Calls) != 0 {
		t.Fatalf("commandes lancées : %v", f.fake.Names())
	}
	var tplNow, urlNow string
	f.ops.DB.QueryRow(`SELECT vhost_template, reverse_proxy_url FROM site WHERE id = ?`, f.site.ID).Scan(&tplNow, &urlNow)
	if tplNow != held || urlNow != "http://192.0.2.10:8080" {
		t.Fatalf("base modifiée : %q %q", tplNow, urlNow)
	}
	// La case d'un module ne tient pas le vhost : seule la configuration enregistrée compte.
	if _, err := f.ops.DB.Exec(`DELETE FROM w3panel_site_proxy WHERE site_id = ?`, f.site.ID); err != nil {
		t.Fatal(err)
	}
	if err := module.SetSiteAllowed(ctx, f.ops.DB, "advproxy", f.site.ID, true, f.ops.Now()); err != nil {
		t.Fatal(err)
	}
	if err := f.ops.UpdateReverseProxyURL(ctx, f.site, "http://192.0.2.77:9000"); err != nil {
		t.Fatalf("adresse d'un site rendu : %v", err)
	}
	if _, err := f.ops.UpdateVhostTemplate(ctx, f.site, "server { listen 80; }"); err != nil {
		t.Fatalf("éditeur de vhost d'un site rendu : %v", err)
	}
}
