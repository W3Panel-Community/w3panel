package siteops

import (
	"errors"
	"os"
	"strings"
	"testing"

	"w3panel/internal/phpfpm"
	"w3panel/internal/site"
	"w3panel/internal/system"
)

// G-268 : à la mise à jour, pool resté à l'ancien emplacement (pool.d de la distribution) :
// écrit dans le dossier des sites, retiré de la distribution, qui est rechargée avant le
// démarrage du service du site (même socket), limites posées ; pool déjà à jour : service
// assuré et limites reposées, sans rechargement ; pool absent : signalé ; pool orphelin du
// dossier des sites : service arrêté, pool retiré ; un pool écrit à la main reste ; limites de
// la tranche utilisateur de chaque site. Relancé : plus aucune écriture.
func TestSyncPools(t *testing.T) {
	f := setup(t, false)
	for _, q := range []string{
		`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01', '2024-01-01', 'php', 'ok.test', '', 'oksite', 0, 'x', 0, 0), ('2024-01-01', '2024-01-01', 'php', 'gone.test', '', 'gone', 0, 'x', 0, 0)`,
		`INSERT INTO php_settings (site_id, created_at, updated_at, php_version, pool_port, memory_limit, max_execution_time, max_input_time, max_input_vars, post_max_size, upload_max_file_size)
		SELECT id, '2024-01-01', '2024-01-01', CASE domain_name WHEN 'ok.test' THEN '8.3' ELSE '8.4' END, 1, '512M', '60', '60', '10000', '64M', '64M' FROM site WHERE domain_name IN ('ok.test', 'gone.test')`,
	} {
		if _, err := f.ops.DB.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	legacy := phpfpm.LegacyPoolFile(f.ops.PHPRoot, "8.3", "www.example.com")
	os.WriteFile(legacy, []byte("[www.example.com]\nlisten = /run/php/w3panel-example-8.3.sock\npm.max_children = 250\n"), 0o644)
	good := phpfpm.Build(phpfpm.Pool{Name: "ok.test", Socket: phpfpm.SocketPath("oksite", "8.3"), User: "oksite", Group: "oksite", WebUser: system.WebServerUser,
		Limits: phpfpm.Limits{MemoryLimit: "512M", MaxExecutionTime: "60", MaxInputTime: "60", MaxInputVars: "10000", MaxChildren: "4"}}) + "\n"
	os.WriteFile(f.ops.PoolPath("8.3", "ok.test"), []byte(good), 0o644)
	os.WriteFile(f.ops.PoolPath("8.4", "main.test"), []byte("[main.test]\nlisten = /run/php/autre.sock\nuser = autre\n"), 0o644)
	res, err := f.ops.SyncPools(ctx)
	if err != nil || strings.Join(res.Migrated, ",") != "www.example.com" || len(res.Rewritten) != 0 || strings.Join(res.Missing, ",") != "gone.test" ||
		strings.Join(res.Reloaded, ",") != "8.3" || strings.Join(res.Removed, ",") != "other.test (PHP 8.4)" {
		t.Fatalf("%+v %v", res, err)
	}
	var seq []string
	for _, c := range f.fake.Calls {
		seq = append(seq, strings.Join(c.Args, " "))
	}
	got := strings.Join(seq, "\n")
	for _, want := range []string{
		// ok.test : à jour, unité propre au site assurée (todo_sites-autonomes.md), service assuré
		// et limites, sans écriture du pool ni rechargement.
		"unit write w3panel-php-fpm@8.3-ok.test.service\nservice enable-now w3panel-php-fpm@8.3-ok.test.service\nservice limits w3panel-php-fpm@8.3-ok.test.service 1024 100 200",
		// www.example.com : écrit au nouvel emplacement, ancien retiré, distribution rechargée, puis service.
		"file write " + f.ops.PoolPath("8.3", "www.example.com") + "\nfile remove " + legacy + "\nservice reload php8.3-fpm\nunit write w3panel-php-fpm@8.3-www.example.com.service\nservice enable-now w3panel-php-fpm@8.3-www.example.com.service\nservice reload w3panel-php-fpm@8.3-www.example.com.service",
		// orphelin du dossier des sites : service, pool, puis unité propre au site.
		"service disable-now w3panel-php-fpm@8.4-other.test.service\nfile remove " + f.ops.PoolPath("8.4", "other.test") + "\nunit remove w3panel-php-fpm@8.4-other.test.service",
		// tranches utilisateur.
		"account site-limits example 1024 100 200", "account site-limits oksite 1024 100 200",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("absent :\n%s\n--- commandes :\n%s", want, got)
		}
	}
	if strings.Contains(got, "main.test") {
		t.Fatal("pool écrit à la main touché")
	}
	// Relance (le faux exécuteur n'écrit rien : état posé à la main) : plus aucune écriture.
	var written string
	for _, c := range f.fake.Calls {
		if op, paths, ok := system.RootFile(c); ok && op == "write" && paths[0] == f.ops.PoolPath("8.3", "www.example.com") {
			written = string(c.Stdin)
		}
	}
	os.Remove(legacy)
	os.Remove(f.ops.PoolPath("8.4", "other.test"))
	os.WriteFile(f.ops.PoolPath("8.3", "www.example.com"), []byte(written), 0o644)
	f.fake.Calls = nil
	if res, err := f.ops.SyncPools(ctx); err != nil || len(res.Rewritten)+len(res.Migrated)+len(res.Removed) != 0 {
		t.Fatalf("relancé : %+v %v", res, err)
	}
	for _, c := range f.fake.Calls {
		if op, _, ok := system.RootFile(c); ok && op != "mkdir" {
			t.Fatalf("écriture à la relance : %v", c.Args)
		}
	}
}

// Réglages PHP du site repris dans le pool (demande du 22 nov. 2026) : un changement de
// memory_limit… sans changement de version réécrit le pool (même version) puis le vhost ; si le
// vhost est refusé, l'ancien pool est remis ; un changement d'autre réglage ne touche pas le pool.
func TestPHPLimitsRewritePool(t *testing.T) {
	f := setup(t, false)
	cur, _ := site.Repo{DB: f.ops.DB}.PHPSettingsOf(ctx, f.site.ID)
	next := *cur
	next.MemoryLimit, next.MaxInputVars = "1G", "20000"
	if err := f.ops.UpdatePHPSettings(ctx, f.site, *cur, next); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.fake.Names(), " | "); got != "mkdir | écriture de www.example.com.conf | unité w3panel-php-fpm@8.3-www.example.com.service | systemctl enable --now | systemctl reload w3panel-php-fpm@8.3-www.example.com.service | limites de w3panel-php-fpm@8.3-www.example.com.service | écriture de www.example.com.conf | nginx -t | systemctl reload nginx" {
		t.Fatalf("commandes : %s", got)
	}
	pool := string(f.fake.Calls[1].Stdin)
	if !strings.Contains(pool, "php_admin_value[memory_limit] = 1G\n") || !strings.Contains(pool, "php_admin_value[max_input_vars] = 20000\n") || !strings.Contains(pool, "listen = /run/php/w3panel-example-8.3.sock\n") {
		t.Fatalf("pool :\n%s", pool)
	}
	// Seul post_max_size change : pool intouché.
	f.fake.Calls = nil
	cur, _ = site.Repo{DB: f.ops.DB}.PHPSettingsOf(ctx, f.site.ID)
	other := *cur
	other.PostMaxSize = "128M"
	if err := f.ops.UpdatePHPSettings(ctx, f.site, *cur, other); err != nil || strings.Contains(strings.Join(f.fake.Names(), "|"), "w3panel-php-fpm@") {
		t.Fatalf("pool réécrit sans raison : %v %v", err, f.fake.Names())
	}
	// Vhost refusé : ancien pool remis (memory_limit d'avant), base inchangée.
	f.fake.Calls = nil
	f.fake.Responses["nginx -t"] = system.FakeResponse{Err: errors.New("emerg")}
	cur, _ = site.Repo{DB: f.ops.DB}.PHPSettingsOf(ctx, f.site.ID)
	next = *cur
	next.MemoryLimit = "2G"
	if err := f.ops.UpdatePHPSettings(ctx, f.site, *cur, next); err == nil {
		t.Fatal("vhost refusé accepté")
	}
	var restored string
	for _, c := range f.fake.Snapshot() {
		if strings.Contains(string(c.Stdin), "[www.example.com]") {
			restored = string(c.Stdin)
		}
	}
	if !strings.Contains(restored, "php_admin_value[memory_limit] = 1G\n") {
		t.Fatalf("ancien pool non remis :\n%s\n%v", restored, f.fake.Names())
	}
	var ml string
	f.ops.DB.QueryRow(`SELECT memory_limit FROM php_settings`).Scan(&ml)
	if ml != "1G" {
		t.Fatalf("base : %s", ml)
	}
}
