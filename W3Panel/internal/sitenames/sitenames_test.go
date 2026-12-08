package sitenames

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/site"
	"w3panel/internal/siteops"
	"w3panel/internal/sitesecurity"
	"w3panel/internal/store"
	"w3panel/internal/system"
	"w3panel/internal/waf"
)

var ctx = context.Background()

const tpl = "server {\n  listen 443 ssl;\n  {{ssl_certificate_key}}\n  {{ssl_certificate}}\n  server_name www.example.com;\n  {{root}}\n}\n"

type fixture struct {
	m    *Migrator
	fake *system.Fake
	site *site.Site
	dir  string
}

// setup : site d'avant G-358 (fichiers au nom du domaine), certificat enregistré, vhost en place.
func setup(t *testing.T, template string) fixture {
	t.Helper()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	res, _ := db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'static', 'www.example.com', 'www.example.com', 'example', 0, ?, 0, 0)`, template)
	id, _ := res.LastInsertId()
	res, _ = db.Exec(`INSERT INTO certificate (site_id, uid, created_at, updated_at, expires_at, default_certificate, type, csr, private_key, certificate)
		VALUES (?, 'u1', '2024-01-01 00:00:00', '2024-01-01 00:00:00', '2030-01-01 00:00:00', 1, '1', '', 'CLE', 'CERT')`, id)
	cid, _ := res.LastInsertId()
	db.Exec(`UPDATE site SET certificate_id = ? WHERE id = ?`, cid, id)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "www.example.com.conf"), []byte("ancien vhost\n"), 0o644)
	fake := &system.Fake{Responses: map[string]system.FakeResponse{}}
	ops := &siteops.Ops{DB: db, Run: fake, VhostDir: dir, PHPRoot: t.TempDir(), FPMDir: t.TempDir(), Now: time.Now}
	s, _ := site.Repo{DB: db}.ByDomain(ctx, "www.example.com")
	return fixture{m: &Migrator{Ops: ops, WAF: &waf.Service{DB: db, Run: fake, Ops: ops, Now: time.Now}, Security: &sitesecurity.Service{Ops: ops, Now: time.Now}},
		fake: fake, site: s, dir: dir}
}

func flag(t *testing.T, f fixture) bool {
	var on bool
	f.m.Ops.DB.QueryRow(`SELECT names_by_account FROM site`).Scan(&on)
	return on
}

// G-359 : un site d'avant G-358 passe sous le nom de son compte : certificat copié avant le
// vhost qui le cite, vhost écrit sous le nouveau nom et l'ancien retiré dans la même étape
// (nginx -t, rechargement), site marqué, anciens fichiers retirés ; une seconde passe ne fait
// rien.
func TestMigrate(t *testing.T) {
	f := setup(t, tpl)
	if err := f.m.Migrate(ctx, f.site); err != nil {
		t.Fatal(err)
	}
	names := strings.Join(f.fake.Names(), " | ")
	at := func(op, path string) int {
		for i, c := range f.fake.Calls {
			if o, paths, ok := system.RootFile(c); ok && o == op && paths[0] == path {
				return i
			}
		}
		return -1
	}
	test := -1
	for i, n := range f.fake.Names() {
		if n == "nginx -t" {
			test = i
		}
	}
	crt := at("write", "/etc/nginx/ssl-certificates/example.crt")
	vh := at("write", filepath.Join(f.dir, "example.conf"))
	rmOld := at("remove", filepath.Join(f.dir, "www.example.com.conf"))
	if crt < 0 || vh < crt || rmOld < vh || test < rmOld || !strings.Contains(names, "systemctl reload nginx") {
		t.Fatalf("ordre (%d %d %d %d) : %s", crt, vh, rmOld, test, names)
	}
	w, ok := system.Written(f.fake.Calls, filepath.Join(f.dir, "example.conf"))
	if !ok || !strings.Contains(string(w.Content), "ssl_certificate /etc/nginx/ssl-certificates/example.crt;") || !strings.Contains(string(w.Content), "server_name www.example.com;") {
		t.Fatalf("vhost : %q", w.Content)
	}
	for _, old := range []string{"/etc/nginx/ssl-certificates/www.example.com.crt", "/etc/nginx/ssl-certificates/www.example.com.key", "/etc/nginx/basic-auth/www.example.com"} {
		found := false
		for _, c := range f.fake.Calls {
			if op, paths, ok := system.RootFile(c); ok && op == "remove" && paths[0] == old {
				found = true
			}
		}
		if !found {
			t.Errorf("%s non retiré", old)
		}
	}
	if !flag(t, f) || !f.site.NamesByAccount || f.site.FileKey() != "example" {
		t.Fatal("site non marqué")
	}
	f.fake.Calls = nil
	if err := f.m.Migrate(ctx, f.site); err != nil || len(f.fake.Calls) != 0 {
		t.Fatalf("seconde passe : %v %v", err, f.fake.Names())
	}
	if pending, err := f.m.Pending(ctx); err != nil || len(pending) != 0 {
		t.Fatalf("sites restants : %v %v", pending, err)
	}
}

// G-359 : vhost refusé par nginx -t : ancien vhost remis, nouveau retiré, site non marqué
// (il sert comme avant ; migration relancée à la mise à jour suivante).
func TestMigrateRollsBack(t *testing.T) {
	f := setup(t, tpl)
	f.fake.Responses["nginx -t"] = system.FakeResponse{Err: errors.New("emerg")}
	if err := f.m.Migrate(ctx, f.site); err == nil {
		t.Fatal("erreur attendue")
	}
	if flag(t, f) || f.site.NamesByAccount {
		t.Fatal("site marqué malgré l'échec")
	}
	restored := false
	removedNew := false
	for _, c := range f.fake.Calls {
		op, paths, ok := system.RootFile(c)
		if ok && op == "write" && paths[0] == filepath.Join(f.dir, "www.example.com.conf") && string(c.Stdin) == "ancien vhost\n" {
			restored = true
		}
		if ok && op == "remove" && paths[0] == filepath.Join(f.dir, "example.conf") {
			removedNew = true
		}
	}
	if !restored || !removedNew {
		t.Fatalf("retour arrière : ancien remis %v, nouveau retiré %v : %v", restored, removedNew, f.fake.Names())
	}
}

// G-359 : vhost enregistré qui cite un ancien nom en dur : refus avant toute commande.
func TestMigrateRefusesManualVhost(t *testing.T) {
	f := setup(t, strings.Replace(tpl, "{{ssl_certificate}}", "ssl_certificate /etc/nginx/ssl-certificates/www.example.com.crt;", 1))
	var manual *ManualVhostError
	if err := f.m.Migrate(ctx, f.site); !errors.As(err, &manual) || len(f.fake.Calls) != 0 || flag(t, f) {
		t.Fatalf("%v %v", err, f.fake.Names())
	}
	if err := Check(f.site); !errors.As(err, &manual) || !strings.Contains(manual.Found, "www.example.com") {
		t.Fatalf("Check : %v", err)
	}
}

// G-359 : site au pare-feu applicatif actif : son fichier est réécrit sous le nom du compte, et
// le script du pare-feu (sync) ne tourne jamais pendant que la migration tient le verrou de
// nginx (il le prend lui-même : vu sur adebian, il attendait jusqu'à son délai).
func TestMigrateWAFOutsideNginxLock(t *testing.T) {
	f := setup(t, strings.Replace(tpl, "  {{root}}\n", "  {{root}}\n{{settings}}\n", 1))
	lock := filepath.Join(t.TempDir(), "nginx.lock")
	os.WriteFile(lock, nil, 0o644)
	old := system.NginxLockFile
	system.NginxLockFile = lock
	t.Cleanup(func() { system.NginxLockFile = old })
	f.m.Ops.DB.Exec(`INSERT INTO w3panel_site_waf (site_id, created_at, updated_at, mode, profile) VALUES (?, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'detection', 'none')`, f.site.ID)
	f.fake.Responses["pare-feu applicatif : status"] = system.FakeResponse{Result: system.Result{Stdout: []byte("loaded nginx=1.26.3 modsecurity=3.0.14 crs=4.30.0\n")}}
	syncs, blocked := 0, 0
	f.fake.OnRun = func(c system.Cmd) {
		if c.Name != "pare-feu applicatif : sync" {
			return
		}
		syncs++
		unlock, err := system.LockFile(ctx, lock, false, 0)
		if err != nil {
			blocked++
			return
		}
		unlock()
	}
	if err := f.m.Migrate(ctx, f.site); err != nil {
		t.Fatal(err)
	}
	if syncs == 0 || blocked != 0 {
		t.Fatalf("sync lancé %d fois, %d fois sous le verrou de nginx", syncs, blocked)
	}
	if _, ok := system.Written(f.fake.Calls, system.WAFSiteFile("example")); !ok {
		t.Fatal("fichier du pare-feu non écrit sous le nom du compte")
	}
	// Journal d'audit renommé avant que le pare-feu ne soit écrit sous le nouveau nom (sa
	// synchronisation créerait sinon le journal vide qui bloque le renommage, vu sur aubuntu).
	mv, wr := -1, -1
	for i, c := range f.fake.Calls {
		op, paths, ok := system.RootFile(c)
		if ok && op == "rename" && paths[0] == system.WAFAuditLog("www.example.com") && mv < 0 {
			mv = i
		}
		if ok && op == "write" && paths[0] == system.WAFSiteFile("example") && wr < 0 {
			wr = i
		}
	}
	if mv < 0 || wr < mv {
		t.Fatalf("renommage du journal (%d) avant l'écriture du pare-feu (%d) attendu : %v", mv, wr, f.fake.Names())
	}
	w, _ := system.Written(f.fake.Calls, filepath.Join(f.dir, "example.conf"))
	if !strings.Contains(string(w.Content), "include /etc/nginx/modsecurity/active/example.conf;") {
		t.Fatalf("vhost : %s", w.Content)
	}
}
