package pagecache

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"w3panel/internal/psl"
	"w3panel/internal/site"
	"w3panel/internal/siteops"
	"w3panel/internal/store"
	"w3panel/internal/system"
	"w3panel/internal/validate"
	"w3panel/internal/vhost"
	"w3panel/internal/vhosttpl"
)

var ctx = context.Background()

type fixture struct {
	svc  *Service
	fake *system.Fake
	site *site.Site
	db   *store.DB
}

// setup : site WordPress www.example.com, modèle livré enregistré à la création, réglages du
// cache tirés du modèle (coupé).
func setup(t *testing.T) fixture {
	t.Helper()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	store.Migrate(ctx, db, time.Now())
	res := filepath.Join("..", "..", "resources")
	tpls, err := vhosttpl.Read(filepath.Join(res, "vhost-templates"))
	if err != nil {
		t.Fatal(err)
	}
	var wp vhosttpl.Template
	for _, tp := range tpls {
		if tp.Name == "WordPress" {
			wp = tp
		}
	}
	parts, _ := psl.Resolve("www.example.com")
	text := vhost.RenderNames(wp.Template, &vhost.Site{Type: vhost.TypePHP, DomainName: "www.example.com", RegistrableDomain: parts.RegistrableDomain, Subdomain: parts.Subdomain})
	r, err := db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, application, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2026-01-01 00:00:00', '2026-01-01 00:00:00', 'php', 'www.example.com', 'www.example.com', 'example', 0, ?, 'WordPress', 0, 1)`, text)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := r.LastInsertId()
	db.Exec(`INSERT INTO php_settings (site_id, created_at, updated_at, php_version, pool_port, memory_limit, max_execution_time, max_input_time, max_input_vars, post_max_size, upload_max_file_size, additional_configuration)
		VALUES (?, '2026-01-01 00:00:00', '2026-01-01 00:00:00', '8.3', 0, '512M', '60', '60', '10000', '64M', '64M', '')`, id)
	set, err := FromTemplate(wp.VarnishSettings)
	if err != nil {
		t.Fatal(err)
	}
	if err := Insert(ctx, db, id, set, time.Now()); err != nil {
		t.Fatal(err)
	}
	vhostDir := t.TempDir()
	os.WriteFile(filepath.Join(vhostDir, "www.example.com.conf"), []byte("ancien vhost\n"), 0o644)
	fake := &system.Fake{Responses: map[string]system.FakeResponse{}}
	ops := &siteops.Ops{DB: db, Run: fake, VhostDir: vhostDir, PHPRoot: t.TempDir(), FPMDir: t.TempDir(), Now: func() time.Time { return time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC) }}
	s, _ := site.Repo{DB: db}.ByDomain(ctx, "www.example.com")
	return fixture{svc: &Service{Ops: ops, ResourcesDir: res}, fake: fake, site: s, db: db}
}

func (f fixture) settings(t *testing.T) *Settings {
	t.Helper()
	st, err := f.svc.Get(ctx, f.site.ID)
	if err != nil || st == nil {
		t.Fatalf("réglages : %v %v", st, err)
	}
	return st
}

// index : rang du premier appel nommé name (ou dont les arguments contiennent arg), -1 sinon.
func index(calls []system.Cmd, match func(system.Cmd) bool) int {
	for i, c := range calls {
		if match(c) {
			return i
		}
	}
	return -1
}

func zonesCall(c system.Cmd) bool { return c.Name == "zones du cache de pages" }

func vhostWrite(f fixture) func(system.Cmd) bool {
	file := f.svc.Ops.VhostFile("www.example.com")
	return func(c system.Cmd) bool { return strings.Contains(strings.Join(c.Args, " "), file) }
}

func lastZones(t *testing.T, calls []system.Cmd) string {
	t.Helper()
	for i := len(calls) - 1; i >= 0; i-- {
		if zonesCall(calls[i]) {
			return string(calls[i].Stdin)
		}
	}
	t.Fatal("zones non écrites")
	return ""
}

// Réglages tirés du modèle WordPress : contrôleur, durée et exclusions, cache coupé, jeton neuf.
func TestFromTemplate(t *testing.T) {
	f := setup(t)
	st := f.settings(t)
	if st.Controller != "wordpress" || st.Enabled || st.Lifetime != 604800 || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(st.Token) ||
		len(st.Excludes) == 0 || st.Excludes[0] != "^/wp-admin/" || strings.Join(st.ExcludedParams, ",") != "__SID,noCache" || st.SizeMiB != 0 {
		t.Errorf("réglages : %+v", st)
	}
	for _, meta := range []string{`{"controller":"../x"}`, `{"controller":""}`, `pas du json`} {
		if _, err := FromTemplate(meta); err == nil {
			t.Errorf("%s accepté", meta)
		}
	}
}

// Activation : réglages du contrôleur écrits sous l'identité du site, zone écrite avant le vhost
// qui s'en sert, vhost avec les directives du cache et le contrôleur chargé.
func TestSaveEnable(t *testing.T) {
	f := setup(t)
	token := f.settings(t).Token
	st, v, err := f.svc.Save(ctx, f.site, Input{Enabled: true, CacheLifetime: "3600", ExcludedParams: "a, b", Excludes: "^/x/\n/y/"})
	if err != nil || len(v) > 0 || !st.Enabled {
		t.Fatalf("activation : %+v %v %v", st, v, err)
	}
	got := f.settings(t)
	if !got.Enabled || got.Lifetime != 3600 || got.Token != token || strings.Join(got.ExcludedParams, ",") != "a,b" || strings.Join(got.Excludes, ",") != "^/x/,/y/" {
		t.Errorf("base : %+v", got)
	}
	calls := f.fake.Calls
	zones, vh := index(calls, zonesCall), index(calls, vhostWrite(f))
	if zones < 0 || vh < 0 || zones > vh {
		t.Fatalf("zones (%d) avant le vhost (%d) attendues", zones, vh)
	}
	if z := lastZones(t, calls); z != "www.example.com www.example.com 256 "+token+"\n" {
		t.Errorf("zones : %q", z)
	}
	w, ok := system.Written(calls, SettingsFile("example"))
	if !ok || w.Install.As != "example" || !strings.Contains(string(w.Content), `"enabled": true`) || !strings.Contains(string(w.Content), `"purgeToken": "`+token+`"`) ||
		!strings.Contains(string(w.Content), `"cacheLifetime": "3600"`) || !strings.Contains(string(w.Content), `"domain": "www.example.com"`) {
		t.Errorf("réglages du contrôleur : %v %+v\n%s", ok, w.Install, w.Content)
	}
	if c, ok := system.Written(calls, ControllerFile("example")); !ok || !strings.Contains(string(c.Content), "WPANEL_PAGE_CACHE_WORDPRESS_CONTROLLER_VERSION") {
		t.Error("contrôleur WordPress non écrit")
	}
	vt, _ := system.Written(calls, f.svc.Ops.VhostFile("www.example.com"))
	for _, want := range []string{"fastcgi_cache w3cache_www_example_com;", "fastcgi_cache_purge w3cache_www_example_com", "auto_prepend_file=/home/example/.wpanel-cache/controller.php;"} {
		if !strings.Contains(string(vt.Content), want) {
			t.Errorf("vhost sans %q", want)
		}
	}
}

// Désactivation : vhost sans le cache avant le retrait de la zone.
func TestSaveDisable(t *testing.T) {
	f := setup(t)
	f.svc.Save(ctx, f.site, Input{Enabled: true, CacheLifetime: "604800"})
	f.fake.Calls = nil
	if _, v, err := f.svc.Save(ctx, f.site, Input{Enabled: false, CacheLifetime: "604800"}); err != nil || len(v) > 0 {
		t.Fatal(v, err)
	}
	calls := f.fake.Calls
	zones, vh := index(calls, zonesCall), index(calls, vhostWrite(f))
	if zones < 0 || vh < 0 || vh > zones {
		t.Fatalf("vhost (%d) avant les zones (%d) attendu", vh, zones)
	}
	if z := lastZones(t, calls); z != "" {
		t.Errorf("zone gardée : %q", z)
	}
	vt, _ := system.Written(calls, f.svc.Ops.VhostFile("www.example.com"))
	if strings.Contains(string(vt.Content), "fastcgi_cache") || strings.Contains(string(vt.Content), "wpanel-cache") {
		t.Errorf("vhost avec le cache :\n%s", vt.Content)
	}
	if f.settings(t).Enabled {
		t.Error("cache encore actif en base")
	}
}

// Vhost refusé par nginx -t à l'activation : base, fichiers et zones remis.
func TestSaveEnableRolledBack(t *testing.T) {
	f := setup(t)
	f.fake.Responses["nginx -t"] = system.FakeResponse{Err: errors.New("nginx: [emerg] refusé")}
	if _, _, err := f.svc.Save(ctx, f.site, Input{Enabled: true, CacheLifetime: "604800"}); err == nil {
		t.Fatal("refus de nginx non rendu")
	}
	if f.settings(t).Enabled {
		t.Error("cache resté actif en base")
	}
	if z := lastZones(t, f.fake.Calls); z != "" {
		t.Errorf("zone gardée après l'échec : %q", z)
	}
	if w, _ := system.Written(f.fake.Calls, SettingsFile("example")); !strings.Contains(string(w.Content), `"enabled": false`) {
		t.Errorf("réglages du contrôleur non remis :\n%s", w.Content)
	}
}

// Formulaire : durée, paramètres, exclusions et taille contrôlés ; taille réservée à
// l'administrateur ; changement de taille d'un cache actif : zones réécrites.
func TestSaveValidationAndSize(t *testing.T) {
	f := setup(t)
	for name, in := range map[string]Input{
		"durée vide":         {CacheLifetime: ""},
		"durée non entière":  {CacheLifetime: "1h"},
		"durée trop longue":  {CacheLifetime: "31536001"},
		"paramètre invalide": {CacheLifetime: "60", ExcludedParams: "a b"},
		"exclusion invalide": {CacheLifetime: "60", Excludes: "a\x01"},
		"taille trop petite": {CacheLifetime: "60", SizeMiB: "8", Admin: true},
		"taille non entière": {CacheLifetime: "60", SizeMiB: "1G", Admin: true},
	} {
		if _, v, err := f.svc.Save(ctx, f.site, in); err != nil || len(v) == 0 {
			t.Errorf("%s : accepté (%v %v)", name, v, err)
		}
	}
	if _, v, _ := f.svc.Save(ctx, f.site, Input{Enabled: true, CacheLifetime: "60", SizeMiB: "8"}); len(v) > 0 || f.settings(t).SizeMiB != 0 {
		t.Errorf("taille prise d'un non-administrateur : %v %+v", v, f.settings(t))
	}
	f.fake.Calls = nil
	if _, v, err := f.svc.Save(ctx, f.site, Input{Enabled: true, CacheLifetime: "60", SizeMiB: "1024", Admin: true}); err != nil || len(v) > 0 {
		t.Fatal(v, err)
	}
	if z := lastZones(t, f.fake.Calls); !strings.HasPrefix(z, "www.example.com www.example.com 1024 ") || index(f.fake.Calls, vhostWrite(f)) >= 0 {
		t.Errorf("changement de taille : zones %q, vhost réécrit %v", z, index(f.fake.Calls, vhostWrite(f)) >= 0)
	}
	f.fake.Calls = nil
	f.svc.Save(ctx, f.site, Input{Enabled: true, CacheLifetime: "60", SizeMiB: "", Admin: true})
	if z := lastZones(t, f.fake.Calls); !strings.HasPrefix(z, "www.example.com www.example.com 256 ") {
		t.Errorf("taille remise au défaut : %q", z)
	}
	// Taille par défaut : bornée, zones réécrites.
	if err := f.svc.SetDefaultSize(ctx, 8); err == nil {
		t.Error("taille par défaut hors bornes acceptée")
	}
	f.fake.Calls = nil
	if err := f.svc.SetDefaultSize(ctx, 512); err != nil {
		t.Fatal(err)
	}
	if z := lastZones(t, f.fake.Calls); !strings.HasPrefix(z, "www.example.com www.example.com 512 ") {
		t.Errorf("taille par défaut : %q", z)
	}
}

// Purges : site entier ou pages du site, cache actif seulement ; adresse d'un autre site refusée.
func TestPurge(t *testing.T) {
	f := setup(t)
	if err := f.svc.PurgeAll(ctx, f.site); !errors.Is(err, ErrDisabled) {
		t.Errorf("purge d'un cache coupé : %v", err)
	}
	f.svc.Save(ctx, f.site, Input{Enabled: true, CacheLifetime: "60"})
	f.fake.Calls = nil
	if err := f.svc.PurgeAll(ctx, f.site); err != nil {
		t.Fatal(err)
	}
	if c := f.fake.Calls[len(f.fake.Calls)-1]; strings.Join(c.Args, " ") != "cache purge www.example.com" || c.Program != system.ProgRoot {
		t.Errorf("purge du site : %s %v", c.Program, c.Args)
	}
	if _, msg, _ := f.svc.PurgeURLs(ctx, f.site, "https://autre.example.org/a"); msg != validate.MsgNotValid {
		t.Errorf("adresse d'un autre site : %q", msg)
	}
	if _, msg, _ := f.svc.PurgeURLs(ctx, f.site, "my-tag"); msg != validate.MsgNotValid {
		t.Errorf("étiquette (Varnish) acceptée : %q", msg)
	}
	f.fake.Calls = nil
	vals, msg, err := f.svc.PurgeURLs(ctx, f.site, "https://www.example.com/blog/?p=1, https://example.com/")
	if err != nil || msg != "" || len(vals) != 2 || len(f.fake.Calls) != 2 {
		t.Fatalf("purge de pages : %v %q %v %d", vals, msg, err, len(f.fake.Calls))
	}
	if a := strings.Join(f.fake.Calls[0].Args, " "); a != "cache purge www.example.com www.example.com /blog/?p=1" {
		t.Errorf("page : %s", a)
	}
	if a := strings.Join(f.fake.Calls[1].Args, " "); a != "cache purge www.example.com example.com /" {
		t.Errorf("page du domaine nu : %s", a)
	}
}

// Mise à jour : contrôleur et réglages réécrits s'ils diffèrent, laissés sinon.
func TestUpdateControllers(t *testing.T) {
	f := setup(t)
	f.fake.Responses["lecture du cache de pages"] = system.FakeResponse{Result: system.Result{Stdout: []byte("<?php // ancien")}}
	updated, err := f.svc.UpdateControllers(ctx)
	if err != nil || len(updated) != 1 || updated[0] != "www.example.com" {
		t.Fatalf("mis à jour : %v %v", updated, err)
	}
	if _, ok := system.Written(f.fake.Calls, ControllerFile("example")); !ok {
		t.Error("contrôleur non réécrit")
	}
}

// Suppression du site : zones réécrites (la ligne part avec le site).
func TestSiteDeleted(t *testing.T) {
	f := setup(t)
	f.db.Exec(`DELETE FROM site`)
	if err := f.svc.SiteDeleted(ctx, f.site); err != nil {
		t.Fatal(err)
	}
	if z := lastZones(t, f.fake.Calls); z != "" {
		t.Errorf("zones : %q", z)
	}
	if st, _ := f.svc.Get(ctx, f.site.ID); st != nil {
		t.Error("réglages gardés après la suppression du site")
	}
}
