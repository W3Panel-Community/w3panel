package sitesecurity

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"w3panel/internal/htpasswd"
	"w3panel/internal/site"
	"w3panel/internal/siteops"
	"w3panel/internal/store"
	"w3panel/internal/system"
	"w3panel/internal/vhost"
)

var ctx = context.Background()

type fixture struct {
	db   *store.DB
	run  *system.Fake
	svc  *Service
	site *site.Site
	ops  *siteops.Ops
}

func setup(t *testing.T) *fixture {
	t.Helper()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	store.Migrate(ctx, db, time.Now())
	for _, d := range []string{"www.example.com", "other.org"} {
		if _, err := db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
			VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'static', ?, ?, ?, 0, 'server {\n{{settings}}\n}', 0, 0)`, d, d, strings.Split(d, ".")[1]); err != nil {
			t.Fatal(err)
		}
	}
	run := &system.Fake{}
	ops := &siteops.Ops{DB: db, Run: run, VhostDir: t.TempDir(), Now: time.Now}
	s, _ := site.Repo{DB: db}.ByDomain(ctx, "www.example.com")
	return &fixture{db: db, run: run, svc: &Service{Ops: ops}, site: s, ops: ops}
}

// written : dernier contenu écrit pour path.
func written(calls []system.Cmd, path string) (string, bool) {
	w, ok := system.Written(calls, path)
	return string(w.Content), ok
}

func (f *fixture) vhost(t *testing.T) string {
	t.Helper()
	v, ok := written(f.run.Snapshot(), f.ops.VhostFile("www.example.com"))
	if !ok {
		t.Fatal("vhost non écrit")
	}
	return v
}

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{" 203.0.113.7 ": "203.0.113.7", "2001:DB8:0::1": "2001:db8::1", "::ffff:1.2.3.4": "1.2.3.4"} {
		if got, ok := NormalizeAddress(in); !ok || got != want {
			t.Errorf("%q : %q", in, got)
		}
	}
	for _, bad := range []string{"", "1.2.3.0/24", "1.2.3.4;deny all", "1.2.3.4 ", "fe80::1%eth0", "999.1.1.1", "example.com"} {
		if bad == "1.2.3.4 " {
			continue // espaces de bord retirés
		}
		if _, ok := NormalizeAddress(bad); ok {
			t.Errorf("%q accepté", bad)
		}
	}
	if got, ok := NormalizeAllowList(" 203.0.113.9 , 2001:db8::/32,,10.0.0.0/8 "); !ok || got != "203.0.113.9,2001:db8::/32,10.0.0.0/8" {
		t.Errorf("liste : %q", got)
	}
	for _, bad := range []string{"1.2.3.4/24;deny all", "1.2.3.4/33", "1.2.3.4\nallow all", "1.2.3.4/abc"} {
		if _, ok := NormalizeAllowList(bad); ok {
			t.Errorf("%q accepté", bad)
		}
	}
	for _, ok := range []string{"FatBot", "Bad Bot", "semrush.bot-2_x"} {
		if !ValidBotName(ok) {
			t.Errorf("%q refusé", ok)
		}
	}
	for _, bad := range []string{"", " bot", "x) { return 200; } #", "a|b", "bot;", "bot\n", "é"} {
		if ValidBotName(bad) {
			t.Errorf("%q accepté", bad)
		}
	}
}

func TestSaveBasicAuth(t *testing.T) {
	f := setup(t)
	v, err := f.svc.SaveBasicAuth(ctx, f.site, BasicAuthInput{Active: true, WhitelistedIPs: "1.2.3.4/24;deny all"})
	if err != nil || !reflect.DeepEqual(v, Violations{"userName": {"This value is not valid."}, "password": {"This value is not valid."}, "whitelistedIps": {"This value is not valid."}}) {
		t.Fatalf("%v %v", v, err)
	}
	if len(f.run.Calls) != 0 {
		t.Fatal("commandes lancées malgré les erreurs")
	}
	v, err = f.svc.SaveBasicAuth(ctx, f.site, BasicAuthInput{Active: true, UserName: " john ", Password: "s3cret!", WhitelistedIPs: "203.0.113.9, 2001:DB8::/32"})
	if err != nil || len(v) > 0 {
		t.Fatalf("%v %v", v, err)
	}
	line, ok := written(f.run.Snapshot(), "/etc/nginx/basic-auth/www.example.com")
	if !ok || !strings.HasPrefix(line, "john:$6$") {
		t.Fatalf("fichier : %q", line)
	}
	hash := strings.TrimSpace(strings.TrimPrefix(line, "john:"))
	if again, _ := htpasswd.Crypt("s3cret!", hash); again != hash {
		t.Fatal("hachage")
	}
	if vh := f.vhost(t); !strings.Contains(vh, "  allow 203.0.113.9;\n  allow 2001:db8::/32;\n  deny all;\n  auth_basic \"Restricted Area\";") {
		t.Fatalf("vhost : %s", vh)
	}
	var stored, ips string
	var active bool
	f.db.QueryRow(`SELECT b.is_active, b.password, b.whitelisted_ips FROM site s JOIN basic_auth b ON b.id = s.basic_auth_id WHERE s.id = ?`, f.site.ID).Scan(&active, &stored, &ips)
	if !active || stored != hash || ips != "203.0.113.9,2001:db8::/32" {
		t.Fatalf("base : %v %q %q", active, stored, ips)
	}
	// Mot de passe laissé vide : conservé.
	f.site, _ = site.Repo{DB: f.db}.ByDomain(ctx, "www.example.com")
	if v, err := f.svc.SaveBasicAuth(ctx, f.site, BasicAuthInput{Active: true, UserName: "john"}); err != nil || len(v) > 0 {
		t.Fatalf("%v %v", v, err)
	}
	f.db.QueryRow(`SELECT b.password FROM basic_auth b`).Scan(&stored)
	if stored != hash {
		t.Fatal("mot de passe non conservé")
	}
	if n := countRows(t, f, "basic_auth"); n != 1 {
		t.Fatalf("%d lignes", n)
	}
}

func countRows(t *testing.T, f *fixture, table string) int {
	var n int
	f.db.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&n)
	return n
}

func TestBasicAuthLegacyClearPasswordIsHashed(t *testing.T) {
	f := setup(t)
	res, _ := f.db.Exec(`INSERT INTO basic_auth (created_at, updated_at, is_active, user_name, password, whitelisted_ips) VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 0, 'bob', 'clair123', NULL)`)
	id, _ := res.LastInsertId()
	f.db.Exec(`UPDATE site SET basic_auth_id = ? WHERE id = ?`, id, f.site.ID)
	if b, _ := f.svc.GetBasicAuth(ctx, f.site.ID); !b.HasPassword || b.UserName != "bob" {
		t.Fatalf("%+v", b)
	}
	if v, err := f.svc.SaveBasicAuth(ctx, f.site, BasicAuthInput{Active: true, UserName: "bob"}); err != nil || len(v) > 0 {
		t.Fatalf("%v %v", v, err)
	}
	var stored string
	f.db.QueryRow(`SELECT password FROM basic_auth`).Scan(&stored)
	if again, _ := htpasswd.Crypt("clair123", stored); again != stored {
		t.Fatalf("mot de passe en clair non haché : %q", stored)
	}
}

func TestBasicAuthNginxFailureKeepsDatabase(t *testing.T) {
	f := setup(t)
	f.run.Responses = map[string]system.FakeResponse{"nginx -t": {Err: errors.New("nginx: [emerg]")}}
	if _, err := f.svc.SaveBasicAuth(ctx, f.site, BasicAuthInput{Active: true, UserName: "john", Password: "pw123456"}); err == nil {
		t.Fatal("erreur attendue")
	}
	if countRows(t, f, "basic_auth") != 0 {
		t.Fatal("base modifiée")
	}
}

func TestCloudflareOnly(t *testing.T) {
	f := setup(t)
	if err := f.svc.SetCloudflareOnly(ctx, f.site, true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.vhost(t), vhost.CloudflareOnlyRule) {
		t.Fatal("vhost")
	}
	s, _ := site.Repo{DB: f.db}.ByDomain(ctx, "www.example.com")
	if !s.CloudflareOnly {
		t.Fatal("base")
	}
}

// TestCloudflareOnlyNeedsIPList : G-063 (essai sur la VM Ubuntu 26.04). Avec une liste des
// adresses vide, l'include du vhost ne restreignait rien et le réglage s'enregistrait quand
// même. La liste est désormais téléchargée à l'activation, et l'activation refusée si c'est
// impossible.
func TestCloudflareOnlyNeedsIPList(t *testing.T) {
	bodies := map[string]string{"/v4": "", "/v6": ""}
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++; fmt.Fprint(w, bodies[r.URL.Path]) }))
	defer srv.Close()
	f := setup(t)
	file := filepath.Join(t.TempDir(), "ips")
	os.WriteFile(file, nil, 0o644) // fichier vide créé par w3panel-install
	f.svc.Cloudflare = &Cloudflare{Run: f.run, URLs: []string{srv.URL + "/v4", srv.URL + "/v6"}, File: file}
	cfOnly := func() bool {
		s, _ := site.Repo{DB: f.db}.ByDomain(ctx, "www.example.com")
		return s.CloudflareOnly
	}
	// Téléchargement sans adresse : refus, ni vhost ni base modifiés.
	if err := f.svc.SetCloudflareOnly(ctx, f.site, true); !errors.Is(err, ErrCloudflareIPsMissing) {
		t.Fatalf("erreur attendue : %v", err)
	}
	if len(f.run.Snapshot()) != 0 || cfOnly() {
		t.Fatalf("activé malgré une liste vide : %v", f.run.Names())
	}
	// Téléchargement en échec (réponse invalide) : refus aussi.
	bodies["/v4"] = "include /etc/shadow"
	if err := f.svc.SetCloudflareOnly(ctx, f.site, true); !errors.Is(err, ErrCloudflareIPsMissing) || cfOnly() {
		t.Fatalf("erreur attendue : %v", err)
	}
	// Désactivation : aucun contrôle de la liste.
	hits = 0
	if err := f.svc.SetCloudflareOnly(ctx, f.site, false); err != nil || hits != 0 {
		t.Fatal(err, hits)
	}
	// Liste téléchargée à l'activation, puis vhost et base.
	bodies["/v4"], bodies["/v6"] = "173.245.48.0/20\n", "2400:cb00::/32\n"
	f.run.Calls = nil
	if err := f.svc.SetCloudflareOnly(ctx, f.site, true); err != nil {
		t.Fatal(err)
	}
	if got, _ := written(f.run.Snapshot(), file); got != "allow 173.245.48.0/20;\nallow 2400:cb00::/32;\ndeny all;\n" {
		t.Fatalf("liste : %q", got)
	}
	if !strings.Contains(f.vhost(t), vhost.CloudflareOnlyRule) || !cfOnly() {
		t.Fatal("vhost ou base")
	}
	// Liste déjà prête : aucun téléchargement.
	os.WriteFile(file, []byte("allow 173.245.48.0/20;\ndeny all;"), 0o644)
	hits = 0
	if err := f.svc.SetCloudflareOnly(ctx, f.site, true); err != nil || hits != 0 {
		t.Fatal(err, hits)
	}
}

func TestCloudflareReady(t *testing.T) {
	file := filepath.Join(t.TempDir(), "ips")
	c := &Cloudflare{File: file}
	for content, want := range map[string]bool{
		"":                                  false,
		"deny all;":                         false,
		"allow 1.1.1.1/32;\n":               false,
		"allow 1.1.1.1/32;\ndeny all;":      true,
		"  allow 1.1.1.1/32;\n deny all;\n": true,
		"# allow 1.1.1.1/32;\ndeny all;":    false,
	} {
		os.WriteFile(file, []byte(content), 0o644)
		if got := c.Ready(); got != want {
			t.Errorf("%q : %v", content, got)
		}
	}
	if (&Cloudflare{File: filepath.Join(t.TempDir(), "absent")}).Ready() {
		t.Error("fichier absent")
	}
}

func TestBlockedEntries(t *testing.T) {
	f := setup(t)
	value, v, err := f.svc.Add(ctx, BlockedIPs, f.site, " 2001:DB8::7 ")
	if err != nil || len(v) > 0 || value != "2001:db8::7" {
		t.Fatalf("%q %v %v", value, v, err)
	}
	if _, v, _ := f.svc.Add(ctx, BlockedIPs, f.site, "2001:db8:0::7"); !reflect.DeepEqual(v, Violations{"ip": {MsgExists}}) {
		t.Fatalf("doublon : %v", v)
	}
	for _, bad := range []string{"198.51.100.0/24", "1.2.3.4|.*", ""} {
		if _, v, _ := f.svc.Add(ctx, BlockedIPs, f.site, bad); len(v["ip"]) == 0 {
			t.Errorf("%q accepté", bad)
		}
	}
	f.svc.Add(ctx, BlockedIPs, f.site, "203.0.113.7")
	if vh := f.vhost(t); !strings.Contains(vh, `if ($remote_addr ~ "^(2001:db8::7|203.0.113.7)$")`) {
		t.Fatalf("vhost : %s", vh)
	}
	if _, v, _ := f.svc.Add(ctx, BlockedBots, f.site, "x) { return 200; } #"); len(v["name"]) == 0 {
		t.Fatal("injection de robot acceptée")
	}
	if _, v, err := f.svc.Add(ctx, BlockedBots, f.site, "Bad Bot"); err != nil || len(v) > 0 {
		t.Fatal(v, err)
	}
	if !strings.Contains(f.vhost(t), `if ($http_user_agent ~* (bad\sbot))`) {
		t.Fatal("robot absent du vhost")
	}
	ips, _ := f.svc.List(ctx, BlockedIPs, f.site.ID)
	if len(ips) != 2 || ips[0].Value != "2001:db8::7" {
		t.Fatalf("%+v", ips)
	}
	other, _ := site.Repo{DB: f.db}.ByDomain(ctx, "other.org")
	if _, err := f.svc.Delete(ctx, BlockedIPs, other, ips[0].ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("suppression depuis un autre site")
	}
	if got, err := f.svc.Delete(ctx, BlockedIPs, f.site, ips[0].ID); err != nil || got != "2001:db8::7" {
		t.Fatal(got, err)
	}
	if vh := f.vhost(t); !strings.Contains(vh, `"^(203.0.113.7)$"`) {
		t.Fatalf("vhost après suppression : %s", vh)
	}
	// nginx refuse : rien d'enregistré.
	f.run.Responses = map[string]system.FakeResponse{"nginx -t": {Err: errors.New("x")}}
	if _, _, err := f.svc.Add(ctx, BlockedIPs, f.site, "192.0.2.1"); err == nil || countRows(t, f, "blocked_ip") != 1 {
		t.Fatal("ajout malgré le refus de nginx")
	}
}

func TestCloudflareUpdate(t *testing.T) {
	bodies := map[string]string{"/v4": "173.245.48.0/20\n103.21.244.0/22\n", "/v6": "2400:cb00::/32\n"}
	status := map[string]int{} // code de réponse forcé par chemin (AM-18)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if code := status[r.URL.Path]; code != 0 {
			w.WriteHeader(code)
		}
		fmt.Fprint(w, bodies[r.URL.Path])
	}))
	defer srv.Close()
	dir := t.TempDir()
	file := filepath.Join(dir, "ips")
	os.WriteFile(file, []byte("allow 1.1.1.1/32;\ndeny all;\n"), 0o644)
	run := &system.Fake{}
	var hook [][]netip.Prefix
	c := &Cloudflare{Run: run, URLs: []string{srv.URL + "/v4", srv.URL + "/v6"}, File: file,
		AfterUpdate: func(_ context.Context, previous []netip.Prefix) error { hook = append(hook, previous); return nil }}
	ok, err := c.Update(ctx)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	if got, _ := written(run.Snapshot(), file); got != "allow 173.245.48.0/20;\nallow 103.21.244.0/22;\nallow 2400:cb00::/32;\ndeny all;\n" {
		t.Fatalf("%q", got)
	}
	// G-107 : plages de confiance de real_ip et entrées du bloc geo, écrites ensemble.
	if got, _ := written(run.Snapshot(), filepath.Join(dir, RealIPFileName)); got != "set_real_ip_from 173.245.48.0/20;\nset_real_ip_from 103.21.244.0/22;\nset_real_ip_from 2400:cb00::/32;\nreal_ip_header CF-Connecting-IP;\n" {
		t.Fatalf("realip : %q", got)
	}
	if got, _ := written(run.Snapshot(), filepath.Join(dir, GeoFileName)); got != "173.245.48.0/20 1;\n103.21.244.0/22 1;\n2400:cb00::/32 1;\n" {
		t.Fatalf("geo : %q", got)
	}
	if n := run.Names(); n[len(n)-1] != "systemctl reload nginx" {
		t.Fatal(n)
	}
	// Plages changées : le pare-feu réseau est prévenu, avec les plages d'avant.
	if len(hook) != 1 || len(hook[0]) != 1 || hook[0][0].String() != "1.1.1.1/32" {
		t.Fatalf("AfterUpdate : %v", hook)
	}
	// Mêmes plages que le fichier : pas d'appel.
	os.WriteFile(file, []byte("allow 173.245.48.0/20;\nallow 103.21.244.0/22;\nallow 2400:cb00::/32;\ndeny all;\n"), 0o644)
	if _, err := c.Update(ctx); err != nil || len(hook) != 1 {
		t.Fatalf("AfterUpdate sans changement : %v %v", err, hook)
	}
	os.WriteFile(file, []byte("allow 1.1.1.1/32;\ndeny all;\n"), 0o644)
	// Ligne invalide : rien n'est écrit.
	bodies["/v6"] = "2400:cb00::/32;\ninclude /etc/shadow"
	run.Calls = nil
	if _, err := c.Update(ctx); err == nil || len(run.Calls) != 0 {
		t.Fatalf("%v %v", err, run.Names())
	}
	// AM-18, tout ou rien : réponses vides, une seule famille vide, une seule famille en erreur
	// (503 de Cloudflare), plage trop large : erreur, rien n'est écrit (le PHP écrivait la liste
	// d'une seule famille comme complète, ce qui refusait les visiteurs de l'autre).
	for name, c2 := range map[string]struct {
		v4, v6 string
		code   int
	}{
		"réponses vides":         {"", "", 0},
		"IPv6 vide":              {"173.245.48.0/20", "", 0},
		"IPv4 vide":              {"", "2400:cb00::/32", 0},
		"IPv6 en erreur 503":     {"173.245.48.0/20", "2400:cb00::/32", 503},
		"plage IPv4 universelle": {"0.0.0.0/0", "2400:cb00::/32", 0},
		"plage IPv6 universelle": {"173.245.48.0/20", "::/0", 0},
	} {
		bodies["/v4"], bodies["/v6"], status["/v6"] = c2.v4, c2.v6, c2.code
		run.Calls = nil
		if ok, err := c.Update(ctx); ok || err == nil || len(run.Calls) != 0 || len(hook) != 1 {
			t.Fatalf("%s : %v %v, %d commande(s)", name, ok, err, len(run.Calls))
		}
	}
	status = map[string]int{}
	// nginx refuse : ancien fichier remis.
	bodies["/v4"], bodies["/v6"] = "173.245.48.0/20", "2400:cb00::/32"
	run.Responses = map[string]system.FakeResponse{"nginx -t": {Err: errors.New("x")}}
	if _, err := c.Update(ctx); err == nil {
		t.Fatal("erreur attendue")
	}
	if got, _ := written(run.Snapshot(), file); got != "allow 1.1.1.1/32;\ndeny all;\n" {
		t.Fatalf("restauration : %q", got)
	}
	// Les deux fichiers qui n'existaient pas sont retirés ; pas d'appel au pare-feu réseau.
	removed := 0
	for _, cmd := range run.Snapshot() {
		if op, paths, ok := system.RootFile(cmd); ok && op == "remove" && (strings.HasSuffix(paths[0], RealIPFileName) || strings.HasSuffix(paths[0], GeoFileName)) {
			removed++
		}
	}
	if removed != 2 || len(hook) != 1 {
		t.Fatalf("retour arrière : %d fichiers retirés, %v", removed, hook)
	}
}

// TestBasicAuthFileReadableByNginxOnly : revue AI-16. Le fichier d'identifiants est écrit en
// root:www-data 0640 (en 0644, tout compte local pouvait lire les empreintes). Depuis le lot 3
// d'AE-7, le mode et le groupe sont fixés par w3panel-root (rootop : TestFileModes) : ici,
// le fichier doit passer par lui, dans le dossier des fichiers basic auth.
func TestBasicAuthFileReadableByNginxOnly(t *testing.T) {
	f := setup(t)
	if _, err := f.svc.SaveBasicAuth(ctx, f.site, BasicAuthInput{Active: true, UserName: "john", Password: "Secret-123"}); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.run.Snapshot() {
		if strings.Contains(string(c.Stdin), "john:") {
			if op, paths, ok := system.RootFile(c); !ok || op != "write" || !strings.HasPrefix(paths[0], BasicAuthDir+"/") {
				t.Fatalf("fichier basic auth écrit sans w3panel-root : %+v", c)
			}
			return
		}
	}
	t.Fatal("fichier basic auth non écrit")
}

// Plages de Cloudflare lues dans le fichier inclus par les vhosts (G-104 : adresse du
// visiteur des événements du pare-feu) ; lignes autres que « allow » ignorées.
func TestCloudflareRanges(t *testing.T) {
	file := filepath.Join(t.TempDir(), "ips")
	os.WriteFile(file, []byte("allow 173.245.48.0/20;\nallow 2400:cb00::/32;\n  allow 198.51.100.7;\n# allow 10.0.0.0/8;\nallow nimporte;\ndeny all;\n"), 0o644)
	got := (&Cloudflare{File: file}).Ranges()
	var s []string
	for _, p := range got {
		s = append(s, p.String())
	}
	if strings.Join(s, " ") != "173.245.48.0/20 2400:cb00::/32 198.51.100.7/32" {
		t.Fatalf("plages : %v", s)
	}
	if (&Cloudflare{File: filepath.Join(t.TempDir(), "absent")}).Ranges() != nil {
		t.Error("fichier absent")
	}
}

// G-142 : limite des tentatives de connexion. Sans réglage : désactivée, 5 tentatives proposées.
// Enregistrement : adresse normalisée, vhost appliqué puis base ; saisie refusée : rien n'est
// lancé ni enregistré. Désactivée : adresse et nombre gardés, vhost sans limite.
func TestLoginLimit(t *testing.T) {
	f := setup(t)
	if l, err := f.svc.GetLoginLimit(ctx, f.site.ID); err != nil || l != (LoginLimit{Attempts: DefaultLoginAttempts}) {
		t.Fatalf("sans réglage : %+v %v", l, err)
	}
	for name, tc := range map[string]struct {
		in    LoginLimit
		field string
		msg   string
	}{
		"activée sans adresse": {LoginLimit{Enabled: true, Attempts: 5}, "path", "This value should not be blank."},
		"adresse sans /":       {LoginLimit{Enabled: true, Path: "admin", Attempts: 5}, "path", "This value is not valid."},
		"adresse complète":     {LoginLimit{Enabled: true, Path: "https://www.example.com/admin", Attempts: 5}, "path", "This value is not valid."},
		"injection":            {LoginLimit{Enabled: true, Path: `/x" $y; } server {`, Attempts: 5}, "path", "This value is not valid."},
		"invalide, désactivée": {LoginLimit{Path: "/a b", Attempts: 5}, "path", "This value is not valid."},
		"zéro tentative":       {LoginLimit{Enabled: true, Path: "/admin", Attempts: 0}, "attempts", "This value should be between 1 and 60."},
		"trop de tentatives":   {LoginLimit{Enabled: true, Path: "/admin", Attempts: 61}, "attempts", "This value should be between 1 and 60."},
	} {
		_, v, err := f.svc.SaveLoginLimit(ctx, f.site, tc.in)
		if err != nil || len(v) != 1 || len(v[tc.field]) != 1 || v[tc.field][0] != tc.msg {
			t.Errorf("%s : %v %v", name, v, err)
		}
	}
	if len(f.run.Calls) != 0 || countRows(t, f, "w3panel_site_login_limit") != 0 {
		t.Fatalf("saisie refusée : %d commandes lancées ou base modifiée", len(f.run.Calls))
	}

	saved, v, err := f.svc.SaveLoginLimit(ctx, f.site, LoginLimit{Enabled: true, Path: " /wp-login.php/ ", Attempts: 5})
	if err != nil || len(v) != 0 || saved != (LoginLimit{Enabled: true, Path: "/wp-login.php", Attempts: 5}) {
		t.Fatalf("enregistrement : %+v %v %v", saved, v, err)
	}
	zone := vhost.LoginLimitZone("www.example.com")
	if conf := f.vhost(t); !strings.Contains(conf, `"~^POST /wp-login\.php/?$" $binary_remote_addr;`) || !strings.Contains(conf, "rate=5r/m;") ||
		!strings.Contains(conf, "  limit_req zone="+zone+" burst=4 nodelay;\n  limit_req_status 429;") {
		t.Fatalf("vhost :\n%s", conf)
	}
	if l, _ := f.svc.GetLoginLimit(ctx, f.site.ID); l != saved {
		t.Fatalf("base : %+v", l)
	}
	// Une autre modification du vhost garde la limite ; l'autre site n'en a pas.
	if _, _, err := f.svc.Add(ctx, BlockedIPs, f.site, "192.0.2.9"); err != nil || !strings.Contains(f.vhost(t), "limit_req zone="+zone) {
		t.Fatalf("limite perdue après un blocage : %v", err)
	}
	other, _ := site.Repo{DB: f.db}.ByDomain(ctx, "other.org")
	if vs, _ := f.ops.VhostSite(ctx, other); vs.LoginLimit != nil {
		t.Fatal("limite sur un autre site")
	}

	// Nombre modifié, puis limite désactivée : adresse et nombre gardés.
	if _, _, err := f.svc.SaveLoginLimit(ctx, f.site, LoginLimit{Enabled: true, Path: "/wp-login.php", Attempts: 12}); err != nil || !strings.Contains(f.vhost(t), "rate=12r/m;") || !strings.Contains(f.vhost(t), "burst=11 nodelay") {
		t.Fatalf("nombre modifié : %v", err)
	}
	if _, _, err := f.svc.SaveLoginLimit(ctx, f.site, LoginLimit{Path: "/wp-login.php", Attempts: 12}); err != nil || strings.Contains(f.vhost(t), "limit_req") || strings.Contains(f.vhost(t), "map ") {
		t.Fatalf("désactivée : %v\n%s", err, f.vhost(t))
	}
	if l, _ := f.svc.GetLoginLimit(ctx, f.site.ID); l != (LoginLimit{Path: "/wp-login.php", Attempts: 12}) || countRows(t, f, "w3panel_site_login_limit") != 1 {
		t.Fatalf("désactivée, base : %+v", l)
	}
}

// G-142 : nginx refuse le vhost : rien en base. Vhost sans {{settings}} : limite refusée avec
// un message qui le dit, sans rien écrire (elle serait déclarée sans être appliquée).
func TestLoginLimitRefused(t *testing.T) {
	f := setup(t)
	f.run.Responses = map[string]system.FakeResponse{"nginx -t": {Err: errors.New("nginx: [emerg]")}}
	if _, _, err := f.svc.SaveLoginLimit(ctx, f.site, LoginLimit{Enabled: true, Path: "/admin", Attempts: 5}); err == nil {
		t.Fatal("erreur attendue")
	}
	if countRows(t, f, "w3panel_site_login_limit") != 0 {
		t.Fatal("base modifiée")
	}
	f.run.Responses, f.run.Calls = nil, nil
	f.db.Exec(`UPDATE site SET vhost_template = 'server {\n}' WHERE id = ?`, f.site.ID)
	s, _ := site.Repo{DB: f.db}.ByDomain(ctx, "www.example.com")
	if _, _, err := f.svc.SaveLoginLimit(ctx, s, LoginLimit{Enabled: true, Path: "/admin", Attempts: 5}); !errors.Is(err, siteops.ErrLoginLimitNeedsSettings) {
		t.Fatalf("vhost sans {{settings}} : %v", err)
	}
	if len(f.run.Calls) != 0 || countRows(t, f, "w3panel_site_login_limit") != 0 {
		t.Fatal("vhost sans {{settings}} : commande lancée ou base modifiée")
	}
	// Désactiver reste possible sur ce vhost.
	if _, _, err := f.svc.SaveLoginLimit(ctx, s, LoginLimit{Path: "/admin", Attempts: 5}); err != nil {
		t.Fatalf("désactivation : %v", err)
	}
}

// LP-AUDIT-181 : fichier d'identifiants de l'authentification de base réécrit depuis la base
// (empreinte enregistrée, root:www-data 0640) ; inactive : rien.
func TestRewriteBasicAuth(t *testing.T) {
	f := setup(t)
	if v, err := f.svc.SaveBasicAuth(ctx, f.site, BasicAuthInput{Active: true, UserName: "john", Password: "s3cret!"}); err != nil || len(v) != 0 {
		t.Fatalf("%v %v", v, err)
	}
	f.run.Calls = nil
	if err := f.svc.RewriteBasicAuth(ctx, f.site); err != nil {
		t.Fatal(err)
	}
	got, ok := written(f.run.Calls, BasicAuthDir+"/www.example.com")
	if !ok || !strings.HasPrefix(got, "john:$6$") {
		t.Fatalf("fichier : %q %v", got, ok)
	}
	other, _ := site.Repo{DB: f.db}.ByDomain(ctx, "other.org")
	f.run.Calls = nil
	if err := f.svc.RewriteBasicAuth(ctx, other); err != nil || len(f.run.Calls) != 0 {
		t.Fatalf("sans authentification : %v %d", err, len(f.run.Calls))
	}
}
