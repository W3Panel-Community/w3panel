package waf

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/site"
	"w3panel/internal/siteops"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

var ctx = context.Background()

// Modèle réduit : {{settings}} dans le bloc 443 seulement, comme les modèles livrés.
const testTemplate = "server {\n  listen 80;\n{{server_name}}\n  return 301 https://$host$request_uri;\n}\n\nserver {\n  listen 443 ssl http2;\n{{server_name}}\n{{settings}}\n}\n"

const (
	statusRules  = "loaded nginx=1.30.6 modsecurity=3.0.17 crs=4.25.2\n"
	statusUnused = "loaded nginx=1.30.6 modsecurity=3.0.17 rules=unused\n"
	statusOff    = "unavailable Pas de module ModSecurity livré pour ce système : pare-feu applicatif indisponible.\n"
	include      = "  include /etc/nginx/modsecurity/active/www.example.com.conf;"
)

type fixture struct {
	svc  *Service
	fake *system.Fake
	site *site.Site
}

func setup(t *testing.T) fixture {
	t.Helper()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2026-11-17 00:00:00', '2026-11-17 00:00:00', 'static', 'www.example.com', '', 'example', 0, ?, 0, 0)`, testTemplate); err != nil {
		t.Fatal(err)
	}
	s, err := site.Repo{DB: db}.ByDomain(ctx, "www.example.com")
	if err != nil {
		t.Fatal(err)
	}
	fake := &system.Fake{Responses: map[string]system.FakeResponse{
		"pare-feu applicatif : status": {Result: system.Result{Stdout: []byte(statusRules)}},
	}}
	now := func() time.Time { return time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC) }
	ops := &siteops.Ops{DB: db, Run: fake, VhostDir: t.TempDir(), Now: now}
	return fixture{svc: &Service{DB: db, Run: fake, Ops: ops, Now: now}, fake: fake, site: s}
}

// names : libellés des commandes reçues (vidés ensuite).
func (f fixture) names() string {
	out := strings.Join(f.fake.Names(), " | ")
	f.fake.Calls = nil
	return out
}

// written : dernier contenu écrit dans un fichier (chemin final après le renommage).
func written(t *testing.T, calls []system.Cmd, path string) (string, bool) {
	t.Helper()
	w, ok := system.Written(calls, path)
	return string(w.Content), ok
}

func TestValidate(t *testing.T) {
	ok := Settings{Mode: ModeBlocking, Profile: ProfileWordPress, Exclusions: []Exclusion{{RuleID: 942100}, {RuleID: 200002, Path: "/wp-admin/admin-ajax.php"}, {RuleID: 942100, Path: "/api/v1/items_%20~x.json"}}}
	if err := Validate(ok); err != nil {
		t.Fatal(err)
	}
	bad := []struct {
		name string
		st   Settings
		want error
	}{
		{"mode", Settings{Mode: "on", Profile: ProfileNone}, ErrMode},
		{"profil", Settings{Mode: ModeDetection, Profile: "joomla"}, ErrProfile},
		{"règle de W3Panel", Settings{Mode: ModeDetection, Profile: ProfileNone, Exclusions: []Exclusion{{RuleID: 10001}}}, ErrRuleID},
		{"règle d'extension", Settings{Mode: ModeDetection, Profile: ProfileNone, Exclusions: []Exclusion{{RuleID: 9507100}}}, ErrRuleID},
		{"règle 200008", Settings{Mode: ModeDetection, Profile: ProfileNone, Exclusions: []Exclusion{{RuleID: 200008}}}, ErrRuleID},
		{"doublon", Settings{Mode: ModeDetection, Profile: ProfileNone, Exclusions: []Exclusion{{RuleID: 942100, Path: "/a"}, {RuleID: 942100, Path: "/a"}}}, ErrDuplicate},
		{"note sur deux lignes", Settings{Mode: ModeDetection, Profile: ProfileNone, Exclusions: []Exclusion{{RuleID: 942100, Note: "a\nb"}}}, ErrNote},
		{"note trop longue", Settings{Mode: ModeDetection, Profile: ProfileNone, Exclusions: []Exclusion{{RuleID: 942100, Note: strings.Repeat("a", 256)}}}, ErrNote},
	}
	// Chemins qui sortiraient des guillemets de ModSecurity ou des apostrophes de nginx,
	// ajouteraient une directive, une macro (%{…}) ou une expression.
	for _, p := range []string{"relative", "/a b", `/x" "id:1,phase:1,deny`, "/x'", "/x;", `/x\`, "/%{tx.x}", "/x\n", "/$host", "/" + strings.Repeat("a", 255)} {
		bad = append(bad, struct {
			name string
			st   Settings
			want error
		}{"chemin " + p, Settings{Mode: ModeDetection, Profile: ProfileNone, Exclusions: []Exclusion{{RuleID: 942100, Path: p}}}, ErrPath})
	}
	many := Settings{Mode: ModeDetection, Profile: ProfileNone}
	for i := 0; i <= MaxExclusions; i++ {
		many.Exclusions = append(many.Exclusions, Exclusion{RuleID: 900000 + i})
	}
	bad = append(bad, struct {
		name string
		st   Settings
		want error
	}{"trop d'exclusions", many, ErrTooMany})
	for _, c := range bad {
		if err := Validate(c.st); !errors.Is(err, c.want) {
			t.Errorf("%s : %v, attendu %v", c.name, err, c.want)
		}
	}
	for in, want := range map[string]int{"942100": 942100, "200002": 200002} {
		if got, err := ParseRuleID(in); err != nil || got != want {
			t.Errorf("ParseRuleID(%q) = %d, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "9421000", "0942100", "94210a", " 942100", "-942100", "10001", "+942100"} {
		if _, err := ParseRuleID(in); !errors.Is(err, ErrRuleID) {
			t.Errorf("ParseRuleID(%q) accepté", in)
		}
	}
}

// Configuration d'un site : moteur, journal propre au site, extension, exclusions, numéros
// uniques à partir de 11000.
func TestRender(t *testing.T) {
	got, err := Render("www.example.com", Settings{Mode: ModeDetection, Profile: ProfileWordPress, Exclusions: []Exclusion{
		{RuleID: 942100}, {RuleID: 941100, Path: "/wp-admin/post.php", Note: "éditeur"}}})
	if err != nil {
		t.Fatal(err)
	}
	want := `# Écrit par W3Panel : pare-feu applicatif de www.example.com (mode detection). Ne pas modifier :
# réécrit à chaque changement de ses réglages dans le panneau.
modsecurity on;
modsecurity_rules '
  SecRuleEngine DetectionOnly
  SecAuditLog /var/log/w3panel/modsecurity/www.example.com.log
  SecAction "id:11000,phase:1,pass,nolog,t:none,setvar:tx.wordpress-rule-exclusions-plugin_enabled=1"
  SecAction "id:11001,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=942100"
  SecRule REQUEST_FILENAME "@beginsWith /wp-admin/post.php" "id:11002,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=941100"
';`
	if got != want {
		t.Fatalf("rendu :\n%s\nattendu :\n%s", got, want)
	}
	got, _ = Render("example.com", Settings{Mode: ModeBlocking, Profile: ProfileNone})
	if !strings.Contains(got, "\n  SecRuleEngine On\n") || strings.Contains(got, "SecAction") || strings.Contains(got, "plugin_enabled") {
		t.Errorf("Blocking sans profil :\n%s", got)
	}
	for _, d := range []string{"../etc", "a b.com", "Example", "Example.com", "x.com;", "", "-shop", "a/b"} {
		if _, err := Render(d, Settings{Mode: ModeBlocking, Profile: ProfileNone}); err == nil {
			t.Errorf("domaine %q accepté", d)
		}
	}
	// G-358 : compte d'un site migré, journal d'audit à son nom.
	if got, err := Render("shop01", Settings{Mode: ModeBlocking, Profile: ProfileNone}); err != nil || !strings.Contains(got, "SecAuditLog /var/log/w3panel/modsecurity/shop01.log") {
		t.Errorf("compte : %v\n%s", err, got)
	}
	if _, err := Render("example.com", Settings{Mode: ModeOff, Profile: ProfileNone}); err == nil {
		t.Error("site coupé : rendu accepté")
	}
}

// Activation : statut, fichier du site, sync, statut, vhost avec l'inclusion ; base
// enregistrée seulement à la fin.
func TestApplyEnable(t *testing.T) {
	f := setup(t)
	next := Settings{Mode: ModeDetection, Profile: ProfileWordPress, Exclusions: []Exclusion{{RuleID: 942100, Path: "/wp-admin/", Note: "éditeur"}}}
	if err := f.svc.Apply(ctx, f.site, next); err != nil {
		t.Fatal(err)
	}
	calls := f.fake.Snapshot()
	if got := f.names(); got != "pare-feu applicatif : status | écriture de www.example.com.conf | pare-feu applicatif : sync | pare-feu applicatif : status | écriture de www.example.com.conf | nginx -t | systemctl reload nginx" {
		t.Fatalf("commandes : %s", got)
	}
	conf, ok := written(t, calls, system.WAFSiteFile("www.example.com"))
	want, _ := Render("www.example.com", next)
	if !ok || conf != want+"\n" {
		t.Errorf("fichier du site : %q", conf)
	}
	for _, c := range calls {
		if c.As != system.AsRoot {
			t.Errorf("%s : identité %q", c.Name, c.As)
		}
	}
	vhost, ok := written(t, calls, f.svc.Ops.VhostFile("www.example.com"))
	if !ok || strings.Count(vhost, include) != 1 || strings.Index(vhost, include) < strings.Index(vhost, "listen 443") {
		t.Errorf("vhost : %q", vhost)
	}
	if got, _ := f.svc.Get(ctx, f.site.ID); got.Mode != ModeDetection || got.Profile != ProfileWordPress || len(got.Exclusions) != 1 || got.Exclusions[0] != next.Exclusions[0] {
		t.Errorf("enregistré : %+v", got)
	}
	// Le rendu ordinaire du vhost (autre réglage du site) garde l'inclusion.
	vs, err := f.svc.Ops.VhostSite(ctx, f.site)
	if err != nil || !vs.WAF {
		t.Errorf("VhostSite : WAF %v, %v", vs != nil && vs.WAF, err)
	}

	// Changement de mode : fichier et sync seulement, le vhost inclut déjà la copie.
	next.Mode = ModeBlocking
	if err := f.svc.Apply(ctx, f.site, next); err != nil {
		t.Fatal(err)
	}
	if got := f.names(); got != "pare-feu applicatif : status | écriture de www.example.com.conf | pare-feu applicatif : sync | pare-feu applicatif : status" {
		t.Fatalf("changement : %s", got)
	}
}

// Module indisponible : rien n'est écrit, rien n'est enregistré.
func TestApplyUnavailable(t *testing.T) {
	f := setup(t)
	f.fake.Responses["pare-feu applicatif : status"] = system.FakeResponse{Result: system.Result{Stdout: []byte(statusOff)}}
	if err := f.svc.Apply(ctx, f.site, Settings{Mode: ModeBlocking, Profile: ProfileNone}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("erreur : %v", err)
	}
	if got := f.names(); got != "pare-feu applicatif : status" {
		t.Errorf("commandes : %s", got)
	}
	if got, _ := f.svc.Get(ctx, f.site.ID); got.Mode != ModeOff {
		t.Errorf("enregistré : %+v", got)
	}
}

// Retours arrière : sync refuse, règles non chargées après sync, nginx refuse le vhost. Le
// fichier du site est retiré (site coupé avant) et sync relancé ; la base ne change pas.
func TestApplyRollbackFromOff(t *testing.T) {
	for _, c := range []struct {
		name  string
		setup func(*system.Fake)
		want  error
		calls string
	}{
		{"sync refuse", func(f *system.Fake) {
			f.Responses["pare-feu applicatif : sync"] = system.FakeResponse{Err: errors.New("code 1")}
		}, ErrRefused, "pare-feu applicatif : status | écriture de www.example.com.conf | pare-feu applicatif : sync | rm | pare-feu applicatif : sync"},
		{"règles non chargées", func(f *system.Fake) {
			f.Responses["pare-feu applicatif : status"] = system.FakeResponse{Result: system.Result{Stdout: []byte(statusUnused)}}
		}, ErrUnavailable, "pare-feu applicatif : status | écriture de www.example.com.conf | pare-feu applicatif : sync | pare-feu applicatif : status | rm | pare-feu applicatif : sync"},
		{"vhost refusé", func(f *system.Fake) {
			f.Responses["nginx -t"] = system.FakeResponse{Err: errors.New("emerg")}
		}, nil, "pare-feu applicatif : status | écriture de www.example.com.conf | pare-feu applicatif : sync | pare-feu applicatif : status | écriture de www.example.com.conf | nginx -t | rm | rm | pare-feu applicatif : sync"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := setup(t)
			c.setup(f.fake)
			err := f.svc.Apply(ctx, f.site, Settings{Mode: ModeBlocking, Profile: ProfileNone})
			if err == nil || (c.want != nil && !errors.Is(err, c.want)) {
				t.Fatalf("erreur : %v", err)
			}
			calls := f.fake.Snapshot()
			if got := f.names(); got != c.calls {
				t.Errorf("commandes :\n%s\nattendu :\n%s", got, c.calls)
			}
			removed := false
			for _, cmd := range calls {
				if cmd.Name == "rm" && cmd.Args[len(cmd.Args)-1] == system.WAFSiteFile("www.example.com") {
					removed = true
				}
			}
			if !removed {
				t.Error("fichier du site non retiré")
			}
			if got, _ := f.svc.Get(ctx, f.site.ID); got.Mode != ModeOff {
				t.Errorf("enregistré : %+v", got)
			}
		})
	}
}

// Changement refusé par sync : fichier d'avant réécrit depuis la base, sync relancé.
func TestApplyRollbackChange(t *testing.T) {
	f := setup(t)
	prev := Settings{Mode: ModeDetection, Profile: ProfileNone, Exclusions: []Exclusion{{RuleID: 942100}}}
	if err := f.svc.Apply(ctx, f.site, prev); err != nil {
		t.Fatal(err)
	}
	f.fake.Calls = nil
	f.fake.Responses["pare-feu applicatif : sync"] = system.FakeResponse{Err: errors.New("code 1")}
	if err := f.svc.Apply(ctx, f.site, Settings{Mode: ModeBlocking, Profile: ProfileNextcloud}); !errors.Is(err, ErrRefused) {
		t.Fatalf("erreur : %v", err)
	}
	calls := f.fake.Snapshot()
	conf, _ := written(t, calls, system.WAFSiteFile("www.example.com"))
	want, _ := Render("www.example.com", prev)
	if conf != want+"\n" {
		t.Errorf("fichier remis :\n%s", conf)
	}
	if n := strings.Count(f.names(), "pare-feu applicatif : sync"); n != 2 {
		t.Errorf("sync lancé %d fois", n)
	}
	if got, _ := f.svc.Get(ctx, f.site.ID); got.Mode != ModeDetection || got.Profile != ProfileNone || len(got.Exclusions) != 1 {
		t.Errorf("enregistré : %+v", got)
	}
}

// Coupure : vhost sans l'inclusion d'abord, puis fichier retiré et sync ; profil et
// exclusions gardés en base (mode off), ligne retirée s'il ne reste rien. Vhost refusé :
// rien d'autre n'est fait.
func TestApplyDisable(t *testing.T) {
	f := setup(t)
	if err := f.svc.Apply(ctx, f.site, Settings{Mode: ModeBlocking, Profile: ProfileDrupal, Exclusions: []Exclusion{{RuleID: 942100}}}); err != nil {
		t.Fatal(err)
	}
	f.fake.Calls = nil
	f.fake.Responses["nginx -t"] = system.FakeResponse{Err: errors.New("emerg")}
	if err := f.svc.Apply(ctx, f.site, Settings{Mode: ModeOff, Profile: ProfileDrupal}); err == nil {
		t.Fatal("vhost refusé : coupure acceptée")
	}
	if got := f.names(); strings.Contains(got, "pare-feu applicatif : sync") || strings.Contains(got, "| rm "+system.WAFSiteFile("www.example.com")) {
		t.Errorf("vhost refusé : %s", got)
	}
	if got, _ := f.svc.Get(ctx, f.site.ID); got.Mode != ModeBlocking {
		t.Errorf("enregistré : %+v", got)
	}

	delete(f.fake.Responses, "nginx -t")
	next := Settings{Mode: ModeOff, Profile: ProfileDrupal, Exclusions: []Exclusion{{RuleID: 942100}}}
	if err := f.svc.Apply(ctx, f.site, next); err != nil {
		t.Fatal(err)
	}
	calls := f.fake.Snapshot()
	if got := f.names(); got != "écriture de www.example.com.conf | nginx -t | systemctl reload nginx | rm | pare-feu applicatif : sync" {
		t.Fatalf("coupure : %s", got)
	}
	if vhost, _ := written(t, calls, f.svc.Ops.VhostFile("www.example.com")); strings.Contains(vhost, "modsecurity") {
		t.Errorf("vhost : %q", vhost)
	}
	if got, _ := f.svc.Get(ctx, f.site.ID); got.Mode != ModeOff || got.Profile != ProfileDrupal || len(got.Exclusions) != 1 {
		t.Errorf("enregistré : %+v", got)
	}
	if vs, _ := f.svc.Ops.VhostSite(ctx, f.site); vs.WAF {
		t.Error("VhostSite : pare-feu encore actif")
	}
	// Plus rien : ligne retirée, aucune commande (site déjà coupé).
	if err := f.svc.Apply(ctx, f.site, Settings{Mode: ModeOff, Profile: ProfileNone}); err != nil {
		t.Fatal(err)
	}
	if got := f.names(); got != "" {
		t.Errorf("site déjà coupé : %s", got)
	}
	var n int
	f.svc.DB.QueryRow(`SELECT COUNT(*) FROM w3panel_site_waf`).Scan(&n)
	if n != 0 {
		t.Errorf("%d ligne(s) restante(s)", n)
	}
}

// Vhost modifié sans {{settings}} alors que le pare-feu est actif : refusé, rien n'est écrit.
func TestVhostMustKeepSettings(t *testing.T) {
	f := setup(t)
	if err := f.svc.Apply(ctx, f.site, Settings{Mode: ModeBlocking, Profile: ProfileNone}); err != nil {
		t.Fatal(err)
	}
	f.fake.Calls = nil
	f.site.VhostTemplate = strings.Replace(testTemplate, "{{settings}}\n", "", 1)
	vs, err := f.svc.Ops.VhostSite(ctx, f.site)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.svc.Ops.ApplyVhost(ctx, f.site, vs); !errors.Is(err, siteops.ErrWAFNeedsSettings) {
		t.Fatalf("erreur : %v", err)
	}
	if got := f.names(); got != "" {
		t.Errorf("commandes : %s", got)
	}
}

// G-504 : accès MCP par le domaine du site. Sa règle est dans le fichier du pare-feu quel que soit
// l'ordre des deux activations, un changement des réglages la garde, et pare-feu coupé il n'y a rien
// à écrire.
func TestMCPDomainRule(t *testing.T) {
	const rule = `  SecRule REQUEST_FILENAME "@streq /mcp" "id:10999,phase:1,pass,nolog,t:none,ctl:ruleEngine=Off,ctl:requestBodyAccess=Off"` + "\n"
	f := setup(t)
	file := system.WAFSiteFile("www.example.com")
	last := func() string {
		t.Helper()
		got, ok := written(t, f.fake.Calls, file)
		if !ok {
			t.Fatal("fichier du pare-feu non écrit")
		}
		f.fake.Calls = nil
		return got
	}
	record := func(q string) {
		t.Helper()
		if _, err := f.svc.DB.Exec(q, f.site.ID); err != nil {
			t.Fatal(err)
		}
	}
	const on = `INSERT INTO w3panel_site_mcp_domain (site_id, created_at) VALUES (?, '2027-01-02 00:00:00')`
	const off = `DELETE FROM w3panel_site_mcp_domain WHERE site_id = ?`
	if err := f.svc.SetMCPDomain(ctx, f.site, true); err != nil || f.names() != "" {
		t.Fatalf("pare-feu coupé : %v", err)
	}
	// MCP puis pare-feu.
	record(on)
	if err := f.svc.Apply(ctx, f.site, Settings{Mode: ModeBlocking, Profile: ProfileNone}); err != nil {
		t.Fatal(err)
	}
	if got := last(); strings.Count(got, rule) != 1 {
		t.Errorf("activation du pare-feu : règle absente\n%s", got)
	}
	// Réglages changés par un formulaire, qui ne connaît pas MCPDomain.
	if err := f.svc.Apply(ctx, f.site, Settings{Mode: ModeDetection, Profile: ProfileWordPress}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(last(), rule) {
		t.Error("règle perdue au changement des réglages")
	}
	// Accès coupé, puis rétabli : pare-feu puis MCP.
	if err := f.svc.SetMCPDomain(ctx, f.site, false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(last(), "/mcp") {
		t.Error("accès coupé : règle encore là")
	}
	record(off)
	if err := f.svc.Apply(ctx, f.site, Settings{Mode: ModeDetection, Profile: ProfileNone, MCPDomain: true}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(last(), "/mcp") {
		t.Error("règle écrite pour un site sans accès MCP")
	}
	if err := f.svc.SetMCPDomain(ctx, f.site, true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(last(), rule) {
		t.Error("pare-feu puis MCP : règle absente")
	}
	// nginx refuse : le fichier d'avant est remis.
	f.fake.Responses[system.NginxModulesSync().Name] = system.FakeResponse{Err: errors.New("nginx -t")}
	if err := f.svc.SetMCPDomain(ctx, f.site, true); !errors.Is(err, ErrRefused) {
		t.Errorf("refus de nginx : %v", err)
	}
	if strings.Contains(last(), "/mcp") {
		t.Error("refus de nginx : règle laissée")
	}
}
