package siteproxy

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"w3panel/internal/pagecache"
	"w3panel/internal/proxyconf"
	"w3panel/internal/rootop"
	"w3panel/internal/secret"
	"w3panel/internal/site"
	"w3panel/internal/siteops"
	"w3panel/internal/store"
	"w3panel/internal/system"
	"w3panel/internal/vhost"
	"w3panel/resources"
)

// Banc du service (lot R0 de todo_reverse-proxy-natif.md, G-488) : vraies opérations du cœur
// (siteops.ApplyVhost, pagecache), sans module ni panneau. Seules les commandes du système sont
// simulées ; les écritures de vhosts que ferait w3panel-root sont vraiment faites.

type runner struct {
	system.Fake
	dir    string
	refuse func(system.Cmd) error
}

func (r *runner) Run(ctx context.Context, c system.Cmd) (system.Result, error) {
	res, err := r.Fake.Run(ctx, c)
	if err == nil && r.refuse != nil {
		err = r.refuse(c)
	}
	if err != nil {
		return res, err
	}
	if c.Program == system.ProgRoot && len(c.Args) == 3 && c.Args[0] == "file" && filepath.Dir(c.Args[2]) == r.dir {
		switch c.Args[1] {
		case "write":
			err = os.WriteFile(c.Args[2], c.Stdin, 0o644)
		case "remove":
			if err = os.Remove(c.Args[2]); errors.Is(err, fs.ErrNotExist) {
				err = nil
			}
		}
	}
	return res, err
}

func nginxRefuses(c system.Cmd) error {
	if c.Name == system.NginxTest().Name {
		return &system.Error{Name: c.Name, Code: 1, Stderr: "nginx: [emerg] no"}
	}
	return nil
}

type bench struct {
	t   *testing.T
	db  *store.DB
	run *runner
	svc *Service
}

var ctx = context.Background()

func setup(t *testing.T) *bench {
	t.Helper()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	cipher, err := secret.New([]byte("app-secret"))
	if err != nil {
		t.Fatal(err)
	}
	run := &runner{dir: t.TempDir()}
	b := &bench{t: t, db: db, run: run, svc: &Service{Ops: &siteops.Ops{DB: db, Run: run, VhostDir: run.dir, Now: time.Now, Cipher: cipher,
		Resolvers: func() []string { return []string{"192.0.2.53"} }}}}
	b.exec(`INSERT INTO vhost_template (created_at, updated_at, name, template, php_version, type) VALUES ('2027-01-01 00:00:00', '2027-01-01 00:00:00', 'ReverseProxy', ?, '', 1)`, resources.ReverseProxyVhost)
	return b
}

func (b *bench) exec(q string, args ...any) {
	b.t.Helper()
	if _, err := b.db.Exec(q, args...); err != nil {
		b.t.Fatal(err)
	}
}

func (b *bench) site(id int64) (*site.Site, *vhost.Site) {
	b.t.Helper()
	st, err := site.Repo{DB: b.db}.ByID(ctx, id)
	if err != nil || st == nil {
		b.t.Fatalf("site %d : %v", id, err)
	}
	vs, err := b.svc.Ops.VhostSite(ctx, st)
	if err != nil {
		b.t.Fatal(err)
	}
	return st, vs
}

// add : reverse proxy simple, tel que la création l'écrit, en service.
func (b *bench) add(domain, user, target string) int64 {
	b.t.Helper()
	res, err := b.db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache, reverse_proxy_url, names_by_account)
		VALUES ('2027-01-01 00:00:00', '2027-01-01 00:00:00', 'reverse-proxy', ?, ?, ?, 0, '', 0, 0, ?, 1)`, domain, domain, user, target)
	if err != nil {
		b.t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	_, vs := b.site(id)
	tpl := resources.ReverseProxyVhost
	if vs.Subdomain == "" || vs.Subdomain == "www" {
		tpl = resources.RedirectVhost + tpl
	}
	b.edit(id, vhost.RenderNames(tpl, vs))
	return id
}

// edit : vhost posé à la main, comme par l'onglet Vhost.
func (b *bench) edit(id int64, tpl string) {
	b.t.Helper()
	b.exec(`UPDATE site SET vhost_template = ? WHERE id = ?`, tpl, id)
	st, vs := b.site(id)
	if err := b.svc.Ops.ApplyVhost(ctx, st, vs); err != nil {
		b.t.Fatal(err)
	}
	b.run.Reset()
}

// state : tout ce qu'un changement touche.
type state struct{ template, url, file, document, previous, by, zone string }

func (b *bench) state(id int64) state {
	b.t.Helper()
	st, _ := b.site(id)
	raw, err := os.ReadFile(b.svc.Ops.VhostFile(st.FileKey()))
	if err != nil {
		b.t.Fatal(err)
	}
	s := state{template: st.VhostTemplate, url: st.ReverseProxyURL, file: string(raw)}
	if err := b.db.QueryRow(`SELECT COALESCE(MAX(document), ''), COALESCE(MAX(previous), ''), COALESCE(MAX(updated_by), '') FROM w3panel_site_proxy WHERE site_id = ?`, id).Scan(&s.document, &s.previous, &s.by); err != nil {
		b.t.Fatal(err)
	}
	zone, err := pagecache.ProxyZoneOf(ctx, b.db, id)
	if err != nil {
		b.t.Fatal(err)
	}
	if zone != nil {
		s.zone = "zone"
	}
	return s
}

func (b *bench) unchanged(step string, id int64, before state) {
	b.t.Helper()
	if got := b.state(id); got != before {
		b.t.Errorf("%s : le site a changé\n--- avant\n%+v\n--- après\n%+v", step, before, got)
	}
}

func (b *bench) commands() string {
	var out []string
	for _, c := range b.run.Snapshot() {
		if c.Program == system.ProgRoot {
			out = append(out, c.Name)
		}
	}
	return strings.Join(out, " | ")
}

func (b *bench) read(id int64) *proxyconf.Proxy {
	b.t.Helper()
	p, err := b.svc.Read(ctx, id)
	if err != nil {
		b.t.Fatal(err)
	}
	return p
}

func codeOf(err error) string {
	var pe *proxyconf.Error
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}

// Les trois états : simple tant que rien n'est réglé (configuration tirée de l'adresse, rien
// d'écrit ni de lancé), configuré une fois un document enregistré, manuel pour un vhost modifié à
// la main ou une adresse qu'un document ne sait pas dire.
func TestThreeModes(t *testing.T) {
	b := setup(t)
	www := b.add("www.example.test", "exwww01", "http://192.0.2.10:8080")
	query := b.add("q.example.test", "exq01", "http://192.0.2.10:8080/app?x=1")
	hand := b.add("hand.example.test", "exhand01", "http://192.0.2.10:8080")
	st, _ := b.site(hand)
	b.edit(hand, strings.Replace(st.VhostTemplate, "client_max_body_size 512M;", "client_max_body_size 2G;", 1))
	comment := b.add("note.example.test", "exnote01", "http://192.0.2.10:8080")
	st, _ = b.site(comment)
	b.edit(comment, "# note\n"+st.VhostTemplate)
	before := []state{b.state(www), b.state(query), b.state(hand)}

	p := b.read(www)
	if p.Mode != proxyconf.ModeSimple || p.Config == nil || p.Config.SimpleURL() != "http://192.0.2.10:8080" || p.Reason != "" || p.Domain != "www.example.test" || p.User != "exwww01" ||
		!slices.Equal(p.Names, []string{"www.example.test"}) {
		t.Errorf("site simple : %+v", p)
	}
	if p := b.read(comment); p.Mode != proxyconf.ModeSimple {
		t.Errorf("un commentaire de plus ne change pas ce que le vhost sert : %+v", p)
	}
	if p := b.read(query); p.Mode != proxyconf.ModeManual || p.Config != nil || p.Reason != MsgNotConvertible {
		t.Errorf("adresse avec des arguments : %+v", p)
	}
	if p := b.read(hand); p.Mode != proxyconf.ModeManual || p.Config != nil || p.Reason != MsgManualVhost {
		t.Errorf("vhost modifié à la main : %+v", p)
	}
	if got := b.commands(); got != "" {
		t.Errorf("lire a lancé : %s", got)
	}
	for i, id := range []int64{www, query, hand} {
		b.unchanged("lecture", id, before[i])
	}

	if err := b.svc.Save(ctx, www, "admin", p.Config); err != nil {
		t.Fatal(err)
	}
	p = b.read(www)
	if p.Mode != proxyconf.ModeConfigured || p.UpdatedBy != "admin" || p.UpdatedAt.IsZero() || p.Config.SimpleURL() != "http://192.0.2.10:8080" {
		t.Errorf("site configuré : %+v", p)
	}
	// Un document illisible est une erreur, jamais un site simple.
	b.exec(`UPDATE w3panel_site_proxy SET document = '{' WHERE site_id = ?`, www)
	if p, err := b.svc.Read(ctx, www); err == nil {
		t.Errorf("document illisible lu : %+v", p)
	}
	// Et l'on peut en sortir.
	if err := b.svc.Reset(ctx, www); err != nil {
		t.Errorf("retour au vhost simple avec un document illisible : %v", err)
	}
	b.unchanged("retour au vhost simple", www, before[0])

	// Un site d'un autre type n'a pas d'état.
	b.exec(`UPDATE site SET type = 'static' WHERE id = ?`, query)
	if _, err := b.svc.Read(ctx, query); codeOf(err) != proxyconf.CodeNotProxy {
		t.Errorf("site statique : %v", err)
	}
}

// Décision D1 : un site simple devient configuré à son premier enregistrement, en une écriture,
// avec les réglages envoyés (cache compris) ; l'enregistrement suivant garde le document d'avant.
func TestFirstSaveConverts(t *testing.T) {
	b := setup(t)
	id := b.add("www.example.test", "exwww01", "http://192.0.2.10:8080")
	simple := b.state(id)
	_, vs := b.site(id)
	redirect := vhost.RenderNames(resources.RedirectVhost, vs)

	c := b.read(id).Config
	c.Groups[0].Backends = append(c.Groups[0].Backends, proxyconf.Backend{Host: "192.0.2.11", Port: 8080, Weight: 2, Role: proxyconf.RoleActive})
	c.Cache = &proxyconf.Cache{Enabled: true, Rules: []proxyconf.CacheRule{{Path: "/", Duration: 300}}, Exclude: []string{}, Cookies: []string{}, SizeMiB: 32}
	if err := b.svc.Save(ctx, id, "admin", c); err != nil {
		t.Fatal(err)
	}
	got := b.state(id)
	if !strings.HasPrefix(got.template, redirect+proxyconf.Marker) || !strings.Contains(got.file, "server 192.0.2.11:8080 weight=2") || got.zone == "" ||
		got.document == "" || got.previous != "" || got.by != "admin" || got.url != simple.url {
		t.Fatalf("premier enregistrement : %+v", got)
	}
	// La zone avant le vhost qui la cite, puis une seule écriture de vhost.
	if cmds := b.commands(); strings.Count(cmds, "écriture de exwww01.conf") != 1 || !strings.Contains(cmds, "cache") || strings.Index(cmds, "cache") > strings.Index(cmds, "écriture de exwww01.conf") {
		t.Errorf("commandes : %s", cmds)
	}

	c = b.read(id).Config.Clone()
	c.Groups[0].Backends[0].Host = "192.0.2.99"
	if err := b.svc.Save(ctx, id, "manager", c); err != nil {
		t.Fatal(err)
	}
	next := b.state(id)
	if next.previous != got.document || next.document == got.document || next.by != "manager" || next.url != "http://192.0.2.99:8080" {
		t.Errorf("deuxième enregistrement : %+v", next)
	}

	// Retour (D2) : vhost simple vers le premier backend, configuration et cache effacés.
	if err := b.svc.Reset(ctx, id); err != nil {
		t.Fatal(err)
	}
	back := b.state(id)
	if back.template != simple.template || back.url != "http://192.0.2.99:8080" || back.file != strings.ReplaceAll(simple.file, "192.0.2.10", "192.0.2.99") || back.document != "" || back.zone != "" {
		t.Errorf("retour au vhost simple : %+v", back)
	}
	if p := b.read(id); p.Mode != proxyconf.ModeSimple || p.Config.Cache != nil {
		t.Errorf("après le retour : %+v", p)
	}
	b.run.Reset()
	if err := b.svc.Reset(ctx, id); codeOf(err) != proxyconf.CodeNotHeld || b.commands() != "" {
		t.Errorf("retour d'un site simple : %v, commandes %s", err, b.commands())
	}
}

// Décision D5 : un vhost manuel n'est jamais remplacé par un enregistrement, seulement sur demande
// explicite, qui lui donne le vhost généré d'un site neuf ; une adresse qu'un document ne sait pas
// dire est refusée même alors.
func TestManualVhostNeedsAnExplicitRequest(t *testing.T) {
	b := setup(t)
	id := b.add("www.example.test", "exwww01", "http://192.0.2.10:8080")
	want := b.add("www.example.net", "exnet01", "http://192.0.2.10:8080")
	if err := b.svc.Generate(ctx, want, "", false); err != nil {
		t.Fatal(err)
	}
	b.edit(id, "# tout autre chose\nserver {\n  {{server_name}}\n  location / { return 204; }\n}\n")
	manual := b.state(id)
	c, err := proxyconf.FromSimpleURL("http://192.0.2.10:8080")
	if err != nil {
		t.Fatal(err)
	}
	if err := b.svc.Save(ctx, id, "admin", c); codeOf(err) != proxyconf.CodeManualVhost {
		t.Errorf("enregistrement sur un vhost manuel : %v", err)
	}
	if err := b.svc.Generate(ctx, id, "admin", false); codeOf(err) != proxyconf.CodeManualVhost {
		t.Errorf("conversion d'un vhost manuel : %v", err)
	}
	if got := b.commands(); got != "" {
		t.Errorf("commandes : %s", got)
	}
	b.unchanged("vhost manuel", id, manual)

	if err := b.svc.Generate(ctx, id, "admin", true); err != nil {
		t.Fatal(err)
	}
	got := b.state(id)
	like := strings.NewReplacer("example.net", "example.test", "exnet01", "exwww01").Replace(b.state(want).file)
	like = strings.ReplaceAll(like, "rproxy_2_", "rproxy_1_")
	if got.file != like || b.read(id).Mode != proxyconf.ModeConfigured {
		t.Errorf("vhost généré différent de celui d'un site neuf\n--- attendu\n%s\n--- obtenu\n%s", like, got.file)
	}
	// Déjà configuré : rien à faire.
	b.run.Reset()
	if err := b.svc.Generate(ctx, id, "autre", true); err != nil || b.commands() != "" {
		t.Errorf("site déjà configuré : %v, commandes %s", err, b.commands())
	}
	b.unchanged("site déjà configuré", id, got)

	query := b.add("q.example.test", "exq01", "http://192.0.2.10:8080/app?x=1")
	before := b.state(query)
	if err := b.svc.Generate(ctx, query, "admin", true); codeOf(err) != proxyconf.CodeInvalid {
		t.Errorf("adresse avec des arguments : %v", err)
	}
	b.unchanged("adresse avec des arguments", query, before)
}

// Un refus de nginx ou de la base, au premier enregistrement comme au retour, ne laisse rien :
// vhost, adresse, document et zone restent ceux d'avant.
func TestFailureKeepsEverything(t *testing.T) {
	b := setup(t)
	id := b.add("www.example.test", "exwww01", "http://192.0.2.10:8080")
	simple := b.state(id)
	c := b.read(id).Config
	c.Cache = &proxyconf.Cache{Enabled: true, Rules: []proxyconf.CacheRule{{Path: "/", Duration: 300}}, Exclude: []string{}, Cookies: []string{}}
	for _, way := range []string{"enregistrement", "retour"} {
		do, before := func() error { return b.svc.Save(ctx, id, "admin", c.Clone()) }, simple
		if way == "retour" {
			if err := do(); err != nil {
				t.Fatal(err)
			}
			do, before = func() error { return b.svc.Reset(ctx, id) }, b.state(id)
		}
		b.run.refuse = nginxRefuses
		if err := do(); codeOf(err) != proxyconf.CodeVhostFailed {
			t.Errorf("%s refusé par nginx : %v", way, err)
		}
		b.run.refuse = nil
		b.unchanged(way+" refusé par nginx", id, before)
		b.exec(`CREATE TRIGGER refuse BEFORE UPDATE OF vhost_template ON site BEGIN SELECT RAISE(ABORT, 'base'); END`)
		if err := do(); err == nil {
			t.Errorf("%s : base en panne, réussite annoncée", way)
		}
		b.exec(`DROP TRIGGER refuse`)
		b.unchanged(way+", base en panne", id, before)
	}
}

// Le document part avec le site. Sans module nommé, aucune case n'est écrite ; avec un module
// (jusqu'au lot R3), sa case suit le document.
func TestDocumentRow(t *testing.T) {
	b := setup(t)
	id := b.add("www.example.test", "exwww01", "http://192.0.2.10:8080")
	count := func(table string) (n int) {
		t.Helper()
		if err := b.db.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if err := b.svc.Generate(ctx, id, "", false); err != nil {
		t.Fatal(err)
	}
	if count("w3panel_site_proxy") != 1 || count("w3panel_module_site") != 0 {
		t.Error("sans module : document absent, ou case écrite")
	}
	b.svc.Module = "advproxy"
	if err := b.svc.Save(ctx, id, "admin", b.read(id).Config); err != nil || count("w3panel_module_site") != 1 {
		t.Errorf("avec un module : case absente (%v)", err)
	}
	if err := b.svc.Reset(ctx, id); err != nil || count("w3panel_module_site") != 0 || count("w3panel_site_proxy") != 0 {
		t.Errorf("retour : reste une case ou un document (%v)", err)
	}
	b.svc.Module = ""
	if err := b.svc.Generate(ctx, id, "", false); err != nil {
		t.Fatal(err)
	}
	b.exec(`DELETE FROM site WHERE id = ?`, id)
	if count("w3panel_site_proxy") != 0 {
		t.Error("document d'un site supprimé gardé")
	}
}

// Bornes de la taille du cache : celles de root. Une taille que le document accepte, root l'accepte ;
// la purge calcule la clé écrite dans le vhost.
func TestCacheBoundsAreThoseOfRoot(t *testing.T) {
	if proxyconf.MinCacheMiB != rootop.CacheMinMiB || proxyconf.MaxCacheMiB != rootop.CacheMaxMiB {
		t.Errorf("bornes de la taille : document %d à %d, root %d à %d", proxyconf.MinCacheMiB, proxyconf.MaxCacheMiB, rootop.CacheMinMiB, rootop.CacheMaxMiB)
	}
	if rootop.CacheKeyPrefix != "https" {
		t.Error("forme de la clé du cache changée : la purge ne la retrouverait plus")
	}
}
