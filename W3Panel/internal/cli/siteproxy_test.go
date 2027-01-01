package cli

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"w3panel/internal/proxyconf"
	"w3panel/internal/site"
	"w3panel/internal/siteops"
	"w3panel/internal/siteproxy"
	"w3panel/internal/system"
	"w3panel/internal/vhost"
	"w3panel/resources"
)

// G-490 (lot R2) : lire, remplacer, effacer la configuration d'un reverse proxy et vider son cache
// par wpanelctl. « show » rend un document qu'« apply » relit tel quel ; un refus se dit, avec le
// code 1, et ne change rien ; « reset » demande un accord.
func TestSiteReverseProxyCommands(t *testing.T) {
	h := newHarness(t)
	h.now = time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	fake := &system.Fake{}
	ops := &siteops.Ops{DB: h.db, Run: fake, VhostDir: t.TempDir(), Now: func() time.Time { return h.now }, Resolvers: func() []string { return []string{"192.0.2.53"} }}
	if _, err := h.db.Exec(`INSERT INTO vhost_template (created_at, updated_at, name, template, php_version, type) VALUES ('2027-01-01 00:00:00', '2027-01-01 00:00:00', 'ReverseProxy', ?, '', 1)`, resources.ReverseProxyVhost); err != nil {
		t.Fatal(err)
	}
	res, err := h.db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache, reverse_proxy_url, names_by_account)
		VALUES ('2027-01-01 00:00:00', '2027-01-01 00:00:00', 'reverse-proxy', 'proxy.example.test', 'proxy.example.test', 'exprox01', 0, '', 0, 0, 'http://192.0.2.10:8080', 1)`)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	st, err := site.Repo{DB: h.db}.ByID(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	vs, err := ops.VhostSite(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	h.db.Exec(`UPDATE site SET vhost_template = ? WHERE id = ?`, vhost.RenderNames(resources.ReverseProxyVhost, vs), id)
	h.db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2027-01-01 00:00:00', '2027-01-01 00:00:00', 'static', 'static.example.test', 'static.example.test', 'exstat01', 0, 'server { }', 0, 0)`)

	caller, tty := "root", false
	run := func(stdin string, args ...string) (int, string) {
		var out bytes.Buffer
		e := &Env{Out: &out, Err: &out, In: strings.NewReader(stdin), IsTTY: tty, DB: h.db, Caller: caller, Now: func() time.Time { return h.now }, AppName: "W3Panel CLI", Registry: Registry(), Ops: ops}
		return Run(ctx, e, args), out.String()
	}
	type state struct{ template, document, by string }
	now := func() (s state) {
		if err := h.db.QueryRow(`SELECT s.vhost_template, COALESCE(p.document, ''), COALESCE(p.updated_by, '') FROM site s LEFT JOIN w3panel_site_proxy p ON p.site_id = s.id WHERE s.id = ?`, id).Scan(&s.template, &s.document, &s.by); err != nil {
			t.Fatal(err)
		}
		return s
	}
	const show, apply, reset, purge, domain = "site:reverse-proxy:show", "site:reverse-proxy:apply", "site:reverse-proxy:reset", "site:reverse-proxy:cache:purge", "--domainName=proxy.example.test"
	all := []string{show, apply, reset, purge}

	// Réservées à root.
	for _, who := range []string{"exprox01", "wpanel"} {
		caller = who
		for _, name := range all {
			if code, out := run("", name, domain); code == 0 || !strings.Contains(out, "is not defined") {
				t.Errorf("%s par %s : %d %q", name, who, code, out)
			}
		}
	}
	caller = "root"

	// Site jamais réglé : show rend le document de son adresse ; rien à effacer, aucun cache.
	simple := now()
	code, shown := run("", show, domain)
	c, err := proxyconf.Parse([]byte(shown))
	if code != 0 || err != nil || c.Groups[0].Backends[0].Host != "192.0.2.10" || !strings.Contains(shown, "\n  \"groups\": [") || now() != simple {
		t.Fatalf("show : %d %v\n%s", code, err, shown)
	}
	if code, out := run("", reset, domain, "--force"); code != 1 || !strings.Contains(out, proxyconf.MsgNotConfigured) {
		t.Errorf("reset d'un site simple : %d %q", code, out)
	}
	if code, out := run("", purge, domain); code != 1 || !strings.Contains(out, siteproxy.MsgNoCache) {
		t.Errorf("purge sans cache : %d %q", code, out)
	}

	// Le document montré, appliqué deux fois : la seconde ne change rien.
	if code, out := run(shown, apply, domain); code != 0 || !strings.Contains(out, "has been applied") {
		t.Fatalf("apply : %d %q", code, out)
	}
	first := now()
	if first.by != "wpanelctl:root" || first.document == "" {
		t.Fatalf("premier document : %+v", first)
	}
	_, again := run("", show, domain)
	if code, _ := run(again, apply, domain); code != 0 || again != shown || now() != first {
		t.Errorf("apply du document montré : %d\n%+v\n%+v", code, first, now())
	}

	// Refus : dits, code 1, rien ne change.
	bad := c.Clone()
	bad.Groups[0].Method = "fastest"
	badDoc, _ := bad.Encode()
	for name, tc := range map[string]struct{ stdin, want string }{
		"pas du JSON":      {"server { }", "The configuration is not valid JSON of the expected form."},
		"entrée vide":      {"", "The configuration is not valid JSON of the expected form."},
		"champ inconnu":    {`{"version":1,"groups":[],"rules":[],"include":"/etc/passwd"}`, "The configuration is not valid JSON of the expected form."},
		"méthode inconnue": {string(badDoc), "This balancing method is not available."},
		"trop grand":       {`{"version":1,"groups":[],"rules":[],"cache":null}` + strings.Repeat(" ", proxyconf.MaxDocument), "The configuration is too large."},
	} {
		fake.Reset()
		if code, out := run(tc.stdin, apply, domain); code != 1 || !strings.Contains(out, tc.want) || len(fake.Snapshot()) != 0 || now() != first {
			t.Errorf("%s : %d %q, commandes %v", name, code, out, fake.Names())
		}
	}

	// Cache : purge du site, d'une adresse, refus du nom d'un autre site.
	c.Rules[0].Preset = proxyconf.PresetHTTP
	c.Cache = &proxyconf.Cache{Enabled: true, Rules: []proxyconf.CacheRule{{Path: "/", Duration: 300}}, Exclude: []string{}, Cookies: []string{}, Stale: true}
	cached, _ := c.Encode()
	if code, out := run(string(cached), apply, domain); code != 0 {
		t.Fatalf("cache : %d %q", code, out)
	}
	if code, out := run("", purge, domain); code != 0 || !strings.Contains(out, "The cache has been emptied.") {
		t.Errorf("purge : %d %q", code, out)
	}
	if code, out := run("", purge, domain, "--address=/page?x=1"); code != 0 || !strings.Contains(out, "removed from the cache") {
		t.Errorf("purge d'une adresse : %d %q", code, out)
	}
	if code, out := run("", purge, domain, "--address=https://static.example.test/"); code != 1 || !strings.Contains(out, proxyconf.MsgPurgeHost) {
		t.Errorf("purge d'un autre nom : %d %q", code, out)
	}

	// Retour au vhost simple : accord demandé, puis configuration effacée.
	held := now()
	if code, out := run("", reset, domain); code != 1 || !strings.Contains(out, "--force") || now() != held {
		t.Errorf("reset sans accord : %d %q", code, out)
	}
	tty = true
	if code, _ := run("no\n", reset, domain); code != 0 || now() != held {
		t.Errorf("reset refusé à la question : %d", code)
	}
	tty = false
	if code, out := run("", reset, domain, "--force"); code != 0 || !strings.Contains(out, "simple vhost again") {
		t.Fatalf("reset : %d %q", code, out)
	}
	if got := now(); got != simple {
		t.Errorf("reset : %+v, attendu %+v", got, simple)
	}

	// Site d'un autre type, inconnu, ou option absente.
	for _, name := range all {
		args := []string{name, "--domainName=static.example.test"}
		if name == reset {
			args = append(args, "--force")
		}
		if code, out := run(shown, args...); code != 1 || !strings.Contains(out, siteproxy.MsgNotProxy) {
			t.Errorf("%s, autre type de site : %d %q", name, code, out)
		}
		if code, _ := run(shown, name, "--domainName=absent.example.test"); code != 1 {
			t.Errorf("%s, site inconnu accepté", name)
		}
		if code, _ := run(shown, name); code == 0 {
			t.Errorf("%s sans --domainName accepté", name)
		}
	}
	for event, want := range map[string]int{siteproxy.EventDocument: 3, siteproxy.EventCachePurge: 2, siteproxy.EventReset: 1} {
		var n int
		h.db.QueryRow(`SELECT COUNT(*) FROM event WHERE event_name = ?`, event).Scan(&n)
		if n != want {
			t.Errorf("%s : %d événements, attendu %d", event, n, want)
		}
	}
}
