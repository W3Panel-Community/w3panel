package module

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// proxyFake : module d'essai qui tient des vhosts.
type proxyFake struct{ fake }

func (f *proxyFake) RegisterProxy(ProxyHost)                     {}
func (f *proxyFake) NewSiteCard() NewSiteCard                    { return NewSiteCard{} }
func (f *proxyFake) TakeSite(context.Context, int64, bool) error { return nil }
func (f *proxyFake) ReleaseSite(context.Context, int64) error    { return nil }

// G-480 : écrire le vhost de sites est réservé au seul module « advproxy ».
func TestProxyReservedToClosedList(t *testing.T) {
	r := &Registry{}
	for _, n := range []string{"git", "mcp", "staging", "demo", "advproxyx", "proxy"} {
		if err := r.Add(&proxyFake{fake{name: n}}); err == nil {
			t.Errorf("vhosts de reverse proxys donnés à %q", n)
		}
		if IsProxyModule(n) {
			t.Errorf("%q compté parmi les modules qui tiennent des vhosts", n)
		}
	}
	if err := r.Add(&proxyFake{fake{name: "advproxy"}}); err != nil {
		t.Fatal(err)
	}
	if len(proxyModules) != 1 || !IsProxyModule("advproxy") {
		t.Fatalf("liste fermée élargie sans essai : %v", proxyModules)
	}
}

// G-480 : le module qui tient le vhost d'un site se lit dans la base seule (case du site pour un
// module de la liste fermée), que le module soit activé ou non, compilé ou non : un vhost généré
// ne redevient modifiable à la main qu'une fois le site rendu. La case d'un autre module ne
// compte pas.
func TestVhostOwner(t *testing.T) {
	db := openDB(t)
	res, err := db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2027-01-01 00:00:00', '2027-01-01 00:00:00', 'reverse-proxy', 'app.example.test', '', 'exapp01', 0, '', 0, 0)`)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	owner := func() string {
		t.Helper()
		o, err := VhostOwner(ctx, db, id)
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	if got := owner(); got != "" {
		t.Fatalf("site libre tenu par %q", got)
	}
	now := time.Now()
	if err := SetSiteAllowed(ctx, db, "git", id, true, now); err != nil {
		t.Fatal(err)
	}
	if got := owner(); got != "" {
		t.Fatalf("la case d'un autre module fait tenir le vhost par %q", got)
	}
	if err := SetSiteAllowed(ctx, db, "advproxy", id, true, now); err != nil {
		t.Fatal(err)
	}
	if on, _ := Enabled(ctx, db, "advproxy"); on {
		t.Fatal("module activé sans l'avoir été")
	}
	if got := owner(); got != "advproxy" {
		t.Fatalf("site coché pour un module désactivé : tenu par %q", got)
	}
	if err := SetSiteAllowed(ctx, db, "advproxy", id, false, now); err != nil {
		t.Fatal(err)
	}
	if got := owner(); got != "" {
		t.Fatalf("site rendu encore tenu par %q", got)
	}
}

// G-480 : un module qui tient encore des vhosts n'est pas désactivé ; il l'est une fois ses sites
// rendus. Un module ordinaire se désactive avec ses sites cochés, comme avant.
func TestProxyModuleKeepsRunningWhileItHoldsSites(t *testing.T) {
	db := openDB(t)
	r := &Registry{}
	if err := r.Add(&proxyFake{fake{name: "advproxy"}}); err != nil {
		t.Fatal(err)
	}
	if err := r.Add(&tabbed{fake{name: "git"}}); err != nil {
		t.Fatal(err)
	}
	mgr := &Manager{DB: db, Registry: r}
	res, err := db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2027-01-01 00:00:00', '2027-01-01 00:00:00', 'reverse-proxy', 'app.example.test', '', 'exapp01', 0, '', 0, 0)`)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	now := time.Now()
	for _, name := range []string{"advproxy", "git"} {
		if _, err := mgr.Enable(ctx, name); err != nil {
			t.Fatal(err)
		}
		if err := SetSiteAllowed(ctx, db, name, id, true, now); err != nil {
			t.Fatal(err)
		}
	}
	if err := mgr.Disable(ctx, "git"); err != nil {
		t.Fatalf("module ordinaire : %v", err)
	}
	if err := mgr.Disable(ctx, "advproxy"); !errors.Is(err, ErrHoldsSites) {
		t.Fatalf("désactivé avec un vhost tenu : %v", err)
	}
	if on, _ := Enabled(ctx, db, "advproxy"); !on {
		t.Fatal("module désactivé malgré le refus")
	}
	if err := SetSiteAllowed(ctx, db, "advproxy", id, false, now); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Disable(ctx, "advproxy"); err != nil {
		t.Fatal(err)
	}
	if on, _ := Enabled(ctx, db, "advproxy"); on {
		t.Fatal("module resté activé")
	}
}

// La ligne du module sépare, dans le modèle enregistré, le bloc de redirection du site de ce que
// le module écrit : une seule ligne, en commentaire nginx, propre à chaque module.
func TestProxyMarker(t *testing.T) {
	m := ProxyMarker("advproxy")
	if !strings.HasPrefix(m, "# ") || strings.Count(m, "\n") != 1 || !strings.HasSuffix(m, "\n") || !strings.Contains(m, "advproxy") || m == ProxyMarker("other") {
		t.Fatalf("ligne du module : %q", m)
	}
}

// Un refus se dit dans la langue de l'utilisateur, suivi du détail technique tel quel.
func TestProxyErrorText(t *testing.T) {
	e := &ProxyError{Code: ProxyVhostFailed, Message: "nginx refused.", Detail: "line 12"}
	tr := func(s string) string { return "[" + s + "]" }
	if e.Error() != "nginx refused. line 12" || e.Text(tr) != "[nginx refused.] line 12" || e.Text(nil) != e.Error() {
		t.Fatalf("texte du refus : %q %q", e.Error(), e.Text(tr))
	}
	if e := (&ProxyError{Message: "m"}); e.Error() != "m" || e.Text(tr) != "[m]" {
		t.Fatal("refus sans détail")
	}
}

// proxyTabs : module qui tient des vhosts et dont l'onglet vaudrait pour tous les types.
type proxyTabs struct{ proxyFake }

func (proxyTabs) SiteTabs() []Tab { return []Tab{{Key: "x", Label: "X", Icon: "list", Page: "x"}} }

// G-480 : un module qui tient des vhosts n'est jamais coché d'office sur un nouveau site, même
// avec le réglage « nouveaux sites » mis à la main : sa case ne change qu'avec le vhost du site.
func TestProxyModuleNeverAllowedOnNewSites(t *testing.T) {
	db := openDB(t)
	r := &Registry{}
	if err := r.Add(&proxyTabs{proxyFake{fake{name: "advproxy"}}}); err != nil {
		t.Fatal(err)
	}
	if err := r.Add(&tabbed{fake{name: "git"}}); err != nil {
		t.Fatal(err)
	}
	mgr := &Manager{DB: db, Registry: r}
	for _, name := range []string{"advproxy", "git"} {
		if _, err := mgr.Enable(ctx, name); err != nil {
			t.Fatal(err)
		}
		if err := SetNewSites(ctx, db, name, true); err != nil {
			t.Fatal(err)
		}
	}
	res, err := db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2027-01-01 00:00:00', '2027-01-01 00:00:00', 'php', 'www.example.test', '', 'exwww01', 0, '', 0, 0)`)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	if err := AllowNewSite(ctx, db, r, id, "php", time.Now()); err != nil {
		t.Fatal(err)
	}
	if ok, _ := SiteAllowed(ctx, db, "git", id); !ok {
		t.Fatal("module ordinaire non coché d'office")
	}
	if owner, _ := VhostOwner(ctx, db, id); owner != "" {
		t.Fatalf("nouveau site confié d'office à %q", owner)
	}
}
