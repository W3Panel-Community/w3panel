package sitedomain

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"w3panel/internal/store"
)

var ctx = context.Background()

func openDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	return db
}

func addSite(t *testing.T, db *store.DB, domain, user string) int64 {
	t.Helper()
	res, err := db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2026-12-02 00:00:00', '2026-12-02 00:00:00', 'php', ?, ?, ?, 0, '', 0, 0)`, domain, domain, user)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	return id
}

func addAlias(t *testing.T, db *store.DB, siteID int64, name string) {
	t.Helper()
	if _, err := db.Exec(`INSERT INTO w3panel_site_domain (site_id, name, redirect, created_at) VALUES (?, ?, 0, '2026-12-02 00:00:00')`, siteID, name); err != nil {
		t.Fatal(err)
	}
}

// G-343 : forme d'un nom, jokers seulement s'ils sont permis, jamais sur un suffixe public.
func TestValid(t *testing.T) {
	for _, c := range []struct {
		name     string
		wildcard bool
		want     bool
	}{
		{"example.com", false, true},
		{"shop.example.co.uk", false, true},
		{"example", false, false},
		{"co.uk", false, false},
		{"exa_mple.com", false, false},
		{"192.168.1.10", false, false},
		{"*.example.com", false, false},
		{"*.example.com", true, true},
		{"*.shop.example.com", true, true},
		{"*.co.uk", true, false},
		{"*.*.example.com", true, false},
		{"a*.example.com", true, false},
	} {
		if got := Valid(c.name, c.wildcard); got != c.want {
			t.Errorf("Valid(%q, %v) = %v, %v attendu", c.name, c.wildcard, got, c.want)
		}
	}
	if Normalize("  WWW.Example.COM. ") != "www.example.com" {
		t.Error("Normalize : minuscules, sans espaces ni point final")
	}
}

// G-343 : noms implicites d'un site (domaine et forme redirigée).
func TestImplicit(t *testing.T) {
	for d, want := range map[string]string{
		"example.com":      "example.com www.example.com",
		"www.example.com":  "www.example.com example.com",
		"shop.example.com": "shop.example.com",
	} {
		got := Implicit(d)
		s := ""
		for i, n := range got {
			if i > 0 {
				s += " "
			}
			s += n
		}
		if s != want {
			t.Errorf("Implicit(%q) = %q, %q attendu", d, s, want)
		}
	}
}

// G-343 : un nom exact est refusé s'il est le domaine du panneau, le domaine ou la forme
// redirigée d'un site, l'alias d'un site (le sien compris), ou couvert par le joker d'un autre
// site ; le joker de son propre site ne le bloque pas.
func TestCheckExact(t *testing.T) {
	db := openDB(t)
	a := addSite(t, db, "example.com", "exa")
	b := addSite(t, db, "www.other.org", "oth")
	c := addSite(t, db, "shop.test.net", "sho")
	addAlias(t, db, c, "alias.test.net")
	addAlias(t, db, b, "*.wild.org")
	if _, err := db.Exec(`INSERT INTO config ("key", value) VALUES ('custom_domain', 'Panel.Example.net')`); err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		name   string
		scope  Scope
		panel  bool
		siteID int64
	}{
		{"panel.example.net", Scope{}, true, 0},
		{"example.com", Scope{}, false, a},
		{"www.example.com", Scope{}, false, a},
		{"other.org", Scope{}, false, b},
		{"www.other.org", Scope{}, false, b},
		{"alias.test.net", Scope{SiteID: c}, false, c},
		{"x.wild.org", Scope{}, false, b},
		{"a.b.wild.org", Scope{SiteID: a}, false, b},
		{"wild.org", Scope{SiteID: a}, false, b},
	} {
		got, err := Check(ctx, db, x.name, x.scope)
		if err != nil {
			t.Fatal(err)
		}
		if got == nil || got.Panel != x.panel || got.SiteID != x.siteID {
			t.Errorf("Check(%q) = %+v, panneau=%v site=%d attendu", x.name, got, x.panel, x.siteID)
		}
	}
	for _, x := range []struct {
		name  string
		scope Scope
	}{
		{"panel.example.net", Scope{IgnorePanel: true}},
		{"blog.example.com", Scope{}},
		{"test.net", Scope{}},
		{"x.wild.org", Scope{SiteID: b}},
		{"wild.org", Scope{SiteID: b}},
	} {
		if got, err := Check(ctx, db, x.name, x.scope); err != nil || got != nil {
			t.Errorf("Check(%q, %+v) = %+v, %v : nom libre attendu", x.name, x.scope, got, err)
		}
	}
}

// G-343 : un joker est refusé s'il couvre le domaine du panneau, s'il existe déjà, si sa base
// ou un nom sous elle appartient à un autre site, ou si le joker d'un autre site le couvre.
func TestCheckWildcard(t *testing.T) {
	db := openDB(t)
	a := addSite(t, db, "example.com", "exa")
	b := addSite(t, db, "shop.store.io", "sto")
	c := addSite(t, db, "site.free.dev", "fre")
	addAlias(t, db, b, "*.wild.org")
	addAlias(t, db, c, "named.mine.fr")
	if _, err := db.Exec(`INSERT INTO config ("key", value) VALUES ('custom_domain', 'panel.host.eu')`); err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		name   string
		scope  Scope
		panel  bool
		siteID int64
	}{
		{"*.host.eu", Scope{SiteID: a}, true, 0},
		{"*.wild.org", Scope{SiteID: b}, false, b},
		{"*.wild.org", Scope{SiteID: a}, false, b},
		{"*.x.wild.org", Scope{SiteID: a}, false, b},
		{"*.store.io", Scope{SiteID: a}, false, b},
		{"*.example.com", Scope{SiteID: b}, false, a},
		{"*.mine.fr", Scope{SiteID: a}, false, c},
	} {
		got, err := Check(ctx, db, x.name, x.scope)
		if err != nil {
			t.Fatal(err)
		}
		if got == nil || got.Panel != x.panel || got.SiteID != x.siteID {
			t.Errorf("Check(%q, site %d) = %+v, panneau=%v site=%d attendu", x.name, x.scope.SiteID, got, x.panel, x.siteID)
		}
	}
	for _, x := range []struct {
		name  string
		scope Scope
	}{
		{"*.example.com", Scope{SiteID: a}},
		{"*.store.io", Scope{SiteID: b}},
		{"*.mine.fr", Scope{SiteID: c}},
		{"*.host.eu", Scope{SiteID: a, IgnorePanel: true}},
		{"*.libre.net", Scope{}},
	} {
		if got, err := Check(ctx, db, x.name, x.scope); err != nil || got != nil {
			t.Errorf("Check(%q, %+v) = %+v, %v : joker libre attendu", x.name, x.scope, got, err)
		}
	}
}

// G-343 : un nom n'est qu'une fois dans la table (index unique), et les alias d'un site
// disparaissent avec lui.
func TestAliasesUniqueAndCascade(t *testing.T) {
	db := openDB(t)
	a := addSite(t, db, "example.com", "exa")
	b := addSite(t, db, "other.org", "oth")
	addAlias(t, db, a, "b.example.net")
	addAlias(t, db, a, "a.example.net")
	if _, err := db.Exec(`INSERT INTO w3panel_site_domain (site_id, name, redirect, created_at) VALUES (?, 'a.example.net', 0, '2026-12-02 00:00:00')`, b); err == nil {
		t.Error("un même nom accepté pour deux sites")
	}
	got, err := Aliases(ctx, db, a)
	if err != nil || len(got) != 2 || got[0].Name != "a.example.net" || got[1].Name != "b.example.net" {
		t.Fatalf("Aliases = %+v, %v", got, err)
	}
	if _, err := db.Exec(`DELETE FROM site WHERE id = ?`, a); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM w3panel_site_domain`).Scan(&n); err != nil || n != 0 {
		t.Errorf("alias restants après suppression du site : %d, %v", n, err)
	}
}
