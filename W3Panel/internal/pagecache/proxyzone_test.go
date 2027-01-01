package pagecache

import (
	"database/sql"
	"strings"
	"testing"
	"time"

	"w3panel/internal/rootop"
	"w3panel/internal/site"
)

// addProxy : reverse proxy du banc ; byAccount : site aux fichiers nommés d'après son compte.
func addProxy(t *testing.T, f fixture, domain, user string, byAccount bool) *site.Site {
	t.Helper()
	if _, err := f.db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache, reverse_proxy_url, names_by_account)
		VALUES ('2026-01-01 00:00:00', '2026-01-01 00:00:00', 'reverse-proxy', ?, ?, ?, 0, '', 0, 0, 'http://127.0.0.1:3000', ?)`, domain, domain, user, byAccount); err != nil {
		t.Fatal(err)
	}
	s, err := site.Repo{DB: f.db}.ByDomain(ctx, domain)
	if err != nil || s == nil {
		t.Fatalf("site %s : %v", domain, err)
	}
	return s
}

func setProxyZone(t *testing.T, f fixture, siteID int64, z *ProxyZone) {
	t.Helper()
	err := f.db.InTx(ctx, func(tx *sql.Tx) error { return SetProxyZone(ctx, tx, siteID, z, time.Now()) })
	if err != nil {
		t.Fatal(err)
	}
}

// G-483 : la zone d'un reverse proxy tenu par un module est déclarée avec celles du cache de
// pages, par la même commande de root, à la taille par défaut du serveur ou à la sienne. Elle
// part sans domaine ni jeton ; les lignes du cache de pages ne changent pas.
func TestProxyZones(t *testing.T) {
	f := setup(t)
	token := f.settings(t).Token
	if _, _, err := f.svc.Save(ctx, f.site, Input{Enabled: true, CacheLifetime: "3600"}); err != nil {
		t.Fatal(err)
	}
	a := addProxy(t, f, "api.example.org", "apiorg01", true)
	b := addProxy(t, f, "old.example.net", "oldnet01", false) // site non migré : clé par domaine
	if z, err := ProxyZoneOf(ctx, f.db, a.ID); z != nil || err != nil {
		t.Fatalf("zone d'un site sans cache : %v %v", z, err)
	}
	setProxyZone(t, f, a.ID, &ProxyZone{})
	setProxyZone(t, f, b.ID, &ProxyZone{SizeMiB: 64})
	if z, err := ProxyZoneOf(ctx, f.db, a.ID); err != nil || z == nil || z.SizeMiB != 0 {
		t.Errorf("zone à la taille par défaut : %+v %v", z, err)
	}
	if z, err := ProxyZoneOf(ctx, f.db, b.ID); err != nil || z == nil || z.SizeMiB != 64 {
		t.Errorf("zone à sa taille : %+v %v", z, err)
	}
	page := "www.example.com www.example.com 256 " + token + "\n"
	if err := f.svc.SyncZones(ctx); err != nil {
		t.Fatal(err)
	}
	if got, want := lastZones(t, f.fake.Calls), page+"apiorg01 - 256 - proxy\nold.example.net - 64 - proxy\n"; got != want {
		t.Errorf("zones :\n%s\nattendu :\n%s", got, want)
	}
	// La taille par défaut du serveur change : la zone sans taille propre la suit.
	if err := f.svc.SetDefaultSize(ctx, 512); err != nil {
		t.Fatal(err)
	}
	if got, want := lastZones(t, f.fake.Calls), "www.example.com www.example.com 512 "+token+"\napiorg01 - 512 - proxy\nold.example.net - 64 - proxy\n"; got != want {
		t.Errorf("zones après le changement de la taille par défaut :\n%s\nattendu :\n%s", got, want)
	}
	// Zone demandée avant que la base le dise (activation, changement de taille) : elle
	// remplace celle de même clé, elle ne la double pas (root refuserait toute la liste).
	z, err := f.svc.ProxyCacheZone(ctx, b, 128)
	if err != nil || z != (rootop.CacheZone{Key: "old.example.net", Domain: "-", SizeMiB: 128, Proxy: true}) {
		t.Fatalf("zone demandée : %+v %v", z, err)
	}
	if err := f.svc.SyncZonesWith(ctx, z); err != nil {
		t.Fatal(err)
	}
	if got := lastZones(t, f.fake.Calls); strings.Count(got, "old.example.net ") != 1 || !strings.Contains(got, "old.example.net - 128 - proxy\n") {
		t.Errorf("zone remplacée :\n%s", got)
	}
	c := addProxy(t, f, "new.example.org", "neworg01", true)
	if z, err = f.svc.ProxyCacheZone(ctx, c, 0); err != nil || z.SizeMiB != 512 || z.Key != "neworg01" || !z.Proxy {
		t.Fatalf("zone à la taille par défaut : %+v %v", z, err)
	}
	if err := f.svc.SyncZonesWith(ctx, z); err != nil {
		t.Fatal(err)
	}
	if got := lastZones(t, f.fake.Calls); !strings.HasSuffix(got, "old.example.net - 64 - proxy\nneworg01 - 512 - proxy\n") {
		t.Errorf("zone ajoutée :\n%s", got)
	}
	// Taille changée, puis zone retirée.
	setProxyZone(t, f, a.ID, &ProxyZone{SizeMiB: 32})
	setProxyZone(t, f, b.ID, nil)
	if z, _ := ProxyZoneOf(ctx, f.db, b.ID); z != nil {
		t.Errorf("zone retirée encore lue : %+v", z)
	}
	if err := f.svc.SyncZones(ctx); err != nil {
		t.Fatal(err)
	}
	if got, want := lastZones(t, f.fake.Calls), "www.example.com www.example.com 512 "+token+"\napiorg01 - 32 - proxy\n"; got != want {
		t.Errorf("zones :\n%s\nattendu :\n%s", got, want)
	}
	// Une taille hors des bornes, écrite à la main dans la base, ne part pas vers root : la
	// taille par défaut la remplace.
	if _, err := f.db.Exec(`UPDATE w3panel_site_proxy_cache SET size_mib = 4 WHERE site_id = ?`, a.ID); err != nil {
		t.Fatal(err)
	}
	if zones, err := f.svc.Zones(ctx); err != nil || len(zones) != 2 || zones[1].SizeMiB != 512 {
		t.Errorf("taille hors des bornes : %+v %v", zones, err)
	}
	// Site supprimé : sa ligne part avec lui, sa zone avec la réécriture des zones.
	if _, err := f.db.Exec(`DELETE FROM site WHERE id = ?`, a.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.SiteDeleted(ctx, a); err != nil {
		t.Fatal(err)
	}
	if got := lastZones(t, f.fake.Calls); got != "www.example.com www.example.com 512 "+token+"\n" {
		t.Errorf("zones après la suppression du site :\n%s", got)
	}
}

// Un site n'a qu'une zone : une ligne de reverse proxy sur un site qui a déjà une zone de cache
// de pages (base retouchée) ne double pas sa clé, que root refuserait pour tous les sites.
func TestProxyZoneNeverDoublesAKey(t *testing.T) {
	f := setup(t)
	if _, _, err := f.svc.Save(ctx, f.site, Input{Enabled: true, CacheLifetime: "3600"}); err != nil {
		t.Fatal(err)
	}
	setProxyZone(t, f, f.site.ID, &ProxyZone{})
	zones, err := f.svc.Zones(ctx)
	if err != nil || len(zones) != 1 || zones[0].Proxy {
		t.Errorf("zones : %+v %v", zones, err)
	}
}
