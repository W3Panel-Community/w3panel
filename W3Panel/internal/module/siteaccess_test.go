package module

import (
	"testing"
	"time"
)

// tabbed : module d'essai avec un onglet de site.
type tabbed struct{ fake }

func (tabbed) SiteTabs() []Tab { return []Tab{{Key: "x", Label: "X", Icon: "list", Page: "x"}} }

// G-350 : seul un module à onglet de site est permis site par site ; permis seulement s'il est
// activé et coché ; remplacement en bloc (ajouts et retraits rendus) ; lignes retirées avec le
// site.
func TestSiteAccess(t *testing.T) {
	if PerSite(&fake{name: "plain"}) || !PerSite(&tabbed{fake{name: "tab"}}) {
		t.Fatal("PerSite")
	}
	db := openDB(t)
	var ids []int64
	for _, d := range []string{"a.test", "b.test", "c.test"} {
		res, err := db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
			VALUES ('2026-12-02 00:00:00', '2026-12-02 00:00:00', 'php', ?, '', ?, 0, '', 0, 0)`, d, d[:1])
		if err != nil {
			t.Fatal(err)
		}
		id, _ := res.LastInsertId()
		ids = append(ids, id)
	}
	now := time.Now()
	if ok, _ := SiteUsable(ctx, db, "git", ids[0]); ok {
		t.Fatal("permis sans case ni activation")
	}
	if err := SetSiteAllowed(ctx, db, "git", ids[0], true, now); err != nil {
		t.Fatal(err)
	}
	SetSiteAllowed(ctx, db, "git", ids[0], true, now) // déjà permis : sans erreur
	if ok, _ := SiteUsable(ctx, db, "git", ids[0]); ok {
		t.Fatal("permis alors que le module est désactivé")
	}
	db.Exec(`INSERT INTO config ("key", value) VALUES ('module.git.enabled', '1')`)
	if ok, _ := SiteUsable(ctx, db, "git", ids[0]); !ok {
		t.Fatal("activé et coché : non permis")
	}
	if ok, found, _ := SiteUsableByDomain(ctx, db, "git", "b.test"); ok || !found {
		t.Fatal("site non coché permis")
	}
	if _, found, _ := SiteUsableByDomain(ctx, db, "git", "absent.test"); found {
		t.Fatal("site inconnu trouvé")
	}
	added, removed, err := ReplaceSiteAccess(ctx, db, map[string]map[int64]bool{"git": {ids[1]: true, ids[2]: true}, "console": {ids[0]: true}}, now)
	if err != nil || len(added["git"]) != 2 || len(removed["git"]) != 1 || removed["git"][0] != ids[0] || len(added["console"]) != 1 {
		t.Fatalf("remplacement : %v %v %v", added, removed, err)
	}
	got, _ := SitesAllowed(ctx, db, "git")
	if len(got) != 2 || !got[ids[1]] || !got[ids[2]] {
		t.Fatalf("sites permis : %v", got)
	}
	db.Exec(`DELETE FROM site WHERE id = ?`, ids[1])
	if got, _ = SitesAllowed(ctx, db, "git"); len(got) != 1 {
		t.Fatalf("ligne d'un site supprimé : %v", got)
	}
}
