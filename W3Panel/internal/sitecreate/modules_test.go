package sitecreate

import (
	"context"
	"testing"

	"w3panel/internal/module"
	"w3panel/internal/site"
)

// tabModule : module d'essai à onglet sur tous les types de sites.
type tabModule struct{}

func (tabModule) Name() string                       { return "demo" }
func (tabModule) Title() string                      { return "Demo" }
func (tabModule) Description() string                { return "Module d'essai." }
func (tabModule) Requirements() []module.Requirement { return nil }
func (tabModule) Migrations() []module.Migration     { return nil }
func (tabModule) SiteTabs() []module.Tab {
	return []module.Tab{{Key: "demo", Label: "Demo", Icon: "list", Page: "demo"}}
}

// G-477 : un module réglé pour les nouveaux sites est permis dès la création, sauf sur un reverse
// proxy et sur une copie de Staging.
func TestCreateAllowsModulesOfNewSites(t *testing.T) {
	f := setup(t)
	reg := &module.Registry{}
	if err := reg.Add(tabModule{}); err != nil {
		t.Fatal(err)
	}
	f.c.Modules = reg
	if _, err := (&module.Manager{DB: f.db, Registry: reg}).Enable(ctx, "demo"); err != nil {
		t.Fatal(err)
	}
	if err := module.SetNewSites(ctx, f.db, "demo", true); err != nil {
		t.Fatal(err)
	}
	allowed := func(id int64) bool {
		t.Helper()
		ok, err := module.SiteAllowed(ctx, f.db, "demo", id)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	id, err := f.c.Create(ctx, &Request{Type: site.TypeStatic, DomainName: "st.example.com", SiteUser: "stsite"})
	if err != nil || !allowed(id) {
		t.Fatalf("site statique : module non permis (%v)", err)
	}
	id, err = f.c.Create(ctx, &Request{Type: site.TypeReverseProxy, DomainName: "rp.example.com", SiteUser: "rpsite", ReverseProxyURL: "http://127.0.0.1:8000"})
	if err != nil || allowed(id) {
		t.Fatalf("reverse proxy : module permis (%v)", err)
	}
	var copyID int64
	err = f.c.CreateStaging(ctx, &StagingRequest{Request: Request{Type: site.TypeStatic, DomainName: "staging.example.com", SiteUser: "stcopy"}},
		func(context.Context, int64) error { return nil }, func(_ context.Context, id int64) error { copyID = id; return nil })
	if err != nil || copyID == 0 || allowed(copyID) {
		t.Fatalf("copie de Staging : %d permis ou en échec (%v)", copyID, err)
	}
}
