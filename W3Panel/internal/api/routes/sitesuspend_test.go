package routes

import (
	"strings"
	"testing"

	"w3panel/internal/api/apikey"
	"w3panel/internal/vhost"
)

// G-412 (D2) : POST /sites/{site}/suspend et /reactivate. Clé d'administrateur : vhost réécrit
// avec le bloc 503, champ suspended de la fiche, auteur (la clé) et audit ; répétition sans
// effet ; réactivation. Clés du gestionnaire de sites, du client et en lecture seule : refusées
// sans rien lancer.
func TestSiteSuspendRoutes(t *testing.T) {
	e := accessEnv(t)
	db := e.deps.Services.Ops.DB
	db.Exec(`UPDATE site SET type = 'static', vhost_template = 'server {
  {{server_name}}
  {{root}}
}
' WHERE domain_name = 'shop.example.test'`)
	const base = "/api/v1/sites/shop.example.test"
	before := len(e.fake.Snapshot())
	for name, tok := range map[string]string{"gestionnaire": e.userToken("marc"), "client": e.userToken("alice"), "lecture seule": e.token(apikey.ScopeSitesRead)} {
		for _, action := range []string{"/suspend", "/reactivate"} {
			if status, env := e.call("POST", base+action, tok, ""); status != 403 {
				t.Errorf("%s %s : %d %s", name, action, status, errCode(env))
			}
		}
	}
	if len(e.fake.Snapshot()) != before {
		t.Fatal("commandes lancées par un refus")
	}
	var d SiteDetail
	e.data("GET", base, e.admin, "", 200, &d)
	if d.Suspended {
		t.Fatal("site actif annoncé suspendu")
	}
	e.data("POST", base+"/suspend", e.admin, "", 200, &d)
	calls := e.fake.Snapshot()[before:]
	if !d.Suspended || len(calls) == 0 || !strings.Contains(string(calls[0].Stdin), vhost.SuspendedBlock) {
		t.Fatalf("suspension : %+v, %d commandes", d.Suspended, len(calls))
	}
	var by, ev string
	db.QueryRow(`SELECT suspended_by FROM site WHERE domain_name = 'shop.example.test'`).Scan(&by)
	e.panel.QueryRow(`SELECT event_data FROM event WHERE event_name = 'SITE_SUSPENDED'`).Scan(&ev)
	if !strings.HasPrefix(by, "api:") || !strings.Contains(ev, `"result":"ok"`) {
		t.Fatalf("auteur %q, audit %s", by, ev)
	}
	n := len(e.fake.Snapshot())
	e.data("POST", base+"/suspend", e.admin, "", 200, &d)
	if !d.Suspended || len(e.fake.Snapshot()) != n {
		t.Fatal("suspension répétée : commandes lancées")
	}
	e.data("POST", base+"/reactivate", e.admin, "", 200, &d)
	if d.Suspended {
		t.Fatal("réactivation sans effet")
	}
	var count int
	e.panel.QueryRow(`SELECT COUNT(*) FROM event WHERE event_name IN ('SITE_SUSPENDED', 'SITE_REACTIVATED')`).Scan(&count)
	if count != 2 {
		t.Fatalf("%d événements, 2 attendus", count)
	}
}
