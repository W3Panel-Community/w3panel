package routes

import (
	"context"
	"strings"
	"testing"

	"w3panel/internal/api/apikey"
	"w3panel/internal/site"
)

// G-347 : /sites/{site}/domains. Ajout (201, nom normalisé, vhost appliqué, certificat lancé),
// liste, fiche, modification (nom et redirection), fiche du site avec ses domaines,
// suppression (204) ; codes : nom déjà servi, plafond, vhost sans {{server_name}}, joker sans
// ACME-DNS (409), saisie (422), inconnu (404), lecture seule (403) ; client limité à ses sites.
func TestSiteDomainRoutes(t *testing.T) {
	e := accessEnv(t)
	db := e.deps.Services.Ops.DB
	db.Exec(`UPDATE site SET type = 'static', vhost_template = 'server {
  server_name shop.example.test;
  {{root}}
}' WHERE domain_name = 'shop.example.test'`)
	var certCalls []string
	e.deps.Services.AliasCerts = func(_ context.Context, s *site.Site) { certCalls = append(certCalls, s.DomainName) }
	const base = "/api/v1/sites/shop.example.test/domains"
	var list []SiteDomain
	e.data("GET", base, e.admin, "", 200, &list)
	if len(list) != 0 {
		t.Fatalf("liste vide attendue : %+v", list)
	}
	var d SiteDomain
	e.data("POST", base, e.admin, `{"name":" Store.Example.NET. "}`, 201, &d)
	if d.Name != "store.example.net" || d.Redirect || d.Wildcard || strings.Join(certCalls, " ") != "shop.example.test" {
		t.Fatalf("ajout : %+v, certificat %v", d, certCalls)
	}
	e.data("POST", base, e.admin, `{"name":"example.org","redirect":true}`, 201, &d)
	e.data("GET", base+"/example.org", e.admin, "", 200, &d)
	if !d.Redirect {
		t.Fatalf("fiche : %+v", d)
	}
	e.data("PATCH", base+"/example.org", e.admin, `{"name":"example.io","redirect":false}`, 200, &d)
	if d.Name != "example.io" || d.Redirect {
		t.Fatalf("modification : %+v", d)
	}
	var detail SiteDetail
	e.data("GET", "/api/v1/sites/shop.example.test", e.admin, "", 200, &detail)
	if len(detail.Domains) != 2 || detail.Domains[0].Name != "example.io" || detail.Domains[1].Name != "store.example.net" {
		t.Fatalf("fiche du site : %+v", detail.Domains)
	}
	alice := e.userToken("alice")
	for name, c := range map[string]struct {
		method, url, token, body string
		status                   int
		code                     string
	}{
		"nom d'un autre site":    {"POST", base, e.admin, `{"name":"blog.example.test"}`, 409, "DOMAIN_IN_USE"},
		"forme redirigée":        {"POST", base, e.admin, `{"name":"store.example.net"}`, 409, "DOMAIN_IN_USE"},
		"joker sans ACME-DNS":    {"POST", base, e.admin, `{"name":"*.example.net"}`, 409, "DOMAIN_WILDCARD_UNAVAILABLE"},
		"nom invalide":           {"POST", base, e.admin, `{"name":"pas un nom"}`, 422, "VALIDATION_FAILED"},
		"inconnu":                {"GET", base + "/absent.example.net", e.admin, "", 404, "DOMAIN_NOT_FOUND"},
		"suppression inconnue":   {"DELETE", base + "/absent.example.net", e.admin, "", 404, "DOMAIN_NOT_FOUND"},
		"lecture seule":          {"POST", base, e.token(apikey.ScopeSitesRead), `{"name":"x.example.net"}`, 403, "INSUFFICIENT_SCOPE"},
		"client, autre site":     {"POST", "/api/v1/sites/blog.example.test/domains", alice, `{"name":"x.example.net"}`, 404, "SITE_NOT_FOUND"},
		"vhost sans server_name": {"POST", "/api/v1/sites/blog.example.test/domains", e.admin, `{"name":"x.example.net"}`, 409, "DOMAIN_SERVER_NAME_MISSING"},
	} {
		status, env := e.call(c.method, c.url, c.token, c.body)
		if status != c.status || errCode(env) != c.code {
			t.Errorf("%s : %d %s, attendu %d %s", name, status, errCode(env), c.status, c.code)
		}
	}
	// Client du site : mêmes droits que les certificats.
	e.data("POST", base, alice, `{"name":"alice.example.net"}`, 201, &d)
	for i := len(list) + 3; i < 10; i++ {
		e.data("POST", base, e.admin, `{"name":"n`+string(rune('a'+i))+`.example.net"}`, 201, &d)
	}
	if status, env := e.call("POST", base, e.admin, `{"name":"trop.example.net"}`); status != 409 || errCode(env) != "DOMAIN_LIMIT" {
		t.Errorf("plafond : %d %s", status, errCode(env))
	}
	if status, _ := e.call("DELETE", base+"/example.io", e.admin, ""); status != 204 {
		t.Fatalf("suppression : %d", status)
	}
	e.data("GET", base, e.admin, "", 200, &list)
	if len(list) != 9 {
		t.Fatalf("après suppression : %d", len(list))
	}
}

// G-361 : POST /sites/{site}/domains/{name}/primary : refusé tant que le site n'est pas migré
// (409), puis domaine associé devenu principal (fiche du site sous le nouveau nom, ancien nom
// redirigé, certificat lancé) ; le site reste désignable par l'ancien nom, sauf pour sa
// suppression.
func TestSiteDomainPrimary(t *testing.T) {
	e := accessEnv(t)
	db := e.deps.Services.Ops.DB
	db.Exec(`UPDATE site SET type = 'static', vhost_template = 'server {
  server_name shop.example.test;
  {{root}}
}' WHERE domain_name = 'shop.example.test'`)
	var certCalls []string
	e.deps.Services.AliasCerts = func(_ context.Context, s *site.Site) { certCalls = append(certCalls, s.DomainName) }
	var d SiteDomain
	e.data("POST", "/api/v1/sites/shop.example.test/domains", e.admin, `{"name":"store.example.net"}`, 201, &d)
	certCalls = nil
	if status, env := e.call("POST", "/api/v1/sites/shop.example.test/domains/store.example.net/primary", e.admin, ""); status != 409 || !strings.Contains(string(env["error"]), "DOMAIN_SITE_NOT_MIGRATED") {
		t.Fatalf("site non migré : %d %s", status, env["error"])
	}
	db.Exec(`UPDATE site SET names_by_account = 1 WHERE domain_name = 'shop.example.test'`)
	var detail SiteDetail
	e.data("POST", "/api/v1/sites/shop.example.test/domains/store.example.net/primary", e.admin, "", 200, &detail)
	if detail.DomainName != "store.example.net" || len(detail.Domains) != 1 || detail.Domains[0].Name != "shop.example.test" || !detail.Domains[0].Redirect {
		t.Fatalf("fiche : %+v", detail)
	}
	if strings.Join(certCalls, " ") != "store.example.net" {
		t.Errorf("certificat : %v", certCalls)
	}
	e.data("GET", "/api/v1/sites/shop.example.test", e.admin, "", 200, &detail)
	if detail.DomainName != "store.example.net" {
		t.Fatalf("désignation par l'ancien nom : %+v", detail.DomainName)
	}
	if status, env := e.call("POST", "/api/v1/sites/store.example.net/domains/shop.example.test/primary", e.admin, ""); status != 409 || !strings.Contains(string(env["error"]), "DOMAIN_REDIRECTED") {
		t.Fatalf("ancien nom redirigé : %d %s", status, env["error"])
	}
}
