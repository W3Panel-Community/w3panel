package panel

import (
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"w3panel/internal/account"
)

// Page des clés d'API (G-111) : accès (adresse de base sur le port de l'API), description et
// fin de la clé dans la liste, portées avec leurs points d'accès dans une fenêtre chacune
// (lecture puis écriture, méthodes dans l'ordre GET, POST, PUT, PATCH, DELETE), admin
// ouvrant tous les points d'accès à portée, description refusée si trop longue.
func TestAPIKeysPageEndpoints(t *testing.T) {
	e := setup(t)
	keys := apiKeysSetup(t, e)
	e.p.APIListen = ":8444"
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.login(t, "admin", "admin123!")
	_, body := e.get(t, "/admin/api-keys")
	tok := regexp.MustCompile(`name="_token" value="([^"]+)"`).FindStringSubmatch(body)[1]
	if !strings.Contains(body, `https://127.0.0.1:8444/api/v1</code>`) || !strings.Contains(body, `href="https://127.0.0.1:8444/api/docs/"`) ||
		!strings.Contains(body, `href="https://127.0.0.1:8444/api/v1/openapi.json"`) {
		t.Error("adresse de base de l'API absente")
	}
	_, body = e.postForm(t, "/admin/api-keys", url.Values{"name": {"front"}, "description": {"  Billing <front> end  "}, "scopes": {"sites:read"},
		"allowed_ips": {"203.0.113.10"}, "_token": {tok}})
	token := regexp.MustCompile(`id="api-key-token">(lpk_[^<]+)<`).FindStringSubmatch(body)[1]
	_, body = e.get(t, "/admin/api-keys")
	if !strings.Contains(body, `data-api-key-description>Billing &lt;front&gt; end</span>`) || !strings.Contains(body, `data-api-key-masked>`+token[:17]+`…`+token[len(token)-3:]+`</code>`) ||
		strings.Contains(body, token[17:len(token)-3]) {
		t.Fatal("description ou fin de la clé absente, ou jeton réaffiché")
	}
	if list, _ := keys.List(t.Context()); list[0].Description != "Billing <front> end" {
		t.Fatalf("description enregistrée : %q", list[0].Description)
	}
	// Fenêtre d'une portée : ses seuls points d'accès, lecture puis écriture, méthodes ordonnées.
	// Sous /sites, databases:write n'a que la suppression d'un utilisateur SQL sans base (G-465).
	dlg := dialogPart(t, body, "api-scope-databases-write")
	order := regexp.MustCompile(`badge badge-[a-z]+ w-16 shrink-0 justify-center font-mono">([A-Z]+)<`).FindAllStringSubmatch(dlg, -1)
	rank := map[string]int{"GET": 0, "POST": 1, "PUT": 2, "PATCH": 3, "DELETE": 4}
	for i := 1; i < len(order); i++ {
		if rank[order[i][1]] < rank[order[i-1][1]] {
			t.Fatalf("méthodes hors d'ordre : %v", order)
		}
	}
	if len(order) != 8 || !strings.Contains(dlg, "/api/v1/databases/{database}/users/{user}") || strings.Count(dlg, "/api/v1/sites") != strings.Count(dlg, "/api/v1/sites/{site}/database-users/{user}") || !strings.Contains(dlg, "Confirmation required") {
		t.Fatalf("fenêtre databases:write : %d points d'accès", len(order))
	}
	if read := dialogPart(t, body, "api-scope-sites-read"); !strings.Contains(read, "/api/v1/sites/{site}") || strings.Contains(read, `>POST<`) {
		t.Fatal("fenêtre sites:read")
	}
	admin := dialogPart(t, body, "api-scope-admin")
	if n := strings.Count(admin, "w-16 shrink-0 justify-center"); n < 60 || strings.Contains(admin, "/api/v1/users/me") {
		t.Fatalf("fenêtre admin : %d points d'accès", n)
	}
	for _, want := range []string{`data-dialog-open="api-scope-vhosts-write"`, `name="description"`} {
		if !strings.Contains(body, want) {
			t.Errorf("%s absent", want)
		}
	}
	// Portées retirées avec la refonte (G-160) : plus proposées ; certificats sous sites:write.
	for _, gone := range []string{"api-scope-ssl-write", "api-scope-ssl-read", "api-scope-php-write", "api-scope-cache-write"} {
		if strings.Contains(body, gone) {
			t.Errorf("portée retirée encore proposée : %s", gone)
		}
	}
	if write := dialogPart(t, body, "api-scope-sites-write"); !strings.Contains(write, "/api/v1/sites/{site}/certificates/{cert}") || !strings.Contains(write, "/api/v1/sites/{site}/actions") ||
		strings.Contains(write, "/api/v1/sites/{site}/vhost") || strings.Contains(write, "/restores") {
		t.Error("fenêtre sites:write : certificats et actions attendus, ni vhost ni restauration")
	}
	// Accordéons (G-113) : état dans la ligne repliée ; clé sans adresse : refusée ; clé
	// révoquée : plus affichée (G-428).
	part := func(body, name string) string {
		i := strings.Index(body, `<details class="group" data-api-key="`+name+`">`)
		if i < 0 {
			t.Fatalf("accordéon %s absent", name)
		}
		return body[i : i+strings.Index(body[i:], "</details>")]
	}
	if acc := part(body, "front"); !strings.Contains(acc, `badge-green shrink-0">Active<`) || !strings.Contains(acc, `data-api-key-ips="front"`) || !strings.Contains(acc, `action="/admin/api-keys/revoke"`) {
		t.Fatal("clé active")
	}
	keys.DB.Exec(`UPDATE api_key SET allowed_ips = NULL WHERE name = 'front'`)
	if _, b := e.get(t, "/admin/api-keys"); !strings.Contains(part(b, "front"), `badge-red shrink-0">Refused<`) {
		t.Fatal("clé sans adresse")
	}
	// G-428 : une clé révoquée est effacée, plus affichée.
	keys.Revoke(t.Context(), "front")
	if _, b := e.get(t, "/admin/api-keys"); strings.Contains(b, `data-api-key="front"`) {
		t.Fatal("clé révoquée encore affichée")
	}
	// Description trop longue : refus, fenêtre rouverte avec la saisie.
	r, body := e.postForm(t, "/admin/api-keys", url.Values{"name": {"long"}, "description": {strings.Repeat("x", 256)}, "scopes": {"sites:read"},
		"allowed_ips": {"203.0.113.10"}, "_token": {tok}})
	if r.StatusCode != 422 || !strings.Contains(body, "data-dialog-show") {
		t.Fatalf("description trop longue : %d", r.StatusCode)
	}
}

// Adresse de base de l'API : hôte du panneau, port de api.listen ; vide sans port.
func TestAPIBaseURL(t *testing.T) {
	for _, c := range []struct{ host, listen, want string }{
		{"panel.example.com:8443", ":8444", "https://panel.example.com:8444"},
		{"[2001:db8::1]:8443", "0.0.0.0:9000", "https://[2001:db8::1]:9000"},
		{"panel.example.com", ":8444", "https://panel.example.com:8444"},
		{"panel.example.com:8443", "", ""},
	} {
		r := httptest.NewRequest("GET", "/admin/api-keys", nil)
		r.Host = c.host
		if got := apiBaseURL(r, c.listen); got != c.want {
			t.Errorf("%s %s : %q, attendu %q", c.host, c.listen, got, c.want)
		}
	}
}
