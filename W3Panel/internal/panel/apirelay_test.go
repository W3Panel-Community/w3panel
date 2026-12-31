package panel

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/api"
	"w3panel/internal/api/apikey"
	"w3panel/internal/tlsconf"
	"w3panel/internal/web"
)

// relayPanel : serveur du panneau d'essai avec le relais vers target (le gestionnaire du
// panneau est construit une fois, relais compris).
func relayPanel(t *testing.T, e *env, target, token string, cf func() []netip.Prefix) *httptest.Server {
	t.Helper()
	return relayPanelKey(t, e, target, token, cf, func(bool) []byte { return testCertKey(t) })
}

// relayPanelKey : relayPanel avec la clé publique attendue du pair.
func relayPanelKey(t *testing.T, e *env, target, token string, cf func() []netip.Prefix, key func(bool) []byte) *httptest.Server {
	t.Helper()
	e.p.APIRelay = NewAPIRelay(strings.TrimPrefix(target, "https://"), token, cf, key)
	if e.p.APIRelay == nil {
		t.Fatal("relais non construit")
	}
	srv := httptest.NewServer(web.New(web.Options{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Register: e.p.Register, Wrap: e.p.Handler}))
	t.Cleanup(srv.Close)
	return srv
}

// Relais de l'API sur le port du panneau (G-173) : ce qui part vers l'API, et ce qui n'y part pas.
func TestAPIRelayHeaders(t *testing.T) {
	var mu sync.Mutex
	var seen *http.Request
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = r.Clone(context.Background())
		mu.Unlock()
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"data":{"ok":true},"meta":{}}`)
	}))
	defer upstream.Close()
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	srv := relayPanel(t, e, upstream.URL, "jeton-du-relais", nil)

	// Sans session du panneau : transmis (l'API authentifie), pas renvoyé vers /login.
	req, _ := http.NewRequest("POST", srv.URL+"/api/v1/sites?type=php", strings.NewReader(`{"a":1}`))
	req.Header.Set("Authorization", "Bearer lpk_essai")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cookie", "PHPSESSID=session-du-panneau")
	req.Header.Set("X-Forwarded-For", "203.0.113.66")
	req.Header.Set("X-Real-Ip", "203.0.113.66")
	req.Header.Set(api.RelayHeader, "jeton-forge")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != `{"data":{"ok":true},"meta":{}}` {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	mu.Lock()
	r := seen
	mu.Unlock()
	if r.Method != "POST" || r.URL.Path != "/api/v1/sites" || r.URL.RawQuery != "type=php" || r.Header.Get("Authorization") != "Bearer lpk_essai" {
		t.Fatalf("requête transmise : %s %s ? %s, %q", r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Get("Authorization"))
	}
	if r.Header.Get("Cookie") != "" || r.Header.Get("X-Real-Ip") != "" {
		t.Errorf("cookie ou adresse du client transmis : %v", r.Header)
	}
	if got := r.Header.Values("X-Forwarded-For"); len(got) != 1 || got[0] != "127.0.0.1" {
		t.Errorf("X-Forwarded-For : %v (l'adresse fournie par le client ne doit pas passer)", got)
	}
	if r.Header.Get(api.RelayHeader) != "jeton-du-relais" {
		t.Errorf("jeton du relais : %q", r.Header.Get(api.RelayHeader))
	}
	// En-têtes de sécurité de l'API, pas en double avec ceux du panneau.
	if v := resp.Header.Values("X-Frame-Options"); len(v) != 1 || v[0] != "DENY" {
		t.Errorf("X-Frame-Options : %v", v)
	}
	// Hors de /api/v1/ : le panneau, comme avant (connexion exigée), sauf la documentation,
	// publique et servie par le panneau lui-même (G-174).
	resp, _ = e.c.Get(srv.URL + "/sites")
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/login" {
		t.Errorf("/sites sans session : %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, _ = e.c.Get(srv.URL + "/api/docs/")
	if b, _ := io.ReadAll(resp.Body); resp.StatusCode != 200 || !strings.Contains(string(b), `<script src="init.js">`) {
		t.Errorf("/api/docs/ sans session : %d", resp.StatusCode)
	}
	resp, _ = e.c.Get(srv.URL + "/api/v2/x")
	if resp.StatusCode != http.StatusFound {
		t.Errorf("/api/v2/ : %d (ne doit pas être relayé)", resp.StatusCode)
	}
	// Cloudflare : d'une adresse de ses plages, l'adresse du client est CF-Connecting-IP.
	cf := func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")} }
	srvCF := relayPanel(t, e, upstream.URL, "jeton-du-relais", cf)
	for in, want := range map[string]string{"203.0.113.9": "203.0.113.9", "pas une adresse": "127.0.0.1", "": "127.0.0.1"} {
		req, _ = http.NewRequest("GET", srvCF.URL+"/api/v1/users/me", nil)
		if in != "" {
			req.Header.Set("CF-Connecting-IP", in)
		}
		resp, err = http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		mu.Lock()
		got := seen.Header.Get("X-Forwarded-For")
		mu.Unlock()
		if got != want {
			t.Errorf("CF-Connecting-IP %q : %q, attendu %q", in, got, want)
		}
	}
	// API arrêtée : 503 dans la forme des erreurs de l'API.
	upstream.Close()
	resp, err = http.Get(srv.URL + "/api/v1/users/me")
	if err != nil {
		t.Fatal(err)
	}
	var env struct{ Error struct{ Code string } }
	json.NewDecoder(resp.Body).Decode(&env)
	resp.Body.Close()
	if resp.StatusCode != 503 || env.Error.Code != "API_UNAVAILABLE" {
		t.Fatalf("API arrêtée : %d %+v", resp.StatusCode, env)
	}
	// Sans adresse d'API ou sans jeton : pas de relais.
	k := func(bool) []byte { return []byte("k") }
	if NewAPIRelay("", "x", nil, k) != nil || NewAPIRelay(":8444", "", nil, k) != nil || NewAPIRelay(":8444", "x", nil, nil) != nil {
		t.Fatal("relais construit sans adresse, sans jeton ou sans clé attendue (HTTP clair)")
	}
	if rl := NewAPIRelay(":8444", "x", nil, k); rl.Target.Host != "127.0.0.1:8444" {
		t.Fatalf("toutes interfaces : %s", rl.Target)
	}
	if rl := NewAPIRelay("[::]:8444", "x", nil, k); rl.Target.Host != "127.0.0.1:8444" {
		t.Fatalf("toutes interfaces IPv6 : %s", rl.Target)
	}
}

// Bout à bout avec le vrai serveur de l'API : la clé limitée à ses adresses voit l'adresse réelle
// du client à travers le relais ; un faux X-Forwarded-For ne la contourne pas.
func TestAPIRelayToRealAPI(t *testing.T) {
	e := setup(t)
	keys := apiKeysSetup(t, e)
	secret := []byte("secret-applicatif-d-essai")
	apiSrv := &api.Server{Keys: keys, RateLimit: 100, TLS: true, RelayToken: api.RelayToken(secret)}
	apiSrv.Add(api.Route{Method: "GET", Path: "/ping", Tag: "Essai", Summary: "essai", Scope: apikey.ScopeSitesRead,
		Handle: func(c *api.Ctx) (any, error) { return map[string]string{"ip": c.ClientIP}, nil }})
	upstream := httptest.NewTLSServer(apiSrv.Handler())
	defer upstream.Close()
	only, _ := apikey.ParseAllowedIPs("203.0.113.0/24")
	tok, _, err := keys.Create(context.Background(), "par-le-relais", []string{apikey.ScopeSitesRead}, only)
	if err != nil {
		t.Fatal(err)
	}
	cf := func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")} }
	srv := relayPanel(t, e, upstream.URL, api.RelayToken(secret), cf)
	call := func(srvURL string, headers map[string]string) (int, string) {
		req, _ := http.NewRequest("GET", srvURL+"/api/v1/ping", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		// Un seul identifiant, le même pour le panneau et l'API.
		if ids := resp.Header.Values("X-Request-Id"); len(ids) != 1 || (resp.StatusCode == 403 && !strings.Contains(string(b), ids[0])) {
			t.Errorf("identifiants de requête : %v %s", ids, b)
		}
		return resp.StatusCode, string(b)
	}
	// Client réel autorisé (par Cloudflare) : accepté, l'API voit son adresse.
	if status, body := call(srv.URL, map[string]string{"CF-Connecting-IP": "203.0.113.9"}); status != 200 || !strings.Contains(body, `"ip":"203.0.113.9"`) {
		t.Fatalf("%d %s", status, body)
	}
	// Client réel non autorisé, ou faux X-Forwarded-For : refusé.
	for _, h := range []map[string]string{{"CF-Connecting-IP": "198.51.100.7"}, {"X-Forwarded-For": "203.0.113.9"}} {
		if status, body := call(srv.URL, h); status != 403 || !strings.Contains(body, "IP_NOT_ALLOWED_FOR_KEY") {
			t.Errorf("%v : %d %s", h, status, body)
		}
	}
	// Relais avec un autre secret : l'API ne le croit pas (adresse locale, refusée).
	other := relayPanel(t, e, upstream.URL, api.RelayToken([]byte("autre secret")), cf)
	if status, body := call(other.URL, map[string]string{"CF-Connecting-IP": "203.0.113.9"}); status != 403 {
		t.Errorf("mauvais jeton de relais : %d %s", status, body)
	}
}

// Avec le relais, la spécification servie par le panneau garde une adresse relative : Swagger UI
// appelle la même origine.
func TestAPIDocsUseRelay(t *testing.T) {
	e := setup(t)
	e.p.APIListen = ":8444"
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	srv := relayPanel(t, e, "https://127.0.0.1:1", "x", nil)
	e.srv = srv
	e.login(t, "admin", "admin123!")
	_, body := e.get(t, "/api/docs/openapi.json")
	var spec struct{ Servers []struct{ URL string } }
	json.Unmarshal([]byte(body), &spec)
	if len(spec.Servers) != 1 || spec.Servers[0].URL != "/" {
		t.Fatalf("serveurs : %+v", spec.Servers)
	}
}

// Avec le relais, la page des clés donne le port du panneau (G-175) : adresse de base, Swagger UI
// et spécification à l'hôte et au port de la requête, plus rien sur le port de l'API (que
// Cloudflare ne transmet pas).
func TestAPIKeysPageUsesRelay(t *testing.T) {
	e := setup(t)
	apiKeysSetup(t, e)
	e.p.APIListen = ":8444"
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.srv = relayPanel(t, e, "https://127.0.0.1:1", "x", nil)
	e.login(t, "admin", "admin123!")
	_, body := e.get(t, "/admin/api-keys")
	panel := "https://" + strings.TrimPrefix(e.srv.URL, "http://")
	for _, want := range []string{`>` + panel + `/api/v1</code>`, `data-copy="` + panel + `/api/v1"`, `href="` + panel + `/api/docs/"`, `href="` + panel + `/api/docs/openapi.json"`} {
		if !strings.Contains(body, want) {
			t.Errorf("%s absent", want)
		}
	}
	if strings.Contains(body, ":8444") {
		t.Error("port de l'API encore affiché")
	}
}

// testCertKey : clé publique du certificat des serveurs TLS de httptest (le même pour tous).
func testCertKey(t *testing.T) []byte {
	t.Helper()
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	return srv.Certificate().RawSubjectPublicKeyInfo
}

// AX-1 (audit du 22 nov. 2026) : un service local qui ne présente pas le certificat du panneau
// (compte d'un site qui écoute sur le port de l'API arrêtée) ne reçoit rien, ni la clé du
// client ni le jeton du relais ; un certificat renouvelé est relu avant de refuser ; les
// réponses relayées ne posent pas de cookie et ne s'exécutent pas comme une page du panneau ;
// des identifiants Basic ne partent pas vers l'API.
func TestAPIRelayAuthenticatesPeer(t *testing.T) {
	var mu sync.Mutex
	var hits int
	var seen *http.Request
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		seen = r.Clone(context.Background())
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Set-Cookie", "PHPSESSID=volee; Path=/")
		_, _ = io.WriteString(w, "<script>alert(1)</script>")
	}))
	defer upstream.Close()
	e := setup(t)
	other, _, err := tlsconf.SelfSigned([]string{"localhost"}, time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(other)
	foreign, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	// Pair inconnu : 503, rien d'envoyé.
	srv := relayPanelKey(t, e, upstream.URL, "jeton-du-relais", nil, func(bool) []byte { return foreign.RawSubjectPublicKeyInfo })
	req, _ := http.NewRequest("GET", srv.URL+"/api/v1/users/me", nil)
	req.Header.Set("Authorization", "Bearer lpk_secret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	mu.Lock()
	n := hits
	mu.Unlock()
	if resp.StatusCode != 503 || n != 0 {
		t.Fatalf("pair inconnu : %d, %d requête(s) reçue(s) par le faux service", resp.StatusCode, n)
	}
	// Certificat renouvelé : la clé relue (refresh) est acceptée.
	key := testCertKey(t)
	var refreshed bool
	srv = relayPanelKey(t, e, upstream.URL, "jeton-du-relais", nil, func(refresh bool) []byte {
		if !refresh {
			return foreign.RawSubjectPublicKeyInfo
		}
		refreshed = true
		return key
	})
	req, _ = http.NewRequest("GET", srv.URL+"/api/v1/users/me", nil)
	req.SetBasicAuth("admin", "mot-de-passe-du-panneau")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !refreshed {
		t.Fatalf("certificat renouvelé : %d, relu %v", resp.StatusCode, refreshed)
	}
	mu.Lock()
	auth := seen.Header.Get("Authorization")
	mu.Unlock()
	if auth != "" {
		t.Errorf("identifiants Basic transmis à l'API : %q", auth)
	}
	h := resp.Header
	if h.Get("Set-Cookie") != "" || h.Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(h.Get("Content-Security-Policy"), "sandbox") ||
		h.Get("X-Frame-Options") != "DENY" || string(body) != "<script>alert(1)</script>" {
		t.Errorf("réponse relayée non neutralisée : %v", h)
	}
}
