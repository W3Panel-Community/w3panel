package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"w3panel/internal/addrkey"
	"w3panel/internal/api/apikey"
	"w3panel/internal/sitelock"
	"w3panel/internal/store"
)

type thing struct {
	Name  string `json:"name" doc:"nom"`
	Count int    `json:"count,omitempty"`
}

type env struct {
	srv   *Server
	h     http.Handler
	db    *store.DB
	admin string // jeton admin
	read  string // jeton sites:read
}

func setup(t *testing.T) *env {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "api.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := apikey.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	keys := &apikey.Store{DB: db}
	admin, _, _ := keys.Create(ctx, "admin", []string{apikey.ScopeAdmin}, testAllowedIPs)
	read, _, _ := keys.Create(ctx, "reader", []string{apikey.ScopeSitesRead}, testAllowedIPs)
	s := &Server{Keys: keys, AuditDB: db, Version: "0.1.0", RateLimit: 5, TLS: true}
	s.Add(
		Route{Method: "GET", Path: "/things/{name}", Tag: "Test", Summary: "lire", Scope: apikey.ScopeSitesRead, Response: thing{},
			Handle: func(c *Ctx) (any, error) { return thing{Name: c.Param("name")}, nil }},
		Route{Method: "POST", Path: "/things", Tag: "Test", Summary: "créer", Scope: apikey.ScopeSitesWrite, Request: thing{}, Response: thing{}, Status: 201,
			Handle: func(c *Ctx) (any, error) {
				var in thing
				if err := c.Decode(&in); err != nil {
					return nil, err
				}
				if in.Name == "" {
					return nil, Unprocessable("VALIDATION_FAILED", "données invalides", map[string][]string{"name": {"obligatoire"}})
				}
				c.Message = "créé"
				return in, nil
			}},
		Route{Method: "DELETE", Path: "/things/{name}", Tag: "Test", Summary: "supprimer", Scope: apikey.ScopeSitesWrite, Confirm: "name",
			Handle: func(c *Ctx) (any, error) { return nil, nil }},
		Route{Method: "DELETE", Path: "/notes/{name}", Tag: "Test", Summary: "supprimer sans corps", Scope: apikey.ScopeSitesWrite, Status: 204,
			Handle: func(c *Ctx) (any, error) {
				if c.Param("name") == "absent" {
					return nil, NotFound("NOTE_NOT_FOUND", "note inconnue")
				}
				return thing{Name: "jamais rendu"}, nil
			}},
		Route{Method: "GET", Path: "/panic", Tag: "Test", Summary: "panique", Handle: func(c *Ctx) (any, error) { panic("boum") }},
		Route{Method: "GET", Path: "/numbers", Tag: "Test", Summary: "liste", Scope: apikey.ScopeSitesRead, Paginated: true, Response: []int{},
			Handle: func(c *Ctx) (any, error) {
				numbersCalls.Add(1)
				out := make([]int, 45)
				for i := range out {
					out[i] = i + 1
				}
				return out, nil
			}},
	)
	return &env{srv: s, h: s.Handler(), db: db, admin: admin, read: read}
}

func (e *env) do(t *testing.T, method, path, token, body string) (*http.Response, Envelope) {
	t.Helper()
	return e.doFrom(t, "198.51.100.7:40000", method, path, token, body)
}

// doFrom : do depuis l'adresse peer.
func (e *env) doFrom(t *testing.T, peer, method, path, token, body string) (*http.Response, Envelope) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, "https://api.test:8444"+path, rd)
	r.RemoteAddr = peer
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	var env Envelope
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	return w.Result(), env
}

func code(env Envelope) string {
	if env.Error == nil {
		return ""
	}
	return env.Error.Code
}

func TestAuthScopesAndEnvelope(t *testing.T) {
	e := setup(t)
	resp, env := e.do(t, "GET", "/api/v1/things/a", "", "")
	if resp.StatusCode != 401 || code(env) != "UNAUTHENTICATED" || env.Data != nil || env.Meta != nil || resp.Header.Get("WWW-Authenticate") == "" {
		t.Fatalf("sans clé : %d %+v", resp.StatusCode, env)
	}
	if resp, env := e.do(t, "GET", "/api/v1/things/a", "lpk_000000000000_"+strings.Repeat("A", 43), ""); resp.StatusCode != 401 || code(env) != "INVALID_API_KEY" {
		t.Fatalf("clé fausse : %d %+v", resp.StatusCode, env)
	}
	resp, env = e.do(t, "GET", "/api/v1/things/a%20b", e.read, "")
	if resp.StatusCode != 200 || env.Error != nil || env.Meta == nil || env.Data.(map[string]any)["name"] != "a b" {
		t.Fatalf("lecture : %d %+v", resp.StatusCode, env)
	}
	for _, h := range []string{"X-Request-Id", "Strict-Transport-Security", "X-Content-Type-Options"} {
		if resp.Header.Get(h) == "" {
			t.Errorf("en-tête %s absent", h)
		}
	}
	if resp, env := e.do(t, "POST", "/api/v1/things", e.read, `{"name":"x"}`); resp.StatusCode != 403 || code(env) != "INSUFFICIENT_SCOPE" {
		t.Fatalf("portée : %d %+v", resp.StatusCode, env)
	}
	resp, env = e.do(t, "POST", "/api/v1/things", e.admin, `{"name":"x"}`)
	if resp.StatusCode != 201 || env.Meta == nil || env.Meta.Message != "créé" {
		t.Fatalf("création : %d %+v", resp.StatusCode, env)
	}
	for body, want := range map[string]string{`{"name":"x","extra":1}`: "INVALID_JSON", `{"name":`: "INVALID_JSON", `{"name":"x"}{}`: "INVALID_JSON"} {
		if resp, env := e.do(t, "POST", "/api/v1/things", e.admin, body); resp.StatusCode != 400 || code(env) != want {
			t.Errorf("%s : %d %+v", body, resp.StatusCode, env)
		}
	}
	resp, env = e.do(t, "POST", "/api/v1/things", e.admin, `{"name":""}`)
	// Détails en liste (champ et motif), identifiant de la requête dans le corps comme dans l'en-tête.
	if resp.StatusCode != 422 || code(env) != "VALIDATION_FAILED" || len(env.Error.Details) != 1 ||
		env.Error.Details[0] != (ErrorDetail{Field: "name", Message: "obligatoire"}) {
		t.Fatalf("validation : %d %+v", resp.StatusCode, env)
	}
	if id := resp.Header.Get("X-Request-Id"); id == "" || env.Error.RequestID != id {
		t.Fatalf("requestId %q, en-tête %q", env.Error.RequestID, id)
	}
}

// Forme des réponses (docs/doc_api.md, Conventions ; G-155) : succès {data, meta}, sans « success » ;
// erreur {error} avec details toujours en liste ; réponse sans donnée : data {}.
func TestEnvelopeShape(t *testing.T) {
	e := setup(t)
	raw := func(method, path, token string) (int, string) {
		r := httptest.NewRequest(method, "https://api.test:8444"+path, nil)
		r.RemoteAddr = "198.51.100.7:40000"
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		e.h.ServeHTTP(w, r)
		return w.Code, strings.TrimSpace(w.Body.String())
	}
	if status, body := raw("GET", "/api/v1/things/a", e.read); status != 200 || body != `{"data":{"name":"a"},"meta":{}}` {
		t.Fatalf("succès : %d %s", status, body)
	}
	if status, body := raw("DELETE", "/api/v1/things/a?confirm=a", e.admin); status != 200 || body != `{"data":{},"meta":{}}` {
		t.Fatalf("sans donnée : %d %s", status, body)
	}
	status, body := raw("GET", "/api/v1/things/a", "lpk_000000000000_"+strings.Repeat("A", 43))
	if status != 401 || !regexp.MustCompile(`^\{"error":\{"code":"INVALID_API_KEY","message":"[^"]+","details":\[\],"requestId":"[0-9a-f]{16}"\}\}$`).MatchString(body) {
		t.Fatalf("erreur : %d %s", status, body)
	}
}

// numbersCalls : appels du gestionnaire de /numbers.
var numbersCalls atomic.Int64

// Pagination par le cadre : ?page= et ?perPage=, total dans meta.pagination, liste jamais null.
func TestPagination(t *testing.T) {
	e := setup(t)
	type page struct {
		Data []int `json:"data"`
		Meta struct {
			Pagination *Pagination `json:"pagination"`
		} `json:"meta"`
	}
	// Deux clés : le montage limite chaque clé à 5 requêtes par minute.
	token := e.read
	get := func(query string) (int, page, string) {
		r := httptest.NewRequest("GET", "https://api.test:8444/api/v1/numbers"+query, nil)
		r.RemoteAddr = "198.51.100.7:40000"
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		e.h.ServeHTTP(w, r)
		var p page
		_ = json.Unmarshal(w.Body.Bytes(), &p)
		return w.Code, p, w.Body.String()
	}
	status, p, _ := get("")
	if status != 200 || len(p.Data) != DefaultPerPage || p.Data[0] != 1 || *p.Meta.Pagination != (Pagination{Page: 1, PerPage: 20, Total: 45, TotalPages: 3}) {
		t.Fatalf("défaut : %d %+v %+v", status, p.Data, p.Meta.Pagination)
	}
	if _, p, _ := get("?page=3&perPage=20"); len(p.Data) != 5 || p.Data[0] != 41 || p.Meta.Pagination.Page != 3 {
		t.Fatalf("dernière page : %+v", p)
	}
	if _, p, body := get("?page=9"); len(p.Data) != 0 || !strings.Contains(body, `"data":[]`) || p.Meta.Pagination.Total != 45 {
		t.Fatalf("au-delà : %s", body)
	}
	token = e.admin
	// Pagination invalide : 422 avant le gestionnaire (AX-25) ; page immense refusée au lieu de
	// déborder (AX-24).
	before := numbersCalls.Load()
	third, _, err := e.srv.Keys.Create(context.Background(), "pagination", []string{apikey.ScopeSitesRead}, testAllowedIPs)
	if err != nil {
		t.Fatal(err)
	}
	for i, q := range []string{"?page=0", "?page=x", "?perPage=0", "?perPage=101", "?perPage=-1", "?page=461168601842738792", "?page=1073741825"} {
		if i == 5 {
			token = third // 5 requêtes par minute et par clé dans ce montage
		}
		if status, _, body := get(q); status != 422 || !strings.Contains(body, "INVALID_PAGINATION") {
			t.Errorf("%s : %d %s", q, status, body)
		}
	}
	if n := numbersCalls.Load() - before; n != 0 {
		t.Errorf("gestionnaire appelé %d fois malgré une pagination invalide", n)
	}
	spec, _ := json.Marshal(e.srv.OpenAPI())
	if !strings.Contains(string(spec), `"name":"perPage"`) || !strings.Contains(string(spec), "#/components/schemas/Pagination") {
		t.Error("pagination absente de la spécification")
	}
}

func TestRoutingErrors(t *testing.T) {
	e := setup(t)
	if resp, env := e.do(t, "GET", "/api/v1/nothing", e.admin, ""); resp.StatusCode != 404 || code(env) != "NOT_FOUND" {
		t.Errorf("404 : %d %+v", resp.StatusCode, env)
	}
	resp, env := e.do(t, "PUT", "/api/v1/things/a", e.admin, "")
	if resp.StatusCode != 405 || code(env) != "METHOD_NOT_ALLOWED" || !strings.Contains(resp.Header.Get("Allow"), "DELETE") {
		t.Errorf("405 : %d %v %+v", resp.StatusCode, resp.Header.Get("Allow"), env)
	}
	if resp, env := e.do(t, "GET", "/api/v1/panic", e.admin, ""); resp.StatusCode != 500 || code(env) != "INTERNAL_ERROR" {
		t.Errorf("panique : %d %+v", resp.StatusCode, env)
	}
}

func TestConfirmationForDestructiveOperations(t *testing.T) {
	e := setup(t)
	for _, q := range []string{"", "?confirm=b", "?confirm="} {
		if resp, env := e.do(t, "DELETE", "/api/v1/things/a"+q, e.admin, ""); resp.StatusCode != 428 || code(env) != "CONFIRMATION_REQUIRED" {
			t.Errorf("%q : %d %+v", q, resp.StatusCode, env)
		}
	}
	if resp, _ := e.do(t, "DELETE", "/api/v1/things/a?confirm=a", e.admin, ""); resp.StatusCode != 200 {
		t.Errorf("confirmé : %d", resp.StatusCode)
	}
}

func TestRateLimitAndBruteForce(t *testing.T) {
	e := setup(t)
	for i := 0; i < 5; i++ {
		if resp, _ := e.do(t, "GET", "/api/v1/things/a", e.read, ""); resp.StatusCode != 200 {
			t.Fatalf("requête %d : %d", i, resp.StatusCode)
		}
	}
	resp, env := e.do(t, "GET", "/api/v1/things/a", e.read, "")
	if resp.StatusCode != 429 || code(env) != "RATE_LIMITED" || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("débit : %d %+v", resp.StatusCode, env)
	}
	// Une autre clé n'est pas touchée.
	if resp, _ := e.do(t, "GET", "/api/v1/things/a", e.admin, ""); resp.StatusCode != 200 {
		t.Fatalf("autre clé : %d", resp.StatusCode)
	}
	// 20 échecs d'authentification depuis une adresse : refus, même avec une bonne clé.
	for i := 0; i < 20; i++ {
		e.do(t, "GET", "/api/v1/things/a", "lpk_000000000000_"+strings.Repeat("B", 43), "")
	}
	if resp, env := e.do(t, "GET", "/api/v1/things/a", e.admin, ""); resp.StatusCode != 429 || code(env) != "TOO_MANY_FAILED_AUTH" {
		t.Fatalf("force brute : %d %+v", resp.StatusCode, env)
	}
}

// APP-5 (G-375) : depuis la boucle locale, que partagent tous les processus de la machine (comptes
// des sites compris), les échecs d'authentification sont comptés par clé visée : un jeton absent
// ou une clé inconnue ne bloquent plus les autres clients locaux ; des essais sur une clé précise
// ne bloquent que cette clé. Ailleurs, toujours par adresse.
func TestLoopbackAuthFailuresCountedPerKey(t *testing.T) {
	e := setup(t)
	for _, peer := range []string{"127.0.0.1:40000", "[::1]:40000"} {
		for i := 0; i < 25; i++ {
			e.doFrom(t, peer, "GET", "/api/v1/things/a", "", "")
			e.doFrom(t, peer, "GET", "/api/v1/things/a", "lpk_000000000000_"+strings.Repeat("B", 43), "")
		}
		if resp, env := e.doFrom(t, peer, "GET", "/api/v1/things/a", e.admin, ""); resp.StatusCode != 200 {
			t.Fatalf("%s : clé juste bloquée par les échecs d'autres jetons : %d %+v", peer, resp.StatusCode, env)
		}
	}
	// Essais sur la clé du lecteur (bon identifiant, mauvais secret) : elle seule est bloquée.
	id, _ := apikey.TokenID(e.read)
	for i := 0; i < 20; i++ {
		e.doFrom(t, "127.0.0.1:1", "GET", "/api/v1/things/a", "lpk_"+id+"_"+strings.Repeat("C", 43), "")
	}
	if resp, env := e.doFrom(t, "127.0.0.1:1", "GET", "/api/v1/things/a", e.read, ""); resp.StatusCode != 429 || code(env) != "TOO_MANY_FAILED_AUTH" {
		t.Fatalf("clé visée : %d %+v", resp.StatusCode, env)
	}
	if resp, _ := e.doFrom(t, "127.0.0.1:1", "GET", "/api/v1/things/a", e.admin, ""); resp.StatusCode != 200 {
		t.Fatalf("autre clé bloquée : %d", resp.StatusCode)
	}
	// Une requête qui vient d'ailleurs n'est pas touchée par les échecs locaux.
	if resp, _ := e.do(t, "GET", "/api/v1/things/a", e.read, ""); resp.StatusCode != 200 {
		t.Fatalf("adresse distante bloquée : %d", resp.StatusCode)
	}
}

// OPS-07 (G-376) : verrou du site tenu par une autre opération : 409 SITE_BUSY ; site supprimé
// pendant l'attente : 404 SITE_NOT_FOUND (et non 500).
func TestSiteLockErrors(t *testing.T) {
	e := setup(t)
	for path, want := range map[string]struct {
		err    error
		status int
		code   string
	}{"/busy/{site}": {sitelock.ErrBusy, 409, "SITE_BUSY"}, "/gone/{site}": {sitelock.ErrGone, 404, "SITE_NOT_FOUND"}} {
		err := want.err
		e.srv.Add(Route{Method: "POST", Path: path, Tag: "Test", Summary: "verrou", Scope: apikey.ScopeSitesWrite,
			Handle: func(c *Ctx) (any, error) { return nil, err }})
	}
	e.h = e.srv.Handler()
	for path, want := range map[string][2]any{"/api/v1/busy/a": {409, "SITE_BUSY"}, "/api/v1/gone/a": {404, "SITE_NOT_FOUND"}} {
		if resp, env := e.do(t, "POST", path, e.admin, ""); resp.StatusCode != want[0].(int) || code(env) != want[1].(string) {
			t.Errorf("%s : %d %+v", path, resp.StatusCode, env)
		}
	}
}

func TestAllowedIPs(t *testing.T) {
	e := setup(t)
	e.srv.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	h := e.srv.Handler()
	r := httptest.NewRequest("GET", "/api/v1/things/a", nil)
	r.RemoteAddr = "198.51.100.7:1"
	r.Header.Set("Authorization", "Bearer "+e.admin)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 || !strings.Contains(w.Body.String(), "IP_NOT_ALLOWED") {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	r.RemoteAddr = "203.0.113.9:1"
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("adresse permise : %d", w.Code)
	}
}

// Audit : une ligne par requête authentifiée, clé identifiée, jamais la chaîne de requête.
func TestAudit(t *testing.T) {
	e := setup(t)
	e.do(t, "DELETE", "/api/v1/things/a?confirm=a", e.admin, "")
	e.do(t, "GET", "/api/v1/things/a", "", "")
	rows, err := e.db.Query(`SELECT COALESCE(key_name, ''), method, path, status, ip FROM api_audit ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var k, m, p, ip string
		var st int
		rows.Scan(&k, &m, &p, &st, &ip)
		got = append(got, strings.Join([]string{k, m, p, ip}, " ")+" "+http.StatusText(st))
	}
	// Requête sans jeton non écrite en base (audit AM-5) : seules les requêtes authentifiées le sont.
	want := []string{"admin DELETE /api/v1/things/a 198.51.100.7 OK"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("%q", got)
	}
	n, err := PurgeAudit(e.db, time.Now().Add(time.Hour))
	if err != nil || n != 1 {
		t.Fatal(n, err)
	}
}

func TestOpenAPIAndDocs(t *testing.T) {
	e := setup(t)
	spec := e.srv.OpenAPI()
	raw, _ := json.Marshal(spec)
	var doc struct {
		OpenAPI string                               `json:"openapi"`
		Paths   map[string]map[string]map[string]any `json:"paths"`
	}
	json.Unmarshal(raw, &doc)
	if doc.OpenAPI != "3.1.0" {
		t.Fatal(doc.OpenAPI)
	}
	// Couverture : chaque route est décrite, avec portée et sécurité.
	for _, rt := range e.srv.Routes() {
		op := doc.Paths[Prefix+rt.Path][strings.ToLower(rt.Method)]
		if op == nil {
			t.Errorf("%s %s absent de la spécification", rt.Method, rt.Path)
			continue
		}
		if rt.Scope != "" && op["x-required-scope"] != rt.Scope {
			t.Errorf("%s %s : portée %v", rt.Method, rt.Path, op["x-required-scope"])
		}
	}
	post := doc.Paths[Prefix+"/things"]["post"]
	if post["requestBody"] == nil || post["responses"].(map[string]any)["201"] == nil {
		t.Errorf("POST /things : %v", post)
	}
	// 204 : réponse sans contenu dans la spécification.
	gone, _ := doc.Paths[Prefix+"/notes/{name}"]["delete"]["responses"].(map[string]any)["204"].(map[string]any)
	if gone == nil || gone["content"] != nil {
		t.Errorf("DELETE /notes/{name} : réponse 204 %v", gone)
	}
	del := doc.Paths[Prefix+"/things/{name}"]["delete"]
	if !strings.Contains(mustJSON(del), `"confirm"`) || !strings.Contains(mustJSON(del["responses"]), "CONFIRMATION_REQUIRED") {
		t.Errorf("DELETE sans confirmation documentée : %v", del)
	}
	// Erreurs (G-177) : une seule réponse « default » par route, au schéma Error, qui liste les
	// codes possibles ; plus aucun code d'erreur en réponse à part.
	for path, ops := range doc.Paths {
		for method, op := range ops {
			resps := op["responses"].(map[string]any)
			def, _ := resps["default"].(map[string]any)
			if def == nil || !strings.Contains(mustJSON(def), `#/components/schemas/Error`) || !strings.Contains(mustJSON(def), "401 (Unauthorized) : `API_KEY_EXPIRED`, `INVALID_API_KEY`, `UNAUTHENTICATED`") || !strings.Contains(mustJSON(def), "500 (Internal Server Error) : `INTERNAL_ERROR`") || !strings.Contains(mustJSON(def), "INSUFFICIENT_ROLE") {
				t.Errorf("%s %s : réponse default %v", method, path, def)
			}
			for code := range resps {
				if code != "default" && code >= "400" {
					t.Errorf("%s %s : réponse d'erreur %s à part", method, path, code)
				}
			}
		}
	}
	get := mustJSON(doc.Paths[Prefix+"/things"]["get"]["responses"])
	if strings.Contains(get, "CONFIRMATION_REQUIRED") || strings.Contains(get, "INVALID_JSON") || strings.Contains(get, "JOB_ALREADY_RUNNING") {
		t.Errorf("GET /things : codes hors de propos %s", get)
	}
	if !strings.Contains(mustJSON(post["responses"]), "VALIDATION_FAILED") || !strings.Contains(mustJSON(post["responses"]), "INVALID_JSON") || !strings.Contains(mustJSON(post["responses"]), "IDEMPOTENCY_KEY_REUSED") {
		t.Errorf("POST /things : codes %s", mustJSON(post["responses"]))
	}
	if !strings.Contains(string(raw), `"thing":{"additionalProperties":false,"properties":{"count":{"type":"integer"},"name":{"description":"nom","type":"string"}},"required":["name"],"type":"object"}`) {
		t.Errorf("schéma de thing : %s", raw)
	}
	// Spécification et Swagger UI : publics, sans script inline.
	for path, want := range map[string]string{"/api/v1/openapi.json": `"openapi":"3.1.0"`, "/api/docs/": `<script src="init.js">`, "/api/docs/init.js": "SwaggerUIBundle", "/api/docs/swagger-ui.css": ".swagger-ui", "/api/docs/swagger-ui-standalone-preset.js": "StandaloneLayout"} {
		w := httptest.NewRecorder()
		e.h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 200 || !strings.Contains(w.Body.String(), want) {
			t.Errorf("%s : %d", path, w.Code)
		}
		if csp := w.Header().Get("Content-Security-Policy"); strings.HasPrefix(path, "/api/docs/") && (!strings.Contains(csp, "script-src 'self'") || !strings.Contains(csp, "form-action 'none'")) {
			t.Errorf("%s : CSP %q", path, w.Header().Get("Content-Security-Policy"))
		}
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, httptest.NewRequest("GET", "/api/docs/", nil))
	if strings.Contains(w.Body.String(), "<script>") {
		t.Error("script inline dans Swagger UI")
	}
	// Clé d'API obligatoire pour les essais (G-174), saisie par le bouton « Authorize » (G-176) :
	// pas de champ à part dans la page ; sans clé, aucune méthode d'envoi ; l'action authorize de
	// Swagger UI est enveloppée (clé vérifiée sur /users/me, erreur dans la fenêtre), puis la clé
	// est posée comme jeton du schéma bearerAuth ; « Logout » referme les essais ; rien n'est gardé
	// dans le navigateur.
	if strings.Contains(w.Body.String(), "<input") || strings.Contains(w.Body.String(), "<form") {
		t.Error("champ en dehors de Swagger UI")
	}
	w = httptest.NewRecorder()
	e.h.ServeHTTP(w, httptest.NewRequest("GET", "/api/docs/init.js", nil))
	js := w.Body.String()
	for _, want := range []string{`specURL = "/api/v1/openapi.json"`, `meURL = "/api/v1/users/me"`, "supportedSubmitMethods: key ? all : []", `ui.preauthorizeApiKey("bearerAuth", key)`,
		"persistAuthorization: false", `"Authorization": "Bearer " + key`, `credentials: "omit"`, "keyRe.test(key)", `build("");`,
		"plugins: [gate]", "wrapActions", "authorize: function (ori, system)", "if (key && key === current) { return ori(payload); }", "logout: function (ori)",
		`if (current) { build(""); }`, `newAuthErr({authId: "bearerAuth"`, `e.code === "IP_NOT_ALLOWED_FOR_KEY"`,
		// Disposition complète (G-176) : barre du haut, liste dépliée, exemples, sans validateur en ligne.
		`presets: [SwaggerUIBundle.presets.apis, SwaggerUIStandalonePreset], layout: "StandaloneLayout"`, `docExpansion: "list"`, `defaultModelRendering: "example"`,
		"validatorUrl: null", `urls: [{url: specURL, name: "W3Panel API v1"}]`} {
		if !strings.Contains(js, want) {
			t.Errorf("init.js sans %q", want)
		}
	}
	if strings.Contains(js, "localStorage") || strings.Contains(js, "sessionStorage") || strings.Contains(js, "cookie") {
		t.Error("init.js garde la clé dans le navigateur")
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// Route en 204 (suppression d'un élément dont il ne reste rien à rendre) : aucun corps, même si
// le gestionnaire rend une valeur ; l'écriture reste inscrite (AfterWrite) ; une erreur garde
// l'enveloppe.
func TestNoContent(t *testing.T) {
	e := setup(t)
	written := 0
	e.srv.AfterWrite = func(c *Ctx, rt Route) { written++ }
	raw := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("DELETE", "https://api.test:8444"+path, nil)
		r.RemoteAddr = "198.51.100.7:40000"
		r.Header.Set("Authorization", "Bearer "+e.admin)
		w := httptest.NewRecorder()
		e.h.ServeHTTP(w, r)
		return w
	}
	w := raw("/api/v1/notes/a")
	if w.Code != 204 || w.Body.Len() != 0 || w.Header().Get("Content-Type") != "" || w.Header().Get("X-Request-Id") == "" || written != 1 {
		t.Fatalf("%d %q (Content-Type %q, %d écriture inscrite)", w.Code, w.Body.String(), w.Header().Get("Content-Type"), written)
	}
	w = raw("/api/v1/notes/absent")
	if w.Code != 404 || !strings.Contains(w.Body.String(), `"code":"NOTE_NOT_FOUND"`) || written != 1 {
		t.Fatalf("%d %s (%d écritures inscrites)", w.Code, w.Body.String(), written)
	}
}

// Un seul serveur (décision du 21 nov. 2026) : plus d'alias /servers/local/….
func TestNoServerAlias(t *testing.T) {
	e := setup(t)
	if resp, _ := e.do(t, "GET", "/api/v1/servers/local/things/a", e.read, ""); resp.StatusCode != 404 {
		t.Fatalf("alias encore servi : %d", resp.StatusCode)
	}
}

// TestPlainHTTPRequiresLocalOrProxyPeer : en HTTP clair (mode proxy), seuls la machine et
// les proxys déclarés peuvent appeler l'API ; un client direct est refusé avant toute lecture
// du jeton (audit AM-4).
func TestPlainHTTPRequiresLocalOrProxyPeer(t *testing.T) {
	e := setup(t)
	e.srv.TLS = false
	e.srv.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	h := e.srv.Handler()
	for peer, want := range map[string]int{"198.51.100.7:1": 403, "127.0.0.1:1": 200, "[::1]:1": 200, "10.1.2.3:1": 200} {
		r := httptest.NewRequest("GET", "/api/v1/things/a", nil)
		r.RemoteAddr = peer
		r.Header.Set("Authorization", "Bearer "+e.admin)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want || (want == 403 && !strings.Contains(w.Body.String(), "PROXY_REQUIRED")) {
			t.Errorf("%s : %d %s", peer, w.Code, w.Body.String())
		}
	}
}

// AX-11 (audit du 22 nov. 2026) : derrière un proxy déclaré, toutes les lignes X-Forwarded-For
// comptent ; la ligne ajoutée par le proxy l'emporte sur celle que le client a fournie, et une
// adresse d'un proxy de confiance n'est jamais prise pour le client.
func TestProxyClientIPReadsAllLines(t *testing.T) {
	s := &Server{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
	for _, tc := range []struct {
		peer string
		xff  []string
		want string
	}{
		{"10.1.2.3:1", []string{"203.0.113.5", "198.51.100.9"}, "198.51.100.9"},
		{"10.1.2.3:1", []string{"203.0.113.5, 198.51.100.9, 10.4.4.4"}, "198.51.100.9"},
		{"198.51.100.7:1", []string{"203.0.113.5"}, "198.51.100.7"},
		{"[::ffff:10.1.2.3]:1", nil, "10.1.2.3"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = tc.peer
		for _, v := range tc.xff {
			r.Header.Add("X-Forwarded-For", v)
		}
		if got := s.clientIP(r); got != tc.want {
			t.Errorf("%s %v : %s, attendu %s", tc.peer, tc.xff, got, tc.want)
		}
	}
}

// LP-AUDIT-200 : requête de l'adresse de bouclage avec X-Forwarded-For, sans le jeton du relais
// du panneau (proxy inverse d'un site pointé vers l'API) : jamais locale ni autorisée par
// l'adresse de l'en-tête ; sans en-tête : locale.
func TestLoopbackWithForwardedForIsNotLocal(t *testing.T) {
	s := &Server{}
	for _, tc := range []struct {
		peer string
		xff  []string
		want string
	}{
		{"127.0.0.1:1", nil, "127.0.0.1"},
		{"127.0.0.1:1", []string{"203.0.113.5"}, "0.0.0.0"}, // jamais l'adresse choisie par l'en-tête
		{"[::1]:1", []string{"198.51.100.1, 203.0.113.9"}, "0.0.0.0"},
		{"127.0.0.1:1", []string{"127.0.0.1"}, "0.0.0.0"},
		{"203.0.113.7:1", []string{"10.0.0.1"}, "203.0.113.7"}, // hors de la machine : inchangé
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = tc.peer
		for _, v := range tc.xff {
			r.Header.Add("X-Forwarded-For", v)
		}
		if got := s.clientIP(r); got != tc.want {
			t.Errorf("%s %v : %s, attendu %s", tc.peer, tc.xff, got, tc.want)
		}
	}
}

// testAllowedIPs : adresses des clients des essais (boucle locale, réseaux de
// documentation dont 192.0.2.1 de httptest, proxy 10.0.0.0/8) ; une adresse autorisée
// est obligatoire par clé.
var testAllowedIPs = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("192.0.2.0/24")}

// TestKeyAllowedIPs : une clé ne fonctionne que depuis ses adresses autorisées (au moins une,
// obligatoire) ; ailleurs, 403 IP_NOT_ALLOWED_FOR_KEY, même avec le bon jeton.
func TestKeyAllowedIPs(t *testing.T) {
	e := setup(t)
	only, _ := apikey.ParseAllowedIPs("203.0.113.0/24")
	tok, _, err := e.srv.Keys.Create(context.Background(), "front-ip", []string{apikey.ScopeSitesRead}, only)
	if err != nil {
		t.Fatal(err)
	}
	h := e.srv.Handler()
	for peer, want := range map[string]int{"203.0.113.9:1": 200, "198.51.100.7:1": 403} {
		r := httptest.NewRequest("GET", "/api/v1/things/a", nil)
		r.RemoteAddr = peer
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want || (want == 403 && !strings.Contains(w.Body.String(), "IP_NOT_ALLOWED_FOR_KEY")) {
			t.Errorf("%s : %d %s", peer, w.Code, w.Body.String())
		}
	}
	// 0.6.1 : le refus dit l'adresse vue et le réseau à ajouter (/64 en IPv6).
	r := httptest.NewRequest("GET", "/api/v1/things/a", nil)
	r.RemoteAddr = "[2001:db8:1:2:aaaa:bbbb:cccc:dddd]:1"
	r.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if body := w.Body.String(); w.Code != 403 || !strings.Contains(body, "2001:db8:1:2:aaaa:bbbb:cccc:dddd") || !strings.Contains(body, `"field":"suggestedNetwork","message":"2001:db8:1:2::/64"`) {
		t.Errorf("message du refus : %s", body)
	}
	if SuggestedNetwork("198.51.100.7") != "198.51.100.7" || SuggestedNetwork("::ffff:198.51.100.7") != "198.51.100.7" {
		t.Error("réseau suggéré en IPv4")
	}
}

// AX-33 (audit du 22 nov. 2026) : une clé utilisée depuis une adresse refusée compte comme un
// échec d'authentification (429 au-delà de 20 par minute), sans ligne d'audit ni date
// d'utilisation ; depuis une adresse autorisée, la requête est écrite et datée.
func TestRefusedIPCountsAsFailure(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	only, _ := apikey.ParseAllowedIPs("203.0.113.0/24")
	tok, _, err := e.srv.Keys.Create(ctx, "fuitee", []string{apikey.ScopeSitesRead}, only)
	if err != nil {
		t.Fatal(err)
	}
	h := e.srv.Handler()
	send := func(peer string) int {
		r := httptest.NewRequest("GET", "/api/v1/things/a", nil)
		r.RemoteAddr = peer
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	last := 0
	for i := 0; i < 25; i++ {
		last = send("198.51.100.7:1")
	}
	var audited int
	e.srv.AuditDB.QueryRow(`SELECT COUNT(*) FROM api_audit`).Scan(&audited)
	list, _ := e.srv.Keys.List(ctx)
	var used *time.Time
	for _, k := range list {
		if k.Name == "fuitee" {
			used = k.LastUsed
		}
	}
	if last != http.StatusTooManyRequests || audited != 0 || used != nil {
		t.Fatalf("adresse refusée : dernier code %d, %d ligne(s) d'audit, utilisée %v", last, audited, used)
	}
	if code := send("203.0.113.9:1"); code != 200 {
		t.Fatalf("adresse autorisée : %d", code)
	}
	e.srv.AuditDB.QueryRow(`SELECT COUNT(*) FROM api_audit`).Scan(&audited)
	list, _ = e.srv.Keys.List(ctx)
	for _, k := range list {
		if k.Name == "fuitee" {
			used = k.LastUsed
		}
	}
	if audited != 1 || used == nil {
		t.Fatalf("adresse autorisée : %d ligne(s) d'audit, utilisée %v", audited, used)
	}
}

// Clé expirée (audit de l'API, API-2) : 401 API_KEY_EXPIRED pour le bon jeton, comptée comme un
// échec d'authentification ; un jeton faux reste INVALID_API_KEY.
func TestExpiredKey(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	soon := time.Now().Add(time.Hour)
	token, _, err := e.srv.Keys.CreateExpiring(ctx, "courte", "", []string{apikey.ScopeSitesRead}, testAllowedIPs, &soon)
	if err != nil {
		t.Fatal(err)
	}
	if resp, env := e.do(t, "GET", "/api/v1/things/a", token, ""); resp.StatusCode != 200 {
		t.Fatalf("avant la fin : %d %+v", resp.StatusCode, env)
	}
	e.srv.Keys.Now = func() time.Time { return soon.Add(time.Minute) }
	resp, env := e.do(t, "GET", "/api/v1/things/a", token, "")
	if resp.StatusCode != 401 || code(env) != "API_KEY_EXPIRED" || !strings.Contains(resp.Header.Get("WWW-Authenticate"), "expired") {
		t.Fatalf("après la fin : %d %+v", resp.StatusCode, env)
	}
	if resp, env := e.do(t, "GET", "/api/v1/things/a", token[:len(token)-2]+"zz", ""); resp.StatusCode != 401 || code(env) != "INVALID_API_KEY" {
		t.Fatalf("jeton faux : %d %+v", resp.StatusCode, env)
	}
	token2, _, err := e.srv.Keys.Renew(ctx, "courte", nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp, _ := e.do(t, "GET", "/api/v1/things/a", token2, ""); resp.StatusCode != 200 {
		t.Fatalf("après renouvellement : %d", resp.StatusCode)
	}
}

// Clé d'idempotence (audit de l'API, API-16) : une requête POST renvoyée avec la même clé
// reçoit la réponse de la première, sans que le gestionnaire soit rappelé.
// AX-26 (audit du 22 nov. 2026) : une requête restée « en cours » plus de 10 minutes (processus
// arrêté net) ne bloque plus sa clé ; la chaîne de requête compte dans l'empreinte.
func TestIdempotencyStaleAndQuery(t *testing.T) {
	e := setup(t)
	now := time.Now()
	calls := 0
	s := &Server{Keys: e.srv.Keys, AuditDB: e.db, RateLimit: 1000, TLS: true, Now: func() time.Time { return now }}
	s.Add(Route{Method: "POST", Path: "/orders", Tag: "Test", Summary: "créer", Scope: apikey.ScopeSitesRead, Status: 201,
		Handle: func(c *Ctx) (any, error) { calls++; return thing{Name: fmt.Sprint(calls)}, nil }})
	h := s.Handler()
	post := func(path, idem string) int {
		r := httptest.NewRequest("POST", "https://api.test:8444/api/v1"+path, nil)
		r.RemoteAddr = "198.51.100.7:40000"
		r.Header.Set("Authorization", "Bearer "+e.read)
		r.Header.Set("Idempotency-Key", idem)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	key, err := e.srv.Keys.Verify(context.Background(), e.read)
	if err != nil {
		t.Fatal(err)
	}
	for idem, age := range map[string]time.Duration{"abandonnee": 11 * time.Minute, "en-cours": time.Minute} {
		sum := sha256.Sum256([]byte("POST /api/v1/orders\n"))
		e.db.Exec(`INSERT INTO api_idempotency (key_id, idem_key, fingerprint, created_at, status) VALUES (?, ?, ?, ?, 0)`, key.ID, idem, hex.EncodeToString(sum[:]), store.FormatTime(now.Add(-age)))
	}
	if code := post("/orders", "abandonnee"); code != 201 || calls != 1 {
		t.Fatalf("requête abandonnée : %d, %d appel(s)", code, calls)
	}
	if code := post("/orders", "en-cours"); code != 409 {
		t.Fatalf("requête récente en cours : %d", code)
	}
	if post("/orders?a=1", "requete") != 201 || post("/orders?a=2", "requete") != 422 {
		t.Fatal("chaîne de requête hors de l'empreinte")
	}
}

func TestIdempotencyKey(t *testing.T) {
	e := setup(t)
	now := time.Now()
	var calls, fail int
	s := &Server{Keys: e.srv.Keys, AuditDB: e.db, RateLimit: 1000, TLS: true, Now: func() time.Time { return now }}
	s.Add(
		Route{Method: "POST", Path: "/orders", Tag: "Test", Summary: "créer", Scope: apikey.ScopeSitesRead, Request: thing{}, Response: thing{}, Status: 201,
			Handle: func(c *Ctx) (any, error) {
				var in thing
				if err := c.Decode(&in); err != nil {
					return nil, err
				}
				calls++
				if in.Name == "panne" && fail > 0 {
					fail--
					return nil, errors.New("panne")
				}
				if in.Name == "" {
					return nil, Unprocessable("VALIDATION_FAILED", "données invalides", map[string][]string{"name": {"obligatoire"}})
				}
				return thing{Name: fmt.Sprintf("%s-%d", in.Name, calls)}, nil
			}},
		Route{Method: "GET", Path: "/orders", Tag: "Test", Summary: "lire", Scope: apikey.ScopeSitesRead, Handle: func(c *Ctx) (any, error) { calls++; return nil, nil }},
	)
	h := s.Handler()
	post := func(token, idem, body string) (*httptest.ResponseRecorder, string) {
		r := httptest.NewRequest("POST", "https://api.test:8444/api/v1/orders", strings.NewReader(body))
		r.RemoteAddr = "198.51.100.7:40000"
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		if idem != "" {
			r.Header.Set("Idempotency-Key", idem)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w, strings.TrimSpace(w.Body.String())
	}
	// Sans en-tête : chaque envoi refait l'opération.
	post(e.read, "", `{"name":"a"}`)
	post(e.read, "", `{"name":"a"}`)
	if calls != 2 {
		t.Fatalf("sans clé : %d appels", calls)
	}
	// Même clé, même requête : une seule exécution, même réponse, rejeu annoncé.
	first, body1 := post(e.read, "cmd-1", `{"name":"a"}`)
	again, body2 := post(e.read, "cmd-1", `{"name":"a"}`)
	if calls != 3 || first.Code != 201 || again.Code != 201 || body1 != body2 || !strings.Contains(body1, `"a-3"`) ||
		first.Header().Get("Idempotent-Replayed") != "" || again.Header().Get("Idempotent-Replayed") != "true" {
		t.Fatalf("rejeu : %d appels, %d %s / %d %s", calls, first.Code, body1, again.Code, body2)
	}
	// Même clé, autre corps : refusé ; autre clé d'API, même clé d'idempotence : indépendante.
	if w, body := post(e.read, "cmd-1", `{"name":"b"}`); w.Code != 422 || !strings.Contains(body, "IDEMPOTENCY_KEY_REUSED") || calls != 3 {
		t.Fatalf("autre corps : %d %s", w.Code, body)
	}
	if w, body := post(e.admin, "cmd-1", `{"name":"a"}`); w.Code != 201 || !strings.Contains(body, `"a-4"`) {
		t.Fatalf("autre clé d'API : %d %s", w.Code, body)
	}
	// Erreur du client (4xx) : gardée et rejouée ; erreur du serveur (5xx) : rien de gardé.
	post(e.read, "cmd-vide", `{"name":""}`)
	if w, body := post(e.read, "cmd-vide", `{"name":""}`); w.Code != 422 || !strings.Contains(body, "VALIDATION_FAILED") || calls != 5 || w.Header().Get("Idempotent-Replayed") != "true" {
		t.Fatalf("4xx rejoué : %d %s (%d appels)", w.Code, body, calls)
	}
	fail = 1
	if w, _ := post(e.read, "cmd-panne", `{"name":"panne"}`); w.Code != 500 {
		t.Fatalf("panne : %d", w.Code)
	}
	if w, body := post(e.read, "cmd-panne", `{"name":"panne"}`); w.Code != 201 || calls != 7 || w.Header().Get("Idempotent-Replayed") != "" {
		t.Fatalf("après un 5xx : %d %s (%d appels)", w.Code, body, calls)
	}
	// Première requête encore en cours : 409, sans appel.
	e.db.Exec(`INSERT INTO api_idempotency (key_id, idem_key, fingerprint, created_at) SELECT key_id, 'cmd-cours', fingerprint, created_at FROM api_idempotency WHERE idem_key = 'cmd-panne'`)
	if w, body := post(e.read, "cmd-cours", `{"name":"panne"}`); w.Code != 409 || !strings.Contains(body, "IDEMPOTENCY_IN_PROGRESS") || calls != 7 {
		t.Fatalf("en cours : %d %s", w.Code, body)
	}
	// Clé mal formée : refusée ; hors POST : en-tête ignoré.
	for _, bad := range []string{"a b", "é", strings.Repeat("x", 129), "a/b"} {
		if w, body := post(e.read, bad, `{"name":"a"}`); w.Code != 400 || !strings.Contains(body, "INVALID_IDEMPOTENCY_KEY") {
			t.Errorf("%q : %d %s", bad, w.Code, body)
		}
	}
	r := httptest.NewRequest("GET", "https://api.test:8444/api/v1/orders", nil)
	r.RemoteAddr = "198.51.100.7:40000"
	r.Header.Set("Authorization", "Bearer "+e.read)
	r.Header.Set("Idempotency-Key", "cmd-1")
	h.ServeHTTP(httptest.NewRecorder(), r)
	h.ServeHTTP(httptest.NewRecorder(), r.Clone(r.Context()))
	if calls != 9 {
		t.Fatalf("GET : %d appels", calls)
	}
	// Au-delà de 24 h : la clé est oubliée, l'opération est refaite.
	now = now.Add(IdempotencyTTL + time.Minute)
	if w, body := post(e.read, "cmd-1", `{"name":"a"}`); w.Code != 201 || !strings.Contains(body, `"a-10"`) || w.Header().Get("Idempotent-Replayed") != "" {
		t.Fatalf("après 24 h : %d %s", w.Code, body)
	}
	spec, _ := json.Marshal(s.OpenAPI())
	if !strings.Contains(string(spec), `"name":"Idempotency-Key"`) {
		t.Error("en-tête absent de la spécification")
	}
}

// Relais du panneau (G-173) : l'adresse de X-Forwarded-For n'est crue que d'une requête venue de
// la boucle locale avec le bon jeton du relais ; sinon c'est l'adresse TCP qui compte, et une clé
// limitée à ses adresses ne se contourne ni par un faux en-tête ni par un processus local.
// Identifiant de requête : celui du relais du panneau est repris, celui d'un autre client non.
func TestRelayedRequestID(t *testing.T) {
	e := setup(t)
	e.srv.RelayToken = RelayToken([]byte("secret-applicatif-d-essai"))
	h := e.srv.Handler()
	const id = "0123456789abcdef"
	for _, c := range []struct {
		name, relay, id string
		same            bool
	}{{"relais", e.srv.RelayToken, id, true}, {"client", "", id, false}, {"faux relais", "x", id, false}, {"relais, identifiant mal formé", e.srv.RelayToken, "a b", false}} {
		r := httptest.NewRequest("GET", "/api/v1/things/a", nil)
		r.RemoteAddr = "127.0.0.1:5000"
		r.Header.Set("X-Forwarded-For", "203.0.113.9")
		r.Header.Set(RelayHeader, c.relay)
		r.Header.Set("X-Request-Id", c.id)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if got := w.Header().Get("X-Request-Id"); (got == id) != c.same || len(got) != 16 {
			t.Errorf("%s : %q", c.name, got)
		}
	}
}

func TestRelayedClientIP(t *testing.T) {
	e := setup(t)
	secret := []byte("secret-applicatif-d-essai")
	e.srv.RelayToken = RelayToken(secret)
	if RelayToken(nil) != "" || RelayToken(secret) == RelayToken([]byte("autre")) || len(e.srv.RelayToken) != 64 {
		t.Fatal("jeton du relais")
	}
	only, _ := apikey.ParseAllowedIPs("203.0.113.0/24")
	tok, _, err := e.srv.Keys.Create(context.Background(), "relayee", []string{apikey.ScopeSitesRead}, only)
	if err != nil {
		t.Fatal(err)
	}
	h := e.srv.Handler()
	call := func(peer, xff, relay string) int {
		r := httptest.NewRequest("GET", "/api/v1/things/a", nil)
		r.RemoteAddr = peer
		r.Header.Set("Authorization", "Bearer "+tok)
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		if relay != "" {
			r.Header.Set(RelayHeader, relay)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	good := e.srv.RelayToken
	for _, c := range []struct {
		name, peer, xff, relay string
		want                   int
	}{
		{"relais, client autorisé", "127.0.0.1:5000", "203.0.113.9", good, 200},
		{"relais IPv6, client autorisé", "[::1]:5000", "203.0.113.9", good, 200},
		{"relais, client non autorisé", "127.0.0.1:5000", "198.51.100.7", good, 403},
		{"jeton faux depuis la machine", "127.0.0.1:5000", "203.0.113.9", "faux", 403},
		{"sans jeton depuis la machine", "127.0.0.1:5000", "203.0.113.9", "", 403},
		{"bon jeton hors de la machine", "198.51.100.7:5000", "203.0.113.9", good, 403},
		{"relais, deux adresses", "127.0.0.1:5000", "203.0.113.9, 203.0.113.10", good, 403},
		{"relais, adresse illisible", "127.0.0.1:5000", "pas-une-adresse", good, 403},
	} {
		if got := call(c.peer, c.xff, c.relay); got != c.want {
			t.Errorf("%s : %d, attendu %d", c.name, got, c.want)
		}
	}
	// Sans jeton configuré (secret applicatif illisible), aucun relais n'est cru, même un en-tête
	// vide qui « égalerait » le jeton vide.
	e.srv.RelayToken = ""
	for _, relay := range []string{good, ""} {
		if got := call("127.0.0.1:5000", "203.0.113.9", relay); got != 403 {
			t.Errorf("sans jeton configuré, en-tête %q : %d", relay, got)
		}
	}
}

// AX-37, AX-38 (audit du 22 nov. 2026) : spécification publique limitée par adresse ; un
// IPv6 compte pour son /64 ; peek ne crée pas d'entrée ; table plafonnée.
func TestPublicLimitsAndIPv6(t *testing.T) {
	e := setup(t)
	h := e.srv.Handler()
	get := func(peer string) int {
		r := httptest.NewRequest("GET", "https://api.test/api/v1/openapi.json", nil)
		r.RemoteAddr = peer
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	for i := 0; i < 60; i++ {
		// Adresses différentes du même /64 : une seule adresse pour la limite.
		if code := get(fmt.Sprintf("[2001:db8::%x]:1", i+1)); code != 200 {
			t.Fatalf("requête %d : %d", i, code)
		}
	}
	if code := get("[2001:db8::ffff]:1"); code != http.StatusTooManyRequests {
		t.Fatalf("61e requête du même /64 : %d", code)
	}
	if code := get("[2001:db8:0:1::1]:1"); code != 200 {
		t.Fatalf("autre /64 : %d", code)
	}
	l := newLimiter(2, time.Minute, time.Now)
	for i := 0; i < 5; i++ {
		l.peek(fmt.Sprint(i))
	}
	if len(l.seen) != 0 {
		t.Fatalf("peek a créé %d entrées", len(l.seen))
	}
	// LP-AUDIT-228 : une adresse bloquée (maximum atteint) le reste quand la table déborde.
	l.allow("bloquee")
	l.allow("bloquee")
	for i := 0; i <= maxLimiterKeys+1; i++ {
		l.allow(fmt.Sprint("k", i))
	}
	if len(l.seen) > maxLimiterKeys {
		t.Fatalf("table non plafonnée : %d", len(l.seen))
	}
	if l.allow("bloquee") {
		t.Fatal("blocage levé par le débordement de la table")
	}
	if addrkey.Of("203.0.113.9") != "203.0.113.9" || addrkey.Of("::ffff:203.0.113.9") != "::ffff:203.0.113.9" || addrkey.Of("2001:db8::1") != "2001:db8::/64" {
		t.Fatal("clé d'adresse")
	}
}

// AX-36 (audit du 22 nov. 2026) : refus d'accès et blocage d'une adresse écrits au journal du
// service (bornés par adresse) ; une panique y laisse sa pile.
func TestRefusalsAndPanicsLogged(t *testing.T) {
	e := setup(t)
	var buf bytes.Buffer
	var mu sync.Mutex
	e.srv.Log = slog.New(slog.NewTextHandler(writerFunc(func(p []byte) (int, error) { mu.Lock(); defer mu.Unlock(); return buf.Write(p) }), nil))
	h := e.srv.Handler()
	call := func(path, token string) {
		r := httptest.NewRequest("GET", "https://api.test"+path, nil)
		r.RemoteAddr = "198.51.100.7:1"
		if path == "/api/v1/panic" {
			r.RemoteAddr = "203.0.113.9:1" // l'adresse précédente est bloquée
		}
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
	for i := 0; i < 25; i++ {
		call("/api/v1/things/a", "lpk_000000000000_"+strings.Repeat("A", 43))
	}
	call("/api/v1/panic", e.admin)
	mu.Lock()
	out := buf.String()
	mu.Unlock()
	if n := strings.Count(out, "accès refusé"); n != 5 {
		t.Errorf("%d refus écrits, attendu 5 (borne par adresse)", n)
	}
	if strings.Count(out, "adresse bloquée") != 1 {
		t.Errorf("blocage non écrit une fois : %s", out)
	}
	if !strings.Contains(out, "panique") || !strings.Contains(out, "pile=") || !strings.Contains(out, "goroutine") {
		t.Errorf("panique sans pile : %s", out)
	}
}

// writerFunc : io.Writer à partir d'une fonction.
type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// R5 (audit du 22 nov. 2026) : mauvais type d'un champ : détail par champ, sans nom de type Go.
func TestFieldTypeError(t *testing.T) {
	e := setup(t)
	resp, env := e.do(t, "POST", "/api/v1/things", e.admin, `{"name":12}`)
	if resp.StatusCode != 400 || code(env) != "INVALID_JSON" || len(env.Error.Details) != 1 ||
		env.Error.Details[0] != (ErrorDetail{Field: "name", Message: "type attendu : chaîne"}) || strings.Contains(env.Error.Message, "Go") {
		t.Errorf("type d'un champ : %d %+v", resp.StatusCode, env)
	}
}

// G-207 (AG-37) : refus passagers (429 TOO_MANY_JOBS, 409 JOB_ALREADY_RUNNING) non gardés par
// l'idempotence : la même clé rejouée plus tard refait l'opération (comme le dit Retry-After) ;
// un 409 d'état durable reste gardé et rejoué.
func TestIdempotencyTransientRefusals(t *testing.T) {
	e := setup(t)
	now := time.Now()
	calls, busy := 0, 0
	s := &Server{Keys: e.srv.Keys, AuditDB: e.db, RateLimit: 1000, TLS: true, Now: func() time.Time { return now }}
	s.Add(Route{Method: "POST", Path: "/orders", Tag: "Test", Summary: "créer", Scope: apikey.ScopeSitesRead, Request: thing{}, Response: thing{}, Status: 201,
		Handle: func(c *Ctx) (any, error) {
			var in thing
			if err := c.Decode(&in); err != nil {
				return nil, err
			}
			calls++
			if busy > 0 {
				busy--
				switch in.Name {
				case "occupe":
					return nil, &Error{Status: http.StatusTooManyRequests, Code: "TOO_MANY_JOBS", Message: "trop de tâches"}
				case "concurrent":
					return nil, &Error{Status: http.StatusConflict, Code: "JOB_ALREADY_RUNNING", Message: "déjà en cours"}
				case "conflit":
					return nil, &Error{Status: http.StatusConflict, Code: "CERTIFICATE_ACTIVE", Message: "état"}
				}
			}
			return thing{Name: in.Name}, nil
		}})
	h := s.Handler()
	post := func(idem, name string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "https://api.test:8444/api/v1/orders", strings.NewReader(`{"name":"`+name+`"}`))
		r.RemoteAddr = "198.51.100.7:40000"
		r.Header.Set("Authorization", "Bearer "+e.read)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", idem)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for _, name := range []string{"occupe", "concurrent"} {
		busy = 1
		if w := post("cmd-"+name, name); w.Code != 429 && w.Code != 409 {
			t.Fatalf("%s : %d", name, w.Code)
		}
		before := calls
		if w := post("cmd-"+name, name); w.Code != 201 || calls != before+1 || w.Header().Get("Idempotent-Replayed") != "" {
			t.Fatalf("%s : refus rejoué au lieu d'une nouvelle exécution (%d)", name, w.Code)
		}
	}
	busy = 1
	post("cmd-conflit", "conflit")
	before := calls
	if w := post("cmd-conflit", "conflit"); w.Code != 409 || calls != before || w.Header().Get("Idempotent-Replayed") != "true" {
		t.Fatalf("409 d'état : %d, rejoué %q", w.Code, w.Header().Get("Idempotent-Replayed"))
	}
}
