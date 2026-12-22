package web

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"w3panel/internal/frontend"
)

type fakeProbe struct {
	name string
	err  error
}

func (f fakeProbe) Name() string                { return f.name }
func (f fakeProbe) Check(context.Context) error { return f.err }

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestHealthOK(t *testing.T) {
	h := New(Options{Log: quiet(), TLS: true, Probes: []Probe{fakeProbe{name: "database"}}})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/healthz", nil))
	if rec.Code != 200 {
		t.Fatalf("statut %d", rec.Code)
	}
	var body map[string]any
	json.Unmarshal(rec.Body.Bytes(), &body)
	if _, ok := body["version"]; body["status"] != "ok" || ok {
		t.Fatalf("corps inattendu : %v", body)
	}
	if rec.Header().Get("Strict-Transport-Security") == "" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("en-têtes de sécurité absents : %v", rec.Header())
	}
}

func TestHealthFailureHidesDetails(t *testing.T) {
	h := New(Options{Log: quiet(), Probes: []Probe{fakeProbe{name: "database", err: errors.New("/secret/path: locked")}}})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/healthz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("statut %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "secret") {
		t.Fatal("détail d'erreur divulgué")
	}
}

func TestNoHSTSInPlainHTTP(t *testing.T) {
	h := New(Options{Log: quiet()})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/healthz", nil))
	if rec.Header().Get("Strict-Transport-Security") != "" {
		t.Fatal("HSTS ne doit pas être envoyé en HTTP clair")
	}
}

func TestMethodNotAllowedAndNotFound(t *testing.T) {
	h := New(Options{Log: quiet()})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/healthz", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /healthz : %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/nope", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("route inconnue : %d (le PHP redirigeait vers /login, S20)", rec.Code)
	}
}

func TestRobots(t *testing.T) {
	h := New(Options{Log: quiet()})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/robots.txt", nil))
	if rec.Body.String() != "User-agent: *\nDisallow: /" {
		t.Fatalf("robots.txt : %q", rec.Body.String())
	}
}

func TestPanicBecomes500WithoutDetails(t *testing.T) {
	h := New(Options{Log: quiet(), Register: func(mux *http.ServeMux) {
		mux.HandleFunc("GET /boom", func(http.ResponseWriter, *http.Request) { panic("secret détail") })
	}})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/boom", nil))
	if rec.Code != 500 || strings.Contains(rec.Body.String(), "secret") {
		t.Fatalf("panique mal gérée : %d %q", rec.Code, rec.Body.String())
	}
}

func TestResolveClientIP(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32"), netip.MustParsePrefix("10.0.0.0/8")}
	cases := []struct {
		name, remote string
		xff          []string
		trusted      []netip.Prefix
		want         string
	}{
		{"sans proxy de confiance : en-tête ignoré", "203.0.113.9:5000", []string{"1.2.3.4"}, nil, "203.0.113.9"},
		{"pair non fiable : en-tête ignoré", "203.0.113.9:5000", []string{"1.2.3.4"}, trusted, "203.0.113.9"},
		{"proxy de confiance", "127.0.0.1:5000", []string{"198.51.100.7"}, trusted, "198.51.100.7"},
		{"usurpation à gauche ignorée", "127.0.0.1:5000", []string{"6.6.6.6, 198.51.100.7, 10.1.2.3"}, trusted, "198.51.100.7"},
		{"plusieurs en-têtes", "127.0.0.1:1", []string{"6.6.6.6", "198.51.100.8"}, trusted, "198.51.100.8"},
		{"en-tête mal formé", "127.0.0.1:1", []string{"pas-une-ip"}, trusted, "127.0.0.1"},
		{"IPv4 dans IPv6", "[::ffff:192.0.2.1]:1", nil, nil, "192.0.2.1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := resolveClientIP(tc.remote, tc.xff, tc.trusted); got != tc.want {
				t.Fatalf("reçu %s, attendu %s", got, tc.want)
			}
		})
	}
}

func TestAccessLogOmitsQueryString(t *testing.T) {
	var buf strings.Builder
	log := slog.New(slog.NewTextHandler(&buf, nil))
	h := New(Options{Log: log})
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/healthz?token=SECRET", nil))
	if strings.Contains(buf.String(), "SECRET") {
		t.Fatalf("jeton journalisé : %s", buf.String())
	}
}

func TestAssets(t *testing.T) {
	h := New(Options{Log: quiet()})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/assets/images/apple-touch-icon.png?v=2.5.5", nil))
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "image/png" ||
		rec.Header().Get("Access-Control-Allow-Origin") != "*" || rec.Header().Get("Cache-Control") != "max-age=2592000" {
		t.Fatalf("asset : %d %v", rec.Code, rec.Header())
	}
	if rec.Body.Len() < 200 {
		t.Fatal("contenu tronqué")
	}
	for _, p := range []string{"/assets/../web.go", "/assets/css/", "/assets/css//bootstrap.min.css", "/assets/js/fontawesome.all.js", "/assets/nope.css"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", p, nil))
		if rec.Code == 200 {
			t.Errorf("%s servi", p)
		}
	}
}

// Fichiers produits par Vite (build/, noms à empreinte) : servis avec un cache d'un an
// « immutable » ; .keep (fichier de dépôt) jamais servi.
func TestAssetsViteBuild(t *testing.T) {
	stamp, err := frontend.ReadStamp("../frontend/dist")
	if err != nil {
		t.Fatal(err)
	}
	entry := stamp.Entries["src/main.js"]
	h := New(Options{Log: quiet()})
	for path, ct := range map[string]string{"/" + entry.File: "text/javascript; charset=utf-8", "/" + entry.CSS[0]: "text/css; charset=utf-8"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != 200 || rec.Header().Get("Content-Type") != ct || rec.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" || rec.Body.Len() == 0 {
			t.Errorf("%s : %d %v", path, rec.Code, rec.Header())
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/assets/.keep", nil))
	if rec.Code == 200 {
		t.Error(".keep servi")
	}
}

// C3 (L237) : panneau derrière le proxy de Cloudflare. L'adresse du visiteur est celle de
// CF-Connecting-IP pour une connexion venue d'une plage de Cloudflare, directe ou par un proxy
// déclaré ; l'en-tête est ignoré de toute autre adresse, mal formé ou répété.
func TestCloudflareClientIP(t *testing.T) {
	cf := func() []netip.Prefix {
		return []netip.Prefix{netip.MustParsePrefix("162.158.0.0/15"), netip.MustParsePrefix("2400:cb00::/32")}
	}
	trusted := []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	cases := []struct {
		name, remote string
		xff, cfh     []string
		trusted      []netip.Prefix
		ranges       func() []netip.Prefix
		want         string
	}{
		{"connexion de Cloudflare", "162.159.124.22:443", nil, []string{"82.64.186.67"}, nil, cf, "82.64.186.67"},
		{"Cloudflare en IPv6, visiteur IPv6", "[2400:cb00:1::5]:443", nil, []string{" 2001:db8::7 "}, nil, cf, "2001:db8::7"},
		{"visiteur IPv4 dans IPv6", "162.159.124.22:443", nil, []string{"::ffff:198.51.100.4"}, nil, cf, "198.51.100.4"},
		{"connexion directe : en-tête forgé ignoré", "203.0.113.9:5000", nil, []string{"82.64.186.67"}, nil, cf, "203.0.113.9"},
		{"Cloudflare sans en-tête", "162.159.124.22:443", nil, nil, nil, cf, "162.159.124.22"},
		{"en-tête mal formé", "162.159.124.22:443", nil, []string{"82.64.186.67, 1.2.3.4"}, nil, cf, "162.159.124.22"},
		{"en-tête répété", "162.159.124.22:443", nil, []string{"82.64.186.67", "1.2.3.4"}, nil, cf, "162.159.124.22"},
		{"adresse avec zone", "162.159.124.22:443", nil, []string{"fe80::1%eth0"}, nil, cf, "162.159.124.22"},
		{"plages inconnues (fichier absent)", "162.159.124.22:443", nil, []string{"82.64.186.67"}, nil, func() []netip.Prefix { return nil }, "162.159.124.22"},
		{"sans plages", "162.159.124.22:443", nil, []string{"82.64.186.67"}, nil, nil, "162.159.124.22"},
		{"proxy déclaré, puis Cloudflare", "127.0.0.1:5000", []string{"162.159.124.22"}, []string{"82.64.186.67"}, trusted, cf, "82.64.186.67"},
		{"proxy déclaré, visiteur direct : en-tête ignoré", "127.0.0.1:5000", []string{"203.0.113.9"}, []string{"82.64.186.67"}, trusted, cf, "203.0.113.9"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got string
			h := clientIP(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = ClientIP(r.Context()) }), tc.trusted, tc.ranges)
			req := httptest.NewRequest("GET", "/", nil)
			req.RemoteAddr = tc.remote
			for _, v := range tc.xff {
				req.Header.Add("X-Forwarded-For", v)
			}
			for _, v := range tc.cfh {
				req.Header.Add("CF-Connecting-IP", v)
			}
			h.ServeHTTP(httptest.NewRecorder(), req)
			if got != tc.want {
				t.Fatalf("reçu %s, attendu %s", got, tc.want)
			}
		})
	}
}
