package adminer

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/fcgi"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"w3panel/internal/fastcgi"
)

// fakeFPM : serveur FastCGI qui renvoie en JSON les paramètres reçus et le corps.
func fakeFPM(t *testing.T) *Gateway {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "fpm.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go fcgi.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		// ProcessEnv ne rend que les paramètres non standard ; les variables CGI standard
		// sont reconstituées depuis la requête.
		env := fcgi.ProcessEnv(r)
		env["BODY"] = string(body)
		env["REQUEST_METHOD"], env["REQUEST_URI"], env["QUERY_STRING"] = r.Method, r.URL.RequestURI(), r.URL.RawQuery
		env["REMOTE_ADDR"], _, _ = net.SplitHostPort(r.RemoteAddr)
		if r.TLS != nil {
			env["HTTPS"] = "on"
		}
		if r.ContentLength > 0 {
			env["CONTENT_LENGTH"] = strconv.FormatInt(r.ContentLength, 10)
		}
		for k, v := range r.Header {
			name := "HTTP_" + strings.ReplaceAll(strings.ToUpper(k), "-", "_")
			if k == "Content-Type" {
				name = "CONTENT_TYPE"
			}
			env[name] = strings.Join(v, ", ")
		}
		w.Header().Set("X-Powered-By", "PHP/8.4")
		w.Header().Set("Set-Cookie", "adminer_sid=abc; path=/adminer/")
		_ = json.NewEncoder(w).Encode(env)
	}))
	return &Gateway{Client: &fastcgi.Client{Network: "unix", Addr: sock, DialTimeout: time.Second}, Script: "/usr/share/w3panel/adminer/index.php", MaxBody: 1 << 20}
}

func serve(t *testing.T, g *Gateway, r *http.Request, req Request) (*httptest.ResponseRecorder, map[string]string) {
	t.Helper()
	w := httptest.NewRecorder()
	g.Serve(w, r, req)
	env := map[string]string{}
	if w.Code == 200 {
		if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
			t.Fatalf("%v : %s", err, w.Body.String())
		}
	}
	return w, env
}

// Contrat : serveur imposé, identifiants seulement en connexion automatique, ni cookie du
// panneau ni en-têtes de proxy transmis.
func TestParamsAndFiltering(t *testing.T) {
	g := fakeFPM(t)
	r := httptest.NewRequest("POST", "https://panel.example.test:8443/adminer/?server=db%3A3306&username=u", strings.NewReader("auth%5Bx%5D=1"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Cookie", "w3panel_session=SECRET; adminer_sid=abc; adminer_key=k")
	r.Header.Set("X-Forwarded-Prefix", "/evil")
	r.Header.Set("X-Forwarded-For", "203.0.113.9")
	r.Header.Set("Proxy", "http://evil:8080")
	r.Header.Set("Accept-Language", "fr")
	w, env := serve(t, g, r, Request{Server: "db:3306", ClientIP: "198.51.100.7", HTTPS: true})
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	want := map[string]string{
		"W3PANEL_ADMINER_SERVER": "db:3306", "REQUEST_METHOD": "POST", "REQUEST_URI": "/adminer/?server=db%3A3306&username=u",
		"QUERY_STRING": "server=db%3A3306&username=u", "SCRIPT_FILENAME": "/usr/share/w3panel/adminer/index.php",
		"REMOTE_ADDR": "198.51.100.7", "HTTPS": "on", "SERVER_NAME": "panel.example.test", "SERVER_PORT": "8443",
		"CONTENT_LENGTH": "13", "CONTENT_TYPE": "application/x-www-form-urlencoded", "BODY": "auth%5Bx%5D=1",
		"HTTP_COOKIE": "adminer_sid=abc; adminer_key=k", "HTTP_ACCEPT_LANGUAGE": "fr",
	}
	for k, v := range want {
		if env[k] != v {
			t.Errorf("%s = %q, attendu %q", k, env[k], v)
		}
	}
	for _, k := range []string{"W3PANEL_ADMINER_CONNECT", "W3PANEL_ADMINER_USER", "W3PANEL_ADMINER_PASSWORD", "W3PANEL_ADMINER_DB", "HTTP_X_FORWARDED_PREFIX", "HTTP_X_FORWARDED_FOR", "HTTP_PROXY"} {
		if _, ok := env[k]; ok {
			t.Errorf("%s transmis", k)
		}
	}
	if strings.Contains(w.Body.String(), "SECRET") {
		t.Error("cookie de session du panneau transmis à PHP")
	}
	if w.Header().Get("X-Powered-By") != "" || w.Header().Get("Set-Cookie") == "" {
		t.Errorf("en-têtes relayés : %v", w.Header())
	}

	r = httptest.NewRequest("GET", "/adminer/?server=db%3A3306&username=shop&db=shopdb", nil)
	_, env = serve(t, g, r, Request{Server: "db:3306", Target: &Target{User: "shop", Password: "pw&=;\"'", Database: "shopdb"}})
	if env["W3PANEL_ADMINER_USER"] != "shop" || env["W3PANEL_ADMINER_PASSWORD"] != "pw&=;\"'" || env["W3PANEL_ADMINER_DB"] != "shopdb" {
		t.Fatalf("connexion automatique : %v", env)
	}
	if _, ok := env["CONTENT_LENGTH"]; ok {
		t.Error("CONTENT_LENGTH pour un GET")
	}
}

func TestServeLimitsAndErrors(t *testing.T) {
	g := fakeFPM(t)
	w, _ := serve(t, g, httptest.NewRequest("GET", "/adminer/index.php", nil), Request{Server: "db:3306"})
	if w.Code != 404 {
		t.Errorf("autre chemin : %d", w.Code)
	}
	big := bytes.Repeat([]byte("x"), 2<<20)
	w, _ = serve(t, g, httptest.NewRequest("POST", "/adminer/", bytes.NewReader(big)), Request{Server: "db:3306"})
	if w.Code != 413 {
		t.Errorf("corps trop gros : %d", w.Code)
	}
	// Longueur inconnue (HTTP/2 sans Content-Length) : 411, rien n'est lu ni relayé (PERF-02, G-377).
	r := httptest.NewRequest("POST", "/adminer/", io.NopCloser(strings.NewReader("a=1")))
	r.ContentLength = -1
	if w, env := serve(t, g, r, Request{Server: "db:3306"}); w.Code != http.StatusLengthRequired || len(env) != 0 {
		t.Errorf("longueur inconnue : %d %v", w.Code, env)
	}
	r = httptest.NewRequest("POST", "/adminer/", strings.NewReader("a=1"))
	if _, env := serve(t, g, r, Request{Server: "db:3306"}); env["CONTENT_LENGTH"] != "3" || env["BODY"] != "a=1" {
		t.Errorf("longueur connue : %v", env)
	}
	down := &Gateway{Client: &fastcgi.Client{Network: "unix", Addr: filepath.Join(t.TempDir(), "absent.sock")}, Script: "/x/index.php"}
	w = httptest.NewRecorder()
	down.Serve(w, httptest.NewRequest("GET", "/adminer/", nil), Request{Server: "db:3306"})
	if w.Code != 502 || !strings.Contains(w.Body.String(), "w3panel-adminer") {
		t.Errorf("PHP-FPM absent : %d %s", w.Code, w.Body.String())
	}
}

func TestURLs(t *testing.T) {
	if got := AutoLoginURL(DriverMySQL, "db.example:3306", Target{User: "a&b", Database: "c d"}); got != "/adminer/?server=db.example%3A3306&username=a%26b&db=c+d" {
		t.Fatal(got)
	}
	if got := LoginURL(DriverMySQL, "[::1]:3306"); got != "/adminer/?server=%5B%3A%3A1%5D%3A3306" {
		t.Fatal(got)
	}
}
