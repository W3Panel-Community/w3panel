package versioncheck

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Résultats de version_compare relevés avec PHP 8.4.
var compareCases = []struct {
	a, b string
	want int
}{
	{"2.5.1", "2.5.0", 1}, {"2.5.0", "2.5.1", -1}, {"2.5.0", "2.5.0", 0}, {"2.10.0", "2.9.9", 1},
	{"2.5", "2.5.0", -1}, {"2.5.0-rc1", "2.5.0", -1}, {"2.5.0", "2.5.0-pl1", -1}, {"1.0a", "1.0alpha", 0},
	{"1.0-dev", "1.0-alpha", -1}, {"1.0b", "1.0RC", -1}, {"1.0.x", "1.0.dev", -1}, {"", "1", -1}, {"1", "", 1},
	{"1..2", "1.2", 0}, {"1.0.", "1.0", 0}, {"#", "1", 0}, {"v2", "2", -1},
	// Suffixe de construction (« -g29 ») : plus ancien que la version publiée.
	{"0.1.0-g29", "0.1.0", -1},
}

func TestCompare(t *testing.T) {
	for _, c := range compareCases {
		if got := Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%q, %q) = %d, attendu %d", c.a, c.b, got, c.want)
		}
	}
}

// Toutes les paires d'une liste de versions comparées par le PHP local et par le Go.
func TestCompareMatchesPHP(t *testing.T) {
	php, err := exec.LookPath("php")
	if err != nil {
		t.Skip("php absent")
	}
	// Résultats de référence relevés avec PHP 8.4 : une version plus ancienne (8.3, celle de
	// la CI) classe autrement les cas limites (point ou tiret final, « 2.0. », « 1.2- »).
	if out, err := exec.Command(php, "-r", "echo PHP_VERSION_ID;").Output(); err != nil || strings.TrimSpace(string(out)) < "80400" {
		t.Skipf("PHP 8.4 ou plus requis (PHP_VERSION_ID %q)", strings.TrimSpace(string(out)))
	}
	versions := []string{"", "1", "1.0", "1.0.0", "1.0.0.0", "1.0.1", "1.1", "1.10", "1.9", "2", "2.0-dev", "2.0-alpha", "2.0a1",
		"2.0-beta2", "2.0b", "2.0-RC1", "2.0rc2", "2.0", "2.0-pl1", "2.0p", "2.0.x", "2.0-foo", "2.0_1", "2.0+1", "2..0", "2.0.",
		".2", "-2", "#", "#N#", "v1", "1a2b3", "1.0.0-0", "99999999999999999999", "2.5.0-g29", "1.2.3-rc.1", "1-2", "1.2-", "abc", "a.b"}
	script := `<?php $v = json_decode(file_get_contents('php://stdin'), true); $o = [];
foreach ($v as $a) { foreach ($v as $b) { $o[] = version_compare($a, $b); } } echo json_encode($o);`
	f := filepath.Join(t.TempDir(), "c.php")
	os.WriteFile(f, []byte(script), 0o600)
	in, _ := json.Marshal(versions)
	cmd := exec.Command(php, f)
	cmd.Stdin = strings.NewReader(string(in))
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("PHP : %v", err)
	}
	var want []int
	if err := json.Unmarshal(out, &want); err != nil || len(want) != len(versions)*len(versions) {
		t.Fatalf("sortie PHP : %s", out)
	}
	k := 0
	for _, a := range versions {
		for _, b := range versions {
			if got := Compare(a, b); got != want[k] {
				t.Errorf("Compare(%q, %q) = %d, PHP %d", a, b, got, want[k])
			}
			k++
		}
	}
}

func TestDisabledMakesNoRequest(t *testing.T) {
	var c *Checker
	if c.Enabled() || c.Latest(context.Background(), "stable") != "" {
		t.Fatal("contrôle actif sans adresse")
	}
	if (&Checker{}).Latest(context.Background(), "stable") != "" {
		t.Fatal("contrôle actif sans adresse")
	}
}

func TestLatestCachedAndValidated(t *testing.T) {
	var hits atomic.Int32
	body := "2.6.0\n"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/v2":
			io.WriteString(w, body)
		case "/v2-test":
			io.WriteString(w, "2.7.0-rc1")
		case "/bad":
			io.WriteString(w, "<html>oops</html>")
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	now := time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)
	c := &Checker{URL: srv.URL + "/v2", HTTP: srv.Client(), Now: func() time.Time { return now }}
	ctx := context.Background()
	if v := c.Latest(ctx, "stable"); v != "2.6.0" {
		t.Fatal(v)
	}
	if v := c.Latest(ctx, "test"); v != "2.7.0-rc1" {
		t.Fatal(v)
	}
	body = "9.9.9"
	if v := c.Latest(ctx, "stable"); v != "2.6.0" || hits.Load() != 2 {
		t.Fatalf("cache : %s, %d requêtes", v, hits.Load())
	}
	now = now.Add(TTL)
	if v := c.Latest(ctx, "stable"); v != "9.9.9" {
		t.Fatal("cache non expiré", v)
	}

	// Réponse qui n'est pas une version, statut d'erreur, certificat non reconnu : "".
	for _, u := range []string{srv.URL + "/bad", srv.URL + "/missing"} {
		if v := (&Checker{URL: u, HTTP: srv.Client()}).Latest(ctx, "stable"); v != "" {
			t.Fatalf("%s : %q", u, v)
		}
	}
	if v := (&Checker{URL: srv.URL + "/v2"}).Latest(ctx, "stable"); v != "" {
		t.Fatal("certificat non vérifié")
	}
}

// Requêtes simultanées : une seule part vers l'adresse.
func TestLatestSingleFlight(t *testing.T) {
	var hits atomic.Int32
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		<-release
		io.WriteString(w, "3.0.0")
	}))
	defer srv.Close()
	c := &Checker{URL: srv.URL}
	var wg sync.WaitGroup
	got := make([]string, 8)
	for i := range got {
		wg.Add(1)
		go func(i int) { defer wg.Done(); got[i] = c.Latest(context.Background(), "stable") }(i)
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	if hits.Load() != 1 || strings.Join(got, ",") != strings.Repeat("3.0.0,", 7)+"3.0.0" {
		t.Fatalf("%d requêtes, %v", hits.Load(), got)
	}
}

func TestUpdateAvailable(t *testing.T) {
	for _, c := range []struct {
		latest, current string
		want            bool
	}{{"2.6.0", "2.5.9", true}, {"2.5.9", "2.5.9", false}, {"", "2.5.9", false}, {"2.6.0", "", false}, {"2.5.9", "2.6.0", false}} {
		if UpdateAvailable(c.latest, c.current) != c.want {
			t.Errorf("%+v", c)
		}
	}
}
