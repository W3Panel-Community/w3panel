package extmanage

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/extmodule"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

var testKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))

// world : site de distribution, root simulé et module qui répond sur un vrai socket.
type world struct {
	t       *testing.T
	db      *store.DB
	fake    *system.Fake
	m       *Manager
	now     time.Time
	date    time.Time
	hits    int
	down    bool // site de distribution injoignable
	empty   bool // rien de publié
	entries []any
	answers string // version annoncée par le module
	refuse  bool   // le module refuse les événements
	events  []string
}

func (w *world) entry(version string, perms ...string) map[string]any {
	hosts := map[string]any{}
	for _, p := range perms {
		if p == "net.fetch" {
			hosts["fetch"] = []string{"api.example.test"}
		}
	}
	return map[string]any{"version": version, "date": "2026-12-24", "min_w3panel_version": "0.50.0", "permissions": append([]string{}, perms...),
		"hosts": hosts, "packages": map[string]any{"amd64": map[string]any{"sha256": strings.Repeat("a", 64), "size": 6}}}
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, now: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC), date: time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC), answers: "1.0.0"}
	db, err := store.Open(t.Context(), store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(t.Context(), db, w.now); err != nil {
		t.Fatal(err)
	}
	w.db, w.entries = db, []any{w.entry("1.0.0")}
	site := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		w.hits++
		if w.down {
			http.Error(rw, "panne", http.StatusBadGateway)
			return
		}
		if w.empty {
			http.NotFound(rw, r)
			return
		}
		switch filepath.Base(r.URL.Path) {
		case "index.json":
			rw.Write(w.index())
		case "index.json.sig":
			io.WriteString(rw, base64.StdEncoding.EncodeToString(ed25519.Sign(testKey, w.index())))
		default:
			io.WriteString(rw, "paquet")
		}
	}))
	t.Cleanup(site.Close)
	sock := filepath.Join(t.TempDir(), "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/w3p/v1/hello":
			json.NewEncoder(rw).Encode(map[string]any{"protocol": 1, "id": "demo", "version": w.answers})
		case "/w3p/v1/health":
			io.WriteString(rw, `{"status":"ok"}`)
		default:
			b, _ := io.ReadAll(r.Body)
			w.events = append(w.events, string(b))
			if w.refuse {
				http.Error(rw, "non", http.StatusInternalServerError)
			}
		}
	})}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	w.fake = &system.Fake{Responses: map[string]system.FakeResponse{}}
	now := func() time.Time { return w.now }
	w.m = &Manager{DB: db, Run: w.fake, Now: now, Version: "0.51.0", Arch: "amd64", FSRoot: t.TempDir(),
		Client: &Client{Socket: func(string) string { return sock }},
		Catalog: &Catalog{DB: db, Keys: []ed25519.PublicKey{testKey.Public().(ed25519.PublicKey)}, Now: now,
			URL: site.URL + "/modules", TestURL: site.URL + "/modules-test", TestMode: func() bool { return false }}}
	return w
}

func (w *world) index() []byte {
	b, _ := json.Marshal(map[string]any{"index_version": 1, "generated_at": w.date.Format(time.RFC3339), "modules": []any{
		map[string]any{"id": "demo", "name": "Demo", "description": map[string]any{"en": "Demo."}, "versions": w.entries}}})
	return b
}

func (w *world) approval(version string) string {
	w.t.Helper()
	s, err := w.m.Catalog.Get(w.t.Context(), false)
	if err != nil {
		w.t.Fatal(err)
	}
	return Fingerprint("demo", s.Index.Module("demo").Entry(version))
}

// ops : opérations root demandées depuis le dernier appel.
func (w *world) ops() string {
	var out []string
	for _, c := range w.fake.Calls {
		out = append(out, strings.Join(c.Args[1:], " "))
	}
	w.fake.Calls = nil
	return strings.Join(out, "; ")
}

// publish : nouveau catalogue, relu tout de suite.
func (w *world) publish(entries ...any) {
	w.t.Helper()
	w.entries = append(w.entries, entries...)
	w.date = w.date.Add(time.Minute)
	if _, err := w.m.Catalog.Get(w.t.Context(), true); err != nil {
		w.t.Fatal(err)
	}
}

// Décision A : copie d'une heure ; panne : ancienne copie rendue avec l'erreur, sans nouvel essai
// pendant une minute, sauf demande.
func TestCatalogCache(t *testing.T) {
	w := newWorld(t)
	get := func(refresh bool) (*Snapshot, error) { return w.m.Catalog.Get(context.Background(), refresh) }
	if s, err := get(false); err != nil || s.Test || s.Index.Module("demo") == nil || w.hits != 2 {
		t.Fatalf("première lecture : %v, %d requêtes", err, w.hits)
	}
	w.now = w.now.Add(59 * time.Minute)
	if _, err := get(false); err != nil || w.hits != 2 {
		t.Fatalf("copie non utilisée : %v, %d", err, w.hits)
	}
	w.now, w.down = w.now.Add(2*time.Minute), true
	if s, err := get(false); !errors.Is(err, ErrCatalog) || s == nil || w.hits != 3 {
		t.Fatalf("panne : %v %v %d", s, err, w.hits)
	}
	if _, err := get(false); !errors.Is(err, ErrCatalog) || w.hits != 3 {
		t.Fatalf("panne réessayée aussitôt : %v %d", err, w.hits)
	}
	w.down = false
	if _, err := get(true); err != nil || w.hits != 5 {
		t.Fatalf("Actualiser : %v %d", err, w.hits)
	}
}

// Vus sur la VM : rien de publié n'est pas une panne, sauf après un premier catalogue ; le
// passage au catalogue d'essai n'attend pas la fin du délai qui suit un échec.
func TestCatalogEmptyAndSwitch(t *testing.T) {
	w := newWorld(t)
	c := w.m.Catalog
	test := false
	c.TestMode = func() bool { return test }
	w.empty = true
	if _, err := c.Get(t.Context(), false); !errors.Is(err, ErrNoCatalog) {
		t.Fatalf("rien de publié : %v", err)
	}
	w.empty, test = false, true
	if s, err := c.Get(t.Context(), false); err != nil || !s.Test {
		t.Fatalf("catalogue d'essai après un échec : %v", err)
	}
	w.empty = true
	if _, err := c.Get(t.Context(), true); err == nil || errors.Is(err, ErrNoCatalog) {
		t.Fatalf("catalogue disparu : %v", err)
	}
}

// Catalogue plus ancien que le dernier accepté, ou signé par une autre clé : refusé ; date gardée
// à part pour le catalogue d'essai (décision D).
func TestCatalogRefusals(t *testing.T) {
	w := newWorld(t)
	c := w.m.Catalog
	test := true
	c.TestMode = func() bool { return test }
	if s, err := c.Get(t.Context(), false); err != nil || !s.Test {
		t.Fatalf("catalogue d'essai : %v", err)
	}
	test, w.date = false, w.date.Add(-time.Hour)
	if s, err := c.Get(t.Context(), false); err != nil || s.Test {
		t.Fatalf("officiel plus ancien que l'essai : %v", err)
	}
	w.date = w.date.Add(-time.Hour)
	if _, err := c.Get(t.Context(), true); !errors.Is(err, ErrCatalog) {
		t.Fatalf("catalogue rejoué : %v", err)
	}
	w.date = w.date.Add(5 * time.Hour)
	c.Keys = []ed25519.PublicKey{ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, 32)).Public().(ed25519.PublicKey)}
	if _, err := c.Get(t.Context(), true); !errors.Is(err, ErrCatalog) {
		t.Fatalf("autre clé : %v", err)
	}
}

// Installation : rien sans l'approbation de ce qui est montré ; mise à jour : nouvelle
// approbation seulement si la demande grandit (décision B) ; retour arrière, arrêt, retrait.
func TestLifecycle(t *testing.T) {
	w := newWorld(t)
	ctx := t.Context()
	for _, c := range []struct {
		version, approval string
		want              error
	}{{"1.0.0", "", ErrApproval}, {"0.9.0", w.approval("1.0.0"), ErrOffer}} {
		if err := w.m.Install(ctx, "demo", c.version, c.approval); !errors.Is(err, c.want) {
			t.Errorf("%s : %v", c.version, err)
		}
	}
	if err := w.m.Install(ctx, "inconnu", "1.0.0", ""); !errors.Is(err, ErrOffer) {
		t.Errorf("module inconnu : %v", err)
	}
	if got := w.ops(); got != "" {
		t.Fatalf("root appelé pour un refus : %s", got)
	}
	if err := w.m.Install(ctx, "demo", "1.0.0", w.approval("1.0.0")); err != nil {
		t.Fatal(err)
	}
	if in := w.fake.Calls[0].Stdin; !bytes.HasPrefix(in, []byte("W3PMOD1 ")) || !bytes.HasSuffix(in, []byte("paquet")) {
		t.Error("cadre transmis à root")
	}
	if got := w.ops(); got != "install demo 1.0.0" || w.events[0] != `{"event":"installed"}` {
		t.Fatalf("installation : %s, %v", got, w.events)
	}
	if err := w.m.Install(ctx, "demo", "1.0.0", w.approval("1.0.0")); !errors.Is(err, ErrInstalled) {
		t.Errorf("deux fois : %v", err)
	}

	// Même demande : pas d'approbation.
	w.publish(w.entry("1.1.0"))
	w.answers = "1.1.0"
	if err := w.m.Update(ctx, "demo", "1.1.0", ""); err != nil {
		t.Fatal(err)
	}
	i, _ := w.m.Get(ctx, "demo")
	if got := w.ops(); got != "update demo 1.1.0" || i.Version != "1.1.0" || i.PreviousVersion != "1.0.0" || w.events[1] != `{"event":"upgraded","from":"1.0.0"}` {
		t.Fatalf("mise à jour : %s %+v %v", got, i, w.events)
	}
	// Demande plus grande : approbation exigée, et celle de cette version seulement.
	w.publish(w.entry("1.2.0", "net.fetch"))
	for _, a := range []string{"", w.approval("1.1.0")} {
		if err := w.m.Update(ctx, "demo", "1.2.0", a); !errors.Is(err, ErrApproval) {
			t.Errorf("permission de plus, approbation %q : %v", a, err)
		}
	}
	w.answers = "1.2.0"
	if err := w.m.Update(ctx, "demo", "1.2.0", w.approval("1.2.0")); err != nil {
		t.Fatal(err)
	}
	if i, _ = w.m.Get(ctx, "demo"); strings.Join(i.Permissions, ",") != "net.fetch" || strings.Join(i.FetchHosts, ",") != "api.example.test" {
		t.Fatalf("approuvé : %+v", i)
	}
	w.ops()

	// Retour arrière : permissions de la version remise, lues dans son manifeste.
	dir := filepath.Join(w.m.FSRoot, extmodule.CurrentLink("demo"))
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "module.json"), []byte(`{"manifest_version":1,"id":"demo","name":"Demo","description":{"en":"Demo."},"version":"1.1.0",`+
		`"min_w3panel_version":"0.50.0","architecture":["amd64"],"protocol":{"min":1,"max":1},"ui":{"min":1,"max":1},"entrypoint":"bin/demo","permissions":[]}`), 0o644)
	w.answers = "1.1.0"
	if v, err := w.m.Rollback(ctx, "demo"); err != nil || v != "1.1.0" {
		t.Fatalf("retour arrière : %q %v", v, err)
	}
	if i, _ = w.m.Get(ctx, "demo"); w.ops() != "rollback demo" || i.Version != "1.1.0" || i.PreviousVersion != "" || len(i.Permissions) != 0 {
		t.Fatalf("après retour arrière : %+v", i)
	}
	if _, err := w.m.Rollback(ctx, "demo"); !errors.Is(err, ErrNoPrevious) {
		t.Errorf("second retour arrière : %v", err)
	}

	if err := w.m.SetEnabled(ctx, "demo", false); err != nil {
		t.Fatal(err)
	}
	if err := w.m.Update(ctx, "demo", "1.2.0", w.approval("1.2.0")); !errors.Is(err, ErrDisabled) {
		t.Errorf("mise à jour d'un module désactivé : %v", err)
	}
	if err := w.m.SetEnabled(ctx, "demo", true); err != nil {
		t.Fatal(err)
	}
	list, err := w.m.List(ctx)
	if err != nil || len(list) != 1 || !list[0].Enabled || w.m.Health(ctx, list)["demo"].Status != "ok" {
		t.Fatalf("liste ou état : %v %v", list, err)
	}
	setConfig(ctx, w.db, "module.demo.x", "1")
	setConfig(ctx, w.db, "module.demo2.x", "1")
	if err := w.m.Remove(ctx, "demo", false); err != nil {
		t.Fatal(err)
	}
	if got := w.ops(); got != "stop demo; start demo; remove demo" {
		t.Errorf("arrêt, démarrage, retrait : %s", got)
	}
	var n int
	w.db.QueryRow(`SELECT COUNT(*) FROM config WHERE "key" LIKE 'module.demo%'`).Scan(&n)
	if i, _ = w.m.Get(ctx, "demo"); i != nil || n != 1 {
		t.Errorf("après retrait : %+v, %d réglages", i, n)
	}
}

// Module qui refuse son installation ou sa mise à jour : tout est défait ; des données d'avant
// ne sont jamais effacées par un échec.
func TestFailureUndone(t *testing.T) {
	w := newWorld(t)
	ctx := t.Context()
	w.refuse = true
	if err := w.m.Install(ctx, "demo", "1.0.0", w.approval("1.0.0")); !errors.Is(err, ErrHandshake) {
		t.Fatalf("installation refusée : %v", err)
	}
	if got := w.ops(); got != "install demo 1.0.0; remove demo --purge" {
		t.Errorf("retour arrière : %s", got)
	}
	os.MkdirAll(w.m.FSRoot+extmodule.StateDir("demo"), 0o755)
	w.m.Install(ctx, "demo", "1.0.0", w.approval("1.0.0"))
	if got := w.ops(); got != "install demo 1.0.0; remove demo" {
		t.Errorf("données d'avant : %s", got)
	}
	if i, _ := w.m.Get(ctx, "demo"); i != nil {
		t.Fatal("module noté malgré l'échec")
	}
	w.refuse = false
	if err := w.m.Install(ctx, "demo", "1.0.0", w.approval("1.0.0")); err != nil {
		t.Fatal(err)
	}
	w.ops()
	w.publish(w.entry("1.1.0"))
	w.answers, w.refuse = "1.1.0", true
	if err := w.m.Update(ctx, "demo", "1.1.0", ""); !errors.Is(err, ErrHandshake) {
		t.Fatalf("mise à jour refusée : %v", err)
	}
	if i, _ := w.m.Get(ctx, "demo"); w.ops() != "update demo 1.1.0; rollback demo" || i.Version != "1.0.0" {
		t.Errorf("après l'échec : %+v", i)
	}
	// Refus de root : rien à défaire.
	w.fake.Responses["extmodule update"] = system.FakeResponse{Err: errors.New("refus")}
	if err := w.m.Update(ctx, "demo", "1.1.0", ""); err == nil || w.ops() != "update demo 1.1.0" {
		t.Errorf("refus de root : %v", err)
	}
}
