package sitemcp

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/httpserver"
	"w3panel/internal/lifecycle"
	"w3panel/internal/site"
	"w3panel/internal/siteops"
	"w3panel/internal/store"
	"w3panel/internal/system"
	"w3panel/internal/vhost"
	"w3panel/internal/waf"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// Socket : servi au seul compte demandé, connexion fermée sans réponse pour un autre ; l'arrêt
// laisse finir la requête en cours ; un fichier ordinaire à cette place n'est pas effacé.
func TestSocket(t *testing.T) {
	get := func(path string) (string, error) {
		c := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		}}}
		defer c.CloseIdleConnections()
		resp, err := c.Get("http://x/mcp")
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		return string(b), err
	}
	for _, c := range []struct {
		name string
		uid  int
		ok   bool
	}{{"compte de nginx", os.Getuid(), true}, {"autre compte", os.Getuid() + 1, false}} {
		path := filepath.Join(t.TempDir(), "s")
		for range 2 { // un ancien socket est remplacé
			ln, err := Listen(path)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			entered, done := make(chan struct{}), make(chan error, 1)
			h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				close(entered)
				<-ctx.Done()
				time.Sleep(20 * time.Millisecond)
				io.WriteString(w, "fini")
			})
			tasks := lifecycle.New()
			go func() {
				done <- Serve(ctx, ln, c.uid, h, httpserver.Settings{ShutdownTimeout: 5 * time.Second, Tasks: tasks}, quiet)
			}()
			if c.ok {
				go func() { <-entered; cancel() }()
			}
			body, err := get(path)
			if c.ok && (err != nil || body != "fini") || !c.ok && err == nil {
				t.Errorf("%s : %q %v", c.name, body, err)
			}
			cancel()
			if err := <-done; err != nil {
				t.Errorf("%s : arrêt : %v", c.name, err)
			}
			if finished, _ := tasks.Drain(time.Second, 0); !finished {
				t.Errorf("%s : requête non suivie", c.name)
			}
		}
	}
	file := filepath.Join(t.TempDir(), "f")
	os.WriteFile(file, []byte("x"), 0o600)
	if ln, err := Listen(file); err == nil {
		ln.Close()
		t.Error("fichier ordinaire remplacé")
	}
}

const testTemplate = "server {\n  listen 443 ssl http2;\n{{server_name}}\n{{settings}}\n}\n"

type fixture struct {
	svc  *Service
	fake *system.Fake
	site *site.Site
}

func setup(t *testing.T) fixture {
	t.Helper()
	ctx := t.Context()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2027-01-02 00:00:00', '2027-01-02 00:00:00', 'static', 'www.example.com', '', 'example', 0, ?, 0, 0)`, testTemplate); err != nil {
		t.Fatal(err)
	}
	s, err := site.Repo{DB: db}.ByDomain(ctx, "www.example.com")
	if err != nil {
		t.Fatal(err)
	}
	fake := &system.Fake{Responses: map[string]system.FakeResponse{
		"pare-feu applicatif : status": {Result: system.Result{Stdout: []byte("loaded nginx=1.30.6 modsecurity=3.0.17 crs=4.25.2\n")}}}}
	ops := &siteops.Ops{DB: db, Run: fake, VhostDir: t.TempDir(), Now: time.Now}
	return fixture{svc: &Service{Ops: ops, WAF: &waf.Service{DB: db, Run: fake, Ops: ops, Now: time.Now}, Now: time.Now}, fake: fake, site: s}
}

// order : suite des écritures du vhost (V) et du fichier du pare-feu (W) ; « + » avec /mcp.
func (f fixture) order() string {
	var out []string
	for i := range f.fake.Calls {
		for k, p := range map[string]string{"V": f.svc.Ops.VhostFile(f.site.FileKey()), "W": system.WAFSiteFile(f.site.FileKey())} {
			before, was := system.Written(f.fake.Calls[:i], p)
			now, is := system.Written(f.fake.Calls[:i+1], p)
			if is && (!was || string(before.Content) != string(now.Content)) {
				if strings.Contains(string(now.Content), "/mcp") {
					k += "+"
				}
				out = append(out, k)
			}
		}
	}
	f.fake.Calls = nil
	return strings.Join(out, " ")
}

// template : modèle du site enregistré (Set le relit sous le verrou), settings à la place de
// {{settings}}.
func (f fixture) template(t *testing.T, settings string) {
	t.Helper()
	if _, err := f.svc.Ops.DB.Exec(`UPDATE site SET vhost_template = ? WHERE id = ?`, strings.Replace(testTemplate, "{{settings}}\n", settings, 1), f.site.ID); err != nil {
		t.Fatal(err)
	}
}

func (f fixture) enabled(t *testing.T) bool {
	t.Helper()
	on, err := f.svc.Enabled(context.Background(), f.site.ID)
	if err != nil {
		t.Fatal(err)
	}
	return on
}

// Réglage : vhost puis pare-feu à l'activation, l'inverse à la coupure ; rien si l'état ne change
// pas ; les autres réécritures du vhost gardent le bloc.
func TestSet(t *testing.T) {
	f, ctx := setup(t), t.Context()
	if _, err := f.svc.Ops.DB.Exec(`INSERT INTO w3panel_site_waf (site_id, created_at, updated_at, mode, profile) VALUES (?, '2027-01-02 00:00:00', '2027-01-02 00:00:00', 'blocking', 'none')`, f.site.ID); err != nil {
		t.Fatal(err)
	}
	if f.enabled(t) {
		t.Fatal("activé par défaut")
	}
	for _, step := range []struct {
		on, changed bool
		order       string
	}{{true, true, "V+ W+"}, {true, false, ""}, {false, true, "W V"}, {false, false, ""}} {
		changed, err := f.svc.Set(ctx, f.site, step.on, "admin")
		if err != nil || changed != step.changed || f.enabled(t) != step.on {
			t.Fatalf("%+v : changé %v, %v", step, changed, err)
		}
		if got := f.order(); got != step.order {
			t.Errorf("%+v : ordre %q", step, got)
		}
		vs, err := f.svc.Ops.VhostSite(ctx, f.site)
		if err != nil || (vs.MCPSite == f.site.ID) != step.on {
			t.Errorf("%+v : MCPSite %d, %v", step, vs.MCPSite, err)
		}
	}
}

// Échecs : rien n'est enregistré, et ce qui a été écrit est défait.
func TestSetFailures(t *testing.T) {
	t.Run("vhost sans {{settings}}", func(t *testing.T) {
		f := setup(t)
		f.template(t, "")
		if _, err := f.svc.Set(t.Context(), f.site, true, "admin"); !errors.Is(err, siteops.ErrMCPNeedsSettings) || f.enabled(t) || f.order() != "" {
			t.Errorf("erreur : %v", err)
		}
	})
	t.Run("règle /mcp déjà dans le vhost", func(t *testing.T) {
		f := setup(t)
		f.template(t, "{{settings}}\n  location = /mcp {\n    return 204;\n  }\n")
		// Le vhost seul n'est pas jugé ici : c'est nginx qui refuse, le message l'explique.
		f.fake.Responses[system.NginxTest().Name] = system.FakeResponse{Err: errors.New("duplicate location")}
		if _, err := f.svc.Set(t.Context(), f.site, true, "admin"); !errors.Is(err, siteops.ErrMCPLocation) || f.enabled(t) {
			t.Errorf("erreur : %v", err)
		}
	})
	t.Run("nginx refuse pour une autre raison", func(t *testing.T) {
		f := setup(t)
		f.fake.Responses[system.NginxTest().Name] = system.FakeResponse{Err: errors.New("autre")}
		if _, err := f.svc.Set(t.Context(), f.site, true, "admin"); err == nil || errors.Is(err, siteops.ErrMCPLocation) || f.enabled(t) {
			t.Errorf("erreur : %v", err)
		}
	})
	t.Run("pare-feu refusé", func(t *testing.T) {
		f := setup(t)
		f.svc.Ops.DB.Exec(`INSERT INTO w3panel_site_waf (site_id, created_at, updated_at, mode, profile) VALUES (?, '2027-01-02 00:00:00', '2027-01-02 00:00:00', 'blocking', 'none')`, f.site.ID)
		f.fake.Responses[system.NginxModulesSync().Name] = system.FakeResponse{Err: errors.New("nginx -t")}
		if _, err := f.svc.Set(t.Context(), f.site, true, "admin"); !errors.Is(err, waf.ErrRefused) || f.enabled(t) {
			t.Errorf("erreur : %v", err)
		}
		if got := f.order(); got != "V+ W+ W V" {
			t.Errorf("ordre %q", got)
		}
	})
}

// L'adresse du bloc est celle que le panneau sert, et le compte celui de nginx.
func TestBlockMatchesSocket(t *testing.T) {
	if b := vhost.SiteMCPBlock(1, false); !strings.Contains(b, system.SiteMCPSocket) || !strings.Contains(b, system.SiteMCPHeader) {
		t.Errorf("bloc :\n%s", b)
	}
}
