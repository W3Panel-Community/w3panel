package panel

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/databases"
	"w3panel/internal/extmodule/host"
	"w3panel/internal/mysqladmin"
	"w3panel/internal/secret"
)

// Lot O5a de bout en bout : une action dans le navigateur ouvre une tâche, le module crée un vrai
// site du panneau, la page suit la tâche ; réussite : secret montré une fois ; échec : site retiré.
func TestModuleJobFlow(t *testing.T) {
	w := extPagesSetup(t)
	w.newSiteSetup(t)
	w.p.DB.Exec(`INSERT INTO vhost_template (created_at, updated_at, name, template, type) VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'Generic', 'server { {{server_name}} }', 1)`)
	c, _ := secret.New([]byte("app-secret"))
	w.p.Databases = &databases.Service{DB: w.p.DB, Cipher: c, Now: time.Now, Open: func(context.Context, mysqladmin.Server) (databases.Admin, error) { return &panelFakeAdmin{}, nil }}
	w.p.NewExtHost(c)
	w.p.ExtHost.PeerOf = func(net.Conn) (host.Peer, error) { return host.Peer{Module: "demo", PID: os.Getpid()}, nil }
	socket := filepath.Join(t.TempDir(), "core")
	ln, err := host.Listen(socket)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.p.ExtHost.Run(ctx, ln) }()
	t.Cleanup(func() { cancel(); <-done; w.p.Tasks.Drain(5*time.Second, time.Second) })
	core := func(path, body, header, value string) map[string]any {
		req, _ := http.NewRequest("POST", "http://core"+path, strings.NewReader(body))
		req.Header.Set("W3P-Protocol", "1")
		req.Header.Set(header, value)
		cl := http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}}}
		resp, err := cl.Do(req)
		if err != nil {
			t.Error(err)
			return nil
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		out := map[string]any{}
		json.Unmarshal(b, &out)
		if resp.StatusCode != 200 {
			t.Errorf("%s : %d %s", path, resp.StatusCode, b)
		}
		return out
	}
	job := ""
	w.onPost = func(r *http.Request) string {
		job, _ = core("/v1/jobs", `{"name":"site.create"}`, "W3P-Request-Id", r.Header.Get("W3P-Request-Id"))["id"].(string)
		return `{"redirect":"installed","job":"` + job + `"}`
	}
	w.login(t, "admin", "admin123!")
	submit := func() {
		t.Helper()
		w.page = extPagesForm
		_, body := w.get(t, "/site/new/demo")
		resp, _ := w.postForm(t, "/site/new/demo", w.formValues(t, body))
		if loc := resp.Header.Get("Location"); job == "" || loc != "/site/installed/demo?job="+url.QueryEscape(job) {
			t.Fatalf("envoi : %d %q", resp.StatusCode, loc)
		}
		w.page = `{"ui":1,"title":"R","blocks":[{"type":"progress","job":"` + job + `"},{"type":"secret","job":"` + job + `","name":"password","label":"Mot de passe"}]}`
	}
	sites := func() (n int) {
		w.p.DB.QueryRow(`SELECT COUNT(*) FROM site WHERE domain_name = 'www.demo.test'`).Scan(&n)
		return n
	}
	const newSite = `{"domainName":"www.demo.test","siteUser":"demosite","phpVersion":"8.3","vhostTemplate":"Generic"}`

	// Échec : le site est retiré.
	submit()
	core("/v1/sites", newSite, "W3P-Job-Id", job)
	if sites() != 1 {
		t.Fatal("site non créé")
	}
	core("/v1/jobs/"+job+"/finish", `{"error":{"code":"ON_PURPOSE","text":"Raté <b>"}}`, "X", "y")
	state := ""
	for i := 0; i < 500 && state != "failed"; i++ {
		_, body := w.get(t, "/module-jobs/demo/"+job)
		var v struct{ State string }
		json.Unmarshal([]byte(body), &v)
		state = v.State
		time.Sleep(10 * time.Millisecond)
	}
	if _, body := w.get(t, "/site/installed/demo?job="+job); state != "failed" || sites() != 0 || !strings.Contains(body, "Raté &lt;b&gt;") {
		t.Fatalf("échec : état %q, %d site(s) : %s", state, sites(), body)
	}

	// Réussite : site gardé, secret montré une seule fois.
	submit()
	core("/v1/sites", newSite, "W3P-Job-Id", job)
	core("/v1/jobs/"+job+"/finish", `{"secrets":{"password":"s3cr<t"}}`, "X", "y")
	if _, body := w.get(t, "/site/installed/demo?job="+job); sites() != 1 || !strings.Contains(body, "s3cr&lt;t") {
		t.Errorf("réussite : %d site(s) : %s", sites(), body)
	}
	if _, body := w.get(t, "/site/installed/demo?job="+job); strings.Contains(body, "s3cr") {
		t.Error("secret montré deux fois")
	}
}
