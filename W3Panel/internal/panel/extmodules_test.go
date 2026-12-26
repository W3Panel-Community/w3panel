package panel

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/extmanage"
	"w3panel/internal/extmodule"
	"w3panel/internal/system"
)

const extTestIndex = `{"index_version":1,"generated_at":"2026-12-24T10:00:00Z","modules":[{"id":"demo","name":"Demo","description":{"en":"Demo <b>module</b>.","fr":"Module d'essai."},` +
	`"versions":[{"version":"1.0.0","date":"2026-12-24","notes":{"en":"First version."},"min_w3panel_version":"0.50.0","permissions":["net.fetch"],` +
	`"hosts":{"fetch":["api.example.test"]},"packages":{"amd64":{"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","size":6}}}]}]}`

// extModulesEnv : panneau avec un catalogue signé d'essai, un root simulé et un module qui répond.
func extModulesEnv(t *testing.T) (*env, *system.Fake) {
	t.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, 32))
	dist := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch filepath.Base(r.URL.Path) {
		case "index.json":
			io.WriteString(w, extTestIndex)
		case "index.json.sig":
			io.WriteString(w, base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte(extTestIndex))))
		default:
			io.WriteString(w, "paquet")
		}
	}))
	t.Cleanup(dist.Close)
	sock := filepath.Join(t.TempDir(), "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/health") {
			io.WriteString(w, `{"status":"degraded","text":"Disque plein"}`)
			return
		}
		io.WriteString(w, `{"protocol":1,"id":"demo","version":"1.0.0"}`)
	})}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	fake := &system.Fake{Responses: map[string]system.FakeResponse{"extmodule logs": {Result: system.Result{Stdout: []byte("<ligne>\n")}}}}
	now := func() time.Time { return time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC) }
	e := setupWith(t, func(p *Panel) {
		p.ExtModules = &extmanage.Manager{DB: p.DB, Run: fake, Now: now, Version: "0.51.0", Arch: "amd64", FSRoot: t.TempDir(),
			Client: &extmanage.Client{Socket: func(string) string { return sock }},
			Catalog: &extmanage.Catalog{DB: p.DB, Keys: []ed25519.PublicKey{key.Public().(ed25519.PublicKey)}, Now: now, URL: dist.URL,
				TestMode: func() bool { return false }}}
	})
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	return e, fake
}

// Lot O3 : onglet « Modules externes » : permissions montrées avant l'installation, jeton CSRF,
// approbation exigée, journal d'audit, journal du module, arrêt, retrait.
func TestExternalModulesPage(t *testing.T) {
	e, fake := extModulesEnv(t)
	e.login(t, "admin", "admin123!")
	if _, body := e.get(t, modulesPage); !strings.Contains(body, `href="`+extModulesPage+`"`) {
		t.Fatal("onglet absent de la page Modules")
	}
	resp, body := e.get(t, extModulesPage)
	for _, want := range []string{`data-ext-module="demo" data-ext-state="available"`, "Demo &lt;b&gt;module", "Have the panel read public pages", "api.example.test", `data-dialog-open="ext-approve-demo"`} {
		if !strings.Contains(body, want) {
			t.Errorf("page (%d) : %q absent", resp.StatusCode, want)
		}
	}
	if strings.Contains(body, "data-ext-approved") {
		t.Error("permissions demandées repliées avant l'installation")
	}
	if t.Failed() {
		t.Fatal(body)
	}
	tok := regexp.MustCompile(`name="_token" value="([^"]+)"`).FindStringSubmatch(body)[1]
	approval := regexp.MustCompile(`name="approval" value="([0-9a-f]{64})"`).FindStringSubmatch(body)[1]
	post := func(kv ...string) int {
		v := url.Values{"_token": {tok}, "id": {"demo"}}
		for i := 0; i < len(kv); i += 2 {
			v.Set(kv[i], kv[i+1])
		}
		r, _ := e.postForm(t, extModulesPage, v)
		return r.StatusCode
	}
	if code := post("_token", "faux", "action", "install", "version", "1.0.0", "approval", approval); code != http.StatusForbidden || len(fake.Calls) != 0 {
		t.Fatalf("CSRF : %d", code)
	}
	post("action", "install", "version", "1.0.0")
	if len(fake.Calls) != 0 || eventCount(e, EventExtModuleInstall) != 0 {
		t.Fatal("installé sans approbation")
	}
	if _, body = e.get(t, extModulesPage); !strings.Contains(body, "must be approved") {
		t.Error("refus non expliqué")
	}
	post("action", "install", "version", "1.0.0", "approval", approval)
	if eventCount(e, EventExtModuleInstall) != 1 {
		t.Fatal("installation non journalisée")
	}
	_, body = e.get(t, extModulesPage)
	for _, want := range []string{`data-ext-state="enabled"`, `data-ext-health="degraded"`, "Disque plein", "data-ext-purge", "data-ext-disable", `<details class="group" data-ext-approved>`, `href="/admin/modules/demo" data-ext-config`} {
		if !strings.Contains(body, want) {
			t.Errorf("module installé : %q absent", want)
		}
	}
	if r, log := e.get(t, extModulesPage+"/demo/logs"); log != "<ligne>\n" || !strings.HasPrefix(r.Header.Get("Content-Type"), "text/plain") {
		t.Errorf("journal : %q", log)
	}
	if r, _ := e.get(t, extModulesPage+"/autre/logs"); r.StatusCode != http.StatusNotFound {
		t.Errorf("journal d'un module absent : %d", r.StatusCode)
	}
	post("action", "disable")
	if _, body = e.get(t, extModulesPage); !strings.Contains(body, `data-ext-state="disabled"`) || eventCount(e, EventExtModuleDisable) != 1 {
		t.Error("désactivation")
	}
	n := len(fake.Calls)
	post("action", "uninstall", "id", "git")
	if len(fake.Calls) != n {
		t.Error("identifiant réservé passé à root")
	}
	post("action", "uninstall", "purge", "1")
	if last := strings.Join(fake.Calls[len(fake.Calls)-1].Args, " "); last != "extmodule remove demo --purge" || eventCount(e, EventExtModuleRemove) != 1 {
		t.Errorf("retrait : %s", last)
	}
}

// Catalogue injoignable : la page le dit et reste utilisable.
func TestExternalModulesCatalogDown(t *testing.T) {
	e, _ := extModulesEnv(t)
	e.p.ExtModules.Catalog.Keys = nil
	e.login(t, "admin", "admin123!")
	if resp, body := e.get(t, extModulesPage); resp.StatusCode != 200 || !strings.Contains(body, "data-ext-catalog-error") || !strings.Contains(body, "data-ext-empty") {
		t.Errorf("page : %d", resp.StatusCode)
	}
}

// Chaque permission connue a un libellé.
func TestExternalPermissionLabels(t *testing.T) {
	for _, q := range extmodulePermissions() {
		if extPermissionLabels[q] == "" {
			t.Errorf("permission %s sans libellé", q)
		}
	}
}

func extmodulePermissions() []string {
	var out []string
	for _, q := range extmodule.Permissions {
		out = append(out, q.Name)
	}
	return out
}
