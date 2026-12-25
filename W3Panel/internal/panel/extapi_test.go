package panel

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"w3panel/internal/account"
	"w3panel/internal/api/routes"
	"w3panel/internal/extmanage"
	"w3panel/internal/extmodule"
)

// Portées et routes d'un module externe : page des clés et Swagger du panneau (lot O6).
func TestExtModuleAPIScopes(t *testing.T) {
	e := setup(t)
	keys := apiKeysSetup(t, e)
	root := t.TempDir()
	mf := root + extmodule.CurrentLink("demo") + "/module.json"
	if err := errors.Join(os.MkdirAll(filepath.Dir(mf), 0o755), os.WriteFile(mf, []byte(`{"manifest_version":1,"id":"demo","name":"Demo","description":{"en":"Demo."},"version":"1.0.0",
"min_w3panel_version":"0.50.0","architecture":["amd64"],"protocol":{"min":1,"max":1},"ui":{"min":1,"max":1},"entrypoint":"bin/demo",
"api":[{"method":"GET","path":"options","scope":"read","min_role":"client","summary":{"en":"Demo <options>"}}]}`), 0o644)); err != nil {
		t.Fatal(err)
	}
	e.p.ExtModules = &extmanage.Manager{DB: e.p.DB, Now: e.p.Now, FSRoot: root}
	keys.ExtraScopes = func(ctx context.Context) ([]string, error) { return routes.ExtScopes(e.p.extManifests(ctx)), nil }
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.login(t, "admin", "admin123!")

	_, body := e.get(t, "/admin/api-keys")
	_, spec := e.get(t, "/api/docs/openapi.json")
	if strings.Contains(body, "demo:read") || strings.Contains(spec, "/modules/demo/") {
		t.Fatal("module pas installé")
	}
	if _, err := e.p.DB.Exec(`INSERT INTO w3panel_extmodule (id, name, version, permissions, installed_at, updated_at) VALUES ('demo', 'Demo', '1.0.0', '[]', '2026-12-24 00:00:00', '2026-12-24 00:00:00')`); err != nil {
		t.Fatal(err)
	}
	_, body = e.get(t, "/admin/api-keys")
	_, spec = e.get(t, "/api/docs/openapi.json")
	if !strings.Contains(body, `value="demo:read"`) || strings.Contains(body, "demo:write") || !strings.Contains(body, "/api/v1/modules/demo/options") || strings.Contains(body, "Demo <options>") {
		t.Fatal("portée ou route du module absente de la page des clés")
	}
	if !strings.Contains(spec, "/api/v1/modules/demo/options") {
		t.Fatal("route du module absente de Swagger")
	}
	tok := regexp.MustCompile(`name="_token" value="([^"]+)"`).FindStringSubmatch(body)[1]
	if r, _ := e.postForm(t, "/admin/api-keys", url.Values{"name": {"mod"}, "scopes": {"demo:read"}, "allowed_ips": {"203.0.113.10"}, "_token": {tok}}); r.StatusCode != 200 {
		t.Fatalf("création : %d", r.StatusCode)
	}
}
