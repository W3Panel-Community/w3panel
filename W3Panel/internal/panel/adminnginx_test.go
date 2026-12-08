package panel

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"w3panel/internal/account"
	"w3panel/internal/system"
)

// Paramètres > Nginx (LP-AUDIT-185) : valeurs des fichiers de nginx affichées ; enregistrement
// par w3panel-root puis rechargement de nginx ; valeurs hors bornes refusées sans commande ;
// onglet réservé aux administrateurs (matrice d'accès).
func TestAdminNginxLimits(t *testing.T) {
	e := setup(t)
	fake := &system.Fake{}
	e.p.System = fake
	dir := t.TempDir()
	mainConf, limitsConf := filepath.Join(dir, "nginx.conf"), filepath.Join(dir, "w3panel-limits.conf")
	os.WriteFile(mainConf, []byte("events {\n\tworker_connections 4096;\n}\n"), 0o644)
	oldMain, oldLimits := nginxMainConfPath, nginxLimitsConfPath
	nginxMainConfPath, nginxLimitsConfPath = mainConf, limitsConf
	t.Cleanup(func() { nginxMainConfPath, nginxLimitsConfPath = oldMain, oldLimits })
	oldLock := system.NginxLockFile
	system.NginxLockFile = filepath.Join(dir, "nginx.lock")
	t.Cleanup(func() { system.NginxLockFile = oldLock })
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.login(t, "admin", "admin123!")
	resp, body := e.get(t, "/admin/settings/nginx")
	if resp.StatusCode != 200 || !strings.Contains(body, `href="/admin/settings/nginx" aria-current="page"`) || !strings.Contains(body, `name="workers" value="4096"`) ||
		!strings.Contains(body, `name="visitor" value="100"`) || !strings.Contains(body, "have not been applied") {
		t.Fatalf("onglet : %d\n%s", resp.StatusCode, body)
	}
	os.WriteFile(limitsConf, []byte("limit_conn wpanel_visitor 80;\nlimit_conn wpanel_site 300;\n"), 0o644)
	if _, body := e.get(t, "/admin/settings/nginx"); !strings.Contains(body, `name="visitor" value="80"`) || !strings.Contains(body, `name="site" value="300"`) || strings.Contains(body, "have not been applied") {
		t.Fatalf("valeurs en place non affichées :\n%s", body)
	}
	_, body = e.get(t, "/admin/settings/nginx")
	tok := regexp.MustCompile(`name="_token" value="([^"]+)"`).FindStringSubmatch(body)[1]
	fake.Calls = nil
	if r, _ := e.postForm(t, "/admin/settings/nginx", url.Values{"_token": {tok}, "workers": {"8192"}, "visitor": {"0"}, "site": {"1000"}}); r.StatusCode != http.StatusFound {
		t.Fatalf("enregistrement : %d", r.StatusCode)
	}
	var got []string
	for _, c := range fake.Calls {
		got = append(got, strings.Join(c.Args, " "))
	}
	if strings.Join(got, " | ") != "nginx limits 8192 0 1000 | service reload nginx" {
		t.Fatalf("commandes : %v", got)
	}
	for _, bad := range []url.Values{{"workers": {"100"}, "visitor": {"100"}, "site": {"512"}}, {"workers": {"4096"}, "visitor": {"5"}, "site": {"512"}}, {"workers": {"4096"}, "visitor": {"100"}, "site": {"x"}}} {
		fake.Calls = nil
		bad.Set("_token", tok)
		e.postForm(t, "/admin/settings/nginx", bad)
		if len(fake.Calls) != 0 {
			t.Errorf("%v : commande lancée : %+v", bad, fake.Calls)
		}
	}
}
