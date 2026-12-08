package hostadmin

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"w3panel/internal/rootop"
	"w3panel/internal/siteops"
	"w3panel/internal/siteredis"
	"w3panel/internal/system"
)

// accepted passe une commande du panneau au contrôle de w3panel-root et rend la ligne
// systemctl qu'il lancerait ; un refus fait échouer l'essai.
func accepted(t *testing.T, c system.Cmd, err error) string {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	if c.Program != system.ProgRoot || c.As != system.AsRoot || len(c.Args) == 0 || c.Args[0] != "service" {
		t.Fatalf("commande hors de w3panel-root : %+v", c)
	}
	dir := t.TempDir()
	passwd, group := filepath.Join(dir, "passwd"), filepath.Join(dir, "group")
	if err := os.WriteFile(passwd, []byte("example:x:1001:1001::/home/example:/bin/bash\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(group, []byte("w3panel-sites:x:121:example\nexample:x:1001:nginx\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var line string
	host := &rootop.Host{PasswdFile: passwd, GroupFile: group, Run: func(program string, args []string, _ []byte) (int, error) {
		line = program + " " + strings.Join(args, " ")
		return 0, nil
	}}
	if _, err := host.Service(c.Args[1:]); err != nil {
		t.Fatalf("%v refusé par w3panel-root : %v", c.Args, err)
	}
	return line
}

// AE-7, lot 2 : contrat entre le panneau et w3panel-root. Chaque service de la page de
// l'administration (PHP-FPM de chaque version et PostgreSQL compris) doit pouvoir être
// redémarré ; un service ajouté à Units sans l'être dans rootop échoue ici, pas en production.
func TestEveryListedServiceCanBeRestarted(t *testing.T) {
	php, pg := t.TempDir(), t.TempDir()
	// Toutes les versions que le panneau sait installer (system.PHPVersionRe).
	versions := []string{"5.6", "7.0", "7.1", "7.2", "7.3", "7.4", "8.0", "8.1", "8.2", "8.3", "8.4", "8.5"}
	for _, v := range versions {
		if !system.PHPVersionRe.MatchString(v) {
			t.Fatalf("version %s hors de PHPVersionRe", v)
		}
		if err := os.Mkdir(filepath.Join(php, v), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	s := &Service{Run: &system.Fake{}, PHPDir: php, PostgreSQLDir: pg}
	units := s.Units()
	if len(units) != 5+len(versions) { // plus de Varnish (G-330)
		t.Fatalf("services listés : %+v", units)
	}
	for _, u := range units {
		c, err := system.ServiceRestart(u.ServiceName)
		if got, want := accepted(t, c, err), "/usr/bin/systemctl restart -- "+u.ServiceName; got != want {
			t.Errorf("%s : %q", u.ServiceName, got)
		}
	}
	// Rechargements du panneau : nginx et PHP-FPM de chaque version.
	c, err := system.ServiceReload("nginx")
	accepted(t, c, err)
	for _, v := range versions {
		c, err := system.ServiceReload(siteops.PHPFPMUnit(v))
		if got, want := accepted(t, c, err), "/usr/bin/systemctl reload -- php"+v+"-fpm"; got != want {
			t.Errorf("PHP %s : %q", v, got)
		}
	}
	// Redis d'un site et Redis commun, tels que siteredis les nomme.
	c, err = system.ServiceEnableNow(siteredis.Unit("example"))
	if got := accepted(t, c, err); got != "/usr/bin/systemctl enable --now -- w3panel-redis@example" {
		t.Errorf("activation du Redis d'un site : %q", got)
	}
	c, err = system.ServiceRestart(siteredis.Unit("example"))
	accepted(t, c, err)
	c, err = system.ServiceDisableNow(siteredis.Unit("example"))
	accepted(t, c, err)
	c, err = system.ServiceDisableNow(siteredis.SharedUnit)
	if got := accepted(t, c, err); got != "/usr/bin/systemctl disable --now -- redis-server" {
		t.Errorf("arrêt du Redis commun : %q", got)
	}
	if !strings.HasPrefix(siteredis.Unit("example"), rootop.RedisUnitPrefix) {
		t.Error("unité du Redis d'un site : préfixe différent de celui de w3panel-root")
	}
	// Redémarrage de la machine.
	if got := accepted(t, system.Reboot(), nil); got != "/usr/bin/systemctl reboot" {
		t.Errorf("redémarrage : %q", got)
	}
}
