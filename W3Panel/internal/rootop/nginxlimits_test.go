package rootop

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testNginxConf = "user www-data;\nworker_processes auto;\ninclude /etc/nginx/modules-enabled/*.conf;\n\nevents {\n\tworker_connections 768;\n}\n"

func nginxLimitsHost(t *testing.T, conf string, nginxOK bool) (*Host, string, *[]string) {
	t.Helper()
	root := t.TempDir()
	for _, d := range []string{"etc/nginx/conf.d", "etc/nginx/modules-enabled"} {
		os.MkdirAll(filepath.Join(root, d), 0o755)
	}
	os.WriteFile(filepath.Join(root, "etc/nginx/nginx.conf"), []byte(conf), 0o644)
	var calls []string
	h := &Host{FSRoot: root, Run: func(program string, args []string, _ []byte) (int, error) {
		calls = append(calls, program+" "+strings.Join(args, " "))
		if !nginxOK {
			return 1, nil
		}
		return 0, nil
	}}
	return h, root, &calls
}

// LP-AUDIT-185 (Paramètres > Nginx) : valeurs posées, contrôlées par nginx -t ; 0 : sans
// limite ; refus hors des bornes sans rien écrire ; refusé par nginx -t : tout est remis.
func TestNginxLimits(t *testing.T) {
	h, root, calls := nginxLimitsHost(t, testNginxConf, true)
	if code, err := h.Nginx([]string{"limits", "4096", "100", "512"}); code != 0 || err != nil {
		t.Fatalf("limits : %d %v", code, err)
	}
	read := func(p string) string { b, _ := os.ReadFile(filepath.Join(root, p)); return string(b) }
	if got := read("etc/nginx/nginx.conf"); got != strings.Replace(testNginxConf, "768", "4096", 1) {
		t.Errorf("nginx.conf :\n%s", got)
	}
	if got := read("etc/nginx/conf.d/w3panel-limits.conf"); !strings.Contains(got, "limit_conn wpanel_visitor 100;\n") || !strings.Contains(got, "limit_conn wpanel_site 512;\n") || !strings.Contains(got, "limit_conn_status 429;\n") {
		t.Errorf("limites :\n%s", got)
	}
	if got := read("etc/nginx/modules-enabled/99-w3panel-limits.conf"); !strings.Contains(got, "worker_rlimit_nofile 16384;\n") {
		t.Errorf("fichiers ouverts :\n%s", got)
	}
	if len(*calls) != 1 || (*calls)[0] != progNginx+" -t" {
		t.Errorf("appels : %v", *calls)
	}
	// 0 : sans limite (zones gardées) ; fichiers ouverts à 4 × connexions au-delà du plancher.
	if code, err := h.Nginx([]string{"limits", "8192", "0", "0"}); code != 0 || err != nil {
		t.Fatalf("sans limite : %d %v", code, err)
	}
	if got := read("etc/nginx/conf.d/w3panel-limits.conf"); strings.Contains(got, "limit_conn wpanel_") || !strings.Contains(got, "limit_conn_zone $server_name zone=wpanel_site:10m;") {
		t.Errorf("sans limite :\n%s", got)
	}
	if got := read("etc/nginx/modules-enabled/99-w3panel-limits.conf"); !strings.Contains(got, "worker_rlimit_nofile 32768;\n") {
		t.Errorf("fichiers ouverts :\n%s", got)
	}
	// Refus : bornes, forme, nombre d'arguments ; rien d'écrit.
	before := read("etc/nginx/nginx.conf")
	for _, args := range [][]string{{"100", "100", "512"}, {"70000", "100", "512"}, {"4096", "5", "512"}, {"4096", "100", "10"}, {"4096", "100"}, {"04096", "100", "512"}, {"4096", "-1", "512"}, {"4096", "100", "512\n"}} {
		if code, err := h.Nginx(append([]string{"limits"}, args...)); code != CodeRefused || !errors.Is(err, ErrRefused) {
			t.Errorf("%v accepté : %d %v", args, code, err)
		}
	}
	if read("etc/nginx/nginx.conf") != before {
		t.Error("nginx.conf changé par un refus")
	}
}

func TestNginxLimitsRestoredOnRefusal(t *testing.T) {
	h, root, _ := nginxLimitsHost(t, testNginxConf, false)
	if code, err := h.Nginx([]string{"limits", "4096", "100", "512"}); code == 0 || err == nil {
		t.Fatal("refus de nginx -t ignoré")
	}
	if b, _ := os.ReadFile(filepath.Join(root, "etc/nginx/nginx.conf")); string(b) != testNginxConf {
		t.Errorf("nginx.conf non remis :\n%s", b)
	}
	for _, p := range []string{"etc/nginx/conf.d/w3panel-limits.conf", "etc/nginx/modules-enabled/99-w3panel-limits.conf"} {
		if _, err := os.Stat(filepath.Join(root, p)); !os.IsNotExist(err) {
			t.Errorf("%s laissé après le refus", p)
		}
	}
	// nginx.conf sans modules-enabled ou avec deux worker_connections : refusé.
	for _, conf := range []string{strings.Replace(testNginxConf, "include /etc/nginx/modules-enabled/*.conf;\n", "", 1), testNginxConf + "events2 {\n\tworker_connections 10;\n}\n"} {
		h, _, _ := nginxLimitsHost(t, conf, true)
		if code, err := h.Nginx([]string{"limits", "4096", "100", "512"}); code != CodeRefused || !errors.Is(err, ErrRefused) {
			t.Errorf("nginx.conf inattendu accepté : %d %v", code, err)
		}
	}
}
