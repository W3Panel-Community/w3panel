package vhosttpl

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"
	"time"
)

// TestNginxRefusesForeignSymlinks (G-081, G-194) : avec la directive disable_symlinks du
// contexte http livré (packaging/system/nginx-w3panel.conf), un vrai nginx refuse un lien du
// site vers « / » (propriétaire différent : root), mais sert un fichier ordinaire et un lien
// interne au site (même propriétaire, comme « public/storage » de Laravel). Sur la VM de test,
// sans la directive, un site statique servait /etc/passwd et le wp-config.php d'un autre site.
// G-194 (AG-01 de l'audit du 22 nov. 2026) : la racine du site elle-même est contrôlée. Avec
// « from=$document_root », un site qui remplaçait son dossier htdocs/<domaine> par un lien vers
// le dossier d'un autre site faisait servir les fichiers de cet autre site (200) ; attendu 403.
// Une racine atteinte par un lien du même propriétaire (dossier « current » d'un déploiement)
// reste servie. Ignoré sans nginx ou en root (le lien et « / » auraient alors le même
// propriétaire).
func TestNginxRefusesForeignSymlinks(t *testing.T) {
	if _, err := os.Stat(nginxBin); err != nil {
		t.Skip("nginx absent")
	}
	if os.Geteuid() == 0 {
		t.Skip("en root, « / » et le lien ont le même propriétaire")
	}
	packaged, err := os.ReadFile("../../packaging/system/nginx-w3panel.conf")
	if err != nil {
		t.Fatal(err)
	}
	directive := regexp.MustCompile(`(?m)^disable_symlinks [^\n]*;$`).FindString(string(packaged))
	if directive != "disable_symlinks if_not_owner;" {
		t.Fatalf("nginx-w3panel.conf : directive disable_symlinks attendue au niveau http, sans from=, trouvé %q", directive)
	}

	dir := t.TempDir()
	docroot := filepath.Join(dir, "htdocs")
	release := filepath.Join(dir, "deploy", "releases", "1", "public")
	for _, d := range []string{"tmp", "htdocs/storage", "home-a/htdocs", "deploy/releases/1/public"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(docroot, "index.txt"), []byte("site"), 0o644)
	os.WriteFile(filepath.Join(docroot, "storage", "photo.txt"), []byte("interne"), 0o644)
	os.WriteFile(filepath.Join(release, "index.txt"), []byte("deploiement"), 0o644)
	// Racine d'un site remplacée par un lien vers un dossier d'un autre propriétaire (ici
	// /etc, à root ; sur un serveur, /home/<autre site>). Dossier « current » d'un déploiement :
	// lien du compte du site vers un de ses propres dossiers.
	pirate := filepath.Join(dir, "home-a", "htdocs", "a.example")
	for link, target := range map[string]string{
		filepath.Join(docroot, "racine"):         "/",
		filepath.Join(docroot, "public-storage"): filepath.Join(docroot, "storage"),
		pirate:                                   "/etc",
		filepath.Join(dir, "deploy", "current"):  filepath.Join(dir, "deploy", "releases", "1"),
	} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	ports := freePorts(t, 3)
	server := func(port int, root string) string {
		return fmt.Sprintf("  server {\n    listen 127.0.0.1:%d;\n    root %s;\n  }\n", port, root)
	}
	conf := fmt.Sprintf(`daemon off;
master_process off;
pid %[1]s/nginx.pid;
error_log stderr;
events {}
http {
  %[2]s
  client_body_temp_path %[1]s/tmp/body;
  proxy_temp_path %[1]s/tmp/proxy;
  fastcgi_temp_path %[1]s/tmp/fastcgi;
  uwsgi_temp_path %[1]s/tmp/uwsgi;
  scgi_temp_path %[1]s/tmp/scgi;
  access_log off;
%[3]s%[4]s%[5]s}
`, dir, directive, server(ports[0], docroot), server(ports[1], pirate),
		server(ports[2], filepath.Join(dir, "deploy", "current", "public")))
	os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte(conf), 0o644)
	cmd := exec.Command(nginxBin, "-e", "stderr", "-p", dir+"/", "-c", filepath.Join(dir, "nginx.conf"))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })

	get := func(port int, path string) int {
		resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d%s", port, path))
		if err != nil {
			return 0
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	deadline := time.Now().Add(5 * time.Second)
	for get(ports[0], "/index.txt") == 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	for _, c := range []struct {
		name string
		port int
		path string
		want int
	}{
		{"fichier ordinaire", ports[0], "/index.txt", http.StatusOK},
		{"lien interne au site", ports[0], "/public-storage/photo.txt", http.StatusOK},
		{"lien vers /", ports[0], "/racine/etc/hostname", http.StatusForbidden},
		{"lien vers /", ports[0], "/racine/etc/passwd", http.StatusForbidden},
		{"lien vers /", ports[0], "/racine/proc/self/environ", http.StatusForbidden},
		{"racine du site en lien vers un autre propriétaire", ports[1], "/hostname", http.StatusForbidden},
		{"racine du site en lien vers un autre propriétaire", ports[1], "/passwd", http.StatusForbidden},
		{"racine par le lien « current » d'un déploiement", ports[2], "/index.txt", http.StatusOK},
	} {
		if got := get(c.port, c.path); got != c.want {
			t.Errorf("%s : GET %s : %d, attendu %d", c.name, c.path, got, c.want)
		}
	}
}
