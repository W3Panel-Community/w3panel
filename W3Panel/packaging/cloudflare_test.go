package packaging

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"w3panel/internal/sitesecurity"
	"w3panel/internal/vhost"
)

// G-107 (L237) : à la mise à jour vers la 0.4.16, w3panel-setup tire les fichiers de
// real_ip et du bloc geo de la liste de Cloudflare déjà posée, et convertit les vhosts écrits
// avant (« Cloudflare seulement » sur l'adresse de connexion, adresses bloquées sur
// $remote_addr, journal « w3panel ») en même temps qu'il remet conf.d/w3panel.conf, sous
// un seul « nginx -t ». Refus : tout est remis et la configuration livrée n'est pas posée (sinon
// real_ip serait actif avec un vhost qui refuse tout visiteur).
func TestSetupCloudflareRealIP(t *testing.T) {
	const (
		oldConf = "# version 0.4.15\n"
		cfOnly  = "server {\n  listen 443 ssl http2;\n  access_log /var/log/w3panel/nginx/u1/access.log cloudflare;\n" +
			"  include /etc/nginx/cloudflare/ips;\n\n  if ($http_cf_connecting_ip ~ \"^(203.0.113.7)$\") {\n    return 403;\n  }\n}\n"
		plain   = "server {\n  listen 443 ssl http2;\n  access_log /var/log/w3panel/nginx/u2/access.log main;\n}\n"
		current = "server {\n  listen 443 ssl http2;\n  access_log /var/log/w3panel/nginx/u3/access.log w3panel;\n}\n"
	)
	ranges := []string{"173.245.48.0/20", "2400:cb00::/32"}
	setup := func(t *testing.T) (*env, map[string]string) {
		e := newEnv(t)
		os.MkdirAll(filepath.Join(e.root, "usr/share/w3panel/system"), 0o755)
		copyFile(t, "system/nginx-w3panel.conf", filepath.Join(e.root, "usr/share/w3panel/system/nginx-w3panel.conf"))
		for _, d := range []string{"etc/nginx/conf.d", "etc/nginx/cloudflare", "etc/nginx/sites-enabled"} {
			os.MkdirAll(filepath.Join(e.root, d), 0o755)
		}
		os.WriteFile(filepath.Join(e.root, "etc/nginx/conf.d/w3panel.conf"), []byte(oldConf), 0o644)
		os.WriteFile(filepath.Join(e.root, "etc/nginx/cloudflare/ips"), []byte("allow 173.245.48.0/20;\nallow 2400:cb00::/32;\ndeny all;\n"), 0o644)
		files := map[string]string{"a.conf": cfOnly, "b.conf": plain, "c.conf": current}
		for name, content := range files {
			os.WriteFile(filepath.Join(e.root, "etc/nginx/sites-enabled", name), []byte(content), 0o644)
		}
		return e, files
	}
	vh := func(e *env, name string) string {
		b, _ := os.ReadFile(filepath.Join(e.root, "etc/nginx/sites-enabled", name))
		return string(b)
	}

	t.Run("conversion", func(t *testing.T) {
		e, _ := setup(t)
		log, _ := e.run(t)
		if got := read(t, filepath.Join(e.root, "etc/nginx/cloudflare/realip.conf")); got != sitesecurity.RealIPContent(ranges)+"\n" {
			t.Errorf("realip.conf : %q", got)
		}
		if got := read(t, filepath.Join(e.root, "etc/nginx/cloudflare/geo-ranges")); got != sitesecurity.GeoContent(ranges)+"\n" {
			t.Errorf("geo-ranges : %q", got)
		}
		want := "server {\n  listen 443 ssl http2;\n  access_log /var/log/w3panel/nginx/u1/access.log w3panel;\n" +
			vhost.CloudflareOnlyRule + "\n\n  if ($remote_addr ~ \"^(203.0.113.7)$\") {\n    return 403;\n  }\n}\n"
		if got := vh(e, "a.conf"); got != want {
			t.Errorf("vhost Cloudflare seulement :\n%s", got)
		}
		if got := vh(e, "b.conf"); !strings.Contains(got, "access.log w3panel;") {
			t.Errorf("journal du vhost ordinaire :\n%s", got)
		}
		if vh(e, "c.conf") != current {
			t.Error("vhost déjà à jour modifié")
		}
		if read(t, filepath.Join(e.root, "etc/nginx/conf.d/w3panel.conf")) != read(t, "system/nginx-w3panel.conf") {
			t.Error("configuration livrée non posée")
		}
		if strings.Count(log, "nginx -t\n") != 1 || !strings.Contains(log, "systemctl reload nginx\n") {
			t.Errorf("un seul contrôle puis rechargement attendus :\n%s", log)
		}
		matches, _ := filepath.Glob(filepath.Join(e.root, "etc/nginx/*/*.w3panel-old"))
		if len(matches) != 0 {
			t.Errorf("copies laissées : %v", matches)
		}
		// Second passage : rien à convertir, fichiers des plages gardés tels quels.
		os.WriteFile(filepath.Join(e.root, "etc/nginx/cloudflare/geo-ranges"), []byte("192.0.2.0/24 1;\n"), 0o644)
		log, _ = e.run(t)
		if strings.Contains(log, "nginx -t") || read(t, filepath.Join(e.root, "etc/nginx/cloudflare/geo-ranges")) != "192.0.2.0/24 1;\n" {
			t.Errorf("second passage :\n%s", log)
		}
	})

	t.Run("refusé", func(t *testing.T) {
		e, files := setup(t)
		// Seuls les vhosts convertis sont refusés : la configuration livrée seule passerait le
		// contrôle, et real_ip serait actif avec les anciens vhosts si elle était posée.
		e.extra = append(e.extra, "STUB_NGINX_FAIL_ON=wpanel_cloudflare")
		log, stderr := e.run(t)
		for name, content := range files {
			if vh(e, name) != content {
				t.Errorf("%s non remis :\n%s", name, vh(e, name))
			}
		}
		if read(t, filepath.Join(e.root, "etc/nginx/conf.d/w3panel.conf")) != oldConf {
			t.Error("configuration livrée posée malgré le refus")
		}
		if strings.Count(log, "nginx -t\n") != 1 || strings.Contains(log, "systemctl reload nginx\n") {
			t.Errorf("refus : un seul contrôle, aucun rechargement :\n%s", log)
		}
		if !strings.Contains(stderr, "G-107 non appliqué") {
			t.Errorf("avertissement absent :\n%s", stderr)
		}
		matches, _ := filepath.Glob(filepath.Join(e.root, "etc/nginx/*/*.w3panel-old"))
		if len(matches) != 0 {
			t.Errorf("copies laissées : %v", matches)
		}
	})

	t.Run("liste absente", func(t *testing.T) {
		e, _ := setup(t)
		os.Remove(filepath.Join(e.root, "etc/nginx/cloudflare/ips"))
		e.run(t)
		if got := read(t, filepath.Join(e.root, "etc/nginx/cloudflare/realip.conf")); got != "real_ip_header CF-Connecting-IP;\n" {
			t.Errorf("realip.conf sans liste : %q", got)
		}
		if got := read(t, filepath.Join(e.root, "etc/nginx/cloudflare/geo-ranges")); got != "" {
			t.Errorf("geo-ranges sans liste : %q", got)
		}
	})
}
