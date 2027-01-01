package proxyconf_test

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/rootop"
	"w3panel/internal/sitesecurity"
	"w3panel/internal/tlsconf"
	"w3panel/internal/vhost"
)

const nginxBin = "/usr/sbin/nginx"

// G-486 (lot P4, décision D8) : chaque vecteur de testdata, rendu par le cœur comme le vhost d'un
// vrai site, est accepté par le nginx de la machine (« nginx -t » dans un dossier temporaire :
// rien n'est écrit ailleurs). La CI lance cet essai dans les conteneurs Debian 13 et
// Ubuntu 26.04, avec le nginx de chaque distribution. Ignoré sans nginx.
//
// Le contexte http est celui du paquet (packaging/system/nginx-w3panel.conf : formats de journal,
// variables du cache) ; la zone de cache d'un site est écrite comme par « w3panel-root cache
// zones ». Deux sites par vecteur : un site nu, puis un site avec domaines associés, adresses et
// robots bloqués, origine derrière Cloudflare et authentification HTTP, ce que le cœur ajoute au
// rendu. Ports d'écoute remplacés par des ports libres de 127.0.0.1, comme pour les modèles du
// cœur (internal/vhosttpl).
func TestVectorsPassNginxCheck(t *testing.T) {
	if _, err := os.Stat(nginxBin); err != nil {
		t.Skip("nginx absent")
	}
	vectors, err := filepath.Glob("testdata/*.vhost")
	if err != nil || len(vectors) == 0 {
		t.Fatalf("aucun vecteur : %v", err)
	}
	packaged, err := os.ReadFile("../../packaging/system/nginx-w3panel.conf")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, d := range []string{"ssl", "basic-auth", "tmp", "cache", "home", "var/log/w3panel/nginx/exwww01"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cfRanges := []string{"173.245.48.0/20", "2400:cb00::/32"}
	os.WriteFile(filepath.Join(dir, "cloudflare-realip.conf"), []byte(sitesecurity.RealIPContent(cfRanges)), 0o644)
	os.WriteFile(filepath.Join(dir, "cloudflare-geo-ranges"), []byte(sitesecurity.GeoContent(cfRanges)), 0o644)
	const domain, user = "app.example.com", "exwww01"
	cert, key, err := tlsconf.SelfSigned([]string{domain}, 24*time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// Fichiers du site, au nom de son compte (G-358).
	os.WriteFile(filepath.Join(dir, "ssl", user+".crt"), cert, 0o644)
	os.WriteFile(filepath.Join(dir, "ssl", user+".key"), key, 0o600)
	os.WriteFile(filepath.Join(dir, "basic-auth", user), []byte("user:$apr1$x$y\n"), 0o644)

	ports := freePorts(t, 2)
	listen := strings.NewReplacer(
		"listen [::]:80;", "", "listen [::]:443 ssl http2;", "",
		"listen 80;", fmt.Sprintf("listen 127.0.0.1:%d;", ports[0]),
		"listen 443 ssl http2;", fmt.Sprintf("listen 127.0.0.1:%d ssl http2;", ports[1]))
	paths := strings.NewReplacer("/etc/nginx/ssl-certificates/", dir+"/ssl/", "/etc/nginx/basic-auth/", dir+"/basic-auth/",
		"/home/", dir+"/home/", "/var/log/w3panel/", dir+"/var/log/w3panel/")
	httpConf := strings.NewReplacer(
		"/etc/nginx/cloudflare/realip.conf", dir+"/cloudflare-realip.conf", "/etc/nginx/cloudflare/geo-ranges", dir+"/cloudflare-geo-ranges",
		"listen [::]:80 default_server;", "", "listen [::]:443 ssl http2 default_server;", "",
		"listen 80 default_server;", fmt.Sprintf("listen 127.0.0.1:%d default_server;", ports[0]),
		"listen 443 ssl http2 default_server;", fmt.Sprintf("listen 127.0.0.1:%d ssl http2 default_server;", ports[1])).Replace(string(packaged))

	sites := []struct {
		name string
		site vhost.Site
	}{
		{"site nu", vhost.Site{}},
		{"site protégé", vhost.Site{Aliases: []string{"api.example.com", "*.w.example.com"}, BlockedIPs: []string{"203.0.113.7", "198.51.100.0/24"},
			BlockedBots: []string{"Bad Bot", "Scraper"}, CloudflareOnly: true, BasicAuth: &vhost.BasicAuth{Active: true, WhitelistedIPs: "203.0.113.9,2001:db8::1"}}},
	}
	accepted, cached := 0, 0
	for _, path := range vectors {
		name := strings.TrimSuffix(filepath.Base(path), ".vhost")
		tpl, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, sv := range sites {
			s := sv.site
			s.Type, s.DomainName, s.RegistrableDomain, s.Subdomain = vhost.TypeReverseProxy, domain, "example.com", "app"
			s.User, s.FileKey, s.RootDirectory, s.Resolvers = user, user, domain, []string{"192.0.2.53", "[2001:db8::53]"}
			out := vhost.Render(string(tpl), &s)
			if strings.Contains(out, "{{") {
				t.Errorf("%s (%s) : jeton non rendu", name, sv.name)
				continue
			}
			// La zone du site, telle que root l'écrit : son nom est celui que le cœur a rendu.
			zones := ""
			if strings.Contains(out, "proxy_cache ") {
				if !strings.Contains(out, "proxy_cache "+rootop.CacheZoneName(user)+";") {
					t.Errorf("%s (%s) : la zone du vhost n'est pas celle que root déclare pour le site", name, sv.name)
				}
				zones = strings.ReplaceAll(rootop.CacheZonesContent([]rootop.CacheZone{{Key: user, Domain: "-", SizeMiB: 256, Proxy: true}}), rootop.CacheRoot+"/", dir+"/cache/")
				cached++
			}
			site := filepath.Join(dir, "site.conf")
			os.WriteFile(site, []byte(paths.Replace(listen.Replace(out))), 0o644)
			conf := fmt.Sprintf(`pid %[1]s/nginx.pid;
error_log stderr;
events {}
http {
  sendfile on;
  tcp_nopush on;
  types_hash_max_size 2048;
  server_tokens off;
  ssl_protocols TLSv1.2 TLSv1.3;
  ssl_prefer_server_ciphers off;
  gzip on;
%[2]s
%[3]s
  client_body_temp_path %[1]s/tmp/body;
  proxy_temp_path %[1]s/tmp/proxy;
  fastcgi_temp_path %[1]s/tmp/fastcgi;
  uwsgi_temp_path %[1]s/tmp/uwsgi;
  scgi_temp_path %[1]s/tmp/scgi;
  access_log off;
  include %[4]s;
}
`, dir, httpConf, zones, site)
			os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte(conf), 0o644)
			res, err := exec.Command(nginxBin, "-t", "-e", "stderr", "-p", dir+"/", "-c", filepath.Join(dir, "nginx.conf")).CombinedOutput()
			if err != nil {
				t.Errorf("%s (%s) : refusé par nginx -t : %v\n%s", name, sv.name, err, res)
				continue
			}
			// Avertissements refusés, sauf « listen ... http2 », obsolète depuis nginx 1.25.1 et gardé
			// tant que les modèles du cœur ne passent pas à « http2 on » (L360).
			for _, l := range strings.Split(string(res), "\n") {
				if strings.Contains(l, "[warn]") && !strings.Contains(l, `the "listen ... http2" directive is deprecated`) {
					t.Errorf("%s (%s) : avertissement de nginx : %s", name, sv.name, l)
				}
			}
			accepted++
		}
	}
	if cached == 0 {
		t.Error("aucun vecteur du cache contrôlé avec sa zone")
	}
	t.Logf("%d vhosts acceptés par nginx -t (%d vecteurs, %d vhosts avec une zone de cache)", accepted, len(vectors), cached)
}

// freePorts : n ports libres de 127.0.0.1, rendus aussitôt (nginx -t les ouvre le temps du contrôle).
func freePorts(t *testing.T, n int) []int {
	t.Helper()
	var ports []int
	var ls []net.Listener
	for i := 0; i < n; i++ {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ls = append(ls, l)
		ports = append(ports, l.Addr().(*net.TCPAddr).Port)
	}
	for _, l := range ls {
		l.Close()
	}
	return ports
}
