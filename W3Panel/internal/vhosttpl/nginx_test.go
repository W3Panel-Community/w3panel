package vhosttpl

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
	"w3panel/internal/phpfpm"

	"w3panel/internal/psl"
	"w3panel/internal/rootop"
	"w3panel/internal/sitesecurity"
	"w3panel/internal/tlsconf"
	"w3panel/internal/vhost"
)

const nginxBin = "/usr/sbin/nginx"

// Modèles livrés (resources/vhost-templates) : lisibles, avec les métadonnées attendues.
func TestPackagedTemplates(t *testing.T) {
	tpls, err := Read(filepath.Join("..", "..", "resources", "vhost-templates"))
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]Template{}
	for _, tp := range tpls {
		byName[tp.Name] = tp
	}
	for _, n := range []string{"Generic", "WordPress", "Laravel", "Symfony", "Drupal", "Joomla", "Static", "Nodejs", "Python", "ReverseProxy", "Codeigniter4", "Jelix", "Dolibarr"} {
		tp, ok := byName[n]
		if !ok {
			t.Fatalf("modèle %s absent", n)
		}
		for _, ph := range RequiredPlaceholders {
			if !strings.Contains(tp.Template, "{{"+ph+"}}") {
				t.Errorf("%s : {{%s}} absent", n, ph)
			}
		}
	}
	if byName["WordPress"].PHPVersion == "" || !strings.Contains(byName["WordPress"].VarnishSettings, `"controller":"wordpress"`) {
		t.Errorf("WordPress : %+v", byName["WordPress"])
	}
	if !strings.Contains(byName["Generic"].VarnishSettings, `"controller":"generic"`) || byName["Laravel"].RootDirectory != "public" {
		t.Error("métadonnées Generic ou Laravel")
	}
	// G-192 : racines de CodeIgniter 4 (public) et Jelix (www) ; une ligne avant « # {json} »
	// ferait ignorer les métadonnées.
	if byName["Codeigniter4"].RootDirectory != "public" || byName["Jelix"].RootDirectory != "www" || byName["Jelix"].PHPVersion == "" {
		t.Errorf("métadonnées Codeigniter4 ou Jelix : %+v %+v", byName["Codeigniter4"], byName["Jelix"])
	}
	if !strings.Contains(byName["Jelix"].Template, "fastcgi_param PATH_INFO $path_info;") {
		t.Error("Jelix : PATH_INFO absent (adresses /index.php/module/action)")
	}
	// Dolibarr : racine web htdocs/ de l'archive (documents/ hors de la racine), PATH_INFO de
	// l'API REST, assistant d'installation et conf/ refusés.
	doli := byName["Dolibarr"]
	if doli.RootDirectory != "htdocs" || doli.PHPVersion == "" || doli.VarnishSettings != "" {
		t.Errorf("métadonnées Dolibarr : %+v", doli)
	}
	for _, want := range []string{"fastcgi_param PATH_INFO $path_info;", "location ^~ /install/ {\n    deny all;", "location ^~ /conf/ {\n    deny all;"} {
		if !strings.Contains(doli.Template, want) {
			t.Errorf("Dolibarr : %q absent", want)
		}
	}
	// Cache de pages (todo_cache-nginx.md) : seuls les modèles avec réglages de cache (méta
	// varnishCacheSettings, nom gardé) ont {{page_cache}} ; plus aucun modèle livré n'a le bloc
	// interne 127.0.0.1:8080 ni {{varnish_proxy_pass}}.
	for _, tp := range tpls {
		if strings.Contains(tp.Template, "{{page_cache}}") != (tp.VarnishSettings != "") || strings.Contains(tp.Template, "{{page_cache_purge}}") != (tp.VarnishSettings != "") {
			t.Errorf("%s : {{page_cache}} et réglages du cache incohérents", tp.Name)
		}
		if strings.Contains(tp.Template, "{{varnish_proxy_pass}}") || strings.Contains(tp.Template, "127.0.0.1:8080") {
			t.Errorf("%s : bloc interne 8080 ou {{varnish_proxy_pass}} encore livré", tp.Name)
		}
	}
}

type variant struct {
	domain string
	mod    func(*vhost.Site)
}

// TestTemplatesPassNginxCheck rend chaque modèle pour plusieurs cas et fait contrôler le
// résultat par le nginx local (nginx -t dans un dossier temporaire : rien n'est écrit hors
// de ce dossier). nginx -t ouvre les sockets d'écoute le temps du contrôle : les ports
// 80, 443 et 8080 sont remplacés par des ports libres de 127.0.0.1. Ignoré sans nginx. Cache de
// pages (todo_cache-nginx.md) : zones écrites comme par « w3panel-root cache zones » ; les
// variantes avec cache ne sont contrôlées que si le module de purge de la distribution est
// installé (libnginx-mod-http-cache-purge, installé en CI).
func TestTemplatesPassNginxCheck(t *testing.T) {
	if _, err := os.Stat(nginxBin); err != nil {
		t.Skip("nginx absent")
	}
	root := filepath.Join("..", "..", "resources")
	tpls, err := Read(filepath.Join(root, "vhost-templates"))
	if err != nil {
		t.Fatal(err)
	}
	redirect, err := os.ReadFile(filepath.Join(root, "nginx", "vhost_template", "redirect"))
	if err != nil {
		t.Fatal(err)
	}
	ports := freePorts(t, 3)
	listen := strings.NewReplacer(
		"listen [::]:80;", "", "listen [::]:443 ssl http2;", "",
		"listen 80;", fmt.Sprintf("listen 127.0.0.1:%d;", ports[0]),
		"listen 443 ssl http2;", fmt.Sprintf("listen 127.0.0.1:%d ssl http2;", ports[1]),
		"listen 127.0.0.1:8080;", fmt.Sprintf("listen 127.0.0.1:%d;", ports[2]))
	dir := t.TempDir()
	for _, d := range []string{"sites", "ssl", "home", "basic-auth", "tmp", "cache"} {
		os.MkdirAll(filepath.Join(dir, d), 0o755)
	}
	params := "fastcgi_param QUERY_STRING $query_string;\nfastcgi_param REQUEST_METHOD $request_method;\nfastcgi_param HTTPS $https if_not_empty;\nfastcgi_param SERVER_PORT $server_port;\n"
	if b, err := os.ReadFile("/etc/nginx/fastcgi_params"); err == nil {
		params = string(b)
	}
	os.WriteFile(filepath.Join(dir, "fastcgi_params"), []byte(params), 0o644)
	// Fichiers écrits par cloudflare:update:ips (G-107), avec leurs générateurs.
	cfRanges := []string{"173.245.48.0/20", "2400:cb00::/32"}
	os.WriteFile(filepath.Join(dir, "cloudflare-realip.conf"), []byte(sitesecurity.RealIPContent(cfRanges)), 0o644)
	os.WriteFile(filepath.Join(dir, "cloudflare-geo-ranges"), []byte(sitesecurity.GeoContent(cfRanges)), 0o644)

	variants := []variant{
		{"example.com", nil}, // domaine nu : bloc de redirection ajouté
		{"app.example.org", func(s *vhost.Site) { // sous-domaine, protections actives
			s.BlockedIPs = []string{"203.0.113.7", "198.51.100.0/24"}
			s.BlockedBots = []string{"Bad Bot", "Scraper"}
			s.CloudflareOnly = true
		}},
		{"www.example.net", func(s *vhost.Site) { // www, basic auth avec IP autorisées, blocages écrits quand même (G-109)
			s.BasicAuth = &vhost.BasicAuth{Active: true, WhitelistedIPs: "203.0.113.9,2001:db8::1"}
			s.BlockedIPs = []string{"203.0.113.7"}
			s.BlockedBots = []string{"Bad Bot"}
		}},
	}
	purgeModule := ""
	for _, m := range []string{"/usr/lib/nginx/modules/ngx_http_cache_purge_module.so", "/usr/share/nginx/modules/ngx_http_cache_purge_module.so"} {
		if _, err := os.Stat(m); err == nil {
			purgeModule = m
		}
	}
	if purgeModule == "" {
		t.Log("module de purge absent (libnginx-mod-http-cache-purge) : variantes avec cache de pages non contrôlées par nginx")
	}
	var zones []rootop.CacheZone
	n := 0
	for _, tp := range tpls {
		typ := map[string]string{"Static": vhost.TypeStatic, "Nodejs": vhost.TypeNodejs, "Python": vhost.TypePython, "ReverseProxy": vhost.TypeReverseProxy}[tp.Name]
		if typ == "" {
			typ = vhost.TypePHP
		}
		for i, v := range variants {
			for _, varnishOn := range []bool{false, true} {
				if varnishOn && (tp.VarnishSettings == "" || purgeModule == "") {
					continue
				}
				n++
				user := fmt.Sprintf("u%d", n)
				domain := fmt.Sprintf("s%d.%s", n, v.domain)
				if i == 0 {
					domain = fmt.Sprintf("site%d.%s", n, strings.TrimPrefix(v.domain, "example."))
				}
				if i == 2 {
					domain = fmt.Sprintf("www.site%d.net", n)
				}
				parts, err := psl.Resolve(domain)
				if err != nil {
					t.Fatal(err)
				}
				s := &vhost.Site{Type: typ, DomainName: domain, RegistrableDomain: parts.RegistrableDomain, Subdomain: parts.Subdomain, User: user,
					RootDirectory: strings.Trim(domain+"/"+tp.RootDirectory, "/"), AppPort: 3000 + n, ReverseProxyURL: "https://127.0.0.1:8443/app"}
				if typ == vhost.TypePHP {
					s.PHP = &vhost.PHPSettings{PoolSocket: phpfpm.SocketPath(user, "8.3"), MemoryLimit: "512M", MaxExecutionTime: "60", MaxInputTime: "60", MaxInputVars: "10000",
						PostMaxSize: "64M", UploadMaxFileSize: "64M", AdditionalConfiguration: "date.timezone=UTC;\ndisplay_errors=off;"}
					if tp.VarnishSettings != "" {
						s.PageCache = varnishOn
						if varnishOn {
							// Clé de la zone (G-358) : celle du vhost rendu, le domaine (FileKey non posé ici).
							zones = append(zones, rootop.CacheZone{Key: domain, Domain: domain, SizeMiB: 256, Token: strings.Repeat("ab", 16)})
						}
					}
				}
				if v.mod != nil {
					v.mod(s)
				}
				// Domaines associés (G-344, G-345) : sur la 2e variante, deux alias servis (dont un
				// joker) et un alias redirigé (bloc de redirection ajouté au rendu).
				if i == 1 {
					s.Aliases = []string{"a." + domain, "*.w." + domain}
					s.RedirectAliases, s.RedirectTemplate = []string{"r." + domain}, string(redirect)
				}
				text := tp.Template
				if s.Subdomain == "" || s.Subdomain == "www" {
					text = string(redirect) + text
				}
				// Applications (G-214) : socket Unix (modèles livrés) ; une variante sur deux en mode
				// port, forme réécrite par siteops.AppUpstream.
				if typ == vhost.TypeNodejs || typ == vhost.TypePython {
					s.AppSocket = "/home/" + user + "/run/app.sock"
					if i%2 == 1 {
						s.AppSocket, text = "", strings.ReplaceAll(text, "http://unix:{{app_socket}}", "http://127.0.0.1:{{app_port}}")
					}
				}
				// Proxy inverse (G-218) : une variante sur deux vise un nom introuvable. La forme
				// statique ferait échouer « nginx -t » (« host not found in upstream ») ; la forme
				// résolue à chaque requête passe.
				if typ == vhost.TypeReverseProxy && i%2 == 1 {
					s.ReverseProxyURL, s.Resolvers = "https://lp-audit-nexistepas.invalid:8443/app/", []string{"127.0.0.53", "[::1]"}
				}
				out := vhost.Render(text, s)
				if typ == vhost.TypeReverseProxy && i%2 == 1 && !strings.Contains(out, "proxy_pass https://lp-audit-nexistepas.invalid:8443/app$request_uri;") {
					t.Errorf("%s/%s : proxy inverse vers un nom non rendu sous la forme résolue à la requête", tp.Name, domain)
				}
				if strings.Contains(out, "{{") {
					t.Errorf("%s/%s : jeton non remplacé", tp.Name, domain)
				}
				if i == 1 && (!strings.Contains(out, "server_name "+domain+" a."+domain+" *.w."+domain+";") || !strings.Contains(out, "return 301 https://"+domain+"$request_uri;")) {
					t.Errorf("%s/%s : domaines associés absents du vhost rendu", tp.Name, domain)
				}
				out = listen.Replace(out)
				out = strings.NewReplacer("/etc/nginx/ssl-certificates/", dir+"/ssl/", "/etc/nginx/basic-auth/", dir+"/basic-auth/",
					"/home/", dir+"/home/", "/var/log/w3panel/", dir+"/var/log/w3panel/").Replace(out)
				cert, key, err := tlsconf.SelfSigned([]string{domain}, 24*time.Hour, time.Now())
				if err != nil {
					t.Fatal(err)
				}
				os.WriteFile(filepath.Join(dir, "ssl", domain+".crt"), cert, 0o644)
				os.WriteFile(filepath.Join(dir, "ssl", domain+".key"), key, 0o600)
				os.WriteFile(filepath.Join(dir, "basic-auth", domain), []byte("user:$apr1$x$y\n"), 0o644)
				os.MkdirAll(filepath.Join(dir, "home", user, "logs/php"), 0o755)
				os.MkdirAll(filepath.Join(dir, "var/log/w3panel/nginx", user), 0o755)
				os.WriteFile(filepath.Join(dir, "sites", fmt.Sprintf("%03d-%s.conf", n, domain)), []byte(out), 0o644)
			}
		}
	}
	// Contexte http du paquet (packaging/system/nginx-w3panel.conf, posé par w3panel-install
	// dans conf.d) : formats de journal « w3panel » et « cloudflare », taille des noms. Le
	// nginx.conf d'essai suit celui du paquet nginx de Debian et d'Ubuntu (G-134) : mêmes
	// réglages du niveau http (une directive répétée par W3Panel serait refusée), conf.d
	// puis les vhosts, et pas de format « main », que la distribution ne définit pas.
	packaged, err := os.ReadFile("../../packaging/system/nginx-w3panel.conf")
	if err != nil {
		t.Fatal(err)
	}
	httpConf := string(packaged)
	if strings.Contains(httpConf, "sites-enabled/*.conf;") && regexp.MustCompile(`(?m)^\s*include [^\n]*sites-enabled`).MatchString(httpConf) {
		t.Fatal("nginx-w3panel.conf : inclusion des vhosts (déjà faite par le nginx.conf de la distribution)")
	}
	// Serveur par défaut du paquet, sur les ports d'essai (IPv6 retiré, comme pour les vhosts).
	httpConf = strings.NewReplacer(
		"/etc/nginx/cloudflare/realip.conf", dir+"/cloudflare-realip.conf", "/etc/nginx/cloudflare/geo-ranges", dir+"/cloudflare-geo-ranges",
		"listen [::]:80 default_server;", "", "listen [::]:443 ssl http2 default_server;", "",
		"listen 80 default_server;", fmt.Sprintf("listen 127.0.0.1:%d default_server;", ports[0]),
		"listen 443 ssl http2 default_server;", fmt.Sprintf("listen 127.0.0.1:%d ssl http2 default_server;", ports[1])).Replace(httpConf)
	// Zones et jetons du cache de pages, comme les écrit w3panel-root (dossiers dans l'essai).
	httpConf += strings.ReplaceAll(rootop.CacheZonesContent(zones), rootop.CacheRoot+"/", dir+"/cache/")
	load := ""
	if purgeModule != "" {
		load = "load_module " + purgeModule + ";\n"
	}
	conf := load + fmt.Sprintf(`pid %[1]s/nginx.pid;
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
  client_body_temp_path %[1]s/tmp/body;
  proxy_temp_path %[1]s/tmp/proxy;
  fastcgi_temp_path %[1]s/tmp/fastcgi;
  uwsgi_temp_path %[1]s/tmp/uwsgi;
  scgi_temp_path %[1]s/tmp/scgi;
  access_log off;
  include %[1]s/sites/*.conf;
}
`, dir, httpConf)
	os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte(conf), 0o644)
	cmd := exec.Command(nginxBin, "-t", "-e", "stderr", "-p", dir+"/", "-c", filepath.Join(dir, "nginx.conf"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("nginx -t (%d vhosts) : %v\n%s", n, err, out)
	}
	// Avertissements : refusés, sauf « listen ... http2 » obsolète depuis nginx 1.25.1 (Debian 13,
	// Ubuntu 26.04), connu et gardé tant que les modèles ne passent pas à « http2 on » (L360).
	var warns []string
	for _, l := range strings.Split(string(out), "\n") {
		if strings.Contains(l, "[warn]") && !strings.Contains(l, `the "listen ... http2" directive is deprecated`) {
			warns = append(warns, l)
		}
	}
	if len(warns) > 0 {
		t.Errorf("avertissements nginx :\n%s", strings.Join(warns, "\n"))
	}
	t.Logf("%d vhosts acceptés par nginx -t", n)
}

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

// G-278 (LP-AUDIT-166) : aucun modèle ne recopie l'en-tête Connection du client vers
// l'application ; « $wpanel_connection » vient de la map du contexte http du paquet.
func TestTemplatesConnectionHeader(t *testing.T) {
	files, _ := filepath.Glob("../../resources/vhost-templates/*/*")
	proxied := 0
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		if strings.Contains(s, "$http_connection") {
			t.Errorf("%s : $http_connection", f)
		}
		if strings.Contains(s, "proxy_set_header Upgrade") {
			proxied++
			if !strings.Contains(s, "proxy_set_header Connection $wpanel_connection;") {
				t.Errorf("%s : Connection sans $wpanel_connection", f)
			}
		}
	}
	conf, _ := os.ReadFile("../../packaging/system/nginx-w3panel.conf")
	// Relayés : Node.js, Python et proxy inverse (WordPress et Generic servent le PHP eux-mêmes
	// depuis le cache de pages, todo_cache-nginx.md).
	if proxied < 3 || !strings.Contains(string(conf), "map $http_upgrade $wpanel_connection {") {
		t.Fatalf("modèles relayés : %d ; map absente du contexte http", proxied)
	}
}

// G-279 (LP-AUDIT-167) : les modèles qui servent des fichiers refusent copies, dumps et journaux.
func TestTemplatesDenyBackups(t *testing.T) {
	deny := regexp.MustCompile(`location ~\* \(\?:\\\.\(\?:sql\|bak\|old\|orig\|save\|swp\|log\)\|~\|/wp-config\\\.php\.\+\)\$ \{\s*deny all;`)
	for _, name := range []string{"drupal/Drupal", "generic/Generic", "jelix/Jelix", "joomla/Joomla", "laravel/Laravel", "static/Static", "symfony/Symfony", "wordpress/WordPress"} {
		b, err := os.ReadFile("../../resources/vhost-templates/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if !deny.Match(b) {
			t.Errorf("%s : refus des copies et journaux absent", name)
		}
	}
	re := regexp.MustCompile(`(?:\.(?:sql|bak|old|orig|save|swp|log)|~|/wp-config\.php.+)$`)
	for path, want := range map[string]bool{"/dump.sql": true, "/wp-content/debug.log": true, "/wp-config.php.bak": true, "/wp-config.php.save": true, "/index.php~": true,
		"/wp-config.php": false, "/index.php": false, "/style.css": false, "/catalog.html": false} {
		if re.MatchString(path) != want {
			t.Errorf("%s : refus %v attendu", path, want)
		}
	}
}

// G-287 : en-têtes de sécurité dans le serveur HTTPS de chaque modèle, répétés dans les
// locations qui posent leur propre add_header (qui annulerait ceux du serveur) ; pas de HSTS
// (choix de l'utilisateur du 26 nov. 2026).
func TestTemplatesSecurityHeaders(t *testing.T) {
	files, _ := filepath.Glob("../../resources/vhost-templates/*/*")
	if len(files) < 12 {
		t.Fatalf("modèles : %d", len(files))
	}
	location := regexp.MustCompile(`(?s)location [^{]*\{[^}]*\}`)
	for _, f := range files {
		b, _ := os.ReadFile(f)
		s := string(b)
		public := s
		if i := strings.Index(s, "listen 127.0.0.1:8080"); i >= 0 {
			public = s[:i]
		}
		for _, h := range []string{`add_header X-Content-Type-Options "nosniff" always;`, `add_header Referrer-Policy "strict-origin-when-cross-origin" always;`, `add_header X-Frame-Options "SAMEORIGIN" always;`} {
			if !strings.Contains(public, h) {
				t.Errorf("%s : %s absent du serveur HTTPS", f, h)
			}
		}
		if strings.Contains(s, "Strict-Transport-Security") {
			t.Errorf("%s : HSTS", f)
		}
		for _, loc := range location.FindAllString(public, -1) {
			if strings.Contains(loc, "add_header") && !strings.Contains(loc, "X-Content-Type-Options") {
				t.Errorf("%s : location avec add_header sans les en-têtes de sécurité :\n%s", f, loc)
			}
		}
	}
}
