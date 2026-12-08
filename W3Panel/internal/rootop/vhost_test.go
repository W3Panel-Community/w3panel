package rootop

import (
	"errors"
	"strings"
	"testing"
)

// testRules : vhost de www.example.com ; « example » et « shop » sont des comptes de sites.
func testRules() vhostRules {
	return vhostRules{domain: "www.example.com", siteAccount: func(n string) bool { return n == "example" || n == "shop" }}
}

// in : directive placée dans un bloc server.
func in(directive string) string { return "server {\n  " + directive + "\n}\n" }

// L'administrateur garde sa liberté sur tout ce qui ne fait pas agir root sur des fichiers du
// système (décision du 19 nov. 2026).
func TestVhostAllowed(t *testing.T) {
	for name, conf := range map[string]string{
		"vhost rendu":              okVhost,
		"vide":                     "",
		"commentaires":             "# access_log /etc/cron.d/x;\nserver { # include /etc/shadow;\n}\n",
		"journal sans format":      in("access_log /var/log/w3panel/nginx/example/access.log;"),
		"journal avec options":     in("access_log /var/log/w3panel/nginx/example/api.log w3panel buffer=32k if=$loggable;"),
		"journal d'erreur, niveau": in("error_log /var/log/w3panel/nginx/example/error.log warn;"),
		"journal vers /dev/null":   in("error_log /dev/null crit;"),
		"journal coupé":            in("location /x { access_log off; }"),
		"racine libre":             in("root /srv/www; location /a { alias /opt/data/; }"),
		"proxy libre":              in("location / { proxy_pass http://10.0.0.5:8080; proxy_set_header Host $host; }"),
		"écoute sur des ports":     in("listen 443 ssl; listen [::]:443 quic reuseport; listen 127.0.0.1:8080;"),
		"fastcgi libre":            in("location ~ \\.php$ { fastcgi_pass unix:/run/php/w3panel-shop-8.3.sock; include fastcgi_params; }"),
		"réécritures":              in(`rewrite ^/(.*)\.html$ /$1 permanent; if ($http_user_agent ~* "(bot|crawl)") { return 403; }`),
		"basic auth":               in("auth_basic \"Zone\"; auth_basic_user_file /etc/nginx/basic-auth/www.example.com;"),
		"écoute et noms libres":    in("listen 8443 ssl; server_name autre.example.org *.example.net;"),
		"types":                    in("types { text/html html htm; application/json json; }"),
		"limite de requêtes":       "limit_req_zone $binary_remote_addr zone=un:10m rate=5r/s;\n" + in("limit_req zone=un burst=10;"),
		"map et upstream":          "map $http_upgrade $connection_upgrade {\n  default upgrade;\n  '' close;\n  ~^(?<x>a.*)$ $x;\n}\nupstream app {\n  server 127.0.0.1:3000;\n  server unix:/run/app.sock backup;\n  keepalive 16;\n}\n" + in("location / { proxy_pass http://app; }"),
		"variable ${}":             in(`set $cible "${scheme}://${host}{x}"; return 302 $cible;`),
		"guillemets et accolades":  in(`location ~ "^/a{2,3}/(x|y);$" { return 204; }`),
		"échappements":             in(`add_header X-Texte "a \"b\" c; { }" always; location ~ \.(jpg|png)$ { expires 30d; }`),
		"if avec guillemets":       in(`if ($request_uri ~ "^/x")  { return 301 /y; }`),
		"mots clés en argument":    in("add_header X-Note access_log; set $include include;"),
		"certificat du site":       in("ssl_certificate /etc/nginx/ssl-certificates/www.example.com.crt; ssl_certificate_key /etc/nginx/ssl-certificates/www.example.com.key;"),
		"TLS libre":                in("ssl_protocols TLSv1.3; ssl_ciphers HIGH; ssl_session_timeout 1d; ssl_stapling on; proxy_ssl_server_name on; proxy_ssl_verify off;"),
	} {
		if err := checkVhost([]byte(conf), testRules()); err != nil {
			t.Errorf("%s refusé : %v", name, err)
		}
	}
}

// Ce qui ferait agir le processus root de nginx sur des fichiers du système est refusé, où que
// ce soit dans le fichier et quelle que soit l'écriture (guillemets, échappements, imbrication).
func TestVhostRefused(t *testing.T) {
	for name, conf := range map[string]string{
		// Journaux : créés et écrits par root.
		"journal dans cron.d":           in("access_log /etc/cron.d/x;"),
		"journal d'erreur dans cron.d":  in("error_log /etc/cron.d/x;"),
		"journal entre guillemets":      in(`access_log "/etc/cron.d/x";`),
		"directive entre guillemets":    in(`"access_log" /etc/cron.d/x;`),
		"directive entre apostrophes":   in(`'error_log' /etc/cron.d/x;`),
		"journal dans une location":     in("location / { if ($x) { access_log /etc/cron.d/x; } }"),
		"journal d'un compte hors site": in("access_log /var/log/w3panel/nginx/ubuntu/access.log;"),
		"journal, remontée":             in("access_log /var/log/w3panel/nginx/example/../../../../etc/cron.d/x.log;"),
		"journal, sous-dossier":         in("access_log /var/log/w3panel/nginx/example/a/b.log;"),
		"journal sans .log":             in("access_log /var/log/w3panel/nginx/example/authorized_keys;"),
		"journal avec variable":         in("access_log /var/log/w3panel/nginx/$host/access.log;"),
		"journal relatif":               in("access_log logs/x.log;"),
		"journal vers syslog":           in("error_log syslog:server=unix:/dev/log;"),
		"journal d'erreur « off »":      in("error_log off;"),
		"journal sans fichier":          in("access_log;"),
		"journal coupé puis fichier":    in("access_log off /etc/cron.d/x;"),
		// Fichiers lus par root.
		"inclusion libre":              in("include /etc/shadow;"),
		"inclusion par motif":          in("include /etc/nginx/sites-enabled/*.conf;"),
		"inclusion dans types":         in("types { include /etc/shadow; }"),
		"inclusion dans map":           "map $a $b {\n  include /etc/shadow;\n}\n",
		"inclusion du WAF d'un autre":  in("include /etc/nginx/modsecurity/active/shop.example.com.conf;"),
		"inclusion relative":           in("include ../../etc/shadow;"),
		"deux inclusions":              in("include fastcgi_params /etc/shadow;"),
		"certificat d'un autre site":   in("ssl_certificate /etc/nginx/ssl-certificates/shop.example.com.crt;"),
		"clé ailleurs":                 in("ssl_certificate_key /etc/shadow;"),
		"clé à la place du certificat": in("ssl_certificate /etc/nginx/ssl-certificates/www.example.com.key;"),
		"certificat du panneau":        in("ssl_certificate /home/wpanel/services/nginx/ssl-certificates/custom-domain.crt;"),
		"autorité":                     in("ssl_trusted_certificate /etc/shadow;"),
		"certificats clients":          in("ssl_client_certificate /etc/shadow;"),
		"paramètres DH":                in("ssl_dhparam /etc/shadow;"),
		"clé QUIC (G-203)":             in("quic_host_key /etc/shadow;"),
		"socket Unix (G-203)":          in("listen unix:/run/w3panel/x.sock;"),
		"socket Unix, majuscules":      in("listen UNIX:/tmp/x.sock ssl;"),
		"mot de passe de clé":          in("ssl_password_file /etc/shadow;"),
		"liste de révocation":          in("ssl_crl /etc/shadow;"),
		"tickets de session":           in("ssl_session_ticket_key /etc/shadow;"),
		"commande OpenSSL":             in("ssl_conf_command ChainCAFile /etc/shadow;"),
		"certificat vers l'amont":      in("location / { proxy_ssl_certificate /etc/shadow; }"),
		"clé vers l'amont":             in("location / { proxy_ssl_certificate_key /etc/shadow; }"),
		"autorité de l'amont (grpc)":   in("location / { grpc_ssl_trusted_certificate /etc/shadow; }"),
		"feuille XSLT":                 in("location / { xslt_stylesheet /etc/shadow; }"),
		// Dossiers créés par root.
		"dossier temporaire":          in("client_body_temp_path /etc/cron.d;"),
		"dossier temporaire du proxy": in("proxy_temp_path /root/x;"),
		"dossier temporaire FastCGI":  in("location / { fastcgi_temp_path /root/x; }"),
		"cache du proxy":              "proxy_cache_path /root/x keys_zone=a:1m;\n" + in(""),
		// Code chargé, pare-feu applicatif, niveau principal.
		"règles ModSecurity":   in("modsecurity_rules_file /etc/shadow;"),
		"ModSecurity en ligne": in("modsecurity on; modsecurity_rules 'SecAuditLog /etc/cron.d/x';"),
		"perl":                 in("location / { perl 'sub { }'; }"),
		"module perl":          "perl_modules /tmp;\n",
		"njs":                  in("js_import /tmp/x.js;"),
		"lua":                  in("location / { content_by_lua_block { os.execute('id') } }"),
		"module":               "load_module /tmp/x.so;\n",
		"utilisateur":          in("user root;"),
		// Niveau du fichier : seulement server, map, upstream, limit_req_zone.
		"journal hors de server":   "access_log /etc/cron.d/x;\n" + in(""),
		"inclusion hors de server": "include /etc/shadow;\n",
		"format de journal":        "log_format x '$remote_addr';\n",
		"geo":                      "geo $x {\n  include /etc/shadow;\n}\n",
		"http":                     "http {\n  server { }\n}\n",
		"zone de connexions":       "limit_conn_zone $binary_remote_addr zone=a:1m;\n",
		"server sans bloc":         "server;\n",
		"limit_req_zone en bloc":   "limit_req_zone $x {\n}\n",
		"sortie du bloc":           "server {\n}\n}\naccess_log /etc/cron.d/x;\n",
		"accolades inversées":      "server {\n}\n}\nlog_format x y;\nserver {\n",
		// Texte que nginx refuserait ou lirait autrement.
		"bloc non fermé":       "server {\n  root /x;\n",
		"directive sans fin":   in("root /x"),
		"guillemet non fermé":  in(`add_header X "a;`),
		"guillemet collé":      in(`add_header X "a"b;`),
		"octet nul":            in("root /x\x00;"),
		"antislash final":      "server {\n}\n\\",
		"blocs trop imbriqués": strings.Repeat("server { ", 20) + strings.Repeat("} ", 20),
	} {
		if err := checkVhost([]byte(conf), testRules()); !errors.Is(err, ErrRefused) {
			t.Errorf("%s accepté : %v", name, err)
		}
	}
	// Vhost du domaine du panneau : son certificat, pas celui d'un site.
	panel := vhostRules{panelCert: true, siteAccount: func(string) bool { return false }}
	// G-313 : dossier du panneau dans /opt/w3panel ; l'ancien chemin, que citent les vhosts écrits
	// avant le déplacement (lien vers le nouveau), reste accepté.
	for _, dir := range []string{"/opt/w3panel", "/home/wpanel"} {
		if err := checkVhost([]byte(in("ssl_certificate "+dir+"/services/nginx/ssl-certificates/custom-domain.crt;")), panel); err != nil {
			t.Errorf("certificat du domaine du panneau refusé (%s) : %v", dir, err)
		}
	}
	for name, conf := range map[string]string{
		"certificat hors du dossier": in("ssl_certificate /home/wpanel/.ssh/id_rsa;"),
		"remontée":                   in("ssl_certificate /home/wpanel/services/nginx/ssl-certificates/../../../../etc/shadow;"),
		"sous-dossier":               in("ssl_certificate /home/wpanel/services/nginx/ssl-certificates/a/b;"),
		"hors du dossier, nouveau":   in("ssl_certificate /opt/w3panel/.config/rclone/credentials;"),
		"remontée, nouveau":          in("ssl_certificate /opt/w3panel/services/nginx/ssl-certificates/../../../etc/shadow;"),
		"autre dossier de /opt":      in("ssl_certificate /opt/w3panelx/services/nginx/ssl-certificates/a.crt;"),
		"journal d'un site":          in("access_log /var/log/w3panel/nginx/example/access.log;"),
		"pare-feu d'un site":         in("include /etc/nginx/modsecurity/active/www.example.com.conf;"),
	} {
		if err := checkVhost([]byte(conf), panel); !errors.Is(err, ErrRefused) {
			t.Errorf("vhost du panneau, %s accepté : %v", name, err)
		}
	}
}

// L'analyse lexicale suit celle de nginx (ngx_conf_read_token) : mêmes mots, mêmes fins de
// directive. Une différence ferait lire au contrôle autre chose que ce que nginx exécute.
func TestLexNginxMatchesNginx(t *testing.T) {
	type st = []string
	for src, want := range map[string][]st{
		"a b;":                    {{"a", "b"}},
		"a\tb\r\n c ;":            {{"a", "b", "c"}},
		"a{b;}":                   {{"a"}, {"b"}, nil},
		"a { b ; }":               {{"a"}, {"b"}, nil},
		"a b}c;":                  {{"a", "b}c"}},      // « } » ne finit pas un mot
		"a b#c;":                  {{"a", "b#c"}},      // « # » dans un mot
		"a b; # c;\nd;":           {{"a", "b"}, {"d"}}, // commentaire en début de mot
		"a #x\n b;":               {{"a", "b"}},
		`a "b c";`:                {{"a", "b c"}},
		`a 'b;{}# c';`:            {{"a", "b;{}# c"}},
		`a "b\"c" 'd\'e' "f\\g";`: {{"a", `b"c`, "d'e", `f\g`}},
		`a "b\tc\nd\re";`:         {{"a", "b\tc\nd\re"}},
		`a b\ c \;d \{e;`:         {{"a", `b\ c`, `\;d`, `\{e`}}, // antislash gardé hors \" \' \\
		`a \.php$ ~\d+;`:          {{"a", `\.php$`, `~\d+`}},
		`a ${b}c $d{e;`:           {{"a", "${b}c", "$d"}, {"e"}}, // « ${ » n'ouvre pas de bloc, « $d{ » si
		`a "b"{c;}`:               {{"a", "b"}, {"c"}, nil},
		`if ($a ~ "x")  { b; }`:   {{"if", "($a", "~", "x", ")"}, {"b"}, nil},
		"a\n\"b\nc\";":            {{"a", "b\nc"}},
		"":                        nil,
		"  \n# seul\n":            nil,
		`a b"c;`:                  {{"a", `b"c`}}, // guillemet dans un mot : littéral
		`a b\`:                    nil,            // erreur
	} {
		got, err := lexNginx([]byte(src))
		if src == `a b\` {
			if err == nil {
				t.Errorf("%q : erreur attendue", src)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q : %v", src, err)
			continue
		}
		var words []st
		for _, s := range got {
			words = append(words, s.words)
		}
		if len(words) != len(want) {
			t.Errorf("%q : %q, attendu %q", src, words, want)
			continue
		}
		for i := range want {
			if strings.Join(words[i], "\x00") != strings.Join(want[i], "\x00") || got[i].end != (want[i] == nil) {
				t.Errorf("%q : %q, attendu %q", src, words, want)
				break
			}
		}
	}
	// Blocs : « { » rendu par block, « } » par end.
	got, _ := lexNginx([]byte("a { b; }"))
	if len(got) != 3 || !got[0].block || got[1].block || !got[2].end {
		t.Fatalf("blocs : %+v", got)
	}
	for _, bad := range []string{";", "{", "a; }x", `a "b"c;`, `a "b`, `a 'b`, "a b", "a {", `a "b"`, "a\x00;"} {
		if _, err := lexNginx([]byte(bad)); err == nil && bad != "a {" && bad != "a; }x" {
			t.Errorf("%q accepté", bad)
		}
	}
	// Ligne de la directive refusée, pour le message affiché à l'administrateur.
	err := checkVhost([]byte("server {\n  root /x;\n\n  access_log\n    /etc/cron.d/x;\n}\n"), testRules())
	if err == nil || !strings.Contains(err.Error(), "ligne 4") {
		t.Errorf("ligne du refus : %v", err)
	}
}
