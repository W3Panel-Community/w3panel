package vhostguard

import (
	"errors"
	"strings"
	"testing"

	"w3panel/internal/vhost"
)

// tpl : modèle d'un site PHP, de la forme de ceux du panneau (nom écrit en toutes lettres à la
// création, jetons pour le reste).
const tpl = `server {
  listen 80;
  listen [::]:80;
  server_name www.example.test;
  return 301 https://$host$request_uri;
}

server {
  listen 443 ssl;
  listen [::]:443 ssl;
  {{ssl_certificate_key}}
  {{ssl_certificate}}
  server_name www.example.test;
  {{root}}

  {{nginx_access_log}}
  {{nginx_error_log}}

  {{settings}}

  index index.php index.html;

  location / {
    try_files $uri $uri/ /index.php?$args;
  }

  location ~ \.php$ {
    include fastcgi_params;
    fastcgi_intercept_errors on;
    fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
    try_files $uri =404;
    fastcgi_param PHP_VALUE "{{php_settings}}";
    fastcgi_pass unix:{{php_fpm_socket}};
  }
}
`

// demo : site protégé de toutes les façons que {{settings}} connaît.
func demo() *vhost.Site {
	return &vhost.Site{
		Type: vhost.TypePHP, DomainName: "www.example.test", FileKey: "example", RegistrableDomain: "example.test", Subdomain: "www",
		User: "example", RootDirectory: "www.example.test",
		PHP:       &vhost.PHPSettings{PoolSocket: "/run/php/example.sock", MemoryLimit: "256M"},
		BasicAuth: &vhost.BasicAuth{Active: true}, CloudflareOnly: true, BlockedBots: []string{"BadBot"}, BlockedIPs: []string{"203.0.113.9"},
		WAF: true, LoginLimit: &vhost.LoginLimit{Path: "/wp-login.php", Attempts: 5}, MCPSite: 7,
	}
}

func check(old, next string, s *vhost.Site) error {
	return Check(old, next, s.User, func(t string) string { return vhost.Render(t, s) })
}

// in : tpl où la première occurrence de anchor est remplacée par with.
func in(t *testing.T, anchor, with string) string {
	t.Helper()
	if !strings.Contains(tpl, anchor) {
		t.Fatalf("repère %q absent du modèle", anchor)
	}
	return strings.Replace(tpl, anchor, with, 1)
}

const (
	loc    = "  location / {\n    try_files $uri $uri/ /index.php?$args;\n  }\n"
	index  = "  index index.php index.html;\n"
	server = "server {\n  listen 443 ssl;\n"
)

// Ce qu'un jeton peut écrire : tout ce que le guide promet.
func TestAllowedChanges(t *testing.T) {
	for name, next := range map[string]string{
		"inchangé":            tpl,
		"cache du navigateur": in(t, loc, loc+"  location ~* \\.(css|js|png)$ {\n    expires 30d;\n    add_header Cache-Control \"public\";\n    access_log off;\n    log_not_found off;\n  }\n"),
		"redirection":         in(t, loc, loc+"  location = /old {\n    return 301 /new;\n  }\n  location /blog/ {\n    rewrite ^/blog/(.*)$ /news/$1 permanent;\n    rewrite ^/blog/(.*)$ /index.php?p=$1&$args last;\n  }\n"),
		"dossier fermé":       in(t, loc, loc+"  location /private/ {\n    deny all;\n    internal;\n  }\n"),
		"réécritures du site": in(t, loc, "  location / {\n    if (!-e $request_filename) {\n      rewrite ^ /index.php last;\n    }\n    try_files $uri $uri/ /index.php?$args;\n  }\n"),
		"alias dans le site":  in(t, loc, loc+"  location /files/ {\n    alias /home/example/htdocs/www.example.test/storage/;\n    autoindex on;\n  }\n"),
		"en-têtes et tailles": in(t, index, index+"  client_max_body_size 64m;\n  add_header X-Frame-Options SAMEORIGIN always;\n  gzip on;\n  gzip_types text/css application/json;\n  error_page 404 /404.html;\n"),
		"bloc PHP renommé":    in(t, `location ~ \.php$ {`, `location ~ ^/(index|api)\.php$ {`),
		"second bloc PHP":     in(t, loc, loc+"  location = /status.php {\n    include fastcgi_params;\n    fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;\n    fastcgi_read_timeout 600;\n    fastcgi_pass unix:/run/php/example.sock;\n  }\n"),
		"variable du site":    in(t, loc, "  location / {\n    set $skip 1;\n    try_files $uri $uri/ /index.php?$args;\n  }\n"),
		"ligne retirée":       in(t, index, ""),
	} {
		if err := check(tpl, next, demo()); err != nil {
			t.Errorf("%s : refusé : %v", name, err)
		}
	}
}

// Audit du 2 janv. 2027, SEC2-01 : chaque contournement de l'ancien contrôle, et ce qu'un client
// pourrait tenter contre un autre site, contre le serveur ou contre les protections de son site.
func TestRefusedChanges(t *testing.T) {
	other := "/home/other/htdocs/www.other.test"
	for name, c := range map[string]struct{ next, code, word string }{
		// Jetons : le rendu efface « {{ }} », l'ancien contrôle ne le voyait pas.
		"alias coupé par un jeton vide":         {in(t, loc, loc+"  location /x/ {\n    al{{ }}ias "+other+"/;\n  }\n"), CodePlaceholders, "not a placeholder"},
		"root coupé":                            {in(t, loc, loc+"  location /x/ {\n    ro{{ }}ot "+other+";\n  }\n"), CodePlaceholders, "not a placeholder"},
		"fastcgi_pass coupé":                    {in(t, loc, loc+"  location /x/ {\n    fastcgi{{\t}}_pass unix:/run/php/other.sock;\n  }\n"), CodePlaceholders, "not a placeholder"},
		"jeton inconnu":                         {in(t, loc, loc+"  location /x/ {\n    al{{nothing}}ias "+other+"/;\n  }\n"), CodePlaceholders, "must stay unchanged"},
		"jeton retiré":                          {in(t, "  {{settings}}\n", ""), CodePlaceholders, "must stay unchanged"},
		"jeton ajouté":                          {in(t, index, index+"  {{settings}}\n"), CodePlaceholders, "must stay unchanged"},
		"jetons échangés":                       {in(t, "  {{nginx_access_log}}\n  {{nginx_error_log}}\n", "  {{nginx_error_log}}\n  {{nginx_access_log}}\n"), CodePlaceholders, "replaced"},
		"protections dans un bloc jamais servi": {in(t, "  {{settings}}\n", "  location = /never {\n  {{settings}}\n  }\n"), CodePlaceholders, "must stay where they are"},
		"protections dans l'autre bloc server":  {strings.Replace(in(t, "  {{settings}}\n", ""), "  return 301", "  {{settings}}\n  return 301", 1), CodePlaceholders, "must stay unchanged"},
		"socket PHP dans une autre directive":   {in(t, "fastcgi_pass unix:{{php_fpm_socket}};", "proxy_pass http://unix:{{php_fpm_socket}};"), CodePlaceholders, "must stay where they are"},
		"mot réservé":                           {in(t, index, index+"  w3pph_settings;\n"), CodeInvalid, "cannot contain"},
		// Nom et écoute : lignes ordinaires, sans jeton.
		"nom d'un autre site":     {in(t, "  {{root}}", "  server_name www.other.test;\n  {{root}}"), CodeInvalid, "server_name"},
		"nom remplacé":            {strings.Replace(tpl, "  {{ssl_certificate}}\n  server_name www.example.test;", "  {{ssl_certificate}}\n  server_name www.other.test;", 1), CodeInvalid, "server_name"},
		"nom retiré":              {strings.Replace(tpl, "  {{ssl_certificate}}\n  server_name www.example.test;\n", "  {{ssl_certificate}}\n", 1), CodeInvalid, "cannot be removed"},
		"écoute ajoutée":          {in(t, server, server+"  listen 8080;\n"), CodeInvalid, "listen"},
		"écoute sur un socket":    {in(t, server, server+"  listen unix:/run/w3panel/x.sock;\n"), CodeInvalid, "listen"},
		"écoute par défaut":       {in(t, "  listen 443 ssl;", "  listen 443 ssl default_server;"), CodeInvalid, "listen"},
		"nouveau bloc server":     {tpl + "server {\n  listen 443 ssl;\n  server_name www.other.test;\n}\n", CodeInvalid, "outside the server blocks"},
		"bloc server sans écoute": {tpl + "server {\n  index x.html;\n}\n", CodeInvalid, "outside the server blocks"},
		"upstream":                {"upstream lpph_x {\n  server unix:/run/php/other.sock;\n}\n" + tpl, CodeInvalid, "outside the server blocks"},
		"map":                     {"map $uri $x {\n  default 1;\n}\n" + tpl, CodeInvalid, "outside the server blocks"},
		// Autre site, serveur.
		"alias hors du site":     {in(t, loc, loc+"  location /x/ {\n    alias "+other+"/;\n  }\n"), CodeInvalid, "must stay inside /home/example/htdocs"},
		"alias qui remonte":      {in(t, loc, loc+"  location /x/ {\n    alias /home/example/htdocs/../../other/htdocs/;\n  }\n"), CodeInvalid, "must stay inside"},
		"alias à variable":       {in(t, loc, loc+"  location ~ ^/x/(.*)$ {\n    alias /home/example/htdocs/$1;\n  }\n"), CodeInvalid, "must stay inside"},
		"root du système":        {in(t, loc, loc+"  location /x/ {\n    root /etc;\n  }\n"), CodeInvalid, "must stay inside"},
		"dossier voisin":         {in(t, loc, loc+"  location /x/ {\n    root /home/example/htdocs2;\n  }\n"), CodeInvalid, "must stay inside"},
		"PHP d'un autre site":    {in(t, loc, loc+"  location /x/ {\n    fastcgi_pass unix:/run/php/other.sock;\n  }\n"), CodeInvalid, "already sends them"},
		"proxy vers un socket":   {in(t, loc, loc+"  location /x/ {\n    proxy_pass http://unix:/run/w3panel/site-mcp.sock;\n  }\n"), CodeInvalid, "already sends them"},
		"proxy local":            {in(t, loc, loc+"  location /x/ {\n    proxy_pass http://127.0.0.1:3000;\n  }\n"), CodeInvalid, "already sends them"},
		"proxy des métadonnées":  {in(t, loc, loc+"  location /x/ {\n    proxy_pass http://169.254.169.254/;\n  }\n"), CodeInvalid, "already sends them"},
		"try_files à paramètre":  {in(t, loc, loc+"  location /x/ {\n    try_files /$arg_f =404;\n  }\n"), CodeInvalid, "try_files"},
		"try_files qui remonte":  {in(t, loc, loc+"  location /x/ {\n    try_files /../../other/htdocs/wp-config.php =404;\n  }\n"), CodeInvalid, "try_files"},
		"repli qui remonte":      {in(t, loc, loc+"  location /x/ {\n    try_files $uri /../$arg_f;\n  }\n"), CodeInvalid, "try_files"},
		"rewrite à paramètre":    {in(t, loc, loc+"  location /x/ {\n    rewrite ^ /$arg_f break;\n  }\n"), CodeInvalid, "internal rewrite"},
		"rewrite qui remonte":    {in(t, loc, loc+"  location /x/ {\n    rewrite ^ /../../other/htdocs/x break;\n  }\n"), CodeInvalid, "internal rewrite"},
		"rewrite brut":           {in(t, loc, loc+"  location /x/ {\n    rewrite ^ $request_uri break;\n  }\n"), CodeInvalid, "internal rewrite"},
		"page d'erreur variable": {in(t, loc, loc+"  location /x/ {\n    error_page 404 /$arg_f;\n  }\n"), CodeInvalid, "variable"},
		"index variable":         {in(t, index, "  index /$arg_f;\n"), CodeInvalid, "variable"},
		"fichier d'un autre":     {in(t, loc, loc+"  location /x/ {\n    if (-f "+other+"/wp-config.php) {\n      return 204;\n    }\n  }\n"), CodeInvalid, "$request_filename"},
		"inclusion":              {in(t, loc, loc+"  location /x/ {\n    include /etc/nginx/sites-enabled/other.conf;\n  }\n"), CodeInvalid, "can be included"},
		"journal ailleurs":       {in(t, loc, loc+"  location /x/ {\n    access_log /var/log/w3panel/nginx/other/access.log;\n  }\n"), CodeInvalid, "access_log"},
		"état du serveur":        {in(t, loc, loc+"  location /x/ {\n    stub_status;\n  }\n"), CodeInvalid, "not in the list"},
		"certificat":             {in(t, index, index+"  ssl_certificate /etc/nginx/ssl-certificates/other.crt;\n"), CodeInvalid, "not in the list"},
		"écriture par nginx":     {in(t, loc, loc+"  location /x/ {\n    proxy_store /home/example/htdocs/x;\n  }\n"), CodeInvalid, "not in the list"},
		"réglage PHP":            {in(t, loc, loc+"  location = /x.php {\n    fastcgi_param PHP_VALUE \"open_basedir=/\";\n    fastcgi_pass unix:/run/php/example.sock;\n  }\n"), CodeInvalid, "PHP settings"},
		"réglage PHP d'office":   {in(t, loc, loc+"  location = /x.php {\n    fastcgi_param php_admin_value \"open_basedir=/\";\n  }\n"), CodeInvalid, "PHP settings"},
		"accolade en trop":       {tpl + "}\n", CodeInvalid, "cannot be read"},
		"directive sans fin":     {in(t, index, "  index index.php\n"), CodeInvalid, ""},
		// Protections du site.
		"mot de passe levé":         {in(t, loc, "  location / {\n    auth_basic off;\n    try_files $uri $uri/ /index.php?$args;\n  }\n"), CodeInvalid, "not in the list"},
		"mot de passe remplacé":     {in(t, loc, loc+"  location /x/ {\n    auth_basic_user_file /home/example/htdocs/.htpasswd;\n  }\n"), CodeInvalid, "not in the list"},
		"adresses rouvertes":        {in(t, loc, loc+"  location /x/ {\n    allow all;\n  }\n"), CodeInvalid, "not in the list"},
		"satisfy":                   {in(t, loc, loc+"  location /x/ {\n    satisfy any;\n  }\n"), CodeInvalid, "not in the list"},
		"adresse du visiteur":       {in(t, index, index+"  set_real_ip_from 0.0.0.0/0;\n  real_ip_header X-Forwarded-For;\n"), CodeInvalid, "not in the list"},
		"pare-feu coupé":            {in(t, loc, loc+"  location /x/ {\n    modsecurity off;\n  }\n"), CodeInvalid, "not in the list"},
		"limite de connexion":       {in(t, loc, loc+"  location = /wp-login.php {\n    limit_req zone=other;\n  }\n"), CodeInvalid, "not in the list"},
		"retour avant les règles":   {in(t, server, server+"  return 200 ok;\n"), CodeInvalid, "before the protections"},
		"break avant les règles":    {in(t, server, server+"  break;\n"), CodeInvalid, "before the protections"},
		"if au niveau du serveur":   {in(t, index, index+"  if ($host = x) {\n    return 200;\n  }\n"), CodeInvalid, "before the protections"},
		"rewrite au niveau serveur": {in(t, server, server+"  rewrite ^ /x break;\n"), CodeInvalid, "before the protections"},
		"variable du panneau":       {in(t, loc, "  location / {\n    set $wpanel_login_key \"\";\n    try_files $uri $uri/ /index.php?$args;\n  }\n"), CodeInvalid, "used by the panel"},
		"variable Cloudflare":       {in(t, loc, "  location / {\n    set $wpanel_cloudflare 1;\n    try_files $uri $uri/ /index.php?$args;\n  }\n"), CodeInvalid, "used by the panel"},
		"bloc types":                {in(t, loc, loc+"  location /x/ {\n    types {\n      text/html php;\n    }\n  }\n"), CodeInvalid, ""},
		"limit_except":              {in(t, loc, loc+"  location /x/ {\n    limit_except GET {\n      allow all;\n    }\n  }\n"), CodeInvalid, "not in the list"},
	} {
		err := check(tpl, c.next, demo())
		var ref *Refusal
		if !errors.As(err, &ref) {
			t.Errorf("%s : accepté (%v)", name, err)
			continue
		}
		if ref.Code != c.code || !strings.Contains(ref.Message, c.word) {
			t.Errorf("%s : %s %q, attendu %s avec %q", name, ref.Code, ref.Message, c.code, c.word)
		}
	}
}

// Ce que {{settings}} écrit pour le site ne se reprend pas ailleurs : « auth_basic off » du bloc
// /mcp, « allow all » de la page de suspension.
func TestSettingsDirectivesNotReusable(t *testing.T) {
	s := demo()
	s.Suspended = true
	rendered := vhost.Render(tpl, s)
	for _, d := range []string{"auth_basic off;", "allow all;", "satisfy all;", "alias " + vhost.SuspendedPage + ";", "proxy_pass http://unix:"} {
		if !strings.Contains(rendered, d) {
			t.Fatalf("le vhost rendu ne contient pas %q : l'essai ne prouve rien", d)
		}
	}
	for _, d := range []string{"auth_basic off;", "allow all;", "satisfy all;", "alias " + vhost.SuspendedPage + ";"} {
		if err := check(tpl, in(t, loc, "  location / {\n    "+d+"\n    try_files $uri $uri/ /index.php?$args;\n  }\n"), s); err == nil {
			t.Errorf("%q repris dans un autre bloc : accepté", d)
		}
	}
	mcp := rendered[strings.Index(rendered, "proxy_pass http://unix:"):]
	mcp = mcp[:strings.Index(mcp, ";")+1]
	if err := check(tpl, in(t, loc, loc+"  location /x/ {\n    "+mcp+"\n  }\n"), s); err == nil {
		t.Errorf("%q repris dans un autre bloc : accepté", mcp)
	}
}

// Application Node.js : la cible du modèle se reprend, avec au plus un chemin en plus.
func TestProxyTargetReuse(t *testing.T) {
	const node = "server {\n  listen 443 ssl;\n  server_name app.example.test;\n  {{root}}\n  {{settings}}\n  location / {\n    proxy_pass http://127.0.0.1:{{app_port}}/;\n  }\n}\n"
	s := &vhost.Site{Type: vhost.TypeNodejs, DomainName: "app.example.test", FileKey: "app", RegistrableDomain: "example.test", Subdomain: "app", User: "app", RootDirectory: "app.example.test", AppPort: 3000}
	add := func(block string) string {
		return strings.Replace(node, "  location / {", block+"  location / {", 1)
	}
	for block, ok := range map[string]bool{
		"  location /api/ {\n    proxy_pass http://127.0.0.1:3000/;\n    proxy_set_header Host $host;\n    proxy_read_timeout 120s;\n  }\n": true,
		"  location /api/ {\n    proxy_pass http://127.0.0.1:3000/v2/;\n  }\n":                                                              true,
		"  location /api/ {\n    proxy_pass http://127.0.0.1:3001/;\n  }\n":                                                                 false,
		"  location /api/ {\n    proxy_pass http://127.0.0.1:30000/;\n  }\n":                                                                false,
		"  location /api/ {\n    proxy_pass http://127.0.0.1:3000/$arg_u;\n  }\n":                                                           false,
		"  location /api/ {\n    proxy_pass http://127.0.0.1:3000@evil.test/;\n  }\n":                                                       false,
		"  location /api/ {\n    proxy_pass https://127.0.0.1:3000/;\n  }\n":                                                                false,
	} {
		if err := check(node, add(block), s); (err == nil) != ok {
			t.Errorf("%q : %v, attendu permis=%v", block, err, ok)
		}
	}
}

// Un vhost que l'administrateur a écrit librement dans le panneau garde ses lignes : seules les
// lignes nouvelles sont jugées.
func TestAdminLinesKept(t *testing.T) {
	admin := in(t, loc, loc+"  location /legacy/ {\n    alias /srv/legacy/;\n    proxy_pass http://127.0.0.1:9000;\n  }\n")
	next := strings.Replace(admin, index, index+"  client_max_body_size 32m;\n", 1)
	if err := check(admin, next, demo()); err != nil {
		t.Errorf("ligne ajoutée à côté de celles de l'administrateur : %v", err)
	}
	// Mais elles ne se déplacent pas vers un autre bloc.
	moved := strings.Replace(admin, "  location /legacy/ {\n    alias /srv/legacy/;", "  location /other/ {\n    alias /srv/legacy/;", 1)
	if err := check(admin, moved, demo()); err == nil {
		t.Error("alias de l'administrateur hors du site déplacé : accepté")
	}
}
