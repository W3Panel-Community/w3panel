package vhostguard

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"w3panel/internal/vhost"
)

// Contournements trouvés par une relecture faite pour en chercher (G-506, 2 janv. 2027), essayés
// sur le vrai modèle WordPress du paquet, tel qu'un site l'enregistre à sa création.

func wpSite() *vhost.Site {
	s := demo()
	s.PageCache = true
	return s
}

func packaged(t *testing.T, file string, s *vhost.Site) string {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	return vhost.RenderNames(string(b), s)
}

func rep(t *testing.T, tpl, anchor, with string) string {
	t.Helper()
	if !strings.Contains(tpl, anchor) {
		t.Fatalf("repère %q absent", anchor)
	}
	return strings.Replace(tpl, anchor, with, 1)
}

const (
	wpFile  = "../../resources/vhost-templates/wordpress/WordPress"
	wp80    = "  location / {\n    return 301 https://$host$request_uri;\n  }\n"
	wpMulti = "  if (!-e $request_filename) {\n    rewrite /wp-admin$ https://$host$uri/ permanent;\n    rewrite ^(/[^/]+)?(/wp-.*) $2 last;\n    rewrite ^(/[^/]+)?(/.*\\.php) $2 last;\n  }\n"
	php     = "    include fastcgi_params;\n    fastcgi_param SCRIPT_FILENAME /home/example/htdocs/www.example.test/index.php;\n    fastcgi_pass unix:/run/php/example.sock;\n"
)

func TestReviewBypasses(t *testing.T) {
	s := wpSite()
	old := packaged(t, wpFile, s)
	after := func(lines string) string { return rep(t, old, loc, loc+lines) }
	top := func(lines string) string { return rep(t, old, index, index+lines) }
	for name, c := range map[string]struct{ next, word string }{
		// Captures : « .. » pris au milieu d'un segment, ou dans $arg_f par un « if ».
		"try_files, .. capturé":        {after("  location ~ \"^/x/a(\\.\\.)b/(.*)$\" {\n    try_files /$1/$1/$1/$2 =404;\n  }\n"), "only once"},
		"try_files, point capturé":     {after("  location ~ \"^/z/a(\\.)b/(.*)$\" {\n    try_files /.$1/.$1/.$1/$2 =404;\n  }\n"), "only once"},
		"try_files, capture d'un if":   {after("  location /x/ {\n    if ($arg_f !~ \"^(.+)$\") {\n      return 404;\n    }\n    try_files /$1 =404;\n  }\n"), "only once"},
		"try_files, dernière adresse":  {after("  location /x/ {\n    try_files /none /$1;\n  }\n"), "only once"},
		"rewrite, .. capturé":          {after("  location /y/ {\n    rewrite \"^/y/a(\\.\\.)b/(.*)$\" /$1/$1/$1/$2 break;\n  }\n"), "only once"},
		"rewrite, capture ordinaire":   {after("  location /y/ {\n    rewrite ^/y/(.*)$ /files/$1 last;\n  }\n"), "only once"},
		"rewrite, capture à accolades": {after("  location /y/ {\n    rewrite ^/y/(.*)$ /files/${1} last;\n  }\n"), ""},
		// Points et $uri : rewrite garde l'adresse telle qu'écrite, « /. » compris (seconde relecture).
		"point puis try_files":       {after("  location /x/ {\n    rewrite ^ /. break;\n    try_files $uri =404;\n  }\n"), "segment made of dots"},
		"$uri répété":                {after("  location /x/ {\n    try_files $uri.$uri.$uri./etc/passwd =404;\n  }\n"), "only once"},
		"$uri répété, rewrite":       {after("  location /x/ {\n    rewrite ^ $uri$uri/etc/passwd break;\n  }\n"), "only once"},
		"adresse réduite à un point": {after("  location /x/ {\n    rewrite ^ .;\n  }\n"), "segment made of dots"},
		"point après $uri":           {after("  location /x/ {\n    rewrite ^ $uri.;\n  }\n"), "segment made of dots"},
		"error_page sur un point":    {top("  error_page 404 /.;\n"), "segment made of dots"},
		"index sur un point":         {top("  index .;\n"), "segment made of dots"},
		"dernière adresse":           {after("  location /x/ {\n    try_files /none $uri.$uri./x;\n  }\n"), "only once"},
		"autre variable":             {after("  location /x/ {\n    set $uria $arg_f;\n    try_files /$uria $uria =404;\n  }\n"), "only once"},
		"chemin codé":                {after("  location /x/ {\n    rewrite ^ /%2e%2e/x break;\n  }\n"), "segment made of dots"},
		// Location que le panneau écrit : la suspension serait refusée par nginx.
		"page de suspension prise":   {after("  location = /__w3panel_suspended.html {\n    return 404;\n  }\n"), "used by the panel"},
		"page de suspension, collée": {after("  location \"=/__w3panel_suspended.html\" {\n    return 404;\n  }\n"), "used by the panel"},
		"adresse MCP prise":          {after("  location = \"/mcp\" {\n    return 404;\n  }\n"), "used by the panel"},
		// Captures nommées : variables de tout le serveur.
		"capture nommée, location": {after("  location ~ ^/never-(?<wpanel_cloudflare>x)$ {\n    return 404;\n  }\n"), "cannot name its captures"},
		"capture nommée, (?P<":     {after("  location ~ ^/never-(?P<wpanel_cloudflare>x)$ {\n    return 404;\n  }\n"), "cannot name its captures"},
		"capture nommée, (?'":      {after("  location ~ \"^/never-(?'wpanel_cloudflare'x)$\" {\n    return 404;\n  }\n"), "cannot name its captures"},
		"capture nommée, if":       {after("  location /x/ {\n    if ($uri ~ \"^/never-(?<wpanel_cache_skip>x)$\") {\n      return 404;\n    }\n  }\n"), "cannot name its captures"},
		"capture nommée, rewrite":  {after("  location /x/ {\n    rewrite \"^/never-(?<args>x)$\" /index.php last;\n  }\n"), "cannot name its captures"},
		// Port 80 : aucune protection n'y est écrite.
		"site servi en port 80":    {rep(t, old, wp80, "  location / {\n    try_files $uri $uri/ /index.php?$args;\n  }\n  location ~ \\.php$ {\n"+php+"  }\n"), "port 80"},
		"redirection 80 retirée":   {rep(t, old, wp80, ""), "port 80"},
		"ligne ajoutée au port 80": {rep(t, old, wp80, "  autoindex on;\n"+wp80), "port 80"},
		// Suspension : trouvée par le texte « server { ».
		"server entre guillemets": {strings.ReplaceAll(old, "server {\n", "\"server\" {\n"), "Each server block must open"},
		"server et commentaire":   {strings.ReplaceAll(old, "server {\n", "server # x\n{\n"), "Each server block must open"},
		"server à la suite":       {rep(t, old, "}\n\nserver {\n  listen 443", "} server {\n  listen 443"), "Each server block must open"},
		"location nommée server":  {after("  location\nserver {\n      return 404;\n    }\n"), "Each server block must open"},
		"location ~ server":       {after("  location ~\n  server {\n      return 404;\n    }\n"), "Each server block must open"},
		"server dans un texte":    {after("  location /x/ {\n    return 200 \"\nserver {\n\";\n  }\n"), "Each server block must open"},
		"alias de htdocs même":    {after("  location /f {\n    alias /home/example/htdocs/;\n  }\n"), "must stay inside"},
		"server en commentaire":   {rep(t, old, "server {\n  listen 443 ssl http2;\n", "\"server\" {\n  listen 443 ssl http2;\n# x\nserver_tokens off;\n"), "Each server block must open"},
		// Refus 403 repris par une location nommée.
		"error_page 403 nommée":     {top("  error_page 403 = @lift;\n  location @lift {\n" + php + "  }\n"), "only the code 404"},
		"error_page 404 403 nommée": {top("  error_page 404 403 =200 @lift;\n  location @lift {\n" + php + "  }\n"), "only the code 404"},
		// Ordre : « rewrite … last » avant les robots et les adresses bloqués.
		"réécritures remontées": {rep(t, rep(t, old, wpMulti, ""), "{{settings}}\n", wpMulti+"{{settings}}\n"), "run in order"},
		// Ressources et journaux communs.
		"mémoire sans limite":     {top("  client_body_buffer_size 4g;\n"), "its size"},
		"tampons sans limite":     {after("  location /x/ {\n    fastcgi_buffers 4096 64m;\n  }\n"), "its size"},
		"envoi sans limite":       {top("  client_max_body_size 0;\n"), "its size"},
		"journal coupé partout":   {top("  access_log off;\n"), "inside a location"},
		"tampon du proxy partout": {top("  proxy_buffer_size 16;\n"), "inside a location"},
	} {
		err := check(old, c.next, s)
		if err == nil || !strings.Contains(err.Error(), c.word) {
			t.Errorf("%s : %v, attendu un refus avec %q", name, err, c.word)
		}
	}

	// Les mêmes règles valent quand aucune protection n'est active : elle peut l'être demain.
	bare := wpSite()
	bare.BasicAuth, bare.CloudflareOnly, bare.BlockedBots, bare.BlockedIPs, bare.WAF, bare.LoginLimit, bare.MCPSite = nil, false, nil, nil, false, nil, 0
	for name, next := range map[string]string{
		"réécritures remontées": rep(t, rep(t, old, wpMulti, ""), "{{settings}}\n", wpMulti+"{{settings}}\n"),
		"redirection retirée":   rep(t, old, wp80, ""),
	} {
		if err := check(old, next, bare); err == nil {
			t.Errorf("%s, site sans protection : accepté", name)
		}
	}
}

// Changements ordinaires, sur le vrai modèle WordPress.
func TestOrdinaryChanges(t *testing.T) {
	s := wpSite()
	old := packaged(t, wpFile, s)
	for name, next := range map[string]string{
		"redirection":          rep(t, old, loc, loc+"  location = /old {\n    return 301 /new;\n  }\n"),
		"redirection capturée": rep(t, old, loc, loc+"  location /blog/ {\n    rewrite ^/blog/(?:a|b)/(.*)$ /news/$1 permanent;\n  }\n"),
		"contrôleur d'entrée":  rep(t, old, loc, loc+"  location /api/ {\n    rewrite ^/api/(.*)$ /index.php?path=$1 last;\n  }\n"),
		"en-tête":              rep(t, old, index, index+"  add_header X-Test 1 always;\n"),
		"adresse refusée":      rep(t, old, index, index+"  deny 198.51.100.4;\n"),
		"page 404 nommée":      rep(t, old, index, index+"  error_page 404 = @app;\n  location @app {\n"+php+"  }\n"),
		"page 403":             rep(t, old, index, index+"  error_page 403 /403.html;\n"),
		"fichier .html":        rep(t, old, loc, loc+"  location /docs/ {\n    try_files $uri $uri.html $uri/index.html /docs$uri @app;\n  }\n  location @app {\n"+php+"  }\n"),
		"fichier caché":        rep(t, old, loc, loc+"  location = /v {\n    try_files /.well-known/v.json =404;\n  }\n"),
		"page 500":             rep(t, old, index, index+"  error_page 500 502 504 =500 /50x.html;\n  index index.php home.html;\n"),
		"regard arrière":       rep(t, old, loc, loc+"  location ~ (?<!x)\\.txt$ {\n    expires 7d;\n  }\n"),
		"tailles":              rep(t, old, loc, loc+"  location /up/ {\n    client_max_body_size 1g;\n    client_body_buffer_size 256k;\n    try_files $uri /index.php?$args;\n  }\n"),
		"réécritures retirées": rep(t, old, wpMulti, ""),
	} {
		if err := check(old, next, s); err != nil {
			t.Errorf("%s : refusé : %v", name, err)
		}
	}
}

// Chaque modèle livré passe son propre contrôle, et l'ajout d'une redirection : ni l'ordre ni
// l'ouverture des blocs ne bloquent un site ordinaire.
func TestPackagedTemplates(t *testing.T) {
	files, _ := filepath.Glob("../../resources/vhost-templates/*/*")
	if len(files) < 10 {
		t.Fatalf("%d modèles trouvés", len(files))
	}
	for _, f := range files {
		s := wpSite()
		s.AppPort, s.ReverseProxyURL = 3000, "http://127.0.0.1:8000"
		old := packaged(t, f, s)
		i := strings.Index(old, "{{settings}}")
		if i < 0 {
			t.Errorf("%s : sans {{settings}}", f)
			continue
		}
		i += len("{{settings}}\n")
		next := old[:i] + "  location = /g506-old {\n    return 301 /new;\n  }\n" + old[i:]
		if err := check(old, next, s); err != nil {
			t.Errorf("%s : %v", filepath.Base(f), err)
		}
	}
}

// Aucune suite de chemins acceptés ne sort de la racine. rewrite garde l'adresse telle qu'il
// l'écrit et $uri la relit : chaque chemin accepté est appliqué à toutes les adresses déjà
// obtenues, trois fois de suite. « /. » et « /a/. » : adresses que X-Accel-Redirect peut donner.
func TestPathsNeverLeave(t *testing.T) {
	tokens := []string{"/", ".", "a", "-", "$uri", "${document_uri}"}
	var accepted []string
	var build func(p string, n int)
	build = func(p string, n int) {
		if safePath(p) {
			accepted = append(accepted, p)
		}
		if n > 0 {
			for _, tk := range tokens {
				build(p+tk, n-1)
			}
		}
	}
	build("", 5)
	if len(accepted) < 100 || !slices.Contains(accepted, "$uri.a") || !slices.Contains(accepted, "/a$uri/") {
		t.Fatalf("%d chemins acceptés : l'essai ne prouve rien", len(accepted))
	}
	seen := map[string]bool{"/": true, "/a": true, "/a/": true, "/a.": true, "/.a/a": true, "/.": true, "/a/.": true, "/a/./": true}
	todo := slices.Collect(maps.Keys(seen))
	for round := 0; round < 3; round++ {
		var made []string
		for _, uri := range todo {
			for _, p := range accepted {
				m := strings.ReplaceAll(strings.ReplaceAll(p, "$uri", uri), "${document_uri}", uri)
				if !strings.HasPrefix(m, "/") || slices.Contains(strings.Split(m, "/"), "..") {
					t.Fatalf("adresse obtenue : %q, par %q sur %q", m, p, uri)
				}
				if len(m) <= 7 && !seen[m] {
					seen[m] = true
					made = append(made, m)
				}
			}
		}
		todo = made
	}
	t.Logf("%d chemins, %d adresses", len(accepted), len(seen))
}
