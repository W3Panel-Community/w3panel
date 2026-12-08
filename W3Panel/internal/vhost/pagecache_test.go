package vhost

import (
	"os"
	"strings"
	"testing"

	"w3panel/internal/phpfpm"
)

// Cache de pages : directives dans la location du PHP et adresse de purge dans le bloc du port
// 80, seulement quand le cache est actif ; zone nommée d'après le domaine.
func TestPageCachePlaceholders(t *testing.T) {
	b, err := os.ReadFile("../../resources/vhost-templates/wordpress/WordPress")
	if err != nil {
		t.Fatal(err)
	}
	tpl := string(b)
	s := &Site{Type: TypePHP, DomainName: "blog.example.com", RegistrableDomain: "example.com", Subdomain: "blog", User: "blog",
		RootDirectory: "blog.example.com", PHP: &PHPSettings{PoolSocket: phpfpm.SocketPath("blog", "8.3")}}
	off := Render(tpl, s)
	if strings.Contains(off, "fastcgi_cache") || strings.Contains(off, "wpanel-cache-purge") || strings.Contains(off, "{{") {
		t.Errorf("cache coupé : directives rendues\n%s", off)
	}
	s.PageCache = true
	on := Render(tpl, s)
	for _, want := range []string{
		"    fastcgi_cache w3cache_blog_example_com;\n    fastcgi_cache_key \"$scheme$host$request_uri\";\n",
		"    fastcgi_no_cache $wpanel_cache_skip $wpanel_cache_bad_status;\n",
		"    fastcgi_cache_lock on;\n    fastcgi_pass unix:/run/php/w3panel-blog-8.3.sock;\n",
		"  location ~ ^/\\.wpanel-cache-purge(/.*)$ {\n    allow 127.0.0.1;\n    allow ::1;\n    deny all;\n",
		"    if ($http_x_wpanel_purge_token != $wpanel_purge_token) {\n      return 403;\n    }\n    fastcgi_cache_purge w3cache_blog_example_com \"https$host$1\";\n",
	} {
		if !strings.Contains(on, want) {
			t.Errorf("cache actif : %q absent", want)
		}
	}
	// Adresse de purge dans le bloc du port 80 seulement, directives dans le bloc 443 seulement.
	blocks := strings.Split(on, "\nserver {")[1:] // ligne des métadonnées avant le premier bloc
	if len(blocks) != 2 || !strings.Contains(blocks[0], "wpanel-cache-purge") || strings.Contains(blocks[1], "wpanel-cache-purge") || strings.Contains(blocks[0], "fastcgi_cache w3cache") {
		t.Errorf("directives du cache hors de leur bloc :\n%s", on)
	}
}
