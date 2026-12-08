package panel

import (
	"errors"
	"testing"

	"w3panel/internal/module"
)

// G-425 : balises {{…}} du vhost modifié par un module : mêmes noms, même nombre, même ordre.
func TestModuleVhostPlaceholders(t *testing.T) {
	old := "server {\n  {{settings}}\n  root {{document_root}};\n}\n"
	for next, ok := range map[string]bool{
		"server {\n  {{settings}}\n  root {{document_root}};\n  add_header X-A b;\n}\n": true,
		"server {\n  root {{document_root}};\n}\n":                                      false,
		"server {\n  root {{document_root}};\n  {{settings}}\n}\n":                      false,
		"server {\n  {{settings}}\n  root {{document_root}};\n  {{settings}}\n}\n":      false,
		"server {\n  {{setting}}\n  root {{document_root}};\n}\n":                       false,
	} {
		err := samePlaceholders(old, next)
		var ae *module.ActionError
		if (err == nil) != ok || (err != nil && (!errors.As(err, &ae) || ae.Code != module.ActionPlaceholders)) {
			t.Errorf("%q : %v", next, err)
		}
	}
}

// G-425 : directives nouvelles d'un vhost modifié par un module : rien hors du site. Les
// directives déjà présentes (mêmes arguments) restent permises.
func TestCheckModuleVhost(t *testing.T) {
	old := "server {\n  {{settings}}\n  root {{document_root}};\n  location ~ \\.php$ { fastcgi_pass unix:{{php_fpm_socket}}; }\n  location /legacy { proxy_pass http://127.0.0.1:3000; }\n}\n"
	base := "server {\n  {{settings}}\n  root {{document_root}};\n  location ~ \\.php$ { fastcgi_pass unix:{{php_fpm_socket}}; }\n  location /legacy { proxy_pass http://127.0.0.1:3000; }\n"
	for extra, ok := range map[string]bool{
		"": true,
		"  location /a { root /home/example/htdocs/a; }\n":                true,
		"  location /a { alias {{document_root}}/a/; }\n":                 true, // part d'une balise du site (balise ajoutée : refusée par samePlaceholders)
		"  location /a { alias /home/example/htdocs/../.ssh/; }\n":        false,
		"  location /a { alias /home/example/.ssh/; }\n":                  false,
		"  location /a { alias /home/other/htdocs/; }\n":                  false,
		"  location /a { alias /etc/; }\n":                                false,
		"  location ~ /a(.*) { alias /home/example/htdocs$1; }\n":         false,
		"  location /a { root a; }\n":                                     false,
		"  auth_basic_user_file /home/example/.htpasswd;\n":               true,
		"  auth_basic_user_file /home/other/.htpasswd;\n":                 false,
		"  access_log /var/log/w3panel/nginx/example/x.log;\n":            true,
		"  access_log /var/log/w3panel/nginx/other/x.log;\n":              false,
		"  error_log off;\n":                                              true,
		"  location /b { proxy_pass http://127.0.0.1:3000; }\n":           true, // cible déjà présente
		"  location /b { proxy_pass http://127.0.0.1:6379; }\n":           false,
		"  location ~ \\.phtml$ { fastcgi_pass unix:/run/php/x.sock; }\n": false,
		"  location /c { uwsgi_pass 127.0.0.1:9000; }\n":                  false,
		"  listen unix:/tmp/x.sock;\n":                                    false,
		"  add_header X-Frame-Options DENY;\n":                            true,
	} {
		next := base + extra + "}\n"
		err := checkModuleVhost(old, next, "example")
		if (err == nil) != ok {
			t.Errorf("%q : %v", extra, err)
		}
	}
}
