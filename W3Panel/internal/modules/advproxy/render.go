package advproxy

import (
	"fmt"
	"strings"
)

// Rendu du vhost (todo_advanced-proxy.md, §8.4) : fonction pure, du document vers la partie du
// modèle de vhost qui revient au module. Même document, même texte, à l'octet près (vecteurs de
// testdata). Le texte garde les jetons du cœur : noms du site, certificat, journaux, réglages de
// la protection. Le cœur continue donc à gérer les domaines, les certificats, la suspension et le
// pare-feu applicatif sans connaître le module.
//
// Rien de ce qui est écrit ici ne vient tel quel d'une saisie : adresses, ports et chemins sont
// passés par Validate, le reste est pris dans des listes fermées.

// vhostHead : blocs server du site jusqu'aux règles. Mêmes directives, dans le même ordre, que le
// modèle d'un reverse proxy simple (resources/vhost-templates/reverseproxy/ReverseProxy), au
// format du journal d'accès près : un reverse proxy converti sert donc la même chose
// (TestConvertedVhostIsEquivalent).
const vhostHead = `server {
  listen 80;
  listen [::]:80;
  {{server_name}}
  {{root}}

  # ACME HTTP-01 challenge (Let's Encrypt), served over HTTP without authentication.
  location ^~ /.well-known/acme-challenge/ {
    allow all;
    auth_basic off;
    default_type text/plain;
    try_files $uri =404;
  }

  location / {
    return 301 https://$host$request_uri;
  }
}

server {
  listen 443 ssl http2;
  listen [::]:443 ssl http2;
  {{ssl_certificate_key}}
  {{ssl_certificate}}
  {{server_name}}
  {{root}}
  {{proxy_access_log}}
  {{nginx_error_log}}

{{settings}}

  # Security headers of the site. An add_header in a location cancels them: a location that adds
  # a header repeats them.
  add_header X-Content-Type-Options "nosniff" always;
  add_header Referrer-Policy "strict-origin-when-cross-origin" always;
  add_header X-Frame-Options "SAMEORIGIN" always;

  client_max_body_size 512M;

  location ~ /\.(?!well-known/) {
    deny all;
  }
`

// presetTimeout : délai d'envoi et de réponse d'un préréglage, en secondes (décision D5).
var presetTimeout = map[string]int{PresetHTTP: 60, PresetWebSocket: 3600}

// Render rend la partie du vhost d'un document contrôlé. Un document que Validate refuse n'est
// pas rendu : l'erreur est celle de Validate.
func Render(c *Config) (string, error) {
	if err := c.Validate(nil); err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString(vhostHead)
	for i := range c.Rules {
		r := &c.Rules[i]
		g := c.Group(r.Group)
		b.WriteString("\n")
		fmt.Fprintf(&b, "  # Rule %s: group %s.\n", r.Path, g.ID)
		fmt.Fprintf(&b, "  location %s {\n", r.Path)
		writeProxyPass(&b, r, g)
		b.WriteString(`    proxy_http_version 1.1;
    proxy_ssl_server_name on;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-Host $host;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $wpanel_connection;
    proxy_connect_timeout 60s;
`)
		t := presetTimeout[r.Preset]
		fmt.Fprintf(&b, "    proxy_send_timeout %ds;\n    proxy_read_timeout %ds;\n", t, t)
		b.WriteString(`    proxy_buffer_size 128k;
    proxy_buffers 4 256k;
    proxy_busy_buffers_size 256k;
  }
`)
	}
	b.WriteString("}\n")
	return b.String(), nil
}

// writeProxyPass écrit la cible d'une règle vers un groupe d'un seul backend.
//
// Adresse IP : forme statique. Sans chemin, nginx passe le chemin du visiteur tel quel ; avec un
// chemin, il remplace le préfixe de la location par ce chemin.
//
// Nom d'hôte : résolu à chaque requête par les serveurs de {{proxy_resolver}}, jamais au
// chargement de nginx, où un nom introuvable bloquerait tous les sites du serveur (G-218). La
// cible porte alors elle-même le chemin : celui de remplacement, sans « / » final, suivi de
// l'adresse demandée. Cette forme ne vaut que pour la règle du chemin /.
func writeProxyPass(b *strings.Builder, r *Rule, g *Group) {
	be := g.Backends[0]
	target := be.URL(g.Scheme)
	if !be.IsName() {
		if r.Rewrite.Mode == RewriteReplace {
			target += r.Rewrite.To
		}
		fmt.Fprintf(b, "    proxy_pass %s;\n", target)
		return
	}
	if r.Rewrite.Mode == RewriteReplace {
		target += strings.TrimRight(r.Rewrite.To, "/")
	}
	fmt.Fprintf(b, "    {{proxy_resolver}}\n    proxy_pass %s$request_uri;\n", target)
}
