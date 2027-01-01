package advproxy

import (
	"fmt"
	"regexp"
	"sort"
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

// presetTimeout : délai d'envoi et de réponse d'un préréglage, en secondes (décision D5). Le flux
// d'une règle SSE ou gRPC dure comme une connexion WebSocket.
var presetTimeout = map[string]int{PresetHTTP: 60, PresetWebSocket: 3600, PresetSSE: 3600, PresetGRPC: 3600}

// securityHeaders : en-têtes de sécurité du site (vhostHead). Une location qui ajoute un en-tête
// de réponse les répète, sauf ceux que la règle fixe elle-même.
var securityHeaders = [][2]string{
	{"X-Content-Type-Options", "nosniff"},
	{"Referrer-Policy", "strict-origin-when-cross-origin"},
	{"X-Frame-Options", "SAMEORIGIN"},
}

// backendVar : variable de nginx qui porte l'adresse d'un backend désigné par un nom. Une
// adresse écrite dans une variable n'est résolue qu'à la requête. La même variable sert à tous
// les sites : elle est fixée dans la location qui s'en sert.
const backendVar = "$advproxy_backend"

// Détection passive des pannes, par nginx, sur les requêtes réelles (§5.2) : après maxFails
// échecs en failTimeout secondes, le backend est écarté failTimeout secondes, puis réessayé.
// Valeurs fixes, expliquées dans la page.
const (
	maxFails    = 3
	failTimeout = 30
	// upstreamZone : mémoire partagée d'un groupe, où nginx compte les échecs et les connexions
	// pour tous ses processus. 64 Ko tiennent 40 backends aux adresses les plus longues (essayé
	// sur nginx 1.28) ; un groupe en a 20 au plus.
	upstreamZone = "128k"
	// nextUpstream : cas où la requête repart vers un autre backend, une fois (tries : deux
	// essais en tout). nginx ne rejoue pas une requête qui modifie des données (POST, LOCK,
	// PATCH) une fois qu'elle est partie vers un backend.
	nextUpstream      = "error timeout http_502 http_503 http_504"
	nextUpstreamTries = 2
)

// UpstreamName : nom du bloc « upstream » d'un groupe du site, unique sur le serveur. C'est aussi
// ce que nginx écrit au journal d'accès à la place d'une adresse quand aucun backend du groupe
// n'est disponible.
func UpstreamName(site int64, group string) string {
	return fmt.Sprintf("advproxy_%d_%s", site, group)
}

// writeUpstreams écrit, au niveau du fichier, le bloc « upstream » de chaque groupe réparti
// (Group.Balanced) cité par une règle, dans l'ordre du document.
func writeUpstreams(b *strings.Builder, c *Config, site int64) {
	used := map[string]bool{}
	for _, r := range c.Rules {
		used[r.Group] = true
	}
	for i := range c.Groups {
		g := &c.Groups[i]
		if !used[g.ID] || !g.Balanced() {
			continue
		}
		name := UpstreamName(site, g.ID)
		fmt.Fprintf(b, "# Advanced Proxy: backends of the group %s.\nupstream %s {\n  zone %s %s;\n", g.ID, name, name, upstreamZone)
		switch g.Method {
		case MethodLeastConn:
			b.WriteString("  least_conn;\n")
		case MethodIPHash:
			b.WriteString("  ip_hash;\n")
		}
		for _, be := range g.Backends {
			fmt.Fprintf(b, "  server %s", be.Address())
			if be.Weight != 1 {
				fmt.Fprintf(b, " weight=%d", be.Weight)
			}
			if be.Role == RoleDisabled {
				// « down » : le backend ne reçoit rien, et garde sa place dans la répartition
				// par adresse (ip_hash).
				b.WriteString(" down;\n")
				continue
			}
			fmt.Fprintf(b, " max_fails=%d fail_timeout=%ds", maxFails, failTimeout)
			if be.MaxConns > 0 {
				fmt.Fprintf(b, " max_conns=%d", be.MaxConns)
			}
			if be.Role == RoleBackup {
				b.WriteString(" backup")
			}
			b.WriteString(";\n")
		}
		b.WriteString("}\n\n")
	}
}

// place : chemin distinct des règles, et règle qui y sert chaque domaine.
type place struct {
	path string
	// common : règle (indice) des domaines qui n'ont pas la leur à ce chemin.
	common int
	// own : règle des autres domaines, triés par nom.
	own []ownRule
}

type ownRule struct {
	domain string
	rule   int
}

// places : chemins distincts des règles, du plus long au plus court : c'est l'ordre dans lequel
// nginx essaie les locations écrites par expression, la première qui correspond l'emporte. Le
// chemin / vient donc en dernier.
func places(c *Config) (out []place, domains []string) {
	seenPath, seenDomain := map[string]bool{}, map[string]bool{}
	var paths []string
	for _, r := range c.Rules {
		if !seenPath[r.Path] {
			seenPath[r.Path] = true
			paths = append(paths, r.Path)
		}
		if r.Domain != "" && !seenDomain[r.Domain] {
			seenDomain[r.Domain] = true
			domains = append(domains, r.Domain)
		}
	}
	sort.Slice(paths, func(i, j int) bool {
		if len(paths[i]) != len(paths[j]) {
			return len(paths[i]) > len(paths[j])
		}
		return paths[i] < paths[j]
	})
	sort.Strings(domains)
	for _, p := range paths {
		pl := place{path: p, common: c.Match("", p)}
		for _, d := range domains {
			if at := c.Match(d, p); at != pl.common {
				pl.own = append(pl.own, ownRule{d, at})
			}
		}
		out = append(out, pl)
	}
	return out, domains
}

// locationOf : ouverture de la location d'un chemin. « /api » vaut pour « /api » et « /api/… »,
// pas pour « /apitest » : expression ancrée, sensible à la casse comme un préfixe de nginx.
func locationOf(path string) string {
	if path == "/" {
		return "location /"
	}
	return "location ~ ^" + regexp.QuoteMeta(path) + "(/|$)"
}

// ruleName : « domaine + chemin » d'une règle, pour les commentaires du vhost.
func ruleName(r *Rule) string { return r.Domain + r.Path }

// Render rend la partie du vhost d'un document contrôlé, pour le site d'identifiant site (nom
// des variables de nginx, uniques sur le serveur). Un document que Validate refuse n'est pas
// rendu : l'erreur est celle de Validate.
//
// Sans règle propre à un domaine, chaque règle est une location. Avec au moins une, le nom
// demandé compte : chaque chemin a une location qui renvoie vers la règle du domaine, lue dans
// une table « map » ; chaque règle est alors écrite une fois, dans une location nommée.
//
// Un groupe de plusieurs backends (ou dont le backend a une limite de connexions) est un bloc
// « upstream » du niveau du fichier, que ses règles nomment.
func Render(c *Config, site int64) (string, error) {
	if err := c.Validate(nil); err != nil {
		return "", err
	}
	pls, domains := places(c)
	var b strings.Builder
	writeUpstreams(&b, c, site)
	if len(domains) == 0 {
		b.WriteString(vhostHead)
		for _, pl := range pls {
			r := &c.Rules[pl.common]
			g := c.Group(r.Group)
			fmt.Fprintf(&b, "\n  # Rule %s: group %s.\n  %s {\n", ruleName(r), g.ID, locationOf(pl.path))
			writeRule(&b, r, g, site, r.Path == "/")
			b.WriteString("  }\n")
		}
		b.WriteString("}\n")
		return b.String(), nil
	}
	// Tables du niveau du fichier : une par chemin où la règle dépend du domaine.
	vars := map[string]string{}
	n := 0
	for _, pl := range pls {
		if len(pl.own) == 0 {
			continue
		}
		n++
		v := fmt.Sprintf("$advproxy_%d_%d", site, n)
		vars[pl.path] = v
		fmt.Fprintf(&b, "# Advanced Proxy: rule of each domain for the path %s.\nmap $host %s {\n  default r%d;\n", pl.path, v, pl.common+1)
		for _, o := range pl.own {
			fmt.Fprintf(&b, "  %s r%d;\n", o.domain, o.rule+1)
		}
		b.WriteString("}\n\n")
	}
	b.WriteString(vhostHead)
	for _, pl := range pls {
		target := fmt.Sprintf("r%d", pl.common+1)
		if v := vars[pl.path]; v != "" {
			target = v
		}
		// « return » en phase de réécriture, puis error_page : seul renvoi de nginx vers une
		// location nommée. Méthode, corps et adresse de la requête sont gardés ; les contrôles
		// du bloc server (authentification, limites, pare-feu) s'appliquent dans la location
		// d'arrivée, une seule fois.
		fmt.Fprintf(&b, "\n  # Path %s: to the rule of the domain.\n  %s {\n    recursive_error_pages on;\n    error_page 418 = @advproxy_%s;\n    return 418;\n  }\n", pl.path, locationOf(pl.path), target)
	}
	for i := range c.Rules {
		r := &c.Rules[i]
		g := c.Group(r.Group)
		fmt.Fprintf(&b, "\n  # Rule %s: group %s.\n  location @advproxy_r%d {\n", ruleName(r), g.ID, i+1)
		writeRule(&b, r, g, site, false)
		b.WriteString("  }\n")
	}
	b.WriteString("}\n")
	return b.String(), nil
}

// targetOf : cible d'un groupe dans une règle : le nom de son bloc « upstream » s'il est réparti,
// sinon l'adresse de son backend (byName : désigné par un nom, résolu à chaque requête).
func targetOf(g *Group, site int64) (addr string, byName bool) {
	if g.Balanced() {
		return UpstreamName(site, g.ID), false
	}
	return g.Backends[0].Address(), g.Backends[0].IsName()
}

// writeRule écrit le corps de la location d'une règle. prefix : la location est celle du préfixe /
// (« location / »), où nginx remplace lui-même le préfixe.
//
// Nom TLS vers un groupe en https : celui annoncé par la règle, s'il y en a un. Sans nom
// annoncé, nginx n'envoie aucun nom vers une adresse IP ; vers un bloc « upstream », il enverrait
// le nom du bloc (essayé sur nginx 1.28) : le nom TLS n'y est donc demandé qu'avec un nom
// annoncé, et un groupe de plusieurs backends se comporte comme un groupe d'un seul.
func writeRule(b *strings.Builder, r *Rule, g *Group, site int64, prefix bool) {
	addr, byName := targetOf(g, site)
	host := "$host"
	if r.Host != "" {
		host = r.Host
	}
	named := r.Host != "" && g.Scheme == SchemeHTTPS
	if r.Preset == PresetGRPC {
		scheme := "grpc"
		if g.Scheme == SchemeHTTPS {
			scheme = "grpcs"
		}
		if byName {
			fmt.Fprintf(b, "    {{proxy_resolver}}\n    set %s \"%s\";\n    grpc_pass %s://%s;\n", backendVar, addr, scheme, backendVar)
		} else {
			fmt.Fprintf(b, "    grpc_pass %s://%s;\n", scheme, addr)
		}
		if !g.Balanced() || named {
			b.WriteString("    grpc_ssl_server_name on;\n")
		}
		if named {
			fmt.Fprintf(b, "    grpc_ssl_name %s;\n", r.Host)
		}
		fmt.Fprintf(b, `    grpc_set_header Host %s;
    grpc_set_header X-Real-IP $remote_addr;
    grpc_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    grpc_set_header X-Forwarded-Proto $scheme;
    grpc_set_header X-Forwarded-Host $host;
`, host)
		writeHeaders(b, r, "grpc")
		t := presetTimeout[r.Preset]
		fmt.Fprintf(b, "    grpc_connect_timeout 60s;\n    grpc_send_timeout %ds;\n    grpc_read_timeout %ds;\n", t, t)
		if g.Balanced() {
			fmt.Fprintf(b, "    grpc_next_upstream %s;\n    grpc_next_upstream_tries %d;\n", nextUpstream, nextUpstreamTries)
		}
		return
	}
	writeProxyPass(b, r, g, site, prefix)
	b.WriteString("    proxy_http_version 1.1;\n")
	if !g.Balanced() || named {
		b.WriteString("    proxy_ssl_server_name on;\n")
	}
	if named {
		fmt.Fprintf(b, "    proxy_ssl_name %s;\n", r.Host)
	}
	fmt.Fprintf(b, `    proxy_set_header Host %s;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-Host $host;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $wpanel_connection;
`, host)
	writeHeaders(b, r, "proxy")
	t := presetTimeout[r.Preset]
	fmt.Fprintf(b, "    proxy_connect_timeout 60s;\n    proxy_send_timeout %ds;\n    proxy_read_timeout %ds;\n", t, t)
	if g.Balanced() {
		fmt.Fprintf(b, "    proxy_next_upstream %s;\n    proxy_next_upstream_tries %d;\n", nextUpstream, nextUpstreamTries)
	}
	if r.Preset == PresetSSE {
		// Réponse en flux : chaque événement part dès qu'il arrive.
		b.WriteString("    proxy_buffering off;\n")
	}
	b.WriteString(`    proxy_buffer_size 128k;
    proxy_buffers 4 256k;
    proxy_busy_buffers_size 256k;
`)
}

// writeHeaders écrit les lignes d'en-têtes d'une règle, dans l'ordre du document : envoyés au
// backend, retirés de la réponse, ajoutés à la réponse. family : « proxy » ou « grpc ». Les
// valeurs sont passées par validHeaderValue : aucune ne ferme la chaîne ni ne nomme de variable.
func writeHeaders(b *strings.Builder, r *Rule, family string) {
	for _, h := range r.Headers {
		if h.Action == HeaderSend {
			fmt.Fprintf(b, "    %s_set_header %s \"%s\";\n", family, h.Name, h.Value)
		}
	}
	added := map[string]bool{}
	for _, h := range r.Headers {
		switch h.Action {
		case HeaderRemove:
			fmt.Fprintf(b, "    %s_hide_header %s;\n", family, h.Name)
		case HeaderAdd:
			added[strings.ToLower(h.Name)] = true
		}
	}
	if len(added) == 0 {
		return
	}
	// Un add_header dans une location annule ceux du bloc server : ils sont répétés ici.
	for _, sh := range securityHeaders {
		if !added[strings.ToLower(sh[0])] {
			fmt.Fprintf(b, "    add_header %s \"%s\" always;\n", sh[0], sh[1])
		}
	}
	for _, h := range r.Headers {
		if h.Action == HeaderAdd {
			fmt.Fprintf(b, "    add_header %s \"%s\" always;\n", h.Name, h.Value)
		}
	}
}

// writeProxyPass écrit la cible d'une règle HTTP, et la réécriture du chemin.
//
// Adresse IP, ou nom du bloc « upstream » d'un groupe réparti : écrit tel quel. Nom d'hôte :
// résolu à chaque requête par les serveurs de {{proxy_resolver}}, jamais au chargement de nginx,
// où un nom introuvable bloquerait tous les sites du serveur (G-218).
//
// Règle du chemin / :
//   - adresse IP dans « location / » (prefix) : forme du reverse proxy simple ; sans chemin, nginx
//     passe le chemin du visiteur tel quel ; avec un chemin, il remplace le « / » de tête ;
//   - adresse IP dans une location nommée, où nginx refuse un chemin dans proxy_pass : même
//     remplacement, écrit par « rewrite » ;
//   - nom d'hôte : la cible porte elle-même le chemin : celui de remplacement, sans « / » final,
//     suivi de l'adresse demandée.
//
// Autre chemin : « rewrite … break » retire ou remplace le préfixe, puis proxy_pass sans chemin
// envoie le chemin obtenu. Sans réécriture, le chemin du visiteur part tel qu'il a été reçu.
func writeProxyPass(b *strings.Builder, r *Rule, g *Group, site int64, prefix bool) {
	addr, byName := targetOf(g, site)
	target := g.Scheme + "://" + addr
	if r.Path == "/" {
		switch {
		case byName:
			if r.Rewrite.Mode == RewriteReplace {
				target += strings.TrimRight(r.Rewrite.To, "/")
			}
			fmt.Fprintf(b, "    {{proxy_resolver}}\n    proxy_pass %s$request_uri;\n", target)
		case r.Rewrite.Mode == RewriteReplace && prefix:
			fmt.Fprintf(b, "    proxy_pass %s%s;\n", target, r.Rewrite.To)
		case r.Rewrite.Mode == RewriteReplace:
			fmt.Fprintf(b, "    rewrite ^/(.*)$ %s$1 break;\n    proxy_pass %s;\n", r.Rewrite.To, target)
		default:
			fmt.Fprintf(b, "    proxy_pass %s;\n", target)
		}
		return
	}
	if byName {
		fmt.Fprintf(b, "    {{proxy_resolver}}\n    set %s \"%s\";\n", backendVar, addr)
		target = g.Scheme + "://" + backendVar
	}
	q := regexp.QuoteMeta(r.Path)
	switch r.Rewrite.Mode {
	case RewriteStrip:
		fmt.Fprintf(b, "    rewrite ^%s/?(.*)$ /$1 break;\n", q)
	case RewriteReplace:
		fmt.Fprintf(b, "    rewrite ^%s(/.*)?$ %s$1 break;\n", q, r.Rewrite.To)
	}
	fmt.Fprintf(b, "    proxy_pass %s;\n", target)
}
