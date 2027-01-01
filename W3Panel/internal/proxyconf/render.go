package proxyconf

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Rendu du vhost (G-480) : fonction pure, du document vers la partie du
// modèle de vhost que W3Panel écrit. Même document, même texte, à l'octet près (vecteurs de
// testdata). Le texte garde les jetons du cœur : noms du site, certificat, journaux, réglages de
// la protection. Le cœur continue donc à gérer les domaines, les certificats, la suspension et le
// pare-feu applicatif sans connaître le document.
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

// PresetTimeout : délai d'envoi et de réponse d'un préréglage, en secondes (décision D5). Le flux
// d'une règle SSE ou gRPC dure comme une connexion WebSocket.
var PresetTimeout = map[string]int{PresetHTTP: 60, PresetWebSocket: 3600, PresetSSE: 3600, PresetGRPC: 3600}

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
const backendVar = "$rproxy_backend"

// Détection passive des pannes, par nginx, sur les requêtes réelles (§5.2) : après MaxFails
// échecs en FailTimeout secondes, le backend est écarté FailTimeout secondes, puis réessayé.
// Valeurs fixes, expliquées dans la page.
const (
	MaxFails    = 3
	FailTimeout = 30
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
	return fmt.Sprintf("rproxy_%d_%s", site, group)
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
		fmt.Fprintf(b, "# Reverse proxy: backends of the group %s.\nupstream %s {\n  zone %s %s;\n", g.ID, name, name, upstreamZone)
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
			fmt.Fprintf(b, " max_fails=%d fail_timeout=%ds", MaxFails, FailTimeout)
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

// place : chemin distinct des règles de routage et du cache, règle de routage qui y sert chaque
// domaine, et règle de cache qui y vaut (§8.4 : une location par chemin distinct, règles de
// routage et règles de cache confondues).
type place struct {
	path string
	// common : règle (indice) des domaines qui n'ont pas la leur à ce chemin.
	common int
	// own : règle des autres domaines, triés par nom.
	own []ownRule
	// cache : règle de cache (indice) qui vaut pour ce chemin ; -1 : rien n'y est gardé.
	cache int
}

// variant : règle de routage telle qu'elle est écrite pour un chemin : seule (cache à -1), ou
// avec la règle de cache qui vaut pour ce chemin.
type variant struct{ rule, cache int }

// Cacheable : le cache vaut pour une règle de routage de ce préréglage. HTTP et WebSocket ne
// diffèrent que par leurs délais, et une demande de WebSocket ne lit ni n'écrit le cache
// (writeCache) : les pages d'une règle WebSocket se gardent donc comme les autres (G-494 ; la règle
// par défaut d'un site à son premier réglage est en WebSocket). Un flux SSE, sans tampon, et un
// appel gRPC ne se gardent pas.
func Cacheable(preset string) bool { return preset == PresetHTTP || preset == PresetWebSocket }

// variantOf : règle de routage rule, écrite pour le chemin de pl, avec le cache si son préréglage
// le permet (Cacheable).
func variantOf(c *Config, rule int, pl place) variant {
	v := variant{rule, -1}
	if pl.cache >= 0 && Cacheable(c.Rules[rule].Preset) {
		v.cache = pl.cache
	}
	return v
}

// name : nom de la variante dans le vhost (location nommée, valeur d'une table) : « r2 », ou
// « r2c1 » avec la première règle de cache.
func (v variant) name() string {
	if v.cache < 0 {
		return fmt.Sprintf("r%d", v.rule+1)
	}
	return fmt.Sprintf("r%dc%d", v.rule+1, v.cache+1)
}

// describe : commentaire de la location d'une variante. path : chemin de la location quand elle
// est écrite par chemin (vide pour une location nommée) ; il n'est dit que s'il n'est pas celui
// de la règle de routage : la location vient alors d'une règle de cache ou d'un préfixe exclu.
func describe(c *Config, path string, v variant) string {
	r := &c.Rules[v.rule]
	s := fmt.Sprintf("Rule %s: group %s", RuleName(r), r.Group)
	other := path != "" && path != r.Path
	if other {
		s = fmt.Sprintf("Path %s: rule %s, group %s", path, RuleName(r), r.Group)
	}
	switch {
	case v.cache >= 0 && c.Cache.Rules[v.cache].Force:
		s += ", cached " + cacheDurations[c.Cache.Rules[v.cache].Duration] + " (imposed)"
	case v.cache >= 0:
		s += ", cached " + cacheDurations[c.Cache.Rules[v.cache].Duration]
	case other:
		s += ", not cached"
	}
	return s + "."
}

// sessionVar : variable de nginx qui vaut 1 quand la requête porte un cookie de session du site.
func sessionVar(site int64) string { return fmt.Sprintf("$rproxy_%d_session", site) }

type ownRule struct {
	domain string
	rule   int
}

// places : chemins distincts des règles de routage et du cache (Config.cachePaths), du plus long
// au plus court : c'est l'ordre dans lequel nginx essaie les locations écrites par expression, la
// première qui correspond l'emporte. Le chemin / vient donc en dernier.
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
	for _, p := range c.cachePaths() {
		if !seenPath[p] {
			seenPath[p] = true
			paths = append(paths, p)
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
		pl := place{path: p, common: c.Match("", p), cache: c.CacheRuleFor(p)}
		for _, d := range domains {
			if at := c.Match(d, p); at != pl.common {
				pl.own = append(pl.own, ownRule{d, at})
			}
		}
		out = append(out, pl)
	}
	return out, domains
}

// CacheRuleKeeps : la règle de cache d'indice i garde quelque chose : à un chemin au moins où elle
// vaut, un domaine est servi par une règle de routage en préréglage HTTP. Faux quand tout ce
// qu'elle désigne est servi en WebSocket, SSE ou gRPC (ou quand le cache est coupé) : la règle
// est sans effet, et l'onglet Cache le dit. C'est le rendu qui répond : mêmes chemins, mêmes
// variantes.
func (c *Config) CacheRuleKeeps(i int) bool {
	pls, _ := places(c)
	for _, pl := range pls {
		if pl.cache != i {
			continue
		}
		if variantOf(c, pl.common, pl).cache >= 0 {
			return true
		}
		for _, o := range pl.own {
			if variantOf(c, o.rule, pl).cache >= 0 {
				return true
			}
		}
	}
	return false
}

// locationOf : ouverture de la location d'un chemin. « /api » vaut pour « /api » et « /api/… »,
// pas pour « /apitest » : expression ancrée, sensible à la casse comme un préfixe de nginx.
func locationOf(path string) string {
	if path == "/" {
		return "location /"
	}
	return "location ~ ^" + regexp.QuoteMeta(path) + "(/|$)"
}

// RuleName : « domaine + chemin » d'une règle, pour les commentaires du vhost.
func RuleName(r *Rule) string { return r.Domain + r.Path }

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
//
// Cache activé : chaque règle de cache et chaque préfixe exclu placé sous une règle a aussi sa
// location. Elle sert la règle de routage au préfixe le plus long, avec la règle de cache au
// préfixe le plus long, ou sans cache sous un préfixe exclu (Config.CacheRuleFor). Cache coupé,
// ou document sans cache : le texte est celui des lots précédents, à l'octet près.
func Render(c *Config, site int64) (string, error) {
	if err := c.Validate(nil); err != nil {
		return "", err
	}
	pls, domains := places(c)
	// Variantes écrites : chaque règle de routage, avec chaque règle de cache sous laquelle un
	// chemin la sert.
	used := map[variant]bool{}
	cached := false
	for _, pl := range pls {
		used[variantOf(c, pl.common, pl)] = true
		for _, o := range pl.own {
			used[variantOf(c, o.rule, pl)] = true
		}
	}
	for v := range used {
		cached = cached || v.cache >= 0
	}
	var b strings.Builder
	writeUpstreams(&b, c, site)
	// writeSession : table du niveau du fichier, lue par les locations qui gardent des réponses.
	writeSession := func() {
		if cached && len(c.Cache.Cookies) > 0 {
			fmt.Fprintf(&b, "# Reverse proxy: a request that carries a session cookie does not use the cache.\nmap $http_cookie %s {\n  default 0;\n  \"%s\" 1;\n}\n\n",
				sessionVar(site), sessionPattern(c.Cache.Cookies))
		}
	}
	if len(domains) == 0 {
		writeSession()
		b.WriteString(vhostHead)
		for _, pl := range pls {
			v := variantOf(c, pl.common, pl)
			fmt.Fprintf(&b, "\n  # %s\n  %s {\n", describe(c, pl.path, v), locationOf(pl.path))
			writeRule(&b, c, v, site, pl.path == "/")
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
		v := fmt.Sprintf("$rproxy_%d_%d", site, n)
		vars[pl.path] = v
		fmt.Fprintf(&b, "# Reverse proxy: rule of each domain for the path %s.\nmap $host %s {\n  default %s;\n", pl.path, v, variantOf(c, pl.common, pl).name())
		for _, o := range pl.own {
			fmt.Fprintf(&b, "  %s %s;\n", o.domain, variantOf(c, o.rule, pl).name())
		}
		b.WriteString("}\n\n")
	}
	writeSession()
	b.WriteString(vhostHead)
	for _, pl := range pls {
		target := variantOf(c, pl.common, pl).name()
		if v := vars[pl.path]; v != "" {
			target = v
		}
		// « return » en phase de réécriture, puis error_page : seul renvoi de nginx vers une
		// location nommée. Méthode, corps et adresse de la requête sont gardés ; les contrôles
		// du bloc server (authentification, limites, pare-feu) s'appliquent dans la location
		// d'arrivée, une seule fois.
		fmt.Fprintf(&b, "\n  # Path %s: to the rule of the domain.\n  %s {\n    recursive_error_pages on;\n    error_page 418 = @rproxy_%s;\n    return 418;\n  }\n", pl.path, locationOf(pl.path), target)
	}
	// Une location nommée par variante, dans l'ordre des règles ; pour une règle, sans cache
	// d'abord, puis dans l'ordre des règles de cache.
	variants := make([]variant, 0, len(used))
	for v := range used {
		variants = append(variants, v)
	}
	sort.Slice(variants, func(i, j int) bool {
		if variants[i].rule != variants[j].rule {
			return variants[i].rule < variants[j].rule
		}
		return variants[i].cache < variants[j].cache
	})
	for _, v := range variants {
		fmt.Fprintf(&b, "\n  # %s\n  location @rproxy_%s {\n", describe(c, "", v), v.name())
		writeRule(&b, c, v, site, false)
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
//
// Une variante avec une règle de cache reçoit en plus les directives du cache (writeCache).
func writeRule(b *strings.Builder, c *Config, v variant, site int64, prefix bool) {
	r := &c.Rules[v.rule]
	g := c.Group(r.Group)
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
		writeHeaders(b, r, "grpc", false)
		t := PresetTimeout[r.Preset]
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
	writeHeaders(b, r, "proxy", v.cache >= 0)
	t := PresetTimeout[r.Preset]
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
	if v.cache >= 0 {
		writeCache(b, c.Cache, &c.Cache.Rules[v.cache], site)
	}
}

// cacheStale : cas où une réponse périmée est servie à la place d'une erreur (Cache.Stale) : le
// backend ne répond pas, ou répond 500, 502, 503 ou 504.
const cacheStale = "error timeout http_500 http_502 http_503 http_504"

// cacheBadStatus : variable de conf.d/w3panel.conf qui vaut 1 quand la réponse du backend est une
// erreur 5xx (TestRenderedVariablesAreDeclared).
const cacheBadStatus = "$wpanel_proxy_cache_bad_status"

// writeCache écrit les directives du cache d'une location (essayées sur nginx 1.28, G-483).
//
//   - La zone est celle du site, nommée par le cœur ({{proxy_cache_zone}}) ; la clé a la forme de
//     celle du cache de pages, que la purge du cœur sait retrouver.
//   - La durée de la règle vaut pour une réponse 200, 301 ou 308 dont le backend ne dit rien ;
//     sinon ses en-têtes sont suivis, sauf durée imposée. L'en-tête Set-Cookie n'est jamais
//     ignoré : une réponse qui pose un cookie n'est pas gardée.
//   - Ne lisent pas le cache et n'y écrivent pas : une requête qui n'est ni GET ni HEAD, ou qui
//     porte un en-tête Authorization ($wpanel_cache_skip_request, conf.d/w3panel.conf) ; une
//     demande de WebSocket (la réponse gardée d'une page lui serait servie) ; une requête qui
//     porte un cookie de session.
//   - Une erreur du backend (5xx) n'est jamais gardée, même s'il la dit gardable par ses
//     en-têtes ($wpanel_proxy_cache_bad_status, conf.d/w3panel.conf) : lue à la réponse, elle ne
//     vaut que pour l'écriture (au moment de lire le cache, aucun backend n'a encore répondu).
//   - Un seul appel au backend par réponse absente (proxy_cache_lock).
func writeCache(b *strings.Builder, k *Cache, cr *CacheRule, site int64) {
	skip := "$wpanel_cache_skip_request $http_upgrade"
	if len(k.Cookies) > 0 {
		skip += " " + sessionVar(site)
	}
	fmt.Fprintf(b, "    proxy_cache {{proxy_cache_zone}};\n    proxy_cache_key \"$scheme$host$request_uri\";\n    proxy_cache_valid 200 301 308 %s;\n", cacheDurations[cr.Duration])
	if cr.Force {
		b.WriteString("    proxy_ignore_headers X-Accel-Expires Expires Cache-Control;\n")
	}
	fmt.Fprintf(b, "    proxy_cache_bypass %s;\n    proxy_no_cache %s %s;\n", skip, skip, cacheBadStatus)
	if k.Stale {
		fmt.Fprintf(b, "    proxy_cache_use_stale %s;\n", cacheStale)
	}
	b.WriteString("    proxy_cache_lock on;\n")
}

// writeHeaders écrit les lignes d'en-têtes d'une règle, dans l'ordre du document : envoyés au
// backend, retirés de la réponse, ajoutés à la réponse. family : « proxy » ou « grpc ». Les
// valeurs sont passées par validHeaderValue : aucune ne ferme la chaîne ni ne nomme de variable.
//
// cacheStatus : la location garde des réponses ; l'en-tête X-Cache-Status dit alors ce que le
// cache a fait de la requête (HIT, MISS, BYPASS, EXPIRED, STALE). Il n'est pas écrit pour une
// requête que le cache ne traite pas (nginx n'envoie pas un en-tête vide).
func writeHeaders(b *strings.Builder, r *Rule, family string, cacheStatus bool) {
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
	if len(added) == 0 && !cacheStatus {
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
	// Une règle qui ajoute elle-même cet en-tête garde le sien.
	if cacheStatus && !added["x-cache-status"] {
		b.WriteString("    add_header X-Cache-Status $upstream_cache_status always;\n")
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
