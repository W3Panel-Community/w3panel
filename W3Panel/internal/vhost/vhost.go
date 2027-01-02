// Package vhost rend les vhosts nginx des sites à partir de leur modèle et de ses
// processeurs. Fonction pure : toutes les données (réglages Varnish lus sur disque compris)
// sont fournies par l'appelant. Rendu vérifié par 420 vecteurs de référence figés
// (testdata/vectors.json).
//
// Algorithme : les jetons {{…}} sont relevés une seule fois
// dans le modèle, dans l'ordre de première apparition ; pour chaque jeton qui a un
// processeur, toutes ses occurrences du texte courant sont remplacées (y compris dans du
// texte inséré par un processeur précédent) ; enfin les jetons relevés restants sont
// supprimés (sauf en rendu partiel). Aucune valeur n'est échappée : la validation des
// entrées (IP, noms de robots, URL…) est faite à la saisie.
package vhost

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"w3panel/internal/system"
)

// Types de site (Site::TYPE_*).
const (
	TypePHP          = "php"
	TypeStatic       = "static"
	TypeNodejs       = "nodejs"
	TypePython       = "python"
	TypeReverseProxy = "reverse-proxy"
)

// BasicAuth : protection HTTP du site (table basic_auth).
type BasicAuth struct {
	Active         bool
	WhitelistedIPs string // liste CSV telle que saisie
}

// PHPSettings : réglages utilisés par {{php_settings}}, {{php_fpm_socket}} et
// {{php_fpm_port}}. PoolPort vaut 0 depuis le passage des pools sur socket Unix (AC-3).
type PHPSettings struct {
	PoolPort                                                  int
	PoolSocket                                                string // socket Unix du pool (phpfpm.SocketPath)
	MemoryLimit, MaxExecutionTime, MaxInputTime, MaxInputVars string
	PostMaxSize, UploadMaxFileSize, AdditionalConfiguration   string
}

// VarnishSettings : contenu de ~/.varnish-cache/settings.json (clés utilisées).
type VarnishSettings struct {
	Enabled   bool
	Server    string
	HasServer bool
}

// Site regroupe les données nécessaires au rendu.
type Site struct {
	Type       string
	DomainName string
	// FileKey : nom des fichiers du site (certificat, basic auth, pare-feu applicatif, zones de
	// nginx) : son compte, ou son domaine tant qu'il n'est pas migré (site.Site.FileKey, G-358).
	// Vide : le domaine (essais et rendus anciens).
	FileKey           string
	RegistrableDomain string
	Subdomain         string // vide : pas de sous-domaine (null dans le PHP)
	User              string
	RootDirectory     string
	CloudflareOnly    bool
	BasicAuth         *BasicAuth
	BlockedBots       []string // dans l'ordre de la base (nom croissant)
	BlockedIPs        []string // dans l'ordre de la base (IP croissante)
	PHP               *PHPSettings
	VarnishCache      bool
	Varnish           *VarnishSettings // nil : fichier absent ou illisible
	// PageCache : cache de pages de nginx actif (todo_cache-nginx.md) ; {{page_cache}} et
	// {{page_cache_purge}} ne rendent rien sans lui. La zone (w3panel-root cache zones) doit
	// exister avant le vhost qui s'en sert.
	PageCache bool
	AppPort   int // Node.js, Python
	// AppSocket : socket Unix de l'application Node.js ou Python (G-214, AG-05) ; vide : mode port.
	AppSocket       string
	ReverseProxyURL string
	// Resolvers : serveurs DNS de la machine (forme de la directive resolver de nginx : IPv6
	// entre crochets). Sert au proxy inverse vers un nom d'hôte (G-218, LP-AUDIT-006) ; vide :
	// forme statique, résolue au chargement de nginx.
	Resolvers []string
	// WAF : pare-feu applicatif actif (mode Detection ou Blocking, G-101) ; {{settings}}
	// inclut alors la configuration du site tenue par w3panel-nginx-modules.
	WAF bool
	// LoginLimit : limite des tentatives de connexion (G-142) ; nil : aucune.
	LoginLimit *LoginLimit
	// Aliases : domaines associés servis directement par le vhost, ajoutés à {{server_name}}
	// après le domaine principal (todo_domaines-multiples.md, G-344). RedirectAliases : domaines
	// associés redirigés en 301 vers le principal (bloc de redirection, lot D2).
	Aliases, RedirectAliases []string
	// RedirectTemplate : modèle du bloc de redirection (resources.RedirectVhost ou sa variante
	// HTTP/3) repris pour RedirectAliases ; vide : aucun bloc.
	RedirectTemplate string
	// MCPSite : identifiant du site dont l'accès MCP par son domaine est activé (G-504) ; 0 : coupé.
	MCPSite int64
	// Suspended : site suspendu (G-412) ; Render ajoute SuspendedBlock à chaque bloc server.
	Suspended bool
}

// LoginLimit : limite des tentatives de connexion d'un site (G-142). Path et Attempts sont
// contrôlés avant d'arriver ici (ValidLoginPath, bornes de LoginAttempts).
type LoginLimit struct {
	Path     string // adresse exacte où le formulaire de connexion est envoyé
	Attempts int    // envois (POST) permis par minute et par adresse IP
}

// Bornes du nombre de tentatives par minute.
const (
	MinLoginAttempts = 1
	MaxLoginAttempts = 60
)

// loginPathRe : adresse d'une page de connexion. Lettres et chiffres ASCII, « / . _ - ~ » :
// rien qui puisse fermer la chaîne ou l'expression régulière où elle est écrite dans le vhost.
var loginPathRe = regexp.MustCompile(`^/[A-Za-z0-9._~/-]{0,254}$`)

// ValidLoginPath : adresse utilisable dans le vhost, sous la forme que nginx compare ($uri,
// chemin normalisé) : sans « // », ni segment « . » ou « .. », ni « / » final (sauf « / » seul).
func ValidLoginPath(path string) bool {
	if !loginPathRe.MatchString(path) || strings.Contains(path, "//") {
		return false
	}
	if path == "/" {
		return true
	}
	if strings.HasSuffix(path, "/") {
		return false
	}
	for _, seg := range strings.Split(path[1:], "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// LoginLimitActive : limite à écrire dans le vhost (valeurs hors bornes : aucune limite, jamais
// une directive invalide).
func LoginLimitActive(s *Site) bool {
	l := s.LoginLimit
	return l != nil && ValidLoginPath(l.Path) && l.Attempts >= MinLoginAttempts && l.Attempts <= MaxLoginAttempts
}

// key : nom des fichiers du site (FileKey, sinon le domaine).
func (s *Site) key() string {
	if s.FileKey != "" {
		return s.FileKey
	}
	return s.DomainName
}

// LoginLimitZone : nom de la zone et de la variable de la limite d'un site, unique dans la
// configuration de nginx (empreinte du domaine : un domaine contient des points et des tirets,
// pas un nom de variable).
func LoginLimitZone(domain string) string {
	sum := sha256.Sum256([]byte(domain))
	return "wpanel_login_" + hex.EncodeToString(sum[:8])
}

// LoginLimitKeyVar : variable de nginx où la clé de la limite est lue dès l'arrivée de la requête.
const LoginLimitKeyVar = "$wpanel_login_key"

// LoginLimitDirective : lignes de {{settings}} qui appliquent la limite (bloc server). La zone
// compte N envois par minute ; « burst » laisse passer les N premiers d'un coup, sans les
// retarder, au lieu d'un envoi toutes les 60/N secondes.
//
// « set » lit la clé de la zone dans la phase de réécriture du bloc server, avant le choix de la
// location : nginx garde cette valeur pour toute la requête, et la limite juge donc l'adresse
// demandée par le visiteur. Sans cette ligne, la clé n'était lue qu'au moment de compter, après
// les réécritures de la location : un envoi vers une adresse réécrite par « rewrite … break »
// (règle d'un reverse proxy, G-481, ou vhost modifié à la main) n'était pas compté (essayé sur
// nginx 1.28).
func LoginLimitDirective(domain string, attempts int) string {
	zone := LoginLimitZone(domain)
	line := "  set " + LoginLimitKeyVar + " $" + zone + ";\n  limit_req zone=" + zone
	if attempts > 1 {
		line += fmt.Sprintf(" burst=%d nodelay", attempts-1)
	}
	return line + ";\n  limit_req_status 429;"
}

// loginLimitPreamble : déclarations de la limite, au niveau du fichier (bloc http de nginx),
// avant les blocs server. La clé de la zone est l'adresse du visiteur ($binary_remote_addr :
// celle du visiteur même derrière Cloudflare, real_ip, G-107) pour un envoi (POST) à
// l'adresse protégée, et vide pour toute autre requête : nginx ne compte pas une clé vide.
// $uri : chemin normalisé et décodé (« /wp%2dlogin.php » est compté comme « /wp-login.php »).
func loginLimitPreamble(s *Site) string {
	zone := LoginLimitZone(s.key())
	path := regexp.QuoteMeta(strings.TrimSuffix(s.LoginLimit.Path, "/"))
	return "# Limite des tentatives de connexion (W3Panel, G-142) : lignes générées.\n" +
		"map \"$request_method $uri\" $" + zone + " {\n" +
		"  default \"\";\n" +
		"  \"~^POST " + path + "/?$\" $binary_remote_addr;\n" +
		"}\n" +
		fmt.Sprintf("limit_req_zone $%s zone=%s:1m rate=%dr/m;\n\n", zone, zone, s.LoginLimit.Attempts)
}

// processor calcule la valeur d'une variable du modèle de vhost (et s'il faut l'appliquer).
type processor func(*Site) (string, bool) // valeur, appliquer ?

const (
	sslDir       = "/etc/nginx/ssl-certificates"
	basicAuthDir = "/etc/nginx/basic-auth"
)

// commonProcessors renvoie les variables communes à tous les types de site.
func commonProcessors() map[string]processor {
	return map[string]processor{
		"{{root}}": func(s *Site) (string, bool) {
			return strings.TrimRight(fmt.Sprintf("root /home/%s/htdocs/%s;", s.User, s.RootDirectory), "/"), true
		},
		"{{server_name}}":          serverName,
		"{{redirect_server_name}}": redirectServerName,
		"{{redirect_domain}}":      redirectDomain,
		"{{nginx_access_log}}": func(s *Site) (string, bool) {
			// Format « w3panel » (conf.d/w3panel.conf) : adresse du visiteur, plus
			// l'adresse de connexion (G-107).
			return fmt.Sprintf("access_log %s/access.log w3panel;", system.SiteNginxLogDir(s.User)), true
		},
		"{{nginx_error_log}}": func(s *Site) (string, bool) {
			return fmt.Sprintf("error_log %s/error.log;", system.SiteNginxLogDir(s.User)), true
		},
		"{{ssl_certificate_key}}": func(s *Site) (string, bool) {
			return fmt.Sprintf("ssl_certificate_key %s/%s.key;", sslDir, s.key()), true
		},
		"{{ssl_certificate}}": func(s *Site) (string, bool) {
			return fmt.Sprintf("ssl_certificate %s/%s.crt;", sslDir, s.key()), true
		},
		"{{settings}}": settings,
	}
}

// processorsFor renvoie les variables du modèle pour le type de site.
func processorsFor(typ string) map[string]processor {
	p := commonProcessors()
	switch typ {
	case TypePHP:
		p["{{php_fpm_port}}"] = func(s *Site) (string, bool) { return strconv.Itoa(s.PHP.PoolPort), true }
		p["{{php_fpm_socket}}"] = func(s *Site) (string, bool) { return s.PHP.PoolSocket, true }
		p["{{php_settings}}"] = phpSettings
		p["{{php_error_log}}"] = func(s *Site) (string, bool) { return fmt.Sprintf("/home/%s/logs/php/error.log", s.User), true }
		p["{{varnish_proxy_pass}}"] = varnishProxyPass
		p["{{page_cache}}"] = pageCache
		p["{{page_cache_purge}}"] = pageCachePurge
	case TypeNodejs, TypePython:
		p["{{app_port}}"] = func(s *Site) (string, bool) { return strconv.Itoa(s.AppPort), true }
		p["{{app_socket}}"] = func(s *Site) (string, bool) { return s.AppSocket, true }
	case TypeReverseProxy:
		p["{{reverse_proxy_url}}"] = func(s *Site) (string, bool) { return s.ReverseProxyURL, true }
		// Vhost tiré de la configuration d'un reverse proxy (internal/siteproxy, G-480).
		p["{{proxy_access_log}}"] = func(s *Site) (string, bool) {
			return fmt.Sprintf("access_log %s/access.log %s;", system.SiteNginxLogDir(s.User), ProxyLogFormat), true
		}
		p[ProxyResolverToken] = proxyResolver
		p[ProxyCacheZoneToken] = func(s *Site) (string, bool) { return CacheZoneName(s.key()), true }
	}
	return p
}

// ProxyLogFormat : format de journal d'accès des reverse proxys tenus par un module
// (conf.d/w3panel.conf) : le format « w3panel », suivi du backend qui a servi, de son code, de
// son temps de réponse et de l'état du cache.
const ProxyLogFormat = "w3panel_proxy"

// ProxyResolverToken : jeton de la directive resolver d'un vhost tenu par un module.
const ProxyResolverToken = "{{proxy_resolver}}"

// ProxyCacheZoneToken : jeton du nom de la zone de cache du site, dans un vhost tenu par un module
// (« proxy_cache {{proxy_cache_zone}}; », G-483). Un module ne connaît pas ce nom : il suit le
// compte du site, ou son domaine tant qu'il n'est pas migré (CacheZoneName), et c'est le seul que
// le contrôle des vhosts par root accepte. La zone est déclarée par le cœur (internal/siteproxy).
const ProxyCacheZoneToken = "{{proxy_cache_zone}}"

// proxyResolver : directive resolver d'un vhost qui désigne un backend par son nom, résolu à
// chaque requête (même forme que dynamicProxyPass, G-218). Sans serveur DNS connu : rien ; un
// backend désigné par un nom répondrait alors 502, sans empêcher nginx de charger sa
// configuration : le cœur refuse donc d'appliquer un tel vhost (internal/siteproxy).
func proxyResolver(s *Site) (string, bool) {
	if len(s.Resolvers) == 0 {
		return "", true
	}
	return "resolver " + strings.Join(s.Resolvers, " ") + " valid=30s;", true
}

// placeholderRe : motif de Template::getPlaceholders (« [{{]{2}([\sa-zA-Z0-9_]+)[}}]{2} »).
var placeholderRe = regexp.MustCompile(`[{]{2}([\sa-zA-Z0-9_]+)[}]{2}`)

// RawPlaceholders : tout ce que le rendu tient pour un jeton dans content, tel qu'écrit et dans
// l'ordre (même motif que buildVhost). Un jeton inconnu du type de site, ou mal formé comme
// « {{ }} », est effacé au rendu : un contrôle qui lirait le modèle avec un autre motif laisserait
// passer « al{{ }}ias » (audit du 2 janv. 2027, SEC2-01).
func RawPlaceholders(content string) []string { return placeholderRe.FindAllString(content, -1) }

// Tag : jeton d'un modèle de vhost et ce que le rendu met à sa place pour un site.
type Tag struct {
	Name, Value string
}

// Tags : jetons que le rendu remplace pour le site s, triés, avec leur valeur pour ce site
// (infobulle de l'éditeur de vhost, G-506). N'y sont pas : un jeton que le rendu laisse tel quel
// pour ce site (Varnish sans Varnish), {{php_fpm_port}}, ancienne forme que le rendu réécrit en
// socket (phpSocketCompat), et les jetons {{redirect_…}} du bloc de redirection des domaines
// associés, que le panneau écrit lui-même.
func Tags(s *Site) []Tag {
	procs := processorsFor(s.Type)
	out := make([]Tag, 0, len(procs))
	for name, proc := range procs {
		if name == "{{php_fpm_port}}" || strings.HasPrefix(name, "{{redirect_") || (name == "{{php_fpm_socket}}" || name == "{{php_settings}}") && s.PHP == nil {
			continue
		}
		v, apply := proc(s)
		if !apply {
			continue
		}
		out = append(out, Tag{Name: name, Value: v})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// placeholders liste les variables « {{nom}} » présentes dans le modèle.
func placeholders(content string) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range placeholderRe.FindAllString(content, -1) {
		m = strings.TrimSpace(m)
		if m != "" && !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	return out
}

// buildVhost remplace les variables du modèle ; removeRest retire les variables inconnues.
func buildVhost(content string, s *Site, procs map[string]processor, removeRest bool) string {
	var rest []string
	for _, ph := range placeholders(content) {
		proc, ok := procs[ph]
		if !ok {
			rest = append(rest, ph)
			continue
		}
		// Un jeton qui a un processeur sort de la liste même si le processeur ne remplace
		// rien (Template::build appelle removePlaceholder dans tous les cas) : sans
		// Varnish, {{varnish_proxy_pass}} reste donc tel quel dans le vhost, comme dans le PHP.
		if v, apply := proc(s); apply {
			if ph == "{{reverse_proxy_url}}" {
				// Nom d'hôte : résolu à chaque requête, plus au chargement de nginx (G-218).
				if dyn, ok := dynamicProxyPass(v, s.Resolvers); ok {
					content = strings.ReplaceAll(content, reverseProxyDirective, dyn)
				}
			}
			if ph == "{{php_settings}}" {
				// Forme des modèles d'abord ; toute autre occurrence reçoit la valeur stricte (AE-8).
				content = strings.ReplaceAll(content, phpSettingsQuoted, `"`+v+`"`)
				v, _ = phpSettingsFor(s, true)
			}
			content = strings.ReplaceAll(content, ph, v)
		}
	}
	if removeRest {
		for _, ph := range rest {
			content = strings.ReplaceAll(content, ph, "")
		}
	}
	return content
}

// Render produit le vhost complet (build puis removeEmptyPlaceholders).
func Render(template string, s *Site) string {
	if s.PHP != nil {
		template = phpSocketCompat(template)
	}
	template = serverNameCompat(template, s) + aliasRedirectBlock(s)
	content := buildVhost(template, s, processorsFor(s.Type), true)
	if LoginLimitActive(s) {
		content = loginLimitPreamble(s) + content
	}
	if s.Suspended {
		content = Suspend(content, s.MCPSite != 0)
	}
	return content
}

// SuspendedPage : page servie aux visiteurs d'un site suspendu, posée par le paquet (un seul
// fichier, sans ressource externe ni information sur le site ou le serveur).
const SuspendedPage = "/usr/share/w3panel/suspended/index.html"

// SuspendedBlock : directives ajoutées au début de chaque bloc server d'un site suspendu
// (G-412, essayées sur nginx 1.26 et 1.28). « return 503 » au niveau du bloc server passe avant
// le choix des location, l'authentification HTTP, les règles d'adresses et PHP : rien du site
// n'est exécuté. error_page sert la page avec le code 503 (redirection interne en GET : un POST
// la reçoit aussi). Le défi ACME (HTTP-01) passe, pour qu'un certificat se renouvelle pendant
// la suspension. La page n'est servie que par error_page (internal), et sans l'authentification HTTP
// du site : la redirection interne repasse par elle, et le visiteur recevait une demande de mot de
// passe au lieu de la page (G-505).
//
// Accès MCP par le domaine du site (G-504) activé : il continue pendant la suspension, comme celui
// par l'adresse du panneau (suspendedMCPBlock).
const SuspendedBlock = `  # W3Panel: site suspended (G-412); removed on reactivation.
  error_page 503 /__w3panel_suspended.html;
  if ($uri !~ "^/(\.well-known/acme-challenge/|__w3panel_suspended\.html$)") { return 503; }
  location = /__w3panel_suspended.html {
    internal;
    satisfy all;
    allow all;
    auth_basic off;
    alias ` + SuspendedPage + `;
    add_header Cache-Control "no-store" always;
  }
`

// suspendedMCPBlock : SuspendedBlock qui laisse aussi passer system.SiteMCPPath.
var suspendedMCPBlock = strings.Replace(SuspendedBlock, `|__w3panel_suspended\.html$)`, `|__w3panel_suspended\.html$|`+strings.TrimPrefix(system.SiteMCPPath, "/")+`$)`, 1)

// serverOpenRe : ouverture d'un bloc server, seule en début de ligne (« { » éventuellement à la
// ligne suivante). Les « server adresse; » des blocs upstream ne sont pas des blocs.
var serverOpenRe = regexp.MustCompile(`(?m)^[ \t]*server\s*\{[ \t]*(?:\r?\n)?`)

// Suspend insère SuspendedBlock au début de chaque bloc server du vhost rendu (ports 80 et
// 443, redirection des domaines associés, blocs ajoutés à la main au modèle). Fonction pure :
// le modèle du site n'est jamais modifié, la réactivation rend simplement le vhost sans elle. mcp :
// accès MCP par le domaine du site activé.
func Suspend(content string, mcp bool) string {
	block := SuspendedBlock
	if mcp {
		block = suspendedMCPBlock
	}
	return serverOpenRe.ReplaceAllStringFunc(content, func(open string) string {
		if !strings.HasSuffix(open, "\n") {
			open += "\n" // « server { listen 80; … » sur une seule ligne
		}
		return open + block
	})
}

// legacyFastCGIPass : adresse TCP du pool PHP-FPM dans les anciens modèles.
const legacyFastCGIPass = "127.0.0.1:{{php_fpm_port}}"

// phpSocketCompat remplace l'adresse TCP du pool par son socket Unix (audit AC-3) : les
// pools n'écoutent plus en TCP, et un modèle personnalisé ou un vhost modifié à la main
// peut encore contenir l'ancienne forme.
func phpSocketCompat(template string) string {
	return strings.ReplaceAll(template, legacyFastCGIPass, "unix:{{php_fpm_socket}}")
}

// RenderNames applique seulement {{server_name}}, {{redirect_server_name}} et
// {{redirect_domain}} sans supprimer les autres jetons : texte enregistré dans
// site.vhost_template à la création du site, comme le PHP.
func RenderNames(template string, s *Site) string {
	p := commonProcessors()
	return buildVhost(template, s, map[string]processor{
		"{{server_name}}": p["{{server_name}}"], "{{redirect_server_name}}": p["{{redirect_server_name}}"], "{{redirect_domain}}": p["{{redirect_domain}}"],
	}, false)
}

// serverName : processeur ServerName, sans le nom « www1.<domaine> » autrefois ajouté au
// domaine nu et au « www » (non couvert par le certificat, G-076). Les domaines
// associés servis directement suivent le domaine principal, qui reste le premier nom
// ($server_name de nginx, G-344).
func serverName(s *Site) (string, bool) {
	name := s.RegistrableDomain
	if s.Subdomain != "" {
		name = s.Subdomain + "." + s.RegistrableDomain
	}
	names := append([]string{name}, s.Aliases...)
	return strings.TrimRight("server_name "+strings.Join(names, " ")+";", "/"), true
}

// serverNameLine : ligne « server_name <domaine>; » écrite en toutes lettres dans le vhost
// enregistré d'un site (RenderNames, à la création), seule sur sa ligne.
func serverNameLine(domain string) *regexp.Regexp {
	return regexp.MustCompile(`(?m)^([ \t]*)server_name[ \t]+` + regexp.QuoteMeta(domain) + `[ \t]*;[ \t]*$`)
}

// serverNameCompat : les vhosts enregistrés portent le nom du site en toutes lettres
// (RenderNames) ; quand le site a des domaines associés, ces lignes sont rendues comme le jeton
// {{server_name}} (G-344). Rien n'est réécrit en base, et un site sans domaine associé garde un
// rendu identique au caractère près. Une ligne modifiée à la main (autre nom, plusieurs noms)
// n'est pas touchée : HasServerName le signale.
func serverNameCompat(template string, s *Site) string {
	if len(s.Aliases) == 0 {
		return template
	}
	return serverNameLine(s.DomainName).ReplaceAllString(template, "${1}{{server_name}}")
}

// aliasRedirectBlock : bloc « server » des domaines associés redirigés en 301 vers le domaine
// principal (G-345), ajouté à la fin du vhost (même fichier, même certificat, défi ACME servi
// depuis la racine du site). Les autres jetons du bloc ({{root}}, certificat) sont rendus avec
// le reste du vhost ; vide sans alias redirigé : rendu inchangé.
func aliasRedirectBlock(s *Site) string {
	if len(s.RedirectAliases) == 0 || s.RedirectTemplate == "" {
		return ""
	}
	block := strings.ReplaceAll(s.RedirectTemplate, "{{redirect_server_name}}", "server_name "+strings.Join(s.RedirectAliases, " ")+";")
	block = strings.ReplaceAll(block, "{{redirect_domain}}", s.DomainName)
	return "\n# Domaines associés redirigés vers " + s.DomainName + " (W3Panel)\n" + block
}

// ServerNameToken : vhost enregistré où la ligne « server_name <domain>; » écrite à la création
// devient le jeton {{server_name}} (changement de domaine principal, G-361) ; inchangé sinon.
func ServerNameToken(template, domain string) string {
	return serverNameLine(domain).ReplaceAllString(template, "${1}{{server_name}}")
}

// HasServerName : le vhost enregistré d'un site sert son domaine par {{server_name}} ou par la
// ligne écrite à la création ; sinon les domaines associés ne peuvent pas y être ajoutés.
func HasServerName(template, domain string) bool {
	return strings.Contains(template, "{{server_name}}") || serverNameLine(domain).MatchString(template)
}

// redirectServerName renvoie le nom du serveur de redirection (www ou sans www).
func redirectServerName(s *Site) (string, bool) {
	var names []string
	if s.Subdomain == "" {
		names = append(names, "www."+s.RegistrableDomain)
	}
	if s.Subdomain == "www" {
		names = append(names, s.RegistrableDomain)
	}
	return strings.TrimRight("server_name "+strings.Join(names, " ")+";", "/"), true
}

// redirectDomain renvoie le domaine vers lequel rediriger.
func redirectDomain(s *Site) (string, bool) {
	if s.Subdomain == "" {
		return s.RegistrableDomain, true
	}
	return "www." + s.RegistrableDomain, true
}

// varnishEnabled indique si Varnish est actif pour le site.
func varnishEnabled(s *Site) bool {
	return s.VarnishCache && s.Varnish != nil && s.Varnish.Enabled
}

// phpSettings renvoie les directives PHP du site pour le vhost.
func phpSettingsFor(s *Site, strict bool) (string, bool) {
	p := s.PHP
	kv := [][2]string{
		{"error_log", fmt.Sprintf("/home/%s/logs/php/error.log", s.User)},
		{"memory_limit", p.MemoryLimit}, {"max_execution_time", p.MaxExecutionTime}, {"max_input_time", p.MaxInputTime},
		{"max_input_vars", p.MaxInputVars}, {"post_max_size", p.PostMaxSize}, {"upload_max_filesize", p.UploadMaxFileSize},
	}
	if s.PageCache {
		// Contrôleur du cache de pages (internal/pagecache.ControllerFile).
		kv = append(kv, [2]string{"auto_prepend_file", fmt.Sprintf("/home/%s/.wpanel-cache/controller.php", s.User)})
	} else if varnishEnabled(s) {
		kv = append(kv, [2]string{"auto_prepend_file", fmt.Sprintf("/home/%s/.varnish-cache/controller.php", s.User)})
	}
	var b strings.Builder
	for _, e := range kv {
		b.WriteString("\n" + e[0] + "=" + e[1] + ";")
	}
	// Configuration additionnelle : seules les lignes « clé=valeur; » sûres sont écrites (AE-8) ;
	// une ligne enregistrée avant ce contrôle et qui n'a pas cette forme est écartée.
	if safe, _ := SafeAdditionalConfiguration(p.AdditionalConfiguration, strict); safe != "" {
		b.WriteString("\n" + safe)
	}
	return b.String(), true
}

// phpSettings : valeur de {{php_settings}} dans la forme des modèles, entre guillemets doubles.
func phpSettings(s *Site) (string, bool) { return phpSettingsFor(s, false) }

// reverseProxyDirective : forme exacte des modèles de W3Panel pour le proxy inverse.
const reverseProxyDirective = "proxy_pass {{reverse_proxy_url}};"

// dynamicProxyPass : directives qui remplacent reverseProxyDirective quand l'adresse du proxy
// inverse désigne un nom d'hôte (G-218, LP-AUDIT-006). nginx résout un nom écrit en clair au
// chargement de sa configuration : un nom devenu introuvable faisait échouer « nginx -t », donc
// toute modification de vhost et tout renouvellement de certificat du serveur, et nginx ne
// redémarrait plus. Avec une variable dans proxy_pass, le nom est résolu à chaque requête par
// les serveurs de resolver : un nom introuvable ne donne qu'un 502 sur ce site.
//
// La cible garde le chemin de l'adresse, suivi de l'URI de la requête ($request_uri, arguments
// compris) : « https://hôte/base/ » sert /x par /base/x, comme la forme statique dans
// « location / ». ok faux (forme statique gardée) : adresse IP, aucun serveur DNS connu, ou
// adresse avec arguments (« ? »), qui ne se prolonge pas par $request_uri.
func dynamicProxyPass(rawURL string, resolvers []string) (string, bool) {
	if len(resolvers) == 0 || strings.ContainsAny(rawURL, "?$") {
		return "", false
	}
	scheme, rest, ok := strings.Cut(rawURL, "://")
	if !ok || (scheme != "http" && scheme != "https") {
		return "", false
	}
	hostPort, path, _ := strings.Cut(rest, "/")
	host := hostPort
	if strings.HasPrefix(hostPort, "[") {
		return "", false // adresse IPv6 entre crochets
	}
	if h, _, err := net.SplitHostPort(hostPort); err == nil {
		host = h
	}
	if _, err := netip.ParseAddr(host); err == nil || host == "" || strings.EqualFold(host, "localhost") {
		return "", false // adresse IP ou localhost (lu dans /etc/hosts au chargement) : rien à résoudre
	}
	target := scheme + "://" + hostPort
	if path = strings.TrimRight(path, "/"); path != "" {
		target += "/" + path
	}
	return "resolver " + strings.Join(resolvers, " ") + " valid=30s;\n    proxy_pass " + target + "$request_uri;", true
}

// phpSettingsQuoted : forme exacte des modèles de W3Panel, où la valeur est une chaîne nginx
// entre guillemets doubles (les apostrophes y sont de simples caractères).
const phpSettingsQuoted = `"{{php_settings}}"`

// Lignes de la configuration PHP additionnelle, « clé=valeur; ». La valeur est insérée dans le
// vhost : elle ne peut contenir ni guillemet (fin de la chaîne), ni antislash (échappement), ni
// accolade ou « ; » (blocs et directives), ni « $ » (variable nginx), ni caractère de contrôle
// (AE-8). Hors de la forme phpSettingsQuoted (vhost écrit à la main), l'apostrophe aussi est
// refusée : elle fermerait une chaîne entre apostrophes.
var (
	phpDirectiveRe       = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]*[ \t]*=[^"\\{};$\x00-\x1f\x7f]*;$`)
	phpDirectiveStrictRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]*[ \t]*=[^'"\\{};$\x00-\x1f\x7f]*;$`)
)

// lockedPHPSettings : réglages du pool que la configuration additionnelle d'un site ne peut pas
// changer (G-190). PHP_VALUE, envoyé par nginx, remplace au pool même ses php_admin_value :
// « open_basedir=/ » y rendait tout le système lisible (essai du 22 nov. 2026 sur la VM).
var lockedPHPSettings = map[string]bool{
	"open_basedir": true, "upload_tmp_dir": true, "sys_temp_dir": true, "user_ini.filename": true,
	"disable_functions": true, "disable_classes": true,
}

// LockedPHPSetting : la ligne « clé=valeur; » vise un réglage verrouillé du pool.
func LockedPHPSetting(line string) bool {
	key, _, _ := strings.Cut(line, "=")
	return lockedPHPSettings[strings.ToLower(strings.TrimSpace(key))]
}

// ValidPHPDirective indique si une ligne de configuration PHP additionnelle peut être écrite
// dans un vhost (strict : hors de la forme entre guillemets doubles). Les réglages verrouillés
// du pool (lockedPHPSettings) sont refusés.
func ValidPHPDirective(line string, strict bool) bool {
	if len(line) > 1024 || LockedPHPSetting(line) {
		return false
	}
	if strict {
		return phpDirectiveStrictRe.MatchString(line)
	}
	return phpDirectiveRe.MatchString(line)
}

// SafeAdditionalConfiguration renvoie les lignes sûres de la configuration PHP additionnelle
// (vide ou « 0 » : rien, comme empty() de PHP) et le nombre de lignes écartées.
func SafeAdditionalConfiguration(conf string, strict bool) (string, int) {
	if conf == "" || conf == "0" {
		return "", 0
	}
	var keep []string
	dropped := 0
	for _, line := range strings.Split(conf, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "":
		case ValidPHPDirective(line, strict):
			keep = append(keep, line)
		default:
			dropped++
		}
	}
	return strings.Join(keep, "\n"), dropped
}

// varnishProxyPass renvoie l'adresse proxy_pass de Varnish (contrôlée).
func varnishProxyPass(s *Site) (string, bool) {
	if !s.VarnishCache {
		return "", false
	}
	value := "http://127.0.0.1:8080"
	if varnishEnabled(s) && s.Varnish.HasServer {
		value = "http://" + strings.TrimRight(strings.TrimLeft(s.Varnish.Server, "/"), "/")
	}
	return "proxy_pass " + value + ";", true
}

// settings : processeur Settings du PHP (basic auth, Cloudflare, robots et IP bloqués). Robots
// et IP bloqués écrits même quand la basic auth est active (G-109) : le PHP les omettait alors
// (constat C93), ce qui les rendait sans effet sans que rien ne le dise ; ces « if … return »
// sont évalués en phase de réécriture, avant auth_basic : une adresse bloquée est refusée même
// si elle est dans la liste blanche de la basic auth. PageSpeed est retiré (G-039) : nginx
// n'a pas ce module et refuserait toute directive « pagespeed ». Pare-feu
// applicatif (G-101) : inclusion de sa configuration, à la fin ; {{settings}} n'est que dans
// le bloc 443 des modèles, seul bloc analysé (adresse du client et corps vus avant Varnish),
// et les vhosts déjà enregistrés en profitent sans changement.
func settings(s *Site) (string, bool) {
	var elements []string
	active := s.BasicAuth != nil && s.BasicAuth.Active
	if active {
		var b strings.Builder
		if s.BasicAuth.WhitelistedIPs != "" && s.BasicAuth.WhitelistedIPs != "0" {
			b.WriteString("  satisfy any;\n")
			for _, ip := range strings.Split(s.BasicAuth.WhitelistedIPs, ",") {
				b.WriteString("  allow " + ip + ";\n")
			}
			b.WriteString("  deny all;\n")
		}
		b.WriteString("  auth_basic \"Restricted Area\";\n")
		b.WriteString("  auth_basic_user_file " + basicAuthDir + "/" + s.key() + ";")
		elements = append(elements, b.String())
	}
	if s.CloudflareOnly {
		elements = append(elements, CloudflareOnlyRule)
	}
	if bots := unique(mapStrings(s.BlockedBots, func(n string) string { return strings.ReplaceAll(strings.ToLower(n), " ", `\s`) })); len(bots) > 0 {
		elements = append(elements, fmt.Sprintf("  if ($http_user_agent ~* (%s)) {\n    return 444;\n  }", strings.Join(bots, "|")))
	}
	if ips := unique(s.BlockedIPs); len(ips) > 0 {
		// $remote_addr : adresse du visiteur, Cloudflare compris (real_ip, G-107).
		elements = append(elements, fmt.Sprintf("  if ($remote_addr ~ \"^(%s)$\") {\n    return 403;\n  }", strings.Join(ips, "|")))
	}
	if LoginLimitActive(s) {
		elements = append(elements, LoginLimitDirective(s.key(), s.LoginLimit.Attempts))
	}
	if s.WAF {
		elements = append(elements, WAFInclude(s.key()))
	}
	if s.MCPSite != 0 {
		elements = append(elements, SiteMCPBlock(s.MCPSite, active))
	}
	return strings.Join(elements, "\n\n"), true
}

// CloudflareOnlyRule : filtre d'un site « Cloudflare seulement » (G-107). Jugé sur l'adresse
// de connexion ($wpanel_cloudflare, bloc geo de conf.d/w3panel.conf) : avec real_ip,
// « allow »/« deny » (inclusion de /etc/nginx/cloudflare/ips jusqu'à la 0.4.15) verraient
// l'adresse du visiteur et refuseraient tout. Phase de réécriture du serveur : la connexion
// directe est refusée avant le pare-feu applicatif et l'authentification HTTP.
const CloudflareOnlyRule = "  if ($wpanel_cloudflare = 0) {\n    return 403;\n  }"

// SiteMCPBlock : bloc de {{settings}} qui confie https://<domaine du site>/mcp au panneau (G-504),
// pour le site d'identifiant id. « location = » l'emporte sur toutes les autres règles du vhost ;
// « /mcp/ » et le reste vont toujours au site.
//
// Les adresses et les robots bloqués, et « Cloudflare seulement », valent toujours : ce sont des
// « if » du bloc server. L'authentification HTTP du site (basicAuth) est levée, pour cette adresse
// seulement : elle se sert du même en-tête que le jeton, qui la remplace.
//
// Les en-têtes de l'adresse et du site sont remplacés, jamais ajoutés : le client ne choisit ni
// l'un ni l'autre. Les cookies du site ne vont pas au panneau. Délai de lecture : l'installation de
// Node.js peut durer trois minutes. Corps : 12 Mio au plus dans le module, et un peu de marge.
func SiteMCPBlock(id int64, basicAuth bool) string {
	auth := ""
	if basicAuth {
		auth = "    satisfy all;\n    allow all;\n    auth_basic off;\n"
	}
	return "  # W3Panel: MCP access through the domain of the site (G-504); generated lines.\n" +
		"  location = " + system.SiteMCPPath + " {\n" + auth +
		"    client_max_body_size 13m;\n" +
		"    proxy_http_version 1.1;\n" +
		"    proxy_set_header Host $host;\n" +
		"    proxy_set_header Connection \"\";\n" +
		"    proxy_set_header Cookie \"\";\n" +
		"    proxy_set_header X-Real-IP $remote_addr;\n" +
		fmt.Sprintf("    proxy_set_header %s %d;\n", system.SiteMCPHeader, id) +
		"    proxy_connect_timeout 5s;\n" +
		"    proxy_read_timeout 300s;\n" +
		"    proxy_intercept_errors off;\n" +
		"    proxy_cache off;\n" +
		"    proxy_pass http://unix:" + system.SiteMCPSocket + ":" + system.SiteMCPPath + ";\n" +
		"  }"
}

// siteMCPLocationRe : bloc de l'adresse exacte system.SiteMCPPath.
var siteMCPLocationRe = regexp.MustCompile(`(?m)^[^#\n]*\blocation\s*=\s*` + regexp.QuoteMeta(system.SiteMCPPath) + `\s*\{`)

// OwnSiteMCPLocation : le vhost rendu a, en plus de SiteMCPBlock, sa propre règle pour cette
// adresse : nginx refuse deux fois la même dans un bloc server.
func OwnSiteMCPLocation(content string) bool {
	return len(siteMCPLocationRe.FindAllString(content, 2)) > 1
}

// WAFInclude : ligne qui inclut la configuration du pare-feu applicatif d'un site.
func WAFInclude(domain string) string {
	return "  include " + system.WAFActiveFile(domain) + ";"
}

// mapStrings applique f à chaque chaîne.
func mapStrings(in []string, f func(string) string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = f(s)
	}
	return out
}

// unique : array_unique (premier gardé, ordre conservé).
func unique(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// ValidVarnishServer : « hôte:port » recopié dans « proxy_pass http://<serveur>; » :
// adresse IP littérale (IPv6 entre crochets) ou localhost, port 1–65535, forme canonique.
// Le fichier ~/.varnish-cache/settings.json est modifiable par l'utilisateur du site : une
// autre valeur permettrait d'insérer des directives dans le vhost.
func ValidVarnishServer(server string) bool {
	host, port, err := net.SplitHostPort(server)
	if err != nil {
		return false
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return false
	}
	if host == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.Zone() == "" && net.JoinHostPort(a.String(), port) == server
}

// CacheZoneName : zone du cache de pages d'un site, déclarée par « w3panel-root cache
// zones » (même nom que rootop.CacheZoneName, vérifié par TestContractCache). key : compte du
// site (« w3site_<compte> », G-358) ou domaine d'un site non migré (« w3cache_<domaine, points
// en _> ») ; préfixes distincts : un compte « a_b » ne prend pas la zone du domaine « a.b ».
func CacheZoneName(key string) string {
	if !strings.Contains(key, ".") {
		return "w3site_" + key
	}
	return "w3cache_" + strings.ReplaceAll(key, ".", "_")
}

// pageCache : directives du cache de pages, dans la location du PHP (todo_cache-nginx.md,
// essai G-324). Rien n'entre en cache sans X-Accel-Expires du contrôleur du site (aucun
// fastcgi_cache_valid) ; jamais pour un visiteur connecté, un POST ou un en-tête Authorization
// ($wpanel_cache_skip), ni pour un statut hors de la liste ($wpanel_cache_bad_status) : maps de
// conf.d/w3panel.conf. Page périmée servie pendant son recalcul, un seul appel au PHP par page
// absente.
func pageCache(s *Site) (string, bool) {
	if !s.PageCache {
		return "", true
	}
	return "fastcgi_cache " + CacheZoneName(s.key()) + ";\n" +
		"    fastcgi_cache_key \"$scheme$host$request_uri\";\n" +
		"    fastcgi_cache_methods GET HEAD;\n" +
		"    fastcgi_cache_bypass $wpanel_cache_skip;\n" +
		"    fastcgi_no_cache $wpanel_cache_skip $wpanel_cache_bad_status;\n" +
		"    fastcgi_cache_use_stale updating error timeout;\n" +
		"    fastcgi_cache_background_update on;\n" +
		"    fastcgi_cache_lock on;", true
}

// pageCachePurge : adresse de purge du site entier, dans le bloc du port 80, pour le contrôleur du
// site : depuis la machine seulement, avec le jeton du site ($wpanel_purge_token,
// conf.d/w3panel-cache.conf en 600 root : les vhosts sont lisibles par tous). Clé partielle
// « https$host/* » : tout le site (décision de l'utilisateur du 29 nov. 2026).
func pageCachePurge(s *Site) (string, bool) {
	if !s.PageCache {
		return "", true
	}
	return "  # Purge du cache de pages par le contrôleur du site : locale, avec le jeton du site.\n" +
		"  location ~ ^/\\.wpanel-cache-purge(/.*)$ {\n" +
		"    allow 127.0.0.1;\n" +
		"    allow ::1;\n" +
		"    deny all;\n" +
		"    if ($http_x_wpanel_purge_token = \"\") {\n" +
		"      return 403;\n" +
		"    }\n" +
		"    if ($http_x_wpanel_purge_token != $wpanel_purge_token) {\n" +
		"      return 403;\n" +
		"    }\n" +
		"    fastcgi_cache_purge " + CacheZoneName(s.key()) + " \"https$host$1\";\n" +
		"  }", true
}
