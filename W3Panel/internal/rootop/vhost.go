package rootop

import (
	"fmt"
	"regexp"
	"strings"
)

// Contrôle du contenu d'un vhost, du côté root (audit AE-7, lot 3).
//
// Le processus maître de nginx tourne en root : c'est lui qui ouvre les journaux cités par un
// vhost, lit les fichiers inclus et les certificats, crée les dossiers temporaires. Écrire le
// vhost au bon endroit ne suffit donc pas : « access_log /etc/cron.d/x » fait créer et remplir
// une tâche cron par root, « include /etc/shadow » fait afficher le fichier par « nginx -t ».
//
// Décision de l'utilisateur (19 nov. 2026) : le contrôle vaut aussi pour l'administrateur, mais
// ne touche qu'à ce qui fait agir root sur des fichiers du système. Tout le reste est libre
// (location, root, alias, rewrite, return, proxy_pass, fastcgi_pass, en-têtes, délais, tampons,
// auth_basic_user_file, listen, server_name). Depuis G-215, c'est le seul contrôle du
// contenu, pour l'administrateur comme pour le gestionnaire de sites, dans le panneau et l'API.
//
// Règles :
//   - au niveau du fichier (bloc http de nginx) : server, map, upstream et limit_req_zone
//     seulement ;
//   - access_log, error_log : « off » (access_log), /dev/null, ou un fichier du dossier de
//     journaux d'un site, /var/log/w3panel/nginx/<compte d'un site>/<nom>.log ;
//   - include : fastcgi_params, scgi_params, uwsgi_params et le fichier du pare-feu applicatif
//     du site ;
//   - ssl_certificate, ssl_certificate_key : le certificat et la clé du site ; les autres
//     fichiers lus par root (ssl_trusted_certificate, ssl_dhparam, proxy_ssl_certificate…) sont
//     refusés ;
//   - dossiers temporaires et de cache (*_temp_path, *_cache_path) : refusés ;
//   - modsecurity*, perl*, js_*, lua et les directives du niveau principal : refusés ;
//   - fastcgi_cache (et fastcgi_cache_purge), proxy_cache : « off » ou la zone du site
//     seulement, écrite en toutes lettres (nginx accepte une variable, qui pourrait nommer la
//     zone d'un autre site). Une zone est déclarée pour l'un des deux modules, jamais les deux :
//     cache de pages d'un site PHP, ou cache d'un reverse proxy tenu par un module (G-483) ;
//     scgi_cache, uwsgi_cache : « off » (aucune zone de ces modules n'est déclarée).

// Dossiers et fichiers cités par un vhost.
// Dossier des données du panneau (G-313) : /opt/w3panel depuis la 0.8.0 ; avant, /home/wpanel,
// qui reste un lien vers le nouveau dossier sur les serveurs migrés. Chemins fixés côté root :
// jamais lus dans la configuration, que le compte du panneau peut lire.
const (
	PanelDataDir       = "/opt/w3panel"
	LegacyPanelDataDir = "/home/wpanel"
)

const (
	nginxLogRoot  = "/var/log/w3panel/nginx"
	sslDir        = "/etc/nginx/ssl-certificates"
	wafActiveDir  = "/etc/nginx/modsecurity/active"
	panelCertDir  = PanelDataDir + "/services/nginx/ssl-certificates"
	maxVhostDepth = 16
)

// siteLogRe : journal d'un site, <compte>/<nom>.log sous nginxLogRoot.
var siteLogRe = regexp.MustCompile(`^` + nginxLogRoot + `/([a-z_][a-z0-9_-]{0,31})/([A-Za-z0-9][A-Za-z0-9._-]{0,63}\.log)$`)

// topLevel : directives permises au niveau du fichier (bloc http de nginx). true : bloc.
var topLevel = map[string]bool{"server": true, "map": true, "upstream": true, "limit_req_zone": false}

// includable : fichiers de paramètres livrés avec nginx (dans /etc/nginx, à root).
var includable = map[string]bool{"fastcgi_params": true, "scgi_params": true, "uwsgi_params": true}

// refusedDirectives : directives refusées partout. Fichiers lus par le processus root à la
// lecture de la configuration (autorités, paramètres DH, mots de passe de clé, listes de
// révocation, tickets de session, feuilles XSLT : un fichier qui n'a pas la forme attendue est
// cité dans le message d'erreur de « nginx -t »), commandes OpenSSL libres, et réglages du
// niveau principal, qui n'ont rien à faire dans un vhost.
var refusedDirectives = toSet(
	"ssl_trusted_certificate", "ssl_client_certificate", "ssl_dhparam", "ssl_password_file", "ssl_crl", "ssl_stapling_file",
	"ssl_session_ticket_key", "ssl_conf_command", "ssl_engine", "ssl_ech_file",
	"xslt_stylesheet", "xml_entities",
	// quic_host_key : fichier lu par root au chargement (G-203, AG-17).
	"quic_host_key",
	"load_module", "user", "pid", "lock_file", "env", "daemon", "master_process", "working_directory",
)

// refusedSuffixes, refusedPrefixes : familles de directives refusées (proxy_ssl_certificate,
// grpc_ssl_trusted_certificate, fastcgi_temp_path, proxy_cache_path, modsecurity_rules_file,
// js_import, perl_require, content_by_lua_block…).
var (
	refusedSuffixes = []string{"_ssl_certificate", "_ssl_certificate_key", "_ssl_trusted_certificate", "_ssl_crl", "_ssl_password_file",
		"_ssl_conf_command", "_ssl_key_log", "_temp_path", "_cache_path", "_by_lua", "_by_lua_block", "_by_lua_file"}
	refusedPrefixes = []string{"modsecurity", "perl", "js_", "lua_", "ssl_key_log"}
)

// toSet construit un ensemble de chaînes.
func toSet(items ...string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, i := range items {
		m[i] = true
	}
	return m
}

// vhostRules : ce que le vhost contrôlé peut citer.
type vhostRules struct {
	// domain : domaine du site (certificat, fichier du pare-feu applicatif). Vide : aucun
	// (vhost du domaine du panneau).
	domain string
	// panelCert : le certificat et la clé peuvent aussi être ceux du domaine du panneau,
	// dans panelCertDir.
	panelCert bool
	// siteAccount dit si un nom est le compte d'un site (dossier de journaux permis).
	siteAccount func(name string) bool
}

// checkVhost contrôle une configuration nginx destinée à /etc/nginx/sites-enabled. Erreur de
// refus : première directive refusée, avec sa ligne.
func checkVhost(content []byte, r vhostRules) error {
	stmts, err := lexNginx(content)
	if err != nil {
		return refuse("vhost : %v", err)
	}
	depth := 0
	for _, s := range stmts {
		if s.end {
			if depth == 0 {
				return refuse("vhost, ligne %d : « } » sans bloc ouvert", s.line)
			}
			depth--
			continue
		}
		name, args := s.words[0], s.words[1:]
		if depth == 0 {
			block, ok := topLevel[name]
			if !ok || block != s.block {
				return refuse("vhost, ligne %d : %q n'est pas permis hors d'un bloc server (seuls server, map, upstream et limit_req_zone le sont)", s.line, name)
			}
		}
		if err := r.checkDirective(name, args); err != nil {
			return refuse("vhost, ligne %d : %v", s.line, err)
		}
		if s.block {
			if depth++; depth > maxVhostDepth {
				return refuse("vhost, ligne %d : blocs trop imbriqués", s.line)
			}
		}
	}
	if depth != 0 {
		return refuse("vhost : « } » manquant")
	}
	return nil
}

// directiveNameRe : nom d'une directive de nginx (lettres minuscules, chiffres, « _ » : nginx
// compare les noms tels quels). Un premier mot d'une autre forme n'est pas une directive : c'est
// une clé d'un bloc map, types ou upstream (valeur, expression régulière, type MIME), ou un mot
// que nginx refusera lui-même.
var directiveNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// checkDirective applique les règles à une directive (où qu'elle soit dans le fichier).
func (r vhostRules) checkDirective(name string, args []string) error {
	if !directiveNameRe.MatchString(name) {
		return nil
	}
	switch name {
	case "access_log":
		if len(args) == 1 && args[0] == "off" {
			return nil
		}
		return r.checkLog(name, args)
	case "error_log":
		return r.checkLog(name, args)
	case "include":
		if len(args) == 1 && (includable[args[0]] || (r.domain != "" && args[0] == wafActiveDir+"/"+r.domain+".conf")) {
			return nil
		}
		return fmt.Errorf("include n'accepte que fastcgi_params, scgi_params, uwsgi_params et le fichier du pare-feu applicatif du site")
	case "ssl_certificate", "ssl_certificate_key":
		return r.checkCert(name, args)
	case "fastcgi_cache", "proxy_cache", "scgi_cache", "uwsgi_cache":
		return r.checkCacheZone(name, args, false)
	case "fastcgi_cache_purge", "proxy_cache_purge", "scgi_cache_purge", "uwsgi_cache_purge":
		return r.checkCacheZone(name, args, true)
	case "listen":
		// Socket Unix : créé par le processus root de nginx, ouvert à tous (G-203, AG-17). Les
		// sites écoutent sur des ports.
		if len(args) > 0 && strings.HasPrefix(strings.ToLower(args[0]), "unix:") {
			return fmt.Errorf("listen : socket Unix refusé dans un vhost (créé par root, ouvert à tous)")
		}
		return nil
	}
	if refusedDirectives[name] {
		return fmt.Errorf("la directive %q n'est pas permise dans un vhost (fichier lu ou écrit par root, ou réglage du serveur)", name)
	}
	for _, p := range refusedPrefixes {
		if strings.HasPrefix(name, p) {
			return fmt.Errorf("la directive %q n'est pas permise dans un vhost", name)
		}
	}
	for _, s := range refusedSuffixes {
		if strings.HasSuffix(name, s) {
			return fmt.Errorf("la directive %q n'est pas permise dans un vhost (fichier ou dossier ouvert par root)", name)
		}
	}
	return nil
}

// checkLog : journal dans le dossier de journaux d'un site, ou /dev/null.
func (r vhostRules) checkLog(name string, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%s sans fichier", name)
	}
	if args[0] == "/dev/null" {
		return nil
	}
	m := siteLogRe.FindStringSubmatch(args[0])
	if m == nil || strings.Contains(args[0], "..") {
		return fmt.Errorf("%s n'accepte qu'un fichier de %s/<compte du site>/ (ou /dev/null)", name, nginxLogRoot)
	}
	if r.siteAccount == nil || !r.siteAccount(m[1]) {
		return fmt.Errorf("%s : %q n'est pas le compte d'un site", name, m[1])
	}
	return nil
}

// panelCertRe : certificat ou clé du domaine du panneau, dans le dossier du panneau ou à son
// ancien chemin (/home/wpanel, lien vers /opt/w3panel après la migration de G-313) : un vhost
// écrit avant la migration cite encore l'ancien.
var panelCertRe = regexp.MustCompile(`^(` + regexp.QuoteMeta(panelCertDir) + `|` + regexp.QuoteMeta(LegacyPanelDataDir+"/services/nginx/ssl-certificates") + `)/[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// checkCert : certificat et clé du site (ou du domaine du panneau).
func (r vhostRules) checkCert(name string, args []string) error {
	ext := ".crt"
	if name == "ssl_certificate_key" {
		ext = ".key"
	}
	if len(args) == 1 {
		if r.domain != "" && args[0] == sslDir+"/"+r.domain+ext {
			return nil
		}
		if r.panelCert && panelCertRe.MatchString(args[0]) && !strings.Contains(args[0], "..") {
			return nil
		}
	}
	if r.domain == "" {
		return fmt.Errorf("%s n'accepte qu'un fichier de %s", name, panelCertDir)
	}
	return fmt.Errorf("%s n'accepte que %s/%s%s (un autre certificat s'installe par la page des certificats)", name, sslDir, r.domain, ext)
}

// checkCacheZone : zone de cache citée par un vhost (todo_cache-nginx.md, lot C1). Les zones
// sont déclarées par « w3panel-root cache zones », une par site, nommées d'après le domaine :
// un vhost ne peut lire ni remplir que la sienne, par fastcgi_cache ou par proxy_cache. purge : forme « on|off [from …] » du module de
// purge (zone du bloc, déjà contrôlée) ou « <zone> <clé> ».
func (r vhostRules) checkCacheZone(name string, args []string, purge bool) error {
	if len(args) == 0 {
		return fmt.Errorf("%s sans valeur", name)
	}
	if args[0] == "off" || (purge && args[0] == "on") {
		return nil
	}
	// Modules dont une zone peut être déclarée : fastcgi (cache de pages) et proxy (reverse proxy
	// tenu par un module, G-483). nginx libre n'a pas de purge pour le second.
	zoned := strings.HasPrefix(name, "fastcgi_") || name == "proxy_cache"
	if r.domain != "" && zoned && args[0] == CacheZoneName(r.domain) && (purge || len(args) == 1) {
		return nil
	}
	if r.domain == "" || !zoned {
		return fmt.Errorf("%s n'accepte que « off » dans ce vhost", name)
	}
	return fmt.Errorf("%s n'accepte que « off » ou la zone du site, %s", name, CacheZoneName(r.domain))
}
