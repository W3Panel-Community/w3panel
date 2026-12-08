package rootop

// Services, nginx, pare-feu et fuseau horaire (audit AE-7, lot 2). Le panneau lançait
// systemctl, nginx, ufw et timedatectl en root avec des arguments libres : un compte wpanel
// compromis lançait « systemctl link » ou « edit » sur une unité à lui, « nginx -c » sur un
// fichier à lui, ou « ufw reset ». w3panel-root ne garde que les opérations dont le panneau
// se sert, sur des listes fermées.

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Programmes lancés (chemins Debian et Ubuntu, usrmerge).
const (
	progSystemctl   = "/usr/bin/systemctl"
	progNginx       = "/usr/sbin/nginx"
	progUfw         = "/usr/sbin/ufw"
	progTimedatectl = "/usr/bin/timedatectl"
)

// RedisUnitPrefix : unité modèle du Redis d'un site (packaging/systemd/w3panel-redis@.service).
// L'instance est lancée sous le compte donné après « @ » : seul le compte d'un site est accepté
// (« w3panel-redis@root » lancerait un Redis en root).
const RedisUnitPrefix = "w3panel-redis@"

// AdminerSQLiteUnitPrefix : Adminer des bases SQLite liées d'un site
// (packaging/systemd/w3panel-adminer-sqlite@.service), lancé sous le compte donné après « @ » :
// seul le compte d'un site est accepté, comme pour son Redis.
const AdminerSQLiteUnitPrefix = "w3panel-adminer-sqlite@"

// AppProxyUnitPrefix, AppProxyUnitSuffix : porte de l'application d'un site
// (packaging/systemd/w3panel-app@.socket, G-217). Le relais est lancé sous le compte donné
// après « @ » : seul le compte d'un site est accepté, comme pour son Redis.
// AppPortUnitPrefix : porte d'une application en mode port (w3panel-app-port@.socket,
// G-266), même règle.
const (
	AppProxyUnitPrefix = "w3panel-app@"
	AppPortUnitPrefix  = "w3panel-app-port@"
	AppProxyUnitSuffix = ".socket"
)

// appProxyAccount : compte et préfixe de la porte d'application nommée par unit, en mode socket
// ou en mode port (ok faux : autre unité).
func appProxyAccount(unit string) (account, prefix string, ok bool) {
	for _, p := range []string{AppProxyUnitPrefix, AppPortUnitPrefix} {
		if rest, found := strings.CutPrefix(unit, p); found {
			account, ok = strings.CutSuffix(rest, AppProxyUnitSuffix)
			return account, p, ok
		}
	}
	return "", "", false
}

// PHPFPMSiteUnitRe : service PHP-FPM d'un site (packaging/systemd/w3panel-php-fpm@.service,
// G-268) : « w3panel-php-fpm@<version>-<clé>.service », clé : compte du site, ou domaine d'un
// site non migré (site.Site.FPMKey, G-358).
var PHPFPMSiteUnitRe = regexp.MustCompile(`^w3panel-php-fpm@((?:5\.6|7\.[0-4]|8\.[0-5]))-` + keyPat + `\.service$`)

// sitePoolUnit contrôle le service PHP-FPM d'un site : son pool existe dans PHPFPMSiteDir et
// appartient au compte d'un site. Pool absent : seul l'arrêt est permis (rejouable). Pool
// orphelin, dont le compte n'existe plus du tout (L368, G-366) : seul l'arrêt aussi ; un compte
// présent qui n'est pas celui d'un site reste refusé.
func (h *Host) sitePoolUnit(verb, unit string) (bool, error) {
	m := PHPFPMSiteUnitRe.FindStringSubmatch(unit)
	if m == nil {
		return false, nil
	}
	content, err := os.ReadFile(h.fs(PHPFPMSiteDir + "/" + m[1] + "/" + m[2] + ".conf"))
	if err != nil {
		if verb == "disable-now" && errors.Is(err, fs.ErrNotExist) {
			return true, nil
		}
		return true, refuse("%s : pool du site absent ou illisible", unit)
	}
	u := poolUserRe.FindSubmatch(content)
	if u == nil {
		return true, refuse("%s : pool sans compte", unit)
	}
	acc, err := h.load()
	if err != nil {
		return true, err
	}
	if verb == "disable-now" && acc.absent(string(u[1])) {
		return true, nil
	}
	if _, err := acc.site(string(u[1])); err != nil {
		return true, err
	}
	// Service au nom d'un compte (G-358) : celui du compte du pool.
	if !strings.Contains(m[2], ".") && m[2] != string(u[1]) {
		return true, refuse("%s : le pool appartient au compte %s", unit, u[1])
	}
	return true, nil
}

// DefaultZoneinfoDir : fuseaux horaires connus de la machine (paquet tzdata).
const DefaultZoneinfoDir = "/usr/share/zoneinfo"

// serviceVerbs : opération reçue du panneau → arguments de systemctl, avant l'unité.
var serviceVerbs = map[string][]string{
	"reload":      {"reload", "--"},
	"restart":     {"restart", "--"},
	"enable-now":  {"enable", "--now", "--"},
	"disable-now": {"disable", "--now", "--"},
	// try-reload : sshd relit sa configuration s'il tourne (sessions ouvertes gardées) ; lancé
	// par ssh.socket (Ubuntu 24.04 et plus) et arrêté, il la lira à son prochain démarrage.
	"try-reload": {"try-reload-or-restart", "--"},
}

// fixedUnits : services de la machine et opérations permises sur chacun. Ce sont ceux de la
// page des services de l'administration (hostadmin.Units), plus l'arrêt définitif du Redis
// commun. Les services de W3Panel lui-même, ssh, cron et le reste du système n'y sont pas.
var fixedUnits = map[string][]string{
	"nginx":        {"reload", "restart"},
	"mariadb":      {"restart"},
	"postgresql":   {"restart"},
	"proftpd":      {"restart"},
	"redis-server": {"restart", "disable-now"},
	// sshd : fichier des comptes SFTP relu (G-130) ; jamais restart, stop ni disable.
	"ssh": {"try-reload"},
	// Serveur ACME-DNS (G-191) : activé ou arrêté depuis Paramètres > ACME-DNS.
	"w3panel-acmedns": {"enable-now", "disable-now", "restart"},
}

// phpUnitRe : PHP-FPM d'une version (« php8.4-fpm »), rechargé à chaque changement de pool.
var phpUnitRe = regexp.MustCompile(`^php[5-9]\.[0-9]-fpm$`)

// cleanArgs refuse un argument avec un caractère de contrôle.
func cleanArgs(args []string) error {
	for _, a := range args {
		if strings.ContainsAny(a, "\x00\n\r") {
			return refuse("argument avec caractère de contrôle")
		}
	}
	return nil
}

// Service exécute une opération sur un service : args est la ligne reçue après « service ».
//
//	reload|restart|enable-now|disable-now <unité>
//	reboot
//
// Renvoie le code de sortie ; une erreur ErrRefused signifie que rien n'a été lancé.
func (h *Host) Service(args []string) (int, error) {
	if err := cleanArgs(args); err != nil {
		return CodeRefused, err
	}
	if len(args) == 1 && args[0] == "reboot" {
		return h.Run(progSystemctl, []string{"reboot"}, nil)
	}
	if len(args) == 5 && args[0] == "limits" {
		return h.serviceLimits(args[1], args[2:])
	}
	if len(args) != 2 {
		return CodeRefused, refuse("service : opération et unité attendues")
	}
	verb, unit := args[0], args[1]
	prefix, ok := serviceVerbs[verb]
	if !ok {
		return CodeRefused, refuse("opération %q inconnue", verb)
	}
	if err := h.unitAllowed(verb, unit); err != nil {
		return CodeRefused, err
	}
	code, err := h.Run(progSystemctl, append(slices.Clone(prefix), unit), nil)
	// Porte d'une application (G-217) : à l'arrêt, le relais encore en vie est arrêté aussi
	// (disable --now n'arrête que la porte).
	if account, prefix, ok := appProxyAccount(unit); ok && verb == "disable-now" && err == nil && code == 0 {
		return h.Run(progSystemctl, []string{"stop", "--", prefix + account + ".service"}, nil)
	}
	return code, err
}

// unitAllowed dit si l'opération est permise sur l'unité : service de fixedUnits, PHP-FPM
// d'une version, Redis, Adminer SQLite ou porte d'application (G-217, mode port : G-266) du
// compte d'un site.
func (h *Host) unitAllowed(verb, unit string) error {
	if isPool, err := h.sitePoolUnit(verb, unit); isPool {
		if err != nil {
			return err
		}
		if verb != "enable-now" && verb != "disable-now" && verb != "reload" && verb != "restart" {
			return refuse("%s : opération refusée sur %q", verb, unit)
		}
		return nil
	}
	if verbs, ok := fixedUnits[unit]; ok {
		if !slices.Contains(verbs, verb) {
			return refuse("%s : opération refusée sur %q", verb, unit)
		}
		return nil
	}
	if phpUnitRe.MatchString(unit) {
		if verb != "reload" && verb != "restart" {
			return refuse("%s : opération refusée sur %q", verb, unit)
		}
		return nil
	}
	account, _, isProxy := appProxyAccount(unit)
	if isProxy {
		// Porte d'une application : activée ou arrêtée, rien d'autre.
		if verb != "enable-now" && verb != "disable-now" {
			return refuse("%s : opération refusée sur %q", verb, unit)
		}
	} else {
		var ok bool
		if account, ok = strings.CutPrefix(unit, RedisUnitPrefix); !ok {
			if account, ok = strings.CutPrefix(unit, AdminerSQLiteUnitPrefix); !ok {
				return refuse("unité %q hors de la liste", unit)
			}
		}
		// Redis ou Adminer SQLite d'un site : lancé, relancé ou arrêté, rien d'autre (ni
		// reload, ni try-reload).
		if verb != "enable-now" && verb != "restart" && verb != "disable-now" {
			return refuse("%s : opération refusée sur %q", verb, unit)
		}
	}
	if err := checkName(account); err != nil {
		return err
	}
	acc, err := h.load()
	if err != nil {
		return err
	}
	// Arrêt rejouable : le compte d'un site déjà supprimé n'a plus d'instance à lancer, l'arrêt
	// ne peut rien ouvrir. Un compte présent doit être celui d'un site, quelle que soit
	// l'opération.
	if _, present := acc.users[account]; !present && verb == "disable-now" {
		return nil
	}
	_, err = acc.site(account)
	return err
}

// Nginx : « nginx test » seulement (nginx -t, sans autre option : « -c », « -g » et « -s »
// feraient lire un fichier choisi, poser une directive ou arrêter le service).
func (h *Host) Nginx(args []string) (int, error) {
	if err := cleanArgs(args); err != nil {
		return CodeRefused, err
	}
	if len(args) > 0 && args[0] == "limits" {
		return h.nginxLimits(args[1:]) // LP-AUDIT-185, Paramètres > Nginx
	}
	if len(args) != 1 || args[0] != "test" {
		return CodeRefused, refuse("nginx : « test » ou « limits » attendu")
	}
	return h.Run(progNginx, []string{"-t"}, nil)
}

// firewallPortsRe : port ou plage « a:b » d'une règle.
var firewallPortsRe = regexp.MustCompile(`^[0-9]{1,5}(:[0-9]{1,5})?$`)

// Firewall exécute une opération du pare-feu (ufw) : args est la ligne reçue après
// « firewall ».
//
//	status | enable | disable
//	allow|check|delete <tcp|udp> <adresse ou réseau> <port|début:fin>
//
// check est l'essai à blanc d'une règle (ufw --dry-run). Aucune autre forme de règle, ni
// « reset », « default », « app » ou « route ».
func (h *Host) Firewall(args []string) (int, error) {
	if err := cleanArgs(args); err != nil {
		return CodeRefused, err
	}
	if len(args) == 1 {
		switch args[0] {
		case "status":
			return h.Run(progUfw, []string{"status"}, nil)
		case "enable", "disable":
			return h.Run(progUfw, []string{"--force", args[0]}, nil)
		}
	}
	if len(args) != 4 {
		return CodeRefused, refuse("firewall : opération inconnue")
	}
	op, proto, source, ports := args[0], args[1], args[2], args[3]
	if proto != "tcp" && proto != "udp" {
		return CodeRefused, refuse("protocole %q", proto)
	}
	if !literalSource(source) {
		return CodeRefused, refuse("source %q : adresse ou réseau littéral attendu", source)
	}
	if !validPorts(ports) {
		return CodeRefused, refuse("ports %q", ports)
	}
	rule := []string{"allow", "proto", proto, "from", source, "to", "any", "port", ports}
	switch op {
	case "allow":
		return h.Run(progUfw, rule, nil)
	case "check":
		return h.Run(progUfw, append([]string{"--dry-run"}, rule...), nil)
	case "delete":
		return h.Run(progUfw, append([]string{"delete"}, rule...), nil)
	}
	return CodeRefused, refuse("firewall : opération %q inconnue", op)
}

// literalSource : adresse ou réseau IPv4 ou IPv6 écrit en chiffres, sans zone (« %eth0 »).
// Jamais un nom : ufw le résoudrait.
func literalSource(s string) bool {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Addr().Zone() == ""
	}
	a, err := netip.ParseAddr(s)
	return err == nil && a.Zone() == ""
}

// validPorts : un port, ou deux séparés par « : », de 1 à 65535.
func validPorts(s string) bool {
	if !firewallPortsRe.MatchString(s) {
		return false
	}
	for _, p := range strings.Split(s, ":") {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return false
		}
	}
	return true
}

// timezoneRe : nom de fuseau (« Europe/Paris », « UTC », « America/Argentina/Ushuaia ») :
// ni point ni barre initiale, donc aucun chemin hors du dossier des fuseaux.
var timezoneRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_+-]*(/[A-Za-z0-9_+-]+){0,2}$`)

// Timezone : « timezone set <fuseau> » (timedatectl set-timezone), pour un fuseau connu de la
// machine seulement.
func (h *Host) Timezone(args []string) (int, error) {
	if len(args) != 2 || args[0] != "set" {
		return CodeRefused, refuse("timezone : « set <fuseau> » attendu")
	}
	tz := args[1]
	if !timezoneRe.MatchString(tz) {
		return CodeRefused, refuse("fuseau %q", tz)
	}
	dir := h.ZoneinfoDir
	if dir == "" {
		dir = DefaultZoneinfoDir
	}
	if st, err := os.Stat(filepath.Join(dir, tz)); err != nil || !st.Mode().IsRegular() {
		return CodeRefused, refuse("fuseau %q inconnu de la machine", tz)
	}
	return h.Run(progTimedatectl, []string{"set-timezone", tz}, nil)
}

// serviceLimits : « service limits <unité> <Mio> <%> <processus> » (G-268) : limites de
// ressources du service PHP-FPM d'un site, par systemctl set-property (gardées par systemd dans
// /etc/systemd/system.control).
func (h *Host) serviceLimits(unit string, values []string) (int, error) {
	if isPool, err := h.sitePoolUnit("limits", unit); !isPool || err != nil {
		if err == nil {
			err = refuse("limites : seulement le service PHP-FPM d'un site")
		}
		return CodeRefused, err
	}
	props, err := limitProperties(values)
	if err != nil {
		return CodeRefused, err
	}
	return h.Run(progSystemctl, append([]string{"set-property", "--", unit}, props...), nil)
}

// limitProperties : propriétés systemd de « <Mio> <%> <processus> », dans les bornes du panneau.
func limitProperties(values []string) ([]string, error) {
	n := make([]int, 3)
	bounds := [][2]int{{128, 1 << 20}, {10, 6400}, {32, 100000}}
	for i, v := range values {
		x, err := strconv.Atoi(v)
		if err != nil || x < bounds[i][0] || x > bounds[i][1] || strconv.Itoa(x) != v {
			return nil, refuse("limites : %q hors des bornes", v)
		}
		n[i] = x
	}
	return []string{fmt.Sprintf("MemoryMax=%dM", n[0]), fmt.Sprintf("CPUQuota=%d%%", n[1]), fmt.Sprintf("TasksMax=%d", n[2])}, nil
}
