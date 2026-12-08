// Package phpfpm génère les pools PHP-FPM des sites, d'après un modèle de pool.
//
// Socket Unix (audit AC-3) : chaque pool écoute sur un socket Unix réservé au compte de
// nginx, et non plus sur 127.0.0.1:<port>. En TCP, n'importe quel processus local (le PHP
// d'un autre site, par exemple) pouvait parler FastCGI au pool et y exécuter du code sous
// l'identité du site. Il n'y a donc plus de port à attribuer ni à
// relire dans les pools existants.
package phpfpm

import (
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"w3panel/resources"
)

// Template : modèle de pool (resources/etc/php/pool.conf, intégré à la
// compilation), avec un socket Unix à la place de l'adresse TCP (listen.allowed_clients, propre
// au TCP, retiré). Le socket n'est ouvert qu'au compte de nginx (listen.owner, listen.group,
// mode 0660). Les lignes « ; » du début du fichier (son en-tête) et le saut de ligne final ne
// sont pas repris.
var Template = poolTemplate(resources.PHPPool)

// poolTemplate retire l'en-tête « ; » et le saut de ligne final du fichier modèle.
func poolTemplate(file string) string {
	lines := strings.Split(strings.TrimRight(file, "\n"), "\n")
	for len(lines) > 0 && strings.HasPrefix(lines[0], ";") {
		lines = lines[1:]
	}
	return strings.Join(lines, "\n")
}

// SocketDir : dossier des sockets de PHP-FPM (créé par les paquets PHP-FPM).
const SocketDir = "/run/php"

// Pool décrit le pool d'un site.
type Pool struct {
	Name    string // nom du pool (domaine du site)
	Socket  string // chemin du socket Unix (SocketPath)
	User    string // utilisateur du site
	Group   string // groupe du site
	WebUser string // compte de nginx, seul autorisé à se connecter au socket
	Limits  Limits // réglages PHP du site écrits dans le pool (vides : DefaultLimits)
}

// Limits : réglages PHP du site repris dans le pool (demande de l'utilisateur du 22 nov. 2026 :
// variables {{memory_limit}}, {{max_execution_time}}, {{max_input_time}}, {{max_input_vars}} de
// resources/etc/php/pool.conf), ceux de la page PHP Settings du site.
// MaxChildren : processus PHP au plus (G-268), proportionné à la mémoire du site
// (MaxChildrenFor).
type Limits struct {
	MemoryLimit, MaxExecutionTime, MaxInputTime, MaxInputVars, MaxChildren string
}

// DefaultLimits : réglages d'un nouveau site (ceux que la création enregistre).
var DefaultLimits = Limits{MemoryLimit: "512M", MaxExecutionTime: "60", MaxInputTime: "60", MaxInputVars: "10000", MaxChildren: "4"}

// MaxChildrenFor : processus PHP au plus pour un site de memoryMiB de mémoire (limite du service
// du site) et de memory_limit memoryLimit : deux fois ce qui tiendrait si chaque processus
// prenait tout son memory_limit (rarement le cas), entre 4 et 80. Le plafond dur reste celui du
// service (MemoryMax).
func MaxChildrenFor(memoryMiB int, memoryLimit string) string {
	limit := memoryMiBOf(memoryLimit)
	n := 80
	if limit > 0 && memoryMiB > 0 {
		n = memoryMiB * 2 / limit
	}
	n = min(max(n, 4), 80)
	return strconv.Itoa(n)
}

// memoryMiBOf : valeur de memory_limit en Mio (0 : illimité ou illisible).
func memoryMiBOf(v string) int {
	if v == "" || v == "-1" {
		return 0
	}
	unit := v[len(v)-1]
	n, err := strconv.Atoi(strings.TrimRight(v, "KMG"))
	if err != nil {
		return 0
	}
	switch unit {
	case 'G':
		return n * 1024
	case 'M':
		return n
	case 'K':
		return max(n/1024, 1)
	}
	return max(n/(1024*1024), 1)
}

// requestTerminate : request_terminate_timeout du pool (G-268, LP-AUDIT-168) : max_execution_time
// plus 30 s, pour que PHP coupe d'abord le script lui-même ; illimité ou illisible : 300 s.
func requestTerminate(maxExecutionTime string) string {
	n, err := strconv.Atoi(maxExecutionTime)
	if err != nil || n <= 0 {
		return "300"
	}
	return strconv.Itoa(n + 30)
}

// Formes acceptées des réglages : w3panel-root ne laisse écrire dans un pool, lu par
// PHP-FPM en root, que ces valeurs-là.
var (
	memoryLimitRe = regexp.MustCompile(`^(?:-1|[0-9]{1,6}[KMG]?)$`)
	numberRe      = regexp.MustCompile(`^(?:-1|[0-9]{1,7})$`)
	childrenRe    = regexp.MustCompile(`^[1-9][0-9]?$`)
)

// limitVars : variable du modèle, forme acceptée et champ de Limits.
var limitVars = []struct {
	name  string
	re    *regexp.Regexp
	field func(*Limits) *string
}{
	{"{{memory_limit}}", memoryLimitRe, func(l *Limits) *string { return &l.MemoryLimit }},
	{"{{max_execution_time}}", numberRe, func(l *Limits) *string { return &l.MaxExecutionTime }},
	{"{{max_input_time}}", numberRe, func(l *Limits) *string { return &l.MaxInputTime }},
	{"{{max_input_vars}}", numberRe, func(l *Limits) *string { return &l.MaxInputVars }},
	{"{{max_children}}", childrenRe, func(l *Limits) *string { return &l.MaxChildren }},
}

// Valid : chaque réglage a une forme acceptée (vide : refusé).
func (l Limits) Valid() bool {
	for _, v := range limitVars {
		if !v.re.MatchString(*v.field(&l)) {
			return false
		}
	}
	return true
}

// OrDefault remplace chaque réglage vide ou de forme refusée par celui de DefaultLimits.
func (l Limits) OrDefault() Limits {
	d := DefaultLimits
	for _, v := range limitVars {
		if f := v.field(&l); !v.re.MatchString(*f) {
			*f = *v.field(&d)
		}
	}
	return l
}

// ParseLimits retrouve dans un pool écrit les réglages placés par Build (pour le contrôle de
// w3panel-root, qui le rend de nouveau et compare). Chaque ligne du modèle qui porte une
// variable de réglage devient un motif : la valeur doit y avoir sa forme acceptée, les autres
// variables de la ligne sont libres (le contenu entier est comparé ensuite). Variable absente
// du modèle : réglage laissé vide.
func ParseLimits(content string) (Limits, bool) {
	var l Limits
	for _, v := range limitVars {
		line := ""
		for _, t := range strings.Split(Template, "\n") {
			if strings.Contains(t, v.name) {
				line = t
				break
			}
		}
		if line == "" {
			continue
		}
		pat := regexp.QuoteMeta(line)
		pat = strings.Replace(pat, regexp.QuoteMeta(v.name), "("+strings.Trim(v.re.String(), "^$")+")", 1)
		pat = regexp.MustCompile(`\\\{\\\{[a-z_]+\\\}\\\}`).ReplaceAllString(pat, `[^\n]*?`)
		m := regexp.MustCompile(`(?m)^` + pat + `$`).FindStringSubmatch(content)
		if m == nil {
			return Limits{}, false
		}
		*v.field(&l) = m[1]
	}
	return l, true
}

// SocketPath renvoie le socket du pool d'un site pour une version de PHP. Il porte le nom de
// l'utilisateur (32 caractères au plus) plutôt que le domaine : un chemin de socket Unix est
// limité à 107 octets. La version y figure parce que, pendant un changement de version,
// l'ancien et le nouveau pool existent en même temps.
func SocketPath(user, version string) string {
	return SocketDir + "/w3panel-" + user + "-" + version + ".sock"
}

// Build remplit Template pour p, sans saut de ligne final : le fichier écrit en reçoit un
// (utiliser system.EchoContent à l'écriture).
func Build(p Pool) string {
	l := p.Limits.OrDefault()
	return strings.NewReplacer("{{name}}", p.Name, "{{socket}}", p.Socket, "{{web_user}}", p.WebUser,
		"{{user}}", p.User, "{{group}}", p.Group, "{{memory_limit}}", l.MemoryLimit, "{{max_execution_time}}", l.MaxExecutionTime,
		"{{max_input_time}}", l.MaxInputTime, "{{max_input_vars}}", l.MaxInputVars, "{{max_children}}", l.MaxChildren,
		"{{request_terminate_timeout}}", requestTerminate(l.MaxExecutionTime)).Replace(Template)
}

// SiteDir : pools des sites, un dossier par version (G-268). Hors de /etc/php/<v>/fpm/pool.d :
// le PHP-FPM de la distribution ne les charge pas, chacun a son service.
const SiteDir = "/etc/w3panel/php-fpm"

// PoolDir : dossier des pools d'une version (<root>/<v>, root : SiteDir hors des essais).
func PoolDir(root, version string) string { return filepath.Join(root, version) }

// PoolFile : fichier du pool d'un site.
func PoolFile(root, version, domain string) string {
	return filepath.Join(PoolDir(root, version), domain+".conf")
}

// LegacyPoolFile : emplacement des pools jusqu'à G-268 (/etc/php/<v>/fpm/pool.d), chargés par
// le PHP-FPM de la distribution ; retirés par la mise à jour.
func LegacyPoolFile(phpRoot, version, domain string) string {
	return filepath.Join(phpRoot, version, "fpm", "pool.d", domain+".conf")
}

// Unit : service PHP-FPM d'un site pour une version (packaging/systemd/w3panel-php-fpm@.service).
func Unit(version, domain string) string {
	return "w3panel-php-fpm@" + Instance(version, domain) + ".service"
}

// Instance : nom d'instance du service PHP-FPM d'un site (« <version>-<domaine> »).
func Instance(version, domain string) string { return version + "-" + domain }

// MainDir : fichier principal du PHP-FPM de chaque site (section [global], qui inclut le pool),
// écrit une fois sur disque par w3panel-root avec l'unité du site (todo_sites-autonomes.md).
// Jusque-là, le script w3panel-php-fpm du paquet le réécrivait dans /run à chaque démarrage :
// sans le paquet, le site ne démarrait plus. Dossier à part : les dossiers de SiteDir ne
// contiennent que des pools (« *.conf » y désigne un pool).
const MainDir = "/etc/w3panel/php-fpm-main"

// MainFile : fichier principal du PHP-FPM d'un site.
func MainFile(version, domain string) string {
	return MainDir + "/" + Instance(version, domain) + ".conf"
}

// RunDir : dossier d'exécution du service d'un site (RuntimeDirectory de l'unité, créé et
// retiré par systemd), où php-fpm écrit son PID.
func RunDir(version, domain string) string {
	return "/run/w3panel-php-fpm/" + Instance(version, domain)
}

// MainConf : contenu du fichier principal d'un site. Le PID garde le chemin qu'écrivait le
// script w3panel-php-fpm : un service lancé par l'ancien script est repris tel quel par la
// nouvelle unité, sans redémarrage.
func MainConf(version, domain string) string {
	inst := Instance(version, domain)
	return "; Écrit par W3Panel avec le pool du site : ne pas modifier.\n" +
		"[global]\n" +
		"pid = " + RunDir(version, domain) + "/" + inst + ".pid\n" +
		"error_log = syslog\n" +
		"syslog.ident = php-fpm-" + domain + "\n" +
		"daemonize = no\n" +
		"include = " + PoolFile(SiteDir, version, domain) + "\n"
}

// Binary : programme php-fpm de la distribution pour une version.
func Binary(version string) string { return "/usr/sbin/php-fpm" + version }
