package logevents

import (
	"regexp"
	"slices"
	"strings"
)

// NoName : service d'une entrée de journald sans nom de programme ni unité.
const NoName = "system"

// Scope : à qui appartient une source.
type Scope int

const (
	// System : journal du serveur, tous sites mêlés ; administrateur seulement.
	System Scope = iota
	// Site : journal d'un seul site, lu sous son compte.
	Site
)

// Kind : où se trouve une source.
type Kind int

const (
	Journal Kind = iota // journald
	File                // fichier
)

// Source : une source de journaux. En ajouter une = ajouter une entrée au registre, avec son
// analyseur et ses échantillons (testdata/).
type Source struct {
	ID       string
	Service  string // vide : pris dans l'entrée (reste du système)
	Category string
	Scope    Scope
	Kind     Kind
	// Units : unités systemd de la source (motifs de « journalctl -u »), pour ne lire qu'elles ;
	// vide : tout le journal. TextLevel : niveau lu dans le texte, la priorité de journald ne peut
	// pas servir à filtrer.
	Units     []string
	TextLevel bool
	// match : entrée de journald appartenant à la source (Kind Journal).
	match func(Raw) bool
	// newEntry : ligne qui commence une entrée ; nil : chaque ligne est une entrée.
	newEntry func(line string) bool
	// parse remplit l'événement ; false : texte illisible (fragment, ligne vide).
	parse func(raw Raw, e *Event) bool
}

// registry : ordre utile pour journald, la première source qui correspond l'emporte ; « linux »
// reçoit le reste.
//
// Une source de journald est reconnue à son unité, posée par systemd, jamais au seul nom écrit
// par le programme (voir Raw.Identifier). Ce nom sert ensuite à écarter les commandes lancées par
// le service (sudo, useradd…), qui écrivent sous la même unité.
var registry = []Source{
	{ID: "panel", Service: "w3panel", Category: CategoryPanel, TextLevel: true, Units: []string{"w3panel.service", "w3panel-api.service", "w3paneld.service"}, match: matchPanel, parse: parseSlog},
	{ID: "panel-cron", Service: "w3panel-cron", Category: CategoryPanel, TextLevel: true, Units: []string{"cron.service"}, match: matchUnit("cron.service", "w3panel-cron"), parse: parseSlog},
	{ID: "module", Service: "module", Category: CategoryModule, TextLevel: true, Units: []string{"w3panel-mod-*.service"}, match: matchModule, parse: parseModule},
	{ID: "php-fpm", Service: "php-fpm", Category: CategoryRuntime, TextLevel: true, Units: []string{"php*-fpm.service", "w3panel-php-fpm@*.service"}, match: matchPHPFPM, parse: parsePHPFPM},
	{ID: "nginx", Service: "nginx", Category: CategoryWeb, TextLevel: true, Units: []string{"nginx.service"}, match: matchUnit("nginx.service", "nginx"), parse: parseNginx},
	{ID: "mariadb", Service: "mariadb", Category: CategoryDatabase, TextLevel: true, Units: []string{"mariadb.service"}, match: matchUnit("mariadb.service", "mariadbd", "mysqld", "mariadb"), parse: parseMariaDB},
	{ID: "ssh", Service: "ssh", Category: CategoryAuth, Units: []string{"ssh.service"}, match: matchUnit("ssh.service", "sshd", "sshd-session", "sshd-auth"), parse: parseSSH},
	{ID: "proftpd", Service: "proftpd", Category: CategoryAuth, Units: []string{"proftpd.service"}, match: matchUnit("proftpd.service", "proftpd"), parse: parsePlain},
	{ID: "firewall", Service: "firewall", Category: CategoryFirewall, match: matchFirewall, parse: parseFirewall},
	{ID: "panel-services", Category: CategoryPanel, TextLevel: true, Units: []string{"w3panel-*.service"}, match: matchPanelServices, parse: parsePanelService},
	{ID: "linux", Category: CategorySystem, match: func(Raw) bool { return true }, parse: parsePlain},

	{ID: "nginx-log", Service: "nginx", Category: CategoryWeb, Kind: File, newEntry: nginxStart.MatchString, parse: parseNginx},
	{ID: "php-fpm-log", Service: "php-fpm", Category: CategoryRuntime, Kind: File, newEntry: phpStart.MatchString, parse: parsePHPFPM},
	{ID: "postgresql-log", Service: "postgresql", Category: CategoryDatabase, Kind: File, newEntry: postgresStart, parse: parsePostgres},
	{ID: "proftpd-log", Service: "proftpd", Category: CategoryAuth, Kind: File, newEntry: proftpdRe.MatchString, parse: parseProFTPD},

	{ID: "site-nginx-error", Service: "nginx", Category: CategoryWeb, Scope: Site, Kind: File, newEntry: nginxStart.MatchString, parse: parseNginx},
	{ID: "site-php-error", Service: "php", Category: CategoryRuntime, Scope: Site, Kind: File, newEntry: phpStart.MatchString, parse: parsePHP},
}

// Sources : copie du registre.
func Sources() []Source { return slices.Clone(registry) }

// ByID : source du registre.
func ByID(id string) (Source, bool) {
	for _, s := range registry {
		if s.ID == id {
			return s, true
		}
	}
	return Source{}, false
}

// ForJournal : source d'une entrée de journald. Une seule, donc jamais deux fois le même événement.
func ForJournal(raw Raw) Source {
	for _, s := range registry {
		if s.Kind == Journal && s.match(raw) {
			return s
		}
	}
	return Source{} // jamais atteint : « linux » accepte tout
}

// NewEntry indique si une ligne de fichier commence une entrée ; sinon elle prolonge la précédente.
func (s Source) NewEntry(line string) bool { return s.newEntry == nil || s.newEntry(line) }

func matchUnit(unit string, identifiers ...string) func(Raw) bool {
	return func(r Raw) bool { return r.Unit == unit && slices.Contains(identifiers, r.Identifier) }
}

func matchPanel(r Raw) bool {
	switch r.Unit {
	case "w3panel.service", "w3panel-api.service", "w3paneld.service":
		return r.Identifier == strings.TrimSuffix(r.Unit, ".service")
	}
	return false
}

func matchModule(r Raw) bool {
	return strings.HasPrefix(r.Unit, "w3panel-mod-") && !systemTool(r.Identifier)
}

var phpUnitRe = regexp.MustCompile(`^(?:php\d+\.\d+-fpm|w3panel-php-fpm@(\d+\.\d+)-([^/]+))\.service$`)

func matchPHPFPM(r Raw) bool {
	return phpUnitRe.MatchString(r.Unit) && strings.HasPrefix(r.Identifier, "php-fpm") && r.Identifier != "php-fpm-socket-helper"
}

func matchFirewall(r Raw) bool {
	return r.Transport == "kernel" && strings.HasPrefix(r.Text, "[UFW ")
}

func matchPanelServices(r Raw) bool {
	return strings.HasPrefix(r.Unit, "w3panel-") && !strings.HasPrefix(r.Unit, "w3panel-php-fpm@") && !systemTool(r.Identifier)
}

// systemTool : commandes du système lancées par un service, qui gardent leur propre nom.
func systemTool(identifier string) bool {
	switch identifier {
	case "sudo", "su", "runuser", "systemd", "useradd", "userdel", "usermod", "groupadd", "groupdel", "gpasswd", "chpasswd", "passwd":
		return true
	}
	return false
}
