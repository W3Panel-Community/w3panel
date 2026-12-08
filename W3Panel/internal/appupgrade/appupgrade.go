// Package appupgrade : ce que le panneau (internal/appversions) et w3panel-root
// (internal/rootop, « apps ») doivent voir de la même façon pour la mise à jour des applications
// de l'onglet Paramètres > Applications (docs/todo_mise-a-jour-applications.md) : la liste fermée
// des applications, les paquets à passer à apt pour chacune, la lecture d'une simulation
// d'« apt-get -s », l'empreinte d'un plan et le contrat JSON d'une opération.
//
// Aucun programme n'est lancé ici et rien n'est lu sur le disque : le panneau lance apt-get sous
// sa propre identité, w3panel-root en root, et chacun calcule la même empreinte.
package appupgrade

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"sort"
	"strings"
)

// Niveaux de risque d'une mise à jour (§5 du plan).
const (
	RiskLow    = "low"
	RiskMedium = "medium"
	RiskHigh   = "high"
)

// Effet d'une mise à jour sur les sites (libellés traduits par l'onglet).
const (
	EffectNginx       = "nginx restarts or reloads: every site may be cut off for a moment."
	EffectModSecurity = "nginx reloads. The rules of the application firewall are checked again; if the new engine refuses them, they are removed and the sites are served without analysis."
	EffectPHP         = "PHP-FPM of this version restarts: the sites that use it are cut off for a moment."
	EffectDatabase    = "The database server restarts: every database of every site is unavailable meanwhile."
	EffectRedis       = "The Redis servers of the sites restart after the update: their cache is lost."
	EffectProFTPD     = "ProFTPD restarts: open FTP sessions are cut off."
	EffectNone        = "No service restarts."
)

// Clés des applications : désignent une application dans w3panel-root (contrôles après la
// mise à jour, dossiers de configuration, services).
const (
	KeyNginx       = "nginx"
	KeyModSecurity = "modsecurity"
	KeyPHP         = "php"
	KeyMariaDB     = "mariadb"
	KeyPostgreSQL  = "postgresql"
	KeyRedis       = "redis"
	KeyProFTPD     = "proftpd"
	KeyUFW         = "ufw"
	KeyRclone      = "rclone"
)

// Application : une application suivie par l'onglet, désignée par un paquet de référence, ou
// par un motif pour celles qui ont une ligne par version installée (PHP, PostgreSQL).
type Application struct {
	Key     string
	Name    string
	Package string         // paquet de référence
	Pattern *regexp.Regexp // sinon : paquets de référence, le premier groupe est la version affichée
	// UpgradePrefix : préfixe des paquets installés à mettre à jour ensemble (« php8.3 ») ; nil :
	// le paquet de référence seul, dont les dépendances suivent.
	UpgradePrefix func(version string) string
	// Effet d'une mise à jour : niveau de risque, effet sur les sites (libellé à traduire),
	// serveur de bases de données (avertissement obligatoire, §3.8).
	Risk     string
	Effect   string
	Database bool
	// Upgradable : le panneau peut lancer la mise à jour (lot M3 : rclone, UFW, PHP, Redis,
	// ProFTPD). Les autres restent à la simulation et à la commande à copier (lots M4 et M5).
	Upgradable bool
}

// Tracked : applications listées, dans l'ordre du tableau. Les paquets absents du serveur
// (PostgreSQL sans --with-postgresql, module ModSecurity retiré) n'ont pas de ligne.
var Tracked = []Application{
	{Key: KeyNginx, Name: "nginx", Package: "nginx", Risk: RiskMedium, Effect: EffectNginx},
	{Key: KeyModSecurity, Name: "ModSecurity", Package: "libmodsecurity3t64", Risk: RiskMedium, Effect: EffectModSecurity},
	{Key: KeyModSecurity, Name: "ModSecurity (nginx)", Package: "libnginx-mod-http-modsecurity", Risk: RiskMedium, Effect: EffectModSecurity},
	{Key: KeyPHP, Name: "PHP", Pattern: regexp.MustCompile(`^php([0-9]+\.[0-9]+)-fpm$`), UpgradePrefix: func(v string) string { return "php" + v }, Risk: RiskLow, Effect: EffectPHP, Upgradable: true},
	{Key: KeyMariaDB, Name: "MariaDB", Package: "mariadb-server", Risk: RiskHigh, Effect: EffectDatabase, Database: true},
	{Key: KeyPostgreSQL, Name: "PostgreSQL", Pattern: regexp.MustCompile(`^postgresql-([0-9]+)$`), Risk: RiskHigh, Effect: EffectDatabase, Database: true},
	{Key: KeyRedis, Name: "Redis", Package: "redis-server", Risk: RiskLow, Effect: EffectRedis, Upgradable: true},
	{Key: KeyProFTPD, Name: "ProFTPD", Package: "proftpd-core", Risk: RiskLow, Effect: EffectProFTPD, Upgradable: true},
	{Key: KeyUFW, Name: "UFW", Package: "ufw", Risk: RiskLow, Effect: EffectNone, Upgradable: true},
	{Key: KeyRclone, Name: "rclone", Package: "rclone", Risk: RiskLow, Effect: EffectNone, Upgradable: true},
}

// Lookup : application suivie dont reference est le paquet de référence, installé ; instance :
// version de PHP ou de PostgreSQL (« 8.4 »), vide pour les autres.
func Lookup(reference string, installed map[string]string) (app Application, instance string, ok bool) {
	if _, present := installed[reference]; !present {
		return Application{}, "", false
	}
	for _, a := range Tracked {
		if a.Pattern == nil {
			if a.Package == reference {
				return a, "", true
			}
			continue
		}
		if m := a.Pattern.FindStringSubmatch(reference); m != nil {
			return a, m[1], true
		}
	}
	return Application{}, "", false
}

// UpgradePackages : paquets passés à apt pour une application : le paquet de référence, ou tous
// les paquets installés de la version (PHP : les extensions ont leurs propres paquets), triés.
func UpgradePackages(a Application, reference, instance string, installed map[string]string) []string {
	if a.UpgradePrefix == nil {
		return []string{reference}
	}
	prefix := a.UpgradePrefix(instance)
	var pkgs []string
	for name := range installed {
		if name == prefix || strings.HasPrefix(name, prefix+"-") {
			pkgs = append(pkgs, name)
		}
	}
	sort.Strings(pkgs)
	return pkgs
}

// ParseInstalled lit la sortie de « dpkg-query -W -f '${Package}\t${Version}\t${db:Status-Abbrev}\n' » :
// paquet → version, pour les paquets installés et configurés (état « ii »).
func ParseInstalled(out string) map[string]string {
	m := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(line, "\t")
		if len(f) != 3 || strings.TrimSpace(f[2]) != "ii" || f[0] == "" || f[1] == "" {
			continue
		}
		m[f[0]] = f[1]
	}
	return m
}

// PackageChange : un paquet de la simulation.
type PackageChange struct {
	Name    string `json:"name"`
	Current string `json:"current,omitempty"` // vide : paquet nouveau
	New     string `json:"new,omitempty"`     // vide : paquet retiré
	Origin  string `json:"origin,omitempty"`  // dépôt de la nouvelle version (« Ubuntu:26.04/resolute-security »)
	// Rollback : l'ancienne version reste disponible (dans les dépôts ou dans le cache d'apt).
	Rollback bool `json:"rollback,omitempty"`
}

var (
	// simInstRe : « Inst nom [ancienne] (nouvelle origines [arch]) » ; sans « [ancienne] » : paquet
	// nouveau. simRemvRe : « Remv nom [version] ».
	simInstRe = regexp.MustCompile(`^Inst (\S+) (?:\[([^\]]+)\] )?\((\S+)(?: (.*?))? \[[^\]]+\]\)`)
	simRemvRe = regexp.MustCompile(`^Remv (\S+)(?: \[([^\]]+)\])?`)
)

// ParseSimulation lit la sortie d'« apt-get -s » (lignes Inst et Remv ; le reste est ignoré).
func ParseSimulation(out string) (upgraded, added, removed []PackageChange) {
	for _, line := range strings.Split(out, "\n") {
		if m := simInstRe.FindStringSubmatch(line); m != nil {
			c := PackageChange{Name: m[1], Current: m[2], New: m[3], Origin: strings.TrimSpace(m[4])}
			if c.Current == "" {
				added = append(added, c)
			} else {
				upgraded = append(upgraded, c)
			}
			continue
		}
		if m := simRemvRe.FindStringSubmatch(line); m != nil {
			removed = append(removed, PackageChange{Name: m[1], Current: m[2]})
		}
	}
	return upgraded, added, removed
}

// Fingerprint : empreinte d'un plan de mise à jour (application, paquets et versions, triés).
// Le panneau la montre et la renvoie avec la demande de mise à jour ; w3panel-root la
// recalcule sur sa propre simulation et refuse si elle diffère.
func Fingerprint(reference string, upgraded, added, removed []PackageChange) string {
	var lines []string
	for _, c := range upgraded {
		lines = append(lines, "u "+c.Name+" "+c.Current+" "+c.New)
	}
	for _, c := range added {
		lines = append(lines, "a "+c.Name+" "+c.New)
	}
	for _, c := range removed {
		lines = append(lines, "r "+c.Name+" "+c.Current)
	}
	sort.Strings(lines)
	sum := sha256.Sum256([]byte(reference + "\n" + strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:])
}

// FingerprintRe : forme d'une empreinte (SHA-256 en hexadécimal minuscule).
var FingerprintRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// PackageNameRe : nom de paquet Debian (Policy 5.6.1), le même contrôle que system.packageNameRe.
var PackageNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{1,127}$`)
