package system

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/netip"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Programmes utilisés par le catalogue (chemins Debian 12/13 et Ubuntu, usrmerge).
const (
	ProgInstall    = "/usr/bin/install"
	ProgMv         = "/usr/bin/mv"
	ProgRm         = "/usr/bin/rm"
	ProgChmod      = "/usr/bin/chmod"
	ProgLn         = "/usr/bin/ln"
	ProgSystemctl  = "/usr/bin/systemctl" // sans sudo seulement (« is-active », « show », PanelPrograms)
	ProgCat        = "/usr/bin/cat"
	ProgCp         = "/usr/bin/cp"
	ProgCurl       = "/usr/bin/curl"                               // utilisateur de site seulement (téléchargement de WordPress)
	ProgTar        = "/usr/bin/tar"                                // utilisateur de site seulement
	ProgWp         = "/usr/bin/wp"                                 // WP-CLI, utilisateur de site seulement (jamais --allow-root)
	ProgDBExport   = "/usr/lib/w3panel/libexec/w3panel-db-export"  // dump d'une base (packaging/libexec)
	ProgDBImport   = "/usr/lib/w3panel/libexec/w3panel-db-import"  // import d'un dump (packaging/libexec)
	ProgPGExport   = "/usr/lib/w3panel/libexec/w3panel-pg-export"  // dump d'une base PostgreSQL (G-052)
	ProgPGImport   = "/usr/lib/w3panel/libexec/w3panel-pg-import"  // import dans une base PostgreSQL (G-052)
	ProgRclone     = "/usr/lib/w3panel/libexec/w3panel-rclone"     // sauvegarde distante (packaging/libexec)
	ProgChownTree  = "/usr/lib/w3panel/libexec/w3panel-chown-tree" // propriétaires sans suivre les liens (cmd/w3panel-chown-tree)
	ProgJournal    = "/usr/lib/w3panel/libexec/w3panel-journal"    // journal systemd d'un service (packaging/libexec)
	ProgLogRead    = "/usr/lib/w3panel/libexec/w3panel-logread"    // page Logs, en root ou sous le compte d'un site (cmd/w3panel-logread)
	ProgZFS        = "/usr/lib/w3panel/libexec/w3panel-zfs"        // instantanés ZFS du dataset de /home (packaging/libexec)
	ProgPHP        = "/usr/lib/w3panel/libexec/w3panel-php"        // installation et retrait des versions de PHP (G-056)
	ProgPostgreSQL = "/usr/lib/w3panel/libexec/w3panel-postgresql" // installation de PostgreSQL depuis l'administration (G-064)
	// ProgNginxModules : module ModSecurity de nginx, règles et fichiers des sites du pare-feu
	// applicatif (G-099 à G-101) ; actions sync et status seulement.
	ProgNginxModules = "/usr/lib/w3panel/libexec/w3panel-nginx-modules"
	// ProgClamAV : antivirus ClamAV des sites (G-220) : installation, retrait, mode du démon ;
	// actions et modes en liste fermée.
	ProgClamAV = "/usr/lib/w3panel/libexec/w3panel-clamav"
	// ProgRoot : opérations root validées du côté root (cmd/w3panel-root, internal/rootop,
	// audit AE-7). Remplace useradd, usermod, userdel, groupdel, chpasswd, pkill et crontab
	// (lot 1), systemctl, nginx, ufw et timedatectl (lot 2), puis install, mv, rm, chmod et ln
	// en root (lot 3), que le sudoers n'autorise plus.
	ProgRoot     = "/usr/lib/w3panel/libexec/w3panel-root"
	ProgRealpath = "/usr/bin/realpath" // utilisateur de site seulement (contrôle d'un dossier FTP)
	ProgLs       = "/usr/bin/ls"       // utilisateur de site seulement (liste des journaux)
	ProgTail     = "/usr/bin/tail"     // utilisateur de site seulement (lecture des journaux)
	// Gestionnaire de fichiers, utilisateur de site seulement.
	ProgFind   = "/usr/bin/find"
	ProgBase64 = "/usr/bin/base64"
	ProgDd     = "/usr/bin/dd"
	ProgMkdir  = "/usr/bin/mkdir"
	ProgTouch  = "/usr/bin/touch"
	ProgTest   = "/usr/bin/test"
	ProgBsdtar = "/usr/bin/bsdtar"
	ProgGunzip = "/usr/bin/gunzip"
	// ProgDu : place occupée par le dossier d'un site (mesure quotidienne, G-068), sous
	// l'identité du site seulement.
	ProgDu = "/usr/bin/du"
	// ProgSha256sum : empreinte d'une archive téléchargée (Dolibarr), sous l'identité du site
	// seulement ; ne fait que lire.
	ProgSha256sum = "/usr/bin/sha256sum"
	// ProgRestoreFiles : extraction et mise en place des fichiers restaurés (G-067), sous
	// l'identité du site seulement ; refuse de tourner en root.
	ProgRestoreFiles = "/usr/lib/w3panel/libexec/w3panel-restore-files"
	// ProgBash : seulement sous l'identité d'un utilisateur de site (nvm est une fonction
	// bash) ; jamais en root.
	ProgBash = "/usr/bin/bash"
	// ProgDpkgQuery et ProgAptCache : inventaire des applications (Paramètres > Applications,
	// G-138), en lecture seule et sous l'identité du panneau seulement (PanelPrograms) :
	// paquets installés, version candidate et dépôt d'origine. Jamais en root.
	ProgDpkgQuery = "/usr/bin/dpkg-query"
	ProgAptCache  = "/usr/bin/apt-cache"
	// ProgAptGet : simulation d'une mise à jour (« apt-get -s », lot M1 de
	// todo_mise-a-jour-applications.md), sous l'identité du panneau seulement : sans droit root,
	// apt-get ne peut rien installer, et SimulateUpgrade impose « -s ».
	ProgAptGet = "/usr/bin/apt-get"
	// ProgAptConfig : lecture de la configuration d'apt (APT::Periodic, G-150), sous
	// l'identité du panneau seulement.
	ProgAptConfig = "/usr/bin/apt-config"
	// ProgPHPCLIDir : dossier des PHP en ligne de commande (/usr/bin/phpX.Y), lancés sous
	// l'identité du panneau seulement, sans fichier ini, pour lister les extensions intégrées
	// (PHPBuiltinModules, G-292).
	ProgPHPCLIDir = "/usr/bin"
)

// phpCLIVersions : versions dont le PHP en ligne de commande peut être lancé (PHPVersionRe).
var phpCLIVersions = []string{"5.6", "7.0", "7.1", "7.2", "7.3", "7.4", "8.0", "8.1", "8.2", "8.3", "8.4", "8.5"}

// phpCLIPrograms : /usr/bin/phpX.Y de chaque version prise en charge.
func phpCLIPrograms() []string {
	out := make([]string, 0, len(phpCLIVersions))
	for _, v := range phpCLIVersions {
		out = append(out, ProgPHPCLIDir+"/php"+v)
	}
	return out
}

// RootPrograms : programmes que le panneau peut lancer en root : des programmes fixes, qui
// contrôlent leurs arguments du côté root. Plus aucun programme générique (install, mv, rm,
// chmod et ln ne servent plus que sous l'identité d'un site, AE-7). Doit correspondre
// exactement à l'alias W3PANEL_ROOT_COMMANDS de packaging/sudoers/w3panel (test
// TestSudoersMatchesAllowlist).
func RootPrograms() map[string]bool {
	return stringSet(ProgChownTree, ProgRoot,
		ProgDBExport, ProgDBImport, ProgPGExport, ProgPGImport, ProgRclone, ProgJournal, ProgLogRead, ProgZFS, ProgPHP, ProgPostgreSQL, ProgNginxModules, ProgClamAV)
}

// UserPrograms : programmes lancés sous l'identité d'un utilisateur de site.
func UserPrograms() map[string]bool {
	return stringSet(ProgInstall, ProgMv, ProgRm, ProgChmod, ProgLn, ProgCat, ProgBash, ProgCp, ProgCurl, ProgTar, ProgWp, ProgRealpath, ProgLs, ProgTail,
		ProgFind, ProgBase64, ProgDd, ProgMkdir, ProgTouch, ProgTest, ProgBsdtar, ProgGunzip, ProgDu, ProgRestoreFiles, ProgClamdScan, ProgSha256sum, ProgLogRead)
}

// PanelPrograms : programmes que le panneau lance sous sa propre identité, sans sudo, en plus
// de ceux des deux listes. systemctl n'y sert qu'à lire l'état d'une unité (ServiceIsActive,
// AptDailyTimer) : sans droit root, il ne peut rien changer. dpkg-query et apt-cache ne font que
// lire la base des paquets (InstalledPackages, PackagePolicy) ; apt-get n'y sert qu'à simuler
// (SimulateUpgrade) ; apt-config qu'à lire la configuration d'apt (AptPeriodicConfig) ; le PHP
// en ligne de commande qu'à lister ses extensions intégrées (PHPBuiltinModules).
func PanelPrograms() map[string]bool {
	return stringSet(append([]string{ProgSystemctl, ProgDpkgQuery, ProgAptCache, ProgAptGet, ProgAptConfig}, phpCLIPrograms()...)...)
}

// stringSet construit un ensemble de chaînes (programmes, options autorisés).
func stringSet(items ...string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, i := range items {
		m[i] = true
	}
	return m
}

// Délais par défaut (30 s).
const (
	DefaultTimeout = 30 * time.Second
	LongTimeout    = 90 * time.Second // chown, chmod, rm, cp, userdel, instantanés ZFS…
	// DeleteHomeTimeout : userdel -r d'un site (dossier personnel compris). Avec 90 s, la
	// suppression d'un gros site continuait après l'échec affiché par le panneau (G-283,
	// LP-AUDIT-172). Sous le délai d'écriture des opérations longues du panneau (15 min).
	DeleteHomeTimeout = 14 * time.Minute
)

// CheckPath refuse un chemin relatif, non canonique, contenant « .. », la racine ou un
// dossier de premier niveau (« /home », « /etc »…).
func CheckPath(p string) error {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.Contains(p, "..") || strings.ContainsRune(p, 0) {
		return fmt.Errorf("%w : chemin %q invalide", ErrNotAllowed, p)
	}
	if strings.Count(p, "/") < 2 {
		return fmt.Errorf("%w : chemin %q trop haut dans l'arborescence", ErrNotAllowed, p)
	}
	return nil
}

var (
	unitRe  = regexp.MustCompile(`^[A-Za-z0-9@._-]+$`)
	ownerRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
)

// checkMode vérifie qu'un mode de fichier est octal sur 3 ou 4 chiffres.
func checkMode(mode string) error {
	if !regexp.MustCompile(`^[0-7]{3,4}$`).MatchString(mode) {
		return fmt.Errorf("%w : mode %q invalide", ErrNotAllowed, mode)
	}
	return nil
}

// rootCmd construit un appel « w3panel-root <domaine> … », en root (audit AE-7). Comme pour
// les comptes (accountCmd), les contrôles faits ici servent à refuser tôt, avec un message
// clair ; ceux qui comptent sont refaits par w3panel-root (internal/rootop), sur des listes
// fermées : unités et opérations de systemctl, « nginx -t » seul, règles du pare-feu, fuseau
// connu de la machine.
func rootCmd(name string, timeout time.Duration, args ...string) Cmd {
	return Cmd{Name: name, Program: ProgRoot, Args: args, As: AsRoot, Timeout: timeout}
}

// NginxLimits : connexions de nginx (worker_connections) et limites par visiteur et par site
// (0 : sans limite), par « w3panel-root nginx limits », qui borne les valeurs et contrôle par
// nginx -t (LP-AUDIT-185, Paramètres > Nginx). Rechargement de nginx à la charge de l'appelant.
func NginxLimits(workers, visitor, site int) Cmd {
	return rootCmd("connexions de nginx", DefaultTimeout, "nginx", "limits", strconv.Itoa(workers), strconv.Itoa(visitor), strconv.Itoa(site))
}

// CacheZones : zones du cache de pages de nginx et jetons de purge (todo_cache-nginx.md), par
// « w3panel-root cache zones ». stdin : une ligne « <clé> <domaine> <taille Mio> <jeton> » par site
// qui a le cache (rootop.CacheZoneLine) ; les jetons ne passent jamais en argument. Contrôlé par
// nginx -t ; rechargement de nginx à la charge de l'appelant.
func CacheZones(stdin []byte) Cmd {
	c := rootCmd("zones du cache de pages", DefaultTimeout, "cache", "zones")
	c.Stdin = stdin
	return c
}

// CachePurge : cache de pages d'un site vidé, par « w3panel-root cache purge <clé> » (clé :
// site.Site.FileKey, G-358).
func CachePurge(domain string) Cmd {
	return rootCmd("purge du cache de "+domain, DefaultTimeout, "cache", "purge", domain)
}

// CachePurgePage : une page retirée du cache d'un site (clé « https<hôte><chemin> »).
func CachePurgePage(domain, host, path string) Cmd {
	return rootCmd("purge d'une page du cache de "+domain, DefaultTimeout, "cache", "purge", domain, host, path)
}

// RootRefusedCode : code de sortie de w3panel-root quand il refuse une opération sans rien
// faire (rootop.CodeRefused) : chemin hors de sa table, contenu refusé, compte non géré.
const RootRefusedCode = 2

// rootFileCmd construit « w3panel-root file <opération> <chemin>… » (AE-7, lot 3) : les
// fichiers du système ne sont plus écrits par install, mv et rm en root. w3panel-root ne
// reconnaît que les chemins que le panneau gère (table rootop.fileRules), fixe lui-même le mode
// et le propriétaire, et contrôle le contenu. Le chemin est contrôlé ici pour refuser tôt.
func rootFileCmd(name string, timeout time.Duration, stdin []byte, op string, paths ...string) (Cmd, error) {
	for _, p := range paths {
		if err := CheckPath(p); err != nil {
			return Cmd{}, err
		}
	}
	c := rootCmd(name, timeout, append([]string{"file", op}, paths...)...)
	c.Stdin = stdin
	return c, nil
}

// FilePerm : « w3panel-root file perm <chemin> » : mode et groupe prévus pour un fichier géré
// reposés sans toucher au contenu (SEC-07 de l'audit du 3 déc. 2026 : vhosts et pools passés de
// 0644 à 0640 root:wpanel). Fichier absent : code 1 (rien à faire).
func FilePerm(path string) (Cmd, error) {
	return rootFileCmd("droits de "+filepath.Base(path), DefaultTimeout, nil, "perm", path)
}

// serviceCmd construit « w3panel-root service <opération> <unité> ».
func serviceCmd(name, op, unit string) (Cmd, error) {
	if !unitRe.MatchString(unit) || strings.HasPrefix(unit, "-") {
		return Cmd{}, fmt.Errorf("%w : unité %q", ErrNotAllowed, unit)
	}
	return rootCmd(name, DefaultTimeout, "service", op, unit), nil
}

// SiteUnitWrite : unité propre à un site dans /etc/systemd/system (« w3panel-root unit write
// <unité> », todo_sites-autonomes.md) : PHP-FPM (avec son fichier principal), Redis, porte et
// relais d'application. Contenu calculé par w3panel-root ; rejouable ; aucun service n'est
// arrêté ni relancé.
func SiteUnitWrite(unit string) (Cmd, error) { return siteUnitCmd("write", unit) }

// SiteUnitRemove : retrait de l'unité propre à un site (« w3panel-root unit remove »).
func SiteUnitRemove(unit string) (Cmd, error) { return siteUnitCmd("remove", unit) }

func siteUnitCmd(op, unit string) (Cmd, error) {
	if !unitRe.MatchString(unit) || strings.HasPrefix(unit, "-") {
		return Cmd{}, fmt.Errorf("%w : unité %q", ErrNotAllowed, unit)
	}
	return rootCmd("unité "+unit, DefaultTimeout, "unit", op, unit), nil
}

// ServiceLimits : limites de ressources du service PHP-FPM d'un site (« w3panel-root service
// limits <unité> <Mio> <%> <processus> », systemctl set-property, G-268).
func ServiceLimits(unit string, memoryMiB, cpuPercent, tasks int) (Cmd, error) {
	if !unitRe.MatchString(unit) || strings.HasPrefix(unit, "-") {
		return Cmd{}, fmt.Errorf("%w : unité %q", ErrNotAllowed, unit)
	}
	return rootCmd("limites de "+unit, DefaultTimeout, "service", "limits", unit, strconv.Itoa(memoryMiB), strconv.Itoa(cpuPercent), strconv.Itoa(tasks)), nil
}

// AccountSiteLimits : mêmes limites sur la tranche utilisateur du compte d'un site
// (user-<uid>.slice : sessions, processus détachés, services de l'utilisateur ; G-268).
func AccountSiteLimits(user string, memoryMiB, cpuPercent, tasks int) (Cmd, error) {
	if err := checkUser(user); err != nil {
		return Cmd{}, err
	}
	return accountCmd("limites de "+user, DefaultTimeout, nil, "site-limits", user, strconv.Itoa(memoryMiB), strconv.Itoa(cpuPercent), strconv.Itoa(tasks)), nil
}

// AccountSiteLimitsClear : limites de la tranche utilisateur du compte d'un site retirées
// (« systemctl revert », LP-AUDIT-184) ; compte absent : rien à faire (code 1).
func AccountSiteLimitsClear(user string) (Cmd, error) {
	if err := checkUser(user); err != nil {
		return Cmd{}, err
	}
	c := accountCmd("limites retirées de "+user, DefaultTimeout, nil, "site-limits-clear", user)
	c.OKCodes = []int{0, 1}
	return c, nil
}

// ServiceReload : systemctl reload <unité>, attendu (le PHP le lançait avec « & »). Unités
// acceptées par w3panel-root : nginx et PHP-FPM d'une version.
func ServiceReload(unit string) (Cmd, error) {
	return serviceCmd("systemctl reload "+unit, "reload", unit)
}

// ServiceRestart : systemctl restart <unité>. Unités acceptées par w3panel-root : celles de
// la page des services (nginx, MariaDB, PostgreSQL, ProFTPD, Redis commun, PHP-FPM
// d'une version) et le Redis du compte d'un site.
func ServiceRestart(unit string) (Cmd, error) {
	return serviceCmd("systemctl restart "+unit, "restart", unit)
}

// ServiceEnableNow : systemctl enable --now <unité> (activée au démarrage et lancée ; pour une
// unité de type notify, rend la main une fois le service prêt). Seule unité acceptée par
// w3panel-root : le Redis du compte d'un site.
func ServiceEnableNow(unit string) (Cmd, error) {
	return serviceCmd("systemctl enable --now", "enable-now", unit)
}

// ServiceDisableNow : systemctl disable --now <unité> (arrêtée et retirée du démarrage ; sans
// erreur pour une instance jamais activée). Unités acceptées par w3panel-root : le Redis
// d'un site et le Redis commun.
func ServiceDisableNow(unit string) (Cmd, error) {
	return serviceCmd("systemctl disable --now", "disable-now", unit)
}

// NginxTest : nginx -t (configuration valide ?), par « w3panel-root nginx test ». Succès
// jugé sur le code de retour ; le refus de nginx arrive sur la sortie d'erreur.
func NginxTest() Cmd {
	return rootCmd("nginx -t", DefaultTimeout, "nginx", "test")
}

// SSHDTest : sshd -t (configuration valide ?), par « w3panel-root sshd test » (G-130).
func SSHDTest() Cmd {
	return rootCmd("sshd -t", DefaultTimeout, "sshd", "test")
}

// ProftpdTLS : FTPS des comptes FTP des sites (« w3panel-root proftpd tls on|off » ; on :
// connexion en clair refusée) : configuration TLS et certificat écrits, contrôlés par
// proftpd -t (anciens fichiers remis en cas de refus), ProFTPD rechargé.
func ProftpdTLS(required bool) Cmd {
	arg := "off"
	if required {
		arg = "on"
	}
	return rootCmd("FTPS de ProFTPD", DefaultTimeout, "proftpd", "tls", arg)
}

// ProftpdTLSEnsure : certificat du panneau recopié pour ProFTPD s'il a changé, réglage FTPS
// gardé (« w3panel-root proftpd tls ensure » ; rien sans module TLS ni changement).
func ProftpdTLSEnsure() Cmd {
	return rootCmd("certificat FTPS de ProFTPD", DefaultTimeout, "proftpd", "tls", "ensure")
}

// SSHDLimits : protection des connexions SSH (Sécurité > Login Protection, G-398) :
// « w3panel-root sshd limits on|off <essais> <pénalité s> <maximum s> [exemptions] » écrit
// sshd_config.d/w3panel-limits.conf, le fait vérifier par sshd -t (ancien fichier remis s'il
// est refusé) et fait relire sshd. exempt : adresses et réseaux séparés par des virgules (vide :
// aucun) ; w3panel-root refait tous les contrôles.
func SSHDLimits(enabled bool, tries, penalty, max int, exempt string) Cmd {
	on := "off"
	if enabled {
		on = "on"
	}
	args := []string{"sshd", "limits", on, strconv.Itoa(tries), strconv.Itoa(penalty), strconv.Itoa(max)}
	if exempt != "" {
		args = append(args, exempt)
	}
	return rootCmd("protection des connexions SSH", DefaultTimeout, args...)
}

// SSHDEffective : valeurs en vigueur de sshd (« sshd -T » filtré : essais, pénalités,
// exemptions), par « w3panel-root sshd effective ».
func SSHDEffective() Cmd {
	return rootCmd("réglages en vigueur de sshd", DefaultTimeout, "sshd", "effective")
}

// SSHDPenalties : lignes du journal de ssh.service sur les pénalités des 25 dernières heures, les
// plus récentes d'abord (« w3panel-root sshd penalties » ; 1 Mio au plus).
func SSHDPenalties() Cmd {
	c := rootCmd("pénalités de sshd", DefaultTimeout, "sshd", "penalties")
	c.MaxOutput = 1 << 20
	return c
}

// SSHDClearPenalties : sshd relu, toutes les pénalités en cours effacées (« w3panel-root sshd
// clear-penalties » ; sessions ouvertes gardées).
func SSHDClearPenalties() Cmd {
	return rootCmd("pénalités de sshd effacées", DefaultTimeout, "sshd", "clear-penalties")
}

// ProftpdLimits : protection des connexions FTP et FTPS (Sécurité > Login Protection, G-399) :
// « w3panel-root proftpd limits on|off <échecs> <fenêtre s> <durée s> [exemptions] » écrit
// conf.d/w3panel-limits.conf (mod_ban), le fait vérifier par proftpd -t et redémarre ProFTPD
// (ancien fichier remis s'il est refusé ou si ProFTPD ne repart pas). Sans ProFTPD : rien.
func ProftpdLimits(enabled bool, attempts, window, duration int, exempt string) Cmd {
	on := "off"
	if enabled {
		on = "on"
	}
	args := []string{"proftpd", "limits", on, strconv.Itoa(attempts), strconv.Itoa(window), strconv.Itoa(duration)}
	if exempt != "" {
		args = append(args, exempt)
	}
	return rootCmd("protection des connexions FTP", DefaultTimeout, args...)
}

// ProftpdBans : adresses bannies par ProFTPD en ce moment (« w3panel-root proftpd bans » :
// sortie de « ftpdctl ban info -v », ou « absent » sans ProFTPD).
func ProftpdBans() Cmd {
	c := rootCmd("bannissements de ProFTPD", DefaultTimeout, "proftpd", "bans")
	c.MaxOutput = 1 << 20
	return c
}

// ProftpdPermit : bannissement d'une adresse levé, FTP et FTPS (« w3panel-root proftpd
// permit <adresse> »). L'adresse, sous forme canonique, est revérifiée du côté root.
func ProftpdPermit(addr string) (Cmd, error) {
	a, err := netip.ParseAddr(addr)
	if err != nil || a.Zone() != "" || a.Is4In6() || a.String() != addr {
		return Cmd{}, fmt.Errorf("adresse invalide : %q", addr)
	}
	return rootCmd("bannissement FTP levé", DefaultTimeout, "proftpd", "permit", addr), nil
}

// SSHDConfig : fichier de sshd des comptes de sites, posé par w3panel-root depuis le modèle du
// paquet (« w3panel-root sshd config » ; le mot de passe se règle par site depuis G-244).
func SSHDConfig() Cmd {
	return rootCmd("configuration SFTP de sshd", DefaultTimeout, "sshd", "config")
}

// AccountSiteShell pose l'interpréteur du compte d'un site : /usr/sbin/nologin quand SSH/SFTP est
// désactivé pour lui (nologin vrai), /bin/bash sinon.
func AccountSiteShell(name string, nologin bool) (Cmd, error) {
	if err := checkUser(name); err != nil {
		return Cmd{}, err
	}
	arg := "bash"
	if nologin {
		arg = "nologin"
	}
	return accountCmd("shell "+name, DefaultTimeout, nil, "site-shell", name, arg), nil
}

// AccountSitePassword met le compte d'un site, ou un compte SFTP d'avant de ce site, dans le
// groupe du mot de passe SSH/SFTP permis (G-244) ou l'en retire.
func AccountSitePassword(name string, allowed bool) (Cmd, error) {
	if err := checkUser(name); err != nil {
		return Cmd{}, err
	}
	arg := "no"
	if allowed {
		arg = "yes"
	}
	return accountCmd("password-group "+name, DefaultTimeout, nil, "site-password", name, arg), nil
}

// FTPUsers : comptes FTPS des sites (G-244, G-246) écrits par w3panel-root dans le fichier
// d'utilisateurs de ProFTPD ; lignes « <compte> <nom> <hachage bcrypt> <ftps|ftp> <dossier> » sur
// l'entrée standard (la liste entière : le fichier est réécrit). Sortie : une ligne
// « ignoré <compte>.<nom> : <raison> » par compte dont le dossier est refusé.
func FTPUsers(lines string) Cmd {
	c := rootCmd("comptes FTPS des sites", DefaultTimeout, "proftpd", "users")
	c.Stdin = []byte(lines)
	return c
}

// ftpLoginRe : nom de connexion d'un compte FTPS (<compte>.<nom>, G-246).
var ftpLoginRe = regexp.MustCompile(`^[a-z0-9_][a-z0-9_-]*\.[a-z0-9][a-z0-9-]{1,15}$`)

// FTPKick : sessions ouvertes d'un seul compte FTPS coupées (« w3panel-root proftpd kick »,
// G-246), après sa suppression ou un changement de mot de passe ou de dossier.
func FTPKick(login string) (Cmd, error) {
	if !ftpLoginRe.MatchString(login) {
		return Cmd{}, fmt.Errorf("%w : compte FTPS %q", ErrNotAllowed, login)
	}
	return rootCmd("sessions d'un compte FTPS", DefaultTimeout, "proftpd", "kick", login), nil
}

// SSHDCheck : sshd applique l'enfermement SFTP au compte (« w3panel-root sshd check »,
// par sshd -T) ; refus (code 2) sinon.
func SSHDCheck(name string) (Cmd, error) {
	if err := checkUser(name); err != nil {
		return Cmd{}, err
	}
	return rootCmd("sshd -T "+name, DefaultTimeout, "sshd", "check", name), nil
}

// SSHDReload : sshd relit sa configuration s'il tourne (systemctl try-reload-or-restart ssh) ;
// seule opération acceptée par w3panel-root sur l'unité ssh.
func SSHDReload() Cmd {
	return rootCmd("systemctl try-reload-or-restart ssh", DefaultTimeout, "service", "try-reload", "ssh")
}

// Mkdir crée un dossier (et ses parents) avec mode et propriétaire. En root : dossier géré
// seulement, par « w3panel-root file mkdir », qui fixe lui-même le mode et le propriétaire.
func Mkdir(path, mode, owner, group, as string) (Cmd, error) {
	if err := CheckPath(path); err != nil {
		return Cmd{}, err
	}
	if err := checkMode(mode); err != nil {
		return Cmd{}, err
	}
	if as == AsRoot {
		return rootFileCmd("mkdir", DefaultTimeout, nil, "mkdir", path)
	}
	args := []string{"-d", "-m", mode}
	if owner != "" {
		if !ownerRe.MatchString(owner) || !ownerRe.MatchString(group) {
			return Cmd{}, fmt.Errorf("%w : propriétaire invalide", ErrNotAllowed)
		}
		args = append(args, "-o", owner, "-g", group)
	}
	return Cmd{Name: "mkdir", Program: ProgInstall, Args: append(args, "--", path), As: as, Timeout: DefaultTimeout}, nil
}

// ChownTree : w3panel-chown-tree <propriétaire> <groupe> <compte du dossier> <chemin
// relatif>, en root. Le programme ouvre /home/<compte du dossier>/<chemin relatif> sans
// suivre aucun lien (openat2) et change les propriétaires par descripteurs (audit AE-6) :
// « chown -R » sur un chemin contrôlé auparavant laissait un utilisateur de site remplacer
// un composant par un lien entre le contrôle et l'action. Remplace /usr/bin/chown en root.
func ChownTree(owner, group, homeAccount, rel string) (Cmd, error) {
	for _, n := range []string{owner, group, homeAccount} {
		if err := checkUser(n); err != nil {
			return Cmd{}, err
		}
	}
	if homeAccount != owner && homeAccount != group {
		return Cmd{}, fmt.Errorf("%w : dossier de %q hors du propriétaire et du groupe", ErrNotAllowed, homeAccount)
	}
	if rel == "" || filepath.IsAbs(rel) || strings.ContainsRune(rel, 0) || (rel != "." && filepath.Clean(rel) != rel) || rel == ".." || strings.HasPrefix(rel, "../") {
		return Cmd{}, fmt.Errorf("%w : chemin relatif %q", ErrNotAllowed, rel)
	}
	return Cmd{Name: "chown " + homeAccount + "/" + rel, Program: ProgChownTree, Args: []string{owner, group, homeAccount, rel}, As: AsRoot, Timeout: LongTimeout}, nil
}

// Chmod change le mode (récursif si demandé), sous l'identité d'un site ou du panneau : jamais
// en root (les fichiers du système reçoivent leur mode de w3panel-root).
func Chmod(path, mode string, recursive bool, as string) (Cmd, error) {
	if as == AsRoot {
		return Cmd{}, fmt.Errorf("%w : chmod en root", ErrNotAllowed)
	}
	if err := CheckPath(path); err != nil {
		return Cmd{}, err
	}
	if err := checkMode(mode); err != nil {
		return Cmd{}, err
	}
	var args []string
	if recursive {
		args = []string{"-R"}
	}
	return Cmd{Name: "chmod", Program: ProgChmod, Args: append(args, mode, "--", path), As: as, Timeout: LongTimeout}, nil
}

// Remove supprime un fichier ou un dossier (récursif si demandé), sans erreur s'il
// n'existe pas. En root : fichier ou dossier géré seulement, par « w3panel-root file
// remove » (un dossier géré est retiré avec son contenu).
func Remove(path string, recursive bool, as string) (Cmd, error) {
	if err := CheckPath(path); err != nil {
		return Cmd{}, err
	}
	if as == AsRoot {
		return rootFileCmd("rm", LongTimeout, nil, "remove", path)
	}
	args := []string{"-f"}
	if recursive {
		args = []string{"-rf", "--one-file-system"}
	}
	return Cmd{Name: "rm", Program: ProgRm, Args: append(args, "--", path), As: as, Timeout: LongTimeout}, nil
}

// Symlink crée ou remplace le lien link vers target, sous l'identité d'un site ou du panneau :
// jamais en root.
func Symlink(target, link, as string) (Cmd, error) {
	if as == AsRoot {
		return Cmd{}, fmt.Errorf("%w : lien en root", ErrNotAllowed)
	}
	if err := CheckPath(link); err != nil {
		return Cmd{}, err
	}
	if target == "" || strings.ContainsRune(target, 0) {
		return Cmd{}, fmt.Errorf("%w : cible de lien invalide", ErrNotAllowed)
	}
	return Cmd{Name: "ln", Program: ProgLn, Args: []string{"-sfn", "--", target, link}, As: as, Timeout: DefaultTimeout}, nil
}

// accountCmd construit un appel « w3panel-root account <opération> … », en root. Les
// contrôles faits ici (noms, chemins) servent à refuser tôt, avec un message clair ; ceux qui
// comptent pour la sécurité sont refaits par w3panel-root (internal/rootop), que le panneau
// AccountSSHDeny : le compte d'un site n'ouvre plus de session SSH (groupe
// w3panel-site-owners, refusé par sshd) et ses sessions ouvertes sont coupées
// (« w3panel-root account ssh-deny », G-195).
func AccountSSHDeny(name string) (Cmd, error) {
	if err := checkUser(name); err != nil {
		return Cmd{}, err
	}
	return accountCmd("ssh-deny "+name, DefaultTimeout, nil, "ssh-deny", name), nil
}

// Modes de connexion du compte d'un site (rootop.SiteLogin*).
const (
	SiteLoginOff   = "off"
	SiteLoginShell = "shell"
	SiteLoginSFTP  = "sftp"
)

func checkSiteLoginMode(mode string) error {
	if mode != SiteLoginOff && mode != SiteLoginShell && mode != SiteLoginSFTP {
		return fmt.Errorf("%w : mode de connexion %q", ErrNotAllowed, mode)
	}
	return nil
}

// Modes FTP du compte d'un site (w3panel-root account site-ftp).
const (
	SiteFTPOff   = "off"
	SiteFTPS     = "ftps"
	SiteFTPPlain = "ftp"
)

// AccountSiteFTP règle le FTPS du compte d'un site (G-243) : « off », « ftps » ou « ftp ».
func AccountSiteFTP(name, mode string) (Cmd, error) {
	if err := checkUser(name); err != nil {
		return Cmd{}, err
	}
	if mode != SiteFTPOff && mode != SiteFTPS && mode != SiteFTPPlain {
		return Cmd{}, fmt.Errorf("%w : mode FTP %q", ErrNotAllowed, mode)
	}
	return accountCmd("ftp "+name+" "+mode, DefaultTimeout, nil, "site-ftp", name, mode), nil
}

// AccountSiteUmask pose le masque de création 027 (champ de commentaire lu par pam_umask) sur
// le compte d'un site créé avant G-241 ; les comptes créés depuis le reçoivent de useradd.
func AccountSiteUmask(name string) (Cmd, error) {
	if err := checkUser(name); err != nil {
		return Cmd{}, err
	}
	return accountCmd("umask "+name, DefaultTimeout, nil, "site-umask", name), nil
}

// AccountSiteLogin règle la connexion du compte d'un site (« w3panel-root account
// site-login », G-241) : shell, SFTP seul enfermé dans /home, ou refusé par sshd. Un mode qui
// retire un droit coupe les sessions SSH ouvertes du compte.
func AccountSiteLogin(name, mode string) (Cmd, error) {
	if err := checkUser(name); err != nil {
		return Cmd{}, err
	}
	if err := checkSiteLoginMode(mode); err != nil {
		return Cmd{}, err
	}
	return accountCmd("site-login "+name, DefaultTimeout, nil, "site-login", name, mode), nil
}

// AccountSiteLogout coupe les sessions du compte d'un site (sshd et sessions de connexion,
// processus détachés compris) sans changer sa connexion (« w3panel-root account
// site-logout », G-263) : clé retirée ou mot de passe changé.
func AccountSiteLogout(name string) (Cmd, error) {
	if err := checkUser(name); err != nil {
		return Cmd{}, err
	}
	return accountCmd("site-logout "+name, DefaultTimeout, nil, "site-logout", name), nil
}

// SSHDCheckSite : sshd applique bien au compte du site les règles de son mode (« w3panel-root
// sshd check-site », par sshd -T) ; refus (code 2) sinon.
func SSHDCheckSite(name, mode string) (Cmd, error) {
	if err := checkUser(name); err != nil {
		return Cmd{}, err
	}
	if err := checkSiteLoginMode(mode); err != nil {
		return Cmd{}, err
	}
	return rootCmd("sshd -T "+name, DefaultTimeout, "sshd", "check-site", name, mode), nil
}

// SSHDCheckDeny : sshd refuse bien le compte du site (« w3panel-root sshd check-deny », par
// sshd -T) ; refus (code 2) sinon.
func SSHDCheckDeny(name string) (Cmd, error) {
	if err := checkUser(name); err != nil {
		return Cmd{}, err
	}
	return rootCmd("sshd -T "+name, DefaultTimeout, "sshd", "check-deny", name), nil
}

// AccountLock : compte SSH, SFTP ou FTP d'un site bloqué (date d'expiration) ou débloqué
// (« w3panel-root account lock|unlock », accès par site, G-188).
func AccountLock(name string, lock bool) Cmd {
	op := "unlock"
	if lock {
		op = "lock"
	}
	return accountCmd("usermod --expiredate "+name, DefaultTimeout, nil, op, name)
}

// AccountFTPPlain : compte FTP dans le groupe du FTP en clair ou non (« w3panel-root account
// ftp-plain », G-188).
func AccountFTPPlain(name string, plain bool) Cmd {
	arg := "no"
	if plain {
		arg = "yes"
	}
	return accountCmd("gpasswd ftp-plain "+name, DefaultTimeout, nil, "ftp-plain", name, arg)
}

// ne peut pas contourner : le compte visé doit être un compte géré par le panneau.
func accountCmd(name string, timeout time.Duration, stdin []byte, args ...string) Cmd {
	return Cmd{Name: name, Program: ProgRoot, Args: append([]string{"account"}, args...), As: AsRoot, Stdin: stdin, Timeout: timeout}
}

// ChangePassword : mot de passe d'un compte géré, par « w3panel-root account password »
// (chpasswd), transmis sur l'entrée standard (le PHP le passait en argument d'echo, visible
// dans ps). Caractères de contrôle refusés (injection d'une seconde ligne « compte:mot de
// passe »).
func ChangePassword(userName, password string) (Cmd, error) {
	if !ownerRe.MatchString(userName) || reservedUsers[userName] {
		return Cmd{}, fmt.Errorf("%w : compte refusé", ErrNotAllowed)
	}
	for _, r := range password {
		if r < 0x20 || r == 0x7f {
			return Cmd{}, fmt.Errorf("%w : mot de passe avec caractère de contrôle", ErrNotAllowed)
		}
	}
	if password == "" {
		return Cmd{}, fmt.Errorf("%w : mot de passe vide", ErrNotAllowed)
	}
	return accountCmd("chpasswd", DefaultTimeout, []byte(userName+":"+password+"\n"), "password", userName), nil
}

// File décrit un fichier à écrire.
type File struct {
	Path    string
	Content []byte
	Mode    string // octal, par exemple "644"
	Owner   string // vide : propriétaire de l'identité qui écrit
	Group   string
	As      string // identité qui écrit (AsRoot pour /etc, utilisateur de site pour son dossier)
}

// WriteFile écrit un fichier de façon atomique : contenu exact (aucune interprétation,
// pas de limite de taille d'argument) transmis à install par l'entrée standard dans un
// fichier temporaire du même dossier, mode et propriétaire posés à la création, puis
// renommage. Le PHP faisait « echo … | sudo tee » (antislashs interprétés, contenu dans
// la liste des processus, mode hérité de l'umask).
//
// En root (AE-7, lot 3) : une seule commande, « w3panel-root file write <chemin> », contenu
// sur l'entrée standard. w3panel-root ne reconnaît que les fichiers gérés, contrôle le
// contenu, fixe le mode et le propriétaire (Mode, Owner et Group ne sont alors qu'indicatifs)
// et fait lui-même l'écriture atomique.
func WriteFile(ctx context.Context, r Runner, f File) error {
	if err := CheckPath(f.Path); err != nil {
		return err
	}
	if err := checkMode(f.Mode); err != nil {
		return err
	}
	if f.As == AsRoot {
		content := f.Content
		if content == nil {
			content = []byte{}
		}
		c, err := rootFileCmd("écriture de "+filepath.Base(f.Path), DefaultTimeout, content, "write", f.Path)
		if err != nil {
			return err
		}
		_, err = r.Run(ctx, c)
		return err
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(f.Path), ".w3panel-"+hex.EncodeToString(rnd[:]))
	args := []string{"-T", "-m", f.Mode}
	if f.Owner != "" {
		if !ownerRe.MatchString(f.Owner) || !ownerRe.MatchString(f.Group) {
			return fmt.Errorf("%w : propriétaire invalide", ErrNotAllowed)
		}
		args = append(args, "-o", f.Owner, "-g", f.Group)
	}
	content := f.Content
	if content == nil {
		content = []byte{}
	}
	name := "écriture de " + filepath.Base(f.Path)
	if f.As == AsPanel {
		// install relit le contenu par /dev/stdin : wpanel est propriétaire du tube créé par le
		// panneau.
		if _, err := r.Run(ctx, Cmd{Name: name, Program: ProgInstall, Args: append(args, "/dev/stdin", tmp), As: f.As, Stdin: content, Timeout: DefaultTimeout}); err != nil {
			return err
		}
	} else {
		// Compte de site : rouvrir /dev/stdin, tube de wpanel en 0600, est refusé (« install:
		// cannot open '/dev/stdin' for reading: Permission denied », vu sur la VM de test à la
		// création d'un site). Le fichier temporaire est créé vide (mode posé), puis rempli par
		// dd, qui lit le descripteur 0 sans le rouvrir. Mode sans écriture pour le propriétaire
		// (conf.php de Dolibarr en 400) : dd ne pourrait pas ouvrir le fichier (« Permission
		// denied », vu sur la VM de test) ; il est créé avec u+w, rempli, puis mis au mode demandé
		// avant d'être renommé.
		m, _ := strconv.ParseUint(f.Mode, 8, 32)
		readOnly := m&0o200 == 0
		if readOnly {
			args[2] = fmt.Sprintf("%o", m|0o200)
		}
		if _, err := r.Run(ctx, Cmd{Name: name, Program: ProgInstall, Args: append(args, "/dev/null", tmp), As: f.As, Timeout: DefaultTimeout}); err != nil {
			return err
		}
		if _, err := r.Run(ctx, Cmd{Name: name, Program: ProgDd, Args: []string{"of=" + tmp, "status=none"}, As: f.As, Stdin: content, Timeout: DefaultTimeout}); err != nil {
			_, _ = r.Run(ctx, Cmd{Name: "nettoyage", Program: ProgRm, Args: []string{"-f", "--", tmp}, As: f.As, Timeout: DefaultTimeout})
			return err
		}
		if readOnly {
			if _, err := r.Run(ctx, Cmd{Name: name, Program: ProgChmod, Args: []string{f.Mode, "--", tmp}, As: f.As, Timeout: DefaultTimeout}); err != nil {
				_, _ = r.Run(ctx, Cmd{Name: "nettoyage", Program: ProgRm, Args: []string{"-f", "--", tmp}, As: f.As, Timeout: DefaultTimeout})
				return err
			}
		}
	}
	if _, err := r.Run(ctx, Cmd{Name: "remplacement de " + filepath.Base(f.Path), Program: ProgMv, Args: []string{"-f", "-T", "--", tmp, f.Path}, As: f.As, Timeout: DefaultTimeout}); err != nil {
		_, _ = r.Run(ctx, Cmd{Name: "nettoyage", Program: ProgRm, Args: []string{"-f", "--", tmp}, As: f.As, Timeout: DefaultTimeout})
		return err
	}
	return nil
}

// EchoContent reproduit le contenu effectivement écrit par « echo … | tee » : un saut de
// ligne final ajouté. Les fichiers générés (vhost, pool, cron…) gardent ainsi tous la même
// forme.
func EchoContent(s string) []byte { return []byte(s + "\n") }

// checkUser refuse un nom de compte invalide ou réservé.
func checkUser(name string) error {
	if !ownerRe.MatchString(name) || reservedUsers[name] {
		return fmt.Errorf("%w : compte %q refusé", ErrNotAllowed, name)
	}
	return nil
}

// CheckUser : nom de compte acceptable pour une commande lancée sous l'identité d'un site
// (forme du nom, comptes réservés refusés), pour les paquets qui construisent eux-mêmes une
// commande à script fixe.
func CheckUser(name string) error { return checkUser(name) }

// UserDel supprime un compte géré (userdel -f, avec -r pour supprimer aussi le dossier
// personnel /home/<compte>). Un compte déjà absent est accepté : la suppression est rejouable.
func UserDel(name string, removeHome bool) (Cmd, error) {
	if err := checkUser(name); err != nil {
		return Cmd{}, err
	}
	op, timeout := "delete", LongTimeout
	if removeHome {
		op, timeout = "delete-home", DeleteHomeTimeout
	}
	return accountCmd("userdel "+name, timeout, nil, op, name), nil
}

// KillUserProcesses : pkill -9 -u <compte> (code 1 = aucun processus, accepté), attendu
// avant userdel (le PHP le lançait en arrière-plan).
func KillUserProcesses(name string) (Cmd, error) {
	if err := checkUser(name); err != nil {
		return Cmd{}, err
	}
	c := accountCmd("pkill "+name, DefaultTimeout, nil, "kill", name)
	c.OKCodes = []int{0, 1}
	return c, nil
}

// RemoveCrontab : crontab -r -u <compte> (code 1 = pas de crontab, accepté comme le
// « || true » du PHP).
func RemoveCrontab(name string) (Cmd, error) {
	if err := checkUser(name); err != nil {
		return Cmd{}, err
	}
	c := accountCmd("crontab -r "+name, DefaultTimeout, nil, "crontab-remove", name)
	c.OKCodes = []int{0, 1}
	return c, nil
}

// UserAdd crée le compte d'un site (Creator::createUser : useradd -m -k <squelette>
// -s /bin/bash -d /home/<compte>), avec son groupe du même nom, membre du groupe des comptes
// gérés. Le dossier, le squelette et l'interpréteur sont fixés par w3panel-root. Le mot de
// passe est posé ensuite par ChangePassword (le PHP le passait en argument).
func UserAdd(name string) (Cmd, error) {
	if err := checkUser(name); err != nil {
		return Cmd{}, err
	}
	return accountCmd("useradd "+name, DefaultTimeout, nil, "add-site", name), nil
}

// NginxLogRoot est le dossier des journaux nginx écrits par W3Panel : un sous-dossier par
// site, et les journaux du domaine personnalisé du panneau (audit AC-1).
const NginxLogRoot = "/var/log/w3panel/nginx"

// SiteNginxLogDir renvoie le dossier des journaux nginx d'un site. Il appartient à root (groupe
// du site, 0750) : le processus maître de nginx, qui tourne en root, y ouvre les journaux, et
// l'utilisateur du site ne doit pouvoir ni y remplacer un fichier par un lien ni renommer le
// dossier (les journaux étaient dans ~/logs/nginx, modifiable par l'utilisateur).
func SiteNginxLogDir(user string) string { return NginxLogRoot + "/" + user }

// Pare-feu applicatif (G-101) : le panneau écrit la configuration d'un site dans
// WAFSitesDir/<domaine>.conf ; w3panel-nginx-modules en tient la copie
// WAFActiveDir/<domaine>.conf, incluse par le vhost (commentaire quand le module ou les règles
// manquent). Journal d'audit du site : WAFAuditDir/<domaine>.log (root 0750, fermé aux
// comptes des sites).
const (
	WAFSitesDir  = "/etc/nginx/modsecurity/sites"
	WAFActiveDir = "/etc/nginx/modsecurity/active"
	WAFAuditDir  = "/var/log/w3panel/modsecurity"
)

// WAFSiteFile, WAFActiveFile, WAFAuditLog : fichiers du pare-feu applicatif d'un site.
// Fichiers d'un site nommés par site.Site.FileKey : compte, ou domaine non migré (G-358).
func WAFSiteFile(key string) string   { return WAFSitesDir + "/" + key + ".conf" }
func WAFActiveFile(key string) string { return WAFActiveDir + "/" + key + ".conf" }
func WAFAuditLog(key string) string   { return WAFAuditDir + "/" + key + ".log" }

// NginxModulesSync : w3panel-nginx-modules sync, en root : copie les fichiers des sites
// dans active/, charge ou retire les règles, contrôle (nginx -t) et recharge nginx. Code 1 :
// configuration refusée (celle d'avant est gardée).
func NginxModulesSync() Cmd {
	return Cmd{Name: "pare-feu applicatif : sync", Program: ProgNginxModules, Args: []string{"sync"}, As: AsRoot, Timeout: LongTimeout}
}

// NginxModulesStatus : w3panel-nginx-modules status, en root (une ligne : « loaded … crs=… »,
// « loaded … rules=unused|unavailable » ou « unavailable <raison> »).
func NginxModulesStatus() Cmd {
	return Cmd{Name: "pare-feu applicatif : status", Program: ProgNginxModules, Args: []string{"status"}, As: AsRoot, Timeout: DefaultTimeout}
}

// wafDomainRe : nom du journal d'audit d'un site : domaine (site non migré) ou compte (G-358).
var wafDomainRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+|[a-z_][a-z0-9_-]{0,31})$`)

// NginxModulesAudit : w3panel-nginx-modules audit <domaine>, en root (G-103) : fin du
// journal d'audit JSON du site (1 Mo au plus), dans un dossier fermé aux comptes des sites.
func NginxModulesAudit(domain string) (Cmd, error) {
	if !wafDomainRe.MatchString(domain) {
		return Cmd{}, fmt.Errorf("%w : domaine %q", ErrNotAllowed, domain)
	}
	return Cmd{Name: "pare-feu applicatif : audit", Program: ProgNginxModules, Args: []string{"audit", domain}, As: AsRoot,
		Timeout: DefaultTimeout, MaxOutput: 2 << 20}, nil
}

// SiteNginxLogDirCreate crée le dossier des journaux nginx d'un site (root:<groupe du site>,
// 0750) : le site lit ses journaux par son groupe, sans pouvoir les modifier.
func SiteNginxLogDirCreate(user string) (Cmd, error) {
	if err := checkUser(user); err != nil {
		return Cmd{}, err
	}
	return Mkdir(SiteNginxLogDir(user), "750", "root", user, AsRoot)
}

// SiteNginxLogFiles : journaux nginx d'un site, écrits par son vhost (internal/vhost).
var SiteNginxLogFiles = []string{"access.log", "error.log"}

// SiteNginxLogFileCreate crée, vide, un journal nginx d'un site en root:<groupe du site> 0640.
// Créés par nginx (maître en root), ils naissaient en root:root 0640, illisibles par le site :
// la page des journaux restait vide (vu sur la VM de test). nginx écrit à la suite d'un
// fichier existant sans changer son propriétaire, et logrotate les recrée en
// root:<groupe> 0640 (resources/etc/logrotate/template). Pas de dossier setgid : les unités
// avaient RestrictSUIDSGID=yes jusqu'à la 0.4.2 (G-061), que sudo hérite, et la création du
// site échouait.
func SiteNginxLogFileCreate(user, name string) (Cmd, error) {
	if err := checkUser(user); err != nil {
		return Cmd{}, err
	}
	if !slices.Contains(SiteNginxLogFiles, name) {
		return Cmd{}, fmt.Errorf("%w : journal %q", ErrNotAllowed, name)
	}
	return rootFileCmd("journal nginx "+name, DefaultTimeout, []byte{}, "write", SiteNginxLogDir(user)+"/"+name)
}

// WebServerUser est le compte des processus de nginx : celui du paquet nginx de Debian et
// d'Ubuntu (« user www-data; », décision G-134 ; « nginx » avec le paquet de nginx.org
// jusqu'à la 0.4.23).
const WebServerUser = "www-data"

// LegacyWebServerUser : compte du nginx de nginx.org (serveurs installés jusqu'à la 0.4.23,
// passés de force en 0.5.x, G-146), parfois resté membre du groupe des sites. Un site dont il
// est membre est lu par son groupe ; web-ungroup le retire aussi (G-259, LP-AUDIT-179 b).
const LegacyWebServerUser = "nginx"

// GroupDel supprime le groupe d'un site après son utilisateur. userdel garde un groupe qui
// a encore des membres, et nginx est membre du groupe de chaque site (AddWebServerToGroup) :
// le groupe restait, et un site du même utilisateur ne pouvait plus être créé (« useradd:
// group … exists », vu sur la VM de test). Un groupe déjà absent est accepté.
// Garde-fou : jamais un nom réservé ni un groupe système (GID < 1000 : sudo, adm…).
func GroupDel(name string) (Cmd, error) {
	if err := checkUser(name); err != nil {
		return Cmd{}, err
	}
	if g, err := user.LookupGroup(name); err == nil {
		if gid, err := strconv.Atoi(g.Gid); err != nil || gid < 1000 {
			return Cmd{}, fmt.Errorf("%w : groupe système %q refusé", ErrNotAllowed, name)
		}
	}
	return accountCmd("groupdel "+name, DefaultTimeout, nil, "group-delete", name), nil
}

// AddWebServerToGroup ajoute nginx au groupe d'un site (usermod -a -G). Les dossiers des
// sites sont en 770 : sans ce groupe, nginx ne pourrait pas servir leurs fichiers statiques.
// Le groupe est pris en compte par les processus de nginx relancés au rechargement suivant.
func AddWebServerToGroup(group string) (Cmd, error) {
	if err := checkUser(group); err != nil {
		return Cmd{}, err
	}
	return accountCmd("usermod "+WebServerUser, DefaultTimeout, nil, "web-group", group), nil
}

// RemoveWebServerFromGroup retire nginx du groupe d'un site (gpasswd -d, sans effet s'il n'en
// est pas membre) : le site ne lui est plus ouvert que par les ACL qu'il a reçues
// (internal/webaccess). Un processus de nginx garde ses groupes jusqu'à son remplacement, au
// rechargement suivant.
func RemoveWebServerFromGroup(group string) (Cmd, error) {
	if err := checkUser(group); err != nil {
		return Cmd{}, err
	}
	return accountCmd("gpasswd "+WebServerUser, DefaultTimeout, nil, "web-ungroup", group), nil
}

// CopyTree copie un dossier (cp -R, sans conserver le propriétaire) sous l'identité as :
// la copie appartient à cet utilisateur (le PHP copiait en root puis faisait chown -R).
func CopyTree(src, dst, as string) (Cmd, error) {
	if err := CheckPath(src); err != nil {
		return Cmd{}, err
	}
	if err := CheckPath(dst); err != nil {
		return Cmd{}, err
	}
	return Cmd{Name: "cp " + filepath.Base(src), Program: ProgCp, Args: []string{"-R", "-T", "--no-preserve=ownership", "--", src, dst}, As: as, Timeout: LongTimeout}, nil
}

// Move renomme src en dst (mv -T : dst ne doit pas être un dossier existant où src serait
// déplacé) sous l'identité as. En root : seulement la mise en place d'un certificat écrit sous
// un nom provisoire (<fichier>.new), par « w3panel-root file rename ».
func Move(src, dst, as string) (Cmd, error) {
	if err := CheckPath(src); err != nil {
		return Cmd{}, err
	}
	if err := CheckPath(dst); err != nil {
		return Cmd{}, err
	}
	if as == AsRoot {
		return rootFileCmd("mv "+filepath.Base(src), DefaultTimeout, nil, "rename", src, dst)
	}
	return Cmd{Name: "mv " + filepath.Base(src), Program: ProgMv, Args: []string{"-T", "--", src, dst}, As: as, Timeout: DefaultTimeout}, nil
}

// Download télécharge une URL HTTPS dans un fichier, sous l'identité as : certificat vérifié,
// HTTPS imposé y compris après redirection (le PHP : curl -k, en root).
func Download(url, out, as string, timeout time.Duration) (Cmd, error) {
	if !strings.HasPrefix(url, "https://") || strings.ContainsAny(url, " \n") {
		return Cmd{}, fmt.Errorf("%w : URL %q", ErrNotAllowed, url)
	}
	if err := CheckPath(out); err != nil {
		return Cmd{}, err
	}
	return Cmd{Name: "téléchargement de " + filepath.Base(url), Program: ProgCurl,
		Args: []string{"-fsSL", "--proto", "=https", "--proto-redir", "=https", "--tlsv1.2", "--max-time", fmt.Sprint(int(timeout.Seconds())), "-o", out, "--", url},
		As:   as, Timeout: timeout + 10*time.Second}, nil
}

// DownloadLimited télécharge comme Download, sans suivre de redirection (l'appelant les a suivies
// et contrôlées) et en s'arrêtant à max octets (curl sort alors avec le code 63).
func DownloadLimited(url, out, as string, timeout time.Duration, max int64) (Cmd, error) {
	c, err := Download(url, out, as, timeout)
	if err != nil {
		return Cmd{}, err
	}
	c.Args = append([]string{"-fsS", "--globoff", "--max-filesize", strconv.FormatInt(max, 10)}, c.Args[1:]...)
	return c, nil
}

// ExtractTarGz extrait une archive .tar.gz dans dir sous l'identité as (le PHP : bsdtar en root).
func ExtractTarGz(archive, dir, as string) (Cmd, error) {
	if err := CheckPath(archive); err != nil {
		return Cmd{}, err
	}
	if err := CheckPath(dir); err != nil {
		return Cmd{}, err
	}
	return Cmd{Name: "extraction de " + filepath.Base(archive), Program: ProgTar, Args: []string{"-xzf", archive, "-C", dir, "--no-same-owner"}, As: as, Timeout: 60 * time.Second}, nil
}

// ExtractTarGzStrip extrait une archive .tar.gz dans dir sans ses strip premiers niveaux de
// dossiers (dossier de tête d'une archive de tag GitHub), sous l'identité d'un site seulement.
// Les modes de l'archive ne sont pas repris (umask de la commande) : l'appelant les ramène
// ensuite à 640/750.
func ExtractTarGzStrip(archive, dir, as string, strip int) (Cmd, error) {
	if as == AsRoot || as == AsPanel {
		return Cmd{}, fmt.Errorf("%w : extraction hors de l'identité d'un site", ErrNotAllowed)
	}
	if err := CheckPath(archive); err != nil {
		return Cmd{}, err
	}
	if err := CheckPath(dir); err != nil {
		return Cmd{}, err
	}
	if strip < 0 || strip > 3 {
		return Cmd{}, fmt.Errorf("%w : strip-components %d", ErrNotAllowed, strip)
	}
	return Cmd{Name: "extraction de " + filepath.Base(archive), Program: ProgTar,
		Args: []string{"-xzf", archive, "-C", dir, "--no-same-owner", "--no-same-permissions", "--strip-components=" + strconv.Itoa(strip)},
		As:   as, Timeout: 300 * time.Second}, nil
}

// sha256Re : ligne de sha256sum (« <64 hexadécimaux>  <fichier> »).
var sha256Re = regexp.MustCompile(`^([0-9a-f]{64}) `)

// SHA256File renvoie l'empreinte SHA-256 (hexadécimal minuscule) d'un fichier, lue par
// sha256sum sous l'identité d'un site.
func SHA256File(ctx context.Context, r Runner, path, as string) (string, error) {
	if as == AsRoot || as == AsPanel {
		return "", fmt.Errorf("%w : empreinte hors de l'identité d'un site", ErrNotAllowed)
	}
	if err := CheckPath(path); err != nil {
		return "", err
	}
	res, err := r.Run(ctx, Cmd{Name: "empreinte de " + filepath.Base(path), Program: ProgSha256sum, Args: []string{"--", path}, As: as, Timeout: 120 * time.Second})
	if err != nil {
		return "", err
	}
	m := sha256Re.FindSubmatch(res.Stdout)
	if m == nil {
		return "", fmt.Errorf("empreinte de %s illisible", filepath.Base(path))
	}
	return string(m[1]), nil
}

// Types de compte secondaire d'un site (Account.Kind).
const (
	AccountSSH  = "ssh"
	AccountFTP  = "ftp"
	AccountSFTP = "sftp"
)

// Account : compte FTP ou SSH d'un site (CreateUserCommand du PHP).
type Account struct {
	Name string
	Kind string // AccountSSH, AccountFTP ou AccountSFTP
	Site string // compte du site : son groupe devient le groupe principal du compte
	Home string // compte FTP : dossier personnel, dans le dossier du site
}

// inSiteHome contrôle le dossier d'un compte FTP : chemin canonique dans /home/<site>.
func inSiteHome(home, site string) error {
	if err := CheckPath(home); err != nil || (home != "/home/"+site && !strings.HasPrefix(home, "/home/"+site+"/")) || strings.ContainsAny(home, ":\n\r") {
		return fmt.Errorf("%w : dossier personnel %q", ErrNotAllowed, home)
	}
	return nil
}

// AddAccount : commande de création d'un compte SSH, FTP ou SFTP de l'ancien modèle (avant
// G-240). w3panel-root ne l'accepte plus (LP-AUDIT-211, refus) : elle ne sert plus qu'aux
// essais de siteusers, qui posent de tels comptes avec un exécuteur simulé pour éprouver leur
// modification, leur suppression et la conversion des anciens sites.
func AddAccount(a Account) (Cmd, error) {
	if err := checkUser(a.Name); err != nil {
		return Cmd{}, err
	}
	if err := checkUser(a.Site); err != nil {
		return Cmd{}, err
	}
	switch a.Kind {
	case AccountSSH:
		if a.Home != "" {
			return Cmd{}, fmt.Errorf("%w : dossier personnel d'un compte SSH", ErrNotAllowed)
		}
		return accountCmd("useradd "+a.Name, DefaultTimeout, nil, "add-ssh", a.Name, a.Site), nil
	case AccountFTP:
		if err := inSiteHome(a.Home, a.Site); err != nil {
			return Cmd{}, err
		}
		return accountCmd("useradd "+a.Name, DefaultTimeout, nil, "add-ftp", a.Name, a.Site, a.Home), nil
	case AccountSFTP:
		// Dossier fixé par w3panel-root (celui du site, vu depuis l'enfermement).
		if a.Home != "" {
			return Cmd{}, fmt.Errorf("%w : dossier personnel d'un compte SFTP", ErrNotAllowed)
		}
		return accountCmd("useradd "+a.Name, DefaultTimeout, nil, "add-sftp", a.Name, a.Site), nil
	}
	return Cmd{}, fmt.Errorf("%w : type de compte %q", ErrNotAllowed, a.Kind)
}

// SetHome : dossier personnel d'un compte FTP (usermod -d), dans le dossier de son site.
func SetHome(name, site, home string) (Cmd, error) {
	if err := checkUser(name); err != nil {
		return Cmd{}, err
	}
	if err := checkUser(site); err != nil {
		return Cmd{}, err
	}
	if err := inSiteHome(home, site); err != nil {
		return Cmd{}, err
	}
	return accountCmd("usermod "+name, DefaultTimeout, nil, "ftp-home", name, home), nil
}

// SiteDiskUsageTimeout : durée maximale de la mesure du dossier d'un site.
const SiteDiskUsageTimeout = 10 * time.Minute

// SiteDiskUsage : du -s -x -P -B1 -- /home/<site> sous l'identité du site (G-068). Aucun
// droit root : le compte du site ne voit que ce qu'il peut lire, ce qui couvre son dossier.
// -P : aucun lien symbolique suivi (le lien ~/logs/nginx compte pour lui-même) ; -x : un
// seul système de fichiers ; -B1 : octets réellement alloués ; liens physiques comptés une
// fois. Code 1 accepté : du affiche quand même le total si un sous-dossier est illisible.
func SiteDiskUsage(siteUser string) (Cmd, error) {
	if !userNameRe.MatchString(siteUser) || reservedUsers[siteUser] {
		return Cmd{}, fmt.Errorf("%w : compte %q", ErrNotAllowed, siteUser)
	}
	return Cmd{Name: "du " + siteUser, Program: ProgDu, Args: []string{"-s", "-x", "-P", "-B1", "--", "/home/" + siteUser},
		As: siteUser, Timeout: SiteDiskUsageTimeout, OKCodes: []int{0, 1}, MaxOutput: 4096}, nil
}

// RealPath : realpath -e sous l'identité as (chemin réel d'un dossier existant, liens
// résolus).
func RealPath(path, as string) (Cmd, error) {
	if !filepath.IsAbs(path) || strings.ContainsRune(path, 0) {
		return Cmd{}, fmt.Errorf("%w : chemin %q invalide", ErrNotAllowed, path)
	}
	return Cmd{Name: "realpath", Program: ProgRealpath, Args: []string{"-e", "--", path}, As: as, Timeout: DefaultTimeout}, nil
}

var ufwPortsRe = regexp.MustCompile(`^[0-9]{1,5}(:[0-9]{1,5})?$`)

// UfwAllow : ufw [--dry-run] allow proto <tcp|udp> from <source> to any port <ports>, par
// « w3panel-root firewall allow|check … ». Les valeurs sont des arguments séparés (le PHP
// les concaténait dans une commande shell) et contrôlées ici, puis par w3panel-root :
// adresse ou réseau littéral, ports « a » ou « a:b ».
func UfwAllow(proto, source, ports string, dryRun bool) (Cmd, error) {
	args, err := ufwRuleArgs(proto, source, ports)
	if err != nil {
		return Cmd{}, err
	}
	if dryRun {
		return rootCmd("ufw --dry-run allow", DefaultTimeout, append([]string{"firewall", "check"}, args...)...), nil
	}
	return rootCmd("ufw allow", DefaultTimeout, append([]string{"firewall", "allow"}, args...)...), nil
}

// UfwDeleteAllow : ufw delete allow proto <tcp|udp> from <source> to any port <ports>, mêmes
// contrôles qu'UfwAllow. Règle absente : ufw répond « Could not delete non-existent rule »
// avec le code 0 (vérifié avec ufw 0.36.2).
func UfwDeleteAllow(proto, source, ports string) (Cmd, error) {
	args, err := ufwRuleArgs(proto, source, ports)
	if err != nil {
		return Cmd{}, err
	}
	return rootCmd("ufw delete allow", DefaultTimeout, append([]string{"firewall", "delete"}, args...)...), nil
}

// UfwStatus : ufw status (lecture seule ; « Status: active » si le pare-feu est actif).
func UfwStatus() Cmd {
	return rootCmd("ufw status", DefaultTimeout, "firewall", "status")
}

// ufwRuleArgs : protocole, source et ports d'une règle, contrôlés (adresse ou réseau littéral,
// ports « a » ou « a:b »).
func ufwRuleArgs(proto, source, ports string) ([]string, error) {
	if proto != "tcp" && proto != "udp" {
		return nil, fmt.Errorf("%w : protocole %q", ErrNotAllowed, proto)
	}
	if _, err := netip.ParsePrefix(source); err != nil {
		if _, err := netip.ParseAddr(source); err != nil {
			return nil, fmt.Errorf("%w : source %q", ErrNotAllowed, source)
		}
	}
	if !ufwPortsRe.MatchString(ports) {
		return nil, fmt.Errorf("%w : ports %q", ErrNotAllowed, ports)
	}
	return []string{proto, source, ports}, nil
}

// Ufw : ufw --force <enable|disable>. Plus de « reset » (G-082) : entre le reset et la
// réactivation, plus aucun filtrage.
func Ufw(action string) (Cmd, error) {
	if action != "enable" && action != "disable" {
		return Cmd{}, fmt.Errorf("%w : action ufw %q", ErrNotAllowed, action)
	}
	return rootCmd("ufw "+action, DefaultTimeout, "firewall", action), nil
}

// Bornes de Journal (les mêmes que dans packaging/libexec/w3panel-journal).
const (
	JournalMaxLines = 1000
	JournalMaxBytes = 1 << 20 // sortie gardée ; au-delà, Result.Truncated
)

var journalUnitRe = regexp.MustCompile(`^(w3panel|w3panel-api|w3paneld|w3panel-adminer|nginx|mariadb|postgresql|redis-server|proftpd|php[5-9]\.[0-9]-fpm)$`)

// Journal : w3panel-journal <unité> <lignes>, en root : dernières lignes du journal systemd
// d'un service de la liste fermée du script.
func Journal(unit string, lines int) (Cmd, error) {
	if !journalUnitRe.MatchString(unit) {
		return Cmd{}, fmt.Errorf("%w : unité %q", ErrNotAllowed, unit)
	}
	if lines < 1 || lines > JournalMaxLines {
		return Cmd{}, fmt.Errorf("%w : %d lignes", ErrNotAllowed, lines)
	}
	return Cmd{Name: "journal de " + unit, Program: ProgJournal, Args: []string{unit, strconv.Itoa(lines)}, As: AsRoot, Timeout: DefaultTimeout, MaxOutput: JournalMaxBytes}, nil
}

// logReadTimeouts : modes de w3panel-logread et leur délai, plus long que leur budget de lecture
// (internal/logread). follow vit tant que la page est ouverte ; il est relancé au bout d'une heure.
var logReadTimeouts = map[string]time.Duration{"query": 20 * time.Second, "count": 25 * time.Second, "export": 90 * time.Second, "since": 60 * time.Second, "follow": time.Hour}

// LogRead : w3panel-logread <mode>, en root (account vide), ou w3panel-logread <mode> <compte>, sous
// le compte d'un site. La demande JSON passe par l'entrée standard : en argument, sudo écrirait le
// texte recherché dans le journal d'authentification. L'appelant pose Input et Output.
func LogRead(mode, account string) (Cmd, error) {
	timeout, ok := logReadTimeouts[mode]
	if !ok {
		return Cmd{}, fmt.Errorf("%w : lecture des journaux %q", ErrNotAllowed, mode)
	}
	c := Cmd{Name: "logread " + mode, Program: ProgLogRead, Args: []string{mode}, As: AsRoot, Timeout: timeout}
	if account != "" {
		if err := checkUser(account); err != nil {
			return Cmd{}, err
		}
		c.As, c.Args = account, append(c.Args, account)
	}
	return c, nil
}

// ZFSSnapshotNameRe : nom d'instantané ZFS géré par W3Panel (préfixe « w3panel- »), le même
// contrôle que packaging/libexec/w3panel-zfs.
var ZFSSnapshotNameRe = regexp.MustCompile(`^w3panel-[A-Za-z0-9._:-]{1,100}$`)

// ZFS : w3panel-zfs <list|create|destroy> [nom], en root. Le script choisit lui-même le dataset
// (celui qui contient /home) : le panneau ne passe jamais de nom de dataset ; create et
// destroy n'acceptent que des instantanés « w3panel-… », toujours récursifs (-r).
func ZFS(action, name string) (Cmd, error) {
	switch action {
	case "list":
		if name != "" {
			return Cmd{}, fmt.Errorf("%w : zfs list sans argument", ErrNotAllowed)
		}
		return Cmd{Name: "zfs list", Program: ProgZFS, Args: []string{"list"}, As: AsRoot, Timeout: DefaultTimeout, MaxOutput: 4 << 20}, nil
	case "create", "destroy":
		if !ZFSSnapshotNameRe.MatchString(name) {
			return Cmd{}, fmt.Errorf("%w : instantané ZFS %q", ErrNotAllowed, name)
		}
		return Cmd{Name: "zfs " + action, Program: ProgZFS, Args: []string{action, name}, As: AsRoot, Timeout: LongTimeout}, nil
	}
	return Cmd{}, fmt.Errorf("%w : action zfs %q", ErrNotAllowed, action)
}

// PHPVersionRe : versions de PHP installables depuis l'administration, le même contrôle que
// packaging/libexec/w3panel-php (G-056).
var PHPVersionRe = regexp.MustCompile(`^(5\.6|7\.[0-4]|8\.[0-5])$`)

// PHPExtensionsApply : w3panel-php extensions, en root (G-090) : applique la liste des
// extensions interdites à PHP-FPM de chaque version installée, puis recharge les versions
// modifiées. Synchrone.
func PHPExtensionsApply() Cmd {
	return Cmd{Name: "php extensions", Program: ProgPHP, Args: []string{"extensions"}, As: AsRoot, Timeout: LongTimeout}
}

// PHPVersionStart : w3panel-php start <install|remove> <version>, en root. Le script lance
// l'opération dans une unité systemd transitoire et rend la main aussitôt (code 3 : une autre
// opération tourne déjà).
func PHPVersionStart(action, version string) (Cmd, error) {
	if action != "install" && action != "remove" {
		return Cmd{}, fmt.Errorf("%w : action PHP %q", ErrNotAllowed, action)
	}
	if !PHPVersionRe.MatchString(version) {
		return Cmd{}, fmt.Errorf("%w : version de PHP %q", ErrNotAllowed, version)
	}
	return Cmd{Name: "php " + action, Program: ProgPHP, Args: []string{"start", action, version}, As: AsRoot, Timeout: DefaultTimeout}, nil
}

// PHPExtensionNameRe : nom d'un paquet d'extension, sans le préfixe phpX.Y- (le même contrôle
// que packaging/libexec/w3panel-php, G-292).
var PHPExtensionNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,30}$`)

// PHPExtensionStart : w3panel-php start <ext-install|ext-remove> <version> <nom>, en root
// (G-292). Le script refait tous les contrôles (paquets hors des extensions, paquets
// nécessaires, simulation d'apt) et lance l'opération dans l'unité w3panel-php (code 3 : une
// opération sur les paquets tourne déjà).
func PHPExtensionStart(action, version, name string) (Cmd, error) {
	if action != "ext-install" && action != "ext-remove" {
		return Cmd{}, fmt.Errorf("%w : action PHP %q", ErrNotAllowed, action)
	}
	if !PHPVersionRe.MatchString(version) {
		return Cmd{}, fmt.Errorf("%w : version de PHP %q", ErrNotAllowed, version)
	}
	if !PHPExtensionNameRe.MatchString(name) {
		return Cmd{}, fmt.Errorf("%w : extension %q", ErrNotAllowed, name)
	}
	return Cmd{Name: "php " + action, Program: ProgPHP, Args: []string{"start", action, version, name}, As: AsRoot, Timeout: DefaultTimeout}, nil
}

// PHPPackageNames : « apt-cache pkgnames phpX.Y- », noms des paquets publiés pour une version
// (G-292). Sans sudo, lecture seule.
func PHPPackageNames(version string) (Cmd, error) {
	if !PHPVersionRe.MatchString(version) {
		return Cmd{}, fmt.Errorf("%w : version de PHP %q", ErrNotAllowed, version)
	}
	return Cmd{Name: "apt-cache pkgnames", Program: ProgAptCache, Args: []string{"pkgnames", "php" + version + "-"},
		As: AsPanel, Timeout: DefaultTimeout, MaxOutput: 1 << 20}, nil
}

// PHPBuiltinModules : « phpX.Y -n -m », extensions compilées dans PHP (sans fichier ini : les
// modules chargés par conf.d n'y figurent pas). Sous l'identité du panneau, sans sudo (G-292).
func PHPBuiltinModules(version string) (Cmd, error) {
	if !PHPVersionRe.MatchString(version) {
		return Cmd{}, fmt.Errorf("%w : version de PHP %q", ErrNotAllowed, version)
	}
	return Cmd{Name: "php modules", Program: ProgPHPCLIDir + "/php" + version, Args: []string{"-n", "-m"},
		As: AsPanel, Timeout: DefaultTimeout, MaxOutput: 64 << 10}, nil
}

// PHPVersionStatus : w3panel-php status (dernière opération et fin de son journal), en root.
func PHPVersionStatus() Cmd {
	return Cmd{Name: "php status", Program: ProgPHP, Args: []string{"status"}, As: AsRoot, Timeout: DefaultTimeout, MaxOutput: 1 << 20}
}

// PostgreSQLInstallStart : w3panel-postgresql start <install|client>, en root (G-064,
// G-065) : install pour un serveur local complet, client pour les outils seuls (serveur
// distant). Le script lance l'opération dans une unité systemd transitoire et rend la main
// aussitôt (code 3 : une opération tourne déjà ; code 4 : rien à faire). L'action est choisie
// dans une liste fermée.
func PostgreSQLInstallStart(action string) (Cmd, error) {
	if action != "install" && action != "client" {
		return Cmd{}, fmt.Errorf("%w : action PostgreSQL %q", ErrNotAllowed, action)
	}
	return Cmd{Name: "postgresql " + action, Program: ProgPostgreSQL, Args: []string{"start", action}, As: AsRoot, Timeout: DefaultTimeout}, nil
}

// PostgreSQLInstallStatus : w3panel-postgresql status (dernière installation et fin de son
// journal), en root.
func PostgreSQLInstallStatus() Cmd {
	return Cmd{Name: "postgresql status", Program: ProgPostgreSQL, Args: []string{"status"}, As: AsRoot, Timeout: DefaultTimeout, MaxOutput: 1 << 20}
}

// Modes de l'antivirus (w3panel-clamav, G-220).
const (
	ClamAVModeOff       = "off"
	ClamAVModeOnDemand  = "on-demand"
	ClamAVModePermanent = "permanent"
)

// ClamAVInstallStart : w3panel-clamav start install <on-demand|permanent>, en root (G-220).
// Le script installe ClamAV dans une unité systemd transitoire puis applique le mode, et rend
// la main aussitôt (code 3 : une opération tourne déjà ; code 4 : déjà installé et activé).
func ClamAVInstallStart(mode string) (Cmd, error) {
	if mode != ClamAVModeOnDemand && mode != ClamAVModePermanent {
		return Cmd{}, fmt.Errorf("%w : mode de l'antivirus %q", ErrNotAllowed, mode)
	}
	return Cmd{Name: "clamav install", Program: ProgClamAV, Args: []string{"start", "install", mode}, As: AsRoot, Timeout: DefaultTimeout}, nil
}

// ClamAVRemoveStart : w3panel-clamav start remove, en root : paquets et signatures retirés
// en tâche de fond (code 3 : une opération tourne ; code 4 : ClamAV absent).
func ClamAVRemoveStart() Cmd {
	return Cmd{Name: "clamav remove", Program: ProgClamAV, Args: []string{"start", "remove"}, As: AsRoot, Timeout: DefaultTimeout}
}

// ClamAVMode : w3panel-clamav mode <off|on-demand|permanent>, en root : démon et mise à jour
// des signatures réglés aussitôt (code 3 : une opération tourne ; code 4 : ClamAV absent).
func ClamAVMode(mode string) (Cmd, error) {
	if mode != ClamAVModeOff && mode != ClamAVModeOnDemand && mode != ClamAVModePermanent {
		return Cmd{}, fmt.Errorf("%w : mode de l'antivirus %q", ErrNotAllowed, mode)
	}
	return Cmd{Name: "clamav mode " + mode, Program: ProgClamAV, Args: []string{"mode", mode}, As: AsRoot, Timeout: LongTimeout}, nil
}

// ClamAVStatus : w3panel-clamav status (dernière opération et fin de son journal), en root.
func ClamAVStatus() Cmd {
	return Cmd{Name: "clamav status", Program: ProgClamAV, Args: []string{"status"}, As: AsRoot, Timeout: DefaultTimeout, MaxOutput: 1 << 20}
}

// ClamAVInfo : w3panel-clamav info (installé, mode, démon, signatures), en root.
func ClamAVInfo() Cmd {
	return Cmd{Name: "clamav info", Program: ProgClamAV, Args: []string{"info"}, As: AsRoot, Timeout: DefaultTimeout, MaxOutput: 64 << 10}
}

// ClamAVDaemon : w3panel-clamav daemon start|stop, en root (G-221). start charge le démon et
// attend qu'il réponde (5 min au plus ; code 4 : antivirus désactivé, 5 : mémoire disponible
// insuffisante, 6 : signatures absentes) ; stop ne l'arrête qu'en mode on-demand.
func ClamAVDaemon(action string) (Cmd, error) {
	if action != "start" && action != "stop" {
		return Cmd{}, fmt.Errorf("%w : action du démon %q", ErrNotAllowed, action)
	}
	return Cmd{Name: "clamav daemon " + action, Program: ProgClamAV, Args: []string{"daemon", action}, As: AsRoot, Timeout: 330 * time.Second}, nil
}

// ClamAVLMD : w3panel-clamav lmd on|off|update, en root (G-224) : signatures web de Linux
// Malware Detect activées (et téléchargées), retirées, ou mises à jour si leur version a changé.
// Code 4 : antivirus désactivé ; code 1 : téléchargement ou contrôle en échec (signatures en
// place gardées).
func ClamAVLMD(action string) (Cmd, error) {
	if action != "on" && action != "off" && action != "update" {
		return Cmd{}, fmt.Errorf("%w : action %q des signatures web", ErrNotAllowed, action)
	}
	return Cmd{Name: "clamav lmd " + action, Program: ProgClamAV, Args: []string{"lmd", action}, As: AsRoot, Timeout: 15 * time.Minute}, nil
}

// ClamAVConfigFile : configuration des clients de l'antivirus écrite par w3panel-clamav : le
// socket du relais (w3panel-clamav-relay.service, G-264), seul joint par les sites ; le
// démon a sa propre configuration (clamd.conf), sur un socket réservé à son compte.
const ClamAVConfigFile = "/etc/w3panel/clamav/clamdscan.conf"

// ProgClamdScan : client de l'antivirus, sous l'identité d'un site seulement (G-221) : il ouvre
// chaque fichier avec les droits du site et passe le descripteur au démon (--fdpass).
const ProgClamdScan = "/usr/bin/clamdscan"

// ClamAVListFiles : fichiers ordinaires des dossiers dirs du site, sous l'identité user, sans
// suivre les liens ni changer de système de fichiers ; les chemins de prune sont écartés. Une
// entrée par fichier, terminée par un octet nul : « mtime ctime taille chemin » (secondes avec
// fraction). Un dossier absent est ignoré par l'appelant (find rend 1).
func ClamAVListFiles(user string, dirs, prune []string) (Cmd, error) {
	if err := checkUser(user); err != nil {
		return Cmd{}, err
	}
	if len(dirs) == 0 {
		return Cmd{}, fmt.Errorf("%w : aucun dossier à analyser", ErrNotAllowed)
	}
	args := []string{"-P"}
	for _, d := range append(append([]string{}, dirs...), prune...) {
		if err := CheckPath(d); err != nil {
			return Cmd{}, err
		}
	}
	args = append(args, dirs...)
	args = append(args, "-xdev")
	if len(prune) > 0 {
		args = append(args, "(")
		for i, p := range prune {
			if i > 0 {
				args = append(args, "-o")
			}
			args = append(args, "-path", p)
		}
		args = append(args, ")", "-prune", "-o")
	}
	args = append(args, "-type", "f", "-printf", `%T@ %C@ %s %p\0`)
	return Cmd{Name: "antivirus : liste des fichiers", Program: ProgFind, Args: args, As: user, Timeout: 30 * time.Minute, OKCodes: []int{0, 1}, MaxOutput: 128 << 20}, nil
}

// ClamdScan : analyse des fichiers donnés (chemins absolus) par le démon, sous l'identité user
// (G-221). clamdscan lit chaque fichier et l'envoie au démon (--stream, INSTREAM), qui ne lit
// rien lui-même : le démon n'a aucun accès à /home (ProtectHome, profil AppArmor), et un
// descripteur passé (--fdpass) y était refusé. Chemins en arguments : --file-list=/dev/stdin ne
// s'ouvrait pas sous sudo -u (tube du panneau), clamdscan sortait en code 0 sans rien analyser
// (essai VM G-269). Codes 0 (rien trouvé) et 1 (détection) : succès ; sortie : « <chemin>:
// <signature> FOUND » par détection, « … ERROR » ou « ERROR: … » sinon.
func ClamdScan(user string, files []string, timeout time.Duration) (Cmd, error) {
	if err := checkUser(user); err != nil {
		return Cmd{}, err
	}
	if timeout <= 0 {
		timeout = time.Hour
	}
	args := []string{"--config-file=" + ClamAVConfigFile, "--stream", "--no-summary", "--infected", "--stdout", "--"}
	for _, f := range files {
		if !strings.HasPrefix(f, "/") || strings.ContainsAny(f, "\x00\n") {
			return Cmd{}, fmt.Errorf("%w : fichier à analyser %q", ErrNotAllowed, f)
		}
		args = append(args, f)
	}
	return Cmd{Name: "antivirus : analyse", Program: ProgClamdScan, As: user, Timeout: timeout, OKCodes: []int{0, 1}, Args: args}, nil
}

// WPVerifyChecksums : fichiers du cœur de WordPress comparés à leurs empreintes officielles
// (wp core verify-checksums, G-224, lot A5), sous l'identité user, pour l'installation root
// (chemin absolu sous /home/<user>/htdocs). Demande l'accès à api.wordpress.org. Codes 0 (tout
// correspond) et 1 (écarts, pas une installation de WordPress, ou empreintes indisponibles :
// voir la sortie d'erreur) : succès.
func WPVerifyChecksums(user, root string) (Cmd, error) {
	if err := checkUser(user); err != nil {
		return Cmd{}, err
	}
	if err := CheckPath(root); err != nil {
		return Cmd{}, err
	}
	if !strings.HasPrefix(root+"/", "/home/"+user+"/htdocs/") {
		return Cmd{}, fmt.Errorf("%w : %s hors du dossier htdocs du site", ErrNotAllowed, root)
	}
	return Cmd{Name: "antivirus : empreintes de WordPress", Program: ProgWp, As: user, Timeout: 2 * time.Minute, OKCodes: []int{0, 1},
		Args: []string{"--path=" + root, "--no-color", "core", "verify-checksums"}}, nil
}

// ClamdScanStream : analyse d'un fichier envoyé par le gestionnaire de fichiers (G-223, lot A4),
// passé sur l'entrée standard sous l'identité user ; clamdscan l'envoie au démon (INSTREAM), qui
// ne lit rien lui-même. Codes 0 (rien trouvé) et 1 (détection, « stream: <signature> FOUND ») :
// succès.
func ClamdScanStream(user string, content []byte) (Cmd, error) {
	if err := checkUser(user); err != nil {
		return Cmd{}, err
	}
	return Cmd{Name: "antivirus : analyse d'un envoi", Program: ProgClamdScan, As: user, Stdin: content, Timeout: 2 * time.Minute, OKCodes: []int{0, 1},
		MaxOutput: 64 << 10, Args: []string{"--config-file=" + ClamAVConfigFile, "--no-summary", "--infected", "--stdout", "-"}}, nil
}

// Quarantaine de l'antivirus (G-222, lot A3) : « w3panel-root antivirus … », en root. Le
// compte et le chemin sont contrôlés ici pour refuser tôt ; w3panel-root refait tout (compte
// d'un site, chemin sous htdocs ou tmp ouvert sans suivre de lien). Codes : 3 fichier, dossier
// ou entrée absent ; 4 restauration sur un fichier présent ; 5 fichier changé pendant
// l'opération.
var quarantineIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// AntivirusQuarantine : le fichier rel (relatif au dossier du compte) passe en quarantaine ;
// sortie : {"id","sha256","size"}.
func AntivirusQuarantine(user, rel string) (Cmd, error) {
	if err := checkUser(user); err != nil {
		return Cmd{}, err
	}
	if !strings.HasPrefix(rel, "htdocs/") && !strings.HasPrefix(rel, "tmp/") || filepath.Clean(rel) != rel || strings.ContainsAny(rel, "\x00\n\r") {
		return Cmd{}, fmt.Errorf("%w : chemin %q", ErrNotAllowed, rel)
	}
	c := rootCmd("antivirus quarantine", LongTimeout, "antivirus", "quarantine", user, rel)
	c.MaxOutput = 4 << 10
	return c, nil
}

// AntivirusRestore et AntivirusDelete : entrée id de la quarantaine du compte remise en place
// ou supprimée.
func AntivirusRestore(user, id string) (Cmd, error) { return quarantineEntryCmd("restore", user, id) }
func AntivirusDelete(user, id string) (Cmd, error)  { return quarantineEntryCmd("delete", user, id) }

func quarantineEntryCmd(op, user, id string) (Cmd, error) {
	if err := checkUser(user); err != nil {
		return Cmd{}, err
	}
	if !quarantineIDRe.MatchString(id) {
		return Cmd{}, fmt.Errorf("%w : entrée de la quarantaine %q", ErrNotAllowed, id)
	}
	return rootCmd("antivirus "+op, LongTimeout, "antivirus", op, user, id), nil
}

// AntivirusPurge : entrées de plus de 30 jours retirées ; sortie : « <compte> <identifiant> »
// par entrée.
func AntivirusPurge() Cmd {
	c := rootCmd("antivirus purge", LongTimeout, "antivirus", "purge")
	c.MaxOutput = 4 << 20
	return c
}

// QuotaTimeout : activation des quotas de disque ; quotacheck parcourt toute la partition de
// /home (0,1 s pour 3,8 Go à l'essai Q0, bien plus sur un serveur chargé). Sous le délai
// d'écriture des opérations longues du panneau (15 min).
const QuotaTimeout = 12 * time.Minute

// QuotaStatus : état des quotas de disque de la partition de /home (« w3panel-root quota
// status », G-299), « clé=valeur » par ligne.
func QuotaStatus() Cmd { return rootCmd("quotas de disque : état", DefaultTimeout, "quota", "status") }

// QuotaEnable : quotas de disque activés sur la partition de /home (/etc/fstab, remontage,
// quotacheck, quotaon, marge de 7 jours ; G-299). Rien à passer : w3panel-root lit la
// partition lui-même.
func QuotaEnable() Cmd {
	return rootCmd("quotas de disque : activation", QuotaTimeout, "quota", "enable")
}

// QuotaDisable : quotas de disque désactivés (quotaoff, option retirée de /etc/fstab,
// remontage, fichier des quotas supprimé ; G-299).
func QuotaDisable() Cmd {
	return rootCmd("quotas de disque : désactivation", LongTimeout, "quota", "disable")
}

// QuotaSet : seuil de disque du compte d'un site, en Mio (0 : illimité ; limite dure posée
// au-dessus par w3panel-root, G-301). Quotas inactifs : rien, « skipped » sur la sortie.
func QuotaSet(user string, mib int) (Cmd, error) {
	if err := checkUser(user); err != nil {
		return Cmd{}, err
	}
	if mib < 0 {
		return Cmd{}, fmt.Errorf("%w : seuil de disque %d", ErrNotAllowed, mib)
	}
	return rootCmd("quota de "+user, DefaultTimeout, "quota", "set", user, strconv.Itoa(mib)), nil
}

// QuotaReport : usage des comptes des sites, « <compte> <utilisé> <seuil> <limite> <fin de la
// marge> » par ligne (Kio, secondes depuis 1970), ou « inactive » (G-303).
func QuotaReport() Cmd {
	c := rootCmd("quotas de disque : relevé", DefaultTimeout, "quota", "report")
	c.MaxOutput = 4 << 20
	return c
}

// ServiceIsActive : systemctl is-active <unité>, sans sudo (lecture seule ; le PHP passait
// par sudo ; PanelPrograms). Codes 0 à 4 acceptés : la sortie dit l'état.
func ServiceIsActive(unit string) (Cmd, error) {
	if !unitRe.MatchString(unit) {
		return Cmd{}, fmt.Errorf("%w : unité %q", ErrNotAllowed, unit)
	}
	return Cmd{Name: "systemctl is-active", Program: ProgSystemctl, Args: []string{"is-active", "--", unit}, As: AsPanel, Timeout: DefaultTimeout, OKCodes: []int{0, 1, 2, 3, 4}}, nil
}

// InstalledPackages : « dpkg-query -W » de tous les paquets, une ligne « paquet, version, état »
// séparés par des tabulations (état « ii » : installé et configuré). Sans sudo, lecture seule.
func InstalledPackages() Cmd {
	return Cmd{Name: "dpkg-query", Program: ProgDpkgQuery, Args: []string{"-W", "-f", `${Package}\t${Version}\t${db:Status-Abbrev}\n`},
		As: AsPanel, Timeout: DefaultTimeout, MaxOutput: 4 << 20}
}

// packageNameRe : nom de paquet Debian (lettres minuscules, chiffres, « + », « - », « . »).
var packageNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{1,127}$`)

// PackagePolicy : « apt-cache policy -- <paquets> » (version installée, version candidate,
// dépôts de chaque version). Sans sudo, lecture seule ; un paquet inconnu d'apt est absent de
// la sortie, sans erreur. Noms contrôlés, 200 au plus.
func PackagePolicy(packages []string) (Cmd, error) {
	if len(packages) == 0 || len(packages) > 200 {
		return Cmd{}, fmt.Errorf("%w : %d paquets", ErrNotAllowed, len(packages))
	}
	for _, p := range packages {
		if !packageNameRe.MatchString(p) {
			return Cmd{}, fmt.Errorf("%w : paquet %q", ErrNotAllowed, p)
		}
	}
	return Cmd{Name: "apt-cache policy", Program: ProgAptCache, Args: append([]string{"policy", "--"}, packages...),
		As: AsPanel, Timeout: DefaultTimeout, MaxOutput: 4 << 20}, nil
}

// SimulateUpgrade : « apt-get -s install --only-upgrade --no-install-recommends -- <paquets> »,
// simulation de la mise à jour de paquets déjà installés (lot M1 de la mise à jour des
// applications). Sous l'identité du panneau, sans sudo : rien n'est installé, aucun verrou n'est
// pris. « -s » est toujours le premier argument ; noms contrôlés, 200 au plus.
func SimulateUpgrade(packages []string) (Cmd, error) {
	if len(packages) == 0 || len(packages) > 200 {
		return Cmd{}, fmt.Errorf("%w : %d paquets", ErrNotAllowed, len(packages))
	}
	for _, p := range packages {
		if !packageNameRe.MatchString(p) {
			return Cmd{}, fmt.Errorf("%w : paquet %q", ErrNotAllowed, p)
		}
	}
	return Cmd{Name: "apt-get simulation", Program: ProgAptGet, Args: append([]string{"-s", "-q", "install", "--only-upgrade", "--no-install-recommends", "--"}, packages...),
		As: AsPanel, Timeout: 2 * time.Minute, MaxOutput: 4 << 20}, nil
}

// AppsUpgradeStart : « w3panel-root apps start <paquet de référence> <empreinte> » (lot M3 de
// la mise à jour des applications) : root refait la simulation, compare l'empreinte et lance la
// mise à jour dans l'unité w3panel-apps ; la sortie est l'identifiant de l'opération. Code 2 :
// refusée (rien de lancé) ; code 3 : une opération sur les paquets tourne déjà.
func AppsUpgradeStart(reference, fingerprint string) (Cmd, error) {
	if !packageNameRe.MatchString(reference) {
		return Cmd{}, fmt.Errorf("%w : paquet %q", ErrNotAllowed, reference)
	}
	if !fingerprintRe.MatchString(fingerprint) {
		return Cmd{}, fmt.Errorf("%w : empreinte %q", ErrNotAllowed, fingerprint)
	}
	c := rootCmd("apps start", 2*time.Minute, "apps", "start", reference, fingerprint)
	c.MaxOutput = 64 << 10
	return c, nil
}

// AppsUpgradeStatus : « w3panel-root apps status » (dix dernières opérations, en JSON).
func AppsUpgradeStatus() Cmd {
	c := rootCmd("apps status", DefaultTimeout, "apps", "status")
	c.MaxOutput = 1 << 20
	return c
}

// AppsUpgradeLog : « w3panel-root apps log <opération> » (fin du journal, 64 Kio).
func AppsUpgradeLog(id string) (Cmd, error) {
	if !operationIDRe.MatchString(id) {
		return Cmd{}, fmt.Errorf("%w : opération %q", ErrNotAllowed, id)
	}
	c := rootCmd("apps log", DefaultTimeout, "apps", "log", id)
	c.MaxOutput = 128 << 10
	return c, nil
}

var (
	fingerprintRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
	operationIDRe = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6}$`)
)

// AptDailyTimer : « systemctl show » du minuteur apt-daily.timer, qui lance chaque jour
// « apt-get update » en root (G-150 : le panneau ne rafraîchit pas les listes lui-même). Sans
// sudo, lecture seule. « --timestamp=unix » : dates « @<secondes> » quand systemd l'applique aux
// minuteurs (259 sur Ubuntu 26.04) ; systemd 257 (Debian 13) garde « Sat 2026-11-21 01:27:00 UTC ».
func AptDailyTimer() Cmd {
	return Cmd{Name: "systemctl show apt-daily.timer", Program: ProgSystemctl,
		Args: []string{"show", "--timestamp=unix", "-p", "ActiveState", "-p", "UnitFileState", "-p", "LastTriggerUSec",
			"-p", "NextElapseUSecRealtime", "-p", "TimersCalendar", "-p", "RandomizedDelayUSec", "--", "apt-daily.timer"},
		As: AsPanel, Timeout: DefaultTimeout, MaxOutput: 64 << 10}
}

// AptPeriodicConfig : « apt-config shell UPDATE APT::Periodic::Update-Package-Lists » (une
// ligne « UPDATE='1' », rien si l'option n'est pas réglée). Sans sudo, lecture seule.
func AptPeriodicConfig() Cmd {
	return Cmd{Name: "apt-config periodic", Program: ProgAptConfig, Args: []string{"shell", "UPDATE", "APT::Periodic::Update-Package-Lists"},
		As: AsPanel, Timeout: DefaultTimeout, MaxOutput: 64 << 10}
}

var timezoneRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_+-]*(/[A-Za-z0-9_+-]+){0,2}$`)

// ProftpdMasquerade : « MasqueradeAddress <adresse> » dans proftpd.conf, par « w3panel-root
// file proftpd-masquerade ». Le panneau ne donne que l'adresse (IPv4) : le fichier, lu par
// ProFTPD en root, est relu et réécrit du côté root (avant, le panneau l'écrivait en entier).
func ProftpdMasquerade(addr string) (Cmd, error) {
	a, err := netip.ParseAddr(addr)
	if err != nil || !a.Is4() || a.String() != addr {
		return Cmd{}, fmt.Errorf("%w : adresse %q", ErrNotAllowed, addr)
	}
	return rootCmd("proftpd MasqueradeAddress", DefaultTimeout, "file", "proftpd-masquerade", addr), nil
}

// SetTimezone : timedatectl set-timezone <fuseau> (SetTimezoneCommand), par « w3panel-root
// timezone set », qui n'accepte qu'un fuseau connu de la machine.
func SetTimezone(tz string) (Cmd, error) {
	if !timezoneRe.MatchString(tz) {
		return Cmd{}, fmt.Errorf("%w : fuseau %q", ErrNotAllowed, tz)
	}
	return rootCmd("timedatectl set-timezone", DefaultTimeout, "timezone", "set", tz), nil
}

// Reboot : systemctl reboot (Instance::reboot ; le délai est tenu par l'appelant), par
// « w3panel-root service reboot ».
func Reboot() Cmd {
	return rootCmd("systemctl reboot", DefaultTimeout, "service", "reboot")
}

// DumpTimeout : délai d'un dump (Exporter du PHP : 7200 s).
const DumpTimeout = 2 * time.Hour

var dbNameRe = regexp.MustCompile(`^[A-Za-z0-9_][-A-Za-z0-9_]{0,63}$`)

// dumpMode : « gz » si le fichier se termine par « .gz » (casse ignorée), « plain » sinon.
// Le PHP regardait seulement « gz » en fin de nom : « dump.sqlgz » passait pour compressé (Q11).
func dumpMode(file string) string {
	if strings.HasSuffix(strings.ToLower(file), ".gz") {
		return "gz"
	}
	return "plain"
}

// DBExport : w3panel-db-export <base> <fichier> <utilisateur> <gz|plain>, en root, avec le
// fichier d'options [client] (identifiants) sur l'entrée standard. Le fichier est écrit sous
// l'utilisateur du site, dans son dossier ; compression déduite de l'extension (dumpMode).
func DBExport(database, file, user string, clientOptions []byte) (Cmd, error) {
	if !dbNameRe.MatchString(database) {
		return Cmd{}, fmt.Errorf("%w : base %q", ErrNotAllowed, database)
	}
	if err := checkUser(user); err != nil {
		return Cmd{}, err
	}
	if err := CheckPath(file); err != nil || !strings.HasPrefix(file, "/home/"+user+"/") {
		return Cmd{}, fmt.Errorf("%w : fichier %q", ErrNotAllowed, file)
	}
	mode := dumpMode(file)
	return Cmd{Name: "dump de " + database, Program: ProgDBExport, Args: []string{database, file, user, mode}, As: AsRoot, Stdin: clientOptions, Timeout: DumpTimeout}, nil
}

// pgDumpCmd construit w3panel-pg-export ou w3panel-pg-import (G-052) : base, fichier,
// utilisateur du site et compression déduite de l'extension (dumpMode) ;
// connexion (hôte, port, utilisateur, mot de passe, certificat) sur l'entrée standard.
func pgDumpCmd(name string, prog, database, file, user string, conn []byte) (Cmd, error) {
	if !dbNameRe.MatchString(database) {
		return Cmd{}, fmt.Errorf("%w : base %q", ErrNotAllowed, database)
	}
	if err := checkUser(user); err != nil {
		return Cmd{}, err
	}
	mode := dumpMode(file)
	return Cmd{Name: name, Program: prog, Args: []string{database, file, user, mode}, As: AsRoot, Stdin: conn, Timeout: DumpTimeout}, nil
}

// PGExport : w3panel-pg-export <base> <fichier> <utilisateur> <gz|plain>, en root ; le
// fichier est écrit sous l'utilisateur du site, dans son dossier.
func PGExport(database, file, user string, conn []byte) (Cmd, error) {
	if err := CheckPath(file); err != nil || !strings.HasPrefix(file, "/home/"+user+"/") {
		return Cmd{}, fmt.Errorf("%w : fichier %q", ErrNotAllowed, file)
	}
	return pgDumpCmd("dump de "+database, ProgPGExport, database, file, user, conn)
}

// PGImport : w3panel-pg-import <base> <fichier> <utilisateur> <gz|plain>, en root ; le
// dump est lu, et psql lancé, sous l'identité de l'utilisateur (compte temporaire).
func PGImport(database, file, user string, conn []byte) (Cmd, error) {
	if !filepath.IsAbs(file) || strings.ContainsAny(file, "\x00\n") {
		return Cmd{}, fmt.Errorf("%w : fichier %q", ErrNotAllowed, file)
	}
	return pgDumpCmd("import dans "+database, ProgPGImport, database, file, user, conn)
}

// DBImport : w3panel-db-import <base> <fichier> <utilisateur> <gz|plain>, en root, avec le
// fichier d'options [client] sur l'entrée standard (compte temporaire limité à la base,
// audit AC-2). Le dump est lu, et le client SQL lancé en « --sandbox », sous l'identité de
// l'utilisateur, jamais en root ; compression déduite de l'extension (dumpMode).
func DBImport(database, file, user string, clientOptions []byte) (Cmd, error) {
	if !dbNameRe.MatchString(database) {
		return Cmd{}, fmt.Errorf("%w : base %q", ErrNotAllowed, database)
	}
	if err := checkUser(user); err != nil {
		return Cmd{}, err
	}
	if !filepath.IsAbs(file) || strings.ContainsAny(file, "\x00\n") {
		return Cmd{}, fmt.Errorf("%w : fichier %q", ErrNotAllowed, file)
	}
	mode := dumpMode(file)
	return Cmd{Name: "import dans " + database, Program: ProgDBImport, Args: []string{database, file, user, mode}, As: AsRoot, Stdin: clientOptions, Timeout: DumpTimeout}, nil
}

// StrictImport : DBImport ou PGImport arrêté à la première instruction en erreur (code 3) ;
// PostgreSQL : en une seule transaction. Import depuis la page des bases (G-464).
func StrictImport(c Cmd) Cmd {
	if c.Program == ProgDBImport || c.Program == ProgPGImport {
		c.Args = append(c.Args, "strict")
	}
	return c
}

// StreamFile écrit dans un fichier du compte as ce que rend in, sans limite de taille en mémoire.
func StreamFile(path, as string, in io.Reader) (Cmd, error) {
	if err := CheckPath(path); err != nil {
		return Cmd{}, err
	}
	if err := checkUser(as); err != nil {
		return Cmd{}, err
	}
	return Cmd{Name: "dd " + filepath.Base(path), Program: ProgDd, Args: []string{"of=" + path, "bs=1M", "iflag=fullblock", "status=none"}, As: as, Input: in, Timeout: DumpTimeout}, nil
}

// SendFile écrit dans out le contenu d'un fichier du compte as.
func SendFile(path, as string, out io.Writer) (Cmd, error) {
	if err := CheckPath(path); err != nil {
		return Cmd{}, err
	}
	if err := checkUser(as); err != nil {
		return Cmd{}, err
	}
	return Cmd{Name: "cat " + filepath.Base(path), Program: ProgCat, Args: []string{"--", path}, As: as, Output: out, Timeout: DumpTimeout}, nil
}

// FileSize : taille d'un fichier du compte as, en octets, sur la sortie standard.
func FileSize(path, as string) (Cmd, error) {
	if err := CheckPath(path); err != nil {
		return Cmd{}, err
	}
	return Cmd{Name: "find " + filepath.Base(path), Program: ProgFind, Args: []string{path, "-maxdepth", "0", "-type", "f", "-printf", "%s"}, As: as, Timeout: DefaultTimeout}, nil
}

// zipSQL : fichiers .sql d'une archive, hors des doublons « ._ » de macOS.
var zipSQL = []string{"--exclude", "__MACOSX/*", "--", "*.[sS][qQ][lL]"}

// ZipList : noms des fichiers .sql d'une archive zip, un par ligne ; code 1 s'il n'y en a aucun.
func ZipList(path, as string) (Cmd, error) {
	if err := CheckPath(path); err != nil {
		return Cmd{}, err
	}
	return Cmd{Name: "bsdtar -t", Program: ProgBsdtar, Args: append([]string{"-t", "-f", path}, zipSQL...), As: as, Timeout: LongTimeout, MaxOutput: 64 << 10}, nil
}

// ZipSQL écrit dans out les fichiers .sql d'une archive zip (ceux de ZipList).
func ZipSQL(path, as string, out io.Writer) (Cmd, error) {
	if err := CheckPath(path); err != nil {
		return Cmd{}, err
	}
	return Cmd{Name: "bsdtar -x", Program: ProgBsdtar, Args: append([]string{"-x", "-O", "-f", path}, zipSQL...), As: as, Output: out, Timeout: DumpTimeout}, nil
}

// Readable : test -r <chemin> sous l'identité as (fichier lisible par cet utilisateur ;
// code 1 sinon).
func Readable(path, as string) (Cmd, error) {
	if !filepath.IsAbs(path) || strings.ContainsRune(path, 0) {
		return Cmd{}, fmt.Errorf("%w : chemin %q invalide", ErrNotAllowed, path)
	}
	return Cmd{Name: "test -r", Program: ProgTest, Args: []string{"-r", path}, As: as, Timeout: DefaultTimeout}, nil
}

// SiteModes : droits des fichiers d'un site, posés à sa création (sitecreate) et remis par
// siteops.ResetPermissions : 640, ou 750 pour ce qui est exécutable, et 750 pour les dossiers.
const SiteModes = "u=rwX,g=rX,o="

// ChmodTree : find -P <dossier> [skip exclus] -type <d|f> -exec chmod <mode> {} + sous l'identité
// as (les liens ne sont pas suivis ; seuls les fichiers de l'utilisateur sont modifiables). mode :
// octal ou SiteModes. skip : dossiers laissés tels quels, avec leur contenu.
func ChmodTree(dir, kind, mode, as string, skip ...string) (Cmd, error) {
	if err := CheckPath(dir); err != nil {
		return Cmd{}, err
	}
	if mode != SiteModes {
		if err := checkMode(mode); err != nil {
			return Cmd{}, err
		}
	}
	if kind != "d" && kind != "f" {
		return Cmd{}, fmt.Errorf("%w : type %q", ErrNotAllowed, kind)
	}
	args := []string{"-P", dir}
	for _, p := range skip {
		if err := CheckPath(p); err != nil {
			return Cmd{}, err
		}
		if strings.ContainsAny(p, `*?[\`) { // -path lit un motif
			return Cmd{}, fmt.Errorf("%w : chemin %q", ErrNotAllowed, p)
		}
		args = append(args, "-path", p, "-prune", "-o")
	}
	args = append(args, "-type", kind, "-exec", ProgChmod, mode, "{}", "+")
	return Cmd{Name: "chmod " + kind + " " + filepath.Base(dir), Program: ProgFind, Args: args, As: as, Timeout: 360 * time.Second}, nil
}

// PruneOlderThan : supprime les sous-dossiers de dir (deux niveaux au plus) modifiés il y a
// plus de days jours (DeleteOldFilesRecursiveCommand), sous l'identité as.
func PruneOlderThan(dir string, days int, as string) (Cmd, error) {
	if err := CheckPath(dir); err != nil {
		return Cmd{}, err
	}
	if days < 0 {
		return Cmd{}, fmt.Errorf("%w : durée %d", ErrNotAllowed, days)
	}
	return Cmd{Name: "rotation " + filepath.Base(dir), Program: ProgFind, Args: []string{"-P", dir, "-mindepth", "1", "-maxdepth", "2", "-type", "d", "-mtime", "+" + strconv.Itoa(days), "-prune", "-exec", ProgRm, "-rf", "--", "{}", "+"},
		As: as, Timeout: 360 * time.Second, OKCodes: []int{0, 1}}, nil
}

// --- rclone (sauvegarde distante) : opérations fermées de w3panel-rclone ---------------------

// Délais des opérations rclone (RcloneCopyCommand et RclonePurgeCommand : 21600 s ; lsjson :
// 20 s dans le PHP, porté à 60 s pour les stockages lents).
const (
	RcloneLongTimeout = 6 * time.Hour
	RcloneListTimeout = 60 * time.Second
)

var (
	rcloneAccountRe = regexp.MustCompile(`^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+$`)
	rcloneDomainRe  = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
)

// RclonePath : chemin distant accepté par w3panel-rclone (ni « .. », ni caractère de contrôle).
func RclonePath(p string) error {
	if strings.Contains(p, "..") || strings.ContainsFunc(p, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return fmt.Errorf("%w : chemin distant %q", ErrNotAllowed, p)
	}
	return nil
}

// rcloneAccount vérifie le compte Google Drive à emprunter (adresse « nom@domaine »,
// --drive-impersonate du script) ; vide : « - », aucun compte.
func rcloneAccount(account string) (string, error) {
	if account == "" {
		return "-", nil
	}
	if !rcloneAccountRe.MatchString(account) {
		return "", fmt.Errorf("%w : compte %q", ErrNotAllowed, account)
	}
	return account, nil
}

// rcloneCmd construit une commande rclone lancée par le script fixe du paquet.
func rcloneCmd(name string, timeout time.Duration, stdin []byte, args ...string) Cmd {
	return Cmd{Name: name, Program: ProgRclone, Args: args, As: AsRoot, Stdin: stdin, Timeout: timeout}
}

// RcloneObscure : rclone obscure - (mot de passe SFTP sur l'entrée standard, jamais en argument).
func RcloneObscure(password string) Cmd {
	return rcloneCmd("rclone obscure", DefaultTimeout, []byte(password), "obscure")
}

// RcloneTest : liste remote:<chemin> avec une configuration candidate (entrée standard), pour
// vérifier des identifiants avant de les enregistrer ; writeDir non vide : y écrit en plus un
// fichier témoin, aussitôt effacé (code 3 si l'écriture est refusée, L184).
func RcloneTest(path, account string, config []byte, writeDir string) (Cmd, error) {
	acc, err := rcloneAccount(account)
	if err != nil {
		return Cmd{}, err
	}
	if err := RclonePath(path); err != nil {
		return Cmd{}, err
	}
	args := []string{"test", path, acc}
	if writeDir != "" {
		if err := RclonePath(writeDir); err != nil {
			return Cmd{}, err
		}
		args = append(args, writeDir)
	}
	return rcloneCmd("rclone test", RcloneListTimeout, config, args...), nil
}

// RcloneTestWriteRefused : code de sortie de « w3panel-rclone test » quand les identifiants
// sont bons mais que le dossier de stockage ne peut pas être écrit.
const RcloneTestWriteRefused = 3

// RcloneList : dossiers de remote:<chemin> (lsjson --dirs-only).
func RcloneList(path, account string) (Cmd, error) {
	acc, err := rcloneAccount(account)
	if err != nil {
		return Cmd{}, err
	}
	if err := RclonePath(path); err != nil {
		return Cmd{}, err
	}
	return rcloneCmd("rclone ls", RcloneListTimeout, nil, "ls", path, acc), nil
}

// RclonePurge : rclone purge remote:<chemin> (au moins deux composants, contrôlé aussi par le
// script).
func RclonePurge(path, account string) (Cmd, error) {
	acc, err := rcloneAccount(account)
	if err != nil {
		return Cmd{}, err
	}
	if err := RclonePath(path); err != nil {
		return Cmd{}, err
	}
	n := 0
	for _, part := range strings.Split(path, "/") {
		if part != "" {
			n++
		}
	}
	if n < 2 {
		return Cmd{}, fmt.Errorf("%w : chemin distant %q trop court", ErrNotAllowed, path)
	}
	return rcloneCmd("rclone purge", RcloneLongTimeout, nil, "purge", path, acc), nil
}

// RcloneSite : archive tar de /home/<utilisateur> et du vhost du site envoyée directement à
// remote:<destination>/backup.tar (rclone rcat, aucun fichier temporaire). Exclusions
// relatives au dossier de l'utilisateur, ancrées (.ssh, tmp, logs et le dossier de travail
// des restaurations toujours exclus). recipient : clé publique age ; non vide, l'archive est
// chiffrée en flux (tar | age -r | rclone rcat) et nommée backup.tar.age (G-067).
//
// settings et vhost : site-settings.json et site-vhost, passés sur l'entrée standard
// (« <taille de settings>\n<settings><vhost> ») et ajoutés à l'archive par le script, sans
// jamais passer par le dossier du client (LP-AUDIT-186). 1 Mio au plus chacun.
func RcloneSite(user, domain, dest, account, recipient string, excludes []string, settings, vhost []byte) (Cmd, error) {
	if len(settings) > 1<<20 || len(vhost) > 1<<20 {
		return Cmd{}, fmt.Errorf("%w : description du site trop grande", ErrNotAllowed)
	}
	if err := checkUser(user); err != nil {
		return Cmd{}, err
	}
	if !rcloneDomainRe.MatchString(domain) {
		return Cmd{}, fmt.Errorf("%w : domaine %q", ErrNotAllowed, domain)
	}
	acc, err := rcloneAccount(account)
	if err != nil {
		return Cmd{}, err
	}
	if err := RclonePath(dest); err != nil {
		return Cmd{}, err
	}
	rcpt := "-"
	if recipient != "" {
		if !AgeRecipientRe.MatchString(recipient) {
			return Cmd{}, fmt.Errorf("%w : clé publique age %q", ErrNotAllowed, recipient)
		}
		rcpt = recipient
	}
	args := []string{"site", user, domain, dest, acc, rcpt}
	for _, e := range excludes {
		if e == "" || strings.HasPrefix(e, "/") || strings.HasPrefix(e, "-") || RclonePath(e) != nil {
			return Cmd{}, fmt.Errorf("%w : exclusion %q", ErrNotAllowed, e)
		}
		args = append(args, e)
	}
	stdin := append([]byte(strconv.Itoa(len(settings))+"\n"), settings...)
	stdin = append(stdin, vhost...)
	return rcloneCmd("sauvegarde distante de "+domain, RcloneLongTimeout, stdin, args...), nil
}

// RcloneSystem : sauvegarde « système » (secret et configuration du panneau, certificats,
// ACME-DNS, bases du panneau et de l'API) vers remote:<destination>, chiffrée par la clé age
// (exigée : jamais envoyée en clair ; G-267).
func RcloneSystem(dest, account, recipient string) (Cmd, error) {
	acc, err := rcloneAccount(account)
	if err != nil {
		return Cmd{}, err
	}
	if err := RclonePath(dest); err != nil {
		return Cmd{}, err
	}
	if !AgeRecipientRe.MatchString(recipient) {
		return Cmd{}, fmt.Errorf("%w : clé publique age exigée pour la sauvegarde système", ErrNotAllowed)
	}
	return rcloneCmd("sauvegarde système", RcloneLongTimeout, nil, "system", dest, acc, recipient), nil
}

// RcloneCatalogTimeout : liste récursive des archives (lsjson -R), plus longue qu'un dossier.
const RcloneCatalogTimeout = 5 * time.Minute

// RcloneCatalog : archives de sites sous remote:<chemin> (lsjson récursif, fichiers
// backup.tar et backup.tar.age seulement), pour le catalogue des sauvegardes (G-067).
func RcloneCatalog(path, account string) (Cmd, error) {
	acc, err := rcloneAccount(account)
	if err != nil {
		return Cmd{}, err
	}
	if err := RclonePath(path); err != nil {
		return Cmd{}, err
	}
	return rcloneCmd("rclone catalog", RcloneCatalogTimeout, nil, "catalog", path, acc), nil
}

// RcloneDownloadTimeout : durée maximale d'un téléchargement d'archive par l'API.
const RcloneDownloadTimeout = 6 * time.Hour

// rcloneArchiveRe : archive d'un site dans une sauvegarde (…/<date>/<heure>/home/<u>/backup.tar[.age]).
var rcloneArchiveRe = regexp.MustCompile(`/\d{4}-\d{2}-\d{2}/\d{2}\.\d{2}/home/([a-z_][a-z0-9_-]{0,31})/backup\.tar(\.age)?$`)

// rcloneArchive contrôle le compte, le compte Google et l'archive (de ce compte) d'une
// opération sur une archive de site.
func rcloneArchive(user, archive, account string) (string, error) {
	if err := checkUser(user); err != nil {
		return "", err
	}
	acc, err := rcloneAccount(account)
	if err != nil {
		return "", err
	}
	if err := RclonePath(archive); err != nil {
		return "", err
	}
	if m := rcloneArchiveRe.FindStringSubmatch(archive); m == nil || m[1] != user {
		return "", fmt.Errorf("%w : archive %q", ErrNotAllowed, archive)
	}
	return acc, nil
}

// RcloneDownload : w3panel-rclone download <utilisateur> <archive> <compte|->, en root.
// L'archive est écrite telle quelle (chiffrée si elle l'est) dans out, en flux (API des
// sauvegardes, G-154, docs/doc_api.md).
func RcloneDownload(user, archive, account string, out io.Writer) (Cmd, error) {
	acc, err := rcloneArchive(user, archive, account)
	if err != nil {
		return Cmd{}, err
	}
	if out == nil {
		return Cmd{}, fmt.Errorf("%w : téléchargement sans sortie", ErrNotAllowed)
	}
	c := rcloneCmd("rclone download", RcloneDownloadTimeout, nil, "download", user, archive, acc)
	c.Output = out
	return c, nil
}

// RcloneDelete : w3panel-rclone delete <utilisateur> <archive> <compte|->, en root : une
// archive de site supprimée du stockage, puis les dossiers vides de sa date.
func RcloneDelete(user, archive, account string) (Cmd, error) {
	acc, err := rcloneArchive(user, archive, account)
	if err != nil {
		return Cmd{}, err
	}
	return rcloneCmd("rclone delete", RcloneLongTimeout, nil, "delete", user, archive, acc), nil
}

// AgeIdentityRe : clé privée age (X25519) acceptée pour déchiffrer une archive.
var AgeIdentityRe = regexp.MustCompile(`^AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}$`)

// AgeRecipientRe : clé publique age (X25519) utilisée pour chiffrer les archives.
var AgeRecipientRe = regexp.MustCompile(`^age1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58}$`)

// RcloneFetch : w3panel-rclone fetch <utilisateur> <source> <compte|-> <plain|age>, en root.
// L'archive remote:<source> est lue en flux (rclone cat), déchiffrée par age si elle finit par
// « .age », puis extraite sous l'identité de l'utilisateur (runuser, w3panel-restore-files
// extract) dans ~/.w3panel-restore. La clé privée age passe par l'entrée standard, jamais en
// argument ; la source doit être l'archive de cet utilisateur (« …/home/<utilisateur>/backup.tar »).
func RcloneFetch(user, source, account string, identity []byte) (Cmd, error) {
	if err := checkUser(user); err != nil {
		return Cmd{}, err
	}
	acc, err := rcloneAccount(account)
	if err != nil {
		return Cmd{}, err
	}
	if err := RclonePath(source); err != nil {
		return Cmd{}, err
	}
	mode := ""
	switch {
	case strings.HasSuffix(source, "/home/"+user+"/backup.tar"):
		mode = "plain"
	case strings.HasSuffix(source, "/home/"+user+"/backup.tar.age"):
		mode = "age"
	default:
		return Cmd{}, fmt.Errorf("%w : archive %q", ErrNotAllowed, source)
	}
	var stdin []byte
	if mode == "age" {
		if !AgeIdentityRe.Match(identity) {
			return Cmd{}, fmt.Errorf("%w : clé privée age invalide", ErrNotAllowed)
		}
		stdin = append(append(make([]byte, 0, len(identity)+1), identity...), '\n')
	} else if len(identity) > 0 {
		return Cmd{}, fmt.Errorf("%w : clé privée pour une archive non chiffrée", ErrNotAllowed)
	}
	return Cmd{Name: "rclone fetch", Program: ProgRclone, Args: []string{"fetch", user, source, acc, mode}, As: AsRoot, Stdin: stdin, Timeout: RcloneLongTimeout, MaxOutput: 4 << 20}, nil
}

// hostKeyHostRe : nom d'hôte du serveur SFTP accepté par w3panel-rclone hostkey.
var hostKeyHostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

// RestoreFilesRollback : w3panel-restore-files rollback <utilisateur>, sous l'identité de
// l'utilisateur : l'échange des fichiers d'une restauration est défait (OPS-04, G-374).
func RestoreFilesRollback(user string) (Cmd, error) {
	if err := checkUser(user); err != nil {
		return Cmd{}, err
	}
	return Cmd{Name: "restore-files rollback", Program: ProgRestoreFiles, Args: []string{"rollback", user}, As: user, Timeout: 10 * time.Minute, MaxOutput: 1 << 20}, nil
}

// RcloneHostKey : w3panel-rclone hostkey <hôte> <port>, en root : clés publiques présentées
// par le serveur SFTP (ssh-keyscan), à confirmer par l'administrateur avant leur épinglage.
func RcloneHostKey(host string, port int) (Cmd, error) {
	if _, err := netip.ParseAddr(host); err != nil && !hostKeyHostRe.MatchString(host) {
		return Cmd{}, fmt.Errorf("%w : hôte %q", ErrNotAllowed, host)
	}
	if port < 1 || port > 65535 {
		return Cmd{}, fmt.Errorf("%w : port %d", ErrNotAllowed, port)
	}
	return Cmd{Name: "rclone hostkey", Program: ProgRclone, Args: []string{"hostkey", host, strconv.Itoa(port)}, As: AsRoot, Timeout: DefaultTimeout, MaxOutput: 64 << 10}, nil
}

// RestoreFilesSwap : w3panel-restore-files swap <utilisateur> [exclusion...], sous
// l'identité de l'utilisateur : les entrées de premier niveau extraites remplacent celles du
// dossier personnel ; les chemins exclus de la sauvegarde (relatifs au dossier) sont remis en
// place depuis l'ancien arbre (G-267).
func RestoreFilesSwap(user string, excludes ...string) (Cmd, error) {
	if err := checkUser(user); err != nil {
		return Cmd{}, err
	}
	args := []string{"swap", user}
	for _, e := range excludes {
		if e == "" || strings.HasPrefix(e, "/") || strings.HasPrefix(e, "-") || strings.ContainsAny(e, "\x00\n\r") {
			return Cmd{}, fmt.Errorf("%w : exclusion %q", ErrNotAllowed, e)
		}
		args = append(args, e)
	}
	return Cmd{Name: "restore-files swap", Program: ProgRestoreFiles, Args: args, As: user, Timeout: 10 * time.Minute, MaxOutput: 1 << 20}, nil
}
