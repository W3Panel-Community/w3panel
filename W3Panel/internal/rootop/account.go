// Package rootop : opérations root du panneau, validées du côté root (audit AE-7).
//
// Le panneau tourne sous le compte wpanel et passait par sudo pour lancer useradd, usermod,
// userdel, groupdel, chpasswd, pkill et crontab, puis systemctl, nginx, ufw et timedatectl,
// avec des arguments libres : les contrôles n'existaient que dans le Go du panneau, et un
// compte wpanel compromis les contournait en appelant sudo lui-même (« chpasswd » sur root,
// « usermod -G sudo », « systemctl link »…). Ces programmes sont remplacés par w3panel-root
// (cmd/w3panel-root), seul autorisé par le sudoers, qui refait ici tous les contrôles : rien
// de ce que wpanel envoie n'est cru sur parole. Comptes : ce fichier ; services, nginx,
// pare-feu et fuseau horaire : service.go.
//
// Règle centrale : une opération ne vise qu'un « compte géré », c'est-à-dire un compte
// ordinaire (UID ≥ 1000) membre du groupe SitesGroup. Ce groupe n'est rempli que par ce
// programme, à la création d'un compte, et par w3panel-setup à la mise à jour. Les comptes
// des personnes (sudoers des images cloud…) et les comptes des services n'y sont jamais.
package rootop

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/module"
)

// Groupes et dossiers fixes : jamais reçus du panneau.
const (
	// SitesGroup : groupe des comptes gérés par le panneau (comptes des sites, comptes SSH, SFTP
	// et FTP). Le sudoers n'autorise wpanel à changer d'identité que vers ses membres (AM-19).
	SitesGroup = "w3panel-sites"
	// FTPGroup : groupe secondaire des comptes FTP, lu par ProFTPD (siteusers.FTPGroup).
	FTPGroup = "ftp-user"
	// FTPPlainGroup : comptes FTP des sites réglés en FTP en clair (G-188) ; ProFTPD exige le
	// chiffrement de tous les autres.
	FTPPlainGroup = "w3panel-ftp-plain"
	// SiteOwnersGroup : comptes des sites eux-mêmes, et eux seuls (G-195, AG-02). sshd refuse
	// toute connexion à ses membres (bloc Match du fichier de sshd, SFTPConfigTemplate) : le
	// compte d'un site fait tourner le site (PHP-FPM, cron, applications) et n'ouvre jamais de
	// session SSH, même avec des clés posées par le PHP du site. On se connecte par les comptes
	// SSH ou SFTP du site, qui ne sont jamais dans ce groupe.
	SiteOwnersGroup = "w3panel-site-owners"
	// SiteShellGroup, SiteSFTPGroup : comptes de sites dont la connexion est ouverte (G-241 :
	// un site n'a qu'un compte, le sien, et c'est lui qui se connecte). Le compte reste dans
	// SiteOwnersGroup ; membre de SiteShellGroup, sshd lui donne un shell, sans tunnel ; membre
	// de SiteSFTPGroup, le SFTP seul, enfermé dans /home. Membre d'aucun des deux, il est
	// refusé : c'est l'état d'un compte que rien n'a ouvert.
	SiteShellGroup = "w3panel-site-shell"
	SiteSFTPGroup  = "w3panel-site-sftp"
	// SitePasswordGroup : comptes de sites (et comptes SFTP d'avant) dont le site permet le mot
	// de passe en SSH et SFTP (G-244, choix par site) ; le bloc de sshd placé en tête du fichier
	// ne pose pour eux que la méthode d'authentification.
	SitePasswordGroup = "w3panel-site-password"
	// WebServerUser : compte des processus de nginx (system.WebServerUser), celui du paquet nginx
	// de la distribution (G-134).
	WebServerUser = "www-data"
	// LegacyWebServerUser : compte du nginx de nginx.org, celui des serveurs installés jusqu'à la
	// 0.4.23. Sur un tel serveur passé de force en 0.5.x (le paquet refuse cette mise à jour,
	// G-134), il est resté membre du groupe de chaque site. Toléré seulement pour supprimer le
	// groupe d'un site (G-146) ; jamais ajouté à un groupe par cette version.
	LegacyWebServerUser = "nginx"
	// PanelGroup : groupe du panneau, qui relit vhosts et pools (SEC-07).
	PanelGroup = "wpanel"
	// Squelettes des dossiers personnels, livrés par le paquet. Un chemin reçu du panneau
	// permettrait de copier n'importe quel dossier (« /root ») dans un compte neuf.
	SiteSkel = "/usr/share/w3panel/resources/etc/skel/site-user"
	SSHSkel  = "/usr/share/w3panel/resources/etc/skel/ssh-user"
)

// Programmes lancés (chemins Debian et Ubuntu, usrmerge).
const (
	progUseradd  = "/usr/sbin/useradd"
	progUsermod  = "/usr/sbin/usermod"
	progGpasswd  = "/usr/bin/gpasswd"
	progUserdel  = "/usr/sbin/userdel"
	progGroupdel = "/usr/sbin/groupdel"
	progChpasswd = "/usr/sbin/chpasswd"
	progPkill    = "/usr/bin/pkill"
	progCrontab  = "/usr/bin/crontab"
	progLoginctl = "/usr/bin/loginctl"
)

// CrontabBackupDir : copies des crontabs personnelles retirées à la fermeture de la connexion
// d'un site (G-263, LP-AUDIT-157), une par compte (<compte>.crontab), lisibles par root seul.
const CrontabBackupDir = "/var/lib/w3panel/crontabs"

// Codes de sortie propres à w3panel-root ; les autres sont ceux du programme lancé.
const (
	CodeRefused = 2 // arguments ou compte refusés : rien n'a été lancé
	CodeNothing = 1 // rien à faire (compte absent) pour kill, crontab-remove et site-limits-clear
)

// ErrRefused : opération refusée par les contrôles du côté root.
var ErrRefused = errors.New("refusé")

// refuse construit une erreur de refus.
func refuse(format string, a ...any) error {
	return fmt.Errorf("%w : %s", ErrRefused, fmt.Sprintf(format, a...))
}

// PanelPostgresRole : rôle PostgreSQL du panneau (packaging/libexec/w3panel-postgresql).
const PanelPostgresRole = "w3panel"

// accountRe : nom de compte accepté (le même que system.checkUser).
var accountRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// reserved : noms jamais créés ni visés, même si un compte de ce nom avait un UID ordinaire.
var reserved = map[string]bool{
	"root": true, "wpanel": true, "nobody": true, "www-data": true, "mysql": true, "proftpd": true, "varnish": true,
	"nginx": true, "redis": true, "postgres": true, "w3panel-adminer": true, "w3panel-acmedns": true, SitesGroup: true, FTPGroup: true, SFTPGroup: true,
	// Rôle PostgreSQL du panneau (CREATEROLE) et groupes de W3Panel (G-219, LP-AUDIT-001) :
	// un compte Linux « w3panel » prenait ce rôle par l'authentification peer.
	PanelPostgresRole: true, SiteOwnersGroup: true, FTPPlainGroup: true, SiteShellGroup: true, SiteSFTPGroup: true, SitePasswordGroup: true, FTPVirtualGroup: true, FTPVirtualPlainGroup: true,
	// Tâche cron de la sauvegarde distante (/etc/cron.d/wpanel-rclone) : le compte d'un site
	// nomme son fichier de cron.d.
	"wpanel-rclone": true,
}

// privilegedNames : noms jamais créés. Le compte d'un site reçoit un groupe à son nom : un
// groupe « admin » ou « sudo » donne root par le sudoers d'Ubuntu ou de Debian, « docker »,
// « lxd », « incus » ou « libvirt » par le service du même nom s'il est installé plus tard,
// « disk » et « shadow » par les fichiers du système. Les comptes déjà créés sous un de ces
// noms restent gérés (ils ne sont pas refusés par managed).
var privilegedNames = map[string]bool{
	"sudo": true, "admin": true, "wheel": true, "adm": true, "staff": true, "operator": true, "users": true,
	"docker": true, "lxd": true, "incus": true, "incus-admin": true, "libvirt": true, "kvm": true,
	"disk": true, "shadow": true, "daemon": true, "bin": true, "sys": true, "tty": true, "kmem": true,
	"systemd-journal": true, "netdev": true, "plugdev": true, "ssl-cert": true, "crontab": true, "utmp": true,
	// Comptes de service de paquets installés à la demande ou de W3Panel (LP-AUDIT-191) : un
	// site créé avant le paquet prendrait son nom (« clam.av » donne « clamav »), et le service
	// tournerait sous l'identité du client ; « w3proc » voit tous les processus (hidepid).
	ProcGroup: true, "clamav": true, "vcache": true, "varnishlog": true, "postgres": true, "redis": true, "memcache": true,
	"sshd": true, "messagebus": true, "polkitd": true, "uuidd": true, "tss": true, "dnsmasq": true, "chrony": true,
	"ntp": true, "ntpsec": true, "opendkim": true, "postfix": true, "postdrop": true, "dovecot": true, "dovenull": true,
	"bind": true, "named": true, "unbound": true, "mail": true, "news": true, "uucp": true, "proxy": true, "backup": true,
	"list": true, "irc": true, "gnats": true, "games": true, "man": true, "lp": true, "sync": true, "w3panel": true,
	"ftp": true, "_apt": true, "nobody": true, "nogroup": true,
}

// privilegedPrefixes : préfixes des comptes de service (paquets Debian et systemd).
//
// « w3panel-mod- » : comptes des modules externes (lot O2), jamais pris par un site.
var privilegedPrefixes = []string{"debian-", "systemd-", "_", "w3panel-mod-"}

// rootGroups : groupes qui donnent les droits de root à leurs membres (sudoers de Debian et
// d'Ubuntu, services docker, lxd, incus, libvirt, fichiers des disques et des mots de passe).
// Un compte qui en est membre n'est jamais géré (AG-03, G-196) : changer son mot de passe ou
// agir sous son identité reviendrait à donner root à wpanel. Un compte d'un site n'y est
// jamais mis par W3Panel ; seul un administrateur du serveur pourrait l'y avoir ajouté.
var rootGroups = []string{"root", "sudo", "admin", "wheel", "docker", "lxd", "incus-admin", "libvirt", "disk", "shadow"}

// PrivilegedName dit si w3panel-root refuserait de créer un compte de ce nom parce qu'il
// désigne un groupe du système ou un groupe qui donne des droits (privilegedNames, groupes de
// W3Panel). Le panneau s'en sert pour répondre « nom réservé » avant de lancer quoi que ce
// soit ; le refus qui compte reste celui de w3panel-root.
func PrivilegedName(name string) bool {
	for _, p := range privilegedPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return privilegedNames[name] || name == SitesGroup || name == FTPGroup || name == SFTPGroup || name == "w3panel-adminer" || name == "w3panel-acmedns" ||
		name == PanelPostgresRole || name == SiteOwnersGroup || name == FTPPlainGroup || name == SiteShellGroup || name == SiteSFTPGroup ||
		name == SitePasswordGroup || name == FTPVirtualGroup || name == FTPVirtualPlainGroup
}

// checkName refuse un nom de compte ou de groupe mal formé ou réservé.
func checkName(name string) error {
	if !accountRe.MatchString(name) || reserved[name] {
		return refuse("nom %q", name)
	}
	return nil
}

// Host : accès au système. Les fichiers et le lanceur sont remplaçables dans les tests.
type Host struct {
	PasswdFile string // /etc/passwd
	GroupFile  string // /etc/group
	// ZoneinfoDir : fuseaux horaires connus (vide : DefaultZoneinfoDir).
	ZoneinfoDir string
	// Run lance un programme (chemin absolu, arguments séparés, environnement vidé) et rend
	// son code de sortie.
	Run func(program string, args []string, stdin []byte) (int, error)
	// FSRoot : préfixe des fichiers écrits par « file » (tests ; vide en service).
	FSRoot string
	// Chown : changement de propriétaire d'un fichier écrit (tests ; os.Lchown si nil).
	Chown func(path string, uid, gid int) error
	// Capture lance un programme et rend sa sortie standard et son code (« sshd -T » de
	// « sshd check ») ; nil : opération indisponible.
	Capture func(program string, args []string) ([]byte, int, error)
	// Combined lance un programme et rend sa sortie standard et sa sortie d'erreur mêlées, et
	// son code (outils des quotas, dont un avertissement est filtré) ; nil : « quota »
	// indisponible.
	Combined func(program string, args []string) ([]byte, int, error)
	// QuarantineDir : entrées de la quarantaine de l'antivirus (tests ; vide :
	// FSRoot + DefaultQuarantineDir).
	QuarantineDir string
	// Now : horloge de la quarantaine (tests ; nil : time.Now).
	Now func() time.Time
	// Fchown : propriétaire d'un fichier restauré, par descripteur (tests ; unix.Fchown si nil).
	Fchown func(fd, uid, gid int) error
	// Owner : propriétaire d'un chemin, sans suivre de lien (dossiers des comptes FTPS, sessions
	// de « proftpd kick » ; tests ; lstat si nil).
	Owner func(path string) (int, error)
	// Kill : arrêt d'une session de ProFTPD (tests ; SIGTERM si nil).
	Kill func(pid int) error
}

// passwdEntry : ligne de /etc/passwd.
type passwdEntry struct {
	Name  string
	UID   int
	GID   int
	Home  string
	Shell string
}

// groupEntry : ligne de /etc/group.
type groupEntry struct {
	Name    string
	GID     int
	Members []string
}

// accounts : contenu de /etc/passwd et de /etc/group au moment de l'opération. Les comptes
// créés par le panneau sont locaux : pas de NSS, lecture directe et reproductible.
type accounts struct {
	users  map[string]passwdEntry
	groups map[string]groupEntry
	byGID  map[int]string
}

// load lit /etc/passwd et /etc/group.
func (h *Host) load() (*accounts, error) {
	a := &accounts{users: map[string]passwdEntry{}, groups: map[string]groupEntry{}, byGID: map[int]string{}}
	if err := eachLine(h.PasswdFile, func(f []string) {
		if len(f) < 7 {
			return
		}
		uid, err1 := strconv.Atoi(f[2])
		gid, err2 := strconv.Atoi(f[3])
		if err1 != nil || err2 != nil {
			return
		}
		// Première ligne d'un nom : celle que retient la libc.
		if _, seen := a.users[f[0]]; !seen {
			a.users[f[0]] = passwdEntry{Name: f[0], UID: uid, GID: gid, Home: f[5], Shell: f[6]}
		}
	}); err != nil {
		return nil, err
	}
	if err := eachLine(h.GroupFile, func(f []string) {
		if len(f) < 4 {
			return
		}
		gid, err := strconv.Atoi(f[2])
		if err != nil {
			return
		}
		if _, seen := a.groups[f[0]]; seen {
			return
		}
		var members []string
		for _, m := range strings.Split(f[3], ",") {
			if m = strings.TrimSpace(m); m != "" {
				members = append(members, m)
			}
		}
		a.groups[f[0]] = groupEntry{Name: f[0], GID: gid, Members: members}
		if _, seen := a.byGID[gid]; !seen {
			a.byGID[gid] = f[0]
		}
	}); err != nil {
		return nil, err
	}
	return a, nil
}

// eachLine appelle fn avec les champs de chaque ligne « a:b:c » d'un fichier.
func eachLine(path string, fn func(fields []string)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "+") || strings.HasPrefix(line, "-") {
			continue
		}
		fn(strings.Split(line, ":"))
	}
	return sc.Err()
}

// ordinary : UID ou GID d'un compte ordinaire (UID_MIN de Debian, hors nobody).
func ordinary(id int) bool { return id >= 1000 && id != 65534 }

// managed renvoie le compte s'il est géré par le panneau : compte ordinaire, non réservé,
// membre de SitesGroup, d'aucun groupe qui donne root (rootGroups). C'est la seule porte d'entrée des opérations sur un compte existant.
func (a *accounts) managed(name string) (passwdEntry, error) {
	if err := checkName(name); err != nil {
		return passwdEntry{}, err
	}
	u, ok := a.users[name]
	if !ok {
		return passwdEntry{}, refuse("compte %q absent", name)
	}
	if !ordinary(u.UID) || !ordinary(u.GID) {
		return passwdEntry{}, refuse("compte %q : compte du système", name)
	}
	if !slices.Contains(a.groups[SitesGroup].Members, name) {
		return passwdEntry{}, refuse("compte %q : pas un compte géré par W3Panel (groupe %s)", name, SitesGroup)
	}
	for _, g := range rootGroups {
		if a.byGID[u.GID] == g || slices.Contains(a.groups[g].Members, name) {
			return passwdEntry{}, refuse("compte %q : membre du groupe %s, qui donne les droits de root", name, g)
		}
	}
	return u, nil
}

// site renvoie le compte d'un site : compte géré dont le groupe principal porte son nom et
// dont le dossier personnel est /home/<nom> (forme posée par addSite).
func (a *accounts) site(name string) (passwdEntry, error) {
	u, err := a.managed(name)
	if err != nil {
		return passwdEntry{}, err
	}
	if a.byGID[u.GID] != name || u.Home != "/home/"+name {
		return passwdEntry{}, refuse("compte %q : pas le compte d'un site", name)
	}
	return u, nil
}

// SiteGECOS : champ de commentaire du compte d'un site, lu par pam_umask.
const SiteGECOS = "umask=027"

// Modes FTP du compte d'un site (G-243) : les valeurs des accès du site.
const (
	SiteFTPOff   = "off"  // pas de FTP
	SiteFTPS     = "ftps" // FTPS exigé (port 21)
	SiteFTPPlain = "ftp"  // FTP en clair permis aussi (port à part, G-201)
)

// siteFTP : depuis G-244, le FTPS d'un site passe par un nom distinct et un mot de passe à part
// (fichier d'utilisateurs de ProFTPD, « proftpd users ») : le compte du site lui-même n'est
// jamais admis par ProFTPD. L'opération retire le compte des groupes que G-243 lui donnait, et,
// FTP fermé, coupe les sessions FTP qui tournent sous son UID (celles du nom distinct
// comprises). Refait sans dommage ; jamais le mot de passe touché.
func (h *Host) siteFTP(a *accounts, name, mode string) (int, error) {
	if _, err := a.site(name); err != nil {
		return CodeRefused, err
	}
	if mode != SiteFTPOff && mode != SiteFTPS && mode != SiteFTPPlain {
		return CodeRefused, refuse("site-ftp : « off », « ftps » ou « ftp » attendu")
	}
	for _, g := range []string{FTPPlainGroup, FTPGroup} {
		if _, ok := a.groups[g]; ok && slices.Contains(a.groups[g].Members, name) {
			if code, err := h.Run(progGpasswd, []string{"-d", name, g}, nil); code != 0 || err != nil {
				return code, err
			}
		}
	}
	if mode == SiteFTPOff {
		code, err := h.Run(progPkill, []string{"-u", name, "-x", "proftpd"}, nil)
		if err != nil || code > 1 {
			return code, err
		}
	}
	return 0, nil
}

// Interpréteurs du compte d'un site (demande de l'utilisateur du 25 nov. 2026) : /usr/sbin/nologin
// quand SSH/SFTP est désactivé pour le site, /bin/bash sinon.
const (
	SiteShellBash    = "/bin/bash"
	SiteShellNologin = "/usr/sbin/nologin"
)

// siteShell pose l'interpréteur du compte d'un site : « nologin » (SSH/SFTP désactivé) ou
// « bash ». PHP-FPM, cron et les commandes du panneau (sudo -u … -- programme, runuser -u) ne
// passent pas par lui ; il ferme « su - <compte> » et toute session interactive. Rien n'est
// lancé si le compte a déjà le bon interpréteur.
func (h *Host) siteShell(a *accounts, name, arg string) (int, error) {
	u, err := a.site(name)
	if err != nil {
		return CodeRefused, err
	}
	shell := map[string]string{"bash": SiteShellBash, "nologin": SiteShellNologin}[arg]
	if shell == "" {
		return CodeRefused, refuse("site-shell : « bash » ou « nologin » attendu")
	}
	if u.Shell == shell {
		return 0, nil
	}
	return h.Run(progUsermod, []string{"-s", shell, "--", name}, nil)
}

// sitePassword met le compte d'un site, ou un compte SFTP d'avant, dans SitePasswordGroup
// (« yes » : mot de passe permis en SSH et SFTP pour son site) ou l'en retire (G-244).
func (h *Host) sitePassword(a *accounts, name, arg string) (int, error) {
	if arg != "yes" && arg != "no" {
		return CodeRefused, refuse("site-password : « yes » ou « no » attendu")
	}
	if _, err := a.site(name); err != nil {
		if _, serr := a.sftp(name); serr != nil {
			return CodeRefused, err
		}
	}
	if _, ok := a.groups[SitePasswordGroup]; !ok {
		return CodeRefused, refuse("groupe %s absent : relancer w3panel-setup", SitePasswordGroup)
	}
	in := slices.Contains(a.groups[SitePasswordGroup].Members, name)
	switch {
	case arg == "yes" && !in:
		return h.Run(progGpasswd, []string{"-a", name, SitePasswordGroup}, nil)
	case arg == "no" && in:
		if code, err := h.Run(progGpasswd, []string{"-d", name, SitePasswordGroup}, nil); code != 0 || err != nil {
			return code, err
		}
	}
	// Mot de passe non permis : celui du compte, s'il en a un, est verrouillé ; il ne servirait
	// plus qu'à « su » (L315). Un nouveau mot de passe, posé quand le site le permet de nouveau,
	// le remplace (chpasswd).
	if arg == "no" {
		return h.Run(progUsermod, []string{"-L", "--", name}, nil)
	}
	return 0, nil
}

// Modes de connexion du compte d'un site.
const (
	SiteLoginOff   = "off"   // refusé par sshd
	SiteLoginShell = "shell" // shell et SFTP, sans tunnel
	SiteLoginSFTP  = "sftp"  // SFTP seul, enfermé dans /home
)

// siteLogin règle la connexion du compte d'un site (G-241) : il est toujours dans
// SiteOwnersGroup, et dans SiteShellGroup, SiteSFTPGroup ou aucun des deux selon le mode. Le
// bloc de sshd (SFTPConfigTemplate) fait le reste.
//
// Fermé (« off », et l'ancienne opération « ssh-deny » de G-195) : le mot de passe est aussi
// verrouillé (usermod -L, G-216 : su impossible). Quand le mode retire un droit (fermeture, ou
// passage du shell au SFTP seul), les sessions SSH ouvertes du compte sont coupées. Seuls ses
// processus sshd sont visés (« sshd-session » depuis OpenSSH 9.8, « sshd » avant) : PHP-FPM,
// cron et les applications du site continuent. Refait sans dommage.
func (h *Host) siteLogin(a *accounts, name, mode string) (int, error) {
	if _, err := a.site(name); err != nil {
		return CodeRefused, err
	}
	if mode != SiteLoginOff && mode != SiteLoginShell && mode != SiteLoginSFTP {
		return CodeRefused, refuse("site-login : « shell », « sftp » ou « off » attendu")
	}
	for _, g := range []string{SiteOwnersGroup, SiteShellGroup, SiteSFTPGroup} {
		if _, ok := a.groups[g]; !ok {
			return CodeRefused, refuse("groupe %s absent : relancer w3panel-setup", g)
		}
	}
	member := func(group string) bool { return slices.Contains(a.groups[group].Members, name) }
	set := func(group string, in bool) (int, error) {
		if member(group) == in {
			return 0, nil
		}
		flag := "-a"
		if !in {
			flag = "-d"
		}
		return h.Run(progGpasswd, []string{flag, name, group}, nil)
	}
	wasShell := member(SiteShellGroup)
	want := map[string]bool{SiteOwnersGroup: true, SiteShellGroup: mode == SiteLoginShell, SiteSFTPGroup: mode == SiteLoginSFTP}
	// Retraits d'abord : le compte n'est jamais, même un instant, dans les deux groupes ouverts.
	for _, in := range []bool{false, true} {
		for _, g := range []string{SiteOwnersGroup, SiteShellGroup, SiteSFTPGroup} {
			if want[g] != in {
				continue
			}
			if code, err := set(g, in); code != 0 || err != nil {
				return code, err
			}
		}
	}
	// Mot de passe verrouillé quand le compte est fermé à SSH et SFTP : le FTPS du site a son
	// propre mot de passe depuis G-244, le mot de passe Linux ne sert plus à rien d'autre.
	if mode == SiteLoginOff {
		if code, err := h.Run(progUsermod, []string{"-L", "--", name}, nil); code != 0 || err != nil {
			return code, err
		}
	}
	if mode == SiteLoginOff || (wasShell && mode != SiteLoginShell) {
		if code, err := h.endSessions(name); code != 0 || err != nil {
			return code, err
		}
		// Crontab personnelle (crontab -e) retirée (G-263, LP-AUDIT-157) : sans shell, le compte
		// ne peut plus la voir ni la changer, et elle tournerait encore. Les tâches du panneau
		// (/etc/cron.d/<compte>) restent. Une copie est gardée pour l'administrateur.
		if code, err := h.removeCrontab(a, name); code != 0 || err != nil {
			return code, err
		}
	}
	return 0, nil
}

// endSessions coupe les sessions du compte d'un site : ses processus sshd (« sshd-session »
// depuis OpenSSH 9.8), puis, par systemd-logind, tout ce qui tourne dans ses sessions de
// connexion, processus détachés compris (nohup, tmux, screen : G-263, LP-AUDIT-157). PHP-FPM,
// les applications du site (services systemd) et cron ne sont pas dans ces sessions et
// continuent. Sans loginctl : sshd seulement.
func (h *Host) endSessions(name string) (int, error) {
	// pkill : code 1 quand aucun processus ne correspond (aucune session ouverte).
	code, err := h.Run(progPkill, []string{"-u", name, "-x", "sshd|sshd-session"}, nil)
	if err != nil || code > 1 {
		return code, err
	}
	if _, err := os.Stat(h.fs(progLoginctl)); err != nil {
		return 0, nil
	}
	// Code 1 : le compte n'a aucune session (« is not logged in ») ; ce n'est pas un échec.
	if code, err := h.Run(progLoginctl, []string{"terminate-user", name}, nil); err != nil || code > 1 {
		return code, err
	}
	return 0, nil
}

// removeCrontab retire la crontab personnelle du compte d'un site, après en avoir gardé une
// copie dans CrontabBackupDir (root, 0600), qui remplace la précédente. Sans crontab : rien.
func (h *Host) removeCrontab(a *accounts, name string) (int, error) {
	if h.Capture != nil {
		out, code, err := h.Capture(progCrontab, []string{"-l", "-u", name})
		if err != nil {
			return 1, err
		}
		if code != 0 {
			return 0, nil // « no crontab for <compte> »
		}
		if len(bytes.TrimSpace(out)) > 0 {
			if err := os.MkdirAll(h.fs(CrontabBackupDir), 0o700); err != nil {
				return 1, err
			}
			if err := h.writeFile(a, &target{path: CrontabBackupDir + "/" + name + ".crontab", mode: 0o600}, out); err != nil {
				return 1, err
			}
		}
	}
	// crontab -r : code 1 quand le compte n'a pas de crontab.
	if code, err := h.Run(progCrontab, []string{"-r", "-u", name}, nil); err != nil || code > 1 {
		return code, err
	}
	return 0, nil
}

// subAccount : compte SSH, SFTP ou FTP d'un site (géré par W3Panel, pas le compte du site).
func (a *accounts) subAccount(name string) (passwdEntry, error) {
	u, err := a.managed(name)
	if err != nil {
		return passwdEntry{}, err
	}
	if _, err := a.site(name); err == nil {
		return passwdEntry{}, refuse("compte %q : compte d'un site, jamais bloqué", name)
	}
	return u, nil
}

// Account exécute une opération sur un compte : args est la ligne reçue après « account ».
// Renvoie le code de sortie ; une erreur ErrRefused signifie que rien n'a été lancé.
func (h *Host) Account(args []string, stdin io.Reader) (int, error) {
	if len(args) == 0 {
		return CodeRefused, refuse("opération manquante")
	}
	op, rest := args[0], args[1:]
	if err := cleanArgs(rest); err != nil {
		return CodeRefused, err
	}
	acc, err := h.load()
	if err != nil {
		return CodeRefused, err
	}
	want := func(n int) error {
		if len(rest) != n {
			return refuse("%s : %d argument(s) attendu(s)", op, n)
		}
		return nil
	}
	switch op {
	case "add-site":
		if err := want(1); err != nil {
			return CodeRefused, err
		}
		return h.addSite(acc, rest[0])
	case "password":
		if err := want(1); err != nil {
			return CodeRefused, err
		}
		return h.password(acc, rest[0], stdin)
	case "delete", "delete-home":
		if err := want(1); err != nil {
			return CodeRefused, err
		}
		return h.delete(acc, rest[0], op == "delete-home")
	case "group-delete":
		if err := want(1); err != nil {
			return CodeRefused, err
		}
		return h.groupDelete(acc, rest[0])
	case "kill":
		if err := want(1); err != nil {
			return CodeRefused, err
		}
		return h.killAll(acc, rest[0])
	case "crontab-remove":
		if err := want(1); err != nil {
			return CodeRefused, err
		}
		// Suppression du compte (site, ancien compte) : la copie gardée à la fermeture de sa
		// connexion part aussi (LP-AUDIT-221) ; le compte d'un site étant déduit du domaine, elle
		// revenait sinon au client suivant qui reprenait ce domaine.
		if checkName(rest[0]) == nil {
			_ = os.Remove(h.fs(CrontabBackupDir + "/" + rest[0] + ".crontab"))
		}
		return h.onExisting(acc, rest[0], progCrontab, "-r", "-u", rest[0])
	case "ftp-home":
		if err := want(2); err != nil {
			return CodeRefused, err
		}
		return h.ftpHome(acc, rest[0], rest[1])
	case "lock", "unlock":
		// Accès par site (G-188) : compte SSH, SFTP ou FTP d'un site bloqué par sa date
		// d'expiration (connexion refusée par sshd et ProFTPD, clés comprises), ou débloqué.
		// Jamais le compte du site lui-même (PHP-FPM, cron).
		if err := want(1); err != nil {
			return CodeRefused, err
		}
		if _, err := acc.subAccount(rest[0]); err != nil {
			return CodeRefused, err
		}
		date := "1"
		if op == "unlock" {
			date = ""
		}
		return h.Run(progUsermod, []string{"--expiredate", date, "--", rest[0]}, nil)
	case "ssh-deny":
		if err := want(1); err != nil {
			return CodeRefused, err
		}
		return h.siteLogin(acc, rest[0], SiteLoginOff)
	case "site-shell":
		if err := want(2); err != nil {
			return CodeRefused, err
		}
		return h.siteShell(acc, rest[0], rest[1])
	case "site-password":
		if err := want(2); err != nil {
			return CodeRefused, err
		}
		return h.sitePassword(acc, rest[0], rest[1])
	case "site-ftp":
		if err := want(2); err != nil {
			return CodeRefused, err
		}
		return h.siteFTP(acc, rest[0], rest[1])
	case "site-umask":
		// Masque de création 027 du compte d'un site créé avant G-241 (lot 3 de
		// todo_compte-unique-par-site.md) : champ de commentaire lu par pam_umask, comme
		// addSite le pose à la création. Jamais un autre compte que celui d'un site.
		if err := want(1); err != nil {
			return CodeRefused, err
		}
		if _, err := acc.site(rest[0]); err != nil {
			return CodeRefused, err
		}
		return h.Run(progUsermod, []string{"-c", SiteGECOS, "--", rest[0]}, nil)
	case "site-login":
		if err := want(2); err != nil {
			return CodeRefused, err
		}
		return h.siteLogin(acc, rest[0], rest[1])
	case "site-limits":
		// Limites de ressources de la tranche utilisateur du compte d'un site (G-268) :
		// sessions, processus détachés et services de l'utilisateur (user-<uid>.slice).
		if err := want(4); err != nil {
			return CodeRefused, err
		}
		u, err := acc.site(rest[0])
		if err != nil {
			return CodeRefused, err
		}
		props, err := limitProperties(rest[1:])
		if err != nil {
			return CodeRefused, err
		}
		return h.Run(progSystemctl, append([]string{"set-property", "--", fmt.Sprintf("user-%d.slice", u.UID)}, props...), nil)
	case "site-limits-clear":
		// Limites de la tranche utilisateur retirées (LP-AUDIT-184) : à la suppression du site,
		// avant userdel. « systemctl set-property » écrit un fichier persistant nommé par l'UID ;
		// le site suivant qui recevait le même UID en héritait. Compte déjà absent : rien.
		if err := want(1); err != nil {
			return CodeRefused, err
		}
		if err := checkName(rest[0]); err != nil {
			return CodeRefused, err
		}
		if _, ok := acc.users[rest[0]]; !ok {
			return CodeNothing, nil
		}
		u, err := acc.site(rest[0])
		if err != nil {
			return CodeRefused, err
		}
		return h.Run(progSystemctl, []string{"revert", "--", fmt.Sprintf("user-%d.slice", u.UID)}, nil)
	case "site-logout":
		// Sessions du compte d'un site coupées sans changer sa connexion (G-263) : clé retirée
		// ou mot de passe changé, les sessions ouvertes avec l'ancien moyen ne survivent pas.
		if err := want(1); err != nil {
			return CodeRefused, err
		}
		if _, err := acc.site(rest[0]); err != nil {
			return CodeRefused, err
		}
		return h.endSessions(rest[0])
	case "ftp-plain":
		// FTP en clair permis (yes) ou non (no) pour un compte FTP (groupe FTPPlainGroup, G-188).
		if err := want(2); err != nil {
			return CodeRefused, err
		}
		u, err := acc.subAccount(rest[0])
		if err != nil {
			return CodeRefused, err
		}
		if !slices.Contains(acc.groups[FTPGroup].Members, u.Name) {
			return CodeRefused, refuse("compte %q : pas un compte FTP", u.Name)
		}
		switch rest[1] {
		case "yes":
			return h.Run(progGpasswd, []string{"-a", u.Name, FTPPlainGroup}, nil)
		case "no":
			if !slices.Contains(acc.groups[FTPPlainGroup].Members, u.Name) {
				return 0, nil
			}
			return h.Run(progGpasswd, []string{"-d", u.Name, FTPPlainGroup}, nil)
		}
		return CodeRefused, refuse("ftp-plain : « yes » ou « no » attendu")
	case "web-group":
		if err := want(1); err != nil {
			return CodeRefused, err
		}
		if _, err := acc.site(rest[0]); err != nil {
			return CodeRefused, err
		}
		return h.Run(progUsermod, []string{"-a", "-G", rest[0], "--", WebServerUser}, nil)
	case "web-ungroup":
		// nginx quitte le groupe du compte d'un site : il n'y accède plus que par les ACL que
		// le site lui a posées (G-239). Déjà hors du groupe : rien n'est lancé.
		if err := want(1); err != nil {
			return CodeRefused, err
		}
		if _, err := acc.site(rest[0]); err != nil {
			return CodeRefused, err
		}
		// L'ancien compte nginx (G-146), resté membre sur un serveur d'avant la 0.5.0, est retiré
		// aussi (G-259, LP-AUDIT-179 b) : sinon il lit encore le site par le groupe.
		for _, web := range []string{WebServerUser, LegacyWebServerUser} {
			if !slices.Contains(acc.groups[rest[0]].Members, web) {
				continue
			}
			if code, err := h.Run(progGpasswd, []string{"-d", web, rest[0]}, nil); err != nil || code != 0 {
				return code, err
			}
		}
		return 0, nil
	}
	return CodeRefused, refuse("opération %q inconnue", op)
}

// free refuse un nom déjà pris par un compte ou un groupe (useradd le refuserait aussi ; le
// refus est rendu ici, avec un message clair, avant tout lancement).
func (a *accounts) free(name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	if PrivilegedName(name) {
		return refuse("nom %q réservé par le système", name)
	}
	if _, ok := a.users[name]; ok {
		return refuse("compte %q déjà présent", name)
	}
	return nil
}

// addSite crée le compte d'un site : /home/<nom>, groupe du même nom, bash, membre de
// SitesGroup, mot de passe verrouillé (-p '!', G-216 : ni su ni connexion par mot de passe ;
// PHP-FPM, cron et sudo -u n'en ont pas besoin). Aucun autre réglage n'est reçu du panneau.
func (h *Host) addSite(a *accounts, name string) (int, error) {
	if err := a.free(name); err != nil {
		return CodeRefused, err
	}
	if _, ok := a.groups[name]; ok {
		return CodeRefused, refuse("groupe %q déjà présent", name)
	}
	// Le compte d'un site nomme /etc/cron.d/<compte> et /etc/logrotate.d/<compte>, que
	// w3panel-root écrit ensuite : jamais le nom d'un fichier déjà posé par le système ou un
	// autre paquet (« php », « certbot », « apt »… ; AM-16, refait ici du côté root).
	for _, dir := range []string{cronDir, logrotateDir} {
		if _, err := os.Lstat(h.fs(dir + "/" + name)); err == nil {
			return CodeRefused, refuse("nom %q : déjà celui d'un fichier de %s", name, dir)
		}
	}
	// Champ de commentaire « umask=027 » (G-241) : pam_umask le lit à l'ouverture de chaque
	// session du compte (SSH, SFTP du mode shell, cron, su) ; fichiers en 640 et dossiers en 750
	// même hors de bash, qui ne lit .bashrc que pour un shell interactif.
	return h.Run(progUseradd, []string{"-m", "-k", SiteSkel, "-s", "/bin/bash", "-d", "/home/" + name, "-c", SiteGECOS, "-p", "!", "-U", "-G", SitesGroup + "," + SiteOwnersGroup, "--", name}, nil)
}

// inSiteHome contrôle un dossier personnel de compte FTP : chemin canonique dans le dossier
// du site (ou ce dossier lui-même).
func inSiteHome(home, site string) error {
	root := "/home/" + site
	if !filepath.IsAbs(home) || filepath.Clean(home) != home || strings.Contains(home, "..") || strings.ContainsAny(home, ":\x00\n\r") {
		return refuse("dossier %q", home)
	}
	if home != root && !strings.HasPrefix(home, root+"/") {
		return refuse("dossier %q hors du dossier du site", home)
	}
	return nil
}

// MaxPassword : taille maximale de l'entrée de « password ».
const MaxPassword = 4096

// password pose le mot de passe d'un compte géré. L'entrée standard est la ligne de chpasswd,
// « <compte>:<mot de passe> » suivie d'une fin de ligne : elle doit viser le compte donné en
// argument et ne contenir aucun caractère de contrôle (une seconde ligne viserait un autre
// compte).
func (h *Host) password(a *accounts, name string, stdin io.Reader) (int, error) {
	if _, err := a.managed(name); err != nil {
		return CodeRefused, err
	}
	raw, err := io.ReadAll(io.LimitReader(stdin, MaxPassword+1))
	if err != nil {
		return CodeRefused, err
	}
	if len(raw) > MaxPassword {
		return CodeRefused, refuse("entrée trop longue")
	}
	line, ok := strings.CutSuffix(string(raw), "\n")
	password, okPrefix := strings.CutPrefix(line, name+":")
	if !ok || !okPrefix || password == "" {
		return CodeRefused, refuse("entrée attendue : « %s:<mot de passe> »", name)
	}
	for _, r := range password {
		if r < 0x20 || r == 0x7f {
			return CodeRefused, refuse("mot de passe avec caractère de contrôle")
		}
	}
	return h.Run(progChpasswd, nil, []byte(name+":"+password+"\n"))
}

// delete supprime un compte géré. Un compte déjà absent est un succès (suppression
// rejouable). Avec withHome, le dossier personnel est supprimé aussi : seulement s'il s'agit
// de /home/<nom> (un compte FTP a son dossier dans celui du site, qui ne lui appartient pas).
func (h *Host) delete(a *accounts, name string, withHome bool) (int, error) {
	if err := checkName(name); err != nil {
		return CodeRefused, err
	}
	if _, ok := a.users[name]; !ok {
		return 0, nil
	}
	u, err := a.managed(name)
	if err != nil {
		return CodeRefused, err
	}
	flags := "-f"
	if withHome {
		if u.Home != "/home/"+name {
			return CodeRefused, refuse("compte %q : dossier personnel %q hors de /home/%s", name, u.Home, name)
		}
		flags = "-rf"
	}
	code, err := h.Run(progUserdel, []string{flags, "--", name}, nil)
	if code == 6 { // compte disparu entre-temps
		code = 0
	}
	return code, err
}

// groupDelete supprime le groupe d'un site après son compte. Jamais un groupe du système,
// réservé ou encore groupe principal d'un compte ; ses membres restants ne peuvent être que
// le compte de nginx (celui de la distribution, ou celui de nginx.org resté d'une installation
// d'avant la 0.5.0, G-146) et des comptes gérés. Un groupe déjà absent est un succès.
func (h *Host) groupDelete(a *accounts, name string) (int, error) {
	if err := checkName(name); err != nil {
		return CodeRefused, err
	}
	g, ok := a.groups[name]
	if !ok {
		return 0, nil
	}
	if !ordinary(g.GID) {
		return CodeRefused, refuse("groupe %q : groupe du système", name)
	}
	for _, u := range a.users {
		if u.GID == g.GID {
			return CodeRefused, refuse("groupe %q : groupe principal du compte %q", name, u.Name)
		}
	}
	for _, m := range g.Members {
		if m == WebServerUser || m == LegacyWebServerUser {
			continue
		}
		if _, err := a.managed(m); err != nil {
			return CodeRefused, refuse("groupe %q : membre %q hors des comptes gérés", name, m)
		}
	}
	code, err := h.Run(progGroupdel, []string{"--", name}, nil)
	if code == 6 {
		code = 0
	}
	return code, err
}

// onExisting lance un programme sur un compte géré ; compte absent : CodeNothing (rien à
// arrêter ni à retirer), sans erreur.
func (h *Host) onExisting(a *accounts, name, program string, args ...string) (int, error) {
	if err := checkName(name); err != nil {
		return CodeRefused, err
	}
	if _, ok := a.users[name]; !ok {
		return CodeNothing, nil
	}
	if _, err := a.managed(name); err != nil {
		return CodeRefused, err
	}
	return h.Run(program, args, nil)
}

// killAll arrête tous les processus d'un compte géré (avant sa suppression) : sessions fermées
// d'abord par systemd-logind, qui arrête proprement le gestionnaire de session user@<uid>, puis
// pkill -9 de ce qui reste ; l'état « en échec » éventuellement laissé à user@<uid>.service est
// effacé (L345, G-289 : pkill -9 tuait aussi ce gestionnaire, resté en échec après la
// suppression du site). Rend le code de pkill (1 : plus aucun processus).
func (h *Host) killAll(a *accounts, name string) (int, error) {
	if err := checkName(name); err != nil {
		return CodeRefused, err
	}
	u, ok := a.users[name]
	if !ok {
		return CodeNothing, nil
	}
	if _, err := a.managed(name); err != nil {
		return CodeRefused, err
	}
	if code, err := h.endSessions(name); err != nil || code > 1 {
		return code, err
	}
	code, err := h.Run(progPkill, []string{"-9", "-u", name}, nil)
	if err != nil || code > 1 {
		return code, err
	}
	// Sans effet si le gestionnaire n'est pas en échec ; une erreur n'empêche pas la suppression.
	_, _ = h.Run(progSystemctl, []string{"reset-failed", "--", fmt.Sprintf("user@%d.service", u.UID)}, nil)
	return code, nil
}

// ftpHome change le dossier personnel d'un compte FTP : compte géré, sans shell, membre de
// FTPGroup, dont le nouveau dossier reste dans celui de son site (son groupe principal).
// Changer le dossier d'un compte avec shell déplacerait ses clés SSH.
func (h *Host) ftpHome(a *accounts, name, home string) (int, error) {
	u, err := a.managed(name)
	if err != nil {
		return CodeRefused, err
	}
	if u.Shell != "/bin/false" || !slices.Contains(a.groups[FTPGroup].Members, name) {
		return CodeRefused, refuse("compte %q : pas un compte FTP", name)
	}
	site := a.byGID[u.GID]
	if _, err := a.site(site); err != nil {
		return CodeRefused, err
	}
	if err := inSiteHome(home, site); err != nil {
		return CodeRefused, err
	}
	return h.Run(progUsermod, []string{"-d", home, "--", name}, nil)
}

// TreeOwners contrôle les comptes d'un changement de propriétaire (w3panel-chown-tree) et
// rend l'UID et le GID à poser : le propriétaire est un compte géré, le groupe celui du compte
// d'un site, et le dossier /home/<home> celui de l'un des deux. Sans ce contrôle, le dossier
// personnel d'une personne (un sudoer d'image cloud) pouvait recevoir le groupe d'un site, qui
// y écrivait alors dans les dossiers ouverts au groupe.
func (h *Host) TreeOwners(owner, group, home string) (uid, gid int, err error) {
	a, err := h.load()
	if err != nil {
		return 0, 0, err
	}
	u, err := a.managed(owner)
	if err != nil {
		return 0, 0, err
	}
	if _, err := a.site(group); err != nil {
		return 0, 0, err
	}
	if home != owner && home != group {
		return 0, 0, refuse("dossier de %q hors du propriétaire et du groupe", home)
	}
	if hu, err := a.managed(home); err != nil || hu.Home != "/home/"+home {
		return 0, 0, refuse("compte %q : dossier personnel hors de /home/%s", home, home)
	}
	return u.UID, a.groups[group].GID, nil
}

// SiteAccount : compte d'un site pour les opérations root des modules (module.RootHost, G-333) :
// mêmes contrôles que les opérations du cœur (compte géré, groupe principal et dossier personnel
// du site).
func (h *Host) SiteAccount(name string) (module.SiteAccount, error) {
	a, err := h.load()
	if err != nil {
		return module.SiteAccount{}, err
	}
	u, err := a.site(name)
	if err != nil {
		return module.SiteAccount{}, err
	}
	return module.SiteAccount{Name: u.Name, UID: u.UID, GID: u.GID, Home: u.Home}, nil
}
