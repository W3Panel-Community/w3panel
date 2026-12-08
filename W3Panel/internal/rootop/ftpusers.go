package rootop

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// Comptes FTPS des sites (G-243, G-244). Consigne de
// l'utilisateur : le mot de passe FTPS ne doit pas être celui de SFTP, et le nom de connexion
// FTPS est distinct de celui du compte du site. Aucun compte Linux n'est ajouté : ProFTPD lit
// un fichier d'utilisateurs à lui (AuthUserFile), dont chaque entrée pointe vers l'UID et le GID
// du compte du site ; les fichiers envoyés appartiennent donc au compte du site. Prouvé sur les
// deux VM (essai VM du 25 nov. 2026).
//
// Plusieurs comptes FTPS par site (plan des comptes FTPS multiples, lot 1, réalisé : G-246 à G-249) : le compte principal
// <compte>.ftp, enfermé dans /home/<compte>, et jusqu'à 19 autres, <compte>.<nom>, chacun enfermé
// par « DefaultRoot ~ » dans un dossier de la racine web (htdocs/…), choisi par l'utilisateur.
// Aucun réglage par compte dans la configuration de ProFTPD : une ligne de plus suffit (preuve
// P0, essai VM du 25 nov. 2026).
//
// Le panneau donne la liste entière ; w3panel-root contrôle chaque ligne, lit l'UID et le GID
// dans /etc/passwd, contrôle chaque dossier sur le disque et réécrit les deux fichiers en
// entier. Un dossier refusé (absent, lien symbolique, autre propriétaire) ou un compte de site
// absent de /etc/passwd (LP-AUDIT-144) n'arrête pas les autres : le compte n'est pas écrit, donc
// refusé par ProFTPD, et une ligne « ignoré » le dit sur la sortie standard (un compte de site ne
// peut pas bloquer les comptes des autres sites en remplaçant son dossier par un lien, et une
// suppression de site interrompue ne bloque pas tout le FTPS du serveur).

const (
	// FTPUsersFile, FTPGroupsFile : fichiers d'utilisateurs et de groupes de ProFTPD (600, root),
	// nommés par AuthUserFile et AuthGroupFile dans conf.d/w3panel.conf et dans le serveur du
	// FTP en clair.
	FTPUsersFile  = "/etc/proftpd/w3panel-ftp.passwd"
	FTPGroupsFile = "/etc/proftpd/w3panel-ftp.group"
	// FTPMainName : nom du compte FTPS principal d'un site (<compte>.ftp), enfermé dans le dossier
	// du compte ; FTPUserSuffix : son suffixe. Le point n'est permis ni dans le nom d'un compte de
	// site ni dans celui d'un compte d'avant : aucune collision.
	FTPMainName   = "ftp"
	FTPUserSuffix = "." + FTPMainName
	// FTPMainDir : dossier du compte principal dans la liste (« . » : le dossier du compte).
	FTPMainDir = "."
	// FTPDirPrefix : seule zone permise aux autres comptes (décision 2 du plan) : la racine web
	// du compte du site et ses sous-dossiers. Le panneau la restreint en plus à htdocs/<domaine>.
	FTPDirPrefix = "htdocs/"
	// FTPVirtualGroup : noms des sites en FTPS, admis par <Limit LOGIN> du serveur principal
	// (port 21, chiffrement exigé) ; FTPVirtualPlainGroup : noms des sites en FTP en clair, admis
	// seulement par le serveur du port à part (G-201). Un site est dans l'un ou l'autre, jamais
	// les deux (demande de l'utilisateur du 25 nov. 2026) ; masque 027 dans les deux serveurs.
	// Deux vrais groupes système, sans membre : leur GID nomme les groupes du fichier de ProFTPD
	// (avec le GID du site, ProFTPD rangeait aussi le compte du site dans le groupe admis).
	FTPVirtualGroup      = "w3panel-ftps"
	FTPVirtualPlainGroup = "w3panel-ftps-plain"
	// MaxFTPUsers : nombre maximal de lignes reçues ; MaxFTPAccountsPerSite : comptes FTPS d'un
	// site, compte principal compris (décision 6 du plan : « ok 20 »).
	MaxFTPUsers           = 10000
	MaxFTPAccountsPerSite = 20
	// maxFTPDir : longueur maximale d'un dossier, relatif au dossier du compte.
	maxFTPDir = 255

	// FTPSkipNoAccount : raison d'un compte non écrit parce que le compte du site manque.
	FTPSkipNoAccount = "compte du site absent"

	// progFtpwho : sessions ouvertes de ProFTPD (« proftpd kick »).
	progFtpwho = "/usr/bin/ftpwho"
)

var (
	// bcryptRe : hachage bcrypt (crypt(3) le reconnaît sur Debian 13 et Ubuntu 26.04, libxcrypt).
	bcryptRe = regexp.MustCompile(`^\$2[aby]\$(0[4-9]|[12][0-9]|3[01])\$[./A-Za-z0-9]{53}$`)
	// ftpNameRe : nom d'un compte FTPS après « <compte>. » : 2 à 16 caractères, minuscules,
	// chiffres et tirets, sans tiret en tête (décision 1 du plan).
	ftpNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,15}$`)
	// ftpDirPartRe : élément d'un dossier : lettres ASCII, chiffres, « . », « _ », « - » ; jamais
	// de point en tête (ni dossier caché, ni « .. ») ni de caractère qui casserait le fichier
	// d'utilisateurs (« : », espace, fin de ligne).
	ftpDirPartRe = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._-]{0,99}$`)
)

// ValidFTPAccountName contrôle le nom d'un compte FTPS (sans le compte du site). Le nom du
// compte principal est réservé.
func ValidFTPAccountName(name string) error {
	if !ftpNameRe.MatchString(name) {
		return refuse("nom de compte FTPS %q : 2 à 16 caractères, minuscules, chiffres et tirets", name)
	}
	return nil
}

// ValidFTPDir contrôle le dossier d'un compte FTPS autre que le principal : relatif au dossier
// du compte du site, dans la racine web (FTPDirPrefix), sans élément vide, caché ou « .. ».
func ValidFTPDir(dir string) error {
	if len(dir) > maxFTPDir || !strings.HasPrefix(dir, FTPDirPrefix) || strings.HasSuffix(dir, "/") {
		return refuse("dossier FTPS %q : sous-dossier de htdocs attendu", dir)
	}
	for _, part := range strings.Split(dir, "/") {
		if !ftpDirPartRe.MatchString(part) {
			return refuse("dossier FTPS %q : élément %q refusé", dir, part)
		}
	}
	return nil
}

// FTPUser : une ligne reçue par « proftpd users » : compte du site, nom du compte FTPS, hachage,
// mode (ftps, ftp) et dossier (FTPMainDir pour le compte principal).
type FTPUser struct{ Site, Name, Hash, Mode, Dir string }

// Login : nom de connexion FTPS (<compte>.<nom>).
func (u FTPUser) Login() string { return u.Site + "." + u.Name }

// ParseFTPUsers lit les lignes « <compte> <nom> <hachage> <ftps|ftp> <dossier> » (lignes vides
// ignorées). La forme de G-244, « <compte> <hachage> <mode> », reste lue : c'est le compte
// principal (paquet mis à jour pendant qu'un panneau d'avant tourne encore).
func ParseFTPUsers(r io.Reader) ([]FTPUser, error) {
	var out []FTPUser
	seen, perSite := map[string]bool{}, map[string]int{}
	sc := bufio.NewScanner(io.LimitReader(r, 8<<20))
	sc.Buffer(make([]byte, 4096), 4096)
	for n := 1; sc.Scan(); n++ {
		l := strings.TrimSpace(sc.Text())
		if l == "" {
			continue
		}
		f := strings.Fields(l)
		var u FTPUser
		switch len(f) {
		case 3:
			u = FTPUser{Site: f[0], Name: FTPMainName, Hash: f[1], Mode: f[2], Dir: FTPMainDir}
		case 5:
			u = FTPUser{Site: f[0], Name: f[1], Hash: f[2], Mode: f[3], Dir: f[4]}
		default:
			return nil, refuse("ligne %d : « compte nom hachage mode dossier » attendu", n)
		}
		if err := checkName(u.Site); err != nil {
			return nil, err
		}
		if err := ValidFTPAccountName(u.Name); err != nil {
			return nil, err
		}
		// Compte principal : toujours le dossier du compte ; les autres : un dossier de htdocs.
		if u.Name == FTPMainName {
			if u.Dir != FTPMainDir {
				return nil, refuse("ligne %d : le compte principal garde le dossier du compte", n)
			}
		} else if err := ValidFTPDir(u.Dir); err != nil {
			return nil, err
		}
		if !bcryptRe.MatchString(u.Hash) {
			return nil, refuse("ligne %d : hachage bcrypt attendu", n)
		}
		if u.Mode != SiteFTPS && u.Mode != SiteFTPPlain {
			return nil, refuse("ligne %d : mode « ftps » ou « ftp » attendu", n)
		}
		if seen[u.Login()] {
			return nil, refuse("compte %q en double", u.Login())
		}
		seen[u.Login()] = true
		if perSite[u.Site]++; perSite[u.Site] > MaxFTPAccountsPerSite {
			return nil, refuse("plus de %d comptes FTPS pour %q", MaxFTPAccountsPerSite, u.Site)
		}
		if len(out) >= MaxFTPUsers {
			return nil, refuse("plus de %d comptes FTPS", MaxFTPUsers)
		}
		out = append(out, u)
	}
	if err := sc.Err(); err != nil {
		return nil, refuse("liste illisible : %v", err)
	}
	return out, nil
}

// FTPSkip : compte FTPS non écrit, et pourquoi (dossier refusé sur le disque).
type FTPSkip struct{ Login, Reason string }

// owner : propriétaire d'un chemin, sans suivre de lien.
func (h *Host) owner(path string) (int, error) {
	if h.Owner != nil {
		return h.Owner(path)
	}
	st, err := os.Lstat(path)
	if err != nil {
		return 0, err
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, errors.New("propriétaire illisible")
	}
	return int(s.Uid), nil
}

// checkFTPDir contrôle le dossier d'un compte FTPS sur le disque : chaque élément, depuis le
// dossier du compte, est un vrai dossier (lstat : aucun lien symbolique, sans quoi le compte du
// site pourrait pointer son dossier vers /), et le dossier appartient au compte du site. Rend la
// raison d'un refus, vide si le dossier convient. ProFTPD refait le contrôle des liens à chaque
// connexion (AllowChrootSymlinks off) : un lien posé après coup est refusé aussi.
func (h *Host) checkFTPDir(e passwdEntry, dir string) string {
	p := e.Home
	parts := strings.Split(dir, "/")
	for i := -1; i < len(parts); i++ {
		if i >= 0 {
			p += "/" + parts[i]
		}
		st, err := os.Lstat(h.fs(p))
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return "dossier introuvable"
		case err != nil:
			return "dossier illisible"
		case st.Mode()&fs.ModeSymlink != 0:
			return "lien symbolique dans le chemin"
		case !st.IsDir():
			return "pas un dossier"
		}
	}
	if uid, err := h.owner(h.fs(p)); err != nil || uid != e.UID {
		return "dossier qui n'appartient pas au compte du site"
	}
	return ""
}

// renderFTPUsers rend le contenu des deux fichiers et les comptes non écrits : chaque site doit
// être le compte d'un site.
func (h *Host) renderFTPUsers(a *accounts, users []FTPUser) (passwd, group []byte, skipped []FTPSkip, err error) {
	for _, g := range []string{FTPVirtualGroup, FTPVirtualPlainGroup} {
		if _, ok := a.groups[g]; !ok {
			return nil, nil, nil, refuse("groupe %s absent : relancer w3panel-setup", g)
		}
	}
	var pw bytes.Buffer
	var ftps, plain []string
	for _, u := range users {
		// Compte du site absent de /etc/passwd (LP-AUDIT-144) : site supprimé dont la ligne est
		// restée en base (suppression interrompue après userdel). Ses comptes ne sont pas écrits,
		// sans faire refuser ceux des autres sites. Un compte présent qui n'est pas celui d'un
		// site reste un refus (liste fausse).
		if _, ok := a.users[u.Site]; !ok {
			skipped = append(skipped, FTPSkip{u.Login(), FTPSkipNoAccount})
			continue
		}
		e, err := a.site(u.Site)
		if err != nil {
			return nil, nil, nil, err
		}
		home := e.Home
		if u.Dir != FTPMainDir {
			if why := h.checkFTPDir(e, u.Dir); why != "" {
				skipped = append(skipped, FTPSkip{u.Login(), why})
				continue
			}
			home += "/" + u.Dir
		}
		fmt.Fprintf(&pw, "%s:%s:%d:%d::%s:/bin/false\n", u.Login(), u.Hash, e.UID, e.GID, home)
		// Modes exclusifs (demande de l'utilisateur du 25 nov. 2026) : FTPS seulement (port 21) ou
		// FTP en clair seulement (port à part), jamais les deux.
		if u.Mode == SiteFTPPlain {
			plain = append(plain, u.Login())
		} else {
			ftps = append(ftps, u.Login())
		}
	}
	slices.Sort(ftps)
	slices.Sort(plain)
	gr := fmt.Sprintf("%s:x:%d:%s\n%s:x:%d:%s\n", FTPVirtualGroup, a.groups[FTPVirtualGroup].GID, strings.Join(ftps, ","),
		FTPVirtualPlainGroup, a.groups[FTPVirtualPlainGroup].GID, strings.Join(plain, ","))
	return pw.Bytes(), []byte(gr), skipped, nil
}

// ftpUsers réécrit les fichiers d'utilisateurs et de groupes FTPS (« proftpd users », liste sur
// l'entrée standard) et écrit sur out une ligne « ignoré <nom> : <raison> » par compte non écrit.
// ProFTPD les relit à chaque connexion : aucun rechargement.
func (h *Host) ftpUsers(stdin io.Reader, out io.Writer) (int, error) {
	if stdin == nil {
		stdin = strings.NewReader("")
	}
	users, err := ParseFTPUsers(stdin)
	if err != nil {
		return CodeRefused, err
	}
	// ProFTPD absent : rien à écrire (aucune connexion FTP possible de toute façon).
	if _, err := os.Stat(h.fs("/etc/proftpd")); errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	a, err := h.load()
	if err != nil {
		return 1, err
	}
	passwd, group, skipped, err := h.renderFTPUsers(a, users)
	if err != nil {
		return CodeRefused, err
	}
	if err := h.writeFile(a, &target{path: FTPUsersFile, mode: 0o600}, passwd); err != nil {
		return 1, err
	}
	if err := h.writeFile(a, &target{path: FTPGroupsFile, mode: 0o600}, group); err != nil {
		return 1, err
	}
	if out != nil {
		for _, s := range skipped {
			fmt.Fprintf(out, "ignoré %s : %s\n", s.Login, s.Reason)
		}
	}
	return 0, nil
}

// ftpKick coupe les sessions ouvertes d'un seul compte FTPS (« proftpd kick <compte>.<nom> »),
// après sa suppression ou un changement de mot de passe ou de dossier. Tous les comptes FTPS
// d'un site tournent sous l'UID du site : un arrêt par UID couperait les autres. Les sessions
// sont lues dans ftpwho (pid et nom de connexion, preuve P0) ; chaque pid doit être un processus
// proftpd sous l'UID du site avant d'être arrêté (SIGTERM). Écrit le nombre de sessions coupées.
func (h *Host) ftpKick(login string, out io.Writer) (int, error) {
	site, name, ok := strings.Cut(login, ".")
	if !ok {
		return CodeRefused, refuse("proftpd kick : « <compte>.<nom> » attendu")
	}
	if err := checkName(site); err != nil {
		return CodeRefused, err
	}
	if err := ValidFTPAccountName(name); err != nil {
		return CodeRefused, err
	}
	a, err := h.load()
	if err != nil {
		return 1, err
	}
	e, err := a.site(site)
	if err != nil {
		return CodeRefused, err
	}
	if _, err := os.Stat(h.fs("/etc/proftpd")); errors.Is(err, fs.ErrNotExist) {
		return 0, nil // ProFTPD absent : aucune session
	}
	if h.Capture == nil {
		return CodeRefused, refuse("proftpd kick : lecture des sessions indisponible")
	}
	who, code, err := h.Capture(progFtpwho, []string{"-o", "oneline"})
	if err != nil || code != 0 {
		return 1, fmt.Errorf("ftpwho : code %d %v", code, err)
	}
	n := 0
	for _, l := range strings.Split(string(who), "\n") {
		f := strings.Fields(l)
		if len(f) < 2 || f[1] != login {
			continue
		}
		pid, err := strconv.Atoi(f[0])
		if err != nil || pid <= 1 {
			continue
		}
		proc := h.fs("/proc/" + f[0])
		comm, err := os.ReadFile(proc + "/comm")
		if err != nil || strings.TrimSpace(string(comm)) != "proftpd" {
			continue // session finie entre-temps, ou pid repris par un autre programme
		}
		if uid, err := h.owner(proc); err != nil || uid != e.UID {
			continue
		}
		if err := h.kill(pid); err != nil && !errors.Is(err, unix.ESRCH) {
			return 1, fmt.Errorf("arrêt de la session %d : %w", pid, err)
		}
		n++
	}
	if out != nil {
		fmt.Fprintf(out, "%d\n", n)
	}
	return 0, nil
}

// kill arrête un processus (SIGTERM).
func (h *Host) kill(pid int) error {
	if h.Kill != nil {
		return h.Kill(pid)
	}
	return unix.Kill(pid, unix.SIGTERM)
}
