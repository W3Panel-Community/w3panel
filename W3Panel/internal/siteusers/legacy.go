package siteusers

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"w3panel/internal/rootop"
	"w3panel/internal/site"
	"w3panel/internal/sitelock"
	"w3panel/internal/system"
)

// Passage d'un site au compte unique (G-242, docs/todo_compte-unique-par-site.md, lot 3). Les
// comptes SSH, SFTP et FTP créés avant G-240 sont retirés, site par site, à la demande de
// l'administrateur (wpanelctl site:single-account:convert) et jamais par une mise à jour :
//
//   - leurs clés publiques sont reprises sur le compte du site (celles qu'il accepte : sans
//     option, de type accepté) ; leurs mots de passe ne le sont pas ;
//   - le dossier personnel d'un compte SSH et sa crontab sont gardés dans
//     /home/<site>/w3panel-legacy/<compte>/ (hors de la racine web), jamais installés : une
//     tâche qui tournait sous un autre compte n'est pas relancée sous celui du site sans que
//     l'administrateur l'ait relue ;
//   - leurs sessions et processus sont arrêtés, les comptes supprimés ; les fichiers du site
//     qu'ils possédaient sont rendus au compte du site ;
//   - l'accès FTP du site est gardé : depuis G-244 le site se connecte en FTPS par le nom
//     <compte>.ftp, avec un mot de passe FTPS à lui donner (ceux des comptes FTP ne sont pas
//     repris) ;
//   - le compte du site reçoit le masque de création 027 (pam_umask et .bashrc), et
//     wp-config.php, s'il est à la racine web, passe en 600.
//
// Chaque étape se refait sans dommage : une conversion interrompue se reprend en relançant la
// commande. Les droits de nginx (ACL, modes 640 et 750 d'un site sans compte) sont l'affaire de
// webaccess, appelé ensuite par la commande.

// LegacyDir : dossier, dans celui du site, où sont gardés les dossiers personnels et les
// crontabs des comptes SSH retirés.
const LegacyDir = "w3panel-legacy"

// ConvertTimeout : durée maximale d'une copie de dossier personnel ou du changement de
// propriétaire du dossier du site (un site volumineux).
const ConvertTimeout = 30 * time.Minute

// LegacyAccount : un compte d'avant G-240 dans l'inventaire d'un site.
type LegacyAccount struct {
	Kind, UserName string
	Account        Account `json:"-"`
	// Keys : clés reprises sur le compte du site ; Rejected : clés refusées par ses règles
	// (option devant la clé, type refusé) ; elles restent dans la copie du dossier SSH.
	Keys, Rejected int
	// PasswordOnly : aucune clé reprise ; la personne devra donner une clé pour le compte du
	// site (ou un mot de passe, si le serveur le permet).
	PasswordOnly bool
	// CrontabLines : lignes actives de la crontab d'un compte SSH (-1 : illisible).
	CrontabLines int
}

// LegacyPlan : ce que la conversion d'un site fait (ou a fait).
type LegacyPlan struct {
	Domain, User string
	Accounts     []LegacyAccount
	// NewKeys : clés ajoutées à celles du compte du site (sans doublon) : celles des anciens
	// comptes SSH, qui avaient déjà un shell, et celles des anciens comptes SFTP si
	// l'administrateur l'a confirmé (SFTPKeysKept).
	NewKeys []string
	// SFTPKeys : clés des anciens comptes SFTP enfermés, pas encore dans NewKeys (G-263,
	// LP-AUDIT-155) : reprises, elles ouvriraient le compte du site entier, avec un shell s'il
	// en a un, à une personne qui n'avait qu'un SFTP enfermé. Reprises seulement sur
	// confirmation (ConvertOptions.KeepSFTPKeys).
	SFTPKeys []string
	// SFTPKeysKept : la conversion a repris SFTPKeys (confirmation donnée).
	SFTPKeysKept bool
	// OpensLogin : le site n'avait pas de connexion ouverte et en reçoit une (clés reprises).
	OpensLogin bool
	// FTPOpen : le FTP est ouvert pour le site ; il s'y connecte par <compte>.ftp (G-244), avec un
	// mot de passe FTPS.
	FTPOpen bool
	// FTPPasswordSet : le site a déjà un mot de passe FTPS (G-244).
	FTPPasswordSet bool
	// ForeignFiles : entrées du dossier du site qui n'appartiennent pas au compte du site
	// (-1 : non compté).
	ForeignFiles int
	// UmaskSet : le compte du site a déjà le masque 027 (pam_umask).
	UmaskSet bool
}

// HasLegacy : le site a encore des comptes d'avant G-240.
func (p LegacyPlan) HasLegacy() bool { return len(p.Accounts) > 0 }

// keyBlob : partie « type + clé » d'une ligne de clé publique (vide si illisible), pour
// reconnaître une clé déjà présente quel que soit son commentaire.
func keyBlob(line string) string {
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return ""
	}
	return string(key.Marshal())
}

// splitKeys : clés d'un compte acceptées par les règles du compte d'un site, et nombre de
// lignes refusées.
func splitKeys(stored string) (accepted []string, rejected int) {
	for _, l := range strings.Split(NormalizeKeys(stored), "\n") {
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if len(SSHKeyMessages(l, true)) > 0 {
			rejected++
			continue
		}
		accepted = append(accepted, l)
	}
	return accepted, rejected
}

// gecos lit le champ de commentaire d'un compte dans /etc/passwd (vide s'il est absent).
func (s *Service) gecos(name string) string {
	path := s.PasswdFile
	if path == "" {
		path = "/etc/passwd"
	}
	raw, err := os.ReadFile(s.FSRoot + path)
	if err != nil {
		return ""
	}
	for _, l := range bytes.Split(raw, []byte("\n")) {
		f := strings.Split(string(l), ":")
		if len(f) >= 5 && f[0] == name {
			return f[4]
		}
	}
	return ""
}

// crontabScript : nombre de lignes actives de la crontab du compte qui le lance (0 sans
// crontab).
const crontabScript = `crontab -l 2>/dev/null | grep -cvE '^[[:space:]]*(#|$)' || true`

// foreignScript : nombre d'entrées du dossier du site (argument) qui n'appartiennent pas au
// compte qui le lance ; les dossiers illisibles sont passés.
const foreignScript = `cd / && find -P "$1" -xdev ! -user "$(id -un)" 2>/dev/null | wc -l`

// LegacyInventory décrit ce que la conversion du site fera, sans rien changer.
func (s *Service) LegacyInventory(ctx context.Context, st *site.Site) (LegacyPlan, error) {
	plan := LegacyPlan{Domain: st.DomainName, User: st.User, ForeignFiles: -1, UmaskSet: s.gecos(st.User) == rootop.SiteGECOS}
	list, err := s.List(ctx, st)
	if err != nil {
		return plan, err
	}
	login, err := s.SiteLogin(ctx, st.ID)
	if err != nil {
		return plan, err
	}
	seen := map[string]bool{}
	for _, l := range strings.Split(login.SSHKeys, "\n") {
		if b := keyBlob(l); b != "" {
			seen[b] = true
		}
	}
	// Clés des comptes SSH d'abord (déjà un shell) : une clé présente aussi sur un compte SFTP
	// est reprise comme clé SSH.
	for _, a := range list {
		if a.Kind != SSH {
			continue
		}
		accepted, _ := splitKeys(a.SSHKeys)
		for _, k := range accepted {
			if b := keyBlob(k); b != "" && !seen[b] {
				seen[b] = true
				plan.NewKeys = append(plan.NewKeys, k)
			}
		}
	}
	for _, a := range list {
		la := LegacyAccount{Kind: a.Kind, UserName: a.UserName, Account: a.Account}
		accepted, rejected := splitKeys(a.SSHKeys)
		la.Keys, la.Rejected = len(accepted), rejected
		la.PasswordOnly = len(accepted) == 0
		if a.Kind != SSH {
			for _, k := range accepted {
				if b := keyBlob(k); b != "" && !seen[b] {
					seen[b] = true
					plan.SFTPKeys = append(plan.SFTPKeys, k)
				}
			}
		}
		if a.Kind == SSH {
			la.CrontabLines = -1
			res, err := s.Run.Run(ctx, system.Cmd{Name: "crontab de " + a.UserName, Program: system.ProgBash, Args: []string{"-c", crontabScript}, As: a.UserName, Timeout: system.DefaultTimeout})
			if err == nil {
				if n, err := strconv.Atoi(strings.TrimSpace(string(res.Stdout))); err == nil {
					la.CrontabLines = n
				}
			}
		}
		plan.Accounts = append(plan.Accounts, la)
	}
	plan.OpensLogin = !login.Enabled && len(plan.NewKeys) > 0
	access, err := s.SiteAccess(ctx, st.ID)
	if err != nil {
		return plan, err
	}
	plan.FTPOpen = access.FTP != FTPModeOff
	plan.FTPPasswordSet = login.FTPPasswordSet
	res, err := s.Run.Run(ctx, system.Cmd{Name: "fichiers d'autres comptes", Program: system.ProgBash, Args: []string{"-c", foreignScript, "w3panel-legacy", "/home/" + st.User},
		As: st.User, Timeout: ConvertTimeout})
	if err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(string(res.Stdout))); err == nil {
			plan.ForeignFiles = n
		}
	}
	return plan, nil
}

// prepareScript : dossier des copies, créé par le compte du site, ouvert en écriture à son
// groupe (groupe principal des comptes SSH du site, qui y copient leur dossier) ; aucune ACL
// héritée ne vient restreindre ce groupe.
const prepareScript = `set -euo pipefail
d=$1
mkdir -p -- "$d"
setfacl -b -- "$d" 2>/dev/null || true
chmod 770 -- "$d"`

// copyScript : lancé par le compte SSH retiré (sessions arrêtées, compte bloqué) : copie de
// son dossier personnel, liens symboliques gardés tels quels, et de sa crontab. Ses propres
// fichiers en 600 compris : lui seul peut les lire. Jamais ses clés privées (G-263,
// LP-AUDIT-155) : la copie appartient ensuite au compte du site ; .ssh/id_* et le trousseau de
// GnuPG restent hors de la copie.
const copyScript = `set -euo pipefail
cd /
src=$1 dst=$2
[ -d "$src" ] || exit 0
mkdir -p -- "$dst/home"
tar -C "$src" --exclude='./.ssh/id_*' --exclude='./.gnupg' -cf - . | tar -C "$dst/home" -xpf -
if crontab -l > "$dst/crontab" 2>/dev/null; then :; else rm -f -- "$dst/crontab"; fi`

// fixScript : lancé par le compte du site : masque 027 dans .bashrc (le squelette d'avant
// G-241 posait 007), wp-config.php en 600 s'il est à la racine web (lu par PHP, qui tourne
// sous le compte du site ; jamais par nginx).
const fixScript = `set -euo pipefail
cd -- "$1"
if [ -f .bashrc ] && [ ! -L .bashrc ] && grep -qx 'umask 007' .bashrc; then sed -i 's/^umask 007$/umask 027/' .bashrc; fi
wp=$2
if [ -f "$wp" ] && [ ! -L "$wp" ]; then chmod 600 -- "$wp"; fi`

// ConvertOptions : choix de l'administrateur pour la conversion d'un site.
type ConvertOptions struct {
	// KeepSFTPKeys : reprendre aussi les clés des anciens comptes SFTP enfermés (G-263).
	KeepSFTPKeys bool
}

// ConvertSingleAccount passe le site au compte unique (voir l'en-tête du fichier) et rend ce
// qui a été fait. À appeler après LegacyInventory montré à l'administrateur.
func (s *Service) ConvertSingleAccount(ctx context.Context, st *site.Site, opts ConvertOptions) (LegacyPlan, error) {
	// Verrou du site (G-258, LP-AUDIT-152) : jamais pendant une suppression ou une restauration
	// du site ; repris sans attente si ctx le porte déjà (conversion lancée par le panneau).
	ctx, unlock, err := sitelock.LockCtx(ctx, st.User, sitelock.Wait)
	if err != nil {
		return LegacyPlan{Domain: st.DomainName, User: st.User}, err
	}
	defer unlock()
	plan, err := s.LegacyInventory(ctx, st)
	if err != nil {
		return plan, err
	}
	if opts.KeepSFTPKeys && len(plan.SFTPKeys) > 0 {
		plan.NewKeys = append(plan.NewKeys, plan.SFTPKeys...)
		plan.SFTPKeysKept = true
		if login, err := s.SiteLogin(ctx, st.ID); err == nil && !login.Enabled {
			plan.OpensLogin = true
		}
	}
	run := s.exec(ctx)
	home := "/home/" + st.User
	// 1. Comptes bloqués et arrêtés : plus rien ne change dans leurs fichiers pendant la copie.
	for _, a := range plan.Accounts {
		if err := run(system.AccountLock(a.UserName, true), nil); err != nil {
			return plan, err
		}
		if err := run(system.KillUserProcesses(a.UserName)); err != nil {
			return plan, err
		}
	}
	// 2. Dossiers personnels et crontabs des comptes SSH gardés dans le dossier du site.
	prepared := false
	for _, a := range plan.Accounts {
		if a.Kind != SSH {
			continue
		}
		if !prepared {
			if err := run(system.Cmd{Name: "dossier des comptes retirés", Program: system.ProgBash, Args: []string{"-c", prepareScript, "w3panel-legacy", home + "/" + LegacyDir},
				As: st.User, Timeout: system.DefaultTimeout}, nil); err != nil {
				return plan, err
			}
			prepared = true
		}
		if err := run(system.Cmd{Name: "copie du dossier de " + a.UserName, Program: system.ProgBash,
			Args: []string{"-c", copyScript, "w3panel-legacy", "/home/" + a.UserName, home + "/" + LegacyDir + "/" + a.UserName}, As: a.UserName, Timeout: ConvertTimeout}, nil); err != nil {
			return plan, fmt.Errorf("copie du dossier de %s (rien n'est supprimé) : %w", a.UserName, err)
		}
	}
	// 3. Clés reprises sur le compte du site (connexion ouverte d'après les accès du site).
	if len(plan.NewKeys) > 0 {
		login, err := s.SiteLogin(ctx, st.ID)
		if err != nil {
			return plan, err
		}
		keys := NormalizeKeys(login.SSHKeys + "\n" + strings.Join(plan.NewKeys, "\n"))
		v, err := s.SaveSiteLogin(ctx, st, LoginInput{SSHKeys: keys})
		if err != nil {
			return plan, err
		}
		if len(v) > 0 {
			return plan, fmt.Errorf("clés du compte du site refusées : %v", v)
		}
	}
	// 4. Comptes supprimés (sessions, crontab, compte, dossier SSH, clés SFTP, ligne en base).
	for _, a := range plan.Accounts {
		acc := a.Account
		if err := s.Delete(ctx, a.Kind, &acc); err != nil {
			return plan, err
		}
	}
	// 5. Accès FTP du site gardé : le compte du site le reprend (G-243). Sa connexion a été
	// réglée à l'étape 3 (clés reprises) ; sinon, comptes FTP seulement, elle s'ouvre à
	// l'enregistrement d'une clé ou d'un mot de passe dans la page du site.
	// 6. Fichiers du site rendus au compte du site (ceux des comptes retirés, copies comprises),
	// sans suivre de lien (w3panel-chown-tree).
	if plan.HasLegacy() || plan.ForeignFiles != 0 {
		c, err := system.ChownTree(st.User, st.User, st.User, ".")
		if err != nil {
			return plan, err
		}
		c.Timeout = ConvertTimeout
		if err := run(c, nil); err != nil {
			return plan, err
		}
	}
	// 7. Masque 027 du compte du site, wp-config.php en 600.
	if !plan.UmaskSet {
		if err := run(system.AccountSiteUmask(st.User)); err != nil {
			return plan, err
		}
	}
	wp := "htdocs/" + strings.Trim(st.RootDirectory, "/") + "/wp-config.php"
	return plan, run(system.Cmd{Name: "masque et wp-config.php", Program: system.ProgBash, Args: []string{"-c", fixScript, "w3panel-legacy", home, wp},
		As: st.User, Timeout: system.DefaultTimeout}, nil)
}

// LegacyStatus : un site et ce qu'il garde de l'avant compte unique (status de la commande).
type LegacyStatus struct {
	Domain, User   string
	SSH, SFTP, FTP int
	LoginOpened    bool
	UmaskSet       bool
}

// LegacyStatuses : tous les sites, par domaine, avec leurs comptes d'avant G-240.
func (s *Service) LegacyStatuses(ctx context.Context) ([]LegacyStatus, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT s.domain_name, s.user,
		(SELECT COUNT(*) FROM ssh_user u WHERE u.site_id = s.id), (SELECT COUNT(*) FROM w3panel_sftp_user u WHERE u.site_id = s.id),
		(SELECT COUNT(*) FROM ftp_user u WHERE u.site_id = s.id), EXISTS (SELECT 1 FROM w3panel_site_login l WHERE l.site_id = s.id)
		FROM site s ORDER BY s.domain_name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LegacyStatus
	for rows.Next() {
		var r LegacyStatus
		if err := rows.Scan(&r.Domain, &r.User, &r.SSH, &r.SFTP, &r.FTP, &r.LoginOpened); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		out[i].UmaskSet = s.gecos(out[i].User) == rootop.SiteGECOS
	}
	return out, nil
}
