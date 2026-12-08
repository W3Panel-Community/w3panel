// Package siteusers : comptes FTP, SSH et SFTP d'un site (SitesController::*FtpUser,
// *SshUser ; Updater::createFtpUser, createSshUser, changeUserHomeDirectory,
// changeUserPassword, updateUserSShKeys, deleteUser), et réglages de ces comptes
// (Paramètres > SSH / FTP, G-130).
//
// Différences avec le PHP : le dossier d'un compte FTP doit se trouver dans le dossier du
// site (le PHP acceptait tout dossier existant du serveur) ; mot de passe par chpasswd sur
// l'entrée standard ; création annulée (userdel) si une étape suivante échoue ; base
// enregistrée après les opérations système ; clés SSH écrites sous l'identité du compte.
//
// Comptes SFTP (G-130, propres à W3Panel) : sans shell, enfermés dans /home par OpenSSH
// (internal-sftp), clés dans /etc/ssh/w3panel-keys/<compte> écrites par w3panel-root ;
// mot de passe seulement si le réglage le permet.
package siteusers

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/rootop"
	"w3panel/internal/site"
	"w3panel/internal/store"
	"w3panel/internal/system"
	"w3panel/internal/validate"
)

// MsgExists : nom déjà pris (compte système ou base du panneau).
const MsgExists = "This value already exists."

// MsgKeyRequired : compte SFTP sans clé alors que le mot de passe n'est pas permis.
const MsgKeyRequired = "At least one SSH key is required: password login is disabled for SFTP."

// MsgKeyOrPassword : compte SFTP sans clé ni mot de passe.
const MsgKeyOrPassword = "Enter at least one SSH key or a password."

// MsgOutOfRange : réglage hors de ses bornes ou non numérique (bornes affichées par la page).
const MsgOutOfRange = "This value is not in the allowed range."

// Types de compte (paramètre kind).
const (
	FTP  = "ftp"
	SSH  = "ssh"
	SFTP = "sftp"
)

// Kinds : types de compte, dans l'ordre de la page des comptes.
var Kinds = []string{SSH, SFTP, FTP}

// FTPGroup : groupe secondaire des comptes FTP (créé par l'installation, lu par ProFTPD).
const FTPGroup = "ftp-user"

// Violations : champ → messages.
type Violations map[string][]string

// add ajoute des messages de validation au champ.
func (v Violations) add(f string, msgs ...string) {
	if len(msgs) > 0 {
		v[f] = append(v[f], msgs...)
	}
}

// Service regroupe les dépendances.
type Service struct {
	DB  *store.DB
	Run system.Runner
	Now func() time.Time
	// LookupUser : compte système existant (UniqueSystemUser) ; nil : os/user.
	LookupUser func(name string) bool
	// FSRoot : racine des fichiers lus pour l'état du FTPS (vide en service ; essais).
	FSRoot string
	// PasswdFile : fichier des comptes lu pour le masque des comptes de sites (vide :
	// /etc/passwd, sous FSRoot).
	PasswdFile string
}

// now renvoie l'heure courante (horloge du test si fournie).
func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Account : compte FTP, SSH ou SFTP enregistré.
type Account struct {
	ID            int64
	SiteID        int64
	UserName      string
	HomeDirectory string // FTP
	SSHKeys       string // SSH et SFTP
	PasswordSet   bool   // SFTP : un mot de passe a été posé
}

// accountTable renvoie la table des comptes du type donné.
func accountTable(kind string) string {
	switch kind {
	case FTP:
		return "ftp_user"
	case SFTP:
		return "w3panel_sftp_user"
	}
	return "ssh_user"
}

// ErrNotFound : compte absent ou d'un autre site.
var ErrNotFound = errors.New("compte inconnu pour ce site")

// Get : compte du site (findOneByUserName + contrôle d'appartenance).
func (s *Service) Get(ctx context.Context, kind string, st *site.Site, name string) (*Account, error) {
	a := &Account{UserName: name}
	var extra sql.NullString
	var err error
	switch kind {
	case FTP:
		err = s.DB.QueryRowContext(ctx, `SELECT id, site_id, home_directory FROM ftp_user WHERE user_name = ?`, name).Scan(&a.ID, &a.SiteID, &extra)
	case SFTP:
		err = s.DB.QueryRowContext(ctx, `SELECT id, site_id, ssh_keys, password_set FROM w3panel_sftp_user WHERE user_name = ?`, name).Scan(&a.ID, &a.SiteID, &extra, &a.PasswordSet)
	default:
		err = s.DB.QueryRowContext(ctx, `SELECT id, site_id, ssh_keys FROM ssh_user WHERE user_name = ?`, name).Scan(&a.ID, &a.SiteID, &extra)
	}
	if errors.Is(err, sql.ErrNoRows) || (err == nil && a.SiteID != st.ID) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if kind == FTP {
		a.HomeDirectory = extra.String
	} else {
		a.SSHKeys = extra.String
	}
	return a, nil
}

// Listed : compte d'un site avec son type et sa date de création (API REST : un nom de compte
// est unique sur le serveur, tous types confondus, et désigne donc un seul compte).
type Listed struct {
	Kind string
	Account
	CreatedAt time.Time
}

// listedQuery : comptes des trois tables, type en tête.
const listedQuery = `SELECT 'ssh', id, site_id, user_name, '', COALESCE(ssh_keys, ''), 1, created_at || '' FROM ssh_user WHERE %[1]s
	UNION ALL SELECT 'sftp', id, site_id, user_name, '', COALESCE(ssh_keys, ''), password_set, created_at || '' FROM w3panel_sftp_user WHERE %[1]s
	UNION ALL SELECT 'ftp', id, site_id, user_name, COALESCE(home_directory, ''), '', 1, created_at || '' FROM ftp_user WHERE %[1]s
	ORDER BY 4`

// listed lit les comptes qui répondent à la condition (la même pour les trois tables).
func (s *Service) listed(ctx context.Context, where string, arg any) ([]Listed, error) {
	rows, err := s.DB.QueryContext(ctx, fmt.Sprintf(listedQuery, where), arg, arg, arg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Listed{}
	for rows.Next() {
		var l Listed
		var created string
		if err := rows.Scan(&l.Kind, &l.ID, &l.SiteID, &l.UserName, &l.HomeDirectory, &l.SSHKeys, &l.PasswordSet, &created); err != nil {
			return nil, err
		}
		l.CreatedAt, _ = store.ParseTime(created)
		out = append(out, l)
	}
	return out, rows.Err()
}

// List : comptes SSH, SFTP et FTP du site, par nom. PasswordSet vaut toujours vrai pour un
// compte SSH ou FTP (mot de passe exigé à la création).
func (s *Service) List(ctx context.Context, st *site.Site) ([]Listed, error) {
	return s.listed(ctx, `site_id = ?`, st.ID)
}

// Find : compte du site par son nom, quel que soit son type ; ErrNotFound s'il n'existe pas ou
// appartient à un autre site.
func (s *Service) Find(ctx context.Context, st *site.Site, name string) (*Listed, error) {
	list, err := s.listed(ctx, `user_name = ?`, name)
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].SiteID == st.ID {
			return &list[i], nil
		}
	}
	return nil, ErrNotFound
}

// --- Réglages (Paramètres > SSH / FTP) ----------------------------------------------------

// Clés de la table config et bornes des réglages (G-130). Le réglage global du mot de passe
// SFTP (« sftp_password_auth ») n'est plus lu depuis G-244 : le mot de passe SSH/SFTP se règle
// par site (Access.Password) ; la migration 27 en a repris la valeur pour chaque site. La
// longueur minimale des noms (« site_users_min_name_length ») n'est plus lue depuis G-272 :
// aucun compte n'est plus nommé par l'administrateur (G-240, LP-AUDIT-160).
const (
	ConfigMinPasswordLength = "site_users_min_password_length"

	MinPasswordLengthLow  = 12
	MinPasswordLengthHigh = 32
	// MaxNameLength, MaxPasswordLength : longueurs maximales, fixes. Mot de passe : 72 octets,
	// tout ce que bcrypt lit (API N-02) ; au-delà, le hachage était refusé après le changement du
	// mot de passe Linux.
	MaxNameLength     = 32
	MaxPasswordLength = 72
)

// Settings : réglages des comptes des sites. La longueur vaut pour les mots de passe SSH/SFTP
// et FTPS, à chaque changement.
type Settings struct {
	MinPasswordLength int
}

// DefaultSettings : réglages d'une installation neuve ou d'une mise à jour (bornes basses).
func DefaultSettings() Settings {
	return Settings{MinPasswordLength: MinPasswordLengthLow}
}

// Settings lit les réglages ; une valeur absente ou hors bornes vaut celle par défaut.
func (s *Service) Settings(ctx context.Context) (Settings, error) {
	st := DefaultSettings()
	rows, err := s.DB.QueryContext(ctx, `SELECT "key", value FROM config WHERE "key" = ?`, ConfigMinPasswordLength)
	if err != nil {
		return st, err
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return DefaultSettings(), err
		}
		n, cerr := strconv.Atoi(strings.TrimSpace(v))
		if k == ConfigMinPasswordLength && cerr == nil && n >= MinPasswordLengthLow && n <= MinPasswordLengthHigh {
			st.MinPasswordLength = n
		}
	}
	return st, rows.Err()
}

// ParseSettings lit les réglages envoyés par le formulaire : la longueur doit être un nombre
// dans ses bornes (une valeur non numérique est refusée, pas prise pour 0 ; L247).
func ParseSettings(minPassword string) (Settings, Violations) {
	v := Violations{}
	var st Settings
	parse := func(field, raw string, low, high int) int {
		n, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || n < low || n > high {
			v.add(field, MsgOutOfRange)
			return 0
		}
		return n
	}
	st.MinPasswordLength = parse("minPasswordLength", minPassword, MinPasswordLengthLow, MinPasswordLengthHigh)
	return st, v
}

// KeylessAccounts : comptes d'un site qui ne se connectent en SSH ou SFTP que par mot de passe :
// son compte (connexion ouverte, mot de passe posé, aucune clé) et ses comptes SFTP d'avant sans
// clé. Retirer le mot de passe du site leur fait perdre la connexion : le panneau les nomme, sans
// refuser (demande de l'utilisateur du 25 nov. 2026).
func (s *Service) KeylessAccounts(ctx context.Context, siteID int64) ([]string, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT user_name FROM w3panel_sftp_user WHERE site_id = ? AND (ssh_keys IS NULL OR TRIM(ssh_keys) = '')
		UNION SELECT s.user FROM w3panel_site_login l JOIN site s ON s.id = l.site_id WHERE s.id = ? AND l.password_set = 1 AND TRIM(l.ssh_keys) = ''
		ORDER BY 1`, siteID, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// SaveSettings enregistre des réglages déjà contrôlés (ParseSettings).
func (s *Service) SaveSettings(ctx context.Context, in Settings) error {
	return s.DB.InTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO config ("key", value) VALUES (?, ?) ON CONFLICT("key") DO UPDATE SET value = excluded.value`, ConfigMinPasswordLength, strconv.Itoa(in.MinPasswordLength))
		return err
	})
}

// ApplySSHD fait poser le fichier de sshd des comptes de sites (wpanelctl sftp:config:apply,
// lancé par w3panel-setup à chaque mise à jour) : w3panel-root le pose depuis le modèle du
// paquet, le fait contrôler par sshd -t et remet l'ancien fichier s'il est refusé ; sshd n'est
// rechargé que s'il est accepté.
func (s *Service) ApplySSHD(ctx context.Context) error {
	run := s.exec(ctx)
	if err := run(system.Mkdir(rootop.SFTPKeysDir, "755", "", "", system.AsRoot)); err != nil {
		return err
	}
	if _, err := s.Run.Run(ctx, system.SSHDConfig()); err != nil {
		return err
	}
	_, err := s.Run.Run(ctx, system.SSHDReload())
	return err
}

// --- Validation ----------------------------------------------------------------------------

// ValidatePassword : NotBlank si required, longueur de min (réglée) à MaxPasswordLength ;
// caractères de contrôle refusés (une fin de ligne ajouterait une entrée à chpasswd ; le PHP
// retirait seulement les séquences littérales « \r\n » et « \n »).
func ValidatePassword(pw string, required bool, min int) []string {
	if !required && pw == "" {
		return nil
	}
	msgs := validate.Check(validate.Of(pw), validate.NotBlank, validate.MinLength(min), validate.MaxBytes(MaxPasswordLength))
	if strings.ContainsFunc(pw, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		msgs = append(msgs, validate.MsgNotValid)
	}
	return msgs
}

// NormalizeKeys : clés d'un formulaire, fins de ligne Windows ramenées à « \n », lignes vides et
// espaces de bord retirés.
func NormalizeKeys(raw string) string {
	var out []string
	for _, l := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// OutsideHtdocs : vrai si le dossier d'un compte FTP n'est pas dans /home/<site>/htdocs : le
// compte lit et modifie alors les autres fichiers du site (.bashrc, .profile, sauvegardes,
// journaux). Permis, avec un avertissement (G-084).
func OutsideHtdocs(st *site.Site, home string) bool {
	h := strings.TrimRight(home, "/") + "/"
	return !strings.HasPrefix(h, "/home/"+st.User+"/htdocs/")
}

// NormalizeHome : « dossier/ » comme le PRE_SUBMIT du PHP.
func NormalizeHome(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	return strings.TrimRight(raw, "/") + "/"
}

// ValidateHome : NotBlank et FtpUserHomeDirectory, restreint au dossier du site : chemin
// absolu sans « .. », dans /home/<utilisateur du site>/, et chemin réel (liens résolus par
// realpath sous l'identité du site) toujours dans ce dossier. Un dossier absent est créé
// sous l'identité du site, en 770 (G-084 : il fallait le créer avant, sans que l'interface le
// dise) ; un dossier existant n'est jamais modifié. Créé même si un autre champ est refusé.
func (s *Service) ValidateHome(ctx context.Context, st *site.Site, home string) ([]string, error) {
	if msgs := validate.Check(validate.Of(home), validate.NotBlank); len(msgs) > 0 {
		return msgs, nil
	}
	base := "/home/" + st.User
	clean := strings.TrimRight(home, "/")
	if !filepath.IsAbs(clean) || path.Clean(clean) != clean || (clean != base && !strings.HasPrefix(clean, base+"/")) || strings.ContainsAny(clean, "\x00\n:") {
		return []string{validate.MsgNotValid}, nil
	}
	cmd, err := system.RealPath(clean, st.User)
	if err != nil {
		return []string{validate.MsgNotValid}, nil
	}
	res, err := s.Run.Run(ctx, cmd)
	if err != nil {
		// Absent (ou illisible) : créé sous l'identité du site, qui ne peut écrire que là où il
		// en a le droit ; le chemin réel est contrôlé ensuite comme pour un dossier existant.
		if merr := s.exec(ctx)(system.Mkdir(clean, "770", "", "", st.User)); merr != nil {
			return []string{validate.MsgNotValid}, nil
		}
		if res, err = s.Run.Run(ctx, cmd); err != nil {
			return []string{validate.MsgNotValid}, nil
		}
	}
	real := strings.TrimSpace(string(res.Stdout))
	if real == "" {
		real = clean // simulation : pas de sortie
	}
	if real != base && !strings.HasPrefix(real, base+"/") {
		return []string{validate.MsgNotValid}, nil
	}
	return nil, nil
}

// Input : formulaire de création ou de modification.
type Input struct {
	UserName      string
	Password      string
	HomeDirectory string // FTP
	SSHKeys       string // SSH et SFTP
}

// exec(ctx)(system.X(...)) : lance une commande construite (ou renvoie son erreur).
func (s *Service) exec(ctx context.Context) func(system.Cmd, error) error {
	return func(c system.Cmd, err error) error {
		if err != nil {
			return err
		}
		_, err = s.Run.Run(ctx, c)
		return err
	}
}

// sftpKeysFile : fichier des clés d'un compte SFTP.
func sftpKeysFile(name string) string { return rootop.SFTPKeysDir + "/" + name }

// writeSFTPKeys : clés d'un compte SFTP, écrites par w3panel-root (fichier vide : aucune clé).
func (s *Service) writeSFTPKeys(ctx context.Context, name, keys string) error {
	content := []byte{}
	if keys != "" {
		content = []byte(keys + "\n")
	}
	return system.WriteFile(ctx, s.Run, system.File{Path: sftpKeysFile(name), Content: content, Mode: "644", As: system.AsRoot})
}

// sitePasswordAllowed : le site permet le mot de passe en SSH et SFTP (G-244) ; illisible :
// non (le plus prudent).
func (s *Service) sitePasswordAllowed(ctx context.Context, st *site.Site) bool {
	a, err := s.SiteAccess(ctx, st.ID)
	return err == nil && a.Password
}

// validateSFTP : clés et mot de passe d'un compte SFTP selon le choix de son site (mot de passe
// SSH/SFTP permis, G-244). passwordSet : le compte a déjà un mot de passe (modification).
func validateSFTP(v Violations, passwordAllowed bool, in *Input, passwordSet bool) {
	in.SSHKeys = NormalizeKeys(in.SSHKeys)
	v.add("sshKeys", SSHKeyMessages(in.SSHKeys, true)...)
	if !passwordAllowed {
		in.Password = "" // champ absent du formulaire : jamais posé
		if in.SSHKeys == "" {
			v.add("sshKeys", MsgKeyRequired)
		}
		return
	}
	if in.SSHKeys == "" && in.Password == "" && !passwordSet {
		v.add("sshKeys", MsgKeyOrPassword)
	}
}

// nullable convertit une chaîne vide en NULL SQL.
func nullable(v string) any {
	if v == "" {
		return nil
	}
	return v
}

// writeKeys : authorized_keys écrit sous l'identité du compte (mode 600) ; le PHP écrivait
// en root après un contrôle readlink.
func (s *Service) writeKeys(ctx context.Context, name, keys string) error {
	content := []byte{}
	if keys != "" {
		content = system.EchoContent(keys)
	}
	return system.WriteFile(ctx, s.Run, system.File{Path: fmt.Sprintf("/home/%s/.ssh/authorized_keys", name), Content: content, Mode: "600", As: name})
}

// Update : handleFtpUserEditForm / handleSshUserEditForm, et comptes SFTP (nom non modifiable).
func (s *Service) Update(ctx context.Context, kind string, st *site.Site, a *Account, in Input) (Violations, error) {
	settings, err := s.Settings(ctx)
	if err != nil {
		return nil, err
	}
	v := Violations{}
	switch kind {
	case FTP:
		in.HomeDirectory = NormalizeHome(in.HomeDirectory)
		msgs, err := s.ValidateHome(ctx, st, in.HomeDirectory)
		if err != nil {
			return nil, err
		}
		v.add("homeDirectory", msgs...)
	case SFTP:
		validateSFTP(v, s.sitePasswordAllowed(ctx, st), &in, a.PasswordSet)
	default:
		in.SSHKeys = strings.TrimSpace(in.SSHKeys)
		v.add("sshKeys", SSHKeyMessages(in.SSHKeys, false)...)
	}
	v.add("password", ValidatePassword(in.Password, false, settings.MinPasswordLength)...)
	if len(v) > 0 {
		return v, nil
	}
	if kind == FTP {
		if err := s.exec(ctx)(system.SetHome(a.UserName, st.User, strings.TrimRight(in.HomeDirectory, "/"))); err != nil {
			return nil, err
		}
	}
	if in.Password != "" {
		if err := s.exec(ctx)(system.ChangePassword(a.UserName, in.Password)); err != nil {
			return nil, err
		}
	}
	ts := store.FormatTime(s.now())
	switch kind {
	case FTP:
		_, err = s.DB.ExecContext(ctx, `UPDATE ftp_user SET home_directory = ?, updated_at = ? WHERE id = ?`, in.HomeDirectory, ts, a.ID)
	case SFTP:
		if err := s.writeSFTPKeys(ctx, a.UserName, in.SSHKeys); err != nil {
			return nil, err
		}
		_, err = s.DB.ExecContext(ctx, `UPDATE w3panel_sftp_user SET ssh_keys = ?, password_set = ?, updated_at = ? WHERE id = ?`,
			nullable(in.SSHKeys), a.PasswordSet || in.Password != "", ts, a.ID)
	default:
		if err := s.writeKeys(ctx, a.UserName, in.SSHKeys); err != nil {
			return nil, err
		}
		_, err = s.DB.ExecContext(ctx, `UPDATE ssh_user SET ssh_keys = ?, updated_at = ? WHERE id = ?`, nullable(in.SSHKeys), ts, a.ID)
	}
	return nil, err
}

// Delete : deleteFtpUser / deleteSshUser, et comptes SFTP (processus arrêtés, sessions FTP et
// SFTP comprises, G-084 : une session FTP ouverte survivait à la suppression ; compte SSH :
// dossier personnel supprimé ; comptes FTP et SFTP : dossier conservé, c'est celui du site ;
// compte SFTP : fichier de clés retiré).
func (s *Service) Delete(ctx context.Context, kind string, a *Account) error {
	if err := DeleteSystemAccount(ctx, s.Run, kind, a.UserName); err != nil {
		return err
	}
	_, err := s.DB.ExecContext(ctx, fmt.Sprintf(`DELETE FROM %s WHERE id = ?`, accountTable(kind)), a.ID)
	return err
}

// DeleteSystemAccount retire un compte d'un site du système (sessions coupées, compte, dossier
// d'un compte SSH, clés d'un compte SFTP) ; rejouable. Sert aussi à la suppression d'un site.
func DeleteSystemAccount(ctx context.Context, run system.Runner, kind, name string) error {
	exec := func(c system.Cmd, err error) error {
		if err != nil {
			return err
		}
		_, err = run.Run(ctx, c)
		return err
	}
	if err := exec(system.KillUserProcesses(name)); err != nil {
		return err
	}
	// Compte SSH : sa crontab est retirée avant lui (G-202, AG-24 ; userdel la laissait dans
	// /var/spool/cron/crontabs, reprise par un compte recréé sous le même nom).
	if kind == SSH {
		if err := exec(system.RemoveCrontab(name)); err != nil {
			return err
		}
	}
	if err := exec(system.UserDel(name, kind == SSH)); err != nil {
		return err
	}
	if kind == SFTP {
		return exec(system.Remove(sftpKeysFile(name), false, system.AsRoot))
	}
	return nil
}

// ApplyFTPS fait écrire la configuration TLS de ProFTPD selon les accès des sites (wpanelctl
// ftps:config:apply, lancé par w3panel-setup à chaque mise à jour) : FTPS exigé pour tous si
// aucun site n'est en FTP en clair, sinon mode mixte (G-188) ; sans module TLS, rien (false).
// w3panel-root ne réécrit rien si tout est déjà à jour.
func (s *Service) ApplyFTPS(ctx context.Context) (bool, error) {
	if !ReadFTPSState(s.FSRoot).Module {
		return false, nil
	}
	strict, err := s.ftpsStrict(ctx)
	if err != nil {
		return false, err
	}
	_, err = s.Run.Run(ctx, system.ProftpdTLS(strict))
	return err == nil, err
}

// FTPSState : état du FTPS lu sur la machine (fichiers lisibles de tous) : module TLS de
// ProFTPD installé, configuration écrite par w3panel-root, FTPS exigé.
type FTPSState struct {
	// Mixed : FTPS exigé sur le port 21, FTP en clair accepté en plus sur rootop.FTPPlainPort pour
	// les comptes des sites réglés ainsi (G-201).
	Module, Configured, Required, Mixed bool
}

// ftpsRequiredRe : réglage général dans la configuration TLS de ProFTPD (le premier).
var ftpsRequiredRe = regexp.MustCompile(`(?m)^\s*TLSRequired\s+(on|off)\s*$`)

// ReadFTPSState lit l'état du FTPS (root : racine des fichiers, vide en service).
func ReadFTPSState(root string) FTPSState {
	var st FTPSState
	if _, err := os.Stat(root + rootop.FTPSModule); err == nil {
		st.Module = true
	}
	if b, err := os.ReadFile(root + rootop.FTPSConfigFile); err == nil {
		st.Configured = true
		m := ftpsRequiredRe.FindSubmatch(b)
		plainServer := bytes.Contains(b, []byte("\n  Port "+rootop.FTPPlainPort+"\n"))
		// Ancienne forme (avant G-201) : « TLSRequired off » et bloc <IfGroup> ; réécrite par la
		// mise à jour (« wpanelctl ftps:config:apply »).
		legacyMixed := m != nil && string(m[1]) == "off" && bytes.Contains(b, []byte("<IfGroup !"+rootop.FTPPlainGroup+">"))
		st.Required = m != nil && string(m[1]) == "on" && !plainServer
		st.Mixed = plainServer || legacyMixed
	}
	return st
}
