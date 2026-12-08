package siteusers

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"w3panel/internal/rootop"
	"w3panel/internal/site"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

// Comptes FTPS en plus du compte principal (G-247, plan des comptes FTPS multiples, lot 2, réalisé : G-246 à G-249).
// Demande de l'utilisateur du 25 nov. 2026 : plusieurs comptes FTPS pour un même site, chacun
// enfermé dans un dossier enfant. Aucun compte Linux : chaque compte est une ligne du fichier
// d'utilisateurs de ProFTPD (w3panel-root, G-246), sous l'UID du site. Décisions : nom
// <compte>.<nom> ; dossier dans la racine web du site, existant ; compte principal <compte>.ftp
// gardé sur tout le dossier du compte, impossible à supprimer ; pas de lecture seule ; 20 comptes
// par site, principal compris ; mots de passe tous différents (entre eux et du SSH/SFTP).
//
// Le compte principal reste dans w3panel_site_login (G-244) ; la table w3panel_ftp_account
// ne tient que les autres. FTP fermé au site : ses comptes restent en base mais ne sont pas
// écrits dans le fichier de ProFTPD (refusés) ; ils reviennent à la réouverture.

// MaxFTPAccounts : comptes FTPS d'un site, principal compris (décision 6 : « ok 20 »).
const MaxFTPAccounts = rootop.MaxFTPAccountsPerSite

// Messages de validation des comptes FTPS.
const (
	MsgFTPAccountName     = "The name must be 2 to 16 characters long: lowercase letters, digits and hyphens, not starting with a hyphen."
	MsgFTPAccountReserved = "This name is reserved for the main FTPS account of the site."
	MsgFTPAccountTaken    = "This site already has an FTPS account with this name."
	MsgFTPAccountLimit    = "This site already has 20 FTPS accounts, the maximum."
	MsgFTPAccountUnknown  = "This FTPS account does not exist."
	MsgFTPAccountMain     = "The main FTPS account of the site cannot be deleted and always uses the folder of the site user."
	MsgFTPDirectory       = "Choose a folder inside the web root of the site (%dir%)."
	MsgFTPDirectoryChars  = "Folder names may only contain letters, digits, dots, hyphens and underscores, and cannot start with a dot."
	MsgFTPDirMissing      = "This folder does not exist."
	MsgFTPDirSymlink      = "This folder is a symbolic link, or is reached through one: choose a real folder."
	MsgFTPDirNotDir       = "This path is not a folder."
	MsgFTPDirOwner        = "This folder does not belong to the site user."
	MsgFTPPasswordReused  = "This password is already used by another account of this site: choose a different one."
)

// FTPAccount : un compte FTPS d'un site, principal compris.
type FTPAccount struct {
	// Name : nom après « <compte>. » (rootop.FTPMainName pour le compte principal).
	Name string
	// Login : nom de connexion complet (<compte>.<nom>).
	Login string
	// Directory : dossier, relatif au dossier du compte du site (rootop.FTPMainDir pour le
	// compte principal).
	Directory string
	// Main : compte principal <compte>.ftp.
	Main bool
	// Unavailable : raison du refus du dossier par w3panel-root à la dernière écriture
	// (message traduisible) ; vide : compte écrit.
	Unavailable string
	CreatedAt   time.Time
}

// FTPAccountInput : ce qu'on fournit pour un compte FTPS.
type FTPAccountInput struct {
	Name, Directory, Password string
}

// FTPWebDir : zone permise aux comptes FTPS d'un site, relative au dossier du compte :
// htdocs/<dossier du site> (premier élément du dossier racine du site, sinon son domaine).
func FTPWebDir(st *site.Site) string {
	dir, _, _ := strings.Cut(strings.Trim(st.RootDirectory, "/"), "/")
	if dir == "" || dir == "." || dir == ".." {
		dir = st.DomainName
	}
	return rootop.FTPDirPrefix + dir
}

// NormalizeFTPDirectory met en forme un dossier saisi : relatif au dossier du compte, sans
// barre finale. « /home/<compte>/… » et un chemin relatif à la racine web sont acceptés ; vide :
// la racine web du site.
func NormalizeFTPDirectory(st *site.Site, dir string) string {
	dir = strings.TrimSpace(dir)
	if rest, ok := strings.CutPrefix(dir, "/home/"+st.User+"/"); ok {
		return strings.Trim(rest, "/") // chemin complet : gardé tel quel, contrôlé ensuite
	}
	if strings.HasPrefix(dir, "/") {
		return dir // autre chemin absolu : refusé par validFTPDirectory
	}
	dir = strings.Trim(dir, "/")
	switch {
	case dir == "":
		return FTPWebDir(st)
	case strings.HasPrefix(dir, rootop.FTPDirPrefix):
		return dir
	}
	return FTPWebDir(st) + "/" + dir // relatif à la racine web
}

// validFTPDirectory contrôle un dossier mis en forme : dans la zone du site, éléments permis.
// Rend le message, vide si le dossier convient.
func validFTPDirectory(st *site.Site, dir string) string {
	web := FTPWebDir(st)
	if dir != web && !strings.HasPrefix(dir, web+"/") || path.Clean(dir) != dir {
		return strings.ReplaceAll(MsgFTPDirectory, "%dir%", web)
	}
	if rootop.ValidFTPDir(dir) != nil {
		return MsgFTPDirectoryChars
	}
	return ""
}

// unavailableMessage traduit la raison donnée par w3panel-root en message du panneau.
func unavailableMessage(reason string) string {
	switch {
	case reason == "":
		return ""
	case strings.Contains(reason, "introuvable"):
		return MsgFTPDirMissing
	case strings.Contains(reason, "lien"):
		return MsgFTPDirSymlink
	case strings.Contains(reason, "pas un dossier"):
		return MsgFTPDirNotDir
	case strings.Contains(reason, "appartient"):
		return MsgFTPDirOwner
	}
	return MsgFTPDirMissing
}

// FTPAccounts liste les comptes FTPS d'un site : le compte principal d'abord s'il a un mot de
// passe (demande de l'utilisateur : voir d'un coup d'œil si un compte a été créé), puis les
// autres par nom.
func (s *Service) FTPAccounts(ctx context.Context, st *site.Site) ([]FTPAccount, error) {
	var out []FTPAccount
	var hash, updated string
	err := s.DB.QueryRowContext(ctx, `SELECT ftp_password_hash, updated_at FROM w3panel_site_login WHERE site_id = ?`, st.ID).Scan(&hash, &updated)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if hash != "" {
		at := dbTime(updated)
		out = append(out, FTPAccount{Name: rootop.FTPMainName, Login: FTPUserName(st.User), Directory: rootop.FTPMainDir, Main: true, CreatedAt: at})
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT name, directory, unavailable, created_at FROM w3panel_ftp_account WHERE site_id = ? ORDER BY name`, st.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var a FTPAccount
		var created string
		if err := rows.Scan(&a.Name, &a.Directory, &a.Unavailable, &created); err != nil {
			return nil, err
		}
		a.Login = st.User + "." + a.Name
		a.Unavailable = unavailableMessage(a.Unavailable)
		a.CreatedAt = dbTime(created)
		out = append(out, a)
	}
	return out, rows.Err()
}

// dbTime lit une date de la base, au format de la base ou en RFC 3339 (le pilote rend ainsi les
// colonnes DATETIME) ; heure zéro si elle est illisible.
func dbTime(s string) time.Time {
	if t, err := store.ParseTime(s); err == nil {
		return t
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC()
	}
	return time.Time{}
}

// FTPAccountCounts : nombre de comptes FTPS de chaque site (principal compris s'il a un mot de
// passe), pour le tableau « Accès des sites » de Paramètres > SSH / FTP.
func (s *Service) FTPAccountCounts(ctx context.Context) (map[int64]int, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT site_id, COUNT(*) FROM (
		SELECT site_id FROM w3panel_site_login WHERE ftp_password_hash <> ''
		UNION ALL SELECT site_id FROM w3panel_ftp_account) GROUP BY site_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int{}
	for rows.Next() {
		var id int64
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		out[id] = n
	}
	return out, rows.Err()
}

// siteHashes : hachages des mots de passe du site (SSH/SFTP, FTPS principal, autres comptes
// FTPS), sauf celui du compte FTPS except (vide : tous). Un nouveau mot de passe ne doit
// correspondre à aucun (décision 7 : mots de passe différents entre eux).
func (s *Service) siteHashes(ctx context.Context, siteID int64, except string) ([]string, error) {
	var out []string
	var sshHash, ftpHash string
	err := s.DB.QueryRowContext(ctx, `SELECT ssh_password_hash, ftp_password_hash FROM w3panel_site_login WHERE site_id = ?`, siteID).Scan(&sshHash, &ftpHash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	out = append(out, sshHash)
	if except != rootop.FTPMainName {
		out = append(out, ftpHash)
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT password_hash FROM w3panel_ftp_account WHERE site_id = ? AND name <> ?`, siteID, except)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// reused : le mot de passe correspond à l'un des hachages.
func reused(hashes []string, password string) bool {
	for _, h := range hashes {
		if matches(h, password) {
			return true
		}
	}
	return false
}

// checkFTPPassword contrôle le mot de passe d'un compte FTPS (longueur réglée, différent des
// autres mots de passe du site). Rend les messages.
func (s *Service) checkFTPPassword(ctx context.Context, st *site.Site, name, password string) ([]string, error) {
	settings, err := s.Settings(ctx)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(password) == "" {
		return []string{MsgFTPPasswordRequired}, nil
	}
	if msgs := ValidatePassword(password, false, settings.MinPasswordLength); len(msgs) > 0 {
		return msgs, nil
	}
	// Limite des changements de mot de passe du site (LP-AUDIT-146), avant les comparaisons.
	if !s.allowPasswordChange(st.User) {
		return []string{MsgPasswordRateLimited}, nil
	}
	hashes, err := s.siteHashes(ctx, st.ID, name)
	if err != nil {
		return nil, err
	}
	if reused(hashes, password) {
		return []string{MsgFTPPasswordReused}, nil
	}
	return nil, nil
}

// ftpOpen : le FTP est ouvert au site et sa connexion l'est aussi (sinon ses comptes FTPS ne
// sont pas écrits : on n'en crée pas).
func (s *Service) ftpOpen(ctx context.Context, st *site.Site) (bool, error) {
	a, err := s.SiteAccess(ctx, st.ID)
	if err != nil {
		return false, err
	}
	l, err := s.SiteLogin(ctx, st.ID)
	if err != nil {
		return false, err
	}
	return FTPMode(a, l.Enabled) != system.SiteFTPOff, nil
}

// secondaryFTPAccounts : comptes FTPS du site autres que le principal.
func (s *Service) secondaryFTPAccounts(ctx context.Context, siteID int64) (int, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM w3panel_ftp_account WHERE site_id = ?`, siteID).Scan(&n)
	return n, err
}

// CheckFTPAccountPassword contrôle un mot de passe de compte FTPS sans rien changer (FTP du site
// ouvert, longueur, différent des autres mots de passe du site) : le PATCH de l'API le fait
// avant de changer le dossier, pour ne pas rendre 422 avec le dossier déjà changé (G-285,
// LP-AUDIT-177).
func (s *Service) CheckFTPAccountPassword(ctx context.Context, st *site.Site, name, password string) (Violations, error) {
	open, err := s.ftpOpen(ctx, st)
	if err != nil {
		return nil, err
	}
	if !open {
		return Violations{"password": {MsgFTPClosed}}, nil
	}
	msgs, err := s.checkFTPPassword(ctx, st, name, password)
	if err != nil || len(msgs) == 0 {
		return nil, err
	}
	return Violations{"password": msgs}, nil
}

// hashPassword : hachage bcrypt.
func hashPassword(pw string) (string, error) {
	h, err := bcrypt.GenerateFromPassword([]byte(pw), BcryptCost)
	return string(h), err
}

// CreateFTPAccount ajoute un compte FTPS à un site : contrôles, enregistrement, fichier de
// ProFTPD. Un dossier refusé sur le disque par w3panel-root (absent, lien, autre
// propriétaire) annule l'ajout (décision 3 : dossier absent refusé).
func (s *Service) CreateFTPAccount(ctx context.Context, st *site.Site, in FTPAccountInput) (Violations, error) {
	v := Violations{}
	open, err := s.ftpOpen(ctx, st)
	if err != nil {
		return nil, err
	}
	if !open {
		v.add("password", MsgFTPClosed)
		return v, nil
	}
	in.Name = strings.TrimSpace(in.Name)
	switch {
	case in.Name == rootop.FTPMainName:
		v.add("name", MsgFTPAccountReserved)
	case rootop.ValidFTPAccountName(in.Name) != nil:
		v.add("name", MsgFTPAccountName)
	default:
		var exists bool
		if err := s.DB.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM w3panel_ftp_account WHERE site_id = ? AND name = ?)`, st.ID, in.Name).Scan(&exists); err != nil {
			return nil, err
		}
		if exists {
			v.add("name", MsgFTPAccountTaken)
		}
	}
	in.Directory = NormalizeFTPDirectory(st, in.Directory)
	if msg := validFTPDirectory(st, in.Directory); msg != "" {
		v.add("directory", msg)
	}
	msgs, err := s.checkFTPPassword(ctx, st, in.Name, in.Password)
	if err != nil {
		return nil, err
	}
	v.add("password", msgs...)
	n, err := s.secondaryFTPAccounts(ctx, st.ID)
	if err != nil {
		return nil, err
	}
	if n >= MaxFTPAccounts-1 {
		v.add("name", MsgFTPAccountLimit)
	}
	if len(v) > 0 {
		return v, nil
	}
	hash, err := hashPassword(in.Password)
	if err != nil {
		return nil, err
	}
	// Ajout, écriture du fichier et annulation éventuelle sans synchronisation croisée.
	ctx, unlock, err := system.LockFTPUsers(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	ts := store.FormatTime(s.now())
	// Limite contrôlée dans l'insertion même (G-285, LP-AUDIT-177) : deux ajouts simultanés
	// passaient tous deux le compte fait plus haut. Place du compte principal toujours gardée
	// (il se pose sans contrôle de la limite) : 19 autres comptes au plus.
	res, err := s.DB.ExecContext(ctx, `INSERT INTO w3panel_ftp_account (site_id, name, directory, password_hash, created_at, updated_at)
		SELECT ?, ?, ?, ?, ?, ? WHERE (SELECT COUNT(*) FROM w3panel_ftp_account WHERE site_id = ?) < ?`,
		st.ID, in.Name, in.Directory, hash, ts, ts, st.ID, MaxFTPAccounts-1)
	if err != nil {
		return nil, err
	}
	if added, err := res.RowsAffected(); err != nil {
		return nil, err
	} else if added == 0 {
		return Violations{"name": {MsgFTPAccountLimit}}, nil
	}
	skipped, err := s.syncFTPUsers(ctx, "")
	if err != nil {
		return nil, err
	}
	if why, ok := skipped[st.User+"."+in.Name]; ok {
		// Dossier refusé : l'ajout est annulé, le fichier réécrit sans lui.
		if _, err := s.DB.ExecContext(ctx, `DELETE FROM w3panel_ftp_account WHERE site_id = ? AND name = ?`, st.ID, in.Name); err != nil {
			return nil, err
		}
		if _, err := s.syncFTPUsers(ctx, ""); err != nil {
			return nil, err
		}
		return Violations{"directory": {unavailableMessage(why)}}, nil
	}
	return nil, nil
}

// SetFTPAccountPassword change le mot de passe d'un compte FTPS autre que le principal (celui-ci
// passe par SaveFTPPassword) ; ses sessions ouvertes sont coupées.
func (s *Service) SetFTPAccountPassword(ctx context.Context, st *site.Site, name, password string) (Violations, error) {
	if name == rootop.FTPMainName {
		return s.SaveFTPPassword(ctx, st, password)
	}
	if ok, err := s.ftpAccountExists(ctx, st, name); err != nil || !ok {
		return unknownAccount(err)
	}
	open, err := s.ftpOpen(ctx, st)
	if err != nil {
		return nil, err
	}
	if !open {
		return Violations{"password": {MsgFTPClosed}}, nil
	}
	msgs, err := s.checkFTPPassword(ctx, st, name, password)
	if err != nil || len(msgs) > 0 {
		return Violations{"password": msgs}, err
	}
	hash, err := hashPassword(password)
	if err != nil {
		return nil, err
	}
	ctx, unlock, err := system.LockFTPUsers(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if _, err := s.DB.ExecContext(ctx, `UPDATE w3panel_ftp_account SET password_hash = ?, updated_at = ? WHERE site_id = ? AND name = ?`,
		hash, store.FormatTime(s.now()), st.ID, name); err != nil {
		return nil, err
	}
	if _, err := s.syncFTPUsers(ctx, ""); err != nil {
		return nil, err
	}
	return nil, s.kickFTP(ctx, st.User+"."+name)
}

// SetFTPAccountDirectory change le dossier d'un compte FTPS autre que le principal ; un dossier
// refusé sur le disque remet l'ancien. Ses sessions ouvertes sont coupées.
func (s *Service) SetFTPAccountDirectory(ctx context.Context, st *site.Site, name, dir string) (Violations, error) {
	if name == rootop.FTPMainName {
		return Violations{"directory": {MsgFTPAccountMain}}, nil
	}
	var old string
	err := s.DB.QueryRowContext(ctx, `SELECT directory FROM w3panel_ftp_account WHERE site_id = ? AND name = ?`, st.ID, name).Scan(&old)
	if errors.Is(err, sql.ErrNoRows) {
		return unknownAccount(nil)
	}
	if err != nil {
		return nil, err
	}
	dir = NormalizeFTPDirectory(st, dir)
	if msg := validFTPDirectory(st, dir); msg != "" {
		return Violations{"directory": {msg}}, nil
	}
	// Nouveau dossier, écriture du fichier et retour à l'ancien sans synchronisation croisée.
	ctx, unlock, err := system.LockFTPUsers(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	set := func(d string) error {
		_, err := s.DB.ExecContext(ctx, `UPDATE w3panel_ftp_account SET directory = ?, updated_at = ? WHERE site_id = ? AND name = ?`,
			d, store.FormatTime(s.now()), st.ID, name)
		return err
	}
	if err := set(dir); err != nil {
		return nil, err
	}
	skipped, err := s.syncFTPUsers(ctx, "")
	if err != nil {
		return nil, err
	}
	if why, ok := skipped[st.User+"."+name]; ok {
		if err := set(old); err != nil {
			return nil, err
		}
		if _, err := s.syncFTPUsers(ctx, ""); err != nil {
			return nil, err
		}
		return Violations{"directory": {unavailableMessage(why)}}, nil
	}
	return nil, s.kickFTP(ctx, st.User+"."+name)
}

// DeleteFTPAccount supprime un compte FTPS autre que le principal (décision 4) et coupe ses
// sessions ouvertes. Révocation d'abord (LP-AUDIT-145) : le fichier de ProFTPD est réécrit sans
// le compte, puis la ligne est retirée de la base ; si l'écriture échoue, la ligne reste (le
// compte reste affiché, la suppression se refait) et l'erreur est rendue. Le tout sous le verrou
// des comptes FTPS : aucune autre synchronisation ne remet le compte entre les deux.
func (s *Service) DeleteFTPAccount(ctx context.Context, st *site.Site, name string) (Violations, error) {
	if name == rootop.FTPMainName {
		return Violations{"name": {MsgFTPAccountMain}}, nil
	}
	ctx, unlock, err := system.LockFTPUsers(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if ok, err := s.ftpAccountExists(ctx, st, name); err != nil || !ok {
		return unknownAccount(err)
	}
	login := st.User + "." + name
	if _, err := s.syncFTPUsers(ctx, login); err != nil {
		return nil, err
	}
	if _, err := s.DB.ExecContext(ctx, `DELETE FROM w3panel_ftp_account WHERE site_id = ? AND name = ?`, st.ID, name); err != nil {
		return nil, err
	}
	return nil, s.kickFTP(ctx, login)
}

// RevokeSiteFTP retire tous les comptes FTPS d'un site, en tête de sa suppression (LP-AUDIT-144,
// LP-AUDIT-156) : sous le verrou des comptes FTPS, les comptes en plus du principal et le mot de
// passe du compte principal sont effacés de la base, le fichier de ProFTPD est réécrit sans eux,
// puis leurs sessions ouvertes sont coupées. La base est révoquée d'abord : si l'écriture
// échoue, la suppression du site s'arrête avant toute destruction, et la synchronisation
// suivante (nuit, mise à jour, autre changement) retire les entrées restées. Jamais d'entrée
// laissée vers l'UID d'un compte supprimé, qu'un site créé ensuite pourrait reprendre.
func (s *Service) RevokeSiteFTP(ctx context.Context, st *site.Site) error {
	ctx, unlock, err := system.LockFTPUsers(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	list, err := s.FTPAccounts(ctx, st)
	if err != nil {
		return err
	}
	if err := s.DB.InTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM w3panel_ftp_account WHERE site_id = ?`, st.ID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE w3panel_site_login SET ftp_password_hash = '' WHERE site_id = ?`, st.ID)
		return err
	}); err != nil {
		return err
	}
	if _, err := s.syncFTPUsers(ctx, ""); err != nil {
		return fmt.Errorf("comptes FTPS du site non retirés du fichier de ProFTPD : %w", err)
	}
	for _, a := range list {
		if err := s.kickFTP(ctx, a.Login); err != nil {
			return err
		}
	}
	return nil
}

// ftpAccountExists : le site a ce compte FTPS (autre que le principal).
func (s *Service) ftpAccountExists(ctx context.Context, st *site.Site, name string) (bool, error) {
	var ok bool
	err := s.DB.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM w3panel_ftp_account WHERE site_id = ? AND name = ?)`, st.ID, name).Scan(&ok)
	return ok, err
}

// unknownAccount : compte FTPS inconnu (ou erreur de lecture).
func unknownAccount(err error) (Violations, error) {
	if err != nil {
		return nil, err
	}
	return Violations{"name": {MsgFTPAccountUnknown}}, nil
}

// kickFTP coupe les sessions ouvertes d'un compte FTPS.
func (s *Service) kickFTP(ctx context.Context, login string) error {
	cmd, err := system.FTPKick(login)
	if err != nil {
		return err
	}
	if _, err := s.Run.Run(ctx, cmd); err != nil {
		return fmt.Errorf("sessions de %s : %w", login, err)
	}
	return nil
}
