package siteusers

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/bcrypt"

	"w3panel/internal/rootop"
	"w3panel/internal/site"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

// Connexion du compte d'un site (G-241, docs/todo_compte-unique-par-site.md, lot 2 et §8). Un
// site n'a qu'un compte Linux, le sien : il possède les fichiers, fait tourner PHP, et c'est lui,
// et lui seul, qui se connecte en SSH ou en SFTP. Il n'existe plus de compte SSH, SFTP ou FTP à
// créer.
//
// SSH et SFTP suivent les accès du site (Paramètres > SSH / FTP) : SSH ouvert, le compte a un
// shell (et le SFTP) ; sinon SFTP ouvert, le SFTP seul, enfermé dans /home ; sinon fermé. Les
// clés sont écrites par le panneau dans un fichier de root : le compte ne peut pas s'en ajouter.
// Le mot de passe SSH/SFTP n'est accepté que si le site le permet (G-244, choix par site).
//
// FTPS (G-244, consigne de l'utilisateur : le mot de passe FTPS n'est pas celui de SFTP) : quand
// le FTP est ouvert au site, ProFTPD admet le nom distinct <compte>.ftp avec un mot de passe à
// part, gardé haché dans la base et dans le fichier d'utilisateurs de ProFTPD, rattaché à l'UID
// du compte du site ; aucun compte Linux de plus. Deux mots de passe identiques sont refusés.
//
// Un site sans ligne dans w3panel_site_login (tous ceux créés avant G-241) garde son compte
// refusé : une mise à jour n'ouvre rien.

// Messages de validation.
const (
	// MsgPasswordNotPermitted : mot de passe SSH/SFTP envoyé alors que le site ne le permet pas.
	MsgPasswordNotPermitted = "Password login over SSH and SFTP is not permitted for this site (Settings > SSH / FTP): use an SSH key."
	// MsgFTPClosed : mot de passe FTPS envoyé alors que le FTP est fermé pour le site.
	MsgFTPClosed = "FTP is closed for this site (Settings > SSH / FTP): an FTPS password cannot be set."
	// MsgSamePassword : mots de passe FTPS et SSH/SFTP identiques (consigne de l'utilisateur).
	MsgSamePassword = "The FTPS password must differ from the SSH/SFTP password."
	// MsgLoginClosed : SSH, SFTP et FTP fermés pour le site : aucun mot de passe ne servirait.
	MsgLoginClosed = "SSH, SFTP and FTP are closed for this site (Settings > SSH / FTP): a password cannot be set."
	// MsgPasswordReused : mot de passe SSH/SFTP déjà celui d'un compte FTPS du site (G-247).
	MsgPasswordReused = "The SSH/SFTP password must differ from the passwords of the FTPS accounts of this site."
)

// BcryptCost : coût des hachages bcrypt des mots de passe FTPS et SSH/SFTP (réduit par les essais).
var BcryptCost = 12

// SiteLogin : connexion du compte d'un site.
type SiteLogin struct {
	// Enabled : le site a sa ligne ; sinon son compte est refusé par sshd.
	Enabled bool
	SSHKeys string
	// PasswordSet : mot de passe SSH/SFTP posé ; FTPPasswordSet : mot de passe FTPS posé.
	PasswordSet, FTPPasswordSet bool
	// Hachages, pour refuser deux mots de passe identiques ; sshHash peut manquer (mot de passe
	// posé avant G-244).
	sshHash, ftpHash string
}

// LoginInput : ce qu'on fournit pour le compte du site, à la création du site ou ensuite.
type LoginInput struct {
	// SSHKeys : clés publiques OpenSSH, une par ligne (toutes les clés du compte).
	SSHKeys string
	// Password : nouveau mot de passe SSH/SFTP ; vide : inchangé.
	Password string
	// FTPPassword : nouveau mot de passe FTPS ; vide : inchangé.
	FTPPassword string
	// sshHash, ftpHash : hachages calculés par HashPasswords avant toute commande.
	sshHash, ftpHash string
}

// HashPasswords calcule les hachages bcrypt des mots de passe donnés, avant toute commande sur
// le système (API N-02) : un refus de bcrypt (mot de passe trop long) ne laisse plus un mot de
// passe Linux changé sans trace en base. RecordLogin reprend ces hachages.
func (in LoginInput) HashPasswords() (LoginInput, error) {
	hash := func(pw string) (string, error) {
		if pw == "" {
			return "", nil
		}
		h, err := bcrypt.GenerateFromPassword([]byte(pw), BcryptCost)
		return string(h), err
	}
	var err error
	if in.sshHash == "" {
		if in.sshHash, err = hash(in.Password); err != nil {
			return in, err
		}
	}
	if in.ftpHash == "" {
		if in.ftpHash, err = hash(in.FTPPassword); err != nil {
			return in, err
		}
	}
	return in, nil
}

// SiteKeysFile : fichier des clés du compte d'un site, tenu par root.
func SiteKeysFile(user string) string { return sftpKeysFile(user) }

// FTPUserName : nom de connexion FTPS du site (distinct de celui du compte, décision 4 du §8).
func FTPUserName(user string) string { return user + rootop.FTPUserSuffix }

// FTPMode : mode FTP du site, d'après ses accès : celui de l'accès FTP du site (FTPS, FTP en
// clair ou fermé) quand la connexion du compte est ouverte ; sinon fermé.
func FTPMode(a Access, enabled bool) string {
	if !enabled || !ValidFTPMode(a.FTP) {
		return system.SiteFTPOff
	}
	return a.FTP
}

// PasswordUsable : un mot de passe SSH/SFTP servirait : le site le permet, et SSH ou SFTP est
// ouvert.
func PasswordUsable(a Access) bool {
	return a.Password && LoginMode(a, true) != system.SiteLoginOff
}

// FTPPasswordUsable : un mot de passe FTPS servirait : le FTP est ouvert au site.
func FTPPasswordUsable(a Access) bool { return FTPMode(a, true) != system.SiteFTPOff }

// LoginMode : mode de connexion SSH du compte d'un site, d'après ses accès. Depuis G-245, SSH et
// SFTP ne font qu'un accès (demande de l'utilisateur du 25 nov. 2026 : activé ou non, jamais entre
// les deux) : ouvert, le compte a un shell et le SFTP ; sinon il est refusé. Le mode « SFTP seul »
// de w3panel-root n'est plus choisi.
func LoginMode(a Access, enabled bool) string {
	if enabled && (a.SSH || a.SFTP) {
		return system.SiteLoginShell
	}
	return system.SiteLoginOff
}

// SiteLogin lit la connexion du compte d'un site.
func (s *Service) SiteLogin(ctx context.Context, siteID int64) (SiteLogin, error) {
	l := SiteLogin{Enabled: true}
	err := s.DB.QueryRowContext(ctx, `SELECT ssh_keys, password_set, ssh_password_hash, ftp_password_hash FROM w3panel_site_login WHERE site_id = ?`, siteID).
		Scan(&l.SSHKeys, &l.PasswordSet, &l.sshHash, &l.ftpHash)
	if errors.Is(err, sql.ErrNoRows) {
		return SiteLogin{}, nil
	}
	l.FTPPasswordSet = l.ftpHash != ""
	return l, err
}

// matches : le mot de passe correspond au hachage (vide : non).
func matches(hash, password string) bool {
	if hash == "" || password == "" {
		return false
	}
	// Une seule comparaison à la fois dans le processus (LP-AUDIT-146).
	bcryptSlot <- struct{}{}
	defer func() { <-bcryptSlot }()
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

// ValidateLogin contrôle les clés et les mots de passe proposés pour le compte d'un site d'accès
// a, dont la connexion actuelle est cur (vide à la création), et rend les clés mises en forme.
// Rien n'est lancé.
func (s *Service) ValidateLogin(ctx context.Context, in LoginInput, a Access, cur SiteLogin) (LoginInput, Violations, error) {
	settings, err := s.Settings(ctx)
	if err != nil {
		return in, nil, err
	}
	v := Violations{}
	in.SSHKeys = NormalizeKeys(in.SSHKeys)
	v.add("sshKeys", SSHKeyMessages(in.SSHKeys, true)...)
	closed := LoginMode(a, true) == system.SiteLoginOff && !FTPPasswordUsable(a)
	switch {
	case in.Password == "":
	case closed:
		v.add("password", MsgLoginClosed)
	case !PasswordUsable(a):
		v.add("password", MsgPasswordNotPermitted)
	default:
		v.add("password", ValidatePassword(in.Password, false, settings.MinPasswordLength)...)
	}
	switch {
	case in.FTPPassword == "":
	case closed:
		v.add("ftpPassword", MsgLoginClosed)
	case !FTPPasswordUsable(a):
		v.add("ftpPassword", MsgFTPClosed)
	default:
		v.add("ftpPassword", ValidatePassword(in.FTPPassword, false, settings.MinPasswordLength)...)
	}
	// Deux mots de passe identiques : refusés, qu'ils arrivent ensemble ou l'un après l'autre ; le
	// message va au champ envoyé (les deux blocs de l'onglet n'ont chacun que le leur).
	switch {
	case in.Password != "" && in.Password == in.FTPPassword,
		in.FTPPassword != "" && in.Password == "" && matches(cur.sshHash, in.FTPPassword):
		v.add("ftpPassword", MsgSamePassword)
	case in.Password != "" && in.FTPPassword == "" && matches(cur.ftpHash, in.Password):
		v.add("password", MsgSamePassword)
	}
	return in, v, nil
}

// OpenLogin règle sur le système la connexion du compte d'un site : clés, FTP (ménage de G-243,
// sessions coupées s'il est fermé), mot de passe SSH/SFTP permis ou non (groupe de sshd), mode
// SSH, puis contrôle que sshd applique bien ces règles. Si ce contrôle échoue (sshd_config sans
// « Include » de sshd_config.d…), le compte est refermé : il aurait sinon les réglages généraux
// de sshd, un SFTP sans enfermement ou des clés qu'il pose lui-même. Le mot de passe SSH/SFTP,
// s'il est donné et permis, est posé en dernier. Le mot de passe FTPS, lui, n'est pas un mot de
// passe Linux : il est enregistré en base puis écrit par SyncFTPUsers. Rien n'est lu ni écrit en
// base ici : sert aussi avant l'enregistrement du site.
func (s *Service) OpenLogin(ctx context.Context, user string, a Access, in LoginInput) error {
	run := s.exec(ctx)
	mode := LoginMode(a, true)
	if mode != system.SiteLoginOff {
		if err := s.writeSFTPKeys(ctx, user, in.SSHKeys); err != nil {
			return err
		}
	}
	if err := run(system.AccountSiteFTP(user, FTPMode(a, true))); err != nil {
		return err
	}
	if err := run(system.AccountSitePassword(user, PasswordUsable(a))); err != nil {
		return err
	}
	if err := run(system.AccountSiteLogin(user, mode)); err != nil {
		return err
	}
	if mode == system.SiteLoginOff {
		return nil
	}
	if err := run(system.SSHDCheckSite(user, mode)); err != nil {
		undo, cancel := system.UndoContext(ctx)
		defer cancel()
		if cerr := s.exec(undo)(system.AccountSiteLogin(user, system.SiteLoginOff)); cerr != nil {
			return errors.Join(err, fmt.Errorf("compte non refermé : %w", cerr))
		}
		return err
	}
	if in.Password != "" && PasswordUsable(a) {
		return run(system.ChangePassword(user, in.Password))
	}
	return nil
}

// ApplyShell pose l'interpréteur du compte du site d'après ses accès (demande de l'utilisateur du
// 25 nov. 2026) : SSH/SFTP désactivé (ni SSH ni SFTP), /usr/sbin/nologin ; sinon /bin/bash. Vaut
// aussi pour un site dont la connexion n'a jamais été ouverte : c'est la case du site qui décide.
func (s *Service) ApplyShell(ctx context.Context, user string, a Access) error {
	return s.exec(ctx)(system.AccountSiteShell(user, !a.SSH && !a.SFTP))
}

// closedAccess : accès d'un site dont la connexion n'a jamais été ouverte (compte refusé).
func closedAccess() Access { return Access{FTP: FTPModeOff} }

// ApplySiteLogin remet sur le système la connexion du compte d'un site telle que la base la
// décrit (accès du site changés, mise à jour du paquet). Un site sans ligne : compte refusé.
// Le mot de passe SSH/SFTP qui ne sert plus est oublié : SSH et SFTP fermés (mot de passe Linux
// verrouillé, G-216) ou mot de passe non permis ; à la réouverture il est à redonner. Les mots
// de passe FTPS sont gardés (G-247).
// Le fichier des comptes FTPS n'est pas réécrit ici (SyncFTPUsers, une fois pour tous les sites).
func (s *Service) ApplySiteLogin(ctx context.Context, st *site.Site) error {
	l, err := s.SiteLogin(ctx, st.ID)
	if err != nil {
		return err
	}
	a, err := s.SiteAccess(ctx, st.ID)
	if err != nil {
		return err
	}
	if err := s.ApplyShell(ctx, st.User, a); err != nil {
		return err
	}
	if !l.Enabled {
		a = closedAccess()
	}
	if err := s.OpenLogin(ctx, st.User, a, LoginInput{SSHKeys: l.SSHKeys}); err != nil {
		return err
	}
	if !l.Enabled {
		return nil
	}
	if l.PasswordSet && !PasswordUsable(a) {
		if _, err := s.DB.ExecContext(ctx, `UPDATE w3panel_site_login SET password_set = 0, ssh_password_hash = '' WHERE site_id = ?`, st.ID); err != nil {
			return err
		}
	}
	// FTP fermé : les comptes FTPS, principal compris, restent en base mais ne sont plus écrits
	// dans le fichier de ProFTPD (SyncFTPUsers) ; ils reviennent à la réouverture (G-247).
	return nil
}

// RecordLogin enregistre la connexion ouverte d'un site (ligne créée ou mise à jour) : clés,
// et les hachages des mots de passe donnés (les autres restent), ceux de HashPasswords s'ils
// sont déjà calculés.
func RecordLogin(ctx context.Context, q interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, siteID int64, in LoginInput, ts string) error {
	in, err := in.HashPasswords()
	if err != nil {
		return err
	}
	sshHash, ftpHash := in.sshHash, in.ftpHash
	_, err = q.ExecContext(ctx, `INSERT INTO w3panel_site_login (site_id, ssh_keys, password_set, ssh_password_hash, ftp_password_hash, updated_at) VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (site_id) DO UPDATE SET ssh_keys = excluded.ssh_keys, password_set = w3panel_site_login.password_set OR excluded.password_set,
		ssh_password_hash = CASE WHEN excluded.ssh_password_hash <> '' THEN excluded.ssh_password_hash ELSE w3panel_site_login.ssh_password_hash END,
		ftp_password_hash = CASE WHEN excluded.ftp_password_hash <> '' THEN excluded.ftp_password_hash ELSE w3panel_site_login.ftp_password_hash END,
		updated_at = excluded.updated_at`,
		siteID, in.SSHKeys, in.Password != "", sshHash, ftpHash, ts)
	return err
}

// SaveSiteLogin change les clés du compte d'un site, et ses mots de passe s'il en est donné :
// contrôle, application au système, enregistrement, fichier des comptes FTPS. Ouvre la connexion
// d'un site créé avant G-241 (première ligne).
func (s *Service) SaveSiteLogin(ctx context.Context, st *site.Site, in LoginInput) (Violations, error) {
	a, err := s.SiteAccess(ctx, st.ID)
	if err != nil {
		return nil, err
	}
	cur, err := s.SiteLogin(ctx, st.ID)
	if err != nil {
		return nil, err
	}
	// Limite des changements de mot de passe du site (LP-AUDIT-146), avant les comparaisons.
	if (in.Password != "" || in.FTPPassword != "") && !s.allowPasswordChange(st.User) {
		field := "password"
		if in.Password == "" {
			field = "ftpPassword"
		}
		return Violations{field: {MsgPasswordRateLimited}}, nil
	}
	in, v, err := s.ValidateLogin(ctx, in, a, cur)
	if err != nil || len(v) > 0 {
		return v, err
	}
	// Comptes FTPS en plus du principal (G-247) : leurs mots de passe sont différents de tous les
	// autres du site (décision 7).
	if in.Password != "" || in.FTPPassword != "" {
		others, err := s.siteHashes(ctx, st.ID, "")
		if err != nil {
			return nil, err
		}
		others = others[2:] // sans le SSH/SFTP ni le FTPS principal, contrôlés par ValidateLogin
		if in.Password != "" && reused(others, in.Password) {
			v.add("password", MsgPasswordReused)
		}
		if in.FTPPassword != "" && reused(others, in.FTPPassword) {
			v.add("ftpPassword", MsgFTPPasswordReused)
		}
		if len(v) > 0 {
			return v, nil
		}
	}
	// Hachages calculés avant toute commande (API N-02).
	if in, err = in.HashPasswords(); err != nil {
		return nil, err
	}
	if err := s.ApplyShell(ctx, st.User, a); err != nil {
		return nil, err
	}
	if err := s.OpenLogin(ctx, st.User, a, in); err != nil {
		return nil, err
	}
	if err := RecordLogin(ctx, s.DB, st.ID, in, store.FormatTime(s.now())); err != nil {
		return nil, err
	}
	// Clé retirée ou mot de passe SSH/SFTP changé (G-263, LP-AUDIT-157) : les sessions ouvertes
	// avec l'ancien moyen sont coupées (sshd, et processus détachés des sessions). Une fermeture
	// le fait déjà, avec la crontab personnelle (w3panel-root site-login).
	if cur.Enabled && LoginMode(a, true) != system.SiteLoginOff && (in.Password != "" || keysRemoved(cur.SSHKeys, in.SSHKeys)) {
		if err := s.exec(ctx)(system.AccountSiteLogout(st.User)); err != nil {
			return nil, err
		}
	}
	if in.FTPPassword != "" || !cur.Enabled {
		return nil, s.SyncFTPUsers(ctx)
	}
	return nil, nil
}

// keysRemoved : une clé de before n'est plus dans after (comparées sans le commentaire).
func keysRemoved(before, after string) bool {
	keep := map[string]bool{}
	for _, k := range strings.Split(NormalizeKeys(after), "\n") {
		keep[keyID(k)] = true
	}
	for _, k := range strings.Split(NormalizeKeys(before), "\n") {
		if k != "" && !keep[keyID(k)] {
			return true
		}
	}
	return false
}

// keyID : type et contenu d'une clé publique OpenSSH, sans les options ni le commentaire.
func keyID(line string) string {
	f := strings.Fields(line)
	for i := 0; i+1 < len(f); i++ {
		if strings.HasPrefix(f[i], "ssh-") || strings.HasPrefix(f[i], "ecdsa-") || strings.HasPrefix(f[i], "sk-") {
			return f[i] + " " + f[i+1]
		}
	}
	return line
}

// SaveFTPPassword change le seul mot de passe FTPS d'un site (bloc « Authentification FTPS » de
// l'onglet SSH / FTP) : clés et mot de passe SSH/SFTP inchangés.
func (s *Service) SaveFTPPassword(ctx context.Context, st *site.Site, password string) (Violations, error) {
	cur, err := s.SiteLogin(ctx, st.ID)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(password) == "" {
		return Violations{"ftpPassword": {MsgFTPPasswordRequired}}, nil
	}
	v, err := s.SaveSiteLogin(ctx, st, LoginInput{SSHKeys: cur.SSHKeys, FTPPassword: password})
	if err != nil || len(v) > 0 {
		return v, err
	}
	// Sessions ouvertes avec l'ancien mot de passe coupées (G-247), comme pour les autres comptes.
	return nil, s.kickFTP(ctx, FTPUserName(st.User))
}

// MsgFTPPasswordRequired : bloc FTPS envoyé sans mot de passe.
const MsgFTPPasswordRequired = "Enter the FTPS password."

// SyncFTPUsers fait réécrire le fichier des comptes FTPS de ProFTPD depuis la base, pour les
// sites dont la connexion est ouverte et le FTP ouvert : le compte principal <compte>.ftp s'il a
// un mot de passe, puis les autres comptes du site (G-247), chacun avec son dossier. Appelé après
// chaque changement et à chaque mise à jour.
func (s *Service) SyncFTPUsers(ctx context.Context) error {
	_, err := s.syncFTPUsers(ctx, "")
	return err
}

// SyncFTPUsersReport fait le travail de SyncFTPUsers et rend aussi les comptes non écrits (nom
// de connexion, raison) : « wpanelctl ftps:users:sync », passe de nuit (LP-AUDIT-145, 153).
func (s *Service) SyncFTPUsersReport(ctx context.Context) (map[string]string, error) {
	return s.syncFTPUsers(ctx, "")
}

// syncFTPUsers fait le travail de SyncFTPUsers et rend les comptes que w3panel-root n'a pas
// écrits (nom de connexion, raison), dont le dossier est refusé sur le disque ; la raison est
// aussi gardée en base (colonne unavailable) pour la page du site. except : nom de connexion
// d'un compte laissé hors du fichier bien que présent en base (compte en cours de suppression,
// LP-AUDIT-145), vide sinon. Le tout sous le verrou des comptes FTPS (LP-AUDIT-153), repris
// sans attente si ctx le porte déjà.
func (s *Service) syncFTPUsers(ctx context.Context, except string) (map[string]string, error) {
	ctx, unlock, err := system.LockFTPUsers(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	def, err := s.DefaultSiteAccess(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT s.user, ?, l.ftp_password_hash, COALESCE(a.ftp, ?), ? FROM w3panel_site_login l
		JOIN site s ON s.id = l.site_id LEFT JOIN w3panel_site_access a ON a.site_id = s.id
		WHERE l.ftp_password_hash <> ''
		UNION ALL
		SELECT s.user, f.name, f.password_hash, COALESCE(a.ftp, ?), f.directory FROM w3panel_ftp_account f
		JOIN site s ON s.id = f.site_id JOIN w3panel_site_login l ON l.site_id = s.id LEFT JOIN w3panel_site_access a ON a.site_id = s.id
		ORDER BY 1, 2`, rootop.FTPMainName, def.FTP, rootop.FTPMainDir, def.FTP)
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	for rows.Next() {
		var user, name, hash, ftp, dir string
		if err := rows.Scan(&user, &name, &hash, &ftp, &dir); err != nil {
			rows.Close()
			return nil, err
		}
		if (ftp == FTPModeFTPS || ftp == FTPModePlain) && user+"."+name != except {
			fmt.Fprintf(&b, "%s %s %s %s %s\n", user, name, hash, ftp, dir)
		}
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	res, err := s.Run.Run(ctx, system.FTPUsers(b.String()))
	if err != nil {
		return nil, err
	}
	skipped := map[string]string{}
	for _, l := range strings.Split(string(res.Stdout), "\n") {
		if rest, ok := strings.CutPrefix(l, "ignoré "); ok {
			if login, why, ok := strings.Cut(rest, " : "); ok {
				skipped[login] = why
			}
		}
	}
	// Raison gardée par compte (vide : écrit, ou pas envoyé parce que le FTP du site est fermé).
	if _, err := s.DB.ExecContext(ctx, `UPDATE w3panel_ftp_account SET unavailable = '' WHERE unavailable <> ''`); err != nil {
		return nil, err
	}
	for login, why := range skipped {
		user, name, _ := strings.Cut(login, ".")
		if _, err := s.DB.ExecContext(ctx, `UPDATE w3panel_ftp_account SET unavailable = ? WHERE name = ? AND site_id = (SELECT id FROM site WHERE user = ?)`,
			why, name, user); err != nil {
			return nil, err
		}
	}
	return skipped, nil
}

// SyncSiteLogins remet la connexion du compte de chaque site dans l'état que la base décrit
// (« wpanelctl site:ssh:deny », lancée par w3panel-setup à chaque mise à jour, après la pose
// du fichier de sshd), puis le fichier des comptes FTPS. Les comptes des sites sans ligne sont
// refusés, comme depuis G-195. Un échec sur un site n'arrête pas les autres. Rend le nombre de
// sites traités.
func (s *Service) SyncSiteLogins(ctx context.Context) (int, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT domain_name FROM site ORDER BY user`)
	if err != nil {
		return 0, err
	}
	var domains []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			rows.Close()
			return 0, err
		}
		domains = append(domains, d)
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	var errs []error
	closed := ""
	for _, d := range domains {
		st, err := site.Repo{DB: s.DB}.ByDomain(ctx, d)
		if err == nil && st != nil {
			err = s.ApplySiteLogin(ctx, st)
			if l, lerr := s.SiteLogin(ctx, st.ID); err == nil && lerr == nil && !l.Enabled && closed == "" {
				closed = st.User
			}
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s : %w", d, err))
		}
	}
	// Comptes refusés (G-195) : sshd -T confirme le refus sur le premier ; sans le bloc de
	// W3Panel, tous resteraient joignables. Les comptes ouverts sont contrôlés un par un
	// par OpenLogin.
	if closed != "" && len(errs) == 0 {
		if err := s.exec(ctx)(system.SSHDCheckDeny(closed)); err != nil {
			errs = append(errs, err)
		}
	}
	if err := s.SyncFTPUsers(ctx); err != nil {
		errs = append(errs, fmt.Errorf("comptes FTPS : %w", err))
	}
	return len(domains), errors.Join(errs...)
}
