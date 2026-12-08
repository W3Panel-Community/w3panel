package siteusers

// Création des comptes SSH, SFTP et FTP d'avant G-240. Le panneau, l'API et la CLI n'en créent
// plus (un site n'a qu'un compte, le sien) ; ce code ne sert plus qu'à poser des comptes d'avant
// dans les essais de modification, de suppression et de conversion (G-272, LP-AUDIT-160).

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os/user"
	"regexp"
	"strings"

	"w3panel/internal/rootop"
	"w3panel/internal/site"
	"w3panel/internal/store"
	"w3panel/internal/system"
	"w3panel/internal/validate"
)

// MsgReserved : nom réservé au système (le même texte que sitecreate.MsgReserved).
const MsgReserved = "This name is reserved by the system."

// Create : handleFtpUserForm / handleSshUserForm, et comptes SFTP. Renvoie les violations sans
// rien faire s'il y en a.
func (s *Service) Create(ctx context.Context, kind string, st *site.Site, in Input) (Violations, error) {
	settings, err := s.Settings(ctx)
	if err != nil {
		return nil, err
	}
	// Accès par site (G-188) : type fermé pour ce site, création refusée.
	if a, err := s.SiteAccess(ctx, st.ID); err != nil {
		return nil, err
	} else if !a.Allows(kind) {
		return nil, &ErrTypeDisabled{Kind: kind}
	}
	in.UserName = strings.ToLower(strings.TrimSpace(in.UserName))
	v := Violations{}
	msgs, err := s.ValidateUserName(ctx, in.UserName)
	if err != nil {
		return nil, err
	}
	v.add("userName", msgs...)
	switch kind {
	case FTP:
		v.add("password", ValidatePassword(in.Password, true, settings.MinPasswordLength)...)
		in.HomeDirectory = NormalizeHome(in.HomeDirectory)
		msgs, err := s.ValidateHome(ctx, st, in.HomeDirectory)
		if err != nil {
			return nil, err
		}
		v.add("homeDirectory", msgs...)
	case SFTP:
		validateSFTP(v, s.sitePasswordAllowed(ctx, st), &in, false)
		v.add("password", ValidatePassword(in.Password, false, settings.MinPasswordLength)...)
	default:
		v.add("password", ValidatePassword(in.Password, true, settings.MinPasswordLength)...)
		in.SSHKeys = strings.TrimSpace(in.SSHKeys)
		v.add("sshKeys", SSHKeyMessages(in.SSHKeys, false)...)
	}
	if len(v) > 0 {
		return v, nil
	}
	name := in.UserName
	// Dossier, interpréteur, groupes et squelette sont fixés par w3panel-root selon le type.
	acc := system.Account{Name: name, Kind: system.AccountSSH, Site: st.User}
	switch kind {
	case FTP:
		acc.Kind, acc.Home = system.AccountFTP, strings.TrimRight(in.HomeDirectory, "/")
	case SFTP:
		acc.Kind = system.AccountSFTP
	}
	if err := s.exec(ctx)(system.AddAccount(acc)); err != nil {
		return nil, err
	}
	// Compensation avec un contexte non annulable : avec celui de la requête, un client
	// déconnecté empêchait userdel de démarrer, et un compte Linux actif restait sans ligne en
	// base, invisible dans le panneau (revue du 17 nov. 2026, L234).
	fail := func(err error) (Violations, error) {
		undo, cancel := system.UndoContext(ctx)
		defer cancel()
		errs := []error{err}
		if rerr := s.exec(undo)(system.UserDel(name, kind == SSH)); rerr != nil {
			errs = append(errs, fmt.Errorf("annulation : %w", rerr))
		}
		if kind == SFTP {
			if rerr := s.exec(undo)(system.Remove(sftpKeysFile(name), false, system.AsRoot)); rerr != nil {
				errs = append(errs, fmt.Errorf("annulation des clés : %w", rerr))
			}
		}
		return nil, errors.Join(errs...)
	}
	if kind == SFTP {
		// sshd doit enfermer le compte avant qu'il puisse se connecter : sinon (bloc Match non
		// lu), le compte est retiré.
		if err := s.exec(ctx)(system.SSHDCheck(name)); err != nil {
			return fail(err)
		}
	}
	if in.Password != "" {
		if err := s.exec(ctx)(system.ChangePassword(name, in.Password)); err != nil {
			return fail(err)
		}
	}
	switch kind {
	case SSH:
		for _, d := range []string{"backups", "htdocs", "logs"} {
			if err := s.exec(ctx)(system.Symlink(fmt.Sprintf("/home/%s/%s", st.User, d), fmt.Sprintf("/home/%s/%s", name, d), name)); err != nil {
				return fail(err)
			}
		}
		if err := s.exec(ctx)(system.Chmod("/home/"+name+"/.ssh", "700", false, name)); err != nil {
			return fail(err)
		}
		if err := s.exec(ctx)(system.Chmod("/home/"+name+"/.ssh/config", "600", false, name)); err != nil {
			return fail(err)
		}
		if err := s.writeKeys(ctx, name, in.SSHKeys); err != nil {
			return fail(err)
		}
	case SFTP:
		if err := s.writeSFTPKeys(ctx, name, in.SSHKeys); err != nil {
			return fail(err)
		}
	}
	// Compte FTP d'un site en FTP en clair : groupe du FTP en clair (G-188).
	if err := s.afterCreate(ctx, kind, st, name); err != nil {
		return fail(err)
	}
	// Le groupe du site doit pouvoir traverser son dossier personnel.
	if err := s.exec(ctx)(system.Chmod("/home/"+st.User, "750", false, st.User)); err != nil {
		return fail(err)
	}
	ts := store.FormatTime(s.now())
	switch kind {
	case FTP:
		_, err = s.DB.ExecContext(ctx, `INSERT INTO ftp_user (site_id, created_at, updated_at, user_name, home_directory) VALUES (?, ?, ?, ?, ?)`, st.ID, ts, ts, name, in.HomeDirectory)
	case SFTP:
		_, err = s.DB.ExecContext(ctx, `INSERT INTO w3panel_sftp_user (site_id, created_at, updated_at, user_name, ssh_keys, password_set) VALUES (?, ?, ?, ?, ?, ?)`,
			st.ID, ts, ts, name, nullable(in.SSHKeys), in.Password != "")
	default:
		_, err = s.DB.ExecContext(ctx, `INSERT INTO ssh_user (site_id, created_at, updated_at, user_name, ssh_keys) VALUES (?, ?, ?, ?, ?)`, st.ID, ts, ts, name, nullable(in.SSHKeys))
	}
	if err != nil {
		return fail(err)
	}
	return nil, nil
}

var userNameRe = regexp.MustCompile(`(?i)^[a-z][-a-z0-9_]+$`)

// ValidateUserName : contraintes de FtpUser/SshUser::userName (NotBlank, Regex, Length de 6
// à 32, UniqueSystemUser), plus l'unicité dans la base du panneau (sites, comptes FTP, SSH et
// SFTP).
func (s *Service) ValidateUserName(ctx context.Context, name string) ([]string, error) {
	msgs := validate.Check(validate.Of(name), validate.NotBlank, validate.Matches(userNameRe), validate.MinLength(6), validate.MaxLength(MaxNameLength))
	if len(msgs) > 0 || name == "" {
		return msgs, nil
	}
	if s.systemUserExists(name) {
		return []string{MsgExists}, nil
	}
	// Nom d'un groupe du système ou qui donne des droits : w3panel-root refuse de créer le
	// compte (AE-7) ; le formulaire le dit avant.
	if rootop.PrivilegedName(strings.ToLower(name)) {
		return []string{MsgReserved}, nil
	}
	// Nom d'un utilisateur de base de données compris (G-219, LP-AUDIT-001) : un compte Linux du
	// même nom qu'un rôle PostgreSQL le prenait par l'authentification peer du socket local.
	var one int
	err := s.DB.QueryRowContext(ctx, `SELECT 1 FROM site WHERE user = ? UNION SELECT 1 FROM ftp_user WHERE user_name = ?
		UNION SELECT 1 FROM ssh_user WHERE user_name = ? UNION SELECT 1 FROM w3panel_sftp_user WHERE user_name = ?
		UNION SELECT 1 FROM database_user WHERE lower(user_name) = lower(?)`, name, name, name, name, name).Scan(&one)
	if err == nil {
		return []string{MsgExists}, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	return nil, nil
}

// systemUserExists indique si le compte système existe déjà.
func (s *Service) systemUserExists(name string) bool {
	if s.LookupUser != nil {
		return s.LookupUser(name)
	}
	_, err := user.Lookup(name)
	return err == nil
}

// afterCreate : un compte FTP créé pour un site en FTP en clair rejoint le groupe du FTP en
// clair (sinon ProFTPD lui exigerait le chiffrement).
func (s *Service) afterCreate(ctx context.Context, kind string, st *site.Site, name string) error {
	if kind == SFTP && s.sitePasswordAllowed(ctx, st) {
		// Compte SFTP d'avant : mot de passe permis si son site le permet (G-244).
		return s.exec(ctx)(system.AccountSitePassword(name, true))
	}
	if kind != FTP {
		return nil
	}
	a, err := s.SiteAccess(ctx, st.ID)
	if err != nil || a.FTP != FTPModePlain {
		return err
	}
	if _, err := s.Run.Run(ctx, system.AccountFTPPlain(name, true)); err != nil {
		return err
	}
	// Site en clair par le défaut, sans réglage propre : réglage fixé, puis ProFTPD passé en
	// mode mixte (il n'en sait rien tant qu'aucune ligne ne dit « ftp »).
	if _, err := s.DB.ExecContext(ctx, `INSERT INTO w3panel_site_access (site_id, ssh, sftp, ftp, password) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (site_id) DO NOTHING`, st.ID, a.SSH, a.SFTP, a.FTP, a.Password); err != nil {
		return err
	}
	_, err = s.ApplyFTPS(ctx)
	return err
}
