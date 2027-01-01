package siteusers

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"w3panel/internal/site"
	"w3panel/internal/system"
)

// Accès par site aux comptes SSH, SFTP et FTP (G-188, Paramètres > SSH / FTP). Décisions
// de l'utilisateur du 22 nov. 2026 : SSH et SFTP en cases, FTP en menu (FTPS, FTP en clair,
// fermé) ; un accès fermé bloque les comptes existants (date d'expiration, réversible) et refuse
// d'en créer ; par défaut, seul FTPS est ouvert, pour les nouveaux sites seulement (la migration
// 18 a gardé les accès des sites existants) ; ce défaut se règle dans le même onglet.

// Modes FTP d'un site.
const (
	FTPModeFTPS  = "ftps" // chiffrement exigé
	FTPModePlain = "ftp"  // en clair permis
	FTPModeOff   = "off"  // fermé
)

// Access : accès d'un site. Password : mot de passe permis en SSH et SFTP, en plus des clés
// (G-244, choix propre au site ; il remplace le réglage global de G-130). Le FTPS a toujours son
// propre mot de passe, distinct (consigne de l'utilisateur).
type Access struct {
	SSH, SFTP bool
	FTP       string
	Password  bool
}

// DefaultAccess : accès par défaut d'usine d'un nouveau site (G-241) : SSH et SFTP ouverts, pour
// le compte du site, le seul qu'il ait ; FTP fermé (il n'existe plus de compte FTP à créer).
// Jusqu'à G-240 : FTPS seulement.
func DefaultAccess() Access { return Access{SSH: true, SFTP: true, FTP: FTPModeOff} }

// NewSiteAccess : accès d'un nouveau site de ce type, d'après l'accès par défaut. Un reverse proxy
// n'a pas de fichiers à déposer : son FTP naît fermé (décision de l'utilisateur, G-478). SSH et
// SFTP, qui ne font qu'un accès (G-245), suivent le défaut.
func NewSiteAccess(def Access, siteType string) Access {
	if siteType == site.TypeReverseProxy {
		def.FTP = FTPModeOff
	}
	return def
}

// RecordAccess enregistre, dans la transaction de création d'un site, un accès qui n'est pas celui
// par défaut.
func RecordAccess(ctx context.Context, tx *sql.Tx, siteID int64, a Access) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO w3panel_site_access (site_id, ssh, sftp, ftp, password) VALUES (?, ?, ?, ?, ?)`, siteID, a.SSH, a.SFTP, a.FTP, a.Password)
	return err
}

// Réglage de l'accès par défaut des nouveaux sites (table config ; absent : DefaultAccess).
const (
	ConfigDefaultSSH  = "site_access_default_ssh"
	ConfigDefaultSFTP = "site_access_default_sftp"
	ConfigDefaultFTP  = "site_access_default_ftp"
	// ConfigDefaultPassword : mot de passe SSH/SFTP permis pour les nouveaux sites (G-244).
	ConfigDefaultPassword = "site_access_default_password"
)

// DefaultSiteAccess : accès d'un site sans réglage propre (créé après la migration 18 et après
// le dernier changement du défaut). Valeur illisible ou inconnue : celle d'usine.
func (s *Service) DefaultSiteAccess(ctx context.Context) (Access, error) {
	a := DefaultAccess()
	rows, err := s.DB.QueryContext(ctx, `SELECT "key", value FROM config WHERE "key" IN (?, ?, ?, ?)`, ConfigDefaultSSH, ConfigDefaultSFTP, ConfigDefaultFTP, ConfigDefaultPassword)
	if err != nil {
		return a, err
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return DefaultAccess(), err
		}
		switch k {
		case ConfigDefaultSSH:
			a.SSH = v == "1"
		case ConfigDefaultSFTP:
			a.SFTP = v == "1"
		case ConfigDefaultFTP:
			if ValidFTPMode(v) {
				a.FTP = v
			}
		case ConfigDefaultPassword:
			a.Password = v == "1"
		}
	}
	return a, rows.Err()
}

// SaveDefaultSiteAccess enregistre l'accès par défaut des nouveaux sites. Le défaut ne vaut que
// pour les sites à venir (décision du 22 nov. 2026) : les sites qui suivaient encore l'ancien
// reçoivent d'abord leur propre réglage, égal à l'ancien défaut ; aucun compte n'est touché.
func (s *Service) SaveDefaultSiteAccess(ctx context.Context, a Access) error {
	if !a.SSH && !a.SFTP {
		a.Password = false // pas de mot de passe sans SSH/SFTP
	}
	if !ValidFTPMode(a.FTP) {
		return fmt.Errorf("mode FTP inconnu : %q", a.FTP)
	}
	cur, err := s.DefaultSiteAccess(ctx)
	if err != nil {
		return err
	}
	b := map[bool]string{true: "1", false: "0"}
	return s.DB.InTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO w3panel_site_access (site_id, ssh, sftp, ftp, password)
			SELECT id, ?, ?, ?, ? FROM site WHERE id NOT IN (SELECT site_id FROM w3panel_site_access)`, cur.SSH, cur.SFTP, cur.FTP, cur.Password); err != nil {
			return err
		}
		for k, v := range map[string]string{ConfigDefaultSSH: b[a.SSH], ConfigDefaultSFTP: b[a.SFTP], ConfigDefaultFTP: a.FTP, ConfigDefaultPassword: b[a.Password]} {
			if _, err := tx.ExecContext(ctx, `INSERT INTO config ("key", value) VALUES (?, ?) ON CONFLICT ("key") DO UPDATE SET value = excluded.value`, k, v); err != nil {
				return err
			}
		}
		return nil
	})
}

// ValidFTPMode : mode FTP connu.
func ValidFTPMode(m string) bool { return m == FTPModeFTPS || m == FTPModePlain || m == FTPModeOff }

// Allows : le type de compte est permis.
func (a Access) Allows(kind string) bool {
	switch kind {
	case SSH:
		return a.SSH
	case SFTP:
		return a.SFTP
	case FTP:
		return a.FTP != FTPModeOff
	}
	return false
}

// ErrTypeDisabled : création d'un compte d'un type fermé pour ce site.
type ErrTypeDisabled struct{ Kind string }

func (e *ErrTypeDisabled) Error() string {
	return fmt.Sprintf("les comptes %s sont fermés pour ce site (Paramètres > SSH / FTP)", e.Kind)
}

// SiteAccess : accès d'un site (par défaut s'il n'a pas de réglage).
func (s *Service) SiteAccess(ctx context.Context, siteID int64) (Access, error) {
	var a Access
	err := s.DB.QueryRowContext(ctx, `SELECT ssh, sftp, ftp, password FROM w3panel_site_access WHERE site_id = ?`, siteID).Scan(&a.SSH, &a.SFTP, &a.FTP, &a.Password)
	if errors.Is(err, sql.ErrNoRows) {
		return s.DefaultSiteAccess(ctx)
	}
	return a, err
}

// AllAccess : accès réglés de tous les sites (un site absent a les accès par défaut).
func (s *Service) AllAccess(ctx context.Context) (map[int64]Access, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT site_id, ssh, sftp, ftp, password FROM w3panel_site_access`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]Access{}
	for rows.Next() {
		var id int64
		var a Access
		if err := rows.Scan(&id, &a.SSH, &a.SFTP, &a.FTP, &a.Password); err != nil {
			return nil, err
		}
		out[id] = a
	}
	return out, rows.Err()
}

// siteAccounts : comptes d'un type d'un site.
func (s *Service) siteAccounts(ctx context.Context, siteID int64, kind string) ([]string, error) {
	table := map[string]string{SSH: "ssh_user", SFTP: "w3panel_sftp_user", FTP: "ftp_user"}[kind]
	rows, err := s.DB.QueryContext(ctx, `SELECT user_name FROM `+table+` WHERE site_id = ? ORDER BY user_name`, siteID)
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

// AccessCounts : nombre de comptes de chaque type d'un site (page des réglages).
func (s *Service) AccessCounts(ctx context.Context, siteID int64) (map[string]int, error) {
	out := map[string]int{}
	for _, k := range []string{SSH, SFTP, FTP} {
		names, err := s.siteAccounts(ctx, siteID, k)
		if err != nil {
			return nil, err
		}
		out[k] = len(names)
	}
	return out, nil
}

// SetAccess applique puis enregistre les accès d'un site : comptes d'un type fermé bloqués,
// d'un type rouvert débloqués ; comptes FTP mis dans le groupe du FTP en clair ou retirés ;
// configuration de ProFTPD stricte ou mixte selon l'ensemble des sites. Les opérations sont
// refaites sans dommage : un échec en cours de route se corrige en enregistrant de nouveau.
func (s *Service) SetAccess(ctx context.Context, st *site.Site, a Access) error {
	if !ValidFTPMode(a.FTP) {
		return fmt.Errorf("mode FTP inconnu : %q", a.FTP)
	}
	cur, err := s.SiteAccess(ctx, st.ID)
	if err != nil {
		return err
	}
	// SSH/SFTP désactivé : mot de passe désactivé aussi (demande du 25 nov. 2026).
	if !a.SSH && !a.SFTP {
		a.Password = false
	}
	// Mot de passe SSH/SFTP retiré : appliqué même si un compte du site n'a pas de clé, qui perd
	// alors la connexion (demande de l'utilisateur du 25 nov. 2026, qui remplace la décision 3 du
	// plan §8). Le panneau relève ces comptes avant l'enregistrement (KeylessAccounts) et les nomme
	// ensuite.
	run := s.exec(ctx)
	lockAll := func(kind string, lock bool) error {
		names, err := s.siteAccounts(ctx, st.ID, kind)
		if err != nil {
			return err
		}
		for _, n := range names {
			if err := run(system.AccountLock(n, lock), nil); err != nil {
				return err
			}
			// Bloqué : sessions ouvertes coupées (AG-02, G-195). Le blocage n'agit qu'à la
			// connexion ; un compte SSH, SFTP ou FTP ne sert qu'à se connecter, tous ses
			// processus sont donc arrêtés.
			if lock {
				if err := run(system.KillUserProcesses(n)); err != nil {
					return err
				}
			}
		}
		return nil
	}
	for _, k := range []string{SSH, SFTP, FTP} {
		if cur.Allows(k) != a.Allows(k) {
			if err := lockAll(k, !a.Allows(k)); err != nil {
				return err
			}
		}
	}
	if (cur.FTP == FTPModePlain) != (a.FTP == FTPModePlain) {
		names, err := s.siteAccounts(ctx, st.ID, FTP)
		if err != nil {
			return err
		}
		for _, n := range names {
			if err := run(system.AccountFTPPlain(n, a.FTP == FTPModePlain), nil); err != nil {
				return err
			}
		}
	}
	// Comptes SFTP d'avant : mot de passe permis ou non selon le site (G-244).
	if cur.Password != a.Password {
		names, err := s.siteAccounts(ctx, st.ID, SFTP)
		if err != nil {
			return err
		}
		for _, n := range names {
			if err := run(system.AccountSitePassword(n, a.Password)); err != nil {
				return err
			}
		}
	}
	if _, err := s.DB.ExecContext(ctx, `INSERT INTO w3panel_site_access (site_id, ssh, sftp, ftp, password) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (site_id) DO UPDATE SET ssh = excluded.ssh, sftp = excluded.sftp, ftp = excluded.ftp, password = excluded.password`, st.ID, a.SSH, a.SFTP, a.FTP, a.Password); err != nil {
		return err
	}
	if (cur.FTP == FTPModePlain) != (a.FTP == FTPModePlain) {
		if _, err := s.ApplyFTPS(ctx); err != nil {
			return err
		}
	}
	// Compte du site lui-même (G-241, G-243) : sa connexion suit ces accès (shell, SFTP seul,
	// fermée ; FTPS, FTP en clair ou fermé).
	// Sans effet sur un site dont la connexion n'a jamais été ouverte.
	// Interpréteur du compte (nologin quand SSH/SFTP est désactivé), même pour un site dont la
	// connexion n'a jamais été ouverte.
	if (cur.SSH || cur.SFTP) != (a.SSH || a.SFTP) {
		if err := s.ApplyShell(ctx, st.User, a); err != nil {
			return err
		}
	}
	if cur.SSH != a.SSH || cur.SFTP != a.SFTP || cur.FTP != a.FTP || cur.Password != a.Password {
		l, err := s.SiteLogin(ctx, st.ID)
		if err != nil {
			return err
		}
		if l.Enabled {
			if err := s.ApplySiteLogin(ctx, st); err != nil {
				return err
			}
			// FTP ouvert, fermé ou passé en clair : fichier des comptes FTPS réécrit (G-244).
			if cur.FTP != a.FTP {
				return s.SyncFTPUsers(ctx)
			}
		}
	}
	return nil
}

// DenySiteAccountsSSH : nom gardé de G-195, où le compte de chaque site était refusé par sshd.
// Depuis G-241 la connexion du compte d'un site peut être ouverte : la mise à jour remet chaque
// compte dans l'état que la base décrit, et refuse ceux des sites qui n'ont rien ouvert (tous
// les sites créés avant). Voir SyncSiteLogins.
func (s *Service) DenySiteAccountsSSH(ctx context.Context) (int, error) {
	return s.SyncSiteLogins(ctx)
}

// AnyPlainFTP : un site au moins est en FTP en clair (serveur du port rootop.FTPPlainPort en
// service, G-201).
func (s *Service) AnyPlainFTP(ctx context.Context) (bool, error) {
	strict, err := s.ftpsStrict(ctx)
	return !strict, err
}

// ftpsStrict : aucun site en FTP en clair (FTPS exigé pour tous).
func (s *Service) ftpsStrict(ctx context.Context) (bool, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM w3panel_site_access WHERE ftp = ?`, FTPModePlain).Scan(&n)
	return n == 0, err
}

// AccessRow : un site dans le tableau des accès (Paramètres > SSH / FTP).
type AccessRow struct {
	SiteID           int64
	Domain, User     string
	Access           Access
	SSH, SFTP, FTPCt int // comptes existants de chaque type
}

// AccessRows : tous les sites, par domaine, avec leurs accès et le nombre de leurs comptes.
func (s *Service) AccessRows(ctx context.Context) ([]AccessRow, error) {
	def, err := s.DefaultSiteAccess(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT s.id, s.domain_name, s.user, COALESCE(a.ssh, ?), COALESCE(a.sftp, ?), COALESCE(a.ftp, ?), COALESCE(a.password, ?),
		(SELECT COUNT(*) FROM ssh_user u WHERE u.site_id = s.id), (SELECT COUNT(*) FROM w3panel_sftp_user u WHERE u.site_id = s.id),
		(SELECT COUNT(*) FROM ftp_user u WHERE u.site_id = s.id)
		FROM site s LEFT JOIN w3panel_site_access a ON a.site_id = s.id ORDER BY s.domain_name`, def.SSH, def.SFTP, def.FTP, def.Password)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AccessRow
	for rows.Next() {
		var r AccessRow
		if err := rows.Scan(&r.SiteID, &r.Domain, &r.User, &r.Access.SSH, &r.Access.SFTP, &r.Access.FTP, &r.Access.Password, &r.SSH, &r.SFTP, &r.FTPCt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
