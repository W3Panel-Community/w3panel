package account

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"w3panel/internal/auth"
	"w3panel/internal/store"
)

// ListedUser est une ligne de user:list.
type ListedUser struct {
	UserName, FirstName, LastName, Email, Role string
	Active                                     bool
}

// List renvoie les utilisateurs triés par nom (commande user:list).
func (r Repo) List(ctx context.Context) ([]ListedUser, error) {
	rows, err := r.DB.QueryContext(ctx, `SELECT user_name, first_name, last_name, email, role, status FROM user ORDER BY user_name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ListedUser
	for rows.Next() {
		var u ListedUser
		if err := rows.Scan(&u.UserName, &u.FirstName, &u.LastName, &u.Email, &u.Role, &u.Active); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// ErrUnknownSite : un domaine demandé n'existe pas.
type ErrUnknownSite struct{ Domain string }

// Error signale le site inconnu.
func (e ErrUnknownSite) Error() string { return fmt.Sprintf("Site \"%s\" does not exist.", e.Domain) }

// ErrSiteTaken : le site est déjà attribué à un autre client (règle de l'utilisateur, 6 déc.
// 2026 : un site n'a qu'un seul client).
type ErrSiteTaken struct{ Domain, Client string }

// Error signale le site et son client.
func (e ErrSiteTaken) Error() string {
	return fmt.Sprintf("Site \"%s\" is already assigned to the client %s: a site has only one client.", e.Domain, e.Client)
}

// queryRower : base ou transaction.
type queryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// siteClient : client du site (compte de rôle Client rattaché), autre que le compte exclude ;
// vide : aucun. Une ligne restée pour un compte passé administrateur ou gestionnaire de sites
// ne compte pas.
func siteClient(ctx context.Context, q queryRower, domain string, exclude int64) (string, error) {
	var name string
	err := q.QueryRowContext(ctx, `SELECT u.user_name FROM user_sites us JOIN site s ON s.id = us.site_id JOIN user u ON u.id = us.user_id
		WHERE s.domain_name = ? AND u.role = ? AND u.id <> ? ORDER BY u.user_name LIMIT 1`, domain, RoleUser, exclude).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return name, err
}

// sitesFree : aucun des sites n'a déjà un autre client que le compte exclude (0 : compte à
// créer) ; sinon ErrSiteTaken pour le premier.
func sitesFree(ctx context.Context, q queryRower, domains []string, exclude int64) error {
	for _, d := range domains {
		c, err := siteClient(ctx, q, d, exclude)
		if err != nil {
			return err
		}
		if c != "" {
			return ErrSiteTaken{Domain: d, Client: c}
		}
	}
	return nil
}

// SiteClients : client de chaque site qui en a un (domaine → nom du compte), sauf le compte
// exclude (fiche d'un client : ses propres sites ne sont pas « pris »).
func SiteClients(ctx context.Context, db *store.DB, exclude int64) (map[string]string, error) {
	rows, err := db.QueryContext(ctx, `SELECT s.domain_name, MIN(u.user_name) FROM user_sites us JOIN site s ON s.id = us.site_id JOIN user u ON u.id = us.user_id
		WHERE u.role = ? AND u.id <> ? GROUP BY s.domain_name`, RoleUser, exclude)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var d, c string
		if err := rows.Scan(&d, &c); err != nil {
			return nil, err
		}
		out[d] = c
	}
	return out, rows.Err()
}

// ClientAccount : compte de rôle Client proposé au rattachement d'un site neuf.
type ClientAccount struct {
	ID              int64
	UserName, Email string
}

// Clients : comptes de rôle Client, actifs, triés par nom (formulaire de création d'un site
// Dolibarr, todo_dolibarr.md D3).
func Clients(ctx context.Context, db *store.DB) ([]ClientAccount, error) {
	rows, err := db.QueryContext(ctx, `SELECT id, user_name, email FROM user WHERE role = ? AND status = 1 ORDER BY user_name ASC`, RoleUser)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ClientAccount
	for rows.Next() {
		var c ClientAccount
		if err := rows.Scan(&c.ID, &c.UserName, &c.Email); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// AssignSite rattache le site domain au client clientID (compte de rôle Client), dans une
// transaction : ErrSiteTaken si le site a déjà un autre client (un seul client par site),
// ErrUnknownSite s'il n'existe pas, sql.ErrNoRows si le compte n'est pas un client.
func AssignSite(ctx context.Context, db *store.DB, clientID int64, domain string) error {
	return db.InTx(ctx, func(tx *sql.Tx) error {
		var role string
		if err := tx.QueryRowContext(ctx, `SELECT role FROM user WHERE id = ?`, clientID).Scan(&role); err != nil {
			return err
		}
		if role != RoleUser {
			return sql.ErrNoRows
		}
		if err := sitesFree(ctx, tx, []string{domain}, clientID); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO user_sites (user_id, site_id) SELECT ?, id FROM site WHERE domain_name = ?`, clientID, domain)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			var exists int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM site WHERE domain_name = ?`, domain).Scan(&exists); err != nil {
				return err
			}
			if exists == 0 {
				return ErrUnknownSite{Domain: domain}
			}
		}
		return nil
	})
}

// CreateUser crée un utilisateur (déjà normalisé et validé) et le rattache aux sites
// donnés, dans une transaction. Renvoie ErrUnknownSite si un domaine n'existe pas,
// ErrSiteTaken si un site a déjà un client (compte de rôle Client).
func CreateUser(ctx context.Context, db *store.DB, n NewUser, active bool, domains []string, now time.Time) (int64, error) {
	hash, err := auth.HashPassword(n.Password)
	if err != nil {
		return 0, err
	}
	secret, err := auth.NewTOTPSecret()
	if err != nil {
		return 0, err
	}
	var id int64
	err = db.InTx(ctx, func(tx *sql.Tx) error {
		var siteIDs []int64
		for _, d := range domains {
			var sid int64
			err := tx.QueryRowContext(ctx, `SELECT id FROM site WHERE domain_name = ?`, d).Scan(&sid)
			if errors.Is(err, sql.ErrNoRows) {
				return ErrUnknownSite{d}
			}
			if err != nil {
				return err
			}
			siteIDs = append(siteIDs, sid)
		}
		if n.Role == RoleUser {
			if err := sitesFree(ctx, tx, domains, 0); err != nil {
				return err
			}
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO user (timezone_id, created_at, updated_at, user_name, first_name, last_name, email, password, role, mfa, mfa_secret, status)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`,
			n.TimezoneID, store.FormatTime(now), store.FormatTime(now), n.UserName, n.FirstName, n.LastName, n.Email, hash, n.Role, secret, active)
		if err != nil {
			return err
		}
		if id, err = res.LastInsertId(); err != nil {
			return err
		}
		for _, sid := range siteIDs {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO user_sites (user_id, site_id) VALUES (?, ?)`, id, sid); err != nil {
				return err
			}
		}
		return nil
	})
	return id, err
}

// DeleteKeepingAdmin supprime un utilisateur, sauf s'il est le dernier administrateur actif
// (ErrLastAdmin) : contrôle et suppression dans la même transaction, que deux suppressions
// simultanées des deux derniers administrateurs ne passent pas toutes les deux (AX-17, audit
// de l'API du 22 nov. 2026).
func (r Repo) DeleteKeepingAdmin(ctx context.Context, id int64) error {
	return r.DB.InTx(ctx, func(tx *sql.Tx) error { return deleteKeepingAdmin(ctx, tx, id) })
}

// deleteKeepingAdmin : DeleteKeepingAdmin dans la transaction tx (sites, annonces et état
// MFA suivent par clé étrangère).
func deleteKeepingAdmin(ctx context.Context, tx *sql.Tx, id int64) error {
	var role string
	var active bool
	if err := tx.QueryRowContext(ctx, `SELECT role, status FROM user WHERE id = ?`, id).Scan(&role, &active); err != nil {
		return err
	}
	if role == RoleAdmin && active {
		var others int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM user WHERE role = ? AND status = 1 AND id <> ?`, RoleAdmin, id).Scan(&others); err != nil {
			return err
		}
		if others == 0 {
			return ErrLastAdmin
		}
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM user WHERE id = ?`, id)
	return err
}

// KeyRevoker : révocation des clés d'API d'un compte (apikey.Store, dans la base de l'API).
type KeyRevoker interface {
	RevokeUser(ctx context.Context, userID int64) (int64, error)
}

// Deleted : suites d'une suppression de compte (DeleteUser).
type Deleted struct {
	// RevokedKeys : clés d'API révoquées.
	RevokedKeys int64
	// KeysErr : révocation impossible (base de l'API illisible) ; le compte est supprimé
	// quand même, et ses clés ne servent déjà plus (compte introuvable) : à signaler.
	KeysErr error
}

// DeleteUser : suppression d'un compte du panneau, commune au panneau, à l'API et à wpanelctl
// (G-211, AG-62 ; la CLI supprimait le dernier administrateur sans révoquer ses clés).
// Refuse le dernier administrateur actif (ErrLastAdmin), ferme les sessions du compte dans la
// même transaction, puis révoque ses clés d'API (keys nil : base de l'API indisponible, rien
// n'est révoqué).
func (r Repo) DeleteUser(ctx context.Context, id int64, keys KeyRevoker) (Deleted, error) {
	var res Deleted
	err := r.DB.InTx(ctx, func(tx *sql.Tx) error {
		if err := deleteKeepingAdmin(ctx, tx, id); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM w3panel_session WHERE json_extract(data, '$.uid') = ?`, id)
		return err
	})
	if err != nil {
		return res, err
	}
	if keys != nil {
		res.RevokedKeys, res.KeysErr = keys.RevokeUser(ctx, id)
	}
	return res, nil
}

// SetMFA active ou désactive la double authentification (le secret est conservé).
func (r Repo) SetMFA(ctx context.Context, id int64, enabled bool, now time.Time) error {
	_, err := r.DB.ExecContext(ctx, `UPDATE user SET mfa = ?, updated_at = ? WHERE id = ?`, enabled, store.FormatTime(now), id)
	return err
}

// TimezoneID renvoie l'identifiant d'un fuseau par son nom (0 s'il n'existe pas).
func (r Repo) TimezoneID(ctx context.Context, name string) (int64, error) {
	var id int64
	err := r.DB.QueryRowContext(ctx, `SELECT id FROM timezone WHERE name = ?`, name).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return id, err
}

// Noms d'événements d'administration des utilisateurs.
const (
	EventAdminUserAdd    = "ADMIN_USER_ADD"
	EventAdminUserDelete = "ADMIN_USER_DELETE"
)

// TimezoneName renvoie le nom d'un fuseau par son identifiant (vide s'il n'existe pas).
func (r Repo) TimezoneName(ctx context.Context, id int64) (string, error) {
	var name string
	err := r.DB.QueryRowContext(ctx, `SELECT name FROM timezone WHERE id = ?`, id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return name, err
}

// CountMFA renvoie le nombre d'utilisateurs dont la double authentification est active.
func (r Repo) CountMFA(ctx context.Context) (int, error) {
	var n int
	err := r.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM user WHERE mfa = 1`).Scan(&n)
	return n, err
}
