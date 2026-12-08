package account

import (
	"context"
	"database/sql"
	"errors"
	"sort"
	"strings"
	"time"

	"w3panel/internal/auth"
	"w3panel/internal/store"
	"w3panel/internal/validate"
)

// EventAdminUserUpdate : modification d'un utilisateur par un administrateur.
const EventAdminUserUpdate = "ADMIN_USER_UPDATE"

// MsgLastAdmin : la modification retirerait le dernier administrateur actif (contrôle absent
// du PHP : un administrateur pouvait se rétrograder ou se désactiver et perdre tout accès).
const MsgLastAdmin = "At least one active administrator is required."

// ErrLastAdmin : voir MsgLastAdmin.
var ErrLastAdmin = errors.New(MsgLastAdmin)

// Roles : choix du champ « role » du formulaire d'administration, dans l'ordre du PHP.
var Roles = []struct{ Label, Value string }{{"Admin", RoleAdmin}, {"Customer", RoleUser}, {"Site Manager", RoleSiteManager}}

// ValidRole indique un rôle connu.
func ValidRole(r string) bool { return r == RoleAdmin || r == RoleUser || r == RoleSiteManager }

// ResolveSites : sites rattachés selon le rôle. Pour ROLE_USER, la liste « a.com, b.com »
// est réduite aux sites existants (les autres sont ignorés, comme dans le PHP) et doit en
// garder un, et aucun ne doit déjà avoir un autre client que le compte userID (0 : compte à
// créer ; un site n'a qu'un client) ; pour les autres rôles, aucun site n'est rattaché.
// Renvoie les domaines triés, puis les messages d'erreur du champ.
func ResolveSites(ctx context.Context, db *store.DB, role, list string, userID int64) ([]string, []string, error) {
	if role != RoleUser {
		return nil, nil, nil
	}
	seen := map[string]bool{}
	var out []string
	for _, d := range strings.Split(list, ",") {
		d = strings.TrimSpace(d)
		if d == "" || seen[d] {
			continue
		}
		var one int
		err := db.QueryRowContext(ctx, `SELECT 1 FROM site WHERE domain_name = ?`, d).Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		seen[d] = true
		out = append(out, d)
	}
	sort.Strings(out)
	if len(out) == 0 {
		return nil, []string{validate.MsgNotValid}, nil
	}
	var msgs []string
	for _, d := range out {
		c, err := siteClient(ctx, db, d, userID)
		if err != nil {
			return nil, nil, err
		}
		if c != "" {
			msgs = append(msgs, ErrSiteTaken{Domain: d, Client: c}.Error())
		}
	}
	return out, msgs, nil
}

// SitesOf : domaines rattachés à l'utilisateur, triés.
func (r Repo) SitesOf(ctx context.Context, userID int64) ([]string, error) {
	rows, err := r.DB.QueryContext(ctx, `SELECT s.domain_name FROM site s JOIN user_sites us ON us.site_id = s.id WHERE us.user_id = ? ORDER BY s.domain_name ASC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// AdminList : tous les utilisateurs triés par nom d'utilisateur, avec leurs sites.
func (r Repo) AdminList(ctx context.Context) ([]User, map[int64][]string, error) {
	rows, err := r.DB.QueryContext(ctx, `SELECT `+userColumns+` FROM user ORDER BY user_name ASC`)
	if err != nil {
		return nil, nil, err
	}
	var users []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			rows.Close()
			return nil, nil, err
		}
		users = append(users, *u)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	sites := map[int64][]string{}
	for _, u := range users {
		if sites[u.ID], err = r.SitesOf(ctx, u.ID); err != nil {
			return nil, nil, err
		}
	}
	return users, sites, nil
}

// UpdateUser enregistre la modification d'un compte par un administrateur (champs déjà
// normalisés et validés ; mot de passe vide : inchangé) et remplace ses sites, dans une
// transaction. Refuse (ErrLastAdmin) de retirer le dernier administrateur actif, et
// (ErrSiteTaken) de garder ou de rattacher à un client un site qui a déjà un autre client ;
// compte inconnu : sql.ErrNoRows.
func UpdateUser(ctx context.Context, db *store.DB, id int64, n NewUser, active bool, domains []string, now time.Time) error {
	var hash string
	if n.Password != "" {
		var err error
		if hash, err = auth.HashPassword(n.Password); err != nil {
			return err
		}
	}
	return db.InTx(ctx, func(tx *sql.Tx) error {
		if n.Role != RoleAdmin || !active {
			var others int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM user WHERE role = ? AND status = 1 AND id <> ?`, RoleAdmin, id).Scan(&others); err != nil {
				return err
			}
			if others == 0 {
				return ErrLastAdmin
			}
		}
		res, err := tx.ExecContext(ctx, `UPDATE user SET user_name = ?, email = ?, first_name = ?, last_name = ?, role = ?, status = ?, timezone_id = ?, updated_at = ? WHERE id = ?`,
			n.UserName, n.Email, n.FirstName, n.LastName, n.Role, active, n.TimezoneID, store.FormatTime(now), id)
		if err != nil {
			return err
		}
		if c, _ := res.RowsAffected(); c == 0 {
			return sql.ErrNoRows
		}
		if hash != "" {
			if _, err := tx.ExecContext(ctx, `UPDATE user SET password = ? WHERE id = ?`, hash, id); err != nil {
				return err
			}
		}
		if n.Role == RoleUser {
			if err := sitesFree(ctx, tx, domains, id); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_sites WHERE user_id = ?`, id); err != nil {
			return err
		}
		for _, d := range domains {
			if _, err := tx.ExecContext(ctx, `INSERT INTO user_sites (user_id, site_id) SELECT ?, id FROM site WHERE domain_name = ?`, id, d); err != nil {
				return err
			}
		}
		return nil
	})
}
