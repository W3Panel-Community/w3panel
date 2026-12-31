package databases

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"w3panel/internal/stagingname"
	"w3panel/internal/store"
)

// Utilisateurs SQL sans base (G-465, demande de l'utilisateur du 31 déc. 2026) : supprimer une
// base garde ses utilisateurs, avec leur mot de passe. MariaDB et MySQL gardent leurs droits sur
// le NOM de la base : sans précaution, l'ancien utilisateur lirait la base qu'un autre site
// créerait ensuite sous ce nom. Un utilisateur sans base n'a donc plus aucun droit, son compte est
// bloqué et ses connexions sont coupées (Admin.SuspendUser) ; il est rendu tel quel dès qu'il a de
// nouveau une base : celle du même nom recréée par le même site, ou une autre base de ce site.

// FreeUser : utilisateur SQL d'un site, sans base.
type FreeUser struct {
	ID          int64
	SiteID      int64
	ServerID    int64
	Engine      string // moteur du serveur SQL
	UserName    string
	Permissions string
	// LastDatabase : nom de la base supprimée.
	LastDatabase string
	password     string // chiffré
}

// FreeUsers : utilisateurs SQL sans base d'un site, par nom (lecture sans le secret applicatif).
func FreeUsers(ctx context.Context, db *store.DB, siteID int64) ([]FreeUser, error) {
	rows, err := db.QueryContext(ctx, `SELECT f.id, f.site_id, f.database_server_id, sv.engine, f.user_name, f.permissions, f.database_name, f.password
		FROM w3panel_database_free_user f JOIN database_server sv ON sv.id = f.database_server_id WHERE f.site_id = ? ORDER BY f.user_name`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FreeUser{}
	for rows.Next() {
		var u FreeUser
		if err := rows.Scan(&u.ID, &u.SiteID, &u.ServerID, &u.Engine, &u.UserName, &u.Permissions, &u.LastDatabase, &u.password); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// FreeUser : utilisateur SQL sans base du site (ErrNotFound s'il n'existe pas, a une base ou
// appartient à un autre site).
func (s *Service) FreeUser(ctx context.Context, siteID int64, userName string) (*FreeUser, error) {
	list, err := FreeUsers(ctx, s.DB, siteID)
	if err != nil {
		return nil, err
	}
	for _, u := range list {
		if u.UserName == userName {
			return &u, nil
		}
	}
	return nil, ErrNotFound
}

// freeUserOn : FreeUser, seulement s'il est sur ce serveur ; nil sinon.
func (s *Service) freeUserOn(ctx context.Context, siteID, serverID int64, userName string) (*FreeUser, error) {
	u, err := s.FreeUser(ctx, siteID, userName)
	if errors.Is(err, ErrNotFound) || err == nil && u.ServerID != serverID {
		return nil, nil
	}
	return u, err
}

// account : compte SQL à créer (freeID nul) ou à rendre à un utilisateur sans base.
type account struct {
	freeID          int64
	name, perm      string
	password, crypt string // en clair, chiffré
}

// newAccount : compte d'un nouvel utilisateur.
func (s *Service) newAccount(name, password, perm string) (account, error) {
	enc, err := s.Cipher.Encrypt(password)
	return account{name: name, perm: perm, password: password, crypt: enc}, err
}

// freeAccount : compte d'un utilisateur sans base ; password et perm vides : gardés.
func (s *Service) freeAccount(u FreeUser, password, perm string) (account, error) {
	a := account{freeID: u.ID, name: u.UserName, perm: perm, password: password, crypt: u.password}
	if perm == "" {
		a.perm = u.Permissions
	}
	var err error
	if password != "" {
		a.crypt, err = s.Cipher.Encrypt(password)
	} else if a.password, err = s.Cipher.Decrypt(u.password); err != nil {
		err = fmt.Errorf("mot de passe de l'utilisateur SQL %s : %w", u.UserName, err)
	}
	return a, err
}

// grant crée le compte sur le serveur, avec ses droits sur la base, ou le rend. ReplaceUser
// supprime le compte bloqué puis le recrée : il est débloqué, et n'a de droits que sur cette base.
func (a account) grant(ctx context.Context, admin Admin, database string) error {
	if a.freeID != 0 {
		return admin.ReplaceUser(ctx, a.name, a.password, a.perm, database)
	}
	return admin.CreateUser(ctx, a.name, a.password, a.perm, database)
}

// undo défait grant : compte de nouveau bloqué, ou supprimé s'il est nouveau (même après
// annulation, AE-5).
func (a account) undo(ctx context.Context, admin Admin, database string) {
	ctx = context.WithoutCancel(ctx)
	if a.freeID != 0 {
		_ = admin.SuspendUser(ctx, a.name)
		return
	}
	_ = admin.DropUser(ctx, a.name, database)
}

// record enregistre l'utilisateur sur sa base ; il n'est plus sans base.
func (a account) record(ctx context.Context, tx *sql.Tx, databaseID int64, now string) error {
	if a.freeID != 0 {
		if _, err := tx.ExecContext(ctx, `DELETE FROM w3panel_database_free_user WHERE id = ?`, a.freeID); err != nil {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO database_user (database_id, created_at, updated_at, user_name, password, permissions) VALUES (?, ?, ?, ?, ?, ?)`,
		databaseID, now, now, a.name, a.crypt, a.perm)
	return err
}

// DeleteDatabase supprime la base sur son serveur et garde ses utilisateurs, sans base. Ceux d'une
// base de Staging partent avec elle : leurs noms sont réservés à la copie, qui les recrée.
func (s *Service) DeleteDatabase(ctx context.Context, siteID int64, name string) error {
	return s.deleteDatabase(ctx, siteID, name, !stagingname.Reserved(name))
}

// deleteDatabase : base supprimée ; utilisateurs gardés sans base (keepUsers) ou supprimés.
// Rejouable : un échec laisse la base enregistrée.
func (s *Service) deleteDatabase(ctx context.Context, siteID int64, name string, keepUsers bool) error {
	ctx, unlock, err := s.lockSite(ctx, siteID) // OPS-07, G-376
	if err != nil {
		return err
	}
	defer unlock()
	d, err := s.SiteDatabase(ctx, siteID, "name = ?", name)
	if err != nil {
		return err
	}
	sv, err := s.server(ctx, `id = ?`, d.ServerID)
	if err != nil {
		return err
	}
	admin, err := s.admin(ctx, sv)
	if err != nil {
		return err
	}
	defer admin.Close()
	users, err := s.userNames(ctx, d.ID)
	if err != nil {
		return err
	}
	if err := admin.DropDatabase(ctx, d.Name); err != nil {
		return err
	}
	for _, u := range users {
		if keepUsers {
			err = admin.SuspendUser(ctx, u)
		} else {
			err = admin.DropUser(ctx, u, d.Name)
		}
		if err != nil {
			return err
		}
	}
	return s.DB.InTx(ctx, func(tx *sql.Tx) error {
		if keepUsers {
			if _, err := tx.ExecContext(ctx, `INSERT INTO w3panel_database_free_user (site_id, database_server_id, database_name, user_name, password, permissions, created_at, updated_at)
				SELECT ?, ?, ?, user_name, password, permissions, created_at, ? FROM database_user WHERE database_id = ?`,
				siteID, d.ServerID, d.Name, store.FormatTime(s.Now()), d.ID); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM "database" WHERE id = ?`, d.ID) // database_user : ON DELETE CASCADE
		return err
	})
}

// deleteFreeUser supprime du serveur, puis du panneau, un utilisateur sans base (verrou du site
// tenu par l'appelant).
func (s *Service) deleteFreeUser(ctx context.Context, u FreeUser) error {
	sv, err := s.server(ctx, `id = ?`, u.ServerID)
	if err != nil {
		return err
	}
	admin, err := s.admin(ctx, sv)
	if err != nil {
		return err
	}
	defer admin.Close()
	if err := admin.DropUser(ctx, u.UserName, ""); err != nil {
		return err
	}
	_, err = s.DB.ExecContext(ctx, `DELETE FROM w3panel_database_free_user WHERE id = ?`, u.ID)
	return err
}
