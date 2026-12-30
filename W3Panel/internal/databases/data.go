package databases

// Lecture et modification d'une base de site pour le module MCP (G-425), chacune sous un compte
// SQL temporaire créé pour l'appel puis supprimé : SELECT seul pour la lecture, SELECT, INSERT,
// UPDATE et DELETE pour les données (sqlserver.PermData), les tables et les index en plus pour la
// structure (sqlserver.PermTables, G-462). Le serveur SQL refuse donc lui-même le reste : les
// fichiers du serveur, les comptes, les autres bases ; aucune analyse du SQL.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"

	"w3panel/internal/mysqladmin"
	"w3panel/internal/pgadmin"
	"w3panel/internal/sqlserver"
)

// MaxStatements : taille maximale du SQL d'une lecture ou d'une modification (octets).
const MaxStatements = 1 << 20

// ErrTooLarge : SQL plus grand que MaxStatements.
var ErrTooLarge = errors.New("SQL too large")

// ErrDatabaseDropped : le SQL a supprimé la base elle-même ; elle a été recréée, vide.
var ErrDatabaseDropped = errors.New("database dropped by the SQL, created again empty")

// DataConn : connexion à une base sous un compte temporaire (mysqladmin.DataConn,
// pgadmin.DataConn).
type DataConn interface {
	Query(ctx context.Context, q string, maxRows, maxBytes int) (sqlserver.QueryResult, error)
	Execute(ctx context.Context, statements string) (int64, error)
	Close() error
}

// OpenDataReal : connexion réelle (valeur par défaut de Service.OpenData).
func OpenDataReal(ctx context.Context, s sqlserver.Server, database string, multi bool) (DataConn, error) {
	if s.Family() == sqlserver.FamilyPostgreSQL {
		return pgadmin.OpenData(ctx, s, database)
	}
	return mysqladmin.OpenData(ctx, s, database, multi)
}

// dataAccountPrefix : comptes temporaires du module MCP.
const dataAccountPrefix = "lpmcp-"

// withData ouvre une connexion à la base name du site sous un compte temporaire de droits
// perm, lance fn puis supprime le compte.
func (s *Service) withData(ctx context.Context, siteID int64, name, perm string, multi bool, fn func(DataConn) error) (err error) {
	if s.Cipher == nil {
		return errors.New("APP_SECRET unreadable: database passwords cannot be decrypted.")
	}
	d, err := s.SiteDatabase(ctx, siteID, "name = ?", name)
	if err != nil {
		return err
	}
	sv, err := s.server(ctx, `id = ?`, d.ServerID)
	if err != nil {
		return err
	}
	b := make([]byte, 8+24)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	user, password := dataAccountPrefix+hex.EncodeToString(b[:8]), hex.EncodeToString(b[8:])
	drop, err := s.tempAccount(ctx, sv, user, password, perm, d.Name)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, drop(ctx)) }()
	open := s.OpenData
	if open == nil {
		open = OpenDataReal
	}
	conn, err := open(ctx, sqlserver.Server{Engine: sv.Engine, Host: sv.Host, Port: sv.Port, User: user, Password: password, CA: sv.CA}, d.Name, multi)
	if err != nil {
		return err
	}
	defer conn.Close()
	return fn(conn)
}

// QueryData lit le résultat d'une instruction sur la base name du site (compte en SELECT seul).
func (s *Service) QueryData(ctx context.Context, siteID int64, name, q string, maxRows, maxBytes int) (sqlserver.QueryResult, error) {
	var res sqlserver.QueryResult
	if len(q) > MaxStatements {
		return res, ErrTooLarge
	}
	err := s.withData(ctx, siteID, name, sqlserver.PermReadOnly, false, func(c DataConn) error {
		var err error
		res, err = c.Query(ctx, q, maxRows, maxBytes)
		return err
	})
	return res, err
}

// ExecuteData lance les instructions sur la base name du site, en une transaction, avec un
// compte qui ne touche que les données (sqlserver.PermData). La sauvegarde préalable est faite
// par l'appelant. Renvoie les lignes touchées.
func (s *Service) ExecuteData(ctx context.Context, siteID int64, name, statements string) (int64, error) {
	if len(statements) > MaxStatements {
		return 0, ErrTooLarge
	}
	var n int64
	err := s.withData(ctx, siteID, name, sqlserver.PermData, true, func(c DataConn) error {
		var err error
		n, err = c.Execute(ctx, statements)
		return err
	})
	return n, err
}

// ExecuteTables lance les instructions sur la base name du site avec un compte qui peut aussi
// créer, modifier et supprimer ses tables et ses index (sqlserver.PermTables). La sauvegarde
// préalable est faite par l'appelant. PostgreSQL : tout ou rien ; MySQL et MariaDB : ce qui précède
// une instruction en échec reste fait.
func (s *Service) ExecuteTables(ctx context.Context, siteID int64, name, statements string) error {
	if len(statements) > MaxStatements {
		return ErrTooLarge
	}
	err := s.withData(ctx, siteID, name, sqlserver.PermTables, true, func(c DataConn) error {
		_, err := c.Execute(ctx, statements)
		return err
	})
	if errors.Is(err, ErrNotFound) {
		return err
	}
	// MySQL et MariaDB : le droit de supprimer une table est aussi celui de supprimer la base. Le
	// panneau et ses utilisateurs SQL la croiraient toujours là, sans pouvoir y restaurer la copie.
	// Contrôle impossible (serveur injoignable) : le résultat du SQL reste la réponse.
	if dropped, _ := s.recreateIfDropped(context.WithoutCancel(ctx), siteID, name); dropped {
		return ErrDatabaseDropped
	}
	return err
}

// recreateIfDropped recrée, vide, la base name du site si elle n'est plus sur son serveur (MySQL et
// MariaDB ; PostgreSQL refuse de supprimer la base où l'on est connecté).
func (s *Service) recreateIfDropped(ctx context.Context, siteID int64, name string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	d, err := s.SiteDatabase(ctx, siteID, "name = ?", name)
	if err != nil {
		return false, err
	}
	sv, err := s.server(ctx, `id = ?`, d.ServerID)
	if err != nil {
		return false, err
	}
	if sqlserver.Family(sv.Engine) != sqlserver.FamilyMySQL {
		return false, nil
	}
	admin, err := s.admin(ctx, sv)
	if err != nil {
		return false, err
	}
	defer admin.Close()
	if ok, err := admin.HasDatabase(ctx, d.Name); err != nil || ok {
		return false, err
	}
	if err := admin.CreateDatabase(ctx, d.Name); err != nil {
		return false, err
	}
	return true, nil
}
