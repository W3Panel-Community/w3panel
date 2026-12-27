package databases

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"w3panel/internal/mysqladmin"
	"w3panel/internal/sqlserver"
	"w3panel/internal/stagingname"
	"w3panel/internal/store"
)

// Bases d'un site de Staging (G-451, todo_deploiement-git-staging.md, §3 et §6) : une base et ses
// propres utilisateurs SQL pour chaque base de la production, sur le même serveur. Les noms sont
// calculés (internal/stagingname) ; les mots de passe sont neufs.

// StagingUser : utilisateur SQL du Staging.
type StagingUser struct{ Name, Permissions string }

// StagingDatabase : base du Staging et base de production dont elle est la copie.
type StagingDatabase struct {
	Source   string
	Name     string
	ServerID int64
	Users    []StagingUser
	// Exists : le Staging a déjà cette base (actualisation).
	Exists bool
}

// ErrNameTaken : nom calculé déjà pris par une autre base ou un autre utilisateur SQL.
var ErrNameTaken = errors.New("name already in use")

// NameTakenError : ErrNameTaken, avec le nom de la base ou de l'utilisateur.
type NameTakenError struct{ Name string }

func (e *NameTakenError) Error() string { return e.Name + ": " + ErrNameTaken.Error() }

func (e *NameTakenError) Is(target error) bool { return target == ErrNameTaken }

// StagingDatabases : bases que doit avoir le Staging de la production productionID, noms
// contrôlés. stagingID : son site, 0 s'il n'est pas encore créé.
func (s *Service) StagingDatabases(ctx context.Context, productionID, stagingID int64) ([]StagingDatabase, error) {
	sources, err := s.SiteDatabases(ctx, productionID)
	if err != nil {
		return nil, err
	}
	out := make([]StagingDatabase, 0, len(sources))
	for _, src := range sources {
		d := StagingDatabase{Source: src.Name, ServerID: src.ServerID}
		if d.Name, err = stagingname.Database(src.Name); err != nil {
			return nil, err
		}
		if d.Users, err = s.stagingUsers(ctx, src.ID); err != nil {
			return nil, err
		}
		if cur, err := s.SiteDatabase(ctx, stagingID, "name = ?", d.Name); err == nil {
			if cur.ServerID != src.ServerID {
				return nil, fmt.Errorf("database %s: not on the same SQL server as %s", d.Name, d.Source)
			}
			d.Exists = true
			out = append(out, d)
			continue
		} else if !errors.Is(err, ErrNotFound) {
			return nil, err
		}
		if err := s.stagingNamesFree(ctx, d); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

// stagingUsers : utilisateurs du Staging d'après ceux de la base de production.
func (s *Service) stagingUsers(ctx context.Context, databaseID int64) ([]StagingUser, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT user_name, permissions FROM database_user WHERE database_id = ? ORDER BY id`, databaseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StagingUser
	for rows.Next() {
		var name string
		var u StagingUser
		if err := rows.Scan(&name, &u.Permissions); err != nil {
			return nil, err
		}
		if u.Name, err = stagingname.SQLUser(name); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// stagingNamesFree : base et utilisateurs libres, dans le panneau et sur le serveur (ErrNameTaken).
func (s *Service) stagingNamesFree(ctx context.Context, d StagingDatabase) error {
	sv, err := s.server(ctx, `id = ?`, d.ServerID)
	if err != nil {
		return err
	}
	admin, err := s.admin(ctx, sv)
	if err != nil {
		return err
	}
	defer admin.Close()
	msgs, err := s.databaseNameFree(ctx, admin, d.Name)
	if err != nil {
		return err
	}
	if len(msgs) > 0 {
		return &NameTakenError{Name: d.Name}
	}
	for _, u := range d.Users {
		if msgs, err = s.userNameFree(ctx, u.Name); err != nil {
			return err
		}
		if len(msgs) > 0 {
			return &NameTakenError{Name: u.Name}
		}
	}
	return nil
}

// likeCreator : serveur qui crée une base avec le jeu de caractères et l'interclassement d'une
// autre (MySQL/MariaDB) ; une base PostgreSQL prend ceux du serveur, comme toute base du panneau.
type likeCreator interface {
	CreateDatabaseLike(ctx context.Context, name, like string) error
}

// createLike crée la base name, vide, avec les caractéristiques de like.
func createLike(ctx context.Context, a Admin, name, like string) error {
	if c, ok := a.(likeCreator); ok && like != "" {
		return c.CreateDatabaseLike(ctx, name, like)
	}
	return a.CreateDatabase(ctx, name)
}

// CreateStagingDatabase crée une base du Staging, vide, et ses utilisateurs (password : tirage
// d'un mot de passe). Un échec retire du serveur ce qui a été créé.
func (s *Service) CreateStagingDatabase(ctx context.Context, stagingID int64, d StagingDatabase, password func() string) (err error) {
	ctx, unlock, err := s.lockSite(ctx, stagingID)
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.stagingNamesFree(ctx, d); err != nil {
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
	if err := createLike(ctx, admin, d.Name, d.Source); err != nil {
		return err
	}
	var created []string
	defer func() {
		if err == nil {
			return
		}
		undo := context.WithoutCancel(ctx) // compensation même après annulation (AE-5)
		for _, u := range created {
			_ = admin.DropUser(undo, u, d.Name)
		}
		_ = admin.DropDatabase(undo, d.Name)
	}()
	encrypted := make([]string, len(d.Users))
	for i, u := range d.Users {
		pw := password()
		if encrypted[i], err = s.Cipher.Encrypt(pw); err != nil {
			return err
		}
		if err = admin.CreateUser(ctx, u.Name, pw, u.Permissions, d.Name); err != nil {
			return err
		}
		created = append(created, u.Name)
	}
	now := store.FormatTime(s.Now())
	return s.DB.InTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO "database" (site_id, database_server_id, created_at, updated_at, name) VALUES (?, ?, ?, ?, ?)`, stagingID, d.ServerID, now, now, d.Name)
		if err != nil {
			return err
		}
		id, _ := res.LastInsertId()
		for i, u := range d.Users {
			if _, err := tx.ExecContext(ctx, `INSERT INTO database_user (database_id, created_at, updated_at, user_name, password, permissions) VALUES (?, ?, ?, ?, ?, ?)`,
				id, now, now, u.Name, encrypted[i], u.Permissions); err != nil {
				return err
			}
		}
		return nil
	})
}

// EmptyDatabase vide une base du site : supprimée puis recréée avec les caractéristiques de like,
// utilisateurs recréés avec leur mot de passe et leurs droits. L'import d'un dump remplace les
// tables qu'il contient, mais laisse les autres. Rejouable. Base d'un Staging seulement : tout autre
// nom est refusé, une base de production ne peut pas être vidée par cette fonction.
func (s *Service) EmptyDatabase(ctx context.Context, siteID int64, name, like string) error {
	if !stagingname.Reserved(name) {
		return fmt.Errorf("database %s is not a staging database", name)
	}
	ctx, unlock, err := s.lockSite(ctx, siteID)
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
	if err := admin.DropDatabase(ctx, d.Name); err != nil {
		return err
	}
	if err := createLike(ctx, admin, d.Name, like); err != nil {
		return err
	}
	return s.recreateDatabase(ctx, *d)
}

// SitePasswords : mots de passe SQL du site, en clair, pour les reconnaître dans ses fichiers.
func (s *Service) SitePasswords(ctx context.Context, siteID int64) ([]string, error) {
	conns, err := s.SiteConnections(ctx, siteID)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, c := range conns {
		if c.Password != "" {
			out = append(out, c.Password)
		}
	}
	return out, nil
}

// SiteConnection : connexion d'un utilisateur SQL du site.
type SiteConnection struct {
	Credentials
	Permissions string
}

// SiteConnections : connexions SQL du site, mots de passe déchiffrés.
func (s *Service) SiteConnections(ctx context.Context, siteID int64) ([]SiteConnection, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT du.id, du.permissions FROM database_user du JOIN "database" d ON d.id = du.database_id WHERE d.site_id = ? ORDER BY d.name, du.id`, siteID)
	if err != nil {
		return nil, err
	}
	var ids []int64
	var perms []string
	for rows.Next() {
		var id int64
		var p string
		if err := rows.Scan(&id, &p); err != nil {
			rows.Close()
			return nil, err
		}
		ids, perms = append(ids, id), append(perms, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]SiteConnection, 0, len(ids))
	for i, id := range ids {
		c, err := s.UserCredentials(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, SiteConnection{Credentials: *c, Permissions: perms[i]})
	}
	return out, nil
}

// OwnerAccount : comme ImportAccount, mais avec l'utilisateur SQL en lecture-écriture de la base :
// MariaDB rattache les vues et les déclencheurs importés au compte qui les crée, et ils cessent
// de marcher avec un compte temporaire supprimé. Base sans un tel utilisateur : compte temporaire.
func (s *Service) OwnerAccount(ctx context.Context, siteID int64, database string) ([]byte, func(context.Context) error, error) {
	conns, err := s.SiteConnections(ctx, siteID)
	if err != nil {
		return nil, nil, err
	}
	for _, c := range conns {
		if c.Database != database || c.Permissions != mysqladmin.PermReadWrite {
			continue
		}
		opts, err := ConnInput(sqlserver.Server{Engine: c.Server.Engine, Host: c.Server.Host, Port: c.Server.Port, User: c.User, Password: c.Password, CA: c.Server.CA})
		return opts, func(context.Context) error { return nil }, err
	}
	d, err := s.SiteDatabase(ctx, siteID, "name = ?", database)
	if err != nil {
		return nil, nil, err
	}
	return s.ImportAccount(ctx, d.ServerID, d.Name)
}

// sizer : serveur qui donne la taille d'une base.
type sizer interface {
	DatabaseSize(ctx context.Context, name string) (int64, error)
}

// SiteDatabasesSize : place prise par les bases du site sur leurs serveurs, en octets.
func (s *Service) SiteDatabasesSize(ctx context.Context, siteID int64) (int64, error) {
	dbs, err := s.SiteDatabases(ctx, siteID)
	if err != nil {
		return 0, err
	}
	var total int64
	for _, d := range dbs {
		sv, err := s.server(ctx, `id = ?`, d.ServerID)
		if err != nil {
			return 0, err
		}
		admin, err := s.admin(ctx, sv)
		if err != nil {
			return 0, err
		}
		if z, ok := admin.(sizer); ok {
			n, serr := z.DatabaseSize(ctx, d.Name)
			total, err = total+n, serr
		}
		admin.Close()
		if err != nil {
			return 0, err
		}
	}
	return total, nil
}
