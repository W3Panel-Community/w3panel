// Package databases : cas d'usage des bases des sites et de leurs utilisateurs
// (formulaires des bases et commandes de la CLI), partagés par le web et la
// CLI. Deux familles de moteurs (G-052) :
// MySQL/MariaDB (internal/mysqladmin) et PostgreSQL (internal/pgadmin), choisies par la
// colonne database_server.engine ; un serveur actif par famille.
package databases

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"w3panel/internal/mysqladmin"
	"w3panel/internal/pgadmin"
	"w3panel/internal/secret"
	"w3panel/internal/site"
	"w3panel/internal/sitelock"
	"w3panel/internal/sqlserver"
	"w3panel/internal/stagingname"
	"w3panel/internal/store"
	"w3panel/internal/validate"
)

// Admin : opérations sur un serveur SQL (mysqladmin.Admin, pgadmin.Admin, ou faux dans les
// tests).
type Admin interface {
	HasDatabase(ctx context.Context, name string) (bool, error)
	CreateDatabase(ctx context.Context, name string) error
	DropDatabase(ctx context.Context, name string) error
	CreateUser(ctx context.Context, user, password, perm, database string) error
	// DropUser supprime l'utilisateur ; database : sa base (PostgreSQL retire ses droits dans
	// cette base avant de supprimer le rôle ; ignoré par MySQL).
	DropUser(ctx context.Context, user, database string) error
	ReplaceUser(ctx context.Context, user, password, perm, database string) error
	// SuspendUser retire tous ses droits à l'utilisateur, bloque son compte et coupe ses
	// connexions (utilisateur sans base, freeusers.go) ; absent du serveur : rien.
	SuspendUser(ctx context.Context, user string) error
	Close() error
}

// Service regroupe les dépendances ; Open nil : OpenReal, Now : horloge des horodatages.
type Service struct {
	DB     *store.DB
	Cipher *secret.Cipher
	Open   func(ctx context.Context, s mysqladmin.Server) (Admin, error)
	// Probe : connexion d'essai des serveurs de l'administration (nil : ProbeReal).
	Probe Probe
	// OpenData : connexion aux données d'une base sous un compte temporaire (nil :
	// OpenDataReal ; module MCP, G-425).
	OpenData func(ctx context.Context, s sqlserver.Server, database string, multi bool) (DataConn, error)
	Now      func() time.Time
}

// OpenReal ouvre une vraie connexion avec le pilote du moteur (valeur par défaut de
// Service.Open).
func OpenReal(ctx context.Context, s mysqladmin.Server) (Admin, error) {
	if s.Family() == sqlserver.FamilyPostgreSQL {
		return pgadmin.Open(ctx, s)
	}
	return mysqladmin.Open(ctx, s)
}

// ErrNoServer : aucun serveur SQL actif.
var ErrNoServer = errors.New("Database server not found.")

// ErrNotFound : base ou utilisateur inconnu, ou rattaché à un autre site.
var ErrNotFound = errors.New("not found")

// Server est un serveur SQL enregistré.
type Server struct {
	ID int64
	mysqladmin.Server
}

// server charge le serveur SQL qui répond à la condition donnée.
func (s *Service) server(ctx context.Context, where string, args ...any) (*Server, error) {
	var sv Server
	var enc string
	var ca sql.NullString
	err := s.DB.QueryRowContext(ctx, `SELECT id, engine, host, port, user_name, password, certificate FROM database_server WHERE `+where+` ORDER BY id LIMIT 1`, args...).
		Scan(&sv.ID, &sv.Engine, &sv.Host, &sv.Port, &sv.User, &enc, &ca)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoServer
	}
	if err != nil {
		return nil, err
	}
	if sv.Password, err = s.Cipher.Decrypt(enc); err != nil {
		return nil, fmt.Errorf("mot de passe du serveur SQL : %w", err)
	}
	sv.CA = ca.String
	return &sv, nil
}

// familyCondition : condition SQL sur database_server.engine pour une famille.
func familyCondition(family string) string {
	if family == sqlserver.FamilyPostgreSQL {
		return `engine = '` + sqlserver.EnginePostgreSQL + `'`
	}
	return `engine <> '` + sqlserver.EnginePostgreSQL + `'`
}

// ActiveServer renvoie le serveur MySQL/MariaDB actif (ErrNoServer s'il n'y en a pas).
func (s *Service) ActiveServer(ctx context.Context) (*Server, error) {
	return s.ActiveServerFor(ctx, sqlserver.FamilyMySQL)
}

// ActiveServerFor renvoie le serveur actif d'une famille de moteurs.
func (s *Service) ActiveServerFor(ctx context.Context, family string) (*Server, error) {
	return s.server(ctx, `is_active = 1 AND `+familyCondition(family))
}

// admin ouvre l'accès d'administration au serveur SQL.
func (s *Service) admin(ctx context.Context, sv *Server) (Admin, error) {
	open := s.Open
	if open == nil {
		open = OpenReal
	}
	a, err := open(ctx, sv.Server)
	if err != nil {
		return nil, err
	}
	// Plafond de connexions des utilisateurs créés (ARC-17, connlimit.go).
	if l, ok := a.(connectionLimiter); ok {
		l.SetMaxUserConnections(s.MaxUserConnections(ctx))
	}
	return a, nil
}

var nameRe = regexp.MustCompile(`(?i)^[a-z][-a-z0-9]+$`)

// prefixRe : préfixe des noms générés par UniqueNamesFor (avec deux chiffres, 6 à 12
// caractères, G-357).
var prefixRe = regexp.MustCompile(`^[a-z]{4,8}$`)

// MinNameLength, MaxNameLength : longueurs d'un nom de base et d'un nom d'utilisateur SQL,
// choisis librement (G-341, demande de l'utilisateur du 2 déc. 2026 ; plus de préfixe imposé,
// G-310) : 6 à 12 caractères depuis G-357, comme le compte du site. Les bases et utilisateurs
// créés avant gardent leur nom.
const (
	MinNameLength = 6
	MaxNameLength = 12
)

// MsgExists : message d'unicité (base, utilisateur SQL, serveur SQL).
const MsgExists = "This value already exists."

// Violations : erreurs par champ.
type Violations map[string][]string

// add ajoute des messages de validation au champ.
func (v Violations) add(field string, msgs ...string) {
	if len(msgs) > 0 {
		v[field] = append(v[field], msgs...)
	}
}

// exists indique si la requête de comptage trouve au moins une ligne.
func (s *Service) exists(ctx context.Context, q string, arg any) (bool, error) {
	var one int
	err := s.DB.QueryRowContext(ctx, q, arg).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// ValidateDatabaseName : contraintes du nom de base (MinNameLength à MaxNameLength caractères, motif, unicité dans
// le panneau et, si admin n'est pas nil, sur ce serveur).
func (s *Service) ValidateDatabaseName(ctx context.Context, admin Admin, name string) ([]string, error) {
	msgs := validate.Check(validate.Of(name), validate.NotBlank, validate.MinLength(MinNameLength), validate.MaxLength(MaxNameLength), validate.Matches(nameRe))
	if stagingname.Reserved(name) { // préfixe réservé aux Staging (staging.go, G-451)
		msgs = []string{stagingname.MsgReserved}
	}
	if len(msgs) > 0 {
		return msgs, nil
	}
	return s.databaseNameFree(ctx, admin, name)
}

// databaseNameFree : nom de base libre dans le panneau et, si admin n'est pas nil, sur ce serveur.
func (s *Service) databaseNameFree(ctx context.Context, admin Admin, name string) ([]string, error) {
	if ok, err := s.exists(ctx, `SELECT 1 FROM "database" WHERE name = ?`, name); err != nil || ok {
		return []string{MsgExists}, err
	}
	if admin != nil {
		if ok, err := admin.HasDatabase(ctx, name); err != nil || ok {
			return []string{MsgExists}, err
		}
	}
	return nil, nil
}

// ValidateUserName : contraintes du nom d'utilisateur SQL (MinNameLength à MaxNameLength caractères, motif, nom non
// réservé, unicité sur tous les sites).
func (s *Service) ValidateUserName(ctx context.Context, name string) ([]string, error) {
	msgs := validate.Check(validate.Of(name), validate.NotBlank, validate.MinLength(MinNameLength), validate.MaxLength(MaxNameLength), validate.Matches(nameRe))
	if stagingname.Reserved(name) { // préfixe réservé aux Staging (staging.go, G-451)
		msgs = []string{stagingname.MsgReserved}
	}
	if len(msgs) > 0 {
		return msgs, nil
	}
	return s.userNameFree(ctx, name)
}

// userNameTaken : nom d'un utilisateur SQL enregistré, avec ou sans base (freeusers.go).
const userNameTaken = `SELECT 1 FROM database_user WHERE user_name = ?1 UNION ALL SELECT 1 FROM w3panel_database_free_user WHERE user_name = ?1`

// userNameFree : nom d'utilisateur SQL non réservé et libre (tous les sites et leurs comptes).
func (s *Service) userNameFree(ctx context.Context, name string) ([]string, error) {
	if reserved, err := s.ReservedUserName(ctx, name); err != nil || reserved {
		return []string{MsgReservedUser}, err
	}
	if ok, err := s.exists(ctx, userNameTaken, name); err != nil || ok {
		return []string{MsgExists}, err
	}
	// Jamais le nom du compte Linux d'un site (LP-AUDIT-219) : le préfixe n'étant pas délimité,
	// le site « examplefr » pouvait créer l'utilisateur SQL « examplefrshop », compte d'un autre
	// client (règle de G-219 : un utilisateur SQL ne porte jamais le nom d'un compte).
	if ok, err := s.exists(ctx, `SELECT 1 FROM site WHERE user = ? COLLATE NOCASE`, name); err != nil || ok {
		return []string{MsgReservedUser}, err
	}
	return nil, nil
}

// MsgReservedUser : nom d'utilisateur SQL réservé (G-309).
const MsgReservedUser = "This user name is reserved."

// reservedUserNames : comptes des moteurs et de W3Panel, refusés comme utilisateur de base
// d'un site quelle que soit la casse (G-309, demande de l'utilisateur du 29 nov. 2026 :
// « interdire de créer un utilisateur root comme utilisateur d'une base de donnée »). Un
// utilisateur de site est créé en « <nom>@'%' » et supprimé par « DROP USER <nom>@'%' » : un
// « root@'%' » s'ajouterait à côté du vrai root, et la suppression d'un utilisateur du même nom
// qu'un compte d'administration toucherait ce compte.
var reservedUserNames = map[string]bool{
	"root": true, "mysql": true, "mariadb": true, "debian-sys-maint": true, // MariaDB et MySQL, Debian
	"postgres": true, "public": true, // PostgreSQL (PUBLIC : pseudo-rôle de tous les rôles)
	"w3panel": true, // compte d'administration de W3Panel (MariaDB : w3panel-install ; PostgreSQL : rootop.PanelPostgresRole)
}

// ReservedUserName : nom réservé (liste fixe, préfixe des comptes d'import temporaires, ou
// compte d'administration d'un serveur SQL enregistré dans le panneau), quelle que soit la casse.
func (s *Service) ReservedUserName(ctx context.Context, name string) (bool, error) {
	lower := strings.ToLower(name)
	if reservedUserNames[lower] || strings.HasPrefix(lower, importAccountPrefix) {
		return true, nil
	}
	return s.exists(ctx, `SELECT 1 FROM database_server WHERE LOWER(user_name) = ?`, lower)
}

// MinPasswordLength : longueur minimale du mot de passe d'un utilisateur de base (12, demande
// de l'utilisateur du 17 nov. 2026 ; 8 auparavant).
const MinPasswordLength = 12

// ErrSameName : nom d'utilisateur identique au nom de la base (refusé à la création d'une base).
const ErrSameName = "The database user name must be different from the database name."

// ValidatePassword : 12 à 40 caractères, sans caractère de contrôle ASCII.
func ValidatePassword(p string) []string {
	msgs := validate.Check(validate.Of(p), validate.NotBlank, validate.MinLength(MinPasswordLength), validate.MaxLength(40))
	for _, c := range p {
		if c < 0x20 || c == 0x7f {
			return append(msgs, validate.MsgNotValid)
		}
	}
	return msgs
}

// AddDatabase : base MySQL/MariaDB (AddDatabaseOn).
// lockSite : verrou du site siteID, site relu dessous (OPS-07, G-376) : une base ou un utilisateur
// SQL créé pendant la suppression du site restait orphelin sur le serveur. Pris par la création
// et la suppression d'une base, l'ajout, la modification et la suppression d'un utilisateur ; un appel imbriqué (création d'un
// site WordPress, suppression du site) ne le reprend pas.
func (s *Service) lockSite(ctx context.Context, siteID int64) (context.Context, func(), error) {
	st, err := site.Repo{DB: s.DB}.ByID(ctx, siteID)
	if err != nil {
		return ctx, nil, err
	}
	if st == nil {
		return ctx, nil, sitelock.ErrGone
	}
	return site.Repo{DB: s.DB}.Lock(ctx, st)
}

func (s *Service) AddDatabase(ctx context.Context, siteID int64, name, user, password string) (Violations, error) {
	return s.AddDatabaseOn(ctx, sqlserver.FamilyMySQL, siteID, name, user, password)
}

// AddDatabaseOn : base et utilisateur en lecture-écriture sur le serveur actif de la famille,
// puis enregistrement. Si l'enregistrement échoue, base et utilisateur sont retirés du
// serveur. Interclassement du serveur (AddDatabaseCollate pour en choisir un).
func (s *Service) AddDatabaseOn(ctx context.Context, family string, siteID int64, name, user, password string) (Violations, error) {
	return s.AddDatabaseCollate(ctx, family, siteID, name, user, password, "")
}

// collationCreator : serveur qui crée une base avec un interclassement (MySQL/MariaDB).
type collationCreator interface {
	CreateDatabaseCollate(ctx context.Context, name, collation string) error
}

// AddDatabaseCollate : AddDatabaseOn avec l'interclassement de la base (liste
// mysqladmin.Collations, MySQL/MariaDB seulement ; "" : défaut du serveur).
//
// Utilisateurs sans base du site, sur le même serveur (G-465) : ceux d'une base supprimée du même
// nom sont rendus d'office, et user et password peuvent alors rester vides ; user peut désigner
// l'un des utilisateurs sans base, qui garde ses droits et, si password est vide, son mot de passe.
func (s *Service) AddDatabaseCollate(ctx context.Context, family string, siteID int64, name, user, password, collation string) (Violations, error) {
	if !sqlserver.ValidFamily(family) {
		return Violations{"engine": {validate.MsgChoice}}, nil
	}
	if collation != "" && (family != sqlserver.FamilyMySQL || !mysqladmin.ValidCollation(collation)) {
		return Violations{"collation": {validate.MsgChoice}}, nil
	}
	ctx, unlock, err := s.lockSite(ctx, siteID) // OPS-07, G-376
	if err != nil {
		return nil, err
	}
	defer unlock()
	sv, err := s.ActiveServerFor(ctx, family)
	if err != nil {
		return nil, err
	}
	admin, err := s.admin(ctx, sv)
	if err != nil {
		return nil, err
	}
	defer admin.Close()
	v := Violations{}
	msgs, err := s.ValidateDatabaseName(ctx, admin, name)
	if err != nil {
		return nil, err
	}
	v.add("name", msgs...)
	free, err := FreeUsers(ctx, s.DB, siteID)
	if err != nil {
		return nil, err
	}
	var named *FreeUser
	var returned []FreeUser // utilisateurs de la base supprimée du même nom
	for _, u := range free {
		switch {
		case u.ServerID != sv.ID:
		case u.UserName == user:
			named = &u
		case u.LastDatabase == name:
			returned = append(returned, u)
		}
	}
	if user != "" || password != "" || len(returned) == 0 { // mot de passe sans nom : refusé
		msgs = nil
		if named == nil {
			if msgs, err = s.ValidateUserName(ctx, user); err != nil {
				return nil, err
			}
		}
		v.add("userName", msgs...)
		// Nom d'utilisateur et nom de base distincts (demande de l'utilisateur du 17 nov. 2026).
		if len(msgs) == 0 && strings.EqualFold(strings.TrimSpace(name), strings.TrimSpace(user)) {
			v.add("userName", ErrSameName)
		}
		if named == nil || password != "" {
			v.add("userPassword", ValidatePassword(password)...)
		}
	}
	if len(v) > 0 {
		return v, nil
	}
	var accounts []account
	if named != nil {
		a, err := s.freeAccount(*named, password, "")
		if err != nil {
			return nil, err
		}
		accounts = append(accounts, a)
	} else if user != "" {
		a, err := s.newAccount(user, password, mysqladmin.PermReadWrite)
		if err != nil {
			return nil, err
		}
		accounts = append(accounts, a)
	}
	for _, u := range returned {
		a, err := s.freeAccount(u, "", "")
		if err != nil {
			return nil, err
		}
		accounts = append(accounts, a)
	}
	if collation == "" {
		err = admin.CreateDatabase(ctx, name)
	} else if cc, ok := admin.(collationCreator); ok {
		err = cc.CreateDatabaseCollate(ctx, name, collation)
	} else {
		err = errors.New("ce serveur ne choisit pas l'interclassement d'une base")
	}
	if err != nil {
		return nil, err
	}
	granted := 0
	undo := func() {
		for _, a := range accounts[:granted] {
			a.undo(ctx, admin, name)
		}
		_ = admin.DropDatabase(context.WithoutCancel(ctx), name) // même après annulation (AE-5)
	}
	for _, a := range accounts {
		if err := a.grant(ctx, admin, name); err != nil {
			if a.freeID != 0 {
				granted++ // compte peut-être déjà rendu : bloqué de nouveau
			}
			undo()
			return nil, err
		}
		granted++
	}
	now := store.FormatTime(s.Now())
	err = s.DB.InTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO "database" (site_id, database_server_id, created_at, updated_at, name) VALUES (?, ?, ?, ?, ?)`, siteID, sv.ID, now, now, name)
		if err != nil {
			return err
		}
		dbID, _ := res.LastInsertId()
		for _, a := range accounts {
			if err := a.record(ctx, tx, dbID, now); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		undo()
		return nil, err
	}
	return nil, nil
}

// Database est une base enregistrée d'un site.
type Database struct {
	ID       int64
	Name     string
	ServerID int64
}

// SiteDatabase renvoie la base du site qui répond à la condition where (ErrNotFound si elle
// est absente ou appartient à un autre site).
func (s *Service) SiteDatabase(ctx context.Context, siteID int64, where string, arg any) (*Database, error) {
	var d Database
	err := s.DB.QueryRowContext(ctx, `SELECT id, name, database_server_id FROM "database" WHERE site_id = ? AND `+where, siteID, arg).Scan(&d.ID, &d.Name, &d.ServerID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &d, err
}

// userNames liste les utilisateurs SQL d'une base.
func (s *Service) userNames(ctx context.Context, dbID int64) ([]string, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT user_name FROM database_user WHERE database_id = ?`, dbID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// AddUser crée un utilisateur sur la base du site. Un nom déjà enregistré (tous sites) est
// refusé : le PHP supprimait puis recréait le compte, ce qui permettait de prendre celui
// d'un autre site. Exception : le nom d'un utilisateur sans base du même site, sur le serveur de
// cette base (G-465), qui est rattaché ; password vide : mot de passe gardé.
func (s *Service) AddUser(ctx context.Context, siteID, databaseID int64, user, password, perm string) (Violations, error) {
	ctx, unlock, err := s.lockSite(ctx, siteID) // OPS-07, G-376
	if err != nil {
		return nil, err
	}
	defer unlock()
	v := Violations{}
	var free *FreeUser
	d, err := s.SiteDatabase(ctx, siteID, "id = ?", databaseID)
	if errors.Is(err, ErrNotFound) {
		v.add("database", validate.MsgChoice)
	} else if err != nil {
		return nil, err
	} else if free, err = s.freeUserOn(ctx, siteID, d.ServerID, user); err != nil {
		return nil, err
	}
	if free == nil {
		msgs, err := s.ValidateUserName(ctx, user)
		if err != nil {
			return nil, err
		}
		v.add("userName", msgs...)
	}
	if free == nil || password != "" {
		v.add("password", ValidatePassword(password)...)
	}
	if perm != mysqladmin.PermReadWrite && perm != mysqladmin.PermReadOnly {
		v.add("permissions", validate.MsgChoice)
	}
	if len(v) > 0 {
		return v, nil
	}
	var a account
	if free != nil {
		a, err = s.freeAccount(*free, password, perm)
	} else {
		a, err = s.newAccount(user, password, perm)
	}
	if err != nil {
		return nil, err
	}
	sv, err := s.server(ctx, `id = ?`, d.ServerID)
	if err != nil {
		return nil, err
	}
	admin, err := s.admin(ctx, sv)
	if err != nil {
		return nil, err
	}
	defer admin.Close()
	if err := a.grant(ctx, admin, d.Name); err != nil {
		if a.freeID != 0 {
			a.undo(ctx, admin, d.Name)
		}
		return nil, err
	}
	now := store.FormatTime(s.Now())
	if err := s.DB.InTx(ctx, func(tx *sql.Tx) error { return a.record(ctx, tx, d.ID, now) }); err != nil {
		a.undo(ctx, admin, d.Name)
		return nil, err
	}
	return nil, nil
}

// User est un utilisateur SQL d'un site.
type User struct {
	ID          int64
	UserName    string
	Permissions string
	Database    Database
}

// SiteUser renvoie l'utilisateur s'il appartient à une base du site (le PHP ne
// vérifiait pas le site pour la modification : S7).
func (s *Service) SiteUser(ctx context.Context, siteID int64, userName string) (*User, error) {
	var u User
	err := s.DB.QueryRowContext(ctx, `SELECT du.id, du.user_name, du.permissions, d.id, d.name, d.database_server_id
		FROM database_user du JOIN "database" d ON d.id = du.database_id WHERE d.site_id = ? AND du.user_name = ?`, siteID, userName).
		Scan(&u.ID, &u.UserName, &u.Permissions, &u.Database.ID, &u.Database.Name, &u.Database.ServerID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &u, err
}

// EditUser change mot de passe et droits (suppression puis recréation du compte, comme le
// PHP), sur le serveur de la base de l'utilisateur.
func (s *Service) EditUser(ctx context.Context, siteID int64, userName, password, perm string) (Violations, error) {
	ctx, unlock, err := s.lockSite(ctx, siteID) // ARC2-043
	if err != nil {
		return nil, err
	}
	defer unlock()
	u, err := s.SiteUser(ctx, siteID, userName)
	if err != nil {
		return nil, err
	}
	v := Violations{}
	v.add("password", ValidatePassword(password)...)
	if perm != mysqladmin.PermReadWrite && perm != mysqladmin.PermReadOnly {
		v.add("permissions", validate.MsgChoice)
	}
	if len(v) > 0 {
		return v, nil
	}
	sv, err := s.server(ctx, `id = ?`, u.Database.ServerID)
	if err != nil {
		return nil, err
	}
	admin, err := s.admin(ctx, sv)
	if err != nil {
		return nil, err
	}
	defer admin.Close()
	enc, err := s.Cipher.Encrypt(password)
	if err != nil {
		return nil, err
	}
	if err := admin.ReplaceUser(ctx, u.UserName, password, perm, u.Database.Name); err != nil {
		return nil, err
	}
	_, err = s.DB.ExecContext(ctx, `UPDATE database_user SET password = ?, permissions = ?, updated_at = ? WHERE id = ?`, enc, perm, store.FormatTime(s.Now()), u.ID)
	return nil, err
}

// DeleteUser supprime l'utilisateur, avec ou sans base, de son serveur, puis l'enregistrement.
func (s *Service) DeleteUser(ctx context.Context, siteID int64, userName string) error {
	ctx, unlock, err := s.lockSite(ctx, siteID) // ARC2-043
	if err != nil {
		return err
	}
	defer unlock()
	u, err := s.SiteUser(ctx, siteID, userName)
	if errors.Is(err, ErrNotFound) {
		free, err := s.FreeUser(ctx, siteID, userName)
		if err != nil {
			return err
		}
		return s.deleteFreeUser(ctx, *free)
	}
	if err != nil {
		return err
	}
	sv, err := s.server(ctx, `id = ?`, u.Database.ServerID)
	if err != nil {
		return err
	}
	admin, err := s.admin(ctx, sv)
	if err != nil {
		return err
	}
	defer admin.Close()
	if err := admin.DropUser(ctx, u.UserName, u.Database.Name); err != nil {
		return err
	}
	_, err = s.DB.ExecContext(ctx, `DELETE FROM database_user WHERE id = ?`, u.ID)
	return err
}

// SiteDatabases renvoie les bases d'un site (choix « Database » du formulaire, par nom).
func (s *Service) SiteDatabases(ctx context.Context, siteID int64) ([]Database, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, name, database_server_id FROM "database" WHERE site_id = ? ORDER BY name ASC`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Database
	for rows.Next() {
		var d Database
		if err := rows.Scan(&d.ID, &d.Name, &d.ServerID); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// DeleteSiteDatabases supprime toutes les bases d'un site et tous ses utilisateurs SQL, avec ou
// sans base (suppression du site).
func (s *Service) DeleteSiteDatabases(ctx context.Context, siteID int64) error {
	dbs, err := s.SiteDatabases(ctx, siteID)
	if err != nil {
		return err
	}
	for _, d := range dbs {
		if err := s.deleteDatabase(ctx, siteID, d.Name, false); err != nil {
			return err
		}
	}
	free, err := FreeUsers(ctx, s.DB, siteID)
	if err != nil {
		return err
	}
	for _, u := range free {
		if err := s.deleteFreeUser(ctx, u); err != nil {
			return err
		}
	}
	return nil
}

// UniqueNames : noms de base et d'utilisateur SQL d'un site WordPress, dans les longueurs
// permises (G-341, G-357) : « wpdb01 », « wpdb02 »… pour la base et « wpus01 », « wpus02 »…
// pour l'utilisateur, les premiers libres (base libre sur le serveur actif et dans le panneau ;
// utilisateur libre dans le panneau, non réservé, distinct d'un compte de site).
func (s *Service) UniqueNames(ctx context.Context) (dbName, userName string, err error) {
	return s.UniqueNamesFor(ctx, sqlserver.FamilyMySQL, "wpdb", "wpus")
}

// UniqueNamesFor : UniqueNames sur le serveur actif d'une famille, avec les préfixes donnés
// (« dolidb01 » et « dolius01 » pour Dolibarr) ; préfixe de 4 à 8 lettres minuscules.
func (s *Service) UniqueNamesFor(ctx context.Context, family, dbPrefix, userPrefix string) (dbName, userName string, err error) {
	for _, p := range []string{dbPrefix, userPrefix} {
		if !prefixRe.MatchString(p) {
			return "", "", fmt.Errorf("préfixe de nom %q invalide", p)
		}
	}
	sv, err := s.ActiveServerFor(ctx, family)
	if err != nil {
		return "", "", err
	}
	admin, err := s.admin(ctx, sv)
	if err != nil {
		return "", "", err
	}
	defer admin.Close()
	for i := 1; i <= 9999 && dbName == ""; i++ {
		n := fmt.Sprintf("%s%02d", dbPrefix, i)
		used, err := s.exists(ctx, `SELECT 1 FROM "database" WHERE name = ?`, n)
		if err == nil && !used {
			used, err = admin.HasDatabase(ctx, n)
		}
		if err != nil {
			return "", "", err
		}
		if !used {
			dbName = n
		}
	}
	for i := 1; i <= 9999 && userName == ""; i++ {
		n := fmt.Sprintf("%s%02d", userPrefix, i)
		used, err := s.exists(ctx, userNameTaken, n)
		if err == nil && !used {
			used, err = s.exists(ctx, `SELECT 1 FROM site WHERE user = ? COLLATE NOCASE`, n)
		}
		if err == nil && !used {
			used, err = s.ReservedUserName(ctx, n)
		}
		if err != nil {
			return "", "", err
		}
		if !used {
			userName = n
		}
	}
	if dbName == "" || userName == "" {
		return "", "", fmt.Errorf("plus de nom libre pour une base %s", dbPrefix)
	}
	return dbName, userName, nil
}

// Credentials : identifiants d'un utilisateur SQL, pour la connexion automatique d'Adminer.
type Credentials struct {
	SiteDomain string
	User       string
	Password   string
	Database   string
	Server     *Server
}

// UserCredentials renvoie l'utilisateur SQL userID, son mot de passe déchiffré, sa base et
// le serveur de cette base (le PHP prenait le serveur actif, faux si la base est sur un
// autre serveur). Le contrôle d'accès au site reste à la charge de l'appelant.
func (s *Service) UserCredentials(ctx context.Context, userID int64) (*Credentials, error) {
	var c Credentials
	var enc string
	var serverID int64
	err := s.DB.QueryRowContext(ctx, `SELECT du.user_name, du.password, d.name, d.database_server_id, st.domain_name
		FROM database_user du JOIN "database" d ON d.id = du.database_id JOIN site st ON st.id = d.site_id
		WHERE du.id = ?`, userID).Scan(&c.User, &enc, &c.Database, &serverID, &c.SiteDomain)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if c.Password, err = s.Cipher.Decrypt(enc); err != nil {
		return nil, fmt.Errorf("mot de passe de l'utilisateur SQL %s : %w", c.User, err)
	}
	if c.Server, err = s.ServerByID(ctx, serverID); err != nil {
		return nil, err
	}
	return &c, nil
}

// PasswordHint : rappel (secret.Hint : points et 3 derniers caractères) du mot de passe
// enregistré de l'utilisateur SQL userID (table "database_user", ou "database_free_user" sans base) ou du serveur SQL id (table
// database_server), pour le champ laissé vide ; vide si absent ou illisible.
func (s *Service) PasswordHint(ctx context.Context, table string, id int64) string {
	query := map[string]string{
		"database_user":      `SELECT password FROM database_user WHERE id = ?`,
		"database_free_user": `SELECT password FROM w3panel_database_free_user WHERE id = ?`,
		"database_server":    `SELECT password FROM database_server WHERE id = ?`,
	}[table]
	var enc sql.NullString
	if query == "" || s.Cipher == nil || s.DB.QueryRowContext(ctx, query, id).Scan(&enc) != nil || enc.String == "" {
		return ""
	}
	v, err := s.Cipher.Decrypt(enc.String)
	if err != nil {
		return ""
	}
	return secret.Hint(v)
}

// RecreateSiteDatabases recrée sur leurs serveurs SQL les bases et les utilisateurs d'un site
// connus du panneau (reconstruction après la perte du serveur, LP-AUDIT-181) : base absente
// créée vide ; chaque utilisateur recréé avec son mot de passe enregistré (déchiffré) et ses
// droits. Les données reviennent ensuite par la restauration de l'archive du site (dumps).
// Rend les noms des bases recréées ; une base en échec n'arrête pas les autres.
func (s *Service) RecreateSiteDatabases(ctx context.Context, siteID int64) (created []string, err error) {
	dbs, err := s.SiteDatabases(ctx, siteID)
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, d := range dbs {
		if e := s.recreateDatabase(ctx, d); e != nil {
			errs = append(errs, fmt.Errorf("%s : %w", d.Name, e))
			continue
		}
		created = append(created, d.Name)
	}
	return created, errors.Join(errs...)
}

// recreateDatabase : une base et ses utilisateurs.
func (s *Service) recreateDatabase(ctx context.Context, d Database) error {
	sv, err := s.server(ctx, `id = ?`, d.ServerID)
	if err != nil {
		return err
	}
	a, err := s.admin(ctx, sv)
	if err != nil {
		return err
	}
	defer a.Close()
	if ok, err := a.HasDatabase(ctx, d.Name); err != nil {
		return err
	} else if !ok {
		if err := a.CreateDatabase(ctx, d.Name); err != nil {
			return err
		}
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT user_name, password, permissions FROM database_user WHERE database_id = ? ORDER BY user_name`, d.ID)
	if err != nil {
		return err
	}
	type user struct{ name, enc, perm string }
	var users []user
	for rows.Next() {
		var u user
		if err := rows.Scan(&u.name, &u.enc, &u.perm); err != nil {
			rows.Close()
			return err
		}
		users = append(users, u)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, u := range users {
		password, err := s.Cipher.Decrypt(u.enc)
		if err != nil {
			return fmt.Errorf("mot de passe de %s : %w", u.name, err)
		}
		if err := a.ReplaceUser(ctx, u.name, password, u.perm, d.Name); err != nil {
			return fmt.Errorf("utilisateur %s : %w", u.name, err)
		}
	}
	return nil
}
