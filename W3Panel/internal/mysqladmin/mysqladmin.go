// Package mysqladmin administre les bases et utilisateurs MySQL/MariaDB des sites :
//   - noms de bases et d'utilisateurs validés par liste blanche avant usage, bases entre
//     accents graves ;
//   - nom de compte et mot de passe passés en paramètres (échappés par le pilote, qui tient
//     compte de NO_BACKSLASH_ESCAPES), jamais par sprintf + addslashes ;
//   - MySQL 8.4 et plus : greffon d'authentification par défaut (mysql_native_password y
//     est désactivé) ;
//   - certificat d'autorité : certificat du serveur vérifié.
package mysqladmin

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/go-sql-driver/mysql"

	"w3panel/internal/sqlserver"
)

// Moteurs (Connection::ENGINE_*).
const (
	EngineMySQL   = sqlserver.EngineMySQL
	EngineMariaDB = sqlserver.EngineMariaDB
)

// Permissions d'un utilisateur (DatabaseUser::PERMISSIONS_*).
const (
	PermReadWrite = sqlserver.PermReadWrite
	PermReadOnly  = sqlserver.PermReadOnly
	PermData      = sqlserver.PermData
	PermTables    = sqlserver.PermTables
)

// nameRe : contrainte Regex des entités Database et DatabaseUser.
var nameRe = regexp.MustCompile(`(?i)^[a-z][-a-z0-9]+$`)

// ErrInvalidName : nom refusé (jamais transmis au serveur).
var ErrInvalidName = errors.New("nom de base ou d'utilisateur invalide")

// checkName vérifie un nom de base ou d'utilisateur SQL.
func checkName(n string) error {
	if !nameRe.MatchString(n) || len(n) > 64 {
		return fmt.Errorf("%w : %q", ErrInvalidName, n)
	}
	return nil
}

// quoteIdent cite un identifiant MySQL entre accents graves.
func quoteIdent(n string) string { return "`" + strings.ReplaceAll(n, "`", "``") + "`" }

// grantDB : nom de base d'un GRANT. « _ » et « % » y sont des jokers (une base « a_b » donnerait
// des droits sur « aXb ») : échappés par précaution (G-310), même si nameRe les refuse.
func grantDB(n string) string {
	return quoteIdent(strings.NewReplacer(`\`, `\\`, "_", `\_`, "%", `\%`).Replace(n))
}

// Execer : sous-ensemble de *sql.DB utilisé (remplaçable dans les tests).
type Execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// Server : paramètres de connexion d'un serveur (sqlserver.Server, commun aux moteurs).
type Server = sqlserver.Server

// Admin exécute les opérations sur un serveur.
type Admin struct {
	DB      Execer
	Engine  string
	Version string // innodb_version réduit à « majeur.mineur » (gardé entier si le mineur vaut 0)
	// MaxUserConnections : connexions simultanées d'un utilisateur créé par CreateUser (0 : sans
	// plafond). Réglé par le service des bases depuis Paramètres > Resources (ARC-17).
	MaxUserConnections int
	closer             func() error
}

// DefaultMaxUserConnections : plafond par défaut des connexions simultanées d'un utilisateur SQL
// d'un site (ARC-17 de l'audit du 3 déc. 2026, choix de l'utilisateur) : un site emballé ne prend
// plus toutes les connexions du serveur (max_connections, 151 par défaut) aux dépens des autres.
const DefaultMaxUserConnections = 30

// MaxUserConnectionsLimit : plafond le plus haut accepté par le réglage.
const MaxUserConnectionsLimit = 10000

// SetMaxUserConnections règle MaxUserConnections (interface du service des bases).
func (a *Admin) SetMaxUserConnections(n int) { a.MaxUserConnections = n }

// LimitUserConnections pose le plafond n (0 : aucun) sur un utilisateur existant, sans toucher à
// son mot de passe ni à ses droits ; utilisateur absent du serveur : rien.
func (a *Admin) LimitUserConnections(ctx context.Context, user string, n int) error {
	if err := checkName(user); err != nil {
		return err
	}
	if n < 0 || n > MaxUserConnectionsLimit {
		return fmt.Errorf("plafond de connexions hors des bornes : %d", n)
	}
	if found, err := a.hasUser(ctx, user); err != nil || !found {
		return err
	}
	_, err := a.DB.ExecContext(ctx, "ALTER USER ?@'%' WITH MAX_USER_CONNECTIONS "+strconv.Itoa(n), user)
	return err
}

// hasUser indique si le compte user@'%' existe sur le serveur.
func (a *Admin) hasUser(ctx context.Context, user string) (bool, error) {
	rows, err := a.DB.QueryContext(ctx, "SELECT 1 FROM mysql.user WHERE User = ? AND Host = '%'", user)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	return rows.Next(), rows.Err()
}

var tlsSeq atomic.Int64

// Open se connecte (délai 10 s, comme PDO::ATTR_TIMEOUT du PHP) et lit moteur et version.
// Avec s.CA, la connexion passe en TLS 1.2 minimum et vérifie le certificat du serveur.
func Open(ctx context.Context, s Server) (*Admin, error) {
	db, closer, err := openDB(ctx, s, "", false, 60*time.Second)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(2)
	a := &Admin{DB: db, closer: closer}
	if err := a.detect(ctx); err != nil {
		a.Close()
		return nil, err
	}
	return a, nil
}

// openDB ouvre et essaie une connexion, par le socket Unix pour le serveur de la machine
// (sqlserver.Server.Local, G-508), par TCP pour les autres (base database, vide : aucune ; multi : plusieurs
// instructions par requête). closer ferme et retire la configuration TLS enregistrée.
func openDB(ctx context.Context, s Server, database string, multi bool, rw time.Duration) (*sql.DB, func() error, error) {
	cfg := mysql.NewConfig()
	cfg.User, cfg.Passwd, cfg.DBName = s.User, s.Password, database
	cfg.Net, cfg.Addr = "tcp", net.JoinHostPort(s.Host, strconv.Itoa(s.Port))
	if s.Local() {
		cfg.Net, cfg.Addr = "unix", sqlserver.MySQLSocket()
	}
	cfg.Timeout, cfg.ReadTimeout, cfg.WriteTimeout = 10*time.Second, rw, rw
	cfg.InterpolateParams = true // CREATE USER / GRANT ne se préparent pas partout
	cfg.MultiStatements = multi
	if s.CA != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(s.CA)) {
			return nil, nil, errors.New("certificat d'autorité du serveur SQL illisible")
		}
		name := fmt.Sprintf("w3panel-%d", tlsSeq.Add(1))
		if err := mysql.RegisterTLSConfig(name, &tls.Config{RootCAs: pool, ServerName: s.Host, MinVersion: tls.VersionTLS12}); err != nil {
			return nil, nil, err
		}
		cfg.TLSConfig = name
	}
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		return nil, nil, err
	}
	db := sql.OpenDB(connector)
	// Configuration TLS enregistrée globalement par le pilote : retirée à la fermeture (sinon
	// une entrée de plus à chaque connexion avec certificat).
	closer := func() error {
		err := db.Close()
		if cfg.TLSConfig != "" {
			mysql.DeregisterTLSConfig(cfg.TLSConfig)
		}
		return err
	}
	if err := db.PingContext(ctx); err != nil {
		closer()
		return nil, nil, fmt.Errorf("serveur SQL %s : %w", cfg.Addr, err)
	}
	return db, closer, nil
}

// Close ferme la connexion.
func (a *Admin) Close() error {
	if a.closer != nil {
		return a.closer()
	}
	return nil
}

// variable lit une variable du serveur MySQL (SHOW VARIABLES).
func (a *Admin) variable(ctx context.Context, name string) (string, error) {
	rows, err := a.DB.QueryContext(ctx, "SHOW VARIABLES LIKE ?", name)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var k, v string
	if rows.Next() {
		if err := rows.Scan(&k, &v); err != nil {
			return "", err
		}
	}
	return v, rows.Err()
}

var versionRe = regexp.MustCompile(`^(\d+)(?:\.(\d+))?`)

// detect : Connection::getEngine (« maria » dans version) et getVersion (innodb_version).
func (a *Admin) detect(ctx context.Context) error {
	v, err := a.variable(ctx, "version")
	if err != nil {
		return err
	}
	a.Engine = EngineMySQL
	if strings.Contains(strings.ToLower(v), "maria") {
		a.Engine = EngineMariaDB
	}
	iv, err := a.variable(ctx, "innodb_version")
	if err != nil {
		return err
	}
	a.Version = iv
	if m := versionRe.FindStringSubmatch(iv); m != nil && m[2] != "" && m[2] != "0" {
		a.Version = m[1] + "." + m[2]
	}
	return nil
}

// Databases : SHOW DATABASES.
func (a *Admin) Databases(ctx context.Context) ([]string, error) {
	rows, err := a.DB.QueryContext(ctx, "SHOW DATABASES")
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

// HasDatabase indique si la base existe sur le serveur.
func (a *Admin) HasDatabase(ctx context.Context, name string) (bool, error) {
	dbs, err := a.Databases(ctx)
	if err != nil {
		return false, err
	}
	for _, d := range dbs {
		if d == name {
			return true, nil
		}
	}
	return false, nil
}

// CreateDatabase crée la base si elle n'existe pas.
func (a *Admin) CreateDatabase(ctx context.Context, name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	_, err := a.DB.ExecContext(ctx, "CREATE DATABASE IF NOT EXISTS "+quoteIdent(name))
	return err
}

// Collations : interclassements proposés à la création d'une base (les plus courants ; liste
// fermée, seule source des valeurs écrites dans la requête). Le jeu de caractères est la partie
// avant le premier « _ ». utf8mb4_uca1400_ai_ci : MariaDB 10.10 et suivants (défaut de MariaDB
// 11.8) ; utf8mb4_0900_ai_ci : MySQL 8 seulement ; un serveur qui ne connaît pas
// l'interclassement refuse la création avec son message.
var Collations = []string{
	"utf8mb4_unicode_ci", "utf8mb4_general_ci", "utf8mb4_unicode_520_ci", "utf8mb4_uca1400_ai_ci",
	"utf8mb4_0900_ai_ci", "utf8mb4_bin", "utf8mb3_general_ci", "latin1_swedish_ci",
}

// ValidCollation : interclassement de la liste proposée.
func ValidCollation(c string) bool {
	for _, v := range Collations {
		if v == c {
			return true
		}
	}
	return false
}

// CreateDatabaseCollate crée la base avec un interclassement de la liste (et son jeu de
// caractères) ; "" : défaut du serveur (CreateDatabase).
func (a *Admin) CreateDatabaseCollate(ctx context.Context, name, collation string) error {
	if collation == "" {
		return a.CreateDatabase(ctx, name)
	}
	if err := checkName(name); err != nil {
		return err
	}
	if !ValidCollation(collation) {
		return fmt.Errorf("interclassement %q hors de la liste", collation)
	}
	charset, _, _ := strings.Cut(collation, "_")
	_, err := a.DB.ExecContext(ctx, "CREATE DATABASE IF NOT EXISTS "+quoteIdent(name)+" CHARACTER SET "+charset+" COLLATE "+collation)
	return err
}

// charsetRe : nom de jeu de caractères ou d'interclassement rendu par le serveur.
var charsetRe = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

// CreateDatabaseLike crée la base avec le jeu de caractères et l'interclassement par défaut de la
// base like : un dump ne les porte pas, et les tables créées ensuite en dépendent (G-451).
func (a *Admin) CreateDatabaseLike(ctx context.Context, name, like string) error {
	if err := checkName(name); err != nil {
		return err
	}
	rows, err := a.DB.QueryContext(ctx, "SELECT DEFAULT_CHARACTER_SET_NAME, DEFAULT_COLLATION_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = ?", like)
	if err != nil {
		return err
	}
	var charset, collation string
	if rows.Next() {
		err = rows.Scan(&charset, &collation)
	}
	rows.Close()
	if err = errors.Join(err, rows.Err()); err != nil {
		return err
	}
	if !charsetRe.MatchString(charset) || !charsetRe.MatchString(collation) {
		return fmt.Errorf("base %q introuvable ou jeu de caractères illisible", like)
	}
	_, err = a.DB.ExecContext(ctx, "CREATE DATABASE IF NOT EXISTS "+quoteIdent(name)+" CHARACTER SET "+charset+" COLLATE "+collation)
	return err
}

// DatabaseSize : place prise par les tables et les index de la base, en octets (estimation d'InnoDB).
func (a *Admin) DatabaseSize(ctx context.Context, name string) (int64, error) {
	rows, err := a.DB.QueryContext(ctx, "SELECT CAST(COALESCE(SUM(DATA_LENGTH + INDEX_LENGTH), 0) AS SIGNED) FROM information_schema.TABLES WHERE TABLE_SCHEMA = ?", name)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var n int64
	if rows.Next() {
		if err := rows.Scan(&n); err != nil {
			return 0, err
		}
	}
	return n, rows.Err()
}

// DropDatabase supprime la base si elle existe.
func (a *Admin) DropDatabase(ctx context.Context, name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	_, err := a.DB.ExecContext(ctx, "DROP DATABASE IF EXISTS "+quoteIdent(name))
	return err
}

// nativePassword : le PHP créait les comptes MySQL avec mysql_native_password ; ce
// greffon est désactivé par défaut à partir de MySQL 8.4 (supprimé en 9.0).
func (a *Admin) nativePassword() bool {
	if a.Engine != EngineMySQL {
		return false
	}
	m := versionRe.FindStringSubmatch(a.Version)
	if m == nil {
		return true
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	return major < 8 || (major == 8 && minor < 4)
}

// readWritePrivileges : liste exacte du PHP.
const readWritePrivileges = "SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, REFERENCES, INDEX, ALTER, CREATE TEMPORARY TABLES, LOCK TABLES, EXECUTE, CREATE VIEW, SHOW VIEW, CREATE ROUTINE, ALTER ROUTINE, EVENT, TRIGGER"

// tablePrivileges : compte temporaire du module MCP pour les tables (G-462). Ni vues, ni
// procédures, ni déclencheurs : ils garderaient pour auteur (DEFINER) un compte supprimé.
const tablePrivileges = "SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, REFERENCES, INDEX, ALTER"

// stmt est une requête SQL et ses arguments.
type stmt struct {
	q    string
	args []any
}

// CreateUser crée l'utilisateur et lui donne ses droits sur la base (Connection::createUser,
// sans la suppression préalable d'un compte existant : voir ReplaceUser).
func (a *Admin) CreateUser(ctx context.Context, user, password, perm, database string) error {
	if err := checkName(user); err != nil {
		return err
	}
	if err := checkName(database); err != nil {
		return err
	}
	create := "CREATE USER ?@'%' IDENTIFIED BY ?"
	if a.nativePassword() {
		create = "CREATE USER ?@'%' IDENTIFIED WITH mysql_native_password BY ?"
	}
	stmts := []stmt{
		{create, []any{user, password}},
		{"GRANT USAGE ON *.* TO ?@'%'", []any{user}},
	}
	switch perm {
	case PermData:
		stmts = append(stmts, stmt{"GRANT SELECT, INSERT, UPDATE, DELETE ON " + grantDB(database) + ".* TO ?@'%'", []any{user}},
			stmt{"ALTER USER ?@'%' WITH MAX_USER_CONNECTIONS 1", []any{user}})
	case PermTables:
		stmts = append(stmts, stmt{"GRANT " + tablePrivileges + " ON " + grantDB(database) + ".* TO ?@'%'", []any{user}},
			stmt{"ALTER USER ?@'%' WITH MAX_USER_CONNECTIONS 1", []any{user}})
	case PermReadWrite:
		stmts = append(stmts,
			stmt{"GRANT " + readWritePrivileges + " ON " + grantDB(database) + ".* TO ?@'%'", []any{user}},
			stmt{"ALTER USER ?@'%' REQUIRE NONE WITH MAX_QUERIES_PER_HOUR 0 MAX_CONNECTIONS_PER_HOUR 0 MAX_UPDATES_PER_HOUR 0 MAX_USER_CONNECTIONS " + strconv.Itoa(a.maxUserConnections()), []any{user}})
	default:
		stmts = append(stmts, stmt{"GRANT SELECT ON " + grantDB(database) + ".* TO ?@'%'", []any{user}},
			stmt{"ALTER USER ?@'%' WITH MAX_USER_CONNECTIONS " + strconv.Itoa(a.maxUserConnections()), []any{user}})
	}
	stmts = append(stmts, stmt{"FLUSH PRIVILEGES", nil})
	for i, s := range stmts {
		if _, err := a.DB.ExecContext(ctx, s.q, s.args...); err != nil {
			// Compte créé mais droits incomplets (LP-AUDIT-220) : retiré, sinon il restait sur le
			// serveur avec un mot de passe connu du client, et son nom n'était plus libre.
			if i > 0 {
				_, _ = a.DB.ExecContext(context.WithoutCancel(ctx), "DROP USER IF EXISTS ?@'%'", user)
			}
			return err
		}
	}
	return nil
}

// maxUserConnections : MaxUserConnections ramené dans les bornes (0 en dehors : sans plafond).
func (a *Admin) maxUserConnections() int {
	if a.MaxUserConnections < 0 || a.MaxUserConnections > MaxUserConnectionsLimit {
		return 0
	}
	return a.MaxUserConnections
}

// DropUser supprime l'utilisateur s'il existe (la base est sans effet pour MySQL : les
// droits disparaissent avec le compte).
func (a *Admin) DropUser(ctx context.Context, user, _ string) error {
	if err := checkName(user); err != nil {
		return err
	}
	if _, err := a.DB.ExecContext(ctx, "DROP USER IF EXISTS ?@'%'", user); err != nil {
		return err
	}
	_, err := a.DB.ExecContext(ctx, "FLUSH PRIVILEGES")
	return err
}

// ReplaceUser : suppression puis recréation (modification du mot de passe et des droits,
// comme Connection::createUser). Réservé à un utilisateur déjà rattaché au site.
func (a *Admin) ReplaceUser(ctx context.Context, user, password, perm, database string) error {
	if err := a.DropUser(ctx, user, database); err != nil {
		return err
	}
	return a.CreateUser(ctx, user, password, perm, database)
}

// errParse : ER_PARSE_ERROR, instruction inconnue du serveur.
const errParse = 1064

// SuspendUser retire tous ses droits à l'utilisateur, bloque son compte et coupe ses connexions
// (G-465). DROP DATABASE laisse les droits, attachés au nom de la base : l'utilisateur lirait la
// base qu'un autre site créerait ensuite sous ce nom. Une connexion déjà ouverte sur cette base
// garde ses droits après REVOKE et ACCOUNT LOCK (essayé, MariaDB 10.11) : elle est coupée, au mieux
// (le compte d'administration d'un serveur distant peut ne pas en avoir le droit). Utilisateur
// absent : rien. Rejouable.
func (a *Admin) SuspendUser(ctx context.Context, user string) error {
	if err := checkName(user); err != nil {
		return err
	}
	if found, err := a.hasUser(ctx, user); err != nil || !found {
		return err
	}
	if _, err := a.DB.ExecContext(ctx, "REVOKE ALL PRIVILEGES, GRANT OPTION FROM ?@'%'", user); err != nil {
		return err
	}
	// ACCOUNT LOCK : MariaDB 10.4.2, MySQL 5.7.6 ; sur un serveur plus ancien, le compte reste
	// ouvert, sans aucun droit.
	var me *mysql.MySQLError
	if _, err := a.DB.ExecContext(ctx, "ALTER USER ?@'%' ACCOUNT LOCK", user); err != nil && !(errors.As(err, &me) && me.Number == errParse) {
		return err
	}
	a.killConnections(ctx, user)
	return nil
}

// killConnections coupe les connexions ouvertes de l'utilisateur, au mieux.
func (a *Admin) killConnections(ctx context.Context, user string) {
	rows, err := a.DB.QueryContext(ctx, "SELECT ID FROM information_schema.PROCESSLIST WHERE USER = ?", user)
	if err != nil {
		return
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	for _, id := range ids {
		_, _ = a.DB.ExecContext(ctx, "KILL CONNECTION "+strconv.FormatInt(id, 10))
	}
}
