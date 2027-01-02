// Package pgadmin administre les bases et rôles PostgreSQL des sites (décision G-052), avec
// les mêmes opérations que internal/mysqladmin.
//
// Modèle de droits, par base « b » :
//   - un rôle propriétaire « b_owner » sans connexion, propriétaire de la base ; le compte du
//     panneau en est membre (SET, INHERIT) ;
//   - CONNECT retiré à PUBLIC : seuls les utilisateurs de la base s'y connectent ;
//   - utilisateur en lecture-écriture : membre de « b_owner », et sa session dans « b » prend
//     ce rôle (ALTER ROLE … IN DATABASE … SET role) : tout objet qu'il crée appartient à
//     « b_owner », donc reste accessible aux autres utilisateurs de la base ;
//   - utilisateur en lecture seule : USAGE sur le schéma public, SELECT sur les tables et
//     séquences existantes et, par défaut, sur celles que « b_owner » créera.
//
// Les mots de passe sont envoyés déjà hachés (SCRAM-SHA-256, comme \password de psql) :
// jamais en clair dans une requête ni dans les journaux du serveur. PostgreSQL 16 ou plus
// est exigé (options INHERIT et SET des appartenances).
package pgadmin

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"w3panel/internal/sqlserver"
)

// MinMajor : version majeure minimale du serveur.
const MinMajor = 16

// ErrInvalidName : nom refusé (jamais transmis au serveur).
var ErrInvalidName = errors.New("nom de base ou d'utilisateur invalide")

// ErrRoleExists : un rôle de ce nom existe déjà sur le serveur (il n'est jamais touché).
var ErrRoleExists = errors.New("le rôle existe déjà sur le serveur PostgreSQL")

// ErrTooOld : serveur antérieur à MinMajor.
var ErrTooOld = fmt.Errorf("PostgreSQL %d ou plus requis", MinMajor)

// nameRe : contrainte des entités Database et DatabaseUser (comme mysqladmin). Sans « _ » :
// le suffixe « _owner » des rôles propriétaires ne peut donc jamais être pris par un
// utilisateur.
var nameRe = regexp.MustCompile(`(?i)^[a-z][-a-z0-9]+$`)

// checkName vérifie un nom de base ou d'utilisateur (63 octets au plus pour PostgreSQL,
// suffixe « _owner » compris).
func checkName(n string) error {
	if !nameRe.MatchString(n) || len(n)+len(ownerSuffix) > 63 {
		return fmt.Errorf("%w : %q", ErrInvalidName, n)
	}
	return nil
}

const ownerSuffix = "_owner"

// OwnerRole : rôle propriétaire d'une base.
func OwnerRole(database string) string { return database + ownerSuffix }

// ident cite un identifiant (pgx.Identifier : guillemets doublés).
func ident(n string) string { return pgx.Identifier{n}.Sanitize() }

// literal cite une valeur en chaîne SQL (apostrophes doublées). Seulement pour des valeurs
// déjà contrôlées (noms, empreintes SCRAM) : jamais un mot de passe en clair.
func literal(v string) string { return "'" + strings.ReplaceAll(v, "'", "''") + "'" }

// Admin exécute les opérations sur un serveur.
type Admin struct {
	server  sqlserver.Server
	conn    *pgx.Conn // base « postgres »
	Engine  string
	Version string // « majeur.mineur »
	Major   int
}

// config prépare la connexion à une base, sans lire l'environnement (PG*, .pgpass) : tout
// vient des paramètres enregistrés. Avec un certificat d'autorité : TLS vérifié (nom et
// chaîne) ; sinon connexion sans TLS. Serveur de la machine (sqlserver.Server.Local, G-508) : par son
// socket Unix, jamais par le port.
func config(s sqlserver.Server, database string) (*pgx.ConnConfig, error) {
	cfg, err := pgx.ParseConfig("sslmode=disable")
	if err != nil {
		return nil, err
	}
	cfg.Host, cfg.Port, cfg.User, cfg.Password, cfg.Database = s.Host, uint16(s.Port), s.User, s.Password, database
	if s.Local() {
		cfg.Host = sqlserver.PostgreSQLSocketDir()
	}
	cfg.ConnectTimeout = 10 * time.Second
	cfg.RuntimeParams = map[string]string{"application_name": "w3panel"}
	cfg.Fallbacks = nil
	if strings.TrimSpace(s.CA) != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(s.CA)) {
			return nil, errors.New("certificat d'autorité illisible")
		}
		cfg.TLSConfig = &tls.Config{RootCAs: pool, ServerName: s.Host, MinVersion: tls.VersionTLS12}
	}
	return cfg, nil
}

// Open se connecte à la base « postgres » du serveur et lit sa version (ErrTooOld
// avant MinMajor, connexion alors fermée).
func Open(ctx context.Context, s sqlserver.Server) (*Admin, error) {
	cfg, err := config(s, "postgres")
	if err != nil {
		return nil, err
	}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	a := &Admin{server: s, conn: conn, Engine: sqlserver.EnginePostgreSQL}
	var num string
	if err := conn.QueryRow(ctx, "SHOW server_version_num").Scan(&num); err != nil {
		conn.Close(context.WithoutCancel(ctx))
		return nil, err
	}
	n, _ := strconv.Atoi(num) // 180001 → 18.0 (majeur ×10000 + mineur)
	a.Major, a.Version = n/10000, fmt.Sprintf("%d.%d", n/10000, n%10000)
	if a.Major < MinMajor {
		conn.Close(context.WithoutCancel(ctx))
		return nil, fmt.Errorf("%w (serveur : %s)", ErrTooOld, a.Version)
	}
	return a, nil
}

// Close ferme la connexion.
func (a *Admin) Close() error { return a.conn.Close(context.Background()) }

// in exécute fn sur une connexion à la base database (fermée ensuite).
func (a *Admin) in(ctx context.Context, database string, fn func(*pgx.Conn) error) error {
	cfg, err := config(a.server, database)
	if err != nil {
		return err
	}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return err
	}
	defer conn.Close(context.WithoutCancel(ctx))
	return fn(conn)
}

// exec exécute les instructions dans l'ordre.
func exec(ctx context.Context, conn *pgx.Conn, stmts ...string) error {
	for _, q := range stmts {
		if _, err := conn.Exec(ctx, q); err != nil {
			return fmt.Errorf("%s : %w", strings.SplitN(q, " ", 3)[0], err)
		}
	}
	return nil
}

// roleExists indique si le rôle existe.
func (a *Admin) roleExists(ctx context.Context, role string) (bool, error) {
	var ok bool
	err := a.conn.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)", role).Scan(&ok)
	return ok, err
}

// Databases liste les bases (hors modèles).
func (a *Admin) Databases(ctx context.Context) ([]string, error) {
	rows, err := a.conn.Query(ctx, "SELECT datname FROM pg_database WHERE NOT datistemplate ORDER BY datname")
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// HasDatabase indique si la base existe.
func (a *Admin) HasDatabase(ctx context.Context, name string) (bool, error) {
	var ok bool
	err := a.conn.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)", name).Scan(&ok)
	return ok, err
}

// DatabaseSize : place prise par la base, en octets.
func (a *Admin) DatabaseSize(ctx context.Context, name string) (int64, error) {
	var n int64
	err := a.conn.QueryRow(ctx, "SELECT pg_database_size($1::name)", name).Scan(&n)
	return n, err
}

// selfGrant donne au compte du panneau l'usage complet d'un rôle qu'il vient de créer
// (PostgreSQL 16 : le créateur n'en a que l'administration).
func selfGrant(role string) string {
	return "GRANT " + ident(role) + " TO CURRENT_USER WITH INHERIT TRUE, SET TRUE"
}

// CreateDatabase crée le rôle propriétaire puis la base, sans accès pour PUBLIC. Un échec
// en cours de route retire ce que cet appel a créé, et seulement cela (G-212) : une base que
// CREATE DATABASE n'a pas créée (déjà là, course avec HasDatabase) n'est jamais supprimée.
func (a *Admin) CreateDatabase(ctx context.Context, name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	owner := OwnerRole(name)
	if ok, err := a.roleExists(ctx, owner); err != nil || ok {
		if err == nil {
			err = fmt.Errorf("%w : %s", ErrRoleExists, owner) // testable par errors.Is, comme CreateUser
		}
		return err
	}
	if err := exec(ctx, a.conn, "CREATE ROLE "+ident(owner)+" NOLOGIN", selfGrant(owner)); err != nil {
		_, _ = a.conn.Exec(context.WithoutCancel(ctx), "DROP ROLE IF EXISTS "+ident(owner))
		return err
	}
	if err := exec(ctx, a.conn, "CREATE DATABASE "+ident(name)+" OWNER "+ident(owner)); err != nil {
		// Base non créée par cet appel : seul le rôle créé ci-dessus est retiré. DropDatabase
		// (DROP DATABASE … WITH (FORCE)) supprimait une base du même nom déjà présente.
		_, _ = a.conn.Exec(context.WithoutCancel(ctx), "DROP ROLE IF EXISTS "+ident(owner))
		return err
	}
	if err := exec(ctx, a.conn, "REVOKE ALL ON DATABASE "+ident(name)+" FROM PUBLIC"); err != nil {
		_ = a.DropDatabase(context.WithoutCancel(ctx), name) // base créée par cet appel
		return err
	}
	return nil
}

// DropDatabase supprime la base (connexions ouvertes coupées) puis son rôle propriétaire.
func (a *Admin) DropDatabase(ctx context.Context, name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	return exec(ctx, a.conn, "DROP DATABASE IF EXISTS "+ident(name)+" WITH (FORCE)", "DROP ROLE IF EXISTS "+ident(OwnerRole(name)))
}

// CreateUser crée le rôle de connexion et lui donne les droits perm sur la base.
func (a *Admin) CreateUser(ctx context.Context, user, password, perm, database string) error {
	if err := checkName(user); err != nil {
		return err
	}
	if err := checkName(database); err != nil {
		return err
	}
	if perm != sqlserver.PermReadWrite && perm != sqlserver.PermReadOnly && perm != sqlserver.PermData && perm != sqlserver.PermTables {
		return fmt.Errorf("droits inconnus : %q", perm)
	}
	verifier, err := scramVerifier(password)
	if err != nil {
		return err
	}
	// AM-17 : le rôle ne doit pas exister. Sans ce contrôle, CREATE ROLE échouait sur un rôle
	// préexistant (un compte du serveur, celui du panneau compris) et la compensation ci-dessous
	// le supprimait avec ses droits (DROP OWNED BY, DROP ROLE).
	if ok, err := a.roleExists(ctx, user); err != nil || ok {
		if err == nil {
			err = fmt.Errorf("%w : %s", ErrRoleExists, user)
		}
		return err
	}
	owner, db, role := ident(OwnerRole(database)), ident(database), ident(user)
	stmts := []string{
		"CREATE ROLE " + role + " LOGIN PASSWORD " + literal(verifier),
		selfGrant(user),
		"GRANT CONNECT ON DATABASE " + db + " TO " + role,
	}
	// PermTables (module MCP, G-462) : seul le propriétaire d'une table peut la modifier ou la
	// supprimer ; mêmes droits, donc, qu'un utilisateur du site en lecture et écriture. Les tables
	// créées appartiennent d'office à la base.
	if perm == sqlserver.PermReadWrite || perm == sqlserver.PermTables {
		stmts = append(stmts, "GRANT "+owner+" TO "+role, "ALTER ROLE "+role+" IN DATABASE "+db+" SET role TO "+literal(OwnerRole(database)))
	}
	if err := exec(ctx, a.conn, stmts...); err != nil {
		_ = a.DropUser(context.WithoutCancel(ctx), user, database)
		return err
	}
	if perm == sqlserver.PermData {
		// Compte temporaire du module MCP (G-425) : données des tables existantes seulement,
		// sans membre de « b_owner » (ni structure, ni objets créés, ni droits par défaut).
		err := a.in(ctx, database, func(c *pgx.Conn) error {
			return exec(ctx, c,
				"SET ROLE "+owner,
				"GRANT USAGE ON SCHEMA public TO "+role,
				"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO "+role,
				"GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO "+role,
				"RESET ROLE")
		})
		if err != nil {
			_ = a.DropUser(context.WithoutCancel(ctx), user, database)
			return err
		}
	}
	if perm == sqlserver.PermReadOnly {
		err := a.in(ctx, database, func(c *pgx.Conn) error {
			return exec(ctx, c,
				"SET ROLE "+owner,
				"GRANT USAGE ON SCHEMA public TO "+role,
				"GRANT SELECT ON ALL TABLES IN SCHEMA public TO "+role,
				"GRANT SELECT ON ALL SEQUENCES IN SCHEMA public TO "+role,
				"ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO "+role,
				"ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON SEQUENCES TO "+role,
				"RESET ROLE")
		})
		if err != nil {
			_ = a.DropUser(context.WithoutCancel(ctx), user, database)
			return err
		}
	}
	return nil
}

// DropUser supprime le rôle s'il existe : ses objets passent au propriétaire de la base,
// ses droits (y compris par défaut) sont retirés, puis le rôle est supprimé.
func (a *Admin) DropUser(ctx context.Context, user, database string) error {
	if err := checkName(user); err != nil {
		return err
	}
	if ok, err := a.roleExists(ctx, user); err != nil || !ok {
		return err
	}
	role := ident(user)
	if database != "" {
		if err := checkName(database); err != nil {
			return err
		}
		ok, err := a.HasDatabase(ctx, database)
		if err != nil {
			return err
		}
		if ok {
			err := a.in(ctx, database, func(c *pgx.Conn) error {
				return exec(ctx, c, "REASSIGN OWNED BY "+role+" TO "+ident(OwnerRole(database)), "DROP OWNED BY "+role)
			})
			if err != nil {
				return err
			}
		}
	}
	// Droits sur les objets partagés (CONNECT sur la base) puis le rôle.
	return exec(ctx, a.conn, "DROP OWNED BY "+role, "DROP ROLE "+role)
}

// ReplaceUser : suppression puis recréation (nouveau mot de passe ou nouveaux droits),
// comme mysqladmin ; les objets de l'utilisateur restent à la base.
func (a *Admin) ReplaceUser(ctx context.Context, user, password, perm, database string) error {
	if err := a.DropUser(ctx, user, database); err != nil {
		return err
	}
	return a.CreateUser(ctx, user, password, perm, database)
}

// SuspendUser bloque la connexion de l'utilisateur (G-465) : ses droits et son appartenance au
// propriétaire de la base sont partis avec elle, et DropDatabase a coupé ses connexions. Rôle
// absent : rien. Rejouable.
func (a *Admin) SuspendUser(ctx context.Context, user string) error {
	if err := checkName(user); err != nil {
		return err
	}
	if ok, err := a.roleExists(ctx, user); err != nil || !ok {
		return err
	}
	return exec(ctx, a.conn, "ALTER ROLE "+ident(user)+" NOLOGIN")
}

// scramIterations : itérations PBKDF2 de PostgreSQL (scram_iterations, 4096 par défaut).
const scramIterations = 4096

// scramVerifier calcule l'empreinte SCRAM-SHA-256 stockée par PostgreSQL
// (« SCRAM-SHA-256$<itérations>:<sel>$<StoredKey>:<ServerKey> », RFC 5802 et 7677) : le
// serveur la stocke telle quelle, le mot de passe ne quitte jamais le panneau.
func scramVerifier(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	return scramVerifierWithSalt(password, salt)
}

func scramVerifierWithSalt(password string, salt []byte) (string, error) {
	salted, err := pbkdf2.Key(sha256.New, password, salt, scramIterations, sha256.Size)
	if err != nil {
		return "", err
	}
	mac := func(key []byte, msg string) []byte {
		h := hmac.New(sha256.New, key)
		h.Write([]byte(msg))
		return h.Sum(nil)
	}
	stored := sha256.Sum256(mac(salted, "Client Key"))
	server := mac(salted, "Server Key")
	b64 := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("SCRAM-SHA-256$%d:%s$%s:%s", scramIterations, b64(salt), b64(stored[:]), b64(server)), nil
}
