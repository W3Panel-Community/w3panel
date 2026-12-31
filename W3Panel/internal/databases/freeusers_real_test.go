package databases

import (
	"database/sql"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"

	"w3panel/internal/sqlserver"
)

// G-465 sur de vrais serveurs jetables (W3PANEL_TEST_MYSQL, W3PANEL_TEST_PG :
// hôte:port:utilisateur:mot de passe) : un utilisateur gardé ne lit jamais la base du même nom d'un
// autre site, même par une connexion ouverte avant la suppression, et retrouve ses droits avec sa base.
func TestRealFreeUsers(t *testing.T) {
	for _, c := range []struct{ family, engine, env string }{
		{sqlserver.FamilyMySQL, sqlserver.EngineMariaDB, "W3PANEL_TEST_MYSQL"},
		{sqlserver.FamilyPostgreSQL, sqlserver.EnginePostgreSQL, "W3PANEL_TEST_PG"},
	} {
		t.Run(c.family, func(t *testing.T) {
			p := strings.SplitN(os.Getenv(c.env), ":", 4)
			if len(p) != 4 {
				t.Skip(c.env + " non défini : aucun serveur touché")
			}
			port, _ := strconv.Atoi(p[1])
			s, _, _ := setup(t)
			s.Open = nil // vrai serveur
			enc, _ := s.Cipher.Encrypt(p[3])
			if _, err := s.DB.Exec(`UPDATE database_server SET engine = ?, host = ?, port = ?, user_name = ?, password = ?`, c.engine, p[0], port, p[2], enc); err != nil {
				t.Fatal(err)
			}
			const pwRW, pwRO = "Kept-pass-0001", "Kept-pass-0002"
			clean := func() {
				_ = s.DeleteSiteDatabases(ctx, 1)
				_ = s.DeleteSiteDatabases(ctx, 2)
			}
			t.Cleanup(clean)
			// open : une seule connexion, sans reconnexion ; exec y exécute une instruction.
			open := func(user, password, db string) (exec func(string) error, closeConn func(), err error) {
				if c.family == sqlserver.FamilyPostgreSQL {
					u := url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: net.JoinHostPort(p[0], p[1]), Path: "/" + db, RawQuery: "sslmode=disable"}
					conn, err := pgx.Connect(ctx, u.String())
					if err != nil {
						return nil, nil, err
					}
					return func(q string) error { _, err := conn.Exec(ctx, q); return err }, func() { conn.Close(ctx) }, nil
				}
				cfg := mysql.NewConfig()
				cfg.User, cfg.Passwd, cfg.Net, cfg.Addr, cfg.DBName = user, password, "tcp", net.JoinHostPort(p[0], p[1]), db
				pool, err := sql.Open("mysql", cfg.FormatDSN())
				if err != nil {
					return nil, nil, err
				}
				conn, err := pool.Conn(ctx)
				if err != nil {
					pool.Close()
					return nil, nil, err
				}
				return func(q string) error { _, err := conn.ExecContext(ctx, q); return err }, func() { conn.Close(); pool.Close() }, nil
			}
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			v, err := s.AddDatabaseOn(ctx, c.family, 1, "g465db", "g465rw", pwRW)
			okV(t, v, err)
			d, _ := s.SiteDatabase(ctx, 1, "name = ?", "g465db")
			v, err = s.AddUser(ctx, 1, d.ID, "g465ro", pwRO, sqlserver.PermReadOnly)
			okV(t, v, err)
			held, closeHeld, err := open("g465rw", pwRW, "g465db")
			must(err)
			defer closeHeld()
			must(held("CREATE TABLE t (i INT)"))

			must(s.DeleteDatabase(ctx, 1, "g465db"))
			// Base du même nom, d'un autre site.
			v, err = s.AddDatabaseOn(ctx, c.family, 2, "g465db", "g465other", "Other-pass-01")
			okV(t, v, err)
			other, closeOther, err := open("g465other", "Other-pass-01", "g465db")
			must(err)
			must(other("CREATE TABLE t (i INT)"))
			if held("SELECT COUNT(*) FROM t") == nil {
				t.Fatal("base d'un autre site lue par une connexion restée ouverte")
			}
			for user, password := range map[string]string{"g465rw": pwRW, "g465ro": pwRO} {
				if _, _, err := open(user, password, "g465db"); err == nil {
					t.Fatalf("%s se connecte sans avoir de base", user)
				}
			}
			closeOther()
			must(s.DeleteDatabase(ctx, 2, "g465db"))

			// Recréée par son site : mots de passe et droits retrouvés.
			v, err = s.AddDatabaseOn(ctx, c.family, 1, "g465db", "", "")
			okV(t, v, err)
			rw, closeRW, err := open("g465rw", pwRW, "g465db")
			must(err)
			must(rw("CREATE TABLE t (i INT)"))
			ro, closeRO, err := open("g465ro", pwRO, "g465db")
			must(err)
			must(ro("SELECT COUNT(*) FROM t"))
			if ro("INSERT INTO t VALUES (1)") == nil {
				t.Fatal("écriture acceptée en lecture seule")
			}
			closeRW()
			closeRO()
			// Autre base du même site.
			must(s.DeleteDatabase(ctx, 1, "g465db"))
			v, err = s.AddDatabaseOn(ctx, c.family, 1, "g465bis", "g465rw", "")
			okV(t, v, err)
			rw, closeRW, err = open("g465rw", pwRW, "g465bis")
			must(err)
			must(rw("CREATE TABLE t (i INT)"))
			closeRW()

			// Suppression du site : plus aucun compte sur le serveur (noms libres pour le serveur).
			clean()
			if a, b := freeNames(t, s, 1), freeNames(t, s, 2); a+b != "" {
				t.Fatalf("utilisateurs restants : %s %s", a, b)
			}
			v, err = s.AddDatabaseOn(ctx, c.family, 1, "g465db", "g465rw", pwRW)
			okV(t, v, err)
			v, err = s.AddDatabaseOn(ctx, c.family, 1, "g465bis", "g465ro", pwRO)
			okV(t, v, err)
		})
	}
}
