package legacyname

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"strings"

	_ "modernc.org/sqlite" // pilote "sqlite"
)

// sqlRenamedFile : moteurs dont le compte local du panneau a été renommé (« MariaDB »,
// « PostgreSQL »), relu par l'étape de la base pour mettre database_server à jour.
const sqlRenamedFile = "sql-renommes"

// pgRotatedMarker : marqueur de w3panel-setup (rotate_pg_password, G-368) : retiré si le rôle
// PostgreSQL avait un mot de passe MD5, que son renommage efface ; w3panel-setup en repose un.
const pgRotatedMarker = "/var/lib/w3panel/pg-password-g368"

// localHosts : adresses du serveur SQL local, seul à avoir le compte du panneau renommé ici.
var localHosts = []string{"127.0.0.1", "localhost", "::1"}

// renameSQLAccounts : compte du panneau dans le MariaDB (ou MySQL) local et rôle du
// PostgreSQL local renommés (droits et mot de passe gardés). Serveur absent : rien à faire ;
// serveur installé mais arrêté : erreur (le démarrer, puis relancer w3panel-setup).
func (m *Migrator) renameSQLAccounts(ctx context.Context) error {
	var renamed []string
	if client := m.mysqlClient(); client != "" {
		out, err := m.Run(ctx, client, "-N", "-B", "-e", "SELECT Host FROM mysql.user WHERE User='"+Product+"'")
		if err != nil {
			return fmt.Errorf("MariaDB injoignable (le démarrer) : %s", strings.TrimSpace(out))
		}
		for _, host := range strings.Fields(out) {
			stmt := fmt.Sprintf("RENAME USER '%s'@'%s' TO 'w3panel'@'%s'", Product, host, host)
			if out, err := m.Run(ctx, client, "-e", stmt); err != nil {
				return fmt.Errorf("compte MariaDB %s@%s : %s", Product, host, strings.TrimSpace(out))
			}
			m.logf("compte MariaDB %s@%s → w3panel@%s", Product, host, host)
		}
		// Compte sous le nouveau nom (renommé maintenant ou avant une coupure) : database_server suit.
		if out, err := m.Run(ctx, client, "-N", "-B", "-e", "SELECT COUNT(*) FROM mysql.user WHERE User='w3panel'"); err == nil && strings.TrimSpace(out) != "0" {
			renamed = append(renamed, "MariaDB", "MySQL")
		}
	}
	if _, err := os.Stat(m.path("/usr/bin/psql")); err == nil {
		psql := func(q string) (string, error) {
			return m.Run(ctx, "runuser", "-u", "postgres", "--", "psql", "-X", "-At", "-v", "ON_ERROR_STOP=1", "-d", "postgres", "-c", q)
		}
		out, err := psql("SELECT left(coalesce(rolpassword, ''), 3) FROM pg_authid WHERE rolname = '" + Product + "'")
		if err != nil {
			return fmt.Errorf("PostgreSQL injoignable (le démarrer) : %s", strings.TrimSpace(out))
		}
		if lines := strings.Fields(out); strings.TrimRight(out, " ") != "" {
			if out, err := psql("ALTER ROLE " + Product + " RENAME TO w3panel"); err != nil {
				return fmt.Errorf("rôle PostgreSQL %s : %s", Product, strings.TrimSpace(out))
			}
			m.logf("rôle PostgreSQL %s → w3panel", Product)
			if len(lines) > 0 && lines[0] == "md5" {
				// Le renommage efface un mot de passe MD5 (salé par le nom) : w3panel-setup en pose un neuf.
				os.Remove(m.path(pgRotatedMarker))
				m.logf("mot de passe MD5 du rôle effacé par le renommage : remplacé par w3panel-setup")
			}
		}
		if out, err := psql("SELECT 1 FROM pg_roles WHERE rolname = 'w3panel'"); err == nil && strings.TrimSpace(out) == "1" {
			renamed = append(renamed, "PostgreSQL")
		}
	}
	return m.record(sqlRenamedFile, renamed)
}

// mysqlClient : client du serveur MariaDB ou MySQL local, s'il est installé.
func (m *Migrator) mysqlClient() string {
	for _, c := range []string{"mariadb", "mysql"} {
		if _, err := os.Stat(m.path("/usr/bin/" + c)); err == nil {
			if _, err := os.Stat(m.path("/usr/sbin/mariadbd")); err == nil {
				return c
			}
			if _, err := os.Stat(m.path("/usr/sbin/mysqld")); err == nil {
				return c
			}
		}
	}
	return ""
}

// renameTables : tables et index de la base du panneau, noms des migrations notées, clés de
// configuration du panneau, compte SQL local des serveurs enregistrés. Une seule transaction :
// une coupure laisse la base entière sous l'ancien nom, et l'étape est rejouée.
func (m *Migrator) renameTables(ctx context.Context) error {
	path := m.path(m.databasePath())
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		m.logf("pas de base du panneau (%s) : rien à renommer", path)
		return nil
	}
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(10000)")
	q.Set("_txlock", "immediate")
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: path, RawQuery: q.Encode()}).String())
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	engines, err := m.recorded(sqlRenamedFile)
	if err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	tables, err := names(ctx, tx, `SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE '`+Product+`%'`)
	if err != nil {
		return err
	}
	for _, t := range tables {
		if _, err := tx.ExecContext(ctx, fmt.Sprintf(`ALTER TABLE "%s" RENAME TO "%s"`, t, Map(t))); err != nil {
			return fmt.Errorf("table %s : %w", t, err)
		}
	}
	// Index et déclencheurs nommés (les index automatiques suivent leur table).
	rows, err := tx.QueryContext(ctx, `SELECT type, name, sql FROM sqlite_master WHERE type IN ('index', 'trigger') AND name LIKE '`+Product+`%' AND sql IS NOT NULL`)
	if err != nil {
		return err
	}
	type object struct{ kind, name, sql string }
	var objects []object
	for rows.Next() {
		var o object
		if err := rows.Scan(&o.kind, &o.name, &o.sql); err != nil {
			rows.Close()
			return err
		}
		objects = append(objects, o)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, o := range objects {
		if _, err := tx.ExecContext(ctx, fmt.Sprintf(`DROP %s "%s"`, strings.ToUpper(o.kind), o.name)); err != nil {
			return fmt.Errorf("%s %s : %w", o.kind, o.name, err)
		}
		if _, err := tx.ExecContext(ctx, strings.Replace(o.sql, o.name, Map(o.name), 1)); err != nil {
			return fmt.Errorf("%s %s : %w", o.kind, o.name, err)
		}
	}
	updates := []struct{ table, query string }{
		{"w3panel_schema_migrations", `SELECT name FROM w3panel_schema_migrations WHERE name LIKE '` + Product + `%'`},
		{"config", `SELECT key FROM config WHERE key LIKE '` + Product + `%'`},
	}
	for _, u := range updates {
		column := "name"
		if u.table == "config" {
			column = "key"
		}
		values, err := names(ctx, tx, u.query)
		if err != nil {
			if strings.Contains(err.Error(), "no such table") {
				continue
			}
			return err
		}
		for _, v := range values {
			if _, err := tx.ExecContext(ctx, fmt.Sprintf(`UPDATE %s SET %s = ? WHERE %s = ?`, u.table, column, column), Map(v), v); err != nil {
				return err
			}
		}
	}
	if len(engines) > 0 {
		hosts := "'" + strings.Join(localHosts, "','") + "'"
		list := "'" + strings.Join(engines, "','") + "'"
		if _, err := tx.ExecContext(ctx, `UPDATE database_server SET user_name = 'w3panel' WHERE user_name = '`+Product+`' AND host IN (`+hosts+`) AND engine IN (`+list+`)`); err != nil && !strings.Contains(err.Error(), "no such table") {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	m.logf("base du panneau : %d tables renommées", len(tables))
	return nil
}

func names(ctx context.Context, tx *sql.Tx, query string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// databasePath : base du panneau, lue dans la configuration (section [database], clé path),
// déjà passée sous les nouveaux noms.
func (m *Migrator) databasePath() string {
	path := "/opt/w3panel/htdocs/app/data/db.sq3"
	f, err := os.Open(m.path("/etc/w3panel/config.toml"))
	if err != nil {
		return path
	}
	defer f.Close()
	section := ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "[") {
			section = line
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if ok && section == "[database]" && strings.TrimSpace(key) == "path" {
			value, _, _ = strings.Cut(strings.TrimSpace(value), "#")
			if v := strings.Trim(strings.TrimSpace(value), `"`); v != "" {
				path = v
			}
		}
	}
	return path
}
