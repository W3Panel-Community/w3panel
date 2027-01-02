package panel

import (
	"os"
	"path/filepath"
	"testing"

	"w3panel/internal/databases"
	"w3panel/internal/sqlserver"
)

// G-508 : adresse donnée à Adminer pour le serveur de la machine (son socket) ; vide pour les autres.
func TestServerConnect(t *testing.T) {
	old := sqlserver.LocalRoot
	t.Cleanup(func() { sqlserver.LocalRoot = old })
	sqlserver.LocalRoot = t.TempDir()
	for _, p := range []string{"usr/sbin/mariadbd", "usr/lib/postgresql/18/bin/postgres"} {
		f := filepath.Join(sqlserver.LocalRoot, p)
		os.MkdirAll(filepath.Dir(f), 0o755)
		os.WriteFile(f, nil, 0o755)
	}
	for _, c := range []struct {
		engine, host string
		port         int
		want         string
	}{
		{sqlserver.EngineMariaDB, "127.0.0.1", 3306, ":" + sqlserver.LocalRoot + "/run/mysqld/mysqld.sock"},
		{sqlserver.EnginePostgreSQL, "127.0.0.1", 5432, sqlserver.LocalRoot + "/run/postgresql:5432"},
		{sqlserver.EngineMariaDB, "192.0.2.10", 3306, ""},
	} {
		sv := &databases.Server{Server: sqlserver.Server{Engine: c.engine, Host: c.host, Port: c.port}}
		if got := serverConnect(sv); got != c.want {
			t.Errorf("%s %s : %q, attendu %q", c.engine, c.host, got, c.want)
		}
	}
}
