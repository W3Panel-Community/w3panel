package pgadmin

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"w3panel/internal/sqlserver"
)

// SEC2-03 (G-508) : comme pour MariaDB, le serveur PostgreSQL de la machine n'est joint que par son
// socket ; socket absent : échec, sans essayer le port. Un serveur distant garde son adresse.
func TestLocalServerUsesItsSocketOnly(t *testing.T) {
	old := sqlserver.LocalRoot
	t.Cleanup(func() { sqlserver.LocalRoot = old })
	sqlserver.LocalRoot = t.TempDir()
	bin := filepath.Join(sqlserver.LocalRoot, "usr/lib/postgresql/18/bin")
	os.MkdirAll(bin, 0o755)
	os.WriteFile(filepath.Join(bin, "postgres"), nil, 0o755)
	s := sqlserver.Server{Engine: sqlserver.EnginePostgreSQL, Host: "127.0.0.1", Port: 5432, User: "essai-g508", Password: "jamais-envoye"}
	cfg, err := config(s, "postgres")
	if err != nil || cfg.Host != sqlserver.PostgreSQLSocketDir() || cfg.Port != 5432 || cfg.TLSConfig != nil || len(cfg.Fallbacks) != 0 {
		t.Fatalf("serveur de la machine : %q %d %v", cfg.Host, cfg.Port, err)
	}
	if _, err := Open(context.Background(), s); err == nil || !strings.Contains(err.Error(), sqlserver.PostgreSQLSocketDir()) || strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("socket absent : %v", err)
	}
	s.Host = "192.0.2.10"
	if cfg, err := config(s, "postgres"); err != nil || cfg.Host != "192.0.2.10" {
		t.Fatalf("serveur distant : %v %v", cfg, err)
	}
}
