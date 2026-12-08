package hostadmin

import (
	"os"
	"path/filepath"
	"testing"
)

// PostgreSQL (G-052) : listé dans les services (et donc dans les journaux lisibles) seulement
// s'il est installé (dossier de configuration présent).
func TestUnitsListPostgreSQLWhenInstalled(t *testing.T) {
	dir := t.TempDir()
	s := &Service{PHPDir: filepath.Join(dir, "php"), PostgreSQLDir: filepath.Join(dir, "postgresql")}
	has := func() bool {
		for _, u := range s.Units() {
			if u.ServiceName == "postgresql" && u.Name == "PostgreSQL" {
				return true
			}
		}
		return false
	}
	if has() {
		t.Fatal("PostgreSQL listé sans être installé")
	}
	if err := os.Mkdir(s.PostgreSQLDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if !has() {
		t.Fatal("PostgreSQL installé mais non listé")
	}
	found := false
	for _, u := range s.LogUnits() {
		found = found || u == "postgresql"
	}
	if !found {
		t.Fatal("journal de PostgreSQL non lisible")
	}
}
