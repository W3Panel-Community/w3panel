package site

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Versions de Node.js proposées : LTS seulement, de la plus récente à la plus ancienne, avec
// 26, 24 et 22 (demande de l'utilisateur, 15 nov. 2026).
func TestNodejsVersionsLTSNewestFirst(t *testing.T) {
	prev := 1000
	have := map[string]bool{}
	for _, v := range NodejsVersions {
		n, err := strconv.Atoi(v[0])
		if err != nil || n >= prev || n%2 != 0 || v[1] != "Node "+v[0]+" LTS" {
			t.Errorf("version %v : LTS paire, décroissante, libellé « Node N LTS » attendus", v)
		}
		prev = n
		have[v[0]] = true
	}
	for _, want := range []string{"26", "24", "22"} {
		if !have[want] {
			t.Errorf("Node %s absent", want)
		}
	}
	if NodejsVersions[0][0] != "26" {
		t.Errorf("version par défaut %s, attendu 26", NodejsVersions[0][0])
	}
}

// naturalLess : blocs numériques comparés comme des nombres, préfixe plus court d'abord.
func TestNaturalLess(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"3.9", "3.12", true},
		{"3.12", "3.9", false},
		{"3", "3.1", true},
		{"3.1", "3", false},
		{"3.10", "3.10", false},
		{"2.7", "3.0", true},
	} {
		if got := naturalLess(c.a, c.b); got != c.want {
			t.Errorf("naturalLess(%s, %s) = %v, attendu %v", c.a, c.b, got, c.want)
		}
	}
}

// PythonVersions : dossier absent, dossiers et noms non numériques ignorés.
func TestPythonVersionsIgnored(t *testing.T) {
	if PythonVersions(filepath.Join(t.TempDir(), "absent")) != nil {
		t.Fatal("dossier absent : liste vide attendue")
	}
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, "python3.11"), 0o755) // dossier, pas exécutable
	for _, f := range []string{"python3.13", "python3.x", "pythonista.1", "perl5.36"} {
		os.WriteFile(filepath.Join(dir, f), nil, 0o755)
	}
	if got := strings.Join(PythonVersions(dir), ","); got != "3.13" {
		t.Fatal(got)
	}
}

// PHPVersions : tri numérique (arsort) conservé, donc 8.4 avant 8.10.
func TestPHPVersionsFloatOrderKept(t *testing.T) {
	dir := t.TempDir()
	for _, v := range []string{"8.10", "8.4", "8.2"} {
		os.Mkdir(filepath.Join(dir, v), 0o755)
	}
	if got := strings.Join(PHPVersions(dir), ","); got != "8.4,8.2,8.10" {
		t.Fatal(got)
	}
}
