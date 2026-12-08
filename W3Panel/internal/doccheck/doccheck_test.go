// Package doccheck vérifie la cohérence entre la documentation du projet et le code.
package doccheck

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

var (
	citedRe = regexp.MustCompile("`(Test[A-Z][A-Za-z0-9_]*)`")
	funcRe  = regexp.MustCompile(`(?m)^func (Test[A-Z][A-Za-z0-9_]*)\(`)
)

// Chaque test cité dans la documentation (preuve d'un lot, d'un écart ou d'une correction)
// existe dans le code : un test renommé ou supprimé est signalé ici.
func TestDocumentedTestsExist(t *testing.T) {
	root := filepath.Join("..", "..")
	defined := map[string]bool{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "testdata" || strings.HasPrefix(d.Name(), ".")) && path != root {
			return filepath.SkipDir
		}
		if strings.HasSuffix(path, "_test.go") {
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, m := range funcRe.FindAllStringSubmatch(string(b), -1) {
				defined[m[1]] = true
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Toute la documentation suivie : docs/ et ses sous-dossiers.
	var missing []string
	err = filepath.WalkDir(filepath.Join(root, "docs"), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".md") {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		doc, _ := filepath.Rel(root, path)
		for _, m := range citedRe.FindAllStringSubmatch(string(b), -1) {
			if !defined[m[1]] {
				missing = append(missing, filepath.ToSlash(doc)+" : "+m[1])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Fatalf("tests cités mais absents du code :\n%s", strings.Join(dedup(missing), "\n"))
	}
}

func dedup(in []string) []string {
	var out []string
	for i, s := range in {
		if i == 0 || s != in[i-1] {
			out = append(out, s)
		}
	}
	return out
}

// LP-AUDIT-230 : l'arborescence du README (seule carte des paquets) cite chaque paquet de
// internal/ ; six paquets récents y manquaient.
func TestReadmeListsEveryPackage(t *testing.T) {
	readme, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(filepath.Join("..", "..", "internal"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() && !strings.Contains(string(readme), "internal/"+e.Name()+"/") {
			t.Errorf("README : paquet internal/%s/ absent de l'arborescence", e.Name())
		}
	}
}
