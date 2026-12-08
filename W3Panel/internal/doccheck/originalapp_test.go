package doccheck

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// originalAppRe : formules qui désignent l'ancienne application remplacée par W3Panel,
// plus d'actualité (demande de l'utilisateur du 4 déc. 2026, G-396). Casse ignorée.
var originalAppRe = regexp.MustCompile(`(?i)(?:^|[^\p{L}])(application|php|panneau|cli|éditeur|logiciel|produit) d['’]origine`)

// TestNoOriginalAppReferences : aucun fichier texte de W3Panel (code, commentaires,
// gabarits, documentation, packaging) ne cite l'ancienne application.
func TestNoOriginalAppReferences(t *testing.T) {
	root := filepath.Join("..", "..")
	text := map[string]bool{".go": true, ".md": true, ".twig": true, ".js": true, ".css": true, ".sh": true, ".json": true, ".xlf": true, ".yml": true, ".yaml": true, ".toml": true, ".sql": true, ".conf": true, ".txt": true}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if skippedDirectories[entry.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !text[strings.ToLower(filepath.Ext(path))] {
			return nil
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		relative, _ := filepath.Rel(root, path)
		for i, line := range strings.Split(string(content), "\n") {
			if m := originalAppRe.FindString(line); m != "" {
				t.Errorf("%s:%d : référence à l'ancienne application (« %s »)", filepath.ToSlash(relative), i+1, m)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
