package view

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// G-290 : aucun formulaire dans un autre. Le navigateur ignore la balise intérieure : son bouton
// envoyait le formulaire extérieur (« Delete » d'un utilisateur enregistrait la modification,
// « Purge Entire Cache » envoyait la purge par adresses). Un bouton placé dans un formulaire
// pour en envoyer un autre se relie à lui par l'attribut form="…".
func TestTemplatesNoNestedForms(t *testing.T) {
	start := regexp.MustCompile(`\{\{\s*form_start\([^)]*\)\s*\}\}`)
	end := regexp.MustCompile(`\{\{\s*form_end\([^)]*\)\s*\}\}`)
	tag := regexp.MustCompile(`<form\b|</form>|\n`)
	n := 0
	err := filepath.WalkDir(filepath.Join("..", "..", "web", "templates"), func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".twig") {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		n++
		s := end.ReplaceAllString(start.ReplaceAllString(string(b), "<form>"), "</form>")
		depth, line := 0, 1
		for _, m := range tag.FindAllString(s, -1) {
			switch m {
			case "\n":
				line++
			case "</form>":
				depth = max(0, depth-1)
			default:
				if depth++; depth > 1 {
					t.Errorf("%s:%d : formulaire imbriqué", p, line)
				}
			}
		}
		return nil
	})
	if err != nil || n < 50 {
		t.Fatalf("gabarits lus : %d %v", n, err)
	}
}
