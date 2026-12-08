package panel

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Même largeur pour toutes les pages connectées (demande de l'utilisateur, 15 nov. 2026,
// G-054) : seul Layout/app.html.twig fixe la largeur du contenu (max-w-7xl, comme la bannière
// d'annonce et le pied de page) ; aucune page ne la réduit par un conteneur centré, et la place
// de la barre de défilement est toujours réservée (pas de décalage entre page courte et longue).
func TestSamePageWidth(t *testing.T) {
	css, err := os.ReadFile("../../web/src/app.css")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(css), "scrollbar-gutter: stable;") {
		t.Error("app.css : scrollbar-gutter: stable absent")
	}
	root := "../../web/templates"
	layout, err := os.ReadFile(filepath.Join(root, "Layout/app.html.twig"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(layout), `<div class="mx-auto w-full max-w-7xl px-4 py-8 sm:px-6 lg:px-8">`) {
		t.Error("Layout/app.html.twig : conteneur commun max-w-7xl absent")
	}
	centred := regexp.MustCompile(`class="[^"]*\bmx-auto\b[^"]*\bmax-w-|class="[^"]*\bmax-w-[^"]*\bmx-auto\b`)
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".twig") {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		switch rel {
		case "Layout/app.html.twig", "UI/announcement.html.twig", "UI/footer.html.twig":
			return nil // largeur commune (max-w-7xl)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if m := centred.FindString(string(b)); m != "" {
			t.Errorf("%s : largeur propre à la page (%s…)", rel, m)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
