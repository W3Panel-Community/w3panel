package view

import (
	"io/fs"
	"os"
	"regexp"
	"strings"
	"testing"
)

// legacyFormClassRe : classes de formulaire de l'ancienne interface (Bootstrap). Le CSS
// actuel ne les définit pas : les champs ne sont stylés que dans un conteneur .form-modern
// (ou par la classe .input). Une page qui les pose sans .form-modern s'affiche sans style
// (page API Keys, 15 nov. 2026).
var legacyFormClassRe = regexp.MustCompile(`class="[^"]*\b(form-control|form-label|form-select|form-check-input)\b`)

func TestLegacyFormClassesInsideFormModern(t *testing.T) {
	err := fs.WalkDir(os.DirFS("../../web/templates"), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".twig") {
			return err
		}
		b, err := fs.ReadFile(os.DirFS("../../web/templates"), p)
		if err != nil {
			return err
		}
		if m := legacyFormClassRe.FindSubmatch(b); m != nil && !strings.Contains(string(b), "form-modern") {
			t.Errorf("%s : classe %s sans conteneur form-modern (champ sans style)", p, m[1])
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
