package i18n

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// G-274 (LP-AUDIT-165) : une phrase construite avant la traduction (noms, nombres mis dans le
// texte) ne se traduit pas. Dans les gabarits, t() prend un texte littéral, ou une variable de
// la liste ci-dessous, dont les valeurs viennent d'une liste fixe du code (libellés d'étapes, de
// rôles, d'onglets…) ; dans le Go, aucune traduction ne reçoit un fmt.Sprintf ni une
// concaténation : les valeurs passent en paramètres (%count%, %user%…).
var dynamicTemplateKeys = map[string]bool{
	"runningOperation.stepLabel": true, "a.repository": true, "a.operation.statusLabel": true, "a.effect": true,
	"current.plural": true, "current.createLabel": true, "current.automaticLabel": true, "current.frequency": true, "current.retention": true,
	"c.plural": true, "cloudNav.label": true, "cloudNav.plural": true, "u.role": true, "group[0]": true,
	"sk.label": true, "sk.description": true, "l.msg": true, "a.unavailable": true, "profile": true, "c[1]": true,
	"current[2]": true, "item[2]": true,
}

var templateTrans = regexp.MustCompile(`\bt\(\s*([^"'\s)][^,)]*)`)

func TestTemplatesTranslateLiterals(t *testing.T) {
	root := filepath.Join("..", "..", "web", "templates")
	n := 0
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".twig") {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		n++
		for _, m := range templateTrans.FindAllStringSubmatch(string(b), -1) {
			if key := strings.TrimSpace(m[1]); !dynamicTemplateKeys[key] {
				t.Errorf("%s : t(%s) : texte non littéral (paramètres %%nom%% à la place, ou ajout motivé à dynamicTemplateKeys)", p, key)
			}
		}
		return nil
	})
	if err != nil || n < 50 {
		t.Fatalf("gabarits lus : %d %v", n, err)
	}
}

var goBuiltTrans = regexp.MustCompile(`(?:\btr|\bt|translator\([a-zA-Z.]*\)|\.Trans|\bT)\(\s*(?:fmt\.Sprintf|"[^"]*"\s*\+|[a-zA-Z_.]+\s*\+\s*")`)

func TestGoTranslatesNoBuiltPhrase(t *testing.T) {
	root := filepath.Join("..", "..")
	n := 0
	for _, dir := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			n++
			for _, loc := range goBuiltTrans.FindAllIndex(b, -1) {
				line := 1 + strings.Count(string(b[:loc[0]]), "\n")
				// Clé fixe du catalogue (nom pris dans une liste fermée, chaque clé traduite) :
				// marquée sur la ligne.
				if end := strings.IndexByte(string(b[loc[0]:]), '\n'); end > 0 && strings.Contains(string(b[loc[0]:loc[0]+end]), "clé fixe du catalogue") {
					continue
				}
				t.Errorf("%s:%d : phrase construite avant la traduction : %s", p, line, b[loc[0]:loc[1]])
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if n < 100 {
		t.Fatalf("fichiers lus : %d", n)
	}
}
