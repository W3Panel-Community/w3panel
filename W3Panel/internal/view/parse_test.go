package view

import (
	"io/fs"
	"os"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
)

// Chaque gabarit de web/templates est intégré et analysé par gonja (syntaxe, héritage,
// inclusions) : c'est le contrôle que le panneau fait au démarrage (CheckAll).
func TestAllTemplatesParse(t *testing.T) {
	e, err := New("test")
	if err != nil {
		t.Fatal(err)
	}
	n, err := e.CheckAll()
	if err != nil {
		t.Fatal(err)
	}
	src := 0
	if err := fs.WalkDir(os.DirFS("../../web/templates"), ".", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && !strings.HasPrefix(d.Name(), ".") {
			src++
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if n == 0 || n != src {
		t.Fatalf("%d gabarits intégrés, %d dans web/templates", n, src)
	}
}

// Un gabarit invalide est signalé par CheckAll (le panneau ne démarre pas).
func TestCheckAllReportsInvalidTemplate(t *testing.T) {
	e, err := New("test")
	if err != nil {
		t.Fatal(err)
	}
	e.loader = rootLoader{fstest.MapFS{"ok.twig": {Data: []byte("{{ 1 }}")}, "Partial/ko.twig": {Data: []byte("{% if %}")}}}
	n, err := e.CheckAll()
	if n != 2 || err == nil || !strings.Contains(err.Error(), "Partial/ko.twig") || strings.Contains(err.Error(), "ok.twig :") {
		t.Fatalf("n=%d err=%v", n, err)
	}
}

// Plus aucune page de l'ancienne interface (F8) : un gabarit est soit une page de la
// nouvelle (chaîne d'extends jusqu'à Layout/base.html.twig, servie avec le CSP strict),
// soit un fragment (ni <!doctype>, ni extends) inclus ou rendu pour du JSON. Aucun gabarit
// ne charge Bootstrap ni jQuery, et aucun ne contient de script en ligne.
func TestNoLegacyPages(t *testing.T) {
	e, err := New("test")
	if err != nil {
		t.Fatal(err)
	}
	inline := regexp.MustCompile(`(?i)<script(\s[^>]*)?>|\son[a-z]+\s*=\s*"|\sstyle\s*=\s*"`)
	err = fs.WalkDir(e.loader.fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasPrefix(d.Name(), ".") {
			return err
		}
		b, err := fs.ReadFile(e.loader.fsys, p)
		if err != nil {
			return err
		}
		s := string(b)
		page := strings.Contains(strings.ToLower(s), "<!doctype") || extendsRe.MatchString(s)
		if page && !e.IsModern(p) {
			t.Errorf("%s : page hors de la nouvelle interface", p)
		}
		lower := strings.ToLower(s)
		if strings.Contains(lower, "bootstrap") || strings.Contains(lower, "jquery") {
			t.Errorf("%s : Bootstrap ou jQuery", p)
		}
		for _, m := range inline.FindAllString(s, -1) {
			if !strings.Contains(m, "/assets/build/") { // balises du build Vite (plugin)
				t.Errorf("%s : %q interdit par le CSP", p, m)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
