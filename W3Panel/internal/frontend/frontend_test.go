package frontend

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

// Même arbre et même valeur que le test « empreinte de référence partagée avec Go » de
// web/plugins/w3panel-templates.test.js.
func TestSourceDigestMatchesJS(t *testing.T) {
	root := t.TempDir()
	write := func(rel, content string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("templates/Admin/layout.html.twig", "<html>é</html>\n")
	write("templates/B.twig", "b")
	write("package.json", "{}")
	write("node_modules/x.js", "ignoré")
	got, err := SourceDigest(root)
	if err != nil {
		t.Fatal(err)
	}
	if want := "9196246e02c6cba2d4c8e4762ae97005a51e7f65559b544ea9b6474657c01325"; got != want {
		t.Fatalf("empreinte %s, attendu %s (même calcul que le plugin Vite)", got, want)
	}
}

// Le front intégré correspond aux sources de web/ : sinon les tests porteraient sur des
// gabarits périmés.
func TestBuildIsFresh(t *testing.T) {
	if _, err := Templates(); errors.Is(err, ErrNotBuilt) {
		t.Fatal(err)
	}
	stamp, err := ReadStamp("dist")
	if err != nil {
		t.Fatalf("dist/build.json : %v (%v)", err, ErrNotBuilt)
	}
	sum, err := SourceDigest(filepath.Join("..", "..", "web"))
	if err != nil {
		t.Fatal(err)
	}
	if sum != stamp.Sources {
		t.Fatal("front périmé : web/ a changé depuis le dernier build, lancer « make front » dans W3Panel/")
	}
}

// Le front intégré : tous les gabarits, aucun vite() restant, les fichiers du build présents.
func TestEmbeddedBuild(t *testing.T) {
	tpl, err := Templates()
	if err != nil {
		t.Fatal(err)
	}
	stamp, err := ReadStamp("dist")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	err = fs.WalkDir(tpl, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || p == ".keep" {
			return err
		}
		n++
		b, err := fs.ReadFile(tpl, p)
		if err != nil {
			return err
		}
		if strings.Contains(string(b), "vite(") {
			t.Errorf("%s : appel vite() non remplacé", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 || n != stamp.Templates {
		t.Errorf("%d gabarits intégrés, %d selon build.json", n, stamp.Templates)
	}
	assets, err := Assets()
	if err != nil {
		t.Fatal(err)
	}
	entry, ok := stamp.Entries["src/main.js"]
	if !ok {
		t.Fatal("point d'entrée src/main.js absent de build.json")
	}
	for _, f := range append([]string{entry.File}, entry.CSS...) {
		if _, err := fs.Stat(assets, strings.TrimPrefix(f, "assets/")); err != nil {
			t.Errorf("%s : %v", f, err)
		}
	}
}

// Dossier ne contenant que .keep (binaire compilé sans front) : ErrNotBuilt.
func TestNotBuilt(t *testing.T) {
	empty := fstest.MapFS{"d/.keep": {}}
	if _, err := subFS(empty, "d"); !errors.Is(err, ErrNotBuilt) {
		t.Fatalf("erreur %v, attendu ErrNotBuilt", err)
	}
	full := fstest.MapFS{"d/.keep": {}, "d/a.twig": {Data: []byte("a")}}
	if _, err := subFS(full, "d"); err != nil {
		t.Fatal(err)
	}
}
