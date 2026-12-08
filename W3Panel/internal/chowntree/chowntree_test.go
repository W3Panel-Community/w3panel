package chowntree

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// tree prépare : home/{a/b/f.txt, a/lien → dehors, a/dur (2 liens), g.txt}, et un dossier
// « dehors » hors du dossier personnel, avec 2 fichiers.
func tree(t *testing.T) (home, outside string) {
	t.Helper()
	root := t.TempDir()
	home, outside = filepath.Join(root, "home"), filepath.Join(root, "dehors")
	for _, d := range []string{home + "/a/b", outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{home + "/a/b/f.txt", home + "/g.txt", outside + "/1", outside + "/2", root + "/cible"} {
		os.WriteFile(f, []byte("x"), 0o644)
	}
	os.Symlink(outside, home+"/a/lien")
	os.Link(root+"/cible", home+"/a/dur")
	return home, outside
}

// TestChownNeverFollowsLinks : l'arbre est traité sans suivre le lien vers « dehors » ; le
// fichier à deux liens physiques est ignoré (audit AE-6).
func TestChownNeverFollowsLinks(t *testing.T) {
	home, _ := tree(t)
	res, err := Chown(home, ".", os.Getuid(), os.Getgid())
	if err != nil {
		t.Fatal(err)
	}
	// home, a, a/b, a/b/f.txt, a/lien (le lien lui-même), g.txt ; a/dur ignoré.
	if res.Changed != 6 || res.Skipped != 1 {
		t.Fatalf("%+v", res)
	}
}

// TestChownRejectsEscapes : chemin absolu, « .. » ou passant par un lien symbolique : refusé
// avant toute modification.
func TestChownRejectsEscapes(t *testing.T) {
	home, outside := tree(t)
	for _, rel := range []string{"", outside, "../dehors", "a/../../dehors", "a/lien", "a/lien/1"} {
		if _, err := Chown(home, rel, os.Getuid(), os.Getgid()); !errors.Is(err, ErrOutside) {
			t.Errorf("%q : %v", rel, err)
		}
	}
	if _, err := Chown(home, "absent", os.Getuid(), os.Getgid()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("chemin absent : %v", err)
	}
	if res, err := Chown(home, "a/b", os.Getuid(), os.Getgid()); err != nil || res.Changed != 2 {
		t.Errorf("sous-dossier : %+v %v", res, err)
	}
}

// TestChownRejectsSymlinkBase : le dossier personnel lui-même ne peut pas être un lien.
func TestChownRejectsSymlinkBase(t *testing.T) {
	home, outside := tree(t)
	link := filepath.Join(filepath.Dir(home), "home-lien")
	os.Symlink(outside, link)
	if _, err := Chown(link, ".", os.Getuid(), os.Getgid()); err == nil {
		t.Fatal("dossier personnel en lien accepté")
	}
	_ = home
}

// SEC-08 (audit du 3 déc. 2026) : chaque entrée est ouverte une fois puis traitée par son
// descripteur ; un tube nommé (que l'ouverture ordinaire bloquerait) est traité sans attente, et
// un fichier à deux liens physiques reste ignoré au cœur de l'arbre.
func TestChownByDescriptor(t *testing.T) {
	home, _ := tree(t)
	if err := unix.Mkfifo(home+"/a/b/tube", 0o600); err != nil {
		t.Skip("mkfifo :", err)
	}
	res, err := Chown(home, "a", os.Getuid(), os.Getgid())
	// a, a/b, a/b/f.txt, a/b/tube, a/lien ; a/dur ignoré.
	if err != nil || res.Changed != 5 || res.Skipped != 1 {
		t.Fatalf("%+v %v", res, err)
	}
}
