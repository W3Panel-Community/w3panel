package filemanager

import (
	"context"
	"errors"
	"strings"
	"testing"

	"w3panel/internal/system"
)

// G-406 : Dirs liste les vrais dossiers sous un dossier du site (find sous le compte du site,
// liens ni suivis ni listés, dossiers cachés ni listés ni parcourus), dans l'ordre de l'arbre,
// bornés ; dossier de départ absent ou illisible : erreur ; racine et « .. » refusés.
func TestDirs(t *testing.T) {
	fake := &system.Fake{Responses: map[string]system.FakeResponse{
		DirsCommand: {Result: system.Result{Stdout: []byte("b\x00a-b\x00a/c\x00a\x00bad\nname\x00")}},
	}}
	m := &Manager{Run: fake}
	j, _ := NewJail("site1")
	got, err := m.Dirs(context.Background(), j, "/htdocs", 2, 3)
	if err != nil || strings.Join(got, ",") != "a,a/c,a-b" {
		t.Fatalf("Dirs : %q %v", got, err)
	}
	c := fake.Snapshot()[0]
	if c.As != "site1" || strings.Join(c.Args, " ") != `-H /home/site1/htdocs -mindepth 1 -maxdepth 2 -name .* -prune -o -type d -printf %P\0` {
		t.Fatalf("commande : %+v", c)
	}
	fake.Responses[DirsCommand] = system.FakeResponse{Result: system.Result{Code: 1}}
	if _, err := m.Dirs(context.Background(), j, "/htdocs", 2, 3); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("htdocs absent : %v", err)
	}
	for _, rel := range []string{"/", "/../etc"} {
		if _, err := m.Dirs(context.Background(), j, rel, 2, 3); err == nil {
			t.Fatalf("%q accepté", rel)
		}
	}
}
