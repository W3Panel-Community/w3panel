package system

import (
	"errors"
	"testing"
)

// w3panel-zfs : seulement list, create et destroy, noms « w3panel-… » contrôlés, aucun
// dataset passé par le panneau.
func TestZFSCommand(t *testing.T) {
	c, err := ZFS("list", "")
	if err != nil || c.Program != ProgZFS || c.As != AsRoot || len(c.Args) != 1 || c.Args[0] != "list" {
		t.Fatalf("%+v %v", c, err)
	}
	if c, err := ZFS("create", "w3panel-avant-maj"); err != nil || len(c.Args) != 2 || c.Args[1] != "w3panel-avant-maj" {
		t.Fatalf("%+v %v", c, err)
	}
	for _, bad := range [][2]string{{"list", "x"}, {"rollback", "w3panel-a"}, {"create", "avant"}, {"destroy", "w3panel-"}, {"destroy", "w3panel-a/b"},
		{"create", "w3panel-a@b"}, {"create", "w3panel-a b"}, {"destroy", "-r rpool"}, {"create", "w3panel-" + string(make([]byte, 101))}} {
		if _, err := ZFS(bad[0], bad[1]); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("%q accepté", bad)
		}
	}
}
