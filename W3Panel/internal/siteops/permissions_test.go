package siteops

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"w3panel/internal/system"
)

// ARC2-108 : sans mode donné, « reset-permissions » applique la règle de la création du site et
// laisse .ssh et .gnupg tels quels ; il passait tout en 770 et 660.
func TestResetPermissionsDefaults(t *testing.T) {
	f := setup(t, false)
	rp, _ := system.RealPath("/x", "y")
	reset := func(real string, r PermissionsRequest) []string {
		t.Helper()
		f.fake.Calls = nil
		f.fake.Responses[rp.Name] = system.FakeResponse{Result: system.Result{Stdout: []byte(real + "\n")}}
		r.Owner, r.Group, r.Homes, r.Path = "example", "example", []string{"/home/example"}, real
		if err := f.ops.ResetPermissions(ctx, r); err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, c := range f.fake.Snapshot() {
			if c.Program == system.ProgFind {
				if c.As != "example" {
					t.Errorf("chmod hors de l'identité du site : %+v", c)
				}
				out = append(out, strings.Join(c.Args, " "))
			}
		}
		return out
	}
	const skip = "-P /home/example -path /home/example/.ssh -prune -o -path /home/example/.gnupg -prune -o "
	for _, c := range []struct {
		real string
		r    PermissionsRequest
		want []string
	}{
		{"/home/example", PermissionsRequest{}, []string{skip + "-type d -exec /usr/bin/chmod u=rwX,g=rX,o= {} +", skip + "-type f -exec /usr/bin/chmod u=rwX,g=rX,o= {} +"}},
		{"/home/example/htdocs", PermissionsRequest{DirMode: "755"}, []string{"-P /home/example/htdocs -type d -exec /usr/bin/chmod 755 {} +", "-P /home/example/htdocs -type f -exec /usr/bin/chmod u=rwX,g=rX,o= {} +"}},
		{"/home/example/.ssh", PermissionsRequest{}, nil},
		{"/home/example/.ssh", PermissionsRequest{DirMode: "700", FileMode: "600"}, []string{"-P /home/example/.ssh -type d -exec /usr/bin/chmod 700 {} +", "-P /home/example/.ssh -type f -exec /usr/bin/chmod 600 {} +"}},
	} {
		if got := reset(c.real, c.r); strings.Join(got, "\n") != strings.Join(c.want, "\n") {
			t.Errorf("%s %+v :\n%s\nattendu :\n%s", c.real, c.r, strings.Join(got, "\n"), strings.Join(c.want, "\n"))
		}
	}
}

// Les commandes produites, jouées par le vrai find sur un vrai dossier : droit d'exécution gardé,
// .ssh intact.
func TestResetPermissionsOnRealFiles(t *testing.T) {
	if _, err := os.Stat(system.ProgFind); err != nil {
		t.Skip("find absent")
	}
	home := t.TempDir()
	files := map[string]os.FileMode{"htdocs/index.php": 0o666, "node/bin/node": 0o777, ".ssh/authorized_keys": 0o600}
	for name, mode := range files {
		p := filepath.Join(home, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o777); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"d", "f"} {
		c, err := system.ChmodTree(home, kind, system.SiteModes, "example", filepath.Join(home, ".ssh"), filepath.Join(home, ".gnupg"))
		if err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(c.Program, c.Args...).CombinedOutput(); err != nil {
			t.Fatalf("%v : %s", err, out)
		}
	}
	for name, want := range map[string]os.FileMode{".": 0o750, "htdocs": 0o750, "htdocs/index.php": 0o640, "node/bin/node": 0o750, ".ssh": 0o700, ".ssh/authorized_keys": 0o600} {
		st, err := os.Stat(filepath.Join(home, name))
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != want {
			t.Errorf("%s : %o, %o attendu", name, st.Mode().Perm(), want)
		}
	}
}
