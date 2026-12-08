package phpversions

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"regexp"
	"slices"
	"strings"
	"testing"
	"w3panel/internal/store"

	"w3panel/internal/system"
)

func TestParseStatus(t *testing.T) {
	j := ParseStatus("action=remove\nversion=7.4\nstatus=failed\nstarted=a\nfinished=b\nmessage=des sites utilisent encore PHP 7.4\n--\nligne 1\nligne 2\n")
	if j.Action != "remove" || j.Version != "7.4" || j.Status != "failed" || j.Started != "a" || j.Finished != "b" ||
		j.Message != "des sites utilisent encore PHP 7.4" || j.Log != "ligne 1\nligne 2" || j.Running() {
		t.Fatalf("%+v", j)
	}
	if j := ParseStatus("action=install\nversion=8.2\nstatus=running\n--\n"); !j.Running() || j.Log != "" {
		t.Fatalf("%+v", j)
	}
	if j := ParseStatus(""); j.Status != "" || j.Running() {
		t.Fatalf("%+v", j)
	}
}

// Liste des versions identique dans le Go, le contrôle des commandes et le script root.
func TestSupportedMatchesScriptAndAllowlist(t *testing.T) {
	for _, v := range Supported {
		if !system.PHPVersionRe.MatchString(v) {
			t.Errorf("%s refusée par system.PHPVersionRe", v)
		}
	}
	for _, v := range []string{"5.5", "6.0", "7.5", "8.6", "9.0", "8", "8.4.1", "x"} {
		if system.PHPVersionRe.MatchString(v) || slices.Contains(Supported, v) {
			t.Errorf("%s acceptée", v)
		}
	}
	script := readScript(t)
	m := regexp.MustCompile(`version =~ \^\(([^)]*)\)\$`).FindStringSubmatch(script)
	if m == nil || m[1] != `5\.6|7\.[0-4]|8\.[0-5]` || system.PHPVersionRe.String() != `^(`+m[1]+`)$` {
		t.Errorf("contrôle du script : %v", m)
	}
	if len(Supported) != 12 || !strings.HasPrefix(strings.Join(Supported, " "), "8.5 8.4") {
		t.Errorf("Supported : %v", Supported)
	}
}

// Versions proposées à la création des sites (G-059) : toutes les versions installées par
// défaut ; une version retirée n'est plus proposée ; au moins une reste proposée ; une
// version absente ne peut pas être réglée ; le retrait de la dernière version proposée est
// refusé.
func TestOffered(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := store.Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, v := range []string{"8.4", "8.3", "7.4"} {
		os.MkdirAll(filepath.Join(dir, v), 0o755)
	}
	s := &Service{Run: &system.Fake{}, DB: db, PHPDir: dir}
	if got, _ := Offered(ctx, db, dir); !slices.Equal(got, []string{"8.4", "8.3", "7.4"}) {
		t.Fatalf("par défaut : %v", got)
	}
	if err := s.SetOffered(ctx, "8.3", false); err != nil {
		t.Fatal(err)
	}
	if err := s.SetOffered(ctx, "7.4", false); err != nil {
		t.Fatal(err)
	}
	if got, _ := Offered(ctx, db, dir); !slices.Equal(got, []string{"8.4"}) {
		t.Fatalf("après retrait : %v", got)
	}
	if err := s.SetOffered(ctx, "8.4", false); err != ErrLastOffered {
		t.Errorf("dernière version proposée retirée : %v", err)
	}
	if err := s.Start(ctx, "remove", "8.4"); err != ErrLastOffered {
		t.Errorf("dernière version proposée désinstallée : %v", err)
	}
	if err := s.SetOffered(ctx, "8.2", true); err != ErrNotInstalled {
		t.Errorf("version absente : %v", err)
	}
	if err := s.SetOffered(ctx, "9.9", true); err != ErrUnsupported {
		t.Errorf("version inconnue : %v", err)
	}
	if err := s.SetOffered(ctx, "7.4", true); err != nil {
		t.Fatal(err)
	}
	vs, _ := s.Versions(ctx)
	for _, v := range vs {
		want := v.Version == "8.4" || v.Version == "7.4"
		if v.Offered != want {
			t.Errorf("%s : proposée %v", v.Version, v.Offered)
		}
	}
	// Version désinstallée puis réinstallée : de nouveau proposée (entrée oubliée).
	os.RemoveAll(filepath.Join(dir, "8.3"))
	s.SetOffered(ctx, "7.4", false)
	os.MkdirAll(filepath.Join(dir, "8.3"), 0o755)
	if got, _ := Offered(ctx, db, dir); !slices.Equal(got, []string{"8.4", "8.3"}) {
		t.Errorf("réinstallée : %v", got)
	}
}
