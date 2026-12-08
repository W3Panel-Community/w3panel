package phpversions

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"w3panel/internal/system"
)

// extEnv : deux versions installées (mods-available), liste dans un dossier temporaire.
func extEnv(t *testing.T) (*Service, *system.Fake) {
	t.Helper()
	dir := t.TempDir()
	phpDir := filepath.Join(dir, "php")
	for v, exts := range map[string][]string{"8.3": {"curl", "ftp", "mysqli", "gd"}, "8.4": {"curl", "ftp", "mysqli", "intl"}} {
		os.MkdirAll(filepath.Join(phpDir, v, "fpm"), 0o755)
		os.MkdirAll(filepath.Join(phpDir, v, "mods-available"), 0o755)
		for _, e := range exts {
			os.WriteFile(filepath.Join(phpDir, v, "mods-available", e+".ini"), nil, 0o644)
		}
	}
	fake := &system.Fake{Responses: map[string]system.FakeResponse{}}
	return &Service{Run: fake, PHPDir: phpDir, ForbiddenFile: filepath.Join(dir, "php-forbidden-extensions")}, fake
}

// writtenList : contenu de la dernière écriture de la liste (system.WriteFile).
func writtenList(f *system.Fake) string {
	calls := f.Snapshot()
	for i := len(calls) - 1; i >= 0; i-- {
		if calls[i].Name == "écriture de php-forbidden-extensions" {
			return string(calls[i].Stdin)
		}
	}
	return ""
}

// G-090 : extensions disponibles (toutes versions, sans les protégées) ; ajout contrôlé (nom,
// protégée, absente, doublon) puis appliqué ; retrait ; liste lue en ignorant commentaires et
// noms invalides.
func TestForbiddenExtensions(t *testing.T) {
	s, fake := extEnv(t)
	ctx := context.Background()
	if got := strings.Join(s.AvailableExtensions(), ","); got != "curl,ftp,gd,intl" {
		t.Fatalf("disponibles : %s", got)
	}
	if list, err := s.ForbiddenExtensions(); err != nil || len(list) != 0 {
		t.Fatalf("liste absente : %v %v", list, err)
	}
	for name, want := range map[string]error{"BAD;rm": ErrExtensionName, "x": ErrExtensionName, "mysqli": ErrExtensionProtected, "pdo_pgsql": ErrExtensionProtected, "imaginary": ErrExtensionUnknown} {
		if _, err := s.ForbidExtension(ctx, name); !errors.Is(err, want) {
			t.Errorf("%q : %v", name, err)
		}
	}
	if len(fake.Calls) != 0 {
		t.Fatalf("commandes lancées pour un refus : %v", fake.Names())
	}
	if name, err := s.ForbidExtension(ctx, "  FTP "); err != nil || name != "ftp" {
		t.Fatalf("ajout : %q %v", name, err)
	}
	if got := writtenList(fake); !strings.HasSuffix(got, "\nftp\n") || !strings.HasPrefix(got, "#") {
		t.Fatalf("liste écrite : %q", got)
	}
	if names := strings.Join(fake.Names(), ","); !strings.HasSuffix(names, "php extensions") {
		t.Fatalf("liste non appliquée : %s", names)
	}
	// La liste réelle (écrite par root) : simulée ici.
	os.WriteFile(s.ForbiddenFile, []byte("# commentaire\nftp\n BAD;x \ngd\nftp\n"), 0o644)
	if list, _ := s.ForbiddenExtensions(); strings.Join(list, ",") != "ftp,gd" {
		t.Fatalf("lecture : %v", list)
	}
	if _, err := s.ForbidExtension(ctx, "ftp"); !errors.Is(err, ErrExtensionListed) {
		t.Fatalf("doublon : %v", err)
	}
	fake.Calls = nil
	if _, err := s.AllowExtension(ctx, "ftp"); err != nil {
		t.Fatal(err)
	}
	if got := writtenList(fake); strings.Contains(got, "ftp") || !strings.Contains(got, "gd\n") {
		t.Fatalf("retrait : %q", got)
	}
	if _, err := s.AllowExtension(ctx, "curl"); !errors.Is(err, ErrExtensionNotListed) {
		t.Fatalf("retrait d'une extension non interdite : %v", err)
	}
}

// Échec de l'application : liste précédente remise et réappliquée, message du script renvoyé.
func TestForbidExtensionRollsBack(t *testing.T) {
	s, fake := extEnv(t)
	fake.Responses["php extensions"] = system.FakeResponse{Err: errors.New("exit status 1"), Result: system.Result{Stderr: []byte("PHP 8.4 : désactivation de curl impossible")}}
	_, err := s.ForbidExtension(context.Background(), "curl")
	if err == nil || !strings.Contains(err.Error(), "désactivation de curl impossible") {
		t.Fatalf("%v", err)
	}
	var writes []string
	applies := 0
	for _, c := range fake.Snapshot() {
		if c.Name == "écriture de php-forbidden-extensions" {
			writes = append(writes, string(c.Stdin))
		}
		if c.Name == "php extensions" {
			applies++
		}
	}
	if len(writes) != 2 || !strings.Contains(writes[0], "curl") || strings.Contains(writes[1], "curl") || applies != 2 {
		t.Fatalf("retour arrière : %d écritures %q, %d applications", len(writes), writes, applies)
	}
}
