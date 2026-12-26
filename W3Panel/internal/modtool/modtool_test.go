package modtool

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/extmodule"
)

// Lot O7 (todo_modules-officiels.md) : clé chiffrée, empaquetage reproductible, contrôle du
// programme, publication et vérification du catalogue, relu par la fonction du panneau.

var bins = map[string][]byte{} // programme statique d'essai par architecture

func TestMain(m *testing.M) {
	if os.Getenv("MODTOOL_WRITE_TO") != "" { // processus fils de TestWriteAtomicReportsFailedWrite
		os.Exit(m.Run())
	}
	kdfTime, kdfMemory, minKDFMemory = 1, 8<<10, 8<<10
	dir, err := os.MkdirTemp("", "modtool-")
	if err != nil {
		panic(err)
	}
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module demo\n\ngo 1.22\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o644)
	for _, arch := range []string{"amd64", "arm64"} {
		out := filepath.Join(dir, "demo-"+arch)
		cmd := exec.Command("go", "build", "-o", out, ".")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch, "GOFLAGS=")
		if b, err := cmd.CombinedOutput(); err != nil {
			panic(string(b))
		}
		bins[arch], _ = os.ReadFile(out)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

var testNow = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

func manifest(v string, extra map[string]any) []byte {
	m := map[string]any{
		"manifest_version": 1, "id": "demo", "name": "Demo", "description": map[string]any{"en": "Demo module."},
		"version": v, "min_w3panel_version": "0.51.0", "architecture": []any{"amd64", "arm64"},
		"protocol": map[string]any{"min": 1, "max": 1}, "ui": map[string]any{"min": 1, "max": 1},
		"entrypoint": "bin/demo", "permissions": []any{},
	}
	for k, val := range extra {
		m[k] = val
	}
	b, _ := json.Marshal(m)
	return b
}

// moduleDir : dossier de module d'essai ; files : chemin → contenu (remplace les fichiers de base).
func moduleDir(t *testing.T, v, arch string, files map[string][]byte) string {
	t.Helper()
	dir := t.TempDir()
	base := map[string][]byte{
		"module.json": manifest(v, nil), "bin/demo": bins[arch],
		"lang/en.json": []byte(`{"hello":"Hello","bye":"Bye"}`), "lang/fr.json": []byte(`{"hello":"Bonjour","extra":"x"}`),
	}
	for k, c := range files {
		base[k] = c
	}
	for name, c := range base {
		if c == nil {
			continue
		}
		p := filepath.Join(dir, filepath.FromSlash(name))
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, c, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func pack(t *testing.T, v, arch string) []byte {
	t.Helper()
	pkg, _, err := Pack(moduleDir(t, v, arch, nil), arch, "")
	if err != nil {
		t.Fatal(err)
	}
	return pkg
}

// Clé : chiffrée par la phrase secrète, liée à sa clé publique ; jamais lisible sans elle.
func TestKey(t *testing.T) {
	if _, _, err := GenerateKey([]byte("trop court")); err == nil {
		t.Error("phrase de 10 caractères acceptée")
	}
	pass := []byte("une phrase assez longue")
	file, pub, err := GenerateKey(pass)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(file, []byte(pass)) {
		t.Error("phrase secrète dans le fichier")
	}
	priv, err := OpenKey(file, pass)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(pub, []byte("x"), ed25519.Sign(priv, []byte("x"))) {
		t.Error("clé ouverte différente de la clé publique")
	}
	if got, _ := PublicKeyOf(file); !bytes.Equal(got, pub) {
		t.Error("PublicKeyOf")
	}
	if _, err := OpenKey(file, []byte("une phrase assez longuE")); !errors.Is(err, ErrPassphrase) {
		t.Errorf("mauvaise phrase : %v", err)
	}
	// Clé publique remplacée dans le fichier : refus (données associées du chiffrement).
	_, other, _ := GenerateKey(pass)
	var kf map[string]any
	json.Unmarshal(file, &kf)
	kf["public"] = EncodePublicKey(other)
	swapped, _ := json.Marshal(kf)
	if _, err := OpenKey(swapped, pass); !errors.Is(err, ErrPassphrase) {
		t.Errorf("clé publique remplacée : %v", err)
	}
	// Paramètres démesurés : refus avant tout calcul.
	kf["public"] = EncodePublicKey(pub)
	kf["memory"] = 1 << 30
	huge, _ := json.Marshal(kf)
	if _, err := OpenKey(huge, pass); err == nil || errors.Is(err, ErrPassphrase) {
		t.Errorf("mémoire démesurée : %v", err)
	}
}

// Paquet reproductible : deux empaquetages donnent la même empreinte ; contrôlé comme chez root.
func TestPackReproducible(t *testing.T) {
	a, r, err := Pack(moduleDir(t, "1.0.0", "amd64", nil), "amd64", "")
	if err != nil {
		t.Fatal(err)
	}
	b, _, _ := Pack(moduleDir(t, "1.0.0", "amd64", nil), "amd64", "")
	if !bytes.Equal(a, b) {
		t.Error("deux empaquetages différents")
	}
	if r.FileName() != "w3panel-mod-demo_1.0.0_amd64.tar.gz" || r.Arch != "amd64" {
		t.Errorf("rapport : %s %s", r.FileName(), r.Arch)
	}
	want := []string{"lang/fr.json : 1 libellé(s) absent(s) (bye)", "lang/fr.json : 1 libellé(s) inconnu(s) de lang/en.json (extra)"}
	if strings.Join(r.Warnings, "\n") != strings.Join(want, "\n") {
		t.Errorf("avertissements : %q", r.Warnings)
	}
	gz, _ := gzip.NewReader(bytes.NewReader(a))
	tr := tar.NewReader(gz)
	var names []string
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		wantMode := int64(0o644)
		if h.Name == "bin/demo" {
			wantMode = 0o755
		}
		if h.Uid != 0 || h.Gid != 0 || h.Mode != wantMode || !h.ModTime.Equal(packTime) {
			t.Errorf("%s : uid %d, mode %o, date %v", h.Name, h.Uid, h.Mode, h.ModTime)
		}
		names = append(names, h.Name)
	}
	if strings.Join(names, " ") != "bin/demo lang/en.json lang/fr.json module.json" {
		t.Errorf("contenu : %v", names)
	}
	if p, err := extmodule.Inspect(bytes.NewReader(a)); err != nil || p.Manifest.ID != "demo" {
		t.Errorf("paquet refusé par la lecture de root : %v", err)
	}
	for name, c := range map[string]struct {
		files map[string][]byte
		arch  string
	}{
		"autre architecture": {nil, "arm64"},
		"fichier en trop":    {map[string][]byte{"README.md": []byte("x")}, "amd64"},
		"pas un programme":   {map[string][]byte{"bin/demo": []byte("#!/bin/sh\n")}, "amd64"},
		"manifeste faux":     {map[string][]byte{"module.json": []byte(`{"id":"demo"}`)}, "amd64"},
		"arch non déclarée":  {map[string][]byte{"module.json": manifest("1.0.0", map[string]any{"architecture": []any{"arm64"}})}, "amd64"},
	} {
		if _, _, err := Pack(moduleDir(t, "1.0.0", "amd64", c.files), c.arch, ""); err == nil {
			t.Errorf("%s : accepté", name)
		}
	}
	// Dossier des sources et programme à part : le code Go et le reste restent dehors, même paquet.
	src := moduleDir(t, "1.0.0", "amd64", map[string][]byte{"bin/demo": nil, "main.go": []byte("package main\n"), "go.sum": []byte("x")})
	binPath := filepath.Join(t.TempDir(), "demo")
	os.WriteFile(binPath, bins["amd64"], 0o755)
	if c, _, err := Pack(src, "amd64", binPath); err != nil || !bytes.Equal(c, a) {
		t.Errorf("paquet depuis les sources : %v, identique %v", err, bytes.Equal(c, a))
	}
	dir := moduleDir(t, "1.0.0", "amd64", nil)
	os.Symlink("/etc/passwd", filepath.Join(dir, "share"))
	if _, _, err := Pack(dir, "amd64", ""); err == nil || !strings.Contains(err.Error(), "pas un fichier ordinaire") {
		t.Errorf("lien : %v", err)
	}
}

// Programme : ELF statique seulement, architecture lue dans le fichier.
func TestBinaryArch(t *testing.T) {
	for arch, b := range bins {
		if got, err := binaryArch(b); err != nil || got != arch {
			t.Errorf("%s : %q %v", arch, got, err)
		}
	}
	if b, err := os.ReadFile("/bin/true"); err == nil {
		if _, err := binaryArch(b); err == nil || !strings.Contains(err.Error(), "dynamiquement") {
			t.Errorf("/bin/true (dynamique) : %v", err)
		}
	}
	if _, err := binaryArch([]byte("#!/bin/sh\n")); err == nil {
		t.Error("script accepté")
	}
}

func publish(t *testing.T, dir string, key ed25519.PrivateKey, now time.Time, notes map[string]string, pkgs ...[]byte) (*PublishResult, error) {
	t.Helper()
	return Publish(PublishOptions{Dir: dir, Key: key, Packages: pkgs, Notes: notes, Now: now})
}

// Publication : catalogue signé, relu par extmodule.ParseIndex (la fonction du panneau et de
// root) ; une version publiée ne change jamais ; un catalogue en ligne modifié n'est pas écrasé.
func TestPublishAndVerify(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	pub := key.Public().(ed25519.PublicKey)
	dir := t.TempDir()
	notes := map[string]string{"en": "First version.", "fr": "Première version."}
	amd, arm := pack(t, "1.0.0", "amd64"), pack(t, "1.0.0", "arm64")
	if _, err := publish(t, dir, key, testNow, nil, amd); err == nil {
		t.Error("nouvelle version sans notes acceptée")
	}
	if res, err := Publish(PublishOptions{Dir: dir, Key: key, Packages: [][]byte{amd}, Notes: notes, Now: testNow, DryRun: true}); err != nil || len(res.Changes) == 0 {
		t.Fatalf("essai : %v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatal("--dry-run a écrit")
	}
	res, err := publish(t, dir, key, testNow, notes, amd, arm)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(res.Changes, "|") != "nouveau module demo|nouvelle version demo 1.0.0|paquet w3panel-mod-demo_1.0.0_amd64.tar.gz|paquet w3panel-mod-demo_1.0.0_arm64.tar.gz" {
		t.Errorf("changements : %v", res.Changes)
	}
	data, _ := os.ReadFile(filepath.Join(dir, IndexFile))
	sig, _ := os.ReadFile(filepath.Join(dir, SignatureFile))
	ix, err := extmodule.ParseIndex(data, sig, []ed25519.PublicKey{pub}, time.Time{}, testNow)
	if err != nil {
		t.Fatalf("catalogue refusé par le panneau : %v", err)
	}
	e := ix.Module("demo").Latest("0.51.0", "arm64")
	if e == nil || e.Version != "1.0.0" || e.Notes["fr"] != "Première version." || e.Date != "2026-12-24" || len(e.Packages) != 2 {
		t.Errorf("entrée : %+v", e)
	}
	if lines, err := Verify(dir, pub, testNow); err != nil || len(lines) != 3 {
		t.Errorf("vérification : %v %v", lines, err)
	}
	// Même paquet republié : rien à faire ; même version, autre contenu : refus.
	if _, err := publish(t, dir, key, testNow, notes, amd); err == nil || !strings.Contains(err.Error(), "rien à publier") {
		t.Errorf("republication identique : %v", err)
	}
	other, _, _ := Pack(moduleDir(t, "1.0.0", "amd64", map[string][]byte{"share/x": []byte("x")}), "amd64", "")
	if _, err := publish(t, dir, key, testNow, notes, other); err == nil || !strings.Contains(err.Error(), "ne change jamais") {
		t.Errorf("version modifiée : %v", err)
	}
	moreHosts, _, _ := Pack(moduleDir(t, "1.0.0", "amd64", map[string][]byte{"module.json": manifest("1.0.0", map[string]any{"permissions": []any{"server.read"}})}), "amd64", "")
	if _, err := publish(t, dir, key, testNow, notes, moreHosts); err == nil || !strings.Contains(err.Error(), "autres permissions") {
		t.Errorf("permissions changées sur une version publiée : %v", err)
	}
	// Nouvelle version, publiée dans la même seconde : date tout de même plus récente.
	res2, err := publish(t, dir, key, testNow, map[string]string{"en": "Second."}, pack(t, "1.1.0", "amd64"))
	if err != nil {
		t.Fatal(err)
	}
	if !res2.GeneratedAt.After(res.GeneratedAt) {
		t.Errorf("date du catalogue : %v après %v", res2.GeneratedAt, res.GeneratedAt)
	}
	data, _ = os.ReadFile(filepath.Join(dir, IndexFile))
	sig, _ = os.ReadFile(filepath.Join(dir, SignatureFile))
	ix, err = extmodule.ParseIndex(data, sig, []ed25519.PublicKey{pub}, res.GeneratedAt, testNow)
	if err != nil || len(ix.Module("demo").Versions) != 2 || ix.Module("demo").Versions[0].Version != "1.0.0" {
		t.Fatalf("second catalogue : %v", err)
	}
	// Autre clé : le catalogue en ligne ne se vérifie pas, rien n'est écrasé.
	_, thief, _ := ed25519.GenerateKey(nil)
	if _, err := publish(t, dir, thief, testNow, notes, pack(t, "1.2.0", "amd64")); err == nil || !strings.Contains(err.Error(), "rien n'est écrasé") {
		t.Errorf("autre clé : %v", err)
	}
	// Paquet modifié en ligne : la vérification le voit.
	os.WriteFile(filepath.Join(dir, "demo", "w3panel-mod-demo_1.0.0_arm64.tar.gz"), amd, 0o644)
	if _, err := Verify(dir, pub, testNow); err == nil || !strings.Contains(err.Error(), "w3panel-mod-demo_1.0.0_arm64.tar.gz") {
		t.Errorf("paquet modifié : %v", err)
	}
	// Index modifié en ligne : refusé par la publication et la vérification.
	os.WriteFile(filepath.Join(dir, IndexFile), append(data, ' '), 0o644)
	if _, err := Verify(dir, pub, testNow); err == nil {
		t.Error("index modifié vérifié")
	}
	if _, err := publish(t, dir, key, testNow, notes, pack(t, "1.2.0", "amd64")); err == nil {
		t.Error("publication sur un index modifié")
	}
	if _, err := Verify("http://exemple.fr/modules", pub, testNow); err == nil {
		t.Error("adresse http:// acceptée")
	}
}
