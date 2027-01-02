package packaging

// Versions signées (G-503, todo_signature-paquets.md) : clé d'essai, refus du script d'amorçage,
// de w3panel-update et des scripts de publication. Aucun accès réseau ni root.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// signKey : paire Ed25519 d'essai ; pub : clé publique en DER base64, comme dans RELEASE_KEYS.
type signKey struct {
	private ed25519.PrivateKey
	pub     string
}

func newTestKey() signKey {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		panic(err)
	}
	return signKey{private, base64.StdEncoding.EncodeToString(der)}
}

func (k signKey) sign(b []byte) []byte { return ed25519.Sign(k.private, b) }

func (k signKey) pem() string {
	der, _ := base64.StdEncoding.DecodeString(k.pub)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

var testKey = newTestKey()

// writeSums écrit SHA256SUMS et sa signature par la clé d'essai.
func writeSums(t *testing.T, dir, sums string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(sums), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS.sig"), testKey.sign([]byte(sums)), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Le script d'amorçage porte les mêmes clés que packaging/keys/ (donc que le paquet).
func TestInstallHasReleaseKeys(t *testing.T) {
	var want []string
	files, _ := filepath.Glob("keys/*.pub")
	for _, f := range files {
		block, _ := pem.Decode([]byte(read(t, f)))
		if block == nil {
			t.Fatalf("%s : PEM attendu", f)
		}
		key, err := x509.ParsePKIXPublicKey(block.Bytes)
		if _, ok := key.(ed25519.PublicKey); err != nil || !ok {
			t.Fatalf("%s : clé publique Ed25519 attendue (%v)", f, err)
		}
		want = append(want, base64.StdEncoding.EncodeToString(block.Bytes))
	}
	body := read(t, "release-site/install")
	_, rest, ok := strings.Cut(body, "readonly RELEASE_KEYS=(\n")
	list, _, ok2 := strings.Cut(rest, ")\n# clés : fin")
	if !ok || !ok2 {
		t.Fatal("bloc RELEASE_KEYS introuvable dans release-site/install")
	}
	var got []string
	for _, l := range strings.Split(strings.TrimSpace(list), "\n") {
		if f := strings.Fields(l); len(f) > 0 {
			got = append(got, f[0])
		}
	}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("clés de install %v, clés de packaging/keys %v (signing-key.sh --sync)", got, want)
	}
	files, _ = filepath.Glob("keys/*")
	for _, f := range files {
		if strings.Contains(read(t, f), "PRIVATE") {
			t.Errorf("%s : clé privée dans le dépôt", f)
		}
	}
}

// Signature absente, d'une autre clé, ou SHA256SUMS changé : refus, paquet même pas téléchargé.
func TestBootstrapRefusesUnsigned(t *testing.T) {
	for name, spoil := range map[string]func(dir string){
		"sans signature": func(dir string) { os.Remove(filepath.Join(dir, "SHA256SUMS.sig")) },
		"autre clé": func(dir string) {
			b, _ := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
			os.WriteFile(filepath.Join(dir, "SHA256SUMS.sig"), newTestKey().sign(b), 0o644)
		},
		// Paquet remplacé avec une empreinte remise à jour, mais pas la signature.
		"paquet et empreinte remplacés": func(dir string) {
			debs, _ := filepath.Glob(filepath.Join(dir, "*.deb"))
			os.WriteFile(debs[0], []byte("piégé\n"), 0o644)
			b, _ := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
			lines := strings.Split(strings.TrimSpace(string(b)), "\n")
			for i, l := range lines {
				if strings.HasSuffix(l, ".deb") {
					lines[i] = fmt.Sprintf("%x  %s", sha256.Sum256([]byte("piégé\n")), filepath.Base(debs[0]))
				}
			}
			os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(strings.Join(lines, "\n")+"\n"), 0o644)
		},
	} {
		root, argsFile, _ := releaseTree(t, "1.2.3")
		spoil(filepath.Join(root, "1.2.3"))
		fetched := ""
		files := http.FileServer(http.Dir(root))
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, ".deb") {
				fetched = r.URL.Path
			}
			files.ServeHTTP(w, r)
		}))
		out, err := runBootstrap(t, srv.URL)
		srv.Close()
		if err == nil || !strings.Contains(out, "rien n'a été installé") || fetched != "" {
			t.Errorf("%s : %v, paquet demandé %q\n%s", name, err, fetched, out)
		}
		if _, err := os.Stat(argsFile); err == nil {
			t.Errorf("%s : w3panel-install lancé", name)
		}
	}
}

// w3panel-update : clés du paquet installé, jamais celles d'un fichier téléchargé ; rien de
// téléchargé n'est lancé sans signature et empreinte bonnes.
func TestUpdateCommand(t *testing.T) {
	stubs, keys := t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(stubs, "dpkg-query"), []byte("#!/bin/bash\nprintf '%s' \"$STUB_INSTALLED\"\n"), 0o755)
	os.WriteFile(filepath.Join(keys, "1.pub"), []byte(newTestKey().pem()), 0o644)
	os.WriteFile(filepath.Join(keys, "2.pub"), []byte(testKey.pem()), 0o644) // clé de secours
	arch, err := exec.Command("dpkg", "--print-architecture").Output()
	if err != nil {
		t.Skip("dpkg absent")
	}
	root := t.TempDir()
	args := filepath.Join(t.TempDir(), "args")
	script := "#!/bin/bash\nprintf '%s\\n' \"$W3PANEL_RELEASE_URL\" \"$@\" > " + args + "\n"
	release := func(version string) string {
		dir := filepath.Join(root, version)
		os.MkdirAll(dir, 0o755)
		os.WriteFile(filepath.Join(dir, "install"), []byte(script), 0o644)
		writeSums(t, dir, fmt.Sprintf("%064d  w3panel_%s_%s.deb\n%x  install\n", 0, version, strings.TrimSpace(string(arch)), sha256.Sum256([]byte(script))))
		return dir
	}
	release("2.0.0")
	latest := release("3.0.0")
	os.WriteFile(filepath.Join(root, "LATEST"), []byte("3.0.0\n"), 0o644)
	srv := httptest.NewServer(http.FileServer(http.Dir(root)))
	defer srv.Close()
	run := func(installed string, opts ...string) (string, string, error) {
		os.Remove(args)
		cmd := exec.Command("bash", append([]string{"bin/w3panel-update"}, opts...)...)
		cmd.Env = append(os.Environ(), "W3PANEL_RELEASE_URL="+srv.URL, "W3PANEL_TEST_ROOT=1", "W3PANEL_KEYS_DIR="+keys,
			"STUB_INSTALLED="+installed, "PATH="+stubs+":"+os.Getenv("PATH"))
		out, err := cmd.CombinedOutput()
		b, _ := os.ReadFile(args)
		return string(out), strings.ReplaceAll(strings.TrimSpace(string(b)), "\n", " "), err
	}
	if out, got, err := run("1.0.0", "--no-wait", "--wait-timeout=5"); err != nil || got != srv.URL+" --update --version 3.0.0 --no-wait --wait-timeout=5" {
		t.Errorf("dernière version : %v %q\n%s", err, got, out)
	}
	if out, got, err := run("1.0.0", "--version", "2.0.0"); err != nil || got != srv.URL+" --update --version 2.0.0" {
		t.Errorf("--version : %v %q\n%s", err, got, out)
	}
	if out, got, err := run("3.0.0"); err != nil || got != "" || !strings.Contains(out, "déjà installé") {
		t.Errorf("même version : %v %q\n%s", err, got, out)
	}
	refused := func(name, want, installed string, opts ...string) {
		t.Helper()
		if out, got, err := run(installed, opts...); err == nil || got != "" || !strings.Contains(out, want) {
			t.Errorf("%s : %v, script lancé %q\n%s", name, err, got, out)
		}
	}
	refused("LATEST ramené en arrière", "retour en arrière refusé", "4.0.0")
	refused("option inconnue", "option inconnue", "1.0.0", "--php", "8.3")
	// Empreintes signées d'une autre version servies à la place.
	sums, sig := readFile(t, filepath.Join(latest, "SHA256SUMS")), readFile(t, filepath.Join(latest, "SHA256SUMS.sig"))
	os.WriteFile(filepath.Join(latest, "SHA256SUMS"), []byte(readFile(t, filepath.Join(root, "2.0.0", "SHA256SUMS"))), 0o644)
	os.WriteFile(filepath.Join(latest, "SHA256SUMS.sig"), []byte(readFile(t, filepath.Join(root, "2.0.0", "SHA256SUMS.sig"))), 0o644)
	refused("empreintes d'une autre version", "ne sont pas celles", "1.0.0")
	os.WriteFile(filepath.Join(latest, "SHA256SUMS"), []byte(sums), 0o644)
	os.WriteFile(filepath.Join(latest, "SHA256SUMS.sig"), newTestKey().sign([]byte(sums)), 0o644)
	refused("autre clé", "signature invalide", "1.0.0")
	os.Remove(filepath.Join(latest, "SHA256SUMS.sig"))
	refused("sans signature", "pas signé", "1.0.0")
	os.WriteFile(filepath.Join(latest, "SHA256SUMS.sig"), []byte(sig), 0o644)
	os.WriteFile(filepath.Join(latest, "install"), []byte(script+"# piégé\n"), 0o644)
	refused("script remplacé", "altéré", "1.0.0")
}

// Création des clés puis signature, avec le vrai openssl : clé privée chiffrée, phrase de passe
// courte refusée, rien d'écrasé, versions en ligne signées après coup.
func TestSigningScripts(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl absent")
	}
	repo, home, online := t.TempDir(), filepath.Join(t.TempDir(), "cles"), t.TempDir()
	deb := filepath.Join(repo, "build", "deb")
	for _, d := range []string{"packaging/keys", "packaging/release-site", "build/deb"} {
		os.MkdirAll(filepath.Join(repo, d), 0o755)
	}
	for _, f := range []string{"install", "sign-release.sh", "signing-key.sh"} {
		os.WriteFile(filepath.Join(repo, "packaging/release-site", f), []byte(read(t, "release-site/"+f)), 0o755)
	}
	os.WriteFile(filepath.Join(repo, "packaging/VERSION"), []byte("9.9.9\n"), 0o644)
	run := func(input, script string, args ...string) (string, error) {
		cmd := exec.Command("bash", append([]string{filepath.Join(repo, "packaging/release-site", script)}, args...)...)
		cmd.Stdin = strings.NewReader(input)
		cmd.Env = append(os.Environ(), "W3PANEL_SIGNING_DIR="+home, "W3PANEL_RELEASE_DIR="+online)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := run("première phrase d'essai\npremière phrase d'essai\ncourte\ncourte\n", "signing-key.sh"); err == nil || !strings.Contains(out, "trop courte") {
		t.Errorf("phrase de passe courte : %v\n%s", err, out)
	}
	if _, err := os.Stat(home); err == nil {
		t.Error("dossier des clés créé malgré le refus")
	}
	const one, two = "première phrase d'essai", " phrase de secours "
	if out, err := run(one+"\n"+one+"\n"+two+"\n"+two+"\n", "signing-key.sh"); err != nil || strings.Contains(out, one) {
		t.Fatalf("création : %v\n%s", err, out)
	}
	for _, f := range []string{"w3panel-release-1.key", "secours/w3panel-release-1-backup.key"} {
		st, err := os.Stat(filepath.Join(home, f))
		if err != nil || st.Mode().Perm() != 0o600 || !strings.Contains(readFile(t, filepath.Join(home, f)), "BEGIN ENCRYPTED PRIVATE KEY") {
			t.Errorf("%s : clé chiffrée en 0600 attendue (%v)", f, err)
		}
	}
	if out, err := run(one+"\n"+one+"\n", "signing-key.sh"); err == nil || !strings.Contains(out, "existe déjà") {
		t.Errorf("clé écrasée : %v\n%s", err, out)
	}
	installer := readFile(t, filepath.Join(repo, "packaging/release-site/install"))
	for _, k := range []string{"w3panel-release-1.pub", "w3panel-release-1-backup.pub"} {
		block, _ := pem.Decode([]byte(readFile(t, filepath.Join(repo, "packaging/keys", k))))
		if block == nil || !strings.Contains(installer, "  "+base64.StdEncoding.EncodeToString(block.Bytes)+" # "+k+"\n") {
			t.Errorf("%s absente de release-site/install", k)
		}
	}
	if out, err := exec.Command("bash", "-n", filepath.Join(repo, "packaging/release-site/install")).CombinedOutput(); err != nil {
		t.Errorf("install après recopie des clés : %v %s", err, out)
	}

	files := []string{"w3panel_9.9.9_amd64.deb", "w3panel_9.9.9_arm64.deb", "w3panel-install"}
	for _, f := range files {
		os.WriteFile(filepath.Join(deb, f), []byte(f), 0o644)
	}
	if out, err := run("mauvaise phrase\n", "sign-release.sh"); err == nil || !strings.Contains(out, "signature impossible") {
		t.Errorf("mauvaise phrase de passe : %v\n%s", err, out)
	}
	if out, err := run(one+"\n", "sign-release.sh"); err != nil {
		t.Fatalf("signature : %v\n%s", err, out)
	}
	sums := readFile(t, filepath.Join(deb, "SHA256SUMS"))
	for _, f := range append(files, "install") {
		if !strings.Contains(sums, "  "+f+"\n") {
			t.Errorf("SHA256SUMS sans %s", f)
		}
	}
	// Clé de secours : sa signature est acceptée aussi ; espaces de la phrase de passe gardés.
	if out, err := run(two+"\n", "sign-release.sh", "--key", filepath.Join(home, "secours/w3panel-release-1-backup.key")); err != nil {
		t.Errorf("clé de secours : %v\n%s", err, out)
	}

	// Versions en ligne : seule SHA256SUMS.sig est ajoutée ; un fichier changé arrête tout.
	for _, v := range []string{"1.0.0", "1.1.0"} {
		dir := filepath.Join(online, v)
		os.MkdirAll(dir, 0o755)
		os.WriteFile(filepath.Join(dir, "a.deb"), []byte(v), 0o644)
		os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(fmt.Sprintf("%x  a.deb\n", sha256.Sum256([]byte(v)))), 0o644)
	}
	os.WriteFile(filepath.Join(online, "1.1.0", "a.deb"), []byte("changé"), 0o644)
	if out, err := run(one+"\n", "sign-release.sh", "--published"); err == nil {
		t.Errorf("version altérée signée\n%s", out)
	}
	if sigs, _ := filepath.Glob(filepath.Join(online, "*", "*.sig*")); len(sigs) != 0 {
		t.Errorf("signatures écrites malgré le refus : %v", sigs)
	}
	os.WriteFile(filepath.Join(online, "1.1.0", "a.deb"), []byte("1.1.0"), 0o644)
	if out, err := run(one+"\n", "sign-release.sh", "--published"); err != nil || strings.Count(out, "Signé : ") != 2 {
		t.Errorf("versions en ligne : %v\n%s", err, out)
	}
	if out, err := run("", "sign-release.sh", "--published"); err != nil || !strings.Contains(out, "déjà signées") {
		t.Errorf("deuxième passage : %v\n%s", err, out)
	}
}
