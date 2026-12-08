package keys

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestValidName(t *testing.T) {
	for _, ok := range []string{"github_mon-site", "a", "deploy.key", "k_1-2", strings.Repeat("a", 63)} {
		if !ValidName(ok) {
			t.Errorf("%q refusé", ok)
		}
	}
	for _, bad := range []string{"", "-x", "_x", ".x", "a..b", "../x", "a/b", "A", "a b", "a;b", "a\nb", "é", strings.Repeat("a", 64), "~root"} {
		if ValidName(bad) {
			t.Errorf("%q accepté", bad)
		}
	}
	for _, c := range [][3]string{{"github", "www.Mon-Site.fr", "github_www-mon-site-fr"}, {"deploy", "a.b", "deploy_a-b"}} {
		if got := SuggestName(c[0], c[1]); got != c[2] || !ValidName(got) {
			t.Errorf("%v : %q", c, got)
		}
	}
	if n := SuggestName("github", strings.Repeat("a", 80)+".com"); len(n) > 63 || !ValidName(n) {
		t.Errorf("nom long : %q", n)
	}
}

// Ed25519 au format OpenSSH, relu par ssh-keygen quand il est présent ; clé publique et
// empreinte cohérentes ; passphrase exigée et vérifiée ; nom invalide et passphrase trop courte
// refusés.
func TestGenerateAndUnlock(t *testing.T) {
	k, err := Generate("github_site", "")
	if err != nil || k.Passphrase || !strings.HasPrefix(k.Public, "ssh-ed25519 AAAA") || !strings.HasSuffix(k.Public, " github_site") ||
		!strings.HasPrefix(k.Fingerprint, "SHA256:") || !strings.Contains(string(k.Private), "BEGIN OPENSSH PRIVATE KEY") {
		t.Fatalf("%+v %v", k, err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k.Public))
	if err != nil || ssh.FingerprintSHA256(pub) != k.Fingerprint || pub.Type() != ssh.KeyAlgoED25519 {
		t.Fatalf("clé publique : %v", err)
	}
	plain, err := Unlock(k.Private, "")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey(plain)
	if err != nil || ssh.FingerprintSHA256(signer.PublicKey()) != k.Fingerprint {
		t.Fatalf("clé déchiffrée : %v", err)
	}
	if kg, err := exec.LookPath("ssh-keygen"); err == nil {
		f := filepath.Join(t.TempDir(), "k")
		os.WriteFile(f, plain, 0o600)
		out, err := exec.Command(kg, "-y", "-f", f).Output()
		if err != nil || !strings.HasPrefix(k.Public, strings.TrimSpace(string(out))) {
			t.Fatalf("ssh-keygen -y : %v %q", err, out)
		}
	}

	k2, err := Generate("k2", "correct horse battery")
	if err != nil || !k2.Passphrase {
		t.Fatalf("%+v %v", k2, err)
	}
	if _, err := ssh.ParseRawPrivateKey(k2.Private); err == nil {
		t.Fatal("clé avec passphrase lisible sans elle")
	}
	for _, bad := range []string{"", "mauvaise passphrase"} {
		if _, err := Unlock(k2.Private, bad); !errors.Is(err, ErrPassphrase) {
			t.Errorf("passphrase %q : %v", bad, err)
		}
	}
	plain2, err := Unlock(k2.Private, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if s, err := ssh.ParsePrivateKey(plain2); err != nil || ssh.FingerprintSHA256(s.PublicKey()) != k2.Fingerprint {
		t.Fatalf("déchiffrée : %v", err)
	}
	if _, err := Generate("../x", ""); !errors.Is(err, ErrName) {
		t.Fatalf("nom : %v", err)
	}
	if _, err := Generate("k3", "court"); !errors.Is(err, ErrPassphraseLength) {
		t.Fatalf("passphrase courte : %v", err)
	}
	// Deux clés : différentes.
	if k3, _ := Generate("github_site", ""); k3.Fingerprint == k.Fingerprint {
		t.Fatal("même clé générée deux fois")
	}
}
