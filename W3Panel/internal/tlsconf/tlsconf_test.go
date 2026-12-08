package tlsconf

import (
	"bytes"
	"crypto/tls"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func writePair(t *testing.T, dir, name string, hosts []string, validFor time.Duration) (string, string) {
	t.Helper()
	c, k, err := SelfSigned(hosts, validFor, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cf, kf := filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
	if err := os.WriteFile(cf, c, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kf, k, 0o600); err != nil {
		t.Fatal(err)
	}
	return cf, kf
}

func TestLoadValidPair(t *testing.T) {
	cf, kf := writePair(t, t.TempDir(), "a", []string{"panel.test", "127.0.0.1"}, 24*time.Hour)
	pair, info, err := Load(cf, kf)
	if err != nil {
		t.Fatal(err)
	}
	if pair.Leaf == nil || info.Subject != "CN=panel.test" || len(info.DNSNames) != 1 {
		t.Fatalf("info inattendue : %+v", info)
	}
}

func TestLoadErrorsAreExplicit(t *testing.T) {
	dir := t.TempDir()
	cf, kf := writePair(t, dir, "a", []string{"a.test"}, time.Hour)
	_, kf2 := writePair(t, dir, "b", []string{"b.test"}, time.Hour)
	garbage := filepath.Join(dir, "garbage.pem")
	os.WriteFile(garbage, []byte("not a pem"), 0o600)

	cases := []struct {
		name, cert, key, want string
	}{
		{"certificat absent", filepath.Join(dir, "none.crt"), kf, "certificat"},
		{"clé absente", cf, filepath.Join(dir, "none.key"), "clé privée"},
		{"clé ne correspondant pas", cf, kf2, "invalide"},
		{"certificat illisible", garbage, kf, "invalide"},
		{"répertoire", dir, kf, "fichier ordinaire"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := Load(tc.cert, tc.key)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("attendu %q, reçu %v", tc.want, err)
			}
			if strings.Contains(err.Error(), "PRIVATE KEY") {
				t.Fatal("le contenu de la clé apparaît dans l'erreur")
			}
		})
	}
}

func TestManagerReloadKeepsOldOnError(t *testing.T) {
	dir := t.TempDir()
	cf, kf := writePair(t, dir, "panel", []string{"old.test"}, time.Hour)
	m, err := NewManager(cf, kf, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := m.Reload(); changed || err != nil {
		t.Fatalf("aucun changement attendu : %v %v", changed, err)
	}

	// Renouvellement valide : pris en compte.
	c2, k2, _ := SelfSigned([]string{"new.test"}, time.Hour, time.Now())
	os.WriteFile(cf, c2, 0o644)
	os.WriteFile(kf, k2, 0o600)
	future := time.Now().Add(2 * time.Second)
	os.Chtimes(cf, future, future)
	if changed, err := m.Reload(); !changed || err != nil {
		t.Fatalf("rechargement attendu : %v %v", changed, err)
	}
	if got := m.Info().Subject; got != "CN=new.test" {
		t.Fatalf("certificat non rechargé : %s", got)
	}

	// Fichier corrompu : erreur, l'ancien reste servi.
	os.WriteFile(cf, []byte("broken"), 0o644)
	if _, err := m.Reload(); err == nil {
		t.Fatal("erreur attendue sur un certificat corrompu")
	}
	cert, _ := m.GetCertificate(nil)
	if cert == nil || cert.Leaf.Subject.CommonName != "new.test" {
		t.Fatal("le certificat précédent doit rester en service")
	}
}

func TestExpiredCertificateWarnsButLoads(t *testing.T) {
	dir := t.TempDir()
	c, k, _ := SelfSigned([]string{"old.test"}, -30*time.Minute, time.Now()) // NotAfter dans le passé
	cf, kf := filepath.Join(dir, "x.crt"), filepath.Join(dir, "x.key")
	os.WriteFile(cf, c, 0o644)
	os.WriteFile(kf, k, 0o600)
	var buf bytes.Buffer
	m, err := NewManager(cf, kf, slog.New(slog.NewTextHandler(&buf, nil)))
	if err != nil {
		t.Fatalf("un certificat expiré doit être chargé : %v", err)
	}
	if !m.Info().Expired(time.Now()) || !strings.Contains(buf.String(), "hors de sa période") {
		t.Fatalf("avertissement d'expiration absent : %s", buf.String())
	}
}

func TestKeyPermissionWarning(t *testing.T) {
	dir := t.TempDir()
	_, kf := writePair(t, dir, "a", []string{"a.test"}, time.Hour)
	if w := KeyPermissionWarning(kf); w != "" {
		t.Fatalf("0600 ne doit pas avertir : %s", w)
	}
	os.Chmod(kf, 0o644)
	if w := KeyPermissionWarning(kf); w == "" {
		t.Fatal("0644 doit avertir")
	}
}

func TestCustomDomainCertificateBySNI(t *testing.T) {
	dir := t.TempDir()
	cf, kf := writePair(t, dir, "panel", []string{"panel.test"}, time.Hour)
	m, err := NewManager(cf, kf, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	xc, xk := filepath.Join(dir, "custom-domain.crt"), filepath.Join(dir, "custom-domain.key")
	if err := m.SetExtra(xc, xk); err != nil {
		t.Fatalf("paire absente : %v", err)
	}
	name := func(server string) string {
		c, _ := m.GetCertificate(&tls.ClientHelloInfo{ServerName: server})
		return c.Leaf.Subject.CommonName
	}
	if name("cp.example.test") != "panel.test" {
		t.Fatal("certificat principal attendu sans domaine personnalisé")
	}
	// Paire écrite par le panneau : prise en compte au rechargement suivant.
	writePair(t, dir, "custom-domain", []string{"cp.example.test"}, time.Hour)
	if changed, err := m.Reload(); !changed || err != nil {
		t.Fatalf("rechargement : %v %v", changed, err)
	}
	if name("cp.example.test") != "cp.example.test" || name("CP.example.test") != "cp.example.test" || name("autre.test") != "panel.test" || name("") != "panel.test" {
		t.Fatal("choix par SNI")
	}
	// Domaine retiré : retour au certificat principal.
	os.Remove(xc)
	os.Remove(xk)
	if changed, _ := m.Reload(); !changed || name("cp.example.test") != "panel.test" {
		t.Fatal("paire retirée encore servie")
	}
}

// PublicKey (AX-1) : clé publique du certificat principal servi ; avec refresh, un certificat
// renouvelé sur disque est relu avant d'être rendu, sans attendre le contrôle périodique.
func TestManagerPublicKey(t *testing.T) {
	dir := t.TempDir()
	cf, kf := writePair(t, dir, "panel", []string{"old.test"}, time.Hour)
	m, err := NewManager(cf, kf, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := m.GetCertificate(nil)
	first := m.PublicKey(false)
	if len(first) == 0 || string(first) != string(cert.Leaf.RawSubjectPublicKeyInfo) {
		t.Fatal("clé publique du certificat servi attendue")
	}
	c2, k2, _ := SelfSigned([]string{"new.test"}, time.Hour, time.Now())
	os.WriteFile(cf, c2, 0o644)
	os.WriteFile(kf, k2, 0o600)
	future := time.Now().Add(2 * time.Second)
	os.Chtimes(cf, future, future)
	if string(m.PublicKey(false)) != string(first) {
		t.Fatal("sans refresh, la clé en service ne change pas")
	}
	if got := m.PublicKey(true); len(got) == 0 || string(got) == string(first) {
		t.Fatal("avec refresh, la clé du certificat renouvelé est attendue")
	}
}
