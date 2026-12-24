package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Lot O7 : keygen crée la clé en 0600 dans un dossier en 0700, ne la remplace jamais, et donne
// la clé publique que pubkey relit ; deux phrases différentes : rien n'est écrit.
func TestKeygen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "conf", "signing.key")
	var out bytes.Buffer
	if err := run([]string{"keygen", "--out", path}, strings.NewReader("une phrase assez longue\nune autre phrase longue\n"), &out); err == nil {
		t.Fatal("phrases différentes acceptées")
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("clé écrite malgré l'erreur")
	}
	out.Reset()
	if err := run([]string{"keygen", "--out", path}, strings.NewReader("une phrase assez longue\nune phrase assez longue\n"), &out); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(path)
	dir, _ := os.Stat(filepath.Dir(path))
	if st.Mode().Perm() != 0o600 || dir.Mode().Perm() != 0o700 {
		t.Errorf("modes : %v %v", st.Mode(), dir.Mode())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	pub := lines[2]
	var got bytes.Buffer
	if err := run([]string{"pubkey", "--key", path}, nil, &got); err != nil || strings.TrimSpace(got.String()) != pub {
		t.Errorf("pubkey : %q au lieu de %q (%v)", got.String(), pub, err)
	}
	if err := run([]string{"keygen", "--out", path}, strings.NewReader("une phrase assez longue\nune phrase assez longue\n"), &out); err == nil || !strings.Contains(err.Error(), "jamais remplacé") {
		t.Errorf("clé remplacée : %v", err)
	}
	if err := run([]string{"publish", "--dir", t.TempDir()}, nil, &out); err == nil {
		t.Error("publish sans paquet accepté")
	}
	if err := run([]string{"inconnue"}, nil, &out); err == nil {
		t.Error("commande inconnue acceptée")
	}
}
