package secret

import (
	"errors"
	"strings"
	"testing"
)

func TestSealOpen(t *testing.T) {
	c, _ := New([]byte("s3cret"))
	other, _ := New([]byte("autre secret"))
	const plain = "JBSWY3DPEHPK3PXP"
	stored, err := Seal(c, plain)
	if err != nil || !Sealed(stored) || strings.Contains(stored, plain) {
		t.Fatalf("valeur chiffrée : %q %v", stored, err)
	}
	if got, err := Open(c, stored); err != nil || got != plain {
		t.Fatalf("aller-retour : %q %v", got, err)
	}
	if _, err := Open(other, stored); !errors.Is(err, ErrInvalid) {
		t.Fatalf("autre secret applicatif : %v", err)
	}
	if _, err := Open(nil, stored); !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrInvalid) {
		t.Fatalf("secret applicatif absent : %v", err)
	}
}

// Valeur en clair d'une version précédente : lue telle quelle, même sans secret applicatif.
// Valeur vide : jamais chiffrée. Sans chiffreur, rien n'est écrit en clair.
func TestSealOpenPlainEmptyAndMissingCipher(t *testing.T) {
	c, _ := New([]byte("s3cret"))
	for _, cipher := range []*Cipher{c, nil} {
		if got, err := Open(cipher, "-----BEGIN PRIVATE KEY-----"); err != nil || got != "-----BEGIN PRIVATE KEY-----" {
			t.Fatalf("valeur en clair : %q %v", got, err)
		}
		if got, err := Seal(cipher, ""); err != nil || got != "" {
			t.Fatalf("valeur vide : %q %v", got, err)
		}
	}
	if got, err := Seal(nil, "jeton"); got != "" || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("sans chiffreur : %q %v", got, err)
	}
}
