package secret

import (
	_ "embed"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// Vecteurs produits par la bibliothèque defuse/php-encryption.
//
//go:embed testdata/defuse.json
var vectorsJSON []byte

type vectors struct {
	Secret string `json:"secret"`
	Cases  []struct {
		Plain  string `json:"plain"`
		Cipher string `json:"cipher"`
	} `json:"cases"`
}

func load(t *testing.T) vectors {
	t.Helper()
	var v vectors
	if err := json.Unmarshal(vectorsJSON, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestDecryptPHPVectors(t *testing.T) {
	v := load(t)
	c, _ := New([]byte(v.Secret))
	for _, tc := range v.Cases {
		got, err := c.Decrypt(tc.Cipher)
		if err != nil || got != tc.Plain {
			t.Errorf("déchiffrement de %q : %q, %v", tc.Plain, got, err)
		}
	}
}

func TestRoundTrip(t *testing.T) {
	c, _ := New([]byte("s3cret"))
	for _, plain := range []string{"", "root", "p@ss w0rd", "ünïcødé ✓", strings.Repeat("x", 5000)} {
		ct, err := c.Encrypt(plain)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(ct, "def50200") || len(ct) != 2*(minSize+len(plain)) {
			t.Fatalf("format inattendu : %s…", ct[:16])
		}
		got, err := c.Decrypt(ct)
		if err != nil || got != plain {
			t.Fatalf("aller-retour : %q %v", got, err)
		}
	}
}

func TestDecryptRejects(t *testing.T) {
	v := load(t)
	good := v.Cases[1].Cipher
	c, _ := New([]byte(v.Secret))
	other, _ := New([]byte("autre secret"))
	flip := []byte(good)
	if flip[len(flip)-1] == '0' {
		flip[len(flip)-1] = '1'
	} else {
		flip[len(flip)-1] = '0'
	}
	cases := map[string]func() (string, error){
		"mauvais secret":   func() (string, error) { return other.Decrypt(good) },
		"HMAC altéré":      func() (string, error) { return c.Decrypt(string(flip)) },
		"hexadécimal faux": func() (string, error) { return c.Decrypt("zz" + good[2:]) },
		"trop court":       func() (string, error) { return c.Decrypt(good[:100]) },
		"en-tête v1":       func() (string, error) { return c.Decrypt("def50100" + good[8:]) },
	}
	for name, fn := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := fn(); !errors.Is(err, ErrInvalid) {
				t.Fatalf("attendu ErrInvalid, reçu %v", err)
			}
		})
	}
	if _, err := New(nil); err == nil {
		t.Fatal("APP_SECRET vide accepté")
	}
}
