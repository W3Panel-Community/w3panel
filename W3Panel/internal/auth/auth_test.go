package auth

import (
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// Vecteurs de référence figés.
//
//go:embed testdata/passwords.json
var passwordVectors []byte

func TestVerifySymfonyHashes(t *testing.T) {
	var v struct {
		Cases []struct {
			PlainB64 string `json:"plain_b64"`
			Hash     string `json:"hash"`
			Source   string `json:"source"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(passwordVectors, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Cases) < 6 {
		t.Fatalf("vecteurs insuffisants : %d", len(v.Cases))
	}
	for _, c := range v.Cases {
		plain, _ := base64.StdEncoding.DecodeString(c.PlainB64)
		ok, rehash, err := VerifyPassword(c.Hash, string(plain))
		if err != nil || !ok {
			t.Errorf("%s, mot de passe de %d octets : ok=%v err=%v", c.Source, len(plain), ok, err)
		}
		if strings.HasPrefix(c.Hash, "$2") && !rehash {
			t.Errorf("bcrypt doit être réécrit en Argon2id")
		}
		if bad, _, _ := VerifyPassword(c.Hash, string(plain)+"x"); bad {
			t.Errorf("%s : mauvais mot de passe accepté", c.Source)
		}
	}
}

// Comportement propre aux mots de passe bcrypt longs : pas de troncature à 72 octets.
func TestBcryptLongPasswordNotTruncated(t *testing.T) {
	var v struct {
		Cases []struct {
			PlainB64 string `json:"plain_b64"`
			Hash     string `json:"hash"`
		} `json:"cases"`
	}
	json.Unmarshal(passwordVectors, &v)
	for _, c := range v.Cases {
		plain, _ := base64.StdEncoding.DecodeString(c.PlainB64)
		if len(plain) == 73 {
			// Avec une troncature (comportement bcrypt brut), les 72 premiers octets suffiraient.
			if ok, _, _ := VerifyPassword(c.Hash, string(plain[:72])); ok {
				t.Fatal("72 premiers octets acceptés : la règle base64(sha512) de Symfony n'est pas appliquée")
			}
			return
		}
	}
	t.Fatal("vecteur de 73 octets absent")
}

func TestHashPasswordArgon2id(t *testing.T) {
	h, err := HashPassword("nouveau mot de passe")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=65536,t=4,p=1$") {
		t.Fatalf("format : %s", h)
	}
	ok, rehash, err := VerifyPassword(h, "nouveau mot de passe")
	if !ok || rehash || err != nil {
		t.Fatalf("vérification : %v %v %v", ok, rehash, err)
	}
	if ok, _, _ := VerifyPassword(h, "autre"); ok {
		t.Fatal("mauvais mot de passe accepté")
	}
}

func TestVerifyRejects(t *testing.T) {
	h, _ := HashPassword("abc")
	for name, c := range map[string]struct{ hash, plain string }{
		"vide":                {h, ""},
		"trop long":           {h, strings.Repeat("a", 4097)},
		"format inconnu":      {"plaintext", "plaintext"},
		"argon2i":             {"$argon2i$v=19$m=65536,t=4,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA", "x"},
		"mémoire démesurée":   {"$argon2id$v=19$m=99999999,t=4,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA", "x"},
		"paramètre inattendu": {"$argon2id$v=19$m=65536,t=4,p=1,x=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA", "x"},
	} {
		if ok, _, _ := VerifyPassword(c.hash, c.plain); ok {
			t.Errorf("%s : accepté", name)
		}
	}
}

// Vecteurs RFC 6238 (SHA1, secret ASCII « 12345678901234567890 »), tronqués à 6 chiffres.
func TestTOTPRFC6238(t *testing.T) {
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	for unix, want := range map[int64]string{59: "287082", 1111111109: "081804", 1234567890: "005924", 2000000000: "279037"} {
		got, err := TOTPCode(secret, unix/30)
		if err != nil || got != want {
			t.Errorf("t=%d : %s, attendu %s (%v)", unix, got, want, err)
		}
	}
}

func TestVerifyTOTPWindowAndReplay(t *testing.T) {
	secret, _ := NewTOTPSecret()
	now := time.Unix(1_700_000_000, 0)
	cur := TimeSlice(now)
	for i := int64(-2); i <= 2; i++ {
		code, _ := TOTPCode(secret, cur+i)
		if _, ok := VerifyTOTP(secret, code, now, 0); !ok {
			t.Errorf("pas %+d refusé", i)
		}
	}
	for _, i := range []int64{-3, 3} {
		code, _ := TOTPCode(secret, cur+i)
		if s, ok := VerifyTOTP(secret, code, now, 0); ok {
			// Collision possible (1 chance sur 10^6) si le même code tombe dans la fenêtre.
			if c2, _ := TOTPCode(secret, s); c2 != code {
				t.Errorf("pas %+d accepté", i)
			}
		}
	}
	code, _ := TOTPCode(secret, cur)
	slice, ok := VerifyTOTP(secret, code, now, 0)
	if !ok || slice != cur {
		t.Fatal("code courant refusé")
	}
	if _, ok := VerifyTOTP(secret, code, now, slice); ok {
		t.Fatal("rejeu accepté")
	}
	if _, ok := VerifyTOTP(secret, "12345", now, 0); ok {
		t.Fatal("code de 5 chiffres accepté")
	}
}

func TestNewTOTPSecret(t *testing.T) {
	s, err := NewTOTPSecret()
	if err != nil || len(s) != 16 || strings.Trim(s, base32Alphabet) != "" {
		t.Fatalf("secret : %q %v", s, err)
	}
	if _, err := TOTPCode(s, 1); err != nil {
		t.Fatal(err)
	}
}

func TestTOTPURI(t *testing.T) {
	got := TOTPURI("ABCDEFGHIJKLMNOP", "admin user", "wpanel & co")
	if got != "otpauth://totp/admin%20user?secret=ABCDEFGHIJKLMNOP&issuer=wpanel+%26+co" {
		t.Fatal(got)
	}
}

func TestLimiter(t *testing.T) {
	l := NewLimiter()
	now := time.Unix(1_800_000_000, 0)
	for i := 0; i < 4; i++ {
		l.Fail(now.Add(time.Duration(i)*time.Minute), "user:admin", "ip:1.2.3.4")
	}
	if l.Blocked(now.Add(5*time.Minute), "user:admin") {
		t.Fatal("bloqué après 4 échecs")
	}
	l.Fail(now.Add(5*time.Minute), "user:admin", "ip:1.2.3.4")
	if !l.Blocked(now.Add(6*time.Minute), "user:admin") || !l.Blocked(now.Add(6*time.Minute), "ip:9.9.9.9", "ip:1.2.3.4") {
		t.Fatal("non bloqué après 5 échecs")
	}
	if l.Blocked(now.Add(21*time.Minute), "user:admin") {
		t.Fatal("blocage au-delà de 15 minutes")
	}
	// Échecs espacés de plus de 15 minutes : jamais de blocage.
	l2 := NewLimiter()
	for i := 0; i < 10; i++ {
		l2.Fail(now.Add(time.Duration(i)*16*time.Minute), "k")
	}
	if l2.Blocked(now.Add(160*time.Minute), "k") {
		t.Fatal("blocage hors fenêtre")
	}
	l.Succeed("user:admin")
	if l.Blocked(now.Add(6*time.Minute), "user:admin") {
		t.Fatal("succès sans effet")
	}
}
