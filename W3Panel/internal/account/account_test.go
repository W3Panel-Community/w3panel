package account

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"w3panel/internal/auth"
	"w3panel/internal/secret"
	"w3panel/internal/store"
)

var ctx = context.Background()

func setup(t *testing.T) (*Service, *time.Time) {
	t.Helper()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0).UTC()
	return &Service{DB: db, Limiter: auth.NewLimiter(), Now: func() time.Time { return now }, Cipher: testCipher()}, &now
}

func addUser(t *testing.T, s *Service, name, hash, role string, mfa, active bool, secret string) int64 {
	t.Helper()
	res, err := s.DB.ExecContext(ctx, `INSERT INTO user (timezone_id, created_at, updated_at, user_name, first_name, last_name, email, password, role, mfa, mfa_secret, status)
		VALUES (1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', ?, 'F', 'L', ? , ?, ?, ?, ?, ?)`, name, name+"@example.test", hash, role, mfa, secret, active)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	return id
}

func symfonyHash(t *testing.T) string {
	// Argon2id de « admin123! ».
	h, err := auth.HashPassword("admin123!")
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestLoginSuccessRecordsEvent(t *testing.T) {
	s, _ := setup(t)
	addUser(t, s, "admin", symfonyHash(t), RoleAdmin, false, true, "ABCDEFGHIJKLMNOP")
	u, err := s.Login(ctx, "admin", "admin123!", Client{IP: "203.0.113.5", UserAgent: "test-agent"})
	if err != nil || u == nil || !u.IsAdmin() {
		t.Fatalf("connexion : %+v %v", u, err)
	}
	var name, role, ip, ua, created string
	var data sql.NullString
	err = s.DB.QueryRowContext(ctx, `SELECT event_name, user_role, source_ip_address, user_agent, CAST(created_at AS TEXT), event_data FROM event`).
		Scan(&name, &role, &ip, &ua, &created, &data)
	if err != nil || name != "LOGIN" || role != RoleAdmin || ip != "203.0.113.5" || ua != "test-agent" || created != "2027-01-15 08:00:00" || data.Valid {
		t.Fatalf("événement : %s %s %s %s %s %v %v", name, role, ip, ua, created, data, err)
	}
}

func TestLoginRehashesBcrypt(t *testing.T) {
	s, _ := setup(t)
	// Hachage PHP réel (bcrypt) de « pässwörd ✓ ».
	const bcryptHash = "$2y$13$e6rkmIFUYBL8JQDxGGmtBe.noPrf2MVj4sdnF7QfLzO0yw61mMafy"
	id := addUser(t, s, "bob", bcryptHash, RoleUser, false, true, "ABCDEFGHIJKLMNOP")
	if _, err := s.Login(ctx, "bob", "pässwörd ✓", Client{IP: "1.1.1.1"}); err != nil {
		t.Fatal(err)
	}
	u, _ := Repo{s.DB}.ByID(ctx, id)
	if ok, rehash, _ := auth.VerifyPassword(u.Password, "pässwörd ✓"); !ok || rehash {
		t.Fatalf("hachage non réécrit en Argon2id : %s", u.Password[:10])
	}
}

func TestLoginFailuresAreIndistinguishable(t *testing.T) {
	s, _ := setup(t)
	addUser(t, s, "admin", symfonyHash(t), RoleAdmin, false, true, "ABCDEFGHIJKLMNOP")
	addUser(t, s, "off", symfonyHash(t), RoleUser, false, false, "ABCDEFGHIJKLMNOQ")
	for name, c := range map[string][2]string{
		"mauvais mot de passe": {"admin", "nope"},
		"compte inconnu":       {"ghost", "admin123!"},
		"compte désactivé":     {"off", "admin123!"},
		"casse différente":     {"Admin", "admin123!"},
	} {
		if _, err := s.Login(ctx, c[0], c[1], Client{IP: "10.0.0." + name[:1]}); !errors.Is(err, ErrBadCredentials) {
			t.Errorf("%s : %v", name, err)
		}
	}
	var n int
	s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM event`).Scan(&n)
	if n != 0 {
		t.Fatal("échec journalisé comme connexion")
	}
}

// TestLoginThrottled : 5 échecs bloquent l'adresse (et le couple compte, adresse) 15 minutes,
// sans empêcher le titulaire de se connecter depuis une autre adresse ; le compte seul n'est
// bloqué qu'au-delà de loginUserMax échecs, toutes adresses confondues (audit AM-2).
func TestLoginThrottled(t *testing.T) {
	s, now := setup(t)
	addUser(t, s, "admin", symfonyHash(t), RoleAdmin, false, true, "ABCDEFGHIJKLMNOP")
	for i := 0; i < 5; i++ {
		s.Login(ctx, "admin", "bad", Client{IP: "198.51.100.1"})
	}
	if _, err := s.Login(ctx, "admin", "admin123!", Client{IP: "198.51.100.1"}); !errors.Is(err, ErrThrottled) {
		t.Fatalf("adresse non bloquée : %v", err)
	}
	if _, err := s.Login(ctx, "admin", "admin123!", Client{IP: "198.51.100.2"}); err != nil {
		t.Fatalf("titulaire bloqué depuis une autre adresse : %v", err)
	}
	// Attaque répartie : au-delà de loginUserMax échecs, le compte lui-même est bloqué.
	for i := 0; i < loginUserMax; i++ {
		s.Login(ctx, "admin", "bad", Client{IP: fmt.Sprintf("203.0.113.%d", i%250)})
	}
	if _, err := s.Login(ctx, "admin", "admin123!", Client{IP: "198.51.100.3"}); !errors.Is(err, ErrThrottled) {
		t.Fatalf("compte non bloqué après %d échecs : %v", loginUserMax, err)
	}
	*now = now.Add(16 * time.Minute)
	if _, err := s.Login(ctx, "admin", "admin123!", Client{IP: "198.51.100.2"}); err != nil {
		t.Fatalf("blocage non levé : %v", err)
	}
}

// APP-5 (G-375) : depuis la boucle locale, partagée par tous les processus de la machine, les
// échecs sur un autre nom de compte ne bloquent pas l'administrateur ; ceux sur son propre compte
// le bloquent toujours.
func TestLoopbackLoginNotBlockedByOtherAccounts(t *testing.T) {
	s, _ := setup(t)
	addUser(t, s, "admin", symfonyHash(t), RoleAdmin, false, true, "ABCDEFGHIJKLMNOP")
	for _, ip := range []string{"127.0.0.1", "::1"} {
		for i := 0; i < 10; i++ {
			s.Login(ctx, fmt.Sprintf("x%d", i), "bad", Client{IP: ip})
		}
		if _, err := s.Login(ctx, "admin", "admin123!", Client{IP: ip}); err != nil {
			t.Fatalf("%s : administrateur bloqué par les échecs d'autres comptes : %v", ip, err)
		}
	}
	for i := 0; i < 5; i++ {
		s.Login(ctx, "admin", "bad", Client{IP: "127.0.0.1"})
	}
	if _, err := s.Login(ctx, "admin", "admin123!", Client{IP: "127.0.0.1"}); !errors.Is(err, ErrThrottled) {
		t.Fatalf("couple (compte, boucle locale) non bloqué : %v", err)
	}
}

// TestLoginThrottleHoldsUnderConcurrency : des tentatives simultanées ne passent pas toutes
// le contrôle avant le premier échec enregistré (audit AM-1) : au plus 5 sont vérifiées.
func TestLoginThrottleHoldsUnderConcurrency(t *testing.T) {
	s, _ := setup(t)
	addUser(t, s, "admin", symfonyHash(t), RoleAdmin, false, true, "ABCDEFGHIJKLMNOP")
	var wg sync.WaitGroup
	var mu sync.Mutex
	checked := 0
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.Login(ctx, "admin", "bad", Client{IP: "198.51.100.9"}); errors.Is(err, ErrBadCredentials) {
				mu.Lock()
				checked++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if checked > 5 {
		t.Fatalf("%d mots de passe vérifiés au lieu de 5 au plus", checked)
	}
}

func TestVerifyMFAWithReplayProtection(t *testing.T) {
	s, now := setup(t)
	secret, _ := auth.NewTOTPSecret()
	id := addUser(t, s, "admin", symfonyHash(t), RoleAdmin, true, true, secret)
	code, _ := auth.TOTPCode(secret, auth.TimeSlice(*now))
	if err := s.VerifyMFA(ctx, id, code, Client{IP: "1.1.1.1"}); err != nil {
		t.Fatalf("code valide refusé : %v", err)
	}
	if err := s.VerifyMFA(ctx, id, code, Client{IP: "1.1.1.1"}); !errors.Is(err, ErrBadMFACode) {
		t.Fatalf("rejeu accepté : %v", err)
	}
	*now = now.Add(30 * time.Second)
	next, _ := auth.TOTPCode(secret, auth.TimeSlice(*now))
	if err := s.VerifyMFA(ctx, id, next, Client{IP: "1.1.1.1"}); err != nil {
		t.Fatalf("code suivant refusé : %v", err)
	}
	if err := s.VerifyMFA(ctx, id, "000000", Client{IP: "1.1.1.1"}); err == nil {
		t.Fatal("code faux accepté")
	}
}

// TestDummyHashMatchesPasswordParameters (AF-20) : l'empreinte factice est une Argon2id
// valide, aux paramètres de auth.HashPassword. La mesure des durées (même temps qu'un vrai mot
// de passe) est dans account_timing_test.go, sous l'étiquette « timing » (G-275,
// LP-AUDIT-175 : instable sur les machines de CI chargées) : go test -tags timing.
func TestDummyHashMatchesPasswordParameters(t *testing.T) {
	real, err := auth.HashPassword("mot de passe réel")
	if err != nil {
		t.Fatal(err)
	}
	params := func(h string) string { return strings.Join(strings.Split(h, "$")[:4], "$") }
	if params(dummyHash) != params(real) {
		t.Fatalf("paramètres de l'empreinte factice %q, de HashPassword %q : régénérer dummyHash", params(dummyHash), params(real))
	}
	if ok, _, err := auth.VerifyPassword(dummyHash, "admin123!"); ok || err != nil {
		t.Fatalf("empreinte factice : ok=%v err=%v", ok, err)
	}
}

// TestVerifyCurrentPassword (AF-24) : bon mot de passe accepté, faux refusé, blocage après
// 5 échecs même avec le bon ; compte désactivé refusé.
func TestVerifyCurrentPassword(t *testing.T) {
	s, _ := setup(t)
	id := addUser(t, s, "admin", symfonyHash(t), RoleAdmin, false, true, "AAAAAAAAAAAAAAAA")
	off := addUser(t, s, "off", symfonyHash(t), RoleUser, false, false, "BBBBBBBBBBBBBBBB")
	c := Client{IP: "203.0.113.9"}
	if err := s.VerifyCurrentPassword(ctx, id, "admin123!", c); err != nil {
		t.Fatalf("bon mot de passe refusé : %v", err)
	}
	if err := s.VerifyCurrentPassword(ctx, off, "admin123!", Client{IP: "192.0.2.1"}); !errors.Is(err, ErrBadCurrentPassword) {
		t.Fatalf("compte désactivé : %v", err)
	}
	for range 5 {
		if err := s.VerifyCurrentPassword(ctx, id, "faux", c); !errors.Is(err, ErrBadCurrentPassword) {
			t.Fatalf("mauvais mot de passe : %v", err)
		}
	}
	if err := s.VerifyCurrentPassword(ctx, id, "admin123!", Client{IP: "198.51.100.4"}); !errors.Is(err, ErrThrottled) {
		t.Fatalf("pas de blocage après 5 échecs : %v", err)
	}
}

// testCipher : chiffreur des essais (secret applicatif fixe).
func testCipher() *secret.Cipher {
	c, _ := secret.New([]byte("app-secret"))
	return c
}

// Secret TOTP chiffré en base : la connexion passe par le secret déchiffré. Un secret applicatif
// changé ou absent refuse la connexion, sans jamais admettre un compte sans code valide ;
// l'activation est refusée aussi, plutôt qu'un secret écrit en clair.
func TestMFASecretSealed(t *testing.T) {
	s, now := setup(t)
	totp, _ := auth.NewTOTPSecret()
	id := addUser(t, s, "admin", "x", RoleAdmin, false, true, "ANCIENSECRET")
	code, _ := auth.TOTPCode(totp, auth.TimeSlice(*now))
	good := s.Cipher
	s.Cipher = nil
	if ok, err := s.EnableMFA(ctx, id, totp, code); ok || !errors.Is(err, secret.ErrUnavailable) {
		t.Fatalf("activation sans secret applicatif : %v %v", ok, err)
	}
	if u, _ := (Repo{s.DB}).ByID(ctx, id); u.MFA || u.MFASecret != "ANCIENSECRET" {
		t.Fatalf("compte modifié : %+v", u)
	}
	s.Cipher = good
	if ok, err := s.EnableMFA(ctx, id, totp, code); !ok || err != nil {
		t.Fatalf("activation : %v %v", ok, err)
	}
	*now = now.Add(30 * time.Second)
	next, _ := auth.TOTPCode(totp, auth.TimeSlice(*now))
	other, _ := secret.New([]byte("autre secret"))
	for name, tc := range map[string]struct {
		cipher *secret.Cipher
		want   error
	}{"secret changé": {other, secret.ErrInvalid}, "secret absent": {nil, secret.ErrUnavailable}} {
		s.Cipher = tc.cipher
		if err := s.VerifyMFA(ctx, id, next, Client{IP: "1.1.1.1"}); !errors.Is(err, tc.want) {
			t.Fatalf("%s : %v", name, err)
		}
	}
	s.Cipher = good
	if err := s.VerifyMFA(ctx, id, next, Client{IP: "1.1.1.1"}); err != nil {
		t.Fatalf("code valide refusé : %v", err)
	}
}
