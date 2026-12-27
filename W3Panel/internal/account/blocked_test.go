package account

import (
	"errors"
	"testing"
	"time"
)

// Login Protection (G-397) : une adresse en exception n'est pas arrêtée par le seuil ordinaire
// (connexion, code MFA, mot de passe actuel ; plafond par compte : TestExemptCeiling) ni par
// le blocage posé depuis d'autres adresses ; les autres adresses bloquées sont listées une fois chacune avec
// leur blocage, et débloquées par adresse (forme canonique) ; durée du message en minutes.
func TestExemptAndBlockedAddresses(t *testing.T) {
	s, now := setup(t)
	id := addUser(t, s, "admin", symfonyHash(t), RoleAdmin, false, true, "ABCDEFGHIJKLMNOP")
	s.Limiter.SetPolicy(3, 15*time.Minute, time.Hour)
	s.Exempt = func(ip string) bool { return ip == "198.51.100.9" }
	exempt := Client{IP: "198.51.100.9"}
	for i := 0; i < 10; i++ {
		if _, err := s.Login(ctx, "admin", "faux", exempt); !errors.Is(err, ErrBadCredentials) {
			t.Fatalf("exception limitée à l'essai %d : %v", i+1, err)
		}
		if err := s.VerifyCurrentPassword(ctx, id, "faux", exempt); !errors.Is(err, ErrBadCurrentPassword) {
			t.Fatalf("mot de passe actuel limité : %v", err)
		}
	}
	attacker := Client{IP: "203.0.113.5"}
	for i := 0; i < 3; i++ {
		s.Login(ctx, "admin", "faux", attacker)
	}
	if _, err := s.Login(ctx, "admin", "admin123!", attacker); !errors.Is(err, ErrThrottled) {
		t.Fatalf("attaquant non bloqué : %v", err)
	}
	if _, err := s.Login(ctx, "admin", "admin123!", exempt); err != nil {
		t.Fatalf("exception bloquée : %v", err)
	}
	*now = now.Add(time.Minute)
	bl := s.BlockedAddresses(*now)
	if len(bl) != 1 || bl[0].Address != "203.0.113.5" || !bl[0].Until.Equal(bl[0].Since.Add(time.Hour)) {
		t.Fatalf("bloquées : %+v", bl)
	}
	if s.ThrottleMinutes() != 60 {
		t.Errorf("minutes : %d", s.ThrottleMinutes())
	}
	if n := s.UnblockAddress("::ffff:203.0.113.5"); n != 2 { // login-user-ip et login-ip
		t.Fatalf("clés effacées : %d", n)
	}
	if _, err := s.Login(ctx, "admin", "admin123!", attacker); err != nil {
		t.Fatalf("toujours bloquée : %v", err)
	}
	if s.UnblockAddress("nimporte") != 0 {
		t.Error("adresse illisible")
	}
}

// Plafond des exceptions (G-401, décision du 5 déc. 2026) : une adresse en exception n'est pas
// arrêtée par le seuil ordinaire, mais exemptMax échecs sur un même compte bloquent ce compte
// pour toutes les adresses en exception, pour l'opération visée seulement ; les autres
// adresses et les autres comptes ne sont pas touchés. Sans ce plafond, un code de double
// authentification se devinait sans limite depuis un réseau en exception.
func TestExemptCeiling(t *testing.T) {
	s, _ := setup(t)
	id := addUser(t, s, "admin", symfonyHash(t), RoleAdmin, false, true, "ABCDEFGHIJKLMNOP")
	other := addUser(t, s, "autre", symfonyHash(t), RoleAdmin, false, true, "ABCDEFGHIJKLMNOQ")
	s.Limiter.SetPolicy(3, 15*time.Minute, time.Hour)
	s.Exempt = func(ip string) bool { return ip == "198.51.100.9" || ip == "198.51.100.10" }
	exempt, exempt2, plain := Client{IP: "198.51.100.9"}, Client{IP: "198.51.100.10"}, Client{IP: "203.0.113.5"}
	for i := 0; i < exemptMax; i++ {
		if err := s.VerifyMFA(ctx, id, "x", exempt); !errors.Is(err, ErrBadMFACode) {
			t.Fatalf("essai %d : %v", i+1, err)
		}
	}
	for _, c := range []Client{exempt, exempt2} {
		if err := s.VerifyMFA(ctx, id, "x", c); !errors.Is(err, ErrThrottled) {
			t.Fatalf("%s après %d échecs : %v", c.IP, exemptMax, err)
		}
	}
	if err := s.VerifyMFA(ctx, id, "x", plain); !errors.Is(err, ErrBadMFACode) {
		t.Errorf("adresse ordinaire bloquée par le plafond des exceptions : %v", err)
	}
	if err := s.VerifyMFA(ctx, other, "x", exempt); !errors.Is(err, ErrBadMFACode) {
		t.Errorf("autre compte bloqué : %v", err)
	}
	if _, err := s.Login(ctx, "admin", "admin123!", exempt); err != nil {
		t.Errorf("connexion bloquée par le plafond du code : %v", err)
	}
	if len(s.BlockedAddresses(s.Now())) != 0 {
		t.Errorf("le plafond d'un compte ne désigne pas une adresse : %+v", s.BlockedAddresses(s.Now()))
	}
}

// Déblocage d'une adresse (G-401) : le code de double authentification et le mot de passe
// actuel ratés depuis elle bloquent aussi la clé du compte, au même instant ; elle est levée
// avec celles de l'adresse (sinon le compte restait refusé depuis toute adresse). Une clé de
// compte bloquée à un autre instant, par d'autres adresses, n'est pas levée.
func TestUnblockAddressClearsAccountKeys(t *testing.T) {
	s, now := setup(t)
	id := addUser(t, s, "admin", symfonyHash(t), RoleAdmin, false, true, "ABCDEFGHIJKLMNOP")
	s.Limiter.SetPolicy(3, 15*time.Minute, time.Hour)
	a, b, c := Client{IP: "203.0.113.5"}, Client{IP: "203.0.113.6"}, Client{IP: "203.0.113.7"}
	for i := 0; i < 3; i++ {
		s.VerifyMFA(ctx, id, "x", a)
		s.VerifyCurrentPassword(ctx, id, "faux", a)
	}
	if err := s.VerifyMFA(ctx, id, "x", b); !errors.Is(err, ErrThrottled) {
		t.Fatalf("compte non bloqué depuis une autre adresse : %v", err)
	}
	if n := s.UnblockAddress(a.IP); n != 4 { // mfa-ip, reauth-ip, mfa-user, reauth-user
		t.Fatalf("clés effacées : %d", n)
	}
	for _, cl := range []Client{a, b} {
		if err := s.VerifyMFA(ctx, id, "x", cl); !errors.Is(err, ErrBadMFACode) {
			t.Errorf("code toujours bloqué depuis %s : %v", cl.IP, err)
		}
		if err := s.VerifyCurrentPassword(ctx, id, "faux", cl); !errors.Is(err, ErrBadCurrentPassword) {
			t.Errorf("mot de passe actuel toujours bloqué depuis %s : %v", cl.IP, err)
		}
	}
	// Compte bloqué par trois adresses à tour de rôle : aucune n'est bloquée elle-même, le
	// blocage du compte ne se lève pas avec l'une d'elles.
	s.Limiter.Clear(func(string) bool { return true })
	for _, cl := range []Client{a, b, c} {
		*now = now.Add(time.Second)
		s.VerifyMFA(ctx, id, "x", cl)
	}
	s.UnblockAddress(c.IP)
	if err := s.VerifyMFA(ctx, id, "x", c); !errors.Is(err, ErrThrottled) {
		t.Errorf("blocage du compte levé par une adresse non bloquée : %v", err)
	}
}

func TestKeyAddress(t *testing.T) {
	for key, want := range map[string]string{
		"login-user-ip:abcd|203.0.113.5": "203.0.113.5", "login-user-ip:abcd|2001:db8::1": "2001:db8::1",
		"login-ip:203.0.113.5": "203.0.113.5", "mfa-ip:2001:db8::1": "2001:db8::1", "reauth-ip:127.0.0.1": "127.0.0.1",
		"login-user-ip:abcd|2001:db8::/64": "2001:db8::/64", "login-ip:2001:db8::/64": "2001:db8::/64",
		"login-user:abcd": "", "mfa-user:3": "", "reauth-user:3": "", "login-user-ip:abcd": "",
	} {
		if got := keyAddress(key); got != want {
			t.Errorf("%s : %q", key, got)
		}
	}
}
