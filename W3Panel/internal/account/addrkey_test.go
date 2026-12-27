package account

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"w3panel/internal/loginprotection"
)

// Une adresse IPv6 compte pour son /64 dans les clés des limiteurs du panneau : un client en a
// d'ordinaire un entier et contournait la limite en faisant tourner ses adresses.
//
// Connexion, code de double authentification et mot de passe actuel : 5 échecs depuis 5 adresses
// d'un même /64 bloquent la sixième ; une adresse d'un autre /64 passe. La clé par compte des deux
// derniers bloque de toute façon le compte visé : l'essai qui suit vise donc un autre compte.
func TestIPv6RotationIsLimited(t *testing.T) {
	const next, neighbour = "2001:db8:0:1::ffff", "2001:db8:0:2::1"
	rotating := func(i int) Client { return Client{IP: fmt.Sprintf("2001:db8:0:1::%x", i+1)} }
	for _, tc := range []struct {
		name  string
		try   func(s *Service, id int64, name string, c Client) error
		wrong error
	}{
		{"connexion", func(s *Service, _ int64, name string, c Client) error {
			_, err := s.Login(ctx, name, "faux", c)
			return err
		}, ErrBadCredentials},
		{"code", func(s *Service, id int64, _ string, c Client) error { return s.VerifyMFA(ctx, id, "x", c) }, ErrBadMFACode},
		{"mot de passe actuel", func(s *Service, id int64, _ string, c Client) error {
			return s.VerifyCurrentPassword(ctx, id, "faux", c)
		}, ErrBadCurrentPassword},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := setup(t)
			hash := symfonyHash(t)
			id := addUser(t, s, "admin", hash, RoleAdmin, false, true, "ABCDEFGHIJKLMNOP")
			other := addUser(t, s, "autre", hash, RoleAdmin, false, true, "ABCDEFGHIJKLMNOQ")
			for i := 0; i < 5; i++ {
				if err := tc.try(s, id, "admin", rotating(i)); !errors.Is(err, tc.wrong) {
					t.Fatalf("essai %d : %v", i+1, err)
				}
			}
			if err := tc.try(s, other, "autre", Client{IP: next}); !errors.Is(err, ErrThrottled) {
				t.Errorf("adresse du même /64 non bloquée : %v", err)
			}
			if err := tc.try(s, other, "autre", Client{IP: neighbour}); !errors.Is(err, tc.wrong) {
				t.Errorf("adresse d'un autre /64 bloquée : %v", err)
			}
		})
	}
}

// Clés d'une connexion : le couple (compte, adresse) et l'adresse par /64 ; IPv4 inchangée ; la
// boucle locale, reconnue sur l'adresse réelle, n'a pas de clé « login-ip », son voisinage oui.
func TestLoginKeysAddress(t *testing.T) {
	for ip, want := range map[string]string{
		"2001:db8::1": "2001:db8::/64", "2001:db8::2": "2001:db8::/64", "2001:db8:0:1::1": "2001:db8:0:1::/64",
		"203.0.113.5": "203.0.113.5", "::2": "::/64", "127.0.0.1": "", "::1": "", "::ffff:127.0.0.1": "",
	} {
		pair, addr := "", ""
		for _, k := range loginKeys("admin", ip) {
			if rest, ok := strings.CutPrefix(k.Name, "login-user-ip:"+userKey("admin")+"|"); ok {
				pair = rest
			}
			if rest, ok := strings.CutPrefix(k.Name, "login-ip:"); ok {
				addr = rest
			}
		}
		if addr != want || (want != "" && pair != want) || pair == "" {
			t.Errorf("%s : couple %q, adresse %q, attendu %q", ip, pair, addr, want)
		}
	}
}

// Une seule adresse IPv6 en exception de Login Protection reste reconnue, sur l'adresse réelle :
// elle passe pendant que le reste de son /64 est bloqué, et n'exempte pas ses voisines.
func TestIPv6ExceptionUsesRealAddress(t *testing.T) {
	s, _ := setup(t)
	addUser(t, s, "admin", symfonyHash(t), RoleAdmin, false, true, "ABCDEFGHIJKLMNOP")
	set := &loginprotection.Set{}
	set.Replace([]loginprotection.Exception{{Prefix: netip.MustParsePrefix("2001:db8::5/128")}})
	s.Exempt = set.Contains
	exempt, neighbour := Client{IP: "2001:db8::5"}, Client{IP: "2001:db8::6"}
	for i := 0; i < 6; i++ {
		if _, err := s.Login(ctx, "admin", "faux", exempt); !errors.Is(err, ErrBadCredentials) {
			t.Fatalf("exception limitée à l'essai %d : %v", i+1, err)
		}
	}
	for i := 0; i < 5; i++ {
		if _, err := s.Login(ctx, "admin", "faux", neighbour); !errors.Is(err, ErrBadCredentials) {
			t.Fatalf("voisine, essai %d : %v", i+1, err)
		}
	}
	if _, err := s.Login(ctx, "admin", "admin123!", neighbour); !errors.Is(err, ErrThrottled) {
		t.Fatalf("voisine de l'exception non bloquée : %v", err)
	}
	if _, err := s.Login(ctx, "admin", "admin123!", exempt); err != nil {
		t.Fatalf("exception bloquée avec son /64 : %v", err)
	}
	var ip string // le journal d'audit garde l'adresse réelle
	if err := s.DB.QueryRowContext(ctx, `SELECT source_ip_address FROM event WHERE event_name = 'LOGIN'`).Scan(&ip); err != nil || ip != exempt.IP {
		t.Fatalf("adresse au journal d'audit : %q %v", ip, err)
	}
}

// Adresses bloquées : un /64 par ligne, débloqué tel qu'il est affiché ou par l'une de ses
// adresses ; ni un /64 voisin ni un autre préfixe ne le débloquent.
func TestUnblockIPv6Network(t *testing.T) {
	s, now := setup(t)
	addUser(t, s, "admin", symfonyHash(t), RoleAdmin, false, true, "ABCDEFGHIJKLMNOP")
	for _, target := range []string{"2001:db8::/64", "2001:db8::42"} {
		for i := 0; i < 5; i++ {
			s.Login(ctx, "admin", "faux", Client{IP: fmt.Sprintf("2001:db8::%x", i+1)})
		}
		if bl := s.BlockedAddresses(*now); len(bl) != 1 || bl[0].Address != "2001:db8::/64" {
			t.Fatalf("bloquées : %+v", bl)
		}
		for _, bad := range []string{"2001:db8:0:1::1", "2001:db8::/48", "2001:db8::/128", ""} {
			if n := s.UnblockAddress(bad); n != 0 {
				t.Fatalf("%q débloque %d clés", bad, n)
			}
		}
		if n := s.UnblockAddress(target); n != 2 { // login-user-ip et login-ip
			t.Fatalf("%s : %d clés effacées", target, n)
		}
		if _, err := s.Login(ctx, "admin", "admin123!", Client{IP: "2001:db8::1"}); err != nil {
			t.Fatalf("%s : toujours bloquée : %v", target, err)
		}
		*now = now.Add(time.Minute)
	}
}
