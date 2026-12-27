package account

import (
	"net/netip"
	"strings"
	"time"

	"w3panel/internal/addrkey"
)

// Adresses bloquées par le limiteur du panneau (Sécurité > Login Protection > Adresses
// bloquées, G-397). Les clés par adresse sont celles de loginKeys, VerifyMFA et
// VerifyCurrentPassword ; les clés d'un compte seul (toutes adresses) ne désignent pas une
// adresse et ne sont pas listées. Une adresse IPv6 y figure par son /64 (addrkey.Of).

// ipKeyPrefixes : préfixes des clés qui se terminent par l'adresse du client.
var ipKeyPrefixes = []string{"login-ip:", "mfa-ip:", "reauth-ip:"}

// keyAddress renvoie l'adresse portée par une clé du limiteur, ou le /64 d'une adresse IPv6 (vide
// si la clé n'en a pas).
func keyAddress(key string) string {
	if rest, ok := strings.CutPrefix(key, "login-user-ip:"); ok {
		if i := strings.LastIndexByte(rest, '|'); i >= 0 {
			return rest[i+1:]
		}
		return ""
	}
	for _, p := range ipKeyPrefixes {
		if rest, ok := strings.CutPrefix(key, p); ok {
			return rest
		}
	}
	return ""
}

// AddressBlock : adresse bloquée (IPv6 : son /64), début et fin du blocage (le plus long si plusieurs clés de
// l'adresse sont bloquées).
type AddressBlock struct {
	Address      string
	Since, Until time.Time
}

// BlockedAddresses renvoie les adresses bloquées à now, une entrée par adresse.
func (s *Service) BlockedAddresses(now time.Time) []AddressBlock {
	if s.Limiter == nil {
		return nil
	}
	byAddr := map[string]*AddressBlock{}
	var order []string
	for _, b := range s.Limiter.Blocks(now) {
		a := keyAddress(b.Key)
		if a == "" {
			continue
		}
		cur := byAddr[a]
		if cur == nil {
			byAddr[a] = &AddressBlock{Address: a, Since: b.Since, Until: b.Until}
			order = append(order, a)
			continue
		}
		if b.Until.After(cur.Until) {
			cur.Since, cur.Until = b.Since, b.Until
		}
	}
	out := make([]AddressBlock, len(order))
	for i, a := range order {
		out[i] = *byAddr[a]
	}
	return out
}

// accountKeyOf : pour une clé par adresse du code de double authentification ou du mot de
// passe actuel, préfixe de la clé du compte comptée avec elle (VerifyMFA,
// VerifyCurrentPassword).
var accountKeyOf = map[string]string{"mfa-ip:": "mfa-user:", "reauth-ip:": "reauth-user:"}

// canonicalKey : clé (addrkey.Of) de la forme canonique d'une adresse ou d'un /64 IPv6 ; vide si s
// est illisible.
func canonicalKey(s string) string {
	if a, err := netip.ParseAddr(s); err == nil {
		return addrkey.Of(a.Unmap().String())
	}
	if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is6() && p.Bits() == 64 {
		return p.Masked().String()
	}
	return ""
}

// UnblockAddress efface les échecs et les blocages de l'adresse ip (toutes ses clés) et
// renvoie le nombre de clés effacées. L'adresse est comparée sous forme canonique ; une adresse
// IPv6 désigne son /64, écrit aussi tel que BlockedAddresses le donne (« 2001:db8::/64 »).
//
// Un code de double authentification ou un mot de passe actuel ratés depuis l'adresse bloquent
// aussi la clé du compte (« mfa-user », « reauth-user »), au même instant : elle est effacée
// avec celles de l'adresse. Sans cela le déblocage était annoncé réussi et le compte restait
// refusé depuis toute adresse jusqu'à la fin du blocage (G-401).
func (s *Service) UnblockAddress(ip string) int {
	want := canonicalKey(ip)
	if want == "" || s.Limiter == nil {
		return 0
	}
	ofAddress := func(key string) bool { return canonicalKey(keyAddress(key)) == want }
	blocks := s.Limiter.Blocks(s.Now())
	at := map[string]map[int64]bool{} // préfixe de la clé du compte → instants de blocage
	for _, b := range blocks {
		if !ofAddress(b.Key) {
			continue
		}
		for ipPrefix, accountPrefix := range accountKeyOf {
			if strings.HasPrefix(b.Key, ipPrefix) {
				if at[accountPrefix] == nil {
					at[accountPrefix] = map[int64]bool{}
				}
				at[accountPrefix][b.Since.UnixNano()] = true
			}
		}
	}
	account := map[string]bool{}
	for _, b := range blocks {
		for accountPrefix, instants := range at {
			if strings.HasPrefix(b.Key, accountPrefix) && instants[b.Since.UnixNano()] {
				account[b.Key] = true
			}
		}
	}
	return s.Limiter.Clear(func(key string) bool { return ofAddress(key) || account[key] })
}

// ThrottleMinutes : durée d'un blocage en minutes entières, arrondie au-dessus (message
// « réessayez dans N minutes »).
func (s *Service) ThrottleMinutes() int {
	if s.Limiter == nil {
		return 0
	}
	d := s.Limiter.BlockDuration()
	return int((d + time.Minute - 1) / time.Minute)
}
