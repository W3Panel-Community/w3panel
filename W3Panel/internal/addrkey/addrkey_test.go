package addrkey

import "testing"

func TestOf(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.9":                   "203.0.113.9",
		"127.0.0.1":                     "127.0.0.1",
		"::ffff:203.0.113.9":            "::ffff:203.0.113.9",
		"2001:db8::1":                   "2001:db8::/64",
		"2001:db8::ffff:ffff:ffff:ffff": "2001:db8::/64", // dernière adresse du même /64
		"2001:DB8:0:0::1":               "2001:db8::/64",
		"2001:db8:0:1::1":               "2001:db8:0:1::/64", // /64 voisin
		"fe80::1%eth0":                  "fe80::/64",
		"::1":                           "::/64",
		"":                              "",
		"nimporte":                      "nimporte",
		"2001:db8::/64":                 "2001:db8::/64", // clé déjà réduite
	} {
		if got := Of(in); got != want {
			t.Errorf("%q : %q, attendu %q", in, got, want)
		}
	}
}
