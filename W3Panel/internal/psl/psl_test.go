package psl

import "testing"

func TestKnownCases(t *testing.T) {
	cases := map[string]Result{
		"www.example.com":    {Suffix: "com", RegistrableDomain: "example.com", Subdomain: "www"},
		"shop.example.co.uk": {Suffix: "co.uk", RegistrableDomain: "example.co.uk", Subdomain: "shop"},
		"co.uk":              {}, // suffixe public : résultat vide (php-domain-parser)
		"foo.github.io":      {Suffix: "github.io", RegistrableDomain: "foo.github.io"},
		"www.ck":             {Suffix: "ck", RegistrableDomain: "www.ck"}, // exception !www.ck
		"example.unknowntld": {Suffix: "unknowntld", RegistrableDomain: "example.unknowntld"},
	}
	for d, want := range cases {
		if got, err := Resolve(d); err != nil || got != want {
			t.Errorf("%s : %+v %v, attendu %+v", d, got, err, want)
		}
	}
	for _, bad := range []string{"", ".", "a..b", ".a"} {
		if _, err := Resolve(bad); err == nil {
			t.Errorf("%q accepté", bad)
		}
	}
}
