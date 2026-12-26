package stagingname

import (
	"errors"
	"strings"
	"testing"
)

func TestDomain(t *testing.T) {
	for in, want := range map[string]string{
		"example.com":          "staging.example.com",
		"www.example.com":      "staging.example.com",
		"blog.example.com":     "staging.blog.example.com",
		"www.blog.example.com": "staging.www.blog.example.com",
		"example.co.uk":        "staging.example.co.uk",
		"www.example.co.uk":    "staging.example.co.uk",
	} {
		if got, err := Domain(in); err != nil || got != want {
			t.Errorf("%s : %q %v, attendu %q", in, got, err, want)
		}
	}
	long := strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + ".com"
	if _, err := Domain(long); !errors.Is(err, ErrTooLong) {
		t.Errorf("domaine trop long : %v", err)
	}
	if _, err := Domain("com"); err == nil {
		t.Error("suffixe public accepté")
	}
}

func TestPrefixedNames(t *testing.T) {
	for _, c := range []struct {
		f     func(string) (string, error)
		limit int
	}{{Account, 32}, {Database, 56}, {SQLUser, 32}} {
		if got, err := c.f("example"); err != nil || got != "staging-example" {
			t.Errorf("%q %v", got, err)
		}
		fits := strings.Repeat("a", c.limit-len(Prefix))
		if got, err := c.f(fits); err != nil || len(got) != c.limit {
			t.Errorf("nom à la limite : %q %v", got, err)
		}
		// Refusé, jamais raccourci en silence.
		if got, err := c.f(fits + "a"); !errors.Is(err, ErrTooLong) || got != "" {
			t.Errorf("nom trop long : %q %v", got, err)
		}
	}
}

func TestReserved(t *testing.T) {
	for n, want := range map[string]bool{"staging-abc": true, "Staging-Abc": true, "staging": false, "stagingabc": false, "my-staging-x": false} {
		if Reserved(n) != want {
			t.Errorf("%s", n)
		}
	}
}
