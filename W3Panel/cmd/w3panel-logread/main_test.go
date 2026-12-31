package main

import (
	"bytes"
	"os"
	"os/user"
	"strings"
	"testing"
)

func TestIdentity(t *testing.T) {
	me, err := user.Current()
	if err != nil || os.Getuid() < 1000 {
		t.Skip("compte ordinaire nécessaire")
	}
	for _, c := range []struct {
		name string
		args []string
		uid  int
		ok   bool
	}{
		{"root", []string{"query"}, 0, true},
		{"root avec un compte", []string{"query", me.Username}, 0, false},
		{"compte", []string{"query", me.Username}, os.Getuid(), true},
		{"autre compte", []string{"query", "voisin"}, os.Getuid(), false},
		{"compte non nommé", []string{"query"}, os.Getuid(), false},
		{"service", []string{"query", "daemon"}, 1, false},
		{"mode inconnu", []string{"cat"}, 0, false},
		{"rien", nil, 0, false},
	} {
		e, err := identity(c.args, c.uid)
		if (err == nil) != c.ok {
			t.Errorf("%s : %v", c.name, err)
		}
		if c.ok && c.uid != 0 && (e.Account != me.Username || e.Home != me.HomeDir) {
			t.Errorf("%s : %+v", c.name, e)
		}
	}
	for _, in := range []string{"", "x", `{"sources":["linux"]}`} {
		var out, errs bytes.Buffer
		if code := run([]string{"query", me.Username}, os.Getuid(), strings.NewReader(in), &out, &errs); code != 2 || out.Len() > 0 {
			t.Errorf("%q : code %d, %s", in, code, errs.String())
		}
	}
}
