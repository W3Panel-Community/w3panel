package system

import (
	"errors"
	"slices"
	"testing"
)

// LogRead : modes en liste fermée, root sans argument de compte, compte de site valide seulement.
func TestLogRead(t *testing.T) {
	c, err := LogRead("query", "")
	if err != nil || c.As != AsRoot || !slices.Equal(c.Args, []string{"query"}) || c.Timeout == 0 {
		t.Errorf("root : %+v %v", c, err)
	}
	c, err = LogRead("follow", "shop")
	if err != nil || c.As != "shop" || !slices.Equal(c.Args, []string{"follow", "shop"}) {
		t.Errorf("site : %+v %v", c, err)
	}
	for _, x := range [][2]string{{"delete", ""}, {"", ""}, {"query", "root"}, {"query", "a b"}, {"query", "-u"}} {
		if _, err := LogRead(x[0], x[1]); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("%q accepté : %v", x, err)
		}
	}
}
