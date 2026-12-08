package validate

import (
	"regexp"
	"strings"
	"testing"
)

func TestRules(t *testing.T) {
	re := regexp.MustCompile(`^[a-z][-.a-z0-9_]+$`)
	cases := []struct {
		v     Value
		rules []Rule
		want  string
	}{
		{Of(""), []Rule{NotBlank, MinLength(3)}, MsgNotBlank}, // null : Length ignorée
		{Of("ab"), []Rule{MinLength(3)}, "This value is too short. It should have 3 characters or more."},
		{Of("a"), []Rule{MinLength(1)}, ""},
		{Of("ééé"), []Rule{MaxLength(3)}, ""}, // caractères, pas octets
		{Of("abcd"), []Rule{MaxLength(1)}, "This value is too long. It should have 1 character or less."},
		{Of("1abc"), []Rule{Matches(re)}, MsgNotValid},
		{Of("john.doe"), []Rule{Matches(re)}, ""},
		{Of("a@b"), []Rule{Email}, MsgEmail}, // html5 : domaine avec point
		{Of("a@b.co"), []Rule{Email}, ""},
		{Value{}, []Rule{NotNull}, MsgNotNull},
	}
	for _, c := range cases {
		if got := strings.Join(Check(c.v, c.rules...), "|"); got != c.want {
			t.Errorf("%+v : %q, attendu %q", c.v, got, c.want)
		}
	}
}
