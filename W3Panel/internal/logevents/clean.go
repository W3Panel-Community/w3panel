package logevents

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// ansiRe : séquences d'échappement de terminal (couleurs, titres, déplacements).
var ansiRe = regexp.MustCompile("\x1b(?:\\[[0-?]*[ -/]*[@-~]|\\][^\x07\x1b]*(?:\x07|\x1b\\\\)?|[@-Z\\\\^_])")

// Clean retire d'un texte ce qui peut tromper l'affichage : séquences de terminal, caractères de
// contrôle, marques de sens d'écriture (elles inversent l'ordre des caractères affichés). L'UTF-8
// invalide est remplacé. Sauts de ligne et tabulations sont gardés.
func Clean(s string) string {
	if strings.IndexByte(s, 0x1b) >= 0 {
		s = ansiRe.ReplaceAllString(s, "")
	}
	s = strings.ToValidUTF8(s, "\uFFFD")
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return r
		case r < 0x20 || (r >= 0x7f && r <= 0x9f):
			return -1
		case r == 0x200e || r == 0x200f || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069):
			return -1
		}
		return r
	}, s)
}

// cut borne s à n octets sans couper un caractère.
func cut(s string, n int) (string, bool) {
	if len(s) <= n {
		return s, false
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n], true
}
