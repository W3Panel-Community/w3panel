package secret

import "testing"

// Rappel d'un secret : 3 derniers caractères (en caractères, pas en octets) à partir de 8.
func TestHint(t *testing.T) {
	for in, want := range map[string]string{
		"":             "",
		"abcdefg":      "••••••••",
		"abcdefgh":     "••••••••fgh",
		"Pa ss-éàü!xé": "••••••••!xé",
	} {
		if got := Hint(in); got != want {
			t.Errorf("Hint(%q) = %q, attendu %q", in, got, want)
		}
	}
}
