package apikey

import (
	"slices"
	"strings"
	"testing"

	"w3panel/internal/extmodule"
)

// Un module externe nommé comme une portée du cœur ouvrirait ses routes aux clés qui la portent.
func TestCoreScopesReserved(t *testing.T) {
	for _, s := range Scopes {
		if name, _, _ := strings.Cut(s, ":"); !slices.Contains(extmodule.ReservedIDs, name) {
			t.Errorf("%q absent d'extmodule.ReservedIDs", name)
		}
	}
}
