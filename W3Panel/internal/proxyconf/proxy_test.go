package proxyconf

import (
	"strings"
	"testing"
)

// La ligne Marker sépare, dans le modèle enregistré, le bloc de redirection du site de ce qui est
// tiré du document : une seule ligne, en commentaire nginx.
func TestMarkerIsOneCommentLine(t *testing.T) {
	if !strings.HasPrefix(Marker, "# ") || strings.Count(Marker, "\n") != 1 || !strings.HasSuffix(Marker, "\n") {
		t.Fatalf("ligne du vhost généré : %q", Marker)
	}
}

// Un refus se dit dans la langue de l'utilisateur, suivi du détail technique tel quel.
func TestErrorText(t *testing.T) {
	e := &Error{Code: CodeVhostFailed, Message: "nginx refused.", Detail: "line 12"}
	tr := func(s string) string { return "[" + s + "]" }
	if e.Error() != "nginx refused. line 12" || e.Text(tr) != "[nginx refused.] line 12" || e.Text(nil) != e.Error() {
		t.Fatalf("texte du refus : %q %q", e.Error(), e.Text(tr))
	}
	if e := (&Error{Message: "m"}); e.Error() != "m" || e.Text(tr) != "[m]" {
		t.Fatal("refus sans détail")
	}
}
