package module

import (
	"strings"
	"testing"
)

// Un message du Staging se traduit avant de recevoir ses valeurs ; sa raison se traduit aussi, et
// un % dans une valeur n'est pas relu.
func TestStagingMessageText(t *testing.T) {
	m := StagingMessage{Message: "The domain %domain% is not available: %reason%",
		Values: map[string]string{"%domain%": "staging.a.com", StagingReason: "This value already exists."}}
	if got := m.Text(nil); got != "The domain staging.a.com is not available: This value already exists." {
		t.Error(got)
	}
	if got := (&StagingError{m}).Error(); got != m.Text(nil) {
		t.Error(got)
	}
	tr := func(s string) string {
		return map[string]string{m.Message: "Domaine %domain% : %reason%", "This value already exists.": "Existe déjà."}[s]
	}
	if got := m.Text(tr); got != "Domaine staging.a.com : Existe déjà." {
		t.Error(got)
	}
	m = StagingMessage{Message: "%name%, %limit%", Values: map[string]string{"%name%": "%limit%", "%limit%": "3"}}
	if got := m.Text(strings.ToLower); got != "%limit%, 3" {
		t.Error(got)
	}
}
