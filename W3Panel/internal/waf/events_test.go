package waf

import (
	"errors"
	"os"
	"strings"
	"testing"
	"unicode/utf8"

	"w3panel/internal/system"
)

// Journaux réels (VM Ubuntu 26.04, nginx 1.30.6, libmodsecurity 3.0.17, CRS 4.25.2) : site en
// Blocking et site en Detection, sortie de « w3panel-nginx-modules audit ».
func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseEventsRealLogs(t *testing.T) {
	events, skipped := ParseEvents(readFixture(t, "audit-blocking.log"))
	if skipped != 0 || len(events) != 7 {
		t.Fatalf("%d événements, %d ignorés", len(events), skipped)
	}
	// Plus récent d'abord : l'envoi multipart est le dernier du journal.
	if events[0].Method != "POST" || events[0].URI != "/upload" || events[6].URI != "/?id=1%27%20OR%201=1--" {
		t.Fatalf("ordre : %q … %q", events[0].URI, events[6].URI)
	}
	first := events[6]
	if first.Time != "Tue Nov 17 19:22:27 2026" || first.ClientIP != "127.0.0.1" || first.Status != 403 || !first.Blocked || first.Score != 5 ||
		len(first.Rules) != 1 || first.Rules[0].ID != 942100 || first.Rules[0].Message != "SQL Injection Attack Detected via libinjection" ||
		!strings.Contains(first.Rules[0].Data, "ARGS:id: 1' OR 1=1--") {
		t.Fatalf("injection SQL : %+v", first)
	}
	if first.Path() != "/" {
		t.Errorf("chemin : %q", first.Path())
	}
	// Règle en double (930110) gardée une fois ; règle d'évaluation jamais proposée.
	for _, e := range events {
		seen := map[int]bool{}
		for _, r := range e.Rules {
			if seen[r.ID] || evaluationRules[r.ID] {
				t.Errorf("%s : règle %d en double ou d'évaluation", e.URI, r.ID)
			}
			seen[r.ID] = true
		}
	}
	traversal := events[2]
	if traversal.URI != "/download?file=../../../../etc/passwd" || traversal.Score != 30 || len(traversal.Rules) != 4 {
		t.Errorf("chemin traversé : %+v", traversal)
	}
	// JSON mal formé : refusé (400) par la règle 200002, sans score.
	malformed := events[3]
	if malformed.Status != 400 || !malformed.Blocked || malformed.Score != 0 || len(malformed.Rules) != 1 || malformed.Rules[0].ID != 200002 {
		t.Errorf("JSON mal formé : %+v", malformed)
	}

	// Detection : signalé, pas bloqué.
	events, _ = ParseEvents(readFixture(t, "audit-detection.log"))
	if len(events) != 2 || events[0].Blocked || events[0].Status != 200 || events[0].URI != "/wp-login.php" || events[0].Score != 5 {
		t.Fatalf("Detection : %+v", events)
	}
}

// Journal tourné (fin du journal de la veille puis journal courant), vide, corrompu : rien
// ne casse, les lignes illisibles sont comptées.
func TestParseEventsDamagedLogs(t *testing.T) {
	blocking, detection := readFixture(t, "audit-blocking.log"), readFixture(t, "audit-detection.log")
	if events, skipped := ParseEvents(append(append([]byte{}, blocking...), detection...)); len(events) != 9 || skipped != 0 || events[0].URI != "/wp-login.php" {
		t.Errorf("journal tourné puis courant : %d événements, %d ignorés", len(events), skipped)
	}
	for _, empty := range [][]byte{nil, []byte(""), []byte("\n\n")} {
		if events, skipped := ParseEvents(empty); len(events) != 0 || skipped != 0 {
			t.Errorf("journal vide : %d, %d", len(events), skipped)
		}
	}
	// Lecture de la fin d'un gros fichier : première ligne coupée ; plus des lignes corrompues.
	cut := blocking[100:]
	damaged := append(append([]byte{}, cut...), []byte("{\"transaction\":\n\x00\xff garbage\n{}\n[1,2]\n")...)
	events, skipped := ParseEvents(append(damaged, detection...))
	if len(events) != 8 || skipped != 5 {
		t.Errorf("journal abîmé : %d événements, %d ignorés", len(events), skipped)
	}
	// Plus de MaxEvents transactions : les plus récentes seulement.
	var many []byte
	for i := 0; i < 30; i++ {
		many = append(many, blocking...)
	}
	if events, _ := ParseEvents(many); len(events) != MaxEvents || events[0].URI != "/upload" {
		t.Errorf("%d événements gardés", len(events))
	}
}

// Textes trop longs coupés (sans couper un caractère) ; chemin proposé à l'exclusion
// seulement s'il passe la liste blanche des chemins.
func TestEventFields(t *testing.T) {
	long := strings.Repeat("é", 400)
	if c := clip(long); !utf8.ValidString(c) || len(c) > maxField+len("…") || !strings.HasSuffix(c, "…") {
		t.Errorf("coupe : %d octets, valide %v", len(c), utf8.ValidString(c))
	}
	for uri, want := range map[string]string{
		"/wp-admin/post.php?action=edit": "/wp-admin/post.php",
		"/":                              "/",
		"/a%20b":                         "",
		"/<script>":                      "",
		`/x"y`:                           "",
		"relative":                       "",
		"/" + strings.Repeat("a", 300):   "",
	} {
		if got := (Event{URI: uri}).Path(); got != want {
			t.Errorf("Path(%q) = %q", uri, got)
		}
	}
}

// Lecture par le script en root : domaine contrôlé avant toute commande.
func TestEventsRunsAudit(t *testing.T) {
	f := setup(t)
	f.fake.Responses["pare-feu applicatif : audit"] = system.FakeResponse{Result: system.Result{Stdout: readFixture(t, "audit-detection.log")}}
	events, skipped, err := f.svc.Events(ctx, "www.example.com")
	if err != nil || len(events) != 2 || skipped != 0 {
		t.Fatalf("%d événements, %d ignorés, %v", len(events), skipped, err)
	}
	calls := f.fake.Snapshot()
	if len(calls) != 1 || calls[0].As != system.AsRoot || strings.Join(calls[0].Args, " ") != "audit www.example.com" || calls[0].Program != system.ProgNginxModules {
		t.Fatalf("commande : %+v", calls)
	}
	f.fake.Calls = nil
	for _, d := range []string{"../etc", "x.com/../y", "-x.com", "", "X.com"} {
		if _, _, err := f.svc.Events(ctx, d); !errors.Is(err, system.ErrNotAllowed) {
			t.Errorf("domaine %q : %v", d, err)
		}
	}
	if len(f.fake.Snapshot()) != 0 {
		t.Error("commande lancée pour un domaine refusé")
	}
}
