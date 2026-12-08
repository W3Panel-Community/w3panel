package panel

import (
	"strings"
	"testing"

	"w3panel/internal/account"
)

// TestAnonymousVisitsWriteNoSession (AM-11) : les visites sans compte (page de connexion,
// page protégée qui mémorise l'adresse de retour, échec de connexion) n'écrivent aucune
// session en base ; seule la connexion réussie en écrit une. Avant la correction, chaque
// visite anonyme de /login ajoutait une ligne à w3panel_session.
func TestAnonymousVisitsWriteNoSession(t *testing.T) {
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	count := func() (n int) {
		t.Helper()
		if err := e.p.DB.QueryRow(`SELECT COUNT(*) FROM w3panel_session`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for range 50 {
		visitor := e.otherClient() // nouveau navigateur à chaque visite
		visitor.get(t, "/login")
		visitor.get(t, "/sites")
	}
	// Échec de connexion : le message, gardé dans le cookie anonyme, s'affiche ensuite.
	failed := e.otherClient()
	failed.login(t, "admin", "faux-mot-de-passe")
	if _, body := failed.get(t, "/login"); !strings.Contains(body, "Invalid credentials.") {
		t.Fatal("message d'échec de connexion perdu")
	}
	if n := count(); n != 0 {
		t.Fatalf("%d session(s) anonyme(s) écrite(s) en base", n)
	}

	// Adresse de retour gardée dans le cookie anonyme, puis connexion : une seule ligne.
	e.get(t, "/settings")
	resp := e.login(t, "admin", "admin123!")
	if loc := resp.Header.Get("Location"); loc != "/settings" {
		t.Fatalf("retour après connexion : %q", loc)
	}
	if n := count(); n != 1 {
		t.Fatalf("%d session(s) après connexion, 1 attendue", n)
	}
	if resp, _ := e.get(t, "/settings"); resp.StatusCode != 200 {
		t.Fatalf("session connectée : %d", resp.StatusCode)
	}
}
