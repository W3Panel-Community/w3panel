package main

import "testing"

// TestRejectsBadArguments : nombre d'arguments, comptes réservés ou invalides, dossier qui
// n'est ni celui du propriétaire ni celui du groupe : refus (code 2) avant tout accès.
func TestRejectsBadArguments(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"a", "a", "a"},
		{"root", "a", "a", "."},
		{"a", "nginx", "a", "."},
		{"a", "a", "wpanel", "."},
		{"A", "a", "a", "."},
		{"a;id", "a", "a", "."},
		{"a", "a", "b", "."},
		{"w3panel-test-no-such-user", "w3panel-test-no-such-user", "w3panel-test-no-such-user", "."},
	} {
		if code := run(args); code != 2 {
			t.Errorf("%v : code %d", args, code)
		}
	}
}
