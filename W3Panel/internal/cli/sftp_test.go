package cli

import (
	"errors"
	"strings"
	"testing"

	"w3panel/internal/system"
)

// G-130 : sftp:config:apply réécrit le fichier de sshd des comptes SFTP selon le réglage
// enregistré ; root seulement (w3panel-setup la lance à chaque mise à jour).
func TestSFTPConfigApply(t *testing.T) {
	m := newMaint(t)
	for _, caller := range []string{"bob", "wpanel"} {
		if code, _ := m.exec(caller, "sftp:config:apply"); code != 1 {
			t.Fatalf("commande accessible à %s", caller)
		}
	}
	m.run.Calls = nil
	code, out := m.exec("root", "sftp:config:apply")
	if code != 0 || out != "SFTP configuration of sshd applied.\n" {
		t.Fatalf("%d %q", code, out)
	}
	if names := strings.Join(m.run.Names(), ","); !strings.Contains(names, "configuration SFTP de sshd") || !strings.HasSuffix(names, "systemctl try-reload-or-restart ssh") {
		t.Fatalf("commandes : %s", names)
	}
	// Refusé (w3panel-root contrôle par sshd -t et remet l'ancien fichier, G-244) : code 1, sshd
	// pas rechargé.
	m.run.Calls = nil
	m.run.Responses = map[string]system.FakeResponse{"configuration SFTP de sshd": {Err: errors.New("configuration refusée par sshd -t")}}
	if code, _ := m.exec("root", "sftp:config:apply"); code != 1 {
		t.Fatal("refus de sshd ignoré")
	}
	if names := strings.Join(m.run.Names(), ","); strings.Contains(names, "try-reload") {
		t.Fatalf("commandes après refus : %s", names)
	}
}
