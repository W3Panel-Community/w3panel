package siteusers

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Connexion par mot de passe des comptes SSH d'avant G-240 lue dans la configuration de sshd,
// Include à sa place, blocs Match ignorés, première valeur gardée.
func TestSSHPasswordLogin(t *testing.T) {
	write := func(t *testing.T, dir, name, body string, mode os.FileMode) {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}
	sftpBlock := "Match Group w3panel-sftp\n  PasswordAuthentication yes\nMatch all\n"
	for _, tc := range []struct {
		name           string
		main           string
		dropins        map[string]string
		unreadable     string
		allowed, known bool
	}{
		// Debian 13 de la VM : Include en tête, bloc SFTP de W3Panel, « no » ensuite.
		{"debian", "Include /CONF/sshd_config.d/*.conf\nPort 22\nPasswordAuthentication no\n", map[string]string{"w3panel-sftp.conf": sftpBlock}, "", false, true},
		{"défaut OpenSSH", "Include sshd_config.d/*.conf\n#PasswordAuthentication no\n", map[string]string{"w3panel-sftp.conf": sftpBlock}, "", true, true},
		{"première valeur", "Include sshd_config.d/*.conf\nPasswordAuthentication no\n", map[string]string{"10-yes.conf": "PasswordAuthentication yes\n", "w3panel-sftp.conf": sftpBlock}, "", true, true},
		{"égal et casse", "passwordauthentication=NO\n", nil, "", false, true},
		{"Match d'un autre groupe", "Match User bob\n  PasswordAuthentication yes\n", nil, "", true, true},
		// Ubuntu : 50-cloud-init.conf en 0600, illisible pour le panneau.
		{"fichier illisible", "Include sshd_config.d/*.conf\nPasswordAuthentication yes\n", map[string]string{"w3panel-sftp.conf": sftpBlock}, "50-cloud-init.conf", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			main := filepath.Join(dir, "sshd_config")
			body := strings.ReplaceAll(tc.main, "/CONF", dir)
			write(t, dir, "sshd_config", body, 0o644)
			for n, b := range tc.dropins {
				write(t, dir, "sshd_config.d/"+n, b, 0o644)
			}
			if tc.unreadable != "" {
				write(t, dir, "sshd_config.d/"+tc.unreadable, "PasswordAuthentication no\n", 0o000)
				if f, err := os.Open(filepath.Join(dir, "sshd_config.d", tc.unreadable)); err == nil {
					f.Close()
					t.Skip("fichier lisible malgré le mode 0000 (root)")
				}
			}
			allowed, known := SSHPasswordLogin(main)
			if allowed != tc.allowed || known != tc.known {
				t.Fatalf("allowed=%v known=%v, attendu %v %v", allowed, known, tc.allowed, tc.known)
			}
		})
	}
	if allowed, known := SSHPasswordLogin(filepath.Join(t.TempDir(), "absent")); !allowed || known {
		t.Fatal("configuration absente : inconnue")
	}
}
