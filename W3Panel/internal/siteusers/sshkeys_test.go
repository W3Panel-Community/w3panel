package siteusers

import (
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// Clés SSH saisies (24 nov. 2026) : bien formées ou refusées avec un message qui montre le
// format ; comptes SSH plus souples (options, commentaires) que les comptes SFTP.
func TestSSHKeyMessages(t *testing.T) {
	ed := edKey(t)
	small, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	spk, _ := ssh.NewPublicKey(&small.PublicKey)
	rsa2048 := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(spk)))
	for _, tc := range []struct {
		name, keys string
		sftp       bool
		want       string
	}{
		{"vide", "", false, ""},
		{"clé ed25519", ed, false, ""},
		{"deux clés, lignes vides, fins Windows", ed + "\r\n\r\n" + edKey(t), true, ""},
		{"SSH : options et commentaire", "# poste\nfrom=\"198.51.100.0/24\" " + ed, false, ""},
		{"SFTP : options", "from=\"198.51.100.0/24\" " + ed, true, MsgSSHKeyOptions},
		{"SFTP : commentaire", "# poste\n" + ed, true, MsgSSHKeyOptions},
		{"texte quelconque", "ma clé", false, MsgSSHKeyFormat},
		{"clé tronquée", "ssh-ed25519 AAAA bob", false, MsgSSHKeyFormat},
		{"clé privée", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----", false, MsgSSHKeyPrivate},
		{"SSH : RSA 2048 permis", rsa2048, false, ""},
		{"SFTP : RSA 2048 refusé", rsa2048, true, MsgSSHKeyType},
		{"SFTP : 51 clés", strings.Repeat(ed+"\n", 51), true, MsgSSHKeyCount},
	} {
		got := strings.Join(SSHKeyMessages(tc.keys, tc.sftp), "|")
		if got != tc.want {
			t.Errorf("%s : %q, attendu %q", tc.name, got, tc.want)
		}
	}
	// Chaque message de format montre un exemple.
	for _, m := range []string{MsgSSHKeyFormat, MsgSSHKeyPrivate, MsgSSHKeyOptions} {
		if !strings.Contains(m, "for example: ssh-ed25519 AAAA") {
			t.Errorf("exemple absent : %q", m)
		}
	}
}
