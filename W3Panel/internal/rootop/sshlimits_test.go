package rootop

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Arguments de « sshd limits » refaits en root : bornes, forme exacte des nombres, liste
// d'exemptions canonique ; tout ce qui pourrait sortir de la ligne écrite dans sshd_config.d
// est refusé.
func TestParseSSHLimits(t *testing.T) {
	l, err := ParseSSHLimits([]string{"on", "4", "300", "3600", "82.64.186.67,10.0.0.0/8,2001:db8::/48"})
	if err != nil || !l.Enabled || l.MaxAuthTries != 4 || l.Penalty != 300 || l.Max != 3600 || len(l.Exempt) != 3 {
		t.Fatalf("valide : %+v %v", l, err)
	}
	if l, err := ParseSSHLimits([]string{"off", "6", "5", "600"}); err != nil || l.Enabled || l.Exempt != nil {
		t.Fatalf("sans exemption : %+v %v", l, err)
	}
	for _, args := range [][]string{
		{"on", "4", "300"}, {"yes", "4", "300", "3600"}, {"on", "0", "300", "3600"}, {"on", "11", "300", "3600"},
		{"on", "4", "0", "3600"}, {"on", "4", "3601", "86400"}, {"on", "4", "300", "59"}, {"on", "4", "300", "86401"},
		{"on", "4", "600", "300"}, {"on", "04", "300", "3600"}, {"on", "+4", "300", "3600"}, {"on", "4", "300", "3600", "x", "y"},
		{"on", "4", "300", "3600", "1.2.3.4 5.6.7.8"}, {"on", "4", "300", "3600", "1.2.3.4\nMatch all"},
		{"on", "4", "300", "3600", "0.0.0.0/0"}, {"on", "4", "300", "3600", "::/0"}, {"on", "4", "300", "3600", "1.2.3.4/24"},
		{"on", "4", "300", "3600", "1.2.3.4,1.2.3.4"}, {"on", "4", "300", "3600", "fe80::1%eth0"}, {"on", "4", "300", "3600", "::ffff:1.2.3.4"},
		{"on", "4", "300", "3600", "example.com"}, {"on", "4", "300", "3600", "1.2.3.4,"},
		// Boucle locale (ARC2-072).
		{"on", "4", "300", "3600", "127.0.0.1"}, {"on", "4", "300", "3600", "82.64.186.67,127.0.0.0/8"}, {"on", "4", "300", "3600", "::1"},
		{"on", "4", "300", "3600", "::/64"}, {"on", "4", "300", "3600", "0.0.0.0"}, {"on", "4", "300", "3600", "::"},
	} {
		if _, err := ParseSSHLimits(args); !errors.Is(err, ErrRefused) {
			t.Errorf("%q accepté : %v", args, err)
		}
	}
	many := strings.Repeat("10.0.0.1,", SSHExemptMax) + "10.0.0.2"
	if _, err := ParseSSHLimits([]string{"on", "4", "300", "3600", many}); !errors.Is(err, ErrRefused) {
		t.Error("liste trop longue acceptée")
	}
}

func TestRenderSSHLimits(t *testing.T) {
	l, _ := ParseSSHLimits([]string{"on", "4", "300", "3600", "82.64.186.67,2001:db8::/48"})
	got := string(RenderSSHLimits(l))
	for _, want := range []string{"MaxAuthTries 4\n", "PerSourcePenalties authfail:300 max:3600\n", "PerSourcePenaltyExemptList 82.64.186.67,2001:db8::/48\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q absent :\n%s", want, got)
		}
	}
	off, _ := ParseSSHLimits([]string{"off", "6", "5", "600", "82.64.186.67"})
	if got := string(RenderSSHLimits(off)); !strings.Contains(got, "PerSourcePenalties no\n") || strings.Contains(got, "ExemptList") || !strings.Contains(got, "MaxAuthTries 6\n") {
		t.Errorf("désactivé :\n%s", got)
	}
	for _, line := range strings.Split(got, "\n") {
		if line != "" && !strings.HasPrefix(line, "#") && strings.HasPrefix(strings.ToLower(line), "match") {
			t.Error("bloc Match dans le fichier")
		}
	}
}

// « sshd limits » : fichier écrit (root, 644), vérifié par sshd -t puis sshd relu ; identique :
// rien ; refusé : ancien fichier remis, ou nouveau retiré s'il n'y en avait pas, sshd non relu.
func TestSSHDLimits(t *testing.T) {
	h, calls := sftpHost(t, "")
	root := t.TempDir()
	h.FSRoot = root
	h.Chown = func(string, int, int) error { return nil }
	os.MkdirAll(filepath.Join(root, filepath.Dir(SSHLimitsFile)), 0o755)
	dst := filepath.Join(root, SSHLimitsFile)
	args := []string{"limits", "on", "4", "300", "3600", "203.0.113.10"}
	if code, err := h.SSHD(args, nil, nil); code != 0 || err != nil {
		t.Fatalf("limits : %d %v", code, err)
	}
	got, _ := os.ReadFile(dst)
	if st, _ := os.Stat(dst); !strings.Contains(string(got), "PerSourcePenaltyExemptList 203.0.113.10\n") || st.Mode().Perm() != 0o644 {
		t.Fatalf("fichier %v :\n%s", st.Mode(), got)
	}
	if len(*calls) != 2 || (*calls)[0] != (call{program: progSshd, args: "-t"}) || (*calls)[1] != (call{program: progSystemctl, args: "try-reload-or-restart -- ssh.service"}) {
		t.Fatalf("appels : %+v", *calls)
	}
	*calls = nil
	if code, err := h.SSHD(args, nil, nil); code != 0 || err != nil || len(*calls) != 0 {
		t.Fatalf("identique : %d %v %+v", code, err, *calls)
	}
	bad, bcalls := sftpHost(t, "")
	bad.FSRoot, bad.Chown = root, h.Chown
	bad.Run = func(p string, a []string, _ []byte) (int, error) {
		*bcalls = append(*bcalls, call{program: p, args: strings.Join(a, " ")})
		return 255, nil
	}
	if code, err := bad.SSHD([]string{"limits", "on", "5", "300", "3600"}, nil, nil); code == 0 || err == nil || len(*bcalls) != 1 {
		t.Fatalf("refusé : %d %v %+v", code, err, *bcalls)
	}
	if after, _ := os.ReadFile(dst); !bytes.Equal(after, got) {
		t.Fatalf("ancien fichier non remis :\n%s", after)
	}
	// sshd -t accepte, sshd ne peut pas être relu (G-401) : l'ancien fichier est remis aussi,
	// sinon un second essai trouverait le fichier identique et ne relirait rien.
	noReload, ncalls := sftpHost(t, "")
	noReload.FSRoot, noReload.Chown = root, h.Chown
	noReload.Run = func(p string, a []string, _ []byte) (int, error) {
		*ncalls = append(*ncalls, call{program: p, args: strings.Join(a, " ")})
		if p == progSystemctl {
			return 1, nil
		}
		return 0, nil
	}
	if code, err := noReload.SSHD([]string{"limits", "on", "5", "300", "3600"}, nil, nil); code == 0 || err == nil || len(*ncalls) != 2 {
		t.Fatalf("sshd non relu : %d %v %+v", code, err, *ncalls)
	}
	if after, _ := os.ReadFile(dst); !bytes.Equal(after, got) {
		t.Fatalf("ancien fichier non remis après un rechargement en échec :\n%s", after)
	}
	os.Remove(dst)
	if code, _ := bad.SSHD([]string{"limits", "on", "5", "300", "3600"}, nil, nil); code == 0 {
		t.Fatal("refus accepté")
	}
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Fatal("nouveau fichier refusé gardé")
	}
	// Moins de 3 essais par connexion : refusé (chaque clé proposée par le client en est un).
	*calls = nil
	for _, tries := range []string{"1", "2"} {
		if code, err := h.SSHD([]string{"limits", "on", tries, "300", "3600"}, nil, nil); code != CodeRefused || !errors.Is(err, ErrRefused) || len(*calls) != 0 {
			t.Fatalf("%s essais acceptés : %d %v", tries, code, err)
		}
	}
	*calls = nil
	if code, err := h.SSHD([]string{"limits", "on", "4", "300", "3600", "1.2.3.4\nMatch all"}, nil, nil); code != CodeRefused || !errors.Is(err, ErrRefused) || len(*calls) != 0 {
		t.Fatalf("injection : %d %v", code, err)
	}
	if code, err := h.SSHD([]string{"clear-penalties"}, nil, nil); code != 0 || err != nil || (*calls)[0] != (call{program: progSystemctl, args: "try-reload-or-restart -- ssh.service"}) {
		t.Fatalf("clear-penalties : %d %v %+v", code, err, *calls)
	}
}

// « sshd effective » ne rend que les trois réglages ; « sshd penalties » lit ssh.service sur
// 25 h, les lignes utiles seulement, les plus récentes d'abord.
func TestSSHDEffectiveAndPenalties(t *testing.T) {
	h, calls := sftpHost(t, "port 22\nmaxauthtries 4\npersourcepenalties crash:90 authfail:300 max:3600\npersourcepenaltyexemptlist 203.0.113.10\npasswordauthentication no\n")
	var out bytes.Buffer
	if code, err := h.SSHD([]string{"effective"}, nil, &out); code != 0 || err != nil {
		t.Fatalf("effective : %d %v", code, err)
	}
	if out.String() != "maxauthtries 4\npersourcepenalties crash:90 authfail:300 max:3600\npersourcepenaltyexemptlist 203.0.113.10\n" {
		t.Fatalf("effective :\n%s", out.String())
	}
	*calls, out = nil, bytes.Buffer{}
	if code, err := h.SSHD([]string{"penalties"}, nil, &out); code != 0 || err != nil || len(*calls) != 1 || (*calls)[0].program != progJournalctl {
		t.Fatalf("penalties : %d %v %+v", code, err, *calls)
	}
	for _, want := range []string{"--unit=ssh.service", "--since=-25h", "--reverse", "--grep=^(Failed (password|keyboard-interactive/pam) for |Accepted |Received SIGHUP|Server listening on"} {
		if !strings.Contains((*calls)[0].args, want) {
			t.Errorf("%s absent : %s", want, (*calls)[0].args)
		}
	}
}
