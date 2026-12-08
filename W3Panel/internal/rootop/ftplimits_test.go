package rootop

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ftpLimitsHost : machine avec le dossier conf.d de ProFTPD ; codes : code rendu par chaque
// programme (0 par défaut) ; outputs : sortie par « programme arguments ».
func ftpLimitsHost(t *testing.T) (h *Host, root string, calls *[]string, codes map[string]int, outputs map[string]string) {
	t.Helper()
	root = t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, filepath.Dir(FTPLimitsFile)), 0o755); err != nil {
		t.Fatal(err)
	}
	calls, codes, outputs = &[]string{}, map[string]int{}, map[string]string{}
	h = &Host{FSRoot: root, Chown: func(string, int, int) error { return nil },
		Capture: func(program string, args []string) ([]byte, int, error) {
			line := program + " " + strings.Join(args, " ")
			*calls = append(*calls, line)
			return []byte(outputs[line]), codes[program], nil
		}}
	return h, root, calls, codes, outputs
}

// Arguments de « proftpd limits » : bornes refaites, nombres exacts, exceptions canoniques.
func TestParseFTPLimits(t *testing.T) {
	l, err := ParseFTPLimits([]string{"on", "5", "600", "3600", "82.64.186.67,2001:db8::/48"})
	if err != nil || !l.Enabled || l.Attempts != 5 || l.Window != 600 || l.Duration != 3600 || len(l.Exempt) != 2 {
		t.Fatalf("%+v %v", l, err)
	}
	if l, err := ParseFTPLimits([]string{"off", "3", "60", "86400"}); err != nil || l.Enabled || l.Exempt != nil {
		t.Fatalf("off : %+v %v", l, err)
	}
	for _, bad := range [][]string{
		{}, {"on", "5", "600"}, {"on", "5", "600", "3600", "a", "b"}, {"oui", "5", "600", "3600"},
		{"on", "2", "600", "3600"}, {"on", "21", "600", "3600"}, {"on", "5", "59", "3600"}, {"on", "5", "86401", "3600"},
		{"on", "5", "600", "59"}, {"on", "5", "600", "86401"}, {"on", "05", "600", "3600"}, {"on", "5", " 600", "3600"},
		{"on", "5", "600", "3600", "example.com"}, {"on", "5", "600", "3600", "0.0.0.0/0"}, {"on", "5", "600", "3600", "1.2.3.4,1.2.3.4"},
		{"on", "5", "600", "3600", "1.2.3.4>\n<Global"},
	} {
		if _, err := ParseFTPLimits(bad); !errors.Is(err, ErrRefused) {
			t.Errorf("%q accepté : %v", bad, err)
		}
	}
}

// Fichier rendu : règle de mod_ban, durées en hh:mm:ss, un essai par connexion pour tous les
// serveurs (<Global>), classe des exceptions et son <IfClass> seulement s'il y en a ;
// désactivée : aucune directive.
func TestRenderFTPLimits(t *testing.T) {
	got := string(RenderFTPLimits(FTPLimits{Enabled: true, Attempts: 5, Window: 600, Duration: 3600,
		Exempt: []netip.Prefix{netip.MustParsePrefix("82.64.186.67/32"), netip.MustParsePrefix("2001:db8::/48")}}))
	want := `<IfModule mod_ban.c>
  <IfModule mod_ctrls.c>
    ControlsEngine on
    ControlsInterval 1
    ControlsSocket /run/proftpd/proftpd.sock
    ControlsACLs all allow user root
    ControlsSocketACL allow user root
  </IfModule>
  BanEngine on
  BanLog /var/log/proftpd/ban.log
  BanTable /run/proftpd/ban.tab
  BanControlsACLs all allow user root
  BanOnEvent MaxLoginAttempts 5/00:10:00 01:00:00
  <Class w3panel-exempt>
    From 82.64.186.67
    From 2001:db8::/48
  </Class>
  <Global>
    MaxLoginAttempts 1
    <IfModule mod_ifsession.c>
      <IfClass w3panel-exempt>
        BanEngine off
      </IfClass>
    </IfModule>
  </Global>
</IfModule>
`
	if !strings.HasSuffix(got, want) || !strings.HasPrefix(got, "# Écrit par W3Panel") {
		t.Fatalf("rendu :\n%s", got)
	}
	none := string(RenderFTPLimits(FTPLimits{Enabled: true, Attempts: 20, Window: 86400, Duration: 86400}))
	if !strings.Contains(none, "BanOnEvent MaxLoginAttempts 20/24:00:00 24:00:00\n") || strings.Contains(none, "Class") || !strings.Contains(none, "MaxLoginAttempts 1\n") {
		t.Fatalf("sans exception :\n%s", none)
	}
	off := string(RenderFTPLimits(FTPLimits{Attempts: 5, Window: 600, Duration: 3600, Exempt: []netip.Prefix{netip.MustParsePrefix("1.2.3.4/32")}}))
	for _, line := range strings.Split(strings.TrimSpace(off), "\n") {
		if !strings.HasPrefix(line, "#") {
			t.Fatalf("désactivée : directive %q", line)
		}
	}
}

// « proftpd limits » : fichier écrit (644), vérifié par proftpd -t, ProFTPD redémarré (jamais
// rechargé), dossier de la table créé ; identique : rien ; refusé par proftpd -t : ancien
// fichier remis sans redémarrage ; ProFTPD ne repart pas : ancien fichier remis et second
// redémarrage ; sans ancien fichier : nouveau retiré ; sans ProFTPD : rien.
func TestFTPLimits(t *testing.T) {
	h, root, calls, codes, _ := ftpLimitsHost(t)
	dst := filepath.Join(root, FTPLimitsFile)
	args := []string{"limits", "on", "5", "600", "3600", "203.0.113.10"}
	restart := progSystemctl + " try-restart -- proftpd.service"
	if code, err := h.Proftpd(args, nil, nil); code != 0 || err != nil {
		t.Fatalf("limits : %d %v", code, err)
	}
	got, _ := os.ReadFile(dst)
	if st, _ := os.Stat(dst); !strings.Contains(string(got), "    From 203.0.113.10\n") || st.Mode().Perm() != 0o644 {
		t.Fatalf("fichier %v :\n%s", st.Mode(), got)
	}
	if strings.Join(*calls, "|") != progProftpd+" -t|"+restart {
		t.Fatalf("appels : %v", *calls)
	}
	if st, err := os.Stat(filepath.Join(root, FTPRunDir)); err != nil || !st.IsDir() {
		t.Fatalf("dossier de la table : %v", err)
	}
	*calls = nil
	if code, err := h.Proftpd(args, nil, nil); code != 0 || err != nil || len(*calls) != 0 {
		t.Fatalf("identique : %d %v %v", code, err, *calls)
	}
	// Refusé par proftpd -t.
	other := []string{"limits", "on", "6", "600", "3600"}
	codes[progProftpd] = 1
	if code, err := h.Proftpd(other, nil, nil); code == 0 || err == nil || strings.Join(*calls, "|") != progProftpd+" -t" {
		t.Fatalf("refusé : %d %v %v", code, err, *calls)
	}
	if after, _ := os.ReadFile(dst); !bytes.Equal(after, got) {
		t.Fatalf("ancien fichier non remis :\n%s", after)
	}
	// ProFTPD ne repart pas : ancien fichier remis, ProFTPD relancé avec lui.
	codes[progProftpd], codes[progSystemctl] = 0, 1
	*calls = nil
	if code, err := h.Proftpd(other, nil, nil); code == 0 || err == nil || strings.Join(*calls, "|") != progProftpd+" -t|"+restart+"|"+restart {
		t.Fatalf("redémarrage raté : %d %v %v", code, err, *calls)
	}
	if after, _ := os.ReadFile(dst); !bytes.Equal(after, got) {
		t.Fatalf("ancien fichier non remis après un redémarrage raté :\n%s", after)
	}
	// Sans ancien fichier : le nouveau, refusé, est retiré.
	os.Remove(dst)
	codes[progProftpd], codes[progSystemctl] = 1, 0
	if code, _ := h.Proftpd(other, nil, nil); code == 0 {
		t.Fatal("refus accepté")
	}
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Fatal("nouveau fichier refusé gardé")
	}
	// Désactivée : fichier sans directive, ProFTPD redémarré.
	codes[progProftpd] = 0
	*calls = nil
	if code, err := h.Proftpd([]string{"limits", "off", "5", "600", "3600"}, nil, nil); code != 0 || err != nil || len(*calls) != 2 {
		t.Fatalf("off : %d %v %v", code, err, *calls)
	}
	if off, _ := os.ReadFile(dst); strings.Contains(string(off), "BanEngine") {
		t.Fatalf("désactivée :\n%s", off)
	}
	// Injection, arguments en trop.
	*calls = nil
	for _, bad := range [][]string{{"limits", "on", "5", "600", "3600", "1.2.3.4\n</Class>"}, {"limits", "on", "5", "600", "3600", "1.2.3.4", "x"}, {"limits"}} {
		if code, err := h.Proftpd(bad, nil, nil); code != CodeRefused || !errors.Is(err, ErrRefused) || len(*calls) != 0 {
			t.Fatalf("%q : %d %v", bad, code, err)
		}
	}
	// Sans ProFTPD : rien d'écrit ni de lancé.
	none := &Host{FSRoot: t.TempDir(), Capture: h.Capture}
	if code, err := none.Proftpd(args, nil, nil); code != 0 || err != nil || len(*calls) != 0 {
		t.Fatalf("sans ProFTPD : %d %v %v", code, err, *calls)
	}
}

// « proftpd bans » rend la sortie de ftpdctl telle quelle (« absent » sans ProFTPD, erreur si
// ftpdctl échoue) ; « proftpd permit » : adresse canonique seulement, code non nul de ftpdctl
// accepté quand l'adresse n'est pas (ou plus) bannie.
func TestFTPBansAndPermit(t *testing.T) {
	h, _, calls, codes, outputs := ftpLimitsHost(t)
	info := progFtpdctl + " -s " + FTPControlSocket + " ban info -v"
	outputs[info] = "ftpdctl: Banned Hosts:\nftpdctl:   162.19.181.174\n"
	var out bytes.Buffer
	if code, err := h.Proftpd([]string{"bans"}, nil, &out); code != 0 || err != nil || out.String() != outputs[info] || strings.Join(*calls, "|") != info {
		t.Fatalf("bans : %d %v %q %v", code, err, out.String(), *calls)
	}
	codes[progFtpdctl] = 1
	if code, err := h.Proftpd([]string{"bans"}, nil, &out); code == 0 || err == nil {
		t.Fatal("échec de ftpdctl accepté")
	}
	out.Reset()
	none := &Host{FSRoot: t.TempDir(), Capture: h.Capture}
	*calls = nil
	if code, err := none.Proftpd([]string{"bans"}, nil, &out); code != 0 || err != nil || out.String() != "absent\n" || len(*calls) != 0 {
		t.Fatalf("sans ProFTPD : %d %v %q", code, err, out.String())
	}

	codes[progFtpdctl] = 0
	permit := progFtpdctl + " -s " + FTPControlSocket + " permit host 162.19.181.174"
	if code, err := h.Proftpd([]string{"permit", "162.19.181.174"}, nil, nil); code != 0 || err != nil || strings.Join(*calls, "|") != permit {
		t.Fatalf("permit : %d %v %v", code, err, *calls)
	}
	// Code non nul : la liste fait foi (adresse absente : levé ; encore là : erreur).
	list := progFtpdctl + " -s " + FTPControlSocket + " ban info"
	codeByLine := map[string]int{permit: 6}
	h.Capture = func(program string, args []string) ([]byte, int, error) {
		line := program + " " + strings.Join(args, " ")
		*calls = append(*calls, line)
		return []byte(outputs[line]), codeByLine[line], nil
	}
	outputs[list] = "ftpdctl: No bans\n"
	*calls = nil
	if code, err := h.Proftpd([]string{"permit", "162.19.181.174"}, nil, nil); code != 0 || err != nil || strings.Join(*calls, "|") != permit+"|"+list {
		t.Fatalf("permit inutile : %d %v %v", code, err, *calls)
	}
	outputs[list] = "ftpdctl: Banned Hosts:\nftpdctl:   162.19.181.174\n"
	if code, err := h.Proftpd([]string{"permit", "162.19.181.174"}, nil, nil); code == 0 || err == nil {
		t.Fatal("adresse encore bannie : succès rendu")
	}
	// Adresse listée sous forme IPv6 par ProFTPD (G-401) : reconnue, l'échec est rendu.
	outputs[list] = "ftpdctl: Banned Hosts:\nftpdctl:   ::ffff:162.19.181.174\n"
	if code, err := h.Proftpd([]string{"permit", "162.19.181.174"}, nil, nil); code == 0 || err == nil {
		t.Fatal("adresse encore bannie sous forme IPv6 : succès rendu")
	}
	*calls = nil
	for _, bad := range []string{"example.com", "1.2.3.4/32", "::ffff:1.2.3.4", "fe80::1%eth0", "01.2.3.4", "2001:DB8::1", "-h"} {
		if code, err := h.Proftpd([]string{"permit", bad}, nil, nil); code != CodeRefused || !errors.Is(err, ErrRefused) || len(*calls) != 0 {
			t.Errorf("permit %q : %d %v", bad, code, err)
		}
	}
}
