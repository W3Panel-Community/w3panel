package loginprotection

import (
	"errors"
	"strings"
	"testing"
	"time"

	"w3panel/internal/system"
)

// Réglages FTP : valeurs par défaut durcies sans clé, bornes, enregistrement relu, valeur
// illisible ou hors bornes = défauts et erreur ; commande en secondes avec les exceptions.
func TestFTPSettings(t *testing.T) {
	db := testDB(t)
	if f, err := LoadFTP(ctx, db); err != nil || f != DefaultFTP || f != (FTP{true, 5, 10, 60}) {
		t.Fatalf("défauts : %+v %v", f, err)
	}
	for _, bad := range []FTP{{true, 2, 10, 60}, {true, 21, 10, 60}, {true, 5, 0, 60}, {true, 5, 10, 1441}, {false, 5, 1441, 60}} {
		if err := bad.Validate(); err == nil {
			t.Errorf("%+v accepté", bad)
		}
		if err := SaveFTP(ctx, db, bad); err == nil {
			t.Errorf("%+v enregistré", bad)
		}
	}
	want := FTP{Enabled: false, Attempts: 20, WindowMinutes: 1, BlockMinutes: 1440}
	if err := SaveFTP(ctx, db, want); err != nil {
		t.Fatal(err)
	}
	if f, err := LoadFTP(ctx, db); err != nil || f != want {
		t.Fatalf("relu : %+v %v", f, err)
	}
	for _, raw := range []string{"{", `{"enabled":true,"attempts":99,"windowMinutes":10,"blockMinutes":60}`} {
		if _, err := db.Exec(`UPDATE config SET value = ? WHERE "key" = ?`, raw, FTPKey); err != nil {
			t.Fatal(err)
		}
		if f, err := LoadFTP(ctx, db); err == nil || f != DefaultFTP {
			t.Errorf("%s : %+v %v", raw, f, err)
		}
	}
	c := DefaultFTP.Cmd([]Exception{{Prefix: mustParse(t, "203.0.113.7")}, {Prefix: mustParse(t, "2001:db8::/48")}})
	if got := strings.Join(c.Args, " "); got != "proftpd limits on 5 600 3600 203.0.113.7,2001:db8::/48" {
		t.Errorf("commande : %s", got)
	}
	if got := strings.Join(want.Cmd(nil).Args, " "); got != "proftpd limits off 20 60 86400" {
		t.Errorf("commande : %s", got)
	}
}

// Sortie de « ftpdctl ban info -v » relevée sur les VM (4 déc. 2026) : une adresse bannie sur
// chaque serveur ; fin = maintenant + délai restant, début déduit de la durée ; bannissement
// posé à la main (sans fin, sans serveur) ; utilisateurs bannis et événements ignorés ;
// « No bans » ; ProFTPD absent.
func TestParseFTPBans(t *testing.T) {
	now := time.Date(2026, 12, 4, 22, 39, 5, 0, time.UTC)
	out := `ftpdctl: Banned Hosts:
ftpdctl:   162.19.181.174
ftpdctl:     Reason: MaxLoginAttempts autoban at Fri Dec 04 23:38:58 2026
ftpdctl:     Expires: Sat Dec 05 00:08:58 2026 (in 1793 seconds)
ftpdctl:     <VirtualHost>: W3Panel (0.0.0.0#2121)
ftpdctl:   162.19.181.174
ftpdctl:     Reason: MaxLoginAttempts autoban at Fri Dec 04 23:38:59 2026
ftpdctl:     Expires: Sat Dec 05 00:08:59 2026 (in 1794 seconds)
ftpdctl:     <VirtualHost>: Debian (0.0.0.0#21)
ftpdctl:   2001:db8::9
ftpdctl:     Reason: requested by admin
ftpdctl:     Expires: never
ftpdctl:   pas-une-adresse
ftpdctl:     Reason: MaxLoginAttempts autoban at Fri Dec 04 23:00:00 2026
ftpdctl: Banned Users:
ftpdctl:   192.0.2.50
ftpdctl:     Expires: never
ftpdctl: 
ftpdctl: Ban Events:
ftpdctl:   Event: MaxLoginAttempts
ftpdctl:   Source: 198.51.100.4
ftpdctl:     Occurrences: 3/5
`
	bans, installed := ParseFTPBans([]byte(out), now)
	if !installed || len(bans) != 3 {
		t.Fatalf("%v %+v", installed, bans)
	}
	// Les plus récents d'abord : port 21 (23:38:59), port 2121 (23:38:58), puis sans date.
	if b := bans[0]; b.Address != "162.19.181.174" || b.Port != FTPSPort || !b.Until.Equal(now.Add(1794*time.Second)) || !b.Since.Equal(now.Add(1794*time.Second-30*time.Minute)) {
		t.Errorf("FTPS : %+v", b)
	}
	if b := bans[1]; b.Port != FTPPlainPort || !b.Until.Equal(now.Add(1793*time.Second)) || b.Until.Sub(b.Since) != 30*time.Minute {
		t.Errorf("FTP : %+v", b)
	}
	if b := bans[2]; b.Address != "2001:db8::9" || b.Port != 0 || !b.Since.IsZero() || !b.Until.IsZero() {
		t.Errorf("posé à la main : %+v", b)
	}
	for _, empty := range []string{"ftpdctl: No bans\n", "ftpdctl: No bans\nftpdctl: \nftpdctl: No ban events\n", ""} {
		if bans, installed := ParseFTPBans([]byte(empty), now); !installed || len(bans) != 0 {
			t.Errorf("%q : %v %+v", empty, installed, bans)
		}
	}
	if bans, installed := ParseFTPBans([]byte("absent\n"), now); installed || bans != nil {
		t.Errorf("absent : %v %+v", installed, bans)
	}
}

// Lecture, application et déblocage par l'exécuteur de commandes.
func TestFTPRunner(t *testing.T) {
	fake := &system.Fake{Responses: map[string]system.FakeResponse{
		system.ProftpdBans().Name: {Result: system.Result{Stdout: []byte("ftpdctl: Banned Hosts:\nftpdctl:   198.51.100.7\nftpdctl:     Expires: Sat Dec 05 00:08:59 2026 (in 60 seconds)\n")}},
	}}
	now := time.Date(2026, 12, 4, 22, 0, 0, 0, time.UTC)
	if b, installed, err := ReadFTPBans(ctx, fake, now); err != nil || !installed || len(b) != 1 || !b[0].Until.Equal(now.Add(time.Minute)) {
		t.Fatalf("bannissements : %+v %v %v", b, installed, err)
	}
	if err := errors.Join(ApplyFTP(ctx, fake, DefaultFTP, nil), PermitFTP(ctx, fake, "198.51.100.7")); err != nil {
		t.Fatal(err)
	}
	if n := fake.Names(); len(n) != 3 || strings.Join(fake.Calls[2].Args, " ") != "proftpd permit 198.51.100.7" {
		t.Errorf("appels : %v", n)
	}
	if err := PermitFTP(ctx, fake, "198.51.100.7/32"); err == nil || len(fake.Calls) != 3 {
		t.Error("adresse non canonique envoyée")
	}
	fake.Responses[system.ProftpdBans().Name] = system.FakeResponse{Err: errors.New("ftpdctl")}
	if _, installed, err := ReadFTPBans(ctx, fake, now); err == nil || !installed {
		t.Error("erreur de lecture perdue")
	}
	if _, _, err := ReadFTPBans(ctx, nil, now); err == nil {
		t.Error("sans exécuteur")
	}
}
