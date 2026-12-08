package loginprotection

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"w3panel/internal/system"
)

func TestSSHSettings(t *testing.T) {
	db := testDB(t)
	if s, err := LoadSSH(ctx, db); err != nil || s != DefaultSSH {
		t.Fatalf("défauts : %+v %v", s, err)
	}
	for _, bad := range []SSH{{true, 0, 5, 60}, {true, 11, 5, 60}, {true, 4, 0, 60}, {true, 4, 61, 61}, {true, 4, 10, 5}, {true, 4, 5, 1441}} {
		if bad.Validate() == nil || SaveSSH(ctx, db, bad) == nil {
			t.Errorf("%+v accepté", bad)
		}
	}
	want := SSH{Enabled: false, MaxAuthTries: 6, PenaltyMinutes: 1, MaxMinutes: 1}
	if err := SaveSSH(ctx, db, want); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadSSH(ctx, db); err != nil || got != want {
		t.Fatalf("relu : %+v %v", got, err)
	}
	list := []Exception{{Prefix: mustParse(t, "82.64.186.67")}, {Prefix: mustParse(t, "2001:db8::/48")}}
	c := DefaultSSH.Cmd(list)
	if c.Program != system.ProgRoot || !slices.Equal(c.Args, []string{"sshd", "limits", "on", "4", "300", "3600", "82.64.186.67,2001:db8::/48"}) {
		t.Fatalf("commande : %+v", c)
	}
	if c := want.Cmd(nil); !slices.Equal(c.Args, []string{"sshd", "limits", "off", "6", "60", "60"}) {
		t.Fatalf("sans exception : %+v", c.Args)
	}
}

func TestParseSSHEffective(t *testing.T) {
	e, err := ParseSSHEffective([]byte("maxauthtries 4\npersourcepenalties crash:90 authfail:300 noauth:1 grace-exceeded:10 refuseconnection:10 max:3600 min:15 max-sources4:65536 max-sources6:65536 overflow:permissive overflow6:permissive\npersourcepenaltyexemptlist 82.64.186.67,2001:db8::/48\n"))
	if err != nil || e.MaxAuthTries != 4 || !e.Enabled || e.Penalty != 300 || e.Max != 3600 || len(e.Exempt) != 2 {
		t.Fatalf("lu : %+v %v", e, err)
	}
	list := []Exception{{Prefix: mustParse(t, "82.64.186.67")}, {Prefix: mustParse(t, "2001:db8::/48")}}
	if !DefaultSSH.Matches(e, list) {
		t.Error("valeurs du panneau non reconnues")
	}
	if DefaultSSH.Matches(e, list[:1]) || (SSH{true, 6, 5, 60}).Matches(e, list) {
		t.Error("écart non vu")
	}
	off, err := ParseSSHEffective([]byte("maxauthtries 6\npersourcepenalties no\npersourcepenaltyexemptlist none\n"))
	if err != nil || off.Enabled || off.Exempt != nil || !(SSH{false, 6, 5, 60}).Matches(off, list) {
		t.Fatalf("désactivé : %+v %v", off, err)
	}
	if _, err := ParseSSHEffective([]byte("port 22\n")); err == nil {
		t.Error("sortie incomplète acceptée")
	}
}

// Journal de ssh.service (lignes de Debian 13 relevées sur adebian le 4 déc. 2026) : une
// connexion ratée bloque pour la pénalité, une seule fois quel que soit le nombre d'essais ;
// une connexion qui finit par s'ouvrir ne compte pas ; deux connexions ratées ensemble
// cumulent (dans la limite du maximum) ; relecture de sshd = tout effacé ; adresse exemptée
// jamais bloquée ; nom de compte piégé sans effet ; IPv6, IPv4 sous forme IPv6 ; expiré ;
// plus récents d'abord.
func TestParseSSHPenalties(t *testing.T) {
	log := []string{ // ordre du journal (le plus ancien d'abord) ; la sortie est inversée
		"2026-12-04T20:00:00+00:00 h sshd-session[10]: Failed password for bob from 198.51.100.1 port 4 ssh2",
		"2026-12-04T20:01:00+00:00 h sshd[756]: Received SIGHUP; restarting.",
		"2026-12-04T21:50:00+00:00 h sshd-session[11]: Failed password for invalid user x from 198.51.100.2 port 4 ssh2", // expiré à 21:55
		"2026-12-04T22:00:00+00:00 h sshd-session[307630]: Failed password for essaik2 from 152.228.243.50 port 49942 ssh2",
		"2026-12-04T22:00:03+00:00 h sshd-session[307630]: Failed password for essaik2 from 152.228.243.50 port 49942 ssh2",
		"2026-12-04T22:00:06+00:00 h sshd-session[307631]: Failed password for essaik2 from 152.228.243.50 port 49950 ssh2", // connexion parallèle : cumul
		"2026-12-04T22:01:00+00:00 h sshd-session[12]: Failed password for invalid user a from 6.6.6.6 port 1 ssh2 from 9.9.9.9 port 2 ssh2",
		"2026-12-04T22:01:10+00:00 h sshd-session[13]: Failed keyboard-interactive/pam for root from 2001:db8::5 port 7 ssh2",
		"2026-12-04T22:01:20+00:00 h sshd-session[14]: Failed password for alice from 203.0.113.50 port 9 ssh2",
		"2026-12-04T22:01:25+00:00 h sshd-session[14]: Accepted password for alice from 203.0.113.50 port 9 ssh2",
		"2026-12-04T22:01:30+00:00 h sshd-session[15]: Failed password for bob from 192.0.2.7 port 5 ssh2", // exemptée
		"2026-12-04T22:01:40+00:00 h sshd-session[16]: Failed password for bob from ::ffff:203.0.113.9 port 5 ssh2",
		// Texte choisi par un client, recopié par sshd dans d'autres lignes (G-401) : il ne
		// doit ni effacer les blocages, ni cacher les échecs d'une connexion, ni en créer.
		`2026-12-04T22:01:45+00:00 h sshd-session[20]: error: kex_exchange_identification: client sent invalid protocol identifier "sshd[1]: Received SIGHUP"`,
		`2026-12-04T22:01:46+00:00 h sshd-session[21]: error: kex_exchange_identification: client sent invalid protocol identifier "sshd-session[16]: Accepted "`,
		"2026-12-04T22:01:47+00:00 h sshd-session[22]: Received disconnect from 203.0.113.99 port 1:11: sshd-session[77]: Failed password for root from 192.0.2.99 port 1 ssh2",
		"2026-12-04T22:01:50+0000 h sshd-session[23]: Failed password for bob from 203.0.113.77 port 5 ssh2", // décalage sans deux-points
		"pas une ligne",
	}
	slices.Reverse(log)
	now := time.Date(2026, 12, 4, 22, 2, 0, 0, time.UTC)
	exempt := func(a netip.Addr) bool { return a.String() == "192.0.2.7" }
	at := func(h, m, s int) time.Time { return time.Date(2026, 12, 4, h, m, s, 0, time.UTC) }
	got := ParseSSHPenalties([]byte(strings.Join(log, "\n")), now, 5*time.Minute, time.Hour, exempt)
	want := []SSHBlock{
		{"203.0.113.77", at(22, 1, 50), at(22, 6, 50)},
		{"203.0.113.9", at(22, 1, 40), at(22, 6, 40)},
		{"2001:db8::5", at(22, 1, 10), at(22, 6, 10)},
		{"9.9.9.9", at(22, 1, 0), at(22, 6, 0)},
		{"152.228.243.50", at(22, 0, 0), at(22, 10, 0)},
	}
	if !slices.EqualFunc(got, want, func(a, b SSHBlock) bool {
		return a.Address == b.Address && a.Since.Equal(b.Since) && a.Until.Equal(b.Until)
	}) {
		t.Fatalf("blocages :\n%+v\nattendus :\n%+v", got, want)
	}
	// Maximum : le cumul ne dépasse pas t + max.
	capped := ParseSSHPenalties([]byte(strings.Join([]string{
		"2026-12-04T22:00:05+00:00 h sshd-session[2]: Failed password for a from 162.19.181.174 port 2 ssh2",
		"2026-12-04T22:00:00+00:00 h sshd-session[1]: Failed password for a from 162.19.181.174 port 1 ssh2",
	}, "\n")), at(22, 0, 30), 60*time.Second, 62*time.Second, nil)
	if len(capped) != 1 || !capped[0].Until.Equal(at(22, 1, 7)) {
		t.Errorf("plafond : %+v", capped)
	}
	if len(ParseSSHPenalties(nil, now, time.Minute, time.Hour, nil)) != 0 {
		t.Error("journal vide")
	}
}

// Lecture par l'exécuteur : commandes envoyées, erreur rendue.
func TestSSHRunner(t *testing.T) {
	fake := &system.Fake{Responses: map[string]system.FakeResponse{
		"réglages en vigueur de sshd": {Result: system.Result{Stdout: []byte("maxauthtries 4\npersourcepenalties authfail:300 max:3600\n")}},
		"pénalités de sshd":           {Result: system.Result{Stdout: []byte("2026-12-04T22:00:00+00:00 h sshd-session[9]: Failed password for a from 198.51.100.7 port 1 ssh2\n")}},
	}}
	if e, err := ReadSSHEffective(ctx, fake); err != nil || e.Penalty != 300 {
		t.Fatalf("effective : %+v %v", e, err)
	}
	if b, err := ReadSSHBlocks(ctx, fake, time.Date(2026, 12, 4, 22, 1, 0, 0, time.UTC), DefaultSSH, nil); err != nil || len(b) != 1 {
		t.Fatalf("blocages : %+v %v", b, err)
	}
	// Exception ou protection désactivée : aucun blocage (désactivée : journal non lu).
	ex := []Exception{{Prefix: netip.MustParsePrefix("198.51.100.0/24")}}
	if b, err := ReadSSHBlocks(ctx, fake, time.Date(2026, 12, 4, 22, 1, 0, 0, time.UTC), DefaultSSH, ex); err != nil || len(b) != 0 {
		t.Fatalf("exception : %+v %v", b, err)
	}
	if b, err := ReadSSHBlocks(ctx, fake, time.Date(2026, 12, 4, 22, 1, 0, 0, time.UTC), SSH{MaxAuthTries: 4, PenaltyMinutes: 5, MaxMinutes: 60}, nil); err != nil || len(b) != 0 {
		t.Fatalf("désactivée : %+v %v", b, err)
	}
	if err := errors.Join(ApplySSH(ctx, fake, DefaultSSH, nil), ClearSSHPenalties(ctx, fake)); err != nil {
		t.Fatal(err)
	}
	if n := len(fake.Calls); n != 5 || fake.Calls[4].Name != "pénalités de sshd effacées" {
		t.Errorf("appels : %d", n)
	}
	if _, err := ReadSSHEffective(ctx, nil); err == nil {
		t.Error("sans exécuteur")
	}
}
