package cli

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"w3panel/internal/loginprotection"
	"w3panel/internal/siteops"
	"w3panel/internal/system"
)

// login-protection:apply (G-398, G-399) : base vide, valeurs par défaut durcies posées pour
// sshd et ProFTPD ; réglages et exceptions enregistrés repris ; refus de w3panel-root pour
// un service : code non nul, l'autre service appliqué quand même.
func TestLoginProtectionApply(t *testing.T) {
	h := newHarness(t)
	fake := &system.Fake{}
	run := func() (int, string) {
		var out, errw bytes.Buffer
		e := &Env{Out: &out, Err: &errw, In: strings.NewReader(""), DB: h.db, Caller: "root", Now: func() time.Time { return h.now },
			Registry: Registry(), AppName: "W3Panel CLI", Ops: &siteops.Ops{DB: h.db, Run: fake, Now: func() time.Time { return h.now }}}
		return Run(ctx, e, []string{"login-protection:apply"}), out.String() + errw.String()
	}
	want := func(cmds ...system.Cmd) {
		t.Helper()
		calls := fake.Snapshot()
		if len(calls) != len(cmds) {
			t.Fatalf("commandes : %+v", calls)
		}
		for i, c := range cmds {
			if strings.Join(calls[i].Args, " ") != strings.Join(c.Args, " ") {
				t.Fatalf("commande %d : %v, attendue %v", i, calls[i].Args, c.Args)
			}
		}
		fake.Calls = nil
	}
	if code, out := run(); code != 0 || !strings.Contains(out, "applied") {
		t.Fatalf("défauts : %d %q", code, out)
	}
	want(system.SSHDLimits(true, 4, 300, 3600, ""), system.ProftpdLimits(true, 5, 600, 3600, ""))
	if err := loginprotection.SaveFTP(ctx, h.db, loginprotection.FTP{Enabled: true, Attempts: 3, WindowMinutes: 5, BlockMinutes: 120}); err != nil {
		t.Fatal(err)
	}
	if err := loginprotection.SaveSSH(ctx, h.db, loginprotection.SSH{MaxAuthTries: 6, PenaltyMinutes: 2, MaxMinutes: 30}); err != nil {
		t.Fatal(err)
	}
	if _, err := loginprotection.UpdateExceptions(ctx, h.db, func(l []loginprotection.Exception) ([]loginprotection.Exception, error) {
		pfx, err := loginprotection.ParseAddress("192.0.2.0/24")
		if err != nil {
			return nil, err
		}
		return loginprotection.AddException(l, loginprotection.Exception{Prefix: pfx})
	}); err != nil {
		t.Fatal(err)
	}
	if code, out := run(); code != 0 {
		t.Fatalf("réglages : %d %q", code, out)
	}
	want(system.SSHDLimits(false, 6, 120, 1800, "192.0.2.0/24"), system.ProftpdLimits(true, 3, 300, 7200, "192.0.2.0/24"))
	fake.Responses = map[string]system.FakeResponse{system.SSHDLimits(true, 4, 300, 3600, "").Name: {Err: errors.New("refusé")}}
	if code, out := run(); code == 0 || !strings.Contains(out, "SSH: refusé") || !strings.Contains(out, "FTP login protection applied.") || len(fake.Snapshot()) != 2 {
		t.Fatalf("refus de sshd : %d %q", code, out)
	}
	fake.Responses = map[string]system.FakeResponse{system.ProftpdLimits(true, 5, 600, 3600, "").Name: {Err: errors.New("refusé")}}
	if code, out := run(); code == 0 || !strings.Contains(out, "FTP: refusé") || !strings.Contains(out, "SSH login protection applied.") {
		t.Fatalf("refus de ProFTPD : %d %q", code, out)
	}
}
