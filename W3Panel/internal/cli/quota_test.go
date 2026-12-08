package cli

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"w3panel/internal/siteops"
	"w3panel/internal/system"
)

// G-299 : quota:status, quota:enable et quota:disable passent par w3panel-root ; profil root
// seulement ; activation journalisée.
func TestQuotaCommands(t *testing.T) {
	w := newWebAccessHarness(t)
	status := "state=inactive\ntarget=/\nsource=/dev/sda1\nfstype=ext4\nfstab=no\nmounted=no\non=no\n"
	run := &system.Fake{}
	run.OnRun = func(c system.Cmd) {
		if c.Name == system.QuotaEnable().Name {
			status = strings.NewReplacer("state=inactive", "state=active", "=no", "=yes").Replace(status)
		}
		run.Responses = map[string]system.FakeResponse{system.QuotaStatus().Name: {Result: system.Result{Stdout: []byte(status)}}}
	}
	exec := func(caller string, args ...string) (int, string) {
		var out bytes.Buffer
		e := &Env{Out: &out, Err: &out, In: strings.NewReader(""), DB: w.h.db, Caller: caller, Now: func() time.Time { return w.h.now }, Registry: Registry(),
			AppName: "W3Panel CLI", Ops: &siteops.Ops{DB: w.h.db, Run: run, Now: func() time.Time { return w.h.now }}}
		return Run(ctx, e, args), out.String()
	}
	if code, out := exec("root", "quota:status"); code != 0 || !strings.Contains(out, "Disk quotas: inactive") || !strings.Contains(out, "Partition: / (/dev/sda1, ext4)") {
		t.Fatalf("état : %d %q", code, out)
	}
	if code, out := exec("root", "quota:enable"); code != 0 || !strings.Contains(out, "Disk quotas: active") || !strings.Contains(out, "quotas on: yes") {
		t.Fatalf("activation : %d %q", code, out)
	}
	var n int
	w.h.db.QueryRow(`SELECT COUNT(*) FROM event WHERE event_name = 'DISK_QUOTA_ENABLE'`).Scan(&n)
	if n != 1 {
		t.Fatalf("%d événement(s) d'activation", n)
	}
	run.Calls = nil
	for _, cmd := range []string{"quota:status", "quota:enable", "quota:disable"} {
		if code, _ := exec("wpanel", cmd); code != 1 {
			t.Fatalf("%s accessible au profil wpanel", cmd)
		}
	}
	if len(run.Names()) != 0 {
		t.Fatalf("commandes lancées pour wpanel : %q", run.Names())
	}
}
