package certs

import (
	"context"
	"errors"
	"testing"
	"time"

	"w3panel/internal/sitelock"
)

// ARC2-043 : import, réinstallation, suppression et validation DNS-01 attendent le verrou du site, que le
// renouvellement de nuit prend dans un autre processus.
func TestTakesSiteLock(t *testing.T) {
	f := setup(t)
	old := sitelock.Dir
	sitelock.Dir = t.TempDir()
	t.Cleanup(func() { sitelock.Dir = old })
	unlock, err := sitelock.Lock(ctx, f.site.User, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	for name, op := range map[string]func(context.Context) error{
		"Import":           func(c context.Context) error { _, err := f.m.Import(c, f.site, Cert{}, false); return err },
		"Reinstall":        func(c context.Context) error { return f.m.Reinstall(c, f.site, "x") },
		"Delete":           func(c context.Context) error { return f.m.Delete(c, f.site, "x") },
		"RenewSite":        func(c context.Context) error { return f.m.RenewSite(c, f.site) },
		"CancelDNSOrder":   func(c context.Context) error { return f.m.CancelDNSOrder(c, f.site) },
		"ValidateDNSOrder": func(c context.Context) error { _, _, err := f.m.ValidateDNSOrder(c, f.site); return err },
	} {
		c, cancel := context.WithTimeout(ctx, 80*time.Millisecond)
		if err := op(c); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s n'attend pas le verrou du site : %v", name, err)
		}
		cancel()
	}
	if n := f.run.Names(); len(n) != 0 {
		t.Fatalf("commandes lancées sans le verrou : %v", n)
	}
}
