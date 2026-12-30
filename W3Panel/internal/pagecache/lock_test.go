package pagecache

import (
	"context"
	"errors"
	"testing"
	"time"

	"w3panel/internal/sitelock"
)

// ARC2-043 : l'enregistrement des réglages du cache, qui réécrit le vhost, attend le verrou du site.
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
		"Save": func(c context.Context) error { _, _, err := f.svc.Save(c, f.site, Input{Enabled: true}); return err },
	} {
		c, cancel := context.WithTimeout(ctx, 80*time.Millisecond)
		if err := op(c); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s n'attend pas le verrou du site : %v", name, err)
		}
		cancel()
	}
	if n := f.fake.Names(); len(n) != 0 {
		t.Fatalf("commandes lancées sans le verrou : %v", n)
	}
}
