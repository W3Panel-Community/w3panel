package siteops

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"w3panel/internal/phpfpm"
	"w3panel/internal/site"
	"w3panel/internal/sitelock"
	"w3panel/internal/system"
)

// siteLocks : verrous de site dans un dossier de l'essai.
func siteLocks(t *testing.T) {
	t.Helper()
	old := sitelock.Dir
	sitelock.Dir = t.TempDir()
	t.Cleanup(func() { sitelock.Dir = old })
}

// ARC2-043 : les opérations qui réécrivent le vhost, le pool ou les droits d'un site attendent son
// verrou et ne font rien sans lui.
func TestOperationsTakeSiteLock(t *testing.T) {
	f := setup(t, false)
	siteLocks(t)
	unlock, err := sitelock.Lock(ctx, f.site.User, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	for name, op := range map[string]func(context.Context) error{
		"UpdateRootDirectory":   func(c context.Context) error { return f.ops.UpdateRootDirectory(c, f.site, "public") },
		"UpdatePHPSettings":     func(c context.Context) error { return f.ops.UpdatePHPSettings(c, f.site, site.PHPSettings{}) },
		"UpdateReverseProxyURL": func(c context.Context) error { return f.ops.UpdateReverseProxyURL(c, f.site, "http://127.0.0.1:3000") },
		"UpdateNodejs":          func(c context.Context) error { return f.ops.UpdateNodejs(c, f.site, site.AppSettings{Version: "22"}) },
		"UpdatePython":          func(c context.Context) error { return f.ops.UpdatePython(c, f.site, site.AppSettings{Version: "3.13"}) },
		"SetSiteLimits": func(c context.Context) error {
			return f.ops.SetSiteLimits(c, f.site, Limits{MemoryMiB: 1024, CPUPercent: 100, Tasks: 200})
		},
		"ResetSiteLimits": func(c context.Context) error { _, err := f.ops.ResetSiteLimits(c, f.site); return err },
		"AddAlias": func(c context.Context) error {
			_, err := f.ops.AddAlias(c, f.site, "shop.example.org", false)
			return err
		},
		"DeleteAlias": func(c context.Context) error { return f.ops.DeleteAlias(c, f.site, "shop.example.org") },
		"MakePrimary": func(c context.Context) error { _, err := f.ops.MakePrimary(c, f.site, "shop.example.org"); return err },
		"ResetPermissions": func(c context.Context) error {
			return f.ops.ResetPermissions(c, PermissionsRequest{Owner: "example", Group: "example", Homes: []string{"/home/example"}, Path: "/home/example"})
		},
		"SyncPools": func(c context.Context) error { _, err := f.ops.SyncPools(c); return err },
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

// ARC2-043 : la synchronisation des pools lancée pendant un changement de version de PHP ne
// retire pas le nouveau pool, écrit avant que la base ne nomme sa version.
func TestSyncPoolsDuringVersionChange(t *testing.T) {
	f := setup(t, false)
	siteLocks(t)
	unlock, err := sitelock.Lock(ctx, f.site.User, 0)
	if err != nil {
		t.Fatal(err)
	}
	path := f.ops.PoolPath("8.4", f.site.FPMKey())
	pool := phpfpm.Build(phpfpm.Pool{Name: f.site.FPMKey(), Socket: phpfpm.SocketPath(f.site.User, "8.4"), User: f.site.User, Group: f.site.User, WebUser: system.WebServerUser})
	if err := os.WriteFile(path, []byte(pool), 0o644); err != nil {
		t.Fatal(err)
	}
	type result struct {
		sync PoolSync
		err  error
	}
	done := make(chan result, 1)
	go func() { r, err := f.ops.SyncPools(ctx); done <- result{r, err} }()
	time.Sleep(200 * time.Millisecond)
	if _, err := f.ops.DB.Exec(`UPDATE php_settings SET php_version = '8.4' WHERE site_id = ?`, f.site.ID); err != nil {
		t.Fatal(err)
	}
	unlock()
	r := <-done
	if r.err != nil || slices.ContainsFunc(r.sync.Removed, func(s string) bool { return strings.HasPrefix(s, f.site.FPMKey()) }) {
		t.Fatalf("pool de la version en cours d'installation retiré : %+v %v", r.sync, r.err)
	}
	if !slices.Contains(r.sync.Rewritten, f.site.DomainName) {
		t.Fatalf("pool de la nouvelle version non repris : %+v", r.sync)
	}
}

// ARC2-042 : la version de PHP en service est lue sous le verrou, pas celle que l'appelant avait
// chargée : son pool est bien retiré au changement suivant.
func TestPHPSettingsReadUnderLock(t *testing.T) {
	f := setup(t, false)
	stale := *f.site
	cur, err := site.Repo{DB: f.ops.DB}.PHPSettingsOf(ctx, f.site.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.ops.UpdatePHPSettings(ctx, f.site, phpNext(*cur, "8.4")); err != nil {
		t.Fatal(err)
	}
	f.fake.Calls = nil
	if err := f.ops.UpdatePHPSettings(ctx, &stale, phpNext(*cur, "8.3")); err != nil {
		t.Fatal(err)
	}
	removed := false
	for _, c := range f.fake.Snapshot() {
		if op, paths, ok := system.RootFile(c); ok && op == "remove" && paths[0] == f.ops.PoolPath("8.4", "example") {
			removed = true
		}
	}
	if !removed || !stale.FPMByAccount {
		t.Fatalf("pool en 8.4 oublié : %v", f.fake.Names())
	}
}
