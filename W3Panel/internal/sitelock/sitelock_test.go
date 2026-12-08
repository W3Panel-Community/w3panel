package sitelock

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// G-204 (AG-26) : verrou exclusif par site, entre ouvertures distinctes (comme entre le panneau,
// l'API et wpanelctl) ; ErrBusy à l'échéance ; libéré, il se reprend ; un autre site est libre ;
// fichier en lecture seule pour tous ; dossier absent : pas de verrou ; nom refusé.
func TestLock(t *testing.T) {
	old := Dir
	t.Cleanup(func() { Dir = old })
	Dir = t.TempDir()
	ctx := context.Background()
	unlock, err := Lock(ctx, "www.example.com", Wait)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := Lock(ctx, "www.example.com", 200*time.Millisecond); !errors.Is(err, ErrBusy) || time.Since(start) < 150*time.Millisecond {
		t.Fatalf("second verrou : %v", err)
	}
	other, err := Lock(ctx, "shop.example.org", 0)
	if err != nil {
		t.Fatalf("autre site : %v", err)
	}
	other()
	unlock()
	again, err := Lock(ctx, "www.example.com", 0)
	if err != nil {
		t.Fatalf("après libération : %v", err)
	}
	again()
	if st, err := os.Stat(filepath.Join(Dir, "www.example.com.lock")); err != nil || st.Mode().Perm() != 0o644 {
		t.Fatalf("fichier : %v %v", st, err)
	}
	cctx, cancel := context.WithCancel(ctx)
	hold, _ := Lock(ctx, "www.example.com", 0)
	cancel()
	if _, err := Lock(cctx, "www.example.com", time.Minute); !errors.Is(err, context.Canceled) {
		t.Fatalf("contexte annulé : %v", err)
	}
	hold()
	for _, bad := range []string{"../etc/passwd", "a/b", "", ".hidden", "UPPER.example"} {
		if _, err := Lock(ctx, bad, 0); err == nil {
			t.Errorf("%q accepté", bad)
		}
	}
	// Lien posé à la place du fichier : refusé (O_NOFOLLOW).
	os.Symlink("/etc/passwd", filepath.Join(Dir, "lien.example.lock"))
	if _, err := Lock(ctx, "lien.example", 0); err == nil {
		t.Error("lien suivi")
	}
	Dir = filepath.Join(t.TempDir(), "absent")
	if u, err := Lock(ctx, "www.example.com", 0); err != nil || u == nil {
		t.Fatalf("dossier absent : %v", err)
	}
}

// G-258 (LP-AUDIT-152) : LockCtx rend un contexte qui porte le verrou ; un appel imbriqué avec
// ce contexte ne le reprend pas (sinon il attendrait sa propre opération) ; un autre contexte
// le trouve pris ; un autre site est libre avec le même contexte.
func TestLockCtxReentrant(t *testing.T) {
	old := Dir
	t.Cleanup(func() { Dir = old })
	Dir = t.TempDir()
	ctx := context.Background()
	held, unlock, err := LockCtx(ctx, "www.example.com", Wait)
	if err != nil {
		t.Fatal(err)
	}
	inner, innerUnlock, err := LockCtx(held, "www.example.com", 0)
	if err != nil || inner != held {
		t.Fatalf("appel imbriqué : %v", err)
	}
	innerUnlock() // sans effet : le verrou reste tenu
	if _, _, err := LockCtx(ctx, "www.example.com", 100*time.Millisecond); !errors.Is(err, ErrBusy) {
		t.Fatalf("autre contexte : %v", err)
	}
	_, otherUnlock, err := LockCtx(held, "shop.example.org", 0)
	if err != nil {
		t.Fatalf("autre site : %v", err)
	}
	otherUnlock()
	unlock()
	if _, again, err := LockCtx(ctx, "www.example.com", 0); err != nil {
		t.Fatalf("après libération : %v", err)
	} else {
		again()
	}
}

// Held : un contexte neuf marqué comme porteur d'un verrou déjà tenu ne le reprend pas
// (restauration préparée sous le verrou, lancée en arrière-plan).
func TestHeld(t *testing.T) {
	old := Dir
	t.Cleanup(func() { Dir = old })
	Dir = t.TempDir()
	unlock, err := Lock(context.Background(), "www.example.com", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if _, inner, err := LockCtx(Held(context.Background(), "www.example.com"), "www.example.com", 0); err != nil {
		t.Fatalf("contexte marqué : %v", err)
	} else {
		inner()
	}
}
