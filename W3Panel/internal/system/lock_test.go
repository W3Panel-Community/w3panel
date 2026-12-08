package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// AM-22 : verrou exclusif entre opérations (y compris dans un même processus), attente bornée,
// réentrance par le contexte pour le verrou de nginx, fichier absent sans verrou ni erreur.
func TestFileLocks(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "nginx.lock")
	// Fichier absent : pas de verrou, pas d'erreur, rien de créé.
	unlock, err := LockFile(ctx, path, false, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	unlock()
	if _, err := os.Stat(path); err == nil {
		t.Fatal("fichier créé sans create")
	}
	os.WriteFile(path, nil, 0o660)
	unlock, err = LockFile(ctx, path, false, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	// Tenu : un second preneur attend, puis abandonne à l'échéance.
	start := time.Now()
	if _, err := LockFile(ctx, path, false, 200*time.Millisecond); !errors.Is(err, ErrLockBusy) || time.Since(start) < 150*time.Millisecond {
		t.Fatalf("verrou tenu : %v après %v", err, time.Since(start))
	}
	cctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	if _, err := LockFile(cctx, path, false, time.Minute); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("contexte échu : %v", err)
	}
	cancel()
	// Libéré pendant l'attente : obtenu.
	go func() { time.Sleep(100 * time.Millisecond); unlock() }()
	second, err := LockFile(ctx, path, false, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	second()

	// Sections critiques sérialisées.
	old := NginxLockFile
	NginxLockFile = path
	defer func() { NginxLockFile = old }()
	var mu sync.Mutex
	inside, maxInside := 0, 0
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			lctx, unlock, err := LockNginx(ctx)
			if err != nil {
				t.Error(err)
				return
			}
			defer unlock()
			// Appel imbriqué avec le contexte rendu : pas de second verrou (sinon blocage).
			if _, inner, err := LockNginx(lctx); err != nil {
				t.Error(err)
			} else {
				inner()
			}
			mu.Lock()
			inside++
			maxInside = max(maxInside, inside)
			mu.Unlock()
			time.Sleep(10 * time.Millisecond)
			mu.Lock()
			inside--
			mu.Unlock()
		}()
	}
	wg.Wait()
	if maxInside != 1 {
		t.Fatalf("%d opérations en même temps dans la section critique", maxInside)
	}
}
