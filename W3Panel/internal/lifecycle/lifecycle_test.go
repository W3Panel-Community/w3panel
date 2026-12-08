package lifecycle

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// Travail fini pendant le délai de grâce : rien n'est annulé.
func TestDrainFinishedDuringGrace(t *testing.T) {
	tk := New()
	var sawCancel atomic.Bool
	tk.Go(func(ctx context.Context) {
		select {
		case <-ctx.Done():
			sawCancel.Store(true)
		case <-time.After(50 * time.Millisecond):
		}
	})
	finished, cancelled := tk.Drain(2*time.Second, time.Second)
	if !finished || cancelled || sawCancel.Load() {
		t.Fatalf("fini %v, annulé %v, annulation vue %v", finished, cancelled, sawCancel.Load())
	}
	if tk.Context().Err() == nil {
		t.Error("contexte commun encore ouvert après Drain")
	}
}

// OPS-01 (G-371) : travail encore en cours à la fin du délai : le contexte est annulé, puis le
// retour arrière est attendu (il dure ici 100 ms après l'annulation) avant que Drain rende la main.
func TestDrainCancelsThenWaitsForUndo(t *testing.T) {
	tk := New()
	var undone atomic.Bool
	done := tk.Track()
	go func() {
		defer done()
		<-tk.Context().Done()
		time.Sleep(100 * time.Millisecond)
		undone.Store(true)
	}()
	start := time.Now()
	finished, cancelled := tk.Drain(50*time.Millisecond, 2*time.Second)
	if !finished || !cancelled || !undone.Load() {
		t.Fatalf("fini %v, annulé %v, défait %v", finished, cancelled, undone.Load())
	}
	if d := time.Since(start); d < 150*time.Millisecond {
		t.Errorf("Drain rendu après %v, avant la fin du retour arrière", d)
	}
}

// Travail qui ignore l'annulation : Drain rend la main à la fin de la seconde limite.
func TestDrainGivesUp(t *testing.T) {
	tk := New()
	block := make(chan struct{})
	defer close(block)
	tk.Go(func(context.Context) { <-block })
	start := time.Now()
	finished, cancelled := tk.Drain(20*time.Millisecond, 50*time.Millisecond)
	if finished || !cancelled {
		t.Fatalf("fini %v, annulé %v", finished, cancelled)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("Drain bloqué %v", d)
	}
}
