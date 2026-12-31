// Package lifecycle suit le travail du panneau qui doit finir, ou se défaire, avant la sortie
// du processus : requêtes HTTP en cours et tâches lancées en arrière-plan par une requête
// (OPS-01, G-371).
//
// Un seul contexte sert aux deux. Il n'est pas annulé au signal d'arrêt : les opérations ont
// d'abord un délai de grâce pour finir normalement (une annulation immédiate coupait les
// commandes système en cours, audit AE-5). Passé ce délai, il est annulé : l'opération en cours
// reçoit l'annulation, sa commande système un SIGTERM, puis sa pile d'annulation défait ce qui
// a été fait. Le processus attend encore la fin de ce retour arrière, dans une seconde limite,
// avant de sortir. Avant G-371, il sortait à la fin du délai de grâce sans rien annuler : le
// compte, le vhost, le pool et le certificat d'une création interrompue restaient sur le disque,
// sans site en base.
package lifecycle

import (
	"context"
	"sync"
	"time"
)

// Tasks : contexte commun et compte du travail en cours.
type Tasks struct {
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	stopping chan struct{}
	stopOnce sync.Once
}

// New renvoie un suivi dont le contexte ne s'annule qu'à la fin du délai de grâce de Drain.
func New() *Tasks {
	ctx, cancel := context.WithCancel(context.Background())
	return &Tasks{ctx: ctx, cancel: cancel, stopping: make(chan struct{})}
}

// Context renvoie le contexte commun (contexte de base des requêtes du panneau).
func (t *Tasks) Context() context.Context { return t.ctx }

// Stopping est fermé dès la demande d'arrêt. Seuls les flux sans fin (page Logs) l'écoutent : ils se
// ferment aussitôt, au lieu de retenir l'arrêt pendant tout le délai de grâce.
func (t *Tasks) Stopping() <-chan struct{} { return t.stopping }

// Stop annonce l'arrêt (Stopping), sans rien annuler.
func (t *Tasks) Stop() { t.stopOnce.Do(func() { close(t.stopping) }) }

// Track compte un travail qui commence ; la fonction rendue le marque fini.
func (t *Tasks) Track() (done func()) {
	t.wg.Add(1)
	return t.wg.Done
}

// Go lance f en arrière-plan avec le contexte commun ; Drain l'attend.
func (t *Tasks) Go(f func(ctx context.Context)) {
	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		f(t.ctx)
	}()
}

// Drain attend la fin du travail en cours pendant grace, puis annule le contexte commun et
// attend encore undo au plus (retours arrière). Rend true si tout est fini. Le contexte est
// annulé dans tous les cas en sortant.
func (t *Tasks) Drain(grace, undo time.Duration) (finished, cancelled bool) {
	t.Stop()
	done := make(chan struct{})
	go func() {
		t.wg.Wait()
		close(done)
	}()
	defer t.cancel()
	select {
	case <-done:
		return true, false
	case <-time.After(grace):
	}
	t.cancel()
	select {
	case <-done:
		return true, true
	case <-time.After(undo):
		return false, true
	}
}
