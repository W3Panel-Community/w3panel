package main

import (
	"syscall"
	"testing"
	"time"
)

// OPS-02 (G-371) : un signal (Ctrl-C, SIGTERM, fin de la session SSH) annule le contexte de la
// commande wpanelctl au lieu de tuer le processus : la pile d'annulation de l'opération tourne.
func TestCtlContextCancelledBySignal(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		ctx, stop := ctlContext()
		if err := syscall.Kill(syscall.Getpid(), sig); err != nil {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
			t.Fatalf("%v : contexte non annulé", sig)
		}
		stop()
	}
}
