// Commande w3panel-acmedns : serveur ACME-DNS de W3Panel (G-191), lancé par l'unité
// w3panel-acmedns.service sous son propre compte, avec le seul droit d'ouvrir le port 53.
//
//	w3panel-acmedns [--state <fichier>] [--socket <chemin>] [--dns-port <port>]
//
// Répond en DNS (UDP et TCP) aux questions de la zone configurée, sur les adresses
// configurées ; publie les TXT reçus par l'API (socket Unix, mode 0660, groupe du service :
// le compte du panneau en est membre). Voir internal/acmedns.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"w3panel/internal/acmedns"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("w3panel-acmedns", flag.ContinueOnError)
	statePath := fs.String("state", "/var/lib/w3panel-acmedns/state.json", "fichier d'état")
	socket := fs.String("socket", acmedns.SocketPath, "socket Unix de l'API")
	dnsPort := fs.String("dns-port", "53", "port DNS")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	store, err := acmedns.Open(*statePath)
	if err != nil {
		log.Error("acme-dns : état illisible", "erreur", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	// Écoute DNS, rouverte à chaque changement de configuration.
	var mu sync.Mutex
	var cancelDNS context.CancelFunc
	var dnsDone chan struct{}
	startDNS := func(cfg acmedns.Config) {
		mu.Lock()
		defer mu.Unlock()
		if cancelDNS != nil {
			cancelDNS()
			<-dnsDone
			cancelDNS = nil
		}
		if cfg.Zone == "" {
			log.Info("acme-dns : aucune zone configurée, DNS arrêté")
			return
		}
		dctx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		cancelDNS, dnsDone = cancel, done
		go func() {
			defer close(done)
			if err := store.ServeDNS(dctx, cfg.Addresses, *dnsPort, log); err != nil {
				log.Error("acme-dns : DNS", "erreur", err)
			}
		}()
	}
	startDNS(store.Config())

	if err := os.Remove(*socket); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Error("acme-dns : ancien socket", "erreur", err)
		return 1
	}
	ln, err := net.Listen("unix", *socket)
	if err != nil {
		log.Error("acme-dns : socket de l'API", "erreur", err)
		return 1
	}
	if err := os.Chmod(*socket, 0o660); err != nil {
		log.Error("acme-dns : droits du socket", "erreur", err)
		return 1
	}
	srv := &http.Server{Handler: store.Handler(startDNS), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 20 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
	}()
	log.Info("acme-dns : API", "socket", *socket)
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	mu.Lock()
	if cancelDNS != nil {
		cancelDNS()
		<-dnsDone
	}
	mu.Unlock()
	return 0
}
