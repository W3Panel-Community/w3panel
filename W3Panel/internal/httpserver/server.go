// Package httpserver démarre le serveur du panneau (HTTPS natif par défaut) et l'arrête
// proprement : à l'annulation du contexte (SIGTERM, SIGINT), il cesse d'accepter des
// connexions et laisse les requêtes en cours se terminer dans le délai configuré. Avec un
// suivi (Settings.Tasks, panneau), les requêtes et tâches encore en cours sont ensuite
// annulées et leurs retours arrière attendus (OPS-01, G-371).
package httpserver

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"w3panel/internal/lifecycle"
)

// Settings regroupe ce dont le serveur a besoin (extrait de la configuration).
type Settings struct {
	Listen            string
	TLS               *tls.Config // nil : HTTP clair (dev ou proxy explicitement configuré)
	ReadHeaderTimeout time.Duration
	RequestTimeout    time.Duration
	IdleTimeout       time.Duration
	ShutdownTimeout   time.Duration
	MaxHeaderBytes    int
	// Tasks : suivi des requêtes et des tâches de fond (panneau). Nil : requêtes jamais
	// annulées, processus rendu à la fin de ShutdownTimeout (API, dont les opérations longues
	// sont des tâches arrêtées par leur propre gestionnaire).
	Tasks *lifecycle.Tasks
	// UndoTimeout : avec Tasks, attente des retours arrière après l'annulation qui suit
	// ShutdownTimeout (TimeoutStopSec de l'unité en tient compte).
	UndoTimeout time.Duration
}

// Listen ouvre le port avant de lancer le service, pour qu'une erreur (port occupé,
// droits) soit signalée au démarrage.
func Listen(ctx context.Context, addr string) (net.Listener, error) {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("écoute sur %s : %w", addr, err)
	}
	return ln, nil
}

// Serve sert handler sur ln jusqu'à l'annulation de ctx, puis arrête proprement.
func Serve(ctx context.Context, ln net.Listener, handler http.Handler, s Settings, log *slog.Logger) error {
	srv := &http.Server{
		Handler:           handler,
		TLSConfig:         s.TLS,
		ReadHeaderTimeout: s.ReadHeaderTimeout,
		// Les gros transferts (gestionnaire de fichiers, Adminer) prolongent leurs délais ; le
		// délai global borne les requêtes ordinaires, lecture du corps comprise : sans lui, un
		// client qui envoie son corps goutte à goutte garde la connexion sans fin, même après
		// un refus 401 (AX-5, audit du 22 nov. 2026).
		ReadTimeout:    s.RequestTimeout,
		WriteTimeout:   s.RequestTimeout,
		IdleTimeout:    s.IdleTimeout,
		MaxHeaderBytes: s.MaxHeaderBytes,
		ErrorLog:       slog.NewLogLogger(log.Handler(), slog.LevelWarn),
		// Requêtes non annulées au SIGTERM : Shutdown les laisse finir dans son délai (une
		// annulation immédiate interrompait les commandes système en cours, audit AE-5). Avec
		// Tasks, elles le sont à la fin de ce délai (OPS-01, G-371).
		BaseContext: func(net.Listener) context.Context { return context.WithoutCancel(ctx) },
	}
	if s.Tasks != nil {
		tasks := s.Tasks
		srv.BaseContext = func(net.Listener) context.Context { return tasks.Context() }
		srv.RegisterOnShutdown(tasks.Stop)
		srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			done := tasks.Track()
			defer done()
			handler.ServeHTTP(w, r)
		})
	}

	errc := make(chan error, 1)
	go func() {
		var err error
		if s.TLS != nil {
			// Certificat fourni par TLSConfig.GetCertificate ; ServeTLS active HTTP/2.
			err = srv.ServeTLS(ln, "", "")
		} else {
			err = srv.Serve(ln)
		}
		errc <- err
	}()
	scheme := "https"
	if s.TLS == nil {
		scheme = "http"
	}
	log.Info("panneau à l'écoute", "adresse", ln.Addr().String(), "protocole", scheme)

	select {
	case err := <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("serveur HTTP : %w", err)
	case <-ctx.Done():
	}

	log.Info("arrêt demandé, fin des requêtes en cours", "délai", s.ShutdownTimeout.String())
	if s.Tasks != nil {
		return drain(srv, errc, s, log)
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), s.ShutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		_ = srv.Close()
		return fmt.Errorf("arrêt du serveur : %w", err)
	}
	if err := <-errc; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serveur HTTP : %w", err)
	}
	log.Info("serveur arrêté")
	return nil
}

// drain : arrêt avec suivi (OPS-01, G-371). Plus de nouvelles connexions ; requêtes et tâches
// de fond ont ShutdownTimeout pour finir ; celles qui restent sont annulées (commande système
// en cours arrêtée par SIGTERM, pile d'annulation) et attendues encore UndoTimeout au plus ;
// les connexions restantes (WebSocket compris) sont alors fermées.
func drain(srv *http.Server, errc <-chan error, s Settings, log *slog.Logger) error {
	start := time.Now()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), s.ShutdownTimeout)
	_ = srv.Shutdown(shutdownCtx) // délai dépassé : traité par Drain ci-dessous
	cancel()
	finished, cancelled := s.Tasks.Drain(max(0, s.ShutdownTimeout-time.Since(start)), s.UndoTimeout)
	_ = srv.Close()
	if err := <-errc; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serveur HTTP : %w", err)
	}
	switch {
	case !finished:
		log.Error("arrêt : opérations encore en cours après leur annulation, état possiblement partiel (wpanelctl tasks:check signale les restes)", "délai_annulation", s.UndoTimeout.String())
		return errors.New("arrêt du serveur : opérations non terminées")
	case cancelled:
		log.Warn("arrêt : opérations en cours annulées puis défaites", "délai", s.ShutdownTimeout.String())
	}
	log.Info("serveur arrêté")
	return nil
}
