package httpserver

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"w3panel/internal/lifecycle"
	"w3panel/internal/tlsconf"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func settings(tlsCfg *tls.Config) Settings {
	return Settings{
		Listen: "127.0.0.1:0", TLS: tlsCfg, ReadHeaderTimeout: time.Second,
		RequestTimeout: 5 * time.Second, IdleTimeout: 5 * time.Second,
		ShutdownTimeout: 3 * time.Second, MaxHeaderBytes: 1 << 16,
	}
}

// Le panneau répond directement en HTTPS (sans nginx), en HTTP/2, avec le certificat fourni.
func TestServeHTTPSDirect(t *testing.T) {
	dir := t.TempDir()
	certPEM, keyPEM, err := tlsconf.SelfSigned([]string{"127.0.0.1"}, time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cf, kf := filepath.Join(dir, "c.crt"), filepath.Join(dir, "k.key")
	os.WriteFile(cf, certPEM, 0o644)
	os.WriteFile(kf, keyPEM, 0o600)
	mgr, err := tlsconf.NewManager(cf, kf, quiet())
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	ln, err := Listen(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(r.Proto))
	})
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, ln, handler, settings(mgr.ServerConfig()), quiet()) }()

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: pool},
		ForceAttemptHTTP2: true,
	}}
	resp, err := client.Get("https://" + ln.Addr().String() + "/")
	if err != nil {
		t.Fatalf("requête HTTPS : %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "HTTP/2.0" {
		t.Fatalf("HTTP/2 attendu, reçu %s", body)
	}
	if resp.TLS == nil || resp.TLS.Version < tls.VersionTLS12 {
		t.Fatal("TLS 1.2 minimum attendu")
	}

	// TLS 1.1 refusé.
	old := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: pool, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11,
	}}}
	if _, err := old.Get("https://" + ln.Addr().String() + "/"); err == nil {
		t.Fatal("TLS 1.1 ne doit pas être accepté")
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("arrêt : %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("le serveur ne s'arrête pas")
	}
}

// Arrêt gracieux : une requête en cours se termine avant l'arrêt.
func TestGracefulShutdownWaitsForInFlight(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	ln, err := Listen(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		time.Sleep(300 * time.Millisecond)
		w.Write([]byte("fini"))
	})
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, ln, handler, settings(nil), quiet()) }()

	got := make(chan string, 1)
	go func() {
		resp, err := http.Get("http://" + ln.Addr().String() + "/")
		if err != nil {
			got <- "erreur : " + err.Error()
			return
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		got <- string(b)
	}()
	<-started
	cancel()
	if r := <-got; r != "fini" {
		t.Fatalf("requête en cours interrompue : %s", r)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestListenErrorIsExplicit(t *testing.T) {
	ln, err := Listen(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if _, err := Listen(context.Background(), ln.Addr().String()); err == nil {
		t.Fatal("port occupé : erreur attendue")
	}
}

// AX-5 (audit du 22 nov. 2026) : un client qui annonce un corps puis l'envoie goutte à goutte
// ne garde pas la connexion au-delà du délai des requêtes, même si le gestionnaire répond
// sans lire le corps (refus 401 de l'API).
func TestSlowBodyIsCut(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := Listen(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusUnauthorized) })
	st := settings(nil)
	st.RequestTimeout = 500 * time.Millisecond
	go Serve(ctx, ln, handler, st, quiet())
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 200000\r\n\r\nab")
	start := time.Now()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.ReadAll(conn) // jusqu'à la fermeture par le serveur
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("connexion gardée %v malgré le délai de lecture", d)
	}
}

// OPS-01 (G-371) : avec un suivi, une requête encore en cours à la fin du délai d'arrêt est
// annulée, puis attendue pendant son retour arrière ; Serve ne rend la main qu'ensuite. Une
// tâche de fond lancée par Tasks.Go suit le même arrêt. Avant, le processus sortait à la fin du
// délai sans rien annuler : la pile d'annulation d'une création de site ne tournait jamais.
func TestShutdownCancelsThenWaitsForUndo(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	ln, err := Listen(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tasks := lifecycle.New()
	var requestUndone, taskUndone atomic.Bool
	started := make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done() // opération longue, annulée seulement après le délai
		time.Sleep(200 * time.Millisecond)
		requestUndone.Store(true)
	})
	tasks.Go(func(ctx context.Context) {
		<-ctx.Done()
		time.Sleep(100 * time.Millisecond)
		taskUndone.Store(true)
	})
	st := settings(nil)
	st.ShutdownTimeout, st.UndoTimeout, st.Tasks = 200*time.Millisecond, 3*time.Second, tasks
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, ln, handler, st, quiet()) }()
	go http.Get("http://" + ln.Addr().String() + "/")
	<-started
	stop := time.Now()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !requestUndone.Load() || !taskUndone.Load() {
		t.Fatalf("Serve rendu avant les retours arrière : requête %v, tâche %v", requestUndone.Load(), taskUndone.Load())
	}
	if d := time.Since(stop); d < 400*time.Millisecond {
		t.Errorf("annulation avant la fin du délai d'arrêt (%v)", d)
	}
}

// Avec un suivi, une requête qui finit dans le délai n'est pas annulée.
func TestShutdownWithTasksKeepsShortRequests(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	ln, err := Listen(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-r.Context().Done():
			w.Write([]byte("annulée"))
		case <-time.After(200 * time.Millisecond):
			w.Write([]byte("fini"))
		}
	})
	st := settings(nil)
	st.Tasks, st.UndoTimeout = lifecycle.New(), time.Second
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, ln, handler, st, quiet()) }()
	got := make(chan string, 1)
	go func() {
		resp, err := http.Get("http://" + ln.Addr().String() + "/")
		if err != nil {
			got <- "erreur : " + err.Error()
			return
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		got <- string(b)
	}()
	<-started
	cancel()
	if r := <-got; r != "fini" {
		t.Fatalf("requête courte : %s", r)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// Une requête qui ignore l'annulation ne bloque pas l'arrêt au-delà de UndoTimeout ; Serve
// rend une erreur (état possiblement partiel).
func TestShutdownGivesUpAfterUndoTimeout(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	ln, err := Listen(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	block := make(chan struct{})
	defer close(block)
	started := make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-block
	})
	st := settings(nil)
	st.ShutdownTimeout, st.UndoTimeout, st.Tasks = 100*time.Millisecond, 200*time.Millisecond, lifecycle.New()
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, ln, handler, st, quiet()) }()
	go http.Get("http://" + ln.Addr().String() + "/")
	<-started
	start := time.Now()
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Error("arrêt sans erreur alors qu'une requête tourne encore")
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("arrêt en %v", d)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("arrêt bloqué par une requête qui ignore l'annulation")
	}
}
