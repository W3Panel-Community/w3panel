package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/api/apikey"
)

// w3panel-api démarre seul en HTTPS (même certificat que le panneau), crée sa base,
// authentifie une clé, refuse HTTP clair et s'arrête proprement ; le panneau n'est pas lancé.
func TestServeAPIStandalone(t *testing.T) {
	f := newFixture(t)
	f.cfg.API.DatabasePath = filepath.Join(t.TempDir(), "api.sq3")
	f.cfg.API.Listen = "127.0.0.1:0"
	ctx := context.Background()
	apiDB, err := OpenAPIStore(ctx, f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := (&apikey.Store{DB: apiDB}).Create(ctx, "test", []string{apikey.ScopeHostRead}, testAllowedIPs)
	apiDB.Close()
	if err != nil {
		t.Fatal(err)
	}

	runCtx, cancel := context.WithCancel(ctx)
	addrc := make(chan net.Addr, 1)
	done := make(chan error, 1)
	go func() { done <- serveAPI(runCtx, f.cfg, "0.1.0", io.Discard, func(a net.Addr) { addrc <- a }) }()
	var addr net.Addr
	select {
	case addr = <-addrc:
	case err := <-done:
		t.Fatalf("démarrage : %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("l'API ne démarre pas")
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(f.certPEM)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}, Timeout: 5 * time.Second}
	req, _ := http.NewRequest("GET", "https://"+addr.String()+"/api/v1/host/info", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var env struct {
		Data struct {
			Version string `json:"w3panelVersion"`
		}
		Meta  *struct{}
		Error *struct{}
	}
	json.NewDecoder(resp.Body).Decode(&env)
	resp.Body.Close()
	if resp.StatusCode != 200 || env.Meta == nil || env.Error != nil || env.Data.Version != "0.1.0" || resp.Header.Get("Strict-Transport-Security") == "" {
		t.Fatalf("%d %+v", resp.StatusCode, env)
	}
	if plain, err := http.Get("http://" + addr.String() + "/api/v1/host/info"); err == nil {
		if plain.StatusCode == 200 {
			t.Fatal("HTTP clair accepté")
		}
		plain.Body.Close()
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("arrêt : %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("arrêt trop long")
	}
}

// Base du panneau absente ou non migrée : l'API refuse de démarrer, message explicite.
func TestServeAPIRequiresPanelDatabase(t *testing.T) {
	f := newFixture(t)
	f.cfg.API.DatabasePath = filepath.Join(t.TempDir(), "api.sq3")
	f.cfg.API.Listen = "127.0.0.1:0"
	f.cfg.Database.Path = filepath.Join(t.TempDir(), "absente.sq3")
	err := serveAPI(context.Background(), f.cfg, "0.1.0", io.Discard, nil)
	if err == nil || !strings.Contains(err.Error(), "base de données absente") {
		t.Fatalf("%v", err)
	}
}

// AX-27 (audit du 22 nov. 2026) : un second « serve » lancé alors que le port est pris échoue
// sans marquer INTERRUPTED les tâches de l'instance qui tourne.
func TestSecondServeLeavesJobsAlone(t *testing.T) {
	f := newFixture(t)
	f.cfg.API.DatabasePath = filepath.Join(t.TempDir(), "api.sq3")
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	f.cfg.API.Listen = busy.Addr().String()
	ctx := context.Background()
	apiDB, err := OpenAPIStore(ctx, f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	apiDB.Exec(`INSERT INTO api_job (id, kind, target, status, key_id, key_name, created_at) VALUES ('j1', 'site.delete', 'a', 'running', 'k', 'k', '2026-11-22 00:00:00')`)
	apiDB.Close()
	if err := serveAPI(ctx, f.cfg, "0.1.0", io.Discard, nil); err == nil {
		t.Fatal("second serve démarré sur un port pris")
	}
	apiDB, _ = OpenAPIStore(ctx, f.cfg)
	defer apiDB.Close()
	var status string
	apiDB.QueryRow(`SELECT status FROM api_job WHERE id = 'j1'`).Scan(&status)
	if status != "running" {
		t.Fatalf("tâche de l'instance en cours marquée %q", status)
	}
}

// testAllowedIPs : adresses des clients des essais (boucle locale, réseaux de
// documentation dont 192.0.2.1 de httptest, proxy 10.0.0.0/8) ; une adresse autorisée
// est obligatoire par clé.
var testAllowedIPs = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("192.0.2.0/24")}
