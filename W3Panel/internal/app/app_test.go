package app

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/config"
	"w3panel/internal/store"
	"w3panel/internal/taskstate"
	"w3panel/internal/tlsconf"
)

type fixture struct {
	cfg     *config.Config
	certPEM []byte
}

// newFixture prépare une installation de test complète : secret, base migrée,
// certificat auto-signé. Aucun fichier hors du dossier temporaire.
func newFixture(t *testing.T) fixture {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Server.TLS.CertFile = filepath.Join(dir, "cert.crt")
	cfg.Server.TLS.KeyFile = filepath.Join(dir, "private.key")
	cfg.Database.Path = filepath.Join(dir, "db.sq3")
	cfg.App.SecretFile = filepath.Join(dir, "app_secret")
	cfg.Log.Level = "error"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cfg.Server.Listen = "127.0.0.1:0" // port libre choisi par le système (refusé par Validate en production)
	os.WriteFile(cfg.App.SecretFile, []byte("def000test\n"), 0o640)
	certPEM, keyPEM, err := tlsconf.SelfSigned([]string{"127.0.0.1"}, time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(cfg.Server.TLS.CertFile, certPEM, 0o644)
	os.WriteFile(cfg.Server.TLS.KeyFile, keyPEM, 0o600)
	var out, errw bytes.Buffer
	if code := DBMigrate(context.Background(), &cfg, true, &out, &errw); code != 0 {
		t.Fatalf("migration : %s", errw.String())
	}
	return fixture{cfg: &cfg, certPEM: certPEM}
}

// Démarrage complet sans nginx ni PHP-FPM : HTTPS natif, /healthz, arrêt gracieux.
func TestServeHTTPSStandalone(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	addrc := make(chan net.Addr, 1)
	done := make(chan error, 1)
	go func() { done <- serve(ctx, f.cfg, "test", io.Discard, func(a net.Addr) { addrc <- a }) }()

	var addr net.Addr
	select {
	case addr = <-addrc:
	case err := <-done:
		t.Fatalf("démarrage : %v", err)
	// 30 s : sous -race, avec tous les paquets d'essais en parallèle, 5 s ont été dépassées
	// (CI de nuit du 4 déc. 2026) ; ce délai ne garde que d'un serveur qui ne démarre jamais.
	case <-time.After(30 * time.Second):
		t.Fatal("le serveur ne démarre pas")
	}

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(f.certPEM)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}, Timeout: 5 * time.Second}
	resp, err := client.Get("https://" + addr.String() + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	json.NewDecoder(resp.Body).Decode(&body)
	resp.Body.Close()
	if resp.StatusCode != 200 || body["status"] != "ok" {
		t.Fatalf("santé : %d %v", resp.StatusCode, body)
	}
	if checks, _ := body["checks"].(map[string]any); checks["database"] != "ok" {
		t.Fatalf("contrôle de la base absent : %v", body)
	}

	// HTTP clair refusé sur le port HTTPS.
	plain, err := http.Get("http://" + addr.String() + "/healthz")
	if err == nil {
		if plain.StatusCode == 200 {
			t.Fatal("HTTP clair accepté sur le port HTTPS")
		}
		plain.Body.Close()
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("arrêt : %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("arrêt trop long")
	}
}

// Toute configuration incomplète empêche le démarrage avec un message explicite, avant
// d'ouvrir le port.
func TestServeStartupErrors(t *testing.T) {
	cases := []struct {
		name string
		mut  func(t *testing.T, cfg *config.Config)
		want string
	}{
		{"certificat absent", func(t *testing.T, c *config.Config) { os.Remove(c.Server.TLS.CertFile) }, "certificat"},
		{"clé ne correspondant pas", func(t *testing.T, c *config.Config) {
			_, k, _ := tlsconf.SelfSigned([]string{"x"}, time.Hour, time.Now())
			os.WriteFile(c.Server.TLS.KeyFile, k, 0o600)
		}, "invalide"},
		{"secret absent", func(t *testing.T, c *config.Config) { os.Remove(c.App.SecretFile) }, "secret applicatif"},
		{"base absente", func(t *testing.T, c *config.Config) { os.Remove(c.Database.Path) }, "base de données absente"},
		{"schéma non conforme", func(t *testing.T, c *config.Config) {
			db, _ := store.Open(context.Background(), store.Options{Path: c.Database.Path})
			db.Exec("DROP TABLE api_token")
			db.Close()
		}, "schéma non conforme"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			tc.mut(t, f.cfg)
			listened := false
			err := serve(context.Background(), f.cfg, "test", io.Discard, func(net.Addr) { listened = true })
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("attendu %q, reçu %v", tc.want, err)
			}
			if listened {
				t.Fatal("le port ne doit pas être ouvert quand la configuration est invalide")
			}
		})
	}
}

func TestDBCheckAndMigrateCodes(t *testing.T) {
	f := newFixture(t)
	var out, errw bytes.Buffer
	if code := DBCheck(context.Background(), f.cfg, &out, &errw); code != 0 {
		t.Fatalf("check : %d %s %s", code, out.String(), errw.String())
	}
	if !strings.Contains(out.String(), "schéma conforme") {
		t.Fatal(out.String())
	}
	out.Reset()
	if code := DBMigrate(context.Background(), f.cfg, false, &out, &errw); code != 0 || !strings.Contains(out.String(), "base à jour") {
		t.Fatalf("migration idempotente : %d %s", code, out.String())
	}
	missing := *f.cfg
	missing.Database.Path = filepath.Join(t.TempDir(), "none.sq3")
	errw.Reset()
	if code := DBMigrate(context.Background(), &missing, false, &out, &errw); code != 1 || !strings.Contains(errw.String(), "--create") {
		t.Fatalf("base absente sans --create : %d %s", code, errw.String())
	}
	if _, err := os.Stat(missing.Database.Path); err == nil {
		t.Fatal("base créée sans --create")
	}
}

// G-267 (LP-AUDIT-100, 149) : « w3panel db backup » copie la base du panneau et celle de
// l'API (dans dir/api), et enregistre la réussite ; un dossier impossible à écrire donne une
// notification critique.
func TestDBBackupCopiesAPIAndRecords(t *testing.T) {
	f := newFixture(t)
	f.cfg.API.DatabasePath = filepath.Join(t.TempDir(), "w3panel-api.sq3")
	api, err := OpenAPIStore(context.Background(), f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	api.Close()
	dir := t.TempDir()
	var out, errw bytes.Buffer
	if code := DBBackup(context.Background(), f.cfg, dir, 3, &out, &errw); code != 0 {
		t.Fatalf("copie : %s", errw.String())
	}
	if copies, _ := filepath.Glob(filepath.Join(dir, "api", "*")); len(copies) != 1 {
		t.Fatalf("copie de la base de l'API : %v", copies)
	}
	db, _ := store.Open(context.Background(), store.Options{Path: f.cfg.Database.Path})
	defer db.Close()
	if _, ok, _ := taskstate.Last(context.Background(), db, taskstate.PanelDBBackup); !ok {
		t.Fatal("réussite non enregistrée")
	}
	blocked := filepath.Join(t.TempDir(), "fichier")
	os.WriteFile(blocked, nil, 0o600)
	if code := DBBackup(context.Background(), f.cfg, filepath.Join(blocked, "sous-dossier"), 3, &out, &errw); code != 1 {
		t.Fatal("échec non rendu")
	}
	var subject string
	db.QueryRow(`SELECT subject FROM notification WHERE severity = 3`).Scan(&subject)
	if subject != PanelDBBackupFailedSubject {
		t.Fatalf("échec non notifié : %q", subject)
	}
}

// G-289 (L344) : jeton d'installation gardé tant qu'aucun compte n'existe, retiré par
// « db migrate » dès qu'un compte existe (créé par wpanelctl user:add, par exemple).
func TestDBMigrateRemovesSetupToken(t *testing.T) {
	f := newFixture(t)
	f.cfg.App.SetupTokenFile = filepath.Join(t.TempDir(), "setup_token")
	os.WriteFile(f.cfg.App.SetupTokenFile, []byte("0123456789abcdef0123\n"), 0o600)
	var out, errw bytes.Buffer
	if code := DBMigrate(context.Background(), f.cfg, false, &out, &errw); code != 0 {
		t.Fatal(errw.String())
	}
	if _, err := os.Stat(f.cfg.App.SetupTokenFile); err != nil {
		t.Fatal("jeton retiré alors qu'aucun compte n'existe")
	}
	db, err := store.Open(context.Background(), store.Options{Path: f.cfg.Database.Path, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO user (timezone_id, created_at, updated_at, user_name, first_name, last_name, email, password, role, mfa, mfa_secret, status)
		VALUES (1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'admin', 'A', 'B', 'a@example.test', 'x', 'ROLE_ADMIN', 0, '', 1)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	out.Reset()
	if code := DBMigrate(context.Background(), f.cfg, false, &out, &errw); code != 0 || !strings.Contains(out.String(), "jeton d'installation retiré") {
		t.Fatalf("%d %s %s", code, out.String(), errw.String())
	}
	if _, err := os.Stat(f.cfg.App.SetupTokenFile); !os.IsNotExist(err) {
		t.Fatal("jeton gardé alors qu'un compte existe")
	}
}

// OPS-01 (G-371) : systemd ne doit pas tuer le panneau avant la fin des retours arrière. À
// l'arrêt, les opérations ont server.shutdown_timeout_secs pour finir, puis panelUndoTimeout
// après leur annulation ; TimeoutStopSec de w3panel.service doit couvrir les deux, avec au
// moins 10 s de marge.
func TestPanelStopTimeoutCoversUndo(t *testing.T) {
	b, err := os.ReadFile("../../packaging/systemd/w3panel.service")
	if err != nil {
		t.Fatal(err)
	}
	var stop time.Duration
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "TimeoutStopSec="); ok {
			if stop, err = time.ParseDuration(v + "s"); err != nil {
				t.Fatal(err)
			}
		}
	}
	if need := config.Default().Server.ShutdownTimeout() + panelUndoTimeout + 10*time.Second; stop < need {
		t.Errorf("TimeoutStopSec=%v, il faut au moins %v", stop, need)
	}
}
