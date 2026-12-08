package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func envOf(m map[string]string) Env {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func writeFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDefaultIsValidHTTPS(t *testing.T) {
	cfg := Default()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("défaut invalide : %v", err)
	}
	if !cfg.Server.TLSEnabled() || cfg.Server.Listen != ":8443" {
		t.Fatalf("le défaut doit être HTTPS natif sur :8443, reçu %+v", cfg.Server)
	}
}

func TestMissingDefaultFileUsesDefaults(t *testing.T) {
	// Fichier par défaut absent : valeurs par défaut (DefaultPath n'existe pas en test).
	if _, err := os.Stat(DefaultPath); err == nil {
		t.Skip("fichier de configuration réel présent sur cette machine")
	}
	cfg, err := Load("", envOf(nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Database.Path != "/opt/w3panel/htdocs/app/data/db.sq3" {
		t.Fatalf("chemin de base par défaut inattendu : %s", cfg.Database.Path)
	}
}

func TestExplicitMissingFileIsError(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "absent.toml"), envOf(nil))
	if err == nil {
		t.Fatal("un fichier demandé explicitement doit exister")
	}
	_, err = Load("", envOf(map[string]string{"W3PANEL_CONFIG": "/nonexistent/x.toml"}))
	if err == nil {
		t.Fatal("W3PANEL_CONFIG vers un fichier absent doit échouer")
	}
}

func TestUnknownKeyRejected(t *testing.T) {
	p := writeFile(t, "[server]\nlisten = \":8443\"\nlsten = \":1\"\n")
	_, err := Load(p, envOf(nil))
	if err == nil || !strings.Contains(err.Error(), "server.lsten") {
		t.Fatalf("clé inconnue non signalée : %v", err)
	}
}

func TestFileThenEnvPriority(t *testing.T) {
	p := writeFile(t, `
[server]
listen = "127.0.0.1:9443"
[server.tls]
cert_file = "/srv/a.crt"
key_file = "/srv/a.key"
[log]
level = "debug"
`)
	cfg, err := Load(p, envOf(map[string]string{"W3PANEL_LISTEN": "[::1]:7443", "W3PANEL_LOG_FORMAT": "json"}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Listen != "[::1]:7443" || cfg.Server.TLS.CertFile != "/srv/a.crt" || cfg.Log.Level != "debug" || cfg.Log.Format != "json" {
		t.Fatalf("priorités incorrectes : %+v", cfg)
	}
}

func TestValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		mut  func(*Config)
		want string
	}{
		{"https sans certificat", func(c *Config) { c.Server.TLS.CertFile = "" }, "obligatoires"},
		{"certificat relatif", func(c *Config) { c.Server.TLS.KeyFile = "panel.key" }, "chemin absolu"},
		{"port invalide", func(c *Config) { c.Server.Listen = ":99999" }, "port invalide"},
		{"adresse sans port", func(c *Config) { c.Server.Listen = "8443" }, "hôte:port"},
		{"dev hors boucle locale", func(c *Config) { c.Server.PlainHTTP = "dev"; c.Server.Listen = ":8080" }, "boucle locale"},
		{"proxy sans proxys", func(c *Config) { c.Server.PlainHTTP = "proxy" }, "trusted_proxies"},
		{"proxys hors mode proxy", func(c *Config) { c.Server.TrustedProxies = []string{"127.0.0.1"} }, "n'a de sens"},
		{"proxy invalide", func(c *Config) { c.Server.PlainHTTP = "proxy"; c.Server.TrustedProxies = []string{"x"} }, "ni une adresse"},
		{"mode inconnu", func(c *Config) { c.Server.PlainHTTP = "yes" }, "valeurs admises"},
		{"niveau inconnu", func(c *Config) { c.Log.Level = "trace" }, "log.level"},
		{"base relative", func(c *Config) { c.Database.Path = "db.sq3" }, "database.path"},
		{"délai nul", func(c *Config) { c.Server.RequestTimeoutS = 0 }, "request_timeout_secs"},
		{"contrôle de version en clair", func(c *Config) { c.App.VersionCheckURL = "http://example.com/v" }, "app.version_check_url"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			tc.mut(&cfg)
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("attendu une erreur contenant %q, reçu %v", tc.want, err)
			}
		})
	}
}

func TestPlainHTTPModesAccepted(t *testing.T) {
	cfg := Default()
	cfg.Server.PlainHTTP = PlainHTTPDev
	cfg.Server.Listen = "127.0.0.1:8080"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("dev sur boucle locale : %v", err)
	}
	cfg = Default()
	cfg.Server.PlainHTTP = PlainHTTPProxy
	cfg.Server.Listen = "127.0.0.1:8444"
	cfg.Server.TrustedProxies = []string{"127.0.0.1", "10.0.0.0/8"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("proxy : %v", err)
	}
	if got := len(cfg.Server.TrustedProxyPrefixes()); got != 2 {
		t.Fatalf("réseaux de confiance : %d", got)
	}
}

func TestLoadSecret(t *testing.T) {
	dir := t.TempDir()
	cfg := Default()
	cfg.App.SecretFile = filepath.Join(dir, "app_secret")

	if _, err := cfg.LoadSecret(); err == nil {
		t.Fatal("secret absent : erreur attendue")
	}
	os.WriteFile(cfg.App.SecretFile, []byte("  \n"), 0o640)
	if _, err := cfg.LoadSecret(); err == nil || !strings.Contains(err.Error(), "vide") {
		t.Fatalf("secret vide : %v", err)
	}
	os.WriteFile(cfg.App.SecretFile, []byte("abc123\n"), 0o640)
	got, err := cfg.LoadSecret()
	if err != nil || string(got) != "abc123" {
		t.Fatalf("secret : %q %v", got, err)
	}
	os.Chmod(cfg.App.SecretFile, 0o644)
	if _, err := cfg.LoadSecret(); err == nil || !strings.Contains(err.Error(), "lisible par tous") {
		t.Fatalf("secret lisible par tous accepté : %v", err)
	}
	if strings.Contains(func() string { _, e := cfg.LoadSecret(); return e.Error() }(), "abc123") {
		t.Fatal("le secret apparaît dans un message d'erreur")
	}
}

// API en HTTP clair (mode dev) : boucle locale seulement, contrôlé au démarrage de
// w3panel-api sans invalider la configuration du panneau.
func TestCheckAPIListen(t *testing.T) {
	c := Default()
	if err := c.CheckAPIListen(); err != nil {
		t.Fatal(err)
	}
	c.Server.PlainHTTP = PlainHTTPDev
	if err := c.CheckAPIListen(); err == nil {
		t.Fatal(":8444 accepté en HTTP clair")
	}
	c.API.Listen = "127.0.0.1:8444"
	if err := c.CheckAPIListen(); err != nil {
		t.Fatal(err)
	}
	c.API.Listen = "8444"
	if err := c.CheckAPIListen(); err == nil {
		t.Fatal("adresse invalide acceptée")
	}
}
