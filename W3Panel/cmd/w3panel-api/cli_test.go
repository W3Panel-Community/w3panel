package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"w3panel/internal/app"
	"w3panel/internal/config"
	"w3panel/internal/store"
)

// cliEnv : configuration temporaire (base du panneau migrée, base de l'API neuve) pour lancer
// les sous-commandes comme en ligne de commande.
func cliEnv(t *testing.T) (string, *config.Config) {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.toml")
	content := fmt.Sprintf(`[database]
path = %q
[api]
database_path = %q
[app]
secret_file = %q
[log]
level = "error"
`, filepath.Join(dir, "db.sq3"), filepath.Join(dir, "api.sq3"), filepath.Join(dir, "app_secret"))
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "app_secret"), []byte("def000test\n"), 0o600)
	cfg, err := config.Load(cfgPath, func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	var out, errw bytes.Buffer
	if code := app.DBMigrate(context.Background(), cfg, true, &out, &errw); code != 0 {
		t.Fatalf("migration : %s", errw.String())
	}
	return cfgPath, cfg
}

// cli lance la commande et rend le code de sortie, stdout et stderr.
func cli(t *testing.T, cfgPath string, args ...string) (int, string, string) {
	t.Helper()
	var out, errw bytes.Buffer
	code := run(append([]string{"--config", cfgPath}, args...), &out, &errw)
	return code, out.String(), errw.String()
}

// AX-16 (audit de l'API du 22 nov. 2026) : les sous-commandes de w3panel-api, gestion des
// clés comprise, et le contrôle de --user (AX-3).
func TestCLI(t *testing.T) {
	cfgPath, cfg := cliEnv(t)
	tokenRe := regexp.MustCompile(`^lpk_[0-9a-f]{12}_[A-Za-z0-9_-]{43}\n$`)
	if code, out, _ := cli(t, cfgPath, "version"); code != 0 || strings.TrimSpace(out) == "" {
		t.Fatalf("version : %d %q", code, out)
	}
	code, out, _ := cli(t, cfgPath, "openapi")
	var spec map[string]any
	if code != 0 || json.Unmarshal([]byte(out), &spec) != nil || spec["openapi"] != "3.1.0" {
		t.Fatalf("openapi : %d %.100s", code, out)
	}
	if code, out, _ := cli(t, cfgPath, "jobs", "active"); code != 0 || strings.TrimSpace(out) != "0" {
		t.Fatalf("jobs active : %d %q", code, out)
	}
	// Création : jeton seul sur stdout ; adresse obligatoire ; utilisateur inconnu refusé.
	code, tok, errOut := cli(t, cfgPath, "keys", "create", "--name", "front", "--scopes", "sites:read", "--allowed-ips", "203.0.113.0/24", "--description", "site vitrine")
	if code != 0 || !tokenRe.MatchString(tok) || !strings.Contains(errOut, `clé "front" créée`) {
		t.Fatalf("create : %d %q %q", code, tok, errOut)
	}
	if code, _, errOut := cli(t, cfgPath, "keys", "create", "--name", "sans-ip", "--scopes", "sites:read"); code != 1 || errOut == "" {
		t.Fatalf("sans adresse : %d %q", code, errOut)
	}
	if code, _, errOut := cli(t, cfgPath, "keys", "create", "--name", "fantome", "--scopes", "sites:read", "--allowed-ips", "203.0.113.1", "--user", "inconnu"); code != 1 || !strings.Contains(errOut, "inconnu") {
		t.Fatalf("utilisateur inconnu : %d %q", code, errOut)
	}
	db, err := store.Open(context.Background(), store.Options{Path: cfg.Database.Path})
	if err != nil {
		t.Fatal(err)
	}
	db.Exec(`INSERT INTO user (timezone_id, created_at, updated_at, user_name, first_name, last_name, email, password, role, mfa, mfa_secret, status)
		VALUES (1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'alice', 'A', 'B', 'alice@example.test', 'x', 'ROLE_USER', 0, 'SECRETALICE', 1)`)
	db.Close()
	if code, tok, errOut := cli(t, cfgPath, "keys", "create", "--name", "alice-cle", "--scopes", "sites:read", "--allowed-ips", "203.0.113.1", "--user", "alice"); code != 0 || !tokenRe.MatchString(tok) || !strings.Contains(errOut, "alice") {
		t.Fatalf("utilisateur existant : %d %q", code, errOut)
	}
	// Liste, adresses, renouvellement, révocation.
	if code, out, _ := cli(t, cfgPath, "keys", "list"); code != 0 || !strings.Contains(out, "front") || !strings.Contains(out, "alice-cle") || !strings.Contains(out, "203.0.113.0/24") {
		t.Fatalf("list : %d %s", code, out)
	}
	if code, out, _ := cli(t, cfgPath, "keys", "set-ips", "--name", "front", "--allowed-ips", "198.51.100.7"); code != 0 || !strings.Contains(out, "198.51.100.7") {
		t.Fatalf("set-ips : %d %q", code, out)
	}
	if code, out, _ := cli(t, cfgPath, "keys", "set-ips", "--name", "front", "--allowed-ips", "0.0.0.0/1"); code != 1 || out != "" {
		t.Fatalf("set-ips trop large : %d %q", code, out)
	}
	code, renewed, errOut := cli(t, cfgPath, "keys", "renew", "--name", "front", "--expires-in", "90d")
	if code != 0 || !tokenRe.MatchString(renewed) || renewed == tok || !strings.Contains(errOut, "renouvelée") {
		t.Fatalf("renew : %d %q", code, errOut)
	}
	if code, out, _ := cli(t, cfgPath, "keys", "revoke", "--name", "front"); code != 0 || !strings.Contains(out, "révoquée") {
		t.Fatalf("revoke : %d %q", code, out)
	}
	if code, _, _ := cli(t, cfgPath, "keys", "revoke", "--name", "front"); code != 1 {
		t.Fatalf("seconde révocation : %d", code)
	}
	// G-428 : révoquée = effacée, plus listée.
	if code, out, _ := cli(t, cfgPath, "keys", "list"); code != 0 || regexp.MustCompile(`(?m)^front\b`).MatchString(out) {
		t.Fatalf("état après révocation : %s", out)
	}
	// Commandes inconnues ou incomplètes : 2.
	for _, args := range [][]string{{}, {"inconnue"}, {"jobs"}, {"keys"}, {"keys", "inconnue"}} {
		if code, _, _ := cli(t, cfgPath, args...); code != 2 {
			t.Errorf("%v : %d", args, code)
		}
	}
}
