package app

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"w3panel/internal/certs"
	"w3panel/internal/cloud"
	"w3panel/internal/remotebackup"
	"w3panel/internal/secret"
	"w3panel/internal/store"
)

// clearSecrets remplit la base comme une version antérieure : un secret en clair par endroit, et
// des clés remplacées puis effacées, dont SQLite garde la trace dans le fichier. Chaque valeur
// en clair contient CLAIR ; rend les valeurs attendues après déchiffrement.
func clearSecrets(t *testing.T, db *store.DB) map[string]string {
	t.Helper()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	key := func(n int) string {
		return fmt.Sprintf("-----BEGIN PRIVATE KEY-----\nCLAIR%d%s\n-----END PRIVATE KEY-----\n", n, strings.Repeat("x", 1600))
	}
	want := map[string]string{}
	for id, mfa := range []int{1, 0} {
		exec(`INSERT INTO user (id, created_at, updated_at, user_name, first_name, last_name, email, password, role, mfa, mfa_secret, status) VALUES (?, '2024-01-01 00:00:00', '2024-01-01 00:00:00', ?, 'a', 'b', ?, 'x', 'ROLE_ADMIN', ?, ?, 1)`,
			id+1, fmt.Sprint("u", id), fmt.Sprint(id, "@a.test"), mfa, []string{"CLAIRTOTP", "JAMAISUTILISE"}[id])
	}
	want["SELECT mfa_secret FROM user WHERE id = 1"] = "CLAIRTOTP"
	exec(`INSERT INTO site (id, created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES (1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'static', 'a.test', '', 'siteaa', 0, 'x', 0, 0)`)
	for i := 1; i <= 12; i++ {
		exec(`INSERT INTO certificate (id, site_id, uid, created_at, updated_at, expires_at, default_certificate, type, private_key, certificate) VALUES (?, 1, ?, '2024-01-01 00:00:00', '2024-01-01 00:00:00', '2030-01-01 00:00:00', 0, '2', ?, 'CERT')`, i, fmt.Sprint("u", i), key(i))
	}
	exec(`DELETE FROM certificate WHERE id > 4`)
	for i := 1; i <= 4; i++ {
		want[fmt.Sprintf("SELECT private_key FROM certificate WHERE id = %d", i)] = key(i)
	}
	for _, k := range append(append(cloud.SecretKeys(), certs.ConfigAccountKey), remotebackup.SecretKeys()...) {
		exec(`INSERT INTO config ("key", value) VALUES (?, ?) ON CONFLICT("key") DO UPDATE SET value = excluded.value`, k, "CLAIR-"+k)
		want[`SELECT value FROM config WHERE "key" = '`+k+`'`] = "CLAIR-" + k
	}
	exec(`INSERT INTO config ("key", value) VALUES ('aws_access_key', 'AKIAVISIBLE')`)
	return want
}

func encryptFixture(t *testing.T) (fixture, *store.DB, *secret.Cipher, func() (int, string, string)) {
	t.Helper()
	f := newFixture(t)
	db, err := store.Open(context.Background(), store.Options{Path: f.cfg.Database.Path})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	c, _ := secret.New([]byte("def000test"))
	return f, db, c, func() (int, string, string) {
		var out, errw bytes.Buffer
		code := DBEncryptSecrets(context.Background(), f.cfg, &out, &errw)
		return code, out.String(), errw.String()
	}
}

func checkSealed(t *testing.T, db *store.DB, c *secret.Cipher, want map[string]string) {
	t.Helper()
	for q, plain := range want {
		var v string
		if err := db.QueryRow(q).Scan(&v); err != nil {
			t.Fatalf("%s : %v", q, err)
		}
		if got, err := secret.Open(c, v); !secret.Sealed(v) || err != nil || got != plain {
			t.Errorf("%s : %.30q %v", q, v, err)
		}
	}
}

// Base d'une version antérieure : tout est chiffré et relisible, rien ne reste en clair dans le
// fichier, traces des certificats effacés comprises ; le second passage ne change rien.
func TestEncryptSecrets(t *testing.T) {
	f, db, c, run := encryptFixture(t)
	want := clearSecrets(t, db)
	if raw, _ := os.ReadFile(f.cfg.Database.Path); bytes.Count(raw, []byte("CLAIR")) <= len(want) {
		t.Fatal("banc : aucune trace des certificats effacés")
	}
	code, out, errw := run()
	if code != 0 || errw != "" || !strings.Contains(out, fmt.Sprintf("secrets chiffrés : %d/%d\n", len(want), len(want))) {
		t.Fatalf("%d %s %s", code, out, errw)
	}
	checkSealed(t, db, c, want)
	raw, _ := os.ReadFile(f.cfg.Database.Path)
	if n := bytes.Count(raw, []byte("CLAIR")); n != 0 {
		t.Fatalf("%d valeur(s) en clair dans le fichier", n)
	}
	var visible, unused string
	db.QueryRow(`SELECT value FROM config WHERE "key" = 'aws_access_key'`).Scan(&visible)
	db.QueryRow(`SELECT mfa_secret FROM user WHERE id = 2`).Scan(&unused)
	if visible != "AKIAVISIBLE" || unused != "JAMAISUTILISE" {
		t.Fatalf("valeurs non secrètes touchées : %q %q", visible, unused)
	}
	if code, out, _ := run(); code != 0 || out != "secrets de la base déjà chiffrés\n" {
		t.Fatalf("second passage : %d %s", code, out)
	}
	if again, _ := os.ReadFile(f.cfg.Database.Path); !bytes.Equal(raw, again) {
		t.Fatal("second passage : base modifiée")
	}
	// Ancienne copie de la base remise : convertie et nettoyée de nouveau.
	db.Exec(`UPDATE certificate SET private_key = ? WHERE id = 1`, "CLAIR-remise")
	if code, out, _ := run(); code != 0 || !strings.Contains(out, "fichier de la base nettoyé") {
		t.Fatalf("base remise : %d %s", code, out)
	}
	if raw, _ := os.ReadFile(f.cfg.Database.Path); bytes.Contains(raw, []byte("CLAIR")) {
		t.Fatal("valeur remise encore dans le fichier")
	}
}

// Conversion coupée au milieu : ce qui est fait est gardé, le reste est lisible, le passage
// suivant reprend et nettoie.
func TestEncryptSecretsResumes(t *testing.T) {
	f, db, c, run := encryptFixture(t)
	want := clearSecrets(t, db)
	if _, err := db.Exec(`CREATE TRIGGER coupure BEFORE UPDATE ON certificate WHEN OLD.id = 3 BEGIN SELECT RAISE(ABORT, 'coupure'); END`); err != nil {
		t.Fatal(err)
	}
	code, _, errw := run()
	if code != 1 || !strings.Contains(errw, "coupure") || strings.Contains(errw, "CLAIR") {
		t.Fatalf("%d %q", code, errw)
	}
	var second, third string
	db.QueryRow(`SELECT private_key FROM certificate WHERE id = 2`).Scan(&second)
	db.QueryRow(`SELECT private_key FROM certificate WHERE id = 3`).Scan(&third)
	if !secret.Sealed(second) || !strings.Contains(third, "CLAIR3") {
		t.Fatalf("après la coupure : %.20q %.20q", second, third)
	}
	db.Exec(`DROP TRIGGER coupure`)
	if code, _, errw := run(); code != 0 {
		t.Fatal(errw)
	}
	checkSealed(t, db, c, want)
	var again string
	if db.QueryRow(`SELECT private_key FROM certificate WHERE id = 2`).Scan(&again); again != second {
		t.Error("valeur déjà chiffrée réécrite")
	}
	if raw, _ := os.ReadFile(f.cfg.Database.Path); bytes.Contains(raw, []byte("CLAIR")) {
		t.Fatal("valeur en clair dans le fichier")
	}
}

// Nettoyage non terminé : les valeurs sont chiffrées, l'échec
// est dit, et le passage suivant nettoie bien qu'il n'y ait plus rien à chiffrer.
func TestEncryptSecretsCleansLater(t *testing.T) {
	_, db, c, run := encryptFixture(t)
	want := clearSecrets(t, db)
	if _, err := db.Exec(`CREATE TRIGGER coupure BEFORE INSERT ON config WHEN NEW."key" = 'secrets_cleaned_at' BEGIN SELECT RAISE(ABORT, 'coupure'); END`); err != nil {
		t.Fatal(err)
	}
	if code, _, errw := run(); code != 1 || !strings.Contains(errw, "coupure") {
		t.Fatalf("%d %q", code, errw)
	}
	checkSealed(t, db, c, want)
	db.Exec(`DROP TRIGGER coupure`)
	if code, out, _ := run(); code != 0 || out != "fichier de la base nettoyé\n" {
		t.Fatalf("%d %q", code, out)
	}
}

// Secret applicatif absent : rien n'est touché.
func TestEncryptSecretsWithoutAppSecret(t *testing.T) {
	f, db, _, run := encryptFixture(t)
	clearSecrets(t, db)
	before, _ := os.ReadFile(f.cfg.Database.Path)
	os.Remove(f.cfg.App.SecretFile)
	if code, _, errw := run(); code != 1 || !strings.Contains(errw, "secret applicatif") {
		t.Fatalf("%d %q", code, errw)
	}
	if after, _ := os.ReadFile(f.cfg.Database.Path); !bytes.Equal(before, after) {
		t.Fatal("base modifiée")
	}
}
