package apikey

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/store"
)

func newStore(t *testing.T) *Store {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "api.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, db); err != nil { // idempotent
		t.Fatal(err)
	}
	return &Store{DB: db}
}

func TestCreateAuthenticateRevoke(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	token, k, err := s.Create(ctx, "saas-front", []string{"sites:read", "sites:write", "sites:read"}, testAllowedIPs)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(token, "lpk_"+k.ID+"_") || len(token) != 4+12+1+43 {
		t.Fatalf("jeton %q", token)
	}
	if strings.Join(k.Scopes, " ") != "sites:read sites:write" {
		t.Fatalf("portées %v", k.Scopes)
	}
	// Le secret n'est pas stocké en clair.
	var hash string
	s.DB.QueryRow(`SELECT secret_hash FROM api_key WHERE id = ?`, k.ID).Scan(&hash)
	if strings.Contains(token, hash) || strings.Contains(hash, token[len(token)-43:]) {
		t.Fatal("secret stocké en clair")
	}
	got, err := s.Authenticate(ctx, token)
	if err != nil || got.Name != "saas-front" || !got.Allows("sites:write") || got.Allows("users:write") {
		t.Fatalf("%+v %v", got, err)
	}
	// Dernier caractère toujours modifié (« A » remplacé par « B ») : sinon, une fois sur 64,
	// le jeton « altéré » serait identique au vrai.
	altered := token[:len(token)-1] + "A"
	if token[len(token)-1] == 'A' {
		altered = token[:len(token)-1] + "B"
	}
	for _, bad := range []string{"", "Bearer " + token, token + "x", altered, "lpk_000000000000_" + token[len(token)-43:]} {
		if _, err := s.Authenticate(ctx, bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q accepté (%v)", bad, err)
		}
	}
	if err := s.Revoke(ctx, "saas-front"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(ctx, token); !errors.Is(err, ErrInvalid) {
		t.Error("clé révoquée acceptée")
	}
	if err := s.Revoke(ctx, "saas-front"); !errors.Is(err, ErrNotFound) {
		t.Error("double révocation")
	}
	// G-428 : révoquée = effacée ; la liste ne la montre plus et son nom redevient libre.
	if keys, _ := s.List(ctx); len(keys) != 0 {
		t.Fatalf("clé révoquée encore listée : %+v", keys[0])
	}
	token2, _, err := s.Create(ctx, "saas-front", []string{"sites:read"}, testAllowedIPs)
	if err != nil {
		t.Fatalf("nom d'une clé révoquée non réutilisable : %v", err)
	}
	if _, err := s.Authenticate(ctx, token); !errors.Is(err, ErrInvalid) {
		t.Error("ancien jeton accepté par la nouvelle clé du même nom")
	}
	if _, err := s.Authenticate(ctx, token2); err != nil {
		t.Errorf("nouvelle clé : %v", err)
	}
}

func TestValidation(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	for _, c := range []struct {
		name   string
		scopes []string
	}{{"Majuscule", []string{"admin"}}, {"", []string{"admin"}}, {"ok", nil}, {"ok", []string{"sites:delete"}}, {"a b", []string{"admin"}}} {
		if _, _, err := s.Create(ctx, c.name, c.scopes, testAllowedIPs); err == nil {
			t.Errorf("%q %v accepté", c.name, c.scopes)
		}
	}
	if _, _, err := s.Create(ctx, "dup", []string{"admin"}, testAllowedIPs); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Create(ctx, "dup", []string{"admin"}, testAllowedIPs); err == nil || !strings.Contains(err.Error(), "existe déjà") {
		t.Error("doublon accepté")
	}
	admin := &Key{Scopes: []string{ScopeAdmin}}
	for _, sc := range Scopes {
		if !admin.Allows(sc) {
			t.Errorf("admin sans %s", sc)
		}
	}
}

// testAllowedIPs : adresses des clients des essais (boucle locale, réseaux de
// documentation dont 192.0.2.1 de httptest, proxy 10.0.0.0/8) ; une adresse autorisée
// est obligatoire par clé.
var testAllowedIPs = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("192.0.2.0/24")}

// TestAllowedIPsMandatory : au moins une adresse ou un réseau par clé ; plusieurs permis ;
// normalisés et sans doublon ; « toutes les adresses » refusé ; une clé sans adresse (base
// antérieure) est refusée partout.
func TestAllowedIPsMandatory(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	ips, err := ParseAllowedIPs("203.0.113.10, 10.1.2.3/8\n2001:db8::/32 203.0.113.10 ::ffff:198.51.100.7")
	if err != nil || FormatAllowedIPs(ips) != "203.0.113.10, 10.0.0.0/8, 2001:db8::/32, 198.51.100.7" {
		t.Fatalf("%q %v", FormatAllowedIPs(ips), err)
	}
	// AX-34 : réseaux trop larges (pas seulement /0) et réseaux IPv4 écrits en IPv6 invalides.
	for _, bad := range []string{"0.0.0.0/0", "::/0", "pas-une-ip", "10.0.0.1/33", "0.0.0.0/1", "128.0.0.0/1", "10.0.0.0/7", "2000::/3", "::ffff:0.0.0.0/96", "::ffff:1.2.3.4/90"} {
		if _, err := ParseAllowedIPs(bad); err == nil {
			t.Errorf("%q accepté", bad)
		}
	}
	if ips, err := ParseAllowedIPs("::ffff:198.51.100.0/120 ::ffff:1.2.3.4/128 2001:db8::/16"); err != nil || FormatAllowedIPs(ips) != "198.51.100.0/24, 1.2.3.4, 2001::/16" {
		t.Fatalf("réseaux IPv4 en IPv6 : %q %v", FormatAllowedIPs(ips), err)
	}
	if _, err := ParseAllowedIPs(strings.Repeat("10.0.0.1 ", 1) + func() string {
		var b strings.Builder
		for i := 0; i <= MaxAllowedIPs; i++ {
			fmt.Fprintf(&b, "10.0.%d.0/24 ", i)
		}
		return b.String()
	}()); err == nil {
		t.Error("plus de MaxAllowedIPs adresses acceptées")
	}
	if _, _, err := s.Create(ctx, "sans-ip", []string{ScopeSitesRead}, nil); !errors.Is(err, ErrNoAllowedIP) {
		t.Fatalf("clé sans adresse : %v", err)
	}
	token, _, err := s.Create(ctx, "front", []string{ScopeSitesRead}, ips)
	if err != nil {
		t.Fatal(err)
	}
	k, err := s.Authenticate(ctx, token)
	if err != nil || !k.AllowsIP("10.9.9.9") || !k.AllowsIP("198.51.100.7") || !k.AllowsIP("::ffff:203.0.113.10") || k.AllowsIP("192.0.2.1") {
		t.Fatalf("adresses relues : %+v %v", k, err)
	}
	if err := s.SetAllowedIPs(ctx, "front", nil); !errors.Is(err, ErrNoAllowedIP) {
		t.Fatalf("liste vidée : %v", err)
	}
	one, _ := ParseAllowedIPs("192.0.2.1")
	if err := s.SetAllowedIPs(ctx, "front", one); err != nil {
		t.Fatal(err)
	}
	if k, _ := s.Authenticate(ctx, token); !k.AllowsIP("192.0.2.1") || k.AllowsIP("10.9.9.9") {
		t.Fatal("adresses non remplacées")
	}
	// Clé d'une base antérieure, sans adresse : refusée partout.
	s.DB.Exec(`UPDATE api_key SET allowed_ips = NULL WHERE name = 'front'`)
	if k, _ := s.Authenticate(ctx, token); k.AllowsIP("192.0.2.1") {
		t.Fatal("clé sans adresse acceptée")
	}
}

// TestMigrateAddsAllowedIPs : une base de l'API antérieure reçoit la colonne allowed_ips.
func TestMigrateAddsAllowedIPs(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "old.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.Exec(`CREATE TABLE api_key (id TEXT PRIMARY KEY NOT NULL, name TEXT NOT NULL UNIQUE, secret_hash TEXT NOT NULL, scopes TEXT NOT NULL, created_at DATETIME NOT NULL, last_used_at DATETIME DEFAULT NULL, revoked_at DATETIME DEFAULT NULL)`)
	if err := Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, db); err != nil { // idempotent
		t.Fatal(err)
	}
	for _, col := range []string{"allowed_ips", "secret_tail"} {
		var n int
		db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('api_key') WHERE name = ?`, col).Scan(&n)
		if n != 1 {
			t.Fatalf("colonne %s absente", col)
		}
	}
	// Clé antérieure : liste lisible, fin du jeton inconnue.
	db.Exec(`INSERT INTO api_key (id, name, secret_hash, scopes, created_at) VALUES ('a1b2c3d4e5f6', 'old', 'x', 'admin', '2026-01-01 00:00:00')`)
	keys, err := (&Store{DB: db}).List(ctx)
	if err != nil || len(keys) != 1 || keys[0].Tail != "" || keys[0].Masked() != "lpk_a1b2c3d4e5f6_…" {
		t.Fatalf("%v %+v", err, keys)
	}
}

// Fin du jeton gardée à la création (3 caractères, jamais davantage) et montrée par Masked.
func TestKeyTail(t *testing.T) {
	s := newStore(t)
	token, k, err := s.Create(context.Background(), "front", []string{ScopeSitesRead}, testAllowedIPs)
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := s.List(context.Background())
	if len(keys) != 1 || keys[0].Tail != token[len(token)-3:] || keys[0].Masked() != "lpk_"+k.ID+"_…"+token[len(token)-3:] {
		t.Fatalf("%q %+v", token, keys[0])
	}
	var stored string
	s.DB.QueryRow(`SELECT secret_tail FROM api_key`).Scan(&stored)
	if len([]rune(stored)) != 3 {
		t.Fatalf("fin du jeton enregistrée : %q", stored)
	}
}

// Fin de validité et renouvellement (audit de l'API, API-2) : une clé expirée est refusée par
// ErrExpired (jeton juste) ou ErrInvalid (jeton faux) ; Renew donne un nouveau jeton pour la
// même clé, l'ancien cesse de fonctionner ; une clé révoquée ne se renouvelle pas.
func TestExpiryAndRenew(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	now := time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return now }
	past, soon := now.Add(-time.Hour), now.Add(24*time.Hour)
	if _, _, err := s.CreateExpiring(ctx, "passee", "", []string{"sites:read"}, testAllowedIPs, &past); !errors.Is(err, ErrExpiryPast) {
		t.Fatalf("fin passée acceptée : %v", err)
	}
	token, k, err := s.CreateExpiring(ctx, "front", "", []string{"sites:read"}, testAllowedIPs, &soon)
	if err != nil || k.ExpiresAt == nil || !k.ExpiresAt.Equal(soon) {
		t.Fatalf("%+v %v", k, err)
	}
	if got, err := s.Authenticate(ctx, token); err != nil || got.ExpiresAt == nil || !got.ExpiresAt.Equal(soon) {
		t.Fatalf("avant la fin : %+v %v", got, err)
	}
	// À l'instant de la fin, et après : expirée pour le bon jeton, invalide pour un faux.
	now = soon
	if _, err := s.Authenticate(ctx, token); !errors.Is(err, ErrExpired) {
		t.Fatalf("à la fin : %v", err)
	}
	wrong := token[:len(token)-1] + "A"
	if wrong == token {
		wrong = token[:len(token)-1] + "B"
	}
	if _, err := s.Authenticate(ctx, wrong); !errors.Is(err, ErrInvalid) {
		t.Fatalf("jeton faux d'une clé expirée : %v", err)
	}
	// Renouvellement : même nom, mêmes portées, même identifiant ; nouveau secret et nouvelle fin.
	later := now.Add(48 * time.Hour)
	token2, k2, err := s.Renew(ctx, "front", &later)
	if err != nil || token2 == token || k2.ID != k.ID || strings.Join(k2.Scopes, " ") != "sites:read" || !k2.ExpiresAt.Equal(later) || k2.Tail != token2[len(token2)-3:] {
		t.Fatalf("%+v %v", k2, err)
	}
	if _, err := s.Authenticate(ctx, token); !errors.Is(err, ErrInvalid) {
		t.Fatalf("ancien jeton encore accepté : %v", err)
	}
	if _, err := s.Authenticate(ctx, token2); err != nil {
		t.Fatalf("nouveau jeton : %v", err)
	}
	// Sans fin de validité : la clé n'expire plus.
	token3, k3, err := s.Renew(ctx, "front", nil)
	now = now.AddDate(10, 0, 0)
	if err != nil || k3.ExpiresAt != nil {
		t.Fatalf("%+v %v", k3, err)
	}
	if _, err := s.Authenticate(ctx, token3); err != nil {
		t.Fatalf("clé sans fin : %v", err)
	}
	// Clé révoquée ou inconnue : pas de renouvellement.
	if err := s.Revoke(ctx, "front"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"front", "inconnue"} {
		if _, _, err := s.Renew(ctx, name, nil); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s : %v", name, err)
		}
	}
	// Une clé créée sans fin n'expire pas (comportement d'avant).
	tokenOld, kOld, _ := s.Create(ctx, "ancienne", []string{"sites:read"}, testAllowedIPs)
	if _, err := s.Authenticate(ctx, tokenOld); err != nil || kOld.ExpiresAt != nil {
		t.Fatalf("%+v %v", kOld, err)
	}
}

// G-277 (constats API N-05 à N-12 du lot 6) : clé limitée au serveur lui-même.
func TestLoopbackOnly(t *testing.T) {
	for raw, want := range map[string]bool{
		"127.0.0.1": true, "127.0.0.1, ::1": true, "127.0.0.0/8": true, "::ffff:127.0.0.1": true,
		"127.0.0.1, 203.0.113.4": false, "128.0.0.0/8": false, "::1, 2001:db8::1": false, "10.0.0.1": false,
	} {
		ps, err := ParseAllowedIPs(raw)
		if err != nil {
			t.Fatalf("%q : %v", raw, err)
		}
		if got := LoopbackOnly(ps); got != want {
			t.Errorf("%q : %v, attendu %v", raw, got, want)
		}
	}
	if LoopbackOnly(nil) {
		t.Error("liste vide")
	}
}

// G-428 : un compte supprimé perd ses clés, effacées ; celles des autres comptes restent.
func TestRevokeUserDeletes(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	for i, name := range []string{"bob-1", "bob-2", "zoe-1"} {
		_, k, err := s.Create(ctx, name, []string{"sites:read"}, testAllowedIPs)
		if err != nil {
			t.Fatal(err)
		}
		owner := int64(7)
		if i == 2 {
			owner = 8
		}
		if err := s.BindUser(ctx, k.ID, owner, name[:3]); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := s.RevokeUser(ctx, 7); err != nil || n != 2 {
		t.Fatalf("RevokeUser : %d %v", n, err)
	}
	keys, _ := s.List(ctx)
	if len(keys) != 1 || keys[0].Name != "zoe-1" {
		t.Fatalf("clés restantes : %+v", keys)
	}
	if _, _, err := s.Create(ctx, "bob-1", []string{"sites:read"}, testAllowedIPs); err != nil {
		t.Fatalf("nom libéré : %v", err)
	}
}
