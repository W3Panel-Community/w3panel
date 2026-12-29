package loginprotection

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/auth"
	"w3panel/internal/store"
)

var ctx = context.Background()

func testDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	return db
}

// Adresses et réseaux acceptés sous forme canonique ; tout le reste refusé, en particulier ce
// qui pourrait sortir d'une ligne de configuration (K2 à K4 écrivent ces adresses dans des
// fichiers de sshd, ProFTPD et nginx).
func TestParseAddress(t *testing.T) {
	good := map[string]string{
		"203.0.113.10":           "203.0.113.10/32",
		" 203.0.113.10 ":         "203.0.113.10/32",
		"203.0.113.77/24":        "203.0.113.0/24",
		"10.0.0.0/8":             "10.0.0.0/8",
		"2001:DB8::1":            "2001:db8::1/128",
		"2001:db8:1::/48":        "2001:db8:1::/48",
		"::ffff:203.0.113.10":    "203.0.113.10/32",
		"::ffff:203.0.113.0/120": "203.0.113.0/24",
	}
	for in, want := range good {
		p, err := ParseAddress(in)
		if err != nil || p.String() != want {
			t.Errorf("%q : %v %v, attendu %s", in, p, err, want)
		}
	}
	wide := []string{"0.0.0.0/0", "10.0.0.0/7", "::/0", "2001:db8::/31"}
	for _, in := range wide {
		if _, err := ParseAddress(in); !errors.Is(err, ErrNetworkWide) {
			t.Errorf("%q : %v, attendu ErrNetworkWide", in, err)
		}
	}
	// Boucle locale et adresse indéterminée (G-401) : tous les sites du serveur les partagent.
	for _, in := range []string{"127.0.0.1", "127.0.0.0/8", "127.5.0.0/16", "::1", "::ffff:127.0.0.1", "0.0.0.0", "0.0.0.0/8", "::", "::/32"} {
		if _, err := ParseAddress(in); !errors.Is(err, ErrLocal) {
			t.Errorf("%q : %v, attendu ErrLocal", in, err)
		}
	}
	if !IsLocal("127.0.0.1") || !IsLocal("::1") || !IsLocal("::ffff:127.0.0.1") || IsLocal("203.0.113.10") || IsLocal("") {
		t.Error("IsLocal")
	}
	bad := []string{"", " ", "example.com", "203.0.113.10 198.51.100.1", "203.0.113.10\n198.51.100.1",
		"203.0.113.10;rm -rf /", "203.0.113.10,198.51.100.1", "203.0.113.256", "203.0.113.10/33",
		"fe80::1%eth0", "2001:db8::/129", "1.2.3.4/24\nMatch all", "<VirtualHost>", "::ffff:1.2.3.4/90", "203.0.113.10/"}
	for _, in := range bad {
		if _, err := ParseAddress(in); !errors.Is(err, ErrAddress) {
			t.Errorf("%q accepté ou mauvaise erreur : %v", in, err)
		}
	}
	if FormatPrefix(netip.MustParsePrefix("203.0.113.10/32")) != "203.0.113.10" || FormatPrefix(netip.MustParsePrefix("2001:db8::/48")) != "2001:db8::/48" {
		t.Error("forme affichée")
	}
}

func TestParseNote(t *testing.T) {
	if n, err := ParseNote("  bureau  "); err != nil || n != "bureau" {
		t.Errorf("note : %q %v", n, err)
	}
	for _, in := range []string{strings.Repeat("é", 101), "a\nb", "a\x00b", "\xff"} {
		if _, err := ParseNote(in); !errors.Is(err, ErrNote) {
			t.Errorf("%q accepté", in)
		}
	}
	if _, err := ParseNote(strings.Repeat("é", 100)); err != nil {
		t.Error("100 caractères refusés")
	}
}

// Réglages du panneau : défauts durcis sans clé (5 échecs en 15 min → 1 h), bornes, valeur
// illisible ou hors bornes remplacée par les défauts (jamais de panneau sans limite).
func TestPanelSettings(t *testing.T) {
	db := testDB(t)
	p, err := LoadPanel(ctx, db)
	if err != nil || p != DefaultPanel || p.Block() != time.Hour || p.Window() != 15*time.Minute {
		t.Fatalf("défauts : %+v %v", p, err)
	}
	for _, bad := range []Panel{{2, 15, 60}, {21, 15, 60}, {5, 0, 60}, {5, 15, 1441}, {5, -1, 60}} {
		if bad.Validate() == nil || SavePanel(ctx, db, bad) == nil {
			t.Errorf("%+v accepté", bad)
		}
	}
	want := Panel{Attempts: 3, WindowMinutes: 1, BlockMinutes: 1440}
	if err := SavePanel(ctx, db, want); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadPanel(ctx, db); err != nil || got != want {
		t.Fatalf("relu : %+v %v", got, err)
	}
	for _, raw := range []string{"{", `{"attempts":1,"windowMinutes":15,"blockMinutes":60}`} {
		db.ExecContext(ctx, `UPDATE config SET value = ? WHERE "key" = ?`, raw, PanelKey)
		if got, err := LoadPanel(ctx, db); err == nil || got != DefaultPanel {
			t.Errorf("%s : %+v %v", raw, got, err)
		}
	}
	l := auth.NewLimiter()
	want.Apply(l)
	if l.BlockDuration() != 24*time.Hour {
		t.Errorf("limiteur : %v", l.BlockDuration())
	}
}

// Exceptions : ajout, doublon, plafond, retrait, enregistrement, entrée illisible ignorée,
// couverture d'une adresse (IPv4 dans IPv6 comprise) et application par Load.
func TestExceptions(t *testing.T) {
	db := testDB(t)
	if l, err := LoadExceptions(ctx, db); err != nil || len(l) != 0 {
		t.Fatalf("vide : %v %v", l, err)
	}
	add := func(s, note string) {
		t.Helper()
		if _, err := UpdateExceptions(ctx, db, func(l []Exception) ([]Exception, error) {
			return AddException(l, Exception{Prefix: mustParse(t, s), Note: note})
		}); err != nil {
			t.Fatalf("%s : %v", s, err)
		}
	}
	add("203.0.113.10", "maison")
	add("2001:db8::/48", "")
	if _, err := UpdateExceptions(ctx, db, func(l []Exception) ([]Exception, error) {
		return AddException(l, Exception{Prefix: mustParse(t, "203.0.113.10/32")})
	}); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("doublon : %v", err)
	}
	list, err := LoadExceptions(ctx, db)
	if err != nil || len(list) != 2 || list[0].Address() != "203.0.113.10" || list[0].Note != "maison" {
		t.Fatalf("relu : %+v %v", list, err)
	}
	for ip, want := range map[string]bool{"203.0.113.10": true, "::ffff:203.0.113.10": true, "203.0.113.11": false,
		"2001:db8::5": true, "2001:db9::5": false, "nimporte": false} {
		if Covers(list, ip) != want {
			t.Errorf("%s : %v", ip, !want)
		}
	}
	l := auth.NewLimiter()
	set := &Set{}
	if err := Load(ctx, db, l, set); err != nil || !set.Contains("2001:db8::1") || set.Contains("198.51.100.1") || l.BlockDuration() != time.Hour {
		t.Fatalf("Load : %v", err)
	}
	var nilSet *Set
	if nilSet.Contains("203.0.113.10") {
		t.Error("ensemble nil")
	}
	// Exception construite sans ParseAddress (page Adresses bloquées) : mêmes refus (ARC2-072).
	for s, want := range map[string]error{"127.0.0.1/32": ErrLocal, "::1/128": ErrLocal, "::/64": ErrLocal, "0.0.0.0/32": ErrLocal, "10.0.0.0/7": ErrNetworkWide} {
		if got, err := AddException(list, Exception{Prefix: netip.MustParsePrefix(s)}); !errors.Is(err, want) || len(got) != 2 {
			t.Errorf("%s : %v, %d exceptions", s, err, len(got))
		}
		if CanExempt(s) {
			t.Errorf("%s : proposée", s)
		}
	}
	if _, err := AddException(list, Exception{}); !errors.Is(err, ErrAddress) || !CanExempt("203.0.113.10") {
		t.Errorf("préfixe vide : %v", err)
	}
	next, ok := RemoveException(list, mustParse(t, "203.0.113.10"))
	if !ok || len(next) != 1 || len(list) != 2 {
		t.Fatalf("retrait : %v %+v", ok, next)
	}
	if _, ok := RemoveException(next, mustParse(t, "203.0.113.10")); ok {
		t.Error("retrait d'une absente")
	}
	full := make([]Exception, 0, MaxExceptions)
	for i := 0; i < MaxExceptions; i++ {
		full = append(full, Exception{Prefix: mustParse(t, fmt.Sprintf("10.%d.%d.1", i/250, i%250))})
	}
	if _, err := AddException(full, Exception{Prefix: mustParse(t, "198.51.100.1")}); !errors.Is(err, ErrTooMany) {
		t.Errorf("plafond : %v", err)
	}
	if err := SaveExceptions(ctx, db, append(full, Exception{Prefix: mustParse(t, "198.51.100.1")})); !errors.Is(err, ErrTooMany) {
		t.Errorf("plafond à l'écriture : %v", err)
	}
	// Entrée modifiée à la main dans la base : ignorée et signalée, le reste gardé.
	db.ExecContext(ctx, `UPDATE config SET value = ? WHERE "key" = ?`, `[{"address":"0.0.0.0/0"},{"address":"198.51.100.1"}]`, ExceptionsKey)
	if got, err := LoadExceptions(ctx, db); err == nil || len(got) != 1 || got[0].Address() != "198.51.100.1" {
		t.Errorf("entrée illisible : %+v %v", got, err)
	}
}

func mustParse(t *testing.T, s string) netip.Prefix {
	t.Helper()
	p, err := ParseAddress(s)
	if err != nil {
		t.Fatalf("%s : %v", s, err)
	}
	return p
}
