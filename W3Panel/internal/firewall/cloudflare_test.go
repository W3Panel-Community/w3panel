package firewall

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// Filtrage « HTTP et HTTPS depuis Cloudflare seulement » (G-107, L237).

var cfRanges = []netip.Prefix{netip.MustParsePrefix("173.245.48.0/20"), netip.MustParsePrefix("103.21.244.0/22"), netip.MustParsePrefix("2400:cb00::/32")}

func tcp(src, port string) string    { return "allow proto tcp from " + src + " to any port " + port }
func delTCP(src, port string) string { return "delete " + tcp(src, port) }

// cfService : règles d'un serveur web ordinaire, UFW actif, plages de Cloudflare connues.
func cfService(t *testing.T) (*Service, *recorder, *[]netip.Prefix) {
	t.Helper()
	s, rec := newService(t)
	rec.active = true
	ranges := append([]netip.Prefix(nil), cfRanges...)
	s.CloudflareRanges = func() []netip.Prefix { return ranges }
	for _, r := range []Rule{{PortRange: "22", Source: "0.0.0.0/0"}, {PortRange: "80", Source: "0.0.0.0/0"}, {PortRange: "443", Source: "0.0.0.0/0"},
		{PortRange: "443", Source: "::/0"}, {PortRange: "8443", Source: "0.0.0.0/0"}, {PortRange: "80", Source: "203.0.113.0/24"}} {
		// En base directement : ajoutées une à une, la première fermerait les autres ports
		// (garde-fou).
		if _, err := s.DB.Exec(`INSERT INTO firewall_rule (created_at, updated_at, port_range, source) VALUES ('2026-11-17 00:00:00', '2026-11-17 00:00:00', ?, ?)`, r.PortRange, r.Source); err != nil {
			t.Fatal(err)
		}
	}
	rec.take()
	return s, rec, &ranges
}

func configValue(t *testing.T, s *Service) string {
	t.Helper()
	var v string
	s.DB.QueryRow(`SELECT value FROM config WHERE "key" = ?`, ConfigCloudflareOnly).Scan(&v)
	return v
}

func TestEffective(t *testing.T) {
	rules := []Rule{{PortRange: "22", Source: "0.0.0.0/0"}, {PortRange: "80", Source: "0.0.0.0/0"}, {PortRange: "443", Source: "::/0"},
		{PortRange: "80", Source: "203.0.113.0/24"}, {PortRange: "80-443", Source: "0.0.0.0/0"}}
	var got []string
	for _, r := range Effective(rules, cfRanges) {
		got = append(got, r.PortRange+" "+r.Source)
	}
	want := []string{"22 0.0.0.0/0", "80 173.245.48.0/20", "80 103.21.244.0/22", "443 2400:cb00::/32", "80 203.0.113.0/24", "80-443 0.0.0.0/0"}
	if !slices.Equal(got, want) {
		t.Fatalf("règles posées : %v", got)
	}
	if !slices.Equal(Effective(rules, nil), rules) {
		t.Error("filtrage coupé : règles modifiées")
	}
}

func TestCloudflareOnlyOnOff(t *testing.T) {
	s, rec, _ := cfService(t)
	ctx := context.Background()
	if err := s.SetCloudflareOnly(ctx, true, netip.MustParseAddr("198.51.100.7")); err != nil {
		t.Fatal(err)
	}
	lines := rec.take()
	for _, want := range []string{tcp("173.245.48.0/20", "80"), tcp("103.21.244.0/22", "80"), tcp("173.245.48.0/20", "443"), tcp("103.21.244.0/22", "443"),
		tcp("2400:cb00::/32", "443"), delTCP("0.0.0.0/0", "80"), delTCP("0.0.0.0/0", "443"), delTCP("::/0", "443"),
		"delete allow proto udp from 0.0.0.0/0 to any port 443", "delete allow proto udp from ::/0 to any port 443"} {
		if !slices.Contains(lines, want) {
			t.Errorf("absent : %q", want)
		}
	}
	for _, l := range lines {
		if strings.HasPrefix(l, "delete") && (strings.Contains(l, "port 22") || strings.Contains(l, "port 8443") || strings.Contains(l, "203.0.113.0/24")) {
			t.Errorf("règle hors filtrage retirée : %q", l)
		}
		if strings.Contains(l, "2400:cb00::/32 to any port 80") {
			t.Error("port 80 ouvert en IPv6 sans règle IPv6")
		}
		if strings.HasPrefix(l, "allow proto udp") {
			t.Errorf("UDP 443 rouvert : %q", l)
		}
	}
	// Ajouts avant retraits : à aucun moment le web n'est fermé à Cloudflare.
	firstDelete := slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(l, "delete") })
	if firstDelete < 0 || slices.ContainsFunc(lines[firstDelete:], func(l string) bool { return strings.HasPrefix(l, "allow") }) {
		t.Errorf("ordre : %v", lines)
	}
	if configValue(t, s) != "1" {
		t.Fatal("option non enregistrée")
	}
	// Base inchangée : les règles restent celles de l'administrateur.
	if rules, _ := s.List(ctx); len(rules) != 6 {
		t.Fatalf("%d règles en base", len(rules))
	}

	// Règle HTTP ajoutée pour IPv6 pendant le filtrage : posée sur la plage IPv6 seulement.
	if err := s.Add(ctx, Rule{PortRange: "80", Source: "::/0"}, netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	lines = rec.take()
	if !slices.Contains(lines, tcp("2400:cb00::/32", "80")) || slices.Contains(lines, tcp("::/0", "80")) {
		t.Errorf("ajout pendant le filtrage : %v", lines)
	}
	if slices.ContainsFunc(lines, func(l string) bool { return strings.Contains(l, "proto udp") }) {
		t.Errorf("UDP 443 touché pendant le filtrage : %v", lines)
	}

	// Coupé : règles d'origine et UDP 443 remis, plages retirées.
	if err := s.SetCloudflareOnly(ctx, false, netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	lines = rec.take()
	for _, want := range []string{tcp("0.0.0.0/0", "80"), tcp("0.0.0.0/0", "443"), tcp("::/0", "443"), tcp("::/0", "80"),
		"allow proto udp from 0.0.0.0/0 to any port 443", delTCP("173.245.48.0/20", "80"), delTCP("2400:cb00::/32", "443"), delTCP("2400:cb00::/32", "80")} {
		if !slices.Contains(lines, want) {
			t.Errorf("coupé, absent : %q", want)
		}
	}
	if configValue(t, s) != "0" {
		t.Fatal("option toujours active")
	}
}

// Plages de Cloudflare changées (cloudflare:update:ips) : nouvelles plages posées, anciennes
// retirées ; option coupée : rien.
func TestSyncCloudflare(t *testing.T) {
	s, rec, ranges := cfService(t)
	ctx := context.Background()
	if err := s.SyncCloudflare(ctx, cfRanges); err != nil || len(rec.take()) != 0 {
		t.Fatal("option coupée : UFW touché", err)
	}
	if err := s.SetCloudflareOnly(ctx, true, netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	rec.take()
	previous := append([]netip.Prefix(nil), *ranges...)
	*ranges = []netip.Prefix{netip.MustParsePrefix("173.245.48.0/20"), netip.MustParsePrefix("104.16.0.0/13"), netip.MustParsePrefix("2400:cb00::/32")}
	if err := s.SyncCloudflare(ctx, previous); err != nil {
		t.Fatal(err)
	}
	lines := rec.take()
	if !slices.Contains(lines, tcp("104.16.0.0/13", "443")) || !slices.Contains(lines, delTCP("103.21.244.0/22", "80")) ||
		slices.Contains(lines, delTCP("173.245.48.0/20", "80")) || slices.Contains(lines, tcp("0.0.0.0/0", "80")) {
		t.Errorf("synchronisation : %v", lines)
	}
}

// Refus : plages inconnues (rien n'est lancé), UFW en échec (retour en arrière, option non
// enregistrée), port du panneau sur 443 fermé à l'adresse de l'administrateur (garde-fou).
func TestCloudflareOnlyRefused(t *testing.T) {
	ctx := context.Background()
	s, rec, ranges := cfService(t)
	*ranges = nil
	if err := s.SetCloudflareOnly(ctx, true, netip.Addr{}); !errors.Is(err, ErrCloudflareRangesMissing) || len(rec.take()) != 0 || configValue(t, s) == "1" {
		t.Fatalf("sans plages : %v", err)
	}

	s, rec, _ = cfService(t)
	rec.failOn = "delete allow proto tcp from 0.0.0.0/0 to any port 443"
	if err := s.SetCloudflareOnly(ctx, true, netip.Addr{}); err == nil {
		t.Fatal("erreur attendue")
	}
	lines := rec.take()
	if !slices.Contains(lines, tcp("0.0.0.0/0", "80")) || !slices.Contains(lines, delTCP("173.245.48.0/20", "80")) || configValue(t, s) == "1" {
		t.Errorf("retour arrière : %v", lines)
	}

	s, rec, _ = cfService(t)
	s.PanelPort = 443
	var lock *LockoutError
	if err := s.SetCloudflareOnly(ctx, true, netip.MustParseAddr("198.51.100.7")); !errors.As(err, &lock) || len(rec.take()) != 0 {
		t.Fatalf("garde-fou : %v", err)
	}

	// Option active sans plage connue (fichier perdu) : les modifications sont refusées plutôt
	// que de rouvrir le web à tous sans le dire.
	s, rec, ranges = cfService(t)
	if err := s.SetCloudflareOnly(ctx, true, netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	rec.take()
	*ranges = nil
	if err := s.Add(ctx, Rule{PortRange: "25", Source: "0.0.0.0/0"}, netip.Addr{}); !errors.Is(err, ErrCloudflareRangesMissing) {
		t.Fatalf("plages perdues : %v", err)
	}
	if lines := rec.take(); slices.ContainsFunc(lines, func(l string) bool { return !strings.Contains(l, "--dry-run") }) {
		t.Errorf("UFW modifié : %v", lines)
	}
}

// Aucune règle (UFW désactivé) : l'option est seulement enregistrée.
func TestCloudflareOnlyWithoutRules(t *testing.T) {
	s, rec := newService(t)
	s.CloudflareRanges = func() []netip.Prefix { return cfRanges }
	if err := s.SetCloudflareOnly(context.Background(), true, netip.Addr{}); err != nil || len(rec.take()) != 0 || configValue(t, s) != "1" {
		t.Fatalf("sans règle : %v", err)
	}
}
