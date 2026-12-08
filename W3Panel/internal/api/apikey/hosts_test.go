package apikey

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
)

// fakeResolver : réponses DNS des essais.
type fakeResolver map[string][]string

func (f fakeResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	ips, ok := f[host]
	if !ok {
		return nil, errors.New("introuvable")
	}
	out := make([]net.IPAddr, len(ips))
	for i, s := range ips {
		out[i] = net.IPAddr{IP: net.ParseIP(s)}
	}
	return out, nil
}

// Domaines dans les adresses autorisées (0.6.1) : A et AAAA ajoutés, nom gardé comme origine ;
// nom introuvable, invalide ou relayé par Cloudflare refusé ; adresses à la main gardées à part
// pour la saisie suivante.
func TestResolveAllowed(t *testing.T) {
	ctx := context.Background()
	r := fakeResolver{"api.monserveur.fr": {"203.0.113.10", "2001:db8::10"}, "cdn.example.fr": {"104.16.1.1"}}
	cf := func(a netip.Addr) bool { return netip.MustParsePrefix("104.16.0.0/13").Contains(a) }
	prefixes, hosts, err := ResolveAllowed(ctx, "198.51.100.7, API.monserveur.fr.\n10.0.0.0/8 api.monserveur.fr", r, cf)
	if err != nil {
		t.Fatal(err)
	}
	if got := FormatAllowedIPs(prefixes); got != "198.51.100.7, 10.0.0.0/8, 203.0.113.10, 2001:db8::10" {
		t.Fatalf("adresses : %q", got)
	}
	if len(hosts) != 1 || hosts[0].Name != "api.monserveur.fr" || len(hosts[0].Addrs) != 2 {
		t.Fatalf("noms : %+v", hosts)
	}
	k := &Key{AllowedIPs: prefixes, AllowedHosts: parseHosts(formatHosts(hosts))}
	if got := k.AllowedInput(); got != "198.51.100.7, 10.0.0.0/8, api.monserveur.fr" {
		t.Fatalf("saisie : %q", got)
	}
	for in, want := range map[string]string{"inconnu.example.fr": "aucune adresse", "cdn.example.fr": "Cloudflare", "pas_un_nom": "invalide", "localhost": "invalide"} {
		if _, _, err := ResolveAllowed(ctx, in, r, cf); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s : %v", in, err)
		}
	}
	if _, _, err := ResolveAllowed(ctx, "cdn.example.fr", r, cf); !errors.Is(err, ErrCloudflareHost) {
		t.Errorf("Cloudflare : %v", err)
	}
}

// Les noms et leurs adresses sont enregistrés avec la clé et relus.
func TestSetAllowedKeepsHosts(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	ips, _ := ParseAllowedIPs("198.51.100.7")
	if _, _, err := s.Create(ctx, "front", []string{ScopeSitesRead}, ips); err != nil {
		t.Fatal(err)
	}
	prefixes, hosts, err := ResolveAllowed(ctx, "198.51.100.7 api.monserveur.fr", fakeResolver{"api.monserveur.fr": {"203.0.113.10"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetAllowed(ctx, "front", prefixes, hosts); err != nil {
		t.Fatal(err)
	}
	list, _ := s.List(ctx)
	if len(list) != 1 || FormatAllowedIPs(list[0].AllowedIPs) != "198.51.100.7, 203.0.113.10" || list[0].AllowedInput() != "198.51.100.7, api.monserveur.fr" {
		t.Fatalf("%+v", list[0])
	}
	if err := s.SetAllowed(ctx, "absente", prefixes, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("clé absente : %v", err)
	}
}

// countingResolver : chaque nom désigne 203.0.113.1 ; compte les résolutions.
type countingResolver struct{ n *int }

func (c countingResolver) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	*c.n++
	return []net.IPAddr{{IP: net.ParseIP("203.0.113.1")}}, nil
}

// G-207 (AG-19) : nombre de noms contrôlé avant leur résolution (le neuvième n'est jamais
// résolu) ; adresses résolues spéciales (boucle locale, non routable, lien local, multidiffusion,
// privées) refusées ; adresses saisies à la main rendues à part.
func TestResolveAllowedInputHardening(t *testing.T) {
	ctx := context.Background()
	var n int
	var names []string
	for i := 0; i <= MaxAllowedHosts; i++ {
		names = append(names, fmt.Sprintf("h%d.example.fr", i))
	}
	if _, err := ResolveAllowedInput(ctx, strings.Join(names, " "), countingResolver{&n}, nil); err == nil || n > MaxAllowedHosts {
		t.Fatalf("noms en trop : %v, %d résolutions", err, n)
	}
	for _, ip := range []string{"127.0.0.1", "::1", "0.0.0.0", "169.254.1.1", "fe80::1", "224.0.0.1", "10.1.2.3", "192.168.1.1", "fd00::1"} {
		r := fakeResolver{"x.example.fr": {ip}}
		if _, err := ResolveAllowedInput(ctx, "x.example.fr", r, nil); err == nil {
			t.Errorf("%s accepté par un nom", ip)
		}
	}
	a, err := ResolveAllowedInput(ctx, "10.1.2.3 198.51.100.7 x.example.fr", fakeResolver{"x.example.fr": {"198.51.100.7"}}, nil)
	if err != nil || FormatAllowedIPs(a.Manual) != "10.1.2.3, 198.51.100.7" || FormatAllowedIPs(a.Prefixes) != "10.1.2.3, 198.51.100.7" || len(a.Hosts) != 1 {
		t.Fatalf("saisie : %+v %v", a, err)
	}
}
