package apikey

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Domaines dans les adresses autorisées d'une clé (0.6.1, demande de l'utilisateur du 22 nov.
// 2026) : un nom (« api.monserveur.fr ») est résolu à l'enregistrement, en IPv4 (A) et en IPv6
// (AAAA) ; les adresses trouvées sont enregistrées avec la clé, et le nom est gardé comme
// origine pour pouvoir le résoudre de nouveau. La sécurité ne dépend du DNS qu'au moment de
// l'enregistrement. Un nom qui pointe vers Cloudflare (proxy) est refusé : ses adresses sont
// celles de Cloudflare, pas celles du serveur qui appelle l'API.

// Resolver : résolution DNS (net.DefaultResolver en service, un faux dans les essais).
type Resolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// HostEntry : nom saisi et adresses qu'il désignait à l'enregistrement.
type HostEntry struct {
	Name  string
	Addrs []netip.Prefix
}

// MaxAllowedHosts : noms au plus par clé.
const MaxAllowedHosts = 8

// resolveTimeout : délai d'une résolution.
const resolveTimeout = 5 * time.Second

// hostRe : nom de domaine (au moins un point, étiquettes de lettres, chiffres et tirets).
var hostRe = regexp.MustCompile(`^(?i:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?i:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))+$`)

// ErrCloudflareHost : le nom pointe vers Cloudflare.
var ErrCloudflareHost = errors.New("pointe vers Cloudflare")

// ResolveAllowed lit la saisie des adresses autorisées : adresses, réseaux CIDR et noms de
// domaine, séparés par des virgules, espaces ou fins de ligne. Les noms sont résolus (A et
// AAAA) ; cloudflare dit si une adresse appartient à Cloudflare (nil : pas de contrôle).
// Rend toutes les adresses (sans doublon, MaxAllowedIPs au plus) et les noms avec leurs
// adresses.
func ResolveAllowed(ctx context.Context, raw string, r Resolver, cloudflare func(netip.Addr) bool) ([]netip.Prefix, []HostEntry, error) {
	a, err := ResolveAllowedInput(ctx, raw, r, cloudflare)
	return a.Prefixes, a.Hosts, err
}

// Allowed : adresses autorisées d'une clé : toutes (Prefixes), noms et leurs adresses (Hosts),
// adresses et réseaux saisis à la main (Manual, gardés tels quels par « Resolve again », G-207).
type Allowed struct {
	Prefixes []netip.Prefix
	Hosts    []HostEntry
	Manual   []netip.Prefix
}

// ResolveAllowedInput : ResolveAllowed, avec les adresses saisies à la main à part (G-207,
// AG-19). Le nombre de noms est contrôlé avant toute résolution ; une adresse résolue de boucle
// locale, non routable, locale au lien, de multidiffusion ou privée est refusée (un nom d'un
// tiers qui désignerait 127.0.0.1 ouvrirait la clé à tout programme du serveur) : une telle
// adresse s'écrit elle-même.
func ResolveAllowedInput(ctx context.Context, raw string, r Resolver, cloudflare func(netip.Addr) bool) (Allowed, error) {
	fields := strings.FieldsFunc(raw, func(c rune) bool { return c == ',' || c == ' ' || c == '\n' || c == '\r' || c == '\t' })
	var plain []string
	var hosts []HostEntry
	for _, f := range fields {
		if _, err := netip.ParseAddr(f); err == nil {
			plain = append(plain, f)
			continue
		}
		if _, err := netip.ParsePrefix(f); err == nil {
			plain = append(plain, f)
			continue
		}
		name := strings.ToLower(strings.TrimSuffix(f, "."))
		if !hostRe.MatchString(name) || len(name) > 253 {
			return Allowed{}, fmt.Errorf("adresse, réseau ou nom de domaine invalide : %q", f)
		}
		if slicesContainsHost(hosts, name) {
			continue
		}
		if len(hosts) >= MaxAllowedHosts {
			return Allowed{}, fmt.Errorf("au plus %d noms de domaine", MaxAllowedHosts)
		}
		if r == nil {
			return Allowed{}, fmt.Errorf("%q : résolution des noms indisponible", f)
		}
		rctx, cancel := context.WithTimeout(ctx, resolveTimeout)
		addrs, err := r.LookupIPAddr(rctx, name)
		cancel()
		if err != nil || len(addrs) == 0 {
			return Allowed{}, fmt.Errorf("%q : aucune adresse trouvée dans le DNS", f)
		}
		var entry HostEntry
		entry.Name = name
		seen := map[netip.Prefix]bool{}
		for _, a := range addrs {
			ip, ok := netip.AddrFromSlice(a.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsPrivate() {
				return Allowed{}, fmt.Errorf("%q désigne %s, adresse locale ou privée : l'écrire elle-même si elle est voulue", f, ip)
			}
			if cloudflare != nil && cloudflare(ip) {
				return Allowed{}, fmt.Errorf("%q %w (proxy) : indiquer l'adresse réelle du serveur, ou un nom non relayé par Cloudflare", f, ErrCloudflareHost)
			}
			p := netip.PrefixFrom(ip, ip.BitLen())
			if !seen[p] {
				seen[p] = true
				entry.Addrs = append(entry.Addrs, p)
			}
		}
		sort.Slice(entry.Addrs, func(i, j int) bool { return entry.Addrs[i].Addr().Less(entry.Addrs[j].Addr()) })
		hosts = append(hosts, entry)
	}
	prefixes, err := ParseAllowedIPs(strings.Join(plain, " "))
	if err != nil {
		return Allowed{}, err
	}
	manual := append([]netip.Prefix(nil), prefixes...)
	seen := map[netip.Prefix]bool{}
	for _, p := range prefixes {
		seen[p] = true
	}
	for _, h := range hosts {
		for _, p := range h.Addrs {
			if !seen[p] {
				seen[p] = true
				prefixes = append(prefixes, p)
			}
		}
	}
	if len(prefixes) > MaxAllowedIPs {
		return Allowed{}, fmt.Errorf("au plus %d adresses ou réseaux (noms résolus compris)", MaxAllowedIPs)
	}
	return Allowed{Prefixes: prefixes, Hosts: hosts, Manual: manual}, nil
}

// slicesContainsHost : le nom est déjà dans la liste.
func slicesContainsHost(hosts []HostEntry, name string) bool {
	for _, h := range hosts {
		if h.Name == name {
			return true
		}
	}
	return false
}

// formatHosts : colonne allowed_hosts (« nom=a,b nom2=c »).
func formatHosts(hosts []HostEntry) string {
	parts := make([]string, 0, len(hosts))
	for _, h := range hosts {
		addrs := make([]string, len(h.Addrs))
		for i, p := range h.Addrs {
			addrs[i] = p.String()
		}
		parts = append(parts, h.Name+"="+strings.Join(addrs, ","))
	}
	return strings.Join(parts, " ")
}

// parseHosts : lecture de la colonne allowed_hosts.
func parseHosts(s string) []HostEntry {
	var out []HostEntry
	for _, part := range strings.Fields(s) {
		name, list, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		h := HostEntry{Name: name}
		for _, a := range strings.Split(list, ",") {
			if p, err := netip.ParsePrefix(a); err == nil {
				h.Addrs = append(h.Addrs, p)
			}
		}
		out = append(out, h)
	}
	return out
}

// AllowedInput : saisie équivalente aux adresses autorisées de la clé : adresses saisies à la
// main, puis noms de domaine (leurs adresses résolues n'y figurent pas : elles sont refaites à
// l'enregistrement).
func (k *Key) AllowedInput() string {
	fromHosts := map[netip.Prefix]bool{}
	var names []string
	for _, h := range k.AllowedHosts {
		names = append(names, h.Name)
		for _, p := range h.Addrs {
			fromHosts[p] = true
		}
	}
	// Adresses saisies à la main enregistrées à part (G-207) ; clé d'avant : déduites (une
	// adresse saisie qui était aussi celle d'un nom s'y perdait).
	manual := k.AllowedManual
	if !k.manualKnown {
		for _, p := range k.AllowedIPs {
			if !fromHosts[p] {
				manual = append(manual, p)
			}
		}
	}
	parts := []string{}
	if s := FormatAllowedIPs(manual); s != "" {
		parts = append(parts, s)
	}
	parts = append(parts, names...)
	return strings.Join(parts, ", ")
}

// SetAllowed remplace les adresses autorisées et les noms d'origine de la clé nommée (non
// révoquée) : ErrNotFound sinon ; au moins une adresse (ErrNoAllowedIP).
func (s *Store) SetAllowed(ctx context.Context, name string, prefixes []netip.Prefix, hosts []HostEntry) error {
	manual := prefixes
	if len(hosts) > 0 {
		manual = nil // inconnues : déduites à la lecture, comme avant G-207
	}
	return s.SetAllowedInput(ctx, name, Allowed{Prefixes: prefixes, Hosts: hosts, Manual: manual})
}

// SetAllowedInput : SetAllowed, adresses saisies à la main enregistrées à part (colonne
// allowed_manual, G-207). Manual nil avec des noms : rien d'enregistré à part.
func (s *Store) SetAllowedInput(ctx context.Context, name string, a Allowed) error {
	if len(a.Prefixes) == 0 {
		return ErrNoAllowedIP
	}
	var manual any
	if a.Manual != nil || len(a.Hosts) == 0 {
		manual = joinPrefixes(a.Manual)
	}
	res, err := s.DB.ExecContext(ctx, `UPDATE api_key SET allowed_ips = ?, allowed_hosts = ?, allowed_manual = ? WHERE name = ? AND revoked_at IS NULL`,
		joinPrefixes(a.Prefixes), nullIfEmpty(formatHosts(a.Hosts)), manual, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
