package gitexec

import (
	"context"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Remote : URL d'un dépôt distant, analysée et contrôlée (§5.4). Formes permises :
// https://hôte[:port]/chemin, ssh://[utilisateur@]hôte[:port]/chemin, utilisateur@hôte:chemin.
// Jamais d'identifiant dans une URL HTTPS, jamais file://, ext::, git:// ni d'option déguisée.
type Remote struct {
	Raw    string
	Scheme string // https ou ssh
	User   string // ssh seulement
	Host   string
	Port   int
	Path   string
}

var (
	hostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,62}\.)*[a-z0-9-]{1,63}$`)
	userRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$`)
	pathRe = regexp.MustCompile(`^[A-Za-z0-9._~/@+-]{1,400}$`)
	httpRe = regexp.MustCompile(`^https://([^/:@]+)(?::([0-9]{1,5}))?(/.*)$`)
	sshRe  = regexp.MustCompile(`^ssh://(?:([^@/]+)@)?([^/:@]+)(?::([0-9]{1,5}))?(/.*)$`)
	scpRe2 = regexp.MustCompile(`^([^@/:]+)@([^/:@]+):(.+)$`)
)

// ParseURL contrôle une URL de dépôt. Hôte : nom en minuscules (pas d'adresse IP écrite).
func ParseURL(raw string) (Remote, error) {
	r := Remote{Raw: raw}
	if raw != strings.TrimSpace(raw) || len(raw) > 512 || strings.ContainsAny(raw, " \t\r\n\x00\\\"'`$;|&<>?#%") {
		return r, refuse("URL refusée : caractères non permis")
	}
	switch {
	case strings.HasPrefix(raw, "https://"):
		m := httpRe.FindStringSubmatch(raw)
		if m == nil {
			return r, refuse("URL HTTPS refusée (https://hôte/chemin, sans identifiants)")
		}
		r.Scheme, r.Host, r.Port, r.Path = "https", m[1], 443, m[3]
		if m[2] != "" {
			r.Port, _ = strconv.Atoi(m[2])
		}
	case strings.HasPrefix(raw, "ssh://"):
		m := sshRe.FindStringSubmatch(raw)
		if m == nil {
			return r, refuse("URL SSH refusée (ssh://utilisateur@hôte[:port]/chemin)")
		}
		r.Scheme, r.User, r.Host, r.Port, r.Path = "ssh", m[1], m[2], 22, m[4]
		if m[3] != "" {
			r.Port, _ = strconv.Atoi(m[3])
		}
	default:
		m := scpRe2.FindStringSubmatch(raw)
		if m == nil || strings.Contains(raw, "://") {
			return r, refuse("URL refusée : https://…, ssh://… ou utilisateur@hôte:chemin attendus")
		}
		r.Scheme, r.User, r.Host, r.Port, r.Path = "ssh", m[1], m[2], 22, m[3]
	}
	if !ValidHost(r.Host) {
		return r, refuse("URL refusée : nom d'hôte %q", r.Host)
	}
	if r.Port < 1 || r.Port > 65535 {
		return r, refuse("URL refusée : port")
	}
	if r.Scheme == "ssh" && (r.User == "" || !userRe.MatchString(r.User)) {
		return r, refuse("URL SSH refusée : utilisateur (git@…) attendu")
	}
	if !pathRe.MatchString(r.Path) || strings.HasPrefix(r.Path, "-") || strings.Contains(r.Path, "..") || strings.Contains(r.Path, "//") {
		return r, refuse("URL refusée : chemin du dépôt")
	}
	return r, nil
}

// Resolver : résolution des noms (remplacée dans les essais).
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// PublicAddr : adresse publique (ni privée, ni bouclage, ni lien local, ni réservée), comme le
// contrôle des webhooks d'alerte.
func PublicAddr(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() || ip.IsMulticast() {
		return false
	}
	for _, p := range blocked {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

var blocked = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24",
		"203.0.113.0/24", "240.0.0.0/4", "::/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/32", "2001:db8::/32", "2002::/16", "fec0::/10"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// Pin : adresse retenue pour l'hôte, épinglée pour git (une réponse DNS qui change entre le
// contrôle et la connexion ne le contourne pas). Adresse non publique : refus, sauf
// allowPrivate (hôte de la liste de l'administrateur) pour une adresse privée proprement dite
// (RFC 1918, fc00::/7) : jamais le bouclage, le lien local (métadonnées du nuage) ni une
// adresse réservée.
func Pin(ctx context.Context, res Resolver, host string, allowPrivate bool) (netip.Addr, error) {
	if res == nil {
		res = net.DefaultResolver
	}
	addrs, err := res.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addrs) == 0 {
		return netip.Addr{}, &Failure{Kind: FailNetwork, Detail: "could not resolve " + host}
	}
	for _, a := range addrs {
		if PublicAddr(a) || allowPrivate && a.Unmap().IsPrivate() {
			return a.Unmap(), nil
		}
	}
	return netip.Addr{}, refuse("hôte %s : adresse non publique", host)
}

// ValidHost : nom d'hôte permis dans une URL de dépôt (minuscules, au moins un point, pas
// d'adresse IP écrite).
func ValidHost(h string) bool {
	last := h[strings.LastIndex(h, ".")+1:]
	return hostRe.MatchString(h) && len(h) <= 253 && strings.Contains(h, ".") && strings.Trim(last, "0123456789") != ""
}
