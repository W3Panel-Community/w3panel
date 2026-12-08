package certs

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// dnsLookupTimeout borne chaque requête DNS de la vérification de propagation.
const dnsLookupTimeout = 10 * time.Second

// DNSLookup : interrogations DNS de la vérification de propagation (G-078), remplaçables
// dans les tests. Champs nil : DNS réel (port 53 sortant nécessaire).
type DNSLookup struct {
	// NameServers renvoie les serveurs faisant autorité de la zone qui contient fqdn
	// (nil : AuthoritativeServers, par le résolveur de la machine).
	NameServers func(ctx context.Context, fqdn string) ([]string, error)
	// LookupTXT interroge directement le serveur donné sur les TXT de fqdn (nil :
	// LookupTXTAt, port 53).
	LookupTXT func(ctx context.Context, server, fqdn string) ([]string, error)
}

// DNSRecordStatus : état d'un enregistrement TXT à publier.
type DNSRecordStatus struct {
	DNSChallenge
	Visible bool   // valeur trouvée sur chaque serveur faisant autorité de la zone
	Detail  string // raison si la valeur n'est pas visible (en anglais, affichée telle quelle)
}

// AuthoritativeServers trouve les serveurs faisant autorité de la zone de fqdn en remontant
// les étiquettes (« _acme-challenge.a.example.com », puis « a.example.com »,
// « example.com ») jusqu'au premier nom qui a des enregistrements NS. Le TLD seul n'est
// jamais interrogé.
func AuthoritativeServers(ctx context.Context, fqdn string) ([]string, error) {
	name := strings.TrimSuffix(fqdn, ".")
	for strings.Count(name, ".") >= 1 {
		lctx, cancel := context.WithTimeout(ctx, dnsLookupTimeout)
		ns, err := net.DefaultResolver.LookupNS(lctx, name+".")
		cancel()
		if err == nil && len(ns) > 0 {
			out := make([]string, 0, len(ns))
			for _, n := range ns {
				out = append(out, strings.TrimSuffix(n.Host, "."))
			}
			return out, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		name = name[strings.Index(name, ".")+1:]
	}
	return nil, fmt.Errorf("No authoritative name server found for %s.", fqdn)
}

// LookupTXTAt interroge server:53 sans passer par le résolveur de la machine (pas de cache,
// réponse faisant autorité). Le nom est rendu absolu (point final) pour ignorer les domaines
// de recherche de resolv.conf.
func LookupTXTAt(ctx context.Context, server, fqdn string) ([]string, error) {
	return lookupTXTAddr(ctx, net.JoinHostPort(server, "53"), fqdn)
}

// lookupTXTAddr : LookupTXTAt vers une adresse « hôte:port » (port remplacé dans les
// tests) ; toutes les connexions du résolveur vont à addr.
func lookupTXTAddr(ctx context.Context, addr, fqdn string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, dnsLookupTimeout)
	defer cancel()
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}}
	return r.LookupTXT(ctx, strings.TrimSuffix(fqdn, ".")+".")
}

// containsTXT indique si value figure parmi les TXT (guillemets éventuels retirés).
func containsTXT(values []string, value string) bool {
	for _, v := range values {
		if strings.Trim(v, `"`) == value {
			return true
		}
	}
	return false
}

// CheckDNS vérifie chaque défi sur les serveurs faisant autorité de sa zone, ceux que
// l'autorité interroge : la valeur est visible si chaque serveur la renvoie (un nom absent
// compte comme une valeur absente). Rien n'est envoyé à l'autorité.
func (m *Manager) CheckDNS(ctx context.Context, chals []DNSChallenge) []DNSRecordStatus {
	servers, lookup := m.DNS.NameServers, m.DNS.LookupTXT
	if servers == nil {
		servers = AuthoritativeServers
	}
	if lookup == nil {
		lookup = LookupTXTAt
	}
	out := make([]DNSRecordStatus, 0, len(chals))
	for _, c := range chals {
		st := DNSRecordStatus{DNSChallenge: c, Visible: true}
		ns, err := servers(ctx, c.Record)
		if err != nil || len(ns) == 0 {
			st.Visible = false
			st.Detail = "No authoritative name server found for the zone."
			if err != nil {
				st.Detail = err.Error()
			}
			out = append(out, st)
			continue
		}
		for _, server := range ns {
			values, err := lookup(ctx, server, c.Record)
			var dnsErr *net.DNSError
			if err != nil && !(errors.As(err, &dnsErr) && dnsErr.IsNotFound) {
				st.Visible, st.Detail = false, fmt.Sprintf("The name server %s did not answer: %s", server, err)
				break
			}
			if !containsTXT(values, c.Value) {
				st.Visible, st.Detail = false, fmt.Sprintf("Not visible yet on the name server %s.", server)
				break
			}
		}
		out = append(out, st)
	}
	return out
}

// AllVisible indique si chaque enregistrement est visible.
func AllVisible(statuses []DNSRecordStatus) bool {
	for _, s := range statuses {
		if !s.Visible {
			return false
		}
	}
	return true
}
