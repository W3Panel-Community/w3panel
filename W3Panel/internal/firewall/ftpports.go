package firewall

import (
	"context"
	"strconv"
	"strings"

	"w3panel/internal/system"
)

// Ports du FTP dans le pare-feu (demande de l'utilisateur, 24 nov. 2026) : un site en FTPS a
// besoin du port 21 et des ports passifs de ProFTPD, un site en FTP en clair du port 2121 et
// des ports passifs. Le panneau prévient quand UFW est actif et qu'aucune règle ouverte à
// tous ne couvre ces ports (Paramètres > SSH / FTP, Sécurité > Pare-feu réseau).

// FTPSPort : port du FTPS explicite (et de la commande du FTP en clair refusé).
const FTPSPort = "21"

// FTPPassivePorts : ports passifs de ProFTPD (PassivePorts de la configuration du paquet).
const FTPPassivePorts = proftpdPassivePorts

// FTPPortsNeeded : ports à ouvrir pour un site en FTPS (plain faux) ou en FTP en clair.
func FTPPortsNeeded(plain bool) []string {
	if plain {
		return []string{PlainFTPPort, FTPPassivePorts}
	}
	return []string{FTPSPort, FTPPassivePorts}
}

// MissingPorts : ports (« a » ou « a-b ») de needed qu'aucune règle ouverte à tous
// (0.0.0.0/0 ou ::/0) ne couvre entièrement.
func MissingPorts(rules []Rule, needed []string) []string {
	var out []string
	for _, n := range needed {
		lo, hi, ok := portBounds(n)
		if !ok {
			continue
		}
		covered := false
		for _, r := range rules {
			if r.Source != "0.0.0.0/0" && r.Source != "::/0" {
				continue
			}
			if a, b, ok := portBounds(r.PortRange); ok && a <= lo && hi <= b {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, n)
		}
	}
	return out
}

// portBounds : bornes d'une plage « a » ou « a-b ».
func portBounds(rng string) (int, int, bool) {
	lo, hi, found := strings.Cut(strings.TrimSpace(rng), "-")
	if !found {
		hi = lo
	}
	a, err1 := strconv.Atoi(lo)
	b, err2 := strconv.Atoi(hi)
	return a, b, err1 == nil && err2 == nil && a <= b
}

// FTPPorts : ports du FTP non ouverts, selon l'état d'UFW.
type FTPPorts struct {
	// Active : UFW filtre (statut « active »). Inactif : aucun port n'est fermé par lui, mais
	// la première modification du pare-feu par le panneau l'active avec ses seules règles
	// (L303) : Missing* restent remplis pour le dire.
	Active bool
	// Known : statut d'UFW lu ; illisible, UFW est supposé actif.
	Known        bool
	MissingFTPS  []string
	MissingPlain []string
	// Rules : le panneau a des règles (UFW inactif avec des règles : activé à la prochaine
	// modification).
	Rules bool
}

// Blocked : ports fermés pour ce mode (« ftps », « ftp ») quand UFW est actif.
func (f FTPPorts) Blocked(plain bool) []string {
	if !f.Active {
		return nil
	}
	if plain {
		return f.MissingPlain
	}
	return f.MissingFTPS
}

// FTPPortsState lit les règles et le statut d'UFW.
func (s *Service) FTPPortsState(ctx context.Context) (FTPPorts, error) {
	rules, err := s.List(ctx)
	if err != nil {
		return FTPPorts{}, err
	}
	st := FTPPorts{Active: true, Rules: len(rules) > 0,
		MissingFTPS: MissingPorts(rules, FTPPortsNeeded(false)), MissingPlain: MissingPorts(rules, FTPPortsNeeded(true))}
	if s.Run != nil {
		if res, err := s.Run.Run(ctx, system.UfwStatus()); err == nil {
			st.Known = true
			st.Active = strings.Contains(string(res.Stdout), "Status: active")
		}
	}
	return st, nil
}
