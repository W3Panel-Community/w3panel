package proxyconf

import (
	"net/netip"
	"time"
)

// État observé des backends (todo_advanced-proxy.md, §5.2, décision D3).
//
// nginx libre écarte un backend en panne, mais ne dit à personne lequel : W3Panel tire donc
// l'état du journal d'accès du site (format « w3panel_proxy »), où chaque requête porte les
// backends essayés et leur code. C'est une observation des requêtes réelles : aucune requête
// n'est envoyée aux backends, et un backend sans requête récente n'a pas d'état.

// États d'un backend.
const (
	// StateOnline : son dernier essai récent a reçu une réponse.
	StateOnline = "online"
	// StateFailing : son dernier essai récent a échoué.
	StateFailing = "failing"
	// StateIdle : aucun essai récent (« Sans trafic ») : ni en ligne, ni en panne.
	StateIdle = "idle"
	// StateDisabled : rôle « Désactivé » : nginx ne lui envoie rien.
	StateDisabled = "disabled"
	// StateUnobserved : désigné par un nom. Le journal porte l'adresse jointe après résolution,
	// pas le nom : rien ne la rattache au backend.
	StateUnobserved = "unobserved"
)

const (
	// StatusLines : lignes du journal lues à l'ouverture de l'onglet (une des valeurs permises
	// par le lecteur de journaux du cœur).
	StatusLines = 2000
	// StatusRecent : âge au-delà duquel un essai ne dit plus rien de l'état. nginx réessaie un
	// backend écarté au bout de 30 secondes : avec du trafic, un essai plus vieux que cela est
	// toujours suivi d'un autre.
	StatusRecent = 15 * time.Minute
)

// BackendStatus : ce que le journal dit d'un backend.
type BackendStatus struct {
	State string
	// Last : dernier essai compté, réussi ou non (zéro : aucun dans les lignes lues).
	Last time.Time
	// LastOK : dernière réponse reçue (zéro : aucune).
	LastOK time.Time
	// Attempts, Failures : essais comptés et échecs, dans les lignes lues.
	Attempts, Failures int
	// Mean : temps de réponse moyen des essais réussis ; négatif sans mesure.
	Mean time.Duration
}

// GroupStatus : état des backends d'un groupe, dans l'ordre du document.
type GroupStatus struct {
	Backends []BackendStatus
	// Unavailable : requêtes pour lesquelles nginx n'a trouvé aucun backend disponible dans le
	// groupe (tous écartés, ou tous à leur limite de connexions), dans les lignes lues ;
	// LastUnavailable : la dernière.
	Unavailable     int
	LastUnavailable time.Time
	// UnavailableRecent : la dernière est récente.
	UnavailableRecent bool
}

// attemptFailed : l'essai compte comme un échec du backend : connexion refusée ou coupée (502),
// délai dépassé (504), ou réponse 502, 503 ou 504 du backend : les cas où nginx passe au backend
// suivant (nextUpstream).
func attemptFailed(a Attempt) bool { return a.Status == 502 || a.Status == 503 || a.Status == 504 }

// attemptCounts : l'essai dit quelque chose du backend. Sans code, le visiteur est parti avant
// la réponse (nginx écrit « - ») : ni réponse, ni échec.
func attemptCounts(a Attempt) bool { return a.Status != 0 }

// Observe tire l'état des backends du document des lignes du journal d'accès (dans l'ordre du
// journal). site : identifiant du site, qui nomme les blocs « upstream » ; now : instant de la
// lecture. Le résultat a une entrée par groupe.
func Observe(c *Config, site int64, entries []Entry, now time.Time) map[string]GroupStatus {
	type acc struct {
		BackendStatus
		lastFailed bool
		sum        time.Duration
		measured   int
	}
	// Les adresses se comparent par leur valeur, pas par leur écriture : nginx et le document
	// n'abrègent pas une adresse IPv6 de la même façon.
	byAddr := map[netip.AddrPort]*acc{}
	byUpstream := map[string]*GroupStatus{}
	out := map[string]GroupStatus{}
	for i := range c.Groups {
		g := &c.Groups[i]
		for _, b := range g.Backends {
			if ap, ok := b.addrPort(); ok {
				byAddr[ap] = &acc{}
			}
		}
		byUpstream[UpstreamName(site, g.ID)] = &GroupStatus{}
	}
	for _, e := range entries {
		for _, a := range e.Attempts {
			if gs := byUpstream[a.Backend]; gs != nil {
				gs.Unavailable++
				gs.LastUnavailable = e.Time
				continue
			}
			ap, err := netip.ParseAddrPort(a.Backend)
			if err != nil {
				continue
			}
			s := byAddr[netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())]
			if s == nil || !attemptCounts(a) {
				continue
			}
			s.Attempts++
			s.Last = e.Time
			if s.lastFailed = attemptFailed(a); s.lastFailed {
				s.Failures++
				continue
			}
			s.LastOK = e.Time
			if a.Duration >= 0 {
				s.sum += a.Duration
				s.measured++
			}
		}
	}
	recent := func(t time.Time) bool { return !t.IsZero() && now.Sub(t) <= StatusRecent }
	for i := range c.Groups {
		g := &c.Groups[i]
		gs := *byUpstream[UpstreamName(site, g.ID)]
		gs.UnavailableRecent = recent(gs.LastUnavailable)
		for _, b := range g.Backends {
			st := BackendStatus{State: StateIdle, Mean: -1}
			ap, isIP := b.addrPort()
			if s := byAddr[ap]; s != nil && isIP {
				st = s.BackendStatus
				st.Mean = -1
				if s.measured > 0 {
					st.Mean = s.sum / time.Duration(s.measured)
				}
				switch {
				case !recent(s.Last):
					st.State = StateIdle
				case s.lastFailed:
					st.State = StateFailing
				default:
					st.State = StateOnline
				}
			}
			switch {
			case b.Role == RoleDisabled:
				st.State = StateDisabled
			case !isIP:
				st.State = StateUnobserved
			}
			gs.Backends = append(gs.Backends, st)
		}
		out[g.ID] = gs
	}
	return out
}

// addrPort : adresse et port d'un backend désigné par une adresse IP ; ok faux pour un nom.
func (b Backend) addrPort() (netip.AddrPort, bool) {
	a, err := netip.ParseAddr(b.Host)
	if err != nil || b.Port < 1 || b.Port > 65535 {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(a.Unmap(), uint16(b.Port)), true
}
