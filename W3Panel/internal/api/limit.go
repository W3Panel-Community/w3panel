package api

import (
	"context"
	"net/netip"
	"sync"
	"time"
)

// limiter : compteur par fenêtre fixe, par clé (identifiant de clé d'API ou adresse).
type limiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	now    func() time.Time
	seen   map[string]*bucket
	// lastSweep : date de la dernière purge des fenêtres échues.
	lastSweep time.Time
}

// bucket compte les requêtes d'une clé dans la fenêtre en cours.
type bucket struct {
	start time.Time
	n     int
}

// newLimiter crée un limiteur de max requêtes par fenêtre.
func newLimiter(max int, window time.Duration, now func() time.Time) *limiter {
	return &limiter{max: max, window: window, now: now, seen: map[string]*bucket{}}
}

// current renvoie le compteur de la clé, remis à zéro si sa fenêtre est passée.
func (l *limiter) current(key string) *bucket {
	t := l.now()
	b := l.seen[key]
	if b == nil || t.Sub(b.start) >= l.window {
		b = &bucket{start: t}
		l.seen[key] = b
		// Borne mémoire : purge des fenêtres échues au plus une fois par fenêtre (la purge à
		// chaque nouvelle clé au-delà de 10 000 parcourait toute la table sous le verrou à
		// chaque requête d'une nouvelle adresse, audit AM-5).
		if len(l.seen) > 10000 && t.Sub(l.lastSweep) >= l.window {
			l.lastSweep = t
			for k, v := range l.seen {
				if t.Sub(v.start) >= l.window {
					delete(l.seen, k)
				}
			}
		}
		// Plafond dur (AX-38) : au-delà, même pendant une fenêtre, la table ne grossit plus. Les
		// clés qui ont atteint leur maximum (adresses bloquées après trop d'échecs
		// d'authentification, clés au débit épuisé) sont gardées, les autres retirées
		// (LP-AUDIT-228 : tout vider levait aussi les blocages en cours) ; la table ne repart de
		// zéro que si les clés bloquées seules dépassent encore le plafond.
		if len(l.seen) > maxLimiterKeys {
			for k, v := range l.seen {
				if k != key && v.n < l.max {
					delete(l.seen, k)
				}
			}
			if len(l.seen) > maxLimiterKeys {
				l.seen = map[string]*bucket{key: b}
			}
		}
	}
	return b
}

// maxLimiterKeys : clés suivies au plus par un limiteur.
const maxLimiterKeys = 100000

// addrKey : clé d'un limiteur par adresse ; une adresse IPv6 compte pour son /64 (AX-38) : un
// client en a d'ordinaire un entier, et faire tourner les adresses du /64 contournait la limite.
func addrKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || a.Unmap().Is4() {
		return ip
	}
	return netip.PrefixFrom(a, 64).Masked().String()
}

// allow compte une requête ; faux au-delà du maximum de la fenêtre.
func (l *limiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.current(key)
	if b.n >= l.max {
		return false
	}
	b.n++
	return true
}

// peek indique s'il reste de la place sans compter ni créer d'entrée (AX-38 : chaque requête
// en créait une).
func (l *limiter) peek(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.seen[key]
	return b == nil || l.now().Sub(b.start) >= l.window || b.n < l.max
}

// withRequestInfo attache les informations de requête au contexte.
func withRequestInfo(ctx context.Context, i *requestInfo) context.Context {
	return context.WithValue(ctx, requestInfoKey{}, i)
}

// requestInfoFrom lit les informations de requête du contexte (vides si absentes, jamais nil).
func requestInfoFrom(ctx context.Context) *requestInfo {
	if i, ok := ctx.Value(requestInfoKey{}).(*requestInfo); ok {
		return i
	}
	return &requestInfo{}
}
