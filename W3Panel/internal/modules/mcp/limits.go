package mcp

// Limites de /mcp (lot M2, D8) : 120 appels par minute et par jeton (protège le serveur d'une
// boucle d'un assistant) ; 20 authentifications refusées par adresse en 10 minutes, puis refus de
// cette adresse pendant 15 minutes (les jetons, de 256 bits, ne se devinent pas : la limite
// coupe surtout le bruit). Par le domaine d'un site (G-504), les refus se comptent par adresse et
// par site : les utilisateurs d'un chat arrivent tous des mêmes adresses, et le jeton expiré de
// l'un ne doit pas couper les sites des autres. Une adresse IPv6 compte pour son /64 (addrkey.Of). En mémoire du
// panneau : un redémarrage les remet à zéro.

import (
	"strconv"
	"sync"
	"time"

	"w3panel/internal/addrkey"
)

const (
	callsPerMinute = 120
	failuresMax    = 20
	failuresWindow = 10 * time.Minute
	blockFor       = 15 * time.Minute
	// sweepEvery : entrées périmées retirées au plus une fois par cet intervalle.
	sweepEvery = time.Minute
	// maxFailedAddrs : adresses suivies au plus.
	maxFailedAddrs = 50000
)

type window struct {
	start time.Time
	count int
}

type failures struct {
	start        time.Time
	count        int
	blockedUntil time.Time
}

// client : d'où vient une requête. site : site dont le domaine l'a servie, 0 pour l'adresse du
// panneau.
type client struct {
	ip   string
	site int64
}

func (c client) key() string {
	if c.site == 0 {
		return addrkey.Of(c.ip)
	}
	return addrkey.Of(c.ip) + " " + strconv.FormatInt(c.site, 10)
}

// limiter : compteurs des jetons et des adresses.
type limiter struct {
	mu        sync.Mutex
	calls     map[int64]*window
	fails     map[string]*failures
	lastSweep time.Time
}

func (l *limiter) sweep(now time.Time) {
	if now.Sub(l.lastSweep) < sweepEvery {
		return
	}
	l.lastSweep = now
	for k, w := range l.calls {
		if now.Sub(w.start) >= time.Minute {
			delete(l.calls, k)
		}
	}
	for k, f := range l.fails {
		if now.Sub(f.start) >= failuresWindow && !now.Before(f.blockedUntil) {
			delete(l.fails, k)
		}
	}
}

// trimFails borne la table des adresses (verrou tenu) : au-delà de maxFailedAddrs, seules restent
// l'adresse en cours et celles qui sont bloquées ; si les bloquées remplissent encore plus de la
// moitié de la table, elle repart de zéro (la parcourir à chaque refus coûterait plus que ce que la
// limite protège). La table des jetons est bornée par le nombre de jetons valides.
func (l *limiter) trimFails(f *failures, key string, now time.Time) {
	if len(l.fails) <= maxFailedAddrs {
		return
	}
	for k, v := range l.fails {
		if k != key && !now.Before(v.blockedUntil) {
			delete(l.fails, k)
		}
	}
	if len(l.fails) > maxFailedAddrs/2 {
		l.fails = map[string]*failures{key: f}
	}
}

// allowCall compte un appel du jeton ; faux au-delà de callsPerMinute dans la minute en cours
// (fenêtre fixe) ; retry : attente avant la fenêtre suivante.
func (l *limiter) allowCall(tokenID int64, now time.Time) (ok bool, retry time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sweep(now)
	if l.calls == nil {
		l.calls = map[int64]*window{}
	}
	w := l.calls[tokenID]
	if w == nil || now.Sub(w.start) >= time.Minute {
		w = &window{start: now}
		l.calls[tokenID] = w
	}
	if w.count >= callsPerMinute {
		return false, w.start.Add(time.Minute).Sub(now)
	}
	w.count++
	return true, 0
}

// blocked : adresse refusée, et pour combien de temps encore.
func (l *limiter) blocked(c client, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if f := l.fails[c.key()]; f != nil && now.Before(f.blockedUntil) {
		return true, f.blockedUntil.Sub(now)
	}
	return false, 0
}

// fail compte une authentification refusée de l'adresse ; vrai si elle vient d'être bloquée.
func (l *limiter) fail(c client, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sweep(now)
	if l.fails == nil {
		l.fails = map[string]*failures{}
	}
	key := c.key()
	f := l.fails[key]
	if f == nil || now.Sub(f.start) >= failuresWindow {
		f = &failures{start: now}
		l.fails[key] = f
		l.trimFails(f, key, now)
	}
	f.count++
	if f.count >= failuresMax {
		f.blockedUntil = now.Add(blockFor)
		f.start, f.count = now, 0
		return true
	}
	return false
}
