package auth

import (
	"cmp"
	"slices"
	"sync"
	"time"
)

// Limiter bloque une clé (compte, adresse IP) après trop d'échecs : Max échecs en Window →
// Block de blocage. État en mémoire : un seul processus sert le panneau ; un redémarrage
// remet les compteurs à zéro. Les seuils se changent à chaud par SetPolicy (Sécurité > Login
// Protection, G-397) ; Max, Window et Block ne se modifient directement qu'avant tout usage.
type Limiter struct {
	Max    int
	Window time.Duration
	Block  time.Duration

	mu      sync.Mutex
	entries map[string]*limitEntry
	sweeps  int
}

// limitEntry compte les échecs d'une clé et la date de fin de son blocage.
type limitEntry struct {
	failures     []time.Time
	blockedAt    time.Time // début du dernier blocage
	blockedUntil time.Time
}

// NewLimiter renvoie un limiteur aux valeurs par défaut.
func NewLimiter() *Limiter {
	return &Limiter{Max: 5, Window: 15 * time.Minute, Block: 15 * time.Minute, entries: map[string]*limitEntry{}}
}

// Blocked indique si l'une des clés est bloquée à now.
func (l *Limiter) Blocked(now time.Time, keys ...string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range keys {
		if e := l.entries[k]; e != nil && now.Before(e.blockedUntil) {
			return true
		}
	}
	return false
}

// Key : clé limitée et son seuil propre (Max 0 : celui du limiteur).
type Key struct {
	Name string
	Max  int
}

// Reserve compte une tentative pour chaque clé AVANT la vérification, et renvoie false si
// l'une d'elles est déjà bloquée (rien n'est alors compté). Une tentative réussie est
// effacée par Succeed. Compter après la vérification laissait des requêtes simultanées
// passer toutes le contrôle avant le premier échec enregistré (audit AM-1).
func (l *Limiter) Reserve(now time.Time, keys ...Key) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range keys {
		if e := l.entries[k.Name]; e != nil && now.Before(e.blockedUntil) {
			return false
		}
	}
	for _, k := range keys {
		l.record(now, k)
	}
	l.sweeps++
	if l.sweeps%256 == 0 {
		l.sweep(now)
	}
	l.trim(now)
	return true
}

// record ajoute un échec à la clé et la bloque si son seuil est atteint (verrou tenu).
func (l *Limiter) record(now time.Time, k Key) {
	max := k.Max
	if max <= 0 {
		max = l.Max
	}
	e := l.entries[k.Name]
	if e == nil {
		e = &limitEntry{}
		l.entries[k.Name] = e
	}
	kept := e.failures[:0]
	for _, t := range e.failures {
		if now.Sub(t) < l.Window {
			kept = append(kept, t)
		}
	}
	e.failures = append(kept, now)
	if len(e.failures) >= max {
		e.blockedAt = now
		e.blockedUntil = now.Add(l.Block)
		e.failures = nil
	}
}

// Fail enregistre un échec pour chaque clé.
func (l *Limiter) Fail(now time.Time, keys ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range keys {
		l.record(now, Key{Name: k})
	}
	l.sweeps++
	if l.sweeps%256 == 0 {
		l.sweep(now)
	}
	l.trim(now)
}

// Succeed remet à zéro les compteurs des clés (connexion réussie).
func (l *Limiter) Succeed(keys ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range keys {
		delete(l.entries, k)
	}
}

// sweep retire les entrées expirées.
func (l *Limiter) sweep(now time.Time) {
	for k, e := range l.entries {
		if now.After(e.blockedUntil) && (len(e.failures) == 0 || now.Sub(e.failures[len(e.failures)-1]) > l.Window) {
			delete(l.entries, k)
		}
	}
}

// maxLimiterKeys : clés suivies au plus par un limiteur (environ 12 Mio ; un panneau en suit
// d'ordinaire quelques dizaines).
const maxLimiterKeys = 50000

// trim ramène la table aux neuf dixièmes de maxLimiterKeys dès qu'elle le dépasse (verrou tenu) :
// des essais venus de très nombreuses adresses, ou sur des noms toujours différents, la faisaient
// grossir sans borne pendant une fenêtre. Partent d'abord les clés expirées, puis celles qui ont le
// moins d'échecs, les plus anciennes avant ; les clés bloquées en dernier, celles dont le blocage
// finit le plus tôt avant. Remplir la table n'efface donc ni un blocage ni un compte déjà visé tant
// qu'il reste des clés de moindre poids. Retirer un dixième d'un coup évite un tri à chaque essai.
func (l *Limiter) trim(now time.Time) {
	if len(l.entries) <= maxLimiterKeys {
		return
	}
	l.sweep(now)
	const keep = maxLimiterKeys * 9 / 10
	if len(l.entries) <= keep {
		return
	}
	type candidate struct {
		key      string
		blocked  int // 1 : bloquée
		failures int
		at       time.Time // fin du blocage, sinon dernier échec
	}
	all := make([]candidate, 0, len(l.entries))
	for k, e := range l.entries {
		c := candidate{key: k, failures: len(e.failures)}
		if now.Before(e.blockedUntil) {
			c.blocked, c.at = 1, e.blockedUntil
		} else if c.failures > 0 {
			c.at = e.failures[c.failures-1]
		}
		all = append(all, c)
	}
	slices.SortFunc(all, func(a, b candidate) int {
		return cmp.Or(cmp.Compare(a.blocked, b.blocked), cmp.Compare(a.failures, b.failures), a.at.Compare(b.at))
	})
	for _, c := range all[:len(all)-keep] {
		delete(l.entries, c.key)
	}
}

// SetPolicy change les seuils (G-397) : les blocages en cours gardent leur fin ; les échecs
// déjà comptés le restent dans la nouvelle fenêtre.
func (l *Limiter) SetPolicy(max int, window, block time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.Max, l.Window, l.Block = max, window, block
}

// BlockDuration renvoie la durée d'un blocage (message « réessayez dans N minutes »).
func (l *Limiter) BlockDuration() time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.Block
}

// Block : clé bloquée, début et fin de son blocage.
type Block struct {
	Key          string
	Since, Until time.Time
}

// Blocks renvoie les clés bloquées à now (ordre quelconque).
func (l *Limiter) Blocks(now time.Time) []Block {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []Block
	for k, e := range l.entries {
		if now.Before(e.blockedUntil) {
			out = append(out, Block{Key: k, Since: e.blockedAt, Until: e.blockedUntil})
		}
	}
	return out
}

// Clear efface les clés retenues par match (échecs et blocage) et renvoie leur nombre.
func (l *Limiter) Clear(match func(key string) bool) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for k := range l.entries {
		if match(k) {
			delete(l.entries, k)
			n++
		}
	}
	return n
}
