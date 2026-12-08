package auth

import (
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
