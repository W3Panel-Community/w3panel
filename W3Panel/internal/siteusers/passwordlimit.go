package siteusers

import (
	"sync"
	"time"
)

// Coût des contrôles « mot de passe déjà utilisé » (LP-AUDIT-146, décision 1 (a) du lot 1 de
// l'audit du 25 nov. 2026). Chaque nouveau mot de passe SSH/SFTP ou FTPS est comparé par bcrypt
// (coût 12, environ 0,25 s) aux autres mots de passe du site, jusqu'à 21 : près de 5 s de
// processeur par requête. Deux bornes, sans rien changer au stockage :
//   - au plus PasswordChecksPerMinute changements de mot de passe par minute et par site, dans
//     chaque processus du panneau et de l'API (EnablePasswordLimit, appelé à leur démarrage ;
//     wpanelctl, lancé par root, n'est pas limité) ;
//   - une seule comparaison bcrypt à la fois par processus (bcryptSlot) : une rafale occupe au
//     plus un cœur, jamais toute la machine.

// PasswordChecksPerMinute : changements de mot de passe permis par minute et par site.
const PasswordChecksPerMinute = 5

// MsgPasswordRateLimited : limite des changements de mot de passe atteinte pour le site.
const MsgPasswordRateLimited = "Too many password changes for this site. Try again in a minute."

// bcryptSlot : une seule comparaison bcrypt à la fois dans le processus.
var bcryptSlot = make(chan struct{}, 1)

// passwordLimit : limite des changements de mot de passe du processus ; nil : aucune limite.
var passwordLimit struct {
	mu sync.Mutex
	l  *PasswordLimiter
}

// EnablePasswordLimit active la limite des changements de mot de passe dans le processus
// (panneau, API).
func EnablePasswordLimit() {
	passwordLimit.mu.Lock()
	defer passwordLimit.mu.Unlock()
	passwordLimit.l = NewPasswordLimiter(PasswordChecksPerMinute, time.Minute)
}

// SetPasswordLimiter remplace la limite du processus (nil : aucune) et rend la précédente
// (tests).
func SetPasswordLimiter(l *PasswordLimiter) *PasswordLimiter {
	passwordLimit.mu.Lock()
	defer passwordLimit.mu.Unlock()
	old := passwordLimit.l
	passwordLimit.l = l
	return old
}

// PasswordLimiter compte les changements de mot de passe par site, par fenêtre fixe.
type PasswordLimiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	seen   map[string]passwordWindow
}

// passwordWindow : début de la fenêtre en cours d'un site et changements comptés.
type passwordWindow struct {
	start time.Time
	n     int
}

// NewPasswordLimiter : max changements par fenêtre et par site.
func NewPasswordLimiter(max int, window time.Duration) *PasswordLimiter {
	return &PasswordLimiter{max: max, window: window, seen: map[string]passwordWindow{}}
}

// allow compte un changement de mot de passe du site à l'instant now ; faux au-delà du maximum
// de la fenêtre (le refus n'est pas compté).
func (l *PasswordLimiter) allow(site string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	w, ok := l.seen[site]
	if !ok || now.Sub(w.start) >= l.window || now.Before(w.start) {
		// Borne mémoire : fenêtres échues retirées quand la table grossit.
		if len(l.seen) > 10000 {
			for k, v := range l.seen {
				if now.Sub(v.start) >= l.window {
					delete(l.seen, k)
				}
			}
		}
		w = passwordWindow{start: now}
	}
	if w.n >= l.max {
		return false
	}
	w.n++
	l.seen[site] = w
	return true
}

// allowPasswordChange : vrai si le site peut encore changer un mot de passe dans la minute
// (toujours vrai sans limite active). Appelé juste avant les comparaisons bcrypt, après les
// contrôles qui ne coûtent rien.
func (s *Service) allowPasswordChange(siteUser string) bool {
	passwordLimit.mu.Lock()
	l := passwordLimit.l
	passwordLimit.mu.Unlock()
	return l == nil || l.allow(siteUser, s.now())
}
