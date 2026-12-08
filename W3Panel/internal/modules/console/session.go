package console

// Registre des sessions de console (todo_console.md §5 et §7, lot C2, G-352). Les sessions ne
// vivent que dans la mémoire du panneau : un redémarrage ferme les terminaux, donc les
// sessions (bash reçoit SIGHUP).

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"sort"
	"strconv"
	"sync"
	"time"

	"w3panel/internal/store"
)

// Limits : limites des sessions (§7). Seul PerSite a été fixé par l'utilisateur (décision 7) ;
// les autres valeurs se règlent par module.console.<clé> dans la table config.
type Limits struct {
	PerSite, PerUser, Total int
	Idle, MaxDuration       time.Duration
	OutputRate              int // octets par seconde vers le navigateur
	MaxFrame                int // taille d'une trame reçue du navigateur
}

// DefaultLimits : valeurs du plan.
var DefaultLimits = Limits{PerSite: 2, PerUser: 4, Total: 20, Idle: 30 * time.Minute, MaxDuration: 8 * time.Hour, OutputRate: 1 << 20, MaxFrame: 64 << 10}

// Clés de réglage (table config) et bornes acceptées.
const (
	KeyPerSite     = "module.console.sessions_per_site"
	KeyPerUser     = "module.console.sessions_per_user"
	KeyTotal       = "module.console.sessions_total"
	KeyIdleMinutes = "module.console.idle_minutes"
	KeyMaxHours    = "module.console.max_hours"
)

// settingBounds : bornes de chaque réglage ; une valeur hors bornes ou illisible donne la
// valeur par défaut.
var settingBounds = map[string][2]int{
	KeyPerSite: {1, 10}, KeyPerUser: {1, 20}, KeyTotal: {1, 200}, KeyIdleMinutes: {1, 1440}, KeyMaxHours: {1, 24},
}

// ReadLimits : limites réglées (valeurs par défaut sinon).
func ReadLimits(ctx context.Context, db *store.DB) (Limits, error) {
	lim := DefaultLimits
	get := func(key string, def int) (int, error) {
		var v string
		err := db.QueryRowContext(ctx, `SELECT value FROM config WHERE "key" = ?`, key).Scan(&v)
		if errors.Is(err, sql.ErrNoRows) {
			return def, nil
		}
		if err != nil {
			return def, err
		}
		n, err := strconv.Atoi(v)
		b := settingBounds[key]
		if err != nil || n < b[0] || n > b[1] {
			return def, nil
		}
		return n, nil
	}
	var err error
	if lim.PerSite, err = get(KeyPerSite, lim.PerSite); err != nil {
		return DefaultLimits, err
	}
	if lim.PerUser, err = get(KeyPerUser, lim.PerUser); err != nil {
		return DefaultLimits, err
	}
	if lim.Total, err = get(KeyTotal, lim.Total); err != nil {
		return DefaultLimits, err
	}
	idle, err := get(KeyIdleMinutes, int(lim.Idle/time.Minute))
	if err != nil {
		return DefaultLimits, err
	}
	hours, err := get(KeyMaxHours, int(lim.MaxDuration/time.Hour))
	if err != nil {
		return DefaultLimits, err
	}
	lim.Idle, lim.MaxDuration = time.Duration(idle)*time.Minute, time.Duration(hours)*time.Hour
	return lim, nil
}

// Info : session ouverte.
type Info struct {
	ID       string
	SiteID   int64
	Domain   string
	Account  string
	UserID   int64
	UserName string
	Started  time.Time
}

// Motifs de refus d'une nouvelle session.
const (
	RefusedSite  = "site"
	RefusedUser  = "user"
	RefusedTotal = "total"
)

// Manager : sessions ouvertes du panneau. La valeur zéro est prête.
type Manager struct {
	mu       sync.Mutex
	sessions map[string]*entry
}

type entry struct {
	Info
	close func(reason string)
}

// newID : identifiant de session, 16 chiffres hexadécimaux (contrôlés par root).
func newID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// reserve inscrit la session si les limites le permettent ; sinon rend le motif du refus et,
// pour un site plein, ses sessions (qui et depuis quand).
func (m *Manager) reserve(info Info, lim Limits, closeFn func(string)) (string, []Info) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sessions == nil {
		m.sessions = map[string]*entry{}
	}
	var site, user []Info
	for _, e := range m.sessions {
		if e.SiteID == info.SiteID {
			site = append(site, e.Info)
		}
		if e.UserID == info.UserID {
			user = append(user, e.Info)
		}
	}
	switch {
	case len(site) >= lim.PerSite:
		return RefusedSite, sortInfos(site)
	case len(user) >= lim.PerUser:
		return RefusedUser, nil
	case len(m.sessions) >= lim.Total:
		return RefusedTotal, nil
	}
	m.sessions[info.ID] = &entry{Info: info, close: closeFn}
	return "", nil
}

// release retire la session.
func (m *Manager) release(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, id)
}

// Site : sessions ouvertes sur un site, les plus anciennes d'abord.
func (m *Manager) Site(siteID int64) []Info {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Info
	for _, e := range m.sessions {
		if e.SiteID == siteID {
			out = append(out, e.Info)
		}
	}
	return sortInfos(out)
}

// Get : session par son identifiant.
func (m *Manager) Get(id string) (Info, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.sessions[id]
	if !ok {
		return Info{}, false
	}
	return e.Info, true
}

// Close demande la fin d'une session ; faux si elle n'existe plus.
func (m *Manager) Close(id, reason string) bool {
	m.mu.Lock()
	e, ok := m.sessions[id]
	m.mu.Unlock()
	if ok {
		e.close(reason)
	}
	return ok
}

// Count : nombre de sessions ouvertes.
func (m *Manager) Count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sessions)
}

func sortInfos(in []Info) []Info {
	sort.Slice(in, func(i, j int) bool { return in[i].Started.Before(in[j].Started) })
	return in
}
