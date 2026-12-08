package appversions

// Rafraîchissement des listes de paquets (G-150). Le panneau ne lance jamais « apt-get update » :
// le minuteur apt-daily.timer du système le fait chaque jour en root, si
// APT::Periodic::Update-Package-Lists le permet. L'onglet affiche ce réglage et avertit quand
// les listes ont plus de StaleAfter ; la vérification immédiate se fait par SSH
// (« sudo apt-get update »).

import (
	"context"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/system"
)

// DefaultTimerStamp : posé par apt.systemd.daily après un « apt-get update » réussi lancé par le
// minuteur (Debian). DefaultUpdateStamp, lui, est posé après tout « apt-get update » réussi, y
// compris à la main (crochet d'apt d'Ubuntu, et celui du paquet W3Panel sur Debian).
const DefaultTimerStamp = "/var/lib/apt/periodic/update-stamp"

// StaleAfter : âge des listes de paquets au-delà duquel l'onglet avertit (choix de
// l'utilisateur, 21 nov. 2026). Le minuteur passe deux fois par jour avec un délai aléatoire de
// 12 h au plus, et n'actualise qu'une fois par jour : 48 h veut dire qu'il ne tourne plus.
const StaleAfter = 48 * time.Hour

// ListsRefresh : réglage du rafraîchissement automatique des listes de paquets.
type ListsRefresh struct {
	// TimerKnown : systemctl a répondu. TimerState : « active », « inactive », « masked » ou
	// « missing » (unité absente). TimerEnabled : relancé au démarrage du serveur.
	TimerKnown   bool
	TimerState   string
	TimerEnabled bool
	// Calendar : horaires du minuteur (« *-*-* 06,18:00:00 ») ; RandomDelay : délai aléatoire
	// ajouté (« 12h »), vide s'il n'y en a pas.
	Calendar    string
	RandomDelay string
	// LastRun, NextRun : dernier et prochain passage (zéro : inconnu ou jamais).
	LastRun, NextRun time.Time
	// IntervalKnown : apt-config a répondu. Interval : valeur brute de
	// APT::Periodic::Update-Package-Lists (« 1 » : chaque jour ; « 0 » ou vide : jamais).
	IntervalKnown bool
	Interval      string
}

// États du minuteur (ListsRefresh.TimerState).
const (
	TimerActive   = "active"
	TimerInactive = "inactive"
	TimerMasked   = "masked"
	TimerMissing  = "missing"
)

// IntervalEnabled : APT::Periodic::Update-Package-Lists demande un rafraîchissement.
func (r ListsRefresh) IntervalEnabled() bool {
	return r.Interval != "" && r.Interval != "0"
}

// IntervalDays : nombre de jours entre deux rafraîchissements (valeur entière seulement), 0
// sinon : l'onglet affiche alors la valeur brute.
func (r ListsRefresh) IntervalDays() int {
	n, err := strconv.Atoi(r.Interval)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// Working : le système rafraîchit les listes de lui-même (minuteur actif et option réglée).
// Inconnu (commande impossible) : pas de fausse alerte, l'âge des listes suffit.
func (r ListsRefresh) Working() bool {
	timerOK := !r.TimerKnown || r.TimerState == TimerActive
	intervalOK := !r.IntervalKnown || r.IntervalEnabled()
	return timerOK && intervalOK
}

// ListsStale : listes plus vieilles que StaleAfter, ou date inconnue.
func (inv Inventory) ListsStale(now time.Time) bool {
	return inv.ListsUpdatedAt.IsZero() || now.Sub(inv.ListsUpdatedAt) > StaleAfter
}

// ListsRefresh lit le minuteur et l'option d'apt, sans sudo. Une commande en échec laisse sa
// partie inconnue : l'onglet s'affiche quand même.
func (s *Service) ListsRefresh(ctx context.Context) ListsRefresh {
	var r ListsRefresh
	if res, err := s.Run.Run(ctx, system.AptDailyTimer()); err == nil {
		r = ParseTimer(string(res.Stdout), time.Local)
	}
	if res, err := s.Run.Run(ctx, system.AptPeriodicConfig()); err == nil {
		r.IntervalKnown = true
		r.Interval = ParsePeriodic(string(res.Stdout))
	}
	return r
}

var calendarRe = regexp.MustCompile(`OnCalendar=([^;}]*?)\s*;`)

// ParseTimer lit la sortie de « systemctl show » (AptDailyTimer). loc : fuseau du serveur, celui
// des dates écrites en clair par systemd 257 (les commandes tournent sans TZ).
func ParseTimer(out string, loc *time.Location) ListsRefresh {
	r := ListsRefresh{}
	props := map[string]string{}
	var calendars []string
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		if k == "TimersCalendar" {
			if m := calendarRe.FindStringSubmatch(v); m != nil && strings.TrimSpace(m[1]) != "" {
				calendars = append(calendars, strings.TrimSpace(m[1]))
			}
			continue
		}
		props[k] = v
	}
	state, ok := props["ActiveState"]
	if !ok {
		return r
	}
	r.TimerKnown = true
	switch {
	case props["UnitFileState"] == "":
		r.TimerState = TimerMissing
	case props["UnitFileState"] == "masked":
		r.TimerState = TimerMasked
	case state == "active":
		r.TimerState = TimerActive
	default:
		r.TimerState = TimerInactive
	}
	r.TimerEnabled = props["UnitFileState"] == "enabled"
	r.Calendar = strings.Join(calendars, ", ")
	if d := props["RandomizedDelayUSec"]; d != "" && d != "0" && d != "infinity" {
		r.RandomDelay = d
	}
	r.LastRun = parseSystemdTime(props["LastTriggerUSec"], loc)
	r.NextRun = parseSystemdTime(props["NextElapseUSecRealtime"], loc)
	return r
}

// parseSystemdTime : « @1795155802 » ou « Fri 2026-11-20 09:26:27 UTC » ; zéro sinon (vide, n/a).
func parseSystemdTime(v string, loc *time.Location) time.Time {
	v = strings.TrimSpace(v)
	if strings.HasPrefix(v, "@") {
		if n, err := strconv.ParseInt(v[1:], 10, 64); err == nil && n > 0 {
			return time.Unix(n, 0)
		}
		return time.Time{}
	}
	if t, err := time.ParseInLocation("Mon 2006-01-02 15:04:05 MST", v, loc); err == nil {
		return t
	}
	return time.Time{}
}

var periodicRe = regexp.MustCompile(`(?m)^UPDATE='([^']*)'$`)

// ParsePeriodic lit la sortie de « apt-config shell » (AptPeriodicConfig) : la valeur de
// APT::Periodic::Update-Package-Lists, vide si l'option n'est pas réglée.
func ParsePeriodic(out string) string {
	if m := periodicRe.FindStringSubmatch(out); m != nil {
		return strings.TrimSpace(m[1])
	}
	return ""
}

// listsUpdatedAt : date du dernier « apt-get update » réussi, la plus récente des marques
// d'apt ; à défaut, celle du dossier des listes ; zéro si rien n'est lisible.
func listsUpdatedAt(lists string, stamps ...string) time.Time {
	var latest time.Time
	for _, p := range stamps {
		if st, err := os.Stat(p); err == nil && st.ModTime().After(latest) {
			latest = st.ModTime()
		}
	}
	if !latest.IsZero() {
		return latest
	}
	if st, err := os.Stat(lists); err == nil {
		return st.ModTime()
	}
	return time.Time{}
}
