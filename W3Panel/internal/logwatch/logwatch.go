// Package logwatch prévient l'administrateur des événements graves des journaux (page Logs,
// todo_logs-structures.md, lot J5b).
//
// « wpanelctl logs:watch » (cron, toutes les 5 minutes) lit ce qui est arrivé depuis le passage
// précédent et crée une notification par service, jamais une par ligne. L'envoi par e-mail et
// webhook, la gravité minimale et l'intervalle de rappel sont ceux de l'onglet Alerts
// (internal/notify, internal/alerts).
//
// Une ligne de journal est un fait, pas un état : il n'y a pas de message « Resolved ». Les pannes
// de service restent suivies par monitor:check.
package logwatch

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"w3panel/internal/alerts"
	"w3panel/internal/logevents"
	"w3panel/internal/logread"
	"w3panel/internal/notify"
	"w3panel/internal/store"
)

const (
	// StateKey : positions du dernier passage (table config).
	StateKey = "w3panel_log_watch"
	// ErrorThreshold erreurs d'un même service en Window : une notification.
	ErrorThreshold = 10
	Window         = 5 * time.Minute
	// MaxGap : après un long arrêt, la lecture ne remonte pas plus loin (comme alerts.MaxAge).
	MaxGap = time.Hour
	// limit : événements lus par passage ; la suite l'est au passage suivant.
	limit      = 5000
	maxExcerpt = 300
	// Prefix : début des lignes écrites par la commande, que la surveillance ignore.
	Prefix = "logs:watch: "
)

// Reader : lecture des journaux du système (logview.Service).
type Reader interface {
	Since(ctx context.Context, r logread.Request) ([]logevents.Event, logread.End, error)
}

// Watcher : un passage.
type Watcher struct {
	DB   *store.DB
	Logs Reader
	Now  func() time.Time
}

type state struct {
	At      time.Time         `json:"at"`
	Cursors map[string]string `json:"cursors,omitempty"`
}

// sources : journaux du système, sauf SSH : les tentatives venues d'Internet y écrivent des erreurs
// sans arrêt, et Login Protection les traite.
func sources() []string {
	var out []string
	for _, s := range logevents.Sources() {
		if s.Scope == logevents.System && s.Service != "ssh" {
			out = append(out, s.ID)
		}
	}
	return out
}

// Ignored : événement qui ne prévient jamais.
func Ignored(e *logevents.Event) bool {
	switch {
	case e.Metadata["uid"] != "":
		// Écrit par un compte ordinaire (« logger -p crit » suffit) : un client pourrait envoyer des
		// alertes à l'administrateur.
		return true
	case e.Service == "ssh":
		return true // sshd hors de son unité
	case e.Service == "postgresql" && e.Level == logevents.Error:
		return true // requête fausse d'un client de la base, pas une panne du serveur
	case e.Metadata["composant"] == alerts.LogComponent, strings.HasPrefix(e.Message, Prefix), strings.HasPrefix(e.Message, "alerts: "), strings.HasPrefix(e.Message, "heartbeat: "):
		return true // envoi des alertes et cette commande : pas de boucle
	}
	return false
}

// Check fait un passage et rend les sujets des notifications créées. mode : alerts.LogEvents*.
func (w *Watcher) Check(ctx context.Context, mode string) ([]string, error) {
	if mode == alerts.LogEventsOff {
		// Positions oubliées : à la remise en marche, rien d'ancien n'est signalé.
		_, err := w.DB.ExecContext(ctx, `DELETE FROM config WHERE "key" = ?`, StateKey)
		return nil, err
	}
	now := w.Now()
	st, err := w.load(ctx)
	if err != nil {
		return nil, err
	}
	since := now.Add(-Window) // premier passage
	if !st.At.IsZero() && !st.At.After(now) {
		// Marge : entrées arrivées en retard dans un journal ; les positions évitent les doublons.
		if since = st.At.Add(-Window); since.Before(now.Add(-MaxGap)) {
			since = now.Add(-MaxGap)
		}
	}
	req := logread.Request{Sources: sources(), Since: since, Limit: limit, Cursors: st.Cursors, Levels: []logevents.Level{logevents.Critical}}
	if mode == alerts.LogEventsError {
		req.Levels = append(req.Levels, logevents.Error)
	}
	events, end, err := w.Logs.Since(ctx, req)
	if errors.Is(err, logread.ErrRequest) && len(st.Cursors) > 0 {
		req.Cursors = nil // positions d'une autre version : reprise à la date
		events, end, err = w.Logs.Since(ctx, req)
	}
	if err != nil {
		return nil, err
	}
	created, err := w.report(ctx, events, now)
	if err != nil {
		return created, err // positions gardées : le passage suivant reprend ; notify évite les doublons
	}
	return created, w.save(ctx, state{At: now, Cursors: end.Cursors})
}

// report regroupe les événements par service et crée les notifications.
func (w *Watcher) report(ctx context.Context, events []logevents.Event, now time.Time) ([]string, error) {
	type group struct {
		level  logevents.Level
		name   string
		events []logevents.Event
	}
	var groups []*group
	for _, e := range events {
		if Ignored(&e) {
			continue
		}
		i := slices.IndexFunc(groups, func(g *group) bool { return g.level == e.Level && g.name == e.Service })
		if i < 0 {
			groups = append(groups, &group{level: e.Level, name: e.Service})
			i = len(groups) - 1
		}
		groups[i].events = append(groups[i].events, e)
	}
	var created []string
	for _, g := range groups {
		slices.SortStableFunc(g.events, func(a, b logevents.Event) int { return a.Timestamp.Compare(b.Timestamp) })
		severity, subject := notify.SeverityCritical, "Critical log events: "+g.name
		if g.level != logevents.Critical {
			if !burst(g.events) {
				continue
			}
			severity, subject = notify.SeverityWarning, "Repeated log errors: "+g.name
		}
		first, last := g.events[0], g.events[len(g.events)-1]
		msg := fmt.Sprintf("%d event(s) between %s and %s (UTC).\nLatest: %s", len(g.events), first.Timestamp.UTC().Format("2006-01-02 15:04:05"), last.Timestamp.UTC().Format("15:04:05"), excerpt(last.Message))
		q := url.Values{"level": {strings.ToLower(string(g.level))}, "service": {g.name},
			"start": {strconv.FormatInt(first.Timestamp.Unix(), 10)}, "end": {strconv.FormatInt(last.Timestamp.Unix(), 10)}}
		ok, err := notify.AddLinked(ctx, w.DB, severity, subject, msg, "/admin/logs?"+q.Encode(), now)
		if err != nil {
			return created, err
		}
		if ok {
			created = append(created, subject)
		}
	}
	return created, nil
}

// burst : ErrorThreshold événements (triés) en moins de Window.
func burst(events []logevents.Event) bool {
	for i := ErrorThreshold - 1; i < len(events); i++ {
		if events[i].Timestamp.Sub(events[i-ErrorThreshold+1].Timestamp) <= Window {
			return true
		}
	}
	return false
}

// excerpt : début du message, sur une ligne (les secrets y sont déjà masqués).
func excerpt(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= maxExcerpt {
		return s
	}
	n := maxExcerpt
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

func (w *Watcher) load(ctx context.Context) (state, error) {
	var st state
	var raw string
	err := w.DB.QueryRowContext(ctx, `SELECT value FROM config WHERE "key" = ?`, StateKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return st, nil
	}
	if err == nil && json.Unmarshal([]byte(raw), &st) != nil {
		st = state{} // illisible : comme un premier passage
	}
	return st, err
}

func (w *Watcher) save(ctx context.Context, st state) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	_, err = w.DB.ExecContext(ctx, `INSERT INTO config ("key", value) VALUES (?, ?) ON CONFLICT("key") DO UPDATE SET value = excluded.value`, StateKey, string(b))
	return err
}
