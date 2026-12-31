package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/logevents"
	"w3panel/internal/logview"
	"w3panel/internal/logwatch"
)

// logsCommands : lecture des journaux de la page Logs sans navigateur (lot J2).
func logsCommands() []*Command {
	return []*Command{
		{Name: "logs:query", Description: "wpanelctl logs:query [--since=1h] [--level=warning] [--service=nginx] [--domainName=www.domain.com] [--search='connection refused'] [--limit=100] [--all] [--count] [--json]", Profiles: root,
			Options: []Option{{Name: "since", Default: "1h"}, {Name: "level"}, {Name: "service"}, {Name: "domainName"}, {Name: "search"}, {Name: "limit", Default: "100"}, {Name: "all", Flag: true}, {Name: "count", Flag: true}, {Name: "json", Flag: true}},
			Run:     logsQuery},
		{Name: "logs:watch", Description: "wpanelctl logs:watch", Profiles: wpanel, Run: logsWatch},
	}
}

// logs : service de lecture (nil : construit sur DB et l'exécuteur des opérations de sites).
func (e *Env) logs() *logview.Service {
	if e.Logs == nil && e.Ops != nil {
		e.Logs = &logview.Service{DB: e.DB, Run: e.Ops.Run, Now: e.Now}
	}
	return e.Logs
}

// logsWatch crée les notifications des événements graves arrivés depuis le passage précédent
// (toutes les 5 minutes, réglage « Log events » de l'onglet Alerts).
func logsWatch(ctx context.Context, e *Env, _ *Input) int {
	unlock, ok, code := periodicLock(ctx, e, "logs-watch")
	if !ok {
		return code
	}
	defer unlock()
	s := e.logs()
	if s == nil || e.Alerts == nil {
		return e.Error(logwatch.Prefix + "system commands or alert settings are not available.")
	}
	st, err := e.Alerts.Load(ctx)
	if err != nil {
		return e.Error(logwatch.Prefix + err.Error())
	}
	subjects, err := (&logwatch.Watcher{DB: e.DB, Logs: s, Now: e.Now}).Check(ctx, st.LogEvents)
	for _, x := range subjects {
		e.Println(logwatch.Prefix + x)
	}
	if err != nil {
		return e.Error(logwatch.Prefix + err.Error())
	}
	return 0
}

// logsQuery affiche les derniers événements, du plus ancien au plus récent. --level : ce niveau et
// les plus graves ; --all : aussi les entrées de routine du système (sudo, cron, sessions).
func logsQuery(ctx context.Context, e *Env, in *Input) int {
	s := e.logs()
	if s == nil {
		return e.Error("System commands are not available.")
	}
	d, err := time.ParseDuration(in.Opt("since"))
	if err != nil || d <= 0 || d > logview.MaxRange {
		return e.Error("since: a duration of 168h at most is expected (30m, 24h).")
	}
	n, err := strconv.Atoi(in.Opt("limit"))
	if err != nil || n < 1 || n > logview.MaxPage {
		return e.Error(fmt.Sprintf("limit: a number from 1 to %d is expected.", logview.MaxPage))
	}
	f := logview.Filter{Since: e.Now().Add(-d), Service: in.Opt("service"), Search: in.Opt("search"), Limit: n, Quiet: !in.Has("all")}
	if v := in.Opt("level"); v != "" {
		i := slices.Index(logevents.Levels, logevents.Level(strings.ToUpper(v)))
		if i < 0 {
			return e.Error("level: debug, info, warning, error or critical is expected.")
		}
		f.Levels = logevents.Levels[i:]
	}
	sc := logview.Scope{System: true}
	if name := in.Opt("domainName"); name != "" {
		if sc.Site, err = s.SiteOf(ctx, name); err != nil {
			return e.Error(err.Error())
		}
		if sc.Site == nil {
			return e.Error("Site \"" + name + "\" does not exist.")
		}
	}
	if in.Has("count") {
		c, err := s.Counts(ctx, sc, f)
		if err != nil {
			return e.Error(err.Error())
		}
		for _, l := range logevents.Levels {
			fmt.Fprintf(e.Out, "%-8s %d\n", l, c.Levels[l])
		}
		if c.Partial {
			fmt.Fprintln(e.Out, "At least: the time limit was reached.")
		}
		return 0
	}
	p, err := s.Query(ctx, sc, f)
	if err != nil {
		return e.Error(err.Error())
	}
	slices.Reverse(p.Events)
	enc := json.NewEncoder(e.Out)
	enc.SetEscapeHTML(false)
	for i := range p.Events {
		x := &p.Events[i]
		if in.Has("json") {
			_ = enc.Encode(x)
			continue
		}
		where := x.Service
		if x.Site != "" {
			where += " " + x.Site
		}
		// Texte des journaux : jamais par Println, qui en retirerait des « balises ».
		fmt.Fprintf(e.Out, "%s %-8s [%s] %s\n", x.Timestamp.Local().Format("2006-01-02 15:04:05"), x.Level, where, x.Message)
	}
	for _, note := range []struct {
		show bool
		text string
	}{{p.Partial, "The time limit was reached: narrow the period or add a filter."}, {p.Archives, "Compressed archives of this period are not read."},
		{len(p.Failed) > 0, "Unreadable logs: " + strings.Join(p.Failed, ", ")}} {
		if note.show {
			fmt.Fprintln(e.Err, note.text)
		}
	}
	return 0
}
