package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"w3panel/internal/alerts"
	"w3panel/internal/logevents"
	"w3panel/internal/logread"
	"w3panel/internal/logview"
	"w3panel/internal/system"
)

// logRunner rend des événements fixes et garde la demande. Le verrou : avec un site, les journaux
// du serveur et ceux du compte sont lus en même temps.
type logRunner struct {
	mu   sync.Mutex
	req  logread.Request
	mode string
	end  logread.End
}

func (r *logRunner) Run(_ context.Context, c system.Cmd) (system.Result, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.req = logread.Request{}
	json.Unmarshal(c.Stdin, &r.req)
	r.mode = c.Args[0]
	enc := json.NewEncoder(c.Output)
	at := time.Date(2026, 12, 31, 11, 0, 0, 0, time.UTC)
	if r.mode == logread.ModeQuery {
		for i, m := range []string{"récent <b>gras</b>", "ancien"} {
			enc.Encode(logread.Line{Event: &logevents.Event{ID: "nginx-log/error.log|1", Timestamp: at.Add(-time.Duration(i) * time.Minute), Level: logevents.Error, Service: "nginx", Message: m}})
		}
	}
	enc.Encode(logread.Line{End: &r.end})
	return system.Result{}, nil
}

// logs:query : filtres transmis, ordre du plus ancien au plus récent, texte non modifié, options
// refusées, réservé à root.
func TestLogsQuery(t *testing.T) {
	h := newHarness(t)
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	h.db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2026-01-01 00:00:00', '2026-01-01 00:00:00', 'static', 'shop.test', '', 'shop', 0, 'Generic', 0, 0)`)
	r := &logRunner{}
	run := func(caller string, args ...string) (int, string, string) {
		var out, errw bytes.Buffer
		e := &Env{Out: &out, Err: &errw, In: strings.NewReader(""), DB: h.db, Caller: caller, Now: func() time.Time { return now }, AppName: "W3Panel CLI", Registry: Registry(),
			Logs: &logview.Service{DB: h.db, Run: r, Now: func() time.Time { return now }}}
		code := Run(ctx, e, append([]string{"logs:query"}, args...))
		return code, out.String(), errw.String()
	}
	r.end = logread.End{Archives: true}
	code, out, errw := run("root", "--since=2h", "--level=warning", "--service=nginx", "--search=connection refused", "--limit=5")
	if code != 0 || strings.Index(out, "ancien") > strings.Index(out, "récent") || !strings.Contains(out, "[nginx] récent <b>gras</b>\n") || !strings.Contains(errw, "Compressed archives") {
		t.Fatalf("%d %q %q", code, out, errw)
	}
	if q := r.req; !q.Since.Equal(now.Add(-2*time.Hour)) || len(q.Levels) != 3 || q.Service != "nginx" || q.Search != "connection refused" || q.Limit != 5 || !q.Quiet {
		t.Fatalf("demande : %+v", q)
	}
	r.end = logread.End{}
	if code, out, _ := run("root", "--json", "--all"); code != 0 || strings.Count(out, "\n") != 2 || !json.Valid([]byte(strings.SplitN(out, "\n", 2)[0])) || r.req.Quiet {
		t.Fatalf("json : %d %q", code, out)
	}
	r.end = logread.End{Counts: map[logevents.Level]int{logevents.Error: 7}, Partial: true}
	if code, out, _ := run("root", "--count", "--domainName=shop.test"); code != 0 || !strings.Contains(out, "ERROR    14\n") || !strings.Contains(out, "At least") {
		t.Fatalf("compteurs (root et compte du site) : %d %q", code, out)
	}
	for _, bad := range []string{"--since=200h", "--since=-1h", "--since=x", "--level=grave", "--limit=0", "--limit=501", "--domainName=absent.test"} {
		r.mode = ""
		if code, _, _ := run("root", bad); code != 1 || r.mode != "" {
			t.Errorf("%s : code %d, lecture %q", bad, code, r.mode)
		}
	}
	if code, out, errw := run("shop"); code != 1 || !strings.Contains(out+errw, "is not defined") {
		t.Errorf("compte ordinaire : %d %q", code, out+errw)
	}
}

// logs:watch : profil du panneau, réglage de l'onglet Alerts respecté.
func TestLogsWatch(t *testing.T) {
	h := newHarness(t)
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	r := &logRunner{end: logread.End{Cursors: map[string]string{"journal": "s=1"}}}
	al := &alerts.Service{DB: h.db, Now: func() time.Time { return now }}
	run := func(caller string) (int, string) {
		var out, errw bytes.Buffer
		e := &Env{Out: &out, Err: &errw, In: strings.NewReader(""), DB: h.db, Caller: caller, Now: func() time.Time { return now }, AppName: "W3Panel CLI", Registry: Registry(),
			Alerts: al, Logs: &logview.Service{DB: h.db, Run: r, Now: func() time.Time { return now }}}
		code := Run(ctx, e, []string{"logs:watch"})
		return code, out.String() + errw.String()
	}
	if code, out := run("wpanel"); code != 0 || r.mode != logread.ModeSince || len(r.req.Levels) != 1 || out != "" {
		t.Fatalf("par défaut : %d %q %+v", code, out, r.req)
	}
	if msgs, err := al.Save(ctx, alerts.Input{MinSeverity: 2, SMTPPort: 587, LogEvents: alerts.LogEventsOff}, false); err != nil || len(msgs) != 0 {
		t.Fatal(msgs, err)
	}
	r.mode = ""
	if code, _ := run("wpanel"); code != 0 || r.mode != "" {
		t.Errorf("désactivée : %d, lecture %q", code, r.mode)
	}
	if msgs, _ := al.Save(ctx, alerts.Input{MinSeverity: 2, SMTPPort: 587}, false); len(msgs) != 0 {
		t.Fatal(msgs)
	}
	if st, _ := al.Load(ctx); st.LogEvents != alerts.LogEventsOff {
		t.Errorf("réglage perdu par l'onglet SMTP : %q", st.LogEvents)
	}
	if msgs, _ := al.Save(ctx, alerts.Input{MinSeverity: 2, SMTPPort: 587, LogEvents: "tout"}, false); len(msgs) != 1 {
		t.Error("réglage inconnu accepté")
	}
	if code, _ := run("shop"); code != 1 {
		t.Error("compte ordinaire accepté")
	}
}
