package panel

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/lifecycle"
	"w3panel/internal/logevents"
	"w3panel/internal/logread"
	"w3panel/internal/logview"
	"w3panel/internal/notify"
	"w3panel/internal/system"
)

// logFake remplace w3panel-logread : événements fixes, demandes gardées.
type logFake struct {
	mu     sync.Mutex
	reqs   []logread.Request
	runs   []string
	events []logevents.Event
	end    logread.End
	err    error
	active int
	feed   chan logevents.Event // follow
}

func (f *logFake) Run(ctx context.Context, c system.Cmd) (system.Result, error) {
	in := c.Input
	if in == nil {
		in = strings.NewReader(string(c.Stdin))
	}
	line, _ := bufio.NewReader(in).ReadBytes('\n')
	var r logread.Request
	json.Unmarshal(line, &r)
	f.mu.Lock()
	f.reqs, f.runs = append(f.reqs, r), append(f.runs, c.As+" "+c.Args[0])
	f.active++
	events, end, err := f.events, f.end, f.err
	f.mu.Unlock()
	defer func() { f.mu.Lock(); f.active--; f.mu.Unlock() }()
	if err != nil {
		return system.Result{}, err
	}
	enc := json.NewEncoder(c.Output)
	if c.Args[0] == logread.ModeFollow {
		for {
			select {
			case <-ctx.Done():
				return system.Result{}, ctx.Err()
			case e := <-f.feed:
				if err := enc.Encode(logread.Line{Event: &e}); err != nil {
					return system.Result{}, err
				}
			}
		}
	}
	if c.Args[0] != logread.ModeCount && c.As == system.AsRoot {
		for i := range events {
			enc.Encode(logread.Line{Event: &events[i]})
		}
	}
	enc.Encode(logread.Line{End: &end})
	return system.Result{}, nil
}

func (f *logFake) last() logread.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reqs[len(f.reqs)-1]
}

func (f *logFake) count() (runs, active int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.runs), f.active
}

func logsEnv(t *testing.T) (*env, *logFake) {
	t.Helper()
	f := &logFake{feed: make(chan logevents.Event)}
	e := setupWith(t, func(p *Panel) { p.Tasks = lifecycle.New() })
	e.p.Logs = &logview.Service{DB: e.p.DB, Run: f, Now: e.p.Now}
	e.seedSite(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.login(t, "admin", "admin123!")
	return e, f
}

var logsTokenRe = regexp.MustCompile(`data-token="([^"]+)"`)

func (e *env) logsQuery(t *testing.T, token string, v url.Values) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/admin/logs/query", strings.NewReader(v.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-CSRF-Token", token)
	resp, err := e.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
		t.Fatalf("%d : %v", resp.StatusCode, err)
	}
	return resp.StatusCode, m
}

// Page, lecture et compteurs : filtres transmis, jeton exigé, refus dits à l'utilisateur.
func TestAdminLogs(t *testing.T) {
	e, f := logsEnv(t)
	resp, body := e.get(t, `/admin/logs?level=error-up&site=www.example.test&q=%22%3E%3Cscript%3Ex&period=24h`)
	if resp.StatusCode != 200 || resp.Header.Get("Content-Security-Policy") != ModernCSP {
		t.Fatalf("page : %d", resp.StatusCode)
	}
	for _, want := range []string{`<option value="error-up" selected>`, `<option value="www.example.test" selected>`, `<option value="24h" selected>`, `<a class="nav-item" href="/admin/logs" aria-current="page">`, `<option value="mariadb">`} {
		if !strings.Contains(body, want) {
			t.Errorf("page : %s absent", want)
		}
	}
	if strings.Contains(body, "<script>x") || !strings.Contains(body, "&lt;script&gt;x") {
		t.Error("recherche non échappée dans la page")
	}
	token := logsTokenRe.FindStringSubmatch(body)[1]
	f.events = []logevents.Event{{ID: "nginx-log/error.log|1:2:3", Timestamp: *e.now, Level: logevents.Error, Service: "nginx", Message: "<b>x</b>"}}
	f.end = logread.End{Archives: true, More: true, Cursors: map[string]string{"nginx-log/error.log": "1:2:3"}}
	code, m := e.logsQuery(t, token, url.Values{"level": {"error-up"}, "service": {"nginx"}, "q": {"refused"}, "period": {"6h"}, "request_id": {"abc"}, "category": {"web"}})
	if code != 200 || m["ok"] != true || len(m["events"].([]any)) != 1 || m["archives"] != true || m["cursor"] == "" {
		t.Fatalf("lecture : %d %v", code, m)
	}
	q := f.last()
	if len(q.Levels) != 2 || q.Service != "nginx" || q.Search != "refused" || q.RequestID != "abc" || q.Category != "web" || !q.Quiet || q.Until.Sub(q.Since) != 6*time.Hour || len(q.Cursors) != 0 {
		t.Errorf("demande : %+v", q)
	}
	// Page suivante : période et positions de la première, même plus tard.
	since := q.Since
	*e.now = e.now.Add(time.Hour)
	if code, _ := e.logsQuery(t, token, url.Values{"period": {"6h"}, "cursor": {m["cursor"].(string)}}); code != 200 || !f.last().Since.Equal(since) || f.last().Cursors["nginx-log/error.log"] != "1:2:3" {
		t.Errorf("page suivante : %d %+v", code, f.last())
	}
	// DEBUG et entrées de routine : sur demande seulement.
	e.logsQuery(t, token, url.Values{"routine": {"1"}})
	if q := f.last(); len(q.Levels) != 4 || q.Levels[0] != logevents.Info || q.Quiet {
		t.Errorf("par défaut : %+v", q)
	}
	runs, _ := f.count()
	if code, _ := e.logsQuery(t, "faux", url.Values{}); code != 403 {
		t.Errorf("sans jeton : %d", code)
	}
	now := *e.now
	for name, v := range map[string]url.Values{
		"niveau": {"level": {"grave"}}, "période": {"period": {"1y"}}, "site": {"site": {"absent.test"}}, "dates": {"period": {"custom"}, "from": {"x"}},
		"trop long": {"period": {"custom"}, "from": {now.AddDate(0, 0, -9).Format(localMinute)}, "to": {now.Format(localMinute)}},
		"futur":     {"period": {"custom"}, "from": {now.AddDate(0, 0, 1).Format(localMinute)}, "to": {now.AddDate(0, 0, 2).Format(localMinute)}},
		"position":  {"cursor": {"%%"}},
	} {
		if code, m := e.logsQuery(t, token, v); code != 400 || m["message"] == "" {
			t.Errorf("%s : %d %v", name, code, m)
		}
	}
	if n, _ := f.count(); n != runs {
		t.Error("lecture lancée malgré un refus")
	}
	f.err = errors.New("détail interne")
	if code, m := e.logsQuery(t, token, url.Values{}); code != 500 || strings.Contains(m["message"].(string), "interne") {
		t.Errorf("échec : %d %v", code, m)
	}
	f.err, f.end = nil, logread.End{Counts: map[logevents.Level]int{logevents.Error: 3}}
	if _, body := e.get(t, "/admin/logs/counts?level=critical"); !strings.Contains(body, `"ERROR":3`) || len(f.last().Levels) != 0 {
		t.Errorf("compteurs : %s", body)
	}
}

// Export : jeton, CSV sans formule, NDJSON, nom « partial », trace dans le journal d'audit.
func TestAdminLogsExport(t *testing.T) {
	e, f := logsEnv(t)
	_, body := e.get(t, "/admin/logs")
	token := logsTokenRe.FindStringSubmatch(body)[1]
	f.events = []logevents.Event{{ID: "a|1", Timestamp: *e.now, Level: logevents.Error, Service: "nginx", Message: "=HYPERLINK(\"http://x\")\nsuite", PID: 7}, {ID: "a|2", Timestamp: *e.now, Level: logevents.Info, Service: "cron", Message: "ok"}}
	resp, out := e.postForm(t, "/admin/logs/export", url.Values{"_token": {token}, "format": {"csv"}, "q": {"password=hunter2"}, "level": {"error"}})
	rows, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil || len(rows) != 3 || !strings.HasPrefix(rows[1][5], "'=HYPERLINK") || rows[1][9] != "7" || rows[2][9] != "" {
		t.Fatalf("csv : %v %q", err, out)
	}
	if d := resp.Header.Get("Content-Disposition"); !strings.HasSuffix(d, `.csv"`) || strings.Contains(d, "partial") {
		t.Errorf("nom : %s", d)
	}
	if f.last().Limit != logview.MaxExport {
		t.Errorf("limite : %d", f.last().Limit)
	}
	f.end.Partial = true
	resp, out = e.postForm(t, "/admin/logs/export", url.Values{"_token": {token}, "format": {"ndjson"}})
	if strings.Count(out, "\n") != 2 || !json.Valid([]byte(strings.SplitN(out, "\n", 2)[0])) || !strings.Contains(resp.Header.Get("Content-Disposition"), "-partial.ndjson") {
		t.Errorf("ndjson : %q %v", out, resp.Header)
	}
	var data string
	var n int
	e.p.DB.QueryRow(`SELECT COUNT(*), MIN(event_data) FROM event WHERE event_name = 'LOGS_EXPORT'`).Scan(&n, &data)
	if n != 2 || !strings.Contains(data, `"events":2`) {
		t.Errorf("audit : %d %s", n, data)
	}
	e.p.DB.QueryRow(`SELECT COUNT(*) FROM event WHERE event_data LIKE '%hunter2%'`).Scan(&n)
	if n != 0 {
		t.Error("secret cherché écrit dans le journal d'audit")
	}
	if resp, _ := e.postForm(t, "/admin/logs/export", url.Values{"format": {"csv"}}); resp.StatusCode != 403 {
		t.Errorf("sans jeton : %d", resp.StatusCode)
	}
	if resp, _ := e.postForm(t, "/admin/logs/export", url.Values{"_token": {token}, "format": {"exe"}}); resp.StatusCode != 302 {
		t.Errorf("format inconnu : %d", resp.StatusCode)
	}
}

// stream ouvre le flux et rend ses blocs SSE un par un.
func (e *env) stream(t *testing.T, query string, header http.Header) (*http.Response, func() string) {
	t.Helper()
	return e.openStream(t, "/admin/logs/stream?"+query, header)
}

func (e *env) openStream(t *testing.T, path string, header http.Header) (*http.Response, func() string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, e.srv.URL+path, nil)
	for k, v := range header {
		req.Header[k] = v
	}
	resp, err := e.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	br := bufio.NewReader(resp.Body)
	return resp, func() string {
		var b strings.Builder
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return b.String() + "<fin>"
			}
			if line == "\n" {
				return b.String()
			}
			b.WriteString(line)
		}
	}
}

func waitNoReader(t *testing.T, f *logFake) {
	t.Helper()
	for range 400 {
		if _, n := f.count(); n == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Error("lecture encore en cours après la fin du flux")
}

// Flux : événements, reprise, deux flux par compte, arrêt immédiat avec le panneau.
func TestAdminLogsStream(t *testing.T) {
	e, f := logsEnv(t)
	resp, next := e.stream(t, "level=error-up", http.Header{"Last-Event-Id": {"1700000000000"}})
	if resp.Header.Get("Content-Type") != "text/event-stream" || next() != "retry: 3000\n" {
		t.Fatalf("en-têtes : %v", resp.Header)
	}
	at := *e.now
	f.feed <- logevents.Event{ID: "a|1", Timestamp: at, Level: logevents.Error, Service: "nginx", Message: "l1\nl2"}
	if got := next(); !strings.HasPrefix(got, "id: ") || !strings.Contains(got, "event: log\ndata: {") || !strings.Contains(got, `l1\nl2`) || strings.Count(got, "\n") != 3 {
		t.Errorf("événement : %q", got)
	}
	if q := f.last(); len(q.Levels) != 2 {
		t.Errorf("filtres : %+v", q)
	}
	_, next2 := e.stream(t, "since="+itoa(at.Add(-time.Minute).UnixMilli()), nil)
	next2()
	for range 400 {
		if n, _ := f.count(); n == 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got, want := f.last().Since, at.Add(-time.Minute).Truncate(time.Millisecond).Add(-logStreamOverlap); !got.Equal(want) {
		t.Errorf("reprise à %v au lieu de %v", got, want)
	}
	if _, next3 := e.stream(t, "", nil); next3() != "event: end\ndata: busy\n" {
		t.Error("troisième flux du même compte accepté")
	}
	for _, q := range []string{"period=custom&from=2026-01-01T00:00&to=2026-01-02T00:00", "level=x"} {
		if resp, _ := e.stream(t, q, nil); resp.StatusCode != 400 {
			t.Errorf("%s : %d", q, resp.StatusCode)
		}
	}
	if resp, _ := e.stream(t, "", http.Header{"Sec-Fetch-Site": {"same-site"}}); resp.StatusCode != 403 {
		t.Errorf("autre site : %d", resp.StatusCode)
	}
	e.p.Tasks.Stop()
	if got := next(); got != "<fin>" { // sans « end » : le navigateur se reconnectera
		t.Errorf("arrêt du panneau : %q", got)
	}
	waitNoReader(t, f)
}

// Droits relus pendant le flux : compte désactivé, rôle changé, session finie.
func TestAdminLogsStreamAccess(t *testing.T) {
	for name, sql := range map[string]string{
		"compte désactivé": `UPDATE user SET status = 0 WHERE user_name = 'admin'`,
		"rôle changé":      `UPDATE user SET role = 'ROLE_USER' WHERE user_name = 'admin'`,
	} {
		t.Run(name, func(t *testing.T) {
			e, f := logsEnv(t)
			e.p.logTick = 20 * time.Millisecond
			_, next := e.stream(t, "", nil)
			next()
			if got := next(); got != ": ping\n" {
				t.Errorf("maintien : %q", got)
			}
			if _, err := e.p.DB.Exec(sql); err != nil {
				t.Fatal(err)
			}
			for range 200 {
				got := next()
				if got == ": ping\n" {
					continue
				}
				if got != "event: end\ndata: access\n" {
					t.Errorf("fin : %q", got)
				}
				break
			}
			waitNoReader(t, f)
		})
	}
	// Navigateur parti : le processus de lecture s'arrête.
	e, f := logsEnv(t)
	resp, next := e.stream(t, "", nil)
	next()
	resp.Body.Close()
	waitNoReader(t, f)
	// Lecture en échec : le navigateur n'insiste pas.
	// Sous le verrou : un lecteur tardif de la partie précédente peut encore lire ce champ.
	f.mu.Lock()
	f.err = errors.New("refus")
	f.mu.Unlock()
	_, next = e.stream(t, "", nil)
	next()
	if got := next(); got != "event: end\ndata: failed\n" {
		t.Errorf("échec : %q", got)
	}
}

// Lien d'une notification de la surveillance : montré, et ouvert dans le fuseau de l'utilisateur.
// Aucune autre adresse interne n'est acceptée.
func TestLogNotificationLink(t *testing.T) {
	e, _ := logsEnv(t)
	now := *e.now
	link := "/admin/logs?end=1798718162&level=critical&service=mariadb&start=1798718160"
	if _, err := notify.AddLinked(context.Background(), e.p.DB, notify.SeverityCritical, "Critical log events: mariadb", "x", link, now); err != nil {
		t.Fatal(err)
	}
	for i, bad := range []string{"/admin/user/delete/1", "/admin/logs", "//evil.test/admin/logs?", "javascript:alert(1)"} {
		notify.AddLinked(context.Background(), e.p.DB, notify.SeverityInfo, "autre "+itoa(int64(i)), "x", bad, now)
	}
	_, body := e.get(t, "/admin/notifications")
	if strings.Count(body, "Show in Logs") != 1 || !strings.Contains(body, `href="`+strings.ReplaceAll(link, "&", "&amp;")+`"`) || strings.Contains(body, "/admin/user/delete/1") || strings.Contains(body, "evil.test") {
		t.Error("liens des notifications")
	}
	e.p.DB.Exec(`UPDATE user SET timezone_id = (SELECT id FROM timezone WHERE name = 'Europe/Paris')`)
	_, body = e.get(t, link)
	for _, want := range []string{`name="from" value="2026-12-31T12:56"`, `name="to" value="2026-12-31T12:57"`, `<option value="custom" selected>`, `<option value="critical" selected>`, `name="service" value="mariadb"`} {
		if !strings.Contains(body, want) {
			t.Errorf("page ouverte par le lien : %s absent", want)
		}
	}
}

// Onglet Logs d'un site : un client lit les erreurs de son site, sous le compte de ce site, et rien
// d'autre : ni le système, ni un autre site, même en le demandant.
func TestSiteLogEvents(t *testing.T) {
	e, f := logsEnv(t)
	e.addSite(t, "www.other.test")
	id := e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "BBBBBBBBBBBBBBBB")
	if _, err := e.p.DB.Exec(`INSERT INTO user_sites (user_id, site_id) SELECT ?, id FROM site WHERE domain_name = 'www.example.test'`, id); err != nil {
		t.Fatal(err)
	}
	bob := e.otherClient()
	bob.login(t, "bob", "bob12345!")
	const base = "/site/www.example.test/logs"
	resp, body := bob.get(t, base+"/events?level=error")
	if resp.StatusCode != 200 || strings.Contains(body, "mariadb") || strings.Contains(body, `name="site"`) || strings.Contains(body, `name="category"`) || !strings.Contains(body, `data-query-url="`+base+`/query"`) {
		t.Fatalf("page : %d", resp.StatusCode)
	}
	if _, old := bob.get(t, base); !strings.Contains(old, base+"/events") || !strings.Contains(old, "data-logs") {
		t.Error("vue des fichiers sans lien vers les erreurs")
	}
	token := logsTokenRe.FindStringSubmatch(body)[1]
	send := func(path string, v url.Values) int {
		req, _ := http.NewRequest(http.MethodPost, e.srv.URL+path, strings.NewReader(v.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-CSRF-Token", token)
		resp, err := bob.c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := send(base+"/query", url.Values{"site": {"www.other.test"}, "service": {"php"}}); code != 200 {
		t.Errorf("lecture : %d", code)
	}
	bob.get(t, base+"/counts?site=www.other.test")
	if resp, _ := bob.postForm(t, base+"/export", url.Values{"_token": {token}, "format": {"csv"}}); resp.StatusCode != 200 {
		t.Errorf("export : %d", resp.StatusCode)
	}
	_, next := bob.openStream(t, base+"/stream", nil)
	next()
	for range 400 {
		if n, _ := f.count(); n == 4 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	f.mu.Lock()
	if strings.Join(f.runs, ",") != "example query,example count,example export,example follow" {
		t.Errorf("identités : %v", f.runs)
	}
	for _, r := range f.reqs {
		if r.Account != "" || len(r.Names) != 0 || len(r.Sources) != 0 {
			t.Errorf("demande : %+v", r)
		}
	}
	f.mu.Unlock()
	// Autre site et tout le serveur : refusés, sans aucune lecture.
	for _, path := range []string{"/site/www.other.test/logs", "/admin/logs"} {
		if code := send(path+"/query", nil); code == 200 {
			t.Errorf("%s/query : accepté", path)
		}
		for _, x := range []string{"/counts", "/stream", "/events"} {
			if resp, _ := bob.get(t, path+x); resp.StatusCode == 200 {
				t.Errorf("%s%s : accepté", path, x)
			}
		}
		if resp, _ := bob.postForm(t, path+"/export", url.Values{"_token": {token}, "format": {"csv"}}); resp.StatusCode == 200 {
			t.Errorf("%s/export : accepté", path)
		}
	}
	if n, _ := f.count(); n != 4 {
		t.Errorf("lectures lancées malgré les refus : %d", n)
	}
	var data string
	e.p.DB.QueryRow(`SELECT event_data FROM event WHERE event_name = 'LOGS_EXPORT'`).Scan(&data)
	if !strings.Contains(data, "www.example.test") {
		t.Errorf("audit : %s", data)
	}
}

// Accès retiré pendant le flux d'un site.
func TestSiteLogStreamAccessRemoved(t *testing.T) {
	e, f := logsEnv(t)
	e.p.logTick = 20 * time.Millisecond
	id := e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "BBBBBBBBBBBBBBBB")
	e.p.DB.Exec(`INSERT INTO user_sites (user_id, site_id) SELECT ?, id FROM site WHERE domain_name = 'www.example.test'`, id)
	bob := e.otherClient()
	bob.login(t, "bob", "bob12345!")
	_, next := bob.openStream(t, "/site/www.example.test/logs/stream", nil)
	next()
	if got := next(); got != ": ping\n" {
		t.Fatalf("maintien : %q", got)
	}
	e.p.DB.Exec(`DELETE FROM user_sites`)
	for range 200 {
		if got := next(); got != ": ping\n" {
			if got != "event: end\ndata: access\n" {
				t.Errorf("fin : %q", got)
			}
			break
		}
	}
	waitNoReader(t, f)
}
