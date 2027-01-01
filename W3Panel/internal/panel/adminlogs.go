package panel

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/logevents"
	"w3panel/internal/logview"
	"w3panel/internal/session"
	"w3panel/internal/site"
	"w3panel/internal/web"
)

// Journaux structurés (todo_logs-structures.md, lots J3 à J7) : page Logs de l'administration, tout le
// serveur, et onglet Logs d'un site, ses seules erreurs nginx et PHP, lues sous son compte. La portée
// vient de l'adresse et des droits (logTarget), jamais d'un filtre.
//
// La page est vide au chargement ; web/src/logviewer.js demande les événements. La page suivante se
// demande en POST : sa position (une par journal) peut dépasser la longueur d'une adresse.

const (
	logsPath = "/admin/logs"
	logsCSRF = "admin-logs"
	// EventLogsExport : export des journaux, dans le journal d'audit.
	EventLogsExport = "LOGS_EXPORT"
)

// registerAdminLogPages : page Logs et vue « Errors » de l'onglet Logs d'un site.
func (p *Panel) registerAdminLogPages(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/logs", p.adminLogs)
	mux.HandleFunc("POST /admin/logs/query", p.logsQuery)
	mux.HandleFunc("GET /admin/logs/counts", p.logsCounts)
	mux.HandleFunc("GET /admin/logs/stream", p.logsStream)
	mux.HandleFunc("POST /admin/logs/export", p.logsExport)
	mux.HandleFunc("GET /site/{domainName}/logs/events", p.siteLogEvents)
	mux.HandleFunc("POST /site/{domainName}/logs/query", p.logsQuery)
	mux.HandleFunc("GET /site/{domainName}/logs/counts", p.logsCounts)
	mux.HandleFunc("GET /site/{domainName}/logs/stream", p.logsStream)
	mux.HandleFunc("POST /site/{domainName}/logs/export", p.logsExport)
}

// logTarget rend le site de l'adresse, auquel l'utilisateur a accès, ou nil pour tout le serveur
// (administrateur seulement). Faux : la réponse est déjà écrite.
func (p *Panel) logTarget(w http.ResponseWriter, r *http.Request) (*site.Site, bool) {
	if r.PathValue("domainName") != "" {
		return p.loadSite(w, r)
	}
	// La zone /admin est déjà réservée aux administrateurs ; contrôle refait ici : un journal du
	// système mêle tous les sites.
	if u := CurrentUser(r.Context()); u == nil || !u.IsAdmin() {
		p.denied(w, r)
		return nil, false
	}
	return nil, true
}

// logView : service de lecture (Logs, ou construit à la demande avec System).
func (p *Panel) logView() *logview.Service {
	p.logsOnce.Do(func() {
		if p.Logs == nil {
			p.Logs = &logview.Service{DB: p.DB, Run: p.System, Now: p.Now}
		}
	})
	return p.Logs
}

// logPeriods : périodes proposées ; « custom » s'y ajoute.
var logPeriods = []struct {
	Key, Label string
	D          time.Duration
}{
	{"15m", "Last 15 minutes", 15 * time.Minute}, {"1h", "Last hour", time.Hour}, {"6h", "Last 6 hours", 6 * time.Hour},
	{"24h", "Last 24 hours", 24 * time.Hour}, {"7d", "Last 7 days", logview.MaxRange},
}

const logCustomPeriod, logDefaultPeriod = "custom", "1h"

// logLevelChoices : choix du filtre de niveau. DEBUG n'est montré que s'il est demandé.
var logLevelChoices = []struct {
	Key, Label string
	Levels     []logevents.Level
}{
	{"", "All levels", logevents.Levels[1:]}, {"warning-up", "Warning and above", logevents.Levels[2:]}, {"error-up", "Error and above", logevents.Levels[3:]},
	{"critical", "Critical", logevents.Levels[4:]}, {"error", "Error", logevents.Levels[3:4]}, {"warning", "Warning", logevents.Levels[2:3]},
	{"info", "Info", logevents.Levels[1:2]}, {"debug", "Debug", logevents.Levels[:1]},
}

// logFilterError : filtre refusé, message destiné à l'utilisateur.
type logFilterError string

func (e logFilterError) Error() string { return string(e) }

// logFilter lit les filtres de la page (adresse ou formulaire). live : la période suit l'heure.
// only : site de la vue ; le filtre « site » ne sert alors pas.
func (p *Panel) logFilter(ctx context.Context, q url.Values, loc *time.Location, only *site.Site) (sc logview.Scope, f logview.Filter, live bool, err error) {
	sc = logview.Scope{System: only == nil, Site: only}
	f = logview.Filter{Service: strings.TrimSpace(q.Get("service")), Category: q.Get("category"), Search: strings.TrimSpace(q.Get("q")),
		RequestID: strings.TrimSpace(q.Get("request_id")), Quiet: q.Get("routine") != "1"}
	i := slices.IndexFunc(logLevelChoices, func(c struct {
		Key, Label string
		Levels     []logevents.Level
	}) bool {
		return c.Key == q.Get("level")
	})
	if i < 0 {
		return sc, f, false, logFilterError("Unknown level.")
	}
	f.Levels = logLevelChoices[i].Levels
	switch period := q.Get("period"); period {
	case logCustomPeriod:
		from, err1 := time.ParseInLocation(localMinute, q.Get("from"), loc)
		to, err2 := time.ParseInLocation(localMinute, q.Get("to"), loc)
		if err1 != nil || err2 != nil || !from.Before(to) {
			return sc, f, false, logFilterError("The start of the period must be before its end.")
		}
		if to.Sub(from) > logview.MaxRange {
			return sc, f, false, logFilterError("The period cannot exceed 7 days.")
		}
		if from.After(p.Now()) {
			return sc, f, false, logFilterError("The period is in the future.")
		}
		f.Since, f.Until = from, to
	default:
		if period == "" {
			period = logDefaultPeriod
		}
		for _, x := range logPeriods {
			if x.Key == period {
				f.Since, live = p.Now().Add(-x.D), true
			}
		}
		if !live {
			return sc, f, false, logFilterError("Unknown period.")
		}
	}
	if name := q.Get("site"); name != "" && only == nil {
		s, err := p.logView().SiteOf(ctx, name)
		if err != nil {
			return sc, f, live, err
		}
		if s == nil {
			return sc, f, live, logFilterError("This site no longer exists.")
		}
		sc.Site = s
	}
	return sc, f, live, nil
}

// adminLogs : la page. Les filtres sont dans son adresse.
func (p *Panel) adminLogs(w http.ResponseWriter, r *http.Request) {
	var sites []any
	rows, err := p.DB.QueryContext(r.Context(), `SELECT domain_name FROM site ORDER BY domain_name`)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	defer rows.Close()
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			p.renderInternalError(w, r, err)
			return
		}
		sites = append(sites, d)
	}
	if err := rows.Err(); err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	form, services := p.logForm(r, nil)
	p.render(w, r, "Admin/Logs/index.html.twig", map[string]any{"sites": sites, "services": services, "categories": logevents.Categories,
		"levels": logChoices(), "periods": logPeriodChoices(), "form": form, "timezone": p.userLocation(r).String(), "logs": map[string]any{"base": logsPath, "site": false}})
}

func siteLogsPath(s *site.Site) string { return "/site/" + s.DomainName + "/logs/events" }

// siteLogEvents : vue « Errors » de l'onglet Logs d'un site.
func (p *Panel) siteLogEvents(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	form, services := p.logForm(r, s)
	p.render(w, r, "Frontend/Site/log-events.html.twig", map[string]any{"site": siteMap(s, nil), "services": services,
		"levels": logChoices(), "periods": logPeriodChoices(), "form": form, "timezone": p.userLocation(r).String(),
		"logs": map[string]any{"base": "/site/" + s.DomainName + "/logs", "page": siteLogsPath(s), "site": true}})
}

func logChoices() (out []any) {
	for _, l := range logLevelChoices {
		out = append(out, []any{l.Key, l.Label})
	}
	return out
}

func logPeriodChoices() (out []any) {
	for _, x := range logPeriods {
		out = append(out, []any{x.Key, x.Label})
	}
	return out
}

// logForm : filtres de l'adresse et services proposés (only : ceux d'un site).
func (p *Panel) logForm(r *http.Request, only *site.Site) (form map[string]any, services []any) {
	for _, s := range logevents.Sources() {
		if (only == nil || s.Scope == logevents.Site) && s.Service != "" && s.ID != "module" && (only == nil || only.Type != site.TypeReverseProxy || s.Service != "php") && !slices.Contains(services, any(s.Service)) {
			services = append(services, s.Service)
		}
	}
	loc := p.userLocation(r)
	now := p.Now().In(loc)
	q := r.URL.Query()
	form = map[string]any{"period": logDefaultPeriod, "from": now.Add(-time.Hour).Format(localMinute), "to": now.Format(localMinute)}
	for _, k := range []string{"q", "level", "service", "category", "site", "request_id", "routine"} {
		form[k] = q.Get(k)
	}
	for _, k := range []string{"period", "from", "to"} {
		if v := q.Get(k); v != "" {
			form[k] = v
		}
	}
	// Lien d'une notification : heures UNIX, le fuseau de celui qui l'ouvrira n'étant pas connu.
	start, ok1 := unixParam(q.Get("start"))
	end, ok2 := unixParam(q.Get("end"))
	if ok1 && ok2 {
		form["period"] = logCustomPeriod
		form["from"], form["to"] = time.Unix(start, 0).In(loc).Format(localMinute), time.Unix(end, 0).In(loc).Add(time.Minute).Format(localMinute)
	}
	return form, services
}

// logsFailure répond à une lecture refusée ou en échec.
func (p *Panel) logsFailure(w http.ResponseWriter, r *http.Request, err error) {
	var fe logFilterError
	status, msg := http.StatusInternalServerError, "The logs could not be read."
	switch {
	case r.Context().Err() != nil:
		return // navigateur parti
	case errors.As(err, &fe):
		status, msg = http.StatusBadRequest, string(fe)
	case errors.Is(err, logview.ErrFilter):
		status, msg = http.StatusBadRequest, "A filter is not valid."
	case errors.Is(err, logview.ErrBusy):
		status, msg = http.StatusServiceUnavailable, "Too many log searches are running. Try again in a few seconds."
	default:
		web.LoggerFrom(r.Context()).Error("lecture des journaux", "erreur", err)
	}
	writeJSONStatus(w, status, map[string]any{"ok": false, "message": p.translator(r)(msg)})
}

// logsQuery : une page d'événements (POST, jeton en en-tête). cursor : page suivante.
func (p *Panel) logsQuery(w http.ResponseWriter, r *http.Request) {
	only, ok := p.logTarget(w, r)
	if !ok {
		return
	}
	if !session.From(r.Context()).ValidCSRF(logsCSRF, r.Header.Get("X-CSRF-Token")) {
		writeJSONStatus(w, http.StatusForbidden, map[string]any{"ok": false, "message": "The CSRF token is invalid."})
		return
	}
	if err := r.ParseForm(); err != nil {
		p.logsFailure(w, r, logview.ErrFilter)
		return
	}
	sc, f, _, err := p.logFilter(r.Context(), r.PostForm, p.userLocation(r), only)
	if err != nil {
		p.logsFailure(w, r, err)
		return
	}
	f.Cursor = r.PostForm.Get("cursor")
	page, err := p.logView().Query(r.Context(), sc, f)
	if err != nil {
		p.logsFailure(w, r, err)
		return
	}
	if page.Events == nil {
		page.Events = []logevents.Event{}
	}
	writeJSON(w, map[string]any{"ok": true, "events": page.Events, "cursor": page.Cursor, "partial": page.Partial, "archives": page.Archives,
		"failed": len(page.Failed) > 0, "until": page.Until})
}

// logsCounts : événements par niveau, sans tenir compte du filtre de niveau.
func (p *Panel) logsCounts(w http.ResponseWriter, r *http.Request) {
	only, ok := p.logTarget(w, r)
	if !ok {
		return
	}
	sc, f, _, err := p.logFilter(r.Context(), r.URL.Query(), p.userLocation(r), only)
	if err != nil {
		p.logsFailure(w, r, err)
		return
	}
	c, err := p.logView().Counts(r.Context(), sc, f)
	if err != nil {
		p.logsFailure(w, r, err)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "counts": c.Levels, "partial": c.Partial})
}

// logsExport : événements des filtres en cours, en NDJSON ou en CSV (POST, jeton), tracé dans
// le journal d'audit. Export incomplet (nombre, taille, délai ou archives) : le nom du fichier le dit.
func (p *Panel) logsExport(w http.ResponseWriter, r *http.Request) {
	only, ok := p.logTarget(w, r)
	if !ok || !p.tokenOK(w, r, logsCSRF) {
		return
	}
	home := logsPath
	if only != nil {
		home = siteLogsPath(only)
	}
	back := func(msg string) {
		session.From(r.Context()).AddFlash("danger", p.translator(r)(msg))
		http.Redirect(w, r, home, http.StatusFound)
	}
	format := r.PostForm.Get("format")
	if format != "csv" && format != "ndjson" {
		back("Unknown export format.")
		return
	}
	loc := p.userLocation(r)
	sc, f, _, err := p.logFilter(r.Context(), r.PostForm, loc, only)
	var page logview.Page
	if err == nil {
		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Now().Add(5 * time.Minute))
		_ = rc.SetWriteDeadline(time.Now().Add(5 * time.Minute))
		f.Limit = logview.MaxExport
		page, err = p.logView().Export(r.Context(), sc, f)
	}
	if err != nil {
		var fe logFilterError
		switch {
		case errors.As(err, &fe):
			back(string(fe))
		case errors.Is(err, logview.ErrFilter):
			back("A filter is not valid.")
		case errors.Is(err, logview.ErrBusy):
			back("Too many log searches are running. Try again in a few seconds.")
		default:
			web.LoggerFrom(r.Context()).Error("export des journaux", "erreur", err)
			back("The logs could not be read.")
		}
		return
	}
	partial := page.Partial || page.Archives || page.Cursor != "" || len(page.Failed) > 0
	data := map[string]any{"format": format, "events": len(page.Events), "partial": partial, "since": f.Since.UTC().Format(time.RFC3339), "until": page.Until.UTC().Format(time.RFC3339)}
	for _, k := range []string{"level", "service", "category", "site", "request_id", "q"} {
		if v := r.PostForm.Get(k); v != "" {
			data[k] = logevents.Mask(v)
		}
	}
	if only != nil {
		data["site"] = only.DomainName
	}
	p.audit(r, EventLogsExport, data)
	name := "w3panel-logs-" + p.Now().In(loc).Format("2006-01-02-150405")
	if partial {
		name += "-partial"
	}
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Disposition", `attachment; filename="`+name+"."+format+`"`)
	if format == "csv" {
		h.Set("Content-Type", "text/csv; charset=utf-8")
		_ = writeLogsCSV(w, page.Events)
		return
	}
	h.Set("Content-Type", "application/x-ndjson")
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	for i := range page.Events {
		if enc.Encode(&page.Events[i]) != nil {
			return
		}
	}
}

// writeLogsCSV écrit les événements en CSV. Le texte d'un journal vient souvent d'un visiteur : une
// cellule qu'un tableur prendrait pour une formule est précédée d'une apostrophe.
func writeLogsCSV(w io.Writer, events []logevents.Event) error {
	c := csv.NewWriter(w)
	_ = c.Write([]string{"timestamp", "level", "service", "category", "site", "message", "source", "request_id", "process", "pid", "line", "metadata", "stack"})
	num := func(n int) string {
		if n == 0 {
			return ""
		}
		return strconv.Itoa(n)
	}
	for i := range events {
		e := &events[i]
		meta := ""
		if len(e.Metadata) > 0 {
			b, _ := json.Marshal(e.Metadata)
			meta = string(b)
		}
		row := []string{e.Timestamp.UTC().Format("2006-01-02T15:04:05.000Z"), string(e.Level), e.Service, e.Category, e.Site, e.Message, e.Source, e.RequestID, e.Process, num(e.PID), num(e.Line), meta, e.Stack}
		for j, v := range row {
			if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
				row[j] = "'" + v
			}
		}
		if err := c.Write(row); err != nil {
			return err
		}
	}
	c.Flush()
	return c.Error()
}

// Temps réel (SSE).
const (
	maxLogStreams     = 10
	maxLogStreamsUser = 2
	logStreamPing     = 15 * time.Second
	logStreamRecheck  = 30 * time.Second
	// logStreamOverlap : reprise un peu avant le dernier événement reçu, les journaux n'arrivant pas
	// tous dans l'ordre ; le navigateur écarte les événements qu'il a déjà.
	logStreamOverlap = 5 * time.Second
)

// logStreamCount : flux ouverts, par compte.
type logStreamCount struct {
	mu    sync.Mutex
	users map[int64]int
	total int
}

func (c *logStreamCount) acquire(user int64, admin bool) (func(), bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	limit := maxLogStreams
	if !admin {
		limit -= maxLogStreamsUser // les clients ne prennent pas toutes les places
	}
	if c.total >= limit || c.users[user] >= maxLogStreamsUser {
		return nil, false
	}
	if c.users == nil {
		c.users = map[int64]int{}
	}
	c.users[user]++
	c.total++
	return func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.total--
		if c.users[user]--; c.users[user] == 0 {
			delete(c.users, user)
		}
	}, true
}

// logsStillAllowed refait le contrôle d'un flux ouvert : session, compte, rôle ou accès au site.
func (p *Panel) logsStillAllowed(r *http.Request, only *site.Site) bool {
	u := p.liveUser(r)
	if u == nil {
		return false
	}
	if only == nil {
		return u.IsAdmin()
	}
	return p.siteStillAllowed(r.Context(), u, only.ID, only.DomainName, only.User)
}

// siteStillAllowed : le site existe toujours, sous le même nom et le même compte, et u y a accès.
func (p *Panel) siteStillAllowed(ctx context.Context, u *account.User, id int64, domain, user string) bool {
	repo := site.Repo{DB: p.DB}
	s, err := repo.ByID(ctx, id)
	if err != nil || s == nil || s.DomainName != domain || s.User != user {
		return false
	}
	ok, err := repo.CanAccess(ctx, u, s)
	return err == nil && ok
}

// liveUser relit la session et le compte d'une requête qui dure ; nil : session finie, compte
// supprimé ou désactivé.
func (p *Panel) liveUser(r *http.Request) *account.User {
	ctx := r.Context()
	u := CurrentUser(ctx)
	if u == nil || p.Sessions == nil {
		return nil
	}
	c, err := r.Cookie(session.Name(p.Secure))
	if err != nil {
		return nil
	}
	s, err := p.Sessions.Load(ctx, c.Value)
	if err != nil || s == nil || s.UserID != u.ID || s.MFAPending {
		return nil
	}
	acct, err := account.Repo{DB: p.DB}.ByID(ctx, u.ID)
	if err != nil || acct == nil || !acct.Active {
		return nil
	}
	return acct
}

// logsStream : nouveaux événements, en SSE. Reprise à Last-Event-ID (heure du dernier événement
// envoyé), à défaut au paramètre since. Événements : « log », « dropped » (nombre d'omis) et « end »
// (raison ; le navigateur ne doit pas se reconnecter). Une fin sans « end » (arrêt du panneau, une
// heure écoulée) laisse le navigateur se reconnecter.
func (p *Panel) logsStream(w http.ResponseWriter, r *http.Request) {
	// Un site hébergé sous le même domaine que le panneau est « same-site » : son code pourrait
	// ouvrir des flux avec le cookie de l'administrateur, sans pouvoir les lire.
	if v := r.Header.Get("Sec-Fetch-Site"); v != "" && v != "same-origin" {
		http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
		return
	}
	only, ok := p.logTarget(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	sc, f, live, err := p.logFilter(r.Context(), q, p.userLocation(r), only)
	if err == nil && !live {
		err = logFilterError("Live mode needs a period that ends now.")
	}
	if err != nil {
		p.logsFailure(w, r, err)
		return
	}
	f.Since = p.Now()
	at := q.Get("since")
	if v := r.Header.Get("Last-Event-ID"); v != "" {
		at = v
	}
	if n, err := strconv.ParseInt(at, 10, 64); err == nil {
		f.Since = time.UnixMilli(n).Add(-logStreamOverlap)
	}
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{}) // une échéance de lecture passée annulerait la requête
	send := func(text string) bool {
		_ = rc.SetWriteDeadline(time.Now().Add(30 * time.Second))
		if _, err := io.WriteString(w, text); err != nil {
			return false
		}
		return rc.Flush() == nil
	}
	end := func(reason string) { send("event: end\ndata: " + reason + "\n\n") }
	u := CurrentUser(r.Context())
	release, ok := p.logStreams.acquire(u.ID, u.IsAdmin())
	if !ok {
		end("busy")
		return
	}
	defer release()
	if !send("retry: 3000\n\n") {
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	out := make(chan string, 256)
	failed := make(chan error, 1)
	began := time.Now()
	go func() {
		defer close(out)
		last := f.Since
		failed <- p.logView().Follow(ctx, sc, f, func(e *logevents.Event, dropped int) error {
			var b bytes.Buffer
			if e != nil {
				if e.Timestamp.After(last) {
					last = e.Timestamp
				}
				j, err := json.Marshal(e) // une ligne : les sauts de ligne sont échappés
				if err != nil {
					return err
				}
				fmt.Fprintf(&b, "id: %d\nevent: log\ndata: %s\n\n", last.UnixMilli(), j)
			} else {
				fmt.Fprintf(&b, "event: dropped\ndata: %d\n\n", dropped)
			}
			select {
			case out <- b.String():
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	}()
	// La lecture est finie avant de rendre la main : aucun processus ne survit à la requête.
	defer func() {
		cancel()
		for range out {
		}
	}()
	var stopping <-chan struct{}
	if p.Tasks != nil {
		stopping = p.Tasks.Stopping()
	}
	ping, recheck := time.NewTicker(p.logEvery(logStreamPing)), time.NewTicker(p.logEvery(logStreamRecheck))
	defer ping.Stop()
	defer recheck.Stop()
	for {
		select {
		case text, open := <-out:
			if !open {
				// Une heure écoulée : le navigateur se reconnecte. Échec dès le départ : inutile
				// d'essayer toutes les 3 secondes.
				err := <-failed
				if ctx.Err() == nil && time.Since(began) < time.Minute {
					web.LoggerFrom(r.Context()).Error("suivi des journaux", "erreur", err)
					end("failed")
				}
				return
			}
			if !send(text) {
				return
			}
		case <-ping.C:
			if !send(": ping\n\n") {
				return
			}
		case <-recheck.C:
			if !p.logsStillAllowed(r, only) {
				end("access")
				return
			}
		case <-stopping:
			return
		case <-ctx.Done():
			return
		}
	}
}

// logEvery : intervalle d'un contrôle du flux (réduit dans les essais).
func (p *Panel) logEvery(d time.Duration) time.Duration {
	if p.logTick > 0 {
		return p.logTick
	}
	return d
}
