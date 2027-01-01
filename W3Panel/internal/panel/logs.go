package panel

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/form"
	"w3panel/internal/sitelogs"
)

// registerLogPages : journaux d'un site (lot G18).
func (p *Panel) registerLogPages(mux *http.ServeMux) {
	mux.HandleFunc("GET /site/{domainName}/logs", p.siteLogs)
	mux.HandleFunc("GET /site/{domainName}/load-logfiles", p.siteLogFiles)
	mux.HandleFunc("GET /site/{domainName}/log-file-content", p.siteLogContent)
}

// siteLogs : SitesController::logs (SiteLogsType ; contenu chargé ensuite en JavaScript).
func (p *Panel) siteLogs(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	f := form.New("site_logs", "/site/"+s.DomainName+"/logs")
	svc := &form.Field{Name: "service", Kind: form.Choice, Required: true, Attr: []form.Attr{{Key: "class", Value: "form-select"}}, Value: "nginx"}
	for _, v := range sitelogs.ServicesOf(s.Type) {
		svc.Options = append(svc.Options, form.Option{Value: v[1], Label: v[0]})
	}
	f.Add(svc)
	f.Add(&form.Field{Name: "logFile", Kind: form.Choice, Required: true, Attr: []form.Attr{{Key: "class", Value: "form-select"}}, Value: "access.log",
		Options: []form.Option{{Value: "access.log", Label: "access.log"}}})
	lines := &form.Field{Name: "numberOfLines", Kind: form.Choice, Required: true, Attr: []form.Attr{{Key: "class", Value: "form-select"}}, Value: "25"}
	for _, n := range sitelogs.LineChoices {
		lines.Options = append(lines.Options, form.Option{Value: strconv.Itoa(n), Label: strconv.Itoa(n)})
	}
	f.Add(lines)
	f.Add(&form.Field{Name: "update", Kind: form.Button, Label: "Update", Attr: []form.Attr{{Key: "class", Value: "btn btn-lg btn-blue btn-update"}}})
	p.render(w, r, "Frontend/Site/logs.html.twig", map[string]any{"site": siteMap(s, nil), "form": f, "formErrors": []string{}})
}

// writeJSON écrit une réponse JSON.
func writeJSON(w http.ResponseWriter, v any) {
	writeJSONStatus(w, http.StatusOK, v)
}

// writeJSONStatus écrit une réponse JSON avec le code donné (en-têtes posés avant le code).
func writeJSONStatus(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// siteLogFiles : loadLogfilesForService ({"logfiles": […]}, objet vide sinon).
func (p *Panel) siteLogFiles(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	data := map[string]any{}
	files, err := sitelogs.Files(r.Context(), p.System, s.User, strings.TrimSpace(r.URL.Query().Get("service")))
	if err == nil && len(files) > 0 {
		data["logfiles"] = files
	}
	writeJSON(w, data)
}

// userLocation : fuseau de l'utilisateur connecté (UTC à défaut).
func (p *Panel) userLocation(r *http.Request) *time.Location {
	u := CurrentUser(r.Context())
	if u != nil && u.TimezoneID.Valid {
		var name string
		if p.DB.QueryRowContext(r.Context(), `SELECT name FROM timezone WHERE id = ?`, u.TimezoneID.Int64).Scan(&name) == nil {
			if loc, err := time.LoadLocation(name); err == nil {
				return loc
			}
		}
	}
	return time.UTC
}

// siteLogContent : logFileContent ({"logMessagesHtml": "…"}, objet vide en cas d'erreur).
func (p *Panel) siteLogContent(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	service, name := strings.TrimSpace(q.Get("service")), strings.TrimSpace(q.Get("logFile"))
	lines, _ := strconv.Atoi(q.Get("numberOfLines"))
	data := map[string]any{}
	if service == "" || name == "" {
		writeJSON(w, data)
		return
	}
	content, err := sitelogs.Read(r.Context(), p.System, s.User, service, name, lines)
	if err != nil {
		p.Log.Warn("lecture d'un journal", "site", s.DomainName, "erreur", err)
		writeJSON(w, data)
		return
	}
	var tpl string
	var messages []any
	switch {
	case service == "nginx" && strings.HasPrefix(name, "access.log"):
		tpl = "Frontend/Site/Logs/nginx-access-log-messages.html.twig"
		for _, e := range sitelogs.ParseAccess(content, p.userLocation(r)) {
			messages = append(messages, map[string]any{"networkClientIp": e.NetworkClientIP, "remoteUser": e.RemoteUser, "date": e.Date, "dateRaw": e.DateRaw,
				"httpMethod": e.HTTPMethod, "url": e.URL, "httpVersion": e.HTTPVersion, "httpStatusCode": statusValue(e.HTTPStatusCode), "networkBytes": e.NetworkBytes,
				"httpReferer": e.HTTPReferer, "httpUserAgent": e.HTTPUserAgent})
		}
	case service == "nginx":
		tpl = "Frontend/Site/Logs/nginx-error-log-messages.html.twig"
		for _, l := range sitelogs.ParseNginxError(content) {
			messages = append(messages, map[string]any{"logLine": l})
		}
	default:
		tpl = "Frontend/Site/Logs/php-fpm-error-log-messages.html.twig"
		for _, l := range sitelogs.ParsePHPFPM(content) {
			messages = append(messages, map[string]any{"logLine": l})
		}
	}
	if messages == nil {
		messages = []any{}
	}
	var buf bytes.Buffer
	if err := p.View.Render(&buf, tpl, p.request(r), map[string]any{"logMessages": messages}); err != nil {
		p.Log.Error("rendu des journaux", "erreur", err)
		writeJSON(w, data)
		return
	}
	data["logMessagesHtml"] = buf.String()
	writeJSON(w, data)
}

// statusValue : code HTTP en entier si possible, car le gabarit le compare à des entiers et
// les comparaisons des gabarits sont strictes (C9).
func statusValue(s string) any {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return s
}
