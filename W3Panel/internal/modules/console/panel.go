package console

// Pages de la console (lot C2, G-352) : onglet Console d'un site, WebSocket de la session,
// fermeture d'une session ouverte. Toutes passent par la garde du cœur (module activé et permis
// pour le site, G-350) et par h.Site (accès de l'utilisateur au site).

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/websocket"

	"w3panel/internal/module"
)

const (
	siteTemplate = "Module/Console/site.html.twig"
	// wsCSRF : jeton propre au WebSocket (adresse /ws?token=…) ; closeCSRF : formulaires de
	// fermeture.
	wsCSRF    = "console"
	closeCSRF = "console-close"
	roleAdmin = "ROLE_ADMIN"
)

// SiteTabs : onglet Console de chaque site, sauf un reverse proxy (G-478).
func (m *Module) SiteTabs() []module.Tab {
	return []module.Tab{{Key: "console", Label: "Console", Icon: "terminal", Page: "console", Types: []string{"php", "static", "nodejs", "python"}}}
}

// NewSitesWarning : à côté du réglage « nouveaux sites » (G-477).
func (m *Module) NewSitesWarning() string {
	return "Everyone who has access to a new site gets a terminal in the browser."
}

// RegisterPanel : onglet, WebSocket, fermeture d'une session.
func (m *Module) RegisterPanel(h module.PanelHost) {
	h.HandleFunc("GET /site/{domainName}/console", func(w http.ResponseWriter, r *http.Request) { m.sitePage(h, w, r) })
	h.HandleFunc("GET /site/{domainName}/console/ws", func(w http.ResponseWriter, r *http.Request) { m.socket(h, w, r) })
	h.HandleFunc("POST /site/{domainName}/console/sessions/{id}/close", func(w http.ResponseWriter, r *http.Request) { m.closeSession(h, w, r) })
	h.HandleFunc("GET "+settingsPage, func(w http.ResponseWriter, r *http.Request) { settingsHandler(h, w, r) })
	h.HandleFunc("POST "+settingsPage, func(w http.ResponseWriter, r *http.Request) { settingsHandler(h, w, r) })
}

// scriptLabels : libellés de src/console.js (états, refus, fins), traduits par la page.
var scriptLabels = map[string]string{
	"status_idle":       "Not connected",
	"status_connecting": "Connecting…",
	"status_connected":  "Connected",
	"status_closed":     "Disconnected",
	"reconnect":         "Reconnect",
	"refusedSite":       "%count% consoles are already open on this site: %sessions%. Close one of them under Open sessions, then try again.",
	"refused_user":      "You already have the maximum number of consoles open.",
	"refused_total":     "The maximum number of consoles open on the server is reached.",
	"refused_error":     "The console could not be opened.",
	"ended_exit":        "The session has ended.",
	"ended_closed":      "The connection to the console has been closed.",
	"ended_idle":        "The session has ended after a period without activity.",
	"ended_duration":    "The session has reached its maximum duration.",
	"ended_access":      "The session has ended: the console is no longer allowed for you on this site.",
	"ended_killed":      "The session has been closed from this page.",
	"ended_error":       "The session has ended after an error.",
	"copyFailed":        "The text could not be copied.",
}

func tabURL(domain string) string { return "/site/" + domain + "/console" }

// canClose : l'administrateur ferme toute session ; un utilisateur, les siennes.
func canClose(u module.UserRef, i Info) bool { return u.Role == roleAdmin || u.ID == i.UserID }

// sitePage : onglet Console (le terminal est ouvert par le navigateur, lot C3).
func (m *Module) sitePage(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, ok := h.Site(w, r)
	if !ok {
		return
	}
	lim, err := ReadLimits(r.Context(), h.DB())
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	u := h.User(r)
	sessions := []map[string]any{}
	for _, i := range m.sessions.Site(s.ID) {
		sessions = append(sessions, map[string]any{"id": i.ID, "user": i.UserName, "since": i.Started.UTC().Format("2006-01-02 15:04 UTC"),
			"mine": i.UserID == u.ID, "canClose": canClose(u, i)})
	}
	cwd := "/home/" + s.User
	if s.RootDirectory != "" {
		cwd += "/htdocs/" + s.RootDirectory
	}
	labels := map[string]string{}
	for k, v := range scriptLabels {
		labels[k] = h.Translate(r, v)
	}
	labelsJSON, _ := json.Marshal(labels)
	// Nonce de style : xterm.js insère ses éléments <style> (G-353).
	h.RenderSiteWithStyleNonce(w, r, siteTemplate, s, map[string]any{
		"labels": string(labelsJSON), "account": s.User, "cwd": cwd, "socket": tabURL(s.Domain) + "/ws", "csrfSocket": wsCSRF, "csrfClose": closeCSRF,
		"sessions": sessions, "perSite": lim.PerSite, "idleMinutes": int(lim.Idle / time.Minute), "maxHours": int(lim.MaxDuration / time.Hour),
	})
}

// sameOrigin : en-tête Origin présent et de l'hôte de la requête (WebSocket d'une autre
// origine refusé : un navigateur envoie les cookies du panneau à tout site qui l'ouvre).
func sameOrigin(r *http.Request) bool {
	o, err := url.Parse(r.Header.Get("Origin"))
	if err != nil || (o.Scheme != "https" && o.Scheme != "http") || o.Host == "" {
		return false
	}
	return strings.EqualFold(o.Host, r.Host)
}

// socket : WebSocket d'une session. Droits refaits à chaque ouverture (garde, h.Site, origine,
// jeton), puis la session démarre.
func (m *Module) socket(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, ok := h.Site(w, r)
	if !ok {
		return
	}
	if !sameOrigin(r) || !h.ValidCSRF(r, wsCSRF, r.URL.Query().Get("token")) {
		http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
		return
	}
	cols, _ := strconv.Atoi(r.URL.Query().Get("cols"))
	rows, _ := strconv.Atoi(r.URL.Query().Get("rows"))
	if cols == 0 || rows == 0 {
		cols, rows = 80, 24
	}
	srv := websocket.Server{
		// Origine déjà contrôlée ; la vérification par défaut accepterait toute origine.
		Handshake: func(*websocket.Config, *http.Request) error { return nil },
		Handler:   func(ws *websocket.Conn) { m.serve(h, r, ws, s, cols, rows) },
	}
	srv.ServeHTTP(w, r)
}

// closeSession : session du site fermée depuis la page (administrateur, ou son propriétaire).
func (m *Module) closeSession(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, ok := h.Site(w, r)
	if !ok {
		return
	}
	if !h.ValidCSRF(r, closeCSRF, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	defer http.Redirect(w, r, tabURL(s.Domain), http.StatusFound)
	i, found := m.sessions.Get(r.PathValue("id"))
	if !found || i.SiteID != s.ID || !canClose(h.User(r), i) {
		h.Flash(r, "danger", h.Translate(r, "This console session is no longer open."))
		return
	}
	m.sessions.Close(i.ID, EndKilled)
	h.Audit(r, EventKill, map[string]any{"site": s.Domain, "session": i.ID, "owner": i.UserName})
	h.Flash(r, "success", h.Translate(r, "The console session has been closed."))
}
