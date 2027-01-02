package mcp

// Onglet MCP Access d'un site (lot M1) : jetons du site, création (montré une seule fois),
// révocation. Toutes les pages passent par la garde du cœur (module activé et permis pour le
// site) et par h.Site (accès de l'utilisateur au site).
//
// Décisions de l'utilisateur (6 déc. 2026) : tous ceux qui ont accès au site voient tous ses
// jetons, avec leur propriétaire ; un client ne révoque que les siens, un administrateur ou un
// gestionnaire de sites tous ceux du site.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/module"
)

const (
	siteTemplate = "Module/Mcp/site.html.twig"
	tokensCSRF   = "mcp-tokens"
	roleUser     = "ROLE_USER"
	// Événements du journal d'audit (aucun secret dans les données).
	EventTokenCreated = "MCP_TOKEN_CREATED"
	EventTokenRevoked = "MCP_TOKEN_REVOKED"
	// Accès par le domaine du site (G-504).
	EventDomainEnabled  = "MCP_DOMAIN_ENABLED"
	EventDomainDisabled = "MCP_DOMAIN_DISABLED"
	// revealFor : durée pendant laquelle un jeton créé peut être montré (une fois).
	revealFor  = 5 * time.Minute
	dateFormat = "2006-01-02 15:04 UTC"
)

// reveal : jeton créé, à montrer une fois à son créateur, sur la page du site.
type reveal struct {
	userID, siteID int64
	token          string
	access         Access
	expires        time.Time
}

// claudeAgents : noms sous lesquels le chat de Claude se présente (relevés le 30 déc. 2026 : le
// premier au contrôle de la clé, le second à l'usage).
var claudeAgents = []string{"python-httpx", "claude-user"}

// blocksClaude : premier robot bloqué par le site qui arrête aussi le chat de Claude (vide : aucun).
// nginx cherche le nom n'importe où dans l'agent, sans tenir compte de la casse.
func blocksClaude(bots []string) string {
	for _, b := range bots {
		for _, a := range claudeAgents {
			if name := strings.ToLower(strings.TrimSpace(b)); name != "" && strings.Contains(a, name) {
				return b
			}
		}
	}
	return ""
}

// RegisterPanel : onglet, création et révocation, accès par le domaine du site.
func (m *Module) RegisterPanel(h module.PanelHost) {
	h.HandleFunc("GET /site/{domainName}/mcp", func(w http.ResponseWriter, r *http.Request) { m.sitePage(h, w, r) })
	h.HandleFunc("POST /site/{domainName}/mcp/domain", func(w http.ResponseWriter, r *http.Request) { m.setDomain(h, w, r) })
	h.HandleFunc("POST /site/{domainName}/mcp/tokens", func(w http.ResponseWriter, r *http.Request) { m.createToken(h, w, r) })
	h.HandleFunc("POST /site/{domainName}/mcp/tokens/{id}/revoke", func(w http.ResponseWriter, r *http.Request) { m.revokeToken(h, w, r) })
}

func tabURL(domain string) string { return "/site/" + domain + "/mcp" }

func (m *Module) tokens(h module.PanelHost) *Store { return &Store{DB: h.DB(), Now: m.Now} }

// canRevoke : jeton non révoqué ; un client ne révoque que les siens (décision 2).
func canRevoke(u module.UserRef, t *Token) bool {
	return t.RevokedAt == nil && (u.Role != roleUser || t.UserID == u.ID)
}

// putReveal garde le jeton créé et rend l'identifiant à mettre dans l'adresse de la page.
func (m *Module) putReveal(userID, siteID int64, token string, access Access) (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	id := hex.EncodeToString(b)
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.reveals == nil {
		m.reveals = map[string]reveal{}
	}
	for k, v := range m.reveals {
		if now.After(v.expires) {
			delete(m.reveals, k)
		}
	}
	m.reveals[id] = reveal{userID: userID, siteID: siteID, token: token, access: access, expires: now.Add(revealFor)}
	return id, nil
}

// takeReveal rend le jeton gardé sous id et son accès, une seule fois, à son créateur et sur son
// site.
func (m *Module) takeReveal(id string, userID, siteID int64) (string, Access) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.reveals[id]
	if !ok || v.userID != userID || v.siteID != siteID {
		return "", ""
	}
	delete(m.reveals, id)
	if m.now().After(v.expires) {
		return "", ""
	}
	return v.token, v.access
}

// serverName : nom du serveur MCP proposé dans la commande de Claude Code (lettres, chiffres,
// tirets).
func serverName(domain string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(domain) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	return "w3panel-" + strings.Trim(b.String(), "-")
}

func formatTime(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(dateFormat)
}

// state : active, expired, revoked, inactive (propriétaire sans accès au site, ou compte
// désactivé : le jeton est refusé).
func (m *Module) state(ctx context.Context, t *Token, siteID int64) string {
	switch {
	case t.RevokedAt != nil:
		return "revoked"
	case t.Expired(m.now()):
		return "expired"
	}
	if h := m.endpointHost(); h != nil {
		if _, _, ok, err := h.Access(ctx, t.UserID, siteID); err == nil && !ok {
			return "inactive"
		}
	}
	return "active"
}

// sitePage : onglet MCP Access.
func (m *Module) sitePage(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, ok := h.Site(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	list, err := m.tokens(h).List(ctx, s.ID)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	u := h.User(r)
	rows := []any{}
	for _, t := range list {
		rows = append(rows, map[string]any{"id": t.ID, "name": t.Name, "owner": t.UserName, "publicId": t.PublicID,
			"createdAt": formatTime(&t.CreatedAt), "expiresAt": formatTime(&t.ExpiresAt), "lastUsedAt": formatTime(t.LastUsedAt),
			"revokedAt": formatTime(t.RevokedAt), "revokedBy": t.RevokedBy, "state": m.state(ctx, t, s.ID), "canRevoke": canRevoke(u, t), "mine": t.UserID == u.ID, "access": string(t.Access)})
	}
	entries, err := (&Journal{DB: h.DB(), Now: m.Now}).Recent(ctx, s.ID, logShown)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	// Colonne de l'adresse : montrée seulement s'il y a autre chose que des adresses locales.
	operations, showIP := []any{}, false
	for _, e := range entries {
		op := map[string]any{"date": e.Time.Format(dateFormat), "token": e.TokenName, "tokenId": e.TokenID, "owner": e.UserName, "tool": e.Tool,
			"path": e.Path, "result": e.Result, "ok": e.Result == "ok"}
		// Adresse d'un appel : montrée au client pour ses propres jetons seulement.
		if u.Role != roleUser || e.UserName == u.Name {
			op["ip"] = e.IP
			if a, err := netip.ParseAddr(e.IP); err == nil && !a.Unmap().IsLoopback() {
				showIP = true
			}
		}
		operations = append(operations, op)
	}
	// Adresse donnée aux clients (D6) : par le cœur, qui connaît le domaine du panneau.
	url, trusted := "", false
	if eh := m.endpointHost(); eh != nil {
		url, trusted = eh.URL(r)
	}
	// Accès par le domaine du site (G-504) : son adresse passe alors devant celle du panneau, pour
	// le client du site seulement. Le jeton d'un administrateur ou d'un gestionnaire de sites y
	// est refusé (Authenticate, SEC2-02) : leur onglet garde donc l'adresse du panneau, dans le
	// champ comme dans la commande.
	own, err := h.SiteEndpoint(ctx, s)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	panelURL := url
	domainMine := own.Enabled && u.Role == roleUser
	if domainMine {
		url = own.URL
	}
	accesses := []string{}
	for _, a := range Accesses {
		accesses = append(accesses, string(a))
	}
	data := map[string]any{"tokens": rows, "operations": operations, "showIP": showIP, "endpoint": url, "panelEndpoint": panelURL, "trusted": trusted,
		"domainAccess": own.Enabled, "domainMine": domainMine, "customer": u.Role == roleUser, "domainEndpoint": own.URL, "selfSigned": own.SelfSigned, "blockedBot": blocksClaude(own.BlockedBots), "csrfTokens": tokensCSRF,
		"durations": Durations, "defaultDays": DefaultDays, "maxName": maxNameLength, "accesses": accesses}
	if id := r.URL.Query().Get("created"); id != "" {
		if tok, access := m.takeReveal(id, u.ID, s.ID); tok != "" {
			data["newToken"], data["newAccess"] = tok, string(access)
			data["command"] = "claude mcp add --transport http " + serverName(s.Domain) + " " + url + ` --header "Authorization: Bearer ` + tok + `"`
		}
	}
	// Le jeton montré ne doit rester dans aucun cache.
	w.Header().Set("Cache-Control", "no-store")
	h.RenderSite(w, r, siteTemplate, s, data)
}

// setDomain active ou coupe l'accès par le domaine du site (G-504) : ouvert, comme la création d'un
// jeton, à tous ceux qui ont accès au site.
func (m *Module) setDomain(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, ok := h.Site(w, r)
	if !ok {
		return
	}
	if !h.ValidCSRF(r, tokensCSRF, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	defer http.Redirect(w, r, tabURL(s.Domain), http.StatusFound)
	on := r.PostFormValue("enabled") == "1"
	changed, err := h.SetSiteEndpoint(r, s, on)
	if err != nil {
		msg := "The settings could not be saved."
		var refused *module.ActionError
		if errors.As(err, &refused) {
			msg = refused.Message
		}
		h.Flash(r, "danger", h.Translate(r, msg))
		return
	}
	if !changed {
		return
	}
	event := EventDomainDisabled
	if on {
		event = EventDomainEnabled
	}
	h.Audit(r, event, map[string]any{"site": s.Domain})
	h.Flash(r, "success", h.Translate(r, "The settings have been saved."))
}

// createToken : jeton créé pour l'utilisateur connecté, montré une fois sur l'onglet.
func (m *Module) createToken(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, ok := h.Site(w, r)
	if !ok {
		return
	}
	if !h.ValidCSRF(r, tokensCSRF, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	target := tabURL(s.Domain)
	defer func() { http.Redirect(w, r, target, http.StatusFound) }()
	days, _ := strconv.Atoi(r.PostFormValue("days"))
	u := h.User(r)
	access := Access(r.PostFormValue("access"))
	tok, t, err := m.tokens(h).Create(r.Context(), s.ID, u.ID, r.PostFormValue("name"), days, access)
	switch {
	case errors.Is(err, ErrName):
		h.Flash(r, "danger", h.Translate(r, "The name of the token must have 1 to 64 characters."))
		return
	case errors.Is(err, ErrDuration):
		h.Flash(r, "danger", h.Translate(r, "Choose a validity among the proposed ones."))
		return
	case err != nil:
		h.Flash(r, "danger", h.Translate(r, "The token could not be created."))
		return
	}
	h.Audit(r, EventTokenCreated, map[string]any{"site": s.Domain, "token": t.PublicID, "name": t.Name, "days": days, "access": string(access)})
	id, err := m.putReveal(u.ID, s.ID, tok, access)
	if err != nil {
		h.Flash(r, "danger", h.Translate(r, "The token could not be created."))
		return
	}
	target += "?created=" + id
}

// revokeToken : jeton révoqué, effet immédiat (la requête suivante du client est refusée).
func (m *Module) revokeToken(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, ok := h.Site(w, r)
	if !ok {
		return
	}
	if !h.ValidCSRF(r, tokensCSRF, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	defer http.Redirect(w, r, tabURL(s.Domain), http.StatusFound)
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		return
	}
	st, u := m.tokens(h), h.User(r)
	t, err := st.Get(r.Context(), s.ID, id)
	if err != nil || !canRevoke(u, t) {
		h.Flash(r, "danger", h.Translate(r, "This token cannot be revoked."))
		return
	}
	if err := st.Revoke(r.Context(), s.ID, id); err != nil {
		h.Flash(r, "danger", h.Translate(r, "This token cannot be revoked."))
		return
	}
	h.Audit(r, EventTokenRevoked, map[string]any{"site": s.Domain, "token": t.PublicID, "name": t.Name, "owner": t.UserName})
	h.Flash(r, "success", h.Translate(r, "The token has been revoked: MCP clients that use it are refused from now on."))
}
