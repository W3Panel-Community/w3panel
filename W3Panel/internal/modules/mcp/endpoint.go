package mcp

// Point d'entrée /mcp (lot M1 : authentification ; lot M2 : protocole, limites, journal). Servi par le cœur hors
// de la session et de la connexion du panneau (module.EndpointModule, G-413) : le jeton est la
// seule preuve, relue avec le compte, le site et la case du module à chaque requête.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/module"
)

// Client : requête de /mcp authentifiée. Le site et le compte viennent du jeton, jamais de la
// requête.
type Client struct {
	Token *Token
	Site  module.SiteRef
	User  module.UserRef
	// Files : fichiers du site, enfermés par le cœur dans son dossier htdocs (lot M3).
	Files func() (module.SiteFiles, error)
	// Databases, Logs, Vhost : bases, journaux et vhost du site, avec les droits du
	// propriétaire du jeton (G-425).
	Databases func() (module.SiteDatabases, error)
	Logs      func() (module.SiteLogs, error)
	Vhost     func() (module.SiteVhost, error)
	// ReverseProxy : routage, répartition et cache d'un reverse proxy (G-490).
	ReverseProxy func() (module.SiteReverseProxy, error)
	// Settings : informations du site, Node.js et Redis (G-426).
	Settings func() (module.SiteSettings, error)
	// Extend allonge le délai d'écriture de la réponse (installation de Node.js : jusqu'à
	// 3 minutes, plus que le délai ordinaire des requêtes). Nil dans les essais sans serveur.
	Extend func(d time.Duration)
	// Audit écrit un événement du journal d'audit du panneau au nom du propriétaire du jeton.
	Audit func(name string, data map[string]any)
}

// access : accès du jeton (G-463) ; lecture seule si le jeton manque.
func (c *Client) access() Access {
	if c.Token == nil {
		return AccessRead
	}
	return c.Token.Access
}

// manager : le propriétaire du jeton est administrateur ou gestionnaire de sites (outils du
// vhost, réservés à ces rôles comme la page Vhost du panneau).
func (c *Client) manager() bool {
	return c.User.Role == "ROLE_ADMIN" || c.User.Role == "ROLE_SITE_MANAGER"
}

// Endpoint : gestionnaire de /mcp.
func (m *Module) Endpoint(h module.EndpointHost) http.Handler {
	m.setHost(h)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { m.serve(h, w, r) })
}

// bearer : jeton de l'en-tête « Authorization: Bearer <jeton> » (vide sinon).
func bearer(r *http.Request) string {
	scheme, tok, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(tok)
}

// Authenticate : jeton de la requête vérifié (Store.Verify), puis compte actif, accès au site,
// module activé et coché pour le site (EndpointHost.Access) ; dernière utilisation notée.
// Par le domaine d'un site (G-504), seul un jeton de ce site passe, et seulement celui de son
// client (G-506, SEC2-02) : ce domaine est entre les mains du client (DNS, service placé devant
// le site), qui y verrait passer le jeton d'un administrateur ou d'un gestionnaire de sites et
// le rejouerait par l'adresse du panneau avec leurs droits. ErrInvalid pour tout refus, sans
// dire lequel.
func (m *Module) Authenticate(ctx context.Context, h module.EndpointHost, r *http.Request) (*Client, error) {
	tok := bearer(r)
	if tok == "" {
		return nil, ErrInvalid
	}
	st := &Store{DB: h.DB(), Now: m.Now}
	t, err := st.Verify(ctx, tok)
	if err != nil {
		return nil, err
	}
	viaSite := false
	if id, ok := h.SiteOf(r); ok {
		if id != t.SiteID {
			return nil, ErrInvalid
		}
		viaSite = true
	}
	s, u, ok, err := h.Access(ctx, t.UserID, t.SiteID)
	if err != nil {
		return nil, err
	}
	if !ok || (viaSite && u.Role != roleUser) {
		return nil, ErrInvalid
	}
	st.MarkUsed(ctx, t)
	return &Client{Token: t, Site: s, User: u,
		Files:        func() (module.SiteFiles, error) { return h.Files(s) },
		Databases:    func() (module.SiteDatabases, error) { return h.Databases(s, u) },
		Logs:         func() (module.SiteLogs, error) { return h.Logs(s) },
		Vhost:        func() (module.SiteVhost, error) { return h.Vhost(s, u) },
		Settings:     func() (module.SiteSettings, error) { return h.Settings(s, u) },
		ReverseProxy: func() (module.SiteReverseProxy, error) { return h.ReverseProxy(s, u) },
		Audit: func(name string, data map[string]any) {
			data["site"], data["mcp"], data["token"] = s.Domain, true, t.PublicID
			h.Audit(r, u, name, data)
		},
	}, nil
}

// maxBody : corps d'une requête de /mcp (D4 : 8 Mio de contenu, en base64 dans le JSON, plus
// l'enveloppe).
const maxBody = 12 << 20

// sameOrigin : pas d'en-tête Origin (client hors navigateur), ou l'hôte de la requête. Une autre
// origine est refusée (spécification MCP, contre le « DNS rebinding »).
func sameOrigin(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" {
		return true
	}
	u, err := url.Parse(o)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && strings.EqualFold(u.Host, r.Host)
}

// mediaType : type du corps, sans paramètres ni casse.
func mediaType(r *http.Request) string {
	t, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";")
	return strings.ToLower(strings.TrimSpace(t))
}

func retryAfter(w http.ResponseWriter, d time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(int(d/time.Second)+1))
}

// serve : contrôles dans l'ordre (origine, méthode, adresse, type, adresse bloquée, jeton,
// version, limite du jeton, corps), puis le message JSON-RPC.
func (m *Module) serve(h module.EndpointHost, w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ctx, now, ip, log := r.Context(), m.now(), h.ClientIP(r), h.Logger(r)
	from := client{ip: ip}
	from.site, _ = h.SiteOf(r)
	if !sameOrigin(r) {
		http.Error(w, "Origin not allowed.", http.StatusForbidden)
		return
	}
	// Sans état : ni flux SSE (GET), ni fin de session (DELETE).
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	// Jeton dans l'adresse refusé (il finirait dans les journaux) : aucune requête de /mcp n'a
	// de paramètres.
	if r.URL.RawQuery != "" {
		http.Error(w, "Query parameters are not accepted: send the token in the Authorization header.", http.StatusBadRequest)
		return
	}
	if mediaType(r) != "application/json" {
		http.Error(w, "The body must be application/json.", http.StatusUnsupportedMediaType)
		return
	}
	if blocked, wait := m.limits.blocked(from, now); blocked {
		retryAfter(w, wait)
		http.Error(w, "Too many refused tokens from this address.", http.StatusTooManyRequests)
		return
	}
	c, err := m.Authenticate(ctx, h, r)
	switch {
	case errors.Is(err, ErrInvalid):
		if m.limits.fail(from, now) {
			log.Warn("MCP : adresse bloquée après des jetons refusés", "ip", ip, "site", from.site, "minutes", int(blockFor/time.Minute))
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="mcp"`)
		http.Error(w, "Invalid or expired token.", http.StatusUnauthorized)
		return
	case err != nil:
		log.Error("authentification MCP", "erreur", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	if v := r.Header.Get("MCP-Protocol-Version"); v != "" && !slices.Contains(protocolVersions, v) {
		http.Error(w, "Unsupported MCP protocol version.", http.StatusBadRequest)
		return
	}
	if ok, wait := m.limits.allowCall(c.Token.ID, now); !ok {
		retryAfter(w, wait)
		http.Error(w, "Too many requests for this token.", http.StatusTooManyRequests)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		http.Error(w, "The request is too large.", http.StatusRequestEntityTooLarge)
		return
	}
	c.Extend = func(d time.Duration) { _ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(d)) }
	resp, call := m.handle(ctx, c, body)
	if call != nil {
		j := &Journal{DB: h.DB(), Now: m.Now}
		if err := j.Add(ctx, c.Site.ID, Entry{TokenID: c.Token.PublicID, TokenName: c.Token.Name, UserName: c.User.Name, Tool: call.tool, Path: call.path, Result: call.result, IP: ip}); err != nil {
			log.Error("journal MCP", "erreur", err)
		}
	}
	if resp == nil {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	status := http.StatusOK
	if resp.Error != nil && (resp.Error.Code == codeParse || resp.Error.Code == codeInvalidRequest) {
		status = http.StatusBadRequest
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(resp)
}
