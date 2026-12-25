package extmanage

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/extmodule"
)

const (
	// helloTimeout : délai de la poignée de main après une installation ou une mise à jour.
	helloTimeout = 10 * time.Second
	helloRetry   = 300 * time.Millisecond
	// lifecycleTimeout : réponse d'un module à un événement (§3 du protocole).
	lifecycleTimeout = 30 * time.Second
	// healthTimeout : état demandé à l'affichage de la page Modules.
	healthTimeout = 3 * time.Second
	// pageTimeout : page ou action (§8 du protocole).
	pageTimeout = 30 * time.Second
	maxReply    = 1 << 20
)

// Client parle à un module sur son socket Unix (doc_modules-externes-protocole.md, §3).
type Client struct {
	// Socket : chemin du socket d'un module (nil : extmodule.SocketPath) ; essais.
	Socket func(id string) string
}

// Health : état rendu par un module.
type Health struct {
	Status string `json:"status"` // ok ou degraded
	Text   string `json:"text"`
}

// send envoie une requête au module et rend le corps d'une réponse 2xx.
func (c *Client) send(ctx context.Context, id, method, path string, header http.Header, in any) ([]byte, error) {
	status, b, err := c.exchange(ctx, id, method, path, header, in)
	if err == nil && (status < 200 || status > 299) {
		err = fmt.Errorf("module %s : %s : HTTP %d", id, path, status)
	}
	if err != nil {
		return nil, err
	}
	return b, nil
}

// exchange envoie une requête au module et rend sa réponse, quel que soit son statut.
func (c *Client) exchange(ctx context.Context, id, method, path string, header http.Header, in any) (int, []byte, error) {
	socket := extmodule.SocketPath
	if c.Socket != nil {
		socket = c.Socket
	}
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return 0, nil, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://module"+path, body)
	if err != nil {
		return 0, nil, err
	}
	for k, v := range header {
		req.Header[k] = v
	}
	req.Header.Set("W3P-Protocol", strconv.Itoa(extmodule.ProtocolVersion))
	if in != nil {
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
	}
	tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		d := net.Dialer{Timeout: 2 * time.Second}
		return d.DialContext(ctx, "unix", socket(id))
	}}
	// Une redirection HTTP n'a pas de sens ici : elle est rendue telle quelle, donc refusée.
	resp, err := (&http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
	if err != nil {
		return 0, nil, err
	}
	if len(b) > maxReply {
		return 0, nil, fmt.Errorf("module %s : %s : réponse de plus de %d octets", id, path, maxReply)
	}
	return resp.StatusCode, b, nil
}

func (c *Client) call(ctx context.Context, id, method, path string, in, out any) error {
	b, err := c.send(ctx, id, method, path, nil, in)
	if err != nil || out == nil {
		return err
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("module %s : %s : %w", id, path, err)
	}
	return nil
}

// Caller : utilisateur au nom de qui une page est demandée (§2 du protocole).
type Caller struct {
	RequestID string
	UserID    int64
	Role      string // rôles du protocole (extmodule.Role…)
	Locale    string
	// APIKeyID : requête venue de l'API ; SiteID, SiteDomain : route d'un site du module (§7).
	APIKeyID   string
	SiteID     int64
	SiteDomain string
}

// RoleOf : rôle du protocole d'un rôle du panneau.
func RoleOf(role string) string {
	switch role {
	case account.RoleAdmin:
		return extmodule.RoleAdmin
	case account.RoleSiteManager:
		return extmodule.RoleSiteManager
	}
	return extmodule.RoleClient
}

func (c Caller) header() http.Header {
	h := http.Header{}
	h.Set("W3P-Request-Id", c.RequestID)
	h.Set("W3P-User-Id", strconv.FormatInt(c.UserID, 10))
	h.Set("W3P-User-Role", c.Role)
	h.Set("W3P-Locale", c.Locale)
	h.Set("W3P-Source", "panel")
	if c.APIKeyID != "" {
		h.Set("W3P-Source", "api")
		h.Set("W3P-Api-Key-Id", c.APIKeyID)
	}
	if c.SiteID != 0 {
		h.Set("W3P-Site-Id", strconv.FormatInt(c.SiteID, 10))
		h.Set("W3P-Site-Domain", c.SiteDomain)
	}
	return h
}

// Page demande une page au module ; job (facultatif) : tâche que la page doit montrer.
func (c *Client) Page(ctx context.Context, id, page, job string, by Caller) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, pageTimeout)
	defer cancel()
	path := "/ui/" + page
	if job != "" {
		path += "?job=" + url.QueryEscape(job)
	}
	return c.send(ctx, id, http.MethodGet, path, by.header(), nil)
}

// Act transmet une action au module.
func (c *Client) Act(ctx context.Context, id, page, action string, values map[string]any, by Caller) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, pageTimeout)
	defer cancel()
	return c.send(ctx, id, http.MethodPost, "/ui/"+page, by.header(), map[string]any{"action": action, "values": values})
}

// API transmet l'appel d'une route d'API ; la réponse est rendue quel que soit son statut.
func (c *Client) API(ctx context.Context, id, method, path string, body json.RawMessage, by Caller) (int, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, pageTimeout)
	defer cancel()
	var in any
	if len(body) > 0 {
		in = body
	}
	return c.exchange(ctx, id, method, "/api/"+path, by.header(), in)
}

// Hello : poignée de main ; le module doit répondre sous son identifiant et sa version. Le
// premier appel le démarre (activation par le socket) : plusieurs essais, 10 s au plus.
func (c *Client) Hello(ctx context.Context, id, version string) error {
	ctx, cancel := context.WithTimeout(ctx, helloTimeout)
	defer cancel()
	for {
		var h struct {
			Protocol int    `json:"protocol"`
			ID       string `json:"id"`
			Version  string `json:"version"`
		}
		err := c.call(ctx, id, http.MethodGet, "/w3p/v1/hello", nil, &h)
		if err == nil {
			if h.Protocol != extmodule.ProtocolVersion || h.ID != id || h.Version != version {
				return fmt.Errorf("module %s : poignée de main de %q %q, protocole %d", id, h.ID, h.Version, h.Protocol)
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(helloRetry):
		}
	}
}

// Lifecycle transmet un événement (installed, upgraded, uninstalling).
func (c *Client) Lifecycle(ctx context.Context, id string, event map[string]any) error {
	ctx, cancel := context.WithTimeout(ctx, lifecycleTimeout)
	defer cancel()
	return c.call(ctx, id, http.MethodPost, "/w3p/v1/lifecycle", event, nil)
}

// Health demande son état au module.
func (c *Client) Health(ctx context.Context, id string) (Health, error) {
	ctx, cancel := context.WithTimeout(ctx, healthTimeout)
	defer cancel()
	var h Health
	err := c.call(ctx, id, http.MethodGet, "/w3p/v1/health", nil, &h)
	if err == nil && h.Status != "ok" && h.Status != "degraded" {
		err = fmt.Errorf("module %s : état %q", id, h.Status)
	}
	return h, err
}
