package extmanage

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"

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
	maxReply      = 1 << 20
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

func (c *Client) call(ctx context.Context, id, method, path string, in, out any) error {
	socket := extmodule.SocketPath
	if c.Socket != nil {
		socket = c.Socket
	}
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://module"+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("W3P-Protocol", strconv.Itoa(extmodule.ProtocolVersion))
	if in != nil {
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
	}
	tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		d := net.Dialer{Timeout: 2 * time.Second}
		return d.DialContext(ctx, "unix", socket(id))
	}}
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("module %s : %s : HTTP %d", id, path, resp.StatusCode)
	}
	if len(b) > maxReply {
		return fmt.Errorf("module %s : %s : réponse de plus de %d octets", id, path, maxReply)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("module %s : %s : %w", id, path, err)
	}
	return nil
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
