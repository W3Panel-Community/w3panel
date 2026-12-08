package acmedns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// API du serveur, sur le socket Unix (SocketPath), ouvert au seul panneau (groupe du service) :
//
//	POST   /register                    compte neuf (acme-dns)
//	POST   /update                      TXT publié (acme-dns ; X-Api-User, X-Api-Key ; {"subdomain","txt"})
//	GET    /health                      vivant
//	GET    /w3panel/config           configuration
//	PUT    /w3panel/config           configuration remplacée (écoute DNS rouverte si elle change)
//	GET    /w3panel/accounts         comptes (sans secret)
//	DELETE /w3panel/accounts/{user}  compte retiré
const (
	SocketPath = "/run/w3panel-acmedns/api.sock"
	maxBody    = 4096
)

// Handler : API du serveur ; onConfig est appelé quand la configuration change.
func (s *Store) Handler(onConfig func(Config)) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, map[string]string{"status": "ok"}) })
	mux.HandleFunc("POST /register", func(w http.ResponseWriter, _ *http.Request) {
		reg, err := s.Register()
		if err != nil {
			apiError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, reg)
	})
	mux.HandleFunc("POST /update", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Subdomain string `json:"subdomain"`
			TXT       string `json:"txt"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, maxBody)).Decode(&in); err != nil {
			writeJSON(w, 400, map[string]string{"error": "malformed_json_payload"})
			return
		}
		if err := s.Update(r.Header.Get("X-Api-User"), r.Header.Get("X-Api-Key"), in.Subdomain, in.TXT); err != nil {
			apiError(w, err)
			return
		}
		writeJSON(w, 200, map[string]string{"txt": in.TXT})
	})
	mux.HandleFunc("GET /w3panel/config", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, s.Config()) })
	mux.HandleFunc("PUT /w3panel/config", func(w http.ResponseWriter, r *http.Request) {
		var c Config
		if err := json.NewDecoder(io.LimitReader(r.Body, maxBody)).Decode(&c); err != nil {
			writeJSON(w, 400, map[string]string{"error": "malformed_json_payload"})
			return
		}
		changed, err := s.SetConfig(c)
		if err != nil {
			apiError(w, err)
			return
		}
		if changed && onConfig != nil {
			onConfig(s.Config())
		}
		writeJSON(w, 200, s.Config())
	})
	mux.HandleFunc("GET /w3panel/accounts", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, s.Accounts()) })
	mux.HandleFunc("DELETE /w3panel/accounts/{user}", func(w http.ResponseWriter, r *http.Request) {
		if err := s.Delete(r.PathValue("user")); err != nil {
			apiError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// apiError : codes d'erreur d'acme-dns quand ils existent.
func apiError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrUnauthorized):
		writeJSON(w, 401, map[string]string{"error": "forbidden"})
	case errors.Is(err, ErrBadTXT):
		writeJSON(w, 400, map[string]string{"error": "bad_txt"})
	case errors.Is(err, ErrBadSubdomain):
		writeJSON(w, 400, map[string]string{"error": "bad_subdomain"})
	case errors.Is(err, ErrBadConfig):
		writeJSON(w, 400, map[string]string{"error": "bad_config", "detail": err.Error()})
	case errors.Is(err, ErrTooManyAccount):
		writeJSON(w, 429, map[string]string{"error": "too_many_accounts"})
	default:
		writeJSON(w, 500, map[string]string{"error": "internal_error"})
	}
}

// Client : API du serveur, par le socket Unix.
type Client struct {
	HTTP *http.Client
	Base string // « http://acmedns »
}

// NewClient : client du socket donné (vide : SocketPath).
func NewClient(socket string) *Client {
	if socket == "" {
		socket = SocketPath
	}
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", socket)
	}}
	return &Client{HTTP: &http.Client{Transport: tr, Timeout: 20 * time.Second}, Base: "http://acmedns"}
}

// ErrUnavailable : serveur ACME-DNS injoignable (service arrêté ou absent).
var ErrUnavailable = errors.New("le serveur ACME-DNS ne répond pas (service w3panel-acmedns)")

func (c *Client) do(ctx context.Context, method, path string, header map[string]string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("%w : %v", ErrUnavailable, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		var e struct{ Error, Detail string }
		json.Unmarshal(b, &e)
		msg := strings.TrimSpace(e.Error + " " + e.Detail)
		if msg == "" {
			msg = resp.Status
		}
		return fmt.Errorf("ACME-DNS : %s", msg)
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

// Health : le serveur répond.
func (c *Client) Health(ctx context.Context) error { return c.do(ctx, "GET", "/health", nil, nil, nil) }

// Register crée un compte.
func (c *Client) Register(ctx context.Context) (Registration, error) {
	var r Registration
	err := c.do(ctx, "POST", "/register", nil, struct{}{}, &r)
	return r, err
}

// Update publie une valeur TXT.
func (c *Client) Update(ctx context.Context, user, password, subdomain, txt string) error {
	return c.do(ctx, "POST", "/update", map[string]string{"X-Api-User": user, "X-Api-Key": password},
		map[string]string{"subdomain": subdomain, "txt": txt}, nil)
}

// Config : configuration du serveur.
func (c *Client) Config(ctx context.Context) (Config, error) {
	var cfg Config
	err := c.do(ctx, "GET", "/w3panel/config", nil, nil, &cfg)
	return cfg, err
}

// SetConfig remplace la configuration du serveur.
func (c *Client) SetConfig(ctx context.Context, cfg Config) (Config, error) {
	var out Config
	err := c.do(ctx, "PUT", "/w3panel/config", nil, cfg, &out)
	return out, err
}

// Accounts liste les comptes du serveur.
func (c *Client) Accounts(ctx context.Context) ([]AccountInfo, error) {
	var out []AccountInfo
	err := c.do(ctx, "GET", "/w3panel/accounts", nil, nil, &out)
	return out, err
}

// Delete retire un compte.
func (c *Client) Delete(ctx context.Context, user string) error {
	return c.do(ctx, "DELETE", "/w3panel/accounts/"+url.PathEscape(user), nil, nil, nil)
}
