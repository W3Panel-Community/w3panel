package host

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/extmanage"
	"w3panel/internal/system"
)

// Routes d'API des modules (todo_modules-officiels.md, lot O6). w3panel-api est un autre processus,
// alors que les requêtes en cours et les tâches sont dans la mémoire du panneau : l'API contrôle la
// clé, la portée, le rôle, le site et le corps, puis confie l'appel au panneau par ce socket privé.
// Le panneau l'inscrit (Begin) et le transmet au module.

const (
	relayPath = "/call"
	// relayTimeout : réponse d'un module (30 s) et marge.
	relayTimeout = 40 * time.Second
	maxRelay     = 2 << 20
	apiAgent     = "w3panel-api"
)

// APIKey : clé d'API au nom de laquelle un module est appelé.
type APIKey struct{ ID, Name string }

// APICall : appel d'une route de module, déjà contrôlé par l'API.
type APICall struct {
	Module string `json:"module"`
	Method string `json:"method"`
	// Path : chemin sous /api/, paramètres remplacés.
	Path string          `json:"path"`
	Body json.RawMessage `json:"body,omitempty"`
	// UserID : compte de la clé ; 0 : clé sans utilisateur, droits d'administrateur.
	UserID  int64  `json:"userId"`
	KeyID   string `json:"keyId"`
	KeyName string `json:"keyName"`
	Actor   string `json:"actor"` // au journal d'audit
	Locale  string `json:"locale"`
	IP      string `json:"ip"`
	// SiteID, SiteDomain : route d'un site du module.
	SiteID     int64  `json:"siteId,omitempty"`
	SiteDomain string `json:"siteDomain,omitempty"`
}

// APIReply : réponse du module, telle quelle.
type APIReply struct {
	Status int             `json:"status"`
	Body   json.RawMessage `json:"body"`
}

// ErrUnavailable : panneau arrêté, module arrêté ou muet.
var ErrUnavailable = errors.New("module indisponible")

// ListenRelay ouvre le socket privé de l'API ; seul le compte du panneau passe Accept.
func ListenRelay(path string) (net.Listener, error) { return listen(path, 0o600) }

// onlyUID : seul le compte uid passe Accept.
func onlyUID(uid int) func(net.Conn) (Peer, error) {
	return func(c net.Conn) (Peer, error) {
		cred, err := system.PeerCredentials(c)
		if err != nil {
			return Peer{}, err
		}
		if int(cred.Uid) != uid {
			return Peer{}, fmt.Errorf("uid %d refusé", cred.Uid)
		}
		return Peer{PID: int(cred.Pid)}, nil
	}
}

// RunRelay sert ln, pour le compte de ce processus, jusqu'à la fin de ctx.
func (h *Host) RunRelay(ctx context.Context, ln net.Listener) error {
	return h.runRelay(ctx, ln, os.Getuid())
}

func (h *Host) runRelay(ctx context.Context, ln net.Listener, uid int) error {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+relayPath, h.relay)
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: time.Minute,
		MaxHeaderBytes: 16 << 10, ErrorLog: slog.NewLogLogger(h.Log.Handler(), slog.LevelWarn)}
	stop := context.AfterFunc(ctx, func() { srv.Close() })
	defer stop()
	err := srv.Serve(peerListener{ln, onlyUID(uid)})
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (h *Host) relay(w http.ResponseWriter, r *http.Request) {
	defer h.Tasks.Track()()
	var in APICall
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRelay)).Decode(&in); err != nil {
		writeError(w, refuse(http.StatusBadRequest, codeInvalid, "invalid JSON body"))
		return
	}
	// L'API partie entre-temps : l'appel transmis va quand même au bout.
	out, err := h.callModule(context.WithoutCancel(r.Context()), &in)
	if err != nil {
		h.Log.Error("route d'API d'un module externe", "module", in.Module, "route", in.Method+" "+in.Path, "erreur", err)
		writeError(w, refuse(http.StatusServiceUnavailable, codeUnavailable, "module unavailable, see the panel log"))
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Host) callModule(ctx context.Context, in *APICall) (*APIReply, error) {
	m, err := h.Modules.Get(ctx, in.Module)
	if err != nil {
		return nil, err
	}
	if m == nil || !m.Enabled {
		return nil, extmanage.ErrDisabled
	}
	u := &account.User{Role: account.RoleAdmin, Active: true}
	if in.UserID != 0 {
		if u, err = (account.Repo{DB: h.DB}).ByID(ctx, in.UserID); err != nil {
			return nil, err
		}
		if u == nil || !u.Active {
			return nil, errors.New("compte de la clé absent ou désactivé")
		}
	}
	by := *u
	by.UserName = in.Actor
	reqID, err := randomID()
	if err != nil {
		return nil, err
	}
	defer h.Begin(reqID, Request{Module: in.Module, User: &by, Locale: in.Locale, Action: in.Method != http.MethodGet, IP: in.IP, UserAgent: apiAgent,
		Key: APIKey{ID: in.KeyID, Name: in.KeyName}})()
	status, body, err := h.Modules.Pages().API(ctx, in.Module, in.Method, in.Path, in.Body, extmanage.Caller{RequestID: reqID, UserID: u.ID,
		Role: extmanage.RoleOf(u.Role), Locale: in.Locale, APIKeyID: in.KeyID, SiteID: in.SiteID, SiteDomain: in.SiteDomain})
	if err != nil {
		return nil, err
	}
	if !json.Valid(body) {
		return nil, fmt.Errorf("HTTP %d : réponse qui n'est pas du JSON", status)
	}
	return &APIReply{Status: status, Body: body}, nil
}

// Relay : côté API du socket privé.
type Relay struct{ Socket string }

// Call confie un appel au panneau ; ErrUnavailable si le panneau ou le module ne répond pas.
func (c Relay) Call(ctx context.Context, in *APICall) (*APIReply, error) {
	b, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, relayTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://panel"+relayPath, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", c.Socket)
	}}
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w : %w", ErrUnavailable, err)
	}
	defer resp.Body.Close()
	var out APIReply
	if resp.StatusCode == http.StatusServiceUnavailable {
		return nil, ErrUnavailable
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("socket privé du panneau : HTTP %d", resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxRelay)).Decode(&out); err != nil {
		return nil, fmt.Errorf("%w : %w", ErrUnavailable, err)
	}
	return &out, nil
}
