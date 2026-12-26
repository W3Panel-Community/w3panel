// Package host : socket des capacités (todo_modules-officiels.md, lot O5a ;
// doc_modules-externes-protocole.md, §5 et §6). Les modules externes y demandent au panneau
// d'agir à leur place. Chaque appel est vérifié : module reconnu par le compte Linux de son
// processus (SO_PEERCRED), activé, permission approuvée, tâche ouverte par un utilisateur dont
// les droits valent toujours.
//
// Une tâche en échec, trop longue, ou dont le module s'est arrêté est défaite ici : les sites
// créés pendant la tâche sont supprimés par la suppression ordinaire.
package host

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/databases"
	"w3panel/internal/extmanage"
	"w3panel/internal/extmodule"
	"w3panel/internal/lifecycle"
	"w3panel/internal/secret"
	"w3panel/internal/site"
	"w3panel/internal/sitecreate"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

// Bornes (protocole, §8).
const (
	maxBody       = 1 << 20
	callsPerSec   = 60
	JobTimeout    = time.Hour
	SecretTTL     = 24 * time.Hour
	jobRetention  = 30 * 24 * time.Hour
	maxModuleJobs = 4 // tâches en cours par module
	sweepInterval = 5 * time.Second
)

// Codes d'erreur du protocole (§8).
const (
	codeProtocol    = "PROTOCOL_UNSUPPORTED"
	codeDenied      = "PERMISSION_DENIED"
	codeJobRequired = "JOB_REQUIRED"
	codeHost        = "HOST_NOT_ALLOWED"
	codeNotFound    = "NOT_FOUND"
	codeInvalid     = "INVALID"
	codeTooLarge    = "TOO_LARGE"
	codeRate        = "RATE_LIMITED"
	codeUnavailable = "UNAVAILABLE"
	codeInternal    = "INTERNAL"
)

// callError : refus rendu au module.
type callError struct {
	status  int
	code    string
	message string
	fields  map[string][]string // INVALID : refus par champ, traduits
}

func (e *callError) Error() string { return e.code + " : " + e.message }

func refuse(status int, code, format string, a ...any) *callError {
	return &callError{status: status, code: code, message: fmt.Sprintf(format, a...)}
}

// Peer : processus à l'autre bout du socket.
type Peer struct {
	Module string
	PID    int
}

// PHPVersion : version de PHP proposée à la création des sites.
type PHPVersion struct {
	Version    string   `json:"version"`
	Extensions []string `json:"extensions"`
}

// ServerInfo : réponse de GET /v1/server.
type ServerInfo struct {
	Hostname  string `json:"hostname"`
	OS        string `json:"os"`
	OSVersion string `json:"osVersion"`
	Version   string `json:"w3panelVersion"`
	// MailReady : le serveur d'envoi du panneau est réglé (mail.send peut aboutir).
	MailReady bool `json:"mailReady"`
}

// Host : socket des capacités et tâches des modules externes. Les fonctions sont celles du
// panneau : une création ou une suppression passe par les mêmes contrôles que ses pages.
type Host struct {
	DB         *store.DB
	Cipher     *secret.Cipher
	Modules    *extmanage.Manager
	Creator    func() *sitecreate.Creator
	DeleteSite func(ctx context.Context, s *site.Site) error
	Server     func(ctx context.Context) ServerInfo
	PHP        func(ctx context.Context) ([]PHPVersion, error)
	SQLServers func(ctx context.Context) ([]databases.ServerRow, error)
	// Sur les sites d'une tâche (sitecalls.go) : bases, commandes, accès de nginx, e-mail.
	Databases func() (Databases, error)
	Runner    system.Runner
	WebAccess func(ctx context.Context, s *site.Site) error
	SendMail  func(ctx context.Context, to, subject, text string) error
	Translate func(locale, message string) string
	// KeyActive : la clé d'API existe et n'est ni révoquée ni expirée ; relu à chaque appel fait
	// par une tâche qu'elle a lancée.
	KeyActive func(ctx context.Context, id string) (bool, error)
	Tasks     *lifecycle.Tasks
	HTTP      *http.Client // net.fetch
	Now       func() time.Time
	Log       *slog.Logger
	// PeerOf et Alive : identité et présence du processus d'un module (nil : SO_PEERCRED et
	// kill 0) ; remplacées par les essais.
	PeerOf func(c net.Conn) (Peer, error)
	Alive  func(pid int) bool

	mu       sync.Mutex
	requests map[string]Request
	live     map[string]*liveJob
	rate     map[string]*rateWindow
}

type rateWindow struct {
	second int64
	calls  int
}

// Request : requête d'un utilisateur en cours de traitement par un module. Tant qu'elle dure,
// le module peut agir en son nom avec W3P-Request-Id.
type Request struct {
	Module string
	User   *account.User
	Locale string
	// Action : envoi d'un formulaire ou d'un bouton (jeton CSRF vérifié). Afficher une page ne
	// permet pas d'ouvrir une tâche : un simple lien suffirait à en lancer une.
	Action        bool
	IP, UserAgent string
	// Key : requête venue de l'API (lot O6) ; vide : du panneau. User est alors le compte de la
	// clé (identifiant 0 : aucun, droits d'administrateur), sous le nom porté au journal d'audit.
	Key APIKey
}

// Begin inscrit une requête d'utilisateur ; la fonction rendue la retire.
func (h *Host) Begin(id string, r Request) (end func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.requests == nil {
		h.requests = map[string]Request{}
	}
	h.requests[id] = r
	return func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		delete(h.requests, id)
	}
}

// Listen ouvre le socket. Il est ouvert à tous les comptes, mais seul un processus d'un compte
// w3panel-mod-* passe Accept : un site qui s'y connecte est coupé avant toute lecture.
func Listen(path string) (net.Listener, error) { return listen(path, 0o666) }

func listen(path string, mode os.FileMode) (net.Listener, error) {
	if st, err := os.Lstat(path); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s existe et n'est pas un socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, mode); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// peerConn : connexion d'un module reconnu.
type peerConn struct {
	net.Conn
	peer Peer
}

type peerListener struct {
	net.Listener
	peerOf func(net.Conn) (Peer, error)
}

func (l peerListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		p, err := l.peerOf(c)
		if err != nil {
			c.Close()
			continue
		}
		return peerConn{c, p}, nil
	}
}

// credentials : compte et processus au bout de la connexion (SO_PEERCRED).
func credentials(c net.Conn) (*syscall.Ucred, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return nil, errors.New("socket Unix attendu")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return nil, err
	}
	var cred *syscall.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return nil, err
	}
	return cred, cerr
}

func randomID() (string, error) {
	raw := make([]byte, 16)
	_, err := rand.Read(raw)
	return hex.EncodeToString(raw), err
}

// peerOf : module d'après le compte du processus (SO_PEERCRED, donné par le noyau).
func peerOf(c net.Conn) (Peer, error) {
	cred, err := credentials(c)
	if err != nil {
		return Peer{}, err
	}
	u, err := user.LookupId(strconv.FormatUint(uint64(cred.Uid), 10))
	if err != nil {
		return Peer{}, err
	}
	id, ok := strings.CutPrefix(u.Username, extmodule.AccountName(""))
	if !ok || extmodule.ValidID(id) != nil {
		return Peer{}, fmt.Errorf("compte %s : pas un module", u.Username)
	}
	return Peer{Module: id, PID: int(cred.Pid)}, nil
}

// alive : le processus existe (EPERM : il est à un autre compte, donc présent).
func alive(pid int) bool { return !errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) }

func (h *Host) alive(pid int) bool {
	if h.Alive != nil {
		return h.Alive(pid)
	}
	return alive(pid)
}

type peerKey struct{}

// Run reprend les tâches interrompues, sert ln et surveille les tâches jusqu'à la fin de ctx.
func (h *Host) Run(ctx context.Context, ln net.Listener) error {
	if err := h.recover(ctx); err != nil {
		ln.Close()
		return err
	}
	identify := h.PeerOf
	if identify == nil {
		identify = peerOf
	}
	// Pas de WriteTimeout : une création de site peut durer plusieurs minutes ; elle est bornée
	// par la durée de la tâche.
	srv := &http.Server{Handler: h.routes(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: time.Minute,
		MaxHeaderBytes: 16 << 10, ErrorLog: slog.NewLogLogger(h.Log.Handler(), slog.LevelWarn),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if pc, ok := c.(peerConn); ok {
				ctx = context.WithValue(ctx, peerKey{}, pc.peer)
			}
			return ctx
		}}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(peerListener{ln, identify}) }()
	t := time.NewTicker(sweepInterval)
	defer t.Stop()
	for {
		select {
		case err := <-done:
			return err
		case <-ctx.Done():
			// Les opérations en cours sont suivies par Tasks : le panneau les attend.
			srv.Close()
			return nil
		case <-t.C:
			h.sweep(ctx)
		}
	}
}

// call : appel d'un module, déjà identifié.
type call struct {
	h      *Host
	r      *http.Request
	peer   Peer
	module *extmanage.Installed
	job    *liveJob // permission « tâche », ou en-tête W3P-Job-Id donné
	role   string   // rôle actuel de l'utilisateur de la tâche
}

// need : ce qu'une route exige en plus d'un module activé.
type need struct {
	permission string // "" : aucune (tâches)
	job        bool
	body       int64 // taille du corps (0 : maxBody)
}

// checkSitePattern : seule route de sites.create sans tâche ; elle ne crée rien.
const checkSitePattern = "POST /v1/sites/check"

func (h *Host) routes() http.Handler {
	mux := http.NewServeMux()
	add := func(pattern string, permission string, f func(*call) (any, error), body ...int64) {
		n := need{permission: permission, body: maxBody}
		if len(body) > 0 {
			n.body = body[0]
		}
		if permission != "" {
			p, ok := extmodule.LookupPermission(permission)
			if !ok {
				panic("permission inconnue : " + permission)
			}
			n.job = p.Job && pattern != checkSitePattern
		}
		mux.Handle(pattern, h.route(n, f))
	}
	add("GET /v1/server", "server.read", (*call).server)
	add("GET /v1/php", "server.php.read", (*call).php)
	add("GET /v1/databases/servers", "databases.servers.read", (*call).sqlServers)
	add("GET /v1/clients", "clients.read", (*call).clients)
	add("POST /v1/fetch", "net.fetch", (*call).fetch)
	add("POST /v1/audit", "audit.write", (*call).audit)
	add("POST /v1/sites", "sites.create", (*call).createSite)
	add(checkSitePattern, "sites.create", (*call).checkSite)
	add("POST /v1/sites/{id}/databases", "site.databases.create", onSite((*call).createDatabase))
	add("POST /v1/sites/{id}/databases/{name}/execute", "site.databases.execute", onSite((*call).executeSQL), maxSQLBody)
	add("POST /v1/sites/{id}/archive", "site.archive.deploy", onSite((*call).deployArchive))
	add("GET /v1/sites/{id}/files/{path...}", "site.files.read", onSite((*call).readFile))
	add("PUT /v1/sites/{id}/files/{path...}", "site.files.write", onSite((*call).writeFile), maxFileBody)
	add("DELETE /v1/sites/{id}/files/{path...}", "site.files.write", onSite((*call).deleteFile))
	add("POST /v1/sites/{id}/chmod", "site.files.write", onSite((*call).chmod))
	add("POST /v1/sites/{id}/php", "site.php.run", onSite((*call).runPHP))
	add("POST /v1/sites/{id}/client", "sites.assign", onSite((*call).assignClient))
	add("POST /v1/sites/{id}/mail", "mail.send", onSite((*call).sendMail))
	add("POST /v1/jobs", "", (*call).openJob)
	add("POST /v1/jobs/{id}/progress", "", (*call).progress)
	add("POST /v1/jobs/{id}/finish", "", (*call).finish)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, refuse(http.StatusNotFound, codeNotFound, "not found"))
	})
	return mux
}

// route : contrôles communs, puis f ; sa réponse est écrite en JSON.
func (h *Host) route(n need, f func(*call) (any, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Opération comptée : à l'arrêt du panneau, elle finit ou se défait avant sa sortie.
		defer h.Tasks.Track()()
		r.Body = http.MaxBytesReader(w, r.Body, n.body)
		peer, _ := r.Context().Value(peerKey{}).(Peer)
		out, err := h.serve(n, f, peer, r)
		var refused *callError
		switch {
		case err == nil:
			writeJSON(w, http.StatusOK, out)
		case errors.As(err, &refused):
			h.Log.Warn("module externe : appel refusé", "module", peer.Module, "appel", r.Method+" "+r.URL.Path, "erreur", err)
			writeError(w, refused)
		default:
			// Le détail (chemins, commandes) reste dans le journal du panneau.
			h.Log.Error("module externe : appel en échec", "module", peer.Module, "appel", r.Method+" "+r.URL.Path, "erreur", err)
			writeError(w, refuse(http.StatusInternalServerError, codeInternal, "internal error, see the panel log"))
		}
	})
}

func (h *Host) serve(n need, f func(*call) (any, error), peer Peer, r *http.Request) (any, error) {
	if peer.Module == "" {
		return nil, refuse(http.StatusForbidden, codeDenied, "unknown caller")
	}
	if r.Header.Get("W3P-Protocol") != strconv.Itoa(extmodule.ProtocolVersion) {
		return nil, refuse(http.StatusBadRequest, codeProtocol, "protocol %d expected", extmodule.ProtocolVersion)
	}
	if !h.allow(peer.Module) {
		return nil, refuse(http.StatusTooManyRequests, codeRate, "more than %d calls per second", callsPerSec)
	}
	m, err := h.Modules.Get(r.Context(), peer.Module)
	if err != nil {
		return nil, err
	}
	if m == nil || !m.Enabled {
		return nil, refuse(http.StatusForbidden, codeDenied, "module not enabled")
	}
	if n.permission != "" && !slices.Contains(m.Permissions, n.permission) {
		return nil, refuse(http.StatusForbidden, codeDenied, "permission %s not approved", n.permission)
	}
	c := &call{h: h, r: r, peer: peer, module: m}
	if id := r.Header.Get("W3P-Job-Id"); n.job || id != "" {
		if c.job, c.role, err = h.running(r.Context(), peer, id); err != nil {
			return nil, err
		}
	}
	return f(c)
}

func (h *Host) allow(module string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.rate == nil {
		h.rate = map[string]*rateWindow{}
	}
	w, now := h.rate[module], time.Now().Unix()
	if w == nil || w.second != now {
		w = &rateWindow{second: now}
		h.rate[module] = w
	}
	w.calls++
	return w.calls <= callsPerSec
}

// request : requête d'utilisateur en cours nommée par W3P-Request-Id ; celle de ce module.
func (c *call) request() (Request, error) {
	c.h.mu.Lock()
	r, ok := c.h.requests[c.r.Header.Get("W3P-Request-Id")]
	c.h.mu.Unlock()
	if !ok || r.Module != c.peer.Module {
		return Request{}, refuse(http.StatusForbidden, codeDenied, "no user request in progress under this W3P-Request-Id")
	}
	return r, nil
}

// decode lit le corps JSON ; champs inconnus ignorés, comme le veut le protocole.
func (c *call) decode(v any) error {
	if err := json.NewDecoder(c.r.Body).Decode(v); err != nil {
		var big *http.MaxBytesError
		if errors.As(err, &big) {
			return refuse(http.StatusRequestEntityTooLarge, codeTooLarge, "body larger than %d bytes", big.Limit)
		}
		return refuse(http.StatusBadRequest, codeInvalid, "invalid JSON body")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, e *callError) {
	body := map[string]any{"code": e.code, "message": e.message}
	if len(e.fields) > 0 {
		body["fields"] = e.fields
	}
	writeJSON(w, e.status, map[string]any{"error": body})
}
