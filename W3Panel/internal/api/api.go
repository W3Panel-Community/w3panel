// Package api est le serveur de l'API REST de W3Panel (binaire w3panel-api,
// decisions.md G-037, docs/doc_api.md). Chaque route est décrite une seule fois (Route) : la
// même table sert au routage, au contrôle des portées et à la spécification OpenAPI 3.1.
//
// Les modules (sites, utilisateurs, bases…) appellent les mêmes cas d'usage que le panneau
// et la CLI ; ce paquet ne contient que le transport : authentification, portées,
// limitation de débit, audit, enveloppe JSON, documentation.
package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"reflect"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"w3panel/internal/addrkey"
	"w3panel/internal/api/apikey"
	"w3panel/internal/sitelock"
	"w3panel/internal/store"

	"w3panel/internal/web"
)

// Prefix : préfixe de toutes les routes versionnées.
const Prefix = "/api/v1"

// maxBody : taille maximale d'un corps JSON.
const maxBody = 1 << 20

// Alt : réponse de succès supplémentaire d'une route (Ctx.Status la choisit à l'exécution).
type Alt struct {
	Status      int
	Response    any    // exemple de type de data ; nil : data vide
	Description string // quand cette réponse est rendue
}

// Route décrit un endpoint.
type Route struct {
	Method, Path string // Path relatif à Prefix, avec {paramètres}
	Tag          string
	Summary      string
	Description  string
	// Scope : portée exigée ; vide : authentification seule.
	Scope string
	// Access : rôle minimal de l'utilisateur du panneau auquel la clé est rattachée
	// (AccessAdmin par défaut : une route non classée est réservée aux administrateurs).
	// Contrôlé par Server.Authorize ; une clé sans utilisateur a les droits d'un administrateur.
	Access string
	// Request : exemple de type du corps JSON (nil : aucun corps).
	Request any
	// RequestSchema : schéma JSON du corps, à la place de Request (route d'un module externe).
	RequestSchema json.RawMessage
	// Response : exemple de type de data (nil : data vide).
	Response any
	// Status : code de succès (200 par défaut ; 201 création, 202 tâche, 204 sans corps).
	Status int
	// Alt : autres réponses de succès possibles (AX-12) : par exemple 202 et une tâche quand la
	// variante demandée est longue ; déclarées dans la spécification.
	Alt []Alt
	// Query : paramètres de requête documentés.
	Query []Param
	// Confirm : opération destructive, ?confirm=<valeur du paramètre de chemin nommé> exigé.
	Confirm string
	// Errors : codes d'erreur métier possibles (documentation).
	Errors []string
	// Paginated : liste paginée par le cadre (?page=, ?perPage=) ; le gestionnaire rend la liste
	// entière, meta.pagination porte le total.
	Paginated bool
	// Raw : en cas de succès, le gestionnaire écrit lui-même la réponse (téléchargement d'une
	// archive, type RawType) ; les erreurs rendues avant le premier octet gardent l'enveloppe.
	Raw     bool
	RawType string
	Handle  func(c *Ctx) (any, error)
}

// Rôle minimal d'une route (Route.Access), du plus fermé au plus ouvert.
const (
	AccessAdmin   = ""        // administrateurs seulement (défaut)
	AccessManager = "manager" // gestionnaires de sites et administrateurs
	AccessUser    = "user"    // tout utilisateur, limité à ses sites par les gestionnaires
)

// Param : paramètre de requête.
type Param struct {
	Name, Description string
	Required          bool
}

// Ctx : contexte d'une requête authentifiée.
type Ctx struct {
	W   http.ResponseWriter
	R   *http.Request
	Key *apikey.Key
	// Message : message de succès de l'enveloppe (facultatif).
	Message string
	// Status : remplace le code de succès de la route (facultatif).
	Status int
	// Actor : auteur des événements écrits dans le journal d'audit de W3Panel.
	Actor     string
	RequestID string
	ClientIP  string
	// Streamed : route Raw, la réponse a commencé (en-têtes écrits) ; une erreur ne peut plus
	// être rendue au client, elle est seulement journalisée.
	Streamed bool
	// audited : un événement d'audit a été écrit pour cette requête (MarkAudited). Atomique :
	// une tâche lancée par la requête peut écrire le sien après la réponse.
	audited atomic.Bool
}

// MarkAudited note qu'un événement d'audit a été écrit pour cette requête : le cadre n'écrira
// pas l'événement générique des écritures (Server.AfterWrite).
func (c *Ctx) MarkAudited() { c.audited.Store(true) }

// Audited : un événement d'audit a déjà été écrit pour cette requête.
func (c *Ctx) Audited() bool { return c.audited.Load() }

// Param renvoie un paramètre de chemin.
func (c *Ctx) Param(name string) string { return c.R.PathValue(name) }

// Decode lit le corps JSON dans v : Content-Type JSON ou absent (415 sinon), champs inconnus
// refusés, 1 Mio au plus (413), un seul objet.
func (c *Ctx) Decode(v any) error {
	if ct := c.R.Header.Get("Content-Type"); ct != "" && !strings.HasPrefix(ct, "application/json") {
		return &Error{Status: http.StatusUnsupportedMediaType, Code: "UNSUPPORTED_MEDIA_TYPE", Message: "Content-Type application/json attendu"}
	}
	dec := json.NewDecoder(http.MaxBytesReader(c.W, c.R.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var mb *http.MaxBytesError
		if errors.As(err, &mb) {
			return &Error{Status: http.StatusRequestEntityTooLarge, Code: "BODY_TOO_LARGE", Message: "corps limité à 1 Mio"}
		}
		// Type d'un champ : détail par champ, sans les noms des types Go (R5, audit du 22 nov. 2026).
		var te *json.UnmarshalTypeError
		if errors.As(err, &te) && te.Field != "" {
			return &Error{Status: http.StatusBadRequest, Code: "INVALID_JSON", Message: "corps JSON invalide",
				Details: map[string][]string{te.Field: {"type attendu : " + jsonKind(te.Type)}}}
		}
		return BadRequest("INVALID_JSON", "corps JSON invalide : "+err.Error())
	}
	if dec.More() {
		return BadRequest("INVALID_JSON", "un seul objet JSON attendu")
	}
	return nil
}

// jsonKind : nom JSON d'un type Go attendu (message d'erreur de type d'un champ).
func jsonKind(t reflect.Type) string {
	switch t.Kind() {
	case reflect.String:
		return "chaîne"
	case reflect.Bool:
		return "booléen"
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return "entier"
	case reflect.Float32, reflect.Float64:
		return "nombre"
	case reflect.Slice, reflect.Array:
		return "liste"
	case reflect.Map, reflect.Struct:
		return "objet"
	}
	return "autre"
}

// Error : erreur renvoyée au client (code stable, message lisible, détails facultatifs).
type Error struct {
	Status  int
	Code    string
	Message string
	Details any
}

// Error renvoie « CODE: message » (interface error).
func (e *Error) Error() string { return e.Code + ": " + e.Message }

// BadRequest construit une erreur 400 (requête invalide).
func BadRequest(code, msg string) *Error {
	return &Error{Status: http.StatusBadRequest, Code: code, Message: msg}
}

// NotFound construit une erreur 404 (ressource absente).
func NotFound(code, msg string) *Error {
	return &Error{Status: http.StatusNotFound, Code: code, Message: msg}
}

// Conflict construit une erreur 409 (conflit avec l'état actuel).
func Conflict(code, msg string) *Error {
	return &Error{Status: http.StatusConflict, Code: code, Message: msg}
}

// Unprocessable : 422, avec les violations de validation par champ.
func Unprocessable(code, msg string, details any) *Error {
	return &Error{Status: http.StatusUnprocessableEntity, Code: code, Message: msg, Details: details}
}

// ActionInput : corps d'une route « …/actions » (docs/doc_api.md, Conventions ; G-159) : opération qui
// n'est ni une création, ni une lecture, ni une modification. Une route dont les actions
// prennent des paramètres déclare son propre type, avec le même champ action.
type ActionInput struct {
	Action string `json:"action" doc:"nom de l'action"`
}

// InvalidParam : paramètre de requête refusé, 422 INVALID_PARAMETER avec le détail du champ
// (AX-39, audit du 22 nov. 2026 : un seul code pour tous les paramètres hors filtres et tri).
func InvalidParam(name, msg string) *Error {
	return Unprocessable("INVALID_PARAMETER", "paramètre de requête refusé", map[string][]string{name: {msg}})
}

// UnknownAction : 422 pour une action absente de la liste de la route.
func UnknownAction(action string, allowed ...string) *Error {
	return Unprocessable("UNKNOWN_ACTION", "action inconnue : "+action, map[string][]string{"action": {"une valeur parmi : " + strings.Join(allowed, ", ")}})
}

// FilterValues lit un filtre de liste (?nom=a,b) : valeurs séparées par des virgules, sans
// vide ; nil si le filtre est absent. Avec allowed, toute autre valeur est refusée (422
// INVALID_FILTER).
func FilterValues(r *http.Request, name string, allowed ...string) ([]string, error) {
	raw := r.URL.Query().Get(name)
	if raw == "" {
		return nil, nil
	}
	var out []string
	for _, v := range strings.Split(raw, ",") {
		if v = strings.TrimSpace(v); v == "" {
			continue
		}
		if len(allowed) > 0 && !slices.Contains(allowed, v) {
			return nil, Unprocessable("INVALID_FILTER", "filtre invalide", map[string][]string{name: {"une ou plusieurs valeurs parmi : " + strings.Join(allowed, ", ")}})
		}
		out = append(out, v)
	}
	return out, nil
}

// SortParam lit le tri d'une liste (?sort=champ, ou ?sort=-champ pour l'ordre décroissant) parmi
// les champs permis ; absent : field vide. Tout autre champ : 422 INVALID_SORT.
func SortParam(r *http.Request, allowed ...string) (field string, desc bool, err error) {
	raw := r.URL.Query().Get("sort")
	if raw == "" {
		return "", false, nil
	}
	field, desc = strings.TrimPrefix(raw, "-"), strings.HasPrefix(raw, "-")
	if !slices.Contains(allowed, field) {
		return "", false, Unprocessable("INVALID_SORT", "tri invalide", map[string][]string{"sort": {"un champ parmi : " + strings.Join(allowed, ", ") + " (précédé de « - » pour l'ordre décroissant)"}})
	}
	return field, desc, nil
}

// Envelope : forme de toutes les réponses (docs/doc_api.md, Conventions ; G-155). Succès :
// {data, meta} ; erreur : {error}.
type Envelope struct {
	Data  any        `json:"data,omitempty"`
	Meta  *Meta      `json:"meta,omitempty"`
	Error *ErrorBody `json:"error,omitempty"`
}

// Meta : informations autour de data.
type Meta struct {
	// Message : remarque lisible (tâche lancée, annulation demandée…).
	Message    string      `json:"message,omitempty"`
	Pagination *Pagination `json:"pagination,omitempty"`
}

// Pagination d'une liste.
type Pagination struct {
	Page       int `json:"page"`
	PerPage    int `json:"perPage"`
	Total      int `json:"total"`
	TotalPages int `json:"totalPages"`
}

// Pagination : taille de page par défaut et maximale.
const (
	DefaultPerPage = 20
	MaxPerPage     = 100
)

// ErrorBody : bloc d'erreur. RequestID reprend l'en-tête X-Request-Id.
type ErrorBody struct {
	Code      string        `json:"code"`
	Message   string        `json:"message"`
	Details   []ErrorDetail `json:"details"`
	RequestID string        `json:"requestId"`
}

// ErrorDetail : précision d'une erreur (champ refusé et motif, identifiant en cause…).
type ErrorDetail struct {
	Field   string `json:"field,omitempty"`
	Message string `json:"message"`
}

// errorDetails met Error.Details sous la forme de la liste rendue au client : violations par
// champ (map[string][]string), couples nom-valeur (map[string]string) ou liste déjà formée.
func errorDetails(d any) []ErrorDetail {
	out := []ErrorDetail{}
	switch v := d.(type) {
	case []ErrorDetail:
		return v
	case map[string][]string:
		for _, field := range sortedKeys(v) {
			for _, msg := range v[field] {
				out = append(out, ErrorDetail{Field: field, Message: msg})
			}
		}
	case map[string]string:
		for _, field := range sortedKeys(v) {
			out = append(out, ErrorDetail{Field: field, Message: v[field]})
		}
	case nil:
	default:
		out = append(out, ErrorDetail{Message: fmt.Sprint(v)})
	}
	return out
}

// sortedKeys : clés triées (réponses stables).
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// writeJSON écrit une réponse JSON avec le code HTTP donné.
func writeJSON(w http.ResponseWriter, status int, v any) {
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeError écrit une erreur dans l'enveloppe de l'API ({error}), avec l'identifiant de la
// requête (posé en en-tête par base).
func writeError(w http.ResponseWriter, e *Error) {
	writeJSON(w, e.Status, Envelope{Error: &ErrorBody{Code: e.Code, Message: e.Message, Details: errorDetails(e.Details),
		RequestID: w.Header().Get("X-Request-Id")}})
}

// pageParams lit ?page= et ?perPage= ; contrôlés avant le gestionnaire (AX-25, audit du 22 nov.
// 2026 : une pagination invalide ne fait plus faire le travail de la route pour rien) et bornés
// (AX-24 : une page immense débordait le calcul du début de page, panique et 500).
func pageParams(r *http.Request) (int, int, error) {
	page, perPage := 1, DefaultPerPage
	q := r.URL.Query()
	bad := func(name string) error {
		return Unprocessable("INVALID_PAGINATION", "pagination invalide", map[string][]string{name: {fmt.Sprintf("entier de 1 à %d attendu", map[string]int{"page": 1 << 30, "perPage": MaxPerPage}[name])}})
	}
	if v := q.Get("page"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1<<30 {
			return 0, 0, bad("page")
		}
		page = n
	}
	if v := q.Get("perPage"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > MaxPerPage {
			return 0, 0, bad("perPage")
		}
		perPage = n
	}
	return page, perPage, nil
}

// pageOf découpe la liste data à la page demandée.
func pageOf(data any, page, perPage int) (any, *Pagination, error) {
	list := reflect.ValueOf(data)
	if !list.IsValid() || list.Kind() != reflect.Slice {
		return data, nil, nil
	}
	total := list.Len()
	start := min((page-1)*perPage, total)
	end := min(start+perPage, total)
	pages := (total + perPage - 1) / perPage
	out := reflect.MakeSlice(list.Type(), 0, end-start) // jamais null dans le JSON, même vide
	out = reflect.AppendSlice(out, list.Slice(start, end))
	return out.Interface(), &Pagination{Page: page, PerPage: perPage, Total: total, TotalPages: pages}, nil
}

// Server assemble les routes et les contrôles.
type Server struct {
	Keys    *apikey.Store
	AuditDB *store.DB
	Log     *slog.Logger
	Version string
	// RateLimit : requêtes par minute et par clé (120 si nul).
	RateLimit  int
	AllowedIPs []netip.Prefix
	// TrustedProxies : relais dont on lit X-Forwarded-For (mode proxy du panneau).
	TrustedProxies []netip.Prefix
	// RelayToken : jeton du relais du panneau (RelayToken(secret applicatif), G-173). Une requête
	// venue de la boucle locale avec l'en-tête RelayHeader égal à ce jeton est une requête relayée
	// par le panneau : l'adresse du client est celle de X-Forwarded-For. Vide : aucun relais cru.
	RelayToken string
	TLS        bool
	Now        func() time.Time
	// Authorize contrôle les droits de l'utilisateur du panneau auquel la clé est rattachée
	// (rôle minimal de la route, compte actif) et peut remplacer c.R pour y porter cet
	// utilisateur ; une erreur *Error est rendue au client. nil : aucun contrôle de rôle.
	Authorize func(c *Ctx, rt Route) error
	// AfterWrite est appelé après toute écriture réussie (méthode autre que GET) dont le
	// gestionnaire n'a pas écrit lui-même d'événement d'audit (Ctx.MarkAudited) : aucune
	// écriture ne reste sans trace dans le journal d'audit du panneau (audit de l'API, API-4).
	AfterWrite func(c *Ctx, rt Route)

	// Dynamic : routes en plus des routes fixes, relues à chaque requête qu'aucune route fixe ne sert
	// (modules externes : installés ou mis à jour sans redémarrer l'API). version change avec elles ;
	// une route fixe l'emporte toujours. nil : aucune.
	Dynamic func(ctx context.Context) (routes []Route, version string, err error)

	routes  []Route
	once    sync.Once
	limiter *limiter
	authBad *limiter
	anon    *limiter
	// refusals et blocked : journal des refus, borné par adresse (AX-36).
	refusals, blocked *limiter
}

// Add enregistre des routes.
func (s *Server) Add(routes ...Route) { s.routes = append(s.routes, routes...) }

// Routes renvoie la table des routes (documentation, tests de couverture).
func (s *Server) Routes() []Route { return s.routes }

// now renvoie l'heure courante (horloge du test si fournie).
func (s *Server) now() time.Time {
	if s.Now == nil {
		return time.Now()
	}
	return s.Now()
}

// logger renvoie le journal du serveur (journal par défaut sinon).
func (s *Server) logger() *slog.Logger {
	if s.Log == nil {
		return slog.Default()
	}
	return s.Log
}

// requestID : identifiant de la requête (en-tête X-Request-Id, journaux, audit). Le relais du
// panneau transmet celui qu'il a déjà donné ; celui d'un autre client est ignoré.
func (s *Server) requestID(r *http.Request) string {
	if _, relayed := s.relayedIP(r); relayed {
		if id := r.Header.Get(web.RequestIDHeader); web.ValidRequestID(id) {
			return id
		}
	}
	return web.NewRequestID()
}

// router : routes servies ensemble.
type router struct {
	mux, paths *http.ServeMux // paths : mêmes chemins sans méthode : 405 au lieu de 404
	allowed    map[string][]string
	routes     []Route
	version    string
	specOnce   sync.Once
	spec       []byte
}

func (s *Server) newRouter(routes []Route, version string) *router {
	out := &router{mux: http.NewServeMux(), paths: http.NewServeMux(), allowed: map[string][]string{}, routes: routes, version: version}
	for _, rt := range routes {
		pattern := Prefix + rt.Path
		out.mux.Handle(rt.Method+" "+pattern, s.wrap(rt))
		if _, ok := out.allowed[pattern]; !ok {
			out.paths.Handle(pattern, http.NotFoundHandler())
		}
		out.allowed[pattern] = append(out.allowed[pattern], rt.Method)
	}
	return out
}

// Handler construit le gestionnaire HTTP.
func (s *Server) Handler() http.Handler {
	s.once.Do(func() {
		rate := s.RateLimit
		if rate < 1 {
			rate = 120
		}
		s.limiter = newLimiter(rate, time.Minute, s.now)
		s.authBad = newLimiter(20, time.Minute, s.now)
		// Requêtes publiques (spécification) : 60 par minute et par adresse (AX-37).
		s.anon = newLimiter(60, time.Minute, s.now)
		s.refusals = newLimiter(5, time.Minute, s.now)
		s.blocked = newLimiter(1, time.Minute, s.now)
	})
	fixed := s.newRouter(s.routes, "")
	mux := fixed.mux
	// Routes dynamiques : routeur gardé tant que leur version ne change pas.
	var dynMu sync.Mutex
	dyn := s.newRouter(nil, "")
	dynamic := func(ctx context.Context) *router {
		if s.Dynamic == nil {
			return dyn
		}
		routes, version, err := s.Dynamic(ctx)
		dynMu.Lock()
		defer dynMu.Unlock()
		if err != nil { // base occupée : routes d'avant
			s.logger().Error("api : routes des modules externes", "erreur", err)
			return dyn
		}
		if version != dyn.version {
			dyn = s.newRouter(routes, version)
		}
		return dyn
	}
	mux.HandleFunc("GET "+Prefix+"/openapi.json", func(w http.ResponseWriter, r *http.Request) {
		if !s.anon.allow(addrkey.Of(requestInfoFrom(r.Context()).ip)) {
			writeError(w, &Error{Status: http.StatusTooManyRequests, Code: "RATE_LIMITED", Message: "limite de requêtes atteinte"})
			return
		}
		// Calculée une fois par version des routes (AX-37) : publique, elle était refaite par
		// réflexion à chaque requête.
		d := dynamic(r.Context())
		d.specOnce.Do(func() { d.spec, _ = json.Marshal(s.OpenAPI(d.routes...)) })
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write(d.spec)
	})
	docs := docsHandler()
	mux.Handle("GET /api/docs/", docs)
	mux.HandleFunc("GET /api/docs", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/api/docs/", http.StatusMovedPermanently)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		d := dynamic(r.Context())
		for _, rt := range []*router{fixed, d} {
			if _, pattern := rt.paths.Handler(r); pattern != "" {
				if _, served := d.mux.Handler(r); rt == d && served != "" {
					d.mux.ServeHTTP(w, r)
					return
				}
				w.Header().Set("Allow", strings.Join(rt.allowed[pattern], ", "))
				writeError(w, &Error{Status: http.StatusMethodNotAllowed, Code: "METHOD_NOT_ALLOWED", Message: "méthode non permise sur cette ressource"})
				return
			}
		}
		writeError(w, NotFound("NOT_FOUND", "ressource inconnue"))
	})
	return s.base(mux)
}

// statusRecorder retient le code HTTP de la réponse (journal d'audit).
type statusRecorder struct {
	http.ResponseWriter
	status int
}

// WriteHeader retient le premier code HTTP avant de le transmettre.
func (r *statusRecorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

// Write retient le code 200 implicite si aucun code n'a été écrit.
func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}

// Unwrap donne accès à la réponse d'origine (http.ResponseController).
func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// requestInfo réunit la clé authentifiée et l'identifiant de la requête en cours.
type requestInfo struct {
	id, ip  string
	keyID   string
	keyName string
}

// requestInfoKey est la clé de contexte de requestInfo.
type requestInfoKey struct{}

// base : en-têtes de sécurité, identifiant de requête, adresse du client, pair direct en
// HTTP clair, liste d'adresses autorisées, reprise après panique,
// audit des requêtes authentifiées.
func (s *Server) base(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := s.now()
		info := &requestInfo{id: s.requestID(r), ip: s.clientIP(r)}
		h := w.Header()
		h.Set("X-Request-Id", info.id)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		if s.TLS {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		rec := &statusRecorder{ResponseWriter: w}
		defer func() {
			if v := recover(); v != nil {
				s.logger().Error("api : panique", "valeur", fmt.Sprint(v), "chemin", r.URL.Path, "request_id", info.id, "pile", string(debug.Stack()))
				if rec.status == 0 {
					writeError(rec, &Error{Status: 500, Code: "INTERNAL_ERROR", Message: "erreur interne"})
				}
			}
			// Seules les requêtes authentifiées sont écrites en base : un client refusé (adresse,
			// jeton absent ou faux, débit) ne doit pas pouvoir faire grossir la base de l'API
			// (audit AM-5).
			// Refus d'accès tracés (AX-36, audit du 22 nov. 2026) : 401, 403 et 429 n'étaient
			// écrits nulle part. Cinq lignes par minute et par adresse au plus.
			if (rec.status == http.StatusUnauthorized || rec.status == http.StatusForbidden || rec.status == http.StatusTooManyRequests) &&
				s.refusals.allow(addrkey.Of(info.ip)) {
				s.logger().Info("api : accès refusé", "statut", rec.status, "adresse", info.ip, "clé", info.keyName, "chemin", r.URL.Path, "request_id", info.id)
			}
			if strings.HasPrefix(r.URL.Path, Prefix+"/") && r.URL.Path != Prefix+"/openapi.json" && info.keyID != "" {
				// Réponse envoyée avant l'écriture en base (AX-30) : une base occupée retarde
				// l'audit, plus le client.
				if rec.status != 0 {
					_ = http.NewResponseController(rec.ResponseWriter).Flush()
				}
				s.audit(r, info, rec.status, s.now().Sub(start))
			}
		}()
		if !s.TLS && !s.directPeerAllowed(r) {
			writeError(rec, &Error{Status: http.StatusForbidden, Code: "PROXY_REQUIRED", Message: "HTTP clair : accès par la machine ou par un proxy déclaré seulement"})
			return
		}
		if len(s.AllowedIPs) > 0 && !s.ipAllowed(info.ip) {
			writeError(rec, &Error{Status: http.StatusForbidden, Code: "IP_NOT_ALLOWED", Message: "adresse non autorisée"})
			return
		}
		next.ServeHTTP(rec, r.WithContext(withRequestInfo(r.Context(), info)))
	})
}

// ipAllowed indique si l'adresse appartient à la liste des adresses autorisées (vide : toutes).
func (s *Server) ipAllowed(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, p := range s.AllowedIPs {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// directPeerAllowed : en HTTP clair (développement ou proxy), le pair TCP doit être la
// machine elle-même ou un proxy déclaré. En mode proxy, l'API écoutait sinon en clair sur
// toutes les interfaces, et un client direct envoyait son jeton sur le réseau (audit AM-4).
func (s *Server) directPeerAllowed(r *http.Request) bool {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	a := ap.Addr().Unmap()
	if a.IsLoopback() {
		return true
	}
	for _, p := range s.TrustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// RelayHeader : en-tête qui porte le jeton du relais du panneau.
const RelayHeader = "X-W3Panel-Relay"

// RelayToken : jeton partagé par le panneau et l'API, dérivé du secret applicatif (lisible par
// le compte wpanel seulement) ; vide si le secret l'est. Un processus local sans ce secret (le
// compte d'un site) ne peut pas se faire passer pour le relais ni choisir son adresse.
func RelayToken(appSecret []byte) string {
	if len(appSecret) == 0 {
		return ""
	}
	m := hmac.New(sha256.New, appSecret)
	m.Write([]byte("w3panel-api-relay"))
	return hex.EncodeToString(m.Sum(nil))
}

// relayedIP : adresse du client d'une requête relayée par le panneau (boucle locale, jeton du
// relais juste, une seule adresse dans X-Forwarded-For) ; false sinon.
func (s *Server) relayedIP(r *http.Request) (string, bool) {
	if s.RelayToken == "" {
		return "", false
	}
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || !ap.Addr().Unmap().IsLoopback() {
		return "", false
	}
	got := r.Header.Get(RelayHeader)
	if subtle.ConstantTimeCompare([]byte(got), []byte(s.RelayToken)) != 1 {
		return "", false
	}
	a, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get("X-Forwarded-For")))
	if err != nil {
		return "", false
	}
	return a.Unmap().String(), true
}

// clientIP : adresse TCP ; requête relayée par le panneau : adresse qu'il transmet ; derrière un
// proxy déclaré : comme le panneau, toutes les lignes X-Forwarded-For, première adresse non
// fiable en partant de la droite (une ligne ajoutée par le proxy ne laisse plus passer
// l'adresse choisie par le client, AX-11).
//
// Requête de l'adresse de bouclage qui porte X-Forwarded-For sans le jeton du relais du panneau
// (LP-AUDIT-200) : relayée par un proxy de la machine (le proxy inverse d'un site pointé vers
// l'API, par exemple), elle n'est jamais classée locale. Son adresse est « 0.0.0.0 » : ni locale
// ni autorisée par une clé (l'en-tête, posé par n'importe quel processus de la machine, ne peut
// pas servir à prendre une adresse autorisée), et ses échecs d'authentification ne bloquent pas
// les scripts locaux de l'API, qui n'envoient pas cet en-tête.
func (s *Server) clientIP(r *http.Request) string {
	if ip, ok := s.relayedIP(r); ok {
		return ip
	}
	xff := r.Header.Values("X-Forwarded-For")
	ip := web.ResolveClientIP(r.RemoteAddr, xff, s.TrustedProxies)
	if a, err := netip.ParseAddr(ip); err == nil && a.Unmap().IsLoopback() && len(xff) > 0 {
		return ProxiedLoopbackIP
	}
	return ip
}

// failKey : compteur des échecs d'authentification d'une requête. Par adresse (addrkey.Of), sauf
// pour une requête directe de la boucle locale (APP-5, G-375) : tous les processus de la machine,
// comptes des sites compris, y partagent 127.0.0.1 ; compter par adresse laissait un site bloquer
// tous les scripts locaux de l'administrateur en 20 requêtes. Ses échecs sont comptés par clé
// visée (identifiant lu dans le jeton), ceux d'un jeton absent ou mal formé à part : chacun ne
// bloque que lui-même. Une requête relayée par le panneau porte l'adresse du client ; celle d'un
// proxy de la machine sans le jeton du relais, ProxiedLoopbackIP, reste comptée à part.
func failKey(ip, token string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || !a.Unmap().IsLoopback() {
		return addrkey.Of(ip)
	}
	if id, ok := apikey.TokenID(token); ok {
		return "loopback:" + id
	}
	return "loopback:"
}

// ProxiedLoopbackIP : adresse donnée à une requête de la machine relayée sans le jeton du
// panneau (LP-AUDIT-200).
const ProxiedLoopbackIP = "0.0.0.0"

// wrap : limite des échecs d'authentification par adresse, authentification, adresses
// propres à la clé, débit, portée, confirmation, appel du gestionnaire, enveloppe.
func (s *Server) wrap(rt Route) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info := requestInfoFrom(r.Context())
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		fails := failKey(info.ip, strings.TrimSpace(token))
		if !s.authBad.peek(fails) {
			if s.blocked.allow(fails) {
				s.logger().Warn("api : adresse bloquée après trop d'échecs d'authentification", "adresse", info.ip, "request_id", info.id)
			}
			writeError(w, &Error{Status: http.StatusTooManyRequests, Code: "TOO_MANY_FAILED_AUTH", Message: "trop d'échecs d'authentification, réessayer plus tard"})
			return
		}
		if !ok || token == "" {
			s.authBad.allow(fails)
			w.Header().Set("WWW-Authenticate", `Bearer realm="w3panel-api"`)
			writeError(w, &Error{Status: http.StatusUnauthorized, Code: "UNAUTHENTICATED", Message: "en-tête Authorization: Bearer <clé> requis"})
			return
		}
		key, err := s.Keys.Verify(r.Context(), strings.TrimSpace(token))
		if errors.Is(err, apikey.ErrExpired) {
			// Secret juste, clé arrivée à sa fin de validité : dit au client, qui doit la renouveler.
			s.authBad.allow(fails)
			w.Header().Set("WWW-Authenticate", `Bearer realm="w3panel-api", error="invalid_token", error_description="expired"`)
			writeError(w, &Error{Status: http.StatusUnauthorized, Code: "API_KEY_EXPIRED", Message: "clé d'API expirée : la renouveler (w3panel-api keys renew)"})
			return
		}
		if err != nil {
			if !errors.Is(err, apikey.ErrInvalid) {
				s.logger().Error("api : authentification", "erreur", err)
				writeError(w, &Error{Status: 500, Code: "INTERNAL_ERROR", Message: "erreur interne"})
				return
			}
			s.authBad.allow(fails)
			w.Header().Set("WWW-Authenticate", `Bearer realm="w3panel-api", error="invalid_token"`)
			writeError(w, &Error{Status: http.StatusUnauthorized, Code: "INVALID_API_KEY", Message: "clé d'API invalide ou révoquée"})
			return
		}
		// Adresses autorisées propres à la clé (page « API Keys » du panneau, ou
		// « w3panel-api keys set-ips ») : le jeton seul ne suffit pas ailleurs. Un refus compte
		// comme un échec d'authentification de l'adresse, sans ligne d'audit ni date
		// d'utilisation : une clé fuitée ne peut ni inonder la base ni passer pour utilisée
		// (AX-33, audit du 22 nov. 2026).
		if !key.AllowsIP(info.ip) {
			s.authBad.allow(fails)
			// Adresse vue et réseau à ajouter (0.6.1) : c'est l'adresse du demandeur lui-même,
			// et le refus d'une clé juste ne se comprenait pas (IPv6 d'une box, par exemple).
			suggest := SuggestedNetwork(info.ip)
			writeError(w, &Error{Status: http.StatusForbidden, Code: "IP_NOT_ALLOWED_FOR_KEY",
				Message: "adresse non autorisée pour cette clé : " + info.ip + " (à ajouter aux adresses autorisées de la clé : " + suggest + ")",
				Details: map[string]string{"address": info.ip, "suggestedNetwork": suggest}})
			return
		}
		info.keyID, info.keyName = key.ID, key.Name
		s.Keys.MarkUsed(r.Context(), key)
		if !s.limiter.allow(key.ID) {
			w.Header().Set("Retry-After", "60")
			writeError(w, &Error{Status: http.StatusTooManyRequests, Code: "RATE_LIMITED", Message: "limite de requêtes atteinte"})
			return
		}
		if rt.Scope != "" && !key.Allows(rt.Scope) {
			writeError(w, &Error{Status: http.StatusForbidden, Code: "INSUFFICIENT_SCOPE", Message: "portée requise : " + rt.Scope})
			return
		}
		c := &Ctx{W: w, R: r, Key: key, Actor: "api:" + key.Name, RequestID: info.id, ClientIP: info.ip}
		// Droits de l'utilisateur du panneau auquel la clé est rattachée (audit de l'API, API-1).
		if s.Authorize != nil {
			if err := s.Authorize(c, rt); err != nil {
				var ae *Error
				if !errors.As(err, &ae) {
					s.logger().Error("api : autorisation", "route", rt.Method+" "+rt.Path, "request_id", info.id, "erreur", err)
					ae = &Error{Status: 500, Code: "INTERNAL_ERROR", Message: "erreur interne (requête " + info.id + ")"}
				}
				writeError(w, ae)
				return
			}
			r = c.R
		}
		if rt.Confirm != "" && r.URL.Query().Get("confirm") != r.PathValue(rt.Confirm) {
			writeError(w, &Error{Status: http.StatusPreconditionRequired, Code: "CONFIRMATION_REQUIRED",
				Message: fmt.Sprintf("opération destructive : ajouter ?confirm=<%s>", rt.Confirm)})
			return
		}
		// Clé d'idempotence (POST) : réponse de la première requête rejouée, opération non refaite.
		w, finish, handled := s.idempotent(w, r, key.ID)
		if handled {
			return
		}
		defer finish()
		c.W = w
		page, perPage := 1, DefaultPerPage
		if rt.Paginated {
			var perr error
			if page, perPage, perr = pageParams(r); perr != nil {
				var ae *Error
				errors.As(perr, &ae)
				writeError(w, ae)
				return
			}
		}
		data, err := rt.Handle(c)
		if rt.Raw && c.Streamed {
			if err != nil {
				s.logger().Error("api : réponse interrompue", "route", rt.Method+" "+rt.Path, "request_id", info.id, "erreur", err)
			}
			return
		}
		if err != nil {
			var ae *Error
			if errors.As(err, &ae) {
				writeError(w, ae)
				return
			}
			// Verrou du site (OPS-07, G-376) : opération en cours sur le site, ou site supprimé
			// pendant l'attente.
			if errors.Is(err, sitelock.ErrBusy) {
				writeError(w, &Error{Status: http.StatusConflict, Code: "SITE_BUSY", Message: err.Error()})
				return
			}
			if errors.Is(err, sitelock.ErrGone) {
				writeError(w, NotFound("SITE_NOT_FOUND", err.Error()))
				return
			}
			s.logger().Error("api : erreur", "route", rt.Method+" "+rt.Path, "request_id", info.id, "erreur", err)
			writeError(w, &Error{Status: 500, Code: "INTERNAL_ERROR", Message: "erreur interne (requête " + info.id + ")"})
			return
		}
		status := rt.Status
		if c.Status != 0 {
			status = c.Status
		}
		if status == 0 {
			status = http.StatusOK
		}
		if s.AfterWrite != nil && rt.Method != http.MethodGet && !c.Audited() {
			s.AfterWrite(c, rt)
		}
		// 204 : succès sans corps (suppression d'un élément dont il ne reste rien à rendre).
		if status == http.StatusNoContent {
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(status)
			return
		}
		meta := &Meta{Message: c.Message}
		if rt.Paginated {
			data, meta.Pagination, _ = pageOf(data, page, perPage)
		}
		if data == nil {
			data = struct{}{}
		}
		writeJSON(w, status, Envelope{Data: data, Meta: meta})
	})
}

// audit : une ligne par requête authentifiée de l'API (jamais de corps ni de paramètre de
// requête : ils peuvent porter des secrets).
func (s *Server) audit(r *http.Request, info *requestInfo, status int, d time.Duration) {
	if s.AuditDB == nil {
		return
	}
	var keyID, keyName any
	if info.keyID != "" {
		keyID, keyName = info.keyID, info.keyName
	}
	// Contexte non annulé : l'action a eu lieu même si le client s'est déconnecté (AF-9).
	_, err := s.AuditDB.ExecContext(context.WithoutCancel(r.Context()), `INSERT INTO api_audit (created_at, key_id, key_name, method, path, status, ip, duration_ms, request_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, store.FormatTime(s.now()), keyID, keyName, r.Method, r.URL.Path, status, info.ip, d.Milliseconds(), info.id)
	if err != nil {
		s.logger().Warn("api : audit non écrit", "erreur", err)
	}
}

// PurgeAudit supprime les lignes d'audit antérieures à before et rend leur nombre.
func PurgeAudit(db *store.DB, before time.Time) (int64, error) {
	res, err := db.Exec(`DELETE FROM api_audit WHERE created_at < ?`, store.FormatTime(before))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// AuditEntry : ligne du journal des requêtes authentifiées de l'API (table api_audit).
type AuditEntry struct {
	ID         int64
	Time       time.Time
	KeyID      string
	KeyName    string
	Method     string
	Path       string
	Status     int
	IP         string
	DurationMs int64
	RequestID  string
}

// AuditEntries lit le journal des requêtes de l'API sur une période (bornes comprises), du
// plus récent au plus ancien, limit lignes au plus ; keyName non vide : cette clé seulement.
func AuditEntries(ctx context.Context, db *store.DB, from, to time.Time, keyName string, limit int) ([]AuditEntry, error) {
	q, args := `SELECT id, created_at || '', COALESCE(key_id, ''), COALESCE(key_name, ''), method, path, status, ip, duration_ms, request_id
		FROM api_audit WHERE created_at >= ? AND created_at <= ?`, []any{store.FormatTime(from), store.FormatTime(to)}
	if keyName != "" {
		q, args = q+` AND key_name = ?`, append(args, keyName)
	}
	rows, err := db.QueryContext(ctx, q+` ORDER BY created_at DESC, id DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		var created string
		if err := rows.Scan(&e.ID, &created, &e.KeyID, &e.KeyName, &e.Method, &e.Path, &e.Status, &e.IP, &e.DurationMs, &e.RequestID); err != nil {
			return nil, err
		}
		e.Time, _ = store.ParseTime(created)
		out = append(out, e)
	}
	return out, rows.Err()
}

// SuggestedNetwork : réseau à autoriser pour une adresse : elle-même en IPv4, son /64 en IPv6
// (la fin d'une adresse IPv6 de particulier change, le /64 reste).
func SuggestedNetwork(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	if a = a.Unmap(); a.Is4() {
		return a.String()
	}
	return netip.PrefixFrom(a, 64).Masked().String()
}
