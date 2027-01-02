// Package web assemble le routeur HTTP du panneau et ses intercepteurs communs.
//
// Routeur : http.ServeMux de la bibliothèque standard (motifs avec méthode et
// paramètres depuis Go 1.22), suffisant pour les ~120 routes du panneau et sans
// dépendance externe. Une méthode non déclarée sur une route connue renvoie 405.
package web

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"runtime/debug"
	"strings"
	"time"
)

// Probe est un contrôle de santé (base de données, etc.).
type Probe interface {
	Name() string
	Check(ctx context.Context) error
}

// Options de construction du gestionnaire HTTP.
type Options struct {
	Log            *slog.Logger
	TLS            bool           // le serveur termine TLS (HSTS envoyé)
	TrustedProxies []netip.Prefix // mode proxy : X-Forwarded-For cru depuis ces réseaux
	// CloudflareRanges : plages de Cloudflare (nil : aucune). Une requête venue de l'une d'elles
	// a pour adresse celle de l'en-tête CF-Connecting-IP (C3, L237 : panneau derrière le proxy
	// de Cloudflare).
	CloudflareRanges func() []netip.Prefix
	Probes           []Probe
	// Register ajoute les routes applicatives.
	Register func(mux *http.ServeMux)
	// Wrap entoure le routeur des intercepteurs applicatifs (langue, session, accès).
	Wrap func(http.Handler) http.Handler
}

// New renvoie le gestionnaire HTTP complet.
func New(o Options) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /healthz", healthHandler(o.Probes))
	mux.Handle("GET /assets/", assetsHandler())
	mux.HandleFunc("GET /robots.txt", func(w http.ResponseWriter, _ *http.Request) {
		// Aucune indexation du panneau.
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("User-agent: *\nDisallow: /"))
	})
	if o.Register != nil {
		o.Register(mux)
	}
	var h http.Handler = mux
	if o.Wrap != nil {
		h = o.Wrap(h)
	}
	h = securityHeaders(h, o.TLS)
	h = accessLog(h, o.Log)
	h = clientIP(h, o.TrustedProxies, o.CloudflareRanges)
	h = recoverPanics(h, o.Log)
	h = requestID(h)
	return h
}

// NewSiteMCP entoure h, servi sur le socket que nginx seul peut joindre (G-504) : adresse du client
// prise dans X-Real-IP, posée par nginx ($remote_addr, déjà celle du visiteur derrière Cloudflare),
// journal des requêtes et reprise des paniques comme le panneau. Une requête sans adresse valide
// est refusée : les refus de jetons se comptent par adresse.
func NewSiteMCP(h http.Handler, log *slog.Logger) http.Handler {
	h = accessLog(h, log)
	next := h
	h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.Header.Values("X-Real-IP")
		if len(v) != 1 {
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}
		ip, err := netip.ParseAddr(v[0])
		if err != nil || ip.Zone() != "" {
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), keyClientIP, ip.Unmap().String())))
	})
	return requestID(recoverPanics(h, log))
}

// healthHandler répond à /healthz avec l'état de chaque contrôle, sans la version (G-277,
// constats API N-05 à N-12 du lot 6 : elle désignait aux robots les serveurs d'une version vulnérable ; les scripts
// d'installation et de mise à jour ne lisent que le code HTTP).
func healthHandler(probes []Probe) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		checks := map[string]string{}
		status := http.StatusOK
		for _, p := range probes {
			if err := p.Check(ctx); err != nil {
				// Pas de détail d'erreur vers l'extérieur (chemins, messages SQLite) :
				// l'erreur complète part dans le journal.
				LoggerFrom(r.Context()).Warn("contrôle de santé en échec", "contrôle", p.Name(), "erreur", err)
				checks[p.Name()] = "error"
				status = http.StatusServiceUnavailable
			} else {
				checks[p.Name()] = "ok"
			}
		}
		body := map[string]any{"status": "ok", "checks": checks}
		if status != http.StatusOK {
			body["status"] = "error"
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	})
}

// securityHeaders pose les en-têtes communs (absents du PHP : S17).
func securityHeaders(next http.Handler, tls bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "SAMEORIGIN")
		h.Set("Referrer-Policy", "same-origin")
		if tls {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

// ctxKey est le type des clés de contexte du serveur web.
type ctxKey int

const (
	keyClientIP ctxKey = iota
	keyLogger
	keyRequestID
)

// ClientIP renvoie l'adresse du client calculée par l'intercepteur clientIP.
func ClientIP(ctx context.Context) string {
	if v, ok := ctx.Value(keyClientIP).(string); ok {
		return v
	}
	return ""
}

// LoggerFrom renvoie le journal de la requête (ou le journal par défaut).
func LoggerFrom(ctx context.Context) *slog.Logger {
	if l, ok := ctx.Value(keyLogger).(*slog.Logger); ok {
		return l
	}
	return slog.Default()
}

// clientIP détermine l'IP du client. X-Forwarded-For n'est cru que si la connexion vient
// d'un proxy de confiance ; on prend alors la première adresse non fiable en partant de
// la droite (le PHP croyait l'en-tête depuis n'importe où : S14). Si cette adresse est
// celle d'un serveur de Cloudflare, l'adresse du visiteur est celle de CF-Connecting-IP (C3).
func clientIP(next http.Handler, trusted []netip.Prefix, cloudflare func() []netip.Prefix) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := resolveClientIP(r.RemoteAddr, r.Header.Values("X-Forwarded-For"), trusted)
		ip = CloudflareClientIP(ip, r.Header.Values("CF-Connecting-IP"), cloudflare)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), keyClientIP, ip)))
	})
}

// CloudflareClientIP (C3) : adresse du visiteur derrière le proxy de Cloudflare. ip est
// l'adresse de la connexion (ou du dernier proxy déclaré) ; si elle appartient à une plage de
// Cloudflare et que l'en-tête CF-Connecting-IP porte une seule adresse valide, c'est elle ;
// sinon ip, inchangée. L'en-tête d'une connexion qui ne vient pas de Cloudflare est ignoré :
// personne ne choisit l'adresse que voit le panneau (Cloudflare remplace l'en-tête envoyé par
// le visiteur).
func CloudflareClientIP(ip string, header []string, ranges func() []netip.Prefix) string {
	if ranges == nil || len(header) != 1 {
		return ip
	}
	peer, err := netip.ParseAddr(ip)
	if err != nil || !isTrusted(peer.Unmap(), ranges()) {
		return ip
	}
	visitor, err := netip.ParseAddr(strings.TrimSpace(header[0]))
	if err != nil || visitor.Zone() != "" {
		return ip
	}
	return visitor.Unmap().String()
}

// ResolveClientIP calcule l'adresse du client : toutes les lignes X-Forwarded-For, lues depuis
// les proxys de confiance seulement, première adresse non fiable en partant de la droite. Le
// panneau et l'API s'en servent (AX-11, audit du 22 nov. 2026).
func ResolveClientIP(remoteAddr string, xff []string, trusted []netip.Prefix) string {
	return resolveClientIP(remoteAddr, xff, trusted)
}

// resolveClientIP : voir ResolveClientIP.
func resolveClientIP(remoteAddr string, xff []string, trusted []netip.Prefix) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	peer = peer.Unmap()
	if !isTrusted(peer, trusted) || len(xff) == 0 {
		return peer.String()
	}
	var hops []string
	for _, v := range xff {
		for _, part := range strings.Split(v, ",") {
			if p := strings.TrimSpace(part); p != "" {
				hops = append(hops, p)
			}
		}
	}
	for i := len(hops) - 1; i >= 0; i-- {
		addr, err := netip.ParseAddr(hops[i])
		if err != nil {
			return peer.String() // en-tête mal formé : on s'en tient au pair direct
		}
		addr = addr.Unmap()
		if !isTrusted(addr, trusted) {
			return addr.String()
		}
	}
	return peer.String()
}

// isTrusted indique si l'adresse appartient à un réseau de confiance.
func isTrusted(addr netip.Addr, trusted []netip.Prefix) bool {
	for _, p := range trusted {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// statusRecorder retient le code HTTP et la taille de la réponse (journal des accès).
type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int
}

// WriteHeader retient le code HTTP avant de le transmettre.
func (s *statusRecorder) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

// Write compte les octets écrits (code 200 implicite au premier appel).
func (s *statusRecorder) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	n, err := s.ResponseWriter.Write(b)
	s.bytes += n
	return n, err
}

// Unwrap donne accès à la réponse d'origine.
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// accessLog journalise chaque requête. La chaîne de requête n'est pas journalisée : elle
// peut contenir des jetons (CSRF, autologin).
func accessLog(next http.Handler, log *slog.Logger) http.Handler {
	if log == nil {
		log = slog.Default()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		reqLog := log.With("ip", ClientIP(r.Context()), "request_id", RequestID(r.Context()))
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r.WithContext(context.WithValue(r.Context(), keyLogger, reqLog)))
		if rec.status == 0 {
			rec.status = http.StatusOK
		}
		reqLog.Info("requête", "méthode", r.Method, "chemin", r.URL.Path, "statut", rec.status,
			"octets", rec.bytes, "durée_ms", time.Since(start).Milliseconds())
	})
}

// recoverPanics transforme une panique en 500 sans divulguer de détail au client.
func recoverPanics(next http.Handler, log *slog.Logger) http.Handler {
	if log == nil {
		log = slog.Default()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				log.Error("panique dans un gestionnaire HTTP", "chemin", r.URL.Path, "request_id", RequestID(r.Context()), "valeur", v, "pile", string(debug.Stack()))
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}
