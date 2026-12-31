package panel

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"w3panel/internal/api"
	"w3panel/internal/web"
)

// Relais de l'API sur le port du panneau (G-173, demande de l'utilisateur du 22 nov. 2026) :
// /api/v1/… est transmis tel quel à w3panel-api sur la machine. Derrière un proxy comme
// Cloudflare, qui ne transmet pas le port de l'API, l'API reste joignable, et Swagger UI
// (/api/docs/ du panneau) l'appelle depuis la même origine.
//
// Le relais passe avant la session, la connexion et l'authentification HTTP du panneau :
// l'API a sa propre authentification (jeton, adresses autorisées par clé, portées, rôle). Il ne
// transmet ni les cookies du panneau, ni les en-têtes d'adresse envoyés par le client : il pose
// lui-même X-Forwarded-For (adresse réelle du client) et le jeton du relais, que l'API vérifie
// (api.RelayToken, dérivé du secret applicatif) avant de croire cette adresse.
//
// Le pair local est authentifié (AX-1, audit du 22 nov. 2026) : n'importe quel compte de la
// machine peut écouter sur le port de l'API quand w3panel-api est arrêté. Le relais n'accepte
// donc qu'un pair qui présente la clé publique du certificat du panneau, que l'API sert aussi ;
// sinon il ne transmet rien (ni jeton, ni clé du client) et répond 503. En HTTP clair (modes
// dev et proxy), rien ne permet de reconnaître l'API : pas de relais (le proxy peut envoyer
// /api/v1 directement à l'API). Les réponses relayées ne peuvent ni poser de cookie ni
// s'exécuter comme une page du panneau (CSP sandbox, nosniff).

// APIRelayPrefix : chemins transmis à l'API.
const APIRelayPrefix = api.Prefix + "/"

// APIRelay : relais vers w3panel-api.
type APIRelay struct {
	// Target : adresse de l'API sur la machine (https://127.0.0.1:8444).
	Target *url.URL
	// Token : jeton du relais (api.RelayToken du secret applicatif).
	Token string
	// CloudflareRanges : plages de Cloudflare (nil : aucune) ; d'une de ces adresses,
	// l'adresse du client est celle de l'en-tête CF-Connecting-IP.
	CloudflareRanges func() []netip.Prefix
	// PeerKey : clé publique attendue du pair (certificat du panneau) ; refresh relit le
	// certificat sur disque avant de comparer de nouveau (renouvellement).
	PeerKey func(refresh bool) []byte
	proxy   *httputil.ReverseProxy
}

// errRelayPeer : le pair local ne présente pas le certificat du panneau.
var errRelayPeer = errors.New("relais de l'API : le service local ne présente pas le certificat du panneau")

// verifyPeer compare la clé publique du certificat du pair à celle du panneau.
func (rl *APIRelay) verifyPeer(cs tls.ConnectionState) error {
	if len(cs.PeerCertificates) == 0 {
		return errRelayPeer
	}
	got := cs.PeerCertificates[0].RawSubjectPublicKeyInfo
	for _, refresh := range []bool{false, true} {
		if want := rl.PeerKey(refresh); len(want) > 0 && subtle.ConstantTimeCompare(got, want) == 1 {
			return nil
		}
	}
	return errRelayPeer
}

// relayedResponse : réponse de l'API rendue au navigateur sur l'origine du panneau, sans
// cookie et neutralisée comme page (défense en profondeur, AX-1).
func relayedResponse(resp *http.Response) error {
	h := resp.Header
	h.Del("Set-Cookie")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; sandbox")
	return nil
}

// NewAPIRelay : relais vers l'API qui écoute sur listen (api.listen) ; nil si l'adresse, le
// jeton ou la clé publique attendue manque (HTTP clair) : le relais est alors absent, et
// /api/v1/… reste une page inconnue du panneau.
func NewAPIRelay(listen, token string, cloudflare func() []netip.Prefix, peerKey func(refresh bool) []byte) *APIRelay {
	host, port, err := net.SplitHostPort(listen)
	if err != nil || port == "" || token == "" || peerKey == nil {
		return nil
	}
	// Écoute sur toutes les interfaces : la boucle locale. L'API ne croit le relais que de là.
	if a, err := netip.ParseAddr(host); host == "" || (err == nil && a.IsUnspecified()) {
		host = "127.0.0.1"
	}
	rl := &APIRelay{Target: &url.URL{Scheme: "https", Host: net.JoinHostPort(host, port)}, Token: token, CloudflareRanges: cloudflare, PeerKey: peerKey}
	transport := &http.Transport{
		// Pas de vérification par autorité ni par nom (certificat souvent auto-signé, au nom
		// public du panneau) : le pair est reconnu à la clé publique du certificat du panneau,
		// contrôlée avant tout envoi (VerifyConnection est appelé même sans vérification).
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true, VerifyConnection: rl.verifyPeer}, //nolint:gosec // clé épinglée
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		ResponseHeaderTimeout: 2 * time.Minute,
		MaxIdleConns:          16,
		IdleConnTimeout:       90 * time.Second,
	}
	rl.proxy = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(rl.Target)
			pr.Out.Host = pr.In.Host
			h := pr.Out.Header
			// Ni la session du panneau, ni une adresse ou un jeton fournis par le client.
			for _, k := range []string{"Cookie", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-Ip", "Forwarded", api.RelayHeader} {
				h.Del(k)
			}
			// Seul un jeton d'API part vers l'API : pas les identifiants Basic que le navigateur
			// envoie à l'origine du panneau quand son authentification HTTP est active.
			if a := h.Get("Authorization"); a != "" && !strings.HasPrefix(a, "Bearer ") {
				h.Del("Authorization")
			}
			h.Set("X-Forwarded-For", rl.clientIP(pr.In))
			h.Set(api.RelayHeader, rl.Token)
			h.Del(web.RequestIDHeader)
			if id := web.RequestID(pr.In.Context()); id != "" {
				h.Set(web.RequestIDHeader, id)
			}
		},
		ModifyResponse: relayedResponse,
		Transport:      transport,
		FlushInterval:  -1, // archives envoyées au fil de l'eau
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if r.Context().Err() == nil {
				web.LoggerFrom(r.Context()).Warn("relais de l'API : service injoignable", "erreur", err)
			}
			w.Header().Set(web.RequestIDHeader, web.RequestID(r.Context()))
			writeRelayError(w)
		},
	}
	return rl
}

// clientIP : adresse réelle du client. Celle du panneau (pair direct, ou proxys déclarés) ;
// si c'est une adresse de Cloudflare, celle que Cloudflare transmet (CF-Connecting-IP).
func (rl *APIRelay) clientIP(r *http.Request) string {
	ip := web.ClientIP(r.Context())
	if ip == "" {
		if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
			ip = ap.Addr().Unmap().String()
		}
	}
	if rl.CloudflareRanges == nil {
		return ip
	}
	peer, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	for _, p := range rl.CloudflareRanges() {
		if p.Contains(peer.Unmap()) {
			if cf, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get("CF-Connecting-IP"))); err == nil {
				return cf.Unmap().String()
			}
			break
		}
	}
	return ip
}

// writeRelayError : l'API ne répond pas (service arrêté) ; erreur dans la forme de l'API.
func writeRelayError(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Retry-After", "30")
	w.WriteHeader(http.StatusServiceUnavailable)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": "API_UNAVAILABLE",
		"message": "le service de l'API (w3panel-api) ne répond pas : il est peut-être arrêté", "details": []any{}, "requestId": h.Get(web.RequestIDHeader)}})
}

// ServeHTTP transmet la requête à l'API.
func (rl *APIRelay) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// En-têtes de sécurité : ceux de l'API, pas ceux du panneau (posés plus haut).
	for _, k := range []string{"X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Strict-Transport-Security", web.RequestIDHeader} {
		w.Header().Del(k)
	}
	rl.proxy.ServeHTTP(w, r.WithContext(context.WithoutCancel(r.Context())))
}
