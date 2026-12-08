package alerts

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// SignatureHeader : en-tête de la signature du webhook, « sha256=<hex> » : HMAC-SHA256 du
// corps exact de la requête avec le secret réglé par l'administrateur.
const SignatureHeader = "X-W3Panel-Signature"

// WebhookTimeout : durée maximale d'un envoi (connexion, TLS, réponse).
const WebhookTimeout = 10 * time.Second

// MaxWebhookURL : longueur maximale de l'adresse du webhook.
const MaxWebhookURL = 2048

// ErrForbiddenAddress : adresse de destination refusée (protection contre la SSRF).
var ErrForbiddenAddress = errors.New("destination address refused: private, loopback, link-local or reserved")

// blockedPrefixes : plages refusées en plus de celles que reconnaît netip (privées,
// bouclage, lien local, multidiffusion) : réseau « ce réseau », CGNAT (où se trouvent des
// services de métadonnées), réservées, documentation, bancs d'essai, NAT64 et tunnels qui
// embarquent une adresse IPv4 quelconque (6to4, Teredo).
var blockedPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24",
		"203.0.113.0/24", "240.0.0.0/4", "::/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/32",
		"2001:db8::/32", "2002::/16", "fec0::/10",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// PublicAddr indique si une adresse peut recevoir un webhook : ni privée, ni bouclage, ni
// lien local (169.254.0.0/16 : métadonnées des fournisseurs cloud), ni multidiffusion, ni
// réservée. Une adresse IPv4 dans IPv6 (::ffff:a.b.c.d) est jugée comme l'IPv4.
func PublicAddr(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() || ip.IsMulticast() {
		return false
	}
	for _, p := range blockedPrefixes {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// dialGuard contrôle l'adresse réellement composée, après la résolution DNS (une réponse
// DNS qui change entre deux résolutions ne contourne donc pas le contrôle). allowLoopback :
// bouclage accepté (essais seulement).
func dialGuard(allowLoopback bool) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return ErrForbiddenAddress
		}
		ip, err := netip.ParseAddr(host)
		if err != nil {
			return ErrForbiddenAddress
		}
		if allowLoopback && ip.Unmap().IsLoopback() {
			return nil
		}
		if !PublicAddr(ip) {
			return ErrForbiddenAddress
		}
		return nil
	}
}

// isLocalhost : nom ou adresse de bouclage (seule exception au HTTPS, en essai).
func isLocalhost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}

// ValidateWebhookURL contrôle l'adresse du webhook : HTTPS obligatoire, hôte présent, ni
// identifiants ni fragment. allowInsecureLocalhost (essais seulement, jamais réglable dans
// l'interface) admet http:// vers localhost. Une adresse IP littérale est contrôlée ici ;
// un nom l'est à la connexion (dialGuard), après résolution.
func ValidateWebhookURL(raw string, allowInsecureLocalhost bool) error {
	if len(raw) > MaxWebhookURL {
		return errors.New("The webhook URL is too long.")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Hostname() == "" || u.Opaque != "" {
		return errors.New("The webhook URL is invalid.")
	}
	if u.User != nil || u.Fragment != "" {
		return errors.New("The webhook URL must not contain credentials or a fragment.")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !allowInsecureLocalhost || !isLocalhost(u.Hostname()) {
			return errors.New("The webhook URL must use HTTPS.")
		}
	default:
		return errors.New("The webhook URL must use HTTPS.")
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil && !PublicAddr(ip) && !(allowInsecureLocalhost && ip.Unmap().IsLoopback()) {
		return errors.New("The webhook URL must not point to a private, loopback or link-local address.")
	}
	if !allowInsecureLocalhost && u.Hostname() == "localhost" {
		return errors.New("The webhook URL must not point to a private, loopback or link-local address.")
	}
	return nil
}

// WebhookSender envoie les alertes en POST JSON signé.
type WebhookSender struct {
	// AllowInsecureLocalhost : http:// et bouclage acceptés (essais seulement).
	AllowInsecureLocalhost bool
	// TLSConfig : configuration TLS du client (nil : racines du système) ; essais.
	TLSConfig *tls.Config
	// Timeout : durée maximale d'un envoi (0 : WebhookTimeout).
	Timeout time.Duration
}

// client construit le client HTTP : aucun mandataire (il contournerait le contrôle des
// adresses), contrôle de l'adresse composée, aucune redirection suivie, délais bornés.
func (w *WebhookSender) client() *http.Client {
	timeout := w.Timeout
	if timeout <= 0 {
		timeout = WebhookTimeout
	}
	dialer := &net.Dialer{Timeout: timeout, Control: dialGuard(w.AllowInsecureLocalhost)}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           dialer.DialContext,
		TLSClientConfig:       w.TLSConfig,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		MaxIdleConns:          1,
		DisableKeepAlives:     true,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// payload : corps JSON du webhook.
type payload struct {
	Severity string `json:"severity"`
	Subject  string `json:"subject"`
	Message  string `json:"message"`
	Time     string `json:"time"`
	Host     string `json:"host"`
}

// Body renvoie le corps JSON d'une alerte : {severity, subject, message, time, host} ;
// severity vaut « info », « warning » ou « critical », time est en RFC 3339 UTC.
func Body(a Alert) ([]byte, error) {
	return json.Marshal(payload{Severity: SeverityName(a.Severity), Subject: a.Subject, Message: a.Message,
		Time: a.Time.UTC().Format(time.RFC3339), Host: a.Host})
}

// Sign renvoie la valeur de l'en-tête de signature d'un corps.
func Sign(secretValue string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secretValue))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// Send envoie une alerte. Toute réponse hors 2xx (redirection comprise) est un échec. Le
// secret n'apparaît ni dans la requête (seule la signature y est) ni dans les erreurs.
func (w *WebhookSender) Send(ctx context.Context, rawURL, secretValue string, a Alert) error {
	if err := ValidateWebhookURL(rawURL, w.AllowInsecureLocalhost); err != nil {
		return err
	}
	body, err := Body(a)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "W3Panel-Alerts")
	signature := Sign(secretValue, body)
	req.Header.Set(SignatureHeader, signature)
	resp, err := w.client().Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			// L'adresse complète (chemin, requête) peut porter un jeton : seule l'erreur réseau
			// est gardée.
			err = ue.Err
		}
		return fmt.Errorf("webhook: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("webhook: HTTP status %d", resp.StatusCode)
	}
	return nil
}

// trimForLog coupe un texte pour le journal.
func trimForLog(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 200 {
		return s[:200] + "…"
	}
	return s
}
