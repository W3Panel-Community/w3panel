package alerts

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// Contrat (SSRF) : adresses privées, de bouclage, de lien local (métadonnées cloud),
// réservées, et IPv4 cachées dans IPv6 refusées ; adresses publiques acceptées.
func TestPublicAddr(t *testing.T) {
	refused := []string{"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.100.100.200", "0.0.0.0", "0.1.2.3",
		"255.255.255.255", "224.0.0.1", "198.18.0.1", "::1", "::", "fe80::1", "fc00::1", "fd00:ec2::254", "::ffff:127.0.0.1",
		"::ffff:169.254.169.254", "::ffff:100.100.100.200", "64:ff9b::a9fe:a9fe", "2002:a9fe:a9fe::1", "2001:0:a9fe:a9fe::1", "ff02::1", "::127.0.0.1"}
	for _, s := range refused {
		if PublicAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s accepté", s)
		}
	}
	for _, s := range []string{"93.184.216.34", "1.1.1.1", "2606:4700:4700::1111", "::ffff:8.8.8.8"} {
		if !PublicAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s refusé", s)
		}
	}
}

// Contrat : le contrôle porte sur l'adresse réellement composée (après résolution DNS).
func TestDialGuard(t *testing.T) {
	guard := dialGuard(false)
	for _, a := range []string{"127.0.0.1:443", "[::1]:443", "169.254.169.254:80", "[::ffff:10.0.0.1]:443", "[fe80::1%eth0]:443", "nom:443", "x"} {
		if err := guard("tcp", a, nil); !errors.Is(err, ErrForbiddenAddress) {
			t.Errorf("%s : %v", a, err)
		}
	}
	if err := guard("tcp", "93.184.216.34:443", nil); err != nil {
		t.Error(err)
	}
	// Essais : bouclage seulement, jamais les autres adresses privées.
	if err := dialGuard(true)("tcp", "127.0.0.1:443", nil); err != nil {
		t.Error(err)
	}
	if err := dialGuard(true)("tcp", "10.0.0.1:443", nil); err == nil {
		t.Error("adresse privée acceptée en essai")
	}
}

func TestValidateWebhookURL(t *testing.T) {
	for _, ok := range []string{"https://hooks.example.com/abc?token=1", "https://93.184.216.34:8443/x"} {
		if err := ValidateWebhookURL(ok, false); err != nil {
			t.Errorf("%s : %v", ok, err)
		}
	}
	for _, bad := range []string{"http://hooks.example.com/", "ftp://x/", "https://", "https://user:pw@hooks.example.com/", "https://hooks.example.com/#f",
		"https://127.0.0.1/", "https://[::1]/", "https://169.254.169.254/latest/meta-data", "https://10.0.0.1/", "https://localhost/", "http://localhost/",
		"https://[::ffff:192.168.0.1]/", "hooks.example.com", "https://hooks.example.com/" + strings.Repeat("a", MaxWebhookURL)} {
		if err := ValidateWebhookURL(bad, false); err == nil {
			t.Errorf("%s accepté", bad)
		}
	}
	// Exception explicite des essais : http:// vers localhost seulement.
	if err := ValidateWebhookURL("http://127.0.0.1:8080/x", true); err != nil {
		t.Error(err)
	}
	if err := ValidateWebhookURL("http://hooks.example.com/", true); err == nil {
		t.Error("http:// accepté hors de localhost")
	}
}

// hookServer : récepteur HTTPS de test ; garde les requêtes reçues.
type hookServer struct {
	srv    *httptest.Server
	mu     sync.Mutex
	bodies [][]byte
	sigs   []string
	ctypes []string
	status int
}

// newHookServer démarre un récepteur HTTPS qui répond status.
func newHookServer(t *testing.T, status int) *hookServer {
	h := &hookServer{status: status}
	h.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		h.mu.Lock()
		h.bodies = append(h.bodies, b)
		sig := r.Header.Get(SignatureHeader)
		h.sigs = append(h.sigs, sig)
		h.ctypes = append(h.ctypes, r.Header.Get("Content-Type"))
		status := h.status
		h.mu.Unlock()
		if status == http.StatusFound {
			http.Redirect(w, r, "https://10.0.0.1/", http.StatusFound)
			return
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(h.srv.Close)
	return h
}

// setStatus change la réponse du récepteur (panne puis retour d'un webhook).
func (h *hookServer) setStatus(status int) {
	h.mu.Lock()
	h.status = status
	h.mu.Unlock()
}

// count renvoie le nombre de requêtes reçues.
func (h *hookServer) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.bodies)
}

// sender renvoie un envoi qui fait confiance au certificat du récepteur de test.
func (h *hookServer) sender(allowLocal bool) *WebhookSender {
	pool := x509.NewCertPool()
	pool.AddCert(h.srv.Certificate())
	return &WebhookSender{AllowInsecureLocalhost: allowLocal, TLSConfig: &tls.Config{RootCAs: pool}, Timeout: 2 * time.Second}
}

// Contrat : POST JSON {severity, subject, message, time, host} signé HMAC-SHA256 du corps
// exact dans X-W3Panel-Signature, et dans X-W3Panel-Signature pour les récepteurs déjà réglés ;
// le secret n'est pas dans la requête.
func TestWebhookSendsSignedJSON(t *testing.T) {
	h := newHookServer(t, http.StatusNoContent)
	at := time.Date(2026, 11, 15, 10, 0, 0, 0, time.FixedZone("x", 3600))
	a := Alert{Severity: 3, Subject: "Backup failed", Message: "disk full", Time: at, Host: "srv1"}
	if err := h.sender(true).Send(context.Background(), h.srv.URL+"/hook", "s3cr3t-s3cr3t-s3cr3t", a); err != nil {
		t.Fatal(err)
	}
	if h.count() != 1 {
		t.Fatal(h.count())
	}
	body := h.bodies[0]
	var got map[string]string
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"severity": "critical", "subject": "Backup failed", "message": "disk full", "time": "2026-11-15T09:00:00Z", "host": "srv1"}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s : %q", k, got[k])
		}
	}
	// Signature recalculée ici, indépendamment de Sign.
	mac := hmac.New(sha256.New, []byte("s3cr3t-s3cr3t-s3cr3t"))
	mac.Write(body)
	if h.sigs[0] != "sha256="+hex.EncodeToString(mac.Sum(nil)) {
		t.Errorf("signature %q", h.sigs[0])
	}
	if h.sigs[0] == Sign("autre-secret-autre", body) || strings.Contains(string(body), "s3cr3t") {
		t.Error("signature indépendante du secret, ou secret envoyé")
	}
	if h.ctypes[0] != "application/json" {
		t.Error(h.ctypes[0])
	}
}

// Contrat : sans l'exception des essais, une adresse de bouclage est refusée à la
// connexion (contrôle branché dans le transport, pas seulement dans la validation) ;
// redirection et code hors 2xx sont des échecs ; délai borné.
func TestWebhookRefusals(t *testing.T) {
	h := newHookServer(t, http.StatusOK)
	s := h.sender(false)
	// Aucun mandataire : il composerait l'adresse à la place du contrôle.
	if s.client().Transport.(*http.Transport).Proxy != nil {
		t.Fatal("mandataire utilisé")
	}
	req, _ := http.NewRequest(http.MethodPost, h.srv.URL, strings.NewReader("{}"))
	if _, err := s.client().Do(req); err == nil || !errors.Is(err, ErrForbiddenAddress) {
		t.Fatalf("bouclage composé : %v", err)
	}
	if err := s.Send(context.Background(), h.srv.URL, "secret-secret-secret", Alert{}); err == nil {
		t.Fatal("bouclage accepté")
	}
	if h.count() != 0 {
		t.Fatal("requête reçue malgré le refus")
	}
	for _, status := range []int{http.StatusFound, http.StatusInternalServerError} {
		h := newHookServer(t, status)
		if err := h.sender(true).Send(context.Background(), h.srv.URL, "secret-secret-secret", Alert{}); err == nil || !strings.Contains(err.Error(), "HTTP status") {
			t.Errorf("%d : %v", status, err)
		}
	}
	slow := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(1500 * time.Millisecond):
		}
	}))
	defer slow.Close()
	pool := x509.NewCertPool()
	pool.AddCert(slow.Certificate())
	start := time.Now()
	err := (&WebhookSender{AllowInsecureLocalhost: true, TLSConfig: &tls.Config{RootCAs: pool}, Timeout: 300 * time.Millisecond}).
		Send(context.Background(), slow.URL, "secret-secret-secret", Alert{})
	if err == nil || time.Since(start) > 3*time.Second {
		t.Fatalf("délai non borné : %v %s", err, time.Since(start))
	}
	// Certificat non reconnu : refusé.
	if err := (&WebhookSender{AllowInsecureLocalhost: true, Timeout: time.Second}).Send(context.Background(), h.srv.URL, "secret-secret-secret", Alert{}); err == nil {
		t.Fatal("certificat non vérifié")
	}
}

// LP-AUDIT-188 : signal de vie. URL validée comme le webhook (HTTPS, adresses privées
// refusées) ; GET envoyé par le même client ; rien sans URL ; réponse autre que 2xx : erreur.
func TestHeartbeat(t *testing.T) {
	s := newService(t, time.Now())
	if msgs, err := s.Save(ctx, Input{MinSeverity: 2, HeartbeatURL: "http://10.0.0.1/ping"}, false); err != nil || len(msgs) == 0 || !strings.Contains(strings.Join(msgs, " "), "heartbeat") {
		t.Fatalf("URL refusée attendue : %v %v", msgs, err)
	}
	if err := s.Heartbeat(ctx); err != nil {
		t.Fatalf("sans URL : %v", err)
	}
	h := newHookServer(t, http.StatusOK)
	s.Hook = h.sender(true)
	if msgs, err := s.Save(ctx, Input{MinSeverity: 2, HeartbeatURL: h.srv.URL + "/ping"}, true); err != nil || len(msgs) != 0 {
		t.Fatalf("enregistrement : %v %v", msgs, err)
	}
	if st, _ := s.Load(ctx); st.HeartbeatURL != h.srv.URL+"/ping" {
		t.Fatalf("URL non enregistrée : %+v", st)
	}
	if err := s.Heartbeat(ctx); err != nil || h.count() != 1 {
		t.Fatalf("signal : %v %d", err, h.count())
	}
	h.status = http.StatusInternalServerError
	if err := s.Heartbeat(ctx); err == nil {
		t.Error("réponse 500 acceptée")
	}
}
