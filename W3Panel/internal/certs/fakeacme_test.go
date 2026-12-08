package certs

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeACME : serveur ACME minimal (RFC 8555) pour les tests : la signature JWS n'est pas
// vérifiée ; check décide du résultat de chaque défi (domaine, jeton).
type fakeACME struct {
	t       *testing.T
	ca      *testCA
	srv     *httptest.Server
	check   func(domain, token string) error
	mu      sync.Mutex
	accts   int
	authz   map[string]string // domaine → pending, valid, invalid
	errs    map[string]string
	domains []string
	certURL string
	issued  int
	valid   map[string]bool // autorisations déjà valides (réutilisation)
	certs   map[string]string
	// dnsCheck décide de l'issue d'un défi DNS-01 accepté (nil : validé) ; dnsAccepted compte
	// les défis DNS-01 envoyés à l'autorité.
	dnsCheck    func(domain, token string) error
	dnsAccepted int
	// expires : échéance annoncée des commandes (zéro : dans 7 jours, heure réelle).
	expires time.Time
}

func newFakeACME(t *testing.T, ca *testCA, check func(domain, token string) error) *fakeACME {
	f := &fakeACME{t: t, ca: ca, check: check, authz: map[string]string{}, errs: map[string]string{}, valid: map[string]bool{}, certs: map[string]string{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeACME) url(p string) string { return f.srv.URL + p }

func payload(t *testing.T, r *http.Request) []byte {
	var jws struct{ Payload string }
	if err := json.NewDecoder(r.Body).Decode(&jws); err != nil {
		t.Errorf("JWS illisible : %v", err)
		return nil
	}
	b, _ := base64.RawURLEncoding.DecodeString(jws.Payload)
	return b
}

func (f *fakeACME) reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func (f *fakeACME) orderJSON() map[string]any {
	status := "ready"
	for _, d := range f.domains {
		switch f.authz[d] {
		case "invalid":
			status = "invalid"
		case "pending":
			if status != "invalid" {
				status = "pending"
			}
		}
	}
	var authz []string
	for _, d := range f.domains {
		authz = append(authz, f.url("/authz/"+d))
	}
	o := map[string]any{"status": status, "authorizations": authz, "finalize": f.url("/finalize"), "expires": f.orderExpires().UTC().Format(time.RFC3339)}
	if f.certURL != "" {
		o["status"], o["certificate"] = "valid", f.certURL
	}
	return o
}

func (f *fakeACME) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Replay-Nonce", fmt.Sprintf("nonce-%d", time.Now().UnixNano()))
	p := r.URL.Path
	switch {
	case p == "/dir":
		f.reply(w, 200, map[string]string{"newNonce": f.url("/nonce"), "newAccount": f.url("/acct"), "newOrder": f.url("/order"), "revokeCert": f.url("/revoke"), "keyChange": f.url("/key")})
	case p == "/nonce":
		w.WriteHeader(200)
	case p == "/acct":
		payload(f.t, r)
		f.accts++
		w.Header().Set("Location", f.url("/acct/1"))
		code := 201
		if f.accts > 1 {
			code = 200 // compte existant
		}
		f.reply(w, code, map[string]any{"status": "valid"})
	case p == "/order":
		var req struct{ Identifiers []struct{ Value string } }
		json.Unmarshal(payload(f.t, r), &req)
		f.domains, f.certURL = nil, ""
		for _, id := range req.Identifiers {
			f.domains = append(f.domains, id.Value)
			f.authz[id.Value] = "pending"
			if f.valid[id.Value] {
				f.authz[id.Value] = "valid"
			}
			delete(f.errs, id.Value)
		}
		w.Header().Set("Location", f.url("/order/1"))
		f.reply(w, 201, f.orderJSON())
	case p == "/order/1":
		f.reply(w, 200, f.orderJSON())
	case strings.HasPrefix(p, "/authz/"):
		d := strings.TrimPrefix(p, "/authz/")
		ch := map[string]any{"type": "http-01", "url": f.url("/chal/" + d), "token": "tok-" + strings.ReplaceAll(d, ".", "_"), "status": f.authz[d]}
		if e := f.errs[d]; e != "" {
			ch["error"] = map[string]string{"type": "urn:ietf:params:acme:error:unauthorized", "detail": e}
		}
		// Comme Let's Encrypt : un joker a pour identifiant le nom sans « *. » avec
		// l'indicateur wildcard, et seulement un défi DNS-01.
		dns := map[string]any{"type": "dns-01", "url": f.url("/chal-dns/" + d), "token": dnsToken(d), "status": f.authz[d]}
		if e := f.errs[d]; e != "" {
			dns["error"] = map[string]string{"type": "urn:ietf:params:acme:error:unauthorized", "detail": e}
		}
		z := map[string]any{"status": f.authz[d], "identifier": map[string]string{"type": "dns", "value": strings.TrimPrefix(d, "*.")},
			"challenges": []any{dns, ch}}
		if strings.HasPrefix(d, "*.") {
			z["wildcard"], z["challenges"] = true, []any{dns}
		}
		f.reply(w, 200, z)
	case strings.HasPrefix(p, "/chal-dns/"):
		payload(f.t, r)
		d := strings.TrimPrefix(p, "/chal-dns/")
		f.dnsAccepted++
		f.authz[d] = "valid"
		if f.dnsCheck != nil {
			if err := f.dnsCheck(d, dnsToken(d)); err != nil {
				f.authz[d], f.errs[d] = "invalid", err.Error()
			}
		}
		f.reply(w, 200, map[string]any{"type": "dns-01", "url": f.url(p), "token": dnsToken(d), "status": "processing"})
	case strings.HasPrefix(p, "/chal/"):
		payload(f.t, r)
		d := strings.TrimPrefix(p, "/chal/")
		token := "tok-" + strings.ReplaceAll(d, ".", "_")
		if err := f.check(d, token); err != nil {
			f.authz[d], f.errs[d] = "invalid", err.Error()
		} else {
			f.authz[d] = "valid"
		}
		f.reply(w, 200, map[string]any{"type": "http-01", "url": f.url(p), "token": token, "status": "processing"})
	case p == "/finalize":
		var req struct{ CSR string }
		json.Unmarshal(payload(f.t, r), &req)
		der, _ := base64.RawURLEncoding.DecodeString(req.CSR)
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil {
			f.reply(w, 400, map[string]string{"type": "urn:ietf:params:acme:error:badCSR", "detail": err.Error()})
			return
		}
		f.issued++
		leaf := f.ca.leaf(f.t, csr.PublicKey, csr.DNSNames, time.Now().AddDate(0, 0, 90))
		f.certURL = f.url(fmt.Sprintf("/cert/%d", f.issued))
		certPEM := pemOf("CERTIFICATE", leaf.Raw) + "\n" + f.ca.interPEM + "\n"
		f.certs[f.certURL] = certPEM
		w.Header().Set("Location", f.url("/order/1"))
		f.reply(w, 200, f.orderJSON())
	case strings.HasPrefix(p, "/cert/"):
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		fmt.Fprint(w, f.certs[f.url(p)])
	default:
		http.NotFound(w, r)
	}
}

// dnsToken : jeton du défi DNS-01 d'un nom (« *. » remplacé, points remplacés).
func dnsToken(d string) string {
	return "dns-" + strings.NewReplacer("*.", "wild_", ".", "_").Replace(d)
}

// orderExpires : échéance annoncée des commandes.
func (f *fakeACME) orderExpires() time.Time {
	if !f.expires.IsZero() {
		return f.expires
	}
	return time.Now().Add(7 * 24 * time.Hour)
}
