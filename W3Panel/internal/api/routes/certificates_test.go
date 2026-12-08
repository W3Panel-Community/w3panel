package routes

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"w3panel/internal/api/apikey"
	"w3panel/internal/api/jobs"
	"w3panel/internal/certs"
	"w3panel/internal/tlsconf"
)

// refusingCA : l'autorité refuse la validation du domaine (défi HTTP-01 échoué).
type refusingCA struct{}

func (refusingCA) Order(context.Context, []string) (*certs.Order, error) { return &certs.Order{}, nil }
func (refusingCA) Validate(_ context.Context, _ *certs.Order) map[string]string {
	return map[string]string{"www.example.test": "Invalid response from http://www.example.test/.well-known/acme-challenge/x: 404"}
}
func (refusingCA) Finalize(context.Context, *certs.Order, []byte) ([][]byte, error) {
	panic("Finalize ne doit pas être appelé après un refus")
}

// acceptingCA : l'autorité valide tout et signe le certificat demandé.
type acceptingCA struct{}

func (acceptingCA) Order(context.Context, []string) (*certs.Order, error)    { return &certs.Order{}, nil }
func (acceptingCA) Validate(context.Context, *certs.Order) map[string]string { return nil }
func (acceptingCA) Finalize(_ context.Context, _ *certs.Order, csrDER []byte) ([][]byte, error) {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, err
	}
	_, caPEM, _ := tlsconf.SelfSigned([]string{"ca.test"}, time.Hour, time.Now())
	ca, _ := certs.ParsePrivateKey(string(caPEM))
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: csr.DNSNames, NotBefore: time.Now(), NotAfter: time.Now().AddDate(0, 0, 90)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, csr.PublicKey, ca)
	return [][]byte{der}, err
}

// sslSetup : site avec un certificat auto-signé actif.
func sslSetup(t *testing.T) *testEnv {
	e := newEnv(t)
	certPEM, keyPEM, _ := tlsconf.SelfSigned([]string{"www.example.test"}, 24*time.Hour, time.Now())
	res, _ := e.panel.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'static', 'www.example.test', 'www.example.test', 'example', 0, 'server {}', 0, 0)`)
	siteID, _ := res.LastInsertId()
	r, _ := e.panel.Exec(`INSERT INTO certificate (site_id, uid, created_at, updated_at, expires_at, default_certificate, type, private_key, certificate)
		VALUES (?, 'uid-self', '2024-01-01 00:00:00', '2024-01-01 00:00:00', '2030-01-01 00:00:00', 1, 1, ?, ?)`, siteID, string(keyPEM), string(certPEM))
	cid, _ := r.LastInsertId()
	e.panel.Exec(`UPDATE site SET certificate_id = ? WHERE id = ?`, cid, siteID)
	return e
}

// Certificats sous /sites/{site}/certificates (docs/doc_api.md ; G-160) : import, liste,
// fiche, activation par PATCH, suppression en 204, renouvellement par action.
func TestCertificatesImportListActivateDelete(t *testing.T) {
	e := sslSetup(t)
	base := "/api/v1/sites/www.example.test/certificates"
	certPEM, keyPEM, _ := tlsconf.SelfSigned([]string{"www.example.test", "example.test"}, 90*24*time.Hour, time.Now())
	// Un certificat importé plus ancien, inactif : l'import suivant ne doit pas le retirer.
	e.panel.Exec(`INSERT INTO certificate (site_id, uid, created_at, updated_at, expires_at, default_certificate, type, private_key, certificate)
		SELECT id, 'uid-old', '2024-01-02 00:00:00', '2024-01-02 00:00:00', '2030-01-01 00:00:00', 0, 3, ?, ? FROM site WHERE domain_name = 'www.example.test'`, string(keyPEM), string(certPEM))
	body, _ := json.Marshal(NewCertificate{Type: "custom", PrivateKey: string(keyPEM), Certificate: string(certPEM)})
	// 201 : le certificat créé, actif, et son adresse.
	r := httptest.NewRequest("POST", "https://api.test"+base, strings.NewReader(string(body)))
	r.Header.Set("Authorization", "Bearer "+e.admin)
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	var created struct{ Data Certificate }
	json.Unmarshal(w.Body.Bytes(), &created)
	imported := created.Data
	if w.Code != 201 || imported.UID == "" || imported.Type != "custom" || !imported.Active || imported.DaysToExpire < 88 || len(imported.Domains) != 2 ||
		w.Header().Get("Location") != base+"/"+imported.UID {
		t.Fatalf("%d %s (Location %q)", w.Code, w.Body.String(), w.Header().Get("Location"))
	}
	// L'historique est gardé (comme dans le panneau) : les anciens certificats restent, inactifs.
	var list []Certificate
	e.data("GET", base, e.token(apikey.ScopeSitesRead), "", 200, &list)
	if len(list) != 3 || list[0].UID != "uid-self" || list[0].Type != "self-signed" || list[0].Active || list[1].UID != "uid-old" || list[1].Active ||
		list[2].UID != imported.UID || !list[2].Active {
		t.Fatalf("%+v", list)
	}
	var one Certificate
	e.data("GET", base+"/"+imported.UID, e.admin, "", 200, &one)
	if one.UID != imported.UID || !one.Active || one.Type != "custom" {
		t.Fatalf("%+v", one)
	}
	// Clé qui ne correspond pas au certificat : refus de W3Panel, par champ.
	_, otherKey, _ := tlsconf.SelfSigned([]string{"www.example.test"}, time.Hour, time.Now())
	bad, _ := json.Marshal(NewCertificate{Type: "custom", PrivateKey: string(otherKey), Certificate: string(certPEM)})
	if status, env := e.call("POST", base, e.admin, string(bad)); status != 422 || len(errFields(env)["privateKey"]) != 1 {
		t.Fatalf("%d %s", status, env["error"])
	}
	// Type inconnu, champ d'un autre type, certificat vide : 422 avant toute commande.
	before := len(e.fake.Snapshot())
	for body, field := range map[string]string{
		`{"type":"imported"}`: "type", `{}`: "type",
		`{"type":"letsencrypt","certificate":"x"}`:       "certificate",
		`{"type":"custom","domains":["a.example.test"]}`: "domains",
		`{"type":"custom"}`:                              "certificate",
	} {
		if status, env := e.call("POST", base, e.admin, body); status != 422 || len(errFields(env)[field]) == 0 {
			t.Errorf("%s : %d %s", body, status, env["error"])
		}
	}
	if n := len(e.fake.Snapshot()) - before; n != 0 {
		t.Errorf("%d commandes système pour des saisies refusées", n)
	}
	// Le certificat actif ne se supprime pas, et ne se rend pas actif une seconde fois.
	if status, env := e.call("DELETE", base+"/"+imported.UID, e.admin, ""); status != 409 || errCode(env) != "CERTIFICATE_ACTIVE" {
		t.Fatalf("%d %s", status, env["error"])
	}
	if status, env := e.call("PATCH", base+"/"+imported.UID, e.admin, `{"active":true}`); status != 409 || errCode(env) != "CERTIFICATE_ACTIVE" {
		t.Fatalf("%d %s", status, env["error"])
	}
	// Un certificat ne se désactive pas : active false ou absent, 422.
	for _, body := range []string{`{"active":false}`, `{}`} {
		if status, env := e.call("PATCH", base+"/uid-self", e.admin, body); status != 422 || len(errFields(env)["active"]) != 1 {
			t.Fatalf("%s : %d %s", body, status, env["error"])
		}
	}
	// On rend l'ancien actif, puis on supprime l'importé : 204 sans corps.
	e.data("PATCH", base+"/uid-self", e.admin, `{"active":true}`, 200, &one)
	if one.UID != "uid-self" || !one.Active {
		t.Fatalf("ancien certificat non réactivé : %+v", one)
	}
	e.data("DELETE", base+"/"+imported.UID, e.admin, "", 204, nil)
	e.data("GET", base, e.admin, "", 200, &list)
	if len(list) != 2 || !list[0].Active || list[1].UID != "uid-old" {
		t.Fatalf("%+v", list)
	}
	for _, c := range [][3]string{{"GET", base + "/inconnu", ""}, {"PATCH", base + "/inconnu", `{"active":true}`}, {"DELETE", base + "/" + imported.UID, ""},
		{"POST", base + "/inconnu/actions", `{"action":"renew"}`}} {
		if status, env := e.call(c[0], c[1], e.admin, c[2]); status != 404 || errCode(env) != "CERTIFICATE_NOT_FOUND" {
			t.Errorf("%s %s : %d %s", c[0], c[1], status, env["error"])
		}
	}
	if countEvents(e, "SITE_CERTIFICATE_INSTALL") != 2 || countEvents(e, "SITE_CERTIFICATE_DELETE") != 1 {
		t.Fatal("événements d'audit")
	}
	// Portées du site : sites:read ne suffit pas pour écrire ; les anciennes adresses n'existent plus.
	if status, env := e.call("DELETE", base+"/uid-self", e.token(apikey.ScopeSitesRead), ""); status != 403 || errCode(env) != "INSUFFICIENT_SCOPE" {
		t.Fatalf("%d %s", status, env["error"])
	}
	for _, c := range [][2]string{{"GET", "/api/v1/ssl/www.example.test"}, {"POST", "/api/v1/ssl/custom"}, {"POST", "/api/v1/ssl/letsencrypt"},
		{"POST", "/api/v1/ssl/www.example.test/renew"}, {"POST", "/api/v1/sites/www.example.test/certificate"}} {
		if status, env := e.call(c[0], c[1], e.admin, `{}`); status != 404 || errCode(env) != "NOT_FOUND" {
			t.Errorf("%s %s : %d %s", c[0], c[1], status, env["error"])
		}
	}
}

// Certificat d'un autre site : 404, comme un certificat inconnu, et rien n'est touché.
func TestCertificateOfAnotherSite(t *testing.T) {
	e := sslSetup(t)
	res, _ := e.panel.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'static', 'other.example.test', 'other.example.test', 'other', 0, 'server {}', 0, 0)`)
	otherID, _ := res.LastInsertId()
	certPEM, keyPEM, _ := tlsconf.SelfSigned([]string{"other.example.test"}, 24*time.Hour, time.Now())
	e.panel.Exec(`INSERT INTO certificate (site_id, uid, created_at, updated_at, expires_at, default_certificate, type, private_key, certificate)
		VALUES (?, 'uid-other', '2024-01-01 00:00:00', '2024-01-01 00:00:00', '2030-01-01 00:00:00', 0, 3, ?, ?)`, otherID, string(keyPEM), string(certPEM))
	before := len(e.fake.Snapshot())
	base := "/api/v1/sites/www.example.test/certificates/uid-other"
	for _, c := range [][3]string{{"GET", base, ""}, {"PATCH", base, `{"active":true}`}, {"DELETE", base, ""}, {"POST", base + "/actions", `{"action":"renew"}`}} {
		if status, env := e.call(c[0], c[1], e.admin, c[2]); status != 404 || errCode(env) != "CERTIFICATE_NOT_FOUND" {
			t.Errorf("%s %s : %d %s", c[0], c[1], status, env["error"])
		}
	}
	var n int
	e.panel.QueryRow(`SELECT COUNT(*) FROM certificate WHERE uid = 'uid-other'`).Scan(&n)
	if n != 1 || len(e.fake.Snapshot()) != before {
		t.Fatal("certificat d'un autre site touché")
	}
	e.data("GET", "/api/v1/sites/other.example.test/certificates/uid-other", e.admin, "", 200, nil)
}

func TestCertificatesLetsEncrypt(t *testing.T) {
	e := sslSetup(t)
	base := "/api/v1/sites/www.example.test/certificates"
	e.deps.Services.Certs.NewIssuer = func(bool, crypto.Signer) certs.Issuer { return refusingCA{} }
	if status, env := e.call("POST", base, e.admin, `{"type":"letsencrypt","domains":["pas un domaine!"]}`); status != 422 || len(errFields(env)["domains"]) != 1 {
		t.Fatalf("%d %s", status, env["error"])
	}
	// Sans domains : domaines par défaut du site ; validation refusée par l'autorité : tâche en échec.
	var j jobs.Job
	e.data("POST", base, e.admin, `{"type":"letsencrypt"}`, 202, &j)
	if j.Kind != "certificate.issue" || j.Target != "www.example.test" {
		t.Fatalf("%+v", j)
	}
	done := e.waitJob(j.ID)
	if done.Status != jobs.Failed || done.Error == nil || done.Error.Code != "LETSENCRYPT_VALIDATION_FAILED" || !strings.Contains(done.Error.Message, "404") {
		t.Fatalf("%+v %+v", done, done.Error)
	}
	if status, env := e.call("POST", "/api/v1/sites/absent.test/certificates", e.admin, `{"type":"letsencrypt"}`); status != 404 || errCode(env) != "SITE_NOT_FOUND" {
		t.Fatalf("%d %s", status, env["error"])
	}
	// G-199 (AG-07) : la première demande a été comptée ; 4 de plus atteignent la limite de 5
	// par site et par 3 heures : la tâche suivante échoue avec CERTIFICATE_RATE_LIMITED.
	for i := 0; i < certs.OrderLimit-1; i++ {
		e.data("POST", base, e.admin, `{"type":"letsencrypt"}`, 202, &j)
		e.waitJob(j.ID)
	}
	e.data("POST", base, e.admin, `{"type":"letsencrypt"}`, 202, &j)
	if done := e.waitJob(j.ID); done.Status != jobs.Failed || done.Error == nil || done.Error.Code != "CERTIFICATE_RATE_LIMITED" || !strings.Contains(done.Error.Message, "too many certificate requests") {
		t.Fatalf("limite : %+v %+v", done, done.Error)
	}
	// G-077 : DNS-01 retiré, le champ validationMethod est inconnu : corps refusé (400
	// INVALID_JSON, comme tout champ inconnu), aucune tâche lancée.
	if status, env := e.call("POST", base, e.admin, `{"type":"letsencrypt","validationMethod":"dns-01"}`); status != 400 || errCode(env) != "INVALID_JSON" {
		t.Fatalf("%d %s", status, env["error"])
	}
}

// Renouvellement par action : seulement le certificat Let's Encrypt actif, par HTTP-01 ; un
// certificat à joker (DNS-01) est refusé, un certificat validé par DNS-01 sans joker est tenté
// par HTTP-01 comme le fait le cron.
func TestCertificateRenewAction(t *testing.T) {
	e := sslSetup(t)
	base := "/api/v1/sites/www.example.test/certificates"
	renew := `{"action":"renew"}`
	if status, env := e.call("POST", base+"/uid-self/actions", e.admin, `{"action":"revoke"}`); status != 422 || errCode(env) != "UNKNOWN_ACTION" {
		t.Fatalf("%d %s", status, env["error"])
	}
	// Certificat auto-signé : pas de Let's Encrypt.
	if status, env := e.call("POST", base+"/uid-self/actions", e.admin, renew); status != 422 || errCode(env) != "NOT_LETS_ENCRYPT" {
		t.Fatalf("%d %s", status, env["error"])
	}
	var siteID int64
	e.panel.QueryRow(`SELECT id FROM site WHERE domain_name = 'www.example.test'`).Scan(&siteID)
	certPEM, keyPEM, _ := tlsconf.SelfSigned([]string{"www.example.test"}, 24*time.Hour, time.Now())
	wildPEM, wildKey, _ := tlsconf.SelfSigned([]string{"example.test", "*.example.test"}, 24*time.Hour, time.Now())
	add := func(uid, challenge string, crt, key []byte) int64 {
		r, err := e.panel.Exec(`INSERT INTO certificate (site_id, uid, created_at, updated_at, expires_at, default_certificate, type, private_key, certificate, challenge_type)
			VALUES (?, ?, '2024-02-01 00:00:00', '2024-02-01 00:00:00', '2030-01-01 00:00:00', 0, 2, ?, ?, NULLIF(?, ''))`, siteID, uid, string(key), string(crt), challenge)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := r.LastInsertId()
		return id
	}
	leID, dnsID, wildID := add("uid-le", "", certPEM, keyPEM), add("uid-dns", "dns-01", certPEM, keyPEM), add("uid-wild", "dns-01", wildPEM, wildKey)
	autoWildID := add("uid-autowild", certs.ChallengeACMEDNS, wildPEM, wildKey)
	// G-207 (AG-38) : méthode de validation rendue.
	var list []map[string]any
	e.data("GET", base, e.admin, "", 200, &list)
	got := map[string]any{}
	for _, c := range list {
		got[c["uid"].(string)] = c["validation"]
	}
	if got["uid-le"] != "http-01" || got["uid-dns"] != "dns-01" || got["uid-autowild"] != certs.ChallengeACMEDNS || got["uid-self"] != nil {
		t.Fatalf("validation : %v", got)
	}
	// Let's Encrypt, mais pas l'actif : 409.
	if status, env := e.call("POST", base+"/uid-le/actions", e.admin, renew); status != 409 || errCode(env) != "CERTIFICATE_NOT_ACTIVE" {
		t.Fatalf("%d %s", status, env["error"])
	}
	// Actif, à joker : HTTP-01 ne peut pas le valider, pas de tâche.
	e.panel.Exec(`UPDATE site SET certificate_id = ? WHERE id = ?`, wildID, siteID)
	if status, env := e.call("POST", base+"/uid-wild/actions", e.admin, renew); status != 422 || errCode(env) != "DNS_VALIDATION_REQUIRED" {
		t.Fatalf("%d %s", status, env["error"])
	}
	// Actif, à joker émis par ACME-DNS : renouvelable par l'API (tâche), plus de 422.
	e.panel.Exec(`UPDATE site SET certificate_id = ? WHERE id = ?`, autoWildID, siteID)
	var wj jobs.Job
	e.data("POST", base+"/uid-autowild/actions", e.admin, renew, 202, &wj)
	if wj.Kind != "certificate.renew" {
		t.Fatalf("joker ACME-DNS : %+v", wj)
	}
	e.waitJob(wj.ID)
	// Actif, HTTP-01 : tâche certificate.renew ; l'autorité refuse la validation.
	e.panel.Exec(`UPDATE site SET certificate_id = ? WHERE id = ?`, leID, siteID)
	e.deps.Services.Certs.NewIssuer = func(bool, crypto.Signer) certs.Issuer { return refusingCA{} }
	var j jobs.Job
	e.data("POST", base+"/uid-le/actions", e.admin, renew, 202, &j)
	if j.Kind != "certificate.renew" {
		t.Fatalf("%+v", j)
	}
	if done := e.waitJob(j.ID); done.Status != jobs.Failed || done.Error == nil || done.Error.Code != "LETSENCRYPT_VALIDATION_FAILED" {
		t.Fatalf("%+v %+v", done, done.Error)
	}
	// Actif, validé par DNS-01 sans joker : HTTP-01 tenté ; réussite : même uid, certificat
	// remplacé en place, défi remis à HTTP-01, commande DNS-01 en attente retirée, audit.
	e.panel.Exec(`UPDATE site SET certificate_id = ? WHERE id = ?`, dnsID, siteID)
	if _, err := e.panel.Exec(`INSERT INTO w3panel_dns_order (site_id, created_at, updated_at, domains, order_url, challenges, status, renew_certificate_id)
		VALUES (?, '2024-02-01 00:00:00', '2024-02-01 00:00:00', 'www.example.test', 'https://acme.test/order/1', '[]', 'pending', ?)`, siteID, dnsID); err != nil {
		t.Fatal(err)
	}
	e.deps.Services.Certs.KeyBits = 1024
	e.deps.Services.Certs.NewIssuer = func(bool, crypto.Signer) certs.Issuer { return acceptingCA{} }
	e.data("POST", base+"/uid-dns/actions", e.admin, renew, 202, &j)
	done := e.waitJob(j.ID)
	var renewed CertificateRenewed
	if done.Status != jobs.Completed || json.Unmarshal(done.Result, &renewed) != nil || renewed.UID != "uid-dns" {
		t.Fatalf("%+v %s %+v", done, done.Result, done.Error)
	}
	var orders, sameRow int
	var stored, challenge string
	e.panel.QueryRow(`SELECT COUNT(*) FROM w3panel_dns_order WHERE site_id = ?`, siteID).Scan(&orders)
	e.panel.QueryRow(`SELECT COUNT(*) FROM certificate WHERE site_id = ?`, siteID).Scan(&sameRow)
	e.panel.QueryRow(`SELECT certificate, COALESCE(challenge_type, '') FROM certificate WHERE id = ?`, dnsID).Scan(&stored, &challenge)
	if orders != 0 || sameRow != 5 || stored == string(certPEM) || challenge != "" || countEvents(e, "SITE_CERTIFICATE_INSTALL") != 1 {
		t.Fatalf("après renouvellement : %d commande(s) DNS, %d certificats, défi %q, certificat inchangé %v", orders, sameRow, challenge, stored == string(certPEM))
	}
}
