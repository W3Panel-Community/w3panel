package panel

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"html"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/certs"
	"w3panel/internal/system"
	"w3panel/internal/tlsconf"
)

// stubIssuer : autorité de test (aucun réseau) ; fail donne des échecs de validation.
type stubIssuer struct {
	fail    map[string]string
	domains *[]string
}

func (s stubIssuer) Order(_ context.Context, domains []string) (*certs.Order, error) {
	*s.domains = domains
	var o certs.Order
	for _, d := range domains {
		o.Challenges = append(o.Challenges, certs.Challenge{Domain: d, Token: "tok" + itoa(int64(len(d))), KeyAuth: "ka"})
	}
	return &o, nil
}

func (s stubIssuer) Validate(context.Context, *certs.Order) map[string]string { return s.fail }

func (s stubIssuer) Finalize(_ context.Context, _ *certs.Order, csrDER []byte) ([][]byte, error) {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: csr.Subject.CommonName}, DNSNames: csr.DNSNames,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(0, 0, 90)}
	caKey, _ := certs.ParsePrivateKey(testCAKey)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, csr.PublicKey, caKey)
	return [][]byte{der}, err
}

var testCAKey = func() string {
	_, k, _ := tlsconf.SelfSigned([]string{"ca.test"}, time.Hour, time.Now())
	return string(k)
}()

func certEnv(t *testing.T) (*env, *system.Fake, *[]string, map[string]string) {
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.seedSite(t)
	// Clés réelles pour les certificats de la fixture.
	for _, uid := range []string{"uid-old", "uid-active"} {
		crt, key, _ := tlsconf.SelfSigned([]string{"www.example.test"}, 24*time.Hour, time.Now())
		e.p.DB.Exec(`UPDATE certificate SET private_key = ?, certificate = ? WHERE uid = ?`, string(key), string(crt), uid)
	}
	run := &system.Fake{}
	e.p.System = run
	var domains []string
	fail := map[string]string{}
	e.p.Certs = &certs.Manager{DB: e.p.DB, Run: run, Now: time.Now, KeyBits: 1024, Cipher: testCipher(),
		NewIssuer: func(staging bool, _ crypto.Signer) certs.Issuer {
			if staging {
				return nil
			}
			return stubIssuer{fail: fail, domains: &domains}
		}}
	e.login(t, "admin", "admin123!")
	return e, run, &domains, fail
}

func activeCert(t *testing.T, e *env) (uid, typ string) {
	t.Helper()
	e.p.DB.QueryRow(`SELECT c.uid, c.type FROM site s JOIN certificate c ON c.id = s.certificate_id WHERE s.domain_name = 'www.example.test'`).Scan(&uid, &typ)
	return uid, typ
}

func TestCertificateImportFlow(t *testing.T) {
	e, run, _, _ := certEnv(t)
	resp, body := e.get(t, "/site/www.example.test/certificate/import")
	if resp.Header.Get("Cache-Control") != "no-store" || !strings.Contains(body, `<textarea id="site_import_certificate_privateKey" name="site_import_certificate[privateKey]" required="required" class="form-control form-control-lg" rows="5">`) {
		t.Fatalf("formulaire : %s", body)
	}
	tok := formToken(t, body, "site_import_certificate")
	crt, key, _ := tlsconf.SelfSigned([]string{"www.example.test"}, 24*time.Hour, time.Now())
	_, otherKey, _ := tlsconf.SelfSigned([]string{"x.test"}, 24*time.Hour, time.Now())
	_, body = e.postForm(t, "/site/www.example.test/certificate/import", url.Values{"site_import_certificate[privateKey]": {string(otherKey)},
		"site_import_certificate[certificate]": {string(crt)}, "site_import_certificate[_token]": {tok}})
	if !strings.Contains(body, "Private Key: Does not match certificate.") || len(run.Calls) != 0 {
		t.Fatalf("clé non appariée acceptée : %v", run.Names())
	}
	resp, _ = e.postForm(t, "/site/www.example.test/certificate/import", url.Values{"site_import_certificate[privateKey]": {string(key)},
		"site_import_certificate[certificate]": {string(crt)}, "site_import_certificate[certificateChain]": {""}, "site_import_certificate[_token]": {tok}})
	if resp.StatusCode != 302 || resp.Header.Get("Location") != "/site/www.example.test/certificates" {
		t.Fatalf("redirection : %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if _, typ := activeCert(t, e); typ != "3" {
		t.Fatal("certificat importé non actif")
	}
	names := run.Names()
	if names[len(names)-1] != "systemctl reload nginx" {
		t.Fatalf("%v", names)
	}
	_, body = e.get(t, "/site/www.example.test/certificates")
	if !strings.Contains(body, "Certificate has been installed.") {
		t.Fatal("message de succès absent")
	}
	var n int
	e.p.DB.QueryRow(`SELECT COUNT(*) FROM event WHERE event_name = 'SITE_CERTIFICATE_INSTALL'`).Scan(&n)
	if n != 1 {
		t.Fatal("audit")
	}
}

func TestCertificateInstallAndDelete(t *testing.T) {
	e, run, _, _ := certEnv(t)
	resp, _ := e.action(t, "/site/www.example.test/certificate/install?uid=uid-old", "")
	if resp.StatusCode != 403 || len(run.Calls) != 0 {
		t.Fatalf("installation sans jeton : %d", resp.StatusCode)
	}
	_, body := e.get(t, "/site/www.example.test/certificates")
	installURL, installTok := actionForm(body, "/site/www.example.test/certificate/install?")
	if installURL == "" || installTok == "" {
		t.Fatal("bouton d'installation sans jeton")
	}
	delURL, delTok := actionForm(body, "/site/www.example.test/certificate/delete/uid-old")
	if delURL == "" {
		t.Fatal("bouton de suppression absent")
	}
	resp, _ = e.action(t, installURL, installTok)
	if resp.StatusCode != 302 || resp.Header.Get("Location") != "/site/www.example.test/certificates" {
		t.Fatalf("installation : %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if uid, _ := activeCert(t, e); uid != "uid-old" {
		t.Fatal("certificat non réinstallé")
	}
	// Le certificat actif ne peut plus être supprimé (le PHP le permettait).
	resp, _ = e.action(t, delURL, delTok)
	if resp.Header.Get("Location") != "/" {
		t.Fatalf("suppression de l'actif : %s", resp.Header.Get("Location"))
	}
	resp, _ = e.action(t, "/site/www.example.test/certificate/delete/uid-active", delTok)
	if resp.Header.Get("Location") != "/site/www.example.test/certificates" {
		t.Fatalf("suppression : %s", resp.Header.Get("Location"))
	}
	var n int
	e.p.DB.QueryRow(`SELECT COUNT(*) FROM certificate WHERE uid = 'uid-active'`).Scan(&n)
	if n != 0 {
		t.Fatal("certificat non supprimé")
	}
}

func TestLetsEncryptFlow(t *testing.T) {
	e, run, domains, fail := certEnv(t)
	_, body := e.get(t, "/site/www.example.test/lets-encrypt-certificate/new")
	if !strings.Contains(body, `id="create-lets-encrypt-certificate-form"`) || !strings.Contains(body, `name="domains[]" value="www.example.test"`) {
		t.Fatalf("formulaire : %s", body)
	}
	tok := formToken(t, body, "site_lets_encrypt_certificate")
	post := func(ds ...string) (int, string, string) {
		resp, body := e.postForm(t, "/site/www.example.test/lets-encrypt-certificate/new", url.Values{"domains[]": ds, "site_lets_encrypt_certificate[_token]": {tok}})
		return resp.StatusCode, resp.Header.Get("Location"), body
	}
	if _, _, body := post("*.example.test"); !strings.Contains(body, html.EscapeString(`Domain name "*.example.test" is not valid.`)) || len(run.Calls) != 0 {
		t.Fatal("domaine joker accepté")
	}
	fail["shop.example.test"] = "Domain could not be validated, error message: timeout"
	if _, _, body := post(" www.example.test ", "", "shop.example.test", "www.example.test"); !strings.Contains(body, "shop.example.test: Domain could not be validated, error message: timeout") ||
		!strings.Contains(body, `value="shop.example.test"`) {
		t.Fatal("erreur de validation non affichée")
	}
	if strings.Join(*domains, ",") != "www.example.test,shop.example.test" {
		t.Fatalf("domaines : %v", *domains)
	}
	delete(fail, "shop.example.test")
	code, loc, _ := post("www.example.test", "shop.example.test")
	if code != 302 || loc != "/site/www.example.test/certificates" {
		t.Fatalf("%d %s", code, loc)
	}
	if _, typ := activeCert(t, e); typ != "2" {
		t.Fatal("certificat Let's Encrypt non actif")
	}
	// Défis écrits sous l'identité du site dans la racine, puis supprimés.
	var wrote, removed bool
	for _, c := range run.Snapshot() {
		if c.Program == system.ProgInstall && c.As == "example" && strings.Contains(strings.Join(c.Args, " "), "/home/example/htdocs/public/.well-known/acme-challenge/") {
			wrote = true
		}
		if c.Program == system.ProgRm && c.As == "example" {
			removed = true
		}
	}
	if !wrote || !removed {
		t.Fatal("fichiers de défi")
	}
}

func TestLetsEncryptIssuerError(t *testing.T) {
	e, _, _, _ := certEnv(t)
	e.p.Certs.NewIssuer = func(bool, crypto.Signer) certs.Issuer { return errIssuer{} }
	_, body := e.get(t, "/site/www.example.test/lets-encrypt-certificate/new")
	tok := formToken(t, body, "site_lets_encrypt_certificate")
	resp, body := e.postForm(t, "/site/www.example.test/lets-encrypt-certificate/new", url.Values{"domains[]": {"www.example.test"}, "site_lets_encrypt_certificate[_token]": {tok}})
	if resp.StatusCode != 200 || !strings.Contains(body, "An error has occurred, error message: rate limited") {
		t.Fatalf("%d", resp.StatusCode)
	}
}

type errIssuer struct{}

func (errIssuer) Order(context.Context, []string) (*certs.Order, error) {
	return nil, errors.New("rate limited")
}
func (errIssuer) Validate(context.Context, *certs.Order) map[string]string { return nil }
func (errIssuer) Finalize(context.Context, *certs.Order, []byte) ([][]byte, error) {
	return nil, nil
}

// G-077 : DNS-01 par Cloudflare retiré. Ni choix de la méthode de validation dans le
// formulaire Let's Encrypt (HTTP-01), ni jeton Cloudflare dans les réglages ; le DNS-01
// manuel (G-078) a ses propres pages.
func TestNoCloudflareDNSInPanel(t *testing.T) {
	e, _, _, _ := certEnv(t)
	if _, body := e.get(t, "/site/www.example.test/lets-encrypt-certificate/new"); strings.Contains(body, "validationMethod") || strings.Contains(body, "DNS-01") {
		t.Fatal("méthode de validation proposée")
	}
	if _, body := e.get(t, "/admin/settings"); strings.Contains(body, "cloudflare_token") || strings.Contains(body, "DNS Validation") {
		t.Fatal("jeton Cloudflare dans les réglages")
	}
	if resp, _ := e.get(t, "/admin/settings/dns-01"); resp.StatusCode != 404 {
		t.Fatalf("onglet DNS-01 : %d", resp.StatusCode)
	}
}
