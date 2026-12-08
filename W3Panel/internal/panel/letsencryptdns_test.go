package panel

import (
	"context"
	"crypto"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/certs"
)

// stubDNSIssuer : autorité simulée du DNS-01 manuel ; refuse : message de refus de la
// validation ; validated compte les validations demandées.
type stubDNSIssuer struct {
	stubIssuer
	refuse    string
	validated *int
}

func (s stubDNSIssuer) OrderDNS(_ context.Context, domains []string) (*certs.DNSOrderData, error) {
	o := &certs.DNSOrderData{URL: "https://acme.test/order/1", Expires: time.Now().Add(7 * 24 * time.Hour)}
	for _, d := range domains {
		o.Challenges = append(o.Challenges, certs.DNSChallenge{Domain: d, Record: certs.DNSRecordName(d), Value: "txt-" + strings.TrimPrefix(d, "*."),
			Token: "t-" + d, URL: "https://acme.test/chal/" + d, Authz: "https://acme.test/authz/" + d})
	}
	return o, nil
}

func (s stubDNSIssuer) ValidateDNS(_ context.Context, chals []certs.DNSChallenge) map[string]string {
	*s.validated++
	if s.refuse != "" {
		return map[string]string{chals[0].Domain: s.refuse}
	}
	return nil
}

func (s stubDNSIssuer) FinalizeOrder(ctx context.Context, _ string, csr []byte) ([][]byte, error) {
	return s.stubIssuer.Finalize(ctx, nil, csr)
}

// dnsZone : TXT publiés par l'utilisateur, vus par les serveurs faisant autorité simulés.
type dnsZone struct {
	mu  sync.Mutex
	txt map[string][]string
}

func (z *dnsZone) publish(record, value string) {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.txt[record] = append(z.txt[record], value)
}

// dnsEnv : environnement des certificats avec une autorité DNS-01 simulée et une zone DNS
// simulée ; l'utilisateur « bob » (rôle utilisateur) est rattaché au site et connecté.
func dnsEnv(t *testing.T, refuse string) (*env, *dnsZone, *int) {
	t.Helper()
	e, _, _, _ := certEnv(t)
	validated := 0
	e.p.Certs.NewIssuer = func(staging bool, _ crypto.Signer) certs.Issuer {
		if staging {
			return nil
		}
		return stubDNSIssuer{stubIssuer: stubIssuer{fail: map[string]string{}, domains: &[]string{}}, refuse: refuse, validated: &validated}
	}
	zone := &dnsZone{txt: map[string][]string{}}
	e.p.Certs.DNS = certs.DNSLookup{
		NameServers: func(context.Context, string) ([]string, error) {
			return []string{"ns1.example.net", "ns2.example.net"}, nil
		},
		LookupTXT: func(_ context.Context, _, fqdn string) ([]string, error) {
			zone.mu.Lock()
			defer zone.mu.Unlock()
			if v := zone.txt[fqdn]; len(v) > 0 {
				return v, nil
			}
			return nil, &net.DNSError{Err: "no such host", Name: fqdn, IsNotFound: true}
		},
	}
	bob := e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "BBBBBBBBBBBBBBBB")
	var siteID int64
	e.p.DB.QueryRow(`SELECT id FROM site WHERE domain_name = 'www.example.test'`).Scan(&siteID)
	e.p.DB.Exec(`INSERT INTO user_sites (user_id, site_id) VALUES (?, ?)`, bob, siteID)
	jar, _ := cookiejar.New(nil)
	e.c.Jar = jar
	e.login(t, "bob", "bob12345!")
	return e, zone, &validated
}

// dnsToken renvoie le jeton CSRF des actions de la page de validation.
func dnsToken(t *testing.T, e *env) string {
	t.Helper()
	_, body := e.get(t, "/site/www.example.test/lets-encrypt-dns")
	i := strings.Index(body, `name="_token" value="`)
	if i < 0 {
		t.Fatalf("jeton absent : %s", body)
	}
	rest := body[i+len(`name="_token" value="`):]
	return rest[:strings.Index(rest, `"`)]
}

// requestDNS envoie la demande pour les noms donnés ; renvoie le code, la redirection et la page.
func requestDNS(t *testing.T, e *env, domains ...string) (int, string, string) {
	t.Helper()
	page := "/site/www.example.test/lets-encrypt-dns/new"
	_, body := e.get(t, page)
	resp, out := e.postForm(t, page, url.Values{"domains[]": domains, "site_lets_encrypt_dns[_token]": {formToken(t, body, "site_lets_encrypt_dns")}})
	return resp.StatusCode, resp.Header.Get("Location"), out
}

// G-078 : parcours complet du DNS-01 manuel par un utilisateur (rôle utilisateur) : demande
// avec joker, TXT affichés avec copie, vérification, validation refusée tant que les TXT ne
// sont pas visibles, puis émission et installation. Aucune clé privée n'est affichée.
func TestLetsEncryptDNSFlow(t *testing.T) {
	e, zone, validated := dnsEnv(t, "")
	certsPage := "/site/www.example.test/certificates"
	if _, body := e.get(t, certsPage); !strings.Contains(body, `<option value="dns">`) || strings.Contains(body, `id="dns-validation-pending"`) {
		t.Fatalf("page des certificats : %s", body)
	}
	if _, _, body := requestDNS(t, e, "*.*.example.test"); !strings.Contains(body, "is not valid.") {
		t.Fatal("nom invalide accepté")
	}
	code, loc, _ := requestDNS(t, e, "www.example.test", "*.example.test")
	if code != 302 || loc != "/site/www.example.test/lets-encrypt-dns" || eventCount(e, eventDNSRequest) != 1 {
		t.Fatalf("demande : %d %s", code, loc)
	}
	page := "/site/www.example.test/lets-encrypt-dns"
	_, body := e.get(t, page)
	for _, want := range []string{"_acme-challenge.www.example.test", "_acme-challenge.example.test", `data-copy="txt-www.example.test"`, `data-copy="txt-example.test"`,
		`data-copy="_acme-challenge.example.test"`, `id="dns-check-form"`, `id="dns-validate-form"`, "*.example.test"} {
		if !strings.Contains(body, want) {
			t.Errorf("page des TXT : %q absent", want)
		}
	}
	if _, body := e.get(t, certsPage); !strings.Contains(body, `id="dns-validation-pending"`) || !strings.Contains(body, `href="/site/www.example.test/lets-encrypt-dns"`) {
		t.Fatal("encadré de la validation en cours absent")
	}

	if resp := e.post(t, page+"/check", url.Values{"_token": {"faux"}}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("vérification sans jeton valide : %d", resp.StatusCode)
	}
	tok := dnsToken(t, e)
	if _, out := e.postForm(t, page+"/check", url.Values{"_token": {tok}}); !strings.Contains(out, "Not visible yet") || strings.Contains(out, ">Visible<") {
		t.Fatal("état avant publication")
	}
	if _, out := e.postForm(t, page+"/validate", url.Values{"_token": {tok}}); !strings.Contains(out, "The TXT records are not all visible") || *validated != 0 {
		t.Fatalf("validation avant publication (validations : %d)", *validated)
	}
	zone.publish("_acme-challenge.www.example.test", "txt-www.example.test")
	zone.publish("_acme-challenge.example.test", "txt-example.test")
	if _, out := e.postForm(t, page+"/check", url.Values{"_token": {tok}}); strings.Contains(out, "Not visible yet") || !strings.Contains(out, ">Visible<") {
		t.Fatal("état après publication")
	}
	resp, _ := e.postForm(t, page+"/validate", url.Values{"_token": {tok}})
	if resp.StatusCode != 302 || resp.Header.Get("Location") != certsPage || *validated != 1 {
		t.Fatalf("validation : %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	uid, typ := activeCert(t, e)
	var challenge string
	e.p.DB.QueryRow(`SELECT COALESCE(challenge_type, '') FROM certificate WHERE uid = ?`, uid).Scan(&challenge)
	if typ != "2" || challenge != certs.ChallengeDNS01 {
		t.Fatalf("certificat installé : type %s, méthode %q", typ, challenge)
	}
	_, body = e.get(t, certsPage)
	if !strings.Contains(body, "Certificate has been installed.") || !strings.Contains(body, ">DNS-01</span>") || strings.Contains(body, `id="dns-validation-pending"`) {
		t.Fatalf("page après l'émission : %s", body)
	}
	if strings.Contains(body, "PRIVATE KEY") {
		t.Fatal("clé privée affichée")
	}
	if resp, _ := e.get(t, page); resp.StatusCode != 302 || resp.Header.Get("Location") != certsPage {
		t.Fatal("page de validation sans commande")
	}
}

// Refus de Let's Encrypt : message, état « Refused » et nouvelle demande proposée ;
// l'abandon retire la commande.
func TestLetsEncryptDNSRefusedAndCancel(t *testing.T) {
	e, zone, _ := dnsEnv(t, "Incorrect TXT record")
	if code, _, _ := requestDNS(t, e, "www.example.test"); code != 302 {
		t.Fatal("demande")
	}
	zone.publish("_acme-challenge.www.example.test", "txt-www.example.test")
	page := "/site/www.example.test/lets-encrypt-dns"
	tok := dnsToken(t, e)
	_, out := e.postForm(t, page+"/validate", url.Values{"_token": {tok}})
	for _, want := range []string{"Incorrect TXT record", ">Refused<", `href="/site/www.example.test/lets-encrypt-dns/new"`} {
		if !strings.Contains(out, want) {
			t.Errorf("refus : %q absent", want)
		}
	}
	if strings.Contains(out, `id="dns-validate-form"`) {
		t.Error("validation encore proposée après le refus")
	}
	resp, _ := e.postForm(t, page+"/cancel", url.Values{"_token": {tok}})
	var n int
	e.p.DB.QueryRow(`SELECT COUNT(*) FROM w3panel_dns_order`).Scan(&n)
	if resp.StatusCode != 302 || n != 0 || eventCount(e, eventDNSCancel) != 1 {
		t.Fatalf("abandon : %d, %d commande(s)", resp.StatusCode, n)
	}
}

// Isolation : un utilisateur non rattaché au site n'atteint aucune page du DNS-01 manuel du
// site et ne peut ni valider ni abandonner sa commande.
func TestLetsEncryptDNSOtherUser(t *testing.T) {
	e, zone, validated := dnsEnv(t, "")
	if code, _, _ := requestDNS(t, e, "www.example.test"); code != 302 {
		t.Fatal("demande")
	}
	zone.publish("_acme-challenge.www.example.test", "txt-www.example.test")
	tok := dnsToken(t, e)
	e.addUser(t, "carol", "carol123!", account.RoleUser, false, "CCCCCCCCCCCCCCCC")
	jar, _ := cookiejar.New(nil)
	e.c.Jar = jar
	e.login(t, "carol", "carol123!")
	page := "/site/www.example.test/lets-encrypt-dns"
	for _, p := range []string{page, page + "/new"} {
		if resp, _ := e.get(t, p); resp.StatusCode == http.StatusOK {
			t.Errorf("%s : 200 pour un utilisateur non rattaché", p)
		}
	}
	for _, action := range []string{"/check", "/validate", "/cancel"} {
		if resp := e.post(t, page+action, url.Values{"_token": {tok}}); resp.StatusCode == http.StatusOK || resp.Header.Get("Location") == "/site/www.example.test/certificates" {
			t.Errorf("%s accepté pour un utilisateur non rattaché : %d", action, resp.StatusCode)
		}
	}
	var n int
	e.p.DB.QueryRow(`SELECT COUNT(*) FROM w3panel_dns_order`).Scan(&n)
	if n != 1 || *validated != 0 {
		t.Fatalf("commande touchée par un autre utilisateur : %d, validations %d", n, *validated)
	}
}
