package panel

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"w3panel/internal/acmedns"
	"w3panel/internal/certs"
	"w3panel/internal/firewall"
	"w3panel/internal/secret"
	"w3panel/internal/site"
	"w3panel/internal/system"
)

// acmeDNSIssuer : autorité simulée dont les valeurs TXT ont la forme d'un vrai défi (43
// caractères), seule acceptée par le serveur ACME-DNS.
type acmeDNSIssuer struct{ stubDNSIssuer }

func (s acmeDNSIssuer) OrderDNS(ctx context.Context, domains []string) (*certs.DNSOrderData, error) {
	o, err := s.stubDNSIssuer.OrderDNS(ctx, domains)
	for i := range o.Challenges {
		o.Challenges[i].Value = strings.Repeat(string(rune('a'+i)), 43)
	}
	return o, err
}

// acmeDNSTestServer : vrai serveur ACME-DNS (état, API) sur un socket temporaire ; registrar :
// CNAME publiés chez le fournisseur DNS des domaines (simulés).
type acmeDNSTestServer struct {
	store     *acmedns.Store
	mu        sync.Mutex
	registrar map[string]string
}

func startACMEDNS(t *testing.T, e *env) *acmeDNSTestServer {
	t.Helper()
	st, err := acmedns.Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(st.Handler(nil))
	sock := filepath.Join(t.TempDir(), "api.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)
	ts := &acmeDNSTestServer{store: st, registrar: map[string]string{}}
	c, _ := secret.New([]byte("0123456789abcdef0123456789abcdef"))
	e.p.ACMEDNS = &acmedns.Service{DB: e.p.DB, Cipher: c, Client: acmedns.NewClient(sock), Now: time.Now,
		NameServers: func(context.Context, string) ([]string, error) { return []string{"ns1.example.net"}, nil },
		Query: func(_ context.Context, server, name string, t dnsmessage.Type) (*acmedns.Answer, error) {
			switch t {
			case dnsmessage.TypeCNAME:
				ts.mu.Lock()
				defer ts.mu.Unlock()
				if target := ts.registrar[name]; target != "" {
					return &acmedns.Answer{CNAME: []string{target}}, nil
				}
				return &acmedns.Answer{}, nil
			case dnsmessage.TypeTXT:
				sub := strings.TrimSuffix(name, "."+st.Config().Zone)
				v, _ := st.TXT(sub)
				return &acmedns.Answer{TXT: v, Authority: true}, nil
			case dnsmessage.TypeSOA:
				return &acmedns.Answer{Authority: true}, nil
			}
			return &acmedns.Answer{}, nil
		},
		LookupNS:   func(context.Context, string) ([]string, error) { return []string{"ns.auth.example.net"}, nil },
		LookupHost: func(context.Context, string) ([]string, error) { return []string{"192.0.2.53"}, nil },
	}
	return ts
}

func (ts *acmeDNSTestServer) delegate(record, target string) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	ts.registrar[record] = target
}

func tokenIn(t *testing.T, body string) string {
	t.Helper()
	m := regexp.MustCompile(`name="_token" value="([^"]+)"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("jeton absent :\n%s", body)
	}
	return m[1]
}

func rootCallsOf(run *system.Fake) string {
	var out []string
	for _, c := range run.Snapshot() {
		if c.Program == system.ProgRoot {
			out = append(out, strings.Join(c.Args, " "))
		}
	}
	return strings.Join(out, "|")
}

// G-191 : onglet Paramètres > ACME-DNS : saisie refusée sans rien lancer ; activation (service
// lancé par w3panel-root, configuration transmise au serveur, port 53 ajouté au pare-feu
// de W3Panel s'il a des règles, audit) ; enregistrements à créer ; contrôle de la
// délégation ; désactivation.
func TestACMEDNSSettings(t *testing.T) {
	e, run, _, _ := certEnv(t)
	ts := startACMEDNS(t, e)
	e.p.Firewall = &firewall.Service{DB: e.p.DB, Run: run, Now: time.Now}
	e.p.DB.Exec(`INSERT INTO firewall_rule (created_at, updated_at, port_range, source, description) VALUES ('2024-01-01', '2024-01-01', '22', '0.0.0.0/0', 'SSH')`)
	page := "/admin/settings/acme-dns"
	_, body := e.get(t, page)
	if !strings.Contains(body, `href="/admin/settings/acme-dns" aria-current="page"`) || !strings.Contains(body, `data-acmedns-running`) || !strings.Contains(body, `name="zone"`) {
		t.Fatalf("onglet :\n%s", body)
	}
	tok := tokenIn(t, body)
	if resp := e.post(t, page, url.Values{"_token": {"faux"}, "enabled": {"1"}, "zone": {"auth.example.net"}, "addresses": {"192.0.2.53"}}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("jeton faux : %d", resp.StatusCode)
	}
	for _, bad := range []url.Values{
		{"enabled": {"1"}, "zone": {"localhost"}, "addresses": {"192.0.2.53"}},
		{"enabled": {"1"}, "zone": {"auth.example.net"}, "addresses": {"10.0.0.5"}},
		{"enabled": {"1"}, "zone": {""}, "addresses": {"192.0.2.53"}},
	} {
		bad.Set("_token", tok)
		if _, out := e.postForm(t, page, bad); !strings.Contains(out, "ACME-DNS settings refused") {
			t.Errorf("%v accepté", bad)
		}
	}
	if len(run.Calls) != 0 {
		t.Fatalf("commande lancée sur une saisie refusée : %v", run.Names())
	}
	resp, _ := e.postForm(t, page, url.Values{"_token": {tok}, "enabled": {"1"}, "zone": {"Auth.Example.NET"}, "addresses": {"192.0.2.53\n2001:db8::53"}})
	if resp.StatusCode != http.StatusFound || eventCount(e, EventACMEDNSSettings) != 1 {
		t.Fatalf("enregistrement : %d", resp.StatusCode)
	}
	calls := rootCallsOf(run)
	if !strings.Contains(calls, "service enable-now w3panel-acmedns") || !strings.Contains(calls, "firewall allow udp 0.0.0.0/0 53") || !strings.Contains(calls, "firewall allow tcp ::/0 53") {
		t.Fatalf("commandes : %s", calls)
	}
	if cfg := ts.store.Config(); cfg.Zone != "auth.example.net" || cfg.NS != "ns.auth.example.net" || len(cfg.Addresses) != 2 {
		t.Fatalf("configuration du serveur : %+v", cfg)
	}
	var n int
	e.p.DB.QueryRow(`SELECT COUNT(*) FROM firewall_rule WHERE port_range = '53'`).Scan(&n)
	if n != 2 {
		t.Fatalf("règles du port 53 : %d", n)
	}
	_, body = e.get(t, page)
	for _, want := range []string{`<td class="font-mono text-sm">auth.example.net</td><td class="font-mono text-sm">NS</td><td class="font-mono text-sm">ns.auth.example.net</td>`,
		`<td class="font-mono text-sm">AAAA</td><td class="font-mono text-sm">2001:db8::53</td>`} {
		if !strings.Contains(body, want) {
			t.Errorf("enregistrements : %q absent", want)
		}
	}
	if _, out := e.postForm(t, page+"/check", url.Values{"_token": {tok}}); !strings.Contains(out, "data-delegation-ok") {
		t.Fatalf("délégation :\n%s", out)
	}
	// Désactivation : service arrêté.
	run.Calls = nil
	e.postForm(t, page, url.Values{"_token": {tok}, "zone": {"auth.example.net"}, "addresses": {"192.0.2.53"}})
	if !strings.Contains(rootCallsOf(run), "service disable-now w3panel-acmedns") {
		t.Fatalf("désactivation : %s", rootCallsOf(run))
	}
}

// G-191 : page d'un site (rôle utilisateur) : préparation (compte par nom délégué, CNAME à
// créer, audit), émission refusée tant que les CNAME ne sont pas vus (rien envoyé à
// l'autorité), contrôle, émission (TXT publiés par l'API, certificat installé, méthode
// enregistrée) ; serveur désactivé : page d'explication.
func TestACMEDNSSitePage(t *testing.T) {
	e, _, validated := dnsEnv(t, "")
	e.p.Certs.NewIssuer = func(staging bool, _ crypto.Signer) certs.Issuer {
		if staging {
			return nil
		}
		return acmeDNSIssuer{stubDNSIssuer{stubIssuer: stubIssuer{fail: map[string]string{}, domains: &[]string{}}, validated: validated}}
	}
	ts := startACMEDNS(t, e)
	e.p.Certs.AutoDNS = e.p.ACMEDNS
	page := "/site/www.example.test/lets-encrypt-acmedns"
	// Serveur pas encore activé.
	if _, body := e.get(t, page); !strings.Contains(body, "data-acmedns-disabled") {
		t.Fatalf("serveur désactivé :\n%s", body)
	}
	if _, err := ts.store.SetConfig(acmedns.Config{Zone: "auth.example.net", Addresses: []string{"192.0.2.53"}}); err != nil {
		t.Fatal(err)
	}
	acmedns.SaveSettings(context.Background(), e.p.DB, acmedns.Settings{Enabled: true, Config: ts.store.Config()})
	if _, body := e.get(t, "/site/www.example.test/certificates"); !strings.Contains(body, `<option value="acmedns">`) {
		t.Fatal("type absent de la liste de la page des certificats")
	}
	// G-424 : le type choisi dans la liste mène à sa page ; type inconnu : retour à l'onglet.
	for typ, want := range map[string]string{"acmedns": page, "dns": "/site/www.example.test/lets-encrypt-dns/new", "import": "/site/www.example.test/certificate/import",
		"letsencrypt": "/site/www.example.test/lets-encrypt-certificate/new", "x": "/site/www.example.test/certificates"} {
		if r, _ := e.get(t, "/site/www.example.test/certificates/new?type="+typ); r.StatusCode != http.StatusFound || r.Header.Get("Location") != want {
			t.Fatalf("type %s : %d %s", typ, r.StatusCode, r.Header.Get("Location"))
		}
	}
	_, body := e.get(t, page)
	tok := tokenIn(t, body)
	if resp := e.post(t, page, url.Values{"_token": {"faux"}, "action": {"prepare"}, "domains[]": {"example.test"}}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("jeton faux : %d", resp.StatusCode)
	}
	domains := []string{"example.test", "*.example.test", "www.example.test"}
	_, out := e.postForm(t, page, url.Values{"_token": {tok}, "action": {"prepare"}, "domains[]": domains})
	accts, _ := e.p.ACMEDNS.Accounts(context.Background(), siteIDOf(t, e))
	if len(accts) != 2 || eventCount(e, eventACMEDNSPrepare) != 1 || !strings.Contains(out, "data-cname-missing") || !strings.Contains(out, `value="issue" class="btn btn-primary" disabled`) {
		t.Fatalf("préparation : %d comptes\n%s", len(accts), out)
	}
	for _, a := range accts {
		if !strings.Contains(out, a.FullDomain) || !strings.HasSuffix(a.FullDomain, ".auth.example.net") {
			t.Fatalf("cible %s absente", a.FullDomain)
		}
	}
	// Préparer de nouveau : aucun compte en plus.
	e.postForm(t, page, url.Values{"_token": {tok}, "action": {"prepare"}, "domains[]": domains})
	if again, _ := e.p.ACMEDNS.Accounts(context.Background(), siteIDOf(t, e)); len(again) != 2 || len(ts.store.Accounts()) != 2 {
		t.Fatal("comptes recréés")
	}
	// Émission refusée tant qu'un CNAME manque.
	ts.delegate(accts[0].Record, accts[0].FullDomain)
	if _, out := e.postForm(t, page, url.Values{"_token": {tok}, "action": {"issue"}, "domains[]": domains}); !strings.Contains(out, "Create the CNAME records") || *validated != 0 {
		t.Fatalf("émission sans CNAME : %d\n%s", *validated, out)
	}
	ts.delegate(accts[1].Record, accts[1].FullDomain)
	if _, out := e.postForm(t, page, url.Values{"_token": {tok}, "action": {"check"}, "domains[]": domains}); strings.Contains(out, "data-cname-missing") || !strings.Contains(out, "data-cname-ok") {
		t.Fatalf("contrôle :\n%s", out)
	}
	resp, _ := e.postForm(t, page, url.Values{"_token": {tok}, "action": {"issue"}, "domains[]": domains})
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/site/www.example.test/certificates" || *validated != 1 {
		t.Fatalf("émission : %d %s (validations %d)", resp.StatusCode, resp.Header.Get("Location"), *validated)
	}
	var challenge string
	e.p.DB.QueryRow(`SELECT COALESCE(c.challenge_type, '') FROM certificate c JOIN site s ON s.certificate_id = c.id WHERE s.domain_name = 'www.example.test'`).Scan(&challenge)
	if challenge != certs.ChallengeACMEDNS {
		t.Fatalf("méthode : %q", challenge)
	}
	for _, a := range accts {
		if v, _ := ts.store.TXT(a.Subdomain); len(v) == 0 {
			t.Fatalf("TXT non publiés pour %s", a.Record)
		}
	}
	if v, _ := ts.store.TXT(accts[0].Subdomain); accts[0].Record == "_acme-challenge.example.test" && len(v) != 2 {
		t.Fatalf("joker et domaine : %v", v)
	}
	if _, body := e.get(t, page); !strings.Contains(body, "data-acmedns-current") {
		t.Fatal("certificat actif non signalé")
	}
}

func siteIDOf(t *testing.T, e *env) int64 {
	t.Helper()
	var id int64
	e.p.DB.QueryRow(`SELECT id FROM site WHERE domain_name = 'www.example.test'`).Scan(&id)
	return id
}

// G-202 (AG-30) : la suppression d'un site retire tout de suite ses comptes du serveur ACME-DNS
// (crochet de siteops.Ops.OnDelete), sans attendre le renouvellement quotidien ; serveur
// désactivé : le crochet ne fait rien.
func TestACMEDNSAccountsRemovedWithSite(t *testing.T) {
	e, _, _, _ := certEnv(t)
	ts := startACMEDNS(t, e)
	if err := e.p.ACMEDNS.SiteDeleted(context.Background(), nil); err != nil {
		t.Fatalf("serveur désactivé : %v", err)
	}
	if _, err := ts.store.SetConfig(acmedns.Config{Zone: "auth.example.net", Addresses: []string{"192.0.2.53"}}); err != nil {
		t.Fatal(err)
	}
	acmedns.SaveSettings(context.Background(), e.p.DB, acmedns.Settings{Enabled: true, Config: ts.store.Config()})
	page := "/site/www.example.test/lets-encrypt-acmedns"
	_, body := e.get(t, page)
	e.postForm(t, page, url.Values{"_token": {tokenIn(t, body)}, "action": {"prepare"}, "domains[]": {"example.test"}})
	if n := len(ts.store.Accounts()); n != 1 {
		t.Fatalf("comptes du serveur avant : %d", n)
	}
	e.p.VhostDir, e.p.PHPDir = t.TempDir(), t.TempDir()
	s, _ := site.Repo{DB: e.p.DB}.ByDomain(context.Background(), "www.example.test")
	if err := e.p.siteOperations().DeleteSite(context.Background(), s, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if n := len(ts.store.Accounts()); n != 0 {
		t.Fatalf("comptes du serveur après la suppression du site : %d", n)
	}
}

// G-206 (AG-08) : plafond de comptes ACME-DNS par site, contrôlé avant toute création ; comptes
// non confirmés (CNAME pas vu) et anciens retirés, sauf ceux qu'un certificat ACME-DNS du site
// couvre ; les comptes confirmés et récents restent.
func TestACMEDNSSiteAccountsBounded(t *testing.T) {
	e, _, _, _ := certEnv(t)
	ts := startACMEDNS(t, e)
	ts.store.SetConfig(acmedns.Config{Zone: "auth.example.net", Addresses: []string{"192.0.2.53"}})
	acmedns.SaveSettings(context.Background(), e.p.DB, acmedns.Settings{Enabled: true, Config: ts.store.Config()})
	ctx := context.Background()
	id := siteIDOf(t, e)
	names := func(prefix string, n int) []string {
		var out []string
		for i := 0; i < n; i++ {
			out = append(out, fmt.Sprintf("%s%d.example.test", prefix, i))
		}
		return out
	}
	if _, err := e.p.ACMEDNS.Ensure(ctx, id, names("a", 60)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.p.ACMEDNS.Ensure(ctx, id, names("b", 60)); !errors.Is(err, acmedns.ErrSiteAccountLimit) {
		t.Fatalf("au-delà du plafond : %v", err)
	}
	if accts, _ := e.p.ACMEDNS.Accounts(ctx, id); len(accts) != 60 || len(ts.store.Accounts()) != 60 {
		t.Fatalf("comptes créés malgré le refus : %d en base, %d sur le serveur", len(accts), len(ts.store.Accounts()))
	}
	// Vieillis : a0 confirmé, a1 couvert par un certificat ACME-DNS, les autres jamais vus.
	e.p.DB.Exec(`UPDATE w3panel_acmedns_account SET created_at = '2020-01-01 00:00:00'`)
	e.p.DB.Exec(`UPDATE w3panel_acmedns_account SET cname_ok = 1 WHERE record_name = '_acme-challenge.a0.example.test'`)
	e.p.DB.Exec(`INSERT INTO certificate (site_id, uid, created_at, updated_at, expires_at, default_certificate, type, private_key, certificate, challenge_type)
		VALUES (?, 'acmedns-a1', '2024-01-01', '2024-01-01', '2030-01-01', 0, '2', 'x', ?, ?)`, id, testCertPEM(t, "a1.example.test"), certs.ChallengeACMEDNS)
	n, err := e.p.ACMEDNS.ForgetUnconfirmed(ctx, 0)
	if err != nil || n != 58 {
		t.Fatalf("retirés : %d %v", n, err)
	}
	var kept []string
	accts, _ := e.p.ACMEDNS.Accounts(ctx, id)
	for _, a := range accts {
		kept = append(kept, a.Record)
	}
	if strings.Join(kept, ",") != "_acme-challenge.a0.example.test,_acme-challenge.a1.example.test" {
		t.Fatalf("gardés : %v", kept)
	}
	// Place libérée : une nouvelle préparation passe.
	if _, err := e.p.ACMEDNS.Ensure(ctx, id, names("b", 60)); err != nil {
		t.Fatalf("après le retrait : %v", err)
	}
}

// testCertPEM : certificat auto-signé pour ces noms (PEM).
func testCertPEM(t *testing.T, names ...string) string {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// G-208 (AG-35) : désactiver le serveur alors que des sites en dépendent demande une
// confirmation (rien n'est changé sans elle) ; désactivé, les règles du port 53 posées pour
// ACME-DNS sont retirées du pare-feu, une règle du port 53 posée à la main reste.
func TestACMEDNSDisableConfirmAndClosePort(t *testing.T) {
	e, run, _, _ := certEnv(t)
	ts := startACMEDNS(t, e)
	e.p.Firewall = &firewall.Service{DB: e.p.DB, Run: run, Now: time.Now}
	e.p.DB.Exec(`INSERT INTO firewall_rule (created_at, updated_at, port_range, source, description) VALUES ('2024-01-01', '2024-01-01', '53', '192.0.2.9/32', 'DNS à la main')`)
	page := "/admin/settings/acme-dns"
	_, body := e.get(t, page)
	tok := tokenIn(t, body)
	e.postForm(t, page, url.Values{"_token": {tok}, "enabled": {"1"}, "zone": {"auth.example.net"}, "addresses": {"192.0.2.53"}})
	site := "/site/www.example.test/lets-encrypt-acmedns"
	_, sbody := e.get(t, site)
	e.postForm(t, site, url.Values{"_token": {tokenIn(t, sbody)}, "action": {"prepare"}, "domains[]": {"example.test"}})
	if len(ts.store.Accounts()) != 1 {
		t.Fatal("compte de site absent")
	}
	count := func() (acme, manual int) {
		e.p.DB.QueryRow(`SELECT COUNT(*) FROM firewall_rule WHERE port_range = '53' AND description = 'ACME-DNS'`).Scan(&acme)
		e.p.DB.QueryRow(`SELECT COUNT(*) FROM firewall_rule WHERE port_range = '53' AND description != 'ACME-DNS'`).Scan(&manual)
		return
	}
	if a, _ := count(); a != 2 {
		t.Fatalf("règles ACME-DNS après activation : %d", a)
	}
	off := url.Values{"_token": {tok}, "zone": {"auth.example.net"}, "addresses": {"192.0.2.53"}}
	_, out := e.postForm(t, page, off)
	if st, _ := acmedns.LoadSettings(context.Background(), e.p.DB); !st.Enabled || !strings.Contains(out, "data-acmedns-confirm-disable") {
		t.Fatalf("désactivé sans confirmation :\n%s", out)
	}
	off.Set("confirm_disable", "1")
	e.postForm(t, page, off)
	if st, _ := acmedns.LoadSettings(context.Background(), e.p.DB); st.Enabled {
		t.Fatal("non désactivé malgré la confirmation")
	}
	if a, m := count(); a != 0 || m != 1 {
		t.Fatalf("règles du port 53 après désactivation : %d ACME-DNS, %d à la main", a, m)
	}
	if !strings.Contains(rootCallsOf(run), "service disable-now w3panel-acmedns") {
		t.Fatal("service non arrêté")
	}
}

// LP-AUDIT-225 : Prune (tâche quotidienne, Ensure d'un autre site) ne retire pas un compte créé
// depuis moins de PruneGrace : Ensure l'enregistre sur le serveur avant d'écrire sa ligne en
// base, et le compte supprimé entre les deux restait en base, refusé pour toujours.
func TestACMEDNSPruneSparesFreshAccounts(t *testing.T) {
	e, _, _, _ := certEnv(t)
	ts := startACMEDNS(t, e)
	if _, err := ts.store.Register(); err != nil { // compte sans ligne en base (Ensure en cours)
		t.Fatal(err)
	}
	if n, err := e.p.ACMEDNS.Prune(context.Background()); err != nil || n != 0 || len(ts.store.Accounts()) != 1 {
		t.Fatalf("compte tout juste créé retiré : %d %v", n, err)
	}
	e.p.ACMEDNS.Now = func() time.Time { return time.Now().Add(acmedns.PruneGrace + time.Minute) }
	if n, err := e.p.ACMEDNS.Prune(context.Background()); err != nil || n != 1 || len(ts.store.Accounts()) != 0 {
		t.Fatalf("compte orphelin gardé : %d %v", n, err)
	}
}
