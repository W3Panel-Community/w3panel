package cli

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/backup"
	"w3panel/internal/certs"
	"w3panel/internal/customdomain"
	"w3panel/internal/databases"
	"w3panel/internal/sitesecurity"
	"w3panel/internal/system"
	"w3panel/internal/taskstate"
	"w3panel/internal/tlsconf"
)

type cliIssuer struct{ fail map[string]string }

func (i cliIssuer) Order(_ context.Context, domains []string) (*certs.Order, error) {
	o := &certs.Order{}
	for _, d := range domains {
		o.Challenges = append(o.Challenges, certs.Challenge{Domain: d, Token: "t" + strings.ReplaceAll(d, ".", ""), KeyAuth: "k"})
	}
	return o, nil
}
func (i cliIssuer) Validate(context.Context, *certs.Order) map[string]string { return i.fail }
func (i cliIssuer) Finalize(_ context.Context, _ *certs.Order, csrDER []byte) ([][]byte, error) {
	csr, _ := x509.ParseCertificateRequest(csrDER)
	_, caPEM, _ := tlsconf.SelfSigned([]string{"ca.test"}, time.Hour, time.Now())
	ca, _ := certs.ParsePrivateKey(string(caPEM))
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: csr.DNSNames, NotBefore: time.Now(), NotAfter: time.Now().AddDate(0, 0, 90)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, csr.PublicKey, ca)
	return [][]byte{der}, err
}

func (h *harness) runCerts(t *testing.T, m *certs.Manager, caller string, args ...string) (int, string) {
	t.Helper()
	var out, errw bytes.Buffer
	e := &Env{Out: &out, Err: &errw, In: strings.NewReader(""), DB: h.db, Caller: caller, Now: func() time.Time { return h.now },
		Registry: Registry(), AppName: "W3Panel CLI", Certs: m}
	return Run(ctx, e, args), out.String() + errw.String()
}

func (h *harness) certSite(t *testing.T) {
	t.Helper()
	res, _ := h.db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'static', 'www.example.com', 'www.example.com', 'example', 0, 'x', 0, 0)`)
	id, _ := res.LastInsertId()
	crt, key, _ := tlsconf.SelfSigned([]string{"www.example.com"}, 24*time.Hour, time.Now())
	r, _ := h.db.Exec(`INSERT INTO certificate (site_id, uid, created_at, updated_at, expires_at, default_certificate, type, private_key, certificate)
		VALUES (?, 'self', '2024-01-01 00:00:00', '2024-01-01 00:00:00', '2030-01-01 00:00:00', 1, '1', ?, ?)`, id, string(key), string(crt))
	cid, _ := r.LastInsertId()
	h.db.Exec(`UPDATE site SET certificate_id = ? WHERE id = ?`, cid, id)
	// Ancien certificat importé : retiré de l'historique par site:install:certificate.
	h.db.Exec(`INSERT INTO certificate (site_id, uid, created_at, updated_at, expires_at, default_certificate, type, private_key, certificate)
		VALUES (?, 'old', '2024-01-01 00:00:00', '2024-01-01 00:00:00', '2030-01-01 00:00:00', 0, '3', ?, ?)`, id, string(key), string(crt))
}

func TestSiteInstallCertificate(t *testing.T) {
	h := newHarness(t)
	h.certSite(t)
	fake := &system.Fake{}
	m := &certs.Manager{DB: h.db, Run: fake, Now: func() time.Time { return h.now }, Cipher: testCipher()}
	dir := t.TempDir()
	crt, key, _ := tlsconf.SelfSigned([]string{"www.example.com"}, 24*time.Hour, time.Now())
	_, other, _ := tlsconf.SelfSigned([]string{"x.com"}, 24*time.Hour, time.Now())
	write := func(n string, b []byte) string {
		p := filepath.Join(dir, n)
		os.WriteFile(p, b, 0o600)
		return p
	}
	k, c, o := write("key.pem", key), write("crt.pem", crt), write("other.pem", other)

	cases := []struct {
		args []string
		code int
		out  string
	}{
		{[]string{"--domainName=nope.com", "--privateKey=" + k, "--certificate=" + c}, 1, "Site \"nope.com\" does not exist.\n"},
		{[]string{"--domainName=www.example.com", "--privateKey=" + dir + "/absent", "--certificate=" + c}, 1, "File \"" + dir + "/absent\" does not exist.\n"},
		{[]string{"--domainName=www.example.com", "--privateKey=" + o, "--certificate=" + c}, 1, "privateKey: Does not match certificate.\n"},
		{[]string{"--domainName=www.example.com", "--privateKey=" + k}, 1, "The \"--certificate\" option requires a value.\n"},
	}
	for _, tc := range cases {
		code, out := h.runCerts(t, m, "root", append([]string{"site:install:certificate"}, tc.args...)...)
		if code != tc.code || out != tc.out {
			t.Errorf("%v : %d %q", tc.args, code, out)
		}
	}
	if len(fake.Calls) != 0 {
		t.Fatal("commandes lancées malgré les erreurs")
	}
	code, out := h.runCerts(t, m, "root", "site:install:certificate", "--domainName=www.example.com", "--privateKey="+k, "--certificate="+c)
	if code != 0 || out != "Certificate has been installed.\n" {
		t.Fatalf("%d %q", code, out)
	}
	var n int
	h.db.QueryRow(`SELECT COUNT(*) FROM certificate WHERE uid = 'old'`).Scan(&n)
	var typ string
	h.db.QueryRow(`SELECT c.type FROM site s JOIN certificate c ON c.id = s.certificate_id`).Scan(&typ)
	if n != 0 || typ != "3" {
		t.Fatalf("historique : %d %s", n, typ)
	}
	if code, _ := h.runCerts(t, m, "wpanel", "site:install:certificate"); code != 1 {
		t.Fatal("profil wpanel autorisé")
	}
}

func TestLetsEncryptCommands(t *testing.T) {
	h := newHarness(t)
	h.certSite(t)
	fake := &system.Fake{}
	fail := map[string]string{}
	var asked []string
	m := &certs.Manager{DB: h.db, Run: fake, Now: func() time.Time { return h.now }, KeyBits: 1024, Cipher: testCipher(),
		NewIssuer: func(staging bool, _ crypto.Signer) certs.Issuer {
			if staging {
				return nil
			}
			return recordIssuer{cliIssuer{fail}, &asked}
		}}
	if code, out := h.runCerts(t, m, "root", "lets-encrypt:install:certificate", "--domainName=nope.com"); code != 1 || out != "DomainName \"nope.com\" does not exist.\n" {
		t.Fatalf("%d %q", code, out)
	}
	fail["shop.example.org"] = "Domain could not be validated, error message: timeout"
	fail["example.com"] = "Domain could not be validated, error message: 404"
	code, out := h.runCerts(t, m, "root", "lets-encrypt:install:certificate", "--domainName=www.example.com", "--subjectAlternativeName= shop.example.org,www.example.com,")
	if code != 1 || out != "example.com: Domain could not be validated, error message: 404, shop.example.org: Domain could not be validated, error message: timeout\n" {
		t.Fatalf("%d %q", code, out)
	}
	if strings.Join(asked, ",") != "example.com,www.example.com,shop.example.org" {
		t.Fatalf("domaines : %v", asked)
	}
	clear(fail)
	if code, out := h.runCerts(t, m, "root", "lets-encrypt:install:certificate", "--domainName=www.example.com"); code != 0 || out != "Certificate installation was successful.\n" {
		t.Fatalf("%d %q", code, out)
	}
	// Renouvellement : rien à faire (90 jours), puis certificat proche de l'expiration.
	if code, out := h.runCerts(t, m, "wpanel", "lets-encrypt:renew:certificates"); code != 0 || out != "" {
		t.Fatalf("%d %q", code, out)
	}
	h.now = time.Now().AddDate(0, 0, 85)
	if code, out := h.runCerts(t, m, "wpanel", "lets-encrypt:renew:certificates"); code != 0 || out != "Certificate renewing for the domain \"www.example.com\" was successful.\n" {
		t.Fatalf("%d %q", code, out)
	}
	if code, _ := h.runCerts(t, m, "root", "lets-encrypt:renew:certificates"); code != 1 {
		t.Fatal("renouvellement accessible au profil root")
	}
}

type recordIssuer struct {
	cliIssuer
	asked *[]string
}

func (r recordIssuer) Order(ctx context.Context, domains []string) (*certs.Order, error) {
	*r.asked = domains
	return r.cliIssuer.Order(ctx, domains)
}

func TestCloudflareUpdateCommand(t *testing.T) {
	h := newHarness(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "173.245.48.0/20\n") }))
	defer srv.Close()
	fake := &system.Fake{}
	dir := t.TempDir()
	var slept time.Duration
	run := func(caller string, args ...string) (int, string) {
		var out, errw bytes.Buffer
		e := &Env{Out: &out, Err: &errw, In: strings.NewReader(""), DB: h.db, Caller: caller, Now: func() time.Time { return h.now },
			Registry: Registry(), AppName: "W3Panel CLI", Sleep: func(d time.Duration) { slept = d },
			Cloudflare: &sitesecurity.Cloudflare{Run: fake, URLs: []string{srv.URL}, File: filepath.Join(dir, "ips")}}
		return Run(ctx, e, args), out.String() + errw.String()
	}
	if code, out := run("wpanel", "cloudflare:update:ips", "--delay=true"); code != 0 || out != "Cloudflare IPs have been updated.\n" || slept < 15*time.Second || slept > 180*time.Second {
		t.Fatalf("%d %q %v", code, out, slept)
	}
	slept = 0
	if code, _ := run("root", "cloudflare:update:ips"); code != 0 || slept != 0 {
		t.Fatal("root ou attente sans --delay")
	}
	if code, _ := run("web1", "cloudflare:update:ips"); code != 1 {
		t.Fatal("utilisateur de site autorisé")
	}
}

// G-079 : plus de commande de renouvellement du domaine personnalisé du panneau ; la tâche
// quotidienne lets-encrypt:renew:certificates notifie l'expiration proche d'un certificat
// importé pour ce domaine (rien pour un certificat auto-signé).
func TestRenewNotifiesCustomDomainExpiry(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	cd := &customdomain.Service{DB: h.db, Run: &system.Fake{}, Now: func() time.Time { return h.now }, CertFile: filepath.Join(dir, "x.crt"), KeyFile: filepath.Join(dir, "x.key")}
	run := func(args ...string) (int, string) {
		var out, errw bytes.Buffer
		e := &Env{Out: &out, Err: &errw, In: strings.NewReader(""), DB: h.db, Caller: "wpanel", Now: func() time.Time { return h.now },
			Registry: Registry(), AppName: "W3Panel CLI", CustomDomain: cd, Certs: &certs.Manager{DB: h.db, Run: &system.Fake{}, Now: func() time.Time { return h.now }}}
		return Run(ctx, e, args), out.String() + errw.String()
	}
	if code, out := run("lets-encrypt:renew:custom-domain:certificate"); code != 1 || !strings.Contains(out, "is not defined") {
		t.Fatalf("ancienne commande : %d %q", code, out)
	}
	crt, _, _ := tlsconf.SelfSigned([]string{"cp.example.org"}, 20*24*time.Hour, h.now)
	os.WriteFile(cd.CertFile, crt, 0o644)
	h.db.Exec(`INSERT INTO config ("key", value) VALUES ('custom_domain', 'cp.example.org'), ('custom_domain_certificate', 'imported')`)
	code, out := run("lets-encrypt:renew:certificates")
	var n int
	h.db.QueryRow(`SELECT COUNT(*) FROM notification WHERE severity = 2 AND subject LIKE '%W3Panel custom domain cp.example.org%'`).Scan(&n)
	if code != 0 || !strings.Contains(out, "expires in 20 days") || n != 1 {
		t.Fatalf("certificat importé à 20 jours : %d %q, %d notification(s)", code, out, n)
	}
	h.db.Exec(`UPDATE config SET value = 'self-signed' WHERE "key" = 'custom_domain_certificate'`)
	h.db.Exec(`UPDATE notification SET is_read = 1`)
	if code, out := run("lets-encrypt:renew:certificates"); code != 0 || strings.Contains(out, "custom domain") {
		t.Fatalf("auto-signé : %d %q", code, out)
	}
}

func TestDBBackupCommand(t *testing.T) {
	h := newHarness(t)
	run := func(caller string, b *backup.Databases, args ...string) (int, string) {
		var out, errw bytes.Buffer
		e := &Env{Out: &out, Err: &errw, In: strings.NewReader(""), DB: h.db, Caller: caller, Now: func() time.Time { return h.now },
			Registry: Registry(), AppName: "W3Panel CLI", Backup: b}
		return Run(ctx, e, append([]string{"db:backup"}, args...)), out.String() + errw.String()
	}
	if code, _ := run("wpanel", nil); code != 1 {
		t.Fatal("service absent : succès annoncé")
	}
	b := &backup.Databases{DB: h.db, Databases: &databases.Service{DB: h.db}, Run: &system.Fake{}}
	if code, out := run("wpanel", b, "--retentionPeriod=abc"); code != 1 || !strings.Contains(out, `The "--retentionPeriod" option must be a number of days, "abc" given.`) {
		t.Fatalf("%d %q", code, out)
	}
	if code, out := run("wpanel", b, "--ignoreDatabases=db1,db2", "--retentionPeriod=7"); code != 0 || out != "" {
		t.Fatalf("%d %q", code, out)
	}
	// Réussite enregistrée pour l'alerte de fraîcheur (G-267).
	if _, ok, _ := taskstate.Last(ctx, h.db, taskstate.DatabaseDumps); !ok {
		t.Fatal("réussite des dumps non enregistrée")
	}
	if code, _ := run("root", b); code != 1 {
		t.Fatal("commande accessible au profil root")
	}
}

// G-267 (LP-AUDIT-149) : dumps locaux en échec (liste des bases illisible) : notification
// critique, code 1, pas de réussite enregistrée.
func TestDBBackupFailureNotifies(t *testing.T) {
	h := newHarness(t)
	broken := newHarness(t).db
	broken.Close()
	b := &backup.Databases{DB: broken, Databases: &databases.Service{DB: broken}, Run: &system.Fake{}}
	var out, errw bytes.Buffer
	e := &Env{Out: &out, Err: &errw, In: strings.NewReader(""), DB: h.db, Caller: "wpanel", Now: func() time.Time { return h.now }, Registry: Registry(), AppName: "W3Panel CLI", Backup: b}
	if code := Run(ctx, e, []string{"db:backup"}); code != 1 {
		t.Fatalf("échec non rendu : %d %q %q", code, out.String(), errw.String())
	}
	var subject string
	var severity int
	h.db.QueryRow(`SELECT subject, severity FROM notification`).Scan(&subject, &severity)
	if subject != DBBackupFailedSubject || severity != 3 {
		t.Fatalf("notification : %q %d", subject, severity)
	}
	if _, ok, _ := taskstate.Last(ctx, h.db, taskstate.DatabaseDumps); ok {
		t.Fatal("réussite enregistrée malgré l'échec")
	}
}

// G-077 : DNS-01 retiré, --validationMethod n'existe plus (aucune commande lancée).
func TestLetsEncryptInstallHasNoValidationMethod(t *testing.T) {
	h := newHarness(t)
	h.certSite(t)
	var asked []string
	m := &certs.Manager{DB: h.db, Run: &system.Fake{}, Now: func() time.Time { return h.now }, KeyBits: 1024, Cipher: testCipher(),
		NewIssuer: func(bool, crypto.Signer) certs.Issuer { return recordIssuer{cliIssuer{map[string]string{}}, &asked} }}
	if code, _ := h.runCerts(t, m, "root", "lets-encrypt:install:certificate", "--domainName=www.example.com", "--validationMethod=dns-01"); code != 1 || len(asked) != 0 {
		t.Fatalf("option --validationMethod acceptée : code %d, domaines %v", code, asked)
	}
}

// G-088 : lets-encrypt:install:custom-domain:certificate : profil root seulement ; nom refusé
// (pas de suffixe public) ; domaine qui ne résout pas : code 1 et message ; réussite : code 0,
// adresse https://<domaine>:<port>, source letsencrypt enregistrée ; renouvellement par la tâche
// quotidienne.
func TestInstallCustomDomainCertificate(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	run := &system.Fake{}
	cd := &customdomain.Service{DB: h.db, Run: run, Now: func() time.Time { return h.now }, CertFile: filepath.Join(dir, "cd.crt"), KeyFile: filepath.Join(dir, "cd.key"),
		LegacyVhost: filepath.Join(dir, "old.conf"), MotdFile: filepath.Join(dir, "motd"), Vhost: filepath.Join(dir, "vhost.conf"), ChallengeRoot: filepath.Join(dir, "acme"),
		PanelPort: 8443, ServedWait: time.Millisecond,
		Certs:      &certs.Manager{DB: h.db, Run: run, Now: time.Now, KeyBits: 2048, Cipher: testCipher(), NewIssuer: func(bool, crypto.Signer) certs.Issuer { return cliIssuer{} }},
		LookupHost: func(context.Context, string) ([]string, error) { return nil, errors.New("no such host") },
		HTTPGet: func(_ context.Context, u string) (int, string, error) {
			return 200, u[strings.LastIndex(u, "/")+1:], nil
		},
		LocalGet: func(_ context.Context, _, p string) (int, string, error) {
			return 200, p[strings.LastIndex(p, "/")+1:], nil
		},
		ServedLeaf: func(context.Context, string, string) ([]byte, error) {
			calls := run.Snapshot()
			for i := len(calls) - 1; i >= 0; i-- {
				if calls[i].Name == "écriture de cd.crt" {
					leaf, err := certs.ParseCertificate(string(calls[i].Stdin))
					if err != nil {
						return nil, err
					}
					return leaf.Raw, nil
				}
			}
			return nil, errors.New("aucun certificat")
		}}
	cmd := func(caller string, args ...string) (int, string) {
		var out, errw bytes.Buffer
		e := &Env{Out: &out, Err: &errw, In: strings.NewReader(""), DB: h.db, Caller: caller, Now: func() time.Time { return h.now },
			Registry: Registry(), AppName: "W3Panel CLI", CustomDomain: cd, Certs: cd.Certs}
		return Run(ctx, e, args), out.String() + errw.String()
	}
	if code, _ := cmd("wpanel", "lets-encrypt:install:custom-domain:certificate", "--domainName=panel.example.com"); code == 0 {
		t.Fatal("commande permise hors du profil root")
	}
	if code, out := cmd("root", "lets-encrypt:install:custom-domain:certificate", "--domainName=localhost"); code != 1 || !strings.Contains(out, "This value is not valid.") {
		t.Fatalf("nom refusé : %d %q", code, out)
	}
	if code, out := cmd("root", "lets-encrypt:install:custom-domain:certificate", "--domainName=panel.example.com"); code != 1 || !strings.Contains(out, customdomain.ErrDNS.Error()) {
		t.Fatalf("domaine sans DNS : %d %q", code, out)
	}
	cd.LookupHost = func(context.Context, string) ([]string, error) { return []string{"203.0.113.5"}, nil }
	if code, out := cmd("root", "lets-encrypt:install:custom-domain:certificate", "--domainName=panel.example.com"); code != 0 || !strings.Contains(out, "https://panel.example.com:8443") {
		t.Fatalf("réussite : %d %q", code, out)
	}
	if src, _ := cd.Source(ctx); src != customdomain.SourceLetsEncrypt {
		t.Fatalf("source : %q", src)
	}
	// Tâche quotidienne : certificat à 90 jours (émis par l'autorité de test, écrit sur le disque
	// comme le ferait le vrai système), rien à faire.
	for _, c := range run.Snapshot() {
		if c.Name == "écriture de cd.crt" {
			os.WriteFile(cd.CertFile, c.Stdin, 0o644)
		}
	}
	run.Calls = nil
	if code, out := cmd("wpanel", "lets-encrypt:renew:certificates"); code != 0 || strings.Contains(out, "custom domain was successful") {
		t.Fatalf("renouvellement trop tôt : %d %q", code, out)
	}
}

// G-284 (LP-AUDIT-174) : --delay (cron) attend de 0 à 60 min avant le renouvellement ; sans
// l'option, aucune attente.
func TestRenewRandomDelay(t *testing.T) {
	h := newHarness(t)
	m := &certs.Manager{DB: h.db}
	var calls []time.Duration
	run := func(args ...string) int {
		var out bytes.Buffer
		e := &Env{Out: &out, Err: &out, In: strings.NewReader(""), DB: h.db, Caller: "wpanel", Now: func() time.Time { return h.now },
			Registry: Registry(), AppName: "W3Panel CLI", Certs: m, Sleep: func(d time.Duration) { calls = append(calls, d) }}
		return Run(ctx, e, args)
	}
	if code := run("lets-encrypt:renew:certificates", "--delay=true"); code != 0 || len(calls) != 1 || calls[0] < 0 || calls[0] > time.Hour {
		t.Fatalf("%d %v", code, calls)
	}
	calls = nil
	if code := run("lets-encrypt:renew:certificates"); code != 0 || len(calls) != 0 {
		t.Fatalf("attente sans --delay : %d %v", code, calls)
	}
	if b, _ := os.ReadFile("../../packaging/cron/w3panel"); !strings.Contains(string(b), "wpanelctl lets-encrypt:renew:certificates --delay=true ") {
		t.Fatal("cron sans --delay")
	}
}
