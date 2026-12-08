package customdomain

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/certs"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

var ctx = context.Background()

type fixture struct {
	s   *Service
	db  *store.DB
	run *system.Fake
	dir string
	now time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	f := &fixture{db: db, run: &system.Fake{}, dir: dir, now: time.Now().UTC().Truncate(time.Second)}
	f.s = &Service{DB: db, Run: f.run, Now: func() time.Time { return f.now }, CertFile: filepath.Join(dir, "custom-domain.crt"), KeyFile: filepath.Join(dir, "custom-domain.key"),
		LegacyVhost: filepath.Join(dir, "custom-domain.conf"), MotdFile: filepath.Join(dir, "motd")}
	return f
}

// written renvoie le contenu de la dernière écriture du fichier name (system.WriteFile).
func written(calls []system.Cmd, name string) (string, system.Cmd, bool) {
	for i := len(calls) - 1; i >= 0; i-- {
		if calls[i].Name == "écriture de "+filepath.Base(name) {
			return string(calls[i].Stdin), calls[i], true
		}
	}
	return "", system.Cmd{}, false
}

func config(t *testing.T, f *fixture, key string) string {
	t.Helper()
	var v string
	f.db.QueryRow(`SELECT value FROM config WHERE "key" = ?`, key).Scan(&v)
	return v
}

// issued : certificat signé par une autorité de test (feuille, clé, chaîne) pour les noms donnés.
func issued(t *testing.T, names []string, notAfter time.Time) certs.Cert {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Autorité d'essai"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().AddDate(5, 0, 0)}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	kder, _ := x509.MarshalPKCS8PrivateKey(key)
	return certs.Cert{
		CertPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		KeyPEM:   string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder})),
		ChainPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})),
	}
}

func TestValidate(t *testing.T) {
	f := newFixture(t)
	f.db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', 'www.example.com', 'x', 'example', 0, 'x', 0, 0)`)
	// AM-20 : le domaine du panneau ne peut être aucun nom servi par un site : le site au domaine
	// nu « apex.net » sert aussi www.apex.net, et le site www.example.com redirige example.com.
	f.db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', 'apex.net', 'x', 'apex', 0, 'x', 0, 0)`)
	for in, want := range map[string]string{"example.com": "This value already exists.", "www.apex.net": "This value already exists.", "apex.net": "This value already exists.", "panel.apex.net": ""} {
		if _, msgs, err := f.s.Validate(ctx, in); err != nil || (want == "") != (len(msgs) == 0) || (want != "" && msgs[0] != want) {
			t.Errorf("%q : %v %v", in, msgs, err)
		}
	}
	for in, want := range map[string]string{"CP.Example.org ": "", "www.example.com": "This value already exists.", "pas un nom": "This value is not valid.", "localhost": "This value is not valid.", "*.example.org": "This value is not valid."} {
		d, msgs, err := f.s.Validate(ctx, in)
		if err != nil || (want == "" && len(msgs) > 0) || (want != "" && (len(msgs) == 0 || msgs[0] != want)) {
			t.Errorf("%q → %q %v %v", in, d, msgs, err)
		}
	}
}

// G-079 : certificat auto-signé généré au nom du domaine, écrit pour le serveur Go ; aucun
// vhost nginx, aucune autorité ; domaine et source enregistrés.
func TestEnableSelfSigned(t *testing.T) {
	f := newFixture(t)
	if err := f.s.EnableSelfSigned(ctx, "cp.example.org"); err != nil {
		t.Fatal(err)
	}
	crt, c, ok := written(f.run.Snapshot(), f.s.CertFile)
	if !ok || c.As != system.AsPanel {
		t.Fatalf("certificat non écrit : %+v", c)
	}
	leaf, err := certs.ParseCertificate(crt)
	if err != nil || leaf.VerifyHostname("cp.example.org") != nil || leaf.Subject.String() != leaf.Issuer.String() || leaf.NotAfter.Before(f.now.AddDate(9, 0, 0)) {
		t.Fatalf("certificat auto-signé : %v %v", leaf, err)
	}
	if key, kc, ok := written(f.run.Snapshot(), f.s.KeyFile); !ok || !strings.Contains(strings.Join(kc.Args, " "), "600") || !certs.KeyMatches(key, leaf) {
		t.Fatal("clé")
	}
	for _, cmd := range f.run.Snapshot() {
		if strings.Contains(cmd.Name, "nginx") || strings.Contains(strings.Join(cmd.Args, " "), "nginx") {
			t.Fatalf("nginx sollicité : %+v", cmd)
		}
	}
	if config(t, f, ConfigKey) != "cp.example.org" || config(t, f, ConfigSourceKey) != SourceSelfSigned {
		t.Fatal("réglages")
	}
	if src, _ := f.s.Source(ctx); src != SourceSelfSigned {
		t.Fatalf("source : %q", src)
	}
}

// Import : certificat d'une autorité, joker admis ; refus d'une clé d'un autre certificat,
// d'un nom non couvert, d'un certificat expiré (rien écrit).
func TestImport(t *testing.T) {
	f := newFixture(t)
	good := issued(t, []string{"*.example.org"}, f.now.AddDate(0, 6, 0))
	other := issued(t, []string{"cp.example.org"}, f.now.AddDate(0, 6, 0))
	cases := []struct {
		name  string
		c     certs.Cert
		field string
		msg   string
	}{
		{"clé d'un autre certificat", certs.Cert{CertPEM: good.CertPEM, KeyPEM: other.KeyPEM}, certs.FieldPrivateKey, certs.MsgKeyMismatch},
		{"nom non couvert", issued(t, []string{"autre.example.net"}, f.now.AddDate(0, 6, 0)), certs.FieldCertificate, ErrNameNotCovered.Error()},
		{"expiré", issued(t, []string{"cp.example.org"}, f.now.Add(-time.Hour)), certs.FieldCertificate, ErrExpired.Error()},
		{"clé absente", certs.Cert{CertPEM: good.CertPEM}, certs.FieldPrivateKey, certs.MsgNotBlank},
	}
	for _, tc := range cases {
		v, err := f.s.Import(ctx, "cp.example.org", tc.c)
		if err != nil || len(v[tc.field]) == 0 || v[tc.field][0] != tc.msg {
			t.Errorf("%s : %v %v", tc.name, v, err)
		}
	}
	if len(f.run.Snapshot()) != 0 || config(t, f, ConfigKey) != "" {
		t.Fatal("écriture malgré un refus")
	}
	v, err := f.s.Import(ctx, "cp.example.org", good)
	if err != nil || len(v) > 0 {
		t.Fatalf("import : %v %v", v, err)
	}
	crt, _, _ := written(f.run.Snapshot(), f.s.CertFile)
	if !strings.HasPrefix(crt, strings.TrimSpace(good.CertPEM)) || !strings.Contains(crt, strings.TrimSpace(good.ChainPEM)) {
		t.Fatal("certificat suivi de sa chaîne attendu")
	}
	if config(t, f, ConfigSourceKey) != SourceImported {
		t.Fatal("source")
	}
}

// Le vhost nginx du port 80 des versions précédentes est retiré (puis nginx rechargé) ;
// un rechargement refusé (nginx arrêté) n'empêche rien.
func TestLegacyVhostRemoved(t *testing.T) {
	f := newFixture(t)
	os.WriteFile(f.s.LegacyVhost, []byte("server { listen 80; }"), 0o644)
	f.run.Responses = map[string]system.FakeResponse{"systemctl reload nginx": {Err: os.ErrClosed}}
	if err := f.s.EnableSelfSigned(ctx, "cp.example.org"); err != nil {
		t.Fatalf("activation bloquée par nginx : %v", err)
	}
	removed := false
	for _, c := range f.run.Snapshot() {
		op, paths, ok := system.RootFile(c)
		removed = removed || (ok && op == "remove" && paths[0] == f.s.LegacyVhost)
	}
	if !removed {
		t.Fatal("ancien vhost non retiré")
	}
}

func TestDisable(t *testing.T) {
	f := newFixture(t)
	if err := f.s.EnableSelfSigned(ctx, "cp.example.org"); err != nil {
		t.Fatal(err)
	}
	if err := f.s.Disable(ctx); err != nil {
		t.Fatal(err)
	}
	var rm []string
	for _, c := range f.run.Snapshot() {
		if op, paths, ok := system.RootFile(c); c.Program == system.ProgRm || (ok && op == "remove") {
			rm = append(rm, strings.Join(append(c.Args, paths...), " "))
		}
	}
	if joined := strings.Join(rm, "|"); !strings.Contains(joined, f.s.KeyFile) || !strings.Contains(joined, f.s.CertFile) || !strings.Contains(joined, f.s.MotdFile) {
		t.Fatalf("fichiers retirés : %v", rm)
	}
	if config(t, f, ConfigKey) != "" || config(t, f, ConfigSourceKey) != "" {
		t.Fatal("réglages gardés")
	}
}

// Status et notifications d'expiration d'un certificat importé (30 jours, 7 jours, expiré),
// rien pour un auto-signé ; un domaine enregistré sans source (version antérieure) compte
// comme importé.
func TestStatusAndCheckExpiry(t *testing.T) {
	f := newFixture(t)
	c := issued(t, []string{"cp.example.org"}, f.now.AddDate(0, 0, 60))
	os.WriteFile(f.s.CertFile, []byte(c.CertPEM), 0o644)
	f.db.Exec(`INSERT INTO config ("key", value) VALUES ('custom_domain', 'cp.example.org')`)
	st, err := f.s.Status(ctx)
	if err != nil || st.Source != SourceImported || st.Domain != "cp.example.org" || strings.Join(st.Names, ",") != "cp.example.org" || st.ExpiresAt.IsZero() {
		t.Fatalf("état : %+v %v", st, err)
	}
	count := func(sev int) int {
		var n int
		f.db.QueryRow(`SELECT COUNT(*) FROM notification WHERE severity = ?`, sev).Scan(&n)
		return n
	}
	if days, err := f.s.CheckExpiry(ctx); err != nil || days != -1 || count(2)+count(3) != 0 {
		t.Fatalf("à 60 jours : %d %v", days, err)
	}
	f.now = f.now.AddDate(0, 0, 35)
	if days, _ := f.s.CheckExpiry(ctx); days != 25 || count(2) != 1 {
		t.Fatalf("à 25 jours : %d, %d avertissement(s)", days, count(2))
	}
	f.now = f.now.AddDate(0, 0, 20)
	if days, _ := f.s.CheckExpiry(ctx); days != 5 || count(3) != 1 {
		t.Fatalf("à 5 jours : %d", days)
	}
	f.now = f.now.AddDate(0, 0, 10)
	if days, _ := f.s.CheckExpiry(ctx); days > 0 || count(3) != 2 {
		t.Fatalf("expiré : %d, %d critique(s)", days, count(3))
	}
	f.db.Exec(`INSERT INTO config ("key", value) VALUES ('custom_domain_certificate', 'self-signed')`)
	f.db.Exec(`UPDATE notification SET is_read = 1`)
	if days, _ := f.s.CheckExpiry(ctx); days != -1 || count(3) != 2 {
		t.Fatal("auto-signé notifié")
	}
}

func TestHTTPSRequired(t *testing.T) {
	f := newFixture(t)
	f.s.CertFile = ""
	if err := f.s.EnableSelfSigned(ctx, "cp.example.org"); err != ErrHTTPSRequired {
		t.Fatalf("%v", err)
	}
	if _, err := f.s.Import(ctx, "cp.example.org", certs.Cert{}); err != ErrHTTPSRequired {
		t.Fatalf("%v", err)
	}
}
