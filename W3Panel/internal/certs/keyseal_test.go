package certs

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"strings"
	"testing"

	"w3panel/internal/secret"
	"w3panel/internal/site"
	"w3panel/internal/system"
)

const nginxKey = "/etc/nginx/ssl-certificates/www.example.com.key"

func (f *fixture) storedKey(t *testing.T, uid string) string {
	t.Helper()
	var v string
	if err := f.db.QueryRow(`SELECT private_key FROM certificate WHERE uid = ?`, uid).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// noSealedFile : nginx refuserait toute sa configuration pour une clé chiffrée.
func (f *fixture) noSealedFile(t *testing.T) {
	t.Helper()
	for _, c := range f.run.Snapshot() {
		if strings.Contains(string(c.Stdin), secret.Prefix) {
			t.Fatalf("texte chiffré écrit : %s", c.Name)
		}
	}
}

// signingIssuer : autorité qui accepte tout domaine.
type signingIssuer struct {
	f *fixture
	t *testing.T
}

func (signingIssuer) Order(context.Context, []string) (*Order, error)    { return &Order{}, nil }
func (signingIssuer) Validate(context.Context, *Order) map[string]string { return nil }
func (i signingIssuer) Finalize(_ context.Context, _ *Order, csr []byte) ([][]byte, error) {
	r, err := x509.ParseCertificateRequest(csr)
	if err != nil {
		return nil, err
	}
	return [][]byte{i.f.ca.leaf(i.t, r.PublicKey, r.DNSNames, i.f.now.AddDate(0, 0, 90)).Raw}, nil
}

// Clé d'un certificat en base : chiffrée ; en clair dans le fichier de nginx, à l'installation
// comme à la réinstallation. Une clé en clair d'avant (celle de la fixture) reste utilisable.
func TestCertificateKeySealed(t *testing.T) {
	f := setup(t)
	defUID := f.activeUID(t, "www.example.com")
	key, crt := f.ca.pair(t, []string{"www.example.com"}, f.now.AddDate(0, 6, 0))
	uid, err := f.m.Import(ctx, f.site, Cert{KeyPEM: key, CertPEM: crt}, false)
	if err != nil {
		t.Fatal(err)
	}
	stored := f.storedKey(t, uid)
	if plain, err := secret.Open(f.m.Cipher, stored); !secret.Sealed(stored) || err != nil || plain != key {
		t.Fatalf("clé en base : %.40q %v", stored, err)
	}
	for _, step := range []struct{ uid, key string }{{defUID, f.storedKey(t, defUID)}, {uid, key}} {
		if err := f.m.Reinstall(ctx, f.reload(t, "www.example.com"), step.uid); err != nil {
			t.Fatal(err)
		}
		if got, _, _ := written(f.run.Snapshot(), nginxKey); got != step.key+"\n" {
			t.Fatalf("clé réinstallée : %.40q", got)
		}
	}
	f.noSealedFile(t)
}

// Secret applicatif changé : la clé en place est illisible. Le renouvellement se fait quand
// même, sur tous les sites ; seule la réinstallation de l'ancien certificat est refusée, sans
// toucher à nginx ; un refus de nginx n'écrit jamais l'ancienne clé, chiffrée ou vide.
func TestUnreadableCertificateKey(t *testing.T) {
	f := setup(t)
	other := f.addSite(t, "other.org", "other", "other.org")
	for _, s := range []*site.Site{f.site, other} {
		key, crt := f.ca.pair(t, []string{s.DomainName}, f.now.AddDate(0, 0, 5))
		if _, err := f.m.add(ctx, s, site.CertLetsEncrypt, Cert{KeyPEM: key, CertPEM: crt}, false); err != nil {
			t.Fatal(err)
		}
	}
	uid := f.activeUID(t, "www.example.com")
	old := f.storedKey(t, uid)
	good := f.m.Cipher
	f.m.Cipher, _ = secret.New([]byte("autre secret"))

	f.run.Responses = map[string]system.FakeResponse{"nginx -t": {Err: errors.New("nginx: [emerg] x")}}
	f.run.Calls = nil
	key, crt := f.ca.pair(t, []string{"www.example.com"}, f.now.AddDate(0, 6, 0))
	if _, err := f.m.Import(ctx, f.reload(t, "www.example.com"), Cert{KeyPEM: key, CertPEM: crt}, false); err == nil {
		t.Fatal("refus de nginx ignoré")
	}
	if got, _, _ := written(f.run.Snapshot(), nginxKey); got != key+"\n" {
		t.Fatalf("clé écrite au retour arrière : %.40q", got)
	}
	f.run.Responses = nil

	f.m.NewIssuer = func(bool, crypto.Signer) Issuer { return signingIssuer{f, t} }
	res, err := f.m.RenewAll(ctx)
	if err != nil || len(res) != 2 || res[0].Err != nil || res[1].Err != nil {
		t.Fatalf("renouvellement : %+v %v", res, err)
	}
	if now := f.storedKey(t, uid); now == old {
		t.Fatal("clé non remplacée")
	} else if _, err := secret.Open(f.m.Cipher, now); err != nil || !secret.Sealed(now) {
		t.Fatalf("nouvelle clé : %v", err)
	}
	f.noSealedFile(t)

	// Certificat de l'historique resté sous l'ancien secret.
	if _, err := f.db.Exec(`UPDATE certificate SET private_key = ? WHERE uid = ?`, old, "default-example"); err != nil {
		t.Fatal(err)
	}
	f.run.Calls = nil
	if err := f.m.Reinstall(ctx, f.reload(t, "www.example.com"), "default-example"); !errors.Is(err, secret.ErrInvalid) || len(f.run.Calls) != 0 {
		t.Fatalf("réinstallation : %v, %d commandes", err, len(f.run.Calls))
	}
	if f.m.Cipher = good; f.activeUID(t, "www.example.com") != uid {
		t.Fatal("certificat actif changé")
	}
}

// Secret applicatif indisponible (API ou CLI sans accès au fichier) : rien n'est installé ni
// commandé, la clé ne pourrait pas être enregistrée.
func TestCertificateRefusedWithoutCipher(t *testing.T) {
	f := setup(t)
	staging, prod := acmeSetup(t, f, nil)
	f.db.Exec(`INSERT INTO config ("key", value) VALUES (?, ?)`, ConfigAccountKey, keyPEM(t, newKey(t)))
	f.m.Cipher = nil
	key, crt := f.ca.pair(t, []string{"www.example.com"}, f.now.AddDate(0, 6, 0))
	if _, err := f.m.Import(ctx, f.site, Cert{KeyPEM: key, CertPEM: crt}, false); !errors.Is(err, secret.ErrUnavailable) {
		t.Fatalf("import : %v", err)
	}
	if _, err := f.m.IssueLetsEncrypt(ctx, f.site, []string{"www.example.com"}); !errors.Is(err, secret.ErrUnavailable) {
		t.Fatalf("émission : %v", err)
	}
	if len(f.run.Calls) != 0 || staging.accts+prod.accts != 0 || f.count(t, `SELECT COUNT(*) FROM certificate`) != 1 {
		t.Fatalf("%d commandes, %d comptes ACME", len(f.run.Calls), staging.accts+prod.accts)
	}
}
