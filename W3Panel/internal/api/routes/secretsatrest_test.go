package routes

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/auth"
	"w3panel/internal/certs"
	"w3panel/internal/cloud"
	"w3panel/internal/secret"
	"w3panel/internal/site"
	"w3panel/internal/sitecreate"
	"w3panel/internal/tlsconf"
)

// acceptingProvider : hébergeur qui accepte tout identifiant.
type acceptingProvider struct{ cloud.Provider }

func (acceptingProvider) Check(context.Context) error { return nil }

// Garde : après un parcours complet (site créé, certificat importé, clé ACME, double
// authentification, jeton d'hébergeur), aucun de ces secrets n'est en clair dans le fichier de la
// base. Un secret ajouté un jour sans chiffrement est à ajouter ici et à app.secretColumns.
func TestNoClearSecretInDatabase(t *testing.T) {
	e := newEnv(t)
	ctx, sv := context.Background(), e.deps.Services
	if _, err := sv.Sites.Create(ctx, &sitecreate.Request{Type: site.TypeStatic, DomainName: "garde.test", SiteUser: "gardes"}); err != nil {
		t.Fatal(err)
	}
	s, err := site.Repo{DB: e.panel}.ByDomain(ctx, "garde.test")
	if err != nil || s == nil {
		t.Fatal(err)
	}
	crt, key, err := tlsconf.SelfSigned([]string{"garde.test"}, time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sv.Certs.Import(ctx, s, certs.Cert{CertPEM: string(crt), KeyPEM: string(key)}, false); err != nil {
		t.Fatal(err)
	}
	sv.Certs.KeyBits = 1024
	if _, err := sv.Certs.AccountKey(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.panel.Exec(`INSERT INTO user (id, created_at, updated_at, user_name, first_name, last_name, email, password, role, mfa, mfa_secret, status) VALUES (90, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'garde', 'a', 'b', 'garde@a.test', 'x', ?, 0, '', 1)`, account.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	totp, _ := auth.NewTOTPSecret()
	code, _ := auth.TOTPCode(totp, auth.TimeSlice(now))
	accounts := &account.Service{DB: e.panel, Cipher: sv.Databases.Cipher, Now: func() time.Time { return now }}
	if ok, err := accounts.EnableMFA(ctx, 90, totp, code); !ok || err != nil {
		t.Fatal(ok, err)
	}
	token := strings.Repeat("Zq81LmP0", 8)
	sp := cloud.SpecFor(cloud.Specs(nil), "hetzner")
	sp.New = func([]string, string) cloud.Provider { return acceptingProvider{} }
	if _, _, err := sv.Cloud.SaveCredential(ctx, sp, []string{token}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(e.panel.Path)
	if err != nil {
		t.Fatal(err)
	}
	for name, clear := range map[string]string{"clé privée": "PRIVATE KEY", "secret TOTP": totp, "jeton d'hébergeur": token} {
		if strings.Contains(string(raw), clear) {
			t.Errorf("%s en clair dans la base", name)
		}
	}
	if n := strings.Count(string(raw), secret.Prefix); n < 5 {
		t.Errorf("%d valeurs chiffrées, 5 attendues : le parcours n'a pas tout écrit", n)
	}
}
