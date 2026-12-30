package sitecreate

import (
	"errors"
	"strings"
	"testing"

	"w3panel/internal/secret"
	"w3panel/internal/site"
	"w3panel/internal/system"
)

// Clé du certificat auto-signé d'un site : chiffrée en base, en clair dans le fichier de nginx,
// à la création comme à la reconstruction. Secret applicatif changé : la reconstruction échoue
// sans écrire la clé ; indisponible : aucun site créé, aucune commande lancée.
func TestSiteCertificateKeySealed(t *testing.T) {
	f := setup(t)
	const file = "/etc/nginx/ssl-certificates/example.key"
	if _, err := f.c.Create(ctx, &Request{Type: site.TypeStatic, DomainName: "example.com", SiteUser: "example"}); err != nil {
		t.Fatal(err)
	}
	w, ok := system.Written(f.fake.Calls, file)
	if !ok || !strings.HasPrefix(string(w.Content), "-----BEGIN PRIVATE KEY-----") {
		t.Fatalf("clé de nginx : %.40q", w.Content)
	}
	var stored string
	f.db.QueryRow(`SELECT private_key FROM certificate`).Scan(&stored)
	plain, err := secret.Open(f.c.Ops.Cipher, stored)
	if !secret.Sealed(stored) || err != nil || strings.TrimSpace(plain) != strings.TrimSpace(string(w.Content)) {
		t.Fatalf("clé en base : %.40q %v", stored, err)
	}

	s, err := site.Repo{DB: f.db}.ByDomain(ctx, "example.com")
	if err != nil || s == nil {
		t.Fatal(err)
	}
	f.fake.Calls = nil
	if err := f.c.RebuildSite(ctx, s, false); err != nil {
		t.Fatal(err)
	}
	if again, _ := system.Written(f.fake.Calls, file); string(again.Content) != string(w.Content) {
		t.Fatalf("clé reconstruite : %.40q", again.Content)
	}

	f.c.Ops.Cipher, _ = secret.New([]byte("autre secret"))
	f.fake.Calls = nil
	if err := f.c.RebuildSite(ctx, s, false); !errors.Is(err, secret.ErrInvalid) {
		t.Fatalf("clé illisible : %v", err)
	}
	if _, ok := system.Written(f.fake.Calls, file); ok {
		t.Fatal("clé illisible écrite")
	}

	f.c.Ops.Cipher = nil
	f.fake.Calls = nil
	if _, err := f.c.Create(ctx, &Request{Type: site.TypeStatic, DomainName: "second.com", SiteUser: "second"}); !errors.Is(err, secret.ErrUnavailable) || len(f.fake.Calls) != 0 {
		t.Fatalf("création sans secret applicatif : %v, %d commandes", err, len(f.fake.Calls))
	}
}
