package cli

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"w3panel/internal/certs"
	"w3panel/internal/siteops"
	"w3panel/internal/system"
)

// G-347 : commandes site:domain:* (root seulement) : ajout (vhost appliqué, certificat
// auto-signé refait avec les noms du site), liste, modification, conflit nommé, suppression.
func TestSiteDomainCommands(t *testing.T) {
	h := newHarness(t)
	h.certSite(t)
	h.db.Exec(`UPDATE site SET vhost_template = 'server { server_name example.com; } server { {{server_name}} {{root}} }'`)
	h.db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'static', 'other.test', '', 'other', 0, '', 0, 0)`)
	fake := &system.Fake{}
	exec := func(caller string, args ...string) (int, string) {
		var out, errw bytes.Buffer
		e := &Env{Out: &out, Err: &errw, In: strings.NewReader(""), DB: h.db, Caller: caller, Now: func() time.Time { return h.now }, Registry: Registry(),
			AppName: "W3Panel CLI", Ops: &siteops.Ops{DB: h.db, Run: fake, VhostDir: t.TempDir(), Now: func() time.Time { return h.now }},
			Certs: &certs.Manager{DB: h.db, Run: fake, Now: func() time.Time { return h.now }, KeyBits: 1024, Cipher: testCipher()}}
		return Run(ctx, e, args), out.String() + errw.String()
	}
	if code, out := exec("wpanel", "site:domain:list", "--domainName=www.example.com"); code != 1 || !strings.Contains(out, `Command "site:domain:list" is not defined.`) {
		t.Fatalf("profil wpanel : %d %q", code, out)
	}
	code, out := exec("root", "site:domain:add", "--domainName=www.example.com", "--name=Shop.Example.NET")
	if code != 0 || !strings.Contains(out, "The domain shop.example.net has been added.") || !strings.Contains(out, "Self-signed certificate made again for the domains of the site.") {
		t.Fatalf("ajout : %d %q", code, out)
	}
	var crt string
	h.db.QueryRow(`SELECT c.certificate FROM site s JOIN certificate c ON c.id = s.certificate_id WHERE s.domain_name = 'www.example.com'`).Scan(&crt)
	if got := strings.Join(certs.Domains(crt), ","); got != "example.com,www.example.com,shop.example.net" {
		t.Fatalf("certificat : %s", got)
	}
	if code, out = exec("root", "site:domain:add", "--domainName=www.example.com", "--name=example.org", "--redirect", "--no-certificate"); code != 0 || !strings.Contains(out, "Certificate not updated") {
		t.Fatalf("ajout redirigé : %d %q", code, out)
	}
	code, out = exec("root", "site:domain:list", "--domainName=www.example.com")
	for _, want := range []string{"www.example.com (primary domain)", "example.com (redirected to the primary domain)", "example.org (301 redirect to the primary domain)", "shop.example.net (served)", "2 of 10 associated domain(s)."} {
		if code != 0 || !strings.Contains(out, want) {
			t.Errorf("liste, absent %q :\n%s", want, out)
		}
	}
	if code, out = exec("root", "site:domain:update", "--domainName=www.example.com", "--name=example.org", "--newName=example.io", "--no-redirect", "--no-certificate"); code != 0 || !strings.Contains(out, "The domain example.io has been updated.") {
		t.Fatalf("modification : %d %q", code, out)
	}
	if code, out = exec("root", "site:domain:add", "--domainName=www.example.com", "--name=www.other.test"); code != 1 || !strings.Contains(out, "This domain is already used by the site other.test.") {
		t.Fatalf("conflit : %d %q", code, out)
	}
	if code, out = exec("root", "site:domain:delete", "--domainName=www.example.com", "--name=example.io", "--no-certificate"); code != 0 || !strings.Contains(out, "The domain example.io has been removed.") {
		t.Fatalf("suppression : %d %q", code, out)
	}
	if code, out = exec("root", "site:domain:delete", "--domainName=www.example.com", "--name=example.io"); code != 1 || !strings.Contains(out, siteops.MsgAliasUnknown) {
		t.Fatalf("suppression d'un nom absent : %d %q", code, out)
	}
}

// G-361 : site:domain:primary : refusée tant que le site n'est pas migré, puis domaine associé
// devenu principal (certificat refait), ancien nom accepté pour désigner le site ensuite.
func TestSiteDomainPrimaryCommand(t *testing.T) {
	h := newHarness(t)
	h.certSite(t)
	h.db.Exec(`UPDATE site SET vhost_template = 'server { {{server_name}} {{root}} }'`)
	fake := &system.Fake{}
	exec := func(args ...string) (int, string) {
		var out, errw bytes.Buffer
		e := &Env{Out: &out, Err: &errw, In: strings.NewReader(""), DB: h.db, Caller: "root", Now: func() time.Time { return h.now }, Registry: Registry(),
			AppName: "W3Panel CLI", Ops: &siteops.Ops{DB: h.db, Run: fake, VhostDir: t.TempDir(), Now: func() time.Time { return h.now }},
			Certs: &certs.Manager{DB: h.db, Run: fake, Now: func() time.Time { return h.now }, KeyBits: 1024, Cipher: testCipher()}}
		return Run(ctx, e, args), out.String() + errw.String()
	}
	if code, out := exec("site:domain:add", "--domainName=www.example.com", "--name=shop.example.net", "--no-certificate"); code != 0 {
		t.Fatalf("ajout : %d %q", code, out)
	}
	if code, out := exec("site:domain:primary", "--domainName=www.example.com", "--name=shop.example.net"); code != 1 || !strings.Contains(out, "site:names:migrate") {
		t.Fatalf("site non migré : %d %q", code, out)
	}
	h.db.Exec(`UPDATE site SET names_by_account = 1`)
	code, out := exec("site:domain:primary", "--domainName=www.example.com", "--name=shop.example.net")
	if code != 0 || !strings.Contains(out, "shop.example.net is now the primary domain of the site; www.example.com redirects to it.") || !strings.Contains(out, "Self-signed certificate made again") {
		t.Fatalf("changement : %d %q", code, out)
	}
	if code, out = exec("site:domain:list", "--domainName=www.example.com"); code != 0 || !strings.Contains(out, "shop.example.net (primary domain)") || !strings.Contains(out, "www.example.com (301 redirect to the primary domain)") {
		t.Fatalf("liste par l'ancien nom : %d %q", code, out)
	}
}
