package certs

import (
	"errors"
	"strings"
	"testing"

	"w3panel/internal/site"
)

// addAlias : domaine associé du site de la fixture.
func (f *fixture) addAlias(t *testing.T, name string, redirect bool) {
	t.Helper()
	if _, err := f.db.Exec(`INSERT INTO w3panel_site_domain (site_id, name, redirect, created_at) VALUES (?, ?, ?, '2026-12-02 00:00:00')`, f.site.ID, name, redirect); err != nil {
		t.Fatal(err)
	}
}

// activeNames : noms du certificat actif du site de la fixture.
func (f *fixture) activeNames(t *testing.T) string {
	t.Helper()
	var pemText string
	if err := f.db.QueryRow(`SELECT c.certificate FROM site s JOIN certificate c ON c.id = s.certificate_id WHERE s.id = ?`, f.site.ID).Scan(&pemText); err != nil {
		t.Fatal(err)
	}
	return strings.Join(Domains(pemText), ",")
}

// G-346 : noms d'un site pour un certificat (principal, forme redirigée, alias servis et
// redirigés ; sans les jokers pour HTTP-01), et couverture d'un nom par un certificat.
func TestSiteDomainsAndCovers(t *testing.T) {
	f := setup(t)
	f.addAlias(t, "shop.example.net", false)
	f.addAlias(t, "*.example.org", false)
	f.addAlias(t, "example.io", true)
	all, err := SiteDomains(ctx, f.db, f.site, false)
	if err != nil || strings.Join(all, ",") != "example.com,www.example.com,*.example.org,example.io,shop.example.net" {
		t.Fatalf("noms : %v, %v", all, err)
	}
	http, _ := SiteDomains(ctx, f.db, f.site, true)
	if strings.Join(http, ",") != "example.com,www.example.com,example.io,shop.example.net" {
		t.Fatalf("noms HTTP-01 : %v", http)
	}
	sans := []string{"example.com", "*.example.org"}
	for name, want := range map[string]bool{
		"example.com": true, "a.example.org": true, "a.b.example.org": false, "example.org": false,
		"*.example.org": true, "*.x.example.org": false, "www.example.com": false,
	} {
		if Covers(sans, name) != want {
			t.Errorf("Covers(%q) = %v", name, !want)
		}
	}
	_, crt := f.ca.pair(t, []string{"example.com", "www.example.com"}, f.now.AddDate(0, 0, 30))
	if got := Uncovered(crt, all); strings.Join(got, ",") != "*.example.org,example.io,shop.example.net" {
		t.Errorf("non couverts : %v", got)
	}
}

// G-346 : un échec de validation sur un nom qui n'est pas obligatoire l'écarte (joker reconnu sous
// son domaine de base) ; un échec sur le nom obligatoire fait échouer l'émission.
func TestObtainKeeping(t *testing.T) {
	principal := []string{"www.example.com"}
	var calls []string
	obtain := func(n []string) (Cert, error) {
		calls = append(calls, strings.Join(n, ","))
		ve := ValidationError{}
		for _, x := range n {
			if x == "bad.example.net" || x == "www.example.com" && len(calls) > 10 {
				ve[x] = "Domain could not be validated"
			}
			if x == "*.wild.org" {
				ve["wild.org"] = "Domain could not be validated"
			}
		}
		if len(ve) > 0 {
			return Cert{}, ve
		}
		return Cert{CertPEM: "ok"}, nil
	}
	c, dropped, err := obtainKeeping([]string{"example.com", "www.example.com", "bad.example.net", "*.wild.org", "good.example.net"}, principal, obtain)
	if err != nil || c.CertPEM != "ok" || strings.Join(dropped, ",") != "bad.example.net,*.wild.org" || calls[1] != "example.com,www.example.com,good.example.net" {
		t.Fatalf("écart : %v %v %v", dropped, err, calls)
	}
	fail := func([]string) (Cert, error) {
		return Cert{}, ValidationError{"www.example.com": "x", "bad.example.net": "y"}
	}
	if _, _, err := obtainKeeping([]string{"example.com", "www.example.com", "bad.example.net"}, principal, fail); err == nil {
		t.Fatal("échec du domaine principal accepté")
	}
	other := errors.New("réseau")
	if _, _, err := obtainKeeping([]string{"example.com"}, principal, func([]string) (Cert, error) { return Cert{}, other }); !errors.Is(err, other) {
		t.Fatalf("autre erreur : %v", err)
	}
}

// G-346 : certificat auto-signé refait en place avec les noms du site après un changement
// d'alias ; certificat importé laissé tel quel.
func TestAliasesChangedSelfSignedAndImported(t *testing.T) {
	f := setup(t)
	uid := f.activeUID(t, "www.example.com")
	f.addAlias(t, "shop.example.net", false)
	f.addAlias(t, "example.io", true)
	res, err := f.m.AliasesChanged(ctx, f.site)
	if err != nil || res != AliasCertSelfSigned {
		t.Fatalf("%q %v", res, err)
	}
	if got := f.activeNames(t); got != "example.com,www.example.com,example.io,shop.example.net" || f.activeUID(t, "www.example.com") != uid {
		t.Fatalf("auto-signé : %s", got)
	}
	if _, _, ok := written(f.run.Snapshot(), "/etc/nginx/ssl-certificates/www.example.com.crt"); !ok {
		t.Fatal("certificat auto-signé non installé")
	}
	key, crt := f.ca.pair(t, []string{"www.example.com"}, f.now.AddDate(0, 3, 0))
	if _, err := f.m.add(ctx, f.site, site.CertImported, Cert{KeyPEM: key, CertPEM: crt}, false); err != nil {
		t.Fatal(err)
	}
	if res, err := f.m.AliasesChanged(ctx, f.reload(t, "www.example.com")); err != nil || res != AliasCertUnchanged || f.activeNames(t) != "www.example.com" {
		t.Fatalf("importé : %q %v %s", res, err, f.activeNames(t))
	}
}

// G-346 : Let's Encrypt réémis en place (même uid) avec les alias ; un alias qui échoue au défi
// est écarté avec une alerte ; un échec sur le domaine principal laisse le certificat et
// notifie ; un joker sans ACME-DNS notifie.
func TestAliasesChangedLetsEncrypt(t *testing.T) {
	f := setup(t)
	acmeSetup(t, f, map[string]string{"bad.example.net": "connection refused"})
	key, crt := f.ca.pair(t, []string{"example.com", "www.example.com"}, f.now.AddDate(0, 2, 0))
	if _, err := f.m.add(ctx, f.site, site.CertLetsEncrypt, Cert{KeyPEM: key, CertPEM: crt}, false); err != nil {
		t.Fatal(err)
	}
	f.site = f.reload(t, "www.example.com")
	uid := f.activeUID(t, "www.example.com")
	if res, err := f.m.AliasesChanged(ctx, f.site); err != nil || res != AliasCertUnchanged {
		t.Fatalf("sans alias : %q %v", res, err)
	}
	f.addAlias(t, "bad.example.net", false)
	f.addAlias(t, "good.example.net", true)
	// Le défi des alias est servi depuis la racine du site (même dossier que le principal).
	res, err := f.m.AliasesChanged(ctx, f.site)
	if err != nil || res != AliasCertIssued {
		t.Fatalf("%q %v", res, err)
	}
	if got := f.activeNames(t); got != "example.com,www.example.com,good.example.net" || f.activeUID(t, "www.example.com") != uid {
		t.Fatalf("réémission : %s", got)
	}
	var subject, msg string
	f.db.QueryRow(`SELECT subject, message FROM notification WHERE subject LIKE 'Certificate of www.example.com issued without%'`).Scan(&subject, &msg)
	if !strings.Contains(msg, "bad.example.net") || strings.Contains(msg, "good.example.net") {
		t.Fatalf("alerte : %q %q", subject, msg)
	}
	// Joker sans ACME-DNS : notification critique, certificat inchangé.
	f.addAlias(t, "*.wild.example.net", false)
	before := f.activeNames(t)
	if _, err := f.m.AliasesChanged(ctx, f.site); !errors.Is(err, ErrNoAutoDNS) || f.activeNames(t) != before {
		t.Fatalf("joker sans ACME-DNS : %v", err)
	}
	if f.count(t, `SELECT COUNT(*) FROM notification WHERE subject = 'Certificate of www.example.com not updated after a change of its domains.'`) != 1 {
		t.Fatal("notification du joker absente")
	}
}

// ARC2-039 : la forme redirigée (ici sans www) qui ne pointe pas vers le serveur est écartée avec
// une alerte ; le certificat suit les autres noms, au renouvellement comme après un changement
// d'alias, qu'elle soit déjà dans le certificat ou non.
func TestOtherFormOptional(t *testing.T) {
	for _, had := range []string{"www.example.com", "example.com,www.example.com"} {
		f := setup(t)
		acmeSetup(t, f, map[string]string{"example.com": "connection refused"})
		key, crt := f.ca.pair(t, strings.Split(had, ","), f.now.AddDate(0, 0, 3))
		f.m.add(ctx, f.site, site.CertLetsEncrypt, Cert{KeyPEM: key, CertPEM: crt}, false)
		f.site = f.reload(t, "www.example.com")
		res, err := f.m.RenewAll(ctx)
		if err != nil || len(res) != 1 || res[0].Err != nil {
			t.Fatalf("%s : %+v %v", had, res, err)
		}
		if got := f.activeNames(t); got != "www.example.com" {
			t.Fatalf("%s : noms renouvelés : %s", had, got)
		}
		if f.count(t, `SELECT COUNT(*) FROM certificate WHERE certificate = ?`, crt) != 0 {
			t.Fatalf("%s : certificat pas remplacé", had)
		}
		if f.count(t, `SELECT COUNT(*) FROM notification WHERE subject LIKE 'Certificate of www.example.com issued without%' AND message LIKE '%certificate: example.com.%'`) != 1 {
			t.Fatalf("%s : alerte absente", had)
		}
		f.addAlias(t, "good.example.net", false)
		if res, err := f.m.AliasesChanged(ctx, f.site); err != nil || res != AliasCertIssued || f.activeNames(t) != "www.example.com,good.example.net" {
			t.Fatalf("%s : après un alias : %q %v %s", had, res, err, f.activeNames(t))
		}
	}
}

// Certificat qui ne couvre pas le domaine principal (émis pour d'autres noms) : renouvelé pour
// ses noms même si le principal échoue ; couvert, le principal reste obligatoire.
func TestMandatoryNames(t *testing.T) {
	f := setup(t)
	for names, want := range map[string]string{"www.example.com": "www.example.com", "example.com": "", "*.example.com": "www.example.com"} {
		_, crt := f.ca.pair(t, []string{names}, f.now.AddDate(0, 0, 3))
		if got := strings.Join(mandatoryNames("www.example.com", &Stored{Cert: Cert{CertPEM: crt}}), ","); got != want {
			t.Errorf("%s : %q", names, got)
		}
	}
}

// G-346 : un échec du domaine principal ne donne pas de certificat partiel.
func TestAliasesChangedPrincipalFails(t *testing.T) {
	f := setup(t)
	acmeSetup(t, f, map[string]string{"www.example.com": "connection refused"})
	key, crt := f.ca.pair(t, []string{"example.com", "www.example.com"}, f.now.AddDate(0, 2, 0))
	f.m.add(ctx, f.site, site.CertLetsEncrypt, Cert{KeyPEM: key, CertPEM: crt}, false)
	f.site = f.reload(t, "www.example.com")
	f.addAlias(t, "good.example.net", false)
	if _, err := f.m.AliasesChanged(ctx, f.site); err == nil || f.activeNames(t) != "example.com,www.example.com" {
		t.Fatalf("échec du principal : %v %s", err, f.activeNames(t))
	}
}

// G-346 : le renouvellement couvre les noms du certificat et les alias ajoutés depuis ; un alias
// en échec est écarté avec une alerte, le principal est renouvelé.
func TestRenewIncludesAliases(t *testing.T) {
	f := setup(t)
	acmeSetup(t, f, map[string]string{"bad.example.net": "connection refused"})
	key, crt := f.ca.pair(t, []string{"example.com", "www.example.com", "manual.example.com"}, f.now.AddDate(0, 0, 3))
	f.m.add(ctx, f.site, site.CertLetsEncrypt, Cert{KeyPEM: key, CertPEM: crt}, false)
	f.site = f.reload(t, "www.example.com")
	f.addAlias(t, "good.example.net", false)
	f.addAlias(t, "bad.example.net", false)
	res, err := f.m.RenewAll(ctx)
	if err != nil || len(res) != 1 || res[0].Err != nil {
		t.Fatalf("%+v %v", res, err)
	}
	if got := f.activeNames(t); got != "example.com,www.example.com,manual.example.com,good.example.net" {
		t.Fatalf("noms renouvelés : %s", got)
	}
	if f.count(t, `SELECT COUNT(*) FROM notification WHERE message LIKE '%bad.example.net%'`) != 1 {
		t.Fatal("alerte de l'alias écarté absente")
	}
}
