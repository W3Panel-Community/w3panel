package certs

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/secret"
	"w3panel/internal/site"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

var ctx = context.Background()

type fixture struct {
	db   *store.DB
	run  *system.Fake
	m    *Manager
	ca   *testCA
	site *site.Site
	now  time.Time
}

func setup(t *testing.T) *fixture {
	t.Helper()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	f := &fixture{db: db, run: &system.Fake{}, ca: newTestCA(t), now: time.Now().UTC().Truncate(time.Second)}
	f.m = &Manager{DB: db, Run: f.run, Now: func() time.Time { return f.now }, KeyBits: 1024, Cipher: testCipher()}
	f.site = f.addSite(t, "www.example.com", "example", "www.example.com/public")
	return f
}

// addSite : site avec son certificat auto-signé par défaut (actif).
func (f *fixture) addSite(t *testing.T, domain, user, root string) *site.Site {
	t.Helper()
	res, err := f.db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'static', ?, ?, ?, 0, 'x', 0, 0)`, domain, root, user)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	key, crt := f.ca.pair(t, []string{domain}, f.now.AddDate(1, 0, 0))
	res, err = f.db.Exec(`INSERT INTO certificate (site_id, uid, created_at, updated_at, expires_at, default_certificate, type, csr, private_key, certificate)
		VALUES (?, ?, '2024-01-01 00:00:00', '2024-01-01 00:00:00', '2030-01-01 00:00:00', 1, '1', NULL, ?, ?)`, id, "default-"+user, key, crt)
	if err != nil {
		t.Fatal(err)
	}
	cid, _ := res.LastInsertId()
	f.db.Exec(`UPDATE site SET certificate_id = ? WHERE id = ?`, cid, id)
	return f.reload(t, domain)
}

func (f *fixture) reload(t *testing.T, domain string) *site.Site {
	t.Helper()
	s, err := site.Repo{DB: f.db}.ByDomain(ctx, domain)
	if err != nil || s == nil {
		t.Fatal(err)
	}
	return s
}

func (f *fixture) activeUID(t *testing.T, domain string) string {
	t.Helper()
	var uid string
	if err := f.db.QueryRow(`SELECT c.uid FROM site s JOIN certificate c ON c.id = s.certificate_id WHERE s.domain_name = ?`, domain).Scan(&uid); err != nil {
		t.Fatal(err)
	}
	return uid
}

func (f *fixture) count(t *testing.T, q string, args ...any) int {
	t.Helper()
	var n int
	if err := f.db.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// written : dernier contenu écrit par WriteFile pour path (en root : « w3panel-root file
// write », qui fixe lui-même le mode et le propriétaire).
func written(calls []system.Cmd, path string) (string, system.Cmd, bool) {
	w, ok := system.Written(calls, path)
	return string(w.Content), w.Install, ok
}

func TestImportInstallsThenPersists(t *testing.T) {
	f := setup(t)
	key, crt := f.ca.pair(t, []string{"www.example.com", "example.com"}, f.now.AddDate(0, 6, 0))
	c := Cert{KeyPEM: key + "\n", CertPEM: crt, ChainPEM: f.ca.interPEM}
	if v := Validate(c); len(v) > 0 {
		t.Fatal(v)
	}
	uid, err := f.m.Import(ctx, f.site, c, false)
	if err != nil {
		t.Fatal(err)
	}
	calls := f.run.Snapshot()
	k, kc, ok := written(calls, "/etc/nginx/ssl-certificates/www.example.com.key")
	if !ok || k != key+"\n" || kc.Program != system.ProgRoot || kc.As != system.AsRoot {
		t.Fatalf("clé : %q %v", k, kc.Args)
	}
	if got, _, _ := written(calls, "/etc/nginx/ssl-certificates/www.example.com.crt"); got != crt+"\n"+f.ca.interPEM+"\n" {
		t.Fatalf("fullchain : %q", got)
	}
	names := f.run.Names()
	if names[len(names)-2] != "nginx -t" || names[len(names)-1] != "systemctl reload nginx" {
		t.Fatalf("ordre : %v", names)
	}
	if f.activeUID(t, "www.example.com") != uid || f.count(t, `SELECT COUNT(*) FROM certificate WHERE site_id = ?`, f.site.ID) != 2 {
		t.Fatal("historique ou certificat actif")
	}
	var typ string
	var exp time.Time
	var chain *string
	f.db.QueryRow(`SELECT type, expires_at, certificate_chain FROM certificate WHERE uid = ?`, uid).Scan(&typ, &exp, &chain)
	want, _ := ExpiresAt(crt)
	if typ != "3" || !exp.Equal(want) || chain == nil || *chain != f.ca.interPEM {
		t.Fatalf("ligne : %s %s %v", typ, exp, chain)
	}
}

func TestImportRestoresPreviousCertificateWhenNginxRejects(t *testing.T) {
	f := setup(t)
	prevUID := f.activeUID(t, "www.example.com")
	var prevKey string
	f.db.QueryRow(`SELECT private_key FROM certificate WHERE uid = ?`, prevUID).Scan(&prevKey)
	f.run.Responses = map[string]system.FakeResponse{"nginx -t": {Err: errors.New("nginx: [emerg] bad")}}
	key, crt := f.ca.pair(t, []string{"www.example.com"}, f.now.AddDate(0, 6, 0))
	if _, err := f.m.Import(ctx, f.site, Cert{KeyPEM: key, CertPEM: crt}, false); err == nil {
		t.Fatal("erreur attendue")
	}
	// Dernière écriture de la clé : celle du certificat précédent.
	if last, _, _ := written(f.run.Snapshot(), "/etc/nginx/ssl-certificates/www.example.com.key"); last != prevKey+"\n" {
		t.Fatal("clé précédente non restaurée")
	}
	for _, n := range f.run.Names() {
		if n == "systemctl reload nginx" {
			t.Fatal("nginx rechargé malgré l'échec du contrôle")
		}
	}
	if f.activeUID(t, "www.example.com") != prevUID || f.count(t, `SELECT COUNT(*) FROM certificate`) != 1 {
		t.Fatal("base modifiée")
	}
}

func TestImportRefusesMismatchedKeyBeforeWriting(t *testing.T) {
	f := setup(t)
	key, _ := f.ca.pair(t, []string{"a.com"}, f.now.AddDate(0, 6, 0))
	_, crt := f.ca.pair(t, []string{"a.com"}, f.now.AddDate(0, 6, 0))
	if _, err := f.m.Import(ctx, f.site, Cert{KeyPEM: key, CertPEM: crt}, false); err == nil || len(f.run.Calls) != 0 {
		t.Fatalf("%v %v", err, f.run.Names())
	}
}

func TestImportReplaceHistoryKeepsSelfSigned(t *testing.T) {
	f := setup(t)
	for i := 0; i < 2; i++ {
		key, crt := f.ca.pair(t, []string{"www.example.com"}, f.now.AddDate(0, 6, 0))
		if _, err := f.m.Import(ctx, f.site, Cert{KeyPEM: key, CertPEM: crt}, false); err != nil {
			t.Fatal(err)
		}
		f.site = f.reload(t, "www.example.com")
	}
	key, crt := f.ca.pair(t, []string{"www.example.com"}, f.now.AddDate(0, 6, 0))
	uid, err := f.m.Import(ctx, f.site, Cert{KeyPEM: key, CertPEM: crt}, true)
	if err != nil {
		t.Fatal(err)
	}
	if f.count(t, `SELECT COUNT(*) FROM certificate WHERE site_id = ?`, f.site.ID) != 2 || f.activeUID(t, "www.example.com") != uid ||
		f.count(t, `SELECT COUNT(*) FROM certificate WHERE type = '1'`) != 1 {
		t.Fatal("historique")
	}
}

func TestReinstallAndDelete(t *testing.T) {
	f := setup(t)
	defUID := f.activeUID(t, "www.example.com")
	key, crt := f.ca.pair(t, []string{"www.example.com"}, f.now.AddDate(0, 6, 0))
	imported, err := f.m.Import(ctx, f.site, Cert{KeyPEM: key, CertPEM: crt}, false)
	if err != nil {
		t.Fatal(err)
	}
	f.site = f.reload(t, "www.example.com")
	other := f.addSite(t, "other.org", "other", "other.org")

	if err := f.m.Delete(ctx, f.site, imported); !errors.Is(err, ErrRefused) {
		t.Fatalf("certificat actif supprimé : %v", err)
	}
	if err := f.m.Reinstall(ctx, f.site, imported); !errors.Is(err, ErrRefused) {
		t.Fatalf("réinstallation de l'actif : %v", err)
	}
	if err := f.m.Delete(ctx, f.site, f.activeUID(t, "other.org")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("certificat d'un autre site : %v", err)
	}
	if err := f.m.Delete(ctx, other, "inconnu"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	f.run.Calls = nil
	if err := f.m.Reinstall(ctx, f.site, defUID); err != nil {
		t.Fatal(err)
	}
	if f.activeUID(t, "www.example.com") != defUID || f.run.Names()[len(f.run.Names())-1] != "systemctl reload nginx" {
		t.Fatal("réinstallation")
	}
	f.site = f.reload(t, "www.example.com")
	if err := f.m.Delete(ctx, f.site, defUID); !errors.Is(err, ErrRefused) {
		t.Fatal("certificat actif (par défaut) supprimé")
	}
	if err := f.m.Delete(ctx, f.site, imported); err != nil {
		t.Fatal(err)
	}
	if f.count(t, `SELECT COUNT(*) FROM certificate WHERE site_id = ?`, f.site.ID) != 1 {
		t.Fatal("suppression")
	}
	// Le certificat par défaut, inactif, reste protégé.
	key, crt = f.ca.pair(t, []string{"www.example.com"}, f.now.AddDate(0, 6, 0))
	f.m.Import(ctx, f.site, Cert{KeyPEM: key, CertPEM: crt}, false)
	f.site = f.reload(t, "www.example.com")
	if err := f.m.Delete(ctx, f.site, defUID); !errors.Is(err, ErrRefused) {
		t.Fatal("certificat par défaut supprimé")
	}
}

func TestAccountKeyGeneratedOnce(t *testing.T) {
	f := setup(t)
	k1, err := f.m.AccountKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	k2, _ := f.m.AccountKey(ctx)
	if !k1.Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(k2.Public()) {
		t.Fatal("clé régénérée")
	}
}

// acmeSetup : faux serveurs ACME (essai à blanc et production) ; le défi est accepté si le
// fichier attendu a été écrit, sous l'identité du site, dans le dossier de défi.
func acmeSetup(t *testing.T, f *fixture, fail map[string]string) (staging, prod *fakeACME) {
	check := func(domain, token string) error {
		if msg := fail[domain]; msg != "" {
			return errors.New(msg)
		}
		dir := siteTarget(f.reload(t, "www.example.com")).Dir
		content, c, ok := written(f.run.Snapshot(), dir+"/"+token)
		if !ok || !strings.HasPrefix(content, token+".") || c.As != "example" {
			return fmt.Errorf("fichier de défi absent pour %s", domain)
		}
		return nil
	}
	staging, prod = newFakeACME(t, f.ca, check), newFakeACME(t, f.ca, check)
	f.m.NewIssuer = func(isStaging bool, key crypto.Signer) Issuer {
		srv := prod
		if isStaging {
			srv = staging
		}
		a := NewACME(srv.url("/dir"), key, &http.Client{Timeout: 10 * time.Second})
		a.ValidationTimeout, a.FinalizeTimeout = 10*time.Second, 10*time.Second
		return a
	}
	return staging, prod
}

func TestIssueLetsEncrypt(t *testing.T) {
	f := setup(t)
	staging, prod := acmeSetup(t, f, nil)
	domains := DefaultDomains("www.example.com")
	uid, err := f.m.IssueLetsEncrypt(ctx, f.site, domains)
	if err != nil {
		t.Fatal(err)
	}
	if staging.issued != 0 || prod.issued != 1 || staging.accts != 1 {
		t.Fatalf("essai à blanc %d/%d, production %d", staging.accts, staging.issued, prod.issued)
	}
	var typ, csr, crt, chain string
	f.db.QueryRow(`SELECT type, csr, certificate, certificate_chain FROM certificate WHERE uid = ?`, uid).Scan(&typ, &csr, &crt, &chain)
	if typ != "2" || !strings.HasPrefix(csr, "-----BEGIN CERTIFICATE REQUEST-----") || chain != f.ca.interPEM || f.activeUID(t, "www.example.com") != uid {
		t.Fatalf("ligne : %s", typ)
	}
	if got := Domains(crt); strings.Join(got, ",") != "example.com,www.example.com" {
		t.Fatalf("domaines : %v", got)
	}
	// Le dossier de défi est supprimé à la fin, sous l'identité du site.
	calls := f.run.Snapshot()
	var last system.Cmd
	for _, c := range calls {
		if c.Program == system.ProgRm {
			last = c
		}
	}
	if last.As != "example" || last.Args[len(last.Args)-1] != "/home/example/htdocs/www.example.com/public/.well-known/acme-challenge" {
		t.Fatalf("nettoyage : %+v", last)
	}
	if _, _, ok := written(calls, "/etc/nginx/ssl-certificates/www.example.com.crt"); !ok {
		t.Fatal("certificat non installé")
	}
}

func TestIssueLetsEncryptValidationFailure(t *testing.T) {
	f := setup(t)
	_, prod := acmeSetup(t, f, map[string]string{"www.example.com": "connection refused"})
	_, err := f.m.IssueLetsEncrypt(ctx, f.site, []string{"example.com", "www.example.com"})
	var ve ValidationError
	if !errors.As(err, &ve) || len(ve) != 1 || !strings.HasPrefix(ve.Messages()[0], "www.example.com: Domain could not be validated, error message: ") ||
		!strings.Contains(ve.Messages()[0], "connection refused") {
		t.Fatalf("%v", err)
	}
	if prod.accts != 0 {
		t.Fatal("production appelée après l'échec de l'essai à blanc")
	}
	if f.count(t, `SELECT COUNT(*) FROM certificate`) != 1 {
		t.Fatal("certificat enregistré")
	}
	if _, _, ok := written(f.run.Snapshot(), "/etc/nginx/ssl-certificates/www.example.com.key"); ok {
		t.Fatal("fichiers écrits")
	}
	names := f.run.Names()
	if names[len(names)-1] != "rm" {
		t.Fatalf("dossier de défi non supprimé : %v", names)
	}
}

func TestIssueLetsEncryptAlreadyValidAuthorization(t *testing.T) {
	f := setup(t)
	staging, prod := acmeSetup(t, f, nil)
	staging.valid["example.com"], prod.valid["example.com"] = true, true
	if _, err := f.m.IssueLetsEncrypt(ctx, f.site, []string{"example.com", "www.example.com"}); err != nil {
		t.Fatal(err)
	}
}

func TestRenewAll(t *testing.T) {
	f := setup(t)
	_, prod := acmeSetup(t, f, nil)
	// Certificat Let's Encrypt actif expirant dans 25 jours : renouvelé (30 jours depuis G-381,
	// OPS-13 ; 7 avant).
	key, crt := f.ca.pair(t, []string{"example.com", "www.example.com"}, f.now.AddDate(0, 0, 25))
	f.m.add(ctx, f.site, site.CertLetsEncrypt, Cert{KeyPEM: key, CertPEM: crt}, false)
	uid := f.activeUID(t, "www.example.com")
	// Autre site : Let's Encrypt valable 32 jours (non renouvelé) ; troisième site sans
	// certificat actif (ignoré).
	other := f.addSite(t, "other.org", "other", "other.org")
	k2, c2 := f.ca.pair(t, []string{"other.org"}, f.now.AddDate(0, 0, 32))
	f.m.add(ctx, other, site.CertLetsEncrypt, Cert{KeyPEM: k2, CertPEM: c2}, false)
	third := f.addSite(t, "third.net", "third", "third.net")
	f.db.Exec(`UPDATE site SET certificate_id = NULL WHERE id = ?`, third.ID)

	res, err := f.m.RenewAll(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 1 || res[0].Domain != "www.example.com" || res[0].Err != nil || prod.issued != 1 {
		t.Fatalf("%+v", res)
	}
	var exp time.Time
	var newCrt string
	f.db.QueryRow(`SELECT expires_at, certificate FROM certificate WHERE uid = ?`, uid).Scan(&exp, &newCrt)
	if f.activeUID(t, "www.example.com") != uid || DaysToExpire(exp, f.now) < 89 || newCrt == crt {
		t.Fatalf("renouvellement en place : %v", exp)
	}
	if f.count(t, `SELECT COUNT(*) FROM certificate WHERE site_id = ?`, f.site.ID) != 2 {
		t.Fatal("nouvel historique créé")
	}

	// Échec : notification critique, dédoublonnée tant qu'elle n'est pas lue.
	f.now = f.now.AddDate(0, 0, 85)
	for i := 0; i < 2; i++ {
		f.m.NewIssuer = func(bool, crypto.Signer) Issuer { return failingIssuer{} }
		res, err = f.m.RenewAll(ctx)
		if err != nil || len(res) != 2 || res[0].Err == nil {
			t.Fatalf("%+v %v", res, err)
		}
	}
	var subject, msg string
	var sev int
	f.db.QueryRow(`SELECT subject, message, severity FROM notification WHERE subject LIKE '%www.example.com%'`).Scan(&subject, &msg, &sev)
	if subject != "Let's Encrypt Certificate renew failed: www.example.com." || msg != "commande refusée" || sev != 3 {
		t.Fatalf("notification : %q %q %d", subject, msg, sev)
	}
	if f.count(t, `SELECT COUNT(*) FROM notification`) != 2 {
		t.Fatal("notifications non dédoublonnées")
	}

	// G-282 (LP-AUDIT-171) : notification impossible (table absente) au premier site : le second
	// est quand même essayé ; les erreurs sont renvoyées ensemble.
	f.db.Exec(`ALTER TABLE notification RENAME TO notification_absente`)
	res, err = f.m.RenewAll(ctx)
	if len(res) != 2 || res[0].Err == nil || res[1].Err == nil || err == nil || !strings.Contains(err.Error(), "www.example.com") || !strings.Contains(err.Error(), "other.org") {
		t.Fatalf("passe arrêtée au premier site : %+v %v", res, err)
	}
}

type failingIssuer struct{}

func (failingIssuer) Order(context.Context, []string) (*Order, error) {
	return nil, errors.New("commande refusée")
}
func (failingIssuer) Validate(context.Context, *Order) map[string]string { return nil }
func (failingIssuer) Finalize(context.Context, *Order, []byte) ([][]byte, error) {
	return nil, errors.New("x")
}

func TestIssuedCertificateKeptWhenInstallFails(t *testing.T) {
	f := setup(t)
	acmeSetup(t, f, nil)
	prev := f.activeUID(t, "www.example.com")
	f.run.Responses = map[string]system.FakeResponse{"nginx -t": {Err: errors.New("nginx: [emerg] x")}}
	_, err := f.m.IssueLetsEncrypt(ctx, f.site, []string{"example.com", "www.example.com"})
	if err == nil || !strings.Contains(err.Error(), "has been issued and added to the list, but could not be installed: nginx: [emerg] x") {
		t.Fatalf("%v", err)
	}
	if f.activeUID(t, "www.example.com") != prev || f.count(t, `SELECT COUNT(*) FROM certificate WHERE type = '2'`) != 1 {
		t.Fatal("certificat émis non conservé ou activé")
	}
	// Réinstallation possible une fois nginx corrigé.
	var uid string
	f.db.QueryRow(`SELECT uid FROM certificate WHERE type = '2'`).Scan(&uid)
	f.run.Responses = nil
	if err := f.m.Reinstall(ctx, f.reload(t, "www.example.com"), uid); err != nil || f.activeUID(t, "www.example.com") != uid {
		t.Fatal(err)
	}
}

// G-077 : DNS-01 retiré. Un certificat émis en DNS-01 par la 0.4.6 (colonne challenge_type
// encore remplie, migration 0006 gardée) est renouvelé en HTTP-01 : le faux serveur ACME ne
// sait pas valider un défi DNS-01, le renouvellement n'aboutit qu'avec le fichier de défi.
func TestRenewIgnoresLegacyDNS01Column(t *testing.T) {
	f := setup(t)
	_, prod := acmeSetup(t, f, nil)
	key, crt := f.ca.pair(t, []string{"example.com", "www.example.com"}, f.now.AddDate(0, 0, 3))
	f.m.add(ctx, f.site, site.CertLetsEncrypt, Cert{KeyPEM: key, CertPEM: crt}, false)
	uid := f.activeUID(t, "www.example.com")
	if _, err := f.db.Exec(`UPDATE certificate SET challenge_type = 'dns-01' WHERE uid = ?`, uid); err != nil {
		t.Fatal(err)
	}
	res, err := f.m.RenewAll(ctx)
	if err != nil || len(res) != 1 || res[0].Err != nil || prod.issued != 1 {
		t.Fatalf("%+v %v", res, err)
	}
}

// L234 (revue du 17 nov. 2026) : la clé et le certificat sont posés en paire. Écriture du
// certificat refusée : la paire en place n'est pas touchée (aucun renommage), fichiers
// provisoires retirés.
func TestInstallPairUntouchedWhenWriteFails(t *testing.T) {
	f := setup(t)
	var prevKey string
	f.db.QueryRow(`SELECT private_key FROM certificate WHERE uid = ?`, f.activeUID(t, "www.example.com")).Scan(&prevKey)
	f.run.Responses = map[string]system.FakeResponse{"écriture de www.example.com.crt.new": {Err: errors.New("disque plein")}}
	key, crt := f.ca.pair(t, []string{"www.example.com"}, f.now.AddDate(0, 6, 0))
	f.run.Calls = nil
	if _, err := f.m.Import(ctx, f.site, Cert{KeyPEM: key, CertPEM: crt}, false); err == nil {
		t.Fatal("erreur attendue")
	}
	calls := f.run.Snapshot()
	// Clé posée à son chemin final : seulement celle de la paire précédente (restauration).
	if last, _, ok := written(calls, "/etc/nginx/ssl-certificates/www.example.com.key"); ok && last != prevKey+"\n" {
		t.Fatalf("nouvelle clé posée sans son certificat : %q", last)
	}
	removed := 0
	for _, c := range calls {
		if op, paths, ok := system.RootFile(c); ok && op == "remove" && strings.HasSuffix(paths[0], ".new") {
			removed++
		}
	}
	if removed < 2 {
		t.Errorf("fichiers provisoires non retirés (%d)", removed)
	}
}

// Client déconnecté juste après l'écriture des deux fichiers provisoires : la paire est quand
// même posée entière (renommages avec un contexte non annulable) ; puis nginx -t refusé avec
// le contexte annulé : la paire précédente est remise.
func TestInstallSurvivesCancelledRequest(t *testing.T) {
	f := setup(t)
	prevUID := f.activeUID(t, "www.example.com")
	var prevKey string
	f.db.QueryRow(`SELECT private_key FROM certificate WHERE uid = ?`, prevUID).Scan(&prevKey)
	key, crt := f.ca.pair(t, []string{"www.example.com"}, f.now.AddDate(0, 6, 0))
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	f.run.OnRun = func(c system.Cmd) {
		if c.Name == "mv www.example.com.key.new" {
			cancel() // le navigateur part une fois les deux fichiers provisoires écrits
		}
	}
	f.run.Calls = nil
	_, err := f.m.Import(cctx, f.site, Cert{KeyPEM: key, CertPEM: crt}, false)
	if err == nil {
		t.Fatal("erreur attendue (nginx -t avec un contexte annulé)")
	}
	calls := f.run.Snapshot()
	var moved []string
	for _, c := range calls {
		if op, paths, ok := system.RootFile(c); ok && op == "rename" {
			moved = append(moved, paths[1])
		}
	}
	if len(moved) < 2 || moved[0] != "/etc/nginx/ssl-certificates/www.example.com.key" || moved[1] != "/etc/nginx/ssl-certificates/www.example.com.crt" {
		t.Fatalf("paire non posée entière : %v", moved)
	}
	if last, _, _ := written(calls, "/etc/nginx/ssl-certificates/www.example.com.key"); last != prevKey+"\n" {
		t.Fatal("paire précédente non remise après l'échec du contrôle")
	}
}

// testCipher : chiffreur des essais (secret applicatif fixe).
func testCipher() *secret.Cipher {
	c, _ := secret.New([]byte("app-secret"))
	return c
}

// Clé du compte ACME en base : chiffrée ; une clé en clair d'avant reste lue ; indéchiffrable
// (secret applicatif changé), elle est remplacée ; secret applicatif absent, elle est gardée.
func TestAccountKeySealed(t *testing.T) {
	f := setup(t)
	stored := func() string {
		var v string
		if err := f.db.QueryRow(`SELECT value FROM config WHERE "key" = ?`, ConfigAccountKey).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	same := func(a, b crypto.Signer) bool {
		return a.Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(b.Public())
	}
	first, err := f.m.AccountKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	sealed := stored()
	if !secret.Sealed(sealed) || strings.Contains(sealed, "PRIVATE KEY") {
		t.Fatalf("clé en clair : %.40s", sealed)
	}

	good := f.m.Cipher
	f.m.Cipher = nil
	if _, err := f.m.AccountKey(ctx); !errors.Is(err, secret.ErrUnavailable) || stored() != sealed {
		t.Fatalf("secret applicatif absent : %v", err)
	}

	f.m.Cipher, _ = secret.New([]byte("autre secret"))
	second, err := f.m.AccountKey(ctx)
	if err != nil || same(first, second) || stored() == sealed {
		t.Fatalf("secret applicatif changé : %v", err)
	}
	if again, err := f.m.AccountKey(ctx); err != nil || !same(second, again) {
		t.Fatalf("nouveau compte non conservé : %v", err)
	}

	f.m.Cipher = good
	plain, err := secret.Open(good, sealed)
	if err != nil {
		t.Fatal(err)
	}
	f.db.Exec(`UPDATE config SET value = ? WHERE "key" = ?`, plain, ConfigAccountKey)
	if k, err := f.m.AccountKey(ctx); err != nil || !same(first, k) {
		t.Fatalf("clé en clair d'avant : %v", err)
	}
}
