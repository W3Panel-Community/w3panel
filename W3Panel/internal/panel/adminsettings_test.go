package panel

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"html"
	"math/big"
	"net/http"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"w3panel/internal/certs"

	"w3panel/internal/account"
	"w3panel/internal/cloud"
	"w3panel/internal/customdomain"
	"w3panel/internal/system"
	"w3panel/internal/tlsconf"
)

// customDomainEnv : administrateur connecté ; le domaine personnalisé n'est disponible que
// si withService (panneau qui sert HTTPS lui-même).
func customDomainEnv(t *testing.T, withService bool) (*env, *system.Fake) {
	t.Helper()
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "")
	e.login(t, "admin", "admin123!")
	run := &system.Fake{}
	if withService {
		dir := t.TempDir()
		e.p.CustomDomain = &customdomain.Service{DB: e.p.DB, Run: run, Now: time.Now, CertFile: filepath.Join(dir, "cd.crt"), KeyFile: filepath.Join(dir, "cd.key"),
			LegacyVhost: filepath.Join(dir, "cd.conf"), MotdFile: filepath.Join(dir, "motd")}
	}
	return e, run
}

// submitCustomDomain envoie le formulaire du domaine personnalisé.
func submitCustomDomain(t *testing.T, e *env, fields map[string]string) (int, string, string) {
	t.Helper()
	_, body := e.get(t, "/admin/settings")
	v := url.Values{"admin_custom_domain_settings[_token]": {formToken(t, body, "admin_custom_domain_settings")}}
	for k, val := range fields {
		v.Set("admin_custom_domain_settings["+k+"]", val)
	}
	resp, out := e.postForm(t, "/admin/settings", v)
	return resp.StatusCode, resp.Header.Get("Location"), out
}

// G-079 : domaine personnalisé avec certificat auto-signé généré au nom ; aucun Let's Encrypt
// ni nginx ; retrait par un nom vide.
func TestAdminSettingsCustomDomain(t *testing.T) {
	e, _ := customDomainEnv(t, false)
	// Panneau sans HTTPS propre (mode proxy) : activation refusée.
	if _, _, body := submitCustomDomain(t, e, map[string]string{"domainName": "cp.example.com", "certificateSource": "self-signed"}); !strings.Contains(body, customdomain.ErrHTTPSRequired.Error()) {
		t.Fatal("refus non signalé")
	}
	e, run := customDomainEnv(t, true)
	_, body := e.get(t, "/admin/settings")
	for _, want := range []string{`name="admin_custom_domain_settings[certificateSource]"`, `<option value="self-signed" selected="selected">`, `name="admin_custom_domain_settings[privateKey]"`,
		`data-show-when="admin_custom_domain_settings_certificateSource" data-show-values="imported"`} {
		if !strings.Contains(body, want) {
			t.Errorf("formulaire : %q absent", want)
		}
	}
	if strings.Contains(body, "Let's Encrypt") {
		t.Error("Let's Encrypt encore proposé pour le domaine du panneau")
	}
	if code, _, body := submitCustomDomain(t, e, map[string]string{"domainName": "cp.example.com;", "certificateSource": "self-signed"}); code != 200 || !strings.Contains(body, "This value is not valid.") || len(run.Snapshot()) != 0 {
		t.Fatal("domaine invalide accepté")
	}
	if _, loc, _ := submitCustomDomain(t, e, map[string]string{"domainName": "CP.example.com", "certificateSource": "self-signed"}); loc != "/admin/settings" {
		t.Fatal("activation")
	}
	if src, _ := e.p.CustomDomain.Source(context.Background()); src != customdomain.SourceSelfSigned || eventCount(e, customdomain.EventEnable) != 1 {
		t.Fatalf("source : %q", src)
	}
	for _, c := range run.Snapshot() {
		if strings.Contains(c.Name+" "+strings.Join(c.Args, " "), "nginx") {
			t.Fatalf("nginx sollicité : %+v", c)
		}
	}
	if _, body := e.get(t, "/admin/settings"); !strings.Contains(body, `value="cp.example.com"`) || !strings.Contains(body, `id="custom-domain-certificate"`) {
		t.Fatal("domaine non réaffiché")
	}
	if _, loc, _ := submitCustomDomain(t, e, map[string]string{"domainName": "", "certificateSource": "self-signed"}); loc != "/admin/settings" || eventCount(e, customdomain.EventDisable) != 1 {
		t.Fatal("désactivation")
	}
	if d, _ := e.p.CustomDomain.Current(context.Background()); d != "" {
		t.Fatal("domaine conservé")
	}
}

// Certificat importé : refus d'un nom non couvert (clé privée jamais réaffichée), puis import
// accepté ; source enregistrée.
func TestAdminSettingsCustomDomainImport(t *testing.T) {
	e, _ := customDomainEnv(t, true)
	crt, key, _ := tlsconf.SelfSigned([]string{"autre.example.net"}, 24*time.Hour, time.Now())
	_, _, body := submitCustomDomain(t, e, map[string]string{"domainName": "cp.example.com", "certificateSource": "imported", "certificate": string(crt), "privateKey": string(key)})
	if !strings.Contains(body, customdomain.ErrNameNotCovered.Error()) {
		t.Fatal("nom non couvert accepté")
	}
	if strings.Contains(body, "PRIVATE KEY") || strings.Contains(html.UnescapeString(body), strings.TrimSpace(string(key))) {
		t.Fatal("clé privée réaffichée")
	}
	crt, key, _ = tlsconf.SelfSigned([]string{"cp.example.com"}, 24*time.Hour, time.Now())
	if _, loc, _ := submitCustomDomain(t, e, map[string]string{"domainName": "cp.example.com", "certificateSource": "imported", "certificate": string(crt), "privateKey": string(key)}); loc != "/admin/settings" {
		t.Fatal("import refusé")
	}
	if src, _ := e.p.CustomDomain.Source(context.Background()); src != customdomain.SourceImported {
		t.Fatalf("source : %q", src)
	}
	if _, body := e.get(t, "/admin/settings"); strings.Contains(body, "PRIVATE KEY") || !strings.Contains(body, `<option value="imported" selected="selected">`) {
		t.Fatal("page après l'import")
	}
}

// panelCA : autorité ACME de test pour le domaine personnalisé (G-088).
type panelCA struct{}

func (panelCA) Order(_ context.Context, domains []string) (*certs.Order, error) {
	o := &certs.Order{}
	for _, d := range domains {
		o.Challenges = append(o.Challenges, certs.Challenge{Domain: d, Token: "tok", KeyAuth: "tok.key"})
	}
	return o, nil
}
func (panelCA) Validate(context.Context, *certs.Order) map[string]string { return nil }
func (panelCA) Finalize(_ context.Context, _ *certs.Order, csrDER []byte) ([][]byte, error) {
	csr, _ := x509.ParseCertificateRequest(csrDER)
	_, caPEM, _ := tlsconf.SelfSigned([]string{"ca.test"}, time.Hour, time.Now())
	ca, _ := certs.ParsePrivateKey(string(caPEM))
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), DNSNames: csr.DNSNames, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(0, 0, 90)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, csr.PublicKey, ca)
	return [][]byte{der}, err
}

// G-088 : choix « Let's Encrypt » du domaine personnalisé : aide affichée, émission puis
// enregistrement (événement, badge) ; domaine qui ne résout pas : message explicite, rien
// d'enregistré. Aide du domaine : « <domain>:<port> » échappé (le navigateur l'avalait).
func TestAdminSettingsCustomDomainLetsEncrypt(t *testing.T) {
	e, run := customDomainEnv(t, true)
	cd := e.p.CustomDomain
	dir := t.TempDir()
	cd.Vhost, cd.ChallengeRoot, cd.PanelPort, cd.ServedWait = filepath.Join(dir, "vhost.conf"), filepath.Join(dir, "acme"), 8443, time.Millisecond
	cd.Certs = &certs.Manager{DB: e.p.DB, Run: run, Now: time.Now, KeyBits: 2048, Cipher: testCipher(), NewIssuer: func(bool, crypto.Signer) certs.Issuer { return panelCA{} }}
	cd.HTTPGet = func(_ context.Context, u string) (int, string, error) { return 200, path.Base(u), nil }
	cd.LocalGet = func(_ context.Context, _, p string) (int, string, error) { return 200, path.Base(p), nil }
	cd.ServedLeaf = func(context.Context, string, string) ([]byte, error) {
		for _, c := range slices.Backward(run.Snapshot()) {
			if c.Name == "écriture de cd.crt" {
				leaf, err := certs.ParseCertificate(string(c.Stdin))
				if err != nil {
					return nil, err
				}
				return leaf.Raw, nil
			}
		}
		return nil, errors.New("aucun certificat")
	}
	cd.LookupHost = func(context.Context, string) ([]string, error) { return nil, errors.New("no such host") }

	_, body := e.get(t, "/admin/settings")
	for _, want := range []string{`<option value="letsencrypt">`, `data-show-values="letsencrypt"`, "port 80 must be reachable", `data-submit-progress=`, "https://&lt;domain&gt;:&lt;port&gt;"} {
		if !strings.Contains(body, want) {
			t.Errorf("page : %q absent", want)
		}
	}
	code, _, body := submitCustomDomain(t, e, map[string]string{"domainName": "panel.example.com", "certificateSource": "letsencrypt"})
	if code != 200 || !strings.Contains(html.UnescapeString(body), customdomain.ErrDNS.Error()) {
		t.Fatalf("domaine sans DNS : %d", code)
	}
	if v, _ := e.p.configValue(context.Background(), customdomain.ConfigKey); v != "" {
		t.Fatal("domaine enregistré malgré l'échec")
	}
	cd.LookupHost = func(context.Context, string) ([]string, error) { return []string{"203.0.113.5"}, nil }
	if _, loc, _ := submitCustomDomain(t, e, map[string]string{"domainName": "panel.example.com", "certificateSource": "letsencrypt"}); loc != "/admin/settings" {
		t.Fatalf("activation : redirection %q", loc)
	}
	if src, _ := cd.Source(context.Background()); src != customdomain.SourceLetsEncrypt {
		t.Fatalf("source : %q", src)
	}
	var ev string
	e.p.DB.QueryRow(`SELECT event_data FROM event WHERE event_name = ?`, customdomain.EventEnable).Scan(&ev)
	if !strings.Contains(ev, `"certificate":"letsencrypt"`) {
		t.Fatalf("audit : %q", ev)
	}
}

// Cloud Snapshots (24 nov. 2026 ; choix de l'hébergeur de G-208, réglages de G-232) : entrée du
// menu toujours présente, bloc retiré de Paramètres > Général ; sans hébergeur, explication et
// choix ; avec un hébergeur, état de l'accès et des instantanés automatiques, étapes restantes,
// onglets communs avec ses pages ; valeur inconnue ou jeton faux : rien ne change ; même choix
// renvoyé : pas d'événement.
func TestAdminCloudProvider(t *testing.T) {
	e, _ := cloudEnv(t)
	e.p.DB.Exec(`DELETE FROM config WHERE "key" = 'cloud'`)
	if _, body := e.get(t, "/admin/settings"); strings.Contains(body, "data-cloud-provider") || strings.Contains(body, "/admin/settings/cloud") {
		t.Fatal("bloc de l'hébergeur encore dans Paramètres > Général")
	}
	if _, body := e.get(t, "/admin/users"); !strings.Contains(body, `href="/admin/cloud-snapshots"`) || !strings.Contains(body, "Cloud Snapshots") {
		t.Fatal("entrée Cloud Snapshots absente du menu sans hébergeur")
	}
	resp, body := e.get(t, "/admin/cloud-snapshots")
	if resp.StatusCode != 200 {
		t.Fatalf("page : %d", resp.StatusCode)
	}
	for _, want := range []string{"data-cloud-provider", `name="cloud" value="hetzner" class="form-check-input">`, `name="cloud" value="" class="form-check-input" checked>`,
		"copies the whole disk of the machine", "Supported: ", "OVH", `href="/admin/remote-backup"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("sans hébergeur, absent : %q", want)
		}
	}
	for _, unwanted := range []string{"data-cloud-status", "data-cloud-tabs", "data-confirm="} {
		if strings.Contains(body, unwanted) {
			t.Fatalf("sans hébergeur, présent : %q", unwanted)
		}
	}
	tok := regexp.MustCompile(`name="_token" value="([^"]+)">\s*<section class="card" id="cloud-provider">`).FindStringSubmatch(body)
	if tok == nil {
		t.Fatal("jeton du formulaire de l'hébergeur absent")
	}
	ctx := context.Background()
	cur := func() string { v, _ := e.p.Cloud.Cloud(ctx); return v }
	choose := func(token, v string) *http.Response {
		r, _ := e.postForm(t, "/admin/cloud-snapshots/provider", url.Values{"_token": {token}, "cloud": {v}})
		return r
	}
	if r := choose("faux", "hetzner"); r.StatusCode != 403 || cur() != "" {
		t.Fatalf("jeton faux : %d %q", r.StatusCode, cur())
	}
	if r := choose(tok[1], "inconnu"); r.Header.Get("Location") != "/admin/cloud-snapshots" || cur() != "" {
		t.Fatal("hébergeur inconnu enregistré")
	}
	if r := choose(tok[1], "hetzner"); r.StatusCode != 302 || r.Header.Get("Location") != "/admin/cloud-snapshots" || cur() != "hetzner" || eventCount(e, EventCloudProvider) != 1 {
		t.Fatalf("enregistrement : %d %q", r.StatusCode, cur())
	}
	if choose(tok[1], "hetzner"); eventCount(e, EventCloudProvider) != 1 {
		t.Fatal("même hébergeur : événement en double")
	}
	_, body = e.get(t, "/admin/cloud-snapshots")
	for _, want := range []string{"data-cloud-status", `data-cloud-access="no"`, `data-cloud-automatic="no"`, "data-cloud-steps", "data-cloud-tabs",
		`href="/admin/hetzner/settings"`, `href="/admin/hetzner/snapshots"`, `name="cloud" value="hetzner" class="form-check-input" checked>`,
		`data-confirm="Change the hosting provider? The automatic snapshots of Hetzner stop`} {
		if !strings.Contains(body, want) {
			t.Fatalf("Hetzner sans accès, absent : %q", want)
		}
	}
	if strings.Contains(body, "data-cloud-create") {
		t.Fatal("création proposée sans accès")
	}
	// Accès et instantanés automatiques réglés : plus d'étapes, création proposée.
	sp := cloud.SpecFor(e.p.CloudSpecs, "hetzner")
	if _, _, err := e.p.Cloud.SaveCredential(ctx, sp, []string{"Zq81LmP0aaRT55kdLmQpWe7tYuIoPa12XcVbNm34KlJhGfDsAa98QwErTyUiEmgZ"}); err != nil {
		t.Fatal(err)
	}
	if err := e.p.Cloud.SaveAutomatic(ctx, sp, true, 12, 7); err != nil {
		t.Fatal(err)
	}
	_, body = e.get(t, "/admin/cloud-snapshots")
	for _, want := range []string{`data-cloud-access="yes"`, `data-cloud-automatic="yes"`, "Every Twelve Hours", `href="/admin/hetzner/snapshot/create" data-cloud-create`} {
		if !strings.Contains(body, want) {
			t.Fatalf("Hetzner réglé, absent : %q", want)
		}
	}
	if strings.Contains(body, "data-cloud-steps") {
		t.Fatal("étapes restantes alors que tout est réglé")
	}
	// Pages de l'hébergeur : même en-tête et onglets ; un enregistrement revient sur la page.
	_, body = e.get(t, "/admin/hetzner/settings")
	for _, want := range []string{"Cloud Snapshots", "data-cloud-tabs", `href="/admin/cloud-snapshots"`, `<span class="badge badge-primary">Hetzner</span>`} {
		if !strings.Contains(body, want) {
			t.Fatalf("page des réglages, absent : %q", want)
		}
	}
	resp, _ = e.postForm(t, "/admin/hetzner/settings", url.Values{"admin_hetzner_snapshots_settings[_token]": {formToken(t, body, "admin_hetzner_snapshots_settings")},
		"admin_hetzner_snapshots_settings[frequency]": {"24"}, "admin_hetzner_snapshots_settings[retentionPeriod]": {"7"}, "return": {"settings"}})
	if resp.StatusCode != 302 || resp.Header.Get("Location") != "/admin/hetzner/settings" {
		t.Fatalf("retour après enregistrement : %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	// Retour à « None ».
	if choose(tok[1], ""); cur() != "" || eventCount(e, EventCloudProvider) != 2 {
		t.Fatalf("retour à aucun hébergeur : %q", cur())
	}
}
