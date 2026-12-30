package panel

import (
	"context"
	"crypto"
	"errors"
	"html"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"w3panel/internal/acmedns"
	"w3panel/internal/certs"
	"w3panel/internal/customdomain"
)

// panelDNSCA : autorité simulée par DNS-01 pour le domaine du panneau (valeurs TXT de 43
// caractères, seules acceptées par le serveur ACME-DNS) ; compte les validations.
type panelDNSCA struct {
	panelCA
	validated *int
}

func (panelDNSCA) OrderDNS(_ context.Context, domains []string) (*certs.DNSOrderData, error) {
	o := &certs.DNSOrderData{URL: "https://acme.test/order/1", Expires: time.Now().Add(7 * 24 * time.Hour)}
	for i, d := range domains {
		o.Challenges = append(o.Challenges, certs.DNSChallenge{Domain: d, Record: certs.DNSRecordName(d), Value: strings.Repeat(string(rune('k'+i)), 43)})
	}
	return o, nil
}

func (c panelDNSCA) ValidateDNS(context.Context, []certs.DNSChallenge) map[string]string {
	*c.validated++
	return nil
}

func (c panelDNSCA) FinalizeOrder(ctx context.Context, _ string, csr []byte) ([][]byte, error) {
	return c.Finalize(ctx, nil, csr)
}

// G-193 : certificat Let's Encrypt du domaine du panneau par DNS-01 automatique (ACME-DNS).
// Serveur ACME-DNS désactivé : avertissement, rien d'enregistré ; premier enregistrement :
// compte créé, CNAME à créer affiché, rien d'enregistré ; CNAME vu : émission, publication,
// audit, badge ; renouvellement par la tâche quotidienne ; changement de domaine : ancien
// compte retiré de la base et du serveur.
func TestAdminSettingsCustomDomainDNS(t *testing.T) {
	e, run := customDomainEnv(t, true)
	cd := e.p.CustomDomain
	dir := t.TempDir()
	cd.Vhost, cd.ChallengeRoot, cd.PanelPort, cd.ServedWait = filepath.Join(dir, "vhost.conf"), filepath.Join(dir, "acme"), 8443, time.Millisecond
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
	ts := startACMEDNS(t, e)
	validated := 0
	cd.Certs = &certs.Manager{DB: e.p.DB, Run: run, Now: time.Now, KeyBits: 2048, Cipher: testCipher(), AutoDNS: e.p.ACMEDNS,
		NewIssuer: func(bool, crypto.Signer) certs.Issuer { return panelDNSCA{validated: &validated} }}
	ctx := context.Background()
	form := map[string]string{"domainName": "panel.example.com", "certificateSource": customdomain.SourceLetsEncryptDNS}

	_, body := e.get(t, "/admin/settings")
	for _, want := range []string{`<option value="letsencrypt-dns">`, `data-show-values="letsencrypt-dns"`, "data-acmedns-disabled"} {
		if !strings.Contains(body, want) {
			t.Errorf("page : %q absent", want)
		}
	}
	if code, _, body := submitCustomDomain(t, e, form); code != 200 || !strings.Contains(html.UnescapeString(body), acmedns.ErrDisabled.Error()) {
		t.Fatalf("serveur désactivé : %d", code)
	}
	if v, _ := e.p.configValue(ctx, customdomain.ConfigKey); v != "" {
		t.Fatal("domaine enregistré sans serveur ACME-DNS")
	}

	if _, err := ts.store.SetConfig(acmedns.Config{Zone: "auth.example.net", Addresses: []string{"192.0.2.53"}}); err != nil {
		t.Fatal(err)
	}
	acmedns.SaveSettings(ctx, e.p.DB, acmedns.Settings{Enabled: true, Config: ts.store.Config()})
	code, _, body := submitCustomDomain(t, e, form)
	accts, _ := e.p.ACMEDNS.Accounts(ctx, acmedns.PanelOwner)
	if code != 200 || len(accts) != 1 || accts[0].Record != "_acme-challenge.panel.example.com" || !strings.HasSuffix(accts[0].FullDomain, ".auth.example.net") {
		t.Fatalf("préparation : %d %+v", code, accts)
	}
	for _, want := range []string{"Create the CNAME record shown below", "data-cname-missing", accts[0].FullDomain, `<option value="letsencrypt-dns" selected`} {
		if !strings.Contains(body, want) {
			t.Errorf("CNAME à créer : %q absent", want)
		}
	}
	if v, _ := e.p.configValue(ctx, customdomain.ConfigKey); v != "" || validated != 0 {
		t.Fatalf("enregistré ou validé sans CNAME (%d validations)", validated)
	}
	// Nouvel essai sans CNAME : pas de second compte.
	submitCustomDomain(t, e, form)
	if again, _ := e.p.ACMEDNS.Accounts(ctx, acmedns.PanelOwner); len(again) != 1 || len(ts.store.Accounts()) != 1 {
		t.Fatal("compte recréé")
	}
	// Le compte du panneau n'est pas un compte orphelin pour Prune.
	if n, err := e.p.ACMEDNS.Prune(ctx); err != nil || n != 0 {
		t.Fatalf("Prune : %d %v", n, err)
	}

	ts.delegate(accts[0].Record, accts[0].FullDomain)
	if _, loc, _ := submitCustomDomain(t, e, form); loc != "/admin/settings" {
		t.Fatalf("émission : redirection %q", loc)
	}
	if src, _ := cd.Source(ctx); src != customdomain.SourceLetsEncryptDNS || validated != 1 {
		t.Fatalf("source %q, %d validations", src, validated)
	}
	if v, _ := ts.store.TXT(accts[0].Subdomain); len(v) != 1 {
		t.Fatalf("TXT publiés : %v", v)
	}
	var ev string
	e.p.DB.QueryRow(`SELECT event_data FROM event WHERE event_name = ?`, customdomain.EventEnable).Scan(&ev)
	if !strings.Contains(ev, `"certificate":"letsencrypt-dns"`) {
		t.Fatalf("audit : %q", ev)
	}
	if _, body := e.get(t, "/admin/settings"); !strings.Contains(body, "Let&#39;s Encrypt (DNS)") && !strings.Contains(body, "Let's Encrypt (DNS)") || !strings.Contains(body, "data-cname-ok") {
		t.Fatal("badge ou CNAME vu absents")
	}

	// Renouvellement (tâche quotidienne) : même chemin, sans intervention.
	if renewed, err := cd.Renew(ctx); err != nil || !renewed || validated != 2 {
		t.Fatalf("renouvellement : %v %v (%d validations)", renewed, err, validated)
	}

	// Autre domaine, auto-signé : l'ancien compte est retiré de la base et du serveur.
	if _, loc, _ := submitCustomDomain(t, e, map[string]string{"domainName": "cp.example.com", "certificateSource": customdomain.SourceSelfSigned}); loc != "/admin/settings" {
		t.Fatalf("auto-signé : %q", loc)
	}
	if left, _ := e.p.ACMEDNS.Accounts(ctx, acmedns.PanelOwner); len(left) != 0 || len(ts.store.Accounts()) != 0 {
		t.Fatalf("ancien compte gardé : %d en base, %d sur le serveur", len(left), len(ts.store.Accounts()))
	}
}
