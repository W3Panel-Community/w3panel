package certs

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
)

// fakeAutoDNS : serveur ACME-DNS simulé (publication, lecture).
type fakeAutoDNS struct {
	mu        sync.Mutex
	txt       map[string][]string
	fail      error
	invisible bool
	published int
}

func (a *fakeAutoDNS) Publish(_ context.Context, _ int64, record, value string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fail != nil {
		return a.fail
	}
	a.published++
	a.txt[record] = append(a.txt[record], value)
	if n := len(a.txt[record]); n > 2 {
		a.txt[record] = a.txt[record][n-2:]
	}
	return nil
}

func (a *fakeAutoDNS) Visible(_ context.Context, _ int64, record string, values []string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, v := range values {
		if a.invisible || !slices.Contains(a.txt[record], v) {
			return errors.New("TXT absent du serveur")
		}
	}
	return nil
}

// autoSetup : autorité simulée qui valide un défi DNS-01 seulement si la valeur attendue est
// publiée sur le serveur ACME-DNS simulé.
func autoSetup(t *testing.T, f *fixture) (*fakeACME, *fakeAutoDNS) {
	t.Helper()
	_, prod := acmeSetup(t, f, nil)
	auto := &fakeAutoDNS{txt: map[string][]string{}}
	prod.dnsCheck = func(domain, token string) error {
		auto.mu.Lock()
		defer auto.mu.Unlock()
		if !slices.Contains(auto.txt[DNSRecordName(domain)], expectedTXT(t, f, token)) {
			return errors.New("Incorrect TXT record")
		}
		return nil
	}
	f.m.AutoDNS = auto
	return prod, auto
}

// G-191 : émission par ACME-DNS, joker compris : deux valeurs publiées au même nom, validation,
// installation, méthode enregistrée ; sans serveur configuré, refus avant toute commande.
func TestIssueAutoDNS(t *testing.T) {
	f := setup(t)
	prod, auto := autoSetup(t, f)
	domains, _ := CleanDomainsDNS([]string{"example.com", "*.example.com"})
	uid, err := f.m.IssueAutoDNS(ctx, f.site, domains)
	if err != nil || uid != f.activeUID(t, "www.example.com") || prod.issued != 1 || prod.dnsAccepted != 2 {
		t.Fatalf("émission : %v %q (émis %d, défis %d)", err, uid, prod.issued, prod.dnsAccepted)
	}
	if got := auto.txt["_acme-challenge.example.com"]; len(got) != 2 || auto.published != 2 {
		t.Fatalf("TXT publiés : %v", got)
	}
	var challenge, certPEM string
	f.db.QueryRow(`SELECT COALESCE(challenge_type, ''), certificate FROM certificate WHERE uid = ?`, uid).Scan(&challenge, &certPEM)
	if challenge != ChallengeACMEDNS || strings.Join(Domains(certPEM), ",") != "example.com,*.example.com" {
		t.Fatalf("certificat : %q %v", challenge, Domains(certPEM))
	}
	f.m.AutoDNS = nil
	if _, err := f.m.IssueAutoDNS(ctx, f.site, domains); !errors.Is(err, ErrNoAutoDNS) || prod.issued != 1 {
		t.Fatalf("sans ACME-DNS : %v", err)
	}
}

// Publication impossible ou TXT pas servis : rien n'est envoyé à l'autorité.
func TestIssueAutoDNSPublishFailure(t *testing.T) {
	f := setup(t)
	prod, auto := autoSetup(t, f)
	auto.fail = errors.New("serveur arrêté")
	if _, err := f.m.IssueAutoDNS(ctx, f.site, []string{"example.com"}); !errors.Is(err, ErrAutoDNSNotSet) || prod.dnsAccepted != 0 {
		t.Fatalf("publication refusée : %v (défis %d)", err, prod.dnsAccepted)
	}
	auto.fail, auto.invisible = nil, true
	old := AutoDNSVisibleWait
	AutoDNSVisibleWait = 0
	defer func() { AutoDNSVisibleWait = old }()
	if _, err := f.m.IssueAutoDNS(ctx, f.site, []string{"example.com"}); !errors.Is(err, ErrAutoDNSNotSet) || prod.dnsAccepted != 0 || prod.issued != 0 {
		t.Fatalf("TXT pas servis : %v (défis %d)", err, prod.dnsAccepted)
	}
}

// Renouvellement sans intervention : rien avant 30 jours ; à 30 jours, en place (même uid),
// joker compris ; échec : avertissement, retenté, critique à 7 jours ; renouvellement
// immédiat (API) par le même chemin.
func TestRenewAutoDNS(t *testing.T) {
	f := setup(t)
	prod, auto := autoSetup(t, f)
	domains, _ := CleanDomainsDNS([]string{"example.com", "*.example.com"})
	uid, err := f.m.IssueAutoDNS(ctx, f.site, domains)
	if err != nil {
		t.Fatal(err)
	}
	if res, err := f.m.RenewAll(ctx); err != nil || len(res) != 0 {
		t.Fatalf("à 90 jours : %+v %v", res, err)
	}
	f.now = f.now.AddDate(0, 0, 65)
	prod.expires = f.now.AddDate(0, 0, 7)
	prod.valid = map[string]bool{} // nouvelles autorisations : défis à publier
	res, err := f.m.RenewAll(ctx)
	if err != nil || len(res) != 1 || res[0].Err != nil || prod.issued != 2 || f.activeUID(t, "www.example.com") != uid {
		t.Fatalf("à 25 jours : %+v %v (émis %d)", res, err, prod.issued)
	}
	var challenge string
	f.db.QueryRow(`SELECT COALESCE(challenge_type, '') FROM certificate WHERE uid = ?`, uid).Scan(&challenge)
	if challenge != ChallengeACMEDNS || f.count(t, `SELECT COUNT(*) FROM notification`) != 0 {
		t.Fatalf("après renouvellement : %q", challenge)
	}
	// Serveur ACME-DNS arrêté (le certificat de l'autorité simulée est encore à 25 jours) :
	// avertissement, puis critique près de l'échéance.
	prod.valid = map[string]bool{}
	auto.fail = errors.New("serveur arrêté")
	if res, err := f.m.RenewAll(ctx); err != nil || len(res) != 1 || res[0].Err == nil || f.count(t, `SELECT COUNT(*) FROM notification WHERE severity = 2`) != 1 {
		t.Fatalf("échec : %+v %v", res, err)
	}
	f.now = f.now.AddDate(0, 0, 20)
	prod.expires = f.now.AddDate(0, 0, 7)
	if _, err := f.m.RenewAll(ctx); err != nil || f.count(t, `SELECT COUNT(*) FROM notification WHERE severity = 3 AND message LIKE '%ACME-DNS%'`) != 1 {
		t.Fatalf("rappel critique : %v", err)
	}
	// Renouvellement immédiat (API) : même chemin.
	auto.fail = nil
	prod.valid = map[string]bool{}
	if err := f.m.RenewSite(ctx, f.reload(t, "www.example.com")); err != nil || prod.issued != 3 {
		t.Fatalf("RenewSite : %v (émis %d)", err, prod.issued)
	}
}
