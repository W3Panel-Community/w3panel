package certs

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/acme"

	"w3panel/internal/site"
)

// fakeZone : TXT publiés par l'utilisateur, vus par deux serveurs faisant autorité ;
// lagging : serveur qui ne voit encore rien.
type fakeZone struct {
	mu      sync.Mutex
	txt     map[string][]string
	lagging string
}

func newZone() *fakeZone { return &fakeZone{txt: map[string][]string{}} }

func (z *fakeZone) lookup() DNSLookup {
	return DNSLookup{
		NameServers: func(context.Context, string) ([]string, error) {
			return []string{"ns1.example.net", "ns2.example.net"}, nil
		},
		LookupTXT: func(_ context.Context, server, fqdn string) ([]string, error) {
			z.mu.Lock()
			defer z.mu.Unlock()
			values := z.txt[fqdn]
			if server == z.lagging || len(values) == 0 {
				return nil, &net.DNSError{Err: "no such host", Name: fqdn, IsNotFound: true}
			}
			return values, nil
		},
	}
}

// publish publie les TXT des défis, comme l'utilisateur chez son fournisseur DNS.
func (z *fakeZone) publish(chals []DNSChallenge) {
	z.mu.Lock()
	defer z.mu.Unlock()
	for _, c := range chals {
		z.txt[c.Record] = append(z.txt[c.Record], c.Value)
	}
}

// expectedTXT : valeur TXT d'un jeton pour la clé du compte du panneau (RFC 8555 §8.4).
func expectedTXT(t *testing.T, f *fixture, token string) string {
	t.Helper()
	key, err := f.m.AccountKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	v, err := (&acme.Client{Key: key}).DNS01ChallengeRecord(token)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestCleanDomainsDNS(t *testing.T) {
	got, err := CleanDomainsDNS([]string{" Example.com", "*.Example.com", "example.com", ""})
	if err != nil || strings.Join(got, ",") != "example.com,*.example.com" {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range []string{"*", "*.", "*.*.example.com", "a.*.example.com", "*example.com", "*.com_"} {
		if _, err := CleanDomainsDNS([]string{bad}); err == nil {
			t.Errorf("%q accepté", bad)
		}
	}
	if _, err := CleanDomains([]string{"*.example.com"}); err == nil {
		t.Error("joker accepté en HTTP-01")
	}
	if DNSRecordName("*.example.com") != "_acme-challenge.example.com" || DNSRecordName("a.example.com") != "_acme-challenge.a.example.com" {
		t.Error("nom de l'enregistrement")
	}
}

// Parcours complet : commande (joker compris), TXT affichés, refus tant qu'ils ne sont pas
// visibles sur tous les serveurs faisant autorité (rien envoyé à l'autorité), puis
// validation, émission et installation ; méthode enregistrée, commande retirée.
func TestDNSOrderFlow(t *testing.T) {
	f := setup(t)
	_, prod := acmeSetup(t, f, nil)
	zone := newZone()
	f.m.DNS = zone.lookup()
	domains, _ := CleanDomainsDNS([]string{"example.com", "*.example.com"})
	o, err := f.m.StartDNSOrder(ctx, f.site, domains)
	if err != nil {
		t.Fatal(err)
	}
	if o.Status != DNSOrderPending || o.URL == "" || !o.ExpiresAt.After(f.now) || strings.Join(o.Domains, ",") != "example.com,*.example.com" || len(o.Challenges) != 2 {
		t.Fatalf("commande : %+v", o)
	}
	names := map[string]bool{}
	for _, c := range o.Challenges {
		names[c.Domain] = true
		if c.Record != "_acme-challenge.example.com" || c.Value != expectedTXT(t, f, c.Token) {
			t.Fatalf("défi %+v", c)
		}
	}
	if !names["example.com"] || !names["*.example.com"] {
		t.Fatalf("noms des défis : %v", names)
	}
	if again, _ := f.m.DNSOrder(ctx, f.site); again == nil || again.ID != o.ID || len(again.Challenges) != 2 {
		t.Fatal("commande non relue")
	}

	if _, st, err := f.m.ValidateDNSOrder(ctx, f.site); !errors.Is(err, ErrDNSNotVisible) || len(st) != 2 || st[0].Visible || prod.dnsAccepted != 0 {
		t.Fatalf("TXT absents : %v %+v (défis envoyés : %d)", err, st, prod.dnsAccepted)
	}
	zone.publish(o.Challenges)
	zone.lagging = "ns2.example.net"
	if _, st, err := f.m.ValidateDNSOrder(ctx, f.site); !errors.Is(err, ErrDNSNotVisible) || !strings.Contains(st[0].Detail, "ns2.example.net") || prod.dnsAccepted != 0 {
		t.Fatalf("un serveur en retard : %v %+v", err, st)
	}
	zone.lagging = ""
	uid, st, err := f.m.ValidateDNSOrder(ctx, f.site)
	if err != nil || !AllVisible(st) || uid != f.activeUID(t, "www.example.com") || prod.dnsAccepted != 2 || prod.issued != 1 {
		t.Fatalf("validation : %v %q (défis %d, émis %d)", err, uid, prod.dnsAccepted, prod.issued)
	}
	var challenge, certPEM string
	f.db.QueryRow(`SELECT COALESCE(challenge_type, ''), certificate FROM certificate WHERE uid = ?`, uid).Scan(&challenge, &certPEM)
	if challenge != ChallengeDNS01 || strings.Join(Domains(certPEM), ",") != "example.com,*.example.com" {
		t.Fatalf("certificat : méthode %q, noms %v", challenge, Domains(certPEM))
	}
	if f.count(t, `SELECT COUNT(*) FROM w3panel_dns_order`) != 0 {
		t.Fatal("commande gardée après l'émission")
	}
}

// Refus de l'autorité : commande invalide (message gardé), plus rien n'est tenté avec elle ;
// une nouvelle demande la remplace.
func TestDNSOrderRefused(t *testing.T) {
	f := setup(t)
	_, prod := acmeSetup(t, f, nil)
	prod.dnsCheck = func(string, string) error { return errors.New("Incorrect TXT record") }
	zone := newZone()
	f.m.DNS = zone.lookup()
	o, err := f.m.StartDNSOrder(ctx, f.site, []string{"example.com"})
	if err != nil {
		t.Fatal(err)
	}
	zone.publish(o.Challenges)
	var ve ValidationError
	if _, _, err := f.m.ValidateDNSOrder(ctx, f.site); !errors.As(err, &ve) || !strings.Contains(err.Error(), "Incorrect TXT record") {
		t.Fatalf("refus : %v", err)
	}
	if o, _ = f.m.DNSOrder(ctx, f.site); o.Status != DNSOrderInvalid || !strings.Contains(o.LastError, "Incorrect TXT record") {
		t.Fatalf("commande après refus : %+v", o)
	}
	accepted := prod.dnsAccepted
	if _, _, err := f.m.ValidateDNSOrder(ctx, f.site); !errors.Is(err, ErrDNSOrderInvalid) || prod.dnsAccepted != accepted || prod.issued != 0 {
		t.Fatalf("commande invalide relancée : %v", err)
	}
	if o2, err := f.m.StartDNSOrder(ctx, f.site, []string{"example.com"}); err != nil || o2.Status != DNSOrderPending || f.count(t, `SELECT COUNT(*) FROM w3panel_dns_order`) != 1 {
		t.Fatalf("nouvelle demande : %v", err)
	}
}

// Isolation entre sites (comptes) : la commande d'un site n'est ni lue, ni validée, ni
// abandonnée par un autre.
func TestDNSOrderIsolation(t *testing.T) {
	f := setup(t)
	acmeSetup(t, f, nil)
	f.m.DNS = newZone().lookup()
	other := f.addSite(t, "other.org", "other", "other.org")
	if _, err := f.m.StartDNSOrder(ctx, f.site, []string{"example.com"}); err != nil {
		t.Fatal(err)
	}
	if o, err := f.m.DNSOrder(ctx, other); o != nil || err != nil {
		t.Fatalf("commande d'un autre site lue : %+v %v", o, err)
	}
	if _, _, err := f.m.ValidateDNSOrder(ctx, other); !errors.Is(err, ErrNoDNSOrder) {
		t.Fatalf("validation par un autre site : %v", err)
	}
	f.m.CancelDNSOrder(ctx, other)
	if f.count(t, `SELECT COUNT(*) FROM w3panel_dns_order WHERE site_id = ?`, f.site.ID) != 1 {
		t.Fatal("commande retirée par un autre site")
	}
	f.m.CancelDNSOrder(ctx, f.site)
	if f.count(t, `SELECT COUNT(*) FROM w3panel_dns_order`) != 0 {
		t.Fatal("abandon")
	}
}

// Commande expirée chez l'autorité : refusée sans rien envoyer.
func TestDNSOrderExpired(t *testing.T) {
	f := setup(t)
	_, prod := acmeSetup(t, f, nil)
	zone := newZone()
	f.m.DNS = zone.lookup()
	o, err := f.m.StartDNSOrder(ctx, f.site, []string{"example.com"})
	if err != nil {
		t.Fatal(err)
	}
	zone.publish(o.Challenges)
	f.now = o.ExpiresAt.Add(time.Minute)
	if _, _, err := f.m.ValidateDNSOrder(ctx, f.site); !errors.Is(err, ErrDNSOrderExpired) || prod.dnsAccepted != 0 {
		t.Fatalf("commande expirée : %v", err)
	}
}

// Vérification par serveur : la valeur doit être renvoyée par chaque serveur faisant
// autorité ; un nom absent compte comme une valeur absente, une autre erreur est citée.
func TestCheckDNS(t *testing.T) {
	m := &Manager{}
	chals := []DNSChallenge{{Domain: "a.test", Record: "_acme-challenge.a.test", Value: "v1"}}
	answers := map[string]func() ([]string, error){}
	m.DNS = DNSLookup{
		NameServers: func(context.Context, string) ([]string, error) { return []string{"ns1", "ns2"}, nil },
		LookupTXT:   func(_ context.Context, server, _ string) ([]string, error) { return answers[server]() },
	}
	both := func(v []string, err error) {
		answers["ns1"] = func() ([]string, error) { return v, err }
		answers["ns2"] = func() ([]string, error) { return v, err }
	}
	both([]string{"autre", `"v1"`}, nil)
	if st := m.CheckDNS(ctx, chals); !st[0].Visible {
		t.Fatalf("valeur entre guillemets : %+v", st)
	}
	answers["ns2"] = func() ([]string, error) { return nil, &net.DNSError{IsNotFound: true} }
	if st := m.CheckDNS(ctx, chals); st[0].Visible || !strings.Contains(st[0].Detail, "ns2") {
		t.Fatalf("absente sur ns2 : %+v", st)
	}
	answers["ns2"] = func() ([]string, error) { return nil, errors.New("i/o timeout") }
	if st := m.CheckDNS(ctx, chals); st[0].Visible || !strings.Contains(st[0].Detail, "did not answer") {
		t.Fatalf("ns2 muet : %+v", st)
	}
	m.DNS.NameServers = func(context.Context, string) ([]string, error) {
		return nil, errors.New("No authoritative name server found for x.")
	}
	if st := m.CheckDNS(ctx, chals); st[0].Visible || !strings.Contains(st[0].Detail, "No authoritative name server") {
		t.Fatalf("zone introuvable : %+v", st)
	}
}

// fakeDNSServer répond aux questions TXT sur 127.0.0.1 (UDP) avec les valeurs de txt ;
// renvoie l'adresse et une fonction qui lit, sous verrou, le nombre de questions reçues.
func fakeDNSServer(t *testing.T, txt map[string][]string) (string, func() int) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	var mu sync.Mutex
	count := 0
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := buf[:n]
			// Nom de la question (étiquettes à partir de l'octet 12).
			i, labels := 12, []string{}
			for i < n && q[i] != 0 {
				l := int(q[i])
				labels = append(labels, string(q[i+1:i+1+l]))
				i += 1 + l
			}
			qend := i + 5 // zéro final, type, classe
			name := strings.Join(labels, ".")
			mu.Lock()
			count++
			mu.Unlock()
			values := txt[name]
			resp := make([]byte, 12)
			copy(resp, q[:2])
			binary.BigEndian.PutUint16(resp[2:], 0x8400|uint16(q[2]&1)<<8|0x0080) // QR, AA, RD recopié, RA
			binary.BigEndian.PutUint16(resp[4:], 1)
			binary.BigEndian.PutUint16(resp[6:], uint16(len(values)))
			if len(values) == 0 {
				binary.BigEndian.PutUint16(resp[2:], 0x8483) // NXDOMAIN
			}
			resp = append(resp, q[12:qend]...)
			for _, v := range values {
				resp = append(resp, 0xC0, 0x0C, 0, 16, 0, 1, 0, 0, 0, 60)
				resp = binary.BigEndian.AppendUint16(resp, uint16(len(v)+1))
				resp = append(resp, byte(len(v)))
				resp = append(resp, v...)
			}
			pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String(), func() int { mu.Lock(); defer mu.Unlock(); return count }
}

func TestLookupTXTQueriesTheGivenServer(t *testing.T) {
	addr, count := fakeDNSServer(t, map[string][]string{"_acme-challenge.example.com": {"premier", "second"}})
	got, err := lookupTXTAddr(ctx, addr, "_acme-challenge.example.com")
	if err != nil || strings.Join(got, ",") != "premier,second" || count() == 0 {
		t.Fatalf("%v %v (%d questions)", got, err, count())
	}
	var dnsErr *net.DNSError
	if _, err := lookupTXTAddr(ctx, addr, "_acme-challenge.absent.example.com"); !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
		t.Fatalf("nom absent : %v", err)
	}
}

// addDNSCertificate : certificat Let's Encrypt actif validé par DNS-01, expirant dans days jours.
func addDNSCertificate(t *testing.T, f *fixture, domains []string, days int) (uid string, id int64) {
	t.Helper()
	key, crt := f.ca.pair(t, domains, f.now.AddDate(0, 0, days))
	uid, err := f.m.addChallenge(ctx, f.site, site.CertLetsEncrypt, Cert{KeyPEM: key, CertPEM: crt}, false, ChallengeDNS01)
	if err != nil {
		t.Fatal(err)
	}
	f.db.QueryRow(`SELECT id FROM certificate WHERE uid = ?`, uid).Scan(&id)
	return uid, id
}

// Renouvellement d'un certificat DNS-01 avec joker : rien avant 30 jours ; à 30 jours,
// commande de renouvellement préparée (gardée d'un passage à l'autre), avertissement, puis
// rappel critique à 7 jours ; une fois les TXT publiés, renouvellement en place.
func TestRenewDNSWildcard(t *testing.T) {
	f := setup(t)
	_, prod := acmeSetup(t, f, nil)
	zone := newZone()
	f.m.DNS = zone.lookup()
	uid, id := addDNSCertificate(t, f, []string{"example.com", "*.example.com"}, 40)
	if res, err := f.m.RenewAll(ctx); err != nil || len(res) != 0 || f.count(t, `SELECT COUNT(*) FROM w3panel_dns_order`) != 0 {
		t.Fatalf("à 40 jours : %+v %v", res, err)
	}
	f.now = f.now.AddDate(0, 0, 15)
	prod.expires = f.now.AddDate(0, 0, 7)
	res, err := f.m.RenewAll(ctx)
	if err != nil || len(res) != 1 || !res[0].Pending || res[0].Err != nil || prod.issued != 0 {
		t.Fatalf("à 25 jours : %+v %v", res, err)
	}
	o, _ := f.m.DNSOrder(ctx, f.site)
	if o == nil || o.RenewCertificateID != id || strings.Join(o.Domains, ",") != "example.com,*.example.com" {
		t.Fatalf("commande de renouvellement : %+v", o)
	}
	if f.count(t, `SELECT COUNT(*) FROM notification WHERE severity = 2 AND subject LIKE '%must be renewed%'`) != 1 {
		t.Fatal("avertissement absent")
	}
	if _, err := f.m.RenewAll(ctx); err != nil {
		t.Fatal(err)
	}
	if o2, _ := f.m.DNSOrder(ctx, f.site); o2.ID != o.ID || f.count(t, `SELECT COUNT(*) FROM notification`) != 1 {
		t.Fatal("commande refaite ou notification répétée")
	}
	f.now = f.now.AddDate(0, 0, 20) // 5 jours de l'échéance, commande d'origine expirée
	prod.expires = f.now.AddDate(0, 0, 7)
	if _, err := f.m.RenewAll(ctx); err != nil {
		t.Fatal(err)
	}
	if f.count(t, `SELECT COUNT(*) FROM notification WHERE severity = 3 AND subject LIKE '%expires soon%'`) != 1 {
		t.Fatal("rappel critique absent")
	}
	if o2, _ := f.m.DNSOrder(ctx, f.site); o2.ID == o.ID {
		t.Fatal("commande expirée non refaite")
	}
	var oldExp time.Time
	f.db.QueryRow(`SELECT expires_at FROM certificate WHERE uid = ?`, uid).Scan(&oldExp)
	o, _ = f.m.DNSOrder(ctx, f.site)
	zone.publish(o.Challenges)
	got, _, err := f.m.ValidateDNSOrder(ctx, f.site)
	if err != nil || got != uid || f.activeUID(t, "www.example.com") != uid {
		t.Fatalf("renouvellement en place : %v %q", err, got)
	}
	var exp time.Time
	var challenge string
	f.db.QueryRow(`SELECT expires_at, COALESCE(challenge_type, '') FROM certificate WHERE uid = ?`, uid).Scan(&exp, &challenge)
	if !exp.After(oldExp) || challenge != ChallengeDNS01 || f.count(t, `SELECT COUNT(*) FROM certificate WHERE site_id = ?`, f.site.ID) != 2 {
		t.Fatalf("certificat renouvelé : %v %q", exp, challenge)
	}
}

// Sans joker : HTTP-01 tenté d'abord ; en cas d'échec, commande DNS-01 préparée ; dès que
// HTTP-01 réussit, certificat renouvelé (méthode HTTP-01) et commande retirée.
func TestRenewDNSWithoutWildcardTriesHTTP(t *testing.T) {
	f := setup(t)
	fail := map[string]string{"example.com": "Domain could not be validated, error message: 404"}
	_, prod := acmeSetup(t, f, fail)
	f.m.DNS = newZone().lookup()
	uid, _ := addDNSCertificate(t, f, []string{"example.com", "www.example.com"}, 20)
	res, err := f.m.RenewAll(ctx)
	if err != nil || len(res) != 1 || !res[0].Pending || f.count(t, `SELECT COUNT(*) FROM w3panel_dns_order`) != 1 {
		t.Fatalf("HTTP-01 en échec : %+v %v", res, err)
	}
	clear(fail)
	res, err = f.m.RenewAll(ctx)
	if err != nil || len(res) != 1 || res[0].Pending || res[0].Err != nil || prod.issued != 1 {
		t.Fatalf("HTTP-01 réussi : %+v %v", res, err)
	}
	var challenge string
	f.db.QueryRow(`SELECT COALESCE(challenge_type, '') FROM certificate WHERE uid = ?`, uid).Scan(&challenge)
	if challenge != "" || f.count(t, `SELECT COUNT(*) FROM w3panel_dns_order`) != 0 {
		t.Fatalf("méthode %q, commande gardée", challenge)
	}
}
