package acmedns

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

var ctx = context.Background()

const (
	txt1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	txt2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	txt3 = "ccccccccccccccccccccccccccccccccccccccccccc"
)

func newStore(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetConfig(Config{Zone: "Auth.Example.TEST.", Addresses: []string{"192.0.2.10", "2001:db8::10", "192.0.2.10"}}); err != nil {
		t.Fatal(err)
	}
	return s, path
}

// G-191 : comptes ACME-DNS : mot de passe haché, contrôle des identifiants et du sous-domaine,
// valeur TXT d'un défi seulement, deux valeurs gardées, état relu après redémarrage, retrait.
func TestStoreAccounts(t *testing.T) {
	s, path := newStore(t)
	cfg := s.Config()
	if cfg.Zone != "auth.example.test" || cfg.NS != "ns.auth.example.test" || strings.Join(cfg.Addresses, ",") != "192.0.2.10,2001:db8::10" {
		t.Fatalf("configuration : %+v", cfg)
	}
	reg, err := s.Register()
	if err != nil || reg.FullDomain != reg.Subdomain+".auth.example.test" || len(reg.Password) != 40 {
		t.Fatalf("inscription : %+v %v", reg, err)
	}
	b, _ := os.ReadFile(path)
	if strings.Contains(string(b), reg.Password) {
		t.Fatal("mot de passe en clair dans l'état")
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Fatalf("droits de l'état : %v", st.Mode())
	}
	for name, err := range map[string]error{
		"mot de passe faux":  s.Update(reg.Username, "faux", reg.Subdomain, txt1),
		"compte inconnu":     s.Update("inconnu", reg.Password, reg.Subdomain, txt1),
		"autre sous-domaine": s.Update(reg.Username, reg.Password, "autre", txt1),
		"TXT trop court":     s.Update(reg.Username, reg.Password, reg.Subdomain, "abc"),
		"TXT avec guillemet": s.Update(reg.Username, reg.Password, reg.Subdomain, strings.Repeat("a", 42)+`"`),
	} {
		if err == nil {
			t.Errorf("%s : accepté", name)
		}
	}
	for _, v := range []string{txt1, txt2, txt3} {
		if err := s.Update(reg.Username, reg.Password, reg.Subdomain, v); err != nil {
			t.Fatal(err)
		}
	}
	if got, ok := s.TXT(reg.Subdomain); !ok || strings.Join(got, ",") != txt2+","+txt3 {
		t.Fatalf("TXT gardés : %v", got)
	}
	// Redémarrage : état relu.
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := s2.TXT(reg.Subdomain); strings.Join(got, ",") != txt2+","+txt3 || s2.Config().Zone != "auth.example.test" || s2.Serial() != s.Serial() {
		t.Fatalf("après redémarrage : %v %+v", got, s2.Config())
	}
	if err := s2.Update(reg.Username, reg.Password, reg.Subdomain, txt1); err != nil {
		t.Fatal("identifiants perdus au redémarrage")
	}
	if err := s2.Delete(reg.Username); err != nil {
		t.Fatal(err)
	}
	if _, ok := s2.TXT(reg.Subdomain); ok || len(s2.Accounts()) != 0 {
		t.Fatal("compte non retiré")
	}
	// Configuration refusée.
	for _, c := range []Config{
		{Zone: "localhost", Addresses: []string{"192.0.2.1"}},
		{Zone: "auth.example.test", NS: "ns.other.test", Addresses: []string{"192.0.2.1"}},
		{Zone: "auth.example.test", Addresses: []string{"10.0.0.1"}},
		{Zone: "auth.example.test", Addresses: []string{"127.0.0.1"}},
		{Zone: "auth.example.test"},
		{Zone: "auth..example.test", Addresses: []string{"192.0.2.1"}},
	} {
		if _, err := s2.SetConfig(c); err == nil {
			t.Errorf("%+v acceptée", c)
		}
	}
}

func question(t *testing.T, name string, qt dnsmessage.Type, mod func(*dnsmessage.Header)) []byte {
	t.Helper()
	h := dnsmessage.Header{ID: 4242, RecursionDesired: true}
	if mod != nil {
		mod(&h)
	}
	b := dnsmessage.NewBuilder(nil, h)
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: qt, Class: dnsmessage.ClassINET})
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func parsed(t *testing.T, msg []byte) *Answer {
	t.Helper()
	a, err := parseAnswer(msg, 4242)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// Réponses DNS : sommet (SOA, NS), serveur de noms (A, AAAA), TXT d'un compte, NXDOMAIN,
// refus hors zone, jamais de récursion, ANY vide, opération inconnue, troncature UDP.
func TestAnswers(t *testing.T) {
	s, _ := newStore(t)
	reg, _ := s.Register()
	s.Update(reg.Username, reg.Password, reg.Subdomain, txt1)
	s.Update(reg.Username, reg.Password, reg.Subdomain, txt2)
	fqdn := reg.Subdomain + ".auth.example.test."

	a := parsed(t, s.Answer(question(t, strings.ToUpper(fqdn), dnsmessage.TypeTXT, nil), true))
	if a.RCode != dnsmessage.RCodeSuccess || !a.Authority || strings.Join(a.TXT, ",") != txt1+","+txt2 {
		t.Fatalf("TXT : %+v", a)
	}
	if a := parsed(t, s.Answer(question(t, "auth.example.test.", dnsmessage.TypeNS, nil), true)); strings.Join(a.NS, ",") != "ns.auth.example.test" {
		t.Fatalf("NS : %+v", a)
	}
	if a := parsed(t, s.Answer(question(t, "ns.auth.example.test.", dnsmessage.TypeA, nil), true)); strings.Join(a.A, ",") != "192.0.2.10" {
		t.Fatalf("A : %+v", a)
	}
	if a := parsed(t, s.Answer(question(t, "ns.auth.example.test.", dnsmessage.TypeAAAA, nil), true)); strings.Join(a.A, ",") != "2001:db8::10" {
		t.Fatalf("AAAA : %+v", a)
	}
	if a := parsed(t, s.Answer(question(t, "inconnu.auth.example.test.", dnsmessage.TypeTXT, nil), true)); a.RCode != dnsmessage.RCodeNameError || !a.Authority {
		t.Fatalf("nom inconnu : %+v", a)
	}
	if a := parsed(t, s.Answer(question(t, "x."+fqdn, dnsmessage.TypeTXT, nil), true)); a.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("sous-nom d'un compte : %+v", a)
	}
	// Hors zone : refus, pas de récursion (RA jamais posé).
	for _, n := range []string{"example.test.", "google.com.", "evilauth.example.test."} {
		msg := s.Answer(question(t, n, dnsmessage.TypeA, nil), true)
		var p dnsmessage.Parser
		h, _ := p.Start(msg)
		if h.RCode != dnsmessage.RCodeRefused || h.RecursionAvailable || h.Authoritative {
			t.Errorf("%s : %+v", n, h)
		}
	}
	if a := parsed(t, s.Answer(question(t, fqdn, dnsmessage.TypeALL, nil), true)); len(a.TXT) != 0 || a.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("ANY : %+v", a)
	}
	if a := parsed(t, s.Answer(question(t, fqdn, dnsmessage.TypeTXT, func(h *dnsmessage.Header) { h.OpCode = 2 }), true)); a.RCode != dnsmessage.RCodeNotImplemented {
		t.Fatalf("opération : %+v", a)
	}
	if s.Answer([]byte{1, 2, 3}, true) != nil {
		t.Fatal("message illisible : réponse envoyée")
	}
	// Réponse reçue (pas une question) : ignorée.
	if s.Answer(question(t, fqdn, dnsmessage.TypeTXT, func(h *dnsmessage.Header) { h.Response = true }), true) != nil {
		t.Fatal("réponse à une réponse")
	}
	// Zone vide : tout est refusé.
	empty, _ := Open(filepath.Join(t.TempDir(), "s.json"))
	if a := parsed(t, empty.Answer(question(t, fqdn, dnsmessage.TypeTXT, nil), true)); a.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("sans zone : %+v", a)
	}
}

func freePort(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	_, port, _ := net.SplitHostPort(pc.LocalAddr().String())
	return port
}

// Échanges réels en UDP et en TCP, puis arrêt.
func TestServeDNS(t *testing.T) {
	s, _ := newStore(t)
	reg, _ := s.Register()
	s.Update(reg.Username, reg.Password, reg.Subdomain, txt1)
	// LP-AUDIT-207 : le port libre en UDP peut être pris en TCP par un autre essai avant que le
	// serveur ne l'ouvre ; ServeDNS rend alors une erreur aussitôt : nouvel essai sur un autre
	// port (5 au plus), au lieu d'un échec intermittent.
	var (
		server string
		a      *Answer
		err    error
		done   chan error
		cancel context.CancelFunc
	)
	for attempt := 0; attempt < 5; attempt++ {
		port := freePort(t)
		var dctx context.Context
		dctx, cancel = context.WithCancel(ctx)
		done = make(chan error, 1)
		go func() {
			done <- s.ServeDNS(dctx, []string{"127.0.0.1"}, port, slog.New(slog.NewTextHandler(io.Discard, nil)))
		}()
		server = net.JoinHostPort("127.0.0.1", port)
		stopped := false
	poll:
		for i := 0; i < 100; i++ {
			select {
			case <-done:
				stopped = true // port pris : autre port
				break poll
			default:
			}
			if a, err = Query(ctx, server, reg.FullDomain, dnsmessage.TypeTXT); err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if err == nil && !stopped {
			break
		}
		cancel()
	}
	if err != nil || strings.Join(a.TXT, ",") != txt1 {
		t.Fatalf("UDP : %+v %v", a, err)
	}
	var d net.Dialer
	req := question(t, reg.FullDomain+".", dnsmessage.TypeTXT, nil)
	resp, err := exchange(ctx, &d, "tcp", server, req)
	if err != nil || strings.Join(parsed(t, resp).TXT, ",") != txt1 {
		t.Fatalf("TCP : %v", err)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("arrêt du DNS")
	}
}

// API sur socket : inscription, publication, refus, configuration, comptes, retrait.
func TestAPI(t *testing.T) {
	s, _ := newStore(t)
	changed := 0
	srv := httptest.NewUnstartedServer(s.Handler(func(Config) { changed++ }))
	sock := filepath.Join(t.TempDir(), "api.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv.Listener = ln
	srv.Start()
	defer srv.Close()
	c := NewClient(sock)
	if err := c.Health(ctx); err != nil {
		t.Fatal(err)
	}
	reg, err := c.Register(ctx)
	if err != nil || reg.Username == "" || !strings.HasSuffix(reg.FullDomain, ".auth.example.test") {
		t.Fatalf("inscription : %+v %v", reg, err)
	}
	if err := c.Update(ctx, reg.Username, reg.Password, reg.Subdomain, txt1); err != nil {
		t.Fatal(err)
	}
	if err := c.Update(ctx, reg.Username, "faux", reg.Subdomain, txt2); err == nil || !strings.Contains(err.Error(), "forbidden") {
		t.Fatalf("mot de passe faux : %v", err)
	}
	if _, err := c.SetConfig(ctx, Config{Zone: "auth.example.test", Addresses: []string{"10.1.1.1"}}); err == nil {
		t.Fatal("adresse privée acceptée")
	}
	cfg, err := c.SetConfig(ctx, Config{Zone: "acme.example.test", Addresses: []string{"192.0.2.20"}})
	if err != nil || cfg.NS != "ns.acme.example.test" || changed != 1 {
		t.Fatalf("configuration : %+v %v %d", cfg, err, changed)
	}
	if _, err := c.SetConfig(ctx, cfg); err != nil || changed != 1 {
		t.Fatal("configuration identique : écoute rouverte")
	}
	accts, err := c.Accounts(ctx)
	if err != nil || len(accts) != 1 || accts[0].TXTCount != 1 {
		t.Fatalf("comptes : %+v %v", accts, err)
	}
	if err := c.Delete(ctx, reg.Username); err != nil {
		t.Fatal(err)
	}
	if accts, _ := c.Accounts(ctx); len(accts) != 0 {
		t.Fatal("compte non retiré")
	}
	resp, err := c.HTTP.Post(c.Base+"/update", "application/json", strings.NewReader("{"))
	if err != nil || resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("JSON invalide : %v %v", resp, err)
	}
	// Serveur arrêté : erreur explicite.
	if err := NewClient(filepath.Join(t.TempDir(), "absent.sock")).Health(ctx); err == nil || !strings.Contains(err.Error(), "w3panel-acmedns") {
		t.Fatalf("serveur absent : %v", err)
	}
}
