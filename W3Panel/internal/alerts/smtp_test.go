package alerts

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"mime"
	"net"
	"net/http/httptest"
	"net/smtp"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeSMTP : serveur SMTP minimal de test (EHLO, STARTTLS, AUTH PLAIN, MAIL, RCPT, DATA,
// QUIT), en TLS dès la connexion (implicit) ou avec STARTTLS (offerStartTLS).
type fakeSMTP struct {
	ln            net.Listener
	cert          tls.Certificate
	pool          *x509.CertPool
	implicit      bool
	offerStartTLS bool
	mu            sync.Mutex
	auth          string // identifiants reçus (décodés ; LOGIN : « nom\x00mot de passe »)
	authOffer     string // mécanismes annoncés (vide : « PLAIN »)
	authMech      string // mécanisme reçu (PLAIN, LOGIN)
	from          string
	rcpt          []string
	data          string
	tlsUsed       bool
	authInClear   bool
}

// newFakeSMTP démarre le serveur sur 127.0.0.1 avec le certificat d'un serveur httptest.
func newFakeSMTP(t *testing.T, implicit, offerStartTLS bool) *fakeSMTP {
	t.Helper()
	ts := httptest.NewUnstartedServer(nil)
	ts.StartTLS() // certificat de test pour 127.0.0.1
	cert := ts.TLS.Certificates[0]
	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())
	ts.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSMTP{ln: ln, cert: cert, pool: pool, implicit: implicit, offerStartTLS: offerStartTLS}
	t.Cleanup(func() { ln.Close() })
	go f.serve()
	return f
}

// port renvoie le port d'écoute.
func (f *fakeSMTP) port() int { return f.ln.Addr().(*net.TCPAddr).Port }

// serve accepte les connexions.
func (f *fakeSMTP) serve() {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		go f.handle(c)
	}
}

// handle mène le dialogue SMTP d'une connexion.
func (f *fakeSMTP) handle(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	secure := false
	if f.implicit {
		tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{f.cert}})
		if tc.Handshake() != nil {
			return
		}
		c, secure = tc, true
	}
	r := bufio.NewReader(c)
	w := func(s string) { c.Write([]byte(s + "\r\n")) }
	w("220 fake ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		cmd := strings.ToUpper(strings.SplitN(line, " ", 2)[0])
		switch cmd {
		case "EHLO", "HELO":
			f.mu.Lock()
			offer := f.authOffer
			f.mu.Unlock()
			if offer == "" {
				offer = "PLAIN"
			}
			ext := []string{"250-fake", "250-AUTH " + offer}
			if f.offerStartTLS && !secure {
				ext = append(ext, "250-STARTTLS")
			}
			ext = append(ext, "250 8BITMIME")
			w(strings.Join(ext, "\r\n"))
		case "STARTTLS":
			w("220 go ahead")
			tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{f.cert}})
			if tc.Handshake() != nil {
				return
			}
			c, secure = tc, true
			r = bufio.NewReader(c)
		case "AUTH":
			parts := strings.Fields(line)
			mech := strings.ToUpper(parts[1])
			var got string
			if mech == "LOGIN" {
				// Questions volontairement autres que « Username: » et « Password: ».
				var answers []string
				for _, q := range []string{"VXNlcg==", "UGFzcw=="} {
					w("334 " + q)
					l, err := r.ReadString('\n')
					if err != nil {
						return
					}
					dec, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(l))
					answers = append(answers, string(dec))
				}
				got = strings.Join(answers, "\x00")
			} else {
				dec, _ := base64.StdEncoding.DecodeString(parts[len(parts)-1])
				got = string(dec)
			}
			f.mu.Lock()
			f.auth, f.authMech = got, mech
			f.authInClear = !secure
			f.mu.Unlock()
			w("235 ok")
		case "MAIL":
			f.mu.Lock()
			f.from, f.tlsUsed = line, secure
			f.mu.Unlock()
			w("250 ok")
		case "RCPT":
			f.mu.Lock()
			f.rcpt = append(f.rcpt, line)
			f.mu.Unlock()
			w("250 ok")
		case "DATA":
			w("354 go")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			f.mu.Lock()
			f.data = b.String()
			f.mu.Unlock()
			w("250 queued")
		case "QUIT":
			w("221 bye")
			return
		default:
			w("502 unknown")
		}
	}
}

// config renvoie la configuration d'envoi vers ce serveur.
func (f *fakeSMTP) config(security string) SMTPConfig {
	return SMTPConfig{Host: "127.0.0.1", Port: f.port(), Security: security, User: "alerts", Password: "pa55word",
		From: "panel@example.test", Recipients: []string{"ops@example.test", "oncall@example.test"}}
}

// Contrat : STARTTLS exigé puis AUTH PLAIN chiffrée ; un destinataire par RCPT ; sujet
// encodé et nettoyé (aucune injection d'en-tête par le sujet d'une notification).
func TestMailerStartTLS(t *testing.T) {
	f := newFakeSMTP(t, false, true)
	m := &Mailer{TLSConfig: &tls.Config{RootCAs: f.pool}, Timeout: 3 * time.Second}
	a := Alert{Severity: 2, Subject: "Certificate renewal failed\r\nBcc: victim@example.test", Message: "line1\nline2 é", Time: time.Date(2026, 11, 15, 9, 0, 0, 0, time.UTC), Host: "srv1"}
	if err := m.Send(context.Background(), f.config(SecurityStartTLS), a); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.tlsUsed || f.authInClear || f.auth != "\x00alerts\x00pa55word" {
		t.Fatalf("TLS %v, AUTH en clair %v, %q", f.tlsUsed, f.authInClear, f.auth)
	}
	if f.from != "MAIL FROM:<panel@example.test>" && !strings.HasPrefix(f.from, "MAIL FROM:<panel@example.test>") {
		t.Error(f.from)
	}
	if len(f.rcpt) != 2 || !strings.Contains(f.rcpt[1], "<oncall@example.test>") {
		t.Error(f.rcpt)
	}
	var subject string
	headers, _, _ := strings.Cut(f.data, "\r\n\r\n")
	for _, l := range strings.Split(headers, "\r\n") {
		if strings.HasPrefix(strings.ToLower(l), "bcc:") {
			t.Errorf("en-tête injecté : %q", l)
		}
		if v, ok := strings.CutPrefix(l, "Subject: "); ok {
			subject, _ = new(mime.WordDecoder).DecodeHeader(v)
		}
	}
	if subject != "[Warning] Certificate renewal failed  Bcc: victim@example.test" {
		t.Errorf("sujet %q", subject)
	}
	if !strings.Contains(f.data, "Content-Transfer-Encoding: quoted-printable") || !strings.Contains(f.data, "Host: srv1") || !strings.Contains(f.data, "line2 =C3=A9") {
		t.Errorf("message :\n%s", f.data)
	}
}

// Contrat : jamais d'envoi en clair : un serveur sans STARTTLS est refusé avant AUTH ; un
// certificat non reconnu est refusé.
func TestMailerRefusesPlaintextAndUnknownCert(t *testing.T) {
	f := newFakeSMTP(t, false, false)
	m := &Mailer{TLSConfig: &tls.Config{RootCAs: f.pool}, Timeout: 3 * time.Second}
	err := m.Send(context.Background(), f.config(SecurityStartTLS), Alert{Subject: "x", Time: time.Now()})
	if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatal(err)
	}
	f.mu.Lock()
	if f.auth != "" || f.data != "" {
		t.Fatal("identifiants ou message envoyés en clair")
	}
	f.mu.Unlock()
	g := newFakeSMTP(t, false, true)
	if err := (&Mailer{Timeout: 3 * time.Second}).Send(context.Background(), g.config(SecurityStartTLS), Alert{Subject: "x", Time: time.Now()}); err == nil {
		t.Fatal("certificat non vérifié")
	}
	if err := m.Send(context.Background(), SMTPConfig{Host: "127.0.0.1", Port: f.port(), Security: "none", From: "a@b.test", Recipients: []string{"c@d.test"}}, Alert{}); err == nil {
		t.Fatal("mode sans chiffrement accepté")
	}
}

// Contrat : TLS dès la connexion (port 465) ; délai borné face à un serveur muet.
func TestMailerImplicitTLSAndTimeout(t *testing.T) {
	f := newFakeSMTP(t, true, false)
	m := &Mailer{TLSConfig: &tls.Config{RootCAs: f.pool}, Timeout: 3 * time.Second}
	if err := m.Send(context.Background(), f.config(SecurityTLS), Alert{Subject: "x", Message: "y", Time: time.Now()}); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	if !f.tlsUsed || f.data == "" {
		t.Fatal("message non reçu en TLS")
	}
	f.mu.Unlock()
	mute, _ := net.Listen("tcp", "127.0.0.1:0")
	defer mute.Close()
	go func() {
		c, err := mute.Accept()
		if err == nil {
			time.Sleep(3 * time.Second)
			c.Close()
		}
	}()
	start := time.Now()
	cfg := SMTPConfig{Host: "127.0.0.1", Port: mute.Addr().(*net.TCPAddr).Port, Security: SecurityStartTLS, From: "a@b.test", Recipients: []string{"c@d.test"}}
	err := (&Mailer{Timeout: 300 * time.Millisecond}).Send(context.Background(), cfg, Alert{})
	if err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("délai non borné : %v %s", err, time.Since(start))
	}
	// Message clair (essai VM : « use of closed network connection » seul).
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "no answer from the server within 300ms") {
		t.Errorf("message : %v", err)
	}
}

// G-307 : choix du mécanisme d'authentification d'après le réglage et la liste du serveur.
func TestChooseAuth(t *testing.T) {
	for _, c := range []struct{ setting, offered, want string }{
		{"", "PLAIN LOGIN", AuthPlain}, {AuthAuto, "LOGIN PLAIN", AuthPlain}, {AuthAuto, "LOGIN", AuthLogin},
		{AuthAuto, "login cram-md5", AuthLogin}, {AuthAuto, "CRAM-MD5", AuthPlain}, {AuthAuto, "", AuthPlain},
		{AuthLogin, "PLAIN", AuthLogin}, {AuthPlain, "LOGIN", AuthPlain},
	} {
		if got := chooseAuth(c.setting, c.offered); got != c.want {
			t.Errorf("chooseAuth(%q, %q) = %q, attendu %q", c.setting, c.offered, got, c.want)
		}
	}
}

// G-307 : envoi authentifié par LOGIN (choisi, ou automatique quand le serveur n'annonce que
// LOGIN) et par PLAIN, toujours après STARTTLS ; le mot de passe ne part jamais en clair.
func TestSendAuthMechanisms(t *testing.T) {
	for _, c := range []struct{ setting, offer, wantMech, wantAuth string }{
		{AuthLogin, "PLAIN LOGIN", "LOGIN", "alerts\x00pa55word"},
		{AuthAuto, "LOGIN", "LOGIN", "alerts\x00pa55word"},
		{AuthAuto, "PLAIN LOGIN", "PLAIN", "\x00alerts\x00pa55word"},
		{AuthPlain, "LOGIN PLAIN", "PLAIN", "\x00alerts\x00pa55word"},
	} {
		f := newFakeSMTP(t, false, true)
		f.mu.Lock()
		f.authOffer = c.offer
		f.mu.Unlock()
		m := &Mailer{TLSConfig: &tls.Config{RootCAs: f.pool}, Timeout: 3 * time.Second}
		cfg := SMTPConfig{Host: "127.0.0.1", Port: f.port(), Security: SecurityStartTLS, User: "alerts", Password: "pa55word", Auth: c.setting,
			From: "panel@example.test", Recipients: []string{"ops@example.test"}}
		if err := m.Send(context.Background(), cfg, Alert{Severity: 3, Subject: "s", Message: "m", Time: time.Now(), Host: "h"}); err != nil {
			t.Fatalf("%s / %s : %v", c.setting, c.offer, err)
		}
		f.mu.Lock()
		mech, auth, clear := f.authMech, f.auth, f.authInClear
		f.mu.Unlock()
		if mech != c.wantMech || auth != c.wantAuth || clear {
			t.Errorf("%s / %s : mécanisme %q, identifiants %q, en clair %v", c.setting, c.offer, mech, auth, clear)
		}
	}
}

// LOGIN refusé sans TLS, comme PLAIN.
func TestLoginAuthRequiresTLS(t *testing.T) {
	a := &loginAuth{user: "u", password: "p", host: "mail.example.test"}
	if _, _, err := a.Start(&smtp.ServerInfo{Name: "mail.example.test", TLS: false}); err == nil {
		t.Fatal("LOGIN sans TLS accepté")
	}
	if _, _, err := a.Start(&smtp.ServerInfo{Name: "autre.example.test", TLS: true}); err == nil {
		t.Fatal("LOGIN vers un autre nom accepté")
	}
	if mech, _, err := a.Start(&smtp.ServerInfo{Name: "mail.example.test", TLS: true}); err != nil || mech != "LOGIN" {
		t.Fatal(mech, err)
	}
	if _, err := a.Next([]byte("x"), true); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Next([]byte("x"), true); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Next([]byte("x"), true); err == nil {
		t.Fatal("troisième question acceptée")
	}
}
