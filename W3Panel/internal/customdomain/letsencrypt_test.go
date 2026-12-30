package customdomain

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/certs"
	"w3panel/internal/secret"
	"w3panel/internal/system"
	"w3panel/internal/tlsconf"
)

const leDomain = "panel.example.com"

// fakeCA : autorité ACME de test ; fail : domaine → message de validation refusée.
type fakeCA struct {
	fail     map[string]string
	notAfter time.Time
}

func (f fakeCA) Order(_ context.Context, domains []string) (*certs.Order, error) {
	o := &certs.Order{}
	for _, d := range domains {
		o.Challenges = append(o.Challenges, certs.Challenge{Domain: d, Token: "acmetoken", KeyAuth: "acmetoken.key"})
	}
	return o, nil
}
func (f fakeCA) Validate(context.Context, *certs.Order) map[string]string { return f.fail }
func (f fakeCA) Finalize(_ context.Context, _ *certs.Order, csrDER []byte) ([][]byte, error) {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, err
	}
	_, caPEM, _ := tlsconf.SelfSigned([]string{"ca.test"}, time.Hour, time.Now())
	ca, _ := certs.ParsePrivateKey(string(caPEM))
	notAfter := f.notAfter
	if notAfter.IsZero() {
		notAfter = time.Now().AddDate(0, 0, 90)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), DNSNames: csr.DNSNames, NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, csr.PublicKey, ca)
	return [][]byte{der}, err
}

// leFixture : service prêt pour Let's Encrypt : DNS qui résout, jeton servi (le serveur
// répond le dernier élément de l'adresse), certificat servi = dernier certificat écrit.
func leFixture(t *testing.T, ca fakeCA) *fixture {
	t.Helper()
	f := newFixture(t)
	f.run.Responses = map[string]system.FakeResponse{}
	f.s.Vhost = filepath.Join(f.dir, "w3panel-panel-domain.conf")
	f.s.ChallengeRoot = filepath.Join(f.dir, "acme")
	f.s.PanelPort = 8443
	f.s.ServedWait = time.Millisecond
	f.s.Certs = &certs.Manager{DB: f.db, Run: f.run, Now: time.Now, KeyBits: 2048, Cipher: testCipher(),
		NewIssuer: func(bool, crypto.Signer) certs.Issuer { return ca }}
	f.s.LookupHost = func(context.Context, string) ([]string, error) { return []string{"203.0.113.5"}, nil }
	f.s.HTTPGet = func(_ context.Context, url string) (int, string, error) { return 200, path.Base(url), nil }
	f.s.LocalGet = func(_ context.Context, _, p string) (int, string, error) { return 200, path.Base(p), nil }
	f.s.LocalWait = 50 * time.Millisecond
	f.s.ServedLeaf = func(context.Context, string, string) ([]byte, error) {
		pemCert, _, ok := written(f.run.Snapshot(), f.s.CertFile)
		if !ok {
			return nil, errors.New("aucun certificat")
		}
		leaf, err := certs.ParseCertificate(pemCert)
		if err != nil {
			return nil, err
		}
		return leaf.Raw, nil
	}
	return f
}

// lines : commandes résumées (libellé et dernier argument), dans l'ordre.
func lines(f *fixture) []string {
	var out []string
	for _, c := range f.run.Snapshot() {
		last := ""
		if len(c.Args) > 0 {
			last = c.Args[len(c.Args)-1]
		}
		out = append(out, c.Name+" "+last)
	}
	return out
}

func indexOf(list []string, prefix string) int {
	for i, l := range list {
		if strings.HasPrefix(l, prefix) {
			return i
		}
	}
	return -1
}

// Parcours complet : vhost du port 80 (défis depuis la racine dédiée, redirection vers le port
// du panneau), nginx -t puis rechargement, contrôle par jeton, émission, installation comme
// certificat du domaine, vérification du certificat servi, source enregistrée.
func TestEnableLetsEncrypt(t *testing.T) {
	f := leFixture(t, fakeCA{})
	reloaded := 0
	f.s.Reload = func() { reloaded++ }
	os.WriteFile(f.s.Vhost, []byte("vhost précédent\n"), 0o644) // présent (renouvellement, changement de domaine)
	if err := f.s.EnableLetsEncrypt(ctx, leDomain); err != nil {
		t.Fatal(err)
	}
	calls := f.run.Snapshot()
	vhost, vcmd, ok := written(calls, f.s.Vhost)
	if !ok || vcmd.As != system.AsRoot {
		t.Fatalf("vhost non écrit en root : %+v", vcmd)
	}
	for _, want := range []string{"listen 80;", "listen [::]:80;", "server_name " + leDomain + ";", "location ^~ /.well-known/acme-challenge/ {",
		"root " + f.s.ChallengeRoot + ";", "return 301 https://" + leDomain + ":8443$request_uri;",
		// G-092 : https://<domaine> redirigé vers le port du panneau, avec le certificat du domaine.
		"listen 443 ssl http2;", "listen [::]:443 ssl http2;", "ssl_certificate " + f.s.CertFile + ";", "ssl_certificate_key " + f.s.KeyFile + ";"} {
		if !strings.Contains(vhost, want) {
			t.Errorf("vhost : %q absent :\n%s", want, vhost)
		}
	}
	if strings.Contains(vhost, "proxy_pass") || strings.Contains(vhost, "fastcgi_pass") {
		t.Error("le panneau ne doit jamais passer par nginx")
	}
	// Avant l'émission (certificat pas encore là), pas de port 443 : nginx refuserait.
	for _, c := range calls {
		if c.Name == "écriture de "+filepath.Base(f.s.Vhost) {
			if strings.Contains(string(c.Stdin), "listen 443") {
				t.Fatal("port 443 écrit avant le certificat")
			}
			break
		}
	}
	l := lines(f)
	test, reload, token, key, cert := indexOf(l, "nginx -t"), indexOf(l, "systemctl reload nginx"), indexOf(l, "écriture de w3panel-check-"),
		indexOf(l, "écriture de custom-domain.key"), indexOf(l, "écriture de custom-domain.crt")
	if test < 0 || reload < test || token < reload || key < token || cert < key {
		t.Fatalf("ordre des étapes :\n%s", strings.Join(l, "\n"))
	}
	if indexOf(l, "écriture de acmetoken") < 0 {
		t.Fatal("défi ACME non déposé")
	}
	if indexOf(l, "rm "+f.s.Vhost) >= 0 {
		t.Fatal("vhost du port 80 retiré : il sert les défis du renouvellement")
	}
	if _, kcmd, _ := written(calls, f.s.KeyFile); !strings.Contains(strings.Join(kcmd.Args, " "), "-m 600") {
		t.Errorf("clé privée : %v", kcmd.Args)
	}
	if config(t, f, ConfigKey) != leDomain || config(t, f, ConfigSourceKey) != SourceLetsEncrypt || reloaded != 1 {
		t.Fatalf("réglages : %q %q, rechargements %d", config(t, f, ConfigKey), config(t, f, ConfigSourceKey), reloaded)
	}
	if src, _ := f.s.Source(ctx); src != SourceLetsEncrypt {
		t.Fatalf("source lue : %q", src)
	}
	// Seuls les fichiers du domaine sont écrits : jamais le certificat de l'adresse IP.
	for _, c := range calls {
		if strings.HasPrefix(c.Name, "écriture de ") {
			name := strings.TrimPrefix(c.Name, "écriture de ")
			if name != "w3panel-panel-domain.conf" && name != "custom-domain.key" && name != "custom-domain.crt" && name != "motd" && name != "acmetoken" && !strings.HasPrefix(name, "w3panel-check-") {
				t.Errorf("fichier inattendu écrit : %s", name)
			}
		}
	}
}

// Échecs avant l'émission : rien d'enregistré, vhost retiré (ou précédent remis), pas de
// demande à Let's Encrypt quand le domaine n'aboutit pas à ce serveur.
func TestEnableLetsEncryptFailures(t *testing.T) {
	t.Run("DNS", func(t *testing.T) {
		f := leFixture(t, fakeCA{})
		f.s.LookupHost = func(context.Context, string) ([]string, error) {
			return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
		}
		if err := f.s.EnableLetsEncrypt(ctx, leDomain); !errors.Is(err, ErrDNS) || len(f.run.Snapshot()) != 0 {
			t.Fatalf("%v, %d commandes", err, len(f.run.Snapshot()))
		}
	})
	t.Run("autre serveur", func(t *testing.T) {
		f := leFixture(t, fakeCA{})
		asked := 0
		f.s.HTTPGet = func(context.Context, string) (int, string, error) { asked++; return 520, "", nil }
		err := f.s.EnableLetsEncrypt(ctx, leDomain)
		l := lines(f)
		if !errors.Is(err, ErrNotThisServer) || !strings.Contains(err.Error(), "HTTP 520") || indexOf(l, "écriture de acmetoken") >= 0 || indexOf(l, "rm "+f.s.Vhost) < 0 || config(t, f, ConfigKey) != "" {
			t.Fatalf("%v :\n%s", err, strings.Join(l, "\n"))
		}
		// Redemandé, mais un nombre borné de fois : un domaine qui pointe ailleurs est refusé.
		if asked != selfCheckAttempts {
			t.Errorf("contrôle par Internet : %d demandes, attendu %d", asked, selfCheckAttempts)
		}
	})
	t.Run("ancien processus de nginx encore à l'écoute", func(t *testing.T) {
		// Course vue à l'installation sur une Ubuntu 26.04 (20 nov. 2026) : le contrôle local
		// réussit du premier coup (nouveau processus), la requête venue d'Internet tombe sur un
		// ancien processus sans le vhost (444, soit 520 derrière Cloudflare). Le jeton est
		// redemandé : le domaine est mis en service au lieu d'être refusé.
		f := leFixture(t, fakeCA{})
		asked := 0
		f.s.HTTPGet = func(_ context.Context, u string) (int, string, error) {
			asked++
			if asked < 3 {
				return 520, "", nil
			}
			return 200, path.Base(u), nil
		}
		if err := f.s.EnableLetsEncrypt(ctx, leDomain); err != nil {
			t.Fatalf("%v :\n%s", err, strings.Join(lines(f), "\n"))
		}
		if asked != 3 || config(t, f, ConfigKey) != leDomain {
			t.Errorf("%d demandes, domaine %q", asked, config(t, f, ConfigKey))
		}
	})
	t.Run("nginx pas encore rechargé", func(t *testing.T) {
		// Course vue sur la VM : les premiers essais locaux tombent sur un ancien processus de nginx
		// (444, aucune réponse) ; le contrôle par Internet n'est lancé qu'une fois le jeton servi.
		f := leFixture(t, fakeCA{})
		f.s.LocalWait = 5 * time.Second
		tries, external := 0, 0
		f.s.LocalGet = func(_ context.Context, host, p string) (int, string, error) {
			if host != leDomain {
				t.Errorf("en-tête Host : %q", host)
			}
			if tries++; tries < 3 {
				return 0, "", errors.New("EOF")
			}
			return 200, path.Base(p), nil
		}
		f.s.HTTPGet = func(_ context.Context, u string) (int, string, error) {
			if tries < 3 {
				t.Error("contrôle par Internet lancé avant que nginx serve le jeton")
			}
			external++
			return 200, path.Base(u), nil
		}
		if err := f.s.EnableLetsEncrypt(ctx, leDomain); err != nil || tries != 3 || external != 1 {
			t.Fatalf("%v, %d essais locaux, %d par Internet", err, tries, external)
		}
	})
	t.Run("nginx ne sert pas le jeton", func(t *testing.T) {
		f := leFixture(t, fakeCA{})
		f.s.LocalGet = func(context.Context, string, string) (int, string, error) { return 403, "Forbidden", nil }
		external := false
		f.s.HTTPGet = func(context.Context, string) (int, string, error) { external = true; return 200, "", nil }
		err := f.s.EnableLetsEncrypt(ctx, leDomain)
		if !errors.Is(err, ErrNginxNotServing) || !strings.Contains(err.Error(), "HTTP 403") || external || indexOf(lines(f), "rm "+f.s.Vhost) < 0 {
			t.Fatalf("%v, contrôle par Internet %v", err, external)
		}
	})
	t.Run("contrôle impossible (NAT)", func(t *testing.T) {
		f := leFixture(t, fakeCA{})
		f.s.HTTPGet = func(context.Context, string) (int, string, error) { return 0, "", errors.New("connection timed out") }
		if err := f.s.EnableLetsEncrypt(ctx, leDomain); err != nil {
			t.Fatalf("demande non tentée : %v", err)
		}
	})
	t.Run("nginx -t refusé", func(t *testing.T) {
		f := leFixture(t, fakeCA{})
		f.run.Responses["nginx -t"] = system.FakeResponse{Err: errors.New("exit status 1"), Result: system.Result{Stderr: []byte("nginx: [emerg] unexpected end of file")}}
		err := f.s.EnableLetsEncrypt(ctx, leDomain)
		if !errors.Is(err, ErrNginx) || !strings.Contains(err.Error(), "unexpected end of file") || indexOf(lines(f), "rm "+f.s.Vhost) < 0 {
			t.Fatalf("%v :\n%s", err, strings.Join(lines(f), "\n"))
		}
	})
	t.Run("nom déjà servi par nginx", func(t *testing.T) {
		f := leFixture(t, fakeCA{})
		f.run.Responses["nginx -t"] = system.FakeResponse{Result: system.Result{Stderr: []byte(`nginx: [warn] conflicting server name "` + leDomain + `" on 0.0.0.0:80, ignored`)}}
		if err := f.s.EnableLetsEncrypt(ctx, leDomain); !errors.Is(err, ErrNginx) {
			t.Fatalf("conflit de nom accepté : %v", err)
		}
	})
	t.Run("validation refusée, vhost précédent remis", func(t *testing.T) {
		f := leFixture(t, fakeCA{fail: map[string]string{leDomain: "Invalid response from http://panel.example.com/.well-known/acme-challenge/acmetoken: 404"}})
		os.WriteFile(f.s.Vhost, []byte("ancien vhost\n"), 0o644)
		err := f.s.EnableLetsEncrypt(ctx, leDomain)
		if err == nil || !strings.Contains(err.Error(), "Let's Encrypt could not issue the certificate") || !strings.Contains(err.Error(), "404") {
			t.Fatalf("%v", err)
		}
		if got, _, _ := written(f.run.Snapshot(), f.s.Vhost); got != "ancien vhost\n" {
			t.Fatalf("vhost précédent non remis : %q", got)
		}
		if config(t, f, ConfigKey) != "" {
			t.Fatal("domaine enregistré malgré l'échec")
		}
	})
}

// G-092 : redirection du port 443 refusée par nginx : le domaine reste en service (port 8443,
// vhost du port 80 remis), sans erreur.
func TestRedirectRefusedKeepsDomain(t *testing.T) {
	f := leFixture(t, fakeCA{})
	os.WriteFile(f.s.Vhost, []byte("vhost du port 80\n"), 0o644) // tel qu'écrit avant l'émission
	tests := 0
	f.run.OnRun = func(c system.Cmd) {
		if c.Name == "nginx -t" {
			if tests++; tests == 2 { // vhost avec le port 443
				f.run.Responses["nginx -t"] = system.FakeResponse{Err: errors.New("exit status 1"), Result: system.Result{Stderr: []byte("cannot load certificate")}}
			}
		}
	}
	if err := f.s.EnableLetsEncrypt(ctx, leDomain); err != nil {
		t.Fatalf("domaine refusé pour un échec de la redirection : %v", err)
	}
	if got, _, _ := written(f.run.Snapshot(), f.s.Vhost); got != "vhost du port 80\n" {
		t.Fatalf("vhost du port 80 non remis : %q", got)
	}
	if config(t, f, ConfigSourceKey) != SourceLetsEncrypt {
		t.Fatal("domaine non enregistré")
	}
}

// Certificat émis et installé mais pas encore servi (panneau rechargé périodiquement, depuis
// wpanelctl) : ErrNotServedYet, réglages enregistrés.
func TestEnableLetsEncryptNotServedYet(t *testing.T) {
	f := leFixture(t, fakeCA{})
	f.s.ServedLeaf = func(context.Context, string, string) ([]byte, error) { return []byte("autre"), nil }
	if err := f.s.EnableLetsEncrypt(ctx, leDomain); !errors.Is(err, ErrNotServedYet) {
		t.Fatalf("%v", err)
	}
	if config(t, f, ConfigSourceKey) != SourceLetsEncrypt {
		t.Fatal("réglages non enregistrés")
	}
}

// Passer à un certificat auto-signé ou retirer le domaine retire le vhost du port 80.
func TestOtherSourcesRemoveVhost(t *testing.T) {
	for _, step := range []string{"self-signed", "disable"} {
		f := leFixture(t, fakeCA{})
		os.WriteFile(f.s.Vhost, []byte("vhost\n"), 0o644)
		var err error
		if step == "self-signed" {
			err = f.s.EnableSelfSigned(ctx, leDomain)
		} else {
			err = f.s.Disable(ctx)
		}
		if err != nil || indexOf(lines(f), "rm "+f.s.Vhost) < 0 {
			t.Fatalf("%s : vhost gardé (%v) :\n%s", step, err, strings.Join(lines(f), "\n"))
		}
	}
}

// Renouvellement : à RenewDays jours ou moins, nouvelle émission ; sinon rien ; échec :
// notification ; autres sources : rien.
func TestRenewLetsEncrypt(t *testing.T) {
	setup := func(t *testing.T, ca fakeCA, daysLeft int) *fixture {
		f := leFixture(t, ca)
		c := issued(t, []string{leDomain}, f.now.AddDate(0, 0, daysLeft))
		os.WriteFile(f.s.CertFile, []byte(c.FullChain()), 0o644)
		f.db.Exec(`INSERT INTO config ("key", value) VALUES (?, ?), (?, ?)`, ConfigKey, leDomain, ConfigSourceKey, SourceLetsEncrypt)
		return f
	}
	f := setup(t, fakeCA{}, 60)
	if done, err := f.s.Renew(ctx); done || err != nil || len(f.run.Snapshot()) != 0 {
		t.Fatalf("renouvelé trop tôt : %v %v", done, err)
	}
	f = setup(t, fakeCA{}, 20)
	if done, err := f.s.Renew(ctx); !done || err != nil || indexOf(lines(f), "écriture de custom-domain.crt") < 0 {
		t.Fatalf("non renouvelé : %v %v", done, err)
	}
	// Redirection du port 443 gardée pendant l'émission et réécrite ensuite (nginx relit le
	// nouveau certificat).
	var vhosts []string
	for _, c := range f.run.Snapshot() {
		if c.Name == "écriture de "+filepath.Base(f.s.Vhost) {
			vhosts = append(vhosts, string(c.Stdin))
		}
	}
	if len(vhosts) != 2 || !strings.Contains(vhosts[0], "listen 443") || !strings.Contains(vhosts[1], "listen 443") {
		t.Fatalf("vhosts du renouvellement : %d", len(vhosts))
	}
	f = setup(t, fakeCA{fail: map[string]string{leDomain: "timeout"}}, 5)
	if done, err := f.s.Renew(ctx); done || err == nil {
		t.Fatalf("échec non signalé : %v %v", done, err)
	}
	var subject string
	var severity int
	f.db.QueryRow(`SELECT subject, severity FROM notification ORDER BY id DESC LIMIT 1`).Scan(&subject, &severity)
	if !strings.Contains(subject, "could not be renewed") || severity == 0 {
		t.Fatalf("notification : %q %d", subject, severity)
	}
	f = setup(t, fakeCA{}, 5)
	f.db.Exec(`UPDATE config SET value = ? WHERE "key" = ?`, SourceImported, ConfigSourceKey)
	if done, err := f.s.Renew(ctx); done || err != nil || len(f.run.Snapshot()) != 0 {
		t.Fatalf("certificat importé renouvelé : %v %v", done, err)
	}
}

// Vhost du port 80 accepté par un vrai nginx (ignoré sans nginx). Le port 80 est remplacé par
// un port libre (nginx -t ouvre les sockets d'écoute).
func TestVhostConfigPassesNginx(t *testing.T) {
	const nginx = "/usr/sbin/nginx"
	if _, err := os.Stat(nginx); err != nil {
		t.Skip("nginx absent")
	}
	dir := t.TempDir()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	l2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsPort := l2.Addr().(*net.TCPAddr).Port
	l2.Close()
	crt, key, _ := tlsconf.SelfSigned([]string{leDomain}, time.Hour, time.Now())
	os.WriteFile(filepath.Join(dir, "cd.crt"), crt, 0o644)
	os.WriteFile(filepath.Join(dir, "cd.key"), key, 0o600)
	// Port 443 sur un port libre, sans http2 (option de listen déconseillée par les nginx récents,
	// L218 ; la même que celle du serveur par défaut en production).
	vhost := strings.NewReplacer("listen 80;", fmt.Sprintf("listen 127.0.0.1:%d;", port), "listen [::]:80;", "",
		"listen 443 ssl http2;", fmt.Sprintf("listen 127.0.0.1:%d ssl;", tlsPort), "listen [::]:443 ssl http2;", "").
		Replace(VhostConfig(leDomain, filepath.Join(dir, "acme"), 8443, filepath.Join(dir, "cd.crt"), filepath.Join(dir, "cd.key")))
	if !strings.Contains(vhost, "ssl_certificate "+filepath.Join(dir, "cd.crt")) {
		t.Fatal("bloc 443 absent")
	}
	os.MkdirAll(filepath.Join(dir, "tmp"), 0o755)
	conf := fmt.Sprintf("pid %[1]s/nginx.pid;\nerror_log stderr;\nevents {}\nhttp {\n  access_log off;\n  client_body_temp_path %[1]s/tmp/body;\n  proxy_temp_path %[1]s/tmp/proxy;\n  fastcgi_temp_path %[1]s/tmp/fastcgi;\n  uwsgi_temp_path %[1]s/tmp/uwsgi;\n  scgi_temp_path %[1]s/tmp/scgi;\n%[2]s}\n", dir, vhost)
	os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte(conf), 0o644)
	out, err := exec.Command(nginx, "-t", "-e", "stderr", "-p", dir+"/", "-c", filepath.Join(dir, "nginx.conf")).CombinedOutput()
	if err != nil || strings.Contains(string(out), "[warn]") {
		t.Fatalf("nginx -t : %v\n%s", err, out)
	}
}

// testCipher : chiffreur des essais (secret applicatif fixe).
func testCipher() *secret.Cipher {
	c, _ := secret.New([]byte("app-secret"))
	return c
}
