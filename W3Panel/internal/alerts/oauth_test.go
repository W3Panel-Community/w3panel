package alerts

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/smtp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	smtpServerInfoTLS = smtp.ServerInfo{Name: "h", TLS: true}
	itoa              = strconv.Itoa
)

// fakeTokenServer : fournisseur OAuth d'essai (adresse du jeton) ; rend access, et refresh s'il
// n'est pas vide ; status non 200 : erreur JSON.
type fakeTokenServer struct {
	srv     *httptest.Server
	mu      sync.Mutex
	forms   []map[string]string
	access  string
	refresh string
	status  int
}

func newTokenServer(t *testing.T) *fakeTokenServer {
	t.Helper()
	f := &fakeTokenServer{access: "ya29.access-1", status: http.StatusOK}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		got := map[string]string{"content-type": r.Header.Get("Content-Type")}
		for k := range r.PostForm {
			got[k] = r.PostForm.Get(k)
		}
		f.mu.Lock()
		f.forms = append(f.forms, got)
		status, access, refresh := f.status, f.access, f.refresh
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if status != http.StatusOK {
			w.Write([]byte(`{"error":"invalid_grant","error_description":"Token has been expired or revoked."}`))
			return
		}
		body := `{"access_token":"` + access + `","token_type":"Bearer","expires_in":3599`
		if refresh != "" {
			body += `,"refresh_token":"` + refresh + `"`
		}
		w.Write([]byte(body + "}"))
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeTokenServer) client() *OAuthClient {
	pool := x509.NewCertPool()
	pool.AddCert(f.srv.Certificate())
	return &OAuthClient{AllowInsecureLocalhost: true, TLSConfig: &tls.Config{RootCAs: pool}, Timeout: 3 * time.Second}
}

// Contrat (G-307) : demande grant_type=refresh_token avec l'ID client, le secret (s'il y en a
// un) et la portée ; nouveau jeton de rafraîchissement rendu seulement s'il change ; refus du
// fournisseur : erreur avec sa raison, sans aucun secret.
func TestOAuthRefresh(t *testing.T) {
	f := newTokenServer(t)
	c := f.client()
	req := OAuthRequest{TokenURL: f.srv.URL + "/token", ClientID: "client-1", ClientSecret: "client-secret-xyz", RefreshToken: "1//refresh-abc", Scope: "https://mail.google.com/"}
	access, refresh, err := c.Refresh(context.Background(), req)
	if err != nil || access != "ya29.access-1" || refresh != "" {
		t.Fatal(access, refresh, err)
	}
	got := f.forms[0]
	if got["grant_type"] != "refresh_token" || got["refresh_token"] != "1//refresh-abc" || got["client_id"] != "client-1" ||
		got["client_secret"] != "client-secret-xyz" || got["scope"] != "https://mail.google.com/" || got["content-type"] != "application/x-www-form-urlencoded" {
		t.Fatalf("%v", got)
	}
	// Client public (sans secret), jeton de rafraîchissement renouvelé.
	f.refresh = "1//refresh-new"
	req.ClientSecret, req.Scope = "", ""
	if _, refresh, err = c.Refresh(context.Background(), req); err != nil || refresh != "1//refresh-new" {
		t.Fatal(refresh, err)
	}
	if _, ok := f.forms[1]["client_secret"]; ok {
		t.Fatal("secret vide envoyé")
	}
	// Même jeton rendu : rien à enregistrer.
	f.refresh = "1//refresh-abc"
	if _, refresh, _ = c.Refresh(context.Background(), req); refresh != "" {
		t.Fatalf("jeton inchangé rendu : %q", refresh)
	}
	f.status = http.StatusBadRequest
	_, _, err = c.Refresh(context.Background(), OAuthRequest{TokenURL: f.srv.URL + "/token", ClientID: "client-1", ClientSecret: "client-secret-xyz", RefreshToken: "1//refresh-abc"})
	if err == nil || !strings.Contains(err.Error(), "HTTP 400, invalid_grant: Token has been expired or revoked.") ||
		strings.Contains(err.Error(), "refresh-abc") || strings.Contains(err.Error(), "client-secret-xyz") {
		t.Fatalf("%v", err)
	}
	// Adresse privée refusée sans l'option des essais.
	if _, _, err := (&OAuthClient{}).Refresh(context.Background(), OAuthRequest{TokenURL: "https://10.0.0.1/token"}); err == nil {
		t.Fatal("adresse privée acceptée")
	}
}

// Contrat (G-307) : réponses initiales de XOAUTH2 et OAUTHBEARER, après STARTTLS.
func TestSendOAuthMechanisms(t *testing.T) {
	for _, c := range []struct{ mech, wantMech, wantAuth string }{
		{AuthXOAuth2, "XOAUTH2", "user=alerts@example.com\x01auth=Bearer ya29.tok\x01\x01"},
		{AuthOAuthBearer, "OAUTHBEARER", "n,a=alerts@example.com,\x01host=127.0.0.1\x01port=%PORT%\x01auth=Bearer ya29.tok\x01\x01"},
	} {
		f := newFakeSMTP(t, false, true)
		f.mu.Lock()
		f.authOffer = "PLAIN LOGIN XOAUTH2 OAUTHBEARER"
		f.mu.Unlock()
		m := &Mailer{TLSConfig: &tls.Config{RootCAs: f.pool}, Timeout: 3 * time.Second}
		cfg := SMTPConfig{Host: "127.0.0.1", Port: f.port(), Security: SecurityStartTLS, User: "alerts@example.com", Auth: c.mech, AccessToken: "ya29.tok",
			From: "panel@example.test", Recipients: []string{"ops@example.test"}}
		if err := m.Send(context.Background(), cfg, Alert{Severity: 3, Subject: "s", Message: "m", Time: time.Now(), Host: "h"}); err != nil {
			t.Fatalf("%s : %v", c.mech, err)
		}
		want := strings.ReplaceAll(c.wantAuth, "%PORT%", itoa(f.port()))
		f.mu.Lock()
		mech, auth, clear := f.authMech, f.auth, f.authInClear
		f.mu.Unlock()
		if mech != c.wantMech || auth != want || clear {
			t.Errorf("%s : %q %q en clair %v", c.mech, mech, auth, clear)
		}
	}
	// OAUTHBEARER : « , » et « = » du compte codés dans l'en-tête GS2.
	a := &oauthBearerAuth{user: "a,b=c", token: "t", host: "h", port: 587}
	if _, resp, _ := a.Start(&smtpServerInfoTLS); !strings.HasPrefix(string(resp), "n,a=a=2Cb=3Dc,\x01") {
		t.Fatalf("%q", resp)
	}
	// Jeton refusé : la question du serveur (JSON d'erreur) devient l'erreur.
	if _, err := (&xoauth2Auth{}).Next([]byte(`{"status":"401"}`), true); err == nil || !strings.Contains(err.Error(), `{"status":"401"}`) {
		t.Fatal(err)
	}
}

// Contrat (G-307) : réglages XOAUTH2 enregistrés (secrets chiffrés, aucun mot de passe), jeton
// de rafraîchissement exigé la première fois puis gardé ; envoi d'essai : jeton d'accès demandé
// puis présenté au serveur SMTP ; jeton de rafraîchissement renouvelé par le fournisseur
// enregistré ; passage à PLAIN : réglages OAuth retirés.
func TestOAuthSettingsAndSend(t *testing.T) {
	s := newService(t, time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC))
	tok := newTokenServer(t)
	s.OAuth = tok.client()
	f := newFakeSMTP(t, false, true)
	f.mu.Lock()
	f.authOffer = "XOAUTH2 PLAIN"
	f.mu.Unlock()
	s.Mailer = &Mailer{TLSConfig: &tls.Config{RootCAs: f.pool}, Timeout: 3 * time.Second}
	in := Input{MinSeverity: 2, SMTPHost: "127.0.0.1", SMTPPort: f.port(), SMTPSecurity: SecurityStartTLS, SMTPUser: "alerts@example.com", SMTPAuth: AuthXOAuth2,
		SMTPPassword: "ignored-password", SMTPFrom: "panel@example.test", Recipients: "ops@example.test",
		SMTPOAuthTokenURL: tok.srv.URL + "/token", SMTPOAuthClientID: "client-1", SMTPOAuthClientSecret: "client-secret-xyz", SMTPOAuthScope: " https://mail.google.com/ "}
	if msgs, err := s.Save(ctx, in, true); err != nil || len(msgs) != 1 || msgs[0] != "Enter the OAuth refresh token." {
		t.Fatal(msgs, err)
	}
	in.SMTPOAuthRefreshToken = "1//refresh-abc"
	if msgs, err := s.Save(ctx, in, true); err != nil || len(msgs) != 0 {
		t.Fatal(msgs, err)
	}
	st, _ := s.Load(ctx)
	raw := rawSettings(t, s)
	if st.SMTP.Auth != AuthXOAuth2 || st.SMTP.PasswordEnc != "" || st.SMTP.OAuthScope != "https://mail.google.com/" || st.SMTP.OAuthRefreshTokenEnc == "" ||
		strings.Contains(raw, "refresh-abc") || strings.Contains(raw, "client-secret-xyz") || strings.Contains(raw, "ignored-password") {
		t.Fatalf("%+v\n%s", st.SMTP, raw)
	}
	if secretHint, refreshHint := s.OAuthHints(st); secretHint == "" || refreshHint == "" {
		t.Fatal("rappels OAuth absents")
	}
	// Réenregistrement sans les secrets : gardés.
	in.SMTPOAuthClientSecret, in.SMTPOAuthRefreshToken = "", ""
	if msgs, err := s.Save(ctx, in, true); err != nil || len(msgs) != 0 {
		t.Fatal(msgs, err)
	}
	if st2, _ := s.Load(ctx); st2.SMTP.OAuthRefreshTokenEnc != st.SMTP.OAuthRefreshTokenEnc || st2.SMTP.OAuthClientSecretEnc != st.SMTP.OAuthClientSecretEnc {
		t.Fatal("secrets OAuth perdus au réenregistrement")
	}
	// Envoi d'essai, jeton de rafraîchissement renouvelé par le fournisseur.
	tok.mu.Lock()
	tok.refresh = "1//refresh-new"
	tok.mu.Unlock()
	if err := s.SendTest(ctx, "email"); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	auth := f.auth
	f.mu.Unlock()
	if auth != "user=alerts@example.com\x01auth=Bearer ya29.access-1\x01\x01" {
		t.Fatalf("%q", auth)
	}
	if got := tok.forms[0]; got["refresh_token"] != "1//refresh-abc" || got["client_secret"] != "client-secret-xyz" || got["scope"] != "https://mail.google.com/" {
		t.Fatalf("%v", got)
	}
	st, _ = s.Load(ctx)
	if v, err := s.Cipher.Decrypt(st.SMTP.OAuthRefreshTokenEnc); err != nil || v != "1//refresh-new" {
		t.Fatalf("jeton renouvelé non enregistré : %q %v", v, err)
	}
	// Fournisseur qui refuse : envoi en échec avec la raison.
	tok.mu.Lock()
	tok.status = http.StatusBadRequest
	tok.mu.Unlock()
	if err := s.SendTest(ctx, "email"); err == nil || !strings.Contains(err.Error(), "invalid_grant") {
		t.Fatal(err)
	}
	// Adresse du jeton privée refusée à l'enregistrement (hors essais).
	in.SMTPOAuthTokenURL = "https://10.0.0.5/token"
	if msgs, _ := s.Save(ctx, in, false); len(msgs) == 0 || !strings.Contains(strings.Join(msgs, " "), "OAuth token URL") {
		t.Fatal(msgs)
	}
	// Retour à PLAIN : réglages OAuth retirés, mot de passe exigé.
	in.SMTPOAuthTokenURL, in.SMTPAuth, in.SMTPPassword = tok.srv.URL+"/token", AuthPlain, "pa55word"
	if msgs, err := s.Save(ctx, in, true); err != nil || len(msgs) != 0 {
		t.Fatal(msgs, err)
	}
	if st, _ = s.Load(ctx); st.SMTP.OAuthRefreshTokenEnc != "" || st.SMTP.OAuthClientID != "" || st.SMTP.PasswordEnc == "" {
		t.Fatalf("%+v", st.SMTP)
	}
}
