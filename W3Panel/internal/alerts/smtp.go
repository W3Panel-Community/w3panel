package alerts

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"os"
	"strconv"
	"strings"
	"time"
)

// Chiffrement de la connexion SMTP.
const (
	SecurityStartTLS = "starttls" // connexion claire puis STARTTLS obligatoire (port 587)
	SecurityTLS      = "tls"      // TLS dès la connexion (port 465)
)

// Mécanisme d'authentification SMTP (demandes de l'utilisateur du 29 nov. 2026, G-307 : PLAIN,
// LOGIN, XOAUTH2 et OAUTHBEARER au choix). Vide ou AuthAuto : PLAIN si le serveur l'annonce,
// sinon LOGIN s'il l'annonce, sinon PLAIN. XOAUTH2 et OAUTHBEARER : jeton d'accès OAuth 2.0
// (oauth.go) à la place du mot de passe.
const (
	AuthAuto        = "auto"
	AuthPlain       = "plain"
	AuthLogin       = "login"
	AuthXOAuth2     = "xoauth2"
	AuthOAuthBearer = "oauthbearer"
)

// ValidAuth : mécanisme accepté à l'enregistrement.
func ValidAuth(m string) bool {
	switch m {
	case AuthAuto, AuthPlain, AuthLogin, AuthXOAuth2, AuthOAuthBearer:
		return true
	}
	return false
}

// SMTPTimeout : durée maximale d'un envoi (connexion, TLS, dialogue, données).
const SMTPTimeout = 20 * time.Second

// SMTPConfig : serveur d'envoi, mot de passe en clair (déchiffré juste avant l'envoi).
type SMTPConfig struct {
	Host     string
	Port     int
	Security string
	User     string
	Password string
	Auth     string // AuthAuto (ou vide), AuthPlain, AuthLogin, AuthXOAuth2, AuthOAuthBearer
	// AccessToken : jeton d'accès OAuth (XOAUTH2, OAUTHBEARER), demandé juste avant l'envoi.
	AccessToken string
	From        string
	Recipients  []string
}

// Mailer envoie les alertes par SMTP. Le certificat du serveur est toujours vérifié ; aucun
// envoi en clair : STARTTLS est exigé quand il est choisi.
type Mailer struct {
	// TLSConfig : configuration TLS de base (nil : racines du système) ; essais.
	TLSConfig *tls.Config
	// Timeout : durée maximale d'un envoi (0 : SMTPTimeout).
	Timeout time.Duration
	// HelloName : nom annoncé par EHLO (vide : « localhost » ; Service y met son Host).
	HelloName string
}

// tlsConfig renvoie la configuration TLS pour le serveur host.
func (m *Mailer) tlsConfig(host string) *tls.Config {
	c := &tls.Config{}
	if m.TLSConfig != nil {
		c = m.TLSConfig.Clone()
	}
	c.ServerName = host
	if c.MinVersion < tls.VersionTLS12 {
		c.MinVersion = tls.VersionTLS12
	}
	return c
}

// Send envoie une alerte aux destinataires. Le mot de passe n'apparaît dans aucune erreur.
func (m *Mailer) Send(ctx context.Context, cfg SMTPConfig, a Alert) error {
	msg, err := BuildMessage(cfg.From, cfg.Recipients, a)
	if err != nil {
		return err
	}
	return m.SendRaw(ctx, cfg, msg)
}

// SendRaw envoie un message déjà construit (BuildMessage, BuildNotice) aux destinataires de
// cfg. Le mot de passe n'apparaît dans aucune erreur.
func (m *Mailer) SendRaw(ctx context.Context, cfg SMTPConfig, msg []byte) (err error) {
	timeout := m.Timeout
	if timeout <= 0 {
		timeout = SMTPTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// Délai dépassé ou envoi annulé : la connexion est fermée sous le dialogue, qui échoue
	// alors sur « use of closed network connection » (serveur muet, essai VM). Message clair.
	defer func() {
		// Selon la machine, l'échéance de la connexion (SetDeadline, « i/o timeout ») peut
		// tomber juste avant celle du contexte : les deux donnent le même message.
		var ne net.Error
		timedOut := ctx.Err() != nil || errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout())
		if err != nil && timedOut {
			err = fmt.Errorf("smtp: no answer from the server within %s: %w", timeout, context.DeadlineExceeded)
		}
	}()
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("smtp: %w", err)
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	// Annulation du contexte : la connexion est fermée, ce qui débloque le dialogue.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	tlsConf := m.tlsConfig(cfg.Host)
	switch cfg.Security {
	case SecurityTLS:
		tc := tls.Client(conn, tlsConf)
		if err := tc.HandshakeContext(ctx); err != nil {
			return fmt.Errorf("smtp: TLS: %w", err)
		}
		conn = tc
	case SecurityStartTLS:
	default:
		return errors.New("smtp: unknown security mode")
	}
	c, err := smtp.NewClient(conn, cfg.Host)
	if err != nil {
		return fmt.Errorf("smtp: %w", err)
	}
	defer c.Close()
	if err := c.Hello(m.helloName()); err != nil {
		return fmt.Errorf("smtp: EHLO: %w", err)
	}
	if cfg.Security == SecurityStartTLS {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New("smtp: the server does not offer STARTTLS")
		}
		if err := c.StartTLS(tlsConf); err != nil {
			return fmt.Errorf("smtp: STARTTLS: %w", err)
		}
	}
	if cfg.User != "" {
		if ok, _ := c.Extension("AUTH"); !ok {
			return errors.New("smtp: the server does not offer authentication")
		}
		_, offered := c.Extension("AUTH")
		mech := chooseAuth(cfg.Auth, offered)
		var auth smtp.Auth = smtp.PlainAuth("", cfg.User, cfg.Password, cfg.Host)
		switch mech {
		case AuthLogin:
			auth = &loginAuth{user: cfg.User, password: cfg.Password, host: cfg.Host}
		case AuthXOAuth2:
			auth = &xoauth2Auth{user: cfg.User, token: cfg.AccessToken, host: cfg.Host}
		case AuthOAuthBearer:
			auth = &oauthBearerAuth{user: cfg.User, token: cfg.AccessToken, host: cfg.Host, port: cfg.Port}
		}
		if err := c.Auth(auth); err != nil {
			return fmt.Errorf("smtp: authentication failed (%s): %w", strings.ToUpper(mech), err)
		}
	}
	if err := c.Mail(cfg.From); err != nil {
		return fmt.Errorf("smtp: MAIL FROM: %w", err)
	}
	for _, r := range cfg.Recipients {
		if err := c.Rcpt(r); err != nil {
			return fmt.Errorf("smtp: RCPT TO: %w", err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("smtp: DATA: %w", err)
	}
	if _, err := w.Write(msg); err != nil {
		return fmt.Errorf("smtp: DATA: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("smtp: DATA: %w", err)
	}
	return c.Quit()
}

// chooseAuth : mécanisme à utiliser, d'après le réglage et la liste annoncée par le serveur
// (paramètre de l'extension AUTH, par exemple « PLAIN LOGIN »). Un choix explicite est suivi
// même si le serveur ne l'annonce pas : le refus du serveur dit alors pourquoi.
func chooseAuth(setting, offered string) string {
	switch setting {
	case AuthPlain, AuthLogin, AuthXOAuth2, AuthOAuthBearer:
		return setting
	}
	has := map[string]bool{}
	for _, m := range strings.Fields(strings.ToUpper(offered)) {
		has[m] = true
	}
	if !has["PLAIN"] && has["LOGIN"] {
		return AuthLogin
	}
	return AuthPlain
}

// loginAuth : mécanisme LOGIN (nom d'utilisateur puis mot de passe, chacun en réponse à une
// question du serveur), absent de net/smtp. Comme smtp.PlainAuth, refusé sans TLS : le mot de
// passe ne part jamais en clair (Send exige déjà TLS ou STARTTLS avant AUTH).
type loginAuth struct {
	user, password, host string
	step                 int
}

func (a *loginAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if err := checkServer(server, a.host); err != nil {
		return "", nil, err
	}
	a.step = 0
	return "LOGIN", nil, nil
}

// Next répond aux questions dans l'ordre (nom, puis mot de passe), quel que soit leur texte :
// certains serveurs ne posent pas « Username: » et « Password: » mot pour mot.
func (a *loginAuth) Next(_ []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	a.step++
	switch a.step {
	case 1:
		return []byte(a.user), nil
	case 2:
		return []byte(a.password), nil
	}
	return nil, errors.New("unexpected LOGIN challenge")
}

// checkServer : TLS et nom du serveur exigés, comme smtp.PlainAuth (le jeton ne part jamais en
// clair ni vers un autre serveur).
func checkServer(server *smtp.ServerInfo, host string) error {
	if !server.TLS {
		return errors.New("unencrypted connection")
	}
	if server.Name != host {
		return errors.New("wrong host name")
	}
	return nil
}

// oauthRefused : erreur d'un serveur qui refuse le jeton ; il envoie alors une question
// contenant un JSON d'erreur (status, schemes, scope), sans aucun secret.
func oauthRefused(fromServer []byte) error {
	return fmt.Errorf("the server refused the access token: %s", cleanHeader(string(fromServer), 300))
}

// xoauth2Auth : mécanisme XOAUTH2 de Google et Microsoft (réponse initiale
// « user=<compte>^Aauth=Bearer <jeton>^A^A »).
type xoauth2Auth struct {
	user, token, host string
}

func (a *xoauth2Auth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if err := checkServer(server, a.host); err != nil {
		return "", nil, err
	}
	return "XOAUTH2", []byte("user=" + a.user + "\x01auth=Bearer " + a.token + "\x01\x01"), nil
}

func (a *xoauth2Auth) Next(fromServer []byte, more bool) ([]byte, error) {
	if more {
		return nil, oauthRefused(fromServer)
	}
	return nil, nil
}

// oauthBearerAuth : mécanisme OAUTHBEARER (RFC 7628) : en-tête GS2 « n,a=<compte>, », puis
// hôte, port et jeton séparés par ^A.
type oauthBearerAuth struct {
	user, token, host string
	port              int
}

func (a *oauthBearerAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if err := checkServer(server, a.host); err != nil {
		return "", nil, err
	}
	// RFC 5801 : « , » et « = » du nom codés en =2C et =3D dans l'en-tête GS2.
	user := strings.NewReplacer("=", "=3D", ",", "=2C").Replace(a.user)
	resp := fmt.Sprintf("n,a=%s,\x01host=%s\x01port=%d\x01auth=Bearer %s\x01\x01", user, a.host, a.port, a.token)
	return "OAUTHBEARER", []byte(resp), nil
}

func (a *oauthBearerAuth) Next(fromServer []byte, more bool) ([]byte, error) {
	if more {
		return nil, oauthRefused(fromServer)
	}
	return nil, nil
}

// helloName renvoie le nom annoncé par EHLO.
func (m *Mailer) helloName() string {
	if m.HelloName != "" {
		return m.HelloName
	}
	return "localhost"
}

// cleanHeader retire les caractères de contrôle (retours à la ligne compris : aucune
// injection d'en-tête) et coupe le texte à max caractères.
func cleanHeader(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > max {
		s = string(r[:max])
	}
	return s
}

// BuildMessage construit le message d'une alerte (sujet encodé selon la RFC 2047, corps en
// quoted-printable, fins de ligne CRLF). Les adresses sont relues par net/mail : aucune
// ne peut injecter d'en-tête.
func BuildMessage(from string, to []string, a Alert) ([]byte, error) {
	subject := fmt.Sprintf("[%s] %s", SeverityLabel(a.Severity), a.Subject)
	text := fmt.Sprintf("%s\n\nSeverity: %s\nHost: %s\nTime: %s\n\n%s\n", cleanHeader(a.Subject, 1000), SeverityLabel(a.Severity), a.Host,
		a.Time.UTC().Format(time.RFC3339), a.Message)
	return buildMail(from, to, subject, text, a.Time)
}

// BuildNotice construit un message simple (sujet et texte tels quels), envoyé à un client et
// non à l'administrateur : identifiants d'une application installée (todo_dolibarr.md, D3).
func BuildNotice(from string, to []string, subject, text string, at time.Time) ([]byte, error) {
	return buildMail(from, to, subject, text, at)
}

// buildMail : en-têtes, puis le texte en quoted-printable.
func buildMail(from string, to []string, subject, text string, at time.Time) ([]byte, error) {
	fromAddr, err := mail.ParseAddress(from)
	if err != nil {
		return nil, fmt.Errorf("smtp: sender address: %w", err)
	}
	var rcpt []string
	for _, t := range to {
		addr, err := mail.ParseAddress(t)
		if err != nil {
			return nil, fmt.Errorf("smtp: recipient address: %w", err)
		}
		rcpt = append(rcpt, addr.String())
	}
	if len(rcpt) == 0 {
		return nil, errors.New("smtp: no recipient")
	}
	id := make([]byte, 12)
	_, _ = rand.Read(id)
	domain := "w3panel.invalid"
	if _, d, ok := strings.Cut(fromAddr.Address, "@"); ok && d != "" {
		domain = d
	}
	var b bytes.Buffer
	header := func(k, v string) { b.WriteString(k + ": " + v + "\r\n") }
	header("From", fromAddr.String())
	header("To", strings.Join(rcpt, ", "))
	header("Subject", mime.QEncoding.Encode("utf-8", cleanHeader(subject, 200)))
	header("Date", at.UTC().Format(time.RFC1123Z))
	header("Message-ID", "<"+hex.EncodeToString(id)+"@"+cleanHeader(domain, 200)+">")
	header("MIME-Version", "1.0")
	header("Content-Type", "text/plain; charset=utf-8")
	header("Content-Transfer-Encoding", "quoted-printable")
	header("Auto-Submitted", "auto-generated")
	b.WriteString("\r\n")
	text = strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\n", "\r\n")
	qp := quotedprintable.NewWriter(&b)
	if _, err := qp.Write([]byte(text)); err != nil {
		return nil, err
	}
	if err := qp.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
