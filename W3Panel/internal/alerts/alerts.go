// Package alerts envoie les notifications de l'administration vers l'extérieur (décision
// G-068) : e-mail (SMTP, STARTTLS ou TLS) et webhook générique (POST JSON signé
// HMAC-SHA256). Les réglages sont dans la table config, mots de passe et secret chiffrés
// avec la clé de l'application (internal/secret).
//
// Chemin d'envoi : notify.Add n'envoie rien lui-même. Le processus du panneau (le seul qui
// tourne en permanence avec un accès réseau ; w3paneld n'en a pas) relit la table
// notification à chaque réveil (notification ajoutée par le panneau) et toutes les
// 30 secondes (notifications ajoutées par wpanelctl, le cron ou l'API), au-delà d'un
// curseur gardé dans la table config. Depuis G-411 (ARC-30), le curseur ne sert qu'à prendre
// les notifications : chacune devient une ligne par canal dans la file alert_delivery, dans la
// même transaction que l'avance du curseur. La file est envoyée ensuite ; un échec est repris
// après 1, 5, 15 puis 60 minutes, toutes les heures ensuite, pendant RetryFor ; au-delà, la
// ligne est abandonnée et une notification locale (jamais envoyée : pas de boucle) le dit dans
// le panneau. Chaque ligne est réservée avant l'envoi : un seul processus l'envoie (le panneau,
// ou monitor:check quand le panneau est arrêté) ; un processus tué pendant un envoi la laisse
// reprendre à la fin de la réservation (au moins une fois, décision D3).
package alerts

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/mail"
	"regexp"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/notify"
	"w3panel/internal/secret"
	"w3panel/internal/store"
)

// Clés de la table config.
const (
	SettingsKey = "w3panel_alerts_settings"
	CursorKey   = "w3panel_alerts_cursor"
)

// Limites de l'envoi.
const (
	// BatchSize : notifications traitées au plus par passage.
	BatchSize = 20
	// MaxAge : une notification plus ancienne à sa prise n'est pas envoyée (panneau arrêté
	// longtemps) ; une fois prise, elle est reprise pendant RetryFor.
	MaxAge = time.Hour
	// RetryFor : durée des reprises d'un envoi en échec (décision D4).
	RetryFor = 24 * time.Hour
	// ClaimLease : réservation d'une ligne pendant son envoi (plus que les délais d'envoi).
	ClaimLease = 5 * time.Minute
	// PollInterval : intervalle des passages sans réveil.
	PollInterval = 30 * time.Second
	// MaxRecipients : destinataires au plus.
	MaxRecipients = 20
	// MinSecretLength : longueur minimale du secret du webhook.
	MinSecretLength = 16
)

// Alert : notification à envoyer.
type Alert struct {
	Severity int
	Subject  string
	Message  string
	Time     time.Time
	Host     string
}

// SeverityName : nom de la gravité dans le JSON du webhook.
func SeverityName(s int) string {
	switch s {
	case notify.SeverityCritical:
		return "critical"
	case notify.SeverityWarning:
		return "warning"
	}
	return "info"
}

// SeverityLabel : nom de la gravité dans l'e-mail et la page des réglages.
func SeverityLabel(s int) string {
	switch s {
	case notify.SeverityCritical:
		return "Critical"
	case notify.SeverityWarning:
		return "Warning"
	}
	return "Info"
}

// Settings : réglages enregistrés (JSON de la clé SettingsKey). PasswordEnc et SecretEnc
// sont chiffrés ; ils ne sont jamais affichés.
type Settings struct {
	MinSeverity int          `json:"minSeverity"`
	SMTP        SMTPSettings `json:"smtp"`
	Webhook     HookSettings `json:"webhook"`
	// Recipients : destinataires des alertes par e-mail (onglet Alerts, G-311). Le serveur SMTP
	// (onglet SMTP) est un réglage d'envoi général, qui pourra servir à d'autres envois que les
	// alertes (notifications aux clients) : il n'a plus de destinataires.
	Recipients []string `json:"alertRecipients,omitempty"`
	// HeartbeatURL : signal de vie (LP-AUDIT-188) : « wpanelctl monitor:check » y fait un GET
	// toutes les 5 minutes ; un service extérieur (type healthchecks.io) alerte s'il cesse
	// (serveur arrêté, cron arrêté). Vide : aucun signal.
	HeartbeatURL string `json:"heartbeatUrl,omitempty"`
	// LogEvents : événements des journaux qui créent une notification (page Logs ; LogEvents*).
	// Vide : LogEventsCritical.
	LogEvents string `json:"logEvents,omitempty"`
	// RepeatHours : intervalle de rappel et fenêtre des événements (G-411, D1), gardé par
	// notify (clé notify.RepeatKey), relu par Load.
	RepeatHours int `json:"-"`
}

// Réglages de LogEvents.
const (
	LogEventsOff      = "off"
	LogEventsCritical = "critical" // événements CRITICAL
	LogEventsError    = "error"    // et erreurs répétées d'un même service
)

// SMTPSettings : serveur d'envoi des e-mails ; Host vide : e-mail désactivé.
type SMTPSettings struct {
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Security    string `json:"security"`
	User        string `json:"user"`
	PasswordEnc string `json:"passwordEncrypted,omitempty"`
	Auth        string `json:"auth,omitempty"` // vide (réglages d'avant G-307) : AuthAuto
	// OAuth 2.0 (XOAUTH2, OAUTHBEARER ; G-307) : adresse du jeton, ID client, secret client et
	// jeton de rafraîchissement chiffrés, portée facultative. Vides pour les autres mécanismes.
	OAuthTokenURL        string `json:"oauthTokenUrl,omitempty"`
	OAuthClientID        string `json:"oauthClientId,omitempty"`
	OAuthClientSecretEnc string `json:"oauthClientSecretEncrypted,omitempty"`
	OAuthRefreshTokenEnc string `json:"oauthRefreshTokenEncrypted,omitempty"`
	OAuthScope           string `json:"oauthScope,omitempty"`
	From                 string `json:"from"`
	// LegacyRecipients : destinataires enregistrés avec le serveur avant G-311, repris par Load
	// dans Settings.Recipients ; jamais réécrits.
	LegacyRecipients []string `json:"recipients,omitempty"`
}

// HookSettings : webhook ; URL vide : webhook désactivé.
type HookSettings struct {
	URL       string `json:"url"`
	SecretEnc string `json:"secretEncrypted,omitempty"`
}

// SMTPConfigured indique si le serveur d'envoi est réglé (onglet SMTP).
func (s Settings) SMTPConfigured() bool { return s.SMTP.Host != "" }

// EmailEnabled indique si les alertes partent par e-mail : serveur réglé et au moins un
// destinataire des alertes.
func (s Settings) EmailEnabled() bool { return s.SMTPConfigured() && len(s.Recipients) > 0 }

// WebhookEnabled indique si le webhook est réglé.
func (s Settings) WebhookEnabled() bool { return s.Webhook.URL != "" }

// Input : saisie du formulaire. Password et Secret vides : valeur enregistrée gardée.
type Input struct {
	MinSeverity  int
	SMTPHost     string
	SMTPPort     int
	SMTPSecurity string
	SMTPUser     string
	SMTPPassword string
	SMTPAuth     string // AuthAuto, AuthPlain, AuthLogin, AuthXOAuth2, AuthOAuthBearer
	// OAuth (XOAUTH2, OAUTHBEARER) : secret client et jeton de rafraîchissement vides : valeurs
	// enregistrées gardées.
	SMTPOAuthTokenURL     string
	SMTPOAuthClientID     string
	SMTPOAuthClientSecret string
	SMTPOAuthRefreshToken string
	SMTPOAuthScope        string
	SMTPFrom              string
	Recipients            string // séparés par des virgules, espaces ou retours à la ligne
	WebhookURL            string
	Secret                string
	HeartbeatURL          string
	LogEvents             string
	// RepeatHours : intervalle de rappel (notify.MinRepeatHours à notify.MaxRepeatHours) ;
	// 0 : valeur enregistrée gardée.
	RepeatHours int
}

// Service lit et enregistre les réglages et envoie les alertes.
type Service struct {
	DB     *store.DB
	Cipher *secret.Cipher
	Mailer *Mailer
	Hook   *WebhookSender
	// OAuth : demande des jetons d'accès de XOAUTH2 et OAUTHBEARER (nil : réglages par défaut).
	OAuth *OAuthClient
	// Host : nom de la machine dans les alertes.
	Host string
	Now  func() time.Time
	Log  *slog.Logger
}

// now renvoie l'heure courante (horloge du test si fournie).
func (s *Service) now() time.Time {
	if s.Now == nil {
		return time.Now()
	}
	return s.Now()
}

// LogComponent : attribut « composant » des lignes de journal de l'envoi des alertes. La
// surveillance des journaux (internal/logwatch) les ignore : un envoi en échec créerait une alerte,
// dont l'envoi échouerait à son tour.
const LogComponent = "alertes"

// logger renvoie le journal du service (journal par défaut sinon).
func (s *Service) logger() *slog.Logger {
	if s.Log == nil {
		return slog.Default().With("composant", LogComponent)
	}
	return s.Log.With("composant", LogComponent)
}

// mailer renvoie l'envoi SMTP (réglages par défaut si absent).
func (s *Service) mailer() *Mailer {
	if s.Mailer == nil {
		return &Mailer{HelloName: s.Host}
	}
	return s.Mailer
}

// hook renvoie l'envoi du webhook (réglages par défaut si absent).
func (s *Service) hook() *WebhookSender {
	if s.Hook == nil {
		return &WebhookSender{}
	}
	return s.Hook
}

// Load lit les réglages (valeurs par défaut s'ils sont absents : rien n'est envoyé).
func (s *Service) Load(ctx context.Context) (Settings, error) {
	out, err := s.load(ctx)
	out.RepeatHours = notify.RepeatHours(ctx, s.DB)
	if out.LogEvents == "" {
		out.LogEvents = LogEventsCritical
	}
	return out, err
}

// load lit le JSON des réglages.
func (s *Service) load(ctx context.Context) (Settings, error) {
	out := Settings{MinSeverity: notify.SeverityWarning, SMTP: SMTPSettings{Port: 587, Security: SecurityStartTLS}}
	var raw string
	err := s.DB.QueryRowContext(ctx, `SELECT value FROM config WHERE "key" = ?`, SettingsKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return out, fmt.Errorf("réglages des alertes illisibles : %w", err)
	}
	// Réglages d'avant G-311 : destinataires enregistrés avec le serveur SMTP.
	if len(out.Recipients) == 0 && len(out.SMTP.LegacyRecipients) > 0 {
		out.Recipients = out.SMTP.LegacyRecipients
	}
	out.SMTP.LegacyRecipients = nil
	return out, nil
}

var hostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$|^\[?[0-9A-Fa-f:.]+\]?$`)

// splitRecipients découpe la liste des destinataires.
func splitRecipients(v string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\r' || r == '\t' }) {
		if f != "" {
			out = append(out, f)
		}
	}
	return out
}

// validAddress : adresse e-mail simple (sans nom affiché), relue par net/mail.
func validAddress(v string) bool {
	a, err := mail.ParseAddress(v)
	return err == nil && a.Address == v && a.Name == ""
}

// Save valide la saisie et enregistre les réglages. Renvoie les messages d'erreur à
// afficher (rien n'est enregistré s'il y en a). allowInsecureLocalhost : essais seulement.
func (s *Service) Save(ctx context.Context, in Input, allowInsecureLocalhost bool) ([]string, error) {
	cur, err := s.Load(ctx)
	if err != nil {
		return nil, err
	}
	var msgs []string
	next := Settings{MinSeverity: in.MinSeverity}
	if in.MinSeverity < notify.SeverityInfo || in.MinSeverity > notify.SeverityCritical {
		msgs = append(msgs, "Choose a minimum severity.")
	}
	if host := strings.TrimSpace(in.SMTPHost); host != "" {
		auth := in.SMTPAuth
		if auth == "" {
			auth = AuthAuto
		}
		sm := SMTPSettings{Host: host, Port: in.SMTPPort, Security: in.SMTPSecurity, User: strings.TrimSpace(in.SMTPUser), Auth: auth,
			From: strings.TrimSpace(in.SMTPFrom)}
		if len(host) > 253 || !hostRe.MatchString(host) {
			msgs = append(msgs, "The SMTP host is invalid.")
		}
		if sm.Port < 1 || sm.Port > 65535 {
			msgs = append(msgs, "The SMTP port is invalid.")
		}
		if sm.Security != SecurityStartTLS && sm.Security != SecurityTLS {
			msgs = append(msgs, "Choose STARTTLS or TLS for the SMTP connection.")
		}
		if !ValidAuth(sm.Auth) {
			msgs = append(msgs, "Choose Automatic, PLAIN, LOGIN, XOAUTH2 or OAUTHBEARER for the SMTP authentication.")
		}
		if len(sm.User) > 255 || strings.ContainsAny(sm.User, "\r\n\x00") {
			msgs = append(msgs, "The SMTP user name is invalid.")
		}
		if !validAddress(sm.From) {
			msgs = append(msgs, "The sender address is invalid.")
		}
		oauthMsgs, err := s.saveOAuth(&sm, cur.SMTP, in, allowInsecureLocalhost)
		if err != nil {
			return nil, err
		}
		msgs = append(msgs, oauthMsgs...)
		switch {
		case IsOAuth(sm.Auth):
			// Jeton OAuth à la place du mot de passe : aucun mot de passe gardé.
		case sm.User == "":
			// Sans authentification : aucun mot de passe gardé.
		case in.SMTPPassword != "":
			if len(in.SMTPPassword) > 1024 {
				msgs = append(msgs, "The SMTP password is too long.")
			} else if enc, err := s.Cipher.Encrypt(in.SMTPPassword); err != nil {
				return nil, err
			} else {
				sm.PasswordEnc = enc
			}
		case cur.SMTP.PasswordEnc != "" && cur.SMTP.User == sm.User && cur.SMTP.Host == sm.Host:
			sm.PasswordEnc = cur.SMTP.PasswordEnc
		default:
			msgs = append(msgs, "Enter the SMTP password.")
		}
		next.SMTP = sm
	} else {
		next.SMTP = SMTPSettings{Port: 587, Security: SecurityStartTLS}
	}
	// Destinataires des alertes (onglet Alerts, G-311) : facultatifs ; sans eux, ou sans
	// serveur SMTP, aucune alerte ne part par e-mail.
	next.Recipients = splitRecipients(in.Recipients)
	if len(next.Recipients) > MaxRecipients {
		msgs = append(msgs, fmt.Sprintf("Enter at most %d recipient addresses.", MaxRecipients))
	}
	for _, r := range next.Recipients {
		if !validAddress(r) {
			msgs = append(msgs, "Invalid recipient address: "+r)
			break
		}
	}
	if u := strings.TrimSpace(in.WebhookURL); u != "" {
		hs := HookSettings{URL: u}
		if err := ValidateWebhookURL(u, allowInsecureLocalhost); err != nil {
			msgs = append(msgs, err.Error())
		}
		switch {
		case in.Secret != "":
			if len(in.Secret) < MinSecretLength || len(in.Secret) > 256 {
				msgs = append(msgs, fmt.Sprintf("The webhook secret must be between %d and 256 characters long.", MinSecretLength))
			} else if enc, err := s.Cipher.Encrypt(in.Secret); err != nil {
				return nil, err
			} else {
				hs.SecretEnc = enc
			}
		case cur.Webhook.SecretEnc != "":
			hs.SecretEnc = cur.Webhook.SecretEnc
		default:
			msgs = append(msgs, "Enter the webhook secret.")
		}
		next.Webhook = hs
	}
	if u := strings.TrimSpace(in.HeartbeatURL); u != "" {
		if err := ValidateWebhookURL(u, allowInsecureLocalhost); err != nil {
			msgs = append(msgs, strings.Replace(err.Error(), "webhook", "heartbeat", 1))
		}
		next.HeartbeatURL = u
	}
	switch in.LogEvents {
	case LogEventsOff, LogEventsCritical, LogEventsError:
		next.LogEvents = in.LogEvents
	case "": // réglage gardé
		next.LogEvents = cur.LogEvents
	default:
		msgs = append(msgs, "Choose which log events create a notification.")
	}
	if in.RepeatHours != 0 && (in.RepeatHours < notify.MinRepeatHours || in.RepeatHours > notify.MaxRepeatHours) {
		msgs = append(msgs, "The reminder interval must be between 1 and 168 hours.")
	}
	if len(msgs) > 0 {
		return msgs, nil
	}
	b, err := json.Marshal(next)
	if err != nil {
		return nil, err
	}
	if _, err = s.DB.ExecContext(ctx, `INSERT INTO config ("key", value) VALUES (?, ?) ON CONFLICT("key") DO UPDATE SET value = excluded.value`, SettingsKey, string(b)); err != nil {
		return nil, err
	}
	if in.RepeatHours != 0 {
		err = notify.SetRepeatHours(ctx, s.DB, in.RepeatHours)
	}
	return nil, err
}

// ChannelStatus : état de la file d'envoi d'un canal (onglet Alerts).
type ChannelStatus struct {
	LastSent  time.Time // zéro : aucun envoi réussi
	Pending   int       // en attente (premier envoi ou reprise)
	Failed    int       // abandonnées depuis StatusDays jours
	LastError string    // dernière erreur des lignes en attente ou abandonnées
}

// StatusDays : période des abandons comptés par Status.
const StatusDays = 7

// Status renvoie l'état de la file de chaque canal (ChannelEmail, ChannelWebhook).
func (s *Service) Status(ctx context.Context) (map[string]ChannelStatus, error) {
	out := map[string]ChannelStatus{}
	since := store.FormatTime(s.now().AddDate(0, 0, -StatusDays))
	for _, ch := range []string{ChannelEmail, ChannelWebhook} {
		var st ChannelStatus
		var last sql.NullString
		if err := s.DB.QueryRowContext(ctx, `SELECT MAX(sent_at) || '' FROM alert_delivery WHERE channel = ? AND state = ?`, ch, StateSent).Scan(&last); err != nil {
			return nil, err
		}
		if last.Valid {
			st.LastSent, _ = store.ParseTime(last.String)
		}
		if err := s.DB.QueryRowContext(ctx, `SELECT
				COALESCE(SUM(state = ?), 0),
				COALESCE(SUM(state = ? AND created_at >= ?), 0)
			FROM alert_delivery WHERE channel = ?`, StatePending, StateFailed, since, ch).Scan(&st.Pending, &st.Failed); err != nil {
			return nil, err
		}
		if err := s.DB.QueryRowContext(ctx, `SELECT last_error FROM alert_delivery WHERE channel = ? AND last_error <> '' AND (state = ? OR (state = ? AND created_at >= ?))
			ORDER BY id DESC LIMIT 1`, ch, StatePending, StateFailed, since).Scan(&st.LastError); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		out[ch] = st
	}
	return out, nil
}

// decryptSecret déchiffre le mot de passe SMTP ou le secret du webhook. Chaque appel dérive
// la clé par PBKDF2 (100 000 itérations, environ 75 ms) : un passage de Dispatch ne déchiffre
// qu'une fois par canal (G-305). Remplacé dans les essais pour compter les appels.
var decryptSecret = func(c *secret.Cipher, enc string) (string, error) { return c.Decrypt(enc) }

// smtpConfig renvoie la configuration d'envoi, mot de passe déchiffré ou, pour XOAUTH2 et
// OAUTHBEARER, jeton d'accès demandé au fournisseur.
func (s *Service) smtpConfig(ctx context.Context, st Settings) (SMTPConfig, error) {
	c := SMTPConfig{Host: st.SMTP.Host, Port: st.SMTP.Port, Security: st.SMTP.Security, User: st.SMTP.User, Auth: st.SMTP.Auth, From: st.SMTP.From, Recipients: st.Recipients}
	if IsOAuth(st.SMTP.Auth) {
		token, err := s.accessToken(ctx, st.SMTP)
		if err != nil {
			return c, err
		}
		c.AccessToken = token
		return c, nil
	}
	if st.SMTP.PasswordEnc != "" {
		p, err := decryptSecret(s.Cipher, st.SMTP.PasswordEnc)
		if err != nil {
			return c, errors.New("smtp: stored password cannot be decrypted")
		}
		c.Password = p
	}
	return c, nil
}

// SendEmail envoie une alerte par e-mail avec les réglages donnés.
func (s *Service) SendEmail(ctx context.Context, st Settings, a Alert) error {
	return s.emailSender(st)(ctx, a)
}

// SendWebhook envoie une alerte au webhook avec les réglages donnés.
func (s *Service) SendWebhook(ctx context.Context, st Settings, a Alert) error {
	return s.webhookSender(st)(ctx, a)
}

// emailSender : envoi par e-mail avec les réglages donnés, mot de passe déchiffré au premier
// envoi puis gardé pour les suivants.
func (s *Service) emailSender(st Settings) func(context.Context, Alert) error {
	var c SMTPConfig
	var err error
	ready := false
	return func(ctx context.Context, a Alert) error {
		if !st.EmailEnabled() {
			return errors.New("E-mail alerts are not configured.")
		}
		if !ready {
			ready = true
			c, err = s.smtpConfig(ctx, st)
		}
		if err != nil {
			return err
		}
		return s.mailer().Send(ctx, c, a)
	}
}

// webhookSender : envoi au webhook avec les réglages donnés, secret déchiffré au premier envoi
// puis gardé pour les suivants.
func (s *Service) webhookSender(st Settings) func(context.Context, Alert) error {
	var sec string
	var err error
	ready := false
	return func(ctx context.Context, a Alert) error {
		if !st.WebhookEnabled() {
			return errors.New("The webhook is not configured.")
		}
		if !ready {
			ready = true
			if sec, err = decryptSecret(s.Cipher, st.Webhook.SecretEnc); err != nil {
				err = errors.New("webhook: stored secret cannot be decrypted")
			}
		}
		if err != nil {
			return err
		}
		return s.hook().Send(ctx, st.Webhook.URL, sec, a)
	}
}

// TestAlert : alerte d'essai des boutons « Send test ».
func (s *Service) TestAlert() Alert {
	return Alert{Severity: notify.SeverityInfo, Subject: "W3Panel test alert",
		Message: "This is a test alert sent from the W3Panel settings.", Time: s.now(), Host: s.Host}
}

// SendSMTPTest envoie un e-mail d'essai à l'adresse to (celle du compte connecté, bouton de
// l'onglet SMTP, G-311) avec le serveur enregistré, sans destinataire des alertes.
func (s *Service) SendSMTPTest(ctx context.Context, to string) error {
	st, err := s.Load(ctx)
	if err != nil {
		return err
	}
	if !st.SMTPConfigured() {
		return errors.New("The SMTP server is not configured.")
	}
	if !validAddress(to) {
		return errors.New("Your account has no valid e-mail address.")
	}
	c, err := s.smtpConfig(ctx, st)
	if err != nil {
		return err
	}
	c.Recipients = []string{to}
	return s.mailer().Send(ctx, c, Alert{Severity: notify.SeverityInfo, Subject: "W3Panel SMTP test",
		Message: "This is a test e-mail sent from the SMTP settings of W3Panel.", Time: s.now(), Host: s.Host})
}

// SMTPReady indique si le serveur d'envoi du panneau est réglé (onglet SMTP).
func (s *Service) SMTPReady(ctx context.Context) (bool, error) {
	st, err := s.Load(ctx)
	if err != nil {
		return false, err
	}
	return st.SMTPConfigured(), nil
}

// SendNotice envoie un e-mail simple (sujet et texte tels quels) à l'adresse to, avec le
// serveur SMTP du panneau, sans les destinataires des alertes : identifiants d'une application
// installée, envoyés au client du site (todo_dolibarr.md, D3).
func (s *Service) SendNotice(ctx context.Context, to, subject, text string) error {
	st, err := s.Load(ctx)
	if err != nil {
		return err
	}
	if !st.SMTPConfigured() {
		return errors.New("The SMTP server is not configured.")
	}
	if !validAddress(to) {
		return errors.New("The recipient has no valid e-mail address.")
	}
	c, err := s.smtpConfig(ctx, st)
	if err != nil {
		return err
	}
	c.Recipients = []string{to}
	msg, err := BuildNotice(c.From, c.Recipients, subject, text, s.now())
	if err != nil {
		return err
	}
	return s.mailer().SendRaw(ctx, c, msg)
}

// SendTest envoie l'alerte d'essai sur un canal (« email » ou « webhook »), de façon
// synchrone mais bornée par les délais de chaque envoi.
func (s *Service) SendTest(ctx context.Context, channel string) error {
	st, err := s.Load(ctx)
	if err != nil {
		return err
	}
	switch channel {
	case "email":
		return s.SendEmail(ctx, st, s.TestAlert())
	case "webhook":
		return s.SendWebhook(ctx, st, s.TestAlert())
	}
	return errors.New("unknown channel")
}

// maxNotificationID renvoie le plus grand identifiant de notification (0 si aucune).
func (s *Service) maxNotificationID(ctx context.Context) (int64, error) {
	var id sql.NullInt64
	err := s.DB.QueryRowContext(ctx, `SELECT MAX(id) FROM notification`).Scan(&id)
	return id.Int64, err
}

// cursor lit le curseur (ok faux s'il n'existe pas encore).
func (s *Service) cursor(ctx context.Context) (int64, bool, error) {
	var raw string
	err := s.DB.QueryRowContext(ctx, `SELECT value FROM config WHERE "key" = ?`, CursorKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, false, fmt.Errorf("curseur des alertes illisible : %q", raw)
	}
	return n, true, nil
}

// advance déplace le curseur de from à to ; faux si un autre processus l'a déplacé avant.
func (s *Service) advance(ctx context.Context, q interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, from, to int64) (bool, error) {
	res, err := q.ExecContext(ctx, `UPDATE config SET value = ? WHERE "key" = ? AND value = ?`,
		strconv.FormatInt(to, 10), CursorKey, strconv.FormatInt(from, 10))
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// Canaux et états de la file d'envoi (alert_delivery).
const (
	ChannelEmail   = "email"
	ChannelWebhook = "webhook"

	StatePending   = "pending"
	StateSent      = "sent"
	StateFailed    = "failed"
	StateCancelled = "cancelled"
)

// retryDelays : attente après le n-ième échec (le dernier délai se répète).
var retryDelays = []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour}

// retryDelay : attente après attempts échecs.
func retryDelay(attempts int) time.Duration {
	if attempts < 1 {
		attempts = 1
	}
	return retryDelays[min(attempts, len(retryDelays))-1]
}

// DispatchResult : bilan d'un passage : notifications prises, envois tentés, réussis et
// ratés, lignes abandonnées.
type DispatchResult struct {
	Processed int
	Attempted int
	Sent      int
	Failed    int
	Abandoned int
}

// Dispatch prend les notifications ajoutées depuis le dernier passage (au plus BatchSize,
// dans l'ordre), puis envoie les lignes échues de la file. Sans canal réglé, ou au premier
// passage, le curseur est placé sur la dernière notification sans rien prendre (aucun envoi
// de l'historique). Sent compte un envoi réussi par canal.
func (s *Service) Dispatch(ctx context.Context) (DispatchResult, error) {
	var res DispatchResult
	st, err := s.Load(ctx)
	if err != nil {
		return res, err
	}
	if res.Processed, err = s.intake(ctx, st); err != nil {
		return res, err
	}
	err = s.deliver(ctx, st, &res)
	return res, err
}

// intake fait avancer le curseur et crée les lignes de la file, dans une seule transaction.
func (s *Service) intake(ctx context.Context, st Settings) (int, error) {
	cur, ok, err := s.cursor(ctx)
	if err != nil {
		return 0, err
	}
	if !ok {
		last, err := s.maxNotificationID(ctx)
		if err != nil {
			return 0, err
		}
		_, err = s.DB.ExecContext(ctx, `INSERT INTO config ("key", value) VALUES (?, ?) ON CONFLICT("key") DO NOTHING`, CursorKey, strconv.FormatInt(last, 10))
		return 0, err
	}
	var channels []string
	if st.EmailEnabled() {
		channels = append(channels, ChannelEmail)
	}
	if st.WebhookEnabled() {
		channels = append(channels, ChannelWebhook)
	}
	if len(channels) == 0 {
		last, err := s.maxNotificationID(ctx)
		if err != nil || last <= cur {
			return 0, err
		}
		_, err = s.advance(ctx, s.DB, cur, last)
		return 0, err
	}
	type taken struct {
		id       int64
		severity int
		created  time.Time
		local    bool
		resolves sql.NullInt64
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT id, severity, created_at, local_only, resolves FROM notification WHERE id > ? ORDER BY id LIMIT ?`, cur, BatchSize)
	if err != nil {
		return 0, err
	}
	var list []taken
	for rows.Next() {
		var p taken
		if err := rows.Scan(&p.id, &p.severity, &p.created, &p.local, &p.resolves); err != nil {
			rows.Close()
			return 0, err
		}
		list = append(list, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(list) == 0 {
		return 0, err
	}
	now := s.now()
	ts := store.FormatTime(now)
	err = s.DB.InTx(ctx, func(tx *sql.Tx) error {
		// Le curseur avance dans la transaction qui crée les lignes : une notification n'est
		// jamais prise deux fois, ni perdue entre la prise et la file.
		moved, err := s.advance(ctx, tx, cur, list[len(list)-1].id)
		if err != nil {
			return err
		}
		if !moved {
			return errCursorMoved
		}
		for _, p := range list {
			if p.local || now.Sub(p.created) > MaxAge {
				continue
			}
			for _, ch := range channels {
				if p.resolves.Valid {
					// Message de retour (D2) : sur les canaux où l'alerte d'origine est partie
					// (ou part encore), quel que soit le seuil.
					var n int
					if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM alert_delivery WHERE notification_id = ? AND channel = ? AND state <> ?`,
						p.resolves.Int64, ch, StateCancelled).Scan(&n); err != nil {
						return err
					}
					if n == 0 {
						continue
					}
				} else if p.severity < st.MinSeverity {
					continue
				}
				if _, err := tx.ExecContext(ctx, `INSERT INTO alert_delivery (notification_id, channel, state, attempts, next_try, created_at) VALUES (?, ?, ?, 0, ?, ?)`,
					p.id, ch, StatePending, ts, ts); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if errors.Is(err, errCursorMoved) {
		return 0, nil // un autre processus a pris ces notifications
	}
	if err != nil {
		return 0, err
	}
	return len(list), nil
}

var errCursorMoved = errors.New("curseur déplacé par un autre processus")

// queued : ligne échue de la file, avec sa notification.
type queued struct {
	id       int64
	channel  string
	attempts int
	nextTry  time.Time
	severity int
	subject  string
	message  string
	created  time.Time
}

// deliver abandonne les lignes trop anciennes, puis envoie les lignes échues (BatchSize au
// plus). Après un échec sur un canal, ses autres lignes attendent le passage suivant : un
// serveur en panne ne coûte qu'un délai d'envoi par canal et par passage.
func (s *Service) deliver(ctx context.Context, st Settings, res *DispatchResult) error {
	now := s.now()
	if err := s.abandon(ctx, now, res); err != nil {
		return err
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT d.id, d.channel, d.attempts, d.next_try, n.severity, n.subject, n.message, n.created_at
		FROM alert_delivery d JOIN notification n ON n.id = d.notification_id
		WHERE d.state = ? AND d.next_try <= ? ORDER BY d.id LIMIT ?`, StatePending, store.FormatTime(now), BatchSize)
	if err != nil {
		return err
	}
	var list []queued
	for rows.Next() {
		var q queued
		if err := rows.Scan(&q.id, &q.channel, &q.attempts, &q.nextTry, &q.severity, &q.subject, &q.message, &q.created); err != nil {
			rows.Close()
			return err
		}
		list = append(list, q)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	senders := map[string]func(context.Context, Alert) error{}
	if st.EmailEnabled() {
		senders[ChannelEmail] = s.emailSender(st)
	}
	if st.WebhookEnabled() {
		senders[ChannelWebhook] = s.webhookSender(st)
	}
	down := map[string]bool{}
	for _, q := range list {
		send, ok := senders[q.channel]
		if !ok {
			// Canal retiré depuis la prise : rien ne part.
			if _, err := s.DB.ExecContext(ctx, `UPDATE alert_delivery SET state = ?, last_error = ? WHERE id = ? AND state = ?`,
				StateCancelled, "The channel is no longer configured.", q.id, StatePending); err != nil {
				return err
			}
			continue
		}
		if down[q.channel] {
			continue
		}
		// Réservation : un seul processus envoie la ligne.
		r, err := s.DB.ExecContext(ctx, `UPDATE alert_delivery SET next_try = ?, attempts = attempts + 1 WHERE id = ? AND state = ? AND next_try = ?`,
			store.FormatTime(now.Add(ClaimLease)), q.id, StatePending, store.FormatTime(q.nextTry))
		if err != nil {
			return err
		}
		if n, _ := r.RowsAffected(); n != 1 {
			continue
		}
		res.Attempted++
		a := Alert{Severity: q.severity, Subject: q.subject, Message: q.message, Time: q.created, Host: s.Host}
		if err := send(ctx, a); err != nil {
			res.Failed++
			down[q.channel] = true
			msg := trimForLog(err.Error())
			s.logger().Warn("alerte non envoyée, reprise prévue", "canal", q.channel, "ligne", q.id, "essai", q.attempts+1, "erreur", msg)
			after := s.now()
			if _, err := s.DB.ExecContext(ctx, `UPDATE alert_delivery SET next_try = ?, last_error = ? WHERE id = ? AND state = ?`,
				store.FormatTime(after.Add(retryDelay(q.attempts+1))), msg, q.id, StatePending); err != nil {
				return err
			}
			continue
		}
		res.Sent++
		if _, err := s.DB.ExecContext(ctx, `UPDATE alert_delivery SET state = ?, sent_at = ?, last_error = '' WHERE id = ?`,
			StateSent, store.FormatTime(s.now()), q.id); err != nil {
			return err
		}
	}
	return nil
}

// abandon passe en échec les lignes en attente depuis RetryFor ; une notification locale par
// canal le signale dans le panneau.
func (s *Service) abandon(ctx context.Context, now time.Time, res *DispatchResult) error {
	limit := store.FormatTime(now.Add(-RetryFor))
	for _, ch := range []string{ChannelEmail, ChannelWebhook} {
		var last string
		var n int
		if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(MAX(last_error), '') FROM alert_delivery WHERE state = ? AND channel = ? AND created_at <= ?`,
			StatePending, ch, limit).Scan(&n, &last); err != nil {
			return err
		}
		if n == 0 {
			continue
		}
		if _, err := s.DB.ExecContext(ctx, `UPDATE alert_delivery SET state = ? WHERE state = ? AND channel = ? AND created_at <= ?`,
			StateFailed, StatePending, ch, limit); err != nil {
			return err
		}
		res.Abandoned += n
		label := "e-mail"
		if ch == ChannelWebhook {
			label = "webhook"
		}
		msg := fmt.Sprintf("%d alert(s) could not be sent by %s for %d hours and were given up.", n, label, int(RetryFor.Hours()))
		if last != "" {
			msg += " Last error: " + last + "."
		}
		msg += " Check Settings > SMTP and Settings > Alerts; the alerts are still listed here."
		s.logger().Error("alertes abandonnées", "canal", ch, "nombre", n, "erreur", last)
		if _, err := notify.AddLocal(ctx, s.DB, notify.SeverityCritical, "Alert delivery failed ("+label+")", msg, now); err != nil {
			return err
		}
	}
	return nil
}

// Run envoie les alertes jusqu'à l'annulation de ctx : un passage au démarrage, à chaque
// réveil (wake, notification ajoutée par ce processus) et toutes les interval. Une erreur
// est journalisée, le passage suivant est tenté. Ne renvoie qu'à l'arrêt.
func (s *Service) Run(ctx context.Context, wake <-chan struct{}, interval time.Duration) {
	if interval <= 0 {
		interval = PollInterval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		for {
			r, err := s.Dispatch(ctx)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				s.logger().Error("envoi des alertes", "erreur", err)
				break
			}
			// Lot plein : d'autres notifications ou envois attendent, passage suivant tout de suite.
			if (r.Processed < BatchSize && r.Attempted < BatchSize) || ctx.Err() != nil {
				break
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-wake:
		case <-t.C:
		}
	}
}

// Hints : rappels (secret.Hint : points et 3 derniers caractères) du mot de passe SMTP et du
// secret du webhook enregistrés, pour les champs laissés vides ; vide si absent ou illisible.
func (s *Service) Hints(st Settings) (smtpPassword, webhookSecret string) {
	hint := func(enc string) string {
		if enc == "" || s.Cipher == nil {
			return ""
		}
		v, err := s.Cipher.Decrypt(enc)
		if err != nil {
			return ""
		}
		return secret.Hint(v)
	}
	return hint(st.SMTP.PasswordEnc), hint(st.Webhook.SecretEnc)
}

// OAuthHints : rappels du secret client et du jeton de rafraîchissement OAuth enregistrés.
func (s *Service) OAuthHints(st Settings) (clientSecret, refreshToken string) {
	hint := func(enc string) string {
		if enc == "" || s.Cipher == nil {
			return ""
		}
		v, err := s.Cipher.Decrypt(enc)
		if err != nil {
			return ""
		}
		return secret.Hint(v)
	}
	return hint(st.SMTP.OAuthClientSecretEnc), hint(st.SMTP.OAuthRefreshTokenEnc)
}

// Heartbeat envoie le signal de vie (GET de HeartbeatURL, même client que le webhook : adresses
// privées refusées, aucune redirection, délai borné). Rien sans URL réglée.
func (s *Service) Heartbeat(ctx context.Context) error {
	st, err := s.Load(ctx)
	if err != nil || st.HeartbeatURL == "" {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, st.HeartbeatURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "W3Panel heartbeat")
	resp, err := s.hook().client().Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("signal de vie : réponse %d", resp.StatusCode)
	}
	return nil
}
