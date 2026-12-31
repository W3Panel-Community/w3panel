package panel

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/alerts"
	"w3panel/internal/notify"
	"w3panel/internal/session"
	"w3panel/internal/web"
)

// alertsCSRF : identifiant du jeton CSRF des formulaires de la page des alertes.
const alertsCSRF = "alerts-settings"

// Événements du journal d'audit (jamais de secret dans les données).
const (
	eventAlertsUpdate = "ADMIN_ALERTS_SETTINGS_UPDATE"
	eventAlertsTest   = "ADMIN_ALERTS_TEST"
)

// alertTestTimeout : durée maximale d'un envoi d'essai (les envois ont aussi leurs délais).
const alertTestTimeout = 45 * time.Second

// registerAdminAlertPages : onglets « Alerts » (seuil de gravité, destinataires des alertes par
// e-mail, webhook) et « SMTP » (serveur d'envoi, séparé à la demande de l'utilisateur du 17 nov.
// 2026 ; sans destinataires depuis G-311 : le serveur pourra servir à d'autres envois) des
// réglages d'administration (G-068), boutons d'essai.
// Les deux onglets enregistrent les mêmes réglages : chacun ne reçoit que ses champs, les
// autres sont repris des valeurs enregistrées.
func (p *Panel) registerAdminAlertPages(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/settings/alerts", p.adminAlerts)
	mux.HandleFunc("POST /admin/settings/alerts", p.adminAlertsSave)
	mux.HandleFunc("GET /admin/settings/smtp", p.adminSMTP)
	mux.HandleFunc("POST /admin/settings/smtp", p.adminSMTPSave)
	mux.HandleFunc("POST /admin/settings/alerts/test/{channel}", p.adminAlertsTest)
	mux.HandleFunc("POST /admin/settings/smtp/test", p.adminSMTPTest)
}

// Pages des deux onglets.
const (
	alertsPage   = "/admin/settings/alerts"
	smtpPage     = "/admin/settings/smtp"
	alertsTpl    = "Admin/Settings/alerts.html.twig"
	smtpTpl      = "Admin/Settings/smtp.html.twig"
	smtpSavedMsg = "The SMTP settings have been saved."
)

// savedInput : réglages enregistrés sous forme de saisie (mot de passe et secret vides :
// gardés à l'enregistrement).
func savedInput(st alerts.Settings) alerts.Input {
	return alerts.Input{MinSeverity: st.MinSeverity, SMTPHost: st.SMTP.Host, SMTPPort: st.SMTP.Port, SMTPSecurity: st.SMTP.Security,
		SMTPAuth: st.SMTP.Auth, SMTPOAuthTokenURL: st.SMTP.OAuthTokenURL, SMTPOAuthClientID: st.SMTP.OAuthClientID, SMTPOAuthScope: st.SMTP.OAuthScope,
		SMTPUser: st.SMTP.User, SMTPFrom: st.SMTP.From, Recipients: strings.Join(st.Recipients, ", "), WebhookURL: st.Webhook.URL, HeartbeatURL: st.HeartbeatURL,
		RepeatHours: st.RepeatHours, LogEvents: st.LogEvents}
}

// alertsAllowed : administrateur connecté et service des alertes présent. La zone /admin
// est déjà réservée aux administrateurs ; le contrôle est refait ici (secrets).
func (p *Panel) alertsAllowed(w http.ResponseWriter, r *http.Request) bool {
	if u := CurrentUser(r.Context()); u == nil || !u.IsAdmin() {
		p.denied(w, r)
		return false
	}
	if p.Alerts == nil {
		p.renderInternalError(w, r, errors.New("service des alertes indisponible"))
		return false
	}
	return true
}

// severityOptions : choix du seuil de gravité (valeur, libellé).
func severityOptions() [][]any {
	return [][]any{{1, "Info"}, {2, "Warning"}, {3, "Critical"}}
}

// adminAlerts affiche les réglages enregistrés (sans mot de passe ni secret).
func (p *Panel) adminAlerts(w http.ResponseWriter, r *http.Request) {
	if !p.alertsAllowed(w, r) {
		return
	}
	st, err := p.Alerts.Load(r.Context())
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	p.renderAlerts(w, r, alertsTpl, st, savedInput(st), nil)
}

// adminSMTP affiche l'onglet SMTP (sans mot de passe).
func (p *Panel) adminSMTP(w http.ResponseWriter, r *http.Request) {
	if !p.alertsAllowed(w, r) {
		return
	}
	st, err := p.Alerts.Load(r.Context())
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	p.renderAlerts(w, r, smtpTpl, st, savedInput(st), nil)
}

// renderAlerts affiche l'onglet tpl avec la saisie in et les messages d'erreur.
func (p *Panel) renderAlerts(w http.ResponseWriter, r *http.Request, tpl string, st alerts.Settings, in alerts.Input, errs []string) {
	tr := p.translator(r)
	msgs := make([]string, 0, len(errs))
	for _, e := range errs {
		msgs = append(msgs, tr(e))
	}
	passwordHint, secretHint := p.Alerts.Hints(st)
	// État de la file d'envoi (G-411) : une erreur de lecture n'empêche pas la page.
	// Fuseau du compte pour les dates de l'état de l'envoi.
	alertsUser := userView(CurrentUser(r.Context()))
	alertsUser["timezone"] = p.userLocation(r).String()
	status := map[string]any{}
	if list, err := p.Alerts.Status(r.Context()); err != nil {
		web.LoggerFrom(r.Context()).Error("état de l'envoi des alertes", "erreur", err)
	} else {
		for ch, c := range list {
			status[ch] = map[string]any{"hasLastSent": !c.LastSent.IsZero(), "lastSent": c.LastSent, "pending": c.Pending, "failed": c.Failed, "lastError": c.LastError}
		}
	}
	oauthSecretHint, oauthRefreshHint := p.Alerts.OAuthHints(st)
	p.render(w, r, tpl, map[string]any{
		"form": map[string]any{"minSeverity": in.MinSeverity, "smtpHost": in.SMTPHost, "smtpPort": in.SMTPPort, "smtpSecurity": in.SMTPSecurity,
			"smtpAuth": in.SMTPAuth, "smtpUser": in.SMTPUser,
			"oauthTokenURL": in.SMTPOAuthTokenURL, "oauthClientID": in.SMTPOAuthClientID, "oauthScope": in.SMTPOAuthScope, "smtpFrom": in.SMTPFrom, "recipients": in.Recipients, "webhookURL": in.WebhookURL, "heartbeatURL": in.HeartbeatURL,
			"repeatHours": in.RepeatHours, "logEvents": in.LogEvents},
		"logEventChoices": [][]any{{alerts.LogEventsOff, "Never"}, {alerts.LogEventsCritical, "Critical events"}, {alerts.LogEventsError, "Critical events and repeated errors"}},
		"deliveryStatus":  status, "statusDays": alerts.StatusDays, "user": alertsUser, "minRepeat": notify.MinRepeatHours, "maxRepeat": notify.MaxRepeatHours,
		"passwordSet": st.SMTP.PasswordEnc != "", "secretSet": st.Webhook.SecretEnc != "", "passwordHint": passwordHint, "secretHint": secretHint,
		"oauthSecretSet": st.SMTP.OAuthClientSecretEnc != "", "oauthRefreshSet": st.SMTP.OAuthRefreshTokenEnc != "",
		"oauthSecretHint": oauthSecretHint, "oauthRefreshHint": oauthRefreshHint,
		"googleTokenURL": alerts.GoogleTokenURL, "microsoftTokenURL": alerts.MicrosoftTokenURL,
		"emailEnabled": st.EmailEnabled(), "smtpConfigured": st.SMTPConfigured(), "webhookEnabled": st.WebhookEnabled(),
		"testEmailTo": currentUserEmail(r),
		"severities":  severityOptions(), "formErrors": msgs, "signatureHeader": alerts.SignatureHeader,
	})
}

// adminAlertsSave enregistre l'onglet Alerts (seuil, webhook) ; réglages SMTP repris des
// valeurs enregistrées. Secret laissé vide : valeur enregistrée gardée.
func (p *Panel) adminAlertsSave(w http.ResponseWriter, r *http.Request) {
	p.saveAlertSettings(w, r, alertsTpl, alertsPage, "The alert settings have been saved.", func(in *alerts.Input, form func(string) string, atoi func(string) int) {
		in.MinSeverity, in.WebhookURL, in.Secret = atoi("min_severity"), form("webhook_url"), form("webhook_secret")
		in.Recipients = form("alert_recipients")
		in.HeartbeatURL = form("heartbeat_url")
		in.LogEvents = form("log_events")
		// Intervalle de rappel (G-411) : vide ou illisible, valeur enregistrée gardée.
		in.RepeatHours = atoi("repeat_hours")
	})
}

// adminSMTPSave enregistre l'onglet SMTP ; seuil et webhook repris des valeurs enregistrées.
// Mot de passe laissé vide : valeur enregistrée gardée.
func (p *Panel) adminSMTPSave(w http.ResponseWriter, r *http.Request) {
	p.saveAlertSettings(w, r, smtpTpl, smtpPage, smtpSavedMsg, func(in *alerts.Input, form func(string) string, atoi func(string) int) {
		in.SMTPHost, in.SMTPPort, in.SMTPSecurity = form("smtp_host"), atoi("smtp_port"), form("smtp_security")
		in.SMTPUser, in.SMTPPassword, in.SMTPFrom = form("smtp_user"), form("smtp_password"), form("smtp_from")
		in.SMTPAuth = form("smtp_auth")
		in.SMTPOAuthTokenURL, in.SMTPOAuthClientID, in.SMTPOAuthScope = form("smtp_oauth_token_url"), form("smtp_oauth_client_id"), form("smtp_oauth_scope")
		in.SMTPOAuthClientSecret, in.SMTPOAuthRefreshToken = form("smtp_oauth_client_secret"), form("smtp_oauth_refresh_token")
	})
}

// saveAlertSettings : réglages enregistrés, complétés par les champs de l'onglet (fill), puis
// enregistrés ; refus : onglet réaffiché avec la saisie et les messages.
func (p *Panel) saveAlertSettings(w http.ResponseWriter, r *http.Request, tpl, page, done string, fill func(in *alerts.Input, form func(string) string, atoi func(string) int)) {
	if !p.alertsAllowed(w, r) {
		return
	}
	s := session.From(r.Context())
	if !s.ValidCSRF(alertsCSRF, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	cur, err := p.Alerts.Load(r.Context())
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	in := savedInput(cur)
	atoi := func(k string) int { n, _ := strconv.Atoi(strings.TrimSpace(r.PostFormValue(k))); return n }
	fill(&in, r.PostFormValue, atoi)
	msgs, err := p.Alerts.Save(r.Context(), in, false)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	if len(msgs) > 0 {
		p.renderAlerts(w, r, tpl, cur, in, msgs)
		return
	}
	st, _ := p.Alerts.Load(r.Context())
	p.audit(r, eventAlertsUpdate, map[string]any{"minSeverity": st.MinSeverity, "email": st.EmailEnabled(), "webhook": st.WebhookEnabled(), "logEvents": st.LogEvents})
	s.AddFlash("success", p.translator(r)(done))
	http.Redirect(w, r, page, http.StatusFound)
}

// adminAlertsTest envoie une alerte d'essai sur un canal (email ou webhook) avec les
// réglages enregistrés. L'envoi est synchrone mais borné ; le résultat est affiché.
func (p *Panel) adminAlertsTest(w http.ResponseWriter, r *http.Request) {
	if !p.alertsAllowed(w, r) {
		return
	}
	s := session.From(r.Context())
	if !s.ValidCSRF(alertsCSRF, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	channel := r.PathValue("channel")
	if channel != "email" && channel != "webhook" {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), alertTestTimeout)
	defer cancel()
	err := p.Alerts.SendTest(ctx, channel)
	p.audit(r, eventAlertsTest, map[string]any{"channel": channel, "success": err == nil})
	tr := p.translator(r)
	if err != nil {
		web.LoggerFrom(r.Context()).Warn("essai d'alerte", "canal", channel, "erreur", err)
		s.AddFlash("danger", tr("The test alert could not be sent:")+" "+err.Error())
	} else {
		s.AddFlash("success", tr("The test alert has been sent."))
	}
	http.Redirect(w, r, alertsPage, http.StatusFound)
}

// currentUserEmail : adresse du compte connecté ("" sans compte).
func currentUserEmail(r *http.Request) string {
	if u := CurrentUser(r.Context()); u != nil {
		return u.Email
	}
	return ""
}

// adminSMTPTest envoie un e-mail d'essai à l'adresse du compte connecté avec le serveur SMTP
// enregistré (onglet SMTP, G-311 : plus de destinataires dans cet onglet).
func (p *Panel) adminSMTPTest(w http.ResponseWriter, r *http.Request) {
	if !p.alertsAllowed(w, r) {
		return
	}
	s := session.From(r.Context())
	if !s.ValidCSRF(alertsCSRF, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), alertTestTimeout)
	defer cancel()
	err := p.Alerts.SendSMTPTest(ctx, currentUserEmail(r))
	p.audit(r, eventAlertsTest, map[string]any{"channel": "smtp", "success": err == nil})
	tr := p.translator(r)
	if err != nil {
		web.LoggerFrom(r.Context()).Warn("essai du serveur SMTP", "erreur", err)
		s.AddFlash("danger", tr("The test e-mail could not be sent:")+" "+err.Error())
	} else {
		s.AddFlash("success", tr("The test e-mail has been sent."))
	}
	http.Redirect(w, r, smtpPage, http.StatusFound)
}
