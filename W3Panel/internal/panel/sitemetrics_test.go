package panel

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/alerts"
	"w3panel/internal/secret"
	"w3panel/internal/store"
)

// seedSiteMetrics écrit des mesures récentes pour le site siteID.
func (e *env) seedSiteMetrics(t *testing.T, siteID int64, cpu float64, mem int64) {
	t.Helper()
	at := store.FormatTime(e.now.UTC().Add(-2 * time.Minute).Truncate(time.Minute))
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO w3panel_site_cpu (site_id, created_at, value) VALUES (?, ?, ?)`, []any{siteID, at, cpu}},
		{`INSERT INTO w3panel_site_memory (site_id, created_at, value) VALUES (?, ?, ?)`, []any{siteID, at, mem}},
		{`INSERT INTO w3panel_site_disk_usage (site_id, created_at, value) VALUES (?, ?, ?)`, []any{siteID, at, 3 << 30}},
	} {
		if _, err := e.p.DB.Exec(q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
}

// Contrat : onglet « Monitoring » des sites retiré (G-340) : ni onglet ni page.
func TestSiteMonitoringTabRemoved(t *testing.T) {
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.seedSite(t)
	e.login(t, "admin", "admin123!")
	if _, body := e.get(t, "/site/www.example.test/settings"); strings.Contains(body, "/monitoring") {
		t.Fatalf("onglet encore présent :\n%s", body)
	}
	if resp, body := e.get(t, "/site/www.example.test/monitoring"); resp.StatusCode == http.StatusOK && strings.Contains(body, "data-chart ") {
		t.Fatal("page encore servie")
	}
}

// Contrat : classement des sites réservé aux administrateurs, du plus gourmand au moins
// gourmand selon la clé choisie.
func TestAdminSiteUsagePage(t *testing.T) {
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.addUser(t, "sam", "sam12345!", account.RoleSiteManager, false, "SSSSSSSSSSSSSSSS")
	e.addSite(t, "a.example.test")
	e.addSite(t, "b.example.test")
	e.seedSiteMetrics(t, 1, 5, 900<<20)
	e.seedSiteMetrics(t, 2, 40, 100<<20)
	e.login(t, "admin", "admin123!")
	cpuOrder := regexp.MustCompile(`data-site-cpu="([^"]+)"`)
	order := func(path string) []string {
		resp, body := e.get(t, path)
		if resp.StatusCode != http.StatusOK {
			t.Fatal(path, resp.StatusCode)
		}
		var out []string
		for _, m := range cpuOrder.FindAllStringSubmatch(body, -1) {
			out = append(out, m[1])
		}
		return out
	}
	if got := strings.Join(order("/admin/site-usage"), ","); got != "b.example.test,a.example.test" {
		t.Fatalf("cpu : %s", got)
	}
	if got := strings.Join(order("/admin/site-usage?sort=memory&timeRange=5"), ","); got != "a.example.test,b.example.test" {
		t.Fatalf("mémoire : %s", got)
	}
	// Gestionnaire de sites : classement visible (demande de l'utilisateur du 17 nov. 2026) ;
	// rôle Utilisateur : refusé.
	sam := e.otherClient()
	sam.login(t, "sam", "sam12345!")
	if resp, body := sam.get(t, "/admin/site-usage"); resp.StatusCode != http.StatusOK || !strings.Contains(body, "a.example.test") {
		t.Fatal("classement refusé au gestionnaire de sites")
	}
	e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "BBBBBBBBBBBBBBBB")
	bob := e.otherClient()
	bob.login(t, "bob", "bob12345!")
	if resp, body := bob.get(t, "/admin/site-usage"); resp.StatusCode == http.StatusOK || strings.Contains(body, "a.example.test") {
		t.Fatal("classement visible par le rôle Utilisateur")
	}
}

var alertsTokenRe = regexp.MustCompile(`name="_token" value="([^"]+)"`)

// alertsEnv prépare la page des alertes avec un service réel (base du test).
func alertsEnv(t *testing.T) *env {
	t.Helper()
	e := setup(t)
	c, _ := secret.New([]byte("app-secret"))
	e.p.Alerts = &alerts.Service{DB: e.p.DB, Cipher: c, Host: "srv1", Now: time.Now, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.login(t, "admin", "admin123!")
	return e
}

// Contrat : onglets « Alerts » (seuil, webhook) et « SMTP » des réglages ; CSRF exigé ; mot de
// passe et secret chiffrés et jamais réaffichés ; saisie invalide refusée avec son message ;
// chaque onglet n'enregistre que ses champs, sans effacer ceux de l'autre (onglet SMTP séparé
// à la demande de l'utilisateur du 17 nov. 2026).
func TestAdminAlertsSettings(t *testing.T) {
	e := alertsEnv(t)
	resp, body := e.get(t, "/admin/settings/alerts")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `href="/admin/settings/alerts" aria-current="page"`) ||
		!strings.Contains(body, `href="/admin/settings/smtp"`) || strings.Contains(body, `name="smtp_host"`) {
		t.Fatalf("onglet Alerts : %d", resp.StatusCode)
	}
	tok := alertsTokenRe.FindStringSubmatch(body)[1]
	smtpForm := url.Values{"smtp_host": {"smtp.example.com"}, "smtp_port": {"465"}, "smtp_security": {"tls"},
		"smtp_user": {"alerts"}, "smtp_password": {"Sup3r-secret-pw"}, "smtp_from": {"panel@example.com"},
		"smtp_recipients": {"ignored@example.com"}} // G-311 : plus de destinataires dans l'onglet SMTP (champ ignoré)
	if resp := e.post(t, "/admin/settings/smtp", smtpForm); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("SMTP sans CSRF : %d", resp.StatusCode)
	}
	smtpForm.Set("_token", tok)
	if resp := e.post(t, "/admin/settings/smtp", smtpForm); resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/admin/settings/smtp" {
		t.Fatalf("SMTP : %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	alertsForm := url.Values{"min_severity": {"3"}, "webhook_url": {"https://hooks.example.com/x"}, "webhook_secret": {"hook-secret-0123456789"}, "alert_recipients": {"ops@example.com"},
		"smtp_host": {""}} // champ d'un autre onglet : ignoré
	if resp := e.post(t, "/admin/settings/alerts", alertsForm); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("Alerts sans CSRF : %d", resp.StatusCode)
	}
	alertsForm.Set("_token", tok)
	if resp := e.post(t, "/admin/settings/alerts", alertsForm); resp.StatusCode != http.StatusFound {
		t.Fatalf("Alerts : %d", resp.StatusCode)
	}
	st, _ := e.p.Alerts.Load(context.Background())
	if st.MinSeverity != 3 || !st.EmailEnabled() || !st.WebhookEnabled() || st.SMTP.Security != "tls" || st.SMTP.PasswordEnc == "" {
		t.Fatalf("réglages SMTP effacés par l'onglet Alerts : %+v", st)
	}
	// Onglet SMTP réenregistré (mot de passe vide : gardé) : seuil et webhook intacts.
	smtpForm.Set("smtp_password", "")
	smtpForm.Set("smtp_port", "587")
	if resp := e.post(t, "/admin/settings/smtp", smtpForm); resp.StatusCode != http.StatusFound {
		t.Fatalf("SMTP : %d", resp.StatusCode)
	}
	st, _ = e.p.Alerts.Load(context.Background())
	if st.MinSeverity != 3 || !st.WebhookEnabled() || st.Webhook.SecretEnc == "" || st.SMTP.Port != 587 || st.SMTP.PasswordEnc == "" {
		t.Fatalf("seuil ou webhook effacés par l'onglet SMTP : %+v", st)
	}
	var raw string
	e.p.DB.QueryRow(`SELECT value FROM config WHERE "key" = ?`, alerts.SettingsKey).Scan(&raw)
	_, smtpBody := e.get(t, "/admin/settings/smtp")
	_, alertsBody := e.get(t, "/admin/settings/alerts")
	for _, s := range []string{raw, smtpBody, alertsBody} {
		if strings.Contains(s, "Sup3r-secret-pw") || strings.Contains(s, "hook-secret-0123456789") {
			t.Fatal("secret en clair dans la base ou la page")
		}
	}
	// Rappel des 3 derniers caractères des secrets enregistrés dans les champs vides.
	// G-311 : destinataires dans l'onglet Alerts seulement, gardés quand l'onglet SMTP est réenregistré.
	if strings.Contains(smtpBody, "recipients") || !strings.Contains(alertsBody, `name="alert_recipients"`) || !strings.Contains(alertsBody, ">ops@example.com</textarea>") {
		t.Fatal("destinataires : onglet SMTP ou Alerts")
	}
	if st, _ := e.p.Alerts.Load(context.Background()); len(st.Recipients) != 1 || st.Recipients[0] != "ops@example.com" || !st.EmailEnabled() {
		t.Fatalf("destinataires perdus : %+v", st.Recipients)
	}
	if !strings.Contains(smtpBody, `placeholder="Unchanged ••••••••-pw"`) || !strings.Contains(alertsBody, `placeholder="Unchanged ••••••••789"`) {
		t.Fatal("rappel des secrets SMTP ou webhook absent")
	}
	if !strings.Contains(smtpBody, "The SMTP settings have been saved.") || !strings.Contains(smtpBody, `value="smtp.example.com"`) ||
		!strings.Contains(smtpBody, `href="/admin/settings/smtp" aria-current="page"`) {
		t.Fatal("onglet SMTP après enregistrement")
	}
	// G-307 : authentification SMTP ; formulaire sans le champ : automatique ; LOGIN enregistré et
	// resélectionné ; valeur inconnue refusée sans rien changer.
	if st, _ = e.p.Alerts.Load(context.Background()); st.SMTP.Auth != alerts.AuthAuto || !strings.Contains(smtpBody, `<option value="auto" selected>`) {
		t.Fatalf("authentification par défaut : %q", st.SMTP.Auth)
	}
	smtpForm.Set("smtp_auth", "login")
	if resp := e.post(t, "/admin/settings/smtp", smtpForm); resp.StatusCode != http.StatusFound {
		t.Fatalf("SMTP LOGIN : %d", resp.StatusCode)
	}
	if st, _ = e.p.Alerts.Load(context.Background()); st.SMTP.Auth != alerts.AuthLogin || st.SMTP.PasswordEnc == "" {
		t.Fatalf("LOGIN non enregistré : %+v", st.SMTP)
	}
	if _, b := e.get(t, "/admin/settings/smtp"); !strings.Contains(b, `<option value="login" selected>LOGIN</option>`) ||
		!strings.Contains(b, `<option value="xoauth2">XOAUTH2</option>`) || !strings.Contains(b, `<option value="oauthbearer">OAUTHBEARER</option>`) ||
		!strings.Contains(b, "data-smtp-oauth") || !strings.Contains(b, `name="smtp_oauth_refresh_token" value=""`) ||
		!strings.Contains(b, `<option value="https://oauth2.googleapis.com/token">Google</option>`) {
		t.Fatal("choix d'authentification ou champs OAuth absents")
	}
	// XOAUTH2 sans adresse du jeton ni jeton de rafraîchissement : refusé avec les messages.
	smtpForm.Set("smtp_auth", "xoauth2")
	if resp, b := e.postForm(t, "/admin/settings/smtp", smtpForm); resp.StatusCode != http.StatusOK || !strings.Contains(b, "Enter the OAuth token URL.") ||
		!strings.Contains(b, "Enter the OAuth client ID.") || !strings.Contains(b, "Enter the OAuth refresh token.") {
		t.Fatalf("XOAUTH2 incomplet : %d", resp.StatusCode)
	}
	smtpForm.Set("smtp_auth", "cram-md5")
	if resp, b := e.postForm(t, "/admin/settings/smtp", smtpForm); resp.StatusCode != http.StatusOK || !strings.Contains(b, "Choose Automatic, PLAIN, LOGIN, XOAUTH2 or OAUTHBEARER for the SMTP authentication.") {
		t.Fatalf("mécanisme inconnu : %d", resp.StatusCode)
	}
	if st, _ = e.p.Alerts.Load(context.Background()); st.SMTP.Auth != alerts.AuthLogin {
		t.Fatalf("mécanisme changé malgré le refus : %q", st.SMTP.Auth)
	}
	smtpForm.Set("smtp_auth", "login")
	// Webhook vers les métadonnées du fournisseur cloud : refusé, rien n'est modifié.
	alertsForm.Set("webhook_url", "https://169.254.169.254/latest")
	resp, body = e.postForm(t, "/admin/settings/alerts", alertsForm)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "must not point to a private, loopback or link-local address") {
		t.Fatalf("%d", resp.StatusCode)
	}
	if st2, _ := e.p.Alerts.Load(context.Background()); st2.Webhook.URL != "https://hooks.example.com/x" {
		t.Fatal("saisie refusée enregistrée")
	}
	// Saisie SMTP invalide : onglet SMTP réaffiché avec le message.
	smtpForm.Set("smtp_port", "70000")
	if resp, body := e.postForm(t, "/admin/settings/smtp", smtpForm); resp.StatusCode != http.StatusOK || !strings.Contains(body, `id="smtp-form"`) {
		t.Fatalf("SMTP invalide : %d", resp.StatusCode)
	}
}

// Contrat : boutons d'essai : envoi réel avec les réglages enregistrés, résultat affiché ;
// canal non réglé : message d'erreur ; CSRF exigé.
func TestAdminAlertsSendTest(t *testing.T) {
	e := alertsEnv(t)
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(alerts.SignatureHeader) != "" {
			hits.Add(1)
		}
	}))
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	e.p.Alerts.Hook = &alerts.WebhookSender{AllowInsecureLocalhost: true, TLSConfig: &tls.Config{RootCAs: pool}, Timeout: 2 * time.Second}
	if msgs, err := e.p.Alerts.Save(context.Background(), alerts.Input{MinSeverity: 1, WebhookURL: srv.URL, Secret: "hook-secret-0123456789"}, true); err != nil || len(msgs) > 0 {
		t.Fatal(msgs, err)
	}
	_, body := e.get(t, "/admin/settings/alerts")
	tok := alertsTokenRe.FindStringSubmatch(body)[1]
	if resp := e.post(t, "/admin/settings/alerts/test/webhook", url.Values{}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("sans CSRF : %d", resp.StatusCode)
	}
	if resp := e.post(t, "/admin/settings/alerts/test/webhook", url.Values{"_token": {tok}}); resp.StatusCode != http.StatusFound || hits.Load() != 1 {
		t.Fatalf("%d, %d envoi(s)", resp.StatusCode, hits.Load())
	}
	if _, body := e.get(t, "/admin/settings/alerts"); !strings.Contains(body, "The test alert has been sent.") {
		t.Fatal("résultat de l'essai absent")
	}
	// Essai d'e-mail des alertes : bouton de l'onglet Alerts (G-311), retour à cet onglet.
	if resp := e.post(t, "/admin/settings/alerts/test/email", url.Values{"_token": {tok}}); resp.Header.Get("Location") != "/admin/settings/alerts" {
		t.Fatalf("retour après l'essai d'e-mail : %q", resp.Header.Get("Location"))
	}
	if _, body := e.get(t, "/admin/settings/alerts"); !strings.Contains(body, "The test alert could not be sent: E-mail alerts are not configured.") {
		t.Fatal("échec de l'essai non affiché")
	}
	// Essai du serveur SMTP (onglet SMTP) : vers l'adresse du compte connecté ; sans serveur, refus.
	if resp := e.post(t, "/admin/settings/smtp/test", url.Values{}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("essai SMTP sans CSRF : %d", resp.StatusCode)
	}
	if resp := e.post(t, "/admin/settings/smtp/test", url.Values{"_token": {tok}}); resp.Header.Get("Location") != "/admin/settings/smtp" {
		t.Fatalf("retour après l'essai SMTP : %q", resp.Header.Get("Location"))
	}
	if _, body := e.get(t, "/admin/settings/smtp"); !strings.Contains(body, "The test e-mail could not be sent: The SMTP server is not configured.") || !strings.Contains(body, "data-smtp-test-to>") {
		t.Fatal("échec de l'essai SMTP non affiché")
	}
	if resp := e.post(t, "/admin/settings/alerts/test/sms", url.Values{"_token": {tok}}); resp.StatusCode != http.StatusBadRequest {
		t.Fatal(resp.StatusCode)
	}
}
