package alerts

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/notify"
	"w3panel/internal/secret"
	"w3panel/internal/store"
)

var ctx = context.Background()

// newService prépare une base migrée et un service d'alertes dont l'horloge est now.
func newService(t *testing.T, now time.Time) *Service {
	t.Helper()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	c, _ := secret.New([]byte("app-secret"))
	return &Service{DB: db, Cipher: c, Host: "srv1", Now: func() time.Time { return now }, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

// rawSettings renvoie le JSON enregistré.
func rawSettings(t *testing.T, s *Service) string {
	var v string
	s.DB.QueryRow(`SELECT value FROM config WHERE "key" = ?`, SettingsKey).Scan(&v)
	return v
}

// Contrat : saisie validée ; mot de passe SMTP et secret du webhook chiffrés (jamais en
// clair dans la base) ; champs secrets vides : valeurs gardées ; canal vidé : désactivé.
func TestSaveValidatesAndEncryptsSecrets(t *testing.T) {
	s := newService(t, time.Now())
	in := Input{MinSeverity: 2, SMTPHost: "smtp.example.com", SMTPPort: 587, SMTPSecurity: SecurityStartTLS, SMTPUser: "alerts",
		SMTPPassword: "pa55word-secret", SMTPFrom: "panel@example.com", Recipients: "ops@example.com, oncall@example.com",
		WebhookURL: "https://hooks.example.com/x", Secret: "webhook-secret-123456"}
	if msgs, err := s.Save(ctx, in, false); err != nil || len(msgs) != 0 {
		t.Fatal(msgs, err)
	}
	raw := rawSettings(t, s)
	if strings.Contains(raw, "pa55word-secret") || strings.Contains(raw, "webhook-secret-123456") {
		t.Fatalf("secret en clair : %s", raw)
	}
	st, _ := s.Load(ctx)
	if p, _ := s.Cipher.Decrypt(st.SMTP.PasswordEnc); p != "pa55word-secret" || len(st.Recipients) != 2 || !st.EmailEnabled() || !st.WebhookEnabled() {
		t.Fatalf("%+v", st)
	}
	// Sans nouveau mot de passe ni secret : gardés.
	in.SMTPPassword, in.Secret, in.MinSeverity = "", "", 3
	if msgs, _ := s.Save(ctx, in, false); len(msgs) != 0 {
		t.Fatal(msgs)
	}
	st2, _ := s.Load(ctx)
	if st2.SMTP.PasswordEnc != st.SMTP.PasswordEnc || st2.Webhook.SecretEnc != st.Webhook.SecretEnc || st2.MinSeverity != 3 {
		t.Fatal("secrets non gardés")
	}
	// Autre serveur : le mot de passe enregistré n'est pas réutilisé.
	in.SMTPHost = "smtp.other.example.com"
	if msgs, _ := s.Save(ctx, in, false); len(msgs) != 1 || msgs[0] != "Enter the SMTP password." {
		t.Fatal(msgs)
	}
	// Saisies refusées : rien n'est enregistré.
	for _, bad := range []Input{
		{MinSeverity: 0},
		{MinSeverity: 2, SMTPHost: "smtp.example.com", SMTPPort: 0, SMTPSecurity: SecurityStartTLS, SMTPFrom: "a@b.test", Recipients: "c@d.test"},
		{MinSeverity: 2, SMTPHost: "smtp.example.com", SMTPPort: 25, SMTPSecurity: "none", SMTPFrom: "a@b.test", Recipients: "c@d.test"},
		{MinSeverity: 2, SMTPHost: "smtp.example.com", SMTPPort: 25, SMTPSecurity: SecurityTLS, SMTPFrom: "a@b.test\r\nBcc: x@y.test", Recipients: "c@d.test"},
		{MinSeverity: 2, SMTPHost: "smtp.example.com", SMTPPort: 25, SMTPSecurity: SecurityTLS, SMTPFrom: "a@b.test", Recipients: "pas-une-adresse"},
		{MinSeverity: 2, SMTPHost: "smtp example", SMTPPort: 25, SMTPSecurity: SecurityTLS, SMTPFrom: "a@b.test", Recipients: "c@d.test"},
		{MinSeverity: 2, WebhookURL: "http://hooks.example.com/", Secret: "0123456789abcdef"},
		{MinSeverity: 2, WebhookURL: "https://169.254.169.254/", Secret: "0123456789abcdef"},
		{MinSeverity: 2, WebhookURL: "https://hooks.example.com/", Secret: "court"},
	} {
		if msgs, err := s.Save(ctx, bad, false); err != nil || len(msgs) == 0 {
			t.Errorf("%+v accepté", bad)
		}
	}
	if st3, _ := s.Load(ctx); st3.MinSeverity != 3 {
		t.Fatal("saisie refusée enregistrée")
	}
	// Canaux vidés : désactivés, secrets effacés.
	if msgs, _ := s.Save(ctx, Input{MinSeverity: 1}, false); len(msgs) != 0 {
		t.Fatal(msgs)
	}
	if st4, _ := s.Load(ctx); st4.EmailEnabled() || st4.WebhookEnabled() || st4.SMTP.PasswordEnc != "" || st4.Webhook.SecretEnc != "" {
		t.Fatalf("%+v", st4)
	}
}

// hookPayloads décode les corps reçus par le récepteur de test.
func hookPayloads(t *testing.T, h *hookServer) []map[string]string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []map[string]string
	for _, b := range h.bodies {
		var m map[string]string
		json.Unmarshal(b, &m)
		out = append(out, m)
	}
	return out
}

// configureWebhook enregistre le récepteur de test comme webhook (exception des essais).
func configureWebhook(t *testing.T, s *Service, h *hookServer, min int) {
	t.Helper()
	sender := h.sender(true)
	s.Hook = sender
	if msgs, err := s.Save(ctx, Input{MinSeverity: min, WebhookURL: h.srv.URL + "/hook", Secret: "webhook-secret-123456"}, true); err != nil || len(msgs) != 0 {
		t.Fatal(msgs, err)
	}
}

// Contrat : toute notification nouvelle (non dédoublonnée) au moins aussi grave que le
// seuil est envoyée une fois (G-411 : par la file d'envoi) ; l'historique antérieur au premier passage ne l'est pas ;
// une notification trop ancienne non plus.
func TestDispatchSendsNewNotificationsAboveThreshold(t *testing.T) {
	now := time.Date(2026, 11, 15, 10, 0, 0, 0, time.UTC)
	s := newService(t, now)
	h := newHookServer(t, http.StatusOK)
	configureWebhook(t, s, h, notify.SeverityWarning)
	notify.Add(ctx, s.DB, notify.SeverityCritical, "Old problem", "before", now)
	// Premier passage : curseur posé, rien d'envoyé.
	if r, err := s.Dispatch(ctx); err != nil || r.Sent != 0 || h.count() != 0 {
		t.Fatal(r, err)
	}
	notify.Add(ctx, s.DB, notify.SeverityInfo, "Info only", "x", now)
	notify.Add(ctx, s.DB, notify.SeverityCritical, "Backup failed", "disk full", now)
	notify.Add(ctx, s.DB, notify.SeverityWarning, "Too old", "x", now.Add(-2*MaxAge))
	if added, _ := notify.Add(ctx, s.DB, notify.SeverityCritical, "Backup failed", "again", now); added {
		t.Fatal("doublon ajouté")
	}
	r, err := s.Dispatch(ctx)
	if err != nil || r.Processed != 3 || r.Sent != 1 {
		t.Fatal(r, err)
	}
	got := hookPayloads(t, h)
	if len(got) != 1 || got[0]["subject"] != "Backup failed" || got[0]["severity"] != "critical" || got[0]["host"] != "srv1" || got[0]["time"] != "2026-11-15T10:00:00Z" {
		t.Fatalf("%v", got)
	}
	// Rien de nouveau : rien d'envoyé.
	if r, _ := s.Dispatch(ctx); r.Processed != 0 || h.count() != 1 {
		t.Fatal(r)
	}
}

// clock : horloge réglable des essais de la file.
type clock struct{ t time.Time }

func (c *clock) now() time.Time      { return c.t }
func (c *clock) add(d time.Duration) { c.t = c.t.Add(d) }
func deliveryState(t *testing.T, s *Service, subject string) (state string, attempts int) {
	t.Helper()
	s.DB.QueryRow(`SELECT d.state, d.attempts FROM alert_delivery d JOIN notification n ON n.id = d.notification_id WHERE n.subject = ?`, subject).Scan(&state, &attempts)
	return
}

// Contrat (G-411, ARC-30) : un envoi raté est repris après 1, 5, 15 puis 60 minutes, sans
// renvoi avant l'heure prévue ; il part quand le canal revient ; aucune notification n'est
// ajoutée pour un échec passager. Avant G-411, un échec perdait l'alerte.
func TestDispatchRetriesUntilSent(t *testing.T) {
	c := &clock{time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)}
	s := newService(t, c.t)
	s.Now = c.now
	h := newHookServer(t, http.StatusInternalServerError)
	configureWebhook(t, s, h, notify.SeverityInfo)
	s.Dispatch(ctx)
	notify.Add(ctx, s.DB, notify.SeverityCritical, "Disk full", "x", c.t)
	if r, err := s.Dispatch(ctx); err != nil || r.Processed != 1 || r.Attempted != 1 || r.Failed != 1 || r.Sent != 0 {
		t.Fatal(r, err)
	}
	for _, step := range []struct {
		wait     time.Duration
		attempts int
	}{{30 * time.Second, 1}, {30 * time.Second, 2}, {4 * time.Minute, 2}, {time.Minute, 3}, {15 * time.Minute, 4}} {
		c.add(step.wait)
		s.Dispatch(ctx)
		if st, n := deliveryState(t, s, "Disk full"); st != StatePending || n != step.attempts || h.count() != step.attempts {
			t.Fatalf("après %v : %s, %d essais, %d requêtes (attendu %d)", step.wait, st, n, h.count(), step.attempts)
		}
	}
	h.setStatus(http.StatusOK)
	c.add(time.Hour)
	if r, _ := s.Dispatch(ctx); r.Sent != 1 {
		t.Fatal(r)
	}
	if st, n := deliveryState(t, s, "Disk full"); st != StateSent || n != 5 {
		t.Fatal(st, n)
	}
	c.add(time.Hour)
	if r, _ := s.Dispatch(ctx); r.Attempted != 0 || h.count() != 5 {
		t.Fatal("renvoyée après succès", r)
	}
	var n int
	s.DB.QueryRow(`SELECT COUNT(*) FROM notification`).Scan(&n)
	if n != 1 {
		t.Fatalf("%d notifications pour un échec passager", n)
	}
}

// Contrat : après RetryFor sans succès, la ligne est abandonnée ; une notification locale le
// dit dans le panneau et n'est jamais envoyée (pas de boucle).
func TestDispatchAbandonsAfterRetryFor(t *testing.T) {
	c := &clock{time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)}
	s := newService(t, c.t)
	s.Now = c.now
	h := newHookServer(t, http.StatusInternalServerError)
	configureWebhook(t, s, h, notify.SeverityInfo)
	s.Dispatch(ctx)
	notify.Add(ctx, s.DB, notify.SeverityCritical, "Backup failed", "x", c.t)
	abandoned := 0
	for i := 0; i < 30; i++ {
		r, err := s.Dispatch(ctx)
		if err != nil {
			t.Fatal(err)
		}
		abandoned += r.Abandoned
		c.add(time.Hour)
	}
	if st, n := deliveryState(t, s, "Backup failed"); st != StateFailed || abandoned != 1 || n < 20 || n > 30 {
		t.Fatalf("%s après %d essais, %d abandons", st, n, abandoned)
	}
	var local, sev int
	var msg string
	s.DB.QueryRow(`SELECT local_only, severity, message FROM notification WHERE subject = 'Alert delivery failed (webhook)'`).Scan(&local, &sev, &msg)
	if local != 1 || sev != notify.SeverityCritical || !strings.Contains(msg, "500") {
		t.Fatalf("notification locale : %d %d %q", local, sev, msg)
	}
	var queued int
	s.DB.QueryRow(`SELECT COUNT(*) FROM alert_delivery d JOIN notification n ON n.id = d.notification_id WHERE n.local_only = 1`).Scan(&queued)
	if queued != 0 {
		t.Fatal("notification locale mise dans la file")
	}
}

// Contrat (D3) : une ligne réservée par un autre processus n'est pas envoyée ; si ce
// processus meurt pendant l'envoi, elle part à la fin de la réservation.
func TestDispatchClaim(t *testing.T) {
	c := &clock{time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)}
	s := newService(t, c.t)
	s.Now = c.now
	h := newHookServer(t, http.StatusOK)
	configureWebhook(t, s, h, notify.SeverityInfo)
	s.Dispatch(ctx)
	notify.Add(ctx, s.DB, notify.SeverityCritical, "Service not running: nginx", "x", c.t)
	// Prise seule, puis réservation par « un autre processus » qui meurt.
	if _, err := s.intake(ctx, mustLoad(t, s)); err != nil {
		t.Fatal(err)
	}
	s.DB.Exec(`UPDATE alert_delivery SET next_try = ?, attempts = 1`, store.FormatTime(c.t.Add(ClaimLease)))
	if r, _ := s.Dispatch(ctx); r.Attempted != 0 || h.count() != 0 {
		t.Fatal("ligne réservée envoyée", r)
	}
	c.add(ClaimLease)
	if r, _ := s.Dispatch(ctx); r.Sent != 1 || h.count() != 1 {
		t.Fatal("ligne abandonnée par un processus mort jamais reprise", r)
	}
}

func mustLoad(t *testing.T, s *Service) Settings {
	t.Helper()
	st, err := s.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// Contrat (D2) : un message de retour part là où l'alerte d'origine est partie, même sous le
// seuil ; une alerte d'origine sous le seuil n'en fait partir aucun. Canal retiré avant
// l'envoi : ligne annulée, rien ne part.
func TestDispatchResolvedAndCancelled(t *testing.T) {
	c := &clock{time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)}
	s := newService(t, c.t)
	s.Now = c.now
	h := newHookServer(t, http.StatusOK)
	configureWebhook(t, s, h, notify.SeverityWarning)
	s.Dispatch(ctx)
	notify.Sync(ctx, s.DB, "monitor", []notify.Condition{{Severity: notify.SeverityCritical, Subject: "Service not running: mariadb"}}, 1, c.t)
	notify.AddTransition(ctx, s.DB, notify.SeverityInfo, "Minor thing", "x", c.t)
	s.Dispatch(ctx)
	c.add(5 * time.Minute)
	notify.Sync(ctx, s.DB, "monitor", nil, 1, c.t)
	notify.AddResolved(ctx, s.DB, "Minor thing back", "x", "Minor thing", c.t)
	s.Dispatch(ctx)
	var got []string
	for _, p := range hookPayloads(t, h) {
		got = append(got, p["subject"]+"/"+p["severity"])
	}
	if strings.Join(got, "|") != "Service not running: mariadb/critical|Resolved: Service not running: mariadb/info" {
		t.Fatalf("%q", got)
	}
	// Canal retiré entre la prise et l'envoi.
	h.setStatus(http.StatusInternalServerError)
	notify.Add(ctx, s.DB, notify.SeverityCritical, "Late", "x", c.t)
	s.Dispatch(ctx)
	if msgs, err := s.Save(ctx, Input{MinSeverity: notify.SeverityWarning}, true); err != nil || len(msgs) != 0 {
		t.Fatal(msgs, err)
	}
	c.add(time.Hour)
	s.Dispatch(ctx)
	if st, _ := deliveryState(t, s, "Late"); st != StateCancelled {
		t.Fatal(st)
	}
}

// Contrat : sans canal réglé, rien n'est gardé en attente (pas d'envoi de l'historique au
// réglage suivant) ; un lot est borné à BatchSize.
func TestDispatchWithoutChannelAndBatchLimit(t *testing.T) {
	now := time.Date(2026, 11, 15, 10, 0, 0, 0, time.UTC)
	s := newService(t, now)
	s.Dispatch(ctx)
	for i := 0; i < BatchSize+5; i++ {
		notify.Add(ctx, s.DB, notify.SeverityCritical, "n"+string(rune('a'+i)), "x", now)
	}
	if r, _ := s.Dispatch(ctx); r.Processed != 0 {
		t.Fatal(r)
	}
	h := newHookServer(t, http.StatusOK)
	configureWebhook(t, s, h, notify.SeverityInfo)
	if r, _ := s.Dispatch(ctx); r.Processed != 0 || h.count() != 0 {
		t.Fatal("historique envoyé après réglage")
	}
	for i := 0; i < BatchSize+5; i++ {
		notify.Add(ctx, s.DB, notify.SeverityCritical, "m"+string(rune('a'+i)), "x", now)
	}
	if r, _ := s.Dispatch(ctx); r.Processed != BatchSize {
		t.Fatal(r)
	}
	if r, _ := s.Dispatch(ctx); r.Processed != 5 {
		t.Fatal(r)
	}
}

// Contrat : notify.Add ne bloque jamais (réveil sans lecteur) et réveille l'envoi du
// panneau, qui envoie sans attendre le passage périodique.
func TestNotifyAddWakesDispatcher(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	s := newService(t, now)
	h := newHookServer(t, http.StatusOK)
	configureWebhook(t, s, h, notify.SeverityInfo)
	// Réveils en attente vidés (autres tests du paquet) ; Add sans lecteur ne bloque pas.
	for len(notify.Wakeup()) > 0 {
		<-notify.Wakeup()
	}
	done := make(chan struct{})
	go func() {
		for i := 0; i < 3; i++ {
			notify.Add(ctx, s.DB, notify.SeverityInfo, "w"+string(rune('a'+i)), "x", now)
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("notify.Add bloqué")
	}
	if len(notify.Wakeup()) != 1 {
		t.Fatal("réveil absent")
	}
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stopped := make(chan struct{})
	go func() { s.Run(rctx, notify.Wakeup(), time.Hour); close(stopped) }()
	// Premier passage : curseur posé après les trois notifications.
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, ok, _ := s.cursor(ctx); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("curseur non posé")
		}
		time.Sleep(10 * time.Millisecond)
	}
	notify.Add(ctx, s.DB, notify.SeverityWarning, "Wake me", "x", now)
	for h.count() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("envoi non réveillé (intervalle d'une heure)")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("Run ne s'arrête pas")
	}
}

// Contrat : un lot plein est suivi tout de suite du passage suivant (pas d'attente de
// l'intervalle quand des notifications restent).
func TestRunDrainsFullBatches(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	s := newService(t, now)
	h := newHookServer(t, http.StatusOK)
	configureWebhook(t, s, h, notify.SeverityInfo)
	s.Dispatch(ctx) // curseur posé
	for i := 0; i < BatchSize+5; i++ {
		notify.Add(ctx, s.DB, notify.SeverityCritical, "d"+string(rune('a'+i)), "x", now)
	}
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go s.Run(rctx, nil, time.Hour)
	deadline := time.Now().Add(10 * time.Second)
	for h.count() < BatchSize+5 {
		if time.Now().After(deadline) {
			t.Fatalf("%d envois sur %d", h.count(), BatchSize+5)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Contrat : bouton « Send test » : envoi synchrone sur le canal choisi, erreur si le canal
// n'est pas réglé.
func TestSendTest(t *testing.T) {
	s := newService(t, time.Date(2026, 11, 15, 10, 0, 0, 0, time.UTC))
	if err := s.SendTest(ctx, "webhook"); err == nil {
		t.Fatal("webhook non réglé accepté")
	}
	if err := s.SendTest(ctx, "email"); err == nil {
		t.Fatal("e-mail non réglé accepté")
	}
	h := newHookServer(t, http.StatusOK)
	configureWebhook(t, s, h, notify.SeverityCritical)
	if err := s.SendTest(ctx, "webhook"); err != nil {
		t.Fatal(err)
	}
	if got := hookPayloads(t, h); len(got) != 1 || got[0]["subject"] != "W3Panel test alert" || got[0]["severity"] != "info" {
		t.Fatalf("%v", got)
	}
	f := newFakeSMTP(t, false, true)
	s.Mailer = &Mailer{TLSConfig: &tls.Config{RootCAs: f.pool}, Timeout: 3 * time.Second}
	in := Input{MinSeverity: 2, SMTPHost: "127.0.0.1", SMTPPort: f.port(), SMTPSecurity: SecurityStartTLS, SMTPUser: "alerts", SMTPPassword: "pa55word",
		SMTPFrom: "panel@example.test", Recipients: "ops@example.test"}
	if msgs, err := s.Save(ctx, in, false); err != nil || len(msgs) != 0 {
		t.Fatal(msgs, err)
	}
	if err := s.SendTest(ctx, "email"); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.auth != "\x00alerts\x00pa55word" || !strings.Contains(f.data, "W3Panel test alert") {
		t.Fatalf("%q %q", f.auth, f.data)
	}
}

// Contrat (G-305) : un passage de Dispatch déchiffre le secret du webhook une seule fois, quel
// que soit le nombre d'alertes du lot (PBKDF2 à chaque déchiffrement : 20 alertes coûtaient
// 20 dérivations, et la CI de nuit, sous -race, dépassait les délais).
func TestDispatchDecryptsSecretOncePerPass(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	s := newService(t, now)
	h := newHookServer(t, http.StatusOK)
	configureWebhook(t, s, h, notify.SeverityInfo)
	s.Dispatch(ctx) // curseur posé
	for i := 0; i < BatchSize; i++ {
		notify.Add(ctx, s.DB, notify.SeverityCritical, "d"+string(rune('a'+i)), "x", now)
	}
	calls := 0
	orig := decryptSecret
	decryptSecret = func(c *secret.Cipher, enc string) (string, error) { calls++; return orig(c, enc) }
	t.Cleanup(func() { decryptSecret = orig })
	r, err := s.Dispatch(ctx)
	if err != nil || r.Processed != BatchSize || r.Sent != BatchSize || h.count() != BatchSize {
		t.Fatal(r, err, h.count())
	}
	if calls != 1 {
		t.Fatalf("%d déchiffrements pour un passage", calls)
	}
	// Signature toujours faite avec le bon secret.
	for i, p := range hookPayloads(t, h) {
		if p["subject"] == "" {
			t.Fatalf("envoi %d vide", i)
		}
	}
}

// G-311 : destinataires des alertes séparés du serveur SMTP. Réglages d'avant (destinataires
// enregistrés avec le serveur) repris par Load ; destinataires facultatifs, enregistrés même
// sans serveur ; e-mail des alertes seulement avec serveur et destinataires ; jamais réécrits
// avec le serveur.
func TestAlertRecipientsSeparateFromSMTP(t *testing.T) {
	s := newService(t, time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC))
	s.DB.Exec(`INSERT INTO config ("key", value) VALUES (?, ?)`, SettingsKey,
		`{"minSeverity":2,"smtp":{"host":"smtp.example.com","port":587,"security":"starttls","user":"","from":"panel@example.com","recipients":["ops@example.com"]},"webhook":{"url":""}}`)
	st, err := s.Load(ctx)
	if err != nil || len(st.Recipients) != 1 || st.Recipients[0] != "ops@example.com" || len(st.SMTP.LegacyRecipients) != 0 || !st.EmailEnabled() {
		t.Fatalf("reprise : %+v %v", st, err)
	}
	// Sans destinataire : serveur réglé, alertes par e-mail coupées.
	in := Input{MinSeverity: 2, SMTPHost: "smtp.example.com", SMTPPort: 587, SMTPSecurity: SecurityStartTLS, SMTPFrom: "panel@example.com"}
	if msgs, err := s.Save(ctx, in, false); err != nil || len(msgs) != 0 {
		t.Fatal(msgs, err)
	}
	if st, _ = s.Load(ctx); !st.SMTPConfigured() || st.EmailEnabled() || len(st.Recipients) != 0 {
		t.Fatalf("sans destinataire : %+v", st)
	}
	raw := rawSettings(t, s)
	if strings.Contains(raw, `"recipients"`) {
		t.Fatalf("destinataires réécrits avec le serveur : %s", raw)
	}
	// Destinataires sans serveur : enregistrés, rien n'est envoyé ; trop nombreux ou invalides : refus.
	if msgs, err := s.Save(ctx, Input{MinSeverity: 2, Recipients: "a@example.com; b@example.com"}, false); err != nil || len(msgs) != 0 {
		t.Fatal(msgs, err)
	}
	if st, _ = s.Load(ctx); st.SMTPConfigured() || st.EmailEnabled() || len(st.Recipients) != 2 {
		t.Fatalf("sans serveur : %+v", st)
	}
	if msgs, _ := s.Save(ctx, Input{MinSeverity: 2, Recipients: "pas-une-adresse"}, false); len(msgs) != 1 || !strings.Contains(msgs[0], "Invalid recipient address") {
		t.Fatal(msgs)
	}
	many := strings.TrimSuffix(strings.Repeat("x@example.com,", MaxRecipients+1), ",")
	if msgs, _ := s.Save(ctx, Input{MinSeverity: 2, Recipients: many}, false); len(msgs) != 1 || !strings.Contains(msgs[0], "at most") {
		t.Fatal(msgs)
	}
}

// G-311 : essai du serveur SMTP envoyé à l'adresse donnée (celle du compte connecté), pas aux
// destinataires des alertes ; refus sans serveur ou sans adresse valable.
func TestSendSMTPTest(t *testing.T) {
	s := newService(t, time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC))
	if err := s.SendSMTPTest(ctx, "admin@example.test"); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatal(err)
	}
	f := newFakeSMTP(t, false, true)
	s.Mailer = &Mailer{TLSConfig: &tls.Config{RootCAs: f.pool}, Timeout: 3 * time.Second}
	in := Input{MinSeverity: 2, SMTPHost: "127.0.0.1", SMTPPort: f.port(), SMTPSecurity: SecurityStartTLS, SMTPFrom: "panel@example.test", Recipients: "ops@example.test"}
	if msgs, err := s.Save(ctx, in, false); err != nil || len(msgs) != 0 {
		t.Fatal(msgs, err)
	}
	if err := s.SendSMTPTest(ctx, "pas une adresse"); err == nil {
		t.Fatal("adresse invalide acceptée")
	}
	if err := s.SendSMTPTest(ctx, "admin@example.test"); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	rcpt, data := strings.Join(f.rcpt, "|"), f.data
	f.mu.Unlock()
	if !strings.Contains(rcpt, "admin@example.test") || strings.Contains(rcpt, "ops@example.test") || !strings.Contains(data, "W3Panel SMTP test") {
		t.Fatalf("destinataire %q, message %q", rcpt, data)
	}
}

// D3 (todo_dolibarr.md) : e-mail simple au client d'un site, sujet et texte tels quels, sans
// gravité ni destinataires des alertes ; refus sans serveur ou sans adresse valable.
func TestSendNotice(t *testing.T) {
	s := newService(t, time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC))
	if ok, err := s.SMTPReady(ctx); err != nil || ok {
		t.Fatal("serveur SMTP réglé sans réglage", err)
	}
	if err := s.SendNotice(ctx, "client@example.test", "Sujet", "Texte"); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatal(err)
	}
	f := newFakeSMTP(t, false, true)
	s.Mailer = &Mailer{TLSConfig: &tls.Config{RootCAs: f.pool}, Timeout: 3 * time.Second}
	in := Input{MinSeverity: 2, SMTPHost: "127.0.0.1", SMTPPort: f.port(), SMTPSecurity: SecurityStartTLS, SMTPFrom: "panel@example.test", Recipients: "ops@example.test"}
	if msgs, err := s.Save(ctx, in, false); err != nil || len(msgs) != 0 {
		t.Fatal(msgs, err)
	}
	if ok, _ := s.SMTPReady(ctx); !ok {
		t.Fatal("serveur SMTP réglé non vu")
	}
	if err := s.SendNotice(ctx, "Client <client@example.test>", "Sujet", "Texte"); err == nil {
		t.Fatal("adresse avec nom acceptée")
	}
	if err := s.SendNotice(ctx, "client@example.test", "Votre site Dolibarr erp.test est prêt", "Bonjour,\n\nIdentifiant : admin\n"); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	rcpt, data := strings.Join(f.rcpt, "|"), f.data
	f.mu.Unlock()
	if !strings.Contains(rcpt, "client@example.test") || strings.Contains(rcpt, "ops@example.test") || strings.Contains(data, "Severity") ||
		!strings.Contains(data, "Subject: =?utf-8?q?Votre_site_Dolibarr_erp.test_est_pr=C3=AAt?=") || !strings.Contains(data, "Bonjour,\r\n\r\nIdentifiant : admin\r\n") {
		t.Fatalf("destinataire %q, message %q", rcpt, data)
	}
}
