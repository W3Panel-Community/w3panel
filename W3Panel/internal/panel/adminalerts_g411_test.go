package panel

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"w3panel/internal/notify"
	"w3panel/internal/store"
)

// G-411 (ARC-30) : intervalle de rappel enregistré par l'onglet Alerts (bornes contrôlées, vide :
// gardé) ; état de la file d'envoi affiché (en attente, abandonnées, dernière erreur) ; liste des
// notifications : retour marqué « Resolved », notification locale « Panel only ».
func TestAdminAlertsRepeatAndDeliveryStatus(t *testing.T) {
	e := alertsEnv(t)
	ctx := context.Background()
	_, body := e.get(t, "/admin/settings/alerts")
	if !strings.Contains(body, `name="repeat_hours" value="6"`) {
		t.Fatal("intervalle par défaut absent")
	}
	tok := alertsTokenRe.FindStringSubmatch(body)[1]
	form := url.Values{"_token": {tok}, "min_severity": {"2"}, "webhook_url": {"https://hooks.example.com/x"}, "webhook_secret": {"hook-secret-0123456789"}, "repeat_hours": {"12"}}
	if resp := e.post(t, "/admin/settings/alerts", form); resp.StatusCode != http.StatusFound {
		t.Fatalf("enregistrement : %d", resp.StatusCode)
	}
	if notify.RepeatHours(ctx, e.p.DB) != 12 {
		t.Fatal("intervalle non enregistré")
	}
	form.Set("repeat_hours", "500")
	if resp, body := e.postForm(t, "/admin/settings/alerts", form); resp.StatusCode != http.StatusOK || !strings.Contains(body, "between 1 and 168 hours") {
		t.Fatalf("hors bornes accepté : %d", resp.StatusCode)
	}
	form.Set("repeat_hours", "")
	if resp := e.post(t, "/admin/settings/alerts", form); resp.StatusCode != http.StatusFound || notify.RepeatHours(ctx, e.p.DB) != 12 {
		t.Fatal("champ vide : valeur non gardée")
	}
	// File : une ligne en attente avec son erreur, une abandonnée.
	now := time.Now()
	notify.Add(ctx, e.p.DB, notify.SeverityCritical, "Service not running: nginx", "x", now)
	notify.AddResolved(ctx, e.p.DB, notify.ResolvedPrefix+"Service not running: nginx", "y", "Service not running: nginx", now)
	notify.AddLocal(ctx, e.p.DB, notify.SeverityCritical, "Alert delivery failed (webhook)", "z", now)
	ts := store.FormatTime(now)
	e.p.DB.Exec(`INSERT INTO alert_delivery (notification_id, channel, state, attempts, next_try, created_at, last_error) VALUES
		(1, 'webhook', 'pending', 2, ?, ?, 'webhook: réponse 502'), (2, 'webhook', 'failed', 25, ?, ?, 'webhook: réponse 503')`, ts, ts, ts, ts)
	// Un envoi réussi : date affichée dans le fuseau du compte (défaut du 5 déc. 2026, page en 500).
	e.p.DB.Exec(`INSERT INTO alert_delivery (notification_id, channel, state, attempts, next_try, created_at, sent_at) VALUES (2, 'email', 'sent', 1, ?, ?, ?)`, ts, ts, ts)
	resp, body := e.get(t, "/admin/settings/alerts")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("page avec un envoi réussi : %d", resp.StatusCode)
	}
	for _, want := range []string{"data-delivery-pending>1<", "data-delivery-failed>1<", "webhook: réponse 503", "Waiting for a retry"} {
		if !strings.Contains(body, want) {
			t.Fatalf("état de l'envoi : %q absent", want)
		}
	}
	_, body = e.get(t, "/admin/notifications")
	if strings.Count(body, "data-resolved") != 1 || strings.Count(body, "data-local-only") != 1 {
		t.Fatalf("badges : %d Resolved, %d Panel only", strings.Count(body, "data-resolved"), strings.Count(body, "data-local-only"))
	}
}
