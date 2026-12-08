package console

// Réglages de la console (Modules > Console, lot C3, G-353) : limites des sessions
// (§7 du plan), administrateur seulement. Valeurs dans la table config (module.console.*),
// bornées ; une session ouverte garde les limites lues à son ouverture.

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/module"
)

const (
	settingsTemplate = "Module/Console/settings.html.twig"
	settingsCSRF     = "console-settings"
	settingsPage     = "/admin/modules/console"
	// EventSettings : limites changées.
	EventSettings = "CONSOLE_SETTINGS"
)

// HasSettings : page Paramètres > Modules > Console.
func (m *Module) HasSettings() bool { return true }

// settingFields : champs du formulaire, dans l'ordre de la page.
var settingFields = []struct{ Key, Field string }{
	{KeyPerSite, "perSite"}, {KeyPerUser, "perUser"}, {KeyTotal, "total"}, {KeyIdleMinutes, "idleMinutes"}, {KeyMaxHours, "maxHours"},
}

// settingsHandler : lecture et enregistrement des limites.
func settingsHandler(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	if h.User(r).Role != roleAdmin {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	if r.Method == http.MethodPost {
		if !h.ValidCSRF(r, settingsCSRF, r.PostFormValue("_token")) {
			http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
			return
		}
		values := map[string]int{}
		for _, f := range settingFields {
			b := settingBounds[f.Key]
			n, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue(f.Field)))
			if err != nil || n < b[0] || n > b[1] {
				h.Flash(r, "danger", h.Translate(r, "The settings could not be saved: each value must be within its limits."))
				http.Redirect(w, r, settingsPage, http.StatusFound)
				return
			}
			values[f.Key] = n
		}
		for _, f := range settingFields {
			if _, err := h.DB().ExecContext(ctx, `INSERT INTO config ("key", value) VALUES (?, ?) ON CONFLICT("key") DO UPDATE SET value = excluded.value`,
				f.Key, strconv.Itoa(values[f.Key])); err != nil {
				h.Flash(r, "danger", h.Translate(r, "The settings could not be saved."))
				http.Redirect(w, r, settingsPage, http.StatusFound)
				return
			}
		}
		audit := map[string]any{}
		for _, f := range settingFields {
			audit[f.Field] = values[f.Key]
		}
		h.Audit(r, EventSettings, audit)
		h.Flash(r, "success", h.Translate(r, "The settings have been saved."))
		http.Redirect(w, r, settingsPage, http.StatusFound)
		return
	}
	lim, err := ReadLimits(ctx, h.DB())
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	fields := []map[string]any{}
	current := map[string]int{KeyPerSite: lim.PerSite, KeyPerUser: lim.PerUser, KeyTotal: lim.Total,
		KeyIdleMinutes: int(lim.Idle / time.Minute), KeyMaxHours: int(lim.MaxDuration / time.Hour)}
	for _, f := range settingFields {
		b := settingBounds[f.Key]
		fields = append(fields, map[string]any{"name": f.Field, "value": current[f.Key], "min": b[0], "max": b[1]})
	}
	h.Render(w, r, settingsTemplate, map[string]any{"fields": fields, "csrfSettings": settingsCSRF})
}
