package git

import (
	"net/http"
	"slices"
	"strings"

	"w3panel/internal/module"
	"w3panel/internal/modules/git/gitexec"
)

// Réglages du module Git (Modules > Git, lot G5, G-337) : hôtes Git permis sur un
// réseau privé. Un serveur Git dont l'adresse n'est pas publique est refusé (protection contre
// les requêtes vers le réseau interne du serveur, G-335), sauf s'il est dans cette liste.

const (
	settingsTemplate = "Module/Git/settings.html.twig"
	settingsCSRF     = "git-settings"
	settingsPage     = "/admin/modules/git"
	// EventSettings : liste des hôtes permis changée.
	EventSettings = "GIT_SETTINGS"
	// MaxAllowedHosts : hôtes permis au plus.
	MaxAllowedHosts = 50
	roleAdmin       = "ROLE_ADMIN"
)

// HasSettings : page Paramètres > Modules > Git.
func (m *Module) HasSettings() bool { return true }

// ParseAllowedHosts : liste saisie (un nom par ligne ; espaces et lignes vides ignorés), sans
// doublon ; refus d'un nom invalide (rendu) ou d'une liste trop longue.
func ParseAllowedHosts(text string) ([]string, string, error) {
	out := []string{}
	for _, l := range strings.Split(text, "\n") {
		l = strings.ToLower(strings.TrimSpace(l))
		if l == "" || slices.Contains(out, l) {
			continue
		}
		if !gitexec.ValidHost(l) {
			return nil, l, formError("Invalid host name: use one name per line (for example git.example.lan), without address, port or path.")
		}
		out = append(out, l)
	}
	if len(out) > MaxAllowedHosts {
		return nil, "", formError("50 host names at most.")
	}
	return out, "", nil
}

// settingsPageHandler : liste des hôtes permis (administrateur seulement).
func settingsPageHandler(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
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
		hosts, bad, err := ParseAllowedHosts(r.PostFormValue("allowedHosts"))
		if err != nil {
			msg := errorText(h, r, err, "The settings could not be saved.")
			if bad != "" {
				msg += " (" + bad + ")"
			}
			h.Flash(r, "danger", msg)
			http.Redirect(w, r, settingsPage, http.StatusFound)
			return
		}
		if _, err := h.DB().ExecContext(ctx, `INSERT INTO config ("key", value) VALUES (?, ?) ON CONFLICT("key") DO UPDATE SET value = excluded.value`,
			allowedHostsKey, strings.Join(hosts, "\n")); err != nil {
			h.Flash(r, "danger", h.Translate(r, "The settings could not be saved."))
			http.Redirect(w, r, settingsPage, http.StatusFound)
			return
		}
		h.Audit(r, EventSettings, map[string]any{"allowedHosts": hosts})
		h.Flash(r, "success", h.Translate(r, "The settings have been saved."))
		http.Redirect(w, r, settingsPage, http.StatusFound)
		return
	}
	hosts, err := AllowedHosts(ctx, h.DB())
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	h.Render(w, r, settingsTemplate, map[string]any{"allowedHosts": strings.Join(hosts, "\n"), "csrfSettings": settingsCSRF})
}
