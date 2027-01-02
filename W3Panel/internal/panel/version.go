package panel

import (
	"database/sql"
	"errors"
	"net/http"
	"strings"

	"w3panel/internal/versioncheck"
)

// appVersionCheck : contrôle de la dernière version, appelé par la carte « W3Panel Version »
// de Paramètres > General (G-116 ; administrateurs seulement, comme toute adresse /admin).
// Réponse : enabled (adresse app.version_check_url configurée), current (version du binaire),
// latest (dernière version publiée sur le canal de la clé config « release_channel », vide si
// injoignable), updateAvailable. Sans adresse, aucune requête sortante (ADR-010).
func (p *Panel) appVersionCheck(w http.ResponseWriter, r *http.Request) {
	current := ""
	if p.View != nil {
		current = p.View.Version
	}
	out := map[string]any{"enabled": p.VersionCheck.Enabled(), "current": current, "latest": "", "updateAvailable": false}
	if p.VersionCheck.Enabled() {
		ctx := r.Context()
		var channel sql.NullString
		err := p.DB.QueryRowContext(ctx, `SELECT value FROM config WHERE "key" = 'release_channel'`).Scan(&channel)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			p.renderInternalError(w, r, err)
			return
		}
		latest := p.VersionCheck.Latest(ctx, channel.String)
		out["latest"], out["updateAvailable"] = latest, versioncheck.UpdateAvailable(latest, current)
	}
	writeJSON(w, out)
}

// officialReleases : site de distribution de w3panel-update.
const officialReleases = "https://w3panel.siladel.fr/release"

// updateCommand : commande de mise à jour montrée à l'administrateur : w3panel-update, posée par
// le paquet, qui vérifie la signature de la version avant de lancer quoi que ce soit (G-503).
// Autre site configuré (miroir) : script de ce site (…/LATEST → …/install) ; vide si l'adresse n'a
// pas cette forme.
func updateCommand(checkURL string) string {
	base, ok := strings.CutSuffix(checkURL, "/LATEST")
	if !ok || !strings.HasPrefix(base, "https://") || strings.ContainsAny(base, " '\"`$\\;|&<>") {
		return ""
	}
	if base == officialReleases {
		return "sudo w3panel-update"
	}
	return "curl -fsSL " + base + "/install | sudo bash -s -- --update"
}

// versionCheckView : données de la carte « W3Panel Version » (contrôle activé, commande de
// mise à jour) ; la comparaison elle-même est demandée par la page (appVersionCheck), pour ne
// pas retarder son affichage.
func (p *Panel) versionCheckView() map[string]any {
	url := ""
	if p.VersionCheck.Enabled() {
		url = p.VersionCheck.URL
	}
	return map[string]any{"enabled": url != "", "command": updateCommand(url)}
}
