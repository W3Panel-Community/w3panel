package panel

import (
	"context"
	"database/sql"
	"net/http"
	"strings"
	"time"

	"w3panel/internal/appversions"
	"w3panel/internal/versioncheck"
)

// Onglet « Applications » de la page Paramètres (G-138) : applications installées sur le
// serveur, dépôt d'origine, version, mise à jour disponible et commande de mise à jour à
// copier. Zone /admin : administrateurs seulement. Mise à jour par le panneau (lot M3) :
// adminappupgrade.go. La simulation (G-149) n'est plus affichée (G-152) : le panneau la fait
// lui-même au moment de la mise à jour.

// panelUpdateWait : attente au plus de la dernière version publiée de W3Panel avant
// d'afficher l'onglet ; la réponse, gardée une heure par versioncheck, sert aux affichages
// suivants.
const panelUpdateWait = 2 * time.Second

// applications : service du relevé, réglé pour ce panneau.
func (p *Panel) applications(ctx context.Context) appversions.Service {
	svc := p.appService()
	if p.View != nil {
		svc.PanelVersion = p.View.Version
	}
	svc.PanelUpdate = p.panelUpdate(ctx, svc.PanelVersion)
	svc.PanelUpdateCommand = p.versionCheckView()["command"].(string)
	return svc
}

// appService : service du relevé sans la dernière version publiée de W3Panel (mise à jour
// et suivi des opérations, appelés toutes les deux secondes par l'onglet).
func (p *Panel) appService() appversions.Service {
	svc := appversions.Service{}
	if p.Applications != nil {
		svc = *p.Applications
	}
	if svc.Run == nil {
		svc.Run = p.System
	}
	return svc
}

// adminApplications affiche le relevé des applications.
func (p *Panel) adminApplications(w http.ResponseWriter, r *http.Request) {
	p.renderApplications(w, r)
}

// renderApplications affiche l'onglet.
func (p *Panel) renderApplications(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	svc := p.applications(ctx)
	inv, err := svc.List(ctx)
	if err != nil {
		// Le tableau n'est pas affiché à moitié : message sur la page, détail au journal.
		p.Log.Warn("relevé des applications impossible", "erreur", err)
	}
	rows := make([]map[string]any, 0, len(inv.Rows))
	updates := 0
	for _, row := range inv.Rows {
		if row.UpdateAvailable {
			updates++
		}
		rows = append(rows, map[string]any{"name": row.Name, "package": row.Package, "repository": row.Repository, "origin": row.Origin,
			"version": row.Version, "versionShort": shortVersion(row.Version), "candidate": row.Candidate, "candidateShort": shortVersion(row.Candidate), "updateAvailable": row.UpdateAvailable, "bundled": row.Bundled, "command": row.Command,
			"upgradable": row.Upgradable, "effect": row.Effect})
	}
	// « user.timezone » : fuseau de l'administrateur, pour la date des listes de paquets.
	user := userView(CurrentUser(ctx))
	user["timezone"] = p.userLocation(r).String()
	refresh := svc.ListsRefresh(ctx)
	// Mises à jour lancées depuis l'onglet (lot M3) : fin relevée au passage.
	ops, opsErr := p.syncAppOperations(ctx)
	if opsErr != nil {
		p.Log.Warn("état des mises à jour des applications", "erreur", opsErr)
	}
	operations, running := appOperationsView(ops)
	attachAppOperations(rows, operations)
	p.render(w, r, "Admin/Settings/applications.html.twig", map[string]any{"applications": rows, "failed": err != nil, "updates": updates,
		"system": inv.System, "hasListsDate": !inv.ListsUpdatedAt.IsZero(), "listsUpdatedAt": inv.ListsUpdatedAt, "user": user,
		"listsStale": inv.ListsStale(p.Now()), "refresh": listsRefreshView(refresh),
		"upgradeToken": appUpgradeToken, "runningOperation": running, "operationsFailed": opsErr != nil})
}

// listsRefreshView : réglage du rafraîchissement automatique des listes (G-150), pour le gabarit.
func listsRefreshView(r appversions.ListsRefresh) map[string]any {
	return map[string]any{"working": r.Working(), "timerKnown": r.TimerKnown, "timerState": r.TimerState, "timerEnabled": r.TimerEnabled,
		"calendar": r.Calendar, "randomDelay": r.RandomDelay, "hasLastRun": !r.LastRun.IsZero(), "lastRun": r.LastRun,
		"hasNextRun": !r.NextRun.IsZero(), "nextRun": r.NextRun, "intervalKnown": r.IntervalKnown, "interval": r.Interval,
		"intervalEnabled": r.IntervalEnabled(), "intervalDays": r.IntervalDays()}
}

// panelUpdate : dernière version publiée de W3Panel si elle est plus récente que current ;
// vide si le contrôle est désactivé, si W3Panel est à jour ou si la réponse tarde (elle
// arrive alors pour l'affichage suivant).
func (p *Panel) panelUpdate(ctx context.Context, current string) string {
	if !p.VersionCheck.Enabled() || current == "" {
		return ""
	}
	var channel sql.NullString
	_ = p.DB.QueryRowContext(ctx, `SELECT value FROM config WHERE "key" = 'release_channel'`).Scan(&channel)
	got := make(chan string, 1)
	go func() { got <- p.VersionCheck.Latest(context.WithoutCancel(ctx), channel.String) }()
	select {
	case latest := <-got:
		if versioncheck.UpdateAvailable(latest, current) {
			return latest
		}
	case <-time.After(panelUpdateWait):
	case <-ctx.Done():
	}
	return ""
}

// shortVersion : version affichée dans le tableau, coupée au premier « + » ou « ~ »
// (« 8.5.13-2+debsuryorg13.1+php+1 » → « 8.5.13-2 ») ; la version complète va dans une
// info-bulle. Vide si rien n'est coupé.
func shortVersion(v string) string {
	if i := strings.IndexAny(v, "+~"); i > 0 {
		return v[:i]
	}
	return ""
}
