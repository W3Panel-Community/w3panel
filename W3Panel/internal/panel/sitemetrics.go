package panel

import (
	"net/http"
	"w3panel/internal/account"

	"w3panel/internal/dashboard"
	"w3panel/internal/sitemetrics"
)

// Mesures par site (G-068) : page d'administration « Site Usage » (classement des sites les
// plus gourmands). L'onglet « Monitoring » des sites est retiré (G-340) : les mêmes mesures
// sont dans le tableau de bord du client (G-298).
func (p *Panel) registerSiteMetricsPages(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/site-usage", p.adminSiteUsage)
}

// dateTimeLayout : date affichée dans les pages des mesures (« Nov 15, 2026 09:40 »).
const dateTimeLayout = "Jan 2, 2006 15:04"

// timeRanges : plages proposées (valeur de timeRange, libellé), celles du tableau de bord.
func timeRanges() [][]any {
	return [][]any{
		{dashboard.LastThirtyMinutes, "Last 30 Minutes"},
		{dashboard.LastHour, "Last Hour"},
		{dashboard.LastThreeHours, "Last 3 Hours"},
		{dashboard.LastSixHours, "Last 6 Hours"},
		{dashboard.LastTwelveHours, "Last 12 Hours"},
	}
}

// adminSiteUsage classe les sites par consommation sur la plage choisie (administrateurs
// seulement : zone /admin, contrôle refait ici).
func (p *Panel) adminSiteUsage(w http.ResponseWriter, r *http.Request) {
	// Administrateur ou gestionnaire de sites (qui voit déjà tous les sites, siteManagerPages).
	if u := CurrentUser(r.Context()); u == nil || !(u.IsAdmin() || u.Role == account.RoleSiteManager) {
		p.denied(w, r)
		return
	}
	timeRange := dashboard.ParseRange(r.URL.Query().Get("timeRange"))
	sortBy := sitemetrics.ParseSort(r.URL.Query().Get("sort"))
	win := dashboard.NewWindow(timeRange, p.Now().UTC())
	usage, err := sitemetrics.Ranking(r.Context(), p.DB, win.Start, win.End, sortBy)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	loc := p.userLocation(r)
	rows := make([]any, 0, len(usage))
	for _, u := range usage {
		row := map[string]any{"domainName": u.DomainName, "user": u.User, "cpu": u.CPU, "cpuMax": u.CPUMax,
			"memory": sitemetrics.HumanBytes(u.Memory), "disk": "", "diskAt": nil}
		if u.DiskAt != nil {
			row["disk"], row["diskAt"] = sitemetrics.HumanBytes(u.Disk), u.DiskAt.In(loc).Format(dateTimeLayout)
		}
		rows = append(rows, row)
	}
	p.render(w, r, "Admin/SiteUsage/index.html.twig", map[string]any{
		"user": userView(CurrentUser(r.Context())), "timeRange": timeRange, "ranges": timeRanges(), "sort": sortBy, "sites": rows,
	})
}
