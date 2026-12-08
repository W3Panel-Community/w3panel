package panel

import (
	"net/http"
	"strings"

	"w3panel/internal/cloud"
	"w3panel/internal/session"
)

// Entrée « Cloud Snapshots » du menu principal (demande de l'utilisateur, 24 nov. 2026) : le
// choix de l'hébergeur quitte Paramètres > Général. La page /admin/cloud-snapshots présente la
// fonction (ce qu'est un instantané, différence avec la sauvegarde distante), l'état de
// l'hébergeur choisi (accès, instantanés automatiques) et le choix de l'hébergeur ; les pages
// de chaque hébergeur (/admin/<fournisseur>/…) gardent la liste et les réglages, sous les mêmes
// onglets. ZFS (local) y figure aussi (demande du 24 nov. 2026, G-234) : carte à part, grisée
// sans dataset ZFS, qui ne remplace pas l'hébergeur (ses snapshots automatiques tournent en plus).

// EventCloudProvider : hébergeur de la machine choisi (G-208).
const EventCloudProvider = "ADMIN_CLOUD_PROVIDER_UPDATE"

const (
	cloudSnapshotsPage = "/admin/cloud-snapshots"
	cloudProviderCSRF  = "cloud-provider"
)

// registerCloudSnapshotsPages : page d'accueil des instantanés cloud et choix de l'hébergeur.
func (p *Panel) registerCloudSnapshotsPages(mux *http.ServeMux) {
	mux.HandleFunc("GET "+cloudSnapshotsPage, p.cloudSnapshotsHome)
	mux.HandleFunc("POST "+cloudSnapshotsPage+"/provider", p.adminCloudProvider)
}

// cloudProviders : hébergeurs proposés (instantanés ou images de la machine), sans ZFS (local,
// toujours proposé quand /home est un dataset ZFS).
func (p *Panel) cloudProviders() []*cloud.Spec {
	var out []*cloud.Spec
	for _, sp := range p.CloudSpecs {
		if !sp.Local() {
			out = append(out, sp)
		}
	}
	return out
}

// cloudProviderNames : hébergeurs pris en charge, séparés par des virgules.
func cloudProviderNames(providers []*cloud.Spec) string {
	names := make([]string, len(providers))
	for i, sp := range providers {
		names[i] = sp.Label
	}
	return strings.Join(names, ", ")
}

// cloudNav : liens et vocabulaire d'un hébergeur, pour les onglets communs (vue d'ensemble,
// liste, réglages) et l'en-tête de ses pages.
func cloudNav(sp *cloud.Spec) map[string]any {
	list, create, _, _ := cloudPaths(sp)
	return map[string]any{"id": sp.Cloud, "label": sp.Label, "noun": sp.Noun, "plural": sp.Plural(), "local": sp.Local(),
		"createLabel": "Create " + sp.Noun, "automaticLabel": "Automatic " + sp.Plural(),
		"listUrl": list, "createUrl": create, "settingsUrl": "/admin/" + sp.Cloud + "/settings"}
}

// choiceLabel : libellé d'une valeur dans une liste de choix ("" : inconnue).
func choiceLabel(list []cloud.Choice, v int) string {
	for _, c := range list {
		if c.Value == v {
			return c.Label
		}
	}
	return ""
}

// cloudSnapshotsHome : vue d'ensemble. Sans hébergeur : explication et choix ; avec : état de
// l'accès et des instantanés automatiques, actions, étapes restantes, changement d'hébergeur.
func (p *Panel) cloudSnapshotsHome(w http.ResponseWriter, r *http.Request) {
	if p.Cloud == nil {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	cur, err := p.Cloud.Cloud(ctx)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	providers := p.cloudProviders()
	choices := make([]map[string]any, 0, len(providers))
	for _, sp := range providers {
		choices = append(choices, map[string]any{"id": sp.Cloud, "label": sp.Label, "plural": sp.Plural(), "selected": sp.Cloud == cur})
	}
	data := map[string]any{"providers": choices, "providerNames": cloudProviderNames(providers), "current": nil, "cloudNav": nil,
		"zfs": p.zfsCardView(r)}
	if sp := cloud.SpecFor(providers, cur); sp != nil {
		st, err := p.Cloud.Load(ctx, sp)
		if err != nil {
			p.renderInternalError(w, r, err)
			return
		}
		nav := cloudNav(sp)
		nav["configured"] = st.Configured()
		nav["automatic"] = st.Automatic
		nav["frequency"] = choiceLabel(sp.Frequencies, st.Frequency)
		nav["retention"] = choiceLabel(cloud.Retentions, st.Retention)
		nav["ready"] = st.Configured() && st.Automatic
		data["current"] = nav
		data["cloudNav"] = nav
	}
	p.render(w, r, "Admin/CloudSnapshots/index.html.twig", data)
}

// adminCloudProvider enregistre l'hébergeur de la machine (G-208, AG-22 ; déplacé de Paramètres
// > Général vers Cloud Snapshots le 24 nov. 2026). Les identifiants et réglages de chaque
// hébergeur restent enregistrés quand on en change.
func (p *Panel) adminCloudProvider(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	s := session.From(ctx)
	if !s.ValidCSRF(cloudProviderCSRF, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	v := r.PostFormValue("cloud")
	ok := v == ""
	for _, sp := range p.cloudProviders() {
		ok = ok || sp.Cloud == v
	}
	if !ok || p.Cloud == nil {
		s.AddFlash("danger", p.translator(r)("Unknown cloud provider."))
		http.Redirect(w, r, cloudSnapshotsPage, http.StatusFound)
		return
	}
	prev, _ := p.Cloud.Cloud(ctx)
	if v != prev {
		if err := p.Cloud.SetCloud(ctx, v); err != nil {
			p.renderInternalError(w, r, err)
			return
		}
		p.audit(r, EventCloudProvider, map[string]any{"cloud": v, "previousCloud": prev})
	}
	s.AddFlash("success", p.translator(r)("The cloud provider has been saved."))
	http.Redirect(w, r, cloudSnapshotsPage, http.StatusFound)
}

// zfsCardView : carte ZFS de la page (G-234) : disponible ou non (dataset ZFS pour /home), et
// snapshots automatiques activés ou non. Fournisseur ZFS absent : nil.
func (p *Panel) zfsCardView(r *http.Request) map[string]any {
	sp := cloud.SpecFor(p.CloudSpecs, cloud.ZFSCloud)
	if sp == nil {
		return nil
	}
	view := map[string]any{"available": sp.Available(), "automatic": false, "settingsUrl": "/admin/" + sp.Cloud + "/settings"}
	if view["available"] == true {
		if st, err := p.Cloud.Load(r.Context(), sp); err == nil {
			view["automatic"] = st.Automatic
		}
	}
	return view
}
