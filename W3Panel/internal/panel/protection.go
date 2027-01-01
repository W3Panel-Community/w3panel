package panel

import (
	"net/http"
	"net/netip"
	"slices"

	"w3panel/internal/firewall"
	"w3panel/internal/form"
	"w3panel/internal/site"
	"w3panel/internal/sitesecurity"
	"w3panel/internal/waf"
	"w3panel/internal/web"
)

// Onglet « Protection » d'un site (refonte G-108, organisation inspirée de Tiger Protect) :
// sous-rubriques qui regroupent la page Security et le pare-feu applicatif du site. Aucun
// service ni route POST nouveau : chaque rubrique réutilise les formulaires et les services
// existants, avec leurs droits.
//
// Droits, rubrique par rubrique (jamais plus larges qu'avant la refonte) :
//   - accès au site (site.Repo.CanAccess) pour tout l'onglet, comme la page Security ;
//   - droit du pare-feu applicatif (waf.CanManage : administrateur, gestionnaire de sites et
//     Utilisateur, G-120, G-121) pour
//     ce qui vient de l'onglet Application Firewall : mode, profil, exclusions, événements, état
//     du module. Sans ce droit, ces parties ne sont ni affichées ni calculées (aucune commande
//     lancée).

// protectionLatestBlocked : nombre de derniers blocages montrés dans Général.
const protectionLatestBlocked = 3

func (p *Panel) registerProtectionPages(mux *http.ServeMux) {
	mux.HandleFunc("GET /site/{domainName}/protection", p.siteProtectionGeneral)
	mux.HandleFunc("GET /site/{domainName}/protection/bots", p.siteProtectionBots)
	mux.HandleFunc("GET /site/{domainName}/protection/ip-addresses", p.siteProtectionIPs)
	mux.HandleFunc("GET /site/{domainName}/protection/access", p.siteProtectionAccess)
	mux.HandleFunc("GET /site/{domainName}/protection/login", p.siteProtectionLogin)
	mux.HandleFunc("POST /site/{domainName}/protection/login", p.siteProtectionLogin)
	mux.HandleFunc("GET /site/{domainName}/protection/wordpress", p.siteProtectionWordPress)
	mux.HandleFunc("GET /site/{domainName}/protection/modsecurity", p.siteProtectionModSecurity)
	mux.HandleFunc("GET /site/{domainName}/protection/events", p.siteProtectionEvents)
}

// protectionURL : adresse d'une rubrique de l'onglet Protection ("" : Général).
func protectionURL(s *site.Site, section string) string {
	u := "/site/" + s.DomainName + "/protection"
	if section != "" {
		u += "/" + section
	}
	return u
}

// protectionNav : entrées de la sous-navigation [rubrique, adresse, libellé, icône], seulement
// celles que le compte peut ouvrir. La rubrique « modsecurity » garde son adresse et s'affiche
// « Application Firewall » (G-141 : le nom du moteur ne dit rien à un novice) ; la rubrique
// WordPress n'existe plus (même réglage que le champ « Site Application » de cette rubrique).
func protectionNav(s *site.Site, wafAllowed bool) [][4]string {
	nav := [][4]string{{"general", protectionURL(s, ""), "General", "dashboard"},
		{"bots", protectionURL(s, "bots"), "Bots", "activity"},
		{"ip-addresses", protectionURL(s, "ip-addresses"), "IP Addresses", "sites"},
		{"login", protectionURL(s, "login"), "Login", "gauge"},
		// Antivirus des sites (G-221) : pour tout compte qui accède au site.
		{"antivirus", protectionURL(s, "antivirus"), "Antivirus", "search"}}
	if wafAllowed {
		nav = append(nav, [4]string{"modsecurity", protectionURL(s, "modsecurity"), "Application Firewall", "shield"},
			[4]string{"events", protectionURL(s, "events"), "Events", "events"})
	}
	return append(nav, [4]string{"access", protectionURL(s, "access"), "Protected Access", "lock"})
}

// protectionData : données communes des rubriques (sous-navigation, rubrique active).
func (p *Panel) protectionData(r *http.Request, s *site.Site, wafAllowed bool, section string) map[string]any {
	nav := protectionNav(s, wafAllowed)
	if section != "antivirus" && p.antivirusUnused(r, s) {
		nav = slices.DeleteFunc(nav, func(n [4]string) bool { return n[0] == "antivirus" })
	}
	current := nav[0]
	for _, item := range nav {
		if item[0] == section {
			current = item
		}
	}
	return map[string]any{"site": siteMap(s, nil), "protectionNav": nav, "protectionSection": section, "protectionCurrent": current}
}

// siteProtectionGeneral : rubrique Général, résumé des protections du site (lecture seule au
// lot R1 ; liens vers les pages où chaque réglage se fait).
func (p *Panel) siteProtectionGeneral(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	u := CurrentUser(ctx)
	wafAllowed := u != nil && waf.CanManage(ctx, p.DB, u.Role)

	sec := p.security()
	ips, err := sec.List(ctx, sitesecurity.BlockedIPs, s.ID)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	bots, err := sec.List(ctx, sitesecurity.BlockedBots, s.ID)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	ba, err := sec.GetBasicAuth(ctx, s.ID)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	// Limite des tentatives de connexion (G-142) : carte du résumé.
	limit, err := sec.GetLoginLimit(ctx, s.ID)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	data := p.protectionData(r, s, wafAllowed, "general")
	for k, v := range map[string]any{
		"canManageWAF": wafAllowed, "blockedIPs": len(ips), "blockedBots": len(bots),
		"cloudflareOnly": s.CloudflareOnly, "basicAuthActive": ba.Active,
		"wafURL":       wafURL(s),
		"loginLimitOn": limit.Enabled, "loginLimitPath": limit.Path, "loginLimitAttempts": limit.Attempts,
	} {
		data[k] = v
	}
	if wafAllowed {
		svc := p.wafService()
		cur, err := svc.Get(ctx, s.ID)
		if err != nil {
			p.renderInternalError(w, r, err)
			return
		}
		status, serr := svc.ServerStatus(ctx)
		data["mode"], data["profile"], data["exclusions"] = string(cur.Mode), profileLabel(string(cur.Profile)), len(cur.Exclusions)
		// Changement du mode depuis Général (G-108, lot R3) : formulaire site_waf_settings de la
		// rubrique ModSecurity, profil gardé tel quel.
		data["profileValue"], data["modeChoices"] = string(cur.Profile), wafModeChoices
		data["moduleLoaded"] = serr == nil && status.Loaded
		data["latestBlocked"] = p.latestBlocked(r, svc, s)
	}
	p.render(w, r, "Frontend/Site/Protection/general.html.twig", data)
}

// profileLabel : libellé affiché d'un profil d'application.
func profileLabel(profile string) string {
	for _, c := range wafProfileChoices {
		if c[0] == profile {
			return c[1]
		}
	}
	return profile
}

// latestBlocked : derniers événements bloqués du site (le plus récent d'abord). Journal
// illisible : liste vide, erreur inscrite au journal du panneau (l'onglet des événements la
// signale).
func (p *Panel) latestBlocked(r *http.Request, svc *waf.Service, s *site.Site) []any {
	ctx := r.Context()
	events, _, err := svc.Events(ctx, s.FileKey())
	if err != nil {
		web.LoggerFrom(ctx).Error("journal d'audit du pare-feu", "site", s.DomainName, "erreur", err)
		return []any{}
	}
	var cloudflare []netip.Prefix
	if p.Cloudflare != nil {
		cloudflare = p.Cloudflare.Ranges()
	}
	out := []any{}
	for _, ev := range events {
		if !ev.Blocked {
			continue
		}
		out = append(out, map[string]any{"time": ev.Time, "status": ev.Status, "visitorIP": ev.VisitorIP(cloudflare),
			"method": ev.Method, "uri": ev.URI})
		if len(out) == protectionLatestBlocked {
			break
		}
	}
	return out
}

// Rubriques venues de la page Security (lot R2) : mêmes droits que cette page (accès au site),
// mêmes formulaires et mêmes adresses POST (internal/panel/security.go), qui reviennent ici.

// canManageWAF : droit du compte sur le pare-feu applicatif des sites.
func (p *Panel) canManageWAF(r *http.Request) bool {
	u := CurrentUser(r.Context())
	return u != nil && waf.CanManage(r.Context(), p.DB, u.Role)
}

// blockedRows : entrées d'une liste de blocage pour les gabarits (id, valeur).
func (p *Panel) blockedRows(r *http.Request, k sitesecurity.Kind, s *site.Site) ([]any, error) {
	entries, err := p.security().List(r.Context(), k, s.ID)
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, e := range entries {
		out = append(out, map[string]any{"id": e.ID, "value": e.Value})
	}
	return out, nil
}

func (p *Panel) siteProtectionBots(w http.ResponseWriter, r *http.Request) {
	if s, ok := p.loadSite(w, r); ok {
		p.renderProtectionBots(w, r, s, nil, nil)
	}
}

// renderProtectionBots : rubrique Bots (f : formulaire d'ajout rempli, avec ses erreurs).
func (p *Panel) renderProtectionBots(w http.ResponseWriter, r *http.Request, s *site.Site, f *form.Form, formErrors []string) {
	bots, err := p.blockedRows(r, sitesecurity.BlockedBots, s)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	if f == nil {
		f = blockedForm(sitesecurity.BlockedBots, s)
	}
	data := p.protectionData(r, s, p.canManageWAF(r), "bots")
	for k, v := range map[string]any{"form": f, "formErrors": nonNil(formErrors), "bots": bots,
		"deleteURL": securityURL(s) + "/blocked/bot/delete/", "deleteToken": blockedSpecs[sitesecurity.BlockedBots].token} {
		data[k] = v
	}
	p.render(w, r, "Frontend/Site/Protection/bots.html.twig", data)
}

func (p *Panel) siteProtectionIPs(w http.ResponseWriter, r *http.Request) {
	if s, ok := p.loadSite(w, r); ok {
		p.renderProtectionIPs(w, r, s, nil, nil, nil)
	}
}

// renderProtectionIPs : rubrique IP Addresses (IP bloquées, origine du trafic) ; ipForm ou
// cfForm : formulaire rempli avec ses erreurs.
func (p *Panel) renderProtectionIPs(w http.ResponseWriter, r *http.Request, s *site.Site, ipForm, cfForm *form.Form, formErrors []string) {
	ctx := r.Context()
	ips, err := p.blockedRows(r, sitesecurity.BlockedIPs, s)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	// Filtrage réseau du serveur sur les plages de Cloudflare (G-107) : affiché en lecture seule.
	networkCF, err := (&firewall.Service{DB: p.DB}).CloudflareOnly(ctx)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	if ipForm == nil {
		ipForm = blockedForm(sitesecurity.BlockedIPs, s)
	}
	if cfForm == nil {
		cfForm = cloudflareForm(s)
	}
	data := p.protectionData(r, s, p.canManageWAF(r), "ip-addresses")
	for k, v := range map[string]any{"form": ipForm, "cloudflareForm": cfForm, "formErrors": nonNil(formErrors), "ips": ips,
		"networkCloudflareOnly": networkCF,
		"deleteURL":             securityURL(s) + "/blocked/ip/delete/", "deleteToken": blockedSpecs[sitesecurity.BlockedIPs].token} {
		data[k] = v
	}
	p.render(w, r, "Frontend/Site/Protection/ip-addresses.html.twig", data)
}

func (p *Panel) siteProtectionAccess(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	ba, err := p.security().GetBasicAuth(r.Context(), s.ID)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	p.renderProtectionAccess(w, r, s, basicAuthForm(s, ba), nil)
}

// renderProtectionAccess : rubrique Protected Access (authentification HTTP du site).
func (p *Panel) renderProtectionAccess(w http.ResponseWriter, r *http.Request, s *site.Site, f *form.Form, formErrors []string) {
	data := p.protectionData(r, s, p.canManageWAF(r), "access")
	for k, v := range map[string]any{"basicAuthForm": f, "formErrors": nonNil(formErrors), "clientIP": requestClient(r).IP} {
		data[k] = v
	}
	p.render(w, r, "Frontend/Site/Protection/access.html.twig", data)
}

// nonNil : liste vide plutôt que nil pour les gabarits.
func nonNil(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}

// Rubriques venues de l'onglet Application Firewall (lot R3) : droit du pare-feu applicatif
// contrôlé sur chaque route (loadWAFSite, refus : retour à l'accueil sans rien lancer). Les
// formulaires sont envoyés aux adresses POST de cet onglet (internal/panel/sitewaf.go), qui
// reviennent à la rubrique désignée par « _return ».

// wafRubric : site, service et réglages du pare-feu pour une rubrique réservée à son droit.
func (p *Panel) wafRubric(w http.ResponseWriter, r *http.Request) (*site.Site, *waf.Service, waf.Settings, bool) {
	s, ok := p.loadWAFSite(w, r)
	if !ok {
		return nil, nil, waf.Settings{}, false
	}
	svc := p.wafService()
	cur, err := svc.Get(r.Context(), s.ID)
	if err != nil {
		p.renderInternalError(w, r, err)
		return nil, nil, waf.Settings{}, false
	}
	return s, svc, cur, true
}

func (p *Panel) siteProtectionModSecurity(w http.ResponseWriter, r *http.Request) {
	if s, svc, cur, ok := p.wafRubric(w, r); ok {
		p.renderProtectionModSecurity(w, r, s, svc, cur, wafSettingsForm(s, cur), wafExclusionForm(s), nil)
	}
}

// renderProtectionModSecurity : rubrique ModSecurity (mode, profil, exclusions) ; formulaires
// remplis avec leurs erreurs après un envoi refusé.
func (p *Panel) renderProtectionModSecurity(w http.ResponseWriter, r *http.Request, s *site.Site, svc *waf.Service, cur waf.Settings, settingsForm, exclusionForm *form.Form, formErrors []string) {
	loaded, line := wafStatusLine(r.Context(), svc)
	exclusions, _ := wafExclusionRows(cur)
	data := p.protectionData(r, s, true, "modsecurity")
	exclusionErrors := false
	for _, f := range exclusionForm.Fields {
		exclusionErrors = exclusionErrors || len(f.Errors) > 0
	}
	for k, v := range map[string]any{"settingsForm": settingsForm, "exclusionForm": exclusionForm, "formErrors": nonNil(formErrors),
		"exclusionFormOpen": exclusionErrors, "exclusions": exclusions, "mode": string(cur.Mode), "moduleLoaded": loaded, "statusLine": line,
		"statusFields": statusFields(line), "settingsToken": "{{settings}}",
		"deleteURL": wafURL(s) + "/exclusion/delete", "deleteToken": wafExclusionDeleteToken} {
		data[k] = v
	}
	p.render(w, r, "Frontend/Site/Protection/modsecurity.html.twig", data)
}

func (p *Panel) siteProtectionEvents(w http.ResponseWriter, r *http.Request) {
	s, svc, cur, ok := p.wafRubric(w, r)
	if !ok {
		return
	}
	loaded, line := wafStatusLine(r.Context(), svc)
	events, skipped, eerr := p.wafEventRows(r.Context(), svc, s, cur)
	data := p.protectionData(r, s, true, "events")
	for k, v := range map[string]any{"events": events, "eventsSkipped": skipped, "eventsError": eerr, "maxEvents": waf.MaxEvents,
		"moduleLoaded": loaded, "statusLine": line, "pageURL": wafURL(s), "blockURL": wafURL(s) + "/block-ip", "blockToken": wafBlockIPToken} {
		data[k] = v
	}
	p.render(w, r, "Frontend/Site/Protection/events.html.twig", data)
}

// siteProtectionWordPress : ancienne rubrique WordPress (G-108), retirée en G-141 : son
// interrupteur enregistrait le même profil que le champ « Site Application » de la rubrique du
// pare-feu applicatif. L'adresse y renvoie, pour les seuls comptes qui ont le droit du pare-feu
// (les autres : accueil, comme toute rubrique du pare-feu).
func (p *Panel) siteProtectionWordPress(w http.ResponseWriter, r *http.Request) {
	if s, ok := p.loadWAFSite(w, r); ok {
		http.Redirect(w, r, protectionURL(s, "modsecurity"), http.StatusFound)
	}
}
