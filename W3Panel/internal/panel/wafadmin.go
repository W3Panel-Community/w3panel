package panel

import (
	"net/http"
	"strconv"
	"strings"

	"w3panel/internal/account"
	"w3panel/internal/firewall"
	"w3panel/internal/form"
	"w3panel/internal/session"
	"w3panel/internal/waf"
)

// Page « Protection » du serveur, ex-« Application Firewall » (G-104, lot W5 ; rubriques depuis
// G-108) : état du module et des règles, sites analysés, réglages globaux (niveau de paranoïa,
// seuils) et mode des nouveaux sites. Sous-rubriques General, ModSecurity, New Sites et Sites ;
// onglet « Application Firewall (WAF) » de la page Security. Administrateur seulement depuis
// G-115 (rubrique Rights et droits des gestionnaires de sites retirés ; /protection/rights
// redirigée). Les formulaires sont envoyés à POST /application-firewall, qui revient à la
// rubrique désignée par « _return » (liste fermée).

// Événements d'audit.
const (
	EventWAFGlobalUpdate      = "WAF_GLOBAL_SETTINGS_UPDATE"
	EventWAFDefaultModeUpdate = "WAF_DEFAULT_MODE_UPDATE"
	wafAdminPath              = "/application-firewall"
	serverProtectionPath      = "/protection"
)

// serverProtectionSections : rubriques de la page (adresse relative, "" : General).
var serverProtectionSections = map[string]string{"general": "", "modsecurity": "modsecurity", "new-sites": "new-sites", "sites": "sites"}

func (p *Panel) registerWAFAdminPages(mux *http.ServeMux) {
	// Ancienne page : rubrique General pour qui peut l'ouvrir, accueil sinon.
	mux.HandleFunc("GET "+wafAdminPath, func(w http.ResponseWriter, r *http.Request) {
		if !p.wafGlobalAllowed(r, CurrentUser(r.Context())) {
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		http.Redirect(w, r, serverProtectionPath, http.StatusFound)
	})
	mux.HandleFunc("POST "+wafAdminPath, p.wafAdmin)
	mux.HandleFunc("GET "+serverProtectionPath, p.serverProtection(""))
	for _, section := range []string{"modsecurity", "new-sites", "sites"} {
		mux.HandleFunc("GET "+serverProtectionPath+"/"+section, p.serverProtection(section))
	}
	// Ancienne rubrique Rights (G-115) : General pour l'administrateur, accueil sinon.
	mux.HandleFunc("GET "+serverProtectionPath+"/rights", func(w http.ResponseWriter, r *http.Request) {
		if !p.wafGlobalAllowed(r, CurrentUser(r.Context())) {
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		http.Redirect(w, r, serverProtectionPath, http.StatusFound)
	})
}

// serverProtectionURL : adresse d'une rubrique ("" : General).
func serverProtectionURL(section string) string {
	if section == "" {
		return serverProtectionPath
	}
	return serverProtectionPath + "/" + section
}

// wafGlobalAllowed : la page est ouverte à l'administrateur seulement (G-115).
func (p *Panel) wafGlobalAllowed(_ *http.Request, u *account.User) bool {
	return u != nil && u.IsAdmin()
}

func intChoices(values []int) [][2]string {
	out := make([][2]string, len(values))
	for i, v := range values {
		out[i] = [2]string{strconv.Itoa(v), strconv.Itoa(v)}
	}
	return out
}

var wafDefaultModeChoices = [][2]string{{string(waf.ModeOff), "Off"}, {string(waf.ModeDetection), "Detection only"}}

// wafAdminForms : formulaire des réglages globaux (paranoïa, seuils) et formulaire du mode des
// nouveaux sites.
func wafAdminForms(g waf.Global) (*form.Form, *form.Form) {
	globalForm := form.New("waf_global", wafAdminPath)
	globalForm.Add(selectField("paranoia", "Paranoia Level", strconv.Itoa(g.Paranoia), intChoices(waf.ParanoiaChoices)))
	globalForm.Add(selectField("inbound", "Inbound Anomaly Threshold", strconv.Itoa(g.Inbound), intChoices(waf.InboundChoices)))
	globalForm.Add(selectField("outbound", "Outbound Anomaly Threshold", strconv.Itoa(g.Outbound), intChoices(waf.OutboundChoices)))
	globalForm.Add(saveButton())
	defaultForm := form.New("waf_default_mode", wafAdminPath)
	defaultForm.Add(selectField("mode", "Mode of New Sites", string(g.DefaultMode), wafDefaultModeChoices))
	defaultForm.Add(saveButton())
	return globalForm, defaultForm
}

// wafGlobalSectionForm : formulaire waf_global de la rubrique ModSecurity ; bound : formulaire
// envoyé et refusé, dont les valeurs et les erreurs sont reprises.
func wafGlobalSectionForm(g waf.Global, bound *form.Form) *form.Form {
	f, _ := wafAdminForms(g)
	if bound != nil {
		for _, fd := range f.Fields {
			if b := bound.Field(fd.Name); b != nil {
				fd.Value, fd.Errors = b.Value, b.Errors
			}
		}
	}
	return f
}

// wafAdminReturn : rubrique de retour (« _return » de la liste fermée, sinon def).
func wafAdminReturn(r *http.Request, def string) string {
	if section, ok := serverProtectionSections[r.PostFormValue("_return")]; ok {
		return section
	}
	return def
}

// wafAdmin : formulaires de la page (POST /application-firewall) ; traitement inchangé,
// réussite : retour à la rubrique d'origine ; erreurs : rubrique réaffichée avec elles.
func (p *Panel) wafAdmin(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	u := CurrentUser(ctx)
	if !p.wafGlobalAllowed(r, u) {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	g, err := waf.GetGlobal(ctx, p.DB)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	globalForm, defaultForm := wafAdminForms(g)
	svc := p.wafService()
	valid := session.From(ctx).ValidCSRF
	switch {
	case globalForm.Submitted(r):
		section := wafAdminReturn(r, "modsecurity")
		if globalForm.Bind(r, valid) && globalForm.Valid() {
			next := g
			next.Paranoia, _ = strconv.Atoi(submittedValue(globalForm, "paranoia"))
			next.Inbound, _ = strconv.Atoi(submittedValue(globalForm, "inbound"))
			next.Outbound, _ = strconv.Atoi(submittedValue(globalForm, "outbound"))
			if err := svc.SaveGlobal(ctx, next); err != nil {
				p.actionFailed(r, err)
			} else {
				p.audit(r, EventWAFGlobalUpdate, map[string]any{"paranoiaLevel": next.Paranoia, "inboundThreshold": next.Inbound,
					"outboundThreshold": next.Outbound})
				session.From(ctx).AddFlash("success", p.translator(r)("Application Firewall settings have been saved."))
				http.Redirect(w, r, serverProtectionURL(section), http.StatusFound)
				return
			}
		}
		p.renderServerProtection(w, r, section, wafGlobalSectionForm(g, globalForm), defaultForm, globalForm.ErrorMessages(p.translator(r)))
	case defaultForm.Submitted(r):
		if defaultForm.Bind(r, valid) && defaultForm.Valid() {
			mode := waf.Mode(submittedValue(defaultForm, "mode"))
			if err := svc.SetDefaultMode(ctx, mode); err != nil {
				p.actionFailed(r, err)
			} else {
				p.audit(r, EventWAFDefaultModeUpdate, map[string]any{"mode": string(mode)})
				session.From(ctx).AddFlash("success", p.translator(r)("Application Firewall settings have been saved."))
				http.Redirect(w, r, serverProtectionURL("new-sites"), http.StatusFound)
				return
			}
		}
		p.renderServerProtection(w, r, "new-sites", nil, defaultForm, defaultForm.ErrorMessages(p.translator(r)))
	default:
		// Formulaire inconnu : rien n'est enregistré.
		http.Redirect(w, r, serverProtectionPath, http.StatusFound)
	}
}

// serverProtectionNav : rubriques de la page [rubrique, adresse, libellé, icône].
func serverProtectionNav() [][4]string {
	return [][4]string{{"general", serverProtectionURL(""), "General", "dashboard"},
		{"modsecurity", serverProtectionURL("modsecurity"), "ModSecurity", "shield"},
		{"new-sites", serverProtectionURL("new-sites"), "New Sites", "plus"},
		{"sites", serverProtectionURL("sites"), "Sites", "sites"}}
}

// serverProtection : page GET d'une rubrique (administrateur seulement, sinon accueil).
func (p *Panel) serverProtection(section string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u := CurrentUser(r.Context())
		if !p.wafGlobalAllowed(r, u) {
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		g, err := waf.GetGlobal(r.Context(), p.DB)
		if err != nil {
			p.renderInternalError(w, r, err)
			return
		}
		_, defaultForm := wafAdminForms(g)
		p.renderServerProtection(w, r, section, wafGlobalSectionForm(g, nil), defaultForm, nil)
	}
}

// renderServerProtection : rubrique de la page Protection du serveur.
func (p *Panel) renderServerProtection(w http.ResponseWriter, r *http.Request, section string, globalForm, defaultForm *form.Form, formErrors []string) {
	ctx := r.Context()
	g, err := waf.GetGlobal(ctx, p.DB)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	nav := serverProtectionNav()
	key := section
	if key == "" {
		key = "general"
	}
	current := nav[0]
	for _, item := range nav {
		if item[0] == key {
			current = item
		}
	}
	data := map[string]any{"protectionNav": nav, "protectionSection": key, "protectionCurrent": current,
		"globalForm": globalForm, "defaultForm": defaultForm, "formErrors": nonNil(formErrors), "isAdmin": true,
		"canDefault": true, "defaultMode": string(g.DefaultMode)}
	// Dernier échec du mode des nouveaux sites (General, New Sites).
	if key == "general" || key == "new-sites" {
		last, err := waf.LastDefaultModeError(ctx, p.DB)
		if err != nil {
			p.renderInternalError(w, r, err)
			return
		}
		data["defaultModeError"] = last
	}
	switch key {
	case "general":
		status, serr := p.wafService().ServerStatus(ctx)
		line := status.Line
		if serr != nil {
			line = ""
		}
		ranges := 0
		if p.Cloudflare != nil {
			ranges = len(p.Cloudflare.Ranges())
		}
		networkCF, err := (&firewall.Service{DB: p.DB}).CloudflareOnly(ctx)
		if err != nil {
			p.renderInternalError(w, r, err)
			return
		}
		data["moduleLoaded"], data["rulesLoaded"], data["statusLine"], data["statusFields"] = status.Loaded, status.Rules, line, statusFields(line)
		data["cloudflareRanges"], data["networkCloudflareOnly"] = ranges, networkCF
	case "sites":
		sites, err := p.wafSites(r)
		if err != nil {
			p.renderInternalError(w, r, err)
			return
		}
		data["sites"] = sites
	}
	p.render(w, r, "Admin/Protection/"+key+".html.twig", data)
}

// statusFields : versions de la ligne d'état (« loaded nginx=1.26.3 modsecurity=3.0.14
// crs=4.30.0 »).
func statusFields(line string) map[string]string {
	out := map[string]string{}
	for _, f := range strings.Fields(line) {
		if k, v, ok := strings.Cut(f, "="); ok {
			out[k] = v
		}
	}
	return out
}

// wafSites : sites dont le pare-feu a des réglages (mode, profil, nombre d'exclusions).
func (p *Panel) wafSites(r *http.Request) ([]any, error) {
	rows, err := p.DB.QueryContext(r.Context(), `SELECT s.domain_name, w.mode, w.profile,
		(SELECT COUNT(*) FROM w3panel_site_waf_exclusion e WHERE e.site_id = s.id)
		FROM w3panel_site_waf w JOIN site s ON s.id = w.site_id ORDER BY s.domain_name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []any{}
	for rows.Next() {
		var domain, mode, profile string
		var n int
		if err := rows.Scan(&domain, &mode, &profile, &n); err != nil {
			return nil, err
		}
		label := profile
		for _, c := range wafProfileChoices {
			if c[0] == profile {
				label = c[1]
			}
		}
		out = append(out, map[string]any{"domainName": domain, "mode": mode, "profile": label, "exclusions": n})
	}
	return out, rows.Err()
}
