package panel

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"w3panel/internal/form"
	"w3panel/internal/session"
	"w3panel/internal/site"
	"w3panel/internal/sitesecurity"
	"w3panel/internal/waf"
	"w3panel/internal/web"
)

// Pare-feu applicatif d'un site (G-102, lot W3) : onglet « Application Firewall » (mode,
// profil d'application, exclusions de règles). Administrateur, gestionnaire de sites (G-120) et
// Utilisateur rattaché au site (G-121) : waf.CanManage et accès au site, contrôlés sur chaque
// route. Derniers événements du journal d'audit du site, avec exclusion de la règle et blocage
// de l'adresse (G-103, lot W4).

// Événements d'audit.
const (
	EventSiteWAFUpdate          = "SITE_WAF_SETTINGS_UPDATE"
	EventSiteWAFExclusionAdd    = "SITE_WAF_EXCLUSION_ADD"
	EventSiteWAFExclusionDelete = "SITE_WAF_EXCLUSION_DELETE"
	wafExclusionDeleteToken     = "waf-exclusion-delete"
	wafBlockIPToken             = "waf-block-ip"
)

// registerWAFPages : pages du pare-feu applicatif d'un site.
func (p *Panel) registerWAFPages(mux *http.ServeMux) {
	mux.HandleFunc("GET /site/{domainName}/firewall", p.siteWAF)
	mux.HandleFunc("POST /site/{domainName}/firewall", p.siteWAF)
	mux.HandleFunc("POST /site/{domainName}/firewall/exclusion/delete", p.siteWAFExclusionDelete)
	mux.HandleFunc("POST /site/{domainName}/firewall/block-ip", p.siteWAFBlockIP)
}

func (p *Panel) wafService() *waf.Service {
	return &waf.Service{DB: p.DB, Run: p.System, Ops: p.siteOperations(), Now: p.Now}
}

// wafURL : adresse de l'onglet du pare-feu d'un site.
func wafURL(s *site.Site) string { return "/site/" + s.DomainName + "/firewall" }

// loadWAFSite charge le site (accès au site contrôlé) puis le droit sur le pare-feu ; refus :
// retour à l'accueil, comme une page sans accès, sans rien lancer.
func (p *Panel) loadWAFSite(w http.ResponseWriter, r *http.Request) (*site.Site, bool) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return nil, false
	}
	if u := CurrentUser(r.Context()); u == nil || !waf.CanManage(r.Context(), p.DB, u.Role) {
		http.Redirect(w, r, "/", http.StatusFound)
		return nil, false
	}
	return s, true
}

// Choix des listes (valeurs enregistrées, libellés affichés).
var (
	wafModeChoices = [][2]string{
		{string(waf.ModeOff), "Off"}, {string(waf.ModeDetection), "Detection only"}, {string(waf.ModeBlocking), "Blocking"},
	}
	wafProfileChoices = [][2]string{
		// « None » prêtait à confusion (pas de protection ?) : le choix sans profil dit ce qu'il est,
		// un site qui n'est aucune des applications connues (G-139).
		{string(waf.ProfileNone), "Other application or custom site"}, {string(waf.ProfileWordPress), "WordPress"}, {string(waf.ProfileNextcloud), "Nextcloud"}, {string(waf.ProfileDrupal), "Drupal"},
	}
)

// wafSettingsForm : formulaire du mode et du profil du site.
func wafSettingsForm(s *site.Site, cur waf.Settings) *form.Form {
	f := form.New("site_waf_settings", wafURL(s))
	f.Add(selectField("mode", "Mode", string(cur.Mode), wafModeChoices))
	f.Add(selectField("profile", "Site Application", string(cur.Profile), wafProfileChoices))
	f.Add(saveButton())
	return f
}

// wafExclusionForm : formulaire d'ajout d'une exclusion de règle.
func wafExclusionForm(s *site.Site) *form.Form {
	f := form.New("site_waf_exclusion", wafURL(s))
	f.Add(&form.Field{Name: "ruleId", Kind: form.Text, Required: true, Label: "Rule ID",
		Attr: append(largeInputAttributes(), form.Attr{Key: "placeholder", Value: "942100"}, form.Attr{Key: "inputmode", Value: "numeric"})})
	f.Add(optionalText("path", "Path", "/wp-admin/ (empty: whole site)", ""))
	f.Add(optionalText("note", "Note", "", ""))
	f.Add(&form.Field{Name: "submit", Kind: form.Submit, Label: "Add Exclusion", Attr: []form.Attr{{Key: "class", Value: "btn btn-blue btn-lg"}}})
	return f
}

// wafReturnSections : rubriques de l'onglet Protection où reviennent les formulaires du
// pare-feu (champ « _return », liste fermée ; G-108). « wordpress » n'y est plus (G-141).
var wafReturnSections = map[string]string{"general": "", "modsecurity": "modsecurity", "events": "events"}

// wafReturn : adresse de retour après une action du pare-feu : la rubrique désignée par
// « _return » si elle est connue, sinon def.
func wafReturn(r *http.Request, s *site.Site, def string) string {
	if section, ok := wafReturnSections[r.PostFormValue("_return")]; ok {
		return protectionURL(s, section)
	}
	return protectionURL(s, def)
}

// siteWAF : formulaires du pare-feu du site (réglages et ajout d'une exclusion sur la même
// adresse). GET : rubrique ModSecurity de l'onglet Protection (G-108). POST : traitements
// inchangés ; réussite : retour à la rubrique du formulaire ; erreurs : rubrique ModSecurity
// réaffichée avec elles.
func (p *Panel) siteWAF(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadWAFSite(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		http.Redirect(w, r, protectionURL(s, "modsecurity"), http.StatusFound)
		return
	}
	ctx := r.Context()
	svc := p.wafService()
	cur, err := svc.Get(ctx, s.ID)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	settingsForm := wafSettingsForm(s, cur)
	exclusionForm := wafExclusionForm(s)
	valid := session.From(ctx).ValidCSRF
	var formErrors []string
	switch {
	case settingsForm.Submitted(r):
		if settingsForm.Bind(r, valid) && settingsForm.Valid() {
			next := cur
			next.Mode, next.Profile = waf.Mode(submittedValue(settingsForm, "mode")), waf.Profile(submittedValue(settingsForm, "profile"))
			if p.applyWAF(w, r, s, next, EventSiteWAFUpdate, map[string]any{"mode": string(next.Mode), "profile": string(next.Profile)},
				"Application Firewall settings have been saved.") {
				return
			}
		}
		formErrors = settingsForm.ErrorMessages(p.translator(r))
	case exclusionForm.Submitted(r):
		if exclusionForm.Bind(r, valid) && exclusionForm.Valid() {
			e := waf.Exclusion{Path: strings.TrimSpace(submittedValue(exclusionForm, "path")), Note: strings.TrimSpace(submittedValue(exclusionForm, "note"))}
			id, perr := waf.ParseRuleID(strings.TrimSpace(submittedValue(exclusionForm, "ruleId")))
			if perr != nil {
				exclusionForm.Field("ruleId").Errors = append(exclusionForm.Field("ruleId").Errors, perr.Error())
			} else {
				e.RuleID = id
				next := cur
				next.Exclusions = append(append([]waf.Exclusion(nil), cur.Exclusions...), e)
				if verr := waf.Validate(next); verr != nil {
					field := "ruleId"
					switch {
					case errors.Is(verr, waf.ErrPath):
						field = "path"
					case errors.Is(verr, waf.ErrNote):
						field = "note"
					}
					exclusionForm.Field(field).Errors = append(exclusionForm.Field(field).Errors, verr.Error())
				} else if p.applyWAF(w, r, s, next, EventSiteWAFExclusionAdd, map[string]any{"ruleId": e.RuleID, "path": e.Path, "note": e.Note},
					"The exclusion has been added.") {
					return
				}
			}
		}
		formErrors = exclusionForm.ErrorMessages(p.translator(r))
	default:
		http.Redirect(w, r, protectionURL(s, "modsecurity"), http.StatusFound)
		return
	}
	p.renderProtectionModSecurity(w, r, s, svc, cur, settingsForm, exclusionForm, formErrors)
}

// wafStatusLine : état du module (chargé) et ligne d'état ("" si illisible).
func wafStatusLine(ctx context.Context, svc *waf.Service) (bool, string) {
	status, err := svc.ServerStatus(ctx)
	if err != nil {
		return false, ""
	}
	return status.Loaded, status.Line
}

// wafExclusionRows : exclusions du site pour les gabarits, et index « règle chemin » des
// exclusions existantes (actions cachées dans les événements).
func wafExclusionRows(cur waf.Settings) ([]any, map[string]bool) {
	rows := []any{}
	excluded := map[string]bool{}
	for _, e := range cur.Exclusions {
		rows = append(rows, map[string]any{"ruleId": e.RuleID, "path": e.Path, "note": e.Note})
		excluded[strconv.Itoa(e.RuleID)+" "+e.Path] = true
	}
	return rows, excluded
}

// wafEventRows : derniers événements du site pour les gabarits (actions d'exclusion et de
// blocage préparées), lignes illisibles ignorées, journal illisible.
func (p *Panel) wafEventRows(ctx context.Context, svc *waf.Service, s *site.Site, cur waf.Settings) ([]any, int, bool) {
	_, excluded := wafExclusionRows(cur)
	events, skipped, eerr := svc.Events(ctx, s.FileKey())
	if eerr != nil {
		web.LoggerFrom(ctx).Error("journal d'audit du pare-feu", "site", s.DomainName, "erreur", eerr)
	}
	// Adresse du visiteur (G-107) : celle du journal, ou l'en-tête CF-Connecting-IP pour une
	// ligne dont l'adresse est encore celle de Cloudflare (seulement elle : l'en-tête d'une
	// autre connexion peut être forgé).
	var cloudflare []netip.Prefix
	if p.Cloudflare != nil {
		cloudflare = p.Cloudflare.Ranges()
	}
	eventList := []any{}
	for _, ev := range events {
		path := ev.Path()
		rules := []any{}
		for _, h := range ev.Rules {
			// Exclusion proposée seulement pour les règles qu'on peut exclure, et pas déjà exclues.
			_, canExclude := waf.ParseRuleID(strconv.Itoa(h.ID))
			rules = append(rules, map[string]any{"id": h.ID, "message": h.Message, "data": h.Data,
				"excludeSite": canExclude == nil && !excluded[strconv.Itoa(h.ID)+" "],
				"excludePath": canExclude == nil && path != "" && !excluded[strconv.Itoa(h.ID)+" "+path] && !excluded[strconv.Itoa(h.ID)+" "]})
		}
		eventList = append(eventList, map[string]any{"time": ev.Time, "ip": ev.ClientIP, "visitorIP": ev.VisitorIP(cloudflare),
			"viaCloudflare": ev.ViaCloudflare(cloudflare), "proxyIP": ev.CloudflareProxy(cloudflare), "method": ev.Method, "uri": ev.URI, "status": ev.Status,
			"blocked": ev.Blocked, "score": ev.Score, "path": path, "rules": rules, "note": "Event " + ev.Time})
	}
	return eventList, skipped, eerr != nil
}

// applyWAF applique des réglages ; succès : audit, message et retour à la rubrique de l'onglet
// Protection d'où vient le formulaire (réponse écrite, vrai). Échec : message d'erreur, la page est réaffichée.
func (p *Panel) applyWAF(w http.ResponseWriter, r *http.Request, s *site.Site, next waf.Settings, event string, data map[string]any, message string) bool {
	if err := p.wafService().Apply(r.Context(), s, next); err != nil {
		p.actionFailed(r, err)
		return false
	}
	data["site"] = s.DomainName
	p.audit(r, event, data)
	session.From(r.Context()).AddFlash("success", p.translator(r)(message))
	http.Redirect(w, r, wafReturn(r, s, "modsecurity"), http.StatusFound)
	return true
}

// siteWAFExclusionDelete retire une exclusion (POST, jeton « waf-exclusion-delete », règle et
// chemin désignés par le formulaire).
func (p *Panel) siteWAFExclusionDelete(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadWAFSite(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	if !session.From(ctx).ValidCSRF(wafExclusionDeleteToken, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	svc := p.wafService()
	cur, err := svc.Get(ctx, s.ID)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	id, _ := waf.ParseRuleID(r.PostFormValue("ruleId"))
	path := r.PostFormValue("path")
	next := cur
	next.Exclusions = nil
	for _, e := range cur.Exclusions {
		if e.RuleID != id || e.Path != path {
			next.Exclusions = append(next.Exclusions, e)
		}
	}
	if len(next.Exclusions) == len(cur.Exclusions) {
		http.Redirect(w, r, wafReturn(r, s, "modsecurity"), http.StatusFound)
		return
	}
	if !p.applyWAF(w, r, s, next, EventSiteWAFExclusionDelete, map[string]any{"ruleId": id, "path": path}, "The exclusion has been deleted.") {
		http.Redirect(w, r, wafReturn(r, s, "modsecurity"), http.StatusFound)
	}
}

// siteWAFBlockIP bloque l'adresse d'un événement (liste des IP bloquées de la page Sécurité,
// mêmes contrôles et même événement d'audit) et revient à l'onglet du pare-feu.
func (p *Panel) siteWAFBlockIP(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadWAFSite(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	if !session.From(ctx).ValidCSRF(wafBlockIPToken, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	saved, v, err := p.security().Add(ctx, sitesecurity.BlockedIPs, s, r.PostFormValue("ip"))
	switch {
	case err != nil:
		p.actionFailed(r, err)
	case len(v) > 0:
		for _, msgs := range v {
			for _, m := range msgs {
				session.From(ctx).AddFlash("danger", p.translator(r)(m))
			}
		}
	default:
		p.audit(r, blockedSpecs[sitesecurity.BlockedIPs].addEvent, map[string]any{"site": s.DomainName, "ip": saved})
		session.From(ctx).AddFlash("success", p.translator(r)("IP has been added."))
	}
	http.Redirect(w, r, wafReturn(r, s, "events"), http.StatusFound)
}
