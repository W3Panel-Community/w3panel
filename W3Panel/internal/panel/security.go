package panel

import (
	"errors"
	"net/http"
	"strconv"

	"w3panel/internal/form"
	"w3panel/internal/session"
	"w3panel/internal/site"
	"w3panel/internal/sitesecurity"
)

// registerSecurityPages : sécurité d'un site (lot G15). Depuis la refonte « Protection » (G-108,
// lot R2), les pages GET mènent aux rubriques de l'onglet Protection (Bots, IP Addresses,
// Protected Access) ; les routes POST gardent leurs traitements et reviennent à la rubrique
// concernée. Retraits : formulaire POST seulement (G-198).
func (p *Panel) registerSecurityPages(mux *http.ServeMux) {
	mux.HandleFunc("GET /site/{domainName}/security", p.siteSecurity)
	mux.HandleFunc("POST /site/{domainName}/security", p.siteSecurity)
	mux.HandleFunc("GET /site/{domainName}/security/blocked/ip/new", p.blockedNew(sitesecurity.BlockedIPs))
	mux.HandleFunc("POST /site/{domainName}/security/blocked/ip/new", p.blockedNew(sitesecurity.BlockedIPs))
	mux.HandleFunc("POST /site/{domainName}/security/blocked/ip/delete/{id}", p.blockedDelete(sitesecurity.BlockedIPs))
	mux.HandleFunc("GET /site/{domainName}/security/blocked/bot/new", p.blockedNew(sitesecurity.BlockedBots))
	mux.HandleFunc("POST /site/{domainName}/security/blocked/bot/new", p.blockedNew(sitesecurity.BlockedBots))
	mux.HandleFunc("POST /site/{domainName}/security/blocked/bot/delete/{id}", p.blockedDelete(sitesecurity.BlockedBots))
}

// security renvoie le service de sécurité des sites (blocages, authentification de base, Cloudflare).
func (p *Panel) security() *sitesecurity.Service {
	return &sitesecurity.Service{Ops: p.siteOperations(), Now: p.Now, Cloudflare: p.Cloudflare}
}

// securityURL renvoie l'adresse de la page de sécurité du site.
func securityURL(s *site.Site) string { return "/site/" + s.DomainName + "/security" }

// checkbox construit une case à cocher de formulaire.
func checkbox(name, label string, checked bool) *form.Field {
	return &form.Field{Name: name, Kind: form.Checkbox, Label: label, Attr: []form.Attr{{Key: "class", Value: "form-check-input"}}, Checked: checked}
}

// optionalText construit un champ texte facultatif avec texte indicatif et valeur initiale.
func optionalText(name, label, placeholder, value string) *form.Field {
	return &form.Field{Name: name, Kind: form.Text, Label: label, Value: value,
		Attr: []form.Attr{{Key: "class", Value: "form-control form-control-lg"}, {Key: "placeholder", Value: placeholder}}}
}

// boolString renvoie « 1 » ou « 0 » (valeurs du journal d'audit).
func boolString(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// basicAuthForm : formulaire de l'authentification HTTP du site (mot de passe jamais réaffiché).
func basicAuthForm(s *site.Site, ba *sitesecurity.BasicAuth) *form.Form {
	f := form.New("site_basic_auth", securityURL(s))
	f.Add(checkbox("isActive", "Basic Authentication", ba.Active))
	f.Add(optionalText("userName", "User Name", "john.doe", ba.UserName))
	// Mot de passe jamais réaffiché (le PHP le montrait en clair) ; vide : conservé.
	f.Add(optionalText("password", "Password", "********", ""))
	f.Add(optionalText("whitelistedIps", "Whitelisted IPs", "1.1.1.1,2.2.2.2", ba.WhitelistedIPs))
	f.Add(saveButton())
	return f
}

// cloudflareForm : formulaire « Cloudflare seulement » du site.
func cloudflareForm(s *site.Site) *form.Form {
	f := form.New("site_cloudflare", securityURL(s))
	f.Add(checkbox("allowTrafficFromCloudflareOnly", "Allow traffic from Cloudflare only", s.CloudflareOnly))
	f.Add(saveButton())
	return f
}

// siteSecurity : SitesController::security (formulaires SiteBasicAuthType et
// SiteCloudflareType sur la même adresse, basic auth prioritaire). GET : rubrique Général de
// l'onglet Protection (G-108). POST : traitements inchangés ; réussite : retour à la rubrique
// du formulaire ; erreurs : rubrique réaffichée avec elles.
func (p *Panel) siteSecurity(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		http.Redirect(w, r, protectionURL(s, ""), http.StatusFound)
		return
	}
	svc := p.security()
	ba, err := svc.GetBasicAuth(r.Context(), s.ID)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	baForm := basicAuthForm(s, ba)
	cfForm := cloudflareForm(s)
	valid := session.From(r.Context()).ValidCSRF
	switch {
	case baForm.Submitted(r):
		if baForm.Bind(r, valid) && baForm.Valid() {
			in := sitesecurity.BasicAuthInput{Active: baForm.Field("isActive").Checked, UserName: submittedValue(baForm, "userName"),
				Password: submittedValue(baForm, "password"), WhitelistedIPs: submittedValue(baForm, "whitelistedIps")}
			v, err := svc.SaveBasicAuth(r.Context(), s, in)
			switch {
			case err != nil:
				p.actionFailed(r, err)
			case len(v) > 0:
				for field, msgs := range v {
					baForm.Field(field).Errors = append(baForm.Field(field).Errors, msgs...)
				}
			default:
				saved, _ := svc.GetBasicAuth(r.Context(), s.ID)
				p.audit(r, "SITE_BASIC_AUTHENTIFICATION_SETTINGS", map[string]any{"site": s.DomainName, "active": boolString(in.Active), "userName": saved.UserName, "whitelistedIps": saved.WhitelistedIPs})
				session.From(r.Context()).AddFlash("success", p.translator(r)("Basic Authentication settings have been saved."))
				http.Redirect(w, r, protectionURL(s, "access"), http.StatusFound)
				return
			}
		}
		baForm.Field("password").Value = ""
		p.renderProtectionAccess(w, r, s, baForm, baForm.ErrorMessages(p.translator(r)))
	case cfForm.Submitted(r):
		if cfForm.Bind(r, valid) && cfForm.Valid() {
			on := cfForm.Field("allowTrafficFromCloudflareOnly").Checked
			if err := svc.SetCloudflareOnly(r.Context(), s, on); err != nil {
				p.actionFailed(r, err)
			} else {
				p.audit(r, "EVENT_SITE_CLOUDFLARE_SETTINGS", map[string]any{"site": s.DomainName, "allowTrafficFromCloudflareOnly": boolString(on)})
				session.From(r.Context()).AddFlash("success", p.translator(r)("Cloudflare settings have been saved."))
				http.Redirect(w, r, protectionURL(s, "ip-addresses"), http.StatusFound)
				return
			}
		}
		p.renderProtectionIPs(w, r, s, nil, cfForm, cfForm.ErrorMessages(p.translator(r)))
	default:
		http.Redirect(w, r, protectionURL(s, ""), http.StatusFound)
	}
}

// blockedSpec : formulaire, gabarit, messages et événements d'une liste de blocage.
type blockedSpec struct {
	prefix, path, field, label, placeholder, button, section, added, deleted, addEvent, deleteEvent, token string
}

var blockedSpecs = map[sitesecurity.Kind]blockedSpec{
	sitesecurity.BlockedIPs: {"site_blocked_ip", "ip", "ip", "IP", "8.8.8.8", "Add IP", "ip-addresses", "IP has been added.", "IP has been deleted.",
		"SITE_BLOCKED_IP_ADD", "SITE_BLOCKED_IP_DELETE", "ip-delete"},
	sitesecurity.BlockedBots: {"site_blocked_bot", "bot", "name", "Bot Name", "FatBot", "Add Bot", "bots", "Bot has been added.", "Bot has been deleted.",
		"SITE_BLOCKED_BOT_ADD", "SITE_BLOCKED_BOT_DELETE", "bot-delete"},
}

// blockedForm : formulaire d'ajout d'une IP ou d'un robot (même adresse POST qu'avant G-108).
func blockedForm(k sitesecurity.Kind, s *site.Site) *form.Form {
	spec := blockedSpecs[k]
	f := form.New(spec.prefix, securityURL(s)+"/blocked/"+spec.path+"/new")
	f.Add(textField(spec.field, spec.label, spec.placeholder))
	f.Add(&form.Field{Name: "submit", Kind: form.Submit, Label: spec.button, Attr: []form.Attr{{Key: "class", Value: "btn btn-blue btn-lg"}}})
	return f
}

// blockedNew : newBlockedIp / newBlockedBot. GET : rubrique de l'onglet Protection (G-108) ;
// POST : traitement inchangé, retour à la rubrique, erreurs affichées dans la rubrique.
func (p *Panel) blockedNew(k sitesecurity.Kind) http.HandlerFunc {
	spec := blockedSpecs[k]
	return func(w http.ResponseWriter, r *http.Request) {
		s, ok := p.loadSite(w, r)
		if !ok {
			return
		}
		if r.Method != http.MethodPost {
			http.Redirect(w, r, protectionURL(s, spec.section), http.StatusFound)
			return
		}
		f := blockedForm(k, s)
		if f.Submitted(r) && f.Bind(r, session.From(r.Context()).ValidCSRF) {
			saved, v, err := p.security().Add(r.Context(), k, s, submittedValue(f, spec.field))
			switch {
			case err != nil:
				p.actionFailed(r, err)
			case len(v) > 0:
				f.Field(spec.field).Errors = append(f.Field(spec.field).Errors, v[spec.field]...)
			default:
				p.audit(r, spec.addEvent, map[string]any{"site": s.DomainName, spec.field: saved})
				session.From(r.Context()).AddFlash("success", p.translator(r)(spec.added))
				http.Redirect(w, r, protectionURL(s, spec.section), http.StatusFound)
				return
			}
		}
		if k == sitesecurity.BlockedIPs {
			p.renderProtectionIPs(w, r, s, f, nil, f.ErrorMessages(p.translator(r)))
		} else {
			p.renderProtectionBots(w, r, s, f, f.ErrorMessages(p.translator(r)))
		}
	}
}

// blockedDelete : deleteBlockedIp / deleteBlockedBot (jeton « ip-delete » / « bot-delete ») :
// lien GET avec le jeton dans l'adresse (ancien) ou formulaire POST avec « _token » (rubriques
// de l'onglet Protection, G-108) ; même traitement, retour à la rubrique.
func (p *Panel) blockedDelete(k sitesecurity.Kind) http.HandlerFunc {
	spec := blockedSpecs[k]
	return func(w http.ResponseWriter, r *http.Request) {
		s, ok := p.loadSite(w, r)
		if !ok {
			return
		}
		// POST seulement (AG-21, G-198) : le jeton vient du formulaire, jamais de l'adresse.
		if !session.From(r.Context()).ValidCSRF(spec.token, r.PostFormValue("_token")) {
			http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
			return
		}
		id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
		removed, err := p.security().Delete(r.Context(), k, s, id)
		switch {
		case errors.Is(err, sitesecurity.ErrNotFound):
			http.Redirect(w, r, "/", http.StatusFound)
			return
		case err != nil:
			p.actionFailed(r, err)
		default:
			p.audit(r, spec.deleteEvent, map[string]any{"site": s.DomainName, spec.field: removed})
			session.From(r.Context()).AddFlash("success", p.translator(r)(spec.deleted))
		}
		http.Redirect(w, r, protectionURL(s, spec.section), http.StatusFound)
	}
}
