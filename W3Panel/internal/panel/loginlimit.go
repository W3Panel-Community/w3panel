package panel

import (
	"net/http"
	"strconv"

	"w3panel/internal/form"
	"w3panel/internal/session"
	"w3panel/internal/site"
	"w3panel/internal/sitesecurity"
	"w3panel/internal/vhost"
)

// Onglet Protection, rubrique « Login » (G-142) : limite des tentatives de connexion du site.
// Une case, une adresse, un nombre de tentatives par minute (choix de l'utilisateur, 20 nov.
// 2026). Droit : accès au site, comme les rubriques Bots et IP Addresses (la limite ne dépend
// pas du pare-feu applicatif).

// EventSiteLoginLimitUpdate : limite des tentatives de connexion d'un site enregistrée.
const EventSiteLoginLimitUpdate = "SITE_LOGIN_LIMIT_UPDATE"

// loginLimitForm : formulaire de la limite des tentatives de connexion.
func loginLimitForm(s *site.Site, l sitesecurity.LoginLimit) *form.Form {
	f := form.New("site_login_limit", protectionURL(s, "login"))
	f.Add(checkbox("enabled", "Limit login attempts", l.Enabled))
	f.Add(optionalText("path", "Login Page Address", sitesecurity.WordPressLoginPath, l.Path))
	f.Add(&form.Field{Name: "attempts", Kind: form.Integer, Label: "Attempts per Minute", Value: strconv.Itoa(l.Attempts),
		Attr: []form.Attr{{Key: "class", Value: "form-control form-control-lg"}, {Key: "min", Value: strconv.Itoa(vhost.MinLoginAttempts)},
			{Key: "max", Value: strconv.Itoa(vhost.MaxLoginAttempts)}}})
	f.Add(saveButton())
	return f
}

// siteProtectionLogin : rubrique Login. GET : formulaire rempli avec les réglages du site. POST :
// contrôles, vhost appliqué puis base (sitesecurity.SaveLoginLimit), audit ; erreurs : rubrique
// réaffichée avec elles.
func (p *Panel) siteProtectionLogin(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	svc := p.security()
	cur, err := svc.GetLoginLimit(ctx, s.ID)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	f := loginLimitForm(s, cur)
	var formErrors []string
	if r.Method == http.MethodPost {
		if f.Bind(r, session.From(ctx).ValidCSRF) && f.Valid() {
			// Nombre illisible : hors bornes, refusé avec le message des bornes.
			attempts, _ := strconv.Atoi(submittedValue(f, "attempts"))
			in := sitesecurity.LoginLimit{Enabled: f.Field("enabled").Checked, Path: submittedValue(f, "path"), Attempts: attempts}
			saved, v, err := svc.SaveLoginLimit(ctx, s, in)
			switch {
			case err != nil:
				p.actionFailed(r, err)
			case len(v) > 0:
				// Messages traduits (G-145) : affichés tels quels sous le champ, ils sortaient en
				// anglais dans un panneau en français (vu sur la VM Ubuntu 26.04, 0.5.1).
				tr := p.translator(r)
				for field, msgs := range v {
					for _, m := range msgs {
						f.Field(field).Errors = append(f.Field(field).Errors, tr(m))
					}
				}
			default:
				p.audit(r, EventSiteLoginLimitUpdate, map[string]any{"site": s.DomainName, "enabled": boolString(saved.Enabled), "path": saved.Path, "attempts": saved.Attempts})
				session.From(ctx).AddFlash("success", p.translator(r)("Login attempt limit settings have been saved."))
				http.Redirect(w, r, protectionURL(s, "login"), http.StatusFound)
				return
			}
		}
		formErrors = f.ErrorMessages(p.translator(r))
	}
	data := p.protectionData(r, s, p.canManageWAF(r), "login")
	for k, v := range map[string]any{"form": f, "formErrors": nonNil(formErrors), "settingsToken": "{{settings}}"} {
		data[k] = v
	}
	p.render(w, r, "Frontend/Site/Protection/login.html.twig", data)
}
