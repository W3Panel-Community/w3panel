package panel

import (
	"net/http"

	"w3panel/internal/session"
	"w3panel/internal/uiskin"
)

// Thème de l'interface du compte (G-112) : onglet « Theme » de la page Compte, ouvert à tout
// compte connecté ; le choix ne vaut que pour ce compte.

const userThemeCSRF = "user-theme"

// userTheme : GET affiche les thèmes avec un aperçu chacun ; POST enregistre le choix
// (jeton CSRF exigé, thème hors de la liste refusé) et revient sur la page.
func (p *Panel) userTheme(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	u := CurrentUser(ctx)
	s := session.From(ctx)
	if r.Method == http.MethodPost {
		_ = r.ParseForm()
		if !s.ValidCSRF(userThemeCSRF, r.PostForm.Get("_token")) {
			http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
			return
		}
		if err := uiskin.Set(ctx, p.DB, u.ID, r.PostForm.Get("skin"), p.Now()); err != nil {
			p.actionFailed(r, err)
		} else {
			s.AddFlash("success", p.translator(r)("The theme has been saved."))
		}
		http.Redirect(w, r, "/settings/theme", http.StatusFound)
		return
	}
	skins := make([]map[string]any, 0, len(uiskin.Skins))
	for _, sk := range uiskin.Skins {
		skins = append(skins, map[string]any{"id": sk.ID, "label": sk.Label, "description": sk.Description})
	}
	p.render(w, r, "Frontend/User/Account/theme.html.twig", map[string]any{"skins": skins, "current": uiskin.Get(ctx, p.DB, u.ID), "csrfId": userThemeCSRF})
}
