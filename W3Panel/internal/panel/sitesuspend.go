package panel

// Suspension et réactivation d'un site (G-412, todo_suspension-sites.md) : boutons de la liste
// des sites (D1), administrateur seulement. Les routes sont sous /admin/ : la garde commune des
// pages d'administration refuse tout autre rôle avant d'arriver ici ; le contrôle est refait
// ci-dessous.

import (
	"net/http"

	"w3panel/internal/i18n"
	"w3panel/internal/session"
)

// siteSuspendCSRF : jeton des boutons Suspend et Reactivate.
const siteSuspendCSRF = "site_suspend"

// siteSuspend : POST /admin/site/{domainName}/suspend.
func (p *Panel) siteSuspend(w http.ResponseWriter, r *http.Request) { p.siteSetSuspended(w, r, true) }

// siteReactivate : POST /admin/site/{domainName}/reactivate.
func (p *Panel) siteReactivate(w http.ResponseWriter, r *http.Request) {
	p.siteSetSuspended(w, r, false)
}

func (p *Panel) siteSetSuspended(w http.ResponseWriter, r *http.Request, suspend bool) {
	u := CurrentUser(r.Context())
	if u == nil || !u.IsAdmin() {
		p.denied(w, r)
		return
	}
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	sess := session.From(r.Context())
	if !sess.ValidCSRF(siteSuspendCSRF, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	ops := p.siteOperations()
	var (
		changed bool
		err     error
	)
	event, done, already := "SITE_SUSPENDED", "The site %domain% has been suspended. Its visitors now receive the 503 page.", "The site %domain% is already suspended."
	if suspend {
		changed, err = ops.Suspend(r.Context(), s, u.UserName)
	} else {
		event, done, already = "SITE_REACTIVATED", "The site %domain% has been reactivated.", "The site %domain% is already active."
		changed, err = ops.Reactivate(r.Context(), s)
	}
	data := map[string]any{"site": s.DomainName, "siteId": s.ID}
	switch {
	case err != nil:
		data["result"], data["error"] = "failed", err.Error()
		p.audit(r, event, data)
		p.actionFailed(r, err)
	case !changed:
		sess.AddFlash("info", p.transDomain(r, already, s.DomainName))
	default:
		data["result"] = "ok"
		p.audit(r, event, data)
		sess.AddFlash("success", p.transDomain(r, done, s.DomainName))
	}
	http.Redirect(w, r, "/", http.StatusFound)
}

// transDomain traduit un message qui cite le domaine d'un site.
func (p *Panel) transDomain(r *http.Request, msg, domain string) string {
	cat, _ := i18n.Default()
	return cat.Trans(msg, "messages", Locale(r.Context()), map[string]string{"%domain%": domain})
}
