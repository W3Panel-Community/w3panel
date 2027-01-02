package panel

// Domaines associés d'un site (todo_domaines-multiples.md, lot D2, G-345) : carte « Domains »
// de l'onglet Settings et route POST /site/{domainName}/domains (add, update, delete). Mêmes
// droits que la page Certificates : quiconque a accès au site (décision 8 du plan).

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/certs"
	"w3panel/internal/i18n"
	"w3panel/internal/session"
	"w3panel/internal/site"
	"w3panel/internal/sitedomain"
	"w3panel/internal/sitenames"
	"w3panel/internal/siteops"
	"w3panel/internal/vhost"
	"w3panel/internal/web"
)

// siteDomainsCSRF : jeton des formulaires de la carte Domains.
const siteDomainsCSRF = "site_domains"

// domainsCard : données de la carte Domains (gabarit settings.html.twig).
func (p *Panel) domainsCard(r *http.Request, s *site.Site) (map[string]any, error) {
	ops := p.siteOperations()
	aliases, err := ops.Aliases(r.Context(), s)
	if err != nil {
		return nil, err
	}
	wild, err := ops.WildcardsAllowed(r.Context())
	if err != nil {
		return nil, err
	}
	// Noms du site que le certificat actif ne couvre pas (G-346) : ajout récent en cours de
	// réémission, alias écarté, certificat importé ou DNS-01 manuel.
	var uncovered []string
	if s.CertificateID.Valid {
		var pemText string
		if err := p.DB.QueryRowContext(r.Context(), `SELECT certificate FROM certificate WHERE id = ?`, s.CertificateID.Int64).Scan(&pemText); err == nil {
			names, err := certs.SiteDomains(r.Context(), p.DB, s, false)
			if err != nil {
				return nil, err
			}
			uncovered = certs.Uncovered(pemText, names)
		}
	}
	list := make([]map[string]any, 0, len(aliases))
	for _, a := range aliases {
		list = append(list, map[string]any{"name": a.Name, "redirect": a.Redirect, "wildcard": sitedomain.IsWildcard(a.Name)})
	}
	return map[string]any{
		"primary":    s.DomainName,
		"redirected": siteops.RedirectedForm(s),
		"aliases":    list,
		"count":      sitedomain.Count(s.DomainName, aliases),
		"max":        sitedomain.MaxAliases,
		"full":       sitedomain.Count(s.DomainName, aliases) >= sitedomain.MaxAliases,
		"wildcards":  wild,
		"serverName": vhost.HasServerName(s.VhostTemplate, s.DomainName),
		"action":     "/site/" + s.DomainName + "/domains",
		// « Make primary » (G-361) : seulement pour un site dont les fichiers portent le nom du
		// compte (lot I2), sur un domaine associé servi qui n'est pas un joker.
		"canPrimary": s.NamesByAccount,
		"csrfId":     siteDomainsCSRF,
		"uncovered":  uncovered,
		"certsURL":   "/site/" + s.DomainName + "/certificates",
	}, nil
}

// aliasesChanged lance la mise à jour du certificat du site (AliasCerts, ou
// certs.Manager.AliasesChanged en arrière-plan, 15 minutes au plus).
func (p *Panel) aliasesChanged(r *http.Request, s *site.Site) {
	ctx := context.WithoutCancel(r.Context())
	if p.AliasCerts != nil {
		p.AliasCerts(ctx, s)
		return
	}
	m, log := p.certManager(), web.LoggerFrom(r.Context())
	p.goBackground(ctx, func(ctx context.Context) {
		ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
		defer cancel()
		if res, err := m.AliasesChanged(ctx, s); err != nil {
			log.Warn("certificat après un changement de domaines", "site", s.DomainName, "erreur", err)
		} else {
			log.Info("certificat après un changement de domaines", "site", s.DomainName, "résultat", res)
		}
	})
}

// certType : type du certificat actif du site (0 : aucun).
func certType(ctx context.Context, p *Panel, s *site.Site) int {
	if !s.CertificateID.Valid {
		return 0
	}
	var typ string
	if err := p.DB.QueryRowContext(ctx, `SELECT type FROM certificate WHERE id = ?`, s.CertificateID.Int64).Scan(&typ); err != nil {
		return 0
	}
	n, _ := strconv.Atoi(typ)
	return n
}

// siteDomains : POST /site/{domainName}/domains (action add, update ou delete).
func (p *Panel) siteDomains(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	back := "/site/" + s.DomainName + "/settings#domains"
	sess := session.From(r.Context())
	if !sess.ValidCSRF(siteDomainsCSRF, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	ops := p.siteOperations()
	ctx := r.Context()
	redirect := r.PostFormValue("redirect") == "1"
	name := r.PostFormValue("name")
	var (
		err     error
		event   string
		message string
	)
	switch r.PostFormValue("action") {
	case "add":
		name, err = ops.AddAlias(ctx, s, name, redirect)
		event, message = "SITE_DOMAIN_ADD", "The domain %domain% has been added."
	case "update":
		name, err = ops.UpdateAlias(ctx, s, r.PostFormValue("old"), name, redirect)
		event, message = "SITE_DOMAIN_UPDATE", "The domain %domain% has been updated."
	case "delete":
		name = sitedomain.Normalize(name)
		err = ops.DeleteAlias(ctx, s, name)
		event, message = "SITE_DOMAIN_DELETE", "The domain %domain% has been removed."
	case "primary":
		// Domaine principal changé (todo_identifiant-site.md, lot P1, G-361) : l'ancien devient
		// domaine associé redirigé ; la page suit le nouveau nom.
		var old string
		if old, err = ops.MakePrimary(ctx, s, name); err == nil {
			name, redirect = s.DomainName, false
			event, message = "SITE_DOMAIN_PRIMARY", "%domain% is now the primary domain of the site."
			back = "/site/" + s.DomainName + "/settings#domains"
			if cerr := sitenames.PrimaryChanged(ctx, p.pageCacheService(), s); cerr != nil {
				web.LoggerFrom(ctx).Warn("cache de pages après un changement de domaine principal", "site", s.DomainName, "erreur", cerr)
			}
			p.audit(r, "SITE_DOMAIN_PRIMARY", map[string]any{"site": s.DomainName, "previous": old})
			event = ""
		}
	default:
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	cat, _ := i18n.Default()
	locale := Locale(ctx)
	if err != nil {
		var ae *siteops.AliasError
		if !errors.As(err, &ae) {
			p.actionFailed(r, err)
			http.Redirect(w, r, back, http.StatusFound)
			return
		}
		msg, params := ae.Msg, ae.Params
		// Le site en conflit n'est nommé qu'à ceux qui voient tous les sites.
		if ae.Conflict != nil && !ae.Conflict.Panel && CurrentUser(ctx).SeesAllSites() {
			msg, params = siteops.MsgAliasUsedBy, map[string]string{"%site%": ae.Conflict.Site}
		}
		if params == nil {
			sess.AddFlash("danger", p.translator(r)(msg))
		} else {
			sess.AddFlash("danger", cat.Trans(msg, "messages", locale, params))
		}
		http.Redirect(w, r, back, http.StatusFound)
		return
	}
	if event != "" {
		p.audit(r, event, map[string]any{"site": s.DomainName, "domain": name, "redirect": redirect})
	}
	sess.AddFlash("success", cat.Trans(message, "messages", locale, map[string]string{"%domain%": strings.ToLower(name)}))
	// Certificat mis en accord avec les noms du site (G-346, décision 5), en arrière-plan.
	if certType(ctx, p, s) == site.CertLetsEncrypt {
		sess.AddFlash("info", p.translator(r)("The certificate of the site is being updated with its domains in the background. A notification tells you if a domain could not be validated."))
	}
	p.aliasesChanged(r, s)
	http.Redirect(w, r, back, http.StatusFound)
}
