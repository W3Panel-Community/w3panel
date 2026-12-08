package routes

// Domaines associés d'un site (todo_domaines-multiples.md, lot D4, G-347) : /sites/{site}/domains.
// Mêmes opérations et contrôles que la carte Domains du panneau (siteops : verrou, nginx -t,
// retour arrière) ; le certificat suit en arrière-plan (Services.AliasCerts, G-346).

import (
	"context"
	"errors"

	"w3panel/internal/api"
	"w3panel/internal/api/apikey"
	"w3panel/internal/site"
	"w3panel/internal/sitedomain"
	"w3panel/internal/sitenames"
	"w3panel/internal/siteops"
	"w3panel/internal/validate"
)

// SiteDomain : domaine associé d'un site.
type SiteDomain struct {
	Name     string `json:"name" doc:"nom, en minuscules ; « *.<domaine> » pour un joker (ACME-DNS exigé)"`
	Redirect bool   `json:"redirect" doc:"true : redirigé en 301 vers le domaine principal ; false : servi par le site"`
	Wildcard bool   `json:"wildcard" doc:"joker"`
}

// NewSiteDomain : ajout d'un domaine associé.
type NewSiteDomain struct {
	Name     string `json:"name" doc:"nom de domaine (normalisé : minuscules, sans point final)"`
	Redirect bool   `json:"redirect,omitempty" doc:"redirigé en 301 vers le domaine principal"`
}

// SiteDomainPatch : modification d'un domaine associé (champs absents : inchangés).
type SiteDomainPatch struct {
	Name     *string `json:"name,omitempty" doc:"nouveau nom (remplacement en une seule application du vhost)"`
	Redirect *bool   `json:"redirect,omitempty" doc:"redirigé en 301 vers le domaine principal"`
}

// siteDomainView : vue d'un alias.
func siteDomainView(a sitedomain.Alias) SiteDomain {
	return SiteDomain{Name: a.Name, Redirect: a.Redirect, Wildcard: sitedomain.IsWildcard(a.Name)}
}

// siteDomains : domaines associés d'un site (jamais nil).
func (d *Deps) siteDomains(ctx context.Context, st *site.Site) ([]SiteDomain, error) {
	list, err := d.Services.Ops.Aliases(ctx, st)
	if err != nil {
		return nil, err
	}
	out := []SiteDomain{}
	for _, a := range list {
		out = append(out, siteDomainView(a))
	}
	return out, nil
}

// findSiteDomain : un alias du site par son nom.
func (d *Deps) findSiteDomain(ctx context.Context, st *site.Site, name string) (SiteDomain, error) {
	name = sitedomain.Normalize(name)
	list, err := d.siteDomains(ctx, st)
	if err != nil {
		return SiteDomain{}, err
	}
	for _, a := range list {
		if a.Name == name {
			return a, nil
		}
	}
	return SiteDomain{}, api.NotFound("DOMAIN_NOT_FOUND", "domaine associé inconnu pour ce site")
}

// siteDomainError : erreur d'une opération sur un alias, en code de l'API.
func siteDomainError(err error) error {
	var ae *siteops.AliasError
	if !errors.As(err, &ae) {
		return err
	}
	switch {
	case ae.Conflict != nil && ae.Conflict.Panel:
		return api.Conflict("DOMAIN_IN_USE", "ce nom est le domaine du panneau")
	case ae.Conflict != nil:
		return api.Conflict("DOMAIN_IN_USE", "ce nom est déjà servi par un site")
	}
	switch ae.Msg {
	case siteops.MsgAliasUnknown:
		return api.NotFound("DOMAIN_NOT_FOUND", "domaine associé inconnu pour ce site")
	case siteops.MsgAliasLimit:
		return api.Conflict("DOMAIN_LIMIT", "le site a déjà 10 domaines associés")
	case siteops.MsgAliasServerName:
		return api.Conflict("DOMAIN_SERVER_NAME_MISSING", "le vhost du site ne contient plus {{server_name}} : remettez le jeton pour servir des domaines associés")
	case siteops.MsgAliasWildcard:
		return api.Conflict("DOMAIN_WILDCARD_UNAVAILABLE", "les jokers demandent ACME-DNS (leur certificat ne s'obtient que par le DNS)")
	case siteops.MsgPrimaryNotMigrated:
		return api.Conflict("DOMAIN_SITE_NOT_MIGRATED", "les fichiers du site portent encore le nom de son domaine : lancer « wpanelctl site:names:migrate »")
	case siteops.MsgPrimaryRedirected:
		return api.Conflict("DOMAIN_REDIRECTED", "seul un domaine associé servi par le site (pas une redirection 301) peut devenir son domaine principal")
	case siteops.MsgPrimaryWildcard:
		return api.Conflict("DOMAIN_WILDCARD_PRIMARY", "un joker ne peut pas devenir le domaine principal")
	case validate.MsgNotBlank:
		return api.Unprocessable("VALIDATION_FAILED", "données refusées", map[string][]string{"name": {"valeur obligatoire"}})
	}
	return api.Unprocessable("VALIDATION_FAILED", "données refusées", map[string][]string{"name": {"nom de domaine invalide"}})
}

// domainsChanged : audit et mise à jour du certificat en arrière-plan.
func (d *Deps) domainsChanged(c *api.Ctx, st *site.Site, event, name string, redirect bool) {
	ctx := c.R.Context()
	d.audit(ctx, c, event, map[string]any{"site": st.DomainName, "domain": name, "redirect": redirect})
	if d.Services.AliasCerts != nil {
		d.Services.AliasCerts(ctx, st)
	}
}

// registerSiteDomains déclare les routes des domaines associés.
func registerSiteDomains(s *api.Server, d *Deps) {
	const tag = "Domaines associés"
	certNote := " Le certificat du site suit en arrière-plan : auto-signé refait, Let's Encrypt réémis (un alias qui échoue au défi est écarté, avec une notification) ; importé : inchangé."
	s.Add(
		api.Route{Method: "GET", Path: "/sites/{site}/domains", Access: api.AccessUser, Tag: tag, Summary: "Domaines associés d'un site", Scope: apikey.ScopeSitesRead,
			Description: "Noms servis par le vhost du site en plus de son domaine principal et de sa forme redirigée (www ou sans www), par nom.",
			Response:    []SiteDomain{}, Errors: []string{"SITE_NOT_FOUND"},
			Handle: func(c *api.Ctx) (any, error) {
				st, err := d.loadSite(c.R.Context(), c.Param("site"))
				if err != nil {
					return nil, err
				}
				return d.siteDomains(c.R.Context(), st)
			}},
		api.Route{Method: "GET", Path: "/sites/{site}/domains/{name}", Access: api.AccessUser, Tag: tag, Summary: "Fiche d'un domaine associé", Scope: apikey.ScopeSitesRead,
			Response: SiteDomain{}, Errors: []string{"SITE_NOT_FOUND", "DOMAIN_NOT_FOUND"},
			Handle: func(c *api.Ctx) (any, error) {
				st, err := d.loadSite(c.R.Context(), c.Param("site"))
				if err != nil {
					return nil, err
				}
				return d.findSiteDomain(c.R.Context(), st, c.Param("name"))
			}},
		api.Route{Method: "POST", Path: "/sites/{site}/domains", Access: api.AccessUser, Tag: tag, Summary: "Ajouter un domaine associé", Scope: apikey.ScopeSitesWrite,
			Description: "Le nom est servi par le vhost du site (même racine), ou redirigé en 301 vers le domaine principal. Vhost contrôlé par `nginx -t` (retour arrière sinon). " +
				"10 domaines associés au plus ; un nom déjà servi par un site ou le domaine du panneau : 409 `DOMAIN_IN_USE` ; joker sans ACME-DNS : 409 `DOMAIN_WILDCARD_UNAVAILABLE`." + certNote,
			Request: NewSiteDomain{}, Response: SiteDomain{}, Status: 201,
			Errors: []string{"SITE_NOT_FOUND", "VALIDATION_FAILED", "DOMAIN_IN_USE", "DOMAIN_LIMIT", "DOMAIN_SERVER_NAME_MISSING", "DOMAIN_WILDCARD_UNAVAILABLE"},
			Handle: func(c *api.Ctx) (any, error) {
				var in NewSiteDomain
				if err := c.Decode(&in); err != nil {
					return nil, err
				}
				ctx := c.R.Context()
				st, err := d.loadSite(ctx, c.Param("site"))
				if err != nil {
					return nil, err
				}
				name, err := d.Services.Ops.AddAlias(ctx, st, in.Name, in.Redirect)
				if err != nil {
					return nil, siteDomainError(err)
				}
				d.domainsChanged(c, st, "SITE_DOMAIN_ADD", name, in.Redirect)
				c.W.Header().Set("Location", api.Prefix+"/sites/"+st.DomainName+"/domains/"+name)
				return d.findSiteDomain(ctx, st, name)
			}},
		api.Route{Method: "PATCH", Path: "/sites/{site}/domains/{name}", Access: api.AccessUser, Tag: tag, Summary: "Modifier un domaine associé", Scope: apikey.ScopeSitesWrite,
			Description: "`name` : nouveau nom ; `redirect` : redirection 301 vers le domaine principal. Une seule application du vhost." + certNote,
			Request:     SiteDomainPatch{}, Response: SiteDomain{},
			Errors: []string{"SITE_NOT_FOUND", "DOMAIN_NOT_FOUND", "VALIDATION_FAILED", "DOMAIN_IN_USE", "DOMAIN_SERVER_NAME_MISSING", "DOMAIN_WILDCARD_UNAVAILABLE"},
			Handle: func(c *api.Ctx) (any, error) {
				var in SiteDomainPatch
				if err := c.Decode(&in); err != nil {
					return nil, err
				}
				ctx := c.R.Context()
				st, err := d.loadSite(ctx, c.Param("site"))
				if err != nil {
					return nil, err
				}
				cur, err := d.findSiteDomain(ctx, st, c.Param("name"))
				if err != nil {
					return nil, err
				}
				name, redirect := cur.Name, cur.Redirect
				if in.Name != nil {
					name = *in.Name
				}
				if in.Redirect != nil {
					redirect = *in.Redirect
				}
				if name, err = d.Services.Ops.UpdateAlias(ctx, st, cur.Name, name, redirect); err != nil {
					return nil, siteDomainError(err)
				}
				d.domainsChanged(c, st, "SITE_DOMAIN_UPDATE", name, redirect)
				return d.findSiteDomain(ctx, st, name)
			}},
		api.Route{Method: "POST", Path: "/sites/{site}/domains/{name}/primary", Access: api.AccessUser, Tag: tag, Summary: "Faire d'un domaine associé le domaine principal", Scope: apikey.ScopeSitesWrite,
			Description: "Le domaine associé (servi, pas un joker) devient le domaine principal du site ; l'ancien principal, avec sa forme www ou sans www, devient domaine associé redirigé en 301 vers lui. " +
				"Aucun fichier n'est renommé (ils portent le nom du compte du site) ; le dossier racine ne change pas. Le site reste désignable par l'ancien nom tant qu'il en est un domaine associé. " +
				"WordPress et les applications qui enregistrent leur adresse se règlent à part. Réponse : le site." + certNote,
			Response: SiteDetail{}, Errors: []string{"SITE_NOT_FOUND", "DOMAIN_NOT_FOUND", "DOMAIN_IN_USE", "DOMAIN_LIMIT", "DOMAIN_SERVER_NAME_MISSING", "DOMAIN_SITE_NOT_MIGRATED", "DOMAIN_REDIRECTED", "DOMAIN_WILDCARD_PRIMARY"},
			Handle: func(c *api.Ctx) (any, error) {
				ctx := c.R.Context()
				st, err := d.loadSite(ctx, c.Param("site"))
				if err != nil {
					return nil, err
				}
				old, err := d.Services.Ops.MakePrimary(ctx, st, c.Param("name"))
				if err != nil {
					return nil, siteDomainError(err)
				}
				if cerr := sitenames.PrimaryChanged(ctx, d.Services.PageCache, st); cerr != nil {
					d.audit(ctx, c, "SITE_DOMAIN_PRIMARY_CACHE_ERROR", map[string]any{"site": st.DomainName, "error": cerr.Error()})
				}
				d.audit(ctx, c, "SITE_DOMAIN_PRIMARY", map[string]any{"site": st.DomainName, "previous": old})
				if d.Services.AliasCerts != nil {
					d.Services.AliasCerts(ctx, st)
				}
				c.W.Header().Set("Location", api.Prefix+"/sites/"+st.DomainName)
				return d.siteDetail(ctx, st.DomainName)
			}},
		api.Route{Method: "DELETE", Path: "/sites/{site}/domains/{name}", Access: api.AccessUser, Tag: tag, Summary: "Retirer un domaine associé", Scope: apikey.ScopeSitesWrite,
			Description: "Le nom n'est plus servi dès le rechargement de nginx. Réponse 204, sans corps." + certNote,
			Status:      204, Errors: []string{"SITE_NOT_FOUND", "DOMAIN_NOT_FOUND"},
			Handle: func(c *api.Ctx) (any, error) {
				ctx := c.R.Context()
				st, err := d.loadSite(ctx, c.Param("site"))
				if err != nil {
					return nil, err
				}
				name := sitedomain.Normalize(c.Param("name"))
				if err := d.Services.Ops.DeleteAlias(ctx, st, name); err != nil {
					return nil, siteDomainError(err)
				}
				d.domainsChanged(c, st, "SITE_DOMAIN_DELETE", name, false)
				return nil, nil
			}},
	)
}
