package panel

import (
	"context"
	"errors"
	"net/http"

	"w3panel/internal/module"
	"w3panel/internal/site"
	"w3panel/internal/sitemcp"
	"w3panel/internal/siteops"
	"w3panel/internal/sitesecurity"
	"w3panel/internal/system"
	"w3panel/internal/web"
)

// Accès MCP par le domaine d'un site (G-504) : opérations prêtées au module MCP
// (module.PanelHost.SiteEndpoint et SetSiteEndpoint).

func (p *Panel) siteMCP() *sitemcp.Service {
	return &sitemcp.Service{Ops: p.siteOperations(), WAF: p.wafService(), Now: p.Now}
}

// errNoSiteEndpoint : seule l'adresse system.SiteMCPPath se sert par le domaine d'un site.
var errNoSiteEndpoint = errors.New("module sans point d'entrée par le domaine des sites")

func (h *moduleHost) SiteEndpoint(ctx context.Context, s module.SiteRef) (module.SiteEndpoint, error) {
	path := module.EndpointPath(h.name)
	if path != system.SiteMCPPath {
		return module.SiteEndpoint{}, errNoSiteEndpoint
	}
	out := module.SiteEndpoint{URL: "https://" + s.Domain + path}
	var err error
	if out.Enabled, err = h.p.siteMCP().Enabled(ctx, s.ID); err != nil {
		return out, err
	}
	certs, err := site.Repo{DB: h.p.DB}.Certificates(ctx, s.ID)
	if err != nil {
		return out, err
	}
	for _, c := range certs {
		if c.Default {
			out.SelfSigned = c.Type == site.CertSelfSigned
		}
	}
	bots, err := h.p.security().List(ctx, sitesecurity.BlockedBots, s.ID)
	for _, b := range bots {
		out.BlockedBots = append(out.BlockedBots, b.Value)
	}
	return out, err
}

func (h *moduleHost) SetSiteEndpoint(r *http.Request, s module.SiteRef, on bool) (bool, error) {
	if module.EndpointPath(h.name) != system.SiteMCPPath {
		return false, errNoSiteEndpoint
	}
	ctx := r.Context()
	st, err := site.Repo{DB: h.p.DB}.ByID(ctx, s.ID)
	if err != nil || st == nil {
		return false, errors.Join(err, errors.New("site introuvable"))
	}
	changed, err := h.p.siteMCP().Set(ctx, st, on, CurrentUser(ctx).UserName)
	if err != nil {
		web.LoggerFrom(ctx).Error("accès MCP par le domaine du site", "site", s.Domain, "activer", on, "erreur", err)
	}
	switch {
	case errors.Is(err, siteops.ErrMCPNeedsSettings):
		return false, &module.ActionError{Code: module.ActionInvalidVhost, Message: "The vhost of this site no longer contains {{settings}}: an administrator must put it back first, in the Vhost tab."}
	case errors.Is(err, siteops.ErrMCPLocation):
		return false, &module.ActionError{Code: module.ActionInvalidVhost, Message: "The vhost of this site already has its own rule for /mcp: an administrator must remove it first, in the Vhost tab."}
	}
	return changed, err
}
