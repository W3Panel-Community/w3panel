package panel

// Configuration d'un reverse proxy prêtée au point d'entrée d'un module (module MCP, G-490) : même
// service que les onglets Routing, Load Balancing et Cache, avec les droits du propriétaire du
// jeton. Comme pour le vhost (checkModuleVhost), un module ne donne jamais au site une adresse de
// backend qu'il n'avait pas : elle se choisit dans le panneau.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"

	"w3panel/internal/account"
	"w3panel/internal/module"
	"w3panel/internal/proxyconf"
	"w3panel/internal/site"
	"w3panel/internal/siteproxy"
)

type siteReverseProxy struct {
	h *endpointHost
	s module.SiteRef
	u module.UserRef
}

// ReverseProxy : administrateur et gestionnaire de sites seulement, en lecture aussi, comme Vhost :
// le document porte les mêmes valeurs d'en-têtes que le vhost.
func (h *endpointHost) ReverseProxy(s module.SiteRef, u module.UserRef) (module.SiteReverseProxy, error) {
	if u.Role != account.RoleAdmin && u.Role != account.RoleSiteManager {
		return nil, actionErr(module.ActionForbidden, "Only administrators and site managers can read or change the configuration of a reverse proxy.")
	}
	if s.Type != site.TypeReverseProxy {
		return nil, actionErr(module.ActionInvalid, siteproxy.MsgNotProxy)
	}
	return &siteReverseProxy{h: h, s: s, u: u}, nil
}

// proxyActionErr : refus de la configuration en refus d'outil ; une panne reste une panne.
func proxyActionErr(err error) error {
	var pe *proxyconf.Error
	if !errors.As(err, &pe) {
		return err
	}
	code := module.ActionInvalid
	if pe.Code == proxyconf.CodeVhostFailed {
		code = module.ActionInvalidVhost
	}
	return actionErr(code, pe.Error())
}

func (x *siteReverseProxy) Read(ctx context.Context) (string, error) {
	c, err := x.h.p.siteProxyService().Document(ctx, x.s.ID)
	if err != nil {
		return "", proxyActionErr(err)
	}
	doc, err := c.Indented()
	return string(doc), err
}

// proxyTargets : backends d'une configuration, protocole compris (une application en http ne reçoit
// pas d'un module une connexion TLS qu'elle n'attend pas).
func proxyTargets(c *proxyconf.Config) map[string]bool {
	out := map[string]bool{}
	for _, g := range c.Groups {
		for _, b := range g.Backends {
			out[g.Scheme+"://"+net.JoinHostPort(b.Host, strconv.Itoa(b.Port))] = true
		}
	}
	return out
}

func (x *siteReverseProxy) Update(ctx context.Context, document []byte) (map[string]any, error) {
	next, err := proxyconf.Parse(document)
	if err != nil {
		return nil, proxyActionErr(proxyconf.Refused(err))
	}
	sp := x.h.p.siteProxyService()
	current, err := sp.Document(ctx, x.s.ID)
	if err != nil {
		return nil, proxyActionErr(err)
	}
	known := proxyTargets(current)
	for t := range proxyTargets(next) {
		if !known[t] {
			return nil, actionErr(module.ActionForbidden, fmt.Sprintf("%s is not a backend of this site: a new backend address cannot be given through MCP. Add it first in the Load Balancing tab of the panel.", t))
		}
	}
	// Sans l'annulation de la requête : un vhost en cours d'écriture va au bout, ou revient en arrière.
	if err := sp.Save(context.WithoutCancel(ctx), x.s.ID, "mcp:"+x.u.Name, next); err != nil {
		return nil, proxyActionErr(err)
	}
	return siteproxy.DocumentAudit(x.s.Domain, next), nil
}
