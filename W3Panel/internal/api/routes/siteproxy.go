package routes

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"w3panel/internal/api"
	"w3panel/internal/api/apikey"
	"w3panel/internal/proxyconf"
	"w3panel/internal/siteproxy"
)

// Reverse proxys (todo_reverse-proxy-natif.md, lot R2, G-490) : routage, répartition et cache d'un
// site, lus et remplacés en un seul document.
//
// Le document reçu passe par le chemin des onglets du panneau (siteproxy.Service.Save) : même
// contrôle, même rendu, vhost contrôlé par root et par « nginx -t », retour arrière si nginx
// refuse. Un Client lit ; écrire et vider le cache demandent un administrateur ou un gestionnaire
// de sites. GET rend un document que PUT accepte tel quel.

// ReverseProxyPurge : ce qu'il faut retirer du cache.
type ReverseProxyPurge struct {
	Address string `json:"address,omitempty" doc:"vide : tout le cache du site ; chemin commençant par / (arguments compris) : ce chemin pour chaque nom servi par le site ; adresse complète (https://nom/chemin) : cette adresse seule"`
}

// ReverseProxyPurged : ce qui a été retiré.
type ReverseProxyPurged struct {
	All   bool     `json:"all" doc:"tout le cache du site a été vidé"`
	Hosts []string `json:"hosts,omitempty" doc:"noms pour lesquels l'adresse a été retirée"`
	Path  string   `json:"path,omitempty" doc:"chemin retiré, arguments compris"`
}

// proxyCodes : code de l'API pour chaque refus de la configuration d'un reverse proxy ; les statuts
// sont dans la table des codes (internal/api/errcodes.go).
var proxyCodes = map[string]string{
	proxyconf.CodeNotProxy:    "NOT_A_REVERSE_PROXY",
	proxyconf.CodeInvalid:     "REVERSE_PROXY_INVALID",
	proxyconf.CodeVhostFailed: "INVALID_VHOST",
	proxyconf.CodeManualVhost: "REVERSE_PROXY_MANUAL_VHOST",
	proxyconf.CodeNoCache:     "REVERSE_PROXY_CACHE_DISABLED",
}

// proxyAPIError : refus rendu avec son code ; le message est celui du panneau, en anglais, avec le
// champ en cause ou le message de nginx. Une panne reste une erreur interne, sans détail.
func proxyAPIError(err error) error {
	var pe *proxyconf.Error
	if errors.As(err, &pe) {
		if code, ok := proxyCodes[pe.Code]; ok {
			status, _ := api.ErrorStatus(code)
			return &api.Error{Status: status, Code: code, Message: pe.Error()}
		}
	}
	return err
}

// registerSiteProxy déclare les routes des reverse proxys.
func registerSiteProxy(s *api.Server, d *Deps) {
	const tag, base = "Reverse proxy", "/sites/{site}/reverse-proxy"
	service := func() *siteproxy.Service { return &siteproxy.Service{Ops: d.Services.Ops} }
	s.Add(
		api.Route{Method: http.MethodGet, Path: base, Access: api.AccessUser, Tag: tag, Summary: "Configuration d'un reverse proxy", Scope: apikey.ScopeReverseProxyRead, Response: proxyconf.Config{},
			Description: "Le document du site : groupes de backends, règles de routage et cache. Tant que rien n'a été réglé, c'est celui que donne l'adresse du site (`reverseProxyUrl`) ; " +
				"un vhost modifié à la main n'en a pas (409). Le renvoyer par PUT ne change pas ce que le site sert. Équivalent de `wpanelctl site:reverse-proxy:show`.",
			Errors: []string{"SITE_NOT_FOUND", "NOT_A_REVERSE_PROXY", "REVERSE_PROXY_MANUAL_VHOST"},
			Handle: func(c *api.Ctx) (any, error) {
				st, err := d.loadSite(c.R.Context(), c.Param("site"))
				if err != nil {
					return nil, err
				}
				doc, err := service().Document(c.R.Context(), st.ID)
				if err != nil {
					return nil, proxyAPIError(err)
				}
				return doc, nil
			}},
		api.Route{Method: http.MethodPut, Path: base, Access: api.AccessManager, Tag: tag, Summary: "Remplacer la configuration d'un reverse proxy", Scope: apikey.ScopeReverseProxyWrite,
			Request: proxyconf.Config{}, Response: proxyconf.Config{},
			Description: "Le document est remplacé en entier. Il est contrôlé comme les formulaires du panneau, W3Panel en tire le vhost du site, `nginx -t` le contrôle, puis nginx est rechargé ; " +
				"au moindre refus, le vhost et le document restent ceux d'avant. Le premier document enregistré fait écrire le vhost par W3Panel : il ne se modifie plus à la main. " +
				"Activer le cache déclare sa zone, le couper la vide. Équivalent de `wpanelctl site:reverse-proxy:apply`.",
			Errors: []string{"SITE_NOT_FOUND", "NOT_A_REVERSE_PROXY", "REVERSE_PROXY_INVALID", "INVALID_VHOST", "REVERSE_PROXY_MANUAL_VHOST"},
			Handle: func(c *api.Ctx) (any, error) {
				var doc proxyconf.Config
				if err := c.Decode(&doc); err != nil {
					return nil, err
				}
				st, err := d.loadSite(c.R.Context(), c.Param("site"))
				if err != nil {
					return nil, err
				}
				// Sans l'annulation de la requête : un vhost en cours d'écriture va au bout, ou revient
				// en arrière, même si le client part.
				ctx := context.WithoutCancel(c.R.Context())
				if err := service().Save(ctx, st.ID, c.Actor, &doc); err != nil {
					return nil, proxyAPIError(err)
				}
				d.audit(ctx, c, siteproxy.EventDocument, siteproxy.DocumentAudit(st.DomainName, &doc))
				c.Message = "configuration enregistrée"
				return &doc, nil
			}},
		api.Route{Method: http.MethodPost, Path: base + "/cache/purge", Access: api.AccessManager, Tag: tag, Summary: "Vider le cache d'un reverse proxy", Scope: apikey.ScopeReverseProxyWrite,
			Request: ReverseProxyPurge{}, Response: ReverseProxyPurged{},
			Description: "Tout le cache du site (sans corps, ou adresse vide), ou une seule adresse. La configuration ne change pas. Équivalent de `wpanelctl site:reverse-proxy:cache:purge`.",
			Errors:      []string{"SITE_NOT_FOUND", "NOT_A_REVERSE_PROXY", "REVERSE_PROXY_INVALID", "REVERSE_PROXY_CACHE_DISABLED"},
			Handle: func(c *api.Ctx) (any, error) {
				// Corps facultatif : sans corps, tout le cache du site.
				var in ReverseProxyPurge
				if c.R.ContentLength != 0 {
					if err := c.Decode(&in); err != nil {
						return nil, err
					}
				}
				st, err := d.loadSite(c.R.Context(), c.Param("site"))
				if err != nil {
					return nil, err
				}
				ctx := context.WithoutCancel(c.R.Context())
				hosts, path, err := service().Purge(ctx, st.ID, strings.TrimSpace(in.Address))
				if err != nil {
					return nil, proxyAPIError(err)
				}
				d.audit(ctx, c, siteproxy.EventCachePurge, siteproxy.PurgeAudit(st.DomainName, hosts, path))
				c.Message = "cache vidé"
				return ReverseProxyPurged{All: len(hosts) == 0, Hosts: hosts, Path: path}, nil
			}},
	)
}
