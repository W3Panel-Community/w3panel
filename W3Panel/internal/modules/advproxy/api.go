package advproxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"w3panel/internal/module"
	"w3panel/internal/store"
)

// API et commandes wpanelctl du module (todo_advanced-proxy.md, lot P4, G-484, décision D7) : lire
// et écrire le document d'un proxy avancé, vider son cache.
//
// Le document reçu passe par le chemin des pages (Module.save) : même contrôle, même rendu, vhost
// contrôlé par root et par « nginx -t », retour arrière si nginx refuse. Rien d'autre n'écrit un
// vhost. Un Client lit (décision D1) : écrire et vider le cache demandent un administrateur ou un
// gestionnaire de sites, contrôlé par le cadre de l'API ; wpanelctl est réservé à root.
//
// GET rend le document tel qu'il est enregistré : le renvoyer par PUT ne change rien.

// Portées de l'API.
const (
	ScopeRead  = Name + ":read"
	ScopeWrite = Name + ":write"
)

// EventDocument : document remplacé par l'API ou par wpanelctl.
const EventDocument = "ADVPROXY_DOCUMENT"

// Scopes : portées du module.
func (m *Module) Scopes() []string { return []string{ScopeRead, ScopeWrite} }

// Codes d'erreur de l'API.
const (
	codeInvalid       = "ADVPROXY_INVALID"
	codeVhostRefused  = "ADVPROXY_VHOST_REFUSED"
	codeNotHeld       = "ADVPROXY_NOT_HELD"
	codeCacheDisabled = "ADVPROXY_CACHE_DISABLED"
)

// apiErrors : codes métier des routes du module.
var apiErrors = map[string]int{
	codeInvalid:       http.StatusUnprocessableEntity,
	codeVhostRefused:  http.StatusUnprocessableEntity,
	codeNotHeld:       http.StatusConflict,
	codeCacheDisabled: http.StatusConflict,
}

// proxyCodes : code de l'API pour chaque refus du module ou du cœur.
var proxyCodes = map[string]string{
	module.ProxyInvalid:     codeInvalid,
	module.ProxyVhostFailed: codeVhostRefused,
	module.ProxyNoCache:     codeCacheDisabled,
	module.ProxyNotHeld:     codeNotHeld,
	module.ProxyNotProxy:    codeNotHeld,
}

// apiError : refus rendu à l'API avec son code ; le message est celui des pages, en anglais, avec
// le champ en cause ou le message de nginx. Une panne reste une erreur interne, sans détail.
func apiError(err error) error {
	var pe *module.ProxyError
	if errors.As(err, &pe) {
		if code, ok := proxyCodes[pe.Code]; ok {
			return &module.Error{Status: apiErrors[code], Code: code, Message: pe.Error()}
		}
	}
	return err
}

// APIPurge : ce qu'il faut retirer du cache.
type APIPurge struct {
	Address string `json:"address,omitempty" doc:"empty: the whole cache of the site; a path starting with / (query string included): this path for every name served by the site; a full address (https://name/path): this address only"`
}

// APIPurged : ce qui a été retiré.
type APIPurged struct {
	All   bool     `json:"all" doc:"the whole cache of the site was emptied"`
	Hosts []string `json:"hosts,omitempty" doc:"names for which the address was removed"`
	Path  string   `json:"path,omitempty" doc:"path removed, query string included"`
}

// APIRoutes : routes du module.
func (m *Module) APIRoutes() []module.APIRoute {
	const base = "/sites/{site}/advproxy"
	return []module.APIRoute{
		{Method: "GET", Path: base, Summary: "Configuration of an advanced proxy",
			Description: "The document of the site: backend groups, routing rules and cache, as it is stored. Sending it back with PUT changes nothing.",
			Scope:       ScopeRead, Access: module.AccessUser, Response: Config{}, Errors: apiErrors, Handle: m.apiGet},
		{Method: "PUT", Path: base, Summary: "Replace the configuration of an advanced proxy",
			Description: "The whole document is replaced. It is checked like the forms of the panel, rendered into the vhost of the site, checked by `nginx -t`, then nginx is reloaded; " +
				"if anything is refused, the vhost and the document stay as they were. Enabling the cache declares its zone, disabling it empties it. " +
				"Administrators and site managers only.",
			Scope: ScopeWrite, Access: module.AccessManager, Request: Config{}, Response: Config{}, Errors: apiErrors, Handle: m.apiPut},
		{Method: "POST", Path: base + "/cache/purge", Summary: "Empty the cache of an advanced proxy",
			Description: "The whole cache of the site (no body, or an empty address), or one address. The configuration is not changed. Administrators and site managers only.",
			Scope:       ScopeWrite, Access: module.AccessManager, Request: APIPurge{}, Response: APIPurged{}, Errors: apiErrors, Handle: m.apiPurge},
	}
}

// errNoHost : opérations du cœur absentes (programme qui ne les a pas prêtées au module).
var errNoHost = errors.New("advproxy : opérations de site indisponibles")

// document : document d'un site tenu par le module. Le cadre n'appelle une route ou une commande
// que pour un site coché ; un site coché sans document ne se voit pas hors d'une base abîmée.
func document(ctx context.Context, db *store.DB, siteID int64) (*Config, error) {
	st, err := Load(ctx, db, siteID)
	if err != nil {
		return nil, err
	}
	if st == nil {
		return nil, refusal(module.ProxyNotHeld, MsgNoDocument)
	}
	return st.Config, nil
}

func (m *Module) apiGet(c *module.APIRequest) (any, error) {
	s, err := c.Site()
	if err != nil {
		return nil, err
	}
	cfg, err := document(c.R.Context(), c.DB, s.ID)
	return cfg, apiError(err)
}

func (m *Module) apiPut(c *module.APIRequest) (any, error) {
	var cfg Config
	if err := c.Decode(&cfg); err != nil {
		return nil, err
	}
	s, err := c.Site()
	if err != nil {
		return nil, err
	}
	// Sans l'annulation de la requête : un vhost en cours d'écriture va au bout, ou revient en
	// arrière, même si le client part.
	if err := m.replace(context.WithoutCancel(c.R.Context()), c.Actor, s, &cfg, c.Audit); err != nil {
		return nil, apiError(err)
	}
	return &cfg, nil
}

// replace enregistre le document entier d'un site et l'écrit au journal d'audit.
func (m *Module) replace(ctx context.Context, by string, s module.SiteRef, cfg *Config, audit func(string, map[string]any)) error {
	if m.host == nil {
		return errNoHost
	}
	if err := m.save(ctx, by, s.ID, cfg); err != nil {
		return err
	}
	audit(EventDocument, map[string]any{"site": s.Domain, "groups": len(cfg.Groups), "rules": len(cfg.Rules), "cache": cfg.Cache != nil && cfg.Cache.Enabled})
	return nil
}

func (m *Module) apiPurge(c *module.APIRequest) (any, error) {
	// Corps facultatif : sans corps, tout le cache du site.
	var in APIPurge
	if c.R.ContentLength != 0 {
		if err := c.Decode(&in); err != nil {
			return nil, err
		}
	}
	s, err := c.Site()
	if err != nil {
		return nil, err
	}
	out, err := m.purgeSite(context.WithoutCancel(c.R.Context()), c.DB, s, in.Address, c.Audit)
	return out, apiError(err)
}

// purgeSite vide le cache d'un site, ou en retire une adresse, et l'écrit au journal d'audit.
func (m *Module) purgeSite(ctx context.Context, db *store.DB, s module.SiteRef, address string, audit func(string, map[string]any)) (*APIPurged, error) {
	if m.host == nil {
		return nil, errNoHost
	}
	cfg, err := document(ctx, db, s.ID)
	if err != nil {
		return nil, err
	}
	ps, err := m.host.Site(ctx, s.ID)
	if err != nil {
		return nil, err
	}
	hosts, path, err := m.purge(ctx, s.ID, cfg.Cache, ps.Names, strings.TrimSpace(address))
	if err != nil {
		return nil, err
	}
	audit(EventCachePurge, purgeAudit(s.Domain, hosts, path))
	return &APIPurged{All: len(hosts) == 0, Hosts: hosts, Path: path}, nil
}

// --- wpanelctl ----------------------------------------------------------------------------

// Commands : commandes du module, réservées à root.
func (m *Module) Commands() []module.Command {
	domain := module.Option{Name: "domainName", Required: true}
	return []module.Command{
		{Name: "site:advproxy:show", Description: "wpanelctl site:advproxy:show --domainName=www.domain.com", Options: []module.Option{domain}, Run: m.cliShow},
		{Name: "site:advproxy:apply", Description: "wpanelctl site:advproxy:apply --domainName=www.domain.com < configuration.json", Options: []module.Option{domain}, Run: m.cliApply},
		{Name: "site:advproxy:cache:purge", Description: "wpanelctl site:advproxy:cache:purge --domainName=www.domain.com [--address=/path]",
			Options: []module.Option{domain, {Name: "address"}}, Run: m.cliPurge},
	}
}

// cliFail : refus dit à l'appelant, code 1.
func cliFail(c *module.CLIRequest, err error) int {
	fmt.Fprintln(c.Out, err.Error())
	return 1
}

// cliBy : nom enregistré avec un document écrit par wpanelctl.
func cliBy(c *module.CLIRequest) string {
	if c.Caller == "" {
		return "wpanelctl:root"
	}
	return "wpanelctl:" + c.Caller
}

func (m *Module) cliShow(ctx context.Context, c *module.CLIRequest) int {
	s, err := c.Site(c.Opt("domainName"))
	if err != nil {
		return cliFail(c, err)
	}
	cfg, err := document(ctx, c.DB, s.ID)
	if err != nil {
		return cliFail(c, err)
	}
	doc, err := cfg.Indented()
	if err != nil {
		return cliFail(c, err)
	}
	fmt.Fprintln(c.Out, string(doc))
	return 0
}

func (m *Module) cliApply(ctx context.Context, c *module.CLIRequest) int {
	s, err := c.Site(c.Opt("domainName"))
	if err != nil {
		return cliFail(c, err)
	}
	// Un octet de plus que la borne : un document trop grand est refusé par Parse, pas coupé.
	raw, err := io.ReadAll(io.LimitReader(c.In, MaxDocument+1))
	if err != nil {
		return cliFail(c, err)
	}
	cfg, err := Parse(raw)
	if err != nil {
		return cliFail(c, refuseInvalid(err))
	}
	if err := m.replace(context.WithoutCancel(ctx), cliBy(c), s, cfg, c.Audit); err != nil {
		return cliFail(c, err)
	}
	fmt.Fprintln(c.Out, "The configuration of the advanced proxy has been applied.")
	return 0
}

func (m *Module) cliPurge(ctx context.Context, c *module.CLIRequest) int {
	s, err := c.Site(c.Opt("domainName"))
	if err != nil {
		return cliFail(c, err)
	}
	out, err := m.purgeSite(context.WithoutCancel(ctx), c.DB, s, c.Opt("address"), c.Audit)
	if err != nil {
		return cliFail(c, err)
	}
	if out.All {
		fmt.Fprintln(c.Out, MsgCachePurged)
	} else {
		fmt.Fprintln(c.Out, MsgCacheAddressPurged)
	}
	return 0
}
