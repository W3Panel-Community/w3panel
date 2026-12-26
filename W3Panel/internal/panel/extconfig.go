package panel

import (
	"context"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/api"
	"w3panel/internal/extmanage"
	"w3panel/internal/extmodule"
)

// Page de configuration d'un module externe installé (G-448), pour les administrateurs :
// /admin/modules/<id>. Quatre onglets : les réglages, page du module s'il en déclare une ; ses
// routes d'API ; ses permissions ; des informations. Seul le premier contacte le module : les
// autres sont tirés du manifeste signé et de la base, même module arrêté.

const (
	extConfigPrefix   = modulesPage + "/"
	extConfigTemplate = "Admin/Modules/external-config.html.twig"

	extTabSettings    = "settings"
	extTabAPI         = "api"
	extTabPermissions = "permissions"
	extTabInfo        = "info"
)

func (p *Panel) adminExtModuleConfig(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if p.ExtModules == nil || extmodule.ValidID(id, p.ExtModules.Builtin...) != nil {
		http.NotFound(w, r)
		return
	}
	i, err := p.ExtModules.Get(r.Context(), id)
	if err == nil && i == nil {
		http.NotFound(w, r)
		return
	}
	var mf *extmodule.Manifest
	if err == nil {
		mf, err = p.ExtModules.Manifest(id)
	}
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	tabs := []string{extTabPermissions, extTabInfo}
	if len(mf.API) > 0 {
		tabs = slices.Insert(tabs, 0, extTabAPI)
	}
	settings := mf.SettingsRoute()
	if settings != "" {
		tabs = slices.Insert(tabs, 0, extTabSettings)
	}
	tab := r.URL.Query().Get("tab")
	if !slices.Contains(tabs, tab) || r.Method == http.MethodPost {
		tab = tabs[0]
	}
	tabViews := []any{}
	for _, name := range tabs {
		tabViews = append(tabViews, name)
	}
	u := userView(CurrentUser(r.Context()))
	u["timezone"] = p.userLocation(r).String()
	data := map[string]any{"user": u, "configId": id, "configName": i.Name, "configDescription": localized(mf.Description, Locale(r.Context())),
		"configTabs": tabViews, "configTab": tab, "enabled": i.Enabled, "unavailable": false, "actionSent": false, "blocks": []any{}}
	switch tab {
	case extTabSettings:
		if i.Enabled {
			x := &extPageRequest{p: p, id: id, name: i.Name, settingsPage: settings, page: settings, path: extConfigPrefix + id, config: data}
			for _, h := range mf.Hooks {
				if h.Type == extmodule.HookNewSiteCard {
					x.newPage = h.Route
				}
			}
			x.serve(w, r, i.Version)
			return
		}
	case extTabAPI:
		p.extAPIView(r, mf, data)
	case extTabPermissions:
		data["request"] = extRequestView(p.translator(r), i.Approved())
	case extTabInfo:
		p.extInfoView(r, i, mf, data)
	}
	// Action envoyée alors que le module n'a pas, ou plus, de réglages ouverts.
	if r.Method == http.MethodPost {
		http.Redirect(w, r, extConfigPrefix+id, http.StatusFound)
		return
	}
	p.render(w, r, extConfigTemplate, data)
}

// extAPIView : routes du manifeste, lecture d'abord.
func (p *Panel) extAPIView(r *http.Request, mf *extmodule.Manifest, data map[string]any) {
	list := slices.Clone(mf.API)
	slices.SortStableFunc(list, func(a, b extmodule.APIRoute) int { return apiMethodOrder[a.Method] - apiMethodOrder[b.Method] })
	roles := map[string]string{extmodule.RoleAdmin: account.RoleAdmin, extmodule.RoleSiteManager: account.RoleSiteManager, extmodule.RoleClient: account.RoleUser}
	endpoints := []any{}
	for _, a := range list {
		endpoints = append(endpoints, map[string]any{"method": a.Method, "path": api.Prefix + a.Pattern(mf.ID), "summary": localized(a.Summary, Locale(r.Context())),
			"scope": mf.ID + ":" + a.Scope, "role": p.translator(r)(roleNames[roles[a.MinRole]])})
	}
	base, docs, _ := p.apiAccess(r)
	data["endpoints"], data["apiBase"], data["apiDocs"], data["apiRunning"] = endpoints, base, docs, p.apiRunning(r.Context())
}

// apiRunning : quelque chose écoute à l'adresse de w3panel-api.
func (p *Panel) apiRunning(ctx context.Context) bool {
	address := p.APIListen
	if p.APIRelay != nil {
		address = p.APIRelay.Target.Host
	}
	if address == "" {
		return false
	}
	c, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", address)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func (p *Panel) extInfoView(r *http.Request, i *extmanage.Installed, mf *extmodule.Manifest, data map[string]any) {
	links := []any{}
	for _, l := range mf.Links {
		links = append(links, map[string]any{"label": localized(l.Label, Locale(r.Context())), "url": l.URL})
	}
	data["info"] = map[string]any{"version": i.Version, "previous": i.PreviousVersion, "minPanel": mf.MinW3PanelVersion, "installedAt": i.InstalledAt,
		"updatedAt": i.UpdatedAt, "account": extmodule.AccountName(mf.ID), "dataDir": extmodule.StateDir(mf.ID), "memory": mf.Resources.MemoryMB,
		"cpu": mf.Resources.CPUPercent, "tasks": mf.Resources.Tasks, "templates": strings.Join(mf.VhostTemplates, ", "), "links": links}
	if i.Enabled {
		h := p.ExtModules.Health(r.Context(), []*extmanage.Installed{i})[i.ID]
		data["health"], data["healthText"] = h.Status, h.Text
	} else {
		data["health"], data["healthText"] = "", ""
	}
}
