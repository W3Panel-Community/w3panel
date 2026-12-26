package panel

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"w3panel/internal/extmanage"
	"w3panel/internal/extmodule"
	"w3panel/internal/session"
	"w3panel/internal/web"
)

// Modules externes officiels (todo_modules-officiels.md, lot O3) : onglet « Modules externes »
// de la page Modules. Catalogue signé, installation après approbation des permissions montrées,
// mise à jour, retour arrière, activation, retrait, journal. Les opérations sont dans
// internal/extmanage, communes avec wpanelctl.

const (
	extModulesPage = modulesPage + "/external"
	extModulesCSRF = "admin_external_modules"
	// extModuleLogLines : lignes du journal montrées par la page.
	extModuleLogLines = 200
	// Événements du journal d'audit.
	EventExtModuleInstall  = "EXTMODULE_INSTALL"
	EventExtModuleUpdate   = "EXTMODULE_UPDATE"
	EventExtModuleRollback = "EXTMODULE_ROLLBACK"
	EventExtModuleEnable   = "EXTMODULE_ENABLE"
	EventExtModuleDisable  = "EXTMODULE_DISABLE"
	EventExtModuleRemove   = "EXTMODULE_REMOVE"
)

// extPermissionLabels : ce que chaque permission permet, en clair (traduit par la page).
var extPermissionLabels = map[string]string{
	"server.read":            "Read the name, the system and the W3Panel version of the server",
	"server.php.read":        "Read the installed PHP versions and their extensions",
	"databases.servers.read": "Read the available database engines, without their passwords",
	"clients.read":           "Read the name and e-mail address of the customers, at the request of an administrator",
	"net.fetch":              "Have the panel read public pages on the hosts listed below",
	"sites.create":           "Create sites, with the limits of an ordinary creation",
	"site.databases.create":  "Create databases on the sites it created",
	"site.databases.execute": "Change the data in the databases of the sites it created",
	"site.archive.deploy":    "Put archives downloaded from the hosts listed below on the sites it created",
	"site.files.read":        "Read the files of the sites it created",
	"site.files.write":       "Change the files of the sites it created",
	"site.php.run":           "Run PHP scripts on the sites it created, under their account",
	"sites.assign":           "Give a site it created to a customer, at the request of an administrator",
	"mail.send":              "Send an e-mail to the customer of a site it created",
	"audit.write":            "Write in the audit log",
}

func (p *Panel) registerExtModulePages(mux *http.ServeMux) {
	mux.HandleFunc("GET "+extModulesPage, p.adminExtModules)
	mux.HandleFunc("POST "+extModulesPage, p.adminExtModulesAction)
	mux.HandleFunc("GET "+extModulesPage+"/{id}/logs", p.adminExtModuleLogs)
	mux.HandleFunc("GET "+extConfigPrefix+"{id}", p.adminExtModuleConfig)
	mux.HandleFunc("POST "+extConfigPrefix+"{id}", p.adminExtModuleConfig)
	mux.HandleFunc("GET /module-jobs/{id}/{job}", p.extJobStatus)
}

// localized : texte d'un module dans la langue du compte, sinon l'anglais.
func localized(texts map[string]string, locale string) string {
	if s := texts[locale]; s != "" {
		return s
	}
	if base, _, ok := strings.Cut(locale, "_"); ok && texts[base] != "" {
		return texts[base]
	}
	return texts["en"]
}

func extRequestView(tr func(string) string, r extmanage.Request) map[string]any {
	perms := []any{}
	for _, name := range r.Permissions {
		label := name
		if l := extPermissionLabels[name]; l != "" {
			label = tr(l)
		}
		perms = append(perms, map[string]any{"name": name, "label": label})
	}
	return map[string]any{"empty": r.Empty(), "permissions": perms, "fetchHosts": strings.Join(r.FetchHosts, ", "),
		"archiveHosts": strings.Join(r.ArchiveHosts, ", ")}
}

// adminExtModules : catalogue et modules installés, par nom. Un catalogue illisible n'empêche
// pas de gérer les modules installés.
func (p *Panel) adminExtModules(w http.ResponseWriter, r *http.Request) {
	if p.ExtModules == nil {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	installed, err := p.ExtModules.List(ctx)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	snap, catErr := p.ExtModules.Catalog.Get(ctx, false)
	if errors.Is(catErr, extmanage.ErrNoCatalog) {
		catErr = nil // rien de publié : la page dit qu'aucun module n'est disponible
	}
	if catErr != nil {
		web.LoggerFrom(ctx).Warn("catalogue des modules externes", "erreur", catErr)
	}
	health := p.ExtModules.Health(ctx, installed)
	tr, locale := p.translator(r), Locale(ctx)
	rows := []any{}
	add := func(id string, im *extmodule.IndexModule, i *extmanage.Installed) {
		row := map[string]any{"id": id, "name": id, "description": "", "installed": "", "available": "", "date": "", "notes": "", "previous": "",
			"update": false, "needsApproval": false, "approval": "", "health": "", "healthText": "", "state": "available"}
		var latest *extmodule.IndexEntry
		if im != nil {
			row["name"], row["description"] = im.Name, localized(im.Description, locale)
			latest = im.Latest(p.ExtModules.Version, p.ExtModules.Arch)
		}
		var asked extmanage.Request
		if latest != nil {
			row["available"], row["date"] = latest.Version, latest.Date
			asked = extmanage.Asked(latest)
			row["approval"] = extmanage.Fingerprint(id, latest)
		}
		switch {
		case i != nil:
			row["name"], row["installed"], row["previous"], row["state"] = i.Name, i.Version, i.PreviousVersion, "disabled"
			if i.Enabled {
				row["state"] = "enabled"
				row["health"], row["healthText"] = health[id].Status, health[id].Text
			}
			row["request"] = extRequestView(tr, i.Approved())
			if latest != nil && extmodule.CompareVersions(latest.Version, i.Version) > 0 {
				more := i.Added(latest)
				row["update"], row["needsApproval"], row["notes"] = true, !more.Empty(), localized(latest.Notes, locale)
				row["toApprove"] = extRequestView(tr, more)
			}
		case latest == nil:
			row["state"] = "incompatible"
			row["request"] = extRequestView(tr, asked)
		default:
			row["needsApproval"], row["notes"] = true, localized(latest.Notes, locale)
			row["request"] = extRequestView(tr, asked)
			row["toApprove"] = row["request"]
		}
		rows = append(rows, row)
	}
	seen := map[string]bool{}
	for _, i := range installed {
		var im *extmodule.IndexModule
		if snap != nil {
			im = snap.Index.Module(i.ID)
		}
		seen[i.ID] = true
		add(i.ID, im, i)
	}
	data := map[string]any{"csrfId": extModulesCSRF, "catalogError": catErr != nil, "testCatalog": false, "fetched": false, "fetchedAt": time.Time{}}
	if snap != nil {
		data["testCatalog"], data["fetched"], data["fetchedAt"] = snap.Test, true, snap.FetchedAt
		for n := range snap.Index.Modules {
			if im := &snap.Index.Modules[n]; !seen[im.ID] {
				add(im.ID, im, nil)
			}
		}
	}
	slices.SortStableFunc(rows, func(a, b any) int {
		name := func(v any) string { return strings.ToLower(v.(map[string]any)["name"].(string)) }
		return strings.Compare(name(a), name(b))
	})
	data["modules"] = rows
	u := userView(CurrentUser(ctx))
	u["timezone"] = p.userLocation(r).String()
	data["user"] = u
	p.render(w, r, "Admin/Modules/external.html.twig", data)
}

// adminExtModulesAction : refresh, install, update, rollback, enable, disable, uninstall.
func (p *Panel) adminExtModulesAction(w http.ResponseWriter, r *http.Request) {
	if p.ExtModules == nil {
		http.NotFound(w, r)
		return
	}
	s := session.From(r.Context())
	if !s.ValidCSRF(extModulesCSRF, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	tr := p.translator(r)
	// Navigateur parti entre-temps : l'opération lancée va quand même au bout, et est notée.
	ctx := context.WithoutCancel(r.Context())
	r = r.WithContext(ctx)
	mgr := p.ExtModules
	action, id := r.PostFormValue("action"), r.PostFormValue("id")
	if action == "refresh" {
		if _, err := mgr.Catalog.Get(ctx, true); err == nil || errors.Is(err, extmanage.ErrNoCatalog) {
			s.AddFlash("success", tr("The module catalog has been read again."))
		}
		http.Redirect(w, r, extModulesPage, http.StatusFound)
		return
	}
	if err := extmodule.ValidID(id, mgr.Builtin...); err != nil {
		http.Redirect(w, r, extModulesPage, http.StatusFound)
		return
	}
	version, approval := r.PostFormValue("version"), r.PostFormValue("approval")
	before, err := mgr.Get(ctx, id)
	if err != nil {
		p.actionFailed(r, err)
		http.Redirect(w, r, extModulesPage, http.StatusFound)
		return
	}
	data := map[string]any{"module": id}
	if before != nil {
		data["version"] = before.Version
	}
	var event, msg string
	switch action {
	case "install":
		event, msg = EventExtModuleInstall, "The module has been installed."
		err = mgr.Install(ctx, id, version, approval)
	case "update":
		event, msg = EventExtModuleUpdate, "The module has been updated."
		err = mgr.Update(ctx, id, version, approval)
	case "rollback":
		event, msg = EventExtModuleRollback, "The previous version of the module is back."
		var back string
		// Version précédente remise mais muette : l'opération est faite, donc notée.
		if back, err = mgr.Rollback(ctx, id); back != "" && err != nil {
			web.LoggerFrom(ctx).Error("module externe", "module", id, "action", action, "erreur", err)
			s.AddFlash("danger", tr("The module does not answer. See its logs."))
			err = nil
		}
	case "enable", "disable":
		event, msg = EventExtModuleEnable, "The module has been enabled."
		if action == "disable" {
			event, msg = EventExtModuleDisable, "The module has been disabled. Its data is kept."
		}
		if before == nil {
			err = extmanage.ErrNotInstalled
		} else {
			err = mgr.SetEnabled(ctx, id, action == "enable")
		}
	case "uninstall":
		purge := r.PostFormValue("purge") == "1"
		data["dataDeleted"] = purge
		event, msg = EventExtModuleRemove, "The module has been uninstalled. Its data is kept."
		if purge {
			msg = "The module has been uninstalled and its data deleted."
		}
		if before == nil {
			err = extmanage.ErrNotInstalled
		} else {
			err = mgr.Remove(ctx, id, purge)
		}
	default:
		http.Redirect(w, r, extModulesPage, http.StatusFound)
		return
	}
	if err != nil {
		web.LoggerFrom(ctx).Error("module externe", "module", id, "action", action, "erreur", err)
		if text := extModuleError(err); text != "" {
			s.AddFlash("danger", tr(text))
		} else {
			p.actionFailed(r, err)
		}
		http.Redirect(w, r, extModulesPage+"#module-"+id, http.StatusFound)
		return
	}
	if after, err := mgr.Get(ctx, id); err == nil && after != nil && (before == nil || after.Version != before.Version) {
		if before != nil {
			data["from"] = before.Version
		}
		data["version"], data["permissions"] = after.Version, after.Permissions
		data["hosts"] = append(slices.Clone(after.FetchHosts), after.ArchiveHosts...)
	}
	p.audit(r, event, data)
	s.AddFlash("success", tr(msg))
	http.Redirect(w, r, extModulesPage+"#module-"+id, http.StatusFound)
}

// extModuleError : message d'un refus connu (traduit par l'appelant), ou "".
func extModuleError(err error) string {
	switch {
	case errors.Is(err, extmanage.ErrBusy):
		return "Another operation on a module is in progress. Try again in a moment."
	case errors.Is(err, extmanage.ErrInstalled):
		return "This module is already installed."
	case errors.Is(err, extmanage.ErrNotInstalled):
		return "This module is not installed."
	case errors.Is(err, extmanage.ErrDisabled):
		return "Enable the module first."
	case errors.Is(err, extmanage.ErrOffer):
		return "The catalog no longer offers this version. Check the page again."
	case errors.Is(err, extmanage.ErrApproval):
		return "The permissions of the module must be approved. Check them again."
	case errors.Is(err, extmanage.ErrNoPrevious):
		return "There is no previous version to go back to."
	case errors.Is(err, extmanage.ErrHandshake):
		return "The module did not start correctly: the operation was undone. The details are in the log of the panel."
	case errors.Is(err, extmanage.ErrCatalog):
		return "The module catalog could not be read or its signature could not be verified. Installed modules keep working."
	}
	return ""
}

// adminExtModuleLogs : dernières lignes du journal d'un module installé, en texte brut.
func (p *Panel) adminExtModuleLogs(w http.ResponseWriter, r *http.Request) {
	if p.ExtModules == nil {
		http.NotFound(w, r)
		return
	}
	id := r.PathValue("id")
	i, err := p.ExtModules.Get(r.Context(), id)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	if i == nil {
		http.NotFound(w, r)
		return
	}
	out, err := p.ExtModules.Logs(r.Context(), id, extModuleLogLines)
	if err != nil {
		web.LoggerFrom(r.Context()).Error("journal d'un module externe", "module", id, "erreur", err)
		http.Error(w, "The log of this module could not be read.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(out)
}
