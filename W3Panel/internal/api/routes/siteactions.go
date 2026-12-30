package routes

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"strings"

	"w3panel/internal/api"
	"w3panel/internal/api/apikey"
	"w3panel/internal/api/jobs"
	"w3panel/internal/filemanager"
	"w3panel/internal/pagecache"
	"w3panel/internal/site"
	"w3panel/internal/siteops"
)

// Permissions et actions d'un site (docs/doc_api.md ; G-160) : POST /sites/{site}/actions
// réunit ce qui n'est ni une création, ni une lecture, ni une modification du site.

// PermissionEntry : type, propriétaire et mode d'une entrée du dossier d'un site.
type PermissionEntry struct {
	Name  string `json:"name"`
	Type  string `json:"type" enum:"directory,file,symlink,other"`
	Owner string `json:"owner"`
	Group string `json:"group"`
	Mode  string `json:"mode" doc:"octal, 4 chiffres"`
}

// SitePermissions : le chemin inspecté et, pour un dossier, ses entrées directes.
type SitePermissions struct {
	Path      string            `json:"path" doc:"relatif au dossier de l'utilisateur du site ; vide : le dossier lui-même"`
	Type      string            `json:"type" enum:"directory,file,symlink,other"`
	Owner     string            `json:"owner"`
	Group     string            `json:"group"`
	Mode      string            `json:"mode" doc:"octal, 4 chiffres"`
	Entries   []PermissionEntry `json:"entries" doc:"dossier seulement, triées par nom, au plus 1000"`
	Truncated bool              `json:"truncated" doc:"dossier de plus de 1000 entrées"`
}

// Actions d'un site.
const (
	actionPurgeCache       = "purge-cache"
	actionResetPermissions = "reset-permissions"
)

// SiteActionInput : POST /sites/{site}/actions. Les champs d'une action sont refusés pour l'autre.
type SiteActionInput struct {
	Action      string `json:"action" enum:"purge-cache,reset-permissions"`
	Purge       string `json:"purge,omitempty" doc:"purge-cache : all (défaut), une URL du site, ou des tags séparés par des virgules"`
	Path        string `json:"path,omitempty" doc:"reset-permissions : chemin relatif au dossier de l'utilisateur du site (défaut : tout le dossier)"`
	Directories string `json:"directories,omitempty" doc:"reset-permissions : mode octal des dossiers (défaut : 750, comme à la création du site)"`
	Files       string `json:"files,omitempty" doc:"reset-permissions : mode octal des fichiers (défaut : 640, ou 750 pour un fichier exécutable, comme à la création du site)"`
}

// SiteActionDone : action immédiate faite.
type SiteActionDone struct {
	Action string `json:"action"`
	Done   bool   `json:"done"`
}

// PermissionsReset : résultat de la tâche site.reset-permissions.
type PermissionsReset struct {
	Path string `json:"path" doc:"chemin absolu traité"`
}

// permissionsView : inspection du gestionnaire de fichiers en objet de l'API.
func permissionsView(in *filemanager.Inspection) SitePermissions {
	out := SitePermissions{Path: in.Path, Type: in.Entry.Type, Owner: in.Entry.Owner, Group: in.Entry.Group, Mode: in.Entry.Mode,
		Entries: make([]PermissionEntry, 0, len(in.Children)), Truncated: in.Truncated}
	for _, e := range in.Children {
		out.Entries = append(out.Entries, PermissionEntry{Name: e.Name, Type: e.Type, Owner: e.Owner, Group: e.Group, Mode: e.Mode})
	}
	return out
}

// purgeCache : purge du cache de pages de nginx du site (wpanelctl cache:purge), immédiate :
// site entier (« all », par défaut) ou adresses du site, séparées par des virgules. Les
// étiquettes de l'ancien Varnish sont refusées (adresse invalide).
func (d *Deps) purgeCache(c *api.Ctx, st *site.Site, purge string) (any, error) {
	ctx := c.R.Context()
	var err error
	if purge == "" || purge == "all" {
		purge = "all"
		err = d.Services.PageCache.PurgeAll(ctx, st)
	} else {
		var msg string
		_, msg, err = d.Services.PageCache.PurgeURLs(ctx, st, purge)
		if msg != "" {
			return nil, api.Unprocessable("VALIDATION_FAILED", msg, map[string][]string{"purge": {msg}})
		}
	}
	if errors.Is(err, pagecache.ErrNoCache) || errors.Is(err, pagecache.ErrDisabled) {
		return nil, api.Unprocessable("PAGE_CACHE_DISABLED", "le cache de pages de ce site est coupé ou absent", nil)
	}
	if err != nil {
		return nil, err
	}
	d.audit(ctx, c, "SITE_PAGE_CACHE_PURGE", map[string]any{"site": st.DomainName, "purge": purge})
	c.Message = "cache de pages purgé"
	return SiteActionDone{Action: actionPurgeCache, Done: true}, nil
}

// resetPermissions : propriétaire et modes du dossier du site remis (wpanelctl
// system:permissions:reset lancé par l'utilisateur du site), en tâche, sous le verrou du site.
// Modes non donnés : ceux de la création du site (ARC2-108 ; 770 et 660 auparavant, qui retiraient
// le droit d'exécution de Node.js, de Python et des scripts).
func (d *Deps) resetPermissions(c *api.Ctx, st *site.Site, in SiteActionInput) (any, error) {
	dirs, files := strings.TrimSpace(in.Directories), strings.TrimSpace(in.Files)
	viol := map[string][]string{}
	if dirs != "" && !siteops.ValidMode(dirs) {
		viol["directories"] = []string{"mode octal attendu (par exemple 750)"}
	}
	if files != "" && !siteops.ValidMode(files) {
		viol["files"] = []string{"mode octal attendu (par exemple 640)"}
	}
	home := "/home/" + st.User
	rel := strings.TrimSpace(in.Path)
	if filepath.IsAbs(rel) || strings.Contains("/"+rel+"/", "/../") {
		viol["path"] = []string{"chemin relatif au dossier de l'utilisateur, sans « .. »"}
	}
	if len(viol) > 0 {
		return nil, api.Unprocessable("VALIDATION_FAILED", "données refusées", viol)
	}
	path := filepath.Join(home, rel)
	return d.submitLocked(c, "site.reset-permissions", st.DomainName, []jobs.Lock{siteLock(st.DomainName, false)}, func(ctx context.Context, logf func(string, ...any)) (any, error) {
		logf("permissions de %s : dossiers %s, fichiers %s", path, cmp.Or(dirs, "750"), cmp.Or(files, "640, ou 750 si exécutables"))
		err := d.Services.Ops.ResetPermissions(ctx, siteops.PermissionsRequest{Owner: st.User, Group: st.User, Homes: []string{home}, Path: path, DirMode: dirs, FileMode: files})
		var nf siteops.ErrPathNotFound
		switch {
		case errors.As(err, &nf):
			return nil, &jobs.Error{Code: "PATH_NOT_FOUND", Message: nf.Error()}
		case errors.Is(err, siteops.ErrOutsideHomes):
			return nil, &jobs.Error{Code: "PATH_OUTSIDE_HOME", Message: "le chemin réel sort de " + home}
		case err != nil:
			return nil, err
		}
		return PermissionsReset{Path: path}, nil
	})
}

// registerSiteActions déclare la lecture des permissions et les actions d'un site.
func registerSiteActions(s *api.Server, d *Deps) {
	s.Add(
		api.Route{Method: "GET", Path: "/sites/{site}/permissions", Access: api.AccessUser, Tag: "Sites", Summary: "Propriétaires et modes d'un chemin du site", Scope: apikey.ScopeSitesRead,
			Description: "Lecture seule, sous l'identité de l'utilisateur du site, confinée à /home/<utilisateur> (lien symbolique non suivi). " +
				"Pour un dossier : ses entrées directes (au plus 1000).",
			Query:    []api.Param{{Name: "path", Description: "chemin relatif au dossier de l'utilisateur du site (défaut : le dossier lui-même)"}},
			Response: SitePermissions{}, Errors: []string{"SITE_NOT_FOUND", "PATH_NOT_FOUND", "VALIDATION_FAILED"},
			Handle: func(c *api.Ctx) (any, error) {
				st, err := d.loadSite(c.R.Context(), c.Param("site"))
				if err != nil {
					return nil, err
				}
				j, err := filemanager.NewJail(st.User)
				if err != nil {
					return nil, err
				}
				fm := &filemanager.Manager{Run: d.Services.Run, Log: d.Log}
				out, err := fm.Inspect(c.R.Context(), j, c.R.URL.Query().Get("path"))
				switch {
				case errors.Is(err, filemanager.ErrNotFound):
					return nil, api.NotFound("PATH_NOT_FOUND", "chemin introuvable")
				case errors.Is(err, filemanager.ErrInvalidPath):
					return nil, api.Unprocessable("VALIDATION_FAILED", "données refusées", map[string][]string{"path": {"chemin relatif au dossier de l'utilisateur, sans « .. »"}})
				case err != nil:
					return nil, err
				}
				return permissionsView(out), nil
			}},
		api.Route{Method: "POST", Path: "/sites/{site}/actions", Access: api.AccessUser, Tag: "Sites", Summary: "Agir sur un site (purger le cache, remettre les permissions)", Scope: apikey.ScopeSitesWrite,
			Description: "`purge-cache` : purge immédiate du cache de pages du site (`purge` : `all` par défaut, ou des adresses du site séparées par des virgules ; cache coupé : `PAGE_CACHE_DISABLED`), réponse 200. " +
				"`reset-permissions` : en tâche (202), avec `?confirm=<site>`, chemin résolu sous l'identité de l'utilisateur du site, limité à /home/<utilisateur>, " +
				"puis chown -R utilisateur:utilisateur et chmod des dossiers (`directories`) et des fichiers (`files`). Modes absents : ceux de la création du site " +
				"(dossiers 750, fichiers 640, fichiers exécutables 750). `.ssh` et `.gnupg` gardent leurs modes. Site occupé par une autre opération : tâche `failed`, code `SITE_BUSY`.",
			Request: SiteActionInput{}, Response: SiteActionDone{}, Alt: []api.Alt{{Status: 202, Response: Job{}, Description: "`reset-permissions` (tâche)"}},
			Errors: []string{"SITE_NOT_FOUND", "UNKNOWN_ACTION", "VALIDATION_FAILED", "PAGE_CACHE_DISABLED", "JOB_ALREADY_RUNNING"},
			Handle: func(c *api.Ctx) (any, error) {
				var in SiteActionInput
				if err := c.Decode(&in); err != nil {
					return nil, err
				}
				// Champs de l'autre action : refusés, plutôt qu'ignorés en silence.
				var foreign map[string]bool
				switch in.Action {
				case actionPurgeCache:
					foreign = map[string]bool{"path": in.Path != "", "directories": in.Directories != "", "files": in.Files != ""}
				case actionResetPermissions:
					foreign = map[string]bool{"purge": in.Purge != ""}
				default:
					return nil, api.UnknownAction(in.Action, actionPurgeCache, actionResetPermissions)
				}
				bad := map[string][]string{}
				for field, set := range foreign {
					if set {
						bad[field] = []string{"champ sans objet pour l'action " + in.Action}
					}
				}
				if len(bad) > 0 {
					return nil, api.Unprocessable("VALIDATION_FAILED", "données refusées", bad)
				}
				// Chown et chmod récursifs de tout le dossier du site : confirmation par le domaine,
				// comme les autres opérations destructives (AX-20, audit du 22 nov. 2026).
				if in.Action == actionResetPermissions && c.R.URL.Query().Get("confirm") != c.Param("site") {
					return nil, &api.Error{Status: http.StatusPreconditionRequired, Code: "CONFIRMATION_REQUIRED", Message: "opération destructive : ajouter ?confirm=<site>"}
				}
				st, err := d.loadSite(c.R.Context(), c.Param("site"))
				if err != nil {
					return nil, err
				}
				if in.Action == actionPurgeCache {
					return d.purgeCache(c, st, strings.TrimSpace(in.Purge))
				}
				return d.resetPermissions(c, st, in)
			}},
	)
}
