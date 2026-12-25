package panel

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"

	"w3panel/internal/api"
	"w3panel/internal/api/apikey"
	"w3panel/internal/api/routes"
	"w3panel/internal/extmodule"
)

// Points d'accès de l'API par portée, pour la page des clés (G-111) : lus dans la table des
// routes de l'API (même source que la spécification OpenAPI), jamais recopiés à la main.

// apiMethodOrder : ordre d'affichage des méthodes (lecture puis écriture).
var apiMethodOrder = map[string]int{"GET": 0, "POST": 1, "PUT": 2, "PATCH": 3, "DELETE": 4}

var (
	apiRoutesOnce sync.Once
	apiRoutes     []api.Route
)

// loadAPIRoutes : table des routes de l'API (enregistrement sans dépendances : les
// traitements ne sont jamais appelés ici).
func loadAPIRoutes() []api.Route {
	apiRoutesOnce.Do(func() {
		s := &api.Server{}
		routes.Register(s, &routes.Deps{})
		apiRoutes = s.Routes()
	})
	return apiRoutes
}

// apiEndpointView : point d'accès affiché (méthode, chemin complet, résumé, marques).
func apiEndpointView(rt api.Route) map[string]any {
	return map[string]any{"method": rt.Method, "path": api.Prefix + rt.Path, "summary": rt.Summary,
		"job": rt.Status == http.StatusAccepted, "confirm": rt.Confirm != "", "write": rt.Method != http.MethodGet}
}

// sortAPIRoutes : par méthode (GET, POST, PUT, PATCH, DELETE) puis par chemin.
func sortAPIRoutes(rs []api.Route) {
	sort.SliceStable(rs, func(i, j int) bool {
		if a, b := apiMethodOrder[rs[i].Method], apiMethodOrder[rs[j].Method]; a != b {
			return a < b
		}
		return rs[i].Path < rs[j].Path
	})
}

// apiScopeViews : une entrée par portée connue : nom, identifiant de sa fenêtre, nature
// (lecture, écriture, accès complet) et points d'accès qu'elle ouvre, lecture puis écriture.
// admin ouvre tous les points d'accès.
// mfs : modules externes installés.
func apiScopeViews(mfs []*extmodule.Manifest) []map[string]any {
	all := slices.Concat(loadAPIRoutes(), (&routes.Deps{}).ExtRoutes(mfs))
	scopes := apikey.AllScopes(routes.ExtScopes(mfs)...)
	out := make([]map[string]any, 0, len(scopes))
	for _, sc := range scopes {
		var rs []api.Route
		for _, rt := range all {
			if rt.Scope != "" && (sc == apikey.ScopeAdmin || rt.Scope == sc) {
				rs = append(rs, rt)
			}
		}
		sortAPIRoutes(rs)
		var read, write []map[string]any
		for _, rt := range rs {
			if rt.Method == http.MethodGet {
				read = append(read, apiEndpointView(rt))
			} else {
				write = append(write, apiEndpointView(rt))
			}
		}
		kind := "read"
		switch {
		case sc == apikey.ScopeAdmin:
			kind = "admin"
		case strings.HasSuffix(sc, ":write"), sc == apikey.ScopeBackupsRestore:
			kind = "write"
		case sc == apikey.ScopeDatabasesCredentials, sc == apikey.ScopeBackupsDownload:
			kind = "secret"
		}
		out = append(out, map[string]any{"scope": sc, "dialog": "api-scope-" + strings.ReplaceAll(sc, ":", "-"), "kind": kind,
			"count": len(rs), "read": read, "write": write})
	}
	return out
}

// apiOpenEndpoints : points d'accès ouverts à toute clé valide (sans portée).
func apiOpenEndpoints() []map[string]any {
	var out []map[string]any
	for _, rt := range loadAPIRoutes() {
		if rt.Scope == "" {
			out = append(out, apiEndpointView(rt))
		}
	}
	return out
}

// apiBaseURL : adresse de l'API vue du navigateur : hôte du panneau, port d'écoute de l'API
// (api.listen) ; vide si le port est inconnu.
func apiBaseURL(r *http.Request, listen string) string {
	_, port, err := net.SplitHostPort(listen)
	if err != nil || port == "" {
		return ""
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(r.Host); err == nil {
		host = h
	}
	return "https://" + net.JoinHostPort(strings.Trim(host, "[]"), port)
}

// apiAccess : adresses de l'API affichées sur la page des clés (G-175). Avec le relais (G-173),
// tout passe par le port du panneau, celui que le navigateur vient d'employer : adresse de base
// https://<hôte:port de la requête>/api/v1, Swagger UI et spécification servis par le panneau,
// joignables même derrière un proxy qui ne transmet pas le port de l'API. Sans relais : l'API
// sur son port (apiBaseURL). Base vide : port inconnu.
func (p *Panel) apiAccess(r *http.Request) (base, docs, spec string) {
	if p.APIRelay != nil && r.Host != "" {
		base = "https://" + r.Host
		return base, base + "/api/docs/", base + apiDocsSpecPath
	}
	if base = apiBaseURL(r, p.APIListen); base == "" {
		return "", "", ""
	}
	return base, base + "/api/docs/", base + api.Prefix + "/openapi.json"
}

// Documentation de l'API sur le port du panneau (G-172) : Swagger UI et sa spécification sous
// /api/docs/, comme sur le port de w3panel-api. Le panneau reste joignable là où le port de
// l'API ne l'est pas (un proxy comme Cloudflare ne transmet qu'une liste fermée de ports), et la
// documentation se lit sans démarrer le service de l'API. Réservée aux administrateurs, comme la
// page des clés. La spécification est celle de la table des routes, jamais recopiée.

// apiDocsSpecPath : adresse de la spécification servie par le panneau.
const apiDocsSpecPath = "/api/docs/openapi.json"

// apiSpec : dernière spécification calculée ; version : modules externes installés alors.
var apiSpec struct {
	sync.Mutex
	doc     map[string]any
	version string
}

// loadAPISpec : spécification OpenAPI de la table des routes (enregistrement sans dépendances),
// refaite quand les modules externes changent.
func loadAPISpec(mfs []*extmodule.Manifest) map[string]any {
	version := ""
	for _, m := range mfs {
		version += m.ID + "@" + m.Version + " "
	}
	apiSpec.Lock()
	defer apiSpec.Unlock()
	if apiSpec.doc == nil || apiSpec.version != version {
		s := &api.Server{}
		routes.Register(s, &routes.Deps{})
		apiSpec.doc, apiSpec.version = s.OpenAPI((&routes.Deps{}).ExtRoutes(mfs)...), version
	}
	return apiSpec.doc
}

// extManifests : manifestes des modules externes installés ; une erreur n'enlève que leurs routes
// de la page.
func (p *Panel) extManifests(ctx context.Context) []*extmodule.Manifest {
	if p.ExtModules == nil {
		return nil
	}
	mfs, err := p.ExtModules.Manifests(ctx)
	if err != nil {
		p.Log.Warn("modules externes : routes d'API", "erreur", err)
	}
	return mfs
}

// isAPIDocsPath : chemins de la documentation (/api/docs et /api/docs/…).
func isAPIDocsPath(path string) bool {
	return path == "/api/docs" || strings.HasPrefix(path, "/api/docs/")
}

// apiDocsHandler : documentation de l'API sur le port du panneau. Publique (G-174) : servie
// avant l'authentification HTTP, la session et la connexion du panneau, comme le relais ; la
// spécification ne contient aucune donnée du serveur et les essais demandent une clé d'API.
func (p *Panel) apiDocsHandler() http.Handler {
	docs := api.DocsHandler(apiDocsSpecPath)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Path == "/api/docs" {
			http.Redirect(w, r, "/api/docs/", http.StatusMovedPermanently)
			return
		}
		if r.URL.Path != apiDocsSpecPath {
			docs.ServeHTTP(w, r)
			return
		}
		// Appels d'essai : par le relais du panneau (même origine, adresse relative de la
		// spécification) ; sans relais, vers l'API sur son port.
		doc := loadAPISpec(p.extManifests(r.Context()))
		spec := make(map[string]any, len(doc)+1)
		for k, v := range doc {
			spec[k] = v
		}
		if info, ok := spec["info"].(map[string]any); ok && p.Version != "" {
			cp := make(map[string]any, len(info))
			for k, v := range info {
				cp[k] = v
			}
			cp["version"], spec["info"] = p.Version, cp
		}
		if base := apiBaseURL(r, p.APIListen); base != "" && p.APIRelay == nil {
			spec["servers"] = []any{map[string]any{"url": base}}
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(spec)
	})
}
