package panel

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strings"
	"testing"

	"w3panel/internal/routes"
)

// pendingRoutes : routes de la table du PHP que le panneau ne sert pas, avec la raison. Toute
// autre route doit être servie : une route livrée qui disparaît (enregistrement oublié, motif
// modifié) fait échouer TestEveryRouteIsServed ; une route de la liste qui devient servie
// doit en être retirée.
var pendingRoutes = map[string]string{
	"wpanel_admin_server_settings":       "route morte dans le PHP (contrôleur absent)",
	"wpanel_site_page_speed_cache_purge": "PageSpeed retiré (G-039) : aucun module pour nginx",
}

// pendingRoutePrefixes : familles de routes non servies, par préfixe de nom (aucune
// aujourd'hui).
var pendingRoutePrefixes = map[string]string{}

var paramRe = regexp.MustCompile(`\{[^}]+\}`)

func registeredMux() *http.ServeMux {
	mux := http.NewServeMux()
	(&Panel{}).Register(mux)
	return mux
}

func served(mux *http.ServeMux, path string) bool {
	for _, m := range []string{http.MethodGet, http.MethodPost} {
		req := httptest.NewRequest(m, path, nil)
		if _, pattern := mux.Handler(req); pattern != "" {
			return true
		}
	}
	return false
}

func pending(name string) bool {
	if _, ok := pendingRoutes[name]; ok {
		return true
	}
	for p := range pendingRoutePrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func TestEveryRouteIsServed(t *testing.T) {
	mux := registeredMux()
	var missing, stale []string
	for _, r := range routes.All() {
		path := paramRe.ReplaceAllString(r.Path, "x")
		ok := served(mux, path)
		switch {
		case !ok && !pending(r.Name):
			missing = append(missing, r.Name+" "+r.Path)
		case ok && pending(r.Name):
			stale = append(stale, r.Name)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("routes livrées qui ne sont plus servies :\n%s", strings.Join(missing, "\n"))
	}
	if len(stale) > 0 {
		t.Errorf("routes servies encore marquées « à venir » (retirer de pendingRoutes) : %v", stale)
	}
}

// Le nombre de routes servies (cité par README.md) ne peut que croître : jamais sous delivered.
func TestServedRouteCount(t *testing.T) {
	mux := registeredMux()
	n := 0
	for _, r := range routes.All() {
		if served(mux, paramRe.ReplaceAllString(r.Path, "x")) {
			n++
		}
	}
	const delivered = 114 // lots G1–G30
	if len(routes.All()) != 116 || n < delivered {
		t.Fatalf("%d routes servies sur %d, %d attendues au moins", n, len(routes.All()), delivered)
	}
}

// Méthodes : les routes d'action par lien (jeton en paramètre) restent en GET, les autres
// actions qui modifient des données n'acceptent pas GET sans jeton (contrôlé par leurs
// tests) ; ici, aucune route servie ne répond à une méthode inattendue comme DELETE.
func TestUnexpectedMethodsRejected(t *testing.T) {
	mux := registeredMux()
	for _, r := range routes.All() {
		path := paramRe.ReplaceAllString(r.Path, "x")
		if !served(mux, path) {
			continue
		}
		req := httptest.NewRequest(http.MethodDelete, path, nil)
		if _, pattern := mux.Handler(req); pattern != "" {
			t.Errorf("%s accepte DELETE (%s)", r.Name, pattern)
		}
	}
}
