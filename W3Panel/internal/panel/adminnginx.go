package panel

import (
	"context"
	"net/http"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"w3panel/internal/pagecache"
	"w3panel/internal/rootop"
	"w3panel/internal/session"
	"w3panel/internal/system"
)

// Onglet Paramètres > Nginx (demande de l'utilisateur du 29 nov. 2026, LP-AUDIT-185) :
// connexions de nginx pour tout le serveur (worker_connections, par processus de nginx) et
// connexions simultanées par visiteur et par site (limit_conn, 0 : sans limite). Écrites par
// « w3panel-root nginx limits » (valeurs bornées, nginx -t, tout remis si refusé), sous le
// verrou de nginx, puis nginx rechargé. Valeurs affichées : celles des fichiers de nginx.

const (
	nginxPage = "/admin/settings/nginx"
	nginxCSRF = "settings-nginx"
	// EventNginxLimits : événement d'audit d'un changement.
	EventNginxLimits = "NGINX_LIMITS"
	// Valeurs proposées tant que l'onglet n'a jamais servi (celles de w3panel-setup).
	nginxDefaultVisitor = 100
	nginxDefaultSite    = 512
)

// Fichiers lus pour l'affichage (remplacés dans les essais).
var (
	nginxMainConfPath   = rootop.NginxMainConf
	nginxLimitsConfPath = rootop.NginxLimitsConf
)

var (
	nginxWorkersReadRe = regexp.MustCompile(`(?m)^[ \t]*worker_connections[ \t]+([0-9]+);`)
	nginxVisitorReadRe = regexp.MustCompile(`(?m)^limit_conn wpanel_visitor ([0-9]+);`)
	nginxSiteReadRe    = regexp.MustCompile(`(?m)^limit_conn wpanel_site ([0-9]+);`)
)

// nginxLimitsView : valeurs en place ; set : fichier des limites présent (réglé au moins une
// fois par w3panel-setup ou par l'onglet).
type nginxLimitsView struct {
	Workers, Visitor, Site int
	Set                    bool
}

// readNginxLimits lit les valeurs en place (fichiers lisibles par tous).
func readNginxLimits() nginxLimitsView {
	v := nginxLimitsView{Visitor: nginxDefaultVisitor, Site: nginxDefaultSite}
	if b, err := os.ReadFile(nginxMainConfPath); err == nil {
		if m := nginxWorkersReadRe.FindSubmatch(b); m != nil {
			v.Workers, _ = strconv.Atoi(string(m[1]))
		}
	}
	if b, err := os.ReadFile(nginxLimitsConfPath); err == nil {
		v.Set, v.Visitor, v.Site = true, 0, 0
		if m := nginxVisitorReadRe.FindSubmatch(b); m != nil {
			v.Visitor, _ = strconv.Atoi(string(m[1]))
		}
		if m := nginxSiteReadRe.FindSubmatch(b); m != nil {
			v.Site, _ = strconv.Atoi(string(m[1]))
		}
	}
	return v
}

// registerNginxPages déclare l'onglet.
func (p *Panel) registerNginxPages(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/settings/nginx", p.adminNginx)
	mux.HandleFunc("POST /admin/settings/nginx", p.adminNginxSave)
	mux.HandleFunc("POST /admin/settings/nginx/page-cache", p.adminNginxPageCacheSave)
}

// adminNginx affiche l'onglet.
func (p *Panel) adminNginx(w http.ResponseWriter, r *http.Request) {
	v := readNginxLimits()
	size, err := p.pageCacheService().DefaultSize(r.Context())
	if err != nil {
		p.actionFailed(r, err)
	}
	p.render(w, r, "Admin/Settings/nginx.html.twig", map[string]any{
		"workers": v.Workers, "visitor": v.Visitor, "site": v.Site, "set": v.Set,
		"cpus": runtime.NumCPU(), "total": v.Workers * runtime.NumCPU(), "cacheSize": size,
		"bounds": map[string]any{"workersMin": rootop.NginxMinWorkers, "workersMax": rootop.NginxMaxWorkers,
			"visitorMin": rootop.NginxMinVisitor, "visitorMax": rootop.NginxMaxVisitor, "siteMin": rootop.NginxMinSite, "siteMax": rootop.NginxMaxSite,
			"cacheMin": pagecache.MinSizeMiB, "cacheMax": pagecache.MaxSizeMiB},
	})
}

// nginxFormValue : entier d'un champ, borné ; 0 accepté si zero.
func nginxFormValue(r *http.Request, name string, lo, hi int, zero bool) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue(name)))
	if err != nil || ((n < lo || n > hi) && !(zero && n == 0)) {
		return 0, false
	}
	return n, true
}

// adminNginxSave enregistre les trois valeurs.
func (p *Panel) adminNginxSave(w http.ResponseWriter, r *http.Request) {
	s := session.From(r.Context())
	if !s.ValidCSRF(nginxCSRF, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	tr := p.translator(r)
	workers, ok1 := nginxFormValue(r, "workers", rootop.NginxMinWorkers, rootop.NginxMaxWorkers, false)
	visitor, ok2 := nginxFormValue(r, "visitor", rootop.NginxMinVisitor, rootop.NginxMaxVisitor, true)
	site, ok3 := nginxFormValue(r, "site", rootop.NginxMinSite, rootop.NginxMaxSite, true)
	if !ok1 || !ok2 || !ok3 {
		s.AddFlash("danger", tr("Invalid values: connections 256 to 65536, per visitor 0 (unlimited) or 10 to 100000, per site 0 (unlimited) or 50 to 1000000."))
		http.Redirect(w, r, nginxPage, http.StatusFound)
		return
	}
	if err := p.applyNginxLimits(r.Context(), workers, visitor, site); err != nil {
		p.actionFailed(r, err)
		http.Redirect(w, r, nginxPage, http.StatusFound)
		return
	}
	p.audit(r, EventNginxLimits, map[string]any{"workers": workers, "visitor": visitor, "site": site})
	s.AddFlash("success", tr("The nginx connection settings have been saved and nginx has been reloaded."))
	http.Redirect(w, r, nginxPage, http.StatusFound)
}

// EventPageCacheDefaultSize : événement d'audit de la taille par défaut du cache de pages.
const EventPageCacheDefaultSize = "PAGE_CACHE_DEFAULT_SIZE"

// adminNginxPageCacheSave : taille par défaut des zones du cache de pages (todo_cache-nginx.md),
// zones réécrites (sites sans taille propre).
func (p *Panel) adminNginxPageCacheSave(w http.ResponseWriter, r *http.Request) {
	s := session.From(r.Context())
	if !s.ValidCSRF("settings-nginx-page-cache", r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	tr := p.translator(r)
	size, ok := nginxFormValue(r, "size", pagecache.MinSizeMiB, pagecache.MaxSizeMiB, false)
	if !ok {
		s.AddFlash("danger", tr("Invalid cache size: 16 to 102400 MiB."))
		http.Redirect(w, r, nginxPage, http.StatusFound)
		return
	}
	if err := p.pageCacheService().SetDefaultSize(r.Context(), size); err != nil {
		p.actionFailed(r, err)
		http.Redirect(w, r, nginxPage, http.StatusFound)
		return
	}
	p.audit(r, EventPageCacheDefaultSize, map[string]any{"sizeMiB": size})
	s.AddFlash("success", tr("The page cache settings have been saved."))
	http.Redirect(w, r, nginxPage, http.StatusFound)
}

// applyNginxLimits écrit les valeurs puis recharge nginx, sous le verrou de nginx.
func (p *Panel) applyNginxLimits(ctx context.Context, workers, visitor, site int) error {
	ctx, unlock, err := system.LockNginx(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if _, err := p.System.Run(ctx, system.NginxLimits(workers, visitor, site)); err != nil {
		return err
	}
	reload, err := system.ServiceReload("nginx")
	if err != nil {
		return err
	}
	_, err = p.System.Run(ctx, reload)
	return err
}
