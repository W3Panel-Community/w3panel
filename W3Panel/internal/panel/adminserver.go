package panel

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"w3panel/internal/session"
	"w3panel/internal/site"
	"w3panel/internal/siteredis"
	"w3panel/internal/web"
)

// Onglet « Redis » de la page Paramètres (G-089 ; dans la page Serveur jusqu'à G-094). L'onglet
// « PHP » de la page Serveur (G-089) est retiré (G-097). Zone /admin : administrateurs seulement.

// Événements d'audit des limites Redis.
const (
	EventRedisDefaultLimit = "ADMIN_REDIS_DEFAULT_LIMIT_UPDATE"
	EventSiteRedisLimit    = "ADMIN_SITE_REDIS_LIMIT_UPDATE"
)

const (
	serverRedisPage = "/admin/settings/redis"
	serverRedisCSRF = "instance-redis"
)

// adminServerRedis : maximum par défaut et liste des sites (Redis, limite) ; POST : maximum par
// défaut, appliqué aussitôt aux sites qui le suivent.
func (p *Panel) adminServerRedis(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	svc := p.siteRedis()
	if r.Method == http.MethodPost {
		s := session.From(ctx)
		if !s.ValidCSRF(serverRedisCSRF, r.PostFormValue("_token")) {
			http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
			return
		}
		tr := p.translator(r)
		mb, cerr := strconv.Atoi(strings.TrimSpace(r.PostFormValue("default_max_memory")))
		if cerr != nil {
			mb = -1
		}
		n, err := svc.SetDefaultLimit(ctx, mb)
		switch {
		case errors.Is(err, siteredis.ErrMaxMemory):
			s.AddFlash("danger", err.Error())
		case err != nil:
			// Défaut enregistré ; une ou plusieurs instances n'ont pas pu être relancées.
			web.LoggerFrom(ctx).Error("limite Redis par défaut", "erreur", err)
			p.actionFailed(r, err)
		default:
			p.audit(r, EventRedisDefaultLimit, map[string]any{"maxMemoryMb": mb, "restartedSites": n})
			s.AddFlash("success", tr("The default Redis memory limit has been saved."))
		}
		http.Redirect(w, r, serverRedisPage, http.StatusFound)
		return
	}
	def, err := svc.DefaultLimit(ctx)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	rows, err := svc.Sites(ctx)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	sites := make([]any, 0, len(rows))
	for _, row := range rows {
		running := row.Enabled && svc.Running(ctx, siteredis.Unit(row.User))
		sites = append(sites, map[string]any{"domain": row.Domain, "enabled": row.Enabled, "running": running, "applied": row.Applied,
			"limit": row.Limit, "custom": row.Custom})
	}
	p.render(w, r, "Admin/Settings/redis.html.twig", map[string]any{"defaultLimit": def, "minMB": siteredis.MinMB, "maxMB": siteredis.MaxMB,
		"sites": sites, "sharedRunning": svc.Running(ctx, siteredis.SharedUnit)})
}

// adminServerRedisSite : limite propre d'un site (vide : retour au maximum par défaut),
// appliquée aussitôt si Redis y est activé.
func (p *Panel) adminServerRedisSite(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	s := session.From(ctx)
	if !s.ValidCSRF(serverRedisCSRF, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	st, err := site.Repo{DB: p.DB}.ByDomain(ctx, r.PathValue("domainName"))
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	if st == nil {
		http.Redirect(w, r, serverRedisPage, http.StatusFound)
		return
	}
	mb := 0
	if raw := strings.TrimSpace(r.PostFormValue("max_memory")); raw != "" {
		if mb, err = strconv.Atoi(raw); err != nil {
			mb = -1
		}
	}
	switch err := p.siteRedis().SetSiteLimit(ctx, st, mb); {
	case errors.Is(err, siteredis.ErrMaxMemory):
		s.AddFlash("danger", err.Error())
	case err != nil:
		p.actionFailed(r, err)
	default:
		p.audit(r, EventSiteRedisLimit, map[string]any{"site": st.DomainName, "maxMemoryMb": mb})
		s.AddFlash("success", p.translator(r)("The Redis memory limit of the site has been saved."))
	}
	http.Redirect(w, r, serverRedisPage, http.StatusFound)
}

// adminRedisMoved : ancienne adresse de l'onglet Redis (page Serveur, G-089), redirigée vers
// Paramètres > Redis (G-094).
func (p *Panel) adminRedisMoved(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, serverRedisPage, http.StatusMovedPermanently)
}

// adminServerPHPMoved : ancienne adresse de l'onglet PHP de la page Serveur (G-089, retiré par
// G-097), redirigée vers Paramètres > PHP.
func (p *Panel) adminServerPHPMoved(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/admin/php-versions", http.StatusMovedPermanently)
}
