package panel

import (
	"context"
	"net/http"

	"w3panel/internal/form"
	"w3panel/internal/site"
	"w3panel/internal/siteredis"
)

// Redis propre au site (G-083, audit AM-12) : section « Redis » de la page des réglages d'un
// site, pour tous les types de site.

// EventSiteRedisUpdate : événement d'audit d'un changement des réglages Redis d'un site.
const EventSiteRedisUpdate = "SITE_REDIS_SETTINGS_UPDATE"

func (p *Panel) siteRedis() *siteredis.Service {
	return &siteredis.Service{DB: p.DB, Run: p.System, Now: p.Now}
}

// redisForm construit le formulaire Redis d'un site et les informations affichées à côté
// (état de l'instance, socket, Redis commun en marche).
func (p *Panel) redisForm(ctx context.Context, action string, s *site.Site) (*form.Form, map[string]any, error) {
	svc := p.siteRedis()
	st, err := svc.Get(ctx, s.ID)
	if err != nil {
		return nil, nil, err
	}
	limit, _, err := svc.Limit(ctx, s.ID)
	if err != nil {
		return nil, nil, err
	}
	// Limite fixée par l'administrateur seul (Serveur > Redis, G-089) : affichée, pas saisie.
	f := form.New("site_redis_settings", action)
	f.Add(checkbox("isEnabled", "Redis", st.Enabled))
	f.Add(saveButton())
	info := map[string]any{
		"limit":         limit,
		"enabled":       st.Enabled,
		"running":       st.Enabled && svc.Running(ctx, siteredis.Unit(s.User)),
		"socket":        siteredis.Socket(s.User),
		"sharedRunning": svc.Running(ctx, siteredis.SharedUnit),
		"isPHP":         s.Type == site.TypePHP,
		"isAdmin":       CurrentUser(ctx) != nil && CurrentUser(ctx).IsAdmin(),
	}
	return f, info, nil
}

// saveRedis active ou désactive le Redis du site, avec la limite fixée par l'administrateur ;
// renvoie vrai si la réponse est déjà écrite.
func (p *Panel) saveRedis(w http.ResponseWriter, r *http.Request, s *site.Site, f *form.Form) bool {
	ctx := r.Context()
	svc := p.siteRedis()
	enabled := f.Field("isEnabled").Checked
	var err error
	if enabled {
		err = svc.Enable(ctx, s)
	} else {
		cur, gerr := svc.Get(ctx, s.ID)
		switch {
		case gerr != nil:
			err = gerr
		case cur.Enabled:
			err = svc.Disable(ctx, s)
		}
	}
	if err != nil {
		p.actionFailed(r, err)
		return false
	}
	limit, _, _ := svc.Limit(ctx, s.ID)
	data := map[string]any{"redisEnabled": enabled}
	if enabled {
		data["maxMemoryMb"] = limit
	}
	return p.saved(w, r, s, EventSiteRedisUpdate, data, "Redis Settings have been saved.")
}
