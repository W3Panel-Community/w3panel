package panel

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"w3panel/internal/form"
	"w3panel/internal/pagecache"
	"w3panel/internal/session"
	"w3panel/internal/site"
)

// Onglet Cache d'un site WordPress ou Generic (todo_cache-nginx.md, lot C4b ; remplace l'onglet
// Varnish Cache) : activation, durée, exclusions, taille propre au site (administrateur seul),
// purge de pages et du site entier. Réglages en base, appliqués par internal/pagecache (zones,
// vhost, contrôleur du site).

const (
	// EventPageCacheSettings, EventPageCachePurge : événements d'audit.
	EventPageCacheSettings = "SITE_PAGE_CACHE_SETTINGS_UPDATE"
	EventPageCachePurge    = "SITE_PAGE_CACHE_PURGE"
	pageCachePurgeCSRF     = "page-cache-purge"
)

// registerPageCachePages : onglet Cache ; l'ancienne adresse de l'onglet Varnish y mène.
func (p *Panel) registerPageCachePages(mux *http.ServeMux) {
	mux.HandleFunc("GET /site/{domainName}/cache", p.pageCache)
	mux.HandleFunc("POST /site/{domainName}/cache", p.pageCache)
	mux.HandleFunc("POST /site/{domainName}/cache/purge", p.pageCachePurgeAll)
	// Ancienne adresse : contrôle d'accès au site d'abord, comme toute route d'un site.
	mux.HandleFunc("GET /site/{domainName}/varnish-cache", func(w http.ResponseWriter, r *http.Request) {
		if s, ok := p.loadSite(w, r); ok {
			http.Redirect(w, r, pageCacheURL(s), http.StatusMovedPermanently)
		}
	})
}

func (p *Panel) pageCacheService() *pagecache.Service {
	return &pagecache.Service{Ops: p.siteOperations(), ResourcesDir: p.ResourcesDir}
}

func pageCacheURL(s *site.Site) string { return "/site/" + s.DomainName + "/cache" }

// pageCache : réglages et purge de pages, sur la même adresse (réglages prioritaires).
func (p *Panel) pageCache(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	svc := p.pageCacheService()
	cur, err := svc.Get(r.Context(), s.ID)
	if err != nil {
		p.actionFailed(r, err)
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	if cur == nil || s.Type != site.TypePHP {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	u := CurrentUser(r.Context())
	admin := u != nil && u.IsAdmin()
	defSize, err := svc.DefaultSize(r.Context())
	if err != nil {
		p.actionFailed(r, err)
	}
	action := pageCacheURL(s)
	sf := form.New("site_page_cache_settings", action)
	sf.Add(checkbox("isEnabled", "Page Cache", cur.Enabled))
	lifetime := largeTextField("cacheLifetime", "Cache Lifetime", true)
	lifetime.Value = strconv.Itoa(cur.Lifetime)
	sf.Add(lifetime)
	sf.Add(optionalText("excludedParams", "Excluded Params", "__SID,noCache", strings.Join(cur.ExcludedParams, ",")))
	sf.Add(&form.Field{Name: "excludes", Kind: form.Textarea, Label: "Excludes", Value: strings.Join(cur.Excludes, "\n"),
		Attr: append(largeInputAttributes(), form.Attr{Key: "rows", Value: "5"}, form.Attr{Key: "placeholder", Value: "^/admin/\n/checkout/\nt.php"})})
	if admin {
		size := ""
		if cur.SizeMiB > 0 {
			size = strconv.Itoa(cur.SizeMiB)
		}
		sf.Add(optionalText("sizeMiB", "Cache Size (MiB)", strconv.Itoa(defSize), size))
	}
	sf.Add(saveButton())
	pf := form.New("site_page_cache_purge", action)
	pf.Add(largeTextField("value", "", true, form.Attr{Key: "placeholder", Value: "https://" + s.DomainName + "/example-site"}))
	pf.Add(&form.Field{Name: "submit", Kind: form.Submit, Label: "Purge Cache", Attr: []form.Attr{{Key: "class", Value: "btn btn-blue btn-lg"}}})

	formErrors := []string{}
	if r.Method == http.MethodPost {
		valid := session.From(r.Context()).ValidCSRF
		switch {
		case sf.Submitted(r):
			if sf.Bind(r, valid) && sf.Valid() {
				in := pagecache.Input{Enabled: sf.Field("isEnabled").Checked, CacheLifetime: submittedValue(sf, "cacheLifetime"),
					ExcludedParams: submittedValue(sf, "excludedParams"), Excludes: submittedValue(sf, "excludes"), Admin: admin}
				if admin {
					in.SizeMiB = submittedValue(sf, "sizeMiB")
				}
				st, v, err := svc.Save(r.Context(), s, in)
				switch {
				case err != nil:
					p.actionFailed(r, err)
				case len(v) > 0:
					for field, msgs := range v {
						if f := sf.Field(field); f != nil {
							f.Errors = append(f.Errors, msgs...)
						}
					}
				default:
					p.audit(r, EventPageCacheSettings, map[string]any{"site": s.DomainName, "enabled": st.Enabled, "cacheLifetime": st.Lifetime,
						"excludes": st.Excludes, "excludedParams": st.ExcludedParams, "sizeMiB": st.SizeMiB})
					session.From(r.Context()).AddFlash("success", p.translator(r)("Page Cache Settings have been saved."))
					http.Redirect(w, r, action, http.StatusFound)
					return
				}
			}
			formErrors = sf.ErrorMessages(p.translator(r))
		case pf.Submitted(r):
			if pf.Bind(r, valid) && pf.Valid() {
				vals, msg, err := svc.PurgeURLs(r.Context(), s, submittedValue(pf, "value"))
				switch {
				case err != nil:
					p.actionFailed(r, err)
				case msg != "":
					pf.Field("value").Errors = append(pf.Field("value").Errors, msg)
				default:
					p.audit(r, EventPageCachePurge, map[string]any{"site": s.DomainName, "values": strings.Join(vals, ",")})
					session.From(r.Context()).AddFlash("success", p.translator(r)("Page Cache has been purged."))
					http.Redirect(w, r, action, http.StatusFound)
					return
				}
			}
			formErrors = pf.ErrorMessages(p.translator(r))
		}
	}
	p.render(w, r, "Frontend/Site/cache.html.twig", map[string]any{"site": siteMap(s, nil), "settingsForm": sf, "purgeCacheForm": pf,
		"formErrors": formErrors, "cacheEnabled": cur.Enabled, "admin": admin})
}

// pageCachePurgeAll : site entier (jeton « page-cache-purge »).
func (p *Panel) pageCachePurgeAll(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok || !p.tokenOK(w, r, pageCachePurgeCSRF) {
		return
	}
	switch err := p.pageCacheService().PurgeAll(r.Context(), s); {
	case errors.Is(err, pagecache.ErrNoCache):
		http.Redirect(w, r, "/", http.StatusFound)
		return
	case err != nil:
		p.actionFailed(r, err)
	default:
		p.audit(r, EventPageCachePurge, map[string]any{"site": s.DomainName, "purge": "full"})
		session.From(r.Context()).AddFlash("success", p.translator(r)("Page Cache has been purged."))
	}
	http.Redirect(w, r, pageCacheURL(s), http.StatusFound)
}
