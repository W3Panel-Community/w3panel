package panel

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"w3panel/internal/proxyconf"
	"w3panel/internal/session"
	"w3panel/internal/site"
	"w3panel/internal/siteproxy"
	"w3panel/internal/web"
)

// Onglet Cache d'un reverse proxy (G-483 ; siteproxypages.go) :
// interrupteur, règles, préfixes exclus, purge, répartition des états ; cookies de session,
// réponse périmée et taille sous « Advanced ». Chaque formulaire modifie une copie du document et
// la rend à siteproxy.Service.Save, comme ceux des deux autres onglets. La purge ne change pas le
// document (siteproxy.Service.Purge).

// Événements d'audit du cache.
const (
	EventSiteProxyCache              = "SITE_REVERSE_PROXY_CACHE"
	EventSiteProxyCacheRule          = "SITE_REVERSE_PROXY_CACHE_RULE"
	EventSiteProxyCacheRuleDelete    = "SITE_REVERSE_PROXY_CACHE_RULE_DELETE"
	EventSiteProxyCacheExclude       = "SITE_REVERSE_PROXY_CACHE_EXCLUDE"
	EventSiteProxyCacheExcludeDelete = "SITE_REVERSE_PROXY_CACHE_EXCLUDE_DELETE"
	EventSiteProxyCachePurge         = siteproxy.EventCachePurge
)

// Messages des formulaires du cache (anglais, clés du catalogue de traductions).
const (
	msgProxyCacheEnabled        = "The cache was enabled."
	msgProxyCacheDisabled       = "The cache was disabled and emptied."
	msgProxyCacheRuleSaved      = "The cache rule was saved."
	msgProxyCacheRuleDeleted    = "The cache rule was removed."
	msgProxyCacheRuleGone       = "This cache rule no longer exists."
	msgProxyCacheRulesFull      = "A cache has at most 10 rules."
	msgProxyCacheExcludeSaved   = "The path was excluded from the cache."
	msgProxyCacheExcludeDeleted = "The path is no longer excluded from the cache."
	msgProxyCacheExcludeGone    = "This path is not excluded."
	msgProxyCacheExcludeFull    = "A cache has at most 10 excluded paths."
	msgProxyCacheSettingsSaved  = "The cache settings were saved."
	msgProxyCacheSizeNotNumber  = "The cache size is a number of MiB between 16 and 102400, or empty for the default size."
	msgProxyCachePurged         = "The cache of the site was emptied."
	msgProxyCacheAddressPurged  = "The address was removed from the cache."
	msgProxyCachePurgeFailed    = "The cache could not be emptied."
)

// registerSiteProxyCache : formulaires de l'onglet Cache.
func (p *Panel) registerSiteProxyCache(mux *http.ServeMux, prefix string) {
	mux.HandleFunc("GET "+prefix+"/cache", func(w http.ResponseWriter, r *http.Request) {
		p.proxyTab(w, r, "cache", func(d *proxyPage) {
			// « ?rule=<chemin> » ouvre une règle de cache ; « ?add=rule » prépare un ajout.
			if !d.canEdit {
				return
			}
			q := r.URL.Query()
			k := d.config.CacheSettings()
			if path := q.Get("rule"); path != "" {
				if i := proxyCacheRuleByPath(k, path); i >= 0 {
					d.cacheRule = proxyCacheRuleFormOf(&k.Rules[i])
				}
			} else if q.Get("add") != "" && len(k.Rules) < proxyconf.MaxCacheRules {
				d.cacheRule = proxyNewCacheRuleForm()
			}
		})
	})
	mux.HandleFunc("POST "+prefix+"/cache", p.proxyToggleCache)
	mux.HandleFunc("POST "+prefix+"/cache/rule", p.proxySaveCacheRule)
	mux.HandleFunc("POST "+prefix+"/cache/rule/delete", p.proxyDeleteCacheRule)
	mux.HandleFunc("POST "+prefix+"/cache/exclude", p.proxySaveCacheExclude)
	mux.HandleFunc("POST "+prefix+"/cache/exclude/delete", p.proxyDeleteCacheExclude)
	mux.HandleFunc("POST "+prefix+"/cache/settings", p.proxySaveCacheSettings)
	mux.HandleFunc("POST "+prefix+"/cache/purge", p.proxyPurgeCache)
}

// proxyObserveCache lit, pour l'onglet Cache, la répartition des états dans le journal d'accès du site
// (cache activé seulement) et la taille par défaut d'une zone. Un journal illisible ne coûte pas
// la page.
func (p *Panel) proxyObserveCache(r *http.Request, d *proxyPage) {
	d.cacheDefault, _ = p.siteProxyService().CacheDefaultMiB(r.Context())
	if k := d.config.Cache; k == nil || !k.Enabled {
		return
	}
	content, err := p.siteProxyService().AccessLog(r.Context(), d.siteID, proxyconf.StatusLines)
	d.logUnread = err != nil
	d.cacheStats = proxyconf.CacheStatsOf(proxyconf.ParseAccessLog(content))
}

// --- Interrupteur -------------------------------------------------------------------------

// proxyToggleCache active ou coupe le cache. Un cache qui n'a pas encore de règle s'active avec la
// première (champ « path ») et, au besoin, des chemins exclus : activé seul, il ne garderait rien
// (G-494).
func (p *Panel) proxyToggleCache(w http.ResponseWriter, r *http.Request) {
	s, d, ok := p.proxyPosted(w, r, "cache")
	if !ok {
		return
	}
	next := d.config.Clone()
	k := next.CacheSettings()
	k.Enabled = r.PostFormValue("enabled") == "1"
	next.Cache = k
	done := msgProxyCacheDisabled
	audit := map[string]any{"enabled": k.Enabled}
	if k.Enabled {
		done = msgProxyCacheEnabled
		if r.PostForm.Has("path") {
			f := proxyReadCacheRuleForm(r)
			d.cacheRule, d.cacheExclude = f, r.PostFormValue("exclude")
			rule, err := proxyStartCache(k, f, d.cacheExclude)
			if err != nil {
				p.proxyRefused(w, r, s, d, "cache", err)
				return
			}
			audit["path"], audit["duration"], audit["force"], audit["exclude"] = rule.Path, rule.Duration, rule.Force, len(k.Exclude)
		}
	}
	p.proxyApply(w, r, s, d, "cache", next, done, EventSiteProxyCache, audit)
}

// --- Règles de cache ----------------------------------------------------------------------

// proxyCacheRuleForm : formulaire d'une règle de cache. Key : chemin de la règle modifiée ; vide :
// règle ajoutée.
type proxyCacheRuleForm struct {
	Key, Path, Duration string
	Force               bool
}

func proxyCacheRuleByPath(k *proxyconf.Cache, path string) int {
	for i, r := range k.Rules {
		if r.Path == path {
			return i
		}
	}
	return -1
}

func proxyCacheRuleFormOf(r *proxyconf.CacheRule) *proxyCacheRuleForm {
	return &proxyCacheRuleForm{Key: r.Path, Path: r.Path, Duration: strconv.Itoa(r.Duration), Force: r.Force}
}

// proxyNewCacheRuleForm : formulaire d'une règle de cache à ajouter.
func proxyNewCacheRuleForm() *proxyCacheRuleForm {
	return &proxyCacheRuleForm{Duration: strconv.Itoa(proxyconf.DefaultCacheDuration)}
}

func proxyReadCacheRuleForm(r *http.Request) *proxyCacheRuleForm {
	return &proxyCacheRuleForm{Key: r.PostFormValue("key"), Path: strings.TrimSpace(r.PostFormValue("path")), Duration: r.PostFormValue("duration"), Force: r.PostFormValue("force") == "1"}
}

// rule : règle du formulaire. Une durée qui n'est pas un nombre vaut 0 : hors de la liste, refusée
// par Config.Validate.
func (f *proxyCacheRuleForm) rule() proxyconf.CacheRule {
	duration, _ := strconv.Atoi(f.Duration)
	return proxyconf.CacheRule{Path: proxyTrimSlashes(f.Path), Duration: duration, Force: f.Force}
}

// proxyCacheRuleExcluded : refus d'une règle dont le chemin est sous un chemin exclu : elle ne
// garderait rien.
func proxyCacheRuleExcluded(k *proxyconf.Cache, rule proxyconf.CacheRule) error {
	for _, ex := range k.Exclude {
		if proxyconf.ValidPath(ex) && proxyconf.ValidPath(rule.Path) && proxyconf.Covers(ex, rule.Path) {
			return proxyInvalidForm(proxyconf.MsgCacheRuleExcluded)
		}
	}
	return nil
}

// proxyStartCache active un cache avec sa première règle et ses chemins exclus (un par ligne).
func proxyStartCache(k *proxyconf.Cache, f *proxyCacheRuleForm, exclude string) (proxyconf.CacheRule, error) {
	k.Enabled = true
	for _, path := range proxyWords(exclude) {
		k.Exclude = append(k.Exclude, proxyTrimSlashes(path))
	}
	rule := f.rule()
	return rule, proxyAddCacheRule(k, rule)
}

// proxyAddCacheRule ajoute une règle aux réglages.
func proxyAddCacheRule(k *proxyconf.Cache, rule proxyconf.CacheRule) error {
	if err := proxyCacheRuleExcluded(k, rule); err != nil {
		return err
	}
	if len(k.Rules) >= proxyconf.MaxCacheRules {
		return proxyInvalidForm(msgProxyCacheRulesFull)
	}
	k.Rules = append(k.Rules, rule)
	return nil
}

func (p *Panel) proxySaveCacheRule(w http.ResponseWriter, r *http.Request) {
	s, d, ok := p.proxyPosted(w, r, "cache")
	if !ok {
		return
	}
	f := proxyReadCacheRuleForm(r)
	d.cacheRule = f
	next := d.config.Clone()
	k := next.CacheSettings()
	next.Cache = k
	rule := f.rule()
	if f.Key == "" {
		if err := proxyAddCacheRule(k, rule); err != nil {
			p.proxyRefused(w, r, s, d, "cache", err)
			return
		}
	} else {
		if err := proxyCacheRuleExcluded(k, rule); err != nil {
			p.proxyRefused(w, r, s, d, "cache", err)
			return
		}
		i := proxyCacheRuleByPath(k, f.Key)
		if i < 0 {
			d.cacheRule = nil
			p.proxyRefused(w, r, s, d, "cache", proxyInvalidForm(msgProxyCacheRuleGone))
			return
		}
		k.Rules[i] = rule
	}
	p.proxyApply(w, r, s, d, "cache", next, msgProxyCacheRuleSaved, EventSiteProxyCacheRule, map[string]any{"path": rule.Path, "duration": rule.Duration, "force": rule.Force, "new": f.Key == ""})
}

func (p *Panel) proxyDeleteCacheRule(w http.ResponseWriter, r *http.Request) {
	s, d, ok := p.proxyPosted(w, r, "cache")
	if !ok {
		return
	}
	next := d.config.Clone()
	k := next.CacheSettings()
	next.Cache = k
	i := proxyCacheRuleByPath(k, r.PostFormValue("key"))
	if i < 0 {
		p.proxyRefused(w, r, s, d, "cache", proxyInvalidForm(msgProxyCacheRuleGone))
		return
	}
	gone := k.Rules[i]
	k.Rules = append(k.Rules[:i], k.Rules[i+1:]...)
	p.proxyApply(w, r, s, d, "cache", next, msgProxyCacheRuleDeleted, EventSiteProxyCacheRuleDelete, map[string]any{"path": gone.Path})
}

// --- Préfixes exclus ----------------------------------------------------------------------

func (p *Panel) proxySaveCacheExclude(w http.ResponseWriter, r *http.Request) {
	s, d, ok := p.proxyPosted(w, r, "cache")
	if !ok {
		return
	}
	d.cacheExclude = strings.TrimSpace(r.PostFormValue("path"))
	next := d.config.Clone()
	k := next.CacheSettings()
	next.Cache = k
	path := proxyTrimSlashes(d.cacheExclude)
	if len(k.Exclude) >= proxyconf.MaxCacheExclude {
		p.proxyRefused(w, r, s, d, "cache", proxyInvalidForm(msgProxyCacheExcludeFull))
		return
	}
	k.Exclude = append(k.Exclude, path)
	p.proxyApply(w, r, s, d, "cache", next, msgProxyCacheExcludeSaved, EventSiteProxyCacheExclude, map[string]any{"path": path})
}

func (p *Panel) proxyDeleteCacheExclude(w http.ResponseWriter, r *http.Request) {
	s, d, ok := p.proxyPosted(w, r, "cache")
	if !ok {
		return
	}
	next := d.config.Clone()
	k := next.CacheSettings()
	next.Cache = k
	path := r.PostFormValue("path")
	at := -1
	for i, ex := range k.Exclude {
		if ex == path {
			at = i
		}
	}
	if at < 0 {
		p.proxyRefused(w, r, s, d, "cache", proxyInvalidForm(msgProxyCacheExcludeGone))
		return
	}
	k.Exclude = append(k.Exclude[:at], k.Exclude[at+1:]...)
	p.proxyApply(w, r, s, d, "cache", next, msgProxyCacheExcludeDeleted, EventSiteProxyCacheExcludeDelete, map[string]any{"path": path})
}

// --- Réglages avancés ---------------------------------------------------------------------

// proxyCacheSettingsForm : cookies de session (un par ligne), réponse périmée, taille de la zone.
type proxyCacheSettingsForm struct {
	Cookies, Size string
	Stale         bool
}

// proxyWords : valeurs saisies, une par ligne (virgules et espaces acceptés), sans doublon exact :
// noms de cookies, chemins exclus.
func proxyWords(raw string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, n := range strings.FieldsFunc(raw, func(r rune) bool { return r == '\n' || r == '\r' || r == ',' || r == ' ' || r == '\t' }) {
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out
}

func (p *Panel) proxySaveCacheSettings(w http.ResponseWriter, r *http.Request) {
	s, d, ok := p.proxyPosted(w, r, "cache")
	if !ok {
		return
	}
	f := &proxyCacheSettingsForm{Cookies: r.PostFormValue("cookies"), Size: strings.TrimSpace(r.PostFormValue("size")), Stale: r.PostFormValue("stale") == "1"}
	d.cacheSettings = f
	next := d.config.Clone()
	k := next.CacheSettings()
	next.Cache = k
	k.Cookies, k.Stale, k.SizeMiB = proxyWords(f.Cookies), f.Stale, 0
	if f.Size != "" {
		n, err := strconv.Atoi(f.Size)
		if err != nil || n < proxyconf.MinCacheMiB || n > proxyconf.MaxCacheMiB {
			p.proxyRefused(w, r, s, d, "cache", proxyInvalidForm(msgProxyCacheSizeNotNumber))
			return
		}
		k.SizeMiB = n
	}
	p.proxyApply(w, r, s, d, "cache", next, msgProxyCacheSettingsSaved, EventSiteProxyCache, map[string]any{"cookies": len(k.Cookies), "stale": k.Stale, "sizeMiB": k.SizeMiB})
}

// --- Purge --------------------------------------------------------------------------------

func (p *Panel) proxyPurgeCache(w http.ResponseWriter, r *http.Request) {
	s, d, ok := p.proxyPosted(w, r, "cache")
	if !ok {
		return
	}
	raw := strings.TrimSpace(r.PostFormValue("address"))
	d.cachePurge = raw
	// Sans l'annulation de la requête : une purge commencée va au bout.
	hosts, path, err := p.siteProxyService().Purge(context.WithoutCancel(r.Context()), s.ID, raw)
	if err != nil {
		var pe *proxyconf.Error
		if !errors.As(err, &pe) { // panne (commande de root) : au journal, sans détail dans la page
			web.LoggerFrom(r.Context()).Error("purge du cache d'un reverse proxy", "site", s.DomainName, "erreur", err)
			err = &proxyconf.Error{Message: msgProxyCachePurgeFailed}
		}
		p.proxyRefused(w, r, s, d, "cache", err)
		return
	}
	done := msgProxyCachePurged
	if len(hosts) > 0 {
		done = msgProxyCacheAddressPurged
	}
	p.audit(r, EventSiteProxyCachePurge, siteproxy.PurgeAudit(s.DomainName, hosts, path))
	session.From(r.Context()).AddFlash("success", p.translator(r)(done))
	http.Redirect(w, r, proxyTabURL(s.DomainName, "cache"), http.StatusFound)
}

// --- Vue ----------------------------------------------------------------------------------

// Libellés du cache (anglais, traduits par le catalogue).
var (
	proxyCacheDurationLabels = map[int]string{60: "1 minute", 300: "5 minutes", 3600: "1 hour", 86400: "1 day", 604800: "7 days"}
	proxyCacheStateBadges    = map[string]string{"HIT": "badge-green", "MISS": "badge-gray", "BYPASS": "badge-amber", "EXPIRED": "badge-gray", "STALE": "badge-amber", "OTHER": "badge-gray"}
	proxyCacheStateHints     = map[string]string{
		"HIT":     "Served from the cache, without reaching a backend.",
		"MISS":    "Not in the cache yet: asked to a backend, then kept if the response allows it.",
		"BYPASS":  "The cache was not used: session cookie, Authorization header or WebSocket request.",
		"EXPIRED": "The kept response was too old: asked again to a backend.",
		"STALE":   "An expired response was served because the backend was failing.",
		"OTHER":   "Other states written by nginx.",
	}
)

// proxyCacheView ajoute aux données des gabarits celles de l'onglet Cache.
func proxyCacheView(tr func(string) string, s *site.Site, d *proxyPage, data map[string]any) {
	k := d.config.CacheSettings()
	base := proxyTabURL(s.DomainName, "cache")
	// Règle sans effet : tout ce qu'elle désigne est servi par une règle de routage qui ne se
	// garde pas (flux SSE, appels gRPC). Dit aussi cache coupé, pour que l'activation ne surprenne
	// pas : la question est posée au document activé.
	probe := d.config.Clone()
	pk := probe.CacheSettings()
	pk.Enabled = true
	probe.Cache = pk
	probe.Sort()
	rules := []any{}
	inactive := false
	for _, cr := range k.Rules {
		at := proxyCacheRuleByPath(pk, cr.Path)
		idle := at < 0 || !probe.CacheRuleKeeps(at)
		inactive = inactive || idle
		rules = append(rules, map[string]any{"path": cr.Path, "duration": tr(proxyCacheDurationLabels[cr.Duration]), "force": cr.Force, "inactive": idle,
			"editUrl": base + "?rule=" + url.QueryEscape(cr.Path) + "#cache-rule-form"})
	}
	exclude := []any{}
	for _, ex := range k.Exclude {
		exclude = append(exclude, ex)
	}
	// Règles de routage que le cache ne traite jamais : flux.
	var streams []string
	for i := range d.config.Rules {
		if ru := &d.config.Rules[i]; !proxyconf.Cacheable(ru.Preset) {
			streams = append(streams, proxyconf.RuleName(ru)+" ("+tr(proxyPresetLabels[ru.Preset])+")")
		}
	}
	size := ""
	if k.SizeMiB != 0 {
		size = strconv.Itoa(k.SizeMiB)
	}
	settings := d.cacheSettings
	if settings == nil {
		settings = &proxyCacheSettingsForm{Cookies: strings.Join(k.Cookies, "\n"), Size: size, Stale: k.Stale}
	}
	defaultSize := ""
	if d.cacheDefault > 0 {
		defaultSize = strconv.Itoa(d.cacheDefault)
	}
	shares := []any{}
	for _, sh := range d.cacheStats.Shares {
		shares = append(shares, map[string]any{"state": sh.State, "count": strconv.Itoa(sh.Count), "percent": strconv.Itoa(sh.Percent),
			"badge": proxyCacheStateBadges[sh.State], "hint": tr(proxyCacheStateHints[sh.State])})
	}
	data["cacheUrl"], data["addCacheRuleUrl"] = base, base+"?add=rule#cache-rule-form"
	// setup : cache coupé qui n'a pas encore de règle. L'onglet ne montre que le formulaire qui l'active
	// avec sa première règle ; purge, état et exclusions viennent avec elle.
	data["cache"] = map[string]any{"enabled": k.Enabled, "setup": !k.Enabled && len(k.Rules) == 0, "rules": rules, "hasRules": len(k.Rules) > 0, "rulesFull": len(k.Rules) >= proxyconf.MaxCacheRules, "hasInactive": inactive,
		"exclude": exclude, "hasExclude": len(k.Exclude) > 0, "excludeFull": len(k.Exclude) >= proxyconf.MaxCacheExclude, "excludePath": d.cacheExclude,
		"cookies": settings.Cookies, "stale": settings.Stale, "size": settings.Size, "defaultSize": defaultSize,
		"minSize": strconv.Itoa(proxyconf.MinCacheMiB), "maxSize": strconv.Itoa(proxyconf.MaxCacheMiB), "maxRules": strconv.Itoa(proxyconf.MaxCacheRules),
		"maxExclude": strconv.Itoa(proxyconf.MaxCacheExclude), "maxCookies": strconv.Itoa(proxyconf.MaxCacheCookies),
		"streams": strings.Join(streams, ", "), "hasStreams": len(streams) > 0, "purgeAddress": d.cachePurge, "domain": s.DomainName,
		"advanced": d.cacheSettings != nil || k.SizeMiB != 0 || !k.Stale,
		"read":     strconv.Itoa(d.cacheStats.Read), "handled": strconv.Itoa(d.cacheStats.Handled), "hasStats": d.cacheStats.Handled > 0, "shares": shares}

	rf := d.cacheRule
	if rf == nil {
		rf = proxyNewCacheRuleForm()
	}
	durations := []any{}
	for _, d := range proxyconf.CacheDurationOrder {
		durations = append(durations, map[string]any{"value": strconv.Itoa(d), "label": tr(proxyCacheDurationLabels[d]), "selected": strconv.Itoa(d) == rf.Duration})
	}
	data["cacheRuleForm"] = map[string]any{"open": d.cacheRule != nil, "key": rf.Key, "editing": rf.Key != "", "path": rf.Path, "durations": durations, "force": rf.Force, "advanced": rf.Force}
}
