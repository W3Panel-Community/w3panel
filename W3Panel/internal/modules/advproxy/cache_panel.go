package advproxy

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"w3panel/internal/module"
)

// Onglet Cache d'un proxy avancé (todo_advanced-proxy.md, §5.3 et §7, lot P3, G-483) :
// interrupteur, règles, préfixes exclus, purge, répartition des états ; cookies de session,
// réponse périmée et taille sous « Advanced ». Chaque formulaire modifie une copie du document et
// la rend à Module.Save, comme ceux des deux autres onglets. La purge ne change pas le document :
// elle passe par le cœur (module.ProxyHost.PurgeCache).

// Événements d'audit du cache.
const (
	EventCache              = "ADVPROXY_CACHE"
	EventCacheRule          = "ADVPROXY_CACHE_RULE"
	EventCacheRuleDelete    = "ADVPROXY_CACHE_RULE_DELETE"
	EventCacheExclude       = "ADVPROXY_CACHE_EXCLUDE"
	EventCacheExcludeDelete = "ADVPROXY_CACHE_EXCLUDE_DELETE"
	EventCachePurge         = "ADVPROXY_CACHE_PURGE"
)

// Messages des formulaires du cache (anglais, clés du catalogue de traductions).
const (
	MsgCacheEnabled        = "The cache was enabled."
	MsgCacheDisabled       = "The cache was disabled and emptied."
	MsgCacheRuleSaved      = "The cache rule was saved."
	MsgCacheRuleDeleted    = "The cache rule was removed."
	MsgCacheRuleGone       = "This cache rule no longer exists."
	MsgCacheRulesFull      = "A cache has at most 10 rules."
	MsgCacheExcludeSaved   = "The path was excluded from the cache."
	MsgCacheExcludeDeleted = "The path is no longer excluded from the cache."
	MsgCacheExcludeGone    = "This path is not excluded."
	MsgCacheExcludeFull    = "A cache has at most 10 excluded paths."
	MsgCacheSettingsSaved  = "The cache settings were saved."
	MsgCacheSizeNotNumber  = "The cache size is a number of MiB between 16 and 102400, or empty for the default size."
	MsgCacheOff            = "The cache is disabled: there is nothing to remove."
	MsgCachePurged         = "The cache of the site was emptied."
	MsgCacheAddressPurged  = "The address was removed from the cache."
	MsgCachePurgeAddress   = "Give a path starting with /, or a full address of the site (https://…)."
	MsgCachePurgeHost      = "This address is not an address of the site."
	MsgCachePurgeFailed    = "The cache could not be emptied."
)

// registerCache : formulaires de l'onglet Cache.
func (m *Module) registerCache(h module.PanelHost, prefix string) {
	h.HandleFunc("GET "+prefix+"/cache", func(w http.ResponseWriter, r *http.Request) {
		m.page(h, w, r, "cache", func(p *pageData) {
			// « ?rule=<chemin> » ouvre une règle de cache.
			if path := r.URL.Query().Get("rule"); path != "" && p.canEdit {
				k := p.config.CacheSettings()
				if i := cacheRuleByPath(k, path); i >= 0 {
					p.cacheRule = cacheRuleFormOf(&k.Rules[i])
				}
			}
		})
	})
	h.HandleFunc("POST "+prefix+"/cache", func(w http.ResponseWriter, r *http.Request) { m.toggleCache(h, w, r) })
	h.HandleFunc("POST "+prefix+"/cache/rule", func(w http.ResponseWriter, r *http.Request) { m.saveCacheRule(h, w, r) })
	h.HandleFunc("POST "+prefix+"/cache/rule/delete", func(w http.ResponseWriter, r *http.Request) { m.deleteCacheRule(h, w, r) })
	h.HandleFunc("POST "+prefix+"/cache/exclude", func(w http.ResponseWriter, r *http.Request) { m.saveCacheExclude(h, w, r) })
	h.HandleFunc("POST "+prefix+"/cache/exclude/delete", func(w http.ResponseWriter, r *http.Request) { m.deleteCacheExclude(h, w, r) })
	h.HandleFunc("POST "+prefix+"/cache/settings", func(w http.ResponseWriter, r *http.Request) { m.saveCacheSettings(h, w, r) })
	h.HandleFunc("POST "+prefix+"/cache/purge", func(w http.ResponseWriter, r *http.Request) { m.purgeCache(h, w, r) })
}

// observeCache lit, pour l'onglet Cache, la répartition des états dans le journal d'accès du site
// (cache activé seulement) et la taille par défaut d'une zone. Un journal illisible ne coûte pas
// la page.
func (m *Module) observeCache(r *http.Request, p *pageData) {
	p.cacheDefault, _ = m.host.CacheDefaultMiB(r.Context())
	if k := p.config.Cache; k == nil || !k.Enabled {
		return
	}
	content, err := m.host.AccessLog(r.Context(), p.siteID, statusLines)
	p.logUnread = err != nil
	p.cacheStats = CacheStatsOf(ParseAccessLog(content))
}

// --- Interrupteur -------------------------------------------------------------------------

func (m *Module) toggleCache(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, p, ok := m.posted(h, w, r, "cache")
	if !ok {
		return
	}
	next := p.config.Clone()
	k := next.CacheSettings()
	k.Enabled = r.PostFormValue("enabled") == "1"
	next.Cache = k
	done := MsgCacheDisabled
	if k.Enabled {
		done = MsgCacheEnabled
	}
	m.apply(h, w, r, s, p, "cache", next, done, EventCache, map[string]any{"enabled": k.Enabled})
}

// --- Règles de cache ----------------------------------------------------------------------

// cacheRuleForm : formulaire d'une règle de cache. Key : chemin de la règle modifiée ; vide :
// règle ajoutée.
type cacheRuleForm struct {
	Key, Path, Duration string
	Force               bool
}

func cacheRuleByPath(k *Cache, path string) int {
	for i, r := range k.Rules {
		if r.Path == path {
			return i
		}
	}
	return -1
}

func cacheRuleFormOf(r *CacheRule) *cacheRuleForm {
	return &cacheRuleForm{Key: r.Path, Path: r.Path, Duration: strconv.Itoa(r.Duration), Force: r.Force}
}

func (m *Module) saveCacheRule(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, p, ok := m.posted(h, w, r, "cache")
	if !ok {
		return
	}
	f := &cacheRuleForm{Key: r.PostFormValue("key"), Path: strings.TrimSpace(r.PostFormValue("path")), Duration: r.PostFormValue("duration"), Force: r.PostFormValue("force") == "1"}
	p.cacheRule = f
	next := p.config.Clone()
	k := next.CacheSettings()
	next.Cache = k
	// Une durée qui n'est pas un nombre vaut 0 : hors de la liste, refusée par Config.Validate.
	duration, _ := strconv.Atoi(f.Duration)
	rule := CacheRule{Path: trimSlashes(f.Path), Duration: duration, Force: f.Force}
	for _, ex := range k.Exclude {
		if validPath(rule.Path) && covers(ex, rule.Path) {
			m.refused(h, w, r, s, p, "cache", invalidForm(MsgCacheRuleExcluded))
			return
		}
	}
	if f.Key == "" {
		if len(k.Rules) >= MaxCacheRules {
			m.refused(h, w, r, s, p, "cache", invalidForm(MsgCacheRulesFull))
			return
		}
		k.Rules = append(k.Rules, rule)
	} else {
		i := cacheRuleByPath(k, f.Key)
		if i < 0 {
			p.cacheRule = nil
			m.refused(h, w, r, s, p, "cache", invalidForm(MsgCacheRuleGone))
			return
		}
		k.Rules[i] = rule
	}
	m.apply(h, w, r, s, p, "cache", next, MsgCacheRuleSaved, EventCacheRule, map[string]any{"path": rule.Path, "duration": rule.Duration, "force": rule.Force, "new": f.Key == ""})
}

func (m *Module) deleteCacheRule(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, p, ok := m.posted(h, w, r, "cache")
	if !ok {
		return
	}
	next := p.config.Clone()
	k := next.CacheSettings()
	next.Cache = k
	i := cacheRuleByPath(k, r.PostFormValue("key"))
	if i < 0 {
		m.refused(h, w, r, s, p, "cache", invalidForm(MsgCacheRuleGone))
		return
	}
	gone := k.Rules[i]
	k.Rules = append(k.Rules[:i], k.Rules[i+1:]...)
	m.apply(h, w, r, s, p, "cache", next, MsgCacheRuleDeleted, EventCacheRuleDelete, map[string]any{"path": gone.Path})
}

// --- Préfixes exclus ----------------------------------------------------------------------

func (m *Module) saveCacheExclude(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, p, ok := m.posted(h, w, r, "cache")
	if !ok {
		return
	}
	p.cacheExclude = strings.TrimSpace(r.PostFormValue("path"))
	next := p.config.Clone()
	k := next.CacheSettings()
	next.Cache = k
	path := trimSlashes(p.cacheExclude)
	if len(k.Exclude) >= MaxCacheExclude {
		m.refused(h, w, r, s, p, "cache", invalidForm(MsgCacheExcludeFull))
		return
	}
	k.Exclude = append(k.Exclude, path)
	m.apply(h, w, r, s, p, "cache", next, MsgCacheExcludeSaved, EventCacheExclude, map[string]any{"path": path})
}

func (m *Module) deleteCacheExclude(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, p, ok := m.posted(h, w, r, "cache")
	if !ok {
		return
	}
	next := p.config.Clone()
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
		m.refused(h, w, r, s, p, "cache", invalidForm(MsgCacheExcludeGone))
		return
	}
	k.Exclude = append(k.Exclude[:at], k.Exclude[at+1:]...)
	m.apply(h, w, r, s, p, "cache", next, MsgCacheExcludeDeleted, EventCacheExcludeDelete, map[string]any{"path": path})
}

// --- Réglages avancés ---------------------------------------------------------------------

// cacheSettingsForm : cookies de session (un par ligne), réponse périmée, taille de la zone.
type cacheSettingsForm struct {
	Cookies, Size string
	Stale         bool
}

// cookieList : noms saisis, un par ligne (virgules et espaces acceptés), sans doublon exact.
func cookieList(raw string) []string {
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

func (m *Module) saveCacheSettings(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, p, ok := m.posted(h, w, r, "cache")
	if !ok {
		return
	}
	f := &cacheSettingsForm{Cookies: r.PostFormValue("cookies"), Size: strings.TrimSpace(r.PostFormValue("size")), Stale: r.PostFormValue("stale") == "1"}
	p.cacheSettings = f
	next := p.config.Clone()
	k := next.CacheSettings()
	next.Cache = k
	k.Cookies, k.Stale, k.SizeMiB = cookieList(f.Cookies), f.Stale, 0
	if f.Size != "" {
		n, err := strconv.Atoi(f.Size)
		if err != nil || n < MinCacheMiB || n > MaxCacheMiB {
			m.refused(h, w, r, s, p, "cache", invalidForm(MsgCacheSizeNotNumber))
			return
		}
		k.SizeMiB = n
	}
	m.apply(h, w, r, s, p, "cache", next, MsgCacheSettingsSaved, EventCache, map[string]any{"cookies": len(k.Cookies), "stale": k.Stale, "sizeMiB": k.SizeMiB})
}

// --- Purge --------------------------------------------------------------------------------

// purgeTarget : noms et chemin d'une adresse à retirer du cache. Un chemin seul (« /page ») vaut
// pour tous les noms servis par le site : le cache garde une réponse par nom. Une adresse
// complète ne vaut que pour son nom, qui doit être un de ceux du site. Le chemin rendu est celui
// que le navigateur envoie (arguments compris, fragment retiré) : c'est lui qui fait la clé.
func purgeTarget(raw string, names []string) (hosts []string, path string, err error) {
	if strings.HasPrefix(raw, "/") {
		u, perr := url.ParseRequestURI(raw)
		if perr != nil {
			return nil, "", invalidForm(MsgCachePurgeAddress)
		}
		return names, u.RequestURI(), nil
	}
	u, perr := url.Parse(raw)
	if perr != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		return nil, "", invalidForm(MsgCachePurgeAddress)
	}
	host := strings.ToLower(u.Hostname())
	for _, n := range names {
		if n == host {
			return []string{host}, u.RequestURI(), nil
		}
	}
	return nil, "", invalidForm(MsgCachePurgeHost)
}

// purge vide le cache du site (raw vide), ou en retire une adresse ; rend les noms et le chemin
// retirés (aucun pour le site entier). Même chemin pour l'onglet Cache, l'API et wpanelctl.
func (m *Module) purge(ctx context.Context, siteID int64, k *Cache, names []string, raw string) (hosts []string, path string, err error) {
	if k == nil || !k.Enabled {
		return nil, "", refusal(module.ProxyNoCache, MsgCacheOff)
	}
	if raw == "" {
		return nil, "", purgeError(m.host.PurgeCache(ctx, siteID, "", ""))
	}
	if hosts, path, err = purgeTarget(raw, names); err != nil {
		return nil, "", err
	}
	for _, host := range hosts {
		if err := m.host.PurgeCache(ctx, siteID, host, path); err != nil {
			return nil, "", purgeError(err)
		}
	}
	return hosts, path, nil
}

// purgeAudit : données d'une purge pour le journal d'audit. Les arguments d'une adresse n'y vont
// pas.
func purgeAudit(domain string, hosts []string, path string) map[string]any {
	audit := map[string]any{"site": domain, "all": len(hosts) == 0}
	if len(hosts) > 0 {
		audit["path"], _, _ = strings.Cut(path, "?")
		audit["hosts"] = len(hosts)
	}
	return audit
}

func (m *Module) purgeCache(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, p, ok := m.posted(h, w, r, "cache")
	if !ok {
		return
	}
	raw := strings.TrimSpace(r.PostFormValue("address"))
	p.cachePurge = raw
	// Sans l'annulation de la requête : une purge commencée va au bout.
	hosts, path, err := m.purge(context.WithoutCancel(r.Context()), s.ID, p.config.Cache, p.names, raw)
	if err != nil {
		m.refused(h, w, r, s, p, "cache", err)
		return
	}
	done := MsgCachePurged
	if len(hosts) > 0 {
		done = MsgCacheAddressPurged
	}
	h.Audit(r, EventCachePurge, purgeAudit(s.Domain, hosts, path))
	h.Flash(r, "success", h.Translate(r, done))
	http.Redirect(w, r, tabURL(s.Domain, "cache"), http.StatusFound)
}

// purgeError : refus du cœur tel quel ; une panne (commande de root) devient un message sans
// détail technique.
func purgeError(err error) error {
	if err == nil {
		return nil
	}
	var pe *module.ProxyError
	if errors.As(err, &pe) {
		return err
	}
	return &module.ProxyError{Message: MsgCachePurgeFailed}
}

// --- Vue ----------------------------------------------------------------------------------

// Libellés du cache (anglais, traduits par le catalogue).
var (
	cacheDurationLabels = map[int]string{60: "1 minute", 300: "5 minutes", 3600: "1 hour", 86400: "1 day", 604800: "7 days"}
	cacheStateBadges    = map[string]string{"HIT": "badge-green", "MISS": "badge-gray", "BYPASS": "badge-amber", "EXPIRED": "badge-gray", "STALE": "badge-amber", "OTHER": "badge-gray"}
	cacheStateHints     = map[string]string{
		"HIT":     "Served from the cache, without reaching a backend.",
		"MISS":    "Not in the cache yet: asked to a backend, then kept if the response allows it.",
		"BYPASS":  "The cache was not used: session cookie, Authorization header or WebSocket request.",
		"EXPIRED": "The kept response was too old: asked again to a backend.",
		"STALE":   "An expired response was served because the backend was failing.",
		"OTHER":   "Other states written by nginx.",
	}
)

// cacheView ajoute aux données des gabarits celles de l'onglet Cache.
func cacheView(h module.PanelHost, r *http.Request, s module.SiteRef, p *pageData, data map[string]any) {
	tr := func(msg string) string { return h.Translate(r, msg) }
	k := p.config.CacheSettings()
	base := tabURL(s.Domain, "cache")
	// Règle sans effet : tout ce qu'elle désigne est servi par une règle de routage qui ne se
	// garde pas (un site converti a sa règle par défaut en préréglage WebSocket). Dit aussi cache
	// coupé, pour que l'activation ne surprenne pas : la question est posée au document activé.
	probe := p.config.Clone()
	pk := probe.CacheSettings()
	pk.Enabled = true
	probe.Cache = pk
	probe.Sort()
	rules := []any{}
	inactive := false
	for _, cr := range k.Rules {
		at := cacheRuleByPath(pk, cr.Path)
		idle := at < 0 || !probe.CacheRuleKeeps(at)
		inactive = inactive || idle
		rules = append(rules, map[string]any{"path": cr.Path, "duration": tr(cacheDurationLabels[cr.Duration]), "force": cr.Force, "inactive": idle,
			"editUrl": base + "?rule=" + url.QueryEscape(cr.Path) + "#cache-rule-form"})
	}
	exclude := []any{}
	for _, ex := range k.Exclude {
		exclude = append(exclude, ex)
	}
	// Règles de routage que le cache ne traite jamais : connexions et flux.
	var streams []string
	for i := range p.config.Rules {
		if ru := &p.config.Rules[i]; ru.Preset != PresetHTTP {
			streams = append(streams, ruleName(ru)+" ("+tr(presetLabels[ru.Preset])+")")
		}
	}
	size := ""
	if k.SizeMiB != 0 {
		size = strconv.Itoa(k.SizeMiB)
	}
	settings := p.cacheSettings
	if settings == nil {
		settings = &cacheSettingsForm{Cookies: strings.Join(k.Cookies, "\n"), Size: size, Stale: k.Stale}
	}
	defaultSize := ""
	if p.cacheDefault > 0 {
		defaultSize = strconv.Itoa(p.cacheDefault)
	}
	shares := []any{}
	for _, sh := range p.cacheStats.Shares {
		shares = append(shares, map[string]any{"state": sh.State, "count": strconv.Itoa(sh.Count), "percent": strconv.Itoa(sh.Percent),
			"badge": cacheStateBadges[sh.State], "hint": tr(cacheStateHints[sh.State])})
	}
	data["cacheUrl"] = base
	data["cache"] = map[string]any{"enabled": k.Enabled, "rules": rules, "hasRules": len(k.Rules) > 0, "rulesFull": len(k.Rules) >= MaxCacheRules, "hasInactive": inactive,
		"exclude": exclude, "hasExclude": len(k.Exclude) > 0, "excludeFull": len(k.Exclude) >= MaxCacheExclude, "excludePath": p.cacheExclude,
		"cookies": settings.Cookies, "stale": settings.Stale, "size": settings.Size, "defaultSize": defaultSize,
		"minSize": strconv.Itoa(MinCacheMiB), "maxSize": strconv.Itoa(MaxCacheMiB), "maxRules": strconv.Itoa(MaxCacheRules),
		"maxExclude": strconv.Itoa(MaxCacheExclude), "maxCookies": strconv.Itoa(MaxCacheCookies),
		"streams": strings.Join(streams, ", "), "hasStreams": len(streams) > 0, "purgeAddress": p.cachePurge, "domain": s.Domain,
		"advanced": p.cacheSettings != nil || k.SizeMiB != 0 || !k.Stale,
		"read":     strconv.Itoa(p.cacheStats.Read), "handled": strconv.Itoa(p.cacheStats.Handled), "hasStats": p.cacheStats.Handled > 0, "shares": shares}

	rf := p.cacheRule
	if rf == nil {
		rf = &cacheRuleForm{Duration: strconv.Itoa(DefaultCacheDuration)}
	}
	durations := []any{}
	for _, d := range cacheDurationOrder {
		durations = append(durations, map[string]any{"value": strconv.Itoa(d), "label": tr(cacheDurationLabels[d]), "selected": strconv.Itoa(d) == rf.Duration})
	}
	data["cacheRuleForm"] = map[string]any{"key": rf.Key, "editing": rf.Key != "", "path": rf.Path, "durations": durations, "force": rf.Force, "advanced": rf.Force}
}
