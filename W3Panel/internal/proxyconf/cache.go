package proxyconf

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Cache d'un reverse proxy (G-483).
//
// Le cache est coupé par défaut. Activé, il ne garde que ce qu'une règle de cache désigne : un
// préfixe de chemin et une durée. Rien n'est gardé pour une requête qui porte un en-tête
// Authorization ou un cookie de session, ni pour une réponse qui pose un cookie, ni sous un
// préfixe exclu, ni par une règle de routage en préréglage SSE ou gRPC (Cacheable).
//
// La zone de nginx, son dossier et sa purge sont tenus par internal/siteproxy : le rendu ne nomme
// jamais la zone, il écrit le jeton {{proxy_cache_zone}}.

// Bornes du cache.
const (
	MaxCacheRules   = 10
	MaxCacheExclude = 10
	MaxCacheCookies = 20
	// MinCacheMiB, MaxCacheMiB : taille de la zone du site, en Mio (bornes de w3panel-root : égalité
	// tenue par TestCacheBoundsAreThoseOfTheCore).
	MinCacheMiB = 16
	MaxCacheMiB = 102400
	// DefaultCacheDuration : durée proposée pour une nouvelle règle, en secondes.
	DefaultCacheDuration = 3600
)

// cacheDurations : durées d'une règle de cache, en secondes, et leur écriture dans nginx. La
// plus longue est celle au bout de laquelle nginx retire de la zone une réponse que personne ne
// demande plus (inactive=7d).
var (
	cacheDurations     = map[int]string{60: "1m", 300: "5m", 3600: "1h", 86400: "1d", 604800: "7d"}
	CacheDurationOrder = []int{60, 300, 3600, 86400, 604800}
)

// DefaultSessionCookies : cookies de session des applications courantes. Une requête qui porte un
// cookie dont le nom commence par l'un d'eux ne lit pas le cache et n'y écrit pas.
var DefaultSessionCookies = []string{"JSESSIONID", "PHPSESSID", "connect.sid", "laravel_session", "sessionid", "wordpress_logged_in_"}

// cookieNameRe : nom d'un cookie (ou début de nom) : lettres, chiffres, point, tiret et souligné.
// Il entre dans une expression du vhost, points protégés (sessionPattern).
var cookieNameRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$`)

// Cache : réglages du cache d'un site. Absent d'un document écrit avant le lot P3 : cache coupé,
// réglages par défaut (DefaultCache).
type Cache struct {
	Enabled bool `json:"enabled" doc:"disabled: no zone and no cache directive in the vhost"`
	// Rules : ce qui est gardé. Sans règle, rien n'est gardé.
	Rules []CacheRule `json:"rules" doc:"what is kept, 10 rules at most; without a rule nothing is kept"`
	// Exclude : préfixes jamais gardés, même sous le préfixe d'une règle.
	Exclude []string `json:"exclude" doc:"path prefixes never kept, 10 at most"`
	// Cookies : noms (ou débuts de nom) des cookies de session.
	Cookies []string `json:"cookies" doc:"names, or beginnings of names, of the session cookies, 20 at most: a request that carries one bypasses the cache"`
	// Stale : une réponse périmée est servie quand le backend est en erreur ou ne répond pas.
	Stale bool `json:"stale" doc:"serve an expired response while the backend fails or does not answer"`
	// SizeMiB : taille de la zone ; 0 : taille par défaut du serveur.
	SizeMiB int `json:"size_mib,omitempty" doc:"size of the zone, 16 to 102400 MiB; absent: default size of the server"`
}

// CacheRule : les réponses aux adresses sous ce préfixe sont gardées cette durée.
//
// La durée vaut quand le backend ne dit rien : ses en-têtes Cache-Control et Expires sont suivis
// sinon. Force : la durée est imposée, ces en-têtes sont ignorés (une réponse que le backend dit
// privée ou à ne pas garder est alors gardée). Une réponse qui pose un cookie n'est jamais gardée.
type CacheRule struct {
	Path string `json:"path" doc:"path prefix, by segments; / for everything"`
	// Duration : en secondes, dans cacheDurations.
	Duration int  `json:"duration" doc:"seconds, used when the backend says nothing: 60, 300, 3600, 86400 or 604800"`
	Force    bool `json:"force,omitempty" doc:"impose the duration over the Cache-Control and Expires headers of the backend"`
}

// DefaultCache : réglages d'un site qui n'a jamais réglé son cache.
func DefaultCache() *Cache {
	return &Cache{Rules: []CacheRule{}, Exclude: []string{}, Cookies: append([]string{}, DefaultSessionCookies...), Stale: true}
}

// CacheSettings : réglages du cache du document, ceux par défaut s'il n'en porte pas. La valeur
// rendue est une copie : la modifier ne touche pas au document.
func (c *Config) CacheSettings() *Cache {
	if c.Cache == nil {
		return DefaultCache()
	}
	return c.Cache.clone()
}

func (k *Cache) clone() *Cache {
	out := *k
	out.Rules = append([]CacheRule{}, k.Rules...)
	out.Exclude = append([]string{}, k.Exclude...)
	out.Cookies = append([]string{}, k.Cookies...)
	return &out
}

// sort range les listes : deux documents qui disent la même chose donnent le même texte.
func (k *Cache) sort() {
	if k.Rules == nil {
		k.Rules = []CacheRule{}
	}
	if k.Exclude == nil {
		k.Exclude = []string{}
	}
	if k.Cookies == nil {
		k.Cookies = []string{}
	}
	sort.SliceStable(k.Rules, func(i, j int) bool { return k.Rules[i].Path < k.Rules[j].Path })
	sort.Strings(k.Exclude)
	sort.Strings(k.Cookies)
}

// Messages de refus du cache (anglais, clés du catalogue de traductions).
const (
	MsgCachePath         = "The path starts with / and takes letters, digits, dots, dashes, underscores, tildes and slashes."
	MsgCachePathSlash    = "The path does not end with /."
	MsgCacheRuleTwice    = "Two cache rules have the same path."
	MsgCacheDuration     = "This cache duration is not available."
	MsgCacheRuleExcluded = "This path is under an excluded path: nothing would be kept. Remove the exclusion first."
	MsgCacheExcludeRoot  = "The path / cannot be excluded: disable the cache, or remove its rules."
	MsgCacheExcludeTwice = "This path is already excluded."
	MsgCacheExcludeRule  = "A cache rule is under this path: remove the rule first."
	MsgCacheCookie       = "A cookie name takes 1 to 64 letters, digits, dots, dashes and underscores."
	MsgCacheCookieTwice  = "Two session cookies have the same name."
)

// Validate contrôle les réglages du cache seuls (Config.Validate le fait aussi). Une valeur que le rendu ne sait pas écrire n'est
// jamais acceptée.
func (k *Cache) Validate() error {
	if len(k.Rules) > MaxCacheRules {
		return invalid("cache.rules", "A cache has at most %d rules.", MaxCacheRules)
	}
	rules := map[string]bool{}
	for i, r := range k.Rules {
		f := "cache.rules[" + strconv.Itoa(i) + "]"
		switch {
		case !ValidPath(r.Path):
			return invalid(f+".path", MsgCachePath)
		case r.Path != "/" && strings.HasSuffix(r.Path, "/"):
			return invalid(f+".path", MsgCachePathSlash)
		case rules[r.Path]:
			return invalid(f+".path", MsgCacheRuleTwice)
		case cacheDurations[r.Duration] == "":
			return invalid(f+".duration", MsgCacheDuration)
		}
		rules[r.Path] = true
	}
	if len(k.Exclude) > MaxCacheExclude {
		return invalid("cache.exclude", "A cache has at most %d excluded paths.", MaxCacheExclude)
	}
	excluded := map[string]bool{}
	for i, p := range k.Exclude {
		f := "cache.exclude[" + strconv.Itoa(i) + "]"
		switch {
		case !ValidPath(p):
			return invalid(f, MsgCachePath)
		case p == "/":
			return invalid(f, MsgCacheExcludeRoot)
		case strings.HasSuffix(p, "/"):
			return invalid(f, MsgCachePathSlash)
		case excluded[p]:
			return invalid(f, MsgCacheExcludeTwice)
		}
		excluded[p] = true
		// Une règle sous un préfixe exclu ne garderait jamais rien : elle est refusée plutôt que
		// laissée sans effet.
		for _, r := range k.Rules {
			if Covers(p, r.Path) {
				return invalid(f, MsgCacheExcludeRule)
			}
		}
	}
	if len(k.Cookies) > MaxCacheCookies {
		return invalid("cache.cookies", "A cache has at most %d session cookies.", MaxCacheCookies)
	}
	cookies := map[string]bool{}
	for i, n := range k.Cookies {
		f := "cache.cookies[" + strconv.Itoa(i) + "]"
		low := strings.ToLower(n) // nginx compare sans la casse
		switch {
		case !cookieNameRe.MatchString(n):
			return invalid(f, MsgCacheCookie)
		case cookies[low]:
			return invalid(f, MsgCacheCookieTwice)
		}
		cookies[low] = true
	}
	if k.SizeMiB != 0 && (k.SizeMiB < MinCacheMiB || k.SizeMiB > MaxCacheMiB) {
		return invalid("cache.size_mib", "The cache size is between %d and %d MiB.", MinCacheMiB, MaxCacheMiB)
	}
	return nil
}

// CacheRuleFor : indice de la règle de cache qui vaut pour le chemin path, -1 quand rien n'y est
// gardé : cache coupé, chemin exclu, ou aucune règle. Entre deux règles, celle au chemin le plus
// long l'emporte ; un préfixe exclu l'emporte sur toute règle. C'est ce que le rendu écrit dans
// le vhost (TestRenderCacheFollowsCacheRuleFor).
func (c *Config) CacheRuleFor(path string) int {
	k := c.Cache
	if k == nil || !k.Enabled {
		return -1
	}
	for _, p := range k.Exclude {
		if Covers(p, path) {
			return -1
		}
	}
	at := -1
	for i, r := range k.Rules {
		if Covers(r.Path, path) && (at < 0 || len(r.Path) > len(k.Rules[at].Path)) {
			at = i
		}
	}
	return at
}

// cachePaths : chemins que le cache ajoute à ceux des règles de routage : celui de chaque règle
// de cache, et chaque préfixe exclu placé sous une règle (ailleurs, il n'exclut rien).
func (c *Config) cachePaths() []string {
	k := c.Cache
	if k == nil || !k.Enabled {
		return nil
	}
	var out []string
	for _, r := range k.Rules {
		out = append(out, r.Path)
	}
	for _, p := range k.Exclude {
		for _, r := range k.Rules {
			if Covers(r.Path, p) {
				out = append(out, p)
				break
			}
		}
	}
	return out
}

// CacheStates : états du cache montrés dans l'onglet, tels que nginx les écrit au journal
// d'accès et dans l'en-tête X-Cache-Status.
var CacheStates = []string{"HIT", "MISS", "BYPASS", "EXPIRED", "STALE"}

// CacheShare : part d'un état du cache.
type CacheShare struct {
	State string
	Count int
	// Percent : part des requêtes passées par le cache, arrondie.
	Percent int
}

// CacheStats : répartition des états du cache sur des lignes du journal d'accès.
type CacheStats struct {
	// Read : lignes lues ; Handled : celles passées par le cache (elles portent un état).
	Read, Handled int
	// Shares : un par état de CacheStates, dans cet ordre, puis « OTHER » s'il y en a d'autres
	// (UPDATING, REVALIDATED : jamais écrits par ce que Render rend).
	Shares []CacheShare
}

// CacheStatsOf compte les états du cache sur des lignes du journal d'accès. Une ligne sans état
// est celle d'une requête que le cache ne traite pas : adresse sans règle, préfixe exclu,
// méthode autre que GET et HEAD, règle en préréglage WebSocket, SSE ou gRPC.
func CacheStatsOf(entries []Entry) CacheStats {
	st := CacheStats{Read: len(entries)}
	counts := map[string]int{}
	for _, e := range entries {
		if e.Cache == "" {
			continue
		}
		st.Handled++
		state := "OTHER"
		for _, s := range CacheStates {
			if e.Cache == s {
				state = s
			}
		}
		counts[state]++
	}
	states := CacheStates
	if counts["OTHER"] > 0 {
		states = append(append([]string{}, CacheStates...), "OTHER")
	}
	for _, s := range states {
		sh := CacheShare{State: s, Count: counts[s]}
		if st.Handled > 0 {
			sh.Percent = (counts[s]*100 + st.Handled/2) / st.Handled
		}
		st.Shares = append(st.Shares, sh)
	}
	return st
}

// sessionPattern : expression de nginx qui reconnaît, dans l'en-tête Cookie, un cookie dont le
// nom commence par l'un des noms donnés (en début d'en-tête, ou après « ; » et un espace). Les
// noms sont passés par cookieNameRe : seul le point y a un sens dans une expression.
func sessionPattern(names []string) string {
	quoted := make([]string, len(names))
	for i, n := range names {
		quoted[i] = regexp.QuoteMeta(n)
	}
	return "~*(^|[; ])(" + strings.Join(quoted, "|") + ")"
}
