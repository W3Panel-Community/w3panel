package proxyconf

import (
	"errors"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"w3panel/internal/vhost"
)

// Cache d'un reverse proxy (lot P3, G-483) : document, contrôles, règle qui vaut pour un chemin,
// rendu. Les formulaires de l'onglet sont dans cache_forms_test.go.

// cached : document d'un backend, avec ces réglages de cache.
func cached(k *Cache, rules ...Rule) *Config {
	c := &Config{Version: FormatVersion, Groups: []Group{{ID: "g1", Name: "Web", Scheme: SchemeHTTP, Method: MethodRoundRobin,
		Backends: []Backend{{Host: "10.0.0.5", Port: 8080, Weight: 1, Role: RoleActive}}}},
		Rules: append([]Rule{{Path: "/", Group: "g1", Preset: PresetHTTP, Rewrite: Rewrite{Mode: RewriteKeep}}}, rules...), Cache: k}
	c.Sort()
	return c
}

// Un document sans cache garde son sens et son texte : cache coupé, rien à écrire. Les réglages
// par défaut attendent l'activation : réponse périmée servie, cookies de session connus.
func TestCacheDefaults(t *testing.T) {
	c := cached(nil)
	k := c.CacheSettings()
	if k.Enabled || !k.Stale || k.SizeMiB != 0 || len(k.Rules) != 0 || len(k.Exclude) != 0 {
		t.Errorf("réglages par défaut : %+v", k)
	}
	if strings.Join(k.Cookies, ",") != "JSESSIONID,PHPSESSID,connect.sid,laravel_session,sessionid,wordpress_logged_in_" {
		t.Errorf("cookies de session par défaut : %v", k.Cookies)
	}
	// La valeur rendue est une copie : la régler ne touche ni au document ni aux valeurs par défaut.
	k.Enabled, k.Cookies[0] = true, "changed"
	k.Rules = append(k.Rules, CacheRule{Path: "/", Duration: 60})
	if c.Cache != nil || c.CacheSettings().Enabled || DefaultSessionCookies[0] != "JSESSIONID" {
		t.Error("les réglages par défaut ont été modifiés")
	}
	raw, err := c.Encode()
	if err != nil || strings.Contains(string(raw), "cache") {
		t.Errorf("document sans cache : %s %v", raw, err)
	}
	if c.CacheRuleFor("/") != -1 || len(c.cachePaths()) != 0 {
		t.Error("un document sans cache garde quelque chose")
	}
	// Un document qui porte des réglages les garde d'un enregistrement à l'autre, rangés.
	c.Cache = &Cache{Enabled: true, Rules: []CacheRule{{Path: "/static", Duration: 3600}, {Path: "/", Duration: 60, Force: true}}, Exclude: []string{"/cart", "/admin"}, Cookies: []string{"b", "a"}, Stale: false, SizeMiB: 64}
	c.Sort()
	raw, err = c.Encode()
	want := `"cache":{"enabled":true,"rules":[{"path":"/","duration":60,"force":true},{"path":"/static","duration":3600}],"exclude":["/admin","/cart"],"cookies":["a","b"],"stale":false,"size_mib":64}}`
	if err != nil || !strings.HasSuffix(string(raw), want) {
		t.Errorf("document avec cache :\n%s\nfin attendue :\n%s (%v)", raw, want, err)
	}
	back, err := Parse(raw)
	if err != nil || back.Validate(nil) != nil {
		t.Fatalf("relecture : %v %v", err, back.Validate(nil))
	}
	again, _ := back.Encode()
	if string(again) != string(raw) {
		t.Errorf("document relu puis écrit :\n%s\n%s", again, raw)
	}
	// Copie : modifier la copie ne touche pas au document.
	cl := c.Clone()
	cl.Cache.Rules[0].Duration, cl.Cache.Exclude[0], cl.Cache.Cookies[0] = 300, "/x", "z"
	if c.Cache.Rules[0].Duration != 60 || c.Cache.Exclude[0] != "/admin" || c.Cache.Cookies[0] != "a" {
		t.Error("Clone partage les listes du cache")
	}
	// Listes absentes d'un document écrit à la main : rangées en listes vides.
	bare, err := Parse([]byte(`{"version":1,"groups":[{"id":"g1","name":"Web","scheme":"http","method":"round_robin","backends":[{"host":"10.0.0.5","port":8080,"weight":1,"role":"active"}]}],"rules":[{"domain":"","path":"/","group":"g1","preset":"http","rewrite":{"mode":"keep"}}],"cache":{"enabled":true}}`))
	if err != nil {
		t.Fatal(err)
	}
	bare.Sort()
	if raw, _ = bare.Encode(); !strings.HasSuffix(string(raw), `"cache":{"enabled":true,"rules":[],"exclude":[],"cookies":[],"stale":false}}`) {
		t.Errorf("listes absentes : %s", raw)
	}
}

// Chaque valeur que le rendu ne saurait pas écrire est refusée, avec la valeur en cause.
func TestCacheValidateRefuses(t *testing.T) {
	many := func(n int) []CacheRule {
		var out []CacheRule
		for i := 0; i < n; i++ {
			out = append(out, CacheRule{Path: "/p" + strings.Repeat("a", i), Duration: 60})
		}
		return out
	}
	paths := func(n int) []string {
		var out []string
		for i := 0; i < n; i++ {
			out = append(out, "/x"+strings.Repeat("a", i))
		}
		return out
	}
	for name, tc := range map[string]struct {
		k     Cache
		field string
		msg   string
	}{
		"trop de règles":               {Cache{Rules: many(MaxCacheRules + 1)}, "cache.rules", "A cache has at most 10 rules."},
		"chemin sans barre":            {Cache{Rules: []CacheRule{{Path: "static", Duration: 60}}}, "cache.rules[0].path", MsgCachePath},
		"chemin avec un espace":        {Cache{Rules: []CacheRule{{Path: "/a b", Duration: 60}}}, "cache.rules[0].path", MsgCachePath},
		"chemin avec une accolade":     {Cache{Rules: []CacheRule{{Path: "/a{", Duration: 60}}}, "cache.rules[0].path", MsgCachePath},
		"chemin avec un point-virgule": {Cache{Rules: []CacheRule{{Path: "/a;b", Duration: 60}}}, "cache.rules[0].path", MsgCachePath},
		"chemin qui remonte":           {Cache{Rules: []CacheRule{{Path: "/a/../b", Duration: 60}}}, "cache.rules[0].path", MsgCachePath},
		"chemin à deux barres":         {Cache{Rules: []CacheRule{{Path: "/a//b", Duration: 60}}}, "cache.rules[0].path", MsgCachePath},
		"barre finale":                 {Cache{Rules: []CacheRule{{Path: "/a/", Duration: 60}}}, "cache.rules[0].path", MsgCachePathSlash},
		"règle en double":              {Cache{Rules: []CacheRule{{Path: "/a", Duration: 60}, {Path: "/a", Duration: 300}}}, "cache.rules[1].path", MsgCacheRuleTwice},
		"durée hors de la liste":       {Cache{Rules: []CacheRule{{Path: "/a", Duration: 120}}}, "cache.rules[0].duration", MsgCacheDuration},
		"durée nulle":                  {Cache{Rules: []CacheRule{{Path: "/a"}}}, "cache.rules[0].duration", MsgCacheDuration},
		"durée négative":               {Cache{Rules: []CacheRule{{Path: "/a", Duration: -60}}}, "cache.rules[0].duration", MsgCacheDuration},
		"trop d'exclusions":            {Cache{Exclude: paths(MaxCacheExclude + 1)}, "cache.exclude", "A cache has at most 10 excluded paths."},
		"exclusion mal formée":         {Cache{Exclude: []string{"admin"}}, "cache.exclude[0]", MsgCachePath},
		"exclusion de tout":            {Cache{Exclude: []string{"/"}}, "cache.exclude[0]", MsgCacheExcludeRoot},
		"exclusion à barre finale":     {Cache{Exclude: []string{"/admin/"}}, "cache.exclude[0]", MsgCachePathSlash},
		"exclusion en double":          {Cache{Exclude: []string{"/admin", "/admin"}}, "cache.exclude[1]", MsgCacheExcludeTwice},
		"règle sous une exclusion":     {Cache{Rules: []CacheRule{{Path: "/admin/static", Duration: 60}}, Exclude: []string{"/admin"}}, "cache.exclude[0]", MsgCacheExcludeRule},
		"règle égale à une exclusion":  {Cache{Rules: []CacheRule{{Path: "/admin", Duration: 60}}, Exclude: []string{"/admin"}}, "cache.exclude[0]", MsgCacheExcludeRule},
		"trop de cookies":              {Cache{Cookies: strings.Split(strings.TrimSuffix(strings.Repeat("a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,q,r,s,t,u,", 1), ","), ",")}, "cache.cookies", "A cache has at most 20 session cookies."},
		"cookie vide":                  {Cache{Cookies: []string{""}}, "cache.cookies[0]", MsgCacheCookie},
		"cookie avec une parenthèse":   {Cache{Cookies: []string{"a)|(.*"}}, "cache.cookies[0]", MsgCacheCookie},
		"cookie avec un guillemet":     {Cache{Cookies: []string{`a"`}}, "cache.cookies[0]", MsgCacheCookie},
		"cookie avec un dollar":        {Cache{Cookies: []string{"a$b"}}, "cache.cookies[0]", MsgCacheCookie},
		"cookie avec un espace":        {Cache{Cookies: []string{"a b"}}, "cache.cookies[0]", MsgCacheCookie},
		"cookie qui commence mal":      {Cache{Cookies: []string{".sid"}}, "cache.cookies[0]", MsgCacheCookie},
		"cookie trop long":             {Cache{Cookies: []string{strings.Repeat("a", 65)}}, "cache.cookies[0]", MsgCacheCookie},
		"cookie en double":             {Cache{Cookies: []string{"PHPSESSID", "phpsessid"}}, "cache.cookies[1]", MsgCacheCookieTwice},
		"taille trop petite":           {Cache{SizeMiB: 15}, "cache.size_mib", "The cache size is between 16 and 102400 MiB."},
		"taille trop grande":           {Cache{SizeMiB: 102401}, "cache.size_mib", "The cache size is between 16 and 102400 MiB."},
		"taille négative":              {Cache{SizeMiB: -1}, "cache.size_mib", "The cache size is between 16 and 102400 MiB."},
	} {
		k := tc.k
		err := cached(&k).Validate(nil)
		var inv *Invalid
		if !errors.As(err, &inv) || inv.Field != tc.field || inv.Message != tc.msg {
			t.Errorf("%s : %v, refus de %s attendu (%s)", name, err, tc.field, tc.msg)
		}
		if _, rerr := Render(cached(&k), vectorSite); rerr == nil {
			t.Errorf("%s : document refusé mais rendu", name)
		}
	}
	for name, k := range map[string]Cache{
		"coupé, sans rien":              {},
		"activé, sans règle":            {Enabled: true},
		"tout le site":                  {Enabled: true, Rules: []CacheRule{{Path: "/", Duration: 604800}}},
		"dix règles, dix exclusions":    {Enabled: true, Rules: many(MaxCacheRules), Exclude: paths(MaxCacheExclude)},
		"exclusion sous une règle":      {Enabled: true, Rules: []CacheRule{{Path: "/shop", Duration: 60}}, Exclude: []string{"/shop/cart"}},
		"exclusion hors de toute règle": {Enabled: true, Rules: []CacheRule{{Path: "/static", Duration: 60}}, Exclude: []string{"/admin"}},
		"cookies à point et à tiret":    {Enabled: true, Cookies: []string{"connect.sid", "my-app_session", "_session"}},
		"sans cookie de session":        {Enabled: true, Cookies: []string{}},
		"tailles aux bornes":            {Enabled: true, SizeMiB: 16},
		"taille la plus grande":         {SizeMiB: 102400},
	} {
		k := k
		if err := cached(&k).Validate(nil); err != nil {
			t.Errorf("%s : refusé (%v)", name, err)
		}
	}
}

// Les noms du rendu sont ceux du cœur : le jeton que le rendu écrit est celui que le cœur remplace ; aucune durée ne
// dépasse le temps au bout duquel nginx retire une réponse que personne ne demande (7 jours).
// (Bornes de la taille : internal/siteproxy, que rootop et ce paquet ne peuvent pas lire ensemble.)
func TestCacheNamesAreThoseOfTheCore(t *testing.T) {
	text, err := Render(cached(&Cache{Enabled: true, Rules: []CacheRule{{Path: "/", Duration: 60}}}), vectorSite)
	if err != nil || !strings.Contains(text, "    proxy_cache "+vhost.ProxyCacheZoneToken+";\n") {
		t.Errorf("jeton de la zone absent du rendu (%v)", err)
	}
	// La clé est celle que la purge du cœur sait calculer : schéma, nom demandé, adresse demandée.
	if !strings.Contains(text, `proxy_cache_key "$scheme$host$request_uri";`) {
		t.Error("forme de la clé du cache changée : la purge du cœur ne la retrouverait plus")
	}
	if len(cacheDurations) != len(CacheDurationOrder) {
		t.Fatal("listes des durées différentes")
	}
	for _, d := range CacheDurationOrder {
		text := cacheDurations[d]
		if text == "" || d > 7*24*3600 {
			t.Errorf("durée %d : %q", d, text)
			continue
		}
		unit := map[byte]time.Duration{'m': time.Minute, 'h': time.Hour, 'd': 24 * time.Hour}[text[len(text)-1]]
		n := time.Duration(0)
		for _, ch := range text[:len(text)-1] {
			n = n*10 + time.Duration(ch-'0')
		}
		if n*unit != time.Duration(d)*time.Second {
			t.Errorf("durée %d écrite %q dans nginx", d, text)
		}
	}
	if cacheDurations[DefaultCacheDuration] == "" {
		t.Error("durée proposée hors de la liste")
	}
}

// Règle de cache qui vaut pour un chemin : préfixe par segments, la plus longue l'emporte, un
// préfixe exclu l'emporte sur toute règle, rien sans règle, rien quand le cache est coupé.
func TestCacheRuleFor(t *testing.T) {
	c := cached(&Cache{Enabled: true, Rules: []CacheRule{{Path: "/shop", Duration: 60}, {Path: "/shop/img", Duration: 3600}, {Path: "/a.b", Duration: 300}},
		Exclude: []string{"/shop/cart", "/shop/img/private"}})
	// Le document range ses règles par chemin : la règle attendue est dite par son chemin.
	for path, want := range map[string]string{
		"/": "", "/index.html": "", "/sho": "", "/shopping": "", "/x/shop": "",
		"/shop": "/shop", "/shop/": "/shop", "/shop/p/1": "/shop", "/shop/images": "/shop",
		"/shop/img": "/shop/img", "/shop/img/a.png": "/shop/img",
		"/shop/cart": "", "/shop/cart/": "", "/shop/cart/pay": "", "/shop/carts": "/shop",
		"/shop/img/private": "", "/shop/img/private/x": "", "/shop/img/privately": "/shop/img",
		"/a.b": "/a.b", "/a.b/c": "/a.b", "/aXb": "",
	} {
		got := ""
		if at := c.CacheRuleFor(path); at >= 0 {
			got = c.Cache.Rules[at].Path
		}
		if got != want {
			t.Errorf("%s : règle %q, %q attendue", path, got, want)
		}
	}
	all := cached(&Cache{Enabled: true, Rules: []CacheRule{{Path: "/", Duration: 60}}, Exclude: []string{"/admin"}})
	for path, want := range map[string]int{"/": 0, "/x": 0, "/administrator": 0, "/admin": -1, "/admin/users": -1} {
		if got := all.CacheRuleFor(path); got != want {
			t.Errorf("tout le site, %s : règle %d, %d attendue", path, got, want)
		}
	}
	c.Cache.Enabled = false
	if c.CacheRuleFor("/shop") != -1 || len(c.cachePaths()) != 0 {
		t.Error("cache coupé : une règle vaut encore")
	}
}

// cacheVectors : vecteurs du cache, par nom.
func cacheVectors(t *testing.T) map[string]*Config {
	t.Helper()
	out := map[string]*Config{}
	for name, c := range vectors(t) {
		if strings.HasPrefix(name, "cache-") {
			out[name] = c
		}
	}
	if len(out) < 6 {
		t.Fatalf("%d vecteurs du cache", len(out))
	}
	return out
}

// Le vhost rendu garde ce que dit Config.CacheRuleFor, et rien d'autre : pour chaque vecteur du
// cache, chaque domaine des règles et des chemins autour de chaque règle de routage, de chaque
// règle de cache et de chaque préfixe exclu. La location qui sert la requête porte la durée de la
// règle de cache au préfixe le plus long, ou aucune directive de cache ; jamais pour une règle de
// routage en préréglage WebSocket, SSE ou gRPC. La règle de routage reste celle de Config.Match.
func TestRenderCacheFollowsCacheRuleFor(t *testing.T) {
	kept := 0
	for name, c := range cacheVectors(t) {
		s := read443(t, c)
		hosts := map[string]bool{"other.example.com": true}
		paths := map[string]bool{"/": true, "/zzz": true, "/index.html": true}
		around := func(p string) {
			if p == "/" {
				return
			}
			for _, q := range []string{p, p + "/", p + "/x", p + "/x/y.z", p + "x", p + "-x", "/x" + p} {
				paths[q] = true
			}
		}
		for _, r := range c.Rules {
			if r.Domain != "" {
				hosts[r.Domain] = true
			}
			around(r.Path)
		}
		for _, r := range c.Cache.Rules {
			around(r.Path)
		}
		for _, p := range c.Cache.Exclude {
			around(p)
		}
		for host := range hosts {
			for path := range paths {
				rule, loc := s.rule(host, path)
				if want := c.Match(host, path); rule != want {
					t.Errorf("%s, %s%s : règle %d dans le vhost, %d attendue", name, host, path, rule, want)
				}
				want, forced := "", false
				if k := c.CacheRuleFor(path); k >= 0 && Cacheable(c.Rules[rule].Preset) {
					want, forced = cacheDurations[c.Cache.Rules[k].Duration], c.Cache.Rules[k].Force
				}
				if got := loc.cached(); got != want {
					t.Errorf("%s, %s%s : gardé %q dans le vhost, %q attendu", name, host, path, got, want)
				}
				if got := loc.has("proxy_ignore_headers X-Accel-Expires Expires Cache-Control;"); got != forced {
					t.Errorf("%s, %s%s : durée imposée %v dans le vhost, %v attendu", name, host, path, got, forced)
				}
				if want != "" {
					kept++
				}
			}
		}
	}
	if kept < 50 {
		t.Errorf("%d requêtes gardées seulement : vecteurs sans cache ?", kept)
	}
}

// Forme des directives du cache, relue dans chaque vecteur : la zone n'est jamais nommée (jeton du
// cœur), aucune zone n'est déclarée ni purgée par le vhost, l'en-tête Set-Cookie n'est jamais
// ignoré, et chaque location qui garde des réponses porte tout ce qui protège un visiteur d'un
// autre : contournement (méthode, Authorization, WebSocket, cookie de session), en-têtes de
// sécurité répétés, état du cache dans la réponse.
func TestRenderCacheShape(t *testing.T) {
	for name, c := range cacheVectors(t) {
		text, err := Render(c, vectorSite)
		if err != nil {
			t.Fatal(err)
		}
		if !c.Cache.Enabled {
			// Cache coupé : aucune zone, aucune directive de cache (§5.3).
			plain := c.Clone()
			plain.Cache = nil
			if want, _ := Render(plain, vectorSite); text != want || strings.Contains(text, "cache") {
				t.Errorf("%s : cache coupé, mais le vhost diffère de celui du même document sans cache", name)
			}
			continue
		}
		for _, bad := range []string{"w3site_", "w3cache_", "proxy_cache_path", "proxy_cache_purge", "proxy_temp_path", "Set-Cookie", "Vary", "proxy_cache_background_update", "updating", "proxy_cache_methods", "proxy_cache off"} {
			if strings.Contains(text, bad) {
				t.Errorf("%s : %q dans le vhost", name, bad)
			}
		}
		skip := "$wpanel_cache_skip_request $http_upgrade"
		session := "map $http_cookie $rproxy_7_session {\n  default 0;\n  \"" + sessionPattern(c.Cache.Cookies) + "\" 1;\n}\n"
		if len(c.Cache.Cookies) > 0 {
			skip += " $rproxy_7_session"
			if strings.Count(text, session) != 1 || strings.Index(text, session) > strings.Index(text, "\nserver {") {
				t.Errorf("%s : table des cookies de session absente, en double ou hors du niveau du fichier", name)
			}
		} else if strings.Contains(text, "$http_cookie") || strings.Contains(text, "_session") {
			t.Errorf("%s : table des cookies de session écrite sans cookie", name)
		}
		s := read443(t, c)
		blocks := append([]*locBlock{}, s.order...)
		for _, l := range s.named {
			blocks = append(blocks, l)
		}
		keeping := 0
		for _, l := range blocks {
			body := strings.Join(l.body, "\n")
			if l.cached() == "" {
				if strings.Contains(body, "cache") {
					t.Errorf("%s, règle %q : directive de cache dans une location qui ne garde rien\n%s", name, l.rule, body)
				}
				continue
			}
			keeping++
			for _, line := range []string{
				"proxy_cache {{proxy_cache_zone}};",
				`proxy_cache_key "$scheme$host$request_uri";`,
				"proxy_cache_bypass " + skip + ";",
				"proxy_no_cache " + skip + " $wpanel_proxy_cache_bad_status;",
				"proxy_cache_lock on;",
				`add_header X-Content-Type-Options "nosniff" always;`,
				`add_header Referrer-Policy "strict-origin-when-cross-origin" always;`,
			} {
				if !l.has(line) {
					t.Errorf("%s, règle %q : ligne absente : %s\n%s", name, l.rule, line, body)
				}
			}
			if got := l.has("proxy_cache_use_stale error timeout http_500 http_502 http_503 http_504;"); got != c.Cache.Stale || strings.Contains(body, "use_stale") != c.Cache.Stale {
				t.Errorf("%s, règle %q : réponse périmée servie = %v, %v attendu", name, l.rule, got, c.Cache.Stale)
			}
			// Un seul en-tête de chaque nom : ceux de sécurité sont répétés sauf celui que la règle
			// fixe ; l'état du cache est celui de nginx, sauf si la règle fixe le sien.
			for _, h := range []string{"X-Frame-Options", "X-Cache-Status", "X-Content-Type-Options", "Referrer-Policy"} {
				if n := strings.Count(body, "add_header "+h+" "); n != 1 {
					t.Errorf("%s, règle %q : en-tête %s écrit %d fois\n%s", name, l.rule, h, n, body)
				}
			}
			for _, forbidden := range []string{"proxy_buffering off", "grpc_pass"} {
				if strings.Contains(body, forbidden) {
					t.Errorf("%s, règle %q : %q dans une location qui garde des réponses", name, l.rule, forbidden)
				}
			}
		}
		if keeping == 0 {
			t.Errorf("%s : aucune location ne garde de réponses", name)
		}
	}
	// Une règle qui fixe elle-même X-Cache-Status garde le sien ; les autres reçoivent l'état de nginx.
	s := read443(t, cacheVectors(t)["cache-headers"])
	_, docs := s.rule("www.example.com", "/docs/x")
	_, static := s.rule("www.example.com", "/static/x")
	if !docs.has(`add_header X-Cache-Status "docs" always;`) || docs.has("add_header X-Cache-Status $upstream_cache_status always;") ||
		!static.has("add_header X-Cache-Status $upstream_cache_status always;") || !static.has(`add_header X-Frame-Options "DENY" always;`) || static.has(`add_header X-Frame-Options "SAMEORIGIN" always;`) {
		t.Errorf("en-têtes d'une location qui garde des réponses :\n%s\n---\n%s", strings.Join(docs.body, "\n"), strings.Join(static.body, "\n"))
	}
	// La location d'une règle de cache sert la règle de routage au préfixe le plus long, avec sa
	// réécriture : « /static » sous la règle « / » qui remplace « / » par « /app/ ».
	if got := sent(t, static, "/static/x.css"); got != "/app/static/x.css" {
		t.Errorf("chemin envoyé depuis la location d'une règle de cache : %q", got)
	}
}

// G-494 : le cache vaut pour HTTP et WebSocket, jamais pour un flux SSE ni un appel gRPC.
func TestCacheablePresets(t *testing.T) {
	want := map[string]bool{PresetHTTP: true, PresetWebSocket: true, PresetSSE: false, PresetGRPC: false}
	for p := range presets {
		if w, known := want[p]; !known || Cacheable(p) != w {
			t.Errorf("préréglage %s : gardé = %v", p, Cacheable(p))
		}
	}
	// Une règle WebSocket gardée laisse passer les connexions : les en-têtes de la connexion et son
	// délai restent, et une demande de WebSocket ne lit ni n'écrit le cache.
	c := cached(&Cache{Enabled: true, Rules: []CacheRule{{Path: "/", Duration: 3600}}, Cookies: DefaultSessionCookies, Stale: true})
	c.Rules[0].Preset = PresetWebSocket
	text, err := Render(c, vectorSite)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"proxy_set_header Upgrade $http_upgrade;", "proxy_set_header Connection $wpanel_connection;", "proxy_read_timeout 3600s;",
		"proxy_cache {{proxy_cache_zone}};", "proxy_cache_bypass $wpanel_cache_skip_request $http_upgrade ", "proxy_no_cache $wpanel_cache_skip_request $http_upgrade "} {
		if !strings.Contains(text, line) {
			t.Errorf("règle WebSocket gardée : %q absent\n%s", line, text)
		}
	}
}

// Une règle de cache garde quelque chose quand, à un chemin au moins où elle vaut, un domaine est
// servi par une règle de routage que le cache traite (Cacheable). L'onglet signale les autres
// « sans effet ».
func TestCacheRuleKeeps(t *testing.T) {
	keep := Rewrite{Mode: RewriteKeep}
	k := func() *Cache {
		return &Cache{Enabled: true, Rules: []CacheRule{{Path: "/", Duration: 60}, {Path: "/static", Duration: 3600}, {Path: "/ws", Duration: 60}}, Cookies: DefaultSessionCookies, Stale: true}
	}
	at := func(c *Config, path string) int {
		t.Helper()
		for i, r := range c.Cache.Rules {
			if r.Path == path {
				return i
			}
		}
		t.Fatalf("règle de cache %s absente", path)
		return -1
	}
	// Règle par défaut en WebSocket (site à son premier réglage) : tout est gardé (G-494).
	c := cached(k())
	c.Rules[0].Preset = PresetWebSocket
	for _, path := range []string{"/", "/static", "/ws"} {
		if !c.CacheRuleKeeps(at(c, path)) {
			t.Errorf("règle par défaut en WebSocket, règle %s : annoncée sans effet", path)
		}
	}
	for _, stream := range []string{PresetSSE, PresetGRPC} {
		// Tout en HTTP, sauf « /ws » : seule sa règle de cache est sans effet.
		c = cached(k(), Rule{Path: "/ws", Group: "g1", Preset: stream, Rewrite: keep})
		for path, want := range map[string]bool{"/": true, "/static": true, "/ws": false} {
			if got := c.CacheRuleKeeps(at(c, path)); got != want {
				t.Errorf("tout en HTTP sauf /ws en %s, règle %s : garde = %v", stream, path, got)
			}
		}
		// Règle par défaut en flux : rien n'est gardé, sauf sous une règle HTTP.
		c = cached(k())
		c.Rules[0].Preset = stream
		for _, path := range []string{"/", "/static", "/ws"} {
			if c.CacheRuleKeeps(at(c, path)) {
				t.Errorf("règle par défaut en %s, règle %s : annoncée gardée", stream, path)
			}
		}
		c = cached(k(), Rule{Path: "/api", Group: "g1", Preset: PresetHTTP, Rewrite: keep}, Rule{Path: "/static/img", Group: "g1", Preset: PresetHTTP, Rewrite: keep})
		c.Rules[0].Preset = stream
		for path, want := range map[string]bool{"/": true, "/static": true, "/ws": false} {
			if got := c.CacheRuleKeeps(at(c, path)); got != want {
				t.Errorf("règles HTTP sous une règle par défaut en %s, règle %s : garde = %v", stream, path, got)
			}
		}
	}
	// Un domaine servi en HTTP suffit : la règle garde ses réponses, pas celles des autres.
	c = cached(k(), Rule{Domain: "api.example.com", Path: "/", Group: "g1", Preset: PresetHTTP, Rewrite: keep})
	c.Rules[0].Preset = PresetSSE
	if !c.CacheRuleKeeps(at(c, "/")) || !c.CacheRuleKeeps(at(c, "/static")) {
		t.Error("un domaine servi en HTTP : règles annoncées sans effet")
	}
	// Ce que dit la fonction est ce que le rendu écrit : une règle sans effet n'a aucune durée dans le vhost.
	text, err := Render(c, vectorSite)
	if err != nil || !strings.Contains(text, "proxy_cache_valid 200 301 308 1m;") || !strings.Contains(text, "proxy_cache_valid 200 301 308 1h;") {
		t.Errorf("rendu d'un domaine servi en HTTP (%v)\n%s", err, text)
	}
	// Cache coupé, préfixe exclu : rien.
	c = cached(k())
	c.Cache.Enabled = false
	if c.CacheRuleKeeps(0) {
		t.Error("cache coupé : règle annoncée gardée")
	}
}

// Les variables « $wpanel_… » qu'un vhost rendu cite sont celles de conf.d/w3panel.conf, livré
// par le paquet : nginx refuserait un vhost qui en nomme une autre. La table des erreurs du
// backend ne sert qu'à l'écriture du cache : à la lecture, aucun backend n'a encore répondu, et
// elle contournerait le cache à chaque requête.
func TestRenderedVariablesAreDeclared(t *testing.T) {
	raw, err := os.ReadFile("../../packaging/system/nginx-w3panel.conf")
	if err != nil {
		t.Fatal(err)
	}
	conf := string(raw)
	used := map[string]bool{}
	for name, c := range vectors(t) {
		text, err := Render(c, vectorSite)
		if err != nil {
			t.Fatalf("%s : %v", name, err)
		}
		for _, v := range regexp.MustCompile(`\$wpanel_[a-z_]+`).FindAllString(text, -1) {
			used[v] = true
		}
		for _, line := range strings.Split(text, "\n") {
			if strings.Contains(line, cacheBadStatus) && !strings.HasPrefix(strings.TrimSpace(line), "proxy_no_cache ") {
				t.Errorf("%s : %s hors de proxy_no_cache : %s", name, cacheBadStatus, line)
			}
		}
	}
	for _, want := range []string{"$wpanel_cache_skip_request", cacheBadStatus, "$wpanel_connection"} {
		if !used[want] {
			t.Errorf("%s n'est cité par aucun vecteur", want)
		}
	}
	for v := range used {
		if !regexp.MustCompile(`(?m)^(map|geo) .*` + regexp.QuoteMeta(v) + ` \{$`).MatchString(conf) {
			t.Errorf("%s n'est pas déclaré dans packaging/system/nginx-w3panel.conf", v)
		}
	}
	// Une erreur du backend, seule ou après une requête rejouée ; jamais un autre code.
	m := regexp.MustCompile(`(?s)map \$upstream_status \` + cacheBadStatus + ` \{\n  default 0;\n  "~([^"]+)" 1;\n\}`).FindStringSubmatch(conf)
	if m == nil {
		t.Fatal("table des erreurs du backend absente ou changée")
	}
	re := regexp.MustCompile(m[1])
	for status, want := range map[string]bool{"500": true, "502": true, "503": true, "504": true, "599": true, "502, 503": true, "200, 500": true, "200 : 500": true,
		"200": false, "301": false, "404": false, "502, 200": false, "500, 504, 200": false, "-": false, "": false, "1500": false, "2500": false, "5000": false, "150": false} {
		if re.MatchString(status) != want {
			t.Errorf("code %q : erreur du backend = %v", status, !want)
		}
	}
}

// Activé sans règle, le cache ne garde rien : le vhost est celui du même document sans cache, et
// la zone du site est pourtant demandée au cœur (siteproxy.Service), prête pour la première règle.
func TestRenderCacheWithoutRuleKeepsNothing(t *testing.T) {
	sse := Rule{Path: "/events", Group: "g1", Preset: PresetSSE, Rewrite: Rewrite{Mode: RewriteKeep}}
	for _, tc := range []struct {
		name  string
		cache *Cache
		rules []Rule
	}{
		{"activé sans règle", &Cache{Enabled: true, Exclude: []string{"/admin"}, Cookies: DefaultSessionCookies, Stale: true}, nil},
		{"coupé avec des règles", &Cache{Rules: []CacheRule{{Path: "/", Duration: 60}}, Cookies: DefaultSessionCookies, Stale: true}, nil},
		{"règle servie par un flux SSE", &Cache{Enabled: true, Rules: []CacheRule{{Path: "/events", Duration: 60}}, Cookies: DefaultSessionCookies, Stale: true}, []Rule{sse}},
	} {
		plain, err := Render(cached(nil, tc.rules...), vectorSite)
		if err != nil {
			t.Fatalf("%s : %v", tc.name, err)
		}
		got, err := Render(cached(tc.cache, tc.rules...), vectorSite)
		if err != nil || got != plain {
			t.Errorf("%s : vhost différent de celui du document sans cache (%v)\n%s", tc.name, err, got)
		}
	}
}

// Expression des cookies de session, telle que nginx la lit (sans la casse) : un cookie dont le
// nom commence par un des noms, en tête de l'en-tête ou après un autre cookie. Un nom contenu
// dans un autre nom ou dans une valeur ne compte pas, et le point d'un nom ne vaut que pour un
// point.
func TestSessionPattern(t *testing.T) {
	p := sessionPattern(DefaultSessionCookies)
	if p != `~*(^|[; ])(JSESSIONID|PHPSESSID|connect\.sid|laravel_session|sessionid|wordpress_logged_in_)` {
		t.Fatalf("expression : %s", p)
	}
	if strings.ContainsAny(p, "\"{}$") {
		t.Fatalf("l'expression fermerait sa chaîne ou nommerait une variable : %s", p)
	}
	re := regexp.MustCompile("(?i)" + strings.TrimPrefix(p, "~*"))
	for header, want := range map[string]bool{
		"PHPSESSID=abc":                       true,
		"lang=fr; PHPSESSID=abc":              true,
		"lang=fr;PHPSESSID=abc":               true,
		"phpsessid=abc":                       true,
		"connect.sid=s%3Aabc":                 true,
		"a=1; wordpress_logged_in_5f2c=admin": true,
		"sessionid=1; csrftoken=2":            true,
		"JSESSIONID=1":                        true,
		"laravel_session=1":                   true,
		"":                                    false,
		"lang=fr; theme=dark":                 false,
		"myPHPSESSID=abc":                     false,
		"connectXsid=1":                       false,
		"x=PHPSESSID":                         false,
		"_ga=GA1.2.1; _gid=GA1.2.2":           false,
		"wordpress_test_cookie=WP+Cookie":     false,
	} {
		if got := re.MatchString(header); got != want {
			t.Errorf("Cookie: %s : session = %v, %v attendu", header, got, want)
		}
	}
}

// Répartition des états du cache sur des lignes du journal : les lignes sans état ne comptent
// pas dans les parts ; un état inconnu du module est montré à part plutôt que perdu.
func TestCacheStatsOf(t *testing.T) {
	var entries []Entry
	add := func(state string, n int) {
		for i := 0; i < n; i++ {
			entries = append(entries, Entry{Cache: state})
		}
	}
	add("HIT", 13)
	add("MISS", 4)
	add("BYPASS", 2)
	add("STALE", 1)
	add("", 30)
	st := CacheStatsOf(entries)
	if st.Read != 50 || st.Handled != 20 || len(st.Shares) != len(CacheStates) {
		t.Fatalf("lues %d, passées par le cache %d, %d états", st.Read, st.Handled, len(st.Shares))
	}
	want := map[string][2]int{"HIT": {13, 65}, "MISS": {4, 20}, "BYPASS": {2, 10}, "EXPIRED": {0, 0}, "STALE": {1, 5}}
	for i, sh := range st.Shares {
		if sh.State != CacheStates[i] || [2]int{sh.Count, sh.Percent} != want[sh.State] {
			t.Errorf("%s : %d requêtes, %d %%", sh.State, sh.Count, sh.Percent)
		}
	}
	add("REVALIDATED", 1)
	add("UPDATING", 2)
	st = CacheStatsOf(entries)
	last := st.Shares[len(st.Shares)-1]
	if st.Handled != 23 || len(st.Shares) != len(CacheStates)+1 || last.State != "OTHER" || last.Count != 3 || last.Percent != 13 {
		t.Errorf("états inconnus : %+v", st)
	}
	// Part arrondie au plus proche : 1 sur 3 fait 33 %, 2 sur 3 font 67 %.
	st = CacheStatsOf([]Entry{{Cache: "HIT"}, {Cache: "HIT"}, {Cache: "MISS"}})
	if st.Shares[0].Percent != 67 || st.Shares[1].Percent != 33 {
		t.Errorf("arrondi : %+v", st.Shares)
	}
	// Aucune requête passée par le cache : tout à zéro, sans division.
	st = CacheStatsOf([]Entry{{}, {}})
	if st.Read != 2 || st.Handled != 0 || len(st.Shares) != len(CacheStates) || st.Shares[0].Percent != 0 {
		t.Errorf("sans requête gardée : %+v", st)
	}
	if st = CacheStatsOf(nil); st.Read != 0 || st.Handled != 0 {
		t.Errorf("journal vide : %+v", st)
	}
}

// Lignes réelles, écrites par nginx 1.28.3 pendant l'essai du cache (1er janv. 2027,
// testdata/access-cache.log), avec le vhost rendu pour le document testdata/cache-trial.json :
// réponses gardées puis servies, contournements (cookie de session, Authorization, demande de
// WebSocket), adresses hors du cache (sans règle, préfixe exclu, POST, règle en WebSocket),
// réponses périmées servies backend en erreur puis arrêté, purge d'adresses puis du site. La
// répartition qu'en tire W3Panel est celle que l'essai a constatée.
func TestCacheStatsOfRealAccessLog(t *testing.T) {
	raw, err := os.ReadFile("testdata/access-cache.log")
	if err != nil {
		t.Fatal(err)
	}
	entries := ParseAccessLog(string(raw))
	if want := strings.Count(string(raw), "\n"); len(entries) != want || want != 71 {
		t.Fatalf("%d lignes lues sur %d", len(entries), want)
	}
	st := CacheStatsOf(entries)
	if st.Read != 71 || st.Handled != 59 {
		t.Errorf("lues %d, traitées par le cache %d", st.Read, st.Handled)
	}
	want := []CacheShare{{"HIT", 20, 34}, {"MISS", 30, 51}, {"BYPASS", 6, 10}, {"EXPIRED", 1, 2}, {"STALE", 2, 3}}
	if len(st.Shares) != len(want) {
		t.Fatalf("parts : %+v", st.Shares)
	}
	for i, sh := range st.Shares {
		if sh != want[i] {
			t.Errorf("part %d : %+v, %+v attendue", i, sh, want[i])
		}
	}
	for _, e := range entries {
		switch e.Cache {
		case "HIT":
			// Servie du cache : aucun backend joint.
			if len(e.Attempts) != 0 || e.Status >= 500 {
				t.Errorf("réponse servie du cache : %+v", e)
			}
		case "STALE":
			// Critère du lot : backend en erreur ou arrêté, le visiteur reçoit la réponse gardée.
			if e.Status != 200 || len(e.Attempts) != 1 || (e.Attempts[0].Status != 500 && e.Attempts[0].Status != 502) {
				t.Errorf("réponse périmée : %+v", e)
			}
		case "":
			// Hors du cache : toujours demandée à un backend.
			if len(e.Attempts) == 0 {
				t.Errorf("requête hors du cache sans backend : %+v", e)
			}
		}
	}
}

// Adresse à retirer du cache : un chemin vaut pour tous les noms du site, une adresse complète
// pour le sien seulement, qui doit être un nom du site. Le chemin rendu est celui que le
// navigateur envoie : arguments gardés, fragment retiré.
func TestPurgeTarget(t *testing.T) {
	names := []string{"www.example.com", "app.example.net"}
	for raw, want := range map[string]struct {
		hosts string
		path  string
	}{
		"/static/app.css":                      {"www.example.com,app.example.net", "/static/app.css"},
		"/":                                    {"www.example.com,app.example.net", "/"},
		"/search?q=a&p=2":                      {"www.example.com,app.example.net", "/search?q=a&p=2"},
		"/a%20b":                               {"www.example.com,app.example.net", "/a%20b"},
		"https://www.example.com/static/a.css": {"www.example.com", "/static/a.css"},
		"https://WWW.Example.com/static/a.css?v=3":   {"www.example.com", "/static/a.css?v=3"},
		"http://app.example.net/x#top":               {"app.example.net", "/x"},
		"https://app.example.net":                    {"app.example.net", "/"},
		"https://www.example.com:443/static/a.css":   {"www.example.com", "/static/a.css"},
		"https://www.example.com/a b":                {"www.example.com", "/a%20b"},
		"https://www.example.com/caf%C3%A9?x=%C3%A9": {"www.example.com", "/caf%C3%A9?x=%C3%A9"},
	} {
		hosts, path, err := PurgeTarget(raw, names)
		if err != nil || strings.Join(hosts, ",") != want.hosts || path != want.path {
			t.Errorf("%s : %v %q %v, %s %q attendu", raw, hosts, path, err, want.hosts, want.path)
		}
		if strings.ContainsAny(path, " \t\n#") {
			t.Errorf("%s : chemin %q avec un espace ou un fragment", raw, path)
		}
	}
	for raw, msg := range map[string]string{
		"static/app.css":                    MsgPurgeAddress,
		"www.example.com/static/app.css":    MsgPurgeAddress,
		"ftp://www.example.com/a":           MsgPurgeAddress,
		"https:///a":                        MsgPurgeAddress,
		"https://user@www.example.com/a":    MsgPurgeAddress,
		"https://other.example.org/a":       MsgPurgeHost,
		"https://www.example.com.evil.io/a": MsgPurgeHost,
		"https://example.com/a":             MsgPurgeHost,
	} {
		_, _, err := PurgeTarget(raw, names)
		var pe *Error
		if !errors.As(err, &pe) || pe.Message != msg {
			t.Errorf("%s : %v, refus attendu (%s)", raw, err, msg)
		}
	}
}
