package panel

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"w3panel/internal/proxyconf"
	"w3panel/internal/siteproxy"
	"w3panel/internal/system"
	"w3panel/internal/vhost"
)

// G-483 (lot P3) : les formulaires de l'onglet Cache dans le vrai panneau, jusqu'au vhost et à la
// zone écrits par le cœur. Outils du banc dans module_test.go et routing_test.go.

const (
	cacheSite = "www.example.test"
	cacheTab  = "/site/" + cacheSite + "/reverse-proxy/cache"
	// Commandes de root d'un vhost mis en service, et d'une réécriture des zones de nginx.
	vhostCmds = "écriture de exwww01.conf | nginx -t | systemctl reload nginx"
	zonesCmd  = "zones du cache de pages"
	zoneCmds  = zonesCmd + " | systemctl reload nginx"
)

// cacheBench : reverse proxy configuré « www.example.test » (compte exwww01), avec un domaine associé servi.
// Sa règle par défaut passe en préréglage HTTP ; celle d'un site à son premier réglage est en
// WebSocket (TestCacheOnANewSite).
func cacheBench(t *testing.T) (*proxyBench, int64, *http.Client) {
	t.Helper()
	b := proxySetup(t)
	id := b.taken(cacheSite, "exwww01", "http://192.0.2.10:8080")
	b.alias(id, "app.example.test", false)
	c := mustLoad(t, b, id).Config.Clone()
	c.Rules[0].Preset = proxyconf.PresetHTTP
	if err := b.svc.Save(context.Background(), id, "admin", c); err != nil {
		t.Fatal(err)
	}
	return b, id, b.login("admin")
}

func cacheRule(key, path string, duration int) url.Values {
	return url.Values{"key": {key}, "path": {path}, "duration": {strconv.Itoa(duration)}}
}

// zone : ligne de la zone du site dans la base du cœur (taille 0 : celle du serveur).
func (b *proxyBench) zone(id int64) (found bool, size int) {
	b.t.Helper()
	var n sql.NullInt64
	err := b.db.QueryRow(`SELECT size_mib FROM w3panel_site_proxy_cache WHERE site_id = ?`, id).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return false, 0
	}
	if err != nil {
		b.t.Fatal(err)
	}
	return true, int(n.Int64)
}

// zonesSent : ce que chaque commande « cache zones » lancée depuis le dernier Reset a reçu.
func (b *proxyBench) zonesSent() []string {
	var out []string
	for _, c := range b.run.Snapshot() {
		if c.Name == zonesCmd {
			out = append(out, string(c.Stdin))
		}
	}
	return out
}

// purges : arguments de chaque commande « cache purge » lancée depuis le dernier Reset.
func (b *proxyBench) purges() []string {
	var out []string
	for _, c := range b.run.Snapshot() {
		if c.Program == system.ProgRoot && len(c.Args) >= 2 && c.Args[0] == "cache" && c.Args[1] == "purge" {
			out = append(out, strings.Join(c.Args[2:], " "))
		}
	}
	return out
}

// enableCache active le cache par le formulaire.
func (b *proxyBench) enableCache(c *http.Client) {
	b.t.Helper()
	code, body := b.send(c, cacheSite, "cache", "", url.Values{"enabled": {"1"}})
	b.saved("activation du cache", code, body, cacheSite, "cache")
}

// Critères du lot P3, du formulaire au vhost : le cache est coupé au départ ; une règle
// enregistrée cache coupé n'écrit rien ; l'activation déclare la zone du site avant le vhost qui
// la cite ; règles, exclusions et réglages s'écrivent dans le vhost ; la taille change la zone ;
// couper le cache retire la zone après le vhost qui ne la cite plus, et garde les réglages.
func TestCacheForms(t *testing.T) {
	b, id, admin := cacheBench(t)
	zone := vhost.CacheZoneName("exwww01")
	session := fmt.Sprintf("$rproxy_%d_session", id)

	// Au départ : coupé, pas de règle. L'onglet ne montre que le formulaire qui active le cache avec sa
	// première règle, et les réglages par défaut : ni liste vide, ni état, ni purge, ni exclusions (G-494).
	_, page := b.get(admin, cacheTab)
	for want, ok := range map[string]bool{`data-rproxy-cache="off"`: true, `data-rproxy-cache-toggle="on"`: true, "data-rproxy-cache-setup": true, `name="exclude"`: true,
		"data-rproxy-cache-rules>": false, "data-rproxy-cache-rule-form": false, "data-rproxy-cache-exclude>": false,
		`<option value="3600" selected`: true, "data-rproxy-cache-status": false, "data-rproxy-cache-purge": false,
		"data-rproxy-cache-settings": true, ">JSESSIONID\nPHPSESSID\nconnect.sid\nlaravel_session\nsessionid\nwordpress_logged_in_</textarea>": true,
		`placeholder="256"`: true, `name="stale" value="1" checked`: true, "data-rproxy-cache-never": true} {
		if strings.Contains(page, want) != ok {
			t.Errorf("onglet au départ : %q présent = %v", want, !ok)
		}
	}
	if found, _ := b.zone(id); found {
		t.Fatal("zone de cache avant toute activation")
	}

	// Règle enregistrée cache coupé : gardée dans le document, rien dans le vhost, aucune zone.
	b.run.Reset()
	code, body := b.send(admin, cacheSite, "cache", "/rule", cacheRule("", "/static/", 3600))
	b.saved("règle, cache coupé", code, body, cacheSite, "cache")
	st := b.state(id)
	if strings.Contains(st.file, "proxy_cache") || strings.Contains(st.file, "X-Cache-Status") || strings.Contains(st.template, vhost.ProxyCacheZoneToken) {
		t.Error("cache coupé : directives de cache dans le vhost")
	}
	if got := b.commands(); got != vhostCmds {
		t.Errorf("règle, cache coupé : commandes %q", got)
	}
	if found, _ := b.zone(id); found {
		t.Error("règle, cache coupé : zone déclarée")
	}
	if k := mustLoad(t, b, id).Config.Cache; k == nil || k.Enabled || len(k.Rules) != 1 || k.Rules[0] != (proxyconf.CacheRule{Path: "/static", Duration: 3600}) || !k.Stale || len(k.Cookies) != len(proxyconf.DefaultSessionCookies) {
		t.Fatalf("document, cache coupé : %+v", k)
	}

	// Activation : la zone d'abord (nginx refuse un vhost qui cite une zone inconnue), puis le vhost.
	b.run.Reset()
	b.enableCache(admin)
	if got := b.commands(); got != zoneCmds+" | "+vhostCmds {
		t.Errorf("activation : commandes %q", got)
	}
	if got := b.zonesSent(); len(got) != 1 || got[0] != "exwww01 - 256 - proxy\n" {
		t.Errorf("activation : zones envoyées à root %q", got)
	}
	if found, size := b.zone(id); !found || size != 0 {
		t.Errorf("activation : ligne de la zone %v, taille %d", found, size)
	}
	st = b.state(id)
	for _, want := range []string{"location ~ ^/static(/|$) {", "    proxy_cache " + zone + ";\n", `proxy_cache_key "$scheme$host$request_uri";`, "proxy_cache_valid 200 301 308 1h;",
		"proxy_cache_bypass $wpanel_cache_skip_request $http_upgrade " + session + ";", "proxy_no_cache $wpanel_cache_skip_request $http_upgrade " + session + " $wpanel_proxy_cache_bad_status;",
		"proxy_cache_use_stale error timeout http_500 http_502 http_503 http_504;", "proxy_cache_lock on;", "add_header X-Cache-Status $upstream_cache_status always;",
		"map $http_cookie " + session + " {\n  default 0;\n  \"~*(^|[; ])(JSESSIONID|PHPSESSID|connect\\.sid|laravel_session|sessionid|wordpress_logged_in_)\" 1;\n}\n"} {
		if !strings.Contains(st.file, want) {
			t.Errorf("activation : %q absent du vhost", want)
		}
	}
	// Une seule location garde des réponses ; le module écrit un jeton, jamais le nom de la zone.
	if strings.Count(st.file, "proxy_cache "+zone+";") != 1 || strings.Contains(st.file, "{{") || strings.Contains(st.file, "proxy_ignore_headers") ||
		!strings.Contains(st.template, "proxy_cache "+vhost.ProxyCacheZoneToken+";") || strings.Contains(st.template, zone) {
		t.Errorf("activation : vhost ou modèle inattendu\n%s", st.file)
	}
	if st.file != vhost.Render(st.template, b.vhostSite(id))+"\n" {
		t.Error("activation : le fichier en service n'est pas le rendu du modèle")
	}

	// L'onglet, cache activé : état lu dans le journal (illisible ici), purge, règle en place.
	_, page = b.get(admin, cacheTab)
	for want, ok := range map[string]bool{`data-rproxy-cache="on"`: true, `data-rproxy-cache-toggle="off"`: true, `data-rproxy-cache-rule="/static"`: true,
		"data-rproxy-cache-status": true, "data-rproxy-log-unread": true, "data-rproxy-cache-purge": true, "data-rproxy-purge-all": true,
		"data-rproxy-cache-setup": false, "data-rproxy-cache-no-exclude": true, "data-rproxy-cache-rule-form": false, `href="` + cacheTab + `?add=rule" data-dialog-load="cache-rule-form" data-rproxy-add-cache-rule`: true,
		"data-rproxy-cache-no-rule": false, "data-rproxy-cache-forced": false, `href="` + cacheTab + `?rule=%2Fstatic" `: true, `data-dialog-load="cache-rule-form" data-rproxy-edit-cache-rule`: true} {
		if strings.Contains(page, want) != ok {
			t.Errorf("onglet, cache activé : %q présent = %v", want, !ok)
		}
	}

	// Modification d'une règle : autre chemin, un jour, durée imposée. La zone ne change pas.
	_, page = b.get(admin, cacheTab+"?rule=%2Fstatic")
	form := page[strings.Index(page, `data-rproxy-cache-rule-form=`):]
	if !strings.Contains(page, `<dialog id="cache-rule-form" aria-labelledby="cache-rule-form-title" data-dialog-show data-rproxy-cache-rule-form="edit"`) {
		t.Error("modification d'une règle : le formulaire n'est pas une fenêtre ouverte")
	}
	for _, want := range []string{`data-rproxy-cache-rule-form="edit"`, `name="key" value="/static"`, `name="path" value="/static"`, `<option value="3600" selected`} {
		if !strings.Contains(form, want) {
			t.Errorf("formulaire de modification d'une règle : %q absent", want)
		}
	}
	if _, page = b.get(admin, cacheTab+"?rule=%2Fnope"); strings.Contains(page, "data-rproxy-cache-rule-form") {
		t.Error("règle inconnue : formulaire ouvert")
	}
	if _, page = b.get(admin, cacheTab+"?add=rule"); !strings.Contains(page, `data-rproxy-cache-rule-form="add"`) || !strings.Contains(page, `<option value="3600" selected`) {
		t.Error("ajout d'une règle : formulaire absent")
	}
	b.run.Reset()
	code, body = b.send(admin, cacheSite, "cache", "/rule", with(cacheRule("/static", "/assets", 86400), "force", "1"))
	b.saved("règle modifiée", code, body, cacheSite, "cache")
	if got := b.commands(); got != vhostCmds {
		t.Errorf("règle modifiée : commandes %q", got)
	}
	st = b.state(id)
	for want, ok := range map[string]bool{"location ~ ^/assets(/|$) {": true, "proxy_cache_valid 200 301 308 1d;": true, "proxy_ignore_headers X-Accel-Expires Expires Cache-Control;": true,
		"^/static(/|$)": false, "proxy_cache_valid 200 301 308 1h;": false, "Set-Cookie": false} {
		if strings.Contains(st.file, want) != ok {
			t.Errorf("règle modifiée : %q présent dans le vhost = %v", want, !ok)
		}
	}
	_, page = b.get(admin, cacheTab)
	if !strings.Contains(page, "data-rproxy-cache-forced") || !strings.Contains(page, `data-rproxy-cache-rule="/assets"`) {
		t.Error("règle modifiée : durée imposée absente de la liste")
	}
	if _, page = b.get(admin, cacheTab+"?rule=%2Fassets"); !strings.Contains(page, `name="force" value="1" checked`) || !strings.Contains(page[strings.Index(page, `data-rproxy-cache-rule-form=`):], "data-rproxy-advanced open") {
		t.Error("règle à durée imposée : option avancée fermée dans le formulaire")
	}

	// Tout le site, cinq minutes ; « /admin » exclu : sa location ne garde rien.
	code, body = b.send(admin, cacheSite, "cache", "/rule", cacheRule("", "/", 300))
	b.saved("règle de tout le site", code, body, cacheSite, "cache")
	code, body = b.send(admin, cacheSite, "cache", "/exclude", url.Values{"path": {"/admin/"}})
	b.saved("exclusion", code, body, cacheSite, "cache")
	st = b.state(id)
	if strings.Count(st.file, "proxy_cache "+zone+";") != 2 || !strings.Contains(st.file, "proxy_cache_valid 200 301 308 5m;") {
		t.Errorf("tout le site : deux locations gardent des réponses attendues\n%s", st.file)
	}
	admin443 := st.file[strings.Index(st.file, "location ~ ^/admin(/|$) {"):]
	admin443 = admin443[:strings.Index(admin443, "\n  }")]
	if !strings.Contains(st.file, "location ~ ^/admin(/|$) {") || strings.Contains(admin443, "proxy_cache") || strings.Contains(admin443, "X-Cache-Status") || !strings.Contains(admin443, "proxy_pass http://192.0.2.10:8080;") {
		t.Errorf("préfixe exclu : location attendue sans cache\n%s", admin443)
	}
	if _, page = b.get(admin, cacheTab); !strings.Contains(page, `data-rproxy-cache-excluded="/admin"`) || strings.Contains(page, "data-rproxy-cache-no-exclude") {
		t.Error("préfixe exclu absent de l'onglet")
	}
	code, body = b.send(admin, cacheSite, "cache", "/exclude/delete", url.Values{"path": {"/admin"}})
	b.saved("exclusion retirée", code, body, cacheSite, "cache")
	if st = b.state(id); strings.Contains(st.file, "^/admin(/|$)") {
		t.Error("exclusion retirée : sa location reste dans le vhost")
	}

	// Réglages avancés : cookies saisis (lignes, virgule, doublon), réponse périmée coupée, taille.
	// La taille change la zone : réécrite avant le vhost.
	b.run.Reset()
	code, body = b.send(admin, cacheSite, "cache", "/settings", url.Values{"cookies": {"PHPSESSID\r\nmy.session, other_cookie\nPHPSESSID\n"}, "size": {" 64 "}})
	b.saved("réglages", code, body, cacheSite, "cache")
	if got := b.commands(); got != zoneCmds+" | "+vhostCmds {
		t.Errorf("réglages : commandes %q", got)
	}
	if got := b.zonesSent(); len(got) != 1 || got[0] != "exwww01 - 64 - proxy\n" {
		t.Errorf("réglages : zones envoyées à root %q", got)
	}
	if found, size := b.zone(id); !found || size != 64 {
		t.Errorf("réglages : ligne de la zone %v, taille %d", found, size)
	}
	st = b.state(id)
	if !strings.Contains(st.file, `"~*(^|[; ])(PHPSESSID|my\.session|other_cookie)" 1;`) || strings.Contains(st.file, "proxy_cache_use_stale") || strings.Contains(st.file, "JSESSIONID") {
		t.Errorf("réglages : cookies ou réponse périmée inattendus dans le vhost\n%s", st.file)
	}
	if k := mustLoad(t, b, id).Config.Cache; k.Stale || k.SizeMiB != 64 || strings.Join(k.Cookies, ",") != "PHPSESSID,my.session,other_cookie" {
		t.Errorf("réglages : document %+v", k)
	}
	_, page = b.get(admin, cacheTab)
	settings := page[strings.Index(page, "data-rproxy-cache-settings"):]
	for want, ok := range map[string]bool{"data-rproxy-advanced open": true, `name="size" value="64"`: true, `name="stale" value="1" checked`: false, ">PHPSESSID\nmy.session\nother_cookie</textarea>": true} {
		if strings.Contains(settings, want) != ok {
			t.Errorf("réglages dans l'onglet : %q présent = %v", want, !ok)
		}
	}
	// Sans cookie de session : plus de variable, la liste vide est un choix gardé.
	code, body = b.send(admin, cacheSite, "cache", "/settings", url.Values{"cookies": {""}, "stale": {"1"}, "size": {"64"}})
	b.saved("sans cookie", code, body, cacheSite, "cache")
	if st = b.state(id); strings.Contains(st.file, "map $http_cookie") || strings.Contains(st.file, session) || !strings.Contains(st.file, "proxy_cache_bypass $wpanel_cache_skip_request $http_upgrade;") ||
		!strings.Contains(st.file, "proxy_cache_use_stale") {
		t.Errorf("sans cookie de session : vhost inattendu\n%s", st.file)
	}
	if k := mustLoad(t, b, id).Config.Cache; len(k.Cookies) != 0 {
		t.Errorf("sans cookie de session : %v", k.Cookies)
	}
	// Taille vidée : celle du serveur, écrite dans la zone ; la base ne garde pas de taille.
	b.run.Reset()
	code, body = b.send(admin, cacheSite, "cache", "/settings", url.Values{"cookies": {"PHPSESSID"}, "stale": {"1"}, "size": {""}})
	b.saved("taille par défaut", code, body, cacheSite, "cache")
	if got := b.zonesSent(); len(got) != 1 || got[0] != "exwww01 - 256 - proxy\n" {
		t.Errorf("taille par défaut : zones envoyées à root %q", got)
	}
	if found, size := b.zone(id); !found || size != 0 {
		t.Errorf("taille par défaut : ligne de la zone %v, taille %d", found, size)
	}

	// Retrait d'une règle.
	code, body = b.send(admin, cacheSite, "cache", "/rule/delete", url.Values{"key": {"/"}})
	b.saved("règle retirée", code, body, cacheSite, "cache")
	if st = b.state(id); strings.Count(st.file, "proxy_cache "+zone+";") != 1 || strings.Contains(st.file, " 5m;") {
		t.Error("règle retirée : encore dans le vhost")
	}

	// Coupé : le vhost qui ne cite plus la zone d'abord, puis la zone retirée avec ce qu'elle garde.
	b.run.Reset()
	code, body = b.send(admin, cacheSite, "cache", "", url.Values{"enabled": {"0"}})
	b.saved("cache coupé", code, body, cacheSite, "cache")
	if got := b.commands(); got != vhostCmds+" | "+zoneCmds {
		t.Errorf("cache coupé : commandes %q", got)
	}
	if got := b.zonesSent(); len(got) != 1 || got[0] != "" {
		t.Errorf("cache coupé : zones envoyées à root %q", got)
	}
	if found, _ := b.zone(id); found {
		t.Error("cache coupé : la ligne de la zone reste")
	}
	st = b.state(id)
	if strings.Contains(st.file, "proxy_cache") || strings.Contains(st.file, "X-Cache-Status") || strings.Contains(st.file, "map $http_cookie") || strings.Contains(st.template, vhost.ProxyCacheZoneToken) {
		t.Errorf("cache coupé : directives de cache dans le vhost\n%s", st.file)
	}
	// Les réglages attendent la prochaine activation.
	if k := mustLoad(t, b, id).Config.Cache; k == nil || k.Enabled || len(k.Rules) != 1 || k.Rules[0] != (proxyconf.CacheRule{Path: "/assets", Duration: 86400, Force: true}) || len(k.Cookies) != 1 {
		t.Errorf("cache coupé : document %+v", k)
	}
	if _, page = b.get(admin, cacheTab); !strings.Contains(page, `data-rproxy-cache="off"`) || !strings.Contains(page, `data-rproxy-cache-rule="/assets"`) || strings.Contains(page, "data-rproxy-cache-purge") {
		t.Error("cache coupé : onglet inattendu")
	}

	ev := b.events()
	for _, want := range []string{EventSiteProxyCacheRule + ` {"duration":3600,"force":false,"new":true,"path":"/static","site":"www.example.test"}`,
		EventSiteProxyCache + ` {"enabled":true,"site":"www.example.test"}`,
		EventSiteProxyCacheRule + ` {"duration":86400,"force":true,"new":false,"path":"/assets","site":"www.example.test"}`,
		EventSiteProxyCacheExclude + ` {"path":"/admin","site":"www.example.test"}`,
		EventSiteProxyCacheExcludeDelete + ` {"path":"/admin","site":"www.example.test"}`,
		EventSiteProxyCache + ` {"cookies":3,"site":"www.example.test","sizeMiB":64,"stale":false}`,
		EventSiteProxyCacheRuleDelete + ` {"path":"/","site":"www.example.test"}`,
		EventSiteProxyCache + ` {"enabled":false,"site":"www.example.test"}`} {
		if !strings.Contains(ev, want) {
			t.Errorf("journal d'audit : %q absent\n%s", want, ev)
		}
	}
}

// Refus des formulaires du cache : rien ne change (document, vhost, zone), aucune commande de
// root, et la page revient avec le message. Ce qui part vers nginx est borné : chemins, durées de
// la liste, noms de cookies, taille.
func TestCacheFormRefusals(t *testing.T) {
	b, id, admin := cacheBench(t)
	b.enableCache(admin)
	for _, f := range []struct {
		action string
		form   url.Values
	}{{"/rule", cacheRule("", "/static", 3600)}, {"/rule", cacheRule("", "/shop", 300)}, {"/exclude", url.Values{"path": {"/shop/cart"}}}} {
		code, body := b.send(admin, cacheSite, "cache", f.action, f.form)
		b.saved("départ", code, body, cacheSite, "cache")
	}
	held := b.state(id)
	b.run.Reset()

	cookies := func(raw string) url.Values { return url.Values{"cookies": {raw}, "stale": {"1"}, "size": {""}} }
	size := func(raw string) url.Values {
		return url.Values{"cookies": {"PHPSESSID"}, "stale": {"1"}, "size": {raw}}
	}
	var many []string
	for i := 0; i <= proxyconf.MaxCacheCookies; i++ {
		many = append(many, fmt.Sprintf("cookie%d", i))
	}
	for name, tc := range map[string]struct {
		action string
		form   url.Values
		want   string
	}{
		"chemin avec espace":               {"/rule", cacheRule("", "/a b", 60), proxyconf.MsgCachePath},
		"chemin avec point-virgule":        {"/rule", cacheRule("", "/a; proxy_cache_valid any 1y", 60), proxyconf.MsgCachePath},
		"chemin avec accolade":             {"/rule", cacheRule("", "/a{", 60), proxyconf.MsgCachePath},
		"chemin sans barre":                {"/rule", cacheRule("", "static", 60), proxyconf.MsgCachePath},
		"chemin vide":                      {"/rule", cacheRule("", "", 60), proxyconf.MsgCachePath},
		"chemin qui remonte":               {"/rule", cacheRule("", "/a/../b", 60), proxyconf.MsgCachePath},
		"règle en double":                  {"/rule", cacheRule("", "/static/", 60), proxyconf.MsgCacheRuleTwice},
		"modification vers un chemin pris": {"/rule", cacheRule("/shop", "/static", 60), proxyconf.MsgCacheRuleTwice},
		"durée hors de la liste":           {"/rule", cacheRule("", "/x", 120), proxyconf.MsgCacheDuration},
		"durée d'un an":                    {"/rule", cacheRule("", "/x", 31536000), proxyconf.MsgCacheDuration},
		"durée qui n'est pas un nombre":    {"/rule", with(cacheRule("", "/x", 60), "duration", "1h; proxy_cache_valid any 1y"), proxyconf.MsgCacheDuration},
		"durée vide":                       {"/rule", with(cacheRule("", "/x", 60), "duration", ""), proxyconf.MsgCacheDuration},
		"règle sous un préfixe exclu":      {"/rule", cacheRule("", "/shop/cart/items", 60), proxyconf.MsgCacheRuleExcluded},
		"règle au préfixe exclu":           {"/rule", cacheRule("", "/shop/cart", 60), proxyconf.MsgCacheRuleExcluded},
		"règle absente":                    {"/rule", cacheRule("/nope", "/x", 60), msgProxyCacheRuleGone},
		"retrait d'une règle absente":      {"/rule/delete", url.Values{"key": {"/nope"}}, msgProxyCacheRuleGone},
		"tout le site exclu":               {"/exclude", url.Values{"path": {"/"}}, proxyconf.MsgCacheExcludeRoot},
		"exclusion en double":              {"/exclude", url.Values{"path": {"/shop/cart/"}}, proxyconf.MsgCacheExcludeTwice},
		"exclusion qui couvre une règle":   {"/exclude", url.Values{"path": {"/static"}}, proxyconf.MsgCacheExcludeRule},
		"exclusion au-dessus d'une règle":  {"/exclude", url.Values{"path": {"/shop"}}, proxyconf.MsgCacheExcludeRule},
		"exclusion avec espace":            {"/exclude", url.Values{"path": {"/a b"}}, proxyconf.MsgCachePath},
		"exclusion avec point-virgule":     {"/exclude", url.Values{"path": {"/a;}"}}, proxyconf.MsgCachePath},
		"exclusion vide":                   {"/exclude", url.Values{"path": {""}}, proxyconf.MsgCachePath},
		"retrait d'une exclusion absente":  {"/exclude/delete", url.Values{"path": {"/nope"}}, msgProxyCacheExcludeGone},
		"cookie avec point-virgule":        {"/settings", cookies("PHPSESSID\nsess;ion"), proxyconf.MsgCacheCookie},
		"cookie avec parenthèse":           {"/settings", cookies("a)|(.*"), proxyconf.MsgCacheCookie},
		"cookie avec guillemet":            {"/settings", cookies(`a"`), proxyconf.MsgCacheCookie},
		"cookie avec dollar":               {"/settings", cookies("$host"), proxyconf.MsgCacheCookie},
		"cookie trop long":                 {"/settings", cookies(strings.Repeat("a", 65)), proxyconf.MsgCacheCookie},
		"cookie en double, autre casse":    {"/settings", cookies("PHPSESSID\nphpsessid"), proxyconf.MsgCacheCookieTwice},
		"trop de cookies":                  {"/settings", cookies(strings.Join(many, "\n")), "A cache has at most 20 session cookies."},
		"taille trop petite":               {"/settings", size("15"), msgProxyCacheSizeNotNumber},
		"taille nulle":                     {"/settings", size("0"), msgProxyCacheSizeNotNumber},
		"taille trop grande":               {"/settings", size("102401"), msgProxyCacheSizeNotNumber},
		"taille négative":                  {"/settings", size("-64"), msgProxyCacheSizeNotNumber},
		"taille qui n'est pas un nombre":   {"/settings", size("64m inactive=1y"), msgProxyCacheSizeNotNumber},
		"purge d'une adresse sans barre":   {"/purge", url.Values{"address": {"static/app.css"}}, proxyconf.MsgPurgeAddress},
		"purge d'un autre protocole":       {"/purge", url.Values{"address": {"ftp://www.example.test/a"}}, proxyconf.MsgPurgeAddress},
		"purge avec un compte":             {"/purge", url.Values{"address": {"https://user@www.example.test/a"}}, proxyconf.MsgPurgeAddress},
		"purge d'un autre site":            {"/purge", url.Values{"address": {"https://shop.example.test/static/app.css"}}, proxyconf.MsgPurgeHost},
		"purge d'un nom qui ressemble":     {"/purge", url.Values{"address": {"https://www.example.test.example.net/a"}}, proxyconf.MsgPurgeHost},
	} {
		code, body := b.send(admin, cacheSite, "cache", tc.action, tc.form)
		if code != http.StatusUnprocessableEntity || !strings.Contains(body, "data-rproxy-failure") || !strings.Contains(body, tc.want) {
			t.Errorf("%s : %d, message attendu %q", name, code, tc.want)
		}
		b.unchanged(name, id, held)
	}
	if got := b.commands(); got != "" {
		t.Errorf("commandes de root lancées par des formulaires refusés : %s", got)
	}
	if found, size := b.zone(id); !found || size != 0 {
		t.Errorf("zone après les refus : %v, %d", found, size)
	}

	// Le formulaire refusé garde la saisie.
	_, body := b.send(admin, cacheSite, "cache", "/rule", with(cacheRule("", "/x y", 300), "force", "1"))
	if !strings.Contains(body, `name="path" value="/x y"`) || !strings.Contains(body, `<option value="300" selected`) || !strings.Contains(body, `name="force" value="1" checked`) {
		t.Error("règle refusée : la saisie n'est pas gardée")
	}
	if d := dialogPart(t, body, "cache-rule-form"); !strings.Contains(d, "data-dialog-show") || !strings.Contains(d, "data-rproxy-failure") || strings.Count(body, "data-rproxy-failure") != 1 {
		t.Error("règle refusée : le refus n'est pas dans la fenêtre rouverte, ou pas là seulement")
	}
	if _, body = b.send(admin, cacheSite, "cache", "/exclude", url.Values{"path": {"/x y"}}); !strings.Contains(body, `name="path" value="/x y"`) {
		t.Error("exclusion refusée : la saisie n'est pas gardée")
	}
	if _, body = b.send(admin, cacheSite, "cache", "/settings", url.Values{"cookies": {"mine"}, "size": {"7"}}); !strings.Contains(body, ">mine</textarea>") || !strings.Contains(body, `name="size" value="7"`) ||
		strings.Contains(body, `name="stale" value="1" checked`) || !strings.Contains(body[strings.Index(body, "data-rproxy-cache-settings"):], "data-rproxy-advanced open") {
		t.Error("réglages refusés : la saisie n'est pas gardée")
	}
	if _, body = b.send(admin, cacheSite, "cache", "/purge", url.Values{"address": {"https://shop.example.test/a"}}); !strings.Contains(body, `name="address" value="https://shop.example.test/a"`) {
		t.Error("purge refusée : la saisie n'est pas gardée")
	}

	// Dix règles, dix exclusions : la onzième est refusée, et l'onglet ne propose plus d'en ajouter.
	c := mustLoad(t, b, id).Config.Clone()
	c.Cache.Rules, c.Cache.Exclude = nil, nil
	for i := 0; i < proxyconf.MaxCacheRules; i++ {
		c.Cache.Rules = append(c.Cache.Rules, proxyconf.CacheRule{Path: fmt.Sprintf("/r%d", i), Duration: 60})
		c.Cache.Exclude = append(c.Cache.Exclude, fmt.Sprintf("/e%d", i))
	}
	if err := b.svc.Save(context.Background(), id, "admin", c); err != nil {
		t.Fatal(err)
	}
	held = b.state(id)
	_, page := b.get(admin, cacheTab)
	if !strings.Contains(page, "data-rproxy-cache-rules-full") || !strings.Contains(page, "data-rproxy-cache-exclude-full") || strings.Contains(page, "data-rproxy-save-cache-rule") ||
		strings.Contains(page, "data-rproxy-save-cache-exclude") {
		t.Error("listes pleines : l'onglet propose encore un ajout")
	}
	// Une règle en place se modifie encore.
	if _, page = b.get(admin, cacheTab+"?rule=%2Fr3"); !strings.Contains(page, `data-rproxy-cache-rule-form="edit"`) || !strings.Contains(page, "data-rproxy-save-cache-rule") {
		t.Error("listes pleines : une règle en place ne se modifie plus")
	}
	for action, tc := range map[string]struct {
		form url.Values
		want string
	}{"/rule": {cacheRule("", "/r10", 60), msgProxyCacheRulesFull}, "/exclude": {url.Values{"path": {"/e10"}}, msgProxyCacheExcludeFull}} {
		if code, body := b.send(admin, cacheSite, "cache", action, tc.form); code != http.StatusUnprocessableEntity || !strings.Contains(body, tc.want) {
			t.Errorf("liste pleine, %s : %d", action, code)
		}
	}
	b.unchanged("listes pleines", id, held)
	c.Cache.Rules = append(c.Cache.Rules, proxyconf.CacheRule{Path: "/r10", Duration: 60})
	if err := b.svc.Save(context.Background(), id, "admin", c); codeOf(err) != proxyconf.CodeInvalid {
		t.Errorf("onze règles rendues au module : %v", err)
	}
	b.unchanged("onze règles", id, held)
}

// Critère du lot P3 : purge du site et d'une adresse, par la commande de root du cache de pages.
// Un chemin vaut pour chaque nom servi, une adresse complète pour son nom ; rien n'est réécrit
// (ni vhost ni zone) ; les arguments d'une adresse ne vont pas au journal d'audit.
func TestCachePurge(t *testing.T) {
	b, id, admin := cacheBench(t)
	b.alias(id, "old.example.test", true)

	// Cache coupé : rien à vider, ni par le formulaire ni par le cœur.
	before := b.state(id)
	b.run.Reset()
	if code, body := b.send(admin, cacheSite, "cache", "/purge", url.Values{"address": {""}}); code != http.StatusUnprocessableEntity || !strings.Contains(body, siteproxy.MsgNoCache) {
		t.Errorf("purge, cache coupé : %d", code)
	}
	if err := purgeByCore(b, id, ""); codeOf(err) != proxyconf.CodeNoCache {
		t.Errorf("purge par le cœur, cache coupé : %v", err)
	}
	if got := b.purges(); len(got) != 0 {
		t.Fatalf("purge lancée, cache coupé : %q", got)
	}
	b.unchanged("purge, cache coupé", id, before)

	b.enableCache(admin)
	code, body := b.send(admin, cacheSite, "cache", "/rule", cacheRule("", "/", 3600))
	b.saved("règle", code, body, cacheSite, "cache")
	before = b.state(id)

	// Tout le site.
	b.run.Reset()
	code, body = b.send(admin, cacheSite, "cache", "/purge", url.Values{"address": {""}})
	b.saved("purge du site", code, body, cacheSite, "cache")
	if got := b.purges(); len(got) != 1 || got[0] != "exwww01" {
		t.Errorf("purge du site : commandes %q", got)
	}
	if got := b.commands(); got != "purge du cache de exwww01" {
		t.Errorf("purge du site : commandes de root %q", got)
	}
	if _, page := b.get(admin, cacheTab); !strings.Contains(page, msgProxyCachePurged) {
		t.Error("purge du site : message absent")
	}

	// Un chemin : pour chaque nom servi (jamais un domaine redirigé), arguments compris.
	b.run.Reset()
	code, body = b.send(admin, cacheSite, "cache", "/purge", url.Values{"address": {" /static/app.css?v=3&token=SECRET "}})
	b.saved("purge d'un chemin", code, body, cacheSite, "cache")
	if got := b.purges(); len(got) != 2 || got[0] != "exwww01 www.example.test /static/app.css?v=3&token=SECRET" || got[1] != "exwww01 app.example.test /static/app.css?v=3&token=SECRET" {
		t.Errorf("purge d'un chemin : commandes %q", got)
	}
	if _, page := b.get(admin, cacheTab); !strings.Contains(page, msgProxyCacheAddressPurged) {
		t.Error("purge d'un chemin : message absent")
	}

	// Une adresse complète : son nom seul ; casse du nom, port et fragment ignorés.
	b.run.Reset()
	code, body = b.send(admin, cacheSite, "cache", "/purge", url.Values{"address": {"https://APP.example.test:443/page?x=1#top"}})
	b.saved("purge d'une adresse", code, body, cacheSite, "cache")
	if got := b.purges(); len(got) != 1 || got[0] != "exwww01 app.example.test /page?x=1" {
		t.Errorf("purge d'une adresse : commandes %q", got)
	}
	// Un chemin saisi avec un espace ou un accent part tel que le navigateur l'envoie : encodé.
	b.run.Reset()
	code, body = b.send(admin, cacheSite, "cache", "/purge", url.Values{"address": {"https://www.example.test/a b/café"}})
	b.saved("purge d'une adresse à encoder", code, body, cacheSite, "cache")
	if got := b.purges(); len(got) != 1 || got[0] != "exwww01 www.example.test /a%20b/caf%C3%A9" {
		t.Errorf("purge d'une adresse à encoder : commandes %q", got)
	}
	// Un domaine redirigé n'a rien dans le cache : refusé.
	b.run.Reset()
	if code, body = b.send(admin, cacheSite, "cache", "/purge", url.Values{"address": {"https://old.example.test/page"}}); code != http.StatusUnprocessableEntity || !strings.Contains(body, proxyconf.MsgPurgeHost) {
		t.Errorf("purge d'un domaine redirigé : %d", code)
	}
	// Le cœur contrôle aussi le nom et le chemin : un module ne purge pas pour un autre nom.
	for _, try := range []string{"https://shop.example.test/", "a", "/a\nb", "/" + strings.Repeat("a", 2048)} {
		if err := purgeByCore(b, id, try); codeOf(err) != proxyconf.CodeInvalid {
			t.Errorf("purge par le cœur de %q : %v", try, err)
		}
	}
	if got := b.purges(); len(got) != 0 {
		t.Errorf("purges refusées : commandes %q", got)
	}

	// Un site que le module ne tient pas : refusé par le cœur.
	simple := b.addProxy("shop.example.test", "exshop01", "http://192.0.2.30:8080")
	if err := purgeByCore(b, simple, ""); codeOf(err) != proxyconf.CodeNoCache {
		t.Errorf("purge d'un site non tenu : %v", err)
	}

	// La commande de root échoue : message sans détail technique, pas de trace de réussite.
	b.run.refuse = func(c system.Cmd) error {
		if len(c.Args) >= 2 && c.Args[0] == "cache" && c.Args[1] == "purge" {
			return &system.Error{Name: c.Name, Code: 1, Stderr: "rm: /var/cache/nginx/w3panel/exwww01: Permission denied"}
		}
		return nil
	}
	events := b.events()
	if code, body = b.send(admin, cacheSite, "cache", "/purge", url.Values{"address": {""}}); code != http.StatusUnprocessableEntity || !strings.Contains(body, msgProxyCachePurgeFailed) || strings.Contains(body, "Permission denied") {
		t.Errorf("purge en échec : %d", code)
	}
	if b.events() != events {
		t.Error("purge en échec : trace d'audit écrite")
	}
	b.run.refuse = nil

	// La purge ne touche ni au vhost ni à la zone ni au document.
	b.unchanged("purges", id, before)
	ev := b.events()
	for _, want := range []string{EventSiteProxyCachePurge + ` {"all":true,"site":"www.example.test"}`,
		EventSiteProxyCachePurge + ` {"all":false,"hosts":2,"path":"/static/app.css","site":"www.example.test"}`,
		EventSiteProxyCachePurge + ` {"all":false,"hosts":1,"path":"/page","site":"www.example.test"}`} {
		if !strings.Contains(ev, want) {
			t.Errorf("journal d'audit : %q absent\n%s", want, ev)
		}
	}
	if strings.Contains(ev, "SECRET") || strings.Contains(ev, "x=1") {
		t.Errorf("journal d'audit : arguments d'une adresse gardés\n%s", ev)
	}
}

// Décision D1 pour le cache : un Client lit l'onglet et n'y change rien, même avec un jeton
// valable (compte rétrogradé pendant que sa page est ouverte) ; un gestionnaire règle et purge.
func TestCacheRights(t *testing.T) {
	b, id, admin := cacheBench(t)
	b.grant(id)
	b.enableCache(admin)
	code, body := b.send(admin, cacheSite, "cache", "/rule", cacheRule("", "/static", 3600))
	b.saved("règle", code, body, cacheSite, "cache")
	code, body = b.send(admin, cacheSite, "cache", "/exclude", url.Values{"path": {"/admin"}})
	b.saved("exclusion", code, body, cacheSite, "cache")
	client, manager := b.login("client"), b.login("manager")

	// Le Client lit : état, règles, exclusions, répartition ; ni formulaire, ni bouton, ni réglage.
	for _, path := range []string{"", "?rule=%2Fstatic"} {
		code, page := b.get(client, cacheTab+path)
		for want, ok := range map[string]bool{"data-rproxy-read-only": true, `data-rproxy-cache="on"`: true, `data-rproxy-cache-rule="/static"`: true, `data-rproxy-cache-excluded="/admin"`: true,
			"data-rproxy-cache-status": true, `action="` + cacheTab: false, "data-rproxy-cache-toggle": false, "data-rproxy-cache-rule-form": false, "data-rproxy-edit-cache-rule": false,
			"data-rproxy-save-cache": false, "data-rproxy-cache-purge": false, "data-rproxy-cache-settings": false, "data-rproxy-purge": false} {
			if code != 200 || strings.Contains(page, want) != ok {
				t.Errorf("Client, onglet%s : %d, %q présent = %v", path, code, want, !ok)
			}
		}
	}

	posts := []struct {
		action string
		form   url.Values
	}{
		{"", url.Values{"enabled": {"0"}}},
		{"/rule", cacheRule("", "/x", 60)},
		{"/rule", cacheRule("/static", "/static", 60)},
		{"/rule/delete", url.Values{"key": {"/static"}}},
		{"/exclude", url.Values{"path": {"/x"}}},
		{"/exclude/delete", url.Values{"path": {"/admin"}}},
		{"/settings", url.Values{"cookies": {"mine"}, "stale": {"1"}, "size": {"64"}}},
		{"/purge", url.Values{"address": {""}}},
		{"/purge", url.Values{"address": {"/static/app.css"}}},
	}
	demoted := b.login("manager")
	token := b.tokenOf(demoted, cacheTab, "_token")
	held := b.state(id)
	events := b.events()
	b.run.Reset()
	// Sans jeton valable : refusé avant tout.
	for _, p := range posts {
		form := url.Values{"_token": {"x"}}
		for k, v := range p.form {
			form[k] = v
		}
		if code, _ := b.post(client, cacheTab+p.action, form); code != http.StatusForbidden {
			t.Errorf("Client sans jeton, %s : %d", p.action, code)
		}
		if code, _ := b.post(manager, cacheTab+p.action, form); code != http.StatusForbidden {
			t.Errorf("gestionnaire sans jeton, %s : %d", p.action, code)
		}
	}
	// Avec un jeton valable : un gestionnaire ouvre l'onglet, puis son compte devient celui d'un
	// Client du site. Ses formulaires, jeton compris, sont refusés pour son rôle.
	b.exec(`UPDATE user SET role = 'ROLE_USER' WHERE user_name = 'manager'`)
	b.exec(`INSERT INTO user_sites (user_id, site_id) SELECT id, ? FROM user WHERE user_name = 'manager'`, id)
	if code, page := b.get(demoted, cacheTab); code != 200 || !strings.Contains(page, "data-rproxy-read-only") {
		t.Fatalf("compte rétrogradé : %d, onglet encore modifiable", code)
	}
	for _, p := range posts {
		form := url.Values{"_token": {token}}
		for k, v := range p.form {
			form[k] = v
		}
		if code, loc := b.post(demoted, cacheTab+p.action, form); code != http.StatusFound || loc != cacheTab {
			t.Errorf("compte rétrogradé, %s : %d %s", p.action, code, loc)
		}
	}
	if _, page := b.get(demoted, cacheTab); !strings.Contains(page, msgProxyReadOnly) {
		t.Error("compte rétrogradé : refus non annoncé")
	}
	b.unchanged("Client", id, held)
	if got := b.commands(); got != "" {
		t.Errorf("commandes lancées pour un Client : %s", got)
	}
	if b.events() != events {
		t.Error("trace d'audit écrite pour un formulaire refusé")
	}
	if found, _ := b.zone(id); !found {
		t.Error("zone retirée par un Client")
	}
	b.exec(`UPDATE user SET role = 'ROLE_SITE_MANAGER' WHERE user_name = 'manager'`)
	b.exec(`DELETE FROM user_sites WHERE user_id = (SELECT id FROM user WHERE user_name = 'manager')`)

	// Un gestionnaire de sites règle et purge comme un administrateur.
	code, body = b.send(manager, cacheSite, "cache", "/rule", cacheRule("", "/img", 86400))
	b.saved("gestionnaire, règle", code, body, cacheSite, "cache")
	b.run.Reset()
	code, body = b.send(manager, cacheSite, "cache", "/purge", url.Values{"address": {""}})
	b.saved("gestionnaire, purge", code, body, cacheSite, "cache")
	if got := b.purges(); len(got) != 1 || got[0] != "exwww01" {
		t.Errorf("gestionnaire, purge : %q", got)
	}
	if c := mustLoad(t, b, id); len(c.Config.Cache.Rules) != 2 || c.UpdatedBy != "manager" {
		t.Errorf("gestionnaire : %+v par %q", c.Config.Cache.Rules, c.UpdatedBy)
	}
}

// Un échec en cours de route ne laisse rien : ni zone sans vhost, ni vhost qui cite une zone
// retirée. Activation refusée par nginx, zones refusées par root, base en panne ; cache coupé
// dont la zone ne se retire pas ; à chaque fois le vhost, le document et les zones d'avant.
func TestCacheFailuresRestoreEverything(t *testing.T) {
	b, id, admin := cacheBench(t)
	ctx := context.Background()
	code, body := b.send(admin, cacheSite, "cache", "/rule", cacheRule("", "/static", 3600))
	b.saved("règle", code, body, cacheSite, "cache")
	off := b.state(id)
	enabled := mustLoad(t, b, id).Config.Clone()
	enabled.Cache.Enabled = true
	zonesFail := func(c system.Cmd) error {
		if c.Name == zonesCmd {
			return &system.Error{Name: c.Name, Code: 2, Stderr: "w3panel-root : zones refusées"}
		}
		return nil
	}
	// lastZones : dernières zones envoyées à root, celles que nginx garde.
	lastZones := func(step, want string) {
		t.Helper()
		got := b.zonesSent()
		if len(got) == 0 || got[len(got)-1] != want {
			t.Errorf("%s : dernières zones envoyées à root %q, %q attendu", step, got, want)
		}
	}

	// nginx refuse le vhost du cache : l'ancien vhost reste, la zone déclarée pour lui est retirée.
	b.run.refuse = nginxRefuses
	b.run.Reset()
	if code, body = b.send(admin, cacheSite, "cache", "", url.Values{"enabled": {"1"}}); code != http.StatusUnprocessableEntity || !strings.Contains(body, "proxy_nope") {
		t.Errorf("activation refusée par nginx : %d", code)
	}
	if got := b.commands(); got != zoneCmds+" | écriture de exwww01.conf | nginx -t | écriture de exwww01.conf | "+zoneCmds {
		t.Errorf("activation refusée par nginx : commandes %q", got)
	}
	lastZones("activation refusée par nginx", "")
	b.unchanged("activation refusée par nginx", id, off)
	if found, _ := b.zone(id); found {
		t.Error("activation refusée par nginx : ligne de la zone gardée")
	}

	// root refuse les zones : le vhost n'est pas touché.
	b.run.refuse = zonesFail
	b.run.Reset()
	if code, body = b.send(admin, cacheSite, "cache", "", url.Values{"enabled": {"1"}}); code != http.StatusUnprocessableEntity || !strings.Contains(body, "The change could not be applied.") || strings.Contains(body, "zones refusées") {
		t.Errorf("zones refusées par root : %d", code)
	}
	if got := b.commands(); got != zonesCmd {
		t.Errorf("zones refusées par root : commandes %q", got)
	}
	b.unchanged("zones refusées par root", id, off)
	if found, _ := b.zone(id); found {
		t.Error("zones refusées par root : ligne de la zone gardée")
	}

	// La base refuse l'enregistrement après que nginx a accepté : vhost d'avant, puis zones d'avant.
	b.run.refuse = nil
	b.exec(`CREATE TRIGGER refuse BEFORE UPDATE ON w3panel_site_proxy BEGIN SELECT RAISE(ABORT, 'base'); END`)
	b.run.Reset()
	if err := b.svc.Save(ctx, id, "admin", enabled); err == nil {
		t.Fatal("enregistrement impossible accepté")
	}
	if got := b.commands(); got != zoneCmds+" | "+vhostCmds+" | "+vhostCmds+" | "+zoneCmds {
		t.Errorf("enregistrement impossible : commandes %q", got)
	}
	lastZones("enregistrement impossible", "")
	b.exec(`DROP TRIGGER refuse`)
	b.unchanged("enregistrement impossible", id, off)
	if found, _ := b.zone(id); found {
		t.Error("enregistrement impossible : ligne de la zone gardée")
	}

	// Activé pour de bon.
	if err := b.svc.Save(ctx, id, "admin", enabled); err != nil {
		t.Fatal(err)
	}
	on := b.state(id)
	if !strings.Contains(on.file, "proxy_cache "+vhost.CacheZoneName("exwww01")+";") {
		t.Fatal("cache non activé")
	}
	disabled := enabled.Clone()
	disabled.Cache.Enabled = false

	// Coupé, mais root ne retire pas la zone : le vhost du cache est remis, la zone est restée.
	b.run.refuse = zonesFail
	b.run.Reset()
	if err := b.svc.Save(ctx, id, "admin", disabled); err == nil {
		t.Fatal("zone non retirée : cache annoncé coupé")
	}
	if got := b.commands(); got != vhostCmds+" | "+zonesCmd+" | "+vhostCmds {
		t.Errorf("zone non retirée : commandes %q", got)
	}
	b.unchanged("zone non retirée", id, on)
	if found, _ := b.zone(id); !found {
		t.Error("zone non retirée : ligne de la zone perdue")
	}

	// Coupé, mais la base refuse : la zone est redéclarée avant le vhost qui la cite.
	b.run.refuse = nil
	b.exec(`CREATE TRIGGER refuse BEFORE UPDATE ON w3panel_site_proxy BEGIN SELECT RAISE(ABORT, 'base'); END`)
	b.run.Reset()
	if err := b.svc.Save(ctx, id, "admin", disabled); err == nil {
		t.Fatal("enregistrement impossible accepté")
	}
	if got := b.commands(); got != vhostCmds+" | "+zoneCmds+" | "+zoneCmds+" | "+vhostCmds {
		t.Errorf("cache coupé, enregistrement impossible : commandes %q", got)
	}
	lastZones("cache coupé, enregistrement impossible", "exwww01 - 256 - proxy\n")
	b.exec(`DROP TRIGGER refuse`)
	b.unchanged("cache coupé, enregistrement impossible", id, on)
	if found, _ := b.zone(id); !found {
		t.Error("cache coupé, enregistrement impossible : ligne de la zone perdue")
	}

	// Taille changée, refusée par nginx : la zone reprend sa taille.
	sized := enabled.Clone()
	sized.Cache.SizeMiB = 512
	b.run.refuse = nginxRefuses
	b.run.Reset()
	if err := b.svc.Save(ctx, id, "admin", sized); codeOf(err) != proxyconf.CodeVhostFailed {
		t.Fatalf("taille changée, refus de nginx : %v", err)
	}
	if got := b.zonesSent(); len(got) != 2 || got[0] != "exwww01 - 512 - proxy\n" || got[1] != "exwww01 - 256 - proxy\n" {
		t.Errorf("taille changée, refus de nginx : zones envoyées à root %q", got)
	}
	b.run.refuse = nil
	b.unchanged("taille changée, refus de nginx", id, on)
	if found, size := b.zone(id); !found || size != 0 {
		t.Errorf("taille changée, refus de nginx : ligne de la zone %v, %d", found, size)
	}
}

// Un site rendu (décoché dans la page Modules) perd sa zone et ce qu'elle garde : le reverse
// proxy simple n'a pas de cache. Un autre reverse proxy configuré garde la sienne. Repris, le site repart
// d'un document neuf, sans cache.
func TestCacheLeavesWithTheSite(t *testing.T) {
	b, id, admin := cacheBench(t)
	ctx := context.Background()
	shop := b.taken("shop.example.test", "exshop01", "http://192.0.2.30:8080")
	for _, site := range []int64{id, shop} {
		c := mustLoad(t, b, site).Config.Clone()
		c.Cache = &proxyconf.Cache{Enabled: true, Rules: []proxyconf.CacheRule{{Path: "/", Duration: 300}}, Cookies: proxyconf.DefaultSessionCookies, Stale: true, SizeMiB: 32}
		if err := b.svc.Save(ctx, site, "admin", c); err != nil {
			t.Fatal(err)
		}
	}
	_ = admin

	// Les deux zones sont dans le même fichier, chacune à son site.
	b.run.Reset()
	resized := mustLoad(t, b, id).Config.Clone()
	resized.Cache.SizeMiB = 48
	if err := b.svc.Save(ctx, id, "admin", resized); err != nil {
		t.Fatal(err)
	}
	if got := b.zonesSent(); len(got) != 1 || got[0] != "exshop01 - 32 - proxy\nexwww01 - 48 - proxy\n" {
		t.Errorf("deux proxys avancés : zones envoyées à root %q", got)
	}

	// Rendu : vhost simple d'abord, puis la zone retirée ; celle de l'autre site reste.
	b.run.Reset()
	if err := b.svc.Reset(ctx, id); err != nil {
		t.Fatal(err)
	}
	if got := b.commands(); got != vhostCmds+" | "+zoneCmds {
		t.Errorf("site rendu : commandes %q", got)
	}
	if got := b.zonesSent(); len(got) != 1 || got[0] != "exshop01 - 32 - proxy\n" {
		t.Errorf("site rendu : zones envoyées à root %q", got)
	}
	if found, _ := b.zone(id); found {
		t.Error("site rendu : ligne de la zone gardée")
	}
	if found, size := b.zone(shop); !found || size != 32 {
		t.Errorf("autre site : ligne de la zone %v, %d", found, size)
	}
	if st := b.state(id); st.configured || strings.Contains(st.file, "proxy_cache") || strings.Contains(st.template, vhost.ProxyCacheZoneToken) {
		t.Errorf("site rendu : cache dans le vhost simple\n%s", st.file)
	}
	// Plus rien à vider pour lui.
	if err := purgeByCore(b, id, ""); codeOf(err) != proxyconf.CodeNoCache {
		t.Errorf("purge d'un site rendu : %v", err)
	}

	// Repris : le module repart de l'adresse du site (document neuf, l'ancien effacé au retour) ;
	// le cache n'est pas repris, aucune zone n'est déclarée.
	b.run.Reset()
	if err := b.svc.Generate(ctx, id, "", false); err != nil {
		t.Fatal(err)
	}
	if got := b.commands(); got != vhostCmds {
		t.Errorf("site repris : commandes %q", got)
	}
	if st := b.state(id); !st.configured || strings.Contains(st.file, "proxy_cache") || st.previous != "" {
		t.Errorf("site repris : cache dans le vhost, ou ancien document gardé\n%s", st.previous)
	}
	if found, _ := b.zone(id); found || mustLoad(t, b, id).Config.Cache != nil {
		t.Error("site repris : cache repris sans avoir été demandé")
	}
	// Le cache activé de nouveau, puis le site supprimé.
	c := mustLoad(t, b, id).Config.Clone()
	c.Rules[0].Preset = proxyconf.PresetHTTP
	c.Cache = &proxyconf.Cache{Enabled: true, Rules: []proxyconf.CacheRule{{Path: "/", Duration: 300}}, Cookies: proxyconf.DefaultSessionCookies, Stale: true}
	if err := b.svc.Save(ctx, id, "admin", c); err != nil {
		t.Fatal(err)
	}
	if found, _ := b.zone(id); !found {
		t.Fatal("zone absente après la nouvelle activation")
	}

	// Site supprimé : la ligne part avec lui (clé étrangère) ; la réécriture des zones que lance
	// la suppression (crochet du cœur) ne la citera plus.
	b.exec(`DELETE FROM site WHERE id = ?`, id)
	var rows int
	if err := b.db.QueryRow(`SELECT COUNT(*) FROM w3panel_site_proxy_cache`).Scan(&rows); err != nil || rows != 1 {
		t.Errorf("site supprimé : %d ligne(s) de zone (%v)", rows, err)
	}
}

// purgeByCore : purge demandée au cœur, sans passer par l'onglet.
func purgeByCore(b *proxyBench, id int64, address string) error {
	_, _, err := b.svc.Purge(context.Background(), id, address)
	return err
}

// cacheLine : ligne du journal d'accès au format « w3panel_proxy », avec l'état du cache.
func cacheLine(ago time.Duration, method, path string, status int, cache string) string {
	at := time.Now().Add(-ago).UTC().Format("02/Jan/2006:15:04:05 -0700")
	up, ust, urt := "192.0.2.10:8080", strconv.Itoa(status), "0.004"
	if cache == "HIT" {
		up, ust, urt = "-", "-", "-"
	}
	return fmt.Sprintf(`203.0.113.9 - - [%s] "%s %s HTTP/2.0" %d 612 "-" "curl/8.5.0" "-" "203.0.113.9" up="%s" ust="%s" urt="%s" cache="%s"`, at, method, path, status, up, ust, urt, cache)
}

// Cache Status : part de chaque état sur les dernières lignes du journal d'accès, lue à
// l'ouverture de l'onglet sous le compte du site. Les requêtes que le cache ne traite pas (état
// « - ») ne comptent pas dans les parts. Un Client la lit aussi ; cache coupé, rien n'est lu.
func TestCacheStatusInThePage(t *testing.T) {
	b, id, admin := cacheBench(t)
	b.grant(id)
	share := func(page, state string) string {
		t.Helper()
		i := strings.Index(page, `data-rproxy-cache-state="`+state+`"`)
		if i < 0 {
			t.Fatalf("état %s absent de la page", state)
		}
		row := page[i:]
		return row[:strings.Index(row, "</tr>")]
	}
	var lines []string
	for i := 0; i < 6; i++ {
		lines = append(lines, cacheLine(time.Minute, "GET", "/static/app.css", 200, "HIT"))
	}
	lines = append(lines, cacheLine(time.Minute, "GET", "/static/app.css", 200, "MISS"), cacheLine(time.Minute, "GET", "/static/a.js", 200, "MISS"),
		cacheLine(time.Minute, "GET", "/static/b.js", 200, "BYPASS"), cacheLine(time.Minute, "GET", "/static/c.js", 200, "STALE"),
		cacheLine(time.Minute, "POST", "/static/form", 200, "-"), cacheLine(time.Minute, "GET", "/", 200, "-"),
		`203.0.113.9 - - [01/Jan/2027:10:00:00 +0000] "GET / HTTP/2.0" 200 612 "-" "curl/8.5.0"`)
	b.accessLog(lines...)

	// Cache coupé : pas de carte, et le journal n'est pas lu.
	b.run.Reset()
	if _, page := b.get(admin, cacheTab); strings.Contains(page, "data-rproxy-cache-status") {
		t.Error("cache coupé : répartition montrée")
	}
	for _, c := range b.run.Snapshot() {
		if c.Name == "lecture du journal" {
			t.Error("cache coupé : journal d'accès lu")
		}
	}

	b.enableCache(admin)
	code, body := b.send(admin, cacheSite, "cache", "/rule", cacheRule("", "/static", 3600))
	b.saved("règle", code, body, cacheSite, "cache")
	for _, who := range []string{"admin", "client"} {
		_, page := b.get(b.login(who), cacheTab)
		if strings.Contains(page, "data-rproxy-log-unread") || strings.Contains(page, "data-rproxy-cache-no-stats") || !strings.Contains(page, "10 requests handled by the cache out of 12") {
			t.Errorf("%s : répartition absente ou journal illisible", who)
		}
		for state, want := range map[string][2]string{"HIT": {"6", "60 %"}, "MISS": {"2", "20 %"}, "BYPASS": {"1", "10 %"}, "EXPIRED": {"0", "0 %"}, "STALE": {"1", "10 %"}} {
			row := share(page, state)
			if !strings.Contains(row, "data-rproxy-cache-count>"+want[0]+"<") || !strings.Contains(row, "data-rproxy-cache-percent>"+want[1]+"<") {
				t.Errorf("%s, état %s : %s", who, state, row)
			}
		}
		if strings.Contains(page, `data-rproxy-cache-state="OTHER"`) {
			t.Errorf("%s : état « OTHER » montré sans requête", who)
		}
	}

	// Aucune requête traitée par le cache dans les lignes lues : la carte le dit.
	b.accessLog(cacheLine(time.Minute, "GET", "/", 200, "-"))
	if _, page := b.get(admin, cacheTab); !strings.Contains(page, "data-rproxy-cache-no-stats") || strings.Contains(page, "data-rproxy-cache-state=") ||
		!strings.Contains(page, "0 requests handled by the cache out of 1") {
		t.Error("aucune requête traitée : message absent")
	}
	// Journal illisible : la page s'affiche et le dit.
	b.run.Responses = nil
	if code, page := b.get(admin, cacheTab); code != 200 || !strings.Contains(page, "data-rproxy-log-unread") || strings.Contains(page, "data-rproxy-cache-read") {
		t.Errorf("journal illisible : %d", code)
	}
}

// G-494, parcours « un simple cache » : sur un site qui n'a rien réglé, un seul formulaire active le
// cache avec sa première règle et ses exclusions, et la règle garde des réponses tout de suite, sans
// passer par l'onglet Routing. La règle par défaut, en préréglage WebSocket, garde ses délais et
// laisse passer les connexions.
func TestCacheOnANewSite(t *testing.T) {
	b := proxySetup(t)
	id := b.taken(cacheSite, "exwww01", "http://192.0.2.10:8080")
	admin := b.login("admin")
	if r := mustLoad(t, b, id).Config.Rules[0]; r.Preset != proxyconf.PresetWebSocket {
		t.Fatalf("règle par défaut d'un site à son premier réglage : %+v", r)
	}
	setup := func(path, exclude string) url.Values {
		return url.Values{"enabled": {"1"}, "path": {path}, "duration": {"3600"}, "exclude": {exclude}}
	}

	// Refus : le cache reste coupé, rien n'est écrit, et le formulaire garde la saisie.
	held := b.state(id)
	for name, tc := range map[string]struct{ path, exclude, want string }{
		"chemin vide":             {"", "", proxyconf.MsgCachePath},
		"chemin sans barre":       {"static", "", proxyconf.MsgCachePath},
		"exclusion mal écrite":    {"/", "/admin\nshop;", proxyconf.MsgCachePath},
		"règle sous l'exclusion":  {"/admin/x", "/admin", proxyconf.MsgCacheRuleExcluded},
		"tout le site exclu":      {"/static", "/", proxyconf.MsgCacheRuleExcluded},
		"onze exclusions":         {"/", "/a /b /c /d /e /f /g /h /i /j /k", "A cache has at most 10 excluded paths."},
		"point-virgule au chemin": {"/a; proxy_cache_valid any 1y", "", proxyconf.MsgCachePath},
	} {
		code, body := b.send(admin, cacheSite, "cache", "", setup(tc.path, tc.exclude))
		if code != http.StatusUnprocessableEntity || !strings.Contains(body, tc.want) || !strings.Contains(body, "data-rproxy-cache-setup") || !strings.Contains(body, `name="path" value="`+tc.path+`"`) ||
			!strings.Contains(body, ">"+strings.ReplaceAll(tc.exclude, "\r", "")+"</textarea>") {
			t.Errorf("%s : %d, message %q ou saisie absents", name, code, tc.want)
		}
		b.unchanged(name, id, held)
	}

	code, body := b.send(admin, cacheSite, "cache", "", setup("/", "/admin/\r\n/cart\r\n"))
	b.saved("activation", code, body, cacheSite, "cache")
	k := mustLoad(t, b, id).Config.Cache
	if !k.Enabled || len(k.Rules) != 1 || k.Rules[0] != (proxyconf.CacheRule{Path: "/", Duration: 3600}) || strings.Join(k.Exclude, " ") != "/admin /cart" {
		t.Fatalf("activation : %+v", k)
	}
	st := b.state(id)
	zone := "proxy_cache " + vhost.CacheZoneName("exwww01") + ";"
	if strings.Count(st.file, zone) != 1 || !strings.Contains(st.file, "# Rule /: group g1, cached 1h.") || !strings.Contains(st.file, "proxy_read_timeout 3600s;") ||
		!strings.Contains(st.file, "proxy_set_header Upgrade $http_upgrade;") || !strings.Contains(st.file, "proxy_cache_bypass $wpanel_cache_skip_request $http_upgrade ") {
		t.Errorf("activation : une location gardée, qui laisse passer les WebSocket, attendue\n%s", st.file)
	}
	if found, _ := b.zone(id); !found {
		t.Error("activation : zone absente")
	}
	_, page := b.get(admin, cacheTab)
	for want, ok := range map[string]bool{`data-rproxy-cache="on"`: true, `data-rproxy-cache-rule="/"`: true, `data-rproxy-cache-excluded="/admin"`: true, "data-rproxy-cache-purge": true,
		"data-rproxy-cache-status": true, "data-rproxy-cache-setup": false, "data-rproxy-cache-inactive": false, "data-rproxy-cache-streams": false} {
		if strings.Contains(page, want) != ok {
			t.Errorf("onglet après l'activation : %q présent = %v", want, !ok)
		}
	}
	if ev := b.events(); !strings.Contains(ev, EventSiteProxyCache+` {"duration":3600,"enabled":true,"exclude":2,"force":false,"path":"/","site":"www.example.test"}`) {
		t.Errorf("audit de l'activation absent de\n%s", ev)
	}

	// Coupé puis réactivé : les règles restent, un simple bouton suffit.
	code, body = b.send(admin, cacheSite, "cache", "", url.Values{"enabled": {"0"}})
	b.saved("coupé", code, body, cacheSite, "cache")
	if _, page = b.get(admin, cacheTab); strings.Contains(page, "data-rproxy-cache-setup") || !strings.Contains(page, `data-rproxy-cache-toggle="on"`) || !strings.Contains(page, `data-rproxy-cache-rule="/"`) {
		t.Error("coupé avec une règle : bouton d'activation et règle attendus")
	}
	b.enableCache(admin)
	// Dernière règle retirée, cache activé : plus d'état ni de purge, et l'onglet dit que rien n'est gardé.
	code, body = b.send(admin, cacheSite, "cache", "/rule/delete", url.Values{"key": {"/"}})
	b.saved("retrait de la règle", code, body, cacheSite, "cache")
	_, page = b.get(admin, cacheTab)
	for want, ok := range map[string]bool{"data-rproxy-cache-no-rule": true, "data-rproxy-cache-empty": true, "data-rproxy-add-cache-rule": true, "data-rproxy-cache-status": false, "data-rproxy-cache-purge": false} {
		if strings.Contains(page, want) != ok {
			t.Errorf("activé sans règle : %q présent = %v", want, !ok)
		}
	}
}

// Le cache ne traite pas ce que sert une règle de routage en préréglage SSE ou gRPC
// (proxyconf.Cacheable) : sa règle n'écrit rien, et l'onglet la dit sans effet, même cache coupé, en
// nommant la règle de routage en cause.
func TestCacheRuleOnAStream(t *testing.T) {
	b, id, admin := cacheBench(t)
	code, body := b.send(admin, cacheSite, "routing", "", rule("", "/events", "g1", proxyconf.PresetSSE))
	b.saved("règle SSE", code, body, cacheSite, "routing")
	code, body = b.send(admin, cacheSite, "cache", "/rule", cacheRule("", "/events", 3600))
	b.saved("règle de cache", code, body, cacheSite, "cache")
	signaled := func(step string) {
		t.Helper()
		_, page := b.get(admin, cacheTab)
		for _, want := range []string{"data-rproxy-cache-inactive>", "data-rproxy-cache-inactive-note", "data-rproxy-cache-streams", "/events (SSE)"} {
			if !strings.Contains(page, want) {
				t.Errorf("%s : %q absent", step, want)
			}
		}
	}
	signaled("cache coupé")
	b.enableCache(admin)
	signaled("cache activé")
	if st := b.state(id); strings.Contains(st.file, "proxy_cache") || strings.Contains(st.file, "X-Cache-Status") || strings.Contains(st.file, "map $http_cookie") || !strings.Contains(st.file, "# Rule /events: group g1.\n") {
		t.Errorf("règle SSE : cache écrit dans le vhost\n%s", st.file)
	}
	// La règle de routage passée en WebSocket : gardée.
	code, body = b.send(admin, cacheSite, "routing", "", with(rule("", "/events", "g1", proxyconf.PresetWebSocket), "key", "|/events"))
	b.saved("règle en WebSocket", code, body, cacheSite, "routing")
	if st := b.state(id); !strings.Contains(st.file, "# Rule /events: group g1, cached 1h.") {
		t.Errorf("règle WebSocket : non gardée\n%s", st.file)
	}
	if _, page := b.get(admin, cacheTab); strings.Contains(page, "data-rproxy-cache-inactive") || strings.Contains(page, "data-rproxy-cache-streams") {
		t.Error("règle WebSocket : encore signalée sans effet")
	}
}
