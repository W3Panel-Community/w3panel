package panel

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"w3panel/internal/proxyconf"
	"w3panel/internal/siteops"
	"w3panel/internal/siteproxy"
	"w3panel/internal/system"
	"w3panel/internal/validate"
	"w3panel/internal/vhost"
)

// G-495 : un seul formulaire de création pour un reverse proxy simple, un répartiteur de charge et
// un cache.

const newProxyPage = "/site/new/reverse-proxy"

// newProxy : formulaire de création tel que le navigateur l'envoie, champs cachés du cache compris.
func newProxy(domain, user, address, others string, cache ...string) url.Values {
	f := url.Values{"domainName": {domain}, "siteUser": {user}, "reverseProxyUrl": {address}, "otherAddresses": {others}, "cachePath": {""}, "cacheDuration": {"3600"}, "cacheExclude": {""}}
	if len(cache) > 0 {
		with(f, "cache", "1", "cachePath", cache[0], "cacheExclude", strings.Join(cache[1:], "\r\n"))
	}
	return f
}

func (b *proxyBench) create(c *http.Client, form url.Values) (int, string) {
	b.t.Helper()
	sent := url.Values{"site_new_reverse_proxy[_token]": {b.tokenOf(c, newProxyPage, "site_new_reverse_proxy[_token]")}}
	for k, v := range form {
		sent["site_new_reverse_proxy["+k+"]"] = v
	}
	return b.post(c, newProxyPage, sent)
}

// siteID : site de ce domaine, 0 s'il n'existe pas.
func (b *proxyBench) siteID(domain string) (id int64) {
	b.t.Helper()
	if err := b.db.QueryRow(`SELECT COALESCE(MAX(id), 0) FROM site WHERE domain_name = ?`, domain).Scan(&id); err != nil {
		b.t.Fatal(err)
	}
	return id
}

// Une adresse seule donne un reverse proxy simple, dont le vhost reste modifiable, même si des
// champs du cache sont remplis, case décochée, ou si l'adresse est répétée.
func TestNewReverseProxyStaysSimple(t *testing.T) {
	b := proxySetup(t)
	admin := b.login("admin")
	code, page := b.get(admin, newProxyPage)
	if code != 200 {
		t.Fatal(code)
	}
	for _, want := range []string{"data-proxy-intro", "data-proxy-cache", `name="site_new_reverse_proxy[otherAddresses]"`, `name="site_new_reverse_proxy[cache]"`, "group-has-[input:checked]/cache:grid", `<option value="3600" selected`} {
		if !strings.Contains(page, want) {
			t.Errorf("page de création sans %q", want)
		}
	}
	// Un champ caché et « required » bloquerait l'envoi sans rien dire.
	for _, name := range []string{"cachePath", "cacheExclude", "otherAddresses"} {
		if tag := regexp.MustCompile(`<(input|textarea)[^>]*\[` + name + `\][^>]*>`).FindString(page); tag == "" || strings.Contains(tag, "required") {
			t.Errorf("champ %s : %q", name, tag)
		}
	}
	for i, form := range []url.Values{
		newProxy("www.example.test", "exwww01", "http://192.0.2.10:8080", ""),
		with(newProxy("app.example.test", "exapp01", "http://192.0.2.10:8080", ""), "cachePath", "/static", "cacheExclude", "/admin"),
		newProxy("api.example.test", "exapi01", "http://192.0.2.10:8080", "http://192.0.2.10:8080\r\nhttp://192.0.2.10:8080/"),
		newProxy("arg.example.test", "exarg01", "http://192.0.2.10:8080/?a=1", ""),
	} {
		if code, body := b.create(admin, form); code != http.StatusFound || body != "/" {
			t.Fatalf("création %d : %d", i, code)
		}
		id := b.siteID(form.Get("domainName"))
		if st := b.state(id); st.configured || strings.Contains(st.template, proxyconf.Marker) || !strings.Contains(st.file, "proxy_pass http://192.0.2.10:8080") {
			t.Errorf("création %d : %+v", i, st)
		}
		if found, _ := b.zone(id); found {
			t.Errorf("création %d : zone de cache", i)
		}
	}
	if ev := b.events(); strings.Contains(ev, "configured") {
		t.Errorf("journal d'audit : %s", ev)
	}
}

// Plusieurs adresses et le cache : le site créé est configuré, comme après les onglets.
func TestNewReverseProxyWithAddressesAndCache(t *testing.T) {
	b := proxySetup(t)
	c := b.login("manager") // qui crée un site en choisit les réglages
	code, body := b.create(c, newProxy("www.example.test", "exwww01", "http://192.0.2.10:8080/app/", "http://192.0.2.11:8080/app/\r\nhttp://[2001:DB8::1]:8080/app/, http://192.0.2.10:8080/app/", "/", "/admin/", "/cart"))
	if code != http.StatusFound || body != "/" {
		t.Fatalf("création : %d", code)
	}
	id := b.siteID("www.example.test")
	px := mustLoad(t, b, id)
	var got []string
	for _, be := range px.Config.Groups[0].Backends {
		got = append(got, be.Address())
	}
	if s := strings.Join(got, " "); s != "192.0.2.10:8080 192.0.2.11:8080 [2001:db8::1]:8080" || len(px.Config.Groups) != 1 || len(px.Config.Rules) != 1 || px.UpdatedBy != "manager" {
		t.Errorf("document : %s %+v", s, px)
	}
	k := px.Config.Cache
	if k == nil || !k.Enabled || len(k.Rules) != 1 || k.Rules[0] != (proxyconf.CacheRule{Path: "/", Duration: 3600}) || strings.Join(k.Exclude, " ") != "/admin /cart" || !k.Stale || len(k.Cookies) != len(proxyconf.DefaultSessionCookies) {
		t.Errorf("cache : %+v", k)
	}
	st := b.state(id)
	for _, want := range []string{"upstream ", "server 192.0.2.10:8080", "server 192.0.2.11:8080", "server [2001:db8::1]:8080", "proxy_cache " + vhost.CacheZoneName("exwww01"), "server_name example.test"} {
		if !strings.Contains(st.file, want) {
			t.Errorf("vhost sans %q\n%s", want, st.file)
		}
	}
	if st.url != "http://192.0.2.10:8080/app/" {
		t.Errorf("adresse du site : %s", st.url)
	}
	if found, _ := b.zone(id); !found {
		t.Error("zone de cache absente")
	}
	if ev := b.events(); !strings.Contains(ev, `SITE_REVERSE_PROXY_CREATE `) || !strings.Contains(ev, `"backends":3`) || !strings.Contains(ev, `"configured":true`) || !strings.Contains(ev, `"cachePath":"/"`) {
		t.Errorf("journal d'audit : %s", ev)
	}
	if _, page := b.get(c, "/"); !strings.Contains(page, "Site has been created.") || strings.Contains(page, msgProxyNewNotApplied) {
		t.Error("message après la création")
	}
	// Un nom d'hôte reste permis pour une seule adresse, avec le cache.
	if code, _ := b.create(c, newProxy("app.example.test", "exapp01", "https://app.example.net", "", "/static")); code != http.StatusFound {
		t.Fatalf("nom et cache : %d", code)
	}
	if px := mustLoad(t, b, b.siteID("app.example.test")); px.Config.Groups[0].Backends[0].Host != "app.example.net" || px.Config.Cache.Rules[0].Path != "/static" {
		t.Errorf("nom et cache : %+v", px.Config)
	}
}

// newProxyErrors : refus écrits sous un champ de la page de création.
func newProxyErrors(page, field string) string {
	at := strings.Index(page, `id="site_new_reverse_proxy_`+field+`"`)
	if at < 0 {
		return "champ absent"
	}
	after := page[at:]
	if i := strings.Index(after, "<p class="); i > 0 {
		after = after[:i]
	}
	if i := strings.Index(after, "field-errors"); i < 0 {
		return ""
	} else {
		after = after[i:]
	}
	return strings.ReplaceAll(after, "&#039;", "'")
}

// Un refus dit le champ et l'adresse en cause, garde ce qui a été saisi, et ne crée rien.
func TestNewReverseProxyRefusals(t *testing.T) {
	b := proxySetup(t)
	admin := b.login("admin")
	const first = "http://192.0.2.10:8080"
	b.run.Reset()
	for name, tc := range map[string]struct {
		form        url.Values
		field, want string
	}{
		"nom parmi plusieurs adresses":   {newProxy("www.example.test", "exwww01", first, "http://app.example.net:8080"), "otherAddresses", msgProxyNewName + " (app.example.net:8080)"},
		"première adresse par un nom":    {newProxy("www.example.test", "exwww01", "http://localhost:3000", "http://127.0.0.1:3001"), "reverseProxyUrl", msgProxyNewName + " (localhost:3000)"},
		"autre protocole":                {newProxy("www.example.test", "exwww01", first, "https://192.0.2.11:8080"), "otherAddresses", msgProxyNewSameForm + " (https://192.0.2.11:8080)"},
		"autre chemin":                   {newProxy("www.example.test", "exwww01", first, "http://192.0.2.11:8080/app"), "otherAddresses", msgProxyNewSameForm + " (http://192.0.2.11:8080/app)"},
		"adresse sans protocole":         {newProxy("www.example.test", "exwww01", first, "192.0.2.11:8080"), "otherAddresses", siteops.MsgProxyAddressForm + " (192.0.2.11:8080)"},
		"service du serveur":             {newProxy("www.example.test", "exwww01", first, "http://127.0.0.1:8443"), "otherAddresses", siteops.MsgProxyTargetRefused + " (http://127.0.0.1:8443)"},
		"adresse à arguments":            {newProxy("www.example.test", "exwww01", first+"/?a=1", "", "/static"), "reverseProxyUrl", siteproxy.MsgNotConvertible},
		"trop d'adresses":                {newProxy("www.example.test", "exwww01", first, newProxyMany(proxyconf.MaxBackends)), "otherAddresses", msgProxyBackendsFull},
		"cache sans chemin":              {newProxy("www.example.test", "exwww01", first, "", ""), "cachePath", validate.MsgNotBlank},
		"chemin du cache mal formé":      {newProxy("www.example.test", "exwww01", first, "", "static"), "cachePath", proxyconf.MsgCachePath},
		"chemin du cache exclu":          {newProxy("www.example.test", "exwww01", first, "", "/admin/img", "/admin"), "cachePath", proxyconf.MsgCacheRuleExcluded},
		"chemin exclu mal formé":         {newProxy("www.example.test", "exwww01", first, "", "/", "admin"), "cacheExclude", proxyconf.MsgCachePath},
		"durée hors de la liste":         {with(newProxy("www.example.test", "exwww01", first, "", "/"), "cacheDuration", "42"), "cacheDuration", proxyconf.MsgCacheDuration},
		"compte refusé, adresses aussi":  {newProxy("www.example.test", "ex", first, "http://app.example.net:8080"), "otherAddresses", msgProxyNewName},
		"adresse et cache refusés (un)":  {newProxy("www.example.test", "exwww01", first, "http://app.example.net:8080", ""), "otherAddresses", msgProxyNewName},
		"adresse et cache refusés (bis)": {newProxy("www.example.test", "exwww01", first, "http://app.example.net:8080", ""), "cachePath", validate.MsgNotBlank},
	} {
		code, page := b.create(admin, tc.form)
		// Le message est sous le champ en cause, et la valeur saisie est gardée.
		if got := newProxyErrors(page, tc.field); code != 200 || !strings.Contains(got, tc.want) {
			t.Errorf("%s : %d, %q absent sous %s : %s", name, code, tc.want, tc.field, got)
		}
		if others := tc.form.Get("otherAddresses"); others != "" && !strings.Contains(page, strings.TrimSpace(strings.Split(others, "\n")[0])) {
			t.Errorf("%s : saisie perdue", name)
		}
		if checked := strings.Contains(page, `checked="checked"`); checked != tc.form.Has("cache") {
			t.Errorf("%s : case du cache", name)
		}
		if b.siteID("www.example.test") != 0 {
			t.Fatalf("%s : le site a été créé", name)
		}
	}
	if got := b.commands(); got != "" {
		t.Errorf("un refus a lancé %s", got)
	}
	// Un Client ne crée pas de site.
	client := b.login("client")
	if code, loc := b.redirect(client, newProxyPage); code != http.StatusFound || loc != "/" {
		t.Errorf("Client : %d %s", code, loc)
	}
}

// Tous les refus sont montrés au premier envoi (G-497) : ceux des autres adresses et du cache
// n'attendent pas que la première adresse soit juste. Un message nomme tous les éléments qu'il
// refuse.
func TestNewReverseProxyShowsEveryRefusal(t *testing.T) {
	b := proxySetup(t)
	admin := b.login("admin")
	b.run.Reset()
	const noSlash, form = proxyconf.MsgCachePath, siteops.MsgProxyAddressForm
	for name, tc := range map[string]struct {
		form url.Values
		want map[string][]string // champ : refus attendus, aucun sinon
	}{
		"première adresse sans protocole": {newProxy("www.example.test", "ex", "192.0.2.10:8080", "192.0.2.11:8080\nhttp://app.example.net:8080\n192.0.2.12:8080\nhttp://192.0.2.13:8080", "static", "admin", "/cart", "compte"),
			map[string][]string{"siteUser": {"This value is too short."}, "reverseProxyUrl": {form}, "otherAddresses": {form + " (192.0.2.11:8080, 192.0.2.12:8080)", msgProxyNewName + " (app.example.net:8080)"},
				"cachePath": {noSlash}, "cacheExclude": {noSlash + " (admin, compte)"}}},
		"première adresse vide": {newProxy("www.example.test", "exwww01", "", "https://192.0.2.11:8080", "", "/"),
			map[string][]string{"reverseProxyUrl": {validate.MsgNotBlank}, "cachePath": {validate.MsgNotBlank}, "cacheExclude": {proxyconf.MsgCacheExcludeRoot + " (/)"}}},
		"première adresse à arguments": {newProxy("www.example.test", "exwww01", "http://192.0.2.10/?a=1", "ftp://192.0.2.11"),
			map[string][]string{"reverseProxyUrl": {siteproxy.MsgNotConvertible}, "otherAddresses": {form + " (ftp://192.0.2.11)"}}},
		"noms et protocole": {newProxy("www.example.test", "exwww01", "http://localhost:3000", "192.0.2.11:8080"),
			map[string][]string{"reverseProxyUrl": {msgProxyNewName + " (localhost:3000)"}, "otherAddresses": {form + " (192.0.2.11:8080)"}}},
		"trop d'adresses et durée": {with(newProxy("www.example.test", "exwww01", "192.0.2.10", newProxyMany(proxyconf.MaxBackends+1), "/admin/img", "/admin"), "cacheDuration", "42"),
			map[string][]string{"reverseProxyUrl": {form}, "otherAddresses": {msgProxyBackendsFull}, "cacheDuration": {proxyconf.MsgCacheDuration}, "cachePath": {proxyconf.MsgCacheRuleExcluded}}},
		"cache décoché": {with(newProxy("www.example.test", "exwww01", "192.0.2.10:8080", ""), "cachePath", "static", "cacheExclude", "admin", "cacheDuration", "42"),
			map[string][]string{"reverseProxyUrl": {form}}},
	} {
		code, page := b.create(admin, tc.form)
		for _, field := range []string{"siteUser", "reverseProxyUrl", "otherAddresses", "cachePath", "cacheDuration", "cacheExclude"} {
			got := newProxyErrors(page, field)
			if code != 200 || (got == "") != (len(tc.want[field]) == 0) {
				t.Errorf("%s : %d, sous %s : %q", name, code, field, got)
			}
			for _, want := range tc.want[field] {
				if strings.Count(got, want) != 1 {
					t.Errorf("%s : %q sous %s : %q", name, want, field, got)
				}
			}
		}
		if b.siteID("www.example.test") != 0 {
			t.Fatalf("%s : le site a été créé", name)
		}
	}
	if got := b.commands(); got != "" {
		t.Errorf("un refus a lancé %s", got)
	}
}

// newProxyMany : n adresses différentes, une par ligne.
func newProxyMany(n int) string {
	var out strings.Builder
	for i := range n {
		fmt.Fprintf(&out, "http://192.0.2.%d:9000\n", 100+i)
	}
	return out.String()
}

// Une configuration refusée après la création laisse un reverse proxy simple en service, et le dit
// sur l'onglet où finir.
func TestNewReverseProxyFallsBackToSimple(t *testing.T) {
	b := proxySetup(t)
	admin := b.login("admin")
	for _, tc := range []struct{ domain, user, others, path, tab string }{
		{"www.example.test", "exwww01", "http://192.0.2.11:8080", "/", "balancing"},
		{"app.example.test", "exapp01", "", "/static", "cache"},
	} {
		tests := 0
		b.run.refuse = func(c system.Cmd) error { // le vhost simple passe, le suivant est refusé
			if c.Name == system.NginxTest().Name {
				if tests++; tests > 1 && tests < 4 {
					return nginxRefuses(c)
				}
			}
			return nil
		}
		code, body := b.create(admin, newProxy(tc.domain, tc.user, "http://192.0.2.10:8080", tc.others, tc.path))
		b.run.refuse = nil
		back := "/site/" + tc.domain + "/reverse-proxy/" + tc.tab
		if code != http.StatusFound || body != back {
			t.Fatalf("%s : %d", tc.domain, code)
		}
		id := b.siteID(tc.domain)
		if px, err := b.svc.Read(context.Background(), id); err != nil || px.Mode != proxyconf.ModeSimple || !strings.Contains(b.state(id).file, "proxy_pass http://192.0.2.10:8080;") {
			t.Errorf("%s : %+v %v", tc.domain, px, err)
		}
		if found, _ := b.zone(id); found {
			t.Errorf("%s : zone de cache laissée", tc.domain)
		}
		_, page := b.get(admin, back)
		if !strings.Contains(page, "Site has been created.") || !strings.Contains(page, msgProxyNewNotApplied+" "+siteproxy.MsgVhostFailed) {
			t.Errorf("%s : message", tc.domain)
		}
		if ev := b.events(); !strings.Contains(ev, `"configured":false`) {
			t.Errorf("%s : journal d'audit : %s", tc.domain, ev)
		}
	}
}
