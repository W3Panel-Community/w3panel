package panel

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"w3panel/internal/proxyconf"
	"w3panel/internal/siteops"
	"w3panel/internal/siteproxy"
	"w3panel/internal/system"
	"w3panel/internal/vhost"
	"w3panel/resources"
)

// G-489 (todo_reverse-proxy-natif.md, lot R1) : les trois états d'un reverse proxy dans le panneau,
// pour les trois rôles. Les formulaires des onglets sont éprouvés dans siteproxy_routing_test.go,
// siteproxy_balancing_test.go et siteproxy_cache_test.go.

var proxyRoles = []string{"client", "manager", "admin"}

// makeManual remplace une directive du vhost, comme un administrateur dans l'éditeur.
func (b *proxyBench) makeManual(id int64) {
	b.t.Helper()
	tpl := strings.Replace(b.site(id).VhostTemplate, "client_max_body_size 512M;", "client_max_body_size 2G;", 1)
	if tpl == b.site(id).VhostTemplate {
		b.t.Fatal("directive absente du modèle livré")
	}
	b.setTemplate(id, tpl)
}

// severalBackends : deux groupes, le second à deux backends.
func severalBackends(t *testing.T, b *proxyBench, id int64) *proxyconf.Config {
	t.Helper()
	c := mustLoad(t, b, id).Config.Clone()
	c.Groups = append(c.Groups, proxyconf.Group{ID: "g2", Name: "API", Scheme: proxyconf.SchemeHTTP, Method: proxyconf.MethodRoundRobin, Backends: []proxyconf.Backend{
		{Host: "192.0.2.31", Port: 9000, Weight: 1, Role: proxyconf.RoleActive}, {Host: "192.0.2.32", Port: 9000, Weight: 1, Role: proxyconf.RoleActive}}})
	return c
}

// Un reverse proxy simple a les trois onglets sans rien avoir à activer ; ils montrent ce que son
// adresse donne, et les lire n'écrit rien. Un Client n'a aucun formulaire.
func TestReverseProxyTabsOfASimpleSite(t *testing.T) {
	b := proxySetup(t)
	id := b.addProxy("app.example.test", "exapp01", "http://192.0.2.20:3000")
	b.grant(id)
	b.exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'static', 'static.example.test', 'static.example.test', 'exstat01', 0, 'server { }', 0, 0)`)
	simple := b.state(id)
	const base = "/site/app.example.test/"
	b.run.Reset()
	for _, who := range proxyRoles {
		c := b.login(who)
		if code, loc := b.redirect(c, base+"reverse-proxy"); code != http.StatusFound || loc != base+"reverse-proxy/routing" {
			t.Errorf("%s, adresse courte : %d %s", who, code, loc)
		}
		_, settings := b.get(c, base+"settings")
		for tab, want := range map[string][]string{
			"routing":   {`data-rproxy-rule="|/"`, "WebSocket", "3600"},
			"balancing": {`data-rproxy-backend="192.0.2.20:3000"`, `data-rproxy-state="unobserved"`, "data-rproxy-not-yet"},
			"cache":     {`data-rproxy-cache="off"`},
		} {
			code, page := b.get(c, base+"reverse-proxy/"+tab)
			if code != 200 || !strings.Contains(page, `data-rproxy="`+tab+`"`) {
				t.Fatalf("%s, onglet %s : %d", who, tab, code)
			}
			for _, w := range want {
				if !strings.Contains(page, w) {
					t.Errorf("%s, onglet %s : %q absent", who, tab, w)
				}
			}
			client := who == "client"
			if strings.Contains(page, "data-rproxy-read-only") != client || strings.Contains(page, "data-rproxy-simple") == client {
				t.Errorf("%s, onglet %s : mention de lecture seule ou de l'état simple", who, tab)
			}
			// Routing et Load Balancing : formulaires fermés, un bouton les ouvre (G-494). Un Client n'a
			// ni le bouton ni le formulaire, même en écrivant l'adresse lui-même.
			form := regexp.MustCompile(`<form[^>]*action="[^"]*/reverse-proxy`)
			if open := map[string]string{"routing": "?add=rule", "balancing": "?add=group"}[tab]; open != "" {
				if form.MatchString(page) || strings.Contains(page, open) == client {
					t.Errorf("%s, onglet %s : formulaire ouvert, ou bouton d'ajout", who, tab)
				}
				_, page = b.get(c, base+"reverse-proxy/"+tab+open)
			}
			if got := form.MatchString(page); got == client {
				t.Errorf("%s, onglet %s : formulaire présent = %v", who, tab, got)
			}
			if !strings.Contains(settings, `href="`+base+"reverse-proxy/"+tab+`"`) {
				t.Errorf("%s : onglet %s absent du menu du site", who, tab)
			}
		}
	}
	b.unchanged("lecture des onglets", id, simple)
	if got := b.commands(); got != "" {
		t.Errorf("lecture des onglets : commandes %s", got)
	}
	// Un site d'un autre type n'a ni les onglets ni les pages.
	admin := b.login("admin")
	if _, page := b.get(admin, "/site/static.example.test/settings"); strings.Contains(page, "/reverse-proxy/") {
		t.Error("onglets d'un reverse proxy sur un site statique")
	}
	for _, path := range []string{"", "/routing", "/balancing", "/cache"} {
		if code, _ := b.get(admin, "/site/static.example.test/reverse-proxy"+path); code != http.StatusNotFound {
			t.Errorf("page %q sur un site statique : %d", path, code)
		}
	}
	// Un Client sans accès au site n'y arrive pas par ces pages.
	b.addProxy("other.example.test", "exother1", "http://192.0.2.50:3000")
	if code, page := b.get(b.login("client"), "/site/other.example.test/reverse-proxy/routing"); code == http.StatusOK || strings.Contains(page, "192.0.2.50") {
		t.Errorf("site d'un autre : %d", code)
	}
}

// Décision D1 : le premier réglage enregistré convertit le site ; il sert la même chose qu'avant, au
// réglage près. Un refus de nginx le laisse à l'état simple. Les autres sites ne changent pas.
func TestFirstSettingConvertsTheSite(t *testing.T) {
	b := proxySetup(t)
	id := b.addProxy("www.example.test", "exwww01", "http://192.0.2.10:8080/app/")
	apart := b.addProxy("app.example.test", "exapp01", "https://192.0.2.20")
	simple, untouched := b.state(id), b.state(apart)
	const domain = "www.example.test"
	admin := b.login("admin")

	// Renommer le groupe ne change rien à ce que le vhost sert.
	rename := func() (int, string) {
		return b.send(admin, domain, "balancing", "", url.Values{"id": {"g1"}, "name": {"Main"}, "scheme": {"http"}, "method": {proxyconf.MethodRoundRobin}})
	}
	b.run.refuse = nginxRefuses
	code, page := rename()
	if code != http.StatusUnprocessableEntity || !strings.Contains(page, siteproxy.MsgVhostFailed) || !strings.Contains(page, "unknown directive") {
		t.Errorf("refus de nginx : %d", code)
	}
	b.unchanged("refus de nginx", id, simple)
	b.run.refuse = nil
	b.run.Reset()
	code, page = rename()
	b.saved("premier réglage", code, page, domain, "balancing")
	if got := b.commands(); got != "écriture de exwww01.conf | nginx -t | systemctl reload nginx" {
		t.Errorf("commandes : %s", got)
	}
	after := b.state(id)
	if !after.configured || after.previous != "" || after.url != simple.url {
		t.Fatalf("site non converti : %+v", after)
	}
	if vhostServes(simple.file) != vhostServes(after.file) {
		t.Errorf("le vhost ne sert pas la même chose\n--- avant\n%s\n--- après\n%s", vhostServes(simple.file), vhostServes(after.file))
	}
	redirect := vhost.RenderNames(resources.RedirectVhost, b.vhostSite(id))
	if !strings.HasPrefix(after.template, redirect+proxyconf.Marker) || !strings.Contains(after.file, "access.log "+vhost.ProxyLogFormat+";") {
		t.Errorf("modèle enregistré\n%s", after.template)
	}
	if p := mustLoad(t, b, id); p.UpdatedBy != "admin" || p.Config.Groups[0].Name != "Main" {
		t.Errorf("document : %+v par %q", p.Config.Groups, p.UpdatedBy)
	}
	if ev := b.events(); !strings.Contains(ev, "SITE_REVERSE_PROXY_GROUP {") {
		t.Errorf("journal d'audit : %s", ev)
	}
	b.unchanged("autre site", apart, untouched)
	// Les onglets ne disent plus que rien n'est réglé, et la page cite les bornes de nginx en chiffres.
	_, page = b.get(admin, "/site/"+domain+"/reverse-proxy/balancing")
	if strings.Contains(page, "data-rproxy-simple") || strings.Contains(page, "data-rproxy-not-yet") {
		t.Error("site configuré montré comme simple")
	}
	for _, want := range []string{"aside for 30 seconds after 3 failed requests within 30 seconds", "last 2000 lines"} {
		if !strings.Contains(page, want) {
			t.Errorf("onglet Load Balancing : %q absent", want)
		}
	}
}

// Décision D5 : les onglets d'un vhost manuel disent pourquoi ils sont vides, et ne l'écrivent jamais
// sans le bouton. Le bouton est aux administrateurs et aux gestionnaires de sites ; l'ancien vhost
// reste dans le journal d'audit.
func TestManualVhostTabs(t *testing.T) {
	b := proxySetup(t)
	const domain, base = "www.example.test", "/site/www.example.test/reverse-proxy/"
	id := b.addProxy(domain, "exwww01", "http://192.0.2.10:8080")
	b.grant(id)
	token := map[string]string{}
	session := map[string]*http.Client{}
	for _, who := range proxyRoles { // jetons pris tant que les formulaires existent
		session[who] = b.login(who)
		if who != "client" {
			token[who] = b.tokenOf(session[who], base+"cache", "_token")
		}
	}
	b.makeManual(id)
	manual := b.state(id)
	b.run.Reset()
	for _, who := range proxyRoles {
		for _, tab := range []string{"routing", "balancing", "cache"} {
			code, page := b.get(session[who], base+tab)
			if code != 200 || !strings.Contains(page, `data-rproxy="manual"`) || !strings.Contains(page, siteproxy.MsgManualVhost) || !strings.Contains(page, `data-site-tab="rproxy-`+tab+`"`) {
				t.Errorf("%s, onglet %s d'un vhost manuel : %d", who, tab, code)
			}
			if got := strings.Contains(page, "data-rproxy-generate"); got != (who != "client") {
				t.Errorf("%s, onglet %s : bouton présent = %v", who, tab, got)
			}
		}
	}
	// Un formulaire d'onglet, avec un jeton valable, n'écrit pas par-dessus un vhost manuel.
	code, loc := b.post(session["admin"], base+"routing", with(rule("", "/api", "g1", proxyconf.PresetHTTP), "_token", token["admin"]))
	if code != http.StatusFound || loc != base+"routing" {
		t.Errorf("règle envoyée à un vhost manuel : %d %s", code, loc)
	}
	// Sans jeton, ou par un Client : refusé.
	for _, who := range proxyRoles {
		if code, _ := b.post(session[who], base+"generate", url.Values{"_token": {"x"}}); code != http.StatusForbidden {
			t.Errorf("%s sans jeton : %d", who, code)
		}
	}
	b.exec(`UPDATE user SET role = 'ROLE_USER' WHERE user_name = 'manager'`)
	b.exec(`INSERT INTO user_sites (user_id, site_id) SELECT id, ? FROM user WHERE user_name = 'manager'`, id)
	if code, _ := b.post(session["manager"], base+"generate", url.Values{"_token": {token["manager"]}}); code != http.StatusFound {
		t.Errorf("Client avec un jeton valable : %d", code)
	}
	b.unchanged("vhost manuel", id, manual)
	if got := b.commands(); got != "" {
		t.Errorf("vhost manuel : commandes %s", got)
	}
	if ev := b.events(); strings.Contains(ev, "SITE_REVERSE_PROXY_") {
		t.Errorf("journal d'audit : %s", ev)
	}
	b.exec(`UPDATE user SET role = 'ROLE_SITE_MANAGER' WHERE user_name = 'manager'`)

	// nginx refuse : le vhost manuel reste, et le refus est dit.
	b.run.refuse = nginxRefuses
	b.post(session["manager"], base+"generate", url.Values{"_token": {token["manager"]}})
	if _, page := b.get(session["manager"], base+"routing"); !strings.Contains(page, siteproxy.MsgVhostFailed) {
		t.Error("refus de nginx non dit")
	}
	b.unchanged("refus de nginx", id, manual)
	b.run.refuse = nil

	if code, loc := b.post(session["manager"], base+"generate", url.Values{"_token": {token["manager"]}}); code != http.StatusFound || loc != base+"routing" {
		t.Errorf("vhost généré : %d %s", code, loc)
	}
	if got := b.state(id); !got.configured || strings.Contains(got.file, "client_max_body_size 2G;") || !strings.Contains(got.file, "proxy_pass http://192.0.2.10:8080;") {
		t.Errorf("vhost généré : %+v", got)
	}
	if _, page := b.get(session["manager"], base+"routing"); !strings.Contains(page, msgProxyGenerated) || !strings.Contains(page, `data-rproxy="routing"`) {
		t.Error("onglet après le remplacement")
	}
	if ev := b.events(); strings.Count(ev, "SITE_REVERSE_PROXY_GENERATE {") != 1 || !strings.Contains(ev, "client_max_body_size 2G;") {
		t.Errorf("ancien vhost absent du journal d'audit : %s", ev)
	}
	// Une seconde fois : rien à faire.
	b.run.Reset()
	b.post(session["manager"], base+"generate", url.Values{"_token": {token["manager"]}})
	if got := b.commands(); got != "" || strings.Count(b.events(), "SITE_REVERSE_PROXY_GENERATE {") != 1 {
		t.Errorf("déjà généré : commandes %s", got)
	}
}

// Une adresse qu'une configuration ne sait pas dire : la raison, un renvoi vers Paramètres, et pas
// de bouton. L'adresse se change dans Paramètres, et les onglets s'ouvrent.
func TestAddressThatCannotBeConfigured(t *testing.T) {
	b := proxySetup(t)
	id := b.addProxy("app.example.test", "exapp01", "http://192.0.2.20:3000/app?x=1")
	admin := b.login("admin")
	_, page := b.get(admin, "/site/app.example.test/reverse-proxy/routing")
	if !strings.Contains(page, siteproxy.MsgNotConvertible) || strings.Contains(page, "data-rproxy-generate") || !strings.Contains(page, `href="/site/app.example.test/settings"`) {
		t.Error("adresse avec des arguments")
	}
	if code, body := b.setAddress(admin, "app.example.test", "http://192.0.2.20:3000/app"); code != http.StatusFound {
		t.Fatalf("adresse changée : %d %s", code, body)
	}
	if b.state(id).configured {
		t.Error("site configuré par un simple changement d'adresse")
	}
	if _, page = b.get(admin, "/site/app.example.test/reverse-proxy/routing"); !strings.Contains(page, `data-rproxy="routing"`) {
		t.Error("onglets encore fermés")
	}
}

// setAddress envoie le champ « Application address » des Paramètres.
func (b *proxyBench) setAddress(c *http.Client, domain, address string) (int, string) {
	b.t.Helper()
	page := "/site/" + domain + "/settings"
	return b.post(c, page, url.Values{"site_reverse_proxy_settings[reverseProxyUrl]": {address},
		"site_reverse_proxy_settings[_token]": {b.tokenOf(c, page, "site_reverse_proxy_settings[_token]")}, "site_reverse_proxy_settings[submit]": {""}})
}

// Décision D3 : l'adresse reste dans Paramètres tant que le site a un seul backend, configuré ou
// non, et un Client la change comme avant, vers une adresse IP publique seulement. Le reste de la
// configuration ne bouge pas. Plusieurs backends : un renvoi vers Load Balancing.
func TestAddressInSettings(t *testing.T) {
	b := proxySetup(t)
	const domain = "app.example.test"
	id := b.addProxy(domain, "exapp01", "http://192.0.2.20:3000")
	b.grant(id)
	admin, client := b.login("admin"), b.login("client")

	// Site simple : reste simple.
	if code, body := b.setAddress(client, domain, "http://203.0.113.5:8080"); code != http.StatusFound {
		t.Fatalf("site simple, Client : %d %s", code, body)
	}
	if got := b.state(id); got.configured || got.url != "http://203.0.113.5:8080" || !strings.Contains(got.file, "proxy_pass http://203.0.113.5:8080;") {
		t.Errorf("site simple : %+v", got)
	}

	// Site configuré, avec une règle de chemin et un cache : seuls le backend et le chemin changent.
	code, body := b.send(admin, domain, "routing", "", with(rule("", "/api", "g1", proxyconf.PresetHTTP), "rewrite", proxyconf.RewriteStrip))
	b.saved("règle", code, body, domain, "routing")
	b.run.Reset()
	if code, body := b.setAddress(client, domain, "https://203.0.113.6/base/"); code != http.StatusFound {
		t.Fatalf("site configuré, Client : %d %s", code, body)
	}
	got := b.state(id)
	c := mustLoad(t, b, id)
	if !got.configured || got.url != "https://203.0.113.6:443/base/" || !strings.Contains(got.file, "proxy_pass https://203.0.113.6:443/base/;") {
		t.Errorf("site configuré : %+v", got)
	}
	if len(c.Config.Rules) != 2 || c.Config.Rules[1].Path != "/api" || c.Config.Rules[1].Rewrite.Mode != proxyconf.RewriteStrip || c.Config.Groups[0].Scheme != proxyconf.SchemeHTTPS || c.UpdatedBy != "client" {
		t.Errorf("configuration : %+v par %q", c.Config, c.UpdatedBy)
	}
	if got := b.commands(); got != "écriture de exapp01.conf | nginx -t | systemctl reload nginx" {
		t.Errorf("commandes : %s", got)
	}
	// Même adresse renvoyée : rien à faire.
	b.run.Reset()
	b.setAddress(client, domain, got.url)
	if cmds := b.commands(); cmds != "" {
		t.Errorf("même adresse : commandes %s", cmds)
	}
	b.unchanged("même adresse", id, got)

	// Refusé, et dit dans la page : adresse locale, privée ou nom d'hôte pour un Client ; adresse
	// qu'une configuration ne sait pas dire, et refus de nginx, pour tous.
	for _, bad := range []string{"http://127.0.0.1:8000", "http://10.0.0.5:80", "http://backend.example.com"} {
		if code, _ := b.setAddress(client, domain, bad); code != http.StatusOK {
			t.Errorf("Client, %s : %d", bad, code)
		}
	}
	if code, page := b.setAddress(admin, domain, "http://203.0.113.7/?x=1"); code != http.StatusOK || !strings.Contains(page, siteproxy.MsgNotConvertible) {
		t.Errorf("adresse avec des arguments : %d", code)
	}
	b.run.refuse = nginxRefuses
	if code, page := b.setAddress(admin, domain, "http://203.0.113.7"); code != http.StatusOK || !strings.Contains(page, siteproxy.MsgVhostFailed) {
		t.Errorf("refus de nginx : %d", code)
	}
	b.run.refuse = nil
	b.unchanged("adresses refusées", id, got)

	// Plusieurs backends : plus de champ ; l'adresse envoyée quand même est refusée par le cœur.
	if err := b.svc.Save(context.Background(), id, "admin", severalBackends(t, b, id)); err != nil {
		t.Fatal(err)
	}
	got = b.state(id)
	for who, c := range map[string]*http.Client{"admin": admin, "client": client} {
		code, page := b.get(c, "/site/"+domain+"/settings")
		if code != 200 || strings.Contains(page, "site_reverse_proxy_settings") || !strings.Contains(page, "data-proxy-backends") || !strings.Contains(page, `href="/site/`+domain+`/reverse-proxy/balancing"`) {
			t.Errorf("%s, Paramètres avec plusieurs backends : %d", who, code)
		}
	}
	if err := b.svc.SetAddress(context.Background(), id, "client", "http://203.0.113.8"); codeOf(err) != proxyconf.CodeInvalid || !strings.Contains(err.Error(), siteproxy.MsgSeveral) {
		t.Errorf("adresse avec plusieurs backends : %v", err)
	}
	b.unchanged("plusieurs backends", id, got)
}

// Décision D2 : le vhost se modifie à la main tant que rien n'est configuré ; ensuite il est en
// lecture seule pour tous, et un bouton, jamais montré à un Client, ramène au vhost simple.
func TestVhostTabOfAReverseProxy(t *testing.T) {
	b := proxySetup(t)
	const domain, tab, reset = "app.example.test", "/site/app.example.test/vhost", "/site/app.example.test/reverse-proxy/reset"
	id := b.addProxy(domain, "exapp01", "http://192.0.2.20:3000")
	b.grant(id)
	simple := b.state(id)
	sessions := map[string]*http.Client{}
	for _, who := range proxyRoles {
		sessions[who] = b.login(who)
		_, page := b.get(sessions[who], tab)
		if strings.Contains(page, `name="vhost-template"`) != (who != "client") || strings.Contains(page, "data-vhost-managed") || strings.Contains(page, "data-rproxy-reset") {
			t.Errorf("%s, vhost d'un site simple", who)
		}
	}
	admin := sessions["admin"]
	editor := b.tokenOf(admin, tab, "token")
	form := b.tokenOf(admin, "/site/"+domain+"/reverse-proxy/cache", "_token")

	// Revenir au vhost simple d'un site simple n'a pas de sens : dit, sans commande.
	b.run.Reset()
	b.post(admin, reset, url.Values{"_token": {form}})
	if _, page := b.get(admin, tab); !strings.Contains(page, proxyconf.MsgNotConfigured) || b.commands() != "" {
		t.Error("retour au vhost simple d'un site simple")
	}

	code, body := b.send(admin, domain, "routing", "", rule("", "/api", "g1", proxyconf.PresetHTTP))
	b.saved("règle", code, body, domain, "routing")
	held := b.state(id)
	b.run.Reset()
	for _, who := range proxyRoles {
		_, page := b.get(sessions[who], tab)
		if !strings.Contains(page, "data-vhost-managed") || strings.Contains(page, `name="vhost-template"`) || strings.Contains(page, "save-vhost-template") || !strings.Contains(page, "location ~ ^/api(/|$)") {
			t.Errorf("%s, vhost d'un site configuré", who)
		}
		if got := strings.Contains(page, "data-rproxy-reset"); got != (who != "client") {
			t.Errorf("%s : bouton de retour présent = %v", who, got)
		}
		if code, _ := b.post(sessions[who], reset, url.Values{"_token": {"x"}}); code != http.StatusForbidden {
			t.Errorf("%s, retour sans jeton : %d", who, code)
		}
	}
	if code, loc := b.post(admin, tab, url.Values{"token": {editor}, "vhost-template": {"server { listen 80; }"}}); code != http.StatusFound || loc != tab {
		t.Errorf("enregistrement d'un vhost généré : %d %s", code, loc)
	}
	if _, page := b.get(admin, tab); !strings.Contains(page, siteops.MsgVhostManaged) {
		t.Error("refus de l'enregistrement non dit")
	}
	// Un jeton valable ne suffit pas à un Client.
	manager := sessions["manager"]
	token := b.tokenOf(manager, "/site/"+domain+"/reverse-proxy/cache", "_token")
	b.exec(`UPDATE user SET role = 'ROLE_USER' WHERE user_name = 'manager'`)
	b.exec(`INSERT INTO user_sites (user_id, site_id) SELECT id, ? FROM user WHERE user_name = 'manager'`, id)
	if code, loc := b.post(manager, reset, url.Values{"_token": {token}}); code != http.StatusFound || loc != tab {
		t.Errorf("retour par un Client : %d %s", code, loc)
	}
	b.unchanged("vhost généré", id, held)
	if got := b.commands(); got != "" {
		t.Errorf("vhost généré : commandes %s", got)
	}

	if code, loc := b.post(admin, reset, url.Values{"_token": {form}}); code != http.StatusFound || loc != tab {
		t.Errorf("retour au vhost simple : %d %s", code, loc)
	}
	b.unchanged("retour au vhost simple", id, simple)
	if _, page := b.get(admin, tab); !strings.Contains(page, msgProxyReset) || !strings.Contains(page, `name="vhost-template"`) {
		t.Error("éditeur après le retour au vhost simple")
	}
	if ev := b.events(); strings.Count(ev, "SITE_REVERSE_PROXY_RESET {") != 1 {
		t.Errorf("journal d'audit : %s", ev)
	}
}

// Une seule carte crée un reverse proxy, à l'état simple, avec ses trois onglets.
func TestCreateAReverseProxy(t *testing.T) {
	b := proxySetup(t)
	admin := b.login("admin")
	_, page := b.get(admin, "/site/new")
	if strings.Count(page, `href="/site/new/reverse-proxy"`) != 1 || strings.Contains(page, "data-proxy-card") {
		t.Error("cartes de « Créer un site »")
	}
	// Nom de la carte : « Proxy Management », le même dans toutes les langues (G-493).
	home, err := url.Parse(b.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"fr", "en"} {
		admin.Jar.SetCookies(home, []*http.Cookie{{Name: "locale", Value: lang, Path: "/"}})
		if _, page := b.get(admin, "/site/new"); !strings.Contains(page, `<html lang="`+lang) || !strings.Contains(page, ">Proxy Management<") {
			t.Errorf("carte du reverse proxy (%s)", lang)
		}
	}
	// La carte dit les trois usages, et la page porte le même nom qu'elle (G-494).
	if _, page := b.get(admin, "/site/new"); strings.Count(page, "Reverse proxy, load balancing, cache") != 1 {
		t.Error("la carte ne dit pas à quoi elle sert")
	}
	_, page = b.get(admin, "/site/new/reverse-proxy")
	for _, want := range []string{"Proxy Management", "data-proxy-intro", "Application address", "data-proxy-login>"} {
		if !strings.Contains(page, want) {
			t.Errorf("page de création sans %q", want)
		}
	}
	tok := b.tokenOf(admin, "/site/new/reverse-proxy", "site_new_reverse_proxy[_token]")
	code, loc := b.post(admin, "/site/new/reverse-proxy", url.Values{"site_new_reverse_proxy[domainName]": {"www.example.test"}, "site_new_reverse_proxy[siteUser]": {"exwww01"},
		"site_new_reverse_proxy[reverseProxyUrl]": {"http://192.0.2.10:8080"}, "site_new_reverse_proxy[_token]": {tok}})
	if code != http.StatusFound {
		t.Fatalf("création : %d %s", code, loc)
	}
	var id int64
	if err := b.db.QueryRow(`SELECT id FROM site WHERE domain_name = 'www.example.test'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if st := b.state(id); st.configured || strings.Contains(st.template, proxyconf.Marker) || !strings.Contains(st.file, "proxy_pass http://192.0.2.10:8080;") {
		t.Errorf("site créé : %+v", st)
	}
	if px, err := b.svc.Read(context.Background(), id); err != nil || px.Mode != proxyconf.ModeSimple {
		t.Errorf("état du site créé : %+v %v", px, err)
	}
	if code, page := b.get(admin, "/site/www.example.test/reverse-proxy/balancing"); code != 200 || !strings.Contains(page, `data-rproxy-backend="192.0.2.10:8080"`) {
		t.Errorf("onglet Load Balancing du site créé : %d", code)
	}
}

// Une panne (et non un refus) est dite sans détail technique, et ne laisse rien.
func TestReverseProxyBreakdownHidesDetails(t *testing.T) {
	b := proxySetup(t)
	id := b.addProxy("app.example.test", "exapp01", "http://192.0.2.20:3000")
	simple := b.state(id)
	admin := b.login("admin")
	b.run.refuse = func(c system.Cmd) error {
		if strings.HasPrefix(c.Name, "écriture de") {
			return &system.Error{Name: c.Name, Code: 1, Stderr: "disk detail"}
		}
		return nil
	}
	code, page := b.send(admin, "app.example.test", "routing", "", rule("", "/api", "g1", proxyconf.PresetHTTP))
	if code != http.StatusUnprocessableEntity || !strings.Contains(page, msgProxyFailed) || strings.Contains(page, "disk detail") || !strings.Contains(page, `value="/api"`) {
		t.Errorf("panne : %d", code)
	}
	b.run.refuse = nil
	b.unchanged("panne", id, simple)
}

// G-494 : une adresse sans http:// est refusée avec la forme attendue, à la création comme dans les
// Paramètres ; les clés SSH ne sont dépliées que si elles sont en cause.
func TestReverseProxyAddressWithoutProtocol(t *testing.T) {
	b := proxySetup(t)
	id := b.addProxy("app.example.test", "exapp01", "http://192.0.2.20:3000")
	admin := b.login("admin")
	tok := b.tokenOf(admin, "/site/new/reverse-proxy", "site_new_reverse_proxy[_token]")
	create := func(address, keys string) string {
		t.Helper()
		code, page := b.post(admin, "/site/new/reverse-proxy", url.Values{"site_new_reverse_proxy[domainName]": {"www.example.test"}, "site_new_reverse_proxy[siteUser]": {"exwww01"},
			"site_new_reverse_proxy[reverseProxyUrl]": {address}, "site_new_reverse_proxy[sshKeys]": {keys}, "site_new_reverse_proxy[_token]": {tok}})
		if code == http.StatusFound {
			t.Fatalf("création acceptée avec %q", address)
		}
		return page
	}
	page := create("10.0.0.5:3000", "")
	if !strings.Contains(page, siteops.MsgProxyAddressForm) || !strings.Contains(page, "data-proxy-login>") {
		t.Error("création : message ou champs SSH")
	}
	if page := create("http://192.0.2.10:8080", "pas une clé"); !strings.Contains(page, "data-proxy-login open>") {
		t.Error("création : une clé refusée laisse ses champs repliés")
	}
	settings := "/site/app.example.test/settings"
	if _, page := b.get(admin, settings); !strings.Contains(page, "data-proxy-login-link") || !strings.Contains(page, `href="/site/app.example.test/users"`) {
		t.Error("Paramètres : la page SSH / FTP n'est plus à portée")
	}
	held := b.state(id)
	if _, page := b.setAddress(admin, "app.example.test", "10.0.0.5:3000"); !strings.Contains(page, siteops.MsgProxyAddressForm) {
		t.Error("Paramètres : message")
	}
	b.unchanged("adresse sans protocole", id, held)
}
