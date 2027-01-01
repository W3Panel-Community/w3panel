package advproxy

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"w3panel/internal/proxyconf"
	"w3panel/internal/siteproxy"
	"w3panel/internal/vhost"
)

// Banc du lot P1 (G-481) : les formulaires des onglets Routing et Load Balancing dans le vrai
// panneau, jusqu'au vhost écrit par le cœur. Outils du banc dans module_test.go.

// taken : reverse proxy simple confié au module.
func (b *bench) taken(domain, user, target string) int64 {
	b.t.Helper()
	id := b.addProxy(domain, user, target)
	if err := b.mod.TakeSite(context.Background(), id, false); err != nil {
		b.t.Fatal(err)
	}
	return id
}

// alias : domaine associé du site, servi directement ou redirigé vers le principal.
func (b *bench) alias(id int64, name string, redirect bool) {
	b.t.Helper()
	b.exec(`INSERT INTO w3panel_site_domain (site_id, name, redirect, created_at) VALUES (?, ?, ?, '2027-01-01 00:00:00')`, id, name, redirect)
}

// send envoie un formulaire d'un onglet, avec le jeton de la page ; rend le code et la page (ou
// la destination du renvoi).
func (b *bench) send(c *http.Client, domain, tab, action string, form url.Values) (int, string) {
	b.t.Helper()
	page := "/site/" + domain + "/" + Name + "/" + tab
	form.Set("_token", b.tokenOf(c, page, "_token"))
	return b.post(c, page+action, form)
}

// saved : le formulaire a été accepté (renvoi vers l'onglet).
func (b *bench) saved(step string, code int, body, domain, tab string) {
	b.t.Helper()
	if want := "/site/" + domain + "/" + Name + "/" + tab; code != http.StatusFound || body != want {
		b.t.Fatalf("%s : %d %s", step, code, body)
	}
}

func group(name, scheme, host string, port int) url.Values {
	return url.Values{"id": {""}, "name": {name}, "scheme": {scheme}, "method": {proxyconf.MethodRoundRobin}, "host": {host}, "port": {strconv.Itoa(port)}}
}

// backend : formulaire d'un backend du groupe ; key vide : ajout.
func backend(group, key, host string, port int) url.Values {
	return url.Values{"group": {group}, "key": {key}, "host": {host}, "port": {strconv.Itoa(port)}, "weight": {"1"}, "role": {proxyconf.RoleActive}, "max_conns": {""}}
}

func rule(domain, path, group, preset string) url.Values {
	return url.Values{"key": {""}, "domain": {domain}, "path": {path}, "group": {group}, "preset": {preset}, "rewrite": {proxyconf.RewriteKeep}}
}

func with(form url.Values, pairs ...string) url.Values {
	for i := 0; i+1 < len(pairs); i += 2 {
		form.Set(pairs[i], pairs[i+1])
	}
	return form
}

// Critère du lot P1, du formulaire au vhost : deux groupes, une règle de chemin réécrite, une
// règle propre à un domaine avec nom annoncé et en-têtes, puis modification et retrait. Chaque
// envoi écrit le vhost par le cœur (« nginx -t », rechargement), enregistre le document rangé,
// garde le précédent et laisse une trace d'audit.
func TestRoutingForms(t *testing.T) {
	b := setup(t)
	id := b.taken("www.example.test", "exwww01", "http://192.0.2.10:8080")
	b.alias(id, "api.example.test", false)
	b.alias(id, "old.example.test", true)
	const domain = "www.example.test"
	admin := b.login("admin")

	// Le formulaire propose tous les domaines servis, jamais un domaine redirigé.
	_, page := b.get(admin, "/site/"+domain+"/"+Name+"/routing")
	for want, ok := range map[string]bool{`<option value="www.example.test"`: true, `<option value="api.example.test"`: true, `<option value="old.example.test"`: false,
		`data-advproxy-rule-form="add"`: true, `<option value="sse"`: true, `<option value="grpc"`: true, `name="header_name_9"`: true, `name="header_name_10"`: false} {
		if strings.Contains(page, want) != ok {
			t.Errorf("formulaire d'ajout : %q présent = %v", want, !ok)
		}
	}

	// Groupe de plus, depuis l'onglet Load Balancing.
	b.run.Reset()
	code, body := b.send(admin, domain, "balancing", "", group("API", "https", "192.0.2.20", 8443))
	b.saved("groupe", code, body, domain, "balancing")
	if got := b.commands(); !strings.Contains(got, "nginx -t") || !strings.Contains(got, "reload") {
		t.Errorf("groupe : commandes %q", got)
	}

	// Règle de chemin : « /api/ » saisi avec sa barre finale, préfixe retiré.
	code, body = b.send(admin, domain, "routing", "", with(rule("", "/api/", "g2", proxyconf.PresetHTTP), "rewrite", proxyconf.RewriteStrip))
	b.saved("règle de chemin", code, body, domain, "routing")
	st := b.state(id)
	for _, want := range []string{"location ~ ^/api(/|$) {", "rewrite ^/api/?(.*)$ /$1 break;", "proxy_pass https://192.0.2.20:8443;", "proxy_pass http://192.0.2.10:8080;"} {
		if !strings.Contains(st.file, want) {
			t.Errorf("règle de chemin : %q absent du vhost", want)
		}
	}
	if strings.Contains(st.file, "map $host") || strings.Contains(st.file, "@rproxy_") {
		t.Error("règle de chemin : renvoi par domaine écrit sans règle de domaine")
	}

	// Règle propre à un domaine : SSE, nom annoncé, en-têtes (dont une ligne vide, ignorée).
	code, body = b.send(admin, domain, "routing", "", with(rule("api.example.test", "/", "g2", proxyconf.PresetSSE), "host", "Backend.Example.com",
		"header_action_0", proxyconf.HeaderSend, "header_name_0", "X-Env", "header_value_0", "prod a'b #c",
		"header_action_2", proxyconf.HeaderRemove, "header_name_2", "X-Powered-By", "header_value_2", "ignored",
		"header_action_3", proxyconf.HeaderAdd, "header_name_3", "X-Frame-Options", "header_value_3", "DENY"))
	b.saved("règle de domaine", code, body, domain, "routing")
	before := st
	st = b.state(id)
	if st.previous != before.document {
		t.Error("règle de domaine : le document précédent n'est pas gardé")
	}
	c := mustLoad(t, b, id).Config
	if len(c.Rules) != 3 || c.Rules[0].Path != "/" || c.Rules[1].Path != "/api" || c.Rules[2].Domain != "api.example.test" {
		t.Fatalf("document : %+v", c.Rules)
	}
	if r := c.Rules[2]; r.Host != "backend.example.com" || r.Preset != proxyconf.PresetSSE || len(r.Headers) != 3 || r.Headers[1] != (proxyconf.Header{Action: proxyconf.HeaderRemove, Name: "X-Powered-By"}) {
		t.Errorf("règle de domaine : %+v", r)
	}
	site := strconv.FormatInt(id, 10)
	for _, want := range []string{"map $host $rproxy_" + site + "_1 {", "  api.example.test r3;", "error_page 418 = @rproxy_$rproxy_" + site + "_1;", "location @rproxy_r3 {",
		"proxy_set_header Host backend.example.com;", "proxy_ssl_name backend.example.com;", `proxy_set_header X-Env "prod a'b #c";`, "proxy_hide_header X-Powered-By;",
		`add_header X-Frame-Options "DENY" always;`, "proxy_buffering off;", "server_name www.example.test api.example.test;"} {
		if !strings.Contains(st.file, want) {
			t.Errorf("règle de domaine : %q absent du vhost", want)
		}
	}
	if strings.Contains(st.file, "{{") || st.file != vhost.Render(st.template, b.vhostSite(id))+"\n" {
		t.Error("règle de domaine : le fichier en service n'est pas le rendu du modèle enregistré")
	}
	// Le rendu du module est celui du document : rien d'autre n'a été écrit.
	tpl, _ := proxyconf.Render(c, id)
	if !strings.HasSuffix(st.template, proxyconf.Marker+tpl) {
		t.Error("règle de domaine : le modèle enregistré n'est pas le rendu du document")
	}
	if ps, _ := b.mod.host.Read(context.Background(), id); strings.Join(ps.Names, " ") != "www.example.test api.example.test" {
		t.Errorf("domaines servis vus par le module : %v", ps.Names)
	}

	// L'onglet montre les règles ; le formulaire de modification reprend la règle.
	_, page = b.get(admin, "/site/"+domain+"/"+Name+"/routing")
	for _, want := range []string{`data-advproxy-rule="|/"`, `data-advproxy-rule="|/api"`, `data-advproxy-rule="api.example.test|/"`, "backend.example.com", "Header lines: 3"} {
		if !strings.Contains(page, want) {
			t.Errorf("onglet Routing : %q absent", want)
		}
	}
	_, page = b.get(admin, "/site/"+domain+"/"+Name+"/routing?edit=api.example.test%7C/")
	for _, want := range []string{`data-advproxy-rule-form="edit"`, `name="key" value="api.example.test|/"`, `<option value="api.example.test" selected`, `<option value="sse" selected`,
		`name="host" value="backend.example.com"`, `name="header_name_0" value="X-Env"`, `name="header_value_0" value="prod a&#39;b #c"`, `<option value="remove" selected`, "data-advproxy-advanced open"} {
		if !strings.Contains(page, want) {
			t.Errorf("formulaire de modification : %q absent", want)
		}
	}

	// Modification : la règle /api passe en WebSocket, préfixe remplacé.
	code, body = b.send(admin, domain, "routing", "", with(rule("", "/api", "g2", proxyconf.PresetWebSocket), "key", "|/api", "rewrite", proxyconf.RewriteReplace, "rewrite_to", "/v2/"))
	b.saved("modification", code, body, domain, "routing")
	c = mustLoad(t, b, id).Config
	if r := c.Rules[1]; len(c.Rules) != 3 || r.Preset != proxyconf.PresetWebSocket || r.Rewrite != (proxyconf.Rewrite{Mode: proxyconf.RewriteReplace, To: "/v2"}) {
		t.Errorf("règle modifiée : %+v", c.Rules)
	}
	if st = b.state(id); !strings.Contains(st.file, "rewrite ^/api(/.*)?$ /v2$1 break;") {
		t.Error("règle modifiée : réécriture absente du vhost")
	}

	// Règle par défaut : son domaine et son chemin ne changent pas, quoi qu'on envoie ; un chemin
	// de remplacement saisi sans barre finale la reçoit.
	code, body = b.send(admin, domain, "routing", "", with(rule("api.example.test", "/elsewhere", "g1", proxyconf.PresetHTTP), "key", "|/", "rewrite", proxyconf.RewriteReplace, "rewrite_to", "/app"))
	b.saved("règle par défaut", code, body, domain, "routing")
	c = mustLoad(t, b, id).Config
	if r := c.DefaultRule(); r == nil || len(c.Rules) != 3 || r.Preset != proxyconf.PresetHTTP || r.Rewrite.To != "/app/" {
		t.Errorf("règle par défaut : %+v", c.Rules)
	}
	if got := b.site(id).ReverseProxyURL; got != "http://192.0.2.10:8080/app/" {
		t.Errorf("adresse rendue au cœur : %q", got)
	}

	// Retrait : la règle du domaine part, le renvoi par domaine avec elle ; la règle par défaut reste.
	code, body = b.send(admin, domain, "routing", "/delete", url.Values{"key": {"api.example.test|/"}})
	b.saved("retrait", code, body, domain, "routing")
	if st = b.state(id); strings.Contains(st.file, "map $host") || strings.Contains(st.file, "backend.example.com") || len(mustLoad(t, b, id).Config.Rules) != 2 {
		t.Error("retrait : la règle du domaine est encore en service")
	}
	held := b.state(id)
	code, body = b.send(admin, domain, "routing", "/delete", url.Values{"key": {"|/"}})
	if code != http.StatusUnprocessableEntity || !strings.Contains(body, MsgRuleDefault) {
		t.Errorf("retrait de la règle par défaut : %d", code)
	}
	if code, body = b.send(admin, domain, "routing", "/delete", url.Values{"key": {"|/gone"}}); code != http.StatusUnprocessableEntity || !strings.Contains(body, MsgRuleGone) {
		t.Errorf("retrait d'une règle absente : %d", code)
	}
	if code, body = b.send(admin, domain, "routing", "", with(rule("", "/x", "g1", proxyconf.PresetHTTP), "key", "|/gone")); code != http.StatusUnprocessableEntity || !strings.Contains(body, MsgRuleGone) {
		t.Errorf("modification d'une règle absente : %d", code)
	}
	b.unchanged("refus", id, held)

	ev := b.events()
	for _, want := range []string{EventGroup + ` {"backend":"192.0.2.20:8443","group":"g2","method":"round_robin","name":"API","new":true,"scheme":"https","site":"www.example.test"}`,
		EventRule + ` {"domain":"","group":"g2","headers":0,"new":true,"path":"/api","preset":"http","rewrite":"strip","site":"www.example.test"}`,
		EventRule + ` {"domain":"api.example.test","group":"g2","headers":3,"new":true,"path":"/","preset":"sse","rewrite":"keep","site":"www.example.test"}`,
		EventRuleDelete + ` {"domain":"api.example.test","group":"g2","path":"/","site":"www.example.test"}`} {
		if !strings.Contains(ev, want) {
			t.Errorf("audit : %s absent de\n%s", want, ev)
		}
	}
	if strings.Contains(ev, "prod a'b") {
		t.Error("audit : valeur d'un en-tête dans le journal")
	}
}

// Critère du lot P1 : chaque valeur interdite est refusée, par le formulaire comme par le
// validateur, dont les caractères spéciaux dans un en-tête. Un refus ne change rien : ni vhost,
// ni document, ni commande de root ; la page revient avec le message et ce qui a été saisi.
func TestRoutingFormRefusals(t *testing.T) {
	b := setup(t)
	id := b.taken("www.example.test", "exwww01", "http://192.0.2.10:8080")
	b.alias(id, "api.example.test", false)
	otherSite := b.addProxy("shop.example.test", "exshop01", "http://192.0.2.30:8080")
	const domain = "www.example.test"
	admin := b.login("admin")
	code, body := b.send(admin, domain, "routing", "", rule("", "/api", "g1", proxyconf.PresetHTTP))
	b.saved("règle de départ", code, body, domain, "routing")
	held, untouched := b.state(id), b.state(otherSite)
	b.run.Reset()

	header := func(action, name, value string) url.Values {
		return with(rule("", "/h", "g1", proxyconf.PresetHTTP), "header_action_0", action, "header_name_0", name, "header_value_0", value)
	}
	for name, tc := range map[string]struct {
		form url.Values
		want string
	}{
		"chemin avec espace":                 {rule("", "/a b", "g1", proxyconf.PresetHTTP), "The path starts with /"},
		"chemin avec accolade":               {rule("", "/a{", "g1", proxyconf.PresetHTTP), "The path starts with /"},
		"chemin avec point-virgule":          {rule("", "/a;return 200", "g1", proxyconf.PresetHTTP), "The path starts with /"},
		"chemin sans barre":                  {rule("", "api", "g1", proxyconf.PresetHTTP), "The path starts with /"},
		"chemin vide":                        {rule("", "", "g1", proxyconf.PresetHTTP), "The path starts with /"},
		"chemin qui remonte":                 {rule("", "/a/../b", "g1", proxyconf.PresetHTTP), "The path starts with /"},
		"règle en double":                    {rule("", "/api", "g1", proxyconf.PresetHTTP), "Two rules have the same domain and the same path."},
		"seconde règle par défaut":           {rule("", "/", "g1", proxyconf.PresetHTTP), "Two rules have the same domain and the same path."},
		"domaine d'un autre site":            {rule("shop.example.test", "/", "g1", proxyconf.PresetHTTP), proxyconf.MsgDomainNotServed},
		"domaine inconnu":                    {rule("nobody.example.test", "/x", "g1", proxyconf.PresetHTTP), proxyconf.MsgDomainNotServed},
		"domaine avec point-virgule":         {rule("api.example.test;", "/x", "g1", proxyconf.PresetHTTP), "The domain of the rule is not valid."},
		"groupe inconnu":                     {rule("", "/x", "g9", proxyconf.PresetHTTP), "The rule names a group that does not exist."},
		"préréglage inconnu":                 {rule("", "/x", "g1", "tcp"), "This preset is not available."},
		"réécriture inconnue":                {with(rule("", "/x", "g1", proxyconf.PresetHTTP), "rewrite", "regex"), "This way of rewriting the path is not available."},
		"remplacement sans chemin":           {with(rule("", "/x", "g1", proxyconf.PresetHTTP), "rewrite", proxyconf.RewriteReplace), "The path starts with /"},
		"remplacement avec variable":         {with(rule("", "/x", "g1", proxyconf.PresetHTTP), "rewrite", proxyconf.RewriteReplace, "rewrite_to", "/$1"), "The path starts with /"},
		"remplacement avec arguments":        {with(rule("", "/x", "g1", proxyconf.PresetHTTP), "rewrite", proxyconf.RewriteReplace, "rewrite_to", "/a?b=1"), "The path starts with /"},
		"gRPC avec réécriture":               {with(rule("", "/x", "g1", proxyconf.PresetGRPC), "rewrite", proxyconf.RewriteStrip), "A gRPC rule keeps the path of the visitor."},
		"nom annoncé avec point-virgule":     {with(rule("", "/x", "g1", proxyconf.PresetHTTP), "host", "a.example.test; proxy_pass http://192.0.2.66"), "The name given to the backend is a host name."},
		"nom annoncé avec variable":          {with(rule("", "/x", "g1", proxyconf.PresetHTTP), "host", "$proxy_host"), "The name given to the backend is a host name."},
		"en-tête avec guillemet":             {header(proxyconf.HeaderSend, "X-Env", `a"; proxy_pass http://192.0.2.66; #`), "The value of a header takes"},
		"en-tête avec variable":              {header(proxyconf.HeaderSend, "X-Env", "$http_cookie"), "The value of a header takes"},
		"en-tête avec point-virgule":         {header(proxyconf.HeaderAdd, "X-Env", "a; b"), "The value of a header takes"},
		"en-tête avec accolade":              {header(proxyconf.HeaderAdd, "X-Env", "a } b"), "The value of a header takes"},
		"en-tête avec antislash":             {header(proxyconf.HeaderSend, "X-Env", `a\`), "The value of a header takes"},
		"en-tête avec saut de ligne":         {header(proxyconf.HeaderSend, "X-Env", "a\nproxy_pass http://192.0.2.66;"), "The value of a header takes"},
		"en-tête hors de l'ASCII":            {header(proxyconf.HeaderSend, "X-Env", "é"), "The value of a header takes"},
		"en-tête sans valeur":                {header(proxyconf.HeaderSend, "X-Env", ""), "The value of a header takes"},
		"valeur sans nom":                    {header(proxyconf.HeaderSend, "", "v"), "The name of a header takes"},
		"nom d'en-tête avec deux-points":     {header(proxyconf.HeaderSend, "X-Env:", "v"), "The name of a header takes"},
		"nom d'en-tête avec espace":          {header(proxyconf.HeaderRemove, "X Env; deny all", ""), "The name of a header takes"},
		"en-tête Host":                       {header(proxyconf.HeaderSend, "Host", "evil.example.test"), "This header is managed by W3Panel."},
		"en-tête X-Forwarded-For":            {header(proxyconf.HeaderSend, "x-forwarded-for", "192.0.2.1"), "This header is managed by W3Panel."},
		"en-tête X-Real-IP":                  {header(proxyconf.HeaderSend, "X-Real-IP", "192.0.2.1"), "This header is managed by W3Panel."},
		"en-tête Connection":                 {header(proxyconf.HeaderRemove, "Connection", ""), "This header is managed by W3Panel."},
		"en-tête Content-Length":             {header(proxyconf.HeaderAdd, "Content-Length", "0"), "This header is managed by W3Panel."},
		"action d'en-tête inconnue":          {header("exec", "X-Env", "v"), "This header action is not available."},
		"deux lignes pour le même en-tête":   {with(header(proxyconf.HeaderSend, "X-Env", "a"), "header_action_1", proxyconf.HeaderSend, "header_name_1", "x-env", "header_value_1", "b"), "Two header lines do the same thing to the same header."},
		"modification vers un chemin pris":   {with(rule("", "/", "g1", proxyconf.PresetHTTP), "key", "|/api"), "Two rules have the same domain and the same path."},
		"modification vers un autre domaine": {with(rule("shop.example.test", "/api", "g1", proxyconf.PresetHTTP), "key", "|/api"), proxyconf.MsgDomainNotServed},
	} {
		code, body := b.send(admin, domain, "routing", "", tc.form)
		if code != http.StatusUnprocessableEntity || !strings.Contains(body, "data-advproxy-failure") || !strings.Contains(body, tc.want) {
			t.Errorf("%s : %d, message attendu %q", name, code, tc.want)
		}
		// Le formulaire revient tel qu'il a été envoyé.
		if p := tc.form.Get("path"); tc.form.Get("key") == "" && p != "" && !strings.Contains(body, `name="path" value="`+strings.NewReplacer(`"`, "&#34;", "&", "&amp;").Replace(p)+`"`) {
			t.Errorf("%s : le chemin saisi n'est pas rendu", name)
		}
		b.unchanged(name, id, held)
	}
	if got := b.commands(); got != "" {
		t.Errorf("commandes de root lancées pour des formulaires refusés : %s", got)
	}

	// Sans jeton, ou avec un jeton d'ailleurs : refusé avant tout.
	for _, tok := range []string{"", "x"} {
		form := rule("", "/csrf", "g1", proxyconf.PresetHTTP)
		form.Set("_token", tok)
		if code, _ := b.post(admin, "/site/"+domain+"/"+Name+"/routing", form); code != http.StatusForbidden {
			t.Errorf("jeton %q : %d", tok, code)
		}
	}

	// Vingt règles au plus : la vingt et unième est refusée, et le formulaire d'ajout disparaît.
	full := mustLoad(t, b, id).Config.Clone()
	for i := len(full.Rules); i < proxyconf.MaxRules; i++ {
		full.Rules = append(full.Rules, proxyconf.Rule{Path: "/p" + strings.Repeat("x", i), Group: "g1", Preset: proxyconf.PresetHTTP, Rewrite: proxyconf.Rewrite{Mode: proxyconf.RewriteKeep}})
	}
	if err := b.mod.Save(context.Background(), adminRef, id, full); err != nil {
		t.Fatal(err)
	}
	held = b.state(id)
	if code, body := b.send(admin, domain, "routing", "", rule("", "/one-too-many", "g1", proxyconf.PresetHTTP)); code != http.StatusUnprocessableEntity || !strings.Contains(body, "between 1 and 20 rules") {
		t.Errorf("vingt et unième règle : %d", code)
	}
	if _, page := b.get(admin, "/site/"+domain+"/"+Name+"/routing"); !strings.Contains(page, "data-advproxy-rules-full") || strings.Contains(page, `name="path"`) {
		t.Error("vingt règles : le formulaire d'ajout est encore proposé")
	}
	b.unchanged("vingt et unième règle", id, held)

	// nginx refuse la configuration : l'ancien vhost et l'ancien document restent, et le message
	// de nginx est montré.
	b.run.refuse = nginxRefuses
	code, body = b.send(admin, domain, "routing", "", with(rule("", "/pxxxxxxxxxxxxxxxxxx", "g1", proxyconf.PresetSSE), "key", "|/pxxxxxxxxxxxxxxxxxx"))
	if code != http.StatusUnprocessableEntity || !strings.Contains(body, siteproxy.MsgVhostFailed) || !strings.Contains(body, "proxy_nope") {
		t.Errorf("refus de nginx : %d", code)
	}
	b.run.refuse = nil
	b.unchanged("refus de nginx", id, held)
	b.unchanged("autre site", otherSite, untouched)
	if strings.Contains(b.events(), "one-too-many") {
		t.Error("audit : une règle refusée est tracée comme enregistrée")
	}
}

// Décision D1 : un Client lit les onglets et n'y change rien ; un gestionnaire de sites règle
// comme un administrateur.
func TestRoutingRights(t *testing.T) {
	b := setup(t)
	id := b.taken("www.example.test", "exwww01", "http://192.0.2.10:8080")
	b.grant(id)
	const domain = "www.example.test"
	admin, client, manager := b.login("admin"), b.login("client"), b.login("manager")
	held := b.state(id)
	b.run.Reset()

	// Aucune adresse n'ouvre un formulaire à un Client : ni celle d'une règle, ni celle d'un
	// groupe, ni celle d'un backend, ni celle de l'ajout d'un backend.
	for _, path := range []string{"routing?edit=%7C/", "balancing?edit=g1", "balancing?backend=g1%7C192.0.2.10%3A8080", "balancing?group=g1", "balancing"} {
		code, page := b.get(client, "/site/"+domain+"/"+Name+"/"+path)
		if code != 200 || !strings.Contains(page, "data-advproxy-read-only") || strings.Contains(page, "<form") && strings.Contains(page, `action="/site/`+domain+`/`+Name) ||
			strings.Contains(page, "data-advproxy-edit") || strings.Contains(page, "data-advproxy-save") || strings.Contains(page, "data-advproxy-add-backend") ||
			strings.Contains(page, "data-advproxy-backend-form") || strings.Contains(page, "data-advproxy-group-form") {
			t.Errorf("Client, %s : %d, formulaire ou bouton de modification", path, code)
		}
	}
	// Il lit les backends et leur état, comme les autres.
	if _, page := b.get(client, "/site/"+domain+"/"+Name+"/balancing"); !strings.Contains(page, `data-advproxy-backend="192.0.2.10:8080"`) || !strings.Contains(page, "data-advproxy-state=") {
		t.Error("Client : backends ou état absents de l'onglet Load Balancing")
	}
	// Le Client envoie quand même, avec un jeton valable pris par un administrateur du même
	// navigateur : c'est son rôle qui est refusé, pas seulement le jeton.
	for _, try := range []struct {
		tab, action string
		form        url.Values
	}{
		{"routing", "", rule("", "/api", "g1", proxyconf.PresetHTTP)},
		{"routing", "/delete", url.Values{"key": {"|/"}}},
		{"balancing", "", group("Other", "http", "192.0.2.77", 80)},
		{"balancing", "/delete", url.Values{"id": {"g1"}}},
		{"balancing", "/backend", backend("g1", "", "192.0.2.78", 80)},
		{"balancing", "/backend", backend("g1", "192.0.2.10:8080", "192.0.2.79", 80)},
		{"balancing", "/backend/delete", url.Values{"group": {"g1"}, "key": {"192.0.2.10:8080"}}},
	} {
		page := "/site/" + domain + "/" + Name + "/" + try.tab
		try.form.Set("_token", "x")
		if code, _ := b.post(client, page+try.action, try.form); code != http.StatusForbidden {
			t.Errorf("Client sans jeton, %s%s : %d", try.tab, try.action, code)
		}
	}
	if err := b.mod.Save(context.Background(), clientRef, id, other(t)); codeOf(err) != proxyconf.CodeReadOnly {
		t.Errorf("Save par un Client : %v", err)
	}
	b.unchanged("Client", id, held)
	if got := b.commands(); got != "" {
		t.Errorf("commandes lancées pour un Client : %s", got)
	}
	_ = admin

	code, body := b.send(manager, domain, "balancing", "", group("API", "http", "192.0.2.20", 9000))
	b.saved("gestionnaire, groupe", code, body, domain, "balancing")
	code, body = b.send(manager, domain, "routing", "", rule("", "/api", "g2", proxyconf.PresetHTTP))
	b.saved("gestionnaire, règle", code, body, domain, "routing")
	if c := mustLoad(t, b, id); len(c.Config.Rules) != 2 || c.UpdatedBy != "manager" {
		t.Errorf("gestionnaire : %+v par %q", c.Config.Rules, c.UpdatedBy)
	}
}

// Groupes : ajout (avec son premier backend), modification (nom, protocole, méthode), retrait. Un
// groupe cité par une règle ne se retire pas ; l'adresse d'un backend passe par le contrôle du
// cœur ; changer le protocole du groupe par défaut change l'adresse rendue au cœur. Les backends
// d'un groupe en place : TestBackendForms.
func TestGroupForms(t *testing.T) {
	b := setup(t)
	b.fixedHost(fixedDNS)
	id := b.taken("www.example.test", "exwww01", "http://192.0.2.10:8080")
	const domain = "www.example.test"
	admin := b.login("admin")

	// Backend désigné par un nom, adresse IPv6 entre crochets : mis en forme, puis contrôlés.
	code, body := b.send(admin, domain, "balancing", "", group("External", "https", "Backend.Example.com", 8443))
	b.saved("nom d'hôte", code, body, domain, "balancing")
	code, body = b.send(admin, domain, "balancing", "", group("Six", "http", "[2001:DB8::10]", 8080))
	b.saved("IPv6", code, body, domain, "balancing")
	c := mustLoad(t, b, id).Config
	if len(c.Groups) != 3 || c.Groups[1].ID != "g2" || c.Groups[1].Backends[0].Host != "backend.example.com" || c.Groups[2].Backends[0].Host != "2001:db8::10" || c.Groups[2].Method != proxyconf.MethodRoundRobin {
		t.Fatalf("groupes : %+v", c.Groups)
	}
	// Un groupe sans règle n'écrit rien dans le vhost.
	if st := b.state(id); strings.Contains(st.file, "backend.example.com") || strings.Contains(st.file, "2001:db8::10") {
		t.Error("groupe sans règle écrit dans le vhost")
	}
	// Règle de chemin vers le backend désigné par un nom : résolu à chaque requête.
	code, body = b.send(admin, domain, "routing", "", with(rule("", "/ext", "g2", proxyconf.PresetHTTP), "rewrite", proxyconf.RewriteStrip))
	b.saved("règle vers un nom", code, body, domain, "routing")
	st := b.state(id)
	for _, want := range []string{"resolver 192.0.2.53 valid=30s;", `set $rproxy_backend "backend.example.com:8443";`, "proxy_pass https://$rproxy_backend;", "rewrite ^/ext/?(.*)$ /$1 break;"} {
		if !strings.Contains(st.file, want) {
			t.Errorf("règle vers un nom : %q absent du vhost", want)
		}
	}

	_, page := b.get(admin, "/site/"+domain+"/"+Name+"/balancing")
	if !strings.Contains(page, `data-advproxy-group="g2"`) || !strings.Contains(page, "backend.example.com:8443") || !strings.Contains(page, `data-advproxy-group-form="add"`) {
		t.Error("onglet Load Balancing : groupe ou formulaire absent")
	}
	// Un groupe cité par une règle n'a pas de bouton de retrait, et son retrait est refusé.
	if g1 := page[strings.Index(page, `data-advproxy-group="g1"`):strings.Index(page, `data-advproxy-group="g2"`)]; strings.Contains(g1, "/balancing/delete") {
		t.Error("groupe cité par une règle : bouton de retrait proposé")
	}
	held := b.state(id)
	for name, tc := range map[string]struct {
		action string
		form   url.Values
		want   string
	}{
		"retrait d'un groupe cité":     {"/delete", url.Values{"id": {"g2"}}, MsgGroupUsed},
		"retrait du groupe par défaut": {"/delete", url.Values{"id": {"g1"}}, MsgGroupUsed},
		"retrait d'un groupe absent":   {"/delete", url.Values{"id": {"g9"}}, MsgGroupGone},
		"modification d'un absent":     {"", with(group("X", "http", "192.0.2.50", 80), "id", "g9"), MsgGroupGone},
		"port qui n'est pas un nombre": {"", with(group("X", "http", "192.0.2.50", 80), "port", "80; deny all"), MsgPortNotNumber},
		"port hors bornes":             {"", group("X", "http", "192.0.2.50", 70000), "The port is between 1 and 65535."},
		"nom avec accolade":            {"", group("a{b", "http", "192.0.2.50", 80), "The group name takes"},
		"protocole inconnu":            {"", group("X", "ftp", "192.0.2.50", 80), "The protocol is http or https."},
		"adresse avec point-virgule":   {"", group("X", "http", "192.0.2.50; deny all", 80), "The address of the backend is an IP address or a host name."},
		"adresse avec variable":        {"", group("X", "http", "$host", 80), "The address of the backend is an IP address or a host name."},
		"adresse avec chemin":          {"", group("X", "http", "192.0.2.50/admin", 80), "The address of the backend is an IP address or a host name."},
		"lien local":                   {"", group("X", "http", "169.254.169.254", 80), ""},
	} {
		code, body := b.send(admin, domain, "balancing", tc.action, tc.form)
		if code != http.StatusUnprocessableEntity || !strings.Contains(body, "data-advproxy-failure") || !strings.Contains(body, tc.want) {
			t.Errorf("%s : %d, message attendu %q", name, code, tc.want)
		}
		b.unchanged(name, id, held)
	}

	// Modification du groupe par défaut : nom, protocole et méthode ; ses backends restent. Le
	// formulaire de modification n'a pas de champ d'adresse ; une adresse envoyée quand même
	// n'est pas lue.
	_, page = b.get(admin, "/site/"+domain+"/"+Name+"/balancing?edit=g1")
	form := page[strings.Index(page, `data-advproxy-group-form="edit"`):]
	if !strings.Contains(page, `data-advproxy-group-form="edit"`) || !strings.Contains(form, `name="name" value="`+c.Groups[0].Name+`"`) || strings.Contains(form, `name="host"`) ||
		strings.Contains(form, `name="port"`) || !strings.Contains(form, `<option value="round_robin" selected`) || !strings.Contains(form, `<option value="ip_hash"`) {
		t.Error("formulaire de modification d'un groupe : valeurs absentes, ou champ d'adresse proposé")
	}
	code, body = b.send(admin, domain, "balancing", "", with(group("Main", "https", "192.0.2.11", 443), "id", "g1", "method", proxyconf.MethodLeastConn))
	b.saved("modification du groupe", code, body, domain, "balancing")
	if g := mustLoad(t, b, id).Config.Group("g1"); g.Name != "Main" || g.Scheme != proxyconf.SchemeHTTPS || g.Method != proxyconf.MethodLeastConn || len(g.Backends) != 1 || g.Backends[0].Address() != "192.0.2.10:8080" {
		t.Errorf("modification du groupe : %+v", g)
	}
	if got := b.site(id).ReverseProxyURL; got != "https://192.0.2.10:8080" {
		t.Errorf("adresse rendue au cœur : %q", got)
	}
	if st = b.state(id); !strings.Contains(st.file, "proxy_pass https://192.0.2.10:8080;") || strings.Contains(st.file, "192.0.2.11") || strings.Contains(st.file, "upstream") {
		t.Error("modification du groupe : le vhost n'a pas le nouveau protocole, ou le backend a changé")
	}
	if ev := b.events(); !strings.Contains(ev, EventGroup+` {"group":"g1","method":"least_conn","name":"Main","new":false,"scheme":"https","site":"www.example.test"}`) {
		t.Errorf("audit de la modification absent de\n%s", ev)
	}
	// Méthode inconnue ou absente : refusée, rien ne change.
	held = b.state(id)
	for _, method := range []string{"", "random", "ip_hash; server 192.0.2.66"} {
		code, body = b.send(admin, domain, "balancing", "", with(group("Main", "https", "", 0), "id", "g1", "method", method))
		if code != http.StatusUnprocessableEntity || !strings.Contains(body, "data-advproxy-failure") {
			t.Errorf("méthode %q : %d", method, code)
		}
		b.unchanged("méthode "+method, id, held)
	}

	// Retrait d'un groupe sans règle.
	code, body = b.send(admin, domain, "balancing", "/delete", url.Values{"id": {"g3"}})
	b.saved("retrait", code, body, domain, "balancing")
	if c = mustLoad(t, b, id).Config; len(c.Groups) != 2 || c.Group("g3") != nil {
		t.Errorf("retrait : %+v", c.Groups)
	}
	// Le premier identifiant libre est repris ; dix groupes au plus.
	for i := len(c.Groups); i < proxyconf.MaxGroups; i++ {
		code, body = b.send(admin, domain, "balancing", "", group("Extra "+strconv.Itoa(i), "http", "192.0.2.60", 8000+i))
		b.saved("groupe de plus", code, body, domain, "balancing")
	}
	if c = mustLoad(t, b, id).Config; len(c.Groups) != proxyconf.MaxGroups || c.Groups[2].ID != "g3" {
		t.Errorf("dix groupes : %+v", c.Groups)
	}
	held = b.state(id)
	if code, body = b.send(admin, domain, "balancing", "", group("Too many", "http", "192.0.2.61", 80)); code != http.StatusUnprocessableEntity || !strings.Contains(body, MsgGroupsFull) {
		t.Errorf("onzième groupe : %d", code)
	}
	if _, page = b.get(admin, "/site/"+domain+"/"+Name+"/balancing"); !strings.Contains(page, "data-advproxy-groups-full") {
		t.Error("dix groupes : le formulaire d'ajout est encore proposé")
	}
	b.unchanged("onzième groupe", id, held)
	if ev := b.events(); !strings.Contains(ev, EventGroupDelete+` {"group":"g3","name":"Six","site":"www.example.test"}`) {
		t.Errorf("audit du retrait absent de\n%s", ev)
	}
}

// Un domaine retiré du site laisse une règle sans effet : le vhost en service reste valide, la
// règle est signalée, et rien ne s'enregistre tant qu'elle n'est pas retirée ou changée.
func TestRuleOfARemovedDomain(t *testing.T) {
	b := setup(t)
	id := b.taken("www.example.test", "exwww01", "http://192.0.2.10:8080")
	b.alias(id, "api.example.test", false)
	const domain = "www.example.test"
	admin := b.login("admin")
	code, body := b.send(admin, domain, "routing", "", rule("api.example.test", "/", "g1", proxyconf.PresetWebSocket))
	b.saved("règle du domaine", code, body, domain, "routing")

	// Le domaine quitte le site ; le cœur réécrit le vhost avec ses noms, sans le module.
	b.exec(`DELETE FROM w3panel_site_domain WHERE site_id = ?`, id)
	st := b.site(id)
	if err := b.ops.ApplyVhost(context.Background(), st, b.vhostSite(id)); err != nil {
		t.Fatal(err)
	}
	held := b.state(id)
	if !strings.Contains(held.file, "server_name www.example.test;") || !strings.Contains(held.file, "api.example.test r2;") {
		t.Fatal("vhost attendu : le domaine n'est plus servi, sa règle reste écrite, sans effet")
	}
	_, page := b.get(admin, "/site/"+domain+"/"+Name+"/routing")
	if !strings.Contains(page, "data-advproxy-stale") {
		t.Error("règle d'un domaine retiré : pas signalée")
	}
	if _, page = b.get(admin, "/site/"+domain+"/"+Name+"/routing?edit=api.example.test%7C/"); !strings.Contains(page, `<option value="api.example.test" selected`) {
		t.Error("règle d'un domaine retiré : son domaine n'est pas montré dans le formulaire")
	}
	code, body = b.send(admin, domain, "routing", "", rule("", "/api", "g1", proxyconf.PresetHTTP))
	if code != http.StatusUnprocessableEntity || !strings.Contains(body, proxyconf.MsgDomainNotServed) {
		t.Errorf("autre règle avec une règle d'un domaine retiré : %d", code)
	}
	b.unchanged("domaine retiré", id, held)
	code, body = b.send(admin, domain, "routing", "/delete", url.Values{"key": {"api.example.test|/"}})
	b.saved("retrait de la règle", code, body, domain, "routing")
	code, body = b.send(admin, domain, "routing", "", rule("", "/api", "g1", proxyconf.PresetHTTP))
	b.saved("autre règle", code, body, domain, "routing")
}

// Un proxy avancé routé redevient un reverse proxy simple : vers le premier backend du groupe de
// la règle par défaut, document effacé (G-488) ; repris, il repart de la seule règle par défaut.
func TestRoutedSiteIsGivenBack(t *testing.T) {
	b := setup(t)
	ctx := context.Background()
	id := b.taken("www.example.test", "exwww01", "http://192.0.2.10:8080")
	b.alias(id, "api.example.test", false)
	c := mustLoad(t, b, id).Config.Clone()
	c.Groups = append(c.Groups, proxyconf.Group{ID: "g2", Name: "API", Scheme: proxyconf.SchemeHTTP, Method: proxyconf.MethodRoundRobin, Backends: []proxyconf.Backend{{Host: "192.0.2.20", Port: 9000, Weight: 1, Role: proxyconf.RoleActive}}})
	c.Rules = append(c.Rules, proxyconf.Rule{Domain: "api.example.test", Path: "/", Group: "g2", Preset: proxyconf.PresetGRPC, Rewrite: proxyconf.Rewrite{Mode: proxyconf.RewriteKeep}},
		proxyconf.Rule{Path: "/api", Group: "g2", Preset: proxyconf.PresetHTTP, Rewrite: proxyconf.Rewrite{Mode: proxyconf.RewriteStrip}})
	if err := b.mod.Save(ctx, adminRef, id, c); err != nil {
		t.Fatal(err)
	}
	routed := b.state(id)
	if !strings.Contains(routed.file, "grpc_pass grpc://192.0.2.20:9000;") || !strings.Contains(routed.file, "@rproxy_r3") {
		t.Fatal("vhost routé attendu")
	}
	if err := b.mod.ReleaseSite(ctx, id); err != nil {
		t.Fatal(err)
	}
	simple := b.state(id)
	if simple.held || simple.url != "http://192.0.2.10:8080" || strings.Contains(simple.file, "rproxy_") || strings.Contains(simple.file, "192.0.2.20") ||
		!strings.Contains(simple.file, "proxy_pass http://192.0.2.10:8080;") || simple.document != "" {
		t.Errorf("site rendu : %+v", simple)
	}
	if err := b.mod.TakeSite(ctx, id, false); err != nil {
		t.Fatal(err)
	}
	if again := b.state(id); !again.held || again.previous != "" || len(mustLoad(t, b, id).Config.Rules) != 1 {
		t.Errorf("site repris : règles %d", len(mustLoad(t, b, id).Config.Rules))
	}
}
