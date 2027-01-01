package advproxy

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// G-482 (lot P2) : groupes de plusieurs backends. Rendu des blocs « upstream » (ce fichier), état
// observé (status_test.go), formulaires dans le vrai panneau (balancing_forms_test.go).

// upstreamBlock : bloc « upstream » d'un groupe dans un vhost rendu ; vide s'il n'y est pas.
func upstreamBlock(text, name string) string {
	m := regexp.MustCompile(`(?m)^upstream ` + regexp.QuoteMeta(name) + ` \{\n((?:  .+\n)+)\}\n`).FindStringSubmatch(text)
	if m == nil {
		return ""
	}
	return m[1]
}

// Un groupe est écrit dans un bloc « upstream » dès qu'il a plusieurs backends ou une limite de
// connexions ; un backend seul sans limite garde la forme directe des lots P0 et P1.
func TestBalanced(t *testing.T) {
	one := Backend{Host: "192.0.2.10", Port: 8080, Weight: 1, Role: RoleActive}
	limited := one
	limited.MaxConns = 10
	for name, tc := range map[string]struct {
		backends []Backend
		want     bool
	}{
		"un backend":                {[]Backend{one}, false},
		"un backend de poids 5":     {[]Backend{{Host: "192.0.2.10", Port: 8080, Weight: 5, Role: RoleActive}}, false},
		"un backend avec limite":    {[]Backend{limited}, true},
		"deux backends":             {[]Backend{one, {Host: "192.0.2.11", Port: 8080, Weight: 1, Role: RoleActive}}, true},
		"un actif et un désactivé":  {[]Backend{one, {Host: "192.0.2.11", Port: 8080, Weight: 1, Role: RoleDisabled}}, true},
		"aucun backend (jamais lu)": {nil, false},
	} {
		if got := (&Group{Backends: tc.backends}).Balanced(); got != tc.want {
			t.Errorf("%s : Balanced = %v", name, got)
		}
	}
}

// Vecteurs des lots P0 et P1 : aucun bloc « upstream », aucune requête rejouée. Leur rendu ne
// change pas d'un octet avec le lot P2 (TestRenderVectors). Les vecteurs du cache (lot P3) ont
// leurs propres groupes ; ceux à backends seuls y sont écrits en direct eux aussi
// (TestRenderCacheShape).
func TestRenderSingleBackendsStayDirect(t *testing.T) {
	for name, c := range vectors(t) {
		if strings.HasPrefix(name, "lb-") || strings.HasPrefix(name, "cache-") {
			continue
		}
		text, err := Render(c, vectorSite)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(text, "upstream") || strings.Contains(text, "advproxy_7_g") {
			t.Errorf("%s : bloc upstream ou requête rejouée dans un vhost à backends seuls", name)
		}
	}
}

// Bloc « upstream » de chaque groupe réparti : zone partagée au nom du bloc, méthode avant les
// serveurs, un serveur par backend dans l'ordre du document, avec poids, écart après 3 échecs en
// 30 secondes, limite de connexions et rôle. Un backend désactivé est écrit « down ».
func TestRenderUpstreams(t *testing.T) {
	v := vectors(t)
	render := func(name string) string {
		t.Helper()
		text, err := Render(v[name], vectorSite)
		if err != nil {
			t.Fatal(err)
		}
		return text
	}
	for _, tc := range []struct{ vector, group, want string }{
		{"lb-round-robin", "g1", "  zone advproxy_7_g1 128k;\n  server 10.0.0.5:8080 max_fails=3 fail_timeout=30s;\n  server 10.0.0.6:8080 weight=3 max_fails=3 fail_timeout=30s;\n  server 10.0.0.7:8080 max_fails=3 fail_timeout=30s;\n"},
		{"lb-least-conn-roles", "g1", "  zone advproxy_7_g1 128k;\n  least_conn;\n  server 10.0.0.5:8080 max_fails=3 fail_timeout=30s;\n  server 10.0.0.6:8080 weight=2 max_fails=3 fail_timeout=30s max_conns=100;\n" +
			"  server 10.0.0.7:8080 max_fails=3 fail_timeout=30s backup;\n  server 10.0.0.8:8080 weight=5 max_fails=3 fail_timeout=30s max_conns=50 backup;\n  server 10.0.0.9:8080 down;\n  server 10.0.0.10:8080 weight=4 down;\n"},
		{"lb-ip-hash", "g1", "  zone advproxy_7_g1 128k;\n  ip_hash;\n  server 10.0.0.5:8080 max_fails=3 fail_timeout=30s;\n  server 10.0.0.6:8080 weight=2 max_fails=3 fail_timeout=30s;\n  server [2001:db8::10]:8080 max_fails=3 fail_timeout=30s;\n  server 10.0.0.7:8080 down;\n"},
		{"lb-single-limit", "g1", "  zone advproxy_7_g1 128k;\n  server 10.0.0.5:8080 max_fails=3 fail_timeout=30s max_conns=20;\n"},
		{"lb-single-limit", "g2", ""}, // un backend sans limite : direct, quelle que soit la méthode
		{"lb-domains", "g2", "  zone advproxy_7_g2 128k;\n  ip_hash;\n  server 10.0.1.5:8443 max_fails=3 fail_timeout=30s;\n  server 10.0.1.6:8443 weight=2 max_fails=3 fail_timeout=30s;\n"},
		{"lb-domains", "g3", ""}, // backend seul
		{"lb-domains", "g4", ""}, // backend désigné par un nom
		{"lb-domains", "g7", ""}, // groupe réparti qu'aucune règle ne cite : rien d'écrit
	} {
		if got := upstreamBlock(render(tc.vector), UpstreamName(vectorSite, tc.group)); got != tc.want {
			t.Errorf("%s, groupe %s :\n%s\nattendu\n%s", tc.vector, tc.group, got, tc.want)
		}
	}
	// Tout vecteur : les blocs sont en tête du fichier, un par groupe réparti cité, dans l'ordre du
	// document ; chaque bloc écrit est la cible d'une règle, et chaque cible est écrite.
	declRe := regexp.MustCompile(`(?m)^upstream (\S+) \{$`)
	passRe := regexp.MustCompile(`(?m)^\s+(?:proxy|grpc)_pass (?:https?|grpcs?)://(advproxy_\d+_g\d+);$`)
	for name, c := range v {
		text := render(name)
		var declared, want []string
		for _, m := range declRe.FindAllStringSubmatch(text, -1) {
			declared = append(declared, m[1])
		}
		cited := map[string]bool{}
		for _, r := range c.Rules {
			cited[r.Group] = true
		}
		for i := range c.Groups {
			if g := &c.Groups[i]; cited[g.ID] && g.Balanced() {
				want = append(want, UpstreamName(vectorSite, g.ID))
			}
		}
		if strings.Join(declared, " ") != strings.Join(want, " ") {
			t.Errorf("%s : blocs %v, attendu %v", name, declared, want)
		}
		used := map[string]bool{}
		for _, m := range passRe.FindAllStringSubmatch(text, -1) {
			used[m[1]] = true
		}
		var targets []string
		for u := range used {
			targets = append(targets, u)
		}
		sort.Strings(targets)
		sort.Strings(want)
		if strings.Join(targets, " ") != strings.Join(want, " ") {
			t.Errorf("%s : cibles %v, blocs %v", name, targets, want)
		}
		if i := strings.LastIndex(text, "\nupstream "); i > strings.Index(text, "server {") && i >= 0 {
			t.Errorf("%s : bloc upstream après le bloc server", name)
		}
		if strings.Count(text, "\n  zone ") != len(want) {
			t.Errorf("%s : une zone partagée par bloc attendue", name)
		}
		// L'identifiant du site nomme les blocs : deux sites ne partagent jamais un bloc.
		if other, _ := Render(c, 8); len(want) > 0 && (!strings.Contains(other, "upstream advproxy_8_g") || strings.Contains(other, "advproxy_7_g")) {
			t.Errorf("%s : blocs d'un autre site", name)
		}
	}
	if got := UpstreamName(12, "g3"); got != "advproxy_12_g3" {
		t.Errorf("nom d'un bloc : %q", got)
	}
}

// Une requête échouée repart une fois vers un autre backend (erreur de connexion, délai dépassé,
// 502, 503, 504), dans les seules règles d'un groupe réparti ; une règle vers un backend seul
// garde le réglage de nginx, comme avant le lot P2.
func TestRenderRetry(t *testing.T) {
	v := vectors(t)
	body := func(vector, host, path string) string {
		t.Helper()
		_, loc := read443(t, v[vector]).rule(host, path)
		return strings.Join(loc.body, "\n") + "\n"
	}
	const proxyRetry = "proxy_next_upstream error timeout http_502 http_503 http_504;\nproxy_next_upstream_tries 2;\n"
	const grpcRetry = "grpc_next_upstream error timeout http_502 http_503 http_504;\ngrpc_next_upstream_tries 2;\n"
	for _, tc := range []struct {
		vector, host, path string
		proxy, grpc        bool
	}{
		{"lb-round-robin", "", "/", true, false}, {"lb-round-robin", "", "/api/x", true, false}, {"lb-round-robin", "", "/old", true, false},
		{"lb-least-conn-roles", "", "/", true, false}, {"lb-least-conn-roles", "", "/events", true, false},
		{"lb-single-limit", "", "/", true, false}, {"lb-single-limit", "", "/plain", false, false},
		{"lb-grpc", "", "/", false, true}, {"lb-grpc", "", "/secure.Service/Call", false, true},
		{"lb-https", "", "/named/grpc.Service", false, true}, {"lb-https", "", "/named", true, false},
		{"lb-domains", "www.example.com", "/", true, false}, {"lb-domains", "api.example.com", "/ws", true, false},
		{"lb-domains", "admin.example.com", "/", false, false}, {"lb-domains", "www.example.com", "/static/a", false, false}, {"lb-domains", "www.example.com", "/ext/a", false, false},
		{"presets", "", "/", false, false}, {"grpc-default", "", "/", false, false},
	} {
		got := body(tc.vector, tc.host, tc.path)
		if strings.Contains(got, proxyRetry) != tc.proxy || strings.Contains(got, grpcRetry) != tc.grpc ||
			strings.Count(got, "next_upstream") != 2*strings.Count(got, "next_upstream_tries") {
			t.Errorf("%s, %s%s : requête rejouée (proxy %v, grpc %v) attendue\n%s", tc.vector, tc.host, tc.path, tc.proxy, tc.grpc, got)
		}
	}
	// Le flux SSE garde son envoi immédiat, et le WebSocket ses délais, vers un groupe réparti.
	if sse := body("lb-least-conn-roles", "", "/events"); !strings.Contains(sse, "proxy_buffering off;\n") || !strings.Contains(sse, "proxy_read_timeout 3600s;\n") {
		t.Errorf("SSE vers un groupe réparti :\n%s", sse)
	}
	// Chemin réécrit vers un groupe réparti : mêmes lignes que vers un backend seul.
	if api := body("lb-round-robin", "", "/api/x"); !strings.Contains(api, "rewrite ^/api/?(.*)$ /$1 break;\nproxy_pass http://advproxy_7_g1;\n") {
		t.Errorf("préfixe retiré vers un groupe réparti :\n%s", api)
	}
	if swapped := body("lb-domains", "api.example.com", "/x"); !strings.Contains(swapped, "rewrite ^/(.*)$ /v1$1 break;\nproxy_pass https://advproxy_7_g2;\n") {
		t.Errorf("chemin remplacé, règle d'un domaine vers un groupe réparti :\n%s", swapped)
	}
	// Règle par défaut avec remplacement, sans règle de domaine : nginx remplace lui-même le
	// préfixe « / », le chemin suit le nom du bloc (forme acceptée par nginx 1.28.3).
	c := v["lb-round-robin"].Clone()
	c.Rules[c.Rule("", "/")].Rewrite = Rewrite{Mode: RewriteReplace, To: "/app/"}
	if err := c.Validate(nil); err != nil {
		t.Fatal(err)
	}
	_, loc := read443(t, c).rule("", "/page")
	if got := strings.Join(loc.body, "\n"); !strings.Contains(got, "proxy_pass http://advproxy_7_g1/app/;\n") || strings.Contains(got, "rewrite ") {
		t.Errorf("règle par défaut remplacée vers un groupe réparti :\n%s", got)
	}
}

// Nom TLS vers un groupe réparti en https. Sans nom saisi dans la règle, aucun nom n'est envoyé,
// comme vers un backend seul désigné par son adresse IP : avec « proxy_ssl_server_name on », nginx
// enverrait le nom du bloc « upstream » (constaté sur nginx 1.28.3). Avec un nom saisi, c'est lui.
func TestRenderTLSNameOfBalancedGroups(t *testing.T) {
	v := vectors(t)
	body := func(vector, path string) string {
		t.Helper()
		_, loc := read443(t, v[vector]).rule("", path)
		return strings.Join(loc.body, "\n") + "\n"
	}
	if plain := body("lb-https", "/"); strings.Contains(plain, "ssl_server_name") || strings.Contains(plain, "ssl_name") || !strings.Contains(plain, "proxy_pass https://advproxy_7_g1;\n") ||
		!strings.Contains(plain, "proxy_set_header Host $host;\n") {
		t.Errorf("https réparti sans nom saisi :\n%s", plain)
	}
	if named := body("lb-https", "/named"); !strings.Contains(named, "proxy_ssl_server_name on;\nproxy_ssl_name backend.example.com;\nproxy_set_header Host backend.example.com;\n") {
		t.Errorf("https réparti avec un nom saisi :\n%s", named)
	}
	if rpc := body("lb-https", "/named/grpc.Service"); !strings.Contains(rpc, "grpc_pass grpcs://advproxy_7_g1;\ngrpc_ssl_server_name on;\ngrpc_ssl_name rpc.example.com;\ngrpc_set_header Host rpc.example.com;\n") ||
		proxyDirective.MatchString(rpc) {
		t.Errorf("gRPC chiffré réparti avec un nom saisi :\n%s", rpc)
	}
	if rpc := body("lb-grpc", "/secure.Service"); strings.Contains(rpc, "ssl_server_name") || !strings.Contains(rpc, "grpc_pass grpcs://advproxy_7_g2;\n") {
		t.Errorf("gRPC chiffré réparti sans nom saisi :\n%s", rpc)
	}
	if rpc := body("lb-grpc", "/"); strings.Contains(rpc, "ssl_") || !strings.Contains(rpc, "grpc_pass grpc://advproxy_7_g1;\n") {
		t.Errorf("gRPC en clair réparti :\n%s", rpc)
	}
	// Un nom saisi vers un groupe réparti en http ne touche que l'en-tête Host.
	c := v["lb-round-robin"].Clone()
	c.Rules[c.Rule("", "/")].Host = "internal.example.com"
	if err := c.Validate(nil); err != nil {
		t.Fatal(err)
	}
	_, loc := read443(t, c).rule("", "/")
	if got := strings.Join(loc.body, "\n"); strings.Contains(got, "ssl_") || !strings.Contains(got, "proxy_set_header Host internal.example.com;") {
		t.Errorf("nom saisi vers un groupe réparti en http :\n%s", got)
	}
	// Backend seul : la forme d'avant, où nginx envoie le nom de la cible quand c'en est un.
	if single := body("lb-single-limit", "/plain"); !strings.Contains(single, "proxy_pass http://10.0.0.6:8080;\nproxy_http_version 1.1;\nproxy_ssl_server_name on;\n") {
		t.Errorf("backend seul :\n%s", single)
	}
}

// Rendre le site au cœur : l'adresse est celle du premier backend actif du groupe de la règle par
// défaut, jamais un secours ni un backend désactivé placé avant lui.
func TestSimpleURLUsesTheFirstActiveBackend(t *testing.T) {
	c := valid(t)
	c.Groups[0].Scheme = SchemeHTTPS
	c.Groups[0].Backends = []Backend{
		{Host: "192.0.2.1", Port: 8443, Weight: 1, Role: RoleDisabled},
		{Host: "192.0.2.2", Port: 8443, Weight: 1, Role: RoleBackup},
		{Host: "192.0.2.3", Port: 8443, Weight: 7, Role: RoleActive, MaxConns: 10},
		{Host: "192.0.2.4", Port: 8443, Weight: 1, Role: RoleActive},
	}
	if err := c.Validate(nil); err != nil {
		t.Fatal(err)
	}
	if got := c.SimpleURL(); got != "https://192.0.2.3:8443" {
		t.Errorf("adresse rendue au cœur : %q", got)
	}
	if p := c.Groups[0].Primary(); p == nil || p.Host != "192.0.2.3" {
		t.Errorf("premier actif : %+v", p)
	}
	if p := (&Group{Backends: []Backend{{Host: "192.0.2.2", Port: 80, Weight: 1, Role: RoleBackup}}}).Primary(); p != nil {
		t.Errorf("groupe sans actif : %+v", p)
	}
}

// Les messages qui citent une borne citent celle du code.
func TestMessagesNameTheBounds(t *testing.T) {
	for msg, bound := range map[string]int{MsgBackendsFull: MaxBackends, MsgWeightNotNumber: MaxWeight, MsgMaxConnsNotNumber: MaxConnections, MsgGroupsFull: MaxGroups} {
		if !strings.Contains(msg, " "+strconv.Itoa(bound)+" ") && !strings.Contains(msg, " "+strconv.Itoa(bound)+".") && !strings.Contains(msg, " "+strconv.Itoa(bound)+",") {
			t.Errorf("%q ne cite pas la borne %d", msg, bound)
		}
	}
	// Même texte que le refus de Config.Validate pour la même valeur.
	c := valid(t)
	c.Groups[0].Backends[0].Weight = MaxWeight + 1
	if err := c.Validate(nil); err == nil || !strings.Contains(err.Error(), MsgWeightNotNumber) {
		t.Errorf("poids hors bornes : %v", err)
	}
	c = valid(t)
	c.Groups[0].Backends[0].MaxConns = MaxConnections + 1
	if err := c.Validate(nil); err == nil || !strings.Contains(err.Error(), MsgMaxConnsNotNumber) {
		t.Errorf("limite hors bornes : %v", err)
	}
}
