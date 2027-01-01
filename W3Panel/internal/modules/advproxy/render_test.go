package advproxy

import (
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"w3panel/internal/vhost"
	"w3panel/resources"
)

var update = flag.Bool("update", false, "réécrit les vecteurs de testdata")

// vectorSite : identifiant de site des vecteurs (nom des variables de nginx).
const vectorSite = 7

// Vecteurs de référence (§8.4) : chaque document de testdata/<nom>.json rend, à l'octet près, le
// texte de testdata/<nom>.vhost. « go test -update » les réécrit : toute différence se relit.
func TestRenderVectors(t *testing.T) {
	docs, err := filepath.Glob("testdata/*.json")
	if err != nil || len(docs) == 0 {
		t.Fatalf("aucun vecteur : %v", err)
	}
	for _, path := range docs {
		name := strings.TrimSuffix(filepath.Base(path), ".json")
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		c, err := Parse(raw)
		if err != nil {
			t.Fatalf("%s : %v", name, err)
		}
		got, err := Render(c, vectorSite)
		if err != nil {
			t.Fatalf("%s : %v", name, err)
		}
		if again, _ := Render(c, vectorSite); again != got {
			t.Errorf("%s : deux rendus différents du même document", name)
		}
		want := filepath.Join("testdata", name+".vhost")
		if *update {
			if err := os.WriteFile(want, []byte(got), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		exp, err := os.ReadFile(want)
		if err != nil {
			t.Fatal(err)
		}
		if got != string(exp) {
			t.Errorf("%s : rendu différent du vecteur\n%s", name, got)
		}
	}
}

// Tous les jetons du cœur restent dans le rendu : noms, racine, certificat, journaux, réglages de
// la protection. Sans {{settings}}, le pare-feu applicatif et la limite des connexions du site
// seraient refusés par le cœur (siteops.ApplyVhost).
func TestRenderKeepsCoreTokens(t *testing.T) {
	out, err := Render(valid(t), vectorSite)
	if err != nil {
		t.Fatal(err)
	}
	for tok, n := range map[string]int{"{{server_name}}": 2, "{{root}}": 2, "{{ssl_certificate}}": 1, "{{ssl_certificate_key}}": 1,
		"{{proxy_access_log}}": 1, "{{nginx_error_log}}": 1, "{{settings}}": 1} {
		if got := strings.Count(out, tok); got != n {
			t.Errorf("%s : %d fois, attendu %d", tok, got, n)
		}
	}
	if strings.Count(out, "\nserver {") != 1 || !strings.HasPrefix(out, "server {") {
		t.Error("deux blocs server attendus : port 80 et port 443")
	}
	if strings.Contains(out, "{{reverse_proxy_url}}") || strings.Contains(out, "{{nginx_access_log}}") {
		t.Error("jeton du reverse proxy simple dans un vhost tenu")
	}
}

// proxyPassRe : cible d'un proxy_pass, pour comparer deux vhosts au port par défaut près.
var proxyPassRe = regexp.MustCompile(`^proxy_pass (https?)://(\[[^\]]+\]|[^/:$;]+)(:\d+)?`)

// served : directives d'un vhost rendu, sans commentaire, ligne vide ni retrait ; format du journal
// d'accès et port par défaut d'une cible ramenés à une seule écriture. Deux vhosts de même texte
// servent la même chose.
func served(text string) string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.Replace(line, "access.log "+vhost.ProxyLogFormat+";", "access.log w3panel;", 1)
		line = proxyPassRe.ReplaceAllStringFunc(line, func(m string) string {
			p := proxyPassRe.FindStringSubmatch(m)
			if (p[1] == "http" && p[3] == ":80") || (p[1] == "https" && p[3] == ":443") {
				p[3] = ""
			}
			return "proxy_pass " + p[1] + "://" + p[2] + p[3]
		})
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

// G-480, critère du lot P0 : un reverse proxy converti rend un vhost équivalent à l'ancien. Le
// rendu du document tiré de l'adresse a les mêmes directives, dans le même ordre, que le modèle
// livré d'un reverse proxy simple, pour une adresse IP (forme statique), un nom d'hôte (résolu à
// chaque requête) et un chemin. Seuls changent le format du journal d'accès et l'écriture du port
// par défaut.
func TestConvertedVhostIsEquivalent(t *testing.T) {
	for _, u := range []string{
		"http://127.0.0.1:8000", "http://127.0.0.1:8000/", "http://192.0.2.7", "https://192.0.2.7", "https://192.0.2.7:443/x/",
		"http://10.0.0.5:8080/app/", "http://10.0.0.5:8080/app", "http://10.0.0.5:8080/app/v2/",
		"https://backend.example.com", "https://backend.example.com/", "https://backend.example.com:8443/base/", "http://backend.example.com/base",
		"http://[2001:db8::10]:8080", "http://[2001:db8::10]", "https://[2001:db8::10]:8443/x/",
		"http://localhost:3000", "http://localhost:3000/api/", // jamais résolu à chaque requête
	} {
		c, err := FromSimpleURL(u)
		if err != nil {
			t.Fatalf("%s : %v", u, err)
		}
		tpl, err := Render(c, vectorSite)
		if err != nil {
			t.Fatalf("%s : %v", u, err)
		}
		for _, vs := range []*vhost.Site{
			{Type: vhost.TypeReverseProxy, DomainName: "www.example.com", RegistrableDomain: "example.com", Subdomain: "www", User: "example", RootDirectory: "www.example.com",
				ReverseProxyURL: u, Resolvers: []string{"192.0.2.53", "[2001:db8::53]"}},
			// Domaines associés, pare-feu applicatif, limite des connexions, site suspendu : tout ce
			// que le cœur ajoute au rendu reste ajouté de la même façon.
			{Type: vhost.TypeReverseProxy, DomainName: "app.example.com", RegistrableDomain: "example.com", Subdomain: "app", User: "example", RootDirectory: "app.example.com",
				ReverseProxyURL: u, Resolvers: []string{"192.0.2.53"}, Aliases: []string{"api.example.com"}, WAF: true, Suspended: true,
				LoginLimit: &vhost.LoginLimit{Path: "/login", Attempts: 5}, BlockedIPs: []string{"198.51.100.7"}},
		} {
			before := vhost.Render(resources.ReverseProxyVhost, vs)
			after := vhost.Render(tpl, vs)
			if strings.Contains(after, "{{") {
				t.Errorf("%s : jeton non rendu\n%s", u, after)
			}
			if served(before) != served(after) {
				t.Errorf("%s (%s) : le vhost converti ne sert pas la même chose\n--- avant\n%s\n--- après\n%s", u, vs.DomainName, served(before), served(after))
			}
		}
	}
}

// Le préréglage HTTP ne change que les délais d'envoi et de réponse (décision D5). SSE : les délais
// d'une connexion longue, et le tampon coupé pour que chaque événement parte dès qu'il arrive.
// gRPC : grpc_pass et ses directives, aucune de proxy.
func TestPresetTimeouts(t *testing.T) {
	c := valid(t)
	ws, _ := Render(c, vectorSite)
	c.Rules[0].Preset = PresetHTTP
	plain, err := Render(c, vectorSite)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ws, "proxy_read_timeout 3600s;") || !strings.Contains(ws, "proxy_send_timeout 3600s;") {
		t.Error("préréglage WebSocket : délais de 3600 s attendus")
	}
	if !strings.Contains(plain, "proxy_read_timeout 60s;") || !strings.Contains(plain, "proxy_send_timeout 60s;") {
		t.Error("préréglage HTTP : délais de 60 s attendus")
	}
	if strings.NewReplacer("proxy_read_timeout 60s;", "proxy_read_timeout 3600s;", "proxy_send_timeout 60s;", "proxy_send_timeout 3600s;").Replace(plain) != ws {
		t.Error("le préréglage change autre chose que les délais")
	}
	c.Rules[0].Preset = PresetSSE
	sse, _ := Render(c, vectorSite)
	if strings.Replace(sse, "    proxy_buffering off;\n", "", 1) != ws || !strings.Contains(sse, "proxy_buffering off;") {
		t.Error("préréglage SSE : les délais du WebSocket et le tampon coupé, rien d'autre")
	}
	c.Rules[0].Preset = PresetGRPC
	grpc, _ := Render(c, vectorSite)
	rule := grpc[strings.Index(grpc, "# Rule /"):]
	if !strings.Contains(rule, "grpc_pass grpc://192.0.2.10:8080;") || !strings.Contains(rule, "grpc_read_timeout 3600s;") || proxyDirective.MatchString(rule) {
		t.Errorf("préréglage gRPC :\n%s", rule)
	}
	c.Groups[0].Scheme = SchemeHTTPS
	if tls, _ := Render(c, vectorSite); !strings.Contains(tls, "grpc_pass grpcs://192.0.2.10:8080;") {
		t.Error("gRPC vers un groupe en https : grpcs attendu")
	}
}

// proxyDirective : directive du module proxy de nginx en début de ligne (la variable
// $proxy_add_x_forwarded_for n'en est pas une).
var proxyDirective = regexp.MustCompile(`(?m)^\s*proxy_`)

// vectors : documents de testdata, par nom.
func vectors(t *testing.T) map[string]*Config {
	t.Helper()
	docs, _ := filepath.Glob("testdata/*.json")
	out := map[string]*Config{}
	for _, path := range docs {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		c, err := Parse(raw)
		if err != nil {
			t.Fatalf("%s : %v", path, err)
		}
		out[strings.TrimSuffix(filepath.Base(path), ".json")] = c
	}
	return out
}

// served443 : ce que nginx fait d'une requête dans le bloc du port 443 d'un vhost rendu, relu
// dans son texte. Les locations écrites par expression sont essayées dans l'ordre du fichier, la
// première qui correspond l'emporte ; sinon « location / ». Une location de renvoi désigne une
// location nommée, en toutes lettres ou par la table « map » du nom demandé.
type served443 struct {
	t     *testing.T
	c     *Config
	maps  map[string]map[string]string // variable → nom demandé → valeur (« default » compris)
	order []*locBlock                  // locations par expression, dans l'ordre, puis « / »
	named map[string]*locBlock         // « r3 » → location nommée
}

type locBlock struct {
	re     *regexp.Regexp // nil : « location / » ou location nommée
	rule   string         // « domaine + chemin » du commentaire « # Rule … » ou « # Path … » qui précède
	target string         // renvoi : « r3 », « r3c1 » ou « $advproxy_7_2 » ; vide : la règle est écrite ici
	body   []string
}

// cached : durée écrite par la location si elle garde des réponses (« 1h »), vide sinon.
func (l *locBlock) cached() string {
	for _, line := range l.body {
		if m := cacheValidRe.FindStringSubmatch(line); m != nil {
			return m[1]
		}
	}
	return ""
}

// has : la location porte cette ligne.
func (l *locBlock) has(line string) bool {
	for _, b := range l.body {
		if b == line {
			return true
		}
	}
	return false
}

var (
	mapRe     = regexp.MustCompile(`(?m)^map \$host (\$advproxy_\d+_\d+) \{\n((?:  .+\n)+)\}`)
	locOpenRe = regexp.MustCompile(`^  location (?:~ (\^\S+)|(/)|@advproxy_(r\d+(?:c\d+)?)) \{$`)
	// ruleNoteRe : commentaire d'une location : la règle servie, à son chemin (« Rule ») ou à
	// celui d'une règle de cache ou d'un préfixe exclu (« Path »), puis ce que le cache y fait.
	ruleNoteRe   = regexp.MustCompile(`^  # (?:Rule (\S+):|Path \S+: rule (\S+),) group (g\d+)(?:, (?:cached \S+(?: \(imposed\))?|not cached))?\.$`)
	cacheValidRe = regexp.MustCompile(`^proxy_cache_valid 200 301 308 (\S+);$`)
	jumpRe       = regexp.MustCompile(`^error_page 418 = @advproxy_(\S+);$`)
	rewriteRe    = regexp.MustCompile(`^rewrite (\S+) (\S+) break;$`)
)

func read443(t *testing.T, c *Config) *served443 {
	t.Helper()
	text, err := Render(c, vectorSite)
	if err != nil {
		t.Fatal(err)
	}
	s := &served443{t: t, c: c, maps: map[string]map[string]string{}, named: map[string]*locBlock{}}
	for _, m := range mapRe.FindAllStringSubmatch(text, -1) {
		table := map[string]string{}
		for _, line := range strings.Split(strings.TrimSpace(m[2]), "\n") {
			f := strings.Fields(strings.TrimSuffix(strings.TrimSpace(line), ";"))
			if len(f) != 2 {
				t.Fatalf("ligne de table : %q", line)
			}
			table[f[0]] = f[1]
		}
		s.maps[m[1]] = table
	}
	var cur *locBlock
	note := ""
	for _, line := range strings.Split(text[strings.Index(text, "listen 443"):], "\n") {
		switch {
		case cur != nil && line == "  }":
			cur = nil
		case cur != nil:
			line = strings.TrimSpace(line)
			if m := jumpRe.FindStringSubmatch(line); m != nil {
				cur.target = m[1]
			}
			cur.body = append(cur.body, line)
		case ruleNoteRe.MatchString(line):
			m := ruleNoteRe.FindStringSubmatch(line)
			note = m[1] + m[2]
		default:
			m := locOpenRe.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			cur = &locBlock{rule: note}
			note = ""
			switch {
			case m[1] != "":
				cur.re = regexp.MustCompile(m[1])
				s.order = append(s.order, cur)
			case m[2] != "":
				s.order = append(s.order, cur)
			default:
				s.named[m[3]] = cur
			}
		}
	}
	return s
}

// rule : indice de la règle qui sert la requête, et location où elle est écrite.
func (s *served443) rule(host, path string) (int, *locBlock) {
	var loc *locBlock
	for _, l := range s.order {
		if l.re == nil || l.re.MatchString(path) {
			loc = l
			break
		}
	}
	if loc == nil {
		s.t.Fatalf("%s%s : aucune location", host, path)
	}
	if loc.target != "" {
		name := loc.target
		if table, ok := s.maps[name]; ok {
			if name, ok = table[host]; !ok {
				name = table["default"]
			}
		}
		if loc = s.named[name]; loc == nil {
			s.t.Fatalf("%s%s : location nommée %q absente", host, path, name)
		}
	}
	for i, r := range s.c.Rules {
		if r.Domain+r.Path == loc.rule {
			return i, loc
		}
	}
	s.t.Fatalf("%s%s : règle %q inconnue du document", host, path, loc.rule)
	return -1, nil
}

// sent : chemin envoyé au backend par la location d'une règle, d'après sa ligne « rewrite » (le
// chemin du visiteur sans elle).
func sent(t *testing.T, loc *locBlock, path string) string {
	t.Helper()
	for _, line := range loc.body {
		if m := rewriteRe.FindStringSubmatch(line); m != nil {
			re := regexp.MustCompile(m[1])
			if !re.MatchString(path) {
				t.Fatalf("%s : la réécriture %q ne correspond pas", path, m[1])
			}
			return re.ReplaceAllString(path, strings.ReplaceAll(m[2], "$1", "${1}"))
		}
	}
	return path
}

// Le vhost rendu envoie chaque requête à la règle que dit Config.Match : pour chaque vecteur,
// chaque domaine des règles (et un domaine sans règle) et des chemins autour de chaque règle. Les
// locations sont donc dans le bon ordre, les points des chemins ne valent que pour un point, et
// les tables par domaine sont complètes.
func TestRenderFollowsMatch(t *testing.T) {
	for name, c := range vectors(t) {
		s := read443(t, c)
		hosts := map[string]bool{"other.example.com": true}
		paths := map[string]bool{"/": true, "/zzz": true, "/index.html": true}
		for _, r := range c.Rules {
			if r.Domain != "" {
				hosts[r.Domain] = true
			}
			if r.Path != "/" {
				for _, p := range []string{r.Path, r.Path + "/", r.Path + "/x", r.Path + "/x/y.z", r.Path + "x", r.Path + "-x", strings.ReplaceAll(r.Path, ".", "X"), "/x" + r.Path} {
					paths[p] = true
				}
			}
		}
		for host := range hosts {
			for path := range paths {
				got, _ := s.rule(host, path)
				if want := c.Match(host, path); got != want {
					t.Errorf("%s, %s%s : règle %d dans le vhost, %d attendue", name, host, path, got, want)
				}
			}
		}
	}
}

// Chemin envoyé au backend, relu dans le vhost : préfixe retiré, préfixe remplacé, « / » de tête
// remplacé dans une location nommée. Le chemin obtenu n'est jamais vide.
func TestRenderRewrites(t *testing.T) {
	v := vectors(t)
	for _, tc := range []struct{ vector, host, path, want string }{
		{"path-rewrite", "", "/api", "/"}, {"path-rewrite", "", "/api/", "/"}, {"path-rewrite", "", "/api/users", "/users"},
		{"path-rewrite", "", "/api/v2", "/v2"}, {"path-rewrite", "", "/api/v2/", "/v2/"}, {"path-rewrite", "", "/api/v2/items/3", "/v2/items/3"},
		{"path-rewrite", "", "/api/v20", "/v20"}, {"path-rewrite", "", "/files.old/a.txt", "/archive/files/a.txt"}, {"path-rewrite", "", "/files.old", "/archive/files"},
		{"path-rewrite", "", "/status/x", "/status/x"}, {"path-rewrite", "", "/other", "/other"},
		{"path-name", "", "/ext/strip/a", "/a"}, {"path-name", "", "/ext/replace/a", "/v2/a"}, {"path-name", "", "/ext/a", "/ext/a"},
		{"domains-paths", "api.example.com", "/users", "/v1/users"}, {"domains-paths", "api.example.com", "/", "/v1/"},
		{"domains-paths", "api.example.com", "/static/a.css", "/v1/static/a.css"}, {"domains-paths", "www.example.com", "/static/a.css", "/a.css"},
		{"domains-paths", "www.example.com", "/static", "/"}, {"domains-paths", "www.example.com", "/ext/a", "/v2/a"},
		{"domains-paths", "admin.example.com", "/console/ws", "/console/ws"}, {"domains-paths", "admin.example.com", "/static/x", "/x"},
	} {
		_, loc := read443(t, v[tc.vector]).rule(tc.host, tc.path)
		if got := sent(t, loc, tc.path); got != tc.want {
			t.Errorf("%s, %s%s : chemin envoyé %q, attendu %q", tc.vector, tc.host, tc.path, got, tc.want)
		}
	}
}

// Forme de chaque vhost rendu : accolades appariées, jetons du cœur seulement, et rien que nginx
// refuse au chargement. Dans une location écrite par expression ou nommée, proxy_pass n'a pas de
// chemin (sauf cible écrite avec une variable) ; un backend désigné par un nom n'est jamais écrit
// en toutes lettres sans variable, ce qui le ferait résoudre au chargement (G-218) : une cible
// est une adresse IP, une variable, ou un bloc « upstream » écrit dans le même fichier (lot P2) ;
// chaque table et chaque bloc du niveau du fichier porte l'identifiant du site.
func TestRenderShape(t *testing.T) {
	tokenRe := regexp.MustCompile(`\{\{[a-z_]+\}\}`)
	known := map[string]bool{"{{server_name}}": true, "{{root}}": true, "{{ssl_certificate}}": true, "{{ssl_certificate_key}}": true,
		"{{proxy_access_log}}": true, "{{nginx_error_log}}": true, "{{settings}}": true, "{{proxy_resolver}}": true, "{{proxy_cache_zone}}": true}
	staticPass := regexp.MustCompile(`^(?:proxy|grpc)_pass (?:https?|grpcs?)://(?:(?:\[[0-9a-f:]+\]|[0-9.]+):\d+|(advproxy_7_g\d+))(/\S*)?;$`)
	for name, c := range vectors(t) {
		text, err := Render(c, vectorSite)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(text, "{") != strings.Count(text, "}") {
			t.Errorf("%s : accolades non appariées", name)
		}
		for _, tok := range tokenRe.FindAllString(text, -1) {
			if !known[tok] {
				t.Errorf("%s : jeton inconnu %s", name, tok)
			}
		}
		for _, v := range regexp.MustCompile(`\$advproxy_\d+_(?:\d+|session)`).FindAllString(text, -1) {
			if !strings.HasPrefix(v, "$advproxy_7_") {
				t.Errorf("%s : variable %s sans l'identifiant du site", name, v)
			}
		}
		if other, _ := Render(c, 8); strings.Contains(other, "advproxy_7_") {
			t.Errorf("%s : variable ou bloc d'un autre site", name)
		}
		s := read443(t, c)
		blocks := append([]*locBlock{}, s.order...)
		for _, l := range s.named {
			blocks = append(blocks, l)
		}
		for _, l := range blocks {
			inPrefix := l.re == nil && l.rule != "" && !strings.Contains(strings.Join(l.body, "\n"), "error_page") && len(s.named) == 0
			for _, line := range l.body {
				if !strings.HasPrefix(line, "proxy_pass ") && !strings.HasPrefix(line, "grpc_pass ") {
					continue
				}
				m := staticPass.FindStringSubmatch(line)
				switch {
				case m == nil && !strings.Contains(line, "$"):
					t.Errorf("%s : nom d'hôte résolu au chargement : %s", name, line)
				case m != nil && m[2] != "" && !inPrefix:
					t.Errorf("%s : proxy_pass avec un chemin hors de « location / » : %s", name, line)
				case m != nil && m[1] != "" && !strings.Contains(text, "\nupstream "+m[1]+" {\n"):
					t.Errorf("%s : bloc upstream absent pour %s", name, line)
				}
			}
		}
	}
}

// En-têtes d'une règle : envoyés au backend, retirés de la réponse, ajoutés à la réponse. Une
// règle qui ajoute un en-tête répète ceux de sécurité du site, sauf celui qu'elle fixe elle-même ;
// une règle qui n'en ajoute pas les laisse au bloc server. Le nom annoncé au backend remplace
// $host dans Host, jamais dans X-Forwarded-Host, et devient le nom TLS vers un backend en https.
func TestRenderHeaders(t *testing.T) {
	c := vectors(t)["headers"]
	s := read443(t, c)
	body := func(path string) string {
		_, loc := s.rule("", path)
		return strings.Join(loc.body, "\n") + "\n"
	}
	root := body("/")
	for _, want := range []string{`proxy_set_header X-Api-Key "k-123 abc";`, "proxy_hide_header X-Powered-By;", "proxy_hide_header Server;",
		`add_header X-Frame-Options "DENY" always;`, `add_header Cache-Control "no-store" always;`, `add_header X-Content-Type-Options "nosniff" always;`,
		`add_header Referrer-Policy "strict-origin-when-cross-origin" always;`, "proxy_set_header Host backend.example.com;", "proxy_ssl_name backend.example.com;",
		"proxy_set_header X-Forwarded-Host $host;"} {
		if strings.Count(root, want+"\n") != 1 {
			t.Errorf("règle / : %q attendu une fois\n%s", want, root)
		}
	}
	if strings.Contains(root, "SAMEORIGIN") || strings.Count(root, "X-Frame-Options") != 1 {
		t.Errorf("règle / : l'en-tête fixé par la règle remplace celui du site\n%s", root)
	}
	if plain := body("/plain"); strings.Contains(plain, "proxy_ssl_name") || !strings.Contains(plain, "proxy_set_header Host internal.example.com;") || strings.Contains(plain, "add_header") {
		t.Errorf("règle /plain (http, sans en-tête ajouté) :\n%s", plain)
	}
	if removed := body("/removed"); strings.Contains(removed, "add_header") || !strings.Contains(removed, "proxy_hide_header X-Powered-By;") {
		t.Errorf("règle /removed : aucun en-tête ajouté, donc aucun répété\n%s", removed)
	}
	rpc := body("/rpc.Service")
	for _, want := range []string{`grpc_set_header X-Env "prod";`, "grpc_hide_header X-Trace;", `add_header X-Served-By "w3panel" always;`, "grpc_set_header Host rpc.example.com;",
		`add_header X-Frame-Options "SAMEORIGIN" always;`} {
		if !strings.Contains(rpc, want+"\n") {
			t.Errorf("règle gRPC : %q attendu\n%s", want, rpc)
		}
	}
	if proxyDirective.MatchString(rpc) || strings.Contains(rpc, "grpc_ssl_name") {
		t.Errorf("règle gRPC vers un groupe en http :\n%s", rpc)
	}
}
