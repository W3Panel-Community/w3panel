package proxyconf

import (
	"errors"
	"strconv"
	"strings"
	"testing"
)

// valid : document d'un reverse proxy simple converti, point de départ des refus.
func valid(t *testing.T) *Config {
	t.Helper()
	c, err := FromSimpleURL("http://192.0.2.10:8080")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// G-480 : un reverse proxy simple devient un groupe d'un backend et la règle par défaut, en
// préréglage WebSocket ; l'adresse rendue au cœur est celle reçue, au port par défaut près.
func TestFromSimpleURL(t *testing.T) {
	for _, tc := range []struct{ in, host, rewrite, back string }{
		{"http://192.0.2.10:8080", "192.0.2.10", "", "http://192.0.2.10:8080"},
		{"http://192.0.2.10", "192.0.2.10", "", "http://192.0.2.10:80"},
		{"https://192.0.2.10", "192.0.2.10", "", "https://192.0.2.10:443"},
		{"http://192.0.2.10:8080/", "192.0.2.10", "/", "http://192.0.2.10:8080/"},
		{"http://192.0.2.10:8080/app/v2", "192.0.2.10", "/app/v2", "http://192.0.2.10:8080/app/v2"},
		{"https://Backend.Example.com:8443/base/", "backend.example.com", "/base/", "https://backend.example.com:8443/base/"},
		{"http://[2001:db8::10]:8080", "2001:db8::10", "", "http://[2001:db8::10]:8080"},
	} {
		c, err := FromSimpleURL(tc.in)
		if err != nil {
			t.Errorf("%s : %v", tc.in, err)
			continue
		}
		if err := c.Validate(nil); err != nil {
			t.Errorf("%s : document refusé : %v", tc.in, err)
		}
		g, r := c.Groups[0], c.DefaultRule()
		if len(c.Groups) != 1 || len(g.Backends) != 1 || g.ID != DefaultGroup || g.Backends[0].Host != tc.host || g.Method != MethodRoundRobin {
			t.Errorf("%s : groupe %+v", tc.in, g)
		}
		if r == nil || len(c.Rules) != 1 || r.Group != DefaultGroup || r.Preset != PresetWebSocket || r.Rewrite.To != tc.rewrite || (tc.rewrite == "") != (r.Rewrite.Mode == RewriteKeep) {
			t.Errorf("%s : règle %+v", tc.in, r)
		}
		if got := c.SimpleURL(); got != tc.back {
			t.Errorf("%s : adresse rendue au cœur %q, attendu %q", tc.in, got, tc.back)
		}
	}
	// Ce que le document ne porte pas n'est pas converti : le site reste un reverse proxy simple.
	for _, in := range []string{"", "ftp://192.0.2.10", "http://", "http://user:secret@192.0.2.10", "http://192.0.2.10/?a=1", "http://192.0.2.10/a#b",
		"http://192.0.2.10/a b", "http://192.0.2.10/a;b", "http://192.0.2.10/$uri", "http://192.0.2.10:0", "http://192.0.2.10:70000", "http://192.0.2.10/../x", "http://bad_host/"} {
		if c, err := FromSimpleURL(in); !errors.Is(err, errNotConvertible) {
			t.Errorf("%q converti : %+v, %v", in, c, err)
		}
	}
}

// routed : document à deux groupes, avec une règle de chemin et une règle de domaine qui porte un
// nom annoncé au backend et des en-têtes : point de départ des refus du routage.
func routed(t *testing.T) *Config {
	t.Helper()
	c := valid(t)
	c.Groups = append(c.Groups, Group{ID: "g2", Name: "API", Scheme: SchemeHTTPS, Method: MethodRoundRobin,
		Backends: []Backend{{Host: "192.0.2.20", Port: 8443, Weight: 1, Role: RoleActive}}})
	c.Rules = append(c.Rules,
		Rule{Path: "/api", Group: "g2", Preset: PresetHTTP, Rewrite: Rewrite{Mode: RewriteStrip}},
		Rule{Domain: "api.example.com", Path: "/", Group: "g2", Preset: PresetSSE, Rewrite: Rewrite{Mode: RewriteKeep}, Host: "backend.example.com",
			Headers: []Header{{Action: HeaderSend, Name: "X-Env", Value: "prod"}, {Action: HeaderRemove, Name: "X-Powered-By"}, {Action: HeaderAdd, Name: "X-Frame-Options", Value: "DENY"}}})
	if err := c.Validate(nil); err != nil {
		t.Fatal(err)
	}
	return c
}

// §8.3 : chaque valeur hors de sa liste ou de sa forme est refusée, et le refus nomme la valeur.
// Ce qui entrerait dans la configuration de nginx (adresse, port, chemins, domaine, nom annoncé,
// en-têtes) n'a aucun caractère qui ferme une directive ou une chaîne, ni qui ouvre une variable.
// Un document refusé n'est jamais rendu.
func TestValidateRefuses(t *testing.T) {
	header := func(h Header) func(c *Config) { return func(c *Config) { c.Rules[2].Headers[0] = h } }
	cases := []struct {
		name, field string
		change      func(c *Config)
	}{
		{"format inconnu", "version", func(c *Config) { c.Version = 2 }},
		{"aucun groupe", "groups", func(c *Config) { c.Groups = nil }},
		{"identifiant de groupe", "groups[0].id", func(c *Config) { c.Groups[0].ID = "g1;" }},
		{"identifiant en double", "groups[2].id", func(c *Config) { c.Groups = append(c.Groups, c.Groups[0]) }},
		{"nom de groupe", "groups[0].name", func(c *Config) { c.Groups[0].Name = "a{b" }},
		{"nom de groupe vide", "groups[0].name", func(c *Config) { c.Groups[0].Name = "" }},
		{"protocole", "groups[0].scheme", func(c *Config) { c.Groups[0].Scheme = "grpc" }},
		{"méthode inconnue", "groups[0].method", func(c *Config) { c.Groups[0].Method = "sticky" }},
		{"méthode vide", "groups[0].method", func(c *Config) { c.Groups[0].Method = "" }},
		{"méthode avec point-virgule", "groups[0].method", func(c *Config) { c.Groups[0].Method = "ip_hash; server 192.0.2.9" }},
		{"aucun backend", "groups[0].backends", func(c *Config) { c.Groups[0].Backends = nil }},
		{"vingt et un backends", "groups[0].backends", func(c *Config) { c.Groups[0].Backends = backends(MaxBackends + 1) }},
		{"deux backends de même adresse", "groups[0].backends[1].host", func(c *Config) { c.Groups[0].Backends = append(c.Groups[0].Backends, c.Groups[0].Backends[0]) }},
		{"nom d'hôte parmi plusieurs backends", "groups[0].backends[1].host", func(c *Config) {
			c.Groups[0].Backends = append(c.Groups[0].Backends, Backend{Host: "backend.example.com", Port: 80, Weight: 1, Role: RoleActive})
		}},
		{"localhost parmi plusieurs backends", "groups[0].backends[1].host", func(c *Config) {
			c.Groups[0].Backends = append(c.Groups[0].Backends, Backend{Host: "localhost", Port: 80, Weight: 1, Role: RoleActive})
		}},
		{"nom d'hôte avec une limite de connexions", "groups[0].backends[0].host", func(c *Config) {
			c.Groups[0].Backends[0] = Backend{Host: "backend.example.com", Port: 80, Weight: 1, Role: RoleActive, MaxConns: 10}
		}},
		{"seul backend de secours", "groups[0].backends", func(c *Config) { c.Groups[0].Backends[0].Role = RoleBackup }},
		{"seul backend désactivé", "groups[0].backends", func(c *Config) { c.Groups[0].Backends[0].Role = RoleDisabled }},
		{"aucun backend actif parmi plusieurs", "groups[0].backends", func(c *Config) {
			c.Groups[0].Backends = backends(3)
			c.Groups[0].Backends[0].Role, c.Groups[0].Backends[1].Role, c.Groups[0].Backends[2].Role = RoleBackup, RoleDisabled, RoleDisabled
		}},
		{"secours avec la répartition par adresse", "groups[0].backends[1].role", func(c *Config) {
			c.Groups[0].Method, c.Groups[0].Backends = MethodIPHash, backends(2)
			c.Groups[0].Backends[1].Role = RoleBackup
		}},
		{"hôte avec point-virgule", "groups[0].backends[0].host", func(c *Config) { c.Groups[0].Backends[0].Host = "192.0.2.1;deny" }},
		{"hôte avec variable", "groups[0].backends[0].host", func(c *Config) { c.Groups[0].Backends[0].Host = "$host" }},
		{"hôte avec espace", "groups[0].backends[0].host", func(c *Config) { c.Groups[0].Backends[0].Host = "a b" }},
		{"hôte avec guillemet", "groups[0].backends[0].host", func(c *Config) { c.Groups[0].Backends[0].Host = `a"b` }},
		{"hôte avec chemin", "groups[0].backends[0].host", func(c *Config) { c.Groups[0].Backends[0].Host = "example.com/x" }},
		{"hôte en majuscules", "groups[0].backends[0].host", func(c *Config) { c.Groups[0].Backends[0].Host = "Example.com" }},
		{"adresse avec zone", "groups[0].backends[0].host", func(c *Config) { c.Groups[0].Backends[0].Host = "fe80::1%eth0" }},
		{"adresse non canonique", "groups[0].backends[0].host", func(c *Config) { c.Groups[0].Backends[0].Host = "2001:DB8::1" }},
		{"port nul", "groups[0].backends[0].port", func(c *Config) { c.Groups[0].Backends[0].Port = 0 }},
		{"port trop grand", "groups[0].backends[0].port", func(c *Config) { c.Groups[0].Backends[0].Port = 65536 }},
		{"poids nul", "groups[0].backends[0].weight", func(c *Config) { c.Groups[0].Backends[0].Weight = 0 }},
		{"poids trop grand", "groups[0].backends[0].weight", func(c *Config) { c.Groups[0].Backends[0].Weight = MaxWeight + 1 }},
		{"rôle inconnu", "groups[0].backends[0].role", func(c *Config) { c.Groups[0].Backends[0].Role = "down" }},
		{"rôle vide", "groups[0].backends[0].role", func(c *Config) { c.Groups[0].Backends[0].Role = "" }},
		{"limite de connexions négative", "groups[0].backends[0].max_conns", func(c *Config) { c.Groups[0].Backends[0].MaxConns = -1 }},
		{"limite de connexions trop grande", "groups[0].backends[0].max_conns", func(c *Config) { c.Groups[0].Backends[0].MaxConns = MaxConnections + 1 }},
		{"aucune règle", "rules", func(c *Config) { c.Rules = nil }},
		{"règle par défaut retirée", "rules", func(c *Config) { c.Rules = c.Rules[1:] }},
		{"règle par défaut d'un domaine", "rules", func(c *Config) { c.Rules[0].Domain = "www.example.com" }},
		{"domaine avec point-virgule", "rules[2].domain", func(c *Config) { c.Rules[2].Domain = "api.example.com;" }},
		{"domaine avec espace", "rules[2].domain", func(c *Config) { c.Rules[2].Domain = "api.example.com r9" }},
		{"domaine en expression", "rules[2].domain", func(c *Config) { c.Rules[2].Domain = "~^api" }},
		{"domaine avec joker", "rules[2].domain", func(c *Config) { c.Rules[2].Domain = "*.example.com" }},
		{"domaine en majuscules", "rules[2].domain", func(c *Config) { c.Rules[2].Domain = "API.example.com" }},
		{"domaine sans point, mot réservé de map", "rules[2].domain", func(c *Config) { c.Rules[2].Domain = "default" }},
		{"domaine sans point, inclusion de map", "rules[2].domain", func(c *Config) { c.Rules[2].Domain = "include" }},
		{"chemin avec accolade", "rules[1].path", func(c *Config) { c.Rules[1].Path = "/a{" }},
		{"chemin avec espace", "rules[1].path", func(c *Config) { c.Rules[1].Path = "/a b" }},
		{"chemin avec parenthèse", "rules[1].path", func(c *Config) { c.Rules[1].Path = "/a(b)" }},
		{"chemin avec dollar", "rules[1].path", func(c *Config) { c.Rules[1].Path = "/a$" }},
		{"chemin avec point d'interrogation", "rules[1].path", func(c *Config) { c.Rules[1].Path = "/a?b" }},
		{"chemin sans barre", "rules[1].path", func(c *Config) { c.Rules[1].Path = "api" }},
		{"chemin qui remonte", "rules[1].path", func(c *Config) { c.Rules[1].Path = "/a/../b" }},
		{"chemin à barre double", "rules[1].path", func(c *Config) { c.Rules[1].Path = "/a//b" }},
		{"chemin à barre finale", "rules[1].path", func(c *Config) { c.Rules[1].Path = "/api/" }},
		{"chemin trop long", "rules[1].path", func(c *Config) { c.Rules[1].Path = "/" + strings.Repeat("a", 200) }},
		{"règle en double", "rules[3].path", func(c *Config) { c.Rules = append(c.Rules, c.Rules[1]) }},
		{"trop de règles", "rules", func(c *Config) {
			for i := 0; i < MaxRules; i++ {
				c.Rules = append(c.Rules, Rule{Path: "/p" + strings.Repeat("x", i+1), Group: "g1", Preset: PresetHTTP, Rewrite: Rewrite{Mode: RewriteKeep}})
			}
		}},
		{"groupe inconnu", "rules[0].group", func(c *Config) { c.Rules[0].Group = "g9" }},
		{"préréglage", "rules[0].preset", func(c *Config) { c.Rules[0].Preset = "tcp" }},
		{"réécriture inconnue", "rules[0].rewrite.mode", func(c *Config) { c.Rules[0].Rewrite.Mode = "regex" }},
		{"préfixe / retiré", "rules[0].rewrite.mode", func(c *Config) { c.Rules[0].Rewrite = Rewrite{Mode: RewriteStrip} }},
		{"préfixe retiré avec remplacement", "rules[1].rewrite.to", func(c *Config) { c.Rules[1].Rewrite = Rewrite{Mode: RewriteStrip, To: "/a"} }},
		{"remplacement sans chemin", "rules[0].rewrite.to", func(c *Config) { c.Rules[0].Rewrite = Rewrite{Mode: RewriteReplace} }},
		{"remplacement avec variable", "rules[0].rewrite.to", func(c *Config) { c.Rules[0].Rewrite = Rewrite{Mode: RewriteReplace, To: "/$1"} }},
		{"remplacement avec point-virgule", "rules[0].rewrite.to", func(c *Config) { c.Rules[0].Rewrite = Rewrite{Mode: RewriteReplace, To: "/a;b"} }},
		{"remplacement avec arguments", "rules[1].rewrite.to", func(c *Config) { c.Rules[1].Rewrite = Rewrite{Mode: RewriteReplace, To: "/a?b=1"} }},
		{"remplacement qui remonte", "rules[0].rewrite.to", func(c *Config) { c.Rules[0].Rewrite = Rewrite{Mode: RewriteReplace, To: "/a/../b"} }},
		{"remplacement à barre finale hors de /", "rules[1].rewrite.to", func(c *Config) { c.Rules[1].Rewrite = Rewrite{Mode: RewriteReplace, To: "/v2/"} }},
		{"remplacement par / hors de /", "rules[1].rewrite.to", func(c *Config) { c.Rules[1].Rewrite = Rewrite{Mode: RewriteReplace, To: "/"} }},
		{"chemin gardé avec remplacement", "rules[0].rewrite.to", func(c *Config) { c.Rules[0].Rewrite = Rewrite{Mode: RewriteKeep, To: "/a"} }},
		{"gRPC avec réécriture", "rules[1].rewrite.mode", func(c *Config) { c.Rules[1].Preset = PresetGRPC }},
		{"nom annoncé avec point-virgule", "rules[2].host", func(c *Config) { c.Rules[2].Host = "a.example.com;" }},
		{"nom annoncé avec variable", "rules[2].host", func(c *Config) { c.Rules[2].Host = "$proxy_host" }},
		{"nom annoncé avec port", "rules[2].host", func(c *Config) { c.Rules[2].Host = "a.example.com:8443" }},
		{"nom annoncé avec espace", "rules[2].host", func(c *Config) { c.Rules[2].Host = "a b" }},
		{"nom annoncé en majuscules", "rules[2].host", func(c *Config) { c.Rules[2].Host = "A.example.com" }},
		{"trop d'en-têtes", "rules[2].headers", func(c *Config) {
			for i := 0; i < MaxHeaders; i++ {
				c.Rules[2].Headers = append(c.Rules[2].Headers, Header{Action: HeaderSend, Name: "X-N" + strings.Repeat("a", i+1), Value: "v"})
			}
		}},
		{"action d'en-tête", "rules[2].headers[0].action", header(Header{Action: "set", Name: "X-Env", Value: "v"})},
		{"nom d'en-tête vide", "rules[2].headers[0].name", header(Header{Action: HeaderSend, Value: "v"})},
		{"nom d'en-tête avec espace", "rules[2].headers[0].name", header(Header{Action: HeaderSend, Name: "X Env", Value: "v"})},
		{"nom d'en-tête avec deux-points", "rules[2].headers[0].name", header(Header{Action: HeaderSend, Name: "X-Env:", Value: "v"})},
		{"nom d'en-tête avec point-virgule", "rules[2].headers[0].name", header(Header{Action: HeaderRemove, Name: "X-Env;"})},
		{"nom d'en-tête avec saut de ligne", "rules[2].headers[0].name", header(Header{Action: HeaderSend, Name: "X-Env\nproxy_pass", Value: "v"})},
		{"nom d'en-tête avec souligné", "rules[2].headers[0].name", header(Header{Action: HeaderSend, Name: "X_Env", Value: "v"})},
		{"nom d'en-tête avec variable", "rules[2].headers[0].name", header(Header{Action: HeaderSend, Name: "$http_x", Value: "v"})},
		{"nom d'en-tête trop long", "rules[2].headers[0].name", header(Header{Action: HeaderSend, Name: strings.Repeat("a", 65), Value: "v"})},
		{"en-tête Host", "rules[2].headers[0].name", header(Header{Action: HeaderSend, Name: "Host", Value: "v"})},
		{"en-tête host en minuscules", "rules[2].headers[0].name", header(Header{Action: HeaderSend, Name: "host", Value: "v"})},
		{"en-tête Connection", "rules[2].headers[0].name", header(Header{Action: HeaderSend, Name: "Connection", Value: "close"})},
		{"en-tête Upgrade", "rules[2].headers[0].name", header(Header{Action: HeaderSend, Name: "Upgrade", Value: "v"})},
		{"en-tête X-Real-IP", "rules[2].headers[0].name", header(Header{Action: HeaderSend, Name: "X-Real-IP", Value: "192.0.2.1"})},
		{"en-tête X-Forwarded-For", "rules[2].headers[0].name", header(Header{Action: HeaderSend, Name: "X-Forwarded-For", Value: "192.0.2.1"})},
		{"en-tête de la famille X-Forwarded", "rules[2].headers[0].name", header(Header{Action: HeaderSend, Name: "x-forwarded-port", Value: "443"})},
		{"en-tête Content-Length ajouté", "rules[2].headers[0].name", header(Header{Action: HeaderAdd, Name: "Content-Length", Value: "0"})},
		{"en-tête Transfer-Encoding", "rules[2].headers[0].name", header(Header{Action: HeaderSend, Name: "Transfer-Encoding", Value: "chunked"})},
		{"en-tête Connection retiré", "rules[2].headers[0].name", header(Header{Action: HeaderRemove, Name: "Connection"})},
		{"ligne d'en-tête en double", "rules[2].headers[1].name", func(c *Config) { c.Rules[2].Headers[1] = Header{Action: HeaderSend, Name: "x-env", Value: "dev"} }},
		{"valeur vide", "rules[2].headers[0].value", header(Header{Action: HeaderSend, Name: "X-Env"})},
		{"valeur avec guillemet", "rules[2].headers[0].value", header(Header{Action: HeaderSend, Name: "X-Env", Value: `a"; proxy_pass http://192.0.2.9; #`})},
		{"valeur avec antislash", "rules[2].headers[0].value", header(Header{Action: HeaderSend, Name: "X-Env", Value: `a\`})},
		{"valeur avec variable", "rules[2].headers[0].value", header(Header{Action: HeaderSend, Name: "X-Env", Value: "$http_cookie"})},
		{"valeur avec variable entre accolades", "rules[2].headers[0].value", header(Header{Action: HeaderAdd, Name: "X-Env", Value: "${ssl_client_cert}"})},
		{"valeur avec point-virgule", "rules[2].headers[0].value", header(Header{Action: HeaderAdd, Name: "X-Env", Value: "a;b"})},
		{"valeur avec accolade ouvrante", "rules[2].headers[0].value", header(Header{Action: HeaderAdd, Name: "X-Env", Value: "a{b"})},
		{"valeur avec accolade fermante", "rules[2].headers[0].value", header(Header{Action: HeaderAdd, Name: "X-Env", Value: "a}b"})},
		{"valeur avec saut de ligne", "rules[2].headers[0].value", header(Header{Action: HeaderSend, Name: "X-Env", Value: "a\nb"})},
		{"valeur avec retour chariot", "rules[2].headers[0].value", header(Header{Action: HeaderSend, Name: "X-Env", Value: "a\rb"})},
		{"valeur avec tabulation", "rules[2].headers[0].value", header(Header{Action: HeaderSend, Name: "X-Env", Value: "a\tb"})},
		{"valeur avec octet nul", "rules[2].headers[0].value", header(Header{Action: HeaderSend, Name: "X-Env", Value: "a\x00b"})},
		{"valeur hors de l'ASCII", "rules[2].headers[0].value", header(Header{Action: HeaderSend, Name: "X-Env", Value: "é"})},
		{"valeur avec espace en tête", "rules[2].headers[0].value", header(Header{Action: HeaderSend, Name: "X-Env", Value: " a"})},
		{"valeur avec espace en fin", "rules[2].headers[0].value", header(Header{Action: HeaderSend, Name: "X-Env", Value: "a "})},
		{"valeur trop longue", "rules[2].headers[0].value", header(Header{Action: HeaderSend, Name: "X-Env", Value: strings.Repeat("a", MaxHeaderValue+1)})},
		{"en-tête retiré avec valeur", "rules[2].headers[1].value", func(c *Config) { c.Rules[2].Headers[1].Value = "x" }},
	}
	for _, tc := range cases {
		c := routed(t)
		tc.change(c)
		var inv *Invalid
		if err := c.Validate(nil); !errors.As(err, &inv) {
			t.Errorf("%s : accepté (%v)", tc.name, err)
		} else if inv.Field != tc.field {
			t.Errorf("%s : champ %q, attendu %q (%s)", tc.name, inv.Field, tc.field, inv.Message)
		}
		if out, err := Render(c, vectorSite); err == nil {
			t.Errorf("%s : rendu malgré le refus : %q", tc.name, out)
		}
	}
}

// Ce que le routage permet est accepté : valeurs aux bornes, caractères permis dans une valeur
// d'en-tête, même en-tête retiré de la réponse puis ajouté, groupe sans règle.
func TestValidateAccepts(t *testing.T) {
	for name, change := range map[string]func(c *Config){
		"document de départ":            func(c *Config) {},
		"chemin de 200 caractères":      func(c *Config) { c.Rules[1].Path = "/" + strings.Repeat("a", 199) },
		"chemin à point et tilde":       func(c *Config) { c.Rules[1].Path = "/helloworld.Greeter/~x_y-z" },
		"vingt règles":                  func(c *Config) { addRules(c, MaxRules-len(c.Rules)) },
		"remplacement à barre sur /":    func(c *Config) { c.Rules[0].Rewrite = Rewrite{Mode: RewriteReplace, To: "/app/"} },
		"remplacement sans barre sur /": func(c *Config) { c.Rules[0].Rewrite = Rewrite{Mode: RewriteReplace, To: "/app"} },
		"remplacement hors de /":        func(c *Config) { c.Rules[1].Rewrite = Rewrite{Mode: RewriteReplace, To: "/v2/api"} },
		"gRPC qui garde le chemin":      func(c *Config) { c.Rules[1].Preset, c.Rules[1].Rewrite = PresetGRPC, Rewrite{Mode: RewriteKeep} },
		"valeur aux caractères permis": func(c *Config) {
			c.Rules[2].Headers[0].Value = `a'b #c = d, e: f/g (h) [i] <j> @k !l ~m %n ^o &p *q +r |s ?t`
		},
		"valeur de 256 caractères": func(c *Config) { c.Rules[2].Headers[0].Value = strings.Repeat("a", MaxHeaderValue) },
		"retiré puis ajouté":       func(c *Config) { c.Rules[2].Headers[1] = Header{Action: HeaderRemove, Name: "X-Frame-Options"} },
		"dix lignes d'en-têtes": func(c *Config) {
			for len(c.Rules[2].Headers) < MaxHeaders {
				c.Rules[2].Headers = append(c.Rules[2].Headers, Header{Action: HeaderSend, Name: "X-N" + strings.Repeat("a", len(c.Rules[2].Headers)), Value: "v"})
			}
		},
		"groupe sans règle": func(c *Config) {
			c.Groups = append(c.Groups, Group{ID: "g3", Name: "Later", Scheme: SchemeHTTP, Method: MethodRoundRobin, Backends: []Backend{{Host: "backend.example.com", Port: 80, Weight: 1, Role: RoleActive}}})
		},
		"vingt backends aux bornes": func(c *Config) {
			c.Groups[0].Backends = backends(MaxBackends)
			for i := range c.Groups[0].Backends {
				c.Groups[0].Backends[i].Weight, c.Groups[0].Backends[i].MaxConns = MaxWeight, MaxConnections
			}
		},
		"au moins chargé, avec secours et désactivé": func(c *Config) {
			c.Groups[0].Method, c.Groups[0].Backends = MethodLeastConn, backends(3)
			c.Groups[0].Backends[1].Role, c.Groups[0].Backends[2].Role = RoleBackup, RoleDisabled
		},
		"par adresse, avec un backend désactivé": func(c *Config) {
			c.Groups[0].Method, c.Groups[0].Backends = MethodIPHash, backends(3)
			c.Groups[0].Backends[2].Role = RoleDisabled
		},
		"par adresse, un seul backend": func(c *Config) { c.Groups[0].Method = MethodIPHash },
		"un seul backend avec limite":  func(c *Config) { c.Groups[0].Backends[0].MaxConns = 1 },
		"un seul backend de poids 100": func(c *Config) { c.Groups[0].Backends[0].Weight = MaxWeight },
		"backends en IPv6": func(c *Config) {
			c.Groups[0].Backends = append(backends(1), Backend{Host: "2001:db8::1", Port: 8080, Weight: 1, Role: RoleActive})
		},
		"même adresse sur deux ports": func(c *Config) {
			c.Groups[0].Backends = append(backends(1), Backend{Host: "192.0.2.101", Port: 8081, Weight: 1, Role: RoleActive})
		},
		"groupe https de plusieurs backends": func(c *Config) { c.Groups[1].Backends = backends(2) },
		"gRPC vers plusieurs backends": func(c *Config) {
			c.Groups[1].Backends = backends(2)
			c.Rules[1].Preset, c.Rules[1].Rewrite = PresetGRPC, Rewrite{Mode: RewriteKeep}
		},
		"groupe réparti sans règle": func(c *Config) {
			c.Groups = append(c.Groups, Group{ID: "g3", Name: "Later", Scheme: SchemeHTTP, Method: MethodLeastConn, Backends: backends(2)})
		},
	} {
		c := routed(t)
		change(c)
		if err := c.Validate(nil); err != nil {
			t.Errorf("%s : refusé : %v", name, err)
			continue
		}
		if _, err := Render(c, vectorSite); err != nil {
			t.Errorf("%s : pas rendu : %v", name, err)
		}
	}
}

// backends : n backends actifs de poids 1, aux adresses 192.0.2.101 et suivantes, port 8080.
func backends(n int) []Backend {
	out := make([]Backend, n)
	for i := range out {
		out[i] = Backend{Host: "192.0.2." + strconv.Itoa(101+i), Port: 8080, Weight: 1, Role: RoleActive}
	}
	return out
}

// addRules ajoute n règles de chemin au document.
func addRules(c *Config, n int) {
	for i := 0; i < n; i++ {
		c.Rules = append(c.Rules, Rule{Path: "/p" + strings.Repeat("x", i+1), Group: "g1", Preset: PresetHTTP, Rewrite: Rewrite{Mode: RewriteKeep}})
	}
}

// Règle d'une requête : une règle propre au domaine demandé passe avant les règles de tous les
// domaines, quel que soit leur chemin ; entre règles de même sorte, le chemin le plus long
// l'emporte. Un chemin vaut par segments : « /api » ne vaut pas pour « /apitest ». Un domaine sans
// règle pour le chemin demandé retombe sur les règles de tous les domaines.
func TestMatch(t *testing.T) {
	c := &Config{Rules: []Rule{
		{Path: "/"},                                 // 0
		{Path: "/api"},                              // 1
		{Path: "/api/v2"},                           // 2
		{Path: "/static"},                           // 3
		{Domain: "api.example.com", Path: "/"},      // 4
		{Domain: "api.example.com", Path: "/v2"},    // 5
		{Domain: "admin.example.com", Path: "/api"}, // 6
	}}
	for _, tc := range []struct {
		domain, path string
		want         int
	}{
		{"", "/", 0}, {"", "/page", 0}, {"", "/api", 1}, {"", "/api/", 1}, {"", "/api/users", 1}, {"", "/apitest", 0}, {"", "/api/v2", 2},
		{"", "/api/v2/items", 2}, {"", "/api/v20", 1}, {"", "/static/a.css", 3},
		{"www.example.com", "/api/v2/x", 2},
		// Le domaine a sa règle du chemin / : elle passe avant les règles communes plus longues.
		{"api.example.com", "/", 4}, {"api.example.com", "/static/a.css", 4}, {"api.example.com", "/api/v2", 4}, {"api.example.com", "/v2", 5},
		{"api.example.com", "/v2/x", 5}, {"api.example.com", "/v20", 4},
		// Le domaine n'a qu'une règle de chemin : ailleurs, les règles communes.
		{"admin.example.com", "/api", 6}, {"admin.example.com", "/api/v2/x", 6}, {"admin.example.com", "/", 0}, {"admin.example.com", "/static", 3},
	} {
		if got := c.Match(tc.domain, tc.path); got != tc.want {
			t.Errorf("%s%s : règle %d, attendu %d", tc.domain, tc.path, got, tc.want)
		}
	}
	if got := (&Config{}).Match("", "/"); got != -1 {
		t.Errorf("document sans règle : %d", got)
	}
}

// Une règle propre à un domaine nomme un domaine servi par le site : un domaine d'un autre site,
// ou retiré depuis, est refusé à l'enregistrement, avec la règle en cause. Le document reste
// valide et rendu : le vhost en service n'en dépend pas.
func TestCheckDomains(t *testing.T) {
	c := routed(t)
	if err := c.CheckDomains([]string{"www.example.com", "api.example.com"}); err != nil {
		t.Fatalf("domaine servi refusé : %v", err)
	}
	var inv *Invalid
	if err := c.CheckDomains([]string{"www.example.com"}); !errors.As(err, &inv) || inv.Field != "rules[2].domain" || inv.Message != MsgDomainNotServed {
		t.Fatalf("domaine non servi : %v", err)
	}
	if err := c.Validate(nil); err != nil {
		t.Fatalf("document refusé : %v", err)
	}
	if err := valid(t).CheckDomains(nil); err != nil {
		t.Fatalf("document sans règle de domaine : %v", err)
	}
}

// Les règles se rangent toujours de la même façon, la règle par défaut en tête : deux documents
// qui disent la même chose s'enregistrent et se rendent à l'identique. La copie d'un document ne
// partage rien avec lui.
func TestSortAndClone(t *testing.T) {
	c := routed(t)
	want, _ := Render(c, vectorSite)
	shuffled := c.Clone()
	shuffled.Rules[0], shuffled.Rules[2] = shuffled.Rules[2], shuffled.Rules[0]
	shuffled.Rules[2].Headers = nil
	shuffled.Groups[0].Backends[0].Port = 1
	if c.Rules[2].Headers == nil || c.Rules[0].Path != "/" || c.Groups[0].Backends[0].Port == 1 {
		t.Fatalf("la copie a modifié l'original : %+v", c)
	}
	other := c.Clone()
	other.Rules[0], other.Rules[1], other.Rules[2] = other.Rules[2], other.Rules[0], other.Rules[1]
	other.Sort()
	if r := other.Rules; r[0].Domain != "" || r[0].Path != "/" || r[1].Path != "/api" || r[2].Domain != "api.example.com" {
		t.Fatalf("ordre : %+v", r)
	}
	if got, _ := Render(other, vectorSite); got != want {
		t.Errorf("même document, rendu différent après rangement")
	}
	a, _ := c.Encode()
	b, _ := other.Encode()
	if string(a) != string(b) {
		t.Errorf("même document, texte différent : %s puis %s", a, b)
	}
	if id := c.NextGroupID(); id != "g3" {
		t.Errorf("identifiant libre : %q", id)
	}
}

// L'adresse d'un backend passe par le contrôle du cœur : son message est rendu tel quel, avec la
// valeur en cause.
func TestValidateChecksTarget(t *testing.T) {
	c := valid(t)
	var asked []string
	err := c.Validate(func(u string) string { asked = append(asked, u); return "This address is not allowed." })
	var inv *Invalid
	if !errors.As(err, &inv) || inv.Field != "groups[0].backends[0].host" || inv.Message != "This address is not allowed." {
		t.Fatalf("refus du cœur : %v", err)
	}
	if len(asked) != 1 || asked[0] != "http://192.0.2.10:8080" {
		t.Fatalf("adresses contrôlées : %q", asked)
	}
}

// Le document enregistré se relit tel quel ; un champ inconnu, une suite après le document ou un
// document trop grand sont refusés.
func TestParseAndEncode(t *testing.T) {
	c, _ := FromSimpleURL("https://backend.example.com:8443/base/")
	doc, err := c.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(doc), "\n") || !strings.Contains(string(doc), `"version":1`) {
		t.Fatalf("document : %s", doc)
	}
	back, err := Parse(doc)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := back.Encode()
	if string(again) != string(doc) {
		t.Fatalf("relecture : %s puis %s", doc, again)
	}
	for name, raw := range map[string]string{
		"champ inconnu":     `{"version":1,"groups":[],"rules":[],"extra":1}`,
		"champ inconnu bas": `{"version":1,"groups":[{"id":"g1","directive":"x"}],"rules":[]}`,
		"suite":             string(doc) + ` {}`,
		"pas du JSON":       `server { }`,
		"tableau":           `[]`,
		"trop grand":        `{"version":1,"groups":[{"name":"` + strings.Repeat("a", MaxDocument) + `"}]}`,
	} {
		if c, err := Parse([]byte(raw)); err == nil {
			t.Errorf("%s : lu %+v", name, c)
		}
	}
}
