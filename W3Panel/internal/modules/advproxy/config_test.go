package advproxy

import (
	"errors"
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

// §8.3 : chaque valeur hors de sa liste ou de sa forme est refusée, et le refus nomme la valeur.
// Ce qui entrerait dans la configuration de nginx (adresse, port, chemins) n'a aucun caractère
// qui ferme une directive ou ouvre une variable.
func TestValidateRefuses(t *testing.T) {
	for _, tc := range []struct {
		name, field string
		change      func(c *Config)
	}{
		{"format inconnu", "version", func(c *Config) { c.Version = 2 }},
		{"aucun groupe", "groups", func(c *Config) { c.Groups = nil }},
		{"identifiant de groupe", "groups[0].id", func(c *Config) { c.Groups[0].ID = "g1;" }},
		{"identifiant en double", "groups[1].id", func(c *Config) { c.Groups = append(c.Groups, c.Groups[0]) }},
		{"nom de groupe", "groups[0].name", func(c *Config) { c.Groups[0].Name = "a{b" }},
		{"nom de groupe vide", "groups[0].name", func(c *Config) { c.Groups[0].Name = "" }},
		{"protocole", "groups[0].scheme", func(c *Config) { c.Groups[0].Scheme = "grpc" }},
		{"méthode", "groups[0].method", func(c *Config) { c.Groups[0].Method = "least_conn" }},
		{"aucun backend", "groups[0].backends", func(c *Config) { c.Groups[0].Backends = nil }},
		{"deux backends", "groups[0].backends", func(c *Config) { c.Groups[0].Backends = append(c.Groups[0].Backends, c.Groups[0].Backends[0]) }},
		{"hôte avec point-virgule", "groups[0].backends[0].host", func(c *Config) { c.Groups[0].Backends[0].Host = "192.0.2.1;deny" }},
		{"hôte avec variable", "groups[0].backends[0].host", func(c *Config) { c.Groups[0].Backends[0].Host = "$host" }},
		{"hôte avec espace", "groups[0].backends[0].host", func(c *Config) { c.Groups[0].Backends[0].Host = "a b" }},
		{"hôte avec chemin", "groups[0].backends[0].host", func(c *Config) { c.Groups[0].Backends[0].Host = "example.com/x" }},
		{"hôte en majuscules", "groups[0].backends[0].host", func(c *Config) { c.Groups[0].Backends[0].Host = "Example.com" }},
		{"adresse avec zone", "groups[0].backends[0].host", func(c *Config) { c.Groups[0].Backends[0].Host = "fe80::1%eth0" }},
		{"adresse non canonique", "groups[0].backends[0].host", func(c *Config) { c.Groups[0].Backends[0].Host = "2001:DB8::1" }},
		{"port nul", "groups[0].backends[0].port", func(c *Config) { c.Groups[0].Backends[0].Port = 0 }},
		{"port trop grand", "groups[0].backends[0].port", func(c *Config) { c.Groups[0].Backends[0].Port = 65536 }},
		{"poids", "groups[0].backends[0].weight", func(c *Config) { c.Groups[0].Backends[0].Weight = 2 }},
		{"rôle", "groups[0].backends[0].role", func(c *Config) { c.Groups[0].Backends[0].Role = "backup" }},
		{"aucune règle", "rules", func(c *Config) { c.Rules = nil }},
		{"règle d'un domaine", "rules[0].domain", func(c *Config) { c.Rules[0].Domain = "api.example.com" }},
		{"chemin avec accolade", "rules[0].path", func(c *Config) { c.Rules[0].Path = "/a{" }},
		{"chemin avec espace", "rules[0].path", func(c *Config) { c.Rules[0].Path = "/a b" }},
		{"chemin sans barre", "rules[0].path", func(c *Config) { c.Rules[0].Path = "api" }},
		{"autre chemin", "rules[0].path", func(c *Config) { c.Rules[0].Path = "/api" }},
		{"règle en double", "rules[1].path", func(c *Config) { c.Rules = append(c.Rules, c.Rules[0]) }},
		{"groupe inconnu", "rules[0].group", func(c *Config) { c.Rules[0].Group = "g9" }},
		{"préréglage", "rules[0].preset", func(c *Config) { c.Rules[0].Preset = "grpc" }},
		{"réécriture inconnue", "rules[0].rewrite.mode", func(c *Config) { c.Rules[0].Rewrite.Mode = "strip" }},
		{"remplacement sans chemin", "rules[0].rewrite.to", func(c *Config) { c.Rules[0].Rewrite = Rewrite{Mode: RewriteReplace} }},
		{"remplacement avec variable", "rules[0].rewrite.to", func(c *Config) { c.Rules[0].Rewrite = Rewrite{Mode: RewriteReplace, To: "/$1"} }},
		{"remplacement avec point-virgule", "rules[0].rewrite.to", func(c *Config) { c.Rules[0].Rewrite = Rewrite{Mode: RewriteReplace, To: "/a;b"} }},
		{"remplacement qui remonte", "rules[0].rewrite.to", func(c *Config) { c.Rules[0].Rewrite = Rewrite{Mode: RewriteReplace, To: "/a/../b"} }},
		{"chemin gardé avec remplacement", "rules[0].rewrite.to", func(c *Config) { c.Rules[0].Rewrite = Rewrite{Mode: RewriteKeep, To: "/a"} }},
	} {
		c := valid(t)
		tc.change(c)
		var inv *Invalid
		if err := c.Validate(nil); !errors.As(err, &inv) {
			t.Errorf("%s : accepté (%v)", tc.name, err)
		} else if inv.Field != tc.field {
			t.Errorf("%s : champ %q, attendu %q", tc.name, inv.Field, tc.field)
		}
		if out, err := Render(c); err == nil {
			t.Errorf("%s : rendu malgré le refus : %q", tc.name, out)
		}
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
