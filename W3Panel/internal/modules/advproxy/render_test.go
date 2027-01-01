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
		got, err := Render(c)
		if err != nil {
			t.Fatalf("%s : %v", name, err)
		}
		if again, _ := Render(c); again != got {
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
	out, err := Render(valid(t))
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
		tpl, err := Render(c)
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

// Le préréglage HTTP ne change que les délais d'envoi et de réponse (décision D5).
func TestPresetTimeouts(t *testing.T) {
	c := valid(t)
	ws, _ := Render(c)
	c.Rules[0].Preset = PresetHTTP
	plain, err := Render(c)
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
}
