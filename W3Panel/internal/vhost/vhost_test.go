package vhost

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"w3panel/internal/phpfpm"
)

// 420 rendus de référence figés :
// 5 types × 3 formes de domaine × 7 variantes × 2 modèles × rendu complet ou partiel.
//
//go:embed testdata/vectors.json
var vectorsJSON []byte

type vectorInput struct {
	Type, DomainName, RegistrableDomain, User, RootDirectory string
	Subdomain                                                *string
	CloudflareOnly                                           bool
	BlockedIps, BlockedBots                                  []string
	PageSpeedEnabled                                         bool
	PageSpeedSettings                                        string
	VarnishCache                                             bool
	VarnishSettings                                          map[string]any
	AdditionalConfiguration                                  string
	BasicAuth                                                *struct {
		Active         bool   `json:"active"`
		WhitelistedIps string `json:"whitelistedIps"`
	}
	PoolPort, AppPort int
	ReverseProxyURL   string `json:"reverseProxyUrl"`
	Template          string
	Partial           bool
}

func (in vectorInput) site() *Site {
	s := &Site{Type: in.Type, DomainName: in.DomainName, RegistrableDomain: in.RegistrableDomain, User: in.User,
		RootDirectory: in.RootDirectory, CloudflareOnly: in.CloudflareOnly, BlockedIPs: in.BlockedIps, BlockedBots: in.BlockedBots,
		AppPort: in.AppPort, ReverseProxyURL: in.ReverseProxyURL}
	if in.Subdomain != nil {
		s.Subdomain = *in.Subdomain
	}
	if in.BasicAuth != nil {
		s.BasicAuth = &BasicAuth{Active: in.BasicAuth.Active, WhitelistedIPs: in.BasicAuth.WhitelistedIps}
	}
	if in.Type == TypePHP {
		// Valeurs par défaut de l'entité PhpSettings (les vecteurs ne les modifient pas).
		s.PHP = &PHPSettings{PoolPort: in.PoolPort, PoolSocket: phpfpm.SocketPath(in.User, "8.3"), MemoryLimit: "512M", MaxExecutionTime: "60", MaxInputTime: "60", MaxInputVars: "10000",
			PostMaxSize: "64M", UploadMaxFileSize: "64M", AdditionalConfiguration: in.AdditionalConfiguration}
		s.VarnishCache = in.VarnishCache
		if in.VarnishSettings != nil {
			v := &VarnishSettings{}
			v.Enabled, _ = in.VarnishSettings["enabled"].(bool)
			if srv, ok := in.VarnishSettings["server"].(string); ok {
				v.Server, v.HasServer = srv, true
			}
			s.Varnish = v
		}
	}
	return s
}

// pageSpeedBlockRe : bloc « pagespeed » que le PHP insérait dans les réglages du vhost.
var pageSpeedBlockRe = regexp.MustCompile(`(?m)^  pagespeed on;\n(?:  pagespeed [^\n]*\n)*`)

// nginxLogPathRe : journaux nginx du rendu PHP, dans le dossier personnel du site.
var nginxLogPathRe = regexp.MustCompile(`/home/([a-z0-9_-]+)/logs/nginx/`)

// withW3PanelPaths adapte le rendu PHP aux chemins de W3Panel : journaux nginx hors du
// dossier personnel (audit AC-1), le reste du vhost doit rester identique au PHP.
func withW3PanelPaths(out string, in vectorInput) string {
	out = nginxLogPathRe.ReplaceAllString(out, "/var/log/w3panel/nginx/$1/")
	// Pools PHP-FPM sur socket Unix (audit AC-3) au lieu de 127.0.0.1:<port>.
	return strings.ReplaceAll(out, fmt.Sprintf("fastcgi_pass 127.0.0.1:%d;", in.PoolPort), "fastcgi_pass unix:"+phpfpm.SocketPath(in.User, "8.3")+";")
}

// withRealIP : écarts voulus de G-107 (adresse du visiteur derrière Cloudflare par real_ip) :
// format de journal « w3panel » pour tous les sites, filtre « Cloudflare seulement » sur
// l'adresse de connexion, adresses bloquées comparées à $remote_addr.
func withRealIP(out string) string {
	return strings.NewReplacer(
		"/access.log main;", "/access.log w3panel;",
		"/access.log cloudflare;", "/access.log w3panel;",
		"  include /etc/nginx/cloudflare/ips;", CloudflareOnlyRule,
		"if ($http_cf_connecting_ip ~", "if ($remote_addr ~",
	).Replace(out)
}

// withoutPageSpeed retire du rendu PHP le bloc PageSpeed et son séparateur (« \n\n » entre
// éléments des réglages) : W3Panel ne produit plus ce bloc (G-039), le reste du vhost doit
// rester identique au PHP.
func withoutPageSpeed(out string) string {
	loc := pageSpeedBlockRe.FindStringIndex(out)
	if loc == nil {
		return out
	}
	start, end := loc[0], loc[1]
	switch {
	case strings.HasPrefix(out[end:], "\n\n"):
		end += 2
	case strings.HasSuffix(out[:start], "\n\n"):
		start -= 2
	}
	return out[:start] + out[end:]
}

// TestMatchesPHPVectors : rendus identiques aux vecteurs du PHP (bloc PageSpeed retiré).
func TestMatchesPHPVectors(t *testing.T) {
	var v struct {
		Templates map[string]string `json:"templates"`
		Cases     []struct {
			Input  vectorInput `json:"input"`
			Output string      `json:"output"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(vectorsJSON, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Cases) != 420 {
		t.Fatalf("%d vecteurs", len(v.Cases))
	}
	failures, withBlocks, unsafeLines := 0, 0, 0
	got0 := func(tpl string, s *Site, partial bool) string {
		if partial {
			return RenderNames(tpl, s)
		}
		return Render(tpl, s)
	}
	for i, c := range v.Cases {
		tpl := v.Templates[c.Input.Template]
		s := c.Input.site()
		// G-109 : robots et IP bloqués écrits même avec la basic auth active (le PHP les
		// omettait) ; le reste du rendu doit rester celui du PHP : comparé sans les listes, et
		// les blocs contrôlés à part sur le rendu complet.
		if !c.Input.Partial && s.BasicAuth != nil && s.BasicAuth.Active && (len(s.BlockedIPs) > 0 || len(s.BlockedBots) > 0) && strings.Contains(tpl, "{{settings}}") {
			withBlocks++
			full := Render(tpl, s)
			if (len(s.BlockedIPs) > 0 && !strings.Contains(full, "if ($remote_addr ~")) || (len(s.BlockedBots) > 0 && !strings.Contains(full, "return 444;")) {
				t.Errorf("cas %d : blocages absents avec la basic auth active (G-109)", i)
			}
			s.BlockedIPs, s.BlockedBots = nil, nil
		}
		var got string
		if c.Input.Partial {
			got = RenderNames(tpl, s)
		} else {
			got = Render(tpl, s)
		}
		want := withRealIP(withW3PanelPaths(withoutPageSpeed(c.Output), c.Input))
		// AE-8 : une ligne de la configuration PHP additionnelle qui n'est pas « clé=valeur; »
		// n'est plus écrite (le PHP l'écrivait telle quelle) ; le reste du rendu est celui du PHP.
		if s.PHP != nil {
			for _, line := range strings.Split(s.PHP.AdditionalConfiguration, "\n") {
				if line = strings.TrimSpace(line); line != "" && !ValidPHPDirective(line, false) {
					// Le PHP développait aussi les variables placées dans la ligne : elle est
					// reconnue par son début, jusqu'à la fin de la ligne ou de la chaîne.
					prefix := line
					if k := strings.Index(line, "{{"); k >= 0 {
						prefix = line[:k]
					}
					re := regexp.MustCompile(`\n` + regexp.QuoteMeta(prefix) + `[^\n"]*`)
					if !re.MatchString(want) {
						continue // modèle sans {{php_settings}}
					}
					unsafeLines++
					want = re.ReplaceAllString(want, "")
					line = prefix
					if strings.Contains(got0(tpl, s, c.Input.Partial), line) {
						t.Errorf("cas %d : ligne non sûre %q écrite dans le vhost (AE-8)", i, line)
					}
				}
			}
		}
		if !c.Input.Partial && c.Input.Type == TypePHP && strings.Contains(got, "fastcgi_pass 127.0.0.1") {
			t.Fatalf("cas %d : pool PHP-FPM joint en TCP (AC-3)", i)
		}
		if strings.Contains(got, "/logs/nginx/") {
			t.Fatalf("cas %d : journal nginx dans le dossier personnel (AC-1)", i)
		}
		if strings.Contains(got, "pagespeed") {
			t.Fatalf("cas %d : directive pagespeed produite malgré le retrait (G-039)", i)
		}
		if got != want {
			failures++
			if failures <= 3 {
				in, _ := json.Marshal(c.Input)
				k := 0
				for k < len(got) && k < len(want) && got[k] == want[k] {
					k++
				}
				lo := max(0, k-60)
				t.Errorf("cas %d %s\nécart à l'octet %d\n Go : %q\n PHP: %q", i, in, k, got[lo:min(len(got), k+60)], want[lo:min(len(want), k+60)])
			}
		}
	}
	if failures > 0 {
		t.Fatalf("%d rendus différents du PHP sur %d", failures, len(v.Cases))
	}
	if unsafeLines == 0 {
		t.Fatal("aucun vecteur avec une ligne PHP non sûre : écart d'AE-8 non contrôlé")
	}
	if withBlocks == 0 {
		t.Fatal("aucun vecteur avec basic auth active et blocages : écart de G-109 non contrôlé")
	}
}

// TestLegacyFastCGIPassRewritten : un modèle personnalisé (ou un vhost modifié à la main) qui
// vise encore le pool en TCP est rendu vers son socket Unix : les pools n'écoutent plus en
// TCP (audit AC-3).
func TestLegacyFastCGIPassRewritten(t *testing.T) {
	s := &Site{Type: TypePHP, DomainName: "example.com", RegistrableDomain: "example.com", User: "example",
		PHP: &PHPSettings{PoolPort: 17005, PoolSocket: phpfpm.SocketPath("example", "8.3")}}
	for _, tpl := range []string{"fastcgi_pass 127.0.0.1:{{php_fpm_port}};", "fastcgi_pass unix:{{php_fpm_socket}};"} {
		if got := Render(tpl, s); got != "fastcgi_pass unix:/run/php/w3panel-example-8.3.sock;" {
			t.Errorf("%q → %q", tpl, got)
		}
	}
}

// G-076 : server_name ne contient plus « www1.<domaine> » (vhosts écrits par les versions
// précédentes : plus de liste blanche du gestionnaire à satisfaire depuis G-215).
func TestServerNamesWithoutWww1(t *testing.T) {
	for _, tc := range []struct{ sub, names string }{
		{"", "server_name example.com; server_name www.example.com;"},
		{"www", "server_name www.example.com; server_name example.com;"},
		{"blog", "server_name blog.example.com; "},
	} {
		s := &Site{Type: TypeStatic, RegistrableDomain: "example.com", Subdomain: tc.sub}
		got := Render("{{server_name}} {{redirect_server_name}}", s)
		if strings.Contains(got, "www1.") || !strings.HasPrefix(got, strings.Fields(tc.names)[0]+" "+strings.Fields(tc.names)[1]) {
			t.Errorf("sous-domaine %q : %q, attendu %q", tc.sub, got, tc.names)
		}
	}
}

// Pare-feu applicatif (G-101) : pour chaque modèle livré, {{settings}} inclut la configuration
// du site une seule fois, dans le bloc 443 seulement (ni la redirection du port 80 ni le bloc
// interne 127.0.0.1:8080, derrière Varnish) ; sans pare-feu, rendu inchangé.
func TestWAFIncludeIn443BlockOnly(t *testing.T) {
	templates, err := filepath.Glob("../../resources/vhost-templates/*/*")
	if err != nil || len(templates) < 10 {
		t.Fatalf("modèles : %v %v", templates, err)
	}
	include := "  include /etc/nginx/modsecurity/active/www.example.com.conf;"
	for _, path := range templates {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, typ := range []string{TypePHP, TypeStatic, TypeNodejs, TypePython, TypeReverseProxy} {
			for _, basic := range []bool{false, true} {
				site := func(waf bool) *Site {
					return &Site{Type: typ, DomainName: "www.example.com", RegistrableDomain: "example.com", Subdomain: "www", User: "example",
						RootDirectory: "public", BlockedIPs: []string{"192.0.2.1"}, BasicAuth: &BasicAuth{Active: basic}, AppPort: 3000,
						ReverseProxyURL: "http://127.0.0.1:9000", WAF: waf,
						PHP: &PHPSettings{PoolSocket: phpfpm.SocketPath("example", "8.3")}}
				}
				with, without := Render(string(b), site(true)), Render(string(b), site(false))
				if strings.Count(with, include) != 1 {
					t.Errorf("%s (%s) : %d inclusion(s)", path, typ, strings.Count(with, include))
					continue
				}
				if strings.Replace(with, "\n\n"+include, "", 1) != without && strings.Replace(with, include, "", 1) != without {
					t.Errorf("%s (%s) : rendu changé au-delà de l'inclusion", path, typ)
				}
				for _, block := range strings.Split(with, "server {")[1:] {
					if strings.Contains(block, include) && !strings.Contains(block, "listen 443") {
						t.Errorf("%s (%s) : inclusion hors du bloc 443", path, typ)
					}
				}
			}
		}
	}
}

// AE-8 : la configuration PHP additionnelle ne peut pas sortir de la chaîne nginx où elle est
// écrite. Forme des modèles (guillemets doubles) : apostrophes gardées, tout ce qui fermerait
// la chaîne ou ouvrirait une directive écarté ; toute autre place de {{php_settings}} (entre
// apostrophes, nu) : apostrophes écartées aussi.
func TestPHPSettingsCannotEscape(t *testing.T) {
	for line, want := range map[string][2]bool{ // {forme des modèles, ailleurs}
		"date.timezone=UTC;":                            {true, true},
		"date.timezone='Europe/Paris';":                 {true, false},
		"error_reporting = E_ALL & ~E_NOTICE;":          {true, true},
		"session.save_path=/home/x/tmp;":                {true, true},
		"a=b'; alias /home/victime/htdocs/; set $q 'c;": {false, false},
		`a=b"; alias /etc/;`:                            {false, false},
		`a=b\;`:                                         {false, false},
		"a=b; c=d;":                                     {false, false},
		"a=${document_root};":                           {false, false},
		"a=b } server { listen 81;":                     {false, false},
		"alias /etc/;":                                  {false, false},
		"a=b":                                           {false, false},
		"a=b\tc;":                                       {false, false},
		"1a=b;":                                         {false, false},
		"a=" + strings.Repeat("x", 1100) + ";":          {false, false},
	} {
		if got := [2]bool{ValidPHPDirective(line, false), ValidPHPDirective(line, true)}; got != want {
			t.Errorf("%q : %v, attendu %v", line, got, want)
		}
	}
	site := func(conf string) *Site {
		return &Site{Type: TypePHP, DomainName: "www.example.test", User: "example", RootDirectory: "www.example.test",
			PHP: &PHPSettings{PoolPort: 17001, MemoryLimit: "512M", MaxExecutionTime: "60", MaxInputTime: "60", MaxInputVars: "10000",
				PostMaxSize: "64M", UploadMaxFileSize: "64M", AdditionalConfiguration: conf}}
	}
	payload := "date.timezone='UTC';\na=b'; alias /home/victime/htdocs/; set $q 'c;\ndisplay_errors=off;"
	std := Render(`fastcgi_param PHP_VALUE "{{php_settings}}";`, site(payload))
	if strings.Contains(std, "alias") || !strings.Contains(std, "date.timezone='UTC';") || !strings.Contains(std, "display_errors=off;") || strings.Count(std, `"`) != 2 {
		t.Errorf("forme des modèles : %q", std)
	}
	for _, tpl := range []string{"add_header X '{{php_settings}}';", "add_header X {{php_settings}};", `add_header X 'a{{php_settings}}';`} {
		got := Render(tpl, site(payload))
		if strings.Contains(got, "alias") || strings.Contains(got, "date.timezone") || !strings.Contains(got, "display_errors=off;") {
			t.Errorf("%s : %q", tpl, got)
		}
		if n := strings.Count(got, "'"); n != strings.Count(tpl, "'") {
			t.Errorf("%s : %d apostrophe(s) dans le rendu", tpl, n)
		}
	}
}

// G-142 : limite des tentatives de connexion. Déclarations (map, limit_req_zone) au niveau du
// fichier, avant les blocs server ; directive limit_req dans {{settings}}. La clé n'est remplie
// que pour un envoi (POST) à l'adresse exacte, « / » final toléré ; N tentatives par minute :
// rate=Nr/m et burst=N-1 nodelay. Sans limite, ou valeurs hors bornes : vhost inchangé.
//
// G-481 : la clé est lue par « set » au niveau du bloc server, juste avant limit_req, donc avant
// le choix de la location et ses réécritures : la limite juge l'adresse demandée par le visiteur,
// même quand une location la réécrit ensuite.
func TestLoginLimitRendering(t *testing.T) {
	const tpl = "server {\n  listen 443;\n{{settings}}\n}\n"
	plain := Render(tpl, &Site{Type: TypeStatic, DomainName: "www.example.com"})
	s := &Site{Type: TypeStatic, DomainName: "www.example.com", LoginLimit: &LoginLimit{Path: "/wp-login.php", Attempts: 5}}
	zone := LoginLimitZone("www.example.com")
	if !regexp.MustCompile(`^wpanel_login_[0-9a-f]{16}$`).MatchString(zone) || zone == LoginLimitZone("www.example.org") {
		t.Fatalf("zone : %q", zone)
	}
	want := "# Limite des tentatives de connexion (W3Panel, G-142) : lignes générées.\n" +
		"map \"$request_method $uri\" $" + zone + " {\n  default \"\";\n  \"~^POST /wp-login\\.php/?$\" $binary_remote_addr;\n}\n" +
		"limit_req_zone $" + zone + " zone=" + zone + ":1m rate=5r/m;\n\n" +
		"server {\n  listen 443;\n  set $wpanel_login_key $" + zone + ";\n  limit_req zone=" + zone + " burst=4 nodelay;\n  limit_req_status 429;\n}\n"
	if got := Render(tpl, s); got != want {
		t.Fatalf("rendu :\n%s\nattendu :\n%s", got, want)
	}
	// Une tentative : pas de « burst ». Adresse « / » : la page d'accueil seule.
	s.LoginLimit = &LoginLimit{Path: "/", Attempts: 1}
	if got := Render(tpl, s); !strings.Contains(got, "  limit_req zone="+zone+";\n") || !strings.Contains(got, `"~^POST /?$" $binary_remote_addr;`) || !strings.Contains(got, "rate=1r/m;") {
		t.Fatalf("une tentative sur « / » :\n%s", got)
	}
	// Avant le pare-feu applicatif, après les blocages.
	s.LoginLimit, s.WAF, s.BlockedIPs = &LoginLimit{Path: "/admin/login", Attempts: 60}, true, []string{"192.0.2.1"}
	got := Render(tpl, s)
	if i, j, k := strings.Index(got, "return 403"), strings.Index(got, "burst=59 nodelay"), strings.Index(got, WAFInclude("www.example.com")); i < 0 || j < i || k < j {
		t.Fatalf("ordre dans {{settings}} :\n%s", got)
	}
	// Valeurs hors bornes ou adresse invalide : aucune ligne, jamais une directive invalide.
	for _, l := range []*LoginLimit{nil, {Path: "/x", Attempts: 0}, {Path: "/x", Attempts: 61}, {Path: "", Attempts: 5}, {Path: `/x" $y;`, Attempts: 5}} {
		if got := Render(tpl, &Site{Type: TypeStatic, DomainName: "www.example.com", LoginLimit: l}); got != plain {
			t.Errorf("%+v : vhost modifié :\n%s", l, got)
		}
	}
}

// G-142 : forme des adresses acceptées. Rien qui ferme la chaîne ou l'expression régulière du
// vhost ; forme normalisée de $uri (sans « // », « . », « .. », ni « / » final).
func TestValidLoginPath(t *testing.T) {
	for _, p := range []string{"/", "/wp-login.php", "/admin", "/admin/login", "/user/login", "/a_b/c~d/e-f.g", "/" + strings.Repeat("a", 254)} {
		if !ValidLoginPath(p) {
			t.Errorf("%q refusée", p)
		}
	}
	for _, p := range []string{"", "admin", "/admin/", "//admin", "/a//b", "/a/../b", "/a/./b", "/..", "/a b", "/a\"b", "/a$b", "/a;b", "/a{b}", "/a\\b", "/a\nb", "/a?b=c", "/a#b",
		"/é", "/a%2fb", "/a|b", "/a(b)", "/a*", "/a+b", "/a^b", "/a[b]", "/" + strings.Repeat("a", 255), "https://exemple.test/admin"} {
		if ValidLoginPath(p) {
			t.Errorf("%q acceptée", p)
		}
	}
}

// Proxy inverse vers un nom d'hôte (G-218, LP-AUDIT-006) : la directive des modèles devient
// « resolver … ; proxy_pass <cible>$request_uri; », le nom étant alors résolu à chaque requête
// et non au chargement de nginx (un nom introuvable faisait échouer « nginx -t » pour tout le
// serveur). Chemin de l'adresse gardé. Forme statique gardée pour une adresse IP, localhost,
// une adresse avec arguments, sans serveur DNS connu, ou hors de la directive des modèles.
func TestReverseProxyHostnameResolvedAtRequestTime(t *testing.T) {
	const tpl = "location / {\n    proxy_pass {{reverse_proxy_url}};\n}"
	dns := []string{"127.0.0.53", "[2001:db8::53]"}
	for _, c := range []struct {
		url  string
		dns  []string
		want string
	}{
		{"https://app.example.org", dns, "resolver 127.0.0.53 [2001:db8::53] valid=30s;\n    proxy_pass https://app.example.org$request_uri;"},
		{"http://app.example.org:8080/", dns, "resolver 127.0.0.53 [2001:db8::53] valid=30s;\n    proxy_pass http://app.example.org:8080$request_uri;"},
		{"https://app.example.org/base/v1/", dns, "proxy_pass https://app.example.org/base/v1$request_uri;"},
		{"http://127.0.0.1:8000", dns, "proxy_pass http://127.0.0.1:8000;"},
		{"http://[::1]:8000/x", dns, "proxy_pass http://[::1]:8000/x;"},
		{"http://localhost:3000", dns, "proxy_pass http://localhost:3000;"},
		{"https://app.example.org/x?y=1", dns, "proxy_pass https://app.example.org/x?y=1;"},
		{"https://app.example.org", nil, "proxy_pass https://app.example.org;"},
	} {
		got := Render(tpl, &Site{Type: TypeReverseProxy, RegistrableDomain: "example.com", ReverseProxyURL: c.url, Resolvers: c.dns})
		if !strings.Contains(got, c.want) || strings.Contains(got, "{{") {
			t.Errorf("%s : %q, attendu %q", c.url, got, c.want)
		}
		static := strings.Contains(c.want, "proxy_pass "+c.url+";")
		if static == strings.Contains(got, "resolver ") {
			t.Errorf("%s : forme statique attendue %v :\n%s", c.url, static, got)
		}
	}
	// Vhost écrit à la main, hors de la directive des modèles : adresse posée telle quelle.
	got := Render("proxy_pass {{reverse_proxy_url}}/sub;", &Site{Type: TypeReverseProxy, RegistrableDomain: "example.com", ReverseProxyURL: "https://app.example.org", Resolvers: dns})
	if got != "proxy_pass https://app.example.org/sub;" {
		t.Errorf("hors modèle : %q", got)
	}
}

// G-344 : les domaines associés servis directement suivent le domaine principal dans
// {{server_name}} ; le principal reste le premier nom ($server_name de nginx).
func TestServerNameWithAliases(t *testing.T) {
	s := &Site{Type: TypeStatic, DomainName: "example.com", RegistrableDomain: "example.com", Aliases: []string{"example.net", "*.example.org"}}
	if got := Render("{{server_name}}", s); got != "server_name example.com example.net *.example.org;" {
		t.Errorf("rendu %q", got)
	}
}

// G-344 : vhost enregistré à la création (RenderNames : nom écrit en toutes lettres, bloc de
// redirection en tête). Avec des domaines associés, les lignes « server_name <domaine>; »
// reçoivent les alias, la ligne de la redirection (www.<domaine>) n'est pas touchée ; sans
// domaine associé, rendu identique au caractère près ; une ligne modifiée à la main n'est
// pas touchée et HasServerName le signale.
func TestStoredServerNameLineGetsAliases(t *testing.T) {
	redirect, err := os.ReadFile("../../resources/nginx/vhost_template/redirect")
	if err != nil {
		t.Fatal(err)
	}
	static, err := os.ReadFile("../../resources/vhost-templates/static/Static")
	if err != nil {
		t.Fatal(err)
	}
	base := Site{Type: TypeStatic, DomainName: "example.com", RegistrableDomain: "example.com", User: "example", RootDirectory: "example.com"}
	stored := RenderNames(string(redirect)+string(static), &base)
	if strings.Contains(stored, "{{server_name}}") || !HasServerName(stored, "example.com") {
		t.Fatal("vhost enregistré : nom attendu en toutes lettres et reconnu")
	}
	plain := Render(stored, &base)
	withAliases := base
	withAliases.Aliases = []string{"example.net"}
	got := Render(stored, &withAliases)
	if n := strings.Count(got, "server_name example.com example.net;"); n != 2 || strings.Count(plain, "server_name example.com;") != 2 {
		t.Errorf("lignes du site avec alias : %d, 2 attendues", n)
	}
	if !strings.Contains(got, "server_name www.example.com;") || strings.Count(got, "example.net") != 2 {
		t.Error("ligne de la redirection modifiée, ou alias ailleurs")
	}
	if strings.ReplaceAll(got, " example.net;", ";") != plain {
		t.Error("le rendu avec alias diffère au-delà des lignes server_name")
	}
	if Render(stored, &base) != buildVhost(stored, &base, processorsFor(TypeStatic), true) {
		t.Error("sans domaine associé, le rendu doit être celui d'avant (aucune réécriture)")
	}
	edited := strings.ReplaceAll(stored, "server_name example.com;", "server_name example.com shop.example.com;")
	if HasServerName(edited, "example.com") || strings.Contains(Render(edited, &withAliases), "example.net") {
		t.Error("ligne modifiée à la main : ni reconnue ni réécrite")
	}
	if !HasServerName("  {{server_name}}\n", "example.com") {
		t.Error("jeton {{server_name}} non reconnu")
	}
}

// serverBlockRe : ouverture d'un bloc server, comptée par un autre motif que celui de Suspend.
var serverBlockRe = regexp.MustCompile(`(?m)^\s*server\s*\{`)

// G-412 : site suspendu. Chaque bloc server de chaque modèle livré (ports 80 et 443, domaines
// associés redirigés) reçoit le bloc 503 une fois, au début ; retirer le bloc redonne le rendu
// du site actif au caractère près ; le modèle n'est pas modifié ; les « server adresse; » d'un
// upstream ne sont pas touchés ; un modèle écrit à la main (accolade à la ligne, bloc sur une
// ligne) est suspendu aussi.
func TestSuspendedRendering(t *testing.T) {
	templates, err := filepath.Glob("../../resources/vhost-templates/*/*")
	if err != nil || len(templates) < 10 {
		t.Fatalf("modèles : %v %v", templates, err)
	}
	redirect, err := os.ReadFile("../../resources/nginx/vhost_template/redirect")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range templates {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		tpl := string(b)
		for _, typ := range []string{TypePHP, TypeStatic, TypeNodejs, TypePython, TypeReverseProxy} {
			site := func(suspended bool) *Site {
				return &Site{Type: typ, DomainName: "www.example.com", RegistrableDomain: "example.com", Subdomain: "www", User: "example",
					RootDirectory: "public", AppPort: 3000, ReverseProxyURL: "http://127.0.0.1:9000", WAF: true,
					LoginLimit:      &LoginLimit{Path: "/wp-login.php", Attempts: 5},
					RedirectAliases: []string{"example.net"}, RedirectTemplate: string(redirect), Suspended: suspended,
					PHP: &PHPSettings{PoolSocket: phpfpm.SocketPath("example", "8.3")}}
			}
			active, suspended := Render(tpl, site(false)), Render(tpl, site(true))
			blocks := len(serverBlockRe.FindAllString(active, -1))
			if blocks < 2 {
				t.Fatalf("%s (%s) : %d bloc(s) server", path, typ, blocks)
			}
			if n := strings.Count(suspended, SuspendedBlock); n != blocks {
				t.Errorf("%s (%s) : %d bloc(s) 503 pour %d bloc(s) server", path, typ, n, blocks)
			}
			for _, part := range serverBlockRe.Split(suspended, -1)[1:] {
				if !strings.HasPrefix(strings.TrimLeft(part, " \t\r\n"), strings.TrimLeft(SuspendedBlock, " ")) {
					t.Errorf("%s (%s) : bloc 503 absent du début d'un bloc server", path, typ)
				}
			}
			if strings.ReplaceAll(suspended, SuspendedBlock, "") != active {
				t.Errorf("%s (%s) : rendu suspendu différent au-delà du bloc 503", path, typ)
			}
		}
		if string(b) != tpl {
			t.Fatal("modèle modifié")
		}
	}
	hand := "upstream app {\n  server 127.0.0.1:3000;\n}\nserver\n{\n  listen 80;\n}\nserver { listen 81; }\n"
	got := Suspend(hand, false)
	if strings.Count(got, SuspendedBlock) != 2 || !strings.Contains(got, "  server 127.0.0.1:3000;\n}") {
		t.Errorf("modèle écrit à la main :\n%s", got)
	}
	if !strings.Contains(SuspendedBlock, "alias "+SuspendedPage+";") || !strings.Contains(SuspendedBlock, "internal;") ||
		!strings.Contains(SuspendedBlock, "return 503;") || !strings.Contains(SuspendedBlock, `\.well-known/acme-challenge/`) ||
		!strings.Contains(SuspendedBlock, "    satisfy all;\n    allow all;\n    auth_basic off;\n") {
		t.Error("bloc 503 incomplet")
	}
}

// G-480 : jetons d'un vhost tenu par un module, sur un reverse proxy seulement. Le journal d'accès
// est celui du site, au format des proxys avancés ; la directive resolver est celle du reverse
// proxy simple (G-218), et rien sans serveur DNS connu.
func TestConfiguredProxyTokens(t *testing.T) {
	const tpl = "server {\n  {{nginx_access_log}}\n  {{proxy_access_log}}\n  location / {\n    {{proxy_resolver}}\n    proxy_pass https://backend.example.com$request_uri;\n  }\n}\n"
	s := &Site{Type: TypeReverseProxy, RegistrableDomain: "example.com", User: "example", Resolvers: []string{"192.0.2.53", "[2001:db8::53]"}}
	got := Render(tpl, s)
	for _, want := range []string{"  access_log /var/log/w3panel/nginx/example/access.log w3panel;\n", "  access_log /var/log/w3panel/nginx/example/access.log " + ProxyLogFormat + ";\n",
		"    resolver 192.0.2.53 [2001:db8::53] valid=30s;\n    proxy_pass https://backend.example.com$request_uri;"} {
		if !strings.Contains(got, want) {
			t.Errorf("absent %q\n%s", want, got)
		}
	}
	if ProxyLogFormat != "w3panel_proxy" || ProxyResolverToken != "{{proxy_resolver}}" {
		t.Error("nom du format de journal ou du jeton changé : conf.d/w3panel.conf et le module en dépendent")
	}
	s.Resolvers = nil
	if got = Render(tpl, s); strings.Contains(got, "resolver") || strings.Contains(got, "{{") {
		t.Errorf("sans serveur DNS :\n%s", got)
	}
	// Autre type de site : jetons inconnus, retirés comme tout jeton inconnu.
	if got = Render(tpl, &Site{Type: TypeStatic, RegistrableDomain: "example.com", User: "example", Resolvers: []string{"192.0.2.53"}}); strings.Contains(got, ProxyLogFormat) || strings.Contains(got, "resolver") || strings.Contains(got, "{{") {
		t.Errorf("site statique :\n%s", got)
	}
}

// G-483 : jeton de la zone de cache d'un reverse proxy tenu par un module. Le nom rendu est celui
// de la zone du site (compte, ou domaine d'un site non migré), le seul que root accepte dans son
// vhost ; le rendu ne l'écrit jamais en toutes lettres.
func TestProxyCacheZoneToken(t *testing.T) {
	if ProxyCacheZoneToken != "{{proxy_cache_zone}}" {
		t.Error("nom du jeton changé : le rendu des reverse proxys (internal/proxyconf) en dépend")
	}
	const tpl = "server {\n  location / {\n    proxy_cache {{proxy_cache_zone}};\n  }\n}\n"
	byAccount := &Site{Type: TypeReverseProxy, RegistrableDomain: "example.com", User: "example", FileKey: "example"}
	if got, want := Render(tpl, byAccount), "    proxy_cache "+CacheZoneName("example")+";\n"; !strings.Contains(got, want) || !strings.Contains(got, "proxy_cache w3site_example;") {
		t.Errorf("site au nom de son compte : %q attendu\n%s", want, got)
	}
	byDomain := &Site{Type: TypeReverseProxy, DomainName: "www.example.com", RegistrableDomain: "example.com", User: "example"}
	if got := Render(tpl, byDomain); !strings.Contains(got, "proxy_cache w3cache_www_example_com;") || strings.Contains(got, "{{") {
		t.Errorf("site non migré :\n%s", got)
	}
	// Autre type de site : jeton inconnu, retiré ; nginx refuserait alors le vhost.
	if got := Render(tpl, &Site{Type: TypeStatic, RegistrableDomain: "example.com", User: "example", FileKey: "example"}); strings.Contains(got, "w3site_") || strings.Contains(got, "{{") {
		t.Errorf("site statique :\n%s", got)
	}
}

// G-504 : accès MCP par le domaine du site. Coupé, aucun modèle livré ne change ; activé, chacun
// reçoit le bloc une fois, dans son bloc 443. L'authentification HTTP n'est levée que si le site en
// a une, le client ne choisit ni son adresse ni le site, et la suspension laisse passer /mcp.
func TestSiteMCPBlock(t *testing.T) {
	templates, err := filepath.Glob("../../resources/vhost-templates/*/*")
	if err != nil || len(templates) < 13 {
		t.Fatalf("modèles : %v %v", templates, err)
	}
	for _, path := range templates {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		site := func(id int64, auth, suspended bool) *Site {
			s := &Site{Type: TypePHP, DomainName: "www.example.com", RegistrableDomain: "example.com", Subdomain: "www", User: "example", RootDirectory: "public",
				AppPort: 3000, ReverseProxyURL: "http://127.0.0.1:9000", MCPSite: id, Suspended: suspended, PHP: &PHPSettings{PoolSocket: phpfpm.SocketPath("example", "8.3")}}
			if auth {
				s.BasicAuth = &BasicAuth{Active: true, WhitelistedIPs: "192.0.2.1"}
			}
			return s
		}
		if got := Render(string(b), site(0, true, true)); strings.Contains(got, "/mcp") || strings.Contains(got, "|mcp$") {
			t.Errorf("%s : accès coupé, /mcp dans le vhost", path)
		}
		for _, auth := range []bool{false, true} {
			got := Render(string(b), site(42, auth, false))
			if strings.Count(got, SiteMCPBlock(42, auth)) != 1 || OwnSiteMCPLocation(got) {
				t.Errorf("%s : bloc absent ou répété", path)
			}
			if at := strings.Index(got, "location = /mcp"); at < strings.Index(got, "listen 443") {
				t.Errorf("%s : bloc hors du bloc 443", path)
			}
		}
		if got := Render(string(b), site(42, false, true)); !strings.Contains(got, `__w3panel_suspended\.html$|mcp$)")`) {
			t.Errorf("%s : suspendu, /mcp coupé", path)
		}
	}
	block := SiteMCPBlock(42, false)
	for _, want := range []string{"  location = /mcp {\n", "proxy_set_header X-Real-IP $remote_addr;", "proxy_set_header X-W3Panel-Site 42;", `proxy_set_header Cookie "";`,
		"client_max_body_size 13m;", "proxy_pass http://unix:/run/w3panel/site-mcp.sock:/mcp;"} {
		if !strings.Contains(block, want) {
			t.Errorf("bloc sans %q :\n%s", want, block)
		}
	}
	if strings.Contains(block, "auth_basic") || !strings.Contains(SiteMCPBlock(42, true), "satisfy all;\n    allow all;\n    auth_basic off;") {
		t.Error("authentification HTTP : levée sans raison, ou pas levée")
	}
	// Règle du site pour la même adresse : reconnue, sauf en commentaire ou pour une autre adresse.
	for own, want := range map[string]bool{"  location = /mcp {\n  }\n": true, "  location =/mcp{ }\n": true, "  # location = /mcp {\n": false, "  location = /mcp/ {\n  }\n": false, "  location /mcp {\n  }\n": false} {
		if got := OwnSiteMCPLocation("server {\n" + block + "\n" + own + "}\n"); got != want {
			t.Errorf("%q : %v, attendu %v", own, got, want)
		}
	}
}
