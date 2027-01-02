package panel

import (
	"encoding/xml"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"w3panel/internal/i18n"
	"w3panel/internal/proxyconf"
	"w3panel/internal/siteops"
	"w3panel/internal/siteproxy"
)

// G-485 : tout ce que les onglets d'un reverse proxy montrent est traduit dans chaque langue du
// panneau. La liste n'est pas recopiée ici : elle est tirée des gabarits et du code, si bien qu'un
// libellé ou un message ajouté sans traduction fait échouer l'essai.
//
//   - gabarits des trois onglets : chaque t("…") ;
//   - code : constantes Msg… et msg…, messages de invalid (nombres compris : la clé du catalogue
//     est le texte tel qu'il est montré), de invalidForm, de refusal, d'un Error, valeurs des
//     tables …Labels et …Hints, textes passés à tr, âges ;
//   - onglets Vhost et Paramètres, menu du site : textes propres aux reverse proxys.
func TestReverseProxyLabelsAreTranslated(t *testing.T) {
	labels := map[string]string{}
	add := func(s, from string) {
		if s != "" && labels[s] == "" {
			labels[s] = from
		}
	}
	tpl := templateLabels(t)
	if len(tpl) < 100 {
		t.Fatalf("%d libellés trouvés dans les gabarits", len(tpl))
	}
	for _, s := range tpl {
		add(s, "gabarit")
	}
	goFiles := func(pattern string) []string {
		files, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		return files
	}
	for _, src := range []struct {
		name  string
		files []string
		least int
		ints  map[string]int
	}{
		{"internal/proxyconf", goFiles("../proxyconf/*.go"), 40, map[string]int{"MaxGroups": proxyconf.MaxGroups, "MaxBackends": proxyconf.MaxBackends, "MaxRules": proxyconf.MaxRules, "MaxHeaders": proxyconf.MaxHeaders,
			"MaxHeaderValue": proxyconf.MaxHeaderValue, "MaxWeight": proxyconf.MaxWeight, "MaxConnections": proxyconf.MaxConnections, "MaxCacheRules": proxyconf.MaxCacheRules,
			"MaxCacheExclude": proxyconf.MaxCacheExclude, "MaxCacheCookies": proxyconf.MaxCacheCookies, "MinCacheMiB": proxyconf.MinCacheMiB, "MaxCacheMiB": proxyconf.MaxCacheMiB}},
		{"internal/siteproxy", goFiles("../siteproxy/*.go"), 8, nil},
		{"internal/panel", goFiles("siteproxy*.go"), 50, nil},
	} {
		own := sourceMessages(t, src.files, src.ints)
		if len(own) < src.least {
			t.Fatalf("%d messages trouvés dans %s", len(own), src.name)
		}
		for _, s := range own {
			add(s, src.name)
		}
	}
	for _, d := range []time.Duration{5 * time.Second, 5 * time.Minute, 5 * time.Hour, 5 * 24 * time.Hour} {
		proxyAge(func(s string) string { add(s, "âge"); return s }, d)
	}
	// Textes des reverse proxys dans les autres pages du site. Chacun existe bien dans ses sources :
	// une liste qui vieillit se voit.
	coreSources := readAll(t, "../../web/templates/Layout/site.html.twig", "../../web/templates/Frontend/Site/vhost.html.twig", "../../web/templates/Frontend/Site/settings.html.twig")
	for _, s := range []string{"Routing", "Load Balancing", "Cache", siteops.MsgVhostManaged, siteproxy.MsgSeveral,
		"The simple vhost sends every request to %address% and can be edited by hand.",
		"Go back to the simple vhost? The routing rules, the groups of backends and the cache of this site are erased.",
		"Go back to the simple vhost",
		"The account of this site has no key and no password: nobody connects to it over SSH, SFTP or FTP.",
	} {
		add(s, "pages du site")
		if !strings.Contains(coreSources, `"`+s+`"`) {
			t.Errorf("%q n'est plus dans les pages du site", s)
		}
	}
	// Création et adresse de l'application (G-494), autres adresses et cache (G-495).
	newSources := readAll(t, "../../web/templates/Frontend/Site/New/index.html.twig", "../../web/templates/Frontend/Site/New/reverse-proxy.html.twig", "siteproxynew.go", "../siteops/more.go")
	for _, s := range []string{"Reverse proxy, load balancing, cache", "Application address", siteops.MsgProxyAddressForm,
		"Visitors ask for the domain name, and W3Panel sends their requests to your application. The other addresses and the cache can also be set later, in the tabs of the site.",
		"Other addresses of the application", "Enable the cache", "Path to keep", "Cache duration", "Paths to exclude",
		"Optional, one per line: the same application on other ports or other servers. Requests are shared between all the addresses.",
		"Kept responses are served again without asking the application. A request that carries a session cookie or an Authorization header is never kept.",
		"Address where the application answers, with http:// or https:// and its port. 127.0.0.1 is this server.",
		"Linux account of the site, chosen freely: 6 to 12 characters (lowercase letters, digits, - and _), starting with a letter. The site and its logs belong to it.",
	} {
		add(s, "création d'un reverse proxy")
		if !strings.Contains(newSources, `"`+s+`"`) {
			t.Errorf("%q n'est plus dans la création d'un reverse proxy", s)
		}
	}

	// La page Modules garde deux textes traduits avec ceux des onglets.
	modulesPage := readAll(t, "../../web/templates/Admin/Modules/index.html.twig")

	for _, l := range i18n.Locales {
		if l.Code == "en" {
			continue
		}
		targets := catalog(t, l.Code)
		var missing []string
		for s := range labels {
			if targets[s] == "" {
				missing = append(missing, fmt.Sprintf("%q (%s)", s, labels[s]))
			}
		}
		// G-491 : un texte récrit laisse derrière lui sa traduction, que plus rien ne montre.
		for s := range catalogUnits(t, l.Code, "w3panel-g485-", "w3panel-g491-", "w3panel-g494-", "w3panel-g495-", "w3panel-g498-") {
			if labels[s] == "" && !strings.Contains(modulesPage, `"`+s+`"`) {
				t.Errorf("%s : traduction d'un texte qui n'est plus montré : %q", l.Code, s)
			}
		}
		sort.Strings(missing)
		if len(missing) > 0 {
			t.Errorf("%s : %d textes sans traduction, dont %s", l.Code, len(missing), strings.Join(missing[:min(len(missing), 5)], ", "))
		}
	}
	t.Logf("%d textes dans %d langues", len(labels), len(i18n.Locales)-1)
}

// Les gabarits des onglets ne traduisent que des textes écrits sur place : un t(variable) échapperait
// à l'essai précédent. Les textes venus du code sont traduits par le code (tr).
func TestReverseProxyTemplatesTranslateLiteralsOnly(t *testing.T) {
	call := regexp.MustCompile(`\bt\(\s*[^"\s]`)
	for _, f := range templateFiles(t) {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if m := call.Find(b); m != nil {
			t.Errorf("%s : texte traduit qui n'est pas écrit sur place (%s…)", filepath.Base(f), m)
		}
	}
}

func templateFiles(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("../../web/templates/Frontend/Site/ReverseProxy/*.twig")
	if err != nil || len(files) != 6 {
		t.Fatalf("gabarits des onglets : %v, %v", files, err)
	}
	return files
}

// templateLabels : textes des t("…") des gabarits des onglets.
func templateLabels(t *testing.T) []string {
	t.Helper()
	label := regexp.MustCompile(`\bt\(\s*"((?:[^"\\]|\\.)*)"`)
	var out []string
	for _, f := range templateFiles(t) {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range label.FindAllStringSubmatch(string(b), -1) {
			out = append(out, strings.ReplaceAll(m[1], `\"`, `"`))
		}
	}
	return out
}

func readAll(t *testing.T, paths ...string) string {
	t.Helper()
	var b strings.Builder
	for _, p := range paths {
		c, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(c)
	}
	return b.String()
}

// isMessage : constante de message (Msg… exportée, msg… propre au paquet).
func isMessage(name string) bool {
	return strings.HasPrefix(name, "Msg") || strings.HasPrefix(name, "msg")
}

// sourceMessages : messages traduits à l'exécution, lus dans des fichiers de code (fichiers d'essai
// exclus). ints donne la valeur des constantes passées à invalid : une constante inconnue arrête
// l'essai, pour qu'un nouveau message chiffré ne passe pas sans traduction.
func sourceMessages(t *testing.T, files []string, ints map[string]int) []string {
	t.Helper()
	fset := token.NewFileSet()
	var parsed []*ast.File
	consts := map[string]string{}
	str := func(e ast.Expr) (string, bool) {
		if b, ok := e.(*ast.BasicLit); ok && b.Kind == token.STRING {
			s, err := strconv.Unquote(b.Value)
			return s, err == nil
		}
		return "", false
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		parsed = append(parsed, af)
		for _, d := range af.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, sp := range gd.Specs {
				vs := sp.(*ast.ValueSpec)
				for i, n := range vs.Names {
					if i < len(vs.Values) {
						if s, ok := str(vs.Values[i]); ok {
							consts[n.Name] = s
						} else if isMessage(n.Name) {
							t.Fatalf("%s : la constante %s n'est pas un texte écrit sur place", fset.Position(n.Pos()), n.Name)
						}
					}
				}
			}
		}
	}
	var out []string
	for n, s := range consts {
		if isMessage(n) {
			out = append(out, s)
		}
	}
	for _, af := range parsed {
		ast.Inspect(af, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CallExpr:
				id, ok := x.Fun.(*ast.Ident)
				if !ok {
					return true
				}
				switch {
				case id.Name == "invalid" && len(x.Args) >= 2:
					format, ok := str(x.Args[1])
					if !ok {
						return true // constante Msg…, déjà comptée
					}
					var args []any
					for _, a := range x.Args[2:] {
						name, _ := a.(*ast.Ident)
						v, known := 0, false
						if name != nil {
							v, known = ints[name.Name]
						}
						if !known {
							t.Fatalf("%s : argument de invalid sans valeur connue de l'essai", fset.Position(a.Pos()))
						}
						args = append(args, v)
					}
					out = append(out, fmt.Sprintf(format, args...))
				case (id.Name == "proxyInvalidForm" || id.Name == "tr") && len(x.Args) >= 1:
					if s, ok := str(x.Args[0]); ok {
						out = append(out, s)
					}
				case id.Name == "refusal" && len(x.Args) >= 2:
					if s, ok := str(x.Args[1]); ok {
						out = append(out, s)
					}
				}
			case *ast.CompositeLit:
				for _, el := range x.Elts {
					if kv, ok := el.(*ast.KeyValueExpr); ok {
						if id, ok := kv.Key.(*ast.Ident); ok && id.Name == "Message" {
							if s, ok := str(kv.Value); ok {
								out = append(out, s)
							}
						}
					}
				}
			case *ast.ValueSpec:
				for i, id := range x.Names {
					if !(strings.HasSuffix(id.Name, "Labels") || strings.HasSuffix(id.Name, "Hints")) || i >= len(x.Values) {
						continue
					}
					cl, ok := x.Values[i].(*ast.CompositeLit)
					if !ok {
						continue
					}
					for _, el := range cl.Elts {
						kv, ok := el.(*ast.KeyValueExpr)
						if !ok {
							continue
						}
						if s, ok := str(kv.Value); ok {
							out = append(out, s)
						} else if ref, ok := kv.Value.(*ast.Ident); ok && consts[ref.Name] != "" {
							out = append(out, consts[ref.Name])
						} else {
							t.Fatalf("%s : valeur de %s qui n'est pas un texte", fset.Position(kv.Value.Pos()), id.Name)
						}
					}
				}
			}
			return true
		})
	}
	return out
}

// catalog : traductions d'une langue du panneau (texte anglais → traduction), catalogue de la
// langue seule pour un code régional sans fichier (« fi_fi »).
func catalog(t *testing.T, code string) map[string]string {
	t.Helper()
	return catalogUnits(t, code, "")
}

// catalogUnits : comme catalog, pour les seules unités dont l'identifiant commence par un de ces
// préfixes.
func catalogUnits(t *testing.T, code string, prefixes ...string) map[string]string {
	t.Helper()
	dir := filepath.Join("..", "i18n", "translations")
	b, err := os.ReadFile(filepath.Join(dir, "messages."+code+".xlf"))
	if os.IsNotExist(err) {
		parent, _, _ := strings.Cut(code, "_")
		b, err = os.ReadFile(filepath.Join(dir, "messages."+parent+".xlf"))
	}
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Units []struct {
			ID     string `xml:"id,attr"`
			Source string `xml:"source"`
			Target string `xml:"target"`
		} `xml:"file>body>trans-unit"`
	}
	if err := xml.Unmarshal(b, &doc); err != nil {
		t.Fatalf("%s : %v", code, err)
	}
	out := map[string]string{}
	for _, u := range doc.Units {
		if slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(u.ID, p) }) {
			out[u.Source] = u.Target
		}
	}
	return out
}

// Les messages qui citent une borne citent celle du code.
func TestReverseProxyMessagesNameTheBounds(t *testing.T) {
	for msg, bound := range map[string]int{msgProxyBackendsFull: proxyconf.MaxBackends, msgProxyWeightNotNumber: proxyconf.MaxWeight, msgProxyMaxConnsNotNumber: proxyconf.MaxConnections, msgProxyGroupsFull: proxyconf.MaxGroups} {
		if !strings.Contains(msg, " "+strconv.Itoa(bound)+" ") && !strings.Contains(msg, " "+strconv.Itoa(bound)+".") && !strings.Contains(msg, " "+strconv.Itoa(bound)+",") {
			t.Errorf("%q ne cite pas la borne %d", msg, bound)
		}
	}
	// Même texte que le refus de Config.Validate pour la même valeur.
	c, err := proxyconf.FromSimpleURL("http://192.0.2.10:8080")
	if err != nil {
		t.Fatal(err)
	}
	heavy := c.Clone()
	heavy.Groups[0].Backends[0].Weight = proxyconf.MaxWeight + 1
	if err := heavy.Validate(nil); err == nil || !strings.Contains(err.Error(), msgProxyWeightNotNumber) {
		t.Errorf("poids hors bornes : %v", err)
	}
	c.Groups[0].Backends[0].MaxConns = proxyconf.MaxConnections + 1
	if err := c.Validate(nil); err == nil || !strings.Contains(err.Error(), msgProxyMaxConnsNotNumber) {
		t.Errorf("limite hors bornes : %v", err)
	}
}

// Chaque durée et chaque état du cache que le moteur connaît a son texte dans l'onglet.
func TestCacheLabelsAreComplete(t *testing.T) {
	if len(proxyCacheDurationLabels) != len(proxyconf.CacheDurationOrder) {
		t.Errorf("%d durées, %d textes", len(proxyconf.CacheDurationOrder), len(proxyCacheDurationLabels))
	}
	for _, d := range proxyconf.CacheDurationOrder {
		if proxyCacheDurationLabels[d] == "" {
			t.Errorf("durée %d sans texte", d)
		}
	}
	for _, s := range append(append([]string{}, proxyconf.CacheStates...), "OTHER") {
		if proxyCacheStateBadges[s] == "" || proxyCacheStateHints[s] == "" {
			t.Errorf("état %s sans pastille ou sans explication", s)
		}
	}
}
