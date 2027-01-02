package siteops

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"w3panel/internal/site"
	"w3panel/internal/sitedomain"
	"w3panel/internal/system"
	"w3panel/internal/validate"
	"w3panel/internal/vhost"
)

// aliasNames : alias du site en base, « nom » ou « nom>301 ».
func aliasNames(t *testing.T, f fixture) string {
	t.Helper()
	list, err := f.ops.Aliases(ctx, f.site)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, a := range list {
		if a.Redirect {
			out = append(out, a.Name+">301")
		} else {
			out = append(out, a.Name)
		}
	}
	return strings.Join(out, " ")
}

// aliasMsg : message d'une erreur de saisie (vide si ce n'en est pas une).
func aliasMsg(err error) string {
	var ae *AliasError
	if errors.As(err, &ae) {
		return ae.Msg
	}
	return ""
}

// G-345 : ajout d'un alias servi directement puis d'un alias redirigé : vhost appliqué (écriture,
// nginx -t, rechargement), nom normalisé, alias servi après le domaine principal, bloc de
// redirection 301 vers le principal pour l'alias redirigé ; puis remplacement, changement de la
// seule redirection et suppression.
func TestAliasAddUpdateDelete(t *testing.T) {
	f := setup(t, false)
	name, err := f.ops.AddAlias(ctx, f.site, " Shop.Example.NET. ", false)
	if err != nil || name != "shop.example.net" {
		t.Fatalf("ajout : %q, %v", name, err)
	}
	if got := strings.Join(f.fake.Names(), " | "); got != "écriture de www.example.com.conf | nginx -t | systemctl reload nginx" {
		t.Fatalf("commandes : %s", got)
	}
	if w := string(f.fake.Calls[0].Stdin); !strings.Contains(w, "server_name www.example.com shop.example.net;") {
		t.Errorf("vhost sans l'alias :\n%s", w)
	}
	f.fake.Calls = nil
	if _, err := f.ops.AddAlias(ctx, f.site, "example.org", true); err != nil {
		t.Fatal(err)
	}
	w := string(f.fake.Calls[0].Stdin)
	for _, want := range []string{"server_name www.example.com shop.example.net;", "server_name example.org;", "return 301 https://www.example.com$request_uri;",
		"ssl_certificate /etc/nginx/ssl-certificates/www.example.com.crt;", "root /home/example/htdocs/;"} {
		if !strings.Contains(w, want) {
			t.Errorf("vhost : absent %q\n%s", want, w)
		}
	}
	for _, tok := range []string{"{{redirect_server_name}}", "{{redirect_domain}}", "{{root}}", "{{ssl_certificate}}", "{{ssl_certificate_key}}"} {
		if strings.Contains(w, tok) {
			t.Errorf("jeton %s non rendu :\n%s", tok, w)
		}
	}
	if got := aliasNames(t, f); got != "example.org>301 shop.example.net" {
		t.Fatalf("base : %q", got)
	}
	// Remplacement, puis redirection seule changée (même nom : pas de conflit avec lui-même).
	if _, err := f.ops.UpdateAlias(ctx, f.site, "shop.example.net", "store.example.net", false); err != nil {
		t.Fatal(err)
	}
	if _, err := f.ops.UpdateAlias(ctx, f.site, "example.org", "example.org", false); err != nil {
		t.Fatal(err)
	}
	if got := aliasNames(t, f); got != "example.org store.example.net" {
		t.Fatalf("après modification : %q", got)
	}
	f.fake.Calls = nil
	if err := f.ops.DeleteAlias(ctx, f.site, "example.org"); err != nil {
		t.Fatal(err)
	}
	if w := string(f.fake.Calls[0].Stdin); !strings.Contains(w, "server_name www.example.com store.example.net;") || strings.Contains(w, "example.org") {
		t.Errorf("vhost après suppression :\n%s", w)
	}
	if err := f.ops.DeleteAlias(ctx, f.site, "absent.example.net"); aliasMsg(err) != MsgAliasUnknown {
		t.Errorf("suppression d'un nom absent : %v", err)
	}
	if _, err := f.ops.UpdateAlias(ctx, f.site, "absent.example.net", "x.example.net", false); aliasMsg(err) != MsgAliasUnknown {
		t.Errorf("modification d'un nom absent : %v", err)
	}
}

// G-345 : saisies refusées sans rien appliquer : nom vide ou invalide, nom déjà servi (autre
// site), joker sans ACME-DNS, plafond, vhost sans
// {{server_name}}. Avec ACME-DNS, le joker passe.
func TestAliasRefused(t *testing.T) {
	f := setup(t, false)
	if _, err := f.ops.DB.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'static', 'other.test', '', 'other', 0, '', 0, 0)`); err != nil {
		t.Fatal(err)
	}
	for raw, want := range map[string]string{
		"":               validate.MsgNotBlank,
		"pas un domaine": validate.MsgNotValid,
		"www.other.test": MsgAliasExists,
		"*.example.net":  MsgAliasWildcard,
		"*.co.uk":        validate.MsgNotValid,
	} {
		_, err := f.ops.AddAlias(ctx, f.site, raw, false)
		if aliasMsg(err) != want {
			t.Errorf("%q : %v, %q attendu", raw, err, want)
		}
	}
	_, err := f.ops.AddAlias(ctx, f.site, "www.other.test", false)
	var ae *AliasError
	if !errors.As(err, &ae) || ae.Conflict == nil || ae.Conflict.Site != "other.test" {
		t.Errorf("conflit sans le site en cause : %+v", ae)
	}
	if len(f.fake.Calls) != 0 {
		t.Fatalf("commandes lancées pour une saisie refusée : %v", f.fake.Names())
	}
	if _, err := f.ops.DB.Exec(`INSERT INTO config ("key", value) VALUES ('acmedns_enabled', '1')`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.ops.AddAlias(ctx, f.site, "*.example.net", false); err != nil {
		t.Fatalf("joker avec ACME-DNS : %v", err)
	}
	for i := 1; i < sitedomain.MaxAliases; i++ {
		if _, err := f.ops.AddAlias(ctx, f.site, "a"+string(rune('a'+i))+".example.org", false); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.ops.AddAlias(ctx, f.site, "trop.example.org", false); aliasMsg(err) != MsgAliasLimit {
		t.Errorf("plafond : %v", err)
	}
	// Modèle modifié à la main, en base : l'opération recharge le site sous le verrou (ARC2-042).
	if _, err := f.ops.DB.Exec(`UPDATE site SET vhost_template = ? WHERE id = ?`, "server {\n  server_name www.example.com shop.example.com;\n}\n", f.site.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.ops.DeleteAlias(ctx, f.site, "*.example.net"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.ops.AddAlias(ctx, f.site, "new.example.org", false); aliasMsg(err) != MsgAliasServerName {
		t.Errorf("vhost modifié à la main : %v", err)
	}
}

// G-345 : nginx refuse le vhost : rien n'est enregistré (ApplyVhost a remis l'ancien fichier).
func TestAliasNginxRefused(t *testing.T) {
	f := setup(t, false)
	f.fake.Responses = map[string]system.FakeResponse{"nginx -t": {Err: errors.New("nginx refuse")}}
	if _, err := f.ops.AddAlias(ctx, f.site, "shop.example.net", false); err == nil {
		t.Fatal("erreur de nginx attendue")
	}
	if got := aliasNames(t, f); got != "" {
		t.Errorf("alias enregistré malgré le refus de nginx : %q", got)
	}
}

// G-345 : variante HTTP/3 du bloc de redirection quand le vhost du site écoute en QUIC.
func TestAliasRedirectHTTP3(t *testing.T) {
	if RedirectTemplate("server {\n  listen 443 quic;\n}") == RedirectTemplate("server {\n  listen 443 ssl;\n}") ||
		!strings.Contains(RedirectTemplate("  listen [::]:443 quic reuseport;\n"), "quic") {
		t.Error("variante HTTP/3 non choisie")
	}
}

// G-361 : un domaine associé servi devient le domaine principal : vhost réécrit en une fois
// (nouveau principal en tête de server_name, ancien et sa forme www redirigés en 301 vers lui,
// fichiers inchangés : nommés par le compte), base mise à jour, ligne server_name écrite à la
// création remplacée par son jeton dans le vhost enregistré. Refus : site non migré, alias
// inconnu, redirigé, joker.
func TestMakePrimary(t *testing.T) {
	f := setup(t, false)
	if _, err := f.ops.AddAlias(ctx, f.site, "shop.example.net", false); err != nil {
		t.Fatal(err)
	}
	if _, err := f.ops.AddAlias(ctx, f.site, "old.example.org", true); err != nil {
		t.Fatal(err)
	}
	if _, err := f.ops.MakePrimary(ctx, f.site, "shop.example.net"); aliasMsg(err) != MsgPrimaryNotMigrated {
		t.Fatalf("site non migré : %v", err)
	}
	f.ops.DB.Exec(`UPDATE site SET names_by_account = 1, vhost_template = ?`, strings.Replace(tpl, "{{server_name}}", "server_name www.example.com;", 1))
	f.site = reload(t, f)
	for raw, msg := range map[string]string{"absent.example.net": MsgAliasUnknown, "old.example.org": MsgPrimaryRedirected} {
		if _, err := f.ops.MakePrimary(ctx, f.site, raw); aliasMsg(err) != msg {
			t.Errorf("%s : %v", raw, err)
		}
	}
	f.fake.Calls = nil
	old, err := f.ops.MakePrimary(ctx, f.site, " Shop.Example.NET ")
	if err != nil || old != "www.example.com" || f.site.DomainName != "shop.example.net" {
		t.Fatalf("%q %v %q", old, err, f.site.DomainName)
	}
	// L366 : PHP-FPM au nom du domaine passé au nom du compte avant le vhost (ancien arrêté et
	// retiré d'abord : même socket), puis enregistré.
	const fpm = "systemctl disable --now | rm | unité w3panel-php-fpm@8.3-www.example.com.service | mkdir | écriture de example.conf | " +
		"unité w3panel-php-fpm@8.3-example.service | systemctl enable --now | systemctl reload w3panel-php-fpm@8.3-example.service | " +
		"limites de w3panel-php-fpm@8.3-example.service | "
	if got := strings.Join(f.fake.Names(), " | "); got != fpm+"écriture de example.conf | nginx -t | systemctl reload nginx" {
		t.Fatalf("commandes : %s", got)
	}
	if args := strings.Join(f.fake.Calls[0].Args, " "); !strings.Contains(args, "w3panel-php-fpm@8.3-www.example.com.service") {
		t.Fatalf("ancien service non arrêté : %s", args)
	}
	var byAccount bool
	f.ops.DB.QueryRow(`SELECT fpm_by_account FROM site`).Scan(&byAccount)
	if !byAccount || !f.site.FPMByAccount {
		t.Fatal("fpm_by_account non enregistré")
	}
	w := string(f.fake.Calls[len(f.fake.Calls)-3].Stdin)
	for _, want := range []string{"server_name shop.example.net;", "server_name old.example.org www.example.com example.com;",
		"return 301 https://shop.example.net$request_uri;", "ssl_certificate /etc/nginx/ssl-certificates/example.crt;", "root /home/example/htdocs/;"} {
		if !strings.Contains(w, want) {
			t.Errorf("vhost : absent %q\n%s", want, w)
		}
	}
	if got := aliasNames(t, f); got != "example.com>301 old.example.org>301 www.example.com>301" {
		t.Fatalf("base : %q", got)
	}
	var domain, stored string
	f.ops.DB.QueryRow(`SELECT domain_name, vhost_template FROM site`).Scan(&domain, &stored)
	if domain != "shop.example.net" || !strings.Contains(stored, "  {{server_name}}\n") || strings.Contains(stored, "server_name www.example.com;") {
		t.Fatalf("base : %q\n%s", domain, stored)
	}
	// Retour : l'ancien principal, devenu redirigé, doit d'abord redevenir servi.
	if _, err := f.ops.MakePrimary(ctx, f.site, "www.example.com"); aliasMsg(err) != MsgPrimaryRedirected {
		t.Fatalf("ancien principal redirigé : %v", err)
	}
	if _, err := f.ops.UpdateAlias(ctx, f.site, "www.example.com", "www.example.com", false); err != nil {
		t.Fatal(err)
	}
	if old, err := f.ops.MakePrimary(ctx, f.site, "www.example.com"); err != nil || old != "shop.example.net" {
		t.Fatalf("retour : %q %v", old, err)
	}
	if got := aliasNames(t, f); got != "example.com>301 old.example.org>301 shop.example.net>301" {
		t.Fatalf("base après retour : %q", got)
	}
}

// ARC2-040 : site créé avec le vrai bloc de redirection (noms écrits en toutes lettres), puis
// domaine nu rendu principal : sa forme www reste servie, redirigée, qu'elle ait été associée ou
// non ; elle ne compte pas dans la limite ; retirée, elle peut être remise. Chaque nom n'est
// servi que par un bloc, à l'aller comme au retour.
func TestMakePrimaryOtherForm(t *testing.T) {
	redirect, err := os.ReadFile("../../resources/nginx/vhost_template/redirect")
	if err != nil {
		t.Fatal(err)
	}
	for _, had := range []bool{false, true} {
		f := setup(t, false)
		text := vhost.RenderNames(string(redirect)+tpl, &vhost.Site{DomainName: "www.example.com", Subdomain: "www", RegistrableDomain: "example.com"})
		f.ops.DB.Exec(`UPDATE site SET names_by_account = 1, fpm_by_account = 1, vhost_template = ?`, text)
		f.site = reload(t, f)
		names := func(what string, once ...string) {
			t.Helper()
			var w string
			for _, c := range f.fake.Calls {
				if len(c.Stdin) > 0 && strings.Contains(string(c.Stdin), "server_name") {
					w = string(c.Stdin)
				}
			}
			served := map[string]int{}
			for _, m := range regexp.MustCompile(`(?m)^\s*server_name ([^;]*);`).FindAllStringSubmatch(w, -1) {
				for _, n := range strings.Fields(m[1]) {
					served[n]++
				}
			}
			for _, n := range once {
				if served[n] != 1 {
					t.Errorf("%s (www associé avant : %v) : %s servi %d fois\n%s", what, had, n, served[n], w)
				}
			}
		}
		if got := RedirectedForm(f.site); !slices.Equal(got, []string{"example.com"}) {
			t.Fatalf("forme redirigée à la création : %v", got)
		}
		add := []string{"example.org"}
		for i := range 8 {
			add = append(add, fmt.Sprintf("d%d.example.net", i))
		}
		if had {
			add = append(add, "www.example.org")
		}
		for _, n := range add {
			if _, err := f.ops.AddAlias(ctx, f.site, n, false); err != nil {
				t.Fatal(err)
			}
		}
		f.fake.Calls = nil
		if _, err := f.ops.MakePrimary(ctx, f.site, "example.org"); err != nil {
			t.Fatal(err)
		}
		names("aller", "example.org", "www.example.org", "www.example.com", "example.com", "d0.example.net")
		if got := aliasNames(t, f); !strings.Contains(got, "www.example.org>301") || !strings.Contains(got, "www.example.com>301") || strings.Contains(got, " example.com") {
			t.Fatalf("domaines associés : %q", got)
		}
		if got := RedirectedForm(f.site); got != nil {
			t.Fatalf("forme redirigée, déjà associée : %v", got)
		}
		list, _ := f.ops.Aliases(ctx, f.site)
		if len(list) != 10 || sitedomain.Count("example.org", list) != 9 {
			t.Fatalf("%d domaines associés, %d comptés", len(list), sitedomain.Count("example.org", list))
		}
		if _, err := f.ops.AddAlias(ctx, f.site, "last.example.net", false); err != nil {
			t.Fatalf("dixième : %v", err)
		}
		if _, err := f.ops.AddAlias(ctx, f.site, "over.example.net", false); aliasMsg(err) != MsgAliasLimit {
			t.Fatalf("onzième : %v", err)
		}
		// Retirée, puis remise par l'utilisateur ; le domaine principal lui-même reste refusé.
		if err := f.ops.DeleteAlias(ctx, f.site, "last.example.net"); err != nil {
			t.Fatal(err)
		}
		if err := f.ops.DeleteAlias(ctx, f.site, "www.example.org"); err != nil {
			t.Fatal(err)
		}
		if _, err := f.ops.AddAlias(ctx, f.site, "www.example.org", true); err != nil {
			t.Fatalf("forme www remise : %v", err)
		}
		for _, n := range []string{"example.org", "www.example.org"} {
			if _, err := f.ops.AddAlias(ctx, f.site, n, true); aliasMsg(err) != MsgAliasExists {
				t.Errorf("%s ajouté une seconde fois : %v", n, err)
			}
		}
		// Retour au domaine d'origine : sa forme sans www est dans le vhost, pas dans la liste.
		if _, err := f.ops.UpdateAlias(ctx, f.site, "www.example.com", "www.example.com", false); err != nil {
			t.Fatal(err)
		}
		f.fake.Calls = nil
		if _, err := f.ops.MakePrimary(ctx, f.site, "www.example.com"); err != nil {
			t.Fatal(err)
		}
		names("retour", "example.org", "www.example.org", "www.example.com", "example.com", "d0.example.net")
		// Puis d'une forme à l'autre du même domaine.
		if _, err := f.ops.UpdateAlias(ctx, f.site, "example.org", "example.org", false); err != nil {
			t.Fatal(err)
		}
		if _, err := f.ops.MakePrimary(ctx, f.site, "example.org"); err != nil {
			t.Fatal(err)
		}
		if _, err := f.ops.UpdateAlias(ctx, f.site, "www.example.org", "www.example.org", false); err != nil {
			t.Fatal(err)
		}
		f.fake.Calls = nil
		if _, err := f.ops.MakePrimary(ctx, f.site, "www.example.org"); err != nil {
			t.Fatalf("d'une forme à l'autre : %v", err)
		}
		names("autre forme", "example.org", "www.example.org", "www.example.com", "example.com", "d0.example.net")
	}
}

// Nom cherché dans les directives server_name : seul, parmi d'autres, à la ligne, jamais une partie
// d'un autre.
func TestServesName(t *testing.T) {
	for text, want := range map[string]bool{
		"server_name example.com;": true, "server_name\texample.com ;": true, "server_name a.org example.com b.org;": true,
		"server_name a.org\n    example.com;": true, "server_name www.example.com;": false, "server_name example.com.au;": false,
		"server_name a.org; # example.com;": false, "return 301 https://example.com;": false, "server_name example-com;": false,
	} {
		if servesName(text, "example.com") != want {
			t.Errorf("%q : %v attendu", text, want)
		}
	}
}

// Forme www ou sans www du domaine principal déjà servie par le vhost : toujours refusée.
func TestOwnFormServed(t *testing.T) {
	f := setup(t, false)
	f.ops.DB.Exec(`UPDATE site SET vhost_template = ?`, "server {\n  server_name example.com;\n}\n"+tpl)
	f.site = reload(t, f)
	if _, err := f.ops.AddAlias(ctx, f.site, "example.com", true); aliasMsg(err) != MsgAliasExists {
		t.Fatalf("forme déjà servie ajoutée : %v", err)
	}
}

// G-361 : nginx refuse : rien n'est enregistré, le site garde son domaine principal.
func TestMakePrimaryNginxRefused(t *testing.T) {
	f := setup(t, false)
	if _, err := f.ops.AddAlias(ctx, f.site, "shop.example.net", false); err != nil {
		t.Fatal(err)
	}
	f.ops.DB.Exec(`UPDATE site SET names_by_account = 1`)
	f.site = reload(t, f)
	f.fake.Responses["nginx -t"] = system.FakeResponse{Err: errors.New("emerg")}
	if _, err := f.ops.MakePrimary(ctx, f.site, "shop.example.net"); err == nil {
		t.Fatal("erreur attendue")
	}
	var domain string
	f.ops.DB.QueryRow(`SELECT domain_name FROM site`).Scan(&domain)
	if domain != "www.example.com" || f.site.DomainName != "www.example.com" || aliasNames(t, f) != "shop.example.net" {
		t.Fatalf("base modifiée : %q %q", domain, aliasNames(t, f))
	}
}

// L366 : le pool au nom du compte est refusé : l'ancien pool est remis, rien n'est enregistré
// et le site garde son domaine principal.
func TestMakePrimaryPoolRefused(t *testing.T) {
	f := setup(t, false)
	if _, err := f.ops.AddAlias(ctx, f.site, "shop.example.net", false); err != nil {
		t.Fatal(err)
	}
	f.ops.DB.Exec(`UPDATE site SET names_by_account = 1`)
	f.site = reload(t, f)
	f.fake.Responses["unité w3panel-php-fpm@8.3-example.service"] = system.FakeResponse{Err: errors.New("refusé")}
	f.fake.Calls = nil
	if _, err := f.ops.MakePrimary(ctx, f.site, "shop.example.net"); err == nil {
		t.Fatal("erreur attendue")
	}
	names := strings.Join(f.fake.Names(), " | ")
	if !strings.HasSuffix(names, "unité w3panel-php-fpm@8.3-www.example.com.service | systemctl enable --now | systemctl reload w3panel-php-fpm@8.3-www.example.com.service | limites de w3panel-php-fpm@8.3-www.example.com.service") {
		t.Fatalf("ancien pool non remis : %s", names)
	}
	if strings.Contains(names, "nginx") {
		t.Fatalf("vhost touché : %s", names)
	}
	var domain string
	var byAccount bool
	f.ops.DB.QueryRow(`SELECT domain_name, fpm_by_account FROM site`).Scan(&domain, &byAccount)
	if domain != "www.example.com" || byAccount || f.site.FPMByAccount {
		t.Fatalf("base modifiée : %q %v", domain, byAccount)
	}
}

// reload relit le site de la fixture.
func reload(t *testing.T, f fixture) *site.Site {
	t.Helper()
	s, err := site.Repo{DB: f.ops.DB}.ByID(ctx, f.site.ID)
	if err != nil || s == nil {
		t.Fatal(err)
	}
	return s
}
