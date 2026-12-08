package panel

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"w3panel/internal/account"
)

// Affichage mobile (G-095) : navigation d'un site en onglets et en cartes, présentation lue
// dans le cookie site_nav ; liste des sites en cartes sous lg, tableau inchangé au-dessus.

func responsiveEnv(t *testing.T) *env {
	t.Helper()
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "")
	for _, q := range []string{
		`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
			VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', 'www.example.test', '', 'example', 0, '', 0, 1)`,
		`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
			VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'static', 'static.example.test', '', 'static', 0, '', 0, 0)`,
	} {
		if _, err := e.p.DB.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	e.login(t, "admin", "admin123!")
	return e
}

var (
	siteNavListRe  = regexp.MustCompile(`(?s)<div class="site-nav-list[^"]*"[^>]*>(.*?)</div>`)
	siteNavCardsRe = regexp.MustCompile(`(?s)<nav class="site-nav-cards[^"]*"[^>]*>(.*?)</nav>`)
	siteNavMoreRe  = regexp.MustCompile(`(?s)<div id="site-nav-more"[^>]*>(.*?)</div>`)
	hrefRe         = regexp.MustCompile(`href="([^"]+)"`)
)

func siteNavHrefs(t *testing.T, re *regexp.Regexp, body string) []string {
	t.Helper()
	m := re.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("navigation %s absente", re)
	}
	var out []string
	for _, h := range hrefRe.FindAllStringSubmatch(m[1], -1) {
		out = append(out, h[1])
	}
	return out
}

func TestSiteNavigationListAndCards(t *testing.T) {
	e := responsiveEnv(t)
	u, _ := url.Parse(e.srv.URL)
	for _, c := range []struct{ cookie, want string }{
		{"", "auto"}, {"cards", "cards"}, {"list", "list"}, {"grid", "auto"}, {`cards"><script>`, "auto"},
	} {
		e.c.Jar.SetCookies(u, []*http.Cookie{{Name: "site_nav", Value: c.cookie, Path: "/"}})
		_, body := e.get(t, "/site/www.example.test/cron-jobs")
		if !strings.Contains(body, `data-site-nav="`+c.want+`"`) {
			t.Errorf("cookie %q : data-site-nav=%q attendu", c.cookie, c.want)
		}
		for _, v := range []string{"list", "cards"} {
			pressed := "false"
			if c.want == v {
				pressed = "true"
			}
			if !strings.Contains(body, `data-site-nav-view="`+v+`" aria-pressed="`+pressed+`"`) {
				t.Errorf("cookie %q : bouton %s aria-pressed=%s attendu", c.cookie, v, pressed)
			}
		}
	}
	e.c.Jar.SetCookies(u, []*http.Cookie{{Name: "site_nav", Value: "", Path: "/", MaxAge: -1}})

	// Site PHP avec Varnish, administrateur : 11 entrées (Protection, G-108, à la place de
	// Security et du pare-feu applicatif),
	// les mêmes et dans le même ordre dans les deux présentations ; entrée active marquée dans
	// les deux.
	_, body := e.get(t, "/site/www.example.test/cron-jobs")
	list, cards := siteNavHrefs(t, siteNavListRe, body), siteNavHrefs(t, siteNavCardsRe, body)
	if len(list) != 10 || strings.Join(list, " ") != strings.Join(cards, " ") {
		t.Fatalf("onglets %v\ncartes %v", list, cards)
	}
	for _, want := range []string{"/settings", "/vhost", "/databases", "/cache", "/certificates", "/protection", "/users", "/file-manager", "/cron-jobs", "/logs"} {
		found := false
		for _, h := range list {
			found = found || strings.HasSuffix(h, want)
		}
		if !found {
			t.Errorf("entrée %s absente : %v", want, list)
		}
	}
	// Menu burger des onglets qui dépassent (G-098) : mêmes entrées ; bouton masqué tant que le
	// JavaScript n'a pas mesuré la barre (sans JavaScript, elle défile).
	if more := siteNavHrefs(t, siteNavMoreRe, body); strings.Join(more, " ") != strings.Join(list, " ") {
		t.Errorf("menu burger %v\nonglets %v", more, list)
	}
	if !regexp.MustCompile(`<button type="button" id="site-nav-more-button" class="tab[^"]*" data-site-nav-more data-dropdown-toggle="site-nav-more"[^>]* aria-label="Open menu"[^>]* hidden>`).MatchString(body) {
		t.Error("bouton du menu burger absent ou affiché d'office")
	}
	if n := strings.Count(body, `href="/site/www.example.test/cron-jobs" aria-current="page"`); n != 3 {
		t.Errorf("entrée active marquée %d fois, 3 attendues (onglets, cartes, menu)", n)
	}
	// Site statique : ni bases ni Varnish (8 entrées), dans les deux présentations.
	_, body = e.get(t, "/site/static.example.test/cron-jobs")
	list, cards = siteNavHrefs(t, siteNavListRe, body), siteNavHrefs(t, siteNavCardsRe, body)
	if more := siteNavHrefs(t, siteNavMoreRe, body); len(list) != 8 || strings.Join(list, " ") != strings.Join(cards, " ") || strings.Join(more, " ") != strings.Join(list, " ") || strings.Contains(body, "/databases\"") || strings.Contains(body, "varnish-cache\"") {
		t.Errorf("site statique : onglets %v, cartes %v", list, cards)
	}
}

func TestSitesListCardsAndTable(t *testing.T) {
	e := responsiveEnv(t)
	_, body := e.get(t, "/")
	cardsStart, tableStart := strings.Index(body, `<ul class="grid gap-3 sm:grid-cols-2 lg:hidden">`), strings.Index(body, `<div class="card hidden overflow-hidden lg:block">`)
	if cardsStart < 0 || tableStart < cardsStart {
		t.Fatalf("cartes (sous lg) puis tableau (lg et plus) attendus : %d %d", cardsStart, tableStart)
	}
	cards, table := body[cardsStart:tableStart], body[tableStart:]
	for _, s := range []struct{ domain, user, typ string }{{"www.example.test", "example", "PHP"}, {"static.example.test", "static", "STATIC"}} {
		for name, part := range map[string]string{"carte": cards, "tableau": table} {
			if !strings.Contains(part, s.domain) || !strings.Contains(part, ">"+s.user+"<") || !strings.Contains(part, ">"+s.typ+"</span>") ||
				strings.Count(part, `href="/site/`+s.domain+`"`) != 2 {
				t.Errorf("%s de %s : domaine, compte, type ou liens (nom et Manage) manquants", name, s.domain)
			}
		}
	}
}

// G-405 : Paramètres reprend la navigation d'un site : mêmes 11 entrées, dans le même ordre, en
// onglets, dans le menu burger et en tuiles (icône), entrée active marquée dans les trois,
// bascule Liste/Tuiles dans l'en-tête, même cookie site_nav que les sites ; aucune action de
// site (G-404) hors des pages d'un site.
func TestSettingsNavigationListAndCards(t *testing.T) {
	e := responsiveEnv(t)
	want := []string{"/admin/settings", "/admin/settings/applications", "/admin/database-servers", "/admin/php-versions", "/admin/settings/alerts",
		"/admin/settings/smtp", "/admin/settings/redis", "/admin/settings/ssh", "/admin/settings/nginx", "/admin/settings/resources", "/admin/settings/acme-dns"}
	// Pages qui s'affichent sans les services du serveur (alertes, paquets, serveurs de bases) :
	// toutes incluent le même gabarit d'onglets (Admin/Settings/Partial/tab-container.html.twig) ;
	// PHP est vérifié aussi par TestPHPVersions.
	pages := map[string]string{"/admin/database-server/add": "/admin/database-servers"}
	for _, p := range []string{"/admin/settings", "/admin/settings/redis", "/admin/settings/ssh", "/admin/settings/nginx", "/admin/settings/resources", "/admin/settings/acme-dns"} {
		pages[p] = p
	}
	u, _ := url.Parse(e.srv.URL)
	e.c.Jar.SetCookies(u, []*http.Cookie{{Name: "site_nav", Value: "cards", Path: "/"}})
	for page, active := range pages {
		resp, body := e.get(t, page)
		if resp.StatusCode != http.StatusOK {
			t.Errorf("%s : %d", page, resp.StatusCode)
			continue
		}
		list, cards, more := siteNavHrefs(t, siteNavListRe, body), siteNavHrefs(t, siteNavCardsRe, body), siteNavHrefs(t, siteNavMoreRe, body)
		if strings.Join(list, " ") != strings.Join(want, " ") || strings.Join(cards, " ") != strings.Join(want, " ") || strings.Join(more, " ") != strings.Join(want, " ") {
			t.Errorf("%s : onglets %v\ncartes %v\nmenu %v", page, list, cards, more)
		}
		for _, re := range []*regexp.Regexp{siteNavListRe, siteNavCardsRe, siteNavMoreRe} {
			if m := re.FindString(body); strings.Count(m, `aria-current="page"`) != 1 || !strings.Contains(m, `href="`+active+`" aria-current="page"`) {
				t.Errorf("%s : entrée active mal marquée dans %s", page, re)
			}
		}
		for _, w := range []string{`data-site-nav="cards"`, `data-site-nav-view="cards" aria-pressed="true"`, `data-site-nav-view="list" aria-pressed="false"`,
			`<span class="site-nav-card-icon">`, `>SSH / FTP</a>`, `>ACME-DNS</a>`} {
			if !strings.Contains(body, w) {
				t.Errorf("%s : absent %q", page, w)
			}
		}
		if strings.Contains(body, "data-site-nav-actions") || strings.Contains(body, "data-site-action=") {
			t.Errorf("%s : actions de site hors d'un site", page)
		}
	}
}
