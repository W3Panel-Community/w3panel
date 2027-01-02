package panel

import (
	"regexp"
	"strings"
	"testing"

	"w3panel/internal/account"
	"w3panel/internal/siteusers"
)

// G-478 : un reverse proxy n'a ni fichiers ni application : onglets SSH / FTP, File Manager,
// Databases et Cron Jobs, cartes Redis et Custom actions et journal PHP-FPM cachés ; chacun
// reparaît tant qu'il sert, et les pages répondent toujours. Les autres types ne changent pas.
func TestReverseProxyPages(t *testing.T) {
	e := setup(t)
	id := e.seedSite(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.login(t, "admin", "admin123!")
	const base = "/site/www.example.test/"
	tabRe := regexp.MustCompile(`<a class="tab" href="` + regexp.QuoteMeta(base) + `([a-z/-]+)"`)
	tabs := func(page string) string {
		t.Helper()
		resp, body := e.get(t, base+page)
		if resp.StatusCode != 200 {
			t.Fatalf("%s : %d", page, resp.StatusCode)
		}
		var out []string
		for _, m := range tabRe.FindAllStringSubmatch(body, -1) {
			out = append(out, m[1])
		}
		return strings.Join(out, " ")
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := e.p.DB.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	php := tabs("settings")
	for _, tab := range []string{"databases", "users", "file-manager", "cron-jobs"} {
		if !strings.Contains(php, tab) {
			t.Fatalf("site PHP : %s", php)
		}
	}

	// seedSite crée une base, des comptes et une tâche : tout sert, sauf le gestionnaire de fichiers.
	exec(`UPDATE site SET type = 'reverse-proxy', varnish_cache = 0, reverse_proxy_url = 'http://127.0.0.1:8080' WHERE id = ?`, id)
	for _, tbl := range []string{`database_user WHERE database_id IN (SELECT id FROM "database")`, `"database"`, `cron_job`, `ssh_user`, `ftp_user`, `w3panel_sftp_user`, `w3panel_ftp_account`, `w3panel_site_login`, `w3panel_site_sqlite`, `w3panel_database_free_user`, `w3panel_site_action`, `w3panel_site_redis`} {
		exec(`DELETE FROM ` + tbl)
	}
	const bare = "settings vhost reverse-proxy/routing reverse-proxy/balancing reverse-proxy/cache certificates protection logs"
	if got := tabs("settings"); got != bare {
		t.Fatalf("reverse proxy : %q", got)
	}
	// Page ouverte par son adresse : elle répond, son onglet est affiché.
	for _, page := range []string{"databases", "users", "file-manager", "cron-jobs"} {
		if got := tabs(page); !strings.Contains(got, page) {
			t.Errorf("%s ouverte : %q", page, got)
		}
	}
	_, body := e.get(t, base+"settings")
	if strings.Contains(body, `id="redis"`) || strings.Contains(body, "site_redis_settings") || strings.Contains(body, "data-site-actions-card") || strings.Contains(body, `id="site-actions"`) {
		t.Error("Redis ou actions sur un reverse proxy")
	}
	if _, body = e.get(t, base+"logs"); strings.Contains(body, "PHP-FPM") || !strings.Contains(body, "NGINX") {
		t.Error("journaux d'un reverse proxy")
	}
	if _, body = e.get(t, base+"logs/events"); strings.Contains(body, `value="php"`) || !strings.Contains(body, `value="nginx"`) {
		t.Error("services de la vue Advanced logs")
	}

	// G-479 : pas de rubrique Antivirus dans l'onglet Protection, sauf sur sa propre page. (La
	// rubrique Bots sert de page témoin : le résumé demande le pare-feu applicatif, absent du banc.)
	const avLink = `href="` + base + `protection/antivirus"`
	if _, body = e.get(t, base+"protection/bots"); strings.Contains(body, avLink) || !strings.Contains(body, `href="`+base+`protection/ip-addresses"`) {
		t.Error("rubrique Antivirus d'un reverse proxy")
	}
	if resp, body := e.get(t, base+"protection/antivirus"); resp.StatusCode != 200 || !strings.Contains(body, avLink) {
		t.Errorf("page Antivirus ouverte par son adresse : %d", resp.StatusCode)
	}

	// Ce qui sert reste affiché.
	now := "2027-01-01 00:00:00"
	exec(`INSERT INTO w3panel_site_login (site_id, ssh_keys, password_set, updated_at) VALUES (?, '', 0, ?)`, id, now)
	if got := tabs("settings"); got != bare {
		t.Fatalf("connexion sans clé ni mot de passe : %q", got)
	}
	exec(`UPDATE w3panel_site_login SET ssh_keys = 'ssh-ed25519 AAAA'`)
	if got := tabs("settings"); got != "settings vhost reverse-proxy/routing reverse-proxy/balancing reverse-proxy/cache certificates protection users logs" {
		t.Fatalf("clé SSH : %q", got)
	}
	exec(`INSERT INTO "database" (site_id, created_at, updated_at, name) VALUES (?, ?, ?, 'rpdb01')`, id, now, now)
	exec(`INSERT INTO cron_job (site_id, created_at, updated_at, minute, hour, day, month, weekday, command) VALUES (?, ?, ?, '*', '*', '*', '*', '*', 'true')`, id, now, now)
	exec(`INSERT INTO w3panel_site_redis (site_id, created_at, updated_at, max_memory_mb) VALUES (?, ?, ?, 64)`, id, now, now)
	if got := tabs("settings"); got != "settings vhost reverse-proxy/routing reverse-proxy/balancing reverse-proxy/cache databases certificates protection users cron-jobs logs" {
		t.Fatalf("base et tâche : %q", got)
	}
	if _, body = e.get(t, base+"settings"); !strings.Contains(body, `id="redis"`) {
		t.Error("Redis en service caché")
	}
	exec(`INSERT INTO antivirus_finding (site_id, path, signature, status, first_seen_at, last_seen_at, updated_at) VALUES (?, 'htdocs/x.php', 'Php.Webshell-1', 'detected', ?, ?, ?)`, id, now, now, now)
	if _, body = e.get(t, base+"protection/bots"); !strings.Contains(body, avLink) {
		t.Error("détection de l'antivirus cachée")
	}
	// Un site d'un autre type garde la rubrique.
	exec(`DELETE FROM antivirus_finding`)
	exec(`UPDATE site SET type = 'static' WHERE id = ?`, id)
	if _, body = e.get(t, base+"protection/bots"); !strings.Contains(body, avLink) {
		t.Error("rubrique Antivirus absente d'un site statique")
	}
}

// G-478 : pas de mot de passe FTPS à la création d'un reverse proxy, même si le FTP est ouvert aux
// nouveaux sites ; les clés SSH restent proposées.
func TestNewReverseProxyHasNoFTP(t *testing.T) {
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.login(t, "admin", "admin123!")
	if err := e.p.siteUsersService().SaveDefaultSiteAccess(t.Context(), siteusers.Access{SSH: true, SFTP: true, FTP: siteusers.FTPModeFTPS}); err != nil {
		t.Fatal(err)
	}
	if _, body := e.get(t, "/site/new/static"); !strings.Contains(body, "data-site-login-ftp") {
		t.Fatal("site statique : mot de passe FTPS absent")
	}
	if _, body := e.get(t, "/site/new/reverse-proxy"); strings.Contains(body, "data-site-login-ftp") || !strings.Contains(body, "data-site-login") {
		t.Fatal("reverse proxy : champs de connexion")
	}
}
