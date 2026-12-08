package panel

import (
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/filemanager"
	"w3panel/internal/system"
	"w3panel/internal/tlsconf"
)

func (e *env) seedSite(t *testing.T) int64 {
	t.Helper()
	db := e.p.DB
	res, err := db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', 'www.example.test', 'public', 'example', 0, 'server { <vhost> }', 0, 1)`)
	if err != nil {
		t.Fatal(err)
	}
	siteID, _ := res.LastInsertId()
	pemA, _, _ := tlsconf.SelfSigned([]string{"www.example.test", "example.test"}, 24*time.Hour, time.Now())
	pemB, _, _ := tlsconf.SelfSigned([]string{"old.example.test"}, 24*time.Hour, time.Now())
	for i, c := range []struct {
		uid, typ, pem string
	}{{"uid-old", "3", string(pemB)}, {"uid-active", "2", string(pemA)}} {
		r, err := db.Exec(`INSERT INTO certificate (site_id, uid, created_at, updated_at, expires_at, default_certificate, type, private_key, certificate)
			VALUES (?, ?, ?, ?, '2027-03-04 05:06:07', 0, ?, 'KEY', ?)`, siteID, c.uid, "2024-01-0"+string(rune('1'+i))+" 00:00:00", "2024-01-01 00:00:00", c.typ, c.pem)
		if err != nil {
			t.Fatal(err)
		}
		if c.uid == "uid-active" {
			id, _ := r.LastInsertId()
			db.Exec(`UPDATE site SET certificate_id = ? WHERE id = ?`, id, siteID)
		}
	}
	db.Exec(`INSERT INTO cron_job (site_id, created_at, updated_at, minute, hour, day, month, weekday, command) VALUES (?, '2024-01-01 00:00:00', '2024-01-01 00:00:00', '*/5', '*', '*', '*', '*', 'php cron.php')`, siteID)
	db.Exec(`INSERT INTO ftp_user (site_id, created_at, updated_at, user_name, home_directory) VALUES (?, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'ftpbob', '/home/example/htdocs')`, siteID)
	db.Exec(`INSERT INTO ssh_user (site_id, created_at, updated_at, user_name, ssh_keys) VALUES (?, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'sshalice', NULL)`, siteID)
	// Accès SSH ouvert (G-188 : sinon le bloc SSH de la page du site n'est pas affiché).
	db.Exec(`INSERT INTO w3panel_site_access (site_id, ssh, sftp, ftp) VALUES (?, 1, 0, 'ftps')`, siteID)
	srv, _ := db.Exec(`INSERT INTO database_server (created_at, updated_at, is_active, is_default, engine, version, host, user_name, password, port)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 1, 1, 'MySQL', '8.4', '127.0.0.1', 'root', 'x', 3306)`)
	srvID, _ := srv.LastInsertId()
	d, _ := db.Exec(`INSERT INTO "database" (site_id, database_server_id, created_at, updated_at, name) VALUES (?, ?, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'shopdb')`, siteID, srvID)
	dID, _ := d.LastInsertId()
	db.Exec(`INSERT INTO database_user (database_id, created_at, updated_at, user_name, password, permissions) VALUES (?, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'shopuser', 'x', 'rw')`, dID)
	return siteID
}

func TestSitePagesRender(t *testing.T) {
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.seedSite(t)
	e.login(t, "admin", "admin123!")

	if resp, _ := e.get(t, "/site/www.example.test"); resp.Header.Get("Location") != "/site/www.example.test/settings" {
		t.Fatalf("vue : %s", resp.Header.Get("Location"))
	}
	cases := map[string][]string{
		"/site/www.example.test/certificates": {"www.example.test, example.test", "Mar 4, 2027", `data-uid="uid-active"`, `<form method="post" action="/site/www.example.test/certificate/delete/uid-old" class="contents"><input type="hidden" name="_token" value="`},
		"/site/www.example.test/cron-jobs":    {"*/5 * * * *", "php cron.php", "/site/www.example.test/cron-job/edit/"},
		"/site/www.example.test/databases":    {"shopdb", "shopuser", "/site/www.example.test/database/user/edit/shopuser"},
		"/site/www.example.test/users":        {"ftpbob", "/home/example/htdocs", "sshalice", "/site/www.example.test/user/ftp/edit/ftpbob"},
		"/site/www.example.test/vhost":        {"server { &lt;vhost&gt; }"},
	}
	for path, wants := range cases {
		resp, body := e.get(t, path)
		if resp.StatusCode != 200 {
			t.Errorf("%s : %d", path, resp.StatusCode)
			continue
		}
		for _, w := range wants {
			if !strings.Contains(body, w) {
				t.Errorf("%s : absent %q", path, w)
			}
		}
	}
	// Le certificat installé n'a pas de menu d'actions (pas de suppression proposée).
	_, body := e.get(t, "/site/www.example.test/certificates")
	if strings.Contains(body, "/certificate/delete/uid-active") {
		t.Error("suppression du certificat installé proposée")
	}
	if resp, _ := e.get(t, "/site/inconnu.test/databases"); resp.Header.Get("Location") != "/" {
		t.Error("site inconnu : retour à la liste attendu")
	}
}

func TestSiteAccessForRoleUser(t *testing.T) {
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	bob := e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "ABCDEFGHIJKLMNOQ")
	siteID := e.seedSite(t)
	e.login(t, "bob", "bob12345!")
	if resp, _ := e.get(t, "/site/www.example.test/users"); resp.StatusCode != 302 || resp.Header.Get("Location") != "/" {
		t.Fatalf("accès sans rattachement : %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if _, body := e.get(t, "/"); strings.Contains(body, "www.example.test") {
		t.Fatal("site non rattaché listé")
	}
	e.p.DB.Exec(`INSERT INTO user_sites (user_id, site_id) VALUES (?, ?)`, bob, siteID)
	if resp, _ := e.get(t, "/site/www.example.test/users"); resp.StatusCode != 200 {
		t.Fatalf("accès avec rattachement : %d", resp.StatusCode)
	}
}

func TestDatabasesWithoutActiveServer(t *testing.T) {
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.seedSite(t)
	e.p.DB.Exec(`UPDATE database_server SET is_active = 0`)
	e.login(t, "admin", "admin123!")
	if resp, _ := e.get(t, "/site/www.example.test/databases"); resp.StatusCode != 200 {
		t.Fatalf("sans serveur actif (le PHP plantait) : %d", resp.StatusCode)
	}
}

func TestSiteSettingsRendersPerType(t *testing.T) {
	e := setup(t)
	phpDir, binDir := t.TempDir(), t.TempDir()
	for _, v := range []string{"8.1", "8.4", "7.4", "8.10", "notaversion"} {
		os.Mkdir(filepath.Join(phpDir, v), 0o755)
	}
	for _, f := range []string{"python3.9", "python3.12", "python3", "python3-config"} {
		os.WriteFile(filepath.Join(binDir, f), nil, 0o755)
	}
	e.p.PHPDir, e.p.BinDir = phpDir, binDir
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	siteID := e.seedSite(t)
	e.p.DB.Exec(`UPDATE site SET ssh_keys = 'ssh-ed25519 AAAA bob@x' WHERE id = ?`, siteID)
	e.p.DB.Exec(`INSERT INTO php_settings (site_id, created_at, updated_at, php_version, pool_port, memory_limit, max_execution_time, max_input_time, max_input_vars, post_max_size, upload_max_file_size, additional_configuration)
		VALUES (?, '2024-01-01 00:00:00', '2024-01-01 00:00:00', '8.4', 17000, '512M', '60', '60', '10000', '64M', '64M', 'date.timezone=UTC;')`, siteID)
	e.login(t, "admin", "admin123!")
	resp, body := e.get(t, "/site/www.example.test/settings")
	if resp.StatusCode != 200 {
		t.Fatalf("réglages PHP : %d", resp.StatusCode)
	}
	for _, w := range []string{
		`id="site_domain_settings_domainName" name="site_domain_settings[domainName]" disabled="disabled"`,
		`value="public"`,
		`<option value="8.4" selected="selected">PHP 8.4</option>`,
		`<option value="512M" selected="selected">512 MB</option>`,
		`<option value="10000" selected="selected">10000</option>`,
		`data-domain-name="www.example.test"`,
		`name="site_php_settings[_token]"`,
	} {
		if !strings.Contains(body, w) {
			t.Errorf("réglages PHP : absent %q", w)
		}
	}
	if strings.Contains(body, "site_page_speed_settings") {
		t.Error("réglages PageSpeed encore affichés (retirés, G-039)")
	}
	// Bloc « Compte UNIX » : dans l'onglet SSH / FTP depuis le 25 nov. 2026 (TestSiteLoginCard).
	if strings.Contains(body, "site_user_settings") || strings.Contains(body, "data-site-user") {
		t.Error("bloc du compte du site encore dans l'onglet Paramètres")
	}
	// Compte du site affiché seulement (G-195, AG-02) : ni mot de passe, ni clés SSH, ni bouton.
	for _, w := range []string{"ssh-ed25519 AAAA bob@x", "site_user_settings[password]", "site_user_settings[sshKeys]", "site_user_settings[_token]"} {
		if strings.Contains(body, w) {
			t.Errorf("réglages du compte du site : %q encore présent", w)
		}
	}
	// Ordre des versions comme arsort (SORT_REGULAR) : 8.4, 8.1 = 8.10 numériquement, 7.4.
	if i, j := strings.Index(body, `value="8.4"`), strings.Index(body, `value="7.4"`); i < 0 || j < 0 || i > j {
		t.Error("ordre des versions PHP")
	}
	if strings.Contains(body, "notaversion") {
		t.Error("dossier non version proposé")
	}

	// Site Node.js : formulaire avec id (PageSpeed retiré, G-039).
	e.p.DB.Exec(`UPDATE site SET type = 'nodejs' WHERE id = ?`, siteID)
	e.p.DB.Exec(`INSERT INTO nodejs_settings (site_id, created_at, updated_at, nodejs_version, port) VALUES (?, '2024-01-01 00:00:00', '2024-01-01 00:00:00', '22', 3000)`, siteID)
	_, body = e.get(t, "/site/www.example.test/settings")
	if !strings.Contains(body, `id="nodejs-settings-form"`) || !strings.Contains(body, `<option value="22" selected="selected">Node 22 LTS</option>`) || strings.Contains(body, "site_page_speed_settings") {
		t.Error("réglages Node.js")
	}
	// Mode socket (défaut, G-214) : chemin du socket montré, pas d'avertissement.
	if !strings.Contains(body, `data-app-listen="socket"`) || !strings.Contains(body, "/home/example/run/app.sock") || !strings.Contains(body, `<option value="socket" selected="selected">`) {
		t.Error("réglages Node.js : mode socket")
	}
	// Site Python : versions trouvées dans /usr/bin, tri naturel décroissant.
	e.p.DB.Exec(`UPDATE site SET type = 'python' WHERE id = ?`, siteID)
	e.p.DB.Exec(`INSERT INTO python_settings (site_id, created_at, updated_at, python_version, port, app_socket) VALUES (?, '2024-01-01 00:00:00', '2024-01-01 00:00:00', '3.12', 8000, 0)`, siteID)
	_, body = e.get(t, "/site/www.example.test/settings")
	if !strings.Contains(body, `<option value="3.12" selected="selected">Python 3.12</option>`) || strings.Index(body, `value="3.12"`) > strings.Index(body, `value="3.9"`) {
		t.Error("réglages Python")
	}
	// Mode port : avertissement (G-214, AG-05).
	if !strings.Contains(body, `data-app-listen="port"`) || !strings.Contains(body, "nginx reaches it through the gate of the site") || !strings.Contains(body, `<option value="port" selected="selected">`) {
		t.Error("réglages Python : avertissement du mode port")
	}
	// Reverse proxy.
	e.p.DB.Exec(`UPDATE site SET type = 'reverse-proxy', reverse_proxy_url = 'http://127.0.0.1:8080' WHERE id = ?`, siteID)
	_, body = e.get(t, "/site/www.example.test/settings")
	if !strings.Contains(body, `id="reverse-proxy-settings-form"`) || !strings.Contains(body, `value="http://127.0.0.1:8080"`) {
		t.Error("réglages reverse proxy")
	}
}

// G-195 (AG-02) : l'ancien formulaire du compte du site (mot de passe, clés SSH) n'est plus
// traité : rien n'est écrit ni lancé, les clés enregistrées ne changent pas.
func TestSiteUserSettingsNotSaved(t *testing.T) {
	e := setup(t)
	fake := &system.Fake{}
	e.p.System, e.p.VhostDir, e.p.PHPDir = fake, t.TempDir(), t.TempDir()
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	siteID := e.seedSite(t)
	e.p.DB.Exec(`UPDATE site SET type = 'static', ssh_keys = 'avant' WHERE id = ?`, siteID)
	e.login(t, "admin", "admin123!")
	_, body := e.get(t, "/site/www.example.test/settings")
	tok := regexp.MustCompile(`name="site_domain_settings\[_token\]" value="([^"]+)"`).FindStringSubmatch(body)[1]
	shown := len(fake.Snapshot()) // lectures de l'affichage (Redis…), refaites au réaffichage
	resp, err := e.c.PostForm(e.srv.URL+"/site/www.example.test/settings", url.Values{
		"site_user_settings[password]": {"Un-mot-de-passe-long"}, "site_user_settings[sshKeys]": {"ssh-ed25519 AAAA pirate"},
		"site_user_settings[_token]": {tok},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	var keys string
	e.p.DB.QueryRow(`SELECT ssh_keys FROM site WHERE id = ?`, siteID).Scan(&keys)
	for _, c := range fake.Snapshot() {
		if c.Program == system.ProgRoot || strings.Contains(c.Name, "chpasswd") || strings.Contains(c.Name, "authorized_keys") {
			t.Errorf("commande lancée : %+v", c)
		}
	}
	if resp.StatusCode != 200 || len(fake.Snapshot()) != 2*shown || keys != "avant" {
		t.Fatalf("formulaire du compte du site traité : %d, %d commandes (affichage : %d), clés %q", resp.StatusCode, len(fake.Snapshot()), shown, keys)
	}
}

func TestSaveRootDirectoryFlow(t *testing.T) {
	e := setup(t)
	fake := &system.Fake{}
	e.p.System, e.p.VhostDir, e.p.PHPDir = fake, t.TempDir(), t.TempDir()
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	siteID := e.seedSite(t)
	e.p.DB.Exec(`UPDATE site SET type = 'static', vhost_template = 'server { {{root}} }' WHERE id = ?`, siteID)
	e.login(t, "admin", "admin123!")
	_, body := e.get(t, "/site/www.example.test/settings")
	tok := regexp.MustCompile(`name="site_domain_settings\[_token\]" value="([^"]+)"`).FindStringSubmatch(body)[1]
	post := func(root, token string) (*http.Response, string) {
		resp, err := e.c.PostForm(e.srv.URL+"/site/www.example.test/settings", url.Values{"site_domain_settings[rootDirectory]": {root}, "site_domain_settings[_token]": {token}})
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(b)
	}
	// Injection de directive nginx refusée, rien n'est exécuté.
	resp, body := post("x; alias /etc/", tok)
	if resp.StatusCode != 200 || !strings.Contains(body, "Root Directory: This value is not valid.") || len(changes(fake)) != 0 {
		t.Fatalf("racine invalide : %d %d", resp.StatusCode, len(changes(fake)))
	}
	// Jeton faux.
	if _, body := post("public", "faux"); !strings.Contains(body, "The CSRF token is invalid.") || len(changes(fake)) != 0 {
		t.Fatal("jeton CSRF faux accepté")
	}
	// Succès : redirection, message, vhost écrit, base et audit à jour.
	resp, _ = post("public/", tok)
	if resp.StatusCode != 302 || resp.Header.Get("Location") != "/site/www.example.test/settings" {
		t.Fatalf("enregistrement : %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if !strings.Contains(string(changes(fake)[0].Stdin), "root /home/example/htdocs/public;") {
		t.Fatalf("vhost : %q", changes(fake)[0].Stdin)
	}
	_, body = e.get(t, "/site/www.example.test/settings")
	if !strings.Contains(body, "Root Directory has been saved.") || !strings.Contains(body, `name="site_domain_settings[rootDirectory]" required="required" class="form-control form-control-lg" value="public"`) {
		t.Fatal("message ou valeur absents après enregistrement")
	}
	var ev string
	e.p.DB.QueryRow(`SELECT event_data FROM event WHERE event_name = 'SITE_ROOT_DIRECTORY_UPDATE'`).Scan(&ev)
	if !strings.Contains(ev, `"rootDirectory":"public"`) {
		t.Fatalf("audit : %q", ev)
	}
	// Envoi sans jeton : page réaffichée, rien n'est exécuté.
	n := len(changes(fake))
	if resp, _ := post("", ""); resp.StatusCode != 200 || len(changes(fake)) != n {
		t.Fatal("envoi inconnu")
	}
}

// G-045 : ancien pool non supprimé après le changement de version ; les réglages sont
// enregistrés et un avertissement s'ajoute au message de succès.
func TestSavePHPVersionWarnsWhenOldPoolStays(t *testing.T) {
	e := setup(t)
	fake := &system.Fake{Responses: map[string]system.FakeResponse{"rm": {Err: errors.New("occupé")}}}
	phpDir := t.TempDir()
	for _, v := range []string{"8.3", "8.4"} {
		os.MkdirAll(filepath.Join(phpDir, v, "fpm", "pool.d"), 0o755)
	}
	e.p.System, e.p.VhostDir, e.p.PHPDir = fake, t.TempDir(), phpDir
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	siteID := e.seedSite(t)
	e.p.DB.Exec(`UPDATE site SET type = 'php', vhost_template = 'server { {{root}} }' WHERE id = ?`, siteID)
	e.p.DB.Exec(`INSERT INTO php_settings (site_id, created_at, updated_at, php_version, pool_port, memory_limit, max_execution_time, max_input_time, max_input_vars, post_max_size, upload_max_file_size, additional_configuration)
		VALUES (?, '2024-01-01 00:00:00', '2024-01-01 00:00:00', '8.3', 17000, '512M', '60', '60', '10000', '64M', '64M', '')`, siteID)
	e.login(t, "admin", "admin123!")
	_, body := e.get(t, "/site/www.example.test/settings")
	tok := regexp.MustCompile(`name="site_php_settings\[_token\]" value="([^"]+)"`).FindStringSubmatch(body)[1]
	resp, err := e.c.PostForm(e.srv.URL+"/site/www.example.test/settings", url.Values{
		"site_php_settings[_token]": {tok}, "site_php_settings[phpVersion]": {"8.4"}, "site_php_settings[memoryLimit]": {"512M"},
		"site_php_settings[maxExecutionTime]": {"60"}, "site_php_settings[maxInputTime]": {"60"}, "site_php_settings[maxInputVars]": {"10000"},
		"site_php_settings[postMaxSize]": {"64M"}, "site_php_settings[uploadMaxFilesize]": {"64M"}, "site_php_settings[additionalConfiguration]": {""},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 302 {
		t.Fatalf("enregistrement : %d", resp.StatusCode)
	}
	var v string
	e.p.DB.QueryRow(`SELECT php_version FROM php_settings WHERE site_id = ?`, siteID).Scan(&v)
	if v != "8.4" {
		t.Fatalf("version enregistrée : %q", v)
	}
	_, body = e.get(t, "/site/www.example.test/settings")
	if !strings.Contains(body, "PHP Settings have been saved.") || !strings.Contains(body, "The previous PHP-FPM pool could not be removed") {
		t.Fatal("message de succès et avertissement attendus")
	}
	var n int
	e.p.DB.QueryRow(`SELECT COUNT(*) FROM event WHERE event_name = 'SITE_PHP_SETTINGS_UPDATE'`).Scan(&n)
	if n != 1 {
		t.Fatalf("audit : %d", n)
	}
	// AE-8 : configuration additionnelle qui sortirait de la chaîne nginx : refusée sur le champ,
	// rien d'enregistré, aucune commande lancée ; une valeur entre apostrophes reste acceptée.
	post := func(conf string) (*http.Response, string) {
		_, body := e.get(t, "/site/www.example.test/settings")
		tok := regexp.MustCompile(`name="site_php_settings\[_token\]" value="([^"]+)"`).FindStringSubmatch(body)[1]
		return e.postForm(t, "/site/www.example.test/settings", url.Values{
			"site_php_settings[_token]": {tok}, "site_php_settings[phpVersion]": {"8.4"}, "site_php_settings[memoryLimit]": {"512M"},
			"site_php_settings[maxExecutionTime]": {"60"}, "site_php_settings[maxInputTime]": {"60"}, "site_php_settings[maxInputVars]": {"10000"},
			"site_php_settings[postMaxSize]": {"64M"}, "site_php_settings[uploadMaxFilesize]": {"64M"}, "site_php_settings[additionalConfiguration]": {conf},
		})
	}
	before := len(changes(fake))
	resp2, page := post("a=b'; alias /home/victime/htdocs/; set $q 'c")
	var stored string
	e.p.DB.QueryRow(`SELECT additional_configuration FROM php_settings WHERE site_id = ?`, siteID).Scan(&stored)
	if resp2.StatusCode != 200 || !strings.Contains(page, "This value is not valid.") || stored != "" || len(changes(fake)) != before {
		t.Fatalf("configuration non sûre : %d, enregistré %q, %d commande(s)", resp2.StatusCode, stored, len(changes(fake))-before)
	}
	if resp2, _ := post("date.timezone='Europe/Paris'"); resp2.StatusCode != 302 {
		t.Fatalf("valeur entre apostrophes refusée : %d", resp2.StatusCode)
	}
	e.p.DB.QueryRow(`SELECT additional_configuration FROM php_settings WHERE site_id = ?`, siteID).Scan(&stored)
	if stored != "date.timezone='Europe/Paris';" {
		t.Fatalf("enregistré : %q", stored)
	}
}

// changes : commandes lancées hors lectures d'état (« systemctl is-active », sans effet, que la
// page des réglages lance pour le Redis du site et le Redis commun, G-083).
func changes(f *system.Fake) []system.Cmd {
	var out []system.Cmd
	for _, c := range f.Snapshot() {
		// Lectures : état d'un service, dossiers proposés aux actions du site (G-406).
		if c.Name != "systemctl is-active" && c.Name != filemanager.DirsCommand {
			out = append(out, c)
		}
	}
	return out
}

// Réglages Node.js (G-214, AG-05) : passer du socket au port contrôle le port même inchangé
// (pris par un autre site en mode port : refusé, rien n'est écrit) ; un port libre bascule le
// site et son vhost ; retour au socket sans contrôle du port.
func TestNodejsSettingsListenMode(t *testing.T) {
	e := setup(t)
	fake := &system.Fake{}
	e.p.System, e.p.VhostDir, e.p.PHPDir = fake, t.TempDir(), t.TempDir()
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	siteID := e.seedSite(t)
	e.p.DB.Exec(`UPDATE site SET type = 'nodejs', vhost_template = 'server { location / { proxy_pass http://unix:{{app_socket}}; } }' WHERE id = ?`, siteID)
	e.p.DB.Exec(`INSERT INTO nodejs_settings (site_id, created_at, updated_at, nodejs_version, port, app_socket) VALUES (?, '2024-01-01 00:00:00', '2024-01-01 00:00:00', '22', 3100, 1)`, siteID)
	// Autre site, en mode port, sur l'ancien port du premier.
	res, _ := e.p.DB.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'nodejs', 'other.test', '', 'other', 0, 'x', 0, 0)`)
	other, _ := res.LastInsertId()
	e.p.DB.Exec(`INSERT INTO nodejs_settings (site_id, created_at, updated_at, nodejs_version, port, app_socket) VALUES (?, '2024-01-01 00:00:00', '2024-01-01 00:00:00', '22', 3100, 0)`, other)
	e.login(t, "admin", "admin123!")
	_, body := e.get(t, "/site/www.example.test/settings")
	tok := formToken(t, body, "site_nodejs_settings")
	post := func(listen, port string) string {
		_, b := e.postForm(t, "/site/www.example.test/settings", url.Values{"site_nodejs_settings[nodejsVersion]": {"22"}, "site_nodejs_settings[appListen]": {listen},
			"site_nodejs_settings[port]": {port}, "site_nodejs_settings[_token]": {tok}})
		return b
	}
	mode := func() (bool, int, string) {
		var socket bool
		var port int
		var tpl string
		e.p.DB.QueryRow(`SELECT n.app_socket, n.port, s.vhost_template FROM nodejs_settings n JOIN site s ON s.id = n.site_id WHERE s.id = ?`, siteID).Scan(&socket, &port, &tpl)
		return socket, port, tpl
	}
	if b := post("port", "3100"); !strings.Contains(b, "Port is already in use.") || len(changes(fake)) != 0 {
		t.Fatal("ancien port pris par un autre site accepté au passage en mode port")
	}
	post("port", "3999")
	// Le modèle vise la porte dans les deux modes (G-266).
	if socket, port, tpl := mode(); socket || port != 3999 || !strings.Contains(tpl, "proxy_pass http://unix:{{app_socket}};") {
		t.Fatalf("mode port : %v %d %q", socket, port, tpl)
	}
	post("socket", "")
	if socket, port, tpl := mode(); !socket || port != 3999 || !strings.Contains(tpl, "proxy_pass http://unix:{{app_socket}};") {
		t.Fatalf("retour au socket : %v %d %q", socket, port, tpl)
	}
}

// G-387 : carte Node.js d'un site PHP, ouverte au client du site. Choix d'une version : nvm lancé
// sous le compte du site, version enregistrée, audit ; avertissement de suppression affiché une
// fois une version installée ; version hors liste : refusée sans rien lancer ; carte absente
// pour un site qui n'est pas PHP.
func TestPHPSiteNodejsCard(t *testing.T) {
	e := setup(t)
	fake := &system.Fake{}
	e.p.System, e.p.VhostDir, e.p.PHPDir, e.p.ResourcesDir = fake, t.TempDir(), t.TempDir(), "/usr/share/w3panel/resources"
	bob := e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "BBBBBBBBBBBBBBBB")
	siteID := e.seedSite(t)
	e.p.DB.Exec(`UPDATE site SET type = 'php' WHERE id = ?`, siteID)
	e.p.DB.Exec(`INSERT INTO php_settings (site_id, created_at, updated_at, php_version, pool_port, memory_limit, max_execution_time, max_input_time, max_input_vars, post_max_size, upload_max_file_size, additional_configuration)
		VALUES (?, '2024-01-01 00:00:00', '2024-01-01 00:00:00', '8.3', 17000, '512M', '60', '60', '10000', '64M', '64M', '')`, siteID)
	e.p.DB.Exec(`INSERT INTO user_sites (user_id, site_id) VALUES (?, ?)`, bob, siteID)
	e.login(t, "bob", "bob12345!")
	if _, body := e.get(t, "/site/www.example.test/settings"); !regexp.MustCompile(`<option value=""[^>]*selected[^>]*>No Node.js</option>`).MatchString(body) {
		t.Fatalf("option « No Node.js » absente ou non choisie : %q", regexp.MustCompile(`<option value=""[^<]*</option>`).FindAllString(body, -1))
	}
	post := func(version string) *http.Response {
		_, body := e.get(t, "/site/www.example.test/settings")
		m := regexp.MustCompile(`name="site_php_nodejs\[_token\]" value="([^"]+)"`).FindStringSubmatch(body)
		if m == nil {
			t.Fatalf("carte Node.js absente pour le client du site : %q", regexp.MustCompile(`name="([a-z_]+)\[_token\]"|card-title">[^<]*`).FindAllString(body, -1))
		}
		resp, _ := e.postForm(t, "/site/www.example.test/settings", url.Values{"site_php_nodejs[_token]": {m[1]}, "site_php_nodejs[nodejsVersion]": {version}})
		return resp
	}
	if resp := post("24"); resp.StatusCode != 302 {
		t.Fatalf("enregistrement : %d", resp.StatusCode)
	}
	nvm := func() []system.Cmd {
		var out []system.Cmd
		for _, c := range fake.Calls {
			if c.Program == system.ProgBash {
				out = append(out, c)
			}
		}
		return out
	}
	if c := nvm(); len(c) != 1 || c[0].Name != "nvm install" || c[0].As != "example" || c[0].Args[3] != "24" {
		t.Fatalf("nvm : %+v", c)
	}
	var v string
	var n int
	e.p.DB.QueryRow(`SELECT nodejs_version FROM php_settings WHERE site_id = ?`, siteID).Scan(&v)
	e.p.DB.QueryRow(`SELECT COUNT(*) FROM event WHERE event_name = 'SITE_PHP_NODEJS_UPDATE'`).Scan(&n)
	if v != "24" || n != 1 {
		t.Fatalf("base %q, audit %d", v, n)
	}
	if _, body := e.get(t, "/site/www.example.test/settings"); !strings.Contains(body, "deletes ~/.nvm") || !strings.Contains(body, `<option value="24" selected`) {
		t.Fatal("version choisie ou avertissement de suppression absents")
	}
	fake.Calls = nil
	if resp := post("23"); resp.StatusCode == 302 || len(nvm()) != 0 {
		t.Fatalf("version hors liste : %d %+v", resp.StatusCode, nvm())
	}
	e.p.DB.Exec(`UPDATE site SET type = 'static' WHERE id = ?`, siteID)
	if _, body := e.get(t, "/site/www.example.test/settings"); strings.Contains(body, "site_php_nodejs") {
		t.Fatal("carte Node.js sur un site qui n'est pas PHP")
	}
}
