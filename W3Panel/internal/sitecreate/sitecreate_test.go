package sitecreate

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"w3panel/internal/phpfpm"
	"w3panel/internal/secret"
	"w3panel/internal/site"
	"w3panel/internal/siteops"
	"w3panel/internal/stagingname"
	"w3panel/internal/store"
	"w3panel/internal/system"
	"w3panel/internal/vhost"
	"w3panel/internal/waf"
	"w3panel/internal/webaccess"
)

var ctx = context.Background()

const phpTpl = "server {\n  {{server_name}}\n  {{root}}\n  {{ssl_certificate}}\n  fastcgi_pass 127.0.0.1:{{php_fpm_port}};\n  {{varnish_proxy_pass}}\n}\n"

type fixture struct {
	c     *Creator
	fake  *system.Fake
	db    *store.DB
	users map[string]bool
}

func setup(t *testing.T) fixture {
	t.Helper()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	ins := func(name, tpl, root, php, varnish string) {
		var v any
		if varnish != "" {
			v = varnish
		}
		if _, err := db.Exec(`INSERT INTO vhost_template (created_at, updated_at, name, template, root_directory, php_version, varnish_cache_settings, type) VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', ?, ?, ?, ?, ?, 1)`,
			name, tpl, root, php, v); err != nil {
			t.Fatal(err)
		}
	}
	ins("Generic", phpTpl, "", "8.3", "")
	ins("WordPress", phpTpl, "", "8.3", `{"controller":"wordpress","excludes":["^\/wp-admin\/"],"cacheLifetime":"604800"}`)
	ins("Laravel 11", phpTpl, "/public/", "8.3", "")
	ins("Static", "server {\n  {{server_name}}\n  {{root}}\n}\n", "", "", "")
	ins("Nodejs", "server {\n  {{server_name}}\n  proxy_pass http://127.0.0.1:{{app_port}};\n}\n", "", "", "")
	ins("Python", "server {\n  {{server_name}}\n  proxy_pass http://127.0.0.1:{{app_port}};\n}\n", "", "", "")
	ins("ReverseProxy", "server {\n  {{server_name}}\n  proxy_pass {{reverse_proxy_url}};\n}\n", "", "", "")

	res := t.TempDir()
	files := map[string]string{
		"nginx/vhost_template/redirect":                  "server {\n  {{redirect_server_name}}\n  return 301 https://{{redirect_domain}}$request_uri;\n}\n",
		"nginx/vhost_template/redirect-http3":            "server { http3 }\n",
		"etc/logrotate/template":                         "/home/{{user}}/logs/*.log {\n  su {{user}} {{group}}\n}",
		"etc/skel/site-user/.ssh/authorized_keys":        "",
		"etc/skel/site-user/.ssh/config":                 "",
		"etc/skel/nvm/nvm.sh":                            "",
		"page-cache/controller/wordpress/controller.php": "<?php // contrôleur\n",
	}
	for p, c := range files {
		full := filepath.Join(res, p)
		os.MkdirAll(filepath.Dir(full), 0o755)
		os.WriteFile(full, []byte(c), 0o644)
	}
	phpRoot := t.TempDir()
	for _, v := range []string{"8.2", "8.3"} {
		dir := phpfpm.PoolDir(phpRoot, v)
		os.MkdirAll(dir, 0o755)
		os.WriteFile(filepath.Join(dir, "www.conf"), []byte(phpfpm.Build(phpfpm.Pool{Name: "www", Socket: "/run/php/php-fpm.sock", User: "www-data", Group: "www-data", WebUser: "www-data"})), 0o644)
	}
	bin := t.TempDir()
	os.WriteFile(filepath.Join(bin, "python3.11"), nil, 0o755)
	fake := &system.Fake{Responses: map[string]system.FakeResponse{}}
	users := map[string]bool{"root": true}
	cipher, _ := secret.New([]byte("app-secret"))
	ops := &siteops.Ops{DB: db, Run: fake, VhostDir: t.TempDir(), PHPRoot: phpRoot, FPMDir: phpRoot, Cipher: cipher,
		Now: func() time.Time { return time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC) }, PortInUse: func(p int) bool { return p == 9999 }}
	// Dossiers des fichiers au nom des comptes (AM-16) : vides, propres à l'essai.
	sysDirs := []string{filepath.Join(t.TempDir(), "cron.d"), filepath.Join(t.TempDir(), "logrotate.d")}
	for _, d := range sysDirs {
		os.MkdirAll(d, 0o755)
	}
	c := &Creator{Ops: ops, ResourcesDir: res, BinDir: bin, KeyBits: 1024, LookupUser: func(n string) bool { return users[n] }, SystemFileDirs: sysDirs}
	return fixture{c: c, fake: fake, db: db, users: users}
}

func TestApplications(t *testing.T) {
	f := setup(t)
	apps, err := Applications(ctx, f.db)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, a := range apps {
		names = append(names, a.Name)
	}
	if got := strings.Join(names, ","); got != "Generic,Laravel 11,WordPress" {
		t.Fatalf("applications : %s", got)
	}
}

func TestValidate(t *testing.T) {
	f := setup(t)
	f.db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'static', 'www.taken.com', '', 'takenacc', 0, '', 0, 0)`)
	f.users["existing"] = true
	// AM-20 : site au domaine nu (sert aussi www.apex.com) ; domaine du panneau.
	f.db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'static', 'apex.com', '', 'apex', 0, '', 0, 0)`)
	f.db.Exec(`INSERT INTO config ("key", value) VALUES ('custom_domain', 'panel.example.org') ON CONFLICT("key") DO UPDATE SET value = excluded.value`)
	// AM-16 : fichiers déjà présents au nom du compte demandé.
	os.WriteFile(filepath.Join(f.c.SystemFileDirs[0], "mycronsvc"), nil, 0o644)
	os.WriteFile(filepath.Join(f.c.SystemFileDirs[1], "autsvc"), nil, 0o644)
	cases := []struct {
		name  string
		req   Request
		field string
		msg   string
	}{
		{"domaine vide", Request{Type: site.TypeStatic, SiteUser: "siteacc"}, "domainName", "This value should not be blank."},
		{"domaine invalide", Request{Type: site.TypeStatic, DomainName: "exa mple.com", SiteUser: "siteacc"}, "domainName", "This value is not valid."},
		{"suffixe public", Request{Type: site.TypeStatic, DomainName: "co.uk", SiteUser: "siteacc"}, "domainName", "This value is not valid."},
		{"domaine pris", Request{Type: site.TypeStatic, DomainName: "WWW.Taken.com", SiteUser: "siteacc"}, "domainName", "This value already exists."},
		{"www du domaine nu pris", Request{Type: site.TypeStatic, DomainName: "taken.com", SiteUser: "siteacc"}, "domainName", "This value already exists."},
		{"www d'un site au domaine nu", Request{Type: site.TypeStatic, DomainName: "www.apex.com", SiteUser: "siteacc"}, "domainName", "This value already exists."},
		{"domaine du panneau", Request{Type: site.TypeStatic, DomainName: "Panel.Example.org", SiteUser: "siteacc"}, "domainName", "This value already exists."},
		{"compte réservé au paquet", Request{Type: site.TypeStatic, DomainName: "a.com", SiteUser: "WPanel"}, "siteUser", MsgReserved},
		{"compte au nom d'un groupe de W3Panel", Request{Type: site.TypeStatic, DomainName: "a.com", SiteUser: "w3panel-site-owners"}, "siteUser", ""},
		{"compte au nom d'un fichier cron", Request{Type: site.TypeStatic, DomainName: "a.com", SiteUser: "mycronsvc"}, "siteUser", MsgReserved},
		{"compte au nom d'un fichier logrotate", Request{Type: site.TypeStatic, DomainName: "a.com", SiteUser: "autsvc"}, "siteUser", MsgReserved},
		// AE-7 : un groupe à ce nom donnerait des droits au site ; w3panel-root refuse le compte.
		{"compte au nom d'un groupe sudoer", Request{Type: site.TypeStatic, DomainName: "a.com", SiteUser: "Incus-Admin"}, "siteUser", MsgReserved},
		{"compte au nom du groupe de docker", Request{Type: site.TypeStatic, DomainName: "a.com", SiteUser: "docker"}, "siteUser", MsgReserved},
		// LP-AUDIT-191 : « clamav », compte de l'antivirus installé à la demande.
		{"compte de l'antivirus", Request{Type: site.TypeStatic, DomainName: "clam.av", SiteUser: "clamav"}, "siteUser", MsgReserved},
		// G-341, G-357 : compte obligatoire, choisi librement, 6 à 12 caractères.
		{"compte absent", Request{Type: site.TypeStatic, DomainName: "a.com"}, "siteUser", "This value should not be blank."},
		{"compte de 13 caractères", Request{Type: site.TypeStatic, DomainName: "a.com", SiteUser: "abcdefghijklm"}, "siteUser", "This value is too long. It should have 12 characters or less."},
		{"compte de 5 caractères", Request{Type: site.TypeStatic, DomainName: "a.com", SiteUser: "abcde"}, "siteUser", "This value is too short. It should have 6 characters or more."},
		{"préfixe réservé aux Staging (G-451)", Request{Type: site.TypeStatic, DomainName: "a.com", SiteUser: "Staging-abc"}, "siteUser", stagingname.MsgReserved},
		{"groupe de hidepid", Request{Type: site.TypeStatic, DomainName: "a.com", SiteUser: "w3proc"}, "siteUser", MsgReserved},
		{"compte au nom du groupe des comptes gérés", Request{Type: site.TypeStatic, DomainName: "a.com", SiteUser: "w3panel-sites"}, "siteUser", ""},
		{"utilisateur système existant", Request{Type: site.TypeStatic, DomainName: "a.com", SiteUser: "Existing"}, "siteUser", "This value already exists."},
		{"utilisateur d'un site", Request{Type: site.TypeStatic, DomainName: "a.com", SiteUser: "takenacc"}, "siteUser", "This value already exists."},
		{"utilisateur invalide", Request{Type: site.TypeStatic, DomainName: "a.com", SiteUser: "1abcdef"}, "siteUser", "This value is not valid."},
		{"version PHP absente", Request{Type: site.TypePHP, Application: "Generic", DomainName: "a.com", SiteUser: "siteacc", PHPVersion: "7.4"}, "phpVersion", "The selected choice is invalid."},
		{"application réservée", Request{Type: site.TypePHP, Application: "Static", DomainName: "a.com", SiteUser: "siteacc", PHPVersion: "8.3"}, "application", "The selected choice is invalid."},
		{"version Node.js", Request{Type: site.TypeNodejs, DomainName: "a.com", SiteUser: "siteacc", AppVersion: "11", AppPort: 3000}, "nodejsVersion", "The selected choice is invalid."},
		{"port occupé", Request{Type: site.TypeNodejs, DomainName: "a.com", SiteUser: "siteacc", AppVersion: "22", AppPort: 9999}, "port", "Port is already in use."},
		{"version Python", Request{Type: site.TypePython, DomainName: "a.com", SiteUser: "siteacc", AppVersion: "2.7", AppPort: 8090}, "pythonVersion", "The selected choice is invalid."},
		{"URL du reverse proxy", Request{Type: site.TypeReverseProxy, DomainName: "a.com", SiteUser: "siteacc", ReverseProxyURL: "http://x;\ninclude /etc/passwd"}, "reverseProxyUrl", ""},
	}
	for _, tc := range cases {
		v, err := f.c.Validate(ctx, &tc.req)
		if err != nil {
			t.Fatal(err)
		}
		msgs := v[tc.field]
		if len(msgs) == 0 || (tc.msg != "" && msgs[0] != tc.msg) {
			t.Errorf("%s : %v", tc.name, v)
		}
		if len(v) != 1 {
			t.Errorf("%s : autres violations inattendues %v", tc.name, v)
		}
	}
	// AM-20 : panneau sur « www.<domaine> » : le site au domaine nu, qui servirait aussi ce nom,
	// est refusé ; un autre sous-domaine reste permis.
	f.db.Exec(`UPDATE config SET value = 'www.shop.org' WHERE "key" = 'custom_domain'`)
	bare := Request{Type: site.TypeStatic, DomainName: "shop.org", SiteUser: "siteacc"}
	if v, err := f.c.Validate(ctx, &bare); err != nil || len(v["domainName"]) != 1 {
		t.Errorf("domaine nu dont le www est celui du panneau : %v %v", v, err)
	}
	other := Request{Type: site.TypeStatic, DomainName: "blog.shop.org", SiteUser: "siteacc"}
	if v, err := f.c.Validate(ctx, &other); err != nil || len(v) != 0 {
		t.Errorf("autre sous-domaine refusé : %v %v", v, err)
	}
	ok := Request{Type: site.TypePHP, Application: "Generic", DomainName: " Example.COM ", SiteUser: "Example1", PHPVersion: "8.3"}
	if v, err := f.c.Validate(ctx, &ok); err != nil || len(v) != 0 {
		t.Fatalf("demande valide refusée : %v %v", v, err)
	}
	if ok.DomainName != "example.com" || ok.SiteUser != "example1" {
		t.Fatalf("minuscules : %+v", ok)
	}
	// Version installée mais retirée de la création des sites (Réglages > PHP, G-059).
	f.db.Exec(`INSERT INTO config ("key", value) VALUES ('php_versions_disabled', '8.3')`)
	off := Request{Type: site.TypePHP, Application: "Generic", DomainName: "b.com", SiteUser: "offsite", PHPVersion: "8.3"}
	if v, err := f.c.Validate(ctx, &off); err != nil || len(v["phpVersion"]) != 1 {
		t.Fatalf("version non proposée acceptée : %v %v", v, err)
	}
}

func TestCreatePHPSiteWithVarnish(t *testing.T) {
	f := setup(t)
	r := &Request{Type: site.TypePHP, Application: "WordPress", DomainName: "example.com", SiteUser: "exmplsite", PHPVersion: "8.3"}
	if v, err := f.c.Validate(ctx, r); err != nil || len(v) > 0 {
		t.Fatalf("%v %v", v, err)
	}
	id, err := f.c.Create(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	calls := f.fake.Calls
	// AE-7 : le nom seulement ; dossier, squelette, interpréteur et groupes sont fixés par
	// w3panel-root.
	if calls[0].Program != system.ProgRoot || calls[0].As != system.AsRoot || strings.Join(calls[0].Args, " ") != "account add-site exmplsite" {
		t.Fatalf("useradd : %+v", calls[0])
	}
	// G-216 (LP-AUDIT-003) : aucun mot de passe posé sur le compte du site (verrouillé).
	for _, c := range calls {
		if c.Name == "chpasswd" || strings.Join(c.Args, " ") == "account password exmplsite" {
			t.Fatalf("mot de passe posé sur le compte du site : %+v", c)
		}
	}
	// nginx n'entre plus dans le groupe du site (lot 1 de todo_compte-unique-par-site.md) :
	// avant, « account web-group » suivait la création du compte, et nginx lisait et écrivait
	// tout le site.
	for _, c := range calls {
		if c.Program == system.ProgRoot && len(c.Args) > 1 && c.Args[1] == "web-group" {
			t.Fatalf("nginx mis dans le groupe du site : %+v", c)
		}
	}
	// LP-AUDIT-184 : limites par défaut posées sur la tranche utilisateur dès la création.
	if strings.Join(calls[1].Args, " ") != "account site-limits exmplsite 1024 100 200" {
		t.Fatalf("limites de la tranche : %+v", calls[1])
	}
	calls = append(calls[:1:1], calls[2:]...)
	// Journaux nginx hors du dossier personnel (AC-1) : dossier root:exmplsite 0750, puis lien
	// ~/logs/nginx créé par l'utilisateur (il ne peut que le casser).
	if calls[1].Program != system.ProgRoot || calls[1].As != system.AsRoot || strings.Join(calls[1].Args, " ") != "file mkdir /var/log/w3panel/nginx/exmplsite" {
		t.Fatalf("dossier des journaux nginx : %+v", calls[1])
	}
	for i, name := range system.SiteNginxLogFiles {
		c := calls[2+i]
		if c.Program != system.ProgRoot || c.As != system.AsRoot || strings.Join(c.Args, " ") != "file write /var/log/w3panel/nginx/exmplsite/"+name || len(c.Stdin) != 0 {
			t.Fatalf("journal %s créé d'avance, lisible par le site : %+v", name, c)
		}
	}
	if calls[4].Program != system.ProgLn || calls[4].As != "exmplsite" || strings.Join(calls[4].Args, " ") != "-sfn -- /var/log/w3panel/nginx/exmplsite /home/exmplsite/logs/nginx" {
		t.Fatalf("lien des journaux : %+v", calls[4])
	}
	byPath := map[string]system.WrittenFile{}
	for _, w := range system.WrittenFiles(calls) {
		byPath[w.Path] = w
	}
	check := func(path, as, mode, want string) {
		t.Helper()
		w, ok := byPath[path]
		if !ok {
			t.Fatalf("%s non écrit ; écrits : %v", path, keys(byPath))
		}
		// En root (AE-7, lot 3) : « w3panel-root file write », qui fixe lui-même le mode et le
		// propriétaire (rootop : TestFileModes) ; sous un compte de site : install -m <mode>.
		if as == system.AsRoot {
			if op, _, ok := system.RootFile(w.Install); !ok || op != "write" {
				t.Errorf("%s : écrit en root sans w3panel-root (%+v)", path, w.Install)
			}
		} else if w.Install.As != as || w.Install.Args[2] != mode {
			t.Errorf("%s : identité %s, mode %s", path, w.Install.As, w.Install.Args[2])
		}
		if want != "" && !strings.Contains(string(w.Content), want) {
			t.Errorf("%s : contenu %q", path, w.Content)
		}
	}
	check("/home/exmplsite/htdocs/example.com/index.php", "exmplsite", "640", "echo 'Hello World :-)';")
	check("/etc/logrotate.d/exmplsite", system.AsRoot, "644", "su exmplsite exmplsite")
	// Certificat, pool et vhost (G-358 : fichiers au nom du compte).
	check("/etc/nginx/ssl-certificates/exmplsite.key", system.AsRoot, "600", "-----BEGIN PRIVATE KEY-----")
	check("/etc/nginx/ssl-certificates/exmplsite.crt", system.AsRoot, "644", "-----BEGIN CERTIFICATE-----")
	check(phpfpm.PoolFile(f.c.Ops.PHPRoot, "8.3", "exmplsite"), system.AsRoot, "644", "listen = /run/php/w3panel-exmplsite-8.3.sock\nlisten.owner = www-data\nlisten.group = www-data\nlisten.mode = 0660\nuser = exmplsite")
	// Cache de pages (todo_cache-nginx.md) : contrôleur et réglages écrits sous l'identité du site,
	// cache coupé, ligne en base avec le jeton écrit dans le fichier.
	check("/home/exmplsite/.wpanel-cache/settings.json", "exmplsite", "640", "")
	check("/home/exmplsite/.wpanel-cache/controller.php", "exmplsite", "640", "contrôleur")
	check(f.c.Ops.VhostFile("exmplsite"), system.AsRoot, "644", "server_name example.com;")

	settings := string(byPath["/home/exmplsite/.wpanel-cache/settings.json"].Content)
	var token string
	var enabled bool
	f.db.QueryRow(`SELECT c.purge_token, c.enabled FROM w3panel_site_page_cache c JOIN site s ON s.id = c.site_id WHERE s.domain_name = 'example.com'`).Scan(&token, &enabled)
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(token) || enabled || !strings.Contains(settings, "\"purgeToken\": \""+token+"\"") ||
		!strings.Contains(settings, "\"enabled\": false") || !strings.Contains(settings, "\"domain\": \"example.com\"") || !strings.Contains(settings, "\"cacheLifetime\": \"604800\"") ||
		!strings.Contains(settings, "\"excludes\": [\n        \"^/wp-admin/\"\n    ]") {
		t.Fatalf("réglages du cache : jeton %q, actif %v\n%s", token, enabled, settings)
	}
	if _, ok := byPath["/home/exmplsite/.varnish-cache/settings.json"]; ok {
		t.Error("ancienne structure Varnish écrite")
	}
	// Le vhost vise le certificat écrit (G-358 : fichiers au nom du compte).
	vhostText := string(byPath[f.c.Ops.VhostFile("exmplsite")].Content)
	if !strings.Contains(vhostText, "server_name www.example.com;\n  return 301 https://example.com$request_uri;") || !strings.Contains(vhostText, "root /home/exmplsite/htdocs/example.com;") ||
		!strings.Contains(vhostText, "ssl_certificate /etc/nginx/ssl-certificates/exmplsite.crt;") {
		t.Fatalf("vhost :\n%s", vhostText)
	}
	names := strings.Join(f.fake.Names(), " | ")
	// PHP-FPM du site dans son propre service (G-268), avec ses limites (G-358 : fichiers au nom
	// du compte).
	for _, want := range []string{"systemctl reload w3panel-php-fpm@8.3-exmplsite.service", "limites de w3panel-php-fpm@8.3-exmplsite.service", "nginx -t", "systemctl reload nginx", "chmod"} {
		if !strings.Contains(names, want) {
			t.Errorf("commande %q absente : %s", want, names)
		}
	}
	for _, c := range calls {
		if c.Program == system.ProgChmod && c.As != "exmplsite" {
			t.Errorf("chmod hors de l'identité du site : %+v", c)
		}
	}
	// Modes : 640 et 750 (plus de « chmod -R 770 », qui rendait tous les fichiers exécutables et
	// inscriptibles par le groupe) ; puis accès de nginx par ACL, sous le compte du site, site
	// strict, racine web seule ; le tout après le dernier rechargement de nginx.
	var chmod, access *system.Cmd
	for i, c := range calls {
		switch {
		case c.Program == system.ProgChmod && len(c.Args) > 0 && c.Args[0] == "-R":
			chmod = &calls[i]
		case c.Name == "accès de nginx par ACL":
			access = &calls[i]
		}
	}
	if chmod == nil || strings.Join(chmod.Args, " ") != "-R u=rwX,g=rX,o= -- /home/exmplsite" {
		t.Fatalf("modes du site : %+v", chmod)
	}
	if access == nil || access.As != "exmplsite" || access.Program != system.ProgBash || strings.Join(access.Args[2:], " ") != "w3panel-web-access www-data /home/exmplsite 1 htdocs/example.com" {
		t.Fatalf("accès de nginx : %+v", access)
	}
	for _, c := range calls {
		for _, a := range c.Args {
			if a == "770" || a == "660" || a == "777" {
				t.Errorf("mode ouvert au groupe ou à tous : %s %v", c.Name, c.Args)
			}
		}
	}

	var typ, root, app, tpl string
	var pw *string
	var varnish bool
	var phpID, certID int64
	if err := f.db.QueryRow(`SELECT type, root_directory, application, vhost_template, user_password, varnish_cache, php_settings_id, certificate_id FROM site WHERE id = ?`, id).
		Scan(&typ, &root, &app, &tpl, &pw, &varnish, &phpID, &certID); err != nil {
		t.Fatal(err)
	}
	if typ != "php" || root != "example.com" || app != "WordPress" || pw != nil || !varnish {
		t.Fatalf("site : %s %s %s %v %v", typ, root, app, pw, varnish)
	}
	if strings.Contains(tpl, "{{server_name}}") || !strings.Contains(tpl, "{{root}}") {
		t.Fatalf("rendu partiel attendu (noms seulement) :\n%s", tpl)
	}
	var port int
	var add string
	f.db.QueryRow(`SELECT pool_port, additional_configuration FROM php_settings WHERE id = ? AND site_id = ?`, phpID, id).Scan(&port, &add)
	if port != 0 || add != "date.timezone=UTC;\ndisplay_errors=off;" { // plus de port : socket Unix (AC-3)
		t.Fatalf("php_settings : %d %q", port, add)
	}
	var certPEM, ctype string
	var def bool
	f.db.QueryRow(`SELECT certificate, type, default_certificate FROM certificate WHERE id = ? AND site_id = ?`, certID, id).Scan(&certPEM, &ctype, &def)
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil || ctype != "1" || !def {
		t.Fatalf("certificat : %q %v", ctype, def)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if cert.Subject.CommonName != "example.com" || strings.Join(cert.DNSNames, ",") != "example.com,www.example.com" {
		t.Fatalf("certificat : %s %v", cert.Subject.CommonName, cert.DNSNames)
	}
}

func keys(m map[string]system.WrittenFile) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestCreateTemplateRootDirectory(t *testing.T) {
	f := setup(t)
	r := &Request{Type: site.TypePHP, Application: "Laravel 11", DomainName: "app.example.com", SiteUser: "appsite", PHPVersion: "8.2"}
	id, err := f.c.Create(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	var root, tpl string
	f.db.QueryRow(`SELECT root_directory, vhost_template FROM site WHERE id = ?`, id).Scan(&root, &tpl)
	if root != "app.example.com/public" {
		t.Fatalf("racine : %q", root)
	}
	if strings.Contains(tpl, "redirect_domain") || strings.Contains(tpl, "return 301") {
		t.Fatalf("sous-domaine : pas de bloc de redirection attendu :\n%s", tpl)
	}
}

func TestCreateNodejsSite(t *testing.T) {
	f := setup(t)
	r := &Request{Type: site.TypeNodejs, DomainName: "www.node.dev", SiteUser: "nodesite", AppVersion: "22", AppPort: 3000}
	id, err := f.c.Create(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	var cp, nvm *system.Cmd
	for i, c := range f.fake.Calls {
		switch c.Program {
		case system.ProgCp:
			cp = &f.fake.Calls[i]
		case system.ProgBash:
			if c.Name == "nvm install" {
				nvm = &f.fake.Calls[i]
			}
		}
	}
	if cp == nil || cp.As != "nodesite" || cp.Args[len(cp.Args)-1] != "/home/nodesite/.nvm" {
		t.Fatalf("copie de nvm : %+v", cp)
	}
	if nvm == nil || nvm.As != "nodesite" || nvm.Args[len(nvm.Args)-1] != "22" || nvm.Timeout != 180*time.Second {
		t.Fatalf("nvm : %+v", nvm)
	}
	var port int
	var version, app string
	f.db.QueryRow(`SELECT n.port, n.nodejs_version, s.application FROM site s JOIN nodejs_settings n ON n.id = s.nodejs_settings_id WHERE s.id = ?`, id).Scan(&port, &version, &app)
	if port != 3000 || version != "22" || app != "Nodejs" {
		t.Fatalf("nodejs_settings : %d %s %s", port, version, app)
	}
	// Port désormais réservé en base.
	r2 := &Request{Type: site.TypeNodejs, DomainName: "other.dev", SiteUser: "othersite", AppVersion: "22", AppPort: 3000}
	if v, _ := f.c.Validate(ctx, r2); len(v["port"]) == 0 {
		t.Fatalf("port déjà attribué accepté : %v", v)
	}
}

// Socket Unix par défaut des applications (G-214, AG-05) : dossier du socket créé sous le
// compte, porte tenue par root activée (G-217) et vhost vers elle, jamais vers le socket du
// site ; aucun port réservé (deux sites en socket, port 0). Mode port demandé (G-266,
// LP-AUDIT-151) : porte du mode port, avec le fichier du port, et vhost vers la porte aussi,
// jamais vers 127.0.0.1:<port> ; pas de dossier du socket.
func TestCreateAppSiteListensOnSocket(t *testing.T) {
	f := setup(t)
	for _, r := range []*Request{
		{Type: site.TypePython, DomainName: "s1.dev", SiteUser: "sockpy1", AppVersion: "3.11", AppSocket: true, AppPort: 9999},
		{Type: site.TypeNodejs, DomainName: "s2.dev", SiteUser: "socknode2", AppVersion: "22", AppSocket: true},
		{Type: site.TypePython, DomainName: "p1.dev", SiteUser: "portpy1", AppVersion: "3.11", AppPort: 8095},
	} {
		if _, err := f.c.Create(ctx, r); err != nil {
			t.Fatalf("%s : %v", r.DomainName, err)
		}
	}
	for _, c := range []struct{ domain, user, proxy, tpl string }{
		{"s1.dev", "sockpy1", "proxy_pass http://unix:/run/w3panel-app/sockpy1.sock;", "proxy_pass http://unix:{{app_socket}};"},
		{"s2.dev", "socknode2", "proxy_pass http://unix:/run/w3panel-app/socknode2.sock;", "proxy_pass http://unix:{{app_socket}};"},
		{"p1.dev", "portpy1", "proxy_pass http://unix:/run/w3panel-app/portpy1.sock;", "proxy_pass http://unix:{{app_socket}};"},
	} {
		// Vhost au nom du compte (G-358 : fichiers au nom du compte).
		w, ok := system.Written(f.fake.Calls, f.c.Ops.VhostFile(c.user))
		if !ok || !strings.Contains(string(w.Content), c.proxy) {
			t.Errorf("%s : vhost sans %q", c.domain, c.proxy)
		}
		var tpl string
		f.db.QueryRow(`SELECT vhost_template FROM site WHERE domain_name = ?`, c.domain).Scan(&tpl)
		if !strings.Contains(tpl, c.tpl) || strings.Contains(tpl, "{{app_port}}") {
			t.Errorf("%s : modèle enregistré sans %q", c.domain, c.tpl)
		}
		mkdir := false
		for _, cmd := range f.fake.Calls {
			mkdir = mkdir || (cmd.Program == system.ProgInstall && cmd.As == c.user && cmd.Args[len(cmd.Args)-1] == "/home/"+c.user+"/run")
		}
		if mkdir != (c.user != "portpy1") {
			t.Errorf("%s : dossier du socket créé %v", c.domain, mkdir)
		}
		// Porte du mode activée avant l'écriture du vhost qui la vise.
		unit := "w3panel-app@" + c.user + ".socket"
		if c.user == "portpy1" {
			unit = "w3panel-app-port@portpy1.socket"
		}
		door, vhostAt := -1, -1
		for i, cmd := range f.fake.Calls {
			if cmd.Program == system.ProgRoot && strings.Join(cmd.Args, " ") == "service enable-now "+unit {
				door = i
			}
			if vhostAt < 0 && cmd.Program == system.ProgRoot && strings.Join(cmd.Args, " ") == "file write "+f.c.Ops.VhostFile(c.user) {
				vhostAt = i
			}
		}
		if door < 0 || vhostAt < 0 || door > vhostAt {
			t.Errorf("%s : porte à l'appel %d, vhost à l'appel %d", c.domain, door, vhostAt)
		}
	}
	if w, ok := system.Written(f.fake.Calls, site.AppPortFile("portpy1")); !ok || string(w.Content) != "APP_PORT=8095\n" {
		t.Errorf("p1.dev : fichier du port %q", w.Content)
	}
	var socketPorts, portSites int
	f.db.QueryRow(`SELECT (SELECT COUNT(*) FROM python_settings WHERE app_socket = 1 AND port = 0) + (SELECT COUNT(*) FROM nodejs_settings WHERE app_socket = 1 AND port = 0)`).Scan(&socketPorts)
	f.db.QueryRow(`SELECT COUNT(*) FROM python_settings WHERE app_socket = 0 AND port = 8095`).Scan(&portSites)
	if socketPorts != 2 || portSites != 1 {
		t.Fatalf("réglages : %d site(s) en socket sans port, %d en mode port", socketPorts, portSites)
	}
}

// Proxy inverse vers un nom d'hôte créé directement sous la forme résolue à chaque requête
// (G-218, LP-AUDIT-006), avec les serveurs DNS de la machine ; vers une adresse IP : forme
// statique. Le modèle enregistré garde {{reverse_proxy_url}}.
func TestCreateReverseProxyToHostname(t *testing.T) {
	f := setup(t)
	shipped, err := os.ReadFile("../../resources/vhost-templates/reverseproxy/ReverseProxy")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Exec(`UPDATE vhost_template SET template = ? WHERE name = ?`, string(shipped), TemplateReverseProxy); err != nil {
		t.Fatal(err)
	}
	f.c.Ops.Resolvers = func() []string { return []string{"127.0.0.53"} }
	for domain, c := range map[string][2]string{
		"name.dev": {"https://app.example.org/api/", "resolver 127.0.0.53 valid=30s;\n    proxy_pass https://app.example.org/api$request_uri;"},
		"ip.dev":   {"http://127.0.0.1:8000", "    proxy_pass http://127.0.0.1:8000;"},
	} {
		user := strings.TrimSuffix(domain, ".dev") + "user"
		if _, err := f.c.Create(ctx, &Request{Type: site.TypeReverseProxy, DomainName: domain, SiteUser: user, ReverseProxyURL: c[0]}); err != nil {
			t.Fatalf("%s : %v", domain, err)
		}
		// Vhost au nom du compte (G-358 : fichiers au nom du compte).
		w, ok := system.Written(f.fake.Calls, f.c.Ops.VhostFile(user))
		if !ok || !strings.Contains(string(w.Content), c[1]) || strings.Contains(string(w.Content), "resolver ") != (domain == "name.dev") {
			t.Errorf("%s : vhost sans %q :\n%s", domain, c[1], w.Content)
		}
		var tpl string
		f.db.QueryRow(`SELECT vhost_template FROM site WHERE domain_name = ?`, domain).Scan(&tpl)
		if !strings.Contains(tpl, "proxy_pass {{reverse_proxy_url}};") {
			t.Errorf("%s : modèle enregistré sans la variable", domain)
		}
	}
}

// Création en socket annulée (nginx refuse le vhost) : la porte activée est arrêtée avant la
// suppression du compte sous lequel son relais tourne (G-217).
func TestCreateSocketSiteRollbackStopsDoor(t *testing.T) {
	f := setup(t)
	f.fake.Responses["nginx -t"] = system.FakeResponse{Err: errors.New("nginx: refus")}
	if _, err := f.c.Create(ctx, &Request{Type: site.TypePython, DomainName: "s9.dev", SiteUser: "sock9site", AppVersion: "3.11", AppSocket: true}); err == nil {
		t.Fatal("erreur attendue")
	}
	stop, userdel := -1, -1
	for i, cmd := range f.fake.Calls {
		switch strings.Join(cmd.Args, " ") {
		case "service disable-now w3panel-app@sock9site.socket":
			stop = i
		case "account delete-home sock9site":
			userdel = i
		}
	}
	if stop < 0 || userdel < 0 || stop > userdel {
		t.Fatalf("porte arrêtée à l'appel %d, compte supprimé à l'appel %d", stop, userdel)
	}
}

// Règle commune du mode à la création (panneau, API, wpanelctl) : socket par défaut, port si
// seul appPort est donné (scripts écrits avant G-214), valeur inconnue refusée.
func TestAppListen(t *testing.T) {
	for _, c := range []struct {
		listen            string
		portGiven, socket bool
		ok                bool
	}{
		{"", false, true, true}, {"", true, false, true}, {"socket", true, true, true}, {" port ", false, false, true}, {"tcp", false, false, false},
	} {
		if socket, ok := AppListen(c.listen, c.portGiven); socket != c.socket || ok != c.ok {
			t.Errorf("%q %v : %v %v", c.listen, c.portGiven, socket, ok)
		}
	}
}

func TestCreatePythonAndReverseProxy(t *testing.T) {
	f := setup(t)
	if _, err := f.c.Create(ctx, &Request{Type: site.TypePython, DomainName: "py.dev", SiteUser: "pysite", AppVersion: "3.11", AppPort: 8090}); err != nil {
		t.Fatal(err)
	}
	w, ok := system.Written(f.fake.Calls, "/home/pysite/.python_version")
	if !ok || w.Install.As != "pysite" || string(w.Content) != "alias python='/usr/bin/python3.11'\n" {
		t.Fatal(".python_version non écrit comme attendu")
	}
	id, err := f.c.Create(ctx, &Request{Type: site.TypeReverseProxy, DomainName: "proxy.dev", SiteUser: "proxysite", ReverseProxyURL: "http://127.0.0.1:8000"})
	if err != nil {
		t.Fatal(err)
	}
	var url, typ string
	f.db.QueryRow(`SELECT reverse_proxy_url, type FROM site WHERE id = ?`, id).Scan(&url, &typ)
	if url != "http://127.0.0.1:8000" || typ != "reverse-proxy" {
		t.Fatalf("site : %s %s", url, typ)
	}
}

func TestCreateRollsBackOnNginxFailure(t *testing.T) {
	f := setup(t)
	f.fake.Responses["nginx -t"] = system.FakeResponse{Err: &system.Error{Name: "nginx -t", Code: 1, Stderr: "emerg"}}
	_, err := f.c.Create(ctx, &Request{Type: site.TypePHP, Application: "Generic", DomainName: "fail.dev", SiteUser: "failsite", PHPVersion: "8.3"})
	var se *system.Error
	if !errors.As(err, &se) {
		t.Fatalf("erreur attendue de nginx : %v", err)
	}
	var n int
	f.db.QueryRow(`SELECT COUNT(*) FROM site`).Scan(&n)
	if n != 0 {
		t.Fatal("site enregistré malgré l'échec")
	}
	names := f.fake.Names()
	i := indexOf(names, "nginx -t")
	undo := strings.Join(names[i+1:], " | ")
	// Le premier « rm » vient d'ApplyVhost (vhost refusé, aucun ancien fichier : retiré).
	// Pool : service du site arrêté (disable --now), pool retiré (G-268), puis unité propre au
	// site et fichier principal (todo_sites-autonomes.md, G-342). Unité, pool, vhost et certificat
	// au nom du compte (G-358 : fichiers au nom du compte).
	want := []string{"rm", "rm", "systemctl reload nginx", "systemctl disable --now", "rm", "unité w3panel-php-fpm@8.3-failsite.service", "rm", "rm", "rm", "rm", "limites retirées de failsite", "userdel failsite", "groupdel failsite"}
	if undo != strings.Join(want, " | ") {
		t.Fatalf("annulation :\n%s", undo)
	}
	var removed []string
	for _, c := range f.fake.Calls[i+1:] {
		if op, paths, ok := system.RootFile(c); ok && op == "remove" {
			removed = append(removed, paths[0])
		}
	}
	wantRemoved := []string{f.c.Ops.VhostFile("failsite"), f.c.Ops.VhostFile("failsite"), phpfpm.PoolFile(f.c.Ops.PHPRoot, "8.3", "failsite"),
		"/etc/nginx/ssl-certificates/failsite.crt", "/etc/nginx/ssl-certificates/failsite.key", "/etc/logrotate.d/failsite",
		"/var/log/w3panel/nginx/failsite"} // journaux nginx hors du dossier personnel (AC-1)
	if strings.Join(removed, ",") != strings.Join(wantRemoved, ",") {
		t.Fatalf("fichiers retirés : %v", removed)
	}
	// Groupe supprimé après l'utilisateur : nginx en est membre, userdel le garderait (VM de test).
	userdel, groupdel := f.fake.Calls[len(f.fake.Calls)-2], f.fake.Calls[len(f.fake.Calls)-1]
	if strings.Join(userdel.Args, " ") != "account delete-home failsite" || groupdel.Program != system.ProgRoot || strings.Join(groupdel.Args, " ") != "account group-delete failsite" {
		t.Fatalf("userdel puis groupdel : %v %v", userdel.Args, groupdel.Args)
	}
}

func TestCreateRollsBackEarlyFailure(t *testing.T) {
	f := setup(t)
	f.fake.Responses["mkdir"] = system.FakeResponse{Err: errors.New("mkdir: échec")}
	if _, err := f.c.Create(ctx, &Request{Type: site.TypeStatic, DomainName: "s.dev", SiteUser: "static-user"}); err == nil {
		t.Fatal("erreur attendue")
	}
	if got := strings.Join(f.fake.Names(), " | "); got != "useradd static-user | limites de static-user | mkdir | limites retirées de static-user | userdel static-user | groupdel static-user" {
		t.Fatalf("commandes : %s", got)
	}
}

// Système de fichiers qui refuse les ACL (ZFS sans acltype=posixacl ; code 3 du fichier témoin
// du script) : le site est créé quand même. nginx entre alors dans son groupe, où il ne trouve
// que la lecture (640 et 750), et nginx est rechargé pour que ses processus prennent ce groupe.
func TestCreateFallsBackToGroupWithoutACL(t *testing.T) {
	refused := &system.Error{Name: "accès de nginx par ACL", Code: webaccess.CodeACLUnsupported, Stderr: "setfacl: Operation not supported"}
	f := setup(t)
	f.fake.Responses["accès de nginx par ACL"] = system.FakeResponse{Err: refused}
	if _, err := f.c.Create(ctx, &Request{Type: site.TypeStatic, DomainName: "s.dev", SiteUser: "static-user"}); err != nil {
		t.Fatal(err)
	}
	names := f.fake.Names()
	acl, group := slices.Index(names, "accès de nginx par ACL"), slices.Index(names, "usermod www-data")
	if acl < 0 || group < acl || group+1 >= len(names) || names[group+1] != "systemctl reload nginx" {
		t.Fatalf("repli sur le groupe : %v", names)
	}
	if c := f.fake.Calls[group]; strings.Join(c.Args, " ") != "account web-group static-user" {
		t.Fatalf("groupe : %+v", c)
	}
	// Le repli lui-même en échec : la création échoue et se défait.
	g := setup(t)
	g.fake.Responses["accès de nginx par ACL"] = system.FakeResponse{Err: refused}
	g.fake.Responses["usermod www-data"] = system.FakeResponse{Err: errors.New("usermod: échec")}
	if _, err := g.c.Create(ctx, &Request{Type: site.TypeStatic, DomainName: "s.dev", SiteUser: "static-user"}); err == nil {
		t.Fatal("erreur attendue")
	}
	if n := g.fake.Names(); !slices.Contains(n, "userdel static-user") {
		t.Fatalf("création non défaite : %v", n)
	}
}

// G-260 (LP-AUDIT-154) : toute autre erreur de la pose des ACL (délai dépassé, échec du script
// après le fichier témoin) fait échouer la création, qui se défait, sans aucun repli sur le
// groupe : plus de site dans l'ancien modèle à cause d'un incident passager.
func TestCreateFailsOnOtherACLErrors(t *testing.T) {
	for name, err := range map[string]error{
		"délai dépassé":     &system.Error{Name: "accès de nginx par ACL", Code: -1, TimedOut: true},
		"script en échec":   &system.Error{Name: "accès de nginx par ACL", Code: 1, Stderr: "find: échec"},
		"code 3 au délai":   &system.Error{Name: "accès de nginx par ACL", Code: webaccess.CodeACLUnsupported, TimedOut: true},
		"erreur du lanceur": errors.New("sudo: échec"),
	} {
		f := setup(t)
		f.fake.Responses["accès de nginx par ACL"] = system.FakeResponse{Err: err}
		if _, cerr := f.c.Create(ctx, &Request{Type: site.TypeStatic, DomainName: "s.dev", SiteUser: "static-user"}); cerr == nil {
			t.Errorf("%s : création réussie", name)
			continue
		}
		names := f.fake.Names()
		if slices.Contains(names, "usermod www-data") {
			t.Errorf("%s : repli sur le groupe : %v", name, names)
		}
		if !slices.Contains(names, "userdel static-user") {
			t.Errorf("%s : création non défaite : %v", name, names)
		}
	}
}

func TestTemplateNotFound(t *testing.T) {
	f := setup(t)
	f.db.Exec(`DELETE FROM vhost_template WHERE name = 'Static'`)
	_, err := f.c.Create(ctx, &Request{Type: site.TypeStatic, DomainName: "s.dev", SiteUser: "staticuser"})
	if err == nil || err.Error() != `Vhost template "Static" not found.` || len(f.fake.Calls) != 0 {
		t.Fatalf("%v, %d commandes", err, len(f.fake.Calls))
	}
}

func indexOf(list []string, v string) int {
	for i, x := range list {
		if x == v {
			return i
		}
	}
	return -1
}

// Les ressources livrées avec le panneau contiennent ce que la création lit.
func TestPackagedResources(t *testing.T) {
	root := filepath.Join("..", "..", "resources")
	for _, p := range []string{"nginx/vhost_template/redirect", "nginx/vhost_template/redirect-http3", "etc/logrotate/template",
		"etc/skel/site-user/.ssh/authorized_keys", "etc/skel/nvm/nvm.sh", "page-cache/controller/wordpress/controller.php", "page-cache/controller/generic/controller.php"} {
		if _, err := os.Stat(filepath.Join(root, p)); err != nil {
			t.Error(err)
		}
	}
	lr, _ := os.ReadFile(filepath.Join(root, "etc/logrotate/template"))
	if !strings.Contains(string(lr), "{{user}}") {
		t.Error("gabarit logrotate sans {{user}}")
	}
}

// TestLogrotateTemplateNeverRootInHome : les journaux du dossier personnel sont tournés sous
// l'identité du site ; seuls ceux de nginx, hors du dossier personnel, le sont en root
// (audit AC-1 : logrotate en root dans un dossier modifiable par le site suit ses liens).
func TestLogrotateTemplateNeverRootInHome(t *testing.T) {
	b, err := os.ReadFile("../../resources/etc/logrotate/template")
	if err != nil {
		t.Fatal(err)
	}
	blocks := strings.Split(string(b), "\n}\n")
	var home, nginx string
	for _, blk := range blocks {
		switch {
		case strings.Contains(blk, "/home/{{user}}/"):
			home = blk
		case strings.Contains(blk, "/var/log/w3panel/nginx/{{user}}/"):
			nginx = blk
		}
	}
	if !strings.Contains(home, "su {{user}} {{group}}") || strings.Contains(home, "su root") || strings.Contains(home, "/home/{{user}}/logs/*/") {
		t.Errorf("bloc du dossier personnel :\n%s", home)
	}
	if !strings.Contains(nginx, "su root {{group}}") || !strings.Contains(nginx, "create 0640 root {{group}}") || !strings.Contains(nginx, "systemctl reload nginx") {
		t.Errorf("bloc des journaux nginx :\n%s", nginx)
	}
	// Compression (le panneau lit les journaux .gz) et pas de rotation de fichiers vides.
	for _, blk := range []string{home, nginx} {
		for _, want := range []string{"compress", "delaycompress", "notifempty", "rotate 7"} {
			if !strings.Contains(blk, want) {
				t.Errorf("%q absent du bloc :\n%s", want, blk)
			}
		}
	}
}

// TestCreateRollsBackWhenCancelled : une création annulée en cours de route (navigateur
// fermé, tâche annulée, arrêt du service) est quand même défaite : le retour arrière ne
// dépend pas du contexte annulé (audit AE-5). Le faux exécuteur refuse, comme
// exec.CommandContext, toute commande dont le contexte est annulé.
func TestCreateRollsBackWhenCancelled(t *testing.T) {
	f := setup(t)
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	f.fake.OnRun = func(c system.Cmd) {
		if c.Name == "nginx -t" {
			cancel()
		}
	}
	_, err := f.c.Create(cctx, &Request{Type: site.TypePHP, Application: "Generic", DomainName: "cancel.dev", SiteUser: "cancelsite", PHPVersion: "8.3"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("erreur attendue : annulation, obtenu %v", err)
	}
	names := f.fake.Names()
	undo := strings.Join(names[indexOf(names, "nginx -t")+1:], " | ")
	for _, want := range []string{"systemctl disable --now", "userdel cancelsite"} {
		if !strings.Contains(undo, want) {
			t.Errorf("annulation : %q absent de %s", want, undo)
		}
	}
	if strings.Contains(err.Error(), "annulation incomplète") {
		t.Fatalf("retour arrière bloqué par l'annulation : %v", err)
	}
	var n int
	f.db.QueryRow(`SELECT COUNT(*) FROM site`).Scan(&n)
	if n != 0 {
		t.Fatal("site enregistré malgré l'annulation")
	}
}

// Aucune commande de création de site ne pose un bit setuid, setgid ou sticky : les unités
// w3panel et w3panel-api avaient RestrictSUIDSGID=yes jusqu'à la 0.4.2 (G-061), hérité
// par sudo. Un dossier de journaux en 2750 faisait échouer toute création de site (VM de test).
func TestCreateSetsNoSpecialModeBits(t *testing.T) {
	f := setup(t)
	reqs := []*Request{
		{Type: site.TypePHP, Application: "Generic", DomainName: "p.dev", SiteUser: "php-user", PHPVersion: "8.3"},
		{Type: site.TypeStatic, DomainName: "s.dev", SiteUser: "static-user"},
		{Type: site.TypeNodejs, DomainName: "n.dev", SiteUser: "node-user", AppVersion: "22", AppPort: 3000},
		{Type: site.TypePython, DomainName: "y.dev", SiteUser: "py-user", AppVersion: "3.11", AppPort: 8090},
		{Type: site.TypeReverseProxy, DomainName: "r.dev", SiteUser: "rp-user", ReverseProxyURL: "http://127.0.0.1:8000"},
	}
	for _, r := range reqs {
		if _, err := f.c.Create(ctx, r); err != nil {
			t.Fatalf("%s : %v", r.DomainName, err)
		}
	}
	for _, c := range f.fake.Calls {
		if c.Program != system.ProgInstall && c.Program != system.ProgChmod {
			continue
		}
		for i, a := range c.Args {
			mode := a
			if c.Program == system.ProgInstall {
				if a != "-m" || i+1 >= len(c.Args) {
					continue
				}
				mode = c.Args[i+1]
			}
			if len(mode) == 4 && mode[0] >= '0' && mode[0] <= '7' && mode[0] != '0' && strings.Trim(mode, "01234567") == "" {
				t.Errorf("%s : mode spécial %s (%v)", c.Name, mode, c.Args)
			}
		}
	}
}

// Pare-feu applicatif (G-104) : mode des nouveaux sites appliqué à la création, profil
// d'après le modèle ; Off : pare-feu coupé, profil de l'application enregistré en base sans
// aucune commande (G-139) ; module absent : site créé, laissé coupé.
func TestCreateAppliesDefaultWAF(t *testing.T) {
	const drupalTpl = "server {\n  listen 443 ssl http2;\n  {{server_name}}\n{{settings}}\n  {{root}}\n  fastcgi_pass 127.0.0.1:{{php_fpm_port}};\n}\n"
	create := func(f fixture, domain, user string) int64 {
		t.Helper()
		f.db.Exec(`INSERT OR IGNORE INTO vhost_template (created_at, updated_at, name, template, root_directory, php_version, varnish_cache_settings, type) VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'Drupal', ?, '', '8.3', NULL, 1)`, drupalTpl)
		r := &Request{Type: site.TypePHP, Application: "Drupal", DomainName: domain, SiteUser: user, PHPVersion: "8.3"}
		if v, err := f.c.Validate(ctx, r); err != nil || len(v) > 0 {
			t.Fatalf("%v %v", v, err)
		}
		id, err := f.c.Create(ctx, r)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	mode := func(f fixture, id int64) (string, string) {
		var m, p string
		f.db.QueryRow(`SELECT mode, profile FROM w3panel_site_waf WHERE site_id = ?`, id).Scan(&m, &p)
		return m, p
	}

	// Off (défaut) : pare-feu coupé, pas même la lecture de l'état du module ; le profil du modèle
	// est gardé pour la page ModSecurity du site (G-139), et le vhost n'a pas l'inclusion.
	f := setup(t)
	id := create(f, "off.example.com", "offsite")
	if m, p := mode(f, id); m != "off" || p != "drupal" || strings.Contains(strings.Join(f.fake.Names(), ","), "pare-feu applicatif") {
		t.Fatalf("Off : mode %q, profil %q, commandes %v", m, p, f.fake.Names())
	}
	// Vhost au nom du compte (G-358 : fichiers au nom du compte).
	if w, ok := system.Written(f.fake.Calls, f.c.Ops.VhostFile("offsite")); !ok || strings.Contains(string(w.Content), "modsecurity") {
		t.Fatalf("Off : vhost avec le pare-feu : %q", w.Content)
	}

	// Detection : appliqué, profil Drupal, vhost avec l'inclusion.
	f = setup(t)
	f.db.Exec(`INSERT INTO config ("key", value) VALUES ('waf_default_mode', 'detection')`)
	f.fake.Responses["pare-feu applicatif : status"] = system.FakeResponse{Result: system.Result{Stdout: []byte("loaded nginx=1.30.6 modsecurity=3.0.17 crs=4.25.2\n")}}
	id = create(f, "drupal.example.com", "drupal")
	if m, p := mode(f, id); m != "detection" || p != "drupal" {
		t.Fatalf("Detection : %q %q", m, p)
	}
	// Vhost et inclusion au nom du compte (G-358 : fichiers au nom du compte).
	if w, ok := system.Written(f.fake.Calls, f.c.Ops.VhostFile("drupal")); !ok || !strings.Contains(string(w.Content), "include /etc/nginx/modsecurity/active/drupal.conf;") {
		t.Fatalf("vhost : %q", w.Content)
	}

	// Module absent : site créé, coupé.
	f = setup(t)
	f.db.Exec(`INSERT INTO config ("key", value) VALUES ('waf_default_mode', 'detection')`)
	f.fake.Responses["pare-feu applicatif : status"] = system.FakeResponse{Result: system.Result{Stdout: []byte("unavailable Pas de module\n")}}
	id = create(f, "nomod.example.com", "nomodule")
	var n int
	f.db.QueryRow(`SELECT COUNT(*) FROM site WHERE id = ?`, id).Scan(&n)
	if m, _ := mode(f, id); n != 1 || m != "" {
		t.Fatalf("module absent : site %d, mode %q", n, m)
	}
	// G-108 (R5) : échec gardé pour Protection › New Sites, avec le site et la date.
	last, err := waf.LastDefaultModeError(ctx, f.db)
	if err != nil || last == nil || last.Site != "nomod.example.com" || last.Error == "" || last.Time == "" {
		t.Fatalf("échec non gardé : %+v %v", last, err)
	}
	// Mode Off : ni échec ni réussite, l'erreur reste.
	f.db.Exec(`UPDATE config SET value = 'off' WHERE "key" = 'waf_default_mode'`)
	create(f, "off2.example.com", "offsite2")
	if last, _ = waf.LastDefaultModeError(ctx, f.db); last == nil || last.Site != "nomod.example.com" {
		t.Fatalf("Off : erreur effacée : %+v", last)
	}
	// Réussite suivante : erreur effacée.
	f.db.Exec(`UPDATE config SET value = 'detection' WHERE "key" = 'waf_default_mode'`)
	f.fake.Responses["pare-feu applicatif : status"] = system.FakeResponse{Result: system.Result{Stdout: []byte("loaded nginx=1.30.6 modsecurity=3.0.17 crs=4.25.2\n")}}
	create(f, "ok.example.com", "oksite")
	if last, _ = waf.LastDefaultModeError(ctx, f.db); last != nil {
		t.Fatalf("erreur gardée après une réussite : %+v", last)
	}
}

// AM-22 : deux créations simultanées du même domaine, sous deux comptes. Avec le verrou des
// créations, la seconde attend la première puis est refusée (ErrTaken) avant d'avoir rien écrit :
// le vhost et la base de la première restent en place.
func TestConcurrentCreateSameDomain(t *testing.T) {
	f := setup(t)
	f.c.LockFile = filepath.Join(t.TempDir(), LockFileName)
	req := func(user string) *Request {
		return &Request{Type: site.TypeStatic, DomainName: "race.dev", SiteUser: user}
	}
	for _, u := range []string{"race-a", "race-b"} {
		if v, err := f.c.Validate(ctx, req(u)); err != nil || len(v) > 0 {
			t.Fatalf("validation de %s : %v %v", u, v, err)
		}
	}
	errs := make(chan error, 2)
	for _, u := range []string{"race-a", "race-b"} {
		go func() { _, err := f.c.Create(ctx, req(u)); errs <- err }()
	}
	var ok, taken int
	for range 2 {
		switch err := <-errs; {
		case err == nil:
			ok++
		case errors.Is(err, ErrTaken):
			taken++
		default:
			t.Errorf("erreur inattendue : %v", err)
		}
	}
	if ok != 1 || taken != 1 {
		t.Fatalf("%d création(s) réussie(s), %d refusée(s)", ok, taken)
	}
	var n int
	f.db.QueryRow(`SELECT COUNT(*) FROM site WHERE domain_name = 'race.dev'`).Scan(&n)
	if n != 1 {
		t.Fatalf("%d site(s) enregistré(s)", n)
	}
	// La perdante n'a retiré aucun fichier de la gagnante.
	for _, c := range f.fake.Snapshot() {
		if op, _, ok := system.RootFile(c); (c.Program == system.ProgRm || (ok && op == "remove")) && strings.Contains(strings.Join(c.Args, " "), "race.dev") {
			t.Errorf("fichier de la gagnante retiré par l'annulation de la perdante : %v", c.Args)
		}
	}
}

// G-142 : limite des tentatives de connexion d'un nouveau site. WordPress : activée sur
// /wp-login.php, 5 par minute, vhost écrit avec elle. Autre application : rien. Modèle
// WordPress sans {{settings}} : site créé quand même, sans limite.
func TestCreateAppliesDefaultLoginLimit(t *testing.T) {
	const tpl = "server {\n  listen 443 ssl http2;\n  {{server_name}}\n{{settings}}\n  {{root}}\n  fastcgi_pass 127.0.0.1:{{php_fpm_port}};\n}\n"
	create := func(f fixture, application, domain, user string) int64 {
		t.Helper()
		r := &Request{Type: site.TypePHP, Application: application, DomainName: domain, SiteUser: user, PHPVersion: "8.3"}
		if v, err := f.c.Validate(ctx, r); err != nil || len(v) > 0 {
			t.Fatalf("%v %v", v, err)
		}
		id, err := f.c.Create(ctx, r)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	limit := func(f fixture, id int64) (on bool, path string, attempts, n int) {
		f.db.QueryRow(`SELECT COUNT(*) FROM w3panel_site_login_limit WHERE site_id = ?`, id).Scan(&n)
		f.db.QueryRow(`SELECT enabled, path, attempts FROM w3panel_site_login_limit WHERE site_id = ?`, id).Scan(&on, &path, &attempts)
		return
	}

	f := setup(t)
	f.db.Exec(`UPDATE vhost_template SET template = ? WHERE name IN ('WordPress', 'Generic')`, tpl)
	id := create(f, "WordPress", "wp.example.com", "wpsite")
	if on, path, attempts, _ := limit(f, id); !on || path != "/wp-login.php" || attempts != 5 {
		t.Fatalf("WordPress : %v %q %d", on, path, attempts)
	}
	// Vhost et zone au nom du compte (G-358 : fichiers au nom du compte).
	w, ok := system.Written(f.fake.Calls, f.c.Ops.VhostFile("wpsite"))
	if !ok || !strings.Contains(string(w.Content), `"~^POST /wp-login\.php/?$" $binary_remote_addr;`) ||
		!strings.Contains(string(w.Content), "limit_req zone="+vhost.LoginLimitZone("wpsite")+" burst=4 nodelay;") {
		t.Fatalf("WordPress : vhost sans la limite : %q", w.Content)
	}
	// Le texte enregistré du vhost reste le modèle : la limite n'y est pas écrite en dur.
	var stored string
	f.db.QueryRow(`SELECT vhost_template FROM site WHERE id = ?`, id).Scan(&stored)
	if strings.Contains(stored, "limit_req") || !strings.Contains(stored, "{{settings}}") {
		t.Fatalf("modèle enregistré : %q", stored)
	}

	// Autre application : aucune limite.
	id = create(f, "Generic", "autre.example.com", "autresite")
	if _, _, _, n := limit(f, id); n != 0 {
		t.Fatal("limite sur un site qui n'est pas un WordPress")
	}
	if w, _ := system.Written(f.fake.Calls, f.c.Ops.VhostFile("autresite")); strings.Contains(string(w.Content), "limit_req") {
		t.Fatalf("autre application : %q", w.Content)
	}

	// Modèle WordPress sans {{settings}} : site créé, sans limite.
	f = setup(t)
	id = create(f, "WordPress", "sans.example.com", "sanslimit")
	var sites int
	f.db.QueryRow(`SELECT COUNT(*) FROM site WHERE id = ?`, id).Scan(&sites)
	if _, _, _, n := limit(f, id); sites != 1 || n != 0 {
		t.Fatalf("modèle sans {{settings}} : %d site, %d limite", sites, n)
	}
}

// G-301 : seuil de disque par défaut posé sur le compte d'un nouveau site juste après sa
// création ; à l'annulation, remis à zéro avant la suppression du compte. Sans seuil par
// défaut (illimité, cas de toutes les installations), aucune commande de quota.
func TestCreateAppliesDefaultDiskLimit(t *testing.T) {
	f := setup(t)
	f.db.Exec(`INSERT INTO config ("key", value) VALUES ('site_limits_default_disk_mb', '4096')`)
	f.fake.Responses["mkdir"] = system.FakeResponse{Err: errors.New("mkdir: échec")}
	if _, err := f.c.Create(ctx, &Request{Type: site.TypeStatic, DomainName: "s.dev", SiteUser: "static-user"}); err == nil {
		t.Fatal("erreur attendue")
	}
	if got := strings.Join(f.fake.Names(), " | "); got != "useradd static-user | limites de static-user | quota de static-user | mkdir | quota de static-user | limites retirées de static-user | userdel static-user | groupdel static-user" {
		t.Fatalf("commandes : %s", got)
	}
	var args []string
	for _, c := range f.fake.Calls {
		if c.Name == "quota de static-user" {
			args = append(args, strings.Join(c.Args, " "))
		}
	}
	if strings.Join(args, ",") != "quota set static-user 4096,quota set static-user 0" {
		t.Fatalf("seuils : %q", args)
	}
}
