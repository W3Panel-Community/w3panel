package legacyname_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"w3panel/internal/legacyname"
	"w3panel/internal/pagecache"
	"w3panel/internal/restorefiles"
	"w3panel/internal/store"
)

var ctx = context.Background()

func TestMap(t *testing.T) {
	for in, want := range map[string]string{
		"/opt/lightpanel/htdocs":                       "/opt/w3panel/htdocs",
		"LightPanel LIGHTPANEL_X lightPanel":           "W3Panel W3PANEL_X w3Panel",
		"lpanel lpanelctl Lpanel LPANEL_PAGE":          "wpanel wpanelctl Wpanel WPANEL_PAGE",
		"/home/x/.lpanel-cache $lpanel_purge_token":    "/home/x/.wpanel-cache $wpanel_purge_token",
		"Kontrolpanel modelPanel":                      "Kontrolpanel modelPanel",
		"lpcache_a lpsite_b gid=lpproc":                "w3cache_a w3site_b gid=w3proc",
		"lpanel-rclone lightpanel-site-owners":         "wpanel-rclone w3panel-site-owners",
		"https://lightpanel.siladel.fr/release/LATEST": "https://w3panel.siladel.fr/release/LATEST",
	} {
		if got := legacyname.Map(in); got != want {
			t.Errorf("Map(%q) = %q, attendu %q", in, got, want)
		}
	}
	vhost := "server_name lightpanel.example.com;\nfastcgi_pass unix:/run/lightpanel-php-fpm/a.sock;\nset $t $lpanel_purge_token;\n" +
		"access_log /var/log/lightpanel/nginx/a/access.log lightpanel;\naccess_log /x/access.log lightpanel buffer=32k;\n# Domaines associés redirigés vers a.example (LightPanel)\n"
	want := "server_name lightpanel.example.com;\nfastcgi_pass unix:/run/w3panel-php-fpm/a.sock;\nset $t $wpanel_purge_token;\n" +
		"access_log /var/log/w3panel/nginx/a/access.log w3panel;\naccess_log /x/access.log w3panel buffer=32k;\n# Domaines associés redirigés vers a.example (W3Panel)\n"
	if got := legacyname.MapTokens(vhost); got != want {
		t.Errorf("MapTokens : %q", got)
	}
}

// fakeHost : commandes système simulées sur l'arborescence d'essai.
type fakeHost struct {
	t      *testing.T
	root   string
	calls  []string
	active map[string]bool
	fail   map[string]error // commande (nom et arguments) → erreur simulée
	// Sorties de systemctl list-unit-files et list-units (services du panneau, Prepare).
	unitFiles, units string
}

func (f *fakeHost) run(_ context.Context, name string, args ...string) (string, error) {
	call := strings.Join(append([]string{name}, args...), " ")
	f.calls = append(f.calls, call)
	if err, ok := f.fail[call]; ok {
		return "refusé", err
	}
	switch name {
	case "usermod":
		if args[0] == "-l" {
			f.renameEntry("/etc/passwd", args[2], args[1])
			f.renameMember(args[2], args[1])
		} else if args[0] == "-d" {
			f.setHome(args[2], args[1])
		}
	case "groupmod":
		f.renameEntry("/etc/group", args[2], args[1])
	case "systemctl":
		switch args[0] {
		case "list-unit-files":
			return f.unitFiles, nil
		case "list-units":
			return f.units, nil
		}
		if args[0] == "is-active" {
			if f.active[args[1]] {
				return "active\n", nil
			}
			return "inactive\n", errors.New("exit status 3")
		}
	case "mariadb":
		q := args[len(args)-1]
		switch {
		case strings.HasPrefix(q, "SELECT Host"):
			if f.has("RENAME USER") {
				return "", nil
			}
			return "127.0.0.1\nlocalhost\n::1\n", nil
		case strings.HasPrefix(q, "SELECT COUNT"):
			return "3\n", nil
		}
	case "runuser":
		q := args[len(args)-1]
		switch {
		case strings.Contains(q, "pg_authid"):
			return "md5\n", nil
		case strings.Contains(q, "pg_roles"):
			return "1\n", nil
		}
	}
	return "", nil
}

func (f *fakeHost) has(prefix string) bool {
	return slices.ContainsFunc(f.calls, func(c string) bool { return strings.Contains(c, prefix) })
}

func (f *fakeHost) count(prefix string) int {
	n := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func (f *fakeHost) edit(file string, change func(fields []string) []string) {
	p := f.root + file
	b, _ := os.ReadFile(p)
	var out []string
	for _, line := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		out = append(out, strings.Join(change(strings.Split(line, ":")), ":"))
	}
	os.WriteFile(p, []byte(strings.Join(out, "\n")+"\n"), 0o644)
}

func (f *fakeHost) renameEntry(file, old, new string) {
	f.edit(file, func(fl []string) []string {
		if fl[0] == old {
			fl[0] = new
		}
		return fl
	})
}

func (f *fakeHost) renameMember(old, new string) {
	f.edit("/etc/group", func(fl []string) []string {
		if len(fl) == 4 {
			members := strings.Split(fl[3], ",")
			for i, m := range members {
				if m == old {
					members[i] = new
				}
			}
			fl[3] = strings.Join(members, ",")
		}
		return fl
	})
}

func (f *fakeHost) setHome(user, home string) {
	f.edit("/etc/passwd", func(fl []string) []string {
		if fl[0] == user && len(fl) == 7 {
			fl[5] = home
		}
		return fl
	})
}

func write(t *testing.T, root, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(root+p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(root+p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func link(t *testing.T, root, p, target string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(root+p), 0o755)
	if err := os.Symlink(target, root+p); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, root, p string) string {
	t.Helper()
	b, err := os.ReadFile(root + p)
	if err != nil {
		t.Fatalf("%s : %v", p, err)
	}
	return string(b)
}

func exists(root, p string) bool {
	_, err := os.Lstat(root + p)
	return err == nil
}

// freshDB : base neuve au schéma actuel (installation 0.40.0), avec quelques lignes.
func freshDB(t *testing.T, path string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(path), 0o755)
	db, err := store.Open(ctx, store.Options{Path: path, Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := store.Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Format("2006-01-02 15:04:05")
	for _, q := range []string{
		`INSERT INTO config (key, value) VALUES ('w3panel_alerts_cursor', '42')`,
		`INSERT INTO database_server (created_at, updated_at, is_active, is_default, engine, version, host, user_name, password, port) VALUES ('` + now + `', '` + now + `', 1, 1, 'MariaDB', '11.8', '127.0.0.1', 'w3panel', 'x', 3306)`,
		`INSERT INTO database_server (created_at, updated_at, is_active, is_default, engine, version, host, user_name, password, port) VALUES ('` + now + `', '` + now + `', 1, 0, 'MariaDB', '11.8', 'db.example.org', 'w3panel', 'x', 3306)`,
		`INSERT INTO event (created_at, user_name, user_role, event_name, event_data) VALUES ('` + now + `', 'lpanel', 'ROLE_ADMIN', 'site.create', 'git@github.com:Goldron/lightpanel-essai-git.git')`,
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s : %v", q, err)
		}
	}
}

// legacyDB : base telle qu'un serveur d'avant 0.40.0 l'a : même schéma, objets sous l'ancien nom.
func legacyDB(t *testing.T, path string) {
	t.Helper()
	freshDB(t, path)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	var tables, objects []string
	rows, _ := db.Query(`SELECT type, name, coalesce(sql, '') FROM sqlite_master WHERE name LIKE 'w3panel%'`)
	for rows.Next() {
		var kind, name, s string
		rows.Scan(&kind, &name, &s)
		if kind == "table" {
			tables = append(tables, name)
		} else if s != "" {
			objects = append(objects, name+"\x00"+s)
		}
	}
	rows.Close()
	old := func(s string) string { return strings.ReplaceAll(s, "w3panel_", legacyname.Product+"_") }
	for _, tb := range tables {
		if _, err := db.Exec(`ALTER TABLE "` + tb + `" RENAME TO "` + old(tb) + `"`); err != nil {
			t.Fatal(err)
		}
	}
	for _, o := range objects {
		name, s, _ := strings.Cut(o, "\x00")
		db.Exec(`DROP INDEX "` + name + `"`)
		if _, err := db.Exec(old(s)); err != nil {
			t.Fatal(err)
		}
	}
	for _, q := range []string{
		`UPDATE ` + legacyname.MigrationsTable + ` SET name = replace(name, 'w3panel_', '` + legacyname.Product + `_')`,
		`UPDATE config SET key = '` + legacyname.Product + `_alerts_cursor' WHERE key = 'w3panel_alerts_cursor'`,
		`UPDATE database_server SET user_name = '` + legacyname.Product + `'`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
}

func schema(t *testing.T, path string) []string {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var out []string
	rows, err := db.Query(`SELECT type || ' ' || name FROM sqlite_master ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var s string
		rows.Scan(&s)
		out = append(out, s)
	}
	return out
}

// legacyServer : arborescence d'un serveur en 0.39.0 (relevé R0 sur la VM Debian) après que
// dpkg a installé le paquet w3panel par-dessus (fichiers du nouveau paquet déjà posés).
func legacyServer(t *testing.T) (string, *fakeHost) {
	root := t.TempDir()
	w := func(p, c string) { write(t, root, p, c) }
	w("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nlpanel:x:999:989::/opt/lightpanel:/usr/sbin/nologin\nlightpanel-adminer:x:995:985::/nonexistent:/usr/sbin/nologin\nsite:x:1001:1001::/home/site:/bin/bash\n")
	w("/etc/group", "root:x:0:\nlpanel:x:989:\nlightpanel-adminer:x:985:lpanel\nlightpanel-site-owners:x:978:site\nlpproc:x:971:lpanel\nsite:x:1001:\n")
	w("/etc/shadow", "")
	w("/etc/gshadow", "")
	w("/etc/fstab", "proc /proc proc defaults,hidepid=invisible,gid=lpproc 0 0 # Écrit par LightPanel\n/dev/sda1 / ext4 defaults 0 1\n")
	w("/etc/lightpanel/config.toml", "# Configuration de LightPanel\n[database]\npath = \"/opt/lightpanel/htdocs/app/data/db.sq3\"\n[api]\ndatabase_path = \"/opt/lightpanel/htdocs/app/data/lightpanel-api.sq3\"\n[app]\nversion_check_url = \"https://lightpanel.siladel.fr/release/LATEST\"\n")
	w("/etc/lightpanel/app_secret", "secret-lightpanel-0123")
	w("/etc/lightpanel/adminer-fpm.conf", "ancien lightpanel-adminer\n")
	w("/etc/lightpanel/php-fpm/8.4/site.conf", "[site]\nlisten = /run/lightpanel-php-fpm/site.sock\n")
	w("/etc/w3panel/config.toml", "# défaut du paquet\n")
	w("/etc/w3panel/adminer-fpm.conf", "paquet w3panel-adminer\n")
	w("/etc/sudoers.d/lightpanel", "ancien\n")
	w("/etc/sudoers.d/w3panel", "paquet\n")
	w("/etc/nginx/conf.d/lightpanel-cache.conf", "map $host $lpanel_purge_token {\n}\n")
	w("/etc/nginx/conf.d/autre.conf", "# réglage de l'administrateur : lpanel\n")
	w("/etc/nginx/sites-enabled/site.conf", "server_name lightpanel.example.com;\nfastcgi_pass unix:/run/lightpanel-php-fpm/site.sock;\nset $t $lpanel_purge_token;\naccess_log /var/log/lightpanel/nginx/site/access.log lightpanel;\n")
	// Relevé R6 (8 déc. 2026) : cache de pages de nginx, signatures LMD, lien de l'ancien
	// setup, Redis d'un site.
	w("/var/cache/nginx/lightpanel/site/0/ab/cle", "page en cache : lightpanel\n")
	w("/var/lib/clamav/lightpanel-rfxn.hdb", "signature:lightpanel\n")
	w("/var/lib/clamav/main.cvd", "")
	link(t, root, "/usr/lib/lightpanel/php-fpm", "/usr/sbin/php-fpm8.4")
	w("/etc/lightpanel/redis/site.conf", "MAXMEMORY=64mb\n")
	if err := os.MkdirAll(root+"/run/lightpanel-redis", 0o755); err != nil { // laissé par l'ancienne unité
		t.Fatal(err)
	}
	w("/etc/apparmor.d/local/usr.sbin.clamd", "/run/lightpanel-clamav/** rw,\n")
	w("/etc/apparmor.d/usr.sbin.clamd", "profil\n")
	w("/etc/systemd/system/lightpanel-php-fpm@8.4-site.service", "[Service]\nExecStart=/usr/sbin/php-fpm8.4 --fpm-config /etc/lightpanel/php-fpm-main/8.4-site.conf\n")
	link(t, root, "/etc/systemd/system/multi-user.target.wants/lightpanel-php-fpm@8.4-site.service", "/etc/systemd/system/lightpanel-php-fpm@8.4-site.service")
	link(t, root, "/etc/systemd/system/multi-user.target.wants/lightpanel-adminer-sqlite@site.service", "/usr/lib/systemd/system/lightpanel-adminer-sqlite@.service")
	w("/etc/systemd/system.control/lightpanel-php-fpm@8.4-site.service.d/50-MemoryMax.conf", "[Service]\nMemoryMax=1G\n")
	legacyDB(t, root+"/opt/lightpanel/htdocs/app/data/db.sq3")
	w("/opt/lightpanel/htdocs/app/data/lightpanel-api.sq3", "base de l'API\x00lightpanel")
	w("/opt/lightpanel/backups/db-1.sq3", "copie")
	link(t, root, "/home/lpanel", "/opt/lightpanel")
	w("/home/site/.lpanel-cache/controller.php", "<?php define('LPANEL_PAGE_CACHE_PURGE_URL', 'http://127.0.0.1/.lpanel-cache-purge/*');\nfinal class LpanelPageCache {}\n")
	w("/home/site/lightpanel-notes.txt", "notes du client : lightpanel\n")
	w("/home/site/.lightpanel-restore/previous/htdocs/index.php", "<?php echo 'lightpanel';\n")
	w("/home/site/htdocs/index.php", "<?php echo 'lightpanel';\n")
	w("/var/lib/lightpanel/pg-password-g368", "")
	w("/var/lib/lightpanel/pre-update/db.sq3.owner", "lpanel:lpanel\n")
	w("/var/log/lightpanel/panel.log", "journal lightpanel\n")
	for _, p := range []string{"/usr/sbin/sshd", "/usr/bin/mariadb", "/usr/sbin/mariadbd", "/usr/bin/psql"} {
		w(p, "")
	}
	f := &fakeHost{t: t, root: root, active: map[string]bool{"lightpanel-php-fpm@8.4-site.service": true}, fail: map[string]error{}}
	return root, f
}

func migrator(root string, f *fakeHost) (*legacyname.Migrator, *bytes.Buffer) {
	var out bytes.Buffer
	return &legacyname.Migrator{Root: root, Run: f.run, Out: &out, Sleep: func(time.Duration) {}}, &out
}

func TestMigrateLegacyServer(t *testing.T) {
	root, f := legacyServer(t)
	m, out := migrator(root, f)
	if err := m.Migrate(ctx); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	t.Log(out.String())
	// Comptes et groupes.
	if p := read(t, root, "/etc/passwd"); !strings.Contains(p, "\nwpanel:x:999:989::/opt/w3panel:") || !strings.Contains(p, "\nw3panel-adminer:x:995:") || legacyname.Has(p) {
		t.Errorf("comptes : %q", p)
	}
	if g := read(t, root, "/etc/group"); !strings.Contains(g, "\nwpanel:x:989:") || !strings.Contains(g, "w3panel-adminer:x:985:wpanel") || !strings.Contains(g, "w3proc:x:971:wpanel") || legacyname.Has(g) {
		t.Errorf("groupes : %q", g)
	}
	// Configuration : celle du serveur gagne sur le défaut du paquet, chemins à jour ; secret intact.
	if c := read(t, root, "/etc/w3panel/config.toml"); !strings.Contains(c, `path = "/opt/w3panel/htdocs/app/data/db.sq3"`) || !strings.Contains(c, "w3panel-api.sq3") || !strings.Contains(c, "https://w3panel.siladel.fr/release/LATEST") || legacyname.Has(c) {
		t.Errorf("config.toml : %q", c)
	}
	if s := read(t, root, "/etc/w3panel/app_secret"); s != "secret-lightpanel-0123" {
		t.Errorf("secret modifié : %q", s)
	}
	if a := read(t, root, "/etc/w3panel/adminer-fpm.conf"); a != "paquet w3panel-adminer\n" {
		t.Errorf("fichier du paquet remplacé : %q", a)
	}
	if p := read(t, root, "/etc/w3panel/php-fpm/8.4/site.conf"); !strings.Contains(p, "/run/w3panel-php-fpm/site.sock") {
		t.Errorf("pool : %q", p)
	}
	for _, gone := range []string{"/etc/lightpanel", "/opt/lightpanel", "/home/lpanel", "/etc/sudoers.d/lightpanel", "/var/lib/lightpanel", "/var/log/lightpanel", "/home/site/.lpanel-cache"} {
		if exists(root, gone) {
			t.Errorf("%s encore là", gone)
		}
	}
	if read(t, root, "/etc/sudoers.d/w3panel") != "paquet\n" {
		t.Error("sudoers du paquet remplacé")
	}
	// Données : déplacées, jamais réécrites.
	if b := read(t, root, "/opt/w3panel/htdocs/app/data/w3panel-api.sq3"); b != "base de l'API\x00lightpanel" {
		t.Errorf("base de l'API : %q", b)
	}
	if l := read(t, root, "/var/log/w3panel/panel.log"); l != "journal lightpanel\n" {
		t.Errorf("journal réécrit : %q", l)
	}
	if o := read(t, root, "/var/lib/w3panel/pre-update/db.sq3.owner"); o != "wpanel:wpanel\n" {
		t.Errorf("propriétaire noté : %q", o)
	}
	if target, _ := os.Readlink(root + "/home/wpanel"); target != "/opt/w3panel" {
		t.Errorf("/home/wpanel → %q", target)
	}
	// Dossier du site : seul le cache de pages change ; fichiers du client intacts.
	if c := read(t, root, "/home/site/.wpanel-cache/controller.php"); !strings.Contains(c, "WPANEL_PAGE_CACHE_PURGE_URL") || !strings.Contains(c, "/.wpanel-cache-purge/") || !strings.Contains(c, "WpanelPageCache") {
		t.Errorf("contrôleur : %q", c)
	}
	// Restauration non réglée : dossier renommé (le panneau le retrouve), anciens fichiers du
	// site intacts.
	if pagecache.Dir != ".wpanel-cache" || restorefiles.StagingName != ".w3panel-restore" {
		t.Errorf("dossiers des sites renommés (%s, %s) : noms attendus par le panneau", pagecache.Dir, restorefiles.StagingName)
	}
	if exists(root, "/home/site/.lightpanel-restore") || read(t, root, "/home/site/.w3panel-restore/previous/htdocs/index.php") != "<?php echo 'lightpanel';\n" {
		t.Error("restauration non réglée : dossier non renommé, ou fichiers du site réécrits")
	}
	if read(t, root, "/home/site/lightpanel-notes.txt") != "notes du client : lightpanel\n" || read(t, root, "/home/site/htdocs/index.php") != "<?php echo 'lightpanel';\n" {
		t.Error("fichiers du client touchés")
	}
	// nginx : fichier du panneau renommé et réécrit ; vhost : chemins seulement ; fichier de
	// l'administrateur intact.
	if c := read(t, root, "/etc/nginx/conf.d/w3panel-cache.conf"); c != "map $host $wpanel_purge_token {\n}\n" {
		t.Errorf("cache nginx : %q", c)
	}
	if v := read(t, root, "/etc/nginx/sites-enabled/site.conf"); v != "server_name lightpanel.example.com;\nfastcgi_pass unix:/run/w3panel-php-fpm/site.sock;\nset $t $wpanel_purge_token;\naccess_log /var/log/w3panel/nginx/site/access.log w3panel;\n" {
		t.Errorf("vhost : %q", v)
	}
	if read(t, root, "/etc/nginx/conf.d/autre.conf") != "# réglage de l'administrateur : lpanel\n" {
		t.Error("fichier de l'administrateur réécrit")
	}
	if fs := read(t, root, "/etc/fstab"); !strings.Contains(fs, "gid=w3proc 0 0 # Écrit par W3Panel") {
		t.Errorf("fstab : %q", fs)
	}
	if a := read(t, root, "/etc/apparmor.d/local/usr.sbin.clamd"); a != "/run/w3panel-clamav/** rw,\n" {
		t.Errorf("AppArmor : %q", a)
	}
	// Relevé R6 : cache de pages et signatures renommés sans être réécrits (sinon nginx -t
	// échoue, signatures chargées deux fois) ; lien de l'ancien setup retiré ; ancien chemin des
	// sockets Redis gardé par systemd-tmpfiles.
	if c := read(t, root, "/var/cache/nginx/w3panel/site/0/ab/cle"); c != "page en cache : lightpanel\n" || exists(root, "/var/cache/nginx/lightpanel") {
		t.Errorf("cache de pages : %q", c)
	}
	if c := read(t, root, "/var/lib/clamav/w3panel-rfxn.hdb"); c != "signature:lightpanel\n" || exists(root, "/var/lib/clamav/lightpanel-rfxn.hdb") || !exists(root, "/var/lib/clamav/main.cvd") {
		t.Errorf("signatures : %q", c)
	}
	if _, err := os.Lstat(root + "/usr/lib/lightpanel/php-fpm"); err == nil {
		t.Error("lien /usr/lib/lightpanel/php-fpm gardé")
	}
	if c := read(t, root, "/etc/tmpfiles.d/w3panel-legacy-redis.conf"); !strings.Contains(c, "\nL /run/lightpanel-redis - - - - /run/w3panel-redis\n") {
		t.Errorf("lien Redis : %q", c)
	}
	if _, err := os.Lstat(root + "/run/lightpanel-redis"); err == nil {
		t.Error("ancien dossier vide des sockets Redis gardé : systemd-tmpfiles n'y pose pas le lien")
	}
	// Unités : renommées, réécrites, activation et limites suivent.
	if u := read(t, root, "/etc/systemd/system/w3panel-php-fpm@8.4-site.service"); !strings.Contains(u, "/etc/w3panel/php-fpm-main/8.4-site.conf") {
		t.Errorf("unité : %q", u)
	}
	for p, want := range map[string]string{
		"/etc/systemd/system/multi-user.target.wants/w3panel-php-fpm@8.4-site.service":    "/etc/systemd/system/w3panel-php-fpm@8.4-site.service",
		"/etc/systemd/system/multi-user.target.wants/w3panel-adminer-sqlite@site.service": "/usr/lib/systemd/system/w3panel-adminer-sqlite@.service",
	} {
		if target, _ := os.Readlink(root + p); target != want {
			t.Errorf("%s → %q", p, target)
		}
	}
	if !exists(root, "/etc/systemd/system.control/w3panel-php-fpm@8.4-site.service.d/50-MemoryMax.conf") {
		t.Error("limites de l'unité perdues")
	}
	// Commandes : arrêt de l'ancienne unité, relance de la nouvelle, SQL, contrôle de nginx.
	for _, want := range []string{
		"systemctl stop lightpanel-php-fpm@8.4-site.service",
		"systemctl start w3panel-php-fpm@8.4-site.service",
		"mariadb -e RENAME USER 'lightpanel'@'127.0.0.1' TO 'w3panel'@'127.0.0.1'",
		"runuser -u postgres -- psql -X -At -v ON_ERROR_STOP=1 -d postgres -c ALTER ROLE lightpanel RENAME TO w3panel",
		"nginx -t", "systemctl reload-or-restart nginx.service", "sshd -t",
		"apparmor_parser -r -W /etc/apparmor.d/usr.sbin.clamd",
		"systemd-tmpfiles --create /etc/tmpfiles.d/w3panel-legacy-redis.conf",
	} {
		if !slices.Contains(f.calls, want) {
			t.Errorf("commande absente : %s\n%s", want, strings.Join(f.calls, "\n"))
		}
	}
	// Rôle PostgreSQL en MD5 : marqueur retiré, w3panel-setup repose un mot de passe.
	if exists(root, "/var/lib/w3panel/pg-password-g368") {
		t.Error("marqueur du mot de passe PostgreSQL gardé")
	}
	// Base : même schéma qu'une installation neuve, données gardées.
	fresh := filepath.Join(t.TempDir(), "neuve.sq3")
	freshDB(t, fresh)
	migrated := root + "/opt/w3panel/htdocs/app/data/db.sq3"
	if got, want := schema(t, migrated), schema(t, fresh); !slices.Equal(got, want) {
		t.Errorf("schéma différent d'une base neuve :\n%v\n%v", got, want)
	}
	db, err := store.Open(ctx, store.Options{Path: migrated, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if applied, err := store.Migrate(ctx, db, time.Now()); err != nil || len(applied) != 0 {
		t.Errorf("migrations après passage : %v %v", applied, err)
	}
	var cursor, local, remote, eventData, eventUser string
	db.QueryRowContext(ctx, `SELECT value FROM config WHERE key = 'w3panel_alerts_cursor'`).Scan(&cursor)
	db.QueryRowContext(ctx, `SELECT user_name FROM database_server WHERE host = '127.0.0.1'`).Scan(&local)
	db.QueryRowContext(ctx, `SELECT user_name FROM database_server WHERE host = 'db.example.org'`).Scan(&remote)
	db.QueryRowContext(ctx, `SELECT user_name, event_data FROM event`).Scan(&eventUser, &eventData)
	if cursor != "42" || local != "w3panel" || remote != legacyname.Product {
		t.Errorf("config %q, serveur local %q, serveur distant %q (gardé : son compte n'a pas été renommé)", cursor, local, remote)
	}
	if eventUser != "lpanel" || eventData != "git@github.com:Goldron/lightpanel-essai-git.git" {
		t.Errorf("historique réécrit : %q %q", eventUser, eventData)
	}
	if !exists(root, legacyname.BackupDir+"/etc/"+legacyname.Product+"/config.toml") || !exists(root, legacyname.BackupDir+"/opt/"+legacyname.Product+"/htdocs/app/data/db.sq3") {
		t.Error("copie de sécurité incomplète")
	}
	// Relancée : plus rien à faire, aucune commande.
	f.calls = nil
	if err := m.Migrate(ctx); err != nil || len(f.calls) != 0 {
		t.Errorf("seconde passe : %v %v", err, f.calls)
	}
}

// Nouveau nom déjà pris (site nommé wpanel) : refus avant toute modification.
func TestMigrateRefusesTakenNames(t *testing.T) {
	root, f := legacyServer(t)
	p := read(t, root, "/etc/passwd")
	write(t, root, "/etc/passwd", p+"wpanel:x:1002:1002::/home/wpanel:/bin/bash\n")
	m, _ := migrator(root, f)
	// Même refus par Prepare, lancé par le script de mise à jour avant qu'apt ne touche à
	// l'ancien paquet.
	if err := m.Prepare(ctx); err == nil || !strings.Contains(err.Error(), "wpanel (/etc/passwd)") {
		t.Fatalf("nom pris accepté par Prepare : %v", err)
	}
	err := m.Migrate(ctx)
	if err == nil || !strings.Contains(err.Error(), "wpanel (/etc/passwd)") {
		t.Fatalf("nom pris accepté : %v", err)
	}
	if len(f.calls) != 0 || !exists(root, "/etc/lightpanel/config.toml") || exists(root, legacyname.StateDir+"/etat") {
		t.Errorf("modifications malgré le refus : %v", f.calls)
	}
}

// Prepare (avant qu'apt ne retire l'ancien paquet, dont le prerm désactive ses services) : ne
// modifie rien, relève les services du panneau ; l'étape « relance » les réactive et les
// relance sous le nouveau nom, sauf ceux que w3panel-setup démarre lui-même. Les instances
// (portes des applications) ne sont pas réactivées : leur lien est renommé avec les fichiers.
func TestPrepareRecordsPanelUnits(t *testing.T) {
	root, f := legacyServer(t)
	f.unitFiles = "lightpanel-api.service enabled enabled\nlightpanel-app-port@.socket enabled enabled\nlightpanel.service enabled enabled\n"
	f.units = "lightpanel-acmedns.service loaded active running ACME-DNS\nlightpanel-app-port@site.socket loaded active listening porte\nlightpanel.service loaded active running panneau\n"
	m, out := migrator(root, f)
	if err := m.Prepare(ctx); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !exists(root, "/etc/lightpanel/config.toml") || exists(root, legacyname.StateDir+"/etat") || f.has("usermod") {
		t.Fatalf("Prepare a modifié le serveur : %v", f.calls)
	}
	if err := m.Migrate(ctx); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{"systemctl enable w3panel-api.service", "systemctl enable w3panel.service",
		"systemctl start w3panel-acmedns.service", "systemctl start w3panel-app-port@site.socket"} {
		if !slices.Contains(f.calls, want) {
			t.Errorf("commande absente : %s", want)
		}
	}
	for _, unwanted := range []string{"systemctl enable w3panel-app-port@.socket", "systemctl start w3panel.service"} {
		if slices.Contains(f.calls, unwanted) {
			t.Errorf("commande en trop : %s", unwanted)
		}
	}
	// Migration commencée : Prepare ne refait rien (relevé gardé).
	f.calls = nil
	if err := m.Prepare(ctx); err != nil || len(f.calls) != 0 {
		t.Errorf("Prepare après la migration : %v %v", err, f.calls)
	}
}

// Coupure à la dernière étape (nginx refuse sa configuration) : la relance reprend à cette
// étape, les précédentes ne sont pas refaites.
func TestMigrateResumes(t *testing.T) {
	root, f := legacyServer(t)
	f.fail["nginx -t"] = errors.New("exit status 1")
	m, out := migrator(root, f)
	if err := m.Migrate(ctx); err == nil || !strings.Contains(err.Error(), "étape « relance »") {
		t.Fatalf("échec de nginx non signalé : %v\n%s", err, out)
	}
	if need, _ := m.Needed(); !need {
		t.Fatal("migration inachevée vue comme finie")
	}
	delete(f.fail, "nginx -t")
	usermods := f.count("usermod")
	if err := m.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if f.count("usermod") != usermods || f.count("mariadb -e RENAME") != 3 {
		t.Errorf("étapes refaites : %v", f.calls)
	}
	if need, _ := m.Needed(); need {
		t.Error("migration finie vue comme inachevée")
	}
}

// Serveur neuf (0.40.0) : rien à faire.
func TestMigrateNothingOnNewServer(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nwpanel:x:999:989::/opt/w3panel:/usr/sbin/nologin\n")
	write(t, root, "/etc/w3panel/config.toml", "")
	f := &fakeHost{t: t, root: root}
	m, out := migrator(root, f)
	if err := m.Migrate(ctx); err != nil || len(f.calls) != 0 || out.Len() != 0 || exists(root, legacyname.StateDir) {
		t.Errorf("serveur neuf touché : %v %v %q", err, f.calls, out)
	}
}

// ARC2-014 : sur un serveur neuf, le compte d'un site ou d'une personne dont le nom ressemble à
// un ancien nom ne lance pas la migration (elle renommait ce compte, en root, à la mise à jour
// suivante). Ni Migrate ni Prepare ne touchent à rien.
func TestMigrateIgnoresOrdinaryAccountsWithLegacyNames(t *testing.T) {
	root := t.TempDir()
	passwd := "root:x:0:0:root:/root:/bin/bash\nwpanel:x:999:989::/opt/w3panel:/usr/sbin/nologin\n" +
		"lpanel:x:1001:1001::/home/lpanel:/bin/bash\nlpanel01:x:1002:1002::/home/lpanel01:/bin/bash\n" +
		"mylightpanel:x:1003:1003::/home/mylightpanel:/bin/bash\nlpcache1:x:1004:1004::/home/lpcache1:/bin/bash\n" +
		"lpproc01:x:1005:1005::/home/lpproc01:/bin/bash\n"
	write(t, root, "/etc/passwd", passwd)
	write(t, root, "/etc/w3panel/config.toml", "")
	f := &fakeHost{t: t, root: root}
	m, out := migrator(root, f)
	if need, err := m.Needed(); need || err != nil {
		t.Fatalf("migration demandée pour des comptes ordinaires : %v %v", need, err)
	}
	if err := m.Prepare(ctx); err != nil || len(f.calls) != 0 {
		t.Errorf("Prepare : %v %v", err, f.calls)
	}
	if err := m.Migrate(ctx); err != nil || len(f.calls) != 0 || out.Len() != 0 || exists(root, legacyname.StateDir) {
		t.Errorf("serveur neuf touché : %v %v %q", err, f.calls, out)
	}
	if got := read(t, root, "/etc/passwd"); got != passwd {
		t.Errorf("comptes modifiés : %q", got)
	}
}

// Le filet reste pour un vrai serveur d'avant 0.40.0 dont les dossiers ont déjà été déplacés à
// la main : son compte système (UID inférieur à 1000) suffit à demander la migration.
func TestMigrateNeededForLegacySystemAccount(t *testing.T) {
	for name, passwd := range map[string]string{
		"lpanel":             "root:x:0:0:root:/root:/bin/bash\nlpanel:x:999:989::/opt/lightpanel:/usr/sbin/nologin\n",
		"lightpanel-adminer": "root:x:0:0:root:/root:/bin/bash\nlightpanel-adminer:x:995:985::/nonexistent:/usr/sbin/nologin\n",
	} {
		root := t.TempDir()
		write(t, root, "/etc/passwd", passwd)
		m, _ := migrator(root, &fakeHost{t: t, root: root})
		if need, err := m.Needed(); !need || err != nil {
			t.Errorf("%s : compte système de l'ancien produit ignoré : %v %v", name, need, err)
		}
	}
}
