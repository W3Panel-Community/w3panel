package rootop

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"w3panel/internal/phpfpm"
)

// Dossiers gérés, créés dans la fausse racine des essais.
var managedDirs = []string{vhostDir, "/etc/w3panel/php-fpm/8.3", cronDir, logrotateDir, sslDir, wafSitesDir, wafActiveDir, wafAuditDir,
	basicAuthDir, cloudflareDir, redisConfDir, "/etc/proftpd", nginxLogRoot, filepath.Dir(logrotateTemplate), "/var/lib/w3panel", "/root"}

// testLogrotate : modèle logrotate du paquet (forme de resources/etc/logrotate/template).
const testLogrotate = "/var/log/w3panel/nginx/{{user}}/*.log {\n    su root {{group}}\n    create 0640 root {{group}}\n}\n"

// owner : propriétaire demandé pour un fichier écrit.
type owner struct{ uid, gid int }

// fileHost : Host dont les fichiers vont dans une fausse racine ; les changements de
// propriétaire sont notés (l'essai ne tourne pas en root).
func fileHost(t *testing.T) (*Host, map[string]owner) {
	t.Helper()
	h, _ := newHost(t, 0)
	h.FSRoot = t.TempDir()
	for _, d := range managedDirs {
		if err := os.MkdirAll(h.fs(d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(h.fs(logrotateTemplate), []byte(testLogrotate), 0o644); err != nil {
		t.Fatal(err)
	}
	owners := map[string]owner{}
	h.Chown = func(path string, uid, gid int) error {
		owners[strings.TrimPrefix(path, h.FSRoot)] = owner{uid, gid}
		return nil
	}
	return h, owners
}

// file lance « file <args> » avec ce contenu sur l'entrée.
func file(h *Host, stdin string, args ...string) (int, error) {
	return h.File(args, strings.NewReader(stdin))
}

// mustWrite attend une écriture acceptée et renvoie le fichier écrit.
func mustWrite(t *testing.T, h *Host, path, content string) os.FileInfo {
	t.Helper()
	if code, err := file(h, content, "write", path); code != 0 || err != nil {
		t.Fatalf("%s refusé : %d %v", path, code, err)
	}
	got, err := os.ReadFile(h.fs(path))
	if err != nil || string(got) != content {
		t.Fatalf("%s : contenu %q (%v)", path, got, err)
	}
	st, _ := os.Stat(h.fs(path))
	return st
}

// fileRefused attend un refus (code 2, ErrRefused) qui ne laisse aucun fichier.
func fileRefused(t *testing.T, h *Host, name, stdin string, args ...string) {
	t.Helper()
	code, err := file(h, stdin, args...)
	if code != CodeRefused || !errors.Is(err, ErrRefused) {
		t.Errorf("%s accepté : file %v → %d %v", name, args, code, err)
	}
	if len(args) > 1 && (args[0] == "write" || args[0] == "check") {
		if _, statErr := os.Lstat(h.fs(args[1])); statErr == nil && !strings.HasSuffix(args[1], ".exists") {
			if b, _ := os.ReadFile(h.fs(args[1])); string(b) == stdin {
				t.Errorf("%s : fichier écrit malgré le refus", name)
			}
		}
	}
}

// Contenus valides, tels que le panneau les écrit.
const (
	okVhost = "server {\n  listen 443 ssl http2;\n  server_name www.example.com;\n  root /home/example/htdocs/www.example.com;\n" +
		"  ssl_certificate_key /etc/nginx/ssl-certificates/www.example.com.key;\n  ssl_certificate /etc/nginx/ssl-certificates/www.example.com.crt;\n" +
		"  access_log /var/log/w3panel/nginx/example/access.log w3panel;\n  error_log /var/log/w3panel/nginx/example/error.log;\n" +
		"  include /etc/nginx/modsecurity/active/www.example.com.conf;\n  location ~ \\.php$ {\n    include fastcgi_params;\n" +
		"    fastcgi_param PHP_VALUE \"error_log=/home/example/logs/php/error.log;\\n memory_limit=512M;\";\n" +
		"    fastcgi_pass unix:/run/php/w3panel-example-8.3.sock;\n  }\n  location / {\n    access_log off;\n    try_files $uri $uri/ /index.php?$args;\n  }\n}\n"
	okCron     = "MAILTO=\"\"\n*/5 * * * * example /usr/bin/php8.3 /home/example/htdocs/a.php  --x=1\n0 4 1,15 * 1-5 example /home/example/b.sh\n"
	okWAFSite  = "# Écrit par W3Panel : pare-feu applicatif de www.example.com (mode detection). Ne pas modifier :\n# réécrit.\nmodsecurity on;\nmodsecurity_rules '\n  SecRuleEngine DetectionOnly\n  SecAuditLog /var/log/w3panel/modsecurity/www.example.com.log\n  SecAction \"id:10001,phase:1,pass,nolog,t:none,setvar:tx.wordpress-rule-exclusions-plugin_enabled=1\"\n  SecAction \"id:10002,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=942100\"\n  SecRule REQUEST_FILENAME \"@beginsWith /wp-admin/\" \"id:10003,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=941100\"\n';\n"
	okSettings = "# Réglages globaux.\n# Ne pas modifier.\nSecAction \"id:900000,phase:1,pass,t:none,nolog,tag:'OWASP_CRS',setvar:tx.blocking_paranoia_level=2\"\nSecAction \"id:900110,phase:1,pass,t:none,nolog,tag:'OWASP_CRS',setvar:tx.inbound_anomaly_score_threshold=5,setvar:tx.outbound_anomaly_score_threshold=4\"\n"
	okRclone   = "[remote]\ntype = sftp\nshell_type = unix\ndisable_hashcheck = true\nhost = backup.example.org\nuser = save\nkey_file = /root/.config/rclone/keys/id_ed25519\nport = 22\nknown_hosts_file = /root/.config/rclone/known_hosts\n"
	okKey      = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgg0KvF0b+U+yocqOJ\n-----END PRIVATE KEY-----\n\n"
	okCert     = "-----BEGIN CERTIFICATE-----\nMIIBhTCCASugAwIBAgIQIRi6zePL6mKjOipn+dNuaTAKBggqhkjOPQQDAjASMRAw\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nMIIBhTCCASugAwIBAgIQIRi6zePL6mKjOipn+dNuaTAKBggqhkjOPQQDAjASMRAw\n-----END CERTIFICATE-----\n\n"
)

// okPool : pool du site www.example.com en PHP 8.3, tel que le panneau l'écrit.
func okPool() string {
	return phpfpm.Build(phpfpm.Pool{Name: "www.example.com", Socket: phpfpm.SocketPath("example", "8.3"), User: "example", Group: "example", WebUser: "www-data"}) + "\n"
}

// okLogrotate : fichier logrotate du compte.
func okLogrotate(account string) string {
	return strings.NewReplacer("{{user}}", account, "{{group}}", account).Replace(testLogrotate) + "\n"
}

// Chaque fichier géré s'écrit à son chemin, avec le mode et le groupe fixés du côté root : le
// panneau ne les donne pas. Clé d'un certificat et configuration de rclone en 0600 ; fichier
// basic auth en root:www-data 0640 (AI-16) ; journaux d'un site en root:<site> 0640.
func TestFileModes(t *testing.T) {
	h, owners := fileHost(t)
	if code, err := file(h, "", "mkdir", rcloneDir); code != 0 || err != nil {
		t.Fatal(code, err)
	}
	if code, err := file(h, "", "mkdir", nginxLogRoot+"/example"); code != 0 || err != nil {
		t.Fatal(code, err)
	}
	if code, err := file(h, "", "mkdir", acmeDir); code != 0 || err != nil {
		t.Fatal(code, err)
	}
	for _, c := range []struct {
		path, content string
		mode          os.FileMode
		gid           int
	}{
		{vhostDir + "/www.example.com.conf", okVhost, 0o640, 999},
		{panelVhost, "server {\n  listen 443 ssl http2;\n  server_name cp.example.org;\n  ssl_certificate /home/wpanel/services/nginx/ssl-certificates/custom-domain.crt;\n  ssl_certificate_key /home/wpanel/services/nginx/ssl-certificates/custom-domain.key;\n  return 301 https://cp.example.org:8443$request_uri;\n}\n", 0o640, 999},
		{"/etc/w3panel/php-fpm/8.3/www.example.com.conf", okPool(), 0o640, 999},
		// Réglages PHP du site dans le pool (22 nov. 2026) : autres valeurs acceptées.
		{"/etc/w3panel/php-fpm/8.3/shop.example.com.conf", phpfpm.Build(phpfpm.Pool{Name: "shop.example.com", Socket: phpfpm.SocketPath("example", "8.3"), User: "example", Group: "example", WebUser: "www-data",
			Limits: phpfpm.Limits{MemoryLimit: "2G", MaxExecutionTime: "600", MaxInputTime: "-1", MaxInputVars: "50000"}}) + "\n", 0o640, 999},
		{cronDir + "/example", okCron, 0o640, 999},
		{backupCron, "MAILTO=\"\"\n0 */6 * * * wpanel /usr/bin/nice -n 10 /usr/bin/ionice -c2 -n7 /usr/bin/wpanelctl remote-backup:create --delay=true 2>&1 | /usr/bin/systemd-cat -t w3panel-cron\n", 0o644, 0},
		{logrotateDir + "/example", okLogrotate("example"), 0o644, 0},
		{sslDir + "/www.example.com.key", okKey, 0o600, 0},
		{sslDir + "/www.example.com.key.new", okKey, 0o600, 0},
		{sslDir + "/www.example.com.crt", okCert, 0o644, 0},
		{wafSettings, okSettings, 0o644, 0},
		{wafSitesDir + "/www.example.com.conf", okWAFSite, 0o644, 0},
		{basicAuthDir + "/www.example.com", "john:$6$rounds=5000$abc$def/ghi.\n", 0o640, 33},
		{cloudflareDir + "/ips", "allow 173.245.48.0/20;\nallow 2400:cb00::/32;\ndeny all;", 0o644, 0},
		{cloudflareDir + "/realip.conf", "set_real_ip_from 173.245.48.0/20;\nreal_ip_header CF-Connecting-IP;", 0o644, 0},
		{cloudflareDir + "/geo-ranges", "173.245.48.0/20 1;\n2400:cb00::/32 1;", 0o644, 0},
		{cloudflareDir + "/ips", "", 0o644, 0},
		// Adresses seules, sans préfixe, sous leur forme canonique (ARC2-011).
		{cloudflareDir + "/ips", "allow 203.0.113.7;\nallow 2001:db8::1;\ndeny all;", 0o644, 0},
		{cloudflareDir + "/realip.conf", "set_real_ip_from 2400:cb00::/32;\nset_real_ip_from 2001:db8::1;\nreal_ip_header CF-Connecting-IP;", 0o644, 0},
		{redisConfDir + "/example.conf", "MAXMEMORY=64mb\n", 0o644, 0},
		{phpForbiddenFile, "# Extensions PHP interdites (PHP-FPM), une par ligne.\ncurl\ngd\n", 0o644, 0},
		{phpForbiddenFile, "# Extensions désactivées.\nftp\n* gd\n8.3 xdebug\n", 0o644, 0},
		{panelDomainFile, "cp.example.org", 0o644, 0},
		{rcloneConf, okRclone, 0o600, 0},
		{rcloneKnownHosts, "[backup.example.org]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEm8\nbackup.example.org ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ==\n", 0o600, 0},
		{rcloneKnownHostsTmp, "backup.example.org ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTY=\n", 0o600, 0},
		{acmeDir + "/tok_EN-1", "tok_EN-1.thumb-print_123", 0o644, 0},
		{nginxLogRoot + "/example/access.log", "", 0o640, 1001},
		{nginxLogRoot + "/example/error.log", "", 0o640, 1001},
	} {
		st := mustWrite(t, h, c.path, c.content)
		if st.Mode().Perm() != c.mode {
			t.Errorf("%s : mode %o, attendu %o", c.path, st.Mode().Perm(), c.mode)
		}
		var last owner
		for p, o := range owners {
			if filepath.Dir(p) == filepath.Dir(c.path) && strings.HasPrefix(filepath.Base(p), ".w3panel-") {
				last = o
				delete(owners, p)
			}
		}
		if last != (owner{0, c.gid}) {
			t.Errorf("%s : propriétaire %+v, attendu root et le groupe %d", c.path, last, c.gid)
		}
		// Aucun fichier temporaire laissé.
		entries, _ := os.ReadDir(filepath.Dir(h.fs(c.path)))
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".w3panel-") {
				t.Errorf("%s : fichier temporaire %s laissé", c.path, e.Name())
			}
		}
	}
	// Dossiers : mode et groupe fixés aussi.
	for dir, want := range map[string]struct {
		mode os.FileMode
		gid  int
	}{rcloneDir: {0o700, 0}, nginxLogRoot + "/example": {0o750, 1001}, acmeDir: {0o755, 0}} {
		st, err := os.Stat(h.fs(dir))
		if err != nil || st.Mode().Perm() != want.mode || owners[dir] != (owner{0, want.gid}) {
			t.Errorf("%s : %v %v %+v", dir, st.Mode().Perm(), err, owners[dir])
		}
	}
}

// Les dossiers parents créés avec un dossier géré sont en 0755 même sous le masque du service du
// panneau (UMask=0027) : en 0750, nginx ne traversait pas « .well-known » et les défis Let's
// Encrypt du domaine du panneau répondaient 404. Un parent déjà présent garde son mode.
func TestMkdirParentsIgnoreUmask(t *testing.T) {
	h, _ := fileHost(t)
	kept := h.fs("/var/lib/w3panel")
	if err := os.Chmod(kept, 0o711); err != nil {
		t.Fatal(err)
	}
	old := syscall.Umask(0o027)
	defer syscall.Umask(old)
	if code, err := file(h, "", "mkdir", acmeDir); code != 0 || err != nil {
		t.Fatal(code, err)
	}
	for dir := h.fs(acmeDir); dir != kept; dir = filepath.Dir(dir) {
		if st, err := os.Stat(dir); err != nil || st.Mode().Perm() != 0o755 {
			t.Errorf("%s : %v %v, attendu 0755", dir, st, err)
		}
	}
	if st, err := os.Stat(kept); err != nil || st.Mode().Perm() != 0o711 {
		t.Errorf("dossier déjà présent : mode changé (%v %v)", st, err)
	}
}

// SEC-07 (audit du 3 déc. 2026) : « file perm » repose le mode et le groupe d'un vhost ou d'un
// pool écrit en 0644 par une version précédente, sans toucher au contenu ; fichier absent : rien
// (code 1) ; lien, chemin non géré ou dossier : refusé.
func TestFilePerm(t *testing.T) {
	h, owners := fileHost(t)
	vhost := vhostDir + "/www.example.com.conf"
	os.WriteFile(h.fs(vhost), []byte(okVhost), 0o644)
	if code, err := file(h, "", "perm", vhost); code != 0 || err != nil {
		t.Fatalf("perm : %d %v", code, err)
	}
	if st, _ := os.Stat(h.fs(vhost)); st.Mode().Perm() != 0o640 || owners[vhost] != (owner{0, 999}) {
		t.Fatalf("vhost : %o %+v", st.Mode().Perm(), owners[vhost])
	}
	if b, _ := os.ReadFile(h.fs(vhost)); string(b) != okVhost {
		t.Fatal("contenu changé")
	}
	if code, err := file(h, "", "perm", vhostDir+"/absent.example.com.conf"); code != CodeNothing || err != nil {
		t.Fatalf("absent : %d %v", code, err)
	}
	os.Symlink("/etc/shadow", h.fs(vhostDir+"/lien.example.com.conf"))
	fileRefused(t, h, "lien", "", "perm", vhostDir+"/lien.example.com.conf")
	fileRefused(t, h, "chemin non géré", "", "perm", "/etc/shadow")
	fileRefused(t, h, "dossier", "", "perm", rcloneDir)
	fileRefused(t, h, "sans chemin", "", "perm")
}

// Tout chemin hors de la table est refusé : c'est ce qui remplace « install fichier
// /etc/sudoers.d/x », « rm /etc/passwd » ou « ln -s » en root.
func TestFilePathsRefused(t *testing.T) {
	h, _ := fileHost(t)
	for _, p := range []string{
		"/etc/sudoers.d/w3panel", "/etc/sudoers.d/x", "/etc/passwd", "/etc/shadow", "/etc/cron.d/../sudoers.d/x", "/etc/cron.d", "/etc/cron.d/",
		"/etc/cron.d/Root", "/etc/cron.d/a.b", "/etc/cron.d/example/x", "/etc/crontab", "/etc/cron.daily/x", "/root/.ssh/authorized_keys",
		"/root/.config/rclone/autre.conf", "/root/.bashrc", "/home/example/.ssh/authorized_keys", "/home/wpanel/.bashrc",
		"/etc/nginx/nginx.conf", "/etc/nginx/conf.d/x.conf", "/etc/nginx/sites-enabled/x", "/etc/nginx/sites-enabled/www.example.com.conf.bak",
		"/etc/nginx/sites-enabled/sans-point.conf", "/etc/nginx/sites-enabled/a..b.conf", "/etc/nginx/sites-enabled/www.example.com.conf/x",
		"/etc/php/8.3/fpm/php-fpm.conf", "/etc/php/8.3/fpm/pool.d/www.conf", "/etc/php/9.9/fpm/pool.d/www.example.com.conf", "/etc/php/8.3/cli/conf.d/x.ini",
		"/etc/nginx/ssl-certificates/www.example.com.pem", "/etc/nginx/ssl-certificates/www.example.com.key.old", "/etc/nginx/modsecurity/crs/x.conf",
		"/etc/nginx/modsecurity/sites/x.conf", "/etc/nginx/basic-auth/sans-point", "/etc/nginx/cloudflare/autre", "/etc/w3panel/config.toml",
		"/etc/w3panel/app_secret", "/etc/w3panel/redis/example", "/etc/systemd/system/x.service", "/usr/bin/wpanelctl", "/usr/lib/w3panel/libexec/w3panel-root",
		"/var/lib/w3panel/acme/x", "/var/lib/w3panel/acme/.well-known/acme-challenge/a.b", "/var/lib/w3panel/acme/.well-known/acme-challenge/a/b",
		"/var/log/w3panel/nginx/example/autre.log", "/var/log/w3panel/nginx", "/var/log/auth.log", "/etc/proftpd/proftpd.conf",
		"etc/cron.d/example", "/etc//cron.d/example", "/etc/cron.d/example\n", "",
	} {
		fileRefused(t, h, "écriture de "+p, "x\n", "write", p)
		fileRefused(t, h, "suppression de "+p, "", "remove", p)
		fileRefused(t, h, "dossier "+p, "", "mkdir", p)
	}
	// Opérations hors de ce qu'un chemin permet.
	for name, args := range map[string][]string{
		"écriture d'un dossier":            {"write", wafDir},
		"écriture de l'ancien vhost":       {"write", legacyPanelVhost},
		"écriture de la copie du pare-feu": {"write", wafActiveDir + "/www.example.com.conf"},
		"écriture du journal d'audit":      {"write", wafAuditDir + "/www.example.com.log"},
		"suppression des réglages WAF":     {"remove", wafSettings},
		"suppression du dossier WAF":       {"remove", wafDir},
		"suppression du dossier rclone":    {"remove", rcloneDir},
		"suppression des extensions":       {"remove", phpForbiddenFile},
		"dossier à la place d'un fichier":  {"mkdir", cronDir + "/example"},
		"opération inconnue":               {"chmod", cronDir + "/example"},
		"lien":                             {"link", "/etc/shadow", cronDir + "/example"},
		"sans chemin":                      {"write"},
		"deux chemins":                     {"write", cronDir + "/example", cronDir + "/shop"},
		"sans opération":                   {},
	} {
		fileRefused(t, h, name, okCron, args...)
	}
}

// Suppressions : fichier absent sans erreur, dossier de journaux retiré avec son contenu, et
// jamais un fichier de cron.d ou de logrotate.d qui n'a pas été écrit par W3Panel.
func TestFileRemove(t *testing.T) {
	h, _ := fileHost(t)
	mustWrite(t, h, cronDir+"/example", okCron)
	if code, err := file(h, "", "remove", cronDir+"/example"); code != 0 || err != nil {
		t.Fatal(code, err)
	}
	if _, err := os.Stat(h.fs(cronDir + "/example")); err == nil {
		t.Fatal("fichier cron gardé")
	}
	// Absent : rien à faire (la suppression d'un site se rejoue).
	if code, err := file(h, "", "remove", cronDir+"/example"); code != 0 || err != nil {
		t.Fatal(code, err)
	}
	// Compte déjà supprimé : le fichier part s'il a la forme de ceux de W3Panel.
	os.WriteFile(h.fs(cronDir+"/ancien"), []byte("MAILTO=\"\"\n0 4 * * * ancien /home/ancien/a.sh\n"), 0o644)
	os.WriteFile(h.fs(logrotateDir+"/ancien"), []byte(okLogrotate("ancien")), 0o644)
	for _, p := range []string{cronDir + "/ancien", logrotateDir + "/ancien"} {
		if code, err := file(h, "", "remove", p); code != 0 || err != nil {
			t.Errorf("%s gardé : %d %v", p, code, err)
		}
	}
	// Fichiers d'autres paquets : jamais retirés, même sous un nom qui a la forme d'un compte.
	for path, content := range map[string]string{
		cronDir + "/e2scrub_all": "30 3 * * 0 root test -e /run/systemd/system || /sbin/e2scrub_all\n",
		cronDir + "/php":         "09,39 * * * * root [ -x /usr/lib/php/sessionclean ] && /usr/lib/php/sessionclean\n",
		cronDir + "/certbot":     "MAILTO=\"\"\n0 */12 * * * root certbot -q renew\n",
		logrotateDir + "/nginx":  "/var/log/nginx/*.log {\n  daily\n}\n",
		logrotateDir + "/apt":    "/var/log/apt/term.log {\n  rotate 12\n}\n",
	} {
		os.WriteFile(h.fs(path), []byte(content), 0o644)
		fileRefused(t, h, "suppression de "+path, "", "remove", path)
		if _, err := os.Stat(h.fs(path)); err != nil {
			t.Errorf("%s retiré", path)
		}
	}
	// Compte d'un site présent : son fichier part quelle que soit sa forme (retouché à la main).
	os.WriteFile(h.fs(cronDir+"/shop"), []byte("# retouché\n* * * * * shop /home/shop/a.sh\n"), 0o644)
	if code, err := file(h, "", "remove", cronDir+"/shop"); code != 0 || err != nil {
		t.Errorf("fichier cron d'un site présent gardé : %d %v", code, err)
	}
	// Noms réservés : jamais, même absents.
	for _, p := range []string{cronDir + "/root", logrotateDir + "/wpanel", nginxLogRoot + "/root", nginxLogRoot + "/nginx"} {
		fileRefused(t, h, "suppression de "+p, "", "remove", p)
	}
	// Dossier des journaux d'un site : retiré avec ses journaux, compte présent ou non.
	dir := nginxLogRoot + "/parti"
	os.MkdirAll(h.fs(dir), 0o750)
	os.WriteFile(h.fs(dir+"/access.log-2026-11-18.gz"), []byte("x"), 0o640)
	if code, err := file(h, "", "remove", dir); code != 0 || err != nil {
		t.Fatal(code, err)
	}
	if _, err := os.Stat(h.fs(dir)); err == nil {
		t.Fatal("dossier des journaux gardé")
	}
}

// Renommage : seulement <certificat>.new vers <certificat>, dans le dossier des certificats.
func TestFileRename(t *testing.T) {
	h, _ := fileHost(t)
	key := sslDir + "/www.example.com.key"
	mustWrite(t, h, key, okKey)
	mustWrite(t, h, key+".new", strings.Replace(okKey, "MIGH", "MIGX", 1))
	if code, err := file(h, "", "rename", key+".new", key); code != 0 || err != nil {
		t.Fatal(code, err)
	}
	if b, _ := os.ReadFile(h.fs(key)); !strings.Contains(string(b), "MIGX") {
		t.Fatal("clé non remplacée")
	}
	for name, args := range map[string][]string{
		"vers un autre domaine":    {"rename", key + ".new", sslDir + "/shop.example.com.key"},
		"clé vers certificat":      {"rename", key + ".new", sslDir + "/www.example.com.crt"},
		"fichier en place":         {"rename", key, key},
		"dans l'autre sens":        {"rename", key, key + ".new"},
		"vhost":                    {"rename", vhostDir + "/www.example.com.conf", vhostDir + "/shop.example.com.conf"},
		"cron vers sudoers":        {"rename", cronDir + "/example", "/etc/sudoers.d/example"},
		"certificat vers cron":     {"rename", key + ".new", cronDir + "/example"},
		"fichier hors de la table": {"rename", "/tmp/x.new", "/tmp/x"},
	} {
		fileRefused(t, h, name, "", args...)
	}
}

// Un lien posé à la place d'un fichier géré est remplacé, jamais suivi : l'écriture passe par
// un fichier temporaire renommé.
func TestFileWriteReplacesSymlink(t *testing.T) {
	h, _ := fileHost(t)
	victim := filepath.Join(h.FSRoot, "victime")
	os.WriteFile(victim, []byte("intact"), 0o600)
	if err := os.Symlink(victim, h.fs(cronDir+"/example")); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, h, cronDir+"/example", okCron)
	if b, _ := os.ReadFile(victim); string(b) != "intact" {
		t.Fatalf("lien suivi : %q", b)
	}
	if st, _ := os.Lstat(h.fs(cronDir + "/example")); st.Mode()&os.ModeSymlink != 0 {
		t.Fatal("lien gardé")
	}
}

// « check » applique les mêmes contrôles sans rien écrire (w3panel-rclone test,
// w3panel-setup à la mise à jour).
func TestFileCheckWritesNothing(t *testing.T) {
	h, _ := fileHost(t)
	if code, err := file(h, okCron, "check", cronDir+"/example"); code != 0 || err != nil {
		t.Fatal(code, err)
	}
	if _, err := os.Stat(h.fs(cronDir + "/example")); err == nil {
		t.Fatal("check a écrit le fichier")
	}
	fileRefused(t, h, "check d'un contenu refusé", "MAILTO=\"\"\n0 4 * * * root /bin/sh\n", "check", cronDir+"/example")
	// Contenu trop long.
	fileRefused(t, h, "contenu de plus de 2 Mio", strings.Repeat("#\n", MaxFileSize/2+1), "write", phpForbiddenFile)
}

// Contenus refusés, fichier par fichier : ce qu'un compte wpanel compromis écrirait pour
// obtenir root ou agir sous un autre compte.
func TestFileContentsRefused(t *testing.T) {
	h, _ := fileHost(t)
	pool := "/etc/w3panel/php-fpm/8.3/www.example.com.conf"
	for name, c := range map[string][2]string{
		// cron : chaque ligne sous le compte du fichier, aucune variable.
		"cron sous root":             {cronDir + "/example", "MAILTO=\"\"\n0 4 * * * root /bin/sh -c id\n"},
		"cron sous un autre site":    {cronDir + "/example", "MAILTO=\"\"\n0 4 * * * shop /home/shop/a.sh\n"},
		"cron avec SHELL":            {cronDir + "/example", "MAILTO=\"\"\nSHELL=/tmp/x\n0 4 * * * example /home/example/a.sh\n"},
		"cron sans MAILTO":           {cronDir + "/example", "0 4 * * * example /home/example/a.sh\n"},
		"cron avec @reboot":          {cronDir + "/example", "MAILTO=\"\"\n@reboot root /bin/sh\n"},
		"cron sans commande":         {cronDir + "/example", "MAILTO=\"\"\n0 4 * * * example \n"},
		"cron, planification":        {cronDir + "/example", "MAILTO=\"\"\n0 4 * * PATH=/tmp example /home/example/a.sh\n"},
		"cron, tabulation":           {cronDir + "/example", "MAILTO=\"\"\n0 4 * * *\troot /bin/sh\n"},
		"cron, retour chariot":       {cronDir + "/example", "MAILTO=\"\"\n0 4 * * * example /a.sh\r0 4 * * * root /bin/sh\n"},
		"cron sans saut final":       {cronDir + "/example", "MAILTO=\"\"\n0 4 * * * example /home/example/a.sh"},
		"cron d'un compte hors site": {cronDir + "/ubuntu", "MAILTO=\"\"\n0 4 * * * ubuntu /bin/sh\n"},
		"cron d'un compte SSH":       {cronDir + "/bob-ssh", "MAILTO=\"\"\n0 4 * * * bob-ssh /bin/sh\n"},
		"cron d'un compte absent":    {cronDir + "/inconnu", "MAILTO=\"\"\n0 4 * * * inconnu /bin/sh\n"},
		"sauvegarde sous root":       {backupCron, "MAILTO=\"\"\n0 4 * * * root /usr/bin/nice -n 10 /usr/bin/ionice -c2 -n7 /usr/bin/wpanelctl remote-backup:create --delay=true 2>&1 | /usr/bin/systemd-cat -t w3panel-cron\n"},
		"sauvegarde, autre commande": {backupCron, "MAILTO=\"\"\n0 4 * * * wpanel /usr/bin/nice -n 10 /usr/bin/ionice -c2 -n7 id 2>&1 | /usr/bin/systemd-cat -t w3panel-cron\n"},
		"sauvegarde, seconde ligne":  {backupCron, "MAILTO=\"\"\n0 4 * * * wpanel /usr/bin/nice -n 10 /usr/bin/ionice -c2 -n7 /usr/bin/wpanelctl remote-backup:create --delay=true 2>&1 | /usr/bin/systemd-cat -t w3panel-cron\n* * * * * root id\n"},
		// Ancienne forme (OPS-15, « &> » lu par sh comme « & ») : réécrite par w3panel-setup (G-382).
		"sauvegarde, ancienne forme": {backupCron, "MAILTO=\"\"\n0 4 * * * wpanel /usr/bin/bash -c \"/usr/bin/wpanelctl remote-backup:create --delay=true\" &> /dev/null\n"},
		// Pool PHP-FPM : rendu du côté root.
		"pool sous root":                {pool, strings.Replace(okPool(), "user = example", "user = root", 1)},
		"pool d'un autre site":          {pool, strings.ReplaceAll(okPool(), "example\n", "shop\n")},
		"pool, ligne ajoutée":           {pool, okPool() + "php_admin_value[auto_prepend_file] = /tmp/x.php\n"},
		"pool, socket d'un autre":       {pool, strings.Replace(okPool(), "w3panel-example-8.3.sock", "w3panel-shop-8.3.sock", 1)},
		"pool, journal":                 {pool, strings.Replace(okPool(), "catch_workers_output = yes", "access.log = /etc/cron.d/x", 1)},
		"pool, réglage trafiqué":        {pool, strings.Replace(okPool(), "memory_limit] = 512M", "memory_limit] = 512M\nuser = root", 1)},
		"pool, réglage d'autre forme":   {pool, strings.Replace(okPool(), "max_input_vars] = 10000", "max_input_vars] = 1e9", 1)},
		"pool d'un autre domaine":       {"/etc/w3panel/php-fpm/8.3/shop.example.com.conf", okPool()},
		"pool entier sous root":         {pool, phpfpm.Build(phpfpm.Pool{Name: "www.example.com", Socket: phpfpm.SocketPath("root", "8.3"), User: "root", Group: "root", WebUser: "www-data"}) + "\n"},
		"pool entier, compte hors site": {pool, phpfpm.Build(phpfpm.Pool{Name: "www.example.com", Socket: phpfpm.SocketPath("ubuntu", "8.3"), User: "ubuntu", Group: "ubuntu", WebUser: "www-data"}) + "\n"},
		// Vhosts : le contenu passe par le contrôle des vhosts (vhost_test.go).
		"vhost, journal dans cron.d":  {vhostDir + "/www.example.com.conf", "server {\n  access_log /etc/cron.d/x;\n}\n"},
		"vhost du panneau, journal":   {panelVhost, "server {\n  access_log /etc/cron.d/x;\n}\n"},
		"vhost du panneau, inclusion": {panelVhost, "server {\n  include /etc/shadow;\n}\n"},
		"pool d'une autre version":    {"/etc/w3panel/php-fpm/8.4/www.example.com.conf", okPool()},
		// logrotate : modèle du paquet seulement.
		"logrotate avec script":        {logrotateDir + "/example", okLogrotate("example") + "/tmp/x {\n  postrotate\n    id\n  endscript\n}\n"},
		"logrotate d'un autre compte":  {logrotateDir + "/example", okLogrotate("shop")},
		"logrotate d'un compte absent": {logrotateDir + "/inconnu", okLogrotate("inconnu")},
		// Certificats : PEM seulement.
		"clé qui n'est pas du PEM":     {sslDir + "/www.example.com.key", "ssl_certificate /etc/shadow;\n"},
		"certificat à la place de clé": {sslDir + "/www.example.com.key", okCert},
		"clé à la place du certificat": {sslDir + "/www.example.com.crt", okKey},
		"texte après le PEM":           {sslDir + "/www.example.com.crt", okCert + "include /etc/shadow;\n"},
		"certificat vide":              {sslDir + "/www.example.com.crt", ""},
		// Pare-feu applicatif.
		"WAF, journal ailleurs":       {wafSitesDir + "/www.example.com.conf", strings.Replace(okWAFSite, "/var/log/w3panel/modsecurity/www.example.com.log", "/etc/cron.d/x", 1)},
		"WAF, journal d'un autre":     {wafSitesDir + "/www.example.com.conf", strings.Replace(okWAFSite, "modsecurity/www.example.com.log", "modsecurity/shop.example.com.log", 1)},
		"WAF, règle libre":            {wafSitesDir + "/www.example.com.conf", strings.Replace(okWAFSite, "  SecAction \"id:10002", "  SecRule ARGS \"@rx .\" \"id:1,exec:/tmp/x\"\n  SecAction \"id:10002", 1)},
		"WAF, sortie des apostrophes": {wafSitesDir + "/www.example.com.conf", strings.Replace(okWAFSite, "';\n", "';\naccess_log /etc/cron.d/x;\n", 1)},
		"WAF, fichier de règles":      {wafSitesDir + "/www.example.com.conf", "modsecurity on;\nmodsecurity_rules_file /etc/shadow;\n"},
		"WAF, chemin avec guillemet":  {wafSitesDir + "/www.example.com.conf", strings.Replace(okWAFSite, "@beginsWith /wp-admin/", "@beginsWith /a\" \"id:1,exec:/x", 1)},
		"réglages WAF, autre action":  {wafSettings, okSettings + "SecAuditLog /etc/cron.d/x\n"},
		"réglages WAF, inclusion":     {wafSettings, "Include /etc/shadow\n" + okSettings},
		"réglages WAF incomplets":     {wafSettings, "# rien\n"},
		"réglages WAF, continuation":  {wafSettings, "# commentaire \\\n" + okSettings},
		// Autres fichiers inclus par nginx.
		"basic auth, deux lignes":     {basicAuthDir + "/www.example.com", "john:hash\nroot:hash\n"},
		"basic auth sans empreinte":   {basicAuthDir + "/www.example.com", "john\n"},
		"plages, directive":           {cloudflareDir + "/ips", "allow 1.1.1.1;\naccess_log /etc/cron.d/x;\ndeny all;"},
		"plages, sans deny":           {cloudflareDir + "/ips", "allow 1.1.1.1;\n"},
		"plages, adresse invalide":    {cloudflareDir + "/ips", "allow 1.1.1.1; include /etc/shadow;\ndeny all;"},
		"realip, autre en-tête":       {cloudflareDir + "/realip.conf", "set_real_ip_from 1.1.1.1;\nreal_ip_header X-Forwarded-For;"},
		"geo, valeur":                 {cloudflareDir + "/geo-ranges", "1.1.1.1 1;\ninclude /etc/shadow;"},
		"redis, autre variable":       {redisConfDir + "/example.conf", "MAXMEMORY=64mb\nLD_PRELOAD=/tmp/x.so\n"},
		"redis d'un compte hors site": {redisConfDir + "/ubuntu.conf", "MAXMEMORY=64mb\n"},
		"extensions, nom invalide":    {phpForbiddenFile, "curl\n../../x\n"},
		"extensions, portée invalide": {phpForbiddenFile, "8.x curl\n"},
		"extensions, deux espaces":    {phpForbiddenFile, "8.3  curl\n"},
		"extensions, trois champs":    {phpForbiddenFile, "8.3 curl gd\n"},
		"domaine du panneau":          {panelDomainFile, "cp.example.org\n$(id)\n"},
		"défi, contenu":               {acmeDir + "/tok", "<script>\n"},
		"journal non vide":            {nginxLogRoot + "/example/access.log", "x"},
		"journal d'un compte absent":  {nginxLogRoot + "/inconnu/access.log", ""},
		// ARC2-011 : adresse IPv6 avec zone. netip.ParseAddr prend pour zone tout ce qui suit
		// « % » : la ligne portait du texte libre, que nginx lisait comme d'autres directives.
		"realip, zone":                {cloudflareDir + "/realip.conf", "set_real_ip_from fe80::1%eth0;\nreal_ip_header CF-Connecting-IP;"},
		"realip, zone et directive":   {cloudflareDir + "/realip.conf", "set_real_ip_from fe80::1%eth0; server_tokens off;\nreal_ip_header CF-Connecting-IP;"},
		"plages, zone et directive":   {cloudflareDir + "/ips", "allow fe80::1%eth0; server_tokens off;\ndeny all;"},
		"geo, zone et directive":      {cloudflareDir + "/geo-ranges", "fe80::1%eth0 1; default 1;"},
		"plages, forme non canonique": {cloudflareDir + "/ips", "allow 2400:CB00::/32;\ndeny all;"},
		// rclone : un distant local ou une commande ssh donneraient root.
		"rclone local":            {rcloneConf, "[remote]\ntype = local\n"},
		"rclone alias":            {rcloneConf, "[remote]\ntype = alias\nremote = /etc\n"},
		"rclone crypt":            {rcloneConf, "[remote]\ntype = crypt\nremote = /root\n"},
		"rclone, commande ssh":    {rcloneConf, strings.Replace(okRclone, "port = 22\n", "port = 22\nssh = /bin/sh -c id\n", 1)},
		"rclone, seconde section": {rcloneConf, okRclone + "[autre]\ntype = local\n"},
		"rclone, known_hosts":     {rcloneConf, strings.Replace(okRclone, "/root/.config/rclone/known_hosts", "/etc/shadow", 1)},
		"rclone, key_file":        {rcloneConf, strings.Replace(okRclone, "/root/.config/rclone/keys/id_ed25519", "../../etc/shadow", 1)},
		// G-265 (LP-AUDIT-142) : clé hors du dossier des clés de rclone (clé de root), ou dans un
		// sous-dossier ; S3 avec env_auth sans clés (identifiants AWS de root).
		"rclone, clé de root":       {rcloneConf, strings.Replace(okRclone, "/root/.config/rclone/keys/id_ed25519", "/root/.ssh/id_ed25519", 1)},
		"rclone, clé remontée":      {rcloneConf, strings.Replace(okRclone, "/root/.config/rclone/keys/id_ed25519", "/root/.config/rclone/keys/../../.ssh/id_rsa", 1)},
		"rclone, sous-dossier":      {rcloneConf, strings.Replace(okRclone, "/root/.config/rclone/keys/id_ed25519", "/root/.config/rclone/keys/a/b", 1)},
		"rclone, env_auth sans clé": {rcloneConf, "[remote]\ntype = s3\nprovider = AWS\nenv_auth = true\nregion = eu-west-3\n"},
		"rclone, shell":             {rcloneConf, strings.Replace(okRclone, "shell_type = unix", "shell_type = cmd", 1)},
		"rclone, clé en double":     {rcloneConf, okRclone + "type = local\n"},
		// Deux lignes « type » : rclone et ce contrôle ne garderaient pas forcément la même.
		"rclone, type en double":      {rcloneConf, strings.Replace(okRclone, "[remote]\n", "[remote]\ntype = local\n", 1)},
		"rclone, hôte en double":      {rcloneConf, okRclone + "host = autre.example.org\n"},
		"rclone, autre section":       {rcloneConf, strings.Replace(okRclone, "[remote]", "[autre]", 1)},
		"rclone sans type":            {rcloneConf, "[remote]\nhost = x\n"},
		"rclone, clé d'un autre type": {rcloneConf, "[remote]\ntype = s3\nssh = id\n"},
		"known_hosts, option":         {rcloneKnownHosts, "@cert-authority * ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ==\n"},
		"known_hosts, texte":          {rcloneKnownHosts, "n'importe quoi\n"},
	} {
		fileRefused(t, h, name, c[1], "write", c[0])
		if _, err := os.Lstat(h.fs(c[0])); err == nil {
			t.Errorf("%s : fichier écrit", name)
		}
	}
}

// proftpd.conf n'est jamais reçu du panneau : seule l'adresse l'est, et la directive est
// remplacée ou ajoutée du côté root.
func TestProftpdMasquerade(t *testing.T) {
	for _, c := range []struct{ before, after string }{
		{"ServerName x\nMasqueradeAddress 1.1.1.1\nPort 21\n", "ServerName x\nMasqueradeAddress 8.8.4.4\nPort 21\n"},
		{"ServerName x\nPort 21", "ServerName x\nPort 21\nMasqueradeAddress 8.8.4.4\n"},
		{"MasqueradeAddress 8.8.4.4\n", "MasqueradeAddress 8.8.4.4\n"},
		{"", "MasqueradeAddress 8.8.4.4\n"},
		// G-129 : fichier livré par Ubuntu et Debian, directive seulement en commentaire.
		// Avant : commentaires réécrits (« …MasqueradeAddress 8.8.4.4 »), aucune directive posée.
		{"# MasqueradeAddress 1.2.3.4\n# refresh any configured MasqueradeAddress directives every 8 hours\nInclude /etc/proftpd/conf.d/\n",
			"# MasqueradeAddress 1.2.3.4\n# refresh any configured MasqueradeAddress directives every 8 hours\nInclude /etc/proftpd/conf.d/\nMasqueradeAddress 8.8.4.4\n"},
		{"#MasqueradeAddress 1.2.3.4\n  # MasqueradeAddress 1.2.3.4\n", "#MasqueradeAddress 1.2.3.4\n  # MasqueradeAddress 1.2.3.4\nMasqueradeAddress 8.8.4.4\n"},
		// Directive indentée (bloc <VirtualHost>), casse libre comme ProFTPD : remplacée sur place.
		{"<VirtualHost a>\n\tmasqueradeaddress 1.1.1.1\n</VirtualHost>\n", "<VirtualHost a>\n\tMasqueradeAddress 8.8.4.4\n</VirtualHost>\n"},
		{"MasqueradeAddress 1.1.1.1\n# MasqueradeAddress 2.2.2.2\n  MasqueradeAddress\n", "MasqueradeAddress 8.8.4.4\n# MasqueradeAddress 2.2.2.2\n  MasqueradeAddress 8.8.4.4\n"},
		// Autre directive dont le nom commence pareil : pas touchée.
		{"MasqueradeAddressX 1\n", "MasqueradeAddressX 1\nMasqueradeAddress 8.8.4.4\n"},
	} {
		h, _ := fileHost(t)
		os.WriteFile(h.fs(proftpdConf), []byte(c.before), 0o600)
		if code, err := file(h, "ignoré", "proftpd-masquerade", "8.8.4.4"); code != 0 || err != nil {
			t.Fatal(code, err)
		}
		if got, _ := os.ReadFile(h.fs(proftpdConf)); string(got) != c.after {
			t.Errorf("%q → %q, attendu %q", c.before, got, c.after)
		}
	}
	h, _ := fileHost(t)
	os.WriteFile(h.fs(proftpdConf), []byte("Port 21\n"), 0o644)
	for _, bad := range []string{"::1", "8.8.4.4\nUser root", "8.8.4.4 x", "exemple.com", "08.8.4.4", "8.8.4", ""} {
		fileRefused(t, h, "adresse "+bad, "", "proftpd-masquerade", bad)
	}
	if got, _ := os.ReadFile(h.fs(proftpdConf)); string(got) != "Port 21\n" {
		t.Fatalf("proftpd.conf modifié par un refus : %q", got)
	}
}

// AM-16, refait du côté root : le compte d'un site nomme son fichier de cron.d et de
// logrotate.d. Un nom déjà pris par un fichier du système ou d'un autre paquet est refusé à la
// création du compte, comme le nom de la tâche de la sauvegarde distante.
func TestAddSiteRefusesSystemFileNames(t *testing.T) {
	h, _ := fileHost(t)
	var launched []string
	h.Run = func(program string, args []string, _ []byte) (int, error) {
		launched = append(launched, program)
		return 0, nil
	}
	os.WriteFile(h.fs(cronDir+"/php"), []byte("09,39 * * * * root /usr/lib/php/sessionclean\n"), 0o644)
	os.WriteFile(h.fs(logrotateDir+"/certbot"), []byte("/var/log/letsencrypt/*.log {\n}\n"), 0o644)
	for _, name := range []string{"php", "certbot", "wpanel-rclone"} {
		if code, err := h.Account([]string{"add-site", name}, nil); code != CodeRefused || !errors.Is(err, ErrRefused) {
			t.Errorf("compte %q accepté : %d %v", name, code, err)
		}
	}
	if len(launched) != 0 {
		t.Fatalf("useradd lancé : %v", launched)
	}
	if code, err := h.Account([]string{"add-site", "nouveau"}, nil); code != 0 || err != nil || len(launched) != 1 {
		t.Fatalf("compte ordinaire refusé : %d %v %v", code, err, launched)
	}
}
