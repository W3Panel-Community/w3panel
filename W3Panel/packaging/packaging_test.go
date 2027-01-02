// Package packaging : tests du paquet Debian (scripts, unités, configuration, cron, sudoers).
// w3panel-setup est exécuté sur un faux système de fichiers avec des commandes simulées ;
// aucun test ne modifie la machine ni n'exige root.
package packaging

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"w3panel/internal/databases"
	"w3panel/internal/mysqladmin"
	"w3panel/internal/remotebackup"
	"w3panel/internal/sitelock"
	"w3panel/internal/system"
	"w3panel/internal/vhost"

	"w3panel/internal/adminer"
	"w3panel/internal/cli"
	"w3panel/internal/cloud"
	"w3panel/internal/config"
)

// stubs : commandes simulées. Chacune note son appel dans $STUB_LOG. getent dit si un compte
// existe ($STUB_ROOT/.user-<nom>, créé par useradd) ; runuser simule les effets de w3panel
// sur le faux système (certificat, base ; serveur PostgreSQL enregistré si $STUB_PG_REGISTERED,
// SQL de psql et mot de passe enregistré gardés) ; curl échoue si $STUB_CURL_FAIL est posé.
var stubs = map[string]string{
	"getent":   `case "$1" in passwd) [ -e "$STUB_ROOT/.user-$2" ] ;; group) [ -e "$STUB_ROOT/.group-$2" ] ;; *) false ;; esac`,
	"groupadd": `eval "g=\${$#}"; touch "$STUB_ROOT/.group-$g"`,
	"groupdel": `rm -f "$STUB_ROOT/.group-$1"`,
	"gpasswd":  `:`,
	"useradd":  `eval "u=\${$#}"; touch "$STUB_ROOT/.user-$u"`,
	"usermod":  `:`,
	// df : place libre simulée (Kio) par $STUB_DF_AVAIL, sinon le vrai df (G-313).
	"df": `if [ -n "$STUB_DF_AVAIL" ]; then printf 'Filesystem 1024-blocks Used Available Capacity Mounted\nfake 999999999 1 %s 1%% /\n' "$STUB_DF_AVAIL"; else exec /usr/bin/df "$@"; fi`,
	// id : comptes d'essai de l'ancienne reprise des comptes par w3panel-setup (AE-7, AM-19,
	// retirée par G-196) : example et bob-ssh (comptes de site), shop (déjà dans le groupe), boss
	// (compte d'une personne, sudoer), svc (compte du système) ; tout autre compte est absent.
	"id": `case "$1 $2" in
  "-u example") echo 1001 ;; "-u bob-ssh") echo 1003 ;; "-u shop") echo 1002 ;; "-u boss") echo 1000 ;; "-u svc") echo 110 ;;
  "-nG shop") echo "shop w3panel-sites" ;; "-nG boss") echo "boss sudo" ;; "-nG example") echo "example" ;; "-nG bob-ssh") echo "example" ;;
  *) exit 1 ;;
esac`,
	"chown":    `:`,
	"hostname": `case "$1" in -f) echo vm1.example.test ;; -I) echo "192.0.2.10 2001:db8::10" ;; *) echo vm1 ;; esac`,
	// systemctl : is-enabled suit $STUB_API_ENABLED, is-active de l'API $STUB_API_ACTIVE ; show rend le PID 4242 ; avec $STUB_NNP, le
	// panneau redémarré (binaire /usr/bin/w3panel) a NoNewPrivs à 1 tant que la surcharge de
	// compatibilité manque (systemd 252, L233), à 0 ensuite ; $STUB_NNP_STUCK : toujours 1.
	// $STUB_NNP_RACE : juste après restart, le processus est encore celui de systemd (exe
	// systemd-executor, drapeau à 0) ; le premier sleep le fait devenir le panneau (stub sleep).
	"systemctl": `case "$1" in
  is-enabled) [ -n "$STUB_API_ENABLED" ] ;;
  is-active) [ "$3" != w3panel-api.service ] || [ -n "$STUB_API_ACTIVE" ] ;;
  show) echo 4242 ;;
  restart)
    if [ "$2" = w3panel.service ] && [ -n "$STUB_NNP" ]; then
      mkdir -p "$STUB_ROOT/proc/4242"
      v=1; [ -f "$STUB_ROOT/etc/systemd/system/w3panel.service.d/w3panel-systemd-compat.conf" ] && [ -z "$STUB_NNP_STUCK" ] && v=0
      printf 'Name:\tw3panel\nNoNewPrivs:\t%s\nSeccomp:\t2\n' "$v" > "$STUB_ROOT/proc/4242/status.final"
      if [ -n "$STUB_NNP_RACE" ]; then
        ln -sfn /usr/lib/systemd/systemd-executor "$STUB_ROOT/proc/4242/exe"
        printf 'Name:\t(w3panel)\nNoNewPrivs:\t0\n' > "$STUB_ROOT/proc/4242/status"
      else
        ln -sfn /usr/bin/w3panel "$STUB_ROOT/proc/4242/exe"; cp "$STUB_ROOT/proc/4242/status.final" "$STUB_ROOT/proc/4242/status"
      fi
    fi ;;
esac`,
	// visudo : $STUB_VISUDO_FAIL refuse tout ; $STUB_VISUDO_FAIL_ON refuse un fichier qui contient
	// ce texte ; $STUB_VISUDO_TTY refuse quand sa sortie n'est pas /dev/null (comme visudo tué par
	// SIGPIPE derrière « | head », LP-AUDIT-182). Dernier argument : le fichier contrôlé.
	"visudo": `f="${@: -1}"
[ -z "$STUB_VISUDO_FAIL" ] || exit 1
[ -z "$STUB_VISUDO_TTY" ] || [ "$(readlink /proc/$$/fd/1)" = /dev/null ] || exit 1
[ -f "$f" ] || exit 1
[ -z "$STUB_VISUDO_FAIL_ON" ] || ! grep -qsF -- "$STUB_VISUDO_FAIL_ON" "$f"`,
	// $STUB_NGINX_FAIL_ON : refus seulement si un vhost contient ce texte (G-107).
	"nginx": `[ -z "$STUB_NGINX_FAIL" ] && { [ -z "$STUB_NGINX_FAIL_ON" ] || ! grep -qrsF -- "$STUB_NGINX_FAIL_ON" "$STUB_ROOT/etc/nginx/sites-enabled"; }`,
	// proftpd -t : comme sous AppArmor d'Ubuntu, refuse tout autre fichier que *.conf dans
	// conf.d/ (G-243 : la copie de l'ancien fichier y était posée).
	"proftpd": `[ -z "$STUB_PROFTPD_FAIL" ] && ! ls -A "$STUB_ROOT/etc/proftpd/conf.d" 2>/dev/null | grep -qv '\.conf$'`,
	// dpkg-query : Varnish installé si $STUB_VARNISH_INSTALLED (lot C5 du cache de pages).
	"dpkg-query": `case "${@: -1}" in varnish) [ -n "$STUB_VARNISH_INSTALLED" ] && printf 'install ok installed' ;; esac; exit 0`,
	// w3panel-root file check <vhost> : refuse le contenu qui contient $STUB_VHOST_REFUSED.
	// $STUB_ROOT_NGINX_FAIL : « nginx limits » refusé (nginx -t).
	"w3panel-root": `c=$(cat); [ "$1 $2" = "nginx limits" ] && [ -n "$STUB_ROOT_NGINX_FAIL" ] && exit 1; [ -z "$STUB_VHOST_REFUSED" ] && exit 0
case "$c" in *"$STUB_VHOST_REFUSED"*) echo "w3panel-root : $(basename "$3") : refusé : vhost, ligne 2 : access_log n'accepte qu'un fichier du site" >&2; exit 2 ;; esac`,
	"sleep":     `if [ -f "$STUB_ROOT/proc/4242/status.final" ]; then ln -sfn /usr/bin/w3panel "$STUB_ROOT/proc/4242/exe"; cp "$STUB_ROOT/proc/4242/status.final" "$STUB_ROOT/proc/4242/status"; fi`,
	"curl":      `[ -z "$STUB_CURL_FAIL" ]`,
	"wpanelctl": `[ -z "$STUB_IMPORT_FAIL" ]`,
	// Passage aux noms W3Panel (w3panel migrate-name) : échec simulé si $STUB_MIGRATE_FAIL ;
	// « w3panel repos setup » (G-435) : échec simulé si $STUB_REPOS_FAIL.
	"w3panel": `case "$1" in repos) [ -z "$STUB_REPOS_FAIL" ] ;; *) [ -z "$STUB_MIGRATE_FAIL" ] ;; esac`,
	// apparmor_parser refuse le profil tant que le bloc W3Panel est dans local/proftpd si
	// $STUB_AAPARSER_FAIL est posé (le profil d'origine, lui, se recharge).
	"apparmor_parser": `[ -z "$STUB_AAPARSER_FAIL" ] || ! grep -qs "bloc W3Panel" "$STUB_ROOT/etc/apparmor.d/local/proftpd"`,
	"runuser": `args=" $* "
case "$args" in
  *" tls selfsigned "*)
    cert=$(printf '%s\n' "$@" | sed -n '/^--cert$/{n;p}'); key=$(printf '%s\n' "$@" | sed -n '/^--key$/{n;p}')
    echo cert > "$STUB_ROOT$cert"; echo key > "$STUB_ROOT$key" ;;
  *" db encrypt-secrets "*) [ -z "$STUB_ENCRYPT_FAIL" ] ;;
  *" db migrate --create "*) echo db > "$STUB_ROOT/opt/w3panel/htdocs/app/data/db.sq3" ;;
  *" register-server "*"--check"*) [ -n "$STUB_PG_REGISTERED" ] ;;
  *" register-server "*"--update"*) cat > "$STUB_ROOT/.pg-registered"; [ -z "$STUB_PG_REGISTER_FAIL" ] ;;
  *" psql "*) cat > "$STUB_ROOT/.psql-sql"; [ -z "$STUB_PSQL_FAIL" ] ;;
esac`,
}

type env struct {
	root, log string
	extra     []string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	root := t.TempDir()
	bin := filepath.Join(t.TempDir(), "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range stubs {
		script := "#!/bin/bash\necho \"" + name + " $*\" >> \"$STUB_LOG\"\n" + body + "\n"
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// PHP 8.4 sans mysqli, PHP 8.2 avec : w3panel-setup doit choisir 8.2.
	for _, f := range []string{"usr/sbin/php-fpm8.2", "usr/sbin/php-fpm8.4", "etc/php/8.2/mods-available/mysqli.ini"} {
		if err := os.MkdirAll(filepath.Join(root, filepath.Dir(f)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, f), nil, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{"etc/w3panel", "etc/sudoers.d", "run/systemd/system", "usr/share/w3panel/sudoers"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	copyFile(t, "config.toml", filepath.Join(root, "etc/w3panel/config.toml"))
	copyFile(t, "sudoers/w3panel", filepath.Join(root, "etc/sudoers.d/w3panel"))
	copyFile(t, "sudoers/w3panel", filepath.Join(root, "usr/share/w3panel/sudoers/w3panel"))
	e := &env{root: root, log: filepath.Join(t.TempDir(), "log")}
	e.extra = []string{"W3PANEL_TEST_ROOT=" + root, "W3PANEL_TEST_BIN=" + bin, "STUB_ROOT=" + root, "STUB_LOG=" + e.log, "W3PANEL_HEALTH_TRIES=3"}
	return e
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func (e *env) run(t *testing.T, more ...string) (string, string) {
	t.Helper()
	_ = os.Remove(e.log)
	cmd := exec.Command("bash", "w3panel-setup")
	cmd.Env = append(append(os.Environ(), e.extra...), more...)
	var out, errb strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("w3panel-setup : %v\n%s\n%s", err, out.String(), errb.String())
	}
	log, _ := os.ReadFile(e.log)
	return string(log), errb.String()
}

// Un « .well-known » laissé en 0750 par une version précédente (illisible par nginx : défis du
// domaine du panneau en 404) est remis en 0755 à la mise à jour.
func TestSetupRepairsChallengeDir(t *testing.T) {
	e := newEnv(t)
	dir := filepath.Join(e.root, "var/lib/w3panel/acme/.well-known")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	e.run(t)
	if st, err := os.Stat(dir); err != nil || st.Mode().Perm() != 0o755 {
		t.Errorf("dossier .well-known : %v %v", st, err)
	}
}

func TestSetupFreshVM(t *testing.T) {
	e := newEnv(t)
	log, _ := e.run(t)
	// G-088 : racine des défis Let's Encrypt du domaine du panneau, hors de /opt/w3panel,
	// lisible par nginx.
	if st, err := os.Stat(filepath.Join(e.root, "var/lib/w3panel/acme")); err != nil || st.Mode().Perm() != 0o755 {
		t.Errorf("dossier des défis du domaine du panneau : %v %v", st, err)
	}
	// AM-22 : verrou de la configuration de nginx, ouvert au groupe wpanel, dans un dossier de
	// root ; le script root du pare-feu applicatif le prend autour de sa synchronisation.
	if st, err := os.Stat(filepath.Join(e.root, "var/lib/w3panel/nginx.lock")); err != nil || st.Mode().Perm() != 0o660 {
		t.Errorf("verrou de nginx : %v %v", st, err)
	}
	// LP-AUDIT-153 : verrou des comptes FTPS, ouvert au groupe wpanel, au chemin de
	// system.FTPUsersLockFile.
	if st, err := os.Stat(filepath.Join(e.root, system.FTPUsersLockFile)); err != nil || st.Mode().Perm() != 0o660 {
		t.Errorf("verrou des comptes FTPS : %v %v", st, err)
	}
	// G-204 : dossier des verrous par site, ouvert au groupe wpanel, réglage de sitelock.Dir.
	if st, err := os.Stat(filepath.Join(e.root, "var/lib/w3panel/site-locks")); err != nil || !st.IsDir() || st.Mode().Perm() != 0o770 {
		t.Errorf("dossier des verrous par site : %v %v", st, err)
	}
	if !strings.Contains(read(t, "w3panel-setup"), `chown root:wpanel "$R`+sitelock.Dir+`"`) {
		t.Errorf("w3panel-setup : dossier des verrous différent de sitelock.Dir (%s)", sitelock.Dir)
	}
	if script := read(t, "libexec/w3panel-nginx-modules"); !strings.Contains(script, "sync) lock_nginx || exit 1; do_sync ;;") || !strings.Contains(script, "flock -w 120 9") {
		t.Error("w3panel-nginx-modules : synchronisation sans le verrou de nginx")
	}
	// G-090 : liste des extensions PHP interdites, vide au départ, gardée si elle existe.
	if st, err := os.Stat(filepath.Join(e.root, "etc/w3panel/php-forbidden-extensions")); err != nil || st.Size() != 0 || st.Mode().Perm() != 0o644 {
		t.Errorf("liste des extensions interdites : %v %v", st, err)
	}
	os.WriteFile(filepath.Join(e.root, "etc/w3panel/php-forbidden-extensions"), []byte("ftp\n"), 0o644)
	e.run(t)
	if read(t, filepath.Join(e.root, "etc/w3panel/php-forbidden-extensions")) != "ftp\n" {
		t.Error("liste des extensions interdites écrasée par une mise à jour")
	}
	for _, want := range []string{
		"useradd --system --user-group --no-create-home --home-dir /opt/w3panel --shell /usr/sbin/nologin wpanel",
		"runuser -u wpanel -- /usr/bin/w3panel --config /etc/w3panel/config.toml tls selfsigned --cert /opt/w3panel/services/nginx/ssl-certificates/cert.crt --key /opt/w3panel/services/nginx/ssl-certificates/private.key --host localhost --host 127.0.0.1 --host vm1.example.test --host 192.0.2.10 --host 2001:db8::10 --force",
		"runuser -u wpanel -- /usr/bin/w3panel --config /etc/w3panel/config.toml db migrate --create",
		"chown root:wpanel " + e.root + "/etc/w3panel/app_secret",
		"useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin w3panel-adminer",
		"usermod -a -G w3panel-adminer wpanel",
		"systemctl try-restart w3panel-adminer-sqlite@*.service",
		"systemctl enable w3paneld.service w3panel-adminer.service w3panel.service",
		"systemctl restart w3paneld.service",
		"systemctl restart w3panel-adminer.service",
		"systemctl restart w3panel.service",
		"curl -fsSk --max-time 2 https://127.0.0.1:8443/healthz",
	} {
		if !strings.Contains(log, want+"\n") {
			t.Errorf("appel attendu : %s\n--- journal ---\n%s", want, log)
		}
	}
	if dst, err := os.Readlink(filepath.Join(e.root, "usr/lib/w3panel/php-fpm")); err != nil || dst != "/usr/sbin/php-fpm8.2" {
		t.Errorf("PHP-FPM d'Adminer : %q %v (attendu : la version la plus récente avec mysqli)", dst, err)
	}
	// Adminer démarré avant le panneau, qui doit être relancé après l'ajout de wpanel au groupe.
	if strings.Index(log, "restart w3panel-adminer.service") > strings.Index(log, "restart w3panel.service") ||
		strings.Index(log, "usermod -a -G w3panel-adminer wpanel") > strings.Index(log, "restart w3panel.service") {
		t.Error("ordre de démarrage d'Adminer et du panneau")
	}
	// Ordre : base créée avant le démarrage du panneau.
	if strings.Index(log, "db migrate --create") > strings.Index(log, "restart w3panel.service") {
		t.Error("panneau démarré avant la création de la base")
	}
	// Jeton d'installation (audit AE-1) : 48 caractères hexadécimaux, 0600, affiché.
	token, err := os.ReadFile(filepath.Join(e.root, "opt/w3panel/htdocs/app/data/setup_token"))
	if err != nil || !regexp.MustCompile(`^[0-9a-f]{48}$`).Match(token) {
		t.Fatalf("jeton d'installation %q %v", token, err)
	}
	if st, _ := os.Stat(filepath.Join(e.root, "opt/w3panel/htdocs/app/data/setup_token")); st.Mode().Perm() != 0o600 {
		t.Errorf("jeton en %o", st.Mode().Perm())
	}
	// AE-7 et AF-38 : rien n'est fait en root dans le dossier de wpanel, qu'il possède (un lien
	// posé à la place d'un sous-dossier ou du jeton aurait été suivi par chown). Le jeton et les
	// sous-dossiers sont créés sous son identité ; seul /opt/w3panel, dont le parent est à root,
	// est donné par chown, sans suivre de lien.
	setup := read(t, "w3panel-setup")
	for _, want := range []string{"mkd() { as_wpanel install -d -m \"$2\" \"$R$1\"; }", "as_wpanel() { if [[ -n $R ]]; then \"$@\"; else runuser -u wpanel -- \"$@\"; fi; }",
		"chown -h wpanel:wpanel \"$R$DATA\"", "as_wpanel bash -c 'umask 0077 && head -c 24 /dev/urandom"} {
		if !strings.Contains(setup, want) {
			t.Errorf("w3panel-setup : %q absent", want)
		}
	}
	for _, line := range strings.Split(log, "\n") {
		if strings.HasPrefix(line, "chown ") && strings.Contains(line, "/opt/w3panel/") {
			t.Errorf("chown en root dans le dossier de wpanel : %s", line)
		}
	}
	secret, err := os.ReadFile(filepath.Join(e.root, "etc/w3panel/app_secret"))
	if err != nil || !regexp.MustCompile(`^[0-9a-f]{64}$`).Match(secret) {
		t.Fatalf("secret %q %v", secret, err)
	}
	st, _ := os.Stat(filepath.Join(e.root, "etc/w3panel/app_secret"))
	if st.Mode().Perm() != 0o640 {
		t.Errorf("secret en %o", st.Mode().Perm())
	}
	for dir, mode := range map[string]os.FileMode{"opt/w3panel": 0o750, "opt/w3panel/htdocs/app/data": 0o750, "opt/w3panel/htdocs/app/files/public": 0o755, "opt/w3panel/services/nginx/ssl-certificates": 0o750, "opt/w3panel/.config": 0o700} {
		st, err := os.Stat(filepath.Join(e.root, dir))
		if err != nil || st.Mode().Perm() != mode {
			t.Errorf("%s : %v %v", dir, st, err)
		}
	}
}

// Deuxième passe (mise à jour du paquet) : rien d'existant n'est recréé ni écrasé.
// G-435 : clé du dépôt Redis changée par Redis le 16 déc. 2026 (l'ancienne est révoquée). Un
// serveur qui a encore l'ancienne dans son trousseau relance « w3panel repos setup » (avec
// PostgreSQL si son dépôt est déclaré) ; rien avec la nouvelle ni sans dépôt Redis de W3Panel ;
// un échec (réseau) n'est qu'un avertissement.
func TestSetupReplacesRevokedRedisKey(t *testing.T) {
	oldKey := []byte{0x99, 0x01, 0x0d, 0x04, 0x5f, 0x43, 0x49, 0xd6, 0xbf, 0x53, 0xaa, 0x0c}
	newKey := []byte{0x99, 0x02, 0x0d, 0x04, 0x1d, 0xaf, 0xbc, 0x58, 0x6c, 0x45, 0xb6, 0x49}
	prepare := func(t *testing.T, key []byte, sources ...string) *env {
		e := newEnv(t)
		for _, d := range []string{"etc/apt/keyrings", "etc/apt/sources.list.d"} {
			os.MkdirAll(filepath.Join(e.root, d), 0o755)
		}
		if key != nil {
			os.WriteFile(filepath.Join(e.root, "etc/apt/keyrings/w3panel-redis.gpg"), key, 0o644)
		}
		for _, name := range sources {
			os.WriteFile(filepath.Join(e.root, "etc/apt/sources.list.d/w3panel-"+name+".sources"), []byte("Types: deb\n"), 0o644)
		}
		return e
	}
	t.Run("ancienne clé", func(t *testing.T) {
		e := prepare(t, oldKey, "redis", "postgresql")
		log, _ := e.run(t)
		if !strings.Contains(log, "w3panel repos setup --with-postgresql --root "+e.root+"\n") {
			t.Errorf("repos setup absent :\n%s", log)
		}
	})
	t.Run("ancienne clé sans PostgreSQL", func(t *testing.T) {
		e := prepare(t, oldKey, "redis")
		if log, _ := e.run(t); !strings.Contains(log, "w3panel repos setup --root "+e.root+"\n") {
			t.Errorf("repos setup absent :\n%s", log)
		}
	})
	for name, e := range map[string]func(t *testing.T) *env{
		"nouvelle clé":     func(t *testing.T) *env { return prepare(t, newKey, "redis") },
		"sans dépôt Redis": func(t *testing.T) *env { return prepare(t, oldKey) },
		"sans trousseau":   func(t *testing.T) *env { return prepare(t, nil, "redis") },
	} {
		t.Run(name, func(t *testing.T) {
			if log, _ := e(t).run(t); strings.Contains(log, "w3panel repos") {
				t.Errorf("repos setup lancé :\n%s", log)
			}
		})
	}
	t.Run("échec", func(t *testing.T) {
		e := prepare(t, oldKey, "redis")
		if _, stderr := e.run(t, "STUB_REPOS_FAIL=1"); !strings.Contains(stderr, "clé du dépôt Redis non remplacée : lancer « w3panel repos setup » en root") {
			t.Errorf("avertissement absent :\n%s", stderr)
		}
	})
}

func TestSetupIsIdempotent(t *testing.T) {
	e := newEnv(t)
	e.run(t)
	secret, _ := os.ReadFile(filepath.Join(e.root, "etc/w3panel/app_secret"))
	log, _ := e.run(t)
	for _, never := range []string{"useradd", "tls selfsigned", "--create"} {
		if strings.Contains(log, never) {
			t.Errorf("deuxième passe : %q relancé\n%s", never, log)
		}
	}
	if !strings.Contains(log, "w3panel --config /etc/w3panel/config.toml db migrate\n") {
		t.Errorf("migrations non appliquées :\n%s", log)
	}
	again, _ := os.ReadFile(filepath.Join(e.root, "etc/w3panel/app_secret"))
	if string(again) != string(secret) {
		t.Error("secret applicatif régénéré")
	}
}

// API REST : jamais activée par l'installation ; redémarrée à la mise à jour si elle l'est.
func TestSetupAPIService(t *testing.T) {
	e := newEnv(t)
	log, _ := e.run(t)
	if strings.Contains(log, "enable w3panel-api") || strings.Contains(log, "restart w3panel-api") {
		t.Fatalf("API activée ou démarrée d'office :\n%s", log)
	}
	log, _ = e.run(t, "STUB_API_ENABLED=1")
	if !strings.Contains(log, "systemctl restart w3panel-api.service\n") {
		t.Fatalf("API activée non redémarrée :\n%s", log)
	}
}

// Panneau muet : sortie en erreur (OPS-09, G-379), pour que dpkg laisse le paquet non configuré
// et qu'apt signale l'échec ; liens de création de l'administrateur affichés quand même.
func TestSetupHealthFailureFails(t *testing.T) {
	e := newEnv(t)
	cmd := exec.Command("bash", "w3panel-setup")
	cmd.Env = append(append(os.Environ(), e.extra...), "STUB_CURL_FAIL=1")
	var out, errb strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		t.Fatalf("code de sortie : %v\n%s\n%s", err, out.String(), errb.String())
	}
	log, _ := os.ReadFile(e.log)
	if strings.Count(string(log), "curl ") != 3 || !strings.Contains(errb.String(), "ne répond pas sur le port 8443") ||
		!strings.Contains(errb.String(), "dpkg --configure -a") {
		t.Fatalf("%s\n%s", log, errb.String())
	}
	if !strings.Contains(out.String(), "/admin/user/creation#setup=") {
		t.Fatalf("liens de création absents :\n%s", out.String())
	}
}

// Passage aux noms W3Panel (todo_renommage-w3panel.md, lot R2) : « w3panel migrate-name » est la
// première commande de w3panel-setup ; s'il échoue, rien d'autre n'est lancé et le message dit
// de relancer w3panel-setup (reprise à l'étape interrompue).
func TestSetupMigratesNamesFirst(t *testing.T) {
	e := newEnv(t)
	log, _ := e.run(t)
	if !strings.HasPrefix(log, "w3panel migrate-name\n") {
		t.Fatalf("migrate-name n'est pas la première commande :\n%s", log)
	}
	_ = os.Remove(e.log)
	cmd := exec.Command("bash", "w3panel-setup")
	cmd.Env = append(append(os.Environ(), e.extra...), "STUB_MIGRATE_FAIL=1")
	var out, errb strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err == nil {
		t.Fatal("w3panel-setup a réussi malgré l'échec de migrate-name")
	}
	got, _ := os.ReadFile(e.log)
	if string(got) != "w3panel migrate-name\n" || !strings.Contains(errb.String(), "relancer /usr/lib/w3panel/w3panel-setup") {
		t.Fatalf("commandes lancées après l'échec, ou message absent :\n%s\n%s", got, errb.String())
	}
}

// Mise à jour (base présente) : panneau et API arrêtés avant les migrations (OPS-10, G-379) ;
// l'API qui tournait sans être activée est relancée à la fin, et seulement elle.
func TestSetupStopsServicesBeforeMigrate(t *testing.T) {
	e := newEnv(t)
	e.run(t)
	log, _ := e.run(t, "STUB_API_ACTIVE=1")
	stop := strings.Index(log, "systemctl stop w3panel.service w3panel-api.service\n")
	migrate := strings.Index(log, " db migrate\n")
	if stop < 0 || migrate < 0 || stop > migrate {
		t.Fatalf("arrêt avant les migrations (arrêt %d, migrations %d) :\n%s", stop, migrate, log)
	}
	if !strings.Contains(log, "systemctl restart w3panel-api.service\n") {
		t.Fatalf("API qui tournait non relancée :\n%s", log)
	}
	log, _ = e.run(t)
	if !strings.Contains(log, "systemctl stop w3panel.service w3panel-api.service\n") || strings.Contains(log, "restart w3panel-api") {
		t.Fatalf("API arrêtée relancée, ou arrêt absent :\n%s", log)
	}
}

// Secrets de la base chiffrés à la mise à jour : panneau arrêté, après les migrations et avant le
// redémarrage ; un échec avertit sans arrêter la mise à jour. Base neuve : rien à convertir.
func TestSetupEncryptsSecrets(t *testing.T) {
	const encrypt = "runuser -u wpanel -- /usr/bin/w3panel --config /etc/w3panel/config.toml db encrypt-secrets\n"
	e := newEnv(t)
	if log, _ := e.run(t); strings.Contains(log, "encrypt-secrets") {
		t.Fatalf("lancé sur une base neuve :\n%s", log)
	}
	log, _ := e.run(t)
	stop, migrate, at, start := strings.Index(log, "systemctl stop w3panel.service"), strings.Index(log, " db migrate\n"), strings.Index(log, encrypt), strings.Index(log, "restart w3panel.service")
	if stop < 0 || migrate < stop || at < migrate || start < at {
		t.Fatalf("ordre arrêt %d, migrations %d, chiffrement %d, démarrage %d :\n%s", stop, migrate, at, start, log)
	}
	log, stderr := e.run(t, "STUB_ENCRYPT_FAIL=1")
	if !strings.Contains(stderr, "secrets de la base pas tous chiffrés") || !strings.Contains(log, "restart w3panel.service") {
		t.Fatalf("échec du chiffrement : %s\n%s", stderr, log)
	}
}

// Sans systemd (conteneur de construction) : rien n'est démarré.
func TestSetupWithoutSystemd(t *testing.T) {
	e := newEnv(t)
	_ = os.RemoveAll(filepath.Join(e.root, "run/systemd"))
	log, _ := e.run(t)
	if strings.Contains(log, "systemctl") {
		t.Fatalf("systemctl appelé sans systemd :\n%s", log)
	}
}

// La configuration livrée se charge (clés strictes) et ne fait que rappeler les défauts.
func TestPackagedConfigMatchesDefaults(t *testing.T) {
	cfg, err := config.Load("config.toml", func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	def := config.Default()
	if err := def.Validate(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(*cfg, def) {
		t.Fatalf("config.toml diffère des valeurs par défaut :\n%+v\n%+v", *cfg, def)
	}
}

// Sortie vers le journal du système (LP-AUDIT-202).
var cronLine = regexp.MustCompile(`^(\S+ \S+ \S+ \S+ \S+) (\S+) (.*) 2>&1 \| /usr/bin/systemd-cat -t w3panel-cron$`)

// Chaque ligne du cron vise une commande existante, avec des options connues, sous wpanel.
func TestCronCommandsExist(t *testing.T) {
	f, err := os.Open("cron/w3panel")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	cmds := map[string]*cli.Command{}
	for _, c := range cli.Registry() {
		cmds[c.Name] = c
	}
	seen, lowPriority := map[string]bool{}, []string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "MAILTO=") {
			continue
		}
		m := cronLine.FindStringSubmatch(line)
		if m == nil {
			t.Errorf("ligne mal formée (« 2>&1 | /usr/bin/systemd-cat -t w3panel-cron » attendu) : %s", line)
			continue
		}
		if m[2] != "wpanel" {
			t.Errorf("utilisateur %s : %s", m[2], line)
		}
		f := strings.Fields(m[3])
		// Priorité réduite des tâches de nuit qui lisent tous les sites (PERF-09, G-382) :
		// préfixe exact de remotebackup.LowPriority.
		if strings.HasPrefix(m[3], remotebackup.LowPriority) {
			f = strings.Fields(strings.TrimPrefix(m[3], remotebackup.LowPriority))
			lowPriority = append(lowPriority, strings.Join(f, " "))
		}
		switch f[0] {
		case "/usr/bin/wpanelctl":
			c, ok := cmds[f[1]]
			if !ok {
				t.Errorf("commande wpanelctl inconnue : %s", f[1])
				continue
			}
			seen[f[1]] = true
			for _, a := range f[2:] {
				name := strings.TrimPrefix(strings.SplitN(a, "=", 2)[0], "--")
				known := false
				for _, o := range c.Options {
					known = known || o.Name == name
				}
				if !known {
					t.Errorf("%s : option inconnue %s", f[1], a)
				}
			}
		case "/usr/bin/w3panel":
			c := strings.Join(f[1:5], " ")
			switch c {
			case "--config /etc/w3panel/config.toml db backup", "--config /etc/w3panel/config.toml db purge-events":
			case "--config /etc/w3panel/config.toml metrics site-disk":
				seen["metrics site-disk"] = true // mesure quotidienne du disque des sites (G-068)
			default:
				t.Errorf("commande w3panel inattendue : %s", m[3])
			}
		default:
			t.Errorf("programme inattendu : %s", f[0])
		}
	}
	for _, name := range []string{" db:backup ", " metrics site-disk", " site:web-access:apply"} {
		if !strings.Contains(strings.Join(lowPriority, "\n")+"\n", name) {
			t.Errorf("tâche de nuit sans priorité réduite : %s", name)
		}
	}
	// Tâches planifiées attendues (hors redémarrages de services).
	for _, name := range []string{"monitoring:data:clean", "db:backup", "lets-encrypt:renew:certificates", "vhost-templates:import", "cloudflare:update:ips", "app:clean-up:sessions", "announcement:check", "metrics site-disk"} {
		if !seen[name] {
			t.Errorf("tâche absente du cron : %s", name)
		}
	}
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestUnitsAndCLIChain(t *testing.T) {
	panel, daemon := read(t, "systemd/w3panel.service"), read(t, "systemd/w3paneld.service")
	api := read(t, "systemd/w3panel-api.service")
	for _, want := range []string{"User=wpanel", "ExecStart=/usr/bin/w3panel-api --config /etc/w3panel/config.toml serve"} {
		if !strings.Contains(api, "\n"+want+"\n") {
			t.Errorf("w3panel-api.service : %s absent", want)
		}
	}
	for _, want := range []string{"User=wpanel", "ExecStart=/usr/bin/w3panel --config /etc/w3panel/config.toml serve"} {
		if !strings.Contains(panel, "\n"+want+"\n") {
			t.Errorf("w3panel.service : %s absent", want)
		}
	}
	for _, want := range []string{"User=wpanel", "ExecStart=/usr/bin/w3paneld --config /etc/w3panel/config.toml", "PrivateNetwork=yes", "IPAddressDeny=any", "ReadWritePaths=-/opt/w3panel/htdocs/app/data -/home/wpanel/htdocs/app/data"} {
		if !strings.Contains(daemon, "\n"+want+"\n") {
			t.Errorf("w3paneld.service : %s absent", want)
		}
	}
	// Mesures par site (G-068) : les processus des sites doivent rester visibles du démon.
	for _, bad := range []string{"\nProtectProc=", "\nProcSubset=", "\nPrivatePIDs="} {
		if strings.Contains(daemon, bad) {
			t.Errorf("w3paneld.service : %s cacherait les processus des sites", strings.TrimSpace(bad))
		}
	}
	// wpanelctl → sudo -n wpanelctlWrapper (règle sudoers) → runuser wpanel → lien créé par build-deb.
	if !strings.Contains(read(t, "bin/wpanelctl"), `exec /usr/bin/sudo -n /usr/bin/wpanelctlWrapper "$@"`) {
		t.Error("wpanelctl : appel du wrapper")
	}
	if !strings.Contains(read(t, "sudoers/w3panel"), "\nALL ALL=(root) NOPASSWD: /usr/bin/wpanelctlWrapper\n") {
		t.Error("sudoers : règle du wrapper absente")
	}
	wrapper, build := read(t, "bin/wpanelctlWrapper"), read(t, "build-deb.sh")
	if !strings.Contains(wrapper, `readonly WPANELCTL="/usr/lib/w3panel/wpanelctl"`) || !strings.Contains(build, `ln -s ../../bin/w3panel "$STAGE/usr/lib/w3panel/wpanelctl"`) {
		t.Error("wrapper et lien wpanelctl du paquet divergent")
	}
	// Ancien nom de la commande gardé en lien (todo_renommage-w3panel.md, D8).
	if !strings.Contains(build, `ln -s wpanelctl "$STAGE/usr/bin/lpanelctl"`) {
		t.Error("build-deb.sh : lien lpanelctl → wpanelctl absent")
	}
}

// Chaque fichier de packaging/ est repris par build-deb.sh (aucun oubli dans le paquet).
func TestBuildDebShipsEveryFile(t *testing.T) {
	build := read(t, "build-deb.sh")
	err := filepath.WalkDir(".", func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		// build-deb.sh, deploy-ssh.sh, release-site/ (site de distribution, G-053) et waf/
		// (compilation du module ModSecurity, G-099) tournent sur le poste de développement, la
		// CI ou la machine de publication, hors du paquet. systemd/units.go intègre les modèles
		// d'unités des sites à w3panel-root à la compilation (todo_sites-autonomes.md), et les
		// modèles figés des modules externes (systemd/*.in, lot O2), jamais livrés tels quels.
		if strings.HasSuffix(p, "_test.go") || p == "systemd/units.go" || strings.HasPrefix(p, "systemd/") && strings.HasSuffix(p, ".in") || p == "build-deb.sh" || p == "deploy-ssh.sh" || strings.HasPrefix(p, "release-site/") || strings.HasPrefix(p, "waf/") || p == "VERSION" || p == "debian/control" && strings.Contains(build, "/debian/control") {
			return nil
		}
		// keys/ : les clés publiques sont toutes livrées par un motif, leur README reste ici (G-503).
		if p == "keys/README.md" || strings.HasPrefix(p, "keys/") && strings.HasSuffix(p, ".pub") && strings.Contains(build, `"$PKG"/keys/*.pub`) {
			return nil
		}
		if !strings.Contains(build, `$PKG/`+p) {
			t.Errorf("%s absent de build-deb.sh", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	conff := read(t, "debian/conffiles")
	for _, f := range []string{"/etc/w3panel/config.toml", "/etc/sudoers.d/w3panel", "/etc/logrotate.d/w3panel"} {
		if !strings.Contains(conff, f+"\n") {
			t.Errorf("conffiles : %s absent", f)
		}
	}
	// G-267 (LP-AUDIT-150) : les tâches planifiées ne sont plus un fichier de configuration du
	// paquet ; le modèle est livré dans /usr/share/w3panel/cron.
	if strings.Contains(conff, "/etc/cron.d/w3panel") || !strings.Contains(read(t, "build-deb.sh"), `"$STAGE/usr/share/w3panel/cron/w3panel"`) {
		t.Error("cron : encore un fichier de configuration du paquet")
	}
}

// Chaque renvoi Documentation=file:///usr/share/doc/w3panel/… d'une unité désigne un fichier que
// build-deb.sh copie dans ce dossier (0.40.3 : w3panel-api.service citait doc_api.md, absent).
func TestUnitDocumentationShipped(t *testing.T) {
	shipped := map[string]bool{}
	for _, line := range strings.Split(read(t, "build-deb.sh"), "\n") {
		if !strings.Contains(line, `"$STAGE/usr/share/doc/w3panel/"`) {
			continue
		}
		for _, m := range regexp.MustCompile(`"\$ROOT/([^"]+)"`).FindAllStringSubmatch(line, -1) {
			shipped[filepath.Base(m[1])] = true
		}
	}
	if !shipped["doc_installation.md"] {
		t.Fatalf("build-deb.sh : documentation livrée introuvable (%v)", shipped)
	}
	units, err := filepath.Glob("systemd/*.service")
	if err != nil || len(units) == 0 {
		t.Fatal("aucune unité", err)
	}
	ref := regexp.MustCompile(`file:///usr/share/doc/w3panel/(\S+)`)
	for _, u := range units {
		for _, m := range ref.FindAllStringSubmatch(read(t, u), -1) {
			if !shipped[m[1]] {
				t.Errorf("%s : Documentation cite %s, non livré dans /usr/share/doc/w3panel/", u, m[1])
			}
		}
	}
}

// Licence du 6 déc. 2026 (choix de l'utilisateur) : GPL-3.0-only. LICENSE est le texte officiel,
// sans retouche ; le paquet déclare la licence dans /usr/share/doc/w3panel/copyright, au format
// de Debian, en renvoyant au texte de base-files.
func TestPackageLicense(t *testing.T) {
	lic, err := os.ReadFile("../LICENSE")
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("%x", sha256.Sum256(lic)) != "3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986" {
		t.Error("LICENSE n'est pas le texte officiel de la GPL version 3")
	}
	c := read(t, "debian/copyright")
	for _, want := range []string{"Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n", "\nFiles: *\n", "\nLicense: GPL-3.0-only\n", "/usr/share/common-licenses/GPL-3."} {
		if !strings.Contains(c, want) {
			t.Errorf("debian/copyright : %q absent", want)
		}
	}
	if strings.Contains(c, "or (at your option) any later version") {
		t.Error("debian/copyright : « any later version » alors que la licence est GPL-3.0-only")
	}
	if !strings.Contains(read(t, "build-deb.sh"), `install -m 0644 "$PKG/debian/copyright" "$STAGE/usr/share/doc/w3panel/copyright"`) {
		t.Error("build-deb.sh ne livre pas /usr/share/doc/w3panel/copyright")
	}
}

// G-267 (LP-AUDIT-150) : w3panel-setup pose /etc/cron.d/w3panel depuis le modèle du paquet
// à chaque passage ; une version modifiée sur le serveur (dpkg a laissé .dpkg-dist) est copiée
// puis remplacée, avec un avertissement ; w3panel-local n'est jamais touché.
func TestSetupInstallsCronFile(t *testing.T) {
	e := newEnv(t)
	src := filepath.Join(e.root, "usr/share/w3panel/cron/w3panel")
	os.MkdirAll(filepath.Dir(src), 0o755)
	copyFile(t, "cron/w3panel", src)
	dst := filepath.Join(e.root, "etc/cron.d/w3panel")
	os.MkdirAll(filepath.Dir(dst), 0o755)
	os.WriteFile(dst, []byte("# modifié\n0 1 * * * root /usr/local/bin/ma-tache\n"), 0o644)
	os.WriteFile(dst+".dpkg-dist", []byte("ancienne version du paquet\n"), 0o644)
	os.WriteFile(filepath.Join(e.root, "etc/cron.d/w3panel-local"), []byte("0 2 * * * root /usr/local/bin/a-moi\n"), 0o644)
	// G-382 : ancienne ligne de la sauvegarde distante (« &> » lu par sh comme « & »), réécrite sous
	// la forme de remotebackup.RenderCron, horaire gardé.
	backup := filepath.Join(e.root, "etc/cron.d/wpanel-rclone")
	os.WriteFile(backup, []byte("MAILTO=\"\"\n0 */6 * * * wpanel /usr/bin/bash -c \"/usr/bin/wpanelctl remote-backup:create --delay=true\" &> /dev/null\n"), 0o644)
	_, errOut := e.run(t)
	if got := string(must(os.ReadFile(backup))); got != remotebackup.RenderCron("6", 0) {
		t.Fatalf("sauvegarde distante non réécrite :\n%q\n%q", got, remotebackup.RenderCron("6", 0))
	}
	if read(t, "cron/w3panel") != string(must(os.ReadFile(dst))) {
		t.Fatal("tâches du paquet non posées")
	}
	if b, _ := os.ReadFile(filepath.Join(e.root, "var/lib/w3panel/cron.d-w3panel.old")); !strings.Contains(string(b), "ma-tache") {
		t.Fatalf("ancienne version non copiée : %q", b)
	}
	if !strings.Contains(errOut, "/etc/cron.d/w3panel avait été modifié") {
		t.Fatalf("avertissement absent :\n%s", errOut)
	}
	if _, err := os.Stat(dst + ".dpkg-dist"); err == nil {
		t.Fatal(".dpkg-dist laissé")
	}
	if b, _ := os.ReadFile(filepath.Join(e.root, "etc/cron.d/w3panel-local")); !strings.Contains(string(b), "a-moi") {
		t.Fatal("w3panel-local touché")
	}
	// Second passage : déjà à jour, aucun avertissement.
	if _, errOut := e.run(t); strings.Contains(errOut, "cron.d/w3panel") {
		t.Fatalf("avertissement répété :\n%s", errOut)
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

// Le front est compilé par Vite avant les binaires Go qui l'intègrent (G-038), depuis le
// fichier de verrouillage exact et sans scripts d'installation npm ; le Makefile suit le
// même ordre.
func TestBuildDebBuildsFrontFirst(t *testing.T) {
	build := read(t, "build-deb.sh")
	front := strings.Index(build, "npm run build")
	gobuild := strings.Index(build, "go build")
	if front < 0 || gobuild < 0 || front > gobuild {
		t.Fatal("build-deb.sh : « npm run build » doit précéder « go build »")
	}
	if !strings.Contains(build, "npm ci --ignore-scripts") || strings.Contains(build, "npm install") {
		t.Error("build-deb.sh : dépendances par « npm ci --ignore-scripts » uniquement")
	}
	mk, err := os.ReadFile("../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(mk), "build: front") || !strings.Contains(string(mk), "test: front") || !strings.Contains(string(mk), "$(NPM) ci --ignore-scripts") {
		t.Error("Makefile : build et test doivent dépendre de front (npm ci --ignore-scripts)")
	}
}

// Adminer livré : version figée (6.3.0, build complet de la release officielle :
// adminer-6.3.0.php, pilotes MySQL et PostgreSQL utilisés, G-052), empreinte contrôlée ;
// toute mise à jour passe par ce test. Les autres pilotes du build (SQLite, MS SQL, Oracle)
// sont refusés par index.php.
const adminerSHA256 = "641e1a31e8cc333a309e202ef9446e1fd38c2069ed5f9ee509b80d70089d0503"

func TestAdminerPinned(t *testing.T) {
	b, err := os.ReadFile("adminer/adminer.php")
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%x", sha256.Sum256(b)); got != adminerSHA256 {
		t.Fatalf("adminer.php : empreinte %s, attendu %s", got, adminerSHA256)
	}
	if !bytes.Contains(b, []byte("6.3.0")) {
		t.Error("version 6.3.0 d'Adminer introuvable")
	}
	if !bytes.Contains(b, []byte("pg_connect")) {
		t.Error("pilote PostgreSQL absent du build d'Adminer")
	}
}

// Adminer SQLite des sites (bases SQLite liées) : sous le compte du site, confiné à son
// dossier, sans réseau ; socket attendue par le panneau, ouverte au compte du site et au
// panneau seulement (ACL, sans groupe) ; pilote SQLite admis seulement avec la variable de son
// pool.
func TestAdminerSQLitePackaging(t *testing.T) {
	unit, fpm, index := read(t, "systemd/w3panel-adminer-sqlite@.service"), read(t, "adminer/sqlite-fpm.conf"), read(t, "adminer/index.php")
	for _, want := range []string{"User=%i", "Group=%i", "Environment=LP_ACCOUNT=%i",
		"ExecStart=/usr/lib/w3panel/php-fpm --nodaemonize --fpm-config /etc/w3panel/adminer-sqlite-fpm.conf",
		"RuntimeDirectory=w3panel-adminer-sqlite/%i", "NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=tmpfs",
		"BindPaths=/home/%i", "ReadWritePaths=/home/%i", "RestrictAddressFamilies=AF_UNIX", "IPAddressDeny=any", "CapabilityBoundingSet="} {
		if !strings.Contains(unit, "\n"+want+"\n") {
			t.Errorf("w3panel-adminer-sqlite@.service : %s absent", want)
		}
	}
	sock := strings.Replace(adminer.SQLiteSocket("ACCOUNT"), "ACCOUNT", "${LP_ACCOUNT}", 1)
	for _, want := range []string{"listen = " + sock + "\n", "\nlisten.mode = 0600\n", "\nlisten.acl_users = wpanel\n", "clear_env = yes\n",
		"env[W3PANEL_ADMINER_SQLITE] = 1\n", "php_admin_value[open_basedir] = /usr/share/w3panel/adminer:/home/${LP_ACCOUNT}:/tmp\n", "error_log = syslog\n"} {
		if !strings.Contains(fpm, want) {
			t.Errorf("sqlite-fpm.conf : %q absent", want)
		}
	}
	// ARC2-012 : aucun groupe commun aux sites. L'unité de chaque site porterait ce groupe, et
	// joindrait par lui la socket des autres sites : ni groupe supplémentaire dans l'unité, ni
	// groupe ou ACL de groupe sur la socket, ni groupe créé par w3panel-setup.
	for _, line := range strings.Split(unit, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "SupplementaryGroups") {
			t.Errorf("w3panel-adminer-sqlite@.service : groupe commun aux sites : %s", line)
		}
	}
	for _, line := range strings.Split(fpm, "\n") {
		if l := strings.TrimSpace(line); strings.HasPrefix(l, "listen.group") || strings.HasPrefix(l, "listen.acl_groups") || strings.HasPrefix(l, "listen.owner") {
			t.Errorf("sqlite-fpm.conf : socket ouverte au-delà du site et du panneau : %s", line)
		}
	}
	if setup := read(t, "w3panel-setup"); strings.Contains(setup, "groupadd --system w3panel-adminer-sqlite") || strings.Contains(setup, "-G w3panel-adminer-sqlite") {
		t.Error("w3panel-setup : groupe w3panel-adminer-sqlite encore créé ou donné à wpanel")
	}
	if strings.Contains(read(t, "adminer/php-fpm.conf"), "W3PANEL_ADMINER_SQLITE") {
		t.Error("Adminer des serveurs SQL : variable du pool SQLite posée")
	}
	if !strings.Contains(index, "getenv('W3PANEL_ADMINER_SQLITE', true) === '1'") {
		t.Error("index.php : mode SQLite sans la variable du processus")
	}
	if adminer.SQLiteUnitPrefix != "w3panel-adminer-sqlite@" {
		t.Errorf("unité attendue par le panneau : %s", adminer.SQLiteUnitPrefix)
	}
	build := read(t, "build-deb.sh")
	for _, want := range []string{`"$PKG/adminer/sqlite-fpm.conf" "$STAGE/etc/w3panel/adminer-sqlite-fpm.conf"`, `"$PKG/systemd/w3panel-adminer-sqlite@.service"`} {
		if !strings.Contains(build, want) {
			t.Errorf("build-deb.sh : %s absent", want)
		}
	}
	if !strings.Contains(read(t, "debian/conffiles"), "/etc/w3panel/adminer-sqlite-fpm.conf\n") {
		t.Error("conffiles : adminer-sqlite-fpm.conf absent")
	}
	if !strings.Contains(read(t, "debian/prerm"), "systemctl stop 'w3panel-adminer-sqlite@*.service'") {
		t.Error("prerm : Adminer SQLite des sites non arrêtés")
	}
}

// Extension : points que l'essai avec PHP-FPM ne peut pas observer sans connexion réussie
// (le mot de passe n'est jamais mis en session ; lien de don retiré après connexion).
func TestAdminerExtensionContract(t *testing.T) {
	src := read(t, "adminer/index.php")
	for _, want := range []string{
		"$_SESSION['pwds'][$w3panel['driver']][$w3panel['server']][$w3panel['user']] = '';",
		"function donation() {\n\t\t\treturn '';",
		"function verifyVersion() {\n\t\t\treturn false;",
		"function permanentLogin($create = false) {\n\t\t\treturn '';",
		"http_response_code(403);",
		"include __DIR__ . '/adminer.php';",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("index.php : %q absent", want)
		}
	}
	if n := strings.Count(src, "$_SESSION"); n != 1 {
		t.Errorf("index.php écrit %d fois dans $_SESSION (seul le marqueur vide est permis)", n)
	}
	// Chemins : configuration du panneau, PHP-FPM et unité concordent.
	fpm, unit := read(t, "adminer/php-fpm.conf"), read(t, "systemd/w3panel-adminer.service")
	def := config.Default()
	for _, want := range []string{"listen = " + def.App.AdminerSocket + "\n", "php_admin_value[open_basedir] = " + filepath.Dir(def.App.AdminerScript) + ":/var/lib/w3panel-adminer\n", "clear_env = yes\n"} {
		if !strings.Contains(fpm, want) {
			t.Errorf("php-fpm.conf : %q absent", want)
		}
	}
	for _, want := range []string{"User=w3panel-adminer", "ProtectHome=yes", "NoNewPrivileges=yes", "RuntimeDirectory=w3panel-adminer", "ExecStart=/usr/lib/w3panel/php-fpm --nodaemonize --fpm-config /etc/w3panel/adminer-fpm.conf"} {
		if !strings.Contains(unit, "\n"+want+"\n") {
			t.Errorf("w3panel-adminer.service : %s absent", want)
		}
	}
	if !strings.Contains(read(t, "build-deb.sh"), `"$STAGE/usr/share/w3panel/adminer/"`) || filepath.Dir(def.App.AdminerScript) != "/usr/share/w3panel/adminer" {
		t.Error("emplacement d'Adminer : paquet et configuration divergent")
	}
}

// TestLogrotateCoversPanelLogs : le paquet fait tourner les journaux nginx propres au panneau
// (domaine personnalisé), à la racine de /var/log/w3panel/nginx (ceux des sites ont leur
// propre fichier), avec compression et rechargement de nginx.
func TestLogrotateCoversPanelLogs(t *testing.T) {
	conf := read(t, "logrotate/w3panel")
	for _, want := range []string{"/var/log/w3panel/nginx/*.log {", "compress", "delaycompress", "notifempty", "rotate 7", "systemctl reload nginx"} {
		if !strings.Contains(conf, want) {
			t.Errorf("logrotate/w3panel : %q absent", want)
		}
	}
	if !strings.Contains(read(t, "build-deb.sh"), `"$STAGE/etc/logrotate.d/w3panel"`) {
		t.Error("build-deb.sh n'installe pas /etc/logrotate.d/w3panel")
	}
	// Domaine personnalisé du panneau sans nginx (G-079) : plus de modèle de vhost ni de tâche dédiée.
	if _, err := os.Stat("../resources/nginx/vhost_template/custom-domain"); err == nil {
		t.Error("modèle de vhost du domaine personnalisé encore livré")
	}
	if strings.Contains(read(t, "cron/w3panel"), "custom-domain") {
		t.Error("tâche du domaine personnalisé encore dans le cron")
	}
}

// TestPanelUnitsHardenedButSudoCompatible : revue AI-16. Les unités du panneau et de l'API
// portent le durcissement compatible avec sudo, et aucune option qui casserait les commandes
// lancées par sudo (elles héritent du bac à sable de l'unité).
func TestPanelUnitsHardenedButSudoCompatible(t *testing.T) {
	for _, unit := range []string{"systemd/w3panel.service", "systemd/w3panel-api.service"} {
		u := read(t, unit)
		for _, want := range []string{"User=wpanel", "PrivateTmp=yes", "ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectKernelLogs=yes",
			"ProtectControlGroups=yes", "ProtectHostname=yes", "ProtectClock=yes", "RestrictRealtime=yes", "RestrictNamespaces=yes",
			"LockPersonality=yes", "SystemCallArchitectures=native",
			// AM-21 : l'arrêt du service ne tue pas les commandes système en cours ; l'API
			// attend en plus ses tâches et leurs retours arrière (AX-10).
			"KillMode=mixed", map[string]string{"systemd/w3panel.service": "TimeoutStopSec=70", "systemd/w3panel-api.service": "TimeoutStopSec=360"}[unit]} {
			if !strings.Contains(u, "\n"+want+"\n") {
				t.Errorf("%s : %s absent", unit, want)
			}
		}
		for _, bad := range []string{"NoNewPrivileges=yes", "ProtectSystem=", "ProtectHome=", "CapabilityBoundingSet=", "PrivateDevices=yes", "PrivateUsers="} {
			if strings.Contains(u, "\n"+bad) {
				t.Errorf("%s : %s casserait sudo", unit, bad)
			}
		}
		// RestrictSUIDSGID, hérité par sudo, fait répondre ENOSYS à openat2 : tar d'Ubuntu 26.04
		// (extraction de WordPress) et w3panel-chown-tree échouaient (G-061).
		if strings.Contains(u, "\nRestrictSUIDSGID=") {
			t.Errorf("%s : RestrictSUIDSGID casserait les outils qui utilisent openat2", unit)
		}
	}
	// SEC-03 (audit du 3 déc. 2026) : mémoire du panneau bornée, en part de celle du serveur.
	if u := read(t, "systemd/w3panel.service"); !strings.Contains(u, "\nMemoryHigh=50%\n") || !strings.Contains(u, "\nMemoryMax=75%\n") {
		t.Error("w3panel.service : MemoryHigh ou MemoryMax absent")
	}
}

// TestSysctlProtectedLinks : SEC-08 (audit du 3 déc. 2026). Le paquet livre les réglages qui
// empêchent un compte de site de lier un fichier étranger dans son dossier, et w3panel-setup
// les applique.
func TestSysctlProtectedLinks(t *testing.T) {
	conf := read(t, "sysctl/60-w3panel.conf")
	for _, want := range []string{"\nfs.protected_hardlinks = 1\n", "\nfs.protected_symlinks = 1\n"} {
		if !strings.Contains(conf, want) {
			t.Errorf("60-w3panel.conf : %q absent", want)
		}
	}
	if !strings.Contains(read(t, "build-deb.sh"), `"$PKG/sysctl/60-w3panel.conf" "$STAGE/usr/lib/sysctl.d/60-w3panel.conf"`) ||
		!strings.Contains(read(t, "w3panel-setup"), "sysctl -q -p /usr/lib/sysctl.d/60-w3panel.conf") {
		t.Error("réglages non livrés ou non appliqués")
	}
}

// TestCronDBBackupIgnoresNothing : ARC-24 (audit du 3 déc. 2026, déjà LP-AUDIT-009). Un exemple
// de documentation (--ignoreDatabases='db1,db2') avait été recopié dans le cron :
// deux noms de bases valides n'étaient jamais sauvegardés.
func TestCronDBBackupIgnoresNothing(t *testing.T) {
	cron := read(t, "cron/w3panel")
	if strings.Contains(cron, "ignoreDatabases") || !strings.Contains(cron, " wpanel /usr/bin/nice -n 10 /usr/bin/ionice -c2 -n7 /usr/bin/wpanelctl db:backup --retentionPeriod=7 2>&1 ") {
		t.Error("cron : sauvegarde des bases avec exclusion, ou absente")
	}
}

// TestCronCoversSnapshotFrequencies : chaque fréquence proposée par le panneau pour chaque
// fournisseur cloud a sa ligne dans le cron du paquet (L109).
func TestCronCoversSnapshotFrequencies(t *testing.T) {
	cron := read(t, "cron/w3panel")
	for _, sp := range cloud.Specs(nil) {
		for _, f := range sp.Frequencies {
			want := fmt.Sprintf(" wpanel /usr/bin/wpanelctl %s --frequency=%d 2>&1 | /usr/bin/systemd-cat -t w3panel-cron\n", sp.Command, f.Value)
			if !strings.Contains(cron, want) {
				t.Errorf("cron : %s --frequency=%d absent", sp.Command, f.Value)
			}
		}
	}
}

// w3panel-zfs refuse toute autre action et tout nom hors « w3panel-… » avant de lire les
// montages ou d'appeler zfs (code 2).
func TestZFSScriptRejectsBadArguments(t *testing.T) {
	if _, err := os.Stat("/usr/bin/bash"); err != nil {
		t.Skip("bash absent")
	}
	for _, args := range [][]string{{}, {"rollback", "w3panel-a"}, {"list", "x"}, {"create"}, {"create", "avant"}, {"destroy", "w3panel-a/b"},
		{"destroy", "w3panel-a@b"}, {"create", "w3panel-a", "b"}, {"create", "-r"}, {"destroy", "w3panel-a\nb"}} {
		cmd := exec.Command("/usr/bin/bash", append([]string{filepath.Join("libexec", "w3panel-zfs")}, args...)...)
		out, err := cmd.CombinedOutput()
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 2 {
			t.Errorf("%q : %v %s", args, err, out)
		}
	}
}

// Modèles de vhost système importés à l'installation et à chaque mise à jour (L38) : après
// la base, avant le démarrage du panneau. Un échec avertit sans arrêter l'installation.
func TestSetupImportsVhostTemplates(t *testing.T) {
	const imp = "wpanelctl vhost-templates:import\n"
	e := newEnv(t)
	for i, want := range []string{"db migrate --create", "db migrate\n"} {
		log, _ := e.run(t)
		if strings.Count(log, imp) != 1 {
			t.Fatalf("passe %d : import absent ou répété :\n%s", i+1, log)
		}
		if strings.Index(log, want) > strings.Index(log, imp) || strings.Index(log, imp) > strings.Index(log, "restart w3panel.service") {
			t.Errorf("passe %d : import hors de l'ordre base → import → panneau :\n%s", i+1, log)
		}
	}
	log, stderr := e.run(t, "STUB_IMPORT_FAIL=1")
	if !strings.Contains(stderr, "modèles de vhost non importés") || !strings.Contains(log, "restart w3panel.service") {
		t.Fatalf("échec de l'import : %s\n%s", stderr, log)
	}
	// G-109 : blocages des sites sous basic auth réappliqués à chaque passage, après la
	// configuration de nginx ; échec : avertissement seulement.
	if !strings.Contains(log, "wpanelctl site:security:apply\n") || !strings.Contains(stderr, "blocages des sites sous basic auth non réappliqués") {
		t.Fatalf("site:security:apply : %s\n%s", stderr, log)
	}
	log, _ = e.run(t)
	if strings.Count(log, "wpanelctl site:security:apply\n") != 1 || strings.Index(log, "wpanelctl site:security:apply") < strings.Index(log, "wpanelctl vhost-templates:import") {
		t.Fatalf("site:security:apply absent, répété ou avant l'import :\n%s", log)
	} // G-251 : droits des sites servis par ACL reposés (et remise en état unique des exécutables)
	// à chaque passage, une fois.
	if strings.Count(log, "wpanelctl site:web-access:apply\n") != 1 {
		t.Fatalf("site:web-access:apply absent ou répété :\n%s", log)
	}
}

// Les commandes wpanelctl passent toujours par /usr/bin/wpanelctl (sudo, SUDO_USER posé) :
// un appel direct du binaire n'a pas de profil et refuse toutes les commandes (vu sur la VM
// de test pour vhost-templates:import).
func TestScriptsCallWpanelctlThroughSudo(t *testing.T) {
	for _, f := range []string{"w3panel-setup", "w3panel-install", "cron/w3panel"} {
		if strings.Contains(read(t, f), "/usr/lib/w3panel/wpanelctl ") {
			t.Errorf("%s : appel direct de /usr/lib/w3panel/wpanelctl (SUDO_USER absent)", f)
		}
	}
	if cli.ProfileFor("") != cli.ProfileUser {
		t.Fatal("un appel sans SUDO_USER devrait avoir le profil utilisateur")
	}
}

// /etc/w3panel traversable (w3panel-adminer lit adminer-fpm.conf) mais pas listable.
func TestSetupEtcW3panelTraversable(t *testing.T) {
	src := read(t, "w3panel-setup")
	if !strings.Contains(src, `install -d -m 0751 "$R/etc/w3panel"`) || !strings.Contains(src, `chmod 0751 "$R/etc/w3panel"`) {
		t.Fatal("/etc/w3panel doit être en 0751")
	}
	e := newEnv(t)
	e.run(t)
	if st, err := os.Stat(filepath.Join(e.root, "etc/w3panel")); err != nil || st.Mode().Perm() != 0o751 {
		t.Fatalf("/etc/w3panel : %v %v", st.Mode().Perm(), err)
	}
}

// PHP-FPM d'Adminer : journal dans syslog. /proc/self/fd/2 est une socket journald sous
// systemd, que PHP-FPM ne peut pas rouvrir : le service ne démarrait pas (VM de test).
func TestAdminerFPMLogsToSyslog(t *testing.T) {
	conf := read(t, "adminer/php-fpm.conf")
	if !strings.Contains(conf, "\nerror_log = syslog\n") || strings.Contains(conf, "\nerror_log = /proc") {
		t.Fatal("adminer-fpm.conf : error_log doit être syslog")
	}
}

// /etc/bashrc/bashrc, chargé par le ~/.bashrc des comptes de site et SSH, est livré par le
// paquet (conffile) et charge nvm : sans lui, node et npm étaient introuvables en SSH sur un
// site Node.js (VM de test).
func TestBashrcShippedAndLoadsNvm(t *testing.T) {
	for _, skel := range []string{"../resources/etc/skel/site-user/.bashrc", "../resources/etc/skel/ssh-user/.bashrc"} {
		if !strings.Contains(read(t, skel), ". /etc/bashrc/bashrc") {
			t.Errorf("%s ne charge plus /etc/bashrc/bashrc", skel)
		}
	}
	if !strings.Contains(read(t, "build-deb.sh"), `install -D -m 0644 "$PKG/bashrc/bashrc" "$STAGE/etc/bashrc/bashrc"`) {
		t.Error("build-deb.sh ne livre pas /etc/bashrc/bashrc")
	}
	if !strings.Contains(read(t, "debian/conffiles"), "/etc/bashrc/bashrc\n") {
		t.Error("/etc/bashrc/bashrc absent des conffiles")
	}
	rc := read(t, "bashrc/bashrc")
	for _, want := range []string{`export NVM_DIR="$HOME/.nvm"`, `\. "$NVM_DIR/nvm.sh"`, "*i*) ;;"} {
		if !strings.Contains(rc, want) {
			t.Errorf("bashrc : %q absent", want)
		}
	}
	// Chargé dans un vrai bash interactif avec un faux nvm : la fonction nvm est définie.
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".nvm"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".nvm", "nvm.sh"), []byte("nvm() { echo nvm-ok; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "--norc", "-i", "-c", ". bashrc/bashrc; nvm")
	cmd.Env = append(os.Environ(), "HOME="+home, "TERM=dumb")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "nvm-ok") {
		t.Fatalf("nvm non chargé : %v\n%s", err, out)
	}
}

// Mise à niveau : dossier de journaux nginx d'un site existant en 0750 sans setgid (retiré s'il
// a été posé) ; journaux root:root rendus au groupe du site (chgrp, root seulement).
func TestSetupUpgradesSiteLogDirs(t *testing.T) {
	e := newEnv(t)
	dir := filepath.Join(e.root, "var/log/w3panel/nginx/example")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o750|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	e.run(t)
	st, err := os.Stat(dir)
	if err != nil || st.Mode()&os.ModeSetgid != 0 || st.Mode().Perm() != 0o750 {
		t.Fatalf("dossier des journaux : %v %v", st.Mode(), err)
	}
	if !strings.Contains(read(t, "w3panel-setup"), `-user root -group root -exec chgrp "$g" {} +`) {
		// chgrp ne s'essaie qu'en root ; le motif suffit ici.
		t.Error("journaux root:root non rendus au groupe du site")
	}
}

// Groupe ftp-user créé par w3panel-setup (L60) : sans lui, useradd -G ftp-user échouait à
// chaque création de compte FTP (VM de test). Groupe du FTP en clair (G-188) aussi. Pas
// recréés à la relance.
func TestSetupCreatesFTPGroup(t *testing.T) {
	e := newEnv(t)
	log, _ := e.run(t)
	if strings.Count(log, "groupadd --system ftp-user\n") != 1 || strings.Count(log, "groupadd --system w3panel-ftp-plain\n") != 1 {
		t.Fatalf("groupe ftp-user ou w3panel-ftp-plain (G-188) non créé :\n%s", log)
	}
	if log, _ = e.run(t); strings.Contains(log, "groupadd") {
		t.Fatalf("groupe ftp-user recréé à la relance :\n%s", log)
	}
}

// ARC2-012 : le groupe commun de l'Adminer SQLite n'est plus créé. Sur un serveur mis à jour
// depuis une version 0.34.0 à 0.61.2, wpanel en sort et le groupe est retiré ; un pool gardé par
// dpkg, qui nomme encore ce groupe, est signalé (PHP-FPM ne démarrerait pas).
func TestSetupRemovesAdminerSQLiteGroup(t *testing.T) {
	e := newEnv(t)
	log, _ := e.run(t)
	for _, bad := range []string{"groupadd --system w3panel-adminer-sqlite", "w3panel-adminer-sqlite wpanel", "groupdel", "gpasswd"} {
		if strings.Contains(log, bad) {
			t.Fatalf("serveur neuf : %q\n%s", bad, log)
		}
	}
	group := filepath.Join(e.root, ".group-w3panel-adminer-sqlite")
	pool := filepath.Join(e.root, "etc/w3panel/adminer-sqlite-fpm.conf")
	if err := os.WriteFile(group, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pool, []byte("[adminer]\nlisten.group = w3panel-adminer-sqlite\nlisten.mode = 0660\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	log, stderr := e.run(t)
	for _, want := range []string{"gpasswd -d wpanel w3panel-adminer-sqlite\n", "groupdel w3panel-adminer-sqlite\n"} {
		if !strings.Contains(log, want) {
			t.Errorf("serveur mis à jour : %q absent\n%s", want, log)
		}
	}
	if _, err := os.Stat(group); err == nil {
		t.Error("groupe w3panel-adminer-sqlite gardé")
	}
	if !strings.Contains(stderr, "adminer-sqlite-fpm.conf modifié sur ce serveur") {
		t.Errorf("pool ancien non signalé : %q", stderr)
	}
	copyFile(t, "adminer/sqlite-fpm.conf", pool)
	if _, stderr = e.run(t); strings.Contains(stderr, "adminer-sqlite-fpm.conf") {
		t.Errorf("pool du paquet signalé : %q", stderr)
	}
}

// AG-03 (G-196) : w3panel-setup crée le groupe w3panel-sites mais n'y fait jamais entrer un
// compte d'après la base du panneau, que wpanel écrit : seul w3panel-root le remplit, à la
// création d'un compte. Même avec des comptes d'une personne (boss, sudoer) et de sites dans la
// base, aucun usermod vers ce groupe et aucune lecture de la liste des comptes.
func TestSetupNeverAdoptsAccountsFromDatabase(t *testing.T) {
	e := newEnv(t)
	log, _ := e.run(t)
	if strings.Count(log, "groupadd --system w3panel-sites\n") != 1 {
		t.Fatalf("groupe w3panel-sites non créé :\n%s", log)
	}
	for _, bad := range []string{"-G w3panel-sites", "db accounts", "gpasswd -a"} {
		if strings.Contains(log, bad) {
			t.Fatalf("w3panel-setup fait entrer un compte dans le groupe (%q) :\n%s", bad, log)
		}
	}
	setup, err := os.ReadFile("w3panel-setup")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(setup), "w3panel db accounts") || regexp.MustCompile(`usermod[^\n]*w3panel-sites`).Match(setup) {
		t.Fatal("w3panel-setup lit encore les comptes de la base ou ajoute au groupe w3panel-sites")
	}
	if log, _ = e.run(t); strings.Contains(log, "groupadd --system w3panel-sites") {
		t.Fatalf("groupe recréé à la relance :\n%s", log)
	}
}

// Dépendances du paquet : les programmes que le panneau et ses fichiers livrés supposent.
// cron manquait sur l'image Debian 13 de la VM de test : /etc/cron.d/w3panel (sauvegardes,
// certificats, nettoyage) et les tâches cron des sites ne tournaient pas. quota : outils des
// quotas de disque (« w3panel-root quota », G-299), pas d'apt-get depuis le panneau.
func TestControlDependsOnSystemTools(t *testing.T) {
	var depends string
	for _, l := range strings.Split(read(t, "debian/control"), "\n") {
		if strings.HasPrefix(l, "Depends: ") {
			depends = l
		}
	}
	for _, want := range []string{"cron | cron-daemon", "logrotate", "procps", "passwd", "sudo", "quota"} {
		if !strings.Contains(depends, " "+want+",") && !strings.HasSuffix(depends, " "+want) {
			t.Errorf("Depends sans %q : %s", want, depends)
		}
	}
}

// Passage aux noms W3Panel (lot R3) : le paquet remplace l'ancien (même rôle, fichiers communs
// comme /etc/bashrc/bashrc et /usr/bin/lpanelctl) ; apt retire l'ancien dans la même opération.
func TestControlReplacesLegacyPackage(t *testing.T) {
	control := read(t, "debian/control")
	old := "light" + "panel"
	for _, want := range []string{"\nConflicts: " + old + "\n", "\nReplaces: " + old + "\n"} {
		if !strings.Contains(control, want) {
			t.Errorf("debian/control sans %q", strings.TrimSpace(want))
		}
	}
}

// Serveur par défaut de nginx : sans lui, un nom inconnu ou l'adresse IP recevait le premier
// site (VM de test). Mêmes options de listen que les vhosts (resources/nginx/vhost_template).
func TestNginxDefaultServerRejectsUnknownHosts(t *testing.T) {
	conf := read(t, "system/nginx-w3panel.conf")
	for _, want := range []string{"listen 80 default_server;", "listen [::]:80 default_server;", "listen 443 ssl http2 default_server;",
		"listen [::]:443 ssl http2 default_server;", "server_name _;", "ssl_reject_handshake on;", "return 444;"} {
		if !strings.Contains(conf, want) {
			t.Errorf("nginx-w3panel.conf : %q absent", want)
		}
	}
}

// G-483 : table des erreurs du backend, citée par les vhosts d'un reverse proxy qui a un cache
// (« proxy_no_cache ») : sans elle, nginx refuserait ces vhosts. Son contenu est fixé par
// TestRenderedVariablesAreDeclared (internal/proxyconf).
func TestNginxProxyCacheBadStatusMap(t *testing.T) {
	conf := read(t, "system/nginx-w3panel.conf")
	if strings.Count(conf, "map $upstream_status $wpanel_proxy_cache_bad_status {\n  default 0;\n") != 1 {
		t.Error("nginx-w3panel.conf : table $wpanel_proxy_cache_bad_status absente, en double ou changée")
	}
	// La table du cache de pages reste la sienne : autre liste, autre valeur par défaut.
	if !strings.Contains(conf, "map $upstream_status $wpanel_cache_bad_status {\n  default 1;\n") {
		t.Error("nginx-w3panel.conf : table $wpanel_cache_bad_status du cache de pages changée")
	}
}

// G-480 : format de journal des reverse proxys dont le vhost est généré par W3Panel. C'est le
// format « w3panel » entier (la page Logs et fail2ban lisent le début de la ligne tel quel), suivi
// du backend qui a servi, de son code, de son temps de réponse et de l'état du cache, que lisent
// les onglets d'un reverse proxy. Son nom est celui que le panneau écrit dans les vhosts.
// G-487 : le temps est celui de l'en-tête de la réponse. Avec $upstream_response_time, la durée
// entière des WebSocket et des flux SSE entrait dans la moyenne affichée (35 s, vu sur un serveur).
func TestNginxProxyLogFormat(t *testing.T) {
	conf := read(t, "system/nginx-w3panel.conf")
	format := func(name string) string {
		t.Helper()
		m := regexp.MustCompile(`(?s)\nlog_format ` + name + ` (.*?);\n`).FindStringSubmatch(conf)
		if m == nil {
			t.Fatalf("nginx-w3panel.conf : log_format %s absent", name)
		}
		var b strings.Builder
		for _, part := range regexp.MustCompile(`'([^']*)'`).FindAllStringSubmatch(m[1], -1) {
			b.WriteString(part[1])
		}
		return b.String()
	}
	plain, proxy := format("w3panel"), format(vhost.ProxyLogFormat)
	const more = ` up="$upstream_addr" ust="$upstream_status" urt="$upstream_header_time" cache="$upstream_cache_status"`
	if proxy != plain+more {
		t.Errorf("format %s :\n%s\nattendu :\n%s", vhost.ProxyLogFormat, proxy, plain+more)
	}
}

// Scripts de dump PostgreSQL (G-052) : arguments invalides refusés (code 2) avant toute
// lecture de l'entrée ou tout lancement de pg_dump ou psql.
// AE-7, AM-19 : les scripts root de dump et d'import n'agissent que pour un compte géré par
// le panneau (groupe w3panel-sites). « UID ≥ 1000 » valait aussi pour le compte d'une
// personne : « w3panel-db-export base /home/<personne>/.bashrc <personne> plain » écrivait
// dans son dossier, sous son identité. Essayé avec le compte qui lance les tests, ordinaire
// et hors du groupe : refus (code 2) avant toute lecture de l'entrée.
func TestDumpScriptsRefuseUnmanagedAccount(t *testing.T) {
	me, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	if uid, _ := strconv.Atoi(me.Uid); uid < 1000 || uid == 65534 {
		t.Skip("compte du système : refusé plus tôt, par l'UID")
	}
	if out, _ := exec.Command("/usr/bin/id", "-nG", "--", me.Username).Output(); strings.Contains(" "+strings.TrimSpace(string(out))+" ", " w3panel-sites ") {
		t.Skip("le compte des tests est un compte géré")
	}
	for _, script := range []string{"libexec/w3panel-db-export", "libexec/w3panel-db-import", "libexec/w3panel-pg-export", "libexec/w3panel-pg-import"} {
		cmd := exec.Command("bash", script, "shop-db", "/home/"+me.Username+"/x.sql", me.Username, "plain")
		cmd.Stdin = strings.NewReader("ne doit pas être lu\n")
		out, err := cmd.CombinedOutput()
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 2 || !strings.Contains(string(out), "pas un compte géré par W3Panel") {
			t.Errorf("%s : %v %s", script, err, out)
		}
	}
}

// Mode strict des imports (page des bases, G-464) : vrai lancement des scripts, client SQL et
// changement d'identité simulés. Sans « strict », rien ne change : les erreurs sont sautées et
// l'import partiel sort en code 3. Avec, arrêt à la première erreur et, pour PostgreSQL, une seule
// transaction.
func TestImportScriptsStrict(t *testing.T) {
	bin := t.TempDir()
	os.WriteFile(filepath.Join(bin, "runuser"), []byte("#!/bin/bash\nwhile [ \"$1\" != -- ]; do shift; done; shift; exec \"$@\"\n"), 0o755)
	os.WriteFile(filepath.Join(bin, "client"), []byte("#!/bin/bash\ncat >/dev/null\necho \"args:$*\"\n[ -z \"$STUB_ERR\" ] || { echo \"$STUB_ERR\" >&2; exit \"$STUB_CODE\"; }\n"), 0o755)
	file := filepath.Join(bin, "x.sql")
	os.WriteFile(file, []byte("SELECT 1;\n"), 0o644)
	for _, tc := range []struct{ script, client, stdin, err, code, loose, strict string }{
		{"libexec/w3panel-db-import", "/usr/bin/mariadb", "[client]\n", "ERROR 1064 (42000) at line 1: x", "1", "--sandbox --force -- shop-db", "--sandbox --default-character-set=utf8mb4 -- shop-db"},
		{"libexec/w3panel-pg-import", "/usr/bin/psql", "127.0.0.1\n5432\nu\np\n", "psql:<stdin>:1: ERROR:  x", "3", "-v ON_ERROR_STOP=0 -h", "-v ON_ERROR_STOP=1 --single-transaction -h"},
	} {
		text := strings.NewReplacer("/usr/sbin/runuser", filepath.Join(bin, "runuser"), "[ -x /usr/bin/psql ]", "true", tc.client, filepath.Join(bin, "client"),
			`/usr/bin/id -u -- "$user"`, "echo 1234", `/usr/bin/id -nG -- "$user"`, "echo w3panel-sites").Replace(read(t, tc.script))
		run := func(fail string, extra ...string) (string, int) {
			cmd := exec.Command("bash", append([]string{"-c", text, tc.script, "shop-db", file, "shop", "plain"}, extra...)...)
			cmd.Stdin = strings.NewReader(tc.stdin)
			if cmd.Env = append(os.Environ(), "STUB_CODE="+tc.code); fail != "" {
				cmd.Env = append(cmd.Env, "STUB_ERR="+fail)
			}
			out, _ := cmd.CombinedOutput()
			return string(out), cmd.ProcessState.ExitCode()
		}
		if out, code := run(""); code != 0 || !strings.Contains(out, tc.loose) {
			t.Errorf("%s : %d %s", tc.script, code, out)
		}
		if out, code := run("", "strict"); code != 0 || !strings.Contains(out, tc.strict) || strings.Contains(out, "--force") {
			t.Errorf("%s strict : %d %s", tc.script, code, out)
		}
		if out, code := run(tc.err, "strict"); code != 3 || !strings.Contains(out, tc.err) {
			t.Errorf("%s strict, instruction en erreur : %d %s", tc.script, code, out)
		}
		// Avant l'erreur : instruction répétée (mariadb 11.8) ou avis (psql). L'erreur sort seule.
		before := "--------------\nINSERT INTO x VALUES (1)\n--------------\n\n"
		if tc.client == "/usr/bin/psql" {
			before = "psql:<stdin>:1: NOTICE:  table \"x\" does not exist, skipping\n"
		}
		if out, code := run(before+tc.err, "strict"); code != 3 || !strings.HasSuffix(out, "\n"+tc.err+"\n") || strings.Contains(out, "INSERT") || strings.Contains(out, "NOTICE") {
			t.Errorf("%s strict, texte avant l'erreur : %d %q", tc.script, code, out)
		}
		// Client en échec sans instruction fautive (connexion refusée) : jamais un succès.
		if out, code := run("connexion refusée", "strict"); strings.TrimSpace(tc.code) != fmt.Sprint(code) {
			t.Errorf("%s strict, connexion refusée : %d %s", tc.script, code, out)
		}
		if out, code := run("", "autre"); code != 2 {
			t.Errorf("%s, option inconnue : %d %s", tc.script, code, out)
		}
	}
}

func TestPGScriptsRejectBadArguments(t *testing.T) {
	for _, script := range []string{"libexec/w3panel-pg-export", "libexec/w3panel-pg-import"} {
		for name, args := range map[string][]string{
			"nombre":           {"shop-db", "/home/shop/x.sql", "shop"},
			"base invalide":    {"shop;db", "/home/shop/x.sql", "shop", "plain"},
			"base _":           {"shop_db", "/home/shop/x.sql", "shop", "plain"},
			"utilisateur root": {"shop-db", "/home/root/x.sql", "root", "plain"},
			"utilisateur pg":   {"shop-db", "/home/postgres/x.sql", "postgres", "plain"},
			"utilisateur 1":    {"shop-db", "/home/a/x.sql", "a b", "plain"},
			"chemin relatif":   {"shop-db", "x.sql", "shop", "plain"},
		} {
			cmd := exec.Command("bash", append([]string{script}, args...)...)
			cmd.Stdin = strings.NewReader("ne doit pas être lu\n")
			out, err := cmd.CombinedOutput()
			var ee *exec.ExitError
			if !errors.As(err, &ee) || ee.ExitCode() != 2 {
				t.Errorf("%s, %s : %v %s", script, name, err, out)
			}
		}
	}
	for _, script := range []string{"libexec/w3panel-pg-export", "libexec/w3panel-pg-import"} {
		body := read(t, script)
		for _, want := range []string{"PGPASSWORD", "--no-password", "verify-full"} {
			if !strings.Contains(body, want) {
				t.Errorf("%s : %q absent", script, want)
			}
		}
		if strings.Contains(body, "-W ") || strings.Contains(body, "password=") {
			t.Errorf("%s : mot de passe en argument", script)
		}
	}
}

// Dump PostgreSQL rechargeable dans la base existante : chaque objet est supprimé avant d'être
// recréé (--clean --if-exists). Sans ces options, la restauration d'une sauvegarde distante
// (G-067) échouait sur la VM (« relation "essai" already exists ») et gardait les lignes
// actuelles ; seules les bases MariaDB (DROP TABLE IF EXISTS de mysqldump --opt) revenaient.
func TestPGExportDropsObjectsBeforeCreate(t *testing.T) {
	var line string
	for _, l := range strings.Split(read(t, "libexec/w3panel-pg-export"), "\n") {
		if strings.HasPrefix(l, "/usr/bin/pg_dump ") {
			line = l
		}
	}
	for _, want := range []string{" --clean ", " --if-exists ", " --no-owner ", " --no-privileges ", " --format=plain "} {
		if !strings.Contains(line, want) {
			t.Errorf("w3panel-pg-export : %q absent de la ligne de pg_dump %q", want, line)
		}
	}
}

// sudoers accepté par sudo et par sudo-rs (Ubuntu 25.10 et suivantes) : sudo-rs refuse tout le
// fichier pour un réglage qu'il ne connaît pas (requiretty refusé sur la VM Ubuntu 26.04 : le
// panneau n'avait plus aucun droit). Réglages limités à ceux que les deux connaissent.
func TestSudoersCompatibleWithSudoRs(t *testing.T) {
	known := map[string]bool{"env_reset": true}
	n := 0
	for _, line := range strings.Split(read(t, "sudoers/w3panel"), "\n") {
		if !strings.HasPrefix(line, "Defaults") {
			continue
		}
		n++
		_, settings, _ := strings.Cut(line, " ")
		for _, st := range strings.Split(settings, ",") {
			name := strings.TrimLeft(strings.TrimSpace(st), "!")
			name, _, _ = strings.Cut(name, "=")
			if !known[name] {
				t.Errorf("réglage %q : inconnu de sudo-rs ou non vérifié", name)
			}
		}
	}
	if n == 0 {
		t.Error("aucune ligne Defaults (env_reset attendu)")
	}
}

// visudo qui refuse aussi le fichier du paquet (LP-AUDIT-182) : c'est visudo qui ne marche pas ;
// le fichier du paquet est gardé, installation arrêtée avec un message, avant tout appel qui
// passe par sudo (import des modèles de vhost par wpanelctl).
func TestSetupStopsWhenVisudoRefusesPackageFile(t *testing.T) {
	e := newEnv(t)
	cmd := exec.Command("bash", "w3panel-setup")
	cmd.Env = append(append(os.Environ(), e.extra...), "STUB_VISUDO_FAIL=1")
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "visudo ne fonctionne pas") {
		t.Fatalf("installation poursuivie : %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(e.root, "etc/sudoers.d/w3panel")); err != nil {
		t.Errorf("fichier du paquet retiré : %v", err)
	}
	if log, _ := os.ReadFile(e.log); strings.Contains(string(log), "wpanelctl vhost-templates:import") {
		t.Error("wpanelctl lancé sans droits sudo")
	}
}

// Fichier modifié sur le serveur et refusé, référence refusée aussi : retiré (il peut bloquer
// tout sudo), copie gardée, installation arrêtée.
func TestSetupRemovesInvalidModifiedSudoers(t *testing.T) {
	e := newEnv(t)
	f := filepath.Join(e.root, "etc/sudoers.d/w3panel")
	if err := os.WriteFile(f, []byte("wpanel ALL=(ALL) ALL invalide\n"), 0o440); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "w3panel-setup")
	cmd.Env = append(append(os.Environ(), e.extra...), "STUB_VISUDO_FAIL=1")
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "refusé par visudo, retiré") {
		t.Fatalf("installation poursuivie : %v\n%s", err, out)
	}
	if _, err := os.Stat(f); !os.IsNotExist(err) {
		t.Error("fichier invalide laissé en place")
	}
	if b, _ := os.ReadFile(filepath.Join(e.root, "var/lib/w3panel/sudoers-w3panel.refuse")); !strings.Contains(string(b), "invalide") {
		t.Error("copie du fichier refusé absente")
	}
}

// Fichier refusé ou absent, référence acceptée : la version du paquet est remise, l'installation
// continue (adebian, 29 nov. 2026 : fichier supprimé, dpkg ne le remettait pas).
func TestSetupRestoresSudoersFromPackage(t *testing.T) {
	for _, tc := range []struct{ name, content string }{{"refusé", "LIGNE INVALIDE\n"}, {"absent", ""}} {
		e := newEnv(t)
		f := filepath.Join(e.root, "etc/sudoers.d/w3panel")
		if tc.content == "" {
			os.Remove(f)
		} else if err := os.WriteFile(f, []byte(tc.content), 0o440); err != nil {
			t.Fatal(err)
		}
		_, errOut := e.run(t, "STUB_VISUDO_FAIL_ON=LIGNE INVALIDE")
		want, _ := os.ReadFile("sudoers/w3panel")
		if got, _ := os.ReadFile(f); string(got) != string(want) {
			t.Errorf("%s : sudoers non remis depuis la référence", tc.name)
		}
		if !strings.Contains(errOut, "remplacé par la version du paquet") {
			t.Errorf("%s : aucun avertissement :\n%s", tc.name, errOut)
		}
	}
}

// Sortie de visudo coupée (« w3panel-setup | head ») : visudo ne doit jamais écrire dans la
// sortie de l'installation, sinon il échoue sur SIGPIPE (LP-AUDIT-182, vu sur adebian).
func TestSetupVisudoOutputDetached(t *testing.T) {
	e := newEnv(t)
	_, errOut := e.run(t, "STUB_VISUDO_TTY=1")
	if strings.Contains(errOut, "remplacé par la version du paquet") {
		t.Errorf("visudo lancé avec la sortie de l'installation :\n%s", errOut)
	}
}

// wpanelctlWrapper (L170) : la CLI démarre dans / (wpanel ne peut pas lire le dossier d'un site)
// et reçoit le dossier de l'appelant dans WPANELCTL_PWD, base des chemins relatifs.
func TestWrapperPassesCallerDirectory(t *testing.T) {
	dir := t.TempDir()
	cli := filepath.Join(dir, "cli")
	os.WriteFile(cli, []byte("#!/bin/bash\necho \"$(pwd)|$WPANELCTL_PWD|$*\"\n"), 0o755)
	w := read(t, "bin/wpanelctlWrapper")
	w = strings.Replace(w, `readonly WPANELCTL="/usr/lib/w3panel/wpanelctl"`, `readonly WPANELCTL="`+cli+`"`, 1)
	w = strings.Replace(w, "exec runuser -u wpanel -- ", "exec ", 1)
	script := filepath.Join(dir, "wrapper")
	os.WriteFile(script, []byte(w), 0o755)
	caller := filepath.Join(dir, "site home")
	os.MkdirAll(caller, 0o755)
	cmd := exec.Command("bash", script, "db:export", "--file=dump.sql.gz")
	cmd.Dir = caller
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if got := strings.TrimSpace(string(out)); got != "/|"+caller+"|db:export --file=dump.sql.gz" {
		t.Errorf("CLI lancée avec %q", got)
	}
}

// G-079 : w3panel-setup retire le vhost nginx du domaine personnalisé du panneau laissé par
// les versions précédentes, puis recharge nginx ; nginx en échec n'arrête pas la mise à jour.
func TestSetupRemovesLegacyCustomDomainVhost(t *testing.T) {
	for _, fail := range []bool{false, true} {
		e := newEnv(t)
		vhost := filepath.Join(e.root, "etc/nginx/sites-enabled/custom-domain.conf")
		if err := os.MkdirAll(filepath.Dir(vhost), 0o755); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(vhost, []byte("server { listen 80; }"), 0o644)
		if fail {
			e.extra = append(e.extra, "STUB_NGINX_FAIL=1")
		}
		log, _ := e.run(t)
		if _, err := os.Stat(vhost); err == nil {
			t.Fatal("ancien vhost gardé")
		}
		if reloaded := strings.Contains(log, "systemctl reload nginx"); reloaded == fail {
			t.Fatalf("nginx en échec %v : rechargé %v", fail, reloaded)
		}
	}
}

// G-081 : une mise à jour remet la configuration de nginx et de ProFTPD livrée (sinon
// disable_symlinks et SITE SYMLINK coupé n'atteignaient que les installations neuves) : fichier
// posé et différent seulement, contrôlé par « <service> -t », ancien fichier remis si refusé,
// service rechargé si accepté ; fichier absent ou identique : rien.
func TestSetupRefreshesSystemConf(t *testing.T) {
	// ProFTPD : redémarré s'il tourne, jamais rechargé (G-399 : la 1.3.8c de Debian 13 plante au
	// rechargement avec mod_ban actif).
	type file struct{ src, dst, unit, check, apply string }
	files := []file{
		{"nginx-w3panel.conf", "etc/nginx/conf.d/w3panel.conf", "nginx", "nginx -t", "systemctl reload nginx"},
		{"proftpd-w3panel.conf", "etc/proftpd/conf.d/w3panel.conf", "proftpd", "proftpd -t", "systemctl try-restart proftpd"},
	}
	setup := func(t *testing.T, installed bool) *env {
		e := newEnv(t)
		for _, f := range files {
			os.MkdirAll(filepath.Join(e.root, "usr/share/w3panel/system"), 0o755)
			copyFile(t, "system/"+f.src, filepath.Join(e.root, "usr/share/w3panel/system", f.src))
			if installed {
				os.MkdirAll(filepath.Join(e.root, filepath.Dir(f.dst)), 0o755)
				os.WriteFile(filepath.Join(e.root, f.dst), []byte("# version 0.4.8\n"), 0o644)
			}
		}
		return e
	}

	t.Run("mise à jour", func(t *testing.T) {
		e := setup(t, true)
		log, _ := e.run(t)
		for _, f := range files {
			if read(t, filepath.Join(e.root, f.dst)) != read(t, "system/"+f.src) {
				t.Errorf("%s non remis", f.dst)
			}
			if !strings.Contains(log, f.check) || !strings.Contains(log, f.apply+"\n") {
				t.Errorf("%s : contrôle ou rechargement absent :\n%s", f.unit, log)
			}
			if st, _ := os.Stat(filepath.Join(e.root, f.dst)); st.Mode().Perm() != 0o644 {
				t.Errorf("%s : droits %v", f.dst, st.Mode().Perm())
			}
		}
		// Second passage : fichiers identiques, ni contrôle ni rechargement.
		log, _ = e.run(t)
		for _, f := range files[1:] {
			if strings.Contains(log, f.apply) || strings.Contains(log, f.check) {
				t.Errorf("%s identique rechargé :\n%s", f.dst, log)
			}
		}
	})

	t.Run("refusé", func(t *testing.T) {
		e := setup(t, true)
		e.extra = append(e.extra, "STUB_NGINX_FAIL=1", "STUB_PROFTPD_FAIL=1")
		log, stderr := e.run(t)
		for _, f := range files {
			if got := read(t, filepath.Join(e.root, f.dst)); got != "# version 0.4.8\n" {
				t.Errorf("%s après refus :\n%s", f.dst, got)
			}
			if _, err := os.Stat(filepath.Join(e.root, f.dst+".w3panel-old")); err == nil {
				t.Errorf("%s : copie de l'ancien fichier laissée", f.dst)
			}
			// Avertissement : nom du fichier posé (il citait « -t », le contrôle ayant pris la
			// place des arguments).
			if !strings.Contains(stderr, "/"+f.dst+" livré refusé par") {
				t.Errorf("avertissement %s sans le nom du fichier :\n%s", f.unit, stderr)
			}
			if strings.Contains(log, "systemctl reload "+f.unit+"\n") {
				t.Errorf("%s rechargé malgré le refus", f.unit)
			}
			if !strings.Contains(stderr, "refusé par « "+f.check) {
				t.Errorf("avertissement %s absent :\n%s", f.unit, stderr)
			}
		}
		if !strings.Contains(log, "systemctl restart w3panel.service") {
			t.Error("mise à jour interrompue par le refus")
		}
	})

	t.Run("non installé", func(t *testing.T) {
		e := setup(t, false)
		log, _ := e.run(t)
		for _, f := range files {
			if _, err := os.Stat(filepath.Join(e.root, f.dst)); err == nil {
				t.Errorf("%s posé alors qu'il était absent", f.dst)
			}
		}
		// « wpanelctl cache:controllers:update » (LP-AUDIT-197) ne touche pas au service.
		if strings.Contains(log, "proftpd") || strings.Contains(log, "reload nginx") || strings.Contains(log, "varnish") {
			t.Errorf("service touché sans fichier posé :\n%s", log)
		}
	})
}

// L217 : w3panel-setup complète le profil AppArmor de ProFTPD d'Ubuntu 26.04 (accès limité
// aux fichiers dont le compte est propriétaire) pour que les comptes FTP lisent et modifient les
// fichiers du site, et joignent le socket de l'antivirus (G-223). Bloc limité aux dossiers htdocs, dossier du panneau interdit, contenu de
// l'administrateur gardé, bloc écrit une seule fois ; profil rechargé seulement s'il est chargé ;
// refusé par apparmor_parser : bloc retiré, profil d'origine rechargé, mise à jour poursuivie.
func TestSetupAppArmorProFTPD(t *testing.T) {
	const admin = "owner /srv/partage/** r,"
	wantBlock := "# Début du bloc W3Panel (écrit par w3panel-setup, ne pas modifier)\n" +
		"# Comptes FTP des sites : fichiers des sites accessibles quel qu'en soit le propriétaire (L217).\n" +
		"/home/*/htdocs/ r,\n/home/*/htdocs/** rw,\ndeny /home/wpanel/** rw,\ndeny /opt/w3panel/** rw,\n" +
		"# Antivirus des envois FTP (G-223) : socket du démon ClamAV (mod_clamav, mode permanent).\n" +
		"/run/w3panel-clamav/clamd.sock rw,\n" +
		"# Login Protection (G-399) : socket de contrôle (ftpdctl) et table des bannissements de\n" +
		"# mod_ban, créés par root (le profil ne les ouvre qu'à leur propriétaire).\n" +
		"/run/proftpd/proftpd.sock rw,\n/run/proftpd/ban.tab rwk,\n# Fin du bloc W3Panel\n"
	setupAA := func(t *testing.T, loaded bool) (*env, string) {
		e := newEnv(t)
		os.MkdirAll(filepath.Join(e.root, "etc/apparmor.d/local"), 0o755)
		os.WriteFile(filepath.Join(e.root, "etc/apparmor.d/proftpd"), []byte("profile proftpd /usr/sbin/proftpd {}\n"), 0o644)
		local := filepath.Join(e.root, "etc/apparmor.d/local/proftpd")
		os.WriteFile(local, []byte(admin+"\n"), 0o644)
		if loaded {
			os.MkdirAll(filepath.Join(e.root, "sys/kernel/security/apparmor"), 0o755)
			os.WriteFile(filepath.Join(e.root, "sys/kernel/security/apparmor/profiles"), []byte("nginx (enforce)\nproftpd (enforce)\n"), 0o644)
		}
		return e, local
	}

	t.Run("sans profil", func(t *testing.T) {
		e := newEnv(t)
		log, _ := e.run(t)
		if strings.Contains(log, "apparmor_parser") {
			t.Error("apparmor_parser lancé sans profil de ProFTPD")
		}
		if _, err := os.Stat(filepath.Join(e.root, "etc/apparmor.d/local/proftpd")); err == nil {
			t.Error("fichier local écrit sans profil de ProFTPD")
		}
	})

	t.Run("profil chargé", func(t *testing.T) {
		e, local := setupAA(t, true)
		for i := 0; i < 2; i++ {
			log, _ := e.run(t)
			if got := read(t, local); got != admin+"\n"+wantBlock {
				t.Fatalf("passage %d, fichier local :\n%s", i+1, got)
			}
			if strings.Count(log, "apparmor_parser -r /etc/apparmor.d/proftpd\n") != 1 {
				t.Fatalf("passage %d, profil non rechargé :\n%s", i+1, log)
			}
		}
		if st, _ := os.Stat(local); st.Mode().Perm() != 0o644 {
			t.Errorf("droits du fichier local : %v", st.Mode().Perm())
		}
	})

	t.Run("profil non chargé", func(t *testing.T) {
		e, local := setupAA(t, false)
		log, _ := e.run(t)
		if strings.Contains(log, "apparmor_parser") {
			t.Error("profil non chargé rechargé (un profil désactivé doit le rester)")
		}
		if !strings.Contains(read(t, local), wantBlock) {
			t.Error("bloc absent du fichier local")
		}
	})

	t.Run("refusé par apparmor_parser", func(t *testing.T) {
		e, local := setupAA(t, true)
		e.extra = append(e.extra, "STUB_AAPARSER_FAIL=1")
		log, stderr := e.run(t)
		if got := read(t, local); got != admin+"\n" {
			t.Errorf("fichier local après refus :\n%s", got)
		}
		if strings.Count(log, "apparmor_parser -r /etc/apparmor.d/proftpd\n") != 2 {
			t.Errorf("profil d'origine non rechargé :\n%s", log)
		}
		if !strings.Contains(stderr, "refusé par apparmor_parser") || !strings.Contains(log, "systemctl restart w3panel.service") {
			t.Errorf("avertissement absent ou mise à jour interrompue :\n%s", stderr)
		}
	})
}

// L233 : systemd 252 (Debian 12) impose NoNewPrivileges au panneau avec ses options de
// durcissement, et sudo refuse alors tout. w3panel-setup le voit sur le processus du
// panneau et pose une surcharge qui coupe ces options pour le panneau et l'API ; rien sur un
// systemd récent ; avertissement si le drapeau reste.
func TestSetupNoNewPrivsCompat(t *testing.T) {
	const name = "w3panel-systemd-compat.conf"
	dropin := func(e *env, unit string) string {
		b, _ := os.ReadFile(filepath.Join(e.root, "etc/systemd/system", unit+".d", name))
		return string(b)
	}
	// systemd récent : pas de surcharge.
	e := newEnv(t)
	if log, _ := e.run(t); strings.Contains(log, "daemon-reload\nsystemctl restart w3panel.service\nsystemctl restart w3panel.service") || dropin(e, "w3panel.service") != "" {
		t.Fatalf("surcharge posée sans NoNewPrivs :\n%s", log)
	}
	// systemd 252 : surcharge pour le panneau et l'API, rechargement, redémarrage.
	e = newEnv(t)
	log, _ := e.run(t, "STUB_NNP=1")
	for _, unit := range []string{"w3panel.service", "w3panel-api.service"} {
		d := dropin(e, unit)
		if !strings.Contains(d, "[Service]\n") || !strings.Contains(d, "\nSystemCallArchitectures=\n") || !strings.Contains(d, "\nRestrictNamespaces=no\n") {
			t.Errorf("%s : surcharge %q", unit, d)
		}
	}
	if strings.Count(log, "systemctl restart w3panel.service") != 2 || !strings.Contains(log, "systemctl daemon-reload\nsystemctl restart w3panel.service\n") {
		t.Errorf("rechargement puis redémarrage attendus :\n%s", log)
	}
	if b, _ := os.ReadFile(filepath.Join(e.root, "proc/4242/status")); !strings.Contains(string(b), "NoNewPrivs:\t0") {
		t.Errorf("drapeau resté : %q", b)
	}
	// Course de Debian 12 : juste après restart, le processus n'est pas encore le panneau (drapeau
	// pas encore posé) : la vérification attend le binaire et voit le drapeau.
	e = newEnv(t)
	if e.run(t, "STUB_NNP=1", "STUB_NNP_RACE=1"); dropin(e, "w3panel.service") == "" {
		t.Error("course : surcharge non posée (drapeau lu avant l'exécution du panneau)")
	}
	// Drapeau resté malgré la surcharge : avertissement.
	e = newEnv(t)
	if _, out := e.run(t, "STUB_NNP=1", "STUB_NNP_STUCK=1"); !strings.Contains(out, "toujours NoNewPrivileges") {
		t.Errorf("avertissement absent :\n%s", out)
	}
}

// Toute option des unités du panneau et de l'API qui impose NoNewPrivileges à un service non
// root avec systemd 252 (documentation de systemd.exec) est coupée par la surcharge de
// compatibilité : une option ajoutée plus tard ne doit pas réintroduire L233.
func TestNoNewPrivsCompatCoversUnits(t *testing.T) {
	implying := []string{"ProtectKernelTunables", "ProtectKernelModules", "ProtectHostname", "ProtectKernelLogs", "ProtectClock",
		"RestrictRealtime", "RestrictNamespaces", "LockPersonality", "SystemCallArchitectures", "SystemCallFilter",
		"RestrictAddressFamilies", "MemoryDenyWriteExecute", "RestrictSUIDSGID", "PrivateDevices", "NoNewPrivileges", "DynamicUser"}
	setup := read(t, "w3panel-setup")
	start := strings.Index(setup, "readonly NNP_COMPAT_DROPIN=")
	block := setup[start : start+strings.Index(setup[start:], "SystemCallArchitectures=\"")+len("SystemCallArchitectures=")]
	for _, unit := range []string{"systemd/w3panel.service", "systemd/w3panel-api.service"} {
		for _, line := range strings.Split(read(t, unit), "\n") {
			opt, _, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			for _, o := range implying {
				if opt == o && !strings.Contains(block, "\n"+o+"=") {
					t.Errorf("%s : %s impose NoNewPrivileges avec systemd 252 et n'est pas coupée par la surcharge", unit, o)
				}
			}
		}
	}
}

// G-116 : contrôle de version activé une seule fois sur une installation existante dont le
// config.toml a encore la valeur vide d'origine ; une valeur vide remise ensuite est gardée.
func TestSetupEnablesVersionCheckOnce(t *testing.T) {
	e := newEnv(t)
	conf := filepath.Join(e.root, "etc/w3panel/config.toml")
	old := strings.Replace(read(t, conf), `version_check_url = "https://w3panel.siladel.fr/release/LATEST"`, `version_check_url = ""`, 1)
	if !strings.Contains(old, `version_check_url = ""`) {
		t.Fatal("config.toml d'essai")
	}
	os.WriteFile(conf, []byte(old), 0o640)
	e.run(t)
	if !strings.Contains(read(t, conf), `version_check_url = "https://w3panel.siladel.fr/release/LATEST"`) {
		t.Fatal("contrôle de version non activé")
	}
	os.WriteFile(conf, []byte(old), 0o640)
	e.run(t)
	if !strings.Contains(read(t, conf), `version_check_url = ""`) {
		t.Fatal("valeur vide de l'administrateur écrasée")
	}
}

// G-429 : site de distribution déplacé vers w3panel.siladel.fr. Un serveur mis à jour depuis une
// version d'avant le nom W3Panel passe de l'ancienne adresse par défaut à la nouvelle ; une adresse
// choisie par l'administrateur ne change pas.
func TestSetupMovesVersionCheckToW3Panel(t *testing.T) {
	e := newEnv(t)
	conf := filepath.Join(e.root, "etc/w3panel/config.toml")
	current := `version_check_url = "https://w3panel.siladel.fr/release/LATEST"`
	if !strings.Contains(read(t, conf), current) {
		t.Fatal("config.toml d'essai")
	}
	legacy := strings.Replace(read(t, conf), current, `version_check_url = "https://lightpanel.siladel.fr/release/LATEST"`, 1)
	os.WriteFile(conf, []byte(legacy), 0o640)
	e.run(t)
	if got := read(t, conf); !strings.Contains(got, current) || strings.Contains(got, "lightpanel.siladel.fr") {
		t.Fatal("ancienne adresse du site de distribution gardée")
	}
	custom := strings.Replace(read(t, conf), current, `version_check_url = "https://versions.example.com/LATEST"`, 1)
	os.WriteFile(conf, []byte(custom), 0o640)
	e.run(t)
	if !strings.Contains(read(t, conf), `version_check_url = "https://versions.example.com/LATEST"`) {
		t.Fatal("adresse de l'administrateur écrasée")
	}
}

// AE-7 : /etc/sudoers.d/w3panel est un fichier de configuration du paquet. Modifié sur le
// serveur, dpkg garde l'ancien à la mise à jour : sans w3panel-root dans sa liste, sudo
// refuse les comptes des sites, le rechargement de nginx et le pare-feu. Simple avertissement
// (choix de l'utilisateur, 18 nov. 2026) : l'installation va au bout et le fichier du serveur
// reste en place. Un ancien fichier qui autorise déjà w3panel-root laisse le panneau
// marcher : autre avertissement, pour les programmes retirés qu'il garde en root.
func TestSetupWarnsOutdatedSudoers(t *testing.T) {
	current := read(t, "sudoers/w3panel")
	const helper = "/usr/lib/w3panel/libexec/w3panel-root, "
	if !strings.Contains(current, helper) {
		t.Fatal("sudoers du paquet sans w3panel-root")
	}
	setup := func(t *testing.T, sudoers string) (string, error) {
		t.Helper()
		e := newEnv(t)
		path := filepath.Join(e.root, "etc/sudoers.d/w3panel")
		if err := os.WriteFile(path, []byte(sudoers), 0o440); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("bash", "w3panel-setup")
		cmd.Env = append(os.Environ(), e.extra...)
		out, err := cmd.CombinedOutput()
		if _, statErr := os.Stat(path); statErr != nil {
			t.Errorf("sudoers retiré : %v", statErr)
		}
		return string(out), err
	}
	// Fichier du paquet : aucune remarque.
	if out, err := setup(t, current); err != nil || strings.Contains(out, "ancienne version") {
		t.Fatalf("sudoers du paquet refusé ou signalé : %v\n%s", err, out)
	}
	// Version d'avant w3panel-root (0.4.20) : avertissement, l'installation va au bout.
	before := strings.Replace(current, helper, "/usr/bin/systemctl, /usr/sbin/useradd, ", 1)
	if out, err := setup(t, before); err != nil || !strings.Contains(out, "n'autorise pas w3panel-root") || !strings.Contains(out, "w3panel.dpkg-dist") {
		t.Fatalf("ancien sudoers non signalé, ou installation arrêtée : %v\n%s", err, out)
	}
	// Le nom cité ailleurs que dans la liste root (commentaire, autre liste) ne compte pas.
	commented := before + "# /usr/lib/w3panel/libexec/w3panel-root, à venir\nCmnd_Alias AUTRE = /usr/lib/w3panel/libexec/w3panel-root, /usr/bin/true\n"
	if out, err := setup(t, commented); err != nil || !strings.Contains(out, "n'autorise pas w3panel-root") {
		t.Fatalf("w3panel-root en commentaire pris pour une autorisation : %v\n%s", err, out)
	}
	// Version du premier lot : w3panel-root autorisé, systemctl encore en root.
	lot1 := strings.Replace(current, helper, helper+"/usr/bin/systemctl, /usr/sbin/nginx, ", 1)
	if out, err := setup(t, lot1); err != nil || !strings.Contains(out, "autorise encore systemctl en root") || strings.Contains(out, "n'autorise pas w3panel-root") {
		t.Fatalf("sudoers du premier lot : %v\n%s", err, out)
	} // Version du deuxième lot (0.4.21) : install, mv, rm, chmod et ln encore en root.
	lot2 := strings.Replace(current, helper, "/usr/bin/install, /usr/bin/mv, /usr/bin/rm, /usr/bin/chmod, /usr/bin/ln, "+helper, 1)
	if out, err := setup(t, lot2); err != nil || !strings.Contains(out, "autorise encore install en root") {
		t.Fatalf("sudoers du deuxième lot : %v\n%s", err, out)
	}
}

// AE-7 et AF-38 : w3panel-db-export lance mysqldump en root avec un fichier d'options reçu
// du panneau. Seules les quatre valeurs de connexion que le panneau écrit
// (databases.ClientOptions) sont admises : « plugin-dir » ferait charger une bibliothèque en
// root, « result-file » écrirait le dump n'importe où, « !include » lirait un autre fichier.
func TestDBExportScriptChecksOptions(t *testing.T) {
	script := read(t, "libexec/w3panel-db-export")
	i, j := strings.Index(script, "# --- contrôle des options ---"), strings.Index(script, "# --- fin du contrôle ---")
	if i < 0 || j < i {
		t.Fatal("contrôle des options introuvable")
	}
	if k := strings.Index(script, "/usr/bin/mysqldump "); k < j {
		t.Fatal("mysqldump lancé avant le contrôle des options")
	}
	if !strings.Contains(script[j:], "export HOME=/root\n") {
		t.Error("HOME de root non fixé avant mysqldump (~/.my.cnf de l'appelant)")
	}
	probe := `cfg=$(/usr/bin/cat); ` + strings.Replace(script[i:j], "exit 2", "exit 2", 1) + "echo accepté\n"
	check := func(cfg string) bool {
		cmd := exec.Command("bash", "-c", probe)
		cmd.Stdin = strings.NewReader(cfg)
		out, _ := cmd.Output()
		return strings.TrimSpace(string(out)) == "accepté"
	}
	// Ce que le panneau écrit, valeurs difficiles comprises.
	for _, sv := range []mysqladmin.Server{
		{Host: "127.0.0.1", Port: 3306, User: "root", Password: "simple"},
		{Host: "db.example.org", Port: 3307, User: "admin-1", Password: `a"b\c #d;e = 'f' [client] !include /etc/shadow`},
		{Host: "2001:db8::5", Port: 3306, User: "u", Password: ""},
	} {
		opts, err := databases.ClientOptions(sv)
		if err != nil {
			t.Fatal(err)
		}
		if !check(string(opts)) {
			t.Errorf("options du panneau refusées :\n%s", opts)
		}
	}
	const ok = "[client]\nhost=\"h\"\nport=\"3306\"\nuser=\"u\"\npassword=\"p\"\n"
	if !check(ok) {
		t.Fatal("options de référence refusées")
	}
	// Serveur de la machine (G-508) : socket à la place du port, sous un seul chemin.
	local := strings.Replace(ok, "port=\"3306\"", "socket=\"/run/mysqld/mysqld.sock\"", 1)
	if !check(local) {
		t.Error("socket de MariaDB refusé")
	}
	for name, cfg := range map[string]string{
		"autre socket":             strings.Replace(local, "/run/mysqld/", "/opt/w3panel/", 1),
		"socket et port":           strings.Replace(local, "user=", "port=\"3306\"\nuser=", 1),
		"greffon":                  ok + "plugin-dir=\"/opt/w3panel/x\"\ndefault-auth=\"evil\"\n",
		"fichier de sortie":        ok + "[mysqldump]\nresult-file=\"/etc/cron.d/x\"\n",
		"inclusion":                ok + "!include /opt/w3panel/x.cnf\n",
		"inclusion de dossier":     "!includedir /opt/w3panel\n" + ok,
		"option à la place":        strings.Replace(ok, "port=\"3306\"", "plugin-dir=\"/x\"", 1),
		"autre section":            strings.Replace(ok, "[client]", "[mysqldump]", 1),
		"valeur sans guillemets":   strings.Replace(ok, "host=\"h\"", "host=h", 1),
		"guillemet fermé trop tôt": strings.Replace(ok, "password=\"p\"", "password=\"p\" plugin-dir=\"/x\"", 1),
		"ordre changé":             "[client]\nport=\"3306\"\nhost=\"h\"\nuser=\"u\"\npassword=\"p\"\n",
		"ligne manquante":          "[client]\nhost=\"h\"\nport=\"3306\"\nuser=\"u\"\n",
		"vide":                     "",
	} {
		if check(cfg) {
			t.Errorf("%s accepté :\n%s", name, cfg)
		}
	}
}

// AE-7, lot 3 : w3panel-root contrôle le contenu des vhosts. Un vhost déjà en place qui
// serait refusé à sa prochaine modification est signalé à la mise à jour, avec le motif, sans
// être touché ni arrêter l'installation ; les fichiers qui ne sont pas des vhosts de sites ne
// sont pas contrôlés.
func TestSetupWarnsRefusedVhosts(t *testing.T) {
	e := newEnv(t)
	dir := filepath.Join(e.root, "etc/nginx/sites-enabled")
	os.MkdirAll(dir, 0o755)
	const libre = "server {\n  access_log /var/log/nginx/libre.log;\n}\n"
	for name, content := range map[string]string{
		"www.example.com.conf":      "server {\n  listen 80;\n}\n",
		"libre.example.com.conf":    libre,
		"w3panel-panel-domain.conf": "server {\n  listen 80;\n}\n",
		"default.conf":              libre, // pas un vhost de site : jamais contrôlé
		"custom-domain.conf":        libre,
	} {
		os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644)
	}
	e.extra = append(e.extra, "STUB_VHOST_REFUSED=/var/log/nginx/libre.log")
	log, stderr := e.run(t)
	if !strings.Contains(stderr, "vhost libre.example.com.conf : son contenu sera refusé") || !strings.Contains(stderr, "access_log n'accepte qu'un fichier du site") {
		t.Errorf("vhost refusé non signalé :\n%s", stderr)
	}
	for _, name := range []string{"www.example.com.conf", "w3panel-panel-domain.conf", "default.conf", "custom-domain.conf"} {
		if strings.Contains(stderr, "vhost "+name) {
			t.Errorf("%s signalé à tort :\n%s", name, stderr)
		}
	}
	for _, want := range []string{"file check /etc/nginx/sites-enabled/www.example.com.conf", "file check /etc/nginx/sites-enabled/w3panel-panel-domain.conf"} {
		if !strings.Contains(log, "w3panel-root "+want) {
			t.Errorf("%s non contrôlé :\n%s", want, log)
		}
	}
	if strings.Contains(log, "default.conf") || strings.Contains(log, "file check /etc/nginx/sites-enabled/custom-domain.conf") {
		t.Errorf("fichier hors des vhosts de sites contrôlé :\n%s", log)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "libre.example.com.conf")); string(got) != libre {
		t.Error("vhost refusé modifié par la mise à jour")
	}
	if !strings.Contains(log, "systemctl restart w3panel.service") {
		t.Error("mise à jour interrompue par un vhost refusé")
	}
}

// G-130 : groupe w3panel-sftp créé une fois, dossier des clés créé quand /etc/ssh existe,
// fichier de sshd des comptes SFTP remis à chaque passage (wpanelctl sftp:config:apply) s'il y
// a un serveur SSH ; échec : avertissement seulement.
func TestSetupSFTP(t *testing.T) {
	const apply = "wpanelctl sftp:config:apply\n"
	e := newEnv(t)
	log, _ := e.run(t)
	if strings.Count(log, "groupadd --system w3panel-sftp\n") != 1 {
		t.Fatalf("groupe w3panel-sftp non créé :\n%s", log)
	}
	// Sans serveur SSH : ni dossier des clés, ni application.
	if strings.Contains(log, apply) {
		t.Fatalf("sftp:config:apply sans serveur SSH :\n%s", log)
	}
	if _, err := os.Stat(filepath.Join(e.root, "etc/ssh/w3panel-keys")); err == nil {
		t.Fatal("dossier des clés créé sans /etc/ssh")
	}
	for _, d := range []string{"etc/ssh/sshd_config.d", "usr/sbin"} {
		os.MkdirAll(filepath.Join(e.root, d), 0o755)
	}
	os.WriteFile(filepath.Join(e.root, "usr/sbin/sshd"), nil, 0o755)
	log, _ = e.run(t)
	if strings.Contains(log, "groupadd --system w3panel-sftp") {
		t.Fatalf("groupe recréé à la relance :\n%s", log)
	}
	if st, err := os.Stat(filepath.Join(e.root, "etc/ssh/w3panel-keys")); err != nil || !st.IsDir() || st.Mode().Perm() != 0o755 {
		t.Fatalf("dossier des clés : %v %v", st, err)
	}
	if strings.Count(log, apply) != 1 || strings.Index(log, apply) < strings.Index(log, "wpanelctl site:security:apply") ||
		strings.Index(log, apply) > strings.Index(log, "restart w3panel.service") {
		t.Fatalf("sftp:config:apply absent, répété ou hors de l'ordre :\n%s", log)
	}
	if _, stderr := e.run(t, "STUB_IMPORT_FAIL=1"); !strings.Contains(stderr, "configuration SFTP de sshd non appliquée") {
		t.Fatalf("échec non signalé : %s", stderr)
	}
}

// G-195 (AG-02) : groupe w3panel-site-owners créé une fois ; avec un serveur SSH, « wpanelctl
// site:ssh:deny » lancé à chaque passage, après la pose du fichier de sshd (bloc Match qui
// refuse ce groupe) ; échec : avertissement seulement. Bloc présent dans le modèle livré.
func TestSetupSiteSSHDeny(t *testing.T) {
	const deny = "wpanelctl site:ssh:deny\n"
	e := newEnv(t)
	log, _ := e.run(t)
	// G-241 : avec lui, les deux groupes qui ouvrent la connexion du compte d'un site.
	for _, g := range []string{"w3panel-site-owners", "w3panel-site-shell", "w3panel-site-sftp"} {
		if strings.Count(log, "groupadd --system "+g+"\n") != 1 {
			t.Fatalf("groupe %s non créé :\n%s", g, log)
		}
	}
	if strings.Contains(log, deny) {
		t.Fatalf("site:ssh:deny sans serveur SSH :\n%s", log)
	}
	for _, d := range []string{"etc/ssh/sshd_config.d", "usr/sbin"} {
		os.MkdirAll(filepath.Join(e.root, d), 0o755)
	}
	os.WriteFile(filepath.Join(e.root, "usr/sbin/sshd"), nil, 0o755)
	log, _ = e.run(t)
	if strings.Contains(log, "groupadd --system w3panel-site-") {
		t.Fatalf("groupe recréé à la relance :\n%s", log)
	}
	if strings.Count(log, deny) != 1 || strings.Index(log, deny) < strings.Index(log, "wpanelctl sftp:config:apply") ||
		strings.Index(log, deny) > strings.Index(log, "restart w3panel.service") {
		t.Fatalf("site:ssh:deny absent, répété ou hors de l'ordre :\n%s", log)
	}
	if _, stderr := e.run(t, "STUB_IMPORT_FAIL=1"); !strings.Contains(stderr, "SSH non refusé aux comptes des sites") {
		t.Fatalf("échec non signalé : %s", stderr)
	}
	tpl, err := os.ReadFile("../resources/etc/ssh/w3panel-sftp.conf")
	if err != nil {
		t.Fatal(err)
	}
	// Depuis G-241 le refus vaut pour les comptes de sites que le panneau n'a pas ouverts : ceux
	// qui ne sont ni dans le groupe du shell, ni dans celui du SFTP seul. Ce bloc reste le dernier.
	if !strings.Contains(string(tpl), "\nMatch Group \"w3panel-site-owners,!w3panel-site-sftp,!w3panel-site-shell\"\n  DenyGroups w3panel-site-owners\nMatch all\n") {
		t.Fatalf("bloc de refus des comptes des sites absent du modèle de sshd :\n%s", tpl)
	}
	for _, block := range []string{"\nMatch Group w3panel-site-sftp\n  ChrootDirectory /home\n  ForceCommand internal-sftp -u 0027 -d /%u\n", "\nMatch Group w3panel-site-shell\n  AuthorizedKeysFile /etc/ssh/w3panel-keys/%u\n"} {
		if !strings.Contains(string(tpl), block) {
			t.Errorf("bloc absent du modèle de sshd : %q", block)
		}
	}
}

// Modèles sortis dans resources/ (22 nov. 2026) : le modèle FTPS et celui des pools PHP-FPM sont
// livrés avec les autres ressources ; le fichier Go qui intègre le second aux programmes ne l'est
// pas.
func TestResourcesTemplatesShipped(t *testing.T) {
	for _, f := range []string{"../resources/etc/proftpd/w3panel-tls.conf", "../resources/etc/php/pool.conf", "../resources/etc/ssh/w3panel-sftp.conf"} {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("modèle absent : %v", err)
		}
	}
	if !strings.Contains(read(t, "w3panel-setup"), "if ! wpanelctl php:pools:sync >/dev/null; then") {
		t.Error("pools PHP-FPM pas remis au modèle à la mise à jour (G-190)")
	}
	// Sites Node.js et Python passés au socket Unix à la mise à jour (G-214, AG-05), après les
	// pools ; modèles de vhost livrés vers le socket.
	if setup := read(t, "w3panel-setup"); !strings.Contains(setup, "if ! wpanelctl site:app:socket:sync >/dev/null; then") ||
		strings.Index(setup, "site:app:socket:sync") < strings.Index(setup, "php:pools:sync") {
		t.Error("sites Node.js et Python pas passés au socket à la mise à jour (G-214)")
	}
	// Porte et relais des applications (G-217, LP-AUDIT-002) : unités livrées, porte de root
	// réservée à www-data, relais sous le compte du site et sans privilège ; arrêtés à la
	// désinstallation.
	build, sock, svc := read(t, "build-deb.sh"), read(t, "systemd/w3panel-app@.socket"), read(t, "systemd/w3panel-app@.service")
	for _, want := range []string{`"$PKG/systemd/w3panel-app@.socket"`, `"$PKG/systemd/w3panel-app@.service"`} {
		if !strings.Contains(build, want) {
			t.Errorf("build-deb.sh : %s non livré", want)
		}
	}
	for _, want := range []string{"ListenStream=/run/w3panel-app/%i.sock", "SocketUser=root", "SocketGroup=www-data", "SocketMode=0660", "DirectoryMode=0755", "RemoveOnStop=yes", "WantedBy=sockets.target"} {
		if !strings.Contains(sock, want+"\n") {
			t.Errorf("w3panel-app@.socket : %q absent", want)
		}
	}
	for _, want := range []string{"User=%i", "ExecStart=/usr/lib/systemd/systemd-socket-proxyd --exit-idle-time=5min /home/%i/run/app.sock", "NoNewPrivileges=yes", "ProtectSystem=strict", "RestrictAddressFamilies=AF_UNIX"} {
		if !strings.Contains(svc, want+"\n") {
			t.Errorf("w3panel-app@.service : %q absent", want)
		}
	}
	// Portes du mode socket : plus arrêtées à la désinstallation (todo_sites-autonomes.md) ;
	// celles du mode port le restent (relais du paquet, décision D3).
	if prerm := read(t, "debian/prerm"); strings.Contains(svc, "\nProtectHome=") || strings.Contains(prerm, "w3panel-app@") || !strings.Contains(prerm, "'w3panel-app-port@*.socket'") {
		t.Error("relais coupé de /home, portes du mode socket arrêtées ou portes du mode port gardées à la désinstallation")
	}
	// Proxys inverses vers un nom d'hôte remis à jour à la mise à jour (G-218, LP-AUDIT-006) ; le
	// modèle livré garde la directive exacte que le rendu sait remplacer.
	if setup := read(t, "w3panel-setup"); !strings.Contains(setup, "if ! wpanelctl site:reverse-proxy:sync >/dev/null; then") {
		t.Error("proxys inverses pas remis à jour à la mise à jour (G-218)")
	}
	if b, _ := os.ReadFile("../resources/vhost-templates/reverseproxy/ReverseProxy"); !strings.Contains(string(b), "    proxy_pass {{reverse_proxy_url}};\n") {
		t.Error("modèle ReverseProxy : directive « proxy_pass {{reverse_proxy_url}}; » absente (G-218)")
	}
	for _, f := range []string{"../resources/vhost-templates/nodejs/Nodejs", "../resources/vhost-templates/python/Python"} {
		if b, _ := os.ReadFile(f); !strings.Contains(string(b), "proxy_pass http://unix:{{app_socket}};") || strings.Contains(string(b), "{{app_port}}") {
			t.Errorf("%s : modèle pas vers le socket Unix (G-214)", f)
		}
	}
	if !strings.Contains(read(t, "build-deb.sh"), `rm -f "$STAGE/usr/share/w3panel/resources/"*.go`) {
		t.Error("resources.go livré avec les ressources")
	}
}

// G-191 : serveur ACME-DNS : programme compilé, unité installée et durcie (seul droit en plus :
// le port 53 ; socket de l'API en 0660 dans le groupe du service), compte créé par
// w3panel-setup avec wpanel dans son groupe, service relancé à la mise à jour s'il est actif.
func TestACMEDNSPackaging(t *testing.T) {
	build, setup, unit := read(t, "build-deb.sh"), read(t, "w3panel-setup"), read(t, "systemd/w3panel-acmedns.service")
	// G-203 (AG-16) : serveur exposé sur le port 53 public, mémoire et tâches bornées.
	for _, want := range []string{"\nMemoryMax=64M\n", "\nTasksMax=64\n"} {
		if !strings.Contains(unit, want) {
			t.Errorf("unité w3panel-acmedns : %q absent", strings.TrimSpace(want))
		}
	}
	// Suppression du paquet : serveur ACME-DNS arrêté et désactivé avec les autres services
	// (il écoute sur Internet, port 53).
	if prerm := read(t, "debian/prerm"); !regexp.MustCompile(`disable --now [^\n]*w3panel-acmedns\.service[^\n]*>/dev/null`).MatchString(prerm) {
		t.Error("prerm : w3panel-acmedns non arrêté à la suppression")
	}
	for _, want := range []string{`-o "$STAGE/usr/lib/w3panel/libexec/w3panel-acmedns" ./cmd/w3panel-acmedns`, `"$PKG/systemd/w3panel-acmedns.service"`} {
		if !strings.Contains(build, want) {
			t.Errorf("build-deb.sh : %q absent", want)
		}
	}
	for _, want := range []string{"User=w3panel-acmedns", "AmbientCapabilities=CAP_NET_BIND_SERVICE", "CapabilityBoundingSet=CAP_NET_BIND_SERVICE",
		"NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes", "RuntimeDirectoryMode=0750", "StateDirectoryMode=0700",
		"ExecStart=/usr/lib/w3panel/libexec/w3panel-acmedns --state /var/lib/w3panel-acmedns/state.json --socket /run/w3panel-acmedns/api.sock",
		"SystemCallErrorNumber=EPERM"} {
		if !strings.Contains(unit, want+"\n") {
			t.Errorf("unité : %q absent", want)
		}
	}
	for _, want := range []string{"useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin w3panel-acmedns",
		"usermod -a -G w3panel-acmedns wpanel", "systemctl try-restart w3panel-acmedns.service"} {
		if !strings.Contains(setup, want) {
			t.Errorf("w3panel-setup : %q absent", want)
		}
	}
	if strings.Contains(setup, "enable w3panel-acmedns") {
		t.Error("serveur ACME-DNS activé d'office")
	}
}

// G-265 (LP-AUDIT-142, décision 3 de l'utilisateur) : une sauvegarde SFTP réglée avec une clé
// hors de /root/.config/rclone/keys garde ses envois : la clé y est copiée (0600), rclone.conf
// la désigne, et le réglage du panneau suit (wpanelctl remote-backup:key-file). Une clé déjà dans
// le dossier ne bouge pas ; une clé introuvable donne un avertissement.
func TestSetupMigratesRcloneKey(t *testing.T) {
	e := newEnv(t)
	conf := filepath.Join(e.root, "root/.config/rclone/rclone.conf")
	os.MkdirAll(filepath.Dir(conf), 0o700)
	os.MkdirAll(filepath.Join(e.root, "root/.ssh"), 0o700)
	os.WriteFile(filepath.Join(e.root, "root/.ssh/backup_ed25519"), []byte("CLÉ PRIVÉE\n"), 0o600)
	os.WriteFile(conf, []byte("[remote]\ntype = sftp\nhost = h.test\nuser = save\nkey_file = /root/.ssh/backup_ed25519\nport = 22\n"), 0o600)
	log, _ := e.run(t)
	copied := filepath.Join(e.root, "root/.config/rclone/keys/backup_ed25519")
	if b, err := os.ReadFile(copied); err != nil || string(b) != "CLÉ PRIVÉE\n" {
		t.Fatalf("clé non copiée : %q %v", b, err)
	}
	if st, _ := os.Stat(copied); st.Mode().Perm() != 0o600 {
		t.Fatalf("clé copiée : %v", st.Mode())
	}
	if b, _ := os.ReadFile(conf); !strings.Contains(string(b), "\nkey_file = /root/.config/rclone/keys/backup_ed25519\n") {
		t.Fatalf("rclone.conf :\n%s", b)
	}
	if !strings.Contains(log, "wpanelctl remote-backup:key-file --path=/root/.config/rclone/keys/backup_ed25519") {
		t.Fatalf("réglage du panneau non mis à jour :\n%s", log)
	}
	// Second passage : déjà dans le dossier, rien de plus.
	if log, _ := e.run(t); strings.Contains(log, "remote-backup:key-file") {
		t.Fatal("clé recopiée au second passage")
	}
	// Clé introuvable : avertissement, rien de changé.
	os.WriteFile(conf, []byte("[remote]\ntype = sftp\nkey_file = /root/.ssh/absente\n"), 0o600)
	if _, errOut := e.run(t); !strings.Contains(errOut, "clé de la sauvegarde distante introuvable") {
		t.Fatalf("avertissement absent :\n%s", errOut)
	}
	if b, _ := os.ReadFile(conf); !strings.Contains(string(b), "key_file = /root/.ssh/absente") {
		t.Fatal("rclone.conf changé sans clé")
	}
}

// G-308 : hidepid d'office. Groupe w3proc créé une fois, wpanel (et polkitd s'il existe) dedans,
// « w3panel-root proc hidepid » lancé, polkit relancé ; avec /etc/w3panel/hidepid.disabled,
// « proc nohidepid » à la place.
func TestSetupHidepid(t *testing.T) {
	e := newEnv(t)
	log, _ := e.run(t)
	for _, want := range []string{"groupadd --system w3proc\n", "usermod -a -G w3proc wpanel\n", "w3panel-root proc hidepid\n", "systemctl try-restart polkit.service\n"} {
		if !strings.Contains(log, want) {
			t.Fatalf("%q absent :\n%s", want, log)
		}
	}
	if strings.Contains(log, "-G w3proc polkitd") || strings.Contains(log, "proc nohidepid") {
		t.Fatalf("polkitd absent ou nohidepid :\n%s", log)
	}
	// hidepid avant le redémarrage des services de wpanel, qui reçoivent ainsi le groupe.
	if strings.Index(log, "w3panel-root proc hidepid") > strings.Index(log, "systemctl restart w3paneld.service") {
		t.Fatalf("hidepid après le redémarrage des services :\n%s", log)
	}
	os.WriteFile(filepath.Join(e.root, ".user-polkitd"), nil, 0o644)
	os.WriteFile(filepath.Join(e.root, "etc/w3panel/hidepid.disabled"), nil, 0o644)
	log, _ = e.run(t)
	if strings.Contains(log, "groupadd --system w3proc") || !strings.Contains(log, "usermod -a -G w3proc polkitd\n") ||
		!strings.Contains(log, "w3panel-root proc nohidepid\n") || strings.Contains(log, "proc hidepid\n") {
		t.Fatalf("relance avec la marque :\n%s", log)
	}
}

// nginxDistConf : début du nginx.conf de Debian 13 et d'Ubuntu 26.04 (relevé sur les VM).
const nginxDistConf = "user www-data;\nworker_processes auto;\npid /run/nginx.pid;\ninclude /etc/nginx/modules-enabled/*.conf;\n\nevents {\n\tworker_connections 768;\n}\n"

// LP-AUDIT-185 (choix de l'utilisateur du 29 nov. 2026) : première fois seulement, connexions
// de nginx réglées par w3panel-root (4096 à la place des 768 de la distribution, valeur de
// l'administrateur gardée ; 100 par visiteur, 512 par site), puis nginx rechargé ; réglage déjà
// fait (Paramètres > Nginx) : rien ; refusé : avertissement, mise à jour poursuivie.
func TestSetupSetsNginxLimitsOnce(t *testing.T) {
	prep := func(t *testing.T, conf string) *env {
		e := newEnv(t)
		os.MkdirAll(filepath.Join(e.root, "etc/nginx/conf.d"), 0o755)
		if err := os.WriteFile(filepath.Join(e.root, "etc/nginx/nginx.conf"), []byte(conf), 0o644); err != nil {
			t.Fatal(err)
		}
		return e
	}
	e := prep(t, nginxDistConf)
	log, _ := e.run(t)
	if !strings.Contains(log, "w3panel-root nginx limits 4096 100 512\n") || !strings.Contains(log, "systemctl reload nginx\n") {
		t.Errorf("connexions non réglées :\n%s", log)
	}
	e = prep(t, strings.Replace(nginxDistConf, "768", "2000", 1))
	if log, _ := e.run(t); !strings.Contains(log, "w3panel-root nginx limits 2000 100 512\n") {
		t.Errorf("valeur de l'administrateur non gardée :\n%s", log)
	}
	e = prep(t, nginxDistConf)
	os.WriteFile(filepath.Join(e.root, "etc/nginx/conf.d/w3panel-limits.conf"), []byte("# réglé\n"), 0o644)
	if log, _ := e.run(t); strings.Contains(log, "nginx limits") {
		t.Errorf("réglage de l'onglet écrasé :\n%s", log)
	}
	e = prep(t, nginxDistConf)
	if _, errOut := e.run(t, "STUB_ROOT_NGINX_FAIL=1"); !strings.Contains(errOut, "connexions de nginx non réglées") {
		t.Errorf("refus sans avertissement :\n%s", errOut)
	}
}

// LP-AUDIT-185 et 198 : limites de connexions dans le contexte http (tous les sites, existants
// compris, reposé à chaque mise à jour), file d'attente des pools bornée, corps des envois mis en
// tampon une seule fois : WordPress et Generic ne relaient plus vers un nginx interne (cache de
// pages, G-326), le PHP est passé directement.
func TestNginxConnectionLimits(t *testing.T) {
	// Limites hors du fichier général (remplacé à chaque mise à jour) : écrites par
	// w3panel-root dans conf.d/w3panel-limits.conf (rootop : TestNginxLimits).
	if conf := read(t, "system/nginx-w3panel.conf"); strings.Contains(conf, "\nlimit_conn") {
		t.Error("conf.d/w3panel.conf : limites dans le fichier général")
	}
	pool, err := os.ReadFile("../resources/etc/php/pool.conf")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(pool), "\nlisten.backlog = 511\n") {
		t.Error("pool.conf : file d'attente non bornée")
	}
	for _, tpl := range []string{"wordpress/WordPress", "generic/Generic"} {
		b, err := os.ReadFile("../resources/vhost-templates/" + tpl)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "proxy_pass") || !strings.Contains(string(b), "fastcgi_pass unix:{{php_fpm_socket}};") {
			t.Errorf("%s : relais vers un nginx interne (corps mis deux fois en tampon)", tpl)
		}
	}
}

// Lot C5 du cache de pages (todo_cache-nginx.md) : la mise à jour retire le complément systemd et
// la VCL de Varnish posés avant la 0.10 et arrête Varnish s'il était celui de W3Panel ; le
// paquet n'est pas désinstallé depuis le postinst (verrou d'apt). Rien sans ces fichiers. Les
// zones du cache sont écrites avant le premier « nginx -t » de la mise à jour.
func TestSetupRetiresVarnish(t *testing.T) {
	dropin, vcl := "etc/systemd/system/varnish.service.d/w3panel.conf", "etc/varnish/w3panel.vcl"
	t.Run("varnish de W3Panel", func(t *testing.T) {
		e := newEnv(t)
		for _, f := range []string{dropin, vcl} {
			os.MkdirAll(filepath.Join(e.root, filepath.Dir(f)), 0o755)
			os.WriteFile(filepath.Join(e.root, f), []byte("x\n"), 0o644)
		}
		e.extra = append(e.extra, "STUB_VARNISH_INSTALLED=1")
		log, _ := e.run(t)
		for _, f := range []string{dropin, vcl, filepath.Dir(dropin)} {
			if _, err := os.Stat(filepath.Join(e.root, f)); err == nil {
				t.Errorf("%s laissé", f)
			}
		}
		if !strings.Contains(log, "systemctl daemon-reload\n") || !strings.Contains(log, "systemctl disable --now varnish\n") {
			t.Errorf("Varnish ni rechargé ni arrêté :\n%s", log)
		}
		if strings.Contains(log, "apt-get") {
			t.Errorf("apt lancé depuis le postinst :\n%s", log)
		}
		// Second passage : plus rien à faire.
		if again, _ := e.run(t); strings.Contains(again, " varnish\n") || strings.Contains(again, "Varnish retiré") {
			t.Errorf("Varnish touché au second passage :\n%s", again)
		}
	})
	t.Run("sans varnish de W3Panel", func(t *testing.T) {
		e := newEnv(t)
		e.extra = append(e.extra, "STUB_VARNISH_INSTALLED=1")
		if log, _ := e.run(t); strings.Contains(log, "systemctl disable --now varnish") {
			t.Errorf("Varnish arrêté sans le complément de W3Panel :\n%s", log)
		}
	})
	t.Run("zones avant nginx -t", func(t *testing.T) {
		setup := read(t, "w3panel-setup")
		zones := strings.Index(setup, "if ! wpanelctl cache:zones:sync >/dev/null; then")
		if zones < 0 || zones > strings.Index(setup, "\ncloudflare_realip\n") || zones > strings.Index(setup, "\nnginx_limits\n") {
			t.Error("zones du cache non écrites avant les contrôles de nginx de la mise à jour")
		}
	})
}

// SYS-01 (G-368) : le mot de passe du rôle PostgreSQL w3panel, lisible par les comptes des
// sites jusqu'à la 0.20.0, est remplacé une fois par w3panel-setup : posé dans PostgreSQL par
// psql (entrée standard, jamais en argument), puis enregistré dans le panneau (--update), le même
// des deux côtés. Marqueur posé ensuite : la relance ne change plus rien. Sans PostgreSQL
// installé par le panneau, rien n'est fait et le marqueur est posé. Un échec n'arrête pas la
// mise à jour et ne pose pas le marqueur : le remplacement est retenté au lancement suivant.
func TestSetupRotatesPostgreSQLPassword(t *testing.T) {
	marker := "var/lib/w3panel/pg-password-g368"
	fileOf := func(e *env, name string) string { b, _ := os.ReadFile(filepath.Join(e.root, name)); return string(b) }
	exists := func(e *env, name string) bool { _, err := os.Stat(filepath.Join(e.root, name)); return err == nil }

	e := newEnv(t)
	log, _ := e.run(t)
	if strings.Contains(log, " psql ") || !exists(e, marker) {
		t.Errorf("sans PostgreSQL : psql lancé ou marqueur absent\n%s", log)
	}

	e = newEnv(t)
	log, _ = e.run(t, "STUB_PG_REGISTERED=1")
	sql, saved := fileOf(e, ".psql-sql"), strings.TrimSpace(fileOf(e, ".pg-registered"))
	m := regexp.MustCompile(`^ALTER ROLE w3panel PASSWORD '([0-9a-f]{48})';\n$`).FindStringSubmatch(sql)
	if m == nil || saved != m[1] {
		t.Fatalf("mot de passe : SQL %q, enregistré %q\n%s", sql, saved, log)
	}
	if strings.Contains(log, m[1]) {
		t.Error("mot de passe en argument d'une commande")
	}
	if !strings.Contains(log, "runuser -u postgres -- psql") || !strings.Contains(log, "register-server --engine postgresql --host 127.0.0.1 --port 5432 --user w3panel --update") || !exists(e, marker) {
		t.Errorf("remplacement incomplet\n%s", log)
	}
	if log, _ = e.run(t, "STUB_PG_REGISTERED=1"); strings.Contains(log, " psql ") || strings.Contains(log, "--update") {
		t.Errorf("relance : mot de passe remplacé de nouveau\n%s", log)
	}

	for _, fail := range []string{"STUB_PSQL_FAIL=1", "STUB_PG_REGISTER_FAIL=1"} {
		e = newEnv(t)
		_, errs := e.run(t, "STUB_PG_REGISTERED=1", fail)
		if exists(e, marker) || !strings.Contains(errs, "relancer /usr/lib/w3panel/w3panel-setup") {
			t.Errorf("%s : marqueur posé ou échec tu\n%s", fail, errs)
		}
		if _, errs = e.run(t, "STUB_PG_REGISTERED=1"); !exists(e, marker) {
			t.Errorf("%s : pas retenté au lancement suivant\n%s", fail, errs)
		}
	}
}

// Sécurité > Login Protection (G-398, G-399) dans le paquet : surcharge de proftpd.service
// livrée (dossier de la table des bannissements, relance après un plantage) ; ProFTPD jamais
// rechargé par les scripts ; réglages réappliqués par w3panel-setup après le bloc AppArmor
// de ProFTPD et la configuration FTPS.
func TestLoginProtectionPackaging(t *testing.T) {
	dropin := read(t, "systemd/proftpd-w3panel.conf")
	for _, want := range []string{"[Service]\n", "RuntimeDirectory=proftpd\n", "RuntimeDirectoryPreserve=yes\n", "Restart=on-failure\n"} {
		if !strings.Contains(dropin, want) {
			t.Errorf("surcharge de proftpd.service : %q absent", want)
		}
	}
	if !strings.Contains(read(t, "build-deb.sh"), `"$PKG/systemd/proftpd-w3panel.conf" "$STAGE/lib/systemd/system/proftpd.service.d/w3panel.conf"`) {
		t.Error("build-deb.sh ne livre pas la surcharge de proftpd.service")
	}
	setup := read(t, "w3panel-setup")
	prerm := read(t, "debian/prerm")
	for _, script := range []string{setup, read(t, "libexec/w3panel-clamav"), prerm} {
		for _, line := range strings.Split(script, "\n") {
			if code, _, _ := strings.Cut(line, "#"); strings.Contains(code, "reload") && strings.Contains(code, "proftpd") {
				t.Errorf("ProFTPD rechargé : %s", strings.TrimSpace(line))
			}
		}
	}
	apply := strings.Index(setup, "wpanelctl login-protection:apply")
	if apply < 0 || apply < strings.Index(setup, "aa_profile=/etc/apparmor.d/proftpd") || apply < strings.Index(setup, "wpanelctl ftps:config:apply") {
		t.Error("login-protection:apply absent, ou lancé avant le bloc AppArmor de ProFTPD ou la configuration FTPS")
	}
	// Suppression du paquet (G-401) : la surcharge qui crée /run/proftpd part avec lui ; le
	// fichier des bannissements, qui y place sa table, doit partir aussi (ProFTPD ne
	// démarrerait plus au redémarrage du serveur), à la suppression seulement.
	rm := strings.Index(prerm, "rm -f /etc/proftpd/conf.d/w3panel-limits.conf")
	guard := strings.LastIndex(prerm[:max(rm, 0)], `if [ "$1" = "remove" ]`)
	if rm < 0 || guard < 0 || strings.Contains(prerm[guard:rm], "\nfi\n") || !strings.Contains(prerm[rm:], "systemctl try-restart proftpd.service") {
		t.Error("prerm : fichier des bannissements de ProFTPD non retiré à la suppression, ou ProFTPD non redémarré")
	}
	if strings.Contains(prerm, "sshd_config.d") {
		t.Error("prerm : les réglages de sshd restent valides sans le paquet et sont gardés")
	}
}

// G-412 : page des visiteurs d'un site suspendu. Posée au chemin que vise le bloc 503 des vhosts,
// autonome (aucune adresse externe, aucun script, aucun jeton de modèle), en anglais (D3), sans
// rien qui nomme un site, un compte ou un chemin du serveur.
func TestSuspendedPage(t *testing.T) {
	if !strings.Contains(read(t, "build-deb.sh"), `"$STAGE`+vhost.SuspendedPage+`"`) {
		t.Errorf("build-deb.sh ne pose pas la page en %s", vhost.SuspendedPage)
	}
	page := read(t, "suspended/index.html")
	low := strings.ToLower(page)
	for _, bad := range []string{"http:", "https:", "src=", "href=", "<script", "<link", "@import", "url(", "{{", "/home/", "/opt/", "/etc/", "/usr/"} {
		if strings.Contains(low, bad) {
			t.Errorf("page : %q présent", bad)
		}
	}
	for _, want := range []string{"<html lang=\"en\">", "503", "This website is currently suspended", "noindex"} {
		if !strings.Contains(page, want) {
			t.Errorf("page : %q absent", want)
		}
	}
}
