package packaging

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// installStubs : commandes simulées pour w3panel-install. Chacune note son appel dans
// $STUB_LOG ; les variables STUB_* règlent les cas d'erreur. dpkg-deb -x fabrique un faux
// paquet : binaire w3panel simulé et fichiers de packaging/system.
var installStubs = map[string]string{
	"dpkg": `[ "$1" = --print-architecture ] && echo amd64`,
	"dpkg-deb": `case "$1" in
  --field) echo "${STUB_DEB_ARCH:-amd64}" ;;
  -x) mkdir -p "$3/usr/bin" "$3/usr/share/w3panel/system" "$3/usr/lib/w3panel/libexec"
      cp "$STUB_SYSTEM"/* "$3/usr/share/w3panel/system/"
      cp "$STUB_LIBEXEC/w3panel-postgresql" "$3/usr/lib/w3panel/libexec/"
      # Binaire du paquet : paquets de la distribution du catalogue (nginx et son module
      # ModSecurity compris, G-134 et G-135) ; système refusé si $STUB_PLATFORM_FAIL est posé.
      cat > "$3/usr/bin/w3panel" <<'EOS'
#!/bin/bash
echo "w3panel $*" >> "$STUB_LOG"
if [ "$1 $2" = "repos packages" ]; then
  printf 'cache: libnginx-mod-http-cache-purge\nftp: proftpd-core\ntools: rclone ufw curl\nwaf: libnginx-mod-http-modsecurity\nweb: nginx\n'
fi
if [ "$1 $2" = "repos platform" ]; then
  if [ -n "$STUB_PLATFORM_FAIL" ]; then
    echo "version non prise en charge : debian 12 (pris en charge : debian 13, ubuntu 26.04)" >&2
    exit 1
  fi
  echo "debian 13 trixie amd64"
fi
EOS
      chmod 0755 "$3/usr/bin/w3panel" ;;
esac`,
	"ss":       `[ -z "$STUB_PORTS" ] || printf 'LISTEN 0 511 %s 0.0.0.0:*\n' $STUB_PORTS`,
	"df":       `printf 'Avail\n%s\n' "${STUB_DISK_KB:-20000000}"`,
	"getent":   `:`,
	"hostname": `echo vm1`,
	// STUB_APT_LOCKED=n : les n premiers « apt-get update » trouvent le verrou des listes pris
	// (mises à jour automatiques d'une machine neuve, G-096) ; STUB_APT_UPDATE_FAIL : autre erreur.
	"apt-get": `if [ "$1" = update ] && [ -n "$STUB_APT_LOCKED" ]; then
  n=$(cat "$STUB_ROOT/apt-locked" 2>/dev/null || echo 0)
  if [ "$n" -lt "$STUB_APT_LOCKED" ]; then echo $((n + 1)) > "$STUB_ROOT/apt-locked"; echo "E: Could not get lock /var/lib/apt/lists/lock. It is held by process 4242 (apt-get)" >&2; exit 100; fi
fi
if [ "$1" = update ] && [ -n "$STUB_APT_UPDATE_FAIL" ]; then echo "E: Failed to fetch http://deb.example.test/dists/x/InRelease" >&2; exit 100; fi
# Affichage animé (G-434) : simulation (liste prévue), état sur APT::Status-Fd, échec de
# l'installation des paquets si $STUB_APT_INSTALL_FAIL est posé.
if [ "$1" = -s ]; then
  case " $* " in *" nginx "*) printf 'NOTE: This is only a simulation!\nInst nginx (1.28.3-1 Debian:13/stable [amd64])\nInst php8.4-fpm [8.4.1-1] (8.4.16-1+sury Sury:sury [amd64])\nConf nginx (1.28.3-1 Debian:13/stable [amd64])\n' ;; esac
  exit 0
fi
case " $* " in *" APT::Status-Fd=3 "*" nginx "*)
  printf 'dlstatus:1:50.0000:Retrieving file 1 of 2\npmstatus:nginx:10:Unpacking nginx (amd64)\npmstatus:nginx:40:Installed nginx\npmstatus:php8.4-fpm:amd64:60:Configuring php8.4-fpm (amd64)\npmstatus:dpkg-exec:80:Running dpkg\n' >&3
  echo "Setting up nginx (1.28.3-1) ..."
  if [ -n "$STUB_APT_INSTALL_FAIL" ]; then echo "E: Sub-process /usr/bin/dpkg returned an error code (1)" >&2; exit 100; fi
  printf 'pmstatus:php8.4-fpm:amd64:95:Installed php8.4-fpm\n' >&3 ;;
esac
:`,
	"sleep":      `:`,
	"apt-cache":  `case "$2" in php8.5-*) exit 1 ;; esac`,
	"locale":     `echo C.utf8`,
	"locale-gen": `:`,
	"curl":       `out=$(printf '%s\n' "$@" | sed -n '/^-o$/{n;p}'); echo phar > "$out"`,
	"sha256sum":  `cat >/dev/null; [ -z "$STUB_SHA_FAIL" ]`,
	"nginx":      `:`,
	"systemctl":  `:`,
	// redis-server déjà installé avant le script si $STUB_REDIS_INSTALLED est posé ; modsecurity-crs
	// si $STUB_CRS_INSTALLED l'est.
	"dpkg-query": `case "$*" in
  *modsecurity-crs*) [ -n "$STUB_CRS_INSTALLED" ] && echo "install ok installed" ;;
  *) [ -n "$STUB_REDIS_INSTALLED" ] && echo "install ok installed" ;;
esac`,
	"proftpd": `:`,
	"mariadb": `cat > "$STUB_ROOT/.mariadb-sql"`,
	// La mise en service du domaine du panneau échoue si $STUB_DOMAIN_FAIL est posé (G-088).
	"wpanelctl": `[ -z "$STUB_DOMAIN_FAIL" ] || [ "$1" != lets-encrypt:install:custom-domain:certificate ] || { echo "The domain does not resolve." >&2; exit 1; }`,
	// w3panel installé (appelé par w3panel-postgresql : repos setup --with-postgresql).
	"w3panel": `:`,
	"chown":   `:`,
	"runuser": `case " $* " in
  *" psql "*) cat > "$STUB_ROOT/.psql-sql" ;;
  *" register-server "*"--check"*) [ -n "$STUB_REGISTERED" ] ;;
  *" register-server "*"--engine postgresql"*) cat > "$STUB_ROOT/.registered-pg-password" ;;
  *" register-server "*) cat > "$STUB_ROOT/.registered-password" ;;
esac`,
}

// installEnv prépare un faux système (dossiers créés par les paquets) et les commandes
// simulées.
type installEnv struct {
	root, log, deb string
	extra          []string
}

// newInstallEnv crée le faux système et le faux paquet.
func newInstallEnv(t *testing.T) *installEnv {
	t.Helper()
	root := t.TempDir()
	bin := filepath.Join(t.TempDir(), "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range installStubs {
		script := "#!/bin/bash\necho \"" + name + " $*\" >> \"$STUB_LOG\"\n" + body + "\n"
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{"etc/nginx/conf.d", "etc/nginx/sites-enabled", "etc/nginx/sites-available", "usr/bin"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// Site par défaut du paquet nginx de la distribution : fichier et lien qui l'active.
	if err := os.WriteFile(filepath.Join(root, "etc/nginx/sites-available/default"), []byte("server { listen 80 default_server; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/nginx/sites-available/default", filepath.Join(root, "etc/nginx/sites-enabled/default")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/locale.gen"), []byte("# en_US.UTF-8 UTF-8\n# fr_FR.UTF-8 UTF-8\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	deb := filepath.Join(t.TempDir(), "w3panel_0.1.0_amd64.deb")
	if err := os.WriteFile(deb, []byte("!<arch>\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	system, err := filepath.Abs("system")
	if err != nil {
		t.Fatal(err)
	}
	libexec, err := filepath.Abs("libexec")
	if err != nil {
		t.Fatal(err)
	}
	e := &installEnv{root: root, log: filepath.Join(t.TempDir(), "log"), deb: deb}
	e.extra = []string{"W3PANEL_TEST_ROOT=" + root, "W3PANEL_TEST_BIN=" + bin, "STUB_ROOT=" + root, "STUB_LOG=" + e.log, "STUB_SYSTEM=" + system, "STUB_LIBEXEC=" + libexec}
	return e
}

// run lance w3panel-install ; renvoie le journal des commandes, les sorties et l'erreur.
func (e *installEnv) run(t *testing.T, args []string, env ...string) (log, stdout, stderr string, err error) {
	t.Helper()
	_ = os.Remove(e.log)
	cmd := exec.Command("bash", append([]string{"w3panel-install"}, args...)...)
	cmd.Env = append(append(os.Environ(), e.extra...), env...)
	var out, errb strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errb
	err = cmd.Run()
	b, _ := os.ReadFile(e.log)
	return string(b), out.String(), errb.String(), err
}

// inOrder vérifie que chaque appel figure dans le journal, dans cet ordre.
func inOrder(t *testing.T, log string, calls ...string) {
	t.Helper()
	pos := 0
	for _, c := range calls {
		i := strings.Index(log[pos:], c)
		if i < 0 {
			t.Fatalf("appel attendu (ou dans le désordre) : %s\n--- journal ---\n%s", c, log)
		}
		pos += i + len(c)
	}
}

// TestInstallFreshVM : parcours complet sur une machine neuve simulée.
func TestInstallFreshVM(t *testing.T) {
	e := newInstallEnv(t)
	log, stdout, stderr, err := e.run(t, []string{"--package", e.deb, "--php", "8.4 8.5"})
	if err != nil {
		t.Fatalf("%v\n%s\n%s", err, stdout, stderr)
	}
	inOrder(t, log,
		"dpkg-deb --field "+e.deb+" Architecture",
		"dpkg-deb -x "+e.deb,
		"w3panel repos platform\n", // système vérifié avant toute modification (G-133)
		"apt-get update",
		"apt-get install -o DPkg::Lock::Timeout=1800 -y ca-certificates",
		"w3panel repos setup\n", // dépôts signés avant toute installation de paquet tiers
		"apt-get update",
		"w3panel repos packages",
		// nginx et son module ModSecurity : paquets de la distribution, par le catalogue (G-134, G-135).
		"apt-get install -o DPkg::Lock::Timeout=1800 -y mariadb-server mariadb-client mariadb-client-compat redis-server python3 python3-venv "+
			"php8.4-fpm php8.4-cli php8.4-mysql php8.4-sqlite3 php8.4-curl php8.4-gd php8.4-intl php8.4-mbstring php8.4-xml php8.4-zip php8.4-bcmath php8.4-soap php8.4-imagick php8.4-redis php8.4-readline php8.4-opcache "+
			"php8.5-fpm php8.5-cli php8.5-mysql php8.5-sqlite3 php8.5-curl php8.5-gd php8.5-intl php8.5-mbstring php8.5-xml php8.5-zip php8.5-bcmath php8.5-soap php8.5-imagick php8.5-redis php8.5-readline "+
			// « modsecurity-crs- » : les règles CRS 3.3 de la distribution, recommandées par le module, ne
			// sont pas installées (G-140) ; W3Panel charge les siennes.
			"libnginx-mod-http-cache-purge proftpd-core rclone ufw curl libnginx-mod-http-modsecurity nginx modsecurity-crs-\n",
		"locale-gen",
		"curl -fsSL --proto =https -o",
		"chown root:www-data "+e.root+"/etc/nginx/basic-auth", // identifiants basic auth lisibles par nginx seulement
		"nginx -t",
		"systemctl restart nginx",
		"proftpd -t",
		"systemctl restart proftpd",
		"systemctl start mariadb\n",
		"systemctl disable --now redis-server", // installé par le script : Redis commun jamais démarré (G-083)
		"apt-get install -o DPkg::Lock::Timeout=1800 -y --no-install-recommends "+e.deb,
		"runuser -u wpanel -- /usr/bin/w3panel --config /etc/w3panel/config.toml db register-server --user w3panel --check",
		"mariadb",
		"runuser -u wpanel -- /usr/bin/w3panel --config /etc/w3panel/config.toml db register-server --host 127.0.0.1 --port 3306 --user w3panel",
		"wpanelctl cloudflare:update:ips",
	)
	if strings.Contains(log, "--with-postgresql") || strings.Contains(log, "postgresql") {
		t.Error("PostgreSQL demandé sans --with-postgresql")
	}
	// Site par défaut de la distribution : lien retiré (deux « default_server » arrêteraient
	// nginx), fichier de sites-available gardé.
	if _, err := os.Lstat(filepath.Join(e.root, "etc/nginx/sites-enabled/default")); !os.IsNotExist(err) {
		t.Error("site par défaut de la distribution encore activé")
	}
	if _, err := os.Stat(filepath.Join(e.root, "etc/nginx/sites-available/default")); err != nil {
		t.Errorf("fichier du site par défaut retiré : %v", err)
	}
	if strings.Contains(log, "BUILDINFO") || strings.Contains(log, "nginx-modsecurity") {
		t.Errorf("module compilé encore cherché :\n%s", log)
	}
	for dst, src := range map[string]string{
		"etc/nginx/conf.d/w3panel.conf":    "system/nginx-w3panel.conf",
		"etc/proftpd/conf.d/w3panel.conf":  "system/proftpd-w3panel.conf",
		"usr/bin/wp":                       "",
		"etc/nginx/cloudflare/ips":         "",
		"etc/nginx/cloudflare/realip.conf": "", // G-107 : inclus par conf.d/w3panel.conf
		"etc/nginx/cloudflare/geo-ranges":  "",
	} {
		got, err := os.ReadFile(filepath.Join(e.root, dst))
		if err != nil {
			t.Errorf("%s non écrit : %v", dst, err)
			continue
		}
		if src != "" && string(got) != read(t, src) {
			t.Errorf("%s différent de %s", dst, src)
		}
	}
	for _, d := range []string{"etc/nginx/sites-enabled", "etc/nginx/ssl-certificates", "etc/nginx/basic-auth"} {
		if st, err := os.Stat(filepath.Join(e.root, d)); err != nil || !st.IsDir() {
			t.Errorf("%s absent", d)
		}
	}
	if locales := read(t, filepath.Join(e.root, "etc/locale.gen")); !strings.Contains(locales, "\nen_US.UTF-8 UTF-8\n") && !strings.HasPrefix(locales, "en_US.UTF-8 UTF-8\n") {
		t.Errorf("locale en_US.UTF-8 non activée :\n%s", locales)
	}
	// Mot de passe MariaDB : le même dans le SQL et pour le panneau, jamais en argument.
	password := strings.TrimSpace(read(t, filepath.Join(e.root, ".registered-password")))
	if !regexp.MustCompile(`^[0-9a-f]{48}$`).MatchString(password) {
		t.Fatalf("mot de passe : %q", password)
	}
	sqlText := read(t, filepath.Join(e.root, ".mariadb-sql"))
	for _, host := range []string{"localhost", "127.0.0.1", "::1"} {
		if !strings.Contains(sqlText, "CREATE USER IF NOT EXISTS 'w3panel'@'"+host+"' IDENTIFIED BY '"+password+"';") ||
			!strings.Contains(sqlText, "GRANT ALL PRIVILEGES ON *.* TO 'w3panel'@'"+host+"' WITH GRANT OPTION;") {
			t.Errorf("compte w3panel@%s :\n%s", host, sqlText)
		}
	}
	if strings.Contains(log, password) || strings.Contains(stdout, password) || strings.Contains(stderr, password) {
		t.Error("mot de passe MariaDB visible dans les arguments ou la sortie")
	}
}

// TestInstallRelaunchKeepsMariaDBAccount : relance après une installation (ports occupés par
// les services installés, compte déjà enregistré) : le mot de passe MariaDB n'est pas changé.
func TestInstallRelaunchKeepsMariaDBAccount(t *testing.T) {
	e := newInstallEnv(t)
	if err := os.MkdirAll(filepath.Join(e.root, "etc/w3panel"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.root, "etc/w3panel/config.toml"), nil, 0o640); err != nil {
		t.Fatal(err)
	}
	log, stdout, stderr, err := e.run(t, []string{"--package", e.deb}, "STUB_REGISTERED=1", "STUB_PORTS=0.0.0.0:80 127.0.0.1:3306 *:8443")
	if err != nil {
		t.Fatalf("%v\n%s\n%s", err, stdout, stderr)
	}
	if strings.Contains(log, "\nmariadb") || !strings.Contains(stdout, "déjà enregistré") {
		t.Fatalf("compte MariaDB recréé :\n%s", log)
	}
	if _, err := os.Stat(filepath.Join(e.root, ".registered-password")); !os.IsNotExist(err) {
		t.Fatal("serveur SQL réenregistré")
	}
}

// TestInstallRefusals : machine non neuve, mauvais paquet, mauvaises options, disque plein,
// WP-CLI altéré : arrêt avant toute modification.
func TestInstallRefusals(t *testing.T) {
	cases := []struct {
		name string
		args func(e *installEnv) []string
		env  []string
		want string
	}{
		{"ports occupés", func(e *installEnv) []string { return []string{"--package", e.deb} }, []string{"STUB_PORTS=0.0.0.0:80 [::]:443"}, "ports déjà utilisés : 80 443"},
		{"architecture", func(e *installEnv) []string { return []string{"--package", e.deb} }, []string{"STUB_DEB_ARCH=arm64"}, "paquet pour arm64, machine en amd64"},
		{"disque", func(e *installEnv) []string { return []string{"--package", e.deb} }, []string{"STUB_DISK_KB=1000"}, "espace disque insuffisant"},
		// Système hors catalogue (G-133) : le message du binaire nomme les systèmes acceptés, et
		// rien n'est modifié (ni dépôts, ni paquets, ni marqueur de reprise).
		{"système", func(e *installEnv) []string { return []string{"--package", e.deb} }, []string{"STUB_PLATFORM_FAIL=1"}, "pris en charge : debian 13, ubuntu 26.04"},
		{"sans paquet", func(*installEnv) []string { return nil }, nil, "--package"},
		{"paquet absent", func(*installEnv) []string { return []string{"--package", "/nonexistent.deb"} }, nil, "paquet introuvable"},
		{"version PHP", func(e *installEnv) []string { return []string{"--package", e.deb, "--php", "8.4;rm"} }, nil, "version de PHP invalide"},
		{"option", func(e *installEnv) []string { return []string{"--package", e.deb, "--force"} }, nil, "option inconnue"},
	}
	for _, c := range cases {
		e := newInstallEnv(t)
		log, _, stderr, err := e.run(t, c.args(e), c.env...)
		if err == nil || !strings.Contains(stderr, c.want) {
			t.Errorf("%s : %v %q", c.name, err, stderr)
		}
		if strings.Contains(log, "apt-get") {
			t.Errorf("%s : apt lancé malgré le refus", c.name)
		}
		if _, err := os.Stat(filepath.Join(e.root, "var/lib/w3panel-install")); err == nil {
			t.Errorf("%s : marqueur de reprise posé malgré le refus", c.name)
		}
	}
	e := newInstallEnv(t)
	log, _, stderr, err := e.run(t, []string{"--package", e.deb}, "STUB_SHA_FAIL=1")
	if err == nil || !strings.Contains(stderr, "WP-CLI : empreinte inattendue") {
		t.Fatalf("WP-CLI altéré : %v %q", err, stderr)
	}
	if _, err := os.Stat(filepath.Join(e.root, "usr/bin/wp")); !os.IsNotExist(err) || strings.Contains(log, "--no-install-recommends") {
		t.Fatal("WP-CLI altéré installé")
	}
}

// Cache de pages par nginx (todo_cache-nginx.md, lot C5) : l'installeur ne pose plus Varnish.
func TestInstallWithoutVarnish(t *testing.T) {
	e := newInstallEnv(t)
	log, stdout, stderr, err := e.run(t, []string{"--package", e.deb})
	if err != nil {
		t.Fatalf("%v\n%s\n%s", err, stdout, stderr)
	}
	if strings.Contains(log, " varnish") || strings.Contains(log, "/varnish") {
		t.Fatalf("Varnish encore installé ou configuré :\n%s", log)
	}
	if strings.Contains(read(t, "w3panel-install"), "varnish") || strings.Contains(read(t, "build-deb.sh"), "varnish") {
		t.Error("Varnish encore cité par l'installeur ou la construction du paquet")
	}
	control := read(t, "debian/control")
	if strings.Contains(control, "varnish") || !strings.Contains(control, "libnginx-mod-http-cache-purge") {
		t.Error("debian/control : module de purge recommandé, Varnish retiré attendus")
	}
}

// TestSystemFilesMatchPanel : la configuration posée par w3panel-install correspond à ce
// qu'attend le code : dossier des vhosts, compte de nginx.
func TestSystemFilesMatchPanel(t *testing.T) {
	// Le nginx.conf de la distribution inclut déjà sites-enabled/* après conf.d (G-134) : une
	// seconde inclusion ici chargerait chaque vhost deux fois et nginx refuserait de démarrer.
	for _, line := range strings.Split(read(t, "system/nginx-w3panel.conf"), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "include ") && strings.Contains(line, "sites-enabled") {
			t.Errorf("nginx : inclusion de sites-enabled dans conf.d/w3panel.conf (%q)", line)
		}
	}
	if !strings.Contains(read(t, "../internal/services/services.go"), `VhostDir: "/etc/nginx/sites-enabled"`) {
		t.Error("dossier des vhosts : /etc/nginx/sites-enabled attendu (inclus par le nginx.conf de la distribution)")
	}
	if !strings.Contains(read(t, "../internal/system/commands.go"), `const WebServerUser = "www-data"`) ||
		!strings.Contains(read(t, "../internal/rootop/account.go"), `WebServerUser = "www-data"`) ||
		!strings.Contains(read(t, "w3panel-install"), `chown root:www-data "$R/etc/nginx/basic-auth"`) {
		t.Error("compte de nginx : www-data (paquet nginx de la distribution) attendu dans le panneau, w3panel-root et l'installeur")
	}
	proftpd := read(t, "system/proftpd-w3panel.conf")
	if !strings.Contains(proftpd, "\nDefaultRoot ~\n") || !strings.Contains(proftpd, "\nRequireValidShell off\n") {
		t.Error("ProFTPD : comptes en /bin/false enfermés dans leur dossier")
	}
	// G-084 : bits spéciaux refusés par SITE CHMOD (777 permis, choix de l'utilisateur), bannière muette.
	for _, want := range []string{"\n  RewriteCondition %m \"^SITE CHMOD$\" [NC]\n",
		"\n  RewriteRule \"^[[:space:]]*0*([1-7][0-7][0-7][0-7])([[:space:]].*)$\" \"forbidden-mode$2\"\n", "\nServerIdent off\n"} {
		if !strings.Contains(proftpd, want) {
			t.Errorf("ProFTPD : %q absent", strings.TrimSpace(want))
		}
	}
	// G-081 : SITE SYMLINK coupé (lien « -> / » suivi par nginx sur la VM de test).
	if !strings.Contains(proftpd, "\n<IfModule mod_site_misc.c>\n  SiteMiscEngine off\n</IfModule>\n") {
		t.Error("ProFTPD : SITE SYMLINK (mod_site_misc) doit être coupé")
	}
}

// --with-postgresql (G-052, G-064) : après le paquet et le compte MariaDB, le script du paquet
// w3panel-postgresql (celui du bouton de l'administration) installe PostgreSQL 18 et
// php-pgsql, démarre le service, crée le rôle du panneau sans superutilisateur, retire CONNECT
// à PUBLIC, enregistre le serveur avec un mot de passe aléatoire jamais en argument. Sans
// l'option : rien de PostgreSQL.
func TestInstallWithPostgreSQL(t *testing.T) {
	e := newInstallEnv(t)
	os.MkdirAll(filepath.Join(e.root, "etc/php/8.4/fpm"), 0o755) // PHP installé par apt (simulé)
	log, stdout, stderr, err := e.run(t, []string{"--package", e.deb, "--php", "8.4", "--with-postgresql"})
	if err != nil {
		t.Fatalf("%v\n%s\n%s", err, stdout, stderr)
	}
	inOrder(t, log, "apt-get install -o DPkg::Lock::Timeout=1800 -y --no-install-recommends "+e.deb, "register-server --host 127.0.0.1 --port 3306 --user w3panel",
		"w3panel repos setup --with-postgresql", "postgresql-18 postgresql-client-18 php8.4-pgsql",
		"systemctl enable postgresql", "systemctl start postgresql", "runuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1 -d postgres",
		"register-server --engine postgresql --host 127.0.0.1 --port 5432 --user w3panel")
	if !strings.Contains(stdout, "PostgreSQL 18 installé.") {
		t.Errorf("fin de l'installation de PostgreSQL non affichée :\n%s", stdout)
	}
	sqlText, _ := os.ReadFile(filepath.Join(e.root, ".psql-sql"))
	pw, _ := os.ReadFile(filepath.Join(e.root, ".registered-pg-password"))
	password := strings.TrimSpace(string(pw))
	if !regexp.MustCompile(`^[0-9a-f]{48}$`).MatchString(password) {
		t.Fatalf("mot de passe PostgreSQL : %q", password)
	}
	for _, want := range []string{"CREATE ROLE w3panel;", "ALTER ROLE w3panel WITH LOGIN CREATEDB CREATEROLE NOSUPERUSER PASSWORD '" + password + "';",
		"REVOKE CONNECT ON DATABASE template1 FROM PUBLIC;", "REVOKE CONNECT ON DATABASE postgres FROM PUBLIC;", "GRANT CONNECT ON DATABASE postgres TO w3panel;"} {
		if !strings.Contains(string(sqlText), want) {
			t.Errorf("SQL PostgreSQL : %q absent\n%s", want, sqlText)
		}
	}
	if strings.Contains(log, password) {
		t.Error("mot de passe PostgreSQL passé en argument")
	}
	// Sans l'option : aucun paquet ni rôle PostgreSQL.
	e2 := newInstallEnv(t)
	log, _, _, err = e2.run(t, []string{"--package", e2.deb, "--php", "8.4"})
	if err != nil || strings.Contains(log, "postgresql") || strings.Contains(log, "pgsql") || strings.Contains(log, " psql ") {
		t.Fatalf("PostgreSQL sans --with-postgresql : %v\n%s", err, log)
	}
}

// G-083 : un redis-server déjà installé avant w3panel-install (des sites peuvent s'en servir)
// n'est ni arrêté ni retiré du démarrage ; installé par le script, il l'est (AM-12).
func TestInstallKeepsPreinstalledRedis(t *testing.T) {
	e := newInstallEnv(t)
	e.extra = append(e.extra, "STUB_REDIS_INSTALLED=1")
	log, stdout, stderr, err := e.run(t, []string{"--package", e.deb, "--php", "8.4"})
	if err != nil {
		t.Fatalf("%v\n%s\n%s", err, stdout, stderr)
	}
	if strings.Contains(log, "systemctl disable --now redis-server") {
		t.Fatal("Redis commun déjà installé arrêté")
	}
	if !strings.Contains(log, "dpkg-query -W -f=${Status} redis-server") {
		t.Fatalf("présence de redis-server non vérifiée :\n%s", log)
	}
}

// G-088 : --domain : la mise en service du domaine est lancée après toute l'installation, par
// le panneau (wpanelctl) ; réussite : URL du domaine sur le port du panneau et liens de création
// à ce nom ; échec : avertissement, installation terminée, URL de l'adresse IP ; nom invalide :
// refusé avant toute action ; sans --domain, rien de tout cela.
func TestInstallWithDomain(t *testing.T) {
	t.Run("réussite", func(t *testing.T) {
		e := newInstallEnv(t)
		log, stdout, stderr, err := e.run(t, []string{"--package", e.deb, "--php", "8.4", "--domain", "Panel.Example.com"})
		if err != nil {
			t.Fatalf("%v\n%s\n%s", err, stdout, stderr)
		}
		inOrder(t, log, "wpanelctl cloudflare:update:ips", "wpanelctl lets-encrypt:install:custom-domain:certificate --domainName=panel.example.com")
		if !strings.Contains(stdout, "Installation terminée avec succès !") || !strings.Contains(stdout, "URL du panel :\nhttps://panel.example.com:8443") {
			t.Fatalf("message final :\n%s", stdout)
		}
	})
	t.Run("échec non bloquant", func(t *testing.T) {
		e := newInstallEnv(t)
		e.extra = append(e.extra, "STUB_DOMAIN_FAIL=1")
		_, stdout, stderr, err := e.run(t, []string{"--domain", "panel.example.com", "--package", e.deb, "--php", "8.4"})
		if err != nil {
			t.Fatalf("installation interrompue par l'échec du domaine : %v\n%s", err, stderr)
		}
		if !strings.Contains(stdout, "La configuration SSL du domaine n'a pas abouti.") || !strings.Contains(stdout, "URL alternative du panel :\nhttps://") ||
			!strings.Contains(stderr, "wpanelctl lets-encrypt:install:custom-domain:certificate --domainName=panel.example.com") {
			t.Fatalf("message d'échec :\n%s\n%s", stdout, stderr)
		}
	})
	t.Run("nom invalide", func(t *testing.T) {
		for _, bad := range []string{"panel", "-panel.example.com", "*.example.com", "panel..example.com", "203.0.113.5", "pa nel.example.com", "panel.example.com;id"} {
			e := newInstallEnv(t)
			log, _, stderr, err := e.run(t, []string{"--package", e.deb, "--domain", bad})
			if err == nil || !strings.Contains(stderr, "nom de domaine invalide") || strings.Contains(log, "apt-get") {
				t.Fatalf("%q : %v\n%s", bad, err, stderr)
			}
		}
	})
	t.Run("sans domaine", func(t *testing.T) {
		e := newInstallEnv(t)
		log, stdout, _, err := e.run(t, []string{"--package", e.deb, "--php", "8.4"})
		if err != nil || strings.Contains(log, "custom-domain") || strings.Contains(stdout, "URL du panel") {
			t.Fatalf("étape du domaine sans --domain : %v", err)
		}
	})
}

// TestInstallWaitsForAptLock : sur une machine neuve, apt-daily et unattended-upgrades prennent
// le verrou d'apt pendant l'installation (VM Ubuntu 26.04 du 17 nov. 2026 : installation arrêtée
// sur « Could not get lock », G-096). apt-get install attend le verrou (DPkg::Lock::Timeout) ;
// apt-get update, que l'option ne couvre pas, est relancé toutes les 10 s tant que le verrou
// des listes est pris, 1800 s au plus ; une autre erreur arrête l'installation aussitôt.
func TestInstallWaitsForAptLock(t *testing.T) {
	e := newInstallEnv(t)
	log, stdout, stderr, err := e.run(t, []string{"--package", e.deb, "--php", "8.4"}, "STUB_APT_LOCKED=3")
	if err != nil {
		t.Fatalf("verrou libéré après 3 essais : %v\n%s\n%s", err, stdout, stderr)
	}
	before := log[:strings.Index(log, "apt-get install")]
	if n := strings.Count(before, "apt-get update"); n != 4 {
		t.Errorf("%d « apt-get update » avant la première installation, 4 attendus (3 refus puis succès)\n%s", n, log)
	}
	if n := strings.Count(log, "sleep 10\n"); n != 3 {
		t.Errorf("%d attentes de 10 s, 3 attendues", n)
	}
	if n := strings.Count(stdout, "apt est occupé"); n != 1 {
		t.Errorf("message d'attente affiché %d fois, 1 attendue\n%s", n, stdout)
	}
	for _, line := range strings.Split(log, "\n") {
		if strings.HasPrefix(line, "apt-get install") && !strings.HasPrefix(line, "apt-get install -o DPkg::Lock::Timeout=1800 ") {
			t.Errorf("installation sans attente du verrou : %s", line)
		}
	}
	inOrder(t, log, "apt-get install -o DPkg::Lock::Timeout=1800 -y --no-install-recommends "+e.deb, "wpanelctl cloudflare:update:ips")

	// Verrou jamais libéré : abandon après 1800 s (180 attentes), message d'apt affiché, rien d'installé.
	e = newInstallEnv(t)
	log, _, stderr, err = e.run(t, []string{"--package", e.deb, "--php", "8.4"}, "STUB_APT_LOCKED=1000")
	if err == nil || !strings.Contains(stderr, "Could not get lock") || strings.Contains(log, "apt-get install") || strings.Count(log, "sleep 10\n") != 180 {
		t.Errorf("verrou jamais libéré : err=%v, %d attentes\n%s", err, strings.Count(log, "sleep 10\n"), stderr)
	}

	// Autre erreur d'apt-get update : ni attente ni installation.
	e = newInstallEnv(t)
	log, _, stderr, err = e.run(t, []string{"--package", e.deb, "--php", "8.4"}, "STUB_APT_UPDATE_FAIL=1")
	if err == nil || !strings.Contains(stderr, "Failed to fetch") || strings.Contains(log, "sleep") || strings.Contains(log, "apt-get install") {
		t.Errorf("erreur d'apt-get update : err=%v\n%s\n%s", err, log, stderr)
	}
}

// TestInstallResumesAfterInterruption : installation arrêtée après les contrôles (VM Ubuntu
// 26.04 du 17 nov. 2026 : services installés, paquet w3panel absent) ; la relance n'est plus
// refusée pour « ports déjà utilisés » grâce au marqueur, retiré à la fin d'une installation
// réussie. Sans marqueur, des ports occupés refusent toujours l'installation.
func TestInstallResumesAfterInterruption(t *testing.T) {
	e := newInstallEnv(t)
	marker := filepath.Join(e.root, "var/lib/w3panel-install/started")
	if _, _, _, err := e.run(t, []string{"--package", e.deb, "--php", "8.4"}, "STUB_APT_UPDATE_FAIL=1"); err == nil {
		t.Fatal("apt-get update en échec : installation réussie")
	}
	if b, err := os.ReadFile(marker); err != nil || !strings.HasPrefix(string(b), "commencée le ") {
		t.Fatalf("marqueur après l'interruption : %q %v", b, err)
	}
	log, stdout, stderr, err := e.run(t, []string{"--package", e.deb, "--php", "8.4"}, "STUB_PORTS=0.0.0.0:80 127.0.0.1:3306 0.0.0.0:21")
	if err != nil {
		t.Fatalf("reprise refusée : %v\n%s\n%s", err, stdout, stderr)
	}
	if !strings.Contains(stdout, "reprise d'une installation interrompue (commencée le ") {
		t.Errorf("reprise non signalée :\n%s", stdout)
	}
	inOrder(t, log, "apt-get install -o DPkg::Lock::Timeout=1800 -y --no-install-recommends "+e.deb, "wpanelctl cloudflare:update:ips")
	if _, err := os.Stat(filepath.Dir(marker)); !os.IsNotExist(err) {
		t.Errorf("marqueur gardé après une installation réussie : %v", err)
	}
	// Machine déjà occupée par d'autres services, sans marqueur : refus inchangé.
	_, _, stderr, err = e.run(t, []string{"--package", e.deb, "--php", "8.4"}, "STUB_PORTS=0.0.0.0:80")
	if err == nil || !strings.Contains(stderr, "ports déjà utilisés : 80") {
		t.Errorf("ports occupés sans marqueur : %v %s", err, stderr)
	}
}

// G-140 : modsecurity-crs, recommandé par le module ModSecurity de nginx, n'est pas installé
// (demande « modsecurity-crs- » à apt) ; déjà présent avant le script, ou inconnu des dépôts,
// il n'est pas nommé : rien n'est retiré à l'administrateur, et apt ne reçoit pas un paquet
// qu'il ne connaît pas.
func TestInstallSkipsDistributionCRS(t *testing.T) {
	installLine := func(log string) string {
		for _, line := range strings.Split(log, "\n") {
			if strings.HasPrefix(line, "apt-get install") && strings.Contains(line, "libnginx-mod-http-modsecurity") {
				return line
			}
		}
		t.Fatalf("installation des paquets absente :\n%s", log)
		return ""
	}
	e := newInstallEnv(t)
	log, _, stderr, err := e.run(t, []string{"--package", e.deb})
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	if line := installLine(log); !strings.HasSuffix(line, " nginx modsecurity-crs-") {
		t.Errorf("machine neuve : %s", line)
	}
	e = newInstallEnv(t)
	e.extra = append(e.extra, "STUB_CRS_INSTALLED=1")
	if log, _, stderr, err = e.run(t, []string{"--package", e.deb}); err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	if line := installLine(log); strings.Contains(line, "modsecurity-crs") {
		t.Errorf("paquet déjà installé : %s", line)
	}
}

// G-308 : --no-hidepid pose /etc/w3panel/hidepid.disabled avant le paquet (lu par son
// postinst, w3panel-setup) ; sans l'option, aucune marque.
func TestInstallNoHidepid(t *testing.T) {
	marker := "etc/w3panel/hidepid.disabled"
	e := newInstallEnv(t)
	if _, stdout, stderr, err := e.run(t, []string{"--package", e.deb, "--php", "8.4"}); err != nil {
		t.Fatalf("%v\n%s\n%s", err, stdout, stderr)
	}
	if _, err := os.Stat(filepath.Join(e.root, marker)); err == nil {
		t.Fatal("marque posée sans --no-hidepid")
	}
	e = newInstallEnv(t)
	_, stdout, stderr, err := e.run(t, []string{"--package", e.deb, "--php", "8.4", "--no-hidepid"})
	if err != nil {
		t.Fatalf("%v\n%s\n%s", err, stdout, stderr)
	}
	if _, err := os.Stat(filepath.Join(e.root, marker)); err != nil {
		t.Fatalf("marque absente : %v", err)
	}
}

// G-434 : affichage animé (forcé par W3PANEL_INSTALL_FANCY, d'ordinaire réservé à un terminal
// UTF-8). apt reçoit APT::Status-Fd ; chaque paquet installé est affiché avec sa version prévue
// (simulation) ; la sortie d'apt va dans /var/log/w3panel-install.log (0600) et non à l'écran ;
// le curseur est rendu à la fin. En cas d'échec, la fin du journal et son chemin sont affichés.
// Hors terminal, rien de tout cela : sortie d'avant, sans séquence d'échappement ni journal.
func TestInstallProgressDisplay(t *testing.T) {
	e := newInstallEnv(t)
	log, stdout, stderr, err := e.run(t, []string{"--package", e.deb, "--php", "8.4"}, "W3PANEL_INSTALL_FANCY=1")
	if err != nil {
		t.Fatalf("%v\n%s\n%s", err, stdout, stderr)
	}
	inOrder(t, log, "apt-get -s install -y ca-certificates",
		"apt-get install -o DPkg::Lock::Timeout=1800 -o APT::Status-Fd=3 -y ca-certificates",
		"apt-get -s install -y mariadb-server",
		"apt-get install -o DPkg::Lock::Timeout=1800 -o APT::Status-Fd=3 -y mariadb-server",
		// Paquet W3Panel : sortie gardée à l'écran, sans état d'apt.
		"apt-get install -o DPkg::Lock::Timeout=1800 -y --no-install-recommends "+e.deb)
	for _, want := range []string{"▸ Dépôts APT", "✓ Dépôts APT", "▸ Paquets", "✓ Paquets",
		"listes des paquets à jour", "déjà installé",
		"✓\x1b[0m nginx", "1.28.3-1", "✓\x1b[0m php8.4-fpm", "8.4.16-1+sury", "2/2 paquets",
		"Installation terminée avec succès !", "journal : /var/log/w3panel-install.log", "\x1b[?25h"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("affichage : %q absent\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "Setting up nginx") {
		t.Errorf("sortie d'apt à l'écran :\n%s", stdout)
	}
	journal := filepath.Join(e.root, "var/log/w3panel-install.log")
	b, err := os.ReadFile(journal)
	if err != nil || !strings.Contains(string(b), "Setting up nginx (1.28.3-1) ...") {
		t.Errorf("journal : %v\n%s", err, b)
	}
	if fi, err := os.Stat(journal); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("droits du journal : %v %v", fi, err)
	}

	// Échec d'apt : code d'erreur, fin du journal et son chemin, curseur rendu.
	e = newInstallEnv(t)
	log, stdout, stderr, err = e.run(t, []string{"--package", e.deb, "--php", "8.4"}, "W3PANEL_INSTALL_FANCY=1", "STUB_APT_INSTALL_FAIL=1")
	if err == nil || !strings.Contains(stderr, "échec (code 100), fin du journal /var/log/w3panel-install.log") ||
		!strings.Contains(stderr, "E: Sub-process /usr/bin/dpkg returned an error code (1)") || !strings.Contains(stdout, "\x1b[?25h") {
		t.Errorf("échec d'apt : err=%v\n%s\n%s", err, stdout, stderr)
	}
	if strings.Contains(log, "--no-install-recommends") {
		t.Errorf("paquet W3Panel installé après l'échec :\n%s", log)
	}

	// Hors terminal : aucune séquence d'échappement, aucun journal, apt sans état.
	e = newInstallEnv(t)
	log, stdout, stderr, err = e.run(t, []string{"--package", e.deb, "--php", "8.4"})
	if err != nil {
		t.Fatalf("%v\n%s\n%s", err, stdout, stderr)
	}
	if strings.Contains(stdout, "\x1b") || strings.Contains(log, "Status-Fd") || strings.Contains(log, "apt-get -s") {
		t.Errorf("affichage animé hors terminal :\n%s\n%s", stdout, log)
	}
	if _, err := os.Stat(filepath.Join(e.root, "var/log/w3panel-install.log")); !os.IsNotExist(err) {
		t.Errorf("journal créé hors terminal : %v", err)
	}
}
