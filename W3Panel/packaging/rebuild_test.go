package packaging

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// LP-AUDIT-181 : w3panel-rebuild. Serveur MariaDB du panneau enregistré dans la base remise :
// mot de passe neuf posé dans MariaDB puis réenregistré (--update), jamais en argument ; puis
// « wpanelctl host:rebuild » (--no-restore transmis), entrée standard (clé age) transmise. Sans
// serveur enregistré : MariaDB non touché. Option inconnue : refus.
func TestRebuildScript(t *testing.T) {
	run := func(t *testing.T, registered bool, args ...string) (string, string, string, error) {
		bin, dir := t.TempDir(), t.TempDir()
		check := "exit 1"
		if registered {
			check = "exit 0"
		}
		// PostgreSQL : enregistré seulement avec $STUB_PG (essai à part ci-dessous).
		stubs := map[string]string{
			"runuser":            `echo "runuser $* <$(cat)>" >> "$STUB_DIR/calls"; case " $* " in *" --engine postgresql "*" --check "*) [ -n "$STUB_PG" ] ;; *" --check "*) ` + check + ` ;; esac`,
			"w3panel-postgresql": `echo "w3panel-postgresql $*" >> "$STUB_DIR/calls"`,
			"mariadb":            `cat > "$STUB_DIR/sql"`,
			"wpanelctl":          `echo "wpanelctl $* <$(cat)>" >> "$STUB_DIR/calls"`,
		}
		for name, body := range stubs {
			os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/bash\n"+body+"\n"), 0o755)
		}
		cmd := exec.Command("bash", append([]string{"w3panel-rebuild"}, args...)...)
		cmd.Env = append(os.Environ(), "W3PANEL_TEST_BIN="+bin, "W3PANEL_TEST_ROOT="+t.TempDir(), "STUB_DIR="+dir)
		cmd.Stdin = strings.NewReader("AGE-SECRET-KEY-1TEST\n")
		out, err := cmd.CombinedOutput()
		calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
		sql, _ := os.ReadFile(filepath.Join(dir, "sql"))
		return string(out), string(calls), string(sql), err
	}
	out, calls, sql, err := run(t, true)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(sql, "ALTER USER 'w3panel'@'localhost' IDENTIFIED BY '") {
		t.Errorf("mot de passe non posé dans MariaDB :\n%s", sql)
	}
	update := ""
	for _, l := range strings.Split(calls, "\n") {
		if strings.Contains(l, "--update") {
			update = l
		}
	}
	if update == "" || !strings.Contains(update, "db register-server --host 127.0.0.1 --port 3306 --user w3panel --update <") {
		t.Fatalf("serveur non réenregistré :\n%s", calls)
	}
	// Mot de passe : sur l'entrée standard, le même que celui posé dans MariaDB, jamais en argument.
	pw := update[strings.Index(update, "<")+1 : strings.LastIndex(update, ">")]
	if len(pw) != 48 || !strings.Contains(sql, "'"+pw+"'") || strings.Contains(update[:strings.Index(update, "<")], pw) {
		t.Fatalf("mot de passe : %q\n%s", pw, calls)
	}
	if !strings.Contains(calls, "wpanelctl host:rebuild <AGE-SECRET-KEY-1TEST>") {
		t.Errorf("host:rebuild ou clé age non transmis :\n%s", calls)
	}
	_, calls, sql, err = run(t, false, "--no-restore")
	if err != nil || sql != "" || strings.Contains(calls, "--update") || !strings.Contains(calls, "wpanelctl host:rebuild --no-restore") {
		t.Fatalf("sans serveur enregistré : %v %q\n%s", err, sql, calls)
	}
	if _, _, _, err := run(t, true, "--force"); err == nil {
		t.Error("option inconnue acceptée")
	}
	if strings.Contains(calls, "w3panel-postgresql") || strings.Contains(calls, "psql") {
		t.Errorf("PostgreSQL touché sans serveur enregistré :\n%s", calls)
	}
	// G-384 : PostgreSQL enregistré dans la base remise : installé s'il manque, mot de passe neuf
	// du rôle w3panel (psql, entrée standard) puis réenregistré (--update), avant host:rebuild.
	t.Setenv("STUB_PG", "1")
	out, calls, _, err = run(t, false)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	install, psql, reg, rebuild := strings.Index(calls, "w3panel-postgresql run install"), strings.Index(calls, "runuser -u postgres -- psql"),
		strings.Index(calls, "db register-server --engine postgresql --host 127.0.0.1 --port 5432 --user w3panel --update <"), strings.Index(calls, "wpanelctl host:rebuild")
	if install < 0 || psql < install || reg < psql || rebuild < reg {
		t.Fatalf("étapes PostgreSQL (%d %d %d %d) :\n%s", install, psql, reg, rebuild, calls)
	}
	pgLine := calls[psql:]
	pgLine = pgLine[:strings.Index(pgLine, "\n")]
	regLine := calls[reg:]
	regLine = regLine[:strings.Index(regLine, "\n")]
	pgPass := regLine[strings.Index(regLine, "<")+1 : strings.LastIndex(regLine, ">")]
	if len(pgPass) != 48 || !strings.Contains(calls, "PASSWORD '"+pgPass+"'") || strings.Contains(pgLine[:strings.Index(pgLine, "<")], pgPass) {
		t.Fatalf("mot de passe PostgreSQL : %q\n%s", pgPass, calls)
	}
	if !strings.Contains(read(t, "build-deb.sh"), `"$PKG/w3panel-rebuild" "$STAGE/usr/lib/w3panel/w3panel-rebuild"`) {
		t.Error("w3panel-rebuild absent du paquet")
	}
}

// G-385 (L379) : paquets PHP de l'ancien serveur, remis par l'archive système, réinstallés avant
// host:rebuild : version absente (phpX.Y-fpm) installée, puis extensions manquantes ; paquets de
// base, déjà installés, d'une version en échec ou mal formés : ignorés. Échec d'un paquet :
// reconstruction poursuivie, paquet nommé, code 1. Liste absente : message, rien d'installé.
func TestRebuildScriptPHPPackages(t *testing.T) {
	run := func(t *testing.T, list string, env ...string) (string, string, error) {
		bin, dir, root := t.TempDir(), t.TempDir(), t.TempDir()
		// PHP 8.4 présent ; 7.4 installé par « w3panel-php run install » (binaire créé), sauf
		// avec $STUB_PHP_FAIL ; php8.4-redis déjà installé.
		stubs := map[string]string{
			"runuser":    `exit 1`,
			"wpanelctl":  `echo "wpanelctl $*" >> "$STUB_DIR/calls"`,
			"dpkg-query": `[ "${@: -1}" = php8.4-redis ] && printf 'install ok installed'; exit 0`,
			"w3panel-php": `echo "w3panel-php $* <$(cat)>" >> "$STUB_DIR/calls"
case " $* " in *" $STUB_PHP_FAIL "*) exit 1 ;; esac
[ "$2" = install ] && mkdir -p "$STUB_ROOT/etc/php/$3/fpm"; exit 0`,
		}
		for name, body := range stubs {
			os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/bash\n"+body+"\n"), 0o755)
		}
		os.MkdirAll(filepath.Join(root, "usr/sbin"), 0o755)
		os.WriteFile(filepath.Join(root, "usr/sbin/php-fpm8.4"), nil, 0o755)
		if list != "" {
			os.MkdirAll(filepath.Join(root, "var/lib/w3panel"), 0o755)
			os.WriteFile(filepath.Join(root, "var/lib/w3panel/php-packages.list"), []byte(list), 0o644)
		}
		cmd := exec.Command("bash", "w3panel-rebuild")
		cmd.Env = append(os.Environ(), "W3PANEL_TEST_BIN="+bin, "W3PANEL_TEST_ROOT="+root, "STUB_ROOT="+root, "STUB_DIR="+dir, "STUB_PHP_FAIL=none")
		cmd.Env = append(cmd.Env, env...)
		cmd.Stdin = strings.NewReader("AGE-SECRET-KEY-1TEST\n")
		out, err := cmd.CombinedOutput()
		calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
		return string(out), string(calls), err
	}
	list := "php7.4-fpm\nphp7.4-cli\nphp7.4-soap\nphp8.4-fpm\nphp8.4-common\nphp8.4-redis\nphp8.4-sqlite3\nphp8.4-xdebug-dbgsym\nphp9.9-foo\nphp8.4-$(id)\n"
	out, calls, err := run(t, list)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	want := "w3panel-php run install 7.4 <>\nw3panel-php run ext-install 7.4 soap <>\nw3panel-php run ext-install 8.4 sqlite3 <>\nwpanelctl host:rebuild\n"
	if calls != want {
		t.Fatalf("appels :\n%s\nattendu :\n%s", calls, want)
	}
	// Échec de PHP 7.4 : ses extensions sautées, les autres installées, host:rebuild lancé, code 1.
	out, calls, err = run(t, list, "STUB_PHP_FAIL=7.4")
	if exitCode(err) != 1 || strings.Contains(calls, "7.4 soap") || !strings.Contains(calls, "ext-install 8.4 sqlite3") ||
		!strings.Contains(calls, "wpanelctl host:rebuild") || !strings.Contains(out, "paquets PHP non réinstallés : PHP 7.4") {
		t.Fatalf("échec d'une version : %v\n%s\n%s", err, calls, out)
	}
	// Archive système d'avant G-385 : rien d'installé, message.
	out, calls, err = run(t, "")
	if err != nil || strings.Contains(calls, "w3panel-php") || !strings.Contains(out, "aucune liste des paquets PHP") {
		t.Fatalf("sans liste : %v\n%s\n%s", err, calls, out)
	}
}
