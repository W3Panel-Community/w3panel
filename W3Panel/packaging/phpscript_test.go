package packaging

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// w3panel-php (G-056) : arguments refusés, lancement en tâche de fond (systemd-run),
// installation, retrait et refus, sur un faux système de fichiers avec des commandes simulées
// (chaque appel est noté dans $STUB_LOG).
type phpEnv struct {
	root, bin, log string
}

func newPHPEnv(t *testing.T, installed ...string) *phpEnv {
	t.Helper()
	e := &phpEnv{root: t.TempDir(), bin: t.TempDir()}
	e.log = filepath.Join(e.bin, "calls.log")
	stubs := map[string]string{
		// apt-cache show : paquet publié sauf ceux listés dans $STUB_MISSING.
		// apt-cache policy -- <paquet> : candidate 1.0, « (none) » pour ceux de $STUB_MISSING.
		"apt-cache": `if [ "$1" = policy ]; then c=1.0; for m in $STUB_MISSING; do [ "$3" = "$m" ] && c="(none)"; done; printf '%s:\n  Installed: (none)\n  Candidate: %s\n' "$3" "$c"; exit 0; fi
for m in $STUB_MISSING; do [ "$2" = "$m" ] && exit 100; done; exit 0`,
		// apt-get purge : le binaire php-fpm de la version disparaît.
		// apt-get -s : sortie de $STUB_SIM (« \n » interprétés).
		"apt-get": `if [ "$1" = -s ]; then printf '%b\n' "$STUB_SIM"; exit 0; fi; if [ "$1" = update ] && [ -n "$STUB_APT_LOCKED" ]; then n=$(cat "$W3PANEL_TEST_ROOT/.apt-locked" 2>/dev/null || echo 0); if [ "$n" -lt "$STUB_APT_LOCKED" ]; then echo $((n + 1)) > "$W3PANEL_TEST_ROOT/.apt-locked"; echo "E: Could not get lock /var/lib/apt/lists/lock. It is held by process 4242 (unattended-upgr)" >&2; exit 100; fi; fi; if [ "$1" = install ] && [ -n "$STUB_APT_CREATE" ]; then d="$W3PANEL_TEST_ROOT/etc/php/$STUB_APT_CREATE"; mkdir -p "$d/fpm/conf.d" "$d/mods-available"; touch "$d/mods-available/curl.ini" "$d/fpm/conf.d/20-curl.ini"; fi; if [ "$1" = purge ]; then for a; do case $a in php[0-9].[0-9]-fpm) v=${a#php}; rm -f "$W3PANEL_TEST_ROOT/usr/sbin/php-fpm${v%-fpm}" ;; esac; done; fi; [ -z "$STUB_APT_FAIL" ]`,
		// dpkg-query -W -f='${Status}' <paquet> : installé s'il est dans $STUB_INSTALLED.
		"dpkg-query": `if [ "$2" = '-f=${Status}' ]; then for p in $STUB_INSTALLED; do [ "$3" = "$p" ] && { printf 'install ok installed'; exit 0; }; done; exit 1; fi; v=${3#php}; printf 'ii  php%s-fpm\nii  php%s-cli\nrc  php%s-common\nun  php%s-xml\n' "$v" "$v" "$v" "$v"`,
		// list-units : services listés dans $STUB_UNITS (sans filtre : le script trie lui-même) ;
		// reload d'une unité listée dans $STUB_RELOAD_FAIL : échec.
		"systemctl": `if [ "$1" = list-units ]; then for u in $STUB_UNITS; do echo "$u loaded active running PHP-FPM"; done; exit 0; fi
if [ "$1" = reload ]; then for u in $STUB_RELOAD_FAIL; do [ "$3" = "$u" ] && exit 1; done; fi
if [ "$1" = is-active ]; then [ -n "$STUB_ACTIVE" ] && exit 0; for u in $STUB_ACTIVE_UNITS; do [ "$3" = "$u" ] && exit 0; done; exit 3; fi`,
		"systemd-run": `:`,
		// STUB_APT_LOCKED=n : les n premiers « apt-get update » trouvent le verrou des listes pris
		// (mises à jour automatiques, G-096) ; sleep sans attente.
		"sleep": `:`,
		// phpdismod/phpenmod -v X.Y -s fpm EXT : retirent ou recréent le lien de conf.d (échec si
		// $STUB_DISMOD_FAIL vaut l'extension).
		"phpdismod": `[ "$STUB_DISMOD_FAIL" != "$5" ] || exit 1; rm -f "$W3PANEL_TEST_ROOT/etc/php/$2/fpm/conf.d/20-$5.ini"`,
		"phpenmod":  `mkdir -p "$W3PANEL_TEST_ROOT/etc/php/$2/fpm/conf.d"; touch "$W3PANEL_TEST_ROOT/etc/php/$2/fpm/conf.d/20-$5.ini"`,
	}
	for name, body := range stubs {
		os.WriteFile(filepath.Join(e.bin, name), []byte("#!/bin/bash\necho \""+name+" $*\" >> \"$STUB_LOG\"\n"+body+"\n"), 0o755)
	}
	os.MkdirAll(filepath.Join(e.root, "usr/sbin"), 0o755)
	for _, v := range installed {
		os.MkdirAll(filepath.Join(e.root, "etc/php", v, "fpm/pool.d"), 0o755)
		os.MkdirAll(filepath.Join(e.root, "etc/php", v, "mods-available"), 0o755)
		os.WriteFile(filepath.Join(e.root, "etc/php", v, "mods-available/mysqli.ini"), nil, 0o644)
		os.WriteFile(filepath.Join(e.root, "etc/php", v, "fpm/pool.d/www.conf"), nil, 0o644)
		os.WriteFile(filepath.Join(e.root, "usr/sbin/php-fpm"+v), []byte("#!/bin/true\n"), 0o755)
	}
	return e
}

func (e *phpEnv) run(t *testing.T, env []string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("bash", append([]string{"libexec/w3panel-php"}, args...)...)
	cmd.Env = append(os.Environ(), "W3PANEL_TEST_ROOT="+e.root, "W3PANEL_TEST_BIN="+e.bin, "STUB_LOG="+e.log)
	cmd.Env = append(cmd.Env, env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (e *phpEnv) state(t *testing.T) string {
	b, _ := os.ReadFile(filepath.Join(e.root, "var/lib/w3panel/php-versions/state"))
	return string(b)
}

func (e *phpEnv) calls() string {
	b, _ := os.ReadFile(e.log)
	return string(b)
}

func exitCode(err error) int {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	if err != nil {
		return -1
	}
	return 0
}

func TestPHPScriptRejectsBadArguments(t *testing.T) {
	e := newPHPEnv(t, "8.4")
	for _, args := range [][]string{{}, {"status", "x"}, {"start", "install"}, {"start", "install", "9.9"}, {"start", "install", "8.1;id"},
		{"run", "purge", "8.1"}, {"start", "install", "8.1", "x"}, {"install", "8.1"}, {"start", "install", "../8.1"}, {"start", "install", "8.10"}} {
		if out, err := e.run(t, nil, args...); exitCode(err) != 2 {
			t.Errorf("%q : code %d %s", args, exitCode(err), out)
		}
	}
	if c := e.calls(); c != "" {
		t.Errorf("commandes lancées : %s", c)
	}
}

func TestPHPScriptStart(t *testing.T) {
	e := newPHPEnv(t, "8.4")
	if out, err := e.run(t, nil, "start", "install", "8.2"); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if !strings.Contains(e.calls(), "systemd-run --unit=w3panel-php --description=W3Panel : PHP 8.2 (install) --collect --quiet /usr/lib/w3panel/libexec/w3panel-php run install 8.2") {
		t.Errorf("systemd-run : %s", e.calls())
	}
	if st := e.state(t); !strings.Contains(st, "action=install\nversion=8.2\nstatus=running\n") {
		t.Errorf("état : %s", st)
	}
	if out, _ := e.run(t, []string{"STUB_ACTIVE_UNITS=w3panel-php.service"}, "status"); !strings.Contains(out, "status=running") || !strings.Contains(out, "\n--\n") {
		t.Errorf("status : %s", out)
	}
	// ARC-08 (audit du 3 déc. 2026) : unité arrêtée (serveur redémarré pendant l'opération) :
	// l'état « running » est lu comme un échec, pour que le panneau ne l'affiche plus en cours.
	if out, _ := e.run(t, nil, "status"); !strings.Contains(out, "status=failed\n") || strings.Contains(out, "status=running") ||
		!strings.Contains(out, "message=opération interrompue") || !strings.Contains(out, "\n--\n") {
		t.Errorf("status d'une opération interrompue : %s", out)
	}
	if out, err := e.run(t, []string{"STUB_ACTIVE=1"}, "start", "install", "8.1"); exitCode(err) != 3 {
		t.Errorf("opération concurrente : %d %s", exitCode(err), out)
	}
	if out, err := e.run(t, nil, "start", "install", "8.4"); err == nil {
		t.Errorf("version déjà installée acceptée : %s", out)
	}
	if out, err := e.run(t, nil, "start", "remove", "8.1"); err == nil {
		t.Errorf("version absente retirée : %s", out)
	}
}

func TestPHPScriptInstall(t *testing.T) {
	e := newPHPEnv(t, "8.4")
	os.WriteFile(filepath.Join(e.root, "etc/php/8.4/mods-available/pgsql.ini"), nil, 0o644)
	if out, err := e.run(t, []string{"STUB_MISSING=php8.2-opcache"}, "run", "install", "8.2"); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	calls := e.calls()
	for _, want := range []string{"apt-get update -q", "apt-get install -y -q --no-install-recommends", "php8.2-fpm php8.2-cli php8.2-mysql", "php8.2-redis php8.2-readline php8.2-pgsql", "systemctl enable --now php8.2-fpm"} {
		if !strings.Contains(calls, want) {
			t.Errorf("%q absent : %s", want, calls)
		}
	}
	for _, line := range strings.Split(calls, "\n") {
		if strings.HasPrefix(line, "apt-get install") && strings.Contains(line, "php8.2-opcache") {
			t.Error("paquet non publié demandé")
		}
	}
	if st := e.state(t); !strings.Contains(st, "status=success") {
		t.Errorf("état : %s", st)
	}
	log, _ := os.ReadFile(filepath.Join(e.root, "var/lib/w3panel/php-versions/log"))
	if !strings.Contains(string(log), "PHP 8.2 installé.") {
		t.Errorf("journal : %s", log)
	}

	// Version non publiée pour ce système : échec expliqué, rien d'installé.
	e = newPHPEnv(t, "8.4")
	if _, err := e.run(t, []string{"STUB_MISSING=php5.6-fpm"}, "run", "install", "5.6"); err == nil {
		t.Fatal("version non publiée acceptée")
	}
	if st := e.state(t); !strings.Contains(st, "status=failed") || !strings.Contains(st, "message=PHP 5.6 n'est pas publié pour ce système") {
		t.Errorf("état : %s", st)
	}
	if strings.Contains(e.calls(), "apt-get install") {
		t.Error("installation lancée")
	}
}

func TestPHPScriptRemove(t *testing.T) {
	e := newPHPEnv(t, "8.4", "8.3")
	link := filepath.Join(e.root, "usr/lib/w3panel/php-fpm")
	os.MkdirAll(filepath.Dir(link), 0o755)
	os.Symlink(filepath.Join(e.root, "usr/sbin/php-fpm8.4"), link) // Adminer sur la version retirée

	// Pool de site restant : refus.
	os.WriteFile(filepath.Join(e.root, "etc/php/8.4/fpm/pool.d/shop.conf"), nil, 0o644)
	if _, err := e.run(t, nil, "run", "remove", "8.4"); err == nil || !strings.Contains(e.state(t), "des sites utilisent encore PHP 8.4 (pools : shop.conf") {
		t.Fatalf("pool de site : %v %s", err, e.state(t))
	}
	os.Remove(filepath.Join(e.root, "etc/php/8.4/fpm/pool.d/shop.conf"))

	if out, err := e.run(t, nil, "run", "remove", "8.4"); err != nil {
		t.Fatalf("%v %s %s", err, out, e.state(t))
	}
	calls := e.calls()
	if !strings.Contains(calls, "apt-get purge -y -q --no-install-recommends -o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold php8.4-fpm php8.4-cli php8.4-common\n") {
		t.Errorf("purge : %s", calls)
	}
	if _, err := os.Stat(filepath.Join(e.root, "etc/php/8.4")); !os.IsNotExist(err) {
		t.Error("/etc/php/8.4 restant")
	}
	if target, _ := os.Readlink(link); target != "/usr/sbin/php-fpm8.3" || !strings.Contains(calls, "systemctl restart w3panel-adminer") {
		t.Errorf("Adminer : %q", target)
	}
	if !strings.Contains(e.state(t), "status=success") {
		t.Errorf("état : %s", e.state(t))
	}

	// Dernière version : refus.
	if _, err := e.run(t, nil, "run", "remove", "8.3"); err == nil || !strings.Contains(e.state(t), "message=PHP 8.3 est la dernière version installée") {
		t.Errorf("dernière version : %v %s", err, e.state(t))
	}
}

// G-090 : extensions interdites : liste appliquée à PHP-FPM de chaque version installée
// (extension protégée, nom invalide et extension absente ignorés ; désactivation faite à la
// main jamais défaite), rechargement des versions modifiées seulement, relance sans effet,
// réactivation de ce que W3Panel avait désactivé, échec signalé, nouvelle version couverte.
func TestPHPScriptExtensions(t *testing.T) {
	e := newPHPEnv(t, "8.3", "8.4")
	ini := func(v, path string) string { return filepath.Join(e.root, "etc/php", v, path) }
	for _, v := range []string{"8.3", "8.4"} {
		os.MkdirAll(ini(v, "fpm/conf.d"), 0o755)
		for _, ext := range []string{"curl", "gd", "mysqli", "intl"} {
			os.WriteFile(ini(v, "mods-available/"+ext+".ini"), nil, 0o644)
			if ext != "intl" || v == "8.3" { // intl désactivée à la main en 8.4
				os.WriteFile(ini(v, "fpm/conf.d/20-"+ext+".ini"), nil, 0o644)
			}
		}
	}
	os.Remove(ini("8.3", "mods-available/gd.ini")) // gd absente de 8.3
	os.Remove(ini("8.3", "fpm/conf.d/20-gd.ini"))
	list := filepath.Join(e.root, "etc/w3panel/php-forbidden-extensions")
	os.MkdirAll(filepath.Dir(list), 0o755)
	os.WriteFile(list, []byte("curl\ngd\nmysqli\n# commentaire\nBAD;rm\n  intl  \n"), 0o644)
	out, err := e.run(t, nil, "extensions")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	calls := e.calls()
	for _, want := range []string{"phpdismod -v 8.3 -s fpm curl", "phpdismod -v 8.4 -s fpm curl", "phpdismod -v 8.4 -s fpm gd", "phpdismod -v 8.3 -s fpm intl",
		"systemctl reload php8.3-fpm", "systemctl reload php8.4-fpm"} {
		if !strings.Contains(calls, want) {
			t.Errorf("%q absent :\n%s", want, calls)
		}
	}
	if strings.Contains(calls, " mysqli") || strings.Contains(calls, "BAD") || strings.Contains(calls, "-v 8.3 -s fpm gd") || strings.Contains(calls, "-v 8.4 -s fpm intl") {
		t.Errorf("extension protégée, invalide, absente ou désactivée à la main touchée :\n%s", calls)
	}
	if !strings.Contains(out, "extension protégée ignorée : mysqli") || !strings.Contains(out, "extension ignorée (nom invalide) : BAD;rm") {
		t.Errorf("avertissements : %s", out)
	}
	if _, err := os.Stat(ini("8.4", "fpm/conf.d/20-curl.ini")); err == nil {
		t.Error("curl toujours chargée en 8.4")
	}

	// Relance : rien à faire, aucun rechargement.
	os.Remove(e.log)
	if _, err := e.run(t, nil, "extensions"); err != nil || strings.Contains(e.calls(), "phpdismod") || strings.Contains(e.calls(), "reload") {
		t.Fatalf("relance non idempotente : %v\n%s", err, e.calls())
	}

	// curl et intl retirées de la liste : réactivées là où W3Panel les avait désactivées ;
	// intl désactivée à la main en 8.4 le reste.
	os.WriteFile(list, []byte("gd\n"), 0o644)
	os.Remove(e.log)
	if _, err := e.run(t, nil, "extensions"); err != nil {
		t.Fatal(err)
	}
	calls = e.calls()
	for _, want := range []string{"phpenmod -v 8.3 -s fpm curl", "phpenmod -v 8.4 -s fpm curl", "phpenmod -v 8.3 -s fpm intl", "systemctl reload php8.3-fpm", "systemctl reload php8.4-fpm"} {
		if !strings.Contains(calls, want) {
			t.Errorf("%q absent :\n%s", want, calls)
		}
	}
	if strings.Contains(calls, "phpenmod -v 8.4 -s fpm intl") || strings.Contains(calls, "phpenmod -v 8.4 -s fpm gd") {
		t.Errorf("désactivation à la main ou extension encore interdite réactivée :\n%s", calls)
	}

	// Échec de phpdismod : code 1.
	os.WriteFile(list, []byte("gd\ncurl\n"), 0o644)
	if _, err := e.run(t, []string{"STUB_DISMOD_FAIL=curl"}, "extensions"); exitCode(err) != 1 {
		t.Fatalf("échec non signalé : %v", err)
	}

	// G-291 : services PHP-FPM des sites (G-268) rechargés pour les versions modifiées
	// seulement ; un rechargement en échec donne le code 1.
	units := "STUB_UNITS=w3panel-php-fpm@8.3-a.example.com.service w3panel-php-fpm@8.4-b.example.com.service w3panel-php-fpm@8.4-c.example.com.service w3panel-php-fpm@8.30-x.example.com.service"
	os.WriteFile(list, []byte("gd\ncurl\n"), 0o644) // curl désactivée en 8.3 et 8.4
	os.Remove(e.log)
	if out, err := e.run(t, []string{units}, "extensions"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	calls = e.calls()
	for _, want := range []string{"systemctl reload -- w3panel-php-fpm@8.3-a.example.com.service", "systemctl reload -- w3panel-php-fpm@8.4-b.example.com.service", "systemctl reload -- w3panel-php-fpm@8.4-c.example.com.service"} {
		if !strings.Contains(calls, want) {
			t.Errorf("%q absent :\n%s", want, calls)
		}
	}
	if strings.Contains(calls, "8.30-x") {
		t.Errorf("service d'une autre version rechargé :\n%s", calls)
	}
	os.WriteFile(list, []byte("gd\n"), 0o644) // curl réactivée en 8.3 et 8.4 ; gd reste en 8.4
	os.Remove(e.log)
	out, err = e.run(t, []string{units, "STUB_RELOAD_FAIL=w3panel-php-fpm@8.4-b.example.com.service"}, "extensions")
	if exitCode(err) != 1 || !strings.Contains(out, "rechargement de w3panel-php-fpm@8.4-b.example.com.service impossible") ||
		!strings.Contains(e.calls(), "systemctl reload -- w3panel-php-fpm@8.4-c.example.com.service") {
		t.Fatalf("échec d'un rechargement : code %d\n%s\n%s", exitCode(err), out, e.calls())
	}
	// Rien de changé : aucun service rechargé.
	os.Remove(e.log)
	if _, err := e.run(t, []string{units}, "extensions"); err != nil || strings.Contains(e.calls(), "reload") {
		t.Fatalf("relance : %v\n%s", err, e.calls())
	}
	os.WriteFile(list, []byte("gd\ncurl\n"), 0o644)

	// Nouvelle version installée : liste appliquée à la fin de l'installation.
	os.Remove(e.log)
	if out, err := e.run(t, []string{"STUB_APT_CREATE=8.2"}, "run", "install", "8.2"); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if !strings.Contains(e.calls(), "phpdismod -v 8.2 -s fpm curl") {
		t.Fatalf("liste non appliquée à la nouvelle version :\n%s", e.calls())
	}
}

// TestPHPScriptWaitsForAptLock : apt-get update relancé tant qu'une autre opération d'apt tient
// le verrou des listes (G-096), 600 s au plus ; au-delà, échec expliqué et rien d'installé.
func TestPHPScriptWaitsForAptLock(t *testing.T) {
	e := newPHPEnv(t, "8.4")
	if out, err := e.run(t, []string{"STUB_APT_LOCKED=2"}, "run", "install", "8.2"); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	calls := e.calls()
	if n := strings.Count(calls, "apt-get update -q"); n != 3 || strings.Count(calls, "sleep 10") != 2 || !strings.Contains(calls, "apt-get install") {
		t.Errorf("%d « apt-get update », 3 attendus (2 refus) :\n%s", n, calls)
	}
	if st := e.state(t); !strings.Contains(st, "status=success") {
		t.Errorf("état : %s", st)
	}
	e = newPHPEnv(t, "8.4")
	if _, err := e.run(t, []string{"STUB_APT_LOCKED=1000"}, "run", "install", "8.2"); err == nil {
		t.Fatal("verrou jamais libéré : succès")
	}
	if st := e.state(t); !strings.Contains(st, "message=mise à jour de la liste des paquets impossible (apt-get update)") ||
		strings.Count(e.calls(), "sleep 10") != 60 || strings.Contains(e.calls(), "apt-get install") {
		t.Errorf("état : %s ; %d attentes", st, strings.Count(e.calls(), "sleep 10"))
	}
}

// Pool « www » des paquets PHP-FPM (G-134) : son compte, www-data, est aussi celui du nginx de
// la distribution, membre du groupe de chaque site. Il est gardé (PHP-FPM ne démarre pas sans
// pool) mais sous le compte nobody, avec un socket fermé ; les pools des sites ne sont pas
// touchés ; PHP-FPM n'est redémarré que si le fichier a changé et que le service tourne.
func TestPHPScriptDefaultPool(t *testing.T) {
	e := newPHPEnv(t, "8.3", "8.4")
	os.MkdirAll(filepath.Join(e.root, "run/systemd/system"), 0o755)
	pool := func(v, name string) string { return filepath.Join(e.root, "etc/php", v, "fpm/pool.d", name) }
	// 8.3 : fichier du paquet (clés actives et commentées) ; 8.4 : sans les clés du socket.
	os.WriteFile(pool("8.3", "www.conf"), []byte("; pool du paquet\n[www]\nuser = www-data\ngroup = www-data\nlisten = /run/php/php8.3-fpm.sock\nlisten.owner = www-data\nlisten.group = www-data\n;listen.mode = 0660\npm = dynamic\n"), 0o644)
	os.WriteFile(pool("8.4", "www.conf"), []byte("[www]\nuser = www-data\ngroup = www-data\nlisten = /run/php/php8.4-fpm.sock\npm = dynamic\n"), 0o644)
	site := "[www.example.com]\nlisten.owner = www-data\nlisten.group = www-data\nlisten.mode = 0660\nuser = example\ngroup = example\n"
	os.WriteFile(pool("8.3", "www.example.com.conf"), []byte(site), 0o644)

	out, err := e.run(t, []string{"STUB_ACTIVE=1"}, "default-pool")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	want83 := "; pool du paquet\n[www]\nuser = nobody\ngroup = nogroup\nlisten = /run/php/php8.3-fpm.sock\nlisten.owner = root\nlisten.group = root\nlisten.mode = 0600\npm = dynamic\n"
	if got, _ := os.ReadFile(pool("8.3", "www.conf")); string(got) != want83 {
		t.Errorf("www.conf de PHP 8.3 :\n%s", got)
	}
	got84, _ := os.ReadFile(pool("8.4", "www.conf"))
	for _, want := range []string{"\nuser = nobody\n", "\ngroup = nogroup\n", "\nlisten.owner = root\n", "\nlisten.group = root\n", "\nlisten.mode = 0600\n", "\nlisten = /run/php/php8.4-fpm.sock\n"} {
		if !strings.Contains(string(got84), want) {
			t.Errorf("www.conf de PHP 8.4 : %q absent\n%s", want, got84)
		}
	}
	if strings.Contains(string(got84), "www-data") {
		t.Errorf("www.conf de PHP 8.4 : compte www-data encore présent\n%s", got84)
	}
	if got, _ := os.ReadFile(pool("8.3", "www.example.com.conf")); string(got) != site {
		t.Errorf("pool d'un site modifié :\n%s", got)
	}
	calls := e.calls()
	if !strings.Contains(calls, "systemctl restart php8.3-fpm") || !strings.Contains(calls, "systemctl restart php8.4-fpm") {
		t.Errorf("PHP-FPM non redémarré après le changement :\n%s", calls)
	}
	// Second passage : rien ne change, rien n'est redémarré.
	os.Remove(e.log)
	if out, err := e.run(t, []string{"STUB_ACTIVE=1"}, "default-pool"); err != nil || strings.Contains(out, "pool") {
		t.Errorf("second passage : %v %q", err, out)
	}
	if strings.Contains(e.calls(), "restart") {
		t.Errorf("second passage : PHP-FPM redémarré sans changement :\n%s", e.calls())
	}
	if got, _ := os.ReadFile(pool("8.3", "www.conf")); string(got) != want83 {
		t.Errorf("second passage : www.conf réécrit :\n%s", got)
	}
	// Installation d'une version : pool rendu sans effet avant le démarrage de PHP-FPM, et
	// w3panel-setup applique le réglage aux versions déjà installées (TestSetupSyncsNginxModules).
	script := read(t, "libexec/w3panel-php")
	install := script[strings.Index(script, "\ninstall)\n"):]
	if i, k, j := strings.Index(install, "secure_default_pools\n"), strings.Index(install, "secure_opcache\n"), strings.Index(install, `systemctl enable --now "php$version-fpm"`); i < 0 || k < 0 || j < 0 || i > j || k > j {
		t.Error("installation d'une version : pool « www » ou OPcache non traité avant le démarrage de PHP-FPM")
	}
	if !strings.Contains(read(t, "w3panel-setup"), `"$php_helper" default-pool`) {
		t.Error("w3panel-setup : w3panel-php default-pool non lancé")
	}
}

// AG-04 (G-200) : OPcache cloisonné entre les sites. Chaque version installée reçoit
// conf.d/99-w3panel.ini (validate_permission, validate_root, restrict_api) ; un fichier
// différent ou un lien est remplacé ; PHP-FPM n'est redémarré qu'une fois par version, même
// quand le pool « www » change aussi ; second passage : rien. Installation d'une version : fichier
// posé, sans redémarrage (démarrée ensuite).
func TestPHPScriptOPcacheIsolation(t *testing.T) {
	e := newPHPEnv(t, "8.3", "8.4")
	os.MkdirAll(filepath.Join(e.root, "run/systemd/system"), 0o755)
	ini := func(v string) string { return filepath.Join(e.root, "etc/php", v, "fpm/conf.d/99-w3panel.ini") }
	os.WriteFile(filepath.Join(e.root, "etc/php/8.3/fpm/pool.d/www.conf"), []byte("[www]\nuser = www-data\n"), 0o644)
	os.WriteFile(filepath.Join(e.root, "etc/php/8.4/fpm/pool.d/www.conf"), []byte("[www]\nuser = nobody\ngroup = nogroup\nlisten.owner = root\nlisten.group = root\nlisten.mode = 0600\n"), 0o644)
	os.MkdirAll(filepath.Dir(ini("8.4")), 0o755)
	os.Symlink("/etc/passwd", ini("8.4"))
	out, err := e.run(t, []string{"STUB_ACTIVE=1", "STUB_UNITS=w3panel-php-fpm@8.4-b.example.com.service"}, "default-pool")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	// G-291 : le maître de chaque site lit OPcache à son rechargement.
	if !strings.Contains(e.calls(), "systemctl reload -- w3panel-php-fpm@8.4-b.example.com.service") {
		t.Errorf("service PHP-FPM du site non rechargé :\n%s", e.calls())
	}
	for _, v := range []string{"8.3", "8.4"} {
		fi, err := os.Lstat(ini(v))
		got, _ := os.ReadFile(ini(v))
		if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o644 {
			t.Fatalf("%s : %v %v", v, fi, err)
		}
		for _, want := range []string{"\nopcache.validate_permission = 1\n", "\nopcache.validate_root = 1\n", "\nopcache.restrict_api = /nonexistent\n"} {
			if !strings.Contains(string(got), want) {
				t.Errorf("PHP %s : %q absent\n%s", v, want, got)
			}
		}
	}
	if c := e.calls(); strings.Count(c, "systemctl restart php8.3-fpm") != 1 || strings.Count(c, "systemctl restart php8.4-fpm") != 1 {
		t.Errorf("un redémarrage par version attendu :\n%s", c)
	}
	os.Remove(e.log)
	if out, err := e.run(t, []string{"STUB_ACTIVE=1"}, "default-pool"); err != nil || strings.Contains(out, "OPcache") || strings.Contains(e.calls(), "restart") {
		t.Errorf("second passage : %v %q\n%s", err, out, e.calls())
	}
	// Installation d'une version : fichier posé, aucun redémarrage (démarrage ensuite).
	e = newPHPEnv(t, "8.4")
	if out, err := e.run(t, []string{"STUB_APT_CREATE=8.2", "STUB_ACTIVE=1"}, "run", "install", "8.2"); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if _, err := os.Stat(filepath.Join(e.root, "etc/php/8.2/fpm/conf.d/99-w3panel.ini")); err != nil {
		t.Errorf("installation : fichier absent : %v", err)
	}
	if strings.Contains(e.calls(), "systemctl restart") {
		t.Errorf("installation : redémarrage :\n%s", e.calls())
	}
}
