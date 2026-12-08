package packaging

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// G-292 : extensions PHP par version (todo_extensions-php.md). Installation et retrait d'un
// paquet phpX.Y-<nom> par w3panel-php, simulation d'apt d'abord ; liste des désactivations au
// format étendu (« 8.3 ftp », « * ftp », « ftp »).

func TestPHPExtScriptRejectsBadArguments(t *testing.T) {
	e := newPHPEnv(t, "8.4")
	for _, args := range [][]string{
		{"start", "ext-install", "8.4"}, {"start", "ext-install", "8.4", "Xdebug"}, {"start", "ext-install", "8.4", "../x"},
		{"start", "ext-install", "8.4", "x;id"}, {"start", "ext-install", "8.4", "fpm"}, {"start", "ext-install", "8.4", "cli"},
		{"start", "ext-remove", "8.4", "common"}, {"run", "ext-install", "8.4", "xdebug-dbgsym"}, {"start", "ext-install", "9.9", "xdebug"},
		{"start", "install", "8.4", "xdebug"}, {"start", "ext-purge", "8.4", "xdebug"}, {"start", "ext-install", "8.4", "xdebug", "x"},
		{"start", "ext-install", "8.4", "-x"}, {"start", "ext-install", "8.4", strings.Repeat("a", 32)},
	} {
		if out, err := e.run(t, nil, args...); exitCode(err) != 2 {
			t.Errorf("%q : code %d %s", args, exitCode(err), out)
		}
	}
	if c := e.calls(); c != "" {
		t.Errorf("commandes lancées : %s", c)
	}
}

func TestPHPExtScriptStart(t *testing.T) {
	e := newPHPEnv(t, "8.4")
	if out, err := e.run(t, nil, "start", "ext-install", "8.4", "xdebug"); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if !strings.Contains(e.calls(), "systemd-run --unit=w3panel-php --description=W3Panel : PHP 8.4 (ext-install xdebug) --collect --quiet /usr/lib/w3panel/libexec/w3panel-php run ext-install 8.4 xdebug") {
		t.Errorf("systemd-run : %s", e.calls())
	}
	if st := e.state(t); !strings.Contains(st, "action=ext-install\nversion=8.4\npackage=php8.4-xdebug\nstatus=running\n") {
		t.Errorf("état : %s", st)
	}
	if out, err := e.run(t, nil, "start", "ext-install", "8.2", "xdebug"); exitCode(err) != 1 {
		t.Errorf("version absente : code %d %s", exitCode(err), out)
	}
	// Une autre opération sur les paquets tourne : code 3, rien de lancé.
	for _, unit := range []string{"w3panel-php.service", "w3panel-apps.service", "w3panel-postgresql.service", "w3panel-clamav.service"} {
		os.Remove(e.log)
		out, err := e.run(t, []string{"STUB_ACTIVE_UNITS=" + unit}, "start", "ext-remove", "8.4", "xdebug")
		if exitCode(err) != 3 || strings.Contains(e.calls(), "systemd-run") {
			t.Errorf("%s actif : code %d %s", unit, exitCode(err), out)
		}
	}
}

func TestPHPExtScriptInstall(t *testing.T) {
	e := newPHPEnv(t, "8.3", "8.4")
	ini := func(v, path string) string { return filepath.Join(e.root, "etc/php", v, path) }
	// Modules posés par le paquet (son postinst les active partout).
	os.MkdirAll(ini("8.4", "fpm/conf.d"), 0o755)
	os.WriteFile(ini("8.4", "mods-available/xdebug.ini"), nil, 0o644)
	os.WriteFile(ini("8.4", "fpm/conf.d/20-xdebug.ini"), nil, 0o644)
	list := filepath.Join(e.root, "etc/w3panel/php-forbidden-extensions")
	os.MkdirAll(filepath.Dir(list), 0o755)
	os.WriteFile(list, []byte("8.4 xdebug\n8.3 curl\n"), 0o644)
	env := []string{"STUB_SIM=Inst php8.4-xdebug (3.4.0-1 Sury [amd64])\\nConf php8.4-xdebug (3.4.0-1 Sury [amd64])", "STUB_ACTIVE_UNITS=php8.4-fpm",
		"STUB_UNITS=w3panel-php-fpm@8.4-a.example.com.service w3panel-php-fpm@8.3-b.example.com.service"}
	out, err := e.run(t, env, "run", "ext-install", "8.4", "xdebug")
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	calls := e.calls()
	for _, want := range []string{"apt-get update -q", "apt-cache policy -- php8.4-xdebug", "apt-get -s -q install --no-install-recommends -- php8.4-xdebug",
		"--force-confold --no-remove -- php8.4-xdebug", "phpdismod -v 8.4 -s fpm xdebug", "systemctl reload php8.4-fpm",
		"systemctl reload -- w3panel-php-fpm@8.4-a.example.com.service"} {
		if !strings.Contains(calls, want) {
			t.Errorf("%q absent :\n%s", want, calls)
		}
	}
	if strings.Contains(calls, "8.3-b.example.com") || strings.Contains(calls, "-v 8.3") {
		t.Errorf("autre version touchée :\n%s", calls)
	}
	log, _ := os.ReadFile(filepath.Join(e.root, "var/lib/w3panel/php-versions/log"))
	if st := e.state(t); !strings.Contains(st, "package=php8.4-xdebug\nstatus=success") || !strings.Contains(string(log), "Paquets : php8.4-xdebug") {
		t.Errorf("état : %s\njournal : %s", st, log)
	}

	// Refus : déjà installé, non publié, simulation qui retire un paquet. Rien d'installé.
	for name, c := range map[string]struct {
		env  []string
		want string
	}{
		"déjà installé": {[]string{"STUB_INSTALLED=php8.4-xdebug"}, "message=php8.4-xdebug est déjà installé"},
		"non publié":    {[]string{"STUB_MISSING=php8.4-xdebug"}, "message=php8.4-xdebug n'est pas publié pour ce système"},
		"conflit": {[]string{"STUB_SIM=Remv php8.4-openswoole:amd64 [25.2.0]\\nInst php8.4-xdebug (3.4.0-1 Sury [amd64])"},
			"message=installation refusée : apt retirerait php8.4-openswoole"},
	} {
		os.Remove(e.log)
		if _, err := e.run(t, c.env, "run", "ext-install", "8.4", "xdebug"); err == nil {
			t.Errorf("%s : accepté", name)
		}
		if st := e.state(t); !strings.Contains(st, c.want) || !strings.Contains(st, "status=failed") {
			t.Errorf("%s : état %s", name, st)
		}
		if strings.Contains(e.calls(), "apt-get install") {
			t.Errorf("%s : installé quand même :\n%s", name, e.calls())
		}
	}
}

func TestPHPExtScriptRemove(t *testing.T) {
	e := newPHPEnv(t, "8.4")
	installed := "STUB_INSTALLED=php8.4-xdebug php8.4-mysql php8.4-opcache php8.4-pgsql"
	out, err := e.run(t, []string{installed, "STUB_SIM=Purg php8.4-xdebug [3.4.0-1]", "STUB_UNITS=w3panel-php-fpm@8.4-a.example.com.service"}, "run", "ext-remove", "8.4", "xdebug")
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	calls := e.calls()
	for _, want := range []string{"apt-get -s -q purge -- php8.4-xdebug", "--force-confold -- php8.4-xdebug", "systemctl reload -- w3panel-php-fpm@8.4-a.example.com.service"} {
		if !strings.Contains(calls, want) {
			t.Errorf("%q absent :\n%s", want, calls)
		}
	}
	if !strings.Contains(calls, "apt-get purge -y") || strings.Contains(calls, "apt-get update") {
		t.Errorf("retrait :\n%s", calls)
	}

	// pgsql protégée seulement quand PostgreSQL est servi (client psql présent).
	os.MkdirAll(filepath.Join(e.root, "usr/bin"), 0o755)
	os.WriteFile(filepath.Join(e.root, "usr/bin/psql"), []byte("#!/bin/true\n"), 0o755)
	for name, c := range map[string]struct {
		ext, sim, want string
		env            []string
	}{
		"dépendant":     {"xdebug", "Purg php8.4-xdebug [3.4.0-1]\\nPurg php8.4-autre [1.0]", "message=retrait refusé : apt retirerait aussi php8.4-autre", []string{installed}},
		"mysql":         {"mysql", "Purg php8.4-mysql [1]", "message=php8.4-mysql est nécessaire à W3Panel : retrait refusé", []string{installed}},
		"opcache":       {"opcache", "Purg php8.4-opcache [1]", "message=php8.4-opcache est nécessaire à W3Panel", []string{installed}},
		"pgsql servi":   {"pgsql", "Purg php8.4-pgsql [1]", "message=php8.4-pgsql est nécessaire à W3Panel", []string{installed}},
		"non installée": {"xdebug", "Purg php8.4-xdebug [1]", "message=php8.4-xdebug n'est pas installé", nil},
	} {
		os.Remove(e.log)
		if _, err := e.run(t, append(c.env, "STUB_SIM="+c.sim), "run", "ext-remove", "8.4", c.ext); err == nil {
			t.Errorf("%s : accepté", name)
		}
		if st := e.state(t); !strings.Contains(st, c.want) {
			t.Errorf("%s : état %s", name, st)
		}
		if strings.Contains(e.calls(), "apt-get purge") {
			t.Errorf("%s : retiré quand même :\n%s", name, e.calls())
		}
	}
	os.Remove(filepath.Join(e.root, "usr/bin/psql"))
	if out, err := e.run(t, []string{installed, "STUB_SIM=Purg php8.4-pgsql [1]"}, "run", "ext-remove", "8.4", "pgsql"); err != nil {
		t.Errorf("pgsql sans PostgreSQL : %v %s", err, out)
	}
}

// Liste au format étendu : portée par version ou « * » ; ancienne forme (nom seul) = toutes les
// versions ; lignes mal formées ignorées ; module retiré avec son paquet : ligne d'état oubliée.
func TestPHPExtScriptScopedList(t *testing.T) {
	e := newPHPEnv(t, "8.3", "8.4")
	ini := func(v, path string) string { return filepath.Join(e.root, "etc/php", v, path) }
	for _, v := range []string{"8.3", "8.4"} {
		os.MkdirAll(ini(v, "fpm/conf.d"), 0o755)
		for _, ext := range []string{"curl", "gd", "ftp"} {
			os.WriteFile(ini(v, "mods-available/"+ext+".ini"), nil, 0o644)
			os.WriteFile(ini(v, "fpm/conf.d/20-"+ext+".ini"), nil, 0o644)
		}
	}
	list := filepath.Join(e.root, "etc/w3panel/php-forbidden-extensions")
	os.MkdirAll(filepath.Dir(list), 0o755)
	os.WriteFile(list, []byte("# commentaire\n8.3 curl\n* gd\nftp extra\n8.x ftp\n8.4 mysqli\n"), 0o644)
	out, err := e.run(t, nil, "extensions")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	calls := e.calls()
	for _, want := range []string{"phpdismod -v 8.3 -s fpm curl", "phpdismod -v 8.3 -s fpm gd", "phpdismod -v 8.4 -s fpm gd"} {
		if !strings.Contains(calls, want) {
			t.Errorf("%q absent :\n%s", want, calls)
		}
	}
	if strings.Contains(calls, "-v 8.4 -s fpm curl") || strings.Contains(calls, " ftp") || strings.Contains(calls, "mysqli") {
		t.Errorf("portée ou ligne invalide non respectée :\n%s", calls)
	}
	for _, want := range []string{"ligne ignorée (format invalide) : ftp extra", "ligne ignorée (format invalide) : 8.x ftp", "extension protégée ignorée : mysqli"} {
		if !strings.Contains(out, want) {
			t.Errorf("%q absent : %s", want, out)
		}
	}

	// gd retirée de PHP 8.4 avec son paquet, puis quitte la liste : rien à réactiver en 8.4,
	// ligne d'état oubliée, aucune erreur ; réactivée en 8.3.
	os.Remove(ini("8.4", "mods-available/gd.ini"))
	os.WriteFile(list, []byte("8.3 curl\n"), 0o644)
	os.Remove(e.log)
	if out, err := e.run(t, nil, "extensions"); err != nil {
		t.Fatalf("module retiré : %v\n%s", err, out)
	}
	if c := e.calls(); !strings.Contains(c, "phpenmod -v 8.3 -s fpm gd") || strings.Contains(c, "phpenmod -v 8.4") {
		t.Errorf("réactivation :\n%s", c)
	}
	applied, _ := os.ReadFile(filepath.Join(e.root, "var/lib/w3panel/php-versions/extensions-disabled"))
	if string(applied) != "8.3 curl\n" {
		t.Errorf("fichier d'état : %q", applied)
	}
}
