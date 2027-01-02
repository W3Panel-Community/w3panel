package packaging

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// w3panel-postgresql (G-064) : arguments refusés, lancement en tâche de fond (systemd-run),
// refus si une installation tourne ou si le serveur est déjà enregistré, installation complète
// (dépôt, paquets, php-pgsql par version, service, rôle, enregistrement, rechargements),
// relance sans effet, échecs signalés ; sur un faux système de fichiers avec des commandes
// simulées (chaque appel est noté dans $STUB_LOG).
type pgEnv struct {
	root, bin, log string
}

func newPGEnv(t *testing.T, phpVersions ...string) *pgEnv {
	t.Helper()
	e := &pgEnv{root: t.TempDir(), bin: t.TempDir()}
	e.log = filepath.Join(e.bin, "calls.log")
	stubs := map[string]string{
		// apt-cache show : paquet publié sauf ceux listés dans $STUB_MISSING.
		"apt-cache":   `for m in $STUB_MISSING; do [ "$2" = "$m" ] && exit 100; done; exit 0`,
		"apt-get":     `if [ "$1" = update ] && [ -n "$STUB_APT_LOCKED" ]; then n=$(cat "$W3PANEL_TEST_ROOT/.apt-locked" 2>/dev/null || echo 0); if [ "$n" -lt "$STUB_APT_LOCKED" ]; then echo $((n + 1)) > "$W3PANEL_TEST_ROOT/.apt-locked"; echo "E: Could not get lock /var/lib/apt/lists/lock. It is held by process 4242 (unattended-upgr)" >&2; exit 100; fi; fi; [ "$1" != install ] || [ -z "$STUB_APT_FAIL" ]`,
		"w3panel":     `:`,
		"systemctl":   `case "$1 $2 $3" in "is-active --quiet $UNIT_ACTIVE") exit 0 ;; "is-active --quiet "*) exit 3 ;; esac; exit 0`,
		"systemd-run": `:`,
		// STUB_APT_LOCKED=n : les n premiers « apt-get update » trouvent le verrou des listes pris
		// (mises à jour automatiques, G-096) ; sleep sans attente.
		"sleep": `:`,
		// runuser : SQL de psql et mot de passe de register-server gardés pour contrôle ;
		// --check réussit si $STUB_REGISTERED.
		"runuser": `case " $* " in
  *" psql "*) cat > "$W3PANEL_TEST_ROOT/.psql-sql" ;;
  *" register-server "*"--check"*) [ -n "$STUB_REGISTERED" ] ;;
  *" register-server "*) cat > "$W3PANEL_TEST_ROOT/.registered-password"; [ -z "$STUB_REGISTER_FAIL" ] ;;
esac`,
	}
	for name, body := range stubs {
		os.WriteFile(filepath.Join(e.bin, name), []byte("#!/bin/bash\necho \""+name+" $*\" >> \"$STUB_LOG\"\n"+body+"\n"), 0o755)
	}
	for _, v := range phpVersions {
		os.MkdirAll(filepath.Join(e.root, "etc/php", v, "fpm"), 0o755)
	}
	return e
}

// installServer : binaire du serveur PostgreSQL présent sur la fausse machine.
func (e *pgEnv) installServer(t *testing.T) {
	t.Helper()
	p := filepath.Join(e.root, "usr/lib/postgresql/18/bin/postgres")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func (e *pgEnv) run(t *testing.T, env []string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("bash", append([]string{"libexec/w3panel-postgresql"}, args...)...)
	cmd.Env = append(os.Environ(), "W3PANEL_TEST_ROOT="+e.root, "W3PANEL_TEST_BIN="+e.bin, "STUB_LOG="+e.log)
	cmd.Env = append(cmd.Env, env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (e *pgEnv) file(name string) string {
	b, _ := os.ReadFile(filepath.Join(e.root, name))
	return string(b)
}

func (e *pgEnv) state() string { return e.file("var/lib/w3panel/postgresql/state") }

func (e *pgEnv) calls() string {
	b, _ := os.ReadFile(e.log)
	return string(b)
}

func TestPGScriptRejectsBadArguments(t *testing.T) {
	e := newPGEnv(t, "8.4")
	for _, args := range [][]string{{}, {"status", "x"}, {"start"}, {"start", "remove"}, {"run", "purge"}, {"start", "install", "x"},
		{"install"}, {"start", "install;id"}, {"remove"}, {"client"}, {"start", "client", "x"}, {"run", "clients"}} {
		if out, err := e.run(t, nil, args...); exitCode(err) != 2 {
			t.Errorf("%q : code %d %s", args, exitCode(err), out)
		}
	}
	if c := e.calls(); c != "" {
		t.Errorf("commandes lancées : %s", c)
	}
}

func TestPGScriptStart(t *testing.T) {
	e := newPGEnv(t, "8.4")
	if out, err := e.run(t, nil, "start", "install"); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if !strings.Contains(e.calls(), "systemd-run --unit=w3panel-postgresql --description=W3Panel : PostgreSQL 18 (install) --collect --quiet /usr/lib/w3panel/libexec/w3panel-postgresql run install") {
		t.Errorf("systemd-run : %s", e.calls())
	}
	if st := e.state(); !strings.Contains(st, "action=install\nversion=18\nstatus=running\n") {
		t.Errorf("état : %s", st)
	}
	if out, _ := e.run(t, []string{"UNIT_ACTIVE=w3panel-postgresql.service"}, "status"); !strings.Contains(out, "status=running") || !strings.Contains(out, "\n--\n") {
		t.Errorf("status : %s", out)
	}
	// ARC-08 (audit du 3 déc. 2026) : unité arrêtée (serveur redémarré pendant l'opération) :
	// l'état « running » est lu comme un échec, pour que le panneau ne l'affiche plus en cours.
	if out, _ := e.run(t, nil, "status"); !strings.Contains(out, "status=failed\n") || strings.Contains(out, "status=running") ||
		!strings.Contains(out, "message=opération interrompue") || !strings.Contains(out, "\n--\n") {
		t.Errorf("status d'une opération interrompue : %s", out)
	}
	if out, err := e.run(t, []string{"UNIT_ACTIVE=w3panel-postgresql.service"}, "start", "install"); exitCode(err) != 3 {
		t.Errorf("installation concurrente : %d %s", exitCode(err), out)
	}
	e.installServer(t)
	if out, err := e.run(t, []string{"STUB_REGISTERED=1"}, "start", "install"); exitCode(err) != 4 {
		t.Errorf("serveur déjà enregistré : %d %s", exitCode(err), out)
	}
	if n := strings.Count(e.calls(), "systemd-run"); n != 1 {
		t.Errorf("%d lancements", n)
	}
}

func TestPGScriptInstall(t *testing.T) {
	e := newPGEnv(t, "8.4", "8.3")
	if out, err := e.run(t, []string{"STUB_MISSING=php8.3-pgsql", "UNIT_ACTIVE=php8.4-fpm"}, "run", "install"); err != nil {
		t.Fatalf("%v %s %s", err, out, e.file("var/lib/w3panel/postgresql/log"))
	}
	calls := e.calls()
	inOrder(t, calls, "w3panel repos setup --with-postgresql", "apt-get update -q", "apt-cache show postgresql-18",
		"apt-get install -y -q --no-install-recommends -o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold postgresql-18 postgresql-client-18 php8.4-pgsql\n",
		"systemctl enable postgresql", "systemctl start postgresql", "runuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1 -d postgres",
		"runuser -u wpanel -- w3panel --config /etc/w3panel/config.toml db register-server --engine postgresql --host 127.0.0.1 --port 5432 --user w3panel --update",
		"systemctl reload php8.4-fpm")
	if strings.Contains(calls, "reload php8.3-fpm") || strings.Contains(calls, "restart w3panel-adminer") {
		t.Errorf("service arrêté rechargé : %s", calls)
	}
	password := strings.TrimSpace(e.file(".registered-password"))
	if !regexp.MustCompile(`^[0-9a-f]{48}$`).MatchString(password) {
		t.Fatalf("mot de passe : %q", password)
	}
	sqlText := e.file(".psql-sql")
	for _, want := range []string{"CREATE ROLE w3panel;", "ALTER ROLE w3panel WITH LOGIN CREATEDB CREATEROLE NOSUPERUSER PASSWORD '" + password + "';",
		"REVOKE CONNECT ON DATABASE template1 FROM PUBLIC;", "REVOKE CONNECT ON DATABASE postgres FROM PUBLIC;", "GRANT CONNECT ON DATABASE postgres TO w3panel;"} {
		if !strings.Contains(sqlText, want) {
			t.Errorf("SQL : %q absent\n%s", want, sqlText)
		}
	}
	if strings.Contains(calls, password) || strings.Contains(e.file("var/lib/w3panel/postgresql/log"), password) {
		t.Error("mot de passe en argument ou dans le journal")
	}
	if st := e.state(); !strings.Contains(st, "status=success") {
		t.Errorf("état : %s", st)
	}
	log := e.file("var/lib/w3panel/postgresql/log")
	for _, want := range []string{"php8.3-pgsql non publié", "PostgreSQL 18 installé."} {
		if !strings.Contains(log, want) {
			t.Errorf("journal : %q absent\n%s", want, log)
		}
	}
}

func TestPGScriptRerunAndFailures(t *testing.T) {
	// Serveur déjà enregistré : rien d'installé, succès.
	e := newPGEnv(t, "8.4")
	e.installServer(t)
	if out, err := e.run(t, []string{"STUB_REGISTERED=1"}, "run", "install"); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if c := e.calls(); strings.Contains(c, "apt-get") || strings.Contains(c, "psql") || !strings.Contains(e.state(), "status=success") {
		t.Errorf("relance : %s %s", c, e.state())
	}
	// G-384 : enregistré dans une base remise sur une machine neuve, mais pas installé :
	// installé, et l'enregistrement repris (--update).
	e = newPGEnv(t, "8.4")
	if out, err := e.run(t, []string{"STUB_REGISTERED=1"}, "run", "install"); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if c := e.calls(); !strings.Contains(c, "apt-get install") || !strings.Contains(c, "--user w3panel --update") {
		t.Errorf("serveur enregistré mais absent non installé : %s", c)
	}

	cases := []struct {
		env     []string
		message string
		absent  string // appel qui ne doit pas avoir lieu
	}{
		{[]string{"STUB_MISSING=postgresql-18"}, "message=PostgreSQL 18 n'est pas publié pour ce système", "apt-get install"},
		{[]string{"STUB_APT_FAIL=1"}, "message=installation des paquets impossible (apt-get install)", "psql"},
		{[]string{"STUB_REGISTER_FAIL=1"}, "message=enregistrement du serveur dans le panneau impossible", "reload"},
	}
	for _, c := range cases {
		e := newPGEnv(t, "8.4")
		if _, err := e.run(t, c.env, "run", "install"); err == nil {
			t.Errorf("%v : succès", c.env)
			continue
		}
		if st := e.state(); !strings.Contains(st, "status=failed") || !strings.Contains(st, c.message) {
			t.Errorf("%v : état %s", c.env, st)
		}
		if strings.Contains(e.calls(), c.absent) {
			t.Errorf("%v : %q lancé après l'échec", c.env, c.absent)
		}
	}
}

// clientReady : outils PostgreSQL présents (psql, pg_dump, pgsql pour chaque PHP-FPM).
func (e *pgEnv) clientReady(t *testing.T, versions ...string) {
	t.Helper()
	os.MkdirAll(filepath.Join(e.root, "usr/bin"), 0o755)
	for _, tool := range []string{"psql", "pg_dump"} {
		os.WriteFile(filepath.Join(e.root, "usr/bin", tool), []byte("#!/bin/true\n"), 0o755)
	}
	for _, v := range versions {
		os.MkdirAll(filepath.Join(e.root, "etc/php", v, "mods-available"), 0o755)
		os.WriteFile(filepath.Join(e.root, "etc/php", v, "mods-available/pgsql.ini"), nil, 0o644)
	}
}

// Outils seuls pour un serveur distant (G-065) : client et php-pgsql, sans serveur, sans rôle,
// sans enregistrement ; refus au lancement s'ils sont déjà là ; relance sans effet.
func TestPGScriptClient(t *testing.T) {
	e := newPGEnv(t, "8.4", "8.3")
	if out, err := e.run(t, nil, "start", "client"); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if !strings.Contains(e.calls(), "--description=W3Panel : PostgreSQL 18 (client) --collect --quiet /usr/lib/w3panel/libexec/w3panel-postgresql run client") ||
		!strings.Contains(e.state(), "action=client\nversion=18\nstatus=running\n") {
		t.Errorf("lancement : %s %s", e.calls(), e.state())
	}

	e = newPGEnv(t, "8.4", "8.3")
	if out, err := e.run(t, []string{"UNIT_ACTIVE=php8.4-fpm"}, "run", "client"); err != nil {
		t.Fatalf("%v %s %s", err, out, e.file("var/lib/w3panel/postgresql/log"))
	}
	calls := e.calls()
	inOrder(t, calls, "w3panel repos setup --with-postgresql", "apt-cache show postgresql-client-18",
		"apt-get install -y -q --no-install-recommends -o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold postgresql-client-18 php8.3-pgsql php8.4-pgsql\n",
		"systemctl reload php8.4-fpm")
	for _, absent := range []string{"postgresql-18 ", "systemctl enable postgresql", "systemctl start postgresql", " psql ", "register-server --engine postgresql --host"} {
		if strings.Contains(calls, absent) {
			t.Errorf("%q lancé pour les outils seuls : %s", absent, calls)
		}
	}
	if st := e.state(); !strings.Contains(st, "action=client") || !strings.Contains(st, "status=success") {
		t.Errorf("état : %s", st)
	}
	if !strings.Contains(e.file("var/lib/w3panel/postgresql/log"), "Outils PostgreSQL 18 installés.") {
		t.Error("fin absente du journal")
	}

	// Outils déjà là : refus au lancement (code 4), rien à faire à l'exécution.
	e = newPGEnv(t, "8.4")
	e.clientReady(t, "8.4")
	if out, err := e.run(t, nil, "start", "client"); exitCode(err) != 4 {
		t.Errorf("outils présents : %d %s", exitCode(err), out)
	}
	if out, err := e.run(t, nil, "run", "client"); err != nil || strings.Contains(e.calls(), "apt-get") {
		t.Errorf("relance : %v %s %s", err, out, e.calls())
	}
	// Une version de PHP sans pgsql suffit à relancer l'installation.
	os.MkdirAll(filepath.Join(e.root, "etc/php/8.5/fpm"), 0o755)
	if out, err := e.run(t, nil, "start", "client"); err != nil {
		t.Errorf("pgsql absent de PHP 8.5 : %v %s", err, out)
	}
}

// TestPGScriptWaitsForAptLock : apt-get update relancé tant qu'une autre opération d'apt tient
// le verrou des listes (G-096) ; installation menée à son terme ensuite.
func TestPGScriptWaitsForAptLock(t *testing.T) {
	e := newPGEnv(t, "8.4")
	if out, err := e.run(t, []string{"STUB_APT_LOCKED=2", "UNIT_ACTIVE=php8.4-fpm"}, "run", "install"); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	calls := e.calls()
	if n := strings.Count(calls, "apt-get update -q"); n != 3 || strings.Count(calls, "sleep 10") != 2 {
		t.Errorf("%d « apt-get update », 3 attendus (2 refus) :\n%s", n, calls)
	}
	inOrder(t, calls, "sleep 10", "sleep 10", "apt-get update -q", "apt-get install", "systemctl start postgresql")
}

// G-219 (LP-AUDIT-001) : « w3panel-postgresql hba » ferme l'authentification peer du socket
// local pour les rôles autres que postgres, dans chaque instance, garde l'ancien fichier à côté
// et recharge PostgreSQL une fois ; relancée ou sans PostgreSQL local : rien. L'installation
// applique la même règle après le démarrage du service.
func TestPGScriptHardensPeerAuthentication(t *testing.T) {
	const debian = `# Database administrative login by Unix domain socket
local   all             postgres                                peer

# TYPE  DATABASE        USER            ADDRESS                 METHOD
# "local" is for Unix domain socket connections only
local   all             all                                     peer
# IPv4 local connections:
host    all             all             127.0.0.1/32            scram-sha-256
local   replication     all                                     peer
`
	e := newPGEnv(t)
	hba := "etc/postgresql/18/main/pg_hba.conf"
	other := "etc/postgresql/17/main/pg_hba.conf"
	for _, f := range []string{hba, other} {
		os.MkdirAll(filepath.Dir(filepath.Join(e.root, f)), 0o755)
		os.WriteFile(filepath.Join(e.root, f), []byte(debian), 0o640)
	}
	if out, err := e.run(t, nil, "hba"); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	for _, f := range []string{hba, other} {
		got := e.file(f)
		if !strings.Contains(got, "local   all             all                                     scram-sha-256\n") ||
			!strings.Contains(got, "local   all             postgres                                peer\n") ||
			!strings.Contains(got, "local   replication     all                                     peer\n") ||
			strings.Count(got, "\n") != strings.Count(debian, "\n") || e.file(f+".w3panel-avant") != debian {
			t.Fatalf("%s :\n%s", f, got)
		}
	}
	if n := strings.Count(e.calls(), "systemctl reload postgresql"); n != 1 {
		t.Fatalf("rechargements de PostgreSQL : %d\n%s", n, e.calls())
	}
	// Relancée : fichiers à jour, aucun rechargement de plus.
	if out, err := e.run(t, nil, "hba"); err != nil || strings.Count(e.calls(), "systemctl reload postgresql") != 1 {
		t.Fatalf("seconde passe : %v %s", err, out)
	}
	// SEC2-17 : copie et modification sous le compte postgres, à qui le dossier appartient.
	script := read(t, "libexec/w3panel-postgresql")
	for _, want := range []string{`as_postgres() { if [[ -n $R ]]; then "$@"; else runuser -u postgres -- "$@"; fi; }`,
		`as_postgres cp -p -- "$f" "$f.w3panel-avant"`, `as_postgres sed -E -i `} {
		if !strings.Contains(script, want) {
			t.Errorf("harden_hba : %q absent", want)
		}
	}
	// Fichier que le compte postgres ne peut pas modifier : signalé, code 1, laissé tel quel.
	if os.Getuid() != 0 {
		kept := newPGEnv(t)
		dir := filepath.Dir(filepath.Join(kept.root, hba))
		os.MkdirAll(dir, 0o755)
		os.WriteFile(filepath.Join(kept.root, hba), []byte(debian), 0o640)
		os.Chmod(dir, 0o555)
		out, err := kept.run(t, nil, "hba")
		os.Chmod(dir, 0o755)
		if err == nil || !strings.Contains(out, "non modifié") || kept.file(hba) != debian || strings.Contains(kept.calls(), "systemctl reload") {
			t.Errorf("fichier non modifiable : %v %s", err, out)
		}
	}
	// Sans PostgreSQL local : rien, code 0.
	bare := newPGEnv(t)
	if out, err := bare.run(t, nil, "hba"); err != nil || strings.Contains(bare.calls(), "systemctl") {
		t.Fatalf("sans PostgreSQL : %v %s %s", err, out, bare.calls())
	}
	// Installation : même règle après le démarrage du service, avant le rôle du panneau.
	inst := newPGEnv(t, "8.4")
	os.MkdirAll(filepath.Dir(filepath.Join(inst.root, hba)), 0o755)
	os.WriteFile(filepath.Join(inst.root, hba), []byte(debian), 0o640)
	if out, err := inst.run(t, nil, "run", "install"); err != nil {
		t.Fatalf("%v %s %s", err, out, inst.file("var/lib/w3panel/postgresql/log"))
	}
	inOrder(t, inst.calls(), "systemctl start postgresql", "systemctl reload postgresql", "runuser -u postgres -- psql")
	if !strings.Contains(inst.file(hba), "all                                     scram-sha-256\n") {
		t.Fatalf("pg_hba.conf après installation :\n%s", inst.file(hba))
	}
	// w3panel-setup lance la commande à chaque mise à jour.
	if !strings.Contains(read(t, "w3panel-setup"), `"$R/usr/lib/w3panel/libexec/w3panel-postgresql" hba`) {
		t.Error("pg_hba.conf des serveurs installés pas durci à la mise à jour")
	}
}

// SYS-01 (G-368) : w3panel-pg-export exportait PGPASSWORD, mot de passe de l'administrateur
// du serveur PostgreSQL. Le tee lancé sous le compte du site en héritait, et le site le lisait
// dans /proc/<pid>/environ. Le lancement du dump est joué avec un pg_dump, un runuser et un tee
// simulés (le vrai env) : pg_dump reçoit le mot de passe et le mode TLS, le tee aucune variable
// de libpq ; w3panel-db-export lance aussi son tee dans un environnement vide.
func TestDumpScriptsKeepPasswordFromSiteAccount(t *testing.T) {
	script := read(t, "libexec/w3panel-pg-export")
	i := strings.Index(script, "# --- lancement du dump ---")
	if i < 0 {
		t.Fatal("lancement du dump introuvable")
	}
	if regexp.MustCompile(`(?m)^\s*export\s+PG`).MatchString(script) {
		t.Error("w3panel-pg-export exporte encore une variable de libpq")
	}
	for _, ca := range []string{"", "-----BEGIN CERTIFICATE-----"} {
		out, bin := t.TempDir(), t.TempDir()
		// Chemins écrits en dur : le tee part d'un environnement vide.
		stubs := map[string]string{
			"pg_dump": `env > "` + out + `/pg_dump.env"; echo "-- dump"`,
			"runuser": `while [ "$1" != -- ]; do shift; done; shift; exec "$@"`,
			"tee":     `env > "` + out + `/tee.env"; cat > "$2"`,
		}
		for name, body := range stubs {
			os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/bash\n"+body+"\n"), 0o755)
		}
		tail := script[i:]
		for from, to := range map[string]string{"/usr/bin/pg_dump ": bin + "/pg_dump ", "/usr/sbin/runuser ": bin + "/runuser ", "as_site /usr/bin/tee ": "as_site " + bin + "/tee "} {
			if !strings.Contains(tail, from) {
				t.Fatalf("%q absent du lancement du dump", from)
			}
			tail = strings.ReplaceAll(tail, from, to)
		}
		probe := "set -o pipefail\ndb=shop host=127.0.0.1 port=5432 dbuser=w3panel password='s3cret-admin' user=shop file=" + out + "/dump.sql pack=(/usr/bin/cat)\nca='" + ca + "'\n" + tail
		cmd := exec.Command("bash", "-c", probe)
		cmd.Env = append(os.Environ(), "PGPASSWORD=hérité")
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("ca=%q : %v %s", ca, err, b)
		}
		read := func(name string) string { b, _ := os.ReadFile(filepath.Join(out, name)); return string(b) }
		if dump := read("dump.sql"); dump != "-- dump\n" {
			t.Errorf("ca=%q : dump %q", ca, dump)
		}
		pg := read("pg_dump.env")
		mode := "PGSSLMODE=disable"
		if ca != "" {
			mode = "PGSSLMODE=verify-full"
		}
		for _, want := range []string{"PGPASSWORD=s3cret-admin\n", mode + "\n", "PGAPPNAME=w3panel-pg-export\n"} {
			if !strings.Contains(pg, want) {
				t.Errorf("ca=%q : pg_dump sans %q", ca, want)
			}
		}
		if tee := read("tee.env"); strings.Contains(tee, "s3cret") || strings.Contains(tee, "PG") {
			t.Errorf("ca=%q : le tee du compte du site reçoit des variables de libpq :\n%s", ca, tee)
		}
	}
	for _, s := range []string{"libexec/w3panel-pg-export", "libexec/w3panel-db-export"} {
		if body := read(t, s); !strings.Contains(body, `as_site() { /usr/sbin/runuser -u "$user" -- /usr/bin/env -i "$@"; }`) || !strings.Contains(body, `| as_site /usr/bin/tee -- "$part"`) {
			t.Errorf("%s : tee lancé sans environnement vide", s)
		}
	}
}

// OPS-05 (G-373) : le dump est écrit dans <fichier>.part et renommé seulement si toute la chaîne
// a réussi. Dump, compression ou écriture en échec : ni fichier final ni .part, et un fichier
// existant du même nom (export manuel) est gardé ; dump réussi : fichier final seul. Lancement
// joué avec un programme de dump, un runuser et un tee simulés, mv et rm réels.
func TestDumpScriptsWriteOnlyCompleteFiles(t *testing.T) {
	for _, sc := range []struct{ script, prog string }{{"libexec/w3panel-db-export", "mysqldump"}, {"libexec/w3panel-pg-export", "pg_dump"}} {
		script := read(t, sc.script)
		i := strings.Index(script, "# --- lancement du dump ---")
		if i < 0 {
			t.Fatalf("%s : lancement du dump introuvable", sc.script)
		}
		cases := []struct {
			name, dump, tee string
			ok              bool
			msg             string
		}{
			{"réussi", `echo "-- dump complet"`, `cat > "$2"`, true, ""},
			{"dump coupé", `echo "-- début"; exit 2`, `cat > "$2"`, false, "aucun fichier écrit"},
			{"écriture refusée (quota)", `echo "-- dump complet"`, `head -c 3 > "$2"; exit 1`, false, "aucun fichier écrit"},
		}
		if sc.prog == "mysqldump" {
			// Décision A2 : vue cassée (1356) seule, dump allé jusqu'au bout : fichier gardé, échec
			// signalé ; connexion perdue, ou dump sans sa dernière ligne : pas de fichier.
			view := `cat "@BIN@/view.err" >&2; `
			cases = append(cases,
				struct {
					name, dump, tee string
					ok              bool
					msg             string
				}{"vue cassée", view + `printf -- '-- dump complet\n-- Dump completed on 2026-12-03 23:19:18\n'; exit 2`, `cat > "$2"`, true, "vues cassées, non sauvegardées : vcassee"},
				struct {
					name, dump, tee string
					ok              bool
					msg             string
				}{"vue cassée et connexion perdue", view + `cat "@BIN@/lost.err" >&2; printf -- '-- dump complet\n-- Dump completed on 2026-12-03\n'; exit 2`, `cat > "$2"`, false, "aucun fichier écrit"},
				struct {
					name, dump, tee string
					ok              bool
					msg             string
				}{"vue cassée, dump inachevé", view + `printf -- '-- dump complet\n'; exit 2`, `cat > "$2"`, false, "aucun fichier écrit"},
			)
		}
		for _, c := range cases {
			out, bin := t.TempDir(), t.TempDir()
			file := filepath.Join(out, "shop_1.sql.gz")
			os.WriteFile(file, []byte("ancien\n"), 0o640)
			stubs := map[string]string{sc.prog: c.dump, "runuser": `while [ "$1" != -- ]; do shift; done; shift; exec "$@"`, "tee": c.tee}
			os.WriteFile(filepath.Join(bin, "view.err"), []byte("mysqldump: Couldn't execute 'SHOW FIELDS FROM `vcassee`': View 'shop.vcassee' references invalid table(s) or column(s) or function(s) or definer/invoker of view lack rights to use them (1356)\n"), 0o644)
			os.WriteFile(filepath.Join(bin, "lost.err"), []byte("mysqldump: Error 2013: Lost connection to server during query when dumping table `t` at row: 12\n"), 0o644)
			for name, body := range stubs {
				os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/bash\n"+strings.ReplaceAll(body, "@BIN@", bin)+"\n"), 0o755)
			}
			tail := script[i:]
			for from, to := range map[string]string{"/usr/bin/" + sc.prog + " ": bin + "/" + sc.prog + " ", "/usr/sbin/runuser ": bin + "/runuser ", "as_site /usr/bin/tee ": "as_site " + bin + "/tee "} {
				tail = strings.ReplaceAll(tail, from, to)
			}
			probe := "set -o pipefail\ndb=shop host=127.0.0.1 port=5432 dbuser=u password=p user=shop cfg='[client]' ca= file=" + file + " pack=(/usr/bin/cat)\n" + tail
			b, err := exec.Command("bash", "-c", probe).CombinedOutput()
			got, _ := os.ReadFile(file)
			_, partErr := os.Stat(file + ".part")
			if !os.IsNotExist(partErr) {
				t.Errorf("%s, %s : .part laissé", sc.script, c.name)
			}
			if c.ok {
				if (err != nil) != (c.msg != "") || !strings.HasPrefix(string(got), "-- dump complet\n") || !strings.Contains(string(b), c.msg) {
					t.Errorf("%s, %s : %v %s, fichier %q", sc.script, c.name, err, b, got)
				}
				continue
			}
			if err == nil || string(got) != "ancien\n" || !strings.Contains(string(b), c.msg) {
				t.Errorf("%s, %s : code %v, fichier %q, sortie %s", sc.script, c.name, err, got, b)
			}
		}
	}
}
