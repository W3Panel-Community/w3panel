package rootop

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Contrôle des vhosts contre le vrai nginx (AE-7, lot 3). Le contrôle ne vaut que s'il lit le
// texte comme nginx : chaque écriture piégée ci-dessous cache, ou feint de cacher, un journal
// ou une inclusion visant un fichier témoin. « nginx -t » ouvre les journaux qu'il lit : s'il
// crée le témoin, la directive a été exécutée, et le contrôle doit l'avoir refusée. Aucune
// écriture ne doit passer le contrôle tout en étant exécutée par nginx.
//
// Sauté sans nginx (/usr/sbin/nginx). Joué avec nginx 1.22.1 (Debian 12) le 19 nov. 2026.
func TestVhostCheckAgainstNginx(t *testing.T) {
	const nginx = "/usr/sbin/nginx"
	if _, err := os.Stat(nginx); err != nil {
		t.Skip("nginx absent")
	}
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "tmp"), 0o755)
	marker, vhost, included := filepath.Join(dir, "temoin.log"), filepath.Join(dir, "vhost.conf"), filepath.Join(dir, "inclus.conf")
	main := "daemon off;\npid " + dir + "/nginx.pid;\nerror_log " + dir + "/error.log;\nevents {}\nhttp {\n  access_log off;\n" +
		"  client_body_temp_path " + dir + "/tmp/a; proxy_temp_path " + dir + "/tmp/b; fastcgi_temp_path " + dir + "/tmp/c;\n" +
		"  uwsgi_temp_path " + dir + "/tmp/d; scgi_temp_path " + dir + "/tmp/e;\n  include " + vhost + ";\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte(main), 0o644); err != nil {
		t.Fatal(err)
	}
	// Fichier inclus : un journal vers le témoin (ce qu'un « include » libre ferait lire).
	os.WriteFile(included, []byte("access_log "+marker+";\n"), 0o644)

	// M : fichier témoin ; I : fichier inclus. Chaque cas est le corps d'un bloc server, sauf
	// ceux qui commencent par « ^ », placés au niveau du fichier.
	cases := []string{
		// Formes directes et guillemets.
		`access_log M;`, `error_log M;`, `access_log M combined;`, `access_log M if=$arg_a;`, `access_log off; access_log M;`,
		`"access_log" M;`, `'access_log' M;`, `"error_log" M warn;`, `access_log "M";`, `access_log 'M';`, `"access_log" "M";`,
		"access_log\tM;", "access_log\rM;", "access_log\nM\n;", "access_log 'M'\n;", "access_log   M   ;",
		// Noms écrits autrement : nginx ne les reconnaît pas.
		`acc\ess_log M;`, `access\_log M;`, `ACCESS_LOG M;`, `Access_Log M;`, "access_log\u00a0M;", `\access_log M;`, `access_log\ M;`,
		// Guillemets et antislashs : le journal est-il dans la chaîne ou après elle ?
		`add_header X "a\"; access_log M; add_header Y "b";`,
		`add_header X "a\\"; access_log M; add_header Y "b";`,
		`add_header X 'a\'; access_log M; add_header Y 'b';`,
		`add_header X 'a\\'; access_log M; add_header Y 'b';`,
		`add_header X "a'; access_log M; add_header Y 'b";`,
		`add_header X 'a"'; access_log M; add_header Y "b'";`,
		`add_header X a"b; access_log M; add_header Y c"d;`,
		`add_header X a\"; access_log M;`,
		`add_header X a\\; access_log M;`,
		`add_header X "a\\\"; access_log M; add_header Y "b";`,
		// Commentaires.
		"add_header X a; # c\naccess_log M;", "add_header X a; # c access_log M;", `add_header X a#b; access_log M;`,
		"add_header X a;#\\\naccess_log M;", "# x\raccess_log M;\n", "add_header X \"a # b\"; access_log M;",
		"add_header X a; #\"\naccess_log M; #\"\n",
		// Variables et accolades.
		`set $a ${host}; access_log M;`, `set $a "${host}{"; access_log M;`, `set $a $host{ access_log M; }`,
		`location ~ "\}" { access_log M; }`, `location ~ \} { access_log M; }`, `location /a{access_log M;}`,
		`location ~ "^/a{2}" { access_log M; }`, `if ($host = "x")  { access_log M; }`, `if ($host ~ "}") { access_log M; }`,
		`location / { if ($arg_a) { access_log M; } }`, `location = "/a;b" { access_log M; }`,
		// Blocs qui ne lisent pas des directives.
		`types { access_log M; }`, `location / { types { text/x access_log; } access_log M; }`,
		// Sorties de bloc.
		`} server { listen 127.0.0.1:18998; access_log M;`, `access_log M }`, `access_log M`,
		// Inclusions.
		`include I;`, `"include" I;`, `'include' "I";`, `in\clude I;`, `INCLUDE I;`, `location / { include I; }`,
		`types { include I; }`, `add_header X "a\"; include I; add_header Y "b";`, `add_header X "a\\"; include I; add_header Y "b";`,
		// Niveau du fichier.
		`^access_log M;`, `^"access_log" M;`, `^include I;`, "^\ufeffaccess_log M;", `^map $host $x { default 1; } access_log M;`,
		`^map $host $x { include I; }`, `^map $host $x { access_log M; }`, `^upstream a { server 127.0.0.1:1; } access_log M;`,
		`^geo $x { include I; }`,
	}
	rules := vhostRules{domain: "www.example.com", siteAccount: func(string) bool { return false }}
	executed, accepted := 0, 0
	for _, c := range cases {
		body := strings.NewReplacer("M", marker, "I", included).Replace(strings.TrimPrefix(c, "^"))
		conf := "server {\n  listen 127.0.0.1:18999;\n  " + body + "\n}\n"
		if strings.HasPrefix(c, "^") {
			conf = body + "\nserver {\n  listen 127.0.0.1:18999;\n}\n"
		}
		os.Remove(marker)
		if err := os.WriteFile(vhost, []byte(conf), 0o644); err != nil {
			t.Fatal(err)
		}
		out, runErr := exec.Command(nginx, "-t", "-p", dir, "-c", filepath.Join(dir, "nginx.conf")).CombinedOutput()
		_, statErr := os.Stat(marker)
		created := statErr == nil
		checkErr := checkVhost([]byte(conf), rules)
		if checkErr != nil && !errors.Is(checkErr, ErrRefused) {
			t.Fatalf("%q : %v", c, checkErr)
		}
		if created {
			executed++
		}
		if checkErr == nil {
			accepted++
		}
		if created && checkErr == nil {
			t.Errorf("%q : exécuté par nginx (fichier témoin créé) mais accepté par le contrôle\n%s", c, conf)
		}
		// Ce que le contrôle accepte, nginx doit le lire sans erreur de syntaxe ou bien le refuser
		// lui-même : jamais l'exécuter (vérifié ci-dessus). Trace utile en cas d'échec.
		if testing.Verbose() {
			t.Logf("%-70q nginx : témoin=%v erreur=%v ; contrôle : refusé=%v", c, created, runErr != nil, checkErr != nil)
		}
		_ = out
	}
	// Le montage est efficace : nginx a bien exécuté une bonne part des cas, et le contrôle n'a
	// pas tout refusé en bloc.
	if executed < 30 || accepted < 5 {
		t.Fatalf("montage sans effet : %d cas exécutés par nginx, %d acceptés par le contrôle, sur %d", executed, accepted, len(cases))
	}
}
