package system

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

var ctx = context.Background()

// direct : exécution sans sudo, sous l'utilisateur courant (aucun effet hors du dossier
// temporaire des tests).
func direct() *Exec {
	extra := stringSet("/usr/bin/printf", "/usr/bin/env", "/usr/bin/sleep", "/usr/bin/cat", "/usr/bin/sh", "/usr/bin/head")
	for p := range UserPrograms() {
		extra[p] = true
	}
	return &Exec{UserPrograms: extra, RootPrograms: RootPrograms()}
}

func TestRunCapturesOutputAndCode(t *testing.T) {
	e := direct()
	res, err := e.Run(ctx, Cmd{Name: "printf", Program: "/usr/bin/printf", Args: []string{"%s|%s", "$(id)", "a b"}, Timeout: time.Second})
	if err != nil || string(res.Stdout) != "$(id)|a b" {
		t.Fatalf("aucun shell attendu : %q %v", res.Stdout, err)
	}
	_, err = e.Run(ctx, Cmd{Name: "échec", Program: "/usr/bin/sh", Args: []string{"-c", "echo secret-arg >&2; exit 3"}, Timeout: time.Second})
	var se *Error
	if !errors.As(err, &se) || se.Code != 3 || se.Stderr != "secret-arg" {
		t.Fatalf("erreur : %#v", err)
	}
	if strings.Contains(err.Error(), "-c") {
		t.Fatal("arguments dans le message d'erreur")
	}
	// Code accepté explicitement (tar : 0 ou 1).
	if _, err := e.Run(ctx, Cmd{Name: "code 1", Program: "/usr/bin/sh", Args: []string{"-c", "exit 1"}, Timeout: time.Second, OKCodes: []int{0, 1}}); err != nil {
		t.Fatal(err)
	}
	// stderr non vide avec code 0 : succès (le PHP échouait).
	if _, err := e.Run(ctx, Cmd{Name: "avertissement", Program: "/usr/bin/sh", Args: []string{"-c", "echo warn >&2"}, Timeout: time.Second}); err != nil {
		t.Fatal(err)
	}
}

// G-126 : « nginx -t » écrit ses avertissements (directive obsolète d'un autre site, L147)
// avant l'erreur ; le message gardé est l'erreur, pas le premier avertissement. Vu sur
// aubundu1 : « Vhost is not valid » suivi de l'avertissement http2 d'un autre site.
func TestSummarizeSkipsNginxWarnings(t *testing.T) {
	const warn = `nginx: [warn] the "listen ... http2" directive is deprecated, use the "http2" directive instead in /etc/nginx/sites-enabled/a.conf:21`
	const emerg = `nginx: [emerg] unknown directive "directive_inconnue" in /etc/nginx/sites-enabled/b.conf:23`
	for _, c := range []struct{ in, want string }{
		{warn + "\n" + warn + "\n" + emerg + "\nnginx: configuration file /etc/nginx/nginx.conf test failed\n", emerg},
		{"\n  " + warn + "\n\n" + warn + "\n", warn}, // que des avertissements : le premier
		{"secret-arg\n" + emerg, "secret-arg"},       // autre programme : première ligne
		{"", ""},
		{warn[:14] + strings.Repeat("x", 400), warn[:14] + strings.Repeat("x", 300-14) + "…"},
		{warn + "\n" + strings.Repeat("y", 400), strings.Repeat("y", 300) + "…"},
		// G-384 : forme datée et [notice] de ModSecurity (reconstruction sur Ubuntu 26.04).
		{"2026/12/04 03:02:08 [warn] 210468#210468: the \"listen ... http2\" directive is deprecated\n" +
			"2026/12/04 03:02:08 [notice] 210468#210468: ModSecurity-nginx v1.0.3 (rules loaded inline/local/remote: 0/0/0)\n" +
			"2026/12/04 03:02:08 [emerg] 210468#210468: open() \"/etc/nginx/modsecurity/active/a.conf\" failed (2: No such file or directory)\n",
			"2026/12/04 03:02:08 [emerg] 210468#210468: open() \"/etc/nginx/modsecurity/active/a.conf\" failed (2: No such file or directory)"},
	} {
		if got := summarize([]byte(c.in)); got != c.want {
			t.Errorf("summarize(%.60q) = %.80q, attendu %.80q", c.in, got, c.want)
		}
	}
	// Par l'exécuteur : le refus de nginx arrive dans system.Error.
	_, err := direct().Run(ctx, Cmd{Name: "nginx -t", Program: "/usr/bin/sh", Args: []string{"-c", "printf '%s\\n%s\\n' \"$0\" \"$1\" >&2; exit 1", warn, emerg}, Timeout: time.Second})
	var se *Error
	if !errors.As(err, &se) || se.Stderr != emerg {
		t.Fatalf("erreur : %#v", err)
	}
}

func TestStdinAndEnvironment(t *testing.T) {
	e := direct()
	res, err := e.Run(ctx, Cmd{Name: "cat", Program: "/usr/bin/cat", Stdin: []byte("mot de passe"), Timeout: time.Second})
	if err != nil || string(res.Stdout) != "mot de passe" {
		t.Fatalf("entrée standard : %q %v", res.Stdout, err)
	}
	t.Setenv("W3PANEL_SECRET_TEST", "x")
	res, _ = e.Run(ctx, Cmd{Name: "env", Program: "/usr/bin/env", Timeout: time.Second})
	lines := strings.Split(strings.TrimSpace(string(res.Stdout)), "\n")
	sort.Strings(lines)
	if strings.Join(lines, ";") != "LC_ALL=C.UTF-8;PATH=/usr/sbin:/usr/bin:/sbin:/bin" {
		t.Fatalf("environnement non vidé : %v", lines)
	}
}

func TestTimeout(t *testing.T) {
	e := direct()
	start := time.Now()
	_, err := e.Run(ctx, Cmd{Name: "sleep", Program: "/usr/bin/sleep", Args: []string{"10"}, Timeout: 200 * time.Millisecond})
	var se *Error
	if !errors.As(err, &se) || !se.TimedOut || time.Since(start) > 5*time.Second {
		t.Fatalf("délai : %v en %v", err, time.Since(start))
	}
}

func TestOutputLimit(t *testing.T) {
	e := direct()
	res, err := e.Run(ctx, Cmd{Name: "gros", Program: "/usr/bin/head", Args: []string{"-c", "20000000", "/dev/zero"}, Timeout: 10 * time.Second})
	if err != nil || len(res.Stdout) != MaxOutput || !res.Truncated {
		t.Fatalf("limite : %d %v %v", len(res.Stdout), res.Truncated, err)
	}
}

func TestValidation(t *testing.T) {
	e := direct()
	e.lookupUID = func(name string) (int, error) {
		return map[string]int{"web1": 1001, "daemonx": 2}[name], nil
	}
	e.Sudo = "/usr/bin/sudo"
	for name, c := range map[string]Cmd{
		"sans délai":           {Name: "x", Program: "/usr/bin/printf"},
		"chemin relatif":       {Name: "x", Program: "printf", Timeout: time.Second},
		"chemin non canonique": {Name: "x", Program: "/usr/bin/../bin/printf", Timeout: time.Second},
		"hors liste":           {Name: "x", Program: "/usr/bin/wget", Timeout: time.Second},
		"root hors liste":      {Name: "x", Program: "/usr/bin/printf", As: AsRoot, Timeout: time.Second},
		"compte système":       {Name: "x", Program: ProgRm, As: "daemonx", Timeout: time.Second},
		"compte réservé":       {Name: "x", Program: ProgRm, As: "www-data", Timeout: time.Second},
		"nom invalide":         {Name: "x", Program: ProgRm, As: "a;b", Timeout: time.Second},
		"argument avec NUL":    {Name: "x", Program: "/usr/bin/printf", Args: []string{"a\x00b"}, Timeout: time.Second},
	} {
		if _, err := e.Run(ctx, c); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("%s : %v", name, err)
		}
	}
	// Compte inexistant : refusé, sauf en simulation (création de site simulée).
	e.lookupUID = func(name string) (int, error) { return 0, user.UnknownUserError(name) }
	newUser := Cmd{Name: "x", Program: ProgRm, As: "newsite", Timeout: time.Second}
	if _, err := e.Run(ctx, newUser); !errors.Is(err, ErrNotAllowed) {
		t.Errorf("compte inexistant accepté hors simulation : %v", err)
	}
	e.DryRun = true
	if _, err := e.Run(ctx, newUser); err != nil {
		t.Errorf("simulation, compte à créer : %v", err)
	}
	if _, err := e.Run(ctx, Cmd{Name: "x", Program: ProgRm, As: "www-data", Timeout: time.Second}); !errors.Is(err, ErrNotAllowed) {
		t.Error("simulation : compte réservé accepté")
	}
	// Changement d'identité impossible sans sudo.
	e2 := direct()
	if _, err := e2.Run(ctx, Cmd{Name: "x", Program: ProgRm, As: AsRoot, Timeout: time.Second}); !errors.Is(err, ErrNotAllowed) {
		t.Fatal("root sans sudo accepté")
	}
}

func TestArgv(t *testing.T) {
	e := &Exec{Sudo: "/usr/bin/sudo"}
	if got := strings.Join(e.Argv(Cmd{Program: ProgRm, Args: []string{"-f", "--", "/a/b"}, As: AsRoot}), " "); got != "/usr/bin/sudo -n -- /usr/bin/rm -f -- /a/b" {
		t.Fatal(got)
	}
	if got := strings.Join(e.Argv(Cmd{Program: ProgRm, Args: []string{"x"}, As: "web1"}), " "); got != "/usr/bin/sudo -n -H -u web1 -- /usr/bin/rm x" {
		t.Fatal(got)
	}
}

func TestDryRun(t *testing.T) {
	e := direct()
	e.DryRun = true
	res, err := e.Run(ctx, Cmd{Name: "sleep", Program: "/usr/bin/sleep", Args: []string{"10"}, Timeout: time.Second})
	if err != nil || res.Code != 0 {
		t.Fatal(err)
	}
}

// Écriture réelle dans le dossier temporaire (sans changement d'identité).
func TestWriteFileExactAndAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "vhost.conf")
	os.Mkdir(filepath.Dir(path), 0o755)
	content := []byte("a\\\\b \\c $(x) `y`\n")
	if err := WriteFile(ctx, direct(), File{Path: path, Content: content, Mode: "640"}); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(path)
	st, _ := os.Stat(path)
	if string(got) != string(content) || st.Mode().Perm() != 0o640 {
		t.Fatalf("contenu %q, mode %o", got, st.Mode().Perm())
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Fatalf("fichier temporaire restant : %v", entries)
	}
	// Remplacement d'un fichier existant.
	if err := WriteFile(ctx, direct(), File{Path: path, Content: EchoContent("v2"), Mode: "644"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != "v2\n" {
		t.Fatalf("remplacement : %q", got)
	}
}

func TestCatalogValidation(t *testing.T) {
	for name, fn := range map[string]func() error{
		"racine":           func() error { _, err := Remove("/", true, AsRoot); return err },
		"premier niveau":   func() error { _, err := Remove("/home", true, AsRoot); return err },
		"remontée":         func() error { _, err := ChownTree("a", "a", "a", "x/../../b"); return err },
		"mode invalide":    func() error { _, err := Chmod("/home/a/x", "999", false, AsRoot); return err },
		"unité invalide":   func() error { _, err := ServiceReload("nginx;reboot"); return err },
		"enable invalide":  func() error { _, err := ServiceEnableNow("w3panel-redis@a b"); return err },
		"enable option":    func() error { _, err := ServiceEnableNow("--root=/"); return err },
		"disable invalide": func() error { _, err := ServiceDisableNow("redis;reboot"); return err },
		"disable option":   func() error { _, err := ServiceDisableNow("-H"); return err },
		"mot de passe LF":  func() error { _, err := ChangePassword("web1", "a\nroot:x"); return err },
		"compte root":      func() error { _, err := ChangePassword("root", "x"); return err },
		"propriétaire":     func() error { _, err := ChownTree("a:b", "a", "a", "x"); return err },
		"chemin absolu":    func() error { _, err := ChownTree("a", "a", "a", "/etc"); return err },
		"autre dossier":    func() error { _, err := ChownTree("a", "a", "b", "x"); return err },
		"écriture /etc":    func() error { return WriteFile(ctx, &Fake{}, File{Path: "/etc", Mode: "644"}) },
	} {
		if err := fn(); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("%s : %v", name, err)
		}
	}
	c, _ := ChangePassword("web1", "s3cret pass")
	if strings.Contains(strings.Join(c.Args, " "), "s3cret") || string(c.Stdin) != "web1:s3cret pass\n" {
		t.Fatal("mot de passe hors de l'entrée standard")
	}
}

func TestFakeRecordsWriteFile(t *testing.T) {
	f := &Fake{}
	if err := WriteFile(ctx, f, File{Path: "/etc/nginx/sites-enabled/a.conf", Content: []byte("x"), Mode: "644", Owner: "root", Group: "root", As: AsRoot}); err != nil {
		t.Fatal(err)
	}
	// En root (AE-7, lot 3) : une seule commande, « w3panel-root file write <chemin> », contenu
	// sur l'entrée ; ni install, ni mv, ni mode ou propriétaire reçus du panneau.
	if len(f.Calls) != 1 || f.Calls[0].Program != ProgRoot || strings.Join(f.Calls[0].Args, " ") != "file write /etc/nginx/sites-enabled/a.conf" ||
		string(f.Calls[0].Stdin) != "x" || f.Calls[0].As != AsRoot {
		t.Fatalf("appels : %+v", f.Calls)
	}
	if w, ok := Written(f.Calls, "/etc/nginx/sites-enabled/a.conf"); !ok || string(w.Content) != "x" {
		t.Fatalf("fichier écrit non retrouvé : %+v", w)
	}
	// Fichier vide : entrée vide, pas absente (w3panel-root lit l'entrée jusqu'au bout).
	f = &Fake{}
	if err := WriteFile(ctx, f, File{Path: "/etc/x/vide", Mode: "644", As: AsRoot}); err != nil || f.Calls[0].Stdin == nil || len(f.Calls[0].Stdin) != 0 {
		t.Fatalf("fichier vide : %v %+v", err, f.Calls)
	}
}

// AE-7, lot 3 : plus aucun programme générique en root. Les opérations de fichiers en root
// passent par « w3panel-root file » ; chmod et ln ne se font plus que sous l'identité d'un
// site ou du panneau.
func TestRootFileCommandsUseRootHelper(t *testing.T) {
	for name, build := range map[string]func() (Cmd, error){
		"file remove /etc/cron.d/shop":                              func() (Cmd, error) { return Remove("/etc/cron.d/shop", false, AsRoot) },
		"file remove /var/log/w3panel/nginx/shop":                   func() (Cmd, error) { return Remove("/var/log/w3panel/nginx/shop", true, AsRoot) },
		"file mkdir /etc/nginx/modsecurity":                         func() (Cmd, error) { return Mkdir("/etc/nginx/modsecurity", "755", "root", "root", AsRoot) },
		"file rename /etc/nginx/ssl/a.key.new /etc/nginx/ssl/a.key": func() (Cmd, error) { return Move("/etc/nginx/ssl/a.key.new", "/etc/nginx/ssl/a.key", AsRoot) },
		"file proftpd-masquerade 192.0.2.7":                         func() (Cmd, error) { return ProftpdMasquerade("192.0.2.7") },
		"file perm /etc/nginx/sites-enabled/shop.conf":              func() (Cmd, error) { return FilePerm("/etc/nginx/sites-enabled/shop.conf") },
	} {
		c, err := build()
		if err != nil || c.Program != ProgRoot || c.As != AsRoot || strings.Join(c.Args, " ") != name {
			t.Errorf("%s : %+v %v", name, c, err)
		}
	}
	for name, build := range map[string]func() (Cmd, error){
		"chmod en root":         func() (Cmd, error) { return Chmod("/etc/x/y", "644", false, AsRoot) },
		"lien en root":          func() (Cmd, error) { return Symlink("/etc/shadow", "/etc/x/y", AsRoot) },
		"chemin relatif":        func() (Cmd, error) { return Remove("etc/x", false, AsRoot) },
		"chemin avec ..":        func() (Cmd, error) { return Remove("/etc/nginx/../shadow", false, AsRoot) },
		"racine":                func() (Cmd, error) { return Remove("/etc", true, AsRoot) },
		"adresse IPv6":          func() (Cmd, error) { return ProftpdMasquerade("2001:db8::1") },
		"adresse avec option":   func() (Cmd, error) { return ProftpdMasquerade("192.0.2.7 x") },
		"adresse non canonique": func() (Cmd, error) { return ProftpdMasquerade("192.0.2.007") },
	} {
		if c, err := build(); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("%s accepté : %+v %v", name, c, err)
		}
	}
	for _, p := range []string{ProgInstall, ProgMv, ProgRm, ProgChmod, ProgLn} {
		if RootPrograms()[p] {
			t.Errorf("%s encore permis en root", p)
		}
		if !UserPrograms()[p] {
			t.Errorf("%s retiré des programmes d'un site", p)
		}
	}
}

// Écriture sous l'identité d'un site : jamais par /dev/stdin, que le compte du site ne peut
// pas rouvrir (tube de wpanel) ; fichier temporaire créé vide, rempli par dd, puis renommé.
// wpanel garde install /dev/stdin ; root ne passe plus par install (w3panel-root).
func TestWriteFileAsSiteUserAvoidsDevStdin(t *testing.T) {
	f := &Fake{}
	if err := WriteFile(ctx, f, File{Path: "/home/shop/htdocs/shop.com/index.php", Content: []byte("<?php"), Mode: "640", As: "shop"}); err != nil {
		t.Fatal(err)
	}
	if len(f.Calls) != 3 || f.Calls[0].Program != ProgInstall || f.Calls[1].Program != ProgDd || f.Calls[2].Program != ProgMv {
		t.Fatalf("appels : %v", f.Names())
	}
	tmp := f.Calls[0].Args[len(f.Calls[0].Args)-1]
	if strings.Join(f.Calls[0].Args, " ") != "-T -m 640 /dev/null "+tmp || f.Calls[0].Stdin != nil {
		t.Errorf("install : %v", f.Calls[0].Args)
	}
	if strings.Join(f.Calls[1].Args, " ") != "of="+tmp+" status=none" || string(f.Calls[1].Stdin) != "<?php" || f.Calls[1].As != "shop" {
		t.Errorf("dd : %v %q %s", f.Calls[1].Args, f.Calls[1].Stdin, f.Calls[1].As)
	}
	for _, c := range f.Calls {
		if strings.Contains(strings.Join(c.Args, " "), "/dev/stdin") {
			t.Errorf("%s : /dev/stdin sous l'identité du site", c.Program)
		}
	}
	f = &Fake{}
	if err := WriteFile(ctx, f, File{Path: "/home/wpanel/services/nginx/basic-auth/credentials", Content: []byte("x"), Mode: "640", As: AsPanel}); err != nil {
		t.Fatal(err)
	}
	if len(f.Calls) != 2 || f.Calls[0].Program != ProgInstall || !strings.Contains(strings.Join(f.Calls[0].Args, " "), "/dev/stdin") || f.Calls[1].Program != ProgMv {
		t.Fatalf("wpanel : %v", f.Names())
	}
	f = &Fake{}
	if err := WriteFile(ctx, f, File{Path: "/etc/nginx/sites-enabled/a.conf", Content: []byte("x"), Mode: "644", As: AsRoot}); err != nil {
		t.Fatal(err)
	}
	if len(f.Calls) != 1 || f.Calls[0].Program != ProgRoot {
		t.Fatalf("root : %v", f.Names())
	}
}

// Mode sans écriture pour le propriétaire (conf.php de Dolibarr en 400) sous un compte de site :
// fichier temporaire créé en u+w (600) pour que dd puisse l'ouvrir, mis en 400, puis renommé
// (« dd: failed to open … Permission denied », vu sur la VM de test le 24 déc. 2026).
func TestWriteFileReadOnlyModeAsSiteUser(t *testing.T) {
	f := &Fake{}
	if err := WriteFile(ctx, f, File{Path: "/home/erp/htdocs/erp.test/htdocs/conf/conf.php", Content: []byte("<?php"), Mode: "400", As: "erp"}); err != nil {
		t.Fatal(err)
	}
	if len(f.Calls) != 4 || f.Calls[0].Program != ProgInstall || f.Calls[1].Program != ProgDd || f.Calls[2].Program != ProgChmod || f.Calls[3].Program != ProgMv {
		t.Fatalf("appels : %v", f.Names())
	}
	tmp := f.Calls[0].Args[len(f.Calls[0].Args)-1]
	if strings.Join(f.Calls[0].Args, " ") != "-T -m 600 /dev/null "+tmp || strings.Join(f.Calls[2].Args, " ") != "400 -- "+tmp || f.Calls[2].As != "erp" {
		t.Fatalf("install %v, chmod %v", f.Calls[0].Args, f.Calls[2].Args)
	}
	f = &Fake{}
	if err := WriteFile(ctx, f, File{Path: "/home/erp/htdocs/erp.test/x", Content: []byte("x"), Mode: "0440", As: "erp"}); err != nil {
		t.Fatal(err)
	}
	if f.Calls[0].Args[2] != "640" || strings.Join(f.Calls[2].Args, " ") != "0440 -- "+f.Calls[0].Args[len(f.Calls[0].Args)-1] {
		t.Fatalf("0440 : %v", f.Calls)
	}
}

var aliasRe = regexp.MustCompile(`(?m)^Cmnd_Alias (\w+) = (.+)$`)

// Le fichier sudoers du paquet correspond exactement aux listes du code, et visudo l'accepte.
func TestSudoersMatchesAllowlist(t *testing.T) {
	data, err := os.ReadFile("../../packaging/sudoers/w3panel")
	if err != nil {
		t.Fatal(err)
	}
	aliases := map[string]map[string]bool{}
	for _, m := range aliasRe.FindAllStringSubmatch(string(data), -1) {
		s := map[string]bool{}
		for _, p := range strings.Split(m[2], ",") {
			s[strings.TrimSpace(p)] = true
		}
		aliases[m[1]] = s
	}
	compare := func(alias string, want map[string]bool) {
		got := aliases[alias]
		for p := range want {
			if !got[p] {
				t.Errorf("%s : %s absent du sudoers", alias, p)
			}
		}
		for p := range got {
			if !want[p] {
				t.Errorf("%s : %s en trop dans le sudoers", alias, p)
			}
		}
	}
	compare("W3PANEL_ROOT_COMMANDS", RootPrograms())
	compare("W3PANEL_USER_COMMANDS", UserPrograms())
	// AM-19 : changement d'identité vers les comptes gérés seulement, jamais « ALL ».
	if !strings.Contains(string(data), "\nwpanel ALL=(%w3panel-sites, !root, !wpanel) NOPASSWD: W3PANEL_USER_COMMANDS\n") {
		t.Error("règle des comptes de site : groupe w3panel-sites attendu")
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "#") && strings.Contains(line, "(ALL") {
			t.Errorf("identité libre dans le sudoers : %s", line)
		}
	}
	if visudo, err := exec.LookPath("visudo"); err == nil {
		if out, err := exec.Command(visudo, "-c", "-f", "../../packaging/sudoers/w3panel").CombinedOutput(); err != nil {
			t.Fatalf("visudo : %v %s", err, out)
		}
	} else if _, err := os.Stat("/usr/sbin/visudo"); err == nil {
		if out, err := exec.Command("/usr/sbin/visudo", "-c", "-f", "../../packaging/sudoers/w3panel").CombinedOutput(); err != nil {
			t.Fatalf("visudo : %v %s", err, out)
		}
	}
}

// TestAddWebServerToGroup : nginx rejoint le groupe d'un site ; les comptes réservés (dont
// nginx lui-même) sont refusés, comme noms de site.
func TestAddWebServerToGroup(t *testing.T) {
	c, err := AddWebServerToGroup("example")
	if err != nil || c.Program != ProgRoot || c.As != AsRoot || strings.Join(c.Args, " ") != "account web-group example" {
		t.Fatalf("%+v %v", c, err)
	}
	for _, bad := range []string{"root", "wpanel", "nginx", "redis", "www-data", "-x", "a b"} {
		if _, err := AddWebServerToGroup(bad); err == nil {
			t.Errorf("groupe %q accepté", bad)
		}
		if _, err := UserAdd(bad); err == nil {
			t.Errorf("utilisateur de site %q accepté", bad)
		}
	}
}

// TestSiteNginxLogDirCreate : dossier des journaux nginx d'un site en root:<site> 0750, hors
// du dossier personnel (audit AC-1) ; journaux créés d'avance en root:<site> 0640, lisibles
// par le site (VM de test) ; noms réservés refusés.
func TestSiteNginxLogDirCreate(t *testing.T) {
	c, err := SiteNginxLogDirCreate("example")
	if err != nil || c.As != AsRoot || c.Program != ProgRoot || strings.Join(c.Args, " ") != "file mkdir /var/log/w3panel/nginx/example" {
		t.Fatalf("%+v %v", c, err)
	}
	f, err := SiteNginxLogFileCreate("example", "access.log")
	if err != nil || f.As != AsRoot || f.Program != ProgRoot || strings.Join(f.Args, " ") != "file write /var/log/w3panel/nginx/example/access.log" || f.Stdin == nil || len(f.Stdin) != 0 {
		t.Fatalf("journal : %+v %v", f, err)
	}
	for _, bad := range []string{"../x.log", "other.log", ""} {
		if _, err := SiteNginxLogFileCreate("example", bad); err == nil {
			t.Errorf("journal %q accepté", bad)
		}
	}
	for _, bad := range []string{"root", "nginx", "../x", "a/b", ""} {
		if _, err := SiteNginxLogDirCreate(bad); err == nil {
			t.Errorf("%q accepté", bad)
		}
	}
}

// groupdel : jamais un nom réservé ni un groupe système (GID < 1000) ; groupe absent accepté.
func TestGroupDelGuards(t *testing.T) {
	for _, bad := range []string{"root", "nginx", "wpanel", "sudo", "adm", "x/../y", ""} {
		if _, err := GroupDel(bad); err == nil {
			t.Errorf("groupdel %q accepté", bad)
		}
	}
	c, err := GroupDel("gp-site-absent-xyz")
	if err != nil || c.Program != ProgRoot || strings.Join(c.Args, " ") != "account group-delete gp-site-absent-xyz" || c.As != AsRoot {
		t.Fatalf("%+v %v", c, err)
	}
}

// AE-7 : toutes les opérations sur les comptes passent par w3panel-root, en root, avec le
// nom du compte et rien d'autre que le panneau puisse choisir (ni dossier libre, ni
// interpréteur, ni groupe, ni option de useradd ou de usermod).
func TestAccountCommandsUseRootHelper(t *testing.T) {
	build := func(c Cmd, err error) Cmd {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	for want, c := range map[string]Cmd{
		"account add-site example":                          build(UserAdd("example")),
		"account add-ssh bob-ssh example":                   build(AddAccount(Account{Name: "bob-ssh", Kind: AccountSSH, Site: "example"})),
		"account add-ftp bob-ftp example /home/example/www": build(AddAccount(Account{Name: "bob-ftp", Kind: AccountFTP, Site: "example", Home: "/home/example/www"})),
		"account password example":                          build(ChangePassword("example", "s3cret pass")),
		"account delete bob-ftp":                            build(UserDel("bob-ftp", false)),
		"account delete-home example":                       build(UserDel("example", true)),
		"account group-delete gp-site-absent-xyz":           build(GroupDel("gp-site-absent-xyz")),
		"account kill example":                              build(KillUserProcesses("example")),
		"account crontab-remove example":                    build(RemoveCrontab("example")),
		"account ftp-home bob-ftp /home/example/htdocs":     build(SetHome("bob-ftp", "example", "/home/example/htdocs")),
		"account web-group example":                         build(AddWebServerToGroup("example")),
		"account web-ungroup example":                       build(RemoveWebServerFromGroup("example")),
		"account add-sftp bob-sftp example":                 build(AddAccount(Account{Name: "bob-sftp", Kind: AccountSFTP, Site: "example"})),
		"sshd test":                                         SSHDTest(),
		"sshd config":                                       SSHDConfig(),
		"sshd check bob-sftp":                               build(SSHDCheck("bob-sftp")),
		"service try-reload ssh":                            SSHDReload(),
	} {
		if c.Program != ProgRoot || c.As != AsRoot || strings.Join(c.Args, " ") != want {
			t.Errorf("%s : %s %v (%s)", want, c.Program, c.Args, c.As)
		}
	}
	if c := build(ChangePassword("example", "s3cret pass")); string(c.Stdin) != "example:s3cret pass\n" {
		t.Fatalf("entrée de password : %q", c.Stdin)
	}
	// Refus dès le panneau (w3panel-root les refuserait aussi) : dossier FTP hors du site,
	// dossier pour un compte SSH, type inconnu, mot de passe sur plusieurs lignes.
	for name, err := range map[string]error{
		"ftp hors du site":   second(AddAccount(Account{Name: "bob-ftp", Kind: AccountFTP, Site: "example", Home: "/home/other/www"})),
		"ftp remonte":        second(AddAccount(Account{Name: "bob-ftp", Kind: AccountFTP, Site: "example", Home: "/home/example/../other"})),
		"ftp préfixe voisin": second(AddAccount(Account{Name: "bob-ftp", Kind: AccountFTP, Site: "example", Home: "/home/example2"})),
		"ssh avec dossier":   second(AddAccount(Account{Name: "bob-ssh", Kind: AccountSSH, Site: "example", Home: "/home/example"})),
		"sftp avec dossier":  second(AddAccount(Account{Name: "bob-sftp", Kind: AccountSFTP, Site: "example", Home: "/home/example"})),
		"sshd -T de root":    second(SSHDCheck("root")),
		"sshd -T option":     second(SSHDCheck("-oProxyCommand=id")),
		"type inconnu":       second(AddAccount(Account{Name: "bob", Kind: "shell", Site: "example"})),
		"site réservé":       second(AddAccount(Account{Name: "bob-ssh", Kind: AccountSSH, Site: "root"})),
		"home hors du site":  second(SetHome("bob-ftp", "example", "/etc")),
		"deux lignes":        second(ChangePassword("example", "a\nroot:b")),
		"compte root":        second(ChangePassword("root", "password1")),
	} {
		if !errors.Is(err, ErrNotAllowed) {
			t.Errorf("%s : %v", name, err)
		}
	}
	// Les programmes de comptes ne sont plus dans la liste root.
	for p := range RootPrograms() {
		for _, gone := range []string{"useradd", "usermod", "userdel", "groupdel", "chpasswd", "pkill", "crontab"} {
			if strings.HasSuffix(p, "/"+gone) {
				t.Errorf("%s encore autorisé en root", p)
			}
		}
	}
}

// second garde l'erreur d'un constructeur de commande.
func second(_ Cmd, err error) error { return err }

// AE-7, lot 2 : services, nginx, pare-feu et fuseau passent par w3panel-root ; systemctl,
// nginx, ufw et timedatectl ne sont plus lancés en root par le panneau.
func TestServiceCommandsUseRootHelper(t *testing.T) {
	build := func(c Cmd, err error) Cmd {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	for want, c := range map[string]Cmd{
		"service reload nginx":                      build(ServiceReload("nginx")),
		"service reload php8.4-fpm":                 build(ServiceReload("php8.4-fpm")),
		"service restart proftpd":                   build(ServiceRestart("proftpd")),
		"service enable-now w3panel-redis@example":  build(ServiceEnableNow("w3panel-redis@example")),
		"service disable-now w3panel-redis@example": build(ServiceDisableNow("w3panel-redis@example")),
		"service disable-now redis-server":          build(ServiceDisableNow("redis-server")),
		"service reboot":                            Reboot(),
		"nginx test":                                NginxTest(),
		"firewall status":                           UfwStatus(),
		"firewall enable":                           build(Ufw("enable")),
		"firewall disable":                          build(Ufw("disable")),
		"firewall allow tcp 203.0.113.7 22":         build(UfwAllow("tcp", "203.0.113.7", "22", false)),
		"firewall check udp ::/0 443":               build(UfwAllow("udp", "::/0", "443", true)),
		"firewall delete tcp 0.0.0.0/0 8000:8100":   build(UfwDeleteAllow("tcp", "0.0.0.0/0", "8000:8100")),
		"timezone set Europe/Paris":                 build(SetTimezone("Europe/Paris")),
	} {
		if c.Program != ProgRoot || c.As != AsRoot || strings.Join(c.Args, " ") != want || c.Stdin != nil {
			t.Errorf("%s : %s %v (%s)", want, c.Program, c.Args, c.As)
		}
	}
	// Les noms des commandes ne changent pas : le panneau reconnaît le refus de nginx à ce nom
	// (siteops), et les journaux gardent les mêmes libellés.
	if NginxTest().Name != "nginx -t" || build(ServiceReload("nginx")).Name != "systemctl reload nginx" || UfwStatus().Name != "ufw status" {
		t.Error("nom d'une commande changé")
	}
	// Refus dès le panneau (w3panel-root les refuserait aussi).
	for name, err := range map[string]error{
		"unité avec espace":   second(ServiceRestart("nginx ssh")),
		"unité en option":     second(ServiceRestart("--now")),
		"unité en chemin":     second(ServiceEnableNow("/etc/x.service")),
		"reset du pare-feu":   second(Ufw("reset")),
		"protocole":           second(UfwAllow("icmp", "203.0.113.7", "22", false)),
		"source par nom":      second(UfwAllow("tcp", "example.com", "22", false)),
		"ports":               second(UfwDeleteAllow("tcp", "203.0.113.7", "22,80")),
		"fuseau en chemin":    second(SetTimezone("../etc/passwd")),
		"fuseau avec option":  second(SetTimezone("-h")),
		"fuseau à deux mots":  second(SetTimezone("Europe/Paris x")),
		"unité vide":          second(ServiceReload("")),
		"unité sur 2 lignes":  second(ServiceReload("nginx\nssh")),
		"action ufw inconnue": second(Ufw("status")),
	} {
		if !errors.Is(err, ErrNotAllowed) {
			t.Errorf("%s : %v", name, err)
		}
	}
	// Plus aucun de ces programmes en root.
	for p := range RootPrograms() {
		for _, gone := range []string{"systemctl", "nginx", "ufw", "timedatectl"} {
			if strings.HasSuffix(p, "/"+gone) {
				t.Errorf("%s encore autorisé en root", p)
			}
		}
	}
}

// L'état d'un service se lit sans sudo (systemctl is-active sous l'identité du panneau) ; le
// même programme en root, ou sous l'identité d'un site, est refusé par l'exécuteur.
func TestServiceIsActiveWithoutSudo(t *testing.T) {
	c, err := ServiceIsActive("nginx")
	if err != nil || c.Program != ProgSystemctl || c.As != AsPanel || strings.Join(c.Args, " ") != "is-active -- nginx" {
		t.Fatalf("%+v, %v", c, err)
	}
	e := &Exec{Sudo: "/usr/bin/sudo", RootPrograms: RootPrograms(), UserPrograms: UserPrograms(), DryRun: true,
		lookupUID: func(string) (int, error) { return 1001, nil }}
	if _, err := e.Run(ctx, c); err != nil {
		t.Fatalf("is-active sans sudo refusé : %v", err)
	}
	for _, as := range []string{AsRoot, "web1"} {
		if _, err := e.Run(ctx, Cmd{Name: "x", Program: ProgSystemctl, Args: []string{"restart", "ssh"}, As: as, Timeout: time.Second}); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("systemctl sous %q accepté : %v", as, err)
		}
	}
}

// Inventaire des applications (G-138) : dpkg-query et apt-cache se lancent sans sudo, sous
// l'identité du panneau seulement ; en root ou sous l'identité d'un site, l'exécuteur refuse.
// Noms de paquets contrôlés : une option ou un nom mal formé n'atteint jamais apt-cache.
func TestPackageInventoryCommands(t *testing.T) {
	list := InstalledPackages()
	if list.Program != ProgDpkgQuery || list.As != AsPanel || strings.Join(list.Args, " ") != `-W -f ${Package}\t${Version}\t${db:Status-Abbrev}\n` {
		t.Fatalf("%+v", list)
	}
	policy, err := PackagePolicy([]string{"nginx", "php8.3-fpm", "libstdc++6"})
	if err != nil || policy.Program != ProgAptCache || policy.As != AsPanel || strings.Join(policy.Args, " ") != "policy -- nginx php8.3-fpm libstdc++6" {
		t.Fatalf("%+v, %v", policy, err)
	}
	for _, bad := range [][]string{nil, {"-o", "Dir=/tmp"}, {"nginx", "--installed"}, {"Nginx"}, {"nginx;id"}, {"a"}, {"nginx", ""}, make([]string, 201)} {
		if _, err := PackagePolicy(bad); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("%q accepté : %v", bad, err)
		}
	}
	// Lot M1 de la mise à jour des applications : simulation seulement, « -s » toujours en tête,
	// sous l'identité du panneau ; jamais en root ni sous celle d'un site.
	sim, err := SimulateUpgrade([]string{"nginx", "php8.4-fpm"})
	if err != nil || sim.Program != ProgAptGet || sim.As != AsPanel || strings.Join(sim.Args, " ") != "-s -q install --only-upgrade --no-install-recommends -- nginx php8.4-fpm" {
		t.Fatalf("%+v, %v", sim, err)
	}
	for _, bad := range [][]string{nil, {"-o", "APT::Get::Simulate=false"}, {"nginx", "--reinstall"}, {"Nginx"}, {"nginx;id"}, {"a"}, {"nginx", ""}, make([]string, 201)} {
		if _, err := SimulateUpgrade(bad); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("simulation %q acceptée : %v", bad, err)
		}
	}
	// G-150 : réglage du rafraîchissement des listes, lu sans sudo (minuteur apt-daily, apt-config).
	timer, periodic := AptDailyTimer(), AptPeriodicConfig()
	if timer.Program != ProgSystemctl || timer.As != AsPanel || timer.Args[0] != "show" || timer.Args[len(timer.Args)-1] != "apt-daily.timer" {
		t.Fatalf("%+v", timer)
	}
	if periodic.Program != ProgAptConfig || periodic.As != AsPanel || strings.Join(periodic.Args, " ") != "shell UPDATE APT::Periodic::Update-Package-Lists" {
		t.Fatalf("%+v", periodic)
	}
	e := &Exec{Sudo: "/usr/bin/sudo", RootPrograms: RootPrograms(), UserPrograms: UserPrograms(), DryRun: true,
		lookupUID: func(string) (int, error) { return 1001, nil }}
	for _, c := range []Cmd{list, policy, sim, timer, periodic} {
		if _, err := e.Run(ctx, c); err != nil {
			t.Errorf("%s sans sudo refusé : %v", c.Name, err)
		}
		for _, as := range []string{AsRoot, "web1"} {
			c.As = as
			if _, err := e.Run(ctx, c); !errors.Is(err, ErrNotAllowed) {
				t.Errorf("%s sous %q accepté : %v", c.Name, as, err)
			}
		}
	}
	if RootPrograms()[ProgDpkgQuery] || RootPrograms()[ProgAptCache] || RootPrograms()[ProgAptGet] || RootPrograms()[ProgAptConfig] ||
		UserPrograms()[ProgDpkgQuery] || UserPrograms()[ProgAptCache] || UserPrograms()[ProgAptGet] || UserPrograms()[ProgAptConfig] {
		t.Error("dpkg-query, apt-cache, apt-get ou apt-config autorisé en root ou sous l'identité d'un site")
	}
}

// G-283 (LP-AUDIT-172) : userdel -r d'un site a son propre délai, au-delà de LongTimeout.
func TestUserDelTimeout(t *testing.T) {
	withHome, _ := UserDel("example", true)
	without, _ := UserDel("example", false)
	if withHome.Timeout != DeleteHomeTimeout || without.Timeout != LongTimeout || DeleteHomeTimeout >= 15*time.Minute {
		t.Fatalf("%v %v", withHome.Timeout, without.Timeout)
	}
}

// Lot C1 de la console : Command prépare la commande sudo de Run sans la lancer, avec les mêmes
// contrôles ; refusée en simulation.
func TestCommandPreparesWithoutRunning(t *testing.T) {
	e := &Exec{Sudo: "/usr/bin/sudo", RootPrograms: RootPrograms()}
	cmd, err := e.Command(Cmd{Name: "console", Program: ProgRoot, Args: []string{"module", "console", "open"}, As: AsRoot, Timeout: time.Second})
	if err != nil || strings.Join(cmd.Args, " ") != "/usr/bin/sudo -n -- "+ProgRoot+" module console open" || cmd.Process != nil || cmd.Dir != "/" {
		t.Fatalf("%v %v", cmd, err)
	}
	if _, err := e.Command(Cmd{Name: "x", Program: "/usr/bin/bash", As: AsRoot, Timeout: time.Second}); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("programme hors liste accepté : %v", err)
	}
	e.DryRun = true
	if _, err := e.Command(Cmd{Name: "console", Program: ProgRoot, As: AsRoot, Timeout: time.Second}); !errors.Is(err, ErrDryRun) {
		t.Fatalf("simulation : %v", err)
	}
	var _ Commander = e
}

// Archive d'application (G-436) : extraction sans le dossier de tête et empreinte, sous
// l'identité d'un site seulement.
func TestExtractTarGzStripAndSHA256File(t *testing.T) {
	c, err := ExtractTarGzStrip("/home/s/tmp/a.tar.gz", "/home/s/htdocs/s.test", "s", 1)
	if err != nil {
		t.Fatal(err)
	}
	if c.Program != ProgTar || c.As != "s" || strings.Join(c.Args, " ") != "-xzf /home/s/tmp/a.tar.gz -C /home/s/htdocs/s.test --no-same-owner --no-same-permissions --strip-components=1" {
		t.Errorf("extraction : %+v", c)
	}
	for _, as := range []string{AsRoot, AsPanel} {
		if _, err := ExtractTarGzStrip("/home/s/a.tar.gz", "/home/s/x", as, 1); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("extraction en %s : %v", as, err)
		}
		if _, err := SHA256File(context.Background(), &Fake{}, "/home/s/a.tar.gz", as); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("empreinte en %s : %v", as, err)
		}
	}
	for _, strip := range []int{-1, 4} {
		if _, err := ExtractTarGzStrip("/home/s/a.tar.gz", "/home/s/x", "s", strip); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("strip %d accepté", strip)
		}
	}
	if _, err := ExtractTarGzStrip("/home/s/../a.tar.gz", "/home/s/x", "s", 1); err == nil {
		t.Error("chemin avec .. accepté")
	}

	sum := strings.Repeat("ab", 32)
	fake := &Fake{Responses: map[string]FakeResponse{"empreinte de a.tar.gz": {Result: Result{Stdout: []byte(sum + "  /home/s/a.tar.gz\n")}}}}
	got, err := SHA256File(context.Background(), fake, "/home/s/a.tar.gz", "s")
	if err != nil || got != sum {
		t.Fatalf("empreinte : %q %v", got, err)
	}
	if c := fake.Snapshot()[0]; c.Program != ProgSha256sum || c.As != "s" || strings.Join(c.Args, " ") != "-- /home/s/a.tar.gz" {
		t.Errorf("commande : %+v", c)
	}
	fake.Responses["empreinte de a.tar.gz"] = FakeResponse{Result: Result{Stdout: []byte("illisible\n")}}
	if _, err := SHA256File(context.Background(), fake, "/home/s/a.tar.gz", "s"); err == nil {
		t.Error("sortie illisible acceptée")
	}
}
