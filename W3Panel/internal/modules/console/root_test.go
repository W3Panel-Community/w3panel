package console

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"w3panel/internal/module"
)

type fakeHost struct{ acct module.SiteAccount }

func (f fakeHost) SiteAccount(name string) (module.SiteAccount, error) {
	if name != f.acct.Name {
		return module.SiteAccount{}, errors.New("compte refusé")
	}
	return f.acct, nil
}

// testHost : compte de site dont le dossier personnel est un dossier temporaire, avec la racine
// d'un site, un lien interne et un lien qui sort du dossier personnel.
func testHost(t *testing.T) fakeHost {
	t.Helper()
	home := t.TempDir()
	os.MkdirAll(filepath.Join(home, "htdocs/shop.example.com/public"), 0o750)
	os.Symlink("htdocs/shop.example.com", filepath.Join(home, "current"))
	os.Symlink("/etc", filepath.Join(home, "etc"))
	os.WriteFile(filepath.Join(home, "file.txt"), []byte("x"), 0o640)
	return fakeHost{module.SiteAccount{Name: "shop", UID: 1005, GID: 1006, Home: home}}
}

const sid = "0123456789abcdef"

// G-351 : dossier de départ toujours dans le dossier personnel ; sinon le dossier personnel.
func TestWorkDir(t *testing.T) {
	h := testHost(t)
	home := h.acct.Home
	for rel, want := range map[string]string{
		".":                              home,
		"htdocs/shop.example.com":        home + "/htdocs/shop.example.com",
		"htdocs/shop.example.com/public": home + "/htdocs/shop.example.com/public",
		"current":                        home + "/htdocs/shop.example.com",
		"etc":                            home, // lien hors du dossier personnel
		"htdocs/absent":                  home,
		"file.txt":                       home, // pas un dossier
		"../other":                       home,
		"htdocs/../..":                   home,
		"/etc":                           home,
		"htdocs/a b":                     home,
		"htdocs/%h":                      home,
		"htdocs//x":                      home,
		"":                               home,
	} {
		if got := WorkDir(home, rel); got != want {
			t.Errorf("WorkDir(%q) = %q, attendu %q", rel, got, want)
		}
	}
}

// G-351 : arguments de « open » contrôlés par root ; tout écart est un refus.
func TestParseOpenRefuses(t *testing.T) {
	h := testHost(t)
	ok := []string{"shop", sid, "htdocs/shop.example.com", "8.3", "28800"}
	if req, err := ParseOpen(h, ok); err != nil || req.Duration != 28800 || req.PHPDir != PHPRoot+"/php8.3" || req.Dir != h.acct.Home+"/htdocs/shop.example.com" {
		t.Fatalf("%+v %v", req, err)
	}
	if req, err := ParseOpen(h, []string{"shop", sid, ".", "-", "60"}); err != nil || req.PHPDir != "" || req.Dir != h.acct.Home {
		t.Fatalf("%+v %v", req, err)
	}
	bad := map[string][]string{
		"compte inconnu":          {"root", sid, ".", "-", "60"},
		"session courte":          {"shop", "0123", ".", "-", "60"},
		"session majuscules":      {"shop", "0123456789ABCDEF", ".", "-", "60"},
		"session avec tiret":      {"shop", "0123456789abcde-", ".", "-", "60"},
		"php invalide":            {"shop", sid, ".", "8.3;id", "60"},
		"php sans point":          {"shop", sid, ".", "83", "60"},
		"durée trop courte":       {"shop", sid, ".", "-", "59"},
		"durée trop longue":       {"shop", sid, ".", "-", "86401"},
		"durée non canonique":     {"shop", sid, ".", "-", "0600"},
		"durée négative":          {"shop", sid, ".", "-", "-60"},
		"argument manquant":       {"shop", sid, ".", "-"},
		"argument supplémentaire": {"shop", sid, ".", "-", "60", "x"},
	}
	for name, args := range bad {
		if _, err := ParseOpen(h, args); err == nil {
			t.Errorf("%s : accepté", name)
		}
	}
	system := fakeHost{module.SiteAccount{Name: "daemon", UID: 1, GID: 1, Home: "/home/daemon"}}
	if _, err := ParseOpen(system, []string{"daemon", sid, ".", "-", "60"}); !errors.Is(err, ErrRefused) {
		t.Fatalf("compte système accepté : %v", err)
	}
}

// G-351 : la ligne de systemd-run garde toujours l'uid du site et le confinement du §6.
func TestOpenArgv(t *testing.T) {
	h := testHost(t)
	req, err := ParseOpen(h, []string{"shop", sid, "htdocs/shop.example.com", "8.3", "3600"})
	if err != nil {
		t.Fatal(err)
	}
	argv := req.Argv()
	if argv[0] != ProgSystemdRun || !slices.Contains(argv, "--pty") {
		t.Fatalf("%v", argv)
	}
	for _, want := range []string{
		"--uid=1005", "--gid=1006", "--slice=user-1005.slice", "--unit=w3panel-console-shop-" + sid,
		"--working-directory=" + h.acct.Home + "/htdocs/shop.example.com",
		"NoNewPrivileges=yes", "RestrictSUIDSGID=yes", "ProtectSystem=strict", "ReadWritePaths=" + h.acct.Home, "ProtectHome=tmpfs", "BindPaths=" + h.acct.Home,
		"ProtectProc=invisible", "PrivateTmp=yes", "RuntimeMaxSec=3600", "SendSIGHUP=yes", "TimeoutStopSec=5",
		"RestrictNamespaces=yes", "PrivateDevices=yes", "ProtectKernelLogs=yes", "ProtectClock=yes", "ProtectHostname=yes",
		"LockPersonality=yes", "RestrictRealtime=yes", "SystemCallArchitectures=native", "PrivateIPC=yes", "CapabilityBoundingSet=",
		"IPAddressDeny=169.254.0.0/16 fd00:ec2::254/128", // SYS-02, G-375
		"--setenv=PATH=" + PHPRoot + "/php8.3:/usr/local/bin:/usr/bin:/bin", "--setenv=SHELL=/bin/bash",
	} {
		if !slices.Contains(argv, want) {
			t.Errorf("%q absent de %v", want, argv)
		}
	}
	tail := strings.Join(argv[slices.Index(argv, "--"):], " ")
	if tail != "-- /bin/bash --rcfile "+RCFile+" -i" {
		t.Fatalf("commande : %s", tail)
	}
	for _, a := range argv {
		if strings.HasPrefix(a, "--uid=0") || strings.HasPrefix(a, "--gid=0") || a == "--uid=root" {
			t.Fatalf("root : %v", argv)
		}
	}
}

// G-351 : « open » pose le lien php de la version du site puis se remplace par systemd-run ;
// une version absente du serveur est refusée sans rien lancer.
func TestRootOpen(t *testing.T) {
	h := testHost(t)
	PHPRoot, PHPBinDir = filepath.Join(t.TempDir(), "run"), t.TempDir()
	t.Cleanup(func() { PHPRoot, PHPBinDir = "/run/w3panel-console", "/usr/bin" })
	os.WriteFile(filepath.Join(PHPBinDir, "php8.3"), []byte("#!/bin/sh\n"), 0o755)
	var got []string
	m := &Module{Exec: func(argv, env []string) error { got = argv; return nil }}
	code, err := module.RootDispatch(registry(m), h, []string{"console", "open", "shop", sid, ".", "8.3", "600"}, nil, nil, nil)
	if err != nil || code != 0 || got[0] != ProgSystemdRun {
		t.Fatalf("%d %v %v", code, err, got)
	}
	if target, err := os.Readlink(filepath.Join(PHPRoot, "php8.3", "php")); err != nil || target != filepath.Join(PHPBinDir, "php8.3") {
		t.Fatalf("lien php : %q %v", target, err)
	}
	if st, _ := os.Stat(filepath.Join(PHPRoot, "php8.3")); st.Mode().Perm() != 0o755 {
		t.Fatalf("droits : %v", st.Mode())
	}
	got = nil
	code, err = module.RootDispatch(registry(m), h, []string{"console", "open", "shop", sid, ".", "7.4", "600"}, nil, nil, nil)
	if code != module.RootRefused || err == nil || got != nil {
		t.Fatalf("PHP absent : %d %v %v", code, err, got)
	}
	code, _ = module.RootDispatch(registry(m), h, []string{"console", "open", "www-data", sid, ".", "-", "600"}, nil, nil, nil)
	if code != module.RootRefused || got != nil {
		t.Fatal("compte inconnu lancé")
	}
}

// G-351 : « stop » n'arrête que l'unité de console d'un compte de site ; unité déjà effacée :
// succès.
func TestRootStop(t *testing.T) {
	h := testHost(t)
	var got []string
	code := 0
	m := &Module{Run: func(argv, env []string) (int, error) { got = argv; return code, nil }}
	if c, err := module.RootDispatch(registry(m), h, []string{"console", "stop", "shop", sid}, nil, nil, nil); err != nil || c != 0 ||
		strings.Join(got, " ") != "/usr/bin/systemctl stop w3panel-console-shop-"+sid+".service" {
		t.Fatalf("%d %v %v", c, err, got)
	}
	code = 5
	if c, err := module.RootDispatch(registry(m), h, []string{"console", "stop", "shop", sid}, nil, nil, nil); err != nil || c != 0 {
		t.Fatalf("unité absente : %d %v", c, err)
	}
	got = nil
	for _, args := range [][]string{
		{"console", "stop", "root", sid},
		{"console", "stop", "shop", "nginx"},
		{"console", "stop", "shop", sid + ".service"},
		{"console", "stop", "shop"},
	} {
		if c, _ := module.RootDispatch(registry(m), h, args, nil, nil, nil); c != module.RootRefused || got != nil {
			t.Fatalf("%v : %d %v", args, c, got)
		}
	}
}

// registry : registre de test qui ne contient que m.
func registry(m *Module) *module.Registry {
	r := &module.Registry{}
	if err := r.Add(m); err != nil {
		panic(err)
	}
	return r
}

// G-351 : le fichier de démarrage est livré là où systemd-run le cherche, et envoie le
// répertoire courant (OSC 7, espaces et « % » encodés) sans dupliquer PROMPT_COMMAND.
func TestBashrcShipped(t *testing.T) {
	build, err := os.ReadFile("../../../packaging/build-deb.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(build), `install -D -m 0644 "$PKG/console/bashrc" "$STAGE`+RCFile+`"`) {
		t.Fatal("build-deb.sh ne livre pas " + RCFile)
	}
	// G-354 : avis de licence d'xterm.js et de son module (MIT), compilés dans le front.
	for _, lic := range []string{"@xterm/xterm/LICENSE\" \"$STAGE/usr/share/doc/w3panel/licenses/xterm.LICENSE", "@xterm/addon-fit/LICENSE\" \"$STAGE/usr/share/doc/w3panel/licenses/xterm-addon-fit.LICENSE"} {
		if !strings.Contains(string(build), lic) {
			t.Errorf("build-deb.sh ne livre pas %s", lic)
		}
	}
	rc, _ := filepath.Abs("../../../packaging/console/bashrc")
	home := t.TempDir()
	dir := filepath.Join(home, "a b%c")
	os.Mkdir(dir, 0o755)
	cmd := exec.Command(ProgBash, "--norc", "-c", `. "$1"; . "$1"; cd "$2"; echo "[$PROMPT_COMMAND]"; __w3panel_osc7`, "x", rc, dir)
	cmd.Env = []string{"HOME=" + home, "HOSTNAME=srv", "PATH=/usr/bin:/bin"}
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	want := "[__w3panel_osc7]\n\x1b]7;file://srv" + strings.ReplaceAll(strings.ReplaceAll(dir, "%", "%25"), " ", "%20") + "\x1b\\"
	if string(out) != want {
		t.Fatalf("%q\nattendu %q", out, want)
	}
}
