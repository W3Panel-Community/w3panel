package siteshell

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"w3panel/internal/module"
)

// G-403 : commandes saisies normalisées et bornées.
func TestNormalizeScript(t *testing.T) {
	got, err := NormalizeScript("\r\ncomposer install  \r\nphp artisan migrate --force\t\n\n")
	if err != nil || got != "composer install\nphp artisan migrate --force" {
		t.Fatalf("%q %v", got, err)
	}
	if got, err := NormalizeScript(" \n \n"); err != nil || got != "" {
		t.Fatalf("vide : %q %v", got, err)
	}
	for in, want := range map[string]error{
		strings.Repeat("a", MaxScript+1):        ErrScriptTooLong,
		strings.Repeat("a\n", MaxLines+1):       ErrScriptLines,
		"echo \x00":                             ErrScriptControls,
		"echo \x1b[31m":                         ErrScriptControls,
		"echo \xff":                             ErrScriptControls,
		"printf 'a\tb'":                         nil,
		strings.Repeat("a\n", MaxLines-1) + "a": nil,
	} {
		if _, err := NormalizeScript(in); !errors.Is(err, want) && !(want == nil && err == nil) {
			t.Errorf("%q : %v, %v attendu", in[:min(len(in), 20)], err, want)
		}
	}
}

// Ligne de systemd-run : compte du site, tranche, confinement de la console, durée, commandes
// passées à « sh -e -c » en dernier argument (jamais par un shell de root).
func TestArgv(t *testing.T) {
	s := Spec{Account: module.SiteAccount{Name: "site1", UID: 1003, GID: 1004, Home: "/home/site1"}, Dir: "/home/site1/htdocs/app",
		PHPDir: "/run/w3panel-siteshell/php8.3", Timeout: 10 * time.Minute, Script: "composer install", Description: "W3Panel: Git commands of site1"}
	argv := s.Argv()
	for _, want := range []string{"--uid=1003", "--gid=1004", "--slice=user-1003.slice", "--working-directory=/home/site1/htdocs/app", "--wait", "--pipe",
		"NoNewPrivileges=yes", "RestrictSUIDSGID=yes", "ProtectSystem=strict", "ReadWritePaths=/home/site1", "ProtectHome=tmpfs", "BindPaths=/home/site1",
		"CapabilityBoundingSet=", "IPAddressDeny=" + module.MetadataDeny, "RuntimeMaxSec=600", "PrivateDevices=yes", "RestrictNamespaces=yes",
		"--setenv=PATH=/run/w3panel-siteshell/php8.3:/usr/local/bin:/usr/bin:/bin", "--setenv=HOME=/home/site1", "--description=W3Panel: Git commands of site1"} {
		if !slices.Contains(argv, want) {
			t.Errorf("absent : %q", want)
		}
	}
	n := len(argv)
	if argv[0] != ProgSystemdRun || !slices.Equal(argv[n-5:n-1], []string{"--", ProgSh, "-e", "-c"}) || argv[n-1] != "exec 2>&1\ncomposer install" {
		t.Fatalf("fin : %q", argv[n-5:])
	}
	// ARC2-013 : systemd ne développe pas les commandes avant le shell. L'option est parmi
	// celles de systemd-run (avant « -- »), et « ${VAR} » comme « $$ » arrivent tels quels à sh.
	s.Script = "BUILD=build\nrm -rf \"${BUILD}/\"*\necho $$"
	argv = s.Argv()
	if opt := slices.Index(argv, "--expand-environment=no"); opt < 0 || opt > slices.Index(argv, "--") {
		t.Errorf("--expand-environment=no absent des options de systemd-run : %q", argv)
	}
	if got := argv[len(argv)-1]; got != "exec 2>&1\n"+s.Script {
		t.Errorf("commandes modifiées : %q", got)
	}
}

// Run refuse root, un compte système, une durée hors bornes, des commandes non normalisées ;
// un arrêt à la durée maximale est reconnu.
func TestRun(t *testing.T) {
	acct := module.SiteAccount{Name: "site1", UID: 1003, GID: 1003, Home: "/home/site1"}
	called := 0
	fake := func(_ context.Context, argv, env []string, out *TailBuffer) (int, error) {
		called++
		out.Write([]byte("ok\n"))
		return 0, nil
	}
	for name, s := range map[string]Spec{
		"root":     {Account: module.SiteAccount{Name: "root", Home: "/root"}, Timeout: time.Minute, Script: "id"},
		"système":  {Account: module.SiteAccount{Name: "www-data", UID: 33, GID: 33, Home: "/var/www"}, Timeout: time.Minute, Script: "id"},
		"durée":    {Account: acct, Timeout: time.Hour, Script: "id"},
		"vide":     {Account: acct, Timeout: time.Minute},
		"brut":     {Account: acct, Timeout: time.Minute, Script: "id \n"},
		"contrôle": {Account: acct, Timeout: time.Minute, Script: "id\x00"},
	} {
		if _, err := Run(context.Background(), s, fake); !errors.Is(err, ErrRefused) {
			t.Errorf("%s : %v", name, err)
		}
	}
	if called != 0 {
		t.Fatal("lancé malgré le refus")
	}
	res, err := Run(context.Background(), Spec{Account: acct, Timeout: time.Minute, Script: "id"}, fake)
	if err != nil || res.Code != 0 || res.Output != "ok\n" || res.TimedOut {
		t.Fatalf("%+v %v", res, err)
	}
	clock := time.Now()
	now = func() time.Time { return clock }
	t.Cleanup(func() { now = time.Now })
	slow := func(_ context.Context, _, _ []string, _ *TailBuffer) (int, error) {
		clock = clock.Add(MinTimeout)
		return 1, nil
	}
	if res, err := Run(context.Background(), Spec{Account: acct, Timeout: MinTimeout, Script: "sleep 60"}, slow); err != nil || !res.TimedOut {
		t.Fatalf("durée maximale : %+v %v", res, err)
	}
}

// La sortie gardée est la fin, en UTF-8 valide.
func TestTailBuffer(t *testing.T) {
	var b TailBuffer
	b.Write([]byte("début\n"))
	if b.String() != "début\n" || b.Clipped() {
		t.Fatal(b.String())
	}
	b.Write([]byte(strings.Repeat("é", MaxOutput/2) + "fin"))
	s := b.String()
	if !b.Clipped() || !strings.HasSuffix(s, "fin") || len(s) > MaxOutput || strings.Contains(s, "début") || strings.ContainsRune(s, '�') {
		t.Fatalf("%d %q", len(s), s[:10])
	}
	var c TailBuffer
	c.Write([]byte(strings.Repeat("x", 3*MaxOutput)))
	if len(c.String()) != MaxOutput || !c.Clipped() {
		t.Fatal(len(c.String()))
	}
}

// Dossier de travail : dans le dossier du site, liens résolus ; un lien qui en sort est refusé.
func TestWorkDir(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "site1")
	os.MkdirAll(filepath.Join(home, "htdocs", "app"), 0o755)
	os.MkdirAll(filepath.Join(root, "other"), 0o755)
	os.Symlink(filepath.Join(root, "other"), filepath.Join(home, "out"))
	os.Symlink(filepath.Join(home, "htdocs", "app"), filepath.Join(home, "in"))
	os.WriteFile(filepath.Join(home, "file"), nil, 0o644)
	if d, err := WorkDir(home, filepath.Join(home, "in")); err != nil || d != filepath.Join(home, "htdocs", "app") {
		t.Fatalf("%q %v", d, err)
	}
	for _, d := range []string{filepath.Join(home, "out"), filepath.Join(home, "missing"), filepath.Join(home, "file"), "htdocs", home + "/htdocs/../../other"} {
		if _, err := WorkDir(home, d); !errors.Is(err, ErrRefused) {
			t.Errorf("%s : %v", d, err)
		}
	}
}

// Lien « php » de la version du site ; version absente ou mal formée refusée.
func TestPHPLink(t *testing.T) {
	PHPRoot, PHPBinDir = filepath.Join(t.TempDir(), "run"), t.TempDir()
	os.WriteFile(filepath.Join(PHPBinDir, "php8.3"), nil, 0o755)
	dir, err := PHPLink("8.3")
	if err != nil {
		t.Fatal(err)
	}
	if target, _ := os.Readlink(filepath.Join(dir, "php")); target != filepath.Join(PHPBinDir, "php8.3") {
		t.Fatal(target)
	}
	for _, v := range []string{"8.4", "../8", "8.3 "} {
		if _, err := PHPLink(v); !errors.Is(err, ErrRefused) {
			t.Errorf("%q : %v", v, err)
		}
	}
}
