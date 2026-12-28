package gitexec

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"w3panel/internal/module"
)

var ctx = context.Background()

// directRunner : git lancé directement sous le compte des essais, avec les mêmes arguments et
// le même environnement que dans l'unité de systemd ; les identifiants sont écrits dans un
// dossier temporaire désigné par CREDENTIALS_DIRECTORY, comme systemd le fait ; fakeSSH
// remplace ssh dans GIT_SSH_COMMAND.
type directRunner struct {
	calls   [][]string
	fakeSSH string
	env     []string
}

func (d *directRunner) Git(ctx context.Context, acct module.SiteAccount, dir string, timeout time.Duration, x Extra, args ...string) (Result, error) {
	argv := append([]string{ProgGit}, GitArgs(dir, append(x.Args, args...)...)...)
	d.calls = append(d.calls, argv)
	env := append(Env(acct), d.env...)
	for _, e := range x.Env {
		if d.fakeSSH != "" {
			e = strings.Replace(e, "GIT_SSH_COMMAND=ssh ", "GIT_SSH_COMMAND="+d.fakeSSH+" ", 1)
		}
		env = append(env, e)
	}
	if len(x.Creds) > 0 {
		cd, err := os.MkdirTemp("", "creds")
		if err != nil {
			return Result{}, err
		}
		defer os.RemoveAll(cd)
		for n, b := range x.Creds {
			os.WriteFile(filepath.Join(cd, n), b, 0o600)
		}
		env = append(env, "CREDENTIALS_DIRECTORY="+cd)
	}
	return run(ctx, argv, timeout, env, x.Output)
}

func TestCheckDir(t *testing.T) {
	for _, ok := range []string{"htdocs/www.example.com", "htdocs/www.example.com/public", "app", "htdocs/a_b@c+d-e.f"} {
		if err := CheckDir(ok); err != nil {
			t.Errorf("%q refusé : %v", ok, err)
		}
	}
	for _, bad := range []string{"", ".", "/home/x/htdocs", "htdocs/../x", "../x", "htdocs/./a", "htdocs/", "htdocs//a", ".ssh", "htdocs/.git",
		"htdocs/.well-known", "logs", "logs/nginx", "tmp/a", "backups", "-upload-pack=x", "htdocs/-x", "htdocs/a b", "htdocs/a;b",
		"htdocs/a\nb", "htdocs/é", strings.Repeat("a/", 17) + "a"} {
		if err := CheckDir(bad); !errors.Is(err, ErrRefused) {
			t.Errorf("%q accepté", bad)
		}
	}
}

func TestReadRequest(t *testing.T) {
	if r, err := ReadRequest(strings.NewReader(`{"op":"inspect","account":"site","dir":"htdocs/a"}`)); err != nil || r.Account != "site" {
		t.Fatalf("%+v %v", r, err)
	}
	for _, bad := range []string{`{"op":"pull","account":"a","dir":"htdocs"}`, `{"op":"inspect","account":"a","dir":"../x"}`,
		`{"op":"inspect","account":"a","dir":"htdocs","extra":1}`, `pas du json`, `{"op":"inspect","dir":"htdocs","account":"` + strings.Repeat("a", MaxRequest) + `"}`} {
		if _, err := ReadRequest(strings.NewReader(bad)); !errors.Is(err, ErrRefused) {
			t.Errorf("%.60q accepté : %v", bad, err)
		}
	}
}

func TestSafeURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://ghp_secret@github.com/a/b.git":     "https://github.com/a/b.git",
		"https://user:pass@gitlab.com/a/b.git":      "https://gitlab.com/a/b.git",
		"ssh://git:pass@git.example.com:2222/a.git": "ssh://git@git.example.com:2222/a.git",
		"git@github.com:a/b.git":                    "git@github.com:a/b.git",
		"https://github.com/a/b.git":                "https://github.com/a/b.git",
		"":                                          "",
		"::nimporte quoi":                           "(unreadable URL)",
	} {
		if got := SafeURL(in); got != want {
			t.Errorf("%q : %q, attendu %q", in, got, want)
		}
	}
}

// systemd-run : uid, gid et tranche du site, durée maximale, environnement fixe, git durci ;
// jamais en root.
func TestSystemdArgv(t *testing.T) {
	acct := module.SiteAccount{Name: "site", UID: 1001, GID: 1001, Home: "/home/site"}
	x := Extra{Env: []string{"GIT_SSH_COMMAND=ssh -x"}, Creds: map[string][]byte{"key": []byte("k"), "known_hosts": []byte("h")}, Args: []string{"-c", "a=b"}}
	argv := strings.Join(SystemdRunner{}.Argv(acct, "/home/site/htdocs/a", 30*time.Second, x, "/run/w3panel-git/c1", "status"), " ")
	for _, want := range []string{"/usr/bin/systemd-run --quiet --wait --pipe --collect", "--uid=1001 --gid=1001 --slice=user-1001.slice", "RuntimeMaxSec=30",
		"NoNewPrivileges=yes", "--setenv=GIT_CONFIG_GLOBAL=/dev/null", "--setenv=HOME=/home/site", "-- /usr/bin/git -C /home/site/htdocs/a -c core.hooksPath=/dev/null",
		"-c protocol.ext.allow=never", "-c credential.helper=", "--no-pager -c a=b status",
		"-p LoadCredential=key:/run/w3panel-git/c1/key -p LoadCredential=known_hosts:/run/w3panel-git/c1/known_hosts", "--setenv=GIT_SSH_COMMAND=ssh -x"} {
		if !strings.Contains(argv, want) {
			t.Errorf("absent : %q\n%s", want, argv)
		}
	}
	if _, err := (SystemdRunner{}).Git(ctx, module.SiteAccount{Name: "root", Home: "/root"}, "/root", time.Second, Extra{}, "status"); !errors.Is(err, ErrRefused) {
		t.Fatalf("git en root : %v", err)
	}
	// ARC2-013 : systemd ne développe pas les arguments de git. L'option est avant « -- », et
	// un message de commit avec « ${VAR} », « $$ » ou « $NOM » passe tel quel.
	msg := "Fix ${title} and $$ in $HOME"
	args := SystemdRunner{}.Argv(acct, "/home/site/htdocs/a", 30*time.Second, Extra{}, "", "commit", "-m", msg)
	sep := slices.Index(args, "--")
	if opt := slices.Index(args, "--expand-environment=no"); opt < 0 || opt > sep {
		t.Errorf("--expand-environment=no absent des options de systemd-run : %q", args)
	}
	if args[len(args)-1] != msg {
		t.Errorf("message de commit modifié : %q", args[len(args)-1])
	}
}

func gitT(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "init.defaultBranch=main", "-c", "commit.gpgsign=false"}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v : %v %s", args, err, out)
	}
}

func testAccount(t *testing.T) module.SiteAccount {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git absent")
	}
	home := t.TempDir()
	return module.SiteAccount{Name: "site", UID: os.Getuid(), GID: os.Getgid(), Home: home}
}

// Inspect : dossier absent, vide, sans dépôt, dépôt (branche sans « main », commit, origin sans
// identifiants, modifications suivies et renommage), .git en fichier, lien refusé.
func TestInspect(t *testing.T) {
	acct := testAccount(t)
	r := &directRunner{}
	in, err := Inspect(ctx, r, acct, "htdocs/a")
	if err != nil || in.Exists || in.Repo {
		t.Fatalf("absent : %+v %v", in, err)
	}
	os.MkdirAll(filepath.Join(acct.Home, "htdocs/a"), 0o750)
	if in, err = Inspect(ctx, r, acct, "htdocs/a"); err != nil || !in.Exists || !in.Empty || in.Repo {
		t.Fatalf("vide : %+v %v", in, err)
	}
	dir := filepath.Join(acct.Home, "htdocs/a")
	os.WriteFile(filepath.Join(dir, "index.php"), []byte("<?php\n"), 0o640)
	if in, err = Inspect(ctx, r, acct, "htdocs/a"); err != nil || in.Empty || in.Repo || len(r.calls) != 0 {
		t.Fatalf("sans dépôt : %+v %v %d appels", in, err, len(r.calls))
	}
	gitT(t, dir, "init", "-q", "-b", "production")
	gitT(t, dir, "add", "index.php")
	gitT(t, dir, "commit", "-q", "-m", "Première\tversion")
	gitT(t, dir, "remote", "add", "origin", "https://ghp_token@github.com/acme/site.git")
	if in, err = Inspect(ctx, r, acct, "htdocs/a"); err != nil || !in.Repo || in.Branch != "production" || len(in.Head) != 40 ||
		in.Subject != "Premièreversion" || in.Origin != "https://github.com/acme/site.git" || in.Dirty || in.Date == "" {
		t.Fatalf("dépôt : %+v %v", in, err)
	}
	if in.Author != "t <t@t>" || in.Body != "" || in.FilesCount != 1 || in.FilesMore ||
		!slices.Equal(in.Files, []CommitFile{{Path: "index.php", Added: 1}}) || in.Insertions != 1 || in.Deletions != 0 {
		t.Fatalf("détail du premier commit : %+v", in)
	}
	os.WriteFile(filepath.Join(dir, "index.php"), []byte("<?php echo 1;\n"), 0o640)
	os.WriteFile(filepath.Join(dir, "b.php"), []byte("x"), 0o640)
	gitT(t, dir, "add", "b.php")
	gitT(t, dir, "commit", "-q", "-m", "b")
	gitT(t, dir, "mv", "b.php", "c.php")
	os.WriteFile(filepath.Join(dir, "untracked.txt"), []byte("x"), 0o640)
	if in, err = Inspect(ctx, r, acct, "htdocs/a"); err != nil || !in.Dirty || !slices.Equal(in.Changes, []string{"c.php", "index.php"}) {
		t.Fatalf("modifications : %+v %v", in, err)
	}
	for _, c := range r.calls {
		if !slices.Contains(c, "core.hooksPath=/dev/null") {
			t.Fatalf("git non durci : %v", c)
		}
	}
	// Sous-dossier d'un dépôt : pas un dépôt à sa racine.
	os.MkdirAll(filepath.Join(dir, "sub"), 0o750)
	os.WriteFile(filepath.Join(dir, "sub", "x"), []byte("x"), 0o640)
	if in, err = Inspect(ctx, r, acct, "htdocs/a/sub"); err != nil || in.Repo {
		t.Fatalf("sous-dossier : %+v %v", in, err)
	}
	// .git en fichier (gitdir: vers un autre dossier) : jamais suivi.
	os.MkdirAll(filepath.Join(acct.Home, "htdocs/b"), 0o750)
	os.WriteFile(filepath.Join(acct.Home, "htdocs/b/.git"), []byte("gitdir: /home/autre/htdocs/.git\n"), 0o640)
	r.calls = nil
	if in, err = Inspect(ctx, r, acct, "htdocs/b"); err != nil || !in.GitFile || in.Repo || len(r.calls) != 0 {
		t.Fatalf("gitdir : %+v %v", in, err)
	}
	// Lien vers un dossier (d'un autre site, par exemple) : refusé.
	other := t.TempDir()
	os.Symlink(other, filepath.Join(acct.Home, "htdocs/lien"))
	if _, err = Inspect(ctx, r, acct, "htdocs/lien"); !errors.Is(err, ErrRefused) {
		t.Fatalf("lien suivi : %v", err)
	}
	os.Symlink(other, filepath.Join(acct.Home, "lienhaut"))
	if _, err = Inspect(ctx, r, acct, "lienhaut/x"); !errors.Is(err, ErrRefused) {
		t.Fatalf("lien intermédiaire suivi : %v", err)
	}
}

// Détail du commit actif (fenêtre « Commit actuel ») : message sur plusieurs lignes (caractères
// de contrôle retirés, tabulations en espaces), fichier binaire, nom avec espace, commit de fusion
// comparé à son premier parent, liste bornée à MaxCommitFiles avec totaux exacts.
func TestInspectCommitDetail(t *testing.T) {
	acct := testAccount(t)
	r := &directRunner{}
	dir := filepath.Join(acct.Home, "htdocs/a")
	os.MkdirAll(dir, 0o750)
	gitT(t, dir, "init", "-q", "-b", "main")
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("1\n2\n3\n"), 0o640)
	gitT(t, dir, "add", ".")
	gitT(t, dir, "commit", "-q", "-m", "Init")
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("1\nx\n"), 0o640)
	os.MkdirAll(filepath.Join(dir, "d"), 0o750)
	os.WriteFile(filepath.Join(dir, "d", "é c.bin"), []byte{0, 1, 2}, 0o640)
	gitT(t, dir, "add", ".")
	gitT(t, dir, "commit", "-q", "-m", "Titre", "-m", "Ligne 1\n\tindentée\x1b[31m\n\nFin")
	in, err := Inspect(ctx, r, acct, "htdocs/a")
	if err != nil || in.Subject != "Titre" || in.Body != "Ligne 1\n    indentée[31m\n\nFin" || in.FilesCount != 2 || in.Insertions != 1 || in.Deletions != 2 ||
		!slices.Equal(in.Files, []CommitFile{{Path: "a.txt", Added: 1, Deleted: 2}, {Path: "d/é c.bin", Binary: true}}) {
		t.Fatalf("commit : %+v %v", in, err)
	}
	// Fusion : fichiers apportés par la branche fusionnée (premier parent).
	gitT(t, dir, "checkout", "-q", "-b", "f")
	for i := range MaxCommitFiles + 5 {
		os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%03d", i)), []byte("x\n"), 0o640)
	}
	gitT(t, dir, "add", ".")
	gitT(t, dir, "commit", "-q", "-m", "Beaucoup")
	gitT(t, dir, "checkout", "-q", "main")
	os.WriteFile(filepath.Join(dir, "m.txt"), []byte("m\n"), 0o640)
	gitT(t, dir, "add", ".")
	gitT(t, dir, "commit", "-q", "-m", "Main")
	gitT(t, dir, "merge", "-q", "--no-ff", "--no-edit", "f")
	if in, err = Inspect(ctx, r, acct, "htdocs/a"); err != nil || in.FilesCount != MaxCommitFiles+5 || len(in.Files) != MaxCommitFiles ||
		in.Insertions != MaxCommitFiles+5 || in.FilesMore || in.Files[0].Path != "f000" {
		t.Fatalf("fusion : %+v %v", in, err)
	}
	// Sortie de git coupée à MaxOutput : dernière entrée ignorée, liste signalée partielle.
	head := strings.Repeat("a", 40) + "\x002026-12-04T10:00:00+01:00\x00n\x00\x00s\x00\x00\x00\n"
	var cut Inspection
	commitDetail(&cut, []byte(head+"1\t0\tx\x002\t0\ty\x001\t0\tcoup"), true)
	if cut.Author != "n" || cut.FilesCount != 2 || !cut.FilesMore || cut.Insertions != 3 {
		t.Fatalf("sortie coupée : %+v", cut)
	}
}

// fakeHost : compte d'un site seulement pour « site ».
type fakeHost struct{ acct module.SiteAccount }

func (f fakeHost) SiteAccount(name string) (module.SiteAccount, error) {
	if name != f.acct.Name {
		return module.SiteAccount{}, errors.New("compte refusé")
	}
	return f.acct, nil
}

func TestServe(t *testing.T) {
	acct := testAccount(t)
	os.MkdirAll(filepath.Join(acct.Home, "htdocs/a"), 0o750)
	var out strings.Builder
	code, err := Serve(ctx, fakeHost{acct}, Ops{Runner: &directRunner{}}, strings.NewReader(`{"op":"inspect","account":"site","dir":"htdocs/a"}`), &out)
	if code != 0 || err != nil || !strings.Contains(out.String(), `"exists":true`) {
		t.Fatalf("%d %v %s", code, err, out.String())
	}
	if code, _ := Serve(ctx, fakeHost{acct}, Ops{Runner: &directRunner{}}, strings.NewReader(`{"op":"inspect","account":"autre","dir":"htdocs/a"}`), &out); code != module.RootRefused {
		t.Fatalf("compte refusé : %d", code)
	}
	if code, _ := Serve(ctx, fakeHost{acct}, Ops{Runner: &directRunner{}}, strings.NewReader(`{"op":"inspect","account":"site","dir":"logs"}`), &out); code != module.RootRefused {
		t.Fatalf("dossier refusé : %d", code)
	}
}
