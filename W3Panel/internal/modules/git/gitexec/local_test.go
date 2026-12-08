package gitexec

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"w3panel/internal/module"
)

// Lot L1 : dépôt local du dossier du site (docs/todo_publication-git.md, §2.1).

func TestLocalRules(t *testing.T) {
	for _, ok := range []string{"htdocs/www.example.com", "htdocs/a"} {
		if err := CheckSiteDir(ok); err != nil {
			t.Errorf("%q refusé : %v", ok, err)
		}
	}
	for _, bad := range []string{"htdocs", "htdocs/a/b", "htdocs/a/public", "app", "app/a", "logs/a", "htdocs/.git", "htdocs/..", ""} {
		if err := CheckSiteDir(bad); !errors.Is(err, ErrRefused) {
			t.Errorf("%q accepté", bad)
		}
	}
	if err := checkPaths([]string{"index.php", "wp-content/themes/t/style.css", "-n", ":(glob)*", "a b/é.txt"}); err != nil {
		t.Errorf("chemins refusés : %v", err)
	}
	for _, bad := range []string{"", ".", "/etc/passwd", "../x", "a/../b", "a/./b", "a//b", "a/", ".git", ".git/config", "a/.GIT/x", "a\nb", "a\x00b",
		strings.Repeat("a", MaxPath+1)} {
		if err := checkPaths([]string{bad}); !errors.Is(err, ErrRefused) {
			t.Errorf("chemin %.40q accepté", bad)
		}
	}
	if err := checkPaths(make([]string, MaxPaths+1)); !errors.Is(err, ErrRefused) {
		t.Error("trop de chemins acceptés")
	}
	if CheckAuthor("W3Panel", "noreply@www.example.com") != nil || CheckAuthor("Jean Dupont", "123+jd@users.noreply.github.com") != nil {
		t.Error("auteur refusé")
	}
	for _, bad := range [][2]string{{"", "a@b.c"}, {"a<b", "a@b.c"}, {"a\nb", "a@b.c"}, {"a", "a"}, {"a", "a@b"}, {"a", "a b@c.d"}, {"a", "<a@b.c>"}} {
		if CheckAuthor(bad[0], bad[1]) == nil {
			t.Errorf("auteur %q accepté", bad)
		}
	}
	if checkMessage("Fix\n\n\tdetail") != nil {
		t.Error("message refusé")
	}
	for _, bad := range []string{"", "  \n", "a\x00b", "a\x1b[31m", strings.Repeat("a", MaxMessage+1)} {
		if checkMessage(bad) == nil {
			t.Errorf("message %.20q accepté", bad)
		}
	}

	// Demandes : dossier htdocs/<site> seul, champs réseau refusés, add ou unstage avec des
	// fichiers ou « tous », commit avec message et auteur, création avec empreinte.
	fp := strings.Repeat("a", 64)
	for _, ok := range []string{`{"op":"local-preview","account":"s","dir":"htdocs/a"}`, `{"op":"status","account":"s","dir":"htdocs/a"}`,
		`{"op":"add","account":"s","dir":"htdocs/a","files":["index.php"]}`, `{"op":"unstage","account":"s","dir":"htdocs/a","all":true}`,
		`{"op":"commit","account":"s","dir":"htdocs/a","message":"m","authorName":"n","authorEmail":"n@a.b"}`,
		`{"op":"local-init","account":"s","dir":"htdocs/a","branch":"main","fingerprint":"` + fp + `","authorName":"n","authorEmail":"n@a.b"}`} {
		if _, err := ReadRequest(strings.NewReader(ok)); err != nil {
			t.Errorf("%s refusée : %v", ok, err)
		}
	}
	for _, bad := range []string{`{"op":"status","account":"s","dir":"htdocs"}`, `{"op":"status","account":"s","dir":"htdocs/a/b"}`,
		`{"op":"status","account":"s","dir":"app"}`, `{"op":"status","account":"s","dir":"htdocs/a","url":"https://github.com/a/b"}`,
		`{"op":"add","account":"s","dir":"htdocs/a"}`, `{"op":"add","account":"s","dir":"htdocs/a","all":true,"files":["a"]}`,
		`{"op":"add","account":"s","dir":"htdocs/a","files":["../b"]}`, `{"op":"unstage","account":"s","dir":"htdocs/a","files":[".git/config"]}`,
		`{"op":"commit","account":"s","dir":"htdocs/a","authorName":"n","authorEmail":"n@a.b"}`,
		`{"op":"commit","account":"s","dir":"htdocs/a","message":"m"}`,
		`{"op":"local-init","account":"s","dir":"htdocs/a","branch":"main","authorName":"n","authorEmail":"n@a.b"}`,
		`{"op":"local-init","account":"s","dir":"htdocs/a","branch":"-x","fingerprint":"` + fp + `","authorName":"n","authorEmail":"n@a.b"}`,
		`{"op":"local-preview","account":"s","dir":"htdocs/a","gitignore":"` + strings.Repeat("a", MaxGitignore+1) + `"}`} {
		if _, err := ReadRequest(strings.NewReader(bad)); !errors.Is(err, ErrRefused) {
			t.Errorf("%.120s acceptée", bad)
		}
	}

	// Empreinte : ordre des chemins indifférent ; .gitignore et liste comptent.
	a := Fingerprint("x\n", false, []string{"b", "a"})
	if a != Fingerprint("x\n", false, []string{"a", "b"}) || a == Fingerprint("y\n", false, []string{"a", "b"}) ||
		a == Fingerprint("", true, []string{"a", "b"}) || a == Fingerprint("x\n", false, []string{"a"}) || !fingerprintRe.MatchString(a) {
		t.Error("empreinte")
	}

	// Modèle : fichiers sensibles toujours, règles de l'application, dépôts imbriqués littéraux.
	g := GitignoreTemplate(AppWordPress, []string{"wp-content/plugins/p[1]/", "a*b/"})
	for _, want := range []string{"\n.env\n", "\n*.sql\n", "\n*.sql.gz\n", "\nauth.json\n", "\n*.pem\n", "\n*.key\n", "\nid_rsa*\n", "\n.htpasswd\n",
		"\nwp-config.php\n", "\n/wp-content/uploads/\n", "\n/wp-content/plugins/p\\[1]/\n", "\n/a\\*b/\n"} {
		if !strings.Contains(g, want) {
			t.Errorf("modèle sans %q :\n%s", want, g)
		}
	}

	// Configuration locale (D19) : réglages d'un dépôt créé par git init, git clone, ou GitHub
	// permis ; tout ce qui lance un programme ou détourne git refusé ; adresse masquée.
	okCfg := "core.repositoryformatversion\n0\x00core.filemode\nfalse\x00core.bare\nfalse\x00core.logallrefupdates\ntrue\x00" +
		"remote.origin.url\ngit@github.com:a/b.git\x00remote.origin.fetch\n+refs/heads/*:refs/remotes/origin/*\x00branch.main.remote\norigin\x00" +
		"branch.main.merge\nrefs/heads/main\x00user.name\nJ\x00user.email\nj@a.b\x00pull.rebase\nfalse\x00extensions.objectformat\nsha256\x00"
	if bad := refusedConfig([]byte(okCfg)); len(bad) != 0 {
		t.Errorf("réglages courants refusés : %v", bad)
	}
	badCfg := "core.bare\ntrue\x00filter.lfs.clean\ngit-lfs clean\x00diff.x.textconv\nsh\x00gpg.program\nx\x00commit.gpgsign\ntrue\x00include.path\n/x\x00" +
		"includeif.gitdir:/x/.path\ny\x00url.https://ghp_secret@github.com/.insteadof\nhttps://github.com/\x00remote.origin.pushurl\nx\x00" +
		"core.sshcommand\nx\x00core.worktree\n/x\x00core.fsmonitor\nx\x00core.hookspath\n/x\x00alias.x\n!sh\x00extensions.worktreeconfig\ntrue\x00" +
		"merge.x.driver\nx\x00core.pager\nx\x00credential.helper\nstore\x00core.repositoryformatversion\n2\x00branch.main.pushremote\nx\x00novalue\x00"
	bad := refusedConfig([]byte(badCfg))
	if len(bad) != 21 || strings.Contains(strings.Join(bad, " "), "secret") || !slices.Contains(bad, "url.*.insteadof") || !slices.Contains(bad, "filter.lfs.clean") {
		t.Errorf("réglages refusés : %d %v", len(bad), bad)
	}
}

func TestDetectApp(t *testing.T) {
	for app, files := range map[string][]string{
		AppWordPress: {"wp-load.php"}, AppDrupal: {"web/core/lib/Drupal.php"}, AppLaravel: {"artisan", "bootstrap/app.php", "package.json"},
		AppSymfony: {"bin/console", "symfony.lock"}, AppCodeIgniter: {"spark", "app/Config/App.php"}, AppNode: {"package.json"},
		AppPython: {"manage.py"}, AppGeneric: {"index.php", "artisan"},
	} {
		if got := DetectApp(func(rel string) bool { return slices.Contains(files, rel) }); got != app {
			t.Errorf("%v : %s, attendu %s", files, got, app)
		}
	}
	for _, m := range appMarkers {
		if DetectApp(func(rel string) bool { return rel == m }) == "" {
			t.Errorf("repère %s", m)
		}
	}
}

// localEnv : site « site », dossier htdocs/s, git lancé directement (directRunner).
type localEnv struct {
	t    *testing.T
	acct module.SiteAccount
	r    *directRunner
	site string
}

func newLocalEnv(t *testing.T) *localEnv {
	acct := testAccount(t)
	old := ScanRoot
	ScanRoot = filepath.Join(t.TempDir(), "scan")
	t.Cleanup(func() { ScanRoot = old })
	site := filepath.Join(acct.Home, "htdocs/s")
	if err := os.MkdirAll(site, 0o750); err != nil {
		t.Fatal(err)
	}
	return &localEnv{t: t, acct: acct, r: &directRunner{}, site: site}
}

// do : demande passée par Serve (JSON contrôlé, réponse JSON).
func (e *localEnv) do(req Request) (*Response, error) {
	e.t.Helper()
	req.Account = "site"
	if req.Dir == "" {
		req.Dir = "htdocs/s"
	}
	if req.Op == OpCommit || req.Op == OpLocalInit {
		req.AuthorName, req.AuthorEmail = "Site Owner", "noreply@www.example.com"
	}
	b, err := json.Marshal(req)
	if err != nil {
		e.t.Fatal(err)
	}
	var out bytes.Buffer
	if _, err := Serve(ctx, fakeHost{e.acct}, Ops{Runner: e.r}, bytes.NewReader(b), &out); err != nil {
		return nil, err
	}
	var resp Response
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		e.t.Fatalf("réponse %s : %v", out.String(), err)
	}
	return &resp, nil
}

func (e *localEnv) must(req Request) *Response {
	e.t.Helper()
	resp, err := e.do(req)
	if err != nil {
		e.t.Fatalf("%s : %v", req.Op, err)
	}
	return resp
}

// ok : réponse sans échec.
func (e *localEnv) ok(req Request) *Response {
	e.t.Helper()
	resp := e.must(req)
	if resp.Failure != nil {
		e.t.Fatalf("%s : %+v", req.Op, resp.Failure)
	}
	return resp
}

// fails : échec attendu, de nature kind.
func (e *localEnv) fails(req Request, kind string) *Response {
	e.t.Helper()
	resp := e.must(req)
	if resp.Failure == nil || resp.Failure.Kind != kind {
		e.t.Fatalf("%s : échec %s attendu, %+v %+v", req.Op, kind, resp.Failure, resp.Local)
	}
	return resp
}

func (e *localEnv) write(rel, body string) {
	e.t.Helper()
	p := filepath.Join(e.site, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o640); err != nil {
		e.t.Fatal(err)
	}
}

// gitOut : sortie de git dans dir (dépôt et copie de travail explicites).
func gitOut(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"--git-dir=" + dir + "/.git", "--work-tree=" + dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git %v : %v", args, err)
	}
	return string(out)
}

func lines(s string) []string {
	if s = strings.TrimSpace(s); s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// Création : aperçu sans rien écrire (modèle WordPress, fichiers sensibles et téléversés écartés,
// .gitignore d'un sous-dossier respecté, dépôt imbriqué ajouté au modèle), refus si la liste a
// changé, création (.gitignore 0640, dépôt sans hook, premier commit de l'auteur du site), dépôt
// de htdocs jamais utilisé, deuxième création refusée, aperçu d'un dossier qui a un dépôt.
func TestLocalCreate(t *testing.T) {
	e := newLocalEnv(t)
	htdocs := filepath.Dir(e.site)
	gitT(t, htdocs, "init", "-q") // dépôt plus haut : jamais utilisé
	for name, body := range map[string]string{"index.php": "<?php\n", "wp-load.php": "<?php\n", "wp-config.php": "<?php // secret\n",
		"wp-content/themes/t/style.css": "body{}\n", "wp-content/uploads/2026/photo.jpg": "jpg", "dump.sql": "INSERT", ".env": "KEY=1",
		"sub/.gitignore": "!keep.sql\n", "sub/keep.sql": "-- gardé par sub/.gitignore", "wp-content/plugins/p/p.php": "<?php\n"} {
		e.write(name, body)
	}
	plugin := filepath.Join(e.site, "wp-content/plugins/p")
	gitT(t, plugin, "init", "-q")
	gitT(t, plugin, "add", ".")
	gitT(t, plugin, "commit", "-q", "-m", "plugin")

	p := e.ok(Request{Op: OpLocalPreview}).Preview
	want := []string{".gitignore", "index.php", "sub/.gitignore", "sub/keep.sql", "wp-content/themes/t/style.css", "wp-load.php"}
	if p == nil || p.App != AppWordPress || p.GitignoreKept || p.Files != len(want) || p.Nested != nil || !fingerprintRe.MatchString(p.Fingerprint) ||
		!strings.Contains(p.Gitignore, "\nwp-config.php\n") || !strings.Contains(p.Gitignore, "\n/wp-content/plugins/p/\n") ||
		!slices.Equal(p.Excluded, []string{".env", "dump.sql", "wp-config.php", "wp-content/plugins/p/", "wp-content/uploads/"}) || p.ExcludedCount != 5 {
		t.Fatalf("aperçu : %+v", p)
	}
	if p.Fingerprint != Fingerprint(p.Gitignore, false, want) {
		t.Fatal("empreinte de l'aperçu")
	}
	if _, err := os.Lstat(filepath.Join(e.site, ".gitignore")); !os.IsNotExist(err) {
		t.Fatal("aperçu : .gitignore écrit")
	}
	if _, err := os.Lstat(filepath.Join(e.site, ".git")); !os.IsNotExist(err) {
		t.Fatal("aperçu : dépôt créé")
	}
	if left, _ := os.ReadDir(ScanRoot); len(left) != 0 {
		t.Fatalf("dépôt temporaire gardé : %v", left)
	}

	// Liste changée depuis l'aperçu : refus, rien n'est écrit ; nouvel aperçu, puis création.
	e.fails(Request{Op: OpLocalInit, Branch: "main", Fingerprint: strings.Repeat("0", 64)}, FailChanged)
	e.write("new.php", "<?php\n")
	e.fails(Request{Op: OpLocalInit, Branch: "main", Fingerprint: p.Fingerprint}, FailChanged)
	if _, err := os.Lstat(filepath.Join(e.site, ".git")); !os.IsNotExist(err) {
		t.Fatal("refus : dépôt créé")
	}
	p = e.ok(Request{Op: OpLocalPreview}).Preview
	resp := e.ok(Request{Op: OpLocalInit, Branch: "main", Fingerprint: p.Fingerprint, Message: "Site published by W3Panel"})
	s := resp.Local
	if s == nil || s.Branch != "main" || len(s.Head) != 40 || s.Subject != "Site published by W3Panel" || s.StagedCount+s.NotStagedCount+s.NewCount != 0 ||
		s.Ignored != 5 || s.TrackedIgnored != nil {
		t.Fatalf("création : %+v", s)
	}
	committed := lines(gitOut(t, e.site, "ls-files"))
	if !slices.Equal(committed, []string{".gitignore", "index.php", "new.php", "sub/.gitignore", "sub/keep.sql", "wp-content/themes/t/style.css", "wp-load.php"}) {
		t.Fatalf("fichiers du commit : %v", committed)
	}
	if a := strings.TrimSpace(gitOut(t, e.site, "log", "-1", "--format=%an <%ae>|%cn <%ce>")); a != "Site Owner <noreply@www.example.com>|Site Owner <noreply@www.example.com>" {
		t.Fatalf("auteur : %q", a)
	}
	if fi, err := os.Lstat(filepath.Join(e.site, ".gitignore")); err != nil || fi.Mode().Perm() != 0o640 {
		t.Fatalf(".gitignore : %v %v", fi, err)
	}
	if b, _ := os.ReadFile(filepath.Join(e.site, ".gitignore")); string(b) != p.Gitignore {
		t.Fatal(".gitignore écrit différent de l'aperçu")
	}
	if _, err := os.Lstat(filepath.Join(e.site, ".git/hooks")); !os.IsNotExist(err) {
		t.Fatal("dépôt créé avec des hooks d'exemple")
	}
	if strings.TrimSpace(gitOut(t, e.site, "config", "--local", "core.fileMode")) != "false" {
		t.Fatal("core.fileMode")
	}
	if out := gitOut(t, htdocs, "ls-files", "--cached"); out != "" {
		t.Fatalf("dépôt de htdocs utilisé : %q", out)
	}
	for _, c := range e.r.calls {
		if slices.Contains(c, "add") && !slices.Contains(c, "--git-dir="+e.site+"/.git") {
			t.Fatalf("git sans --git-dir : %v", c)
		}
	}

	// Déjà un dépôt : création refusée ; l'aperçu le reprend.
	e.fails(Request{Op: OpLocalInit, Branch: "main", Fingerprint: p.Fingerprint}, FailState)
	resp = e.ok(Request{Op: OpLocalPreview})
	if resp.Preview == nil || !resp.Preview.Existing || resp.Preview.App != AppWordPress || resp.Local == nil || resp.Local.Head != s.Head {
		t.Fatalf("aperçu d'un dépôt : %+v %+v", resp.Preview, resp.Local)
	}

	// .gitignore reçu (modifié dans l'aperçu) et dépôt imbriqué qu'il n'écarte pas : refus.
	e2 := newLocalEnv(t)
	e2.write("index.php", "<?php\n")
	e2.write("lib/x/a.php", "<?php\n")
	gitT(t, filepath.Join(e2.site, "lib/x"), "init", "-q")
	p = e2.ok(Request{Op: OpLocalPreview, Gitignore: "*.log"}).Preview
	if p.Gitignore != "*.log\n" || !slices.Equal(p.Nested, []string{"lib/x/"}) {
		t.Fatalf("aperçu avec .gitignore reçu : %+v", p)
	}
	e2.fails(Request{Op: OpLocalInit, Branch: "dev", Gitignore: "*.log", Fingerprint: p.Fingerprint}, FailNested)
	p = e2.ok(Request{Op: OpLocalPreview, Gitignore: "*.log\n/lib/x/\n"}).Preview
	if s := e2.ok(Request{Op: OpLocalInit, Branch: "dev", Gitignore: "*.log\n/lib/x/\n", Fingerprint: p.Fingerprint}).Local; s.Branch != "dev" || s.Subject != "Initial commit" {
		t.Fatalf("création sur dev : %+v", s)
	}

	// .gitignore du site gardé tel quel.
	e3 := newLocalEnv(t)
	e3.write(".gitignore", "secret.txt\n")
	e3.write("secret.txt", "x")
	e3.write("a.txt", "a")
	p = e3.ok(Request{Op: OpLocalPreview, Gitignore: "ignoré\n"}).Preview
	if !p.GitignoreKept || p.Gitignore != "" || p.Files != 2 || !slices.Equal(p.Excluded, []string{"secret.txt"}) || p.App != AppGeneric {
		t.Fatalf("aperçu avec .gitignore gardé : %+v", p)
	}
	e3.ok(Request{Op: OpLocalInit, Branch: "main", Fingerprint: p.Fingerprint})
	if b, _ := os.ReadFile(filepath.Join(e3.site, ".gitignore")); string(b) != "secret.txt\n" {
		t.Fatal(".gitignore du site changé")
	}
}

// Dossiers refusés : htdocs, sous-dossier, autre dossier (demande refusée) ; lien vers un autre
// dossier ; dossier absent ; .git en fichier.
func TestLocalDirs(t *testing.T) {
	e := newLocalEnv(t)
	for _, dir := range []string{"htdocs", "htdocs/s/sub", "app", "htdocs/../s"} {
		if _, err := e.do(Request{Op: OpLocalPreview, Dir: dir}); !errors.Is(err, ErrRefused) {
			t.Errorf("%s : %v", dir, err)
		}
	}
	other := t.TempDir()
	os.WriteFile(filepath.Join(other, "x.php"), []byte("x"), 0o640)
	os.Symlink(other, filepath.Join(e.acct.Home, "htdocs/lien"))
	if _, err := e.do(Request{Op: OpLocalPreview, Dir: "htdocs/lien"}); !errors.Is(err, ErrRefused) {
		t.Errorf("lien : %v", err)
	}
	e.fails(Request{Op: OpLocalPreview, Dir: "htdocs/absent"}, FailState)
	e.fails(Request{Op: OpStatus, Dir: "htdocs/absent"}, FailNoRepo)
	e.fails(Request{Op: OpStatus}, FailNoRepo) // sans dépôt
	e.write(".git", "gitdir: /home/autre/htdocs/x/.git\n")
	e.fails(Request{Op: OpLocalPreview}, FailState)
	e.fails(Request{Op: OpStatus}, FailState)
}

// Dépôt du client repris : contrôles (D18, D19), refus tant qu'un problème reste, dépôt sans
// commit accepté.
func TestLocalAdopt(t *testing.T) {
	e := newLocalEnv(t)
	gitT(t, e.site, "init", "-q", "-b", "main")
	e.write("index.php", "<?php\n")
	e.write("wp-config.php", "<?php // secret\n")
	// Dépôt sans commit : repris, état vide.
	resp := e.ok(Request{Op: OpLocalPreview})
	if !resp.Preview.Existing || resp.Local.Head != "" || resp.Local.Branch != "main" || resp.Local.NewCount != 2 {
		t.Fatalf("dépôt sans commit : %+v %+v", resp.Preview, resp.Local)
	}
	gitT(t, e.site, "add", ".")
	gitT(t, e.site, "commit", "-q", "-m", "client")
	e.write(".gitignore", "wp-config.php\n")
	s := e.ok(Request{Op: OpStatus}).Local
	if !slices.Equal(s.TrackedIgnored, []string{"wp-config.php"}) || s.TrackedIgnoredCount != 1 || !slices.Equal(s.New, []string{".gitignore"}) {
		t.Fatalf("fichier suivi écarté (D18) : %+v", s)
	}

	gitDir := filepath.Join(e.site, ".git")
	for _, c := range []struct {
		name, kind string
		set, unset func()
	}{
		{"alternates", FailState, func() {
			os.WriteFile(filepath.Join(gitDir, "objects/info/alternates"), []byte("/home/autre/.git/objects\n"), 0o640)
		},
			func() { os.Remove(filepath.Join(gitDir, "objects/info/alternates")) }},
		{"commondir", FailState, func() { os.WriteFile(filepath.Join(gitDir, "commondir"), []byte("../x\n"), 0o640) },
			func() { os.Remove(filepath.Join(gitDir, "commondir")) }},
		{"fusion en cours", FailInProgress, func() { os.WriteFile(filepath.Join(gitDir, "MERGE_HEAD"), []byte(strings.Repeat("a", 40)+"\n"), 0o640) },
			func() { os.Remove(filepath.Join(gitDir, "MERGE_HEAD")) }},
		{"rebase en cours", FailInProgress, func() { os.MkdirAll(filepath.Join(gitDir, "rebase-merge"), 0o750) },
			func() { os.RemoveAll(filepath.Join(gitDir, "rebase-merge")) }},
		{"filtre", FailConfig, func() { gitT(t, e.site, "config", "filter.x.clean", "sh -c id") },
			func() { gitT(t, e.site, "config", "--remove-section", "filter.x") }},
		{"signature", FailConfig, func() { gitT(t, e.site, "config", "gpg.program", "/nonexistent/gpg") },
			func() { gitT(t, e.site, "config", "--remove-section", "gpg") }},
		{"inclusion", FailConfig, func() { gitT(t, e.site, "config", "include.path", "/nonexistent/lp-include") },
			func() { gitT(t, e.site, "config", "--remove-section", "include") }},
		{"config en lien", FailConfig, func() {
			os.Rename(filepath.Join(gitDir, "config"), filepath.Join(gitDir, "config.real"))
			os.Symlink("config.real", filepath.Join(gitDir, "config"))
		}, func() {
			os.Remove(filepath.Join(gitDir, "config"))
			os.Rename(filepath.Join(gitDir, "config.real"), filepath.Join(gitDir, "config"))
		}},
	} {
		c.set()
		for _, op := range []string{OpLocalPreview, OpStatus, OpAdd} {
			req := Request{Op: op}
			if op == OpAdd {
				req.All = true
			}
			e.fails(req, c.kind)
		}
		c.unset()
		e.ok(Request{Op: OpStatus})
	}
	// Adresse avec jeton dans un réglage refusé : jamais dans le message.
	gitT(t, e.site, "config", "url.https://ghp_secret@github.com/.insteadOf", "https://github.com/")
	if f := e.fails(Request{Op: OpStatus}, FailConfig).Failure; strings.Contains(f.Detail, "secret") || !strings.Contains(f.Detail, "url.*.insteadof") {
		t.Fatalf("réglage masqué : %+v", f)
	}
	gitT(t, e.site, "config", "--remove-section", "url.https://ghp_secret@github.com/")
	// HEAD détachée.
	gitT(t, e.site, "checkout", "-q", "--detach")
	e.fails(Request{Op: OpStatus}, FailState)
	gitT(t, e.site, "checkout", "-q", "main")
	e.ok(Request{Op: OpStatus})
}

// Add, unstage, commit : fichiers choisis, suppression ajoutée, fichier écarté refusé (jamais
// -f), unstage sans toucher aux fichiers, commit sans rien d'ajouté refusé, « tous ».
func TestLocalAddCommit(t *testing.T) {
	e := newLocalEnv(t)
	e.write("index.php", "<?php\n")
	e.write("old.php", "<?php\n")
	e.write(".gitignore", "*.sql\n")
	p := e.ok(Request{Op: OpLocalPreview}).Preview
	first := e.ok(Request{Op: OpLocalInit, Branch: "main", Fingerprint: p.Fingerprint}).Local.Head

	e.write("index.php", "<?php echo 1;\n")
	os.Remove(filepath.Join(e.site, "old.php"))
	e.write("new.php", "<?php\n")
	e.write("-n.php", "<?php\n") // nom qui ressemble à une option
	e.write("secret.sql", "x")
	s := e.ok(Request{Op: OpStatus}).Local
	if s.StagedCount != 0 || !slices.Equal(s.NotStaged, []FileChange{{"index.php", "modified"}, {"old.php", "deleted"}}) ||
		!slices.Equal(s.New, []string{"-n.php", "new.php"}) || s.Ignored != 1 {
		t.Fatalf("état : %+v", s)
	}
	s = e.ok(Request{Op: OpAdd, Files: []string{"new.php", "old.php", "-n.php"}}).Local
	if !slices.Equal(s.Staged, []FileChange{{"-n.php", "added"}, {"new.php", "added"}, {"old.php", "deleted"}}) ||
		!slices.Equal(s.NotStaged, []FileChange{{"index.php", "modified"}}) || s.NewCount != 0 {
		t.Fatalf("add : %+v", s)
	}
	if f := e.fails(Request{Op: OpAdd, Files: []string{"secret.sql"}}, FailIgnored).Failure; !strings.Contains(f.Detail, "secret.sql") {
		t.Fatalf("fichier écarté : %+v", f)
	}
	e.fails(Request{Op: OpAdd, Files: []string{"absent.php"}}, FailOther)
	// Dossier nommé : ses fichiers écartés sont laissés de côté ; fichier dans un dossier écarté,
	// dossier écarté : refusés, rien n'est ajouté.
	os.WriteFile(filepath.Join(e.site, ".gitignore"), []byte("*.sql\n/wc/uploads/\n"), 0o640)
	e.write("wc/uploads/a.jpg", "jpg")
	e.write("wc/themes/t.css", "x")
	e.write("wc/db.sql", "x")
	for _, bad := range [][]string{{"wc/uploads/a.jpg"}, {"wc/uploads"}, {"wc/db.sql", "wc/themes/t.css"}} {
		e.fails(Request{Op: OpAdd, Files: bad}, FailIgnored)
	}
	if s = e.ok(Request{Op: OpStatus}).Local; s.StagedCount != 3 {
		t.Fatalf("ajouté malgré le refus : %+v", s)
	}
	s = e.ok(Request{Op: OpAdd, Files: []string{"wc", ".gitignore"}}).Local
	if !slices.Equal(s.Staged, []FileChange{{"-n.php", "added"}, {".gitignore", "modified"}, {"new.php", "added"}, {"old.php", "deleted"}, {"wc/themes/t.css", "added"}}) {
		t.Fatalf("add d'un dossier : %+v", s)
	}
	e.ok(Request{Op: OpUnstage, Files: []string{"wc", ".gitignore"}})
	os.RemoveAll(filepath.Join(e.site, "wc"))
	os.WriteFile(filepath.Join(e.site, ".gitignore"), []byte("*.sql\n"), 0o640)
	s = e.ok(Request{Op: OpUnstage, Files: []string{"new.php"}}).Local
	if !slices.Equal(s.New, []string{"new.php"}) || s.StagedCount != 2 || read(t, filepath.Join(e.site, "new.php")) != "<?php\n" {
		t.Fatalf("unstage : %+v", s)
	}
	s = e.ok(Request{Op: OpCommit, Message: "Remove old.php\n\nand add -n.php"}).Local
	if s.Head == first || s.Subject != "Remove old.php" || s.StagedCount != 0 || !slices.Equal(s.New, []string{"new.php"}) || s.NotStagedCount != 1 {
		t.Fatalf("commit : %+v", s)
	}
	if body := gitOut(t, e.site, "log", "-1", "--format=%B"); body != "Remove old.php\n\nand add -n.php\n\n" {
		t.Fatalf("message : %q", body)
	}
	e.fails(Request{Op: OpCommit, Message: "rien"}, FailNothing)

	// Tous : modifiés et nouveaux ajoutés (le fichier écarté non) ; tous retirés, fichiers
	// intacts ; puis commit.
	s = e.ok(Request{Op: OpAdd, All: true}).Local
	if !slices.Equal(s.Staged, []FileChange{{"index.php", "modified"}, {"new.php", "added"}}) || s.NewCount != 0 || s.Ignored != 1 {
		t.Fatalf("add de tout : %+v", s)
	}
	s = e.ok(Request{Op: OpUnstage, All: true}).Local
	if s.StagedCount != 0 || s.NotStagedCount != 1 || !slices.Equal(s.New, []string{"new.php"}) || read(t, filepath.Join(e.site, "index.php")) != "<?php echo 1;\n" {
		t.Fatalf("unstage de tout : %+v", s)
	}
	e.ok(Request{Op: OpAdd, All: true})
	if s = e.ok(Request{Op: OpCommit, Message: "All"}).Local; s.StagedCount+s.NotStagedCount+s.NewCount != 0 || s.Subject != "All" {
		t.Fatalf("commit de tout : %+v", s)
	}
	// Dépôt imbriqué dans un add : refusé.
	e.write("lib/x/a.php", "<?php\n")
	gitT(t, filepath.Join(e.site, "lib/x"), "init", "-q")
	e.fails(Request{Op: OpAdd, All: true}, FailNested)
	e.fails(Request{Op: OpAdd, Files: []string{"lib"}}, FailNested)
	for _, c := range e.r.calls {
		if slices.Contains(c, "-f") || slices.Contains(c, "--force") {
			t.Fatalf("git appelé avec -f : %v", c)
		}
	}
}

// Modèles : les fichiers sensibles de chaque application sont écartés (aperçu, liste complète).
func TestLocalTemplates(t *testing.T) {
	sensitive := []string{".env", ".env.local", "auth.json", "db.sql", "db.sql.gz", "cert.pem", "server.key", "id_rsa", "id_ed25519.pub", ".htpasswd",
		"site.bak", "site.tar.gz", "error_log", "debug.log"}
	for app, c := range map[string]struct{ markers, private, kept []string }{
		AppWordPress:   {[]string{"wp-load.php"}, []string{"wp-config.php", "wp-content/uploads/a.jpg", "wp-content/cache/x"}, []string{"wp-load.php"}},
		AppDrupal:      {[]string{"core/lib/Drupal.php"}, []string{"sites/default/settings.php", "sites/default/files/a.jpg", "vendor/a.php"}, []string{"core/lib/Drupal.php"}},
		AppLaravel:     {[]string{"artisan", "bootstrap/app.php"}, []string{"vendor/a.php", "node_modules/a.js", "storage/oauth-private.key"}, []string{"artisan"}},
		AppSymfony:     {[]string{"bin/console", "symfony.lock"}, []string{"vendor/a.php", "var/cache/x", "public/bundles/x.css"}, []string{"bin/console"}},
		AppCodeIgniter: {[]string{"spark", "app/Config/App.php"}, []string{"vendor/a.php", "writable/logs/x.php"}, []string{"spark"}},
		AppNode:        {[]string{"package.json"}, []string{"node_modules/a.js"}, []string{"package.json"}},
		AppPython:      {[]string{"manage.py"}, []string{"__pycache__/a.pyc", "venv/bin/python", "a.pyc"}, []string{"manage.py"}},
		AppGeneric:     {[]string{"index.php"}, nil, []string{"index.php"}},
	} {
		e := newLocalEnv(t)
		for _, f := range append(append(append([]string{}, c.markers...), c.private...), sensitive...) {
			e.write(f, "x")
		}
		fd, _, err := openSiteDir(e.acct, "htdocs/s")
		if err != nil {
			t.Fatal(err)
		}
		p, files, f, err := Ops{Runner: e.r}.scan(ctx, e.acct, "htdocs/s", fd, "")
		os.NewFile(uintptr(fd), "").Close()
		if err != nil || f != nil || p.App != app {
			t.Fatalf("%s : %+v %v %v", app, p, f, err)
		}
		for _, k := range c.kept {
			if !slices.Contains(files, k) {
				t.Errorf("%s : %s écarté", app, k)
			}
		}
		for _, s := range append(append([]string{}, c.private...), sensitive...) {
			if slices.Contains(files, s) {
				t.Errorf("%s : %s retenu", app, s)
			}
		}
	}
}

// D7 : 100 Mo par fichier et 1 Go au total (fichiers creux : rien n'est écrit sur le disque).
func TestLocalLimits(t *testing.T) {
	e := newLocalEnv(t)
	e.write("index.php", "<?php\n")
	sparse := func(rel string, size int64) {
		e.write(rel, "")
		if err := os.Truncate(filepath.Join(e.site, rel), size); err != nil {
			t.Fatal(err)
		}
	}
	sparse("big.zip", MaxFileSize+1)
	p := e.ok(Request{Op: OpLocalPreview}).Preview
	if !slices.Equal(p.TooLarge, []FileSize{{"big.zip", MaxFileSize + 1}}) || p.TotalTooLarge || p.Largest[0].Path != "big.zip" {
		t.Fatalf("aperçu : %+v", p)
	}
	if f := e.fails(Request{Op: OpLocalInit, Branch: "main", Fingerprint: p.Fingerprint}, FailTooLarge).Failure; !strings.Contains(f.Detail, "big.zip (100 MB)") {
		t.Fatalf("refus : %+v", f)
	}
	os.Remove(filepath.Join(e.site, "big.zip"))
	for i := range 11 {
		sparse("media/v"+string(rune('a'+i))+".mp4", 99<<20)
	}
	p = e.ok(Request{Op: OpLocalPreview}).Preview
	if len(p.TooLarge) != 0 || !p.TotalTooLarge {
		t.Fatalf("total : %+v", p)
	}
	e.fails(Request{Op: OpLocalInit, Branch: "main", Fingerprint: p.Fingerprint}, FailTooLarge)
	os.RemoveAll(filepath.Join(e.site, "media"))
	p = e.ok(Request{Op: OpLocalPreview}).Preview
	e.ok(Request{Op: OpLocalInit, Branch: "main", Fingerprint: p.Fingerprint})
	// Add : fichier trop gros refusé, même choisi seul ; total des fichiers suivis plus ajoutés.
	sparse("big.zip", MaxFileSize+1)
	e.fails(Request{Op: OpAdd, Files: []string{"big.zip"}}, FailTooLarge)
	e.fails(Request{Op: OpAdd, All: true}, FailTooLarge)
	os.Remove(filepath.Join(e.site, "big.zip"))
	for i := range 11 {
		sparse("media/v"+string(rune('a'+i))+".mp4", 99<<20)
	}
	if f := e.fails(Request{Op: OpAdd, All: true}, FailTooLarge).Failure; !strings.Contains(f.Detail, "1 GB") {
		t.Fatalf("total : %+v", f)
	}
	if s := e.ok(Request{Op: OpStatus}).Local; s.StagedCount != 0 {
		t.Fatalf("ajouté malgré le refus : %+v", s)
	}
}
