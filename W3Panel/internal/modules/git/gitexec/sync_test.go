package gitexec

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"w3panel/internal/module"
)

// Lot L2 : liaison, push et pull du dépôt local (docs/todo_publication-git.md, §2.2, §2.3).

func TestSyncRules(t *testing.T) {
	for raw, want := range map[string]string{"git@github.com:acme/site.git": "https://github.com/acme/site.git",
		"ssh://git@git.example.com:2222/srv/app.git": "https://git.example.com/srv/app.git"} {
		r, _ := ParseURL(raw)
		if got := HTTPSURL(r); got != want {
			t.Errorf("%s : %s", raw, got)
		}
	}
	for name, ok := range map[string]bool{"README.md": true, "readme": true, "LICENSE": true, "license.txt": true, ".gitignore": true,
		"index.php": false, ".github": false, "CONTRIBUTING.md": false} {
		if ProviderFile(name) != ok {
			t.Errorf("%s", name)
		}
	}
	base := `"account":"s","dir":"htdocs/a","url":"git@github.com:a/b.git"`
	for _, ok := range []string{`{"op":"remote-check",` + base + `,"branch":"main"}`, `{"op":"link",` + base + `}`,
		`{"op":"push",` + base + `,"branch":"main","key":"k"}`, `{"op":"pull",` + base + `,"branch":"main","authorName":"n","authorEmail":"n@a.b"}`,
		`{"op":"pull","account":"s","dir":"htdocs/a","url":"https://github.com/a/b.git","branch":"main","authorName":"n","authorEmail":"n@a.b"}`} {
		if _, err := ReadRequest(strings.NewReader(ok)); err != nil {
			t.Errorf("%s : %v", ok, err)
		}
	}
	for _, bad := range []string{`{"op":"push","account":"s","dir":"htdocs/a","url":"https://github.com/a/b.git","branch":"main"}`,
		`{"op":"pull",` + base + `,"branch":"main"}`, `{"op":"push",` + base + `}`, `{"op":"remote-check","account":"s","dir":"htdocs/a/b","url":"git@github.com:a/b.git","branch":"main"}`,
		`{"op":"push","account":"s","dir":"htdocs/a","url":"file:///srv/x.git","branch":"main"}`, `{"op":"push",` + base + `,"branch":"main","files":["a"]}`,
		`{"op":"link","account":"s","dir":"htdocs/a"}`} {
		if _, err := ReadRequest(strings.NewReader(bad)); !errors.Is(err, ErrRefused) {
			t.Errorf("%s accepté : %v", bad, err)
		}
	}
	if f := classify([]byte("ERROR: The key you are authenticating with has been marked as read only.\nfatal: Could not read from remote repository.")); f.Kind != FailReadOnly {
		t.Errorf("lecture seule : %+v", f)
	}
}

// syncEnv : site htdocs/s avec un dépôt local (lot L1), dépôts nus sur le faux serveur SSH.
type syncEnv struct {
	*netEnv
	t    *testing.T
	site string
}

func newSyncEnv(t *testing.T) *syncEnv {
	n := newNetEnv(t)
	old, oldAnon := ScanRoot, Anonymous
	ScanRoot = filepath.Join(t.TempDir(), "scan")
	Anonymous = func(context.Context, Ops, module.SiteAccount, string) bool { return false }
	t.Cleanup(func() { ScanRoot, Anonymous = old, oldAnon })
	e := &syncEnv{netEnv: n, t: t, site: filepath.Join(n.acct.Home, "htdocs/s")}
	e.write("index.php", "<?php echo 'site';\n")
	e.write("style.css", "body{}\n")
	p := e.ok(Request{Op: OpLocalPreview}).Preview
	e.ok(Request{Op: OpLocalInit, Branch: "main", Fingerprint: p.Fingerprint, AuthorName: "Site Owner", AuthorEmail: "owner@www.example.com"})
	return e
}

func (e *syncEnv) write(rel, body string) {
	p := filepath.Join(e.site, rel)
	os.MkdirAll(filepath.Dir(p), 0o750)
	if err := os.WriteFile(p, []byte(body), 0o640); err != nil {
		e.t.Fatal(err)
	}
}

// do : demande au site « site », dossier htdocs/s ; refus de w3panel-root : erreur.
func (e *syncEnv) do(req Request) (*Response, error) {
	e.t.Helper()
	req.Account, req.Dir = "site", "htdocs/s"
	return e.serve(e.t, req)
}

func (e *syncEnv) ok(req Request) *Response {
	e.t.Helper()
	resp, err := e.do(req)
	if err != nil || resp.Failure != nil {
		e.t.Fatalf("%s : %+v %v", req.Op, resp, err)
	}
	return resp
}

func (e *syncEnv) fails(req Request, kind string) *Response {
	e.t.Helper()
	resp, err := e.do(req)
	if err != nil || resp.Failure == nil || resp.Failure.Kind != kind {
		e.t.Fatalf("%s : échec %s attendu : %+v %v", req.Op, kind, resp, err)
	}
	return resp
}

// net : demande réseau vers le dépôt nu acme/<name>.git, branche main.
func (e *syncEnv) net(op, name string) Request {
	r := e.req(op, "htdocs/s", "main")
	r.URL = "git@git.example.com:acme/" + name + ".git"
	if op == OpPull {
		r.AuthorName, r.AuthorEmail = "Puller", "puller@www.example.com"
	}
	return r
}

// commit : fichiers écrits, puis add et commit par le lot L1.
func (e *syncEnv) commit(msg string, files map[string]string) string {
	e.t.Helper()
	for name, body := range files {
		e.write(name, body)
	}
	e.ok(Request{Op: OpAdd, All: true})
	return e.ok(Request{Op: OpCommit, Message: msg, AuthorName: "Site Owner", AuthorEmail: "owner@www.example.com"}).Local.Head
}

// bare : dépôt nu acme/<name>.git, branche main ; files non nil : un commit par carte (copie de
// travail rendue pour en ajouter d'autres).
func (e *syncEnv) bare(name string, commits ...map[string]string) string {
	e.t.Helper()
	bare := filepath.Join(e.srv, "acme", name+".git")
	os.MkdirAll(bare, 0o755)
	gitT(e.t, bare, "init", "-q", "--bare", "-b", "main")
	if len(commits) == 0 {
		return ""
	}
	work := filepath.Join(e.t.TempDir(), name)
	gitT(e.t, filepath.Dir(work), "clone", "-q", bare, name)
	for _, files := range commits {
		remoteCommit(e.t, work, files)
	}
	return work
}

// remoteCommit : commit poussé par un autre poste (copie de travail work).
func remoteCommit(t *testing.T, work string, files map[string]string) string {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(work, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(body), 0o644)
		gitT(t, work, "add", "--", name)
	}
	gitT(t, work, "commit", "-q", "-m", "remote")
	gitT(t, work, "fetch", "-q", "origin")
	if exec.Command("git", "-C", work, "rev-parse", "--verify", "-q", "refs/remotes/origin/main").Run() == nil {
		gitT(t, work, "rebase", "-q", "origin/main")
	}
	gitT(t, work, "push", "-q", "origin", "HEAD:refs/heads/main")
	return headOf(t, work)
}

func (e *syncEnv) remoteHead(name string) string {
	out, err := exec.Command("git", "--git-dir="+filepath.Join(e.srv, "acme", name+".git"), "rev-parse", "--verify", "-q", "main").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// Publication dans un dépôt vide, puis envois et récupérations d'un site de dev : liaison (origin
// différent remplacé seulement sur confirmation), premier push, push à jour, dépôt distant qui a
// avancé (push refusé, pull en avance rapide), histoires qui ont divergé (pull par rebase, puis
// push), modifications non enregistrées (pull refusé, push permis), conflit (tout annulé), clé en
// lecture seule.
func TestSyncDevSite(t *testing.T) {
	e := newSyncEnv(t)
	e.bare("empty")
	first := headOf(t, e.site)

	c := e.ok(e.net(OpRemoteCheck, "empty")).Check
	if c == nil || !c.Empty || c.Relation != RelEmpty || c.Ahead != 1 || c.Public || c.Origin != "" || c.OriginMismatch {
		t.Fatalf("dépôt vide : %+v", c)
	}
	Anonymous = func(_ context.Context, _ Ops, _ module.SiteAccount, u string) bool {
		return u == "https://git.example.com/acme/empty.git"
	}
	if c = e.ok(e.net(OpRemoteCheck, "empty")).Check; !c.Public {
		t.Fatalf("dépôt public : %+v", c)
	}

	// Liaison.
	e.fails(e.net(OpPush, "empty"), FailState)
	e.ok(e.net(OpLink, "empty"))
	if r := e.ok(e.net(OpLink, "site")); r.OriginMismatch != "git@git.example.com:acme/empty.git" {
		t.Fatalf("origin différent : %+v", r)
	}
	if c = e.ok(e.net(OpRemoteCheck, "site")).Check; !c.OriginMismatch || c.Relation != RelEmpty || !slices.Equal(c.Branches, []string{"develop", "production"}) {
		t.Fatalf("autre dépôt : %+v", c)
	}
	replace := e.net(OpLink, "site")
	replace.ReplaceOrigin = true
	e.ok(replace)
	replace = e.net(OpLink, "empty")
	replace.ReplaceOrigin = true
	e.ok(replace)

	// Premier push : la publication.
	p := e.ok(e.net(OpPush, "empty"))
	if p.Pushed == nil || !p.Pushed.NewBranch || p.Pushed.Commits != 1 || p.Pushed.Commit != first || e.remoteHead("empty") != first ||
		p.Inspect == nil || p.Inspect.Tracking != first || p.Inspect.Ahead != 0 {
		t.Fatalf("premier push : %+v %+v", p.Pushed, p.Inspect)
	}
	if p = e.ok(e.net(OpPush, "empty")); !p.Pushed.UpToDate || p.Pushed.Commits != 0 {
		t.Fatalf("à jour : %+v", p.Pushed)
	}
	second := e.commit("Second", map[string]string{"a.php": "<?php\n"})
	third := e.commit("Third", map[string]string{"b.php": "<?php\n"})
	if c = e.ok(e.net(OpRemoteCheck, "empty")).Check; c.Relation != RelAhead || c.Ahead != 2 || c.Empty {
		t.Fatalf("en avance : %+v", c)
	}
	if p = e.ok(e.net(OpPush, "empty")); p.Pushed.NewBranch || p.Pushed.Commits != 2 || e.remoteHead("empty") != third {
		t.Fatalf("push de 2 commits : %+v (%s)", p.Pushed, second)
	}
	if c = e.ok(e.net(OpRemoteCheck, "empty")).Check; c.Relation != RelSame {
		t.Fatalf("même version : %+v", c)
	}

	// Le dépôt distant a avancé : push refusé (rien n'est écrasé), pull en avance rapide.
	work := filepath.Join(t.TempDir(), "w")
	gitT(t, filepath.Dir(work), "clone", "-q", filepath.Join(e.srv, "acme/empty.git"), "w")
	r1 := remoteCommit(t, work, map[string]string{"remote.php": "<?php // remote\n"})
	e.commit("Local", map[string]string{"local.php": "<?php\n"})
	e.fails(e.net(OpPush, "empty"), FailBehind)
	if e.remoteHead("empty") != r1 {
		t.Fatal("dépôt distant écrasé")
	}
	if c = e.ok(e.net(OpRemoteCheck, "empty")).Check; c.Relation != RelDiverged || c.Ahead != 1 || c.Behind != 1 {
		t.Fatalf("divergence : %+v", c)
	}
	// Pull : commit du site remis par-dessus celui du dépôt distant, puis push.
	pl := e.ok(e.net(OpPull, "empty")).Change
	head := headOf(t, e.site)
	if pl == nil || pl.Rebased != 1 || pl.Added != 1 || pl.After != head || !slices.Equal(pl.Files, []string{"remote.php"}) ||
		strings.TrimSpace(gitOut(t, e.site, "rev-parse", "HEAD^")) != r1 || read(t, filepath.Join(e.site, "remote.php")) != "<?php // remote\n" {
		t.Fatalf("pull par rebase : %+v", pl)
	}
	if a := strings.TrimSpace(gitOut(t, e.site, "log", "-1", "--format=%an|%cn|%s")); a != "Site Owner|Puller|Local" {
		t.Fatalf("auteur après rebase : %q", a)
	}
	if p = e.ok(e.net(OpPush, "empty")); p.Pushed.Commits != 1 || e.remoteHead("empty") != head {
		t.Fatalf("push après pull : %+v", p.Pushed)
	}
	// Avance rapide seule.
	r2 := remoteCommit(t, work, map[string]string{"remote2.php": "<?php\n"})
	if pl = e.ok(e.net(OpPull, "empty")).Change; pl.Rebased != 0 || pl.Added != 1 || headOf(t, e.site) != r2 {
		t.Fatalf("avance rapide : %+v", pl)
	}
	if pl = e.ok(e.net(OpPull, "empty")).Change; !pl.UpToDate {
		t.Fatalf("à jour : %+v", pl)
	}

	// Modification non enregistrée : pull refusé, push permis (seuls les commits partent).
	e.write("index.php", "<?php echo 'en cours';\n")
	if f := e.fails(e.net(OpPull, "empty"), FailDirty).Failure; !strings.Contains(f.Detail, "index.php") {
		t.Fatalf("modifié : %+v", f)
	}
	if p = e.ok(e.net(OpPush, "empty")); !p.Pushed.UpToDate {
		t.Fatalf("push avec une modification : %+v", p.Pushed)
	}
	gitT(t, e.site, "checkout", "-q", "--", "index.php")

	// Conflit : rebase annulé, le site reste tel qu'il était.
	remoteCommit(t, work, map[string]string{"index.php": "<?php echo 'remote';\n"})
	mine := e.commit("Mine", map[string]string{"index.php": "<?php echo 'mine';\n"})
	if f := e.fails(e.net(OpPull, "empty"), FailConflict).Failure; !strings.Contains(f.Detail, "index.php") {
		t.Fatalf("conflit : %+v", f)
	}
	if headOf(t, e.site) != mine || read(t, filepath.Join(e.site, "index.php")) != "<?php echo 'mine';\n" {
		t.Fatal("site changé après le conflit")
	}
	if _, err := os.Stat(filepath.Join(e.site, ".git/rebase-merge")); !os.IsNotExist(err) {
		t.Fatal("rebase resté en cours")
	}
	if s := e.ok(Request{Op: OpStatus}).Local; s.StagedCount+s.NotStagedCount+s.NewCount != 0 || s.Head != mine {
		t.Fatalf("état après le conflit : %+v", s)
	}

	// Clé en lecture seule : refus expliqué.
	os.WriteFile(e.readonly, []byte(e.key.Public+"\n"), 0o644)
	e.fails(e.net(OpPush, "empty"), FailReadOnly)
}

// D9 : dépôt créé par le fournisseur avec un README et une licence : push refusé (pull d'abord),
// pull qui remet le commit du site par-dessus, puis push ; dépôt d'un autre projet ou README avec
// d'autres fichiers : refusés, site intact.
func TestSyncReadmeAndOther(t *testing.T) {
	e := newSyncEnv(t)
	e.bare("readme", map[string]string{"README.md": "# site\n", "LICENSE": "MIT\n"})
	readme := e.remoteHead("readme")
	if c := e.ok(e.net(OpRemoteCheck, "readme")).Check; c.Relation != RelReadme || c.Ahead != 1 || c.Behind != 1 || c.Default != "main" ||
		!slices.Equal(c.Branches, []string{"main"}) {
		t.Fatalf("README seul : %+v", c)
	}
	e.ok(e.net(OpLink, "readme"))
	e.fails(e.net(OpPush, "readme"), FailBehind)
	pl := e.ok(e.net(OpPull, "readme")).Change
	if pl.Rebased != 1 || pl.Added != 1 || strings.TrimSpace(gitOut(t, e.site, "rev-parse", "HEAD^")) != readme ||
		read(t, filepath.Join(e.site, "README.md")) != "# site\n" || read(t, filepath.Join(e.site, "index.php")) != "<?php echo 'site';\n" {
		t.Fatalf("pull sur le README : %+v", pl)
	}
	if p := e.ok(e.net(OpPush, "readme")); p.Pushed.Commits != 1 || e.remoteHead("readme") != headOf(t, e.site) {
		t.Fatalf("push : %+v", p.Pushed)
	}

	// Le site a son propre README.md : conflit avec celui du fournisseur, tout est annulé.
	e3 := newSyncEnv(t)
	own := e3.commit("Own README", map[string]string{"README.md": "# mine\n"})
	e3.bare("readme3", map[string]string{"README.md": "# provider\n"})
	e3.ok(e3.net(OpLink, "readme3"))
	if f := e3.fails(e3.net(OpPull, "readme3"), FailConflict).Failure; !strings.Contains(f.Detail, "README.md") {
		t.Fatalf("conflit sur le README : %+v", f)
	}
	if headOf(t, e3.site) != own || read(t, filepath.Join(e3.site, "README.md")) != "# mine\n" {
		t.Fatal("site changé après le conflit")
	}
	e3.ok(Request{Op: OpStatus})

	// Autre projet : refusé partout, rien ne change.
	e2 := newSyncEnv(t)
	e2.bare("other", map[string]string{"index.php": "<?php echo 'other';\n"}, map[string]string{"app.php": "<?php\n"})
	e2.bare("readme2", map[string]string{"README.md": "x", ".github/workflows/ci.yml": "x"})
	before := headOf(t, e2.site)
	for _, name := range []string{"other", "readme2"} {
		if c := e2.ok(e2.net(OpRemoteCheck, name)).Check; c.Relation != RelUnrelated {
			t.Fatalf("%s : %+v", name, c)
		}
	}
	e2.ok(e2.net(OpLink, "other"))
	e2.fails(e2.net(OpPull, "other"), FailUnrelated)
	e2.fails(e2.net(OpPush, "other"), FailBehind)
	if headOf(t, e2.site) != before || read(t, filepath.Join(e2.site, "index.php")) != "<?php echo 'site';\n" {
		t.Fatal("site changé")
	}
	if _, err := os.Stat(filepath.Join(e2.site, "app.php")); !os.IsNotExist(err) {
		t.Fatal("fichier d'un autre projet dans le site")
	}
}
