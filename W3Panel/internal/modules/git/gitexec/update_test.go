package gitexec

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// push : nouveau commit poussé sur la branche du dépôt distant ; files : nom → contenu (vide :
// fichier retiré).
func (n *netEnv) push(t *testing.T, branch, msg string, files map[string]string) string {
	t.Helper()
	gitT(t, n.work, "checkout", "-q", branch)
	for name, body := range files {
		p := filepath.Join(n.work, name)
		if body == "" {
			gitT(t, n.work, "rm", "-q", "--", name)
			continue
		}
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(body), 0o644)
		gitT(t, n.work, "add", "--", name)
	}
	gitT(t, n.work, "commit", "-q", "-m", msg)
	gitT(t, n.work, "push", "-q", "origin", branch)
	return headOf(t, n.work)
}

func headOf(t *testing.T, dir string) string {
	t.Helper()
	out, err := exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

func (n *netEnv) rollback(t *testing.T, dir, branch, commit string, preview bool) *Response {
	t.Helper()
	r := n.req(OpRollback, dir, branch)
	r.URL, r.Key, r.KnownHosts, r.Commit, r.Preview = "", "", "", commit, preview
	resp, err := n.serve(t, r)
	if err != nil {
		t.Fatalf("rollback : %v", err)
	}
	return resp
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		return "(absent)"
	}
	return string(b)
}

// Lot G4 (G-336) : mise à jour en avance rapide seule ; retour arrière par reset --keep vers une
// version de la branche suivie, décrit avant d'être fait ; fichiers non suivis gardés ; mise à
// jour qui réapplique les commits retirés ; refus : fichiers suivis modifiés, commits du serveur
// absents du dépôt distant, version hors de la branche ou inconnue, fichier non suivi qui serait
// écrasé.
func TestUpdateAndRollback(t *testing.T) {
	n := newNetEnv(t)
	const dir = "htdocs/s"
	site := filepath.Join(n.acct.Home, dir)
	resp, err := n.serve(t, n.req(OpClone, dir, "production"))
	if err != nil || resp.Inspect == nil {
		t.Fatalf("clone : %+v %v", resp, err)
	}
	v1 := resp.Inspect.Head
	if resp, _ = n.serve(t, n.req(OpUpdate, dir, "production")); resp.Change == nil || !resp.Change.UpToDate || resp.Change.After != v1 {
		t.Fatalf("à jour : %+v", resp)
	}
	v2 := n.push(t, "production", "v2", map[string]string{"index.php": "<?php echo 'v2';\n", "new.php": "<?php\n"})
	resp, _ = n.serve(t, n.req(OpUpdate, dir, "production"))
	if c := resp.Change; c == nil || c.Before != v1 || c.After != v2 || c.Added != 1 || !slices.Equal(c.Files, []string{"index.php", "new.php"}) ||
		c.Target.Subject != "v2" || read(t, filepath.Join(site, "index.php")) != "<?php echo 'v2';\n" {
		t.Fatalf("mise à jour : %+v %+v", resp.Change, resp.Failure)
	}
	v3 := n.push(t, "production", "v3", map[string]string{"index.php": "<?php echo 'v3';\n"})
	if resp, _ = n.serve(t, n.req(OpUpdate, dir, "production")); resp.Change == nil || resp.Change.After != v3 {
		t.Fatalf("v3 : %+v", resp)
	}

	// Retour arrière décrit : rien n'est changé.
	os.MkdirAll(filepath.Join(site, "uploads"), 0o750)
	os.WriteFile(filepath.Join(site, "uploads/photo.jpg"), []byte("jpg"), 0o640)
	resp = n.rollback(t, dir, "production", v1, true)
	if c := resp.Change; c == nil || !c.Preview || c.Removed != 2 || c.Added != 0 || c.Target.Hash != v1 || c.Target.Subject != "v1" || c.Current.Hash != v3 ||
		!slices.Equal(c.Files, []string{"index.php", "new.php"}) || headOf(t, site) != v3 {
		t.Fatalf("aperçu : %+v %+v", resp.Change, resp.Failure)
	}
	// Retour arrière : fichiers suivis remis à v1 (new.php retiré), fichiers non suivis gardés.
	resp = n.rollback(t, dir, "production", v1, false)
	if c := resp.Change; c == nil || c.Before != v3 || c.After != v1 || headOf(t, site) != v1 || read(t, filepath.Join(site, "index.php")) != "<?php echo 'v1';\n" ||
		read(t, filepath.Join(site, "new.php")) != "(absent)" || read(t, filepath.Join(site, "uploads/photo.jpg")) != "jpg" {
		t.Fatalf("retour arrière : %+v %+v", resp.Change, resp.Failure)
	}
	if in := resp.Inspect; in.Branch != "production" || in.Tracking != v3 || in.Behind != 2 || in.Ahead != 0 {
		t.Fatalf("état après retour arrière : %+v", in)
	}
	// Vers une version plus récente de la branche (depuis l'historique).
	if resp = n.rollback(t, dir, "production", v2, false); resp.Change == nil || resp.Change.Added != 1 || headOf(t, site) != v2 {
		t.Fatalf("vers v2 : %+v %+v", resp.Change, resp.Failure)
	}
	if resp = n.rollback(t, dir, "production", v2, false); resp.Failure == nil || resp.Failure.Kind != FailUpToDate {
		t.Fatalf("même version : %+v", resp)
	}
	// La mise à jour réapplique les commits retirés.
	if resp, _ = n.serve(t, n.req(OpUpdate, dir, "production")); resp.Change == nil || resp.Change.After != v3 || resp.Change.Added != 1 {
		t.Fatalf("réapplication : %+v %+v", resp.Change, resp.Failure)
	}

	// Fichier suivi modifié sur le serveur : mise à jour et retour arrière refusés, rien n'est touché.
	os.WriteFile(filepath.Join(site, "index.php"), []byte("<?php echo 'hotfix';\n"), 0o640)
	n.push(t, "production", "v4", map[string]string{"other.php": "<?php\n"})
	for _, r := range []*Response{must(n.serve(t, n.req(OpUpdate, dir, "production"))), n.rollback(t, dir, "production", v1, false)} {
		if r.Failure == nil || r.Failure.Kind != FailDirty || r.Failure.Detail != "index.php" {
			t.Fatalf("modifié : %+v", r)
		}
	}
	if read(t, filepath.Join(site, "index.php")) != "<?php echo 'hotfix';\n" || headOf(t, site) != v3 {
		t.Fatal("dépôt touché malgré une modification locale")
	}
	gitT(t, site, "checkout", "-q", "--", "index.php")

	// Commit fait sur le serveur : avance rapide impossible, refus expliqué.
	os.WriteFile(filepath.Join(site, "local.php"), []byte("<?php\n"), 0o640)
	gitT(t, site, "add", "local.php")
	gitT(t, site, "commit", "-q", "-m", "local")
	local := headOf(t, site)
	if resp, _ = n.serve(t, n.req(OpUpdate, dir, "production")); resp.Failure == nil || resp.Failure.Kind != FailDiverged || headOf(t, site) != local {
		t.Fatalf("divergence : %+v", resp)
	}
	// Retour arrière refusé tant que le commit du site n'est pas envoyé (il serait retiré de
	// la branche).
	if resp = n.rollback(t, dir, "production", v1, false); resp.Failure == nil || resp.Failure.Kind != FailState || !strings.Contains(resp.Failure.Detail, "push them first") || headOf(t, site) != local {
		t.Fatalf("commit non envoyé : %+v", resp)
	}
	gitT(t, site, "reset", "-q", "--keep", v3)
	// Version hors de la branche suivie, inconnue, mal formée.
	if resp = n.rollback(t, dir, "production", local, false); resp.Failure == nil || resp.Failure.Kind != FailState || !strings.Contains(resp.Failure.Detail, "not part of the branch") {
		t.Fatalf("hors de la branche : %+v", resp)
	}
	if resp = n.rollback(t, dir, "production", strings.Repeat("0", 40), false); resp.Failure == nil || !strings.Contains(resp.Failure.Detail, "not in the repository") {
		t.Fatalf("inconnue : %+v", resp)
	}
	for _, bad := range []string{"", v1[:12], "HEAD~1", "--hard", strings.ToUpper(v1)} {
		r := n.req(OpRollback, dir, "production")
		r.Commit = bad
		if _, err := n.serve(t, r); !errors.Is(err, ErrRefused) {
			t.Errorf("version %q acceptée", bad)
		}
	}

	// Fichier non suivi qui serait écrasé : git refuse, liste rendue, rien n'est touché.
	n.push(t, "production", "v5", map[string]string{"extra.txt": "dépôt\n"})
	os.WriteFile(filepath.Join(site, "extra.txt"), []byte("site\n"), 0o640)
	if resp, _ = n.serve(t, n.req(OpUpdate, dir, "production")); resp.Failure == nil || resp.Failure.Kind != FailOverwrite || !strings.Contains(resp.Failure.Detail, "extra.txt") ||
		read(t, filepath.Join(site, "extra.txt")) != "site\n" || headOf(t, site) != v3 {
		t.Fatalf("écrasement : %+v", resp)
	}
}

// pushArgs : la seule commande d'envoi : branche vers la même branche de origin, sans « + »
// (forcé), sans étiquette.
func TestPushArgs(t *testing.T) {
	got := pushArgs("dev")
	want := []string{"push", "--porcelain", "--no-follow-tags", "--no-verify", "--recurse-submodules=no", "origin", "refs/heads/dev:refs/heads/dev"}
	if !slices.Equal(got, want) {
		t.Fatalf("%q", got)
	}
	// Une branche dont le nom commence par « + » (permis par git) ne rend jamais l'envoi forcé :
	// la référence commence toujours par refs/heads/.
	for _, a := range append(got, pushArgs("+main")...) {
		if strings.HasPrefix(a, "+") || strings.Contains(a, "force") || strings.Contains(a, "delete") || strings.Contains(a, "mirror") {
			t.Fatalf("argument %q", a)
		}
	}
}

// badResets : « reset » doit être suivi de « --keep » (retour arrière), ou de « --quiet », « -- » :
// chemins seuls (unstage, lot L1), l'index seul change, jamais la branche ni les fichiers. Rend
// la position des autres.
func badResets(args []ast.Expr) []token.Pos {
	lit := func(i int) string {
		if i < len(args) {
			if l, ok := args[i].(*ast.BasicLit); ok {
				return l.Value
			}
		}
		return ""
	}
	var bad []token.Pos
	for i, a := range args {
		if l, ok := a.(*ast.BasicLit); ok && l.Value == `"reset"` && lit(i+1) != `"--keep"` && (lit(i+1) != `"--quiet"` || lit(i+2) != `"--"`) {
			bad = append(bad, l.Pos())
		}
	}
	return bad
}

// argLists : arguments d'un appel ou éléments d'une liste.
func argLists(n ast.Node) []ast.Expr {
	switch x := n.(type) {
	case *ast.CallExpr:
		return x.Args
	case *ast.CompositeLit:
		return x.Elts
	}
	return nil
}

// badResets attrape un reset qui déplacerait la branche, appel direct ou liste d'arguments.
func TestBadResets(t *testing.T) {
	src := `package x
func f() {
	g("reset", "--keep", c)
	g([]string{"reset", "--quiet", "--"}...)
	g("reset", "--quiet", c)
	g([]string{"reset", "HEAD~1"}...)
}`
	file, err := parser.ParseFile(token.NewFileSet(), "x.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	bad := 0
	ast.Inspect(file, func(n ast.Node) bool {
		bad += len(badResets(argLists(n)))
		return true
	})
	if bad != 2 {
		t.Fatalf("%d reset refusés, 2 attendus", bad)
	}
}

func must(r *Response, err error) *Response {
	if err != nil {
		panic(err)
	}
	return r
}

// Changement de branche : checkout sans -f, branche locale créée sur origin, puis retour sur une
// branche locale existante en avance rapide ; même branche, dépôt modifié refusés.
func TestBranchChange(t *testing.T) {
	n := newNetEnv(t)
	const dir = "htdocs/b"
	site := filepath.Join(n.acct.Home, dir)
	if resp, err := n.serve(t, n.req(OpClone, dir, "production")); err != nil || resp.Inspect == nil {
		t.Fatalf("clone : %+v %v", resp, err)
	}
	dev := n.push(t, "develop", "dev", map[string]string{"index.php": "<?php echo 'dev';\n"})
	os.WriteFile(filepath.Join(site, "upload.txt"), []byte("garder"), 0o640)
	resp, _ := n.serve(t, n.req(OpBranch, dir, "develop"))
	if resp.Change == nil || resp.Inspect.Branch != "develop" || resp.Change.After != dev || read(t, filepath.Join(site, "index.php")) != "<?php echo 'dev';\n" ||
		read(t, filepath.Join(site, "upload.txt")) != "garder" {
		t.Fatalf("develop : %+v %+v", resp.Change, resp.Failure)
	}
	if resp, _ = n.serve(t, n.req(OpBranch, dir, "develop")); resp.Failure == nil || resp.Failure.Kind != FailUpToDate {
		t.Fatalf("même branche : %+v", resp)
	}
	prod := n.push(t, "production", "prod2", map[string]string{"prod.php": "<?php\n"})
	if resp, _ = n.serve(t, n.req(OpBranch, dir, "production")); resp.Change == nil || resp.Inspect.Branch != "production" || resp.Change.After != prod {
		t.Fatalf("retour sur production : %+v %+v", resp.Change, resp.Failure)
	}
	os.WriteFile(filepath.Join(site, "prod.php"), []byte("<?php // local\n"), 0o640)
	if resp, _ = n.serve(t, n.req(OpBranch, dir, "develop")); resp.Failure == nil || resp.Failure.Kind != FailDirty || headOf(t, site) != prod {
		t.Fatalf("modifié : %+v", resp)
	}
	if resp, _ = n.serve(t, n.req(OpBranch, dir, "absente")); resp.Failure == nil {
		t.Fatalf("branche absente : %+v", resp)
	}
}

// Jamais de commande destructrice (§5.7) : le code du module (hors essais) ne contient ni
// reset --hard, --merge ou sans --keep, ni clean, checkout -f, --force, --mirror, --delete ;
// « push » n'apparaît que dans pushArgs (seule commande d'envoi, lot L2) et comme nom de
// l'opération (OpPush) ; « reset » est toujours suivi de « --keep », ou de « --quiet -- »
// (unstage du lot L1 : chemins seuls, l'index seul), dans le même appel ou la même liste
// d'arguments.
func TestNoDestructiveGit(t *testing.T) {
	forbidden := map[string]bool{"--hard": true, "--merge": true, "--mixed": true, "--soft": true, "clean": true, "-f": true, "--force": true,
		"--force-with-lease": true, "--force-if-includes": true, "push": true, "-B": true, "--discard-changes": true, "restore": true, "stash": true,
		"rm": true, "gc": true, "prune": true, "--prune": true, "--mirror": true, "--delete": true, "-d": true, "--all": true, "--tags": true,
		"--follow-tags": true}
	var files []string
	for _, pattern := range []string{"*.go", "../*.go"} {
		m, _ := filepath.Glob(pattern)
		files = append(files, m...)
	}
	fset := token.NewFileSet()
	checked := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		checked++
		// Clés des littéraux composites (données des gabarits, « restore » par exemple) : pas
		// des arguments de git.
		keysOf := map[ast.Node]bool{}
		ast.Inspect(file, func(node ast.Node) bool {
			if kv, ok := node.(*ast.KeyValueExpr); ok {
				keysOf[kv.Key] = true
			}
			return true
		})
		// « push » permis : dans pushArgs, et comme valeur de OpPush.
		pushOK := map[ast.Node]bool{}
		allow := func(n ast.Node) {
			ast.Inspect(n, func(m ast.Node) bool {
				if l, ok := m.(*ast.BasicLit); ok && l.Value == `"push"` {
					pushOK[l] = true
				}
				return true
			})
		}
		ast.Inspect(file, func(node ast.Node) bool {
			switch x := node.(type) {
			case *ast.FuncDecl:
				if x.Name.Name == "pushArgs" && x.Recv == nil {
					allow(x)
				}
			case *ast.ValueSpec:
				if len(x.Names) == 1 && x.Names[0].Name == "OpPush" {
					allow(x)
				}
			}
			return true
		})
		ast.Inspect(file, func(node ast.Node) bool {
			switch x := node.(type) {
			case *ast.BasicLit:
				if v, err := strconv.Unquote(x.Value); err == nil && x.Kind == token.STRING && !keysOf[x] {
					if forbidden[v] && !pushOK[x] || strings.Contains(v, "reset --hard") || strings.Contains(v, "checkout -f") || strings.Contains(v, "git clean") {
						t.Errorf("%s : %q interdit", fset.Position(x.Pos()), v)
					}
				}
			}
			for _, pos := range badResets(argLists(node)) {
				t.Errorf("%s : reset sans --keep ni « --quiet -- »", fset.Position(pos))
			}
			return true
		})
	}
	if checked < 8 {
		t.Fatalf("%d fichiers lus", checked)
	}
}
