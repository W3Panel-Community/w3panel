package gitexec

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// G-423 : retour arrière du dépôt local : saisies refusées, aperçu, modification non commitée
// d'un fichier concerné (refus, rien de changé), reset des commits pas encore envoyés, revert
// (nouveau commit) dès qu'un commit retiré a été envoyé, puis push en avance rapide ; fichiers
// ajoutés au prochain commit : revert refusé.
func TestLocalRollback(t *testing.T) {
	e := newSyncEnv(t)
	rb := func(commit string, preview bool) Request {
		return Request{Op: OpLocalRollback, Commit: commit, Preview: preview, AuthorName: "Site Owner", AuthorEmail: "owner@www.example.com"}
	}
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(e.site, name))
		if err != nil {
			return "<absent>"
		}
		return string(b)
	}
	a := e.commit("A", map[string]string{"a.php": "a\n"})
	b := e.commit("B", map[string]string{"b.php": "b\n", "index.php": "v2\n"})

	if _, err := e.do(Request{Op: OpLocalRollback, Commit: "abc", AuthorName: "X", AuthorEmail: "x@example.com"}); err == nil {
		t.Fatal("version invalide acceptée")
	}
	if _, err := e.do(Request{Op: OpLocalRollback, Commit: a}); err == nil {
		t.Fatal("sans auteur")
	}
	e.fails(rb(b, false), FailUpToDate)
	e.fails(rb(strings.Repeat("ab", 20), false), FailState)

	// Aucun dépôt distant : reset décrit, rien de changé.
	c := e.ok(rb(a, true)).Change
	if c.Revert || c.Removed != 1 || len(c.Commits) != 1 || c.Commits[0].Subject != "B" || c.FilesCount != 2 || c.Target.Subject != "A" || headOf(t, e.site) != b {
		t.Fatalf("aperçu : %+v", c)
	}
	// Fichier concerné modifié sans commit : refus, rien de changé.
	e.write("b.php", "changed\n")
	e.fails(rb(a, false), FailDirty)
	if headOf(t, e.site) != b || read("b.php") != "changed\n" {
		t.Fatal("dépôt changé malgré le refus")
	}
	e.write("b.php", "b\n")
	// Reset : B sort de la branche ; fichier non suivi gardé.
	e.write("upload.jpg", "jpg")
	e.ok(Request{Op: OpAdd, Files: []string{"upload.jpg"}})
	e.ok(Request{Op: OpUnstage, Files: []string{"upload.jpg"}})
	if c = e.ok(rb(a, false)).Change; c.Revert || c.After != a || headOf(t, e.site) != a || read("b.php") != "<absent>" || read("index.php") != "<?php echo 'site';\n" || read("upload.jpg") != "jpg" {
		t.Fatalf("reset : %+v", c)
	}

	// Envoyé : D poussé, E local ; retour avant D : revert d'un seul commit, à envoyer ensuite.
	e.bare("pub")
	e.ok(e.net(OpLink, "pub"))
	d := e.commit("D", map[string]string{"d.php": "d\n"})
	e.ok(e.net(OpPush, "pub"))
	ee := e.commit("E", map[string]string{"e.php": "e\n", "a.php": "a2\n"})
	// Retour à D : seul E (pas envoyé) est retiré, par reset.
	if c = e.ok(rb(d, true)).Change; c.Revert || c.Removed != 1 {
		t.Fatalf("aperçu à D : %+v", c)
	}
	if c = e.ok(rb(a, true)).Change; !c.Revert || c.Removed != 2 || c.Commits[0].Subject != "E" || c.Commits[1].Subject != "D" {
		t.Fatalf("aperçu du revert : %+v", c)
	}
	c = e.ok(rb(a, false)).Change
	if !c.Revert || c.Added != 1 || read("d.php") != "<absent>" || read("e.php") != "<absent>" || read("a.php") != "a\n" {
		t.Fatalf("revert : %+v", c)
	}
	log := gitOutT(t, e.site, "log", "--format=%s", "-3")
	if !strings.HasPrefix(log, "Roll back to "+a[:7]+": A\nE\nD") || gitOutT(t, e.site, "rev-parse", "HEAD^") != ee {
		t.Fatalf("historique : %q", log)
	}
	if got := gitOutT(t, e.site, "log", "-1", "--format=%an <%ae>"); got != "Site Owner <owner@www.example.com>" {
		t.Fatalf("auteur : %q", got)
	}
	e.ok(e.net(OpPush, "pub"))
	if e.remoteHead("pub") != headOf(t, e.site) {
		t.Fatal("push après le revert")
	}

	// Revert avec un fichier déjà ajouté au prochain commit : refus.
	f := e.commit("F", map[string]string{"f.php": "f\n"})
	e.ok(e.net(OpPush, "pub"))
	e.write("x.php", "x\n")
	e.ok(Request{Op: OpAdd, Files: []string{"x.php"}})
	e.fails(rb(d, false), FailDirty)
	if headOf(t, e.site) != f || read("f.php") != "f\n" {
		t.Fatal("revert refusé : site changé")
	}
}

// gitOutT : sortie d'une commande git de lecture (sans configuration globale).
func gitOutT(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v : %v %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}
