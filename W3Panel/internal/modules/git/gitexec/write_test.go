package gitexec

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"w3panel/internal/module"
)

// Sortie bornée à travers run : io.Copy ne contourne pas la limite (ARC2-138), la commande va à
// son terme et la mémoire du serveur ne suit pas la taille de la sortie.
func TestOutputLimit(t *testing.T) {
	sh := func(script string, limit int) Result {
		res, err := run(ctx, []string{"/bin/sh", "-c", script}, 20*time.Second, []string{"PATH=/usr/bin:/bin"}, limit)
		if err != nil || res.Code != 0 {
			t.Fatalf("%s : %+v %v", script, res.Code, err)
		}
		return res
	}
	if res := sh("head -c 5000000 /dev/zero; head -c 5000000 /dev/zero >&2", 1000); len(res.Stdout) != 1000 || len(res.Stderr) != MaxOutput {
		t.Fatalf("sortie %d, erreur %d octets", len(res.Stdout), len(res.Stderr))
	}
	if res := sh("head -c 5000000 /dev/zero", 0); len(res.Stdout) != MaxOutput {
		t.Fatalf("sortie %d octets", len(res.Stdout))
	}
	if res := sh("printf abc", 0); string(res.Stdout) != "abc" {
		t.Fatalf("sortie %q", res.Stdout)
	}
}

func TestRawChanges(t *testing.T) {
	z := strings.Repeat("0", 40)
	out := strings.Join([]string{
		":000000 100644 " + z + " " + z + " A", "new.php",
		"\n:100644 100644 " + z + " " + z + " M", ":odd name",
		":100644 000000 " + z + " " + z + " D", "old.php",
		":000000 160000 " + z + " " + z + " A", "sub",
		":160000 000000 " + z + " " + z + " D", "sub2", ""}, "\x00")
	added, changed := rawChanges([]byte(out))
	if !slices.Equal(added, []string{"new.php"}) || !slices.Equal(changed, []string{":odd name", "old.php"}) {
		t.Fatalf("%q %q", added, changed)
	}
}

// Fichier du site que git ne suit pas et que le .gitignore écarte : git l'écraserait sans rien
// dire (ARC2-135) ; refus qui le nomme, rien n'est changé. Retour arrière, mise à jour,
// changement de branche, premier checkout ; fichier, lien ou dossier à la place d'un autre.
func TestIgnoredFilesKept(t *testing.T) {
	n := newNetEnv(t)
	const dir = "htdocs/s"
	site := filepath.Join(n.acct.Home, dir)
	put := func(name, body string) {
		t.Helper()
		p := filepath.Join(site, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	refused := func(what string, resp *Response, head string, names ...string) {
		t.Helper()
		if resp.Failure == nil || resp.Failure.Kind != FailOverwrite {
			t.Fatalf("%s : %+v %+v", what, resp.Failure, resp.Change)
		}
		if want := strings.Join(names, ", "); resp.Failure.Detail != want {
			t.Errorf("%s : détail %q, attendu %q", what, resp.Failure.Detail, want)
		}
		if headOf(t, site) != head {
			t.Errorf("%s : version changée", what)
		}
	}
	// v1 suit .env ; v2 l'écarte.
	v1 := n.push(t, "production", "env", map[string]string{".env": "DB=test\n"})
	gitT(t, n.work, "rm", "-q", "--cached", ".env")
	v2 := n.push(t, "production", "ignore", map[string]string{".gitignore": ".env\nuploads\ncache\nlogs\nconf\n"})
	if resp, err := n.serve(t, n.req(OpClone, dir, "production")); err != nil || resp.Inspect == nil || resp.Inspect.Head != v2 {
		t.Fatalf("clone : %+v %v", resp, err)
	}
	put(".env", "DB=secret\n")
	refused("retour arrière", n.rollback(t, dir, "production", v1, false), v2, ".env")
	if read(t, filepath.Join(site, ".env")) != "DB=secret\n" {
		t.Fatal(".env perdu au retour arrière")
	}

	// Mise à jour : mêmes noms (uploads/a.jpg), fichier (logs) et lien (conf) à la place d'un
	// dossier, dossier (cache) à la place d'un fichier.
	put("uploads/a.jpg", "site")
	put("logs", "journal")
	put("cache/page.html", "page")
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(site, "conf")); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"uploads/a.jpg": "dépôt", "logs/x.txt": "x", "cache": "c", "conf/y.php": "y"} {
		p := filepath.Join(n.work, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(body), 0o644)
		gitT(t, n.work, "add", "-f", "--", name)
	}
	v3 := n.push(t, "production", "forced", map[string]string{"index.php": "<?php echo 'v3';\n"})
	refused("mise à jour", must(n.serve(t, n.req(OpUpdate, dir, "production"))), v2, "cache/page.html", "conf", "logs", "uploads/a.jpg")
	if read(t, filepath.Join(site, "uploads/a.jpg")) != "site" || read(t, filepath.Join(site, "logs")) != "journal" || read(t, filepath.Join(site, "cache/page.html")) != "page" ||
		read(t, filepath.Join(site, "index.php")) != "<?php echo 'v1';\n" {
		t.Fatal("fichiers du site changés malgré le refus")
	}
	// Changement de branche : develop (v1 d'origine) suit .env.
	gitT(t, n.work, "push", "-q", "origin", v1+":refs/heads/develop")
	refused("branche", must(n.serve(t, n.req(OpBranch, dir, "develop"))), v2, ".env")

	// Fichiers déplacés : la mise à jour passe, un dossier vide ne gêne pas, .env est gardé.
	for _, name := range []string{"uploads/a.jpg", "logs", "cache/page.html", "conf"} {
		if err := os.Remove(filepath.Join(site, name)); err != nil {
			t.Fatal(err)
		}
	}
	if resp := must(n.serve(t, n.req(OpUpdate, dir, "production"))); resp.Change == nil || resp.Change.After != v3 || read(t, filepath.Join(site, "cache")) != "c" {
		t.Fatalf("mise à jour : %+v %+v", resp.Failure, resp.Change)
	}
	// Dossier suivi remplacé par un fichier, et l'inverse : rien ne gêne, git s'en charge.
	gitT(t, n.work, "rm", "-q", "cache", "logs/x.txt")
	for name, body := range map[string]string{"cache/z.txt": "z", "logs": "l"} {
		p := filepath.Join(n.work, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(body), 0o644)
		gitT(t, n.work, "add", "-f", "--", name)
	}
	v4 := n.push(t, "production", "swap", map[string]string{"index.php": "<?php echo 'v4';\n"})
	if resp := must(n.serve(t, n.req(OpUpdate, dir, "production"))); resp.Change == nil || resp.Change.After != v4 || read(t, filepath.Join(site, "cache/z.txt")) != "z" || read(t, filepath.Join(site, "logs")) != "l" {
		t.Fatalf("échange : %+v %+v", resp.Failure, resp.Change)
	}
	if read(t, filepath.Join(site, ".env")) != "DB=secret\n" {
		t.Fatal(".env perdu")
	}

	// Premier checkout dans un dossier déjà rempli : le fichier écarté est refusé comme les autres.
	site = filepath.Join(n.acct.Home, "htdocs/i")
	put("uploads/a.jpg", "site")
	put(".gitignore.local", "x")
	if resp := must(n.serve(t, n.req(OpInit, "htdocs/i", "production"))); resp.Failure == nil || resp.Failure.Kind != FailOverwrite || resp.Failure.Detail != "uploads/a.jpg" ||
		read(t, filepath.Join(site, "uploads/a.jpg")) != "site" {
		t.Fatalf("premier checkout : %+v", resp)
	}
}

// Dépôt local : retour arrière par reset et par revert, pull en avance rapide et pull qui rejoue
// les commits du site ; un fichier ajouté puis retiré par les commits rejoués ou annulés est
// écrit en chemin : il compte aussi.
func TestIgnoredFilesKeptLocal(t *testing.T) {
	e := newSyncEnv(t)
	env := func() string { return read(t, filepath.Join(e.site, ".env")) }
	rb := func(commit string) Request {
		return Request{Op: OpLocalRollback, Commit: commit, AuthorName: "Site Owner", AuthorEmail: "owner@www.example.com"}
	}
	kept := func(what string, resp *Response, head string) {
		t.Helper()
		if resp.Failure.Detail != ".env" || env() != "secret\n" || headOf(t, e.site) != head {
			t.Fatalf("%s : %+v, .env %q", what, resp.Failure, env())
		}
	}
	a := e.commit("A", map[string]string{"a.php": "a\n"})
	e.write(".env", "test\n")
	gitT(t, e.site, "add", "-f", ".env")
	b := e.commit("B", map[string]string{"b.php": "b\n"})
	gitT(t, e.site, "rm", "-q", "--cached", ".env")
	c := e.commit("C", map[string]string{"c.php": "c\n"})
	e.write(".env", "secret\n")
	kept("reset", e.fails(rb(b), FailOverwrite), c)

	// Envoyé : retour à A par revert ; .env n'est ni dans C ni dans A, mais annuler C le récrit.
	e.bare("pub")
	e.ok(e.net(OpLink, "pub"))
	e.ok(e.net(OpPush, "pub"))
	kept("revert", e.fails(rb(a), FailOverwrite), c)

	// Pull en avance rapide, puis pull qui rejoue un commit du site.
	work := filepath.Join(t.TempDir(), "w")
	gitT(t, e.site, "clone", "-q", filepath.Join(e.srv, "acme", "pub.git"), work)
	os.WriteFile(filepath.Join(work, ".env"), []byte("dev\n"), 0o644)
	gitT(t, work, "add", "-f", ".env")
	remoteCommit(t, work, map[string]string{"r.php": "r\n"})
	kept("pull", e.fails(e.net(OpPull, "pub"), FailOverwrite), c)
	gitT(t, work, "rm", "-q", "--cached", ".env")
	remoteCommit(t, work, map[string]string{"r.php": "r2\n"})
	// Commits du site : .env ajouté de force puis retiré.
	gitT(t, e.site, "add", "-f", ".env")
	e.commit("D", map[string]string{"d.php": "d\n"})
	gitT(t, e.site, "rm", "-q", "--cached", ".env")
	f := e.commit("F", map[string]string{"f.php": "f\n"})
	kept("rebase", e.fails(e.net(OpPull, "pub"), FailOverwrite), f)
	os.Rename(filepath.Join(e.site, ".env"), filepath.Join(e.site, "..", "env"))
	if resp := e.ok(e.net(OpPull, "pub")); resp.Change == nil || resp.Change.Rebased != 2 {
		t.Fatalf("pull : %+v", resp.Change)
	}
}

// stopRunner arrête une commande d'écriture (premier argument stop) avec le signal sig, au bout
// d'une seconde, comme le fait systemd au terme du délai ou le noyau quand la mémoire manque.
type stopRunner struct {
	*directRunner
	stop, sig string
	timeouts  map[string]time.Duration
}

func (s *stopRunner) Git(c context.Context, acct module.SiteAccount, dir string, timeout time.Duration, x Extra, args ...string) (Result, error) {
	if s.timeouts == nil {
		s.timeouts = map[string]time.Duration{}
	}
	s.timeouts[args[0]] = timeout
	if args[0] != s.stop {
		return s.directRunner.Git(c, acct, dir, timeout, x, args...)
	}
	argv := append([]string{"/usr/bin/timeout", "-s", s.sig, "1", ProgGit}, GitArgs(dir, append(x.Args, args...)...)...)
	return run(c, argv, timeout, append(Env(acct), s.env...), x.Output)
}

// Écriture arrêtée en route (ARC2-137) : le site est remis exactement à sa version (fichiers
// ajoutés effacés, modifiés et retirés repris, fichiers non suivis gardés), l'échec le dit, et
// l'opération suivante passe. Arrêt propre (TERM) et net (KILL : index.lock reste).
func TestInterruptedWrite(t *testing.T) {
	for _, sig := range []string{"TERM", "KILL"} {
		t.Run(sig, func(t *testing.T) {
			n := newNetEnv(t)
			const dir = "htdocs/s"
			site := filepath.Join(n.acct.Home, dir)
			n.push(t, "production", "base", map[string]string{"old.php": "old\n", ".gitattributes": "m.txt filter=slow\n"})
			if resp := must(n.serve(t, n.req(OpClone, dir, "production"))); resp.Inspect == nil {
				t.Fatalf("clone : %+v", resp)
			}
			v1 := headOf(t, site)
			os.WriteFile(filepath.Join(site, "upload.jpg"), []byte("jpg"), 0o640)
			v2 := n.push(t, "production", "v2", map[string]string{"a/new.php": "new\n", "index.php": "<?php echo 'v2';\n", "old.php": "", "m.txt": "m\n", "z.php": "z\n"})
			stop := &stopRunner{directRunner: n.ops.Runner.(*directRunner), sig: sig}
			n.ops.Runner = stop
			clean := func(what, head, index, old string) {
				t.Helper()
				st, _ := exec.Command("git", "-C", site, "status", "--porcelain").Output()
				if string(st) != "?? upload.jpg\n" || headOf(t, site) != head || read(t, filepath.Join(site, "index.php")) != index || read(t, filepath.Join(site, "old.php")) != old {
					t.Fatalf("%s : site pas remis à sa version :\n%s", what, st)
				}
			}
			const i1, i2 = "<?php echo 'v1';\n", "<?php echo 'v2';\n"
			slow := func(on bool) {
				cmd := "sleep 5; cat"
				if !on {
					cmd = "cat"
				}
				gitT(t, site, "config", "filter.slow.smudge", cmd)
			}

			slow(true)
			stop.stop = "merge"
			if resp := must(n.serve(t, n.req(OpUpdate, dir, "production"))); resp.Failure == nil || resp.Failure.Kind != FailInterrupted {
				t.Fatalf("mise à jour : %+v %+v", resp.Failure, resp.Change)
			}
			clean("mise à jour", v1, i1, "old\n")
			if stop.timeouts["merge"] != TimeoutWrite {
				t.Errorf("délai d'écriture %v", stop.timeouts["merge"])
			}
			stop.stop = ""
			slow(false)
			if resp := must(n.serve(t, n.req(OpUpdate, dir, "production"))); resp.Change == nil || resp.Change.After != v2 {
				t.Fatalf("seconde mise à jour : %+v", resp.Failure)
			}
			clean("seconde mise à jour", v2, i2, "(absent)")

			// Retour arrière puis retour en avant arrêté en route, par reset --keep.
			if resp := n.rollback(t, dir, "production", v1, false); resp.Change == nil {
				t.Fatalf("retour arrière : %+v", resp.Failure)
			}
			slow(true)
			stop.stop = "reset"
			if resp := n.rollback(t, dir, "production", v2, false); resp.Failure == nil || resp.Failure.Kind != FailInterrupted {
				t.Fatalf("retour : %+v %+v", resp.Failure, resp.Change)
			}
			clean("retour", v1, i1, "old\n")

			// Changement de branche.
			gitT(t, n.work, "push", "-q", "origin", v2+":refs/heads/develop")
			stop.stop = "checkout"
			if resp := must(n.serve(t, n.req(OpBranch, dir, "develop"))); resp.Failure == nil || resp.Change != nil {
				t.Fatalf("branche : %+v", resp.Change)
			}
			stop.stop = ""
			if b := must(n.serve(t, n.req(OpInspect, dir, "production"))).Inspect.Branch; b != "production" {
				t.Fatalf("branche active %q", b)
			}
		})
	}
}
