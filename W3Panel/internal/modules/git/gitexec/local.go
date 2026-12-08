package gitexec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"w3panel/internal/module"
)

// Lot L1 (docs/todo_publication-git.md, §2.1) : dépôt local du dossier du site, sans réseau.
// Création (aperçu puis création), ou dépôt du client repris après contrôles (D18, D19) ; puis
// état, add, unstage, commit. git est toujours appelé avec --git-dir=<site>/.git et
// --work-tree=<site> : un dépôt plus haut (htdocs, dossier personnel) n'est jamais utilisé.

// Délais du dépôt local : listes de fichiers ; add et commit (fichiers lus et compressés).
const (
	TimeoutScan  = 2 * time.Minute
	TimeoutWrite = 5 * time.Minute
)

// Natures d'échec du lot L1.
const (
	FailChanged    = "changed"    // la liste des fichiers a changé depuis l'aperçu
	FailTooLarge   = "toolarge"   // D7 : fichier de plus de 100 Mo, ou plus de 1 Go au total
	FailNested     = "nested"     // dépôt Git imbriqué (il serait ajouté comme sous-module)
	FailConfig     = "config"     // D19 : configuration locale refusée
	FailInProgress = "inprogress" // fusion, rebase, sélection de commit… en cours
	FailNothing    = "nothing"    // rien à enregistrer
	FailIgnored    = "ignored"    // fichier écarté par le .gitignore (jamais ajouté de force)
	FailTooMany    = "toomany"    // liste de fichiers trop longue
	FailNoRepo     = "norepo"     // le dossier du site n'a pas de dépôt local (onglet : « aucun dépôt »)
)

// FileSize : fichier et sa taille.
type FileSize struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
}

// FileChange : fichier modifié ; Change : added, modified, deleted, typechange.
type FileChange struct {
	Path   string `json:"path"`
	Change string `json:"change"`
}

// LocalStatus : état du dépôt local (« Changes ») ; listes bornées à MaxListed, nombres exacts.
type LocalStatus struct {
	Branch  string `json:"branch"`
	Head    string `json:"head,omitempty"` // vide : aucun commit encore
	Subject string `json:"subject,omitempty"`
	// Parent : premier parent de Head (vide pour le premier commit) : cible du Roll back local.
	Parent string `json:"parent,omitempty"`
	// Staged : prêts pour le commit ; NotStaged : fichiers suivis modifiés non ajoutés ; New :
	// nouveaux fichiers (non suivis, non écartés).
	Staged         []FileChange `json:"staged"`
	NotStaged      []FileChange `json:"notStaged"`
	New            []string     `json:"new"`
	StagedCount    int          `json:"stagedCount"`
	NotStagedCount int          `json:"notStagedCount"`
	NewCount       int          `json:"newCount"`
	// Ignored : entrées écartées par le .gitignore (un dossier écarté compte pour une).
	Ignored int `json:"ignored"`
	// TrackedIgnored : fichiers suivis que le .gitignore écarte (D18 : avertissement, confirmation
	// avant l'envoi).
	TrackedIgnored      []string `json:"trackedIgnored,omitempty"`
	TrackedIgnoredCount int      `json:"trackedIgnoredCount,omitempty"`
}

// LocalPreview : aperçu de la création du dépôt local (rien n'est écrit).
type LocalPreview struct {
	App string `json:"app"` // application détectée (AppWordPress…)
	// Existing : le dossier a déjà un dépôt (celui du client), repris tel quel : son état est
	// dans Response.Local.
	Existing bool `json:"existing,omitempty"`
	// Gitignore : .gitignore qui sera écrit (modèle, ou texte reçu) ; GitignoreKept : celui du
	// site est gardé.
	Gitignore     string     `json:"gitignore,omitempty"`
	GitignoreKept bool       `json:"gitignoreKept,omitempty"`
	Files         int        `json:"files"` // fichiers retenus
	Size          int64      `json:"size"`  // leur taille totale
	Largest       []FileSize `json:"largest,omitempty"`
	TooLarge      []FileSize `json:"tooLarge,omitempty"` // D7 : plus de 100 Mo
	TotalTooLarge bool       `json:"totalTooLarge,omitempty"`
	// Excluded : entrées écartées par le .gitignore (un dossier entier compte pour une).
	Excluded      []string `json:"excluded,omitempty"`
	ExcludedCount int      `json:"excludedCount"`
	// Nested : dépôts Git imbriqués encore retenus (la création est refusée tant qu'il en reste).
	Nested      []string `json:"nested,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"`
}

// ScanRoot : dossier root (0711) des dépôts vides temporaires de l'aperçu : chaque aperçu en crée
// un (0700, au compte du site), effacé ensuite.
var ScanRoot = "/run/w3panel-git-scan"

// work : dépôt local visé : compte, dossier du site (absolu) et dossier du dépôt.
type work struct {
	acct   module.SiteAccount
	abs    string
	gitDir string
}

func siteWork(acct module.SiteAccount, rel string) work {
	abs := path.Join(acct.Home, rel)
	return work{acct: acct, abs: abs, gitDir: abs + "/.git"}
}

// local : git dans le dépôt local, dépôt et copie de travail explicites, chemins lus
// littéralement, sans fichier d'exclusion ni d'attributs du compte (les mêmes règles à l'aperçu
// et à la création) ; échec de git : Failure.
func (o Ops) local(ctx context.Context, w work, timeout time.Duration, output int, args ...string) (Result, *Failure, error) {
	res, err := o.at(w).Runner.Git(ctx, w.acct, w.abs, timeout, Extra{Output: output}, args...)
	if err != nil {
		return res, nil, err
	}
	if res.Code != 0 {
		return res, classify(res.Stderr), nil
	}
	return res, nil, nil
}

// localArgs : options de git pour le dépôt local w.
func localArgs(w work) []string {
	return []string{"--git-dir=" + w.gitDir, "--work-tree=" + w.abs, "--literal-pathspecs",
		"-c", "core.excludesFile=/dev/null", "-c", "core.attributesFile=/dev/null"}
}

// explicitRunner : git toujours lancé sur le dépôt local w (options de localArgs avant celles de
// l'appel), quel que soit le dossier demandé.
type explicitRunner struct {
	r Runner
	w work
}

func (e explicitRunner) Git(ctx context.Context, acct module.SiteAccount, _ string, timeout time.Duration, x Extra, args ...string) (Result, error) {
	x.Args = append(localArgs(e.w), x.Args...)
	return e.r.Git(ctx, acct, e.w.abs, timeout, x, args...)
}

// at : opérations sur le dépôt local w : les fonctions du lot G4 (ready, fetch, isAncestor,
// count, diff, changed…) sont reprises telles quelles, avec le dépôt donné explicitement.
func (o Ops) at(w work) Ops {
	if e, ok := o.Runner.(explicitRunner); ok {
		o.Runner = e.r
	}
	o.Runner = explicitRunner{r: o.Runner, w: w}
	return o
}

// list : liste de chemins (sortie -z de git) ; trop longue : FailTooMany.
func (o Ops) list(ctx context.Context, w work, args ...string) ([]string, *Failure, error) {
	res, f, err := o.local(ctx, w, TimeoutScan, MaxList, args...)
	if err != nil || f != nil {
		return nil, f, err
	}
	if len(res.Stdout) >= MaxList {
		return nil, &Failure{Kind: FailTooMany, Detail: "the site has too many files to list"}, nil
	}
	return splitZ(res.Stdout), nil, nil
}

func splitZ(b []byte) []string {
	var out []string
	for _, e := range bytes.Split(b, []byte{0}) {
		if len(e) > 0 {
			out = append(out, string(e))
		}
	}
	return out
}

// beneath : ouverture sous le dossier du site, sans suivre aucun lien (le dernier élément, s'il
// est un lien, est ouvert lui-même) ni changer de système de fichiers.
func beneath(dirfd int, rel string, flags uint64) (int, error) {
	return unix.Openat2(dirfd, rel, &unix.OpenHow{Flags: flags | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV})
}

// statBeneath : état de rel (lien non suivi) ; exists faux : absent.
func statBeneath(dirfd int, rel string) (unix.Stat_t, bool, error) {
	var s unix.Stat_t
	fd, err := beneath(dirfd, rel, unix.O_PATH)
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
		return s, false, nil
	}
	if err != nil {
		return s, false, err
	}
	defer unix.Close(fd)
	return s, true, unix.Fstat(fd, &s)
}

// present : rel existe ; un lien ou un autre système de fichiers sur le chemin compte comme
// présent (contrôles prudents).
func present(dirfd int, rel string) bool {
	_, ok, err := statBeneath(dirfd, rel)
	return ok || err != nil
}

// detectApp : application du dossier du site (fichiers repères lus par root, sans lien suivi).
func detectApp(sitefd int) string {
	return DetectApp(func(rel string) bool { _, ok, _ := statBeneath(sitefd, rel); return ok })
}

// measure : taille de chaque chemin, lue par root sans suivre de lien ; fichier absent (supprimé)
// : ignoré.
func measure(sitefd int, paths []string) ([]FileSize, int64, *Failure) {
	var out []FileSize
	var total int64
	for _, p := range paths {
		s, ok, err := statBeneath(sitefd, p)
		if err != nil {
			return nil, 0, &Failure{Kind: FailState, Detail: "cannot read " + clip(p, 300) + " (link or other file system on the path)"}
		}
		if !ok {
			continue
		}
		out = append(out, FileSize{Path: p, Size: s.Size})
		total += s.Size
	}
	return out, total, nil
}

// limits : D7 : fichiers de plus de 100 Mo (les plus gros d'abord) et dépassement du total.
func limits(files []FileSize, total int64) ([]FileSize, bool) {
	var big []FileSize
	for _, f := range files {
		if f.Size > MaxFileSize {
			big = append(big, FileSize{Path: clip(f.Path, MaxPath), Size: f.Size})
		}
	}
	sort.SliceStable(big, func(i, j int) bool { return big[i].Size > big[j].Size })
	if len(big) > MaxListed {
		big = big[:MaxListed]
	}
	return big, total > MaxTotalSize
}

// tooLarge : refus D7, avec les fichiers en cause.
func tooLarge(big []FileSize, total bool) *Failure {
	var names []string
	for i, f := range big {
		if i == 20 {
			names = append(names, fmt.Sprintf("and %d more", len(big)-20))
			break
		}
		names = append(names, fmt.Sprintf("%s (%d MB)", f.Path, f.Size>>20))
	}
	d := ""
	if len(names) > 0 {
		d = "files larger than 100 MB: " + strings.Join(names, ", ")
	}
	if total {
		if d != "" {
			d += "; "
		}
		d += "the files exceed 1 GB in total"
	}
	return &Failure{Kind: FailTooLarge, Detail: d}
}

// collapseDirs : liste triée, sans les entrées d'un dossier déjà listé (git --directory --ignored
// liste un dossier dont tout est écarté, et aussi parfois les dossiers qu'il contient).
func collapseDirs(in []string) []string {
	sort.Strings(in)
	out := in[:0:0]
	dir := ""
	for _, p := range in {
		if dir != "" && strings.HasPrefix(p, dir) {
			continue
		}
		out = append(out, p)
		if dir = ""; strings.HasSuffix(p, "/") {
			dir = p
		}
	}
	return out
}

// capList : liste bornée à MaxListed, chemins nettoyés.
func capList(in []string) []string {
	out := []string{}
	for _, p := range in {
		if len(out) == MaxListed {
			break
		}
		out = append(out, clip(p, MaxPath))
	}
	return out
}

// scanDir : dépôt vide temporaire (HEAD, objects, refs, info/exclude = .gitignore proposé), au
// compte du site, dans ScanRoot : git y lit la liste des fichiers du dossier du site avec les
// mêmes règles que le futur dépôt, sans rien écrire dans le site. La fonction rendue l'efface.
func scanDir(acct module.SiteAccount, exclude string) (string, func(), error) {
	if err := os.MkdirAll(ScanRoot, 0o711); err != nil {
		return "", nil, err
	}
	if err := os.Chmod(ScanRoot, 0o711); err != nil {
		return "", nil, err
	}
	dir, err := os.MkdirTemp(ScanRoot, "s")
	if err != nil {
		return "", nil, err
	}
	clean := func() { _ = os.RemoveAll(dir) }
	fail := func(err error) (string, func(), error) { clean(); return "", nil, err }
	for _, d := range []string{"objects", "refs", "info"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o700); err != nil {
			return fail(err)
		}
	}
	for name, body := range map[string]string{"HEAD": "ref: refs/heads/main\n", "config": "[core]\n\trepositoryformatversion = 0\n\tbare = false\n",
		"info/exclude": exclude} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			return fail(err)
		}
	}
	// Le dossier du dépôt est donné au site en dernier : jusque-là, root seul y entre.
	for _, p := range []string{"objects", "refs", "info", "HEAD", "config", "info/exclude", ""} {
		if err := os.Lchown(filepath.Join(dir, p), acct.UID, acct.GID); err != nil {
			return fail(err)
		}
	}
	return dir, clean, nil
}

// scan : aperçu d'un dossier sans dépôt : fichiers retenus et écartés par le .gitignore (celui
// du site, gardé ; sinon le texte reçu, ou le modèle de l'application, plus les dépôts imbriqués
// trouvés), tailles, limites, empreinte. Rend aussi la liste complète des chemins retenus.
func (o Ops) scan(ctx context.Context, acct module.SiteAccount, rel string, sitefd int, gitignore string) (*LocalPreview, []string, *Failure, error) {
	p := &LocalPreview{App: detectApp(sitefd)}
	p.GitignoreKept = present(sitefd, ".gitignore")
	template := false
	switch {
	case p.GitignoreKept:
		gitignore = ""
	case gitignore == "":
		gitignore, template = GitignoreTemplate(p.App, nil), true
	default:
		gitignore = normalizeGitignore(gitignore)
	}
	dir, clean, err := scanDir(acct, gitignore)
	if err != nil {
		return nil, nil, nil, err
	}
	defer clean()
	w := siteWork(acct, rel)
	w.gitDir = dir
	kept, f, err := o.list(ctx, w, "ls-files", "-z", "--others", "--exclude-standard")
	if err != nil || f != nil {
		return nil, nil, f, err
	}
	excluded, f, err := o.list(ctx, w, "ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--directory")
	if err != nil || f != nil {
		return nil, nil, f, err
	}
	// Dépôt imbriqué : listé comme un dossier (« chemin/ »). Avec le modèle, il est ajouté au
	// .gitignore proposé ; avec un .gitignore reçu ou gardé, il reste à régler (création refusée).
	files := kept[:0:0]
	var nested []string
	for _, k := range kept {
		if strings.HasSuffix(k, "/") {
			nested = append(nested, k)
		} else {
			files = append(files, k)
		}
	}
	if template && len(nested) > 0 {
		gitignore = GitignoreTemplate(p.App, nested)
		excluded = append(excluded, nested...)
		nested = nil
	}
	excluded = collapseDirs(excluded)
	if !p.GitignoreKept {
		p.Gitignore = gitignore
		files = append(files, ".gitignore")
	}
	sort.Strings(files)
	sizes, total, f := measure(sitefd, files)
	if f != nil {
		return nil, nil, f, nil
	}
	if !p.GitignoreKept {
		sizes = append(sizes, FileSize{Path: ".gitignore", Size: int64(len(gitignore))})
		total += int64(len(gitignore))
	}
	p.Files, p.Size = len(files), total
	p.TooLarge, p.TotalTooLarge = limits(sizes, total)
	sort.SliceStable(sizes, func(i, j int) bool { return sizes[i].Size > sizes[j].Size })
	for i := 0; i < len(sizes) && i < 10; i++ {
		p.Largest = append(p.Largest, FileSize{Path: clip(sizes[i].Path, MaxPath), Size: sizes[i].Size})
	}
	p.Excluded, p.ExcludedCount = capList(excluded), len(excluded)
	p.Nested = capList(nested)
	if len(p.Nested) == 0 {
		p.Nested = nil
	}
	p.Fingerprint = Fingerprint(gitignore, p.GitignoreKept, files)
	return p, files, nil, nil
}

// localPreview : aperçu de la création, sans rien écrire ; dossier qui a déjà un dépôt (celui du
// client) : contrôles de reprise et état du dépôt.
func (o Ops) localPreview(ctx context.Context, acct module.SiteAccount, req Request) (*Response, error) {
	fd, st, err := openSiteDir(acct, req.Dir)
	if err != nil {
		return nil, err
	}
	if !st.Exists {
		return &Response{Failure: &Failure{Kind: FailState, Detail: "the site directory does not exist"}}, nil
	}
	defer unix.Close(fd)
	if st.GitFile {
		return &Response{Failure: &Failure{Kind: FailState, Detail: ".git is a file, not a directory: this repository is refused"}}, nil
	}
	if st.GitDir {
		w, f, err := o.localReady(ctx, acct, req.Dir, fd)
		if err != nil || f != nil {
			return &Response{Failure: f}, err
		}
		s, f, err := o.status(ctx, w)
		if err != nil || f != nil {
			return &Response{Failure: f}, err
		}
		return &Response{Preview: &LocalPreview{App: detectApp(fd), Existing: true}, Local: s}, nil
	}
	p, _, f, err := o.scan(ctx, acct, req.Dir, fd, req.Gitignore)
	if err != nil || f != nil {
		return &Response{Failure: f}, err
	}
	return &Response{Preview: p}, nil
}

// localInit : création du dépôt local, si la liste est celle de l'aperçu (empreinte) : limites,
// .gitignore écrit s'il manquait, git init, add de tout, contrôle de ce qui a été ajouté, premier
// commit avec l'auteur du site (D3).
func (o Ops) localInit(ctx context.Context, acct module.SiteAccount, req Request) (*Response, error) {
	fd, st, err := openSiteDir(acct, req.Dir)
	if err != nil {
		return nil, err
	}
	if !st.Exists {
		return &Response{Failure: &Failure{Kind: FailState, Detail: "the site directory does not exist"}}, nil
	}
	defer unix.Close(fd)
	if st.GitDir || st.GitFile {
		return &Response{Failure: &Failure{Kind: FailState, Detail: "the site directory already has a repository"}}, nil
	}
	p, files, f, err := o.scan(ctx, acct, req.Dir, fd, req.Gitignore)
	switch {
	case err != nil || f != nil:
		return &Response{Failure: f}, err
	case p.Fingerprint != req.Fingerprint:
		return &Response{Failure: &Failure{Kind: FailChanged, Detail: "the files changed since the preview: preview again"}}, nil
	case len(p.Nested) > 0:
		return &Response{Failure: &Failure{Kind: FailNested, Detail: "nested Git repositories: " + strings.Join(p.Nested, ", ")}}, nil
	case len(p.TooLarge) > 0 || p.TotalTooLarge:
		return &Response{Failure: tooLarge(p.TooLarge, p.TotalTooLarge)}, nil
	case p.Files == 0:
		return &Response{Failure: &Failure{Kind: FailNothing, Detail: "the site directory has no file to commit"}}, nil
	}
	if !p.GitignoreKept {
		if f, err := writeNew(fd, ".gitignore", p.Gitignore, acct); err != nil || f != nil {
			return &Response{Failure: f}, err
		}
	}
	w := siteWork(acct, req.Dir)
	if res, err := o.Runner.Git(ctx, acct, w.abs, TimeoutLocal, Extra{}, "init", "--quiet", "--template=", "--initial-branch="+req.Branch); err != nil {
		return nil, err
	} else if res.Code != 0 {
		return &Response{Failure: classify(res.Stderr)}, nil
	}
	if st, err := StatDir(acct, req.Dir); err != nil {
		return nil, err
	} else if !st.GitDir {
		return &Response{Failure: &Failure{Kind: FailState, Detail: "the repository was not created"}}, nil
	}
	if _, f, err := o.local(ctx, w, TimeoutLocal, 0, "config", "--local", "core.fileMode", "false"); err != nil || f != nil {
		return &Response{Failure: f}, err
	}
	if _, f, err := o.local(ctx, w, TimeoutWrite, 0, "add", "-A"); err != nil || f != nil {
		return &Response{Failure: f}, err
	}
	// Ce qui a été ajouté doit être exactement la liste de l'aperçu : sinon, rien n'est
	// enregistré (le dépôt reste sans commit, ses changements visibles dans Changes).
	staged, f, err := o.list(ctx, w, "ls-files", "-z", "--cached")
	if err != nil || f != nil {
		return &Response{Failure: f}, err
	}
	sort.Strings(staged)
	if strings.Join(staged, "\x00") != strings.Join(files, "\x00") {
		s, _, _ := o.status(ctx, w)
		return &Response{Local: s, Failure: &Failure{Kind: FailChanged,
			Detail: "the files changed during the creation: the repository was created without a commit; review Changes"}}, nil
	}
	msg := req.Message
	if msg == "" {
		msg = "Initial commit"
	}
	if f, err := o.commitStaged(ctx, w, req, msg); err != nil || f != nil {
		return &Response{Failure: f}, err
	}
	s, f, err := o.status(ctx, w)
	return &Response{Local: s, Failure: f}, err
}

// writeNew : nouveau fichier du site écrit par root (jamais un fichier présent ni un lien :
// O_EXCL, O_NOFOLLOW, dans le dossier déjà ouvert), donné au compte du site, 0640.
func writeNew(dirfd int, name, body string, acct module.SiteAccount) (*Failure, error) {
	fd, err := unix.Openat(dirfd, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if errors.Is(err, unix.EEXIST) {
		return &Failure{Kind: FailChanged, Detail: name + " appeared since the preview: preview again"}, nil
	}
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	_, err = f.WriteString(body)
	if err == nil {
		err = f.Chown(acct.UID, acct.GID)
	}
	if err == nil {
		err = f.Chmod(0o640)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = unix.Unlinkat(dirfd, name, 0)
		return nil, err
	}
	return nil, nil
}

// inProgress : fichiers de .git qui rendent le dépôt refusé ou occupé.
var inProgress = []struct{ name, kind, detail string }{
	{"objects/info/alternates", FailState, "the repository borrows objects from another repository (objects/info/alternates)"},
	{"commondir", FailState, "the repository is a linked working tree (commondir)"},
	{"config.worktree", FailConfig, "refused settings: config.worktree"},
	{"MERGE_HEAD", FailInProgress, "a merge is in progress"},
	{"CHERRY_PICK_HEAD", FailInProgress, "a cherry-pick is in progress"},
	{"REVERT_HEAD", FailInProgress, "a revert is in progress"},
	{"rebase-merge", FailInProgress, "a rebase is in progress"},
	{"rebase-apply", FailInProgress, "a rebase or am is in progress"},
	{"sequencer", FailInProgress, "a cherry-pick or revert is in progress"},
	{"BISECT_LOG", FailInProgress, "a bisect is in progress"},
	{"index.lock", FailInProgress, "another Git command is running (index.lock)"},
}

// localReady : dépôt local utilisable (création faite, ou dépôt du client repris) : .git dossier du
// site, ni objets empruntés, ni copie liée, ni opération en cours (fichiers lus par root sans
// lien), configuration locale permise (D19), HEAD sur une branche.
func (o Ops) localReady(ctx context.Context, acct module.SiteAccount, rel string, sitefd int) (work, *Failure, error) {
	w := siteWork(acct, rel)
	for _, c := range inProgress {
		if present(sitefd, ".git/"+c.name) {
			return w, &Failure{Kind: c.kind, Detail: c.detail}, nil
		}
	}
	if s, ok, err := statBeneath(sitefd, ".git/config"); err != nil || ok && s.Mode&unix.S_IFMT != unix.S_IFREG {
		return w, &Failure{Kind: FailConfig, Detail: ".git/config is not a regular file"}, nil
	}
	res, f, err := o.local(ctx, w, TimeoutLocal, 0, "config", "--file", w.gitDir+"/config", "--no-includes", "--list", "-z")
	if err != nil || f != nil {
		return w, f, err
	}
	if bad := refusedConfig(res.Stdout); len(bad) > 0 {
		if len(bad) > 50 {
			bad = append(bad[:50], "…")
		}
		return w, &Failure{Kind: FailConfig, Detail: "refused settings: " + strings.Join(bad, ", ")}, nil
	}
	res, f, err = o.local(ctx, w, TimeoutLocal, 0, "symbolic-ref", "--quiet", "HEAD")
	switch {
	case err != nil:
		return w, nil, err
	case res.Code == 1:
		return w, &Failure{Kind: FailState, Detail: "HEAD is detached: check out a branch first"}, nil
	}
	return w, f, nil
}

// status : état du dépôt local : branche, dernier commit, trois listes, fichiers écartés, fichiers
// suivis que le .gitignore écarte (D18).
func (o Ops) status(ctx context.Context, w work) (*LocalStatus, *Failure, error) {
	s := &LocalStatus{Staged: []FileChange{}, NotStaged: []FileChange{}, New: []string{}}
	res, f, err := o.local(ctx, w, TimeoutLocal, 0, "symbolic-ref", "--quiet", "--short", "HEAD")
	if err != nil || f != nil {
		return nil, f, err
	}
	s.Branch = firstLine(res.Stdout)
	// Dépôt sans commit : git log échoue, Head reste vide.
	if res, _, err = o.local(ctx, w, TimeoutLocal, 0, "log", "-1", "--no-show-signature", "--format=%H%x00%P%x00%s", "--end-of-options", "HEAD", "--"); err != nil {
		return nil, nil, err
	}
	if p := strings.SplitN(strings.TrimRight(string(res.Stdout), "\n"), "\x00", 3); res.Code == 0 && len(p) == 3 && shaRe.MatchString(p[0]) {
		s.Head, s.Subject = p[0], clip(p[2], 200)
		if parent, _, _ := strings.Cut(p[1], " "); shaRe.MatchString(parent) {
			s.Parent = parent
		}
	}
	entries, f, err := o.list(ctx, w, "status", "--porcelain=v1", "-z", "--untracked-files=all", "--no-renames", "--ignore-submodules=all")
	if err != nil || f != nil {
		return nil, f, err
	}
	for _, e := range entries {
		if len(e) < 4 || e[2] != ' ' {
			continue
		}
		x, y, p := e[0], e[1], clip(e[3:], MaxPath)
		if x == '?' {
			s.NewCount++
			if len(s.New) < MaxListed {
				s.New = append(s.New, p)
			}
			continue
		}
		if x != ' ' {
			s.StagedCount++
			if len(s.Staged) < MaxListed {
				s.Staged = append(s.Staged, FileChange{Path: p, Change: changeName(x)})
			}
		}
		if y != ' ' {
			s.NotStagedCount++
			if len(s.NotStaged) < MaxListed {
				s.NotStaged = append(s.NotStaged, FileChange{Path: p, Change: changeName(y)})
			}
		}
	}
	ignored, f, err := o.list(ctx, w, "ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--directory")
	if err != nil || f != nil {
		return nil, f, err
	}
	s.Ignored = len(collapseDirs(ignored))
	tracked, f, err := o.list(ctx, w, "ls-files", "-z", "--cached", "--ignored", "--exclude-standard")
	if err != nil || f != nil {
		return nil, f, err
	}
	if len(tracked) > 0 {
		s.TrackedIgnored, s.TrackedIgnoredCount = capList(tracked), len(tracked)
	}
	return s, nil, nil
}

// changeName : lettre de git status --porcelain.
func changeName(c byte) string {
	switch c {
	case 'A':
		return "added"
	case 'D':
		return "deleted"
	case 'T':
		return "typechange"
	case 'U':
		return "unmerged"
	}
	return "modified"
}

// openReady : dossier du site ouvert, dépôt local présent et utilisable.
func (o Ops) openReady(ctx context.Context, acct module.SiteAccount, rel string) (work, int, *Failure, error) {
	fd, st, err := openSiteDir(acct, rel)
	if err != nil {
		return work{}, -1, nil, err
	}
	if !st.Exists || !st.GitDir {
		if fd >= 0 {
			unix.Close(fd)
		}
		switch {
		case !st.Exists:
			return work{}, -1, &Failure{Kind: FailNoRepo, Detail: "the site directory does not exist"}, nil
		case st.GitFile:
			return work{}, -1, &Failure{Kind: FailState, Detail: ".git is a file, not a directory: this repository is refused"}, nil
		}
		return work{}, -1, &Failure{Kind: FailNoRepo, Detail: "the site directory has no local repository"}, nil
	}
	w, f, err := o.localReady(ctx, acct, rel, fd)
	if err != nil || f != nil {
		unix.Close(fd)
		return w, -1, f, err
	}
	return w, fd, nil, nil
}

// localStatus : opération « status ».
func (o Ops) localStatus(ctx context.Context, acct module.SiteAccount, req Request) (*Response, error) {
	w, fd, f, err := o.openReady(ctx, acct, req.Dir)
	if err != nil || f != nil {
		return &Response{Failure: f}, err
	}
	defer unix.Close(fd)
	s, f, err := o.status(ctx, w)
	return &Response{Local: s, Failure: f}, err
}

// add : fichiers choisis (ou tous) ajoutés au prochain commit, jamais de force : un fichier
// écarté par le .gitignore est refusé ; un fichier supprimé est ajouté comme suppression ;
// dépôts imbriqués refusés ; limites D7 vérifiées (fichiers ajoutés, et total des fichiers
// suivis plus ajoutés).
func (o Ops) add(ctx context.Context, acct module.SiteAccount, req Request) (*Response, error) {
	w, fd, f, err := o.openReady(ctx, acct, req.Dir)
	if err != nil || f != nil {
		return &Response{Failure: f}, err
	}
	defer unix.Close(fd)
	spec := append([]string{"--"}, req.Files...)
	if !req.All {
		// Un chemin nommé écarté (ou dans un dossier écarté) : git ajouterait les autres et
		// sortirait en erreur ; refus avant, rien n'est ajouté. Les fichiers écartés d'un dossier
		// nommé sont simplement laissés de côté par git.
		ignored, f, err := o.list(ctx, w, append([]string{"ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--directory"}, spec...)...)
		if err != nil || f != nil {
			return &Response{Failure: f}, err
		}
		if refused := ignoredNamed(req.Files, ignored); len(refused) > 0 {
			return &Response{Failure: &Failure{Kind: FailIgnored, Detail: "excluded by .gitignore: " + strings.Join(capN(refused, 20), ", ")}}, nil
		}
	}
	cands, f, err := o.list(ctx, w, append([]string{"ls-files", "-z", "--modified", "--others", "--exclude-standard"}, spec...)...)
	if err != nil || f != nil {
		return &Response{Failure: f}, err
	}
	var nested []string
	for _, c := range cands {
		if strings.HasSuffix(c, "/") {
			nested = append(nested, c)
		}
	}
	if len(nested) > 0 {
		return &Response{Failure: &Failure{Kind: FailNested, Detail: "nested Git repositories: " + strings.Join(capN(nested, 20), ", ")}}, nil
	}
	tracked, f, err := o.list(ctx, w, "ls-files", "-z", "--cached")
	if err != nil || f != nil {
		return &Response{Failure: f}, err
	}
	all := map[string]bool{}
	for _, p := range append(tracked, cands...) {
		all[p] = true
	}
	union := make([]string, 0, len(all))
	for p := range all {
		union = append(union, p)
	}
	sizes, total, f := measure(fd, union)
	if f != nil {
		return &Response{Failure: f}, nil
	}
	added := map[string]bool{}
	for _, c := range cands {
		added[c] = true
	}
	var addedSizes []FileSize
	for _, s := range sizes {
		if added[s.Path] {
			addedSizes = append(addedSizes, s)
		}
	}
	if big, over := limits(addedSizes, total); len(big) > 0 || over {
		return &Response{Failure: tooLarge(big, over)}, nil
	}
	args := []string{"add", "-A"}
	if !req.All {
		args = append([]string{"add"}, spec...)
	}
	if _, f, err := o.local(ctx, w, TimeoutWrite, 0, args...); err != nil || f != nil {
		return &Response{Failure: f}, err
	}
	s, f, err := o.status(ctx, w)
	return &Response{Local: s, Failure: f}, err
}

// ignoredNamed : chemins demandés qui sont eux-mêmes écartés, ou dans un dossier écarté (entrées
// de git ls-files --ignored --directory, « dossier/ » pour un dossier).
func ignoredNamed(files, ignored []string) []string {
	var out []string
	for _, f := range files {
		for _, e := range ignored {
			if f == strings.TrimSuffix(e, "/") || strings.HasSuffix(e, "/") && strings.HasPrefix(f, e) {
				out = append(out, f)
				break
			}
		}
	}
	return out
}

func capN(in []string, n int) []string {
	out := capList(in)
	if len(out) > n {
		out = append(out[:n], fmt.Sprintf("and %d more", len(in)-n))
	}
	return out
}

// unstage : fichiers choisis (ou tous) retirés du prochain commit, l'index seul (D20) : les
// fichiers du site ne sont jamais touchés, la branche ne bouge pas (chemins après « -- »).
func (o Ops) unstage(ctx context.Context, acct module.SiteAccount, req Request) (*Response, error) {
	w, fd, f, err := o.openReady(ctx, acct, req.Dir)
	if err != nil || f != nil {
		return &Response{Failure: f}, err
	}
	defer unix.Close(fd)
	paths := req.Files
	if req.All {
		paths = []string{"."}
	}
	if _, f, err := o.local(ctx, w, TimeoutLocal, 0, append([]string{"reset", "--quiet", "--"}, paths...)...); err != nil || f != nil {
		return &Response{Failure: f}, err
	}
	s, f, err := o.status(ctx, w)
	return &Response{Local: s, Failure: f}, err
}

// localCommit : commit de ce qui a été ajouté ; rien d'ajouté : refus.
func (o Ops) localCommit(ctx context.Context, acct module.SiteAccount, req Request) (*Response, error) {
	w, fd, f, err := o.openReady(ctx, acct, req.Dir)
	if err != nil || f != nil {
		return &Response{Failure: f}, err
	}
	defer unix.Close(fd)
	res, f, err := o.local(ctx, w, TimeoutLocal, 0, "diff", "--cached", "--quiet", "--no-ext-diff", "--no-textconv", "--ignore-submodules=all")
	switch {
	case err != nil:
		return nil, err
	case res.Code == 0:
		return &Response{Failure: &Failure{Kind: FailNothing, Detail: "nothing is staged: add files first"}}, nil
	case res.Code != 1:
		return &Response{Failure: f}, nil
	}
	if f, err := o.commitStaged(ctx, w, req, req.Message); err != nil || f != nil {
		return &Response{Failure: f}, err
	}
	s, f, err := o.status(ctx, w)
	return &Response{Local: s, Failure: f}, err
}

// commitStaged : commit de l'index, auteur et auteur du commit = identité du site (D3) ; sans
// hook (--no-verify, core.hooksPath), sans signature, message gardé tel quel (espaces en trop
// retirés).
func (o Ops) commitStaged(ctx context.Context, w work, req Request, msg string) (*Failure, error) {
	_, f, err := o.local(ctx, w, TimeoutWrite, 0, "-c", "user.name="+req.AuthorName, "-c", "user.email="+req.AuthorEmail,
		"commit", "--quiet", "--no-verify", "--no-gpg-sign", "--cleanup=whitespace", "-m", msg)
	return f, err
}
