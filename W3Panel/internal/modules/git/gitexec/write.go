package gitexec

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"w3panel/internal/module"
)

// Écriture des fichiers du site par git (G-499) : mise à jour, pull, retour arrière, changement
// de branche, premier checkout. git écrase sans rien dire un fichier non suivi que le
// .gitignore écarte (.env, envois…) : chaque écriture est donc précédée d'un contrôle, et une
// écriture interrompue (délai, disque plein, mémoire) est défaite, pour ne jamais laisser un
// mélange de deux versions.

// Natures d'échec d'une écriture commencée.
const (
	FailInterrupted = "interrupted" // écriture arrêtée en route, site remis à sa version
	FailPartial     = "partial"     // écriture arrêtée en route, site pas remis à sa version
)

// MaxNamed : fichiers nommés dans un refus.
const MaxNamed = 20

// maxWalk : fichiers regardés dans un dossier qu'un fichier du dépôt remplacerait.
const maxWalk = 10000

// write : passage du site de la version from à la version to. added : fichiers de to absents de
// from ; changed : fichiers de from modifiés ou retirés.
type write struct {
	o              Ops
	acct           module.SiteAccount
	abs            string
	fd             int
	from, to       string
	added, changed []string
}

func (w *write) close() { unix.Close(w.fd) }

// startWrite prépare le passage de from (vide : aucun fichier suivi) à to et le refuse, sans
// rien écrire, si une autre commande git tourne (FailInProgress), si un fichier du site que git
// ne suit pas serait écrasé (FailOverwrite, avec les noms), ou si un fichier suivi concerné a
// une modification non enregistrée (FailDirty).
// passing : fichiers écrits en chemin seulement (commits rejoués ou annulés un par un).
func (o Ops) startWrite(ctx context.Context, acct module.SiteAccount, rel, from, to string, passing []string) (*write, *Failure, error) {
	fd, _, err := openSiteDir(acct, rel)
	if err != nil {
		return nil, nil, err
	}
	if fd < 0 {
		return nil, &Failure{Kind: FailState, Detail: "the directory no longer exists"}, nil
	}
	w := &write{o: o, acct: acct, abs: path.Join(acct.Home, rel), fd: fd, from: from, to: to}
	f, err := w.check(ctx, passing)
	if err != nil || f != nil {
		w.close()
		return nil, f, err
	}
	return w, nil, nil
}

func (w *write) check(ctx context.Context, passing []string) (*Failure, error) {
	if present(w.fd, ".git/index.lock") {
		return &Failure{Kind: FailInProgress, Detail: "another Git command is running (index.lock)"}, nil
	}
	var err error
	if w.added, w.changed, err = w.o.treeChanges(ctx, w.acct, w.abs, w.from, w.to); err != nil {
		return asFailure(err)
	}
	over, err := w.overwritten(ctx, passing)
	if err != nil {
		return asFailure(err)
	}
	if len(over) > 0 {
		return &Failure{Kind: FailOverwrite, Detail: named(over)}, nil
	}
	if w.from == "" {
		return nil, nil
	}
	dirty, err := w.dirty(ctx)
	if err != nil {
		return asFailure(err)
	}
	if len(dirty) > 0 {
		return &Failure{Kind: FailDirty, Detail: "uncommitted changes would be lost: " + named(dirty) + ": commit or revert them first"}, nil
	}
	return nil, nil
}

// asFailure : échec de git rendu comme refus, autre erreur comme erreur.
func asFailure(err error) (*Failure, error) {
	if f, ok := err.(*Failure); ok {
		return f, nil
	}
	return nil, err
}

// named : premiers chemins d'une liste, pour un message.
func named(paths []string) string {
	return clip(strings.Join(capN(paths, MaxNamed), ", "), 2000)
}

// bigList : commande qui rend une liste de fichiers ; sortie trop longue : FailTooMany.
func (o Ops) bigList(ctx context.Context, acct module.SiteAccount, abs string, args ...string) ([]byte, error) {
	res, err := o.Runner.Git(ctx, acct, abs, TimeoutScan, Extra{Args: []string{"--literal-pathspecs", "-c", "log.showRoot=true"}, Output: MaxList}, args...)
	switch {
	case err != nil:
		return nil, err
	case res.Code != 0:
		return nil, classify(res.Stderr)
	case len(res.Stdout) >= MaxList:
		return nil, &Failure{Kind: FailTooMany, Detail: "the site has too many files to list"}
	}
	return res.Stdout, nil
}

// rawChanges lit une sortie « --raw -z --no-renames » (diff-tree, log) : chemins ajoutés, et
// chemins modifiés ou retirés ; les sous-modules (jamais suivis ni écrits) sont passés.
func rawChanges(out []byte) (added, changed []string) {
	const gitlink = "160000"
	tokens := bytes.Split(out, []byte{0})
	for i := 0; i+1 < len(tokens); i++ {
		head := strings.TrimLeft(string(tokens[i]), "\n")
		if !strings.HasPrefix(head, ":") {
			continue
		}
		i++
		name := string(tokens[i])
		f := strings.Fields(head[1:]) // ancien mode, nouveau mode, ancien objet, nouvel objet, état
		switch {
		case len(f) < 5 || name == "":
		case f[4] == "A" && f[1] != gitlink:
			added = append(added, name)
		case f[4] != "A" && f[0] != gitlink:
			changed = append(changed, name)
		}
	}
	return added, changed
}

// treeChanges : fichiers qui diffèrent entre deux versions ; from vide : tous ceux de to.
func (o Ops) treeChanges(ctx context.Context, acct module.SiteAccount, abs, from, to string) (added, changed []string, err error) {
	if from != "" {
		out, err := o.bigList(ctx, acct, abs, "diff-tree", "-r", "--raw", "-z", "--no-renames", from, to, "--")
		if err != nil {
			return nil, nil, err
		}
		added, changed = rawChanges(out)
		return added, changed, nil
	}
	out, err := o.bigList(ctx, acct, abs, "ls-tree", "-r", "-z", "--full-tree", to, "--")
	if err != nil {
		return nil, nil, err
	}
	for _, e := range splitZ(out) {
		if head, name, ok := strings.Cut(e, "\t"); ok && !strings.Contains(head, " commit ") {
			added = append(added, name)
		}
	}
	return added, nil, nil
}

// passing : fichiers ajoutés (ou retirés, si removed) par chaque commit de from..to : un commit
// rejoué (rebase) ou annulé (revert) les écrit, même si la version finale ne les a pas.
func (o Ops) passing(ctx context.Context, acct module.SiteAccount, abs, from, to string, removed bool) ([]string, error) {
	out, err := o.bigList(ctx, acct, abs, "log", "--no-show-signature", "--format=", "--raw", "-z", "--no-renames", from+".."+to, "--")
	if err != nil {
		return nil, err
	}
	added, changed := rawChanges(out)
	if removed {
		return changed, nil
	}
	return added, nil
}

// overwritten : fichiers présents dans le site, non suivis par git, qui seraient écrasés ou
// retirés : fichier au même chemin, fichier ou lien à la place d'un dossier à créer, fichiers
// d'un dossier à la place d'un fichier à créer.
func (w *write) overwritten(ctx context.Context, passing []string) ([]string, error) {
	var sure, ask []string
	look := func(name string, isNew bool) error {
		at, isDir, err := obstacle(w.fd, name)
		switch {
		case err != nil:
			return err
		case at == "":
		case isDir:
			files, err := filesUnder(w.fd, at)
			if err != nil {
				return err
			}
			ask = append(ask, files...)
		case isNew && at == name:
			sure = append(sure, name)
		default:
			ask = append(ask, at)
		}
		return nil
	}
	for _, name := range w.added {
		if err := look(name, true); err != nil {
			return nil, err
		}
	}
	for _, name := range passing {
		if err := look(name, false); err != nil {
			return nil, err
		}
	}
	slices.Sort(ask)
	ask = slices.Compact(ask)
	if w.from == "" {
		sure = append(sure, ask...)
	} else {
		tracked := map[string]bool{}
		for _, part := range batches(ask) {
			out, err := w.o.bigList(ctx, w.acct, w.abs, append([]string{"ls-files", "-z", "--"}, part...)...)
			if err != nil {
				return nil, err
			}
			for _, name := range splitZ(out) {
				tracked[name] = true
			}
		}
		for _, name := range ask {
			if !tracked[name] {
				sure = append(sure, name)
			}
		}
	}
	slices.Sort(sure)
	return slices.Compact(sure), nil
}

// obstacle : ce qui occupe déjà le chemin name : lui-même, ou un fichier ou un lien à la place
// d'un de ses dossiers ; vide : rien.
func obstacle(sitefd int, name string) (string, bool, error) {
	var s unix.Stat_t
	stat := func(rel string) error {
		fd, err := beneath(sitefd, rel, unix.O_PATH)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		return unix.Fstat(fd, &s)
	}
	err := stat(name)
	switch {
	case err == nil:
		return name, s.Mode&unix.S_IFMT == unix.S_IFDIR, nil
	case errors.Is(err, unix.ENOENT):
		return "", false, nil
	case errors.Is(err, unix.EXDEV), errors.Is(err, unix.ENOTDIR), errors.Is(err, unix.ELOOP):
	default:
		return "", false, err
	}
	for i := range name {
		if name[i] != '/' {
			continue
		}
		if stat(name[:i]) != nil || s.Mode&unix.S_IFMT != unix.S_IFDIR {
			return name[:i], false, nil
		}
	}
	return name, false, nil
}

// filesUnder : fichiers du dossier rel, à toute profondeur, sans suivre de lien (maxWalk au plus).
func filesUnder(sitefd int, rel string) ([]string, error) {
	var out []string
	var walk func(dir string) error
	walk = func(dir string) error {
		fd, err := beneath(sitefd, dir, unix.O_RDONLY|unix.O_DIRECTORY)
		if errors.Is(err, unix.EXDEV) {
			out = append(out, dir)
			return nil
		}
		if err != nil {
			return err
		}
		d := os.NewFile(uintptr(fd), dir)
		defer d.Close()
		for {
			entries, err := d.ReadDir(512)
			for _, e := range entries {
				p := dir + "/" + e.Name()
				if !e.IsDir() {
					out = append(out, p)
				} else if err := walk(p); err != nil {
					return err
				}
				if len(out) >= maxWalk {
					return nil
				}
			}
			if errors.Is(err, io.EOF) {
				return nil
			}
			if err != nil {
				return err
			}
		}
	}
	return out, walk(rel)
}

// batches : chemins par paquets, pour rester sous la taille permise d'une ligne de commande.
func batches(paths []string) [][]string {
	const maxBytes = 64 << 10
	var out [][]string
	start, size := 0, 0
	for i, p := range paths {
		if size += len(p) + 1; size > maxBytes && i > start {
			out = append(out, paths[start:i])
			start, size = i, len(p)+1
		}
	}
	if start < len(paths) {
		out = append(out, paths[start:])
	}
	return out
}

// dirty : fichiers du passage dont la copie de travail ou l'index diffère de la version active.
func (w *write) dirty(ctx context.Context) ([]string, error) {
	out, err := w.o.bigList(ctx, w.acct, w.abs, "status", "--porcelain=v1", "-z", "--no-renames", "--untracked-files=no", "--ignore-submodules=all")
	if err != nil {
		return nil, err
	}
	changed := map[string]bool{}
	for _, e := range splitZ(out) {
		if len(e) > 3 {
			changed[e[3:]] = true
		}
	}
	var mine []string
	for _, list := range [][]string{w.changed, w.added} {
		for _, name := range list {
			if changed[name] {
				mine = append(mine, name)
			}
		}
	}
	return mine, nil
}

// run : la commande git qui écrit (délai d'écriture) ; échec : putBack.
func (w *write) run(ctx context.Context, args ...string) (*Failure, error) {
	res, err := w.o.Runner.Git(ctx, w.acct, w.abs, TimeoutWrite, Extra{}, args...)
	if err == nil && res.Code == 0 {
		return nil, nil
	}
	w.unlock(res, err)
	return w.putBack(ctx, res, err)
}

// unlock retire l'index.lock laissé par notre commande tuée net (mémoire du site épuisée) : il
// n'était pas là avant elle (check), elle est finie et ne s'en est pas plainte. Sinon il est gardé.
func (w *write) unlock(res Result, err error) {
	if err != nil || bytes.Contains(res.Stderr, []byte("index.lock")) {
		return
	}
	_ = unlinkBeneath(w.fd, ".git/index.lock")
}

// putBack : après une commande qui a échoué (res, cause), site remis à la version from si des
// fichiers ont été écrits. Seuls les fichiers du passage sont touchés ; le contrôle d'avant
// (check) a établi que les fichiers ajoutés n'existaient pas et que les autres étaient
// identiques à from : rien de l'utilisateur n'est perdu. Rien d'écrit : l'échec de git est rendu
// tel quel. L'annulation de l'appel ne l'arrête pas.
func (w *write) putBack(ctx context.Context, res Result, cause error) (*Failure, error) {
	ctx = context.WithoutCancel(ctx)
	why := "the operation did not finish in time"
	if cause == nil {
		f := classify(res.Stderr)
		why = f.Detail
		// Refus avant toute écriture : fichier apparu depuis le contrôle, autre commande git
		// lancée entre-temps. Ce qui a changé n'est pas de notre fait : rien n'est défait.
		switch {
		case f.Kind == FailOverwrite:
			return f, nil
		case bytes.Contains(res.Stderr, []byte("index.lock")):
			f.Kind = FailInProgress
			return f, nil
		}
	}
	partial := func(names []string) *Failure {
		d := why
		if len(names) > 0 {
			d = strings.TrimPrefix(d+": "+named(names), ": ")
		}
		return &Failure{Kind: FailPartial, Detail: d}
	}
	head, err := revParse(ctx, w.o.Runner, w.acct, w.abs, "HEAD")
	if err != nil {
		return partial(nil), nil
	}
	left, err := w.left(ctx)
	switch {
	case err != nil:
		return partial(nil), nil
	case head == w.to && w.from != w.to:
		if left, err := w.dirty(ctx); err != nil || len(left) > 0 {
			return partial(left), nil
		}
		return nil, nil // tout était écrit : la commande a été arrêtée après
	case head != w.from:
		return partial(nil), nil
	case len(left) == 0 && errors.Is(cause, errTimeout):
		return &Failure{Kind: FailInterrupted, Detail: why}, nil
	case len(left) == 0 && cause != nil:
		return nil, cause
	case len(left) == 0:
		return classify(res.Stderr), nil
	}
	var news, olds []string
	isNew := map[string]bool{}
	for _, name := range w.added {
		isNew[name] = true
	}
	for _, name := range left {
		if isNew[name] {
			news = append(news, name)
		} else {
			olds = append(olds, name)
		}
	}
	// Fichiers ajoutés : sortis de l'index (chemins seuls), puis effacés ; les autres : repris
	// de la version from.
	for _, part := range batches(news) {
		_, _, _ = w.o.git(ctx, w.acct, w.abs, append([]string{"--literal-pathspecs", "reset", "--quiet", "--"}, part...)...)
	}
	for _, name := range news {
		_ = unlinkBeneath(w.fd, name)
	}
	for _, part := range batches(olds) {
		_, _ = w.o.Runner.Git(ctx, w.acct, w.abs, TimeoutWrite, Extra{}, append([]string{"--literal-pathspecs", "checkout", "--quiet", w.from, "--"}, part...)...)
	}
	if left, err = w.left(ctx); err != nil || len(left) > 0 {
		return partial(left), nil
	}
	return &Failure{Kind: FailInterrupted, Detail: why}, nil
}

// left : fichiers du passage qui ne sont pas dans leur état de la version from.
func (w *write) left(ctx context.Context) ([]string, error) {
	out, err := w.dirty(ctx)
	if err != nil {
		return nil, err
	}
	for _, name := range w.added {
		if at, isDir, err := obstacle(w.fd, name); err != nil {
			return nil, err
		} else if at == name && !isDir {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// unlinkBeneath efface le fichier ou le lien rel (jamais un dossier), sans suivre de lien.
func unlinkBeneath(sitefd int, rel string) error {
	dir, err := beneath(sitefd, path.Dir(rel), unix.O_PATH|unix.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer unix.Close(dir)
	return unix.Unlinkat(dir, path.Base(rel), 0)
}

// apply : passage de from à to par la commande git args, après contrôle.
func (o Ops) apply(ctx context.Context, acct module.SiteAccount, rel, from, to string, args ...string) (*Failure, error) {
	w, f, err := o.startWrite(ctx, acct, rel, from, to, nil)
	if err != nil || f != nil {
		return f, err
	}
	defer w.close()
	return w.run(ctx, args...)
}
