package gitexec

import (
	"context"
	"fmt"
	"path"
	"strconv"
	"strings"

	"w3panel/internal/module"
	"w3panel/internal/siteshell"
)

// Lot G4 (G-336) : site relié : mise à jour (avance rapide seule), retour arrière, changement de
// branche (docs/todo_module-git.md, §5.7). Aucune commande destructrice : jamais reset --hard,
// --merge ni sans --keep, jamais clean, checkout -f, push ni --force (TestNoDestructiveGit) ;
// toute opération exige un dépôt propre (aucun fichier suivi modifié).

// Natures d'échec du lot G4.
const (
	FailDirty    = "dirty"    // fichiers suivis modifiés sur le serveur
	FailDiverged = "diverged" // le dépôt du serveur a des commits absents du dépôt distant
	FailUpToDate = "uptodate" // déjà à cette version
)

// Commit : version d'un dépôt.
type Commit struct {
	Hash    string `json:"hash"`
	Subject string `json:"subject,omitempty"`
	Date    string `json:"date,omitempty"`
}

// Change : effet d'une mise à jour, d'un retour arrière ou d'un changement de branche.
type Change struct {
	Before  string `json:"before"`
	After   string `json:"after"`
	Target  Commit `json:"target"`
	Current Commit `json:"current"`
	// Removed : commits retirés (retour arrière) ; Added : commits appliqués ; Rebased : commits
	// du site remis par-dessus ceux du dépôt distant (pull, lot L2).
	Removed int `json:"removed"`
	Added   int `json:"added"`
	Rebased int `json:"rebased,omitempty"`
	// Files : fichiers touchés (MaxChanges au plus) ; FilesCount : leur nombre total.
	Files      []string `json:"files,omitempty"`
	FilesCount int      `json:"filesCount"`
	UpToDate   bool     `json:"upToDate,omitempty"`
	Preview    bool     `json:"preview,omitempty"`
	// Retour arrière local (G-423) : Revert, commits déjà envoyés annulés par un nouveau commit
	// (sinon reset) ; Commits, commits retirés (MaxRollbackCommits au plus).
	Revert  bool     `json:"revert,omitempty"`
	Commits []Commit `json:"commits,omitempty"`
	// Commandes après la mise à jour (G-403, posées par le panneau) : CommandsRunning, lancées
	// en arrière-plan ; Commands, leur fin quand la mise à jour les a attendues.
	CommandsRunning bool              `json:"commandsRunning,omitempty"`
	Commands        *siteshell.Result `json:"commands,omitempty"`
}

// ready : dépôt relié dans l'état attendu avant d'écrire : dépôt valide, branche active =
// branche suivie (sauf changement de branche), aucun fichier suivi modifié, origin inchangé
// (url non vide).
func (o Ops) ready(ctx context.Context, acct module.SiteAccount, req Request, branch, url string) (*Inspection, *Failure, error) {
	in, err := InspectBranch(ctx, o.Runner, acct, req.Dir, branch)
	if err != nil {
		return nil, nil, err
	}
	switch {
	case !in.Repo:
		return nil, &Failure{Kind: FailState, Detail: "the directory is no longer a Git repository"}, nil
	case in.Head == "":
		return nil, &Failure{Kind: FailState, Detail: "the repository has no commit"}, nil
	case branch != "" && in.Branch != branch:
		return nil, &Failure{Kind: FailState, Detail: fmt.Sprintf("the active branch is %q, not the tracked branch %q", in.Branch, branch)}, nil
	case in.Dirty:
		return nil, &Failure{Kind: FailDirty, Detail: strings.Join(in.Changes, ", ")}, nil
	case url != "" && in.Origin != SafeURL(url):
		return nil, &Failure{Kind: FailState, Detail: "origin points to another URL: " + in.Origin}, nil
	}
	return in, nil, nil
}

// git : commande locale (sans réseau) dans le dépôt ; échec de git : Failure.
func (o Ops) git(ctx context.Context, acct module.SiteAccount, abs string, args ...string) (Result, *Failure, error) {
	res, err := o.Runner.Git(ctx, acct, abs, TimeoutLocal, Extra{}, args...)
	if err != nil {
		return res, nil, err
	}
	if res.Code != 0 {
		return res, classify(res.Stderr), nil
	}
	return res, nil, nil
}

// isAncestor : a est un ancêtre de b (ou b lui-même).
func (o Ops) isAncestor(ctx context.Context, acct module.SiteAccount, abs, a, b string) (bool, error) {
	res, err := o.Runner.Git(ctx, acct, abs, TimeoutLocal, Extra{}, "merge-base", "--is-ancestor", "--end-of-options", a, b)
	if err != nil {
		return false, err
	}
	switch res.Code {
	case 0:
		return true, nil
	case 1:
		return false, nil
	}
	return false, classify(res.Stderr)
}

// count : nombre de commits de from..to.
func (o Ops) count(ctx context.Context, acct module.SiteAccount, abs, from, to string) (int, error) {
	res, f, err := o.git(ctx, acct, abs, "rev-list", "--count", from+".."+to, "--")
	if err != nil {
		return 0, err
	}
	if f != nil {
		return 0, f
	}
	return strconv.Atoi(strings.TrimSpace(string(res.Stdout)))
}

// commit : empreinte, titre et date d'un commit.
func (o Ops) commit(ctx context.Context, acct module.SiteAccount, abs, hash string) (Commit, error) {
	c := Commit{Hash: hash}
	res, f, err := o.git(ctx, acct, abs, "log", "-1", "--no-show-signature", "--format=%cI%x00%s", hash, "--")
	if err != nil {
		return c, err
	}
	if f == nil {
		if d, s, ok := strings.Cut(strings.TrimRight(string(res.Stdout), "\n"), "\x00"); ok {
			c.Date, c.Subject = d, clip(s, 200)
		}
	}
	return c, nil
}

// diff : fichiers qui diffèrent entre deux versions.
func (o Ops) diff(ctx context.Context, acct module.SiteAccount, abs, a, b string, c *Change) error {
	out, err := o.bigList(ctx, acct, abs, "diff", "--no-ext-diff", "--no-textconv", "--name-only", "-z", a, b, "--")
	if err != nil {
		return err
	}
	for _, name := range splitZ(out) {
		c.FilesCount++
		if len(c.Files) < MaxChanges {
			c.Files = append(c.Files, clip(name, 300))
		}
	}
	return nil
}

// update : mise à jour du site (§5.7, décision 1) : fetch de la branche suivie, puis avance
// rapide seule : si le dépôt du serveur a des commits absents du dépôt distant, refus expliqué
// (jamais de commit de fusion ni de conflit dans des fichiers servis) ; un fichier non suivi qui
// serait écrasé, même écarté par le .gitignore : refus, la liste est rendue (apply).
func (o Ops) update(ctx context.Context, acct module.SiteAccount, req Request) (*Response, error) {
	in, f, err := o.ready(ctx, acct, req, req.Branch, req.URL)
	if err != nil || f != nil {
		return &Response{Failure: f}, err
	}
	_, x, _, _, err := o.connect(ctx, req)
	if err != nil {
		return nil, err
	}
	abs := path.Join(acct.Home, req.Dir)
	if f, err := o.fetch(ctx, acct, abs, x, req.Branch); err != nil || f != nil {
		return &Response{Failure: f}, err
	}
	tracking := "refs/remotes/origin/" + req.Branch
	target, err := revParse(ctx, o.Runner, acct, abs, tracking)
	if err != nil {
		return nil, err
	}
	if target == "" {
		return &Response{Failure: &Failure{Kind: FailBranch, Detail: "the branch " + req.Branch + " was not fetched"}}, nil
	}
	c := &Change{Before: in.Head, After: in.Head}
	if c.Target, err = o.commit(ctx, acct, abs, target); err != nil {
		return nil, err
	}
	if target == in.Head {
		c.UpToDate = true
		return o.changed(ctx, acct, req, c)
	}
	ok, err := o.isAncestor(ctx, acct, abs, in.Head, target)
	if err != nil {
		return failure(err)
	}
	if !ok {
		return &Response{Failure: &Failure{Kind: FailDiverged, Detail: "the repository of the server has commits that are not in the remote branch " + req.Branch}}, nil
	}
	if c.Added, err = o.count(ctx, acct, abs, in.Head, target); err != nil {
		return failure(err)
	}
	if err := o.diff(ctx, acct, abs, in.Head, target, c); err != nil {
		return failure(err)
	}
	if f, err := o.apply(ctx, acct, req.Dir, in.Head, target, mergeArgs(target)...); err != nil || f != nil {
		return &Response{Failure: f}, err
	}
	return o.changed(ctx, acct, req, c)
}

// mergeArgs : avance rapide seule vers target.
func mergeArgs(target string) []string {
	return []string{"merge", "--ff-only", "--quiet", "--no-edit", "--no-verify", "--no-overwrite-ignore", "--end-of-options", target}
}

// changed : état du dépôt après une opération, version obtenue.
func (o Ops) changed(ctx context.Context, acct module.SiteAccount, req Request, c *Change) (*Response, error) {
	in, err := InspectBranch(ctx, o.Runner, acct, req.Dir, req.Branch)
	if err != nil {
		return nil, err
	}
	c.After = in.Head
	c.Current = Commit{Hash: in.Head, Subject: in.Subject, Date: in.Date}
	return &Response{Inspect: in, Change: c}, nil
}

// failure : échec de git rendu comme réponse, autre erreur comme erreur.
func failure(err error) (*Response, error) {
	if f, ok := err.(*Failure); ok {
		return &Response{Failure: f}, nil
	}
	return nil, err
}

// rollback : retour arrière (§5.7, décision 5), sans réseau : la version visée doit être dans le
// dépôt local et appartenir à la branche suivie (ancêtre de origin/<branche>) ; reset --keep
// déplace la branche et les fichiers suivis, refuse si une modification locale serait perdue ;
// fichiers non suivis gardés, refus si l'un d'eux serait écrasé (apply). Preview : seulement décrit.
func (o Ops) rollback(ctx context.Context, acct module.SiteAccount, req Request) (*Response, error) {
	in, f, err := o.ready(ctx, acct, req, req.Branch, "")
	if err != nil || f != nil {
		return &Response{Failure: f}, err
	}
	abs := path.Join(acct.Home, req.Dir)
	if res, err := o.Runner.Git(ctx, acct, abs, TimeoutLocal, Extra{}, "cat-file", "-e", req.Commit+"^{commit}"); err != nil {
		return nil, err
	} else if res.Code != 0 {
		return &Response{Failure: &Failure{Kind: FailState, Detail: "this version is not in the repository of the server"}}, nil
	}
	if req.Commit == in.Head {
		return &Response{Failure: &Failure{Kind: FailUpToDate, Detail: "the site is already at this version"}}, nil
	}
	if in.Tracking == "" {
		return &Response{Failure: &Failure{Kind: FailState, Detail: "the remote branch " + req.Branch + " is unknown: update the site first"}}, nil
	}
	// Commits du site absents du dépôt distant (dépôt local, lot L3b) : reset --keep les
	// retirerait de la branche ; refus, ils doivent être envoyés d'abord.
	ok, err := o.isAncestor(ctx, acct, abs, in.Head, in.Tracking)
	if err != nil {
		return failure(err)
	}
	if !ok {
		return &Response{Failure: &Failure{Kind: FailState, Detail: "the site has commits that are not in the remote repository: push them first"}}, nil
	}
	ok, err = o.isAncestor(ctx, acct, abs, req.Commit, in.Tracking)
	if err != nil {
		return failure(err)
	}
	if !ok {
		return &Response{Failure: &Failure{Kind: FailState, Detail: "this version is not part of the branch " + req.Branch + " of the remote repository"}}, nil
	}
	c := &Change{Before: in.Head, After: in.Head, Current: Commit{Hash: in.Head, Subject: in.Subject, Date: in.Date}}
	if c.Target, err = o.commit(ctx, acct, abs, req.Commit); err != nil {
		return nil, err
	}
	if c.Removed, err = o.count(ctx, acct, abs, req.Commit, in.Head); err != nil {
		return failure(err)
	}
	if c.Added, err = o.count(ctx, acct, abs, in.Head, req.Commit); err != nil {
		return failure(err)
	}
	if err := o.diff(ctx, acct, abs, in.Head, req.Commit, c); err != nil {
		return failure(err)
	}
	if req.Preview {
		c.Preview = true
		return &Response{Inspect: in, Change: c}, nil
	}
	if f, err := o.apply(ctx, acct, req.Dir, in.Head, req.Commit, "reset", "--keep", "--quiet", req.Commit, "--"); err != nil || f != nil {
		return &Response{Failure: f}, err
	}
	return o.changed(ctx, acct, req, c)
}

// branch : changement de branche suivie, sur confirmation : dépôt propre, fetch de la nouvelle
// branche ; branche locale présente : elle doit être en retard ou à jour (sinon refus), elle est
// avancée sans toucher aux fichiers (update-ref, elle n'est pas active), puis checkout sans -f ;
// absente : créée sur origin/<branche>. Les fichiers ne changent donc qu'une fois. Un fichier non
// suivi qui serait écrasé : refus, rien n'est changé (apply).
func (o Ops) branch(ctx context.Context, acct module.SiteAccount, req Request) (*Response, error) {
	in, f, err := o.ready(ctx, acct, req, "", req.URL)
	if err != nil || f != nil {
		return &Response{Failure: f}, err
	}
	if in.Branch == req.Branch {
		return &Response{Failure: &Failure{Kind: FailUpToDate, Detail: "the site is already on the branch " + req.Branch}}, nil
	}
	_, x, _, _, err := o.connect(ctx, req)
	if err != nil {
		return nil, err
	}
	abs := path.Join(acct.Home, req.Dir)
	if f, err := o.fetch(ctx, acct, abs, x, req.Branch); err != nil || f != nil {
		return &Response{Failure: f}, err
	}
	tracking := "refs/remotes/origin/" + req.Branch
	target, err := revParse(ctx, o.Runner, acct, abs, tracking)
	if err != nil {
		return nil, err
	}
	if target == "" {
		return &Response{Failure: &Failure{Kind: FailBranch, Detail: "the branch " + req.Branch + " was not fetched"}}, nil
	}
	c := &Change{Before: in.Head}
	if c.Target, err = o.commit(ctx, acct, abs, target); err != nil {
		return nil, err
	}
	if err := o.diff(ctx, acct, abs, in.Head, target, c); err != nil {
		return failure(err)
	}
	local, err := revParse(ctx, o.Runner, acct, abs, "refs/heads/"+req.Branch)
	if err != nil {
		return nil, err
	}
	if local == "" {
		if f, err := o.apply(ctx, acct, req.Dir, in.Head, target, "checkout", "--quiet", "--no-recurse-submodules", "--no-overwrite-ignore", "-b", req.Branch, "--track", "origin/"+req.Branch); err != nil || f != nil {
			return &Response{Failure: f}, err
		}
		return o.changed(ctx, acct, req, c)
	}
	ok, err := o.isAncestor(ctx, acct, abs, local, target)
	if err != nil {
		return failure(err)
	}
	if !ok {
		return &Response{Failure: &Failure{Kind: FailDiverged, Detail: "the local branch " + req.Branch + " has commits that are not in the remote repository"}}, nil
	}
	if local != target {
		if _, f, err := o.git(ctx, acct, abs, "update-ref", "refs/heads/"+req.Branch, target, local); err != nil || f != nil {
			return &Response{Failure: f}, err
		}
	}
	if f, err := o.apply(ctx, acct, req.Dir, in.Head, target, "checkout", "--quiet", "--no-recurse-submodules", "--no-overwrite-ignore", req.Branch, "--"); err != nil || f != nil {
		return &Response{Failure: f}, err
	}
	return o.changed(ctx, acct, req, c)
}
