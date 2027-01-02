package gitexec

import (
	"context"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"w3panel/internal/module"
)

// Retour arrière du dépôt local (docs/todo_publication-git.md §10.3, G-423) : le site revient à
// un commit plus ancien de sa branche. Commits retirés pas encore envoyés (ou aucun dépôt
// distant connu) : reset --keep, ils sortent de la branche. Un commit retiré déjà envoyé : pas
// de reset (il faudrait un push forcé, interdit), mais un revert : un nouveau commit qui annule
// les commits retirés, à envoyer par Push. Preview : seulement décrit.

// MaxRollbackCommits : commits retirés décrits dans l'aperçu.
const MaxRollbackCommits = 20

func (o Ops) localRollback(ctx context.Context, acct module.SiteAccount, req Request) (*Response, error) {
	w, fd, f, err := o.openReady(ctx, acct, req.Dir)
	if err != nil || f != nil {
		return &Response{Failure: f}, err
	}
	defer unix.Close(fd)
	lo := o.at(w)
	in, err := InspectBranch(ctx, lo.Runner, acct, req.Dir, "")
	if err != nil {
		return nil, err
	}
	switch {
	case in.Head == "":
		return &Response{Failure: &Failure{Kind: FailState, Detail: "the repository has no commit"}}, nil
	case in.Branch == "":
		return &Response{Failure: &Failure{Kind: FailState, Detail: "no branch is checked out"}}, nil
	case req.Commit == in.Head:
		return &Response{Failure: &Failure{Kind: FailUpToDate, Detail: "the site is already at this version"}}, nil
	}
	if res, err := lo.Runner.Git(ctx, acct, w.abs, TimeoutLocal, Extra{}, "cat-file", "-e", req.Commit+"^{commit}"); err != nil {
		return nil, err
	} else if res.Code != 0 {
		return &Response{Failure: &Failure{Kind: FailState, Detail: "this version is not in the repository of the site"}}, nil
	}
	if ok, err := lo.isAncestor(ctx, acct, w.abs, req.Commit, in.Head); err != nil {
		return failure(err)
	} else if !ok {
		return &Response{Failure: &Failure{Kind: FailState, Detail: "this version is not in the history of the branch " + in.Branch}}, nil
	}
	revert, err := lo.pushedSince(ctx, acct, w.abs, in.Branch, req.Commit)
	if err != nil {
		return failure(err)
	}
	c := &Change{Before: in.Head, After: in.Head, Current: Commit{Hash: in.Head, Subject: in.Subject, Date: in.Date}, Revert: revert}
	if c.Target, err = lo.commit(ctx, acct, w.abs, req.Commit); err != nil {
		return nil, err
	}
	if c.Removed, err = lo.count(ctx, acct, w.abs, req.Commit, in.Head); err != nil {
		return failure(err)
	}
	if c.Commits, err = lo.commitsBetween(ctx, acct, w.abs, req.Commit, in.Head); err != nil {
		return failure(err)
	}
	if err := lo.diff(ctx, acct, w.abs, in.Head, req.Commit, c); err != nil {
		return failure(err)
	}
	if req.Preview {
		c.Preview = true
		return &Response{Inspect: in, Change: c}, nil
	}
	if !revert {
		// Modification non commitée d'un fichier concerné : refus, rien n'est changé (apply).
		if f, err := lo.apply(ctx, acct, req.Dir, in.Head, req.Commit, "reset", "--keep", "--quiet", req.Commit, "--"); err != nil || f != nil {
			return &Response{Failure: dirtyOr(f, in)}, err
		}
		return lo.changed(ctx, acct, req, c)
	}
	return lo.revertTo(ctx, acct, w, fd, req, in, c)
}

// pushedSince : un commit de since..HEAD est déjà dans la branche distante connue
// (refs/remotes/origin/<branche>, à jour depuis le dernier push ou pull).
func (o Ops) pushedSince(ctx context.Context, acct module.SiteAccount, abs, branch, since string) (bool, error) {
	tracking, err := revParse(ctx, o.Runner, acct, abs, "refs/remotes/origin/"+branch)
	if err != nil || tracking == "" {
		return false, err
	}
	res, err := o.Runner.Git(ctx, acct, abs, TimeoutLocal, Extra{}, "merge-base", "--end-of-options", "HEAD", tracking)
	if err != nil {
		return false, err
	}
	base := firstLine(res.Stdout)
	if res.Code != 0 || base == "" {
		return false, nil // aucune histoire commune : rien d'envoyé de cette branche
	}
	ok, err := o.isAncestor(ctx, acct, abs, base, since)
	return !ok, err
}

// commitsBetween : commits de from..to, du plus récent au plus ancien (MaxRollbackCommits).
func (o Ops) commitsBetween(ctx context.Context, acct module.SiteAccount, abs, from, to string) ([]Commit, error) {
	res, f, err := o.git(ctx, acct, abs, "log", "--no-show-signature", "-n", strconv.Itoa(MaxRollbackCommits), "--format=%H%x00%cI%x00%s", from+".."+to, "--")
	if err != nil {
		return nil, err
	}
	if f != nil {
		return nil, f
	}
	var out []Commit
	for _, line := range strings.Split(strings.TrimRight(string(res.Stdout), "\n"), "\n") {
		if p := strings.SplitN(line, "\x00", 3); len(p) == 3 {
			out = append(out, Commit{Hash: p[0], Date: p[1], Subject: clip(p[2], 200)})
		}
	}
	return out, nil
}

// revertTo : un seul commit qui annule since..HEAD (revert --no-commit, du plus récent au plus
// ancien), avec l'identité du site ; une fusion dans la plage, des fichiers déjà ajoutés au
// prochain commit : refus ; conflit ou modification non commitée touchée : revert --abort, site
// intact.
func (o Ops) revertTo(ctx context.Context, acct module.SiteAccount, w work, sitefd int, req Request, in *Inspection, c *Change) (*Response, error) {
	if res, f, err := o.git(ctx, acct, w.abs, "rev-list", "--count", "--merges", req.Commit+"..HEAD", "--"); err != nil || f != nil {
		return &Response{Failure: f}, err
	} else if n := firstLine(res.Stdout); n != "0" {
		return &Response{Failure: &Failure{Kind: FailState, Detail: "the commits to cancel contain a merge: cancel them by SSH"}}, nil
	}
	if res, err := o.Runner.Git(ctx, acct, w.abs, TimeoutLocal, Extra{}, "diff", "--cached", "--quiet", "--no-ext-diff", "--no-textconv", "--ignore-submodules=all"); err != nil {
		return nil, err
	} else if res.Code != 0 {
		return &Response{Failure: &Failure{Kind: FailDirty, Detail: "files are staged for the next commit: commit or unstage them first"}}, nil
	}
	// Les commits sont annulés un par un : un fichier retiré par l'un d'eux est récrit en chemin.
	passing, err := o.passing(ctx, acct, w.abs, req.Commit, "HEAD", true)
	if err != nil {
		return failure(err)
	}
	wr, f, err := o.startWrite(ctx, acct, req.Dir, in.Head, req.Commit, passing)
	if err != nil || f != nil {
		return &Response{Failure: f}, err
	}
	defer wr.close()
	res, err := o.Runner.Git(ctx, acct, w.abs, TimeoutWrite, Extra{}, "revert", "--no-commit", "--no-edit", "--end-of-options", req.Commit+"..HEAD")
	if err != nil || res.Code != 0 {
		wr.unlock(res, err)
		var conflicts []string
		if out, f, err := o.git(ctx, acct, w.abs, "diff", "--name-only", "--diff-filter=U", "-z"); err == nil && f == nil {
			conflicts = splitZ(out.Stdout)
		}
		if present(sitefd, ".git/REVERT_HEAD") || present(sitefd, ".git/sequencer") {
			if ares, aerr := o.Runner.Git(context.WithoutCancel(ctx), acct, w.abs, TimeoutWrite, Extra{}, "revert", "--abort"); aerr != nil || ares.Code != 0 {
				return &Response{Failure: &Failure{Kind: FailInProgress, Detail: "the revert could not be cancelled: the repository must be repaired by hand"}}, nil
			}
		}
		if err == nil && len(conflicts) > 0 {
			return &Response{Failure: &Failure{Kind: FailConflict, Detail: "conflicting files: " + strings.Join(capN(conflicts, 20), ", ")}}, nil
		}
		f, err := wr.putBack(ctx, res, err)
		return &Response{Failure: dirtyOr(f, in)}, err
	}
	short := req.Commit[:7]
	msg := "Roll back to " + short + ": " + c.Target.Subject + "\n\nCancels " + strconv.Itoa(c.Removed) + " commit(s) already sent."
	if f, err := o.commitStaged(ctx, w, req, msg); err != nil || f != nil {
		// Rien à enregistrer (les commits retirés s'annulaient déjà) : index remis comme avant.
		_, _, _ = o.git(ctx, acct, w.abs, "reset", "--quiet", "--")
		return &Response{Failure: f}, err
	}
	if c.Added, err = o.count(ctx, acct, w.abs, in.Head, "HEAD"); err != nil {
		return failure(err)
	}
	return o.changed(ctx, acct, req, c)
}

// dirtyOr : refus de git à cause de modifications non commitées : FailDirty avec les fichiers
// modifiés du site ; sinon f.
func dirtyOr(f *Failure, in *Inspection) *Failure {
	if f != nil && in.Dirty && (f.Kind == FailOther || f.Kind == FailDirty) {
		return &Failure{Kind: FailDirty, Detail: "uncommitted changes would be lost: " + strings.Join(capN(in.Changes, 20), ", ") + ": commit or revert them first"}
	}
	return f
}
