package gitexec

import (
	"context"
	"errors"
	"path"

	"w3panel/internal/module"
	"w3panel/internal/siteshell"
)

// Ops : opérations sur un dépôt, côté root (lot G3).
type Ops struct {
	Runner   Runner
	Resolver Resolver // nil : DNS du système
	// Shell : lancement des commandes après la mise à jour (G-403) ; nil : systemd-run.
	Shell siteshell.Exec
}

// connect : URL contrôlée, adresse épinglée, clés d'hôte (serveur personnel : lues, ou
// acceptées par l'empreinte donnée), options de connexion. hostKeys non vide : clés à faire
// accepter par l'utilisateur, rien d'autre n'est fait.
func (o Ops) connect(ctx context.Context, req Request) (Remote, Extra, string, []HostKey, error) {
	r, err := ParseURL(req.URL)
	if err != nil {
		return r, Extra{}, "", nil, err
	}
	ip, err := Pin(ctx, o.Resolver, r.Host, req.AllowPrivate)
	if err != nil {
		return r, Extra{}, "", nil, err
	}
	known := req.KnownHosts
	if r.Scheme == "ssh" && (req.Scan || req.AcceptFingerprint != "") {
		lines, keys, err := ScanHostKeys(ctx, r, ip, req.AcceptFingerprint)
		if err != nil {
			return r, Extra{}, "", nil, err
		}
		if req.AcceptFingerprint == "" {
			return r, Extra{}, "", keys, nil
		}
		known = lines
	}
	x, err := Network(r, ip, []byte(req.Key), known)
	return r, x, known, nil, err
}

// remote : branches et branche par défaut du dépôt distant (git ls-remote).
func (o Ops) remote(ctx context.Context, acct module.SiteAccount, req Request) (*Response, error) {
	_, x, known, keys, err := o.connect(ctx, req)
	if err != nil {
		return nil, err
	}
	if len(keys) > 0 {
		return &Response{HostKeys: keys}, nil
	}
	branches, def, f, err := lsRemote(ctx, o.Runner, acct, acct.Home, x, req.URL)
	if err != nil || f != nil {
		return &Response{Failure: f}, err
	}
	if len(branches) == 0 {
		return &Response{Failure: &Failure{Kind: FailNoBranch, Detail: "the repository has no branch"}}, nil
	}
	info := &RemoteInfo{Branches: branches, Default: def}
	if req.AcceptFingerprint != "" {
		info.KnownHosts = known
	}
	return &Response{Remote: info}, nil
}

// clone : dossier absent (créé par git sous le compte du site) ou vide ; jamais un dossier qui
// contient des fichiers.
func (o Ops) clone(ctx context.Context, acct module.SiteAccount, req Request) (*Response, error) {
	st, err := StatDir(acct, req.Dir)
	if err != nil {
		return nil, err
	}
	if st.Exists && !st.Empty {
		return &Response{Failure: &Failure{Kind: FailNotEmpty, Detail: "the destination directory is not empty"}}, nil
	}
	if err := o.parentInside(acct, req.Dir); err != nil {
		return nil, err
	}
	_, x, _, keys, err := o.connect(ctx, req)
	if err != nil {
		return nil, err
	}
	if len(keys) > 0 {
		return &Response{HostKeys: keys}, nil
	}
	abs := path.Join(acct.Home, req.Dir)
	res, err := o.Runner.Git(ctx, acct, acct.Home, TimeoutClone, x, "clone", "--quiet", "--no-recurse-submodules", "--origin", "origin",
		"--branch", req.Branch, "--", req.URL, abs)
	if err != nil {
		return nil, err
	}
	if res.Code != 0 {
		return &Response{Failure: classify(res.Stderr)}, nil
	}
	return o.finish(ctx, acct, req.Dir)
}

// parentInside : le dossier parent existant le plus proche reste dans le dossier du site, sans
// lien (git créera les dossiers manquants sous le compte du site).
func (o Ops) parentInside(acct module.SiteAccount, dir string) error {
	for p := path.Dir(dir); p != "."; p = path.Dir(p) {
		st, err := StatDir(acct, p)
		if err != nil {
			return err
		}
		if st.Exists {
			return nil
		}
	}
	return nil
}

// finish : réglage du dépôt géré (bits d'exécution ignorés : la passe de nuit des droits les
// retire), puis son état.
func (o Ops) finish(ctx context.Context, acct module.SiteAccount, dir string) (*Response, error) {
	abs := path.Join(acct.Home, dir)
	if res, err := o.Runner.Git(ctx, acct, abs, TimeoutLocal, Extra{}, "config", "--local", "core.fileMode", "false"); err != nil {
		return nil, err
	} else if res.Code != 0 {
		return &Response{Failure: classify(res.Stderr)}, nil
	}
	in, err := Inspect(ctx, o.Runner, acct, dir)
	if err != nil {
		return nil, err
	}
	return &Response{Inspect: in}, nil
}

// attach : dépôt déjà présent : origin absent ajouté, identique gardé, différent remplacé
// seulement sur confirmation (sinon OriginMismatch, rien n'est changé) ; puis fetch.
func (o Ops) attach(ctx context.Context, acct module.SiteAccount, req Request) (*Response, error) {
	in, err := Inspect(ctx, o.Runner, acct, req.Dir)
	if err != nil {
		return nil, err
	}
	if !in.Repo {
		return &Response{Failure: &Failure{Kind: FailState, Detail: "the directory is not a Git repository"}}, nil
	}
	_, x, _, keys, err := o.connect(ctx, req)
	if err != nil {
		return nil, err
	}
	if len(keys) > 0 {
		return &Response{HostKeys: keys}, nil
	}
	abs := path.Join(acct.Home, req.Dir)
	switch {
	case in.Origin == "":
		if res, err := o.Runner.Git(ctx, acct, abs, TimeoutLocal, Extra{}, "remote", "add", "--", "origin", req.URL); err != nil {
			return nil, err
		} else if res.Code != 0 {
			return &Response{Failure: classify(res.Stderr)}, nil
		}
	case in.Origin != SafeURL(req.URL):
		if !req.ReplaceOrigin {
			return &Response{OriginMismatch: in.Origin}, nil
		}
		if res, err := o.Runner.Git(ctx, acct, abs, TimeoutLocal, Extra{}, "remote", "set-url", "--", "origin", req.URL); err != nil {
			return nil, err
		} else if res.Code != 0 {
			return &Response{Failure: classify(res.Stderr)}, nil
		}
	}
	if f, err := o.fetch(ctx, acct, abs, x, req.Branch); err != nil || f != nil {
		return &Response{Failure: f}, err
	}
	return o.finish(ctx, acct, req.Dir)
}

// fetch : branche suivie récupérée depuis origin, sans étiquettes ni sous-modules.
func (o Ops) fetch(ctx context.Context, acct module.SiteAccount, abs string, x Extra, branch string) (*Failure, error) {
	res, err := o.Runner.Git(ctx, acct, abs, TimeoutFetch, x, "fetch", "--quiet", "--no-tags", "--no-recurse-submodules", "origin",
		"+refs/heads/"+branch+":refs/remotes/origin/"+branch)
	if err != nil {
		return nil, err
	}
	if res.Code != 0 {
		return classify(res.Stderr), nil
	}
	return nil, nil
}

// initRepo : dossier qui contient des fichiers sans dépôt, sur confirmation de l'utilisateur :
// dépôt créé, origin, fetch de la branche, puis checkout sans -f : refus d'écraser un
// fichier présent (FailOverwrite, liste des fichiers) ; rien n'est déplacé ni supprimé.
func (o Ops) initRepo(ctx context.Context, acct module.SiteAccount, req Request) (*Response, error) {
	st, err := StatDir(acct, req.Dir)
	if err != nil {
		return nil, err
	}
	if !st.Exists || st.Empty || st.GitDir || st.GitFile {
		return &Response{Failure: &Failure{Kind: FailState, Detail: "the directory must exist, contain files and not be a Git repository"}}, nil
	}
	_, x, _, keys, err := o.connect(ctx, req)
	if err != nil {
		return nil, err
	}
	if len(keys) > 0 {
		return &Response{HostKeys: keys}, nil
	}
	abs := path.Join(acct.Home, req.Dir)
	for _, args := range [][]string{{"init", "--quiet"}, {"config", "--local", "core.fileMode", "false"}, {"remote", "add", "--", "origin", req.URL}} {
		if res, err := o.Runner.Git(ctx, acct, abs, TimeoutLocal, Extra{}, args...); err != nil {
			return nil, err
		} else if res.Code != 0 {
			return &Response{Failure: classify(res.Stderr)}, nil
		}
	}
	if f, err := o.fetch(ctx, acct, abs, x, req.Branch); err != nil || f != nil {
		return &Response{Failure: f}, err
	}
	target, err := revParse(ctx, o.Runner, acct, abs, "refs/remotes/origin/"+req.Branch)
	if err != nil {
		return nil, err
	}
	if target == "" {
		return &Response{Failure: &Failure{Kind: FailBranch, Detail: "the branch " + req.Branch + " was not fetched"}}, nil
	}
	if f, err := o.apply(ctx, acct, req.Dir, "", target, "checkout", "--quiet", "--no-overwrite-ignore", "-b", req.Branch, "--track", "origin/"+req.Branch); err != nil || f != nil {
		return &Response{Failure: f}, err
	}
	return o.finish(ctx, acct, req.Dir)
}

// errNoHost : appel sans hôte root.
var errNoHost = errors.New("hôte root absent")

// ServeOps : « w3panel-root module git run » (toutes les opérations).
func (o Ops) Serve(ctx context.Context, h module.RootHost, req Request) (*Response, error) {
	if h == nil {
		return nil, errNoHost
	}
	acct, err := h.SiteAccount(req.Account)
	if err != nil {
		return nil, refuse("%v", err)
	}
	switch req.Op {
	case OpInspect:
		in, err := InspectBranch(ctx, o.Runner, acct, req.Dir, req.Branch)
		if err != nil {
			return nil, err
		}
		return &Response{Inspect: in}, nil
	case OpRemote:
		return o.remote(ctx, acct, req)
	case OpClone:
		return o.clone(ctx, acct, req)
	case OpAttach:
		return o.attach(ctx, acct, req)
	case OpInit:
		return o.initRepo(ctx, acct, req)
	case OpUpdate:
		return o.update(ctx, acct, req)
	case OpRollback:
		return o.rollback(ctx, acct, req)
	case OpBranch:
		return o.branch(ctx, acct, req)
	case OpCommands:
		return o.commands(ctx, acct, req)
	case OpLocalPreview:
		return o.localPreview(ctx, acct, req)
	case OpLocalInit:
		return o.localInit(ctx, acct, req)
	case OpStatus:
		return o.localStatus(ctx, acct, req)
	case OpAdd:
		return o.add(ctx, acct, req)
	case OpUnstage:
		return o.unstage(ctx, acct, req)
	case OpCommit:
		return o.localCommit(ctx, acct, req)
	case OpLocalRollback:
		return o.localRollback(ctx, acct, req)
	case OpRemoteCheck:
		return o.remoteCheck(ctx, acct, req)
	case OpLink:
		return o.link(ctx, acct, req)
	case OpPush:
		return o.push(ctx, acct, req)
	case OpPull:
		return o.pull(ctx, acct, req)
	}
	return nil, refuse("opération %q inconnue", req.Op)
}
