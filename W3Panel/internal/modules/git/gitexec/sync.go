package gitexec

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"w3panel/internal/module"
)

// Lot L2 (docs/todo_publication-git.md, §2.2 et §2.3) : dépôt local relié au dépôt du client.
// remote-check lit le dépôt distant sans rien changer au site ; link règle origin ; push envoie
// les commits du site, jamais de force (pushArgs : seule fonction qui écrit la commande) ; pull
// fait une avance rapide, ou remet les commits du site par-dessus ceux du dépôt distant (rebase),
// tout annulé en cas de conflit. Le dépôt est toujours donné explicitement (Ops.at).

// TimeoutPush : envoi (jusqu'à 1 Go, D7).
const TimeoutPush = 15 * time.Minute

// Natures d'échec du lot L2.
const (
	FailBehind    = "behind"    // D21 : le dépôt distant a des commits absents du site : pull d'abord
	FailConflict  = "conflict"  // D14 : conflit pendant le rebase : tout a été annulé
	FailUnrelated = "unrelated" // D9 : histoire sans rapport avec celle du site (un autre projet)
)

// Relation entre le site et la branche suivie du dépôt distant.
const (
	RelEmpty     = "empty"     // branche absente du dépôt distant : le premier push la crée
	RelSame      = "same"      // même version
	RelAhead     = "ahead"     // le site a des commits à envoyer
	RelBehind    = "behind"    // le dépôt distant a avancé : pull
	RelDiverged  = "diverged"  // les deux ont avancé : pull (rebase), puis push
	RelReadme    = "readme"    // D9 : dépôt créé avec un README, une licence ou un .gitignore : pull, puis push
	RelUnrelated = "unrelated" // un autre projet : refusé
)

// RemoteCheck : dépôt distant lu avant la liaison (« Check »).
type RemoteCheck struct {
	Branches []string `json:"branches"`
	Default  string   `json:"default,omitempty"`
	// KnownHosts : clé d'hôte acceptée d'un serveur personnel (à garder avec le dépôt).
	KnownHosts string `json:"knownHosts,omitempty"`
	Empty      bool   `json:"empty,omitempty"` // aucune branche
	Public     bool   `json:"public"`          // D6 : lisible sans identifiant (HTTPS anonyme)
	// Origin : origin actuel du dépôt du site (sans identifiants) ; OriginMismatch : il désigne
	// un autre dépôt (remplacé seulement sur confirmation, link).
	Origin         string `json:"origin,omitempty"`
	OriginMismatch bool   `json:"originMismatch,omitempty"`
	Relation       string `json:"relation"`
	Ahead          int    `json:"ahead"`  // commits du site absents du dépôt distant
	Behind         int    `json:"behind"` // commits du dépôt distant absents du site
}

// PushResult : envoi fait.
type PushResult struct {
	Branch    string `json:"branch"`
	Commit    string `json:"commit"`  // version envoyée
	Commits   int    `json:"commits"` // commits envoyés
	NewBranch bool   `json:"newBranch,omitempty"`
	UpToDate  bool   `json:"upToDate,omitempty"`
}

// pushArgs : seule commande d'envoi du module (TestNoDestructiveGit) : la branche du site vers la
// même branche de origin, en avance rapide seulement (ni « + » ni --force : git refuse si le
// dépôt distant a avancé), sans étiquette ni sous-module, sortie lisible (--porcelain).
func pushArgs(branch string) []string {
	ref := "refs/heads/" + branch
	return []string{"push", "--porcelain", "--no-follow-tags", "--no-verify", "--recurse-submodules=no", "origin", ref + ":" + ref}
}

// HTTPSURL : adresse HTTPS anonyme d'un dépôt (contrôle « public », D6).
func HTTPSURL(r Remote) string {
	return "https://" + r.Host + "/" + strings.TrimPrefix(r.Path, "/")
}

// Anonymous : le dépôt se lit sans identifiant par HTTPS (D6) : adresse publique épinglée, aucune
// redirection ; remplacé dans les essais.
var Anonymous = func(ctx context.Context, o Ops, acct module.SiteAccount, rawURL string) bool {
	r, err := ParseURL(rawURL)
	if err != nil {
		return false
	}
	ip, err := Pin(ctx, o.Resolver, r.Host, false)
	if err != nil {
		return false
	}
	x, err := Network(r, ip, nil, "")
	if err != nil {
		return false
	}
	res, err := o.Runner.Git(ctx, acct, acct.Home, TimeoutRemote, x, "ls-remote", "--heads", "--", rawURL)
	return err == nil && res.Code == 0
}

// lsRemote : branches et branche par défaut du dépôt distant (deux appels : les branches, puis
// la référence symbolique HEAD).
func lsRemote(ctx context.Context, r Runner, acct module.SiteAccount, dir string, x Extra, rawURL string) ([]string, string, *Failure, error) {
	res, err := r.Git(ctx, acct, dir, TimeoutRemote, x, "ls-remote", "--heads", "--", rawURL)
	if err != nil {
		return nil, "", nil, err
	}
	if res.Code != 0 {
		return nil, "", classify(res.Stderr), nil
	}
	branches := []string{}
	for _, line := range strings.Split(string(res.Stdout), "\n") {
		_, ref, ok := strings.Cut(line, "\t")
		if b, isHead := strings.CutPrefix(ref, "refs/heads/"); ok && isHead && CheckBranch(b) == nil {
			branches = append(branches, b)
		}
	}
	slices.Sort(branches)
	def := ""
	if len(branches) > 0 {
		if res, err = r.Git(ctx, acct, dir, TimeoutRemote, x, "ls-remote", "--symref", "--", rawURL, "HEAD"); err == nil && res.Code == 0 {
			for _, line := range strings.Split(string(res.Stdout), "\n") {
				if rest, ok := strings.CutPrefix(line, "ref: refs/heads/"); ok {
					if b, _, _ := strings.Cut(rest, "\t"); CheckBranch(b) == nil {
						def = b
					}
				}
			}
		}
	}
	return branches, def, nil, nil
}

// relation : place de la version head du site par rapport à la version remote du dépôt distant ;
// ahead : commits du site absents du dépôt distant, behind : l'inverse. Sans ancêtre commun
// (ou site sans commit) : D9, accepté seulement si le dépôt distant n'a qu'un commit de README,
// licence ou .gitignore.
func (o Ops) relation(ctx context.Context, acct module.SiteAccount, abs, head, remote string) (string, int, int, error) {
	if head == remote {
		return RelSame, 0, 0, nil
	}
	ahead, behind := 0, 0
	if head == "" {
		n, err := o.countAll(ctx, acct, abs, remote)
		if err != nil {
			return "", 0, 0, err
		}
		behind = n
	} else {
		res, f, err := o.git(ctx, acct, abs, "rev-list", "--left-right", "--count", head+"..."+remote, "--")
		if err != nil {
			return "", 0, 0, err
		}
		if f != nil {
			return "", 0, 0, f
		}
		if a, b, ok := strings.Cut(strings.TrimSpace(string(res.Stdout)), "\t"); ok {
			ahead, _ = strconv.Atoi(a)
			behind, _ = strconv.Atoi(b)
		}
		switch {
		case behind == 0:
			return RelAhead, ahead, 0, nil
		case ahead == 0:
			return RelBehind, 0, behind, nil
		}
		res, err = o.Runner.Git(ctx, acct, abs, TimeoutLocal, Extra{}, "merge-base", "--end-of-options", head, remote)
		if err != nil {
			return "", 0, 0, err
		}
		if res.Code == 0 {
			return RelDiverged, ahead, behind, nil
		}
	}
	ok, err := o.readmeOnly(ctx, acct, abs, remote)
	if err != nil {
		return "", 0, 0, err
	}
	if ok {
		return RelReadme, ahead, behind, nil
	}
	return RelUnrelated, ahead, behind, nil
}

// countAll : nombre de commits de l'histoire de rev.
func (o Ops) countAll(ctx context.Context, acct module.SiteAccount, abs, rev string) (int, error) {
	res, f, err := o.git(ctx, acct, abs, "rev-list", "--count", "--end-of-options", rev, "--")
	if err != nil {
		return 0, err
	}
	if f != nil {
		return 0, f
	}
	return strconv.Atoi(strings.TrimSpace(string(res.Stdout)))
}

// readmeOnly : D9 : la version n'a qu'un commit, qui ne contient à la racine que des fichiers
// README*, LICENSE* ou .gitignore (ce que les fournisseurs créent avec un dépôt).
func (o Ops) readmeOnly(ctx context.Context, acct module.SiteAccount, abs, commit string) (bool, error) {
	if n, err := o.countAll(ctx, acct, abs, commit); err != nil || n != 1 {
		return false, err
	}
	res, f, err := o.git(ctx, acct, abs, "ls-tree", "-z", "--end-of-options", commit)
	if err != nil || f != nil {
		return false, err
	}
	entries := splitZ(res.Stdout)
	for _, e := range entries {
		meta, name, _ := strings.Cut(e, "\t")
		if f := strings.Fields(meta); len(f) != 3 || f[1] != "blob" || !ProviderFile(name) {
			return false, nil
		}
	}
	return len(entries) > 0, nil
}

// ProviderFile : fichier qu'un fournisseur crée avec un dépôt (D9).
func ProviderFile(name string) bool {
	l := strings.ToLower(name)
	return l == ".gitignore" || strings.HasPrefix(l, "readme") || strings.HasPrefix(l, "license")
}

// remoteCheck : lecture du dépôt distant pour la liaison (§2.2) : clé d'hôte, branches, dépôt
// public (D6), origin actuel, relation avec l'histoire du site (D9) ; seuls des objets et
// FETCH_HEAD sont écrits dans le dépôt du site.
func (o Ops) remoteCheck(ctx context.Context, acct module.SiteAccount, req Request) (*Response, error) {
	w, fd, f, err := o.openReady(ctx, acct, req.Dir)
	if err != nil || f != nil {
		return &Response{Failure: f}, err
	}
	defer unix.Close(fd)
	lo := o.at(w)
	r, x, known, keys, err := o.connect(ctx, req)
	if err != nil {
		return nil, err
	}
	if len(keys) > 0 {
		return &Response{HostKeys: keys}, nil
	}
	branches, def, f, err := lsRemote(ctx, lo.Runner, acct, w.abs, x, req.URL)
	if err != nil || f != nil {
		return &Response{Failure: f}, err
	}
	c := &RemoteCheck{Branches: branches, Default: def, Empty: len(branches) == 0, Relation: RelEmpty}
	if req.AcceptFingerprint != "" {
		c.KnownHosts = known
	}
	in, err := InspectBranch(ctx, lo.Runner, acct, req.Dir, "")
	if err != nil {
		return nil, err
	}
	c.Origin = in.Origin
	c.OriginMismatch = in.Origin != "" && in.Origin != SafeURL(req.URL)
	c.Public = r.Scheme == "https" || Anonymous(ctx, o, acct, HTTPSURL(r))
	if !slices.Contains(branches, req.Branch) {
		if in.Head != "" {
			if c.Ahead, err = lo.countAll(ctx, acct, w.abs, in.Head); err != nil {
				return failure(err)
			}
		}
		return &Response{Check: c}, nil
	}
	res, err := lo.Runner.Git(ctx, acct, w.abs, TimeoutFetch, x, "fetch", "--quiet", "--no-tags", "--no-recurse-submodules", "--", req.URL, "refs/heads/"+req.Branch)
	if err != nil {
		return nil, err
	}
	if res.Code != 0 {
		return &Response{Failure: classify(res.Stderr)}, nil
	}
	remote, err := revParse(ctx, lo.Runner, acct, w.abs, "FETCH_HEAD")
	if err != nil {
		return nil, err
	}
	if remote == "" {
		return &Response{Failure: &Failure{Kind: FailBranch, Detail: "the branch " + req.Branch + " was not fetched"}}, nil
	}
	if c.Relation, c.Ahead, c.Behind, err = lo.relation(ctx, acct, w.abs, in.Head, remote); err != nil {
		return failure(err)
	}
	return &Response{Check: c}, nil
}

// link : origin du dépôt du site : ajouté s'il manque, réécrit sans identifiants s'il désigne le
// même dépôt, remplacé seulement sur confirmation s'il en désigne un autre (OriginMismatch, rien
// n'est changé). Sans réseau.
func (o Ops) link(ctx context.Context, acct module.SiteAccount, req Request) (*Response, error) {
	w, fd, f, err := o.openReady(ctx, acct, req.Dir)
	if err != nil || f != nil {
		return &Response{Failure: f}, err
	}
	defer unix.Close(fd)
	lo := o.at(w)
	res, err := lo.Runner.Git(ctx, acct, w.abs, TimeoutLocal, Extra{}, "config", "--local", "--get", "remote.origin.url")
	if err != nil {
		return nil, err
	}
	current := ""
	if res.Code == 0 {
		current = strings.TrimRight(string(res.Stdout), "\n")
	}
	var args []string
	switch {
	case current == "":
		args = []string{"remote", "add", "--", "origin", req.URL}
	case current == req.URL:
	case SafeURL(current) != SafeURL(req.URL) && !req.ReplaceOrigin:
		return &Response{OriginMismatch: SafeURL(current)}, nil
	default:
		args = []string{"remote", "set-url", "--", "origin", req.URL}
	}
	if args != nil {
		if _, f, err := lo.git(ctx, acct, w.abs, args...); err != nil || f != nil {
			return &Response{Failure: f}, err
		}
	}
	s, f, err := o.status(ctx, w)
	return &Response{Local: s, Failure: f}, err
}

// pushLine : ligne de git push --porcelain pour la référence ref : drapeau (« = » à jour, « * »
// nouvelle branche, « » avance rapide, « ! » refusé) et résumé.
func pushLine(out []byte, ref string) (byte, string, bool) {
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.SplitN(line, "\t", 3)
		if len(f) == 3 && len(f[0]) == 1 && strings.HasSuffix(f[1], ":"+ref) {
			return f[0][0], f[2], true
		}
	}
	return 0, "", false
}

// push : commits du site envoyés sur la branche suivie de origin (§2.3) : branche active = branche
// suivie, origin = dépôt relié, au moins un commit ; seuls les commits partent (les modifications
// non enregistrées restent sur le serveur) ; dépôt distant qui a avancé : refus, pull d'abord
// (D21) ; clé en lecture seule : refus expliqué.
func (o Ops) push(ctx context.Context, acct module.SiteAccount, req Request) (*Response, error) {
	w, fd, f, err := o.openReady(ctx, acct, req.Dir)
	if err != nil || f != nil {
		return &Response{Failure: f}, err
	}
	defer unix.Close(fd)
	lo := o.at(w)
	in, err := InspectBranch(ctx, lo.Runner, acct, req.Dir, req.Branch)
	if err != nil {
		return nil, err
	}
	switch {
	case in.Head == "":
		return &Response{Failure: &Failure{Kind: FailNothing, Detail: "the repository has no commit to send"}}, nil
	case in.Branch != req.Branch:
		return &Response{Failure: &Failure{Kind: FailState, Detail: "the active branch is " + strconv.Quote(in.Branch) + ", not the tracked branch " + strconv.Quote(req.Branch)}}, nil
	case in.Origin == "":
		return &Response{Failure: &Failure{Kind: FailState, Detail: "the repository is not linked to a remote repository"}}, nil
	case in.Origin != SafeURL(req.URL):
		return &Response{Failure: &Failure{Kind: FailState, Detail: "origin points to another URL: " + in.Origin}}, nil
	}
	_, x, _, keys, err := o.connect(ctx, req)
	if err != nil {
		return nil, err
	}
	if len(keys) > 0 {
		return &Response{HostKeys: keys}, nil
	}
	res, err := lo.Runner.Git(ctx, acct, w.abs, TimeoutPush, x, pushArgs(req.Branch)...)
	if err != nil {
		return nil, err
	}
	p := &PushResult{Branch: req.Branch, Commit: in.Head}
	flag, summary, ok := pushLine(res.Stdout, "refs/heads/"+req.Branch)
	switch {
	case ok && flag == '!' && strings.Contains(summary, "remote rejected"):
		return &Response{Failure: &Failure{Kind: FailOther, Detail: "the remote repository refused the commits: " + clip(summary, 300)}}, nil
	case ok && flag == '!':
		return &Response{Failure: &Failure{Kind: FailBehind, Detail: "the remote repository has new commits: pull first"}}, nil
	case res.Code != 0 || !ok:
		return &Response{Failure: classify(res.Stderr)}, nil
	case flag == '=':
		p.UpToDate = true
	case flag == '*':
		p.NewBranch = true
		if p.Commits, err = lo.countAll(ctx, acct, w.abs, in.Head); err != nil {
			return failure(err)
		}
	default:
		if old, _, found := strings.Cut(summary, ".."); found && shortShaRe(old) {
			if p.Commits, err = lo.count(ctx, acct, w.abs, old, in.Head); err != nil {
				return failure(err)
			}
		}
	}
	after, err := InspectBranch(ctx, lo.Runner, acct, req.Dir, req.Branch)
	if err != nil {
		return nil, err
	}
	return &Response{Inspect: after, Pushed: p}, nil
}

// shortShaRe : empreinte abrégée d'un résumé de git push.
func shortShaRe(s string) bool {
	if len(s) < 4 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}

// pull : récupération de la branche suivie (§2.3, D14, D22) : dépôt propre (fichiers suivis sans
// modification non enregistrée), fetch ; site en retard : avance rapide ; site et dépôt distant
// qui ont avancé, ou dépôt distant de D9 : commits du site remis par-dessus (rebase, l'auteur du
// site comme auteur du commit) ; conflit : rebase --abort, le site reste tel qu'il était, les
// fichiers en conflit sont nommés ; autre projet : refus.
func (o Ops) pull(ctx context.Context, acct module.SiteAccount, req Request) (*Response, error) {
	w, fd, f, err := o.openReady(ctx, acct, req.Dir)
	if err != nil || f != nil {
		return &Response{Failure: f}, err
	}
	defer unix.Close(fd)
	lo := o.at(w)
	in, f, err := lo.ready(ctx, acct, req, req.Branch, req.URL)
	if err != nil || f != nil {
		return &Response{Failure: f}, err
	}
	_, x, _, keys, err := o.connect(ctx, req)
	if err != nil {
		return nil, err
	}
	if len(keys) > 0 {
		return &Response{HostKeys: keys}, nil
	}
	if f, err := lo.fetch(ctx, acct, w.abs, x, req.Branch); err != nil || f != nil {
		return &Response{Failure: f}, err
	}
	target, err := revParse(ctx, lo.Runner, acct, w.abs, "refs/remotes/origin/"+req.Branch)
	if err != nil {
		return nil, err
	}
	if target == "" {
		return &Response{Failure: &Failure{Kind: FailBranch, Detail: "the branch " + req.Branch + " was not fetched"}}, nil
	}
	c := &Change{Before: in.Head, After: in.Head}
	if c.Target, err = lo.commit(ctx, acct, w.abs, target); err != nil {
		return nil, err
	}
	rel, ahead, behind, err := lo.relation(ctx, acct, w.abs, in.Head, target)
	if err != nil {
		return failure(err)
	}
	switch rel {
	case RelSame, RelAhead:
		c.UpToDate = true
		return lo.changed(ctx, acct, req, c)
	case RelUnrelated:
		return &Response{Failure: &Failure{Kind: FailUnrelated,
			Detail: "the branch " + req.Branch + " of the remote repository has no history in common with the site (another project): it is refused"}}, nil
	}
	c.Added = behind
	if rel == RelBehind {
		if err := lo.diff(ctx, acct, w.abs, in.Head, target, c); err != nil {
			return failure(err)
		}
		if f, err := lo.apply(ctx, acct, req.Dir, in.Head, target, mergeArgs(target)...); err != nil || f != nil {
			return &Response{Failure: f}, err
		}
		return lo.changed(ctx, acct, req, c)
	}
	// RelDiverged, RelReadme : commits du site remis par-dessus la version du dépôt distant.
	// Chaque commit du site est rejoué : un fichier ajouté par l'un, retiré par un suivant, est
	// écrit en chemin.
	c.Rebased = ahead
	passing, err := lo.passing(ctx, acct, w.abs, target, in.Head, false)
	if err != nil {
		return failure(err)
	}
	wr, f, err := lo.startWrite(ctx, acct, req.Dir, in.Head, target, passing)
	if err != nil || f != nil {
		return &Response{Failure: f}, err
	}
	defer wr.close()
	res, err := lo.Runner.Git(ctx, acct, w.abs, TimeoutWrite, Extra{}, "-c", "user.name="+req.AuthorName, "-c", "user.email="+req.AuthorEmail,
		"rebase", "--quiet", "--no-autostash", "--no-autosquash", "--no-gpg-sign", "--end-of-options", target)
	if err != nil || res.Code != 0 {
		return lo.abortRebase(ctx, acct, w, wr, res, err)
	}
	after, err := revParse(ctx, lo.Runner, acct, w.abs, "HEAD")
	if err != nil {
		return nil, err
	}
	if err := lo.diff(ctx, acct, w.abs, in.Head, after, c); err != nil {
		return failure(err)
	}
	return lo.changed(ctx, acct, req, c)
}

// abortRebase : rebase en échec : fichiers en conflit relevés, puis rebase --abort (le site
// revient exactement à son état d'avant) ; si l'annulation échoue, le dépôt reste refusé
// (rebase en cours) jusqu'à ce qu'il soit réglé à la main.
func (o Ops) abortRebase(ctx context.Context, acct module.SiteAccount, w work, wr *write, res Result, runErr error) (*Response, error) {
	ctx = context.WithoutCancel(ctx)
	wr.unlock(res, runErr)
	var conflicts []string
	if out, f, err := o.git(ctx, acct, w.abs, "diff", "--name-only", "--diff-filter=U", "-z"); err == nil && f == nil {
		conflicts = splitZ(out.Stdout)
	}
	if present(wr.fd, ".git/rebase-merge") || present(wr.fd, ".git/rebase-apply") {
		if ares, err := o.Runner.Git(ctx, acct, w.abs, TimeoutWrite, Extra{}, "rebase", "--abort"); err != nil || ares.Code != 0 {
			d := "the rebase could not be cancelled: the repository must be repaired by hand"
			if err == nil {
				d += " (" + classify(ares.Stderr).Detail + ")"
			}
			return &Response{Failure: &Failure{Kind: FailInProgress, Detail: d}}, nil
		}
	}
	if runErr == nil && len(conflicts) > 0 {
		return &Response{Failure: &Failure{Kind: FailConflict, Detail: "conflicting files: " + strings.Join(capN(conflicts, 20), ", ")}}, nil
	}
	f, err := wr.putBack(ctx, res, runErr)
	return &Response{Failure: f}, err
}
