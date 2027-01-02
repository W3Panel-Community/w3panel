package git

import (
	"context"
	"errors"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/module"
	"w3panel/internal/modules/git/gitexec"
	"w3panel/internal/modules/git/provider"
)

// Assistant de connexion d'un dépôt (lot G3, §5.6) : formulaire (fournisseur, URL, dossier,
// clé), contrôle (accès au dépôt distant, clé d'hôte d'un serveur personnel, état du dossier),
// confirmation (branche, opération, confirmations), connexion sous le verrou du site.

const (
	connectTemplate = "Module/Git/connect.html.twig"
	connectCSRF     = "git-connect"
	// EventConnect : dépôt relié à un site.
	EventConnect = "GIT_CONNECT"
)

// Opérations de connexion (plan rendu par le contrôle, exécuté par la connexion).
const (
	PlanClone  = "clone"
	PlanAttach = "attach"
	PlanInit   = "init"
)

// choice : fournisseur et accès choisis dans l'assistant.
type choice struct {
	ID       string
	Provider string
	Private  bool
	Label    string
}

// choices : les sept choix de l'assistant (§2 du cahier des charges). Serveur personnel : accès
// déduit de l'URL (SSH avec la clé du site, HTTPS public).
var choices = []choice{
	{ID: "custom", Provider: provider.Custom, Label: "Personal Git server"},
	{ID: "github-public", Provider: provider.GitHub, Label: "GitHub (public)"},
	{ID: "github-private", Provider: provider.GitHub, Private: true, Label: "GitHub (private)"},
	{ID: "gitlab-public", Provider: provider.GitLab, Label: "GitLab (public)"},
	{ID: "gitlab-private", Provider: provider.GitLab, Private: true, Label: "GitLab (private)"},
	{ID: "bitbucket-public", Provider: provider.Bitbucket, Label: "Bitbucket (public)"},
	{ID: "bitbucket-private", Provider: provider.Bitbucket, Private: true, Label: "Bitbucket (private)"},
}

func choiceOf(id string) (choice, bool) {
	for _, c := range choices {
		if c.ID == id {
			return c, true
		}
	}
	return choice{}, false
}

// connectForm : saisie de l'assistant (jamais la passphrase, redemandée à chaque étape).
type connectForm struct {
	Choice            string
	URL               string
	Dir               string
	KeyID             int64
	Present           bool
	AcceptFingerprint string
	// Confirmation (dernière étape).
	Plan          string
	Branch        string
	ReplaceOrigin bool
	ConfirmInit   bool
}

func readConnectForm(r *http.Request) connectForm {
	id, _ := strconv.ParseInt(r.PostFormValue("keyId"), 10, 64)
	dir := strings.Trim(strings.TrimSpace(r.PostFormValue("dir")), "/")
	if dir == "custom" || dir == "" {
		dir = strings.Trim(strings.TrimSpace(r.PostFormValue("customDir")), "/")
	}
	return connectForm{Choice: r.PostFormValue("choice"), URL: strings.TrimSpace(r.PostFormValue("url")), Dir: dir, KeyID: id,
		Present: r.PostFormValue("present") == "yes", AcceptFingerprint: r.PostFormValue("acceptFingerprint"),
		Plan: r.PostFormValue("plan"), Branch: r.PostFormValue("branch"), ReplaceOrigin: r.PostFormValue("replaceOrigin") == "1", ConfirmInit: r.PostFormValue("confirmInit") == "1"}
}

// formError : saisie refusée (message anglais, traduit).
type formError string

func (e formError) Error() string { return string(e) }

// prepared : demande prête pour w3panel-root (clé déchiffrée, clés d'hôte).
type prepared struct {
	choice choice
	remote gitexec.Remote
	req    gitexec.Request
	keyID  int64 // clé du site utilisée (dépôt privé)
}

// prepare contrôle la saisie et prépare la demande root : fournisseur et URL cohérents (dépôt
// privé : URL SSH et clé du site ; public : URL HTTPS), dossier permis, clé du site déchiffrée
// avec la passphrase, clés d'hôte épinglées ou à lire.
func (x *host) prepare(ctx context.Context, s module.SiteRef, f connectForm, pass string) (*prepared, error) {
	c, ok := choiceOf(f.Choice)
	if !ok {
		return nil, formError("Choose a Git provider.")
	}
	rem, err := gitexec.ParseURL(f.URL)
	if err != nil {
		return nil, formError("The repository URL is not valid: use https://host/owner/repository.git, or git@host:owner/repository.git for SSH.")
	}
	if p, _ := provider.Get(c.Provider); len(p.Hosts) > 0 && !slices.Contains(p.Hosts, rem.Host) {
		return nil, formError("The URL does not point to the chosen provider.")
	}
	if c.Provider == provider.Custom {
		c.Private = rem.Scheme == "ssh"
	}
	if c.Private && rem.Scheme != "ssh" {
		return nil, formError("A private repository is reached over SSH: use the SSH URL (git@host:owner/repository.git).")
	}
	if !c.Private && rem.Scheme != "https" {
		return nil, formError("A public repository is reached over HTTPS: use the HTTPS URL (https://host/owner/repository.git).")
	}
	if err := gitexec.CheckDir(f.Dir); err != nil {
		return nil, formError("This directory cannot be used: choose a directory of the site, outside logs, tmp and backups, without hidden or special names.")
	}
	p := &prepared{choice: c, remote: rem, req: gitexec.Request{Account: s.User, Dir: f.Dir, URL: f.URL, AcceptFingerprint: f.AcceptFingerprint,
		AllowPrivate: x.allowPrivate(ctx, f.URL)}}
	if c.Private {
		if f.KeyID == 0 { // aucune clé choisie : la plus récente du site (G-339)
			list, err := Keys(ctx, x.db, s.ID)
			if err != nil {
				return nil, err
			}
			f.KeyID = newestKey(list)
		}
		key, err := x.unlockKey(ctx, s.ID, f.KeyID, pass)
		if err != nil {
			return nil, err
		}
		p.req.Key, p.keyID = key, f.KeyID
		if pinned := provider.KnownHosts(c.Provider); pinned != "" {
			p.req.KnownHosts = pinned
		} else if f.AcceptFingerprint == "" {
			p.req.Scan = true
		}
	}
	return p, nil
}

// hostKeysError : serveur personnel dont la clé d'hôte doit être acceptée (empreintes).
type hostKeysError struct{ keys []gitexec.HostKey }

func (e *hostKeysError) Error() string {
	var fps []string
	for _, k := range e.keys {
		fps = append(fps, k.Type+" "+k.Fingerprint)
	}
	return "the host key of the Git server must be accepted: " + strings.Join(fps, ", ")
}

// checked : contrôle de l'assistant : demande prête, dépôt distant joint, état du dossier.
type checked struct {
	p      *prepared
	remote *gitexec.RemoteInfo
	in     *gitexec.Inspection
}

// check : accès au dépôt distant (branches), clé d'hôte à accepter pour un serveur personnel
// (hostKeysError), état du dossier.
func (x *host) check(ctx context.Context, s module.SiteRef, f connectForm, pass string) (*checked, error) {
	p, err := x.prepare(ctx, s, f, pass)
	if err != nil {
		return nil, err
	}
	req := p.req
	req.Op = gitexec.OpRemote
	resp, err := runRoot(ctx, x.root, req, gitexec.TimeoutRemote*3)
	switch {
	case err != nil:
		return nil, err
	case resp.Failure != nil:
		return nil, resp.Failure
	case len(resp.HostKeys) > 0:
		return nil, &hostKeysError{keys: resp.HostKeys}
	case resp.Remote == nil:
		return nil, errBadResponse
	}
	in, err := inspect(ctx, x.root, s.User, f.Dir, "")
	if err != nil {
		return nil, err
	}
	return &checked{p: p, remote: resp.Remote, in: in}, nil
}

// failureMessages : échecs de git expliqués à l'utilisateur.
var failureMessages = map[string]string{
	gitexec.FailAuth:        "Access denied: the public key of this site has not been added to the repository, or it has no access to it.",
	gitexec.FailHostKey:     "The identity of the Git server could not be verified (unknown or changed host key).",
	gitexec.FailNotFound:    "Repository not found: check the URL. A private repository is reached over SSH, with a key of this site that has access to it.",
	gitexec.FailNetwork:     "The Git server could not be reached (name, network or delay).",
	gitexec.FailBranch:      "This branch does not exist in the repository.",
	gitexec.FailNoBranch:    "The repository has no branch yet: push a first commit to it.",
	gitexec.FailNotEmpty:    "The destination directory is not empty: no file is overwritten. Choose an empty directory, or say that the repository is already on the server.",
	gitexec.FailOverwrite:   "Files of the directory would be overwritten by the repository: nothing has been changed. Move or remove these files, then try again.",
	gitexec.FailInterrupted: "The Git operation was stopped before its end: the files of the site have been put back as they were. Try again.",
	gitexec.FailPartial:     "The Git operation was stopped before its end and files of the site have changed: check them by SSH (git status) before trying again.",
	gitexec.FailState:       "The directory is not in the expected state.",
	gitexec.FailOther:       "The Git operation failed.",
	gitexec.FailDirty:       "Files tracked by Git have been changed on the server: commit or revert them first. Nothing has been changed.",
	gitexec.FailDiverged:    "The repository of the server has commits that are not in the remote repository: the site can only be updated by fast-forward. Nothing has been changed.",
	gitexec.FailUpToDate:    "The site is already at this version.",
	// Dépôt local (lot L3a).
	gitexec.FailChanged:    "The files of the site have changed since the preview: check the new preview.",
	gitexec.FailTooLarge:   "Some files are too large: 100 MB per file and 1 GB in all at most. Exclude them in the .gitignore, or remove them.",
	gitexec.FailNested:     "Nested Git repositories were found: exclude them in the .gitignore (Git would add them as submodules without their files).",
	gitexec.FailConfig:     "The local configuration of the repository has settings that are refused, because they can run programs or redirect Git: remove them first.",
	gitexec.FailInProgress: "A Git operation is in progress in the repository of the site (merge, rebase, another command…): finish or abort it first.",
	gitexec.FailNothing:    "There is nothing to commit.",
	gitexec.FailIgnored:    "Some selected files are excluded by the .gitignore: they are never added.",
	gitexec.FailTooMany:    "The site has too many files to list.",
	gitexec.FailNoRepo:     "The directory of the site has no local repository.",
	// Push et Pull (lot L3b).
	gitexec.FailBehind:    "The remote repository has new commits: pull first. Nothing has been sent.",
	gitexec.FailConflict:  "The commits of the site conflict with those of the remote repository: everything has been cancelled, the site is unchanged. Resolve the conflict in the remote repository, or in the site by SSH.",
	gitexec.FailUnrelated: "The remote repository contains another project (no history in common with the site): it is refused. Use an empty repository, or one created with only a README, a licence or a .gitignore.",
	gitexec.FailReadOnly:  "The remote repository refused the commits: the key of this site has no write access. Give it write access in the deploy keys of the repository.",
}

func failureText(h module.PanelHost, r *http.Request, f *gitexec.Failure) string {
	msg, ok := failureMessages[f.Kind]
	if !ok {
		msg = failureMessages[gitexec.FailOther]
	}
	out := h.Translate(r, msg)
	if f.Detail != "" {
		out += " (" + f.Detail + ")"
	}
	return out
}

// errorText : message d'une erreur d'opération pour le panneau : saisie refusée, échec de git,
// site occupé ; sinon le message générique.
func errorText(h module.PanelHost, r *http.Request, err error, generic string) string {
	var fe formError
	var f *gitexec.Failure
	switch {
	case errors.As(err, &fe):
		return h.Translate(r, string(fe))
	case errors.As(err, &f):
		return failureText(h, r, f)
	case errors.Is(err, errBusy):
		return h.Translate(r, "Another operation is running on this site; try again when it has finished.")
	case errors.Is(err, errCommandsBusy):
		return h.Translate(r, "The commands after the last update are still running; try again when they have finished.")
	case errors.Is(err, errPushForbidden):
		return h.Translate(r, "Only an administrator or a site manager can push to the repository of the host.")
	}
	return h.Translate(r, generic)
}

// connectCheck : étape de contrôle : accès au dépôt distant (branches), clé d'hôte à accepter
// pour un serveur personnel, état du dossier ; rend la page de confirmation.
func connectCheck(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, ok := h.Site(w, r)
	if !ok {
		return
	}
	if !h.ValidCSRF(r, connectCSRF, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	ctx := r.Context()
	if l, err := LinkOf(ctx, h.DB(), s.ID); err != nil || l != nil {
		http.Redirect(w, r, tabURL(s.Domain), http.StatusFound)
		return
	}
	f := readConnectForm(r)
	ck, err := panelHost(h, r).check(ctx, s, f, r.PostFormValue("passphrase"))
	var hk *hostKeysError
	if errors.As(err, &hk) {
		rem, _ := gitexec.ParseURL(f.URL)
		renderConnect(h, w, r, s, f, map[string]any{"hostKeys": hostKeysView(hk.keys), "host": rem.Host})
		return
	}
	if err != nil {
		h.Flash(r, "danger", errorText(h, r, err, "The repository could not be checked: the URL or its address is refused."))
		renderConnect(h, w, r, s, f, nil)
		return
	}
	plan, problem := choosePlan(f.Present, ck.in)
	if problem != "" {
		h.Flash(r, "danger", h.Translate(r, problem))
		renderConnect(h, w, r, s, f, nil)
		return
	}
	branches := []any{}
	for _, b := range ck.remote.Branches {
		branches = append(branches, b)
	}
	def := ck.remote.Default
	if def == "" || !slices.Contains(ck.remote.Branches, def) {
		def = ck.remote.Branches[0]
	}
	data := map[string]any{"confirm": true, "plan": plan, "branches": branches, "defaultBranch": def, "originMismatch": "",
		"knownHostsAccepted": f.AcceptFingerprint != "", "inspection": inspectionView(ck.in)}
	if plan == PlanAttach && ck.in.Origin != "" && ck.in.Origin != gitexec.SafeURL(ck.p.req.URL) {
		data["originMismatch"] = ck.in.Origin
	}
	renderConnect(h, w, r, s, f, data)
}

// choosePlan : opération selon le choix de l'utilisateur (dépôt présent ou non) et l'état du
// dossier ; problème : message à afficher, rien n'est fait.
func choosePlan(present bool, in *gitexec.Inspection) (string, string) {
	switch {
	case in.GitFile:
		return "", "The directory contains a .git file pointing elsewhere: it cannot be used."
	case !present && in.Repo:
		return "", "The directory already contains a Git repository: say that the repository is already on the server."
	case !present && in.Exists && !in.Empty:
		return "", failureMessages[gitexec.FailNotEmpty]
	case !present:
		return PlanClone, ""
	case in.Repo:
		return PlanAttach, ""
	case !in.Exists:
		return "", "The directory does not exist: say that the repository is not on the server yet, to clone it."
	case in.Empty:
		return PlanClone, ""
	}
	return PlanInit, ""
}

// connect : connexion confirmée : saisie contrôlée à nouveau, état du dossier relu sous le
// verrou du site (il doit mener à l'opération confirmée f.Plan ; vide, API et wpanelctl : celle
// que l'état désigne), confirmations exigées, opération, dépôt relié, historique et audit.
func (x *host) connect(ctx context.Context, s module.SiteRef, f connectForm, pass string) (string, *gitexec.Inspection, error) {
	if l, err := LinkOf(ctx, x.db, s.ID); err != nil {
		return "", nil, err
	} else if l != nil {
		return "", nil, ErrConnected
	}
	p, err := x.prepare(ctx, s, f, pass)
	if err != nil {
		return "", nil, err
	}
	if gitexec.CheckBranch(f.Branch) != nil {
		return "", nil, &gitexec.Failure{Kind: gitexec.FailBranch, Detail: "invalid branch name"}
	}
	ctx, unlock, err := lock(ctx, s)
	if err != nil {
		return "", nil, err
	}
	defer unlock()
	in, err := inspect(ctx, x.root, s.User, f.Dir, "")
	if err != nil {
		return "", nil, err
	}
	present := f.Present
	if f.Plan == "" {
		present = in.Repo || in.Exists && !in.Empty
	}
	plan, problem := choosePlan(present, in)
	switch {
	case problem != "":
		return "", nil, formError(problem)
	case f.Plan != "" && plan != f.Plan:
		return "", nil, formError("The directory has changed since the check: start again.")
	case plan == PlanInit && !f.ConfirmInit:
		return "", nil, formError("Confirm the creation of a Git repository in a directory that already contains files.")
	}
	p.req.Op, p.req.Branch, p.req.ReplaceOrigin = plan, f.Branch, f.ReplaceOrigin
	rec := x.record(ctx, s, &Link{Provider: p.choice.Provider, URL: f.URL}, plan, f.Branch)
	resp, err := runRoot(ctx, x.root, p.req, gitexec.TimeoutClone+time.Minute)
	switch {
	case err != nil:
		rec.done(ResultFailure, err.Error(), "", "")
		return "", nil, err
	case resp.OriginMismatch != "":
		rec.done(ResultFailure, "origin is "+resp.OriginMismatch, "", "")
		return "", nil, formError("The repository of the directory points to another URL: confirm its replacement to continue.")
	case len(resp.HostKeys) > 0:
		return "", nil, &hostKeysError{keys: resp.HostKeys}
	case resp.Failure != nil:
		rec.done(ResultFailure, resp.Failure.Kind+": "+resp.Failure.Detail, "", "")
		return "", nil, resp.Failure
	case resp.Inspect == nil:
		rec.done(ResultFailure, "no state returned", "", "")
		return "", nil, errBadResponse
	}
	link := &Link{SiteID: s.ID, Provider: p.choice.Provider, Private: p.choice.Private, URL: f.URL, Directory: f.Dir, Branch: f.Branch}
	if p.choice.Private {
		link.KeyID.Int64, link.KeyID.Valid = p.keyID, true
		if p.choice.Provider == provider.Custom {
			link.KnownHosts = p.req.KnownHosts
			if link.KnownHosts == "" {
				// Clé d'hôte acceptée : relue au contrôle de la connexion (seule gardée par root).
				if again, err := runRoot(ctx, x.root, gitexec.Request{Op: gitexec.OpRemote, Account: s.User, URL: f.URL, Key: p.req.Key,
					AcceptFingerprint: f.AcceptFingerprint, AllowPrivate: p.req.AllowPrivate}, gitexec.TimeoutRemote*3); err == nil && again.Remote != nil {
					link.KnownHosts = again.Remote.KnownHosts
				}
			}
		}
	}
	if err := SaveLink(context.WithoutCancel(ctx), x.db, link, time.Now()); err != nil {
		rec.done(ResultFailure, "link: "+err.Error(), "", resp.Inspect.Head)
		return "", nil, err
	}
	rec.done(ResultSuccess, "", "", resp.Inspect.Head)
	x.audit(EventConnect, map[string]any{"domainName": s.Domain, "provider": p.choice.Provider, "url": gitexec.SafeURL(f.URL), "directory": f.Dir,
		"branch": f.Branch, "operation": plan})
	return plan, resp.Inspect, nil
}

// connectDo : connexion confirmée dans l'assistant.
func connectDo(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, ok := h.Site(w, r)
	if !ok {
		return
	}
	if !h.ValidCSRF(r, connectCSRF, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	defer http.Redirect(w, r, tabURL(s.Domain), http.StatusFound)
	f := readConnectForm(r)
	if f.Plan == "" {
		h.Flash(r, "danger", h.Translate(r, "The repository could not be connected."))
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(gitexec.TimeoutClone + 2*time.Minute))
	_, _, err := panelHost(h, r).connect(r.Context(), s, f, r.PostFormValue("passphrase"))
	var hk *hostKeysError
	switch {
	case errors.Is(err, ErrConnected):
	case errors.As(err, &hk):
		h.Flash(r, "danger", h.Translate(r, "The identity of the Git server must be accepted first."))
	case err != nil:
		h.Flash(r, "danger", errorText(h, r, err, "The repository could not be connected."))
	default:
		h.Flash(r, "success", h.Translate(r, "The repository has been connected."))
	}
}

func hostKeysView(list []gitexec.HostKey) []any {
	out := []any{}
	for _, k := range list {
		out = append(out, map[string]any{"type": k.Type, "fingerprint": k.Fingerprint})
	}
	return out
}

// dirOptions : dossiers proposés (relatifs au dossier personnel du site), en partant de htdocs :
// dossier du site (htdocs/<premier élément de la racine web>, choisi par défaut), racine web
// si elle est plus bas (modèles Laravel, Symfony, CodeIgniter 4 : public ; Drupal : web ;
// Jelix : www), puis les sous-dossiers usuels du dossier du site ; ou dossier personnalisé.
// Avant, tout partait de la racine web : avec <domaine>/public, le dossier du projet, qui doit
// porter le dépôt, n'était jamais proposé.
func dirOptions(s module.SiteRef, tr func(string) string) []any {
	web := path.Join("htdocs", s.RootDirectory)
	base := web
	if first, _, _ := strings.Cut(strings.Trim(s.RootDirectory, "/"), "/"); first != "" {
		base = path.Join("htdocs", first)
	}
	cands := [][2]string{{base, "Site root"}, {web, "Root Directory"},
		{base + "/public", "public directory"}, {base + "/public_html", "public_html directory"}, {base + "/app", "app directory"}}
	out, seen := []any{}, map[string]bool{}
	for _, o := range cands {
		if seen[o[0]] || gitexec.CheckDir(o[0]) != nil {
			continue
		}
		seen[o[0]] = true
		out = append(out, map[string]any{"value": o[0], "label": tr(o[1]), "path": "/home/" + s.User + "/" + o[0]})
	}
	return out
}

// existingDirs : seuls les dossiers proposés qui existent, lus par la partie root du module
// (sans suivre de lien, sous le compte du site) ; un dossier absent ou illisible n'est pas
// proposé (« Other directory » reste possible).
func existingDirs(ctx context.Context, root rootFunc, account string, dirs []any) []any {
	out := []any{}
	for _, d := range dirs {
		if in, err := inspect(ctx, root, account, d.(map[string]any)["value"].(string), ""); err == nil && in.Exists {
			out = append(out, d)
		}
	}
	return out
}

// newestKey : clé du site prise par défaut, la dernière générée (celle qu'on vient de donner
// au responsable du dépôt) ; 0 si le site n'en a pas.
func newestKey(list []StoredKey) int64 {
	var id int64
	for _, k := range list {
		id = max(id, k.ID)
	}
	return id
}

// dirSelection : option du select « Directory of the repository » pour le répertoire saisi
// (premier choix proposé si rien n'est saisi, « custom » avec la saisie s'il n'est pas proposé).
func dirSelection(dirs []any, dir string) (choice, custom string) {
	for _, d := range dirs {
		if v := d.(map[string]any)["value"].(string); dir == "" || v == dir {
			return v, ""
		}
	}
	return "custom", dir
}

// renderConnect : assistant (formulaire, clé d'hôte à accepter, ou confirmation selon extra).
func renderConnect(h module.PanelHost, w http.ResponseWriter, r *http.Request, s module.SiteRef, f connectForm, extra map[string]any) {
	list, _ := Keys(r.Context(), h.DB(), s.ID)
	if f.KeyID == 0 {
		f.KeyID = newestKey(list)
	}
	ch, keyChoices := []any{}, []string{}
	for _, c := range choices {
		ch = append(ch, map[string]any{"id": c.ID, "label": h.Translate(r, c.Label), "private": c.Private})
		if c.Private || c.Provider == provider.Custom { // serveur personnel : clé si l'URL est en SSH
			keyChoices = append(keyChoices, c.ID)
		}
	}
	dirs := existingDirs(r.Context(), h.Root, s.User, dirOptions(s, func(m string) string { return h.Translate(r, m) }))
	dirChoice, customDir := dirSelection(dirs, f.Dir)
	data := map[string]any{"choices": ch, "keys": keysView(list), "dirs": dirs, "home": "/home/" + s.User, "csrfConnect": connectCSRF,
		"keyChoices": strings.Join(keyChoices, ","),
		"form": map[string]any{"choice": f.Choice, "url": f.URL, "dir": f.Dir, "dirChoice": dirChoice, "customDir": customDir, "keyId": f.KeyID, "present": f.Present,
			"acceptFingerprint": f.AcceptFingerprint, "path": "/home/" + s.User + "/" + f.Dir},
		"confirm": false, "hostKeys": []any{}, "host": "", "plan": "", "branches": []any{}, "defaultBranch": "", "originMismatch": "", "inspection": map[string]any{},
		"needsPassphrase": false}
	data["anyPassphrase"] = false
	for _, k := range list {
		if k.ID == f.KeyID && k.Passphrase {
			data["needsPassphrase"] = true
		}
		if k.Passphrase {
			data["anyPassphrase"] = true
		}
	}
	for k, v := range extra {
		data[k] = v
	}
	h.RenderSite(w, r, connectTemplate, s, data)
}

// connectStart : formulaire de l'assistant (GET).
func connectStart(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, ok := h.Site(w, r)
	if !ok {
		return
	}
	if l, err := LinkOf(r.Context(), h.DB(), s.ID); err != nil || l != nil {
		http.Redirect(w, r, tabURL(s.Domain), http.StatusFound)
		return
	}
	f := connectForm{Choice: "github-private", Dir: path.Join("htdocs", s.RootDirectory)}
	renderConnect(h, w, r, s, f, nil)
}
