package git

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/module"
	"w3panel/internal/modules/git/gitexec"
)

// Lot L3a (docs/todo_publication-git.md, §10) : dépôt local du site, dans htdocs/<site> seulement
// (D0) : état lu à chaque ouverture de l'onglet, création (aperçu, puis création si la liste des
// fichiers n'a pas changé), Changes (add, unstage, commit). Le travail est fait par
// w3panel-root (gitexec, lot L1), sous le compte du site ; ici : saisie, verrou du site,
// historique et journal d'audit. Tout rôle qui a accès au site s'en sert (D1).

const (
	localTemplate = "Module/Git/local.html.twig"
	localCSRF     = "git-local"
	// Événements du journal d'audit : dépôt local créé, commit.
	EventInit   = "GIT_INIT"
	EventCommit = "GIT_COMMIT"
	// OpCommit : type d'opération de l'historique (la création est « init », PlanInit).
	OpCommit = "commit"
	// Délais donnés à w3panel-root : lecture de l'état, écriture (au-delà des délais de git
	// côté root : listes 2 min, add et commit 5 min, §8 point 11).
	statusTimeout = 4*gitexec.TimeoutScan + 4*gitexec.TimeoutLocal
	writeTimeout  = 4*gitexec.TimeoutScan + 3*gitexec.TimeoutWrite
	// DefaultBranch : branche proposée à la création.
	DefaultBranch = "main"
)

// errNoSiteDir : le Root Directory du site ne donne pas de dossier htdocs/<site>.
var errNoSiteDir = formError("This site has no directory of its own under htdocs: a local repository cannot be created.")

// SiteDir : dossier du site qui peut porter le dépôt local (D0), relatif au dossier personnel :
// htdocs/<premier élément du Root Directory> ; vide si le Root Directory n'en donne pas.
func SiteDir(s module.SiteRef) string {
	first, _, _ := strings.Cut(strings.Trim(s.RootDirectory, "/"), "/")
	d := path.Join("htdocs", first)
	if first == "" || gitexec.CheckSiteDir(d) != nil {
		return ""
	}
	return d
}

// unixText : texte d'un formulaire avec des fins de ligne Unix (un navigateur envoie CRLF).
func unixText(s string) string { return strings.ReplaceAll(s, "\r\n", "\n") }

// localCall : opération root sur le dépôt local ; échec de git : *gitexec.Failure, rendu avec la
// réponse (elle peut porter l'état du dépôt).
func (x *host) localCall(ctx context.Context, req gitexec.Request, timeout time.Duration) (*gitexec.Response, error) {
	resp, err := runRoot(ctx, x.root, req, timeout)
	if err != nil {
		return nil, err
	}
	if resp.Failure != nil {
		return resp, resp.Failure
	}
	return resp, nil
}

// LocalStatus : état du dépôt local du site (Changes) ; nil, sans erreur, si le dossier du site
// n'a pas de dépôt.
func (x *host) LocalStatus(ctx context.Context, s module.SiteRef) (*gitexec.LocalStatus, error) {
	dir := SiteDir(s)
	if dir == "" {
		return nil, errNoSiteDir
	}
	resp, err := x.localCall(ctx, gitexec.Request{Op: gitexec.OpStatus, Account: s.User, Dir: dir}, statusTimeout)
	var f *gitexec.Failure
	switch {
	case errors.As(err, &f) && f.Kind == gitexec.FailNoRepo:
		return nil, nil
	case err != nil:
		return nil, err
	case resp.Local == nil:
		return nil, errBadResponse
	}
	return resp.Local, nil
}

// LocalPreview : aperçu de la création (rien n'est écrit) ; gitignore vide : le modèle de
// l'application détectée. Dossier qui a déjà un dépôt : Preview.Existing.
func (x *host) LocalPreview(ctx context.Context, s module.SiteRef, gitignore string) (*gitexec.LocalPreview, error) {
	dir := SiteDir(s)
	if dir == "" {
		return nil, errNoSiteDir
	}
	if len(gitignore) > gitexec.MaxGitignore {
		return nil, formError("The .gitignore is too long (16 KiB at most).")
	}
	resp, err := x.localCall(ctx, gitexec.Request{Op: gitexec.OpLocalPreview, Account: s.User, Dir: dir, Gitignore: unixText(gitignore)}, statusTimeout)
	if err != nil {
		return nil, err
	}
	if resp.Preview == nil {
		return nil, errBadResponse
	}
	return resp.Preview, nil
}

// localRecord : ligne d'historique d'une opération sur le dépôt local (dépôt distant noté s'il
// est relié à ce dossier).
func (x *host) localRecord(ctx context.Context, s module.SiteRef, kind, branch string) *recorder {
	l, _ := LinkOf(ctx, x.db, s.ID)
	if l == nil || l.Directory != SiteDir(s) {
		l = &Link{}
	}
	return x.record(ctx, s, l, kind, branch)
}

// CreateLocal : création du dépôt local si la liste des fichiers est celle de l'aperçu
// (fingerprint), premier commit avec l'identité du site (D3) ; message vide : « Initial
// commit ». Rend l'état du dépôt, aussi quand il a été créé sans commit (liste changée pendant
// la création : échec rendu avec l'état).
func (x *host) CreateLocal(ctx context.Context, s module.SiteRef, gitignore, fingerprint, branch, message string) (*gitexec.LocalStatus, error) {
	dir := SiteDir(s)
	if dir == "" {
		return nil, errNoSiteDir
	}
	message = strings.TrimSpace(unixText(message))
	switch {
	case gitexec.CheckBranch(branch) != nil:
		return nil, formError("The branch name is not valid.")
	case len(message) > gitexec.MaxMessage:
		return nil, formError("The commit message is too long (4 KiB at most).")
	case len(gitignore) > gitexec.MaxGitignore:
		return nil, formError("The .gitignore is too long (16 KiB at most).")
	}
	id, err := x.author(ctx, s)
	if err != nil {
		return nil, err
	}
	ctx, unlock, err := lock(ctx, s)
	if err != nil {
		return nil, err
	}
	defer unlock()
	rec := x.localRecord(ctx, s, PlanInit, branch)
	resp, err := x.localCall(ctx, gitexec.Request{Op: gitexec.OpLocalInit, Account: s.User, Dir: dir, Gitignore: unixText(gitignore), Fingerprint: fingerprint,
		Branch: branch, Message: message, AuthorName: id.Name, AuthorEmail: id.Email}, writeTimeout)
	if err != nil {
		rec.done(ResultFailure, failureMessage(err), "", "")
		if resp != nil && resp.Local != nil {
			return resp.Local, err
		}
		return nil, err
	}
	if resp.Local == nil {
		rec.done(ResultFailure, "no state returned", "", "")
		return nil, errBadResponse
	}
	rec.done(ResultSuccess, dir, "", resp.Local.Head)
	x.audit(EventInit, map[string]any{"domainName": s.Domain, "directory": dir, "branch": branch, "commit": resp.Local.Head})
	return resp.Local, nil
}

// failureMessage : texte d'un échec pour l'historique.
func failureMessage(err error) string {
	var f *gitexec.Failure
	if errors.As(err, &f) {
		return f.Kind + ": " + f.Detail
	}
	return err.Error()
}

// Stage : fichiers choisis (ou tous) ajoutés au prochain commit (op add) ou retirés (op
// unstage) ; ni historique ni audit (D20 : l'index seul change).
func (x *host) Stage(ctx context.Context, s module.SiteRef, op string, files []string, all bool) (*gitexec.LocalStatus, error) {
	dir := SiteDir(s)
	if dir == "" {
		return nil, errNoSiteDir
	}
	if op != gitexec.OpAdd && op != gitexec.OpUnstage {
		return nil, errBadResponse
	}
	if all {
		files = nil
	}
	if !all && len(files) == 0 {
		return nil, formError("Select files first.")
	}
	req := gitexec.Request{Op: op, Account: s.User, Dir: dir, Files: files, All: all}
	if b, _ := json.Marshal(req); len(b) > gitexec.MaxRequest || len(files) > gitexec.MaxPaths {
		if op == gitexec.OpAdd {
			return nil, formError("Too many files are selected: use Add all, or select fewer files.")
		}
		return nil, formError("Too many files are selected: use Unstage all, or select fewer files.")
	}
	ctx, unlock, err := lock(ctx, s)
	if err != nil {
		return nil, err
	}
	defer unlock()
	resp, err := x.localCall(ctx, req, writeTimeout)
	if err != nil {
		return nil, err
	}
	if resp.Local == nil {
		return nil, errBadResponse
	}
	return resp.Local, nil
}

// Commit : commit de ce qui a été ajouté, avec le message saisi et l'identité du site (D3).
func (x *host) Commit(ctx context.Context, s module.SiteRef, message string) (*gitexec.LocalStatus, error) {
	dir := SiteDir(s)
	if dir == "" {
		return nil, errNoSiteDir
	}
	message = strings.TrimSpace(unixText(message))
	switch {
	case message == "":
		return nil, formError("Enter a commit message.")
	case len(message) > gitexec.MaxMessage:
		return nil, formError("The commit message is too long (4 KiB at most).")
	}
	id, err := x.author(ctx, s)
	if err != nil {
		return nil, err
	}
	ctx, unlock, err := lock(ctx, s)
	if err != nil {
		return nil, err
	}
	defer unlock()
	rec := x.localRecord(ctx, s, OpCommit, "")
	resp, err := x.localCall(ctx, gitexec.Request{Op: gitexec.OpCommit, Account: s.User, Dir: dir, Message: message, AuthorName: id.Name, AuthorEmail: id.Email}, writeTimeout)
	if err != nil {
		rec.done(ResultFailure, failureMessage(err), "", "")
		return nil, err
	}
	if resp.Local == nil {
		rec.done(ResultFailure, "no state returned", "", "")
		return nil, errBadResponse
	}
	st := resp.Local
	rec.op.Branch = st.Branch
	subject, _, _ := strings.Cut(message, "\n")
	rec.done(ResultSuccess, subject, "", st.Head)
	x.audit(EventCommit, map[string]any{"domainName": s.Domain, "branch": st.Branch, "commit": st.Head, "subject": subject})
	return st, nil
}

// Applications reconnues par l'aperçu (gitexec.DetectApp).
var appLabels = map[string]string{gitexec.AppWordPress: "WordPress", gitexec.AppDrupal: "Drupal", gitexec.AppLaravel: "Laravel", gitexec.AppSymfony: "Symfony",
	gitexec.AppCodeIgniter: "CodeIgniter 4", gitexec.AppNode: "Node.js", gitexec.AppPython: "Python"}

// humanSize : taille lisible (octets, Kio, Mio, Gio).
func humanSize(n int64) string {
	const unit = 1024
	if n < unit {
		return strconv.FormatInt(n, 10) + " B"
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit && exp < 2; m /= unit {
		div *= unit
		exp++
	}
	return strconv.FormatFloat(float64(n)/float64(div), 'f', 1, 64) + " " + []string{"KiB", "MiB", "GiB"}[exp]
}

func sizesView(list []gitexec.FileSize) []any {
	out := []any{}
	for _, f := range list {
		out = append(out, map[string]any{"path": f.Path, "size": humanSize(f.Size)})
	}
	return out
}

func stringsView(list []string) []any {
	out := []any{}
	for _, s := range list {
		out = append(out, s)
	}
	return out
}

// previewView : aperçu de la création pour le gabarit.
func previewView(p *gitexec.LocalPreview, tr func(string) string) map[string]any {
	app, ok := appLabels[p.App]
	if !ok {
		app = tr("Other application")
	}
	return map[string]any{"app": app, "gitignore": p.Gitignore, "gitignoreKept": p.GitignoreKept, "files": p.Files, "size": humanSize(p.Size),
		"largest": sizesView(p.Largest), "tooLarge": sizesView(p.TooLarge), "totalTooLarge": p.TotalTooLarge, "excluded": stringsView(p.Excluded),
		"excludedCount": p.ExcludedCount, "excludedMore": p.ExcludedCount > len(p.Excluded), "nested": stringsView(p.Nested), "fingerprint": p.Fingerprint,
		"blocked": len(p.TooLarge) > 0 || p.TotalTooLarge || len(p.Nested) > 0 || p.Files == 0}
}

// localView : état du dépôt local (Changes) pour le gabarit.
func localView(st *gitexec.LocalStatus) map[string]any {
	changes := func(list []gitexec.FileChange) []any {
		out := []any{}
		for _, c := range list {
			out = append(out, map[string]any{"path": c.Path, "change": c.Change})
		}
		return out
	}
	return map[string]any{"branch": st.Branch, "head": st.Head, "short": short(st.Head), "subject": st.Subject, "parent": st.Parent,
		"staged": changes(st.Staged), "notStaged": changes(st.NotStaged), "new": stringsView(st.New),
		"stagedCount": st.StagedCount, "notStagedCount": st.NotStagedCount, "newCount": st.NewCount,
		"stagedMore": st.StagedCount > len(st.Staged), "notStagedMore": st.NotStagedCount > len(st.NotStaged), "newMore": st.NewCount > len(st.New),
		"ignored": st.Ignored, "trackedIgnored": stringsView(st.TrackedIgnored), "trackedIgnoredCount": st.TrackedIgnoredCount,
		"trackedIgnoredMore": st.TrackedIgnoredCount > len(st.TrackedIgnored), "clean": st.StagedCount+st.NotStagedCount+st.NewCount == 0}
}

func identityView(id Identity, domain string) map[string]any {
	def := DefaultIdentity(domain)
	v := map[string]any{"name": "", "email": "", "custom": id.Custom, "author": id.Name + " <" + id.Email + ">", "defaultName": def.Name, "defaultEmail": def.Email}
	if id.Custom {
		v["name"], v["email"] = id.Name, id.Email
	}
	return v
}

func registerLocal(h module.PanelHost) {
	h.HandleFunc("GET /site/{domainName}/git/local", func(w http.ResponseWriter, r *http.Request) { localPage(h, w, r) })
	h.HandleFunc("POST /site/{domainName}/git/local/preview", func(w http.ResponseWriter, r *http.Request) { localPage(h, w, r) })
	h.HandleFunc("POST /site/{domainName}/git/local", func(w http.ResponseWriter, r *http.Request) { localCreate(h, w, r) })
	h.HandleFunc("POST /site/{domainName}/git/add", func(w http.ResponseWriter, r *http.Request) { localStage(h, w, r, gitexec.OpAdd) })
	h.HandleFunc("POST /site/{domainName}/git/unstage", func(w http.ResponseWriter, r *http.Request) { localStage(h, w, r, gitexec.OpUnstage) })
	h.HandleFunc("POST /site/{domainName}/git/commit", func(w http.ResponseWriter, r *http.Request) { localCommit(h, w, r) })
	h.HandleFunc("POST /site/{domainName}/git/identity", func(w http.ResponseWriter, r *http.Request) { saveIdentity(h, w, r) })
	h.HandleFunc("GET /site/{domainName}/git/local/rollback", func(w http.ResponseWriter, r *http.Request) { localRollbackPage(h, w, r) })
	h.HandleFunc("POST /site/{domainName}/git/local/rollback", func(w http.ResponseWriter, r *http.Request) { localRollbackDo(h, w, r) })
}

// localSite : site accessible et jeton valide (POST) ; sinon réponse faite.
func localSite(h module.PanelHost, w http.ResponseWriter, r *http.Request) (module.SiteRef, bool) {
	s, ok := h.Site(w, r)
	if !ok {
		return s, false
	}
	if r.Method == http.MethodPost && !h.ValidCSRF(r, localCSRF, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return s, false
	}
	return s, true
}

// localPage : aperçu de la création (GET : modèle du .gitignore ; POST : .gitignore modifié,
// branche et message gardés). Le dossier a déjà un dépôt : retour à l'onglet.
func localPage(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, ok := localSite(h, w, r)
	if !ok {
		return
	}
	branch, message := DefaultBranch, ""
	if r.Method == http.MethodPost {
		branch, message = strings.TrimSpace(r.PostFormValue("branch")), r.PostFormValue("message")
	}
	renderLocal(h, w, r, s, r.PostFormValue("gitignore"), branch, message)
}

// renderLocal : page d'aperçu pour ce .gitignore (vide : le modèle).
func renderLocal(h module.PanelHost, w http.ResponseWriter, r *http.Request, s module.SiteRef, gitignore, branch, message string) {
	x := panelHost(h, r)
	longWrite(w, statusTimeout)
	p, err := x.LocalPreview(r.Context(), s, gitignore)
	if err != nil {
		h.Flash(r, "danger", errorText(h, r, err, "The files of the site could not be read."))
		http.Redirect(w, r, tabURL(s.Domain), http.StatusFound)
		return
	}
	if p.Existing {
		h.Flash(r, "info", h.Translate(r, "The directory of the site already has a Git repository: it is used as it is."))
		http.Redirect(w, r, tabURL(s.Domain)+"#git-changes", http.StatusFound)
		return
	}
	id, err := IdentityOf(r.Context(), h.DB(), s)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	dir := SiteDir(s)
	h.RenderSite(w, r, localTemplate, s, map[string]any{"csrfLocal": localCSRF, "preview": previewView(p, func(m string) string { return h.Translate(r, m) }),
		"sitePath": "/home/" + s.User + "/" + dir, "branch": branch, "message": message, "identity": identityView(id, s.Domain),
		"messageMax": gitexec.MaxMessage, "gitignoreMax": gitexec.MaxGitignore})
}

// localCreate : création confirmée ; refus : nouvel aperçu avec le même .gitignore (sauf si le
// dépôt a été créé sans commit : retour à l'onglet).
func localCreate(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, ok := localSite(h, w, r)
	if !ok {
		return
	}
	longWrite(w, writeTimeout)
	gitignore, branch, message := r.PostFormValue("gitignore"), strings.TrimSpace(r.PostFormValue("branch")), r.PostFormValue("message")
	st, err := panelHost(h, r).CreateLocal(r.Context(), s, gitignore, r.PostFormValue("fingerprint"), branch, message)
	switch {
	case err == nil:
		h.Flash(r, "success", h.Translate(r, "The local repository has been created.")+" ("+st.Branch+", "+short(st.Head)+")")
	case st != nil:
		h.Flash(r, "danger", errorText(h, r, err, "The local repository could not be created."))
	default:
		h.Flash(r, "danger", errorText(h, r, err, "The local repository could not be created."))
		renderLocal(h, w, r, s, gitignore, branch, message)
		return
	}
	http.Redirect(w, r, tabURL(s.Domain)+"#git-changes", http.StatusFound)
}

// localStage : Add ou Unstage (fichiers cochés, ou tous avec all=1).
func localStage(h module.PanelHost, w http.ResponseWriter, r *http.Request, op string) {
	s, ok := localSite(h, w, r)
	if !ok {
		return
	}
	defer http.Redirect(w, r, tabURL(s.Domain)+"#git-changes", http.StatusFound)
	longWrite(w, writeTimeout)
	all := r.PostFormValue("all") == "1"
	st, err := panelHost(h, r).Stage(r.Context(), s, op, r.PostForm["files"], all)
	switch {
	case err != nil && op == gitexec.OpAdd:
		h.Flash(r, "danger", errorText(h, r, err, "The files could not be added."))
	case err != nil:
		h.Flash(r, "danger", errorText(h, r, err, "The files could not be unstaged."))
	case op == gitexec.OpAdd:
		h.Flash(r, "success", strings.Replace(h.Translate(r, "%count% file(s) staged for the next commit."), "%count%", strconv.Itoa(st.StagedCount), 1))
	default:
		h.Flash(r, "success", h.Translate(r, "The files have been unstaged; the files of the site have not been changed."))
	}
}

// localCommit : Commit de ce qui a été ajouté.
func localCommit(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, ok := localSite(h, w, r)
	if !ok {
		return
	}
	defer http.Redirect(w, r, tabURL(s.Domain)+"#git-changes", http.StatusFound)
	longWrite(w, writeTimeout)
	st, err := panelHost(h, r).Commit(r.Context(), s, r.PostFormValue("message"))
	if err != nil {
		h.Flash(r, "danger", errorText(h, r, err, "The changes could not be committed."))
		return
	}
	h.Flash(r, "success", h.Translate(r, "The changes have been committed.")+" ("+st.Branch+", "+short(st.Head)+")")
}

// Retour arrière du dépôt local (docs/todo_publication-git.md §10.3, G-423).

const (
	localRollbackTemplate = "Module/Git/local-rollback.html.twig"
	// OpLocalRollback : type de l'historique (zone locale).
	OpLocalRollback = gitexec.OpLocalRollback
)

// LocalRollback : le dépôt du site revient à la version commit ; commits pas encore envoyés :
// retirés (reset) ; un commit déjà envoyé : annulés par un nouveau commit avec l'identité du site
// (revert, à envoyer par Push). preview : seulement décrit (ni verrou, ni historique).
func (x *host) LocalRollback(ctx context.Context, s module.SiteRef, commit string, preview bool) (*gitexec.Change, error) {
	dir := SiteDir(s)
	switch {
	case dir == "":
		return nil, errNoSiteDir
	case !gitexec.ValidCommit(commit):
		return nil, formError("This version cannot be restored.")
	}
	id, err := x.author(ctx, s)
	if err != nil {
		return nil, err
	}
	req := gitexec.Request{Op: gitexec.OpLocalRollback, Account: s.User, Dir: dir, Commit: commit, Preview: preview, AuthorName: id.Name, AuthorEmail: id.Email}
	if preview {
		resp, err := x.localCall(ctx, req, statusTimeout)
		if err != nil {
			return nil, err
		}
		if resp.Change == nil {
			return nil, errBadResponse
		}
		return resp.Change, nil
	}
	ctx, unlock, err := lock(ctx, s)
	if err != nil {
		return nil, err
	}
	defer unlock()
	rec := x.localRecord(ctx, s, OpLocalRollback, "")
	resp, err := x.localCall(ctx, req, writeTimeout)
	switch {
	case err != nil:
		rec.done(ResultFailure, failureMessage(err), "", "")
		return nil, err
	case resp.Change == nil:
		rec.done(ResultFailure, "no result returned", "", "")
		return nil, errBadResponse
	}
	c := resp.Change
	if resp.Inspect != nil {
		rec.op.Branch = resp.Inspect.Branch
	}
	msg := strconv.Itoa(c.Removed) + " commit(s) removed"
	if c.Revert {
		msg = strconv.Itoa(c.Removed) + " commit(s) cancelled by a new commit"
	}
	rec.done(ResultSuccess, msg, c.Before, c.After)
	x.audit(EventRollback, map[string]any{"domainName": s.Domain, "local": true, "revert": c.Revert, "before": c.Before, "after": c.After,
		"target": commit, "removed": c.Removed, "files": c.FilesCount})
	return c, nil
}

// localRollbackPage : confirmation (version actuelle et visée, commits retirés, fichiers, reset
// ou revert).
func localRollbackPage(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, ok := localSite(h, w, r)
	if !ok {
		return
	}
	c, err := panelHost(h, r).LocalRollback(r.Context(), s, r.URL.Query().Get("commit"), true)
	if err != nil {
		h.Flash(r, "danger", errorText(h, r, err, "This version cannot be restored."))
		http.Redirect(w, r, tabURL(s.Domain), http.StatusFound)
		return
	}
	h.RenderSite(w, r, localRollbackTemplate, s, map[string]any{"change": changeView(c), "csrfLocal": localCSRF, "sitePath": "/home/" + s.User + "/" + SiteDir(s)})
}

// localRollbackDo : retour arrière confirmé.
func localRollbackDo(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, ok := localSite(h, w, r)
	if !ok {
		return
	}
	defer http.Redirect(w, r, tabURL(s.Domain)+"#git-local", http.StatusFound)
	c, err := panelHost(h, r).LocalRollback(r.Context(), s, r.PostFormValue("commit"), false)
	switch {
	case err != nil:
		h.Flash(r, "danger", errorText(h, r, err, "The site could not be rolled back."))
	case c.Revert:
		h.Flash(r, "success", strings.Replace(h.Translate(r, "The %count% commit(s) have been cancelled by a new commit: push it to update the remote repository."), "%count%", strconv.Itoa(c.Removed), 1)+" ("+short(c.After)+")")
	default:
		h.Flash(r, "success", h.Translate(r, "The site has been rolled back.")+" ("+short(c.Before)+" → "+short(c.After)+")")
	}
}
