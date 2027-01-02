package git

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/module"
	"w3panel/internal/modules/git/gitexec"
)

// Lot G4 (G-336) : site relié (docs/todo_module-git.md, §5.7) : Update site (fetch puis avance
// rapide seule), Roll back (version de la branche suivie, décrite avant d'être appliquée),
// changement de branche, essai d'accès (et changement de clé), déconnexion. Les opérations
// elles-mêmes sont dans service.go (communes au panneau, à l'API et à wpanelctl, G-337).

const (
	opsCSRF          = "git-ops"
	rollbackTemplate = "Module/Git/rollback.html.twig"
	branchTemplate   = "Module/Git/branch.html.twig"
)

// Événements du journal d'audit (lot G4).
const (
	EventUpdate     = "GIT_UPDATE"
	EventRollback   = "GIT_ROLLBACK"
	EventBranch     = "GIT_BRANCH"
	EventTest       = "GIT_TEST"
	EventDisconnect = "GIT_DISCONNECT"
)

// Types d'opérations de l'historique (lot G4).
const (
	OpPull       = "pull"
	OpRollback   = "rollback"
	OpBranch     = "branch"
	OpTest       = "test"
	OpDisconnect = "disconnect"
)

func registerManage(h module.PanelHost) {
	h.HandleFunc("POST /site/{domainName}/git/update", func(w http.ResponseWriter, r *http.Request) { updateSite(h, w, r) })
	h.HandleFunc("GET /site/{domainName}/git/rollback", func(w http.ResponseWriter, r *http.Request) { rollbackPage(h, w, r) })
	h.HandleFunc("POST /site/{domainName}/git/rollback", func(w http.ResponseWriter, r *http.Request) { rollbackDo(h, w, r) })
	h.HandleFunc("GET /site/{domainName}/git/branch", func(w http.ResponseWriter, r *http.Request) { branchPage(h, w, r) })
	h.HandleFunc("POST /site/{domainName}/git/branch/list", func(w http.ResponseWriter, r *http.Request) { branchPage(h, w, r) })
	h.HandleFunc("POST /site/{domainName}/git/branch", func(w http.ResponseWriter, r *http.Request) { branchDo(h, w, r) })
	h.HandleFunc("POST /site/{domainName}/git/test", func(w http.ResponseWriter, r *http.Request) { testAccess(h, w, r) })
	h.HandleFunc("POST /site/{domainName}/git/disconnect", func(w http.ResponseWriter, r *http.Request) { disconnect(h, w, r) })
	h.HandleFunc("POST /site/{domainName}/git/commands", func(w http.ResponseWriter, r *http.Request) { saveCommands(h, w, r) })
}

// saveCommands : commandes après la mise à jour (G-403), administrateur et gestionnaire de
// sites seulement (un client n'a pas de formulaire : 403).
func saveCommands(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	if !CanEditCommands(h.User(r).Role) {
		http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
		return
	}
	s, _, ok := linked(h, w, r)
	if !ok {
		return
	}
	defer http.Redirect(w, r, tabURL(s.Domain)+"#git-commands", http.StatusFound)
	if _, err := panelHost(h, r).SaveCommands(r.Context(), s, r.PostFormValue("commands")); err != nil {
		h.Flash(r, "danger", errorText(h, r, err, "The commands could not be saved."))
		return
	}
	h.Flash(r, "success", h.Translate(r, "The commands after update have been saved."))
}

// linked : site accessible, jeton valide (POST), dépôt relié ; sinon réponse faite.
func linked(h module.PanelHost, w http.ResponseWriter, r *http.Request) (module.SiteRef, *Link, bool) {
	s, ok := h.Site(w, r)
	if !ok {
		return s, nil, false
	}
	if r.Method == http.MethodPost && !h.ValidCSRF(r, opsCSRF, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return s, nil, false
	}
	link, err := LinkOf(r.Context(), h.DB(), s.ID)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return s, nil, false
	}
	if link == nil {
		http.Redirect(w, r, tabURL(s.Domain), http.StatusFound)
		return s, nil, false
	}
	return s, link, true
}

// longWrite : délai d'écriture de la réponse allongé pour une opération qui joint le dépôt.
func longWrite(w http.ResponseWriter, d time.Duration) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(d + 2*time.Minute))
}

// updateSite : Update site (décision 1).
func updateSite(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, l, ok := linked(h, w, r)
	if !ok {
		return
	}
	defer http.Redirect(w, r, tabURL(s.Domain), http.StatusFound)
	longWrite(w, updateTimeout)
	c, err := panelHost(h, r).Update(r.Context(), s, l, r.PostFormValue("passphrase"))
	switch {
	case err != nil:
		h.Flash(r, "danger", errorText(h, r, err, "The site could not be updated."))
	case c.UpToDate:
		h.Flash(r, "success", h.Translate(r, "The site is already up to date.")+" ("+short(c.After)+")")
	default:
		msg := h.Translate(r, "The site has been updated.") + " (" + short(c.Before) + " → " + short(c.After) + ", " + strconv.Itoa(c.FilesCount) + " " + h.Translate(r, "file(s)") + ")"
		if c.Rebased > 0 {
			msg += " " + strings.Replace(h.Translate(r, "The %count% commit(s) of the site have been placed on top of the remote repository: push them."), "%count%", strconv.Itoa(c.Rebased), 1)
		}
		if c.CommandsRunning {
			msg += " " + h.Translate(r, "The commands after update are running: their result will be in the operation history.")
		}
		h.Flash(r, "success", msg)
	}
}

// rollbackPage : confirmation du retour arrière : version actuelle et version visée (par défaut
// celle d'avant la dernière mise à jour), commits retirés, fichiers touchés ; rien n'est changé.
func rollbackPage(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, l, ok := linked(h, w, r)
	if !ok {
		return
	}
	resp, err := panelHost(h, r).Rollback(r.Context(), s, l, r.URL.Query().Get("commit"), true)
	if err != nil {
		h.Flash(r, "danger", errorText(h, r, err, "This version cannot be restored."))
		http.Redirect(w, r, tabURL(s.Domain), http.StatusFound)
		return
	}
	h.RenderSite(w, r, rollbackTemplate, s, map[string]any{"csrfOps": opsCSRF, "repository": linkView(s, l), "change": changeView(resp.Change)})
}

// rollbackDo : retour arrière confirmé (reset --keep, sans réseau ni passphrase).
func rollbackDo(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, l, ok := linked(h, w, r)
	if !ok {
		return
	}
	defer http.Redirect(w, r, tabURL(s.Domain), http.StatusFound)
	commit := r.PostFormValue("commit")
	if commit == "" {
		h.Flash(r, "danger", h.Translate(r, "This version cannot be restored."))
		return
	}
	longWrite(w, rollbackTimeout)
	resp, err := panelHost(h, r).Rollback(r.Context(), s, l, commit, false)
	if err != nil {
		h.Flash(r, "danger", errorText(h, r, err, "The site could not be rolled back."))
		return
	}
	h.Flash(r, "success", h.Translate(r, "The site has been rolled back.")+" ("+short(resp.Change.Before)+" → "+short(resp.Change.After)+")")
}

// branchPage : branches du dépôt distant (passphrase demandée d'abord si la clé en a une), pour
// changer de branche suivie.
func branchPage(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, l, ok := linked(h, w, r)
	if !ok {
		return
	}
	x := panelHost(h, r)
	data := map[string]any{"csrfOps": opsCSRF, "repository": linkView(s, l), "needsPassphrase": x.needsPassphrase(r.Context(), s, l), "branches": []any{}, "listed": false}
	if r.Method == http.MethodGet && data["needsPassphrase"] == true {
		h.RenderSite(w, r, branchTemplate, s, data)
		return
	}
	info, err := x.Branches(r.Context(), s, l, r.PostFormValue("passphrase"))
	if err != nil {
		h.Flash(r, "danger", errorText(h, r, err, "The branches of the repository could not be read."))
		http.Redirect(w, r, tabURL(s.Domain), http.StatusFound)
		return
	}
	branches := []any{}
	for _, b := range info.Branches {
		branches = append(branches, b)
	}
	data["branches"], data["listed"], data["defaultBranch"] = branches, true, info.Default
	h.RenderSite(w, r, branchTemplate, s, data)
}

// branchDo : changement de branche suivie confirmé.
func branchDo(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, l, ok := linked(h, w, r)
	if !ok {
		return
	}
	defer http.Redirect(w, r, tabURL(s.Domain), http.StatusFound)
	branch := r.PostFormValue("branch")
	longWrite(w, updateTimeout)
	if _, err := panelHost(h, r).ChangeBranch(r.Context(), s, l, branch, r.PostFormValue("passphrase")); err != nil {
		h.Flash(r, "danger", errorText(h, r, err, "The branch could not be changed."))
		return
	}
	h.Flash(r, "success", h.Translate(r, "The tracked branch has been changed.")+" ("+l.Branch+" → "+branch+")")
}

// testAccess : nouvel essai d'accès au dépôt distant (avec une autre clé du site au besoin).
func testAccess(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, l, ok := linked(h, w, r)
	if !ok {
		return
	}
	defer http.Redirect(w, r, tabURL(s.Domain), http.StatusFound)
	keyID, _ := strconv.ParseInt(r.PostFormValue("keyId"), 10, 64)
	if _, err := panelHost(h, r).Test(r.Context(), s, l, keyID, r.PostFormValue("passphrase"), h.User(r).Role); err != nil {
		h.Flash(r, "danger", errorText(h, r, err, "The access to the repository could not be tested."))
		return
	}
	h.Flash(r, "success", h.Translate(r, "The repository is reachable."))
}

// disconnect : le panneau oublie le dépôt ; dossier, .git et fichiers intacts ; la clé reste.
func disconnect(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, l, ok := linked(h, w, r)
	if !ok {
		return
	}
	defer http.Redirect(w, r, tabURL(s.Domain), http.StatusFound)
	if err := panelHost(h, r).Disconnect(r.Context(), s, l); err != nil {
		h.Flash(r, "danger", errorText(h, r, err, "The repository could not be disconnected."))
		return
	}
	h.Flash(r, "success", h.Translate(r, "The repository has been disconnected. Its directory and files have not been changed."))
}

// linkView : dépôt relié pour les gabarits.
func linkView(s module.SiteRef, l *Link) map[string]any {
	v := map[string]any{"provider": l.Provider, "private": l.Private, "url": l.URL, "directory": l.Directory,
		"path": "/home/" + s.User + "/" + l.Directory, "branch": l.Branch, "state": l.State, "lastPullAt": "", "lastPullCommit": l.LastPullCommit,
		"commands": l.Commands, "owner": l.Owner, "public": l.Public, "pushEnabled": l.CanPush, "hasKey": l.KeyID.Valid}
	if l.LastPullAt.Valid {
		v["lastPullAt"] = l.LastPullAt.Time.UTC().Format("2006-01-02 15:04 UTC")
	}
	return v
}

// changeView : effet d'une opération pour les gabarits.
func changeView(c *gitexec.Change) map[string]any {
	files := []any{}
	for _, f := range c.Files {
		files = append(files, f)
	}
	commit := func(x gitexec.Commit) map[string]any {
		return map[string]any{"hash": x.Hash, "short": short(x.Hash), "subject": x.Subject, "date": strings.Replace(x.Date, "T", " ", 1)}
	}
	commits := []any{}
	for _, x := range c.Commits {
		commits = append(commits, commit(x))
	}
	return map[string]any{"target": commit(c.Target), "current": commit(c.Current), "removed": c.Removed, "added": c.Added, "files": files,
		"filesCount": c.FilesCount, "more": c.FilesCount - len(c.Files), "revert": c.Revert, "commits": commits, "commitsMore": c.Removed > len(c.Commits)}
}
