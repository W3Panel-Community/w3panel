package git

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/module"
	"w3panel/internal/modules/git/gitexec"
	"w3panel/internal/modules/git/provider"
	"w3panel/internal/store"
)

// Lot L3b (docs/todo_publication-git.md, §10) : dépôt local du site relié au dépôt distant du
// client (ou de l'hébergeur), puis Push et Pull. Liaison : contrôle (remote-check : accès, dépôt
// public, histoire du dépôt distant) puis origin réglé (link) et dépôt relié en base. Push :
// seulement avec une clé en écriture (D12), par qui en a le droit (D10, D11). Le travail est
// fait par w3panel-root (gitexec, lot L2).

const (
	remoteTemplate = "Module/Git/remote.html.twig"
	remoteCSRF     = "git-remote"
	// Événements du journal d'audit.
	EventPull = "GIT_PULL"
	EventPush = "GIT_PUSH"
	// Types d'opérations de l'historique.
	OpLink = "link"
	OpPush = "push"
	// Délais donnés à w3panel-root : contrôle (lecture des branches, fetch), envoi.
	checkTimeout = gitexec.TimeoutFetch + 3*gitexec.TimeoutRemote + 2*time.Minute
	pushTimeout  = gitexec.TimeoutPush + 3*gitexec.TimeoutRemote + 2*time.Minute
)

// errPushForbidden : envoi refusé à ce rôle (dépôt de l'hébergeur, D10, D11).
var errPushForbidden = errors.New("push forbidden for this role")

// ownerOf : propriétaire d'un dépôt relié maintenant (D10) : le client si le site en a un.
func ownerOf(s module.SiteRef) string {
	if s.HasClient {
		return OwnerClient
	}
	return OwnerHost
}

// CanPush : l'utilisateur peut envoyer les commits du site et couper l'envoi (D12) :
// administrateur et gestionnaire de sites toujours ; client seulement si le dépôt est celui du
// client (D10 ; un site n'a qu'un client). Propriétaire inconnu : comme l'hébergeur.
func CanPush(role string, l *Link) bool {
	if role == roleAdmin || role == roleSiteManager {
		return true
	}
	return l.Owner == OwnerClient
}

// keyIsWrite : la clé id du site est une clé en écriture.
func keyIsWrite(ctx context.Context, db *store.DB, siteID, id int64) bool {
	var w bool
	_ = db.QueryRowContext(ctx, `SELECT write_access FROM w3panel_git_key WHERE site_id = ? AND id = ?`, siteID, id).Scan(&w)
	return w
}

// remoteForm : saisie de l'assistant de liaison (jamais la passphrase).
type remoteForm struct {
	Provider          string
	URL               string
	Branch            string
	KeyID             int64
	Push              bool // « This site can push its changes » (D12)
	AcceptFingerprint string
	ReplaceOrigin     bool
	ConfirmPublic     bool // D6
}

// readRemoteForm : saisie de l'assistant ; une URL HTTPS n'utilise aucune clé.
func readRemoteForm(r *http.Request) remoteForm {
	id, _ := strconv.ParseInt(r.PostFormValue("keyId"), 10, 64)
	if rem, err := gitexec.ParseURL(strings.TrimSpace(r.PostFormValue("url"))); err == nil && rem.Scheme != "ssh" {
		id = 0
	}
	return remoteForm{Provider: r.PostFormValue("provider"), URL: strings.TrimSpace(r.PostFormValue("url")), Branch: strings.TrimSpace(r.PostFormValue("branch")),
		KeyID: id, Push: r.PostFormValue("allowPush") == "1", AcceptFingerprint: r.PostFormValue("acceptFingerprint"),
		ReplaceOrigin: r.PostFormValue("replaceOrigin") == "1", ConfirmPublic: r.PostFormValue("confirmPublic") == "1"}
}

// remoteProviders : fournisseurs de l'assistant de liaison ; l'accès se déduit de l'URL (SSH :
// clé du site ; HTTPS : dépôt public, lecture seule).
var remoteProviders = []string{provider.GitHub, provider.GitLab, provider.Bitbucket, provider.Custom}

// connectForm : saisie équivalente de l'assistant de connexion (contrôles de prepare).
func (f remoteForm) connectForm(dir string) connectForm {
	id := f.Provider
	if f.Provider != provider.Custom {
		if r, err := gitexec.ParseURL(f.URL); err == nil && r.Scheme == "ssh" {
			id += "-private"
		} else {
			id += "-public"
		}
	}
	return connectForm{Choice: id, URL: f.URL, Dir: dir, KeyID: f.KeyID, AcceptFingerprint: f.AcceptFingerprint}
}

// remoteCheck : contrôle de la liaison : saisie, clé en écriture si l'envoi est demandé (et
// seulement alors), puis remote-check par root (accès, branches, dépôt public, histoire).
func (x *host) remoteCheck(ctx context.Context, s module.SiteRef, f remoteForm, pass string) (*prepared, *gitexec.RemoteCheck, error) {
	dir := SiteDir(s)
	switch {
	case dir == "":
		return nil, nil, errNoSiteDir
	case !slices.Contains(remoteProviders, f.Provider):
		return nil, nil, formError("Choose a Git provider.")
	case gitexec.CheckBranch(f.Branch) != nil:
		return nil, nil, formError("The branch name is not valid.")
	}
	if rem, err := gitexec.ParseURL(f.URL); err == nil && rem.Scheme == "ssh" && f.KeyID == 0 {
		return nil, nil, formError("An SSH URL needs an SSH key of the site: choose one.")
	}
	p, err := x.prepare(ctx, s, f.connectForm(dir), pass)
	if err != nil {
		return nil, nil, err
	}
	write := p.keyID != 0 && keyIsWrite(ctx, x.db, s.ID, p.keyID)
	switch {
	case f.Push && p.remote.Scheme != "ssh":
		return nil, nil, formError("To push, use the SSH URL of the repository (git@host:owner/repository.git) with a key of this site that has write access.")
	case f.Push && !write:
		return nil, nil, formError("To push, choose a key of this site generated with write access, and add it to the repository with write access.")
	case !f.Push && write:
		return nil, nil, formError("This key has write access: tick \"This site can push its changes\", or choose a read-only key.")
	}
	req := p.req
	req.Op, req.Branch = gitexec.OpRemoteCheck, f.Branch
	resp, err := runRoot(ctx, x.root, req, checkTimeout)
	switch {
	case err != nil:
		return nil, nil, err
	case len(resp.HostKeys) > 0:
		return nil, nil, &hostKeysError{keys: resp.HostKeys}
	case resp.Failure != nil:
		return nil, nil, resp.Failure
	case resp.Check == nil:
		return nil, nil, errBadResponse
	}
	return p, resp.Check, nil
}

// LinkRemote : liaison confirmée : contrôle refait sous le verrou du site, histoire sans rapport
// refusée (D9), dépôt public confirmé si l'envoi est permis (D6), origin différent remplacé
// seulement sur confirmation ; origin réglé par root (link), dépôt relié en base avec son
// propriétaire (D10).
func (x *host) LinkRemote(ctx context.Context, s module.SiteRef, f remoteForm, pass string) (*Link, error) {
	if l, err := LinkOf(ctx, x.db, s.ID); err != nil {
		return nil, err
	} else if l != nil {
		return nil, ErrConnected
	}
	ctx, unlock, err := lock(ctx, s)
	if err != nil {
		return nil, err
	}
	defer unlock()
	p, c, err := x.remoteCheck(ctx, s, f, pass)
	if err != nil {
		return nil, err
	}
	switch {
	case c.Relation == gitexec.RelUnrelated:
		return nil, &gitexec.Failure{Kind: gitexec.FailUnrelated, Detail: "branch " + f.Branch}
	case c.Public && f.Push && !f.ConfirmPublic:
		return nil, formError("This repository is public: confirm that the files of the site will be visible by everyone.")
	case c.OriginMismatch && !f.ReplaceOrigin:
		return nil, formError("The local repository points to another repository: confirm its replacement to continue.")
	}
	dir := SiteDir(s)
	l := &Link{SiteID: s.ID, Provider: p.choice.Provider, Private: p.choice.Private, URL: f.URL, Directory: dir, Branch: f.Branch, Owner: ownerOf(s),
		Public: c.Public, CanPush: f.Push}
	rec := x.record(ctx, s, l, OpLink, f.Branch)
	resp, err := runRoot(ctx, x.root, gitexec.Request{Op: gitexec.OpLink, Account: s.User, Dir: dir, URL: f.URL, ReplaceOrigin: f.ReplaceOrigin}, 4*gitexec.TimeoutLocal)
	switch {
	case err != nil:
		rec.done(ResultFailure, err.Error(), "", "")
		return nil, err
	case resp.OriginMismatch != "":
		rec.done(ResultFailure, "origin is "+resp.OriginMismatch, "", "")
		return nil, formError("The local repository points to another repository: confirm its replacement to continue.")
	case resp.Failure != nil:
		rec.done(ResultFailure, resp.Failure.Kind+": "+resp.Failure.Detail, "", "")
		return nil, resp.Failure
	}
	if p.choice.Private {
		l.KeyID.Int64, l.KeyID.Valid = p.keyID, true
		if p.choice.Provider == provider.Custom {
			l.KnownHosts = p.req.KnownHosts
			if l.KnownHosts == "" {
				l.KnownHosts = c.KnownHosts // clé d'hôte acceptée, relue par le contrôle
			}
		}
	}
	if err := SaveLink(context.WithoutCancel(ctx), x.db, l, time.Now()); err != nil {
		rec.done(ResultFailure, "link: "+err.Error(), "", "")
		return nil, err
	}
	rec.done(ResultSuccess, c.Relation, "", "")
	x.audit(EventConnect, map[string]any{"domainName": s.Domain, "provider": l.Provider, "url": gitexec.SafeURL(f.URL), "directory": dir, "branch": f.Branch,
		"operation": OpLink, "owner": l.Owner, "push": f.Push, "public": c.Public})
	return l, nil
}

// Push : commits du site envoyés sur la branche suivie (§2.3) : dépôt dans htdocs/<site>, clé en
// écriture (D12), droit d'envoi (D10, D11) ; fichiers suivis que le .gitignore écarte : envoi
// seulement confirmé (D18). Jamais de force (gitexec.pushArgs).
func (x *host) Push(ctx context.Context, s module.SiteRef, l *Link, role, pass string, confirmIgnored bool) (*gitexec.PushResult, error) {
	switch {
	case !CanPush(role, l):
		return nil, errPushForbidden
	case l.Directory != SiteDir(s):
		return nil, formError("Only a repository in the directory of the site can push its commits.")
	case !l.CanPush:
		return nil, formError("This site cannot push its changes: its key has no write access.")
	}
	st, err := x.LocalStatus(ctx, s)
	if err != nil {
		return nil, err
	}
	if st != nil && st.TrackedIgnoredCount > 0 && !confirmIgnored {
		return nil, formError("Files excluded by the .gitignore are tracked by Git: confirm that they are sent with the commits.")
	}
	req, err := x.linkRequest(ctx, s, l, gitexec.OpPush, true, 0, pass)
	if err != nil {
		return nil, err
	}
	ctx, unlock, err := lock(ctx, s)
	if err != nil {
		return nil, err
	}
	defer unlock()
	rec := x.record(ctx, s, l, OpPush, l.Branch)
	resp, err := runRoot(ctx, x.root, req, pushTimeout)
	switch {
	case err != nil:
		rec.done(ResultFailure, err.Error(), "", "")
		return nil, err
	case resp.Failure != nil:
		rec.done(ResultFailure, resp.Failure.Kind+": "+resp.Failure.Detail, "", "")
		return nil, resp.Failure
	case resp.Pushed == nil:
		rec.done(ResultFailure, "no result returned", "", "")
		return nil, errBadResponse
	}
	p := resp.Pushed
	if p.UpToDate {
		rec.done(ResultSuccess, "already up to date", "", p.Commit)
		return p, nil
	}
	rec.done(ResultSuccess, strconv.Itoa(p.Commits)+" commit(s) sent", "", p.Commit)
	x.audit(EventPush, map[string]any{"domainName": s.Domain, "url": gitexec.SafeURL(l.URL), "branch": p.Branch, "commit": p.Commit, "commits": p.Commits,
		"newBranch": p.NewBranch})
	return p, nil
}

// StopPush : interrupteur D12 éteint : la clé en écriture du dépôt relié est supprimée du
// serveur (D2) ; le dépôt reste relié, sans clé (état « à vérifier ») jusqu'à ce qu'une clé en
// lecture soit essayée (Test access).
func (x *host) StopPush(ctx context.Context, s module.SiteRef, l *Link, role string) error {
	switch {
	case !CanPush(role, l):
		return errPushForbidden
	case !l.CanPush || !l.KeyID.Valid:
		return nil
	}
	ctx, unlock, err := lock(ctx, s)
	if err != nil {
		return err
	}
	defer unlock()
	if err := ReleaseKey(ctx, x.db, s.ID, time.Now()); err != nil {
		return err
	}
	_, err = x.RemoveKey(ctx, s, l.KeyID.Int64)
	return err
}

func registerRemote(h module.PanelHost) {
	h.HandleFunc("GET /site/{domainName}/git/remote", func(w http.ResponseWriter, r *http.Request) { remoteStart(h, w, r) })
	h.HandleFunc("POST /site/{domainName}/git/remote/check", func(w http.ResponseWriter, r *http.Request) { remoteCheckPage(h, w, r) })
	h.HandleFunc("POST /site/{domainName}/git/remote", func(w http.ResponseWriter, r *http.Request) { remoteLink(h, w, r) })
	h.HandleFunc("POST /site/{domainName}/git/push", func(w http.ResponseWriter, r *http.Request) { pushSite(h, w, r) })
	h.HandleFunc("POST /site/{domainName}/git/push/stop", func(w http.ResponseWriter, r *http.Request) { stopPush(h, w, r) })
}

// remoteSite : site accessible, jeton valide (POST), dépôt local présent et rien de relié ;
// sinon réponse faite (retour à l'onglet).
func remoteSite(h module.PanelHost, w http.ResponseWriter, r *http.Request) (module.SiteRef, *gitexec.LocalStatus, bool) {
	s, ok := h.Site(w, r)
	if !ok {
		return s, nil, false
	}
	if r.Method == http.MethodPost && !h.ValidCSRF(r, remoteCSRF, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return s, nil, false
	}
	l, err := LinkOf(r.Context(), h.DB(), s.ID)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return s, nil, false
	}
	st, err := panelHost(h, r).LocalStatus(r.Context(), s)
	if l != nil || err != nil || st == nil {
		if err != nil {
			h.Flash(r, "danger", errorText(h, r, err, "The local repository of the site could not be read."))
		}
		http.Redirect(w, r, tabURL(s.Domain), http.StatusFound)
		return s, nil, false
	}
	return s, st, true
}

// renderRemote : assistant (formulaire, clé d'hôte à accepter, ou confirmation selon extra).
func renderRemote(h module.PanelHost, w http.ResponseWriter, r *http.Request, s module.SiteRef, f remoteForm, extra map[string]any) {
	list, _ := Keys(r.Context(), h.DB(), s.ID)
	providers := []any{}
	for _, id := range remoteProviders {
		p, _ := provider.Get(id)
		label := p.Label
		if id == provider.Custom {
			label = h.Translate(r, "Personal Git server")
		}
		providers = append(providers, map[string]any{"id": id, "label": label})
	}
	needs := false
	for _, k := range list {
		if k.ID == f.KeyID {
			needs = k.Passphrase
		}
	}
	data := map[string]any{"csrfRemote": remoteCSRF, "providers": providers, "keys": keysView(list), "sitePath": "/home/" + s.User + "/" + SiteDir(s),
		"needsPassphrase": needs, "owner": ownerOf(s),
		"form":  map[string]any{"provider": f.Provider, "url": f.URL, "branch": f.Branch, "keyId": f.KeyID, "push": f.Push, "acceptFingerprint": f.AcceptFingerprint},
		"stage": "form", "hostKeys": []any{}, "host": "", "check": map[string]any{}, "branches": []any{}}
	for k, v := range extra {
		data[k] = v
	}
	h.RenderSite(w, r, remoteTemplate, s, data)
}

// remoteStart : formulaire de liaison (GET) ; branche proposée : celle du dépôt local.
func remoteStart(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, st, ok := remoteSite(h, w, r)
	if !ok {
		return
	}
	// Clé proposée : la plus récente en lecture seule, sinon la plus récente.
	f := remoteForm{Provider: provider.GitHub, Branch: st.Branch}
	list, _ := Keys(r.Context(), h.DB(), s.ID)
	for _, k := range list {
		if !k.Write && k.ID > f.KeyID {
			f.KeyID = k.ID
		}
	}
	if f.KeyID == 0 {
		for _, k := range list {
			f.KeyID = max(f.KeyID, k.ID)
		}
	}
	renderRemote(h, w, r, s, f, nil)
}

// checkView : contrôle de la liaison pour le gabarit.
func checkView(c *gitexec.RemoteCheck) map[string]any {
	return map[string]any{"empty": c.Empty, "public": c.Public, "origin": c.Origin, "originMismatch": c.OriginMismatch, "relation": c.Relation,
		"ahead": c.Ahead, "behind": c.Behind, "defaultBranch": c.Default}
}

// remoteCheckPage : contrôle (Check) : clé d'hôte à accepter, ou confirmation avec la relation
// entre le dépôt local et le dépôt distant ; histoire sans rapport : refus (D9).
func remoteCheckPage(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, _, ok := remoteSite(h, w, r)
	if !ok {
		return
	}
	f := readRemoteForm(r)
	longWrite(w, checkTimeout)
	_, c, err := panelHost(h, r).remoteCheck(r.Context(), s, f, r.PostFormValue("passphrase"))
	var hk *hostKeysError
	switch {
	case errors.As(err, &hk):
		rem, _ := gitexec.ParseURL(f.URL)
		renderRemote(h, w, r, s, f, map[string]any{"stage": "hostkeys", "hostKeys": hostKeysView(hk.keys), "host": rem.Host})
		return
	case err != nil:
		h.Flash(r, "danger", errorText(h, r, err, "The repository could not be checked."))
		renderRemote(h, w, r, s, f, nil)
		return
	case c.Relation == gitexec.RelUnrelated:
		h.Flash(r, "danger", failureText(h, r, &gitexec.Failure{Kind: gitexec.FailUnrelated, Detail: "branch " + f.Branch}))
		renderRemote(h, w, r, s, f, nil)
		return
	}
	branches := []any{}
	for _, b := range c.Branches {
		branches = append(branches, b)
	}
	renderRemote(h, w, r, s, f, map[string]any{"stage": "confirm", "check": checkView(c), "branches": branches})
}

// remoteLink : liaison confirmée.
func remoteLink(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, _, ok := remoteSite(h, w, r)
	if !ok {
		return
	}
	f := readRemoteForm(r)
	longWrite(w, checkTimeout)
	_, err := panelHost(h, r).LinkRemote(r.Context(), s, f, r.PostFormValue("passphrase"))
	var hk *hostKeysError
	switch {
	case errors.Is(err, ErrConnected):
	case errors.As(err, &hk):
		h.Flash(r, "danger", h.Translate(r, "The identity of the Git server must be accepted first."))
	case err != nil:
		h.Flash(r, "danger", errorText(h, r, err, "The repository could not be connected."))
		renderRemote(h, w, r, s, f, nil)
		return
	default:
		h.Flash(r, "success", h.Translate(r, "The local repository is connected to the remote repository."))
	}
	http.Redirect(w, r, tabURL(s.Domain), http.StatusFound)
}

// pushSite : Push (confirmé dans la page) ; refusé (403) à qui n'en a pas le droit.
func pushSite(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, l, ok := linked(h, w, r)
	if !ok {
		return
	}
	role := h.User(r).Role
	if !CanPush(role, l) {
		http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
		return
	}
	defer http.Redirect(w, r, tabURL(s.Domain), http.StatusFound)
	longWrite(w, pushTimeout)
	p, err := panelHost(h, r).Push(r.Context(), s, l, role, r.PostFormValue("passphrase"), r.PostFormValue("confirmIgnored") == "1")
	switch {
	case err != nil:
		h.Flash(r, "danger", errorText(h, r, err, "The commits could not be pushed."))
	case p.UpToDate:
		h.Flash(r, "success", h.Translate(r, "The remote repository is already up to date.")+" ("+short(p.Commit)+")")
	default:
		h.Flash(r, "success", strings.Replace(h.Translate(r, "%count% commit(s) pushed to the remote repository."), "%count%", strconv.Itoa(p.Commits), 1)+" ("+p.Branch+", "+short(p.Commit)+")")
	}
}

// stopPush : interrupteur D12 éteint (clé en écriture supprimée du serveur).
func stopPush(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, l, ok := linked(h, w, r)
	if !ok {
		return
	}
	role := h.User(r).Role
	if !CanPush(role, l) {
		http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
		return
	}
	defer http.Redirect(w, r, tabURL(s.Domain), http.StatusFound)
	if err := panelHost(h, r).StopPush(r.Context(), s, l, role); err != nil {
		h.Flash(r, "danger", errorText(h, r, err, "The write key could not be deleted."))
		return
	}
	h.Flash(r, "success", h.Translate(r, "The write key has been deleted from the server: this site can no longer push. Remove the key from your repository too; to keep updating the site, test the access with a read-only key."))
}
