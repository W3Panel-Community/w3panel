package git

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/module"
	"w3panel/internal/modules/git/gitexec"
	"w3panel/internal/modules/git/keys"
	"w3panel/internal/modules/git/provider"
	"w3panel/internal/sitelock"
	"w3panel/internal/siteshell"
	"w3panel/internal/store"
)

// Opérations du module Git communes au panneau, à l'API et à wpanelctl (lot G5, G-337) : elles
// ne connaissent ni HTTP ni la ligne de commande. Toute opération qui écrit prend le verrou du
// site, s'inscrit dans l'historique et le journal d'audit.

// rootFunc : « w3panel-root module git <op> » (module.PanelHost.Root et ses équivalents).
type rootFunc func(ctx context.Context, op string, args []string, stdin []byte, timeout time.Duration) ([]byte, error)

// host : ce que les opérations reçoivent de leur appelant.
type host struct {
	db               *store.DB
	root             rootFunc
	encrypt, decrypt func(string) (string, error)
	user             string                                 // historique : utilisateur ou clé d'API
	audit            func(name string, data map[string]any) // journal d'audit
	// background : commandes après la mise à jour lancées en arrière-plan (panneau).
	background bool
	// pull : Pull du panneau (D22) : un dépôt relié dans htdocs/<site> est mis à jour par
	// l'opération pull (avance rapide, ou rebase des commits du site) ; l'API et wpanelctl
	// gardent update (avance rapide seule, D8).
	pull bool
}

// panelHost : host d'une requête du panneau.
func panelHost(h module.PanelHost, r *http.Request) *host {
	// Contexte sans annulation pour le journal : les commandes après la mise à jour finissent
	// après la requête (G-403).
	rr := r.WithContext(context.WithoutCancel(r.Context()))
	return &host{db: h.DB(), root: h.Root, encrypt: h.Encrypt, decrypt: h.Decrypt, user: h.User(r).Name,
		audit: func(name string, data map[string]any) { h.Audit(rr, name, data) }, background: true, pull: true}
}

// Erreurs des opérations (en plus de formError, saisie refusée, et *gitexec.Failure, échec de
// git rendu par root).
var (
	errBusy         = errors.New("another operation is running on this site; try again when it has finished")
	errNotConnected = errors.New("no Git repository is connected to this site")
	errCommandsBusy = errors.New("the commands after the last update are still running; try again when they have finished")
)

// rootError : w3panel-root a refusé ou n'a pas pu lancer l'opération (URL ou adresse
// refusée, dossier hors du site, git absent…).
type rootError struct{ err error }

func (e *rootError) Error() string { return "w3panel-root: " + e.err.Error() }
func (e *rootError) Unwrap() error { return e.err }

// runRoot : « w3panel-root module git run ».
//
// Une opération qui écrit les fichiers du site va à son terme même si l'appel est annulé
// (navigateur fermé) : arrêtée en route, elle ne pourrait plus remettre le site à sa version.
func runRoot(ctx context.Context, root rootFunc, req gitexec.Request, timeout time.Duration) (*gitexec.Response, error) {
	if movesFiles(req) {
		ctx = context.WithoutCancel(ctx)
	}
	b, _ := json.Marshal(req)
	out, err := root(ctx, "run", nil, b, timeout)
	if err != nil {
		return nil, &rootError{err}
	}
	var resp gitexec.Response
	if err := json.Unmarshal(out, &resp); err != nil {
		return nil, errBadResponse
	}
	return &resp, nil
}

// Délais des opérations qui écrivent les fichiers du site : l'écriture, sa remise en place si
// elle est arrêtée (gitexec.write), et les lectures autour ; avec la récupération du dépôt
// distant pour updateTimeout. Plus courts, ils arrêteraient la remise en place.
const (
	rollbackTimeout = 2*gitexec.TimeoutWrite + 3*gitexec.TimeoutScan
	updateTimeout   = gitexec.TimeoutFetch + rollbackTimeout
)

// movesFiles : opération qui écrit les fichiers du site.
func movesFiles(req gitexec.Request) bool {
	switch req.Op {
	case gitexec.OpUpdate, gitexec.OpPull, gitexec.OpBranch, gitexec.OpInit:
		return true
	case gitexec.OpRollback, gitexec.OpLocalRollback:
		return !req.Preview
	}
	return false
}

// inspect : état du dépôt lu par « w3panel-root module git run » (op inspect) ; branch non
// vide : écart avec la branche suivie.
func inspect(ctx context.Context, root rootFunc, account, dir, branch string) (*gitexec.Inspection, error) {
	resp, err := runRoot(ctx, root, gitexec.Request{Op: gitexec.OpInspect, Account: account, Dir: dir, Branch: branch}, 2*gitexec.TimeoutLocal+30*time.Second)
	if err != nil {
		return nil, err
	}
	if resp.Inspect == nil {
		return nil, errBadResponse
	}
	return resp.Inspect, nil
}

// allowedHostsKey : réglage des hôtes Git permis sur un réseau privé (un nom par ligne).
const allowedHostsKey = "module.git.allowedHosts"

// AllowedHosts : hôtes Git que l'administrateur permet sur un réseau privé.
func AllowedHosts(ctx context.Context, db *store.DB) ([]string, error) {
	v, err := store.ConfigValue(ctx, db, allowedHostsKey)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, l := range strings.Split(v, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out, nil
}

// allowPrivate : l'hôte de l'URL est permis sur un réseau privé.
func (x *host) allowPrivate(ctx context.Context, rawURL string) bool {
	r, err := gitexec.ParseURL(rawURL)
	if err != nil {
		return false
	}
	list, _ := AllowedHosts(ctx, x.db)
	return slices.Contains(list, r.Host)
}

// unlockKey : clé du site déchiffrée (app_secret, puis passphrase si elle en a une) ; la
// passphrase n'est jamais gardée.
func (x *host) unlockKey(ctx context.Context, siteID, keyID int64, pass string) (string, error) {
	enc, withPass, err := KeyPrivate(ctx, x.db, siteID, keyID)
	if err != nil {
		return "", formError("Choose an SSH key of this site (generate one below if needed).")
	}
	pemKey, err := x.decrypt(enc)
	if err != nil {
		return "", err
	}
	if !withPass {
		pass = ""
	}
	plain, err := keys.Unlock([]byte(pemKey), pass)
	if errors.Is(err, keys.ErrPassphrase) {
		return "", formError("The passphrase of the SSH key is wrong or missing.")
	}
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// knownHostsOf : clés d'hôte du dépôt relié : épinglées (fournisseur) ou acceptées (serveur
// personnel).
func knownHostsOf(l *Link) string {
	if pinned := provider.KnownHosts(l.Provider); pinned != "" {
		return pinned
	}
	return l.KnownHosts
}

// linkRequest : demande root pour le dépôt relié ; network : l'opération joint le dépôt distant
// (clé du site déchiffrée pour un dépôt privé ; keyID 0 : clé du dépôt relié).
func (x *host) linkRequest(ctx context.Context, s module.SiteRef, l *Link, op string, network bool, keyID int64, pass string) (gitexec.Request, error) {
	req := gitexec.Request{Op: op, Account: s.User, Dir: l.Directory, URL: l.URL, Branch: l.Branch}
	if !network {
		req.URL = ""
		return req, nil
	}
	req.AllowPrivate = x.allowPrivate(ctx, l.URL)
	if l.Private {
		if keyID == 0 {
			if !l.KeyID.Valid {
				return req, formError("Choose an SSH key of this site (generate one below if needed).")
			}
			keyID = l.KeyID.Int64
		}
		key, err := x.unlockKey(ctx, s.ID, keyID, pass)
		if err != nil {
			return req, err
		}
		req.Key, req.KnownHosts = key, knownHostsOf(l)
	}
	return req, nil
}

// needsPassphrase : la clé du dépôt relié est protégée par une passphrase.
func (x *host) needsPassphrase(ctx context.Context, s module.SiteRef, l *Link) bool {
	if !l.Private || !l.KeyID.Valid {
		return false
	}
	_, withPass, err := KeyPrivate(ctx, x.db, s.ID, l.KeyID.Int64)
	return err == nil && withPass
}

// lock : verrou du site pour une opération qui écrit (errBusy s'il est tenu ;
// errCommandsBusy tant que les commandes après la mise à jour tournent).
func lock(ctx context.Context, s module.SiteRef) (context.Context, func(), error) {
	if _, ok := running.Load(s.ID); ok {
		return ctx, nil, errCommandsBusy
	}
	ctx, unlock, err := sitelock.LockCtx(ctx, s.User, sitelock.Wait)
	if err != nil {
		return ctx, nil, errBusy
	}
	return ctx, unlock, nil
}

// recorder : opération en cours (historique).
type recorder struct {
	x     *host
	ctx   context.Context
	op    Operation
	start time.Time
}

func (x *host) record(ctx context.Context, s module.SiteRef, l *Link, kind, branch string) *recorder {
	now := time.Now()
	return &recorder{x: x, ctx: context.WithoutCancel(ctx), start: now, op: Operation{SiteID: s.ID, UserName: x.user, Provider: l.Provider,
		URL: gitexec.SafeURL(l.URL), Branch: branch, Kind: kind, StartedAt: now}}
}

func (c *recorder) done(result, msg, before, after string) {
	c.op.Result, c.op.Message, c.op.CommitBefore, c.op.CommitAfter, c.op.Duration = result, msg, before, after, time.Since(c.start)
	_ = RecordOperation(c.ctx, c.x.db, c.op)
}

// changed : réponse d'une opération qui change le dépôt ; échec enregistré et rendu.
func (c *recorder) changed(resp *gitexec.Response, err error) (*gitexec.Response, error) {
	switch {
	case err != nil:
		c.done(ResultFailure, err.Error(), "", "")
		return nil, err
	case resp.Failure != nil:
		c.done(ResultFailure, resp.Failure.Kind+": "+resp.Failure.Detail, "", "")
		return nil, resp.Failure
	case resp.Change == nil:
		c.done(ResultFailure, "no change returned", "", "")
		return nil, errBadResponse
	}
	return resp, nil
}

func short(c string) string {
	if len(c) > 12 {
		return c[:12]
	}
	return c
}

// Update : mise à jour du site (décision 1) : fetch de la branche suivie, avance rapide seule.
// Des commits appliqués et des commandes après la mise à jour (G-403) : elles sont lancées
// une fois le verrou du site rendu, en arrière-plan pour le panneau (Change.CommandsRunning),
// sinon jusqu'à leur fin (tâche de l'API, wpanelctl ; Change.Commands).
func (x *host) Update(ctx context.Context, s module.SiteRef, l *Link, pass string) (*gitexec.Change, error) {
	c, err := x.update(ctx, s, l, pass)
	if err != nil || c.UpToDate || l.Commands == "" {
		return c, err
	}
	if x.background {
		c.CommandsRunning = true
		go func() { _, _ = x.runCommands(context.WithoutCancel(ctx), s, l, c.After) }()
		return c, nil
	}
	// Un refus de root n'est pas un échec de la mise à jour, faite : il est rendu comme un échec
	// des commandes (code -1), déjà inscrit dans l'historique.
	if c.Commands, err = x.runCommands(ctx, s, l, c.After); err != nil {
		c.Commands = &siteshell.Result{Code: -1, Output: err.Error()}
	}
	return c, nil
}

func (x *host) update(ctx context.Context, s module.SiteRef, l *Link, pass string) (*gitexec.Change, error) {
	op, event := gitexec.OpUpdate, EventUpdate
	if x.pull && l.Directory == SiteDir(s) {
		op, event = gitexec.OpPull, EventPull
	}
	req, err := x.linkRequest(ctx, s, l, op, true, 0, pass)
	if err != nil {
		return nil, err
	}
	if op == gitexec.OpPull {
		// Rebase des commits du site : l'identité du site les réécrit (D3).
		id, err := x.author(ctx, s)
		if err != nil {
			return nil, err
		}
		req.AuthorName, req.AuthorEmail = id.Name, id.Email
	}
	ctx, unlock, err := lock(ctx, s)
	if err != nil {
		return nil, err
	}
	defer unlock()
	rec := x.record(ctx, s, l, OpPull, l.Branch)
	resp, err := rec.changed(runRoot(ctx, x.root, req, updateTimeout))
	if err != nil {
		return nil, err
	}
	c := resp.Change
	_ = SetPulled(context.WithoutCancel(ctx), x.db, s.ID, c.After, time.Now())
	if c.UpToDate {
		rec.done(ResultSuccess, "already up to date", c.Before, c.After)
		return c, nil
	}
	msg := strconv.Itoa(c.Added) + " commit(s), " + strconv.Itoa(c.FilesCount) + " file(s)"
	if c.Rebased > 0 {
		msg += ", " + strconv.Itoa(c.Rebased) + " commit(s) of the site placed on top"
	}
	rec.done(ResultSuccess, msg, c.Before, c.After)
	x.audit(event, map[string]any{"domainName": s.Domain, "branch": l.Branch, "before": c.Before, "after": c.After, "commits": c.Added, "files": c.FilesCount, "rebased": c.Rebased})
	if l.Commands != "" {
		// Marquées en cours sous le verrou : aucune autre opération du site ne peut s'intercaler
		// avant elles (lock refuse tant qu'elles tournent).
		running.Store(s.ID, time.Now())
	}
	return c, nil
}

// Rollback : retour arrière (décision 5), sans réseau ni passphrase ; preview : seulement
// décrit (ni verrou, ni historique). commit vide : version d'avant la dernière mise à jour.
func (x *host) Rollback(ctx context.Context, s module.SiteRef, l *Link, commit string, preview bool) (*gitexec.Response, error) {
	if commit == "" {
		commit, _ = PreviousVersion(ctx, x.db, s.ID)
		if commit == "" {
			return nil, formError("No earlier version of the site is known yet.")
		}
	}
	if !gitexec.ValidCommit(commit) {
		return nil, formError("This version cannot be restored.")
	}
	req, _ := x.linkRequest(ctx, s, l, gitexec.OpRollback, false, 0, "")
	req.Commit, req.Preview = commit, preview
	if preview {
		resp, err := runRoot(ctx, x.root, req, gitexec.TimeoutScan+4*gitexec.TimeoutLocal)
		switch {
		case err != nil:
			return nil, err
		case resp.Failure != nil:
			return nil, resp.Failure
		case resp.Change == nil:
			return nil, errBadResponse
		}
		return resp, nil
	}
	ctx, unlock, err := lock(ctx, s)
	if err != nil {
		return nil, err
	}
	defer unlock()
	rec := x.record(ctx, s, l, OpRollback, l.Branch)
	resp, err := rec.changed(runRoot(ctx, x.root, req, rollbackTimeout))
	if err != nil {
		return nil, err
	}
	c := resp.Change
	state := StateConnected
	if resp.Inspect != nil && resp.Inspect.Behind > 0 {
		state = StateRolledBack
	}
	_ = SetState(context.WithoutCancel(ctx), x.db, s.ID, state, time.Now())
	rec.done(ResultSuccess, strconv.Itoa(c.Removed)+" commit(s) removed, "+strconv.Itoa(c.FilesCount)+" file(s)", c.Before, c.After)
	x.audit(EventRollback, map[string]any{"domainName": s.Domain, "branch": l.Branch, "before": c.Before, "after": c.After, "removed": c.Removed, "files": c.FilesCount})
	return resp, nil
}

// Branches : branches du dépôt distant relié (lecture, sans historique).
func (x *host) Branches(ctx context.Context, s module.SiteRef, l *Link, pass string) (*gitexec.RemoteInfo, error) {
	req, err := x.linkRequest(ctx, s, l, gitexec.OpRemote, true, 0, pass)
	if err != nil {
		return nil, err
	}
	resp, err := runRoot(ctx, x.root, req, 3*gitexec.TimeoutRemote)
	switch {
	case err != nil:
		return nil, err
	case resp.Failure != nil:
		return nil, resp.Failure
	case resp.Remote == nil:
		return nil, errBadResponse
	}
	return resp.Remote, nil
}

// ChangeBranch : changement de branche suivie (checkout sans -f, dépôt propre exigé).
func (x *host) ChangeBranch(ctx context.Context, s module.SiteRef, l *Link, branch, pass string) (*gitexec.Change, error) {
	if gitexec.CheckBranch(branch) != nil {
		return nil, &gitexec.Failure{Kind: gitexec.FailBranch, Detail: "invalid branch name"}
	}
	req, err := x.linkRequest(ctx, s, l, gitexec.OpBranch, true, 0, pass)
	if err != nil {
		return nil, err
	}
	req.Branch = branch
	ctx, unlock, err := lock(ctx, s)
	if err != nil {
		return nil, err
	}
	defer unlock()
	rec := x.record(ctx, s, l, OpBranch, branch)
	resp, err := rec.changed(runRoot(ctx, x.root, req, updateTimeout))
	if err != nil {
		return nil, err
	}
	c := resp.Change
	_ = SetBranch(context.WithoutCancel(ctx), x.db, s.ID, branch, time.Now())
	rec.done(ResultSuccess, l.Branch+" → "+branch, c.Before, c.After)
	x.audit(EventBranch, map[string]any{"domainName": s.Domain, "from": l.Branch, "to": branch, "before": c.Before, "after": c.After})
	return c, nil
}

// Test : nouvel essai d'accès au dépôt distant (keyID non nul : autre clé du site, gardée si
// l'essai réussit). Succès : état connecté (sauf retour arrière en cours) ; échec : à vérifier.
//
// role : rôle de l'utilisateur ; passer à une clé en écriture allume l'envoi (D12), permis
// seulement à qui peut envoyer (CanPush, avec le propriétaire qui serait noté).
func (x *host) Test(ctx context.Context, s module.SiteRef, l *Link, keyID int64, pass, role string) (*gitexec.RemoteInfo, error) {
	if !l.Private {
		keyID = 0
	}
	if keyID != 0 && (!l.KeyID.Valid || keyID != l.KeyID.Int64) && keyIsWrite(ctx, x.db, s.ID, keyID) {
		eff := *l
		if eff.Owner == "" {
			eff.Owner = ownerOf(s)
		}
		if !CanPush(role, &eff) {
			return nil, errPushForbidden
		}
	}
	req, err := x.linkRequest(ctx, s, l, gitexec.OpRemote, true, keyID, pass)
	if err != nil {
		return nil, err
	}
	rec := x.record(ctx, s, l, OpTest, l.Branch)
	resp, err := runRoot(ctx, x.root, req, 3*gitexec.TimeoutRemote)
	now := time.Now()
	fail := func(msg string, e error) (*gitexec.RemoteInfo, error) {
		rec.done(ResultFailure, msg, "", "")
		_ = SetState(context.WithoutCancel(ctx), x.db, s.ID, StateCheck, now)
		return nil, e
	}
	switch {
	case err != nil:
		return fail(err.Error(), err)
	case resp.Failure != nil:
		return fail(resp.Failure.Kind+": "+resp.Failure.Detail, resp.Failure)
	case resp.Remote == nil:
		return fail("no answer", errBadResponse)
	case !slices.Contains(resp.Remote.Branches, l.Branch):
		return fail("branch "+l.Branch+" not found", formError("The repository is reachable, but the tracked branch no longer exists: change the branch."))
	}
	keyChanged := keyID != 0 && (!l.KeyID.Valid || keyID != l.KeyID.Int64)
	if keyChanged {
		_ = SetKey(ctx, x.db, s.ID, keyID, now)
		// Clé en écriture (D12) sur un dépôt relié avant L3 : propriétaire noté maintenant
		// (D10, D11 ; jamais changé ensuite).
		if l.Owner == "" && keyIsWrite(ctx, x.db, s.ID, keyID) {
			_ = SetOwner(ctx, x.db, s.ID, ownerOf(s), now)
		}
	}
	if l.State != StateRolledBack {
		_ = SetState(ctx, x.db, s.ID, StateConnected, now)
	}
	rec.done(ResultSuccess, strconv.Itoa(len(resp.Remote.Branches))+" branch(es)", "", "")
	x.audit(EventTest, map[string]any{"domainName": s.Domain, "url": gitexec.SafeURL(l.URL), "keyChanged": keyChanged})
	return resp.Remote, nil
}

// Disconnect : le panneau oublie le dépôt ; dossier, .git et fichiers gardés ; clé en
// écriture supprimée (D10, D12), clé en lecture gardée.
func (x *host) Disconnect(ctx context.Context, s module.SiteRef, l *Link) error {
	ctx, unlock, err := lock(ctx, s)
	if err != nil {
		return err
	}
	defer unlock()
	rec := x.record(ctx, s, l, OpDisconnect, l.Branch)
	if err := DeleteLink(ctx, x.db, s.ID); err != nil {
		rec.done(ResultFailure, err.Error(), "", "")
		return err
	}
	rec.done(ResultSuccess, l.Directory, "", "")
	x.audit(EventDisconnect, map[string]any{"domainName": s.Domain, "url": gitexec.SafeURL(l.URL), "directory": l.Directory, "branch": l.Branch})
	if l.CanPush && l.KeyID.Valid {
		if _, err := x.RemoveKey(context.WithoutCancel(ctx), s, l.KeyID.Int64); err != nil {
			return err
		}
	}
	return nil
}

// CreateKey : clé Ed25519 générée pour le site, chiffrée par app_secret avant d'entrer en base
// (et par la passphrase si elle est donnée, jamais gardée).
func (x *host) CreateKey(ctx context.Context, s module.SiteRef, name, pass string, write bool) (StoredKey, error) {
	if !keys.ValidName(name) {
		return StoredKey{}, formError("The key name may contain lowercase letters, digits, \"_\", \".\" and \"-\" (63 characters at most).")
	}
	start := time.Now()
	k, err := keys.Generate(name, pass)
	if errors.Is(err, keys.ErrPassphraseLength) {
		return StoredKey{}, formError("The passphrase must be between 8 and 1024 characters.")
	}
	if err != nil {
		return StoredKey{}, err
	}
	enc, err := x.encrypt(string(k.Private))
	if err != nil {
		return StoredKey{}, err
	}
	id, err := SaveKey(ctx, x.db, s.ID, k, enc, x.user, write, start)
	switch {
	case errors.Is(err, ErrKeyExists):
		return StoredKey{}, formError("A key with this name already exists for this site.")
	case errors.Is(err, ErrTooManyKeys):
		return StoredKey{}, formError("This site already has 5 SSH keys: delete one before generating another.")
	case err != nil:
		return StoredKey{}, err
	}
	x.audit(EventKeyCreate, map[string]any{"domainName": s.Domain, "name": name, "fingerprint": k.Fingerprint, "passphrase": k.Passphrase, "write": write})
	_ = RecordOperation(ctx, x.db, Operation{SiteID: s.ID, UserName: x.user, Kind: OpKeygen, Result: ResultSuccess, StartedAt: start,
		Duration: time.Since(start), Message: name + " " + k.Fingerprint})
	return StoredKey{ID: id, Name: k.Name, Public: k.Public, Fingerprint: k.Fingerprint, Passphrase: k.Passphrase, CreatedBy: x.user, CreatedAt: start, Write: write}, nil
}

// RemoveKey : clé supprimée, sauf si le dépôt relié l'utilise (ErrKeyInUse).
func (x *host) RemoveKey(ctx context.Context, s module.SiteRef, id int64) (StoredKey, error) {
	start := time.Now()
	k, err := DeleteKey(ctx, x.db, s.ID, id)
	if err != nil {
		return k, err
	}
	x.audit(EventKeyDelete, map[string]any{"domainName": s.Domain, "name": k.Name, "fingerprint": k.Fingerprint})
	_ = RecordOperation(ctx, x.db, Operation{SiteID: s.ID, UserName: x.user, Kind: OpKeyDelete, Result: ResultSuccess, StartedAt: start,
		Duration: time.Since(start), Message: k.Name + " " + k.Fingerprint})
	return k, nil
}
