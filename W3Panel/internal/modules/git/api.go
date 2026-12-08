package git

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	"w3panel/internal/module"
	"w3panel/internal/modules/git/gitexec"
	"w3panel/internal/modules/git/provider"
)

// API du module Git (lot G5, G-337, docs/todo_module-git.md §5.10) : sous
// /api/v1/sites/{site}/git, portées git:read et git:write, mêmes droits que les pages (clé
// d'un client : ses sites seulement). Les opérations longues (connexion, mise à jour, retour
// arrière, changement de branche) sont des tâches (202). La passphrase d'une clé, s'il y en a
// une, est donnée dans le corps de chaque demande qui joint le dépôt ; jamais gardée.

// Portées du module.
const (
	ScopeRead  = "git:read"
	ScopeWrite = "git:write"
)

// Scopes : portées propres au module.
func (m *Module) Scopes() []string { return []string{ScopeRead, ScopeWrite} }

// apiErrors : codes métier des routes du module.
var apiErrors = map[string]int{
	"GIT_INVALID":           http.StatusUnprocessableEntity,
	"GIT_FAILED":            http.StatusUnprocessableEntity,
	"GIT_REFUSED":           http.StatusUnprocessableEntity,
	"GIT_HOST_KEY_UNKNOWN":  http.StatusConflict,
	"GIT_BUSY":              http.StatusConflict,
	"GIT_ALREADY_CONNECTED": http.StatusConflict,
	"GIT_NOT_CONNECTED":     http.StatusNotFound,
	"GIT_KEY_NOT_FOUND":     http.StatusNotFound,
	"GIT_KEY_IN_USE":        http.StatusConflict,
}

// apiError : erreur d'une opération rendue à l'API (code métier et message).
func apiError(err error) error {
	var fe formError
	var f *gitexec.Failure
	var hk *hostKeysError
	var re *rootError
	mk := func(code, msg string) error { return &module.Error{Status: apiErrors[code], Code: code, Message: msg} }
	switch {
	case err == nil:
		return nil
	case errors.As(err, &fe):
		return mk("GIT_INVALID", string(fe))
	case errors.As(err, &f):
		return mk("GIT_FAILED", f.Kind+": "+f.Detail)
	case errors.As(err, &hk):
		return mk("GIT_HOST_KEY_UNKNOWN", hk.Error()+" (accept one with hostKeyFingerprint)")
	case errors.Is(err, errBusy):
		return mk("GIT_BUSY", errBusy.Error())
	case errors.Is(err, errCommandsBusy):
		return mk("GIT_BUSY", errCommandsBusy.Error())
	case errors.Is(err, ErrConnected):
		return mk("GIT_ALREADY_CONNECTED", ErrConnected.Error())
	case errors.Is(err, errNotConnected):
		return mk("GIT_NOT_CONNECTED", errNotConnected.Error())
	case errors.Is(err, ErrKeyNotFound):
		return mk("GIT_KEY_NOT_FOUND", "SSH key not found")
	case errors.Is(err, ErrKeyInUse):
		return mk("GIT_KEY_IN_USE", "this key is used by the connected repository")
	case errors.As(err, &re):
		return mk("GIT_REFUSED", re.Error())
	}
	return err
}

// apiHost : host d'une requête d'API (historique et audit au nom de la clé).
func apiHost(c *module.APIRequest) *host {
	return &host{db: c.DB, root: c.Root, encrypt: c.Encrypt, decrypt: c.Decrypt, user: c.Actor, audit: c.Audit}
}

// apiLinked : site de la requête et son dépôt relié (GIT_NOT_CONNECTED sinon).
func apiLinked(c *module.APIRequest) (module.SiteRef, *Link, error) {
	s, err := c.Site()
	if err != nil {
		return s, nil, err
	}
	l, err := LinkOf(c.R.Context(), c.DB, s.ID)
	if err != nil {
		return s, nil, err
	}
	if l == nil {
		return s, nil, apiError(errNotConnected)
	}
	return s, l, nil
}

// Corps et réponses de l'API (documentés dans l'OpenAPI).
type (
	// APIRepository : dépôt relié.
	APIRepository struct {
		Provider         string     `json:"provider"`
		Private          bool       `json:"private"`
		URL              string     `json:"url"`
		Directory        string     `json:"directory"`
		Path             string     `json:"path"`
		Branch           string     `json:"branch"`
		State            string     `json:"state"` // connected, check, rolledback
		KeyID            int64      `json:"keyId,omitempty"`
		LastUpdateAt     *time.Time `json:"lastUpdateAt,omitempty"`
		LastUpdateCommit string     `json:"lastUpdateCommit,omitempty"`
		// Commands : commandes lancées après une mise à jour qui applique des commits (G-403).
		Commands string `json:"commands"`
	}
	// APICommands : commandes après la mise à jour (vide : aucune).
	APICommands struct {
		Commands string `json:"commands"`
	}
	// APIStatus : état Git d'un site.
	APIStatus struct {
		Connected  bool                `json:"connected"`
		Repository *APIRepository      `json:"repository,omitempty"`
		Working    *gitexec.Inspection `json:"working,omitempty"`
		StateError string              `json:"stateError,omitempty"`
	}
	// APIKey : clé SSH d'un site (clé publique seulement).
	APIKey struct {
		ID          int64     `json:"id"`
		Name        string    `json:"name"`
		PublicKey   string    `json:"publicKey"`
		Fingerprint string    `json:"fingerprint"`
		Passphrase  bool      `json:"passphrase"`
		InUse       bool      `json:"inUse"`
		CreatedBy   string    `json:"createdBy"`
		CreatedAt   time.Time `json:"createdAt"`
	}
	// APIKeyCreate : clé à générer.
	APIKeyCreate struct {
		Name       string `json:"name"`
		Passphrase string `json:"passphrase,omitempty"`
	}
	// APIPassphrase : passphrase de la clé du dépôt relié, si elle en a une.
	APIPassphrase struct {
		Passphrase string `json:"passphrase,omitempty"`
	}
	// APITest : essai d'accès, avec une autre clé du site au besoin.
	APITest struct {
		KeyID      int64  `json:"keyId,omitempty"`
		Passphrase string `json:"passphrase,omitempty"`
	}
	// APIRemote : branches du dépôt distant.
	APIRemote struct {
		Branches      []string `json:"branches"`
		DefaultBranch string   `json:"defaultBranch,omitempty"`
	}
	// APIConnect : dépôt à relier.
	APIConnect struct {
		Provider           string `json:"provider"` // custom, github, gitlab, bitbucket
		Private            bool   `json:"private"`
		URL                string `json:"url"`
		Directory          string `json:"directory"`        // relatif au dossier du site
		Branch             string `json:"branch,omitempty"` // vide : branche par défaut du dépôt
		KeyID              int64  `json:"keyId,omitempty"`
		Passphrase         string `json:"passphrase,omitempty"`
		HostKeyFingerprint string `json:"hostKeyFingerprint,omitempty"` // serveur personnel
		ReplaceOrigin      bool   `json:"replaceOrigin,omitempty"`
		ConfirmInit        bool   `json:"confirmInit,omitempty"`
	}
	// APICheck : contrôle avant connexion.
	APICheck struct {
		APIRemote
		Operation      string              `json:"operation"` // clone, attach, init
		OriginMismatch string              `json:"originMismatch,omitempty"`
		Working        *gitexec.Inspection `json:"working"`
	}
	// APIConnected : connexion faite.
	APIConnected struct {
		Operation string              `json:"operation"`
		Working   *gitexec.Inspection `json:"working"`
	}
	// APIBranch : nouvelle branche suivie.
	APIBranch struct {
		Branch     string `json:"branch"`
		Passphrase string `json:"passphrase,omitempty"`
	}
	// APIRollback : version visée (vide : celle d'avant la dernière mise à jour).
	APIRollback struct {
		Commit string `json:"commit,omitempty"`
	}
	// APIOperation : ligne de l'historique.
	APIOperation struct {
		Date         time.Time `json:"date"`
		User         string    `json:"user"`
		Kind         string    `json:"kind"`
		Result       string    `json:"result"`
		Provider     string    `json:"provider,omitempty"`
		URL          string    `json:"url,omitempty"`
		Branch       string    `json:"branch,omitempty"`
		DurationMs   int64     `json:"durationMs"`
		CommitBefore string    `json:"commitBefore,omitempty"`
		CommitAfter  string    `json:"commitAfter,omitempty"`
		Message      string    `json:"message,omitempty"`
	}
)

func repositoryOf(s module.SiteRef, l *Link) *APIRepository {
	out := &APIRepository{Provider: l.Provider, Private: l.Private, URL: l.URL, Directory: l.Directory, Path: "/home/" + s.User + "/" + l.Directory,
		Branch: l.Branch, State: l.State, LastUpdateCommit: l.LastPullCommit, Commands: l.Commands}
	if l.KeyID.Valid {
		out.KeyID = l.KeyID.Int64
	}
	if l.LastPullAt.Valid {
		t := l.LastPullAt.Time.UTC()
		out.LastUpdateAt = &t
	}
	return out
}

func keyOf(k StoredKey) APIKey {
	return APIKey{ID: k.ID, Name: k.Name, PublicKey: k.Public, Fingerprint: k.Fingerprint, Passphrase: k.Passphrase, InUse: k.InUse,
		CreatedBy: k.CreatedBy, CreatedAt: k.CreatedAt.UTC()}
}

// connectFormOf : saisie de l'assistant équivalente à un corps APIConnect (la clé est réputée
// ajoutée chez le fournisseur : l'accès est de toute façon vérifié).
func connectFormOf(in APIConnect) (connectForm, error) {
	choice := provider.Custom
	switch in.Provider {
	case provider.Custom:
	case provider.GitHub, provider.GitLab, provider.Bitbucket:
		choice = in.Provider + "-public"
		if in.Private {
			choice = in.Provider + "-private"
		}
	default:
		return connectForm{}, formError("provider: custom, github, gitlab or bitbucket expected")
	}
	return connectForm{Choice: choice, URL: in.URL, Dir: in.Directory, KeyID: in.KeyID, AcceptFingerprint: in.HostKeyFingerprint,
		Branch: in.Branch, ReplaceOrigin: in.ReplaceOrigin, ConfirmInit: in.ConfirmInit}, nil
}

// connectAPI : contrôle (branche par défaut si aucune n'est donnée), puis connexion.
func (x *host) connectAPI(ctx context.Context, s module.SiteRef, f connectForm, pass string) (*APIConnected, error) {
	if f.Branch == "" {
		ck, err := x.check(ctx, s, f, pass)
		if err != nil {
			return nil, err
		}
		f.Branch = ck.remote.Default
		if f.Branch == "" || !slices.Contains(ck.remote.Branches, f.Branch) {
			f.Branch = ck.remote.Branches[0]
		}
	}
	plan, in, err := x.connect(ctx, s, f, pass)
	if err != nil {
		return nil, err
	}
	return &APIConnected{Operation: plan, Working: in}, nil
}

// APIRoutes : routes du module.
func (m *Module) APIRoutes() []module.APIRoute {
	const base = "/sites/{site}/git"
	route := func(method, path, summary, desc, scope string, status int, req, resp any, h func(c *module.APIRequest) (any, error)) module.APIRoute {
		return module.APIRoute{Method: method, Path: base + path, Summary: summary, Description: desc, Scope: scope, Access: module.AccessUser,
			Status: status, Request: req, Response: resp, Errors: apiErrors, Handle: h}
	}
	return []module.APIRoute{
		route("GET", "", "Git state of a site", "Connected repository and the state of its directory, read under the account of the site.", ScopeRead, 0, nil, APIStatus{}, apiStatus),
		route("GET", "/keys", "SSH keys of a site", "Public keys only; the private keys never leave the server.", ScopeRead, 0, nil, []APIKey{}, apiKeys),
		route("POST", "/keys", "Generate an SSH key", "Ed25519 key, encrypted on the server; the optional passphrase is never stored.", ScopeWrite, http.StatusCreated, APIKeyCreate{}, APIKey{}, apiKeyCreate),
		route("DELETE", "/keys/{id}", "Delete an SSH key", "Refused while the connected repository uses it.", ScopeWrite, 0, nil, APIKey{}, apiKeyDelete),
		route("POST", "/check", "Check a repository before connecting it", "Access, branches, default branch, and the operation that the directory leads to (clone, attach or init). Nothing is changed.", ScopeRead, 0, APIConnect{}, APICheck{}, apiCheck),
		route("POST", "/connect", "Connect a repository", "Clone into an empty or new directory, attach a repository already present, or create one in a directory that contains files (confirmInit). Job.", ScopeWrite, http.StatusAccepted, APIConnect{}, APIConnected{}, apiConnect),
		route("POST", "/test", "Test the access to the connected repository", "With another SSH key of the site if keyId is given (kept if the test succeeds).", ScopeWrite, 0, APITest{}, APIRemote{}, apiTest),
		route("POST", "/branches", "Branches of the connected repository", "Read on the remote repository (POST: the passphrase of the key may be needed).", ScopeRead, 0, APIPassphrase{}, APIRemote{}, apiBranches),
		route("PUT", "/branch", "Change the tracked branch", "Checkout without force; refused if files tracked by Git have been changed. Job.", ScopeWrite, http.StatusAccepted, APIBranch{}, gitexec.Change{}, apiBranch),
		route("POST", "/update", "Update the site", "Fetch, then fast-forward only. Job. If commits were applied, the commands after update run before the job ends (result in commands).", ScopeWrite, http.StatusAccepted, APIPassphrase{}, gitexec.Change{}, apiUpdate),
		{Method: "PUT", Path: base + "/commands", Summary: "Set the commands after update",
			Description: "Shell commands run in the directory of the repository, under the account of the site, after an update that applies commits (sh -e, 10 minutes at most; output in the operation history). Empty: none. Administrators and site managers only.",
			Scope:       ScopeWrite, Access: module.AccessManager, Request: APICommands{}, Response: APICommands{}, Errors: apiErrors, Handle: apiCommands},
		route("GET", "/rollback", "Preview a roll back", "Current version, version to restore (?commit=, default: the version before the last update), commits and files. Nothing is changed.", ScopeRead, 0, nil, gitexec.Change{}, apiRollbackPreview),
		route("POST", "/rollback", "Roll back the site", "git reset --keep to a version of the tracked branch; untracked files are kept. Job.", ScopeWrite, http.StatusAccepted, APIRollback{}, gitexec.Change{}, apiRollback),
		route("GET", "/operations", "Operation history", "50 most recent operations (?limit= up to 200).", ScopeRead, 0, nil, []APIOperation{}, apiOperations),
		route("DELETE", "", "Disconnect the repository", "The directory, the .git directory, the files and the SSH key are kept.", ScopeWrite, 0, nil, APIStatus{}, apiDisconnect),
	}
}

func apiStatus(c *module.APIRequest) (any, error) {
	s, err := c.Site()
	if err != nil {
		return nil, err
	}
	l, err := LinkOf(c.R.Context(), c.DB, s.ID)
	if err != nil {
		return nil, err
	}
	if l == nil {
		return APIStatus{}, nil
	}
	out := APIStatus{Connected: true, Repository: repositoryOf(s, l)}
	if in, err := inspect(c.R.Context(), c.Root, s.User, l.Directory, l.Branch); err != nil {
		out.StateError = "the state of the repository could not be read"
	} else {
		out.Working = in
	}
	return out, nil
}

func apiKeys(c *module.APIRequest) (any, error) {
	s, err := c.Site()
	if err != nil {
		return nil, err
	}
	list, err := Keys(c.R.Context(), c.DB, s.ID)
	if err != nil {
		return nil, err
	}
	out := []APIKey{}
	for _, k := range list {
		out = append(out, keyOf(k))
	}
	return out, nil
}

func apiKeyCreate(c *module.APIRequest) (any, error) {
	s, err := c.Site()
	if err != nil {
		return nil, err
	}
	var in APIKeyCreate
	if err := c.Decode(&in); err != nil {
		return nil, err
	}
	k, err := apiHost(c).CreateKey(c.R.Context(), s, in.Name, in.Passphrase, false)
	if err != nil {
		return nil, apiError(err)
	}
	return keyOf(k), nil
}

func apiKeyDelete(c *module.APIRequest) (any, error) {
	s, err := c.Site()
	if err != nil {
		return nil, err
	}
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil {
		return nil, apiError(ErrKeyNotFound)
	}
	k, err := apiHost(c).RemoveKey(c.R.Context(), s, id)
	if err != nil {
		return nil, apiError(err)
	}
	return keyOf(k), nil
}

func apiCheck(c *module.APIRequest) (any, error) {
	s, err := c.Site()
	if err != nil {
		return nil, err
	}
	var in APIConnect
	if err := c.Decode(&in); err != nil {
		return nil, err
	}
	f, err := connectFormOf(in)
	if err != nil {
		return nil, apiError(err)
	}
	ck, err := apiHost(c).check(c.R.Context(), s, f, in.Passphrase)
	if err != nil {
		return nil, apiError(err)
	}
	present := ck.in.Repo || ck.in.Exists && !ck.in.Empty
	plan, problem := choosePlan(present, ck.in)
	if problem != "" {
		return nil, apiError(formError(problem))
	}
	out := APICheck{APIRemote: APIRemote{Branches: ck.remote.Branches, DefaultBranch: ck.remote.Default}, Operation: plan, Working: ck.in}
	if plan == PlanAttach && ck.in.Origin != "" && ck.in.Origin != gitexec.SafeURL(in.URL) {
		out.OriginMismatch = ck.in.Origin
	}
	return out, nil
}

func apiConnect(c *module.APIRequest) (any, error) {
	s, err := c.Site()
	if err != nil {
		return nil, err
	}
	var in APIConnect
	if err := c.Decode(&in); err != nil {
		return nil, err
	}
	f, err := connectFormOf(in)
	if err != nil {
		return nil, apiError(err)
	}
	x := apiHost(c)
	// Saisie contrôlée tout de suite (422 sans tâche) ; le reste dans la tâche.
	if l, err := LinkOf(c.R.Context(), c.DB, s.ID); err != nil {
		return nil, err
	} else if l != nil {
		return nil, apiError(ErrConnected)
	}
	if _, err := x.prepare(c.R.Context(), s, f, in.Passphrase); err != nil {
		return nil, apiError(err)
	}
	return c.Submit("connect", s.Domain, func(ctx context.Context) (any, error) {
		out, err := x.connectAPI(ctx, s, f, in.Passphrase)
		return out, apiError(err)
	})
}

func apiTest(c *module.APIRequest) (any, error) {
	s, l, err := apiLinked(c)
	if err != nil {
		return nil, err
	}
	var in APITest
	if err := c.Decode(&in); err != nil {
		return nil, err
	}
	info, err := apiHost(c).Test(c.R.Context(), s, l, in.KeyID, in.Passphrase, "") // rôle inconnu : clé en écriture seulement sur le dépôt du client
	if err != nil {
		return nil, apiError(err)
	}
	return APIRemote{Branches: info.Branches, DefaultBranch: info.Default}, nil
}

func apiBranches(c *module.APIRequest) (any, error) {
	s, l, err := apiLinked(c)
	if err != nil {
		return nil, err
	}
	var in APIPassphrase
	if err := c.Decode(&in); err != nil {
		return nil, err
	}
	info, err := apiHost(c).Branches(c.R.Context(), s, l, in.Passphrase)
	if err != nil {
		return nil, apiError(err)
	}
	return APIRemote{Branches: info.Branches, DefaultBranch: info.Default}, nil
}

func apiBranch(c *module.APIRequest) (any, error) {
	s, l, err := apiLinked(c)
	if err != nil {
		return nil, err
	}
	var in APIBranch
	if err := c.Decode(&in); err != nil {
		return nil, err
	}
	if gitexec.CheckBranch(in.Branch) != nil {
		return nil, apiError(formError("invalid branch name"))
	}
	x := apiHost(c)
	if _, err := x.linkRequest(c.R.Context(), s, l, gitexec.OpBranch, true, 0, in.Passphrase); err != nil {
		return nil, apiError(err)
	}
	return c.Submit("branch", s.Domain, func(ctx context.Context) (any, error) {
		out, err := x.ChangeBranch(ctx, s, l, in.Branch, in.Passphrase)
		return out, apiError(err)
	})
}

func apiUpdate(c *module.APIRequest) (any, error) {
	s, l, err := apiLinked(c)
	if err != nil {
		return nil, err
	}
	var in APIPassphrase
	if err := c.Decode(&in); err != nil {
		return nil, err
	}
	x := apiHost(c)
	if _, err := x.linkRequest(c.R.Context(), s, l, gitexec.OpUpdate, true, 0, in.Passphrase); err != nil {
		return nil, apiError(err)
	}
	return c.Submit("update", s.Domain, func(ctx context.Context) (any, error) {
		out, err := x.Update(ctx, s, l, in.Passphrase)
		return out, apiError(err)
	})
}

func apiCommands(c *module.APIRequest) (any, error) {
	s, _, err := apiLinked(c)
	if err != nil {
		return nil, err
	}
	var in APICommands
	if err := c.Decode(&in); err != nil {
		return nil, err
	}
	cmds, err := apiHost(c).SaveCommands(c.R.Context(), s, in.Commands)
	if err != nil {
		return nil, apiError(err)
	}
	return APICommands{Commands: cmds}, nil
}

func apiRollbackPreview(c *module.APIRequest) (any, error) {
	s, l, err := apiLinked(c)
	if err != nil {
		return nil, err
	}
	resp, err := apiHost(c).Rollback(c.R.Context(), s, l, c.R.URL.Query().Get("commit"), true)
	if err != nil {
		return nil, apiError(err)
	}
	return resp.Change, nil
}

func apiRollback(c *module.APIRequest) (any, error) {
	s, l, err := apiLinked(c)
	if err != nil {
		return nil, err
	}
	var in APIRollback
	if err := c.Decode(&in); err != nil {
		return nil, err
	}
	x := apiHost(c)
	// Version contrôlée tout de suite (aperçu, sans effet) : 422 sans tâche.
	pre, err := x.Rollback(c.R.Context(), s, l, in.Commit, true)
	if err != nil {
		return nil, apiError(err)
	}
	commit := pre.Change.Target.Hash
	return c.Submit("rollback", s.Domain, func(ctx context.Context) (any, error) {
		resp, err := x.Rollback(ctx, s, l, commit, false)
		if err != nil {
			return nil, apiError(err)
		}
		return resp.Change, nil
	})
}

func apiOperations(c *module.APIRequest) (any, error) {
	s, err := c.Site()
	if err != nil {
		return nil, err
	}
	limit := 50
	if v, err := strconv.Atoi(c.R.URL.Query().Get("limit")); err == nil && v > 0 && v <= KeepOperations {
		limit = v
	}
	ops, err := Operations(c.R.Context(), c.DB, s.ID, limit)
	if err != nil {
		return nil, err
	}
	out := []APIOperation{}
	for _, op := range ops {
		out = append(out, APIOperation{Date: op.StartedAt.UTC(), User: op.UserName, Kind: op.Kind, Result: op.Result, Provider: op.Provider, URL: op.URL,
			Branch: op.Branch, DurationMs: op.Duration.Milliseconds(), CommitBefore: op.CommitBefore, CommitAfter: op.CommitAfter, Message: op.Message})
	}
	return out, nil
}

func apiDisconnect(c *module.APIRequest) (any, error) {
	s, l, err := apiLinked(c)
	if err != nil {
		return nil, err
	}
	if err := apiHost(c).Disconnect(c.R.Context(), s, l); err != nil {
		return nil, apiError(err)
	}
	return APIStatus{}, nil
}
