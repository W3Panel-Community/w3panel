package git

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/module"
	"w3panel/internal/modules/git/gitexec"
	"w3panel/internal/modules/git/keys"
	"w3panel/internal/modules/git/provider"
	"w3panel/internal/siteshell"
	"w3panel/internal/store"
)

// Gabarit de l'onglet Git (web/templates/Module/Git/, compilé avec le front).
const siteTemplate = "Module/Git/site.html.twig"

// RegisterPanel : onglet Git d'un site : état (G1), clés SSH (G2), assistant de connexion (G3),
// mise à jour, retour arrière, branche, essai d'accès, déconnexion (G4), réglages (G5).
func (m *Module) RegisterPanel(h module.PanelHost) {
	h.HandleFunc("GET /site/{domainName}/git", func(w http.ResponseWriter, r *http.Request) { sitePage(h, w, r) })
	h.HandleFunc("POST /site/{domainName}/git/keys", func(w http.ResponseWriter, r *http.Request) { keyCreate(h, w, r) })
	h.HandleFunc("POST /site/{domainName}/git/keys/{id}/delete", func(w http.ResponseWriter, r *http.Request) { keyDelete(h, w, r) })
	h.HandleFunc("GET /site/{domainName}/git/connect", func(w http.ResponseWriter, r *http.Request) { connectStart(h, w, r) })
	h.HandleFunc("POST /site/{domainName}/git/connect/check", func(w http.ResponseWriter, r *http.Request) { connectCheck(h, w, r) })
	h.HandleFunc("POST /site/{domainName}/git/connect", func(w http.ResponseWriter, r *http.Request) { connectDo(h, w, r) })
	registerManage(h)
	registerLocal(h)
	registerRemote(h)
	h.HandleFunc("GET "+settingsPage, func(w http.ResponseWriter, r *http.Request) { settingsPageHandler(h, w, r) })
	h.HandleFunc("POST "+settingsPage, func(w http.ResponseWriter, r *http.Request) { settingsPageHandler(h, w, r) })
}

// keysCSRF : jeton des formulaires des clés.
const keysCSRF = "git-keys"

// Événements du journal d'audit.
const (
	EventKeyCreate = "GIT_KEY_CREATE"
	EventKeyDelete = "GIT_KEY_DELETE"
)

// Types d'opérations de l'historique.
const (
	OpKeygen    = "keygen"
	OpKeyDelete = "keydelete"
)

func tabURL(domain string) string { return "/site/" + domain + "/git" }

// keyCreate : clé Ed25519 générée pour le site (nom, passphrase facultative et sa confirmation).
func keyCreate(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, ok := h.Site(w, r)
	if !ok {
		return
	}
	if !h.ValidCSRF(r, keysCSRF, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	defer http.Redirect(w, r, tabURL(s.Domain), http.StatusFound)
	pass, confirm := r.PostFormValue("passphrase"), r.PostFormValue("passphraseConfirm")
	if pass != confirm {
		h.Flash(r, "danger", h.Translate(r, "The passphrase and its confirmation do not match."))
		return
	}
	if _, err := panelHost(h, r).CreateKey(r.Context(), s, strings.TrimSpace(r.PostFormValue("name")), pass, r.PostFormValue("write") == "1"); err != nil {
		h.Flash(r, "danger", errorText(h, r, err, "The SSH key could not be generated."))
		return
	}
	h.Flash(r, "success", h.Translate(r, "Your SSH public key has been generated. Copy this key and add it to the SSH settings of your repository."))
}

// keyDelete : clé supprimée, sauf si le dépôt relié l'utilise.
func keyDelete(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, ok := h.Site(w, r)
	if !ok {
		return
	}
	if !h.ValidCSRF(r, keysCSRF, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	defer http.Redirect(w, r, tabURL(s.Domain), http.StatusFound)
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		return
	}
	_, err = panelHost(h, r).RemoveKey(r.Context(), s, id)
	switch {
	case errors.Is(err, ErrKeyNotFound):
	case errors.Is(err, ErrKeyInUse):
		h.Flash(r, "danger", h.Translate(r, "This key is used by the connected repository: disconnect the repository first."))
	case err != nil:
		h.Flash(r, "danger", h.Translate(r, "The SSH key could not be deleted."))
	default:
		h.Flash(r, "success", h.Translate(r, "The SSH key has been deleted. Remove it from your Git provider too."))
	}
}

// shortPublicKey : clé publique abrégée pour l'affichage (type, début et fin de la clé, commentaire) ;
// la clé entière n'est donnée que par le bouton de copie (G-339).
func shortPublicKey(pub string) string {
	f := strings.Fields(pub)
	if len(f) < 2 || len(f[1]) <= 24 {
		return pub
	}
	f[1] = f[1][:12] + "…" + f[1][len(f[1])-8:]
	return strings.Join(f, " ")
}

func keysView(list []StoredKey) []any {
	out := []any{}
	for _, k := range list {
		out = append(out, map[string]any{"id": k.ID, "name": k.Name, "public": k.Public, "publicShort": shortPublicKey(k.Public), "fingerprint": k.Fingerprint, "passphrase": k.Passphrase,
			"createdBy": k.CreatedBy, "createdAt": k.CreatedAt.UTC().Format("2006-01-02 15:04 UTC"), "inUse": k.InUse, "write": k.Write})
	}
	return out
}

func providersView() []any {
	out := []any{}
	for _, p := range provider.All() {
		if p.DeployKeysHelp != "" {
			out = append(out, map[string]any{"id": p.ID, "label": p.Label, "help": p.DeployKeysHelp, "account": p.AccountKeys})
		}
	}
	return out
}

// sitePage : onglet Git : non relié, ou dépôt relié avec son état lu sous le compte du site, et
// l'historique des opérations.
func sitePage(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, ok := h.Site(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	link, err := LinkOf(ctx, h.DB(), s.ID)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	data := map[string]any{"connected": link != nil, "repository": map[string]any{}, "state": map[string]any{}, "stateError": "",
		"home": "/home/" + s.User, "csrfOps": opsCSRF, "needsPassphrase": false, "rollbackTarget": "",
		"canEditCommands": CanEditCommands(h.User(r).Role), "commandsRunning": "",
		"commandsMaxLength": siteshell.MaxScript, "commandsMaxLines": siteshell.MaxLines, "commandsMinutes": int(CommandsTimeout / time.Minute)}
	if t := CommandsRunning(s.ID); !t.IsZero() {
		data["commandsRunning"] = t.UTC().Format("15:04:05 UTC")
	}
	// Dépôt local du site (lot L3a) : dossier htdocs/<site>, sauf si le dépôt relié est ailleurs
	// (ancien modèle : l'onglet reste celui d'avant).
	x := panelHost(h, r)
	dir := SiteDir(s)
	data["siteDir"], data["sitePath"], data["csrfLocal"] = dir, "/home/"+s.User+"/"+dir, localCSRF
	data["localState"], data["local"], data["localError"] = "", map[string]any{}, ""
	localHead := ""
	if dir != "" && (link == nil || link.Directory == dir) {
		st, err := x.LocalStatus(ctx, s)
		switch {
		case err != nil:
			data["localState"], data["localError"] = "error", errorText(h, r, err, "The local repository of the site could not be read.")
		case st == nil:
			data["localState"] = "none"
		default:
			data["localState"], data["local"] = "local", localView(st)
			localHead = st.Head
		}
		id, err := IdentityOf(ctx, h.DB(), s)
		if err != nil {
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		data["identity"] = identityView(id, s.Domain)
	}
	data["messageMax"] = gitexec.MaxMessage
	head := ""
	data["canPush"], data["localLinked"] = false, false
	if link != nil {
		data["repository"] = linkView(s, link)
		data["canPush"] = CanPush(h.User(r).Role, link)
		data["localLinked"] = dir != "" && link.Directory == dir
		data["needsPassphrase"] = x.needsPassphrase(ctx, s, link)
		in, err := inspect(ctx, h.Root, s.User, link.Directory, link.Branch)
		if err != nil {
			data["stateError"] = h.Translate(r, "The state of the repository could not be read.")
		} else {
			data["state"] = inspectionView(in)
			head = in.Head
			if prev, _ := PreviousVersion(ctx, h.DB(), s.ID); prev != "" && prev != in.Head {
				data["rollbackTarget"] = short(prev)
			}
		}
	}
	// Historique partagé entre les deux zones de l'onglet (G-422) : opérations du dépôt local
	// (création, commit) à gauche, celles du dépôt distant à droite ; 50 au plus de chaque côté.
	ops, err := Operations(ctx, h.DB(), s.ID, 200)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	var localOps, remoteOps []Operation
	for _, op := range ops {
		switch {
		case LocalOperation(op) && len(localOps) < 50:
			localOps = append(localOps, op)
		case !LocalOperation(op) && len(remoteOps) < 50:
			remoteOps = append(remoteOps, op)
		}
	}
	// Versions restaurables : par le Roll back local pour le dépôt de htdocs/<site> (G-423), par
	// celui du dépôt relié ailleurs sinon.
	remoteKinds := restorable
	if localHead != "" && (link == nil || link.Directory == dir) {
		head, remoteKinds = localHead, localRestorable
	}
	data["localOperations"], data["operations"] = operationsView(localOps, localHead, localRestorable), operationsView(remoteOps, head, remoteKinds)
	list, err := Keys(ctx, h.DB(), s.ID)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	data["keys"] = keysView(list)
	data["keysFull"] = len(list) >= MaxKeys
	data["keyName"] = keys.SuggestName("deploy", s.Domain)
	data["providers"] = providersView()
	data["csrfKeys"] = keysCSRF
	h.RenderSite(w, r, siteTemplate, s, data)
}

type moduleError string

func (e moduleError) Error() string { return string(e) }

const errBadResponse = moduleError("réponse illisible de w3panel-root module git run")

func inspectionView(in *gitexec.Inspection) map[string]any {
	changes := []any{}
	for _, c := range in.Changes {
		changes = append(changes, c)
	}
	files := []any{}
	for _, f := range in.Files {
		files = append(files, map[string]any{"path": f.Path, "added": f.Added, "deleted": f.Deleted, "binary": f.Binary})
	}
	return map[string]any{"exists": in.Exists, "empty": in.Empty, "repo": in.Repo, "gitFile": in.GitFile, "branch": in.Branch,
		"head": in.Head, "short": short(in.Head), "subject": in.Subject, "date": strings.Replace(in.Date, "T", " ", 1), "origin": in.Origin,
		"dirty": in.Dirty, "changes": changes, "tracking": in.Tracking, "trackingShort": short(in.Tracking), "ahead": in.Ahead, "behind": in.Behind,
		"author": in.Author, "body": in.Body, "files": files, "filesCount": in.FilesCount, "filesMore": in.FilesMore || in.FilesCount > len(in.Files),
		"insertions": in.Insertions, "deletions": in.Deletions}
}

// restorable : opérations dont les versions peuvent être restaurées (Roll back depuis
// l'historique ; root vérifie qu'elles appartiennent à la branche suivie).
var restorable = map[string]bool{OpPull: true, OpRollback: true, OpBranch: true, PlanClone: true, PlanAttach: true, PlanInit: true}

// localRestorable : opérations de la zone locale dont les versions peuvent être restaurées
// (Roll back local, G-423) ; un Pull du dépôt de htdocs/<site> aussi (zone distante).
var localRestorable = map[string]bool{OpCommit: true, PlanInit: true, OpLocalRollback: true, OpPull: true, OpPush: true}

// operationsView : historique ; versions avant et après, restaurables si différentes de la
// version actuelle (head).
// LocalOperation : opération du dépôt local (zone de gauche de l'onglet) : commit, création du
// dépôt local (« init » sans dépôt distant ; l'assistant de connexion note aussi « init », avec
// l'URL du dépôt relié).
func LocalOperation(op Operation) bool {
	return op.Kind == OpCommit || op.Kind == OpLocalRollback || (op.Kind == PlanInit && op.URL == "")
}

// operationsView : kinds : opérations dont les versions sont restaurables.
func operationsView(ops []Operation, head string, kinds map[string]bool) []any {
	out := []any{}
	for _, op := range ops {
		ok := op.Result == ResultSuccess && kinds[op.Kind] && head != ""
		version := func(c string) map[string]any {
			return map[string]any{"hash": c, "short": short(c), "restore": ok && c != head && gitexec.ValidCommit(c)}
		}
		out = append(out, map[string]any{"date": op.StartedAt.UTC().Format(store.DateFormat), "user": op.UserName, "provider": op.Provider,
			"url": op.URL, "branch": op.Branch, "kind": op.Kind, "success": op.Result == ResultSuccess,
			"duration": op.Duration.Round(100 * time.Millisecond).String(), "message": op.Message,
			"before": version(op.CommitBefore), "after": version(op.CommitAfter)})
	}
	return out
}
