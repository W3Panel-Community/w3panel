package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"w3panel/internal/antivirus"
	"w3panel/internal/filemanager"
	"w3panel/internal/session"
	"w3panel/internal/site"
)

// Gestionnaire de fichiers (lot G19) : page du site (wpanel_site_file_manager), qui contient
// l'application (composant web/src/filemanager.js, F7), et API JSON
// (/site/<domaine>/file-manager/backend/<action>), même contrat de requête et de réponse que
// le PHP.
//
// Identité et droits (corrigés par rapport au PHP) : l'utilisateur est celui de la session
// du panneau ; le site est dans le chemin de chaque appel à l'API (G-273, LP-AUDIT-179 c :
// mémorisé en session, le dernier site ouvert recevait les actions d'un autre onglet) ; chaque
// appel recharge le site et revérifie l'accès ; toute action POST exige l'en-tête
// X-CSRF-Token (jeton « file-manager ») ; les opérations s'exécutent sous l'utilisateur du
// site (internal/filemanager). Le PHP lisait le fichier de session depuis un pool
// PHP-FPM root, sans vérifier ni l'authentification ni les droits.

const (
	fileManagerTokenID         = "file-manager"
	fileManagerTransferTimeout = time.Hour // délai des transferts (max_execution_time=3600 du PHP)
	// fileManagerIdleTimeout : un envoi qui ne reçoit plus rien pendant ce délai est abandonné
	// et libère sa place (G-206, AG-09 : un envoi lent gardait une place jusqu'à une heure).
	fileManagerIdleTimeout = 2 * time.Minute
)

// openedSite est le site visé par un appel à l'API du gestionnaire de fichiers.
type openedSite struct {
	SiteID int64
	Domain string
	User   string
}

// fileManagerBackendPath : préfixe de l'API du gestionnaire de fichiers d'un site.
func fileManagerBackendPath(domain string) string {
	return "/site/" + domain + "/file-manager/backend/"
}

// isFileManagerBackend : chemin d'un appel à l'API du gestionnaire de fichiers (corps relayé
// tel quel, sans limite de taille du panneau).
func isFileManagerBackend(path string) bool {
	rest, ok := strings.CutPrefix(path, "/site/")
	if !ok {
		return false
	}
	_, after, ok := strings.Cut(rest, "/")
	return ok && strings.HasPrefix(after, "file-manager/backend/")
}

// registerFileManagerPages déclare la page du gestionnaire de fichiers et son API.
func (p *Panel) registerFileManagerPages(mux *http.ServeMux) {
	mux.HandleFunc("GET /site/{domainName}/file-manager", p.fileManagerPage)
	mux.HandleFunc("GET /site/{domainName}/file-manager/permissions", p.siteConversionPage)
	mux.HandleFunc("POST /site/{domainName}/file-manager/permissions", p.siteConversionPage)
	mux.HandleFunc("POST /site/{domainName}/file-manager/backend/upload", p.fileManagerUpload)
	mux.HandleFunc("GET /site/{domainName}/file-manager/backend/{action}", p.fileManagerGet)
	mux.HandleFunc("POST /site/{domainName}/file-manager/backend/{action}", p.fileManagerPost)
}

// fileManager renvoie le service du gestionnaire de fichiers.
func (p *Panel) fileManager() *filemanager.Manager {
	sc := p.UploadScanner
	if sc == nil && p.System != nil {
		sc = &antivirus.UploadScanner{Run: p.System, Log: p.Log}
	}
	return &filemanager.Manager{Run: p.System, MaxTransfer: p.FileManagerMaxBytes, Log: p.Log, Scanner: sc}
}

// fileManagerPage : page du gestionnaire de fichiers d'un site ; l'application est dans la
// page (plus de cadre ni de Webix, F7) et appelle l'API du site affiché.
func (p *Panel) fileManagerPage(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	sess := session.From(r.Context())
	// Ancien site mémorisé (avant G-273) : plus lu.
	if _, ok := sess.Values["file_manager"]; ok {
		delete(sess.Values, "file_manager")
		sess.MarkDirty()
	}
	// Données du composant (F7, web/src/filemanager.js) : point d'API, jeton
	// des actions (X-CSRF-Token) et taille maximale d'un envoi.
	p.render(w, r, "Frontend/Site/file-manager.html.twig", map[string]any{"site": siteMap(s, nil), "formErrors": []string{}, "siteModel": p.siteModelView(r, s),
		"fileManager": map[string]any{"backend": fileManagerBackendPath(s.DomainName), "token": sess.CSRFToken(fileManagerTokenID), "maxBytes": p.fileManagerTransferLimit()}})
}

// writeFileManagerJSON écrit une réponse JSON du gestionnaire de fichiers (jamais en cache).
func writeFileManagerJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeFileManagerFailure écrit une erreur du gestionnaire de fichiers (« invalid », « error »).
func writeFileManagerFailure(w http.ResponseWriter, status int, msg string) {
	writeFileManagerJSON(w, status, map[string]any{"invalid": true, "error": msg})
}

// writeFileManagerError traduit une erreur du gestionnaire de fichiers en code HTTP et message.
func writeFileManagerError(w http.ResponseWriter, err error) {
	var fe filemanager.Error
	if !errors.As(err, &fe) {
		writeFileManagerFailure(w, http.StatusInternalServerError, filemanager.ErrFailed.Error())
		return
	}
	status := http.StatusInternalServerError
	switch fe {
	case filemanager.ErrInvalidPath, filemanager.ErrInvalidName, filemanager.ErrInvalidMode, filemanager.ErrUnsupportedArchive:
		status = http.StatusBadRequest
	case filemanager.ErrNotFound:
		status = http.StatusNotFound
	case filemanager.ErrAlreadyExists:
		status = http.StatusConflict
	case filemanager.ErrTooLarge, filemanager.ErrTooLargeForEditor:
		status = http.StatusRequestEntityTooLarge
	case filemanager.ErrTooManyFiles:
		status = http.StatusUnprocessableEntity
	case filemanager.ErrNotUTF8:
		status = http.StatusUnsupportedMediaType
	}
	writeFileManagerFailure(w, status, fe.Error())
}

// webAccessReapply repose les ACL de nginx sur le site ouvert, après une opération réussie qui a
// pu amener des fichiers sans elles (internal/webaccess ; sans effet si nginx lit encore le
// site par son groupe). Un échec est inscrit au journal : l'opération demandée a réussi, et la
// tâche de nuit repassera.
func (p *Panel) webAccessReapply(ctx context.Context, o *openedSite, opErr error) {
	if opErr != nil || o == nil {
		return
	}
	st, err := site.Repo{DB: p.DB}.ByID(ctx, o.SiteID)
	if err == nil && st != nil {
		err = p.webAccessService().Reapply(ctx, st)
	}
	if err != nil && p.Log != nil {
		p.Log.Warn("accès de nginx non reposé après une opération du gestionnaire de fichiers", "site", o.Domain, "erreur", err)
	}
}

// opened : site du chemin et racine autorisée, après vérification de l'accès ; sinon répond
// (403 ou 500) et renvoie false.
func (p *Panel) opened(w http.ResponseWriter, r *http.Request) (*openedSite, filemanager.Jail, bool) {
	repo := site.Repo{DB: p.DB}
	s, err := repo.ByDomain(r.Context(), r.PathValue("domainName"))
	allowed := false
	if err == nil && s != nil {
		allowed, err = repo.CanAccess(r.Context(), CurrentUser(r.Context()), s)
	}
	if err != nil {
		writeFileManagerFailure(w, http.StatusInternalServerError, filemanager.ErrFailed.Error())
		return nil, filemanager.Jail{}, false
	}
	if !allowed {
		// Site inconnu ou d'un autre : même réponse.
		writeFileManagerFailure(w, http.StatusForbidden, "Access denied.")
		return nil, filemanager.Jail{}, false
	}
	j, err := filemanager.NewJail(s.User)
	if err != nil {
		writeFileManagerFailure(w, http.StatusForbidden, "Access denied.")
		return nil, filemanager.Jail{}, false
	}
	return &openedSite{SiteID: s.ID, Domain: s.DomainName, User: s.User}, j, true
}

// longOperationTimeout : délai d'écriture des opérations longues du panneau (création de
// site, WordPress, changement de version de Node.js) : leurs commandes durent jusqu'à
// 6 minutes, au-delà du délai d'écriture général de 90 s (audit AM-6).
const longOperationTimeout = 15 * time.Minute

// extendForLongOperation allonge le délai d'écriture de la réponse d'une opération longue :
// sinon la connexion était coupée alors que l'opération continuait.
func extendForLongOperation(w http.ResponseWriter) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(longOperationTimeout))
}

// extendDeadlines allonge les délais de lecture et d'écriture de la requête (gros transferts).
func extendDeadlines(w http.ResponseWriter) {
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(fileManagerTransferTimeout))
	_ = rc.SetWriteDeadline(time.Now().Add(fileManagerTransferTimeout + time.Minute))
}

// fileManagerGet : actions de lecture folders, files, text (contenu en texte brut) et direct
// (téléchargement ou affichage). text et direct prennent une place de transfert.
func (p *Panel) fileManagerGet(w http.ResponseWriter, r *http.Request) {
	_, j, ok := p.opened(w, r)
	if !ok {
		return
	}
	extendDeadlines(w)
	q := r.URL.Query()
	id := q.Get("id")
	if id == "" {
		id = "/"
	}
	fm := p.fileManager()
	if a := r.PathValue("action"); a == "text" || a == "direct" {
		release, ok := acquireTransfer(w, r)
		if !ok {
			return
		}
		defer release()
	}
	switch r.PathValue("action") {
	case "folders":
		list, err := fm.Folders(r.Context(), j, id)
		if err != nil {
			writeFileManagerError(w, err)
			return
		}
		writeFileManagerJSON(w, http.StatusOK, list)
	case "files":
		list, err := fm.Files(r.Context(), j, id, q.Get("search"))
		if err != nil {
			writeFileManagerError(w, err)
			return
		}
		writeFileManagerJSON(w, http.StatusOK, list)
	case "text":
		fm.MaxTransfer = p.fileManagerEditorLimit()
		c, err := fm.Read(r.Context(), j, id)
		if err != nil {
			writeFileManagerError(w, editorError(err))
			return
		}
		// Contenu renvoyé tel quel, ou refusé : l'éditeur ne connaît que l'UTF-8. Les octets
		// invalides étaient remplacés par « � », et l'enregistrement écrivait ces remplacements à la
		// place des accents d'un fichier ISO-8859-1 (ARC2-067).
		if !utf8.Valid(c.Data) {
			writeFileManagerError(w, filemanager.ErrNotUTF8)
			return
		}
		// Le PHP renvoyait le contenu en text/html sur l'origine du panneau.
		h := w.Header()
		h.Set("Content-Type", "text/plain; charset=utf-8")
		h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
		h.Set("Cache-Control", "no-store")
		_, _ = w.Write(c.Data)
	case "direct":
		c, err := fm.Read(r.Context(), j, id)
		if err != nil {
			writeFileManagerError(w, err)
			return
		}
		ct, inlineSafe := filemanager.DownloadType(c.Name)
		_, download := q["download"]
		h := w.Header()
		h.Set("Content-Type", ct)
		h.Set("Content-Disposition", filemanager.ContentDisposition(c.Name, inlineSafe && !download))
		h.Set("Content-Security-Policy", "default-src 'none'; img-src 'self'; sandbox")
		h.Set("Cache-Control", "no-store")
		_, _ = w.Write(c.Data)
	default:
		writeFileManagerFailure(w, http.StatusNotFound, "Unknown action.")
	}
}

// validFileManagerToken contrôle l'en-tête X-CSRF-Token d'une action ; sinon répond 403.
func (p *Panel) validFileManagerToken(w http.ResponseWriter, r *http.Request) bool {
	if session.From(r.Context()).ValidCSRF(fileManagerTokenID, r.Header.Get("X-CSRF-Token")) {
		return true
	}
	writeFileManagerFailure(w, http.StatusForbidden, "Access denied.")
	return false
}

// logFileManagerAction journalise une action du gestionnaire de fichiers (utilisateur, site, cible).
func (p *Panel) logFileManagerAction(r *http.Request, o *openedSite, action, id string) {
	u := CurrentUser(r.Context())
	name := ""
	if u != nil {
		name = u.UserName
	}
	p.Log.Info("gestionnaire de fichiers", "utilisateur", name, "site", o.Domain, "action", action, "id", id)
}

// compressIDs lit le champ files de compress : liste JSON de chaînes (interface actuelle) ou
// [{id, …}] (ancienne interface Webix) ; nil si la liste est vide ou mal formée.
func compressIDs(files string) []string {
	var list []any
	if json.Unmarshal([]byte(files), &list) != nil || len(list) == 0 {
		return nil
	}
	var ids []string
	for _, v := range list {
		switch x := v.(type) {
		case string:
			ids = append(ids, x)
		case map[string]any:
			if id, ok := x["id"].(string); ok {
				ids = append(ids, id)
			}
		}
	}
	if len(ids) != len(list) {
		return nil
	}
	return ids
}

// fileManagerPost : text, rename, delete, makefile, makedir, copy, move, permissions,
// extract, compress (formulaire application/x-www-form-urlencoded).
func (p *Panel) fileManagerPost(w http.ResponseWriter, r *http.Request) {
	o, j, ok := p.opened(w, r)
	if !ok || !p.validFileManagerToken(w, r) {
		return
	}
	extendDeadlines(w)
	// Corps lu en mémoire par ParseForm. Enregistrement d'un fichier : contenu encodé dans le
	// formulaire, jusqu'à trois fois sa taille, deux transferts à la fois au plus ; taille bornée
	// par celle de l'éditeur (PERF-01, G-369 : la limite des transferts, 512 Mio par défaut,
	// laissait passer 1,5 Gio). Autres actions (noms, chemins, liste de fichiers à compresser) :
	// fileManagerFormLimit (SEC-03 de l'audit du 3 déc. 2026 : 1,5 Gio acceptés pour un
	// « rename », sans limite de concurrence).
	limit := int64(fileManagerFormLimit)
	tooLarge := filemanager.ErrTooLarge
	if r.PathValue("action") == "text" {
		release, ok := acquireTransfer(w, r)
		if !ok {
			return
		}
		defer release()
		limit = 3*int64(p.fileManagerEditorLimit()) + (1 << 20)
		tooLarge = filemanager.ErrTooLargeForEditor
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	if err := r.ParseForm(); err != nil {
		writeFileManagerError(w, tooLarge)
		return
	}
	field := func(names ...string) ([]string, bool) {
		var out []string
		for _, n := range names {
			v, ok := r.PostForm[n]
			if !ok {
				return nil, false
			}
			out = append(out, v[0])
		}
		return out, true
	}
	missing := func() { writeFileManagerFailure(w, http.StatusBadRequest, "Missing parameters.") }
	action := r.PathValue("action")
	p.logFileManagerAction(r, o, action, r.PostFormValue("id"))
	fm := p.fileManager()
	ctx := r.Context()
	reply := func(v any, err error) {
		if err != nil {
			writeFileManagerError(w, err)
			return
		}
		writeFileManagerJSON(w, http.StatusOK, v)
	}
	switch action {
	case "text":
		f, ok := field("id", "content")
		if !ok {
			missing()
			return
		}
		fm.MaxTransfer = p.fileManagerEditorLimit()
		entry, err := fm.Write(ctx, j, f[0], []byte(f[1]))
		reply(entry, editorError(err))
	case "rename":
		f, ok := field("id", "name")
		if !ok {
			missing()
			return
		}
		reply(fm.Rename(ctx, j, f[0], f[1]))
	case "delete":
		f, ok := field("id")
		if !ok {
			missing()
			return
		}
		reply(fm.Delete(ctx, j, f[0]))
	case "makefile", "makedir":
		f, ok := field("id", "name")
		if !ok {
			missing()
			return
		}
		if action == "makefile" {
			reply(fm.MakeFile(ctx, j, f[0], f[1]))
		} else {
			reply(fm.MakeDir(ctx, j, f[0], f[1]))
		}
	case "copy", "move":
		f, ok := field("id", "to")
		if !ok {
			missing()
			return
		}
		// Un élément copié ou déplacé garde l'ACL de son dossier d'origine : amené dans la
		// racine web depuis ailleurs, il n'a pas l'entrée de nginx et ne serait pas servi.
		if action == "copy" {
			e, err := fm.Copy(ctx, j, f[0], f[1])
			p.webAccessReapply(ctx, o, err)
			reply(e, err)
		} else {
			e, err := fm.Move(ctx, j, f[0], f[1])
			p.webAccessReapply(ctx, o, err)
			reply(e, err)
		}
	case "permissions":
		f, ok := field("id", "permissions")
		if !ok {
			missing()
			return
		}
		// Plafond 640 et 750 (règle de l'utilisateur du 25 nov. 2026) : un mode plus large (644,
		// 755) est ramené tout de suite pour un site converti ; un mode plus strict (600, 400,
		// 700) est gardé. Un site encore dans le modèle d'avant n'est pas touché.
		res, err := fm.Permissions(ctx, j, f[0], f[1])
		p.webAccessReapply(ctx, o, err)
		reply(res, err)
	case "extract", "compress":
		// Contrat de l'ancienne interface Webix, gardé : erreur renvoyée en 200 dans « error ».
		var path string
		var err error
		if action == "extract" {
			f, ok := field("id", "destinationDirectoryName")
			if !ok {
				missing()
				return
			}
			path, err = fm.Extract(ctx, j, f[0], f[1])
		} else {
			f, ok := field("files", "target")
			if !ok {
				missing()
				return
			}
			ids := compressIDs(f[0])
			if ids == nil {
				writeFileManagerJSON(w, http.StatusOK, map[string]string{"error": filemanager.ErrInvalidPath.Error()})
				return
			}
			path, err = fm.Compress(ctx, j, ids, f[1])
		}
		if err != nil {
			var fe filemanager.Error
			if !errors.As(err, &fe) {
				fe = filemanager.ErrFailed
			}
			writeFileManagerJSON(w, http.StatusOK, map[string]string{"error": fe.Error()})
			return
		}
		writeFileManagerJSON(w, http.StatusOK, map[string]string{"path": path})
	default:
		writeFileManagerFailure(w, http.StatusNotFound, "Unknown action.")
	}
}

// fileManagerTransferLimit renvoie la taille maximale d'un transfert (réglage ou valeur par défaut).
func (p *Panel) fileManagerTransferLimit() int {
	if p.FileManagerMaxBytes > 0 {
		return p.FileManagerMaxBytes
	}
	return filemanager.DefaultMaxTransfer
}

// fileManagerEditorLimit renvoie la taille maximale d'un fichier ouvert ou enregistré par
// l'éditeur de texte : filemanager.MaxEditorBytes, ou la limite des transferts si elle est plus
// petite (PERF-01, G-369). Téléchargements et envois gardent la limite des transferts.
func (p *Panel) fileManagerEditorLimit() int {
	return min(p.fileManagerTransferLimit(), filemanager.MaxEditorBytes)
}

// editorError remplace ErrTooLarge par le message propre à l'éditeur, qui renvoie au
// téléchargement.
func editorError(err error) error {
	if errors.Is(err, filemanager.ErrTooLarge) {
		return filemanager.ErrTooLargeForEditor
	}
	return err
}

// fileManagerUpload : POST /site/<domaine>/file-manager/backend/upload?id=<dossier> (champs upload et
// upload_fullpath, multipart lu en flux sans fichier temporaire).
func (p *Panel) fileManagerUpload(w http.ResponseWriter, r *http.Request) {
	o, j, ok := p.opened(w, r)
	if !ok || !p.validFileManagerToken(w, r) {
		return
	}
	extendDeadlines(w)
	release, ok := acquireTransfer(w, r)
	if !ok {
		return
	}
	defer release()
	fm := p.fileManager()
	max := p.fileManagerTransferLimit()
	r.Body = http.MaxBytesReader(w, &idleReader{r: r.Body, rc: http.NewResponseController(w), idle: fileManagerIdleTimeout,
		end: time.Now().Add(fileManagerTransferTimeout)}, int64(max)+(1<<20))
	mr, err := r.MultipartReader()
	if err != nil {
		writeFileManagerFailure(w, http.StatusBadRequest, "Missing parameters.")
		return
	}
	var data []byte
	var haveFile bool
	var fullpath, filename string
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			writeFileManagerError(w, filemanager.ErrTooLarge)
			return
		}
		switch part.FormName() {
		case "upload":
			filename = part.FileName()
			data, err = io.ReadAll(io.LimitReader(part, int64(max)+1))
			if err != nil {
				writeFileManagerError(w, filemanager.ErrTooLarge)
				return
			}
			if len(data) > max {
				writeFileManagerError(w, filemanager.ErrTooLarge)
				return
			}
			haveFile = true
		case "upload_fullpath":
			b, _ := io.ReadAll(io.LimitReader(part, 8192))
			fullpath = string(b)
		}
		part.Close()
	}
	if fullpath == "" {
		fullpath = filename
	}
	id := r.URL.Query().Get("id")
	if !haveFile || fullpath == "" || id == "" {
		writeFileManagerFailure(w, http.StatusBadRequest, "Missing parameters.")
		return
	}
	p.logFileManagerAction(r, o, "upload", id)
	e, err := fm.Upload(r.Context(), j, id, fullpath, data)
	var infected *filemanager.InfectedError
	if errors.As(err, &infected) {
		// Antivirus (G-223) : rien n'a été écrit ; signature dans le message et l'audit.
		path := strings.TrimSuffix(id, "/") + "/" + fullpath
		p.Log.Warn("antivirus : envoi refusé", "site", o.Domain, "chemin", path, "signature", infected.Signature)
		p.audit(r, antivirus.EventUploadBlocked, map[string]any{"domainName": o.Domain, "path": path, "signature": infected.Signature})
		writeFileManagerFailure(w, http.StatusUnprocessableEntity, fmt.Sprintf("The antivirus detected a threat in this file (%s): it was not saved.", infected.Signature))
		return
	}
	if err != nil {
		writeFileManagerError(w, err)
		return
	}
	b, _ := json.Marshal(e)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	m["uid"] = filemanager.HTMLEscape(id)
	writeFileManagerJSON(w, http.StatusOK, m)
}

// fileManagerFormLimit : corps des actions du gestionnaire autres que l'enregistrement d'un
// fichier (256 Kio : quelques milliers de chemins dans la liste d'une compression).
const fileManagerFormLimit = 256 << 10

// fileManagerSlots : transferts simultanés du gestionnaire de fichiers (lecture, envoi,
// enregistrement). Chaque transfert passe en mémoire, jusqu'à environ 4 fois la taille du
// fichier : sans borne, quelques transferts parallèles faisaient tuer le panneau par manque
// de mémoire (audit AM-7).
var fileManagerSlots = make(chan struct{}, 2)

// fileManagerSlotWait : attente maximale d'une place de transfert.
const fileManagerSlotWait = time.Minute

// fileManagerUsers : comptes du panneau qui ont un transfert en cours (G-206, AG-09 : une place
// par compte ; deux envois lents d'un même compte prenaient les deux places du serveur).
var fileManagerUsers = struct {
	sync.Mutex
	active map[int64]bool
}{active: map[int64]bool{}}

// acquireTransfer réserve une place de transfert : une seule par compte (429 si le compte en a
// déjà une), puis une des places du serveur ; sans place après fileManagerSlotWait, répond 503.
// Renvoie la fonction qui libère la place.
func acquireTransfer(w http.ResponseWriter, r *http.Request) (func(), bool) {
	var uid int64
	if u := CurrentUser(r.Context()); u != nil {
		uid = u.ID
	}
	if uid != 0 {
		fileManagerUsers.Lock()
		busy := fileManagerUsers.active[uid]
		if !busy {
			fileManagerUsers.active[uid] = true
		}
		fileManagerUsers.Unlock()
		if busy {
			writeFileManagerFailure(w, http.StatusTooManyRequests, "A file transfer of your account is already in progress, please wait for it to finish.")
			return nil, false
		}
	}
	releaseUser := func() {
		if uid != 0 {
			fileManagerUsers.Lock()
			delete(fileManagerUsers.active, uid)
			fileManagerUsers.Unlock()
		}
	}
	timer := time.NewTimer(fileManagerSlotWait)
	defer timer.Stop()
	select {
	case fileManagerSlots <- struct{}{}:
		return func() { <-fileManagerSlots; releaseUser() }, true
	case <-r.Context().Done():
		releaseUser()
		return nil, false
	case <-timer.C:
		releaseUser()
		writeFileManagerFailure(w, http.StatusServiceUnavailable, "Too many file transfers in progress, please try again.")
		return nil, false
	}
}

// idleReader : corps d'un envoi dont chaque lecture repousse l'échéance de lecture de la
// connexion à idle plus tard (sans dépasser end) : un envoi qui ne reçoit plus rien est abandonné
// au bout de idle, un envoi actif dispose de tout le délai des transferts (G-206).
type idleReader struct {
	r    io.ReadCloser
	rc   *http.ResponseController
	idle time.Duration
	end  time.Time
}

// Read repousse l'échéance puis lit.
func (i *idleReader) Read(p []byte) (int, error) {
	d := time.Now().Add(i.idle)
	if d.After(i.end) {
		d = i.end
	}
	_ = i.rc.SetReadDeadline(d)
	return i.r.Read(p)
}

// Close ferme le corps.
func (i *idleReader) Close() error { return i.r.Close() }
