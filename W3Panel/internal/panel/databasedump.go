package panel

// Colonne « Dump » de la page des bases d'un site (G-464) : télécharger un dump d'une base, et en
// importer un (.sql, .gz ou .zip) dont aucune table n'existe encore. Mêmes droits que la gestion
// des bases ; le travail est fait par internal/backup (page.go).

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"strings"
	"sync"
	"time"

	"w3panel/internal/backup"
	"w3panel/internal/databases"
	"w3panel/internal/i18n"
	"w3panel/internal/session"
	"w3panel/internal/site"
	"w3panel/internal/sqldump"
	"w3panel/internal/web"
)

const (
	databaseDumpCSRF = "database-dump"
	// maxDumpUpload : fichier envoyé au plus, compressé ou non. Au-delà : wpanelctl db:import.
	maxDumpUpload = 1 << 30
	// dumpWorkTimeout : durée de l'import une fois le fichier reçu, ou de la préparation et de
	// l'envoi d'un dump.
	dumpWorkTimeout = time.Hour
	// maxDumpTransfers : téléchargements et imports simultanés sur le serveur ; un seul par compte
	// du panneau.
	maxDumpTransfers = 4
)

// Événements du journal d'audit.
const (
	EventDatabaseDumpDownload = "SITE_DATABASE_DUMP_DOWNLOAD"
	EventDatabaseDumpImport   = "SITE_DATABASE_DUMP_IMPORT"
)

func (p *Panel) registerDatabaseDump(mux *http.ServeMux) {
	mux.HandleFunc("POST /site/{domainName}/database/dump/{databaseName}/download", p.databaseDumpDownload)
	mux.HandleFunc("POST /site/{domainName}/database/dump/{databaseName}/import", p.databaseDumpImport)
}

// isDumpImport : envoi d'un dump ; databaseDumpImport pose sa propre limite de taille.
func isDumpImport(path string) bool {
	parts := strings.Split(path, "/")
	return len(parts) == 7 && parts[1] == "site" && parts[3] == "database" && parts[4] == "dump" && parts[6] == "import"
}

var dumpTransfers = struct {
	sync.Mutex
	active map[int64]bool // comptes du panneau qui ont un transfert en cours
}{active: map[int64]bool{}}

// acquireDump réserve une place ; faux si le compte en a déjà une ou si toutes sont prises.
func acquireDump(user int64) (func(), bool) {
	dumpTransfers.Lock()
	defer dumpTransfers.Unlock()
	if dumpTransfers.active[user] || len(dumpTransfers.active) >= maxDumpTransfers {
		return nil, false
	}
	dumpTransfers.active[user] = true
	return func() {
		dumpTransfers.Lock()
		defer dumpTransfers.Unlock()
		delete(dumpTransfers.active, user)
	}, true
}

// dumpTarget charge le site et la base de l'adresse, qui doit lui appartenir.
func (p *Panel) dumpTarget(w http.ResponseWriter, r *http.Request) (*site.Site, *backup.Target, bool) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return nil, nil, false
	}
	d, err := p.Databases.SiteDatabase(r.Context(), s.ID, "name = ?", r.PathValue("databaseName"))
	if err != nil {
		if !errors.Is(err, databases.ErrNotFound) {
			p.renderInternalError(w, r, err)
		} else {
			http.Redirect(w, r, "/", http.StatusFound)
		}
		return nil, nil, false
	}
	return s, &backup.Target{Database: d.Name, ServerID: d.ServerID, SiteUser: s.User}, true
}

// extendForDump repousse les deux échéances de la connexion. Celle de lecture compte aussi : le
// serveur HTTP lit la connexion pendant la réponse, et une échéance passée annule la requête, donc
// l'import en cours. Marge : l'annulation d'un import en échec.
func extendForDump(rc *http.ResponseController) {
	end := time.Now().Add(dumpWorkTimeout + 20*time.Minute)
	_ = rc.SetReadDeadline(end)
	_ = rc.SetWriteDeadline(end)
}

func (p *Panel) dumps() *backup.Dumps {
	return &backup.Dumps{DB: p.DB, Databases: p.Databases, Run: p.System}
}

// databasesFlash affiche msg sur la page des bases.
func (p *Panel) databasesFlash(w http.ResponseWriter, r *http.Request, s *site.Site, typ, msg string, params map[string]string) {
	cat, _ := i18n.Default()
	session.From(r.Context()).AddFlash(typ, cat.Trans(msg, "messages", Locale(r.Context()), params))
	http.Redirect(w, r, databasesURL(s), http.StatusFound)
}

const msgDumpBusy = "Another dump is already being transferred, please wait for it to finish."

// databaseDumpDownload envoie un dump compressé de la base (POST, jeton « database-dump »).
func (p *Panel) databaseDumpDownload(w http.ResponseWriter, r *http.Request) {
	s, t, ok := p.dumpTarget(w, r)
	if !ok || !p.tokenOK(w, r, databaseDumpCSRF) {
		return
	}
	release, ok := acquireDump(CurrentUser(r.Context()).ID)
	if !ok {
		p.databasesFlash(w, r, s, "danger", msgDumpBusy, nil)
		return
	}
	defer release()
	extendForDump(http.NewResponseController(w))
	ctx, cancel := context.WithTimeout(r.Context(), dumpWorkTimeout)
	defer cancel()
	started := false
	err := p.dumps().Download(ctx, t, func(size int64) io.Writer {
		started = true
		p.audit(r, EventDatabaseDumpDownload, map[string]any{"site": s.DomainName, "database": t.Database})
		h := w.Header()
		h.Set("Content-Type", "application/gzip")
		h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": t.Database + "_" + p.Now().Format("2006-01-02") + ".sql.gz"}))
		h.Set("Content-Length", fmt.Sprint(size))
		h.Set("Cache-Control", "no-store")
		return w
	})
	switch {
	case err == nil:
	case started:
		// En-têtes déjà partis : connexion coupée, pour que le navigateur ne garde pas un dump
		// incomplet comme s'il était entier.
		web.LoggerFrom(r.Context()).Error("dump : envoi interrompu", "base", t.Database, "erreur", err)
		panic(http.ErrAbortHandler)
	default:
		p.actionFailed(r, err)
		http.Redirect(w, r, databasesURL(s), http.StatusFound)
	}
}

// databaseDumpImport reçoit un dump et l'importe (POST multipart lu en flux : jeton
// « database-dump » d'abord, puis le fichier).
func (p *Panel) databaseDumpImport(w http.ResponseWriter, r *http.Request) {
	rc := http.NewResponseController(w)
	end := time.Now().Add(fileManagerTransferTimeout)
	_ = rc.SetWriteDeadline(end.Add(time.Minute))
	r.Body = http.MaxBytesReader(w, &idleReader{r: r.Body, rc: rc, idle: fileManagerIdleTimeout, end: end}, maxDumpUpload+(64<<10))
	s, t, ok := p.dumpTarget(w, r)
	if !ok {
		return
	}
	mr, err := r.MultipartReader()
	if err != nil {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	token, err := mr.NextPart()
	if err == nil && token.FormName() == "_token" {
		b, _ := io.ReadAll(io.LimitReader(token, 1024))
		ok = session.From(r.Context()).ValidCSRF(databaseDumpCSRF, string(b))
	} else {
		ok = false
	}
	if !ok {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	// Fichier refusé en route : le reste est lu et jeté, sinon le navigateur, coupé en plein
	// envoi, n'afficherait pas le message.
	refuse := func(typ, msg string, params map[string]string) {
		_, _ = io.Copy(io.Discard, r.Body)
		p.databasesFlash(w, r, s, typ, msg, params)
	}
	release, ok := acquireDump(CurrentUser(r.Context()).ID)
	if !ok {
		refuse("danger", msgDumpBusy, nil)
		return
	}
	defer release()
	var file *multipart.Part
	if file, err = mr.NextPart(); err != nil || file.FormName() != "dump" || backup.DumpFormat(file.FileName()) == "" {
		refuse("danger", "Choose a .sql, .gz or .zip file.", nil)
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), end.Add(dumpWorkTimeout))
	defer cancel()
	err = p.dumps().Upload(ctx, s.ID, t, backup.DumpFormat(file.FileName()), file, func() {
		extendForDump(rc)
	})
	data := map[string]any{"site": s.DomainName, "database": t.Database, "file": file.FileName()}
	if err == nil {
		p.audit(r, EventDatabaseDumpImport, data)
		p.databasesFlash(w, r, s, "success", "The dump has been imported into the database %database%.", map[string]string{"%database%": t.Database})
		return
	}
	web.LoggerFrom(r.Context()).Warn("dump : import refusé ou en échec", "base", t.Database, "erreur", err)
	var failed backup.ErrDumpFailed
	if errors.As(err, &failed) {
		data["failed"], data["undone"], data["backup"] = true, failed.Undo == nil, failed.Backup
		p.audit(r, EventDatabaseDumpImport, data)
	}
	msg, params := dumpFailure(err)
	if msg == "" {
		_, _ = io.Copy(io.Discard, r.Body)
		p.actionFailed(r, err)
		http.Redirect(w, r, databasesURL(s), http.StatusFound)
		return
	}
	refuse("danger", msg, params)
}

// maxNamesShown : objets cités dans le refus d'un dump.
const maxNamesShown = 10

// dumpFailure : message d'un dump refusé ou d'un import en échec ; "" pour une autre erreur.
func dumpFailure(err error) (string, map[string]string) {
	var exists backup.ErrDumpExists
	var failed backup.ErrDumpFailed
	var forbidden *sqldump.ForbiddenError
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &exists):
		names := exists.Names
		more := ""
		if len(names) > maxNamesShown {
			more = fmt.Sprintf("… (+%d)", len(names)-maxNamesShown)
			names = names[:maxNamesShown]
		}
		return "Nothing was imported: the database already contains %names%.", map[string]string{"%names%": strings.Join(names, ", ") + more}
	case errors.As(err, &failed):
		if failed.Undo != nil {
			return "The import failed, and part of what it created could not be removed: %errorMessage%", map[string]string{"%errorMessage%": failed.Error()}
		}
		return "The import failed, and everything it had created was removed: %errorMessage%", map[string]string{"%errorMessage%": failed.Error()}
	case errors.As(err, &forbidden):
		return "Nothing was imported: this dump contains a statement that is not allowed here: %statement%", map[string]string{"%statement%": forbidden.Statement}
	case errors.As(err, &tooLarge):
		return "The file is too large: %size% at most.", map[string]string{"%size%": humanBytes(maxDumpUpload)}
	case errors.Is(err, backup.ErrDumpTooLarge):
		return "The file is too large: %size% at most.", map[string]string{"%size%": humanBytes(backup.MaxDumpSQL)}
	case errors.Is(err, backup.ErrDumpArchive):
		return "Nothing was imported: the .zip archive must contain exactly one .sql file.", nil
	case errors.Is(err, backup.ErrDumpUnreadable):
		return "Nothing was imported: this file could not be read. It is damaged, protected by a password or not in the format of its name.", nil
	case errors.Is(err, backup.ErrDumpEmpty):
		return "Nothing was imported: this dump creates no table.", nil
	case errors.Is(err, backup.ErrDumpBackup):
		return "Nothing was imported: the backup of the database failed.", nil
	}
	return "", nil
}
