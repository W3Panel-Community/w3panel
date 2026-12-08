package panel

import (
	"errors"
	"net/http"
	"slices"

	"w3panel/internal/phpversions"
	"w3panel/internal/session"
	"w3panel/internal/web"
)

// Versions de PHP de la machine (G-056) : onglet « PHP » des réglages d'administration.
// Installation et retrait lancés en tâche de fond par w3panel-php ; la page suit l'état de
// l'opération (GET /admin/php-versions/status) et se recharge à la fin.
func (p *Panel) registerAdminPHPVersionPages(mux *http.ServeMux) {
	if p.PHPVersions == nil {
		p.PHPVersions = &phpversions.Service{Run: p.System, DB: p.DB, PHPDir: p.PHPDir}
	}
	mux.HandleFunc("GET /admin/php-versions", p.adminPHPVersions)
	mux.HandleFunc("GET /admin/php-versions/status", p.adminPHPVersionStatus)
	mux.HandleFunc("POST /admin/php-versions/offer/{version}", p.adminPHPVersionOffer)
	// Extensions interdites (G-090) ; motifs plus précis que /{action}/{version}.
	mux.HandleFunc("POST /admin/php-versions/extensions/forbid", p.adminPHPExtensionForbid)
	mux.HandleFunc("POST /admin/php-versions/extensions/allow", p.adminPHPExtensionAllow)
	mux.HandleFunc("POST /admin/php-versions/{action}/{version}", p.adminPHPVersionAction)
	// Extensions d'une version (G-292) : catalogue en JSON pour la fenêtre « Extensions »,
	// installation et retrait d'un paquet (tâche de fond), désactivation et réactivation d'un
	// module pour PHP-FPM de cette version.
	mux.HandleFunc("GET /admin/php-versions/{version}/extensions", p.adminPHPVersionExtensions)
	mux.HandleFunc("POST /admin/php-versions/{version}/extensions/{action}", p.adminPHPVersionExtensionAction)
}

// adminPHPVersionOffer : propose (offered=1) ou non (offered=0) une version installée à la
// création des sites (G-059). Appel par la page : JSON ; sinon message et retour à la page.
func (p *Panel) adminPHPVersionOffer(w http.ResponseWriter, r *http.Request) {
	s := session.From(r.Context())
	if !s.ValidCSRF("php-version", r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	version, raw := r.PathValue("version"), r.PostFormValue("offered")
	if raw != "0" && raw != "1" {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	offered := raw == "1"
	err := p.PHPVersions.SetOffered(r.Context(), version, offered)
	if err == nil {
		p.audit(r, phpversions.EventOffer, map[string]any{"version": version, "offered": offered})
	}
	tr := p.translator(r)
	if r.Header.Get("X-Requested-With") == "XMLHttpRequest" {
		switch {
		case err == nil:
			writeJSON(w, map[string]any{"ok": true, "offered": offered})
		case isPHPVersionRefusal(err):
			writeJSONStatus(w, http.StatusConflict, map[string]any{"ok": false, "message": tr(err.Error())})
		default:
			web.LoggerFrom(r.Context()).Error("version de PHP proposée", "version", version, "erreur", err)
			writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false, "message": err.Error()})
		}
		return
	}
	switch {
	case err == nil:
	case isPHPVersionRefusal(err):
		s.AddFlash("danger", tr(err.Error()))
	default:
		p.actionFailed(r, err)
	}
	// Sans JavaScript : retour à Paramètres > PHP, seule page de la case (G-097).
	http.Redirect(w, r, "/admin/php-versions", http.StatusFound)
}

// adminPHPVersions : versions prises en charge ou installées, leur état (installée, proposée,
// sites qui l'utilisent) et la dernière opération.
func (p *Panel) adminPHPVersions(w http.ResponseWriter, r *http.Request) {
	versions, err := p.PHPVersions.Versions(r.Context())
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	job, err := p.PHPVersions.Status(r.Context())
	if err != nil {
		web.LoggerFrom(r.Context()).Error("état des versions de PHP", "erreur", err)
	}
	list := make([]any, 0, len(versions))
	for _, v := range versions {
		list = append(list, map[string]any{"version": v.Version, "installed": v.Installed, "offered": v.Offered, "sites": v.Sites})
	}
	forbidden, err := p.PHPVersions.ForbiddenExtensions()
	if err != nil {
		web.LoggerFrom(r.Context()).Error("extensions PHP interdites", "erreur", err)
		forbidden = []string{}
	}
	available := []string{}
	for _, e := range p.PHPVersions.AvailableExtensions() {
		if !slices.Contains(forbidden, e) {
			available = append(available, e)
		}
	}
	p.render(w, r, "Admin/Settings/php-versions.html.twig", map[string]any{"versions": list, "job": jobMap(job),
		"forbiddenExtensions": forbidden, "availableExtensions": available, "protectedExtensions": phpversions.ProtectedExtensions})
}

// jobMap : opération de fond (versions de PHP, installation de PostgreSQL) pour les gabarits
// et le JSON.
func jobMap(j phpversions.Job) map[string]any {
	return map[string]any{"action": j.Action, "version": j.Version, "package": j.Package, "status": j.Status, "running": j.Running(),
		"message": j.Message, "log": j.Log, "started": j.Started, "finished": j.Finished}
}

// adminPHPVersionStatus : état de la dernière opération, en JSON (suivi par la page).
func (p *Panel) adminPHPVersionStatus(w http.ResponseWriter, r *http.Request) {
	job, err := p.PHPVersions.Status(r.Context())
	if err != nil {
		web.LoggerFrom(r.Context()).Error("état des versions de PHP", "erreur", err)
		writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false})
		return
	}
	writeJSON(w, map[string]any{"ok": true, "job": jobMap(job)})
}

// adminPHPVersionAction : install ou remove (jeton « php-version » dans le corps). Appel par la
// page (X-Requested-With) : JSON ; sinon message et retour à la page.
func (p *Panel) adminPHPVersionAction(w http.ResponseWriter, r *http.Request) {
	s := session.From(r.Context())
	xhr := r.Header.Get("X-Requested-With") == "XMLHttpRequest"
	if !s.ValidCSRF("php-version", r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	action, version := r.PathValue("action"), r.PathValue("version")
	if action != "install" && action != "remove" {
		http.NotFound(w, r)
		return
	}
	err := p.PHPVersions.Start(r.Context(), action, version)
	tr := p.translator(r)
	if err == nil {
		event := phpversions.EventInstall
		if action == "remove" {
			event = phpversions.EventRemove
		}
		p.audit(r, event, map[string]any{"version": version})
	}
	if xhr {
		switch {
		case err == nil:
			writeJSON(w, map[string]any{"ok": true})
		case isPHPVersionRefusal(err):
			writeJSONStatus(w, http.StatusConflict, map[string]any{"ok": false, "message": tr(err.Error())})
		default:
			web.LoggerFrom(r.Context()).Error("version de PHP", "action", action, "version", version, "erreur", err)
			writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false, "message": err.Error()})
		}
		return
	}
	switch {
	case err == nil:
	case isPHPVersionRefusal(err):
		s.AddFlash("danger", tr(err.Error()))
	default:
		p.actionFailed(r, err)
	}
	http.Redirect(w, r, "/admin/php-versions", http.StatusFound)
}

// isPHPVersionRefusal : refus attendu (version, état, sites, opération en cours), pas une panne.
func isPHPVersionRefusal(err error) bool {
	for _, e := range []error{phpversions.ErrUnsupported, phpversions.ErrInstalled, phpversions.ErrNotInstalled, phpversions.ErrUsed, phpversions.ErrLast, phpversions.ErrBusy, phpversions.ErrLastOffered} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// adminPHPExtensionForbid et adminPHPExtensionAllow : ajout ou retrait d'une extension
// interdite (G-090), appliqué aussitôt à PHP-FPM des versions installées ; message, puis retour
// à la page. Administrateurs seulement (contrôle refait ici, en plus de la zone /admin).
func (p *Panel) adminPHPExtensionForbid(w http.ResponseWriter, r *http.Request) {
	p.adminPHPExtension(w, r, true)
}

func (p *Panel) adminPHPExtensionAllow(w http.ResponseWriter, r *http.Request) {
	p.adminPHPExtension(w, r, false)
}

func (p *Panel) adminPHPExtension(w http.ResponseWriter, r *http.Request, forbid bool) {
	ctx := r.Context()
	if u := CurrentUser(ctx); u == nil || !u.IsAdmin() {
		p.denied(w, r)
		return
	}
	s := session.From(ctx)
	if !s.ValidCSRF("php-version", r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	tr := p.translator(r)
	var name string
	var err error
	event, done := phpversions.EventExtensionAllow, "PHP extension allowed again"
	if forbid {
		event, done = phpversions.EventExtensionForbid, "PHP extension forbidden"
		name, err = p.PHPVersions.ForbidExtension(ctx, r.PostFormValue("extension"))
	} else {
		name, err = p.PHPVersions.AllowExtension(ctx, r.PostFormValue("extension"))
	}
	switch {
	case err == nil:
		p.audit(r, event, map[string]any{"extension": name})
		s.AddFlash("success", tr(done)+" : "+name)
	case isExtensionRefusal(err):
		s.AddFlash("danger", tr(err.Error()))
	default:
		web.LoggerFrom(ctx).Error("extensions PHP interdites", "extension", name, "erreur", err)
		p.actionFailed(r, err)
	}
	http.Redirect(w, r, "/admin/php-versions#php-security", http.StatusFound)
}

// isExtensionRefusal : refus attendu (saisie), affiché tel quel.
func isExtensionRefusal(err error) bool {
	for _, e := range []error{phpversions.ErrExtensionName, phpversions.ErrExtensionProtected, phpversions.ErrExtensionUnknown, phpversions.ErrExtensionListed, phpversions.ErrExtensionNotListed,
		phpversions.ErrExtensionGlobal, phpversions.ErrExtensionPackage, phpversions.ErrExtensionUnavailable, phpversions.ErrExtensionInstalled, phpversions.ErrExtensionNotInstalled,
		phpversions.ErrExtensionLocked} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// adminPHPVersionExtensions : catalogue des extensions d'une version installée, en JSON (G-292),
// avec l'état de la dernière opération. Administrateurs seulement.
func (p *Panel) adminPHPVersionExtensions(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if u := CurrentUser(ctx); u == nil || !u.IsAdmin() {
		p.denied(w, r)
		return
	}
	version := r.PathValue("version")
	cat, err := p.PHPVersions.ExtensionCatalog(ctx, version)
	switch {
	case errors.Is(err, phpversions.ErrNotInstalled):
		writeJSONStatus(w, http.StatusNotFound, map[string]any{"ok": false, "message": p.translator(r)(err.Error())})
		return
	case err != nil:
		web.LoggerFrom(ctx).Error("extensions PHP d'une version", "version", version, "erreur", err)
		writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false, "message": err.Error()})
		return
	}
	job, err := p.PHPVersions.Status(ctx)
	if err != nil {
		web.LoggerFrom(ctx).Error("état des versions de PHP", "erreur", err)
	}
	writeJSON(w, map[string]any{"ok": true, "catalog": cat, "job": jobMap(job)})
}

// adminPHPVersionExtensionAction : install ou remove (paquet phpX.Y-<name>, tâche de fond
// suivie par la page), disable ou enable (module <name> pour PHP-FPM de la version, appliqué
// aussitôt). Jeton « php-version ». Appel par la page : JSON ; sinon message et retour à la page.
func (p *Panel) adminPHPVersionExtensionAction(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if u := CurrentUser(ctx); u == nil || !u.IsAdmin() {
		p.denied(w, r)
		return
	}
	s := session.From(ctx)
	if !s.ValidCSRF("php-version", r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	version, action, name := r.PathValue("version"), r.PathValue("action"), r.PostFormValue("name")
	var err error
	var event string
	switch action {
	case "install":
		event, err = phpversions.EventExtensionInstall, p.PHPVersions.StartExtension(ctx, "ext-install", version, name)
	case "remove":
		event, err = phpversions.EventExtensionRemove, p.PHPVersions.StartExtension(ctx, "ext-remove", version, name)
	case "disable":
		event, err = phpversions.EventExtensionDisable, p.PHPVersions.SetModuleDisabled(ctx, version, name, true)
	case "enable":
		event, err = phpversions.EventExtensionEnable, p.PHPVersions.SetModuleDisabled(ctx, version, name, false)
	default:
		http.NotFound(w, r)
		return
	}
	if err == nil {
		p.audit(r, event, map[string]any{"version": version, "extension": name})
	}
	tr := p.translator(r)
	if r.Header.Get("X-Requested-With") == "XMLHttpRequest" {
		switch {
		case err == nil:
			writeJSON(w, map[string]any{"ok": true})
		case isPHPVersionRefusal(err) || isExtensionRefusal(err):
			writeJSONStatus(w, http.StatusConflict, map[string]any{"ok": false, "message": tr(err.Error())})
		default:
			web.LoggerFrom(ctx).Error("extension PHP", "action", action, "version", version, "extension", name, "erreur", err)
			writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false, "message": err.Error()})
		}
		return
	}
	switch {
	case err == nil:
	case isPHPVersionRefusal(err) || isExtensionRefusal(err):
		s.AddFlash("danger", tr(err.Error()))
	default:
		web.LoggerFrom(ctx).Error("extension PHP", "action", action, "version", version, "extension", name, "erreur", err)
		p.actionFailed(r, err)
	}
	http.Redirect(w, r, "/admin/php-versions", http.StatusFound)
}
