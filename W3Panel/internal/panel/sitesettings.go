package panel

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"w3panel/internal/account"
	"w3panel/internal/form"
	"w3panel/internal/i18n"
	"w3panel/internal/pagecache"
	"w3panel/internal/proxyconf"
	"w3panel/internal/secret"
	"w3panel/internal/session"
	"w3panel/internal/site"
	"w3panel/internal/sitecreate"
	"w3panel/internal/siteops"
	"w3panel/internal/sitestaging"
	"w3panel/internal/validate"
	"w3panel/internal/web"
)

// Listes de SitePhpSettingsType (valeur, libellé), partagées avec l'API REST.
var (
	memoryLimitChoices = siteops.MemoryLimitChoices
	durationChoices    = siteops.DurationChoices
	inputVarsChoices   = siteops.InputVarsChoices
	sizeChoices        = siteops.SizeChoices
)

// options convertit des paires (valeur, libellé) en options de formulaire.
func options(pairs [][2]string) []form.Option {
	out := make([]form.Option, len(pairs))
	for i, p := range pairs {
		out[i] = form.Option{Value: p[0], Label: p[1]}
	}
	return out
}

// largeInputAttributes renvoie les attributs d'un grand champ de saisie.
func largeInputAttributes() []form.Attr {
	return []form.Attr{{Key: "class", Value: "form-control form-control-lg"}}
}

// largeSelectAttributes renvoie les attributs d'une grande liste déroulante.
func largeSelectAttributes() []form.Attr {
	return []form.Attr{{Key: "class", Value: "form-select form-select-lg"}}
}

// saveButton construit le bouton « Save » d'un formulaire.
func saveButton() *form.Field {
	return &form.Field{Name: "submit", Kind: form.Submit, Label: "Save", Attr: []form.Attr{{Key: "class", Value: "btn btn-blue btn-lg"}}}
}

// selectField construit une liste déroulante à partir de paires (valeur, libellé).
func selectField(name, label, value string, pairs [][2]string) *form.Field {
	return &form.Field{Name: name, Kind: form.Choice, Required: true, Label: label, Attr: largeSelectAttributes(), Value: value, Options: options(pairs)}
}

// settingsForms construit les formulaires de SitesController::settings avec les valeurs
// actuelles du site (create*Form ; noms = préfixes de bloc).
func (p *Panel) settingsForms(r *http.Request, s *site.Site) (map[string]any, error) {
	action := "/site/" + s.DomainName + "/settings"
	repo := site.Repo{DB: p.DB}

	domain := form.New("site_domain_settings", action)
	domain.Add(&form.Field{Name: "domainName", Kind: form.Text, Disabled: true, Label: "Domain Name", Attr: largeInputAttributes(), Value: s.DomainName})
	domain.Add(&form.Field{Name: "rootDirectory", Kind: form.Text, Required: true, Label: "Root Directory", Attr: largeInputAttributes(), Value: s.RootDirectory})
	domain.Add(saveButton())

	// Bloc « Compte UNIX » : dans l'onglet SSH / FTP depuis le 25 nov. 2026 (siteLoginCard), avec la
	// connexion du compte du site (G-241).

	del := form.New("site_delete", action)
	del.Add(&form.Field{Name: "cancel", Kind: form.Button, Label: "Cancel", Attr: []form.Attr{{Key: "class", Value: "btn btn-lg btn-gray"}, {Key: "data-bs-dismiss", Value: "modal"}}})
	del.Add(&form.Field{Name: "domainName", Kind: form.Text, Required: true, Label: "Domain Name",
		Attr: []form.Attr{{Key: "class", Value: "form-control form-control-red-focus"}, {Key: "data-domain-name", Value: s.DomainName}, {Key: "placeholder", Value: s.DomainName}}})
	del.Add(&form.Field{Name: "submit", Kind: form.Submit, Label: "Delete Site", Attr: []form.Attr{{Key: "class", Value: "btn btn-blue btn-lg"}, {Key: "disabled", Value: "disabled"}}})

	data := map[string]any{"domainSettingsForm": domain}
	if CurrentUser(r.Context()).CanDeleteSites() { // G-213, AG-31 : ni bloc ni formulaire pour le rôle Utilisateur
		data["siteDeleteForm"] = del
	}
	redisForm, redisInfo, err := p.redisForm(r.Context(), action, s)
	if err != nil {
		return nil, err
	}
	// Reverse proxy (G-478) : Redis et actions personnalisées cachés, sauf s'ils servent déjà.
	if s.Type != site.TypeReverseProxy || redisInfo["enabled"] == true {
		data["redisSettingsForm"], data["redis"] = redisForm, redisInfo
	}
	// Domaines associés (G-345) : carte Domains, formulaires propres (route /domains).
	if data["domains"], err = p.domainsCard(r, s); err != nil {
		return nil, err
	}
	// Actions personnalisées (G-404) : carte des gestionnaires (nil pour un client).
	if data["siteActionsCard"], err = p.siteActionsCard(r, s, nil); err != nil {
		return nil, err
	}
	if c, ok := data["siteActionsCard"].(map[string]any); ok && s.Type == site.TypeReverseProxy && c["count"] == 0 {
		data["siteActionsCard"] = nil
	}

	switch s.Type {
	case site.TypePHP:
		ph, err := repo.PHPSettingsOf(r.Context(), s.ID)
		if err != nil {
			return nil, err
		}
		if ph == nil {
			ph = &site.PHPSettings{}
		}
		var versions [][2]string
		for _, v := range site.PHPVersions(p.PHPDir) {
			versions = append(versions, [2]string{v, "PHP " + v})
		}
		f := form.New("site_php_settings", action)
		f.Add(selectField("phpVersion", "PHP Version", ph.PHPVersion, versions))
		f.Add(selectField("memoryLimit", "memory_limit", ph.MemoryLimit, memoryLimitChoices))
		f.Add(selectField("maxExecutionTime", "max_execution_time", ph.MaxExecutionTime, durationChoices))
		f.Add(selectField("maxInputTime", "max_input_time", ph.MaxInputTime, durationChoices))
		f.Add(selectField("maxInputVars", "max_input_vars", ph.MaxInputVars, inputVarsChoices))
		f.Add(selectField("postMaxSize", "post_max_size", ph.PostMaxSize, sizeChoices))
		f.Add(selectField("uploadMaxFilesize", "upload_max_filesize", ph.UploadMaxFileSize, sizeChoices))
		f.Add(&form.Field{Name: "additionalConfiguration", Kind: form.Textarea, Label: "Additional Configuration Directives",
			Attr: []form.Attr{{Key: "class", Value: "form-control form-control-lg"}, {Key: "rows", Value: "5"}}, Value: ph.AdditionalConfiguration})
		f.Add(saveButton())
		data["phpSettingsForm"] = f
		// Node.js pour les outils du site (G-387) : aucun ou une version LTS.
		nf := form.New("site_php_nodejs", action)
		nf.Attr = []form.Attr{{Key: "id", Value: "php-nodejs-form"}}
		nf.Add(&form.Field{Name: "nodejsVersion", Kind: form.Choice, Label: "Node.js Version", Attr: largeSelectAttributes(),
			Value: ph.NodejsVersion, Options: options(append([][2]string{{"", "No Node.js"}}, site.NodejsVersions...))})
		nf.Add(saveButton())
		data["phpNodejsForm"] = nf
		data["phpNodejsVersion"] = ph.NodejsVersion
	case site.TypeNodejs:
		n, err := repo.NodejsSettingsOf(r.Context(), s.ID)
		if err != nil {
			return nil, err
		}
		if n == nil {
			n = &site.AppSettings{}
		}
		f := form.New("site_nodejs_settings", action)
		f.Attr = []form.Attr{{Key: "id", Value: "nodejs-settings-form"}}
		f.Add(selectField("nodejsVersion", "Node.js Version", n.Version, site.NodejsVersions))
		appListenFields(f, appListenName(n.Socket), appPortValue(n.Port))
		f.Add(saveButton())
		data["nodejsSettingsForm"] = f
		data["appInfo"] = appView(s, n)
	case site.TypePython:
		py, err := repo.PythonSettingsOf(r.Context(), s.ID)
		if err != nil {
			return nil, err
		}
		if py == nil {
			py = &site.AppSettings{}
		}
		var versions [][2]string
		for _, v := range site.PythonVersions(p.BinDir) {
			versions = append(versions, [2]string{v, "Python " + v})
		}
		f := form.New("site_python_settings", action)
		f.Add(selectField("pythonVersion", "Python Version", py.Version, versions))
		appListenFields(f, appListenName(py.Socket), appPortValue(py.Port))
		f.Add(saveButton())
		data["pythonSettingsForm"] = f
		data["appInfo"] = appView(s, py)
	case site.TypeReverseProxy:
		// Plusieurs backends (décision D3, G-489) : ils se règlent dans l'onglet Load Balancing, la
		// carte y renvoie.
		if !p.proxyAddressInSettings(r, s) {
			data["proxyBalancingUrl"] = proxyTabURL(s.DomainName, "balancing")
			break
		}
		f := form.New("site_reverse_proxy_settings", action)
		f.Attr = []form.Attr{{Key: "id", Value: "reverse-proxy-settings-form"}}
		f.Add(&form.Field{Name: "reverseProxyUrl", Kind: form.Text, Required: true, Label: "Application address",
			Attr: []form.Attr{{Key: "class", Value: "form-control form-control-lg"}, {Key: "placeholder", Value: "http://127.0.0.1:8000"}}, Value: s.ReverseProxyURL})
		f.Add(saveButton())
		data["reverseProxySettingsForm"] = f
	}
	return data, nil
}

// siteSettings : SitesController::settings. GET affiche les formulaires ; POST traite le
// formulaire envoyé (tous postent sur la même URL, reconnus par leur nom).
func (p *Panel) siteSettings(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	data, err := p.settingsForms(r, s)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	formErrors := []string{}
	openSection := "" // accordéon du formulaire refusé, rouvert (G-424)
	if r.Method == http.MethodPost {
		sess := session.From(r.Context())
		for key, handler := range map[string]settingsHandler{
			"domainSettingsForm":       p.saveDomainSettings,
			"phpSettingsForm":          p.savePHPSettings,
			"phpNodejsForm":            p.savePHPNodejs,
			"reverseProxySettingsForm": p.saveReverseProxy,
			"nodejsSettingsForm":       p.saveNodejs,
			"pythonSettingsForm":       p.savePython,
			"redisSettingsForm":        p.saveRedis,
			"siteDeleteForm":           p.deleteSite,
		} {
			f, ok := data[key].(*form.Form)
			if !ok || !f.Submitted(r) {
				continue
			}
			if f.Bind(r, sess.ValidCSRF) {
				if done := handler(w, r, s, f); done {
					return
				}
			}
			formErrors = append(formErrors, f.ErrorMessages(p.translator(r))...)
			openSection = key
		}
	}
	data["site"] = siteMap(s, nil)
	data["formErrors"] = formErrors
	data["openSection"] = openSection
	p.render(w, r, "Frontend/Site/settings.html.twig", data)
}

// renderSiteSettings : onglet Settings réaffiché après une saisie refusée de la carte Custom
// actions (G-404) : draft rouvre sa fenêtre avec la saisie et le motif du refus.
func (p *Panel) renderSiteSettings(w http.ResponseWriter, r *http.Request, s *site.Site, draft map[string]any) {
	data, err := p.settingsForms(r, s)
	if err == nil {
		data["siteActionsCard"], err = p.siteActionsCard(r, s, draft)
	}
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	data["site"] = siteMap(s, nil)
	data["formErrors"] = []string{}
	p.renderWithStatus(w, r, "Frontend/Site/settings.html.twig", data, http.StatusUnprocessableEntity)
}

// settingsHandler traite un formulaire lié ; true si la réponse est écrite (redirection).
type settingsHandler func(w http.ResponseWriter, r *http.Request, s *site.Site, f *form.Form) bool

// cipher : chiffreur des secrets en base, celui des mots de passe SQL (nil : non configuré).
func (p *Panel) cipher() *secret.Cipher {
	if p.Databases == nil {
		return nil
	}
	return p.Databases.Cipher
}

// siteOperations renvoie le service des opérations sur les sites (vhost, PHP, permissions).
func (p *Panel) siteOperations() *siteops.Ops {
	ops := &siteops.Ops{DB: p.DB, Run: p.System, VhostDir: p.VhostDir, PHPRoot: p.PHPDir, Now: p.Now, Cipher: p.cipher(), Resolvers: p.Resolvers,
		OnDelete: []siteops.DeleteHook{p.acmeDNSService().SiteDeleted}} // G-202
	// Cache de pages : zone retirée avec le site (todo_cache-nginx.md).
	ops.OnDelete = append(ops.OnDelete, (&pagecache.Service{Ops: ops}).SiteDeleted, sitestaging.SiteDeleted(p.DB))
	return ops
}

// actionFailed journalise l'erreur et affiche le message d'erreur générique
// (flash « danger »), traduit et suivi du texte de l'erreur.
func (p *Panel) actionFailed(r *http.Request, err error) {
	web.LoggerFrom(r.Context()).Error("action sur un site", "erreur", err)
	cat, _ := i18n.Default()
	msg := cat.Trans("An error has occurred, error message: %errorMessage%", "messages", Locale(r.Context()), map[string]string{"%errorMessage%": err.Error()})
	session.From(r.Context()).AddFlash("danger", msg)
}

// audit enregistre un événement du journal d'audit au nom de l'utilisateur connecté.
func (p *Panel) audit(r *http.Request, name string, data map[string]any) {
	u := CurrentUser(r.Context())
	c := requestClient(r)
	// Sans l'annulation de la requête : l'action est faite, même si le navigateur est parti (ARC2-069).
	if err := account.RecordEvent(context.WithoutCancel(r.Context()), p.DB, account.Event{Name: name, UserName: u.UserName, UserRole: u.Role, Data: data, IP: c.IP, UserAgent: c.UserAgent, Time: p.Now()}); err != nil {
		web.LoggerFrom(r.Context()).Error("journal d'audit", "erreur", err)
	}
}

// saveDomainSettings enregistre le dossier racine du site (le domaine n'est pas modifiable) ;
// renvoie vrai si la réponse est déjà écrite.
func (p *Panel) saveDomainSettings(w http.ResponseWriter, r *http.Request, s *site.Site, f *form.Form) bool {
	fd := f.Field("rootDirectory")
	root, msg := siteops.NormalizeRootDirectory(fd.Value)
	if msg != "" {
		fd.Errors = append(fd.Errors, msg)
		return false
	}
	if err := p.siteOperations().UpdateRootDirectory(r.Context(), s, root); err != nil {
		p.actionFailed(r, err)
		return false
	}
	return p.saved(w, r, s, "SITE_ROOT_DIRECTORY_UPDATE", map[string]any{"rootDirectory": root}, "Root Directory has been saved.")
}

// savePHPSettings enregistre les réglages PHP du site ; renvoie vrai si la réponse est déjà écrite.
func (p *Panel) savePHPSettings(w http.ResponseWriter, r *http.Request, s *site.Site, f *form.Form) bool {
	// ChoiceType : toute valeur hors de la liste est refusée.
	for _, fd := range f.Fields {
		if fd.Kind == form.Choice && !fd.HasOption(fd.Value) {
			fd.Errors = append(fd.Errors, validate.MsgChoice)
		}
	}
	if !f.Valid() {
		return false
	}
	cur, err := site.Repo{DB: p.DB}.PHPSettingsOf(r.Context(), s.ID)
	if err != nil || cur == nil {
		p.actionFailed(r, fmt.Errorf("réglages PHP absents"))
		return false
	}
	next := *cur
	next.PHPVersion = f.Field("phpVersion").Value
	next.MemoryLimit = f.Field("memoryLimit").Value
	next.MaxExecutionTime = f.Field("maxExecutionTime").Value
	next.MaxInputTime = f.Field("maxInputTime").Value
	next.MaxInputVars = f.Field("maxInputVars").Value
	next.PostMaxSize = f.Field("postMaxSize").Value
	next.UploadMaxFileSize = f.Field("uploadMaxFilesize").Value
	next.AdditionalConfiguration = siteops.NormalizeAdditionalConfiguration(f.Field("additionalConfiguration").Value)
	if !siteops.ValidAdditionalConfiguration(next.AdditionalConfiguration) { // AE-8
		fd := f.Field("additionalConfiguration")
		fd.Errors = append(fd.Errors, validate.MsgNotValid)
		return false
	}
	err = p.siteOperations().UpdatePHPSettings(r.Context(), s, next)
	switch {
	case siteops.OnlyOldPoolLeft(err):
		// Enregistré, site en service : avertissement en plus du message de succès (G-045).
		p.Log.Warn("ancien pool PHP-FPM non supprimé", "site", s.DomainName, "erreur", err)
		session.From(r.Context()).AddFlash("warning", p.translator(r)("The previous PHP-FPM pool could not be removed; it can be deleted manually."))
	case err != nil:
		p.actionFailed(r, err)
		return false
	}
	return p.saved(w, r, s, "SITE_PHP_SETTINGS_UPDATE", map[string]any{"phpVersion": next.PHPVersion, "memory_limit": next.MemoryLimit,
		"max_execution_time": next.MaxExecutionTime, "max_input_time": next.MaxInputTime, "max_input_vars": next.MaxInputVars,
		"post_max_size": next.PostMaxSize, "upload_max_filesize": next.UploadMaxFileSize}, "PHP Settings have been saved.")
}

// savePHPNodejs : Node.js d'un site PHP (G-387) ; renvoie vrai si la réponse est déjà écrite.
func (p *Panel) savePHPNodejs(w http.ResponseWriter, r *http.Request, s *site.Site, f *form.Form) bool {
	fd := f.Field("nodejsVersion")
	if !fd.HasOption(fd.Value) {
		fd.Errors = append(fd.Errors, validate.MsgChoice)
	}
	if !f.Valid() {
		return false
	}
	cur, err := site.Repo{DB: p.DB}.PHPSettingsOf(r.Context(), s.ID)
	if err != nil || cur == nil {
		p.actionFailed(r, fmt.Errorf("réglages PHP absents"))
		return false
	}
	extendForLongOperation(w) // installation d'une version de Node.js par nvm : AM-6
	if err := p.siteOperations().UpdatePHPNodejs(r.Context(), s, p.ResourcesDir, cur.NodejsVersion, fd.Value); err != nil {
		p.actionFailed(r, err)
		return false
	}
	return p.saved(w, r, s, "SITE_PHP_NODEJS_UPDATE", map[string]any{"nodejsVersion": fd.Value}, "Node.js Settings have been saved.")
}

// saved : message de succès, audit et retour à la page des réglages.
func (p *Panel) saved(w http.ResponseWriter, r *http.Request, s *site.Site, event string, data map[string]any, message string) bool {
	data["site"] = s.DomainName
	p.audit(r, event, data)
	session.From(r.Context()).AddFlash("success", p.translator(r)(message))
	http.Redirect(w, r, "/site/"+s.DomainName+"/settings", http.StatusFound)
	return true
}

// saveReverseProxy enregistre l'adresse du proxy inverse ; renvoie vrai si la réponse est déjà écrite.
func (p *Panel) saveReverseProxy(w http.ResponseWriter, r *http.Request, s *site.Site, f *form.Form) bool {
	fd := f.Field("reverseProxyUrl")
	validateURL := siteops.ValidateReverseProxyURL
	if !canEditVhost(r) {
		validateURL = siteops.ValidateReverseProxyURLForClient // Client : adresses publiques seulement (LP-AUDIT-200)
	}
	if msg := validateURL(fd.Value); msg != "" {
		fd.Errors = append(fd.Errors, msg)
		return false
	}
	err := p.siteProxyService().SetAddress(context.WithoutCancel(r.Context()), s.ID, CurrentUser(r.Context()).UserName, fd.Value)
	var refused *proxyconf.Error
	if errors.As(err, &refused) {
		fd.Errors = append(fd.Errors, refused.Plain(p.translator(r)))
		return false
	}
	if err != nil {
		p.actionFailed(r, err)
		return false
	}
	return p.saved(w, r, s, "SITE_REVERSE_PROXY_SETTINGS_UPDATE", map[string]any{"reverseProxyUrl": fd.Value}, "Reverse Proxy Settings have been saved.")
}

// appListenName : valeur du choix « App Listens On » ; appPortValue : port affiché (vide pour 0,
// site créé en socket).
func appListenName(socket bool) string {
	if socket {
		return sitecreate.ListenSocket
	}
	return sitecreate.ListenPort
}

func appPortValue(port int) string {
	if port == 0 {
		return ""
	}
	return strconv.Itoa(port)
}

// appView : socket de l'application et mode, montrés sous le formulaire (G-214, AG-05).
func appView(s *site.Site, a *site.AppSettings) map[string]any {
	return map[string]any{"socket": a.Socket, "socketPath": site.AppSocketPath(s.User), "port": a.Port}
}

// appSettingsForm : contrôles communs Node.js / Python (version, mode d'écoute, port). En mode
// socket, le port n'est pas contrôlé et l'ancien est gardé ; en passant du socket au port, le
// port est contrôlé même inchangé, un autre site ayant pu le prendre (G-214, AG-05).
func (p *Panel) appSettingsForm(r *http.Request, s *site.Site, f *form.Form, versionField string, cur *site.AppSettings) (site.AppSettings, bool) {
	vf := f.Field(versionField)
	if !vf.HasOption(vf.Value) {
		vf.Errors = append(vf.Errors, validate.MsgChoice)
	}
	lf := f.Field("appListen")
	if !lf.HasOption(lf.Value) {
		lf.Errors = append(lf.Errors, validate.MsgChoice)
	}
	if lf.Value != sitecreate.ListenPort {
		return site.AppSettings{Version: vf.Value, Port: cur.Port, Socket: true}, f.Valid()
	}
	current := cur.Port
	if cur.Socket {
		current = 0
	}
	pf := f.Field("port")
	port, msg, err := p.siteOperations().ValidateAppPort(r.Context(), s, strings.TrimSpace(pf.Value), current)
	if err != nil {
		p.actionFailed(r, err)
		return site.AppSettings{}, false
	}
	if msg != "" {
		pf.Errors = append(pf.Errors, msg)
	}
	return site.AppSettings{Version: vf.Value, Port: port}, f.Valid()
}

// saveNodejs enregistre la version de Node.js et le port ; renvoie vrai si la réponse est déjà écrite.
func (p *Panel) saveNodejs(w http.ResponseWriter, r *http.Request, s *site.Site, f *form.Form) bool {
	cur, err := site.Repo{DB: p.DB}.NodejsSettingsOf(r.Context(), s.ID)
	if err != nil || cur == nil {
		p.actionFailed(r, fmt.Errorf("réglages Node.js absents"))
		return false
	}
	next, ok := p.appSettingsForm(r, s, f, "nodejsVersion", cur)
	if !ok {
		return false
	}
	extendForLongOperation(w) // installation d'une version de Node.js par nvm : AM-6
	if err := p.siteOperations().UpdateNodejs(r.Context(), s, next); err != nil {
		p.actionFailed(r, err)
		return false
	}
	return p.saved(w, r, s, "SITE_NODEJS_SETTINGS_UPDATE", map[string]any{"nodejsVersion": next.Version, "port": next.Port, "appListen": appListenName(next.Socket)}, "Node.js Settings have been saved.")
}

// savePython enregistre la version de Python et le port ; renvoie vrai si la réponse est déjà écrite.
func (p *Panel) savePython(w http.ResponseWriter, r *http.Request, s *site.Site, f *form.Form) bool {
	cur, err := site.Repo{DB: p.DB}.PythonSettingsOf(r.Context(), s.ID)
	if err != nil || cur == nil {
		p.actionFailed(r, fmt.Errorf("réglages Python absents"))
		return false
	}
	next, ok := p.appSettingsForm(r, s, f, "pythonVersion", cur)
	if !ok {
		return false
	}
	if err := p.siteOperations().UpdatePython(r.Context(), s, next); err != nil {
		p.actionFailed(r, err)
		return false
	}
	return p.saved(w, r, s, "SITE_PYTHON_SETTINGS_UPDATE", map[string]any{"pythonVersion": next.Version, "port": next.Port, "appListen": appListenName(next.Socket)}, "Python Settings have been saved.")
}

// deleteSite : handleSiteDeleteForm. Le domaine saisi doit être celui du site (le PHP ne le
// vérifiait qu'en JavaScript : un simple envoi du formulaire supprimait le site).
func (p *Panel) deleteSite(w http.ResponseWriter, r *http.Request, s *site.Site, f *form.Form) bool {
	if !CurrentUser(r.Context()).CanDeleteSites() { // formulaire absent pour lui ; contrôle redoublé (G-213)
		return false
	}
	fd := f.Field("domainName")
	if strings.TrimSpace(fd.Value) != s.DomainName {
		fd.Errors = append(fd.Errors, validate.MsgNotValid)
		return false
	}
	// Secret applicatif illisible : bases du site non supprimables. Refus avant toute étape, comme
	// l'API et wpanelctl (G-419) : DeleteSite n'appelle la suppression des bases qu'à la fin, après
	// userdel et le retrait des fichiers ; le site restait à moitié supprimé.
	if p.Databases == nil {
		p.actionFailed(r, errNoSecret)
		return false
	}
	extendForLongOperation(w) // comptes, bases et fichiers : jusqu'à plusieurs minutes (AM-23)
	err := p.siteOperations().DeleteSite(r.Context(), s, func(ctx context.Context) error { return p.Databases.DeleteSiteDatabases(ctx, s.ID) })
	var cleanup *siteops.CleanupError
	switch {
	case errors.As(err, &cleanup):
		p.actionFailed(r, err) // site supprimé, nettoyage incomplet : signalé avec le succès (G-202)
	case err != nil:
		p.actionFailed(r, err)
		return false
	}
	p.audit(r, "SITE_DELETE", map[string]any{"site": s.DomainName, "type": s.Type})
	session.From(r.Context()).AddFlash("success", p.translator(r)("Site has been deleted."))
	http.Redirect(w, r, "/", http.StatusFound)
	return true
}
