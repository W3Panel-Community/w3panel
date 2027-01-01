package panel

import (
	"net/http"
	"strconv"
	"strings"

	"w3panel/internal/account"
	"w3panel/internal/form"
	"w3panel/internal/phpversions"
	"w3panel/internal/proxyconf"
	"w3panel/internal/session"
	"w3panel/internal/site"
	"w3panel/internal/sitecreate"
	"w3panel/internal/siteusers"
	"w3panel/internal/system"
)

// registerNewSitePages : création de sites (NewSiteController, lot G11).
func (p *Panel) registerNewSitePages(mux *http.ServeMux) {
	mux.HandleFunc("GET /site/new", p.newSiteIndex)
	for _, k := range []string{"php", "static", "nodejs", "python", "reverse-proxy"} {
		kind := k
		h := func(w http.ResponseWriter, r *http.Request) { p.newSite(w, r, kind) }
		mux.HandleFunc("GET /site/new/"+kind, h)
		mux.HandleFunc("POST /site/new/"+kind, h)
	}
}

// canCreateSites : NewSiteController::hasPermissions (ROLE_USER refusé).
func (p *Panel) canCreateSites(w http.ResponseWriter, r *http.Request) bool {
	if u := CurrentUser(r.Context()); u == nil || u.Role == account.RoleUser {
		http.Redirect(w, r, "/", http.StatusFound)
		return false
	}
	return true
}

// newSiteApplications : onglet Applications de /site/new (WordPress et les cartes des modules
// externes), où ramène le bouton « Back » de leurs formulaires.
const newSiteApplications = "/site/new?tab=applications"

// newSiteIndex affiche le choix du type de site à créer, en deux onglets (G-496). Un onglet inconnu
// montre les types de site.
func (p *Panel) newSiteIndex(w http.ResponseWriter, r *http.Request) {
	if !p.canCreateSites(w, r) {
		return
	}
	tab, cards := "sites", []any{}
	if r.URL.Query().Get("tab") == "applications" {
		tab, cards = "applications", p.extModuleCards(r)
	}
	p.render(w, r, "Frontend/Site/New/index.html.twig", map[string]any{"user": userView(CurrentUser(r.Context())), "tab": tab, "moduleCards": cards})
}

// creator renvoie le service de création de sites.
func (p *Panel) creator() *sitecreate.Creator {
	return &sitecreate.Creator{Ops: p.siteOperations(), ResourcesDir: p.ResourcesDir, BinDir: p.BinDir, HTTP3: p.HTTP3, KeyBits: p.SiteKeyBits,
		LockFile: p.SiteCreateLock, Modules: p.modules()}
}

// newSiteSpec : préfixe du formulaire, gabarit, événement d'audit, type de site et id de
// la balise <form> (vide : aucun), par type de la route /site/new/{type}.
var newSiteSpec = map[string]struct{ prefix, template, event, siteType, formID string }{
	"php":           {"site_new_php", "php", "SITE_PHP_CREATE", site.TypePHP, ""},
	"static":        {"site_new_static", "static", "SITE_STATIC_CREATE", site.TypeStatic, ""},
	"nodejs":        {"site_new_nodejs", "nodejs", "SITE_NODEJS_CREATE", site.TypeNodejs, "new-nodejs-site-form"},
	"python":        {"site_new_python", "python", "SITE_PYTHON_CREATE", site.TypePython, "new-python-site-form"},
	"reverse-proxy": {"site_new_reverse_proxy", "reverse-proxy", "SITE_REVERSE_PROXY_CREATE", site.TypeReverseProxy, "new-reverse-proxy-form"},
}

// textField construit un champ texte de grande taille, avec texte indicatif facultatif.
func textField(name, label, placeholder string) *form.Field {
	attr := largeInputAttributes()
	if placeholder != "" {
		attr = append(attr, form.Attr{Key: "placeholder", Value: placeholder})
	}
	return &form.Field{Name: name, Kind: form.Text, Required: true, Label: label, Attr: attr}
}

// siteUserField : compte Unix du site, choisi librement, vide au départ, 6 à 12 caractères
// (G-341, G-357).
func siteUserField() *form.Field {
	f := textField("siteUser", "Site User", "")
	f.Attr = append(f.Attr, form.Attr{Key: "minlength", Value: strconv.Itoa(sitecreate.MinAccountName)}, form.Attr{Key: "maxlength", Value: strconv.Itoa(sitecreate.MaxAccountName)}, form.Attr{Key: "autocomplete", Value: "off"},
		form.Attr{Key: "spellcheck", Value: "false"})
	return f
}

// appListenChoices : modes d'écoute d'une application Node.js ou Python (G-214, AG-05).
var appListenChoices = [][2]string{{sitecreate.ListenSocket, "Unix socket (recommended)"}, {sitecreate.ListenPort, "Port"}}

// appListenFields : choix du mode (socket par défaut) et port, facultatif, utilisé en mode
// port seulement.
func appListenFields(f *form.Form, listen, port string) {
	f.Add(selectField("appListen", "App Listens On", listen, appListenChoices))
	pf := textField("port", "App Port", "")
	pf.Required, pf.Value = false, port
	f.Add(pf)
}

// newSiteForm construit SiteNew*Type (mêmes champs, ordre et attributs que le PHP).
func (p *Panel) newSiteForm(r *http.Request, kind string) (*form.Form, error) {
	spec := newSiteSpec[kind]
	f := form.New(spec.prefix, "/site/new/"+kind)
	if spec.formID != "" {
		f.Attr = []form.Attr{{Key: "id", Value: spec.formID}}
	}
	if kind == "php" {
		apps, err := sitecreate.Applications(r.Context(), p.DB)
		if err != nil {
			return nil, err
		}
		app := &form.Field{Name: "application", Kind: form.Choice, Required: true, Label: "Application", Attr: largeSelectAttributes(), Value: sitecreate.TemplateGeneric}
		for i, a := range apps {
			o := form.Option{Value: a.Name, Label: a.Name}
			if i > 0 { // « Generic », ajouté d'office, n'a pas d'attribut
				o.Attr = []form.Attr{{Key: "data-php-version", Value: a.PHPVersion}}
			}
			app.Options = append(app.Options, o)
		}
		f.Add(app)
	}
	f.Add(textField("domainName", "Domain Name", "www.domain.com"))
	switch kind {
	case "php":
		var versions [][2]string
		offered, err := phpversions.Offered(r.Context(), p.DB, p.PHPDir) // Réglages > PHP (G-059)
		if err != nil {
			return nil, err
		}
		for _, v := range offered {
			versions = append(versions, [2]string{v, "PHP " + v})
		}
		f.Add(selectField("phpVersion", "PHP Version", "", versions))
	case "nodejs":
		f.Add(selectField("nodejsVersion", "Node.js Version", "", site.NodejsVersions))
		appListenFields(f, sitecreate.ListenSocket, strconv.Itoa(sitecreate.DefaultNodejsPort))
	case "python":
		var versions [][2]string
		for _, v := range site.PythonVersions(p.BinDir) {
			versions = append(versions, [2]string{v, "Python " + v})
		}
		f.Add(selectField("pythonVersion", "Python Version", "", versions))
		appListenFields(f, sitecreate.ListenSocket, strconv.Itoa(sitecreate.DefaultPythonPort))
	case "reverse-proxy":
		proxyNewFields(f)
	}
	f.Add(siteUserField())
	p.siteLoginFields(r, f, newSiteSpec[kind].siteType)
	f.Add(&form.Field{Name: "submit", Kind: form.Submit, Label: "Create", Attr: []form.Attr{{Key: "class", Value: "btn btn-lg btn-blue"}}})
	return f, nil
}

// siteLoginFields ajoute au formulaire de création les champs de la connexion du compte du site
// (G-241, G-244), d'après les accès par défaut des nouveaux sites (Paramètres > SSH / FTP) : ses
// clés publiques et, s'ils le permettent, le mot de passe SSH/SFTP, seulement si SSH/SFTP est
// ouvert aux nouveaux sites (demande de l'utilisateur du 25 nov. 2026) ; le mot de passe FTPS,
// distinct, si leur FTP est ouvert. Un champ absent n'est jamais lu : une valeur envoyée quand
// même est ignorée. Rend les réglages.
func (p *Panel) siteLoginFields(r *http.Request, f *form.Form, siteType string) siteusers.Settings {
	st := p.accountSettings(r)
	a := p.newSiteAccess(r, siteType)
	if siteusers.LoginMode(a, true) != system.SiteLoginOff {
		f.Add(&form.Field{Name: "sshKeys", Kind: form.Textarea, Label: "SSH Keys",
			Attr: append(largeInputAttributes(), form.Attr{Key: "rows", Value: "3"}, form.Attr{Key: "placeholder", Value: "ssh-ed25519 AAAA... name@computer"})})
	}
	if siteusers.PasswordUsable(a) {
		f.Add(largeTextField("password", "Password", false))
	}
	if siteusers.FTPPasswordUsable(a) {
		label := "FTPS Password"
		if a.FTP == siteusers.FTPModePlain {
			label = "FTP Password" // FTP en clair seulement (demande du 25 nov. 2026)
		}
		f.Add(largeTextField("ftpPassword", label, false))
	}
	return st
}

// newSiteAccess : accès par défaut des nouveaux sites (Paramètres > SSH / SFTP) ; illisible :
// celui d'usine, la création refera le contrôle. Reverse proxy : FTP fermé (G-478).
func (p *Panel) newSiteAccess(r *http.Request, siteType string) siteusers.Access {
	a, err := p.siteUsersService().DefaultSiteAccess(r.Context())
	if err != nil {
		a = siteusers.DefaultAccess()
	}
	return siteusers.NewSiteAccess(a, siteType)
}

// newSiteSSHClosed : SSH/SFTP est fermé pour les nouveaux sites (ni clés ni mot de passe SSH/SFTP
// dans le formulaire de création).
func (p *Panel) newSiteSSHClosed(r *http.Request) bool {
	return siteusers.LoginMode(p.newSiteAccess(r, ""), true) == system.SiteLoginOff
}

// siteLoginInput : clés et mot de passe envoyés par le formulaire (mot de passe vide si le
// champ n'existe pas).
func siteLoginInput(f *form.Form) siteusers.LoginInput {
	return siteusers.LoginInput{SSHKeys: submittedValue(f, "sshKeys"), Password: submittedValue(f, "password"), FTPPassword: submittedValue(f, "ftpPassword")}
}

// siteLoginData ajoute aux données d'un gabarit de création ce que le partiel de la connexion
// attend : identifiant du champ du mot de passe (bouton « Generate ») et longueur réglée.
func (p *Panel) siteLoginData(r *http.Request, f *form.Form, data map[string]any) map[string]any {
	data["siteLoginPasswordId"] = f.Name + "_password"
	data["siteLoginFTPPasswordId"] = f.Name + "_ftpPassword"
	data["minPasswordLength"] = p.accountSettings(r).MinPasswordLength
	data["siteLoginSSHClosed"] = p.newSiteSSHClosed(r)
	// Reverse proxy : ces champs sont repliés (G-494), sauf s'ils ont quelque chose à montrer.
	open, has := false, false
	for _, name := range []string{"sshKeys", "password", "ftpPassword"} {
		if fd := f.Field(name); fd != nil {
			has = true
			open = open || len(fd.Errors) > 0 || name == "sshKeys" && fd.Value != ""
		}
	}
	data["siteLoginFields"], data["siteLoginOpen"] = has, open
	return data
}

// submittedValue renvoie la valeur soumise d'un champ du formulaire (vide s'il n'existe pas).
func submittedValue(f *form.Form, name string) string {
	if fd := f.Field(name); fd != nil {
		return fd.Value
	}
	return ""
}

// newSite : NewSiteController::new*Site (formulaire, validation, création, audit).
func (p *Panel) newSite(w http.ResponseWriter, r *http.Request, kind string) {
	if !p.canCreateSites(w, r) {
		return
	}
	spec := newSiteSpec[kind]
	f, err := p.newSiteForm(r, kind)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	if r.Method == http.MethodPost && f.Submitted(r) && f.Bind(r, session.From(r.Context()).ValidCSRF) {
		// Écouteur PRE_SUBMIT : domaine et utilisateur en minuscules.
		for _, n := range []string{"domainName", "siteUser"} {
			f.Field(n).Value = strings.ToLower(f.Field(n).Value)
		}
		// Compte Unix choisi librement (G-341).
		req := &sitecreate.Request{Type: spec.siteType, DomainName: submittedValue(f, "domainName"), SiteUser: submittedValue(f, "siteUser"),
			Application: submittedValue(f, "application"), PHPVersion: submittedValue(f, "phpVersion"), ReverseProxyURL: submittedValue(f, "reverseProxyUrl"),
			Login: siteLoginInput(f)}
		switch kind {
		case "nodejs":
			req.AppVersion = submittedValue(f, "nodejsVersion")
		case "python":
			req.AppVersion = submittedValue(f, "pythonVersion")
		}
		if raw := strings.TrimSpace(submittedValue(f, "port")); raw != "" {
			req.AppPort, _ = strconv.Atoi(raw)
		}
		if kind == "nodejs" || kind == "python" {
			req.AppSocket = submittedValue(f, "appListen") != sitecreate.ListenPort // socket par défaut (G-214)
		}
		var proxy *proxyconf.Config
		if kind == "reverse-proxy" {
			proxy = proxyNewConfig(f, p.translator(r))
		}
		if p.createSite(w, r, f, req, proxy, spec.event) {
			return
		}
	}
	for _, name := range []string{"password", "ftpPassword"} {
		if pw := f.Field(name); pw != nil {
			pw.Value = "" // jamais renvoyé dans la page
		}
	}
	data := p.siteLoginData(r, f, map[string]any{"user": userView(CurrentUser(r.Context())), "form": f, "formErrors": f.ErrorMessages(p.translator(r))})
	p.render(w, r, "Frontend/Site/New/"+spec.template+".html.twig", data)
}

// createSite valide et crée ; true si la réponse est écrite (redirection). Un champ déjà refusé
// (f) arrête la création après la validation, pour que tous les refus soient montrés ensemble.
// proxy : configuration à mettre en service sur le reverse proxy créé (nil : reverse proxy simple,
// ou autre type de site).
func (p *Panel) createSite(w http.ResponseWriter, r *http.Request, f *form.Form, req *sitecreate.Request, proxy *proxyconf.Config, event string) bool {
	c := p.creator()
	v, err := c.Validate(r.Context(), req)
	if err != nil {
		p.actionFailed(r, err)
		return false
	}
	if len(v) > 0 {
		for field, msgs := range v {
			if fd := f.Field(field); fd != nil {
				fd.Errors = append(fd.Errors, msgs...)
			}
		}
	}
	if len(v) > 0 || !f.Valid() {
		return false
	}
	// Clés mises en forme par la validation : c'est elles qu'on montre si la création échoue.
	if fd := f.Field("sshKeys"); fd != nil {
		fd.Value = req.Login.SSHKeys
	}
	extendForLongOperation(w) // jusqu'à plusieurs minutes (nvm, droits) : AM-6
	id, err := c.Create(r.Context(), req)
	if err != nil {
		p.actionFailed(r, err)
		return false
	}
	data := map[string]any{"site": req.DomainName}
	switch req.Type {
	case site.TypePHP:
		data["vhostTemplateName"], data["phpVersion"], data["siteUser"] = req.Application, req.PHPVersion, req.SiteUser
	case site.TypeNodejs:
		data["siteUser"], data["nodejsVersion"], data["port"], data["appListen"] = req.SiteUser, req.AppVersion, req.AppPort, appListenName(req.AppSocket)
	case site.TypePython:
		data["siteUser"], data["pythonVersion"], data["port"], data["appListen"] = req.SiteUser, req.AppVersion, req.AppPort, appListenName(req.AppSocket)
	case site.TypeReverseProxy:
		data["siteUser"], data["reverseProxyUrl"] = req.SiteUser, req.ReverseProxyURL
	default:
		data["siteUser"] = req.SiteUser
	}
	// Connexion du compte du site (G-241) : clés publiques au journal, jamais le mot de passe.
	given := req.Login.SSHKeys != "" || req.Login.Password != "" || req.Login.FTPPassword != ""
	if given {
		data["sshKeys"], data["passwordSet"], data["ftpPasswordSet"] = req.Login.SSHKeys, req.Login.Password != "", req.Login.FTPPassword != ""
	}
	back, refused := "/", ""
	if proxy != nil {
		back, refused = p.proxyNewApply(r, id, req.DomainName, proxy, data)
	}
	p.audit(r, event, data)
	session.From(r.Context()).AddFlash("success", p.translator(r)("Site has been created."))
	if refused != "" {
		session.From(r.Context()).AddFlash("danger", refused)
	}
	// Une clé ou un mot de passe donnés : on arrive sur la page SSH / FTP du site, qui montre les
	// informations de connexion de son compte (le mot de passe une seule fois).
	if given {
		if kind := revealKind(p.newSiteAccess(r, req.Type)); kind != "" {
			p.rememberAccount(r, accountReveal{Site: req.DomainName, Kind: kind, UserName: req.SiteUser, Password: req.Login.Password, FTPPassword: req.Login.FTPPassword})
		}
		http.Redirect(w, r, "/site/"+req.DomainName+"/users", http.StatusFound)
		return true
	}
	http.Redirect(w, r, back, http.StatusFound)
	return true
}
