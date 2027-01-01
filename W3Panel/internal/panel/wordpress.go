package panel

import (
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"

	"w3panel/internal/form"
	"w3panel/internal/session"
	"w3panel/internal/site"
	"w3panel/internal/sitecreate"
)

const credentialsKey = "siteCredentials"

// errNoSecret : APP_SECRET illisible, mots de passe SQL impossibles à chiffrer.
var errNoSecret = errors.New("APP_SECRET illisible : bases SQL indisponibles")

// registerWordPressPages déclare les pages de création de sites WordPress.
func (p *Panel) registerWordPressPages(mux *http.ServeMux) {
	mux.HandleFunc("GET /site/new/wordpress", p.newWordPress)
	mux.HandleFunc("POST /site/new/wordpress", p.newWordPress)
	mux.HandleFunc("GET /site/installed/wordpress", p.wordPressInstalled)
}

// wordPressForm : SiteNewWordPressType.
func (p *Panel) wordPressForm(r *http.Request) *form.Form {
	f := form.New("site_new_wordpress", "/site/new/wordpress")
	f.Attr = []form.Attr{{Key: "id", Value: "new-wordpress-site-form"}}
	f.Add(textField("domainName", "Domain Name", "www.domain.com"))
	title := textField("siteTitle", "Site Title", "Site Title")
	title.Value = "Site Title"
	f.Add(title)
	f.Add(siteUserField())
	admin := textField("adminUserName", "Admin User Name", "")
	admin.Value = "admin"
	f.Add(admin)
	f.Add(textField("adminPassword", "Admin Password", ""))
	email := textField("adminEmail", "Admin E-Mail", "john.doe@domain.com")
	email.Kind = form.Email
	f.Add(email)
	f.Add(selectField("multiSite", "Multisite", "0", [][2]string{{"0", "No"}, {"1", "Yes"}}))
	p.siteLoginFields(r, f, site.TypePHP) // connexion du compte du site (G-241)
	f.Add(&form.Field{Name: "submit", Kind: form.Submit, Label: "Create", Attr: []form.Attr{{Key: "class", Value: "btn btn-lg btn-blue"}}})
	return f
}

// serverIP : adresse locale de la connexion (le PHP affichait l'IP publique de l'instance,
// obtenue auprès du fournisseur cloud ou d'un service externe).
func serverIP(r *http.Request) string {
	if a, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		if host, _, err := net.SplitHostPort(a.String()); err == nil {
			return host
		}
	}
	return ""
}

// newWordPress : NewSiteController::newWordPressSite.
func (p *Panel) newWordPress(w http.ResponseWriter, r *http.Request) {
	if !p.canCreateSites(w, r) {
		return
	}
	f := p.wordPressForm(r)
	if r.Method == http.MethodPost && f.Submitted(r) && f.Bind(r, session.From(r.Context()).ValidCSRF) {
		f.Field("domainName").Value = sitecreate.WordPressDomain(f.Field("domainName").Value)
		if !f.Field("multiSite").HasOption(f.Field("multiSite").Value) {
			f.Field("multiSite").Errors = append(f.Field("multiSite").Errors, "The selected choice is invalid.")
		}
		if f.Valid() && p.createWordPress(w, r, f) {
			return
		}
	}
	for _, name := range []string{"password", "ftpPassword"} {
		if pw := f.Field(name); pw != nil {
			pw.Value = "" // jamais renvoyé dans la page
		}
	}
	p.render(w, r, "Frontend/Site/New/wordpress.html.twig", p.siteLoginData(r, f, map[string]any{"user": userView(CurrentUser(r.Context())), "form": f, "formErrors": f.ErrorMessages(p.translator(r))}))
}

// createWordPress crée le site WordPress du formulaire ; renvoie vrai si la réponse est déjà écrite.
func (p *Panel) createWordPress(w http.ResponseWriter, r *http.Request, f *form.Form) bool {
	if p.Databases == nil {
		p.actionFailed(r, errNoSecret)
		return false
	}
	req := &sitecreate.WordPressRequest{
		Request: sitecreate.Request{DomainName: submittedValue(f, "domainName"), SiteUser: strings.ToLower(submittedValue(f, "siteUser")), Login: siteLoginInput(f)}, // compte choisi (G-341)
		Title:   submittedValue(f, "siteTitle"), AdminUser: submittedValue(f, "adminUserName"), AdminPassword: submittedValue(f, "adminPassword"), AdminEmail: submittedValue(f, "adminEmail"),
		MultiSite: submittedValue(f, "multiSite") == "1",
	}
	c := p.creator()
	v, err := c.ValidateWordPress(r.Context(), req, p.Databases)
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
		return false
	}
	extendForLongOperation(w) // téléchargement et installation de WordPress : AM-6
	cred, err := c.CreateWordPress(r.Context(), req, p.Databases, serverIP(r))
	if err != nil {
		p.actionFailed(r, err)
		return false
	}
	s := session.From(r.Context())
	if s.Values == nil {
		s.Values = map[string]string{}
	}
	s.Values[credentialsKey] = renderCredentials(p.translator(r), cred)
	s.MarkDirty()
	data := map[string]any{"site": req.DomainName, "siteUser": req.SiteUser}
	if req.Login.SSHKeys != "" || req.Login.Password != "" || req.Login.FTPPassword != "" { // connexion du compte du site (G-241, G-244)
		data["sshKeys"], data["passwordSet"], data["ftpPasswordSet"] = req.Login.SSHKeys, req.Login.Password != "", req.Login.FTPPassword != ""
	}
	p.audit(r, "SITE_WORDPRESS_CREATE", data)
	http.Redirect(w, r, "/site/installed/wordpress", http.StatusFound)
	return true
}

// renderCredentials : NewSiteController::renderSiteCredentials.
func renderCredentials(translate form.Translator, c *sitecreate.Credentials) string {
	app := c.Application // WordPress, Dolibarr
	if app == "" {
		app = "WordPress"
	}
	sections := []struct {
		title string
		rows  [][2]string
	}{
		{translate("Site"), [][2]string{{translate("IP Address"), c.IP}, {translate("Domain Name"), c.DomainName}, {translate("Site User"), c.SiteUser}}},
		{translate("Database"), [][2]string{{translate("Host"), c.DBHost}, {translate("Port"), strconv.Itoa(c.DBPort)}, {translate("Database Name"), c.DBName}, {translate("Database User Name"), c.DBUser}, {translate("Database User Password"), c.DBPassword}}},
		{app, [][2]string{{translate("Admin E-Mail"), c.AdminEmail}, {translate("Admin User Name"), c.AdminUser}, {translate("Admin Password"), c.AdminPassword}, {translate("Admin Url"), c.AdminURL}}},
	}
	var b strings.Builder
	for _, s := range sections {
		b.WriteString(s.title + "\n" + strings.Repeat("-", 54) + "\n")
		for _, row := range s.rows {
			b.WriteString(row[0] + ": " + row[1] + "\n")
		}
		b.WriteString("\n")
	}
	return b.String()
}

// wordPressInstalled : identifiants affichés une seule fois puis retirés de la session (le
// PHP les y laissait jusqu'à l'expiration).
func (p *Panel) wordPressInstalled(w http.ResponseWriter, r *http.Request) {
	s := session.From(r.Context())
	text := s.Values[credentialsKey]
	if text == "" {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	delete(s.Values, credentialsKey)
	s.MarkDirty()
	w.Header().Set("Cache-Control", "no-store")
	p.render(w, r, "Frontend/Site/New/wordpress-installed.html.twig", map[string]any{"siteCredentials": text})
}
