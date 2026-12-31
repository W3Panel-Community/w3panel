package panel

import (
	"errors"
	"net/http"
	"slices"
	"strconv"

	"w3panel/internal/databases"
	"w3panel/internal/form"
	"w3panel/internal/mysqladmin"
	"w3panel/internal/session"
	"w3panel/internal/site"
	"w3panel/internal/sqlserver"
)

// registerDatabasePages : bases et utilisateurs SQL d'un site (lot G10).
func (p *Panel) registerDatabasePages(mux *http.ServeMux) {
	mux.HandleFunc("GET /site/{domainName}/database/new", p.databaseNew)
	mux.HandleFunc("POST /site/{domainName}/database/new", p.databaseNew)
	mux.HandleFunc("POST /site/{domainName}/database/delete/{databaseName}", p.databaseDelete)
	mux.HandleFunc("GET /site/{domainName}/database/user/new", p.databaseUserNew)
	mux.HandleFunc("POST /site/{domainName}/database/user/new", p.databaseUserNew)
	mux.HandleFunc("GET /site/{domainName}/database/user/edit/{databaseUserName}", p.databaseUserEdit)
	mux.HandleFunc("POST /site/{domainName}/database/user/edit/{databaseUserName}", p.databaseUserEdit)
	mux.HandleFunc("POST /site/{domainName}/database/user/delete/{databaseUserName}", p.databaseUserDelete)
	p.registerDatabaseDump(mux)
}

// databasesURL renvoie l'adresse de la page des bases du site.
func databasesURL(s *site.Site) string { return "/site/" + s.DomainName + "/databases" }

// button construit le bouton d'envoi d'un formulaire.
func button(label string) *form.Field {
	return &form.Field{Name: "submit", Kind: form.Submit, Label: label, Attr: []form.Attr{{Key: "class", Value: "btn btn-blue btn-lg"}}}
}

var permissionOptions = []form.Option{{Value: mysqladmin.PermReadWrite, Label: "Read and Write"}, {Value: mysqladmin.PermReadOnly, Label: "Read Only"}}

// applyViolations reporte les erreurs du cas d'usage sur les champs.
func applyViolations(f *form.Form, v databases.Violations) {
	for field, msgs := range v {
		if fd := f.Field(field); fd != nil {
			fd.Errors = append(fd.Errors, msgs...)
		}
	}
}

// sqlNameAttributes : champ d'un nom de base ou d'utilisateur SQL, choisi librement, vide au
// départ, MinNameLength à MaxNameLength caractères (G-341, G-357).
func sqlNameAttributes() []form.Attr {
	return append(largeInputAttributes(), form.Attr{Key: "minlength", Value: strconv.Itoa(databases.MinNameLength)}, form.Attr{Key: "maxlength", Value: strconv.Itoa(databases.MaxNameLength)},
		form.Attr{Key: "autocomplete", Value: "off"}, form.Attr{Key: "spellcheck", Value: "false"})
}

// databaseNew : création d'une base du site et de son utilisateur (lecture et écriture).
func (p *Panel) databaseNew(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	f := form.New("site_database", "/site/"+s.DomainName+"/database/new")
	// Choix du moteur seulement si un serveur PostgreSQL est actif (G-052) ; sinon MySQL/MariaDB.
	engineChoice := false
	if _, err := p.Databases.ActiveServerFor(r.Context(), sqlserver.FamilyPostgreSQL); err == nil {
		engineChoice = true
		f.Add(selectField("engine", "Engine", sqlserver.FamilyMySQL, [][2]string{
			{sqlserver.FamilyMySQL, sqlserver.Label(sqlserver.FamilyMySQL)}, {sqlserver.FamilyPostgreSQL, sqlserver.Label(sqlserver.FamilyPostgreSQL)}}))
	} else if !errors.Is(err, databases.ErrNoServer) {
		p.renderInternalError(w, r, err)
		return
	}
	// Noms choisis librement, 6 caractères au plus (G-341).
	f.Add(&form.Field{Name: "name", Kind: form.Text, Required: true, Label: "Database Name", Attr: sqlNameAttributes()})
	// Utilisateurs sans base du site (G-465) : l'un d'eux peut recevoir la base ; les champs d'un
	// nouvel utilisateur sont alors facultatifs (le service les exige si la base n'en retrouve aucun).
	free, err := p.attachableUsers(r, s)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	if len(free) > 0 {
		choices := [][2]string{{newDatabaseUser, "New user"}}
		for _, u := range free {
			choices = append(choices, [2]string{u.UserName, u.UserName + " (" + u.LastDatabase + ")"})
		}
		f.Add(selectField("existingUser", "Database User", newDatabaseUser, choices))
	}
	f.Add(&form.Field{Name: "userName", Kind: form.Text, Required: len(free) == 0, Label: "Database User Name", Attr: sqlNameAttributes()})
	f.Add(&form.Field{Name: "userPassword", Kind: form.Text, Required: len(free) == 0, Label: "Database User Password", Attr: largeInputAttributes()})
	// Interclassement (MySQL/MariaDB) : liste fermée, défaut du serveur par défaut.
	collations := [][2]string{{"", "Server default"}}
	for _, c := range mysqladmin.Collations {
		collations = append(collations, [2]string{c, c})
	}
	f.Add(selectField("collation", "Collation", "", collations))
	f.Add(button("Add Database"))
	if r.Method == http.MethodPost && f.Submitted(r) && f.Bind(r, session.From(r.Context()).ValidCSRF) {
		family := sqlserver.FamilyMySQL
		if engineChoice {
			family = f.Field("engine").Value
		}
		collation := f.Field("collation").Value
		if family != sqlserver.FamilyMySQL {
			collation = "" // PostgreSQL : liste masquée, valeur ignorée
		}
		user, password := f.Field("userName").Value, f.Field("userPassword").Value
		if e := f.Field("existingUser"); e != nil && e.Value != newDatabaseUser {
			user, password = e.Value, "" // mot de passe gardé
		} else if e != nil && user == "" {
			password = "" // mot de passe proposé d'office par la page
		}
		v, err := p.Databases.AddDatabaseCollate(r.Context(), family, s.ID, f.Field("name").Value, user, password, collation)
		switch {
		case err != nil:
			p.actionFailed(r, err)
		case len(v) > 0:
			applyViolations(f, v)
		default:
			p.audit(r, "SITE_DATABASE_ADD", map[string]any{"site": s.DomainName, "database": f.Field("name").Value, "databaseUserName": user, "engine": family, "collation": collation})
			session.From(r.Context()).AddFlash("success", p.translator(r)("Database has been added."))
			http.Redirect(w, r, databasesURL(s), http.StatusFound)
			return
		}
	}
	f.Field("userPassword").Value = "" // jamais réaffiché
	p.render(w, r, "Frontend/Site/new-database.html.twig", map[string]any{"site": siteMap(s, nil), "form": f, "engineChoice": engineChoice, "freeUsers": len(free) > 0, "newDatabaseUser": newDatabaseUser, "formErrors": f.ErrorMessages(p.translator(r))})
}

// newDatabaseUser : choix « New user » du formulaire d'une base (jamais un nom d'utilisateur SQL,
// qui commence par une lettre).
const newDatabaseUser = "-new"

// attachableUsers : utilisateurs SQL sans base du site, sur les serveurs actifs (où les bases sont
// créées).
func (p *Panel) attachableUsers(r *http.Request, s *site.Site) ([]databases.FreeUser, error) {
	list, err := databases.FreeUsers(r.Context(), p.DB, s.ID)
	if err != nil || len(list) == 0 {
		return nil, err
	}
	active := map[int64]bool{}
	for _, family := range []string{sqlserver.FamilyMySQL, sqlserver.FamilyPostgreSQL} {
		sv, err := p.Databases.ActiveServerFor(r.Context(), family)
		if err == nil {
			active[sv.ID] = true
		} else if !errors.Is(err, databases.ErrNoServer) {
			return nil, err
		}
	}
	return slices.DeleteFunc(list, func(u databases.FreeUser) bool { return !active[u.ServerID] }), nil
}

// tokenOK vérifie le jeton CSRF id envoyé dans le champ « _token » d'un formulaire POST ;
// jeton faux : 403 et false. Jusqu'à G-198 (AG-21), ces actions (suppressions, redémarrages…)
// étaient des liens GET avec le jeton dans l'adresse : un clic milieu ou « ouvrir dans un
// onglet » les exécutait sans la confirmation, et le jeton restait dans l'historique. Les
// routes sont maintenant en POST : un GET répond 405 sans rien faire.
func (p *Panel) tokenOK(w http.ResponseWriter, r *http.Request, id string) bool {
	if session.From(r.Context()).ValidCSRF(id, r.PostFormValue("_token")) {
		return true
	}
	http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
	return false
}

// databaseOutcome : base ou utilisateur inconnu ou d'un autre site → liste des sites
// (comme le PHP) ; sinon message et retour à la liste des bases.
func (p *Panel) databaseOutcome(w http.ResponseWriter, r *http.Request, s *site.Site, err error, success string) {
	switch {
	case errors.Is(err, databases.ErrNotFound):
		http.Redirect(w, r, "/", http.StatusFound)
		return
	case err != nil:
		p.actionFailed(r, err)
	default:
		session.From(r.Context()).AddFlash("success", p.translator(r)(success))
	}
	http.Redirect(w, r, databasesURL(s), http.StatusFound)
}

// databaseDelete supprime une base du site (POST, jeton « database-delete »).
func (p *Panel) databaseDelete(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok || !p.tokenOK(w, r, "database-delete") {
		return
	}
	name := r.PathValue("databaseName")
	err := p.Databases.DeleteDatabase(r.Context(), s.ID, name)
	if err == nil {
		p.audit(r, "SITE_DATABASE_DELETE", map[string]any{"site": s.DomainName, "database": name})
	}
	p.databaseOutcome(w, r, s, err, "Database has been deleted.")
}

// databaseUserNew : création d'un utilisateur SQL sur une base du site.
func (p *Panel) databaseUserNew(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	f, list, err := p.databaseUserForm(r, s)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	dbField := f.Field("database")
	if r.Method == http.MethodPost && f.Submitted(r) && f.Bind(r, session.From(r.Context()).ValidCSRF) {
		// Nom mis en minuscules avant le contrôle.
		user := asciiToLower(f.Field("userName").Value)
		f.Field("userName").Value = user
		dbID, _ := strconv.ParseInt(dbField.Value, 10, 64)
		v, err := p.Databases.AddUser(r.Context(), s.ID, dbID, user, f.Field("password").Value, f.Field("permissions").Value)
		switch {
		case err != nil:
			p.actionFailed(r, err)
		case len(v) > 0:
			applyViolations(f, v)
		default:
			p.audit(r, "SITE_DATABASE_USER_ADD", map[string]any{"site": s.DomainName, "databaseUserName": user, "permissions": f.Field("permissions").Value, "database": optionLabel(dbField)})
			session.From(r.Context()).AddFlash("success", p.translator(r)("Database User has been added."))
			http.Redirect(w, r, databasesURL(s), http.StatusFound)
			return
		}
	}
	f.Field("password").Value = ""
	// Ajout refusé depuis la fenêtre de la page Databases : page réaffichée, fenêtre rouverte avec
	// la saisie (mot de passe à ressaisir) et les erreurs ; la page d'ajout seule reste pour un GET.
	if r.Method == http.MethodPost {
		p.renderSiteDatabases(w, r, s, f, f.ErrorMessages(p.translator(r)), true)
		return
	}
	p.render(w, r, "Frontend/Site/new-database-user.html.twig", map[string]any{"site": siteMap(s, nil), "form": f, "databases": list,
		"databaseUser": map[string]any{"userName": f.Field("userName").Value}, "formErrors": f.ErrorMessages(p.translator(r))})
}

// databaseUserForm : formulaire d'ajout d'un utilisateur SQL du site (page d'ajout et fenêtre
// de la page Databases), et noms des bases du site.
func (p *Panel) databaseUserForm(r *http.Request, s *site.Site) (*form.Form, []any, error) {
	dbs, err := p.Databases.SiteDatabases(r.Context(), s.ID)
	if err != nil {
		return nil, nil, err
	}
	f := form.New("site_database_user", "/site/"+s.DomainName+"/database/user/new")
	f.Add(&form.Field{Name: "userName", Kind: form.Text, Required: true, Label: "Database User Name", Attr: sqlNameAttributes()})
	f.Add(&form.Field{Name: "password", Kind: form.Text, Required: true, Label: "Database User Password", Attr: largeInputAttributes()})
	f.Add(&form.Field{Name: "permissions", Kind: form.Choice, Required: true, Label: "Permissions", Attr: largeSelectAttributes(), Options: permissionOptions, Value: mysqladmin.PermReadWrite})
	dbField := &form.Field{Name: "database", Kind: form.Choice, Required: true, Label: "Database", Attr: largeSelectAttributes()}
	list := []any{}
	for _, d := range dbs {
		dbField.Options = append(dbField.Options, form.Option{Value: strconv.FormatInt(d.ID, 10), Label: d.Name})
		list = append(list, map[string]any{"name": d.Name})
	}
	f.Add(dbField)
	f.Add(button("Add Database User"))
	return f, list, nil
}

// optionLabel renvoie le libellé de l'option choisie dans le champ.
func optionLabel(f *form.Field) string {
	for _, o := range f.Options {
		if o.Value == f.Value {
			return o.Label
		}
	}
	return ""
}

// asciiToLower met en minuscules les seules lettres ASCII (comme strtolower du PHP).
func asciiToLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

// databaseUserEdit : nouveau mot de passe et droits d'un utilisateur SQL, restreint aux
// utilisateurs des bases du site (S7) ; utilisateur inconnu : retour à la liste des sites.
func (p *Panel) databaseUserEdit(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	u, err := p.Databases.SiteUser(r.Context(), s.ID, r.PathValue("databaseUserName"))
	if errors.Is(err, databases.ErrNotFound) {
		p.databaseUserAttach(w, r, s)
		return
	}
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	f := form.New("site_database_user_edit", "/site/"+s.DomainName+"/database/user/edit/"+u.UserName)
	f.Add(&form.Field{Name: "userName", Kind: form.Text, Disabled: true, Label: "Database User Name", Attr: largeInputAttributes(), Value: u.UserName})
	f.Add(&form.Field{Name: "password", Kind: form.Text, Required: true, Label: "Database User Password", Attr: largeInputAttributes()})
	f.Add(&form.Field{Name: "permissions", Kind: form.Choice, Required: true, Label: "Permissions", Attr: largeSelectAttributes(), Options: permissionOptions, Value: u.Permissions})
	f.Add(&form.Field{Name: "databaseName", Kind: form.Text, Disabled: true, Label: "Database", Attr: largeInputAttributes(), Value: u.Database.Name})
	f.Add(button("Save"))
	if r.Method == http.MethodPost && f.Submitted(r) && f.Bind(r, session.From(r.Context()).ValidCSRF) {
		v, err := p.Databases.EditUser(r.Context(), s.ID, u.UserName, f.Field("password").Value, f.Field("permissions").Value)
		switch {
		case err != nil:
			p.actionFailed(r, err)
		case len(v) > 0:
			applyViolations(f, v)
		default:
			p.audit(r, "SITE_DATABASE_USER_EDIT", map[string]any{"site": s.DomainName, "databaseUserName": u.UserName, "permissions": f.Field("permissions").Value, "database": u.Database.Name})
			session.From(r.Context()).AddFlash("success", p.translator(r)("Database User has been updated."))
			http.Redirect(w, r, databasesURL(s), http.StatusFound)
			return
		}
	}
	f.Field("password").Value = ""
	setHint(f.Field("password"), p.Databases.PasswordHint(r.Context(), "database_user", u.ID))
	p.render(w, r, "Frontend/Site/edit-database-user.html.twig", map[string]any{"site": siteMap(s, nil), "form": f,
		"databaseUser": map[string]any{"userName": u.UserName, "permissions": u.Permissions, "database": map[string]any{"name": u.Database.Name}}, "free": false, "formErrors": f.ErrorMessages(p.translator(r))})
}

// databaseUserAttach : page de modification d'un utilisateur SQL sans base (G-465), pour le
// rattacher à une base du site, sur son serveur ; mot de passe vide : gardé. Utilisateur inconnu :
// retour à la liste des sites.
func (p *Panel) databaseUserAttach(w http.ResponseWriter, r *http.Request, s *site.Site) {
	u, err := p.Databases.FreeUser(r.Context(), s.ID, r.PathValue("databaseUserName"))
	if errors.Is(err, databases.ErrNotFound) {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	dbs, err := p.Databases.SiteDatabases(r.Context(), s.ID)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	choices := [][2]string{}
	for _, d := range dbs {
		if d.ServerID == u.ServerID {
			choices = append(choices, [2]string{strconv.FormatInt(d.ID, 10), d.Name})
		}
	}
	f := form.New("site_database_user_edit", "/site/"+s.DomainName+"/database/user/edit/"+u.UserName)
	f.Add(&form.Field{Name: "userName", Kind: form.Text, Disabled: true, Label: "Database User Name", Attr: largeInputAttributes(), Value: u.UserName})
	f.Add(&form.Field{Name: "password", Kind: form.Text, Label: "Database User Password", Attr: largeInputAttributes()})
	f.Add(&form.Field{Name: "permissions", Kind: form.Choice, Required: true, Label: "Permissions", Attr: largeSelectAttributes(), Options: permissionOptions, Value: u.Permissions})
	f.Add(selectField("database", "Database", "", choices))
	f.Add(button("Save"))
	if r.Method == http.MethodPost && f.Submitted(r) && f.Bind(r, session.From(r.Context()).ValidCSRF) {
		dbID, _ := strconv.ParseInt(f.Field("database").Value, 10, 64)
		v, err := p.Databases.AddUser(r.Context(), s.ID, dbID, u.UserName, f.Field("password").Value, f.Field("permissions").Value)
		switch {
		case err != nil:
			p.actionFailed(r, err)
		case len(v) > 0:
			applyViolations(f, v)
		default:
			p.audit(r, "SITE_DATABASE_USER_ADD", map[string]any{"site": s.DomainName, "databaseUserName": u.UserName, "permissions": f.Field("permissions").Value, "database": optionLabel(f.Field("database"))})
			session.From(r.Context()).AddFlash("success", p.translator(r)("Database User has been updated."))
			http.Redirect(w, r, databasesURL(s), http.StatusFound)
			return
		}
	}
	f.Field("password").Value = ""
	setHint(f.Field("password"), p.Databases.PasswordHint(r.Context(), "database_free_user", u.ID))
	p.render(w, r, "Frontend/Site/edit-database-user.html.twig", map[string]any{"site": siteMap(s, nil), "form": f, "free": true, "lastDatabase": u.LastDatabase, "canAttach": len(choices) > 0,
		"databaseUser": map[string]any{"userName": u.UserName, "permissions": u.Permissions, "database": map[string]any{"name": ""}}, "formErrors": f.ErrorMessages(p.translator(r))})
}

// databaseUserDelete supprime un utilisateur SQL du site (POST, jeton
// « database-user-delete ») sur le serveur de sa base (le PHP : serveur actif).
func (p *Panel) databaseUserDelete(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok || !p.tokenOK(w, r, "database-user-delete") {
		return
	}
	name := r.PathValue("databaseUserName")
	err := p.Databases.DeleteUser(r.Context(), s.ID, name)
	if err == nil {
		p.audit(r, "SITE_DATABASE_USER_DELETE", map[string]any{"site": s.DomainName, "databaseUserName": name})
	}
	p.databaseOutcome(w, r, s, err, "Database User has been deleted.")
}
