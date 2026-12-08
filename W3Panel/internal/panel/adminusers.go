package panel

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"w3panel/internal/account"
	"w3panel/internal/form"
	"w3panel/internal/session"
	"w3panel/internal/validate"
	"w3panel/internal/web"
)

// registerAdminUserPages : administration des utilisateurs, zone /admin (ROLE_ADMIN).
func (p *Panel) registerAdminUserPages(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/users", p.adminUsers)
	mux.HandleFunc("GET /admin/user/new", p.adminUserNew)
	mux.HandleFunc("POST /admin/user/new", p.adminUserNew)
	mux.HandleFunc("GET /admin/user/edit/{id}", p.adminUserEdit)
	mux.HandleFunc("POST /admin/user/edit/{id}", p.adminUserEdit)
	mux.HandleFunc("POST /admin/user/delete/{id}", p.adminUserDelete)
}

// adminUserView : utilisateur pour les gabarits d'administration (rôle, statut, sites et
// hasSite(site) du PHP).
func adminUserView(u *account.User, role string, active bool, domains []string) map[string]any {
	set := map[string]bool{}
	sites := []any{}
	for _, d := range domains {
		set[d] = true
		sites = append(sites, map[string]any{"domainName": d})
	}
	v := map[string]any{"role": role, "status": active, "roleName": roleNames[role], "sites": sites,
		"hasSite": func(site map[string]any) bool { d, _ := site["domainName"].(string); return set[d] }}
	if u != nil {
		v["id"], v["userName"], v["firstName"], v["lastName"], v["email"] = u.ID, u.UserName, u.FirstName, u.LastName, u.Email
	}
	return v
}

// adminUsers : liste triée par identifiant, sans l'utilisateur connecté.
func (p *Panel) adminUsers(w http.ResponseWriter, r *http.Request) {
	f, err := p.adminUserForm(r, "admin_user", "/admin/user/new", false, func(_ int64, name string) bool { return name == account.DefaultTimezone })
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	p.renderUsers(w, r, f, adminUserView(nil, account.RoleAdmin, true, nil), nil, false)
}

// renderUsers : liste des comptes, avec le formulaire d'ajout dans une fenêtre (form et view :
// remplis après un ajout refusé ; open : fenêtre ouverte au chargement, messages dedans).
func (p *Panel) renderUsers(w http.ResponseWriter, r *http.Request, f *form.Form, view any, formErrors []string, open bool) {
	ctx := r.Context()
	me := CurrentUser(ctx)
	users, userSites, err := account.Repo{DB: p.DB}.AdminList(ctx)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	list := []any{}
	for i := range users {
		u := &users[i]
		if u.ID != me.ID {
			list = append(list, adminUserView(u, u.Role, u.Active, userSites[u.ID]))
		}
	}
	sites, err := p.allSites(ctx, 0)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	p.render(w, r, "Admin/User/index.html.twig", map[string]any{"users": list, "sites": sites, "form": f, "user": view,
		"formErrors": nonNil(formErrors), "addDialogOpen": open})
}

// allSites : sites triés par domaine (cases à cocher des formulaires).
func (p *Panel) allSites(ctx context.Context, exclude int64) ([]any, error) {
	// Client actuel de chaque site, autre que le compte exclude (fiche de ce compte) : un site
	// n'a qu'un client (règle du 6 déc. 2026) ; les administrateurs et gestionnaires ne
	// comptent pas.
	clients, err := account.SiteClients(ctx, p.DB, exclude)
	if err != nil {
		return nil, err
	}
	rows, err := p.DB.QueryContext(ctx, `SELECT id, domain_name FROM site ORDER BY domain_name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []any{}
	for rows.Next() {
		var id int64
		var d string
		if err := rows.Scan(&id, &d); err != nil {
			return nil, err
		}
		out = append(out, map[string]any{"id": id, "domainName": d, "client": clients[d]})
	}
	return out, rows.Err()
}

// adminUserForm construit le formulaire de création (« admin_user ») ou de modification
// (« admin_user_edit », mot de passe facultatif) d'un utilisateur ; tzSelected désigne le
// fuseau présélectionné.
func (p *Panel) adminUserForm(r *http.Request, name, action string, edit bool, tzSelected func(int64, string) bool) (*form.Form, error) {
	f := form.New(name, action)
	lg := []form.Attr{{Key: "class", Value: "form-control form-control-lg"}}
	sel := []form.Attr{{Key: "class", Value: "form-select form-select-lg"}}
	f.Add(&form.Field{Name: "userName", Kind: form.Text, Required: true, Label: "User Name", Attr: lg})
	f.Add(&form.Field{Name: "email", Kind: form.Email, Required: true, Label: "E-Mail", Attr: lg})
	f.Add(&form.Field{Name: "firstName", Kind: form.Text, Required: true, Label: "First Name", Attr: lg})
	f.Add(&form.Field{Name: "lastName", Kind: form.Text, Required: true, Label: "Last Name", Attr: lg})
	f.Add(&form.Field{Name: "plainPassword", Kind: form.Text, Required: !edit, Label: "Password", Attr: lg})
	f.Add(&form.Field{Name: "status", Kind: form.Choice, Required: true, Label: "Status", Attr: sel, Value: "1",
		Options: []form.Option{{Value: "1", Label: "Active"}, {Value: "0", Label: "Not Active"}}})
	role := &form.Field{Name: "role", Kind: form.Choice, Required: true, Label: "Role", Attr: sel, Value: account.RoleAdmin}
	for _, o := range account.Roles {
		role.Options = append(role.Options, form.Option{Value: o.Value, Label: o.Label})
	}
	f.Add(role)
	tz, err := p.timezoneField(r, tzSelected)
	if err != nil {
		return nil, err
	}
	f.Add(tz)
	f.Add(&form.Field{Name: "sites", Kind: form.Text, Label: "Sites", Attr: []form.Attr{{Key: "class", Value: "d-none"}}})
	label := "Add User"
	if edit {
		label = "Save"
	}
	f.Add(&form.Field{Name: "submit", Kind: form.Submit, Label: label, Attr: []form.Attr{{Key: "class", Value: "btn btn-blue btn-lg"}}})
	return f, nil
}

// bindAdminUser lit et contrôle le formulaire ; renvoie la saisie normalisée, le statut et
// les sites retenus (le formulaire porte les erreurs).
func (p *Panel) bindAdminUser(ctx context.Context, f *form.Form, excludeID int64, edit bool) (account.NewUser, bool, []string, error) {
	tzID, _ := strconv.ParseInt(f.Field("timezone").Value, 10, 64)
	n := account.NewUser{
		UserName: f.Field("userName").Value, Email: f.Field("email").Value, FirstName: f.Field("firstName").Value,
		LastName: f.Field("lastName").Value, Password: f.Field("plainPassword").Value, TimezoneID: tzID, Role: f.Field("role").Value,
	}
	n.Normalize()
	viol, err := n.ValidateFor(ctx, p.DB, excludeID, !edit)
	if err != nil {
		return n, false, nil, err
	}
	status := f.Field("status").Value
	if status != "1" && status != "0" {
		viol["status"] = append(viol["status"], validate.MsgChoice)
	}
	if !account.ValidRole(n.Role) {
		viol["role"] = append(viol["role"], validate.MsgChoice)
	}
	domains, msgs, err := account.ResolveSites(ctx, p.DB, n.Role, f.Field("sites").Value, excludeID)
	if err != nil {
		return n, false, nil, err
	}
	viol["sites"] = append(viol["sites"], msgs...)
	for field, m := range viol {
		if fd := f.Field(field); fd != nil {
			fd.Errors = append(fd.Errors, m...)
		}
	}
	f.Field("userName").Value, f.Field("firstName").Value, f.Field("lastName").Value, f.Field("email").Value = n.UserName, n.FirstName, n.LastName, n.Email
	return n, status == "1", domains, nil
}

// userEventData prépare les données de l'événement de création ou de modification d'un utilisateur.
func userEventData(n account.NewUser, domains []string) map[string]any {
	return map[string]any{"userName": n.UserName, "firstName": n.FirstName, "lastName": n.LastName, "email": n.Email, "role": n.Role, "sites": strings.Join(domains, ", ")}
}

// adminUserNew : création d'un utilisateur (fuseau account.DefaultTimezone proposé). Un mot
// de passe vide est refusé (le PHP l'acceptait : empty_data null sans NotBlank).
func (p *Panel) adminUserNew(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	f, err := p.adminUserForm(r, "admin_user", "/admin/user/new", false, func(_ int64, name string) bool { return name == account.DefaultTimezone })
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	sites, err := p.allSites(ctx, 0)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	s := session.From(ctx)
	view := adminUserView(nil, account.RoleAdmin, true, nil)
	if r.Method == http.MethodPost && f.Submitted(r) && f.Bind(r, s.ValidCSRF) {
		n, active, domains, err := p.bindAdminUser(ctx, f, 0, false)
		if err != nil {
			p.renderInternalError(w, r, err)
			return
		}
		view = adminUserView(nil, n.Role, active, strings.Split(f.Field("sites").Value, ","))
		if f.Valid() {
			if _, err := account.CreateUser(ctx, p.DB, n, active, domains, p.Now()); err != nil {
				p.actionFailed(r, err)
			} else {
				p.audit(r, account.EventAdminUserAdd, userEventData(n, domains))
				s.AddFlash("success", p.translator(r)("User has been added."))
				http.Redirect(w, r, "/admin/users", http.StatusFound)
				return
			}
		}
	}
	// Ajout refusé depuis la fenêtre de la liste : liste réaffichée, fenêtre rouverte avec la saisie
	// et les messages ; la page « New User » seule reste pour un GET.
	if r.Method == http.MethodPost {
		p.renderUsers(w, r, f, view, f.ErrorMessages(p.translator(r)), true)
		return
	}
	p.render(w, r, "Admin/User/new.html.twig", map[string]any{"user": view, "sites": sites, "form": f, "formErrors": f.ErrorMessages(p.translator(r))})
}

// adminUserEdit : modification d'un utilisateur. Utilisateur inconnu : retour à la liste ;
// retrait du rôle au dernier administrateur refusé. Un nouveau mot de passe ferme les autres
// sessions de ce compte (le PHP les laissait ouvertes).
func (p *Panel) adminUserEdit(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	repo := account.Repo{DB: p.DB}
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	u, err := repo.ByID(ctx, id)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	if u == nil {
		http.Redirect(w, r, "/admin/users", http.StatusFound)
		return
	}
	current, err := repo.SitesOf(ctx, u.ID)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	action := "/admin/user/edit/" + strconv.FormatInt(u.ID, 10)
	f, err := p.adminUserForm(r, "admin_user_edit", action, true, func(tid int64, _ string) bool { return u.TimezoneID.Valid && u.TimezoneID.Int64 == tid })
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	f.Field("userName").Value, f.Field("email").Value, f.Field("firstName").Value, f.Field("lastName").Value = u.UserName, u.Email, u.FirstName, u.LastName
	f.Field("status").Value, f.Field("role").Value = map[bool]string{true: "1", false: "0"}[u.Active], u.Role
	f.Field("sites").Value = strings.Join(current, ",")
	sites, err := p.allSites(ctx, u.ID)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	s := session.From(ctx)
	view := adminUserView(u, u.Role, u.Active, current)
	if r.Method == http.MethodPost && f.Submitted(r) && f.Bind(r, s.ValidCSRF) {
		n, active, domains, err := p.bindAdminUser(ctx, f, u.ID, true)
		if err != nil {
			p.renderInternalError(w, r, err)
			return
		}
		view = adminUserView(u, n.Role, active, strings.Split(f.Field("sites").Value, ","))
		if f.Valid() {
			err := account.UpdateUser(ctx, p.DB, u.ID, n, active, domains, p.Now())
			switch {
			case errors.Is(err, account.ErrLastAdmin):
				f.Field("role").Errors = append(f.Field("role").Errors, account.MsgLastAdmin)
			case errors.Is(err, sql.ErrNoRows):
				http.Redirect(w, r, "/admin/users", http.StatusFound)
				return
			case err != nil:
				p.actionFailed(r, err)
			default:
				if n.Password != "" {
					p.closeOtherSessions(r, u.ID)
				}
				data := userEventData(n, domains)
				data["status"] = map[bool]int{true: 1, false: 0}[active]
				if n.Password != "" {
					data["password"] = "changed" // G-271 : comme l'API
				}
				p.audit(r, account.EventAdminUserUpdate, data)
				s.AddFlash("success", p.translator(r)("User has been updated."))
				http.Redirect(w, r, action, http.StatusFound)
				return
			}
		}
		f.Field("plainPassword").Value = n.Password
	}
	p.render(w, r, "Admin/User/edit.html.twig", map[string]any{"user": view, "sites": sites, "form": f, "formErrors": f.ErrorMessages(p.translator(r))})
}

// adminUserDelete supprime un utilisateur (jeton « delete-user ») par account.DeleteUser,
// comme l'API et wpanelctl (G-211, AG-62) : dernier administrateur actif refusé, sessions
// fermées, clés d'API révoquées. Se supprimer soi-même est ignoré ; l'événement est écrit
// après la suppression (AF-8).
func (p *Panel) adminUserDelete(w http.ResponseWriter, r *http.Request) {
	if !p.tokenOK(w, r, "delete-user") {
		return
	}
	ctx := r.Context()
	me := CurrentUser(ctx)
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if id != me.ID {
		repo := account.Repo{DB: p.DB}
		u, err := repo.ByID(ctx, id)
		if err != nil {
			p.renderInternalError(w, r, err)
			return
		}
		if u != nil {
			var keys account.KeyRevoker // interface nil, pas un *apikey.Store nil
			if p.APIKeys != nil {
				keys = p.APIKeys
			}
			res, err := repo.DeleteUser(ctx, u.ID, keys)
			switch {
			case errors.Is(err, account.ErrLastAdmin):
				session.From(ctx).AddFlash("danger", p.translator(r)(account.MsgLastAdmin))
			case err != nil:
				p.actionFailed(r, err)
			default:
				p.audit(r, account.EventAdminUserDelete, map[string]any{"userName": u.UserName, "firstName": u.FirstName, "lastName": u.LastName, "email": u.Email, "role": u.Role})
				p.keysRevoked(r, u, res)
				session.From(ctx).AddFlash("success", p.translator(r)("Customer has been deleted."))
			}
		}
	}
	http.Redirect(w, r, "/admin/users", http.StatusFound)
}

// keysRevoked journalise la révocation des clés d'API du compte supprimé (AX-3) : elles ne servaient déjà
// plus (compte introuvable), elles apparaissent maintenant révoquées dans la liste. Échec
// journalisé seulement : la suppression du compte est faite.
func (p *Panel) keysRevoked(r *http.Request, u *account.User, res account.Deleted) {
	if res.KeysErr != nil {
		web.LoggerFrom(r.Context()).Warn("clés d'API du compte supprimé non révoquées", "utilisateur", u.UserName, "erreur", res.KeysErr)
	} else if res.RevokedKeys > 0 {
		p.audit(r, "API_KEY_REVOKE", map[string]any{"user": u.UserName, "count": res.RevokedKeys, "reason": "user deleted"})
	}
}
