package panel

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"net/http"
	"os"
	"strconv"
	"strings"

	"w3panel/internal/account"
	"w3panel/internal/form"
	"w3panel/internal/session"
)

// adminCreationForm construit le formulaire du premier administrateur (fuseau par défaut
// account.DefaultTimezone), plus le jeton d'installation.
func (p *Panel) adminCreationForm(r *http.Request) (*form.Form, error) {
	f := form.New("user_admin_user_creation", "/admin/user/creation")
	lg := func(ph string) []form.Attr {
		return []form.Attr{{Key: "class", Value: "form-control form-control-lg"}, {Key: "placeholder", Value: ph}}
	}
	// Jeton d'installation (audit AE-1) : sans lui, n'importe quel visiteur pouvait créer
	// l'administrateur avant l'opérateur. Rempli par le lien affiché à l'installation
	// (« #setup=<jeton> », G-048) ; champ texte pour qu'il soit gardé si le formulaire est
	// réaffiché avec une erreur (un champ mot de passe revient toujours vide).
	f.Add(&form.Field{Name: "setupToken", Kind: form.Text, Required: true, Mapped: false, Label: "Setup Token",
		Attr: []form.Attr{{Key: "class", Value: "form-control form-control-lg font-mono"}, {Key: "autocomplete", Value: "off"},
			{Key: "spellcheck", Value: "false"}, {Key: "data-fill-from-hash", Value: "setup"}}})
	f.Add(&form.Field{Name: "userName", Kind: form.Text, Required: true, Label: "User Name", Attr: lg("john.doe")})
	f.Add(&form.Field{Name: "email", Kind: form.Email, Required: true, Label: "E-Mail", Attr: lg("john@doe.com")})
	f.Add(&form.Field{Name: "firstName", Kind: form.Text, Required: true, Label: "First Name", Attr: lg("John")})
	f.Add(&form.Field{Name: "lastName", Kind: form.Text, Required: true, Label: "Last Name", Attr: lg("Doe")})
	f.Add(&form.Field{Name: "plainPassword", Kind: form.Password, Required: true, Label: "Password",
		Attr: []form.Attr{{Key: "class", Value: "form-control form-control-lg"}, {Key: "placeholder", Value: "********************"}, {Key: "autocomplete", Value: "new-password"}}})
	tz := &form.Field{Name: "timezone", Kind: form.Choice, Required: true, Label: "Timezone", Attr: []form.Attr{{Key: "class", Value: "form-select form-select-lg"}}}
	rows, err := p.DB.QueryContext(r.Context(), `SELECT id, name FROM timezone ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, err
		}
		v := strconv.FormatInt(id, 10)
		tz.Options = append(tz.Options, form.Option{Value: v, Label: name})
		if name == account.DefaultTimezone {
			tz.Value = v
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	f.Add(tz)
	f.Add(&form.Field{Name: "acceptLicenseTermsPrivacyPolicy", Kind: form.Checkbox, Required: true, Mapped: false,
		Label: "Accept License Terms and Privacy Policy", Attr: []form.Attr{{Key: "class", Value: "form-check-input"}}})
	f.Add(&form.Field{Name: "submit", Kind: form.Submit, Label: "Create User", Attr: []form.Attr{{Key: "class", Value: "btn btn-lg btn-blue btn-create-user"}}})
	return f, nil
}

// adminUserCreation : création du premier administrateur, page publique tant que la table
// user est vide, avec jeton d'installation exigé. Une fois un compte
// créé : retour à /login.
func (p *Panel) adminUserCreation(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	n, err := account.Repo{DB: p.DB}.Count(ctx)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	if n > 0 {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	f, err := p.adminCreationForm(r)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	s := session.From(ctx)
	if r.Method == http.MethodPost && f.Submitted(r) && f.Bind(r, s.ValidCSRF) {
		tzID, _ := strconv.ParseInt(f.Field("timezone").Value, 10, 64)
		nu := account.NewUser{
			UserName: f.Field("userName").Value, Email: f.Field("email").Value,
			FirstName: f.Field("firstName").Value, LastName: f.Field("lastName").Value,
			Password: f.Field("plainPassword").Value, TimezoneID: tzID, Role: account.RoleAdmin,
		}
		if !p.validSetupToken(f.Field("setupToken").Value) {
			f.Field("setupToken").Errors = append(f.Field("setupToken").Errors, msgInvalidSetupToken)
		}
		nu.Normalize()
		viol, err := nu.Validate(ctx, p.DB)
		if err != nil {
			p.renderInternalError(w, r, err)
			return
		}
		for field, msgs := range viol {
			if fd := f.Field(field); fd != nil {
				fd.Errors = append(fd.Errors, msgs...)
			}
		}
		if f.Valid() {
			_, err := account.CreateFirstAdmin(ctx, p.DB, nu, p.Now())
			if errors.Is(err, account.ErrNotFirstUser) {
				http.Redirect(w, r, "/login", http.StatusFound)
				return
			}
			if err != nil {
				p.renderInternalError(w, r, err)
				return
			}
			// Jeton à usage unique : supprimé dès que l'administrateur existe.
			if err := os.Remove(p.SetupTokenFile); err != nil && !errors.Is(err, os.ErrNotExist) {
				p.Log.Warn("jeton d'installation non supprimé", "fichier", p.SetupTokenFile, "erreur", err)
			}
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		// Valeurs normalisées réaffichées, mot de passe jamais (always_empty).
		f.Field("userName").Value, f.Field("firstName").Value, f.Field("lastName").Value, f.Field("email").Value = nu.UserName, nu.FirstName, nu.LastName, nu.Email
	}
	p.render(w, r, "Frontend/User/admin-user-creation.html.twig", map[string]any{"form": f, "formErrors": f.ErrorMessages(p.translator(r))})
}

// msgInvalidSetupToken : jeton d'installation absent ou faux.
const msgInvalidSetupToken = "Invalid setup token. It was shown at the end of the installation and is stored in the setup token file; without it, create the administrator with wpanelctl user:add."

// validSetupToken compare, en temps constant, le jeton saisi à celui écrit par w3panel-setup.
// Fichier non configuré, absent, illisible ou jeton de moins de 16 caractères : refus.
func (p *Panel) validSetupToken(given string) bool {
	if p.SetupTokenFile == "" {
		return false
	}
	want, err := os.ReadFile(p.SetupTokenFile)
	want = bytes.TrimSpace(want)
	if err != nil || len(want) < 16 {
		return false
	}
	return subtle.ConstantTimeCompare(want, []byte(strings.TrimSpace(given))) == 1
}
