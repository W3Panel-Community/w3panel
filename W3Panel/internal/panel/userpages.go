package panel

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"w3panel/internal/account"
	"w3panel/internal/auth"
	"w3panel/internal/form"
	"w3panel/internal/session"
	"w3panel/internal/store"
	"w3panel/internal/validate"
	"w3panel/internal/web"
)

// Pages du compte connecté (Frontend\UserController), lecture des annonces
// (AppController::setAnnouncementRead) et tableau de bord.
func (p *Panel) registerUserPages(mux *http.ServeMux) {
	mux.HandleFunc("GET /settings", p.userSettings)
	mux.HandleFunc("POST /settings", p.userSettings)
	mux.HandleFunc("GET /settings/theme", p.userTheme)
	mux.HandleFunc("POST /settings/theme", p.userTheme)
	mux.HandleFunc("GET /security", p.userSecurity)
	mux.HandleFunc("GET /security/enable/mfa", p.enableMFA)
	mux.HandleFunc("POST /security/enable/mfa", p.enableMFA)
	mux.HandleFunc("GET /user/security/disable/mfa", p.disableMFA)
	mux.HandleFunc("POST /user/security/disable/mfa", p.disableMFA)
	mux.HandleFunc("POST /announcement/read", p.announcementRead)
	mux.HandleFunc("GET /dashboard", p.dashboard)
}

// sessionKeyMFAEnroll : secret proposé à l'enrôlement, gardé en session entre l'affichage du
// QR code et la saisie du code.
const sessionKeyMFAEnroll = "mfa_enroll_secret"

// timezoneField : liste des fuseaux triée par id (EntityType Timezone, choice_label name).
func (p *Panel) timezoneField(r *http.Request, selected func(id int64, name string) bool) (*form.Field, error) {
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
		if selected(id, name) {
			tz.Value = v
		}
	}
	return tz, rows.Err()
}

// settingsForm : UserSettingsType + bouton du contrôleur. L'identifiant est désactivé par un
// attribut (comme le PHP), donc rendu après « required ».
func (p *Panel) settingsForm(r *http.Request, u *account.User) (*form.Form, error) {
	f := form.New("user_settings", "/settings")
	lg := []form.Attr{{Key: "class", Value: "form-control form-control-lg"}}
	f.Add(&form.Field{Name: "userName", Kind: form.Text, Required: true, Label: "User Name", Value: u.UserName,
		Attr: []form.Attr{{Key: "class", Value: "form-control form-control-lg"}, {Key: "disabled", Value: "disabled"}}})
	f.Add(&form.Field{Name: "email", Kind: form.Email, Required: true, Label: "E-Mail", Attr: lg, Value: u.Email})
	f.Add(&form.Field{Name: "firstName", Kind: form.Text, Required: true, Label: "First Name", Attr: lg, Value: u.FirstName})
	f.Add(&form.Field{Name: "lastName", Kind: form.Text, Required: true, Label: "Last Name", Attr: lg, Value: u.LastName})
	f.Add(&form.Field{Name: "plainPassword", Kind: form.Password, Label: "Password",
		Attr: []form.Attr{{Key: "class", Value: "form-control form-control-lg"}, {Key: "placeholder", Value: "********************"}, {Key: "autocomplete", Value: "new-password"}}})
	f.Add(currentPasswordField())
	tz, err := p.timezoneField(r, func(id int64, _ string) bool { return u.TimezoneID.Valid && u.TimezoneID.Int64 == id })
	if err != nil {
		return nil, err
	}
	f.Add(tz)
	f.Add(&form.Field{Name: "submit", Kind: form.Submit, Label: "Save", Attr: []form.Attr{{Key: "class", Value: "btn btn-blue btn-lg"}}})
	return f, nil
}

// currentPasswordField : mot de passe actuel, redemandé avant une action sensible (AF-24).
func currentPasswordField() *form.Field {
	return &form.Field{Name: "currentPassword", Kind: form.Password, Label: "Current Password",
		Attr: []form.Attr{{Key: "class", Value: "form-control form-control-lg"}, {Key: "autocomplete", Value: "current-password"}}}
}

// checkCurrentPassword ajoute au champ fd l'erreur du mot de passe actuel, vide ou faux ;
// renvoie une erreur seulement si la vérification n'a pas pu se faire.
func (p *Panel) checkCurrentPassword(r *http.Request, fd *form.Field, userID int64) error {
	if fd.Value == "" {
		fd.Errors = append(fd.Errors, validate.MsgNotBlank)
		return nil
	}
	err := p.Accounts.VerifyCurrentPassword(r.Context(), userID, fd.Value, requestClient(r))
	fd.Value = "" // jamais renvoyé dans la page
	switch {
	case errors.Is(err, account.ErrBadCurrentPassword):
		fd.Errors = append(fd.Errors, err.Error())
		return nil
	case errors.Is(err, account.ErrThrottled):
		fd.Errors = append(fd.Errors, p.throttleText(r))
		return nil
	default:
		return err
	}
}

// userSettings : UserController::settings. Un nouveau mot de passe ferme les autres
// sessions du compte (le PHP les laissait ouvertes) et exige le mot de passe actuel
// (AF-24 : le PHP ne le demandait pas).
func (p *Panel) userSettings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	u := CurrentUser(ctx)
	f, err := p.settingsForm(r, u)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	s := session.From(ctx)
	if r.Method == http.MethodPost && f.Submitted(r) && f.Bind(r, s.ValidCSRF) {
		f.Field("userName").Value = u.UserName // PRE_SUBMIT : identifiant réimposé
		tzID, _ := strconv.ParseInt(f.Field("timezone").Value, 10, 64)
		st := account.Settings{
			Email: f.Field("email").Value, FirstName: f.Field("firstName").Value, LastName: f.Field("lastName").Value,
			Password: f.Field("plainPassword").Value, TimezoneID: tzID,
		}
		st.Normalize()
		viol, err := st.Validate(ctx, p.DB, u.ID)
		if err != nil {
			p.renderInternalError(w, r, err)
			return
		}
		for field, msgs := range viol {
			if fd := f.Field(field); fd != nil {
				fd.Errors = append(fd.Errors, msgs...)
			}
		}
		if st.Password != "" {
			if err := p.checkCurrentPassword(r, f.Field("currentPassword"), u.ID); err != nil {
				p.renderInternalError(w, r, err)
				return
			}
		}
		f.Field("currentPassword").Value = ""
		if f.Valid() {
			if err := account.SaveSettings(ctx, p.DB, u.ID, st, p.Now()); err != nil {
				p.actionFailed(r, err)
			} else {
				if st.Password != "" {
					p.closeOtherSessions(r, u.ID)
					p.audit(r, account.EventUserPasswordChange, map[string]any{"userName": u.UserName})
				}
				if !strings.EqualFold(st.Email, u.Email) {
					p.audit(r, account.EventUserEmailChange, map[string]any{"userName": u.UserName, "oldEmail": u.Email, "email": st.Email})
				}
				s.AddFlash("success", p.translator(r)("The account information has been saved."))
				http.Redirect(w, r, "/settings", http.StatusFound)
				return
			}
		}
		f.Field("email").Value, f.Field("firstName").Value, f.Field("lastName").Value = st.Email, st.FirstName, st.LastName
	}
	p.render(w, r, "Frontend/User/Account/settings.html.twig", map[string]any{"form": f, "formErrors": f.ErrorMessages(p.translator(r))})
}

// closeOtherSessions : les autres sessions du compte sont supprimées ; un échec est journalisé
// sans annuler l'enregistrement déjà fait.
func (p *Panel) closeOtherSessions(r *http.Request, userID int64) {
	n, err := p.Sessions.DestroyOthers(r.Context(), userID, session.From(r.Context()))
	if err != nil {
		web.LoggerFrom(r.Context()).Error("fermeture des autres sessions", "erreur", err)
		return
	}
	if n > 0 {
		web.LoggerFrom(r.Context()).Info("autres sessions fermées", "utilisateur", userID, "nombre", n)
	}
}

// userSecurity : UserController::security.
func (p *Panel) userSecurity(w http.ResponseWriter, r *http.Request) {
	p.render(w, r, "Frontend/User/Account/security.html.twig", map[string]any{"user": userView(CurrentUser(r.Context()))})
}

// enableMFA : UserController::enableMfa. Un secret neuf est proposé à chaque enrôlement et
// n'est enregistré qu'une fois le code vérifié ; les autres sessions sont alors fermées.
func (p *Panel) enableMFA(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	u := CurrentUser(ctx)
	if u.MFA {
		http.Redirect(w, r, "/security", http.StatusFound)
		return
	}
	s := session.From(ctx)
	secret := s.Values[sessionKeyMFAEnroll]
	if len(secret) != auth.TOTPSecretLength {
		var err error
		if secret, err = auth.NewTOTPSecret(); err != nil {
			p.renderInternalError(w, r, err)
			return
		}
		s.Values = setValue(s.Values, sessionKeyMFAEnroll, secret)
		s.MarkDirty()
	}
	f := form.New("user_security_mfa_code", "/security/enable/mfa")
	f.Add(&form.Field{Name: "mfaCode", Kind: form.Text, Required: true, Mapped: false, Label: "Authentication Code",
		Attr: []form.Attr{{Key: "class", Value: "form-control form-control-lg mfa-code"}, {Key: "placeholder", Value: "Enter authentication code"}}})
	f.Add(&form.Field{Name: "submit", Kind: form.Submit, Label: "Save", Attr: []form.Attr{{Key: "class", Value: "btn btn-blue btn-lg btn-submit-mfa-code"}}})
	if r.Method == http.MethodPost && f.Submitted(r) && f.Bind(r, s.ValidCSRF) {
		code := f.Field("mfaCode").Value
		if code == "" {
			f.Field("mfaCode").Errors = append(f.Field("mfaCode").Errors, validate.MsgNotNull)
		} else {
			ok, err := account.EnableMFA(ctx, p.DB, u.ID, secret, code, p.Now())
			switch {
			case errors.Is(err, account.ErrMFAAlreadyEnabled):
				http.Redirect(w, r, "/security", http.StatusFound)
				return
			case err != nil:
				p.actionFailed(r, err)
			case !ok:
				f.Field("mfaCode").Errors = append(f.Field("mfaCode").Errors, validate.MsgNotValid)
			default:
				delete(s.Values, sessionKeyMFAEnroll)
				s.MarkDirty()
				p.closeOtherSessions(r, u.ID)
				p.audit(r, account.EventUserMFAEnable, map[string]any{"userName": u.UserName})
				s.AddFlash("success", p.translator(r)("Two-Factor Authentication has been enabled."))
				http.Redirect(w, r, "/security", http.StatusFound)
				return
			}
		}
		f.Field("mfaCode").Value = ""
	}
	view := userView(u)
	view["mfaSecret"] = secret
	p.render(w, r, "Frontend/User/Account/enable-mfa.html.twig", map[string]any{
		"qrCodeLink": auth.TOTPURI(secret, u.UserName, "wpanel"),
		"user":       view, "form": f, "formErrors": f.ErrorMessages(p.translator(r)),
	})
}

// disableMFA : UserController::disableMfa. Le PHP désactivait sur un simple lien (jeton
// « disable-mfa » dans l'URL) ; W3Panel affiche un formulaire qui redemande le mot de passe
// actuel (AF-24). Le secret est conservé en base (comme le PHP) mais le prochain
// enrôlement en propose un neuf.
func (p *Panel) disableMFA(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	u := CurrentUser(ctx)
	if !u.MFA {
		http.Redirect(w, r, "/security", http.StatusFound)
		return
	}
	s := session.From(ctx)
	f := form.New("user_security_disable_mfa", "/user/security/disable/mfa")
	f.Add(currentPasswordField())
	f.Add(&form.Field{Name: "submit", Kind: form.Submit, Label: "Disable Two-Factor Authentication", Attr: []form.Attr{{Key: "class", Value: "btn btn-danger"}}})
	if r.Method == http.MethodPost && f.Submitted(r) && f.Bind(r, s.ValidCSRF) {
		if err := p.checkCurrentPassword(r, f.Field("currentPassword"), u.ID); err != nil {
			p.renderInternalError(w, r, err)
			return
		}
		if f.Valid() {
			if err := (account.Repo{DB: p.DB}).SetMFA(ctx, u.ID, false, p.Now()); err != nil {
				p.actionFailed(r, err)
			} else {
				p.audit(r, account.EventUserMFADisable, map[string]any{"userName": u.UserName})
				s.AddFlash("success", p.translator(r)("Two-Factor Authentication has been disabled."))
			}
			http.Redirect(w, r, "/security", http.StatusFound)
			return
		}
	}
	p.render(w, r, "Frontend/User/Account/disable-mfa.html.twig", map[string]any{"form": f, "formErrors": f.ErrorMessages(p.translator(r))})
}

// announcementRead : AppController::setAnnouncementRead. Si l'annonce désignée appartient à
// l'utilisateur, toutes ses annonces non lues passent à lues ; réponse vide dans tous les
// cas. Jeton « announcement-read » exigé (le PHP n'en demandait pas).
func (p *Panel) announcementRead(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	u := CurrentUser(ctx)
	_ = r.ParseForm() // urlencodé seulement : pas de multipart (audit AE-3)
	id, _ := strconv.ParseInt(r.PostForm.Get("announcementId"), 10, 64)
	if id == 0 || !session.From(ctx).ValidCSRF("announcement-read", r.PostForm.Get("_token")) {
		return
	}
	var owner int64
	if err := p.DB.QueryRowContext(ctx, `SELECT user_id FROM announcement WHERE id = ?`, id).Scan(&owner); err != nil || owner != u.ID {
		return
	}
	if _, err := p.DB.ExecContext(ctx, `UPDATE announcement SET is_read = 1, updated_at = ? WHERE user_id = ? AND is_read = 0`, store.FormatTime(p.Now()), u.ID); err != nil {
		web.LoggerFrom(ctx).Error("annonces lues", "erreur", err)
	}
}
