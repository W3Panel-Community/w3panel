package panel

import (
	"net/http"
	"strings"

	"w3panel/internal/filemanager"
	"w3panel/internal/form"
	"w3panel/internal/rootop"
	"w3panel/internal/session"
	"w3panel/internal/site"
	"w3panel/internal/siteusers"
	"w3panel/internal/system"
)

// Comptes FTPS d'un site dans l'onglet SSH / FTP (G-247, plan des comptes FTPS multiples, lot 3, réalisé : G-246 à G-249).
// Demande de l'utilisateur du 25 nov. 2026 : voir d'un coup d'œil si un compte FTPS a été créé,
// avec son identifiant et son dossier. Le tableau liste le compte principal <compte>.ftp (s'il a
// un mot de passe, changé par le formulaire « site_login_ftp » de siteLoginCard) puis les autres,
// chacun avec une fenêtre de connexion, une fenêtre pour le mot de passe, une pour le dossier, et
// la suppression. Le dossier se choisit dans la liste des vrais dossiers de la racine web du site
// (3 niveaux), lus sous le compte du site.

// ftpDirDepth : niveaux de dossiers proposés sous la racine web.
const ftpDirDepth = 3

// ftpAccountDeleteToken : jeton CSRF des suppressions de comptes FTPS.
const ftpAccountDeleteToken = "ftp-account-delete"

// ftpDirectoryOptions : dossiers proposés pour un compte FTPS : la racine web (« / ») et ses
// sous-dossiers, sans lien ni nom refusé par w3panel-root. Le dossier courant d'un compte est
// ajouté s'il manque (plus profond, ou devenu introuvable).
func (p *Panel) ftpDirectoryOptions(r *http.Request, s *site.Site, current []string) []form.Option {
	web := siteusers.FTPWebDir(s)
	opts := []form.Option{}
	seen := map[string]bool{}
	add := func(value, label string) {
		if !seen[value] {
			seen[value] = true
			opts = append(opts, form.Option{Value: value, Label: label})
		}
	}
	if j, err := filemanager.NewJail(s.User); err == nil {
		dirs, err := p.fileManager().Directories(r.Context(), j, "/home/"+s.User+"/"+web, ftpDirDepth)
		if err == nil {
			for _, d := range dirs {
				value := web
				if d != "" {
					value += "/" + d
				}
				if rootop.ValidFTPDir(value) == nil {
					add(value, "/"+d)
				}
			}
		}
	}
	if len(opts) == 0 {
		add(web, "/") // liste illisible : la racine web reste proposée, contrôlée à l'enregistrement
	}
	for _, c := range current {
		if c != "" && strings.HasPrefix(c, web) {
			add(c, "/"+strings.TrimPrefix(strings.TrimPrefix(c, web), "/"))
		}
	}
	return opts
}

// ftpDirectoryField : liste des dossiers.
func ftpDirectoryField(opts []form.Option, value string) *form.Field {
	return &form.Field{Name: "directory", Kind: form.Choice, Required: true, Label: "Folder", Attr: largeSelectAttributes(), Value: value, Options: opts}
}

// applyFTPAccountViolations reporte les erreurs sur les champs, traduites ; le message de la
// zone permise est traduit avant d'y mettre le dossier du site.
func applyFTPAccountViolations(f *form.Form, s *site.Site, v siteusers.Violations, tr form.Translator) {
	zone := strings.ReplaceAll(siteusers.MsgFTPDirectory, "%dir%", siteusers.FTPWebDir(s))
	for field, msgs := range v {
		fd := f.Field(field)
		if fd == nil {
			fd = f.Field("password") // champ absent du formulaire : message gardé quand même
		}
		for _, m := range msgs {
			if m == zone {
				m = strings.ReplaceAll(tr(siteusers.MsgFTPDirectory), "%dir%", siteusers.FTPWebDir(s))
			} else {
				m = tr(m)
			}
			if fd != nil {
				fd.Errors = append(fd.Errors, m)
			} else {
				f.Errors = append(f.Errors, m)
			}
		}
	}
}

// ftpAccountsCard prépare le tableau des comptes FTPS ; envoi d'un de ses formulaires :
// enregistre et redirige (rend vrai si la réponse est écrite).
func (p *Panel) ftpAccountsCard(w http.ResponseWriter, r *http.Request, s *site.Site, data map[string]any) bool {
	svc := p.siteUsersService()
	ctx := r.Context()
	tr := p.translator(r)
	access, err := svc.SiteAccess(ctx, s.ID)
	if err != nil {
		p.renderInternalError(w, r, err)
		return true
	}
	login, err := svc.SiteLogin(ctx, s.ID)
	if err != nil {
		p.renderInternalError(w, r, err)
		return true
	}
	// Comptes créés seulement si le FTP est ouvert au site et sa connexion ouverte (sinon ils ne
	// seraient pas écrits pour ProFTPD).
	open := siteusers.FTPMode(access, login.Enabled) != system.SiteFTPOff
	accounts, err := svc.FTPAccounts(ctx, s)
	if err != nil {
		p.renderInternalError(w, r, err)
		return true
	}
	var extras []siteusers.FTPAccount
	var current []string
	for _, a := range accounts {
		if !a.Main {
			extras = append(extras, a)
			current = append(current, a.Directory)
		}
	}
	var dirs []form.Option
	if open {
		dirs = p.ftpDirectoryOptions(r, s, current)
	}
	url := usersURL(s)
	addForm := form.New("ftp_account_add", url)
	addForm.Add(largeTextField("name", "Name", true, form.Attr{Key: "placeholder", Value: "designer"}, form.Attr{Key: "maxlength", Value: "16"}))
	addForm.Add(ftpDirectoryField(dirs, siteusers.FTPWebDir(s)))
	addForm.Add(largeTextField("password", "Password", true))
	addForm.Add(&form.Field{Name: "submit", Kind: form.Submit, Label: "Add", Attr: []form.Attr{{Key: "class", Value: "btn btn-blue btn-lg"}}})
	// Un formulaire de mot de passe et un de dossier par compte : noms propres au compte.
	pwForms, dirForms := map[string]*form.Form{}, map[string]*form.Form{}
	for _, a := range extras {
		pf := form.New("ftp_password_"+a.Name, url)
		pf.Add(largeTextField("password", "Password", true))
		pf.Add(saveButton())
		pwForms[a.Name] = pf
		df := form.New("ftp_directory_"+a.Name, url)
		df.Add(ftpDirectoryField(dirs, a.Directory))
		df.Add(saveButton())
		dirForms[a.Name] = df
	}
	// Fenêtre à rouvrir après un refus (erreurs à montrer), et son formulaire.
	reopen := ""
	var sent *form.Form
	if r.Method == http.MethodPost && open {
		valid := session.From(ctx).ValidCSRF
		done := func(event string, audit map[string]any, flash string, reveal *accountReveal) bool {
			p.audit(r, event, audit)
			session.From(ctx).AddFlash("success", tr(flash))
			if reveal != nil {
				p.rememberAccount(r, *reveal)
			}
			http.Redirect(w, r, url, http.StatusFound)
			return true
		}
		switch {
		case addForm.Submitted(r):
			reopen, sent = "ftp-account-add-dialog", addForm
			if addForm.Bind(r, valid) && addForm.Valid() {
				in := siteusers.FTPAccountInput{Name: submittedValue(addForm, "name"), Directory: submittedValue(addForm, "directory"), Password: submittedValue(addForm, "password")}
				v, err := svc.CreateFTPAccount(ctx, s, in)
				switch {
				case err != nil:
					p.actionFailed(r, err)
				case len(v) > 0:
					applyFTPAccountViolations(addForm, s, v, tr)
				default:
					return done("SITE_FTP_ACCOUNT_ADD", map[string]any{"site": s.DomainName, "ftpUser": s.User + "." + in.Name, "directory": siteusers.NormalizeFTPDirectory(s, in.Directory)},
						"The FTPS account has been added.", &accountReveal{Site: s.DomainName, Kind: siteusers.FTP, UserName: s.User, FTPPassword: in.Password, FTPAccount: in.Name, Created: true})
				}
			}
		case r.PostFormValue("_action") == ftpAccountDeleteToken:
			name := r.PostFormValue("ftpAccount")
			if !p.tokenOK(w, r, ftpAccountDeleteToken) {
				return true
			}
			v, err := svc.DeleteFTPAccount(ctx, s, name)
			switch {
			case err != nil:
				p.actionFailed(r, err)
			case len(v) > 0:
				for _, msgs := range v {
					for _, m := range msgs {
						session.From(ctx).AddFlash("danger", tr(m))
					}
				}
			default:
				return done("SITE_FTP_ACCOUNT_DELETE", map[string]any{"site": s.DomainName, "ftpUser": s.User + "." + name}, "The FTPS account has been deleted.", nil)
			}
			http.Redirect(w, r, url, http.StatusFound)
			return true
		default:
			for _, a := range extras {
				if f := pwForms[a.Name]; f.Submitted(r) {
					reopen, sent = "ftp-password-dialog-"+a.Name, f
					if f.Bind(r, valid) && f.Valid() {
						pw := submittedValue(f, "password")
						v, err := svc.SetFTPAccountPassword(ctx, s, a.Name, pw)
						switch {
						case err != nil:
							p.actionFailed(r, err)
						case len(v) > 0:
							applyFTPAccountViolations(f, s, v, tr)
						default:
							return done("SITE_FTP_ACCOUNT_PASSWORD", map[string]any{"site": s.DomainName, "ftpUser": a.Login},
								"The password of the FTPS account has been changed.", &accountReveal{Site: s.DomainName, Kind: siteusers.FTP, UserName: s.User, FTPPassword: pw, FTPAccount: a.Name})
						}
					}
				}
				if f := dirForms[a.Name]; f.Submitted(r) {
					reopen, sent = "ftp-directory-dialog-"+a.Name, f
					if f.Bind(r, valid) && f.Valid() {
						dir := submittedValue(f, "directory")
						v, err := svc.SetFTPAccountDirectory(ctx, s, a.Name, dir)
						switch {
						case err != nil:
							p.actionFailed(r, err)
						case len(v) > 0:
							applyFTPAccountViolations(f, s, v, tr)
						default:
							return done("SITE_FTP_ACCOUNT_DIRECTORY", map[string]any{"site": s.DomainName, "ftpUser": a.Login, "directory": siteusers.NormalizeFTPDirectory(s, dir)},
								"The folder of the FTPS account has been changed.", nil)
						}
					}
				}
			}
		}
		for _, f := range append([]*form.Form{addForm}, mapValues(pwForms)...) {
			if fd := f.Field("password"); fd != nil {
				fd.Value = "" // jamais renvoyé dans la page
			}
		}
	}
	// Lignes du tableau : chaque compte avec ses paramètres de connexion (sans mot de passe, sauf
	// juste après son enregistrement : fenêtre ouverte d'office une fois).
	reveal, _ := data["ftpAccountReveal"].(accountReveal)
	proto := "FTPS"
	if access.FTP == siteusers.FTPModePlain {
		proto = "FTP"
	}
	rows := []map[string]any{}
	for _, a := range accounts {
		row := map[string]any{"name": a.Name, "login": a.Login, "main": a.Main, "unavailable": a.Unavailable, "createdAt": a.CreatedAt,
			"directory": "/home/" + s.User}
		if !a.Main {
			row["directory"] = "/home/" + s.User + "/" + a.Directory
			row["webDirectory"] = "/" + strings.TrimPrefix(strings.TrimPrefix(a.Directory, siteusers.FTPWebDir(s)), "/")
			row["passwordForm"] = pwForms[a.Name]
			row["passwordId"] = pwForms[a.Name].Name + "_password"
			row["directoryForm"] = dirForms[a.Name]
		}
		if open && !a.Main {
			pw := ""
			if reveal.FTPAccount == a.Name {
				pw = reveal.FTPPassword
				row["saved"] = true
			}
			conn := p.accountConnection(r, s, accountReveal{Site: s.DomainName, Kind: siteusers.FTP, UserName: a.Login, Password: pw}, row["directory"].(string), false)
			if ftps := siteusers.ReadFTPSState(""); !ftps.Module || !ftps.Configured {
				conn["note"] = tr("FTP is not encrypted on this server: prefer SFTP.")
			}
			row["connection"] = conn
		}
		rows = append(rows, row)
	}
	data["ftpAccounts"] = map[string]any{
		"open": open, "rows": rows, "count": len(accounts), "max": siteusers.MaxFTPAccounts, "full": len(accounts) >= siteusers.MaxFTPAccounts,
		"proto": proto, "webDir": "/home/" + s.User + "/" + siteusers.FTPWebDir(s), "mainSet": login.FTPPasswordSet,
		"addForm": addForm, "addPasswordId": addForm.Name + "_password", "reopen": reopen,
		"deleteToken": session.From(ctx).CSRFToken(ftpAccountDeleteToken), "deleteAction": ftpAccountDeleteToken,
	}
	if sent != nil {
		data["formErrors"] = sent.ErrorMessages(tr)
	}
	return false
}

// mapValues : valeurs d'une table de formulaires.
func mapValues(m map[string]*form.Form) []*form.Form {
	out := make([]*form.Form, 0, len(m))
	for _, f := range m {
		out = append(out, f)
	}
	return out
}
