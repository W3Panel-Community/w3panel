package panel

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"w3panel/internal/cronjobs"
	"w3panel/internal/form"
	"w3panel/internal/session"
	"w3panel/internal/site"
	"w3panel/internal/siteusers"
	"w3panel/internal/web"
)

// registerAccountPages : comptes FTP, SSH et SFTP (G-130), tâches cron d'un site (lot G16).
func (p *Panel) registerAccountPages(mux *http.ServeMux) {
	for _, kind := range siteusers.Kinds {
		k := kind
		// Plus de création (G-240) : un site n'a qu'un compte, le sien. Les comptes créés avant
		// restent modifiables et supprimables.
		mux.HandleFunc("GET /site/{domainName}/user/"+k+"/edit/{userName}", p.accountEdit(k))
		mux.HandleFunc("POST /site/{domainName}/user/"+k+"/edit/{userName}", p.accountEdit(k))
		mux.HandleFunc("POST /site/{domainName}/user/"+k+"/delete/{userName}", p.accountDelete(k))
	}
	mux.HandleFunc("GET /site/{domainName}/cron-job/new", p.cronJobNew)
	mux.HandleFunc("POST /site/{domainName}/cron-job/new", p.cronJobNew)
	mux.HandleFunc("GET /site/{domainName}/cron-job/edit/{id}", p.cronJobEdit)
	mux.HandleFunc("POST /site/{domainName}/cron-job/edit/{id}", p.cronJobEdit)
	mux.HandleFunc("POST /site/{domainName}/cron-job/delete/{id}", p.cronJobDelete)
}

// siteUsersService renvoie le service des comptes SSH et FTP des sites.
func (p *Panel) siteUsersService() *siteusers.Service {
	return &siteusers.Service{DB: p.DB, Run: p.System, Now: p.Now, LookupUser: p.LookupUser, PasswdFile: p.passwdFile}
}

// usersURL renvoie l'adresse de la page SSH / FTP du site.
func usersURL(s *site.Site) string { return "/site/" + s.DomainName + "/users" }

// revealedPassword : mot de passe à montrer après l'enregistrement, seulement si le formulaire
// avait un champ de mot de passe (compte SFTP sans mot de passe permis : jamais montré, même
// envoyé).
func revealedPassword(f *form.Form, in siteusers.Input) string {
	if f.Field("password") == nil {
		return ""
	}
	return in.Password
}

// accountEditURL renvoie l'adresse de la page d'un compte SSH, SFTP ou FTP du site.
func accountEditURL(s *site.Site, kind, userName string) string {
	return "/site/" + s.DomainName + "/user/" + kind + "/edit/" + userName
}

// largeTextField construit un grand champ texte, avec attributs supplémentaires facultatifs.
func largeTextField(name, label string, required bool, extra ...form.Attr) *form.Field {
	return &form.Field{Name: name, Kind: form.Text, Required: required, Label: label, Attr: append(largeInputAttributes(), extra...)}
}

// applyAccountViolations reporte les erreurs de validation d'un compte sur les champs du
// formulaire, traduites (G-130 ; un message absent du catalogue reste en anglais).
func applyAccountViolations(f *form.Form, v siteusers.Violations, tr form.Translator) {
	for field, msgs := range v {
		if fd := f.Field(field); fd != nil {
			for _, m := range msgs {
				fd.Errors = append(fd.Errors, tr(m))
			}
		}
	}
}

// accountEvent renvoie le nom de l'événement d'audit d'un compte (« SITE_FTP_USER_ADD »…).
func accountEvent(kind, action string) string {
	return "SITE_" + strings.ToUpper(kind) + "_USER_" + action
}

// accountSettings lit les réglages des comptes (longueurs, mot de passe SFTP) ; illisibles :
// ceux par défaut, l'enregistrement refera le contrôle.
func (p *Panel) accountSettings(r *http.Request) siteusers.Settings {
	st, err := p.siteUsersService().Settings(r.Context())
	if err != nil {
		return siteusers.DefaultSettings()
	}
	return st
}

// accountPage : données communes des pages de compte (réglages, rappel des longueurs).
// sftpPasswordAuth : mot de passe permis pour les comptes SFTP d'avant du site, selon son choix
// (G-244, mot de passe SSH/SFTP par site).
func accountPage(s *site.Site, f *form.Form, kind string, st siteusers.Settings, errs []string, sftpPasswordAuth bool) map[string]any {
	return map[string]any{"site": siteMap(s, nil), "form": f, "formErrors": errs, "kind": kind,
		"minPasswordLength": st.MinPasswordLength, "maxPasswordLength": siteusers.MaxPasswordLength,
		"sftpPasswordAuth": sftpPasswordAuth, "sftpDirectory": "/home/" + s.User}
}

// sitePasswordAllowed : le site permet le mot de passe en SSH et SFTP (G-244) ; illisible : non.
func (p *Panel) sitePasswordAllowed(r *http.Request, s *site.Site) bool {
	a, err := p.siteUsersService().SiteAccess(r.Context(), s.ID)
	return err == nil && a.Password
}

// siteAccessView : accès du site (G-188) pour les gabarits ; illisibles : tout ouvert, la
// création refera le contrôle.
func (p *Panel) siteAccessView(r *http.Request, s *site.Site) map[string]bool {
	a, err := p.siteUsersService().SiteAccess(r.Context(), s.ID)
	if err != nil {
		a = siteusers.Access{SSH: true, SFTP: true, FTP: siteusers.FTPModeFTPS}
	}
	return map[string]bool{"ssh": a.SSH, "sftp": a.SFTP, "ftp": a.Allows(siteusers.FTP), "ftpPlain": a.FTP == siteusers.FTPModePlain}
}

// accountEdit : editFtpUser / editSshUser (compte d'un autre site : liste des sites).
func (p *Panel) accountEdit(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s, ok := p.loadSite(w, r)
		if !ok {
			return
		}
		svc := p.siteUsersService()
		a, err := svc.Get(r.Context(), kind, s, r.PathValue("userName"))
		if errors.Is(err, siteusers.ErrNotFound) {
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		if err != nil {
			p.renderInternalError(w, r, err)
			return
		}
		st := p.accountSettings(r)
		f := form.New("site_"+kind+"_user_edit", "/site/"+s.DomainName+"/user/"+kind+"/edit/"+a.UserName)
		name := largeTextField("userName", "User Name", false, form.Attr{Key: "readonly", Value: "readonly"})
		name.Value = a.UserName
		f.Add(name)
		pwAllowed := p.sitePasswordAllowed(r, s)
		if kind != siteusers.SFTP || pwAllowed {
			f.Add(largeTextField("password", "Password", false))
		}
		if kind == siteusers.FTP {
			home := largeTextField("homeDirectory", "Home Directory", true)
			home.Value = a.HomeDirectory
			f.Add(home)
		} else {
			f.Add(&form.Field{Name: "sshKeys", Kind: form.Textarea, Label: "SSH Keys", Required: kind == siteusers.SFTP && !pwAllowed,
				Attr: append(largeInputAttributes(), form.Attr{Key: "rows", Value: "5"}), Value: a.SSHKeys})
		}
		f.Add(saveButton())
		if r.Method == http.MethodPost && f.Submitted(r) && f.Bind(r, session.From(r.Context()).ValidCSRF) {
			f.Field("userName").Value = a.UserName // champ en lecture seule : la valeur envoyée est ignorée
			in := siteusers.Input{Password: submittedValue(f, "password"), HomeDirectory: submittedValue(f, "homeDirectory"), SSHKeys: submittedValue(f, "sshKeys")}
			v, err := svc.Update(r.Context(), kind, s, a, in)
			switch {
			case err != nil:
				p.actionFailed(r, err)
			case len(v) > 0:
				applyAccountViolations(f, v, p.translator(r))
			default:
				data := map[string]any{"site": s.DomainName, "userName": a.UserName}
				switch kind {
				case siteusers.FTP:
					data["homeDirectory"] = siteusers.NormalizeHome(in.HomeDirectory)
				case siteusers.SFTP:
					data["sshKeys"] = siteusers.NormalizeKeys(in.SSHKeys)
					data["passwordChanged"] = in.Password != ""
				default:
					data["sshKeys"] = strings.TrimSpace(in.SSHKeys)
				}
				p.audit(r, accountEvent(kind, "EDIT"), data)
				session.From(r.Context()).AddFlash("success", p.translator(r)("User has been saved."))
				p.warnFTPOutsideHtdocs(r, kind, s, in.HomeDirectory)
				p.rememberAccount(r, accountReveal{Site: s.DomainName, Kind: kind, UserName: a.UserName, Password: revealedPassword(f, in)})
				http.Redirect(w, r, accountEditURL(s, kind, a.UserName), http.StatusFound)
				return
			}
			if pw := f.Field("password"); pw != nil {
				pw.Value = ""
			}
		}
		page := accountPage(s, f, kind, st, f.ErrorMessages(p.translator(r)), pwAllowed)
		if r.Method == http.MethodGet {
			if v, ok := p.takeAccountReveal(r, s, kind, a.UserName); ok {
				page["connection"] = p.accountConnection(r, s, v, a.HomeDirectory, strings.TrimSpace(a.SSHKeys) != "")
			}
		}
		p.render(w, r, "Frontend/Site/edit-"+kind+"-user.html.twig", page)
	}
}

// accountDelete : deleteFtpUser / deleteSshUser (jeton « user-delete »).
func (p *Panel) accountDelete(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s, ok := p.loadSite(w, r)
		if !ok || !p.tokenOK(w, r, "user-delete") {
			return
		}
		svc := p.siteUsersService()
		a, err := svc.Get(r.Context(), kind, s, r.PathValue("userName"))
		if errors.Is(err, siteusers.ErrNotFound) {
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		if err == nil {
			err = svc.Delete(r.Context(), kind, a)
		}
		if err != nil {
			p.actionFailed(r, err)
		} else {
			p.audit(r, accountEvent(kind, "DELETE"), map[string]any{"site": s.DomainName, "userName": a.UserName})
			session.From(r.Context()).AddFlash("success", p.translator(r)("User has been deleted."))
		}
		http.Redirect(w, r, usersURL(s), http.StatusFound)
	}
}

// cronService renvoie le service des tâches cron des sites.
func (p *Panel) cronService() *cronjobs.Service {
	return &cronjobs.Service{DB: p.DB, Run: p.System, Now: p.Now}
}

// cronJobsURL renvoie l'adresse de la page des tâches cron du site.
func cronJobsURL(s *site.Site) string { return "/site/" + s.DomainName + "/cron-jobs" }

// cronForm : SiteCronJobType (nouvelle tâche) ou SiteCronJobEditType.
func cronForm(prefix, action string, edit bool, j cronjobs.Job) *form.Form {
	f := form.New(prefix, action)
	tpl := &form.Field{Name: "template", Kind: form.Choice, Required: !edit, Label: "Template", Attr: largeSelectAttributes()}
	if edit {
		empty := ""
		tpl.Placeholder = &empty
	}
	for _, t := range cronjobs.Templates {
		tpl.Options = append(tpl.Options, form.Option{Value: t[1], Label: t[0]})
	}
	if !edit {
		tpl.Value = cronjobs.Templates[0][1]
	}
	f.Add(tpl)
	for _, fd := range []struct{ name, label, value string }{{"minute", "Minute", j.Minute}, {"hour", "Hour", j.Hour}, {"day", "Day", j.Day}, {"month", "Month", j.Month}, {"weekday", "Weekday", j.Weekday}} {
		field := largeTextField(fd.name, fd.label, true, form.Attr{Key: "placeholder", Value: "*"})
		field.Value = fd.value
		f.Add(field)
	}
	cmd := largeTextField("command", "Command", true)
	cmd.Value = j.Command
	f.Add(cmd)
	label := "Add Cron Job"
	if edit {
		label = "Save"
	}
	f.Add(&form.Field{Name: "submit", Kind: form.Submit, Label: label, Attr: []form.Attr{{Key: "class", Value: "btn btn-blue btn-lg"}}})
	return f
}

// jobFromForm construit une tâche cron à partir du formulaire.
func jobFromForm(f *form.Form, id int64) cronjobs.Job {
	return cronjobs.Job{ID: id, Minute: submittedValue(f, "minute"), Hour: submittedValue(f, "hour"), Day: submittedValue(f, "day"), Month: submittedValue(f, "month"), Weekday: submittedValue(f, "weekday"), Command: submittedValue(f, "command")}
}

// applyCronViolations reporte les erreurs de validation d'une tâche cron sur les champs.
func applyCronViolations(f *form.Form, v cronjobs.Violations) {
	for field, msgs := range v {
		if fd := f.Field(field); fd != nil {
			fd.Errors = append(fd.Errors, msgs...)
		}
	}
}

// cronJobNew : newCronJob.
func (p *Panel) cronJobNew(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	phpVersion := ""
	if s.Type == site.TypePHP {
		if ps, err := (site.Repo{DB: p.DB}).PHPSettingsOf(r.Context(), s.ID); err == nil && ps != nil {
			phpVersion = ps.PHPVersion
		}
	}
	f := cronForm("site_cron_job", "/site/"+s.DomainName+"/cron-job/new", false,
		cronjobs.Job{Minute: "*", Hour: "*", Day: "*", Month: "*", Weekday: "*", Command: cronjobs.DefaultCommand(s, phpVersion)})
	if r.Method == http.MethodPost && f.Submitted(r) && f.Bind(r, session.From(r.Context()).ValidCSRF) {
		j, v, err := p.cronService().Add(r.Context(), s, jobFromForm(f, 0))
		f.Field("command").Value = j.Command
		switch {
		case err != nil && !errors.Is(err, cronjobs.ErrFileNotWritten):
			p.actionFailed(r, err)
		case len(v) > 0:
			applyCronViolations(f, v)
		default:
			p.audit(r, "SITE_CRON_JOB_ADD", map[string]any{"site": s.DomainName, "crontabExpression": j.Line(s.User)})
			p.cronSaved(r, err, "Cron Job has been added.")
			http.Redirect(w, r, cronJobsURL(s), http.StatusFound)
			return
		}
	}
	p.render(w, r, "Frontend/Site/new-cron-job.html.twig", map[string]any{"site": siteMap(s, nil), "form": f, "formErrors": f.ErrorMessages(p.translator(r))})
}

// cronSaved : message après l'enregistrement d'une tâche cron. Fichier cron non réécrit
// (ARCH-3) : la tâche est enregistrée, un avertissement le dit (la passe de nuit
// cron:files:sync réécrira le fichier) ; sinon, le message de réussite.
func (p *Panel) cronSaved(r *http.Request, err error, success string) {
	if err == nil {
		session.From(r.Context()).AddFlash("success", p.translator(r)(success))
		return
	}
	web.LoggerFrom(r.Context()).Warn("fichier cron non réécrit", "erreur", err)
	session.From(r.Context()).AddFlash("warning", err.Error())
}

// cronJobEdit : editCronJob (tâche d'un autre site : liste des sites).
func (p *Panel) cronJobEdit(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	svc := p.cronService()
	cur, err := svc.Get(r.Context(), s, id)
	if errors.Is(err, cronjobs.ErrNotFound) {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	f := cronForm("site_cron_job_edit", "/site/"+s.DomainName+"/cron-job/edit/"+strconv.FormatInt(id, 10), true, *cur)
	if r.Method == http.MethodPost && f.Submitted(r) && f.Bind(r, session.From(r.Context()).ValidCSRF) {
		j, v, err := svc.Update(r.Context(), s, jobFromForm(f, id))
		f.Field("command").Value = j.Command
		switch {
		case err != nil && !errors.Is(err, cronjobs.ErrFileNotWritten):
			p.actionFailed(r, err)
		case len(v) > 0:
			applyCronViolations(f, v)
		default:
			p.audit(r, "SITE_CRON_JOB_EDIT", map[string]any{"site": s.DomainName, "crontabExpression": j.Line(s.User)})
			p.cronSaved(r, err, "Cron Job has been saved.")
			http.Redirect(w, r, cronJobsURL(s), http.StatusFound)
			return
		}
	}
	p.render(w, r, "Frontend/Site/edit-cron-job.html.twig", map[string]any{"site": siteMap(s, nil), "form": f, "formErrors": f.ErrorMessages(p.translator(r))})
}

// cronJobDelete : deleteCronJob (jeton « cronjob-delete »).
func (p *Panel) cronJobDelete(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok || !p.tokenOK(w, r, "cronjob-delete") {
		return
	}
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	j, err := p.cronService().Delete(r.Context(), s, id)
	switch {
	case errors.Is(err, cronjobs.ErrNotFound):
		http.Redirect(w, r, "/", http.StatusFound)
		return
	case err != nil && !errors.Is(err, cronjobs.ErrFileNotWritten):
		p.actionFailed(r, err)
	default:
		p.audit(r, "SITE_CRON_JOB_DELETE", map[string]any{"site": s.DomainName, "command": j.Command})
		p.cronSaved(r, err, "Cron Job has been deleted.")
	}
	http.Redirect(w, r, cronJobsURL(s), http.StatusFound)
}

// warnFTPOutsideHtdocs : avertissement après l'enregistrement d'un compte FTP dont le dossier
// n'est pas dans htdocs (permis, G-084).
func (p *Panel) warnFTPOutsideHtdocs(r *http.Request, kind string, s *site.Site, home string) {
	if kind == siteusers.FTP && siteusers.OutsideHtdocs(s, home) {
		session.From(r.Context()).AddFlash("warning", p.translator(r)("This FTP account's directory is outside htdocs: it can read and change the site's other files (.bashrc, .profile, backups, logs). Use a folder inside htdocs unless you need this."))
	}
}
