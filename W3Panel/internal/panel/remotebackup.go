package panel

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"w3panel/internal/form"
	"w3panel/internal/remotebackup"
	"w3panel/internal/session"
	"w3panel/internal/validate"
	"w3panel/internal/web"
)

// Sauvegarde distante (Admin\RemoteBackupController).
func (p *Panel) registerRemoteBackupPages(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/remote-backup", p.remoteBackupIndex)
	mux.HandleFunc("POST /admin/remote-backup", p.remoteBackupIndex)
	mux.HandleFunc("GET /admin/remote-backup/new/{provider}", p.remoteBackupForm(false))
	mux.HandleFunc("POST /admin/remote-backup/new/{provider}", p.remoteBackupForm(false))
	mux.HandleFunc("GET /admin/remote-backup/edit/{provider}", p.remoteBackupForm(true))
	mux.HandleFunc("POST /admin/remote-backup/edit/{provider}", p.remoteBackupForm(true))
	mux.HandleFunc("POST /admin/remote-backup/delete", p.remoteBackupDelete)
	mux.HandleFunc("POST /admin/remote-backup/create", p.remoteBackupCreate)
	// Propres à W3Panel (G-067) : clé du serveur SFTP, catalogue et restauration.
	mux.HandleFunc("POST /admin/remote-backup/host-key", p.remoteBackupHostKey)
	mux.HandleFunc("GET /admin/remote-backup/backups", p.remoteBackupBackups)
	mux.HandleFunc("GET /admin/remote-backup/backups/load", p.remoteBackupBackupsLoad)
	mux.HandleFunc("GET /admin/remote-backup/restore", p.remoteBackupRestore)
	mux.HandleFunc("POST /admin/remote-backup/restore", p.remoteBackupRestore)
	mux.HandleFunc("GET /admin/remote-backup/restore/status", p.remoteBackupRestoreStatus)
}

const remoteBackupIndexURL = "/admin/remote-backup"

// remoteBackupIndex : fournisseur configuré → page de modification ; sinon choix du
// fournisseur puis page de création.
func (p *Panel) remoteBackupIndex(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	st, err := p.RemoteBackup.Load(ctx)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	if st != nil {
		http.Redirect(w, r, "/admin/remote-backup/edit/"+st.Provider, http.StatusFound)
		return
	}
	f := form.New("admin_remote_backup_storage_provider", remoteBackupIndexURL)
	ph := "Select Storage Provider"
	fd := f.Add(&form.Field{Name: "storageProvider", Kind: form.Choice, Required: true, Label: "Storage Provider", Placeholder: &ph,
		Attr: []form.Attr{{Key: "class", Value: "form-select form-select-lg"}}})
	for _, pr := range remotebackup.Providers {
		fd.Options = append(fd.Options, form.Option{Value: pr.Slug, Label: pr.Label})
	}
	f.Add(&form.Field{Name: "submit", Kind: form.Submit, Label: "Continue", Attr: []form.Attr{{Key: "class", Value: "btn btn-blue btn-lg"}}})
	if r.Method == http.MethodPost && f.Submitted(r) && f.Bind(r, session.From(ctx).ValidCSRF) {
		if remotebackup.KnownProvider(fd.Value) {
			http.Redirect(w, r, "/admin/remote-backup/new/"+fd.Value, http.StatusFound)
			return
		}
		if fd.Value == "" {
			fd.Errors = append(fd.Errors, validate.MsgNotBlank)
		} else {
			fd.Errors = append(fd.Errors, validate.MsgChoice)
		}
	}
	p.render(w, r, "Admin/RemoteBackup/index.html.twig", map[string]any{"form": f, "formErrors": f.ErrorMessages(p.translator(r))})
}

// largeInputAttributesWithPlaceholder renvoie les attributs d'un grand champ, avec texte indicatif facultatif.
func largeInputAttributesWithPlaceholder(placeholder string) []form.Attr {
	a := []form.Attr{{Key: "class", Value: "form-control form-control-lg"}}
	if placeholder != "" {
		a = append(a, form.Attr{Key: "placeholder", Value: placeholder})
	}
	return a
}

var selectAttr = []form.Attr{{Key: "class", Value: "form-select form-select-lg"}}

// choiceOptions convertit les choix de sauvegarde distante en options de formulaire.
func choiceOptions(list []remotebackup.Choice) []form.Option {
	out := make([]form.Option, len(list))
	for i, c := range list {
		out[i] = form.Option{Value: c.Value, Label: c.Label}
	}
	return out
}

// remoteBackupFormFor : AdminRemoteBackup<Fournisseur>Type et <Fournisseur>EditType.
func remoteBackupFormFor(provider string, edit bool, st *remotebackup.Settings) *form.Form {
	suffix := strings.ReplaceAll(provider, "-", "_")
	action := "/admin/remote-backup/new/" + provider
	name := "admin_remote_backup_" + suffix
	if edit {
		action = "/admin/remote-backup/edit/" + provider
		name += "_edit"
	}
	f := form.New(name, action)
	f.Add(&form.Field{Name: "enableRemoteBackup", Kind: form.Checkbox, Label: "Enable Remote Backup", Attr: []form.Attr{{Key: "class", Value: "form-check-input"}}, Checked: !edit || st.Enabled})
	f.Add(&form.Field{Name: "frequency", Kind: form.Choice, Required: true, Label: "Frequency", Attr: selectAttr, Options: choiceOptions(remotebackup.Frequencies)})
	hours := make([]form.Option, 24)
	for h := range hours {
		hours[h] = form.Option{Value: strconv.Itoa(h), Label: fmt.Sprintf("%02d:00", h)}
	}
	f.Add(&form.Field{Name: "executionTime", Kind: form.Choice, Label: "Time", Attr: selectAttr, Options: hours, Value: "2"})
	secret := func(name, label, placeholder string) {
		if edit {
			placeholder = ""
		}
		f.Add(&form.Field{Name: name, Kind: form.Text, Required: !edit, Label: label, Attr: largeInputAttributesWithPlaceholder(placeholder)})
	}
	switch provider {
	case remotebackup.AmazonS3, remotebackup.Wasabi:
		accessPH, secretPH, label, regions := "AKIAJPX1RHHVYWQ45NSA87", "lubkWMvb5f46GWoniX7oYbh1wq7XP+LUObym+HG1", "", remotebackup.AWSRegions
		if provider == remotebackup.Wasabi {
			accessPH, secretPH, regions = "7EOSL4M32ZJSVIAMMX187", "Bb9rPA66jQz5jbwyeEMuGaCaDoKDW4fIzArHRv7", remotebackup.WasabiRegions
		} else {
			label = "AWS "
		}
		f.Add(&form.Field{Name: "accessKey", Kind: form.Text, Required: true, Label: label + "Access Key", Attr: largeInputAttributesWithPlaceholder(accessPH)})
		secret("secretAccessKey", label+"Secret Access Key", secretPH)
		f.Add(&form.Field{Name: "bucket", Kind: form.Text, Required: true, Label: "Bucket", Attr: largeInputAttributesWithPlaceholder("Bucket Name")})
		f.Add(&form.Field{Name: "region", Kind: form.Choice, Required: true, Label: "Region", Attr: selectAttr, Options: choiceOptions(regions), Value: "us-east-1"})
	case remotebackup.DigitalOceanSpaces:
		f.Add(&form.Field{Name: "accessKey", Kind: form.Text, Required: true, Label: "Access Key", Attr: largeInputAttributesWithPlaceholder("AKIAJPX1RHHVYWQ45NSA87")})
		secret("secretAccessKey", "Secret Access Key", "lubkWMvb5f46GWoniX7oYbh1wq7XP+LUObym+HG1")
		f.Add(&form.Field{Name: "space", Kind: form.Text, Required: true, Label: "Space Name", Attr: largeInputAttributesWithPlaceholder("Space Name")})
		f.Add(&form.Field{Name: "spaceEndpoint", Kind: form.Text, Required: true, Label: "Space Endpoint", Attr: largeInputAttributesWithPlaceholder("fra1.digitaloceanspaces.com")})
	case remotebackup.GoogleDrive:
		ph := "john.doe@domain.com"
		if edit {
			ph = ""
		}
		f.Add(&form.Field{Name: "email", Kind: form.Email, Required: true, Label: "E-Mail", Attr: largeInputAttributesWithPlaceholder(ph)})
		sa := []form.Attr{{Key: "class", Value: "form-control form-control-lg"}, {Key: "rows", Value: "6"}}
		if !edit {
			sa = append(sa, form.Attr{Key: "placeholder", Value: strings.Join([]string{"{", `  "type": "service_account",`, `  "project_id": "xxxx-project-id",`,
				`  "private_key_id": "079ff00946151a15e54969bee627d4697356c8f2",`, "  ..............................................................", "}"}, "\n")})
		}
		f.Add(&form.Field{Name: "serviceAccount", Kind: form.Textarea, Required: !edit, Label: "Service Account", Attr: sa})
	case remotebackup.Dropbox:
		if !edit {
			f.Add(&form.Field{Name: "accessCode", Kind: form.Text, Required: true, Label: "Access Code", Attr: largeInputAttributesWithPlaceholder("RgmMiPMbPfUAAAAAAAAADhi_ix1WgSuL5f_4_FH-jr")})
		}
	case remotebackup.SFTP:
		f.Add(&form.Field{Name: "authenticationMethod", Kind: form.Choice, Required: true, Label: "Authentication Method", Attr: selectAttr,
			Options: []form.Option{{Value: "password", Label: "Password"}, {Value: "key", Label: "Key"}}, Value: "password"})
		// « Remote Host », « Remote User » et « Remote Port » (demande de l'utilisateur, 24 nov. 2026) : un nom de
		// domaine est accepté autant qu'une adresse IP.
		f.Add(&form.Field{Name: "host", Kind: form.Text, Required: true, Label: "Remote Host", Attr: largeInputAttributesWithPlaceholder("backup.example.com")})
		f.Add(&form.Field{Name: "user", Kind: form.Text, Required: true, Label: "Remote User", Attr: largeInputAttributesWithPlaceholder("backup-master")})
		f.Add(&form.Field{Name: "password", Kind: form.Password, Label: "Password", Attr: largeInputAttributesWithPlaceholder("****************")})
		f.Add(&form.Field{Name: "keyFile", Kind: form.Text, Label: "Private Key Path", Attr: largeInputAttributesWithPlaceholder("/root/.ssh/private-key")})
		f.Add(&form.Field{Name: "port", Kind: form.Text, Required: true, Label: "Remote Port", Attr: largeInputAttributesWithPlaceholder("22"), Value: "22"})
		f.Add(&form.Field{Name: "hostKey", Kind: form.Textarea, Label: "Host Key", Attr: []form.Attr{{Key: "class", Value: "form-control form-control-lg font-mono text-xs"},
			{Key: "rows", Value: "3"}, {Key: "placeholder", Value: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI…"}}})
	}
	f.Add(&form.Field{Name: "storageDirectory", Kind: form.Text, Required: true, Label: "Storage Directory", Attr: largeInputAttributesWithPlaceholder(""), Value: "backups"})
	retention := make([]form.Option, len(remotebackup.RetentionPeriods))
	for i, d := range remotebackup.RetentionPeriods {
		retention[i] = form.Option{Value: d, Label: d}
		if d == remotebackup.NoPurgeRetention {
			// LP-AUDIT-187 : rotation confiée au stockage (identifiants sans droit de suppression).
			retention[i].Label = "Never (deleted by the storage)"
		}
	}
	f.Add(&form.Field{Name: "retentionPeriod", Kind: form.Choice, Required: true, Label: "Retention Period (Days)", Attr: selectAttr, Options: retention, Value: "7"})
	ex := []form.Attr{{Key: "class", Value: "form-control form-control-lg"}, {Key: "rows", Value: "5"},
		{Key: "placeholder", Value: "/home/site-user/htdocs/domain.com/cache/\n/home/site-user/htdocs/domain.com/file.txt"}}
	f.Add(&form.Field{Name: "excludes", Kind: form.Textarea, Label: "Excludes", Attr: ex})
	f.Add(&form.Field{Name: "ageRecipient", Kind: form.Text, Label: "Encryption (age public key)", Attr: largeInputAttributesWithPlaceholder("age1…")})
	f.Add(&form.Field{Name: "submit", Kind: form.Submit, Label: "Save", Attr: []form.Attr{{Key: "class", Value: "btn btn-blue btn-lg"}}})
	if edit {
		set := func(name, v string) {
			if fd := f.Field(name); fd != nil {
				fd.Value = v
			}
		}
		set("frequency", st.Frequency)
		set("executionTime", strconv.Itoa(st.ExecutionTime))
		set("retentionPeriod", strconv.Itoa(st.Retention))
		set("storageDirectory", st.StorageDirectory)
		set("excludes", st.ExcludesText())
		set("accessKey", st.AccessKey)
		set("bucket", st.Bucket)
		set("region", st.Region)
		set("space", st.Space)
		set("spaceEndpoint", st.SpaceEndpoint)
		set("email", st.Email)
		set("authenticationMethod", st.AuthMethod)
		set("host", st.Host)
		set("user", st.User)
		set("keyFile", st.KeyFile)
		set("port", st.Port)
		set("hostKey", st.HostKey)
		set("ageRecipient", st.AgeRecipient)
		// Secrets jamais réaffichés : rappel de leurs 3 derniers caractères dans le champ vide.
		hintPlaceholder(f.Field("secretAccessKey"), st.SecretAccessKey)
		if st.AuthMethod == "password" && st.Password != "" {
			if pw, err := remotebackup.RevealPassword(st.Password); err == nil {
				hintPlaceholder(f.Field("password"), pw)
			}
		}
		if id := serviceAccountKeyID(st.ServiceAccount); id != "" && f.Field("serviceAccount") != nil {
			hintPlaceholder(f.Field("serviceAccount"), id)
			fd := f.Field("serviceAccount")
			fd.Attr[len(fd.Attr)-1].Value = `"private_key_id": "` + fd.Attr[len(fd.Attr)-1].Value + `"`
		}
	}
	return f
}

// remoteBackupForm : new et edit (un formulaire par fournisseur).
func (p *Panel) remoteBackupForm(edit bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		s := session.From(ctx)
		provider := r.PathValue("provider")
		if !remotebackup.KnownProvider(provider) {
			p.actionFailed(r, fmt.Errorf("Storage Provider %s is not supported.", provider))
			http.Redirect(w, r, remoteBackupIndexURL, http.StatusFound)
			return
		}
		current, err := p.RemoteBackup.Load(ctx)
		if err != nil {
			p.renderInternalError(w, r, err)
			return
		}
		// Modification d'un autre fournisseur que celui configuré : le PHP ne le vérifiait pas.
		if edit && (current == nil || current.Provider != provider) {
			http.Redirect(w, r, remoteBackupIndexURL, http.StatusFound)
			return
		}
		f := remoteBackupFormFor(provider, edit, current)
		if r.Method == http.MethodPost && f.Submitted(r) && f.Bind(r, s.ValidCSRF) && p.saveRemoteBackup(w, r, f, provider, edit) {
			return
		}
		tpl := provider
		if edit {
			tpl += "-edit"
		}
		data := map[string]any{"form": f, "formErrors": f.ErrorMessages(p.translator(r))}
		if provider == remotebackup.SFTP {
			auth := submittedValue(f, "authenticationMethod")
			if auth != "key" {
				auth = "password"
			}
			data["authenticationMethod"] = auth
			data["hostKeyFingerprints"] = remotebackup.HostKeyFingerprints(submittedValue(f, "hostKey"))
		}
		p.render(w, r, "Admin/RemoteBackup/"+tpl+".html.twig", data)
	}
}

// saveRemoteBackup enregistre la sauvegarde distante (création ou modification) ; renvoie
// vrai si la réponse est déjà écrite.
func (p *Panel) saveRemoteBackup(w http.ResponseWriter, r *http.Request, f *form.Form, provider string, edit bool) bool {
	ctx := r.Context()
	hour, _ := strconv.Atoi(submittedValue(f, "executionTime"))
	retention, _ := strconv.Atoi(submittedValue(f, "retentionPeriod"))
	if submittedValue(f, "executionTime") == "" {
		hour = -1
	}
	in := remotebackup.Input{
		Settings: remotebackup.Settings{
			Provider: provider, Enabled: f.Field("enableRemoteBackup").Checked, Frequency: submittedValue(f, "frequency"), ExecutionTime: hour,
			Retention: retention, StorageDirectory: submittedValue(f, "storageDirectory"), Bucket: submittedValue(f, "bucket"), Region: submittedValue(f, "region"),
			AccessKey: submittedValue(f, "accessKey"), SecretAccessKey: submittedValue(f, "secretAccessKey"), Space: submittedValue(f, "space"),
			SpaceEndpoint: submittedValue(f, "spaceEndpoint"), Email: submittedValue(f, "email"), ServiceAccount: submittedValue(f, "serviceAccount"),
			AuthMethod: submittedValue(f, "authenticationMethod"), Host: submittedValue(f, "host"), User: submittedValue(f, "user"), Port: submittedValue(f, "port"),
			KeyFile: submittedValue(f, "keyFile"), HostKey: submittedValue(f, "hostKey"), AgeRecipient: submittedValue(f, "ageRecipient"),
		},
		PlainPassword: submittedValue(f, "password"), ExcludesText: submittedValue(f, "excludes"), AccessCode: submittedValue(f, "accessCode"),
	}
	viol, st, err := p.RemoteBackup.Save(ctx, in, edit)
	if err != nil {
		p.actionFailed(r, err)
		return false
	}
	if len(viol) > 0 {
		for field, msgs := range viol {
			if fd := f.Field(field); fd != nil {
				fd.Errors = append(fd.Errors, msgs...)
			} else {
				f.Errors = append(f.Errors, msgs...)
			}
		}
		return false
	}
	event := remotebackup.EventCreate
	if edit {
		event = remotebackup.EventEdit
	}
	p.audit(r, event, remotebackup.EventData(st))
	session.From(ctx).AddFlash("success", p.translator(r)("Remote Backup Settings have been saved."))
	http.Redirect(w, r, "/admin/remote-backup/edit/"+provider, http.StatusFound)
	return true
}

// remoteBackupDelete supprime la configuration de la sauvegarde distante (jeton
// « remote-backup-delete »).
func (p *Panel) remoteBackupDelete(w http.ResponseWriter, r *http.Request) {
	if !p.tokenOK(w, r, "remote-backup-delete") {
		return
	}
	if err := p.RemoteBackup.Delete(r.Context()); err != nil {
		p.actionFailed(r, err)
	} else {
		p.audit(r, remotebackup.EventDelete, map[string]any{})
		session.From(r.Context()).AddFlash("success", p.translator(r)("Remote Backup Settings have been deleted."))
	}
	http.Redirect(w, r, remoteBackupIndexURL, http.StatusFound)
}

// remoteBackupCreate : jeton « create-backup » ; sauvegarde lancée en arrière-plan dans le
// processus du panneau, même planification coupée (refusée si une autre est en cours).
func (p *Panel) remoteBackupCreate(w http.ResponseWriter, r *http.Request) {
	if !p.tokenOK(w, r, "create-backup") {
		return
	}
	ctx := r.Context()
	st, err := p.RemoteBackup.Load(ctx)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	if st != nil {
		log := web.LoggerFrom(ctx)
		err := p.RemoteBackup.Start(func(err error) { log.Error("sauvegarde distante", "erreur", err) })
		if err != nil { // remotebackup.ErrBusy compris
			p.actionFailed(r, err)
		} else {
			p.audit(r, remotebackup.EventRun, map[string]any{"provider": st.Provider})
			session.From(ctx).AddFlash("success", p.translator(r)("The backup will be started in the background shortly."))
		}
	}
	http.Redirect(w, r, remoteBackupIndexURL, http.StatusFound)
}
