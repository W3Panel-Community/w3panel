package panel

import (
	"bytes"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"w3panel/internal/cloud"
	"w3panel/internal/form"
	"w3panel/internal/session"
	"w3panel/internal/validate"
)

// registerCloudPages : instantanés et images (Hetzner, Vultr, DigitalOcean, AWS, GCE, ZFS
// local), mêmes pages pour chaque fournisseur, décrit par un cloud.Spec (AWS parle
// d'« images » : /admin/aws/images, /admin/aws/image/create…). Routes enregistrées pour chaque
// fournisseur livré ; sa description est relue dans p.CloudSpecs à chaque requête (absente,
// ou service cloud absent : 404).
func (p *Panel) registerCloudPages(mux *http.ServeMux) {
	for _, sp := range cloud.Specs(nil) {
		base, name := "/admin/"+sp.Cloud, sp.Cloud
		one, many := strings.ToLower(sp.Noun), strings.ToLower(sp.Plural())
		with := func(h func(*cloud.Spec) http.HandlerFunc) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				spec := cloud.SpecFor(p.CloudSpecs, name)
				if spec == nil || p.Cloud == nil {
					http.NotFound(w, r)
					return
				}
				h(spec)(w, r)
			}
		}
		mux.HandleFunc("GET "+base+"/settings", with(p.cloudSettings))
		mux.HandleFunc("POST "+base+"/settings", with(p.cloudSettings))
		mux.HandleFunc("GET "+base+"/"+many, with(p.cloudSnapshots))
		mux.HandleFunc("GET "+base+"/"+many+"/load", with(p.cloudSnapshotsLoad))
		mux.HandleFunc("GET "+base+"/"+one+"/create", with(p.cloudSnapshotCreate))
		mux.HandleFunc("POST "+base+"/"+one+"/create", with(p.cloudSnapshotCreate))
		mux.HandleFunc("POST "+base+"/"+one+"/delete/{id}", with(p.cloudSnapshotDelete))
	}
}

// cloudGuard : la clé config « cloud » doit désigner ce fournisseur, sinon retour à la page
// Cloud Snapshots, où l'hébergeur se choisit (garde du PHP, qui renvoyait à la liste des
// utilisateurs, absente de ses actions load*). Fournisseur local (ZFS) : il doit être
// disponible sur la machine (dataset ZFS pour /home), sinon même retour (sa carte y est grisée).
func (p *Panel) cloudGuard(w http.ResponseWriter, r *http.Request, sp *cloud.Spec) bool {
	if sp.Local() {
		if !sp.Available() {
			http.Redirect(w, r, cloudSnapshotsPage, http.StatusFound)
			return false
		}
		return true
	}
	c, err := p.Cloud.Cloud(r.Context())
	if err != nil {
		p.renderInternalError(w, r, err)
		return false
	}
	if c != sp.Cloud {
		http.Redirect(w, r, cloudSnapshotsPage, http.StatusFound)
		return false
	}
	return true
}

// cloudPaths : chemins et vocabulaire d'un fournisseur.
func cloudPaths(sp *cloud.Spec) (list, create, one, many string) {
	one, many = strings.ToLower(sp.Noun), strings.ToLower(sp.Plural())
	return "/admin/" + sp.Cloud + "/" + many, "/admin/" + sp.Cloud + "/" + one + "/create", one, many
}

var camelRe = regexp.MustCompile(`([a-z])([A-Z])`)

// snake : apiToken → api_token (nom du formulaire des identifiants).
func snake(s string) string { return strings.ToLower(camelRe.ReplaceAllString(s, "${1}_${2}")) }

// cloudChoices convertit les choix du fournisseur cloud en options de formulaire.
func cloudChoices(list []cloud.Choice) []form.Option {
	out := make([]form.Option, len(list))
	for i, c := range list {
		out[i] = form.Option{Value: strconv.Itoa(c.Value), Label: c.Label}
	}
	return out
}

// cloudSettings renvoie la page des réglages d'un fournisseur cloud (accès, instantanés automatiques).
func (p *Panel) cloudSettings(sp *cloud.Spec) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !p.cloudGuard(w, r, sp) {
			return
		}
		ctx := r.Context()
		st, err := p.Cloud.Load(ctx, sp)
		if err != nil {
			p.renderInternalError(w, r, err)
			return
		}
		url := "/admin/" + sp.Cloud + "/settings"
		cf, sf, autoField, plural := cloudForms(sp, st)
		s := session.From(ctx)
		if st.Unreadable && r.Method != http.MethodPost {
			cf.Errors = append(cf.Errors, p.translator(r)(cloud.MsgCredentialsUnreadable))
		}
		if r.Method == http.MethodPost {
			switch {
			case len(sp.Creds) > 0 && cf.Submitted(r) && cf.Bind(r, s.ValidCSRF):
				values := make([]string, len(sp.Creds))
				for i, c := range sp.Creds {
					values[i] = cf.Field(c.Name).Value
				}
				saved, changed, err := p.Cloud.SaveCredential(ctx, sp, values)
				var fe *cloud.CredentialFormatError
				switch {
				case errors.As(err, &fe):
					if fd := cf.Field(fe.Field); fd != nil {
						fd.Errors = append(fd.Errors, p.translator(r)(fe.Message))
					} else {
						cf.Errors = append(cf.Errors, p.translator(r)(fe.Message))
					}
				case errors.Is(err, cloud.ErrInvalidCredential):
					cf.Errors = append(cf.Errors, p.translator(r)(sp.CredInvalid))
				case err != nil:
					p.actionFailed(r, err)
				default:
					if changed {
						data := map[string]any{}
						for i, c := range sp.Creds {
							if c.Audit != nil {
								data[c.Name] = c.Audit(saved[i])
							}
						}
						p.audit(r, sp.CredEvent, data)
					}
					s.AddFlash("success", p.translator(r)(sp.CredSaved))
					http.Redirect(w, r, url, http.StatusFound)
					return
				}
			case sf.Submitted(r) && sf.Bind(r, s.ValidCSRF):
				freq, _ := strconv.Atoi(sf.Field("frequency").Value)
				ret, _ := strconv.Atoi(sf.Field("retentionPeriod").Value)
				if !cloud.ValidChoice(freq, sp.Frequencies) {
					sf.Field("frequency").Errors = append(sf.Field("frequency").Errors, validate.MsgChoice)
				}
				if !cloud.ValidChoice(ret, cloud.Retentions) {
					sf.Field("retentionPeriod").Errors = append(sf.Field("retentionPeriod").Errors, validate.MsgChoice)
				}
				if sf.Valid() {
					auto := sf.Field(autoField).Checked
					if err := p.Cloud.SaveAutomatic(ctx, sp, auto, freq, ret); err != nil {
						p.actionFailed(r, err)
					} else {
						a := 0
						if auto {
							a = 1
						}
						p.audit(r, sp.EventPrefix+"_"+strings.ToUpper(plural)+"_SETTINGS_UPDATE", map[string]any{autoField: a, "frequency": freq, "retentionPeriod": ret})
						s.AddFlash("success", p.translator(r)(plural+" Settings have been saved.")) // clé fixe du catalogue : Snapshot(s) ou Image(s)
						http.Redirect(w, r, url, http.StatusFound)
						return
					}
				}
			}
		}
		errs := append(cf.ErrorMessages(p.translator(r)), sf.ErrorMessages(p.translator(r))...)
		data := map[string]any{strings.ToLower(plural) + "SettingsForm": sf, "formErrors": errs, "cloudNav": cloudNav(sp)}
		if len(sp.Creds) > 0 {
			data[sp.CredForm] = cf
		}
		if sp.Dataset != nil {
			data["dataset"], _ = sp.Dataset()
		}
		p.render(w, r, "Admin/"+sp.Dir+"/Settings/index.html.twig", data)
	}
}

// cloudForms : formulaires des réglages d'un fournisseur (identifiants, instantanés
// automatiques), postés à /admin/<fournisseur>/settings.
func cloudForms(sp *cloud.Spec, st cloud.Settings) (cf, sf *form.Form, autoField, plural string) {
	url := "/admin/" + sp.Cloud + "/settings"
	save := []form.Attr{{Key: "class", Value: "btn btn-blue btn-lg"}}
	cf = form.New("admin_"+sp.Cloud+"_"+snake(strings.TrimSuffix(sp.CredForm, "Form")), url)
	shown := sp.Display(st)
	for i, c := range sp.Creds {
		fd := &form.Field{Name: c.Name, Kind: form.Text, Required: true, Label: c.Label, Value: shown[i],
			Attr: []form.Attr{{Key: "class", Value: "form-control form-control-lg"}}}
		if c.Placeholder != "" {
			fd.Attr = append(fd.Attr, form.Attr{Key: "placeholder", Value: c.Placeholder})
		}
		if c.Textarea {
			fd.Kind = form.Textarea
			fd.Attr = append(fd.Attr, form.Attr{Key: "rows", Value: "10"})
		}
		cf.Add(fd)
	}
	cf.Add(&form.Field{Name: "submit", Kind: form.Submit, Label: "Save", Attr: save})
	plural = sp.Plural()
	autoField = "automatic" + plural
	sf = form.New("admin_"+sp.Cloud+"_"+strings.ToLower(plural)+"_settings", url)
	sf.Add(&form.Field{Name: autoField, Kind: form.Checkbox, Label: "Enable Automatic " + plural, Checked: st.Automatic,
		Attr: []form.Attr{{Key: "class", Value: "form-check-input"}}})
	sf.Add(&form.Field{Name: "frequency", Kind: form.Choice, Required: true, Label: "Frequency", Options: cloudChoices(sp.Frequencies),
		Value: strconv.Itoa(st.Frequency), Attr: selectAttr})
	sf.Add(&form.Field{Name: "retentionPeriod", Kind: form.Choice, Required: true, Label: "Retention Period (Days)", Options: cloudChoices(cloud.Retentions),
		Value: strconv.Itoa(st.Retention), Attr: selectAttr})
	sf.Add(&form.Field{Name: "submit", Kind: form.Submit, Label: "Save", Attr: save})
	return cf, sf, autoField, plural
}

// cloudSnapshots renvoie la page de la liste des instantanés d'un fournisseur cloud.
func (p *Panel) cloudSnapshots(sp *cloud.Spec) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !p.cloudGuard(w, r, sp) {
			return
		}
		p.render(w, r, "Admin/"+sp.Dir+"/"+sp.Plural()+"/index.html.twig", map[string]any{"formErrors": []string{}, "cloudNav": cloudNav(sp)})
	}
}

// snapshotView : noms des champs lus par les gabarits des fournisseurs (amiId et state
// pour AWS, diskSizeGb pour GCE).
func snapshotView(s cloud.Snapshot) map[string]any {
	return map[string]any{"id": s.ID, "amiId": s.ID, "name": s.Name, "description": s.Name, "createdAt": s.CreatedAt, "size": s.Size,
		"compressedSize": s.Size, "diskSizeGb": s.Size, "status": s.Status, "state": s.Status, "isDeleteProtected": s.DeleteProtected}
}

// cloudSnapshotsLoad : liste chargée par la page ; {"snapshotsHtml": …} ({"imagesHtml": …}
// pour AWS) ou {"errorMessage": …}. Requête sans X-Requested-With: XMLHttpRequest : [].
func (p *Panel) cloudSnapshotsLoad(sp *cloud.Spec) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !p.cloudGuard(w, r, sp) {
			return
		}
		data := map[string]any{}
		if r.Header.Get("X-Requested-With") != "XMLHttpRequest" {
			writeJSON(w, []any{})
			return
		}
		ctx := r.Context()
		list := []any{}
		prov, err := p.Cloud.Provider(ctx, sp)
		if err == nil && prov != nil {
			var snaps []cloud.Snapshot
			if snaps, err = prov.Snapshots(ctx); err == nil {
				for _, s := range snaps {
					list = append(list, snapshotView(s))
				}
			}
		}
		var buf bytes.Buffer
		if err != nil {
			if rerr := p.View.Render(&buf, "Admin/"+sp.Dir+"/Partial/error-message.html.twig", p.request(r), map[string]any{"errorMessage": err.Error()}); rerr == nil {
				data["errorMessage"] = buf.String()
			}
			writeJSON(w, data)
			return
		}
		user := userView(CurrentUser(ctx))
		user["timezone"] = p.userLocation(r).String()
		_, _, _, many := cloudPaths(sp)
		if err := p.View.Render(&buf, "Admin/"+sp.Dir+"/"+sp.Plural()+"/"+many+"-list.html.twig", p.request(r), map[string]any{"user": user, many: list}); err != nil {
			p.Log.Error("rendu des instantanés", "erreur", err)
		} else {
			data[many+"Html"] = buf.String()
		}
		writeJSON(w, data)
	}
}

// cloudSnapshotCreate renvoie la page de création d'un instantané chez un fournisseur cloud.
func (p *Panel) cloudSnapshotCreate(sp *cloud.Spec) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !p.cloudGuard(w, r, sp) {
			return
		}
		ctx := r.Context()
		s := session.From(ctx)
		settingsURL := "/admin/" + sp.Cloud + "/settings"
		prov, err := p.Cloud.Provider(ctx, sp)
		if errors.Is(err, cloud.ErrCredentialsUnreadable) {
			http.Redirect(w, r, settingsURL, http.StatusFound) // la page des réglages dit de le ressaisir
			return
		}
		if err != nil {
			p.renderInternalError(w, r, err)
			return
		}
		if prov == nil {
			s.AddFlash("danger", p.translator(r)(sp.CredInvalid))
			http.Redirect(w, r, settingsURL, http.StatusFound)
			return
		}
		listURL, createURL, one, _ := cloudPaths(sp)
		f := form.New("admin_"+sp.Cloud+"_"+one, createURL)
		name := f.Add(&form.Field{Name: "name", Kind: form.Text, Required: true, Label: sp.Noun + " Name", Attr: []form.Attr{{Key: "class", Value: "form-control form-control-lg"}}})
		f.Add(&form.Field{Name: "submit", Kind: form.Submit, Label: "Create", Attr: []form.Attr{{Key: "class", Value: "btn btn-blue btn-lg"}}})
		if r.Method != http.MethodPost {
			n, err := prov.DefaultName(ctx)
			if cloud.Unauthorized(err) {
				s.AddFlash("danger", p.translator(r)(sp.CredInvalid))
				http.Redirect(w, r, settingsURL, http.StatusFound)
				return
			}
			name.Value = n
		} else if f.Submitted(r) && f.Bind(r, s.ValidCSRF) {
			switch {
			case name.Value == "":
				name.Errors = append(name.Errors, validate.MsgNotBlank)
			case len(name.Value) > 255 || strings.ContainsFunc(name.Value, func(c rune) bool { return c < 0x20 || c == 0x7f }):
				name.Errors = append(name.Errors, validate.MsgNotValid)
			default:
				created, err := prov.Create(ctx, name.Value, false)
				if err != nil {
					p.actionFailed(r, err)
					break
				}
				p.audit(r, sp.EventPrefix+"_"+strings.ToUpper(one)+"_CREATE", map[string]any{one + "Name": created})
				s.AddFlash("success", p.translator(r)(sp.Noun+" is being created.")) // clé fixe du catalogue : Snapshot(s) ou Image(s)
				http.Redirect(w, r, listURL, http.StatusFound)
				return
			}
		}
		p.render(w, r, "Admin/"+sp.Dir+"/"+sp.Plural()+"/create.html.twig", map[string]any{"form": f, "formErrors": f.ErrorMessages(p.translator(r)), "cloudNav": cloudNav(sp)})
	}
}

// cloudSnapshotDelete : jeton « <fournisseur>-snapshot-delete » (« aws-image-delete ») ; le
// PHP supprimait par un simple lien, sans jeton. Instantané de cette instance seulement.
func (p *Panel) cloudSnapshotDelete(sp *cloud.Spec) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		listURL, _, one, _ := cloudPaths(sp)
		if !p.cloudGuard(w, r, sp) || !p.tokenOK(w, r, sp.Cloud+"-"+one+"-delete") {
			return
		}
		ctx := r.Context()
		prov, err := p.Cloud.Provider(ctx, sp)
		if err == nil && prov != nil {
			var snap *cloud.Snapshot
			snap, err = prov.Delete(ctx, strings.TrimSpace(r.PathValue("id")))
			if err == nil && snap != nil {
				p.audit(r, sp.EventPrefix+"_"+strings.ToUpper(one)+"_DELETE", map[string]any{one + "Id": snap.ID, one + "Name": snap.Name})
				session.From(ctx).AddFlash("success", p.translator(r)(sp.Noun+" is being deleted.")) // clé fixe du catalogue : Snapshot(s) ou Image(s)
			}
		}
		if err != nil {
			p.actionFailed(r, err)
		}
		http.Redirect(w, r, listURL, http.StatusFound)
	}
}
