package panel

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"

	"w3panel/internal/form"
	"w3panel/internal/remotebackup"
	"w3panel/internal/restorefiles"
	"w3panel/internal/session"
	"w3panel/internal/taskstate"
	"w3panel/internal/web"
)

// Sauvegardes distantes, pages propres à W3Panel (G-067) : catalogue des sauvegardes,
// restauration d'un site existant en tâche de fond (état relu par la page), et lecture de la
// clé d'un serveur SFTP avant son épinglage.

const remoteBackupBackupsURL = "/admin/remote-backup/backups"

// humanBytes : taille lisible (1 décimale au-delà du kilo-octet).
func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// orEmpty : liste jamais nil pour les gabarits (L11).
func orEmpty(list []string) []string {
	if list == nil {
		return []string{}
	}
	return list
}

// restoreJobView : état de la dernière restauration pour les gabarits et le JSON.
func restoreJobView(j remotebackup.RestoreJob) map[string]any {
	return map[string]any{"domain": j.Domain, "date": j.Date, "time": j.Time, "encrypted": j.Encrypted, "status": j.Status, "step": j.Step,
		"running": j.Running(), "started": j.Started, "finished": j.Finished, "message": j.Message, "replaced": orEmpty(j.Replaced),
		"kept": orEmpty(j.Kept), "databases": orEmpty(j.Databases), "notes": orEmpty(j.Notes), "vhost": j.Vhost, "settings": j.Settings}
}

// remoteBackupHostKey : clés présentées par le serveur SFTP (jeton « remote-backup-host-key »
// dans le corps), en JSON ; la page les place dans le champ « Host Key » avec leurs empreintes,
// et l'administrateur confirme en enregistrant.
func (p *Panel) remoteBackupHostKey(w http.ResponseWriter, r *http.Request) {
	if !session.From(r.Context()).ValidCSRF("remote-backup-host-key", r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	keys, err := p.RemoteBackup.FetchHostKeys(r.Context(), r.PostFormValue("host"), r.PostFormValue("port"))
	if err != nil {
		web.LoggerFrom(r.Context()).Error("clé du serveur SFTP", "erreur", err)
		writeJSONStatus(w, http.StatusBadGateway, map[string]any{"ok": false, "message": p.translator(r)(err.Error())})
		return
	}
	writeJSON(w, map[string]any{"ok": true, "keys": keys, "fingerprints": remotebackup.HostKeyFingerprints(keys)})
}

// remoteBackupBackups : onglet « Backups » : état de la dernière restauration et catalogue
// (chargé par la page, la liste du stockage pouvant être lente).
func (p *Panel) remoteBackupBackups(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	st, err := p.RemoteBackup.Load(ctx)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	if st == nil {
		http.Redirect(w, r, remoteBackupIndexURL, http.StatusFound)
		return
	}
	job, err := p.RemoteBackup.RestoreStatus(ctx)
	if err != nil {
		web.LoggerFrom(ctx).Error("état de la restauration", "erreur", err)
	}
	// LP-AUDIT-205 : dernières réussites affichées (complète, archive système) ; zéro : jamais.
	last := func(name string) string {
		t, ok, err := taskstate.Last(ctx, p.DB, name)
		if err != nil || !ok {
			return ""
		}
		return t.UTC().Format("2006-01-02 15:04") + " UTC"
	}
	p.render(w, r, "Admin/RemoteBackup/backups.html.twig", map[string]any{"job": restoreJobView(job), "encrypted": st.AgeRecipient != "",
		"enabled": st.Enabled, "lastBackup": last(taskstate.RemoteBackup), "lastSystem": last(taskstate.SystemBackup)})
}

// remoteBackupBackupsLoad : catalogue rendu par le serveur ({"backupsHtml": …} ou
// {"errorMessage": …}), requête XMLHttpRequest seulement.
func (p *Panel) remoteBackupBackupsLoad(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Requested-With") != "XMLHttpRequest" {
		writeJSON(w, []any{})
		return
	}
	ctx := r.Context()
	data := map[string]any{}
	var buf bytes.Buffer
	sets, err := p.RemoteBackup.Catalogue(ctx)
	if err != nil {
		web.LoggerFrom(ctx).Error("catalogue des sauvegardes", "erreur", err)
		if rerr := p.View.Render(&buf, "Admin/RemoteBackup/Partial/error-message.html.twig", p.request(r), map[string]any{"errorMessage": err.Error()}); rerr == nil {
			data["errorMessage"] = buf.String()
		}
		writeJSON(w, data)
		return
	}
	job, _ := p.RemoteBackup.RestoreStatus(ctx)
	list := make([]any, 0, len(sets))
	for _, set := range sets {
		archives := make([]any, 0, len(set.Archives))
		for _, a := range set.Archives {
			q := url.Values{"date": {a.Date}, "time": {a.Time}, "domain": {a.Domain}}
			archives = append(archives, map[string]any{"domain": a.Domain, "user": a.User, "size": humanBytes(a.Size), "encrypted": a.Encrypted,
				"restoreUrl": "/admin/remote-backup/restore?" + q.Encode()})
		}
		list = append(list, map[string]any{"date": set.Date, "time": set.Time, "archives": archives})
	}
	if err := p.View.Render(&buf, "Admin/RemoteBackup/backups-list.html.twig", p.request(r), map[string]any{"sets": list, "running": job.Running()}); err != nil {
		web.LoggerFrom(ctx).Error("rendu du catalogue", "erreur", err)
	} else {
		data["backupsHtml"] = buf.String()
	}
	writeJSON(w, data)
}

// remoteBackupRestoreStatus : état de la restauration, en JSON (suivi par la page).
func (p *Panel) remoteBackupRestoreStatus(w http.ResponseWriter, r *http.Request) {
	job, err := p.RemoteBackup.RestoreStatus(r.Context())
	if err != nil {
		web.LoggerFrom(r.Context()).Error("état de la restauration", "erreur", err)
		writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false})
		return
	}
	writeJSON(w, map[string]any{"ok": true, "job": map[string]any{"running": job.Running(), "status": job.Status, "step": job.Step}})
}

var (
	restoreDateRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	restoreTimeRe = regexp.MustCompile(`^\d{2}\.\d{2}$`)
)

// MsgRestoreConfirm : erreur quand le domaine retapé pour confirmer diffère de celui du site.
const MsgRestoreConfirm = "The domain name does not match."

// remoteBackupRestore : formulaire de restauration d'un site existant depuis une sauvegarde
// (date, heure et domaine dans l'adresse). Confirmation : le domaine retapé ; archive chiffrée :
// clé privée age collée (jamais réaffichée, jamais enregistrée, jamais journalisée).
func (p *Panel) remoteBackupRestore(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	s := session.From(ctx)
	tr := p.translator(r)
	q := r.URL.Query()
	date, hour, domain := q.Get("date"), q.Get("time"), q.Get("domain")
	if !restoreDateRe.MatchString(date) || !restoreTimeRe.MatchString(hour) || domain == "" {
		http.Redirect(w, r, remoteBackupBackupsURL, http.StatusFound)
		return
	}
	si, archive, err := p.RemoteBackup.FindArchive(ctx, domain, date, hour)
	if err != nil {
		if errors.Is(err, remotebackup.ErrSiteNotFound) || errors.Is(err, remotebackup.ErrArchiveNotFound) || errors.Is(err, remotebackup.ErrNotConfigured) {
			s.AddFlash("danger", tr(err.Error()))
		} else {
			p.actionFailed(r, err)
		}
		http.Redirect(w, r, remoteBackupBackupsURL, http.StatusFound)
		return
	}
	f := form.New("admin_remote_backup_restore", "/admin/remote-backup/restore?"+url.Values{"date": {date}, "time": {hour}, "domain": {domain}}.Encode())
	f.Add(&form.Field{Name: "confirmDomain", Kind: form.Text, Required: true, Label: "Type the domain name to confirm",
		Attr: append(largeInputAttributesWithPlaceholder(si.DomainName), form.Attr{Key: "autocomplete", Value: "off"})})
	if archive.Encrypted {
		f.Add(&form.Field{Name: "identity", Kind: form.Password, Required: true, Label: "Age Private Key",
			Attr: append(largeInputAttributesWithPlaceholder("AGE-SECRET-KEY-1…"), form.Attr{Key: "autocomplete", Value: "off"})})
	}
	f.Add(&form.Field{Name: "submit", Kind: form.Submit, Label: "Restore", Attr: []form.Attr{{Key: "class", Value: "btn btn-danger btn-lg"}}})
	if r.Method == http.MethodPost && f.Submitted(r) && f.Bind(r, s.ValidCSRF) {
		identity := []byte(submittedValue(f, "identity"))
		if fd := f.Field("identity"); fd != nil {
			fd.Value = ""
		}
		switch {
		case submittedValue(f, "confirmDomain") != si.DomainName:
			f.Field("confirmDomain").Errors = append(f.Field("confirmDomain").Errors, MsgRestoreConfirm)
		default:
			_, err := p.RemoteBackup.StartRestore(ctx, remotebackup.RestoreRequest{Domain: si.DomainName, Date: date, Time: hour, Identity: identity}, nil)
			switch {
			case err == nil:
				p.audit(r, remotebackup.EventRestore, map[string]any{"domainName": si.DomainName, "date": date, "time": hour, "encrypted": archive.Encrypted})
				s.AddFlash("success", tr("The restore has been started in the background."))
				http.Redirect(w, r, remoteBackupBackupsURL, http.StatusFound)
				return
			case errors.Is(err, remotebackup.ErrIdentityRequired) || errors.Is(err, remotebackup.ErrIdentityInvalid):
				if fd := f.Field("identity"); fd != nil {
					fd.Errors = append(fd.Errors, err.Error())
				}
			case errors.Is(err, remotebackup.ErrRestoreBusy) || errors.Is(err, remotebackup.ErrArchiveNotFound) || errors.Is(err, remotebackup.ErrSiteNotFound) ||
				errors.Is(err, remotebackup.ErrRestorePending):
				f.Errors = append(f.Errors, err.Error())
			default:
				p.actionFailed(r, err)
			}
		}
		for i := range identity {
			identity[i] = 0
		}
	}
	protected := make([]string, 0, len(restorefiles.Protected))
	for _, n := range []string{".ssh", "logs", "tmp", "backups", ".wpanel-cache", ".varnish-cache"} {
		if restorefiles.Protected[n] {
			protected = append(protected, n)
		}
	}
	// Chemins exclus de la sauvegarde : remis en place tels qu'ils sont (G-267, LP-AUDIT-147).
	excluded := []string{}
	if st, err := p.RemoteBackup.Load(ctx); err == nil && st != nil {
		_, excluded = remotebackup.SiteExcludes(st.Excludes, si.User)
	}
	p.render(w, r, "Admin/RemoteBackup/restore.html.twig", map[string]any{"form": f, "formErrors": f.ErrorMessages(tr),
		"archive":   map[string]any{"domain": si.DomainName, "user": si.User, "date": archive.Date, "time": archive.Time, "size": humanBytes(archive.Size), "encrypted": archive.Encrypted},
		"protected": protected, "excluded": excluded})
}
