package panel

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"w3panel/internal/form"
	"w3panel/internal/hostadmin"
	"w3panel/internal/i18n"
	"w3panel/internal/session"
	"w3panel/internal/siteredis"
	"w3panel/internal/validate"
	"w3panel/internal/web"
)

// registerAdminInstancePages : services, réglages et redémarrage de l'instance, basic auth
// du panneau. Crée le service hostadmin s'il n'est pas fourni.
func (p *Panel) registerAdminInstancePages(mux *http.ServeMux) {
	if p.Host == nil {
		p.Host = &hostadmin.Service{Run: p.System, PHPDir: p.PHPDir}
	}
	mux.HandleFunc("GET /admin/services", p.adminServices)
	mux.HandleFunc("POST /admin/service/restart/{name}", p.adminServiceRestart)
	mux.HandleFunc("POST /admin/service/redis-shared/stop", p.adminSharedRedisStop)
	mux.HandleFunc("GET /admin/instance/settings", p.adminInstanceSettings)
	mux.HandleFunc("POST /admin/instance/settings", p.adminInstanceSettings)
	mux.HandleFunc("POST /admin/instance/restart", p.adminInstanceRestart)
	// Onglet Redis de la page Paramètres (G-089, G-094 ; adminserver.go) ; anciennes adresses
	// des onglets Redis et PHP de la page Serveur redirigées (G-094, G-097).
	mux.HandleFunc("GET /admin/settings/redis", p.adminServerRedis)
	mux.HandleFunc("POST /admin/settings/redis", p.adminServerRedis)
	mux.HandleFunc("POST /admin/settings/redis/site/{domainName}", p.adminServerRedisSite)
	// Onglet SSH / FTP de la page Paramètres (G-130 ; adminssh.go).
	mux.HandleFunc("GET /admin/settings/applications", p.adminApplications)
	mux.HandleFunc("POST /admin/settings/applications/upgrade", p.adminApplicationUpgrade)
	mux.HandleFunc("GET /admin/settings/applications/status", p.adminApplicationStatus)
	mux.HandleFunc("GET /admin/settings/applications/log/{id}", p.adminApplicationLog)
	p.registerACMEDNSPages(mux)
	// Onglet Resources (cgroups, G-286 ; adminresources.go).
	p.registerResourcesPages(mux)
	p.registerNginxPages(mux)
	mux.HandleFunc("GET /admin/settings/ssh", p.adminSSHSettings)
	mux.HandleFunc("POST /admin/settings/ssh/access", p.adminSiteAccess)
	mux.HandleFunc("POST /admin/settings/ssh/default", p.adminSiteAccessDefault)
	mux.HandleFunc("POST /admin/settings/ssh", p.adminSSHSettings)
	mux.HandleFunc("GET /admin/instance/redis", p.adminRedisMoved)
	mux.HandleFunc("GET /admin/instance/php", p.adminServerPHPMoved)
	mux.HandleFunc("GET "+basicAuthPage, p.adminBasicAuth)
	mux.HandleFunc("POST "+basicAuthPage, p.adminBasicAuth)
	mux.HandleFunc("POST "+basicAuthPage+"/disable", p.adminBasicAuthDisable)
	// Adresse d'avant G-476 (onglet de Sécurité).
	mux.HandleFunc("GET /admin/basic-auth", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, basicAuthPage, http.StatusMovedPermanently)
	})
}

// configValue : valeur de la table config (vide si absente).
func (p *Panel) configValue(ctx context.Context, key string) (string, error) {
	var v sql.NullString
	err := p.DB.QueryRowContext(ctx, `SELECT value FROM config WHERE "key" = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v.String, err
}

// setConfig enregistre (ou remplace) une valeur de la table config.
func (p *Panel) setConfig(ctx context.Context, key, value string) error {
	_, err := p.DB.ExecContext(ctx, `INSERT INTO config ("key", value) VALUES (?, ?) ON CONFLICT("key") DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// adminServices affiche les services de l'instance (état, redémarrage).
func (p *Panel) adminServices(w http.ResponseWriter, r *http.Request) {
	list := []any{}
	for _, u := range p.Host.Status(r.Context()) {
		running := u.Running
		list = append(list, map[string]any{"name": u.Name, "serviceName": u.ServiceName, "isRunning": func() bool { return running }})
	}
	p.render(w, r, "Admin/Instance/services.html.twig", map[string]any{"services": list})
}

// adminServiceRestart redémarre un service (jeton « service-restart » ; service hors liste ignoré).
// Appel par la page (X-Requested-With: XMLHttpRequest, G-055) : réponse JSON après le
// redémarrage, avec l'état du service relu, sans message flash ni redirection ; sinon message
// et retour à la liste (lien suivi sans JavaScript).
func (p *Panel) adminServiceRestart(w http.ResponseWriter, r *http.Request) {
	if !p.tokenOK(w, r, "service-restart") {
		return
	}
	name := strings.TrimSpace(r.PathValue("name"))
	known, err := p.Host.RestartService(r.Context(), name)
	if r.Header.Get("X-Requested-With") == "XMLHttpRequest" {
		p.serviceRestartJSON(w, r, name, known, err)
		return
	}
	switch {
	case err != nil:
		p.actionFailed(r, err)
	case known:
		p.audit(r, hostadmin.EventServiceRestart, map[string]any{"service": name})
		session.From(r.Context()).AddFlash("success", p.translator(r)("Service will restart shortly."))
	}
	http.Redirect(w, r, "/admin/services", http.StatusFound)
}

// serviceRestartJSON : réponse du redémarrage demandé par la page des services :
// {"ok": true, "running": <état relu>} ou {"ok": false, "message": "<erreur traduite>"}.
func (p *Panel) serviceRestartJSON(w http.ResponseWriter, r *http.Request, name string, known bool, err error) {
	switch {
	case err != nil:
		web.LoggerFrom(r.Context()).Error("redémarrage d'un service", "service", name, "erreur", err)
		cat, _ := i18n.Default()
		msg := cat.Trans("An error has occurred, error message: %errorMessage%", "messages", Locale(r.Context()), map[string]string{"%errorMessage%": err.Error()})
		writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false, "message": msg})
		return
	case !known:
		writeJSONStatus(w, http.StatusNotFound, map[string]any{"ok": false})
		return
	}
	p.audit(r, hostadmin.EventServiceRestart, map[string]any{"service": name})
	running := false
	for _, u := range p.Host.Status(r.Context()) {
		if u.ServiceName == name {
			running = u.Running
		}
	}
	writeJSON(w, map[string]any{"ok": true, "running": running})
}

// adminInstanceSettings : réglages de l'instance, formulaires ProFTPD (MasqueradeAddress) et
// fuseau horaire sur la même page ; chaque valeur est appliquée à la machine puis gardée dans
// la table config.
func (p *Panel) adminInstanceSettings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	masquerade, err := p.configValue(ctx, "masquerade_address")
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	tzName, err := p.configValue(ctx, "timezone")
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	if tzName == "" {
		// Réglage jamais enregistré (installation) : fuseau de la machine, et non la première
		// entrée de la liste (L182, G-063).
		tzName = p.Host.SystemTimezone()
	}
	ftp := form.New("admin_proftpd_settings", "/admin/instance/settings")
	ftp.Add(&form.Field{Name: "masqueradeAddress", Kind: form.Text, Required: true, Label: "MasqueradeAddress", Value: masquerade,
		Attr: []form.Attr{{Key: "class", Value: "form-control form-control-lg"}, {Key: "placeholder", Value: "8.8.8.8"}}})
	ftp.Add(&form.Field{Name: "submit", Kind: form.Submit, Label: "Save", Attr: []form.Attr{{Key: "class", Value: "btn btn-blue btn-lg"}}})
	inst := form.New("admin_instance_settings", "/admin/instance/settings")
	tz, err := p.timezoneField(r, func(_ int64, name string) bool { return name == tzName })
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	inst.Add(tz)
	inst.Add(&form.Field{Name: "submit", Kind: form.Submit, Label: "Save", Attr: []form.Attr{{Key: "class", Value: "btn btn-blue btn-lg"}}})
	s := session.From(ctx)
	var errs []string
	if r.Method == http.MethodPost {
		switch {
		case ftp.Submitted(r) && ftp.Bind(r, s.ValidCSRF):
			addr := strings.TrimSpace(ftp.Field("masqueradeAddress").Value)
			if addr == "" {
				ftp.Field("masqueradeAddress").Errors = append(ftp.Field("masqueradeAddress").Errors, validate.MsgNotBlank)
			} else if !hostadmin.ValidMasquerade(addr) {
				ftp.Field("masqueradeAddress").Errors = append(ftp.Field("masqueradeAddress").Errors, validate.MsgNotValid)
			}
			if ftp.Valid() {
				if err := p.Host.SetMasquerade(ctx, addr); err != nil {
					p.actionFailed(r, err)
				} else if err := p.setConfig(ctx, "masquerade_address", addr); err != nil {
					p.actionFailed(r, err)
				} else {
					p.audit(r, hostadmin.EventMasquerade, map[string]any{"masqueradeAddress": addr})
					s.AddFlash("success", p.translator(r)("MasqueradeAddress has been saved."))
					http.Redirect(w, r, "/admin/instance/settings", http.StatusFound)
					return
				}
			}
			errs = ftp.ErrorMessages(p.translator(r))
		case inst.Submitted(r) && inst.Bind(r, s.ValidCSRF):
			name := ""
			if id, err := strconv.ParseInt(inst.Field("timezone").Value, 10, 64); err == nil {
				for _, o := range inst.Field("timezone").Options {
					if o.Value == strconv.FormatInt(id, 10) {
						name = o.Label
					}
				}
			}
			if name == "" {
				inst.Field("timezone").Errors = append(inst.Field("timezone").Errors, validate.MsgChoice)
			} else if err := p.Host.SetTimezone(ctx, name); err != nil {
				p.actionFailed(r, err)
			} else if err := p.setConfig(ctx, "timezone", name); err != nil {
				p.actionFailed(r, err)
			} else {
				p.audit(r, hostadmin.EventTimezone, map[string]any{"timezone": name})
				s.AddFlash("success", p.translator(r)("Timezone has been saved."))
				http.Redirect(w, r, "/admin/instance/settings", http.StatusFound)
				return
			}
			errs = inst.ErrorMessages(p.translator(r))
		default:
			errs = append(ftp.ErrorMessages(p.translator(r)), inst.ErrorMessages(p.translator(r))...)
		}
	}
	p.render(w, r, "Admin/Instance/settings.html.twig", map[string]any{"proftpdSettingsForm": ftp, "instanceSettingsForm": inst, "formErrors": errs})
}

// adminInstanceRestart planifie le redémarrage de la machine (jeton « instance-restart »,
// délai hostadmin.RebootDelay), puis revient à la page précédente si elle est sur le même
// hôte, sinon à la liste des services.
func (p *Panel) adminInstanceRestart(w http.ResponseWriter, r *http.Request) {
	if !p.tokenOK(w, r, "instance-restart") {
		return
	}
	logger := web.LoggerFrom(r.Context())
	p.Host.Reboot(func(err error) { logger.Error("redémarrage de la machine", "erreur", err) })
	p.audit(r, hostadmin.EventReboot, nil)
	session.From(r.Context()).AddFlash("success", p.translator(r)("Instance will reboot shortly."))
	target := "/admin/services"
	if ref, err := url.Parse(r.Referer()); err == nil && ref.Path != "" && (ref.Host == "" || ref.Host == r.Host) && !strings.HasPrefix(ref.Path, "/admin/instance/restart") {
		target = ref.RequestURI()
	}
	http.Redirect(w, r, target, http.StatusFound)
}

// basicAuthPage : sous-onglet de Paramètres > Général (G-476). Cette authentification ne protège
// que le panneau ; celle d'un site est dans son onglet Protection.
const basicAuthPage = "/admin/settings/basic-auth"

// adminBasicAuth : basic auth du panneau, statut et formulaire d'activation.
func (p *Panel) adminBasicAuth(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	f := form.New("admin_basic_auth", basicAuthPage)
	lg := []form.Attr{{Key: "class", Value: "form-control form-control-lg"}}
	f.Add(&form.Field{Name: "userName", Kind: form.Text, Required: true, Label: "User Name", Attr: lg})
	f.Add(&form.Field{Name: "password", Kind: form.Text, Required: true, Label: "Password", Attr: lg})
	f.Add(&form.Field{Name: "submit", Kind: form.Submit, Label: "Save", Attr: []form.Attr{{Key: "class", Value: "btn btn-blue btn-lg"}}})
	s := session.From(ctx)
	if r.Method == http.MethodPost && f.Submitted(r) && f.Bind(r, s.ValidCSRF) {
		user, password := f.Field("userName").Value, f.Field("password").Value
		for field, msgs := range hostadmin.ValidateBasicAuth(user, password) {
			f.Field(field).Errors = append(f.Field(field).Errors, msgs...)
		}
		if f.Valid() {
			if err := p.Host.EnableBasicAuth(ctx, user, password); err != nil {
				p.actionFailed(r, err)
			} else {
				s.AddFlash("success", p.translator(r)("Basic Auth has been enabled."))
				http.Redirect(w, r, basicAuthPage, http.StatusFound)
				return
			}
		}
	}
	p.render(w, r, "Admin/Settings/basic-auth.html.twig", map[string]any{"isBasicAuthEnabled": p.Host.BasicAuthEnabled(), "form": f, "formErrors": f.ErrorMessages(p.translator(r))})
}

// adminBasicAuthDisable désactive le basic auth ; réponse JSON {} ou {"errorMessage": …}. Jeton
// « basic-auth-disable » exigé (le PHP n'en demandait pas).
func (p *Panel) adminBasicAuthDisable(w http.ResponseWriter, r *http.Request) {
	data := map[string]any{}
	_ = r.ParseForm() // urlencodé seulement : pas de multipart (audit AE-3)
	if !session.From(r.Context()).ValidCSRF("basic-auth-disable", r.PostForm.Get("_token")) {
		data["errorMessage"] = "The CSRF token is invalid."
	} else if err := p.Host.DisableBasicAuth(r.Context()); err != nil {
		web.LoggerFrom(r.Context()).Error("désactivation du basic auth", "erreur", err)
		data["errorMessage"] = err.Error()
	}
	writeJSON(w, data)
}

// Arrêt du Redis commun (G-119) : bouton de la ligne « Redis Server » de Serveur > Services,
// administrateurs seulement (zone /admin), jeton CSRF, confirmation dans la page.
const (
	EventSharedRedisStop = "ADMIN_SHARED_REDIS_STOP"
	sharedRedisStopCSRF  = "shared-redis-stop"
)

// adminSharedRedisStop arrête le Redis commun et le retire du démarrage, puis revient à la liste.
func (p *Panel) adminSharedRedisStop(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	s := session.From(ctx)
	if !s.ValidCSRF(sharedRedisStopCSRF, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	if err := p.siteRedis().StopShared(ctx); err != nil {
		p.actionFailed(r, err)
	} else {
		p.audit(r, EventSharedRedisStop, map[string]any{"service": siteredis.SharedUnit})
		s.AddFlash("success", p.translator(r)("The shared Redis server has been stopped and will not start again at boot."))
	}
	http.Redirect(w, r, "/admin/services", http.StatusFound)
}
