package panel

import (
	"errors"
	"net/http"
	"strings"

	lecerts "w3panel/internal/certs"
	databasesvc "w3panel/internal/databases"
	"w3panel/internal/firewall"
	"w3panel/internal/form"
	"w3panel/internal/i18n"
	"w3panel/internal/session"
	"w3panel/internal/site"
	"w3panel/internal/siteops"
	"w3panel/internal/sitesqlite"
	"w3panel/internal/siteusers"
	"w3panel/internal/sqlserver"
	"w3panel/internal/stagingname"
	"w3panel/internal/vhost"
	"w3panel/internal/web"
)

// registerSitePages : pages de consultation d'un site (lot G7).
func (p *Panel) registerSitePages(mux *http.ServeMux) {
	mux.HandleFunc("GET /site/{domainName}", p.siteView)
	mux.HandleFunc("GET /site/{domainName}/certificates", p.siteCertificates)
	mux.HandleFunc("GET /site/{domainName}/cron-jobs", p.siteCronJobs)
	mux.HandleFunc("GET /site/{domainName}/databases", p.siteDatabases)
	mux.HandleFunc("GET /site/{domainName}/users", p.siteUsers)
	mux.HandleFunc("POST /site/{domainName}/users", p.siteUsers) // connexion du compte du site (G-241)
	mux.HandleFunc("GET /site/{domainName}/vhost", p.siteVhost)
	mux.HandleFunc("POST /site/{domainName}/vhost", p.siteVhostSave)
	mux.HandleFunc("GET /site/{domainName}/settings", p.siteSettings)
	mux.HandleFunc("POST /site/{domainName}/settings", p.siteSettings)
	mux.HandleFunc("POST /site/{domainName}/domains", p.siteDomains) // domaines associés (G-345)
	// Suspension d'un site (G-412) : administrateur seulement, depuis la liste des sites.
	mux.HandleFunc("POST /admin/site/{domainName}/suspend", p.siteSuspend)
	mux.HandleFunc("POST /admin/site/{domainName}/reactivate", p.siteReactivate)
	// Actions personnalisées (G-404) : gestion (administrateur, gestionnaire), lancement.
	mux.HandleFunc("POST /site/{domainName}/actions", p.siteActions)
	mux.HandleFunc("POST /site/{domainName}/actions/{id}/run", p.siteActionRun)
	mux.HandleFunc("GET /site/{domainName}/actions/{id}/status", p.siteActionStatus) // suivi (G-409)
}

// loadSite : SitesController::getSite. Site inconnu ou interdit à l'utilisateur :
// retour à la liste des sites (comme le PHP, sans distinguer les deux cas).
func (p *Panel) loadSite(w http.ResponseWriter, r *http.Request) (*site.Site, bool) {
	repo := site.Repo{DB: p.DB}
	name := r.PathValue("domainName")
	s, err := repo.ByDomain(r.Context(), name)
	if err != nil {
		p.renderInternalError(w, r, err)
		return nil, false
	}
	// Ancien domaine principal, devenu domaine associé (décision 3, G-361) : la même page sous le
	// domaine principal actuel, pour qui a accès au site.
	if s == nil && r.Method == http.MethodGet {
		if other, err := repo.ByName(r.Context(), name); err == nil && other != nil {
			if ok, err := repo.CanAccess(r.Context(), CurrentUser(r.Context()), other); err == nil && ok {
				target := strings.Replace(r.URL.Path, "/site/"+name, "/site/"+other.DomainName, 1)
				if r.URL.RawQuery != "" {
					target += "?" + r.URL.RawQuery
				}
				http.Redirect(w, r, target, http.StatusMovedPermanently)
				return nil, false
			}
		}
	}
	ok, err := repo.CanAccess(r.Context(), CurrentUser(r.Context()), s)
	if err != nil {
		p.renderInternalError(w, r, err)
		return nil, false
	}
	if !ok {
		http.Redirect(w, r, "/", http.StatusFound)
		return nil, false
	}
	return s, true
}

// siteMap : objet « site » des gabarits (getters de App\Site\Site utilisés).
func siteMap(s *site.Site, extra map[string]any) map[string]any {
	m := map[string]any{
		"id": s.ID, "domainName": s.DomainName, "user": s.User, "type": s.Type, "rootDirectory": s.RootDirectory,
		"varnishCache":                   s.VarnishCache,
		"allowTrafficFromCloudflareOnly": s.CloudflareOnly, "vhostTemplate": s.VhostTemplate,
		"suspended": s.Suspended, // G-412 : bandeau des pages du site (D4)
		"cronJobs":  []any{}, "ftpUsers": []any{}, "sshUsers": []any{}, "sftpUsers": []any{},
	}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

// siteView : SitesController::view redirige vers les réglages.
func (p *Panel) siteView(w http.ResponseWriter, r *http.Request) {
	if _, ok := p.loadSite(w, r); !ok {
		return
	}
	http.Redirect(w, r, "/site/"+r.PathValue("domainName")+"/settings", http.StatusFound)
}

// siteCertificates affiche les certificats du site.
func (p *Panel) siteCertificates(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	certs, err := site.Repo{DB: p.DB}.Certificates(r.Context(), s.ID)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	installed := map[string]any{"uid": ""}
	list := []any{}
	for _, c := range certs {
		m := map[string]any{"uid": c.UID, "type": c.Type, "defaultCertificate": c.Default, "expiresAt": c.ExpiresAt, "domains": c.Domains(),
			"dns01": c.ChallengeType == lecerts.ChallengeDNS01}
		if s.CertificateID.Valid && s.CertificateID.Int64 == c.ID {
			installed = m
		}
		list = append(list, m)
	}
	// Validation DNS-01 manuelle en attente (G-078) : encadré qui mène à sa page.
	var pending map[string]any
	o, err := p.certManager().DNSOrder(r.Context(), s)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	if o != nil {
		pending = map[string]any{"domains": o.Domains, "invalid": o.Status == lecerts.DNSOrderInvalid, "renewal": o.RenewCertificateID > 0}
	}
	p.render(w, r, "Frontend/Site/certificates.html.twig", map[string]any{"site": siteMap(s, nil), "installedCertificate": installed, "certificates": list, "dnsOrder": pending})
}

// siteCronJobs affiche les tâches cron du site.
func (p *Panel) siteCronJobs(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	jobs, err := site.Repo{DB: p.DB}.CronJobs(r.Context(), s.ID)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	list := []any{}
	for _, j := range jobs {
		list = append(list, map[string]any{"id": j.ID, "command": j.Command, "schedule": j.Schedule()})
	}
	p.render(w, r, "Frontend/Site/cron-jobs.html.twig", map[string]any{"site": siteMap(s, map[string]any{"cronJobs": list}), "formErrors": []string{}})
}

// siteDatabases affiche les bases et utilisateurs SQL du site.
func (p *Panel) siteDatabases(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	var addForm *form.Form
	if p.Databases != nil {
		f, _, err := p.databaseUserForm(r, s)
		if err != nil {
			p.renderInternalError(w, r, err)
			return
		}
		addForm = f
	}
	p.renderSiteDatabases(w, r, s, addForm, nil, false)
}

// renderSiteDatabases : page Databases du site, avec le formulaire d'ajout d'un utilisateur SQL
// dans une fenêtre (addForm : rempli avec ses erreurs après un ajout refusé ; open : fenêtre
// ouverte au chargement).
func (p *Panel) renderSiteDatabases(w http.ResponseWriter, r *http.Request, s *site.Site, addForm *form.Form, formErrors []string, open bool) {
	repo := site.Repo{DB: p.DB}
	dbs, err := repo.Databases(r.Context(), s.ID)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	databases := []any{}
	count := 0
	for _, d := range dbs {
		users := []any{}
		for _, u := range d.Users {
			users = append(users, map[string]any{"userName": u.UserName, "permissions": u.Permissions, "database": map[string]any{"name": d.Name}})
		}
		count += len(d.Users)
		databases = append(databases, map[string]any{"name": d.Name, "engine": d.Engine, "host": d.Host, "port": d.Port,
			"postgresql": d.Engine == sqlserver.EnginePostgreSQL, "users": users, "keepsUsers": !stagingname.Reserved(d.Name)})
	}
	// Utilisateurs SQL gardés après la suppression de leur base (G-465).
	freeList, err := databasesvc.FreeUsers(r.Context(), p.DB, s.ID)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	freeUsers := []any{}
	for _, u := range freeList {
		freeUsers = append(freeUsers, map[string]any{"userName": u.UserName, "permissions": u.Permissions, "lastDatabase": u.LastDatabase})
	}
	sqliteBases, err := p.siteSQLiteBases(r, s)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	data := map[string]any{"site": siteMap(s, nil), "databases": databases, "numberOfDatabaseUsers": count, "freeDatabaseUsers": freeUsers,
		"addUserForm": nil, "formErrors": nonNil(formErrors), "addUserDialogOpen": open,
		"sqliteBases": sqliteBases, "sqliteMax": sitesqlite.MaxPerSite, "dumpCSRF": databaseDumpCSRF, "dumpMaxBytes": maxDumpUpload, "dumpMaxSize": humanBytes(maxDumpUpload), "sqliteCSRF": siteSQLiteCSRF, "sqliteExtensions": strings.Join(sitesqlite.Extensions, ","),
		"sqliteAdminer": canOpenSiteSQLite(CurrentUser(r.Context()))}
	if addForm != nil { // un *form.Form nil serait vrai pour les gabarits
		data["addUserForm"] = addForm
	}
	p.render(w, r, "Frontend/Site/databases.html.twig", data)
}

// siteUsers affiche les comptes SSH, SFTP et FTP du site.
func (p *Panel) siteUsers(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	repo := site.Repo{DB: p.DB}
	ftp, err := repo.FtpUsers(r.Context(), s.ID)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	ssh, err := repo.SshUsers(r.Context(), s.ID)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	sftp, err := repo.SftpUsers(r.Context(), s.ID)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	ftpList, sshList, sftpList := []any{}, []any{}, []any{}
	for _, u := range sftp {
		sftpList = append(sftpList, map[string]any{"userName": u.UserName, "keys": u.HasKeys, "passwordSet": u.PasswordSet})
	}
	for _, u := range ftp {
		ftpList = append(ftpList, map[string]any{"userName": u.UserName, "homeDirectory": u.HomeDirectory})
	}
	for _, u := range ssh {
		sshList = append(sshList, map[string]any{"userName": u.UserName})
	}
	// Connexion FTP (G-187) : FTPS explicite sur le port 21, à l'IPv4 publique du serveur (un
	// nom relayé par Cloudflare ne transporte pas le FTP ; le certificat présenté par ProFTPD
	// est celui du panneau).
	host := p.connectionHostFor(r, s, siteusers.FTP).Host
	data := map[string]any{"site": siteMap(s, map[string]any{"ftpUsers": ftpList, "sshUsers": sshList, "sftpUsers": sftpList}), "formErrors": []string{},
		"ftps": ftpsView(siteusers.ReadFTPSState("")), "ftpHost": host, "ftpPlainPort": firewall.PlainFTPPort, "access": p.siteAccessView(r, s)}
	if p.siteLoginCard(w, r, s, data) || p.ftpAccountsCard(w, r, s, data) {
		return
	}
	p.render(w, r, "Frontend/Site/users.html.twig", data)
}

// siteVhost affiche l'éditeur de vhost du site (en lecture seule pour le rôle Utilisateur).
func (p *Panel) siteVhost(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	// Reverse proxy configuré (G-488) : lecture seule pour tous ; administrateurs et gestionnaires
	// de sites y reviennent au vhost simple (décision D2).
	managed := p.proxyConfigured(r, s)
	p.render(w, r, "Frontend/Site/vhost.html.twig", map[string]any{"site": siteMap(s, nil), "canEditVhost": canEditVhost(r) && !managed, "vhostManaged": managed,
		"canReset": managed && canEditVhost(r), "simpleAddress": s.ReverseProxyURL, "csrfId": siteProxyToken, "vhostTags": p.vhostTags(r, s)})
}

// vhostTagValue : longueur au-delà de laquelle l'infobulle coupe la valeur d'un jeton.
const vhostTagValue = 90

// vhostTags : jetons {{…}} que le panneau remplace dans le vhost de ce site, avec la première
// ligne de ce qu'il met à leur place (infobulle de l'éditeur, G-506). Liste vide si les données
// du rendu ne se lisent pas : la page s'affiche sans l'infobulle.
func (p *Panel) vhostTags(r *http.Request, s *site.Site) []map[string]any {
	vs, err := p.siteOperations().VhostSite(r.Context(), s)
	if err != nil {
		web.LoggerFrom(r.Context()).Warn("vhost : jetons illisibles", "site", s.DomainName, "erreur", err)
		return nil
	}
	var out []map[string]any
	for _, tag := range vhost.Tags(vs) {
		lines := strings.Split(strings.TrimSpace(tag.Value), "\n")
		first, more := "", len(lines) > 1
		for _, l := range lines {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
				first = l
				break
			}
		}
		if rs := []rune(first); len(rs) > vhostTagValue {
			first, more = string(rs[:vhostTagValue]), true
		}
		if more {
			first += " …"
		}
		out = append(out, map[string]any{"name": tag.Name, "value": first})
	}
	return out
}

// canEditVhost indique si l'utilisateur connecté peut enregistrer des directives nginx :
// administrateurs et gestionnaires de sites seulement. Le rôle Utilisateur ne fait que lire
// le vhost (décision de l'utilisateur, 14 nov. 2026, audit AC-4) : des directives libres
// chargées par nginx en root lui ouvraient les autres sites, et root.
func canEditVhost(r *http.Request) bool {
	u := CurrentUser(r.Context())
	return u != nil && u.SeesAllSites()
}

// siteVhostSave : SitesController::vhost en POST et handleVhostUpdate : jeton
// « vhost-update » (champ token), modèle dans « vhost-template », même fonction que l'API
// (siteops.UpdateVhostTemplate : disable_symlinks refusé, nginx -t, ancien vhost remis en
// cas d'échec). Succès : message et redirection ; refus : page réaffichée avec le modèle
// saisi et le message d'erreur, comme le PHP. Accès : administrateurs et gestionnaires de
// sites ayant accès au site (canEditVhost) ; le rôle Utilisateur est refusé (denied).
func (p *Panel) siteVhostSave(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	if !canEditVhost(r) {
		p.denied(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2*siteops.MaxVhostTemplate)
	if err := r.ParseForm(); err != nil {
		http.Error(w, http.StatusText(http.StatusRequestEntityTooLarge), http.StatusRequestEntityTooLarge)
		return
	}
	sess := session.From(r.Context())
	if !sess.ValidCSRF("vhost-update", r.PostFormValue("token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	if p.proxyConfigured(r, s) { // refusé aussi par siteops.UpdateVhostTemplate, sous le verrou
		sess.AddFlash("danger", p.translator(r)(siteops.MsgVhostManaged))
		http.Redirect(w, r, "/site/"+s.DomainName+"/vhost", http.StatusFound)
		return
	}
	template := strings.TrimSpace(r.PostFormValue("vhost-template"))
	if template == "" {
		p.render(w, r, "Frontend/Site/vhost.html.twig", map[string]any{"site": siteMap(s, nil), "canEditVhost": true})
		return
	}
	// Administrateur et gestionnaire de sites : même règle, comme dans l'API (G-215) ; le rôle
	// Utilisateur est refusé plus haut (canEditVhost).
	old, err := p.siteOperations().UpdateVhostTemplate(r.Context(), s, template)
	invalid := func(msg string) {
		cat, _ := i18n.Default()
		sess.AddFlash("danger", cat.Trans("Vhost is not valid, error message: %errorMessage%", "messages", Locale(r.Context()), map[string]string{"%errorMessage%": msg}))
	}
	var rej siteops.ErrVhostRejected
	switch {
	case errors.As(err, &rej):
		invalid(rej.Reason)
	case errors.Is(err, siteops.ErrInvalidVhost):
		invalid(err.Error())
	case err != nil:
		p.actionFailed(r, err)
	default:
		p.audit(r, "SITE_VHOST_UPDATE", map[string]any{"site": s.DomainName, "vhost": template, "oldVhost": old})
		sess.AddFlash("success", p.translator(r)("Vhost has been saved."))
		http.Redirect(w, r, "/site/"+s.DomainName+"/vhost", http.StatusFound)
		return
	}
	edited := *s
	edited.VhostTemplate = template
	p.render(w, r, "Frontend/Site/vhost.html.twig", map[string]any{"site": siteMap(&edited, nil), "canEditVhost": true})
}
