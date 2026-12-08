package routes

import (
	"context"
	"errors"
	"slices"
	"sort"
	"strings"
	"time"

	"w3panel/internal/api"
	"w3panel/internal/api/apikey"
	"w3panel/internal/api/jobs"
	"w3panel/internal/databases"
	"w3panel/internal/site"
	"w3panel/internal/sitecreate"
	"w3panel/internal/siteops"
	"w3panel/internal/siteusers"
)

// SiteSummary : ligne de la liste des sites.
type SiteSummary struct {
	DomainName  string    `json:"domainName"`
	Type        string    `json:"type" enum:"php,static,nodejs,python,reverse-proxy"`
	User        string    `json:"user" doc:"utilisateur système du site"`
	Application string    `json:"application,omitempty" doc:"modèle de vhost ou application (WordPress…)"`
	CreatedAt   time.Time `json:"createdAt"`
}

// SiteCertificate : certificat actif du site.
type SiteCertificate struct {
	UID       string    `json:"uid"`
	Type      string    `json:"type" enum:"self-signed,letsencrypt,custom"`
	ExpiresAt time.Time `json:"expiresAt"`
	Domains   []string  `json:"domains"`
}

// SiteDetail : fiche d'un site.
type SiteDetail struct {
	SiteSummary
	RootDirectory   string           `json:"rootDirectory"`
	VarnishCache    bool             `json:"varnishCache"`
	CloudflareOnly  bool             `json:"cloudflareOnly" doc:"trafic accepté seulement depuis Cloudflare"`
	ReverseProxyURL string           `json:"reverseProxyUrl,omitempty"`
	PHPVersion      string           `json:"phpVersion,omitempty"`
	AppVersion      string           `json:"appVersion,omitempty" doc:"version de Node.js ou de Python"`
	AppPort         int              `json:"appPort,omitempty" doc:"nodejs, python : port (mode port), ancien port gardé (mode socket)"`
	AppListen       string           `json:"appListen,omitempty" enum:"socket,port" doc:"nodejs, python : l'application écoute sur son socket Unix ou sur appPort (G-214)"`
	AppSocket       string           `json:"appSocket,omitempty" doc:"nodejs, python : socket Unix sur lequel l'application doit écouter (mode socket)"`
	Certificate     *SiteCertificate `json:"certificate,omitempty"`
	Databases       []string         `json:"databases"`
	Domains         []SiteDomain     `json:"domains" doc:"domaines associés (G-347 ; GET /sites/{site}/domains)"`
	Suspended       bool             `json:"suspended" doc:"site suspendu par un administrateur : tous ses domaines répondent 503 (G-412 ; POST /sites/{site}/suspend et /reactivate)"`
}

// NewSite : POST /sites. Les champs propres à un type sont refusés pour un autre.
type NewSite struct {
	Type             string   `json:"type" enum:"php,nodejs,python,static,reverse-proxy" doc:"type du site (GET /host/site-types pour ce que demande chacun)"`
	DomainName       string   `json:"domainName"`
	SiteUser         string   `json:"siteUser" doc:"compte Unix du site, choisi librement (G-341, G-357) : 6 à 12 caractères, lettres minuscules, chiffres, - et _, commençant par une lettre ; unique sur le serveur"`
	SiteUserPassword string   `json:"siteUserPassword,omitempty" doc:"obsolète, ignoré (G-216) ; accepté pour les scripts écrits avant. Le mot de passe du compte se donne par password"`
	SSHKeys          []string `json:"sshKeys,omitempty" doc:"clés publiques OpenSSH du compte du site, le seul à se connecter en SSH ou en SFTP (G-241) ; sans clé ni mot de passe, personne ne s'y connecte"`
	Password         string   `json:"password,omitempty" doc:"mot de passe SSH/SFTP du compte du site ; refusé (422) si les nouveaux sites ne le permettent pas (Paramètres > SSH / FTP)"`
	FTPPassword      string   `json:"ftpPassword,omitempty" doc:"mot de passe FTPS (nom de connexion <siteUser>.ftp), différent de password ; refusé (422) si le FTP est fermé pour les nouveaux sites"`
	PHPVersion       string   `json:"phpVersion,omitempty" doc:"php : par exemple 8.3"`
	VhostTemplate    string   `json:"vhostTemplate,omitempty" doc:"php : nom d'un modèle de vhost, par exemple Generic"`
	Version          string   `json:"version,omitempty" doc:"nodejs, python : version (par exemple 22, ou 3.12)"`
	AppListen        string   `json:"appListen,omitempty" enum:"socket,port" doc:"nodejs, python : socket (défaut : /home/<siteUser>/run/app.sock, qu'aucun autre site ne peut prendre) ou port ; absent avec appPort : port (G-214)"`
	AppPort          int      `json:"appPort,omitempty" doc:"nodejs, python : port de l'application (mode port seulement)"`
	ReverseProxyURL  string   `json:"reverseProxyUrl,omitempty" doc:"reverse-proxy : par exemple http://127.0.0.1:8000"`
}

// siteTypes : types de sites acceptés par POST /sites, et champs propres à chacun.
var siteTypes = map[string][]string{
	site.TypePHP: {"phpVersion", "vhostTemplate"}, site.TypeNodejs: {"version", "appListen", "appPort"}, site.TypePython: {"version", "appListen", "appPort"},
	site.TypeStatic: {}, site.TypeReverseProxy: {"reverseProxyUrl"},
}

// siteCreateEvents : événement d'audit de la création, par type (ceux du panneau).
var siteCreateEvents = map[string]string{site.TypePHP: "SITE_PHP_CREATE", site.TypeNodejs: "SITE_NODEJS_CREATE", site.TypePython: "SITE_PYTHON_CREATE",
	site.TypeStatic: "SITE_STATIC_CREATE", site.TypeReverseProxy: "SITE_REVERSE_PROXY_CREATE"}

// request : demande de création et modèle de vhost pour le type ; 422 pour un type inconnu ou
// un champ d'un autre type.
func (in NewSite) request() (*sitecreate.Request, string, error) {
	own, ok := siteTypes[in.Type]
	if !ok {
		return nil, "", api.Unprocessable("VALIDATION_FAILED", "données refusées", map[string][]string{"type": {"une valeur parmi : php, nodejs, python, static, reverse-proxy"}})
	}
	given := map[string]bool{"phpVersion": in.PHPVersion != "", "vhostTemplate": in.VhostTemplate != "", "version": in.Version != "", "appListen": in.AppListen != "", "appPort": in.AppPort != 0, "reverseProxyUrl": in.ReverseProxyURL != ""}
	bad := map[string][]string{}
	for field, set := range given {
		if set && !slices.Contains(own, field) {
			bad[field] = []string{"champ sans objet pour un site " + in.Type}
		}
	}
	if len(bad) > 0 {
		return nil, "", api.Unprocessable("VALIDATION_FAILED", "données refusées", bad)
	}
	trim := strings.TrimSpace
	keys, kerr := joinKeys(in.SSHKeys)
	if kerr != nil {
		return nil, "", kerr
	}
	r := &sitecreate.Request{Type: in.Type, DomainName: trim(in.DomainName), SiteUser: trim(in.SiteUser), AnyTemplate: true,
		Login: siteusers.LoginInput{SSHKeys: keys, Password: in.Password, FTPPassword: in.FTPPassword}}
	switch in.Type {
	case site.TypePHP:
		r.PHPVersion, r.Application = trim(in.PHPVersion), trim(in.VhostTemplate)
		return r, r.Application, nil
	case site.TypeNodejs, site.TypePython:
		// Socket Unix par défaut ; appPort seul garde le mode port (scripts écrits avant G-214).
		socket, ok := sitecreate.AppListen(in.AppListen, in.AppPort != 0)
		if !ok {
			return nil, "", api.Unprocessable("VALIDATION_FAILED", "données refusées", map[string][]string{"appListen": {"une valeur parmi : socket, port"}})
		}
		r.AppVersion, r.AppPort, r.AppSocket = trim(in.Version), in.AppPort, socket
		if in.Type == site.TypePython {
			return r, sitecreate.TemplatePython, nil
		}
		return r, sitecreate.TemplateNodejs, nil
	case site.TypeReverseProxy:
		r.ReverseProxyURL = trim(in.ReverseProxyURL)
		return r, sitecreate.TemplateReverseProxy, nil
	}
	return r, sitecreate.TemplateStatic, nil
}

// SiteCreated : résultat de la tâche site.create.
type SiteCreated struct {
	DomainName string `json:"domainName"`
	Type       string `json:"type"`
}

// siteFieldRename : clés de validation de sitecreate → champs JSON.
var siteFieldRename = map[string]string{"port": "appPort", "nodejsVersion": "version", "pythonVersion": "version"}

// registerSites déclare les routes des sites (création, liste, fiche, suppression).
func registerSites(s *api.Server, d *Deps) {
	s.Add(
		api.Route{Method: "GET", Path: "/sites", Access: api.AccessUser, Paginated: true, Tag: "Sites", Summary: "Liste des sites", Scope: apikey.ScopeSitesRead, Response: []SiteSummary{},
			Description: "Sites visibles par l'utilisateur de la clé, par domaine.",
			Query: []api.Param{{Name: "type", Description: "un ou plusieurs types : php, nodejs, python, static, reverse-proxy"},
				{Name: "user", Description: "un ou plusieurs comptes système de site"},
				{Name: "sort", Description: "domainName (défaut) ou createdAt ; préfixe - pour l'ordre décroissant"}},
			Handle: func(c *api.Ctx) (any, error) {
				types, err := api.FilterValues(c.R, "type", site.TypePHP, site.TypeNodejs, site.TypePython, site.TypeStatic, site.TypeReverseProxy)
				if err != nil {
					return nil, err
				}
				users, _ := api.FilterValues(c.R, "user")
				field, desc, err := api.SortParam(c.R, "domainName", "createdAt")
				if err != nil {
					return nil, err
				}
				list, err := site.Repo{DB: d.PanelDB}.Summaries(c.R.Context(), principalFrom(c.R.Context()))
				if err != nil {
					return nil, err
				}
				out := []SiteSummary{}
				for _, s := range list {
					if (types == nil || slices.Contains(types, s.Type)) && (users == nil || slices.Contains(users, s.User)) {
						out = append(out, SiteSummary{DomainName: s.DomainName, Type: s.Type, User: s.User, Application: s.Application, CreatedAt: s.CreatedAt})
					}
				}
				if field == "createdAt" {
					sort.SliceStable(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
				}
				if desc {
					slices.Reverse(out)
				}
				return out, nil
			}},
		api.Route{Method: "GET", Path: "/sites/{site}", Access: api.AccessUser, Tag: "Sites", Summary: "Fiche d'un site", Scope: apikey.ScopeSitesRead, Response: SiteDetail{}, Errors: []string{"SITE_NOT_FOUND"},
			Handle: func(c *api.Ctx) (any, error) { return d.siteDetail(c.R.Context(), c.Param("site")) }},
		api.Route{Method: "POST", Path: "/sites/{site}/suspend", Tag: "Sites", Summary: "Suspendre un site", Scope: apikey.ScopeSitesWrite,
			Description: "Réservé aux clés d'administrateur (G-412). Tous les domaines du site répondent 503 avec la page de maintenance commune, en HTTP et en HTTPS ; " +
				"le défi ACME passe (renouvellement des certificats). Rien d'autre n'est arrêté : fichiers, bases, certificats, PHP-FPM, applications, SSH, SFTP, FTP, tâches cron. " +
				"vhost contrôlé par `nginx -t` (l'ancien est remis si nginx le refuse). Site déjà suspendu : rien ne change. Réponse : le site.",
			Response: SiteDetail{}, Errors: []string{"SITE_NOT_FOUND"},
			Handle: func(c *api.Ctx) (any, error) { return d.setSuspended(c, true) }},
		api.Route{Method: "POST", Path: "/sites/{site}/reactivate", Tag: "Sites", Summary: "Réactiver un site suspendu", Scope: apikey.ScopeSitesWrite,
			Description: "Réservé aux clés d'administrateur (G-412). Le vhost du site est rendu sans le bloc 503 et nginx rechargé. Site déjà actif : rien ne change. Réponse : le site.",
			Response:    SiteDetail{}, Errors: []string{"SITE_NOT_FOUND"},
			Handle: func(c *api.Ctx) (any, error) { return d.setSuspended(c, false) }},
		api.Route{Method: "POST", Path: "/sites", Access: api.AccessManager, Tag: "Sites", Summary: "Créer un site (tâche)", Scope: apikey.ScopeSitesWrite,
			Description: "Équivalent de `wpanelctl site:add:<type>`. Validation immédiate (422) puis création en tâche (202). " +
				"`type` choisit le site ; `phpVersion` et `vhostTemplate` pour php, `version` et `appPort` pour nodejs et python, `reverseProxyUrl` pour reverse-proxy.",
			Request: NewSite{}, Response: Job{}, Status: 202, Errors: []string{"JOB_ALREADY_RUNNING", "VALIDATION_FAILED", "UNKNOWN_VHOST_TEMPLATE"},
			Handle: func(c *api.Ctx) (any, error) {
				var in NewSite
				if err := c.Decode(&in); err != nil {
					return nil, err
				}
				r, tpl, err := in.request()
				if err != nil {
					return nil, err
				}
				ctx := c.R.Context()
				if _, err := d.Services.Sites.Template(ctx, tpl); err != nil {
					var nf sitecreate.ErrTemplateNotFound
					if errors.As(err, &nf) {
						return nil, api.Unprocessable("UNKNOWN_VHOST_TEMPLATE", "modèle de vhost inconnu : "+tpl, nil)
					}
					return nil, err
				}
				v, err := d.Services.Sites.Validate(ctx, r)
				if err != nil {
					return nil, err
				}
				if len(v) > 0 {
					return nil, violations("VALIDATION_FAILED", v, siteFieldRename)
				}
				return d.submitLocked(c, "site.create", r.DomainName, []jobs.Lock{siteLock(r.DomainName, true)}, func(ctx context.Context, logf func(string, ...any)) (any, error) {
					logf("création du site %s (%s)", r.DomainName, r.Type)
					if _, err := d.Services.Sites.Create(ctx, r); err != nil {
						return nil, err
					}
					data := map[string]any{"domainName": r.DomainName}
					if r.Login.SSHKeys != "" || r.Login.Password != "" || r.Login.FTPPassword != "" { // connexion du compte du site (G-241, G-244)
						data["sshKeys"], data["passwordSet"], data["ftpPasswordSet"] = r.Login.SSHKeys, r.Login.Password != "", r.Login.FTPPassword != ""
					}
					d.audit(ctx, c, siteCreateEvents[r.Type], data)
					logf("site créé")
					return SiteCreated{DomainName: r.DomainName, Type: r.Type}, nil
				})
			}},
		// Réservée aux administrateurs et aux gestionnaires de sites, comme la création (G-213, AG-31).
		api.Route{Method: "DELETE", Path: "/sites/{site}", Access: api.AccessManager, Tag: "Sites", Summary: "Supprimer un site", Scope: apikey.ScopeSitesWrite, Confirm: "site",
			Description: "Équivalent de `wpanelctl site:delete --force` : vhost, utilisateur système et ses fichiers, bases du site. Irréversible ; en tâche (202). " +
				"Réservée aux administrateurs et aux gestionnaires de sites (clé d'un compte « User » : 403).",
			Response: Job{}, Status: 202, Errors: []string{"SECRET_UNAVAILABLE", "SITE_NOT_FOUND", "JOB_ALREADY_RUNNING"},
			Handle: func(c *api.Ctx) (any, error) {
				st, err := d.loadSite(c.R.Context(), c.Param("site"))
				if err != nil {
					return nil, err
				}
				// Suppression : le site est désigné par son domaine principal, jamais par un domaine
				// associé (G-361).
				if !strings.EqualFold(st.DomainName, c.Param("site")) {
					return nil, api.NotFound("SITE_NOT_FOUND", "suppression : désigner le site par son domaine principal, "+st.DomainName)
				}
				if d.Services.Databases == nil {
					return nil, &api.Error{Status: 503, Code: "SECRET_UNAVAILABLE", Message: "secret applicatif illisible : bases du site non supprimables"}
				}
				return d.submitLocked(c, "site.delete", st.DomainName, []jobs.Lock{siteLock(st.DomainName, true)}, func(ctx context.Context, logf func(string, ...any)) (any, error) {
					logf("suppression du site %s", st.DomainName)
					err := d.Services.Ops.DeleteSite(ctx, st, func(ctx context.Context) error { return d.Services.Databases.DeleteSiteDatabases(ctx, st.ID) })
					var cleanup *siteops.CleanupError
					switch {
					case errors.As(err, &cleanup):
						logf("%v", err) // site supprimé, nettoyage incomplet (G-202)
					case err != nil:
						return nil, err
					}
					d.audit(ctx, c, "SITE_DELETE", map[string]any{"site": st.DomainName, "type": st.Type})
					logf("site supprimé")
					return map[string]string{"domainName": st.DomainName}, nil
				})
			}},
	)
}

// siteDetail construit la fiche complète d'un site.
func (d *Deps) siteDetail(ctx context.Context, domain string) (*SiteDetail, error) {
	st, err := d.loadSite(ctx, domain)
	if err != nil {
		return nil, err
	}
	repo := site.Repo{DB: d.PanelDB}
	out := &SiteDetail{
		SiteSummary:   SiteSummary{DomainName: st.DomainName, Type: st.Type, User: st.User, Application: st.Application},
		RootDirectory: st.RootDirectory, VarnishCache: st.VarnishCache, CloudflareOnly: st.CloudflareOnly,
		ReverseProxyURL: st.ReverseProxyURL, Databases: []string{}, Suspended: st.Suspended,
	}
	if out.CreatedAt, err = repo.CreatedAt(ctx, st.ID); err != nil {
		return nil, err
	}
	switch st.Type {
	case site.TypePHP:
		if p, err := repo.PHPSettingsOf(ctx, st.ID); err != nil {
			return nil, err
		} else if p != nil {
			out.PHPVersion = p.PHPVersion
		}
	case site.TypeNodejs, site.TypePython:
		get := repo.NodejsSettingsOf
		if st.Type == site.TypePython {
			get = repo.PythonSettingsOf
		}
		if a, err := get(ctx, st.ID); err != nil {
			return nil, err
		} else if a != nil {
			out.AppVersion, out.AppPort, out.AppListen = a.Version, a.Port, sitecreate.ListenPort
			if a.Socket {
				out.AppListen, out.AppSocket = sitecreate.ListenSocket, site.AppSocketPath(st.User)
			}
		}
	}
	if st.CertificateID.Valid {
		certs, err := repo.Certificates(ctx, st.ID)
		if err != nil {
			return nil, err
		}
		for _, ct := range certs {
			if ct.ID == st.CertificateID.Int64 {
				out.Certificate = &SiteCertificate{UID: ct.UID, Type: certificateType(ct.Type), ExpiresAt: ct.ExpiresAt, Domains: ct.Domains()}
			}
		}
	}
	if out.Databases, err = databases.SiteDatabaseNames(ctx, d.PanelDB, st.ID); err != nil {
		return nil, err
	}
	if out.Domains, err = d.siteDomains(ctx, st); err != nil {
		return nil, err
	}
	return out, nil
}

// setSuspended : POST /sites/{site}/suspend et /reactivate (G-412).
func (d *Deps) setSuspended(c *api.Ctx, suspend bool) (any, error) {
	ctx := c.R.Context()
	st, err := d.loadSite(ctx, c.Param("site"))
	if err != nil {
		return nil, err
	}
	var changed bool
	event := "SITE_SUSPENDED"
	if suspend {
		changed, err = d.Services.Ops.Suspend(ctx, st, c.Actor)
	} else {
		event = "SITE_REACTIVATED"
		changed, err = d.Services.Ops.Reactivate(ctx, st)
	}
	data := map[string]any{"site": st.DomainName, "siteId": st.ID}
	switch {
	case err != nil:
		data["result"], data["error"] = "failed", err.Error()
		d.audit(ctx, c, event, data)
		return nil, err
	case !changed && suspend:
		c.Message = "site déjà suspendu"
	case !changed:
		c.Message = "site déjà actif"
	case suspend:
		data["result"] = "ok"
		d.audit(ctx, c, event, data)
		c.Message = "site suspendu"
	default:
		data["result"] = "ok"
		d.audit(ctx, c, event, data)
		c.Message = "site réactivé"
	}
	return d.siteDetail(ctx, st.DomainName)
}
