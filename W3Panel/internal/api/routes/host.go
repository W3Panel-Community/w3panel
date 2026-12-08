package routes

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/api"
	"w3panel/internal/api/apikey"
	"w3panel/internal/dashboard"
	"w3panel/internal/hostadmin"
	"w3panel/internal/instance"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

// Serveur (docs/doc_api.md ; G-163) : /host, ressource unique sans identifiant, réunit ce
// qui n'appartient ni à un site, ni à une base, ni à un utilisateur. Portées host:read et
// host:write ; réservé aux administrateurs, sauf la lecture des versions de PHP et des modèles
// de vhost.

// HostFeatures : fonctions actives de l'installation.
type HostFeatures struct {
	Adminer      bool `json:"adminer"`
	HTTP3        bool `json:"http3"`
	VersionCheck bool `json:"versionCheck" doc:"recherche des nouvelles versions de W3Panel"`
	RemoteBackup bool `json:"remoteBackup" doc:"sauvegarde distante configurée"`
}

// HostInfo : GET /host/info (version, système, état de la base, fonctions actives).
type HostInfo struct {
	Hostname       string       `json:"hostname"`
	OSName         string       `json:"osName"`
	OSVersion      string       `json:"osVersion"`
	Cores          int          `json:"cores"`
	MemoryBytes    int64        `json:"memoryBytes"`
	IPv4           string       `json:"ipv4"`
	CloudProvider  string       `json:"cloudProvider" doc:"hébergeur réglé dans le panneau (vide si non réglé)"`
	W3PanelVersion string       `json:"w3panelVersion" doc:"version du paquet w3panel"`
	Database       string       `json:"database" enum:"ok,error" doc:"base du panneau joignable"`
	Schema         string       `json:"schema" enum:"ok,pending,error" doc:"migrations du panneau appliquées"`
	Features       HostFeatures `json:"features"`
	APIScopes      []string     `json:"apiScopes" doc:"portées connues des clés d'API"`
}

// Health : santé du service, réponse courte pour la surveillance.
type Health struct {
	Status string            `json:"status" enum:"ok,degraded"`
	Checks map[string]string `json:"checks" doc:"database (base du panneau) et nginx : ok ou error"`
}

// Service : service de la machine.
type Service struct {
	Name    string   `json:"name" doc:"nom de l'unité systemd, identifiant du service dans les chemins (nginx, php8.4-fpm…)"`
	Label   string   `json:"label" doc:"nom affiché dans le panneau"`
	Unit    string   `json:"unit"`
	Running bool     `json:"running"`
	Actions []string `json:"actions" doc:"actions permises : restart, et reload pour nginx et PHP-FPM"`
}

// ServiceActionDone : action faite sur un service.
type ServiceActionDone struct {
	Name    string `json:"name"`
	Action  string `json:"action"`
	Running bool   `json:"running"`
}

// SystemLog : dernières lignes du journal systemd d'un service.
type SystemLog struct {
	Unit      string   `json:"unit"`
	Lines     []string `json:"lines" doc:"format short-iso de journalctl, de la plus ancienne à la plus récente"`
	Truncated bool     `json:"truncated" doc:"sortie coupée à 1 Mio"`
}

// Metrics : dernières mesures (w3paneld) et séries du tableau de bord.
type Metrics struct {
	MeasuredAt *time.Time         `json:"measuredAt,omitempty" doc:"minute de la dernière mesure (UTC)"`
	CPU        *int64             `json:"cpu,omitempty" doc:"%"`
	Memory     *int64             `json:"memory,omitempty" doc:"%"`
	Disks      map[string]int64   `json:"disks" doc:"% occupé par disque"`
	Load       map[string]float64 `json:"load" doc:"charge moyenne 1, 5 et 15 minutes"`
	Series     MetricsSeries      `json:"series"`
}

// MetricsSeries : moyennes par tranche (mêmes calculs que le tableau de bord).
type MetricsSeries struct {
	Categories []string             `json:"categories" doc:"fins de tranche, UTC (HH:MM)"`
	CPU        []int64              `json:"cpu"`
	Memory     []int64              `json:"memory"`
	Disk       map[string][]int64   `json:"disk"`
	Load       map[string][]float64 `json:"load"`
}

// HostSecurity : protections du panneau.
type HostSecurity struct {
	BasicAuth     bool     `json:"basicAuth" doc:"authentification HTTP du panneau active"`
	FirewallRules int      `json:"firewallRules" doc:"règles UFW enregistrées dans le panneau"`
	Users         int      `json:"users"`
	UsersWithMFA  int      `json:"usersWithMfa"`
	APIAllowedIPs []string `json:"apiAllowedIps" doc:"liste globale d'adresses de l'API ; vide : toutes (chaque clé garde ses propres adresses)"`
}

// BasicAuthPatch : authentification HTTP du panneau.
type BasicAuthPatch struct {
	Enabled  bool   `json:"enabled"`
	UserName string `json:"userName,omitempty" doc:"pour l'activer"`
	Password string `json:"password,omitempty" doc:"pour l'activer"`
}

// HostSecurityPatch : PATCH /host/security.
type HostSecurityPatch struct {
	BasicAuth *BasicAuthPatch `json:"basicAuth,omitempty"`
}

// CloudflareIPs : plages de Cloudflare connues de nginx.
type CloudflareIPs struct {
	UpdatedAt *time.Time `json:"updatedAt,omitempty" doc:"dernière écriture de la liste ; absent : jamais téléchargée"`
	IPv4      int        `json:"ipv4"`
	IPv6      int        `json:"ipv6"`
	Ranges    []string   `json:"ranges"`
	Changed   *bool      `json:"changed,omitempty" doc:"PUT seulement : liste réécrite et nginx rechargé"`
}

// serviceView : service de la machine en objet de l'API.
func (d *Deps) serviceView(u hostadmin.Unit) Service {
	return Service{Name: u.ServiceName, Label: u.Name, Unit: u.ServiceName + ".service", Running: u.Running, Actions: d.Services.Host.Actions(u.ServiceName)}
}

// hostSecurity lit les protections du panneau.
func (d *Deps) hostSecurity(ctx context.Context) (*HostSecurity, error) {
	out := &HostSecurity{BasicAuth: d.Services.Host.BasicAuthEnabled(), APIAllowedIPs: append([]string{}, d.Cfg.API.AllowedIPs...)}
	rules, err := d.Services.Firewall.List(ctx)
	if err != nil {
		return nil, err
	}
	out.FirewallRules = len(rules)
	repo := account.Repo{DB: d.PanelDB}
	if out.Users, err = repo.Count(ctx); err != nil {
		return nil, err
	}
	if out.UsersWithMFA, err = repo.CountMFA(ctx); err != nil {
		return nil, err
	}
	return out, nil
}

// cloudflareIPs lit les plages de Cloudflare enregistrées.
func (d *Deps) cloudflareIPs() CloudflareIPs {
	out := CloudflareIPs{Ranges: []string{}}
	for _, p := range d.Services.Cloudflare.Ranges() {
		out.Ranges = append(out.Ranges, p.String())
		if p.Addr().Is4() {
			out.IPv4++
		} else {
			out.IPv6++
		}
	}
	if t := d.Services.Cloudflare.UpdatedAt(); !t.IsZero() {
		t = t.UTC().Truncate(time.Second)
		out.UpdatedAt = &t
	}
	return out
}

// registerHost déclare les routes du serveur : informations, santé, mesures, services,
// journaux, sécurité.
func registerHost(s *api.Server, d *Deps) {
	const tag = "Serveur"
	unknownService := func(name string) error {
		return api.NotFound("SERVICE_NOT_FOUND", "service inconnu ou non permis : "+name)
	}
	s.Add(
		api.Route{Method: "GET", Path: "/host/info", Tag: tag, Summary: "Informations du serveur", Scope: apikey.ScopeHostRead, Response: HostInfo{},
			Description: "Version de W3Panel, système, état de la base du panneau et fonctions actives. Pour la surveillance, préférer GET /host/health.",
			Handle: func(c *api.Ctx) (any, error) {
				ctx := c.R.Context()
				out := HostInfo{W3PanelVersion: d.Version, Database: "ok", Schema: "ok", APIScopes: apikey.AllScopes(),
					Features: HostFeatures{Adminer: d.Cfg.App.AdminerSocket != "", HTTP3: d.Cfg.App.HTTP3, VersionCheck: d.Cfg.App.VersionCheckURL != ""}}
				// Base du panneau perdue : le reste est rendu quand même, sans ce qui s'y lit.
				dbOK := (store.Probe{DB: d.PanelDB}).Check(ctx) == nil
				config := func(ctx context.Context, key string) (string, error) {
					if !dbOK {
						return "", nil
					}
					return store.ConfigValue(ctx, d.PanelDB, key)
				}
				info, err := instance.Prober{Config: config}.Probe(ctx)
				if err != nil {
					return nil, err
				}
				out.Hostname, out.OSName, out.OSVersion, out.Cores, out.MemoryBytes, out.IPv4, out.CloudProvider =
					info.Hostname, info.OSName, info.OSVersion, info.Cores, info.MemoryBytes, info.IPv4, info.CloudProvider
				if !dbOK {
					out.Database, out.Schema = "error", "error"
					return out, nil
				}
				pending, err := store.Pending(ctx, d.PanelDB)
				switch {
				case err != nil:
					out.Schema = "error"
				case len(pending) > 0:
					out.Schema = "pending"
				}
				st, err := d.Services.RemoteBackup.Load(ctx)
				if err != nil {
					return nil, err
				}
				out.Features.RemoteBackup = st != nil
				return out, nil
			}},
		api.Route{Method: "GET", Path: "/host/health", Tag: tag, Summary: "Santé du serveur (surveillance)", Scope: apikey.ScopeHostRead, Response: Health{}, Alt: []api.Alt{{Status: 503, Response: Health{}, Description: "serveur dégradé (`degraded`)"}},
			Description: "Réponse courte : base du panneau joignable et nginx actif. `degraded` et code 503 si l'un des deux manque.",
			Handle: func(c *api.Ctx) (any, error) {
				ctx := c.R.Context()
				h := Health{Status: "ok", Checks: map[string]string{"database": "ok", "nginx": "ok"}}
				if err := (store.Probe{DB: d.PanelDB}).Check(ctx); err != nil {
					d.Log.Warn("api : base du panneau injoignable", "erreur", err)
					h.Checks["database"] = "error"
				}
				if u, _ := d.Services.Host.UnitStatus(ctx, "nginx"); !u.Running {
					h.Checks["nginx"] = "error"
				}
				if h.Checks["database"] != "ok" || h.Checks["nginx"] != "ok" {
					h.Status = "degraded"
					c.Status = 503
				}
				return h, nil
			}},
		api.Route{Method: "GET", Path: "/host/metrics", Tag: tag, Summary: "Mesures du serveur", Scope: apikey.ScopeHostRead, Response: Metrics{},
			Description: "Dernière mesure de w3paneld et séries du tableau de bord.",
			Query:       []api.Param{{Name: "timeRange", Description: "1 : 30 min, 2 : 1 h, 3 : 3 h, 4 : 6 h, 5 : 12 h (défaut 1)"}},
			Handle:      func(c *api.Ctx) (any, error) { return d.metrics(c) }},
		api.Route{Method: "GET", Path: "/host/services", Paginated: true, Tag: tag, Summary: "Services du serveur", Scope: apikey.ScopeHostRead, Response: []Service{},
			Description: "Liste fermée du panneau : nginx, MariaDB, ProFTPD, Redis, PHP-FPM des versions installées, PostgreSQL s'il est installé.",
			Handle: func(c *api.Ctx) (any, error) {
				out := []Service{}
				for _, u := range d.Services.Host.Status(c.R.Context()) {
					out = append(out, d.serviceView(u))
				}
				return out, nil
			}},
		api.Route{Method: "GET", Path: "/host/services/{service}", Tag: tag, Summary: "Un service du serveur", Scope: apikey.ScopeHostRead, Response: Service{}, Errors: []string{"SERVICE_NOT_FOUND"},
			Handle: func(c *api.Ctx) (any, error) {
				u, ok := d.Services.Host.UnitStatus(c.R.Context(), c.Param("service"))
				if !ok {
					return nil, unknownService(c.Param("service"))
				}
				return d.serviceView(u), nil
			}},
		api.Route{Method: "POST", Path: "/host/services/{service}/actions", Tag: tag, Summary: "Agir sur un service (redémarrer, recharger)", Scope: apikey.ScopeHostWrite,
			Description: "`restart` : redémarrage, attendu. `reload` : relecture de la configuration sans coupure, pour nginx et PHP-FPM seulement (422 pour un autre service). " +
				"Les actions permises sont dans la fiche du service.",
			Request: ServiceActionInput{}, Response: ServiceActionDone{}, Errors: []string{"SERVICE_NOT_FOUND", "UNKNOWN_ACTION", "ACTION_NOT_SUPPORTED"},
			Handle: func(c *api.Ctx) (any, error) {
				var in ServiceActionInput
				if err := c.Decode(&in); err != nil {
					return nil, err
				}
				ctx := c.R.Context()
				name := c.Param("service")
				var known bool
				var err error
				switch in.Action {
				case "restart":
					known, err = d.Services.Host.RestartService(ctx, name)
				case "reload":
					known, err = d.Services.Host.ReloadService(ctx, name)
				default:
					return nil, api.UnknownAction(in.Action, "restart", "reload")
				}
				switch {
				case errors.Is(err, hostadmin.ErrReloadUnsupported):
					return nil, api.Unprocessable("ACTION_NOT_SUPPORTED", "ce service ne se recharge pas : le redémarrer", map[string][]string{"action": {"restart seulement pour ce service"}})
				case !known && err == nil:
					return nil, unknownService(name)
				case err != nil:
					return nil, err
				}
				event := hostadmin.EventServiceRestart
				if in.Action == "reload" {
					event = "SERVICE_RELOAD"
				}
				d.audit(ctx, c, event, map[string]any{"service": name})
				u, _ := d.Services.Host.UnitStatus(ctx, name)
				return ServiceActionDone{Name: name, Action: in.Action, Running: u.Running}, nil
			}},
		api.Route{Method: "GET", Path: "/host/logs", Paginated: true, Tag: tag, Summary: "Services dont le journal est lisible", Scope: apikey.ScopeHostRead, Response: []string{},
			Description: "Liste fermée : services de W3Panel, puis ceux de GET /host/services.",
			Handle:      func(c *api.Ctx) (any, error) { return d.Services.Host.LogUnits(), nil }},
		api.Route{Method: "GET", Path: "/host/logs/{unit}", Tag: tag, Summary: "Journal d'un service", Scope: apikey.ScopeHostRead, Response: SystemLog{},
			Description: "Dernières lignes du journal systemd (`journalctl`, via `w3panel-journal`) d'un service de GET /host/logs.",
			Query:       []api.Param{{Name: "lines", Description: "nombre de lignes, 1 à 1000 (défaut 100)"}},
			Errors:      []string{"SERVICE_NOT_FOUND", "INVALID_PARAMETER"},
			Handle: func(c *api.Ctx) (any, error) {
				lines := 100
				if v := c.R.URL.Query().Get("lines"); v != "" {
					n, err := strconv.Atoi(v)
					if err != nil || n < 1 || n > system.JournalMaxLines {
						return nil, api.InvalidParam("lines", "entier de 1 à 1000")
					}
					lines = n
				}
				out, truncated, ok, err := d.Services.Host.Journal(c.R.Context(), c.Param("unit"), lines)
				if !ok {
					return nil, api.NotFound("SERVICE_NOT_FOUND", "service inconnu ou non permis : "+c.Param("unit"))
				}
				if err != nil {
					return nil, err
				}
				return SystemLog{Unit: c.Param("unit"), Lines: out, Truncated: truncated}, nil
			}},
		api.Route{Method: "GET", Path: "/host/security", Tag: tag, Summary: "Protections du panneau", Scope: apikey.ScopeHostRead, Response: HostSecurity{},
			Handle: func(c *api.Ctx) (any, error) { return d.hostSecurity(c.R.Context()) }},
		api.Route{Method: "PATCH", Path: "/host/security", Tag: tag, Summary: "Authentification HTTP du panneau", Scope: apikey.ScopeHostWrite,
			Description: "`basicAuth.enabled` : active (avec `userName` et `password`) ou retire l'authentification HTTP posée devant le panneau " +
				"(équivalent de `wpanelctl wpanel:enable:basic-auth` et `wpanel:disable:basic-auth`). Rend l'objet de GET.",
			Request: HostSecurityPatch{}, Response: HostSecurity{}, Errors: []string{"VALIDATION_FAILED"},
			Handle: func(c *api.Ctx) (any, error) {
				var in HostSecurityPatch
				if err := c.Decode(&in); err != nil {
					return nil, err
				}
				ctx := c.R.Context()
				if in.BasicAuth == nil {
					return nil, api.Unprocessable("VALIDATION_FAILED", "données refusées", map[string][]string{"basicAuth": {"objet attendu : enabled, et userName et password pour l'activer"}})
				}
				user, pass := strings.TrimSpace(in.BasicAuth.UserName), strings.TrimSpace(in.BasicAuth.Password)
				if in.BasicAuth.Enabled {
					if v := hostadmin.ValidateBasicAuth(user, pass); len(v) > 0 {
						return nil, violations("VALIDATION_FAILED", v, map[string]string{"userName": "basicAuth.userName", "password": "basicAuth.password"})
					}
					if err := d.Services.Host.EnableBasicAuth(ctx, user, pass); err != nil {
						return nil, err
					}
					d.audit(ctx, c, "ADMIN_BASIC_AUTH_ENABLE", map[string]any{"userName": user})
					c.Message = "authentification HTTP activée"
				} else {
					if user != "" || pass != "" {
						return nil, api.Unprocessable("VALIDATION_FAILED", "données refusées", map[string][]string{"basicAuth": {"userName et password sans objet pour la retirer"}})
					}
					if err := d.Services.Host.DisableBasicAuth(ctx); err != nil {
						return nil, err
					}
					d.audit(ctx, c, "ADMIN_BASIC_AUTH_DISABLE", map[string]any{})
					c.Message = "authentification HTTP retirée"
				}
				return d.hostSecurity(ctx)
			}},
		api.Route{Method: "GET", Path: "/host/security/cloudflare-ips", Tag: tag, Summary: "Plages de Cloudflare enregistrées", Scope: apikey.ScopeHostRead, Response: CloudflareIPs{},
			Description: "Plages connues de nginx (adresse réelle des visiteurs, sites réservés à Cloudflare, pare-feu réseau).",
			Handle:      func(c *api.Ctx) (any, error) { return d.cloudflareIPs(), nil }},
		// Action sans représentation à remplacer : POST …/actions comme les autres (AX-41), au lieu
		// d'un PUT sans corps.
		api.Route{Method: "POST", Path: "/host/security/cloudflare-ips/actions", Tag: tag, Summary: "Mettre à jour les plages depuis Cloudflare", Scope: apikey.ScopeHostWrite,
			Description: "`refresh` : équivalent de `wpanelctl cloudflare:update:ips` : remplace la liste par celle que publie Cloudflare (TLS vérifié), tout ou rien ; " +
				"la liste est réécrite, nginx contrôlé (anciens fichiers remis s'il la refuse) puis rechargé.",
			Request: CloudflareIPsActionInput{}, Response: CloudflareIPs{}, Errors: []string{"UNKNOWN_ACTION"},
			Handle: func(c *api.Ctx) (any, error) {
				var in CloudflareIPsActionInput
				if err := c.Decode(&in); err != nil {
					return nil, err
				}
				if in.Action != "refresh" {
					return nil, api.UnknownAction(in.Action, "refresh")
				}
				changed, err := d.Services.Cloudflare.Update(c.R.Context())
				if err != nil {
					return nil, err
				}
				out := d.cloudflareIPs()
				out.Changed = &changed
				d.audit(c.R.Context(), c, "API_CLOUDFLARE_IPS_UPDATE", map[string]any{"changed": changed, "ipv4": out.IPv4, "ipv6": out.IPv6})
				return out, nil
			}},
	)
}

// metrics lit les dernières mesures du serveur (processeur, mémoire, disques / et /home,
// charge) et les séries du tableau de bord pour la période timeRange.
func (d *Deps) metrics(c *api.Ctx) (*Metrics, error) {
	ctx := c.R.Context()
	out := &Metrics{Disks: map[string]int64{}, Load: map[string]float64{}}
	latest, err := dashboard.LoadLatest(ctx, d.PanelDB)
	if err != nil {
		return nil, err
	}
	if latest != nil {
		out.MeasuredAt, out.CPU, out.Memory, out.Disks = &latest.At, latest.CPU, latest.Memory, latest.Disks
		for p, v := range latest.Load {
			out.Load[strconv.Itoa(p)] = v
		}
	}
	tr, err := timeRangeParam(c)
	if err != nil {
		return nil, err
	}
	w := dashboard.NewWindow(tr, d.Now().UTC())
	series, err := dashboard.Load(ctx, d.PanelDB, w)
	if err != nil {
		return nil, err
	}
	out.Series = MetricsSeries{Categories: w.Categories(time.UTC), CPU: series.CPU, Memory: series.Memory, Disk: series.Disk, Load: map[string][]float64{}}
	for p, v := range series.Load {
		out.Series.Load[strconv.Itoa(p)] = v
	}
	return out, nil
}
