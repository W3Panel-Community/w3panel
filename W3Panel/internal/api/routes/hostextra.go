package routes

import (
	"context"
	"encoding/json"
	"slices"
	"sort"
	"strconv"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/api"
	"w3panel/internal/api/apikey"
	"w3panel/internal/notify"
	"w3panel/internal/phpversions"
	"w3panel/internal/site"
	"w3panel/internal/sitecreate"
)

// Types de sites, événements et alertes du serveur (docs/doc_api.md ; G-167).

// --- Types de sites ------------------------------------------------------------------------

// PortRange : bornes d'un port.
type PortRange struct {
	Min int `json:"min"`
	Max int `json:"max"`
}

// SiteType : type de site que POST /sites accepte sur ce serveur, et ce qu'il demande.
type SiteType struct {
	Type            string            `json:"type" enum:"php,nodejs,python,static,reverse-proxy"`
	Fields          map[string]string `json:"fields" doc:"champs de POST /sites pour ce type : required ou optional"`
	PHPVersions     []string          `json:"phpVersions,omitempty" doc:"php : versions acceptées (installées et proposées dans le panneau), de la plus récente à la plus ancienne"`
	VhostTemplates  string            `json:"vhostTemplates,omitempty" doc:"php : adresse de la liste des modèles de vhost (champ vhostTemplate)"`
	Versions        []string          `json:"versions,omitempty" doc:"nodejs, python : versions acceptées, de la plus récente à la plus ancienne"`
	AppListen       []string          `json:"appListen,omitempty" doc:"nodejs, python : modes d'écoute, le premier par défaut (G-214)"`
	AppPort         *PortRange        `json:"appPort,omitempty" doc:"nodejs, python : port de l'application en mode port, qui doit être libre"`
	ReverseProxyURL string            `json:"reverseProxyUrl,omitempty" doc:"reverse-proxy : forme de l'adresse de destination"`
}

// siteTypeOrder : ordre de la liste des types.
var siteTypeOrder = []string{site.TypePHP, site.TypeNodejs, site.TypePython, site.TypeStatic, site.TypeReverseProxy}

// siteTypeList décrit les types de sites de ce serveur.
func (d *Deps) siteTypeList(ctx context.Context) ([]SiteType, error) {
	out := []SiteType{}
	for _, t := range siteTypeOrder {
		st := SiteType{Type: t, Fields: map[string]string{"domainName": "required", "siteUser": "required"}}
		for _, f := range siteTypes[t] {
			st.Fields[f] = "required"
			if f == "appListen" || f == "appPort" {
				st.Fields[f] = "optional" // socket par défaut ; appPort en mode port (G-214)
			}
		}
		switch t {
		case site.TypePHP:
			offered, err := phpversions.Offered(ctx, d.PanelDB, d.Services.Ops.PHPRoot)
			if err != nil {
				return nil, err
			}
			st.PHPVersions, st.VhostTemplates = append([]string{}, offered...), api.Prefix+"/host/vhost-templates"
		case site.TypeNodejs:
			st.Versions = []string{}
			for _, v := range site.NodejsVersions {
				st.Versions = append(st.Versions, v[0])
			}
			st.AppPort, st.AppListen = &PortRange{Min: 1, Max: 65535}, []string{sitecreate.ListenSocket, sitecreate.ListenPort}
		case site.TypePython:
			st.Versions = append([]string{}, site.PythonVersions(d.Services.Sites.BinDir)...)
			st.AppPort, st.AppListen = &PortRange{Min: 1, Max: 65535}, []string{sitecreate.ListenSocket, sitecreate.ListenPort}
		case site.TypeReverseProxy:
			st.ReverseProxyURL = "http://hôte[:port][/chemin] ou https://hôte[:port][/chemin]"
		}
		out = append(out, st)
	}
	return out, nil
}

// --- Événements ----------------------------------------------------------------------------

// Event : événement du journal d'audit du panneau (source panel) ou requête authentifiée du
// journal de l'API (source api).
type Event struct {
	Source    string    `json:"source" enum:"panel,api"`
	ID        int64     `json:"id" doc:"identifiant dans sa source"`
	CreatedAt time.Time `json:"createdAt"`
	IP        string    `json:"ip,omitempty"`
	// Source panel.
	UserName  string `json:"userName,omitempty" doc:"panel : auteur (une clé d'API apparaît sous api:<clé>, ou api:<clé>@<utilisateur>)"`
	Name      string `json:"name,omitempty" doc:"panel : nom de l'événement (SITE_DELETE, LOGIN…)"`
	Data      any    `json:"data,omitempty" doc:"panel : données de l'événement"`
	UserAgent string `json:"userAgent,omitempty"`
	// Source api.
	KeyName    string `json:"keyName,omitempty" doc:"api : clé utilisée"`
	Method     string `json:"method,omitempty"`
	Path       string `json:"path,omitempty" doc:"api : chemin, sans la chaîne de requête"`
	Status     int    `json:"status,omitempty"`
	DurationMs *int64 `json:"durationMs,omitempty"`
	RequestID  string `json:"requestId,omitempty"`
}

// maxEvents : événements lus au plus par source et par appel (les plus récents de la période).
const maxEvents = 1000

// eventTime lit une borne de période (RFC 3339) ; def si le paramètre est absent.
func eventTime(c *api.Ctx, name string, def time.Time) (time.Time, *api.Error) {
	v := c.R.URL.Query().Get(name)
	if v == "" {
		return def, nil
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return def, api.InvalidParam(name, "date RFC 3339 attendue, par exemple 2026-11-21T10:00:00Z")
	}
	return t.UTC(), nil
}

// --- Alertes -------------------------------------------------------------------------------

// Notification : alerte du panneau (cloche de l'administration).
type Notification struct {
	ID        int64     `json:"id"`
	CreatedAt time.Time `json:"createdAt"`
	Severity  string    `json:"severity" enum:"info,warning,critical"`
	Subject   string    `json:"subject"`
	Message   string    `json:"message"`
	URL       string    `json:"url,omitempty"`
	Read      bool      `json:"read"`
}

// NotificationPatch : PATCH /host/notifications/{notification}.
type NotificationPatch struct {
	Read *bool `json:"read" doc:"true : lue ; false : non lue"`
}

// severityNames : gravité enregistrée → nom de l'API.
var severityNames = map[int]string{notify.SeverityInfo: "info", notify.SeverityWarning: "warning", notify.SeverityCritical: "critical"}

// notificationView : alerte en objet de l'API (gravité inconnue : info).
func notificationView(n notify.Notification) Notification {
	sev, ok := severityNames[n.Severity]
	if !ok {
		sev = "info"
	}
	return Notification{ID: n.ID, CreatedAt: n.Time, Severity: sev, Subject: n.Subject, Message: n.Message, URL: n.URL, Read: n.Read}
}

// registerHostExtra déclare les routes des types de sites, des événements et des alertes.
func registerHostExtra(s *api.Server, d *Deps) {
	const tag = "Serveur"
	s.Add(
		api.Route{Method: "GET", Path: "/host/site-types", Paginated: true, Access: api.AccessManager, Tag: tag, Summary: "Types de sites de ce serveur", Scope: apikey.ScopeSitesRead, Response: []SiteType{},
			Description: "Ce que POST /sites accepte ici, type par type : champs, versions, port. Ouvert aux gestionnaires de sites.",
			Handle:      func(c *api.Ctx) (any, error) { return d.siteTypeList(c.R.Context()) }},
		api.Route{Method: "GET", Path: "/host/site-types/{type}", Access: api.AccessManager, Tag: tag, Summary: "Un type de site", Scope: apikey.ScopeSitesRead, Response: SiteType{},
			Errors: []string{"SITE_TYPE_NOT_FOUND"},
			Handle: func(c *api.Ctx) (any, error) {
				list, err := d.siteTypeList(c.R.Context())
				if err != nil {
					return nil, err
				}
				for _, t := range list {
					if t.Type == c.Param("type") {
						return t, nil
					}
				}
				return nil, api.NotFound("SITE_TYPE_NOT_FOUND", "type de site inconnu : "+c.Param("type"))
			}},
		api.Route{Method: "GET", Path: "/host/events", Paginated: true, Tag: tag, Summary: "Journal d'audit", Scope: apikey.ScopeEventsRead, Response: []Event{},
			Description: "Événements de la page Événements du panneau (`source=panel`, défaut), requêtes authentifiées de l'API (`source=api`), ou les deux " +
				"mêlés (`source=all`), du plus récent au plus ancien. Au plus 1000 par source et par appel : resserrer la période pour aller plus loin. " +
				"Portée à part : ce journal montre les adresses IP et l'activité de chacun.",
			Query: []api.Param{{Name: "from", Description: "début de la période, RFC 3339 (défaut : 12 heures avant to)"},
				{Name: "to", Description: "fin de la période, RFC 3339 (défaut : maintenant)"},
				{Name: "source", Description: "panel (défaut), api ou all"},
				{Name: "user", Description: "source panel : auteur exact ; source api : nom de la clé"},
				{Name: "name", Description: "source panel : nom de l'événement"}},
			Errors: []string{"INVALID_PARAMETER"},
			Handle: func(c *api.Ctx) (any, error) {
				ctx := c.R.Context()
				q := c.R.URL.Query()
				source := q.Get("source")
				if source == "" {
					source = "panel"
				}
				if !slices.Contains([]string{"panel", "api", "all"}, source) {
					return nil, api.InvalidParam("source", "une valeur parmi : panel, api, all")
				}
				to, verr := eventTime(c, "to", d.Now().UTC())
				if verr != nil {
					return nil, verr
				}
				from, verr := eventTime(c, "from", to.Add(-12*time.Hour))
				if verr != nil {
					return nil, verr
				}
				if from.After(to) {
					return nil, api.InvalidParam("from", "le début de la période doit précéder sa fin")
				}
				out := []Event{}
				if source != "api" {
					list, err := account.Events(ctx, d.PanelDB, account.EventFilter{From: from, To: to, UserName: q.Get("user"), Name: q.Get("name"), Limit: maxEvents})
					if err != nil {
						return nil, err
					}
					for _, e := range list {
						ev := Event{Source: "panel", ID: e.ID, CreatedAt: e.Time, IP: e.IP, UserName: e.UserName, Name: e.Name, UserAgent: e.UserAgent}
						if e.Data != "" {
							var data any
							if json.Unmarshal([]byte(e.Data), &data) == nil {
								ev.Data = data
							}
						}
						out = append(out, ev)
					}
				}
				// Journal de l'API : ni corps ni chaîne de requête n'y sont gardés. Un filtre par nom
				// d'événement ne le concerne pas : il n'y ajoute rien.
				if source != "panel" && d.APIDB != nil && q.Get("name") == "" {
					list, err := api.AuditEntries(ctx, d.APIDB, from, to, q.Get("user"), maxEvents)
					if err != nil {
						return nil, err
					}
					for _, e := range list {
						ms := e.DurationMs
						out = append(out, Event{Source: "api", ID: e.ID, CreatedAt: e.Time, IP: e.IP, KeyName: e.KeyName, Method: e.Method, Path: e.Path,
							Status: e.Status, DurationMs: &ms, RequestID: e.RequestID})
					}
				}
				sort.SliceStable(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
				return out, nil
			}},
		api.Route{Method: "GET", Path: "/host/notifications", Paginated: true, Tag: tag, Summary: "Alertes du panneau", Scope: apikey.ScopeHostRead, Response: []Notification{},
			Description: "Alertes de l'administration (certificat non renouvelé, mise à jour en échec, disque…), de la plus récente à la plus ancienne ; les 1000 dernières au plus.",
			Query: []api.Param{{Name: "read", Description: "true : lues seulement ; false : non lues seulement"},
				{Name: "severity", Description: "une ou plusieurs gravités : info, warning, critical"}},
			Errors: []string{"INVALID_FILTER"},
			Handle: func(c *api.Ctx) (any, error) {
				read, err := api.FilterValues(c.R, "read", "true", "false")
				if err != nil {
					return nil, err
				}
				severities, err := api.FilterValues(c.R, "severity", "info", "warning", "critical")
				if err != nil {
					return nil, err
				}
				list, err := notify.List(c.R.Context(), d.PanelDB)
				if err != nil {
					return nil, err
				}
				out := []Notification{}
				for _, n := range list {
					v := notificationView(n)
					if (read == nil || slices.Contains(read, strconv.FormatBool(v.Read))) && (severities == nil || slices.Contains(severities, v.Severity)) {
						out = append(out, v)
					}
				}
				return out, nil
			}},
		api.Route{Method: "PATCH", Path: "/host/notifications/{notification}", Tag: tag, Summary: "Marquer une alerte lue ou non lue", Scope: apikey.ScopeHostWrite,
			Description: "Une alerte lue ne bloque plus l'arrivée d'une nouvelle alerte de même sujet.",
			Request:     NotificationPatch{}, Response: Notification{}, Errors: []string{"NOTIFICATION_NOT_FOUND", "VALIDATION_FAILED"},
			Handle: func(c *api.Ctx) (any, error) {
				var in NotificationPatch
				if err := c.Decode(&in); err != nil {
					return nil, err
				}
				notFound := api.NotFound("NOTIFICATION_NOT_FOUND", "alerte inconnue : "+c.Param("notification"))
				id, err := strconv.ParseInt(c.Param("notification"), 10, 64)
				if err != nil || id < 1 || strconv.FormatInt(id, 10) != c.Param("notification") {
					return nil, notFound
				}
				if in.Read == nil {
					return nil, api.Unprocessable("VALIDATION_FAILED", "données refusées", map[string][]string{"read": {"true ou false attendu"}})
				}
				n, err := notify.SetRead(c.R.Context(), d.PanelDB, id, *in.Read, d.Now())
				if err != nil {
					return nil, err
				}
				if n == nil {
					return nil, notFound
				}
				return notificationView(*n), nil
			}},
	)
}
