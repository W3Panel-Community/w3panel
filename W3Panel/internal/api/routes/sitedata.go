package routes

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/api"
	"w3panel/internal/api/apikey"
	"w3panel/internal/cronjobs"
	"w3panel/internal/dashboard"
	"w3panel/internal/site"
	"w3panel/internal/sitelogs"
	"w3panel/internal/sitemetrics"
	"w3panel/internal/system"
)

// Tâches cron, mesures et journaux d'un site (docs/doc_api.md ; G-165) : sous-ressources
// de /sites/{site}, avec les cas d'usage et les règles de la page du site dans le panneau.

// --- Tâches cron ---------------------------------------------------------------------------

// CronJob : tâche cron d'un site, lancée sous le compte du site.
type CronJob struct {
	ID       int64  `json:"id"`
	Schedule string `json:"schedule" doc:"cinq champs de cron : minute heure jour mois jour-de-semaine"`
	Command  string `json:"command"`
}

// NewCronJob : POST /sites/{site}/cron-jobs.
type NewCronJob struct {
	Schedule string `json:"schedule" doc:"cinq champs de cron, par exemple 0 3 * * *"`
	Command  string `json:"command" doc:"255 caractères au plus, sur une ligne"`
}

// CronJobPatch : PATCH /sites/{site}/cron-jobs/{cronJob} ; champs absents inchangés.
type CronJobPatch struct {
	Schedule *string `json:"schedule,omitempty"`
	Command  *string `json:"command,omitempty"`
}

// cronJobView : tâche cron en objet de l'API.
func cronJobView(j cronjobs.Job) CronJob {
	return CronJob{ID: j.ID, Schedule: strings.Join([]string{j.Minute, j.Hour, j.Day, j.Month, j.Weekday}, " "), Command: j.Command}
}

// setSchedule pose les cinq champs de la planification ; 422 s'il n'y en a pas cinq.
func setSchedule(j *cronjobs.Job, schedule string) *api.Error {
	f := strings.Fields(schedule)
	if len(f) != 5 {
		return api.Unprocessable("VALIDATION_FAILED", "données refusées", map[string][]string{"schedule": {"cinq champs attendus : minute heure jour mois jour-de-semaine"}})
	}
	j.Minute, j.Hour, j.Day, j.Month, j.Weekday = f[0], f[1], f[2], f[3], f[4]
	return nil
}

// cronViolations : violations du service (un champ par partie de la planification) rapportées
// aux champs de l'API : schedule, avec le nom de la partie refusée, et command.
func cronViolations(v cronjobs.Violations) *api.Error {
	out := map[string][]string{}
	for _, f := range cronjobs.Fields {
		for _, m := range v[f] {
			out["schedule"] = append(out["schedule"], f+" : "+m)
		}
	}
	if msgs := v["command"]; len(msgs) > 0 {
		out["command"] = msgs
	}
	return api.Unprocessable("VALIDATION_FAILED", "données refusées par W3Panel", out)
}

// siteCronJob : site {site} et sa tâche cron {cronJob} ; 404 CRON_JOB_NOT_FOUND si elle
// n'existe pas, appartient à un autre site, ou si l'identifiant n'est pas un entier.
func (d *Deps) siteCronJob(c *api.Ctx) (*site.Site, *cronjobs.Job, error) {
	ctx := c.R.Context()
	st, err := d.loadSite(ctx, c.Param("site"))
	if err != nil {
		return nil, nil, err
	}
	notFound := api.NotFound("CRON_JOB_NOT_FOUND", "tâche cron inconnue pour ce site : "+c.Param("cronJob"))
	id, err := strconv.ParseInt(c.Param("cronJob"), 10, 64)
	if err != nil || id < 1 || strconv.FormatInt(id, 10) != c.Param("cronJob") {
		return nil, nil, notFound
	}
	j, err := d.Services.CronJobs.Get(ctx, st, id)
	if errors.Is(err, cronjobs.ErrNotFound) {
		return nil, nil, notFound
	}
	if err != nil {
		return nil, nil, err
	}
	return st, j, nil
}

// --- Mesures -------------------------------------------------------------------------------

// SiteMetrics : dernière mesure du disque d'un site et séries de sa page de mesures.
type SiteMetrics struct {
	DiskMeasuredAt *time.Time        `json:"diskMeasuredAt,omitempty" doc:"date de la dernière mesure du disque (une par jour) ; absente : jamais mesuré"`
	DiskBytes      *int64            `json:"diskBytes,omitempty" doc:"octets occupés par le dossier du site à cette date"`
	Series         SiteMetricsSeries `json:"series"`
}

// SiteMetricsSeries : une valeur par tranche (mêmes tranches que le tableau de bord).
type SiteMetricsSeries struct {
	Categories []string  `json:"categories" doc:"fins de tranche, UTC (HH:MM)"`
	CPU        []float64 `json:"cpu" doc:"moyenne de la tranche, en % de toute la machine"`
	MemoryMiB  []float64 `json:"memoryMib" doc:"moyenne de la tranche, en Mio"`
	DiskGiB    []float64 `json:"diskGib" doc:"dernière mesure connue à la fin de la tranche, en Gio (0 si aucune)"`
}

// --- Journaux ------------------------------------------------------------------------------

// SiteLog : dernières lignes d'un journal d'un site.
type SiteLog struct {
	Type  string   `json:"type" enum:"access,error,php"`
	File  string   `json:"file" doc:"fichier lu ; vide : aucun journal de ce type"`
	Files []string `json:"files" doc:"fichiers de ce type, journaux tournés compris (paramètre file)"`
	Lines []string `json:"lines" doc:"de la plus ancienne à la plus récente"`
}

// logTypes : type de journal de l'API → service du panneau, début du nom de ses fichiers
// (vide : tous les fichiers du service) et journal courant, lu par défaut.
var logTypes = map[string][3]string{"access": {"nginx", "access.log", "access.log"}, "error": {"nginx", "error.log", "error.log"}, "php": {"php", "", "error.log"}}

// maxLogLines : nombre de lignes le plus grand que rend GET /sites/{site}/logs.
var maxLogLines = sitelogs.LineChoices[len(sitelogs.LineChoices)-1]

// registerSiteData déclare les routes des tâches cron, des mesures et des journaux d'un site.
func registerSiteData(s *api.Server, d *Deps) {
	const cronTag = "Tâches cron"
	cronErrors := []string{"SITE_NOT_FOUND", "CRON_JOB_NOT_FOUND"}
	s.Add(
		api.Route{Method: "GET", Path: "/sites/{site}/cron-jobs", Access: api.AccessUser, Paginated: true, Tag: cronTag, Summary: "Tâches cron d'un site", Scope: apikey.ScopeSitesRead,
			Description: "Les plus récentes d'abord, dans l'ordre du fichier cron du site.",
			Response:    []CronJob{}, Errors: []string{"SITE_NOT_FOUND"},
			Handle: func(c *api.Ctx) (any, error) {
				ctx := c.R.Context()
				st, err := d.loadSite(ctx, c.Param("site"))
				if err != nil {
					return nil, err
				}
				list, err := d.Services.CronJobs.List(ctx, st)
				if err != nil {
					return nil, err
				}
				out := []CronJob{}
				for _, j := range list {
					out = append(out, cronJobView(j))
				}
				return out, nil
			}},
		api.Route{Method: "POST", Path: "/sites/{site}/cron-jobs", Access: api.AccessUser, Tag: cronTag, Summary: "Ajouter une tâche cron", Scope: apikey.ScopeSitesWrite,
			Description: "La commande est lancée par cron sous le compte du site. Mêmes contrôles que le panneau : cinq champs de planification, " +
				"commande sur une ligne, sans nom de compte réservé. Le fichier cron du site est réécrit.",
			Request: NewCronJob{}, Response: CronJob{}, Status: 201, Errors: []string{"SITE_NOT_FOUND", "VALIDATION_FAILED"},
			Handle: func(c *api.Ctx) (any, error) {
				var in NewCronJob
				if err := c.Decode(&in); err != nil {
					return nil, err
				}
				j := cronjobs.Job{Command: in.Command}
				if verr := setSchedule(&j, in.Schedule); verr != nil {
					return nil, verr
				}
				ctx := c.R.Context()
				st, err := d.loadSite(ctx, c.Param("site"))
				if err != nil {
					return nil, err
				}
				j, v, err := d.Services.CronJobs.Add(ctx, st, j)
				if err = d.cronFileErr(err); err != nil {
					return nil, err
				}
				if len(v) > 0 {
					return nil, cronViolations(v)
				}
				d.audit(ctx, c, "SITE_CRON_JOB_ADD", map[string]any{"site": st.DomainName, "crontabExpression": j.Line(st.User)})
				c.W.Header().Set("Location", api.Prefix+"/sites/"+st.DomainName+"/cron-jobs/"+strconv.FormatInt(j.ID, 10))
				return cronJobView(j), nil
			}},
		api.Route{Method: "GET", Path: "/sites/{site}/cron-jobs/{cronJob}", Access: api.AccessUser, Tag: cronTag, Summary: "Fiche d'une tâche cron", Scope: apikey.ScopeSitesRead,
			Response: CronJob{}, Errors: cronErrors,
			Handle: func(c *api.Ctx) (any, error) {
				_, j, err := d.siteCronJob(c)
				if err != nil {
					return nil, err
				}
				return cronJobView(*j), nil
			}},
		api.Route{Method: "PATCH", Path: "/sites/{site}/cron-jobs/{cronJob}", Access: api.AccessUser, Tag: cronTag, Summary: "Modifier une tâche cron", Scope: apikey.ScopeSitesWrite,
			Description: "Champs absents inchangés.", Request: CronJobPatch{}, Response: CronJob{}, Errors: append([]string{"VALIDATION_FAILED"}, cronErrors...),
			Handle: func(c *api.Ctx) (any, error) {
				var in CronJobPatch
				if err := c.Decode(&in); err != nil {
					return nil, err
				}
				st, cur, err := d.siteCronJob(c)
				if err != nil {
					return nil, err
				}
				if in.Schedule == nil && in.Command == nil {
					return nil, api.Unprocessable("VALIDATION_FAILED", "données refusées", map[string][]string{"schedule": {"rien à modifier : schedule ou command attendu"}})
				}
				j := *cur
				if in.Schedule != nil {
					if verr := setSchedule(&j, *in.Schedule); verr != nil {
						return nil, verr
					}
				}
				if in.Command != nil {
					j.Command = *in.Command
				}
				ctx := c.R.Context()
				j, v, err := d.Services.CronJobs.Update(ctx, st, j)
				if errors.Is(err, cronjobs.ErrNotFound) {
					return nil, api.NotFound("CRON_JOB_NOT_FOUND", "tâche cron inconnue pour ce site : "+c.Param("cronJob"))
				}
				if err = d.cronFileErr(err); err != nil {
					return nil, err
				}
				if len(v) > 0 {
					return nil, cronViolations(v)
				}
				d.audit(ctx, c, "SITE_CRON_JOB_EDIT", map[string]any{"site": st.DomainName, "crontabExpression": j.Line(st.User)})
				return cronJobView(j), nil
			}},
		api.Route{Method: "DELETE", Path: "/sites/{site}/cron-jobs/{cronJob}", Access: api.AccessUser, Tag: cronTag, Summary: "Supprimer une tâche cron", Scope: apikey.ScopeSitesWrite,
			Description: "Le fichier cron du site est réécrit. Réponse 204, sans corps.", Status: 204, Errors: cronErrors,
			Handle: func(c *api.Ctx) (any, error) {
				st, j, err := d.siteCronJob(c)
				if err != nil {
					return nil, err
				}
				ctx := c.R.Context()
				if _, err := d.Services.CronJobs.Delete(ctx, st, j.ID); errors.Is(err, cronjobs.ErrNotFound) {
					return nil, api.NotFound("CRON_JOB_NOT_FOUND", "tâche cron inconnue pour ce site : "+c.Param("cronJob"))
				} else if err = d.cronFileErr(err); err != nil {
					return nil, err
				}
				d.audit(ctx, c, "SITE_CRON_JOB_DELETE", map[string]any{"site": st.DomainName, "command": j.Command})
				return nil, nil
			}},
		api.Route{Method: "GET", Path: "/sites/{site}/metrics", Access: api.AccessUser, Tag: "Sites", Summary: "Mesures d'un site", Scope: apikey.ScopeSitesRead,
			Description: "Processeur et mémoire des processus du site, mesurés par w3paneld, et place occupée par son dossier (une mesure par jour). " +
				"Le trafic n'est pas mesuré.",
			Query:    []api.Param{{Name: "timeRange", Description: "1 : 30 min, 2 : 1 h, 3 : 3 h, 4 : 6 h, 5 : 12 h (défaut 1)"}},
			Response: SiteMetrics{}, Errors: []string{"SITE_NOT_FOUND"},
			Handle: func(c *api.Ctx) (any, error) {
				ctx := c.R.Context()
				st, err := d.loadSite(ctx, c.Param("site"))
				if err != nil {
					return nil, err
				}
				tr, err := timeRangeParam(c)
				if err != nil {
					return nil, err
				}
				w := dashboard.NewWindow(tr, d.Now().UTC())
				series, err := sitemetrics.Load(ctx, d.PanelDB, st.ID, w)
				if err != nil {
					return nil, err
				}
				out := SiteMetrics{Series: SiteMetricsSeries{Categories: w.Categories(time.UTC), CPU: series.CPU, MemoryMiB: series.Memory, DiskGiB: series.Disk}}
				if series.LastDisk != nil {
					out.DiskMeasuredAt, out.DiskBytes = &series.LastDisk.At, &series.LastDisk.Value
				}
				return out, nil
			}},
		api.Route{Method: "GET", Path: "/sites/{site}/logs", Access: api.AccessUser, Tag: "Sites", Summary: "Journaux d'un site", Scope: apikey.ScopeSitesRead,
			Description: "Dernières lignes d'un journal du site, lues sous l'identité du compte du site : `access` et `error` (nginx), `php` (PHP-FPM). " +
				"`files` liste les fichiers de ce type, journaux tournés compris ; un fichier compressé est décompressé.",
			Query: []api.Param{{Name: "type", Description: "access (défaut), error ou php"},
				{Name: "lines", Description: "nombre de lignes, 1 à 10000 (défaut 100)"},
				{Name: "file", Description: "un fichier de `files` (défaut : le journal courant)"}},
			Response: SiteLog{}, Errors: []string{"SITE_NOT_FOUND", "INVALID_PARAMETER", "LOG_FILE_NOT_FOUND"},
			Handle: func(c *api.Ctx) (any, error) {
				q := c.R.URL.Query()
				kind := q.Get("type")
				if kind == "" {
					kind = "access"
				}
				spec, ok := logTypes[kind]
				bad := map[string][]string{}
				if !ok {
					bad["type"] = []string{"une valeur parmi : access, error, php"}
				}
				lines := 100
				if v := q.Get("lines"); v != "" {
					n, err := strconv.Atoi(v)
					if err != nil || n < 1 || n > maxLogLines {
						bad["lines"] = []string{"entier de 1 à " + strconv.Itoa(maxLogLines)}
					}
					lines = n
				}
				if len(bad) > 0 {
					return nil, api.Unprocessable("INVALID_PARAMETER", "paramètre de requête refusé", bad)
				}
				ctx := c.R.Context()
				st, err := d.loadSite(ctx, c.Param("site"))
				if err != nil {
					return nil, err
				}
				out := SiteLog{Type: kind, Files: []string{}, Lines: []string{}}
				all, err := sitelogs.Files(ctx, d.Services.Run, st.User, spec[0])
				var cmdErr *system.Error
				if err != nil && !errors.As(err, &cmdErr) {
					return nil, err
				}
				// Dossier absent ou illisible (site sans journal encore) : aucun fichier, pas une erreur.
				for _, f := range all {
					if strings.HasPrefix(f, spec[1]) {
						out.Files = append(out.Files, f)
					}
				}
				switch file := q.Get("file"); {
				case file != "" && !slices.Contains(out.Files, file):
					return nil, api.NotFound("LOG_FILE_NOT_FOUND", "journal inconnu pour ce site et ce type : "+file)
				case file != "":
					out.File = file
				case slices.Contains(out.Files, spec[2]):
					out.File = spec[2]
				case len(out.Files) > 0:
					out.File = out.Files[0]
				default:
					return out, nil
				}
				// Le service lit un nombre de lignes de sa liste : le premier qui suffit, puis les dernières demandées.
				read := maxLogLines
				for _, n := range sitelogs.LineChoices {
					if n >= lines {
						read = n
						break
					}
				}
				content, err := sitelogs.Read(ctx, d.Services.Run, st.User, spec[0], out.File, read)
				if errors.Is(err, sitelogs.ErrInvalid) {
					return nil, api.NotFound("LOG_FILE_NOT_FOUND", "journal inconnu pour ce site et ce type : "+out.File)
				}
				if err != nil {
					return nil, err
				}
				if content != "" {
					out.Lines = strings.Split(content, "\n")
				}
				if len(out.Lines) > lines {
					out.Lines = out.Lines[len(out.Lines)-lines:]
				}
				return out, nil
			}},
	)
}

// cronFileErr : tâche enregistrée mais fichier cron non réécrit (ARCH-3) : la requête a réussi,
// la passe de nuit cron:files:sync réécrira le fichier ; journalisé ici. Autre erreur : rendue.
func (d *Deps) cronFileErr(err error) error {
	if errors.Is(err, cronjobs.ErrFileNotWritten) {
		d.Log.Warn("api : fichier cron non réécrit", "erreur", err)
		return nil
	}
	return err
}
