package routes

import (
	"encoding/json"
	"errors"
	"slices"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/api"
	"w3panel/internal/api/apikey"
	"w3panel/internal/api/jobs"
)

// Job : tâche asynchrone, objet propre à l'API (audit de l'API, API-14) : sa forme ne suit pas
// celle du paquet qui exécute les tâches.
type Job struct {
	ID         string          `json:"id"`
	Kind       string          `json:"kind" doc:"opération, par exemple site.create"`
	Target     string          `json:"target" doc:"cible, par exemple le domaine"`
	Status     string          `json:"status" enum:"pending,running,completed,failed,cancelled"`
	KeyName    string          `json:"keyName" doc:"clé d'API qui a lancé la tâche"`
	CreatedAt  time.Time       `json:"createdAt"`
	StartedAt  *time.Time      `json:"startedAt,omitempty"`
	FinishedAt *time.Time      `json:"finishedAt,omitempty"`
	Step       string          `json:"step,omitempty" doc:"étape en cours, propre à l'opération"`
	Progress   *int            `json:"progress,omitempty" doc:"avancement de 0 à 100, quand il est connu ; 100 à la réussite"`
	Result     json.RawMessage `json:"result,omitempty" doc:"résultat de l'opération, propre à son type"`
	Error      *JobError       `json:"error,omitempty"`
}

// JobError : erreur d'une tâche en échec.
type JobError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// JobLogLine : ligne du journal de progression d'une tâche.
type JobLogLine struct {
	Time time.Time `json:"time"`
	Line string    `json:"line"`
}

// jobView : tâche du gestionnaire de tâches en objet de l'API.
func jobView(j *jobs.Job) Job {
	out := Job{ID: j.ID, Kind: j.Kind, Target: j.Target, Status: j.Status, KeyName: j.KeyName, CreatedAt: j.CreatedAt, StartedAt: j.StartedAt,
		FinishedAt: j.FinishedAt, Step: j.Step, Progress: j.Progress, Result: j.Result}
	if j.Error != nil {
		out.Error = &JobError{Code: j.Error.Code, Message: j.Error.Message}
	}
	return out
}

// seesAllJobs : la clé voit et annule les tâches de toutes les clés. Il faut la portée admin et
// un compte administrateur (ou aucun compte : droits d'administrateur) ; la portée admin d'une
// clé d'Utilisateur ou de gestionnaire de sites ne suffit pas (AX-4, audit du 22 nov. 2026).
func seesAllJobs(c *api.Ctx) bool {
	u := principalFrom(c.R.Context())
	return c.Key.Allows(apikey.ScopeAdmin) && (u == nil || u.Role == account.RoleAdmin)
}

// ownJob : tâche {id} si la clé y a droit, 404 JOB_NOT_FOUND sinon. Une clé ne voit et
// n'annule que ses propres tâches ; une clé admin d'administrateur les voit toutes.
func (d *Deps) ownJob(c *api.Ctx) (*jobs.Job, error) {
	j, err := d.Jobs.Get(c.R.Context(), c.Param("job"))
	if errors.Is(err, jobs.ErrNotFound) || (err == nil && j.KeyID() != c.Key.ID && !seesAllJobs(c)) {
		return nil, api.NotFound("JOB_NOT_FOUND", "tâche inconnue")
	}
	return j, err
}

// registerJobs déclare les routes des tâches asynchrones.
func registerJobs(s *api.Server, d *Deps) {
	s.Add(
		api.Route{Method: "GET", Path: "/jobs", Access: api.AccessUser, Paginated: true, Tag: "Tâches", Summary: "Tâches récentes", Scope: apikey.ScopeJobsRead, Response: []Job{},
			Description: "Tâches de la clé, les plus récentes d'abord (toutes pour une clé admin d'administrateur) ; au plus les 1000 dernières.",
			Query: []api.Param{{Name: "status", Description: "une ou plusieurs valeurs séparées par des virgules : pending, running, completed, failed, cancelled"},
				{Name: "kind", Description: "un ou plusieurs types d'opération, par exemple site.create,backup.restore"}},
			Handle: func(c *api.Ctx) (any, error) {
				statuses, err := api.FilterValues(c.R, "status", jobs.Pending, jobs.Running, jobs.Completed, jobs.Failed, jobs.Cancelled)
				if err != nil {
					return nil, err
				}
				kinds, _ := api.FilterValues(c.R, "kind")
				keyID := c.Key.ID
				if seesAllJobs(c) {
					keyID = ""
				}
				list, err := d.Jobs.List(c.R.Context(), keyID, 1000)
				if err != nil {
					return nil, err
				}
				out := []Job{}
				for _, j := range list {
					if (statuses == nil || slices.Contains(statuses, j.Status)) && (kinds == nil || slices.Contains(kinds, j.Kind)) {
						out = append(out, jobView(j))
					}
				}
				ext, err := d.extJobs().List(c.R.Context(), keyID, 1000)
				if err != nil {
					return nil, err
				}
				for _, j := range ext {
					if v := extJobView(j, nil); (statuses == nil || slices.Contains(statuses, v.Status)) && (kinds == nil || slices.Contains(kinds, v.Kind)) {
						out = append(out, v)
					}
				}
				slices.SortStableFunc(out, func(a, b Job) int { return b.CreatedAt.Compare(a.CreatedAt) })
				return out[:min(len(out), 1000)], nil
			}},
		api.Route{Method: "GET", Path: "/jobs/{job}", Access: api.AccessUser, Tag: "Tâches", Summary: "État d'une tâche", Scope: apikey.ScopeJobsRead, Response: Job{}, Errors: []string{"JOB_NOT_FOUND", "SECRET_UNAVAILABLE"},
			Description: "Tâche d'un module externe (`j_…`) : `kind` vaut `<module>.<opération>`. Ses secrets (mot de passe créé…) sont dans `result` à la première lecture " +
				"par la clé qui l'a lancée, dans les 24 h ; ensuite, et pour une autre clé, ils valent `null`.",
			Handle: func(c *api.Ctx) (any, error) {
				if isExtJob(c.Param("job")) {
					return d.readExtJob(c)
				}
				j, err := d.ownJob(c)
				if err != nil {
					return nil, err
				}
				return jobView(j), nil
			}},
		api.Route{Method: "GET", Path: "/jobs/{job}/logs", Paginated: true, Access: api.AccessUser, Tag: "Tâches", Summary: "Journal d'une tâche", Scope: apikey.ScopeJobsRead, Response: []JobLogLine{}, Errors: []string{"JOB_NOT_FOUND"},
			Handle: func(c *api.Ctx) (any, error) {
				if isExtJob(c.Param("job")) { // une tâche de module n'a pas de journal
					_, err := d.ownExtJob(c)
					return []JobLogLine{}, err
				}
				if _, err := d.ownJob(c); err != nil {
					return nil, err
				}
				lines, err := d.Jobs.Logs(c.R.Context(), c.Param("job"))
				if err != nil {
					return nil, err
				}
				out := make([]JobLogLine, 0, len(lines))
				for _, l := range lines {
					out = append(out, JobLogLine{Time: l.Time, Line: l.Line})
				}
				return out, nil
			}},
		api.Route{Method: "POST", Path: "/jobs/{job}/actions", Access: api.AccessUser, Tag: "Tâches", Summary: "Agir sur une tâche (annuler)", Scope: apikey.ScopeJobsWrite,
			Description: "`cancel` : annule une tâche en attente ou en cours (l'opération en cours s'arrête à sa prochaine étape interruptible). " +
				"L'annulation n'est pas une suppression : la tâche reste lisible, à l'état `cancelled`. La tâche d'un module externe ne s'annule pas (409).",
			Request: JobActionInput{}, Response: Job{}, Errors: []string{"JOB_NOT_FOUND", "JOB_FINISHED", "JOB_NOT_CANCELLABLE", "UNKNOWN_ACTION"},
			Handle: func(c *api.Ctx) (any, error) {
				var in JobActionInput
				if err := c.Decode(&in); err != nil {
					return nil, err
				}
				if in.Action != "cancel" {
					return nil, api.UnknownAction(in.Action, "cancel")
				}
				if isExtJob(c.Param("job")) {
					if _, err := d.ownExtJob(c); err != nil {
						return nil, err
					}
					return nil, api.Conflict("JOB_NOT_CANCELLABLE", "la tâche d'un module externe ne s'annule pas")
				}
				j, err := d.ownJob(c)
				if err != nil {
					return nil, err
				}
				if err := d.Jobs.Cancel(j.ID); errors.Is(err, jobs.ErrFinished) {
					return nil, api.Conflict("JOB_FINISHED", "tâche déjà terminée")
				} else if err != nil {
					return nil, err
				}
				c.Message = "annulation demandée"
				if j, err = d.Jobs.Get(c.R.Context(), j.ID); err != nil {
					return nil, err
				}
				return jobView(j), nil
			}},
	)
}
