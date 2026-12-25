package routes

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"w3panel/internal/api"
	"w3panel/internal/api/apikey"
	"w3panel/internal/extmodule"
	"w3panel/internal/extmodule/host"
	"w3panel/internal/site"
)

// Routes d'API des modules externes (todo_modules-officiels.md, lot O6), lues dans les manifestes
// installés. Ici : portée, rôle, site et corps ; puis le panneau transmet l'appel au module
// (host.Relay), car lui seul tient les tâches.

// extAccess : rôle minimal du manifeste vers celui d'une route.
var extAccess = map[string]string{extmodule.RoleAdmin: api.AccessAdmin, extmodule.RoleSiteManager: api.AccessManager, extmodule.RoleClient: api.AccessUser}

// ExtRoutes : routes des modules mfs ; servies par d, ou seulement décrites (d vide).
func (d *Deps) ExtRoutes(mfs []*extmodule.Manifest) []api.Route {
	var out []api.Route
	for _, m := range mfs {
		for i := range m.API {
			a := &m.API[i]
			rt := api.Route{Method: a.Method, Path: a.Pattern(m.ID), Tag: m.Name, Summary: a.Summary["en"], Scope: m.ID + ":" + a.Scope,
				Access: extAccess[a.MinRole], RequestSchema: a.Schema, Response: json.RawMessage{},
				Errors: []string{"MODULE_DISABLED", "MODULE_UNAVAILABLE", "MODULE_ERROR", "NOT_FOUND"}}
			if rt.Summary == "" {
				rt.Summary = m.Name + " : " + a.Path
			}
			if a.Method != http.MethodGet {
				rt.Alt = []api.Alt{{Status: http.StatusAccepted, Response: Job{}, Description: "le module a lancé une tâche"}}
				rt.Errors = append(rt.Errors, "VALIDATION_FAILED")
			}
			if a.Site {
				rt.Description = "Sites créés par ce module seulement ; les autres répondent 404."
				rt.Errors = append(rt.Errors, "SITE_NOT_FOUND")
			}
			var schema *extmodule.Schema
			if len(a.Schema) > 0 {
				var err error
				if schema, err = extmodule.ParseSchema(a.Schema); err != nil {
					continue // déjà refusé à la lecture du manifeste
				}
			}
			rt.Handle = func(c *api.Ctx) (any, error) { return d.callExt(c, m.ID, a, schema) }
			out = append(out, rt)
		}
	}
	return out
}

// extDynamic (api.Server.Dynamic) : routes des modules installés ; un module désactivé garde les
// siennes, qui répondent 404 MODULE_DISABLED.
func (d *Deps) extDynamic(ctx context.Context) ([]api.Route, string, error) {
	mfs, err := d.ExtModules.Manifests(ctx)
	if err != nil {
		return nil, "", err
	}
	var version []string
	for _, m := range mfs {
		version = append(version, m.ID+"@"+m.Version)
	}
	return d.ExtRoutes(mfs), strings.Join(version, " "), nil
}

var errExtUnavailable = &api.Error{Status: http.StatusServiceUnavailable, Code: "MODULE_UNAVAILABLE", Message: "le module ou le panneau ne répond pas, réessayer plus tard"}

func extPath(c *api.Ctx, path string) string {
	segs := strings.Split(path, "/")
	for i, s := range segs {
		if name, ok := strings.CutPrefix(s, "{"); ok {
			segs[i] = url.PathEscape(c.Param(strings.TrimSuffix(name, "}")))
		}
	}
	return strings.Join(segs, "/")
}

func (d *Deps) callExt(c *api.Ctx, id string, a *extmodule.APIRoute, schema *extmodule.Schema) (any, error) {
	ctx := c.R.Context()
	m, err := d.ExtModules.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if m == nil || !m.Enabled {
		return nil, api.NotFound("MODULE_DISABLED", "module "+id+" désactivé")
	}
	in := host.APICall{Module: id, Method: a.Method, Path: extPath(c, a.Path), KeyID: c.Key.ID, KeyName: c.Key.Name, Actor: c.Actor, Locale: acceptLocale(c.R), IP: c.ClientIP}
	if u := principalFrom(ctx); u != nil {
		in.UserID = u.ID
	}
	if a.Site {
		s, err := d.extSite(ctx, id, c.Param("site"))
		if err != nil {
			return nil, err
		}
		in.SiteID, in.SiteDomain = s.ID, s.DomainName
	}
	if in.Body, err = extBody(c, schema); err != nil {
		return nil, err
	}
	out, err := d.ExtRelay.Call(ctx, &in)
	if errors.Is(err, host.ErrUnavailable) {
		d.Log.Warn("api : appel d'un module externe", "module", id, "erreur", err)
		return nil, errExtUnavailable
	}
	if err != nil {
		return nil, err
	}
	return d.extReply(c, id, out)
}

// extSite : site créé par le module et permis à la clé ; pas pendant la tâche qui le crée.
func (d *Deps) extSite(ctx context.Context, module, domain string) (*site.Site, error) {
	s, err := d.loadSite(ctx, domain)
	if err != nil {
		return nil, err
	}
	var one int
	err = d.PanelDB.QueryRowContext(ctx, `SELECT 1 FROM w3panel_extmodule_site s LEFT JOIN w3panel_extmodule_job j ON j.id = s.job_id
		WHERE s.module = ? AND s.site_id = ? AND (j.id IS NULL OR j.state = ?)`, module, s.ID, host.StateDone).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, api.NotFound("SITE_NOT_FOUND", "site inconnu : "+domain)
	}
	return s, err
}

// extBody : corps contrôlé par le schéma de la route ; sans schéma, aucun corps.
func extBody(c *api.Ctx, schema *extmodule.Schema) (json.RawMessage, error) {
	if schema == nil {
		if n, _ := io.ReadFull(c.R.Body, make([]byte, 1)); n > 0 {
			return nil, api.BadRequest("INVALID_JSON", "cette route ne prend pas de corps")
		}
		return nil, nil
	}
	var body any
	if err := c.Decode(&body); err != nil {
		return nil, err
	}
	if v := schema.Validate(body); len(v) > 0 {
		return nil, api.Unprocessable("VALIDATION_FAILED", "données refusées", v)
	}
	return json.Marshal(body)
}

// extReply : réponse du module (protocole, §7) en réponse de l'API.
func (d *Deps) extReply(c *api.Ctx, id string, r *host.APIReply) (any, error) {
	var b struct {
		Data   json.RawMessage     `json:"data"`
		Job    string              `json:"job"`
		Errors map[string][]string `json:"errors"`
	}
	err := json.Unmarshal(r.Body, &b)
	switch {
	case err != nil:
	case r.Status == http.StatusOK && len(b.Data) > 0:
		return b.Data, nil
	case r.Status == http.StatusAccepted && c.R.Method != http.MethodGet && c.R.Method != http.MethodHead:
		j, err := d.extJobs().Get(c.R.Context(), b.Job)
		if err != nil {
			return nil, err
		}
		if j == nil || j.Module != id || j.KeyID != c.Key.ID {
			break
		}
		c.Status, c.Message = http.StatusAccepted, "tâche lancée : suivre GET /api/v1/jobs/"+j.ID
		return extJobView(j, nil), nil
	case r.Status == http.StatusNotFound:
		return nil, api.NotFound("NOT_FOUND", "ressource inconnue")
	case r.Status == http.StatusUnprocessableEntity && len(b.Errors) > 0:
		return nil, api.Unprocessable("VALIDATION_FAILED", "données refusées par le module", b.Errors)
	}
	d.Log.Error("api : réponse invalide d'un module externe", "module", id, "statut", r.Status, "requête", c.RequestID)
	return nil, &api.Error{Status: http.StatusBadGateway, Code: "MODULE_ERROR", Message: "réponse invalide du module"}
}

var localeRe = regexp.MustCompile(`^([a-zA-Z]{2,3})(?:[-_]([a-zA-Z]{2}))?$`)

// acceptLocale : langue des textes d'un module, première d'Accept-Language ; anglais sinon.
func acceptLocale(r *http.Request) string {
	first, _, _ := strings.Cut(r.Header.Get("Accept-Language"), ",")
	first, _, _ = strings.Cut(first, ";")
	m := localeRe.FindStringSubmatch(strings.TrimSpace(first))
	if m == nil {
		return "en"
	}
	if m[2] == "" {
		return strings.ToLower(m[1])
	}
	return strings.ToLower(m[1]) + "_" + strings.ToUpper(m[2])
}

// Tâches des modules externes, à côté des tâches de l'API (décision C : mêmes adresses).

func (d *Deps) extJobs() host.APIJobs {
	out := host.APIJobs{DB: d.PanelDB, Now: d.Now}
	if d.Services != nil && d.Services.Databases != nil {
		out.Cipher = d.Services.Databases.Cipher
	}
	return out
}

func isExtJob(id string) bool { return strings.HasPrefix(id, "j_") }

// extJobView : tâche d'un module en objet de l'API ; secrets : ceux que cette lecture rend, les
// autres valent null.
func extJobView(j *host.APIJob, secrets map[string]string) Job {
	started := j.CreatedAt
	out := Job{ID: j.ID, Kind: j.Module + "." + j.Name, Target: j.Label, KeyName: j.KeyName, CreatedAt: j.CreatedAt, StartedAt: &started, FinishedAt: j.FinishedAt}
	switch j.State {
	case host.StateDone:
		out.Status = "completed"
		full := 100
		out.Progress = &full
		result := map[string]any{}
		for k, v := range j.Result {
			result[k] = v
		}
		for _, n := range j.SecretNames {
			result[n] = nil
			if v, ok := secrets[n]; ok {
				result[n] = v
			}
		}
		if len(result) > 0 {
			out.Result, _ = json.Marshal(result)
		}
		return out
	case host.StateFailed:
		out.Status = "failed"
		msg := j.ErrorText
		if msg == "" {
			msg = extFailTexts[j.Code]
		}
		if msg == "" {
			msg = "échec de la tâche"
		}
		if j.UndoFailed {
			msg += " (un site créé n'a pas pu être retiré : un administrateur doit le supprimer)"
		}
		code := j.Code
		if code == "" {
			code = "JOB_FAILED"
		}
		out.Error = &JobError{Code: code, Message: msg}
	default: // retrait des sites compris : le domaine n'est libre qu'après
		out.Status = "running"
		out.Step = j.Text
	}
	if j.Steps > 0 {
		p := min(100*j.Step/j.Steps, 99)
		out.Progress = &p
	}
	return out
}

var extFailTexts = map[string]string{
	host.FailExpired:   "la tâche a duré plus d'une heure",
	host.FailStopped:   "le module s'est arrêté pendant la tâche",
	host.FailRestarted: "le panneau a redémarré pendant la tâche",
}

// ownExtJob : ownJob pour une tâche de module.
func (d *Deps) ownExtJob(c *api.Ctx) (*host.APIJob, error) {
	j, err := d.extJobs().Get(c.R.Context(), c.Param("job"))
	if err != nil {
		return nil, err
	}
	if j == nil || (j.KeyID != c.Key.ID && !seesAllJobs(c)) {
		return nil, api.NotFound("JOB_NOT_FOUND", "tâche inconnue")
	}
	return j, nil
}

// readExtJob : GET /jobs/{job}. Les secrets vont à la clé qui a lancé la tâche, à sa première
// lecture ; HEAD ne les consomme pas.
func (d *Deps) readExtJob(c *api.Ctx) (any, error) {
	j, err := d.ownExtJob(c)
	if err != nil {
		return nil, err
	}
	var secrets map[string]string
	if j.State == host.StateDone && len(j.SecretNames) > 0 && j.KeyID == c.Key.ID && c.R.Method == http.MethodGet {
		secrets, err = d.extJobs().TakeSecrets(context.WithoutCancel(c.R.Context()), j.ID, c.Key.ID)
		if errors.Is(err, host.ErrNoCipher) {
			return nil, &api.Error{Status: http.StatusServiceUnavailable, Code: "SECRET_UNAVAILABLE", Message: err.Error()}
		}
		if err != nil {
			return nil, err
		}
	}
	return extJobView(j, secrets), nil
}

// ExtScopes : portées ouvertes par les routes des modules mfs.
func ExtScopes(mfs []*extmodule.Manifest) []string {
	var out []string
	for _, m := range mfs {
		for i := range m.API {
			if sc := m.ID + ":" + m.API[i].Scope; !slices.Contains(out, sc) {
				out = append(out, sc)
			}
		}
	}
	return out
}

// apiScopes : portées connues, modules externes compris.
func (d *Deps) apiScopes(ctx context.Context) []string {
	var extra []string
	if d.ExtModules != nil {
		mfs, err := d.ExtModules.Manifests(ctx)
		if err != nil {
			d.Log.Warn("api : portées des modules externes", "erreur", err)
		}
		extra = ExtScopes(mfs)
	}
	return apikey.AllScopes(extra...)
}
