package routes

import (
	"context"
	"errors"
	"net/http"
	"regexp"

	"w3panel/internal/account"
	"w3panel/internal/api"
	"w3panel/internal/api/apikey"
	"w3panel/internal/api/jobs"
	"w3panel/internal/dashboard"
	"w3panel/internal/site"
)

// audit écrit l'événement dans le journal d'audit de W3Panel (table event, visible dans
// Admin > Événements), au nom de la clé d'API, comme la CLI écrit au nom de l'appelant.
func (d *Deps) audit(ctx context.Context, c *api.Ctx, name string, data map[string]any) {
	c.MarkAudited()
	err := account.RecordEvent(ctx, d.PanelDB, account.Event{Name: name, UserName: c.Actor, Data: data, IP: c.ClientIP, UserAgent: "w3panel-api", Time: d.Now()})
	if err != nil {
		d.Log.Warn("api : journal d'audit de W3Panel", "événement", name, "erreur", err)
	}
}

// submit lance une tâche (202 + tâche) ; même opération en cours sur la même cible, ou
// ressource tenue par une autre tâche (locks, AX-6) : 409 ; trop de tâches : 429 ; service qui
// s'arrête : 503.
func (d *Deps) submit(c *api.Ctx, kind, target string, fn jobs.Func) (any, error) {
	return d.submitLocked(c, kind, target, nil, fn)
}

// submitLocked : submit avec les ressources tenues par la tâche.
func (d *Deps) submitLocked(c *api.Ctx, kind, target string, locks []jobs.Lock, fn jobs.Func) (any, error) {
	j, err := d.Jobs.SubmitLocked(kind, target, c.Key.ID, c.Key.Name, locks, fn)
	var dup *jobs.DuplicateError
	switch {
	case errors.As(err, &dup) && dup.Resource != "":
		return nil, &api.Error{Status: http.StatusConflict, Code: "JOB_ALREADY_RUNNING", Message: "une autre opération est en cours sur cette ressource (" + dup.Resource + ")",
			Details: map[string]string{"jobId": dup.ID, "resource": dup.Resource}}
	case errors.As(err, &dup):
		return nil, &api.Error{Status: http.StatusConflict, Code: "JOB_ALREADY_RUNNING", Message: "la même opération est déjà en cours sur cette cible",
			Details: map[string]string{"jobId": dup.ID}}
	case errors.Is(err, jobs.ErrTooManyJobs):
		c.W.Header().Set("Retry-After", "60")
		return nil, &api.Error{Status: http.StatusTooManyRequests, Code: "TOO_MANY_JOBS", Message: "trop de tâches en attente, réessayer plus tard"}
	case errors.Is(err, jobs.ErrStopping):
		c.W.Header().Set("Retry-After", "30")
		return nil, &api.Error{Status: http.StatusServiceUnavailable, Code: "SERVICE_STOPPING", Message: "le service de l'API s'arrête, réessayer plus tard"}
	case err != nil:
		return nil, err
	}
	// Toute tâche lancée est inscrite au journal d'audit, même si elle n'écrit pas d'événement
	// propre à sa fin (export d'une base, remise des permissions…).
	d.audit(context.WithoutCancel(c.R.Context()), c, "API_JOB_SUBMIT", map[string]any{"kind": kind, "target": target, "job": j.ID})
	c.Status = http.StatusAccepted
	c.Message = "tâche lancée : suivre GET /api/v1/jobs/" + j.ID
	return jobView(j), nil
}

// pathParamRe : paramètres de chemin d'une route.
var pathParamRe = regexp.MustCompile(`\{([A-Za-z0-9_]+)\}`)

// afterWrite : événement générique d'une écriture réussie dont le gestionnaire n'a pas écrit
// d'événement propre (api.Server.AfterWrite) : méthode, route et paramètres de chemin, jamais
// le corps ni la chaîne de requête (ils peuvent porter des secrets).
func (d *Deps) afterWrite(c *api.Ctx, rt api.Route) {
	params := map[string]string{}
	for _, m := range pathParamRe.FindAllStringSubmatch(rt.Path, -1) {
		params[m[1]] = c.Param(m[1])
	}
	d.audit(context.WithoutCancel(c.R.Context()), c, "API_WRITE", map[string]any{"method": rt.Method, "route": rt.Path, "params": params})
}

// loadSite : site du domaine ; 404 s'il n'existe pas, ou si l'utilisateur de la clé n'y a pas
// accès (même réponse : on ne révèle pas qu'il existe).
func (d *Deps) loadSite(ctx context.Context, domain string) (*site.Site, error) {
	// Domaine principal, ou domaine associé du site (ancien principal, G-361).
	s, err := site.Repo{DB: d.PanelDB}.ByName(ctx, domain)
	if err != nil {
		return nil, err
	}
	if s == nil {
		return nil, api.NotFound("SITE_NOT_FOUND", "site inconnu : "+domain)
	}
	if ok, err := d.siteAllowed(ctx, s.ID); err != nil {
		return nil, err
	} else if !ok {
		return nil, api.NotFound("SITE_NOT_FOUND", "site inconnu : "+domain)
	}
	return s, nil
}

// lockSite prend le verrou du site st et le recharge (ARC2-042) : une modification partielle
// (PATCH) lit l'état actuel, le complète et l'applique sous le même verrou, sinon deux requêtes
// simultanées effacent chacune les champs de l'autre. Le contexte rendu porte le verrou.
func (d *Deps) lockSite(ctx context.Context, st *site.Site) (context.Context, func(), error) {
	return site.Repo{DB: d.PanelDB}.Lock(ctx, st)
}

// Droits de l'utilisateur du panneau auquel une clé est rattachée (audit de l'API, API-1,
// G-158, docs/doc_api.md, Conventions) : la clé a les droits de son utilisateur dans le panneau, limités
// par ses portées. Administrateur : tout. Gestionnaire de sites : tous les sites. Utilisateur :
// ses sites rattachés (user_sites) et leurs bases ; un autre site répond 404, comme s'il
// n'existait pas. Une clé sans utilisateur a les droits d'un administrateur, comme wpanelctl.

// principalKey : clé de contexte de l'utilisateur de la clé.
type principalKey struct{}

// principalFrom : utilisateur de la clé de la requête ; nil : clé sans utilisateur, ou contexte
// d'une tâche (les contrôles sont faits avant de la lancer).
func principalFrom(ctx context.Context) *account.User {
	u, _ := ctx.Value(principalKey{}).(*account.User)
	return u
}

// accessRank : rang d'un rôle minimal de route et du rôle d'un utilisateur.
var (
	accessRank = map[string]int{api.AccessUser: 1, api.AccessManager: 2, api.AccessAdmin: 3}
	roleRank   = map[string]int{account.RoleUser: 1, account.RoleSiteManager: 2, account.RoleAdmin: 3}
)

// authorize (api.Server.Authorize) : utilisateur de la clé actif et de rôle suffisant pour la
// route ; il est porté par le contexte de la requête pour les contrôles par site.
func (d *Deps) authorize(c *api.Ctx, rt api.Route) error {
	if c.Key.UserName == "" {
		return nil
	}
	ctx := c.R.Context()
	// Compte suivi par son identifiant (AX-3) : un compte qui reprend le nom d'un compte
	// supprimé n'hérite pas de ses clés. Clé d'avant (sans identifiant) : rattachée au compte
	// qui porte ce nom à sa première utilisation.
	repo := account.Repo{DB: d.PanelDB}
	var u *account.User
	var err error
	if c.Key.UserID > 0 {
		u, err = repo.ByID(ctx, c.Key.UserID)
	} else {
		u, err = repo.ByUserName(ctx, c.Key.UserName)
	}
	if err != nil {
		return err
	}
	if u == nil || !u.Active {
		return &api.Error{Status: http.StatusForbidden, Code: "KEY_USER_DISABLED", Message: "l'utilisateur de cette clé n'existe plus ou est désactivé"}
	}
	if d.APIDB != nil && (c.Key.UserID == 0 || u.UserName != c.Key.UserName) {
		// Rattachement, ou nom affiché suivi après un renommage du compte.
		if err := (&apikey.Store{DB: d.APIDB}).BindUser(ctx, c.Key.ID, u.ID, u.UserName); err != nil {
			d.Log.Warn("clé d'API : rattachement au compte impossible", "clé", c.Key.Name, "erreur", err)
		}
	}
	if roleRank[u.Role] < accessRank[rt.Access] {
		return &api.Error{Status: http.StatusForbidden, Code: "INSUFFICIENT_ROLE", Message: "le rôle de l'utilisateur de cette clé ne permet pas cette opération"}
	}
	c.Actor = "api:" + c.Key.Name + "@" + u.UserName
	c.R = c.R.WithContext(context.WithValue(ctx, principalKey{}, u))
	return nil
}

// siteAllowed : l'utilisateur de la clé a accès au site (toujours vrai sans utilisateur).
func (d *Deps) siteAllowed(ctx context.Context, siteID int64) (bool, error) {
	u := principalFrom(ctx)
	if u == nil {
		return true, nil
	}
	return site.Repo{DB: d.PanelDB}.CanAccess(ctx, u, &site.Site{ID: siteID})
}

// visibleDomains : domaines des sites de l'utilisateur de la clé quand il est limité à ses
// sites (restricted) ; sinon tous les sites sont visibles et la liste n'est pas lue.
func (d *Deps) visibleDomains(ctx context.Context) (domains map[string]bool, restricted bool, err error) {
	u := principalFrom(ctx)
	if u == nil || u.SeesAllSites() {
		return nil, false, nil
	}
	list, err := site.Repo{DB: d.PanelDB}.Summaries(ctx, u)
	if err != nil {
		return nil, true, err
	}
	domains = map[string]bool{}
	for _, s := range list {
		domains[s.DomainName] = true
	}
	return domains, true, nil
}

// violations : erreurs de validation des cas d'usage (champ → messages), renommées vers
// les champs JSON de l'API.
func violations(code string, v map[string][]string, rename map[string]string) *api.Error {
	out := map[string][]string{}
	for k, msgs := range v {
		if n, ok := rename[k]; ok {
			k = n
		}
		out[k] = append(out[k], msgs...)
	}
	return api.Unprocessable(code, "données refusées par W3Panel", out)
}

// siteLock : ressource d'un site pour les tâches (AX-6). Suppression, création et restauration
// la prennent seules ; les autres tâches du site la partagent.
func siteLock(domain string, exclusive bool) jobs.Lock {
	return jobs.Lock{Name: "site:" + domain, Exclusive: exclusive}
}

// timeRangeParam : ?timeRange= de 1 à 5 (défaut : 30 minutes) ; autre valeur : 422
// INVALID_PARAMETER au lieu d'être ignorée (AX-39).
func timeRangeParam(c *api.Ctx) (int, error) {
	v := c.R.URL.Query().Get("timeRange")
	if v == "" {
		return dashboard.LastThirtyMinutes, nil
	}
	if len(v) != 1 || v[0] < '1' || v[0] > '5' {
		return 0, api.InvalidParam("timeRange", "une valeur de 1 à 5")
	}
	return int(v[0] - '0'), nil
}

// Corps des routes « …/actions » sans paramètre : un type par route, pour que la spécification
// énumère les actions permises (AX-41, audit du 22 nov. 2026).
type (
	JobActionInput struct {
		Action string `json:"action" enum:"cancel"`
	}
	CertificateActionInput struct {
		Action string `json:"action" enum:"renew"`
	}
	ServiceActionInput struct {
		Action string `json:"action" enum:"restart,reload" doc:"reload : nginx et PHP-FPM seulement"`
	}
	CloudflareIPsActionInput struct {
		Action string `json:"action" enum:"refresh" doc:"refresh : remplacer les plages par celles que publie Cloudflare"`
	}
)
