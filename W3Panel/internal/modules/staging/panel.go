package staging

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"w3panel/internal/module"
	"w3panel/internal/sitelock"
)

// Onglet Staging d'un site de production. Droits (décisions 10 et 11) : créer, administrateurs et
// gestionnaires ; actualiser et lire les réglages SQL, tous ceux qui ont accès aux deux sites.

const (
	siteTemplate = "Module/Staging/site.html.twig"
	csrfID       = "staging"
	// authUser : nom proposé pour l'authentification HTTP.
	authUser = "staging"
)

// Événements du journal d'audit ; ni mot de passe ni contenu de fichier.
const (
	EventCreate      = "STAGING_CREATE"
	EventRefresh     = "STAGING_REFRESH"
	EventRecover     = "STAGING_RECOVER"
	EventFinished    = "STAGING_FINISHED"
	EventCredentials = "STAGING_CREDENTIALS_VIEW"
)

var events = map[string]string{opCreate: EventCreate, opRefresh: EventRefresh, opRecover: EventRecover}

func tabURL(domain string) string { return "/site/" + domain + "/staging" }

// RegisterPanel : onglet, avancement, création, actualisation, reprise, réglages SQL.
func (m *Module) RegisterPanel(h module.PanelHost) {
	page := func(pattern string, fn func(h module.PanelHost, w http.ResponseWriter, r *http.Request, s module.SiteRef)) {
		h.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			s, ok := h.Site(w, r)
			if !ok {
				return
			}
			if r.Method == http.MethodPost && !h.ValidCSRF(r, csrfID, r.PostFormValue("_token")) {
				http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
				return
			}
			fn(h, w, r, s)
		})
	}
	page("GET /site/{domainName}/staging", func(h module.PanelHost, w http.ResponseWriter, r *http.Request, s module.SiteRef) {
		m.show(h, w, r, s, nil)
	})
	page("GET /site/{domainName}/staging/status", m.status)
	page("POST /site/{domainName}/staging/create", m.create)
	page("POST /site/{domainName}/staging/refresh", m.refresh)
	page("POST /site/{domainName}/staging/recover", m.recover)
	page("POST /site/{domainName}/staging/connections", m.connections)
}

// isManager : rôle qui peut créer un Staging.
func isManager(u module.UserRef) bool { return u.Role == "ROLE_ADMIN" || u.Role == "ROLE_SITE_MANAGER" }

// steps : étapes montrées, dans l'ordre, et leur texte.
var steps = []struct{ id, text string }{
	{module.StagingStepRecover, "Undoing the previous operation, which was interrupted"},
	{module.StagingStepSite, "Creating the staging site"},
	{module.StagingStepExport, "Reading the databases of the production site"},
	{module.StagingStepFiles, "Copying the files"},
	{module.StagingStepSwap, "Putting the files in place"},
	{module.StagingStepDatabases, "Importing the databases"},
	{module.StagingStepWordPress, "Changing the address of WordPress"},
	{module.StagingStepRollback, "The copy failed: putting back the previous state"},
}

func stepView(h module.PanelHost, r *http.Request, p progress) (text string, step int) {
	i := slices.IndexFunc(steps, func(s struct{ id, text string }) bool { return s.id == p.step })
	if i < 0 {
		if p.kind == opRecover {
			i = 0
		} else {
			return h.Translate(r, "Checking the site"), 0
		}
	}
	return h.Translate(r, steps[i].text), i
}

// status : avancement, relu par la page (src/modulejob.js).
func (m *Module) status(h module.PanelHost, w http.ResponseWriter, r *http.Request, s module.SiteRef) {
	out := map[string]any{"state": statusDone}
	if p, ok := m.ops.get(s.ID); ok {
		text, step := stepView(h, r, p)
		out = map[string]any{"state": statusRunning, "text": text, "step": step, "steps": len(steps) - 1}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

// message : texte pour l'utilisateur, et texte technique (vide si le premier dit tout).
func message(h module.PanelHost, r *http.Request, err error, fallback string) (msg, detail string) {
	var e *module.StagingError
	switch {
	case errors.As(err, &e):
		msg = e.Text(func(s string) string { return h.Translate(r, s) })
		if e.Error() != err.Error() {
			detail = err.Error()
		}
	case errors.Is(err, sitelock.ErrBusy):
		msg = h.Translate(r, "Another operation is running on one of the two sites: try again when it has finished.")
	default:
		msg, detail = h.Translate(r, fallback), err.Error()
	}
	return msg, detail
}

var failures = map[string]string{
	opCreate:  "The staging site could not be created.",
	opRefresh: "The staging site could not be refreshed.",
	opRecover: "The interrupted operation could not be undone.",
}

// launch lance une opération en arrière-plan et revient à l'onglet.
func (m *Module) launch(h module.PanelHost, w http.ResponseWriter, r *http.Request, s module.SiteRef, kind string, audit map[string]any, fn func(ctx context.Context, step func(string)) error) {
	defer http.Redirect(w, r, tabURL(s.Domain), http.StatusFound)
	if !m.ops.begin(s.ID, kind) {
		h.Flash(r, "danger", h.Translate(r, "An operation is already running for this site."))
		return
	}
	user := h.User(r).Name
	if err := startOperation(r.Context(), h.DB(), s.ID, kind, user, time.Now()); err != nil {
		m.ops.end(s.ID)
		h.Flash(r, "danger", h.Translate(r, failures[kind]))
		return
	}
	audit["site"] = s.Domain
	h.Audit(r, events[kind], audit)
	rc := r.Clone(context.WithoutCancel(r.Context())) // audit et langue, après la réponse
	m.host.Go(func(ctx context.Context) {
		defer m.ops.end(s.ID)
		err := func() (err error) {
			defer func() {
				if v := recover(); v != nil { // une panne donne un échec, sans arrêter le panneau
					err = fmt.Errorf("internal error: %v", v)
				}
			}()
			return fn(ctx, func(step string) { m.ops.step(s.ID, step) })
		}()
		status, msg, detail := statusDone, "", ""
		if err != nil {
			status = statusFailed
			msg, detail = message(h, rc, err, failures[kind])
		}
		if eerr := endOperation(rc.Context(), h.DB(), s.ID, status, msg, detail, time.Now()); eerr != nil {
			err = errors.Join(err, eerr)
		}
		done := map[string]any{"site": s.Domain, "operation": kind, "ok": err == nil}
		if err != nil {
			done["error"] = err.Error()
		}
		h.Audit(rc, EventFinished, done)
	})
}

// excludesOf : dossiers à exclure du formulaire, cases puis champ libre (un par ligne). Le cœur les
// contrôle.
func excludesOf(r *http.Request) []string {
	var out []string
	for _, v := range append(slices.Clone(r.PostForm["exclude[]"]), strings.Split(r.PostFormValue("excludeOther"), "\n")...) {
		if v = strings.TrimSpace(v); v != "" && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

func forbidden(w http.ResponseWriter) {
	http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
}

func internalError(w http.ResponseWriter) {
	http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
}

// create : administrateurs et gestionnaires seulement.
func (m *Module) create(h module.PanelHost, w http.ResponseWriter, r *http.Request, s module.SiteRef) {
	if !isManager(h.User(r)) {
		forbidden(w)
		return
	}
	req := module.StagingCreate{ProductionID: s.ID, Excludes: excludesOf(r), AuthUser: strings.TrimSpace(r.PostFormValue("authUser")), AuthPassword: r.PostFormValue("authPassword")}
	user := h.User(r).Name
	m.launch(h, w, r, s, opCreate, map[string]any{"excludes": req.Excludes}, func(ctx context.Context, step func(string)) error {
		req.Step = step
		req.Created = func(ctx context.Context, id int64) error {
			return addLink(ctx, h.DB(), s.ID, id, user, time.Now())
		}
		res, err := m.host.Create(ctx, req)
		if err != nil {
			return err
		}
		return copied(context.WithoutCancel(ctx), h.DB(), s.ID, req.Excludes, res)
	})
}

// staging : Staging de s si l'utilisateur y a accès aussi ; sinon la réponse est écrite.
func (m *Module) staging(h module.PanelHost, w http.ResponseWriter, r *http.Request, s module.SiteRef) (*Link, module.SiteRef, bool) {
	l, err := linkOf(r.Context(), h.DB(), "production_id", s.ID)
	if err != nil {
		internalError(w)
		return nil, module.SiteRef{}, false
	}
	if l == nil {
		http.Redirect(w, r, tabURL(s.Domain), http.StatusFound)
		return nil, module.SiteRef{}, false
	}
	st, ok, err := m.host.Access(r.Context(), h.User(r).ID, l.StagingID)
	if err != nil {
		internalError(w)
		return nil, module.SiteRef{}, false
	}
	if !ok {
		forbidden(w)
	}
	return l, st, ok
}

// refresh : tous ceux qui ont accès aux deux sites.
func (m *Module) refresh(h module.PanelHost, w http.ResponseWriter, r *http.Request, s module.SiteRef) {
	l, st, ok := m.staging(h, w, r, s)
	if !ok {
		return
	}
	excludes := excludesOf(r)
	m.launch(h, w, r, s, opRefresh, map[string]any{"staging": st.Domain, "excludes": excludes}, func(ctx context.Context, step func(string)) error {
		res, err := m.host.Refresh(ctx, module.StagingRefresh{ProductionID: s.ID, StagingID: l.StagingID, Excludes: excludes, Step: step})
		if err != nil {
			return err
		}
		return copied(context.WithoutCancel(ctx), h.DB(), s.ID, excludes, res)
	})
}

// recover défait l'opération coupée : mêmes droits que l'opération elle-même.
func (m *Module) recover(h module.PanelHost, w http.ResponseWriter, r *http.Request, s module.SiteRef) {
	in, err := m.host.Interrupted(r.Context(), s.ID)
	if err != nil {
		internalError(w)
		return
	}
	if in == nil {
		http.Redirect(w, r, tabURL(s.Domain), http.StatusFound)
		return
	}
	if in.Creation {
		if !isManager(h.User(r)) {
			forbidden(w)
			return
		}
	} else if _, _, ok := m.staging(h, w, r, s); !ok {
		return
	}
	m.launch(h, w, r, s, opRecover, map[string]any{"creation": in.Creation}, func(ctx context.Context, _ func(string)) error {
		return m.host.Recover(ctx, s.ID)
	})
}

// connections montre les réglages SQL du Staging, mots de passe compris, à la demande.
func (m *Module) connections(h module.PanelHost, w http.ResponseWriter, r *http.Request, s module.SiteRef) {
	l, st, ok := m.staging(h, w, r, s)
	if !ok {
		return
	}
	list, err := m.host.Connections(r.Context(), l.StagingID)
	if err != nil {
		h.Flash(r, "danger", h.Translate(r, "The database settings could not be read."))
		http.Redirect(w, r, tabURL(s.Domain), http.StatusFound)
		return
	}
	h.Audit(r, EventCredentials, map[string]any{"site": s.Domain, "staging": st.Domain})
	out := []any{}
	for _, c := range list {
		out = append(out, map[string]any{"engine": c.Engine, "readOnly": c.ReadOnly,
			"text": fmt.Sprintf("DB_HOST=%s\nDB_PORT=%d\nDB_DATABASE=%s\nDB_USERNAME=%s\nDB_PASSWORD=%s", c.Host, c.Port, c.Database, c.User, c.Password)})
	}
	m.show(h, w, r, s, out)
}

// show : onglet, d'après l'état du site.
func (m *Module) show(h module.PanelHost, w http.ResponseWriter, r *http.Request, s module.SiteRef, connections []any) {
	data, err := m.view(h, r, s)
	if err != nil {
		internalError(w)
		return
	}
	data["connections"] = connections
	h.RenderSite(w, r, siteTemplate, s, data)
}

// view : état de l'onglet : running, child (ce site est lui-même un Staging), interrupted, new, none
// (rien, et pas le droit de créer), denied (Staging sans accès), linked.
func (m *Module) view(h module.PanelHost, r *http.Request, s module.SiteRef) (map[string]any, error) {
	ctx, u := r.Context(), h.User(r)
	data := map[string]any{"csrfStaging": csrfID, "manager": isManager(u), "statusUrl": tabURL(s.Domain) + "/status", "pageUrl": tabURL(s.Domain), "plan": nil, "planError": "", "failure": nil}
	state := func(v string) (map[string]any, error) { data["state"] = v; return data, nil }
	if p, ok := m.ops.get(s.ID); ok {
		text, step := stepView(h, r, p)
		data["job"] = map[string]any{"kind": p.kind, "text": text, "step": step, "steps": len(steps) - 1}
		return state("running")
	}
	if l, err := linkOf(ctx, h.DB(), "staging_id", s.ID); err != nil {
		return nil, err
	} else if l != nil {
		prod, ok, err := m.host.Access(ctx, u.ID, l.ProductionID)
		if err != nil {
			return nil, err
		}
		data["production"] = ""
		if ok {
			data["production"] = prod.Domain
		}
		return state("child")
	}
	op, err := operationOf(ctx, h.DB(), s.ID)
	if err != nil {
		return nil, err
	}
	in, err := m.host.Interrupted(ctx, s.ID)
	if err != nil {
		return nil, err
	}
	l, err := linkOf(ctx, h.DB(), "production_id", s.ID)
	if err != nil {
		return nil, err
	}
	var st module.SiteRef
	access := false
	if l != nil {
		if st, access, err = m.host.Access(ctx, u.ID, l.StagingID); err != nil {
			return nil, err
		}
	}
	if op != nil && (op.Status == statusFailed || op.Status == statusRunning) {
		f := map[string]any{"message": op.Error, "detail": "", "interrupted": op.Status == statusRunning}
		if isManager(u) {
			f["detail"] = op.Detail
		}
		data["failure"] = f
	}
	if in != nil {
		data["creation"] = in.Creation
		data["canRecover"] = (in.Creation && isManager(u)) || (!in.Creation && access)
		return state("interrupted")
	}
	switch {
	case l != nil && !access:
		return state("denied")
	case l == nil && !isManager(u):
		return state("none")
	}
	stagingID, excluded := int64(0), []string(nil)
	if l != nil {
		stagingID, excluded = l.StagingID, l.Excludes
		data["staging"] = linkView(l, st, func(s string) string { return h.Translate(r, s) })
	}
	plan, err := m.host.Plan(ctx, s.ID, stagingID, nil)
	if err != nil {
		msg, detail := message(h, r, err, "The files of the production site could not be examined.")
		if data["planError"] = msg; isManager(u) && detail != "" {
			data["planError"] = msg + " " + detail
		}
	} else {
		data["plan"] = planView(plan, excluded)
	}
	if l != nil {
		return state("linked")
	}
	data["authUser"], data["authPassword"] = authUser, m.host.NewPassword()
	return state("new")
}

func planView(p *module.StagingPlan, excluded []string) map[string]any {
	folders, other := []any{}, []string{}
	for _, f := range p.Folders {
		folders = append(folders, map[string]any{"path": f, "checked": slices.Contains(excluded, f), "nested": strings.Contains(f, "/")})
	}
	for _, e := range excluded {
		if !slices.Contains(p.Folders, e) {
			other = append(other, e)
		}
	}
	return map[string]any{"type": p.Type, "domain": p.Domain, "user": p.SiteUser, "databases": databasesView(p.Databases), "wordpress": p.WordPress,
		"socket": p.AppSocket, "port": p.AppPort, "env": list(p.EnvFiles), "folders": folders, "other": strings.Join(other, "\n"), "files": p.Files, "size": size(p.Bytes)}
}

func linkView(l *Link, st module.SiteRef, tr func(string) string) map[string]any {
	v := map[string]any{"domain": st.Domain, "user": st.User, "type": st.Type, "copiedAt": "", "excludes": list(l.Excludes), "result": nil}
	if l.Result != nil {
		res := l.Result
		warnings := []any{}
		for _, w := range res.Warnings {
			warnings = append(warnings, w.Text(tr))
		}
		v["copiedAt"] = l.CopiedAt.UTC().Format("2006-01-02 15:04 UTC")
		v["result"] = map[string]any{"files": res.Files, "size": size(res.Bytes), "wordpress": res.WordPress, "databases": databasesView(res.Databases),
			"added": list(res.Added), "secret": list(res.SecretFiles), "unreadable": list(res.Unreadable), "links": list(res.Links), "kept": list(res.Kept),
			"omitted": res.Omitted, "warnings": warnings}
	}
	return v
}

func databasesView(dbs []module.StagingDatabase) []any {
	out := []any{}
	for _, d := range dbs {
		out = append(out, map[string]any{"production": d.Production, "staging": d.Staging, "users": strings.Join(d.Users, ", ")})
	}
	return out
}

func list(in []string) []any {
	out := []any{}
	for _, v := range in {
		out = append(out, v)
	}
	return out
}

// size : taille lisible (Ko, Mo, Go binaires).
func size(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	default:
		return fmt.Sprintf("%d KB", (n+1023)/1024)
	}
}
