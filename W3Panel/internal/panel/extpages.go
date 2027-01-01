package panel

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"w3panel/internal/account"
	"w3panel/internal/extmanage"
	"w3panel/internal/extmodule"
	"w3panel/internal/extmodule/host"
	"w3panel/internal/extpage"
	"w3panel/internal/session"
	"w3panel/internal/web"
)

// Pages des modules externes (todo_modules-officiels.md, lot O4) : carte dans /site/new, pages
// décrites en JSON par le module et dessinées ici, actions signées. Un module a trois adresses :
// /site/new/<id> (page nommée par sa carte), /site/installed/<id> (page « installed ») et
// /admin/modules/<id> (page de réglages, extconfig.go).

const (
	extNewPrefix       = "/site/new/"
	extInstalledPrefix = "/site/installed/"
	// extInstalledPage : page montrée par /site/installed/<id>.
	extInstalledPage = "installed"
	extTokenField    = "_token"
	extDefField      = "_definition"
)

// ExtJobs : tâches des modules externes, vues par leurs pages (tenues par le lot O5). Une tâche
// n'est rendue qu'au compte qui l'a lancée ; nil : tâche inconnue ou à quelqu'un d'autre.
type ExtJobs interface {
	Job(ctx context.Context, module, job string, userID int64) (*ExtJob, error)
	// TakeSecret rend un secret et l'efface ; false : déjà lu, ou absent.
	TakeSecret(ctx context.Context, module, job, name string, userID int64) (string, bool, error)
}

// États d'une tâche.
const (
	ExtJobRunning = "running"
	ExtJobDone    = "done"
	ExtJobFailed  = "failed"
)

// ExtJob : avancement d'une tâche ; Text est écrit par le module (étape, ou cause de l'échec).
type ExtJob struct {
	State       string
	Step, Steps int
	Text        string
	// Notes : messages du panneau, à traduire (échec sans texte du module, retrait des sites).
	Notes []string
}

// extModuleCards : cartes de l'onglet Applications de /site/new pour ce compte. Une erreur n'empêche pas la page.
func (p *Panel) extModuleCards(r *http.Request) []any {
	out := []any{}
	if p.ExtModules == nil {
		return out
	}
	cards, err := p.ExtModules.Cards(r.Context())
	if err != nil {
		web.LoggerFrom(r.Context()).Error("cartes des modules externes", "erreur", err)
	}
	role, locale := extmanage.RoleOf(CurrentUser(r.Context()).Role), Locale(r.Context())
	for _, c := range cards {
		if slices.Contains(c.Hook.Roles, role) {
			badge := c.Hook.Badge
			if badge == "" {
				badge = strings.ToUpper(c.ID[:2])
			}
			out = append(out, map[string]any{"id": c.ID, "label": localized(c.Hook.Label, locale), "badge": badge})
		}
	}
	return out
}

// extModulePages sert les pages des modules installés avant le routeur : un motif
// « /site/new/{id} » y serait en conflit avec « /site/{domainName}/settings » (http.ServeMux
// refuse deux motifs dont aucun n'est plus précis que l'autre). Les identifiants réservés (php,
// wordpress…) et les modules absents passent au routeur.
func (p *Panel) extModulePages(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, isNew := strings.CutPrefix(r.URL.Path, extNewPrefix)
		if !isNew {
			var ok bool
			if id, ok = strings.CutPrefix(r.URL.Path, extInstalledPrefix); !ok {
				next.ServeHTTP(w, r)
				return
			}
		}
		if p.ExtModules == nil || extmodule.ValidID(id, p.ExtModules.Builtin...) != nil {
			next.ServeHTTP(w, r)
			return
		}
		card, err := p.ExtModules.Card(r.Context(), id)
		switch {
		case errors.Is(err, extmanage.ErrNotInstalled):
			next.ServeHTTP(w, r)
			return
		case errors.Is(err, extmanage.ErrDisabled), err == nil && card == nil:
			http.NotFound(w, r)
			return
		case err != nil:
			p.renderInternalError(w, r, err)
			return
		}
		if !p.canCreateSites(w, r) {
			return
		}
		u := CurrentUser(r.Context())
		if !slices.Contains(card.Hook.Roles, extmanage.RoleOf(u.Role)) {
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		x := &extPageRequest{p: p, id: id, name: card.Name, newPage: card.Hook.Route, settingsPage: card.Settings, page: card.Hook.Route, path: r.URL.Path}
		if !isNew {
			x.page = extInstalledPage
		}
		x.serve(w, r, card.Version)
	})
}

// serve transmet la requête au module, au nom du compte connecté.
func (x *extPageRequest) serve(w http.ResponseWriter, r *http.Request, version string) {
	p, u := x.p, CurrentUser(r.Context())
	x.job = r.URL.Query().Get("job")
	if !extpage.JobRe.MatchString(x.job) {
		x.job = ""
	}
	x.sign = extpage.Signer{Key: p.ExtFormKey, Now: p.Now}
	x.context = extpage.Context{Module: x.id, Version: version, Page: x.page, User: u.ID}
	reqID := make([]byte, 16)
	if _, err := rand.Read(reqID); err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	x.caller = extmanage.Caller{RequestID: hex.EncodeToString(reqID), UserID: u.ID, Role: extmanage.RoleOf(u.Role), Locale: Locale(r.Context())}
	if p.ExtHost != nil {
		c := requestClient(r)
		defer p.ExtHost.Begin(x.caller.RequestID, host.Request{Module: x.id, User: u, Locale: x.caller.Locale, IP: c.IP, UserAgent: c.UserAgent,
			Action: r.Method == http.MethodPost})()
	}
	extendForLongOperation(w) // réponse du module : 30 s, plus que le délai ordinaire
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		x.show(w, r)
	case http.MethodPost:
		x.act(w, r)
	default:
		w.Header().Set("Allow", "GET, HEAD, POST")
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
	}
}

// extPageRequest : requête en cours sur une page d'un module.
type extPageRequest struct {
	p        *Panel
	id, name string
	// newPage et settingsPage : pages montrées par /site/new/<id> et /admin/modules/<id>.
	newPage, settingsPage string
	page                  string
	path                  string
	job                   string
	sign                  extpage.Signer
	context               extpage.Context
	caller                extmanage.Caller
	// config : données de la page de configuration, qui entoure alors celle du module.
	config map[string]any
}

func (x *extPageRequest) csrfID() string { return "extmodule_" + x.id }

// address : adresse d'une page du module ; "" si elle n'en a pas.
func (x *extPageRequest) address(page string) string {
	switch {
	case page == "":
	case page == x.newPage:
		return extNewPrefix + x.id
	case page == extInstalledPage && x.newPage != "":
		return extInstalledPrefix + x.id
	case page == x.settingsPage && x.caller.Role == extmodule.RoleAdmin:
		return extConfigPrefix + x.id
	}
	return ""
}

func (x *extPageRequest) fetch(ctx context.Context) (*extpage.Page, error) {
	b, err := x.p.ExtModules.Pages().Page(ctx, x.id, x.page, x.job, x.caller)
	if err != nil {
		return nil, err
	}
	return extpage.Parse(b)
}

func (x *extPageRequest) show(w http.ResponseWriter, r *http.Request) {
	page, err := x.fetch(r.Context())
	if err != nil {
		x.unavailable(w, r, err)
		return
	}
	x.render(w, r, page, http.StatusOK)
}

// act : action d'un formulaire ou d'un bouton. Jeton CSRF, puis définition signée, puis
// conversion des valeurs ; le module ne reçoit que les champs déclarés.
func (x *extPageRequest) act(w http.ResponseWriter, r *http.Request) {
	s, tr := session.From(r.Context()), x.p.translator(r)
	if err := r.ParseForm(); err != nil {
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return
	}
	if !s.ValidCSRF(x.csrfID(), r.PostForm.Get(extTokenField)) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	def, err := x.sign.Verify(x.context, r.PostForm.Get(extDefField))
	var in *extpage.Input
	if err == nil {
		in, err = def.Read(r.PostForm)
	}
	if err != nil {
		web.LoggerFrom(r.Context()).Warn("action d'un module externe refusée", "module", x.id, "page", x.page, "erreur", err)
		s.AddFlash("danger", tr("This page has changed or is too old. Check it and try again."))
		http.Redirect(w, r, x.self(), http.StatusFound)
		return
	}
	// Navigateur parti entre-temps : l'action transmise va quand même au bout.
	ctx := context.WithoutCancel(r.Context())
	if len(in.Errors) > 0 {
		page, err := x.fetch(ctx)
		if err != nil {
			x.unavailable(w, r, err)
			return
		}
		page.Refill(in.Action, in)
		page.AddErrors(in.Action, in.Errors)
		x.render(w, r, page, http.StatusUnprocessableEntity)
		return
	}
	b, err := x.p.ExtModules.Pages().Act(ctx, x.id, x.page, in.Action, in.Values, x.caller)
	var reply *extpage.Reply
	if err == nil {
		reply, err = extpage.ParseReply(b)
	}
	if err != nil {
		x.unavailable(w, r, err)
		return
	}
	if reply.Page != nil {
		status := http.StatusOK
		if len(reply.Page.Errors) > 0 {
			reply.Page.Refill(in.Action, in)
			status = http.StatusUnprocessableEntity
		}
		x.render(w, r, reply.Page, status)
		return
	}
	target := x.address(reply.Redirect)
	if target == "" {
		x.unavailable(w, r, errors.New("redirection vers la page inconnue "+reply.Redirect))
		return
	}
	if reply.Job != "" {
		target += "?job=" + url.QueryEscape(reply.Job)
	}
	if reply.Flash != nil {
		s.AddFlash(reply.Flash.Level, reply.Flash.Text)
	}
	http.Redirect(w, r, target, http.StatusFound)
}

// self : adresse de la page en cours, avec sa tâche.
func (x *extPageRequest) self() string {
	if x.job == "" {
		return x.path
	}
	return x.path + "?job=" + url.QueryEscape(x.job)
}

// unavailable : module muet, en erreur ou réponse indéchiffrable ; le reste du panneau marche.
func (x *extPageRequest) unavailable(w http.ResponseWriter, r *http.Request, err error) {
	web.LoggerFrom(r.Context()).Error("page d'un module externe", "module", x.id, "page", x.page, "erreur", err)
	if x.config != nil {
		x.config["unavailable"], x.config["actionSent"] = true, r.Method == http.MethodPost
		x.p.renderWithStatus(w, r, extConfigTemplate, x.config, http.StatusServiceUnavailable)
		return
	}
	x.p.renderWithStatus(w, r, "Frontend/Site/New/module-unavailable.html.twig",
		map[string]any{"moduleName": x.name, "action": r.Method == http.MethodPost, "isAdmin": CurrentUser(r.Context()).IsAdmin()}, http.StatusServiceUnavailable)
}

func (x *extPageRequest) render(w http.ResponseWriter, r *http.Request, page *extpage.Page, status int) {
	log := web.LoggerFrom(r.Context())
	warnings := page.Warnings
	blocks := []any{}
	for i := range page.Blocks {
		b := &page.Blocks[i]
		v, err := x.block(r, b)
		if err != nil {
			x.unavailable(w, r, err)
			return
		}
		if v == nil {
			warnings = append(warnings, b.Type+" : page "+b.Page+" inconnue, ignoré")
			continue
		}
		blocks = append(blocks, v)
	}
	if len(warnings) > 0 {
		log.Warn("page d'un module externe : éléments ignorés", "module", x.id, "page", x.page, "éléments", warnings)
	}
	data := map[string]any{"moduleTitle": page.Title, "moduleId": x.id, "modulePage": x.page, "blocks": blocks, "formAction": x.self(),
		"csrfId": x.csrfID(), "backUrl": newSiteApplications}
	template := "Frontend/Site/New/module.html.twig"
	if x.config != nil {
		data["backUrl"] = extModulesPage
		maps.Copy(x.config, data)
		template, data = extConfigTemplate, x.config
	}
	x.p.renderWithStatus(w, r, template, data, status)
}

var extTones = map[string]string{"info": "gray", "success": "green", "warning": "amber", "danger": "red"}

// block prépare un bloc pour le gabarit ; nil : lien vers une page que le module n'a pas.
func (x *extPageRequest) block(r *http.Request, b *extpage.Block) (map[string]any, error) {
	v := map[string]any{"type": b.Type, "text": b.Text}
	button := func(b *extpage.Button) (map[string]any, error) {
		def, err := x.sign.Button(x.context, b)
		return map[string]any{"label": b.Label, "confirm": b.Confirm, "definition": def}, err
	}
	var err error
	switch b.Type {
	case "heading":
		v["level"] = b.Heading()
	case "alert":
		v["tone"] = b.Tone()
	case "badge":
		v["tone"] = extTones[b.Tone()]
	case "keyvalue":
		pairs := []any{}
		for _, it := range b.Items {
			pairs = append(pairs, map[string]any{"label": it.Label, "text": it.Value})
		}
		v["pairs"] = pairs
	case "table":
		rows, actions := []any{}, false
		for _, row := range b.Rows {
			buttons := []any{}
			for i := range row.Actions {
				bv, err := button(&row.Actions[i])
				if err != nil {
					return nil, err
				}
				buttons, actions = append(buttons, bv), true
			}
			rows = append(rows, map[string]any{"cells": row.Cells, "buttons": buttons})
		}
		v["columns"], v["rows"], v["hasButtons"] = b.Columns, rows, actions
	case "form":
		v["id"], v["submit"] = b.ID, b.Submit
		if v["definition"], err = x.sign.Form(x.context, b); err != nil {
			return nil, err
		}
		v["fields"] = extFieldViews(x.p.translator(r), b)
	case "button":
		if v["button"], err = button(&b.Button); err != nil {
			return nil, err
		}
	case "link":
		href := x.address(b.Page)
		if href == "" {
			return nil, nil
		}
		v["href"], v["label"] = href, b.Label
	case "progress":
		job, err := x.lookup(r, b.Job)
		if err != nil {
			return nil, err
		}
		v["job"], v["pageUrl"] = extJobView(x.p.translator(r), job), x.self()
		v["statusUrl"] = "/module-jobs/" + x.id + "/" + b.Job
	case "secret":
		v["label"], v["secret"], v["state"] = b.Label, "", "gone"
		job, err := x.lookup(r, b.Job)
		if err != nil {
			return nil, err
		}
		if job != nil && job.State == ExtJobRunning {
			v["state"] = "pending"
		} else if job != nil && job.State == ExtJobDone && r.Method == http.MethodGet {
			s, ok, err := x.p.ExtJobs.TakeSecret(r.Context(), x.id, b.Job, b.Name, x.caller.UserID)
			if err != nil {
				return nil, err
			}
			if ok {
				v["secret"], v["state"] = s, "shown"
			}
		}
	}
	return v, nil
}

func (x *extPageRequest) lookup(r *http.Request, job string) (*ExtJob, error) {
	if x.p.ExtJobs == nil {
		return nil, nil
	}
	return x.p.ExtJobs.Job(r.Context(), x.id, job, x.caller.UserID)
}

// extFieldViews : champs d'un formulaire pour le gabarit. Les libellés viennent du module, déjà
// traduits ; seuls les refus du panneau passent par ses traductions.
func extFieldViews(tr func(string) string, b *extpage.Block) []any {
	out := []any{}
	domID := func(name string) string { return "module_" + b.ID + "_" + name }
	inputs := map[string]string{extpage.FieldText: "text", extpage.FieldEmail: "email", extpage.FieldPassword: "password", extpage.FieldNumber: "number"}
	for i := range b.Fields {
		f := &b.Fields[i]
		options, errs := []any{}, []any{}
		for _, o := range f.Options {
			options = append(options, map[string]any{"value": o.Value, "label": o.Label, "selected": o.Value == f.Value})
		}
		for _, e := range f.Errors {
			errs = append(errs, tr(e))
		}
		v := map[string]any{"id": domID(f.Name), "name": extpage.FieldName(f.Name), "type": f.Type, "input": inputs[f.Type], "label": f.Label,
			"help": f.Help, "required": f.Required, "value": f.Value, "checked": f.Checked, "options": options, "errors": errs,
			"shownBy": "", "min": "", "max": "", "minlength": "", "maxlength": ""}
		if f.ShownBy != "" {
			v["shownBy"] = domID(f.ShownBy)
		}
		low, high := "minlength", "maxlength"
		if f.Type == extpage.FieldNumber {
			low, high = "min", "max"
		}
		if f.Min != nil {
			v[low] = *f.Min
		}
		if f.Max != nil {
			v[high] = *f.Max
		}
		out = append(out, v)
	}
	return out
}

func extJobView(tr func(string) string, j *ExtJob) map[string]any {
	if j == nil {
		return map[string]any{"state": "unknown", "step": 0, "steps": 0, "text": ""}
	}
	texts := []string{}
	if j.Text != "" {
		texts = append(texts, j.Text)
	}
	for _, n := range j.Notes {
		texts = append(texts, tr(n))
	}
	return map[string]any{"state": j.State, "step": j.Step, "steps": j.Steps, "text": strings.Join(texts, " ")}
}

// extJobStatus : avancement d'une tâche pour le bloc « progress » (JSON) ; au compte qui l'a
// lancée seulement, module activé.
func (p *Panel) extJobStatus(w http.ResponseWriter, r *http.Request) {
	id, name, u := r.PathValue("id"), r.PathValue("job"), CurrentUser(r.Context())
	if p.ExtModules == nil || p.ExtJobs == nil || u == nil || u.Role == account.RoleUser || !extpage.JobRe.MatchString(name) {
		http.NotFound(w, r)
		return
	}
	i, err := p.ExtModules.Get(r.Context(), id)
	var job *ExtJob
	if err == nil && i != nil && i.Enabled {
		job, err = p.ExtJobs.Job(r.Context(), id, name, u.ID)
	}
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	if job == nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(extJobView(p.translator(r), job))
}
