package advproxy

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"w3panel/internal/module"
)

// Onglets Routing, Load Balancing et Cache d'un proxy avancé.
//
// Lot P1 : l'onglet Routing règle les règles, l'onglet Load Balancing les groupes (un backend par
// groupe jusqu'au lot P2). Chaque formulaire modifie une copie du document enregistré et la rend
// à Module.Save : contrôle, rendu, « nginx -t », rechargement, retour arrière. Tous ceux qui ont
// accès au site lisent ; seuls les administrateurs et les gestionnaires de sites changent
// (décision D1). Le navigateur n'envoie que des valeurs de formulaire : aucune n'entre dans le
// vhost sans passer par Config.Validate.

const (
	templateDir = "Module/Advproxy/"
	csrfID      = "advproxy"
)

// Événements d'audit.
const (
	EventRule        = "ADVPROXY_RULE"
	EventRuleDelete  = "ADVPROXY_RULE_DELETE"
	EventGroup       = "ADVPROXY_GROUP"
	EventGroupDelete = "ADVPROXY_GROUP_DELETE"
)

// Messages des formulaires (anglais, clés du catalogue de traductions).
const (
	MsgRuleSaved     = "The rule was saved."
	MsgRuleDeleted   = "The rule was removed."
	MsgRuleGone      = "This rule no longer exists."
	MsgRuleDefault   = "The default rule cannot be removed."
	MsgGroupSaved    = "The group was saved."
	MsgGroupDeleted  = "The group was removed."
	MsgGroupGone     = "This group no longer exists."
	MsgGroupUsed     = "This group is used by a routing rule: change or remove the rule first."
	MsgGroupsFull    = "A proxy has at most 10 groups."
	MsgPortNotNumber = "The port is between 1 and 65535."
)

var (
	_ module.ProxyModule    = (*Module)(nil)
	_ module.PanelModule    = (*Module)(nil)
	_ module.SiteTabsModule = (*Module)(nil)
	_ module.SiteDataModule = (*Module)(nil)
)

func tabURL(domain, tab string) string { return "/site/" + domain + "/" + Name + "/" + tab }

// RegisterPanel : les trois onglets et leurs formulaires ; /site/<domaine>/advproxy mène au
// premier.
func (m *Module) RegisterPanel(h module.PanelHost) {
	prefix := module.SitePagePrefix(Name)
	h.HandleFunc("GET "+prefix+"/routing", func(w http.ResponseWriter, r *http.Request) {
		m.page(h, w, r, "routing", func(p *pageData) {
			if key := r.URL.Query().Get("edit"); key != "" && p.canEdit {
				if i := ruleByKey(p.config, key); i >= 0 {
					p.rule = ruleFormOf(&p.config.Rules[i])
				}
			}
		})
	})
	h.HandleFunc("GET "+prefix+"/balancing", func(w http.ResponseWriter, r *http.Request) {
		m.page(h, w, r, "balancing", func(p *pageData) {
			if id := r.URL.Query().Get("edit"); id != "" && p.canEdit {
				if g := p.config.Group(id); g != nil {
					p.group = groupFormOf(g)
				}
			}
		})
	})
	h.HandleFunc("GET "+prefix+"/cache", func(w http.ResponseWriter, r *http.Request) { m.page(h, w, r, "cache", nil) })
	h.HandleFunc("GET "+prefix, func(w http.ResponseWriter, r *http.Request) {
		if s, ok := h.Site(w, r); ok {
			http.Redirect(w, r, tabURL(s.Domain, "routing"), http.StatusFound)
		}
	})
	h.HandleFunc("POST "+prefix+"/routing", func(w http.ResponseWriter, r *http.Request) { m.saveRule(h, w, r) })
	h.HandleFunc("POST "+prefix+"/routing/delete", func(w http.ResponseWriter, r *http.Request) { m.deleteRule(h, w, r) })
	h.HandleFunc("POST "+prefix+"/balancing", func(w http.ResponseWriter, r *http.Request) { m.saveGroup(h, w, r) })
	h.HandleFunc("POST "+prefix+"/balancing/delete", func(w http.ResponseWriter, r *http.Request) { m.deleteGroup(h, w, r) })
}

// pageData : ce qu'un onglet montre.
type pageData struct {
	config  *Config
	names   []string // domaines servis par le site
	canEdit bool
	// rule, group : formulaire ouvert (nil : formulaire d'ajout vide).
	rule  *ruleForm
	group *groupForm
	// failure : refus du dernier envoi, montré au-dessus du formulaire.
	failure string
}

// load : document et domaines du site de la requête ; la réponse est écrite si ok est faux.
func (m *Module) load(h module.PanelHost, w http.ResponseWriter, r *http.Request) (module.SiteRef, *pageData, bool) {
	s, ok := h.Site(w, r)
	if !ok {
		return s, nil, false
	}
	st, err := Load(r.Context(), h.DB(), s.ID)
	if err != nil || st == nil {
		// Site coché sans document lisible : rien à montrer, et rien à deviner.
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return s, nil, false
	}
	ps, err := m.host.Site(r.Context(), s.ID)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return s, nil, false
	}
	return s, &pageData{config: st.Config, names: ps.Names, canEdit: CanEdit(h.User(r))}, true
}

// page rend un onglet ; prepare ouvre un formulaire de modification.
func (m *Module) page(h module.PanelHost, w http.ResponseWriter, r *http.Request, tab string, prepare func(*pageData)) {
	s, p, ok := m.load(h, w, r)
	if !ok {
		return
	}
	if prepare != nil {
		prepare(p)
	}
	h.RenderSite(w, r, templateDir+tab+".html.twig", s, view(h, r, s, p))
}

// posted : contrôles communs aux formulaires (jeton, droit d'écrire). La réponse est écrite si ok
// est faux.
func (m *Module) posted(h module.PanelHost, w http.ResponseWriter, r *http.Request, tab string) (module.SiteRef, *pageData, bool) {
	s, p, ok := m.load(h, w, r)
	if !ok {
		return s, nil, false
	}
	if !h.ValidCSRF(r, csrfID, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return s, nil, false
	}
	if !p.canEdit {
		// Un Client lit (décision D1) ; Module.Save le refuserait aussi.
		h.Flash(r, "danger", h.Translate(r, MsgReadOnly))
		http.Redirect(w, r, tabURL(s.Domain, tab), http.StatusFound)
		return s, nil, false
	}
	return s, p, true
}

// apply enregistre le document modifié. Refus : l'onglet est rendu de nouveau avec le formulaire
// tel qu'il a été envoyé et le message, et rien n'a changé. Réussite : retour à l'onglet.
func (m *Module) apply(h module.PanelHost, w http.ResponseWriter, r *http.Request, s module.SiteRef, p *pageData, tab string, next *Config, done string, event string, audit map[string]any) {
	// Sans l'annulation de la requête : un vhost en cours d'écriture va au bout, ou revient en
	// arrière, même si le navigateur part.
	err := m.Save(context.WithoutCancel(r.Context()), h.User(r), s.ID, next)
	if err != nil {
		m.refused(h, w, r, s, p, tab, err)
		return
	}
	audit["site"] = s.Domain
	h.Audit(r, event, audit)
	h.Flash(r, "success", h.Translate(r, done))
	http.Redirect(w, r, tabURL(s.Domain, tab), http.StatusFound)
}

// refused rend l'onglet avec le refus.
func (m *Module) refused(h module.PanelHost, w http.ResponseWriter, r *http.Request, s module.SiteRef, p *pageData, tab string, err error) {
	var pe *module.ProxyError
	if !errors.As(err, &pe) {
		// Panne (base, commande root) : pas de détail technique dans la page.
		pe = &module.ProxyError{Message: "The change could not be applied."}
	}
	p.failure = pe.Text(func(msg string) string { return h.Translate(r, msg) })
	w.WriteHeader(http.StatusUnprocessableEntity)
	h.RenderSite(w, r, templateDir+tab+".html.twig", s, view(h, r, s, p))
}

// --- Règles -------------------------------------------------------------------------------

// ruleForm : formulaire d'une règle, tel que le navigateur l'envoie ou tel qu'il est rempli
// depuis une règle enregistrée.
type ruleForm struct {
	// Key : règle modifiée (« domaine|chemin ») ; vide : règle ajoutée.
	Key                                 string
	Domain, Path, Group, Preset         string
	RewriteMode, RewriteTo, Host        string
	HeaderAction, HeaderName, HeaderVal [MaxHeaders]string
}

func ruleKey(r *Rule) string { return r.Domain + "|" + r.Path }

func ruleByKey(c *Config, key string) int {
	domain, path, ok := strings.Cut(key, "|")
	if !ok {
		return -1
	}
	return c.Rule(domain, path)
}

func ruleFormOf(r *Rule) *ruleForm {
	f := &ruleForm{Key: ruleKey(r), Domain: r.Domain, Path: r.Path, Group: r.Group, Preset: r.Preset, RewriteMode: r.Rewrite.Mode, RewriteTo: r.Rewrite.To, Host: r.Host}
	for i, h := range r.Headers {
		if i < MaxHeaders {
			f.HeaderAction[i], f.HeaderName[i], f.HeaderVal[i] = h.Action, h.Name, h.Value
		}
	}
	return f
}

// readRuleForm lit le formulaire envoyé, sans rien juger : espaces retirés autour des valeurs.
func readRuleForm(r *http.Request) *ruleForm {
	v := func(name string) string { return strings.TrimSpace(r.PostFormValue(name)) }
	f := &ruleForm{Key: r.PostFormValue("key"), Domain: v("domain"), Path: v("path"), Group: v("group"), Preset: v("preset"),
		RewriteMode: v("rewrite"), RewriteTo: v("rewrite_to"), Host: v("host")}
	for i := 0; i < MaxHeaders; i++ {
		n := strconv.Itoa(i)
		f.HeaderAction[i], f.HeaderName[i], f.HeaderVal[i] = v("header_action_"+n), v("header_name_"+n), v("header_value_"+n)
	}
	return f
}

// trimSlashes : chemin sans « / » final (« / » reste « / »).
func trimSlashes(p string) string {
	if t := strings.TrimRight(p, "/"); t != "" {
		return t
	}
	if p != "" {
		return "/"
	}
	return ""
}

// rule : règle du formulaire. Seules des mises en forme sans risque sont faites ici (barre
// finale, casse d'un nom d'hôte, lignes d'en-têtes vides) ; tout le reste est jugé par
// Config.Validate. old : règle modifiée (nil pour un ajout).
func (f *ruleForm) rule(old *Rule) Rule {
	r := Rule{Domain: strings.ToLower(f.Domain), Path: trimSlashes(f.Path), Group: f.Group, Preset: f.Preset,
		Rewrite: Rewrite{Mode: f.RewriteMode}, Host: strings.ToLower(f.Host)}
	if old != nil && old.Domain == "" && old.Path == "/" {
		r.Domain, r.Path = "", "/" // la règle par défaut garde son domaine et son chemin
	}
	if r.Rewrite.Mode == RewriteReplace {
		to := f.RewriteTo
		switch {
		case r.Path != "/":
			to = trimSlashes(to)
		case to != "" && !strings.HasSuffix(to, "/") && (old == nil || old.Rewrite.To != to):
			// Règle du chemin / : le « / » de tête est remplacé tel quel. Un chemin saisi sans
			// barre finale collerait la suite à son dernier segment (« /app » : « /page »
			// deviendrait « /apppage ») : la barre est ajoutée. Un chemin déjà en place, repris
			// d'un reverse proxy simple, n'est pas retouché.
			to += "/"
		}
		r.Rewrite.To = to
	}
	for i := 0; i < MaxHeaders; i++ {
		if f.HeaderName[i] == "" && f.HeaderVal[i] == "" {
			continue
		}
		h := Header{Action: f.HeaderAction[i], Name: f.HeaderName[i], Value: f.HeaderVal[i]}
		if h.Action == HeaderRemove {
			h.Value = ""
		}
		r.Headers = append(r.Headers, h)
	}
	return r
}

func (m *Module) saveRule(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, p, ok := m.posted(h, w, r, "routing")
	if !ok {
		return
	}
	f := readRuleForm(r)
	p.rule = f
	next := p.config.Clone()
	var rule Rule
	if f.Key == "" {
		rule = f.rule(nil)
		next.Rules = append(next.Rules, rule)
	} else {
		i := ruleByKey(next, f.Key)
		if i < 0 {
			p.rule = nil
			m.refused(h, w, r, s, p, "routing", &module.ProxyError{Code: module.ProxyInvalid, Message: MsgRuleGone})
			return
		}
		rule = f.rule(&next.Rules[i])
		next.Rules[i] = rule
	}
	m.apply(h, w, r, s, p, "routing", next, MsgRuleSaved, EventRule, map[string]any{"domain": rule.Domain, "path": rule.Path, "group": rule.Group,
		"preset": rule.Preset, "rewrite": rule.Rewrite.Mode, "headers": len(rule.Headers), "new": f.Key == ""})
}

func (m *Module) deleteRule(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, p, ok := m.posted(h, w, r, "routing")
	if !ok {
		return
	}
	next := p.config.Clone()
	i := ruleByKey(next, r.PostFormValue("key"))
	switch {
	case i < 0:
		m.refused(h, w, r, s, p, "routing", &module.ProxyError{Code: module.ProxyInvalid, Message: MsgRuleGone})
		return
	case next.Rules[i].Domain == "" && next.Rules[i].Path == "/":
		m.refused(h, w, r, s, p, "routing", &module.ProxyError{Code: module.ProxyInvalid, Message: MsgRuleDefault})
		return
	}
	gone := next.Rules[i]
	next.Rules = append(next.Rules[:i], next.Rules[i+1:]...)
	m.apply(h, w, r, s, p, "routing", next, MsgRuleDeleted, EventRuleDelete, map[string]any{"domain": gone.Domain, "path": gone.Path, "group": gone.Group})
}

// --- Groupes ------------------------------------------------------------------------------

// groupForm : formulaire d'un groupe (un backend jusqu'au lot P2).
type groupForm struct {
	// ID : groupe modifié ; vide : groupe ajouté.
	ID                       string
	Name, Scheme, Host, Port string
}

func groupFormOf(g *Group) *groupForm {
	f := &groupForm{ID: g.ID, Name: g.Name, Scheme: g.Scheme}
	if len(g.Backends) > 0 {
		f.Host, f.Port = g.Backends[0].Host, strconv.Itoa(g.Backends[0].Port)
	}
	return f
}

func readGroupForm(r *http.Request) *groupForm {
	v := func(name string) string { return strings.TrimSpace(r.PostFormValue(name)) }
	return &groupForm{ID: r.PostFormValue("id"), Name: v("name"), Scheme: v("scheme"), Host: v("host"), Port: v("port")}
}

// backendHost : adresse saisie, mise en forme : casse d'un nom, crochets d'une adresse IPv6,
// écriture canonique d'une adresse IP. Le contrôle reste à Config.Validate.
func backendHost(raw string) string {
	host := strings.ToLower(raw)
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	if a, err := netip.ParseAddr(host); err == nil && a.Zone() == "" {
		return a.String()
	}
	return host
}

func (m *Module) saveGroup(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, p, ok := m.posted(h, w, r, "balancing")
	if !ok {
		return
	}
	f := readGroupForm(r)
	p.group = f
	port, err := strconv.Atoi(f.Port)
	if err != nil {
		m.refused(h, w, r, s, p, "balancing", &module.ProxyError{Code: module.ProxyInvalid, Message: MsgPortNotNumber})
		return
	}
	next := p.config.Clone()
	backend := Backend{Host: backendHost(f.Host), Port: port, Weight: 1, Role: RoleActive}
	id := f.ID
	if id == "" {
		if id = next.NextGroupID(); id == "" {
			m.refused(h, w, r, s, p, "balancing", &module.ProxyError{Code: module.ProxyInvalid, Message: MsgGroupsFull})
			return
		}
		next.Groups = append(next.Groups, Group{ID: id, Name: f.Name, Scheme: f.Scheme, Method: MethodRoundRobin, Backends: []Backend{backend}})
	} else {
		g := next.Group(id)
		if g == nil {
			p.group = nil
			m.refused(h, w, r, s, p, "balancing", &module.ProxyError{Code: module.ProxyInvalid, Message: MsgGroupGone})
			return
		}
		g.Name, g.Scheme, g.Backends = f.Name, f.Scheme, []Backend{backend}
	}
	m.apply(h, w, r, s, p, "balancing", next, MsgGroupSaved, EventGroup, map[string]any{"group": id, "name": f.Name, "backend": f.Scheme + "://" + backend.Address(), "new": f.ID == ""})
}

func (m *Module) deleteGroup(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, p, ok := m.posted(h, w, r, "balancing")
	if !ok {
		return
	}
	next := p.config.Clone()
	id := r.PostFormValue("id")
	at := -1
	for i := range next.Groups {
		if next.Groups[i].ID == id {
			at = i
		}
	}
	if at < 0 {
		m.refused(h, w, r, s, p, "balancing", &module.ProxyError{Code: module.ProxyInvalid, Message: MsgGroupGone})
		return
	}
	for _, ru := range next.Rules {
		if ru.Group == id {
			m.refused(h, w, r, s, p, "balancing", &module.ProxyError{Code: module.ProxyInvalid, Message: MsgGroupUsed})
			return
		}
	}
	gone := next.Groups[at]
	next.Groups = append(next.Groups[:at], next.Groups[at+1:]...)
	m.apply(h, w, r, s, p, "balancing", next, MsgGroupDeleted, EventGroupDelete, map[string]any{"group": id, "name": gone.Name})
}

// --- Vue ----------------------------------------------------------------------------------

// Libellés des valeurs des listes fermées (anglais, traduits par le catalogue).
var (
	presetLabels = map[string]string{PresetHTTP: "HTTP", PresetWebSocket: "WebSocket", PresetSSE: "SSE", PresetGRPC: "gRPC"}
	presetHints  = map[string]string{
		PresetHTTP:      "Pages and API calls: the backend has 60 seconds to answer.",
		PresetWebSocket: "Long connections: up to one hour without traffic.",
		PresetSSE:       "Event stream: each event is sent as soon as it arrives, up to one hour without traffic.",
		PresetGRPC:      "gRPC calls and streams, over HTTP/2. The path is never rewritten.",
	}
	presetOrder   = []string{PresetHTTP, PresetWebSocket, PresetSSE, PresetGRPC}
	rewriteLabels = map[string]string{RewriteKeep: "Keep the path", RewriteStrip: "Remove the path of the rule", RewriteReplace: "Replace the path of the rule"}
	rewriteOrder  = []string{RewriteKeep, RewriteStrip, RewriteReplace}
	headerLabels  = map[string]string{HeaderSend: "Send to the backend", HeaderRemove: "Remove from the response", HeaderAdd: "Add to the response"}
	headerOrder   = []string{HeaderSend, HeaderRemove, HeaderAdd}
	methodLabels  = map[string]string{MethodRoundRobin: "Round robin"}
	roleLabels    = map[string]string{RoleActive: "Active"}
)

// choices : options d'une liste, dans l'ordre, celle de valeur selected cochée.
func choices(tr func(string) string, order []string, labels map[string]string, selected string) []any {
	out := []any{}
	for _, k := range order {
		out = append(out, map[string]any{"value": k, "label": tr(labels[k]), "selected": k == selected})
	}
	return out
}

// view : données des trois gabarits.
func view(h module.PanelHost, r *http.Request, s module.SiteRef, p *pageData) map[string]any {
	tr := func(msg string) string { return h.Translate(r, msg) }
	c := p.config
	served := map[string]bool{}
	for _, n := range p.names {
		served[n] = true
	}
	used := map[string]int{}
	for _, ru := range c.Rules {
		used[ru.Group]++
	}
	groups := []any{}
	for _, g := range c.Groups {
		backends := []any{}
		for _, b := range g.Backends {
			backends = append(backends, map[string]any{"address": b.Address(), "byName": b.IsName(), "weight": strconv.Itoa(b.Weight), "role": tr(roleLabels[b.Role])})
		}
		groups = append(groups, map[string]any{"id": g.ID, "name": g.Name, "scheme": g.Scheme, "method": tr(methodLabels[g.Method]), "backends": backends,
			"rules": strconv.Itoa(used[g.ID]), "used": used[g.ID] > 0, "editUrl": tabURL(s.Domain, "balancing") + "?edit=" + g.ID + "#group-form"})
	}
	rules := []any{}
	for i := range c.Rules {
		ru := &c.Rules[i]
		name := ru.Group
		if g := c.Group(ru.Group); g != nil {
			name = g.Name
		}
		rules = append(rules, map[string]any{"key": ruleKey(ru), "domain": ru.Domain, "path": ru.Path, "group": name, "preset": tr(presetLabels[ru.Preset]),
			"timeout": strconv.Itoa(presetTimeout[ru.Preset]), "rewrite": ru.Rewrite.Mode, "rewriteTo": ru.Rewrite.To, "host": ru.Host,
			"headers": strconv.Itoa(len(ru.Headers)), "hasHeaders": len(ru.Headers) > 0, "isDefault": ru.Domain == "" && ru.Path == "/",
			"stale":   ru.Domain != "" && !served[ru.Domain],
			"editUrl": tabURL(s.Domain, "routing") + "?edit=" + ruleKeyQuery(ru) + "#rule-form"})
	}
	data := map[string]any{"groups": groups, "rules": rules, "canEdit": p.canEdit, "csrfId": csrfID, "failure": p.failure,
		"routingUrl": tabURL(s.Domain, "routing"), "balancingUrl": tabURL(s.Domain, "balancing"),
		"rulesFull": len(c.Rules) >= MaxRules, "groupsFull": len(c.Groups) >= MaxGroups,
		"maxRules": strconv.Itoa(MaxRules), "maxGroups": strconv.Itoa(MaxGroups), "maxHeaders": strconv.Itoa(MaxHeaders)}

	// Formulaire d'une règle : celui envoyé ou ouvert, sinon un ajout vide.
	rf := p.rule
	if rf == nil {
		rf = &ruleForm{Group: c.Groups[0].ID, Preset: PresetHTTP, RewriteMode: RewriteKeep}
	}
	isDefault := rf.Key == "|/"
	domains := []any{map[string]any{"value": "", "label": tr("All domains"), "selected": rf.Domain == ""}}
	listed := false
	for _, n := range p.names {
		domains = append(domains, map[string]any{"value": n, "label": n, "selected": n == rf.Domain})
		listed = listed || n == rf.Domain
	}
	if rf.Domain != "" && !listed {
		// Domaine retiré du site depuis : montré, pour que la règle se lise ; refusé à l'envoi.
		domains = append(domains, map[string]any{"value": rf.Domain, "label": rf.Domain, "selected": true})
	}
	groupChoices := []any{}
	for _, g := range c.Groups {
		groupChoices = append(groupChoices, map[string]any{"value": g.ID, "label": g.Name, "selected": g.ID == rf.Group})
	}
	presetChoices := []any{}
	for _, k := range presetOrder {
		presetChoices = append(presetChoices, map[string]any{"value": k, "label": tr(presetLabels[k]), "hint": tr(presetHints[k]), "selected": k == rf.Preset})
	}
	rows := []any{}
	advanced := rf.RewriteMode != RewriteKeep && rf.RewriteMode != "" || rf.Host != ""
	for i := 0; i < MaxHeaders; i++ {
		action := rf.HeaderAction[i]
		if action == "" {
			action = HeaderSend
		}
		advanced = advanced || rf.HeaderName[i] != "" || rf.HeaderVal[i] != ""
		rows = append(rows, map[string]any{"n": strconv.Itoa(i), "number": strconv.Itoa(i + 1), "actions": choices(tr, headerOrder, headerLabels, action),
			"name": rf.HeaderName[i], "value": rf.HeaderVal[i]})
	}
	data["ruleForm"] = map[string]any{"key": rf.Key, "editing": rf.Key != "", "isDefault": isDefault, "domains": domains, "path": rf.Path, "groups": groupChoices,
		"presets": presetChoices, "rewrites": choices(tr, rewriteOrder, rewriteLabels, rf.RewriteMode), "rewriteTo": rf.RewriteTo, "host": rf.Host,
		"headers": rows, "advanced": advanced}

	gf := p.group
	if gf == nil {
		gf = &groupForm{Scheme: SchemeHTTP}
	}
	data["groupForm"] = map[string]any{"id": gf.ID, "editing": gf.ID != "", "name": gf.Name, "host": gf.Host, "port": gf.Port,
		"schemes": []any{map[string]any{"value": SchemeHTTP, "label": "HTTP", "selected": gf.Scheme != SchemeHTTPS},
			map[string]any{"value": SchemeHTTPS, "label": "HTTPS", "selected": gf.Scheme == SchemeHTTPS}}}
	return data
}

// ruleKeyQuery : clé d'une règle dans une adresse (« | » et « / » n'y ont pas besoin de codage ;
// domaine et chemin sont contrôlés).
func ruleKeyQuery(r *Rule) string { return strings.ReplaceAll(ruleKey(r), "|", "%7C") }
