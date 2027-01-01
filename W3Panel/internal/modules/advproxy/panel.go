package advproxy

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/module"
	"w3panel/internal/proxyconf"
)

// Onglets Routing, Load Balancing et Cache d'un proxy avancé.
//
// L'onglet Routing règle les règles (lot P1) ; l'onglet Load Balancing règle les groupes et leurs
// backends, et montre l'état observé de chaque backend (lot P2) ; l'onglet Cache est dans
// cache_panel.go (lot P3). Chaque formulaire modifie une
// copie du document enregistré et la rend à Module.Save : contrôle, rendu, « nginx -t »,
// rechargement, retour arrière. Tous ceux qui ont accès au site lisent ; seuls les
// administrateurs et les gestionnaires de sites changent (décision D1). Le navigateur n'envoie
// que des valeurs de formulaire : aucune n'entre dans le vhost sans passer par Config.Validate.

const (
	templateDir = "Module/Advproxy/"
	csrfID      = "advproxy"
)

// Événements d'audit.
const (
	EventRule          = "ADVPROXY_RULE"
	EventRuleDelete    = "ADVPROXY_RULE_DELETE"
	EventGroup         = "ADVPROXY_GROUP"
	EventGroupDelete   = "ADVPROXY_GROUP_DELETE"
	EventBackend       = "ADVPROXY_BACKEND"
	EventBackendDelete = "ADVPROXY_BACKEND_DELETE"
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

	MsgBackendSaved      = "The backend was saved."
	MsgBackendDeleted    = "The backend was removed."
	MsgBackendGone       = "This backend no longer exists."
	MsgBackendLast       = "A group keeps at least one backend: remove the group instead."
	MsgBackendsFull      = "A group has at most 20 backends."
	MsgWeightNotNumber   = "The weight of a backend is between 1 and 100."
	MsgMaxConnsNotNumber = "The connection limit is between 1 and 100000, or empty for no limit."
)

var (
	_ module.ProxyModule    = (*Module)(nil)
	_ module.PanelModule    = (*Module)(nil)
	_ module.SiteTabsModule = (*Module)(nil)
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
			if !p.canEdit {
				return
			}
			q := r.URL.Query()
			if g := p.config.Group(q.Get("edit")); g != nil {
				p.group = groupFormOf(g)
			}
			// « ?backend=<groupe>|<adresse> » ouvre un backend ; « ?group=<groupe> » prépare un ajout.
			if id, key, ok := strings.Cut(q.Get("backend"), "|"); ok {
				if g := p.config.Group(id); g != nil {
					if i := backendByKey(g, key); i >= 0 {
						p.backend = backendFormOf(g, &g.Backends[i])
					}
				}
			} else if g := p.config.Group(q.Get("group")); g != nil {
				p.backend = &backendForm{Group: g.ID, Weight: "1", Role: proxyconf.RoleActive}
			}
		})
	})
	m.registerCache(h, prefix)
	h.HandleFunc("GET "+prefix, func(w http.ResponseWriter, r *http.Request) {
		if s, ok := h.Site(w, r); ok {
			http.Redirect(w, r, tabURL(s.Domain, "routing"), http.StatusFound)
		}
	})
	h.HandleFunc("POST "+prefix+"/routing", func(w http.ResponseWriter, r *http.Request) { m.saveRule(h, w, r) })
	h.HandleFunc("POST "+prefix+"/routing/delete", func(w http.ResponseWriter, r *http.Request) { m.deleteRule(h, w, r) })
	h.HandleFunc("POST "+prefix+"/balancing", func(w http.ResponseWriter, r *http.Request) { m.saveGroup(h, w, r) })
	h.HandleFunc("POST "+prefix+"/balancing/delete", func(w http.ResponseWriter, r *http.Request) { m.deleteGroup(h, w, r) })
	h.HandleFunc("POST "+prefix+"/balancing/backend", func(w http.ResponseWriter, r *http.Request) { m.saveBackend(h, w, r) })
	h.HandleFunc("POST "+prefix+"/balancing/backend/delete", func(w http.ResponseWriter, r *http.Request) { m.deleteBackend(h, w, r) })
}

// pageData : ce qu'un onglet montre.
type pageData struct {
	config  *proxyconf.Config
	names   []string // domaines servis par le site
	canEdit bool
	// rule, group, backend : formulaire ouvert (nil : formulaire d'ajout vide).
	rule    *ruleForm
	group   *groupForm
	backend *backendForm
	// status : état observé des backends, par groupe (onglet Load Balancing) ; logUnread : le
	// journal d'accès n'a pas pu être lu.
	status    map[string]proxyconf.GroupStatus
	logUnread bool
	siteID    int64
	// observedAt : instant de la lecture du journal, d'où partent les anciennetés montrées.
	observedAt time.Time
	// Onglet Cache : règle de cache ouverte, réglages avancés et champs tels qu'ils ont été
	// envoyés, répartition des états lue dans le journal, taille par défaut d'une zone.
	cacheRule     *cacheRuleForm
	cacheSettings *cacheSettingsForm
	cacheExclude  string
	cachePurge    string
	cacheStats    proxyconf.CacheStats
	cacheDefault  int
	// failure : refus du dernier envoi, montré au-dessus du formulaire.
	failure string
}

// load : document et domaines du site de la requête ; la réponse est écrite si ok est faux.
func (m *Module) load(h module.PanelHost, w http.ResponseWriter, r *http.Request) (module.SiteRef, *pageData, bool) {
	s, ok := h.Site(w, r)
	if !ok {
		return s, nil, false
	}
	p, err := m.proxy(r.Context(), s.ID)
	if err != nil {
		// Site coché sans document lisible : rien à montrer, et rien à deviner.
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return s, nil, false
	}
	return s, &pageData{config: p.Config, names: p.Names, canEdit: CanEdit(h.User(r)), siteID: s.ID}, true
}

// observe lit l'état des backends dans le journal d'accès du site (onglet Load Balancing). Un
// journal illisible ou absent ne coûte pas la page : les backends sont montrés sans état.
func (m *Module) observe(r *http.Request, p *pageData) {
	content, err := m.host.AccessLog(r.Context(), p.siteID, proxyconf.StatusLines)
	p.logUnread = err != nil
	p.observedAt = now()
	p.status = proxyconf.Observe(p.config, p.siteID, proxyconf.ParseAccessLog(content), p.observedAt)
}

// age : ancienneté d'un instant, en clair (« 3 min ago »). Une page de module ne reçoit pas le
// fuseau horaire de l'utilisateur : une ancienneté se lit sans lui, et c'est elle qui compte pour
// l'état d'un backend.
func age(tr func(string) string, d time.Duration) string {
	if d < 0 {
		d = 0
	}
	var n time.Duration
	var label string
	switch {
	case d < time.Minute:
		n, label = d/time.Second, "%count% s ago"
	case d < time.Hour:
		n, label = d/time.Minute, "%count% min ago"
	case d < 24*time.Hour:
		n, label = d/time.Hour, "%count% h ago"
	default:
		n, label = d/(24*time.Hour), "%count% d ago"
	}
	return strings.ReplaceAll(tr(label), "%count%", strconv.FormatInt(int64(n), 10))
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
	m.read(r, p, tab)
	h.RenderSite(w, r, templateDir+tab+".html.twig", s, view(h, r, s, p))
}

// read : ce qu'un onglet lit en plus du document (journal d'accès du site).
func (m *Module) read(r *http.Request, p *pageData, tab string) {
	switch tab {
	case "balancing":
		m.observe(r, p)
	case "cache":
		m.observeCache(r, p)
	}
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
func (m *Module) apply(h module.PanelHost, w http.ResponseWriter, r *http.Request, s module.SiteRef, p *pageData, tab string, next *proxyconf.Config, done string, event string, audit map[string]any) {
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
	var pe *proxyconf.Error
	if !errors.As(err, &pe) {
		// Panne (base, commande root) : pas de détail technique dans la page.
		pe = &proxyconf.Error{Message: "The change could not be applied."}
	}
	p.failure = pe.Text(func(msg string) string { return h.Translate(r, msg) })
	m.read(r, p, tab)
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
	HeaderAction, HeaderName, HeaderVal [proxyconf.MaxHeaders]string
}

func ruleKey(r *proxyconf.Rule) string { return r.Domain + "|" + r.Path }

func ruleByKey(c *proxyconf.Config, key string) int {
	domain, path, ok := strings.Cut(key, "|")
	if !ok {
		return -1
	}
	return c.Rule(domain, path)
}

func ruleFormOf(r *proxyconf.Rule) *ruleForm {
	f := &ruleForm{Key: ruleKey(r), Domain: r.Domain, Path: r.Path, Group: r.Group, Preset: r.Preset, RewriteMode: r.Rewrite.Mode, RewriteTo: r.Rewrite.To, Host: r.Host}
	for i, h := range r.Headers {
		if i < proxyconf.MaxHeaders {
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
	for i := 0; i < proxyconf.MaxHeaders; i++ {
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
func (f *ruleForm) rule(old *proxyconf.Rule) proxyconf.Rule {
	r := proxyconf.Rule{Domain: strings.ToLower(f.Domain), Path: trimSlashes(f.Path), Group: f.Group, Preset: f.Preset,
		Rewrite: proxyconf.Rewrite{Mode: f.RewriteMode}, Host: strings.ToLower(f.Host)}
	if old != nil && old.Domain == "" && old.Path == "/" {
		r.Domain, r.Path = "", "/" // la règle par défaut garde son domaine et son chemin
	}
	if r.Rewrite.Mode == proxyconf.RewriteReplace {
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
	for i := 0; i < proxyconf.MaxHeaders; i++ {
		if f.HeaderName[i] == "" && f.HeaderVal[i] == "" {
			continue
		}
		h := proxyconf.Header{Action: f.HeaderAction[i], Name: f.HeaderName[i], Value: f.HeaderVal[i]}
		if h.Action == proxyconf.HeaderRemove {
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
	var rule proxyconf.Rule
	if f.Key == "" {
		rule = f.rule(nil)
		next.Rules = append(next.Rules, rule)
	} else {
		i := ruleByKey(next, f.Key)
		if i < 0 {
			p.rule = nil
			m.refused(h, w, r, s, p, "routing", &proxyconf.Error{Code: proxyconf.CodeInvalid, Message: MsgRuleGone})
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
		m.refused(h, w, r, s, p, "routing", &proxyconf.Error{Code: proxyconf.CodeInvalid, Message: MsgRuleGone})
		return
	case next.Rules[i].Domain == "" && next.Rules[i].Path == "/":
		m.refused(h, w, r, s, p, "routing", &proxyconf.Error{Code: proxyconf.CodeInvalid, Message: MsgRuleDefault})
		return
	}
	gone := next.Rules[i]
	next.Rules = append(next.Rules[:i], next.Rules[i+1:]...)
	m.apply(h, w, r, s, p, "routing", next, MsgRuleDeleted, EventRuleDelete, map[string]any{"domain": gone.Domain, "path": gone.Path, "group": gone.Group})
}

// --- Groupes ------------------------------------------------------------------------------

// groupForm : formulaire d'un groupe. Host et Port : premier backend d'un groupe ajouté ; les
// backends d'un groupe en place se règlent par leur propre formulaire.
type groupForm struct {
	// ID : groupe modifié ; vide : groupe ajouté.
	ID                               string
	Name, Scheme, Method, Host, Port string
}

func groupFormOf(g *proxyconf.Group) *groupForm {
	return &groupForm{ID: g.ID, Name: g.Name, Scheme: g.Scheme, Method: g.Method}
}

func readGroupForm(r *http.Request) *groupForm {
	v := func(name string) string { return strings.TrimSpace(r.PostFormValue(name)) }
	return &groupForm{ID: r.PostFormValue("id"), Name: v("name"), Scheme: v("scheme"), Method: v("method"), Host: v("host"), Port: v("port")}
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

func invalidForm(msg string) error {
	return &proxyconf.Error{Code: proxyconf.CodeInvalid, Message: msg}
}

func (m *Module) saveGroup(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, p, ok := m.posted(h, w, r, "balancing")
	if !ok {
		return
	}
	f := readGroupForm(r)
	p.group = f
	next := p.config.Clone()
	id := f.ID
	audit := map[string]any{"name": f.Name, "scheme": f.Scheme, "method": f.Method, "new": id == ""}
	if id == "" {
		port, err := strconv.Atoi(f.Port)
		if err != nil {
			m.refused(h, w, r, s, p, "balancing", invalidForm(MsgPortNotNumber))
			return
		}
		if id = next.NextGroupID(); id == "" {
			m.refused(h, w, r, s, p, "balancing", invalidForm(MsgGroupsFull))
			return
		}
		backend := proxyconf.Backend{Host: backendHost(f.Host), Port: port, Weight: 1, Role: proxyconf.RoleActive}
		next.Groups = append(next.Groups, proxyconf.Group{ID: id, Name: f.Name, Scheme: f.Scheme, Method: f.Method, Backends: []proxyconf.Backend{backend}})
		audit["backend"] = backend.Address()
	} else {
		g := next.Group(id)
		if g == nil {
			p.group = nil
			m.refused(h, w, r, s, p, "balancing", invalidForm(MsgGroupGone))
			return
		}
		g.Name, g.Scheme, g.Method = f.Name, f.Scheme, f.Method
	}
	audit["group"] = id
	m.apply(h, w, r, s, p, "balancing", next, MsgGroupSaved, EventGroup, audit)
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
		m.refused(h, w, r, s, p, "balancing", invalidForm(MsgGroupGone))
		return
	}
	for _, ru := range next.Rules {
		if ru.Group == id {
			m.refused(h, w, r, s, p, "balancing", invalidForm(MsgGroupUsed))
			return
		}
	}
	gone := next.Groups[at]
	next.Groups = append(next.Groups[:at], next.Groups[at+1:]...)
	m.apply(h, w, r, s, p, "balancing", next, MsgGroupDeleted, EventGroupDelete, map[string]any{"group": id, "name": gone.Name})
}

// --- Backends -----------------------------------------------------------------------------

// backendForm : formulaire d'un backend.
type backendForm struct {
	// Group : groupe du backend. Key : backend modifié (« adresse:port ») ; vide : backend ajouté.
	Group, Key                         string
	Host, Port, Weight, Role, MaxConns string
}

func backendFormOf(g *proxyconf.Group, b *proxyconf.Backend) *backendForm {
	f := &backendForm{Group: g.ID, Key: b.Address(), Host: b.Host, Port: strconv.Itoa(b.Port), Weight: strconv.Itoa(b.Weight), Role: b.Role}
	if b.MaxConns > 0 {
		f.MaxConns = strconv.Itoa(b.MaxConns)
	}
	return f
}

func readBackendForm(r *http.Request) *backendForm {
	v := func(name string) string { return strings.TrimSpace(r.PostFormValue(name)) }
	return &backendForm{Group: r.PostFormValue("group"), Key: r.PostFormValue("key"), Host: v("host"), Port: v("port"), Weight: v("weight"), Role: v("role"), MaxConns: v("max_conns")}
}

// backendByKey : indice du backend d'adresse key dans le groupe, -1 s'il n'y est pas.
func backendByKey(g *proxyconf.Group, key string) int {
	for i, b := range g.Backends {
		if b.Address() == key {
			return i
		}
	}
	return -1
}

// backend : backend du formulaire. Seuls les nombres sont lus ici (un champ qui n'en est pas un
// est refusé avec la règle du champ) ; poids vide : 1 ; limite vide : aucune. Le reste est jugé
// par Config.Validate.
func (f *backendForm) backend() (proxyconf.Backend, error) {
	b := proxyconf.Backend{Host: backendHost(f.Host), Role: f.Role, Weight: 1}
	var err error
	if b.Port, err = strconv.Atoi(f.Port); err != nil {
		return b, invalidForm(MsgPortNotNumber)
	}
	if f.Weight != "" {
		if b.Weight, err = strconv.Atoi(f.Weight); err != nil {
			return b, invalidForm(MsgWeightNotNumber)
		}
	}
	if f.MaxConns != "" {
		// « 0 » saisi n'est pas « sans limite » : la limite va de 1 à MaxConnections.
		if b.MaxConns, err = strconv.Atoi(f.MaxConns); err != nil || b.MaxConns < 1 {
			return b, invalidForm(MsgMaxConnsNotNumber)
		}
	}
	return b, nil
}

func (m *Module) saveBackend(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, p, ok := m.posted(h, w, r, "balancing")
	if !ok {
		return
	}
	f := readBackendForm(r)
	p.backend = f
	next := p.config.Clone()
	g := next.Group(f.Group)
	if g == nil {
		p.backend = nil
		m.refused(h, w, r, s, p, "balancing", invalidForm(MsgGroupGone))
		return
	}
	b, err := f.backend()
	if err != nil {
		m.refused(h, w, r, s, p, "balancing", err)
		return
	}
	if f.Key == "" {
		if len(g.Backends) >= proxyconf.MaxBackends {
			m.refused(h, w, r, s, p, "balancing", invalidForm(MsgBackendsFull))
			return
		}
		g.Backends = append(g.Backends, b)
	} else {
		i := backendByKey(g, f.Key)
		if i < 0 {
			p.backend = nil
			m.refused(h, w, r, s, p, "balancing", invalidForm(MsgBackendGone))
			return
		}
		g.Backends[i] = b
	}
	m.apply(h, w, r, s, p, "balancing", next, MsgBackendSaved, EventBackend, map[string]any{"group": g.ID, "backend": b.Address(), "weight": b.Weight,
		"role": b.Role, "maxConns": b.MaxConns, "new": f.Key == ""})
}

func (m *Module) deleteBackend(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, p, ok := m.posted(h, w, r, "balancing")
	if !ok {
		return
	}
	next := p.config.Clone()
	g := next.Group(r.PostFormValue("group"))
	if g == nil {
		m.refused(h, w, r, s, p, "balancing", invalidForm(MsgGroupGone))
		return
	}
	i := backendByKey(g, r.PostFormValue("key"))
	switch {
	case i < 0:
		m.refused(h, w, r, s, p, "balancing", invalidForm(MsgBackendGone))
		return
	case len(g.Backends) == 1:
		m.refused(h, w, r, s, p, "balancing", invalidForm(MsgBackendLast))
		return
	}
	gone := g.Backends[i]
	g.Backends = append(g.Backends[:i], g.Backends[i+1:]...)
	m.apply(h, w, r, s, p, "balancing", next, MsgBackendDeleted, EventBackendDelete, map[string]any{"group": g.ID, "backend": gone.Address()})
}

// --- Vue ----------------------------------------------------------------------------------

// Libellés des valeurs des listes fermées (anglais, traduits par le catalogue).
var (
	presetLabels = map[string]string{proxyconf.PresetHTTP: "HTTP", proxyconf.PresetWebSocket: "WebSocket", proxyconf.PresetSSE: "SSE", proxyconf.PresetGRPC: "gRPC"}
	presetHints  = map[string]string{
		proxyconf.PresetHTTP:      "Pages and API calls: the backend has 60 seconds to answer.",
		proxyconf.PresetWebSocket: "Long connections: up to one hour without traffic.",
		proxyconf.PresetSSE:       "Event stream: each event is sent as soon as it arrives, up to one hour without traffic.",
		proxyconf.PresetGRPC:      "gRPC calls and streams, over HTTP/2. The path is never rewritten.",
	}
	presetOrder   = []string{proxyconf.PresetHTTP, proxyconf.PresetWebSocket, proxyconf.PresetSSE, proxyconf.PresetGRPC}
	rewriteLabels = map[string]string{proxyconf.RewriteKeep: "Keep the path", proxyconf.RewriteStrip: "Remove the path of the rule", proxyconf.RewriteReplace: "Replace the path of the rule"}
	rewriteOrder  = []string{proxyconf.RewriteKeep, proxyconf.RewriteStrip, proxyconf.RewriteReplace}
	headerLabels  = map[string]string{proxyconf.HeaderSend: "Send to the backend", proxyconf.HeaderRemove: "Remove from the response", proxyconf.HeaderAdd: "Add to the response"}
	headerOrder   = []string{proxyconf.HeaderSend, proxyconf.HeaderRemove, proxyconf.HeaderAdd}
	methodLabels  = map[string]string{proxyconf.MethodRoundRobin: "Round robin", proxyconf.MethodLeastConn: "Least connections", proxyconf.MethodIPHash: "IP hash"}
	methodHints   = map[string]string{
		proxyconf.MethodRoundRobin: "Each backend in turn, according to its weight.",
		proxyconf.MethodLeastConn:  "The backend with the fewest requests in progress: for requests of unequal length.",
		proxyconf.MethodIPHash:     "A visitor always reaches the same backend while it answers: for an application that keeps its sessions in memory. No backup backend with this method.",
	}
	methodOrder = []string{proxyconf.MethodRoundRobin, proxyconf.MethodLeastConn, proxyconf.MethodIPHash}
	roleLabels  = map[string]string{proxyconf.RoleActive: "Active", proxyconf.RoleBackup: "Backup", proxyconf.RoleDisabled: "Disabled"}
	roleOrder   = []string{proxyconf.RoleActive, proxyconf.RoleBackup, proxyconf.RoleDisabled}
	stateLabels = map[string]string{proxyconf.StateOnline: "Online", proxyconf.StateFailing: "Failing", proxyconf.StateIdle: "No traffic", proxyconf.StateDisabled: "Disabled", proxyconf.StateUnobserved: "Not observed"}
	stateBadges = map[string]string{proxyconf.StateOnline: "badge-green", proxyconf.StateFailing: "badge-red", proxyconf.StateIdle: "badge-gray", proxyconf.StateDisabled: "badge-gray", proxyconf.StateUnobserved: "badge-gray"}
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
		gs := p.status[g.ID]
		backends := []any{}
		for i, b := range g.Backends {
			row := map[string]any{"key": b.Address(), "address": b.Address(), "byName": b.IsName(), "weight": strconv.Itoa(b.Weight), "role": tr(roleLabels[b.Role]),
				"maxConns": "", "editUrl": tabURL(s.Domain, "balancing") + "?backend=" + url.QueryEscape(g.ID+"|"+b.Address()) + "#backend-form"}
			if b.MaxConns > 0 {
				row["maxConns"] = strconv.Itoa(b.MaxConns)
			}
			if i < len(gs.Backends) {
				st := gs.Backends[i]
				row["state"], row["stateLabel"], row["stateBadge"] = st.State, tr(stateLabels[st.State]), stateBadges[st.State]
				row["hasLastOK"], row["lastOK"] = !st.LastOK.IsZero(), age(tr, p.observedAt.Sub(st.LastOK))
				row["attempts"], row["failures"], row["last"] = strconv.Itoa(st.Attempts), strconv.Itoa(st.Failures), age(tr, p.observedAt.Sub(st.Last))
				row["hasFailures"] = st.Failures > 0
				row["hasMean"], row["mean"] = st.Mean >= 0, strconv.FormatInt(st.Mean.Milliseconds(), 10)
			}
			backends = append(backends, row)
		}
		groups = append(groups, map[string]any{"id": g.ID, "name": g.Name, "scheme": g.Scheme, "method": tr(methodLabels[g.Method]), "backends": backends,
			"rules": strconv.Itoa(used[g.ID]), "used": used[g.ID] > 0, "balanced": g.Balanced(), "single": len(g.Backends) == 1,
			"full": len(g.Backends) >= proxyconf.MaxBackends, "count": strconv.Itoa(len(g.Backends)),
			"unavailable": strconv.Itoa(gs.Unavailable), "unavailableRecent": gs.UnavailableRecent, "lastUnavailable": age(tr, p.observedAt.Sub(gs.LastUnavailable)),
			"editUrl": tabURL(s.Domain, "balancing") + "?edit=" + g.ID + "#group-form",
			"addUrl":  tabURL(s.Domain, "balancing") + "?group=" + g.ID + "#backend-form"})
	}
	rules := []any{}
	for i := range c.Rules {
		ru := &c.Rules[i]
		name := ru.Group
		if g := c.Group(ru.Group); g != nil {
			name = g.Name
		}
		rules = append(rules, map[string]any{"key": ruleKey(ru), "domain": ru.Domain, "path": ru.Path, "group": name, "preset": tr(presetLabels[ru.Preset]),
			"timeout": strconv.Itoa(proxyconf.PresetTimeout[ru.Preset]), "rewrite": ru.Rewrite.Mode, "rewriteTo": ru.Rewrite.To, "host": ru.Host,
			"headers": strconv.Itoa(len(ru.Headers)), "hasHeaders": len(ru.Headers) > 0, "isDefault": ru.Domain == "" && ru.Path == "/",
			"stale":   ru.Domain != "" && !served[ru.Domain],
			"editUrl": tabURL(s.Domain, "routing") + "?edit=" + ruleKeyQuery(ru) + "#rule-form"})
	}
	data := map[string]any{"groups": groups, "rules": rules, "canEdit": p.canEdit, "csrfId": csrfID, "failure": p.failure,
		"routingUrl": tabURL(s.Domain, "routing"), "balancingUrl": tabURL(s.Domain, "balancing"),
		"rulesFull": len(c.Rules) >= proxyconf.MaxRules, "groupsFull": len(c.Groups) >= proxyconf.MaxGroups,
		"maxRules": strconv.Itoa(proxyconf.MaxRules), "maxGroups": strconv.Itoa(proxyconf.MaxGroups), "maxHeaders": strconv.Itoa(proxyconf.MaxHeaders),
		"maxBackends": strconv.Itoa(proxyconf.MaxBackends), "maxWeight": strconv.Itoa(proxyconf.MaxWeight), "maxConnections": strconv.Itoa(proxyconf.MaxConnections),
		"logUnread": p.logUnread, "MaxFails": strconv.Itoa(proxyconf.MaxFails), "FailTimeout": strconv.Itoa(proxyconf.FailTimeout),
		"StatusLines": strconv.Itoa(proxyconf.StatusLines), "statusMinutes": strconv.Itoa(int(proxyconf.StatusRecent.Minutes()))}

	// Formulaire d'une règle : celui envoyé ou ouvert, sinon un ajout vide.
	rf := p.rule
	if rf == nil {
		rf = &ruleForm{Group: c.Groups[0].ID, Preset: proxyconf.PresetHTTP, RewriteMode: proxyconf.RewriteKeep}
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
	advanced := rf.RewriteMode != proxyconf.RewriteKeep && rf.RewriteMode != "" || rf.Host != ""
	for i := 0; i < proxyconf.MaxHeaders; i++ {
		action := rf.HeaderAction[i]
		if action == "" {
			action = proxyconf.HeaderSend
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
		gf = &groupForm{Scheme: proxyconf.SchemeHTTP, Method: proxyconf.MethodRoundRobin}
	}
	methodChoices := []any{}
	for _, k := range methodOrder {
		methodChoices = append(methodChoices, map[string]any{"value": k, "label": tr(methodLabels[k]), "hint": tr(methodHints[k]), "selected": k == gf.Method})
	}
	data["groupForm"] = map[string]any{"id": gf.ID, "editing": gf.ID != "", "name": gf.Name, "host": gf.Host, "port": gf.Port, "methods": methodChoices,
		"schemes": []any{map[string]any{"value": proxyconf.SchemeHTTP, "label": "HTTP", "selected": gf.Scheme != proxyconf.SchemeHTTPS},
			map[string]any{"value": proxyconf.SchemeHTTPS, "label": "HTTPS", "selected": gf.Scheme == proxyconf.SchemeHTTPS}}}

	// Formulaire d'un backend : celui envoyé ou ouvert, sinon un ajout vide au premier groupe.
	bf := p.backend
	if bf == nil {
		bf = &backendForm{Group: c.Groups[0].ID, Weight: "1", Role: proxyconf.RoleActive}
	}
	backendGroups := []any{}
	groupName := bf.Group
	for _, g := range c.Groups {
		backendGroups = append(backendGroups, map[string]any{"value": g.ID, "label": g.Name, "selected": g.ID == bf.Group})
		if g.ID == bf.Group {
			groupName = g.Name
		}
	}
	data["backendForm"] = map[string]any{"group": bf.Group, "groupName": groupName, "key": bf.Key, "editing": bf.Key != "", "groups": backendGroups,
		"host": bf.Host, "port": bf.Port, "weight": bf.Weight, "maxConns": bf.MaxConns, "roles": choices(tr, roleOrder, roleLabels, bf.Role),
		"advanced": bf.MaxConns != ""}
	cacheView(h, r, s, p, data)
	return data
}

// ruleKeyQuery : clé d'une règle dans une adresse (« | » et « / » n'y ont pas besoin de codage ;
// domaine et chemin sont contrôlés).
func ruleKeyQuery(r *proxyconf.Rule) string { return strings.ReplaceAll(ruleKey(r), "|", "%7C") }
