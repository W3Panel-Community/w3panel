package panel

import (
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"w3panel/internal/proxyconf"
)

// Formulaires des onglets Routing et Load Balancing d'un reverse proxy (siteproxypages.go) : règles,
// groupes et backends.

// Messages des formulaires (anglais, clés du catalogue de traductions).
const (
	msgProxyRuleSaved     = "The rule was saved."
	msgProxyRuleDeleted   = "The rule was removed."
	msgProxyRuleGone      = "This rule no longer exists."
	msgProxyRuleDefault   = "The default rule cannot be removed."
	msgProxyGroupSaved    = "The group was saved."
	msgProxyGroupDeleted  = "The group was removed."
	msgProxyGroupGone     = "This group no longer exists."
	msgProxyGroupUsed     = "This group is used by a routing rule: change or remove the rule first."
	msgProxyGroupsFull    = "A proxy has at most 10 groups."
	msgProxyPortNotNumber = "The port is between 1 and 65535."

	msgProxyBackendSaved      = "The backend was saved."
	msgProxyBackendDeleted    = "The backend was removed."
	msgProxyBackendGone       = "This backend no longer exists."
	msgProxyBackendLast       = "A group keeps at least one backend: remove the group instead."
	msgProxyBackendsFull      = "A group has at most 20 backends."
	msgProxyWeightNotNumber   = "The weight of a backend is between 1 and 100."
	msgProxyMaxConnsNotNumber = "The connection limit is between 1 and 100000, or empty for no limit."
	// msgProxyBackendByName : second backend d'un groupe dont le premier est donné par un nom.
	msgProxyBackendByName = "The backend already in this group is given by a host name, and a group of several backends takes only IP addresses. Change that backend first."
)

// --- Règles -------------------------------------------------------------------------------

// proxyRuleForm : formulaire d'une règle, tel que le navigateur l'envoie ou tel qu'il est rempli
// depuis une règle enregistrée.
type proxyRuleForm struct {
	// Key : règle modifiée (« domaine|chemin ») ; vide : règle ajoutée.
	Key                                 string
	Domain, Path, Group, Preset         string
	RewriteMode, RewriteTo, Host        string
	HeaderAction, HeaderName, HeaderVal [proxyconf.MaxHeaders]string
}

func proxyRuleKey(r *proxyconf.Rule) string { return r.Domain + "|" + r.Path }

func proxyRuleByKey(c *proxyconf.Config, key string) int {
	domain, path, ok := strings.Cut(key, "|")
	if !ok {
		return -1
	}
	return c.Rule(domain, path)
}

func proxyRuleFormOf(r *proxyconf.Rule) *proxyRuleForm {
	f := &proxyRuleForm{Key: proxyRuleKey(r), Domain: r.Domain, Path: r.Path, Group: r.Group, Preset: r.Preset, RewriteMode: r.Rewrite.Mode, RewriteTo: r.Rewrite.To, Host: r.Host}
	for i, h := range r.Headers {
		if i < proxyconf.MaxHeaders {
			f.HeaderAction[i], f.HeaderName[i], f.HeaderVal[i] = h.Action, h.Name, h.Value
		}
	}
	return f
}

// proxyNewRuleForm : formulaire d'une règle à ajouter.
func proxyNewRuleForm(c *proxyconf.Config) *proxyRuleForm {
	return &proxyRuleForm{Group: c.Groups[0].ID, Preset: proxyconf.PresetHTTP, RewriteMode: proxyconf.RewriteKeep}
}

// proxyReadRuleForm lit le formulaire envoyé, sans rien juger : espaces retirés autour des valeurs.
func proxyReadRuleForm(r *http.Request) *proxyRuleForm {
	v := func(name string) string { return strings.TrimSpace(r.PostFormValue(name)) }
	f := &proxyRuleForm{Key: r.PostFormValue("key"), Domain: v("domain"), Path: v("path"), Group: v("group"), Preset: v("preset"),
		RewriteMode: v("rewrite"), RewriteTo: v("rewrite_to"), Host: v("host")}
	for i := 0; i < proxyconf.MaxHeaders; i++ {
		n := strconv.Itoa(i)
		f.HeaderAction[i], f.HeaderName[i], f.HeaderVal[i] = v("header_action_"+n), v("header_name_"+n), v("header_value_"+n)
	}
	return f
}

// proxyTrimSlashes : chemin sans « / » final (« / » reste « / »).
func proxyTrimSlashes(d string) string {
	if t := strings.TrimRight(d, "/"); t != "" {
		return t
	}
	if d != "" {
		return "/"
	}
	return ""
}

// rule : règle du formulaire. Seules des mises en forme sans risque sont faites ici (barre
// finale, casse d'un nom d'hôte, lignes d'en-têtes vides) ; tout le reste est jugé par
// Config.Validate. old : règle modifiée (nil pour un ajout).
func (f *proxyRuleForm) rule(old *proxyconf.Rule) proxyconf.Rule {
	r := proxyconf.Rule{Domain: strings.ToLower(f.Domain), Path: proxyTrimSlashes(f.Path), Group: f.Group, Preset: f.Preset,
		Rewrite: proxyconf.Rewrite{Mode: f.RewriteMode}, Host: strings.ToLower(f.Host)}
	if old != nil && old.Domain == "" && old.Path == "/" {
		r.Domain, r.Path = "", "/" // la règle par défaut garde son domaine et son chemin
	}
	if r.Rewrite.Mode == proxyconf.RewriteReplace {
		to := f.RewriteTo
		switch {
		case r.Path != "/":
			to = proxyTrimSlashes(to)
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

func (p *Panel) proxySaveRule(w http.ResponseWriter, r *http.Request) {
	s, d, ok := p.proxyPosted(w, r, "routing")
	if !ok {
		return
	}
	f := proxyReadRuleForm(r)
	d.rule = f
	next := d.config.Clone()
	var rule proxyconf.Rule
	if f.Key == "" {
		rule = f.rule(nil)
		next.Rules = append(next.Rules, rule)
	} else {
		i := proxyRuleByKey(next, f.Key)
		if i < 0 {
			d.rule = nil
			p.proxyRefused(w, r, s, d, "routing", &proxyconf.Error{Code: proxyconf.CodeInvalid, Message: msgProxyRuleGone})
			return
		}
		rule = f.rule(&next.Rules[i])
		next.Rules[i] = rule
	}
	p.proxyApply(w, r, s, d, "routing", next, msgProxyRuleSaved, EventSiteProxyRule, map[string]any{"domain": rule.Domain, "path": rule.Path, "group": rule.Group,
		"preset": rule.Preset, "rewrite": rule.Rewrite.Mode, "headers": len(rule.Headers), "new": f.Key == ""})
}

func (p *Panel) proxyDeleteRule(w http.ResponseWriter, r *http.Request) {
	s, d, ok := p.proxyPosted(w, r, "routing")
	if !ok {
		return
	}
	next := d.config.Clone()
	i := proxyRuleByKey(next, r.PostFormValue("key"))
	switch {
	case i < 0:
		p.proxyRefused(w, r, s, d, "routing", &proxyconf.Error{Code: proxyconf.CodeInvalid, Message: msgProxyRuleGone})
		return
	case next.Rules[i].Domain == "" && next.Rules[i].Path == "/":
		p.proxyRefused(w, r, s, d, "routing", &proxyconf.Error{Code: proxyconf.CodeInvalid, Message: msgProxyRuleDefault})
		return
	}
	gone := next.Rules[i]
	next.Rules = append(next.Rules[:i], next.Rules[i+1:]...)
	p.proxyApply(w, r, s, d, "routing", next, msgProxyRuleDeleted, EventSiteProxyRuleDelete, map[string]any{"domain": gone.Domain, "path": gone.Path, "group": gone.Group})
}

// --- Groupes ------------------------------------------------------------------------------

// proxyGroupForm : formulaire d'un groupe. Host et Port : premier backend d'un groupe ajouté ; les
// backends d'un groupe en place se règlent par leur propre formulaire.
type proxyGroupForm struct {
	// ID : groupe modifié ; vide : groupe ajouté.
	ID                               string
	Name, Scheme, Method, Host, Port string
}

func proxyGroupFormOf(g *proxyconf.Group) *proxyGroupForm {
	return &proxyGroupForm{ID: g.ID, Name: g.Name, Scheme: g.Scheme, Method: g.Method}
}

// proxyNewGroupForm : formulaire d'un groupe à ajouter.
func proxyNewGroupForm() *proxyGroupForm {
	return &proxyGroupForm{Scheme: proxyconf.SchemeHTTP, Method: proxyconf.MethodRoundRobin}
}

func proxyReadGroupForm(r *http.Request) *proxyGroupForm {
	v := func(name string) string { return strings.TrimSpace(r.PostFormValue(name)) }
	return &proxyGroupForm{ID: r.PostFormValue("id"), Name: v("name"), Scheme: v("scheme"), Method: v("method"), Host: v("host"), Port: v("port")}
}

// proxyBackendHost : adresse saisie, mise en forme : casse d'un nom, crochets d'une adresse IPv6,
// écriture canonique d'une adresse IP. Le contrôle reste à Config.Validate.
func proxyBackendHost(raw string) string {
	host := strings.ToLower(raw)
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	if a, err := netip.ParseAddr(host); err == nil && a.Zone() == "" {
		return a.String()
	}
	return host
}

func proxyInvalidForm(msg string) error {
	return &proxyconf.Error{Code: proxyconf.CodeInvalid, Message: msg}
}

func (p *Panel) proxySaveGroup(w http.ResponseWriter, r *http.Request) {
	s, d, ok := p.proxyPosted(w, r, "balancing")
	if !ok {
		return
	}
	f := proxyReadGroupForm(r)
	d.group = f
	next := d.config.Clone()
	id := f.ID
	audit := map[string]any{"name": f.Name, "scheme": f.Scheme, "method": f.Method, "new": id == ""}
	if id == "" {
		port, err := strconv.Atoi(f.Port)
		if err != nil {
			p.proxyRefused(w, r, s, d, "balancing", proxyInvalidForm(msgProxyPortNotNumber))
			return
		}
		if id = next.NextGroupID(); id == "" {
			p.proxyRefused(w, r, s, d, "balancing", proxyInvalidForm(msgProxyGroupsFull))
			return
		}
		backend := proxyconf.Backend{Host: proxyBackendHost(f.Host), Port: port, Weight: 1, Role: proxyconf.RoleActive}
		next.Groups = append(next.Groups, proxyconf.Group{ID: id, Name: f.Name, Scheme: f.Scheme, Method: f.Method, Backends: []proxyconf.Backend{backend}})
		audit["backend"] = backend.Address()
	} else {
		g := next.Group(id)
		if g == nil {
			d.group = nil
			p.proxyRefused(w, r, s, d, "balancing", proxyInvalidForm(msgProxyGroupGone))
			return
		}
		g.Name, g.Scheme, g.Method = f.Name, f.Scheme, f.Method
	}
	audit["group"] = id
	p.proxyApply(w, r, s, d, "balancing", next, msgProxyGroupSaved, EventSiteProxyGroup, audit)
}

func (p *Panel) proxyDeleteGroup(w http.ResponseWriter, r *http.Request) {
	s, d, ok := p.proxyPosted(w, r, "balancing")
	if !ok {
		return
	}
	next := d.config.Clone()
	id := r.PostFormValue("id")
	at := -1
	for i := range next.Groups {
		if next.Groups[i].ID == id {
			at = i
		}
	}
	if at < 0 {
		p.proxyRefused(w, r, s, d, "balancing", proxyInvalidForm(msgProxyGroupGone))
		return
	}
	for _, ru := range next.Rules {
		if ru.Group == id {
			p.proxyRefused(w, r, s, d, "balancing", proxyInvalidForm(msgProxyGroupUsed))
			return
		}
	}
	gone := next.Groups[at]
	next.Groups = append(next.Groups[:at], next.Groups[at+1:]...)
	p.proxyApply(w, r, s, d, "balancing", next, msgProxyGroupDeleted, EventSiteProxyGroupDelete, map[string]any{"group": id, "name": gone.Name})
}

// --- Backends -----------------------------------------------------------------------------

// proxyBackendForm : formulaire d'un backend.
type proxyBackendForm struct {
	// Group : groupe du backend. Key : backend modifié (« adresse:port ») ; vide : backend ajouté.
	Group, Key                         string
	Host, Port, Weight, Role, MaxConns string
}

func proxyBackendFormOf(g *proxyconf.Group, b *proxyconf.Backend) *proxyBackendForm {
	f := &proxyBackendForm{Group: g.ID, Key: b.Address(), Host: b.Host, Port: strconv.Itoa(b.Port), Weight: strconv.Itoa(b.Weight), Role: b.Role}
	if b.MaxConns > 0 {
		f.MaxConns = strconv.Itoa(b.MaxConns)
	}
	return f
}

// proxyNewBackendForm : formulaire d'un backend à ajouter à un groupe.
func proxyNewBackendForm(group string) *proxyBackendForm {
	return &proxyBackendForm{Group: group, Weight: "1", Role: proxyconf.RoleActive}
}

func proxyReadBackendForm(r *http.Request) *proxyBackendForm {
	v := func(name string) string { return strings.TrimSpace(r.PostFormValue(name)) }
	return &proxyBackendForm{Group: r.PostFormValue("group"), Key: r.PostFormValue("key"), Host: v("host"), Port: v("port"), Weight: v("weight"), Role: v("role"), MaxConns: v("max_conns")}
}

// proxyBackendByKey : indice du backend d'adresse key dans le groupe, -1 s'il n'y est pas.
func proxyBackendByKey(g *proxyconf.Group, key string) int {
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
func (f *proxyBackendForm) backend() (proxyconf.Backend, error) {
	b := proxyconf.Backend{Host: proxyBackendHost(f.Host), Role: f.Role, Weight: 1}
	var err error
	if b.Port, err = strconv.Atoi(f.Port); err != nil {
		return b, proxyInvalidForm(msgProxyPortNotNumber)
	}
	if f.Weight != "" {
		if b.Weight, err = strconv.Atoi(f.Weight); err != nil {
			return b, proxyInvalidForm(msgProxyWeightNotNumber)
		}
	}
	if f.MaxConns != "" {
		// « 0 » saisi n'est pas « sans limite » : la limite va de 1 à MaxConnections.
		if b.MaxConns, err = strconv.Atoi(f.MaxConns); err != nil || b.MaxConns < 1 {
			return b, proxyInvalidForm(msgProxyMaxConnsNotNumber)
		}
	}
	return b, nil
}

func (p *Panel) proxySaveBackend(w http.ResponseWriter, r *http.Request) {
	s, d, ok := p.proxyPosted(w, r, "balancing")
	if !ok {
		return
	}
	f := proxyReadBackendForm(r)
	d.backend = f
	next := d.config.Clone()
	g := next.Group(f.Group)
	if g == nil {
		d.backend = nil
		p.proxyRefused(w, r, s, d, "balancing", proxyInvalidForm(msgProxyGroupGone))
		return
	}
	b, err := f.backend()
	if err != nil {
		p.proxyRefused(w, r, s, d, "balancing", err)
		return
	}
	if f.Key == "" {
		if len(g.Backends) >= proxyconf.MaxBackends {
			p.proxyRefused(w, r, s, d, "balancing", proxyInvalidForm(msgProxyBackendsFull))
			return
		}
		if proxyHeldByName(g) {
			// Sans ce refus, Config.Validate demanderait « une adresse IP » à qui vient d'en donner une :
			// c'est l'autre backend qui est en cause (G-494).
			p.proxyRefused(w, r, s, d, "balancing", &proxyconf.Error{Code: proxyconf.CodeInvalid, Message: msgProxyBackendByName, Detail: "(" + g.Backends[0].Address() + ")"})
			return
		}
		g.Backends = append(g.Backends, b)
	} else {
		i := proxyBackendByKey(g, f.Key)
		if i < 0 {
			d.backend = nil
			p.proxyRefused(w, r, s, d, "balancing", proxyInvalidForm(msgProxyBackendGone))
			return
		}
		g.Backends[i] = b
	}
	p.proxyApply(w, r, s, d, "balancing", next, msgProxyBackendSaved, EventSiteProxyBackend, map[string]any{"group": g.ID, "backend": b.Address(), "weight": b.Weight,
		"role": b.Role, "maxConns": b.MaxConns, "new": f.Key == ""})
}

func (p *Panel) proxyDeleteBackend(w http.ResponseWriter, r *http.Request) {
	s, d, ok := p.proxyPosted(w, r, "balancing")
	if !ok {
		return
	}
	next := d.config.Clone()
	g := next.Group(r.PostFormValue("group"))
	if g == nil {
		p.proxyRefused(w, r, s, d, "balancing", proxyInvalidForm(msgProxyGroupGone))
		return
	}
	i := proxyBackendByKey(g, r.PostFormValue("key"))
	switch {
	case i < 0:
		p.proxyRefused(w, r, s, d, "balancing", proxyInvalidForm(msgProxyBackendGone))
		return
	case len(g.Backends) == 1:
		p.proxyRefused(w, r, s, d, "balancing", proxyInvalidForm(msgProxyBackendLast))
		return
	}
	gone := g.Backends[i]
	g.Backends = append(g.Backends[:i], g.Backends[i+1:]...)
	p.proxyApply(w, r, s, d, "balancing", next, msgProxyBackendDeleted, EventSiteProxyBackendDelete, map[string]any{"group": g.ID, "backend": gone.Address()})
}
