package panel

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"w3panel/internal/form"
	"w3panel/internal/proxyconf"
	"w3panel/internal/siteops"
	"w3panel/internal/siteproxy"
	"w3panel/internal/validate"
)

// Création d'un reverse proxy (G-495) : un seul formulaire pour les trois besoins. Une adresse
// suffit : le site est alors un reverse proxy simple, comme avant. D'autres adresses de la même
// application répartissent la charge, et une case active le cache avec sa première règle. Le
// document est contrôlé en entier avant la création (proxyNewConfig) : un refus ne crée rien. Il
// est mis en service juste après, par le chemin des onglets (siteproxy.Service.Save).

// Champs du formulaire de création propres aux reverse proxys.
const (
	proxyNewAddress       = "reverseProxyUrl"
	proxyNewOthers        = "otherAddresses"
	proxyNewCache         = "cache"
	proxyNewCachePath     = "cachePath"
	proxyNewCacheDuration = "cacheDuration"
	proxyNewCacheExclude  = "cacheExclude"
)

// Messages de la création (anglais, clés du catalogue de traductions).
const (
	msgProxyNewSameForm   = "Every address has the same protocol and the same path as the first one."
	msgProxyNewName       = "With several addresses, each one is an IP address, not a host name."
	msgProxyNewNotApplied = "The other addresses and the cache could not be set: for now, the site sends its requests to the first address, without cache."
)

// proxyNewFields ajoute au formulaire de création l'adresse de l'application, ses autres adresses
// et le cache. Les champs du cache ne sont montrés que la case cochée : ils ne sont donc pas
// « required » pour le navigateur, qui bloquerait l'envoi sur un champ caché.
func proxyNewFields(f *form.Form) {
	u := textField(proxyNewAddress, "Application address", "http://127.0.0.1:8000")
	u.Value = "http://127.0.0.1:8000"
	f.Add(u)
	area := func(name, label, placeholder string) {
		f.Add(&form.Field{Name: name, Kind: form.Textarea, Label: label, Attr: append(largeInputAttributes(), form.Attr{Key: "rows", Value: "2"},
			form.Attr{Key: "placeholder", Value: placeholder}, form.Attr{Key: "dir", Value: "ltr"}, form.Attr{Key: "autocomplete", Value: "off"}, form.Attr{Key: "spellcheck", Value: "false"})})
	}
	area(proxyNewOthers, "Other addresses of the application", "http://127.0.0.1:8001")
	f.Add(checkbox(proxyNewCache, "Enable the cache", false))
	path := largeTextField(proxyNewCachePath, "Path to keep", false, form.Attr{Key: "placeholder", Value: "/static"}, form.Attr{Key: "maxlength", Value: "200"},
		form.Attr{Key: "dir", Value: "ltr"}, form.Attr{Key: "autocomplete", Value: "off"}, form.Attr{Key: "spellcheck", Value: "false"})
	f.Add(path)
	var durations [][2]string
	for _, d := range proxyconf.CacheDurationOrder {
		durations = append(durations, [2]string{strconv.Itoa(d), proxyCacheDurationLabels[d]})
	}
	f.Add(selectField(proxyNewCacheDuration, "Cache duration", strconv.Itoa(proxyconf.DefaultCacheDuration), durations))
	area(proxyNewCacheExclude, "Paths to exclude", "/admin")
}

// proxyNewRefuse porte un refus sur un champ du formulaire ; items : éléments en cause.
type proxyNewRefuse func(field, msg string, items ...string)

// proxyNewConfig : document que demande le formulaire de création, contrôlé comme le fera
// siteproxy.Service.Save. nil : une seule adresse et pas de cache (reverse proxy simple), ou un
// refus, porté par le champ en cause. Les adresses et le cache sont contrôlés séparément : tous les
// refus sont montrés au premier envoi, même quand la première adresse est refusée (G-497).
func proxyNewConfig(f *form.Form, tr form.Translator) *proxyconf.Config {
	refused := false
	refuse := func(field, msg string, items ...string) {
		msg = tr(msg)
		if len(items) > 0 {
			msg += " (" + strings.Join(items, ", ") + ")"
		}
		fd := f.Field(field)
		fd.Errors = append(fd.Errors, msg)
		refused = true
	}
	cached := f.Field(proxyNewCache).Checked
	c := proxyNewAddresses(f, cached, refuse)
	var k *proxyconf.Cache
	if cached {
		k = proxyNewCacheSettings(f, refuse)
	}
	if refused || c == nil || (k == nil && len(c.Groups[0].Backends) == 1) {
		return nil
	}
	c.Cache = k
	var inv *proxyconf.Invalid
	if errors.As(c.Validate(siteops.ValidateReverseProxyURL), &inv) {
		refuse(proxyNewField(inv.Field), inv.Message)
		return nil
	}
	return c
}

// proxyNewWrong : éléments refusés d'un champ à plusieurs lignes, rangés par message : dix adresses
// mal écrites donnent un message, qui les nomme toutes.
type proxyNewWrong struct {
	messages []string
	items    map[string][]string
	n        int
}

func (w *proxyNewWrong) add(msg, item string) {
	if w.items == nil {
		w.items = map[string][]string{}
	}
	if w.items[msg] == nil {
		w.messages = append(w.messages, msg)
	}
	w.items[msg] = append(w.items[msg], item)
	w.n++
}

func (w *proxyNewWrong) tell(field string, refuse proxyNewRefuse) {
	for _, msg := range w.messages {
		refuse(field, msg, w.items[msg]...)
	}
}

// proxyNewAddresses : document des adresses du formulaire, sans cache. Une adresse répétée ne
// compte qu'une fois. nil : la première ne donne pas de document. Son refus pour sa forme est
// porté par sitecreate.Creator.Validate ; les autres adresses sont contrôlées quand même.
func proxyNewAddresses(f *form.Form, cached bool, refuse proxyNewRefuse) *proxyconf.Config {
	address, others := submittedValue(f, proxyNewAddress), proxyWords(submittedValue(f, proxyNewOthers))
	var c *proxyconf.Config
	if siteops.ValidateReverseProxyURL(address) == "" {
		var err error
		if c, err = proxyconf.FromSimpleURL(address); err != nil && (len(others) > 0 || cached) {
			refuse(proxyNewAddress, siteproxy.MsgNotConvertible)
		}
	}
	if len(others) > proxyconf.MaxBackends {
		refuse(proxyNewOthers, msgProxyBackendsFull)
		return nil
	}
	var backends []proxyconf.Backend
	given := map[string]bool{}
	if c != nil {
		backends = c.Groups[0].Backends
		given[backends[0].Address()] = true
	}
	first := len(backends) // 1 : la première adresse est dans backends
	var wrong proxyNewWrong
	for _, raw := range others {
		b, msg := proxyNewOther(raw, c)
		switch {
		case msg != "":
			wrong.add(msg, raw)
		case !given[b.Address()]:
			given[b.Address()] = true
			backends = append(backends, *b)
		}
	}
	// Plusieurs adresses, les refusées comprises : nginx ne prend alors que des adresses IP.
	if len(backends)+wrong.n+1-first > 1 {
		for i, b := range backends {
			if _, err := netip.ParseAddr(b.Host); err == nil {
				continue
			}
			if i < first {
				refuse(proxyNewAddress, msgProxyNewName, b.Address())
			} else {
				wrong.add(msgProxyNewName, b.Address())
			}
		}
	}
	wrong.tell(proxyNewOthers, refuse)
	if len(backends) > proxyconf.MaxBackends {
		refuse(proxyNewOthers, msgProxyBackendsFull)
	}
	if c != nil {
		c.Groups[0].Backends = backends
	}
	return c
}

// proxyNewOther : backend d'une autre adresse, ou le message qui la refuse. c : document de la
// première adresse, dont elle reprend le protocole et le chemin ; nil : rien à comparer.
func proxyNewOther(raw string, c *proxyconf.Config) (*proxyconf.Backend, string) {
	if msg := siteops.ValidateReverseProxyURL(raw); msg != "" {
		return nil, msg
	}
	o, err := proxyconf.FromSimpleURL(raw)
	if err != nil {
		return nil, siteproxy.MsgNotConvertible
	}
	if c != nil && (o.Groups[0].Scheme != c.Groups[0].Scheme || proxyNewPath(o) != proxyNewPath(c)) {
		return nil, msgProxyNewSameForm
	}
	return &o.Groups[0].Backends[0], ""
}

// proxyNewCacheSettings : cache du formulaire, avec sa première règle. Le chemin, la durée et
// chaque chemin exclu sont contrôlés à part. Après un refus, la valeur rendue ne sert pas.
func proxyNewCacheSettings(f *form.Form, refuse proxyNewRefuse) *proxyconf.Cache {
	first := &proxyCacheRuleForm{Path: submittedValue(f, proxyNewCachePath), Duration: submittedValue(f, proxyNewCacheDuration)}
	rule, exclude := first.rule(), submittedValue(f, proxyNewCacheExclude)
	check := func(rules []proxyconf.CacheRule, exclude []string) string {
		k := proxyconf.DefaultCache()
		k.Rules, k.Exclude = rules, exclude
		var inv *proxyconf.Invalid
		if errors.As(k.Validate(), &inv) {
			return inv.Message
		}
		return ""
	}
	if msg := check([]proxyconf.CacheRule{{Path: "/", Duration: rule.Duration}}, nil); msg != "" {
		refuse(proxyNewCacheDuration, msg)
	}
	words := proxyWords(exclude)
	if len(words) > proxyconf.MaxCacheExclude {
		refuse(proxyNewCacheExclude, check(nil, words))
	} else {
		var wrong proxyNewWrong
		var kept []string
		for _, raw := range words {
			next := append(slices.Clone(kept), proxyTrimSlashes(raw))
			if msg := check(nil, next); msg != "" {
				wrong.add(msg, raw)
			} else {
				kept = next
			}
		}
		wrong.tell(proxyNewCacheExclude, refuse)
	}
	if first.Path == "" {
		refuse(proxyNewCachePath, validate.MsgNotBlank)
		return nil
	}
	if msg := check([]proxyconf.CacheRule{{Path: rule.Path, Duration: proxyconf.DefaultCacheDuration}}, nil); msg != "" {
		refuse(proxyNewCachePath, msg)
		return nil
	}
	k := proxyconf.DefaultCache()
	if _, err := proxyStartCache(k, first, exclude); err != nil {
		msg := msgProxyFailed
		var pe *proxyconf.Error
		if errors.As(err, &pe) {
			msg = pe.Message
		}
		refuse(proxyNewCachePath, msg)
	}
	return k
}

// proxyNewPath : chemin demandé à l'application par la règle par défaut. « http://hôte » et
// « http://hôte/ » demandent la même chose.
func proxyNewPath(c *proxyconf.Config) string {
	if to := c.DefaultRule().Rewrite.To; to != "/" {
		return to
	}
	return ""
}

// proxyNewField : champ du formulaire qui porte la valeur refusée du document.
func proxyNewField(at string) string {
	switch {
	case strings.HasPrefix(at, "cache.exclude"):
		return proxyNewCacheExclude
	case strings.HasPrefix(at, "cache.") && strings.HasSuffix(at, ".duration"):
		return proxyNewCacheDuration
	case strings.HasPrefix(at, "cache."):
		return proxyNewCachePath
	case strings.HasPrefix(at, "groups[0].backends[") && !strings.HasPrefix(at, "groups[0].backends[0]"):
		return proxyNewOthers
	}
	return proxyNewAddress
}

// proxyNewApply met en service la configuration du site qui vient d'être créé et complète
// l'événement d'audit. back : page qui suit, la liste des sites. Un échec ne retire pas le site, qui
// sert déjà sa première adresse : back est alors l'onglet où finir le réglage, et refused dit
// pourquoi.
func (p *Panel) proxyNewApply(r *http.Request, siteID int64, domain string, c *proxyconf.Config, audit map[string]any) (back, refused string) {
	err := p.siteProxyService().Save(context.WithoutCancel(r.Context()), siteID, CurrentUser(r.Context()).UserName, c)
	backends := c.Groups[0].Backends
	audit["backends"], audit["configured"] = len(backends), err == nil
	if c.Cache != nil {
		rule := c.Cache.Rules[0]
		audit["cachePath"], audit["cacheDuration"], audit["cacheExclude"] = rule.Path, rule.Duration, len(c.Cache.Exclude)
	}
	if err == nil {
		return "/", ""
	}
	tab := "cache"
	if len(backends) > 1 {
		tab = "balancing"
	}
	return proxyTabURL(domain, tab), p.translator(r)(msgProxyNewNotApplied) + " " + p.proxyErrorText(r, err)
}
