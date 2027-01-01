package panel

import (
	"context"
	"errors"
	"net/http"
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

// proxyNewConfig : document que demande le formulaire de création, contrôlé comme le fera
// siteproxy.Service.Save. nil : une seule adresse et pas de cache (reverse proxy simple), ou un
// refus, porté par le champ en cause ; une adresse et le cache sont refusés ensemble.
func proxyNewConfig(f *form.Form, tr form.Translator) *proxyconf.Config {
	refuse := func(field, msg, item string) {
		msg = tr(msg)
		if item != "" {
			msg += " (" + item + ")"
		}
		fd := f.Field(field)
		fd.Errors = append(fd.Errors, msg)
	}
	c, several := proxyNewAddresses(f, refuse)
	if !f.Field(proxyNewCache).Checked {
		if !several {
			return nil
		}
		return c
	}
	k := proxyconf.DefaultCache()
	rule := &proxyCacheRuleForm{Path: submittedValue(f, proxyNewCachePath), Duration: submittedValue(f, proxyNewCacheDuration)}
	if rule.Path == "" {
		refuse(proxyNewCachePath, validate.MsgNotBlank, "")
		return nil
	}
	if _, err := proxyStartCache(k, rule, submittedValue(f, proxyNewCacheExclude)); err != nil {
		msg := msgProxyFailed
		var pe *proxyconf.Error
		if errors.As(err, &pe) {
			msg = pe.Message
		}
		refuse(proxyNewCachePath, msg, "")
		return nil
	}
	if c == nil {
		return nil
	}
	c.Cache = k
	var inv *proxyconf.Invalid
	if errors.As(c.Validate(siteops.ValidateReverseProxyURL), &inv) {
		refuse(proxyNewField(inv.Field), inv.Message, inv.Value)
		return nil
	}
	return c
}

// proxyNewAddresses : document des adresses du formulaire, sans cache ; several : il y en a
// plusieurs. Une adresse répétée ne compte qu'une fois. nil : adresse refusée, et dite au premier
// refus ; celui de la première adresse l'est par sitecreate.Creator.Validate quand sa forme est en
// cause.
func proxyNewAddresses(f *form.Form, refuse func(field, msg, item string)) (c *proxyconf.Config, several bool) {
	address, others := submittedValue(f, proxyNewAddress), proxyWords(submittedValue(f, proxyNewOthers))
	if siteops.ValidateReverseProxyURL(address) != "" {
		return nil, false
	}
	c, err := proxyconf.FromSimpleURL(address)
	if err != nil {
		if len(others) > 0 || f.Field(proxyNewCache).Checked {
			refuse(proxyNewAddress, siteproxy.MsgNotConvertible, "")
		}
		return nil, false
	}
	g := &c.Groups[0]
	given := map[string]bool{g.Backends[0].Address(): true}
	for _, raw := range others {
		msg := siteops.ValidateReverseProxyURL(raw)
		var o *proxyconf.Config
		if msg == "" {
			if o, err = proxyconf.FromSimpleURL(raw); err != nil {
				msg = siteproxy.MsgNotConvertible
			} else if o.Groups[0].Scheme != g.Scheme || proxyNewPath(o) != proxyNewPath(c) {
				msg = msgProxyNewSameForm
			}
		}
		if msg != "" {
			refuse(proxyNewOthers, msg, raw)
			return nil, false
		}
		if b := o.Groups[0].Backends[0]; !given[b.Address()] {
			given[b.Address()] = true
			g.Backends = append(g.Backends, b)
		}
	}
	if len(g.Backends) > proxyconf.MaxBackends {
		refuse(proxyNewOthers, msgProxyBackendsFull, "")
		return nil, false
	}
	var inv *proxyconf.Invalid
	if errors.As(c.Validate(siteops.ValidateReverseProxyURL), &inv) {
		msg := inv.Message
		if msg == proxyconf.MsgNameInBalancedGroup {
			msg = msgProxyNewName
		}
		refuse(proxyNewField(inv.Field), msg, inv.Value)
		return nil, false
	}
	return c, len(g.Backends) > 1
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
