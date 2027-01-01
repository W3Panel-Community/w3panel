package cli

// Reverse proxys (todo_reverse-proxy-natif.md, lot R2, G-490) : lire et remplacer le document d'un
// site, revenir au vhost simple, vider le cache. Mêmes opérations que les onglets du site et que
// /sites/{site}/reverse-proxy. Commandes de root.

import (
	"context"
	"fmt"
	"io"

	"w3panel/internal/proxyconf"
	"w3panel/internal/site"
	"w3panel/internal/siteproxy"
)

// siteProxyCommands déclare les commandes.
func siteProxyCommands() []*Command {
	dom := Option{Name: "domainName", Required: true}
	return []*Command{
		{Name: "site:reverse-proxy:show", Description: "wpanelctl site:reverse-proxy:show --domainName=www.domain.com", Profiles: root,
			Comment: "Routing rules, backend groups and cache of a reverse proxy, as JSON.",
			Options: []Option{dom}, Run: siteProxyRun(siteProxyShow)},
		{Name: "site:reverse-proxy:apply", Description: "wpanelctl site:reverse-proxy:apply --domainName=www.domain.com < configuration.json", Profiles: root,
			Options: []Option{dom}, Run: siteProxyRun(siteProxyApply)},
		{Name: "site:reverse-proxy:reset", Description: "wpanelctl site:reverse-proxy:reset --domainName=www.domain.com --force", Profiles: root,
			Comment: "Goes back to the simple vhost, which sends every request to the first backend. The configuration and the cache of the site are erased.",
			Options: []Option{dom, {Name: "force", Flag: true}}, Run: siteProxyRun(siteProxyReset)},
		{Name: "site:reverse-proxy:cache:purge", Description: "wpanelctl site:reverse-proxy:cache:purge --domainName=www.domain.com [--address=/path]", Profiles: root,
			Options: []Option{dom, {Name: "address"}}, Run: siteProxyRun(siteProxyPurge)},
	}
}

// siteProxyRun charge le site, puis dit le refus éventuel et rend le code 1.
func siteProxyRun(fn func(ctx context.Context, e *Env, in *Input, sp *siteproxy.Service, st *site.Site) error) func(context.Context, *Env, *Input) int {
	return func(ctx context.Context, e *Env, in *Input) int {
		st, err := siteDomainSite(ctx, e, in)
		if err == nil {
			err = fn(ctx, e, in, &siteproxy.Service{Ops: e.Ops}, st)
		}
		if err != nil {
			return e.Error(err.Error())
		}
		return 0
	}
}

// siteProxyAudit : l'opération est faite ; un journal d'audit en panne se dit sans la faire échouer.
func siteProxyAudit(ctx context.Context, e *Env, event string, data map[string]any) {
	if err := e.audit(ctx, event, data); err != nil {
		fmt.Fprintln(e.Err, "audit :", err)
	}
}

func siteProxyShow(ctx context.Context, e *Env, _ *Input, sp *siteproxy.Service, st *site.Site) error {
	c, err := sp.Document(ctx, st.ID)
	if err != nil {
		return err
	}
	doc, err := c.Indented()
	if err != nil {
		return err
	}
	// Sans Println, qui retire les balises : le document sort tel quel, pour être relu par apply.
	fmt.Fprintln(e.Out, string(doc))
	return nil
}

func siteProxyApply(ctx context.Context, e *Env, _ *Input, sp *siteproxy.Service, st *site.Site) error {
	// Un octet de plus que la borne : un document trop grand est refusé par Parse, pas coupé.
	raw, err := io.ReadAll(io.LimitReader(e.In, proxyconf.MaxDocument+1))
	if err != nil {
		return err
	}
	c, err := proxyconf.Parse(raw)
	if err != nil {
		return proxyconf.Refused(err)
	}
	caller := e.Caller
	if caller == "" {
		caller = "root"
	}
	ctx = context.WithoutCancel(ctx)
	if err := sp.Save(ctx, st.ID, "wpanelctl:"+caller, c); err != nil {
		return err
	}
	siteProxyAudit(ctx, e, siteproxy.EventDocument, siteproxy.DocumentAudit(st.DomainName, c))
	e.Println("The configuration of the reverse proxy has been applied.")
	return nil
}

func siteProxyReset(ctx context.Context, e *Env, in *Input, sp *siteproxy.Service, st *site.Site) error {
	if !in.Has("force") {
		if !in.Interactive {
			return userError(fmt.Sprintf("The configuration of \"%s\" has not been erased: confirmation required, use --force.", st.DomainName))
		}
		if !e.Confirm(fmt.Sprintf("Confirm to erase the routing, the load balancing and the cache of %s (yes/no): ", st.DomainName)) {
			return nil
		}
	}
	ctx = context.WithoutCancel(ctx)
	if err := sp.Reset(ctx, st.ID); err != nil {
		return err
	}
	siteProxyAudit(ctx, e, siteproxy.EventReset, map[string]any{"site": st.DomainName, "reverseProxyUrl": st.ReverseProxyURL})
	e.Println("The reverse proxy uses the simple vhost again. Its configuration has been erased.")
	return nil
}

func siteProxyPurge(ctx context.Context, e *Env, in *Input, sp *siteproxy.Service, st *site.Site) error {
	ctx = context.WithoutCancel(ctx)
	hosts, path, err := sp.Purge(ctx, st.ID, in.Opt("address"))
	if err != nil {
		return err
	}
	siteProxyAudit(ctx, e, siteproxy.EventCachePurge, siteproxy.PurgeAudit(st.DomainName, hosts, path))
	if len(hosts) == 0 {
		e.Println("The cache has been emptied.")
	} else {
		e.Println("The address has been removed from the cache.")
	}
	return nil
}
