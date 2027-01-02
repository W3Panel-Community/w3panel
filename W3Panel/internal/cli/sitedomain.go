package cli

// Domaines associés d'un site (todo_domaines-multiples.md, lot D4, G-347) : mêmes opérations que
// la carte Domains du panneau et que /sites/{site}/domains. La CLI met le certificat à jour avant
// de rendre la main (le panneau et l'API le font en arrière-plan).

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"w3panel/internal/certs"
	"w3panel/internal/i18n"
	"w3panel/internal/site"
	"w3panel/internal/sitedomain"
	"w3panel/internal/sitenames"
	"w3panel/internal/siteops"
)

// siteDomainCommands déclare les commandes.
func siteDomainCommands() []*Command {
	dom := Option{Name: "domainName", Required: true}
	name := Option{Name: "name", Required: true}
	return []*Command{
		{Name: "site:domain:list", Description: "wpanelctl site:domain:list --domainName=www.domain.com", Profiles: root,
			Options: []Option{dom}, Run: siteDomainList},
		{Name: "site:domain:add", Description: "wpanelctl site:domain:add --domainName=www.domain.com --name=shop.domain.org [--redirect]", Profiles: root,
			Comment: "The domain is served by the vhost of the site (same root), or redirected with a 301 to its domain with --redirect. Wildcards (*.domain.org) need ACME-DNS.",
			Options: []Option{dom, name, {Name: "redirect", Flag: true}, {Name: "no-certificate", Flag: true}}, Run: siteDomainAdd},
		{Name: "site:domain:update", Description: "wpanelctl site:domain:update --domainName=www.domain.com --name=shop.domain.org [--newName=store.domain.org] [--redirect|--no-redirect]", Profiles: root,
			Options: []Option{dom, name, {Name: "newName"}, {Name: "redirect", Flag: true}, {Name: "no-redirect", Flag: true}, {Name: "no-certificate", Flag: true}}, Run: siteDomainUpdate},
		{Name: "site:domain:delete", Description: "wpanelctl site:domain:delete --domainName=www.domain.com --name=shop.domain.org", Profiles: root,
			Options: []Option{dom, name, {Name: "no-certificate", Flag: true}}, Run: siteDomainDelete},
		{Name: "site:domain:primary", Description: "wpanelctl site:domain:primary --domainName=www.domain.com --name=shop.domain.org", Profiles: root,
			Comment: "The associated domain becomes the primary domain of the site; the former primary domain becomes an associated domain redirected to it with a 301. No file is renamed (they are named after the account of the site). WordPress and other applications that store their address must be updated separately.",
			Options: []Option{dom, name, {Name: "no-certificate", Flag: true}}, Run: siteDomainPrimary},
	}
}

// siteDomainSite : site de --domainName.
func siteDomainSite(ctx context.Context, e *Env, in *Input) (*site.Site, error) {
	if e.Ops == nil {
		return nil, errors.New("The sites are not available.")
	}
	domain := strings.TrimSpace(in.Opt("domainName"))
	st, err := site.Repo{DB: e.DB}.ByName(ctx, domain)
	if err != nil {
		return nil, err
	}
	if st == nil {
		return nil, userError(fmt.Sprintf("Site \"%s\" does not exist.", domain))
	}
	return st, nil
}

// aliasErrorText : message d'une saisie refusée (site en conflit nommé : la CLI est réservée à
// root).
func aliasErrorText(err error) string {
	var ae *siteops.AliasError
	if !errors.As(err, &ae) {
		return err.Error()
	}
	msg, params := ae.Msg, ae.Params
	if ae.Conflict != nil && !ae.Conflict.Panel {
		msg, params = siteops.MsgAliasUsedBy, map[string]string{"%site%": ae.Conflict.Site}
	}
	if cat, cerr := i18n.Default(); cerr == nil && params != nil {
		return cat.Trans(msg, "messages", "en", params)
	}
	return msg
}

// siteDomainList : domaines associés, un par ligne, avec leur comportement.
func siteDomainList(ctx context.Context, e *Env, in *Input) int {
	st, err := siteDomainSite(ctx, e, in)
	if err != nil {
		return e.Error(err.Error())
	}
	list, err := e.Ops.Aliases(ctx, st)
	if err != nil {
		return e.Error(err.Error())
	}
	e.Println(fmt.Sprintf("%s (primary domain)", st.DomainName))
	for _, n := range siteops.RedirectedForm(st) {
		e.Println(fmt.Sprintf("%s (redirected to the primary domain)", n))
	}
	for _, a := range list {
		what := "served"
		if a.Redirect {
			what = "301 redirect to the primary domain"
		}
		e.Println(fmt.Sprintf("%s (%s)", a.Name, what))
	}
	e.Println(fmt.Sprintf("<info>%d of %d associated domain(s).</info>", sitedomain.Count(st.DomainName, list), sitedomain.MaxAliases))
	return 0
}

// siteDomainCertificate met le certificat à jour (sauf --no-certificate) et dit ce qui a été fait.
func siteDomainCertificate(ctx context.Context, e *Env, in *Input, st *site.Site) int {
	if in.Has("no-certificate") || e.Certs == nil {
		e.Println("<comment>Certificate not updated: issue one that covers the domains of the site (lets-encrypt:install:certificate).</comment>")
		return 0
	}
	res, err := e.Certs.AliasesChanged(ctx, st)
	switch {
	case err != nil:
		return e.Error("Certificate not updated: " + err.Error())
	case res == certs.AliasCertIssued:
		e.Println("<info>Let's Encrypt certificate issued again for the domains of the site.</info>")
	case res == certs.AliasCertSelfSigned:
		e.Println("<info>Self-signed certificate made again for the domains of the site.</info>")
	default:
		e.Println("Certificate unchanged (imported, manual DNS-01 or already up to date).")
	}
	return 0
}

// siteDomainAdd ajoute un domaine associé.
func siteDomainAdd(ctx context.Context, e *Env, in *Input) int {
	st, err := siteDomainSite(ctx, e, in)
	if err != nil {
		return e.Error(err.Error())
	}
	name, err := e.Ops.AddAlias(ctx, st, in.Opt("name"), in.Has("redirect"))
	if err != nil {
		return e.Error(aliasErrorText(err))
	}
	e.Println(fmt.Sprintf("<info>The domain %s has been added.</info>", name))
	return siteDomainCertificate(ctx, e, in, st)
}

// siteDomainUpdate change le nom ou la redirection d'un domaine associé.
func siteDomainUpdate(ctx context.Context, e *Env, in *Input) int {
	st, err := siteDomainSite(ctx, e, in)
	if err != nil {
		return e.Error(err.Error())
	}
	if in.Has("redirect") && in.Has("no-redirect") {
		return e.Error("Use --redirect or --no-redirect, not both.")
	}
	old := sitedomain.Normalize(in.Opt("name"))
	list, err := e.Ops.Aliases(ctx, st)
	if err != nil {
		return e.Error(err.Error())
	}
	redirect, found := false, false
	for _, a := range list {
		if a.Name == old {
			redirect, found = a.Redirect, true
		}
	}
	if !found {
		return e.Error(siteops.MsgAliasUnknown)
	}
	switch {
	case in.Has("redirect"):
		redirect = true
	case in.Has("no-redirect"):
		redirect = false
	}
	next := old
	if v := strings.TrimSpace(in.Opt("newName")); v != "" {
		next = v
	}
	name, err := e.Ops.UpdateAlias(ctx, st, old, next, redirect)
	if err != nil {
		return e.Error(aliasErrorText(err))
	}
	e.Println(fmt.Sprintf("<info>The domain %s has been updated.</info>", name))
	return siteDomainCertificate(ctx, e, in, st)
}

// siteDomainDelete retire un domaine associé.
func siteDomainDelete(ctx context.Context, e *Env, in *Input) int {
	st, err := siteDomainSite(ctx, e, in)
	if err != nil {
		return e.Error(err.Error())
	}
	name := sitedomain.Normalize(in.Opt("name"))
	if err := e.Ops.DeleteAlias(ctx, st, name); err != nil {
		return e.Error(aliasErrorText(err))
	}
	e.Println(fmt.Sprintf("<info>The domain %s has been removed.</info>", name))
	return siteDomainCertificate(ctx, e, in, st)
}

// siteDomainPrimary : un domaine associé devient le domaine principal du site (lot P2, G-361).
func siteDomainPrimary(ctx context.Context, e *Env, in *Input) int {
	st, err := siteDomainSite(ctx, e, in)
	if err != nil {
		return e.Error(err.Error())
	}
	old, err := e.Ops.MakePrimary(ctx, st, in.Opt("name"))
	if err != nil {
		var ae *siteops.AliasError
		if errors.As(err, &ae) && ae.Msg == siteops.MsgPrimaryNotMigrated {
			return e.Error(ae.Msg)
		}
		return e.Error(aliasErrorText(err))
	}
	e.Println(fmt.Sprintf("<info>%s is now the primary domain of the site; %s redirects to it.</info>", st.DomainName, old))
	if err := sitenames.PrimaryChanged(ctx, e.PageCache, st); err != nil {
		e.Println("<comment>Page cache not updated: " + err.Error() + "</comment>")
	}
	if err := e.audit(ctx, "SITE_DOMAIN_PRIMARY", map[string]any{"site": st.DomainName, "previous": old}); err != nil {
		e.Println("<comment>audit : " + err.Error() + "</comment>")
	}
	return siteDomainCertificate(ctx, e, in, st)
}
