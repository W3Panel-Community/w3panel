package cli

// Noms des fichiers des sites (docs/todo_identifiant-site.md, lot I2, G-359) : « wpanelctl
// site:names:migrate » fait passer les sites encore sous le nom de leur domaine sous celui de
// leur compte. Lancée par w3panel-setup à chaque mise à jour, tant qu'il en reste.

import (
	"context"
	"fmt"
	"strings"

	"w3panel/internal/site"
	"w3panel/internal/sitenames"
	"w3panel/internal/sitesecurity"
	"w3panel/internal/waf"
)

// EventSiteNamesMigrate : site passé sous le nom de son compte.
const EventSiteNamesMigrate = "SITE_NAMES_MIGRATE"

func siteNamesCommands() []*Command {
	return []*Command{
		{Name: "site:names:migrate", Description: "wpanelctl site:names:migrate [--domainName=www.domain.com] [--dry-run]", Profiles: root,
			Comment: "Server files of the site (vhost, certificate, firewall, page cache, basic auth) are renamed after its Linux account instead of its domain, without interrupting the site. PHP-FPM follows at the next PHP version change.",
			Options: []Option{{Name: "domainName"}, {Name: "dry-run", Flag: true}}, Run: siteNamesMigrate},
	}
}

func siteNamesMigrate(ctx context.Context, e *Env, in *Input) int {
	if e.Ops == nil {
		return e.Error("The sites are not available.")
	}
	m := &sitenames.Migrator{Ops: e.Ops, Cache: e.PageCache,
		WAF:      &waf.Service{DB: e.DB, Run: e.Ops.Run, Ops: e.Ops, Now: e.Now},
		Security: &sitesecurity.Service{Ops: e.Ops, Now: e.Now}}
	var sites []*site.Site
	if d := strings.TrimSpace(in.Opt("domainName")); d != "" {
		s, err := site.Repo{DB: e.DB}.ByName(ctx, strings.ToLower(d))
		if err != nil {
			return e.Error(err.Error())
		}
		if s == nil {
			return e.Error(fmt.Sprintf("Site \"%s\" does not exist.", d))
		}
		if s.NamesByAccount {
			e.Println(fmt.Sprintf("%s : already named after its account %s.", s.DomainName, s.User))
			return 0
		}
		sites = append(sites, s)
	} else {
		var err error
		if sites, err = m.Pending(ctx); err != nil {
			return e.Error(err.Error())
		}
	}
	failed := 0
	for _, s := range sites {
		if in.Has("dry-run") {
			if err := sitenames.Check(s); err != nil {
				e.Println(fmt.Sprintf("<error>%s : %s</error>", s.DomainName, err))
				failed++
			} else {
				e.Println(fmt.Sprintf("%s : would be renamed after its account %s.", s.DomainName, s.User))
			}
			continue
		}
		if err := m.Migrate(ctx, s); err != nil {
			e.Println(fmt.Sprintf("<error>%s : %s</error>", s.DomainName, err))
			if !s.NamesByAccount {
				failed++
				continue
			}
		} else {
			e.Println(fmt.Sprintf("<info>%s : renamed after its account %s.</info>", s.DomainName, s.User))
		}
		if err := e.audit(ctx, EventSiteNamesMigrate, map[string]any{"site": s.DomainName, "account": s.User}); err != nil {
			e.Println("<comment>audit : " + err.Error() + "</comment>")
		}
	}
	if len(sites) == 0 {
		e.Println("All sites are already named after their account.")
	}
	if failed > 0 {
		return e.Error(fmt.Sprintf("%d site(s) not renamed: they keep working under their domain name.", failed))
	}
	return 0
}
