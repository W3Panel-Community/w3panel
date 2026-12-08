package cli

// Suspension d'un site (G-412, todo_suspension-sites.md, D2) : mêmes opérations que les boutons
// de la liste des sites et que POST /sites/{site}/suspend et /reactivate. Commande de root.

import (
	"context"
	"fmt"
)

// siteSuspendCommands déclare les commandes.
func siteSuspendCommands() []*Command {
	dom := Option{Name: "domainName", Required: true}
	return []*Command{
		{Name: "site:suspend", Description: "wpanelctl site:suspend --domainName=www.domain.com", Profiles: root,
			Comment: "All the domains of the site answer 503 with the maintenance page until it is reactivated. Files, databases, certificates, PHP, applications, SSH, SFTP, FTP and cron jobs keep running.",
			Options: []Option{dom}, Run: func(ctx context.Context, e *Env, in *Input) int { return siteSetSuspended(ctx, e, in, true) }},
		{Name: "site:reactivate", Description: "wpanelctl site:reactivate --domainName=www.domain.com", Profiles: root,
			Options: []Option{dom}, Run: func(ctx context.Context, e *Env, in *Input) int { return siteSetSuspended(ctx, e, in, false) }},
	}
}

func siteSetSuspended(ctx context.Context, e *Env, in *Input, suspend bool) int {
	st, err := siteDomainSite(ctx, e, in)
	if err != nil {
		return e.Error(err.Error())
	}
	var changed bool
	event, done, already := "SITE_SUSPENDED", "The site %s has been suspended.", "The site %s is already suspended."
	if suspend {
		changed, err = e.Ops.Suspend(ctx, st, "wpanelctl")
	} else {
		event, done, already = "SITE_REACTIVATED", "The site %s has been reactivated.", "The site %s is already active."
		changed, err = e.Ops.Reactivate(ctx, st)
	}
	data := map[string]any{"site": st.DomainName, "siteId": st.ID}
	if err != nil {
		data["result"], data["error"] = "failed", err.Error()
		if aerr := e.audit(ctx, event, data); aerr != nil {
			e.Println("<comment>audit : " + aerr.Error() + "</comment>")
		}
		return e.Error(err.Error())
	}
	if !changed {
		e.Println(fmt.Sprintf("<comment>"+already+"</comment>", st.DomainName))
		return 0
	}
	data["result"] = "ok"
	if aerr := e.audit(ctx, event, data); aerr != nil {
		e.Println("<comment>audit : " + aerr.Error() + "</comment>")
	}
	e.Println(fmt.Sprintf("<info>"+done+"</info>", st.DomainName))
	return 0
}
