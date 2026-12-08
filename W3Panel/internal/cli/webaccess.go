package cli

import (
	"context"
	"fmt"
	"strings"

	"w3panel/internal/notify"
	"w3panel/internal/site"
	"w3panel/internal/taskstate"
	"w3panel/internal/webaccess"
)

// Accès de nginx aux sites par ACL POSIX (docs/todo_compte-unique-par-site.md, lot 1) : nginx
// quitte le groupe d'un site et n'y lit plus que la racine web, par des ACL posées sous le
// compte du site. Un site existant ne change de modèle que par ces commandes, jamais par une
// mise à jour.

// WebAccessSubject : objet de la notification de site:web-access:apply.
const WebAccessSubject = "nginx access to the sites"

// webAccessCommands déclare les commandes.
func webAccessCommands() []*Command {
	domain := Option{Name: "domainName", Required: true}
	return []*Command{
		{Name: "site:web-access:status", Description: "wpanelctl site:web-access:status", Profiles: root, Run: webAccessStatus},
		{Name: "site:web-access:acl", Description: "wpanelctl site:web-access:acl --domainName=www.domain.com [--dry-run]", Profiles: root,
			Options: []Option{domain, {Name: "dry-run", Flag: true}}, Run: webAccessACL},
		{Name: "site:web-access:group", Description: "wpanelctl site:web-access:group --domainName=www.domain.com", Profiles: root, Options: []Option{domain}, Run: webAccessGroup},
		{Name: "site:web-access:apply", Description: "wpanelctl site:web-access:apply [--domainName=www.domain.com]", Profiles: rootAndWpanel,
			Options: []Option{{Name: "domainName"}}, Run: webAccessApply},
	}
}

// webAccess renvoie le service (celui de l'environnement dans les tests).
func (e *Env) webAccess() (*webaccess.Service, error) {
	if e.WebAccess != nil {
		return e.WebAccess, nil
	}
	if e.Ops == nil {
		return nil, userError("The sites are not available.")
	}
	return &webaccess.Service{DB: e.DB, Run: e.Ops.Run, HTTP: webaccess.LocalStatus, Log: func(line string) { e.Println(line) }}, nil
}

// userError : message destiné tel quel à l'administrateur.
type userError string

func (u userError) Error() string { return string(u) }

func webAccessSite(ctx context.Context, e *Env, in *Input) (*webaccess.Service, *site.Site, error) {
	svc, err := e.webAccess()
	if err != nil {
		return nil, nil, err
	}
	domain := strings.TrimSpace(in.Opt("domainName"))
	st, err := site.Repo{DB: e.DB}.ByName(ctx, domain)
	if err != nil {
		return nil, nil, err
	}
	if st == nil {
		return nil, nil, userError(fmt.Sprintf("Site \"%s\" does not exist.", domain))
	}
	return svc, st, nil
}

// webAccessStatus liste les sites : accès de nginx par ACL ou par le groupe, et site strict
// (640 et 750) ou non.
func webAccessStatus(ctx context.Context, e *Env, _ *Input) int {
	svc, err := e.webAccess()
	if err != nil {
		return e.Error(err.Error())
	}
	rows, err := e.DB.QueryContext(ctx, `SELECT domain_name FROM site ORDER BY domain_name`)
	if err != nil {
		return e.Error(err.Error())
	}
	var domains []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			rows.Close()
			return e.Error(err.Error())
		}
		domains = append(domains, d)
	}
	if err := rows.Close(); err != nil {
		return e.Error(err.Error())
	}
	for _, d := range domains {
		st, err := site.Repo{DB: e.DB}.ByName(ctx, d)
		if err != nil || st == nil {
			continue
		}
		access := "group"
		byACL, err := svc.ByACL(st)
		switch {
		case err != nil:
			access = "unknown (" + err.Error() + ")"
		case byACL:
			access = "acl"
		}
		modes := "640-750"
		if strict, err := svc.Strict(ctx, st); err != nil || !strict {
			modes = "left as they are (the site has SSH, SFTP or FTP accounts in its group)"
		}
		e.Println(fmt.Sprintf("%s nginx=%s modes=%s", d, access, modes))
	}
	return 0
}

// webAccessACL fait passer un site à l'accès par ACL, ou dit ce qui serait fait (--dry-run).
func webAccessACL(ctx context.Context, e *Env, in *Input) int {
	svc, st, err := webAccessSite(ctx, e, in)
	if err != nil {
		return e.Error(err.Error())
	}
	rep, err := svc.Enable(ctx, st, in.Has("dry-run"))
	if err != nil {
		return e.Error(err.Error())
	}
	if in.Has("dry-run") {
		e.Println(fmt.Sprintf("%s: nginx would leave the group \"%s\" and read through ACLs:", st.DomainName, st.User))
		for _, p := range rep.Paths {
			e.Println("  /home/" + st.User + "/" + p)
		}
		if rep.Strict {
			e.Println("No SSH, SFTP or FTP account in the group of the site: files would be kept in 640 and directories in 750.")
		} else {
			e.Println("The site has SSH, SFTP or FTP accounts in its group: its modes would be left as they are.")
		}
		e.Println("<info>Simulation only: nothing was changed.</info>")
		return 0
	}
	if rep.OldWorkers > 0 {
		e.Println(fmt.Sprintf("<comment>%d old nginx process(es) still have the group of the site; they keep it until they exit.</comment>", rep.OldWorkers))
	}
	e.Println(fmt.Sprintf("<info>nginx now reaches %s through ACLs only (home page: %d).</info>", st.DomainName, rep.After))
	return 0
}

// webAccessGroup ramène un site à l'accès par le groupe.
func webAccessGroup(ctx context.Context, e *Env, in *Input) int {
	svc, st, err := webAccessSite(ctx, e, in)
	if err != nil {
		return e.Error(err.Error())
	}
	if err := svc.Disable(ctx, st); err != nil {
		return e.Error(err.Error())
	}
	e.Println(fmt.Sprintf("<info>nginx is a member of the group of %s again; its ACLs were removed.</info>", st.DomainName))
	return 0
}

// webAccessApply repose les ACL de nginx : sur un site, ou sur tous les sites servis par ACL
// (tâche de nuit). Un échec est notifié : un fichier amené à la main resterait non servi.
func webAccessApply(ctx context.Context, e *Env, in *Input) int {
	if strings.TrimSpace(in.Opt("domainName")) != "" {
		svc, st, err := webAccessSite(ctx, e, in)
		if err != nil {
			return e.Error(err.Error())
		}
		byACL, err := svc.ByACL(st)
		if err != nil {
			return e.Error(err.Error())
		}
		if !byACL {
			return e.Error(webaccess.ErrByGroup.Error())
		}
		if err := svc.Apply(ctx, st); err != nil {
			return e.Error(err.Error())
		}
		e.Println(fmt.Sprintf("<info>ACLs of nginx applied again on %s.</info>", st.DomainName))
		return 0
	}
	svc, err := e.webAccess()
	if err != nil {
		return e.Error(err.Error())
	}
	out, err := svc.ApplyAll(ctx)
	if err != nil {
		return e.Error(err.Error())
	}
	// Remise en état unique des exécutables retirés par la 0.6.8 (G-251).
	if n, err := svc.RepairExecOnce(ctx); err != nil {
		e.Println("<comment>Executables not repaired on every site (retried next time): " + err.Error() + "</comment>")
	} else if n > 0 {
		e.Println(fmt.Sprintf("<info>Owner execute bit given back to the executables of ~/.nvm, node_modules and bin folders on %d site(s).</info>", n))
	}
	var failed []string
	for _, o := range out {
		if o.Err != nil {
			failed = append(failed, o.Domain+": "+o.Err.Error())
		}
	}
	if len(failed) > 0 {
		msg := fmt.Sprintf("The ACLs of nginx could not be applied again on %d site(s): %s", len(failed), strings.Join(failed, "; "))
		if _, nerr := notify.Add(ctx, e.DB, notify.SeverityWarning, WebAccessSubject, msg, e.Now()); nerr != nil {
			return e.Error(nerr.Error())
		}
		return e.Error(msg)
	}
	e.Println(fmt.Sprintf("<info>ACLs of nginx applied again on %d site(s).</info>", len(out)))
	_ = taskstate.Succeeded(ctx, e.DB, taskstate.WebAccessPass, e.Now()) // fraîcheur (G-267)
	return 0
}
