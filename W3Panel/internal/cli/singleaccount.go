package cli

import (
	"context"
	"fmt"
	"strings"

	"w3panel/internal/siteusers"
)

// Passage d'un site au compte unique (G-242, docs/todo_compte-unique-par-site.md, lot 3) : les
// comptes SSH, SFTP et FTP d'avant G-240 sont retirés, leurs clés reprises sur le compte du
// site. Site par site, à la demande ; jamais par une mise à jour.

// singleAccountCommands déclare les commandes.
func singleAccountCommands() []*Command {
	return []*Command{
		{Name: "site:single-account:status", Description: "wpanelctl site:single-account:status", Profiles: root, Run: singleAccountStatus},
		{Name: "site:single-account:convert", Description: "wpanelctl site:single-account:convert --domainName=www.domain.com [--dry-run] [--keep-sftp-keys]", Profiles: root,
			Options: []Option{{Name: "domainName", Required: true}, {Name: "dry-run", Flag: true}, {Name: "keep-sftp-keys", Flag: true}}, Run: singleAccountConvert},
	}
}

// siteUsers renvoie le service des comptes des sites.
func (e *Env) siteUsers() (*siteusers.Service, error) {
	if e.Ops == nil {
		return nil, userError("The sites are not available.")
	}
	return &siteusers.Service{DB: e.Ops.DB, Run: e.Ops.Run, Now: e.Now, PasswdFile: e.PasswdFile}, nil
}

// singleAccountStatus liste les sites : comptes d'avant G-240 restants, connexion du compte du
// site, masque 027.
func singleAccountStatus(ctx context.Context, e *Env, _ *Input) int {
	svc, err := e.siteUsers()
	if err != nil {
		return e.Error(err.Error())
	}
	list, err := svc.LegacyStatuses(ctx)
	if err != nil {
		return e.Error(err.Error())
	}
	left := 0
	for _, r := range list {
		state := "single account"
		if r.SSH+r.SFTP+r.FTP > 0 {
			left++
			state = fmt.Sprintf("to convert (ssh=%d sftp=%d ftp=%d)", r.SSH, r.SFTP, r.FTP)
		}
		login := "closed"
		if r.LoginOpened {
			login = "opened"
		}
		umask := "007"
		if r.UmaskSet {
			umask = "027"
		}
		e.Println(fmt.Sprintf("%s %s login=%s umask=%s", r.Domain, state, login, umask))
	}
	e.Println(fmt.Sprintf("<info>%d site(s) still have SSH, SFTP or FTP accounts of their own.</info>", left))
	return 0
}

// printPlan écrit ce que la conversion fait (ou ferait).
func printPlan(e *Env, p siteusers.LegacyPlan, dry bool) {
	verb := func(done, would string) string {
		if dry {
			return would
		}
		return done
	}
	if !p.HasLegacy() {
		e.Println(fmt.Sprintf("%s: no SSH, SFTP or FTP account of its own.", p.Domain))
	}
	for _, a := range p.Accounts {
		line := fmt.Sprintf("  %s account %s: %s", strings.ToUpper(a.Kind), a.UserName, verb("removed", "would be removed"))
		switch {
		case a.Keys > 0 && a.Kind != siteusers.SSH && !p.SFTPKeysKept:
			// Clés d'un compte SFTP enfermé : pas reprises sans --keep-sftp-keys (G-263).
			line += fmt.Sprintf(", %d key(s) NOT moved: they would open the whole site account, with a shell if the site has one (--keep-sftp-keys to move them)", a.Keys)
		case a.Keys > 0:
			line += fmt.Sprintf(", %d key(s) %s the site account", a.Keys, verb("moved to", "would move to"))
		default:
			line += ", no key: this person needs a key for the site account (password not carried over)"
		}
		if a.Rejected > 0 {
			line += fmt.Sprintf(", %d key(s) with options or of a refused type left out", a.Rejected)
		}
		if a.Kind == siteusers.SSH {
			dir := fmt.Sprintf("/home/%s/%s/%s/", p.User, siteusers.LegacyDir, a.UserName)
			line += fmt.Sprintf("; home directory %s %s", verb("kept in", "would be kept in"), dir)
			switch {
			case a.CrontabLines > 0:
				line += fmt.Sprintf("; crontab (%d line(s)) %s %scrontab, NOT installed: check it and add the jobs to the site", a.CrontabLines, verb("saved in", "would be saved in"), dir)
			case a.CrontabLines < 0:
				line += "; crontab unreadable"
			}
		}
		e.Println(line)
	}
	if p.OpensLogin {
		e.Println("  The connection of the site account " + verb("was opened", "would be opened") + " with these keys (shell or SFTP, as the access of the site says).")
	}
	if p.FTPOpen && !p.FTPPasswordSet {
		e.Println("  FTP stays open for the site: it connects over FTPS as " + siteusers.FTPUserName(p.User) + " once an FTPS password is set (SSH / FTP page of the site).")
	}
	if p.ForeignFiles > 0 {
		e.Println(fmt.Sprintf("  %d file(s) of other accounts in the site %s to %s.", p.ForeignFiles, verb("given back", "would be given back"), p.User))
	}
	if !p.UmaskSet {
		e.Println("  The site account " + verb("now creates", "would create") + " files in 640 and directories in 750 (umask 027).")
	}
}

// singleAccountConvert fait passer un site au compte unique, ou dit ce qui serait fait.
func singleAccountConvert(ctx context.Context, e *Env, in *Input) int {
	_, st, err := webAccessSite(ctx, e, in)
	if err != nil {
		return e.Error(err.Error())
	}
	svc, err := e.siteUsers()
	if err != nil {
		return e.Error(err.Error())
	}
	if in.Has("dry-run") {
		plan, err := svc.LegacyInventory(ctx, st)
		if err != nil {
			return e.Error(err.Error())
		}
		printPlan(e, plan, true)
		e.Println("<info>Simulation only: nothing was changed.</info>")
		return 0
	}
	plan, err := svc.ConvertSingleAccount(ctx, st, siteusers.ConvertOptions{KeepSFTPKeys: in.Has("keep-sftp-keys")})
	if err != nil {
		return e.Error(err.Error() + " (nothing is lost: run the command again once the cause is fixed)")
	}
	printPlan(e, plan, false)
	// Droits de nginx : le site n'a plus de compte dans son groupe, il devient strict (640 et
	// 750) dès que nginx le lit par ACL.
	wa, err := e.webAccess()
	if err != nil {
		return e.Error(err.Error())
	}
	byACL, err := wa.ByACL(st)
	switch {
	case err != nil:
		return e.Error(err.Error())
	case byACL:
		if err := wa.Apply(ctx, st); err != nil {
			return e.Error("accounts converted; the ACLs of nginx could not be applied again: " + err.Error())
		}
		e.Println("  Files kept in 640 and directories in 750; nginx reads the web root through ACLs.")
	default:
		e.Println("<comment>nginx still reads this site as a member of its group: run wpanelctl site:web-access:acl --domainName=" + st.DomainName + "</comment>")
	}
	e.Println(fmt.Sprintf("<info>%s now has a single account: %s.</info>", st.DomainName, st.User))
	return 0
}
