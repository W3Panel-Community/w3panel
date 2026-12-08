package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"w3panel/internal/site"
	"w3panel/internal/siteusers"
)

// Comptes FTPS d'un site (G-247, plan des comptes FTPS multiples, lot 2, réalisé : G-246 à G-249) : le compte principal
// <compte>.ftp et jusqu'à 19 autres, <compte>.<nom>, chacun enfermé dans un dossier de la racine
// web du site. Le mot de passe du compte principal se change dans l'onglet SSH / FTP du site, ou
// ici avec --name=ftp.

// ftpAccountCommands déclare les commandes.
func ftpAccountCommands() []*Command {
	dom := Option{Name: "domainName", Required: true}
	name := Option{Name: "name", Required: true}
	return []*Command{
		{Name: "site:ftp-account:list", Description: "wpanelctl site:ftp-account:list --domainName=www.domain.com", Profiles: root,
			Options: []Option{dom}, Run: ftpAccountList},
		{Name: "site:ftp-account:add", Description: "wpanelctl site:ftp-account:add --domainName=www.domain.com --name=designer --directory=media --password-stdin", Profiles: root,
			Comment: "Directory: inside the web root of the site, relative to it or as a full path; it must exist.",
			Options: []Option{dom, name, {Name: "directory"}, {Name: "password"}, {Name: "password-stdin", Flag: true}}, Run: ftpAccountAdd},
		{Name: "site:ftp-account:password", Description: "wpanelctl site:ftp-account:password --domainName=www.domain.com --name=designer --password-stdin", Profiles: root,
			Options: []Option{dom, name, {Name: "password"}, {Name: "password-stdin", Flag: true}}, Run: ftpAccountPassword},
		{Name: "site:ftp-account:directory", Description: "wpanelctl site:ftp-account:directory --domainName=www.domain.com --name=designer --directory=media/2026", Profiles: root,
			Options: []Option{dom, name, {Name: "directory", Required: true}}, Run: ftpAccountDirectory},
		{Name: "site:ftp-account:delete", Description: "wpanelctl site:ftp-account:delete --domainName=www.domain.com --name=designer", Profiles: root,
			Options: []Option{dom, name}, Run: ftpAccountDelete},
	}
}

// ftpAccountSite : service et site de --domainName.
func ftpAccountSite(ctx context.Context, e *Env, in *Input) (*siteusers.Service, *site.Site, error) {
	svc, err := e.siteUsers()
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

// violationsError écrit les messages de validation, champ par champ, et rend le code d'erreur.
func violationsError(e *Env, v siteusers.Violations) int {
	fields := make([]string, 0, len(v))
	for f := range v {
		fields = append(fields, f)
	}
	sort.Strings(fields)
	var msgs []string
	for _, f := range fields {
		for _, m := range v[f] {
			msgs = append(msgs, f+": "+m)
		}
	}
	return e.Error(strings.Join(msgs, "\n"))
}

// ftpAccountList liste les comptes FTPS d'un site : nom de connexion, dossier, date, état.
func ftpAccountList(ctx context.Context, e *Env, in *Input) int {
	svc, st, err := ftpAccountSite(ctx, e, in)
	if err != nil {
		return e.Error(err.Error())
	}
	list, err := svc.FTPAccounts(ctx, st)
	if err != nil {
		return e.Error(err.Error())
	}
	if len(list) == 0 {
		e.Println("No FTPS account has been created for this site.")
		return 0
	}
	for _, a := range list {
		dir := "/home/" + st.User
		if !a.Main {
			dir += "/" + a.Directory
		}
		line := fmt.Sprintf("%s %s %s", a.Login, dir, a.CreatedAt.Format("2006-01-02"))
		if a.Main {
			line += " (main account)"
		}
		if a.Unavailable != "" {
			line += " <comment>unavailable: " + a.Unavailable + "</comment>"
		}
		e.Println(line)
	}
	e.Println(fmt.Sprintf("<info>%d of %d FTPS account(s).</info>", len(list), siteusers.MaxFTPAccounts))
	return 0
}

// passwordOption : mot de passe lu sur l'entrée standard avec --password-stdin (première ligne,
// fin de ligne retirée : G-263, LP-AUDIT-164, le mot de passe n'apparaît ni dans la liste des
// processus ni dans l'historique du shell), sinon pris de --password (gardé pour les scripts
// existants). L'un des deux, pas les deux. Comptes FTPS, et comptes du panneau (G-380, APP-4).
func passwordOption(e *Env, in *Input) (string, error) {
	switch {
	case in.Has("password-stdin") && in.Has("password"):
		return "", errors.New("Use --password or --password-stdin, not both.")
	case in.Has("password-stdin"):
		if e.In == nil {
			return "", errors.New("No password on the standard input.")
		}
		line, err := bufio.NewReader(io.LimitReader(e.In, 4096)).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		pw := strings.TrimRight(line, "\r\n")
		if pw == "" {
			return "", errors.New("No password on the standard input.")
		}
		return pw, nil
	case strings.TrimSpace(in.Opt("password")) != "":
		return in.Opt("password"), nil
	}
	return "", errors.New("The password is required: --password-stdin (recommended) or --password.")
}

// ftpAccountAdd ajoute un compte FTPS.
func ftpAccountAdd(ctx context.Context, e *Env, in *Input) int {
	svc, st, err := ftpAccountSite(ctx, e, in)
	if err != nil {
		return e.Error(err.Error())
	}
	pw, err := passwordOption(e, in)
	if err != nil {
		return e.Error(err.Error())
	}
	input := siteusers.FTPAccountInput{Name: in.Opt("name"), Directory: in.Opt("directory"), Password: pw}
	v, err := svc.CreateFTPAccount(ctx, st, input)
	if err != nil {
		return e.Error(err.Error())
	}
	if len(v) > 0 {
		return violationsError(e, v)
	}
	dir := siteusers.NormalizeFTPDirectory(st, input.Directory)
	_ = e.audit(ctx, "SITE_FTP_ACCOUNT_ADD", map[string]any{"site": st.DomainName, "ftpUser": st.User + "." + input.Name, "directory": dir})
	e.Println(fmt.Sprintf("<info>FTPS account %s.%s has been added, in /home/%s/%s.</info>", st.User, input.Name, st.User, dir))
	return 0
}

// ftpAccountPassword change le mot de passe d'un compte FTPS (principal compris : --name=ftp).
func ftpAccountPassword(ctx context.Context, e *Env, in *Input) int {
	svc, st, err := ftpAccountSite(ctx, e, in)
	if err != nil {
		return e.Error(err.Error())
	}
	name := in.Opt("name")
	pw, err := passwordOption(e, in)
	if err != nil {
		return e.Error(err.Error())
	}
	v, err := svc.SetFTPAccountPassword(ctx, st, name, pw)
	if err != nil {
		return e.Error(err.Error())
	}
	if len(v) > 0 {
		return violationsError(e, v)
	}
	_ = e.audit(ctx, "SITE_FTP_ACCOUNT_PASSWORD", map[string]any{"site": st.DomainName, "ftpUser": st.User + "." + name})
	e.Println(fmt.Sprintf("<info>The password of %s.%s has been changed; its open sessions were closed.</info>", st.User, name))
	return 0
}

// ftpAccountDirectory change le dossier d'un compte FTPS (sauf le principal).
func ftpAccountDirectory(ctx context.Context, e *Env, in *Input) int {
	svc, st, err := ftpAccountSite(ctx, e, in)
	if err != nil {
		return e.Error(err.Error())
	}
	name, dir := in.Opt("name"), in.Opt("directory")
	v, err := svc.SetFTPAccountDirectory(ctx, st, name, dir)
	if err != nil {
		return e.Error(err.Error())
	}
	if len(v) > 0 {
		return violationsError(e, v)
	}
	dir = siteusers.NormalizeFTPDirectory(st, dir)
	_ = e.audit(ctx, "SITE_FTP_ACCOUNT_DIRECTORY", map[string]any{"site": st.DomainName, "ftpUser": st.User + "." + name, "directory": dir})
	e.Println(fmt.Sprintf("<info>%s.%s now uses /home/%s/%s; its open sessions were closed.</info>", st.User, name, st.User, dir))
	return 0
}

// ftpAccountDelete supprime un compte FTPS (sauf le principal).
func ftpAccountDelete(ctx context.Context, e *Env, in *Input) int {
	svc, st, err := ftpAccountSite(ctx, e, in)
	if err != nil {
		return e.Error(err.Error())
	}
	name := in.Opt("name")
	v, err := svc.DeleteFTPAccount(ctx, st, name)
	if err != nil {
		return e.Error(err.Error())
	}
	if len(v) > 0 {
		return violationsError(e, v)
	}
	_ = e.audit(ctx, "SITE_FTP_ACCOUNT_DELETE", map[string]any{"site": st.DomainName, "ftpUser": st.User + "." + name})
	e.Println(fmt.Sprintf("<info>FTPS account %s.%s has been deleted; its open sessions were closed.</info>", st.User, name))
	return 0
}
