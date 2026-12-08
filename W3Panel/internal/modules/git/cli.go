package git

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"golang.org/x/sys/unix"

	"w3panel/internal/module"
	"w3panel/internal/modules/git/gitexec"
	"w3panel/internal/modules/git/provider"
)

// Commandes wpanelctl du module Git (lot G5, G-337, docs/todo_module-git.md §5.10), réservées à
// root. La passphrase d'une clé n'est jamais une option (elle serait visible dans la liste des
// processus et le journal de sudo) : elle est lue sur l'entrée standard quand la clé en a une
// (ou, pour site:git:key:create, avec --passphrase).

// Commands : commandes du module.
func (m *Module) Commands() []module.Command {
	domain := module.Option{Name: "domainName", Required: true}
	return []module.Command{
		{Name: "site:git:status", Description: "wpanelctl site:git:status --domainName=www.domain.com", Options: []module.Option{domain}, Run: cliStatus},
		{Name: "site:git:key:create", Description: "wpanelctl site:git:key:create --domainName=www.domain.com --name=deploy [--passphrase]",
			Options: []module.Option{domain, {Name: "name", Required: true}, {Name: "passphrase", Flag: true}}, Run: cliKeyCreate},
		{Name: "site:git:key:show", Description: "wpanelctl site:git:key:show --domainName=www.domain.com [--name=deploy]",
			Options: []module.Option{domain, {Name: "name"}}, Run: cliKeyShow},
		{Name: "site:git:key:delete", Description: "wpanelctl site:git:key:delete --domainName=www.domain.com --name=deploy",
			Options: []module.Option{domain, {Name: "name", Required: true}}, Run: cliKeyDelete},
		{Name: "site:git:connect", Description: "wpanelctl site:git:connect --domainName=www.domain.com --provider=github --private --url='git@github.com:owner/repository.git' --directory=htdocs/www.domain.com [--branch=main] [--key=deploy] [--hostKey=SHA256:…] [--replaceOrigin] [--confirmInit]",
			Options: []module.Option{domain, {Name: "provider", Required: true}, {Name: "private", Flag: true}, {Name: "url", Required: true}, {Name: "directory", Required: true},
				{Name: "branch"}, {Name: "key"}, {Name: "hostKey"}, {Name: "replaceOrigin", Flag: true}, {Name: "confirmInit", Flag: true}}, Run: cliConnect},
		{Name: "site:git:branches", Description: "wpanelctl site:git:branches --domainName=www.domain.com", Options: []module.Option{domain}, Run: cliBranches},
		{Name: "site:git:branch", Description: "wpanelctl site:git:branch --domainName=www.domain.com --branch=develop",
			Options: []module.Option{domain, {Name: "branch", Required: true}}, Run: cliBranch},
		{Name: "site:git:pull", Description: "wpanelctl site:git:pull --domainName=www.domain.com", Options: []module.Option{domain}, Run: cliPull},
		{Name: "site:git:rollback", Description: "wpanelctl site:git:rollback --domainName=www.domain.com [--commit=<full hash>] [--yes]",
			Options: []module.Option{domain, {Name: "commit"}, {Name: "yes", Flag: true}}, Run: cliRollback},
		{Name: "site:git:commands", Description: "wpanelctl site:git:commands --domainName=www.domain.com [--set < commands.sh] [--clear]",
			Options: []module.Option{domain, {Name: "set", Flag: true}, {Name: "clear", Flag: true}}, Run: cliCommands},
		{Name: "site:git:log", Description: "wpanelctl site:git:log --domainName=www.domain.com", Options: []module.Option{domain}, Run: cliLog},
		{Name: "site:git:disconnect", Description: "wpanelctl site:git:disconnect --domainName=www.domain.com [--yes]",
			Options: []module.Option{domain, {Name: "yes", Flag: true}}, Run: cliDisconnect},
	}
}

// cliHost : host d'une commande (historique et audit au nom de l'appelant).
func cliHost(c *module.CLIRequest) *host {
	user := c.Caller
	if user == "" {
		user = "root"
	}
	return &host{db: c.DB, root: c.Root, encrypt: c.Encrypt, decrypt: c.Decrypt, user: "wpanelctl:" + user, audit: c.Audit}
}

// cliFail : message d'erreur d'une opération, code 1.
func cliFail(c *module.CLIRequest, err error) int {
	var fe formError
	var f *gitexec.Failure
	switch {
	case errors.As(err, &fe):
		fmt.Fprintln(c.Out, string(fe))
	case errors.As(err, &f):
		msg := failureMessages[f.Kind]
		if msg == "" {
			msg = failureMessages[gitexec.FailOther]
		}
		if f.Detail != "" {
			msg += " (" + f.Detail + ")"
		}
		fmt.Fprintln(c.Out, msg)
	default:
		fmt.Fprintln(c.Out, "An error has occurred: \""+err.Error()+"\"")
	}
	return 1
}

// cliSite : site de --domainName.
func cliSite(c *module.CLIRequest) (module.SiteRef, bool) {
	s, err := c.Site(c.Opt("domainName"))
	if err != nil {
		fmt.Fprintln(c.Out, err.Error())
		return s, false
	}
	return s, true
}

// cliLinked : site et dépôt relié.
func cliLinked(ctx context.Context, c *module.CLIRequest) (module.SiteRef, *Link, bool) {
	s, ok := cliSite(c)
	if !ok {
		return s, nil, false
	}
	l, err := LinkOf(ctx, c.DB, s.ID)
	if err != nil {
		cliFail(c, err)
		return s, nil, false
	}
	if l == nil {
		fmt.Fprintln(c.Out, "No Git repository is connected to this site.")
		return s, nil, false
	}
	return s, l, true
}

// readLine : une ligne de l'entrée standard (invite sur la sortie d'erreur si c'est un terminal).
func readLine(c *module.CLIRequest, prompt string) string {
	if c.IsTTY {
		fmt.Fprint(c.Err, prompt)
	}
	line, _ := bufio.NewReader(io.LimitReader(c.In, 4096)).ReadString('\n')
	return strings.TrimRight(line, "\r\n")
}

// readSecret : readLine sans écho sur un terminal (passphrase).
func readSecret(c *module.CLIRequest, prompt string) string {
	if f, ok := c.In.(*os.File); ok && c.IsTTY {
		fd := int(f.Fd())
		if old, err := unix.IoctlGetTermios(fd, unix.TCGETS); err == nil {
			quiet := *old
			quiet.Lflag &^= unix.ECHO
			if unix.IoctlSetTermios(fd, unix.TCSETS, &quiet) == nil {
				defer func() {
					_ = unix.IoctlSetTermios(fd, unix.TCSETS, old)
					fmt.Fprintln(c.Err)
				}()
			}
		}
	}
	return readLine(c, prompt)
}

// passphraseFor : passphrase de la clé keyID lue sur l'entrée standard si elle en a une.
func passphraseFor(ctx context.Context, c *module.CLIRequest, siteID, keyID int64) string {
	if keyID == 0 {
		return ""
	}
	if _, withPass, err := KeyPrivate(ctx, c.DB, siteID, keyID); err == nil && withPass {
		return readSecret(c, "Passphrase of the SSH key: ")
	}
	return ""
}

func linkPassphrase(ctx context.Context, c *module.CLIRequest, s module.SiteRef, l *Link) string {
	if !l.Private || !l.KeyID.Valid {
		return ""
	}
	return passphraseFor(ctx, c, s.ID, l.KeyID.Int64)
}

// confirm : confirmation de l'utilisateur (--yes, ou « yes » saisi sur un terminal).
func confirm(c *module.CLIRequest, question string) bool {
	if c.Has("yes") {
		return true
	}
	if !c.IsTTY {
		fmt.Fprintln(c.Out, "Confirmation required: run again with --yes.")
		return false
	}
	fmt.Fprint(c.Out, question+" (yes/no): ")
	if readLine(c, "") != "yes" {
		fmt.Fprintln(c.Out, "Cancelled.")
		return false
	}
	return true
}

func cliStatus(ctx context.Context, c *module.CLIRequest) int {
	s, ok := cliSite(c)
	if !ok {
		return 1
	}
	l, err := LinkOf(ctx, c.DB, s.ID)
	if err != nil {
		return cliFail(c, err)
	}
	if l == nil {
		fmt.Fprintln(c.Out, "No Git repository is connected to this site.")
		return 0
	}
	tw := tabwriter.NewWriter(c.Out, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "Repository\t%s\nProvider\t%s\nDirectory\t/home/%s/%s\nBranch\t%s\nState\t%s\n", l.URL, l.Provider, s.User, l.Directory, l.Branch, l.State)
	if l.LastPullAt.Valid {
		fmt.Fprintf(tw, "Last update\t%s (%s)\n", l.LastPullAt.Time.UTC().Format("2006-01-02 15:04 UTC"), short(l.LastPullCommit))
	}
	if in, err := inspect(ctx, c.Root, s.User, l.Directory, l.Branch); err != nil {
		fmt.Fprintf(tw, "Working copy\tunreadable (%v)\n", err)
	} else if in.Repo {
		fmt.Fprintf(tw, "Active branch\t%s\nCurrent commit\t%s %s\n", in.Branch, short(in.Head), in.Subject)
		if in.Behind > 0 || in.Ahead > 0 {
			fmt.Fprintf(tw, "Remote branch\t%s (%d behind, %d ahead)\n", short(in.Tracking), in.Behind, in.Ahead)
		}
		if in.Dirty {
			fmt.Fprintf(tw, "Changed files\t%s\n", strings.Join(in.Changes, ", "))
		}
	} else {
		fmt.Fprintln(tw, "Working copy\tnot a Git repository")
	}
	return flushTo(tw)
}

func flushTo(tw *tabwriter.Writer) int {
	if err := tw.Flush(); err != nil {
		return 1
	}
	return 0
}

func cliKeyCreate(ctx context.Context, c *module.CLIRequest) int {
	s, ok := cliSite(c)
	if !ok {
		return 1
	}
	pass := ""
	if c.Has("passphrase") {
		pass = readSecret(c, "Passphrase (8 characters at least): ")
	}
	k, err := cliHost(c).CreateKey(ctx, s, strings.TrimSpace(c.Opt("name")), pass, false)
	if err != nil {
		return cliFail(c, err)
	}
	fmt.Fprintln(c.Out, k.Public)
	fmt.Fprintln(c.Err, "Add this public key to the repository as a read-only deploy key. Fingerprint: "+k.Fingerprint)
	return 0
}

// keyByName : clé du site par son nom.
func keyByName(ctx context.Context, c *module.CLIRequest, siteID int64, name string) (StoredKey, bool) {
	list, err := Keys(ctx, c.DB, siteID)
	if err == nil {
		for _, k := range list {
			if k.Name == name {
				return k, true
			}
		}
	}
	fmt.Fprintf(c.Out, "SSH key \"%s\" does not exist for this site.\n", name)
	return StoredKey{}, false
}

func cliKeyShow(ctx context.Context, c *module.CLIRequest) int {
	s, ok := cliSite(c)
	if !ok {
		return 1
	}
	if name := c.Opt("name"); name != "" {
		k, ok := keyByName(ctx, c, s.ID, name)
		if !ok {
			return 1
		}
		fmt.Fprintln(c.Out, k.Public)
		return 0
	}
	list, err := Keys(ctx, c.DB, s.ID)
	if err != nil {
		return cliFail(c, err)
	}
	tw := tabwriter.NewWriter(c.Out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "Name\tFingerprint\tPassphrase\tIn use\tPublic key")
	for _, k := range list {
		fmt.Fprintf(tw, "%s\t%s\t%v\t%v\t%s\n", k.Name, k.Fingerprint, k.Passphrase, k.InUse, k.Public)
	}
	return flushTo(tw)
}

func cliKeyDelete(ctx context.Context, c *module.CLIRequest) int {
	s, ok := cliSite(c)
	if !ok {
		return 1
	}
	k, ok := keyByName(ctx, c, s.ID, c.Opt("name"))
	if !ok {
		return 1
	}
	if _, err := cliHost(c).RemoveKey(ctx, s, k.ID); errors.Is(err, ErrKeyInUse) {
		fmt.Fprintln(c.Out, "This key is used by the connected repository: disconnect the repository first.")
		return 1
	} else if err != nil {
		return cliFail(c, err)
	}
	fmt.Fprintf(c.Out, "SSH key \"%s\" has been deleted. Remove it from your Git provider too.\n", k.Name)
	return 0
}

func cliConnect(ctx context.Context, c *module.CLIRequest) int {
	s, ok := cliSite(c)
	if !ok {
		return 1
	}
	in := APIConnect{Provider: c.Opt("provider"), Private: c.Has("private"), URL: c.Opt("url"), Directory: strings.Trim(c.Opt("directory"), "/"), Branch: c.Opt("branch"),
		HostKeyFingerprint: c.Opt("hostKey"), ReplaceOrigin: c.Has("replaceOrigin"), ConfirmInit: c.Has("confirmInit")}
	if in.Private || in.Provider == provider.Custom && strings.Contains(in.URL, "@") {
		name := c.Opt("key")
		if name == "" {
			fmt.Fprintln(c.Out, "A private repository needs an SSH key of the site: --key=<name> (see site:git:key:create).")
			return 1
		}
		k, ok := keyByName(ctx, c, s.ID, name)
		if !ok {
			return 1
		}
		in.KeyID = k.ID
		if k.Passphrase {
			in.Passphrase = readSecret(c, "Passphrase of the SSH key: ")
		}
	}
	f, err := connectFormOf(in)
	if err != nil {
		return cliFail(c, err)
	}
	out, err := cliHost(c).connectAPI(ctx, s, f, in.Passphrase)
	var hk *hostKeysError
	if errors.As(err, &hk) {
		fmt.Fprintln(c.Out, "The identity of the Git server must be accepted. Compare the fingerprint with the one given by the administrator of the server, then run again with --hostKey=<fingerprint>:")
		for _, k := range hk.keys {
			fmt.Fprintf(c.Out, "  %s %s\n", k.Type, k.Fingerprint)
		}
		return 1
	}
	if errors.Is(err, ErrConnected) {
		fmt.Fprintln(c.Out, "This site is already connected to a repository.")
		return 1
	}
	if err != nil {
		return cliFail(c, err)
	}
	fmt.Fprintf(c.Out, "The repository has been connected (%s, branch %s, %s).\n", out.Operation, out.Working.Branch, short(out.Working.Head))
	return 0
}

func cliBranches(ctx context.Context, c *module.CLIRequest) int {
	s, l, ok := cliLinked(ctx, c)
	if !ok {
		return 1
	}
	info, err := cliHost(c).Branches(ctx, s, l, linkPassphrase(ctx, c, s, l))
	if err != nil {
		return cliFail(c, err)
	}
	for _, b := range info.Branches {
		mark := ""
		switch {
		case b == l.Branch:
			mark = " (tracked)"
		case b == info.Default:
			mark = " (default)"
		}
		fmt.Fprintln(c.Out, b+mark)
	}
	return 0
}

func cliBranch(ctx context.Context, c *module.CLIRequest) int {
	s, l, ok := cliLinked(ctx, c)
	if !ok {
		return 1
	}
	branch := c.Opt("branch")
	ch, err := cliHost(c).ChangeBranch(ctx, s, l, branch, linkPassphrase(ctx, c, s, l))
	if err != nil {
		return cliFail(c, err)
	}
	fmt.Fprintf(c.Out, "The tracked branch has been changed (%s → %s, %s).\n", l.Branch, branch, short(ch.After))
	return 0
}

func cliPull(ctx context.Context, c *module.CLIRequest) int {
	s, l, ok := cliLinked(ctx, c)
	if !ok {
		return 1
	}
	ch, err := cliHost(c).Update(ctx, s, l, linkPassphrase(ctx, c, s, l))
	if err != nil {
		return cliFail(c, err)
	}
	if ch.UpToDate {
		fmt.Fprintf(c.Out, "The site is already up to date (%s).\n", short(ch.After))
		return 0
	}
	fmt.Fprintf(c.Out, "The site has been updated (%s → %s, %d commit(s), %d file(s)).\n", short(ch.Before), short(ch.After), ch.Added, ch.FilesCount)
	if ch.Commands != nil {
		fmt.Fprintln(c.Out, "Commands after update:")
		fmt.Fprintln(c.Out, CommandsMessage(ch.Commands))
		if ch.Commands.Code != 0 {
			return 1
		}
	}
	return 0
}

// cliCommands : commandes après la mise à jour (G-403) : affichées ; --set : lues sur l'entrée
// standard ; --clear : retirées.
func cliCommands(ctx context.Context, c *module.CLIRequest) int {
	s, l, ok := cliLinked(ctx, c)
	if !ok {
		return 1
	}
	set, clear := c.Has("set"), c.Has("clear")
	switch {
	case set && clear:
		fmt.Fprintln(c.Out, "Use --set or --clear, not both.")
		return 1
	case !set && !clear:
		if l.Commands == "" {
			fmt.Fprintln(c.Out, "No commands after update.")
		} else {
			fmt.Fprintln(c.Out, l.Commands)
		}
		return 0
	}
	text := ""
	if set {
		b, err := io.ReadAll(io.LimitReader(c.In, 64<<10))
		if err != nil {
			return cliFail(c, err)
		}
		text = string(b)
	}
	cmds, err := cliHost(c).SaveCommands(ctx, s, text)
	if err != nil {
		return cliFail(c, err)
	}
	if cmds == "" {
		fmt.Fprintln(c.Out, "No commands after update.")
	} else {
		fmt.Fprintln(c.Out, "The commands after update have been saved.")
	}
	return 0
}

func cliRollback(ctx context.Context, c *module.CLIRequest) int {
	s, l, ok := cliLinked(ctx, c)
	if !ok {
		return 1
	}
	x := cliHost(c)
	pre, err := x.Rollback(ctx, s, l, c.Opt("commit"), true)
	if err != nil {
		return cliFail(c, err)
	}
	ch := pre.Change
	fmt.Fprintf(c.Out, "Current version:    %s %s\nVersion to restore: %s %s\n", short(ch.Current.Hash), ch.Current.Subject, short(ch.Target.Hash), ch.Target.Subject)
	fmt.Fprintf(c.Out, "Commits removed: %d, applied: %d, files changed: %d\n", ch.Removed, ch.Added, ch.FilesCount)
	for _, f := range ch.Files {
		fmt.Fprintln(c.Out, "  "+f)
	}
	fmt.Fprintln(c.Out, "Only the files tracked by Git go back: the database, uploaded files and ignored directories are not changed.")
	if !confirm(c, "Roll back the site to "+short(ch.Target.Hash)+"?") {
		return 1
	}
	resp, err := x.Rollback(ctx, s, l, ch.Target.Hash, false)
	if err != nil {
		return cliFail(c, err)
	}
	fmt.Fprintf(c.Out, "The site has been rolled back (%s → %s).\n", short(resp.Change.Before), short(resp.Change.After))
	return 0
}

func cliLog(ctx context.Context, c *module.CLIRequest) int {
	s, ok := cliSite(c)
	if !ok {
		return 1
	}
	ops, err := Operations(ctx, c.DB, s.ID, 50)
	if err != nil {
		return cliFail(c, err)
	}
	tw := tabwriter.NewWriter(c.Out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "Date\tUser\tOperation\tBranch\tResult\tVersions\tMessage")
	for _, op := range ops {
		versions := strings.Trim(short(op.CommitBefore)+" → "+short(op.CommitAfter), " →")
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", op.StartedAt.UTC().Format("2006-01-02 15:04:05"), op.UserName, op.Kind, op.Branch, op.Result, versions,
			strings.ReplaceAll(op.Message, "\n", " "))
	}
	return flushTo(tw)
}

func cliDisconnect(ctx context.Context, c *module.CLIRequest) int {
	s, l, ok := cliLinked(ctx, c)
	if !ok {
		return 1
	}
	if !confirm(c, "Disconnect the repository "+l.URL+"? Its directory and files are kept.") {
		return 1
	}
	if err := cliHost(c).Disconnect(ctx, s, l); err != nil {
		return cliFail(c, err)
	}
	fmt.Fprintln(c.Out, "The repository has been disconnected. Its directory and files have not been changed.")
	return 0
}
