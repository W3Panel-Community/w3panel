package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"w3panel/internal/module"
	"w3panel/internal/site"
	"w3panel/internal/siteproxy"
	"w3panel/internal/system"
)

// Système de modules (docs/todo_module-git.md, lot M0, G-332) : module:list, module:enable,
// module:disable (mêmes actions que Paramètres > Modules), et commandes des modules compilés,
// derrière le garde d'activation.

func (e *Env) modules() *module.Registry {
	if e.Modules != nil {
		return e.Modules
	}
	return module.Default
}

func (e *Env) moduleManager() *module.Manager {
	return &module.Manager{DB: e.DB, Registry: e.modules(), Now: e.Now, Executable: e.ModuleExecutable}
}

func moduleAdminCommands() []*Command {
	return []*Command{
		{Name: "module:list", Description: "wpanelctl module:list", Profiles: root, Run: moduleList},
		{Name: "module:enable", Description: "wpanelctl module:enable --name=git", Profiles: root, Options: []Option{{Name: "name", Required: true}}, Run: moduleEnable},
		{Name: "module:disable", Description: "wpanelctl module:disable --name=git", Comment: "Data, settings and the files of the sites are kept",
			Profiles: root, Options: []Option{{Name: "name", Required: true}}, Run: moduleDisable},
		// Modules permis site par site (G-350) : même réglage que Paramètres > Modules.
		{Name: "module:site:list", Description: "wpanelctl module:site:list --name=git", Profiles: root, Options: []Option{{Name: "name", Required: true}}, Run: moduleSiteList},
		{Name: "module:site:enable", Description: "wpanelctl module:site:enable --name=git --domainName=www.domain.com", Comment: "The module is usable on this site, by everyone who has access to it",
			Profiles: root, Options: []Option{{Name: "name", Required: true}, {Name: "domainName", Required: true}}, Run: moduleSiteEnable},
		{Name: "module:site:disable", Description: "wpanelctl module:site:disable --name=git --domainName=www.domain.com", Comment: "The data of the module on this site is kept",
			Profiles: root, Options: []Option{{Name: "name", Required: true}, {Name: "domainName", Required: true}}, Run: moduleSiteDisable},
	}
}

// siteTabsModule : module à onglet de site du registre, ou message d'erreur.
func (e *Env) siteTabsModule(name string) (module.SiteTabsModule, string) {
	m := e.modules().Get(name)
	if m == nil {
		return nil, fmt.Sprintf("Module \"%s\" does not exist.", name)
	}
	tm, ok := m.(module.SiteTabsModule)
	if !ok {
		return nil, fmt.Sprintf("Module \"%s\" has no site tab: it is not enabled site by site.", name)
	}
	return tm, ""
}

// moduleSiteList : sites où le module est permis.
func moduleSiteList(ctx context.Context, e *Env, in *Input) int {
	name := strings.TrimSpace(in.Opt("name"))
	if _, msg := e.siteTabsModule(name); msg != "" {
		return e.Error(msg)
	}
	allowed, err := module.SitesAllowed(ctx, e.DB, name)
	if err != nil {
		return e.Error(err.Error())
	}
	rows, err := e.DB.QueryContext(ctx, `SELECT id, domain_name FROM site ORDER BY domain_name`)
	if err != nil {
		return e.Error(err.Error())
	}
	defer rows.Close()
	n, total := 0, 0
	for rows.Next() {
		var id int64
		var domain string
		if err := rows.Scan(&id, &domain); err != nil {
			return e.Error(err.Error())
		}
		total++
		if allowed[id] {
			e.Println(domain)
			n++
		}
	}
	if err := rows.Err(); err != nil {
		return e.Error(err.Error())
	}
	e.Println(fmt.Sprintf("<info>Module \"%s\" enabled for %d of %d site(s).</info>", name, n, total))
	return 0
}

func moduleSiteEnable(ctx context.Context, e *Env, in *Input) int {
	return moduleSiteSet(ctx, e, in, true)
}
func moduleSiteDisable(ctx context.Context, e *Env, in *Input) int {
	return moduleSiteSet(ctx, e, in, false)
}

// moduleSiteSet permet ou retire le module pour un site (audit MODULE_SITE_ACCESS).
func moduleSiteSet(ctx context.Context, e *Env, in *Input, allowed bool) int {
	name := strings.TrimSpace(in.Opt("name"))
	if _, msg := e.siteTabsModule(name); msg != "" {
		return e.Error(msg)
	}
	domain := strings.ToLower(strings.TrimSpace(in.Opt("domainName")))
	s, err := site.Repo{DB: e.DB}.ByName(ctx, domain)
	if err != nil {
		return e.Error(err.Error())
	}
	if s == nil {
		return e.Error(fmt.Sprintf("Site \"%s\" does not exist.", domain))
	}
	if allowed && !module.AppliesTo(e.modules().Get(name), s.Type) {
		return e.Error(fmt.Sprintf("Module \"%s\" is not available for a site of type %s.", name, s.Type))
	}
	// Module qui tient le vhost de reverse proxys (G-480) : la case et le vhost changent ensemble.
	if pm, ok := e.modules().Get(name).(module.ProxyModule); ok {
		return moduleProxySiteSet(ctx, e, pm, s, allowed)
	}
	now := time.Now
	if e.Now != nil {
		now = e.Now
	}
	if err := module.SetSiteAllowed(ctx, e.DB, name, s.ID, allowed, now()); err != nil {
		return e.Error(err.Error())
	}
	if err := e.audit(ctx, "MODULE_SITE_ACCESS", map[string]any{"module": name, "site": s.DomainName, "allowed": allowed}); err != nil {
		fmt.Fprintln(e.Err, "journal d'audit :", err)
	}
	if allowed {
		e.Println(fmt.Sprintf("Module \"%s\" is enabled for the site %s.", name, s.DomainName))
	} else {
		e.Println(fmt.Sprintf("Module \"%s\" is disabled for the site %s. Its data is kept.", name, s.DomainName))
	}
	return 0
}

// moduleProxySiteSet confie un reverse proxy à un module qui tient des vhosts, ou le lui reprend
// (même conversion que la page Modules : vhost contrôlé par « nginx -t », remis en cas de refus).
func moduleProxySiteSet(ctx context.Context, e *Env, pm module.ProxyModule, s *site.Site, allowed bool) int {
	name := pm.Name()
	on, err := module.Enabled(ctx, e.DB, name)
	if err != nil {
		return e.Error(err.Error())
	}
	if !on {
		return e.Error(fmt.Sprintf("Module \"%s\" is not enabled.", name))
	}
	if e.Ops == nil {
		return e.Error("Site operations are not available.")
	}
	held, err := module.SiteAllowed(ctx, e.DB, name, s.ID)
	if err != nil {
		return e.Error(err.Error())
	}
	if held != allowed {
		pm.RegisterProxy(&siteproxy.Service{Ops: e.Ops, Module: name})
		if allowed {
			err = pm.TakeSite(ctx, s.ID, false)
		} else {
			err = pm.ReleaseSite(ctx, s.ID)
		}
		if err != nil {
			return e.Error(err.Error())
		}
		if err := e.audit(ctx, "MODULE_SITE_ACCESS", map[string]any{"module": name, "site": s.DomainName, "allowed": allowed}); err != nil {
			fmt.Fprintln(e.Err, "journal d'audit :", err)
		}
	}
	if allowed {
		e.Println(fmt.Sprintf("Module \"%s\" is enabled for the site %s: its vhost is now generated by the module.", name, s.DomainName))
	} else {
		e.Println(fmt.Sprintf("Module \"%s\" is disabled for the site %s: it is a simple reverse proxy again. Its data is kept.", name, s.DomainName))
	}
	return 0
}

func moduleList(ctx context.Context, e *Env, _ *Input) int {
	list, err := e.moduleManager().List(ctx)
	if err != nil {
		return e.Error(err.Error())
	}
	if len(list) == 0 {
		e.Println("No module is included in this version of W3Panel.")
		return 0
	}
	var rows [][]string
	for _, m := range list {
		state := "disabled"
		switch {
		case m.Enabled:
			state = "enabled"
		case !m.Available():
			state = "unavailable"
		}
		var missing []string
		for _, q := range m.Missing {
			missing = append(missing, q.Program+" ("+q.Package+")")
		}
		rows = append(rows, []string{m.Name, m.Title, state, strings.Join(missing, ", ")})
	}
	Table(e.Out, []string{"Name", "Title", "State", "Missing programs"}, rows)
	return 0
}

func moduleEnable(ctx context.Context, e *Env, in *Input) int {
	name := strings.TrimSpace(in.Opt("name"))
	applied, err := e.moduleManager().Enable(ctx, name)
	var miss *module.MissingError
	switch {
	case errors.Is(err, module.ErrUnknown):
		return e.Error(fmt.Sprintf("Module \"%s\" does not exist.", name))
	case errors.As(err, &miss):
		return e.Error(fmt.Sprintf("Module \"%s\" cannot be enabled, required programs are missing. Install them with: apt install %s", name, strings.Join(miss.Packages(), " ")))
	case err != nil:
		return e.Error(fmt.Sprintf("An error has occurred: \"%s\"", err))
	}
	for _, a := range applied {
		e.Println(fmt.Sprintf("Migration %d (%s) applied.", a.Version, a.Name))
	}
	e.Println(fmt.Sprintf("Module \"%s\" has been enabled.", name))
	return 0
}

func moduleDisable(ctx context.Context, e *Env, in *Input) int {
	name := strings.TrimSpace(in.Opt("name"))
	err := e.moduleManager().Disable(ctx, name)
	switch {
	case errors.Is(err, module.ErrUnknown):
		return e.Error(fmt.Sprintf("Module \"%s\" does not exist.", name))
	case errors.Is(err, module.ErrHoldsSites):
		return e.Error(fmt.Sprintf("Module \"%s\" still generates the vhost of sites: disable it for these sites first (module:site:list, module:site:disable).", name))
	case err != nil:
		return e.Error(fmt.Sprintf("An error has occurred: \"%s\"", err))
	}
	e.Println(fmt.Sprintf("Module \"%s\" has been disabled. Its data is kept.", name))
	return 0
}

// moduleCommands : commandes des modules du registre, confinées à leurs préfixes (panique
// sinon : erreur de programmation vue au démarrage et par les tests).
func moduleCommands(reg *module.Registry) []*Command {
	var out []*Command
	for _, m := range reg.All() {
		cm, ok := m.(module.CLIModule)
		if !ok {
			continue
		}
		name := m.Name()
		for _, mc := range cm.Commands() {
			if err := module.CheckCommandName(name, mc.Name); err != nil {
				panic(err)
			}
			profiles := mc.Profiles
			if len(profiles) == 0 {
				profiles = root
			}
			var opts []Option
			for _, o := range mc.Options {
				opts = append(opts, Option{Name: o.Name, Required: o.Required, Flag: o.Flag, Default: o.Default, HasDef: o.Default != ""})
			}
			out = append(out, &Command{Name: mc.Name, Description: mc.Description, Profiles: profiles, Options: opts, Run: moduleRun(m, mc)})
		}
	}
	return out
}

// siteNotAllowedMsg : module activé mais non permis pour le site (G-350).
const siteNotAllowedMsg = "Module \"%s\" is not enabled for the site %s (Modules page of the panel, or wpanelctl module:site:enable)."

// moduleRun : garde d'activation, puis la commande du module.
func moduleRun(m module.Module, mc module.Command) func(ctx context.Context, e *Env, in *Input) int {
	name := m.Name()
	return func(ctx context.Context, e *Env, in *Input) int {
		on, err := module.Enabled(ctx, e.DB, name)
		if err != nil {
			return e.Error(fmt.Sprintf("An error has occurred: \"%s\"", err))
		}
		if !on {
			return e.Error(fmt.Sprintf("Module \"%s\" is disabled.", name))
		}
		// Commande d'un site : module permis pour ce site (G-350).
		if domain := strings.ToLower(strings.TrimSpace(in.Opt("domainName"))); domain != "" && module.PerSite(e.modules().Get(name)) {
			usable, found, err := module.SiteUsableByDomain(ctx, e.DB, name, domain)
			if err != nil {
				return e.Error(fmt.Sprintf("An error has occurred: \"%s\"", err))
			}
			if found && !usable {
				return e.Error(fmt.Sprintf(siteNotAllowedMsg, name, domain))
			}
		}
		// Module qui tient des vhosts : opérations du cœur prêtées à ses commandes (G-484), au
		// module même dont la commande est lancée.
		if pm, ok := m.(module.ProxyModule); ok && e.Ops != nil {
			pm.RegisterProxy(&siteproxy.Service{Ops: e.Ops, Module: name})
		}
		now := e.Now
		if now == nil {
			now = time.Now
		}
		return mc.Run(ctx, &module.CLIRequest{Out: e.Out, Err: e.Err, In: e.In, Caller: e.Caller, DB: e.DB, Now: now, Opt: in.Opt, Has: in.Has,
			IsTTY: e.IsTTY, Site: e.moduleSite(ctx, name), Audit: func(event string, data map[string]any) {
				if err := e.audit(context.WithoutCancel(ctx), event, data); err != nil {
					fmt.Fprintln(e.Err, "journal d'audit :", err)
				}
			}, Root: e.moduleRoot(name), Encrypt: e.moduleEncrypt, Decrypt: e.moduleDecrypt})
	}
}

// moduleSite : site d'un domaine pour une commande de module.
func (e *Env) moduleSite(ctx context.Context, name string) func(domain string) (module.SiteRef, error) {
	return func(domain string) (module.SiteRef, error) {
		s, err := site.Repo{DB: e.DB}.ByName(ctx, strings.ToLower(strings.TrimSpace(domain)))
		if err != nil {
			return module.SiteRef{}, err
		}
		if s == nil {
			return module.SiteRef{}, fmt.Errorf("Site \"%s\" does not exist.", domain)
		}
		if module.PerSite(e.modules().Get(name)) {
			if usable, err := module.SiteUsable(ctx, e.DB, name, s.ID); err != nil || !usable {
				if err != nil {
					return module.SiteRef{}, err
				}
				return module.SiteRef{}, fmt.Errorf(siteNotAllowedMsg, name, s.DomainName)
			}
		}
		php, err := site.Repo{DB: e.DB}.PHPVersionOf(ctx, s.ID)
		if err != nil {
			return module.SiteRef{}, err
		}
		client, err := site.Repo{DB: e.DB}.HasClient(ctx, s.ID)
		return module.SiteRef{ID: s.ID, Domain: s.DomainName, Type: s.Type, User: s.User, RootDirectory: s.RootDirectory, PHPVersion: php, HasClient: client}, err
	}
}

// errModuleNoSecret : secret de l'application illisible (chiffrement indisponible).
var errModuleNoSecret = errors.New("APP_SECRET is not readable: encryption is not available")

func (e *Env) moduleEncrypt(plain string) (string, error) {
	if e.Databases == nil || e.Databases.Cipher == nil {
		return "", errModuleNoSecret
	}
	return e.Databases.Cipher.Encrypt(plain)
}

func (e *Env) moduleDecrypt(enc string) (string, error) {
	if e.Databases == nil || e.Databases.Cipher == nil {
		return "", errModuleNoSecret
	}
	return e.Databases.Cipher.Decrypt(enc)
}

// moduleRoot : « w3panel-root module <nom> <op> … » par le lanceur de commandes de
// wpanelctl (demande sur stdin).
func (e *Env) moduleRoot(name string) func(ctx context.Context, op string, args []string, stdin []byte, timeout time.Duration) ([]byte, error) {
	return func(ctx context.Context, op string, args []string, stdin []byte, timeout time.Duration) ([]byte, error) {
		if e.Ops == nil || e.Ops.Run == nil {
			return nil, errors.New("root operations are not available")
		}
		res, err := e.Ops.Run.Run(ctx, system.Cmd{Name: "module " + name + " " + op, Program: system.ProgRoot,
			Args: append([]string{"module", name, op}, args...), As: system.AsRoot, Stdin: stdin, Timeout: timeout})
		return res.Stdout, err
	}
}
