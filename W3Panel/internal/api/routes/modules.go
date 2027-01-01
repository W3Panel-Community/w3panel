package routes

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"w3panel/internal/api"
	"w3panel/internal/api/jobs"
	"w3panel/internal/module"
	"w3panel/internal/site"
	"w3panel/internal/siteproxy"
	"w3panel/internal/system"
)

// Routes d'API des modules (docs/todo_module-git.md, lot M0, G-332) : chaque route d'un module
// compilé est déclarée sous /api/v1, confinée à ses préfixes et à ses portées, derrière le
// garde d'activation (module désactivé : 404 MODULE_DISABLED). Authentification, adresses de la
// clé, débit, portée, rôle et audit des écritures : ceux de toutes les routes.

// moduleAccess : rôle minimal d'une route de module (module.Access*) vers api.Access*.
var moduleAccess = map[string]string{"": api.AccessAdmin, module.AccessAdmin: api.AccessAdmin, module.AccessManager: api.AccessManager, module.AccessUser: api.AccessUser}

func (d *Deps) modules() *module.Registry {
	if d.Modules != nil {
		return d.Modules
	}
	return module.Default
}

// registerModules déclare les routes des modules ; une route hors de ses préfixes, de ses
// portées ou d'un rôle connu est une erreur de programmation (panique au démarrage).
func registerModules(s *api.Server, d *Deps) {
	for _, m := range d.modules().All() {
		// Module qui tient des vhosts : opérations du cœur prêtées, comme le fait le panneau pour
		// ses pages (lot P4 du proxy avancé, G-484). Sans services (table des routes lue pour la
		// documentation), rien n'est prêté et rien n'est appelé.
		if pm, ok := m.(module.ProxyModule); ok && d.Services != nil && d.Services.Ops != nil {
			pm.RegisterProxy(&siteproxy.Service{Ops: d.Services.Ops, Module: m.Name()})
		}
		am, ok := m.(module.APIModule)
		if !ok {
			continue
		}
		name, title := m.Name(), m.Title()
		scopes := am.Scopes()
		for _, sc := range scopes {
			if err := module.CheckScope(name, sc); err != nil {
				panic(err)
			}
		}
		for _, mr := range am.APIRoutes() {
			if err := module.CheckAPIPath(name, mr.Path); err != nil {
				panic(err)
			}
			if mr.Scope == "" || !slices.Contains(scopes, mr.Scope) {
				panic(fmt.Errorf("module %s : route %s %s sans portée du module", name, mr.Method, mr.Path))
			}
			access, ok := moduleAccess[mr.Access]
			if !ok {
				panic(fmt.Errorf("module %s : rôle inconnu %q", name, mr.Access))
			}
			codes := []string{"MODULE_DISABLED"}
			for code, status := range mr.Errors {
				if err := module.CheckErrorCode(name, code); err != nil {
					panic(err)
				}
				if err := api.RegisterErrorCode(code, status); err != nil {
					panic(err)
				}
				codes = append(codes, code)
			}
			slices.Sort(codes[1:])
			s.Add(api.Route{Method: mr.Method, Path: mr.Path, Tag: title, Summary: mr.Summary, Description: mr.Description,
				Scope: mr.Scope, Access: access, Status: mr.Status, Request: mr.Request, Response: mr.Response,
				Errors: codes, Handle: d.moduleHandler(name, mr)})
		}
	}
}

// moduleHandler : garde d'activation, puis appel du gestionnaire du module ; erreurs du module
// (module.Error) rendues avec leur code.
func (d *Deps) moduleHandler(name string, mr module.APIRoute) func(c *api.Ctx) (any, error) {
	return func(c *api.Ctx) (any, error) {
		ctx := c.R.Context()
		on, err := module.Enabled(ctx, d.PanelDB, name)
		if err != nil {
			return nil, err
		}
		if !on {
			return nil, &api.Error{Status: http.StatusNotFound, Code: "MODULE_DISABLED", Message: "module " + name + " désactivé"}
		}
		// Route d'un site : module permis pour ce site (G-350), sinon 404 comme désactivé.
		siteRefOf := func() (module.SiteRef, error) {
			st, err := d.loadSite(ctx, c.Param("site"))
			if err != nil {
				return module.SiteRef{}, err
			}
			allowed := true
			if module.PerSite(d.modules().Get(name)) {
				if allowed, err = module.SiteAllowed(ctx, d.PanelDB, name, st.ID); err != nil {
					return module.SiteRef{}, err
				}
			}
			if !allowed {
				return module.SiteRef{}, &api.Error{Status: http.StatusNotFound, Code: "MODULE_DISABLED", Message: "module " + name + " non activé pour ce site"}
			}
			php, err := site.Repo{DB: d.PanelDB}.PHPVersionOf(ctx, st.ID)
			if err != nil {
				return module.SiteRef{}, err
			}
			client, err := site.Repo{DB: d.PanelDB}.HasClient(ctx, st.ID)
			return module.SiteRef{ID: st.ID, Domain: st.DomainName, Type: st.Type, User: st.User, RootDirectory: st.RootDirectory, PHPVersion: php, HasClient: client}, err
		}
		if c.Param("site") != "" {
			if _, err := siteRefOf(); err != nil {
				return nil, err
			}
		}
		req := &module.APIRequest{R: c.R, Actor: c.Actor, RequestID: c.RequestID, DB: d.PanelDB,
			Site:   siteRefOf,
			Decode: c.Decode,
			Audit: func(event string, data map[string]any) {
				d.audit(context.WithoutCancel(ctx), c, event, data)
			},
			Param:   c.Param,
			Root:    d.moduleRoot(name),
			Encrypt: d.moduleEncrypt,
			Decrypt: d.moduleDecrypt,
			Submit: func(kind, target string, fn func(context.Context) (any, error)) (any, error) {
				return d.submitLocked(c, name+"."+kind, target, []jobs.Lock{siteLock(target, true)}, func(ctx context.Context, _ func(string, ...any)) (any, error) {
					v, err := fn(ctx)
					var me *module.Error
					if errors.As(err, &me) {
						return nil, &jobs.Error{Code: me.Code, Message: me.Message}
					}
					return v, err
				})
			},
		}
		v, err := mr.Handle(req)
		var me *module.Error
		if errors.As(err, &me) {
			// Code non déclaré par la route, ou statut différent : erreur de programmation du module,
			// rendue en erreur interne (le cadre la journalise).
			if st, ok := mr.Errors[me.Code]; !ok || st != me.Status {
				return nil, fmt.Errorf("module %s : erreur non déclarée %s (%d) : %s", name, me.Code, me.Status, me.Message)
			}
			return nil, &api.Error{Status: me.Status, Code: me.Code, Message: me.Message}
		}
		return v, err
	}
}

// errModuleNoSecret : secret de l'application illisible (chiffrement indisponible).
var errModuleNoSecret = errors.New("secret de l'application illisible : chiffrement indisponible")

func (d *Deps) moduleEncrypt(plain string) (string, error) {
	if d.Services == nil || d.Services.Databases == nil || d.Services.Databases.Cipher == nil {
		return "", errModuleNoSecret
	}
	return d.Services.Databases.Cipher.Encrypt(plain)
}

func (d *Deps) moduleDecrypt(enc string) (string, error) {
	if d.Services == nil || d.Services.Databases == nil || d.Services.Databases.Cipher == nil {
		return "", errModuleNoSecret
	}
	return d.Services.Databases.Cipher.Decrypt(enc)
}

// moduleRoot : « w3panel-root module <nom> <op> … » en root, comme pour le panneau (demande
// sur stdin, jamais en argument).
func (d *Deps) moduleRoot(name string) func(ctx context.Context, op string, args []string, stdin []byte, timeout time.Duration) ([]byte, error) {
	return func(ctx context.Context, op string, args []string, stdin []byte, timeout time.Duration) ([]byte, error) {
		if d.Services == nil || d.Services.Run == nil {
			return nil, errors.New("opérations root indisponibles")
		}
		res, err := d.Services.Run.Run(ctx, system.Cmd{Name: "module " + name + " " + op, Program: system.ProgRoot,
			Args: append([]string{"module", name, op}, args...), As: system.AsRoot, Stdin: stdin, Timeout: timeout})
		return res.Stdout, err
	}
}
