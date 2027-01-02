package panel

import (
	"context"
	"database/sql"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"

	"w3panel/internal/account"
	"w3panel/internal/customdomain"
	"w3panel/internal/module"
	"w3panel/internal/site"
	"w3panel/internal/store"
	"w3panel/internal/system"
	"w3panel/internal/web"
)

// Points d'entrée publics des modules (todo_module-mcp.md, lot M0) : une adresse par module de
// la liste fermée (module.EndpointModule), servie avant l'authentification HTTP du panneau, la
// session et le contrôle de connexion, derrière le garde d'activation. Le module authentifie
// lui-même chaque requête (jeton du module MCP).

// moduleEndpoints : adresse exacte → gestionnaire gardé, pour les modules compilés.
func (p *Panel) moduleEndpoints() map[string]http.Handler {
	out := map[string]http.Handler{}
	for _, m := range p.modules().All() {
		em, ok := m.(module.EndpointModule)
		if !ok {
			continue
		}
		name := m.Name()
		h := em.Endpoint(&endpointHost{p: p, name: name})
		out[module.EndpointPath(name)] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			on, err := module.Enabled(r.Context(), p.DB, name)
			if err != nil {
				web.LoggerFrom(r.Context()).Error("état du module", "module", name, "erreur", err)
			}
			if !on {
				http.NotFound(w, r)
				return
			}
			h.ServeHTTP(w, r)
		})
	}
	return out
}

// keySiteMCP : site dont le domaine a servi la requête (SiteMCPHandler).
type keySiteMCP struct{}

// SiteMCPHandler : ce que le panneau sert sur system.SiteMCPSocket (G-504), pour les vhosts des
// sites qui ont activé l'accès MCP par leur domaine : l'adresse system.SiteMCPPath du module MCP,
// et rien d'autre. Le site vient de l'en-tête posé par nginx ; le module n'accepte alors que les
// jetons de ce site. nil : module MCP absent de ce binaire.
func (p *Panel) SiteMCPHandler() http.Handler {
	ep := p.moduleEndpoints()[system.SiteMCPPath]
	if ep == nil {
		return nil
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != system.SiteMCPPath {
			http.NotFound(w, r)
			return
		}
		v := r.Header.Values(system.SiteMCPHeader)
		if len(v) != 1 {
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}
		id, err := strconv.ParseInt(v[0], 10, 64)
		if err != nil || id <= 0 {
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}
		ep.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), keySiteMCP{}, id)))
	})
}

// endpointHost : module.EndpointHost d'un module.
type endpointHost struct {
	p    *Panel
	name string
}

func (h *endpointHost) DB() *store.DB { return h.p.DB }

// Access : compte relu (supprimé, désactivé, rôle changé), site relu, accès au site, activation
// et case du module ; tout est relu à chaque appel.
func (h *endpointHost) Access(ctx context.Context, userID, siteID int64) (module.SiteRef, module.UserRef, bool, error) {
	acct, err := account.Repo{DB: h.p.DB}.ByID(ctx, userID)
	if err != nil || acct == nil || !acct.Active {
		return module.SiteRef{}, module.UserRef{}, false, err
	}
	repo := site.Repo{DB: h.p.DB}
	st, err := repo.ByID(ctx, siteID)
	if err != nil || st == nil {
		return module.SiteRef{}, module.UserRef{}, false, err
	}
	if ok, err := repo.CanAccess(ctx, acct, st); err != nil || !ok {
		return module.SiteRef{}, module.UserRef{}, false, err
	}
	var usable bool
	if module.PerSite(h.p.modules().Get(h.name)) {
		usable, err = module.SiteUsable(ctx, h.p.DB, h.name, st.ID)
	} else {
		usable, err = module.Enabled(ctx, h.p.DB, h.name)
	}
	if err != nil || !usable {
		return module.SiteRef{}, module.UserRef{}, false, err
	}
	ref, err := siteRef(ctx, h.p.DB, st)
	if err != nil {
		return module.SiteRef{}, module.UserRef{}, false, err
	}
	return ref, module.UserRef{ID: acct.ID, Name: acct.UserName, Role: acct.Role}, true, nil
}

func (h *endpointHost) Audit(r *http.Request, u module.UserRef, name string, data map[string]any) {
	c := requestClient(r)
	if err := account.RecordEvent(r.Context(), h.p.DB, account.Event{Name: name, UserName: u.Name, UserRole: u.Role, Data: data, IP: c.IP, UserAgent: c.UserAgent, Time: h.p.Now()}); err != nil {
		web.LoggerFrom(r.Context()).Error("journal d'audit", "erreur", err)
	}
}

func (h *endpointHost) ClientIP(r *http.Request) string { return web.ClientIP(r.Context()) }

// SiteOf : site dont le domaine a servi r (module.EndpointHost).
func (h *endpointHost) SiteOf(r *http.Request) (int64, bool) {
	id, ok := r.Context().Value(keySiteMCP{}).(int64)
	return id, ok
}

func (h *endpointHost) Logger(r *http.Request) *slog.Logger { return web.LoggerFrom(r.Context()) }

// URL : https://<domaine du panneau>[:port de la page]/<nom> si le domaine du panneau a un
// certificat reconnu par les clients (Let's Encrypt ou importé ; un certificat autosigné est
// refusé), sinon https://<hôte de la page>/<nom>.
func (h *endpointHost) URL(r *http.Request) (string, bool) {
	ctx := r.Context()
	value := func(key string) string {
		var v sql.NullString
		if err := h.p.DB.QueryRowContext(ctx, `SELECT value FROM config WHERE "key" = ?`, key).Scan(&v); err != nil {
			return ""
		}
		return strings.TrimSpace(v.String)
	}
	host := r.Host
	domain := value(customdomain.ConfigKey)
	trusted := domain != "" && value(customdomain.ConfigSourceKey) != customdomain.SourceSelfSigned
	if trusted {
		host = domain
		if _, port, err := net.SplitHostPort(r.Host); err == nil && port != "" && port != "443" {
			host = net.JoinHostPort(domain, port)
		}
	}
	return "https://" + host + module.EndpointPath(h.name), trusted
}
