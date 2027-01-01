// Package routes : modules de l'API REST (decisions.md G-037). Chaque module décrit ses
// routes et appelle les cas d'usage de W3Panel, comme le panneau et la CLI.
package routes

import (
	"log/slog"
	"time"

	"w3panel/internal/api"
	"w3panel/internal/api/jobs"
	"w3panel/internal/config"
	"w3panel/internal/extmanage"
	"w3panel/internal/extmodule/host"
	"w3panel/internal/module"
	"w3panel/internal/services"
	"w3panel/internal/store"
)

// Deps : dépendances partagées par les modules.
type Deps struct {
	PanelDB *store.DB
	// APIDB : base de l'API (clés, tâches, journal des requêtes) ; nil : journal de l'API absent
	// de GET /host/events.
	APIDB *store.DB
	// Services : cas d'usage partagés avec la CLI (internal/services).
	Services *services.Services
	Jobs     *jobs.Manager
	Cfg      *config.Config
	Version  string
	Log      *slog.Logger
	Now      func() time.Time
	// Modules : modules compilés (nil : module.Default ; lot M0, G-332).
	Modules *module.Registry
	// ExtModules : modules externes installés (lot O6 ; nil : aucun) ; ExtRelay : socket privé du
	// panneau, qui leur transmet les appels.
	ExtModules *extmanage.Manager
	ExtRelay   host.Relay
}

// Register enregistre tous les modules.
func Register(s *api.Server, d *Deps) {
	s.AfterWrite = d.afterWrite
	s.Authorize = d.authorize
	registerJobs(s, d)
	registerSites(s, d)
	registerUsers(s, d)
	registerDatabases(s, d)
	registerCertificates(s, d)
	registerSiteDomains(s, d) // domaines associés (G-347)
	registerPHP(s, d)
	registerVhosts(s, d)
	registerSiteProxy(s, d) // routage, répartition et cache d'un reverse proxy (G-490)
	registerSiteActions(s, d)
	registerAccounts(s, d)
	registerSiteLogin(s, d)
	registerFTPAccounts(s, d)
	registerSiteData(s, d)
	registerSiteProtection(s, d)
	registerAntivirus(s, d)
	registerBackups(s, d)
	registerHost(s, d)
	registerHostExtra(s, d)
	registerSnapshots(s, d)
	registerHostSettings(s, d)
	registerModules(s, d)
	if d.ExtModules != nil {
		s.Dynamic = d.extDynamic
	}
}
