package module

import (
	"context"

	"w3panel/internal/proxyconf"
)

// Opérations du cœur sur les reverse proxys, prêtées à un module (G-480). Depuis le lot R1 de
// todo_reverse-proxy-natif.md (G-489), pages, création et conversion sont au cœur : ce contrat ne
// sert plus qu'aux routes de l'API et aux commandes du module Advanced Proxy. Il est retiré avec
// lui au lot R3.

// ProxyModule : module qui reçoit ces opérations. Réservé aux modules de proxyModules.
type ProxyModule interface {
	Module
	// RegisterProxy reçoit les opérations du cœur, avant tout appel d'une route ou d'une commande.
	RegisterProxy(h ProxyHost)
}

// proxyModules : modules qui peuvent écrire le vhost d'un reverse proxy. Liste fermée, comme
// endpointModules.
var proxyModules = map[string]bool{"advproxy": true}

// ProxyHost : opérations du cœur (internal/siteproxy). Refus à montrer : *proxyconf.Error.
type ProxyHost interface {
	// Read : reverse proxy, son état et sa configuration.
	Read(ctx context.Context, siteID int64) (*proxyconf.Proxy, error)
	// Save enregistre une configuration et la met en service.
	Save(ctx context.Context, siteID int64, by string, c *proxyconf.Config) error
	// Purge vide le cache du site (address vide) ou en retire une adresse ; rend les noms et le
	// chemin retirés.
	Purge(ctx context.Context, siteID int64, address string) (hosts []string, path string, err error)
}
