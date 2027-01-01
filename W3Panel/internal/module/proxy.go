package module

import (
	"context"
	"errors"
	"sort"

	"w3panel/internal/proxyconf"
	"w3panel/internal/store"
)

// Vhost d'un reverse proxy tenu par un module (todo_advanced-proxy.md, lot P0, G-480).
//
// Un module de proxyModules écrit le vhost des reverse proxys qui lui sont confiés. Un site lui
// est confié quand il est coché pour ce module (w3panel_module_site) : la case et le vhost
// changent ensemble, jamais l'un sans l'autre. Le module ne rend qu'un texte, avec les jetons du
// cœur ; le cœur garde l'écriture du fichier, le contrôle par root, « nginx -t », le rechargement
// et le retour arrière (internal/siteproxy). Tant qu'un site est tenu, son vhost ne se modifie
// plus à la main et son adresse de reverse proxy simple ne se règle plus dans Paramètres.

// ProxyModule : module qui tient le vhost de reverse proxys. Réservé aux modules de proxyModules.
type ProxyModule interface {
	Module
	// RegisterProxy reçoit les opérations du cœur, avant RegisterPanel et avant tout appel de
	// TakeSite ou ReleaseSite.
	RegisterProxy(h ProxyHost)
	// NewSiteCard : carte de la page « Créer un site », montrée tant que le module est activé. Elle
	// ouvre le formulaire de création d'un reverse proxy du cœur ; le site créé est ensuite confié
	// au module.
	NewSiteCard() NewSiteCard
	// TakeSite confie un reverse proxy simple au module. fresh : site qui vient d'être créé par la
	// carte, sans rien à garder ; sinon le vhost du site doit être celui d'un reverse proxy simple
	// et le site doit répondre comme avant. Refus à montrer : *proxyconf.Error.
	TakeSite(ctx context.Context, siteID int64, fresh bool) error
	// ReleaseSite rend le site au cœur : il redevient un reverse proxy simple. Sa
	// configuration est effacée.
	ReleaseSite(ctx context.Context, siteID int64) error
}

// proxyModules : modules qui tiennent des vhosts. Liste fermée, comme endpointModules.
var proxyModules = map[string]bool{"advproxy": true}

// NewSiteCard : carte de la page « Créer un site ». Textes en anglais, traduits par le catalogue.
type NewSiteCard struct {
	Label string // « Create an Advanced Proxy »
	Badge string // sigle de la pastille, quelques caractères
	Title string // titre de la page de création
	// URLLabel : libellé du champ de l'adresse du premier backend.
	URLLabel string
}

// ProxyHost : opérations du cœur prêtées à un ProxyModule (internal/siteproxy). Le document, son
// contrôle, le vhost et la zone de cache sont au cœur depuis le lot R0 de
// todo_reverse-proxy-natif.md (G-488) : le module ne fournit plus que des pages, des routes et des
// commandes. Contrat retiré avec le module au lot R3. Refus à montrer : *proxyconf.Error.
type ProxyHost interface {
	// Read : reverse proxy, son état et sa configuration.
	Read(ctx context.Context, siteID int64) (*proxyconf.Proxy, error)
	// Save enregistre une configuration et la met en service.
	Save(ctx context.Context, siteID int64, by string, c *proxyconf.Config) error
	// Generate met en service la configuration que donne l'adresse du site ; force : même à la
	// place d'un vhost modifié à la main.
	Generate(ctx context.Context, siteID int64, by string, force bool) error
	// Reset ramène le site au vhost simple et efface sa configuration.
	Reset(ctx context.Context, siteID int64) error
	// Purge vide le cache du site (address vide) ou en retire une adresse ; rend les noms et le
	// chemin retirés.
	Purge(ctx context.Context, siteID int64, address string) (hosts []string, path string, err error)
	// AccessLog : dernières lignes du journal d'accès du site (lines : valeur de LogLines).
	AccessLog(ctx context.Context, siteID int64, lines int) (string, error)
	// CacheDefaultMiB : taille par défaut d'une zone de cache sur ce serveur.
	CacheDefaultMiB(ctx context.Context) (int, error)
}

// ErrHoldsSites : le module tient encore le vhost de sites et ne peut pas être désactivé : ses
// pages ne répondraient plus alors que ces vhosts ne se règlent que par elles.
var ErrHoldsSites = errors.New("the module still generates the vhost of sites: uncheck its sites first")

// IsProxyModule : le module name peut tenir des vhosts.
func IsProxyModule(name string) bool { return proxyModules[name] }

// VhostOwner : module qui tient le vhost du site (vide : aucun, le vhost se règle dans le cœur).
// La base seule fait foi, module activé ou non, compilé ou non : un vhost généré ne redevient
// modifiable à la main qu'une fois le site rendu au cœur.
func VhostOwner(ctx context.Context, db *store.DB, siteID int64) (string, error) {
	names := make([]string, 0, len(proxyModules))
	for n := range proxyModules {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		ok, err := SiteAllowed(ctx, db, n, siteID)
		if err != nil {
			return "", err
		}
		if ok {
			return n, nil
		}
	}
	return "", nil
}

// heldSites : nombre de sites dont le module tient le vhost.
func heldSites(ctx context.Context, db *store.DB, name string) (int, error) {
	var n int
	err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+SiteAccessTable+` WHERE module = ?`, name).Scan(&n)
	return n, err
}
