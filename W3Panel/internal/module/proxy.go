package module

import (
	"context"
	"database/sql"
	"errors"
	"sort"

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
	// (ProxyCustomVhost) et le site doit répondre comme avant. Refus à montrer : *ProxyError.
	TakeSite(ctx context.Context, siteID int64, fresh bool) error
	// ReleaseSite rend le site au cœur : il redevient un reverse proxy simple. Les réglages du
	// module sont gardés.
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

// ProxySite : reverse proxy vu par un module.
type ProxySite struct {
	ID     int64
	Domain string
	User   string // compte Linux du site
	// URL : adresse du reverse proxy simple (site.reverse_proxy_url).
	URL string
	// Held : le vhost du site est tenu par ce module.
	Held bool
	// Names : noms servis par le vhost du site, le domaine principal en premier, puis les
	// domaines associés servis directement. Les noms redirigés (forme www, domaines associés en
	// redirection) n'y sont pas : leurs requêtes n'arrivent jamais au proxy.
	Names []string
}

// ProxyChange : nouveau vhost d'un site, demandé par le module.
type ProxyChange struct {
	// Template : partie du vhost écrite par le module : blocs du niveau du fichier (map, upstream)
	// puis blocs server du site, avec les jetons du cœur. Le cœur la fait précéder du bloc de
	// redirection www du site, s'il en a un, et de la ligne ProxyMarker.
	Template string
	// URL : adresse du reverse proxy simple enregistrée avec le vhost (vide : inchangée). Elle ne
	// sert pas au vhost tenu : c'est l'adresse montrée par l'API et reprise si le site est rendu.
	URL string
	// RequireStandard (Take) : refuser, ProxyCustomVhost, si le vhost en service n'est pas celui
	// que le cœur donne à un reverse proxy simple (modifié à la main, ou d'une ancienne version).
	RequireStandard bool
	// Cache : zone de cache que le vhost cite par le jeton {{proxy_cache_zone}} ; nil : le vhost
	// n'a pas de cache. Le cœur déclare la zone avant d'écrire un vhost qui la cite, et la retire
	// (avec ce qu'elle garde) une fois écrit un vhost qui ne la cite plus.
	Cache *ProxyCache
	// Save : écritures du module, dans la transaction qui enregistre le vhost et la case du site.
	Save func(tx *sql.Tx) error
}

// ProxyCache : zone de cache d'un site tenu (G-483). Elle porte le nom et le dossier de la zone du
// site, les seuls que root accepte dans son vhost ; sa clé est « $scheme$host$request_uri ».
type ProxyCache struct {
	// SizeMiB : taille de la zone, de ProxyCacheMinMiB à ProxyCacheMaxMiB ; 0 : taille par défaut
	// du serveur (celle du cache de pages), qu'elle suit quand l'administrateur la change.
	SizeMiB int
}

// Bornes de la taille d'une zone de cache, en Mio (celles de w3panel-root, rootop.CacheMinMiB et
// rootop.CacheMaxMiB : égalité tenue par un test du module Advanced Proxy).
const (
	ProxyCacheMinMiB = 16
	ProxyCacheMaxMiB = 102400
)

// ProxyHost : opérations du cœur prêtées à un ProxyModule.
type ProxyHost interface {
	// DB : base du panneau (tables du module).
	DB() *store.DB
	// Site : reverse proxy désigné (*ProxyError ProxyNotProxy pour un site d'un autre type).
	Site(ctx context.Context, siteID int64) (ProxySite, error)
	// Take confie le vhost du site au module : vhost écrit, contrôlé par root et par « nginx -t »,
	// nginx rechargé ; puis, en une transaction, modèle enregistré, site coché pour le module et
	// c.Save. Un refus ou un échec remet le vhost d'avant et n'enregistre rien.
	Take(ctx context.Context, siteID int64, c ProxyChange) error
	// Update : nouveau vhost d'un site déjà tenu, mêmes garanties.
	Update(ctx context.Context, siteID int64, c ProxyChange) error
	// Release rend le vhost au cœur : modèle d'un reverse proxy simple vers url, site décoché,
	// save dans la même transaction.
	Release(ctx context.Context, siteID int64, url string, save func(tx *sql.Tx) error) error
	// CheckTarget contrôle l'adresse d'un backend comme celle d'un reverse proxy simple (liens
	// locaux et ports du panneau refusés) ; message en anglais, vide si elle est permise.
	CheckTarget(rawURL string) string
	// AccessLog : dernières lignes du journal d'accès du site (lines : valeur de LogLines).
	AccessLog(ctx context.Context, siteID int64, lines int) (string, error)
	// CacheDefaultMiB : taille par défaut d'une zone de cache sur ce serveur.
	CacheDefaultMiB(ctx context.Context) (int, error)
	// PurgeCache vide le cache d'un site tenu (host vide), ou en retire une adresse : host est un
	// des noms servis par le site (ProxySite.Names), path le chemin demandé, arguments compris
	// (« /page?x=1 »). *ProxyError ProxyNoCache si le site n'a pas de cache.
	PurgeCache(ctx context.Context, siteID int64, host, path string) error
}

// Codes de ProxyError.
const (
	ProxyNotProxy    = "not_reverse_proxy"
	ProxyHeld        = "already_held"
	ProxyNotHeld     = "not_held"
	ProxyCustomVhost = "custom_vhost"
	ProxyVhostFailed = "invalid_vhost"
	ProxyInvalid     = "invalid_configuration"
	ProxyReadOnly    = "read_only"
	ProxyNoCache     = "no_cache"
)

// ProxyError : refus ou échec à montrer à l'utilisateur. Message : en anglais, clé du catalogue
// de traductions ; Detail : texte technique ajouté tel quel (message de nginx), sans secret.
type ProxyError struct{ Code, Message, Detail string }

func (e *ProxyError) Error() string {
	if e.Detail != "" {
		return e.Message + " " + e.Detail
	}
	return e.Message
}

// Text : message traduit par tr (nil : en anglais), suivi du détail.
func (e *ProxyError) Text(tr func(string) string) string {
	msg := e.Message
	if tr != nil {
		msg = tr(msg)
	}
	if e.Detail != "" {
		return msg + " " + e.Detail
	}
	return msg
}

// ErrHoldsSites : le module tient encore le vhost de sites et ne peut pas être désactivé : ses
// pages ne répondraient plus alors que ces vhosts ne se règlent que par elles.
var ErrHoldsSites = errors.New("the module still generates the vhost of sites: uncheck its sites first")

// ProxyMarker : ligne qui ouvre la partie du vhost écrite par le module name. Ce qui la précède
// dans le modèle enregistré est le bloc de redirection www, gardé d'un changement au suivant.
func ProxyMarker(name string) string {
	return "# W3Panel module " + name + ": this vhost is generated. Changes made by hand are not kept.\n"
}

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
