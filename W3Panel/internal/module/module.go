// Package module : système de modules de W3Panel (docs/todo_module-git.md, lot M0, G-332).
//
// Un module est un paquet Go compilé dans les binaires, qui s'enregistre dans son init() par
// Register et ne parle au cœur que par ce contrat. Le cœur n'importe jamais un module ; chaque
// binaire assemble ses modules par un import anonyme dans cmd/<binaire>/modules_<nom>.go
// (voir cmd/<binaire>/modules.go).
//
// Ce paquet n'importe que la bibliothèque standard et internal/store : tout le cœur peut
// l'importer sans cycle (vérifié par imports_test.go).
//
// Un module compilé est toujours enregistré, mais n'agit que s'il est activé (réglage
// module.<nom>.enabled de la table config, 0 par défaut) : ses pages, ses routes d'API et ses
// commandes passent par un garde qui lit l'état à chaque appel, sans redémarrage. Désactivé, il
// ne lance rien, ne vérifie rien et ne touche à aucune table ; ses données restent.
package module

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"w3panel/internal/store"
)

// Module : contrat minimal d'un module. Les capacités (pages, onglets, API, CLI, opérations
// root, point d'entrée public, Staging) sont des interfaces facultatives : PanelModule,
// SiteTabsModule, APIModule, CLIModule, RootModule, EndpointModule, StagingModule.
type Module interface {
	// Name : identifiant du module, ^[a-z][a-z0-9]{1,30}$ (« git »). Il préfixe ses adresses,
	// ses commandes, ses portées d'API et ses réglages.
	Name() string
	// Title : libellé de Paramètres > Modules (anglais, traduit sur demande).
	Title() string
	// Description : une phrase pour la même page.
	Description() string
	// Requirements : programmes exigés, vérifiés à l'activation et affichés par la page.
	Requirements() []Requirement
	// Migrations : migrations propres au module, numérotées à partir de 1, appliquées à son
	// activation (et par « db migrate » tant qu'il est activé). Ajouts seulement.
	Migrations() []Migration
}

// Requirement : programme exigé par un module (chemin absolu) et paquet Debian qui le fournit.
type Requirement struct {
	Program string // /usr/bin/git
	Package string // git
}

// Migration : migration d'un module (suivie dans w3panel_module_migration).
type Migration struct {
	Version int
	Name    string
	SQL     string
}

// Tab : onglet d'un site apporté par un module. Adresse : /site/<domaine>/<Page>.
type Tab struct {
	Key   string // onglet actif ({% block siteTab %}) ; unique parmi les onglets des sites
	Label string // libellé anglais, traduit par le catalogue du panneau
	Icon  string // icône de UI/ui.html.twig
	Page  string // chemin sous /site/<domaine>/ : le nom du module ou « <nom>/… »
	// Types : types de sites où l'onglet paraît (php, static, nodejs…) ; vide : tous.
	Types []string
}

// SiteRef : ce qu'un module sait d'un site auquel l'utilisateur a accès.
type SiteRef struct {
	ID            int64
	Domain        string
	Type          string
	User          string // compte Linux du site
	RootDirectory string // racine web, relative à /home/<compte>/htdocs
	PHPVersion    string // « 8.3 » ; vide pour un site sans PHP (G-352)
	// HasClient : au moins un compte de rôle Client est rattaché au site (user_sites) ; le dépôt
	// Git du site est alors celui du client (module Git, D10 de todo_publication-git.md).
	HasClient bool
}

// UserRef : utilisateur connecté au panneau.
type UserRef struct {
	ID   int64
	Name string
	Role string // ROLE_ADMIN, ROLE_SITE_MANAGER, ROLE_USER
}

// PanelHost : ce que le panneau prête à un module pour ses pages. Toute page est derrière la
// session, le contrôle d'accès du panneau (connexion, zone /admin) et le garde d'activation.
type PanelHost interface {
	// HandleFunc déclare une page. Motifs permis : « MÉTHODE /site/{domainName}/<nom>[/…] »
	// et « MÉTHODE /admin/modules/<nom>[/…] » ; tout autre motif est une erreur de
	// programmation (panique au démarrage, vue par les tests).
	HandleFunc(pattern string, h http.HandlerFunc)
	// Site : site du paramètre {domainName} si l'utilisateur y a accès ; sinon la réponse est
	// écrite (retour à la liste des sites, comme les pages du cœur) et ok est faux.
	Site(w http.ResponseWriter, r *http.Request) (SiteRef, bool)
	// User : utilisateur connecté.
	User(r *http.Request) UserRef
	// RenderSite rend un gabarit d'onglet de site (Layout/site.html.twig) : « site » est fourni.
	RenderSite(w http.ResponseWriter, r *http.Request, name string, s SiteRef, data map[string]any)
	// RenderSiteWithStyleNonce : RenderSite pour une page dont une bibliothèque insère des
	// éléments <style> (xterm.js, G-353) : un nonce propre à la réponse est permis pour les
	// styles (style-src 'self' 'nonce-…'), donné au gabarit (« styleNonce ») et posé par la mise
	// en page sur <meta property="csp-nonce">. Les scripts restent limités à 'self'.
	RenderSiteWithStyleNonce(w http.ResponseWriter, r *http.Request, name string, s SiteRef, data map[string]any)
	// Render rend un gabarit sans site.
	Render(w http.ResponseWriter, r *http.Request, name string, data map[string]any)
	// ValidCSRF contrôle un jeton CSRF de formulaire.
	ValidCSRF(r *http.Request, id, token string) bool
	// Flash ajoute un message (success, danger, info…) à la prochaine page.
	Flash(r *http.Request, kind, msg string)
	// Translate traduit un message dans la langue de la requête.
	Translate(r *http.Request, msg string) string
	// Audit écrit un événement du journal d'audit au nom de l'utilisateur connecté.
	Audit(r *http.Request, name string, data map[string]any)
	// DB : base du panneau (tables du module, table config pour module.<nom>.*).
	DB() *store.DB
	// Encrypt et Decrypt : secrets chiffrés par app_secret (internal/secret), comme les mots de
	// passe SQL ; erreur si le secret de l'application est illisible.
	Encrypt(plain string) (string, error)
	Decrypt(enc string) (string, error)
	// Root lance « w3panel-root module <nom> <op> [args…] » en root, demande sur stdin ;
	// rend la sortie standard. Échec (code non nul) : erreur avec la première ligne d'erreur.
	Root(ctx context.Context, op string, args []string, stdin []byte, timeout time.Duration) ([]byte, error)
	// SiteEndpoint, SetSiteEndpoint : point d'entrée public du module (EndpointModule) servi aussi par
	// le domaine du site s, https://<domaine>/<nom> (G-504) ; coupé par défaut. SetSiteEndpoint
	// écrit le vhost du site au nom de l'utilisateur de r et dit si l'état a changé ; refus que
	// l'utilisateur peut comprendre : *ActionError, message en anglais à traduire.
	SiteEndpoint(ctx context.Context, s SiteRef) (SiteEndpoint, error)
	SetSiteEndpoint(r *http.Request, s SiteRef, on bool) (changed bool, err error)
	// Recheck relit, pour une connexion longue (WebSocket), ce que la garde a contrôlé à
	// l'ouverture de r : session toujours ouverte pour le même utilisateur, compte actif, site
	// existant et accessible, module activé et permis pour ce site (G-352). Faux au moindre
	// écart ou à la moindre erreur.
	Recheck(r *http.Request, s SiteRef) bool
	// RootCommand prépare « sudo -n w3panel-root module <nom> <op> [args…] » sans la lancer :
	// le module branche lui-même l'entrée et les sorties (terminal de la console, lot C1), lance,
	// attend et arrête la commande. Erreur en simulation ou sans exécuteur réel.
	RootCommand(op string, args ...string) (*exec.Cmd, error)
}

// SiteEndpoint : point d'entrée d'un module par le domaine d'un site (PanelHost.SiteEndpoint).
type SiteEndpoint struct {
	Enabled bool
	URL     string // https://<domaine principal du site>/<nom>
	// SelfSigned : certificat autosigné, que les clients refusent (sauf derrière Cloudflare).
	SelfSigned bool
	// BlockedBots : noms de robots bloqués par le site, qui valent aussi pour cette adresse.
	BlockedBots []string
}

// PanelModule : module qui a des pages.
type PanelModule interface {
	Module
	RegisterPanel(h PanelHost)
}

// SettingsModule : module qui a une page de réglages (AdminPagePrefix(nom)), liée depuis
// Paramètres > Modules quand il est activé (G-337).
type SettingsModule interface {
	Module
	HasSettings() bool
}

// SiteTabsModule : module qui ajoute des onglets aux sites.
type SiteTabsModule interface {
	Module
	SiteTabs() []Tab
}

// Rôle minimal d'une route d'API de module (comme api.Access*).
const (
	AccessAdmin   = "admin"
	AccessManager = "manager"
	AccessUser    = "user"
)

// APIRoute : route d'API d'un module, sous /api/v1. Chemins permis :
// « /sites/{site}/<nom>[/…] » et « /modules/<nom>[/…] ».
type APIRoute struct {
	Method, Path string
	Summary      string
	Description  string
	// Scope : portée exigée, parmi celles du module (APIModule.Scopes).
	Scope string
	// Access : rôle minimal de l'utilisateur de la clé (AccessAdmin si vide).
	Access string
	// Status : code de succès (200 par défaut).
	Status int
	// Request, Response : exemples de types (documentation OpenAPI).
	Request, Response any
	// Errors : codes d'erreur métier que la route peut rendre (module.Error) et leur statut ;
	// codes préfixés du nom du module en majuscules (« GIT_… »). Un code non déclaré est rendu
	// en erreur interne.
	Errors map[string]int
	Handle func(c *APIRequest) (any, error)
}

// APIRequest : requête d'API authentifiée et autorisée, passée au gestionnaire d'un module.
type APIRequest struct {
	R         *http.Request
	Actor     string // « api:<clé>@<utilisateur> », pour le journal
	RequestID string
	// Site : site du paramètre {site} si l'utilisateur de la clé y a accès (sinon erreur 404
	// SITE_NOT_FOUND, sans dire s'il existe).
	Site func() (SiteRef, error)
	// Decode lit le corps JSON (champs inconnus refusés).
	Decode func(v any) error
	// Audit écrit un événement du journal d'audit au nom de la clé.
	Audit func(name string, data map[string]any)
	DB    *store.DB
	// Param : paramètre de chemin de la route (« {id} »…).
	Param func(name string) string
	// Root, Encrypt, Decrypt : comme PanelHost (lot G5 du module Git, G-337).
	Root             func(ctx context.Context, op string, args []string, stdin []byte, timeout time.Duration) ([]byte, error)
	Encrypt, Decrypt func(s string) (string, error)
	// Submit lance une opération longue en tâche de l'API (réponse 202 et la tâche, à suivre par
	// GET /api/v1/jobs/{id}) ; target : site visé (tâche exclusive sur ce site). Une erreur
	// module.Error de fn devient l'erreur de la tâche (code et message).
	Submit func(kind, target string, fn func(ctx context.Context) (any, error)) (any, error)
}

// Error : erreur d'API d'un module, rendue avec son code HTTP et son code métier.
type Error struct {
	Status  int
	Code    string
	Message string
}

func (e *Error) Error() string { return e.Message }

// APIModule : module qui a des routes d'API.
type APIModule interface {
	Module
	// Scopes : portées propres au module, « <nom>:read », « <nom>:write »…
	Scopes() []string
	APIRoutes() []APIRoute
}

// Profils d'appelants de wpanelctl (mêmes valeurs que cli.Profile*).
const (
	ProfileRoot   = "root"
	ProfileWpanel = "wpanel"
	ProfileUser   = "user"
)

// Option : option --nom d'une commande de module.
type Option struct {
	Name     string
	Required bool
	Flag     bool
	Default  string
}

// Command : commande wpanelctl d'un module. Noms permis : « <nom>:… » et « site:<nom>:… ».
type Command struct {
	Name        string
	Description string
	Profiles    []string // vide : ProfileRoot seulement
	Options     []Option
	Run         func(ctx context.Context, c *CLIRequest) int
}

// CLIRequest : appel d'une commande de module.
type CLIRequest struct {
	Out, Err io.Writer
	In       io.Reader
	Caller   string // SUDO_USER
	DB       *store.DB
	Now      func() time.Time
	// Opt : valeur d'une option (sa valeur par défaut si absente) ; Has : option donnée.
	Opt func(name string) string
	Has func(name string) bool
	// IsTTY : entrée standard sur un terminal (confirmation demandée).
	IsTTY bool
	// Site : site d'un domaine (erreur s'il n'existe pas) ; Audit : événement du journal
	// d'audit au nom de l'appelant ; Root, Encrypt, Decrypt : comme PanelHost (G-337).
	Site             func(domain string) (SiteRef, error)
	Audit            func(name string, data map[string]any)
	Root             func(ctx context.Context, op string, args []string, stdin []byte, timeout time.Duration) ([]byte, error)
	Encrypt, Decrypt func(s string) (string, error)
}

// CLIModule : module qui a des commandes wpanelctl.
type CLIModule interface {
	Module
	Commands() []Command
}

// MetadataDeny : adresses du service de métadonnées des hébergeurs cloud (169.254.169.254 et
// toute la plage de lien local ; fd00:ec2::254 d'AWS en IPv6), refusées par IPAddressDeny= aux
// consoles des sites (SYS-02, G-375). Même valeur que le modèle PHP-FPM.
const MetadataDeny = "169.254.0.0/16 fd00:ec2::254/128"

// SiteAccount : compte Linux d'un site, lu par root dans /etc/passwd et /etc/group.
type SiteAccount struct {
	Name     string
	UID, GID int
	Home     string // /home/<compte>
}

// RootHost : ce que w3panel-root prête aux opérations root d'un module.
type RootHost interface {
	// SiteAccount : compte d'un site géré par W3Panel (groupe w3panel-sites, groupe
	// principal et dossier personnel du site, jamais un compte du système ni un membre d'un
	// groupe qui donne les droits de root) ; sinon refus.
	SiteAccount(name string) (SiteAccount, error)
}

// RootOp : opération root d'un module, lancée par « w3panel-root module <nom> <op> … ».
// Comme les autres opérations root : la demande vient sur stdin, et tout ce qui touche un
// compte ou un chemin est recalculé par root, jamais pris tel quel du panneau.
type RootOp func(h RootHost, args []string, stdin io.Reader, stdout, stderr io.Writer) (int, error)

// RootModule : module qui a des opérations root.
type RootModule interface {
	Module
	RootOps() map[string]RootOp
}

// Point d'entrée public (todo_module-mcp.md, lot M0) : une seule adresse, hors de la connexion
// du panneau, pour un client qui n'a ni session ni clé d'API (client MCP et son jeton).

// endpointModules : modules qui peuvent avoir un point d'entrée public. Liste fermée : chaque
// ajout ouvre une adresse qui échappe à la connexion du panneau, et se décide.
var endpointModules = map[string]bool{"mcp": true}

// EndpointPath : adresse du point d'entrée public d'un module (« /mcp »), sans rien en dessous.
func EndpointPath(name string) string { return "/" + name }

// EndpointHost : ce que le panneau prête au point d'entrée public d'un module. Ni session, ni
// CSRF, ni root, ni chiffrement : le module authentifie lui-même chaque requête et ne tient que
// d'ici l'état des comptes, des sites et du module.
type EndpointHost interface {
	// DB : base du panneau (tables du module).
	DB() *store.DB
	// Access : le compte userID existe, est actif et a toujours accès au site siteID, et le
	// module est activé (et permis pour ce site s'il l'est site par site). ok est faux au moindre
	// écart ; err : lecture impossible (le module refuse alors aussi).
	Access(ctx context.Context, userID, siteID int64) (s SiteRef, u UserRef, ok bool, err error)
	// Audit écrit un événement du journal d'audit au nom de u, avec l'adresse et l'agent du
	// client de r.
	Audit(r *http.Request, u UserRef, name string, data map[string]any)
	// ClientIP : adresse du client de r (proxies déclarés et Cloudflare compris, comme le
	// panneau).
	ClientIP(r *http.Request) string
	// SiteOf : site dont le domaine a servi r (https://<domaine du site>/<nom>, G-504) ; ok est faux
	// pour l'adresse du panneau. Le module n'y accepte que ce qui vaut pour ce site.
	SiteOf(r *http.Request) (siteID int64, ok bool)
	// Logger : journal du panneau pour r.
	Logger(r *http.Request) *slog.Logger
	// URL : adresse publique du point d'entrée, pour une page du panneau ouverte par r : domaine
	// du panneau (port de la page gardé) si son certificat n'est pas autosigné (trusted vrai),
	// sinon l'hôte de la page.
	URL(r *http.Request) (url string, trusted bool)
	// Files : fichiers du site s, enfermés dans /home/<compte>/htdocs, chaque opération lancée sous
	// le compte Linux du site (gestionnaire de fichiers du panneau). La racine est fixée par le
	// cœur, jamais par le module.
	Files(s SiteRef) (SiteFiles, error)
	// Databases : bases SQL du site s, avec les droits de u (ceux du panneau, jamais plus).
	// Exécuter du SQL ou supprimer une base passe toujours par une sauvegarde faite avant par
	// le cœur (G-425).
	Databases(s SiteRef, u UserRef) (SiteDatabases, error)
	// Logs : journaux nginx et PHP-FPM du site s, lus sous son compte Linux (G-425).
	Logs(s SiteRef) (SiteLogs, error)
	// Vhost : modèle de vhost du site s, pour tous les rôles (G-506) : le client le lit déjà
	// dans le panneau, et ce qu'un module y écrit passe par un contrôle fermé (SiteVhost.Update).
	Vhost(s SiteRef, u UserRef) (SiteVhost, error)
	// ReverseProxy : routage, répartition et cache du site s ; refus (ActionForbidden) au rôle
	// Client, comme Vhost, et (ActionInvalid) si ce n'est pas un reverse proxy. G-490.
	ReverseProxy(s SiteRef, u UserRef) (SiteReverseProxy, error)
	// Settings : informations du site s, version de Node.js et Redis du site, avec les droits
	// de u (ceux de l'onglet Paramètres, ouvert à tous ceux qui ont accès au site). G-426.
	Settings(s SiteRef, u UserRef) (SiteSettings, error)
}

// SiteInfo : informations d'un site (SiteSettings.Info, G-426). Versions vides : sans objet
// pour ce type de site ou non choisie.
type SiteInfo struct {
	Type          string   // php, static, nodejs, python, reverse-proxy
	Domain        string   // domaine principal
	Aliases       []string // domaines associés
	RootDirectory string   // dossier servi, relatif à htdocs
	Suspended     bool
	PHPVersion    string   // site PHP
	PHPVersions   []string // installées sur le serveur (site PHP)
	NodejsVersion string   // site Node.js, ou Node.js d'un site PHP (vide : aucun)
	// NodejsVersions : versions que SetNodejsVersion accepte (sites PHP et Node.js).
	NodejsVersions []string
	PythonVersion  string   // site Python
	PythonVersions []string // installées sur le serveur (site Python)
	Redis          RedisInfo
}

// RedisInfo : Redis propre au site.
type RedisInfo struct {
	Enabled, Running bool
	MaxMemoryMB      int    // limite fixée par l'administrateur
	Socket           string // socket Unix de l'instance du site
}

// SiteSettings : réglages d'un site prêtés à un module (EndpointHost.Settings, G-426). Erreurs :
// *ActionError.
type SiteSettings interface {
	Info(ctx context.Context) (SiteInfo, error)
	// SetNodejsVersion : version de la liste du panneau, installée par nvm sous le compte du
	// site et mise par défaut (site Node.js : application relancée ; site PHP : Node.js des
	// outils du site). Les versions déjà installées restent. Renvoie la version d'avant.
	SetNodejsVersion(ctx context.Context, version string) (previous string, err error)
	// SetRedis : active ou désactive le Redis du site, avec la limite fixée par
	// l'administrateur (jamais changée ici) ; désactiver vide le cache. Renvoie la limite.
	SetRedis(ctx context.Context, enabled bool) (maxMemoryMB int, err error)
}

// Codes d'ActionError (G-425).
const (
	ActionInvalid      = "invalid_arguments"
	ActionNotFound     = "not_found"
	ActionForbidden    = "forbidden"
	ActionTooLarge     = "too_large"
	ActionBackupFailed = "backup_failed"
	ActionSQL          = "sql_error"
	ActionPlaceholders = "placeholders_changed"
	ActionInvalidVhost = "invalid_vhost"
	ActionFailed       = "failed"
)

// ActionError : refus ou échec d'une opération sur les bases, les journaux ou le vhost d'un
// site ; Message en anglais, sans chemin du système ni secret.
type ActionError struct{ Code, Message string }

func (e *ActionError) Error() string { return e.Message }

// DatabaseUser : utilisateur SQL d'une base (jamais son mot de passe).
type DatabaseUser struct {
	Name     string
	ReadOnly bool
}

// DatabaseInfo : base SQL d'un site.
type DatabaseInfo struct {
	Name   string
	Engine string // « mysql » ou « postgresql »
	Users  []DatabaseUser
}

// FreeDatabaseUser : utilisateur SQL gardé après la suppression de sa base (G-465), bloqué tant
// qu'il n'en a pas d'autre.
type FreeDatabaseUser struct {
	DatabaseUser
	Engine       string // « mysql » ou « postgresql »
	LastDatabase string // base supprimée
}

// NewDatabase : base à créer, avec son premier utilisateur en lecture-écriture (comme le
// panneau). User : aussi un utilisateur sans base du site, Password vide gardant son mot de passe ;
// User et Password vides : une base recréée sous le nom d'une base supprimée retrouve ses
// utilisateurs. Engine vide : MySQL/MariaDB. Collation : MySQL/MariaDB seulement, vide = défaut.
type NewDatabase struct {
	Name, Engine, Collation string
	User, Password          string
}

// QueryResult : résultat d'une lecture SQL ; valeurs en texte, nil pour NULL.
type QueryResult struct {
	Columns   []string
	Rows      [][]any
	Truncated bool // lignes ou octets au-delà des plafonds, non rendus
}

// SiteDatabases : bases SQL d'un site (EndpointHost.Databases, G-425). Noms et mots de passe
// suivent les règles du panneau. Erreurs : *ActionError.
type SiteDatabases interface {
	List(ctx context.Context) ([]DatabaseInfo, error)
	// FreeUsers : utilisateurs SQL du site qui n'ont plus de base.
	FreeUsers(ctx context.Context) ([]FreeDatabaseUser, error)
	Create(ctx context.Context, in NewDatabase) error
	// CreateUser : nouvel utilisateur, ou utilisateur sans base rattaché (password vide : gardé).
	CreateUser(ctx context.Context, database, user, password string, readOnly bool) error
	// Query : une instruction, sous un compte temporaire qui n'a que SELECT sur la base.
	Query(ctx context.Context, database, query string, maxRows, maxBytes int) (QueryResult, error)
	// Execute : instructions sous un compte temporaire qui n'a que SELECT, INSERT, UPDATE et
	// DELETE sur la base (ni structure, ni procédures), en une seule transaction, après une
	// sauvegarde de la base ; sauvegarde impossible : rien n'est exécuté (ActionBackupFailed).
	// Renvoie les lignes touchées et le fichier de la sauvegarde.
	Execute(ctx context.Context, database, statements string) (affected int64, backup string, err error)
	// ChangeTables : comme Execute, avec un compte temporaire qui peut aussi créer, modifier et
	// supprimer les tables et les index de la base (G-462). PostgreSQL : une seule transaction ;
	// MySQL et MariaDB : ce qui précède une instruction en échec reste fait.
	ChangeTables(ctx context.Context, database, statements string) (backup string, err error)
	// Delete : sauvegarde de la base, puis suppression ; ses utilisateurs restent, sans base.
	Delete(ctx context.Context, database string) (backup string, err error)
}

// SiteLogs : journaux d'un site (EndpointHost.Logs, G-425). Services : « nginx », « php ».
type SiteLogs interface {
	Files(ctx context.Context, service string) ([]string, error)
	// Read : lines dernières lignes (valeurs permises : LogLines).
	Read(ctx context.Context, service, file string, lines int) (string, error)
}

// LogLines : nombres de lignes permis par SiteLogs.Read.
var LogLines = []int{10, 25, 50, 100, 250, 500, 1000, 2000}

// SiteVhost : modèle de vhost d'un site (EndpointHost.Vhost, G-425, G-506).
type SiteVhost interface {
	Read(ctx context.Context) (string, error)
	// Update remplace le modèle. Contrôle fermé d'abord (internal/vhostguard) : jetons {{…}}
	// inchangés et à leur place (ActionPlaceholders), listen et server_name inchangés, et chaque
	// directive nouvelle prise dans une liste fermée (ActionInvalidVhost) : rien de ce qu'un
	// module écrit ne sort du site. L'ancien modèle est copié avant, puis les contrôles du
	// panneau s'appliquent (w3panel-root, nginx -t, ancien vhost remis en cas d'échec). Renvoie
	// le fichier de la copie.
	Update(ctx context.Context, template string) (backup string, err error)
}

// SiteReverseProxy : configuration d'un reverse proxy (EndpointHost.ReverseProxy, G-490), en JSON
// (document décrit par la documentation du reverse proxy).
type SiteReverseProxy interface {
	// Read : document enregistré, ou celui que donne l'adresse d'un site jamais réglé.
	Read(ctx context.Context) (string, error)
	// Update remplace le document, avec les contrôles des onglets (nginx -t, retour arrière) ;
	// refus (ActionForbidden) à toute adresse de backend qui n'est pas déjà dans la configuration.
	// Rend les données du journal d'audit.
	Update(ctx context.Context, document []byte) (audit map[string]any, err error)
}

// FileInfo : entrée des fichiers d'un site. Path : relatif à la racine, « / » suivi des
// composants. Dir : la cible est un dossier (lien vers un dossier compris) ; Link : l'entrée
// elle-même est un lien symbolique. Mode : droits en octal (« 0644 »).
type FileInfo struct {
	Name, Path string
	Dir, Link  bool
	Size       int64
	Modified   time.Time
	Mode       string
}

// Codes de FileError.
const (
	FileInvalidPath   = "invalid_path"
	FileInvalidName   = "invalid_name"
	FileInvalidMode   = "invalid_mode"
	FileNotFound      = "not_found"
	FileAlreadyExists = "already_exists"
	FileTooLarge      = "too_large"
	FileInfected      = "infected"
	FileNotEmpty      = "not_empty"
	FileIsDirectory   = "is_directory"
	FileNotDirectory  = "not_directory"
	FileFailed        = "failed"
	// FileProtected : dossier du site protégé (racine, dossier servi et ses parents, G-420).
	FileProtected = "protected"
	// FilePermissionsRaise : droits demandés plus hauts que les droits actuels (G-420).
	FilePermissionsRaise = "permissions_raise"
)

// FileError : refus ou échec d'une opération sur les fichiers d'un site ; Message en anglais,
// sans chemin du système.
type FileError struct{ Code, Message string }

func (e *FileError) Error() string { return e.Message }

// SiteFiles : opérations sur les fichiers d'un site (EndpointHost.Files). Les chemins sont
// relatifs à la racine (« / », « /a/b » ou « a/b ») ; « .. », caractères de contrôle et
// chemins qui sortent de la racine, liens compris, sont refusés. Erreurs : *FileError.
type SiteFiles interface {
	// MaxSize : taille maximale d'un fichier lu ou écrit (octets).
	MaxSize() int
	// List : entrées directes d'un dossier, dossiers puis fichiers, limit au plus ; more : il y
	// en avait d'autres.
	List(ctx context.Context, dir string, limit int) (entries []FileInfo, more bool, err error)
	// Stat décrit une entrée sans suivre un lien.
	Stat(ctx context.Context, path string) (FileInfo, error)
	// Read lit un fichier (lien suivi s'il reste dans la racine).
	Read(ctx context.Context, path string) ([]byte, error)
	// Write crée ou remplace un fichier ; les dossiers manquants sont créés ; antivirus.
	Write(ctx context.Context, path string, data []byte) error
	// MakeDir crée un dossier (son parent doit exister).
	MakeDir(ctx context.Context, path string) error
	// Move renomme ou déplace une entrée (un lien est déplacé, pas sa cible) ; rien n'est
	// écrasé. Les dossiers protégés (racine, dossier servi par le site et ses parents) ne sont
	// jamais déplacés (FileProtected).
	Move(ctx context.Context, from, to string) error
	// Delete supprime une entrée (un lien, pas sa cible ; jamais un dossier protégé) ; un dossier
	// non vide seulement si recursive.
	Delete(ctx context.Context, path string, recursive bool) error
	// Chmod change les droits d'une seule entrée (octal, 3 ou 4 chiffres ; lien suivi), sans
	// récursion et seulement à la baisse : aucun bit qui manque aux droits actuels ne peut être
	// ajouté (FilePermissionsRaise). Jamais sur un dossier protégé (FileProtected). G-420.
	Chmod(ctx context.Context, path, mode string) error
}

// EndpointModule : module qui a un point d'entrée public, EndpointPath(nom). Il est servi avant
// l'authentification HTTP du panneau, la session, le contrôle de connexion et le CSRF, derrière
// le seul garde d'activation (module désactivé : 404). Réservé aux modules de endpointModules.
type EndpointModule interface {
	Module
	Endpoint(h EndpointHost) http.Handler
}

var nameRe = regexp.MustCompile(`^[a-z][a-z0-9]{1,30}$`)

// ValidName : nom de module permis.
func ValidName(name string) bool { return nameRe.MatchString(name) }

// Registry : modules compilés dans le binaire.
type Registry struct {
	mu   sync.RWMutex
	mods map[string]Module
}

// Default : registre des modules du binaire, rempli par les init() des modules.
var Default = &Registry{}

// Register ajoute un module au registre par défaut ; panique si le nom est invalide ou déjà
// pris (erreur de programmation, vue au démarrage).
func Register(m Module) {
	if err := Default.Add(m); err != nil {
		panic(err)
	}
}

// Add ajoute un module.
func (r *Registry) Add(m Module) error {
	name := m.Name()
	if !ValidName(name) {
		return fmt.Errorf("module : nom invalide %q", name)
	}
	if _, ok := m.(EndpointModule); ok && !endpointModules[name] {
		return fmt.Errorf("module %s : point d'entrée public non permis", name)
	}
	if _, ok := m.(StagingModule); ok && !stagingModules[name] {
		return fmt.Errorf("module %s : opérations de Staging non permises", name)
	}
	for _, mg := range m.Migrations() {
		if mg.Version < 1 || mg.Name == "" || strings.TrimSpace(mg.SQL) == "" {
			return fmt.Errorf("module %s : migration %d invalide", name, mg.Version)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.mods == nil {
		r.mods = map[string]Module{}
	}
	if _, ok := r.mods[name]; ok {
		return fmt.Errorf("module %s déjà enregistré", name)
	}
	r.mods[name] = m
	return nil
}

// All : modules enregistrés, triés par nom.
func (r *Registry) All() []Module {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Module, 0, len(r.mods))
	for _, m := range r.mods {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out
}

// Get : module de ce nom (nil s'il n'est pas compilé).
func (r *Registry) Get(name string) Module {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.mods[name]
}

// Scopes : portées d'API de tous les modules compilés (une clé peut les porter même module
// désactivé : sans effet tant qu'il l'est).
func (r *Registry) Scopes() []string {
	var out []string
	for _, m := range r.All() {
		if am, ok := m.(APIModule); ok {
			out = append(out, am.Scopes()...)
		}
	}
	return out
}

// SitePagePrefix et AdminPagePrefix : préfixes des pages d'un module.
func SitePagePrefix(name string) string  { return "/site/{domainName}/" + name }
func AdminPagePrefix(name string) string { return "/admin/modules/" + name }

// CheckPagePattern : motif de page permis pour le module (méthode, puis chemin sous l'un des
// deux préfixes, sans « .. »).
func CheckPagePattern(name, pattern string) error {
	method, path, ok := strings.Cut(pattern, " ")
	if !ok || method == "" || strings.ToUpper(method) != method || strings.Contains(path, "..") {
		return fmt.Errorf("module %s : motif de page invalide %q", name, pattern)
	}
	for _, p := range []string{SitePagePrefix(name), AdminPagePrefix(name)} {
		if path == p || strings.HasPrefix(path, p+"/") {
			return nil
		}
	}
	return fmt.Errorf("module %s : page hors de ses préfixes : %q", name, pattern)
}

// CheckAPIPath : chemin d'API permis pour le module.
func CheckAPIPath(name, path string) error {
	if strings.Contains(path, "..") {
		return fmt.Errorf("module %s : chemin d'API invalide %q", name, path)
	}
	for _, p := range []string{"/sites/{site}/" + name, "/modules/" + name} {
		if path == p || strings.HasPrefix(path, p+"/") {
			return nil
		}
	}
	return fmt.Errorf("module %s : route d'API hors de ses préfixes : %q", name, path)
}

// CheckCommandName : nom de commande permis pour le module.
func CheckCommandName(name, cmd string) error {
	if strings.HasPrefix(cmd, name+":") || strings.HasPrefix(cmd, "site:"+name+":") {
		return nil
	}
	return fmt.Errorf("module %s : commande hors de ses préfixes : %q", name, cmd)
}

// CheckErrorCode : code d'erreur permis pour le module (« <NOM>_… » en majuscules).
func CheckErrorCode(name, code string) error {
	prefix := strings.ToUpper(name) + "_"
	if strings.HasPrefix(code, prefix) && len(code) > len(prefix) && strings.Trim(code, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") == "" {
		return nil
	}
	return fmt.Errorf("module %s : code d'erreur hors de son préfixe : %q", name, code)
}

// CheckScope : portée permise pour le module (« <nom>:… »).
func CheckScope(name, scope string) error {
	if strings.HasPrefix(scope, name+":") && len(scope) > len(name)+1 {
		return nil
	}
	return fmt.Errorf("module %s : portée hors de son préfixe : %q", name, scope)
}
