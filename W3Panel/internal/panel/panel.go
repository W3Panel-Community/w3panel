// Package panel contient les gestionnaires HTTP du panneau : contrôle d'accès (pare-feu,
// règles d'accès par chemin, écouteur de requête), langue, rendu des pages
// et contrôleurs. Les règles métier restent dans les paquets de cas d'usage (account…).
package panel

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"w3panel/internal/acmedns"

	"w3panel/internal/account"
	"w3panel/internal/adminer"
	"w3panel/internal/alerts"
	"w3panel/internal/antivirus"
	"w3panel/internal/api/apikey"
	"w3panel/internal/appversions"
	"w3panel/internal/certs"
	"w3panel/internal/cloud"
	"w3panel/internal/customdomain"
	"w3panel/internal/databases"
	"w3panel/internal/extmanage"
	"w3panel/internal/extmodule/host"
	"w3panel/internal/filemanager"
	"w3panel/internal/firewall"
	"w3panel/internal/form"
	"w3panel/internal/hostadmin"
	"w3panel/internal/i18n"
	"w3panel/internal/instance"
	"w3panel/internal/lifecycle"
	"w3panel/internal/loginprotection"
	"w3panel/internal/logview"
	"w3panel/internal/module"
	"w3panel/internal/pginstall"
	"w3panel/internal/phpversions"
	"w3panel/internal/remotebackup"
	"w3panel/internal/session"
	"w3panel/internal/site"
	"w3panel/internal/sitesecurity"
	"w3panel/internal/store"
	"w3panel/internal/system"
	"w3panel/internal/uiskin"
	"w3panel/internal/versioncheck"
	"w3panel/internal/view"
	"w3panel/internal/waf"
	"w3panel/internal/web"
)

// Panel regroupe les dépendances des gestionnaires.
type Panel struct {
	// Tasks : suivi des requêtes et des tâches de fond, annulées puis attendues à l'arrêt
	// (OPS-01, G-371) ; nil (essais) : tâches de fond dans une goroutine simple.
	Tasks    *lifecycle.Tasks
	DB       *store.DB
	Sessions *session.Store
	Accounts *account.Service
	View     *view.Engine
	Log      *slog.Logger
	Secure   bool   // cookies réservés à HTTPS
	TokenDir string // dossier des jetons d'autologin (réglage app.autologin_token_dir)
	// SetupTokenFile : jeton d'installation exigé pour créer le premier administrateur
	// (audit AE-1) ; vide ou absent : création refusée (utiliser wpanelctl user:add).
	SetupTokenFile string
	System         system.Runner
	PHPDir         string // versions de PHP installées (/etc/php)
	BinDir         string // interpréteurs Python (/usr/bin)
	VhostDir       string // vhosts nginx des sites (/etc/nginx/sites-enabled)
	// Resolvers : serveurs DNS donnés aux reverse proxys (siteops.Ops.Resolvers) ; nil : ceux de la machine.
	Resolvers func() []string
	// ResourcesDir : ressources du paquet (création de sites) ; HTTP3 : réglage app.http3.
	ResourcesDir string
	HTTP3        bool
	SiteKeyBits  int // taille des clés RSA des nouveaux sites (0 : 4096 ; réduite dans les tests)
	// SiteCreateLock : verrou des créations de site, commun à l'API et à wpanelctl (AM-22) ; vide : aucun.
	SiteCreateLock string
	// Databases : cas d'usage des bases SQL des sites.
	Databases *databases.Service
	// Adminer : relais vers Adminer (nil : gestion des bases désactivée).
	Adminer *adminer.Gateway
	// Certs : certificats des sites (nil : Let's Encrypt avec les réglages par défaut).
	Certs *certs.Manager
	// AliasCerts : mise à jour du certificat d'un site après un changement de ses domaines
	// associés (G-346) ; nil : certs.Manager.AliasesChanged en arrière-plan. Remplacé dans les
	// tests, qui ne doivent jamais joindre Let's Encrypt.
	AliasCerts func(context.Context, *site.Site)
	// siteActionWait : essais seulement : reçoit le canal fermé à la fin d'une action lancée en
	// arrière-plan (G-404), pour l'attendre ; nil : rien.
	siteActionWait func(done <-chan struct{})
	// ACMEDNS : serveur ACME-DNS et comptes des sites (G-191 ; nil : DNS-01 automatique absent).
	ACMEDNS *acmedns.Service
	// CustomDomain : domaine personnalisé du panneau (nil : le panneau ne sert pas HTTPS
	// lui-même, la page Réglages refuse l'activation).
	CustomDomain *customdomain.Service
	// Cloud et CloudSpecs : instantanés des fournisseurs cloud (pages /admin/<fournisseur>/…).
	Cloud      *cloud.Service
	CloudSpecs []*cloud.Spec
	// RemoteBackup : sauvegarde distante (pages /admin/remote-backup).
	RemoteBackup *remotebackup.Service
	// Cloudflare : liste des adresses de Cloudflare, téléchargée si besoin avant d'activer
	// « Cloudflare seulement » (G-063). nil : aucun contrôle.
	Cloudflare *sitesecurity.Cloudflare
	// Host : administration de la machine et basic auth du panneau (nil : créé à
	// l'enregistrement des routes avec les chemins par défaut).
	Host *hostadmin.Service
	// BasicAuth : protection du panneau par HTTP Basic Auth (nil : aucune).
	BasicAuth *BasicAuthGuard
	// LoginExceptions : exceptions de Sécurité > Login Protection en vigueur (G-397), lues par
	// Accounts.Exempt ; nil : créées à l'enregistrement des routes.
	LoginExceptions *loginprotection.Set
	// ProFTPDState : ProFTPD installé, serveur du FTP en clair en place (essais ; nil : lu sur
	// la machine).
	ProFTPDState func() (installed, plainFTP bool)
	// Firewall : règles UFW de l'administration (nil : créé à l'enregistrement des routes).
	Firewall *firewall.Service
	// PHPVersions : installation et retrait des versions de PHP (nil : créé à l'enregistrement
	// des routes, G-056).
	PHPVersions *phpversions.Service
	// PGInstall : installation de PostgreSQL depuis Admin > Serveurs de bases de données (nil :
	// créé à la demande avec System, G-064).
	PGInstall *pginstall.Service
	// Antivirus : antivirus ClamAV, Sécurité > ClamAV (nil : créé à la demande avec System,
	// G-220).
	Antivirus *antivirus.Service
	// UploadScanner : antivirus des envois du gestionnaire de fichiers (nil : créé à la demande
	// avec System, G-223 ; sans effet tant que l'antivirus est désactivé).
	UploadScanner filemanager.Scanner
	// FileManagerMaxBytes : taille maximale d'un fichier du gestionnaire (0 : 512 Mio).
	FileManagerMaxBytes int
	// Instance : informations du serveur (objet « instance » des gabarits ; nil : valeurs vides).
	Instance func(ctx context.Context) (instance.Info, error)
	// DiskTotal : taille d'un système de fichiers (nil : statfs) ; remplacé dans les tests.
	DiskTotal func(path string) int64
	// LookupUser : compte système existant (nil : os/user) ; remplacé dans les tests.
	LookupUser func(name string) bool
	// APIKeys : clés de w3panel-api (page /admin/api-keys) ; nil : base de l'API indisponible.
	APIKeys *apikey.Store
	// Logs : lecture des journaux de la page Logs (nil : créé à la demande avec System).
	Logs       *logview.Service
	logsOnce   sync.Once
	logStreams logStreamCount
	logTick    time.Duration // essais : intervalle des contrôles du flux
	// Resolver : résolution des noms de domaine des adresses autorisées des clés (nil :
	// net.DefaultResolver).
	Resolver apikey.Resolver
	// APIListen : adresse d'écoute de w3panel-api (api.listen), pour l'adresse de base
	// montrée sur la page des clés ; vide : non montrée.
	APIListen string
	// Version : version de W3Panel, rendue dans la spécification de l'API (/api/docs/).
	Version string
	// APIRelay : relais de /api/v1/… vers w3panel-api (G-173) ; nil : aucun.
	APIRelay *APIRelay
	// Alerts : alertes externes, e-mail et webhook (onglet « Alerts » des réglages, G-068) ;
	// nil : page indisponible.
	Alerts *alerts.Service
	// VersionCheck : contrôle de la dernière version (nil ou sans adresse : désactivé).
	VersionCheck *versioncheck.Checker
	// Applications : relevé des applications du serveur (onglet « Applications » des réglages,
	// G-138) ; nil : chemins par défaut et System. Remplacé dans les tests.
	Applications *appversions.Service
	Now          func() time.Time
	// SSHConfig : configuration de sshd lue pour les informations de connexion des comptes
	// (port, connexion par mot de passe) ; vide : /etc/ssh/sshd_config. Remplacé dans les tests.
	SSHConfig string
	// reveals : informations de connexion d'un compte enregistré, montrées une fois
	// (accountreveal.go).
	reveals accountReveals
	// conversions : conversions des droits des sites lancées depuis l'explorateur (G-250).
	conversions siteConversions
	// siteHTTPStatus : réponse d'un site demandée à nginx (essais ; nil : webaccess.LocalStatus).
	siteHTTPStatus func(ctx context.Context, domain, path string) (int, error)
	// webAccessGroupFile : fichier des groupes lu pour l'accès de nginx (essais ; vide : /etc/group).
	webAccessGroupFile string
	// passwdFile : fichier des comptes lu pour le masque des comptes de sites (essais ; vide : /etc/passwd).
	passwdFile string
	// hosts : hôte donné aux clients SSH, SFTP et FTP, gardé 5 minutes (accountreveal.go).
	hosts hostCache
	// Modules : modules compilés (nil : module.Default, rempli par cmd/<binaire>/modules_*.go ;
	// lot M0, G-332). ModuleExecutable : programme requis présent (nil : os.Stat) ; essais.
	Modules          *module.Registry
	ModuleExecutable func(path string) bool
	// Staging : opérations prêtées au module Staging (nil : internal/sitestaging) ; essais.
	Staging module.StagingHost
	// ExtModules : modules externes officiels (lot O3) ; nil : onglet absent.
	ExtModules *extmanage.Manager
	// ExtFormKey : clé de signature des formulaires des modules externes (extpage.Key ; lot O4) ;
	// vide : leurs pages sont indisponibles.
	ExtFormKey []byte
	// ExtJobs : tâches des modules externes (lot O5) ; nil : aucune.
	ExtJobs ExtJobs
	// ExtHost : socket des capacités des modules externes (lot O5 ; NewExtHost) ; nil : aucun.
	ExtHost *host.Host
	// ModuleHomeRoot : dossier des comptes des sites pour les fichiers prêtés aux modules
	// (EndpointHost.Files, G-416) ; vide : /home. Remplacé dans les essais.
	ModuleHomeRoot string
}

// ctxKey est le type des clés de contexte du panneau.
type ctxKey int

const (
	keyUser ctxKey = iota
	keyLocale
)

// LocaleCookie est le cookie de langue (LocaleListener du PHP).
const LocaleCookie = "locale"

// Handler assemble les intercepteurs autour du routeur, dans l'ordre de passage : basic auth
// du panneau (si BasicAuth), limite du corps, langue, session, contrôle d'accès.
func (p *Panel) Handler(mux http.Handler) http.Handler {
	h := p.firewall(p.extModulePages(mux))
	h = session.Middleware(p.Sessions, p.Secure, p.Log)(h)
	h = p.localeMiddleware(h)
	h = limitBody(h)
	if p.BasicAuth != nil {
		h = p.BasicAuth.Wrap(h)
	}
	// Relais de l'API (G-173) et documentation publique de l'API (G-174) : avant
	// l'authentification HTTP, la session et la connexion du panneau ; l'API authentifie
	// elle-même chaque requête.
	// Points d'entrée publics des modules (/mcp, todo_module-mcp.md lot M0) : de même, adresse
	// exacte seulement ; le module authentifie lui-même chaque requête.
	panel, docs, endpoints := h, p.apiDocsHandler(), p.moduleEndpoints()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case p.APIRelay != nil && strings.HasPrefix(r.URL.Path, APIRelayPrefix):
			p.APIRelay.ServeHTTP(w, r)
		case endpoints[r.URL.Path] != nil:
			endpoints[r.URL.Path].ServeHTTP(w, r)
		case isAPIDocsPath(r.URL.Path):
			docs.ServeHTTP(w, r)
		default:
			panel.ServeHTTP(w, r)
		}
	})
}

// maxBody : taille maximale d'un corps de requête du panneau (audit AE-3), hors gestionnaire
// de fichiers, import d'un dump et Adminer, qui posent leurs propres limites. Le plus gros formulaire légitime
// est le vhost (2 × siteops.MaxVhostTemplate = 512 Kio).
const maxBody = 4 << 20

// limitBody borne tout corps de requête à maxBody (sauf gestionnaire de fichiers, import d'un dump et Adminer),
// avant langue, session et contrôle d'accès ; au-delà, la lecture échoue (formulaire alors
// vide ou refusé).
func limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil && !isFileManagerBackend(r.URL.Path) && !isDumpImport(r.URL.Path) && !strings.HasPrefix(r.URL.Path, "/adminer/") {
			r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		}
		next.ServeHTTP(w, r)
	})
}

// formLocaleAllowed : le corps n'est lu pour « locale » que s'il s'agit d'un formulaire
// urlencodé (lecture bornée par limitBody), hors gestionnaire de fichiers et Adminer.
// Sinon, un corps multipart serait lu en entier avant l'authentification (fichiers
// temporaires) et l'envoi de fichiers ne serait plus lisible par son gestionnaire.
func formLocaleAllowed(r *http.Request) bool {
	ct, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";")
	// Corps relayé tel quel (gestionnaire de fichiers, Adminer) : le lire ici le viderait pour
	// le destinataire (Adminer recevait un POST vide, « Données POST trop grandes »).
	return strings.EqualFold(strings.TrimSpace(ct), "application/x-www-form-urlencoded") &&
		!isFileManagerBackend(r.URL.Path) && !strings.HasPrefix(r.URL.Path, adminer.Prefix)
}

// localeMiddleware : paramètre « locale » (requête ou formulaire) s'il est dans la liste
// blanche, sinon cookie « locale », sinon « en » ; la locale retenue est réécrite dans
// le cookie, sauf pour les ressources publiques.
func (p *Panel) localeMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		locale := ""
		if v := r.URL.Query().Get("locale"); i18n.Known(v) {
			locale = v
		} else if r.Method == http.MethodPost && formLocaleAllowed(r) {
			if v := r.PostFormValue("locale"); i18n.Known(v) {
				locale = v
			}
		}
		if locale == "" {
			if c, err := r.Cookie(LocaleCookie); err == nil && i18n.Known(c.Value) {
				locale = c.Value
			}
		}
		if locale == "" {
			locale = i18n.DefaultLocale
		}
		if !isStatic(r.URL.Path) {
			http.SetCookie(w, &http.Cookie{Name: LocaleCookie, Value: locale, Path: "/", HttpOnly: true, Secure: p.Secure, SameSite: http.SameSiteLaxMode})
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), keyLocale, locale)))
	})
}

// isStatic indique si le chemin est une ressource publique (fichiers, santé, robots.txt).
func isStatic(path string) bool {
	return strings.HasPrefix(path, "/assets/") || path == "/healthz" || path == "/robots.txt"
}

// publicPaths : chemins accessibles sans être connecté.
var publicPaths = map[string]bool{
	"/login": true, "/login/mfa": true, "/autologin": true, "/admin/user/creation": true,
	"/locale/change": true, "/pma/logout": true, "/logout": true,
}

// firewall : connexion obligatoire hors chemins publics, MFA en attente, zone /admin
// réservée à ROLE_ADMIN, redirection vers la création du premier administrateur tant
// que la table user est vide ; la session d'un compte supprimé ou
// désactivé est détruite.
func (p *Panel) firewall(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if isStatic(path) {
			next.ServeHTTP(w, r)
			return
		}
		ctx := r.Context()
		repo := account.Repo{DB: p.DB}
		if path != "/admin/user/creation" {
			n, err := repo.Count(ctx)
			if err != nil {
				p.renderInternalError(w, r, err)
				return
			}
			if n == 0 {
				http.Redirect(w, r, "/admin/user/creation", http.StatusFound)
				return
			}
		}
		s := session.From(ctx)
		var user *account.User
		if s.UserID != 0 {
			u, err := repo.ByID(ctx, s.UserID)
			if err != nil {
				p.renderInternalError(w, r, err)
				return
			}
			if u == nil || !u.Active {
				// Compte supprimé ou désactivé : la session ne vaut plus rien.
				_ = session.Destroy(ctx)
			} else {
				user = u
			}
		}
		if user != nil && s.MFAPending && path != "/login/mfa" && path != "/logout" {
			http.Redirect(w, r, "/login/mfa", http.StatusFound)
			return
		}
		if user != nil {
			ctx = context.WithValue(ctx, keyUser, user)
		}
		if publicPaths[path] {
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}
		if user == nil || s.MFAPending {
			if r.Method == http.MethodGet && len(r.URL.RequestURI()) <= maxTargetPath {
				// Adresse trop longue non gardée (audit AE-4) : retour au tableau de bord.
				s.Values = setValue(s.Values, "target_path", r.URL.RequestURI())
				s.MarkDirty()
			}
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		if (path == "/admin" || strings.HasPrefix(path, "/admin/")) && !user.IsAdmin() && !siteManagerAllowed(user, r) {
			p.denied(w, r)
			return
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// setValue écrit une valeur dans une table de session, créée au besoin.
func setValue(m map[string]string, k, v string) map[string]string {
	if m == nil {
		m = map[string]string{}
	}
	m[k] = v
	return m
}

// denied : accès refusé ; retour à la page précédente si elle est sur le panneau, sinon à
// la liste des sites (le gestionnaire PHP plantait sans Referer).
func (p *Panel) denied(w http.ResponseWriter, r *http.Request) {
	target := "/"
	if ref, err := url.Parse(r.Referer()); err == nil && ref.Path != "" && (ref.Host == "" || ref.Host == r.Host) && ref.Path != r.URL.Path {
		target = ref.RequestURI()
	}
	http.Redirect(w, r, target, http.StatusFound)
}

// CurrentUser renvoie l'utilisateur connecté (nil sinon).
func CurrentUser(ctx context.Context) *account.User {
	u, _ := ctx.Value(keyUser).(*account.User)
	return u
}

// Locale renvoie la locale de la requête.
func Locale(ctx context.Context) string {
	if l, ok := ctx.Value(keyLocale).(string); ok {
		return l
	}
	return i18n.DefaultLocale
}

// renderInternalError journalise l'erreur et répond 500.
func (p *Panel) renderInternalError(w http.ResponseWriter, r *http.Request, err error) {
	web.LoggerFrom(r.Context()).Error("erreur interne", "chemin", r.URL.Path, "erreur", err)
	http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
}

var roleNames = map[string]string{account.RoleUser: "Customer", account.RoleAdmin: "Admin", account.RoleSiteManager: "Site Manager"}

// userView prépare l'utilisateur pour les gabarits (nil si anonyme).
func userView(u *account.User) map[string]any {
	if u == nil {
		return nil
	}
	return map[string]any{
		"id": u.ID, "userName": u.UserName, "firstName": u.FirstName, "lastName": u.LastName,
		"email": u.Email, "role": u.Role, "roleName": roleNames[u.Role], "mfa": u.MFA,
	}
}

// request prépare le contexte de rendu de la requête.
func (p *Panel) request(r *http.Request) *view.Request {
	s := session.From(r.Context())
	u := CurrentUser(r.Context())
	cookies := map[string]string{}
	for _, c := range r.Cookies() {
		if c.Name != session.CookieName && c.Name != session.HostCookieName {
			cookies[c.Name] = c.Value
		}
	}
	var flashes [][]any
	if s != nil {
		index := map[string]int{}
		for _, f := range s.TakeFlashes() {
			i, ok := index[f.Type]
			if !ok {
				i = len(flashes)
				index[f.Type] = i
				flashes = append(flashes, []any{f.Type, []any{}})
			}
			flashes[i][1] = append(flashes[i][1].([]any), f.Message)
		}
	}
	vr := &view.Request{
		Locale:   Locale(r.Context()),
		Cookies:  cookies,
		Flashes:  flashes,
		DarkMode: cookies["theme"] == "dark",
		User:     userView(u),
		Instance: p.instanceInfo(r).Template(),
	}
	if s != nil {
		vr.CSRFToken = s.CSRFToken
	}
	if u != nil {
		vr.Role = u.Role
		vr.Skin = uiskin.Get(r.Context(), p.DB, u.ID)
		// Lu seulement si le gabarit le demande (onglets d'un site).
		vr.WAFAllowed = func() bool { return waf.CanManage(r.Context(), p.DB, u.Role) }
		vr.WAFGlobalAllowed = func() bool { return p.wafGlobalAllowed(r, u) }
	}
	vr.Controller = func(name string) (string, error) { return p.subRequest(r, vr, name) }
	vr.ModuleTabs = p.moduleSiteTabs(r)
	vr.SiteActions = p.siteActionsMenu(r)
	vr.HiddenTabs = p.hiddenSiteTabs(r)
	return vr
}

// render écrit une page HTML complète (erreur interne si le rendu échoue).
func (p *Panel) render(w http.ResponseWriter, r *http.Request, name string, data map[string]any) {
	p.renderWithStatus(w, r, name, data, http.StatusOK)
}

// renderWithStatus rend le gabarit avec le code HTTP donné : les en-têtes (CSP compris) sont
// posés avant le code, sinon ils seraient perdus.
func (p *Panel) renderWithStatus(w http.ResponseWriter, r *http.Request, name string, data map[string]any, status int) {
	p.renderPage(w, r, name, data, status, "")
}

// renderPage : renderWithStatus ; styleNonce non vide : ce nonce est permis pour les styles
// (page Console, G-353).
func (p *Panel) renderPage(w http.ResponseWriter, r *http.Request, name string, data map[string]any, status int, styleNonce string) {
	p.addDiskQuotaBanner(r, name, data)
	var buf bytes.Buffer
	if err := p.View.Render(&buf, name, p.request(r), data); err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=UTF-8")
	w.Header().Set("Cache-Control", "no-store")
	if p.View.IsModern(name) {
		w.Header().Set("Content-Security-Policy", CSPWithStyleNonce(styleNonce))
	}
	if status != http.StatusOK {
		w.WriteHeader(status)
	}
	_, _ = w.Write(buf.Bytes())
}

// ModernCSP : politique des pages de la nouvelle interface (G-038). Aucun script en
// ligne ni eval (Alpine en version CSP), aucun style en ligne, ressources du panneau
// seulement ; data: pour les images (QR code de la double authentification).
const ModernCSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'"

// CSPWithStyleNonce : ModernCSP, où les éléments <style> portant ce nonce sont permis en plus
// (G-353 : xterm.js insère les siens) ; nonce vide : ModernCSP. Ni 'unsafe-inline', ni rien
// pour les scripts.
func CSPWithStyleNonce(nonce string) string {
	if nonce == "" {
		return ModernCSP
	}
	return strings.Replace(ModernCSP, "style-src 'self';", "style-src 'self' 'nonce-"+nonce+"';", 1)
}

// newStyleNonce : nonce de 128 bits, en base64.
func newStyleNonce() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// translator renvoie la fonction de traduction dans la langue de la requête (formulaires,
// messages).
func (p *Panel) translator(r *http.Request) form.Translator {
	cat, _ := i18n.Default()
	locale := Locale(r.Context())
	return func(s string) string { return cat.TransValidation(s, locale) } // G-210 : validators et longueurs aussi
}

// subRequest remplace les sous-requêtes render(controller(…)) des gabarits.
func (p *Panel) subRequest(r *http.Request, vr *view.Request, name string) (string, error) {
	var buf bytes.Buffer
	switch name {
	// W3Panel\UI::* : pied de page et annonce de la nouvelle interface (G-038, gabarits UI/) ;
	// les sous-requêtes footerNavigation et displayAnnouncement de l'ancienne interface ont
	// disparu avec elle (F8).
	case `W3Panel\UI::footer`:
		// Zone d'administration : chemin /admin (le PHP cherchait « admin » n'importe où
		// dans l'URI, nom de site et paramètres compris).
		admin := r.URL.Path == "/admin" || strings.HasPrefix(r.URL.Path, "/admin/")
		err := p.View.Render(&buf, "UI/footer.html.twig", vr, map[string]any{"isAdminArea": admin})
		return buf.String(), err
	case `W3Panel\UI::announcement`:
		var ann map[string]any
		if u := CurrentUser(r.Context()); u != nil {
			var id int64
			var subject, link string
			err := p.DB.QueryRowContext(r.Context(), `SELECT id, subject, url FROM announcement WHERE user_id = ? AND is_read = 0 ORDER BY created_at DESC LIMIT 1`, u.ID).Scan(&id, &subject, &link)
			if err == nil {
				ann = map[string]any{"id": id, "subject": subject, "url": link}
			} else if err != sql.ErrNoRows {
				return "", err
			}
		}
		err := p.View.Render(&buf, "UI/announcement.html.twig", vr, map[string]any{"announcement": ann})
		return buf.String(), err
	case `App\Controller\Admin\NotificationsController::unreadNotifications`:
		return p.unreadNotifications(r)
	}
	// Sous-requête inconnue : rien n'est affiché (trace en débogage).
	web.LoggerFrom(r.Context()).Debug("sous-requête non disponible", "contrôleur", name)
	return "", nil
}

// siteManagerPages : pages de la zone /admin ouvertes en lecture (GET) au gestionnaire de
// sites, qui voit déjà tous les sites : la consommation des sites (demande de l'utilisateur du
// 17 nov. 2026). Toutes les autres pages de l'administration lui restent refusées.
var siteManagerPages = map[string]bool{"/admin/site-usage": true}

func siteManagerAllowed(u *account.User, r *http.Request) bool {
	return u.Role == account.RoleSiteManager && r.Method == http.MethodGet && siteManagerPages[r.URL.Path]
}

// goBackground lance f après la réponse au navigateur : avec Tasks, dans le contexte commun,
// annulé puis attendu à l'arrêt (OPS-01, G-371) ; valeurs de la requête (journal, utilisateur)
// gardées. Sans Tasks (essais) : goroutine simple sur parent détaché.
func (p *Panel) goBackground(parent context.Context, f func(ctx context.Context)) {
	if p.Tasks == nil {
		go f(context.WithoutCancel(parent))
		return
	}
	p.Tasks.Go(func(ctx context.Context) {
		merged, cancel := context.WithCancel(context.WithoutCancel(parent))
		defer cancel()
		stop := context.AfterFunc(ctx, cancel)
		defer stop()
		f(merged)
	})
}
