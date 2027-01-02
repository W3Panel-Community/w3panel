// Package app assemble les composants (configuration, journal, base, TLS, serveur) pour
// les commandes du binaire. Il ne contient pas de règle métier.
package app

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"time"
	"w3panel/internal/api/apikey"
	"w3panel/internal/api/routes"

	"w3panel/internal/account"
	"w3panel/internal/adminer"
	"w3panel/internal/alerts"
	"w3panel/internal/api"
	"w3panel/internal/auth"
	"w3panel/internal/cloud"
	"w3panel/internal/config"
	"w3panel/internal/extmanage"
	"w3panel/internal/extmodule"
	"w3panel/internal/extmodule/host"
	"w3panel/internal/extpage"
	"w3panel/internal/fastcgi"
	"w3panel/internal/httpserver"
	"w3panel/internal/instance"
	"w3panel/internal/lifecycle"
	"w3panel/internal/loginprotection"
	"w3panel/internal/module"
	"w3panel/internal/notify"
	"w3panel/internal/panel"
	"w3panel/internal/secret"
	"w3panel/internal/services"
	"w3panel/internal/session"
	"w3panel/internal/sitecreate"
	"w3panel/internal/sitemcp"
	"w3panel/internal/sitesecurity"
	"w3panel/internal/siteusers"
	"w3panel/internal/store"
	"w3panel/internal/system"
	"w3panel/internal/taskstate"
	"w3panel/internal/tlsconf"
	"w3panel/internal/uptime"
	"w3panel/internal/versioncheck"
	"w3panel/internal/view"
	"w3panel/internal/web"
)

// NewLogger crée le journal écrit dans w (stderr en service, repris par journald).
func NewLogger(cfg config.Log, w io.Writer) *slog.Logger { return cfg.Logger(w) }

// Serve démarre le panneau et bloque jusqu'à l'annulation de ctx.
// Ordre : secret, base (migrations appliquées, schéma conforme), certificat, gabarits, port.
// Toute erreur arrête le démarrage avant d'accepter la moindre connexion ; seule la base de
// l'API est facultative (page des clés désactivée).
func Serve(ctx context.Context, cfg *config.Config, version string, logw io.Writer) error {
	siteusers.EnablePasswordLimit() // LP-AUDIT-146
	return serve(ctx, cfg, version, logw, nil)
}

// serve accepte un rappel appelé une fois le port ouvert (tests).
func serve(ctx context.Context, cfg *config.Config, version string, logw io.Writer, onListen func(net.Addr)) error {
	log := NewLogger(cfg.Log, logw)
	slog.SetDefault(log)

	appSecret, err := cfg.LoadSecret()
	if err != nil {
		return err
	}
	cipher, err := secret.New(appSecret)
	if err != nil {
		return err
	}

	db, err := store.Open(ctx, store.Options{Path: cfg.Database.Path, BusyTimeout: cfg.Database.BusyTimeout()})
	if err != nil {
		return err
	}
	defer db.Close()
	pending, err := store.Pending(ctx, db)
	if err != nil {
		return fmt.Errorf("lecture des migrations : %w", err)
	}
	if len(pending) > 0 {
		return fmt.Errorf("base %s : %d migration(s) en attente (w3panel db migrate)", db.Path, len(pending))
	}
	report, err := store.Check(ctx, db)
	if err != nil {
		return fmt.Errorf("contrôle du schéma : %w", err)
	}
	if errs := report.Errors(); len(errs) > 0 {
		for _, d := range errs {
			log.Error("schéma de la base", "écart", d.Message)
		}
		return fmt.Errorf("base %s : schéma non conforme (%d écart(s), voir w3panel db check)", db.Path, len(errs))
	}

	// Base des clés de l'API, pour la page d'administration /admin/api-keys. Indisponible :
	// le panneau démarre quand même, la page signale l'erreur.
	var apiKeys *apikey.Store
	if apiDB, err := OpenAPIStore(ctx, cfg); err != nil {
		log.Warn("base de l'API indisponible : page des clés d'API désactivée", "erreur", err)
	} else {
		defer apiDB.Close()
		apiKeys = &apikey.Store{DB: apiDB, ExtraScopes: func(ctx context.Context) ([]string, error) { return extScopes(ctx, db, version) }}
	}

	settings := httpserver.Settings{
		Listen:            cfg.Server.Listen,
		ReadHeaderTimeout: cfg.Server.ReadHeaderTimeout(),
		RequestTimeout:    cfg.Server.RequestTimeout(),
		IdleTimeout:       cfg.Server.IdleTimeout(),
		ShutdownTimeout:   cfg.Server.ShutdownTimeout(),
		MaxHeaderBytes:    cfg.Server.MaxHeaderBytes,
		// Requêtes et tâches de fond annulées à la fin du délai d'arrêt, puis attendues pendant
		// leurs retours arrière (OPS-01, G-371 ; TimeoutStopSec de w3panel.service).
		Tasks:       lifecycle.New(),
		UndoTimeout: panelUndoTimeout,
	}
	var tlsMgr *tlsconf.Manager // rechargement immédiat du certificat du domaine (G-088)
	if cfg.Server.TLSEnabled() {
		mgr, err := tlsconf.NewManager(cfg.Server.TLS.CertFile, cfg.Server.TLS.KeyFile, log)
		if err != nil {
			return err
		}
		tlsMgr = mgr
		if f := cfg.Server.TLS.CustomDomainCertFile; f != "" {
			if err := mgr.SetExtra(f, cfg.Server.TLS.CustomDomainKeyFile); err != nil {
				// Non fatal : le panneau reste joignable par son certificat principal.
				log.Warn("TLS : certificat du domaine personnalisé ignoré", "erreur", err)
			}
		}
		settings.TLS = mgr.ServerConfig()
		go mgr.Watch(ctx, cfg.Server.TLS.ReloadInterval())
	} else {
		log.Warn("HTTP clair : réservé au développement local ou à un proxy inverse déclaré",
			"mode", cfg.Server.PlainHTTP, "proxys", cfg.Server.TrustedProxies)
	}

	engine, err := view.New(version)
	if err != nil {
		return fmt.Errorf("gabarits : %w", err)
	}
	// Menu « ZFS Snapshot » : actif si /home est sur un dataset ZFS, grisé sinon (ext4…).
	engine.ZFSAvailable = func() bool { _, ok := cloud.HomeDataset(cloud.ZFSMounts, cloud.ZFSTarget); return ok }
	if n, err := engine.CheckAll(); err != nil {
		return fmt.Errorf("gabarits : %w", err)
	} else {
		log.Debug("gabarits vérifiés", "nombre", n)
	}
	runner := NewRunner(cfg, log)
	// Services partagés avec l'API et wpanelctl (G-211, AG-61) : un seul assemblage
	// (services.Build) ; le panneau en construisait sa propre copie, qui pouvait diverger.
	// Certificats (DNS-01 automatique compris), ACME-DNS, domaine du panneau, bases,
	// sauvegarde distante, plages de Cloudflare et pare-feu liés (G-107), hébergeur.
	svc := services.Build(cfg, db, runner, appSecret, log)
	if svc.CustomDomain != nil && tlsMgr != nil {
		svc.CustomDomain.Reload = func() { _, _ = tlsMgr.Reload() }
	}
	// Limiteur de connexion et exceptions du panneau (Sécurité > Login Protection, G-397) :
	// réglages lus dans la base ; illisibles, valeurs par défaut appliquées et erreur signalée.
	loginLimiter, loginExceptions := auth.NewLimiter(), &loginprotection.Set{}
	if err := loginprotection.Load(context.Background(), db, loginLimiter, loginExceptions); err != nil {
		log.Warn("réglages de Login Protection", "erreur", err)
	}
	sessions := session.NewStore(db)
	sessions.SetSecret(appSecret) // cookies des sessions anonymes (AM-11)
	pnl := &panel.Panel{
		Tasks:           settings.Tasks,
		DB:              db,
		Sessions:        sessions,
		Accounts:        &account.Service{DB: db, Limiter: loginLimiter, Now: time.Now, Cipher: cipher, Exempt: loginExceptions.Contains},
		LoginExceptions: loginExceptions,
		View:            engine,
		Log:             log,
		// Cookies Secure en HTTPS natif et derrière un proxy (qui termine TLS) ; pas en
		// développement local en HTTP.
		Secure:              cfg.Server.PlainHTTP != config.PlainHTTPDev,
		TokenDir:            cfg.App.AutologinTokenDir,
		SetupTokenFile:      cfg.App.SetupTokenFile,
		System:              runner,
		PHPDir:              "/etc/php",
		BinDir:              "/usr/bin",
		VhostDir:            "/etc/nginx/sites-enabled",
		ResourcesDir:        cfg.App.ResourcesDir,
		HTTP3:               cfg.App.HTTP3,
		FileManagerMaxBytes: cfg.App.FileManagerMaxMB << 20,
		BasicAuth:           &panel.BasicAuthGuard{File: cfg.App.BasicAuthFile, Limiter: auth.NewLimiter()},
		VersionCheck:        &versioncheck.Checker{URL: cfg.App.VersionCheckURL},
		APIKeys:             apiKeys,
		APIListen:           cfg.API.Listen,
		Version:             version,
		APIRelay:            panel.NewAPIRelay(cfg.API.Listen, api.RelayToken(appSecret), svc.Cloudflare.Ranges, relayPeerKey(tlsMgr)),
		SiteCreateLock:      filepath.Join(filepath.Dir(db.Path), sitecreate.LockFileName),
		Instance: (&instance.Cache{Prober: instance.Prober{Config: func(ctx context.Context, key string) (string, error) {
			var v sql.NullString
			err := db.QueryRowContext(ctx, `SELECT value FROM config WHERE "key" = ?`, key).Scan(&v)
			if errors.Is(err, sql.ErrNoRows) {
				return "", nil
			}
			return v.String, err
		}}}).Get,
		Now: time.Now,
	}
	useServices(pnl, svc)
	pnl.ExtModules = extModules(db, runner, version)
	pnl.ExtFormKey = extpage.Key(appSecret)
	pnl.NewExtHost(cipher)
	if svc.RemoteBackup != nil {
		svc.RemoteBackup.Spawn = settings.Tasks.Go // sauvegarde du bouton, restauration
	}
	// Alertes externes (G-068) : envoyées par ce processus, le seul qui tourne en permanence
	// avec un accès réseau (w3paneld n'en a pas). Réveil à chaque notification ajoutée ici,
	// passage toutes les 30 s pour celles de wpanelctl, du cron et de l'API.
	hostname, _ := os.Hostname()
	pnl.Alerts = &alerts.Service{DB: db, Cipher: cipher, Mailer: &alerts.Mailer{HelloName: hostname}, Host: hostname, Now: time.Now, Log: log}
	go pnl.Alerts.Run(ctx, notify.Wakeup(), alerts.PollInterval)
	// Fin des mises à jour d'applications relevée même sans page ouverte (alerte d'un échec).
	go pnl.WatchAppOperations(ctx)
	// Sonde de disponibilité des sites (G-306) : chaque minute, « / » de chaque site demandé à
	// nginx sur 127.0.0.1:443 ; notification après 5 échecs de suite, puis au retour.
	go (&uptime.Checker{DB: db, Probe: uptime.LocalProbe, Now: time.Now, Log: log}).Run(ctx, uptime.Interval)
	if cfg.App.AdminerSocket != "" {
		pnl.Adminer = &adminer.Gateway{
			Client: &fastcgi.Client{Network: "unix", Addr: cfg.App.AdminerSocket, DialTimeout: 5 * time.Second},
			Script: cfg.App.AdminerScript,
			Log:    log,
		}
	}
	handler := web.New(web.Options{
		Log:            log,
		TLS:            cfg.Server.TLSEnabled(),
		TrustedProxies: cfg.Server.TrustedProxyPrefixes(),
		// Panneau derrière le proxy de Cloudflare (C3) : adresse du visiteur lue dans
		// CF-Connecting-IP, pour une connexion venue d'une plage de Cloudflare seulement.
		CloudflareRanges: (&sitesecurity.RangesCache{Source: svc.Cloudflare.Ranges, TTL: time.Minute}).Ranges,
		Probes:           []web.Probe{store.Probe{DB: db}},
		Register:         pnl.Register,
		Wrap:             pnl.Handler,
	})

	ln, err := httpserver.Listen(ctx, cfg.Server.Listen)
	if err != nil {
		return err
	}
	if onListen != nil {
		onListen(ln.Addr())
	}
	serveExtHost(ctx, pnl.ExtHost, log)
	serveSiteMCP(ctx, pnl, settings, log)
	return httpserver.Serve(ctx, ln, handler, settings, log)
}

// DBCheck affiche les écarts de schéma et les migrations en attente (base ouverte en
// lecture seule). Codes : 0 conforme, 1 erreur, 2 écarts ou migrations en attente.
func DBCheck(ctx context.Context, cfg *config.Config, stdout, stderr io.Writer) int {
	db, err := store.Open(ctx, store.Options{Path: cfg.Database.Path, BusyTimeout: cfg.Database.BusyTimeout(), ReadOnly: true})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer db.Close()
	if v, err := db.SQLiteVersion(ctx); err == nil {
		fmt.Fprintf(stdout, "SQLite intégré    : %s\n", v)
	}
	if m, err := db.JournalMode(ctx); err == nil {
		fmt.Fprintf(stdout, "mode de journal   : %s (jamais modifié par w3panel)\n", m)
	}
	report, err := store.Check(ctx, db)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	pending, err := store.Pending(ctx, db)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	for _, d := range report.Drifts {
		fmt.Fprintf(stdout, "[%s] %s\n", d.Severity, d.Message)
	}
	for _, m := range pending {
		fmt.Fprintf(stdout, "[migration en attente] %d %s\n", m.Version, m.Name)
	}
	if len(report.Errors()) > 0 || len(pending) > 0 {
		return 2
	}
	fmt.Fprintln(stdout, "schéma conforme")
	return 0
}

// DBMigrate applique les migrations. create autorise la création d'une base absente.
// Codes : 0 succès, 1 erreur, 2 schéma partiel (store.ErrPartialSchema).
func DBMigrate(ctx context.Context, cfg *config.Config, create bool, stdout, stderr io.Writer) int {
	db, err := store.Open(ctx, store.Options{Path: cfg.Database.Path, BusyTimeout: cfg.Database.BusyTimeout(), Create: create})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer db.Close()
	report, err := store.Migrate(ctx, db, time.Now())
	for _, a := range report {
		fmt.Fprintf(stdout, "migration %d (%s) : %s\n", a.Version, a.Name, a.Outcome)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		if errors.Is(err, store.ErrPartialSchema) {
			return 2
		}
		return 1
	}
	// Migrations nouvelles des modules activés (lot M0, G-332) ; un module désactivé attend
	// son activation.
	mods, err := (&module.Manager{DB: db}).MigrateEnabled(ctx)
	for _, a := range mods {
		fmt.Fprintf(stdout, "module %s, migration %d (%s) : appliquée\n", a.Module, a.Version, a.Name)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if len(report) == 0 && len(mods) == 0 {
		fmt.Fprintln(stdout, "base à jour")
	}
	// Jeton d'installation (AE-1) : il ne sert qu'à créer le premier compte. Un compte créé
	// autrement (wpanelctl user:add) le laissait sur le disque, et chaque mise à jour réaffichait
	// les liens de création (L344, G-289) ; il est retiré dès qu'un compte existe.
	var hasUser bool
	if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM user)`).Scan(&hasUser); err == nil && hasUser && cfg.App.SetupTokenFile != "" {
		if err := os.Remove(cfg.App.SetupTokenFile); err == nil {
			fmt.Fprintln(stdout, "jeton d'installation retiré : un compte existe déjà")
		} else if !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintf(stderr, "jeton d'installation non retiré : %v\n", err)
		}
	}
	return 0
}

// NewRunner prépare l'exécuteur de commandes système (sudo, liste fermée, simulation).
func NewRunner(cfg *config.Config, log *slog.Logger) system.Runner {
	if cfg.System.DryRun {
		log.Warn("system.dry_run : aucune commande système ne sera exécutée")
	}
	return &system.Exec{
		Sudo:         cfg.System.SudoPath,
		RootPrograms: system.RootPrograms(),
		UserPrograms: system.UserPrograms(),
		DryRun:       cfg.System.DryRun,
		Log:          log,
	}
}

// DBBackup copie la base dans dir et n'y garde que les keep copies les plus récentes
// (w3panel db backup, tâche cron quotidienne). Codes : 0 succès, 1 erreur.
// La base de l'API, si elle existe, est copiée aussi, dans dir/api (G-267, LP-AUDIT-100). Un
// échec est notifié (critique, G-267, LP-AUDIT-149 : la tâche de nuit écrit vers /dev/null) ;
// une réussite est enregistrée pour l'alerte de fraîcheur.
func DBBackup(ctx context.Context, cfg *config.Config, dir string, keep int, stdout, stderr io.Writer) int {
	db, err := store.Open(ctx, store.Options{Path: cfg.Database.Path, BusyTimeout: cfg.Database.BusyTimeout()})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer db.Close()
	now := time.Now()
	fail := func(err error) int {
		fmt.Fprintln(stderr, err)
		if _, nerr := notify.Add(ctx, db, notify.SeverityCritical, PanelDBBackupFailedSubject, err.Error(), now); nerr != nil {
			fmt.Fprintln(stderr, "notification :", nerr)
		}
		return 1
	}
	name, err := store.Backup(ctx, db, dir, keep, now)
	if err != nil {
		return fail(err)
	}
	fmt.Fprintf(stdout, "copie écrite : %s\n", name)
	if path := cfg.API.DatabasePath; path != "" {
		if _, err := os.Stat(path); err == nil {
			apiDB, err := store.Open(ctx, store.Options{Path: path, BusyTimeout: cfg.Database.BusyTimeout()})
			if err != nil {
				return fail(fmt.Errorf("base de l'API : %w", err))
			}
			defer apiDB.Close()
			name, err := store.Backup(ctx, apiDB, filepath.Join(dir, "api"), keep, now)
			if err != nil {
				return fail(fmt.Errorf("base de l'API : %w", err))
			}
			fmt.Fprintf(stdout, "copie écrite : %s\n", name)
		}
	}
	if err := taskstate.Succeeded(ctx, db, taskstate.PanelDBBackup, now); err != nil {
		fmt.Fprintln(stderr, err)
	}
	return 0
}

// PanelDBBackupFailedSubject : sujet de la notification d'un échec de la copie des bases du
// panneau et de l'API (G-267).
// panelUndoTimeout : attente des retours arrière après l'annulation des opérations encore en
// cours à la fin de server.shutdown_timeout_secs (OPS-01, G-371). Commande système en cours :
// 10 s au plus avant SIGKILL (system.Exec), puis la pile d'annulation. TimeoutStopSec de
// w3panel.service (70 s) couvre 20 s + 30 s, avec de la marge.
const panelUndoTimeout = 30 * time.Second

const PanelDBBackupFailedSubject = "Copy of the panel database failed"

// DBSnapshot : commande « w3panel db snapshot » (AM-15). Copie cohérente de la base du
// panneau et, si elle existe, de la base de l'API dans dir (noms des fichiers d'origine),
// bases ouvertes en lecture seule, sans arrêter les services. Une base absente est passée.
func DBSnapshot(ctx context.Context, cfg *config.Config, dir string, stdout, stderr io.Writer) int {
	for _, path := range []string{cfg.Database.Path, cfg.API.DatabasePath} {
		if path == "" {
			continue
		}
		db, err := store.Open(ctx, store.Options{Path: path, ReadOnly: true, BusyTimeout: cfg.Database.BusyTimeout()})
		if errors.Is(err, store.ErrMissing) {
			continue
		}
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		dest := filepath.Join(dir, filepath.Base(path))
		err = store.Snapshot(ctx, db, dest)
		db.Close()
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintf(stdout, "copie écrite : %s\n", dest)
	}
	return 0
}

// useServices donne au panneau les services de services.Build, les mêmes que ceux de l'API et
// de wpanelctl (G-211, AG-61) : certificats avec le DNS-01 automatique, ACME-DNS chiffré,
// pare-feu avec le port du panneau et les plages de Cloudflare, sauvegarde distante aux
// secrets chiffrés. Les replis du panneau (certManager, acmeDNSService, pare-feu) ne servent
// plus qu'aux tests.
func useServices(p *panel.Panel, svc *services.Services) {
	p.Host = svc.Host
	p.Databases = svc.Databases
	p.Certs = svc.Certs
	p.ACMEDNS = svc.ACMEDNS
	p.CustomDomain = svc.CustomDomain
	p.RemoteBackup = svc.RemoteBackup
	p.Cloud = svc.Cloud
	p.CloudSpecs = svc.CloudSpecs
	p.Cloudflare = svc.Cloudflare
	p.Firewall = svc.Firewall
}

// relayPeerKey : clé publique attendue de w3panel-api par le relais du panneau (même
// certificat que le panneau) ; nil en HTTP clair, et le relais n'est alors pas créé (AX-1).
func relayPeerKey(m *tlsconf.Manager) func(bool) []byte {
	if m == nil {
		return nil
	}
	return m.PublicKey
}

// serveExtHost ouvre le socket des capacités des modules externes (lot O5a). Un échec n'arrête
// pas le panneau : les modules ne peuvent alors rien créer, leurs pages restent servies.
func serveExtHost(ctx context.Context, h *host.Host, log *slog.Logger) {
	serveExtSocket(ctx, "socket des capacités des modules externes", extmodule.CapabilitiesSocket, host.Listen, h.Run, log)
	serveExtSocket(ctx, "socket des routes d'API des modules externes", extmodule.APISocket, host.ListenRelay, h.RunRelay, log)
}

func serveExtSocket(ctx context.Context, what, path string, listen func(string) (net.Listener, error), run func(context.Context, net.Listener) error, log *slog.Logger) {
	ln, err := listen(path)
	if err != nil {
		log.Warn(what+" indisponible", "erreur", err)
		return
	}
	go func() {
		if err := run(ctx, ln); err != nil {
			log.Error(what, "erreur", err)
		}
	}()
}

// serveSiteMCP ouvre le socket de l'accès MCP par le domaine des sites (G-504). Un échec n'arrête
// pas le panneau : nginx répond alors 502 à cette adresse, et rien d'autre ne change.
func serveSiteMCP(ctx context.Context, pnl *panel.Panel, settings httpserver.Settings, log *slog.Logger) {
	h := pnl.SiteMCPHandler()
	if h == nil {
		return
	}
	const what = "socket de l'accès MCP par le domaine des sites"
	uid, err := sitemcp.WebServerUID()
	if err != nil {
		log.Warn(what+" indisponible", "erreur", err)
		return
	}
	serveExtSocket(ctx, what, system.SiteMCPSocket, sitemcp.Listen, func(ctx context.Context, ln net.Listener) error {
		return sitemcp.Serve(ctx, ln, uid, web.NewSiteMCP(h, log), settings, log)
	}, log)
}

// extScopes : portées d'API des modules externes installés.
func extScopes(ctx context.Context, db *store.DB, version string) ([]string, error) {
	mfs, err := extModules(db, nil, version).Manifests(ctx)
	return routes.ExtScopes(mfs), err
}

// ExtScopes : extScopes pour la ligne de commande, qui n'a pas encore ouvert la base du panneau.
func ExtScopes(ctx context.Context, cfg *config.Config, version string) ([]string, error) {
	db, err := store.Open(ctx, store.Options{Path: cfg.Database.Path, BusyTimeout: cfg.Database.BusyTimeout(), ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer db.Close()
	return extScopes(ctx, db, version)
}

// extModules : modules externes officiels (todo_modules-officiels.md, lot O3).
func extModules(db *store.DB, run system.Runner, version string) *extmanage.Manager {
	var builtin []string
	for _, m := range module.Default.All() {
		builtin = append(builtin, m.Name())
	}
	return &extmanage.Manager{DB: db, Run: run, Now: time.Now, Version: version, Arch: runtime.GOARCH, Builtin: builtin,
		Catalog: &extmanage.Catalog{DB: db, Keys: extmodule.TrustedKeys, Now: time.Now, Builtin: builtin}}
}
