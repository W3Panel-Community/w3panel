package app

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"w3panel/internal/api"
	"w3panel/internal/api/apikey"
	"w3panel/internal/api/jobs"
	"w3panel/internal/api/routes"
	"w3panel/internal/config"
	"w3panel/internal/extmodule"
	"w3panel/internal/extmodule/host"
	"w3panel/internal/httpserver"
	"w3panel/internal/services"
	"w3panel/internal/siteusers"
	"w3panel/internal/store"
	"w3panel/internal/tlsconf"
)

// OpenAPIStore ouvre (ou crée) la base propre à l'API et applique son schéma. Contrairement
// à la base du panneau, elle appartient à l'API : sa création à la première utilisation
// est voulue.
func OpenAPIStore(ctx context.Context, cfg *config.Config) (*store.DB, error) {
	db, err := store.Open(ctx, store.Options{Path: cfg.API.DatabasePath, BusyTimeout: cfg.Database.BusyTimeout(), Create: true})
	if err != nil {
		return nil, err
	}
	for _, migrate := range []func(context.Context, *store.DB) error{apikey.Migrate, jobs.Migrate} {
		if err := migrate(ctx, db); err != nil {
			db.Close()
			return nil, fmt.Errorf("schéma de la base de l'API : %w", err)
		}
	}
	return db, nil
}

// NewAPIServer assemble le serveur de l'API et ses modules (aussi utilisé pour écrire la
// spécification OpenAPI sans démarrer le service).
func NewAPIServer(cfg *config.Config, apiDB, panelDB *store.DB, sv *services.Services, jm *jobs.Manager, version string, log *slog.Logger) *api.Server {
	s := &api.Server{
		Keys: &apikey.Store{DB: apiDB}, AuditDB: apiDB, Log: log, Version: version,
		RateLimit: cfg.API.RateLimitPerMinute, AllowedIPs: cfg.API.AllowedPrefixes(),
		TrustedProxies: cfg.Server.TrustedProxyPrefixes(), TLS: cfg.Server.TLSEnabled(),
	}
	if sv != nil {
		s.RelayToken = api.RelayToken(sv.Secret) // relais du panneau (G-173)
	}
	d := &routes.Deps{PanelDB: panelDB, APIDB: apiDB, Services: sv, Jobs: jm, Cfg: cfg, Version: version, Log: log, Now: time.Now}
	if panelDB != nil {
		d.ExtModules, d.ExtRelay = extModules(panelDB, nil, version), host.Relay{Socket: extmodule.APISocket}
	}
	routes.Register(s, d)
	return s
}

// ServeAPI démarre w3panel-api et bloque jusqu'à l'annulation de ctx. Le panneau n'en
// dépend pas ; l'API exige seulement une base du panneau à jour.
func ServeAPI(ctx context.Context, cfg *config.Config, version string, logw io.Writer) error {
	siteusers.EnablePasswordLimit() // LP-AUDIT-146
	return serveAPI(ctx, cfg, version, logw, nil)
}

// jobsStopGrace : délai laissé aux tâches en cours à l'arrêt du service, après la fin des
// requêtes HTTP ; ensuite elles sont annulées et leurs retours arrière (system.UndoTimeout au
// plus) attendus. TimeoutStopSec de l'unité : 20 s (requêtes) + ce délai + 5 min, arrondi.
const jobsStopGrace = 20 * time.Second

// serveAPI : ServeAPI avec un rappel appelé une fois le port ouvert (tests).
func serveAPI(ctx context.Context, cfg *config.Config, version string, logw io.Writer, onListen func(net.Addr)) error {
	log := NewLogger(cfg.Log, logw)
	if err := cfg.CheckAPIListen(); err != nil {
		return err
	}
	panelDB, err := store.Open(ctx, store.Options{Path: cfg.Database.Path, BusyTimeout: cfg.Database.BusyTimeout()})
	if err != nil {
		return err
	}
	defer panelDB.Close()
	if pending, err := store.Pending(ctx, panelDB); err != nil {
		return fmt.Errorf("lecture des migrations du panneau : %w", err)
	} else if len(pending) > 0 {
		return fmt.Errorf("base %s : %d migration(s) en attente (w3panel db migrate)", panelDB.Path, len(pending))
	}
	apiDB, err := OpenAPIStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer apiDB.Close()

	secretValue, err := cfg.LoadSecret()
	if err != nil {
		log.Warn("api : secret applicatif illisible, opérations sur les bases indisponibles", "erreur", err)
	}
	sv := services.Build(cfg, panelDB, NewRunner(cfg, log), secretValue, log)
	// Port ouvert avant de toucher aux tâches (AX-27) : un second « serve » lancé à la main
	// échoue ici, sans marquer INTERRUPTED les tâches de l'instance qui tourne.
	ln, err := httpserver.Listen(ctx, cfg.API.Listen)
	if err != nil {
		return err
	}
	defer ln.Close()
	// Tâches hors du contexte du signal (AX-10) : à l'arrêt, le serveur HTTP finit ses requêtes,
	// puis les tâches ont un délai pour finir avant d'être interrompues (failed/INTERRUPTED),
	// retours arrière compris (TimeoutStopSec de l'unité en tient compte).
	jm := &jobs.Manager{DB: apiDB, Log: log}
	if err := jm.Start(context.WithoutCancel(ctx)); err != nil {
		return fmt.Errorf("tâches : %w", err)
	}
	defer jm.Shutdown(jobsStopGrace)
	srv := NewAPIServer(cfg, apiDB, panelDB, sv, jm, version, log)
	// Proxy de confiance sur la boucle locale (nginx sur la machine) : tout compte de la machine
	// peut alors choisir l'adresse vue par l'API en appelant le port directement (AX-11).
	for _, p := range srv.TrustedProxies {
		if p.Contains(netip.MustParseAddr("127.0.0.1")) || p.Contains(netip.IPv6Loopback()) {
			log.Warn("api : proxy de confiance sur la boucle locale ; un compte de la machine peut choisir l'adresse vue par l'API (adresses autorisées des clés contournables en local)", "proxy", p.String())
			break
		}
	}
	settings := httpserver.Settings{
		Listen:            cfg.API.Listen,
		ReadHeaderTimeout: cfg.Server.ReadHeaderTimeout(),
		RequestTimeout:    cfg.Server.RequestTimeout(),
		IdleTimeout:       cfg.Server.IdleTimeout(),
		ShutdownTimeout:   cfg.Server.ShutdownTimeout(),
		MaxHeaderBytes:    cfg.Server.MaxHeaderBytes,
	}
	if cfg.Server.TLSEnabled() {
		mgr, err := tlsconf.NewManager(cfg.Server.TLS.CertFile, cfg.Server.TLS.KeyFile, log)
		if err != nil {
			return err
		}
		settings.TLS = mgr.ServerConfig()
		go mgr.Watch(ctx, cfg.Server.TLS.ReloadInterval())
	} else {
		log.Warn("API en HTTP clair : réservé au développement local ou à un proxy inverse déclaré", "mode", cfg.Server.PlainHTTP)
	}

	// Rétention du journal d'audit de l'API : au démarrage puis chaque jour.
	purge := func() {
		before := time.Now().AddDate(0, 0, -cfg.API.AuditRetentionDays)
		n, err := api.PurgeAudit(apiDB, before)
		if err != nil {
			log.Warn("api : purge du journal d'audit", "erreur", err)
		} else if n > 0 {
			log.Info("api : journal d'audit purgé", "lignes", n)
		}
		// Tâches terminées : même rétention que l'audit (audit AM-8).
		if n, err := jobs.PurgeFinished(apiDB, before); err != nil {
			log.Warn("api : purge des tâches", "erreur", err)
		} else if n > 0 {
			log.Info("api : tâches terminées purgées", "tâches", n)
		}
	}
	purge()
	go func() {
		t := time.NewTicker(24 * time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				purge()
			}
		}
	}()

	if onListen != nil {
		onListen(ln.Addr())
	}
	log.Info("w3panel-api : démarrage", "version", version, "écoute", ln.Addr().String(), "routes", len(srv.Routes()))
	return httpserver.Serve(ctx, ln, srv.Handler(), settings, log)
}
