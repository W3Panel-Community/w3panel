// Package services assemble les cas d'usage de W3Panel partagés par la CLI (wpanelctl) et
// l'API REST (w3panel-api) : une seule construction, donc les mêmes effets par les deux
// chemins (decisions.md G-037).
package services

import (
	"context"
	"log/slog"
	"net"
	"path/filepath"
	"strconv"
	"time"
	"w3panel/internal/acmedns"

	"w3panel/internal/backup"
	"w3panel/internal/certs"
	"w3panel/internal/cloud"
	"w3panel/internal/config"
	"w3panel/internal/cronjobs"
	"w3panel/internal/customdomain"
	"w3panel/internal/databases"
	"w3panel/internal/firewall"
	"w3panel/internal/hostadmin"
	"w3panel/internal/pagecache"
	"w3panel/internal/remotebackup"
	"w3panel/internal/secret"
	"w3panel/internal/site"
	"w3panel/internal/sitecreate"
	"w3panel/internal/siteops"
	"w3panel/internal/sitesecurity"
	"w3panel/internal/sitestaging"
	"w3panel/internal/siteusers"
	"w3panel/internal/store"
	"w3panel/internal/system"
	"w3panel/internal/waf"
)

// Services : cas d'usage prêts à l'emploi.
type Services struct {
	DB     *store.DB
	Run    system.Runner
	Secret []byte
	// Databases : nil si le secret applicatif est illisible.
	Databases    *databases.Service
	Ops          *siteops.Ops
	Sites        *sitecreate.Creator
	Certs        *certs.Manager
	ACMEDNS      *acmedns.Service
	CustomDomain *customdomain.Service
	Backup       *backup.Databases
	RemoteBackup *remotebackup.Service
	Cloudflare   *sitesecurity.Cloudflare
	// Firewall : pare-feu UFW, resynchronisé quand les plages de Cloudflare changent (G-107).
	Firewall *firewall.Service
	Host     *hostadmin.Service
	Dumps    *backup.Dumps
	// PageCache : cache de pages de nginx des sites WordPress et Generic.
	PageCache *pagecache.Service
	// SiteUsers : comptes SSH, SFTP et FTP des sites (API /sites/{site}/accounts).
	SiteUsers *siteusers.Service
	// CronJobs : tâches cron des sites (API /sites/{site}/cron-jobs).
	CronJobs *cronjobs.Service
	// SiteSecurity : authentification HTTP, limite des tentatives de connexion et « Cloudflare
	// seulement » d'un site ; WAF : son pare-feu applicatif (API /sites/{site}/security).
	SiteSecurity *sitesecurity.Service
	WAF          *waf.Service
	Cloud        *cloud.Service
	CloudSpecs   []*cloud.Spec
	// AliasCerts : mise à jour du certificat d'un site après un changement de ses domaines
	// associés (G-346, G-347) : certs.Manager.AliasesChanged en arrière-plan (API) ; remplacé par
	// les tests, qui ne doivent jamais joindre Let's Encrypt.
	AliasCerts func(context.Context, *site.Site)
}

// Build construit les services sur la base db avec l'exécuteur run. secretValue peut être
// vide : seuls les cas d'usage qui déchiffrent en ont besoin.
func Build(cfg *config.Config, db *store.DB, run system.Runner, secretValue []byte, log *slog.Logger) *Services {
	s := &Services{DB: db, Run: run, Secret: secretValue}
	var cipher *secret.Cipher // nil : secret applicatif illisible
	if c, err := secret.New(secretValue); err == nil {
		cipher = c
		s.Databases = &databases.Service{DB: db, Cipher: c, Now: time.Now}
	}
	s.Ops = &siteops.Ops{DB: db, Run: run, VhostDir: "/etc/nginx/sites-enabled", PHPRoot: "/etc/php", Now: time.Now, Cipher: cipher}
	s.SiteUsers = &siteusers.Service{DB: db, Run: run, Now: time.Now}
	s.CronJobs = &cronjobs.Service{DB: db, Run: run, Now: time.Now}
	s.Sites = &sitecreate.Creator{Ops: s.Ops, ResourcesDir: cfg.App.ResourcesDir, BinDir: "/usr/bin", HTTP3: cfg.App.HTTP3,
		LockFile: filepath.Join(filepath.Dir(db.Path), sitecreate.LockFileName)} // à côté de la base ouverte, commune aux trois entrées
	s.Certs = &certs.Manager{DB: db, Run: run, Now: time.Now, Cipher: cipher,
		NewIssuer: certs.Directories(cfg.App.ACMEDirectoryURL, cfg.App.ACMEStagingDirectoryURL)}
	if c, err := secret.New(secretValue); err == nil {
		s.ACMEDNS = acmedns.NewService(db, c) // DNS-01 automatique (G-191) : renouvellement par la CLI, API
		s.Certs.AutoDNS = s.ACMEDNS
		s.Ops.OnDelete = append(s.Ops.OnDelete, s.ACMEDNS.SiteDeleted) // G-202
	}
	if cfg.Server.TLSEnabled() && cfg.Server.TLS.CustomDomainCertFile != "" {
		s.CustomDomain = &customdomain.Service{DB: db, Run: run, Now: time.Now, CertFile: cfg.Server.TLS.CustomDomainCertFile,
			KeyFile: cfg.Server.TLS.CustomDomainKeyFile, Certs: s.Certs, PanelPort: ListenPort(cfg.Server.Listen)}
	}
	s.Backup = &backup.Databases{DB: db, Databases: s.Databases, Run: run, Now: time.Now, Log: log}
	s.RemoteBackup = RemoteBackup(cfg, db, run, s.Backup, log)
	s.Cloudflare = &sitesecurity.Cloudflare{Run: run}
	s.SiteSecurity = &sitesecurity.Service{Ops: s.Ops, Now: time.Now, Cloudflare: s.Cloudflare}
	s.WAF = &waf.Service{DB: db, Run: run, Ops: s.Ops, Now: time.Now}
	// Filtrage du pare-feu réseau sur les plages de Cloudflare (G-107) : cloudflare:update:ips
	// (cron) et la route de l'API remettent UFW sur les nouvelles plages.
	s.Firewall = &firewall.Service{DB: db, Run: run, Now: time.Now, PanelPort: ListenPort(cfg.Server.Listen), CloudflareRanges: s.Cloudflare.Ranges}
	s.Cloudflare.AfterUpdate = s.Firewall.SyncCloudflare
	s.Host = &hostadmin.Service{Run: run, PHPDir: "/etc/php", PostgreSQLDir: "/etc/postgresql", BasicAuthFile: cfg.App.BasicAuthFile}
	s.Dumps = &backup.Dumps{DB: db, Databases: s.Databases, Run: run}
	// Cache de pages de nginx (todo_cache-nginx.md) : zone retirée avec le site.
	s.PageCache = &pagecache.Service{Ops: s.Ops, ResourcesDir: cfg.App.ResourcesDir}
	s.Ops.OnDelete = append(s.Ops.OnDelete, s.PageCache.SiteDeleted, sitestaging.SiteDeleted(db)) // note d'un Staging (G-451)
	s.Cloud = &cloud.Service{DB: db, Now: time.Now, Log: log, Run: run, Cipher: cipher}
	s.CloudSpecs = cloud.Specs(time.Now)
	s.AliasCerts = func(ctx context.Context, st *site.Site) {
		go func() {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Minute)
			defer cancel()
			if _, err := s.Certs.AliasesChanged(ctx, st); err != nil && log != nil {
				log.Warn("certificat après un changement de domaines", "site", st.DomainName, "erreur", err)
			}
		}()
	}
	return s
}

// RemoteBackup : sauvegarde distante partagée par le panneau, la CLI et l'API (même verrou,
// à côté de la base du panneau).
func RemoteBackup(cfg *config.Config, db *store.DB, run system.Runner, dbs *backup.Databases, log *slog.Logger) *remotebackup.Service {
	dumps := &backup.Dumps{DB: db, Databases: dbs.Databases, Run: run}
	var cipher *secret.Cipher // secrets chiffrés en base (G-205), comme les mots de passe SQL
	if dbs.Databases != nil {
		cipher = dbs.Databases.Cipher
	}
	return &remotebackup.Service{DB: db, System: run, Now: time.Now, Log: log, DBBackup: dbs.BackupAll, SiteDBBackup: dbs.BackupSite, Cipher: cipher,
		LockFile: filepath.Join(filepath.Dir(cfg.Database.Path), "remote-backup.lock"),
		// Restauration (G-067) : bases rechargées par les scripts d'import, sous l'identité du site.
		ImportDump: func(ctx context.Context, database string, serverID int64, siteUser, file string) error {
			return dumps.Import(ctx, &backup.Target{Database: database, ServerID: serverID, SiteUser: siteUser}, file)
		},
		// Copie de sûreté avant la restauration (OPS-04, G-374), par les scripts d'export.
		ExportDump: func(ctx context.Context, database string, serverID int64, siteUser, file string) error {
			return dumps.Export(ctx, &backup.Target{Database: database, ServerID: serverID, SiteUser: siteUser}, file)
		}}
}

// ListenPort : port d'une adresse d'écoute « hôte:port » (0 si illisible : port par défaut).
func ListenPort(listen string) int {
	_, p, err := net.SplitHostPort(listen)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(p)
	return n
}
