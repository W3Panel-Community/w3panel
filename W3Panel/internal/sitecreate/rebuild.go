package sitecreate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"w3panel/internal/pagecache"
	"w3panel/internal/phpfpm"
	"w3panel/internal/site"
	"w3panel/internal/system"
)

// Reconstruction d'un site après la perte du serveur (LP-AUDIT-181 ; décisions de l'utilisateur
// du 29 nov. 2026 : compte recréé sous le nom enregistré, même d'avant G-310 ; tout recréé puis
// la dernière archive restaurée). La base du panneau, remise depuis l'archive système, décrit le
// site ; rien n'existe encore sur la machine. RebuildSite refait la partie « système » de Create
// à partir de cette description, sans rien écrire en base : compte, limites, dossiers, journaux,
// logrotate, certificats (depuis la base), PHP-FPM ou porte de l'application, cache de pages,
// vhost, droits, accès de nginx et connexion du compte. Les bases SQL, tâches cron, comptes FTPS,
// protections et la restauration des fichiers sont faits par l'appelant (hostrebuild).

// ErrAccountExists : le compte Linux du site existe déjà (site déjà présent sur la machine) :
// rien n'est refait.
var ErrAccountExists = errors.New("compte du site déjà présent")

// ErrAccountMissing : reprise demandée pour un site dont le compte n'existe pas.
var ErrAccountMissing = errors.New("compte du site absent : reprise impossible")

// AccountExists : le compte Linux user existe sur la machine.
func (c *Creator) AccountExists(user string) bool { return c.systemUserExists(user) }

// RebuildSite recrée le site s sur la machine. Pas d'annulation : une étape en échec laisse le
// site partiellement recréé ; l'erreur nomme l'étape.
//
// resume faux : le compte ne doit pas exister (sinon ErrAccountExists, rien n'est changé).
// resume vrai : reprise d'une reconstruction interrompue (OPS-03, G-372, journal de
// hostrebuild) : le compte doit exister (sinon ErrAccountMissing) ; sa création est sautée et
// toutes les autres étapes sont refaites, chacune pouvant être rejouée (dossiers gardés s'ils
// existent, fichiers réécrits, journaux nginx remis à vide).
func (c *Creator) RebuildSite(ctx context.Context, s *site.Site, resume bool) error {
	exists := c.systemUserExists(s.User)
	if exists && !resume {
		return ErrAccountExists
	}
	if !exists && resume {
		return ErrAccountMissing
	}
	ops, run := c.Ops, c.Ops.Run
	u, home := s.User, "/home/"+s.User
	// Rien du site n'existe sur la machine : il est recréé directement sous les noms du compte
	// (G-358, todo_identifiant-site.md), ce qui vaut migration.
	if !s.NamesByAccount || !s.FPMByAccount {
		if _, err := ops.DB.ExecContext(ctx, `UPDATE site SET names_by_account = 1, fpm_by_account = 1 WHERE id = ?`, s.ID); err != nil {
			return fmt.Errorf("noms du site : %w", err)
		}
		s.NamesByAccount, s.FPMByAccount = true, true
	}
	exec := func(cm system.Cmd, err error) error { return runUnlessFailed(ctx, run, cm, err) }
	step := func(name string, err error) error {
		if err != nil {
			return fmt.Errorf("%s : %w", name, err)
		}
		return nil
	}
	// 1. Compte, sous le nom enregistré (exception à la règle du nom déduit, décision 2), limites.
	if !resume {
		if err := step("compte", exec(system.UserAdd(u))); err != nil {
			return err
		}
	}
	limits, err := ops.SiteLimits(ctx, s.ID)
	if err != nil {
		return step("limites", err)
	}
	if err := step("limites", ops.ApplyUserLimits(ctx, u, limits)); err != nil {
		return err
	}
	if limits.DiskMiB > 0 {
		if err := step("quota", ops.ApplyDiskQuota(ctx, u, limits.DiskMiB)); err != nil {
			return err
		}
	}
	// 2. Journaux nginx hors du dossier personnel, lien ~/logs/nginx, racine web, logrotate.
	if err := step("journaux nginx", exec(system.SiteNginxLogDirCreate(u))); err != nil {
		return err
	}
	for _, name := range system.SiteNginxLogFiles {
		if err := step("journaux nginx", exec(system.SiteNginxLogFileCreate(u, name))); err != nil {
			return err
		}
	}
	if err := step("lien des journaux", exec(system.Symlink(system.SiteNginxLogDir(u), home+"/logs/nginx", u))); err != nil {
		return err
	}
	if err := step("racine web", exec(system.Mkdir(home+"/htdocs/"+strings.Trim(s.RootDirectory, "/"), "750", "", "", u))); err != nil {
		return err
	}
	lr, err := os.ReadFile(filepath.Join(c.ResourcesDir, "etc", "logrotate", "template"))
	if err != nil {
		return step("logrotate", err)
	}
	if err := step("logrotate", system.WriteFile(ctx, run, system.File{Path: "/etc/logrotate.d/" + u, Content: system.EchoContent(strings.NewReplacer("{{user}}", u, "{{group}}", u).Replace(string(lr))),
		Mode: "644", Owner: "root", Group: "root", As: system.AsRoot})); err != nil {
		return err
	}
	// 3. Certificat du site, depuis la base (décision 3 : remis, pas réémis).
	if err := step("certificat", c.rebuildCertificate(ctx, s)); err != nil {
		return err
	}
	// 4. Spécifique au type : pool PHP-FPM et cache de pages ; porte de l'application.
	switch s.Type {
	case site.TypePHP:
		p, err := site.Repo{DB: ops.DB}.PHPSettingsOf(ctx, s.ID)
		if err != nil {
			return step("PHP-FPM", err)
		}
		if p != nil {
			l := phpfpm.Limits{MemoryLimit: p.MemoryLimit, MaxExecutionTime: p.MaxExecutionTime, MaxInputTime: p.MaxInputTime, MaxInputVars: p.MaxInputVars}
			if err := step("PHP-FPM", ops.CreatePool(ctx, s, p.PHPVersion, l)); err != nil {
				return err
			}
		}
		// Cache de pages (todo_cache-nginx.md) : contrôleur et réglages réécrits depuis la base ;
		// zone écrite avant le vhost qui s'en sert (nginx -t).
		pc := &pagecache.Service{Ops: ops, ResourcesDir: c.ResourcesDir}
		set, err := pc.Get(ctx, s.ID)
		if err != nil {
			return step("cache de pages", err)
		}
		if set != nil {
			if err := pc.WriteFiles(ctx, s, set); err != nil {
				return step("cache de pages", err)
			}
			if set.Enabled {
				if err := pc.SyncZones(ctx); err != nil {
					return step("cache de pages", err)
				}
			}
		}
	case site.TypeNodejs, site.TypePython:
		var a *site.AppSettings
		if s.Type == site.TypeNodejs {
			a, err = site.Repo{DB: ops.DB}.NodejsSettingsOf(ctx, s.ID)
		} else {
			a, err = site.Repo{DB: ops.DB}.PythonSettingsOf(ctx, s.ID)
		}
		if err != nil {
			return step("application", err)
		}
		if a != nil && a.Socket {
			if err := step("application", exec(system.Mkdir(site.AppRunDir(u), "750", "", "", u))); err != nil {
				return err
			}
			err = ops.EnableAppProxy(ctx, u)
		} else if a != nil {
			err = ops.EnableAppGate(ctx, u, *a)
		}
		if err := step("application", err); err != nil {
			return err
		}
	case site.TypeReverseProxy:
		// Cache d'un reverse proxy tenu par un module (G-483) : son vhost cite sa zone, écrite
		// avant lui.
		zone, err := pagecache.ProxyZoneOf(ctx, ops.DB, s.ID)
		if err != nil {
			return step("cache", err)
		}
		if zone != nil {
			if err := step("cache", (&pagecache.Service{Ops: ops, ResourcesDir: c.ResourcesDir}).SyncZones(ctx)); err != nil {
				return err
			}
		}
	}
	// 5. Vhost depuis la base (contrôlé par nginx -t).
	vs, err := ops.VhostSite(ctx, s)
	if err != nil {
		return step("vhost", err)
	}
	if err := step("vhost", ops.ApplyVhost(ctx, s, vs)); err != nil {
		return err
	}
	// 6. Droits, accès de nginx par ACL, connexion du compte (clés depuis la base).
	if err := step("droits", c.resetPermissions(ctx, u, home)); err != nil {
		return err
	}
	if err := step("accès de nginx", c.webAccess(ctx, s)); err != nil {
		return err
	}
	return step("connexion du compte", c.users().ApplySiteLogin(ctx, s))
}

// rebuildCertificate écrit le certificat actif du site (clé, certificat et chaîne enregistrés)
// dans /etc/nginx/ssl-certificates, comme à la création. Site sans certificat enregistré : rien.
func (c *Creator) rebuildCertificate(ctx context.Context, s *site.Site) error {
	return c.Ops.WriteCertificateFiles(ctx, s, s.FileKey())
}
