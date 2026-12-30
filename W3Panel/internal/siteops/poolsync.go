package siteops

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"w3panel/internal/phpfpm"
	"w3panel/internal/site"
	"w3panel/internal/sitelock"
	"w3panel/internal/system"
)

// Pools des sites remis au modèle (demande du 22 nov. 2026 : open_basedir aussi pour les sites
// existants), à chaque mise à jour (w3panel-setup, « wpanelctl php:pools:sync »). Depuis
// G-268, chaque site a son service PHP-FPM (w3panel-php-fpm@<version>-<domaine>) et ses
// limites de ressources : les pools de l'ancien emplacement (/etc/php/<v>/fpm/pool.d, chargés par
// le PHP-FPM de la distribution) sont déplacés, le PHP-FPM de la distribution rechargé avant le
// démarrage du service du site (même socket ; une seconde de coupure environ par site).

// PoolSync : résultat de SyncPools.
type PoolSync struct {
	Rewritten []string // domaines dont le pool a été réécrit
	Migrated  []string // domaines passés à leur propre service PHP-FPM (G-268)
	Missing   []string // domaines sans fichier de pool (version de PHP absente, pool retiré) : non créés
	Reloaded  []string // versions de PHP de la distribution rechargées (pools retirés)
	// Removed : pools de W3Panel sans site de cette version (« domaine (PHP X.Y) »), retirés
	// (G-202, AG-25).
	Removed []string
	// LimitErrors : limites non posées sur la tranche utilisateur d'un site (« compte : erreur »),
	// sans arrêter la suite.
	LimitErrors []string
}

// SyncPools remet chaque pool au modèle, dans son service, avec les limites du site. Un pool
// absent n'est pas créé (version de PHP désinstallée, par exemple) : il est signalé. Chaque site
// est traité sous son verrou, réglages relus dessous (ARC2-043) : la passe pouvait sinon remettre
// les réglages d'avant un changement fait au même moment, ou retirer comme orphelin le pool d'une
// version en cours d'installation. Site occupé par une autre opération : laissé tel quel, signalé
// à la fin. Toute autre erreur arrête le traitement.
func (o *Ops) SyncPools(ctx context.Context) (PoolSync, error) {
	var out PoolSync
	sites, err := o.allSites(ctx)
	if err != nil {
		return out, err
	}
	var busy []error
	for _, s := range sites {
		err := o.syncPool(ctx, s, &out)
		switch {
		case err == nil, errors.Is(err, sitelock.ErrGone): // supprimé entre-temps
		case errors.Is(err, sitelock.ErrBusy):
			busy = append(busy, fmt.Errorf("%s : %w", s.DomainName, err))
		default:
			return out, err
		}
	}
	// Pools orphelins (G-202, AG-25) : pool écrit par W3Panel pour un domaine qui n'a pas de
	// site dans cette version (site supprimé, changement de version interrompu). Seuls les pools
	// de la forme de W3Panel sont retirés (w3PanelPool) ; un pool écrit à la main reste.
	for _, v := range phpVersions(o.fpmDir()) {
		for _, p := range w3PanelPools(phpfpm.PoolDir(o.fpmDir(), v), v) {
			removed, err := o.removeOrphanPool(ctx, v, p, func(ctx context.Context) error { return o.RemovePool(ctx, p.key, v) })
			if errors.Is(err, sitelock.ErrBusy) {
				busy = append(busy, fmt.Errorf("%s (PHP %s) : %w", p.key, v, err))
				continue
			}
			if err != nil {
				return out, err
			}
			if removed {
				out.Removed = append(out.Removed, p.key+" (PHP "+v+")")
			}
		}
	}
	for _, v := range phpVersions(o.PHPRoot) {
		reload := false
		for _, p := range w3PanelPools(filepath.Join(o.PHPRoot, v, "fpm", "pool.d"), v) {
			removed, err := o.removeOrphanPool(ctx, v, p, func(ctx context.Context) error {
				return o.removeRootFile(ctx, phpfpm.LegacyPoolFile(o.PHPRoot, v, p.key))
			})
			if errors.Is(err, sitelock.ErrBusy) {
				busy = append(busy, fmt.Errorf("%s (PHP %s) : %w", p.key, v, err))
				continue
			}
			if err != nil {
				return out, err
			}
			if removed {
				out.Removed = append(out.Removed, p.key+" (PHP "+v+")")
				reload = true
			}
		}
		if reload {
			if err := o.reloadDistroFPM(ctx, v, &out); err != nil {
				return out, err
			}
		}
	}
	return out, errors.Join(busy...)
}

// syncPool : un site de SyncPools, sous son verrou : son pool (site PHP), puis les limites de sa
// tranche utilisateur (G-268) et son seuil de disque (G-301 ; quotas inactifs : rien), dont un
// échec est signalé sans arrêter la suite (tranche jamais créée sur une machine sans session, par
// exemple).
func (o *Ops) syncPool(ctx context.Context, s *site.Site, out *PoolSync) error {
	ctx, unlock, err := site.Repo{DB: o.DB}.Lock(ctx, s)
	if err != nil {
		return err
	}
	defer unlock()
	if err := o.syncPoolFile(ctx, s, out); err != nil {
		return err
	}
	sl, err := o.SiteLimits(ctx, s.ID)
	if err != nil {
		return err
	}
	if err := o.applyUserLimits(ctx, s.User, sl); err != nil {
		out.LimitErrors = append(out.LimitErrors, s.User+": "+err.Error())
	}
	if sl.DiskMiB > 0 {
		if err := o.ApplyDiskQuota(ctx, s.User, sl.DiskMiB); err != nil {
			out.LimitErrors = append(out.LimitErrors, s.User+": "+err.Error())
		}
	}
	return nil
}

// syncPoolFile : pool d'un site, verrou tenu ; site sans PHP : rien.
func (o *Ops) syncPoolFile(ctx context.Context, s *site.Site, out *PoolSync) error {
	p, err := site.Repo{DB: o.DB}.PHPSettingsOf(ctx, s.ID)
	if err != nil || p == nil {
		return err
	}
	key := s.FPMKey() // nom du pool et de son service : compte, ou domaine non migré (G-358)
	want, sl, err := o.buildPool(ctx, s, p.PHPVersion, poolLimits(*p))
	if err != nil {
		return err
	}
	content := system.EchoContent(want)
	path := o.PoolPath(p.PHPVersion, key)
	write := func() error {
		return system.WriteFile(ctx, o.Run, system.File{Path: path, Content: content, Mode: "644", Owner: "root", Group: "root", As: system.AsRoot})
	}
	legacy := phpfpm.LegacyPoolFile(o.PHPRoot, p.PHPVersion, s.DomainName)
	cur, err := os.ReadFile(path)
	_, legacyErr := os.Stat(legacy)
	switch {
	case legacyErr == nil:
		// Ancien emplacement : pool écrit à sa place, retiré de la distribution, qui relâche le
		// socket, puis service du site lancé.
		if err := o.ensurePoolDir(ctx, p.PHPVersion); err != nil {
			return err
		}
		if err := write(); err != nil {
			return err
		}
		if err := o.removeRootFile(ctx, legacy); err != nil {
			return err
		}
		if err := o.reloadDistroFPM(ctx, p.PHPVersion, out); err != nil {
			return err
		}
		if err := o.startPool(ctx, p.PHPVersion, key, sl); err != nil {
			return err
		}
		out.Migrated = append(out.Migrated, s.DomainName)
	case errors.Is(err, fs.ErrNotExist):
		out.Missing = append(out.Missing, s.DomainName)
	case err != nil:
		return err
	case !bytes.Equal(cur, content):
		if err := write(); err != nil {
			return err
		}
		if err := o.startPool(ctx, p.PHPVersion, key, sl); err != nil {
			return err
		}
		out.Rewritten = append(out.Rewritten, s.DomainName)
	default:
		// À jour : service assuré (désactivé à la main…) et limites reposées, sans rechargement.
		return o.ensurePool(ctx, p.PHPVersion, key, sl)
	}
	return nil
}

// removeRootFile retire un fichier de root.
func (o *Ops) removeRootFile(ctx context.Context, path string) error {
	c, err := system.Remove(path, false, system.AsRoot)
	if err == nil {
		_, err = o.Run.Run(ctx, c)
	}
	return err
}

// reloadDistroFPM recharge le PHP-FPM de la distribution, dont un pool a été retiré.
func (o *Ops) reloadDistroFPM(ctx context.Context, v string, out *PoolSync) error {
	c, _ := system.ServiceReload(PHPFPMUnit(v))
	if _, err := o.Run.Run(ctx, c); err != nil {
		return err
	}
	if !slices.Contains(out.Reloaded, v) {
		out.Reloaded = append(out.Reloaded, v)
	}
	return nil
}

// removeOrphanPool retire le pool p (remove) si aucun site ne l'utilise dans la version v. La
// question est posée de nouveau sous le verrou du compte (ARC2-043) : pendant un changement de
// version de PHP, le nouveau pool existe avant que la base ne le dise.
func (o *Ops) removeOrphanPool(ctx context.Context, v string, p w3PanelPoolFile, remove func(context.Context) error) (bool, error) {
	if used, err := o.poolUsed(ctx, v, p.key); err != nil || used {
		return false, err
	}
	ctx, unlock, err := sitelock.LockCtx(ctx, p.user, sitelock.Wait)
	if err != nil {
		return false, err
	}
	defer unlock()
	if used, err := o.poolUsed(ctx, v, p.key); err != nil || used {
		return false, err
	}
	if err := remove(ctx); err != nil {
		return false, err
	}
	return true, nil
}

// poolUsed : un site utilise le pool key dans la version v (site.Site.FPMKey).
func (o *Ops) poolUsed(ctx context.Context, v, key string) (bool, error) {
	var used bool
	err := o.DB.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM site s JOIN php_settings p ON p.site_id = s.id
		WHERE p.php_version = ? AND CASE WHEN s.fpm_by_account THEN s.user ELSE s.domain_name END = ?)`, v, key).Scan(&used)
	return used, err
}

// w3PanelPoolFile : pool écrit par W3Panel : son nom (compte ou domaine) et son compte.
type w3PanelPoolFile struct{ key, user string }

// w3PanelPools : pools de W3Panel du dossier dir (version v), par nom.
func w3PanelPools(dir, v string) []w3PanelPoolFile {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []w3PanelPoolFile
	for _, e := range entries {
		name := e.Name()
		key := strings.TrimSuffix(name, ".conf")
		if !e.Type().IsRegular() || !strings.HasSuffix(name, ".conf") || name == "www.conf" {
			continue
		}
		cur, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		if user, ok := w3PanelPool(cur, key, v); ok {
			out = append(out, w3PanelPoolFile{key, user})
		}
	}
	return out
}

// w3PanelPool : le fichier est un pool écrit par W3Panel pour ce domaine et cette version :
// première ligne « [domaine] », socket de W3Panel du compte de sa ligne « user »
// (phpfpm.SocketPath). Rend ce compte.
func w3PanelPool(content []byte, domain, version string) (string, bool) {
	lines := strings.Split(string(content), "\n")
	if strings.TrimSpace(lines[0]) != "["+domain+"]" {
		return "", false
	}
	var user, listen string
	for _, l := range lines[1:] {
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "user":
			if user == "" {
				user = strings.TrimSpace(v)
			}
		case "listen":
			if listen == "" {
				listen = strings.TrimSpace(v)
			}
		}
	}
	return user, user != "" && listen == phpfpm.SocketPath(user, version)
}
