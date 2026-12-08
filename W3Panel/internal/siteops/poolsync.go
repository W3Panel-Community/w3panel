package siteops

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"w3panel/internal/phpfpm"
	"w3panel/internal/site"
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
// absent n'est pas créé (version de PHP désinstallée, par exemple) : il est signalé. Erreur : le
// traitement s'arrête.
func (o *Ops) SyncPools(ctx context.Context) (PoolSync, error) {
	var out PoolSync
	rows, err := o.DB.QueryContext(ctx, `SELECT s.id, s.domain_name, s.user, s.fpm_by_account, p.php_version, p.memory_limit, p.max_execution_time, p.max_input_time, p.max_input_vars
		FROM site s JOIN php_settings p ON p.site_id = s.id ORDER BY s.domain_name`)
	if err != nil {
		return out, err
	}
	type pool struct {
		id                    int64
		domain, user, version string
		byAccount             bool // pool nommé par le compte (G-358)
		limits                phpfpm.Limits
	}
	var pools []pool
	for rows.Next() {
		var p pool
		if err := rows.Scan(&p.id, &p.domain, &p.user, &p.byAccount, &p.version, &p.limits.MemoryLimit, &p.limits.MaxExecutionTime, &p.limits.MaxInputTime, &p.limits.MaxInputVars); err != nil {
			rows.Close()
			return out, err
		}
		pools = append(pools, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return out, err
	}
	reloadDistro := func(v string) error {
		c, _ := system.ServiceReload(PHPFPMUnit(v))
		if _, err := o.Run.Run(ctx, c); err != nil {
			return err
		}
		if !slices.Contains(out.Reloaded, v) {
			out.Reloaded = append(out.Reloaded, v)
		}
		return nil
	}
	for _, p := range pools {
		st := &site.Site{ID: p.id, DomainName: p.domain, User: p.user, FPMByAccount: p.byAccount}
		key := st.FPMKey() // nom du pool et de son service : compte, ou domaine non migré (G-358)
		want, sl, err := o.buildPool(ctx, st, p.version, p.limits)
		if err != nil {
			return out, err
		}
		content := system.EchoContent(want)
		path := o.PoolPath(p.version, key)
		legacy := phpfpm.LegacyPoolFile(o.PHPRoot, p.version, p.domain)
		cur, err := os.ReadFile(path)
		_, legacyErr := os.Stat(legacy)
		switch {
		case legacyErr == nil:
			// Ancien emplacement : pool écrit à sa place, retiré de la distribution, qui relâche le
			// socket, puis service du site lancé.
			if err := o.ensurePoolDir(ctx, p.version); err != nil {
				return out, err
			}
			if err := system.WriteFile(ctx, o.Run, system.File{Path: path, Content: content, Mode: "644", Owner: "root", Group: "root", As: system.AsRoot}); err != nil {
				return out, err
			}
			c, err := system.Remove(legacy, false, system.AsRoot)
			if err == nil {
				_, err = o.Run.Run(ctx, c)
			}
			if err != nil {
				return out, err
			}
			if err := reloadDistro(p.version); err != nil {
				return out, err
			}
			if err := o.startPool(ctx, p.version, key, sl); err != nil {
				return out, err
			}
			out.Migrated = append(out.Migrated, p.domain)
		case errors.Is(err, fs.ErrNotExist):
			out.Missing = append(out.Missing, p.domain)
			continue
		case err != nil:
			return out, err
		case !bytes.Equal(cur, content):
			if err := system.WriteFile(ctx, o.Run, system.File{Path: path, Content: content, Mode: "644", Owner: "root", Group: "root", As: system.AsRoot}); err != nil {
				return out, err
			}
			if err := o.startPool(ctx, p.version, key, sl); err != nil {
				return out, err
			}
			out.Rewritten = append(out.Rewritten, p.domain)
		default:
			// À jour : service assuré (désactivé à la main…) et limites reposées, sans rechargement.
			if err := o.ensurePool(ctx, p.version, key, sl); err != nil {
				return out, err
			}
		}
	}
	// Pools orphelins (G-202, AG-25) : pool écrit par W3Panel pour un domaine qui n'a pas de
	// site dans cette version (site supprimé, changement de version interrompu). Seuls les pools
	// de la forme de W3Panel sont retirés (w3PanelPool) ; un pool écrit à la main reste.
	wanted := map[string]bool{}
	for _, p := range pools {
		wanted[p.version+"/"+(&site.Site{DomainName: p.domain, User: p.user, FPMByAccount: p.byAccount}).FPMKey()] = true
	}
	for _, v := range phpVersions(o.fpmDir()) {
		for _, domain := range orphanPools(phpfpm.PoolDir(o.fpmDir(), v), v, wanted) {
			if err := o.RemovePool(ctx, domain, v); err != nil {
				return out, err
			}
			out.Removed = append(out.Removed, domain+" (PHP "+v+")")
		}
	}
	for _, v := range phpVersions(o.PHPRoot) {
		dir := filepath.Join(o.PHPRoot, v, "fpm", "pool.d")
		removed := false
		for _, domain := range orphanPools(dir, v, wanted) {
			c, err := system.Remove(phpfpm.LegacyPoolFile(o.PHPRoot, v, domain), false, system.AsRoot)
			if err == nil {
				_, err = o.Run.Run(ctx, c)
			}
			if err != nil {
				return out, err
			}
			out.Removed = append(out.Removed, domain+" (PHP "+v+")")
			removed = true
		}
		if removed {
			if err := reloadDistro(v); err != nil {
				return out, err
			}
		}
	}
	// Limites des tranches utilisateur de tous les sites (G-268) : un échec est signalé, sans
	// arrêter la suite (tranche jamais créée sur une machine sans session, par exemple).
	users, err := queryColumn(ctx, o.DB, `SELECT user FROM site ORDER BY user`)
	if err != nil {
		return out, err
	}
	for _, u := range users {
		var id int64
		if err := o.DB.QueryRowContext(ctx, `SELECT id FROM site WHERE user = ?`, u).Scan(&id); err != nil {
			return out, err
		}
		sl, err := o.SiteLimits(ctx, id)
		if err != nil {
			return out, err
		}
		if err := o.applyUserLimits(ctx, u, sl); err != nil {
			out.LimitErrors = append(out.LimitErrors, u+": "+err.Error())
		}
		// Seuil de disque remis en état (G-301 ; quotas inactifs : rien).
		if sl.DiskMiB > 0 {
			if err := o.ApplyDiskQuota(ctx, u, sl.DiskMiB); err != nil {
				out.LimitErrors = append(out.LimitErrors, u+": "+err.Error())
			}
		}
	}
	return out, nil
}

// orphanPools : domaines des pools de W3Panel du dossier dir (version v) qui n'ont plus de
// site dans cette version.
func orphanPools(dir, v string, wanted map[string]bool) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		name := e.Name()
		domain := strings.TrimSuffix(name, ".conf")
		if !e.Type().IsRegular() || !strings.HasSuffix(name, ".conf") || name == "www.conf" || wanted[v+"/"+domain] {
			continue
		}
		cur, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || !w3PanelPool(cur, domain, v) {
			continue
		}
		out = append(out, domain)
	}
	sort.Strings(out)
	return out
}

// w3PanelPool : le fichier est un pool écrit par W3Panel pour ce domaine et cette version :
// première ligne « [domaine] », socket de W3Panel du compte de sa ligne « user »
// (phpfpm.SocketPath).
func w3PanelPool(content []byte, domain, version string) bool {
	lines := strings.Split(string(content), "\n")
	if strings.TrimSpace(lines[0]) != "["+domain+"]" {
		return false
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
	return user != "" && listen == phpfpm.SocketPath(user, version)
}
