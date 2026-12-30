package siteops

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"

	"w3panel/internal/rootop"
	"w3panel/internal/site"
	"w3panel/internal/sitelock"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

// Limites de ressources d'un site (G-268, LP-AUDIT-007 ; décision 4 de l'utilisateur : un
// PHP-FPM par site). Appliquées par systemd au service PHP-FPM du site (chaque version) et à sa
// tranche utilisateur (user-<uid>.slice : sessions SSH, processus détachés, services de
// l'utilisateur comme une application Node.js lancée par le site). Un site qui dépasse sa
// mémoire voit ses propres processus arrêtés par le noyau, jamais ceux des autres.
//
// Disque (lot Q2 de docs/todo_quotas-disque.md, G-301) : seuil posé par quota utilisateur sur
// le compte du site (w3panel-root quota set), 0 = illimité (défaut). Quotas de disque
// inactifs : le seuil s'enregistre, et il est posé à leur activation (ApplyDiskQuotas).

// Limits : mémoire (Mio), processeur (pour cent d'un cœur) et processus au plus ; seuil de
// disque (Mio, 0 : illimité).
type Limits struct {
	MemoryMiB, CPUPercent, Tasks int
	DiskMiB                      int
}

// DefaultSiteLimits : limites par défaut d'une installation (décision 4), tant que
// l'administrateur n'en a pas réglé d'autres dans Paramètres > Resources (G-286).
var DefaultSiteLimits = Limits{MemoryMiB: 1024, CPUPercent: 100, Tasks: 200}

// Bornes acceptées.
const (
	MinMemoryMiB = 128
	MaxMemoryMiB = 1 << 20 // 1 Tio
	MinCPU       = 10
	MaxCPU       = 6400
	MinTasks     = 32
	MaxTasks     = 100000
	MinDiskMiB   = rootop.MinDiskMiB
	MaxDiskMiB   = rootop.MaxDiskMiB
)

// ErrLimits : limites hors des bornes.
var ErrLimits = fmt.Errorf("limits out of range: memory %d to %d MiB, CPU %d to %d %%, processes %d to %d, disk 0 (unlimited) or %d to %d MiB", MinMemoryMiB, MaxMemoryMiB, MinCPU, MaxCPU, MinTasks, MaxTasks, MinDiskMiB, MaxDiskMiB)

// Valid : limites dans les bornes.
func (l Limits) Valid() bool {
	return l.MemoryMiB >= MinMemoryMiB && l.MemoryMiB <= MaxMemoryMiB && l.CPUPercent >= MinCPU && l.CPUPercent <= MaxCPU && l.Tasks >= MinTasks && l.Tasks <= MaxTasks &&
		rootop.ValidDiskMiB(l.DiskMiB)
}

// HardDiskMiB : limite dure de disque correspondant au seuil (0 : illimité).
func (l Limits) HardDiskMiB() int { return rootop.HardLimitMiB(l.DiskMiB) }

// Clés de la table config des limites par défaut (G-286, onglet Paramètres > Resources).
const (
	ConfigDefaultMemory = "site_limits_default_memory_mb"
	ConfigDefaultCPU    = "site_limits_default_cpu_percent"
	ConfigDefaultTasks  = "site_limits_default_tasks"
	ConfigDefaultDisk   = "site_limits_default_disk_mb"
)

// DefaultLimits : limites des sites qui n'en ont pas de propres ; valeur absente, illisible ou
// hors bornes : celle de DefaultSiteLimits.
func (o *Ops) DefaultLimits(ctx context.Context) (Limits, error) {
	l := DefaultSiteLimits
	rows, err := o.DB.QueryContext(ctx, `SELECT "key", value FROM config WHERE "key" IN (?, ?, ?, ?)`, ConfigDefaultMemory, ConfigDefaultCPU, ConfigDefaultTasks, ConfigDefaultDisk)
	if err != nil {
		return l, err
	}
	defer rows.Close()
	for rows.Next() {
		var k string
		var v sql.NullString
		if err := rows.Scan(&k, &v); err != nil {
			return DefaultSiteLimits, err
		}
		n, err := strconv.Atoi(v.String)
		if err != nil {
			continue
		}
		next := l
		switch k {
		case ConfigDefaultMemory:
			next.MemoryMiB = n
		case ConfigDefaultCPU:
			next.CPUPercent = n
		case ConfigDefaultTasks:
			next.Tasks = n
		case ConfigDefaultDisk:
			next.DiskMiB = n
		}
		if next.Valid() {
			l = next
		}
	}
	return l, rows.Err()
}

// SiteLimits : limites d'un site (limites par défaut sans ligne propre).
func (o *Ops) SiteLimits(ctx context.Context, siteID int64) (Limits, error) {
	var l Limits
	err := o.DB.QueryRowContext(ctx, `SELECT memory_mb, cpu_percent, tasks_max, disk_mb FROM w3panel_site_limits WHERE site_id = ?`, siteID).Scan(&l.MemoryMiB, &l.CPUPercent, &l.Tasks, &l.DiskMiB)
	if errors.Is(err, sql.ErrNoRows) {
		return o.DefaultLimits(ctx)
	}
	return l, err
}

// SetSiteLimits enregistre et applique les limites propres d'un site : pool réécrit (processus
// au plus proportionnés), puis limites posées sur son service PHP-FPM et sur sa tranche
// utilisateur ; seuil de disque posé s'il a changé.
func (o *Ops) SetSiteLimits(ctx context.Context, s *site.Site, l Limits) error {
	if !l.Valid() {
		return ErrLimits
	}
	ctx, unlock, err := site.Repo{DB: o.DB}.Lock(ctx, s) // ARC2-043
	if err != nil {
		return err
	}
	defer unlock()
	prev, err := o.SiteLimits(ctx, s.ID)
	if err != nil {
		return err
	}
	if _, err := o.DB.ExecContext(ctx, `INSERT INTO w3panel_site_limits (site_id, memory_mb, cpu_percent, tasks_max, disk_mb, updated_at) VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (site_id) DO UPDATE SET memory_mb = excluded.memory_mb, cpu_percent = excluded.cpu_percent, tasks_max = excluded.tasks_max, disk_mb = excluded.disk_mb, updated_at = excluded.updated_at`,
		s.ID, l.MemoryMiB, l.CPUPercent, l.Tasks, l.DiskMiB, store.FormatTime(o.Now())); err != nil {
		return err
	}
	return o.applySiteLimits(ctx, s, l, prev.DiskMiB)
}

// ResetSiteLimits retire les limites propres d'un site : il suit de nouveau les limites par
// défaut, appliquées aussitôt (G-286).
func (o *Ops) ResetSiteLimits(ctx context.Context, s *site.Site) (Limits, error) {
	ctx, unlock, err := site.Repo{DB: o.DB}.Lock(ctx, s) // ARC2-043
	if err != nil {
		return Limits{}, err
	}
	defer unlock()
	prev, err := o.SiteLimits(ctx, s.ID)
	if err != nil {
		return Limits{}, err
	}
	if _, err := o.DB.ExecContext(ctx, `DELETE FROM w3panel_site_limits WHERE site_id = ?`, s.ID); err != nil {
		return Limits{}, err
	}
	l, err := o.DefaultLimits(ctx)
	if err != nil {
		return l, err
	}
	return l, o.applySiteLimits(ctx, s, l, prev.DiskMiB)
}

// SetDefaultLimits enregistre les limites par défaut et les applique aussitôt aux sites qui les
// suivent (sans limites propres). Un site en échec n'arrête pas les autres : ses erreurs sont
// renvoyées ensemble ; applied : sites dont les limites ont été posées.
func (o *Ops) SetDefaultLimits(ctx context.Context, l Limits) (applied []string, err error) {
	if !l.Valid() {
		return nil, ErrLimits
	}
	prev, err := o.DefaultLimits(ctx)
	if err != nil {
		return nil, err
	}
	if err := o.DB.InTx(ctx, func(tx *sql.Tx) error {
		for k, v := range map[string]int{ConfigDefaultMemory: l.MemoryMiB, ConfigDefaultCPU: l.CPUPercent, ConfigDefaultTasks: l.Tasks, ConfigDefaultDisk: l.DiskMiB} {
			if _, err := tx.ExecContext(ctx, `INSERT INTO config ("key", value) VALUES (?, ?) ON CONFLICT("key") DO UPDATE SET value = excluded.value`, k, strconv.Itoa(v)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	sites, err := o.allSites(ctx)
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, s := range sites {
		done, err := o.applyDefaultLimits(ctx, s, l, prev.DiskMiB)
		switch {
		case errors.Is(err, sitelock.ErrGone): // supprimé entre-temps
		case err != nil:
			errs = append(errs, fmt.Errorf("%s : %w", s.DomainName, err))
		case done:
			applied = append(applied, s.DomainName)
		}
	}
	return applied, errors.Join(errs...)
}

// applyDefaultLimits pose les limites par défaut l sur un site qui les suit, sous son verrou ;
// faux s'il a des limites propres.
func (o *Ops) applyDefaultLimits(ctx context.Context, s *site.Site, l Limits, prevDisk int) (bool, error) {
	ctx, unlock, err := site.Repo{DB: o.DB}.Lock(ctx, s) // ARC2-043
	if err != nil {
		return false, err
	}
	defer unlock()
	var own bool
	if err := o.DB.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM w3panel_site_limits WHERE site_id = ?)`, s.ID).Scan(&own); err != nil || own {
		return false, err
	}
	return true, o.applySiteLimits(ctx, s, l, prevDisk)
}

// SiteLimitsRow : limites d'un site pour l'onglet Paramètres > Resources.
type SiteLimitsRow struct {
	Site   *site.Site
	Limits Limits
	Own    bool // limites propres (sinon : limites par défaut)
}

// SiteLimitsList : limites de tous les sites, par domaine.
func (o *Ops) SiteLimitsList(ctx context.Context) ([]SiteLimitsRow, error) {
	def, err := o.DefaultLimits(ctx)
	if err != nil {
		return nil, err
	}
	sites, err := o.allSites(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]SiteLimitsRow, 0, len(sites))
	for _, s := range sites {
		row := SiteLimitsRow{Site: s, Limits: def}
		err := o.DB.QueryRowContext(ctx, `SELECT memory_mb, cpu_percent, tasks_max, disk_mb FROM w3panel_site_limits WHERE site_id = ?`, s.ID).Scan(&row.Limits.MemoryMiB, &row.Limits.CPUPercent, &row.Limits.Tasks, &row.Limits.DiskMiB)
		switch {
		case err == nil:
			row.Own = true
		case !errors.Is(err, sql.ErrNoRows):
			return nil, err
		}
		out = append(out, row)
	}
	return out, nil
}

// allSites : tous les sites, par domaine.
func (o *Ops) allSites(ctx context.Context) ([]*site.Site, error) {
	rows, err := o.DB.QueryContext(ctx, `SELECT id FROM site ORDER BY domain_name`)
	if err != nil {
		return nil, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]*site.Site, 0, len(ids))
	for _, id := range ids {
		s, err := site.Repo{DB: o.DB}.ByID(ctx, id)
		if err != nil {
			return nil, err
		}
		if s != nil {
			out = append(out, s)
		}
	}
	return out, nil
}

// applySiteLimits pose des limites sur un site : pool PHP réécrit (processus au plus
// proportionnés à la mémoire), service PHP-FPM du site et tranche utilisateur ; seuil de
// disque posé s'il diffère de prevDisk (le précédent).
func (o *Ops) applySiteLimits(ctx context.Context, s *site.Site, l Limits, prevDisk int) error {
	if s.Type == site.TypePHP {
		p, err := site.Repo{DB: o.DB}.PHPSettingsOf(ctx, s.ID)
		if err != nil {
			return err
		}
		if p != nil {
			// CreatePool relit les limites du site (SiteLimits) : déjà enregistrées ou retirées.
			if err := o.CreatePool(ctx, s, p.PHPVersion, poolLimits(*p)); err != nil {
				return err
			}
		}
	}
	if err := o.applyUserLimits(ctx, s.User, l); err != nil {
		return err
	}
	if l.DiskMiB != prevDisk {
		return o.ApplyDiskQuota(ctx, s.User, l.DiskMiB)
	}
	return nil
}

// ApplyDiskQuota pose le seuil de disque du compte d'un site (0 : illimité). Quotas inactifs :
// w3panel-root ne fait rien.
func (o *Ops) ApplyDiskQuota(ctx context.Context, user string, mib int) error {
	c, err := system.QuotaSet(user, mib)
	if err != nil {
		return err
	}
	_, err = o.Run.Run(ctx, c)
	return err
}

// ApplyDiskQuotas pose le seuil de disque de chaque site limité (après l'activation des
// quotas, dont le fichier vient d'être recréé). Un site en échec n'arrête pas les autres ;
// applied : sites dont le seuil a été posé.
func (o *Ops) ApplyDiskQuotas(ctx context.Context) (applied []string, err error) {
	rows, err := o.SiteLimitsList(ctx)
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, r := range rows {
		if r.Limits.DiskMiB == 0 {
			continue
		}
		if err := o.ApplyDiskQuota(ctx, r.Site.User, r.Limits.DiskMiB); err != nil {
			errs = append(errs, fmt.Errorf("%s : %w", r.Site.DomainName, err))
			continue
		}
		applied = append(applied, r.Site.DomainName)
	}
	return applied, errors.Join(errs...)
}

// ApplyUserLimits pose les limites sur la tranche utilisateur du compte d'un site : à la création
// (LP-AUDIT-184 : un site neuf n'en avait aucune jusqu'à la mise à jour suivante), au réglage
// des limites et à la synchronisation des pools.
func (o *Ops) ApplyUserLimits(ctx context.Context, user string, l Limits) error {
	return o.applyUserLimits(ctx, user, l)
}

// ClearUserLimits retire les limites de la tranche utilisateur du compte d'un site (suppression
// du site, annulation d'une création) : un compte recréé sous le même UID n'en hérite pas.
func (o *Ops) ClearUserLimits(ctx context.Context, user string) error {
	c, err := system.AccountSiteLimitsClear(user)
	if err != nil {
		return err
	}
	_, err = o.Run.Run(ctx, c)
	return err
}

// applyUserLimits pose les limites sur la tranche utilisateur du compte du site.
func (o *Ops) applyUserLimits(ctx context.Context, user string, l Limits) error {
	c, err := system.AccountSiteLimits(user, l.MemoryMiB, l.CPUPercent, l.Tasks)
	if err != nil {
		return err
	}
	_, err = o.Run.Run(ctx, c)
	return err
}
