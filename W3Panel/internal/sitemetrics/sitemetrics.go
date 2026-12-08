// Package sitemetrics lit et entretient les mesures par site (décision G-068) : séries des
// graphiques de la page d'un site, classement des sites pour l'administrateur, mesure
// quotidienne du disque et nettoyage. Le processeur et la mémoire sont écrits chaque minute
// par w3paneld (internal/metrics) ; le disque par « w3panel metrics site-disk » (cron),
// qui lance du sous l'identité de chaque site.
package sitemetrics

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"sort"
	"time"

	"w3panel/internal/dashboard"
	"w3panel/internal/store"
)

// Clés de tri du classement.
const (
	SortCPU    = "cpu"
	SortMemory = "memory"
	SortDisk   = "disk"
)

// Octets par Mio et par Gio.
const (
	mib = 1 << 20
	gib = 1 << 30
)

// Series : données des graphiques d'un site, une valeur par tranche du tableau de bord.
type Series struct {
	CPU    []float64 // moyenne de la tranche, en % de toute la machine
	Memory []float64 // moyenne de la tranche, en Mio
	Disk   []float64 // dernière mesure connue à la fin de la tranche, en Gio (0 si aucune)
	// LastDisk : dernière mesure du disque (nil si le site n'a jamais été mesuré).
	LastDisk *Measure
}

// Measure : une mesure datée.
type Measure struct {
	At    time.Time
	Value int64
}

// round arrondit v à d décimales.
func round(v float64, d int) float64 {
	p := math.Pow(10, float64(d))
	return math.Round(v*p) / p
}

// Load lit les séries d'un site sur la plage w (mêmes tranches et mêmes bornes BETWEEN que
// le tableau de bord). Le disque, mesuré une fois par jour, garde sa dernière valeur connue.
func Load(ctx context.Context, db *store.DB, siteID int64, w dashboard.Window) (Series, error) {
	var s Series
	avg := func(query string, from, to time.Time) (float64, error) {
		var v sql.NullFloat64
		err := db.QueryRowContext(ctx, query, siteID, store.FormatTime(from), store.FormatTime(to)).Scan(&v)
		return v.Float64, err
	}
	for _, t := range w.Points() {
		from := t.Add(-w.Step)
		cpu, err := avg(`SELECT AVG(value) FROM w3panel_site_cpu WHERE site_id = ? AND created_at BETWEEN ? AND ?`, from, t)
		if err != nil {
			return s, err
		}
		mem, err := avg(`SELECT AVG(value) FROM w3panel_site_memory WHERE site_id = ? AND created_at BETWEEN ? AND ?`, from, t)
		if err != nil {
			return s, err
		}
		var disk sql.NullInt64
		err = db.QueryRowContext(ctx, `SELECT value FROM w3panel_site_disk_usage WHERE site_id = ? AND created_at <= ?
			ORDER BY created_at DESC, id DESC LIMIT 1`, siteID, store.FormatTime(t)).Scan(&disk)
		if err != nil && err != sql.ErrNoRows {
			return s, err
		}
		s.CPU = append(s.CPU, round(cpu, 2))
		s.Memory = append(s.Memory, round(mem/mib, 1))
		s.Disk = append(s.Disk, round(float64(disk.Int64)/gib, 2))
	}
	last, err := lastDisk(ctx, db, siteID)
	if err != nil {
		return s, err
	}
	s.LastDisk = last
	return s, nil
}

// LoadTotal additionne, tranche par tranche, les séries des sites siteIDs (tableau de bord
// d'un client, G-298). LastDisk : somme des dernières mesures du disque de ces sites, datée de
// la plus récente (nil si aucun n'a été mesuré). Sans site : séries à zéro.
func LoadTotal(ctx context.Context, db *store.DB, siteIDs []int64, w dashboard.Window) (Series, error) {
	n := len(w.Points())
	total := Series{CPU: make([]float64, n), Memory: make([]float64, n), Disk: make([]float64, n)}
	for _, id := range siteIDs {
		s, err := Load(ctx, db, id, w)
		if err != nil {
			return total, err
		}
		for i := range n {
			total.CPU[i] += s.CPU[i]
			total.Memory[i] += s.Memory[i]
			total.Disk[i] += s.Disk[i]
		}
		if s.LastDisk != nil {
			if total.LastDisk == nil {
				total.LastDisk = &Measure{At: s.LastDisk.At}
			}
			total.LastDisk.Value += s.LastDisk.Value
			if s.LastDisk.At.After(total.LastDisk.At) {
				total.LastDisk.At = s.LastDisk.At
			}
		}
	}
	for i := range n {
		total.CPU[i], total.Memory[i], total.Disk[i] = round(total.CPU[i], 2), round(total.Memory[i], 1), round(total.Disk[i], 2)
	}
	return total, nil
}

// lastDisk renvoie la dernière mesure du disque d'un site (nil si aucune).
func lastDisk(ctx context.Context, db *store.DB, siteID int64) (*Measure, error) {
	var at time.Time
	var v int64
	err := db.QueryRowContext(ctx, `SELECT created_at, value FROM w3panel_site_disk_usage WHERE site_id = ?
		ORDER BY created_at DESC, id DESC LIMIT 1`, siteID).Scan(&at, &v)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &Measure{At: at.UTC(), Value: v}, nil
}

// asTime convertit une date lue par une sous-requête (sans type déclaré : texte ou date
// selon le pilote) ; faux si elle est absente ou illisible.
func asTime(v any) (time.Time, bool) {
	switch x := v.(type) {
	case time.Time:
		return x.UTC(), true
	case string:
		return parseDBTime(x)
	case []byte:
		return parseDBTime(string(x))
	}
	return time.Time{}, false
}

// parseDBTime lit une date au format de la base ou au format RFC 3339.
func parseDBTime(s string) (time.Time, bool) {
	if t, err := store.ParseTime(s); err == nil {
		return t, true
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC(), true
	}
	return time.Time{}, false
}

// Usage : ligne du classement des sites.
type Usage struct {
	SiteID     int64
	DomainName string
	User       string
	CPU        float64 // moyenne sur la plage, en %
	CPUMax     float64 // pointe d'une minute sur la plage, en %
	Memory     int64   // moyenne sur la plage, en octets
	Disk       int64   // dernière mesure, en octets (0 si aucune)
	DiskAt     *time.Time
}

// Ranking classe tous les sites selon sortBy (cpu par défaut, memory ou disk), du plus
// gourmand au moins gourmand ; à égalité, par nom de domaine.
func Ranking(ctx context.Context, db *store.DB, from, to time.Time, sortBy string) ([]Usage, error) {
	f, t := store.FormatTime(from), store.FormatTime(to)
	rows, err := db.QueryContext(ctx, `SELECT s.id, s.domain_name, s.user,
		(SELECT AVG(value) FROM w3panel_site_cpu c WHERE c.site_id = s.id AND c.created_at BETWEEN ? AND ?),
		(SELECT MAX(value) FROM w3panel_site_cpu c WHERE c.site_id = s.id AND c.created_at BETWEEN ? AND ?),
		(SELECT AVG(value) FROM w3panel_site_memory m WHERE m.site_id = s.id AND m.created_at BETWEEN ? AND ?),
		(SELECT value FROM w3panel_site_disk_usage d WHERE d.site_id = s.id ORDER BY created_at DESC, id DESC LIMIT 1),
		(SELECT created_at FROM w3panel_site_disk_usage d WHERE d.site_id = s.id ORDER BY created_at DESC, id DESC LIMIT 1)
		FROM site s`, f, t, f, t, f, t)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Usage
	for rows.Next() {
		var u Usage
		var cpu, cpuMax, mem sql.NullFloat64
		var disk sql.NullInt64
		var diskAt any
		if err := rows.Scan(&u.SiteID, &u.DomainName, &u.User, &cpu, &cpuMax, &mem, &disk, &diskAt); err != nil {
			return nil, err
		}
		u.CPU, u.CPUMax, u.Memory, u.Disk = round(cpu.Float64, 2), round(cpuMax.Float64, 2), int64(mem.Float64), disk.Int64
		if at, ok := asTime(diskAt); ok {
			u.DiskAt = &at
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	key := func(u Usage) float64 {
		switch sortBy {
		case SortMemory:
			return float64(u.Memory)
		case SortDisk:
			return float64(u.Disk)
		}
		return u.CPU
	}
	sort.SliceStable(out, func(i, j int) bool {
		if a, b := key(out[i]), key(out[j]); a != b {
			return a > b
		}
		return out[i].DomainName < out[j].DomainName
	})
	return out, nil
}

// ParseSort : clé de tri du paramètre « sort » (cpu si absente ou inconnue).
func ParseSort(v string) string {
	switch v {
	case SortMemory, SortDisk:
		return v
	}
	return SortCPU
}

// Clean supprime les mesures antérieures à before, comme monitoring:data:clean pour les
// tables instance_*. La dernière mesure du disque de chaque site est gardée quel que soit
// son âge : elle n'est prise qu'une fois par jour et la page du site l'affiche.
// Effacement par lots (PERF-03) : une ligne par site et par minute, soit 720 000 lignes par
// jour et par table pour 500 sites ; d'un seul bloc, la purge tenait le verrou d'écriture
// plus de 15 s et faisait échouer les écritures des autres processus.
func Clean(ctx context.Context, db *store.DB, before time.Time) error {
	limit := store.FormatTime(before)
	for _, t := range [][2]string{
		{"w3panel_site_cpu", `created_at < ?`},
		{"w3panel_site_memory", `created_at < ?`},
		{"w3panel_site_disk_usage", `created_at < ?
			AND id NOT IN (SELECT MAX(id) FROM w3panel_site_disk_usage GROUP BY site_id)`},
	} {
		if _, err := db.DeleteInBatches(ctx, t[0], t[1], limit); err != nil {
			return err
		}
	}
	return nil
}

// HumanBytes affiche une taille en unités binaires (« 512 KB », « 1.5 MB », « 1.50 GB »),
// comme les autres tailles du panneau.
func HumanBytes(n int64) string {
	switch {
	case n >= gib:
		return fmt.Sprintf("%.2f GB", float64(n)/gib)
	case n >= mib:
		return fmt.Sprintf("%.1f MB", float64(n)/mib)
	case n >= 1024:
		return fmt.Sprintf("%d KB", n/1024)
	}
	return fmt.Sprintf("%d B", n)
}
