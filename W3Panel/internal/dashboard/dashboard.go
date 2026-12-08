// Package dashboard calcule les séries du tableau de bord (DashboardController::index) :
// moyennes CPU, mémoire, disque et load average par tranche de temps, lues dans les tables
// instance_* qu'alimente le démon de métriques.
package dashboard

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"time"

	"w3panel/internal/store"
)

// Plages de temps du paramètre timeRange (DashboardController::TIME_RANGE_*).
const (
	LastThirtyMinutes = 1
	LastHour          = 2
	LastThreeHours    = 3
	LastSixHours      = 4
	LastTwelveHours   = 5
)

// Périodes du load average (InstanceLoadAverage::PERIOD_*).
var loadPeriods = []int{1, 5, 15}

// Window : bornes et pas d'une plage.
type Window struct {
	Start, End time.Time
	Step       time.Duration
}

// ParseRange : valeur de timeRange ; absente ou inconnue : 30 minutes. Le PHP comparait
// avec in_array non strict : « 2abc » valait 2 ; seuls les chiffres exacts sont acceptés ici.
func ParseRange(v string) int {
	if len(v) == 1 && v[0] >= '1' && v[0] <= '5' {
		return int(v[0] - '0')
	}
	return LastThirtyMinutes
}

// NewWindow : fin arrondie aux 5 minutes les plus proches (TimeUtil::roundToNearestMinuteInterval,
// minutes seules, secondes à zéro ; 58 min passe à l'heure suivante) ; début = fin moins la plage. Le PHP
// arrondissait l'objet DateTime lui-même : le début des plages de 3, 6 et 12 heures part
// aussi de l'heure arrondie, contrairement à ce qu'indique son commentaire.
func NewWindow(timeRange int, now time.Time) Window {
	m := math.Round(float64(now.Minute())/5) * 5
	end := time.Date(now.Year(), now.Month(), now.Day(), now.Hour(), 0, 0, 0, now.Location()).Add(time.Duration(m) * time.Minute)
	steps := map[int][2]time.Duration{
		LastThirtyMinutes: {5 * time.Minute, 30 * time.Minute},
		LastHour:          {10 * time.Minute, time.Hour},
		LastThreeHours:    {30 * time.Minute, 3 * time.Hour},
		LastSixHours:      {time.Hour, 6 * time.Hour},
		LastTwelveHours:   {2 * time.Hour, 12 * time.Hour},
	}
	s, ok := steps[timeRange]
	if !ok {
		s = steps[LastThirtyMinutes]
	}
	return Window{Start: end.Add(-s[1]), End: end, Step: s[0]}
}

// points : fins de tranche de Start à End inclus ; chaque tranche couvre [t-pas, t] (BETWEEN).
func (w Window) points() []time.Time {
	var out []time.Time
	for t := w.Start; !t.After(w.End); t = t.Add(w.Step) {
		out = append(out, t)
	}
	return out
}

// Points : fins de tranche de la plage (graphiques des sites, G-068 : mêmes tranches que le
// tableau de bord).
func (w Window) Points() []time.Time { return w.points() }

// Categories : étiquettes « H:i » de l'axe X dans le fuseau de l'utilisateur.
func (w Window) Categories(loc *time.Location) []string {
	var out []string
	for _, t := range w.points() {
		out = append(out, t.In(loc).Format("15:04"))
	}
	return out
}

// Series : données d'un graphique.
type Series struct {
	CPU, Memory []int64
	Disk        map[string][]int64 // « / » et « /home »
	Load        map[int][]float64  // 1, 5, 15 minutes
}

// Load lit les moyennes de chaque tranche (une requête par point et par série, comme le PHP ;
// colonnes created_at en UTC au format de la base, comparées comme chaînes).
func Load(ctx context.Context, db *store.DB, w Window) (Series, error) {
	s := Series{Disk: map[string][]int64{}, Load: map[int][]float64{}}
	avg := func(query string, from, to time.Time, args ...any) (float64, error) {
		var v sql.NullFloat64
		args = append(args, store.FormatTime(from), store.FormatTime(to))
		if err := db.QueryRowContext(ctx, query, args...).Scan(&v); err != nil {
			return 0, err
		}
		return v.Float64, nil
	}
	for _, t := range w.points() {
		from := t.Add(-w.Step)
		cpu, err := avg(`SELECT AVG(value) FROM instance_cpu WHERE created_at BETWEEN ? AND ?`, from, t)
		if err != nil {
			return s, err
		}
		mem, err := avg(`SELECT AVG(value) FROM instance_memory WHERE created_at BETWEEN ? AND ?`, from, t)
		if err != nil {
			return s, err
		}
		// (int) de PHP : troncature vers zéro.
		s.CPU = append(s.CPU, int64(cpu))
		s.Memory = append(s.Memory, int64(mem))
		for _, disk := range []string{"/", "/home"} {
			v, err := avg(`SELECT AVG(value) FROM instance_disk_usage WHERE disk = ? AND created_at BETWEEN ? AND ?`, from, t, disk)
			if err != nil {
				return s, err
			}
			s.Disk[disk] = append(s.Disk[disk], int64(v))
		}
		for _, p := range loadPeriods {
			v, err := avg(`SELECT AVG(value) FROM instance_load_average WHERE period = ? AND created_at BETWEEN ? AND ?`, from, t, p)
			if err != nil {
				return s, err
			}
			s.Load[p] = append(s.Load[p], math.Round(v*100)/100)
		}
	}
	return s, nil
}

// GreatestLoad : plus grande valeur des trois séries (LoadAverageChart::getGreatestValue,
// maximum de l'axe Y).
func (s Series) GreatestLoad() float64 {
	g := 0.0
	for _, p := range loadPeriods {
		for _, v := range s.Load[p] {
			g = math.Max(g, v)
		}
	}
	return g
}

// Latest : dernière mesure écrite par w3paneld (minute la plus récente de la mémoire) :
// processeur et mémoire en %, disques / et /home en % occupé, charge moyenne 1, 5 et 15 min.
// Une valeur absente pour cette minute reste nil ou hors de la table.
type Latest struct {
	At     time.Time
	CPU    *int64
	Memory *int64
	Disks  map[string]int64
	Load   map[int]float64
}

// LoadLatest lit la dernière mesure ; nil si aucune mesure n'a encore été écrite.
func LoadLatest(ctx context.Context, db *store.DB) (*Latest, error) {
	var at sql.NullString
	if err := db.QueryRowContext(ctx, `SELECT MAX(created_at) || '' FROM instance_memory`).Scan(&at); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	t, err := time.Parse(time.DateTime, at.String)
	if err != nil {
		return nil, nil
	}
	out := &Latest{At: t, Disks: map[string]int64{}, Load: map[int]float64{}}
	one := func(q string, args ...any) *int64 {
		var v sql.NullInt64
		if db.QueryRowContext(ctx, q, args...).Scan(&v) == nil && v.Valid {
			return &v.Int64
		}
		return nil
	}
	out.CPU = one(`SELECT value FROM instance_cpu WHERE created_at = ? ORDER BY id DESC LIMIT 1`, at.String)
	out.Memory = one(`SELECT value FROM instance_memory WHERE created_at = ? ORDER BY id DESC LIMIT 1`, at.String)
	for _, disk := range []string{"/", "/home"} {
		if v := one(`SELECT value FROM instance_disk_usage WHERE created_at = ? AND disk = ? ORDER BY id DESC LIMIT 1`, at.String, disk); v != nil {
			out.Disks[disk] = *v
		}
	}
	for _, p := range []int{1, 5, 15} {
		var v sql.NullFloat64
		if db.QueryRowContext(ctx, `SELECT value FROM instance_load_average WHERE created_at = ? AND period = ? ORDER BY id DESC LIMIT 1`, at.String, p).Scan(&v) == nil && v.Valid {
			out.Load[p] = v.Float64
		}
	}
	return out, nil
}
