// Package metrics relève les mesures du serveur et les écrit dans les tables instance_*
// lues par le tableau de bord (internal/dashboard) : une mesure par minute, disques « / » et
// « /home ».
//
// Règles (docs/doc_compatibilite.md, doc_decisions.md G-034) :
//   - aucun envoi vers l'extérieur : ce paquet n'ouvre aucune connexion réseau ;
//   - CPU : tout le temps non inactif (ni idle, ni iowait) est compté, sur la minute
//     écoulée, et non le seul temps « user » ;
//   - mémoire : MemTotal − MemAvailable (mémoire réellement disponible, cache récupérable
//     compris) ;
//   - created_at en UTC, comme le reste de la base ;
//   - une erreur est journalisée et la minute suivante est tentée, sans arrêter le
//     processus ; les lignes d'une minute sont écrites dans une seule transaction.
package metrics

import (
	"math"
	"time"
)

// Disks : systèmes de fichiers mesurés (instance_disk_usage.disk), ceux que lit le
// tableau de bord. Si /home n'est pas une partition séparée, les deux valeurs sont égales.
var Disks = []string{"/", "/home"}

// LoadPeriods : périodes de la charge moyenne (instance_load_average.period).
var LoadPeriods = []int{1, 5, 15}

// CPUTimes : compteurs cumulés de la ligne « cpu » de /proc/stat, en tops d'horloge.
type CPUTimes struct {
	User, Nice, System, Idle, IOWait, IRQ, SoftIRQ, Steal uint64
}

// Total : somme des compteurs. guest et guest_nice sont exclus : le noyau les compte
// déjà dans user et nice.
func (c CPUTimes) Total() uint64 {
	return c.User + c.Nice + c.System + c.Idle + c.IOWait + c.IRQ + c.SoftIRQ + c.Steal
}

// waiting renvoie le temps processeur d'inactivité (attente des entrées-sorties comprise).
func (c CPUTimes) waiting() uint64 { return c.Idle + c.IOWait }

// Memory : /proc/meminfo, en kio.
type Memory struct {
	TotalKiB, AvailableKiB uint64
}

// Load : charge moyenne sur 1, 5 et 15 minutes (/proc/loadavg).
type Load struct {
	One, Five, Fifteen float64
}

// Value renvoie la charge de la période (1, 5 ou 15).
func (l Load) Value(period int) float64 {
	switch period {
	case 1:
		return l.One
	case 5:
		return l.Five
	default:
		return l.Fifteen
	}
}

// Disk : blocs d'un système de fichiers (statfs).
type Disk struct {
	Blocks, Free uint64
}

// CPUPercent : part du temps occupé entre deux relevés, arrondie à l'entier. Faux si
// l'intervalle est vide ou si les compteurs ont reculé (redémarrage, relevé incohérent).
func CPUPercent(before, after CPUTimes) (int64, bool) {
	tb, ta := before.Total(), after.Total()
	if ta <= tb || after.waiting() < before.waiting() {
		return 0, false
	}
	total := ta - tb
	idle := after.waiting() - before.waiting()
	if idle > total {
		return 0, false
	}
	return percent(total-idle, total), true
}

// MemoryPercent : mémoire utilisée (MemTotal − MemAvailable), en pourcentage arrondi.
func MemoryPercent(m Memory) (int64, bool) {
	if m.TotalKiB == 0 || m.AvailableKiB > m.TotalKiB {
		return 0, false
	}
	return percent(m.TotalKiB-m.AvailableKiB, m.TotalKiB), true
}

// DiskPercent : blocs occupés (total − libres, réserve root comprise),
// en pourcentage arrondi.
func DiskPercent(d Disk) (int64, bool) {
	if d.Blocks == 0 || d.Free > d.Blocks {
		return 0, false
	}
	return percent(d.Blocks-d.Free, d.Blocks), true
}

// percent renvoie part/whole en pourcentage arrondi ; whole doit être non nul (vérifié
// par les appelants).
func percent(part, whole uint64) int64 {
	return int64(math.Round(float64(part) / float64(whole) * 100))
}

// Minute : début de la minute de t, en UTC (created_at des lignes).
func Minute(t time.Time) time.Time { return t.UTC().Truncate(time.Minute) }
