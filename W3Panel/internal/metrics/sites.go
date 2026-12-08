package metrics

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"w3panel/internal/store"
)

// Mesures par site (décision G-068) : processeur et mémoire des processus de chaque compte
// Linux de site, relevés chaque minute dans /proc/<pid>/stat et /proc/<pid>/status. /proc est
// monté avec hidepid (G-308) : w3paneld les lit parce que wpanel est membre du groupe
// d'exception w3proc, sans autre droit.

// SiteTables : tables des mesures par site (migration 0008).
var SiteTables = []string{"w3panel_site_cpu", "w3panel_site_memory", "w3panel_site_disk_usage"}

// MinSiteUID : plus petit UID accepté pour un compte de site (comptes ordinaires de Debian) ;
// un site dont le compte serait un compte système n'est pas mesuré, pour ne jamais lui
// attribuer les processus de root ou des services.
const MinSiteUID = 1000

// SiteAccount : compte Linux d'un site.
type SiteAccount struct {
	SiteID int64
	User   string
	UID    uint32
}

// ProcessStat : relevé d'un processus.
type ProcessStat struct {
	PID       int
	UID       uint32 // UID réel (ligne « Uid: » de status, premier champ)
	StartTime uint64 // date de démarrage en tops depuis l'amorçage (distingue un PID réutilisé)
	Ticks     uint64 // utime + stime, en tops d'horloge (mêmes unités que /proc/stat)
	RSSBytes  uint64 // VmRSS ; zéro pour les fils du noyau et les zombies
}

// ProcessSource fournit les processus de la machine. Proc lit /proc ; les tests en
// fournissent un faux ou un faux /proc dans un dossier temporaire.
type ProcessSource interface {
	Processes() ([]ProcessStat, error)
}

// root renvoie la racine de /proc lue (Root, ou « /proc »).
func (p Proc) root() string {
	if p.Root == "" {
		return "/proc"
	}
	return p.Root
}

// Processes lit tous les processus visibles. Un processus terminé pendant la lecture, ou
// illisible, est ignoré ; seule l'absence de /proc est une erreur. Aucun lien n'est suivi :
// seuls les fichiers stat et status du dossier de chaque PID sont lus.
func (p Proc) Processes() ([]ProcessStat, error) {
	entries, err := os.ReadDir(p.root())
	if err != nil {
		return nil, err
	}
	var out []ProcessStat
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		dir := filepath.Join(p.root(), e.Name())
		statB, err := os.ReadFile(filepath.Join(dir, "stat"))
		if err != nil {
			continue
		}
		statusB, err := os.ReadFile(filepath.Join(dir, "status"))
		if err != nil {
			continue
		}
		start, ticks, err := ParseProcessStat(statB)
		if err != nil {
			continue
		}
		uid, rss, err := ParseProcessStatus(statusB)
		if err != nil {
			continue
		}
		out = append(out, ProcessStat{PID: pid, UID: uid, StartTime: start, Ticks: ticks, RSSBytes: rss})
	}
	return out, nil
}

// ParseProcessStat lit /proc/<pid>/stat : utime (champ 14), stime (15) et starttime (22).
// Le nom du programme (champ 2, entre parenthèses) peut contenir espaces et parenthèses :
// les champs sont comptés après la dernière parenthèse fermante.
func ParseProcessStat(b []byte) (startTime, ticks uint64, err error) {
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return 0, 0, errors.New("stat : nom du programme absent")
	}
	f := strings.Fields(s[i+1:])
	// f[0] est le champ 3 (état) : le champ n est f[n-3].
	if len(f) < 20 {
		return 0, 0, errors.New("stat : champs manquants")
	}
	var v [3]uint64
	for k, idx := range []int{11, 12, 19} {
		n, err := strconv.ParseUint(f[idx], 10, 64)
		if err != nil {
			return 0, 0, fmt.Errorf("stat : champ %d : %w", idx+3, err)
		}
		v[k] = n
	}
	return v[2], v[0] + v[1], nil
}

// ParseProcessStatus lit /proc/<pid>/status : UID réel (obligatoire) et VmRSS en octets
// (absent pour les fils du noyau : zéro).
func ParseProcessStatus(b []byte) (uid uint32, rssBytes uint64, err error) {
	var hasUID bool
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "Uid:":
			n, err := strconv.ParseUint(f[1], 10, 32)
			if err != nil {
				return 0, 0, fmt.Errorf("status : Uid : %w", err)
			}
			uid, hasUID = uint32(n), true
		case "VmRSS:":
			n, err := strconv.ParseUint(f[1], 10, 64)
			if err != nil {
				return 0, 0, fmt.Errorf("status : VmRSS : %w", err)
			}
			if len(f) < 3 || f[2] != "kB" {
				return 0, 0, errors.New("status : VmRSS : unité inattendue")
			}
			rssBytes = n * 1024
		}
	}
	if !hasUID {
		return 0, 0, errors.New("status : Uid absent")
	}
	return uid, rssBytes, nil
}

// SiteSample : mesures d'un site pour une minute. CPU est absent au premier relevé (aucun
// intervalle mesuré) ; Memory vaut zéro si le compte n'a aucun processus.
type SiteSample struct {
	SiteID int64
	CPU    *float64 // part du processeur de toute la machine, en %, deux décimales
	Memory int64    // octets
}

// procKey identifie un processus de façon stable : un PID réutilisé a une autre date de
// démarrage.
type procKey struct {
	pid   int
	start uint64
}

// SiteCollector relève le processeur et la mémoire par compte de site. Il garde le relevé
// précédent de chaque processus pour ne compter que le temps processeur de la minute
// écoulée.
type SiteCollector struct {
	Src   Source        // total du processeur (/proc/stat)
	Procs ProcessSource // processus (/proc/<pid>)
	Log   *slog.Logger
	// LookupUID : UID d'un compte (nil : os/user, qui lit /etc/passwd).
	LookupUID func(name string) (uint32, error)

	prevTotal uint64
	prevProcs map[procKey]uint64
	hasPrev   bool
}

// logger renvoie le journal du collecteur (journal par défaut sinon).
func (c *SiteCollector) logger() *slog.Logger {
	if c.Log == nil {
		return slog.Default()
	}
	return c.Log
}

// snapshot lit le total du processeur et les processus ; les deux ou rien.
func (c *SiteCollector) snapshot() (uint64, []ProcessStat, error) {
	t, err := c.Src.CPU()
	if err != nil {
		return 0, nil, err
	}
	procs, err := c.Procs.Processes()
	if err != nil {
		return 0, nil, err
	}
	return t.Total(), procs, nil
}

// remember garde le relevé comme point de départ de la minute suivante.
func (c *SiteCollector) remember(total uint64, procs []ProcessStat) {
	c.prevTotal = total
	c.prevProcs = make(map[procKey]uint64, len(procs))
	for _, p := range procs {
		c.prevProcs[procKey{p.PID, p.StartTime}] = p.Ticks
	}
	c.hasPrev = true
}

// Prime fait le premier relevé : la première minute est mesurée depuis ce point.
func (c *SiteCollector) Prime() {
	total, procs, err := c.snapshot()
	if err != nil {
		c.logger().Warn("processus illisibles", "erreur", err)
		return
	}
	c.remember(total, procs)
}

// Collect relève les mesures des comptes donnés. Le temps processeur d'un processus est la
// différence avec le relevé précédent ; un processus apparu depuis compte en entier (il a
// démarré pendant la minute). Le temps d'un processus terminé pendant la minute est perdu
// (L193). La part est rapportée au temps écoulé de tous les processeurs
// (différence des totaux de /proc/stat), bornée à 100 %.
func (c *SiteCollector) Collect(accounts []SiteAccount) []SiteSample {
	if len(accounts) == 0 {
		return nil
	}
	total, procs, err := c.snapshot()
	if err != nil {
		c.logger().Warn("processus illisibles", "erreur", err)
		return nil
	}
	ticks := map[uint32]uint64{}
	memory := map[uint32]uint64{}
	for _, p := range procs {
		memory[p.UID] += p.RSSBytes
		if !c.hasPrev {
			continue
		}
		before, seen := c.prevProcs[procKey{p.PID, p.StartTime}]
		switch {
		case !seen:
			ticks[p.UID] += p.Ticks
		case p.Ticks >= before:
			ticks[p.UID] += p.Ticks - before
		}
	}
	elapsed := uint64(0)
	if c.hasPrev && total > c.prevTotal {
		elapsed = total - c.prevTotal
	}
	out := make([]SiteSample, 0, len(accounts))
	for _, a := range accounts {
		s := SiteSample{SiteID: a.SiteID, Memory: clampInt64(memory[a.UID])}
		if elapsed > 0 {
			p := math.Min(100, math.Round(float64(ticks[a.UID])/float64(elapsed)*10000)/100)
			s.CPU = &p
		}
		out = append(out, s)
	}
	c.remember(total, procs)
	return out
}

// clampInt64 convertit en int64 sans débordement (colonne INTEGER de SQLite).
func clampInt64(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}

// defaultLookupUID renvoie l'UID d'un compte système (os/user, /etc/passwd).
func defaultLookupUID(name string) (uint32, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseUint(u.Uid, 10, 32)
	return uint32(n), err
}

// Accounts lit les sites et l'UID de leur compte. Un compte inconnu du système ou d'UID
// inférieur à MinSiteUID est ignoré (journalisé) : le site n'a pas de mesure ce tour-ci.
func (c *SiteCollector) Accounts(ctx context.Context, db *store.DB) ([]SiteAccount, error) {
	lookup := c.LookupUID
	if lookup == nil {
		lookup = defaultLookupUID
	}
	rows, err := db.QueryContext(ctx, `SELECT id, user FROM site ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SiteAccount
	for rows.Next() {
		var a SiteAccount
		if err := rows.Scan(&a.SiteID, &a.User); err != nil {
			return nil, err
		}
		uid, err := lookup(a.User)
		if err != nil || uid < MinSiteUID {
			c.logger().Debug("compte de site ignoré", "compte", a.User, "erreur", err)
			continue
		}
		a.UID = uid
		out = append(out, a)
	}
	return out, rows.Err()
}

// SiteTablesPresent indique si les tables des mesures par site existent (migration 0008).
func SiteTablesPresent(ctx context.Context, db *store.DB) (bool, error) {
	for _, t := range SiteTables {
		var n int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, t).Scan(&n); err != nil {
			return false, err
		}
		if n == 0 {
			return false, nil
		}
	}
	return true, nil
}
