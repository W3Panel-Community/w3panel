// Package monitor : seuils du serveur et état des services (G-267, LP-AUDIT-014, 015).
//
// Le tableau de bord montrait le disque, la mémoire et la charge, mais rien n'alertait : un
// disque plein ou nginx arrêté ne se voyait qu'en ouvrant le panneau, ou par les clients.
// « wpanelctl monitor:check », lancée toutes les 5 minutes, crée une notification (envoyée par
// les alertes externes si elles sont réglées) :
//   - disque ou inodes de « / » et de « /home » à 90 % ou plus (avertissement), 95 % ou plus
//     (critique) ;
//   - mémoire disponible sous 5 % (avertissement), mémoire d'échange comprise ;
//   - service attendu arrêté ou en échec (critique) : nginx, PHP-FPM de chaque version
//     installée et de chaque site (G-268), MariaDB, ProFTPD, sshd, quand ils sont installés.
//
// Une notification non lue de même sujet n'est pas répétée (notify.Add) ; le sujet nomme le
// point surveillé et le niveau, pour qu'un passage d'avertissement à critique se voie.
//
// Lot 4 de l'audit du 29 nov. 2026 :
//   - LP-AUDIT-188 : services du panneau (w3panel, w3paneld, API et ACME-DNS s'ils sont
//     activés), cron et ClamAV surveillés quand ils sont activés (Varnish retiré avec le cache
//     de pages par nginx, todo_cache-nginx.md) ;
//   - LP-AUDIT-203 : sshd lancé par ssh.socket (Ubuntu 24.04 et plus) jugé sain ;
//   - LP-AUDIT-204 : mémoire vive disponible sans l'échange (l'échange retardait l'alerte
//     jusqu'après l'épuisement de la mémoire) ; charge sur 15 minutes au-delà de 2 par cœur ;
//     processus tués par manque de mémoire (compteur oom_kill) ; partitions de /var et de /opt
//     (bases MariaDB, journaux, base du panneau) quand elles sont à part.
package monitor

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"w3panel/internal/notify"
	"w3panel/internal/store"
)

// Seuils.
const (
	DiskWarning    = 90
	DiskCritical   = 95
	MemoryMinFree  = 5
	maxReportUnits = 1000
)

// Paths : systèmes de fichiers surveillés ; une partition déjà vue n'est comptée qu'une fois.
var Paths = []string{"/", "/home", "/var", "/opt"}

// FixedUnits : services surveillés s'ils sont installés (« ssh » sur Debian et Ubuntu).
var FixedUnits = []string{"nginx", "mariadb", "proftpd", "ssh"}

// EnabledUnits : services surveillés seulement s'ils sont activés (LP-AUDIT-188). « w3panel »
// est le seul processus qui envoie les alertes : s'il s'arrête, monitor:check le signale et
// envoie lui-même les alertes en attente (wpanelctl).
var EnabledUnits = []string{"w3panel", "w3paneld", "w3panel-api", "w3panel-acmedns", "cron", "w3panel-clamd", "w3panel-clamav-relay"}

// PanelUnit : service du panneau (émetteur des alertes).
const PanelUnit = "w3panel"

// LoadPerCPU : charge sur 15 minutes au-delà de laquelle une alerte est créée, par cœur.
const LoadPerCPU = 2

// oomKey : dernier compteur oom_kill vu (table config).
const oomKey = "monitor_oom_kill_last"

// Usage : occupation d'un système de fichiers, en blocs et en inodes.
type Usage struct {
	Blocks, BlocksFree, Inodes, InodesFree uint64
}

// Memory : mémoire et mémoire d'échange, en Kio (/proc/meminfo).
type Memory struct {
	TotalKiB, AvailableKiB, SwapTotalKiB, SwapFreeKiB uint64
}

// Checker : relevés et services du serveur (fonctions remplaçables dans les tests).
type Checker struct {
	DB  *store.DB
	Now func() time.Time
	// Statfs, Meminfo, UnitState, PHPVersions : lecteurs (statfs, /proc/meminfo, systemctl
	// show, /etc/php/*/fpm) si nil.
	Statfs      func(path string) (Usage, error)
	Meminfo     func() (Memory, error)
	UnitState   func(unit string) (load, active string, err error)
	PHPVersions func() []string
	// UnitEnabled, SocketActive, LoadAvg, OOMKills, CPUs : systemctl is-enabled, systemctl
	// is-active <nom>.socket, /proc/loadavg (15 min), /proc/vmstat (oom_kill), runtime.NumCPU
	// si nil.
	UnitEnabled  func(unit string) bool
	SocketActive func(name string) bool
	LoadAvg      func() (float64, error)
	OOMKills     func() (uint64, error)
	CPUs         func() int
}

// Finding : point en alerte rendu par Check.
type Finding struct {
	Severity int
	Subject  string
	Message  string
	// Key : identité du problème quand le sujet change avec son niveau (disque « low » puis
	// « critical ») ; vide : le sujet.
	Key string
	// Event : fait ponctuel (processus tués depuis le passage précédent), notifié comme un
	// événement ; les autres points sont des états, ouverts puis fermés par notify.Sync.
	Event bool
}

// Source et fermeture des problèmes de Check (G-411) : un problème absent deux passages de
// suite (10 minutes) est fermé par « Resolved » ; un service qui redémarre en boucle n'envoie
// pas un message à chaque passage.
const (
	ConditionSource = "monitor"
	CloseAfter      = 2
)

func (c *Checker) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// Check relève tout, notifie les points en alerte (états par notify.Sync : à l'apparition,
// en rappel, puis « Resolved » ; faits ponctuels par notify.Add) et rend la liste.
func (c *Checker) Check(ctx context.Context) ([]Finding, error) {
	var out []Finding
	statfs := c.Statfs
	if statfs == nil {
		statfs = Statfs
	}
	seen := map[string]bool{}
	for _, p := range Paths {
		u, err := statfs(p)
		if err != nil {
			continue
		}
		key := fmt.Sprintf("%d/%d", u.Blocks, u.Inodes) // /home sans partition à part : déjà vu
		if seen[key] && p != "/" {
			continue
		}
		seen[key] = true
		if f, ok := level("Disk space", p, used(u.Blocks, u.BlocksFree)); ok {
			out = append(out, f)
		}
		if u.Inodes > 0 {
			if f, ok := level("Inodes", p, used(u.Inodes, u.InodesFree)); ok {
				out = append(out, f)
			}
		}
	}
	meminfo := c.Meminfo
	if meminfo == nil {
		meminfo = Meminfo
	}
	if m, err := meminfo(); err == nil && m.TotalKiB > 0 {
		// Mémoire vive seule (LP-AUDIT-204) : avec l'échange compté, l'alerte venait après
		// l'épuisement de la mémoire vive, quand le noyau tue déjà des processus.
		if pct := m.AvailableKiB * 100 / m.TotalKiB; pct < MemoryMinFree {
			out = append(out, Finding{Severity: notify.SeverityWarning, Subject: "Memory almost full",
				Message: fmt.Sprintf("Only %d%% of the memory is available: %d MiB of %d MiB (swap: %d MiB free of %d MiB).", pct, m.AvailableKiB/1024, m.TotalKiB/1024, m.SwapFreeKiB/1024, m.SwapTotalKiB/1024)})
		}
	}
	out = append(out, c.loadAndOOM(ctx)...)
	state := c.UnitState
	if state == nil {
		state = UnitState
	}
	versions := c.PHPVersions
	if versions == nil {
		versions = PHPVersions
	}
	units := append([]string(nil), FixedUnits...)
	for _, v := range versions() {
		units = append(units, "php"+v+"-fpm")
	}
	// Service PHP-FPM de chaque site (G-268), nommé par son compte ou, avant le passage, par son
	// domaine (site.Site.FPMKey, G-358).
	if c.DB != nil {
		if rows, err := c.DB.QueryContext(ctx, `SELECT p.php_version, CASE WHEN s.fpm_by_account THEN s.user ELSE s.domain_name END FROM site s JOIN php_settings p ON p.site_id = s.id ORDER BY s.domain_name`); err == nil {
			for rows.Next() {
				var v, d string
				if rows.Scan(&v, &d) == nil {
					units = append(units, "w3panel-php-fpm@"+v+"-"+d)
				}
			}
			rows.Close()
		}
	}
	enabled := c.UnitEnabled
	if enabled == nil {
		enabled = UnitEnabled
	}
	for _, u := range EnabledUnits {
		if enabled(u) {
			units = append(units, u)
		}
	}
	socket := c.SocketActive
	if socket == nil {
		socket = SocketActive
	}
	for i, u := range units {
		if i >= maxReportUnits {
			break
		}
		load, active, err := state(u)
		if err != nil || load != "loaded" {
			continue // pas installé (« not-found ») ou état illisible
		}
		// sshd lancé à la demande par ssh.socket (Ubuntu 24.04 et plus) : ssh.service arrêté sans
		// connexion n'est pas une panne (LP-AUDIT-203).
		if u == "ssh" && active == "inactive" && socket("ssh") {
			continue
		}
		if active != "active" && active != "activating" && active != "reloading" {
			out = append(out, Finding{Severity: notify.SeverityCritical, Subject: "Service not running: " + u,
				Message: fmt.Sprintf("The service %s is %s. Check it with « systemctl status %s » and « journalctl -u %s ».", u, active, u, u)})
		}
	}
	if c.DB == nil {
		return out, nil
	}
	now := c.now()
	var conds []notify.Condition
	for _, f := range out {
		if f.Event {
			if _, err := notify.Add(ctx, c.DB, f.Severity, f.Subject, f.Message, now); err != nil {
				return out, err
			}
			continue
		}
		conds = append(conds, notify.Condition{Key: f.Key, Severity: f.Severity, Subject: f.Subject, Message: f.Message})
	}
	if _, err := notify.Sync(ctx, c.DB, ConditionSource, conds, CloseAfter, now); err != nil {
		return out, err
	}
	return out, nil
}

// loadAndOOM : charge sur 15 minutes et processus tués par manque de mémoire depuis le
// passage précédent (LP-AUDIT-204). Le premier compteur vu sert de référence, sans alerte.
func (c *Checker) loadAndOOM(ctx context.Context) []Finding {
	var out []Finding
	loadavg, cpus := c.LoadAvg, c.CPUs
	if loadavg == nil {
		loadavg = LoadAvg
	}
	if cpus == nil {
		cpus = runtime.NumCPU
	}
	if l, err := loadavg(); err == nil {
		if n := max(1, cpus()); l > float64(LoadPerCPU*n) {
			out = append(out, Finding{Severity: notify.SeverityWarning, Subject: "Load high",
				Message: fmt.Sprintf("The load average over 15 minutes is %.2f for %d CPU core(s). Check the busiest processes (top) and the sites.", l, n)})
		}
	}
	if c.DB == nil {
		return out
	}
	ooms := c.OOMKills
	if ooms == nil {
		ooms = OOMKills
	}
	n, err := ooms()
	if err != nil {
		return out
	}
	var prev string
	err = c.DB.QueryRowContext(ctx, `SELECT value FROM config WHERE "key" = ?`, oomKey).Scan(&prev)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return out
	}
	if last, perr := strconv.ParseUint(prev, 10, 64); perr == nil && n > last {
		out = append(out, Finding{Severity: notify.SeverityWarning, Subject: "Processes killed for lack of memory", Event: true,
			Message: fmt.Sprintf("The kernel killed %d process(es) for lack of memory since the last check. See « journalctl -k | grep -i oom » and the memory limits of the sites.", n-last)})
	}
	if prev != strconv.FormatUint(n, 10) {
		_, _ = c.DB.ExecContext(ctx, `INSERT INTO config ("key", value) VALUES (?, ?) ON CONFLICT("key") DO UPDATE SET value = excluded.value`, oomKey, strconv.FormatUint(n, 10))
	}
	return out
}

// LoadAvg lit la charge sur 15 minutes (/proc/loadavg).
func LoadAvg() (float64, error) {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0, err
	}
	f := strings.Fields(string(b))
	if len(f) < 3 {
		return 0, fmt.Errorf("/proc/loadavg illisible")
	}
	return strconv.ParseFloat(f[2], 64)
}

// OOMKills lit le compteur oom_kill de /proc/vmstat (noyaux 4.13 et plus).
func OOMKills() (uint64, error) {
	b, err := os.ReadFile("/proc/vmstat")
	if err != nil {
		return 0, err
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "oom_kill "); ok {
			return strconv.ParseUint(strings.TrimSpace(v), 10, 64)
		}
	}
	return 0, fmt.Errorf("oom_kill absent de /proc/vmstat")
}

// UnitEnabled : service activé (systemctl is-enabled, sans droit particulier).
func UnitEnabled(unit string) bool {
	out, err := exec.Command("/usr/bin/systemctl", "is-enabled", "--", unit+".service").Output()
	return err == nil && strings.TrimSpace(string(out)) == "enabled"
}

// SocketActive : socket systemd <name>.socket actif.
func SocketActive(name string) bool {
	return exec.Command("/usr/bin/systemctl", "is-active", "--quiet", "--", name+".socket").Run() == nil
}

// used : part occupée, en pourcentage entier (0 si total nul).
func used(total, free uint64) uint64 {
	if total == 0 || free > total {
		return 0
	}
	return (total - free) * 100 / total
}

// level : alerte d'occupation d'un système de fichiers (ok faux sous le seuil).
func level(what, path string, pct uint64) (Finding, bool) {
	switch {
	case pct >= DiskCritical:
		return Finding{Severity: notify.SeverityCritical, Subject: fmt.Sprintf("%s critical on %s", what, path), Key: what + " on " + path,
			Message: fmt.Sprintf("%s of %s is %d%% used.", what, path, pct)}, true
	case pct >= DiskWarning:
		return Finding{Severity: notify.SeverityWarning, Subject: fmt.Sprintf("%s low on %s", what, path), Key: what + " on " + path,
			Message: fmt.Sprintf("%s of %s is %d%% used.", what, path, pct)}, true
	}
	return Finding{}, false
}

// Statfs lit l'occupation d'un système de fichiers.
func Statfs(path string) (Usage, error) {
	var fs syscall.Statfs_t
	if err := syscall.Statfs(path, &fs); err != nil {
		return Usage{}, err
	}
	return Usage{Blocks: uint64(fs.Blocks), BlocksFree: uint64(fs.Bavail), Inodes: fs.Files, InodesFree: fs.Ffree}, nil
}

// Meminfo lit /proc/meminfo.
func Meminfo() (Memory, error) {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return Memory{}, err
	}
	return ParseMeminfo(b), nil
}

// ParseMeminfo lit MemTotal, MemAvailable, SwapTotal et SwapFree (Kio).
func ParseMeminfo(b []byte) Memory {
	var m Memory
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		v, err := strconv.ParseUint(f[1], 10, 64)
		if err != nil {
			continue
		}
		switch f[0] {
		case "MemTotal:":
			m.TotalKiB = v
		case "MemAvailable:":
			m.AvailableKiB = v
		case "SwapTotal:":
			m.SwapTotalKiB = v
		case "SwapFree:":
			m.SwapFreeKiB = v
		}
	}
	return m
}

// UnitState : LoadState et ActiveState d'un service (systemctl show, sans droit particulier).
func UnitState(unit string) (string, string, error) {
	out, err := exec.Command("/usr/bin/systemctl", "show", "--property=LoadState,ActiveState", "--", unit+".service").Output()
	if err != nil {
		return "", "", err
	}
	var load, active string
	for _, l := range strings.Split(string(out), "\n") {
		if v, ok := strings.CutPrefix(l, "LoadState="); ok {
			load = v
		}
		if v, ok := strings.CutPrefix(l, "ActiveState="); ok {
			active = v
		}
	}
	return load, active, nil
}

// PHPVersions : versions de PHP-FPM installées (/etc/php/<version>/fpm).
func PHPVersions() []string {
	dirs, _ := filepath.Glob("/etc/php/*/fpm")
	var out []string
	for _, d := range dirs {
		out = append(out, filepath.Base(filepath.Dir(d)))
	}
	sort.Strings(out)
	return out
}
