// Package instance décrit le serveur pour les gabarits (objet « instance ») : système, nom
// d'hôte, cœurs, mémoire, adresse IPv4 publique et fournisseur cloud.
//
// Tout est lu localement (/proc, /etc, statfs) sans sudo : /proc/meminfo et /proc/cpuinfo
// sont lisibles par tous. L'IPv4 publique ne vient pas d'un service externe : réglage « public_ipv4 » de la table config, sinon adresse
// source de la route par défaut si elle est publique (aucun paquet n'est émis).
package instance

import (
	"bufio"
	"context"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Noms de systèmes (Instance::OPERATING_SYSTEM_*).
const (
	Debian = "Debian"
	Ubuntu = "Ubuntu"
)

// Info : instantané des informations du serveur.
type Info struct {
	Hostname      string
	OSName        string
	OSVersion     string
	Cores         int
	MemoryBytes   int64
	IPv4          string
	CloudProvider string // réglage « cloud » (aws, do, gce, hetzner, vultr ; vide sinon)
}

// HumanSize : taille en unité (B à TB, base 1024) arrondie à l'entier (« 4 GB ») ; une unité inconnue est traitée comme B.
func HumanSize(bytes int64, unit string) string {
	pow := map[string]float64{"B": 0, "KB": 1, "MB": 2, "GB": 3, "TB": 4}[unit]
	v := 0.0
	if bytes > 0 {
		v = float64(bytes) / math.Pow(1024, pow)
	}
	return fmt.Sprintf("%d %s", int64(math.Round(v)), unit)
}

// Template : valeur « instance » des gabarits. memory est appelable (instance.memory('GB')
// dans l'en-tête d'administration) ; environment.cloudProvider pilote le menu des instantanés.
func (i Info) Template() map[string]any {
	return map[string]any{
		"hostname":               i.Hostname,
		"operatingSystemName":    i.OSName,
		"operatingSystemVersion": i.OSVersion,
		"processorCores":         i.Cores,
		"memory":                 func(unit string) string { return HumanSize(i.MemoryBytes, unit) },
		"ipv4PublicIp":           i.IPv4,
		"environment":            map[string]any{"cloudProvider": i.CloudProvider},
	}
}

// Prober lit les informations (Root : racine des fichiers lus, « / » en production ;
// Config : lecture de la table config ; Route : adresse source de la route par défaut).
type Prober struct {
	Root   string
	Config func(ctx context.Context, key string) (string, error)
	Route  func() (netip.Addr, bool)
}

// Probe lit les informations du serveur ; un fichier illisible laisse sa valeur vide, une
// erreur de lecture de la table config est renvoyée (avec les informations déjà lues).
func (p Prober) Probe(ctx context.Context) (Info, error) {
	root := p.Root
	if root == "" {
		root = "/"
	}
	read := func(name string) string {
		b, _ := os.ReadFile(filepath.Join(root, name))
		return string(b)
	}
	var info Info
	info.Hostname, _ = os.Hostname()
	info.OSName, info.OSVersion = osRelease(root, read)
	info.Cores = cpuCount(read("proc/cpuinfo"))
	info.MemoryBytes = memTotal(read("proc/meminfo"))
	if p.Config != nil {
		ip, err := p.Config(ctx, "public_ipv4")
		if err != nil {
			return info, err
		}
		info.IPv4 = strings.TrimSpace(ip)
		cloud, err := p.Config(ctx, "cloud")
		if err != nil {
			return info, err
		}
		info.CloudProvider = strings.TrimSpace(cloud)
	}
	if info.IPv4 == "" {
		route := p.Route
		if route == nil {
			route = DefaultRouteAddr
		}
		if a, ok := route(); ok && IsPublicIPv4(a) {
			info.IPv4 = a.String()
		}
	}
	return info, nil
}

// osRelease : Ubuntu si /etc/lsb-release existe, sinon Debian (getOperatingSystemName) ;
// version : /etc/debian_version, ou VERSION_ID de /etc/os-release pour Ubuntu (le PHP
// prenait la troisième ligne du fichier, quelle qu'elle soit).
func osRelease(root string, read func(string) string) (string, string) {
	if _, err := os.Stat(filepath.Join(root, "etc/lsb-release")); err != nil {
		return Debian, strings.TrimSpace(read("etc/debian_version"))
	}
	sc := bufio.NewScanner(strings.NewReader(read("etc/os-release")))
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "VERSION_ID="); ok {
			return Ubuntu, strings.Trim(v, `"'`)
		}
	}
	return Ubuntu, ""
}

// cpuCount : lignes « processor » de /proc/cpuinfo (ProcessorCoresCommand), sinon NumCPU.
func cpuCount(cpuinfo string) int {
	n := 0
	for _, l := range strings.Split(cpuinfo, "\n") {
		if strings.HasPrefix(l, "processor") {
			n++
		}
	}
	if n == 0 {
		return runtime.NumCPU()
	}
	return n
}

// memTotal : MemTotal de /proc/meminfo (kB) en octets (MemoryInformationCommand).
func memTotal(meminfo string) int64 {
	for _, l := range strings.Split(meminfo, "\n") {
		if rest, ok := strings.CutPrefix(l, "MemTotal:"); ok {
			f := strings.Fields(rest)
			if len(f) > 0 {
				kb, err := strconv.ParseInt(f[0], 10, 64)
				if err == nil {
					return kb * 1024
				}
			}
		}
	}
	return 0
}

// DiskTotal : taille totale du système de fichiers de path (disk_total_space).
func DiskTotal(path string) int64 {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0
	}
	return int64(st.Blocks) * st.Frsize
}

// DefaultRouteAddr : adresse locale choisie pour joindre une adresse publique (connect()
// UDP : aucun paquet n'est émis).
func DefaultRouteAddr() (netip.Addr, bool) {
	c, err := net.Dial("udp4", "192.0.2.1:9") // TEST-NET-1 (RFC 5737)
	if err != nil {
		return netip.Addr{}, false
	}
	defer c.Close()
	ap, err := netip.ParseAddrPort(c.LocalAddr().String())
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr(), true
}

// IsPublicIPv4 : adresse IPv4 routable sur Internet (ni privée, ni locale, ni réservée).
func IsPublicIPv4(a netip.Addr) bool {
	if !a.Is4() || !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	for _, p := range []string{"100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4"} {
		if netip.MustParsePrefix(p).Contains(a) {
			return false
		}
	}
	return true
}

// Cache garde un instantané pendant TTL (une minute si nul ; plusieurs lectures de fichiers
// par page sinon). Un échec de Probe n'est pas mis en cache.
type Cache struct {
	Prober Prober
	TTL    time.Duration
	Now    func() time.Time

	mu   sync.Mutex
	at   time.Time
	info Info
	ok   bool
}

// Get renvoie l'instantané, relu s'il a expiré.
func (c *Cache) Get(ctx context.Context) (Info, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	ttl := c.TTL
	if ttl == 0 {
		ttl = time.Minute
	}
	if c.ok && now().Sub(c.at) < ttl {
		return c.info, nil
	}
	info, err := c.Prober.Probe(ctx)
	if err != nil {
		return info, err
	}
	c.info, c.at, c.ok = info, now(), true
	return info, nil
}
