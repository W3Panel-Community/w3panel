// Package appversions relève les applications installées sur le serveur pour l'onglet
// Paramètres > Applications (G-138) : nom, dépôt d'origine, version installée, mise à jour
// disponible et commande de mise à jour.
//
// Lecture seule, sans droit root : « dpkg-query -W » (paquets installés) et « apt-cache
// policy » (version candidate et dépôts), lancés sous l'identité du panneau. Rien n'est gardé
// en base : le relevé est refait à chaque affichage (un quart de seconde sur les VM d'essai).
// La version candidate est celle des listes de paquets du système : le panneau ne lance jamais
// « apt-get update ».
package appversions

import (
	"bufio"
	"context"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"w3panel/internal/appupgrade"
	"w3panel/internal/repos"
	"w3panel/internal/system"
)

// Chemins par défaut.
const (
	DefaultOSRelease   = "/etc/os-release"
	DefaultWAFVersions = "/usr/share/w3panel/waf/VERSIONS"
	DefaultAdminer     = "/usr/share/w3panel/adminer/adminer.php"
	// DefaultUpdateStamp : posé après chaque « apt-get update » réussi (crochet d'apt : celui
	// d'Ubuntu, celui du paquet W3Panel sur Debian, G-150) ; DefaultListsDir : listes des
	// paquets, repli quand aucune marque n'existe (voir aussi DefaultTimerStamp).
	DefaultUpdateStamp = "/var/lib/apt/periodic/update-success-stamp"
	DefaultListsDir    = "/var/lib/apt/lists"
)

// BundledRepository : « dépôt » affiché pour W3Panel et ce que son paquet livre (traduit par
// l'onglet : « Paquet W3Panel »). « W3Panel » seul laissait croire à un dépôt APT.
const BundledRepository = "W3Panel package"

// Row est une ligne du tableau.
type Row struct {
	Name    string // nginx, PHP 8.3, MariaDB…
	Package string // paquet de référence ; vide pour un composant livré par le paquet W3Panel
	// Repository : nom du dépôt (Debian, Ubuntu, Sury, MariaDB, Redis, PostgreSQL (PGDG),
	// W3Panel) ; Origin : précision (suite et composant, ou hôte du dépôt).
	Repository string
	Origin     string
	Version    string
	// Candidate : version qu'apt installerait ; UpdateAvailable : elle diffère de l'installée.
	Candidate       string
	UpdateAvailable bool
	// Bundled : livré par le paquet W3Panel, mis à jour avec lui (pas de commande propre).
	Bundled bool
	// Command : commande de mise à jour à lancer en root sur le serveur ; vide sans mise à jour.
	Command string
	// Upgradable : le panneau peut lancer la mise à jour (lot M3) ; Effect : son effet sur les
	// sites (libellé à traduire), rappelé dans la confirmation.
	Upgradable bool
	Effect     string
}

// Inventory est le relevé affiché par l'onglet.
type Inventory struct {
	Rows []Row
	// System : système du serveur (PRETTY_NAME de os-release) ; ListsUpdatedAt : dernière mise
	// à jour des listes de paquets (zéro : inconnue).
	System         string
	ListsUpdatedAt time.Time
}

// Service relève les applications.
type Service struct {
	Run     system.Runner
	Catalog *repos.Catalog // nil : catalogue intégré
	// PanelVersion : version du binaire ; PanelUpdate : dernière version publiée de W3Panel
	// quand elle est plus récente (vide : à jour, ou inconnue) ; PanelUpdateCommand : commande
	// de mise à jour de W3Panel.
	PanelVersion       string
	PanelUpdate        string
	PanelUpdateCommand string
	// Fichiers lus (vides : chemins par défaut).
	OSRelease, WAFVersions, Adminer, UpdateStamp, TimerStamp, ListsDir, AptArchives string
}

// Liste fermée des applications et effets d'une mise à jour : internal/appupgrade, partagé
// avec w3panel-root. Alias gardés pour le reste du paquet et ses tests.
const (
	effectPHP      = appupgrade.EffectPHP
	effectDatabase = appupgrade.EffectDatabase
)

// repositoryLabels : nom affiché des dépôts du catalogue.
var repositoryLabels = map[string]string{"php": "Sury", "mariadb": "MariaDB", "redis": "Redis", "postgresql": "PostgreSQL (PGDG)"}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// List fait le relevé. Une erreur de dpkg-query ou d'apt-cache est renvoyée telle quelle :
// l'onglet l'affiche à la place du tableau.
func (s *Service) List(ctx context.Context) (Inventory, error) {
	inv := Inventory{}
	osID, pretty := readOSRelease(orDefault(s.OSRelease, DefaultOSRelease))
	inv.System = pretty
	inv.ListsUpdatedAt = listsUpdatedAt(orDefault(s.ListsDir, DefaultListsDir), orDefault(s.UpdateStamp, DefaultUpdateStamp), orDefault(s.TimerStamp, DefaultTimerStamp))

	res, err := s.Run.Run(ctx, system.InstalledPackages())
	if err != nil {
		return inv, err
	}
	installed := ParseInstalled(string(res.Stdout))

	// Paquets de référence installés, dans l'ordre du tableau.
	type ref struct {
		app     appupgrade.Application
		pkg     string
		version string // version de l'instance (PHP 8.3), vide sinon
	}
	var refs []ref
	for _, a := range appupgrade.Tracked {
		if a.Pattern == nil {
			if _, ok := installed[a.Package]; ok {
				refs = append(refs, ref{app: a, pkg: a.Package})
			}
			continue
		}
		var found []ref
		for pkg := range installed {
			if m := a.Pattern.FindStringSubmatch(pkg); m != nil {
				found = append(found, ref{app: a, pkg: pkg, version: m[1]})
			}
		}
		sort.Slice(found, func(i, j int) bool { return versionLess(found[i].version, found[j].version) })
		refs = append(refs, found...)
	}
	names := make([]string, 0, len(refs))
	for _, r := range refs {
		names = append(names, r.pkg)
	}

	policies := map[string]Policy{}
	if len(names) > 0 {
		cmd, err := system.PackagePolicy(names)
		if err != nil {
			return inv, err
		}
		res, err := s.Run.Run(ctx, cmd)
		if err != nil {
			return inv, err
		}
		policies = ParsePolicy(string(res.Stdout))
	}

	catalog := s.Catalog
	if catalog == nil {
		if c, err := repos.LoadCatalog(); err == nil {
			catalog = c
		}
	}
	// W3Panel en tête : pas de dépôt APT (paquet installé depuis le site de distribution).
	panel := Row{Name: "W3Panel", Package: "w3panel", Repository: BundledRepository, Version: s.PanelVersion}
	if s.PanelUpdate != "" {
		panel.Candidate, panel.UpdateAvailable, panel.Command = s.PanelUpdate, true, s.PanelUpdateCommand
	}
	inv.Rows = append(inv.Rows, panel)
	for _, r := range refs {
		row := Row{Name: r.app.Name, Package: r.pkg, Version: installed[r.pkg]}
		if r.version != "" {
			row.Name += " " + r.version
		}
		pol := policies[r.pkg]
		row.Repository, row.Origin = repositoryOf(pol.Origins(), catalog, osID)
		if pol.Candidate != "" && pol.Candidate != row.Version {
			row.Candidate, row.UpdateAvailable = pol.Candidate, true
			row.Upgradable, row.Effect = r.app.Upgradable, r.app.Effect
			row.Command = upgradeCommand(r.app, r.pkg, r.version, installed)
		}
		inv.Rows = append(inv.Rows, row)
	}

	// Livrés par le paquet W3Panel, mis à jour avec lui.
	if v := readKey(orDefault(s.WAFVersions, DefaultWAFVersions), "CRS_VERSION"); v != "" {
		inv.Rows = append(inv.Rows, Row{Name: "OWASP CRS", Repository: BundledRepository, Version: v, Bundled: true})
	}
	if v := adminerVersion(orDefault(s.Adminer, DefaultAdminer)); v != "" {
		inv.Rows = append(inv.Rows, Row{Name: "Adminer", Repository: BundledRepository, Version: v, Bundled: true})
	}
	return inv, nil
}

// ParseInstalled lit la sortie de system.InstalledPackages (appupgrade.ParseInstalled).
func ParseInstalled(out string) map[string]string { return appupgrade.ParseInstalled(out) }

// Policy est la partie utile d'un bloc d'« apt-cache policy ».
type Policy struct {
	Installed, Candidate string
	// InstalledOrigins : dépôts qui publient la version installée (« adresse suite/composant »),
	// sans /var/lib/dpkg/status ; CandidateOrigins : ceux de la version candidate. Quand une
	// mise à jour est disponible, le dépôt ne publie en général plus la version installée : seule
	// la candidate dit d'où vient le paquet.
	InstalledOrigins, CandidateOrigins []string
}

// Origins : dépôts de la version installée, sinon ceux de la version candidate.
func (p Policy) Origins() []string {
	if len(p.InstalledOrigins) > 0 {
		return p.InstalledOrigins
	}
	return p.CandidateOrigins
}

var (
	policyHeadRe    = regexp.MustCompile(`^(\S+):$`)
	policyVersionRe = regexp.MustCompile(`^( \*\*\* |     )(\S+) -?[0-9]+$`)
	policyOriginRe  = regexp.MustCompile(`^ {8}-?[0-9]+ (\S+)(?: (\S+) \S+ Packages)?$`)
)

// ParsePolicy lit la sortie d'« apt-cache policy » (LC_ALL=C) : un bloc par paquet connu.
func ParsePolicy(out string) map[string]Policy {
	m := map[string]Policy{}
	// name : paquet du bloc ; version : version de la table en cours de lecture ; current : c'est
	// la version installée (« *** »).
	name, version, current := "", "", false
	for _, line := range strings.Split(out, "\n") {
		if h := policyHeadRe.FindStringSubmatch(line); h != nil {
			name, version, current = h[1], "", false
			m[name] = Policy{}
			continue
		}
		if name == "" {
			continue
		}
		p := m[name]
		switch {
		case strings.HasPrefix(line, "  Installed: "):
			if v := strings.TrimPrefix(line, "  Installed: "); v != "(none)" {
				p.Installed = v
			}
		case strings.HasPrefix(line, "  Candidate: "):
			if v := strings.TrimPrefix(line, "  Candidate: "); v != "(none)" {
				p.Candidate = v
			}
		default:
			if v := policyVersionRe.FindStringSubmatch(line); v != nil {
				version, current = v[2], strings.HasPrefix(line, " ***")
			} else if o := policyOriginRe.FindStringSubmatch(line); o != nil && o[2] != "" {
				if current {
					p.InstalledOrigins = append(p.InstalledOrigins, o[1]+" "+o[2])
				}
				if version != "" && version == p.Candidate {
					p.CandidateOrigins = append(p.CandidateOrigins, o[1]+" "+o[2])
				}
			}
		}
		m[name] = p
	}
	return m
}

// repositoryOf nomme le dépôt d'un paquet d'après les dépôts qui le publient (Policy.Origins) :
// un dépôt du catalogue reconnu à son adresse, sinon la distribution. Sans dépôt (paquet
// installé depuis un fichier, ou retiré des dépôts) : « — ».
func repositoryOf(origins []string, catalog *repos.Catalog, osID string) (name, detail string) {
	if len(origins) == 0 {
		return "—", ""
	}
	if catalog != nil {
		for _, o := range origins {
			uri, _, _ := strings.Cut(o, " ")
			for key, label := range repositoryLabels {
				pkg, ok := catalog.Packages[key]
				if !ok {
					continue
				}
				if base, err := pkg.RepositoryURI(osID); err == nil && strings.TrimRight(uri, "/") == strings.TrimRight(base, "/") {
					return label, hostOf(uri)
				}
			}
		}
	}
	_, suite, _ := strings.Cut(origins[0], " ")
	switch osID {
	case "debian":
		return "Debian", suite
	case "ubuntu":
		return "Ubuntu", suite
	}
	return "Distribution", suite
}

func hostOf(uri string) string {
	rest := uri
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	host, _, _ := strings.Cut(rest, "/")
	return host
}

// upgradeCommand : commande de mise à jour d'une application. « --only-upgrade » ne fait que
// mettre à jour des paquets déjà installés ; pour PHP, tous les paquets installés de la version
// sont nommés (les extensions ont leurs propres versions).
func upgradeCommand(a appupgrade.Application, pkg, version string, installed map[string]string) string {
	return "sudo apt-get install --only-upgrade " + strings.Join(appupgrade.UpgradePackages(a, pkg, version, installed), " ")
}

// versionLess compare deux versions « 8.3 », « 18 » nombre par nombre.
func versionLess(a, b string) bool {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		if as[i] != bs[i] {
			if len(as[i]) != len(bs[i]) {
				return len(as[i]) < len(bs[i])
			}
			return as[i] < bs[i]
		}
	}
	return len(as) < len(bs)
}

// readOSRelease renvoie ID et PRETTY_NAME d'un fichier os-release.
func readOSRelease(path string) (id, pretty string) {
	return readKey(path, "ID"), readKey(path, "PRETTY_NAME")
}

// readKey lit « CLÉ=valeur » dans un fichier de type shell (guillemets retirés) ; vide si le
// fichier ou la clé manque.
func readKey(path, key string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if ok && k == key {
			return strings.Trim(v, `"'`)
		}
	}
	return ""
}

var adminerVersionRe = regexp.MustCompile(`@version ([0-9][0-9A-Za-z.+-]{0,31})`)

// adminerVersion lit « @version X » dans l'en-tête du fichier d'Adminer livré par le paquet.
func adminerVersion(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	head := make([]byte, 4096)
	n, _ := f.Read(head)
	if m := adminerVersionRe.FindSubmatch(head[:n]); m != nil {
		return string(m[1])
	}
	return ""
}
