// Package repos décrit et installe les dépôts APT tiers de W3Panel (décision G-039) :
// PHP (Sury), MariaDB 11.8, Redis et, sur demande, PostgreSQL. nginx et son module ModSecurity
// viennent de la distribution (G-134, G-135) : le catalogue les liste parmi ses paquets.
// Systèmes pris en charge : Debian 13 et Ubuntu 26.04 (G-133).
//
// Le catalogue (catalog.yaml, intégré au binaire) donne, pour chaque dépôt, son adresse,
// ses suites, ses architectures, sa clé de signature et les empreintes attendues de ses
// clés principales. Avant toute écriture :
//   - le système (/etc/os-release) et l'architecture doivent figurer au catalogue ;
//   - chaque dépôt doit publier la suite et l'architecture (métadonnées InRelease) ;
//   - chaque clé téléchargée ne doit contenir que des clés principales attendues.
//
// Les sources sont écrites au format deb822 avec Signed-By (jamais apt-key), dans des
// fichiers « w3panel-<dépôt> » : rien d'autre dans /etc/apt n'est modifié.
package repos

import (
	_ "embed"
	"fmt"
	"slices"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

//go:embed catalog.yaml
var catalogYAML []byte

// Catalog est le contenu de catalog.yaml.
type Catalog struct {
	Platforms            map[string]map[string]PlatformVersion `yaml:"platforms"`
	Packages             map[string]Package                    `yaml:"packages"`
	DistributionPackages map[string][]string                   `yaml:"distribution_packages"`
	Pins                 Pins                                  `yaml:"pins"`
	Implementation       struct {
		APTSecurity APTSecurity `yaml:"apt_security"`
	} `yaml:"implementation"`
}

// Pins : épinglages de base du catalogue (paquet → motif de version APT), pour tous les
// systèmes (All, où « {codename} » désigne le nom de code du système) puis par distribution et
// version (Systems : mêmes clés que Platforms). Lus et contrôlés par les tests ; leur écriture
// dans les préférences d'APT vient avec le lot E2 (docs/todo_epinglage-applications.md).
type Pins struct {
	Priority int                                     `yaml:"priority"`
	All      map[string]string                       `yaml:"all"`
	Systems  map[string]map[string]map[string]string `yaml:",inline"`
}

// PlatformVersion décrit une version de système prise en charge.
type PlatformVersion struct {
	Codename      string   `yaml:"codename"`
	Architectures []string `yaml:"architectures"`
}

// APTSecurity donne les dossiers où écrire clés, sources et préférences.
type APTSecurity struct {
	KeyringsDir    string `yaml:"keyrings_dir"`
	SourcesDir     string `yaml:"sources_dir"`
	PreferencesDir string `yaml:"preferences_dir"`
	// ConfDir reçoit le réglage IPv4ConfName (G-433).
	ConfDir string `yaml:"conf_dir"`
}

// Package décrit un dépôt du catalogue (type « apt ») ou une source sans dépôt APT
// (type « binary_archive », Node.js).
type Package struct {
	Publisher        string    `yaml:"publisher"`
	Type             string    `yaml:"type"`
	InstallByDefault bool      `yaml:"install_by_default"`
	Repository       string    `yaml:"repository"`
	Repositories     yaml.Node `yaml:"repositories"`
	Channel          string    `yaml:"channel"`
	Version          string    `yaml:"version"`
	SigningKey       string    `yaml:"signing_key"`
	KeyFingerprints  []string  `yaml:"key_fingerprints"`
	PinOrigin        string    `yaml:"pin_origin"`
	PinPriority      int       `yaml:"pin_priority"`
	// PinVersions : versions imposées (paquet → motif de version APT), préférées avec
	// PinVersionPriority aux autres versions du dépôt (G-099 : nginx, dont dépend le module
	// ModSecurity livré par W3Panel).
	PinVersions        map[string]string `yaml:"pin_versions"`
	PinVersionPriority int               `yaml:"pin_version_priority"`
	SuiteSuffix        string            `yaml:"suite_suffix"`
	Suites             []string          `yaml:"suites"`
	Architectures      ArchList          `yaml:"architectures"`
	Components         []string          `yaml:"components"`
}

// ArchList est la liste des architectures d'un paquet : une liste pour un dépôt APT, ou
// les clés d'une table pour une archive binaire (architecture → nom de l'archive).
type ArchList []string

// UnmarshalYAML accepte une liste ou une table (clés gardées, dans l'ordre du fichier).
func (a *ArchList) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.MappingNode {
		*a = nil
		for i := 0; i < len(node.Content); i += 2 {
			*a = append(*a, node.Content[i].Value)
		}
		return nil
	}
	var list []string
	if err := node.Decode(&list); err != nil {
		return err
	}
	*a = list
	return nil
}

// LoadCatalog lit le catalogue intégré au binaire.
func LoadCatalog() (*Catalog, error) {
	return ParseCatalog(catalogYAML)
}

// ParseCatalog lit un catalogue YAML et vérifie que chaque dépôt APT est complet.
func ParseCatalog(data []byte) (*Catalog, error) {
	var c Catalog
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("catalogue des dépôts : %w", err)
	}
	for name, p := range c.Packages {
		if p.Type != "apt" {
			continue
		}
		if p.SigningKey == "" || len(p.KeyFingerprints) == 0 || len(p.Suites) == 0 || len(p.Components) == 0 {
			return nil, fmt.Errorf("catalogue des dépôts : %s incomplet (clé, empreintes, suites ou composants)", name)
		}
	}
	return &c, nil
}

// Platform est le système détecté : identifiant (debian, ubuntu), version, nom de code
// et architecture Debian (amd64, arm64).
type Platform struct {
	ID        string
	VersionID string
	Codename  string
	Arch      string
}

// ParseOSRelease lit les champs ID, VERSION_ID et VERSION_CODENAME de /etc/os-release.
func ParseOSRelease(content string) (id, versionID, codename string) {
	for _, line := range strings.Split(content, "\n") {
		key, value, found := strings.Cut(strings.TrimSpace(line), "=")
		if !found {
			continue
		}
		value = strings.Trim(value, `"'`)
		switch key {
		case "ID":
			id = value
		case "VERSION_ID":
			versionID = value
		case "VERSION_CODENAME":
			codename = value
		}
	}
	return id, versionID, codename
}

// Resolve vérifie que le système et l'architecture figurent au catalogue et renvoie la
// plateforme (nom de code pris dans le catalogue).
func (c *Catalog) Resolve(osRelease, arch string) (Platform, error) {
	id, versionID, _ := ParseOSRelease(osRelease)
	versions, ok := c.Platforms[id]
	if !ok {
		return Platform{}, fmt.Errorf("système non pris en charge : %q (pris en charge : %s)", id, strings.Join(c.supportedSystems(), ", "))
	}
	version, ok := versions[versionID]
	if !ok {
		return Platform{}, fmt.Errorf("version non prise en charge : %s %s (pris en charge : %s)", id, versionID, strings.Join(c.supportedSystems(), ", "))
	}
	if !slices.Contains(version.Architectures, arch) {
		return Platform{}, fmt.Errorf("architecture non prise en charge : %s (pris en charge : %s)", arch, strings.Join(version.Architectures, ", "))
	}
	return Platform{ID: id, VersionID: versionID, Codename: version.Codename, Arch: arch}, nil
}

// AllPlatforms renvoie chaque couple système / architecture du catalogue, trié.
func (c *Catalog) AllPlatforms() []Platform {
	var out []Platform
	for id, versions := range c.Platforms {
		for v, pv := range versions {
			for _, arch := range pv.Architectures {
				out = append(out, Platform{ID: id, VersionID: v, Codename: pv.Codename, Arch: arch})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		if a.VersionID != b.VersionID {
			return a.VersionID < b.VersionID
		}
		return a.Arch < b.Arch
	})
	return out
}

// DistributionGroups renvoie les groupes de paquets pris dans la distribution, triés par nom
// (web, waf, ftp, cache, tools…) : aucun groupe ajouté au catalogue n'est oublié par
// « w3panel repos packages », donc par l'installeur.
func (c *Catalog) DistributionGroups() []string {
	groups := make([]string, 0, len(c.DistributionPackages))
	for name := range c.DistributionPackages {
		groups = append(groups, name)
	}
	sort.Strings(groups)
	return groups
}

// supportedSystems liste les systèmes du catalogue (« debian 12 », « ubuntu 24.04 »…).
func (c *Catalog) supportedSystems() []string {
	var out []string
	for id, versions := range c.Platforms {
		for v := range versions {
			out = append(out, id+" "+v)
		}
	}
	sort.Strings(out)
	return out
}

// Source est un dépôt APT à installer pour une plateforme.
type Source struct {
	Name         string // nom court du dépôt (php, nginx…), base des noms de fichiers
	URI          string
	Suite        string
	Components   []string
	Arch         string
	KeyURL       string
	Fingerprints []string
	PinOrigin    string
	PinPriority  int
	// PinVersions et PinVersionPriority : voir Package.
	PinVersions        map[string]string
	PinVersionPriority int
}

// Sources renvoie les dépôts à installer pour la plateforme, triés par nom : ceux qui sont
// installés par défaut, plus PostgreSQL si withPostgreSQL.
func (c *Catalog) Sources(p Platform, withPostgreSQL bool) ([]Source, error) {
	var out []Source
	for name, pkg := range c.Packages {
		if pkg.Type != "apt" || !(pkg.InstallByDefault || (withPostgreSQL && name == "postgresql")) {
			continue
		}
		if !slices.Contains(pkg.Suites, p.Codename) || !slices.Contains(pkg.Architectures, p.Arch) {
			return nil, fmt.Errorf("dépôt %s : %s/%s absent du catalogue", name, p.Codename, p.Arch)
		}
		uri, err := pkg.repositoryURI(p.ID)
		if err != nil {
			return nil, fmt.Errorf("dépôt %s : %w", name, err)
		}
		out = append(out, Source{Name: name, URI: uri, Suite: p.Codename + pkg.SuiteSuffix, Components: pkg.Components, Arch: p.Arch,
			KeyURL: pkg.SigningKey, Fingerprints: pkg.KeyFingerprints, PinOrigin: pkg.PinOrigin, PinPriority: pkg.PinPriority,
			PinVersions: pkg.PinVersions, PinVersionPriority: pkg.PinVersionPriority})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// RepositoryURI : adresse du dépôt pour le système (« debian », « ubuntu »), pour reconnaître
// le dépôt d'origine d'un paquet installé (onglet Applications, G-138).
func (p Package) RepositoryURI(osID string) (string, error) { return p.repositoryURI(osID) }

// repositoryURI renvoie l'adresse du dépôt pour le système : adresse unique, adresse par
// système (MariaDB), ou adresse par système et canal (aucun dépôt du catalogue depuis le
// retrait de nginx.org, G-134 ; essayé sur un catalogue d'essai). « {version} » est remplacé
// par la version du paquet.
func (p Package) repositoryURI(osID string) (string, error) {
	uri := p.Repository
	if p.Repositories.Kind == yaml.MappingNode {
		var bySystem map[string]yaml.Node
		if err := p.Repositories.Decode(&bySystem); err != nil {
			return "", err
		}
		node, ok := bySystem[osID]
		if !ok {
			return "", fmt.Errorf("aucune adresse pour %s", osID)
		}
		switch node.Kind {
		case yaml.ScalarNode:
			uri = node.Value
		case yaml.MappingNode:
			var byChannel map[string]string
			if err := node.Decode(&byChannel); err != nil {
				return "", err
			}
			channel := p.Channel
			if channel == "" {
				channel = "stable"
			}
			if uri = byChannel[channel]; uri == "" {
				return "", fmt.Errorf("aucune adresse pour le canal %s de %s", channel, osID)
			}
		}
	}
	if uri == "" {
		return "", fmt.Errorf("adresse du dépôt absente")
	}
	return strings.ReplaceAll(uri, "{version}", p.Version), nil
}
