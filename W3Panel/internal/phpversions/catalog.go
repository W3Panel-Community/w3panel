package phpversions

// Extensions d'une version de PHP (G-292, todo_extensions-php.md) : catalogue montré par la
// fenêtre « Extensions » de Paramètres > PHP, et installation ou retrait d'un paquet
// d'extension. Lecture sans root : paquets publiés (apt-cache pkgnames, apt-cache policy),
// paquets installés (dpkg-query), modules de chaque paquet (listes de fichiers de dpkg), état
// des modules pour PHP-FPM (mods-available, fpm/conf.d), extensions intégrées (phpX.Y -n -m).
// L'installation et le retrait passent par w3panel-php, qui refait tous les contrôles.

import (
	"bufio"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"w3panel/internal/appupgrade"
	"w3panel/internal/appversions"
	"w3panel/internal/system"
)

// Événements d'audit.
const (
	EventExtensionInstall = "PHP_EXTENSION_INSTALL"
	EventExtensionRemove  = "PHP_EXTENSION_REMOVE"
)

// Chemins par défaut (remplaçables dans les essais : Service.DpkgInfoDir, Service.PsqlPath).
const (
	DefaultDpkgInfoDir = "/var/lib/dpkg/info"
	DefaultPsqlPath    = "/usr/bin/psql"
)

// États d'un module pour PHP-FPM.
const (
	ModuleEnabled   = "enabled"   // chargé
	ModuleDisabled  = "disabled"  // désactivé par W3Panel pour cette version
	ModuleForbidden = "forbidden" // interdit dans toutes les versions (Sécurité PHP)
	ModuleOff       = "off"       // désactivé hors de W3Panel (à la main, ou par le paquet)
)

var (
	// hiddenPackages : paquets phpX.Y-<nom> qui ne sont pas des extensions (w3panel-php,
	// EXT_HIDDEN, y ajoute common, montré ici mais jamais installé ni retiré). Les paquets
	// -dbgsym sont écartés aussi.
	hiddenPackages = []string{"cli", "fpm", "cgi", "dev", "phpdbg", "litespeed", "embed", "dbg"}
	// lockedPackages : jamais retirés (socle de la version, extensions dont W3Panel a
	// besoin) ; pgsql s'y ajoute quand PostgreSQL est servi (w3panel-php, EXT_LOCKED).
	lockedPackages = []string{"common", "mysql", "opcache"}
	// devExtensions : extensions de développement, déconseillées en production.
	devExtensions = []string{"xdebug", "pcov", "xhprof", "uopz"}
	// wordpressPackages : paquets dont WordPress a besoin.
	wordpressPackages = []string{"curl", "gd", "imagick", "intl", "mbstring", "xml", "zip", "mysql"}
)

// Refus (messages affichés tels quels, en anglais).
var (
	ErrExtensionPackage      = errors.New("This is not a PHP extension package.")
	ErrExtensionUnavailable  = errors.New("This PHP extension is not available for this PHP version.")
	ErrExtensionInstalled    = errors.New("This PHP extension is already installed.")
	ErrExtensionNotInstalled = errors.New("This PHP extension is not installed.")
	ErrExtensionLocked       = errors.New("This PHP extension is needed by W3Panel and cannot be removed.")
)

// ExtensionCatalog : extensions d'une version installée.
type ExtensionCatalog struct {
	Version  string             `json:"version"`
	Sites    int                `json:"sites"`
	Packages []ExtensionPackage `json:"packages"`
	Builtin  []string           `json:"builtin"`
}

// ExtensionPackage : un paquet phpX.Y-<nom>, ou (Name vide) les modules qu'aucun paquet connu
// ne porte (compilés à la main, PECL).
type ExtensionPackage struct {
	Name      string            `json:"name"`
	Package   string            `json:"package"`
	Installed string            `json:"installed,omitempty"`
	Candidate string            `json:"candidate,omitempty"`
	Locked    bool              `json:"locked"`
	Dev       bool              `json:"dev"`
	WordPress bool              `json:"wordpress"`
	Modules   []ExtensionModule `json:"modules"`
}

// ExtensionModule : un module (fichier ini de mods-available) et son état pour PHP-FPM.
type ExtensionModule struct {
	Name      string `json:"name"`
	State     string `json:"state"`
	Protected bool   `json:"protected"`
}

func (s *Service) dpkgInfoDir() string {
	if s.DpkgInfoDir != "" {
		return s.DpkgInfoDir
	}
	return DefaultDpkgInfoDir
}

func (s *Service) psqlPath() string {
	if s.PsqlPath != "" {
		return s.PsqlPath
	}
	return DefaultPsqlPath
}

// extensionPackageName : nom d'extension valide et montré (pas un paquet hors des extensions).
func extensionPackageName(name string) bool {
	return system.PHPExtensionNameRe.MatchString(name) && !slices.Contains(hiddenPackages, name) && !strings.HasSuffix(name, "-dbgsym")
}

// locked : paquet jamais retiré.
func (s *Service) locked(name string) bool {
	if slices.Contains(lockedPackages, name) {
		return true
	}
	if name == "pgsql" {
		_, err := os.Stat(s.psqlPath())
		return err == nil
	}
	return false
}

// ExtensionCatalog : catalogue d'une version installée (ErrNotInstalled sinon). Une erreur
// d'apt-cache ou de dpkg-query est renvoyée ; celle du PHP en ligne de commande ne l'est pas
// (extensions intégrées absentes).
func (s *Service) ExtensionCatalog(ctx context.Context, version string) (ExtensionCatalog, error) {
	versions, err := s.Versions(ctx)
	if err != nil {
		return ExtensionCatalog{}, err
	}
	i := slices.IndexFunc(versions, func(v Version) bool { return v.Version == version && v.Installed })
	if i < 0 {
		return ExtensionCatalog{}, ErrNotInstalled
	}
	prefix := "php" + version + "-"

	res, err := s.Run.Run(ctx, system.InstalledPackages())
	if err != nil {
		return ExtensionCatalog{}, err
	}
	installed := map[string]string{} // nom → version installée
	for p, v := range appupgrade.ParseInstalled(string(res.Stdout)) {
		if name, ok := strings.CutPrefix(p, prefix); ok && extensionPackageName(name) {
			installed[name] = v
		}
	}

	c, err := system.PHPPackageNames(version)
	if err != nil {
		return ExtensionCatalog{}, err
	}
	res, err = s.Run.Run(ctx, c)
	if err != nil {
		return ExtensionCatalog{}, err
	}
	names := []string{}
	for _, line := range strings.Split(string(res.Stdout), "\n") {
		if name, ok := strings.CutPrefix(strings.TrimSpace(line), prefix); ok && extensionPackageName(name) && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	for name := range installed {
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	policies := map[string]appversions.Policy{}
	for start := 0; start < len(names); start += 200 {
		chunk := names[start:min(start+200, len(names))]
		pkgs := make([]string, len(chunk))
		for k, n := range chunk {
			pkgs[k] = prefix + n
		}
		c, err := system.PackagePolicy(pkgs)
		if err != nil {
			return ExtensionCatalog{}, err
		}
		res, err := s.Run.Run(ctx, c)
		if err != nil {
			return ExtensionCatalog{}, err
		}
		for p, pol := range appversions.ParsePolicy(string(res.Stdout)) {
			policies[strings.TrimPrefix(p, prefix)] = pol
		}
	}

	owners := s.moduleOwners(version, installed)
	entries, err := s.ListEntries()
	if err != nil {
		return ExtensionCatalog{}, err
	}
	byName := map[string]*ExtensionPackage{}
	cat := ExtensionCatalog{Version: version, Sites: versions[i].Sites, Packages: []ExtensionPackage{}, Builtin: s.builtinModules(ctx, version)}
	for _, name := range names {
		inst, cand := installed[name], policies[name].Candidate
		if inst == "" && cand == "" {
			continue // paquet virtuel (phpX.Y-xsl…) ou retiré du dépôt
		}
		cat.Packages = append(cat.Packages, ExtensionPackage{Name: name, Package: prefix + name, Installed: inst, Candidate: cand,
			Locked: s.locked(name), Dev: slices.Contains(devExtensions, name), WordPress: slices.Contains(wordpressPackages, name), Modules: []ExtensionModule{}})
	}
	for k := range cat.Packages {
		byName[cat.Packages[k].Name] = &cat.Packages[k]
	}
	var orphans []ExtensionModule
	for _, m := range s.modules(version) {
		mod := ExtensionModule{Name: m, State: moduleState(s.PHPDir, version, m, entries), Protected: slices.Contains(ProtectedExtensions, m)}
		if p := byName[owners[m]]; p != nil && p.Installed != "" {
			p.Modules = append(p.Modules, mod)
		} else {
			orphans = append(orphans, mod)
		}
	}
	if len(orphans) > 0 {
		cat.Packages = append(cat.Packages, ExtensionPackage{Modules: orphans})
	}
	return cat, nil
}

// modules : fichiers ini de mods-available de la version, triés.
func (s *Service) modules(version string) []string {
	files, _ := filepath.Glob(filepath.Join(s.PHPDir, version, "mods-available", "*.ini"))
	out := []string{}
	for _, f := range files {
		if name := strings.TrimSuffix(filepath.Base(f), ".ini"); extensionRe.MatchString(name) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// moduleOwners : module → paquet (nom sans préfixe) d'après les listes de fichiers de dpkg :
// /etc/php/X.Y/mods-available/<module>.ini (extensions PECL) ou
// /usr/share/phpX.Y-<paquet>/<dossier>/<module>.ini (extensions de PHP, copiées à
// l'installation).
func (s *Service) moduleOwners(version string, installed map[string]string) map[string]string {
	out := map[string]string{}
	modsDir := "/etc/php/" + version + "/mods-available/"
	for name := range installed {
		pkg := "php" + version + "-" + name
		lists, _ := filepath.Glob(filepath.Join(s.dpkgInfoDir(), pkg+":*.list"))
		lists = append([]string{filepath.Join(s.dpkgInfoDir(), pkg+".list")}, lists...)
		for _, list := range lists {
			f, err := os.Open(list)
			if err != nil {
				continue
			}
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				line := sc.Text()
				if !strings.HasSuffix(line, ".ini") {
					continue
				}
				if strings.HasPrefix(line, modsDir) || strings.HasPrefix(line, "/usr/share/"+pkg+"/") {
					out[strings.TrimSuffix(filepath.Base(line), ".ini")] = name
				}
			}
			f.Close()
		}
	}
	return out
}

// moduleState : état d'un module pour PHP-FPM : la liste de W3Panel d'abord, puis la
// présence d'un lien dans fpm/conf.d.
func moduleState(phpDir, version, name string, entries []ListEntry) string {
	switch {
	case slices.Contains(entries, ListEntry{AllVersions, name}):
		return ModuleForbidden
	case slices.Contains(entries, ListEntry{version, name}):
		return ModuleDisabled
	}
	if m, _ := filepath.Glob(filepath.Join(phpDir, version, "fpm", "conf.d", "*-"+name+".ini")); len(m) > 0 {
		return ModuleEnabled
	}
	return ModuleOff
}

// builtinModules : extensions compilées dans PHP (« phpX.Y -n -m », section [PHP Modules]),
// triées sans tenir compte de la casse ; vide si PHP en ligne de commande ne répond pas.
func (s *Service) builtinModules(ctx context.Context, version string) []string {
	out := []string{}
	c, err := system.PHPBuiltinModules(version)
	if err != nil {
		return out
	}
	res, err := s.Run.Run(ctx, c)
	if err != nil {
		return out
	}
	in := false
	for _, line := range strings.Split(string(res.Stdout), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "[PHP Modules]":
			in = true
		case strings.HasPrefix(line, "["):
			in = false
		case in && line != "":
			out = append(out, line)
		}
	}
	sort.Slice(out, func(a, b int) bool { return strings.ToLower(out[a]) < strings.ToLower(out[b]) })
	return out
}

// StartExtension lance l'installation (« ext-install ») ou le retrait (« ext-remove ») du paquet
// phpX.Y-<nom>, après contrôle sur le catalogue : version installée, paquet d'extension,
// publié (installation), installé et non verrouillé (retrait), aucune opération en cours. Rend
// la main dès l'opération lancée ; le code 3 du script donne ErrBusy.
func (s *Service) StartExtension(ctx context.Context, action, version, name string) error {
	if action != "ext-install" && action != "ext-remove" {
		return ErrUnsupported
	}
	if !extensionPackageName(name) || name == "common" {
		return ErrExtensionPackage
	}
	cat, err := s.ExtensionCatalog(ctx, version)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(cat.Packages, func(p ExtensionPackage) bool { return p.Name == name })
	switch {
	case action == "ext-install" && i < 0:
		return ErrExtensionUnavailable
	case action == "ext-install" && cat.Packages[i].Installed != "":
		return ErrExtensionInstalled
	case action == "ext-install" && cat.Packages[i].Candidate == "":
		return ErrExtensionUnavailable
	case action == "ext-remove" && (i < 0 || cat.Packages[i].Installed == ""):
		return ErrExtensionNotInstalled
	case action == "ext-remove" && cat.Packages[i].Locked:
		return ErrExtensionLocked
	}
	if job, err := s.Status(ctx); err != nil {
		return err
	} else if job.Running() {
		return ErrBusy
	}
	c, err := system.PHPExtensionStart(action, version, name)
	if err != nil {
		return err
	}
	res, err := s.Run.Run(ctx, c)
	if err != nil {
		var se *system.Error
		if res.Code == 3 || errors.As(err, &se) && se.Code == 3 {
			return ErrBusy
		}
		return err
	}
	return nil
}

// EnabledModules : extensions chargées par PHP-FPM pour une version (modules de mods-available
// actifs dans fpm/conf.d, ni désactivés ni interdits par W3Panel) et extensions compilées dans
// PHP, noms en minuscules. Sert aux contrôles d'avant création (Dolibarr, todo_dolibarr.md D4).
func (s *Service) EnabledModules(ctx context.Context, version string) (map[string]bool, error) {
	entries, err := s.ListEntries()
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, m := range s.modules(version) {
		if moduleState(s.PHPDir, version, m, entries) == ModuleEnabled {
			out[strings.ToLower(m)] = true
		}
	}
	for _, m := range s.builtinModules(ctx, version) {
		out[strings.ToLower(m)] = true
	}
	return out, nil
}
