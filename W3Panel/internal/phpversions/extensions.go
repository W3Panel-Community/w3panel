package phpversions

// Extensions PHP désactivées (G-090, G-292) : liste centrale
// /etc/w3panel/php-forbidden-extensions (écrite par le panneau en root, lue par
// w3panel-php), appliquée à PHP-FPM des versions installées par « w3panel-php extensions »
// (phpdismod, phpenmod de ce que W3Panel avait désactivé, rechargement). Une ligne par
// extension : nom seul pour toutes les versions (carte « Sécurité PHP », futures versions
// comprises), « X.Y nom » pour une seule version (fenêtre « Extensions » de la version, G-292).
// PHP-FPM seulement : le PHP en ligne de commande (cron, SSH, WP-CLI) garde ses extensions.
// Liste vide au départ (choix de l'utilisateur).

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"w3panel/internal/site"
	"w3panel/internal/system"
)

// Événements d'audit.
const (
	EventExtensionForbid  = "PHP_EXTENSION_FORBID"
	EventExtensionAllow   = "PHP_EXTENSION_ALLOW"
	EventExtensionDisable = "PHP_EXTENSION_DISABLE"
	EventExtensionEnable  = "PHP_EXTENSION_ENABLE"
)

// AllVersions : portée d'une ligne qui vaut pour toutes les versions.
const AllVersions = "*"

// ListEntry : ligne de la liste des extensions désactivées.
type ListEntry struct {
	Scope string // AllVersions ou X.Y
	Name  string
}

var scopeRe = regexp.MustCompile(`^[5-9]\.[0-9]$`)

// DefaultForbiddenFile : liste centrale des extensions interdites.
const DefaultForbiddenFile = "/etc/w3panel/php-forbidden-extensions"

// ProtectedExtensions : extensions dont W3Panel a besoin (WordPress, Adminer, PostgreSQL),
// jamais interdites (w3panel-php les refuse aussi).
var ProtectedExtensions = []string{"mysqli", "mysqlnd", "pdo", "pdo_mysql", "pgsql", "pdo_pgsql"}

var extensionRe = regexp.MustCompile(`^[a-z][a-z0-9_]{1,31}$`)

// Refus (messages affichés tels quels, en anglais).
var (
	ErrExtensionName      = errors.New("This is not a valid PHP extension name.")
	ErrExtensionProtected = errors.New("This PHP extension is needed by W3Panel and cannot be forbidden.")
	ErrExtensionUnknown   = errors.New("This PHP extension is not available in any installed PHP version.")
	ErrExtensionListed    = errors.New("This PHP extension is already forbidden.")
	ErrExtensionNotListed = errors.New("This PHP extension is not forbidden.")
	ErrExtensionGlobal    = errors.New("This PHP extension is forbidden for every PHP version (PHP Security).")
)

func (s *Service) forbiddenFile() string {
	if s.ForbiddenFile != "" {
		return s.ForbiddenFile
	}
	return DefaultForbiddenFile
}

// ListEntries : lignes de la liste, sans doublon (vide si le fichier est absent ; lignes vides,
// commentaires, portées et noms invalides ignorés, comme par w3panel-php ; nom seul : toutes
// les versions).
func (s *Service) ListEntries() ([]ListEntry, error) {
	raw, err := os.ReadFile(s.forbiddenFile())
	if errors.Is(err, os.ErrNotExist) {
		return []ListEntry{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := []ListEntry{}
	for _, line := range strings.Split(string(raw), "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		var e ListEntry
		switch len(f) {
		case 1:
			e = ListEntry{AllVersions, f[0]}
		case 2:
			e = ListEntry{f[0], f[1]}
		default:
			continue
		}
		if (e.Scope == AllVersions || scopeRe.MatchString(e.Scope)) && extensionRe.MatchString(e.Name) && !slices.Contains(out, e) {
			out = append(out, e)
		}
	}
	return out, nil
}

// scoped : noms des lignes d'une portée, triés.
func scoped(entries []ListEntry, scope string) []string {
	out := []string{}
	for _, e := range entries {
		if e.Scope == scope {
			out = append(out, e.Name)
		}
	}
	sort.Strings(out)
	return out
}

// ForbiddenExtensions : extensions interdites dans toutes les versions (G-090), triées.
func (s *Service) ForbiddenExtensions() ([]string, error) {
	entries, err := s.ListEntries()
	if err != nil {
		return nil, err
	}
	return scoped(entries, AllVersions), nil
}

// AvailableExtensions : extensions présentes (mods-available) dans au moins une version
// installée, hors extensions protégées, triées.
func (s *Service) AvailableExtensions() []string {
	seen := map[string]bool{}
	for _, v := range site.PHPVersions(s.PHPDir) {
		files, _ := filepath.Glob(filepath.Join(s.PHPDir, v, "mods-available", "*.ini"))
		for _, f := range files {
			name := strings.TrimSuffix(filepath.Base(f), ".ini")
			if extensionRe.MatchString(name) && !slices.Contains(ProtectedExtensions, name) {
				seen[name] = true
			}
		}
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// ForbidExtension ajoute une extension à la liste et l'applique (nom contrôlé, extension
// présente sur le serveur, non protégée, pas déjà interdite).
func (s *Service) ForbidExtension(ctx context.Context, name string) (string, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	switch {
	case !extensionRe.MatchString(name):
		return name, ErrExtensionName
	case slices.Contains(ProtectedExtensions, name):
		return name, ErrExtensionProtected
	case !slices.Contains(s.AvailableExtensions(), name):
		return name, ErrExtensionUnknown
	}
	list, err := s.ListEntries()
	if err != nil {
		return name, err
	}
	e := ListEntry{AllVersions, name}
	if slices.Contains(list, e) {
		return name, ErrExtensionListed
	}
	// Une désactivation propre à une version devient inutile : remplacée par la ligne générale.
	next := slices.DeleteFunc(slices.Clone(list), func(x ListEntry) bool { return x.Name == name })
	return name, s.saveAndApply(ctx, list, append(next, e))
}

// AllowExtension retire une extension de la liste et l'applique (l'extension est réactivée là
// où W3Panel l'avait désactivée).
func (s *Service) AllowExtension(ctx context.Context, name string) (string, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	list, err := s.ListEntries()
	if err != nil {
		return name, err
	}
	e := ListEntry{AllVersions, name}
	if !slices.Contains(list, e) {
		return name, ErrExtensionNotListed
	}
	next := slices.DeleteFunc(slices.Clone(list), func(x ListEntry) bool { return x == e })
	return name, s.saveAndApply(ctx, list, next)
}

// SetModuleDisabled désactive (disabled) ou réactive un module pour une seule version (G-292),
// puis l'applique. Contrôles : version installée, nom, module présent dans cette version, non
// protégé ; une extension interdite dans toutes les versions se gère dans « Sécurité PHP ».
func (s *Service) SetModuleDisabled(ctx context.Context, version, name string, disabled bool) error {
	name = strings.ToLower(strings.TrimSpace(name))
	switch {
	case !slices.Contains(site.PHPVersions(s.PHPDir), version):
		return ErrNotInstalled
	case !extensionRe.MatchString(name):
		return ErrExtensionName
	case slices.Contains(ProtectedExtensions, name):
		return ErrExtensionProtected
	}
	if _, err := os.Stat(filepath.Join(s.PHPDir, version, "mods-available", name+".ini")); err != nil {
		return ErrExtensionUnknown
	}
	list, err := s.ListEntries()
	if err != nil {
		return err
	}
	e := ListEntry{version, name}
	switch {
	case slices.Contains(list, ListEntry{AllVersions, name}):
		return ErrExtensionGlobal
	case disabled && slices.Contains(list, e):
		return ErrExtensionListed
	case !disabled && !slices.Contains(list, e):
		return ErrExtensionNotListed
	}
	next := slices.DeleteFunc(slices.Clone(list), func(x ListEntry) bool { return x == e })
	if disabled {
		next = append(next, e)
	}
	return s.saveAndApply(ctx, list, next)
}

// saveAndApply écrit la nouvelle liste puis l'applique. Échec de l'application : liste
// précédente remise et appliquée de nouveau (le serveur revient à son état), erreur renvoyée.
func (s *Service) saveAndApply(ctx context.Context, prev, next []ListEntry) error {
	if err := s.writeList(ctx, next); err != nil {
		return err
	}
	res, err := s.Run.Run(ctx, system.PHPExtensionsApply())
	if err == nil {
		return nil
	}
	rctx := context.WithoutCancel(ctx)
	if werr := s.writeList(rctx, prev); werr == nil {
		_, _ = s.Run.Run(rctx, system.PHPExtensionsApply())
	}
	if msg := strings.TrimSpace(string(res.Stderr)); msg != "" {
		return errors.New(msg)
	}
	return err
}

// writeList : lignes générales d'abord (nom seul, forme lue depuis G-090), puis par version.
func (s *Service) writeList(ctx context.Context, list []ListEntry) error {
	sorted := slices.Clone(list)
	slices.SortFunc(sorted, func(a, b ListEntry) int {
		if a.Scope != b.Scope {
			if a.Scope == AllVersions {
				return -1
			}
			if b.Scope == AllVersions {
				return 1
			}
			return strings.Compare(a.Scope, b.Scope)
		}
		return strings.Compare(a.Name, b.Name)
	})
	content := "# Extensions PHP désactivées (PHP-FPM) : écrit par W3Panel (Paramètres > PHP).\n# « nom » : toutes les versions ; « X.Y nom » : une seule version.\n"
	for _, e := range sorted {
		if e.Scope == AllVersions {
			content += e.Name + "\n"
		} else {
			content += e.Scope + " " + e.Name + "\n"
		}
	}
	return system.WriteFile(ctx, s.Run, system.File{Path: s.forbiddenFile(), Content: []byte(content), Mode: "644", Owner: "root", Group: "root", As: system.AsRoot})
}
