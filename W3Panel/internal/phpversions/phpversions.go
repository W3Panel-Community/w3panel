// Package phpversions : versions de PHP-FPM installées sur la machine, installées ou retirées
// depuis l'administration (décision G-056). Le travail est fait par le script root
// packaging/libexec/w3panel-php, dans une unité systemd transitoire : le panneau lance
// l'opération puis lit son état.
package phpversions

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"

	"w3panel/internal/site"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

// Événements du journal d'audit.
const (
	EventInstall = "PHP_VERSION_INSTALL"
	EventRemove  = "PHP_VERSION_REMOVE"
	EventOffer   = "PHP_VERSION_OFFER" // proposée ou non à la création des sites (G-059)
)

// Supported : versions proposées (dépôt Sury, du plus récent au plus ancien), la même liste
// que packaging/libexec/w3panel-php et system.PHPVersionRe.
var Supported = []string{"8.5", "8.4", "8.3", "8.2", "8.1", "8.0", "7.4", "7.3", "7.2", "7.1", "7.0", "5.6"}

// Messages d'erreur (anglais, traduits par le catalogue s'ils y figurent).
var (
	ErrUnsupported  = errors.New("This PHP version is not supported.")
	ErrInstalled    = errors.New("This PHP version is already installed.")
	ErrNotInstalled = errors.New("This PHP version is not installed.")
	ErrUsed         = errors.New("This PHP version is used by sites.")
	ErrLast         = errors.New("The last installed PHP version cannot be removed.")
	ErrBusy         = errors.New("An operation on PHP versions is already in progress.")
	ErrLastOffered  = errors.New("At least one installed PHP version must be offered for new sites.")
)

// ConfigDisabled : clé de la table config, versions installées que l'administrateur ne propose
// pas à la création des sites (« 7.4,8.0 », G-059). Liste des versions retirées plutôt que des
// versions proposées : une version qu'on vient d'installer est proposée d'office.
const ConfigDisabled = "php_versions_disabled"

// Version : une version proposée, son état et le nombre de sites qui l'utilisent.
type Version struct {
	Version   string
	Installed bool
	Offered   bool // installée et proposée à la création des sites
	Sites     int
}

// Job : dernière opération (sortie de « w3panel-php status »). Status : running, success
// ou failed ; vide si aucune opération n'a encore été lancée.
type Job struct {
	Action, Version, Status, Started, Finished, Message string
	// Package : paquet d'extension (actions ext-install et ext-remove, G-292).
	Package string
	Log     string
}

// Running : l'opération est en cours.
func (j Job) Running() bool { return j.Status == "running" }

// Service : versions de PHP de la machine.
type Service struct {
	Run    system.Runner
	DB     *store.DB
	PHPDir string // /etc/php (site.PHPVersions)
	// ForbiddenFile : liste des extensions interdites ("" : DefaultForbiddenFile, G-090).
	ForbiddenFile string
	// DpkgInfoDir et PsqlPath : listes de fichiers de dpkg et client PostgreSQL ("" : valeurs
	// par défaut ; extensions par version, G-292).
	DpkgInfoDir, PsqlPath string
}

// Versions : versions proposées, avec leur état ; les versions installées hors de la liste
// (anciennes) sont ajoutées pour être visibles.
func (s *Service) Versions(ctx context.Context) ([]Version, error) {
	installed := site.PHPVersions(s.PHPDir)
	used, err := s.sitesByVersion(ctx)
	if err != nil {
		return nil, err
	}
	off, err := disabled(ctx, s.DB)
	if err != nil {
		return nil, err
	}
	var out []Version
	for _, v := range Supported {
		in := slices.Contains(installed, v)
		out = append(out, Version{Version: v, Installed: in, Offered: in && !off[v], Sites: used[v]})
	}
	for _, v := range installed {
		if !slices.Contains(Supported, v) {
			out = append(out, Version{Version: v, Installed: true, Offered: !off[v], Sites: used[v]})
		}
	}
	return out, nil
}

func (s *Service) sitesByVersion(ctx context.Context) (map[string]int, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT php_version, COUNT(*) FROM php_settings GROUP BY php_version`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var v string
		var n int
		if err := rows.Scan(&v, &n); err != nil {
			return nil, err
		}
		out[v] = n
	}
	return out, rows.Err()
}

// Start lance l'installation (action « install ») ou le retrait (« remove ») d'une version,
// après contrôle : version prise en charge, état attendu, aucun site sur une version retirée,
// jamais la dernière version installée ni la dernière proposée, aucune opération en cours.
// Rend la main dès l'opération lancée ; le code 3 du script (opération déjà en cours) donne
// ErrBusy.
func (s *Service) Start(ctx context.Context, action, version string) error {
	if !slices.Contains(Supported, version) || (action != "install" && action != "remove") {
		return ErrUnsupported
	}
	versions, err := s.Versions(ctx)
	if err != nil {
		return err
	}
	installed := 0
	var target Version
	for _, v := range versions {
		if v.Installed {
			installed++
		}
		if v.Version == version {
			target = v
		}
	}
	switch {
	case action == "install" && target.Installed:
		return ErrInstalled
	case action == "remove" && !target.Installed:
		return ErrNotInstalled
	case action == "remove" && target.Sites > 0:
		return ErrUsed
	case action == "remove" && installed <= 1:
		return ErrLast
	case action == "remove" && target.Offered && offeredCount(versions) <= 1:
		return ErrLastOffered
	}
	if job, err := s.Status(ctx); err != nil {
		return err
	} else if job.Running() {
		return ErrBusy
	}
	c, err := system.PHPVersionStart(action, version)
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

// Status : dernière opération (Job vide si aucune).
func (s *Service) Status(ctx context.Context) (Job, error) {
	res, err := s.Run.Run(ctx, system.PHPVersionStatus())
	if err != nil {
		return Job{}, err
	}
	return ParseStatus(string(res.Stdout)), nil
}

// ParseStatus lit la sortie de « w3panel-php status » : lignes clé=valeur, puis « -- » et
// la fin du journal.
func ParseStatus(out string) Job {
	var j Job
	head, log, _ := strings.Cut(out, "\n--\n")
	if strings.HasSuffix(out, "\n--\n") || out == "--\n" {
		head, log = strings.TrimSuffix(out, "--\n"), ""
	}
	sc := bufio.NewScanner(strings.NewReader(head))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		switch k {
		case "action":
			j.Action = v
		case "version":
			j.Version = v
		case "package":
			j.Package = v
		case "status":
			j.Status = v
		case "started":
			j.Started = v
		case "finished":
			j.Finished = v
		case "message":
			j.Message = v
		}
	}
	j.Log = strings.TrimRight(log, "\n")
	return j
}

// disabled : versions retirées de la création des sites (config php_versions_disabled).
func disabled(ctx context.Context, db *store.DB) (map[string]bool, error) {
	var raw sql.NullString
	err := db.QueryRowContext(ctx, `SELECT value FROM config WHERE "key" = ?`, ConfigDisabled).Scan(&raw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	out := map[string]bool{}
	for _, v := range strings.Split(raw.String, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out[v] = true
		}
	}
	return out, nil
}

func offeredCount(versions []Version) int {
	n := 0
	for _, v := range versions {
		if v.Offered {
			n++
		}
	}
	return n
}

// Offered : versions installées (dossiers de phpRoot, du plus récent au plus ancien) proposées à
// la création des sites : formulaires, API et CLI (G-059).
func Offered(ctx context.Context, db *store.DB, phpRoot string) ([]string, error) {
	off, err := disabled(ctx, db)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, v := range site.PHPVersions(phpRoot) {
		if !off[v] {
			out = append(out, v)
		}
	}
	return out, nil
}

// SetOffered propose (ou non) une version installée à la création des sites ; au moins une
// version installée reste proposée. Les sites existants gardent leur version.
func (s *Service) SetOffered(ctx context.Context, version string, offered bool) error {
	versions, err := s.Versions(ctx)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(versions, func(v Version) bool { return v.Version == version })
	if i < 0 {
		return ErrUnsupported
	}
	if !versions[i].Installed {
		return ErrNotInstalled
	}
	if versions[i].Offered == offered {
		return nil
	}
	if !offered && offeredCount(versions) <= 1 {
		return ErrLastOffered
	}
	versions[i].Offered = offered
	var off []string // versions installées non proposées ; les autres entrées sont oubliées
	for _, v := range versions {
		if v.Installed && !v.Offered {
			off = append(off, v.Version)
		}
	}
	_, err = s.DB.ExecContext(ctx, `INSERT INTO config ("key", value) VALUES (?, ?) ON CONFLICT("key") DO UPDATE SET value = excluded.value`, ConfigDisabled, strings.Join(off, ","))
	return err
}
