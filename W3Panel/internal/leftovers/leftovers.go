// Package leftovers fait l'inventaire, en lecture seule, de ce qu'un site interrompu peut
// laisser sur le serveur sans ligne en base (OPS-01, G-371). Une création de site écrit sa
// ligne en dernier : coupée au mauvais moment (arrêt brutal, manque de mémoire, coupure), elle
// laisse un compte Linux, un vhost ou un fichier cron que plus rien ne connaît. Le compte garde
// son nom pris, et un vhost orphelin peut déclarer le même domaine qu'un site recréé ensuite.
//
// Trois listes sont comparées aux sites de la base :
//   - membres du groupe w3panel-sites (comptes des sites) ;
//   - vhosts de /etc/nginx/sites-enabled écrits par le panneau (fichier « <clé>.conf » du groupe
//     wpanel, clé au format d'un compte ou d'un domaine), hors vhosts du panneau lui-même ;
//   - fichiers cron des sites (/etc/cron.d/<compte>, première ligne MAILTO="").
//
// Rien n'est supprimé : la réparation reste manuelle, un faux positif supprimé serait grave.
// Un élément modifié depuis moins de MinAge est ignoré (création en cours au même moment).
package leftovers

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"w3panel/internal/store"
)

// MinAge : âge minimal d'un élément signalé.
const MinAge = time.Hour

// SitesGroup : groupe des comptes des sites.
const SitesGroup = "w3panel-sites"

var (
	accountRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	domainRe  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
	// panelVhosts : vhosts du panneau (domaine du panneau, ancien nom).
	panelVhosts = map[string]bool{"w3panel-panel-domain": true, "custom-domain": true}
)

// Paths : emplacements lus (racine des essais).
type Paths struct {
	GroupFile string // /etc/group
	HomeRoot  string // /home
	VhostDir  string // /etc/nginx/sites-enabled
	CronDir   string // /etc/cron.d
	// PanelGID : groupe des fichiers écrits par le panneau (wpanel) ; -1 : non contrôlé.
	PanelGID int
}

// DefaultPaths : emplacements du serveur ; PanelGID lu dans /etc/group.
func DefaultPaths() Paths {
	p := Paths{GroupFile: "/etc/group", HomeRoot: "/home", VhostDir: "/etc/nginx/sites-enabled", CronDir: "/etc/cron.d", PanelGID: -1}
	if gid, ok := groupGID(p.GroupFile, "wpanel"); ok {
		p.PanelGID = gid
	}
	return p
}

// Report : restes trouvés, triés.
type Report struct {
	Accounts  []string // comptes du groupe w3panel-sites sans site
	Vhosts    []string // chemins des vhosts sans site
	CronFiles []string // chemins des fichiers cron sans site
}

// Empty : rien trouvé.
func (r Report) Empty() bool { return len(r.Accounts)+len(r.Vhosts)+len(r.CronFiles) == 0 }

// String : liste lisible, une ligne par catégorie non vide.
func (r Report) String() string {
	var b strings.Builder
	if len(r.Accounts) > 0 {
		fmt.Fprintf(&b, "Linux accounts of the %s group: %s\n", SitesGroup, strings.Join(r.Accounts, ", "))
	}
	if len(r.Vhosts) > 0 {
		fmt.Fprintf(&b, "nginx vhosts: %s\n", strings.Join(r.Vhosts, ", "))
	}
	if len(r.CronFiles) > 0 {
		fmt.Fprintf(&b, "cron files: %s\n", strings.Join(r.CronFiles, ", "))
	}
	return b.String()
}

// Scan compare le serveur aux sites de la base. now sert au filtre MinAge.
func Scan(ctx context.Context, db *store.DB, p Paths, now time.Time) (Report, error) {
	known := map[string]bool{}
	rows, err := db.QueryContext(ctx, `SELECT user, domain_name FROM site`)
	if err != nil {
		return Report{}, fmt.Errorf("sites : %w", err)
	}
	for rows.Next() {
		var user, domain string
		if err := rows.Scan(&user, &domain); err != nil {
			rows.Close()
			return Report{}, fmt.Errorf("sites : %w", err)
		}
		known[user], known[domain] = true, true
	}
	if err := rows.Close(); err != nil {
		return Report{}, fmt.Errorf("sites : %w", err)
	}
	if err := rows.Err(); err != nil {
		return Report{}, fmt.Errorf("sites : %w", err)
	}
	old := func(path string) bool {
		st, err := os.Lstat(path)
		return err == nil && now.Sub(st.ModTime()) >= MinAge
	}
	var r Report

	members, err := groupMembers(p.GroupFile, SitesGroup)
	if err != nil {
		return Report{}, err
	}
	for _, u := range members {
		// Dossier personnel absent ou récent : création en cours, ou compte sans dossier
		// (signalé quand même s'il n'a pas de dossier : rien ne le rattache à une création).
		home := filepath.Join(p.HomeRoot, u)
		if !known[u] && (old(home) || !exists(home)) {
			r.Accounts = append(r.Accounts, u)
		}
	}

	vhosts, err := os.ReadDir(p.VhostDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return Report{}, fmt.Errorf("vhosts : %w", err)
	}
	for _, e := range vhosts {
		key, ok := strings.CutSuffix(e.Name(), ".conf")
		if !ok || !e.Type().IsRegular() || panelVhosts[key] || known[key] || !(accountRe.MatchString(key) || domainRe.MatchString(key)) {
			continue
		}
		path := filepath.Join(p.VhostDir, e.Name())
		if p.PanelGID >= 0 && fileGID(path) != p.PanelGID {
			continue // écrit par l'administrateur, pas par le panneau
		}
		if old(path) {
			r.Vhosts = append(r.Vhosts, path)
		}
	}

	crons, err := os.ReadDir(p.CronDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return Report{}, fmt.Errorf("cron : %w", err)
	}
	for _, e := range crons {
		name := e.Name()
		if !e.Type().IsRegular() || known[name] || !accountRe.MatchString(name) {
			continue
		}
		path := filepath.Join(p.CronDir, name)
		if siteCronFile(path) && old(path) {
			r.CronFiles = append(r.CronFiles, path)
		}
	}
	sort.Strings(r.Accounts)
	sort.Strings(r.Vhosts)
	sort.Strings(r.CronFiles)
	return r, nil
}

// siteCronFile : fichier cron écrit pour un site (première ligne MAILTO="", checkSiteCron de
// w3panel-root) ; les fichiers du système (e2scrub_all, php) n'ont pas cette forme.
func siteCronFile(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	return sc.Scan() && sc.Text() == `MAILTO=""`
}

// groupMembers : membres secondaires d'un groupe de /etc/group (aucun si le groupe manque).
func groupMembers(file, group string) ([]string, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("groupes : %w", err)
	}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Split(l, ":")
		if len(f) == 4 && f[0] == group {
			var out []string
			for _, m := range strings.Split(f[3], ",") {
				if m = strings.TrimSpace(m); m != "" {
					out = append(out, m)
				}
			}
			return out, nil
		}
	}
	return nil, nil
}

// groupGID : numéro d'un groupe de /etc/group.
func groupGID(file, group string) (int, bool) {
	b, err := os.ReadFile(file)
	if err != nil {
		return 0, false
	}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Split(l, ":")
		if len(f) == 4 && f[0] == group {
			var gid int
			if _, err := fmt.Sscan(f[2], &gid); err == nil {
				return gid, true
			}
		}
	}
	return 0, false
}

func fileGID(path string) int {
	st, err := os.Lstat(path)
	if err != nil {
		return -1
	}
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return int(s.Gid)
	}
	return -1
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}
