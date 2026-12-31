// Package backup : sauvegarde locale des bases des sites (db:backup) et export ou import
// d'une base à la demande (db:export, db:import). La sauvegarde distante est dans
// internal/remotebackup.
package backup

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"w3panel/internal/databases"
	"w3panel/internal/sqlserver"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

// DefaultRetentionDays : DatabaseBackupCommand::RETENTION_PERIOD.
const DefaultRetentionDays = 7

// Databases : sauvegarde locale de toutes les bases des sites.
type Databases struct {
	DB        *store.DB
	Databases *databases.Service
	Run       system.Runner
	Now       func() time.Time
	Log       *slog.Logger
}

// SiteDatabase : base d'un site.
type SiteDatabase struct {
	Name, SiteUser string
	ServerID       int64
}

// list liste les bases des sites à sauvegarder.
func (b *Databases) list(ctx context.Context) ([]SiteDatabase, error) {
	rows, err := b.DB.QueryContext(ctx, `SELECT d.name, s.user, COALESCE(d.database_server_id, 0) FROM "database" d JOIN site s ON s.id = d.site_id ORDER BY s.domain_name, d.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SiteDatabase
	for rows.Next() {
		var d SiteDatabase
		if err := rows.Scan(&d.Name, &d.SiteUser, &d.ServerID); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// Result : bases sauvegardées et échecs (base → erreur).
type Result struct {
	Saved  []string
	Failed map[string]error
}

// Backup : db:backup. Chaque base non ignorée est dumpée vers
// /home/<utilisateur>/backups/databases/<base>/<AAAA-MM-JJ>/<base>_<horodatage>.sql.gz
// (date UTC) depuis son propre serveur ; dossiers 750 et fichiers 640 (le PHP passait 760),
// puis rotation des dossiers de plus de retention jours. Tout, sauf le dump lui-même, se fait
// sous l'utilisateur du site (le PHP écrivait en root puis lançait chown -R). Une base en
// échec n'arrête pas les suivantes : elle est notée dans Result.Failed. Seule une erreur de
// lecture de la liste des bases est renvoyée.
func (b *Databases) Backup(ctx context.Context, ignored []string, retention int) (Result, error) {
	res := Result{Failed: map[string]error{}}
	list, err := b.list(ctx)
	if err != nil {
		return res, err
	}
	skip := map[string]bool{}
	for _, n := range ignored {
		if n = strings.TrimSpace(n); n != "" {
			skip[n] = true
		}
	}
	now := time.Now
	if b.Now != nil {
		now = b.Now
	}
	t := now().UTC()
	for _, d := range list {
		if skip[d.Name] {
			continue
		}
		if err := b.dumpDatabase(ctx, d, t, retention); err != nil {
			res.Failed[d.Name] = err
			if b.Log != nil {
				b.Log.Error("db:backup : sauvegarde impossible", "base", d.Name, "erreur", err)
			}
			continue
		}
		res.Saved = append(res.Saved, d.Name)
	}
	return res, nil
}

// exec : b.exec(ctx)(system.X(…)) lance une commande construite (erreur comprise).
func (b *Databases) exec(ctx context.Context) func(system.Cmd, error) error {
	return func(c system.Cmd, err error) error {
		if err != nil {
			return err
		}
		_, err = b.Run.Run(ctx, c)
		return err
	}
}

// dumpDatabase sauvegarde une base et retire les copies au-delà de la durée de conservation.
func (b *Databases) dumpDatabase(ctx context.Context, d SiteDatabase, t time.Time, retention int) error {
	_, err := b.dumpTo(ctx, d, t, retention, "")
	return err
}

// BackupDatabase : sauvegarde d'une seule base avant une modification ou une suppression par
// le module MCP (G-425), au même endroit et avec la même rétention que db:backup, nom suffixé
// « _mcp ». Renvoie le fichier écrit.
func (b *Databases) BackupDatabase(ctx context.Context, d SiteDatabase) (string, error) {
	return b.backupBefore(ctx, d, "_mcp")
}

// backupBefore : BackupDatabase, nom suffixé par suffix.
func (b *Databases) backupBefore(ctx context.Context, d SiteDatabase, suffix string) (string, error) {
	now := time.Now
	if b.Now != nil {
		now = b.Now
	}
	return b.dumpTo(ctx, d, now().UTC(), DefaultRetentionDays, suffix)
}

// dumpTo : dumpDatabase, nom de fichier suffixé par suffix ; renvoie le fichier écrit.
func (b *Databases) dumpTo(ctx context.Context, d SiteDatabase, t time.Time, retention int, suffix string) (string, error) {
	if d.ServerID == 0 {
		return "", fmt.Errorf("aucun serveur SQL rattaché")
	}
	sv, err := b.Databases.ServerByID(ctx, d.ServerID)
	if err != nil {
		return "", err
	}
	opts, err := databases.ConnInput(sv.Server)
	if err != nil {
		return "", err
	}
	export := system.DBExport
	if sv.Family() == sqlserver.FamilyPostgreSQL {
		export = system.PGExport
	}
	root := fmt.Sprintf("/home/%s/backups/databases", d.SiteUser)
	dir := fmt.Sprintf("%s/%s/%s", root, d.Name, t.Format("2006-01-02"))
	stamp := t.Unix()
	if suffix != "" {
		stamp = t.UnixMilli() // deux appels du module dans la même seconde : deux copies
	}
	file := fmt.Sprintf("%s/%s_%d%s.sql.gz", dir, d.Name, stamp, suffix)
	if err := b.exec(ctx)(system.Mkdir(dir, "750", "", "", d.SiteUser)); err != nil {
		return "", err
	}
	if err := b.exec(ctx)(export(d.Name, file, d.SiteUser, opts)); err != nil {
		return "", err
	}
	if err := b.exec(ctx)(system.ChmodTree(root, "d", "750", d.SiteUser)); err != nil {
		return "", err
	}
	if err := b.exec(ctx)(system.ChmodTree(root, "f", "640", d.SiteUser)); err != nil {
		return "", err
	}
	return file, b.exec(ctx)(system.PruneOlderThan(root, retention, d.SiteUser))
}

// BackupSite : bases du seul site de l'utilisateur user, avec la rétention de db:backup
// (sauvegarde d'un seul site par l'API, G-154, docs/doc_api.md) ; erreur si une base a
// échoué. Un site sans base ne fait rien.
func (b *Databases) BackupSite(ctx context.Context, user string) error {
	list, err := b.list(ctx)
	if err != nil {
		return err
	}
	now := time.Now
	if b.Now != nil {
		now = b.Now
	}
	t := now().UTC()
	var failed []string
	for _, d := range list {
		if d.SiteUser != user {
			continue
		}
		if err := b.dumpDatabase(ctx, d, t, DefaultRetentionDays); err != nil {
			failed = append(failed, fmt.Sprintf("%s: %v", d.Name, err))
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("db:backup : %s", strings.Join(failed, "; "))
	}
	return nil
}

// BackupAll : db:backup avec ses valeurs par défaut (aucune base ignorée, rétention de 7
// jours), lancé avant une sauvegarde distante ; erreur si une base a échoué.
func (b *Databases) BackupAll(ctx context.Context) error {
	res, err := b.Backup(ctx, nil, DefaultRetentionDays)
	if err != nil {
		return err
	}
	if len(res.Failed) > 0 {
		names := make([]string, 0, len(res.Failed))
		for n, e := range res.Failed {
			names = append(names, fmt.Sprintf("%s: %v", n, e))
		}
		sort.Strings(names)
		return fmt.Errorf("database backup failed: %s", strings.Join(names, "; "))
	}
	return nil
}
