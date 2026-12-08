// Package taskstate : dernière réussite des tâches planifiées importantes et alerte de fraîcheur
// (G-267, LP-AUDIT-016, 148, 149).
//
// Les tâches de /etc/cron.d/w3panel écrivent leur sortie vers /dev/null : une sauvegarde qui
// ne tournait plus (verrou pris, MariaDB arrêtée, cron modifié) ne laissait aucune trace. Chaque
// tâche suivie enregistre sa dernière réussite (table config, clé w3panel_task_last_<nom>) ;
// « wpanelctl tasks:check », lancée chaque jour, crée une notification pour chaque tâche dont la
// dernière réussite est plus vieille que son délai. Une tâche jamais vue est suivie à partir du
// premier contrôle (pas d'alerte au lendemain de la mise à jour).
package taskstate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"w3panel/internal/notify"
	"w3panel/internal/store"
)

// Noms des tâches suivies.
const (
	RemoteBackup   = "remote_backup"      // wpanelctl remote-backup:create (sauvegarde activée)
	DatabaseDumps  = "database_dumps"     // wpanelctl db:backup
	PanelDBBackup  = "panel_db_backup"    // w3panel db backup
	Certificates   = "certificates_renew" // wpanelctl lets-encrypt:renew:certificates
	WebAccessPass  = "web_access_pass"    // wpanelctl site:web-access:apply
	FTPSUsersSync  = "ftps_users_sync"    // wpanelctl ftps:users:sync
	SystemBackup   = "system_backup"      // archive système de la sauvegarde distante (LP-AUDIT-205)
	CloudSnapshots = "cloud_snapshots"    // instantanés automatiques chez l'hébergeur ou ZFS (LP-AUDIT-202)
	keyPrefix      = "w3panel_task_last_"
	watchKeyPrefix = "w3panel_task_watch_"
)

// Task : tâche suivie, son délai et son libellé (anglais, comme les notifications).
type Task struct {
	Name  string
	Label string
	// MaxAge : délai au-delà duquel une alerte est créée.
	MaxAge time.Duration
	// Applies : la tâche doit tourner sur ce serveur (nil : toujours).
	Applies func(ctx context.Context, db *store.DB) bool
}

// Tasks : tâches suivies. Toutes quotidiennes : alerte au-delà de 2 jours, pour ne pas alerter
// sur un simple retard.
var Tasks = []Task{
	{Name: RemoteBackup, Label: "remote backup", MaxAge: 48 * time.Hour, Applies: remoteBackupEnabled},
	// LP-AUDIT-205 : archive système (secret, bases du panneau et de l'API, ACME-DNS) suivie à
	// part : sans clé age, elle n'est jamais faite alors que la passe des sites réussit.
	{Name: SystemBackup, Label: "system backup (secret and databases of the panel)", MaxAge: 48 * time.Hour, Applies: remoteBackupEnabled},
	// LP-AUDIT-202 : instantanés automatiques (au moins une fois par jour). Suivis dès leur
	// première réussite ; oubliés quand la création automatique est désactivée (Forget).
	{Name: CloudSnapshots, Label: "automatic snapshots", MaxAge: 48 * time.Hour, Applies: recorded(CloudSnapshots)},
	{Name: DatabaseDumps, Label: "local database dumps", MaxAge: 48 * time.Hour},
	{Name: PanelDBBackup, Label: "copy of the panel database", MaxAge: 48 * time.Hour},
	{Name: Certificates, Label: "renewal of the certificates", MaxAge: 48 * time.Hour},
	{Name: WebAccessPass, Label: "nightly pass of the site permissions", MaxAge: 48 * time.Hour},
	{Name: FTPSUsersSync, Label: "nightly sync of the FTPS accounts", MaxAge: 48 * time.Hour},
}

// remoteBackupEnabled : sauvegarde distante réglée et activée (toutes ses fréquences sont d'au
// moins une fois par jour : le délai de 2 jours vaut pour toutes).
func remoteBackupEnabled(ctx context.Context, db *store.DB) bool {
	var enabled, provider string
	db.QueryRowContext(ctx, `SELECT COALESCE((SELECT value FROM config WHERE "key" = 'remote_backup_enabled'), ''),
		COALESCE((SELECT value FROM config WHERE "key" = 'remote_backup_storage_provider'), '')`).Scan(&enabled, &provider)
	return provider != "" && enabled != "" && enabled != "0"
}

// recorded : la tâche s'applique tant qu'une réussite est enregistrée.
func recorded(name string) func(context.Context, *store.DB) bool {
	return func(ctx context.Context, db *store.DB) bool {
		_, ok, err := Last(ctx, db, name)
		return err == nil && ok
	}
}

// Forget retire le suivi d'une tâche (tâche désactivée : plus d'alerte de fraîcheur).
func Forget(ctx context.Context, db *store.DB, name string) error {
	_, err := db.ExecContext(ctx, `DELETE FROM config WHERE "key" IN (?, ?)`, keyPrefix+name, watchKeyPrefix+name)
	return err
}

// Succeeded enregistre la réussite d'une tâche.
func Succeeded(ctx context.Context, db *store.DB, name string, now time.Time) error {
	_, err := db.ExecContext(ctx, `INSERT INTO config ("key", value) VALUES (?, ?) ON CONFLICT("key") DO UPDATE SET value = excluded.value`,
		keyPrefix+name, store.FormatTime(now))
	return err
}

// Last : dernière réussite d'une tâche (ok faux : jamais enregistrée).
func Last(ctx context.Context, db *store.DB, name string) (time.Time, bool, error) {
	return readTime(ctx, db, keyPrefix+name)
}

func readTime(ctx context.Context, db *store.DB, key string) (time.Time, bool, error) {
	var v string
	err := db.QueryRowContext(ctx, `SELECT value FROM config WHERE "key" = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && v == "") {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	t, err := store.ParseTime(v)
	if err != nil {
		return time.Time{}, false, nil
	}
	return t, true, nil
}

// Stale : tâche en retard rendue par Check.
type Stale struct {
	Task Task
	Last time.Time // zéro : jamais réussie depuis le début du suivi
}

// Subject : sujet de la notification d'une tâche en retard (le même d'un jour à l'autre : le
// même état, rappelé selon l'intervalle de rappel, G-411).
func Subject(t Task) string { return "Scheduled task late: " + t.Label }

// Check contrôle chaque tâche qui s'applique et crée une notification (avertissement) pour
// celles qui n'ont pas réussi depuis leur délai. Une tâche jamais vue commence à être suivie.
func Check(ctx context.Context, db *store.DB, now time.Time) ([]Stale, error) {
	var out []Stale
	var conds []notify.Condition
	for _, t := range Tasks {
		if t.Applies != nil && !t.Applies(ctx, db) {
			continue
		}
		last, ok, err := Last(ctx, db, t.Name)
		if err != nil {
			return out, err
		}
		ref := last
		if !ok {
			since, watched, err := readTime(ctx, db, watchKeyPrefix+t.Name)
			if err != nil {
				return out, err
			}
			if !watched {
				if _, err := db.ExecContext(ctx, `INSERT INTO config ("key", value) VALUES (?, ?) ON CONFLICT("key") DO NOTHING`,
					watchKeyPrefix+t.Name, store.FormatTime(now)); err != nil {
					return out, err
				}
				continue
			}
			ref = since
		}
		if now.Sub(ref) <= t.MaxAge {
			continue
		}
		stale := Stale{Task: t, Last: last}
		out = append(out, stale)
		msg := fmt.Sprintf("The %s has not succeeded for more than %d hours", t.Label, int(t.MaxAge.Hours()))
		if ok {
			msg += " (last success: " + last.UTC().Format("2006-01-02 15:04") + " UTC)"
		} else {
			msg += " (never since it is watched)"
		}
		msg += ". Check the notifications and the logs of the server."
		conds = append(conds, notify.Condition{Severity: notify.SeverityWarning, Subject: Subject(t), Message: msg})
	}
	// États (G-411) : une tâche en retard est notifiée, rappelée chaque jour (passage
	// quotidien, intervalle de rappel dépassé), puis « Resolved » au premier passage où elle a
	// réussi.
	_, err := notify.Sync(ctx, db, TasksSource, conds, 1, now)
	return out, err
}

// Sources des états de tasks:check (notify.Sync).
const (
	TasksSource     = "tasks"
	OffServerSource = "offserver"
)

// NoOffServerSubject : sujet de l'avertissement « aucune sauvegarde hors du serveur ».
const NoOffServerSubject = "No backup outside this server"

// CheckOffServer (LP-AUDIT-205) : sans sauvegarde distante activée ni instantanés automatiques
// chez l'hébergeur (clés de réglage autoKeys, une par fournisseur), tout est sur le même disque :
// avertissement, état de notify.Sync (G-411 : rappelé chaque jour, « Resolved » dès qu'une
// sauvegarde hors du serveur est activée). Rend vrai si l'avertissement s'applique.
func CheckOffServer(ctx context.Context, db *store.DB, now time.Time, autoKeys []string) (bool, error) {
	none, err := noOffServer(ctx, db, autoKeys)
	if err != nil {
		return false, err
	}
	var conds []notify.Condition
	if none {
		conds = []notify.Condition{{Severity: notify.SeverityWarning, Subject: NoOffServerSubject,
			Message: "Neither a remote backup nor automatic snapshots at the hosting provider are enabled: the sites, their databases and the panel are only kept on this server. Set up a remote backup (Backups) with an age key."}}
	}
	_, err = notify.Sync(ctx, db, OffServerSource, conds, 1, now)
	return none, err
}

// noOffServer : ni sauvegarde distante activée, ni instantanés automatiques.
func noOffServer(ctx context.Context, db *store.DB, autoKeys []string) (bool, error) {
	if remoteBackupEnabled(ctx, db) {
		return false, nil
	}
	for _, k := range autoKeys {
		var v string
		err := db.QueryRowContext(ctx, `SELECT value FROM config WHERE "key" = ?`, k).Scan(&v)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return false, err
		}
		if v != "" && v != "0" {
			return false, nil
		}
	}
	return true, nil
}
