package store

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"w3panel/internal/legacyname"
)

// Schéma de base figé (sortie de doctrine:schema:create --dump-sql). Ne pas modifier à la
// main.
//
//go:embed sql/0001_base_schema.sql
var BaseSchemaSQL string

// Données initiales d'une base neuve (fuseaux horaires, règles de pare-feu par défaut). Appliquées seulement quand le schéma de base est créé.
//
//go:embed sql/0001_base_seed.sql
var BaseSeedSQL string

// MigrationsTable suit les migrations du panneau Go. Distincte de la table de Doctrine
// (doctrine_migration_versions).
const MigrationsTable = "w3panel_schema_migrations"

// Migration numérotée. La version 1 (schéma de base) est traitée à part.
type Migration struct {
	Version int
	Name    string
	SQL     string
}

//go:embed sql/0002_w3panel_session.sql
var migration0002 string

//go:embed sql/0003_w3panel_mfa_state.sql
var migration0003 string

//go:embed sql/0004_w3panel_event_index.sql
var migration0004 string

//go:embed sql/0005_database_server_port_unique.sql
var migration0005 string

//go:embed sql/0006_certificate_challenge.sql
var migration0006 string

//go:embed sql/0008_site_metrics.sql
var migration0008 string

//go:embed sql/0009_dns_order.sql
var migration0009 string

//go:embed sql/0010_site_redis.sql
var migration0010 string

//go:embed sql/0011_site_redis_limit.sql
var migration0011 string

//go:embed sql/0012_site_waf.sql
var migration0012 string

//go:embed sql/0013_user_skin.sql
var migration0013 string

//go:embed sql/0014_sftp_user.sql
var migration0014 string

//go:embed sql/0015_site_login_limit.sql
var migration0015 string

//go:embed sql/0016_app_operation.sql
var migration0016 string

//go:embed sql/0017_instance_metrics_index.sql
var migration0017 string

//go:embed sql/0018_site_access.sql
var migration0018 string

//go:embed sql/0019_acmedns_account.sql
var migration0019 string

//go:embed sql/0020_acmedns_panel_account.sql
var migration0020 string

//go:embed sql/0021_remote_backup_orphan_excludes.sql
var migration0021 string

//go:embed sql/0022_certificate_order.sql
var migration0022 string

//go:embed sql/0023_app_socket.sql
var migration0023 string

//go:embed sql/0024_antivirus.sql
var migration0024 string

//go:embed sql/0025_antivirus_quarantine.sql
var migration0025 string

//go:embed sql/0026_site_login.sql
var migration0026 string

// Migration 27 : mot de passe SSH/SFTP par site, mot de passe FTPS à part (G-244).
//
//go:embed sql/0027_site_password.sql
var migration0027 string

// Migration 28 : SSH et SFTP, un seul accès par site (G-245).
//
//go:embed sql/0028_ssh_sftp_single.sql
var migration0028 string

// Migration 29 : comptes FTPS en plus du compte principal (G-247).
//
//go:embed sql/0029_ftp_accounts.sql
var migration0029 string

// Migration 30 : résultat des opérations longues d'un site, dont la conversion aux droits
// 640 / 750 (G-261).
//
//go:embed sql/0030_site_operation.sql
var migration0030 string

// Migration 31 : limites de ressources des sites (G-268).
//
//go:embed sql/0031_site_limits.sql
var migration0031 string

//go:embed sql/0032_site_disk_limit.sql
var migration0032 string

//go:embed sql/0033_site_disk_quota.sql
var migration0033 string

//go:embed sql/0034_site_uptime.sql
var migration0034 string

//go:embed sql/0035_site_page_cache.sql
var migration0035 string

// Migration 36 : migrations des modules (lot M0, G-332).
//
//go:embed sql/0036_module_migration.sql
var migration0036 string

// Migration 37 : domaines associés des sites (todo_domaines-multiples.md, lot D0, G-343).
//
//go:embed sql/0037_site_domain.sql
var migration0037 string

// Migration 38 : modules permis site par site (todo_console.md, lot M1, G-350).
//
//go:embed sql/0038_module_site.sql
var migration0038 string

//go:embed sql/0039_site_file_names.sql
var migration0039 string

//go:embed sql/0040_php_nodejs.sql
var migration0040 string

//go:embed sql/0041_site_action.sql
var migration0041 string

//go:embed sql/0042_site_sqlite.sql
var migration0042 string

//go:embed sql/0043_alert_delivery.sql
var migration0043 string

//go:embed sql/0044_site_suspended.sql
var migration0044 string

// Migration 45 : modules externes installés (todo_modules-officiels.md, lot O3).
//
//go:embed sql/0045_extmodule.sql
var migration0045 string

// Migration 46 : tâches et sites des modules externes (lot O5a).
//
//go:embed sql/0046_extmodule_job.sql
var migration0046 string

// Migration 47 : tâches des modules externes lancées par l'API (lot O6).
//
//go:embed sql/0047_extmodule_job_api.sql
var migration0047 string

// Migration 48 : utilisateurs SQL gardés sans base (G-465).
//
//go:embed sql/0048_database_free_user.sql
var migration0048 string

// Migration 49 : zone de cache d'un reverse proxy configuré (G-483).
//
//go:embed sql/0049_site_proxy_cache.sql
var migration0049 string

// Migration 50 : configuration d'un reverse proxy (todo_reverse-proxy-natif.md, lot R0, G-488).
//
//go:embed sql/0050_site_proxy.sql
var migration0050 string

// Migration 51 : accès MCP d'un site par son propre domaine (G-504).
//
//go:embed sql/0051_site_mcp_domain.sql
var migration0051 string

// Migrations propres au Go. Règle gardée (G-005) : uniquement des ajouts (tables, index),
// jamais de suppression ni de renommage de colonne.
var Migrations = []Migration{
	{Version: 2, Name: "w3panel_session", SQL: migration0002},
	{Version: 3, Name: "w3panel_mfa_state", SQL: migration0003},
	{Version: 4, Name: "w3panel_event_index", SQL: migration0004},
	{Version: 5, Name: "database_server_port_unique", SQL: migration0005},
	{Version: 6, Name: "certificate_challenge", SQL: migration0006},
	{Version: 8, Name: "site_metrics", SQL: migration0008},
	{Version: 9, Name: "dns_order", SQL: migration0009},
	{Version: 10, Name: "site_redis", SQL: migration0010},
	{Version: 11, Name: "site_redis_limit", SQL: migration0011},
	{Version: 12, Name: "site_waf", SQL: migration0012},
	{Version: 13, Name: "user_skin", SQL: migration0013},
	{Version: 14, Name: "sftp_user", SQL: migration0014},
	{Version: 15, Name: "site_login_limit", SQL: migration0015},
	{Version: 16, Name: "app_operation", SQL: migration0016},
	{Version: 17, Name: "instance_metrics_index", SQL: migration0017},
	{Version: 18, Name: "site_access", SQL: migration0018},
	{Version: 19, Name: "acmedns_account", SQL: migration0019},
	{Version: 20, Name: "acmedns_panel_account", SQL: migration0020},
	{Version: 21, Name: "remote_backup_orphan_excludes", SQL: migration0021},
	{Version: 22, Name: "certificate_order", SQL: migration0022},
	{Version: 23, Name: "app_socket", SQL: migration0023},
	{Version: 24, Name: "antivirus", SQL: migration0024},
	{Version: 25, Name: "antivirus_quarantine", SQL: migration0025},
	{Version: 26, Name: "site_login", SQL: migration0026},
	{Version: 27, Name: "site_password", SQL: migration0027},
	{Version: 28, Name: "ssh_sftp_single", SQL: migration0028},
	{Version: 29, Name: "ftp_accounts", SQL: migration0029},
	{Version: 30, Name: "site_operation", SQL: migration0030},
	{Version: 31, Name: "site_limits", SQL: migration0031},
	{Version: 32, Name: "site_disk_limit", SQL: migration0032},
	{Version: 33, Name: "site_disk_quota", SQL: migration0033},
	{Version: 34, Name: "site_uptime", SQL: migration0034},
	{Version: 35, Name: "site_page_cache", SQL: migration0035},
	{Version: 36, Name: "module_migration", SQL: migration0036},
	{Version: 37, Name: "site_domain", SQL: migration0037},
	{Version: 38, Name: "module_site", SQL: migration0038},
	{Version: 39, Name: "site_file_names", SQL: migration0039},
	{Version: 40, Name: "php_nodejs", SQL: migration0040},
	{Version: 41, Name: "site_action", SQL: migration0041},
	{Version: 42, Name: "site_sqlite", SQL: migration0042},
	{Version: 43, Name: "alert_delivery", SQL: migration0043},
	{Version: 44, Name: "site_suspended", SQL: migration0044},
	{Version: 45, Name: "extmodule", SQL: migration0045},
	{Version: 46, Name: "extmodule_job", SQL: migration0046},
	{Version: 47, Name: "extmodule_job_api", SQL: migration0047},
	{Version: 48, Name: "database_free_user", SQL: migration0048},
	{Version: 49, Name: "site_proxy_cache", SQL: migration0049},
	{Version: 50, Name: "site_proxy", SQL: migration0050},
	{Version: 51, Name: "site_mcp_domain", SQL: migration0051},
}

// Outcome décrit ce qui a été fait pour une migration.
type Outcome string

const (
	OutcomeCreated Outcome = "créée"    // schéma de base créé sur une base vide
	OutcomeAdopted Outcome = "reconnue" // tables de base déjà présentes : enregistrée sans modification
	OutcomeApplied Outcome = "appliquée"
)

// Applied est une ligne du rapport de migration.
type Applied struct {
	Version int
	Name    string
	Outcome Outcome
}

// ErrPartialSchema : seule une partie des tables de base existe ; rien n'est fait.
var ErrPartialSchema = errors.New("schéma partiel")

// ErrLegacySchema : base d'avant W3Panel 0.40.0, tables sous l'ancien nom ; rien n'est fait.
// Sans ce refus, les migrations recréeraient des tables vides à côté des anciennes et le
// panneau paraîtrait avoir perdu ses données. La migration des noms la convertit d'abord.
var ErrLegacySchema = errors.New("base d'avant W3Panel 0.40.0 (tables sous l'ancien nom) : la migration des noms doit passer avant")

// BaseTables renvoie les tables du schéma de base, triées.
func BaseTables() []string {
	var out []string
	for _, line := range strings.Split(BaseSchemaSQL, "\n") {
		if rest, ok := strings.CutPrefix(line, "CREATE TABLE "); ok {
			name := strings.Fields(rest)[0]
			out = append(out, strings.Trim(name, `"`))
		}
	}
	sort.Strings(out)
	return out
}

// existingTables liste les tables présentes dans la base.
func existingTables(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}) (map[string]bool, error) {
	rows, err := q.QueryContext(ctx, "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out[n] = true
	}
	return out, rows.Err()
}

// Migrate applique le schéma de base (avec les données initiales) puis les migrations Go
// manquantes, chacune dans sa transaction. Si toutes les tables de base existent déjà, le
// schéma de base est seulement reconnu ; s'il n'en existe qu'une partie : ErrPartialSchema,
// rien n'est modifié. Le rapport liste ce qui a été fait, même en cas d'erreur.
func Migrate(ctx context.Context, db *DB, now time.Time) ([]Applied, error) {
	done, err := appliedVersions(ctx, db)
	if err != nil {
		return nil, err
	}
	var report []Applied

	if !done[1] {
		var outcome Outcome
		err := db.InTx(ctx, func(tx *sql.Tx) error {
			present, err := existingTables(ctx, tx)
			if err != nil {
				return err
			}
			var missing []string
			for _, t := range BaseTables() {
				if !present[t] {
					missing = append(missing, t)
				}
			}
			switch len(missing) {
			case 0:
				outcome = OutcomeAdopted
			case len(BaseTables()):
				if _, err := tx.ExecContext(ctx, BaseSchemaSQL); err != nil {
					return fmt.Errorf("création du schéma de base : %w", err)
				}
				if _, err := tx.ExecContext(ctx, BaseSeedSQL); err != nil {
					return fmt.Errorf("données initiales : %w", err)
				}
				outcome = OutcomeCreated
			default:
				return fmt.Errorf("%w : tables absentes : %s ; la base n'est pas modifiée", ErrPartialSchema, strings.Join(missing, ", "))
			}
			return record(ctx, tx, 1, "base_schema", now)
		})
		if err != nil {
			return report, err
		}
		report = append(report, Applied{1, "base_schema", outcome})
	}

	for _, m := range Migrations {
		if done[m.Version] {
			continue
		}
		err := db.InTx(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, m.SQL); err != nil {
				return fmt.Errorf("migration %d (%s) : %w", m.Version, m.Name, err)
			}
			return record(ctx, tx, m.Version, m.Name, now)
		})
		if err != nil {
			return report, err
		}
		report = append(report, Applied{m.Version, m.Name, OutcomeApplied})
	}
	return report, nil
}

// record crée au besoin la table de suivi (dans la même transaction que la migration :
// une base refusée, par exemple partielle, n'est pas touchée) et enregistre la version.
func record(ctx context.Context, tx *sql.Tx, version int, name string, now time.Time) error {
	if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS `+MigrationsTable+` (
		version INTEGER PRIMARY KEY NOT NULL,
		name TEXT NOT NULL,
		applied_at TEXT NOT NULL
	)`); err != nil {
		return fmt.Errorf("table de suivi des migrations : %w", err)
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO `+MigrationsTable+` (version, name, applied_at) VALUES (?, ?, ?)`,
		version, name, FormatTime(now))
	return err
}

// appliedVersions lit les migrations déjà appliquées.
func appliedVersions(ctx context.Context, db *DB) (map[int]bool, error) {
	present, err := existingTables(ctx, db)
	if err != nil {
		return nil, err
	}
	if present[legacyname.MigrationsTable] {
		return nil, ErrLegacySchema
	}
	out := map[int]bool{}
	if !present[MigrationsTable] {
		return out, nil
	}
	rows, err := db.QueryContext(ctx, `SELECT version FROM `+MigrationsTable)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out[v] = true
	}
	return out, rows.Err()
}

// Pending renvoie les migrations non appliquées (version 1 comprise).
func Pending(ctx context.Context, db *DB) ([]Migration, error) {
	done, err := appliedVersions(ctx, db)
	if err != nil {
		return nil, err
	}
	var out []Migration
	if !done[1] {
		out = append(out, Migration{Version: 1, Name: "base_schema"})
	}
	for _, m := range Migrations {
		if !done[m.Version] {
			out = append(out, m)
		}
	}
	return out, nil
}
