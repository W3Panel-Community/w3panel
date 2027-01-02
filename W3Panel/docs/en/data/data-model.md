# Data model

**English** · [Français](../../fr/donnees/doc_modele-donnees.md)

State of the code as of Jan. 2, 2027 (version 0.65.1). This document describes the SQLite databases of W3Panel: files, opening, schema, migrations, tables, transactions, concurrent access, backup and other data on disk. The settings stored in the `config` table are described in [../configuration/configuration.md](../configuration/configuration.md).

Contents:

1. [Databases and files](#1-databases-and-files)
2. [Opening a database](#2-opening-a-database)
3. [Panel database migrations](#3-panel-database-migrations)
4. [Schema check: `db check`](#4-schema-check-db-check)
5. [Module migrations](#5-module-migrations)
6. [API database](#6-api-database)
7. [Panel database tables, by area](#7-panel-database-tables-by-area)
8. [Module tables](#8-module-tables)
9. [Sensitive data](#9-sensitive-data)
10. [Transactions, locks and concurrent access](#10-transactions-locks-and-concurrent-access)
11. [Retention and purges](#11-retention-and-purges)
12. [Database backup and restore](#12-database-backup-and-restore)
13. [Other data on disk](#13-other-data-on-disk)

## 1. Databases and files

| Database | Default path | `config.toml` key | Created by | Opened by |
|---|---|---|---|---|
| Panel database | `/opt/w3panel/htdocs/app/data/db.sq3` | `database.path` | `w3panel db migrate --create` (fresh install, `w3panel-setup`) | `w3panel serve`, `w3panel-api serve`, `w3paneld`, `wpanelctl`, `w3panel db …` subcommands and `w3panel metrics site-disk` |
| API database | `/opt/w3panel/htdocs/app/data/w3panel-api.sq3` | `api.database_path` | first opening by `app.OpenAPIStore` (panel or API) | `w3panel serve` (API keys page), `w3panel-api` (service and `keys`, `jobs active` subcommands), `wpanelctl user:delete` (key revocation), `w3panel db backup` / `db snapshot` |

Both files are in the same folder, `/opt/w3panel/htdocs/app/data` (created by `w3panel-setup` under the `wpanel` identity, mode 0750). The lock wait timeout is shared: `database.busy_timeout_ms` (5000 by default, `internal/config/config.go`, can be overridden by `W3PANEL_DATABASE_BUSY_TIMEOUT_MS`).

The built-in ACME-DNS server (`cmd/w3panel-acmedns`) does not use SQLite: its state is a JSON file, `/var/lib/w3panel-acmedns/state.json` (`--state` option). `w3panel-root` opens no database.

**Not verified**: the mode of the `db.sq3` file created by `db migrate --create` (it depends on the creation mask of the process started by `runuser`); the parent folder, at 0750 `wpanel:wpanel`, closes it to other accounts. Recovering a server (`w3panel-rebuild`) sets the databases back to `wpanel`, 0600.

## 2. Opening a database

All databases go through `store.Open` (`internal/store/store.go`), driver `modernc.org/sqlite` v1.61.0 (SQLite compiled to Go, without cgo). The connection string is built as follows:

```go
q.Set("mode", mode)                          // ro, rw, or rwc with Options.Create
q.Add("_pragma", "foreign_keys(1)")
q.Add("_pragma", fmt.Sprintf("busy_timeout(%d)", o.BusyTimeout.Milliseconds()))
q.Set("_txlock", "immediate")
```

| Rule | Effect | Source |
|---|---|---|
| `foreign_keys(1)` on every connection | `ON DELETE CASCADE` / `SET NULL` apply (deleting a site, an account) | `store.Open` |
| `busy_timeout` | a connection that finds the database locked waits up to this delay before `SQLITE_BUSY` | `store.Open`, `config.Database.BusyTimeout` |
| `_txlock=immediate` | every transaction starts with `BEGIN IMMEDIATE`: the write lock is taken right away, no failure in the middle of an operation | `store.Open`, `DB.InTx` |
| `SetMaxOpenConns(4)`, `SetConnMaxIdleTime(5 min)` | a few connections per process; SQLite serializes writes | `store.Open` |
| Missing database | error `store.ErrMissing` ("base de données absente : … (pour une installation neuve : w3panel db migrate --create)"); a file is only created with `Options.Create` | `store.Open` |
| Journal mode | never changed by the code: the database stays in SQLite's default mode (`delete`, verified on a database created by the migrations); `db check` displays it. No WAL (L283 of [limits-and-findings.md](../development/limits-and-findings.md)) | `store.DB.JournalMode`, G-005 |
| Dates | `DATETIME` columns written as a `store.FormatTime(t)` string (`2006-01-02 15:04:05`, UTC), never as `time.Time`; read by `store.ParseTime` or converted to `time.Time` by the driver (C23) | `store.FormatTime` |
| SQLite functions | migrations use nothing newer than SQLite 3.38 (JSON functions included) | comment in `internal/store/store.go`, C22 |

Exception to the dates: `w3panel_session.created_at` and `last_seen_at` are integers (Unix seconds, `internal/session/session.go`).

`store.Probe` ("database") runs `SELECT 1`: this is the database check used by `/healthz` (see [../operations/operations.md](../operations/operations.md)).

## 3. Panel database migrations

### 3.1 Mechanism

`store.Migrate` (`internal/store/migrate.go`) applies, in order:

1. **Version 1, `base_schema`**: `sql/0001_base_schema.sql` (frozen schema, do not modify) then `sql/0001_base_seed.sql` (419 time zones in `timezone`, 8 rules in `firewall_rule`: ports 80, 443, 8443 and 22 open in IPv4 and IPv6). Three cases:
   - no base table: schema and data created ("créée");
   - all base tables present: version recorded without changing anything ("reconnue");
   - only some of them: `store.ErrPartialSchema`, nothing is changed, exit code 2.
2. **Versions 2 to 47**: each file of `store.Migrations` that is not yet recorded, each in its own transaction (`DB.InTx`). An error stops the sequence; migrations already run stay applied.

The tracking table is created if needed in the transaction of the first migration (`store.record`):

```sql
CREATE TABLE IF NOT EXISTS w3panel_schema_migrations (
    version INTEGER PRIMARY KEY NOT NULL,
    name TEXT NOT NULL,
    applied_at TEXT NOT NULL
)
```

Rules (G-005, comment of `store.Migrations`): a migration only adds tables, indexes or columns (and sometimes rows or data updates); never a column deletion or rename. Added tables are prefixed `w3panel_` (except `antivirus_*`, `alert_*`). Number 7 does not exist (no explanation in the code). The SQL files are embedded in the binary (`//go:embed`).

Who migrates:

| Program | Behavior |
|---|---|
| `w3panel db migrate [--create]` (`app.DBMigrate`) | applies the migrations, then those of the enabled modules (§5); removes the setup token if an account exists. Codes: 0, 1 (error), 2 (partial schema). Run by `w3panel-setup` at every install and update, with the panel and API stopped |
| `w3panel serve` (`app.serve`) | never migrates: pending migration → stop ("base … : N migration(s) en attente (w3panel db migrate)"); blocking schema drift → stop ("schéma non conforme (N écart(s), voir w3panel db check)") |
| `w3panel-api serve` (`app.serveAPI`) | same refusal if a panel migration is pending |
| `w3paneld` | only checks that its tables exist (`metrics.CheckTables`); without the per-site tables (migration 8), it only measures the server |

Sample output (`app.DBMigrate`):

```sh
$ runuser -u wpanel -- /usr/bin/w3panel --config /etc/w3panel/config.toml db migrate
migration 46 (extmodule_job) : appliquée
migration 47 (extmodule_job_api) : appliquée
migration 48 (database_free_user) : appliquée
migration 49 (site_proxy_cache) : appliquée
module git, migration 4 (publication) : appliquée
```

Database already up to date: `base à jour`.

**Conversion of the secrets**: `w3panel db encrypt-secrets` (`app.DBEncryptSecrets`) encrypts the secrets written in plain text by an earlier version (§9), then cleans the database file (`PRAGMA secure_delete`, `VACUUM`), where SQLite leaves the old values in its free pages. `w3panel-setup` runs it at every update, after the migrations, with the panel and API stopped, and also during `w3panel-rebuild` (recovering a server from an old database). It is not a migration: it needs `app_secret`. Each value is read back before it replaces the old one; a value already encrypted is skipped; if interrupted, it resumes on the next run. Codes: 0, 1 (values left in plain text stay readable). The cleaning is only redone after a conversion (marker `config.secrets_cleaned_at`). Time measured on a development machine: 40 s for 300 certificates, 0.1 s when there is nothing to do.

### 3.2 List of migrations

| Version | Name | Purpose |
|---|---|---|
| 1 | `base_schema` | base schema (28 tables) and initial data |
| 2 | `w3panel_session` | web sessions stored server-side |
| 3 | `w3panel_mfa_state` | last accepted TOTP step (anti-replay) |
| 4 | `w3panel_event_index` | `event(created_at)` index |
| 5 | `database_server_port_unique` | uniqueness of SQL servers on (host, port, user) |
| 6 | `certificate_challenge` | `certificate.challenge_type` column |
| 8 | `site_metrics` | CPU, memory and disk metrics per site |
| 9 | `dns_order` | pending manual Let's Encrypt DNS-01 orders |
| 10, 11 | `site_redis`, `site_redis_limit` | a site's Redis and its memory limit |
| 12 | `site_waf` | per-site web application firewall and exclusions |
| 13 | `user_skin` | theme of each account |
| 14 | `sftp_user` | SFTP accounts (before the single account per site) |
| 15 | `site_login_limit` | a site's login attempt limit |
| 16 | `app_operation` | application updates started from the panel |
| 17 | `instance_metrics_index` | indexes of the `instance_*` tables |
| 18 | `site_access` | SSH/SFTP/FTP access per site (with migration of existing sites) |
| 19, 20 | `acmedns_account`, `acmedns_panel_account` | ACME-DNS accounts of the sites and of the panel domain |
| 21 | `remote_backup_orphan_excludes` | cleanup of `config.remote_backup_excludes` (JSON functions) |
| 22 | `certificate_order` | certificate orders (limit of 5 per 3 hours) |
| 23 | `app_socket` | `app_socket` columns for Node.js and Python, partial unique port index |
| 24, 25 | `antivirus`, `antivirus_quarantine` | scans, detections, exclusions and quarantine |
| 26 | `site_login` | login of the site account (SSH keys, password set) |
| 27 | `site_password` | SSH/SFTP password per site, FTPS hash; `site_access_default_password` setting |
| 28 | `ssh_sftp_single` | SSH and SFTP become a single access (data update) |
| 29 | `ftp_accounts` | FTPS accounts in addition to the main account |
| 30 | `site_operation` | result of a site's long-running operations |
| 31, 32 | `site_limits`, `site_disk_limit` | resource limits and disk threshold |
| 33 | `site_disk_quota` | disk quota state |
| 34 | `site_uptime` | uptime probe |
| 35 | `site_page_cache` | nginx page cache |
| 36 | `module_migration` | tracking of module migrations |
| 37 | `site_domain` | associated domains (aliases) |
| 38 | `module_site` | modules allowed site by site |
| 39 | `site_file_names` | `site.names_by_account` and `fpm_by_account` columns |
| 40 | `php_nodejs` | `php_settings.nodejs_version` column |
| 41 | `site_action` | a site's custom actions |
| 42 | `site_sqlite` | SQLite3 databases linked to a site |
| 43 | `alert_delivery` | alert delivery queue, ongoing problems, `notification.local_only` and `resolves` columns |
| 44 | `site_suspended` | `site.suspended_at` and `suspended_by` columns |
| 45 | `extmodule` | `w3panel_extmodule` table |
| 46 | `extmodule_job` | `w3panel_extmodule_job` and `w3panel_extmodule_site` tables |
| 47 | `extmodule_job_api` | `api_key_id`, `api_key_name`, `secret_names` columns of `w3panel_extmodule_job` |
| 48 | `database_free_user` | `w3panel_database_free_user` table (SQL users without a database) |
| 49 | `site_proxy_cache` | `w3panel_site_proxy_cache` table (cache zone of a configured reverse proxy) |
| 50 | `site_proxy` | `w3panel_site_proxy` table (configuration of a reverse proxy, one document per site) |
| 51 | `site_mcp_domain` | table `w3panel_site_mcp_domain` (MCP access through the domain of the site) |

The comment at the top of each `internal/store/sql/00NN_*.sql` file describes its columns; it is the reference for the exact meaning of a value.

### 3.3 Adding a migration

From the code (`internal/store/migrate.go`): create `internal/store/sql/0052_<name>.sql`, embed it through a `//go:embed` variable, append it to the end of `store.Migrations` with the next number. Do not delete or rename anything. The base schema (`0001_base_schema.sql`) is never modified: `db check` compares it to the real database.

## 4. Schema check: `db check`

`w3panel db check` (`app.DBCheck`) opens the database read-only and:

1. displays the built-in SQLite version and the journal mode;
2. compares the database to the base schema (`store.Check`: `0001_base_schema.sql` run in an in-memory database, then read back through `PRAGMA table_info`, `index_list`, `index_info`);
3. lists the pending migrations (`store.Pending`).

Severities (`store.Drift`):

| Drift | Severity |
|---|---|
| missing base table, missing column, different type, `NOT NULL` or primary key | `erreur` |
| missing base unique index, index with the same name but a different definition | `erreur` |
| missing non-unique index | `info` |
| extra table or column (migrations, modules) | `info` |

Exit codes: 0 ("schéma conforme"), 1 (opening or read error), 2 (blocking drift or pending migration). On an up-to-date database, the tables of migrations 2 to 47 and of the modules show up as `[info] table supplémentaire : …`, and the columns added to base tables (for example `site.suspended_at`) as `[info] … colonne supplémentaire`. The panel refuses to start on any drift of severity `erreur`.

## 5. Module migrations

Optional modules (`internal/module`, `internal/modules/*`, see [../modules/optional-modules.md](../modules/optional-modules.md)) have their own migrations, numbered from 1, tracked in `w3panel_module_migration` (panel migration 36):

| Column | Type | Role |
|---|---|---|
| `module` | VARCHAR(32) | module name (primary key with `version`) |
| `version` | INTEGER | number within the module |
| `name` | VARCHAR(128) NOT NULL | migration name |
| `applied_at` | DATETIME NOT NULL | date applied (UTC) |

- `module.Manager.Enable` applies the missing migrations then sets `config["module.<name>.enabled"] = "1"`; `Disable` sets "0" and deletes nothing (tables and settings remain).
- `w3panel db migrate` calls `module.Manager.MigrateEnabled`: only the migrations of enabled modules are applied; a disabled module waits for its activation.
- Each module migration runs in its own transaction (`module.Migrate`).

| Module | Migrations |
|---|---|
| `git` (`internal/modules/git/migrations/`) | 1 `git`, 2 `known_hosts`, 3 `commands`, 4 `publication` |
| `mcp` (`internal/modules/mcp/migrations/`) | 1 `tokens`, 2 `log`, 3 `read_only`, 4 `access` |
| `staging` (`internal/modules/staging/migrations/`) | 1 `staging` |
| `console` | none (settings in `config`, `module.console.*` keys) |

Module tables are tied to the site (and to the account for MCP) by `ON DELETE CASCADE`: deleting a site erases their rows even when the module is disabled.

## 6. API database

The API database has no version table. `app.OpenAPIStore` opens it with `Create: true` (created on first opening) and applies `apikey.Migrate` then `jobs.Migrate` at every start: `CREATE TABLE IF NOT EXISTS …` (`apikey.Schema`, `jobs.Schema`), then adds the missing columns, read through `pragma_table_info` (`ALTER TABLE … ADD COLUMN`). The panel starts even if this database is unavailable (API keys page disabled, warning in the log).

| Table | Role | Columns | Keys, indexes |
|---|---|---|---|
| `api_key` | API keys | `id` TEXT PK; `name` TEXT NOT NULL UNIQUE; `secret_hash` TEXT NOT NULL (hexadecimal SHA-256 of the secret); `scopes` TEXT NOT NULL; `created_at` DATETIME NOT NULL; `last_used_at`, `revoked_at` DATETIME; `allowed_ips`, `secret_tail`, `description`, `expires_at`, `user_name`, `user_id`, `allowed_hosts`, `allowed_manual` TEXT (added by `apikey.Migrate`) | PK `id`; UNIQUE `name` |
| `api_idempotency` | responses of idempotent requests | `key_id`, `idem_key`, `fingerprint` TEXT NOT NULL; `created_at` DATETIME NOT NULL; `status` INTEGER NOT NULL DEFAULT 0; `response` TEXT | PK (`key_id`, `idem_key`); index `created_at` |
| `api_audit` | log of authenticated requests | `id` INTEGER PK AUTOINCREMENT; `created_at` DATETIME; `key_id`, `key_name` TEXT; `method`, `path`, `ip`, `request_id` TEXT NOT NULL; `status`, `duration_ms` INTEGER NOT NULL | index `created_at` |
| `api_job` | asynchronous jobs | `id` TEXT PK; `kind`, `target`, `status`, `key_id`, `key_name` TEXT NOT NULL; `created_at` DATETIME NOT NULL; `started_at`, `finished_at` DATETIME; `result`, `error_code`, `error_message`, `step` TEXT; `progress` INTEGER | index `created_at` |
| `api_job_log` | progress log of a job | `id` INTEGER PK AUTOINCREMENT; `job_id` TEXT NOT NULL; `created_at` DATETIME NOT NULL; `line` TEXT NOT NULL | index (`job_id`, `id`) |

Logical relations (no foreign key): `api_job.key_id` and `api_audit.key_id` → `api_key.id`; `api_job_log.job_id` → `api_job.id`; `api_key.user_id` (text) → `user.id` of the **panel database** (separate file: no constraint possible; the account's existence is checked on every request, `apikey.Store.CreateForUserID`).

Revocation (state on disk, G-428): `apikey.Store.Revoke` and `RevokeUser` **delete** the row (`DELETE FROM api_key … AND revoked_at IS NULL`); keys revoked before this change keep their row with `revoked_at`. The trace remains in `api_audit` and in `event`. Job states: `pending`, `running`, `completed`, `failed`, `cancelled` (`internal/api/jobs/jobs.go`). Functional details: [../api/rest-api.md](../api/rest-api.md).

## 7. Panel database tables, by area

Table conventions: unless stated otherwise, `id` is `INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL`, and `created_at` / `updated_at` are `DATETIME NOT NULL` (UTC). "NN": `NOT NULL`; "→ t (cascade)": foreign key to `t.id` with `ON DELETE CASCADE`; "→ t (null)": `ON DELETE SET NULL`. Base schema tables have generated index names (`IDX_…`, `UNIQ_…`): only their content is given.

### 7.1 Main relations

```mermaid
erDiagram
    user ||--o{ user_sites : "customer of a site"
    site ||--o{ user_sites : ""
    user }o--|| timezone : "timezone_id"
    user ||--o| w3panel_mfa_state : ""
    user ||--o{ announcement : ""
    site ||--o| php_settings : "php_settings_id / site_id"
    site ||--o| nodejs_settings : ""
    site ||--o| python_settings : ""
    site ||--o{ certificate : "site_id"
    site |o--o| certificate : "certificate_id (active)"
    site |o--o| basic_auth : "basic_auth_id"
    site ||--o{ database : ""
    database }o--o| database_server : ""
    database ||--o{ database_user : ""
    site ||--o{ w3panel_database_free_user : ""
    site ||--o{ cron_job : ""
    site ||--o{ w3panel_site_domain : "alias"
    site ||--o| w3panel_site_proxy_cache : ""
    site ||--o| w3panel_site_proxy : ""
    site ||--o| w3panel_site_access : ""
    site ||--o| w3panel_site_login : ""
    site ||--o{ w3panel_ftp_account : ""
    site ||--o{ w3panel_site_cpu : "metrics"
    notification ||--o{ alert_delivery : ""
    notification |o--o| notification : "resolves"
    site ||--o{ w3panel_module_site : ""
    site ||--o| w3panel_site_git : "git module"
    user ||--o{ w3panel_mcp_token : "mcp module"
    site ||--o{ w3panel_mcp_token : ""
    site ||--o| w3panel_site_mcp_domain : ""
```

Deleting a site (`siteops.Ops.DeleteSite`, `internal/siteops/delete.go`): `DELETE FROM site WHERE id = ?` in a transaction together with removing the account's remote backup exclusions (`backupexcludes.ForgetSite`). The `site_id … ON DELETE CASCADE` foreign keys take all attached rows with them. Observed exception: `basic_auth` has no key to `site` (it is `site.basic_auth_id` that points to it); its row remains after the site is deleted (verified on a test database).

### 7.2 Panel accounts and sessions

| Table | Role | Columns (excluding `id`, dates) | Keys, indexes, relations |
|---|---|---|---|
| `user` | panel accounts | `timezone_id` INTEGER → timezone (cascade); `user_name` VARCHAR(64) NN; `first_name`, `last_name` VARCHAR(64) NN; `email` VARCHAR(128) NN; `password` VARCHAR(255) NN (Argon2id hash; bcrypt still verified); `role` VARCHAR(255) NN (`ROLE_ADMIN`, `ROLE_SITE_MANAGER`, `ROLE_USER` = client, `internal/account/account.go`); `mfa` BOOLEAN NN; `mfa_secret` VARCHAR(64) NN (encrypted); `status` BOOLEAN NN (active) | UNIQUE `user_name`, `email`, `mfa_secret`; index `timezone_id` |
| `user_sites` | a customer's sites | `user_id` → user (cascade); `site_id` → site (cascade) | PK (`user_id`, `site_id`); index on each column. The "one customer per site" rule is enforced by the code (`internal/account/manage.go`), not by the schema |
| `timezone` | time zones (initial data) | `name` VARCHAR(255) NN | UNIQUE `name` |
| `w3panel_session` | web sessions | `id_hash` TEXT PK (SHA-256 of the session ID: a copy of the database does not allow resuming a session); `data` TEXT NN (JSON, including `uid`); `created_at`, `last_seen_at` INTEGER NN (Unix seconds) | index `last_seen_at` |
| `w3panel_mfa_state` | last accepted TOTP step | `user_id` INTEGER PK → user (cascade); `last_time_slice` INTEGER NN | — |
| `w3panel_user_skin` | chosen theme | `user_id` INTEGER PK → user (cascade); `updated_at`; `skin` VARCHAR(32) NN | no row: default theme |
| `announcement` | announcements per account | `user_id` → user (cascade); `hash`, `subject`, `url` VARCHAR(255) NN; `is_read` BOOLEAN NN | index `user_id` |
| `api_token` | base schema table | `name`, `token` VARCHAR(255) NN | **not used** by the code (no query mentions it; API keys are in the API database) |

### 7.3 Sites

| Table | Role | Columns (excluding `id`, dates) | Keys, indexes, relations |
|---|---|---|---|
| `site` | a site | `basic_auth_id` → basic_auth (cascade); `certificate_id` → certificate (null): active certificate; `nodejs_settings_id`, `php_settings_id`, `python_settings_id` → settings table (cascade); `type` VARCHAR(64) NN (`php`, `static`, `nodejs`, `python`, `reverse-proxy`, `internal/site/site.go`); `domain_name` VARCHAR(128) NN (primary domain); `root_directory` VARCHAR(255) NN; `user` VARCHAR(64) NN (site account); `user_password` VARCHAR(255) (NULL at creation); `ssh_keys` CLOB (no longer read); `page_speed_enabled` BOOLEAN NN, `page_speed_settings` CLOB (not read by the code); `vhost_template` CLOB NN (the site's vhost template); `application` VARCHAR(64); `allow_traffic_from_cloudflare_only` BOOLEAN NN; `varnish_cache` BOOLEAN NN; `reverse_proxy_url` VARCHAR(128); `names_by_account`, `fpm_by_account` BOOLEAN NN DEFAULT 0 (files named after the account, 1 for every site created since migration 39); `suspended_at` DATETIME, `suspended_by` VARCHAR(255) (suspension, NULL: active site) | UNIQUE `domain_name`, `user`, and each of the 5 `*_id` columns |
| `php_settings` | PHP settings | `site_id` → site (cascade); `php_version` VARCHAR(32) NN; `pool_port` INTEGER NN; `memory_limit`, `max_execution_time`, `max_input_time`, `max_input_vars`, `post_max_size`, `upload_max_file_size` VARCHAR(255) NN; `additional_configuration` CLOB; `nodejs_version` VARCHAR(16) NN DEFAULT '' (build tools, migration 40) | UNIQUE `site_id` |
| `nodejs_settings` | Node.js application | `site_id` → site (cascade); `nodejs_version` VARCHAR(32) NN; `port` INTEGER NN; `app_socket` BOOLEAN NN DEFAULT 1 (1: Unix socket, 0: port) | UNIQUE `site_id`; **partial** UNIQUE `port` `WHERE app_socket = 0` |
| `python_settings` | Python application | `site_id` → site (cascade); `python_version` VARCHAR(16) NN; `port` INTEGER NN; `app_socket` BOOLEAN NN DEFAULT 1 | UNIQUE `site_id`; partial UNIQUE `port` `WHERE app_socket = 0` |
| `w3panel_site_domain` | associated domains (aliases) | `site_id` → site (cascade); `name` VARCHAR(255) NN (lowercase, `*.domain` for a wildcard); `redirect` INTEGER NN DEFAULT 0 (301 to the primary domain); `created_at` | UNIQUE `name`; index `site_id`. Uniqueness across `site.domain_name` and the aliases is checked by the code (`sitecreate`, `siteops`) |
| `vhost_template` | vhost templates | `name` VARCHAR(255) NN; `template` CLOB NN; `root_directory`, `php_version` VARCHAR(255); `varnish_cache_settings` CLOB; `type` INTEGER NN (1 system, 100 custom, `internal/vhosttpl/vhosttpl.go`) | UNIQUE `name`; no key to `site` (the template is copied into `site.vhost_template`) |
| `cron_job` | a site's cron jobs | `site_id` → site (cascade); `minute`, `hour`, `day`, `month`, `weekday` VARCHAR(16) NN; `command` VARCHAR(255) NN | index `site_id` |
| `w3panel_site_limits` | changed resource limits | `site_id` PK → site (cascade); `memory_mb`, `cpu_percent`, `tasks_max` INTEGER NN; `disk_mb` INTEGER NN DEFAULT 0 (0: unlimited); `updated_at` | no row: default values |
| `w3panel_site_disk_quota` | disk quota state | `site_id` PK → site (cascade); `used_kib`, `soft_kib`, `hard_kib` INTEGER NN; `grace_until` DATETIME; `level` INTEGER NN DEFAULT 0 (0 to 3); `alerted_level` INTEGER NN DEFAULT 0; `updated_at` | written by `wpanelctl quota:check` |
| `w3panel_site_redis` | Redis enabled | `site_id` PK → site (cascade); `max_memory_mb` INTEGER NN; dates | no row: Redis disabled |
| `w3panel_site_redis_limit` | Redis limit set by the administrator | `site_id` PK → site (cascade); `updated_at`; `max_memory_mb` INTEGER NN | no row: `config.redis_default_max_memory_mb` |
| `w3panel_site_page_cache` | nginx page cache | `site_id` PK → site (cascade); `controller` VARCHAR(32) NN; `enabled` INTEGER NN DEFAULT 0; `purge_token` VARCHAR(128) NN; `cache_lifetime` INTEGER NN (seconds); `excludes`, `excluded_params` TEXT NN DEFAULT '[]' (JSON); `size_mib` INTEGER; `updated_at` | the database is the reference; `~/.wpanel-cache/settings.json` is a copy of it |
| `w3panel_site_proxy_cache` | cache zone of a configured reverse proxy | `site_id` PK → site (cascade); `size_mib` INTEGER (NULL: default size of the server); `updated_at` DATETIME NN | one row when the vhost of the site names its zone; written and removed by the core (`internal/siteproxy`) in the transaction of the vhost; `w3panel-root cache zones` declares the zone with those of the page cache ([../modules/reverse-proxy.md](../modules/reverse-proxy.md)) |
| `w3panel_site_proxy` | configuration of a reverse proxy, from which W3Panel takes the vhost (G-488) | `site_id` PK → site (cascade); `document` TEXT NN (JSON in service); `previous` TEXT NN DEFAULT '' (previous document); `updated_by` VARCHAR(180) NN DEFAULT ''; `created_at`, `updated_at` DATETIME NN | no row: simple reverse proxy or manual vhost, nothing to read here; written and erased by `internal/siteproxy` in the transaction of the vhost; while it exists, the vhost and the address of the site cannot be changed by hand ([../modules/reverse-proxy.md](../modules/reverse-proxy.md)) |
| `w3panel_site_mcp_domain` | MCP access through the domain of the site (G-504) | `site_id` PK → site (cascade); `created_by` VARCHAR(180) NN DEFAULT ''; `created_at` DATETIME NN | no row: off; written and removed by `sitemcp.Service.Set` |
| `w3panel_site_action` | custom actions | `site_id` → site (cascade); `label` VARCHAR(40) NN; `directory` VARCHAR(1024) NN DEFAULT ''; `commands` TEXT NN; `last_state` VARCHAR(16) NN DEFAULT '' (`running`, `success`, `failure`); `last_started_at`, `last_finished_at` DATETIME; `last_user` VARCHAR(255) NN DEFAULT ''; `last_output` TEXT NN DEFAULT '' | index `site_id` |
| `w3panel_site_operation` | a site's last long-running operation, per kind | `site_id` → site (cascade); `kind` VARCHAR(32) NN (e.g. `permissions-convert`); `status` VARCHAR(16) NN (`running`, `succeeded`, `failed`, `interrupted`); `lines`, `error` TEXT NN DEFAULT ''; `user_name` VARCHAR(255) NN; `created_at`; `finished_at`, `dismissed_at` DATETIME | UNIQUE (`site_id`, `kind`) |
| `w3panel_site_uptime` | uptime probe | `site_id` PK → site (cascade); `up` INTEGER NN DEFAULT 1; `failures` INTEGER NN DEFAULT 0; `last_code` INTEGER NN DEFAULT 0; `last_error` TEXT NN DEFAULT ''; `down_since` DATETIME; `alerted` INTEGER NN DEFAULT 0; `checked_at` DATETIME NN | written every minute by `uptime.Checker` |
| `w3panel_site_sqlite` | linked SQLite3 databases | `site_id` → site (cascade); `path` VARCHAR(4096) NN (relative to the site folder); `created_at`; `created_by` VARCHAR(255) NN DEFAULT '' | UNIQUE (`site_id`, `path`); the file itself is never touched ([../modules/sql-databases.md](../modules/sql-databases.md)) |
| `w3panel_app_operation` | application updates (Settings > Applications) | `id` VARCHAR(32) PK (identifier given by `w3panel-root`); `application` VARCHAR(100) NN; `reference` VARCHAR(128) NN; `user_name` VARCHAR(255) NN; `user_role` VARCHAR(64) NN; `status` VARCHAR(32) NN; `message` TEXT NN DEFAULT ''; `finished_at` DATETIME; dates | index `status`; the details stay in `/var/lib/w3panel/apps` |

### 7.4 Site access (SSH, SFTP, FTPS)

| Table | Role | Columns | Keys, indexes |
|---|---|---|---|
| `w3panel_site_access` | a site's access | `site_id` PK → site (cascade); `ssh`, `sftp` INTEGER NN (always equal since migration 28); `ftp` VARCHAR(8) NN `CHECK (ftp IN ('ftps', 'ftp', 'off'))`; `password` INTEGER NN DEFAULT 0 (SSH/SFTP password login allowed) | — |
| `w3panel_site_login` | login of the site account | `site_id` PK → site (cascade); `ssh_keys` TEXT NN DEFAULT '' (one public key per line); `password_set` INTEGER NN DEFAULT 0; `ftp_password_hash` TEXT NN DEFAULT '' (bcrypt, `<account>.ftp` account); `ssh_password_hash` TEXT NN DEFAULT '' (bcrypt, only used to refuse an identical FTPS password); `updated_at` | no row: `sshd` refuses the account |
| `w3panel_ftp_account` | additional FTPS accounts (at most 20 per site, main account included, checked by the code) | `site_id` → site (cascade); `name`, `directory`, `password_hash` (bcrypt) TEXT NN; `unavailable` TEXT NN DEFAULT ''; dates | UNIQUE (`site_id`, `name`); index `site_id` |
| `ssh_user`, `ftp_user`, `w3panel_sftp_user` | separate accounts from before the single account per site | `site_id` → site (cascade); `user_name` (unique); `ssh_keys`; `home_directory` (FTP); `password_set` (SFTP) | UNIQUE `user_name`; index `site_id`. Still read for the conversion and the checks (`internal/siteusers/legacy.go`, `internal/webaccess`) |

### 7.5 Certificates and ACME

| Table | Role | Columns | Keys, indexes |
|---|---|---|---|
| `certificate` | a site's certificates | `site_id` → site (cascade); `uid` VARCHAR(64) NN; `expires_at` DATETIME NN; `default_certificate` BOOLEAN NN; `type` VARCHAR(64) NN (`1` self-signed, `2` Let's Encrypt, `3` imported); `csr` CLOB; `private_key` CLOB NN (PEM, encrypted); `certificate` CLOB NN; `certificate_chain` CLOB; `challenge_type` VARCHAR(16) (NULL: HTTP-01; `dns-01`); dates | UNIQUE `uid`; index `site_id`; `site.certificate_id` points to the active certificate |
| `w3panel_dns_order` | open manual DNS-01 order (one per site) | `site_id` → site (cascade); `domains`, `order_url`, `challenges` (JSON) TEXT NN; `expires_at` DATETIME; `status` VARCHAR(16) NN (`pending`, `invalid`); `renew_certificate_id` → certificate (null); `last_error` TEXT; dates | UNIQUE `site_id` |
| `w3panel_certificate_order` | orders requested by a person (limit per site) | `site_id` → site (cascade); `created_at` | index (`site_id`, `created_at`) |
| `w3panel_acmedns_account` | a site's ACME-DNS accounts | `site_id` → site (cascade); `record_name` VARCHAR(255) NN; `username` VARCHAR(64) NN; `password` TEXT NN (encrypted); `subdomain` VARCHAR(64) NN; `fulldomain` VARCHAR(255) NN; `cname_ok` INTEGER NN DEFAULT 0; `cname_checked_at` DATETIME; `created_at` | UNIQUE (`site_id`, `record_name`) |
| `w3panel_acmedns_panel_account` | ACME-DNS account of the panel domain | same columns, without `site_id` | UNIQUE `record_name` |

The ACME account key is in `config.le_private_key` (encrypted PEM, generated at the first issuance, `certs.Manager.AccountKey`). Details: [../modules/certificates.md](../modules/certificates.md).

### 7.6 Site SQL databases

| Table | Role | Columns | Keys, indexes |
|---|---|---|---|
| `database_server` | registered SQL servers (MariaDB, PostgreSQL) | `is_active`, `is_default` BOOLEAN NN; `engine`, `version` VARCHAR(64) NN; `host`, `user_name` VARCHAR(255) NN; `password` CLOB NN (encrypted); `certificate` CLOB; `port` INTEGER NN; dates | UNIQUE (`host`, `port`, `user_name`) (migration 5) |
| `database` | a site's databases | `site_id` → site (cascade); `database_server_id` → database_server (cascade); `name` VARCHAR(255) NN; dates | UNIQUE `name`; index `site_id`, `database_server_id` |
| `database_user` | SQL users of a database | `database_id` → database (cascade); `user_name` VARCHAR(255) NN; `password` CLOB NN (encrypted); `permissions` VARCHAR(64) NN; dates | UNIQUE `user_name`; index `database_id` |
| `w3panel_database_free_user` | SQL users of a site kept after the deletion of their database | `site_id` → site (cascade); `database_server_id` → database_server; `database_name` (deleted database), `user_name` VARCHAR(255) NN; `password` CLOB NN (encrypted); `permissions` VARCHAR(64) NN; dates | UNIQUE `user_name`; index `site_id` |

Details: [../modules/sql-databases.md](../modules/sql-databases.md).

### 7.7 Site and server security

| Table | Role | Columns | Keys, indexes |
|---|---|---|---|
| `basic_auth` | a site's HTTP authentication | `is_active` BOOLEAN NN; `user_name`, `password` VARCHAR(128) (hashed password); `whitelisted_ips` CLOB; dates | no key to `site`: attached through `site.basic_auth_id` |
| `blocked_ip`, `blocked_bot` | a site's blocked addresses and bots | `site_id` → site (cascade); `ip` / `name` VARCHAR(128) NN; dates | index `site_id` |
| `w3panel_site_waf` | a site's web application firewall | `site_id` PK → site (cascade); `mode` VARCHAR(16) NN (`off`, `detection`, `blocking`); `profile` VARCHAR(16) NN (`none`, `wordpress`, `nextcloud`, `drupal`); dates | no row: off |
| `w3panel_site_waf_exclusion` | removed CRS rules | `site_id` → site (cascade); `rule_id` INTEGER NN; `path` VARCHAR(255) NN DEFAULT '' (empty: whole site); `note` VARCHAR(255) NN DEFAULT ''; `created_at` | UNIQUE (`site_id`, `rule_id`, `path`) |
| `w3panel_site_login_limit` | limit on login form submissions | `site_id` PK → site (cascade); `enabled` BOOLEAN NN DEFAULT 0; `path` VARCHAR(255) NN DEFAULT ''; `attempts` INTEGER NN DEFAULT 5; dates | — |
| `firewall_rule` | server firewall rules (UFW), source of truth | `port_range`, `source` VARCHAR(255) NN; `description` VARCHAR(255); dates | —; 8 initial rows |
| `antivirus_scan` | a site's scans | `site_id` → site (cascade); `kind` VARCHAR(16) NN (`full`, `incremental`); `status` VARCHAR(16) NN (`queued`, `running`, `clean`, `infected`, `error`, `postponed`); `requested_by` VARCHAR(180); `created_at`; `started_at`, `finished_at` DATETIME; `files`, `skipped`, `found` INTEGER NN DEFAULT 0; `signatures` VARCHAR(255); `message` CLOB | index (`site_id`, `id`), `status` |
| `antivirus_finding` | detected files | `site_id` → site (cascade); `scan_id` → antivirus_scan (null); `path` VARCHAR(4096) NN; `signature` VARCHAR(255) NN; `status` VARCHAR(16) NN (`detected`, `quarantined`, `restored`, `deleted`, `ignored`); `first_seen_at`, `last_seen_at`, `updated_at` DATETIME NN; `quarantine_id`, `sha256` VARCHAR(64) | index (`site_id`, `status`) |
| `antivirus_site` | antivirus exclusions | `site_id` PK → site (cascade); `exclusions` CLOB NN DEFAULT ''; `updated_at` | — |

Details: [../modules/site-security.md](../modules/site-security.md).

### 7.8 Monitoring, notifications and log

| Table | Role | Columns | Keys, indexes |
|---|---|---|---|
| `instance_cpu`, `instance_memory` | per-minute server metrics (`w3paneld`) | `created_at`; `value` INTEGER NN (%) | index `created_at` (migration 17) |
| `instance_disk_usage` | disk usage | `created_at`; `disk` VARCHAR(32) NN; `value` INTEGER NN | index (`disk`, `created_at`) |
| `instance_load_average` | load average | `created_at`; `period` INTEGER NN; `value` NUMERIC(5, 2) NN | index (`period`, `created_at`) |
| `w3panel_site_cpu` | a site's CPU, per minute | `site_id` → site (cascade); `created_at`; `value` REAL NN (% of the machine) | index (`site_id`, `created_at`), `created_at` |
| `w3panel_site_memory` | a site's resident memory, per minute | `site_id` → site (cascade); `created_at`; `value` INTEGER NN (bytes) | same |
| `w3panel_site_disk_usage` | space used by a site's folder, per day | `site_id` → site (cascade); `created_at`; `value` INTEGER NN (bytes) | index (`site_id`, `created_at`) |
| `notification` | panel notifications (basis of the alerts) | `hash` VARCHAR(255) NN (fingerprint of the subject); `severity` INTEGER NN; `subject` VARCHAR(255) NN; `message` CLOB NN; `url` VARCHAR(255) (link to the Logs page, set by `logs:watch`); `is_read` BOOLEAN NN; `local_only` BOOLEAN NN DEFAULT 0 (never sent); `resolves` INTEGER → notification (null) (recovery message linked to the alert); dates | index (`hash`, `created_at`) |
| `alert_delivery` | delivery queue, one row per notification and per channel | `notification_id` INTEGER NN → notification (cascade); `channel` VARCHAR(16) NN (`email`, `webhook`); `state` VARCHAR(16) NN DEFAULT 'pending' (`pending`, `sent`, `failed`, `cancelled`); `attempts` INTEGER NN DEFAULT 0; `next_try` DATETIME NN; `created_at`; `sent_at` DATETIME; `last_error` VARCHAR(500) NN DEFAULT '' | UNIQUE (`notification_id`, `channel`); index (`state`, `next_try`) |
| `alert_condition` | ongoing problems seen by `monitor:check` and `tasks:check` | `source` VARCHAR(32) NN; `hash`, `subject` VARCHAR(255) NN; `opened_at`, `last_seen`, `notified_at` DATETIME NN; `clean_passes` INTEGER NN DEFAULT 0 | UNIQUE (`source`, `hash`) |
| `event` | audit log (actions of the panel, of `wpanelctl` and of the API) | `created_at`; `user_name`, `user_role`, `event_name` VARCHAR(255) NN; `event_data` CLOB; `source_ip_address` VARCHAR(255); `user_agent` CLOB | index `created_at` (migration 4); written by `account.RecordEvent` |

Details: [../modules/monitoring.md](../modules/monitoring.md).

### 7.9 Settings and modules

| Table | Role | Columns | Keys, indexes |
|---|---|---|---|
| `config` | key-value settings of the panel | `"key"` VARCHAR(128) NN; `value` CLOB NN | UNIQUE `"key"`; written by `INSERT … ON CONFLICT("key") DO UPDATE` |
| `w3panel_module_migration` | module migrations | see §5 | PK (`module`, `version`) |
| `w3panel_module_site` | modules allowed per site | `module` VARCHAR(32); `site_id` → site (cascade); `created_at` DATETIME NN | PK (`module`, `site_id`); index `site_id`. No row: module not allowed on the site. |
| `w3panel_extmodule` | installed external modules | `id` VARCHAR(20); `name`, `version` NN; `previous_version` (empty: none); `permissions`, `fetch_hosts`, `archive_hosts` TEXT (approved JSON arrays); `enabled` INTEGER; `installed_at`, `updated_at` DATETIME NN | PK `id` |
| `w3panel_extmodule_job` | jobs of external modules (30 days after they end) | `id` VARCHAR(64); `module`, `name`, `user_id`, `user_name`, `user_role` NN; `label`, `text`, `error_code`, `error_text`; `state` (`running`, `undoing`, `done`, `failed`); `step`, `steps`; `result` TEXT (JSON); `secrets` TEXT (encrypted, erased once read or after 24 h); `undo` (empty, `failed`, `abandoned`); `api_key_id`, `api_key_name` (API key that started it; empty: panel); `secret_names` (JSON, kept after the secrets are read); `created_at`, `finished_at` | PK `id`; index (`state`), (`api_key_id`, `created_at`) |
| `w3panel_extmodule_site` | sites created by external modules | `module`, `job_id`, `domain_name`, `site_user`, `created_at` NN; `site_id` → site (cascade; empty during the creation) | UNIQUE (`site_id`); index (`job_id`) |

Families of `config` keys found in the code (non-exhaustive list; reference: [../configuration/configuration.md](../configuration/configuration.md)): `remote_backup_*` (remote backup), `w3panel_alerts_settings` (JSON of the alerts) and `w3panel_alerts_cursor`, `w3panel_alerts_repeat_hours`, `w3panel_log_watch`, `w3panel_task_last_<task>` / `w3panel_task_watch_<task>` (task freshness, `internal/taskstate`), `module.<name>.enabled` and `module.console.*`, `loginprotection.*`, `waf_*`, `site_access_default_*`, `acmedns_enabled`, `custom_domain*`, `le_private_key`, cloud provider keys (`hetzner_api_token`, `aws_*`…), `host_rebuild_journal` (resumption of `w3panel-rebuild`), `monitor_oom_kill_last`, `instance_uid`, `release_channel`.

## 8. Module tables

Created by the module migrations (§5), only once the module has been enabled at least once.

| Table | Module | Role | Columns | Keys, indexes |
|---|---|---|---|---|
| `w3panel_git_key` | git | a site's Ed25519 SSH keys | `site_id` → site (cascade); `name` VARCHAR(64) NN; `public_key` TEXT NN; `fingerprint` VARCHAR(128) NN; `private_key` TEXT NN (encrypted with the application secret, and additionally with a passphrase if `has_passphrase`); `has_passphrase` INTEGER NN DEFAULT 0; `created_by` VARCHAR(180) NN; `created_at`; `write_access` INTEGER NN DEFAULT 0 (push key) | UNIQUE (`site_id`, `name`) |
| `w3panel_site_git` | git | repository linked to a site (one per site) | `site_id` PK → site (cascade); `provider` VARCHAR(16) NN; `private` INTEGER NN DEFAULT 0; `url` VARCHAR(512) NN (without credentials); `key_id` → w3panel_git_key (no action: a key in use cannot be deleted); `directory` VARCHAR(1024) NN; `branch` VARCHAR(255) NN; `host_fingerprint` VARCHAR(128); `last_pull_at` DATETIME; `last_pull_commit` VARCHAR(64); `state` VARCHAR(16) DEFAULT 'connected'; `known_hosts`, `commands` TEXT NN DEFAULT ''; `owner` VARCHAR(8) NN DEFAULT '' (`client`, `host`); `public` INTEGER NN DEFAULT 0; dates | — |
| `w3panel_git_operation` | git | operation history (last 200 per site, purged in `internal/modules/git/store.go`) | `site_id` → site (cascade); `user_name` VARCHAR(180) NN; `provider`, `url`, `branch`; `kind`, `result` VARCHAR(16) NN; `started_at` DATETIME NN; `duration_ms` INTEGER; `commit_before`, `commit_after` VARCHAR(64); `message` TEXT | index (`site_id`, `started_at`) |
| `w3panel_git_identity` | git | author of commits made from the panel | `site_id` PK → site (cascade); `name` VARCHAR(100) NN; `email` VARCHAR(254) NN; `updated_by` VARCHAR(180) NN; `updated_at` | — |
| `w3panel_mcp_token` | mcp | access tokens of MCP clients | `site_id` → site (cascade); `user_id` → user (cascade); `public_id` VARCHAR(16) NN UNIQUE; `secret_hash` VARCHAR(64) NN (SHA-256); `name` VARCHAR(64) NN; `created_at`, `expires_at` DATETIME NN; `last_used_at`, `revoked_at` DATETIME; `revoked_by` VARCHAR(180) NN DEFAULT ''; `read_only` INTEGER NN DEFAULT 0; `access` VARCHAR(8) NN DEFAULT 'read' (`read`, `write`, `full`) | UNIQUE `public_id`; index `site_id`, `user_id` |
| `w3panel_mcp_log` | mcp | tool calls (90 days) | `site_id` → site (cascade); `token_public_id` VARCHAR(16) NN; `token_name` VARCHAR(64) NN; `user_name` VARCHAR(180) NN; `tool` VARCHAR(64) NN; `path` VARCHAR(4096) NN DEFAULT ''; `result` VARCHAR(64) NN; `ip` VARCHAR(45) NN DEFAULT ''; `created_at` | index (`site_id`, `created_at`) |
| `w3panel_staging` | staging | staging site of a site (one per production) | `production_id` PK → site (cascade); `staging_id` NN → site (cascade); `excludes` TEXT NN DEFAULT '[]' (excluded directories, JSON); `result` TEXT NN DEFAULT '' (report of the last copy, JSON, no password); `created_by` VARCHAR(180) NN; `created_at` DATETIME NN; `copied_at` DATETIME | UNIQUE `staging_id` |
| `w3panel_staging_operation` | staging | last operation of each production site | `production_id` PK → site (cascade); `kind`, `status` VARCHAR(16) NN; `error`, `detail` TEXT NN DEFAULT ''; `user_name` VARCHAR(180) NN; `started_at` DATETIME NN; `finished_at` DATETIME | — |

Revoking an MCP token (state on disk, G-428): `mcp.Store.Revoke` deletes the row; the log keeps the public ID and the name. Details: [../modules/optional-modules.md](../modules/optional-modules.md), [../modules/optional-modules.md](../modules/optional-modules.md).

## 9. Sensitive data

Encryption: `internal/secret` (Defuse v2 format, password mode: PBKDF2-SHA256 100,000 iterations, AES-256-CTR, HMAC-SHA256), with the application secret read from `app.secret_file` (`/etc/w3panel/app_secret`, root:wpanel 0640). Losing this file makes every encrypted value unreadable (L266).

| Data | Storage | Protection |
|---|---|---|
| password of the SQL servers, of the sites' SQL users | `database_server.password`, `database_user.password`, `w3panel_database_free_user.password` | encrypted (`databases.Service`) |
| password of the ACME-DNS accounts | `w3panel_acmedns_*account.password` | encrypted (`acmedns.Service.Ensure`) |
| SMTP password, OAuth tokens, alert webhook secret | `config.w3panel_alerts_settings` (JSON) | encrypted fields (`internal/alerts`) |
| remote backup secrets (`secret_access_key`, `service_account`, `password`, `refresh_token`) | `config.remote_backup_*` | encrypted, `enc:` prefix (`remotebackup.Service.store`); a value without the prefix is read as plain text |
| a site's Git private key | `w3panel_git_key.private_key` | encrypted, plus optional passphrase |
| password of the panel accounts | `user.password` | Argon2id hash |
| the site's FTPS and SSH passwords | `w3panel_site_login.*_hash`, `w3panel_ftp_account.password_hash` | bcrypt |
| a site's HTTP authentication | `basic_auth.password` | hashed |
| secrets of API keys and MCP tokens | `api_key.secret_hash`, `w3panel_mcp_token.secret_hash` | SHA-256 only (256-bit random secret) |
| session ID | `w3panel_session.id_hash` | SHA-256 |
| private key of the sites' certificates | `certificate.private_key` | encrypted, `enc:` prefix (`certs.Manager`, `sitecreate`); plain text in `/etc/nginx/ssl-certificates` (root, 0600) |
| ACME account key | `config.le_private_key` | encrypted, `enc:` prefix (`certs.Manager.AccountKey`) |
| accounts' TOTP secret | `user.mfa_secret` | encrypted, `enc:` prefix (`account.Service`); the value of an account without two-factor authentication is plain text and never used |
| cloud provider credentials | `config` (`hetzner_api_token`, `aws_secret_access_key`…) | encrypted, `enc:` prefix (`cloud.Service`); `aws_access_key`, which is not secret, stays in plain text |

`enc:` prefix (`secret.Seal`, `secret.Open`): a value without the prefix comes from an earlier version and is read as plain text, until `db encrypt-secrets` (§3). Without `app_secret`, nothing is written in plain text: the operation fails.

Copies of the database (`db backup`, `db snapshot`) are written at 0600 and do not give these secrets away without `app_secret`, except those made before the conversion (L398). The system archive contains the database **and** `app_secret`: it is always encrypted with `age`, and is not made without a configured public key.

## 10. Transactions, locks and concurrent access

### 10.1 Who writes to the panel database

| Process | Account | Main writes |
|---|---|---|
| `w3panel serve` | `wpanel` | everything the interface does; sessions; uptime probe (every minute); alert delivery (`alert_delivery`, every 30 s and whenever a notification is added); completion of application updates |
| `w3panel-api serve` | `wpanel` | same use cases as the panel (panel database); audit, idempotency and jobs (API database) |
| `w3paneld` | `wpanel` | one transaction per minute: `instance_*`, `w3panel_site_cpu`, `w3panel_site_memory` (`metrics.Daemon`); `ReadWritePaths` limited to the data folder |
| `wpanelctl` | `wpanel` (through `wpanelctlWrapper`, even when started by root) | cron jobs and administration commands ([../api/cli.md](../api/cli.md), [../api/cli.md](../api/cli.md)) |
| `w3panel db …`, `metrics site-disk` | `wpanel` (cron, `w3panel-setup` through `runuser -u wpanel`) | migrations, purges, disk measurement |

### 10.2 Transactions

- `store.DB.InTx(ctx, fn)`: `BeginTx` (hence `BEGIN IMMEDIATE`), `Rollback` if `fn` fails, otherwise `Commit`. Used in particular by `account` (account creation, deletion), `sitecreate.Create` (site row and settings), `siteops` (deletion, domains, limits), `certs`, `databases`, `cronjobs`, `firewall`, `waf`, `sitesecurity`, `siteusers`, `alerts`, `notify.conditions`, `remotebackup`, `diskquota`, `uptime`, `metrics.Daemon`, `module` and the migrations.
- System operations (Linux account, vhost, pool) are not part of the SQL transaction: the order "system then database" or "database then system" and the undo stack are specific to each use case (see [../modules/sites.md](../modules/sites.md) and [../architecture/flows.md](../architecture/flows.md)).
- Long purges: `store.DB.DeleteInBatches` deletes in batches of 5000 rows (`store.PurgeBatch`), each batch in its own implicit transaction, with a 10 ms pause (`store.PurgePause`) to let the other processes through. Used by `monitoring:data:clean` and `sitemetrics.Clean`.

### 10.3 Locks

| Lock | Mechanism | Scope |
|---|---|---|
| SQLite write lock | `BEGIN IMMEDIATE` + `busy_timeout` | every write; another writer waits up to `busy_timeout_ms`, then fails with `SQLITE_BUSY` ("database is locked") |
| per-site lock | `flock` on `/var/lib/w3panel/site-locks/<account>.lock` (`internal/sitelock`, 5 s wait, `sitelock.ErrBusy`) | deletion, restore, certificate, domains, settings that rewrite the vhost or the PHP pool, limits, permissions, cron, databases, WordPress; `site.Repo.Lock` rereads the site under the lock (`sitelock.ErrGone` if it has disappeared) |
| site creation | `flock` on `<database folder>/site-create.lock` (`sitecreate.LockFileName`) | one creation at a time, across panel, API and `wpanelctl` |
| periodic tasks | non-blocking `flock` on `<database folder>/monitor-check.lock`, `quota-check.lock`, `antivirus.lock` (`cli.periodicLock`) | an unfinished run makes the next one skip ("The previous run is still in progress: skipped.") |
| remote backup | `<database folder>/remote-backup.lock` (`services.Build`) | one backup at a time |
| nginx configuration | `/var/lib/w3panel/nginx.lock` (root:wpanel 0660) | "write, `nginx -t`, reload" |
| FTPS accounts | `/var/lib/w3panel/ftp-users.lock` (root:wpanel 0660) | writing of the ProFTPD users file |

In `delete` journal mode, a read never sees a half-done write, but a long write makes reads wait during its commit: this is the reason for the batched purges. The API database receives one audit write per authenticated request (L283).

## 11. Retention and purges

| Data | Retention | Where |
|---|---|---|
| `instance_*`, `w3panel_site_cpu`, `w3panel_site_memory`, `w3panel_site_disk_usage` | 24 h (each site's last disk measurement is kept) | `wpanelctl monitoring:data:clean` (cron 03:10), `sitemetrics.Clean` |
| `event` | 365 days | `w3panel db purge-events --keep-days 365` (cron 04:30) |
| `notification` | read: 90 days (`app.NotificationReadDays`); all: 365 days; `alert_delivery` goes with them (cascade) | `db purge-events` |
| `w3panel_session` | inactive for 48 h, or older than 7 days (`session.DefaultAbsolute`) | `wpanelctl app:clean-up:sessions` (cron 06:25) |
| `w3panel_certificate_order` | 1 day | on every request (`internal/certs/orderlimit.go`) |
| `w3panel_git_operation` | last 200 per site | on every operation |
| `w3panel_mcp_log` | 90 days | on every write (`internal/modules/mcp/journal.go`) |
| revoked (old) or expired `w3panel_mcp_token` | 90 days | on creation and on listing (`mcp.Store.purge`) |
| `api_audit`, `api_job`, `api_job_log` (finished jobs) | `api.audit_retention_days` (90) | `w3panel-api` at startup then every 24 h (`api.PurgeAudit`, `jobs.PurgeFinished`); nothing is purged while the API is stopped |
| `api_idempotency` | 24 h (`api.IdempotencyTTL`); request left "in progress": 10 min | on every idempotent request |
| `alert_condition` | closed after runs without the problem | `notify` (`internal/notify/conditions.go`) |

Finding: no age-based purge was found for `antivirus_scan`, `antivirus_finding` and `w3panel_app_operation` (rows removed only along with the site, for the first two).

## 12. Database backup and restore

### 12.1 Consistent copies

Both commands use `VACUUM INTO`: a snapshot of a read transaction, without stopping the panel, the API or `w3paneld`, whatever the journal mode.

| Command | Function | Destination | Specifics |
|---|---|---|---|
| `w3panel db backup [--dir D] [--keep N]` | `app.DBBackup`, `store.Backup` | `D/db-YYYYMMDD-HHMMSS.sq3` (UTC) and, if the API database exists, `D/api/db-….sq3`; default `/opt/w3panel/backups`, `--keep 3` | files at 0600, folder created at 0750; only the `N` most recent copies are kept (`store.pruneBackups`, the other files in the folder are not touched); failure: critical notification "Copy of the panel database failed"; success: `taskstate.PanelDBBackup` (freshness alert at 48 h) |
| `w3panel db snapshot --dir D` | `app.DBSnapshot`, `store.Snapshot` | `D/db.sq3` and `D/w3panel-api.sq3` (same names as the copied databases) | databases opened read-only; destination file already present: error; missing database: skipped. Used by the update (`packaging/release-site/install`, copy in `/var/lib/w3panel/pre-update`) and by the system archive of the remote backup (`packaging/libexec/w3panel-rclone`) |

Schedule (`packaging/cron/w3panel`):

```sh
15 4 * * * wpanel /usr/bin/w3panel --config /etc/w3panel/config.toml db backup --dir /opt/w3panel/backups --keep 3 2>&1 | /usr/bin/systemd-cat -t w3panel-cron
```

Run these commands as `wpanel` (`runuser -u wpanel -- …`), like the cron does: run as root, they would write copies owned by root.

### 12.2 Restore

No command restores a database: it is a manual operation. Based on server recovery ([../installation/installation.md](../installation/installation.md#recovering-a-lost-server)) and the rules of the code:

```sh
systemctl stop w3panel w3panel-api w3paneld
install -o wpanel -g wpanel -m 0600 /opt/w3panel/backups/db-20261208-041500.sq3 /opt/w3panel/htdocs/app/data/db.sq3
runuser -u wpanel -- /usr/bin/w3panel --config /etc/w3panel/config.toml db migrate
runuser -u wpanel -- /usr/bin/w3panel --config /etc/w3panel/config.toml db encrypt-secrets
runuser -u wpanel -- /usr/bin/w3panel --config /etc/w3panel/config.toml db check
systemctl start w3paneld w3panel
```

- A copy older than the binary is brought up to date by `db migrate`; the panel refuses to start as long as a migration is pending.
- A copy from before the secrets were encrypted brings them back in plain text: they stay readable, `db encrypt-secrets` encrypts them.
- Encrypted values can only be read with the same `/etc/w3panel/app_secret` (otherwise: L266).
- Putting the database back does not restore the system state (accounts, vhosts, pools): a site created or deleted after the copy becomes inconsistent. `wpanelctl tasks:check` reports leftovers without a site in the database ("Leftovers of interrupted site operations").
- **Not verified**: this manual restore has no automated test; the rollback of the update (which puts back the `db snapshot` copies) is described in [../installation/installation.md](../installation/installation.md#rolling-back-to-a-previous-version) (limitations: L239).

Site backups and system archive: [../modules/backups.md](../modules/backups.md).

## 13. Other data on disk

The files put in place by the package are in [../installation/installation.md](../installation/installation.md#installed-files). Summary of what concerns the panel's data, from `packaging/w3panel-setup`:

| Path | Owner, mode | Content |
|---|---|---|
| `/opt/w3panel/` | `wpanel:wpanel` 0750 | home folder of `wpanel`; `/home/wpanel` is a link to it (G-313) |
| `/opt/w3panel/htdocs/app/data/` | `wpanel` 0750 | `db.sq3`, `w3panel-api.sq3`, `setup_token` (0600, until the first account is created), lock files (`site-create.lock`, `monitor-check.lock`, `quota-check.lock`, `antivirus.lock`, `remote-backup.lock`) |
| `/opt/w3panel/htdocs/app/files/var/` | `wpanel` 0750 | autologin tokens (`app.autologin_token_dir`) |
| `/opt/w3panel/backups/` | `wpanel` 0750 | copies from `db backup` (and `api/`) |
| `/opt/w3panel/services/nginx/ssl-certificates/` | `wpanel` 0750 | certificate and key of the panel, of the custom domain |
| `/opt/w3panel/services/nginx/basic-auth/` | `wpanel` 0750 | credentials of the panel's HTTP authentication |
| `/etc/w3panel/` | `root:wpanel` 0751 | `config.toml` and `app_secret` (0640 `root:wpanel`), `redis/<account>.conf`, `php-forbidden-extensions`, `php-fpm/<version>/<key>.conf` (site pools) |
| `/var/lib/w3panel/` | root 0755 | `acme/` (HTTP-01 challenges of the panel domain), `site-locks/` (`root:wpanel` 0770), `nginx.lock`, `ftp-users.lock`, `apps/`, `php-versions/`, `postgresql/`, `pre-update/` (copies from the last update, 0700), `quarantine/` (antivirus), markers (`data-dir-moved`, `version-check-enabled`), refused copies (`sudoers-w3panel.refuse`, `cron.d-w3panel.old`) |
| `/var/lib/w3panel-acmedns/state.json` | `w3panel-acmedns` account, 0600 | state of the ACME-DNS server |
| `/var/log/w3panel/` | root 0755 | `nginx/<account>/` (site logs), `modsecurity/` (web application firewall audit) |
| `/home/<account>/` | site account | site files, `logs/php/`, `.wpanel-cache/settings.json` (copy of the page cache settings) |

Logs and their rotation: [../operations/operations.md](../operations/operations.md).
