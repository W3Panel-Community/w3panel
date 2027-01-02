# Modèle de données

[English](../../en/data/data-model.md) · **Français**

État du code au 2 janv. 2027 (version 0.65.0). Ce document décrit les bases SQLite de W3Panel : fichiers, ouverture, schéma, migrations, tables, transactions, accès concurrents, sauvegarde et autres données sur disque. Les réglages rangés dans la table `config` sont décrits dans [../configuration/doc_configuration.md](../configuration/doc_configuration.md).

Sommaire :

1. [Bases et fichiers](#1-bases-et-fichiers)
2. [Ouverture d'une base](#2-ouverture-dune-base)
3. [Migrations de la base du panneau](#3-migrations-de-la-base-du-panneau)
4. [Contrôle du schéma : `db check`](#4-contrôle-du-schéma--db-check)
5. [Migrations des modules](#5-migrations-des-modules)
6. [Base de l'API](#6-base-de-lapi)
7. [Tables de la base du panneau, par domaine](#7-tables-de-la-base-du-panneau-par-domaine)
8. [Tables des modules](#8-tables-des-modules)
9. [Données sensibles](#9-données-sensibles)
10. [Transactions, verrous et accès concurrents](#10-transactions-verrous-et-accès-concurrents)
11. [Rétention et purges](#11-rétention-et-purges)
12. [Sauvegarde et restauration des bases](#12-sauvegarde-et-restauration-des-bases)
13. [Autres données sur disque](#13-autres-données-sur-disque)

## 1. Bases et fichiers

| Base | Chemin par défaut | Clé de `config.toml` | Créée par | Ouverte par |
|---|---|---|---|---|
| Base du panneau | `/opt/w3panel/htdocs/app/data/db.sq3` | `database.path` | `w3panel db migrate --create` (installation neuve, `w3panel-setup`) | `w3panel serve`, `w3panel-api serve`, `w3paneld`, `wpanelctl`, sous-commandes `w3panel db …` et `w3panel metrics site-disk` |
| Base de l'API | `/opt/w3panel/htdocs/app/data/w3panel-api.sq3` | `api.database_path` | première ouverture par `app.OpenAPIStore` (panneau ou API) | `w3panel serve` (page des clés d'API), `w3panel-api` (service et sous-commandes `keys`, `jobs active`), `wpanelctl user:delete` (révocation des clés), `w3panel db backup` / `db snapshot` |

Les deux fichiers sont dans le même dossier, `/opt/w3panel/htdocs/app/data` (créé par `w3panel-setup` sous l'identité de `wpanel`, mode 0750). Le délai d'attente des verrous est commun : `database.busy_timeout_ms` (5000 par défaut, `internal/config/config.go`, surchargeable par `W3PANEL_DATABASE_BUSY_TIMEOUT_MS`).

Le serveur ACME-DNS intégré (`cmd/w3panel-acmedns`) n'utilise pas SQLite : son état est un fichier JSON, `/var/lib/w3panel-acmedns/state.json` (option `--state`). `w3panel-root` n'ouvre aucune base.

**Non vérifié** : le mode du fichier `db.sq3` créé par `db migrate --create` (il dépend du masque de création du processus lancé par `runuser`) ; le dossier parent, en 0750 `wpanel:wpanel`, le ferme aux autres comptes. La reprise d'un serveur (`w3panel-rebuild`) remet les bases en `wpanel`, 0600.

## 2. Ouverture d'une base

Toutes les bases passent par `store.Open` (`internal/store/store.go`), pilote `modernc.org/sqlite` v1.61.0 (SQLite compilé en Go, sans cgo). La chaîne de connexion est construite ainsi :

```go
q.Set("mode", mode)                          // ro, rw, ou rwc avec Options.Create
q.Add("_pragma", "foreign_keys(1)")
q.Add("_pragma", fmt.Sprintf("busy_timeout(%d)", o.BusyTimeout.Milliseconds()))
q.Set("_txlock", "immediate")
```

| Règle | Effet | Source |
|---|---|---|
| `foreign_keys(1)` à chaque connexion | les `ON DELETE CASCADE` / `SET NULL` s'appliquent (suppression d'un site, d'un compte) | `store.Open` |
| `busy_timeout` | une connexion qui trouve la base verrouillée attend jusqu'à ce délai avant `SQLITE_BUSY` | `store.Open`, `config.Database.BusyTimeout` |
| `_txlock=immediate` | toute transaction commence par `BEGIN IMMEDIATE` : le verrou d'écriture est pris d'emblée, pas d'échec au milieu d'une opération | `store.Open`, `DB.InTx` |
| `SetMaxOpenConns(4)`, `SetConnMaxIdleTime(5 min)` | quelques connexions par processus ; SQLite sérialise les écritures | `store.Open` |
| Base absente | erreur `store.ErrMissing` (« base de données absente : … (pour une installation neuve : w3panel db migrate --create) ») ; un fichier n'est créé qu'avec `Options.Create` | `store.Open` |
| Mode de journal | jamais modifié par le code : la base reste dans le mode par défaut de SQLite (`delete`, vérifié sur une base créée par les migrations) ; `db check` l'affiche. Pas de WAL (L283 de [doc_limites-et-constats.md](../developpement/doc_limites-et-constats.md)) | `store.DB.JournalMode`, G-005 |
| Dates | colonnes `DATETIME` écrites en chaîne `store.FormatTime(t)` (`2006-01-02 15:04:05`, UTC), jamais en `time.Time` ; lues par `store.ParseTime` ou converties en `time.Time` par le pilote (C23) | `store.FormatTime` |
| Fonctions SQLite | les migrations n'emploient rien de postérieur à SQLite 3.38 (fonctions JSON comprises) | commentaire de `internal/store/store.go`, C22 |

Exception aux dates : `w3panel_session.created_at` et `last_seen_at` sont des entiers (secondes Unix, `internal/session/session.go`).

`store.Probe` (« database ») exécute `SELECT 1` : c'est le contrôle de la base utilisé par `/healthz` (voir [../exploitation/doc_exploitation.md](../exploitation/doc_exploitation.md)).

## 3. Migrations de la base du panneau

### 3.1 Mécanisme

`store.Migrate` (`internal/store/migrate.go`) applique dans l'ordre :

1. **Version 1, `base_schema`** : `sql/0001_base_schema.sql` (schéma figé, ne pas modifier) puis `sql/0001_base_seed.sql` (419 fuseaux horaires dans `timezone`, 8 règles dans `firewall_rule` : ports 80, 443, 8443 et 22 ouverts en IPv4 et IPv6). Trois cas :
   - aucune table de base : schéma et données créés (« créée ») ;
   - toutes les tables de base présentes : version enregistrée sans rien modifier (« reconnue ») ;
   - une partie seulement : `store.ErrPartialSchema`, rien n'est modifié, code de sortie 2.
2. **Versions 2 à 47** : chaque fichier de `store.Migrations` qui n'est pas encore enregistré, chacun dans sa propre transaction (`DB.InTx`). Une erreur arrête la suite ; les migrations déjà passées restent appliquées.

La table de suivi est créée au besoin dans la transaction de la première migration (`store.record`) :

```sql
CREATE TABLE IF NOT EXISTS w3panel_schema_migrations (
    version INTEGER PRIMARY KEY NOT NULL,
    name TEXT NOT NULL,
    applied_at TEXT NOT NULL
)
```

Règles (G-005, commentaire de `store.Migrations`) : une migration n'ajoute que des tables, index ou colonnes (et parfois des lignes ou des mises à jour de données) ; jamais de suppression ni de renommage de colonne. Les tables ajoutées sont préfixées `w3panel_` (sauf `antivirus_*`, `alert_*`). Le numéro 7 n'existe pas (aucune explication dans le code). Les fichiers SQL sont intégrés au binaire (`//go:embed`).

Qui migre :

| Programme | Comportement |
|---|---|
| `w3panel db migrate [--create]` (`app.DBMigrate`) | applique les migrations, puis celles des modules activés (§5) ; retire le jeton d'installation si un compte existe. Codes : 0, 1 (erreur), 2 (schéma partiel). Lancée par `w3panel-setup` à chaque installation et mise à jour, panneau et API arrêtés |
| `w3panel serve` (`app.serve`) | ne migre jamais : migration en attente → arrêt (« base … : N migration(s) en attente (w3panel db migrate) ») ; écart bloquant au schéma → arrêt (« schéma non conforme (N écart(s), voir w3panel db check) ») |
| `w3panel-api serve` (`app.serveAPI`) | même refus si une migration du panneau est en attente |
| `w3paneld` | vérifie seulement la présence de ses tables (`metrics.CheckTables`) ; sans les tables par site (migration 8), il ne mesure que le serveur |

Exemple de sortie (`app.DBMigrate`) :

```sh
$ runuser -u wpanel -- /usr/bin/w3panel --config /etc/w3panel/config.toml db migrate
migration 46 (extmodule_job) : appliquée
migration 47 (extmodule_job_api) : appliquée
migration 48 (database_free_user) : appliquée
migration 49 (site_proxy_cache) : appliquée
module git, migration 4 (publication) : appliquée
```

Base déjà à jour : `base à jour`.

**Conversion des secrets** : `w3panel db encrypt-secrets` (`app.DBEncryptSecrets`) chiffre les secrets écrits en clair par une version d'avant (§9), puis nettoie le fichier de la base (`PRAGMA secure_delete`, `VACUUM`), où SQLite laisse les anciennes valeurs dans ses pages libres. `w3panel-setup` la lance à chaque mise à jour, après les migrations, panneau et API arrêtés, et aussi pendant `w3panel-rebuild` (reprise d'un serveur avec une base ancienne). Elle n'est pas une migration : elle a besoin de `app_secret`. Chaque valeur est relue avant de remplacer l'ancienne ; une valeur déjà chiffrée est passée ; coupée, elle reprend au passage suivant. Codes : 0, 1 (les valeurs restées en clair restent lisibles). Le nettoyage n'est refait qu'après une conversion (repère `config.secrets_cleaned_at`). Durée mesurée sur un poste de développement : 40 s pour 300 certificats, 0,1 s quand il n'y a rien à faire.

### 3.2 Liste des migrations

| Version | Nom | Objet |
|---|---|---|
| 1 | `base_schema` | schéma de base (28 tables) et données initiales |
| 2 | `w3panel_session` | sessions web stockées côté serveur |
| 3 | `w3panel_mfa_state` | dernier pas TOTP accepté (anti-rejeu) |
| 4 | `w3panel_event_index` | index `event(created_at)` |
| 5 | `database_server_port_unique` | unicité des serveurs SQL sur (hôte, port, utilisateur) |
| 6 | `certificate_challenge` | colonne `certificate.challenge_type` |
| 8 | `site_metrics` | mesures processeur, mémoire et disque par site |
| 9 | `dns_order` | commandes Let's Encrypt DNS-01 manuelles en attente |
| 10, 11 | `site_redis`, `site_redis_limit` | Redis d'un site et sa limite mémoire |
| 12 | `site_waf` | pare-feu applicatif par site et exclusions |
| 13 | `user_skin` | thème de chaque compte |
| 14 | `sftp_user` | comptes SFTP (avant le compte unique par site) |
| 15 | `site_login_limit` | limite des tentatives de connexion d'un site |
| 16 | `app_operation` | mises à jour d'applications lancées depuis le panneau |
| 17 | `instance_metrics_index` | index des tables `instance_*` |
| 18 | `site_access` | accès SSH/SFTP/FTP par site (avec reprise des sites existants) |
| 19, 20 | `acmedns_account`, `acmedns_panel_account` | comptes ACME-DNS des sites et du domaine du panneau |
| 21 | `remote_backup_orphan_excludes` | nettoyage de `config.remote_backup_excludes` (fonctions JSON) |
| 22 | `certificate_order` | commandes de certificats (limite 5 par 3 heures) |
| 23 | `app_socket` | colonnes `app_socket` de Node.js et Python, index unique de port partiel |
| 24, 25 | `antivirus`, `antivirus_quarantine` | analyses, détections, exclusions et quarantaine |
| 26 | `site_login` | connexion du compte du site (clés SSH, mot de passe posé) |
| 27 | `site_password` | mot de passe SSH/SFTP par site, hachage FTPS ; réglage `site_access_default_password` |
| 28 | `ssh_sftp_single` | SSH et SFTP ne font qu'un accès (mise à jour de données) |
| 29 | `ftp_accounts` | comptes FTPS en plus du compte principal |
| 30 | `site_operation` | résultat des opérations longues d'un site |
| 31, 32 | `site_limits`, `site_disk_limit` | limites de ressources et seuil de disque |
| 33 | `site_disk_quota` | état du quota de disque |
| 34 | `site_uptime` | sonde de disponibilité |
| 35 | `site_page_cache` | cache de pages de nginx |
| 36 | `module_migration` | suivi des migrations des modules |
| 37 | `site_domain` | domaines associés (alias) |
| 38 | `module_site` | modules permis site par site |
| 39 | `site_file_names` | colonnes `site.names_by_account` et `fpm_by_account` |
| 40 | `php_nodejs` | colonne `php_settings.nodejs_version` |
| 41 | `site_action` | actions personnalisées d'un site |
| 42 | `site_sqlite` | bases SQLite3 liées à un site |
| 43 | `alert_delivery` | file d'envoi des alertes, problèmes en cours, colonnes `notification.local_only` et `resolves` |
| 44 | `site_suspended` | colonnes `site.suspended_at` et `suspended_by` |
| 45 | `extmodule` | table `w3panel_extmodule` |
| 46 | `extmodule_job` | tables `w3panel_extmodule_job`, `w3panel_extmodule_site` |
| 47 | `extmodule_job_api` | colonnes `api_key_id`, `api_key_name`, `secret_names` de `w3panel_extmodule_job` |
| 48 | `database_free_user` | table `w3panel_database_free_user` (utilisateurs SQL sans base) |
| 49 | `site_proxy_cache` | table `w3panel_site_proxy_cache` (zone de cache d'un proxy inverse configuré) |
| 50 | `site_proxy` | table `w3panel_site_proxy` (configuration d'un proxy inverse, un document par site) |
| 51 | `site_mcp_domain` | table `w3panel_site_mcp_domain` (accès MCP par le domaine du site) |

Le commentaire en tête de chaque fichier `internal/store/sql/00NN_*.sql` décrit ses colonnes ; c'est la référence pour le sens exact d'une valeur.

### 3.3 Ajouter une migration

D'après le code (`internal/store/migrate.go`) : créer `internal/store/sql/0052_<nom>.sql`, l'intégrer par une variable `//go:embed`, l'ajouter à la fin de `store.Migrations` avec le numéro suivant. Ne rien supprimer ni renommer. Le schéma de base (`0001_base_schema.sql`) ne se modifie pas : `db check` le compare à la base réelle.

## 4. Contrôle du schéma : `db check`

`w3panel db check` (`app.DBCheck`) ouvre la base en lecture seule et :

1. affiche la version de SQLite intégrée et le mode de journal ;
2. compare la base au schéma de base (`store.Check` : `0001_base_schema.sql` exécuté dans une base en mémoire, puis relevé de `PRAGMA table_info`, `index_list`, `index_info`) ;
3. liste les migrations en attente (`store.Pending`).

Sévérités (`store.Drift`) :

| Écart | Sévérité |
|---|---|
| table de base absente, colonne absente, type, `NOT NULL` ou clé primaire différents | `erreur` |
| index unique de base absent, index de même nom mais de définition différente | `erreur` |
| index non unique absent | `info` |
| table ou colonne supplémentaire (migrations, modules) | `info` |

Codes de sortie : 0 (« schéma conforme »), 1 (erreur d'ouverture ou de lecture), 2 (écart bloquant ou migration en attente). Sur une base à jour, les tables des migrations 2 à 47 et des modules ressortent en `[info] table supplémentaire : …`, et les colonnes ajoutées aux tables de base (par exemple `site.suspended_at`) en `[info] … colonne supplémentaire`. Le panneau refuse de démarrer sur tout écart de sévérité `erreur`.

## 5. Migrations des modules

Les modules optionnels (`internal/module`, `internal/modules/*`, voir [../modules/doc_modules-optionnels.md](../modules/doc_modules-optionnels.md)) ont leurs propres migrations, numérotées à partir de 1, suivies dans `w3panel_module_migration` (migration 36 du panneau) :

| Colonne | Type | Rôle |
|---|---|---|
| `module` | VARCHAR(32) | nom du module (clé primaire avec `version`) |
| `version` | INTEGER | numéro dans le module |
| `name` | VARCHAR(128) NOT NULL | nom de la migration |
| `applied_at` | DATETIME NOT NULL | date d'application (UTC) |

- `module.Manager.Enable` applique les migrations manquantes puis pose `config["module.<nom>.enabled"] = "1"` ; `Disable` pose « 0 » et ne supprime rien (tables et réglages restent).
- `w3panel db migrate` appelle `module.Manager.MigrateEnabled` : seules les migrations des modules activés sont appliquées ; un module désactivé attend son activation.
- Chaque migration de module est dans sa propre transaction (`module.Migrate`).

| Module | Migrations |
|---|---|
| `git` (`internal/modules/git/migrations/`) | 1 `git`, 2 `known_hosts`, 3 `commands`, 4 `publication` |
| `mcp` (`internal/modules/mcp/migrations/`) | 1 `tokens`, 2 `log`, 3 `read_only`, 4 `access` |
| `staging` (`internal/modules/staging/migrations/`) | 1 `staging` |
| `console` | aucune (réglages dans `config`, clés `module.console.*`) |

Les tables de modules sont rattachées au site (et au compte pour MCP) par `ON DELETE CASCADE` : supprimer un site efface leurs lignes même quand le module est désactivé.

## 6. Base de l'API

La base de l'API n'a pas de table de version. `app.OpenAPIStore` l'ouvre avec `Create: true` (créée à la première ouverture) et applique `apikey.Migrate` puis `jobs.Migrate` à chaque démarrage : `CREATE TABLE IF NOT EXISTS …` (`apikey.Schema`, `jobs.Schema`), puis ajout des colonnes absentes, lues par `pragma_table_info` (`ALTER TABLE … ADD COLUMN`). Le panneau démarre même si cette base est indisponible (page des clés d'API désactivée, avertissement dans le journal).

| Table | Rôle | Colonnes | Clés, index |
|---|---|---|---|
| `api_key` | clés de l'API | `id` TEXT PK ; `name` TEXT NOT NULL UNIQUE ; `secret_hash` TEXT NOT NULL (SHA-256 hexadécimal du secret) ; `scopes` TEXT NOT NULL ; `created_at` DATETIME NOT NULL ; `last_used_at`, `revoked_at` DATETIME ; `allowed_ips`, `secret_tail`, `description`, `expires_at`, `user_name`, `user_id`, `allowed_hosts`, `allowed_manual` TEXT (ajoutées par `apikey.Migrate`) | PK `id` ; UNIQUE `name` |
| `api_idempotency` | réponses des requêtes idempotentes | `key_id`, `idem_key`, `fingerprint` TEXT NOT NULL ; `created_at` DATETIME NOT NULL ; `status` INTEGER NOT NULL DEFAULT 0 ; `response` TEXT | PK (`key_id`, `idem_key`) ; index `created_at` |
| `api_audit` | journal des requêtes authentifiées | `id` INTEGER PK AUTOINCREMENT ; `created_at` DATETIME ; `key_id`, `key_name` TEXT ; `method`, `path`, `ip`, `request_id` TEXT NOT NULL ; `status`, `duration_ms` INTEGER NOT NULL | index `created_at` |
| `api_job` | tâches asynchrones | `id` TEXT PK ; `kind`, `target`, `status`, `key_id`, `key_name` TEXT NOT NULL ; `created_at` DATETIME NOT NULL ; `started_at`, `finished_at` DATETIME ; `result`, `error_code`, `error_message`, `step` TEXT ; `progress` INTEGER | index `created_at` |
| `api_job_log` | journal de progression d'une tâche | `id` INTEGER PK AUTOINCREMENT ; `job_id` TEXT NOT NULL ; `created_at` DATETIME NOT NULL ; `line` TEXT NOT NULL | index (`job_id`, `id`) |

Relations logiques (aucune clé étrangère) : `api_job.key_id` et `api_audit.key_id` → `api_key.id` ; `api_job_log.job_id` → `api_job.id` ; `api_key.user_id` (texte) → `user.id` de la **base du panneau** (fichier distinct : aucune contrainte possible ; l'existence du compte est contrôlée à chaque requête, `apikey.Store.CreateForUserID`).

Révocation (état du disque, G-428) : `apikey.Store.Revoke` et `RevokeUser` **effacent** la ligne (`DELETE FROM api_key … AND revoked_at IS NULL`) ; les clés révoquées avant ce changement gardent leur ligne avec `revoked_at`. La trace reste dans `api_audit` et dans `event`. États d'une tâche : `pending`, `running`, `completed`, `failed`, `cancelled` (`internal/api/jobs/jobs.go`). Détail fonctionnel : [../api/doc_api-rest.md](../api/doc_api-rest.md).

## 7. Tables de la base du panneau, par domaine

Conventions des tableaux : sauf mention, `id` est `INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL`, et `created_at` / `updated_at` sont `DATETIME NOT NULL` (UTC). « NN » : `NOT NULL` ; « → t (cascade) » : clé étrangère vers `t.id` avec `ON DELETE CASCADE` ; « → t (null) » : `ON DELETE SET NULL`. Les tables du schéma de base portent des noms d'index générés (`IDX_…`, `UNIQ_…`) : seul leur contenu est donné.

### 7.1 Relations principales

```mermaid
erDiagram
    user ||--o{ user_sites : "client d'un site"
    site ||--o{ user_sites : ""
    user }o--|| timezone : "timezone_id"
    user ||--o| w3panel_mfa_state : ""
    user ||--o{ announcement : ""
    site ||--o| php_settings : "php_settings_id / site_id"
    site ||--o| nodejs_settings : ""
    site ||--o| python_settings : ""
    site ||--o{ certificate : "site_id"
    site |o--o| certificate : "certificate_id (actif)"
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
    site ||--o{ w3panel_site_cpu : "mesures"
    notification ||--o{ alert_delivery : ""
    notification |o--o| notification : "resolves"
    site ||--o{ w3panel_module_site : ""
    site ||--o| w3panel_site_git : "module git"
    user ||--o{ w3panel_mcp_token : "module mcp"
    site ||--o{ w3panel_mcp_token : ""
    site ||--o| w3panel_site_mcp_domain : ""
```

Suppression d'un site (`siteops.Ops.DeleteSite`, `internal/siteops/delete.go`) : `DELETE FROM site WHERE id = ?` dans une transaction avec le retrait des exclusions de la sauvegarde distante du compte (`backupexcludes.ForgetSite`). Les clés étrangères `site_id … ON DELETE CASCADE` emportent toutes les lignes rattachées. Exception constatée : `basic_auth` n'a pas de clé vers `site` (c'est `site.basic_auth_id` qui la désigne) ; sa ligne reste après la suppression du site (vérifié sur une base de test).

### 7.2 Comptes du panneau et sessions

| Table | Rôle | Colonnes (hors `id`, dates) | Clés, index, relations |
|---|---|---|---|
| `user` | comptes du panneau | `timezone_id` INTEGER → timezone (cascade) ; `user_name` VARCHAR(64) NN ; `first_name`, `last_name` VARCHAR(64) NN ; `email` VARCHAR(128) NN ; `password` VARCHAR(255) NN (hachage Argon2id ; bcrypt encore vérifié) ; `role` VARCHAR(255) NN (`ROLE_ADMIN`, `ROLE_SITE_MANAGER`, `ROLE_USER` = client, `internal/account/account.go`) ; `mfa` BOOLEAN NN ; `mfa_secret` VARCHAR(64) NN (chiffré) ; `status` BOOLEAN NN (actif) | UNIQUE `user_name`, `email`, `mfa_secret` ; index `timezone_id` |
| `user_sites` | sites d'un client | `user_id` → user (cascade) ; `site_id` → site (cascade) | PK (`user_id`, `site_id`) ; index sur chaque colonne. Règle « un seul client par site » appliquée par le code (`internal/account/manage.go`), pas par le schéma |
| `timezone` | fuseaux horaires (données initiales) | `name` VARCHAR(255) NN | UNIQUE `name` |
| `w3panel_session` | sessions web | `id_hash` TEXT PK (SHA-256 de l'identifiant de session : une copie de la base ne permet pas de reprendre une session) ; `data` TEXT NN (JSON, dont `uid`) ; `created_at`, `last_seen_at` INTEGER NN (secondes Unix) | index `last_seen_at` |
| `w3panel_mfa_state` | dernier pas TOTP accepté | `user_id` INTEGER PK → user (cascade) ; `last_time_slice` INTEGER NN | — |
| `w3panel_user_skin` | thème choisi | `user_id` INTEGER PK → user (cascade) ; `updated_at` ; `skin` VARCHAR(32) NN | sans ligne : thème par défaut |
| `announcement` | annonces par compte | `user_id` → user (cascade) ; `hash`, `subject`, `url` VARCHAR(255) NN ; `is_read` BOOLEAN NN | index `user_id` |
| `api_token` | table du schéma de base | `name`, `token` VARCHAR(255) NN | **non utilisée** par le code (aucune requête ne la cite ; les clés de l'API sont dans la base de l'API) |

### 7.3 Sites

| Table | Rôle | Colonnes (hors `id`, dates) | Clés, index, relations |
|---|---|---|---|
| `site` | un site | `basic_auth_id` → basic_auth (cascade) ; `certificate_id` → certificate (null) : certificat actif ; `nodejs_settings_id`, `php_settings_id`, `python_settings_id` → table de réglages (cascade) ; `type` VARCHAR(64) NN (`php`, `static`, `nodejs`, `python`, `reverse-proxy`, `internal/site/site.go`) ; `domain_name` VARCHAR(128) NN (domaine principal) ; `root_directory` VARCHAR(255) NN ; `user` VARCHAR(64) NN (compte du site) ; `user_password` VARCHAR(255) (NULL à la création) ; `ssh_keys` CLOB (plus lue) ; `page_speed_enabled` BOOLEAN NN, `page_speed_settings` CLOB (non lues par le code) ; `vhost_template` CLOB NN (modèle du vhost du site) ; `application` VARCHAR(64) ; `allow_traffic_from_cloudflare_only` BOOLEAN NN ; `varnish_cache` BOOLEAN NN ; `reverse_proxy_url` VARCHAR(128) ; `names_by_account`, `fpm_by_account` BOOLEAN NN DEFAULT 0 (fichiers nommés par le compte, 1 pour tout site créé depuis la migration 39) ; `suspended_at` DATETIME, `suspended_by` VARCHAR(255) (suspension, NULL : site actif) | UNIQUE `domain_name`, `user`, et chacune des 5 colonnes `*_id` |
| `php_settings` | réglages PHP | `site_id` → site (cascade) ; `php_version` VARCHAR(32) NN ; `pool_port` INTEGER NN ; `memory_limit`, `max_execution_time`, `max_input_time`, `max_input_vars`, `post_max_size`, `upload_max_file_size` VARCHAR(255) NN ; `additional_configuration` CLOB ; `nodejs_version` VARCHAR(16) NN DEFAULT '' (outils de construction, migration 40) | UNIQUE `site_id` |
| `nodejs_settings` | application Node.js | `site_id` → site (cascade) ; `nodejs_version` VARCHAR(32) NN ; `port` INTEGER NN ; `app_socket` BOOLEAN NN DEFAULT 1 (1 : socket Unix, 0 : port) | UNIQUE `site_id` ; UNIQUE `port` **partiel** `WHERE app_socket = 0` |
| `python_settings` | application Python | `site_id` → site (cascade) ; `python_version` VARCHAR(16) NN ; `port` INTEGER NN ; `app_socket` BOOLEAN NN DEFAULT 1 | UNIQUE `site_id` ; UNIQUE `port` partiel `WHERE app_socket = 0` |
| `w3panel_site_domain` | domaines associés (alias) | `site_id` → site (cascade) ; `name` VARCHAR(255) NN (minuscules, `*.domaine` pour un joker) ; `redirect` INTEGER NN DEFAULT 0 (301 vers le domaine principal) ; `created_at` | UNIQUE `name` ; index `site_id`. Unicité entre `site.domain_name` et les alias contrôlée par le code (`sitecreate`, `siteops`) |
| `vhost_template` | modèles de vhost | `name` VARCHAR(255) NN ; `template` CLOB NN ; `root_directory`, `php_version` VARCHAR(255) ; `varnish_cache_settings` CLOB ; `type` INTEGER NN (1 système, 100 personnalisé, `internal/vhosttpl/vhosttpl.go`) | UNIQUE `name` ; aucune clé vers `site` (le modèle est recopié dans `site.vhost_template`) |
| `cron_job` | tâches cron d'un site | `site_id` → site (cascade) ; `minute`, `hour`, `day`, `month`, `weekday` VARCHAR(16) NN ; `command` VARCHAR(255) NN | index `site_id` |
| `w3panel_site_limits` | limites de ressources changées | `site_id` PK → site (cascade) ; `memory_mb`, `cpu_percent`, `tasks_max` INTEGER NN ; `disk_mb` INTEGER NN DEFAULT 0 (0 : illimité) ; `updated_at` | sans ligne : valeurs par défaut |
| `w3panel_site_disk_quota` | état du quota de disque | `site_id` PK → site (cascade) ; `used_kib`, `soft_kib`, `hard_kib` INTEGER NN ; `grace_until` DATETIME ; `level` INTEGER NN DEFAULT 0 (0 à 3) ; `alerted_level` INTEGER NN DEFAULT 0 ; `updated_at` | écrite par `wpanelctl quota:check` |
| `w3panel_site_redis` | Redis activé | `site_id` PK → site (cascade) ; `max_memory_mb` INTEGER NN ; dates | sans ligne : Redis désactivé |
| `w3panel_site_redis_limit` | limite Redis fixée par l'administrateur | `site_id` PK → site (cascade) ; `updated_at` ; `max_memory_mb` INTEGER NN | sans ligne : `config.redis_default_max_memory_mb` |
| `w3panel_site_page_cache` | cache de pages de nginx | `site_id` PK → site (cascade) ; `controller` VARCHAR(32) NN ; `enabled` INTEGER NN DEFAULT 0 ; `purge_token` VARCHAR(128) NN ; `cache_lifetime` INTEGER NN (secondes) ; `excludes`, `excluded_params` TEXT NN DEFAULT '[]' (JSON) ; `size_mib` INTEGER ; `updated_at` | la base est la référence ; `~/.wpanel-cache/settings.json` en est une copie |
| `w3panel_site_proxy_cache` | zone de cache d'un proxy inverse configuré | `site_id` PK → site (cascade) ; `size_mib` INTEGER (NULL : taille par défaut du serveur) ; `updated_at` DATETIME NN | une ligne quand le vhost du site cite sa zone ; écrite et retirée par le cœur (`internal/siteproxy`) dans la transaction du vhost ; `w3panel-root cache zones` déclare la zone avec celles du cache de pages ([../modules/doc_reverse-proxy.md](../modules/doc_reverse-proxy.md)) |
| `w3panel_site_proxy` | configuration d'un proxy inverse, dont W3Panel tire le vhost (G-488) | `site_id` PK → site (cascade) ; `document` TEXT NN (JSON en service) ; `previous` TEXT NN DEFAULT '' (document précédent) ; `updated_by` VARCHAR(180) NN DEFAULT '' ; `created_at`, `updated_at` DATETIME NN | sans ligne : proxy inverse simple ou à vhost manuel, rien à lire ici ; écrite et effacée par `internal/siteproxy` dans la transaction du vhost ; tant qu'elle existe, le vhost et l'adresse du site ne se modifient pas à la main ([../modules/doc_reverse-proxy.md](../modules/doc_reverse-proxy.md)) |
| `w3panel_site_mcp_domain` | accès MCP par le domaine du site (G-504) | `site_id` PK → site (cascade) ; `created_by` VARCHAR(180) NN DEFAULT '' ; `created_at` DATETIME NN | sans ligne : coupé ; écrite et retirée par `sitemcp.Service.Set` |
| `w3panel_site_action` | actions personnalisées | `site_id` → site (cascade) ; `label` VARCHAR(40) NN ; `directory` VARCHAR(1024) NN DEFAULT '' ; `commands` TEXT NN ; `last_state` VARCHAR(16) NN DEFAULT '' (`running`, `success`, `failure`) ; `last_started_at`, `last_finished_at` DATETIME ; `last_user` VARCHAR(255) NN DEFAULT '' ; `last_output` TEXT NN DEFAULT '' | index `site_id` |
| `w3panel_site_operation` | dernière opération longue d'un site, par sorte | `site_id` → site (cascade) ; `kind` VARCHAR(32) NN (ex. `permissions-convert`) ; `status` VARCHAR(16) NN (`running`, `succeeded`, `failed`, `interrupted`) ; `lines`, `error` TEXT NN DEFAULT '' ; `user_name` VARCHAR(255) NN ; `created_at` ; `finished_at`, `dismissed_at` DATETIME | UNIQUE (`site_id`, `kind`) |
| `w3panel_site_uptime` | sonde de disponibilité | `site_id` PK → site (cascade) ; `up` INTEGER NN DEFAULT 1 ; `failures` INTEGER NN DEFAULT 0 ; `last_code` INTEGER NN DEFAULT 0 ; `last_error` TEXT NN DEFAULT '' ; `down_since` DATETIME ; `alerted` INTEGER NN DEFAULT 0 ; `checked_at` DATETIME NN | écrite chaque minute par `uptime.Checker` |
| `w3panel_site_sqlite` | bases SQLite3 liées | `site_id` → site (cascade) ; `path` VARCHAR(4096) NN (relatif au dossier du site) ; `created_at` ; `created_by` VARCHAR(255) NN DEFAULT '' | UNIQUE (`site_id`, `path`) ; le fichier lui-même n'est jamais touché ([../modules/doc_bases-sql.md](../modules/doc_bases-sql.md)) |
| `w3panel_app_operation` | mises à jour d'applications (Paramètres > Applications) | `id` VARCHAR(32) PK (identifiant donné par `w3panel-root`) ; `application` VARCHAR(100) NN ; `reference` VARCHAR(128) NN ; `user_name` VARCHAR(255) NN ; `user_role` VARCHAR(64) NN ; `status` VARCHAR(32) NN ; `message` TEXT NN DEFAULT '' ; `finished_at` DATETIME ; dates | index `status` ; le détail reste dans `/var/lib/w3panel/apps` |

### 7.4 Accès aux sites (SSH, SFTP, FTPS)

| Table | Rôle | Colonnes | Clés, index |
|---|---|---|---|
| `w3panel_site_access` | accès d'un site | `site_id` PK → site (cascade) ; `ssh`, `sftp` INTEGER NN (toujours égales depuis la migration 28) ; `ftp` VARCHAR(8) NN `CHECK (ftp IN ('ftps', 'ftp', 'off'))` ; `password` INTEGER NN DEFAULT 0 (connexion SSH/SFTP par mot de passe permise) | — |
| `w3panel_site_login` | connexion du compte du site | `site_id` PK → site (cascade) ; `ssh_keys` TEXT NN DEFAULT '' (une clé publique par ligne) ; `password_set` INTEGER NN DEFAULT 0 ; `ftp_password_hash` TEXT NN DEFAULT '' (bcrypt, compte `<compte>.ftp`) ; `ssh_password_hash` TEXT NN DEFAULT '' (bcrypt, sert seulement à refuser un mot de passe FTPS identique) ; `updated_at` | sans ligne : `sshd` refuse le compte |
| `w3panel_ftp_account` | comptes FTPS supplémentaires (20 par site au plus, compte principal compris, contrôlé par le code) | `site_id` → site (cascade) ; `name`, `directory`, `password_hash` (bcrypt) TEXT NN ; `unavailable` TEXT NN DEFAULT '' ; dates | UNIQUE (`site_id`, `name`) ; index `site_id` |
| `ssh_user`, `ftp_user`, `w3panel_sftp_user` | comptes séparés d'avant le compte unique par site | `site_id` → site (cascade) ; `user_name` (unique) ; `ssh_keys` ; `home_directory` (FTP) ; `password_set` (SFTP) | UNIQUE `user_name` ; index `site_id`. Encore lues pour la conversion et les contrôles (`internal/siteusers/legacy.go`, `internal/webaccess`) |

### 7.5 Certificats et ACME

| Table | Rôle | Colonnes | Clés, index |
|---|---|---|---|
| `certificate` | certificats d'un site | `site_id` → site (cascade) ; `uid` VARCHAR(64) NN ; `expires_at` DATETIME NN ; `default_certificate` BOOLEAN NN ; `type` VARCHAR(64) NN (`1` auto-signé, `2` Let's Encrypt, `3` importé) ; `csr` CLOB ; `private_key` CLOB NN (PEM, chiffré) ; `certificate` CLOB NN ; `certificate_chain` CLOB ; `challenge_type` VARCHAR(16) (NULL : HTTP-01 ; `dns-01`) ; dates | UNIQUE `uid` ; index `site_id` ; `site.certificate_id` désigne le certificat actif |
| `w3panel_dns_order` | commande DNS-01 manuelle ouverte (une par site) | `site_id` → site (cascade) ; `domains`, `order_url`, `challenges` (JSON) TEXT NN ; `expires_at` DATETIME ; `status` VARCHAR(16) NN (`pending`, `invalid`) ; `renew_certificate_id` → certificate (null) ; `last_error` TEXT ; dates | UNIQUE `site_id` |
| `w3panel_certificate_order` | commandes demandées par une personne (limite par site) | `site_id` → site (cascade) ; `created_at` | index (`site_id`, `created_at`) |
| `w3panel_acmedns_account` | comptes ACME-DNS d'un site | `site_id` → site (cascade) ; `record_name` VARCHAR(255) NN ; `username` VARCHAR(64) NN ; `password` TEXT NN (chiffré) ; `subdomain` VARCHAR(64) NN ; `fulldomain` VARCHAR(255) NN ; `cname_ok` INTEGER NN DEFAULT 0 ; `cname_checked_at` DATETIME ; `created_at` | UNIQUE (`site_id`, `record_name`) |
| `w3panel_acmedns_panel_account` | compte ACME-DNS du domaine du panneau | mêmes colonnes, sans `site_id` | UNIQUE `record_name` |

La clé du compte ACME est dans `config.le_private_key` (PEM chiffré, générée à la première émission, `certs.Manager.AccountKey`). Détail : [../modules/doc_certificats.md](../modules/doc_certificats.md).

### 7.6 Bases SQL des sites

| Table | Rôle | Colonnes | Clés, index |
|---|---|---|---|
| `database_server` | serveurs SQL enregistrés (MariaDB, PostgreSQL) | `is_active`, `is_default` BOOLEAN NN ; `engine`, `version` VARCHAR(64) NN ; `host`, `user_name` VARCHAR(255) NN ; `password` CLOB NN (chiffré) ; `certificate` CLOB ; `port` INTEGER NN ; dates | UNIQUE (`host`, `port`, `user_name`) (migration 5) |
| `database` | bases d'un site | `site_id` → site (cascade) ; `database_server_id` → database_server (cascade) ; `name` VARCHAR(255) NN ; dates | UNIQUE `name` ; index `site_id`, `database_server_id` |
| `database_user` | utilisateurs SQL d'une base | `database_id` → database (cascade) ; `user_name` VARCHAR(255) NN ; `password` CLOB NN (chiffré) ; `permissions` VARCHAR(64) NN ; dates | UNIQUE `user_name` ; index `database_id` |
| `w3panel_database_free_user` | utilisateurs SQL d'un site gardés après la suppression de leur base | `site_id` → site (cascade) ; `database_server_id` → database_server ; `database_name` (base supprimée), `user_name` VARCHAR(255) NN ; `password` CLOB NN (chiffré) ; `permissions` VARCHAR(64) NN ; dates | UNIQUE `user_name` ; index `site_id` |

Détail : [../modules/doc_bases-sql.md](../modules/doc_bases-sql.md).

### 7.7 Sécurité des sites et du serveur

| Table | Rôle | Colonnes | Clés, index |
|---|---|---|---|
| `basic_auth` | authentification HTTP d'un site | `is_active` BOOLEAN NN ; `user_name`, `password` VARCHAR(128) (mot de passe haché) ; `whitelisted_ips` CLOB ; dates | aucune clé vers `site` : rattachée par `site.basic_auth_id` |
| `blocked_ip`, `blocked_bot` | adresses et robots bloqués d'un site | `site_id` → site (cascade) ; `ip` / `name` VARCHAR(128) NN ; dates | index `site_id` |
| `w3panel_site_waf` | pare-feu applicatif d'un site | `site_id` PK → site (cascade) ; `mode` VARCHAR(16) NN (`off`, `detection`, `blocking`) ; `profile` VARCHAR(16) NN (`none`, `wordpress`, `nextcloud`, `drupal`) ; dates | sans ligne : coupé |
| `w3panel_site_waf_exclusion` | règles CRS retirées | `site_id` → site (cascade) ; `rule_id` INTEGER NN ; `path` VARCHAR(255) NN DEFAULT '' (vide : tout le site) ; `note` VARCHAR(255) NN DEFAULT '' ; `created_at` | UNIQUE (`site_id`, `rule_id`, `path`) |
| `w3panel_site_login_limit` | limite des envois du formulaire de connexion | `site_id` PK → site (cascade) ; `enabled` BOOLEAN NN DEFAULT 0 ; `path` VARCHAR(255) NN DEFAULT '' ; `attempts` INTEGER NN DEFAULT 5 ; dates | — |
| `firewall_rule` | règles du pare-feu du serveur (UFW), source de vérité | `port_range`, `source` VARCHAR(255) NN ; `description` VARCHAR(255) ; dates | — ; 8 lignes initiales |
| `antivirus_scan` | analyses d'un site | `site_id` → site (cascade) ; `kind` VARCHAR(16) NN (`full`, `incremental`) ; `status` VARCHAR(16) NN (`queued`, `running`, `clean`, `infected`, `error`, `postponed`) ; `requested_by` VARCHAR(180) ; `created_at` ; `started_at`, `finished_at` DATETIME ; `files`, `skipped`, `found` INTEGER NN DEFAULT 0 ; `signatures` VARCHAR(255) ; `message` CLOB | index (`site_id`, `id`), `status` |
| `antivirus_finding` | fichiers détectés | `site_id` → site (cascade) ; `scan_id` → antivirus_scan (null) ; `path` VARCHAR(4096) NN ; `signature` VARCHAR(255) NN ; `status` VARCHAR(16) NN (`detected`, `quarantined`, `restored`, `deleted`, `ignored`) ; `first_seen_at`, `last_seen_at`, `updated_at` DATETIME NN ; `quarantine_id`, `sha256` VARCHAR(64) | index (`site_id`, `status`) |
| `antivirus_site` | exclusions de l'antivirus | `site_id` PK → site (cascade) ; `exclusions` CLOB NN DEFAULT '' ; `updated_at` | — |

Détail : [../modules/doc_securite-sites.md](../modules/doc_securite-sites.md).

### 7.8 Supervision, notifications et journal

| Table | Rôle | Colonnes | Clés, index |
|---|---|---|---|
| `instance_cpu`, `instance_memory` | mesures du serveur à la minute (`w3paneld`) | `created_at` ; `value` INTEGER NN (%) | index `created_at` (migration 17) |
| `instance_disk_usage` | occupation des disques | `created_at` ; `disk` VARCHAR(32) NN ; `value` INTEGER NN | index (`disk`, `created_at`) |
| `instance_load_average` | charge moyenne | `created_at` ; `period` INTEGER NN ; `value` NUMERIC(5, 2) NN | index (`period`, `created_at`) |
| `w3panel_site_cpu` | processeur d'un site, par minute | `site_id` → site (cascade) ; `created_at` ; `value` REAL NN (% de la machine) | index (`site_id`, `created_at`), `created_at` |
| `w3panel_site_memory` | mémoire résidente d'un site, par minute | `site_id` → site (cascade) ; `created_at` ; `value` INTEGER NN (octets) | idem |
| `w3panel_site_disk_usage` | place du dossier d'un site, par jour | `site_id` → site (cascade) ; `created_at` ; `value` INTEGER NN (octets) | index (`site_id`, `created_at`) |
| `notification` | notifications du panneau (base des alertes) | `hash` VARCHAR(255) NN (empreinte du sujet) ; `severity` INTEGER NN ; `subject` VARCHAR(255) NN ; `message` CLOB NN ; `url` VARCHAR(255) (lien vers la page Logs, posé par `logs:watch`) ; `is_read` BOOLEAN NN ; `local_only` BOOLEAN NN DEFAULT 0 (jamais envoyée) ; `resolves` INTEGER → notification (null) (message de retour lié à l'alerte) ; dates | index (`hash`, `created_at`) |
| `alert_delivery` | file d'envoi, une ligne par notification et par canal | `notification_id` INTEGER NN → notification (cascade) ; `channel` VARCHAR(16) NN (`email`, `webhook`) ; `state` VARCHAR(16) NN DEFAULT 'pending' (`pending`, `sent`, `failed`, `cancelled`) ; `attempts` INTEGER NN DEFAULT 0 ; `next_try` DATETIME NN ; `created_at` ; `sent_at` DATETIME ; `last_error` VARCHAR(500) NN DEFAULT '' | UNIQUE (`notification_id`, `channel`) ; index (`state`, `next_try`) |
| `alert_condition` | problèmes en cours vus par `monitor:check` et `tasks:check` | `source` VARCHAR(32) NN ; `hash`, `subject` VARCHAR(255) NN ; `opened_at`, `last_seen`, `notified_at` DATETIME NN ; `clean_passes` INTEGER NN DEFAULT 0 | UNIQUE (`source`, `hash`) |
| `event` | journal d'audit (actions du panneau, de `wpanelctl` et de l'API) | `created_at` ; `user_name`, `user_role`, `event_name` VARCHAR(255) NN ; `event_data` CLOB ; `source_ip_address` VARCHAR(255) ; `user_agent` CLOB | index `created_at` (migration 4) ; écrit par `account.RecordEvent` |

Détail : [../modules/doc_supervision.md](../modules/doc_supervision.md).

### 7.9 Réglages et modules

| Table | Rôle | Colonnes | Clés, index |
|---|---|---|---|
| `config` | réglages clé-valeur du panneau | `"key"` VARCHAR(128) NN ; `value` CLOB NN | UNIQUE `"key"` ; écrit par `INSERT … ON CONFLICT("key") DO UPDATE` |
| `w3panel_module_migration` | migrations des modules | voir §5 | PK (`module`, `version`) |
| `w3panel_module_site` | modules permis par site | `module` VARCHAR(32) ; `site_id` → site (cascade) ; `created_at` DATETIME NN | PK (`module`, `site_id`) ; index `site_id`. Sans ligne : module non permis sur le site. |
| `w3panel_extmodule` | modules externes installés | `id` VARCHAR(20) ; `name`, `version` NN ; `previous_version` (vide : aucune) ; `permissions`, `fetch_hosts`, `archive_hosts` TEXT (tableaux JSON approuvés) ; `enabled` INTEGER ; `installed_at`, `updated_at` DATETIME NN | PK `id` |
| `w3panel_extmodule_job` | tâches des modules externes (30 jours après leur fin) | `id` VARCHAR(64) ; `module`, `name`, `user_id`, `user_name`, `user_role` NN ; `label`, `text`, `error_code`, `error_text` ; `state` (`running`, `undoing`, `done`, `failed`) ; `step`, `steps` ; `result` TEXT (JSON) ; `secrets` TEXT (chiffrés, effacés une fois lus ou après 24 h) ; `undo` (vide, `failed`, `abandoned`) ; `api_key_id`, `api_key_name` (clé d'API qui l'a lancée ; vides : panneau) ; `secret_names` (JSON, gardés après la lecture des secrets) ; `created_at`, `finished_at` | PK `id` ; index (`state`), (`api_key_id`, `created_at`) |
| `w3panel_extmodule_site` | sites créés par les modules externes | `module`, `job_id`, `domain_name`, `site_user`, `created_at` NN ; `site_id` → site (cascade ; vide pendant la création) | UNIQUE (`site_id`) ; index (`job_id`) |

Familles de clés de `config` relevées dans le code (liste non exhaustive ; référence : [../configuration/doc_configuration.md](../configuration/doc_configuration.md)) : `remote_backup_*` (sauvegarde distante), `w3panel_alerts_settings` (JSON des alertes) et `w3panel_alerts_cursor`, `w3panel_alerts_repeat_hours`, `w3panel_log_watch`, `w3panel_task_last_<tâche>` / `w3panel_task_watch_<tâche>` (fraîcheur des tâches, `internal/taskstate`), `module.<nom>.enabled` et `module.console.*`, `loginprotection.*`, `waf_*`, `site_access_default_*`, `acmedns_enabled`, `custom_domain*`, `le_private_key`, clés des fournisseurs cloud (`hetzner_api_token`, `aws_*`…), `host_rebuild_journal` (reprise de `w3panel-rebuild`), `monitor_oom_kill_last`, `instance_uid`, `release_channel`.

## 8. Tables des modules

Créées par les migrations des modules (§5), seulement quand le module a été activé au moins une fois.

| Table | Module | Rôle | Colonnes | Clés, index |
|---|---|---|---|---|
| `w3panel_git_key` | git | clés SSH Ed25519 d'un site | `site_id` → site (cascade) ; `name` VARCHAR(64) NN ; `public_key` TEXT NN ; `fingerprint` VARCHAR(128) NN ; `private_key` TEXT NN (chiffrée par le secret applicatif, en plus par une passphrase si `has_passphrase`) ; `has_passphrase` INTEGER NN DEFAULT 0 ; `created_by` VARCHAR(180) NN ; `created_at` ; `write_access` INTEGER NN DEFAULT 0 (clé d'envoi) | UNIQUE (`site_id`, `name`) |
| `w3panel_site_git` | git | dépôt relié à un site (un par site) | `site_id` PK → site (cascade) ; `provider` VARCHAR(16) NN ; `private` INTEGER NN DEFAULT 0 ; `url` VARCHAR(512) NN (sans identifiants) ; `key_id` → w3panel_git_key (sans action : une clé en usage ne peut pas être supprimée) ; `directory` VARCHAR(1024) NN ; `branch` VARCHAR(255) NN ; `host_fingerprint` VARCHAR(128) ; `last_pull_at` DATETIME ; `last_pull_commit` VARCHAR(64) ; `state` VARCHAR(16) DEFAULT 'connected' ; `known_hosts`, `commands` TEXT NN DEFAULT '' ; `owner` VARCHAR(8) NN DEFAULT '' (`client`, `host`) ; `public` INTEGER NN DEFAULT 0 ; dates | — |
| `w3panel_git_operation` | git | historique des opérations (200 dernières par site, purge dans `internal/modules/git/store.go`) | `site_id` → site (cascade) ; `user_name` VARCHAR(180) NN ; `provider`, `url`, `branch` ; `kind`, `result` VARCHAR(16) NN ; `started_at` DATETIME NN ; `duration_ms` INTEGER ; `commit_before`, `commit_after` VARCHAR(64) ; `message` TEXT | index (`site_id`, `started_at`) |
| `w3panel_git_identity` | git | auteur des commits faits depuis le panneau | `site_id` PK → site (cascade) ; `name` VARCHAR(100) NN ; `email` VARCHAR(254) NN ; `updated_by` VARCHAR(180) NN ; `updated_at` | — |
| `w3panel_mcp_token` | mcp | jetons d'accès des clients MCP | `site_id` → site (cascade) ; `user_id` → user (cascade) ; `public_id` VARCHAR(16) NN UNIQUE ; `secret_hash` VARCHAR(64) NN (SHA-256) ; `name` VARCHAR(64) NN ; `created_at`, `expires_at` DATETIME NN ; `last_used_at`, `revoked_at` DATETIME ; `revoked_by` VARCHAR(180) NN DEFAULT '' ; `read_only` INTEGER NN DEFAULT 0 ; `access` VARCHAR(8) NN DEFAULT 'read' (`read`, `write`, `full`) | UNIQUE `public_id` ; index `site_id`, `user_id` |
| `w3panel_mcp_log` | mcp | appels d'outils (90 jours) | `site_id` → site (cascade) ; `token_public_id` VARCHAR(16) NN ; `token_name` VARCHAR(64) NN ; `user_name` VARCHAR(180) NN ; `tool` VARCHAR(64) NN ; `path` VARCHAR(4096) NN DEFAULT '' ; `result` VARCHAR(64) NN ; `ip` VARCHAR(45) NN DEFAULT '' ; `created_at` | index (`site_id`, `created_at`) |
| `w3panel_staging` | staging | Staging d'un site (un par production) | `production_id` PK → site (cascade) ; `staging_id` NN → site (cascade) ; `excludes` TEXT NN DEFAULT '[]' (dossiers exclus, JSON) ; `result` TEXT NN DEFAULT '' (compte rendu de la dernière copie, JSON, sans mot de passe) ; `created_by` VARCHAR(180) NN ; `created_at` DATETIME NN ; `copied_at` DATETIME | UNIQUE `staging_id` |
| `w3panel_staging_operation` | staging | dernière opération de chaque production | `production_id` PK → site (cascade) ; `kind`, `status` VARCHAR(16) NN ; `error`, `detail` TEXT NN DEFAULT '' ; `user_name` VARCHAR(180) NN ; `started_at` DATETIME NN ; `finished_at` DATETIME | — |

Révocation d'un jeton MCP (état du disque, G-428) : `mcp.Store.Revoke` efface la ligne ; le journal garde l'identifiant public et le nom. Détail : [../modules/doc_modules-optionnels.md](../modules/doc_modules-optionnels.md), [../modules/doc_modules-optionnels.md](../modules/doc_modules-optionnels.md).

## 9. Données sensibles

Chiffrement : `internal/secret` (format Defuse v2, mode mot de passe : PBKDF2-SHA256 100 000 itérations, AES-256-CTR, HMAC-SHA256), avec le secret applicatif lu dans `app.secret_file` (`/etc/w3panel/app_secret`, root:wpanel 0640). Perdre ce fichier rend illisibles toutes les valeurs chiffrées (L266).

| Donnée | Stockage | Protection |
|---|---|---|
| mot de passe des serveurs SQL, des utilisateurs SQL des sites | `database_server.password`, `database_user.password`, `w3panel_database_free_user.password` | chiffré (`databases.Service`) |
| mot de passe des comptes ACME-DNS | `w3panel_acmedns_*account.password` | chiffré (`acmedns.Service.Ensure`) |
| mot de passe SMTP, jetons OAuth, secret du webhook des alertes | `config.w3panel_alerts_settings` (JSON) | champs chiffrés (`internal/alerts`) |
| secrets de la sauvegarde distante (`secret_access_key`, `service_account`, `password`, `refresh_token`) | `config.remote_backup_*` | chiffrés, préfixe `enc:` (`remotebackup.Service.store`) ; une valeur sans préfixe est lue en clair |
| clé privée Git d'un site | `w3panel_git_key.private_key` | chiffrée, plus passphrase facultative |
| mot de passe des comptes du panneau | `user.password` | hachage Argon2id |
| mots de passe FTPS et SSH du site | `w3panel_site_login.*_hash`, `w3panel_ftp_account.password_hash` | bcrypt |
| authentification HTTP d'un site | `basic_auth.password` | haché |
| secrets des clés d'API et des jetons MCP | `api_key.secret_hash`, `w3panel_mcp_token.secret_hash` | SHA-256 seul (secret aléatoire de 256 bits) |
| identifiant de session | `w3panel_session.id_hash` | SHA-256 |
| clé privée des certificats des sites | `certificate.private_key` | chiffrée, préfixe `enc:` (`certs.Manager`, `sitecreate`) ; en clair dans `/etc/nginx/ssl-certificates` (root, 0600) |
| clé du compte ACME | `config.le_private_key` | chiffrée, préfixe `enc:` (`certs.Manager.AccountKey`) |
| secret TOTP des comptes | `user.mfa_secret` | chiffré, préfixe `enc:` (`account.Service`) ; la valeur d'un compte sans double authentification est en clair et ne sert jamais |
| identifiants des fournisseurs cloud | `config` (`hetzner_api_token`, `aws_secret_access_key`…) | chiffrés, préfixe `enc:` (`cloud.Service`) ; `aws_access_key`, qui n'est pas secret, reste en clair |

Préfixe `enc:` (`secret.Seal`, `secret.Open`) : une valeur sans préfixe vient d'une version d'avant et se lit en clair, jusqu'à `db encrypt-secrets` (§3). Sans `app_secret`, rien n'est écrit en clair : l'opération échoue.

Les copies de la base (`db backup`, `db snapshot`) sont écrites en 0600 et ne livrent pas ces secrets sans `app_secret`, sauf celles faites avant la conversion (L398). L'archive système contient la base **et** `app_secret` : elle est toujours chiffrée par `age`, et n'est pas faite sans clé publique réglée.

## 10. Transactions, verrous et accès concurrents

### 10.1 Qui écrit dans la base du panneau

| Processus | Compte | Écritures principales |
|---|---|---|
| `w3panel serve` | `wpanel` | tout ce que fait l'interface ; sessions ; sonde de disponibilité (chaque minute) ; envoi des alertes (`alert_delivery`, toutes les 30 s et à chaque notification ajoutée) ; fin des mises à jour d'applications |
| `w3panel-api serve` | `wpanel` | mêmes cas d'usage que le panneau (base du panneau) ; audit, idempotence et tâches (base de l'API) |
| `w3paneld` | `wpanel` | une transaction par minute : `instance_*`, `w3panel_site_cpu`, `w3panel_site_memory` (`metrics.Daemon`) ; `ReadWritePaths` limité au dossier des données |
| `wpanelctl` | `wpanel` (par `wpanelctlWrapper`, même lancée par root) | tâches cron et commandes d'administration ([../api/doc_cli.md](../api/doc_cli.md), [../api/doc_cli.md](../api/doc_cli.md)) |
| `w3panel db …`, `metrics site-disk` | `wpanel` (cron, `w3panel-setup` par `runuser -u wpanel`) | migrations, purges, mesure du disque |

### 10.2 Transactions

- `store.DB.InTx(ctx, fn)` : `BeginTx` (donc `BEGIN IMMEDIATE`), `Rollback` si `fn` échoue, sinon `Commit`. Utilisé notamment par `account` (création, suppression de compte), `sitecreate.Create` (ligne du site et réglages), `siteops` (suppression, domaines, limites), `certs`, `databases`, `cronjobs`, `firewall`, `waf`, `sitesecurity`, `siteusers`, `alerts`, `notify.conditions`, `remotebackup`, `diskquota`, `uptime`, `metrics.Daemon`, `module` et les migrations.
- Les opérations système (compte Linux, vhost, pool) ne sont pas dans la transaction SQL : l'ordre « système puis base » ou « base puis système » et la pile d'annulation sont propres à chaque cas d'usage (voir [../modules/doc_sites.md](../modules/doc_sites.md) et [../architecture/doc_flux.md](../architecture/doc_flux.md)).
- Purges longues : `store.DB.DeleteInBatches` efface par lots de 5000 lignes (`store.PurgeBatch`), chaque lot dans sa propre transaction implicite, avec 10 ms de pause (`store.PurgePause`) pour laisser passer les autres processus. Utilisée par `monitoring:data:clean` et `sitemetrics.Clean`.

### 10.3 Verrous

| Verrou | Mécanisme | Portée |
|---|---|---|
| verrou d'écriture SQLite | `BEGIN IMMEDIATE` + `busy_timeout` | toute écriture ; un autre écrivain attend jusqu'à `busy_timeout_ms`, puis échoue en `SQLITE_BUSY` (« database is locked ») |
| verrou par site | `flock` sur `/var/lib/w3panel/site-locks/<compte>.lock` (`internal/sitelock`, attente 5 s, `sitelock.ErrBusy`) | suppression, restauration, certificat, domaines, réglages qui réécrivent le vhost ou le pool PHP, limites, permissions, cron, bases, WordPress ; `site.Repo.Lock` relit le site sous le verrou (`sitelock.ErrGone` s'il a disparu) |
| création de site | `flock` sur `<dossier de la base>/site-create.lock` (`sitecreate.LockFileName`) | une création à la fois, panneau, API et `wpanelctl` |
| tâches périodiques | `flock` non bloquant sur `<dossier de la base>/monitor-check.lock`, `quota-check.lock`, `antivirus.lock` (`cli.periodicLock`) | un passage pas fini fait sauter le suivant (« The previous run is still in progress: skipped. ») |
| sauvegarde distante | `<dossier de la base>/remote-backup.lock` (`services.Build`) | une sauvegarde à la fois |
| configuration de nginx | `/var/lib/w3panel/nginx.lock` (root:wpanel 0660) | « écrire, `nginx -t`, recharger » |
| comptes FTPS | `/var/lib/w3panel/ftp-users.lock` (root:wpanel 0660) | écriture du fichier d'utilisateurs de ProFTPD |

En mode de journal `delete`, une lecture ne voit jamais une écriture à moitié faite, mais une écriture longue fait attendre les lectures pendant sa validation : c'est la raison des purges par lots. La base de l'API reçoit une écriture d'audit par requête authentifiée (L283).

## 11. Rétention et purges

| Données | Rétention | Où |
|---|---|---|
| `instance_*`, `w3panel_site_cpu`, `w3panel_site_memory`, `w3panel_site_disk_usage` | 24 h (la dernière mesure de disque de chaque site est gardée) | `wpanelctl monitoring:data:clean` (cron 3 h 10), `sitemetrics.Clean` |
| `event` | 365 jours | `w3panel db purge-events --keep-days 365` (cron 4 h 30) |
| `notification` | lues : 90 jours (`app.NotificationReadDays`) ; toutes : 365 jours ; `alert_delivery` part avec elles (cascade) | `db purge-events` |
| `w3panel_session` | inactives depuis 48 h, ou plus vieilles que 7 jours (`session.DefaultAbsolute`) | `wpanelctl app:clean-up:sessions` (cron 6 h 25) |
| `w3panel_certificate_order` | 1 jour | à chaque demande (`internal/certs/orderlimit.go`) |
| `w3panel_git_operation` | 200 dernières par site | à chaque opération |
| `w3panel_mcp_log` | 90 jours | à chaque écriture (`internal/modules/mcp/journal.go`) |
| `w3panel_mcp_token` révoqués (anciens) ou expirés | 90 jours | à la création et à la liste (`mcp.Store.purge`) |
| `api_audit`, `api_job`, `api_job_log` (tâches terminées) | `api.audit_retention_days` (90) | `w3panel-api` au démarrage puis toutes les 24 h (`api.PurgeAudit`, `jobs.PurgeFinished`) ; rien n'est purgé tant que l'API est arrêtée |
| `api_idempotency` | 24 h (`api.IdempotencyTTL`) ; requête restée « en cours » : 10 min | à chaque requête idempotente |
| `alert_condition` | fermée après des passages sans le problème | `notify` (`internal/notify/conditions.go`) |

Constat : aucune purge par l'âge n'a été trouvée pour `antivirus_scan`, `antivirus_finding` et `w3panel_app_operation` (lignes retirées seulement avec le site, pour les deux premières).

## 12. Sauvegarde et restauration des bases

### 12.1 Copies cohérentes

Les deux commandes utilisent `VACUUM INTO` : instantané d'une transaction de lecture, sans arrêter le panneau, l'API ni `w3paneld`, quel que soit le mode de journal.

| Commande | Fonction | Destination | Particularités |
|---|---|---|---|
| `w3panel db backup [--dir D] [--keep N]` | `app.DBBackup`, `store.Backup` | `D/db-AAAAMMJJ-HHMMSS.sq3` (UTC) et, si la base de l'API existe, `D/api/db-….sq3` ; défaut `/opt/w3panel/backups`, `--keep 3` | fichiers 0600, dossier créé en 0750 ; seules les `N` copies les plus récentes sont gardées (`store.pruneBackups`, les autres fichiers du dossier ne sont pas touchés) ; échec : notification critique « Copy of the panel database failed » ; réussite : `taskstate.PanelDBBackup` (alerte de fraîcheur à 48 h) |
| `w3panel db snapshot --dir D` | `app.DBSnapshot`, `store.Snapshot` | `D/db.sq3` et `D/w3panel-api.sq3` (mêmes noms que les bases copiées) | bases ouvertes en lecture seule ; fichier de destination déjà présent : erreur ; base absente : passée. Utilisée par la mise à jour (`packaging/release-site/install`, copie dans `/var/lib/w3panel/pre-update`) et par l'archive système de la sauvegarde distante (`packaging/libexec/w3panel-rclone`) |

Planification (`packaging/cron/w3panel`) :

```sh
15 4 * * * wpanel /usr/bin/w3panel --config /etc/w3panel/config.toml db backup --dir /opt/w3panel/backups --keep 3 2>&1 | /usr/bin/systemd-cat -t w3panel-cron
```

Lancer ces commandes sous `wpanel` (`runuser -u wpanel -- …`), comme le cron : lancées en root, elles écriraient des copies appartenant à root.

### 12.2 Restauration

Aucune commande ne restaure une base : c'est une opération manuelle. D'après la reprise d'un serveur ([../installation/doc_installation.md](../installation/doc_installation.md#reprendre-un-serveur-perdu)) et les règles du code :

```sh
systemctl stop w3panel w3panel-api w3paneld
install -o wpanel -g wpanel -m 0600 /opt/w3panel/backups/db-20261208-041500.sq3 /opt/w3panel/htdocs/app/data/db.sq3
runuser -u wpanel -- /usr/bin/w3panel --config /etc/w3panel/config.toml db migrate
runuser -u wpanel -- /usr/bin/w3panel --config /etc/w3panel/config.toml db encrypt-secrets
runuser -u wpanel -- /usr/bin/w3panel --config /etc/w3panel/config.toml db check
systemctl start w3paneld w3panel
```

- Une copie plus ancienne que le binaire est remise à niveau par `db migrate` ; le panneau refuse de démarrer tant qu'une migration est en attente.
- Une copie d'avant le chiffrement des secrets les remet en clair : ils restent lisibles, `db encrypt-secrets` les chiffre.
- Les valeurs chiffrées ne sont lisibles qu'avec le même `/etc/w3panel/app_secret` (sinon : L266).
- Remettre la base ne remet pas l'état du système (comptes, vhosts, pools) : un site créé ou supprimé après la copie devient incohérent. `wpanelctl tasks:check` signale les restes sans site en base (« Leftovers of interrupted site operations »).
- **Non vérifié** : cette restauration à la main n'a pas d'essai automatisé ; le retour arrière de la mise à jour (qui remet les copies de `db snapshot`) est décrit dans [../installation/doc_installation.md](../installation/doc_installation.md#revenir-à-une-version-précédente) (limites : L239).

Sauvegarde des sites et archive système : [../modules/doc_sauvegardes.md](../modules/doc_sauvegardes.md).

## 13. Autres données sur disque

Les fichiers posés par le paquet sont dans [../installation/doc_installation.md](../installation/doc_installation.md#fichiers-installés). Résumé de ce qui touche aux données du panneau, d'après `packaging/w3panel-setup` :

| Chemin | Propriétaire, mode | Contenu |
|---|---|---|
| `/opt/w3panel/` | `wpanel:wpanel` 0750 | dossier personnel de `wpanel` ; `/home/wpanel` est un lien vers lui (G-313) |
| `/opt/w3panel/htdocs/app/data/` | `wpanel` 0750 | `db.sq3`, `w3panel-api.sq3`, `setup_token` (0600, jusqu'à la création du premier compte), fichiers de verrou (`site-create.lock`, `monitor-check.lock`, `quota-check.lock`, `antivirus.lock`, `remote-backup.lock`) |
| `/opt/w3panel/htdocs/app/files/var/` | `wpanel` 0750 | jetons d'autologin (`app.autologin_token_dir`) |
| `/opt/w3panel/backups/` | `wpanel` 0750 | copies de `db backup` (et `api/`) |
| `/opt/w3panel/services/nginx/ssl-certificates/` | `wpanel` 0750 | certificat et clé du panneau, du domaine personnalisé |
| `/opt/w3panel/services/nginx/basic-auth/` | `wpanel` 0750 | identifiants de l'authentification HTTP du panneau |
| `/etc/w3panel/` | `root:wpanel` 0751 | `config.toml` et `app_secret` (0640 `root:wpanel`), `redis/<compte>.conf`, `php-forbidden-extensions`, `php-fpm/<version>/<clé>.conf` (pools des sites) |
| `/var/lib/w3panel/` | root 0755 | `acme/` (défis HTTP-01 du domaine du panneau), `site-locks/` (`root:wpanel` 0770), `nginx.lock`, `ftp-users.lock`, `apps/`, `php-versions/`, `postgresql/`, `pre-update/` (copies de la dernière mise à jour, 0700), `quarantine/` (antivirus), marqueurs (`data-dir-moved`, `version-check-enabled`), copies refusées (`sudoers-w3panel.refuse`, `cron.d-w3panel.old`) |
| `/var/lib/w3panel-acmedns/state.json` | compte `w3panel-acmedns`, 0600 | état du serveur ACME-DNS |
| `/var/log/w3panel/` | root 0755 | `nginx/<compte>/` (journaux des sites), `modsecurity/` (audit du pare-feu applicatif) |
| `/home/<compte>/` | compte du site | fichiers du site, `logs/php/`, `.wpanel-cache/settings.json` (copie des réglages du cache de pages) |

Journaux et leur rotation : [../exploitation/doc_exploitation.md](../exploitation/doc_exploitation.md).
