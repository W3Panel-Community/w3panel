# W3Panel configuration

**English** · [Français](../../fr/configuration/doc_configuration.md)

This document lists every W3Panel setting as the code reads it: the `config.toml` file, the environment
variables, the control files and the settings stored in the `config` table of the panel database.
The location and permissions of the files are described in `../installation/installation.md`; the database schema
in `../data/data-model.md`.

Contents:

1. [Sources and precedence](#sources-and-precedence)
2. [config.toml file](#configtoml-file)
3. [Environment variables](#environment-variables)
4. [Control files and markers](#control-files-and-markers)
5. [Settings stored in the database (config table)](#settings-stored-in-the-database-config-table)
6. [Settings kept elsewhere](#settings-kept-elsewhere)

## Sources and precedence

`config.Load` (`internal/config/config.go`) builds the configuration in this order, each source overriding the
previous one:

1. default values (`config.Default`);
2. TOML file: path given with `--config`, otherwise variable `W3PANEL_CONFIG`, otherwise `/etc/w3panel/config.toml`
   (`config.DefaultPath`). An explicitly designated file (option or variable) must exist; the default file
   may be missing;
3. `W3PANEL_*` environment variables (closed list, see below);
4. `Validate`: all errors are gathered and the program refuses to start.

Decoding is strict: an unknown key makes loading fail (`clé(s) inconnue(s) : …`).

Programs that read `config.toml`: `w3panel` (panel and subcommands), `w3paneld`, `w3panel-api` and the
`wpanelctl` CLI (`internal/app/ctl.go`, `config.Load("", …)`: variable `W3PANEL_CONFIG` or default path). The
shell scripts read a few values from it without going through Go: the bootstrap script (`[server] listen`,
`[database] path`, `[api] database_path`) and `w3panel-setup` (`[server] listen`). `w3panel-root`,
`w3panel-acmedns`, `w3panel-chown-tree` and `w3panel-restore-files` do not read it.

A change to the file only takes effect when the services are restarted, except the certificate (hot-reloaded):

```sh
sudo -u wpanel w3panel --config /etc/w3panel/config.toml config check
systemctl restart w3panel w3paneld
systemctl restart w3panel-api        # if the API is enabled
```

`config.toml` is a package configuration file (`packaging/debian/conffiles`): if modified on the server, it is
kept on update, and new keys keep their default value as long as they are not written into it.

## config.toml file

Shipped file: `packaging/config.toml` (0640 `root:wpanel` after `w3panel-setup`). All keys are
optional. "Required" below means that `Validate` refuses an empty value.

### [server]

| Key | Type | Default | Values, validation | Effect |
|---|---|---|---|---|
| `listen` | string | `":8443"` | `host:port` or `:port`, port 1 to 65535; required | listen address of the panel (`httpserver`). Its port is also the one used for `/healthz` by `w3panel-setup` and the update script, and the one in the administrator creation links |
| `plain_http` | string | `""` | `""` (native HTTPS), `"dev"`, `"proxy"` | `dev`: plain HTTP, listening restricted to loopback (`127.0.0.1`, `::1`, `localhost`), and `api.listen` too (`CheckAPIListen`); `proxy`: plain HTTP behind a reverse proxy, requires `trusted_proxies`. Other than `""`, no certificate is loaded and the panel domain is disabled |
| `trusted_proxies` | list of strings | empty | IP addresses or CIDR networks; refused outside `proxy` mode | proxies whose `X-Forwarded-For` is trusted (visitor address) |
| `read_header_timeout_secs` | integer | `10` | ≥ 1 | header read timeout |
| `request_timeout_secs` | integer | `90` | ≥ 1 | maximum duration of a request |
| `idle_timeout_secs` | integer | `120` | ≥ 1 | idle time of a kept-alive connection |
| `shutdown_timeout_secs` | integer | `20` | ≥ 1 | graceful shutdown delay; background tasks are then cancelled and awaited (`TimeoutStopSec=70` in `w3panel.service`) |
| `max_header_bytes` | integer | `65536` | ≥ 4096 | maximum header size |

### [server.tls]

Ignored outside HTTPS mode (`plain_http = ""`).

| Key | Type | Default | Validation | Effect |
|---|---|---|---|---|
| `cert_file` | path | `/opt/w3panel/services/nginx/ssl-certificates/cert.crt` | absolute; required in HTTPS | panel certificate, self-signed at installation; also presented by the API |
| `key_file` | path | `/opt/w3panel/services/nginx/ssl-certificates/private.key` | absolute; required in HTTPS | matching private key (`tls check` warns if its permissions are too broad) |
| `reload_interval_secs` | integer | `60` | ≥ 1 | interval for checking the files to reload a renewed certificate (`tlsconf.Manager.Watch`) |
| `custom_domain_cert_file` | path | `/opt/w3panel/services/nginx/ssl-certificates/custom-domain.crt` | absolute; goes with `custom_domain_key_file` | certificate of the panel domain, presented according to the requested name (SNI); written by the panel (`internal/customdomain`); empty: panel domain setting disabled |
| `custom_domain_key_file` | path | `/opt/w3panel/services/nginx/ssl-certificates/custom-domain.key` | absolute; goes with `custom_domain_cert_file` | matching key |

### [database]

| Key | Type | Default | Validation | Effect |
|---|---|---|---|---|
| `path` | path | `/opt/w3panel/htdocs/app/data/db.sq3` | absolute; required | SQLite database of the panel, opened by the panel, `w3paneld`, the API (read and write), the CLI. The folder of this file also holds the site creation lock and `remote-backup.lock` |
| `busy_timeout_ms` | integer | `5000` | ≥ 0 | wait for an SQLite lock (`PRAGMA busy_timeout`), for the panel database and the API database |

### [log]

| Key | Type | Default | Values | Effect |
|---|---|---|---|---|
| `level` | string | `"info"` | `debug`, `info`, `warn`, `error` | log level (`log/slog`) |
| `format` | string | `"text"` | `text`, `json` | format; the log goes to standard error, picked up by journald |

### [app]

| Key | Type | Default | Validation | Effect |
|---|---|---|---|---|
| `secret_file` | path | `/etc/w3panel/app_secret` | absolute; required | application secret: encrypts the secrets stored in the database (`internal/secret`) and serves as the key for the API relay token. `LoadSecret` refuses a world-readable or empty file |
| `autologin_token_dir` | path | `/opt/w3panel/htdocs/app/files/var` | absolute if not empty | folder read by `GET /autologin?token=…` (files `.token_<token>`, JSON `userName`, `expiration`, deleted when read). No code in the repository writes these files |
| `setup_token_file` | path | `/opt/w3panel/htdocs/app/data/setup_token` | absolute if not empty | token required to create the first administrator (`validSetupToken`, constant-time comparison); empty, file missing or token shorter than 16 characters: creation refused from the web (`wpanelctl user:add` remains); removed by `db migrate` as soon as an account exists |
| `resources_dir` | path | `/usr/share/w3panel/resources` | absolute if not empty | resources read when sites are created and rebuilt (nginx redirect blocks, logrotate template, skeletons, page cache controllers) |
| `vhost_templates_dir` | path | empty | absolute if not empty | system vhost templates imported by `vhost-templates:import`; empty: `<resources_dir>/vhost-templates` (`App.TemplatesDir`). Not present in `packaging/config.toml` |
| `http3` | boolean | `false` | — | redirect block `redirect-http3` instead of `redirect` in the vhost of new sites (`sitecreate`); also returned by `/api/v1/host` (`features.http3`) |
| `acme_directory_url` | URL | `https://acme-v02.api.letsencrypt.org/directory` | `https://…`; required | ACME directory for the sites' certificates (`certs.Directories`). Not present in `packaging/config.toml` |
| `acme_staging_directory_url` | URL | `https://acme-staging-v02.api.letsencrypt.org/directory` | `https://…` if not empty | directory for the dry run done before each issuance; empty: no dry run. Not present in `packaging/config.toml` |
| `file_manager_max_mb` | integer | `512` | 1 to 4096 | maximum size of a file uploaded, read or downloaded by the file manager (the file goes through memory) |
| `basic_auth_file` | path | `/opt/w3panel/services/nginx/basic-auth/credentials` | absolute; required | credentials for the panel's HTTP authentication (`user:hash`); file missing: no HTTP authentication. Written from Admin > Basic Auth (`hostadmin`) |
| `version_check_url` | URL | `https://w3panel.siladel.fr/release/LATEST` | `https://…` if not empty | latest published version, read by the version card (Settings > General); `-test` is appended for the `test` channel (key `release_channel`); empty: no outgoing request. On every run of `w3panel-setup`, the old default value (address from before G-429) is replaced by this one; any other address is left unchanged |
| `adminer_socket` | path | `/run/w3panel-adminer/php-fpm.sock` | absolute if not empty | FastCGI socket of Adminer's PHP-FPM; empty: `/adminer/` and `/pma` disabled |
| `adminer_script` | path | `/usr/share/w3panel/adminer/index.php` | absolute if `adminer_socket` is not empty | script passed to PHP-FPM (`SCRIPT_FILENAME`) |

### [system]

| Key | Type | Default | Validation | Effect |
|---|---|---|---|---|
| `sudo_path` | path | `/usr/bin/sudo` | absolute; required | sudo program used by `system.Exec` for all commands run as root and under the sites' identities |
| `dry_run` | boolean | `false` | — | no system command is executed (interface testing); warning at startup (`app.NewRunner`) |

### [api]

| Key | Type | Default | Validation | Effect |
|---|---|---|---|---|
| `listen` | string | `":8444"` | `host:port`, port 1 to 65535; loopback in `dev` mode | listen address of `w3panel-api`; also the target of the panel's `/api/v1/` relay |
| `database_path` | path | `/opt/w3panel/htdocs/app/data/w3panel-api.sq3` | absolute; required | API database (keys, jobs, audit), created on opening if missing; also opened by the panel for the API keys page |
| `rate_limit_per_minute` | integer | `120` | ≥ 1 | requests allowed per key per minute |
| `allowed_ips` | list of strings | empty (all) | IP addresses or CIDR networks | addresses allowed to call the API |
| `audit_retention_days` | integer | `90` | ≥ 1 | retention period of the API audit log |

How the API works: `../api/rest-api.md` and `../api/rest-api.md`.

### Example

Development panel over plain HTTP on loopback, with no system commands:

```toml
[server]
listen = "127.0.0.1:8080"
plain_http = "dev"

[database]
path = "/tmp/w3panel/db.sq3"

[app]
secret_file = "/tmp/w3panel/app_secret"

[system]
dry_run = true

[api]
listen = "127.0.0.1:8081"
database_path = "/tmp/w3panel/w3panel-api.sq3"
```

Setting up a development environment: `../development/development.md`.

## Environment variables

### Read by the Go binaries

| Variable | Read by | Effect |
|---|---|---|
| `W3PANEL_CONFIG` | `config.Load` | path of the configuration file when `--config` is not given |
| `W3PANEL_LISTEN` | `config.applyEnv` | overrides `server.listen` |
| `W3PANEL_PLAIN_HTTP` | same | overrides `server.plain_http` |
| `W3PANEL_TRUSTED_PROXIES` | same | overrides `server.trusted_proxies` (comma-separated list) |
| `W3PANEL_TLS_CERT_FILE`, `W3PANEL_TLS_KEY_FILE` | same | override `server.tls.cert_file`, `key_file` |
| `W3PANEL_DATABASE_PATH` | same | overrides `database.path` |
| `W3PANEL_DATABASE_BUSY_TIMEOUT_MS` | same | overrides `database.busy_timeout_ms` (integer, otherwise error) |
| `W3PANEL_LOG_LEVEL`, `W3PANEL_LOG_FORMAT` | same | override `log.level`, `log.format` |
| `W3PANEL_APP_SECRET_FILE` | same | overrides `app.secret_file` |
| `W3PANEL_SETUP_TOKEN_FILE` | same | overrides `app.setup_token_file` |
| `W3PANEL_RESOURCES_DIR` | same | overrides `app.resources_dir` |
| `W3PANEL_VHOST_TEMPLATES_DIR` | same | overrides `app.vhost_templates_dir` |
| `W3PANEL_SYSTEM_DRY_RUN` | same | `1` or `true` (case-insensitive): `system.dry_run` true; any other value: false |
| `SUDO_USER` | CLI (`internal/app/ctl.go`), `w3panel-root` | account that called `wpanelctl`: it determines the allowed commands (see `../api/cli.md`); for `w3panel-root`, the caller |
| `WPANELCTL_PWD` | CLI (`internal/cli/maintenance.go`) | caller's folder, set by `wpanelctlWrapper`; base for relative paths (`--file`, `--path`); ignored if not absolute |
| `LISTEN_PID`, `LISTEN_FDS` | `w3panel app-port-relay` | socket passed by systemd (`w3panel-app-port@.service`); refused if missing |

The other `config.toml` keys have no variable. No variable is set by the panel's systemd units:
in service, only the file counts.

### Read by the scripts

| Variable | Script | Effect |
|---|---|---|
| `PHP_VERSIONS` | `w3panel-install` | default PHP versions if `--php` is not given (default `8.1 8.2 8.3 8.4 8.5`) |
| `W3PANEL_HEALTH_TRIES` | `w3panel-setup` | number of `/healthz` attempts (default 30) |
| `W3PANEL_RELEASE_URL` | bootstrap script | address of the releases (default `https://w3panel.siladel.fr/release`); also read as root |
| `W3PANEL_TEST_ROOT`, `W3PANEL_TEST_BIN` | all scripts in `packaging/` | tests only: path prefix and simulated commands; the bootstrap script honors its other test variables (`W3PANEL_CONFIG`, `W3PANEL_STATE_DIR`, `W3PANEL_PANEL_URL`, `W3PANEL_UPDATE_LOG`, `W3PANEL_WAIT_POLL`, `W3PANEL_JOBS_CMD`, `W3PANEL_SNAPSHOT_CMD`, `W3PANEL_ADMINER_FPM`) only when not root and with `W3PANEL_TEST_ROOT` (`test_var`) |

### Passed to Adminer

The panel passes to PHP-FPM, as FastCGI parameters, `W3PANEL_ADMINER_SERVER`, `W3PANEL_ADMINER_DRIVER` and, for
automatic login, `W3PANEL_ADMINER_USER`, `W3PANEL_ADMINER_PASSWORD`, `W3PANEL_ADMINER_DB`
(`internal/adminer/adminer.go`), read by `packaging/adminer/index.php`. The pool of a site's SQLite Adminer sets
`W3PANEL_ADMINER_SQLITE=1`; its unit sets `LP_ACCOUNT=<account>`, used by
`/etc/w3panel/adminer-sqlite-fpm.conf`. These are not settings: see `../modules/sql-databases.md`.

## Control files and markers

Files whose mere presence (or short content) changes the behavior:

| File | Read by | Effect |
|---|---|---|
| `/etc/w3panel/hidepid.disabled` | `w3panel-setup` | present: `w3panel-root proc nohidepid` (`/proc` without `hidepid`); absent: `proc hidepid`. Created by `w3panel-install --no-hidepid`; taken into account on the next `w3panel-setup` |
| `/etc/w3panel/php-forbidden-extensions` | `w3panel-php` | PHP extensions forbidden in the sites' pools; created empty, written from Settings > PHP ("Manage PHP restrictions"), never overwritten by `w3panel-setup` |
| `/etc/cron.d/w3panel-local` | cron | the administrator's own tasks; never touched by the package |
| `/var/lib/w3panel/clamav/mode` | `w3panel-clamav`, `internal/antivirus` | antivirus mode: `off` (absent), `on-demand`, `permanent`; written from Security > ClamAV |
| `/var/lib/w3panel-install/started` | `w3panel-install` | interrupted installation: re-running accepts ports already in use; removed at the end |
| `/var/lib/w3panel/version-check-enabled` | `w3panel-setup` | `version_check_url = ""` is replaced only once; an empty value set again afterwards is respected |
| `/var/lib/w3panel/data-dir-moved` | `w3panel-setup` | move to `/opt/w3panel` done: the copy `/home/.wpanel-avant-opt` is removed on the next update |
| `/var/lib/w3panel/pg-password-g368` | `w3panel-setup` | the password of the PostgreSQL role `w3panel` has been replaced once |
| `/etc/nginx/conf.d/w3panel-limits.conf` | `w3panel-setup` | present: nginx connections are no longer set at installation (they are set in Settings > Nginx) |
| `/etc/systemd/system/w3panel.service.d/w3panel-systemd-compat.conf` (and `w3panel-api`) | systemd | installed by `w3panel-setup` when systemd enforces `NoNewPrivileges` with the hardening options (systemd 252 of Debian 12); to be removed by hand after a systemd upgrade |
| `/etc/sysctl.d/60-w3panel.conf` | systemd-sysctl | a file with this name in `/etc` takes precedence over the package's (`/usr/lib/sysctl.d/`) |
| `/opt/w3panel/services/nginx/basic-auth/credentials` | panel | present: HTTP authentication in front of the panel (except `/healthz` and `/.well-known/`) |

## Settings stored in the database (config table)

`config` table of the panel database: columns `"key"` (unique) and `value` (text). It is empty when created; a
missing key has its default value. Generic read: `store.ConfigValue` (`internal/store/store.go`); each
package also has its own queries. Values marked "encrypted" are encrypted with the application secret
(`internal/secret`): a database restored without its `app_secret` can no longer read them.

Command-line read and write: `wpanelctl app:get:config-value '<key>'` (any key) and
`wpanelctl app:set:config-value '<key>' '<value>'`, restricted to the keys `cloud`, `app_version`, `release_channel`,
`timezone`, `public_ipv4`, `public_ipv6`, `dns_resolver` (`settableKeys`, `internal/cli/commands.go`).

### Administrator settings

| Key | Format, default | Role | Set in |
|---|---|---|---|
| `custom_domain` | domain name; empty | panel domain | Settings > General (`/admin/settings`), `wpanelctl lets-encrypt:install:custom-domain:certificate` |
| `custom_domain_certificate` | `self-signed`, `imported`, `letsencrypt`, `letsencrypt-dns` | origin of the panel domain's certificate; a `self-signed` certificate is not offered to the modules' clients (MCP endpoint URL) | same |
| `acmedns_enabled`, `acmedns_zone`, `acmedns_ns`, `acmedns_addresses` | `1`/empty; delegated zone; name server (default `ns.<zone>`); public addresses | built-in ACME-DNS server | Settings > ACME-DNS (`/admin/settings/acme-dns`) |
| `site_access_default_ssh`, `site_access_default_sftp` | `1`/`0`; `1` | SSH and SFTP access of new sites | Settings > SSH / FTP (`/admin/settings/ssh`) |
| `site_access_default_ftp` | `ftps`, `ftp`, `off`; `off` | FTP of new sites | same |
| `site_access_default_password` | `1`/`0`; `0` (taken from `sftp_password_auth` by migration 27) | SSH/SFTP password allowed for new sites | same |
| `site_users_min_password_length` | integer 12 to 32; 12 | minimum password length of the site accounts | same |
| `site_limits_default_memory_mb`, `site_limits_default_cpu_percent`, `site_limits_default_tasks`, `site_limits_default_disk_mb` | integers; 1024 MiB, 100%, 200, 0 (unlimited); bounds: 128 MiB to 1 TiB, 10 to 6400%, 32 to 100,000 | limits of the sites that have none of their own (cgroups, disk quota) | Settings > Resources (`/admin/settings/resources`) |
| `database_max_user_connections` | integer 0 to 10,000; 30; 0: no cap | connection cap of each SQL user of the sites (MySQL/MariaDB), reapplied to all on every change and every update | Settings > Resources (`/admin/settings/resources/database-connections`) |
| `redis_default_max_memory_mb` | integer 16 to 1024; 64 | default maximum memory of a site's Redis | Settings > Redis (`/admin/settings/redis`) |
| `page_cache_default_size_mib` | integer 16 to 102,400; 256 | default size of a site's page cache zone | Settings > Nginx (`/admin/settings/nginx/page-cache`) |
| `php_versions_disabled` | comma-separated list (e.g. `7.4,8.0`); empty | installed versions not offered when creating sites | Settings > PHP (`/admin/php-versions`, "Available" checkbox) |
| `waf_paranoia_level` | 1 to 4; 1 | CRS paranoia level (written to `/etc/nginx/modsecurity/settings.conf`) | Protection (`/protection`, form posted to `/application-firewall`) |
| `waf_inbound_threshold` | 5, 7, 10, 15, 20, 25, 50, 100; 5 | inbound anomaly threshold | same |
| `waf_outbound_threshold` | 4, 5, 7, 10, 15, 20, 25, 50, 100; 4 | outbound anomaly threshold | same |
| `waf_default_mode` | `off` or `detection`; `off` | web application firewall mode of new sites (never blocking by default) | same |
| `firewall_cloudflare_only` | `1`/empty | rules for ports 80 and 443 open to everyone set only on the Cloudflare ranges in UFW | Admin > Firewall (`POST /admin/firewall/cloudflare`) |
| `loginprotection.panel` | JSON `attempts`, `windowMinutes`, `blockMinutes`; 5 failures in 15 min block for 60 min | login limiter of the panel | Security > Login Protection (`/admin/security/login-protection`); details: `../modules/site-security.md` |
| `loginprotection.ssh` | JSON `enabled`, `maxAuthTries`, `penaltyMinutes`, `maxMinutes` | settings written to `sshd_config.d/w3panel-limits.conf` | same |
| `loginprotection.ftp` | JSON `enabled`, `attempts`, `windowMinutes`, `blockMinutes` | ProFTPD bans (`mod_ban`) | same |
| `loginprotection.exceptions` | JSON, list of `address`, `note` | addresses never blocked | same |
| `w3panel_alerts_settings` | JSON: `minSeverity`, `smtp` (host, port, security, user, authentication mode, encrypted password and OAuth tokens), `webhook`, `alertRecipients`, `heartbeatUrl`, `logEvents` (`off`, `critical`, `error`; absent: `critical`) | sending of alerts, general SMTP server, heartbeat | Settings > Alerts (`/admin/settings/alerts`) and SMTP (`/admin/settings/smtp`) |
| `w3panel_alerts_repeat_hours` | integer 1 to 168; 6 | reminder interval for a lasting problem | Settings > Alerts |
| `remote_backup_*` | see below | remote backup | Admin > Backups (`/admin/remote-backup`) |
| `cloud` | `hetzner`, `vultr`, `do`, `aws`, `gce` or empty | hosting provider of the machine (snapshot pages and tasks) | Snapshots (`/admin/cloud-snapshots`), `wpanelctl app:set:config-value` |
| `hetzner_api_token`, `vultr_api_key`, `do_access_token`, `aws_access_key`, `aws_secret_access_key`, `gce_service_account_keys` | text, encrypted (`enc:` prefix) except `aws_access_key` | provider credentials | `/admin/<provider>/settings` |
| `<f>_automatic_snapshots` (`aws_automatic_images`), `<f>_snapshots_frequency` (`aws_images_frequency`), `<f>_snapshots_retention_period` (`aws_images_retention_period`), for `hetzner`, `vultr`, `do`, `gce`, `zfs` | `1`/empty; 1, 3, 6, 12, 24 (hours); 1, 3, 7, 14, 21, 30 (days) | automatic snapshots | same; ZFS: `/admin/cloud-snapshots` |
| `timezone` | IANA name | time zone of the machine (applied by `hostadmin.SetTimezone`), also used by the remote backup | Admin > Instance > Settings (`/admin/instance/settings`) |
| `masquerade_address` | IP address or name | ProFTPD `MasqueradeAddress` (`hostadmin.SetMasquerade`) | same |
| `public_ipv4` | IPv4 address | public address displayed (otherwise source address of the default route if it is public); returned by `/api/v1/host` | `wpanelctl app:set:config-value` |
| `release_channel` | `stable` or `test`; empty = `stable` | channel of the version check (`-test` appended to `version_check_url`) | `wpanelctl wpanel:set:release-channel --channel=test` (root) |
| `module.<name>.enabled` | `1`/`0`; `0` | module enabled (`git`, `console`, `mcp`, `staging`) | Modules (`/admin/modules`), `wpanelctl module:enable` |
| `module.console.sessions_per_site`, `sessions_per_user`, `sessions_total`, `idle_minutes`, `max_hours` | integers; 2, 4, 20, 30, 8; bounds 1-10, 1-20, 1-200, 1-1440, 1-24 | console session limits | Modules > Console (`/admin/modules/console`); see `../modules/optional-modules.md` |
| `module.git.allowedHosts` | one host name per line | Git hosts allowed on a private network | Modules > Git (`/admin/modules/git`); see `../modules/optional-modules.md` |

Remote backup keys (`internal/remotebackup`, prefix `remote_backup_`, all rewritten together in one
transaction on every save): `storage_provider` (absent: backup not configured), `enabled`, `frequency`,
`execution_time`, `retention_period`, `storage_directory`, `excludes` (JSON; also maintained by `internal/backupexcludes`
when a site is deleted), `bucket`, `region`, `access_key`, `secret_access_key` (encrypted), `space`,
`space_endpoint`, `email`, `service_account` (encrypted), `authentication_method`, `host`, `user`, `port`, `password`
(encrypted), `key_file`, `refresh_token` (encrypted), `age_recipient`, `host_key`. Encrypted values carry the prefix
`enc:`; a plain value from an older version is encrypted at the update (`w3panel db encrypt-secrets`). `wpanelctl
remote-backup:key-file --path=…` rewrites `remote_backup_key_file`.

### Internal state (never set by hand)

| Key | Written by | Role |
|---|---|---|
| `le_private_key` | `internal/certs` | ACME account key (PEM, encrypted), created at the first issuance |
| `secrets_cleaned_at` | `internal/app` | last cleaning of the database file by `w3panel db encrypt-secrets`; deleted: cleaning redone at the next update |
| `instance_uid` | `internal/cloud` | 16 hexadecimal characters, label for images and snapshots |
| `w3panel_alerts_cursor` | `internal/alerts` | last notification processed by the alert sender |
| `w3panel_log_watch` | `internal/logwatch` | date and positions of the last `logs:watch` run (JSON); deleted when the setting is `off` |
| `monitor_oom_kill_last` | `internal/monitor` | last `oom_kill` counter seen by `monitor:check` |
| `w3panel_task_last_<task>`, `w3panel_task_watch_<task>` | `internal/taskstate` | last success and tracking of the tasks `remote_backup`, `system_backup`, `cloud_snapshots`, `database_dumps`, `panel_db_backup`, `certificates_renew`, `web_access_pass`, `ftps_users_sync` (alert from `tasks:check` beyond 48 h) |
| `waf_default_mode_last_error` | `internal/waf` | last error applying the mode of new sites (JSON `site`, `error`, `time`) |
| `web_access_exec_repaired` | `internal/webaccess` | repair of the execute bits done once |
| `remote_restore_job` | `internal/remotebackup` | state of the last restore |
| `remote_restore_leftovers` | same | restores started and not settled, per account |
| `host_rebuild_journal` | `internal/hostrebuild` | journal of `w3panel-rebuild`, tied to `/etc/machine-id`, removed when all sites are restored |

### Keys with no effect

- `public_ipv6`, `dns_resolver`, `app_version`: accepted by `app:set:config-value` but read by no code.
- `sftp_password_auth`: read only by migration 27 (carried over into `site_access_default_password`).
- `site_users_min_name_length`: no longer read (comment in `internal/siteusers/siteusers.go`).

## Settings kept elsewhere

Some interface settings are not in the `config` table:

| Setting | Location | Page |
|---|---|---|
| nginx connections (`worker_connections`, per visitor, per site) | `/etc/nginx/nginx.conf` and `/etc/nginx/conf.d/w3panel-limits.conf`, written by `w3panel-root nginx limits` | Settings > Nginx |
| disk quotas active or not | file system state (`internal/diskquota`) | Settings > Resources |
| antivirus mode | `/var/lib/w3panel/clamav/mode` | Security > ClamAV |
| forbidden PHP extensions | `/etc/w3panel/php-forbidden-extensions` | Settings > PHP |
| firewall rules | table `firewall_rule`, applied to UFW | Admin > Firewall |
| SQL servers | table `database_server` (encrypted password) | Admin > Database Servers |
| panel HTTP authentication | table `basic_auth` and file `app.basic_auth_file` | Admin > Basic Auth |
| site-specific settings (PHP, access, limits, Redis, cache, web application firewall…) | tables `site`, `php_settings`, `w3panel_site_*` | site pages |
| API keys, API jobs and audit | API database (`api.database_path`) | Admin > API Keys |
| modules (MCP tokens, Git repositories…) | module tables | module pages; `../modules/optional-modules.md` |

The details of these tables are in `../data/data-model.md`.
