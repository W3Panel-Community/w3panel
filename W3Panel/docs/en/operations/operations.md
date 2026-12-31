# Operations

**English** · [Français](../../fr/exploitation/doc_exploitation.md)

State of the code as of Dec. 31, 2026 (version 0.61.7). This document is for whoever runs a W3Panel server: where to read the logs, what is monitored, how to check the panel's health, routine maintenance and the most frequent failures, with the actual commands and messages of the code. Installation and updates are in [../installation/installation.md](../installation/installation.md); the databases in [../data/data-model.md](../data/data-model.md); the `wpanelctl` commands in [../api/cli.md](../api/cli.md).

Contents:

1. [Services to know](#1-services-to-know)
2. [Logs](#2-logs)
3. [Monitoring](#3-monitoring)
4. [Health checks](#4-health-checks)
5. [Routine maintenance](#5-routine-maintenance)
6. [Backups and restore](#6-backups-and-restore)
7. [Troubleshooting](#7-troubleshooting)
8. [Known limitations](#8-known-limitations)

All the commands below are run as root on the server. The `w3panel` subcommands are run under the `wpanel` account, as cron and `w3panel-setup` do:

```sh
runuser -u wpanel -- /usr/bin/w3panel --config /etc/w3panel/config.toml db check
```

`wpanelctl` always goes through `wpanelctlWrapper` and runs as `wpanel`; its profile depends on the caller ([../api/cli.md](../api/cli.md)). The commands reserved for the `wpanel` profile (the cron ones: `monitor:check`, `tasks:check`, `lets-encrypt:renew:certificates`…) are run by hand with `sudo -u wpanel wpanelctl <command>`.

## 1. Services to know

| Unit | Role | Log |
|---|---|---|
| `w3panel.service` | web panel, native HTTPS on `:8443`; sends the alerts; site uptime probe | `journalctl -u w3panel` |
| `w3panel-api.service` | REST API on `:8444`, **disabled** by default | `journalctl -u w3panel-api` |
| `w3paneld.service` | server and site metrics every minute, no network | `journalctl -u w3paneld` |
| `w3panel-adminer.service` | Adminer's PHP-FPM | `journalctl -u w3panel-adminer` |
| `w3panel-acmedns.service` | built-in ACME-DNS server (if enabled) | `journalctl -u w3panel-acmedns` |
| `w3panel-php-fpm@<version>-<key>.service` | a site's PHP-FPM (one service per site) | `journalctl -u 'w3panel-php-fpm@*'`, syslog identifier `php-fpm-<key>` |
| `w3panel-app@<account>.socket` / `.service` | gate and relay of a site's Node.js or Python application | `journalctl -u w3panel-app@<account>` |
| `w3panel-redis@<account>.service` | a site's Redis | `journalctl -u w3panel-redis@<account>` |
| `w3panel-clamd.service`, `w3panel-clamav-relay.service` | antivirus (if enabled) | `journalctl -u …` |
| `nginx`, `mariadb`, `proftpd`, `ssh` | distribution services used by the sites | `journalctl -u …` |

`<key>` is the site account for any site created or migrated since 0.20.0, the primary domain otherwise ([../modules/sites.md](../modules/sites.md), §1.3). Stopping the panel: 20 s to finish the requests, then rollbacks (30 s at most); `TimeoutStopSec=70` (`packaging/systemd/w3panel.service`). Stopping the API: `TimeoutStopSec=360` to let the jobs finish.

Details of the units and their protections: [../architecture/components.md](../architecture/components.md), [../security/security.md](../security/security.md).

## 2. Logs

### 2.1 Log of the panel, the API and `w3paneld`

The three programs write to standard error with `log/slog` (`config.Log.Logger`); systemd pours it into journald. Setting in `/etc/w3panel/config.toml`:

```toml
[log]
level = "info"   # debug, info, warn, error
format = "text"  # text or json
```

Equivalent environment variables: `W3PANEL_LOG_LEVEL`, `W3PANEL_LOG_FORMAT` (`internal/config/config.go`, `applyEnv`). An unknown level value gives the `info` level. Changing the level requires a restart of the service.

What is written (examples taken from the code):

| Level | Message | Source |
|---|---|---|
| info | `requête` with `ip`, `méthode`, `chemin`, `statut`, `octets`, `durée_ms`: one line per HTTP request | `web.accessLog` |
| error | `panique dans un gestionnaire HTTP` with `chemin`, `valeur`, `pile` (the client receives a 500 without details) | `web.recoverPanics` |
| warn | `contrôle de santé en échec` with `contrôle`, `erreur` (the details are never returned by `/healthz`) | `web.healthHandler` |
| error | `schéma de la base` with `écart` (at startup, before stopping) | `app.serve` |
| warn | `base de l'API indisponible : page des clés d'API désactivée` | `app.serve` |
| info / warn | `TLS : certificat chargé`, `TLS : rechargement impossible, certificat précédent conservé`, `TLS : certificat hors de sa période de validité` | `internal/tlsconf` |
| debug | `commande` with `commande`, `identité`, `code`, `durée_ms` for each system command run | `system.Exec.Run` |
| info | `simulation : commande non exécutée` (only with `system.dry_run = true`) | `system.Exec.Run` |
| warn / error | `alerte non envoyée, reprise prévue`, `alertes abandonnées` | `internal/alerts` |
| info | `api : journal d'audit purgé`, `api : tâches terminées purgées` | `app.serveAPI` |
| warn | `mesures par site désactivées : tables absentes (w3panel db migrate)` | `cmd/w3paneld` |

At the `debug` level, each system command appears (program, identity, code, duration); the standard input, which carries the secrets, is never logged.

```sh
journalctl -u w3panel --since "1 hour ago"
journalctl -u w3panel -p warning          # warnings and errors only
journalctl -u w3panel | grep request_id=<identifier>   # one request, from its X-Request-Id header
journalctl -u w3panel-api -f
```

The panel (Services page) and the API (`GET /host/logs/{unit}`) read these logs through `/usr/lib/w3panel/libexec/w3panel-journal <unit> <lines>`: closed list of units (`w3panel`, `w3panel-api`, `w3paneld`, `w3panel-adminer`, `nginx`, `mariadb`, `postgresql`, `redis-server`, `proftpd`, `phpX.Y-fpm`), 1 to 1000 lines.

The **Admin Area > Logs** page and `wpanelctl logs:query` gather these logs with those of the services and the sites ([logs.md](../modules/logs.md)).

### 2.2 Scheduled tasks

The tasks of `/etc/cron.d/w3panel` (`wpanel` account) send output and errors to the journal under the identifier `w3panel-cron`:

```sh
journalctl -t w3panel-cron --since today
```

### 2.3 Site logs

| Log | Path | Rotation |
|---|---|---|
| nginx, access and errors | `/var/log/w3panel/nginx/<account>/access.log`, `error.log` (`vhost.go`, `system.SiteNginxLogDir`) | `/etc/logrotate.d/<account>` |
| site PHP | `/home/<account>/logs/php/error.log` | `/etc/logrotate.d/<account>` |
| the site's PHP-FPM master | journald, identifier `php-fpm-<key>` (`phpfpm.MainConf`: `error_log = syslog`) | journald |
| web application firewall | `/var/log/w3panel/modsecurity/*.log` | `/etc/logrotate.d/w3panel` (copy then truncate) |

A site's logrotate file is written at its creation from `resources/etc/logrotate/template`: daily rotation, 7 files, delayed compression, `create 0640 root <group>` for nginx (then `systemctl reload nginx`), `create 0640 <account> <group>` for PHP. The site reads its logs through the panel (Logs tab, `internal/sitelogs`) or through the `~/logs/nginx` link (L156).

## 3. Monitoring

Overview; package details are in [../modules/monitoring.md](../modules/monitoring.md).

### 3.1 What runs permanently

| What | Frequency | Effect |
|---|---|---|
| `w3paneld` (`metrics.Daemon`) | every minute | writes `instance_cpu`, `instance_memory`, `instance_load_average`, `instance_disk_usage` ("/" and "/home") and the CPU and memory of each site; read by the dashboard and `GET /host/metrics` |
| uptime probe (`uptime.Checker`, in the panel) | every minute (`uptime.Interval`) | HTTPS request to nginx on `127.0.0.1:443` with the site's name; after 5 consecutive failures (`uptime.FailThreshold`): critical notification `Site down: <domain>`, then `Site back up: <domain>` on recovery. Runs only if the panel is running |
| sending alerts (`alerts.Service.Run`, in the panel) | every 30 s (`alerts.PollInterval`) and at each notification added by the panel | `alert_delivery` queue: e-mail and webhook; retries at 1, 5, 15 min then every hour for 24 h; a notification picked up more than one hour after its creation is not sent (L198) |
| completion of application updates (`panel.WatchAppOperations`) | continuously | alert on failure |

### 3.2 Monitoring scheduled tasks

Excerpt from `packaging/cron/w3panel`:

| Time | Command | Role |
|---|---|---|
| every 5 min | `wpanelctl monitor:check` | thresholds and services (below); heartbeat; sending pending alerts if the panel is stopped |
| every 5 min | `wpanelctl logs:watch` | serious log events: notification according to Settings > Alerts |
| every 5 min | `wpanelctl quota:check` | site disk quotas (no effect if they are inactive) |
| 5:05 | `wpanelctl nginx:config:check` | `nginx -t`; failure: critical notification `The nginx configuration is invalid` |
| 7:05 | `wpanelctl tasks:check` | freshness of the important tasks, leftovers of interrupted operations, absence of an off-server backup |

`monitor:check` (`internal/monitor`) creates a notification for:

| Subject | Threshold | Severity |
|---|---|---|
| `Disk space low on <path>` / `Disk space critical on <path>` | 90% / 95% of "/", "/home", "/var", "/opt" (a partition counted once) | warning / critical |
| `Inodes low on <path>` / `Inodes critical on <path>` | same thresholds | warning / critical |
| `Memory almost full` | available RAM below 5% | warning |
| `Load high` | 15-min load above 2 per core | warning |
| `Processes killed for lack of memory` | the kernel's `oom_kill` counter up since the previous run | warning |
| `Service not running: <unit>` | `nginx`, `mariadb`, `proftpd`, `ssh` if installed; `w3panel`, `w3paneld`, `w3panel-api`, `w3panel-acmedns`, `cron`, `w3panel-clamd`, `w3panel-clamav-relay` if enabled; PHP-FPM of each version and of each site | critical |

An unread notification with the same subject is not repeated (`notify.Add`). The heartbeat is a `GET` to the address set in the alerts (`HeartbeatURL`); it lets an external service notice that a server no longer responds.

`tasks:check` (`internal/taskstate`) tracks the last success of each important task (keys `config.w3panel_task_last_<name>`) and creates `Scheduled task late: <label>` beyond 48 h:

| Name | Task | Tracked |
|---|---|---|
| `panel_db_backup` | `w3panel db backup` | always |
| `database_dumps` | `wpanelctl db:backup` (dumps of the site databases) | always |
| `certificates_renew` | `wpanelctl lets-encrypt:renew:certificates` | always |
| `web_access_pass` | `wpanelctl site:web-access:apply` | always |
| `ftps_users_sync` | `wpanelctl ftps:users:sync` | always |
| `remote_backup`, `system_backup` | remote backup and system archive | if the remote backup is enabled |
| `cloud_snapshots` | automatic snapshots | from their first success |

A task never seen is tracked from the first check. `tasks:check` also reports `No backup outside this server` and `Leftovers of interrupted site operations` (accounts, vhosts or cron files without a site in the database, `internal/leftovers`).

## 4. Health checks

| Check | Command | Result |
|---|---|---|
| Panel online | `curl -fsSk https://127.0.0.1:8443/healthz` | `{"checks":{"database":"ok"},"status":"ok"}` and 200; `"error"` and 503 if the database does not answer `SELECT 1` within 3 s. No session, outside the panel's HTTP authentication; no version in the response |
| Server (through the API) | `GET /api/v1/host/health` (key with `host:read`) | `ok`, or `degraded` and 503 if the panel database or nginx is missing |
| Configuration | `w3panel config check` | shows listener, protocol, certificate, database and secret path, then `configuration valide`; exit code 1 with `ERREUR : …` if the secret or the TLS pair is unreadable. Unknown key in the file: `configuration invalide` |
| Panel certificate | `w3panel tls check` | subject, names, validity period; exit code 0, 1 (HTTPS disabled or invalid pair), 3 (outside the validity period); warning if the key is too open |
| Panel database | `w3panel db check` | SQLite version, journal mode, discrepancies, pending migrations; exit code 0 (`schéma conforme`), 1, 2 |
| Third-party APT repositories | `w3panel repos check` | metadata and key fingerprints of the repositories (PHP, MariaDB, Redis), without writing anything; `--with-postgresql` for PostgreSQL |
| Supported system | `w3panel repos platform` | detected system; exit code 1 if it is not supported |
| nginx | `sudo -u wpanel wpanelctl nginx:config:check` (or as root) | nothing if `nginx -t` succeeds; otherwise a message and a critical notification |
| Tasks and leftovers | `sudo -u wpanel wpanelctl tasks:check` | subjects of the notifications created |
| Thresholds and services | `sudo -u wpanel wpanelctl monitor:check` | subjects of the items in alert |
| Metrics | `runuser -u wpanel -- /usr/bin/w3paneld --config /etc/w3panel/config.toml --once` | writes one measurement and summarizes it (`minute … UTC : cpu …, mémoire …`) |
| API jobs in progress | `w3panel-api --config /etc/w3panel/config.toml jobs active` | number of pending or running jobs (0 if the API database does not exist) |

Status commands specific to an area (root profile unless stated): `wpanelctl waf:status` (root and wpanel), `quota:status`, `antivirus:status` (root and wpanel), `site:web-access:status`, `site:single-account:status`, `module:list`, `site:domain:list`.

`w3panel-setup` waits for `/healthz` at the end of each installation or update (30 tries of one second, `W3PANEL_HEALTH_TRIES`); without an answer, it exits with an error: "le panneau ne répond pas sur le port 8443 (journalctl -u w3panel) : paquet laissé non configuré, relancer « dpkg --configure -a » une fois le problème corrigé".

## 5. Routine maintenance

### 5.1 Automatic tasks

| Time | Task | Effect |
|---|---|---|
| 3:10 | `wpanelctl monitoring:data:clean` | metrics older than 24 h deleted in batches of 5000 rows |
| 3:15 | `wpanelctl db:backup --retentionPeriod=7` | dumps of the site databases ([../modules/backups.md](../modules/backups.md)) |
| 3:40 | `w3panel metrics site-disk` | space used by each site (no effect if quotas are active) |
| 4:15 | `w3panel db backup --dir /opt/w3panel/backups --keep 3` | copies of the panel and API databases |
| 4:25 | `wpanelctl site:web-access:apply` | nginx ACLs set again |
| 4:30 | `w3panel db purge-events --keep-days 365` | events older than 365 days, read notifications older than 90 days |
| 4:35 | `wpanelctl ftps:users:sync` | FTPS accounts file rewritten from the database |
| 4:40 | `wpanelctl cron:files:sync` | site cron files rewritten if they differ from the database |
| 5:15 | `wpanelctl lets-encrypt:renew:certificates --delay=true` | renewal (see 5.2) |
| 5:45 | `wpanelctl ftps:certificate:refresh` | panel certificate copied again for ProFTPD if it changed |
| 6:15, 6:20 | `vhost-templates:import`, `cloudflare:update:ips` (`--delay=true`) | vhost templates, Cloudflare ranges |
| 6:25 | `wpanelctl app:clean-up:sessions` | sessions inactive for 48 h or older than 7 days |
| every 8 h | `wpanelctl announcement:check` | announcements |
| night | `antivirus:signatures:update`, `antivirus:scan` (full on Sundays), `antivirus:quarantine:purge` | no effect as long as the antivirus is disabled |
| according to settings | `<provider>:snapshot:create --frequency=N`, `zfs:snapshot:create` | automatic snapshots |

Heavy tasks run under `nice -n 10` and `ionice -c2 -n7`. `/etc/cron.d/w3panel` is replaced at each update: a version modified on the server is set aside in `/var/lib/w3panel/cron.d-w3panel.old`; server-specific tasks go into `/etc/cron.d/w3panel-local` (`packaging/w3panel-setup`). The API additionally purges its audit log and its finished jobs (`api.audit_retention_days`, 90 days) at startup then every day.

### 5.2 Certificates

- **Sites**: `lets-encrypt:renew:certificates` renews 30 days before expiry (`certs.HTTPRenewDaysBeforeExpiration`, `DNSRenewDaysBeforeExpiration`), after a random wait of 0 to 60 min with `--delay=true`. Failure: notification `Let's Encrypt Certificate renew failed: <domain>.`; certificate in manual DNS-01: message `needs a DNS validation: TXT records to publish`. Imported certificates are never renewed: expiry reported at 30 days (warning) then 7 days (critical).
- **Custom domain of the panel**: renewed by the same task (Let's Encrypt); if imported, its expiry is reported.
- **Main panel certificate**: self-signed at installation (`w3panel tls selfsigned`); hot-reloaded when the files change (`server.tls.reload_interval_secs`, 60 s): replacing `cert.crt` and `private.key` in `/opt/w3panel/services/nginx/ssl-certificates/` is enough.

Details: [../modules/certificates.md](../modules/certificates.md).

### 5.3 Updates

- **W3Panel**: `curl -fsSL https://w3panel.siladel.fr/release/install | sudo bash -s -- --update` (copy of the databases by `db snapshot`, checks, rollback on failure); full procedure in [../installation/installation.md](../installation/installation.md#updating). Do not rerun the installation without `--update`.
- **Distribution packages**: apt, by hand, through the Settings > Applications tab or through `unattended-upgrades`. After each dpkg run, two hooks of the package (`packaging/apt/`) restart the PHP-FPM services of the sites whose program was replaced (`w3panel-php-fpm restart-updated`) and recheck the web application firewall rules (`w3panel-nginx-modules sync`); neither makes apt fail.
- **Package configuration files modified by hand** (`config.toml`, sudoers, cron, logrotate): kept during an update with `--update` (`--force-confold`).

### 5.4 Purges and disk space

Retention of each table: [../data/data-model.md](../data/data-model.md), section 11. Nothing is purged in `antivirus_scan`, `antivirus_finding` and `w3panel_app_operation` except with the site. The SQLite database does not give back the space of deleted rows (no automatic `VACUUM`); **Not verified**: effect of the database size on a loaded server (no measurement in the repository).

## 6. Backups and restore

| What | How | Where |
|---|---|---|
| panel and API databases | `w3panel db backup` (cron 4:15, 3 copies) | `/opt/w3panel/backups/db-*.sq3`, `/opt/w3panel/backups/api/` |
| site databases | `wpanelctl db:backup --retentionPeriod=7` (cron 3:15) | see the backups doc |
| sites and system archive (secret, configuration, panel databases, ACME-DNS) | remote backup (rclone, optional `age` encryption) | remote storage |
| snapshots | cloud providers, ZFS | off the server or ZFS dataset |

Local copies do not protect against the loss of the server: `tasks:check` reports `No backup outside this server` as long as no remote backup or automatic snapshot is in place. Restoring the panel database: [../data/data-model.md](../data/data-model.md), section 12. Restoring a site, system archive and full rebuild (`w3panel-rebuild`): [../modules/backups.md](../modules/backups.md) and [../installation/installation.md](../installation/installation.md#recovering-a-lost-server).

## 7. Troubleshooting

### 7.1 The panel does not respond

```sh
systemctl status w3panel
journalctl -u w3panel -n 50 --no-pager
curl -sk https://127.0.0.1:8443/healthz
```

The panel stops before opening its port at the first error (order: secret, database, migrations, schema, certificate, templates, port; `app.serve`). Messages to look for in the log:

| Message | Cause | Action |
|---|---|---|
| `configuration invalide :` followed by the list | unknown key or out-of-range value in `config.toml` | fix it, `w3panel config check` |
| `secret applicatif /etc/w3panel/app_secret : lisible par tous (mode …), attendu 0640 ou plus strict` | permissions of the secret | `chown root:wpanel` and `chmod 0640` |
| `secret applicatif … : fichier vide` or missing file | secret lost | put back the secret from the backup; a new secret makes the encrypted values of the database unreadable; what to redo: L266 |
| `base de données absente : … (pour une installation neuve : w3panel db migrate --create)` | wrong `database.path` or database deleted | fix the path or restore the database |
| `base … : N migration(s) en attente (w3panel db migrate)` | interrupted update | `w3panel db migrate` (under `wpanel`) |
| `base … : schéma non conforme (N écart(s), voir w3panel db check)` | database modified by hand or from another version | `w3panel db check`, then restore a copy |
| error loading the certificate or the key | invalid pair, permissions | `w3panel tls check`; `w3panel tls selfsigned --cert … --key … --force` (under `wpanel`, like `w3panel-setup`) to start again from a self-signed certificate |
| listen error on the port | another process on `:8443`, or two panels | `ss -ltnp 'sport = :8443'` |

The service runs but the browser cannot reach it: check the firewall (table `firewall_rule`, 8443 open by default; `ufw status`), the panel's HTTP authentication (`/opt/w3panel/services/nginx/basic-auth/credentials`, to remove with `wpanelctl wpanel:disable:basic-auth`) and, behind a proxy, `server.plain_http = "proxy"` and `server.trusted_proxies`. `/healthz` remains reachable without HTTP authentication.

### 7.2 Migration failure during an update

`w3panel-setup` stops the panel and the API before `w3panel db migrate`; if a step fails, they **stay stopped** (the new code does not start on a badly migrated database) and dpkg leaves the package "not configured".

```sh
runuser -u wpanel -- /usr/bin/w3panel --config /etc/w3panel/config.toml db migrate
```

| Output | Meaning |
|---|---|
| `migration N (nom) : appliquée` then `migration M (nom) : <erreur SQLite>` | the migrations before M are done; M is rolled back (its transaction) |
| `schéma partiel : tables absentes : …` (exit code 2) | incomplete database, nothing was modified: restore a copy |
| `database is locked` | another process is writing (cron, `wpanelctl`) beyond `busy_timeout_ms`: run again |

Once the cause is fixed: `dpkg --configure -a`. With `--update`, a failure triggers the automatic rollback (databases put back from `/var/lib/w3panel/pre-update`, old package reinstalled; limitations: L239).

After the migrations, `w3panel-setup` runs `w3panel db encrypt-secrets` (secrets written in plain text by an earlier version: [../data/data-model.md](../data/data-model.md), sections 3 and 9). The panel stays stopped meanwhile: about 13 s per 100 certificates in the history on a development machine, more on a small server. A failure does not stop the update: warning "secrets de la base pas tous chiffrés ou fichier non nettoyé", values still readable, resumed at the next update or by hand:

```sh
runuser -u wpanel -- /usr/bin/w3panel --config /etc/w3panel/config.toml db encrypt-secrets
```

| Output | Meaning |
|---|---|
| `secrets chiffrés : N/N` then `fichier de la base nettoyé` | everything is done |
| `secrets de la base déjà chiffrés` | nothing to do |
| `… (VACUUM : …)` (exit code 1) | secrets encrypted, but cleaning impossible (disk space: it needs that of a second database; database busy): free some space and run again |

### 7.3 Certificate

- **Panel certificate expired**: `w3panel tls check` returns 3. The log contains `TLS : certificat hors de sa période de validité`. Replace the pair; reloading happens without a restart.
- **Site renewal failing**: notification `Let's Encrypt Certificate renew failed: <domain>.` with the authority's error. Frequent causes: DNS no longer pointing to the server, port 80 closed, `nginx -t` failing. Rerun by hand: `sudo -u wpanel wpanelctl lets-encrypt:renew:certificates`. An invalid nginx configuration blocks everything: `wpanelctl nginx:config:check` says so ("nginx -t fails: no vhost can be changed, no certificate renewed and nginx will not restart until it is fixed.").
- **Too many requests**: a site is limited to 5 orders requested by one person in 3 hours (`w3panel_certificate_order`).

### 7.4 Site with a 502 error or PHP-FPM stopped

nginx reaches the site's PHP-FPM through the socket `/run/php/w3panel-<account>-<version>.sock` (`phpfpm.SocketPath`); a Node.js or Python application through `/run/w3panel-app/<account>.sock`, relayed to `/home/<account>/run/app.sock`.

```sh
tail -n 50 /var/log/w3panel/nginx/<account>/error.log
systemctl status 'w3panel-php-fpm@8.4-<key>.service'
journalctl -t php-fpm-<key> -n 50
tail -n 50 /home/<account>/logs/php/error.log
ls -l /run/php/w3panel-<account>-8.4.sock
```

| Finding | Lead |
|---|---|
| service failing at startup | pool refused by `php-fpm -t` (`w3panel-php-fpm check`, `ExecReload`): `wpanelctl php:pools:sync` (root) resets the pools to the template and reports a missing pool (`Pool missing, not created: …`) |
| processes killed, `Processes killed for lack of memory` | the site's memory limit reached (`MemoryMax`, 1 GB by default; `OOMPolicy=continue`: only the offending process dies): raise it with `wpanelctl site:limits` or in the site's Settings |
| socket missing after a PHP update | the apt hook restarts the services whose program changed; otherwise `systemctl restart` of the site's service |
| 502 on a Node.js or Python site | the application must create `/home/<account>/run/app.sock`; state of the gate: `systemctl status w3panel-app@<account>.socket` |
| 503 | site suspended (`site.suspended_at`), reactivated by `wpanelctl site:reactivate` ([../modules/sites.md](../modules/sites.md)) |

The uptime probe counts any 500-or-higher response (and the absence of a response) as a failure; a suspended site is not probed (`uptime.Checker.Check`).

### 7.5 System operation refused

The panel, the API and `wpanelctl` (`wpanel` account) go through `sudo -n` for operations as root or under a site's account (`system.Exec.Argv`). Two kinds of refusal:

| Message | Origin | Lead |
|---|---|---|
| `commande refusée : <nom> : programme non autorisé` (or `identité refusée`, `chemin absolu attendu`…) | W3Panel's closed list (`system.ErrNotAllowed`), before any call to sudo | code anomaly or diverted call: read the panel log |
| `commande <nom> : code <n> : <erreur de sudo ou du programme>` | sudo refused, or the program failed | see below |

Checks:

```sh
visudo -cf /etc/sudoers.d/w3panel
sudo -l -U wpanel
grep NoNewPrivs /proc/$(systemctl show -p MainPID --value w3panel)/status
```

- `w3panel-setup` checks `/etc/sudoers.d/w3panel` with `visudo` at each update: a refused file is replaced by the package's one (copy in `/var/lib/w3panel/sudoers-w3panel.refuse`).
- `NoNewPrivs: 1` on the panel process prevents sudo from working; `w3panel-setup` installs a systemd drop-in (`w3panel-systemd-compat.conf`) and warns: "le panneau a toujours NoNewPrivileges : sudo refusera les opérations système (journalctl -u w3panel)".
- `system.dry_run = true` in `config.toml`: no command is run (log: `simulation : commande non exécutée`).

Privilege model: [../modules/root-system.md](../modules/root-system.md).

### 7.6 Disk full

Reported by `monitor:check` (`Disk space critical on <path>`, `Inodes critical on <path>`). A SQLite database on a full disk refuses writes: the panel shows errors, metrics, sessions and notifications are no longer written.

```sh
df -h / /home /var /opt; df -i / /home
du -sh /opt/w3panel/backups /var/log/w3panel /var/lib/w3panel /home/* 2>/dev/null | sort -h | tail
```

Leads, in order: site logs (`/var/log/w3panel/nginx/`, `~/logs/php/`), local copies and dumps (`/opt/w3panel/backups`, site backups), `/var/lib/w3panel/pre-update` (copy from the last update), antivirus quarantine (`/var/lib/w3panel/quarantine`, purged after 30 days), systemd journal (`journalctl --disk-usage`). Per-site disk quotas are set in the panel (`wpanelctl quota:status`). After freeing space, restart the panel if errors persist.

### 7.7 "database is locked"

A write waited longer than `database.busy_timeout_ms` (5 s) for another writer. Possible causes: massive purge run by hand, long operation inside a transaction, copy of the database by an external tool. The code's purges are done in batches to avoid it. Increasing `busy_timeout_ms` is possible (`config.toml`, then restart the services). Never switch the database to WAL by hand (L283).

### 7.8 Alerts not received

- The panel sends the alerts; if it is stopped, `monitor:check` sends them every 5 minutes.
- State of the queue (read-only):

  ```sh
  runuser -u wpanel -- sqlite3 -readonly /opt/w3panel/htdocs/app/data/db.sq3 \
    "SELECT channel, state, attempts, next_try, last_error FROM alert_delivery ORDER BY id DESC LIMIT 20"
  ```

  (`sqlite3` is not installed by the package.) `failed`: given up after 24 h of failures; `cancelled`: channel removed before sending.
- E-mail alerts require TLS and a recognized certificate (L197). Settings and test sending: Admin > Alerts ([../modules/monitoring.md](../modules/monitoring.md)).

### 7.9 Scheduled task late

Notification `Scheduled task late: <label>`: the task has not succeeded for 48 h.

```sh
journalctl -t w3panel-cron --since "2 days ago" | grep -i error
systemctl status cron
```

Rerun the task by hand under the right profile (table 5.1); the success clears the alert at the next check.

### 7.10 Interrupted site operation

An abrupt stop during the creation or deletion of a site can leave an account, a vhost or a cron file without a site in the database. `tasks:check` lists them in `Leftovers of interrupted site operations` with the instruction: check them, remove them by hand (`userdel -r`, `rm`), then `nginx -t` and reload nginx. A site stuck after an interrupted restore is recovered with `wpanelctl site:restore:rollback --domainName=…` or `site:restore:discard` ([../modules/backups.md](../modules/backups.md)).

## 8. Known limitations

The open limitations (alerts, update rollback, logs, units) are kept in [limits-and-findings.md](../development/limits-and-findings.md), in particular: L127 (`ReadWritePaths` of `w3paneld` fixed to the default database path), L156 (nginx logs of the sites), L197 to L201 (alerts), L239 (limitations of the rollback), L266 (lost application secret), L283 (API database without WAL).
