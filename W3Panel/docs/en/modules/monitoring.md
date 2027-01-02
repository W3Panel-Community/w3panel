# Monitoring: metrics, notifications and alerts

**English** · [Français](../../fr/modules/doc_supervision.md)

This document describes the W3Panel monitoring chain: collection of metrics (server and
sites), display (dashboard, site ranking, API), periodic checks (thresholds, services, late
tasks, quotas, site uptime), administration notifications and their delivery to the outside
(e-mail, webhook, heartbeat).

Packages covered: `internal/metrics`, `cmd/w3paneld`, `internal/sitemetrics`,
`internal/dashboard`, `internal/instance`, `internal/monitor`, `internal/notify`,
`internal/alerts`, `internal/uptime`, `internal/diskquota`, `internal/taskstate`,
`internal/versioncheck`. Paths are relative to `W3Panel/`.

## Contents

1. [Overview](#1-overview)
2. [w3paneld and internal/metrics](#2-w3paneld-and-internalmetrics)
3. [internal/sitemetrics](#3-internalsitemetrics)
4. [internal/dashboard](#4-internaldashboard)
5. [internal/instance](#5-internalinstance)
6. [internal/notify](#6-internalnotify)
7. [internal/alerts](#7-internalalerts)
8. [internal/monitor](#8-internalmonitor)
9. [internal/uptime](#9-internaluptime)
10. [internal/diskquota](#10-internaldiskquota)
11. [internal/taskstate](#11-internaltaskstate)
12. [internal/versioncheck](#12-internalversioncheck)
13. [Scheduled tasks](#13-scheduled-tasks)
14. [Tables used](#14-tables-used)
15. [Settings](#15-settings)
16. [Known limits and points of attention](#16-known-limits-and-points-of-attention)

## 1. Overview

Three families of processes take part in monitoring, all under the `wpanel` account:

| Process | Role in monitoring | Network |
|---|---|---|
| `w3paneld` (systemd service) | collects every minute the server's CPU, memory, load and disks, and the CPU/memory of each site | none (`PrivateNetwork=yes`) |
| `w3panel` (panel service, `w3panel serve`) | displays the metrics; sends the alerts (`alerts.Service.Run`); probes the sites every minute (`uptime.Checker.Run`) | yes |
| `wpanelctl` / `w3panel` run by cron | periodic checks (`monitor:check`, `tasks:check`, `quota:check`), site disk measurement, metrics purge | yes (`monitor:check` can send the alerts) |

All data goes through the panel's SQLite database (tables `instance_*`,
`w3panel_site_*`, `notification`, `alert_delivery`, `alert_condition`, `config`). No
process calls another one directly: a check writes a notification, the panel rereads it
and sends it.

```text
w3paneld ──(every minute)──► instance_*, w3panel_site_cpu/memory
cron: metrics site-disk ───────► w3panel_site_disk_usage
cron: quota:check ─────────────► w3panel_site_disk_quota, w3panel_site_disk_usage ─┐
cron: monitor:check, tasks:check ──► alert_condition ──┐                                 │
panel: uptime.Checker ─────────► w3panel_site_uptime │                                 │
                                         notify.Add / AddTransition / AddResolved / Sync ◄┘
                                                        ▼
                                                  notification
                                                        ▼  (cursor w3panel_alerts_cursor)
                                    alerts.Service.Dispatch ──► alert_delivery ──► SMTP / webhook
```

## 2. w3paneld and internal/metrics

### Role

`cmd/w3paneld/main.go` is the metrics daemon. It only imports `internal/config`,
`internal/store` and `internal/metrics`; it sends nothing to the outside. The absence of
network imports in `internal/metrics` is checked by the test `TestNoNetworkImports`
(`internal/metrics/metrics_test.go`).

### Command line

```sh
w3paneld [--config FILE] [--once] [--version]
```

| Option | Effect |
|---|---|
| `--config` | configuration file (default: `$W3PANEL_CONFIG` or `config.DefaultPath`) |
| `--once` | `Daemon.Prime`, one-second wait, a single `Daemon.Tick`, then display of a summary (`minute … UTC : cpu N %, mémoire N %, charge …, / N %, /home N %, K site(s)`) and exit |
| `--version` | version injected at build time (`-ldflags "-X main.version=…"`) |

Exit codes: 0 success, 1 invalid configuration, unreadable database or missing tables, 2
invalid arguments.

### Startup

1. `config.Load`, log `cfg.Log.Logger`.
2. `store.Open` with `database.path` and `database.busy_timeout` from `config.toml`.
3. `metrics.CheckTables`: the tables `instance_cpu`, `instance_memory`,
   `instance_load_average`, `instance_disk_usage` must exist; otherwise exit with an error
   ("w3panel db migrate").
4. `metrics.SiteTablesPresent`: if the tables of migration 0008 exist, a
   `metrics.SiteCollector` is plugged in; otherwise per-site metrics are disabled with a
   warning.
5. `Daemon.Run(ctx)` until SIGINT or SIGTERM.

### Types and functions

| Item | Role |
|---|---|
| `metrics.Source` (interface) | `CPU()`, `Memory()`, `Load()`, `Disk(path)`; implemented by `metrics.Proc` (reads `/proc` and `statfs`), replaced by a fake in tests |
| `metrics.ProcessSource` | list of processes (`Proc.Processes`, reading of `/proc/<pid>/stat` and `/proc/<pid>/status`, without following links) |
| `metrics.Collector` | server collection; keeps the previous CPU reading to measure the elapsed minute (`Prime`, `Collect`) |
| `metrics.SiteCollector` | collection per site account (`Accounts`, `Prime`, `Collect`) |
| `metrics.Sample` | metrics of one minute (`At`, `CPU`, `Memory`, `Load`, `Disks`, `Sites`); an unreadable metric is `nil` and is not written |
| `metrics.SiteSample` | `SiteID`, `CPU *float64` (% of the whole machine, two decimals), `Memory int64` (bytes) |
| `metrics.Daemon` | loop: `Prime`, `Tick`, `Run` |
| `metrics.Write` | writes a `Sample` in a single transaction (`db.InTx`) |
| `CPUPercent`, `MemoryPercent`, `DiskPercent`, `Minute` | calculations (see below) |
| `ParseStat`, `ParseMeminfo`, `ParseLoadavg`, `ParseProcessStat`, `ParseProcessStatus` | parsing of the `/proc` files |
| `metrics.Disks` | `["/", "/home"]` |
| `metrics.LoadPeriods` | `[1, 5, 15]` |
| `metrics.MinSiteUID` | 1000: a site account with a lower UID is not measured |

### Calculations

- **Server CPU**: difference of the counters of the `cpu` line of `/proc/stat` between two
  readings (`CPUPercent`); false if the interval is empty or if the counters go backwards.
  `guest` and `guest_nice` are excluded from the total (`CPUTimes.Total`).
- **Memory**: `MemTotal − MemAvailable` as a percentage (`MemoryPercent`).
- **Disks**: `(Blocks − Bfree) / Blocks` through `statfs` on `/` and `/home`, root's reserve
  counted as free (`DiskPercent`).
- **Load**: first three values of `/proc/loadavg`, written as `%0.2f` text.
- **Per site**: `SiteCollector.Accounts` reads `id` and `user` from the `site` table and resolves
  the UID (`LookupUID`, default `os/user`). `Collect` adds up, per UID, the difference in CPU
  time (`utime + stime`) of each process since the previous reading, relative to the elapsed
  time of all cores, capped at 100 %; the memory is the sum of the `VmRSS` values. A
  process that appeared during the minute counts in full; a process that ended during the
  minute is lost (L193).

### Loop and writing

`Daemon.Run` waits for the start of each full minute (`Minute(now).Add(time.Minute)`), then
calls `Tick`. `Tick` ignores a minute already written by the process (early wake-up,
clock set back). A write error is logged (`écriture des mesures`) and the next minute
is attempted. Site rows are inserted with
`… WHERE EXISTS (SELECT 1 FROM site WHERE id = ?)`: a site deleted between reading the
accounts and writing does not cancel the whole minute.

### systemd unit

`packaging/systemd/w3paneld.service`: `User=wpanel`, `Restart=on-failure`,
`PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`, `IPAddressDeny=any`,
`ProtectSystem=strict`, `ProtectHome=read-only`, writing limited to
`ReadWritePaths=-/opt/w3panel/htdocs/app/data -/home/wpanel/htdocs/app/data` (SQLite
`-journal` and `-wal` files), empty `CapabilityBoundingSet=`. The unit's comment
states that neither `ProtectProc=invisible` nor `ProcSubset=pid` must be added: they would hide
the sites' processes. `/proc` is mounted with `hidepid=invisible,gid=w3proc`; `wpanel` is
a member of `w3proc` and therefore sees all processes (see
[../security/security.md](../security/security.md), §4.1).

**Point of attention**: if `database.path` changes in `config.toml`, `ReadWritePaths` must
be adjusted by hand, otherwise `w3paneld` can no longer write.

## 3. internal/sitemetrics

### Role

Reading and maintenance of per-site metrics: chart series, site ranking,
daily disk measurement, purge.

| Function or type | Role |
|---|---|
| `DiskCollector` (`disk.go`) | measures the space used by each site's folder; used by `w3panel metrics site-disk` |
| `DiskCollector.Collect` | sites one by one (reading `SELECT id, user FROM site`); the failure of one site is logged and does not stop the others; returns `DiskReport{Measured, Failed}` |
| `ParseDu` | reads the `<bytes>\t<folder>` output of `du`; refuses several lines or a folder other than `/home/<account>` |
| `Load(ctx, db, siteID, w)` | series of a site over a `dashboard.Window`: average CPU (%), average memory (MiB), disk (GiB, last known value at the end of the slot), `LastDisk` |
| `LoadTotal(ctx, db, siteIDs, w)` | slot-by-slot sum of the series of several sites (customer dashboard) |
| `Ranking(ctx, db, from, to, sortBy)` | ranking of all sites: average CPU, CPU peak, average memory, last disk |
| `ParseSort` | key `cpu` (default), `memory` or `disk` |
| `Clean(ctx, db, before)` | deletes the metrics older than `before` in batches (`db.DeleteInBatches`), keeping the last disk measurement of each site |
| `HumanBytes` | display in binary units ("512 KB", "1.5 MB", "1.50 GB") |

### Disk measurement

`app.MetricsSiteDisk` (`internal/app/sitemetrics.go`):

1. refuses a database that is not migrated (`store.Pending`);
2. reads the quota state (`diskquota.Read`): if quotas are active, prints
   "quotas de disque actifs : mesure par wpanelctl quota:check" and exits with 0;
3. otherwise runs `DiskCollector.Collect`. Each measurement goes through `system.SiteDiskUsage(user)`:
   `du -s -x -P -B1 -- /home/<account>` under the identity of the site account (`As` field), timeout
   `SiteDiskUsageTimeout`, codes 0 and 1 accepted, output limited to 4096 bytes. The account is
   checked (`userNameRe`, `reservedUsers`).

Output: `N site(s) mesuré(s)`; code 1 and `échec pour : …` if at least one site failed.

### Consumers

| Entry point | File | Use |
|---|---|---|
| `GET /admin/site-usage` ("Site Usage" page, administrators) | `internal/panel/sitemetrics.go` | `Ranking`, parameters `timeRange` and `sort` |
| `GET /dashboard` for a client | `internal/panel/dashboard.go` (`clientDashboard`) | `LoadTotal` over the client's sites, with the allocated limits |
| `GET /api/v1/sites/{site}/metrics` | `internal/api/routes/sitedata.go` | `Load`; parameter `timeRange` |
| `monitoring:data:clean` | `internal/cli/commands.go` | `Clean` |

The "Monitoring" tab of a site's page no longer exists (G-340): a site's metrics
are visible in the customer dashboard and through the API.

## 4. internal/dashboard

Computes the series of the server dashboard from the `instance_*` tables.

| Item | Role |
|---|---|
| `LastThirtyMinutes` … `LastTwelveHours` | values 1 to 5 of the `timeRange` parameter |
| `ParseRange(v)` | only the exact digits `1` to `5` are accepted; otherwise 1 |
| `Window{Start, End, Step}` and `NewWindow(timeRange, now)` | end rounded to the nearest 5 minutes; step and duration: 5 min / 30 min, 10 min / 1 h, 30 min / 3 h, 1 h / 6 h, 2 h / 12 h |
| `Window.Points`, `Window.Categories(loc)` | slot ends and `15:04` labels in the user's time zone |
| `Load(ctx, db, w)` | `Series{CPU, Memory, Disk["/"|"/home"], Load[1|5|15]}`: average (`AVG`) of each slot `BETWEEN t-step AND t`, one query per point and per series; CPU, memory and disks truncated to an integer, load rounded to two decimals |
| `Series.GreatestLoad` | maximum of the Y axis of the load chart |
| `LoadLatest(ctx, db)` | last measured minute (most recent minute of `instance_memory`); `nil` if there is no metric |

Consumers: `GET /dashboard` (administrator and site manager; `p.dashboard` in
`internal/panel/dashboard.go`), `GET /api/v1/host/metrics` (`Deps.metrics`,
`internal/api/routes/host.go`, scope `host:read`, returns the last metric and the series
in UTC), and `sitemetrics` (same windows).

## 5. internal/instance

Describes the server for the templates (`instance` object) and the API, without sudo or network
requests.

| Item | Role |
|---|---|
| `Info` | `Hostname`, `OSName`, `OSVersion`, `Cores`, `MemoryBytes`, `IPv4`, `CloudProvider` |
| `Prober{Root, Config, Route}` and `Probe` | reads `/etc/lsb-release` (present: Ubuntu, version `VERSION_ID` from `/etc/os-release`; absent: Debian, version from `/etc/debian_version`), `processor` lines of `/proc/cpuinfo` (otherwise `runtime.NumCPU`), `MemTotal` from `/proc/meminfo`; keys `public_ipv4` and `cloud` of the `config` table |
| `DefaultRouteAddr` | source address of the default route, through a UDP `connect()` to `192.0.2.1:9` (no packet sent) |
| `IsPublicIPv4` | refuses private, CGNAT, reserved and documentation addresses |
| `Cache{Prober, TTL, Now}` and `Get` | snapshot kept for one minute by default; a failure is not cached |
| `Info.Template` | `instance` value of the templates (`instance.memory('GB')`, `environment.cloudProvider`, which drives the snapshots menu) |
| `DiskTotal`, `HumanSize` | size of a file system; display |

The public IPv4 comes from the `public_ipv4` key; failing that, from the default route if it is
public. The panel plugs in `instance.Cache.Get` in `internal/app/app.go`; the API calls
`instance.Prober.Probe` for `GET /api/v1/host/info`.

## 6. internal/notify

Records the administration notifications (`notification` table). It is the only entry
point for alerts: no check sends an e-mail or a webhook by itself.

### Severities and deduplication

`SeverityInfo = 1`, `SeverityWarning = 2`, `SeverityCritical = 3`. `Hash(subject)` (md5 of the
subject) serves as the deduplication key (`hash` column, index `notification_hash_created`).

The reminder interval is read by `RepeatHours` from the `w3panel_alerts_repeat_hours` key
of the `config` table (default `DefaultRepeat = 6`, bounds 1 to 168 h; `SetRepeatHours`
refuses values out of bounds). It is set in Settings > Alerts.

### Four ways to create a notification

| Function | Use | Deduplication |
|---|---|---|
| `Add` | one-off event (failed backup, certificate not renewed, operation leftovers…) | refused if a notification with the same subject exists from less than the reminder interval ago, read or not |
| `AddLocal` | like `Add`, but `local_only = 1`: never sent to the outside (abandoned alert delivery) | same |
| `AddTransition` | state change tracked by the caller (`uptime`, `diskquota`) | none |
| `AddResolved` | recovery message (`SeverityInfo`) linked by `resolves` to the last sendable notification of the alert's subject | none |
| `Sync` (`conditions.go`) | states reread at each run of a check (`monitor`, `taskstate`) | through the `alert_condition` table |

`Sync(ctx, db, source, found []Condition, closeAfter, now)` works within a transaction:

- new problem, or one whose subject has changed (same `Condition.Key`, for example disk
  "low" then "critical"): immediate notification;
- problem still present: reminder if the last notification is older than the
  reminder interval;
- problem absent for `closeAfter` consecutive runs: `alert_condition` row deleted and
  notification `Resolved: <subject>` (prefix `ResolvedPrefix`) linked to the alert;
- a run only closes the problems of its own `source`.

Returns a `SyncReport{Opened, Reminded, Resolved}`.

### Waking up delivery

Every successful insert calls `signalAdded`, which writes without blocking into a one-slot
channel (`Wakeup()`). Only the panel process reads this channel (`alerts.Service.Run`); the
notifications written by `wpanelctl`, cron or the API are picked up at the next periodic
run (30 s).

### Reading

`List` returns the `MaxListed = 1000` most recent ones; `SetRead` marks read or unread.
Consumers: pages `GET /admin/notifications`, `POST /admin/notification/mark/read/{id}`,
`POST /admin/notification/mark/unread/{id}`, `POST /admin/notification/delete/{id}`
(`internal/panel/adminevents.go`); API `GET /api/v1/host/notifications` and
`PATCH /api/v1/host/notifications/{notification}` (`internal/api/routes/hostextra.go`).

### Retention

`w3panel db purge-events --keep-days N` (`app.DBPurgeEvents`, cron 04:30, `N = 365`)
also deletes the notifications read more than `NotificationReadDays = 90` days ago and
all those older than `N` days. The `alert_delivery` rows follow through
`ON DELETE CASCADE`.

## 7. internal/alerts

### Role

Sends the notifications to the outside: e-mail (SMTP with STARTTLS or TLS) and generic
webhook (JSON POST signed with HMAC-SHA256), plus an optional heartbeat (GET). Settings
in the `config` table, secrets encrypted with the application key (`internal/secret`).

### Instances

- **Panel** (`internal/app/app.go`): `alerts.Service{DB, Cipher, Mailer, Host, Now, Log}`
  and `go pnl.Alerts.Run(ctx, notify.Wakeup(), alerts.PollInterval)`.
- **wpanelctl** (`internal/app/ctl.go`, `ctlAlerts`): same service, without wake-up; used by
  `monitor:check` (fallback delivery and heartbeat). Unreadable application secret: `nil`,
  nothing is sent.

### Constants

| Constant | Value | Meaning |
|---|---|---|
| `BatchSize` | 20 | maximum notifications taken and deliveries attempted per run |
| `MaxAge` | 1 h | a notification older than this when taken is not sent |
| `RetryFor` | 24 h | retry period for a failed delivery |
| `ClaimLease` | 5 min | reservation of a row while it is being sent |
| `PollInterval` | 30 s | run without wake-up |
| `MaxRecipients` | 20 | maximum e-mail recipients |
| `MinSecretLength` | 16 | minimum length of the webhook secret (maximum 256) |
| `SMTPTimeout` | 20 s | total timeout of an SMTP delivery |
| `WebhookTimeout` | 10 s | total timeout of a webhook delivery |
| `MaxWebhookURL` | 2048 | maximum length of the address |
| `StatusDays` | 7 | window of abandoned deliveries shown in the channel status |

### Delivery path

`Service.Dispatch` = `intake` then `deliver`:

1. **Intake** (`intake`): reads the `w3panel_alerts_cursor` cursor (`config` table). On the
   first run, or with no channel configured, the cursor is placed on the last notification
   without taking anything (history is never sent). Otherwise, the notifications
   `id > cursor` (20 at most) become one `alert_delivery` row per active channel
   (`email`, `webhook`), in the same transaction as the cursor advance. Excluded:
   `local_only` notifications, those older than `MaxAge`, those below the minimum
   severity. A recovery message (`resolves` not null) only goes out on the channels where the initial alert
   went out, whatever the threshold. If another process has already advanced the
   cursor, the run takes nothing (`errCursorMoved`).
2. **Delivery** (`deliver`): abandons the rows that are too old, then sends the rows that are due
   (`state = 'pending'` and `next_try` past). Each row is reserved (`next_try` advanced
   by `ClaimLease`) before sending: only one process sends it; a process killed during
   the delivery lets it be resumed at the end of the reservation (at least once). After a failure
   on a channel, its other rows wait for the next run.
3. **Retries**: delays `retryDelays` of 1, 5, 15 then 60 minutes, then every hour,
   for `RetryFor`. Beyond that, state `failed` and a critical local notification
   "Alert delivery failed (<channel>)" (`notify.AddLocal`, never sent: no loop).

States of a row: `pending`, `sent`, `failed` (abandoned), `cancelled` (channel removed
from the settings between intake and delivery). `Service.Run` chains
runs as long as the batch is full, then waits for the wake-up or the timer; an error is
logged (`envoi des alertes`) without stopping the loop.

`Service.Status` returns a `ChannelStatus{LastSent, Pending, Failed, LastError}` per channel,
shown in Settings > Alerts.

### E-mail (`smtp.go`, `oauth.go`)

- `Mailer.Send`: TCP connection, then `SecurityTLS` (TLS from the start of the connection, port 465) or
  `SecurityStartTLS` (STARTTLS required, port 587). Server certificate always verified;
  no delivery in clear text.
- Authentication (`SMTPSettings.Auth`): `auto` (PLAIN if advertised, otherwise LOGIN, otherwise
  PLAIN), `plain`, `login`, `xoauth2`, `oauthbearer`. LOGIN, XOAUTH2 and OAUTHBEARER are
  implemented in the package (`loginAuth`, `xoauth2Auth`, `oauthBearerAuth`); all require TLS and
  the right server name (`checkServer`).
- OAuth 2.0: before each delivery, `Service.accessToken` exchanges the saved refresh token
  for an access token (`OAuthClient.Refresh`, `grant_type=refresh_token`); a
  new refresh token returned by the provider replaces the old one. The access
  token is never saved. Suggested addresses: `GoogleTokenURL`, `MicrosoftTokenURL`.
  The OAuth client is the webhook's one (same protections, see below).
- `BuildMessage`: subject encoded per RFC 2047, quoted-printable body, CRLF line endings;
  addresses reparsed by `net/mail`, headers cleaned (`cleanHeader`): no injection.
- No error contains the password.

### Webhook (`webhook.go`)

`POST` request to the configured address, headers `Content-Type: application/json`,
`User-Agent: W3Panel-Alerts`, `X-W3Panel-Signature: sha256=<hex>` (HMAC-SHA256 of the
exact body with the secret). Body (`alerts.Body`):

```json
{"severity":"critical","subject":"Site down: example.com","message":"…","time":"2026-12-08T10:15:00Z","host":"serveur1"}
```

`severity` is `info`, `warning` or `critical`; `time` is in RFC 3339 UTC. Any response
outside 2xx is a failure, redirects included. Verification on the receiving side, for example:

```sh
printf '%s' "$CORPS" | openssl dgst -sha256 -hmac "$SECRET" | sed 's/^.* /sha256=/'
```

### SSRF protection

Applied to the webhook, the heartbeat and the OAuth client (`WebhookSender.client`):

- `ValidateWebhookURL`: HTTPS required, host present, no credentials or fragment,
  length ≤ 2048; a non-public literal IP address and `localhost` are refused;
- `dialGuard` checks the address actually dialed, after DNS resolution: a name that
  resolves to a private address is refused at connection time (`ErrForbiddenAddress`);
- `PublicAddr` refuses unspecified, loopback, private, link-local (including `169.254.0.0/16`,
  provider metadata), multicast, and the ranges of `blockedPrefixes`
  (`0.0.0.0/8`, `100.64.0.0/10`, documentation, benchmarking, `240.0.0.0/4`, NAT64, 6to4,
  Teredo, `fec0::/10`…); an IPv4 inside IPv6 is judged as the IPv4;
- no proxy (`Proxy: nil`), no redirect followed, no persistent connection,
  bounded timeouts;
- the full address is never copied into an error (it may carry a token).

`AllowInsecureLocalhost` only exists for tests: the panel always calls
`Service.Save(ctx, in, false)`. The SMTP server, set by the administrator, does not go through
this address check.

### Heartbeat

`Service.Heartbeat` does a `GET` of `HeartbeatURL` (`User-Agent: W3Panel heartbeat`) with
the same protected client; response outside 2xx: error. Called by `wpanelctl monitor:check`
every 5 minutes: an external service alerts when the calls stop (server or cron
stopped). Without an address: nothing.

### Settings (Settings > Alerts and Settings > SMTP)

Key `w3panel_alerts_settings` of the `config` table, JSON of the `Settings` type:

| JSON field | Form field | Check (`Service.Save`) |
|---|---|---|
| `minSeverity` | `min_severity` | 1 to 3 (default 2, warning) |
| `alertRecipients` | `alert_recipients` | separated by comma, semicolon, space or newline; 20 at most; plain addresses |
| `webhook.url` | `webhook_url` | `ValidateWebhookURL` |
| `webhook.secretEncrypted` | `webhook_secret` | 16 to 256 characters; empty: saved value kept |
| `heartbeatUrl` | `heartbeat_url` | `ValidateWebhookURL` |
| `logEvents` | `log_events` | `off`, `critical` (default), `error`; any other value: value kept ([logs.md](logs.md)) |
| `smtp.host`, `smtp.port`, `smtp.security`, `smtp.user`, `smtp.passwordEncrypted`, `smtp.from` | `smtp_host`, `smtp_port`, `smtp_security`, `smtp_user`, `smtp_password`, `smtp_from` | defaults port 587 and `starttls`; empty password: value kept |
| `smtp.auth`, `smtp.oauthTokenUrl`, `smtp.oauthClientId`, `smtp.oauthClientSecretEncrypted`, `smtp.oauthRefreshTokenEncrypted`, `smtp.oauthScope` | `smtp_auth`, `smtp_oauth_*` | `ValidAuth`; OAuth fields removed for the other mechanisms |
| (separate key `w3panel_alerts_repeat_hours`) | `repeat_hours` | 1 to 168; empty: value kept |

A refused setting saves nothing and shows the tab again with the messages. Saved
secrets are never shown again: only a hint (`Hints`, `OAuthHints`, last three
characters) is. The e-mail channel is only active with an SMTP server **and** at least one
recipient (`Settings.EmailEnabled`).

Panel routes (`internal/panel/adminalerts.go`, administrators only,
`alertsAllowed`):

| Route | Role |
|---|---|
| `GET /admin/settings/alerts`, `POST /admin/settings/alerts` | Alerts tab |
| `GET /admin/settings/smtp`, `POST /admin/settings/smtp` | SMTP tab |
| `POST /admin/settings/alerts/test/{channel}` | `Service.SendTest` (`email` or `webhook`), synchronous |
| `POST /admin/settings/smtp/test` | `Service.SendSMTPTest` to the address of the logged-in account |

## 8. internal/monitor

### Role

`monitor.Checker.Check`, run by `wpanelctl monitor:check` every 5 minutes, checks
the server thresholds and the state of the services, then notifies.

| Check | Threshold | Severity | Subject |
|---|---|---|---|
| Disk of `/`, `/home`, `/var`, `/opt` (a partition already seen is only counted once) | ≥ `DiskWarning` (90 %) / ≥ `DiskCritical` (95 %) | warning / critical | `Disk space low on <p>` / `Disk space critical on <p>` |
| Inodes of the same partitions | same thresholds | same | `Inodes low on <p>` / `Inodes critical on <p>` |
| Available RAM (`MemAvailable/MemTotal`, without swap) | < `MemoryMinFree` (5 %) | warning | `Memory almost full` |
| 15-minute load | > `LoadPerCPU` (2) × number of cores | warning | `Load high` |
| `oom_kill` counter of `/proc/vmstat` | increase since the previous run (key `monitor_oom_kill_last`) | warning, event (`notify.Add`) | `Processes killed for lack of memory` |
| Services | not `active`, `activating` or `reloading` | critical | `Service not running: <unit>` |

The disk is measured with `Bavail` (available blocks excluding root's reserve), whereas
`w3paneld` uses `Bfree`: the alert percentage is slightly higher than the one on the
dashboard.

Monitored services: `FixedUnits` (`nginx`, `mariadb`, `proftpd`, `ssh`) if they are
installed; `php<version>-fpm` of each version in `/etc/php/*/fpm`;
`w3panel-php-fpm@<version>-<key>` of each site (key: account or domain depending on
`fpm_by_account`); `EnabledUnits` (`w3panel`, `w3paneld`, `w3panel-api`,
`w3panel-acmedns`, `cron`, `w3panel-clamd`, `w3panel-clamav-relay`) only if they
are enabled. A unit that is not loaded (`not-found`) is ignored; `ssh` inactive with
`ssh.socket` active is considered healthy. 1000 units at most.

Readers replaceable in tests (fields of the `Checker`): `Statfs`, `Meminfo`, `UnitState`
(`systemctl show`), `PHPVersions`, `UnitEnabled` (`systemctl is-enabled`), `SocketActive`
(`systemctl is-active --quiet <name>.socket`), `LoadAvg`, `OOMKills`, `CPUs`.

The state items go through `notify.Sync` with the source `ConditionSource = "monitor"` and
`CloseAfter = 2`: a problem absent for two consecutive runs (10 minutes) is closed with
"Resolved". The disk `Key` (`Disk space on /home`) keeps the identity of the problem
between "low" and "critical".

### `monitor:check` command

`monitorCheck` (`internal/cli/maintenance.go`):

1. lock `monitor-check.lock` next to the database (`periodicLock`); if it is taken:
   "The previous run is still in progress: skipped.", code 0; as root, no lock;
2. `Checker.Check`; each subject is printed;
3. if `w3panel` itself is stopped, `e.Alerts.Dispatch` sends the pending alerts from `wpanelctl`
   (the cursor and the reservation prevent a double delivery);
4. `e.Alerts.Heartbeat`.

## 9. internal/uptime

### Role

Site uptime probe, in the panel process
(`go (&uptime.Checker{…}).Run(ctx, uptime.Interval)` in `internal/app/app.go`).

| Constant | Value |
|---|---|
| `Interval` | 1 min (first run after one minute) |
| `Timeout` | 10 s per probe (connection: 5 s) |
| `FailThreshold` | 5 consecutive failures |
| `Workers` | 8 sites probed at the same time |
| `UserAgent` | `W3Panel-Uptime/1` |

`LocalProbe` requests `/` from nginx on `127.0.0.1:443`, with the site name as SNI and `Host`, without
certificate verification or following redirects. `Result.Down`: no response or code ≥ 500;
2xx, 3xx, 401, 403, 404 count as up.

`Checker.Check` reads `SELECT id, domain_name FROM site WHERE suspended_at IS NULL` (a suspended
site deliberately returns 503 and is not probed; `siteops` clears its state on suspension and
on reactivation), reads all the states in one query, writes the whole run in one
transaction (`w3panel_site_uptime`, upsert protected by `WHERE EXISTS`), then notifies:

- at the 5th consecutive failure: `notify.AddTransition`, critical, subject `Site down: <domain>`;
- at the first success following an alert: `notify.AddResolved`, subject
  `Site back up: <domain>`, linked to the alert.

Display: red badge in the list of sites once the outage has been notified (`p.sites`,
`internal/panel/auth.go`). Its text (`uptime.Label`) is the HTTP message of the code received, not
translated: "Service Unavailable" for 503, "Bad Gateway" for 502, "HTTP 520" for a code with no
known message; "Down" (translated) if the site does not answer. The tooltip gives
`uptime.Describe(lastCode, lastError)` and the date. No history is kept; there is no
setting (see L352).

## 10. internal/diskquota

### Role

Panel side of the per-site disk quotas. Enabling and reading the state go through
`w3panel-root quota` (see [root-system.md](root-system.md)).

| Item | Role |
|---|---|
| `Status` and `Parse` | state `active`, `inactive`, `partial`, `unsupported` (reasons `container`, `fstype`, `tools`, `fstab`, `mount`), partition, options |
| `Read`, `Enable`, `Disable` | run `system.QuotaStatus`, `QuotaEnable` (12 min timeout), `QuotaDisable` through the `system.Runner` |
| `Usage`, `ParseReport` | output of `w3panel-root quota report` (`<account> used soft hard grace`, in KiB); `inactive` if quotas are off |
| `Level` | `LevelOK` (< 90 % of the threshold or unlimited), `LevelNear` (≥ 90 %), `LevelOver` (threshold exceeded, grace period running), `LevelFull` (hard limit reached or grace period expired) |
| `Checker.Check` | periodic collection |
| `SiteStates` | stored state of the sites, for the banner |

`Checker.Check`: quotas inactive, the `w3panel_site_disk_quota` table is emptied and nothing
else is done. Active: for each site account in the report, upsert into
`w3panel_site_disk_quota` and insert into `w3panel_site_disk_usage` (bytes), all
within one transaction; sites missing from the report lose their state. Notification
(`notify.AddTransition`) when the level rises above the last notified level
(`alerted_level`): `Disk space of <d> at 90 % of its limit` (warning),
`Disk limit exceeded by <d>` (warning), `Disk full for <d>` (critical). The saved
level goes back down with usage: a new rise notifies again.

Entry points: `wpanelctl quota:status`, `quota:enable`, `quota:disable` (root profile;
`quota:enable` then sets the saved thresholds through `siteops.Ops.ApplyDiskQuotas`),
`quota:check` (root or `wpanel`, lock `quota-check.lock`), quota card in
Settings > Resources (`POST /admin/settings/resources/quota`,
`internal/panel/adminresources.go`), full-site banner
(`internal/panel/diskquotabanner.go`).

## 11. internal/taskstate

### Role

Freshness of the important scheduled tasks. Each tracked task records its last
success (`Succeeded`, key `w3panel_task_last_<name>` of the `config` table);
`wpanelctl tasks:check` (07:05) alerts for those that have not succeeded for 48 h.

| Name (`Task.Name`) | Written by | Applies |
|---|---|---|
| `remote_backup` | `remotebackup` (site pass) | remote backup configured and enabled |
| `system_backup` | `remotebackup` (system archive) | same |
| `cloud_snapshots` | `cloud` (automatic or ZFS snapshots) | from the first success; `Forget` when automatic creation is disabled |
| `database_dumps` | `wpanelctl db:backup` | always |
| `panel_db_backup` | `w3panel db backup` (`internal/app/app.go`) | always |
| `certificates_renew` | `wpanelctl lets-encrypt:renew:certificates` | always |
| `web_access_pass` | `wpanelctl site:web-access:apply` | always |
| `ftps_users_sync` | `wpanelctl ftps:users:sync` | always |

A task never seen is tracked from the first check onwards (key
`w3panel_task_watch_<name>`): no alert the day after an update.

`Check` produces `notify.Condition` values (subject `Scheduled task late: <label>`) passed to
`notify.Sync` with the source `tasks` and `closeAfter = 1`. `CheckOffServer` adds the state
`No backup outside this server` (source `offserver`) when neither the remote backup nor
any automatic snapshot (`AutoKey` keys of `cloud.Specs`) is enabled.

`tasksCheck` (`internal/cli/maintenance.go`) then calls `leftovers.Scan` and creates, through
`notify.Add`, the warning `Leftovers of interrupted site operations` if it finds
accounts, vhosts or cron files without a site in the database.

## 12. internal/versioncheck

"Update available" button and version card of Settings > General.

| Item | Role |
|---|---|
| `Checker{URL, HTTP, Now}` | queries `URL` (plain text: the latest version); `-test` appended on the `test` channel |
| `Enabled` | true if `URL` is not empty |
| `Latest(ctx, channel)` | only one request at a time per address; result (failure included) kept `TTL = 1 h`; timeout `Timeout = 10 s`; response accepted only with 200 and if it matches `^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$` |
| `UpdateAvailable`, `Compare` | version comparison (same order as PHP's `version_compare`, checked by a test) |

Address: `app.version_check_url` in `config.toml` (`packaging/config.toml`:
`https://w3panel.siladel.fr/release/LATEST`); empty: no request. Channel: key
`release_channel` of the `config` table. Consumers: `GET /admin/app/version/check`
(`internal/panel/version.go`, JSON `{enabled, current, latest, updateAvailable}`) and
Applications page (`panelUpdate`, wait capped at 2 s, `internal/panel/adminapplications.go`).
`updateCommand` gives the displayed update command: `sudo w3panel-update` for the official site, otherwise the script of
the configured site (`…/release/LATEST` → `curl -fsSL …/release/install | sudo bash -s -- --update`).

## 13. Scheduled tasks

Excerpts from `packaging/cron/w3panel` (installed as `/etc/cron.d/w3panel`, account
`wpanel`, output sent to `journalctl -t w3panel-cron`):

| Schedule | Command | Package |
|---|---|---|
| `10 3 * * *` | `wpanelctl monitoring:data:clean` | 24 h purge of the `instance_*` tables (`DeleteInBatches`) and of the site metrics (`sitemetrics.Clean`) |
| `40 3 * * *` | `nice … ionice … w3panel --config /etc/w3panel/config.toml metrics site-disk` | `sitemetrics.DiskCollector` (no effect if quotas are active) |
| `30 4 * * *` | `w3panel … db purge-events --keep-days 365` | purge of events and notifications |
| `5 7 * * *` | `wpanelctl tasks:check` | `taskstate`, `leftovers` |
| `*/5 * * * *` | `wpanelctl monitor:check` | `monitor`, `alerts` (fallback, heartbeat) |
| `*/5 * * * *` | `wpanelctl logs:watch` | `logwatch`: serious log events |
| `*/5 * * * *` | `wpanelctl quota:check` | `diskquota.Checker` |
| `0 */8 * * *` | `wpanelctl announcement:check` | no effect: `announcementCheck` returns 0 without doing anything |

Example of a manual check:

```sh
sudo -u wpanel wpanelctl monitor:check
sudo -u wpanel w3paneld --config /etc/w3panel/config.toml --once
journalctl -t w3panel-cron --since today
```

## 14. Tables used

The details of the columns and migrations are in
[../data/data-model.md](../data/data-model.md).

| Table | Migration | Written by | Read by |
|---|---|---|---|
| `instance_cpu`, `instance_memory`, `instance_load_average`, `instance_disk_usage` | `0001_base_schema.sql` | `metrics.Write` | `dashboard` |
| `w3panel_site_cpu`, `w3panel_site_memory`, `w3panel_site_disk_usage` | `0008_site_metrics.sql` | `metrics.Write`, `sitemetrics.DiskCollector`, `diskquota.Checker` | `sitemetrics` |
| `w3panel_site_disk_quota` | `0033_site_disk_quota.sql` | `diskquota.Checker` | `diskquota.SiteStates` |
| `w3panel_site_uptime` | `0034_site_uptime.sql` | `uptime.Checker`, `siteops` (suspension) | list of sites |
| `notification` (+ `local_only`, `resolves`) | `0001`, `0043_alert_delivery.sql` | `notify` | panel, API, `alerts` |
| `alert_delivery` | `0043_alert_delivery.sql` | `alerts` | `alerts.Status` |
| `alert_condition` | `0043_alert_delivery.sql` | `notify.Sync` | `notify.Sync` |

## 15. Settings

| Setting | Location | Effect |
|---|---|---|
| `database.path`, `database.busy_timeout` | `config.toml` | database read and written by `w3paneld` and the commands |
| `log.level`, `log.format` | `config.toml` | `w3paneld` log |
| `app.version_check_url` | `config.toml` | version check; empty: disabled |
| `w3panel_alerts_settings` | `config` table (Settings > Alerts, Settings > SMTP) | channels, recipients, threshold, heartbeat |
| `w3panel_alerts_repeat_hours` | `config` table (Settings > Alerts) | reminder interval (1 to 168 h, default 6) |
| `w3panel_alerts_cursor` | `config` table (internal) | last notification taken |
| `monitor_oom_kill_last` | `config` table (internal) | last `oom_kill` counter |
| `w3panel_log_watch` | `config` table (internal) | positions of the last `logs:watch` run |
| `w3panel_task_last_<name>`, `w3panel_task_watch_<name>` | `config` table (internal) | task freshness |
| `public_ipv4`, `cloud` | `config` table | IPv4 and provider shown (`instance`) |
| `release_channel` | `config` table | channel of the version check |
| `remote_backup_enabled`, `remote_backup_storage_provider` | `config` table (remote backup) | read by `taskstate` |
| quotas active or not | `/home` partition, Settings > Resources | `quota:check`, `metrics site-disk` |

The thresholds of `monitor` (90 %, 95 %, 5 %, 2 per core) and of `uptime` (1 min, 5 failures) are
constants in the code, with no setting.

## 16. Known limits and points of attention

- Open limits in [limits-and-findings.md](../development/limits-and-findings.md):
  L193 (short-lived processes not counted in the per-site CPU), L352 (scope of the uptime
  probe).
- Alerts only go out if the panel is running, or at the next run of
  `monitor:check` when the panel is stopped; if cron is stopped as well, only the heartbeat
  (its absence) reveals it.
- The dashboard (`Bfree`) and `monitor` (`Bavail`) do not compute disk usage
  the same way.
- `wpanelctl announcement:check` is scheduled every 8 hours but does nothing.
- **Not verified**: actual delivery through XOAUTH2 and OAUTHBEARER with Google and Microsoft, and
  behavior of the uptime probe on a real machine (L352 states that it has
  not been tried on a VM).
