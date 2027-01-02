# Flows and process lifecycle

**English** · [Français](../../fr/architecture/doc_flux.md)

Contents: [Communication flows](#communication-flows) · [Handling a panel request](#handling-a-panel-request) ·
[Privilege escalation](#privilege-escalation) · [Startup](#starting-w3panel-serve) ·
[Other processes](#starting-the-other-processes) · [Graceful shutdown](#graceful-shutdown) ·
[Background tasks](#background-tasks-and-scheduled-tasks) · [Transient units](#transient-units-systemd-run) ·
[Typical request: creating a site](#typical-request-creating-a-php-site)

The components mentioned are presented in [components.md](components.md). The server's accounts, units and paths
are listed in [installation.md](../installation/installation.md#installed-files).

## Communication flows

```mermaid
flowchart TB
    V[Site visitor] -->|"TCP 80/443"| NG[nginx, www-data]
    B[Browser] -->|"HTTPS :8443"| P[w3panel serve]
    AC[API client] -->|"HTTPS :8443 /api/v1/"| P
    AC -.->|"HTTPS :8444, if the port is open"| A[w3panel-api]
    IA[MCP assistant] -->|"HTTPS :8443 /mcp"| P
    IA -->|"HTTPS :443 /mcp, domain of the site"| NG
    NG -->|"socket /run/w3panel/site-mcp.sock"| P
    P -->|"HTTPS 127.0.0.1:8444, pinned public key"| A
    P -->|"FastCGI, Unix socket"| AD[Adminer's PHP-FPM]
    P -->|"HTTP over Unix socket"| DNS[w3panel-acmedns]
    LE[Let's Encrypt] -->|"UDP/TCP 53"| DNS
    P -->|"sudo -n"| R[w3panel-root and libexec]
    A -->|"sudo -n"| R
    CRON[cron, wpanel account] --> CTL[wpanelctl]
    CTL -->|"sudo -n"| R
    P --> DB[(db.sq3)]
    A --> DB
    A --> ADB[(w3panel-api.sq3)]
    P --> ADB
    CTL --> DB
    D[w3paneld] --> DB
    NG -->|"socket /run/php/…"| FPM[Site PHP-FPM]
    NG -->|"socket /run/w3panel-app/…"| APP[application gate]
    FPM -->|"socket"| RED[Site Redis]
    FPM --> SQL[(MariaDB / PostgreSQL)]
    FPM -->|"socket /run/w3panel-clamav/…"| CR[ClamAV relay] --> CLAMD[clamd]
    P -->|"SMTP, HTTPS"| EXT[External alerts]
```

| Flow | Transport | Control | Code |
|---|---|---|---|
| Browser → panel | native HTTPS on `:8443` (TLS 1.2 minimum, HTTP/2: `tlsconf.Manager.ServerConfig`); plain HTTP only in `dev` or `proxy` mode (`server.plain_http`) | session, CSRF, roles (`panel.firewall`) | `internal/web`, `internal/panel` |
| API client → panel → API | the panel relays `/api/v1/…` to `https://127.0.0.1:8444` (port of `api.listen`); it removes `Cookie`, `X-Forwarded-*`, `Forwarded`, adds the real address and the `X-W3Panel-Relay` header (token derived from `app_secret`: `api.RelayToken`); the API certificate must present the panel's public key | API key, allowed addresses, scopes, rate limiting (in the API); API stopped: 503 `API_UNAVAILABLE` | `panel.NewAPIRelay` (`internal/panel/apirelay.go`), `api.Server` |
| API client → API directly | HTTPS `:8444` | same checks; in plain HTTP, off-machine clients and declared proxies refused | `internal/api` |
| AI assistant → MCP module | HTTPS `:8443`, exact path `/mcp`, outside the panel's session and HTTP authentication | module token | `module.EndpointModule`, `internal/modules/mcp` |
| AI assistant → nginx → MCP module | HTTPS `:443` of the domain of a site, exact path `/mcp`, then Unix socket `/run/w3panel/site-mcp.sock`; off by default, set site by site | `www-data` account (`SO_PEERCRED`), then a token of the customer of that site | `internal/sitemcp`, `vhost.SiteMCPBlock`, `panel.SiteMCPHandler` |
| Panel → database | SQLite `db.sq3` locally, `busy_timeout` 5000 ms | — | `internal/store` |
| Panel → API database | `w3panel-api.sq3` (API keys page); database unavailable: page disabled, the panel starts | — | `app.OpenAPIStore` |
| API → databases | `db.sq3` (up-to-date migrations required) and `w3panel-api.sq3` (created if needed) | — | `app.serveAPI` |
| `w3paneld` → database | `db.sq3`, one transaction per minute; reading `/proc`; no network (`PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`) | — | `metrics.Daemon` |
| `wpanelctl` → database | `db.sq3` under the `wpanel` account (`sudo` chain described below) | profiles according to `SUDO_USER` | `app.RunCtl`, `internal/cli` |
| Panel, API, CLI → root | `sudo -n -- /usr/lib/w3panel/libexec/<program>`; arguments without a shell, content and secrets on standard input | sudoers + `rootop` checks | `system.Exec`, `cmd/w3panel-root` |
| Panel, API, CLI → a site's account | `sudo -n -H -u <account> -- <program>` (list `system.UserPrograms`) | sudoers: members of `%w3panel-sites`, never root or `wpanel` | `system.Exec.Argv` |
| Panel → Adminer | FastCGI on `/run/w3panel-adminer/php-fpm.sock`; a site's SQLite Adminer on `/run/w3panel-adminer-sqlite/<account>/php-fpm.sock` | panel login (route `/adminer/` behind the session) | `adminer.Gateway`, `fastcgi.Client`, `adminer.SQLiteSocket` |
| Panel → ACME-DNS | HTTP over the Unix socket `/run/w3panel-acmedns/api.sock` (0660, group `w3panel-acmedns`, of which `wpanel` is a member) | socket permissions | `acmedns.SocketPath`, `cmd/w3panel-acmedns` |
| Internet → ACME-DNS | DNS over UDP and TCP 53 on the configured addresses, delegated zone only | — | `acmedns` (`ServeDNS`) |
| Visitor → site | nginx (80, 443) → the site's PHP-FPM on `/run/php/w3panel-<account>-<version>.sock` (`phpfpm.SocketPath`); Node.js and Python: gate `/run/w3panel-app/<account>.sock` (`site.AppProxySocketPath`), relayed to `/home/<account>/run/app.sock` (socket mode) or `127.0.0.1:<port>` (port mode, `w3panel app-port-relay`) | vhost, web application firewall | `internal/vhost`, `internal/appproxy` |
| Site → Redis | `/run/w3panel-redis/<account>/redis.sock` | account and group of the site | `internal/siteredis` |
| Site → ClamAV | `/run/w3panel-clamav/clamd.sock` (group `w3panel-sites`) → relay `w3panel clamav-relay` → `/run/w3panel-clamd/clamd.sock`; only scan commands go through | `clamrelay.Relay` | `internal/clamrelay` |
| Panel → site probe | every minute, `GET /` of each site on `127.0.0.1:443` (SNI = the site's domain) | — | `uptime.LocalProbe` |
| Panel → outside | SMTP alerts (20 s) and HTTPS webhook (10 s, private addresses refused); Let's Encrypt (`golang.org/x/crypto/acme`); version check (`app.version_check_url`) | — | `internal/alerts`, `internal/certs`, `internal/versioncheck` |
| nginx → panel | panel domain with a Let's Encrypt certificate: ports 80 and 443 of that domain redirected to `https://<domain>:8443`; HTTP-01 challenges served by nginx from `/var/lib/w3panel/acme/` | — | `internal/customdomain` |

Notifications and alerts: `notify.Add` writes a row to the `notification` table and wakes up the sender
(`notify.Wakeup`). The `w3panel serve` process sends (`alerts.Service.Run`, on wake-up or every 30 s:
`alerts.PollInterval`), including the notifications written by `wpanelctl`, cron and the API. `wpanelctl
monitor:check` also sends them itself when the panel is stopped (`app.ctlAlerts`). Details:
[monitoring.md](../modules/monitoring.md).

## Handling a panel request

Order of the middleware, from the outside in (`httpserver.Serve`, `web.New`, `panel.Panel.Handler`):

| # | Middleware | Role |
|---|---|---|
| 1 | `lifecycle.Tasks.Track` (in `httpserver.Serve`) | counts the request; base context = `Tasks.Context()`, cancelled only at the end of the shutdown timeout |
| 2 | `recoverPanics` (`internal/web`) | panic → 500 without details, details in the log |
| 3 | `clientIP` | client address; `X-Forwarded-For` trusted only from `server.trusted_proxies`, `CF-Connecting-IP` only from Cloudflare's ranges |
| 4 | `accessLog` | access log (without query string) |
| 5 | `securityHeaders` | `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, HSTS over HTTPS |
| 6 | dispatch of `panel.Handler` | `/api/v1/…` → API relay; exact path of a module (`/mcp`) → module; `/api/docs…` → documentation; otherwise the rest |
| 7 | `BasicAuthGuard.Wrap` | HTTP authentication of the panel, if `app.basic_auth_file` exists |
| 8 | `limitBody` | body limited to 4 MiB (except the file manager, `/adminer/` and the import of a dump) |
| 9 | `localeMiddleware` | language: `?locale=`, `locale` cookie, otherwise `en` |
| 10 | `session.Middleware` | server-side session, cookie `__Host-w3panel_session` over HTTPS |
| 11 | `panel.firewall` | login required outside public paths, MFA, `/admin` area reserved for administrators, first administrator |
| 12 | `http.ServeMux` | route (`GET /healthz`, `GET /assets/`, `GET /robots.txt` in `web.New`; pages in `panel.Register`); undeclared method: 405, unknown path: 404 |

The page handler then checks access to the site (`loadSite`, `site.Repo.CanAccess`) and the form's CSRF
token. For the API, the pipeline is that of `api.Server.Handler` (key, addresses, scopes, rate limiting, audit):
[rest-api.md](../api/rest-api.md).

## Privilege escalation

The three entry points run as `wpanel`. A system command is a `system.Cmd` (name, absolute program,
arguments, identity, standard input, mandatory timeout) executed by `system.Exec.Run`, which:

1. refuses a program outside `RootPrograms` (root) or `UserPrograms` (a site's account), or a refused identity;
2. builds the command line (`Exec.Argv`):

   ```sh
   /usr/bin/sudo -n -- /usr/lib/w3panel/libexec/w3panel-root nginx test        # As = AsRoot
   /usr/bin/sudo -n -H -u exemplefr -- /usr/bin/install -d -m 750 /home/exemplefr/…  # As = site account
   ```

3. runs it without a shell, in `/`, with the environment `PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `LC_ALL=C.UTF-8`, in
   its own process group; on cancellation, `SIGTERM` (relayed by sudo), then `SIGKILL` 10 s later
   (`cmd.WaitDelay`);
4. keeps at most `MaxOutput` bytes of output and judges success by the exit code (`OKCodes`).

With `system.dry_run = true`, nothing is run: the command is only logged (without the standard input).

`wpanelctl` follows its own chain (`packaging/bin/`):

```text
/usr/bin/wpanelctl ─ exec sudo -n ─▶ /usr/bin/wpanelctlWrapper (root)
   ─ runuser -u wpanel ─▶ /usr/lib/w3panel/wpanelctl (link to /usr/bin/w3panel)
   ─▶ app.RunCtl: caller = SUDO_USER (root, wpanel or site account) → allowed commands
```

Root-side checks and sudoers rules: [root-system.md](../modules/root-system.md) and
[security.md](../security/security.md).

## Starting `w3panel serve`

`cmd/w3panel/main.go`: `config.Load` (file `--config`, otherwise `W3PANEL_CONFIG`, otherwise
`/etc/w3panel/config.toml`, then `W3PANEL_*` variables), context cancelled by `SIGINT` or `SIGTERM`, then
`app.Serve`. Order in `app.serve` (`internal/app/app.go`); any error stops the startup before the
port is opened:

| # | Step | Failure |
|---|---|---|
| 1 | `siteusers.EnablePasswordLimit`; `slog` logger (`log.level`, `log.format`) | — |
| 2 | application secret (`cfg.LoadSecret`: file refused if world-readable) and encrypter (`secret.New`) | fatal |
| 3 | opening `db.sq3` (`store.Open`); pending migrations (`store.Pending`) | fatal: "migration(s) en attente (w3panel db migrate)" |
| 4 | schema check (`store.Check`) | fatal: "schéma non conforme" |
| 5 | API database (`OpenAPIStore`) | non-fatal: API keys page disabled |
| 6 | HTTP settings (`httpserver.Settings`) with `lifecycle.New()` and `UndoTimeout` = 30 s | — |
| 7 | TLS (if `plain_http` is empty): `tlsconf.NewManager` (certificate and key), certificate of the panel domain (`SetExtra`, non-fatal), watching (`Watch`, every `reload_interval_secs`) | fatal for the main certificate |
| 8 | templates: `view.New`, `engine.CheckAll()` (front end not built or invalid template) | fatal |
| 9 | runner (`NewRunner`) and shared services (`services.Build`) | — |
| 10 | Login Protection (`loginprotection.Load`), sessions, accounts, `panel.Panel`, API relay, `useServices` | non-fatal (default values) |
| 11 | background tasks: alerts, tracking of application updates, uptime probe | — |
| 12 | Adminer (if `app.adminer_socket` is not empty) | — |
| 13 | HTTP handler (`web.New`); port opened (`httpserver.Listen`) then serving (`httpserver.Serve`) | fatal if the port is taken |

Migrations are never applied by `serve`: `w3panel-setup` (the package's postinst) stops the panel and
the API, runs `w3panel db migrate` (`--create` on the first installation), `w3panel db encrypt-secrets` on an update,
then restarts the services and waits for
`/healthz` (`packaging/w3panel-setup`). See [installation.md](../installation/installation.md).

## Starting the other processes

| Process | Startup (function) | Particulars |
|---|---|---|
| `w3panel-api serve` | `app.serveAPI` | checks `api.listen` (`cfg.CheckAPIListen`); `db.sq3` without pending migrations; API database created and migrated; unreadable secret: database operations unavailable (non-fatal); `services.Build`; port opened **before** touching the jobs; `jobs.Manager.Start` moves the jobs left `pending` or `running` to `failed`/`INTERRUPTED`; purge of the audit log and of finished jobs at startup then every 24 h |
| `w3paneld` | `cmd/w3paneld/main.go` | `metrics.CheckTables`; per-site metrics only if the tables exist (`metrics.SiteTablesPresent`); `Daemon.Run` until the signal; `--once`: one measurement then exit |
| `wpanelctl` | `app.RunCtl` | default configuration; migrated database required ("base non migrée"); context cancelled at the first `SIGINT`, `SIGTERM` or `SIGHUP` (`ctlContext`): the operation is undone; a second signal kills the command |
| `w3panel-acmedns` | `cmd/w3panel-acmedns/main.go` | reads the state (`/var/lib/w3panel-acmedns/state.json`); DNS listener restarted at each configuration change; API socket recreated as 0660; shutdown: `Shutdown` within 5 s |
| `w3panel clamav-relay`, `w3panel app-port-relay` | `cmd/w3panel/main.go` | without the panel configuration; `app-port-relay` requires the socket passed by systemd (`LISTEN_FDS=1`, descriptor 3) |

## Graceful shutdown

The panel (`httpserver.Serve` with `Settings.Tasks`) follows `drain` (`internal/httpserver/server.go`) and
`lifecycle.Tasks.Drain` (`internal/lifecycle/lifecycle.go`):

```mermaid
sequenceDiagram
    participant S as systemd
    participant M as main (signal)
    participant H as httpserver
    participant T as lifecycle.Tasks
    participant O as running operation
    S->>M: SIGTERM (KillMode=mixed: main process)
    M->>H: context cancelled
    H->>H: Shutdown: no new connections
    H->>T: Drain(remainder of shutdown_timeout, 30 s)
    alt everything finished within the grace period
        T-->>H: done
    else grace period (20 s) elapsed
        T->>O: common context cancelled
        O->>O: SIGTERM to the command (sudo), undo stack (system.UndoContext)
        T-->>H: done or not after 30 s
    end
    H->>H: Close (WebSockets closed)
    H-->>S: exit 0, or error "opérations non terminées"
    Note over S: TimeoutStopSec=70 then SIGKILL
```

| Service | Timeouts | Unit |
|---|---|---|
| `w3panel` | `server.shutdown_timeout_secs` (20 s) to finish, then cancellation and 30 s of rollbacks (`panelUndoTimeout`) | `TimeoutStopSec=70`, `KillMode=mixed` |
| `w3panel-api` | 20 s for the requests (`Shutdown`), then `jobs.Manager.Shutdown(20 s)`: jobs cancelled (`ErrShutdown`) and rollbacks up to `system.UndoTimeout` (5 min) | `TimeoutStopSec=360` |
| `w3panel-acmedns` | `http.Server.Shutdown` within 5 s | default |

Requests are **not** cancelled on the signal: their base context (`Tasks.Context()`) is cancelled only at the end of the
grace period, so as not to cut off a running system command. A rollback runs on
`system.UndoContext` (not cancelled, bounded to 5 min). If operations are still running after the cancellation, the log
reports it and `wpanelctl tasks:check` detects the leftovers (`internal/leftovers`). The background tasks that are not
tracked (alerts, probe, certificate watching) use the signal context and stop immediately.

## Background tasks and scheduled tasks

Goroutines started by `app.serve` (signal context):

| Task | Frequency | Code |
|---|---|---|
| reloading the panel certificate | `server.tls.reload_interval_secs` (60 s) | `tlsconf.Manager.Watch` |
| sending alerts | woken up by `notify.Add`, otherwise 30 s | `alerts.Service.Run` |
| completion of application updates | continuous | `panel.Panel.WatchAppOperations` |
| uptime probe | 1 min (`uptime.Interval`), notification after 5 failures | `uptime.Checker.Run` |
| remote backup started by button, restore | on demand, **tracked** by `lifecycle` | `RemoteBackup.Spawn = Tasks.Go` |
| certificate after a change of associated domains | on demand, 15 min at most | `Services.AliasCerts` |

The API has its own jobs (`api/jobs`): 202 then execution in `w3panel-api` ([rest-api.md](../api/rest-api.md)).

Scheduled tasks: `/etc/cron.d/w3panel` (`packaging/cron/w3panel`), all under the `wpanel` account, output
sent to `systemd-cat -t w3panel-cron`. Exact examples:

```text
*/5 * * * * wpanel /usr/bin/wpanelctl monitor:check 2>&1 | /usr/bin/systemd-cat -t w3panel-cron
*/5 * * * * wpanel /usr/bin/wpanelctl logs:watch 2>&1 | /usr/bin/systemd-cat -t w3panel-cron
15 4 * * * wpanel /usr/bin/w3panel --config /etc/w3panel/config.toml db backup --dir /opt/w3panel/backups --keep 3 2>&1 | /usr/bin/systemd-cat -t w3panel-cron
15 5 * * * wpanel /usr/bin/wpanelctl lets-encrypt:renew:certificates --delay=true 2>&1 | /usr/bin/systemd-cat -t w3panel-cron
```

The remote backup has its own file, `/etc/cron.d/wpanel-rclone`, written according to its settings
(`remotebackup.CronFile`). Site cron jobs are in `/etc/cron.d/<account>` (`internal/cronjobs`). Annotated
list of the tasks: [operations.md](../operations/operations.md), §5.1.

## Transient units (`systemd-run`)

Long or confined operations run in transient units, started as root, which survive a
restart of the panel:

| Unit | Started by | Role | State and log |
|---|---|---|---|
| `w3panel-php` | `libexec/w3panel-php` | installing, removing a PHP version, extensions | `/var/lib/w3panel/php-versions` |
| `w3panel-postgresql` | `libexec/w3panel-postgresql` | installing PostgreSQL or its tools | `/var/lib/w3panel/postgresql` |
| `w3panel-clamav` | `libexec/w3panel-clamav` | installing and removing ClamAV | script state (`status`, `info`) |
| `w3panel-apps` | `w3panel-root apps start` (`rootop.AppsUnit`) | updating an application (Settings > Applications) | `/var/lib/w3panel/apps/` |
| anonymous unit `--wait --pipe --collect` | `w3panel-root shell run` (`siteshell.Spec.Argv`) | custom actions and Git commands of a site, under the site's UID, in its `user-<uid>.slice` slice, `ProtectSystem=strict`, `NoNewPrivileges` | output returned to the caller |
| `w3panel-console-<account>-<session>` | `w3panel-root module console open` (`systemd-run --pty`) | Bash terminal of the site account | stopped by `module console stop` |

The Git module also runs its `git` commands through `systemd-run` under the site account (`modules/git/gitexec`). Both launches pass `--expand-environment=no`: systemd does not expand the arguments. Details
of the confinement: [optional-modules.md](../modules/optional-modules.md) and
[root-system.md](../modules/root-system.md).

## Typical request: creating a PHP site

The path through the code, step by step. Details of the operations: [sites.md](../modules/sites.md), §2.2 and §2.3.

| # | Step | Code |
|---|---|---|
| 1 | `POST /site/new/php` goes through the middleware (previous section) | `panel.registerNewSitePages` (`internal/panel/newsite.go`) |
| 2 | Customer role refused; form bound, CSRF checked; domain and account lowercased | `Panel.newSite`, `canCreateSites` |
| 3 | request built (`sitecreate.Request`: type, domain, account, template, PHP version, SSH/SFTP login) | `Panel.newSite` |
| 4 | validation: domain, account (6 to 12 characters, reserved names, existing account), template, version | `sitecreate.Creator.Validate` |
| 5 | write timeout raised to 15 min | `extendForLongOperation` |
| 6 | exclusive lock `site-create.lock` next to the database, checks redone under the lock | `Creator.Create`, `system.LockFile` |
| 7 | site account, slice limits, nginx log folder | `w3panel-root account add-site`, `file mkdir` |
| 8 | web root and `index.php` under the site account | `sudo -u <account> install …` |
| 9 | logrotate, self-signed certificate | `w3panel-root file write` |
| 10 | PHP-FPM pool then the site's service | `siteops.Ops.CreatePool`: `file write` of the pool, then `runPool`: `unit write`, `service enable-now`, `service reload`, `service limits` |
| 11 | vhost, `nginx -t`, reload (under the `nginx.lock` lock) | `w3panel-root file write`, `nginx test`, `service reload nginx.service` |
| 12 | 640/750 permissions and nginx ACLs, set by the site account | `Creator.resetPermissions`, `Creator.webAccess` (`internal/webaccess`) |
| 13 | SSH/SFTP login of the account | `siteusers` → `w3panel-root account site-login`… |
| 14 | recording in a single transaction | `Creator.persist` |
| 15 | best effort: FTPS accounts, web application firewall, WordPress login limit | `w3panel-root proftpd users`, `applyDefaultWAF`, `applyDefaultLoginLimit` |
| 16 | 302 redirect, message, audit event | `Panel.createSite` |

Each step from 7 to 13 pushes its undo action (`undoStack.push`) before or right after its effect; a failure, a
cancellation of the context (service stop, Ctrl-C of `wpanelctl`) or a recording error unwinds the stack in
reverse order on `system.UndoContext`, and nothing is written to the database. The API (`POST /api/v1/sites`,
`internal/api/routes/sites.go`) and `wpanelctl site:add:php` (`internal/cli/site.go`) call the same
`sitecreate.Creator` built by `services.Build`.

Example of a root call made at step 10:

```sh
/usr/bin/sudo -n -- /usr/lib/w3panel/libexec/w3panel-root unit write w3panel-php-fpm@8.3-exemplefr.service
/usr/bin/sudo -n -- /usr/lib/w3panel/libexec/w3panel-root service enable-now w3panel-php-fpm@8.3-exemplefr.service
```
