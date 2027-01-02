# W3Panel components

**English** · [Français](../../fr/architecture/doc_composants.md)

Contents: [Directories](#repository-directories) · [Binaries](#binaries) · [Packages by layer](#internal-packages-by-layer) ·
[Dependencies](#dependencies-between-packages) · [Observed rules](#observed-dependency-rules) ·
[Assembly](#assembly-internalapp-and-internalservices)

This document describes how the code of `W3Panel/` is organized (Go module `w3panel` since G-429; the folder keeps its name). Paths are relative to
`W3Panel/`. Runtime behavior is in [flows.md](flows.md), the general presentation in
[overview.md](overview.md).

## Repository directories

| Directory | Content | Shipped to the server |
|---|---|---|
| `cmd/` | one folder per binary (`main.go`) and, for binaries with modules, `modules.go` and `modules_<name>.go` | binaries in `/usr/bin` and `/usr/lib/w3panel/libexec` |
| `internal/` | 118 Go packages: all the business code, the HTTP server, the CLI, the API, the modules | in the binaries |
| `internal/store/sql/` | SQLite migrations of the panel (`0001_base_schema.sql` to `0051_site_mcp_domain.sql`) | embedded in the binary (`go:embed`) |
| `internal/i18n/translations/` | XLIFF: `messages` and `validators` in 33 languages, `security` | embedded in the binary |
| `internal/frontend/dist/` | front end built by Vite (not versioned, except the `.keep` files) | embedded in the binary |
| `web/` | front-end sources: `templates/` (gonja templates: `Admin/`, `Frontend/`, `Layout/`, `Module/`, `UI/`), `src/` (JS, CSS), `plugins/` (Vite plugin `w3panel-templates.js`), `public/` (images), `package.json` | no (built into the binary) |
| `resources/` | account skeletons (`etc/skel`), sshd, ProFTPD, logrotate, PHP-FPM pool templates (`etc/`), vhost blocks (`nginx/vhost_template/`), 12 vhost templates (`vhost-templates/`), page cache controller (`page-cache/`); Go package `w3panel/resources` (`resources.go`, templates embedded through `go:embed`) | `/usr/share/w3panel/resources/` (without `resources.go`) |
| `packaging/` | Debian package: `build-deb.sh`, `VERSION`, `config.toml`, `debian/` (control, maintainer scripts), `systemd/` (units and Go package `w3panel/packaging/systemd`), `sudoers/`, `cron/`, `logrotate/`, `bin/` (`wpanelctl`, `wpanelctlWrapper`), `libexec/` (root scripts), `system/` (nginx, ProFTPD), `apt/` (hooks), `waf/` (CRS 4.30.0 rules and extensions), `adminer/`, `release-site/`, `w3panel-install`, `w3panel-setup`, `w3panel-rebuild`; package tests (`*_test.go`) | according to `build-deb.sh` |
| `docs/` | documentation; only the `doc_*` files are versioned | `doc_installation.md`, `docs/fr/api/doc_api-rest.md`, `README.md` in `/usr/share/doc/w3panel/` |
| `build/` | build outputs and candidates (ignored by `.gitignore`) | no |

`Makefile`: targets `front`, `build`, `test`, `deb`, `clean` (details in
[development.md](../development/development.md)).

## Binaries

All, except `w3panel-modtool`, are built statically (`CGO_ENABLED=0 go build -trimpath`) by `packaging/build-deb.sh`; only
`w3panel`, `w3paneld` and `w3panel-api` receive the version (`-X main.version=<version>`).

| Binary (`cmd/…`) | Installed at | Started by, as | Role | Internal packages imported directly |
|---|---|---|---|---|
| `w3panel` | `/usr/bin/w3panel`; link `/usr/lib/w3panel/wpanelctl` | `w3panel.service` (`wpanel`); cron, `w3panel-setup`; units `w3panel-clamav-relay` (`clamav`) and `w3panel-app-port@` (site account) | `serve` (panel), operations commands (`config check`, `tls check`, `tls selfsigned`, `db check`, `db migrate`, `db encrypt-secrets`, `db backup`, `db snapshot`, `db register-server`, `db purge-events`, `metrics site-disk`, `repos …`, `version`), relays `clamav-relay` and `app-port-relay`; under the name `wpanelctl` or through `w3panel ctl`, the CLI (`app.RunCtl`) | `app`, `appproxy`, `clamrelay`, `config`, `repos`, `tlsconf`; modules `git`, `console`, `mcp`, `staging` |
| `w3panel-api` | `/usr/bin/w3panel-api` | `w3panel-api.service` (`wpanel`, disabled by default) | `serve` (REST API), `keys` (`create`, `renew`, `list`, `set-ips`, `revoke`), `jobs active`, `openapi`, `version` | `app`, `account`, `api/apikey`, `api/jobs`, `config`, `sitesecurity`, `store`; module `git` |
| `w3paneld` | `/usr/bin/w3paneld` | `w3paneld.service` (`wpanel`) | server and site metrics every minute (`--once`: one measurement) | `config`, `metrics`, `store` |
| `w3panel-root` | `/usr/lib/w3panel/libexec/w3panel-root` | `sudo -n` from `wpanel` (root) | controlled root operations: domains `account`, `service`, `unit`, `nginx`, `cache`, `sshd`, `proftpd`, `firewall`, `timezone`, `file`, `apps`, `antivirus`, `quota`, `proc`, `shell`, `module`, `extmodule`; exit code 2 = refusal | `extmodule`, `module`, `rootop`, `siteshell`; modules `git`, `console` |
| `w3panel-chown-tree` | `/usr/lib/w3panel/libexec/` | `sudo -n` (root) | changes the owner of a tree under `/home/<account>` without following links | `chowntree`, `rootop` |
| `w3panel-logread` | `/usr/lib/w3panel/libexec/` | `sudo -n` (root) or `sudo -u <site>` | reading of the logs: `query`, `count`, `export`, `since`, `follow` | `logevents`, `logread` |
| `w3panel-restore-files` | `/usr/lib/w3panel/libexec/` | `sudo -u <site>` (panel) or `runuser` (`w3panel-rclone fetch`); refuses root | `extract`, `swap`, `rollback` of restored files; `staging-*`: files of a staging site | `restorefiles`, `stagingfiles` |
| `w3panel-modtool` | publisher's workstation, not in the package | by hand | key, packages and signed catalog of the external modules ([external-modules.md](../modules/external-modules.md)) | `modtool` |
| `w3panel-acmedns` | `/usr/lib/w3panel/libexec/` | `w3panel-acmedns.service` (`w3panel-acmedns`) | DNS server for the delegated zone and API on `/run/w3panel-acmedns/api.sock` | `acmedns` |

The shell scripts of `packaging/libexec/` (`w3panel-db-export`, `-db-import`, `-pg-export`, `-pg-import`,
`-rclone`, `-journal`, `-zfs`, `-php`, `-postgresql`, `-nginx-modules`, `-clamav`, `-php-fpm`) are described in
[root-system.md](../modules/root-system.md) (§8.2).

### Modules assembled per binary

Each module registers itself in its `init()` (`module.Register`). A binary includes it through a blank import in
`cmd/<binary>/modules_<name>.go`, a file guarded by a build tag:

| Module | Exclusion tag | `w3panel` (panel and CLI) | `w3panel-api` | `w3panel-root` |
|---|---|---|---|---|
| `git` | `w3panel_nogit` | yes | yes | yes |
| `console` | `w3panel_noconsole` | yes | no | yes |
| `mcp` | `w3panel_nomcp` | yes | no | no |
| `staging` | `w3panel_nostaging` | yes | no | no |

```sh
go build -tags w3panel_nomcp,w3panel_noconsole ./cmd/w3panel   # panel without MCP or Console
```

## `internal/` packages by layer

One row per package. The "Document" column points to the document in `modules/` (or another folder) that
describes it in detail. The layering is a reading of the actual imports (next section), not a rule enforced by
a tool, except for the modules (`TestImportBoundaries`).

### Assembly

| Package | Role | Document |
|---|---|---|
| `app` | assembles configuration, logging, databases, TLS, services and server for each command (`Serve`, `ServeAPI`, `RunCtl`, `DBMigrate`…); no business rule | [panel-core.md](../modules/panel-core.md) |
| `services` | `services.Build`: a single assembly of the use cases for the panel, the API and `wpanelctl` | [panel-core.md](../modules/panel-core.md) |

### Entry points (panel, API, CLI)

| Package | Role | Document |
|---|---|---|
| `panel` | HTTP handlers of the panel: access control, pages, forms, API relay, Adminer, module entry points | [panel-core.md](../modules/panel-core.md) |
| `api` | REST API server: key authentication, addresses, rate limiting, audit, relay from the panel | [rest-api.md](../api/rest-api.md) |
| `api/apikey` | API keys (database specific to the API), scopes | [rest-api.md](../api/rest-api.md) |
| `api/jobs` | asynchronous API jobs, locks per site and per database | [rest-api.md](../api/rest-api.md) |
| `api/routes` | API routes per resource (`/sites`, `/users`, `/databases`, `/jobs`, `/host`, modules) | [rest-api.md](../api/rest-api.md) |
| `cli` | `wpanelctl`: commands, options, profiles according to `SUDO_USER` | [cli.md](../api/cli.md) |

### Panel foundation (HTTP, rendering, accounts)

| Package | Role | Document |
|---|---|---|
| `config` | typed and validated TOML configuration, `W3PANEL_*` variables | [configuration.md](../configuration/configuration.md) |
| `httpserver` | HTTP(S) server, timeouts, graceful shutdown with tracking | [panel-core.md](../modules/panel-core.md) |
| `lifecycle` | tracking of requests and background tasks, cancellation then waiting at shutdown | [panel-core.md](../modules/panel-core.md) |
| `web` | router (`http.ServeMux`), common middleware, `/healthz`, `/assets/`, `/robots.txt` | [panel-core.md](../modules/panel-core.md) |
| `frontend` | embedded built front end (`go:embed`), freshness check | [panel-core.md](../modules/panel-core.md) |
| `view` | gonja rendering, template functions, `CheckAll` at startup | [panel-core.md](../modules/panel-core.md) |
| `i18n` | XLIFF translations, language fallbacks, plurals | [panel-core.md](../modules/panel-core.md) |
| `routes` | table of the panel's 116 named routes, `path()` | [panel-core.md](../modules/panel-core.md) |
| `form` | forms: names, rendering, CSRF | [panel-core.md](../modules/panel-core.md) |
| `validate` | validation constraints and messages | [panel-core.md](../modules/panel-core.md) |
| `uiskin` | theme chosen by each account | [panel-core.md](../modules/panel-core.md) |
| `session` | server-side sessions (SQLite), cookie, CSRF | [panel-core.md](../modules/panel-core.md) |
| `addrkey` | client address in a limiter key (IPv6 by /64) | [security.md](../security/security.md) |
| `auth` | passwords, TOTP, attempt limiting | [panel-core.md](../modules/panel-core.md) |
| `account` | panel accounts, login, MFA, audit log | [panel-core.md](../modules/panel-core.md) |
| `qrcode` | SVG QR code (MFA) | [panel-core.md](../modules/panel-core.md) |
| `secret` | encryption of database secrets with `app_secret` | [panel-core.md](../modules/panel-core.md) |

### Data

| Package | Role | Document |
|---|---|---|
| `store` | SQLite opening, migrations, schema check, copies | [data-model.md](../data/data-model.md) |

### System execution and root side

| Package | Role | Document |
|---|---|---|
| `system` | commands without a shell, closed lists, `sudo`, atomic writes, locks, fake runner (`system.Fake`) | [root-system.md](../modules/root-system.md) |
| `rootop` | checks of `w3panel-root`, redone on the root side | [root-system.md](../modules/root-system.md) |
| `chowntree` | owner change through descriptors (`openat2`) | [root-system.md](../modules/root-system.md) |
| `siteshell` | commands under a site's account, confined by `systemd-run` | [root-system.md](../modules/root-system.md) |

### Sites

| Package | Role | Document |
|---|---|---|
| `site` | sites (read), access per account | [sites.md](../modules/sites.md) |
| `sitecreate` | site creation, WordPress, rebuild, undo stack | [sites.md](../modules/sites.md) |
| `siteops` | site operations: vhost, pools, settings, deletion, suspension, application gates | [sites.md](../modules/sites.md) |
| `sitelock` | per-site lock shared by the three entry points | [sites.md](../modules/sites.md) |
| `sitedomain` | served domains, wildcards, conflicts | [sites.md](../modules/sites.md) |
| `sitenames` | migration of a site's files to the name of its account | [sites.md](../modules/sites.md) |
| `vhost` | rendering of nginx vhosts | [sites.md](../modules/sites.md) |
| `vhostguard` | closed check of the vhost changed by an MCP token | [optional-modules.md](../modules/optional-modules.md) |
| `vhosttpl` | vhost templates (table `vhost_template`) | [sites.md](../modules/sites.md) |
| `phpfpm` | PHP-FPM pools (template shared with `w3panel-root`) | [sites.md](../modules/sites.md) |
| `phpversions` | PHP-FPM versions and forbidden extensions | [sites.md](../modules/sites.md) |
| `psl` | embedded Public Suffix List | [sites.md](../modules/sites.md) |
| `webaccess` | nginx access through ACLs, 640/750 ceiling | [sites.md](../modules/sites.md) |
| `siteusers` | SSH/SFTP login of the site account, FTPS accounts | [sites.md](../modules/sites.md) |
| `cronjobs` | site cron jobs | [sites.md](../modules/sites.md) |
| `siteaction` | site custom actions | [sites.md](../modules/sites.md) |
| `sitelogs` | site logs | [sites.md](../modules/sites.md) |
| `filemanager` | file manager (under the site account) | [sites.md](../modules/sites.md) |
| `siteredis` | per-site Redis | [sites.md](../modules/sites.md) |
| `appproxy` | relay for the port mode of Node.js and Python applications | [sites.md](../modules/sites.md) |
| `appversions` | Settings > Applications tab | [sites.md](../modules/sites.md) |
| `appupgrade` | update rules shared by the panel and `w3panel-root` | [sites.md](../modules/sites.md) |
| `pagecache` | nginx page cache | [sites.md](../modules/sites.md) |
| `hostrebuild` | rebuilding the sites after the loss of the server | [sites.md](../modules/sites.md) |
| `leftovers` | inventory of leftovers without a site (`tasks:check`) | [sites.md](../modules/sites.md) |

### Certificates

| Package | Role | Document |
|---|---|---|
| `certs` | site certificates: import, Let's Encrypt HTTP-01 and DNS-01, renewal | [certificates.md](../modules/certificates.md) |
| `acmedns` | ACME-DNS server (DNS, API, state) and its panel part | [certificates.md](../modules/certificates.md) |
| `customdomain` | panel domain: certificate, challenge vhost and redirects | [certificates.md](../modules/certificates.md) |
| `tlsconf` | panel certificate: validation, reloading, SNI, self-signed | [certificates.md](../modules/certificates.md) |

### Databases

| Package | Role | Document |
|---|---|---|
| `sqlserver` | SQL server of the sites, whatever the engine | [sql-databases.md](../modules/sql-databases.md) |
| `sqldump` | analysis of a dump without executing it: objects created or touched | [sql-databases.md](../modules/sql-databases.md) |
| `mysqladmin` | MariaDB administration | [sql-databases.md](../modules/sql-databases.md) |
| `pgadmin` | PostgreSQL administration | [sql-databases.md](../modules/sql-databases.md) |
| `pginstall` | installing PostgreSQL from the administration area | [sql-databases.md](../modules/sql-databases.md) |
| `databases` | site SQL databases and users (use cases) | [sql-databases.md](../modules/sql-databases.md) |
| `adminer` | `/adminer/` relay, automatic login | [sql-databases.md](../modules/sql-databases.md) |
| `fastcgi` | minimal FastCGI client | [sql-databases.md](../modules/sql-databases.md) |
| `sitesqlite` | SQLite3 databases linked to a site | [sql-databases.md](../modules/sql-databases.md) |

### Backups

| Package | Role | Document |
|---|---|---|
| `backup` | local copies of the databases, dumps and imports | [backups.md](../modules/backups.md) |
| `remotebackup` | remote backup (rclone), catalog, restore | [backups.md](../modules/backups.md) |
| `backupexcludes` | exclusions of the remote backup | [backups.md](../modules/backups.md) |
| `restorefiles` | safe extraction and swap of restored files | [backups.md](../modules/backups.md) |
| `cloud` | hosting provider and ZFS snapshots | [backups.md](../modules/backups.md) |

### Monitoring

| Package | Role | Document |
|---|---|---|
| `metrics` | metrics written by `w3paneld` | [monitoring.md](../modules/monitoring.md) |
| `sitemetrics` | per-site metrics, disk | [monitoring.md](../modules/monitoring.md) |
| `dashboard` | dashboard series | [monitoring.md](../modules/monitoring.md) |
| `instance` | server information | [monitoring.md](../modules/monitoring.md) |
| `monitor` | thresholds and service status (`monitor:check`) | [monitoring.md](../modules/monitoring.md) |
| `notify` | notifications (table `notification`), waking up the sender | [monitoring.md](../modules/monitoring.md) |
| `alerts` | SMTP and webhook delivery | [monitoring.md](../modules/monitoring.md) |
| `logevents` | structured logs: model, masking, registry of sources | [logs.md](../modules/logs.md) |
| `logread` | reading of the machine's logs (`w3panel-logread`) | [logs.md](../modules/logs.md) |
| `logview` | Logs page: scopes, merge, positions, live view | [logs.md](../modules/logs.md) |
| `logwatch` | notification of serious events (`logs:watch`) | [logs.md](../modules/logs.md) |
| `uptime` | site uptime probe | [monitoring.md](../modules/monitoring.md) |
| `diskquota` | site disk quotas | [monitoring.md](../modules/monitoring.md) |
| `taskstate` | last success of scheduled tasks | [monitoring.md](../modules/monitoring.md) |
| `versioncheck` | check of the latest released version | [monitoring.md](../modules/monitoring.md) |

### Site and server security

| Package | Role | Document |
|---|---|---|
| `waf` | ModSecurity + CRS web application firewall | [site-security.md](../modules/site-security.md) |
| `firewall` | UFW firewall | [site-security.md](../modules/site-security.md) |
| `loginprotection` | Login Protection (panel, sshd, ProFTPD) | [site-security.md](../modules/site-security.md) |
| `antivirus` | ClamAV antivirus | [site-security.md](../modules/site-security.md) |
| `clamrelay` | filtering relay to `clamd` | [site-security.md](../modules/site-security.md) |
| `sitemcp` | MCP access through the domain of a site: setting, socket handed to nginx | [optional-modules.md](../modules/optional-modules.md) |
| `sitesecurity` | basic auth, Cloudflare only, blocked IPs and bots | [site-security.md](../modules/site-security.md) |
| `htpasswd` | basic auth files (SHA-512 crypt) | [site-security.md](../modules/site-security.md) |
| `hostadmin` | services, logs, time zone, reboot, basic auth of the panel | [site-security.md](../modules/site-security.md) |

### Modules

| Package | Role | Document |
|---|---|---|
| `module` | contract, registry, activation, per-site access, module migrations | [optional-modules.md](../modules/optional-modules.md) |
| `modules/git` | Git module | [optional-modules.md](../modules/optional-modules.md) |
| `modules/git/gitexec` | root part of the Git module | [optional-modules.md](../modules/optional-modules.md) |
| `modules/git/keys` | Ed25519 SSH keys of a site | [optional-modules.md](../modules/optional-modules.md) |
| `modules/git/provider` | Git providers, pinned host keys | [optional-modules.md](../modules/optional-modules.md) |
| `modules/console` | Console module (terminal) | [optional-modules.md](../modules/optional-modules.md) |
| `modules/mcp` | MCP module | [optional-modules.md](../modules/optional-modules.md) |
| `modules/staging` | Staging module: tab, rights, link between the two sites, tracking of the copies | [staging.md](../modules/staging.md) |
| `sitestaging` | core of Staging: creation of the isolated site, copy of the files and of the database | [staging.md](../modules/staging.md) |
| `stagingfiles` | copy of the files of a staging site, under the accounts of the sites | [staging.md](../modules/staging.md) |
| `stagingname` | names of a staging site, reserved prefix | [staging.md](../modules/staging.md) |
| `proxyconf` | configuration of a reverse proxy: document and checks, rendering of the vhost, state of the backends and of the cache read from the access log | [reverse-proxy.md](../modules/reverse-proxy.md) |
| `siteproxy` | reverse proxies: the three states, saving of the document, vhost put in service and rollback, cache zone and purge | [reverse-proxy.md](../modules/reverse-proxy.md) |
| `extmodule` | external modules: manifest, package, signed catalog, versions | [external-modules.md](../modules/external-modules.md) |
| `extmanage` | external modules on the panel and `wpanelctl` side: installation, update, removal, state in the database | [external-modules.md](../modules/external-modules.md) |
| `extmodule/host` | capability socket: permissions, jobs, rollback | [external-modules.md](../modules/external-modules.md) |
| `extpage` | pages described in JSON by the external modules | [external-modules.md](../modules/external-modules.md) |
| `modtool` | publishing tools of `w3panel-modtool`, not in the package | [external-modules.md](../modules/external-modules.md) |

### Utilities

| Package | Role | Document |
|---|---|---|
| `repos` | third-party APT repositories, supported platforms | [utilities.md](../modules/utilities.md) |
| `phpjson` | equivalent of PHP's `json_encode` (key order) | [utilities.md](../modules/utilities.md) |
| `legacyname` | names used before 0.40.0 and migration of a server installed under them (`w3panel migrate-name`) | [installation.md](../installation/installation.md) |
| `doccheck` | tests only: documentation consistency, forbidden words | [utilities.md](../modules/utilities.md) |

Outside `internal/`: `w3panel/resources` (`resources/resources.go`: pool template, redirect blocks) and
`w3panel/packaging/systemd` (`packaging/systemd/units.go`: site units embedded in `w3panel-root`).

## Dependencies between packages

Collected on Dec. 30, 2026 with the following command (production imports, without the `_test.go` files), filtered on
the module:

```sh
cd W3Panel
go list -f '{{.ImportPath}}: {{join .Imports " "}}' ./... | grep '^w3panel/'
```

In the table, the `w3panel/internal/` prefix is removed; `resources` and `packaging/systemd` stand for
`w3panel/resources` and `w3panel/packaging/systemd`. "—": no import from the module (standard library or
external dependencies only). `go list` also sees a `build/essai-g269` package (local trial in `build/`,
ignored by Git), omitted here.

| Package | Internal imports |
|---|---|
| `account` | `addrkey`, `auth`, `secret`, `store`, `validate` |
| `acmedns` | `certs`, `secret`, `site`, `store` |
| `addrkey` | — |
| `adminer` | `fastcgi`, `sqlserver` |
| `alerts` | `notify`, `secret`, `store` |
| `antivirus` | `notify`, `phpversions`, `rootop`, `site`, `store`, `system` |
| `api` | `addrkey`, `api/apikey`, `sitelock`, `store`, `web` |
| `api/apikey` | `module`, `store` |
| `api/jobs` | `sitelock`, `store` |
| `api/routes` | `account`, `antivirus`, `api`, `api/apikey`, `api/jobs`, `auth`, `backup`, `certs`, `cloud`, `config`, `cronjobs`, `customdomain`, `dashboard`, `databases`, `extmanage`, `extmodule`, `extmodule/host`, `filemanager`, `hostadmin`, `instance`, `module`, `notify`, `pagecache`, `phpversions`, `remotebackup`, `rootop`, `services`, `session`, `site`, `sitecreate`, `sitedomain`, `sitelogs`, `sitemetrics`, `sitenames`, `siteops`, `siteproxy`, `sitesecurity`, `siteusers`, `sqlserver`, `store`, `system`, `validate`, `vhost`, `vhosttpl`, `waf` |
| `app` | `account`, `adminer`, `alerts`, `api`, `api/apikey`, `api/jobs`, `api/routes`, `auth`, `certs`, `cli`, `cloud`, `config`, `databases`, `diskquota`, `extmanage`, `extmodule`, `extmodule/host`, `extpage`, `fastcgi`, `httpserver`, `instance`, `lifecycle`, `loginprotection`, `module`, `notify`, `panel`, `remotebackup`, `secret`, `services`, `session`, `sitecreate`, `sitemcp`, `sitemetrics`, `sitesecurity`, `siteusers`, `sqlserver`, `store`, `system`, `taskstate`, `tlsconf`, `uptime`, `versioncheck`, `view`, `web` |
| `appproxy` | — |
| `appupgrade` | — |
| `appversions` | `appupgrade`, `repos`, `system` |
| `auth` | — |
| `backup` | `databases`, `site`, `sqldump`, `sqlserver`, `stagingfiles`, `store`, `system` |
| `backupexcludes` | `phpjson` |
| `certs` | `notify`, `psl`, `secret`, `site`, `sitedomain`, `sitelock`, `store`, `system` |
| `chowntree` | — |
| `clamrelay` | — |
| `cli` | `account`, `acmedns`, `alerts`, `antivirus`, `api/apikey`, `auth`, `backup`, `certs`, `cloud`, `cronjobs`, `customdomain`, `databases`, `diskquota`, `extmanage`, `extmodule`, `hostadmin`, `hostrebuild`, `i18n`, `leftovers`, `logevents`, `loginprotection`, `logview`, `logwatch`, `module`, `monitor`, `notify`, `pagecache`, `remotebackup`, `secret`, `session`, `site`, `sitecreate`, `sitedomain`, `sitemetrics`, `sitenames`, `siteops`, `siteproxy`, `siteredis`, `sitesecurity`, `siteusers`, `sqlserver`, `store`, `system`, `taskstate`, `validate`, `vhosttpl`, `waf`, `webaccess` |
| `cloud` | `instance`, `notify`, `secret`, `store`, `system`, `taskstate` |
| `cmd/w3panel` | `app`, `appproxy`, `clamrelay`, `config`, `legacyname`, `modules/console`, `modules/git`, `modules/mcp`, `modules/staging`, `repos`, `tlsconf` |
| `cmd/w3panel-acmedns` | `acmedns` |
| `cmd/w3panel-api` | `account`, `api/apikey`, `api/jobs`, `app`, `config`, `modules/git`, `sitesecurity`, `store` |
| `cmd/w3panel-chown-tree` | `chowntree`, `rootop` |
| `cmd/w3panel-logread` | `logread` |
| `cmd/w3panel-modtool` | `modtool` |
| `cmd/w3panel-restore-files` | `restorefiles`, `stagingfiles` |
| `cmd/w3panel-root` | `extmodule`, `module`, `modules/console`, `modules/git`, `rootop`, `siteshell` |
| `cmd/w3paneld` | `config`, `metrics`, `store` |
| `config` | — |
| `cronjobs` | `site`, `sitelock`, `store`, `system`, `validate` |
| `customdomain` | `acmedns`, `certs`, `notify`, `psl`, `sitedomain`, `store`, `system`, `tlsconf`, `validate` |
| `dashboard` | `store` |
| `databases` | `mysqladmin`, `pgadmin`, `secret`, `site`, `sitelock`, `sqldump`, `sqlserver`, `stagingname`, `store`, `validate` |
| `diskquota` | `notify`, `sitemetrics`, `store`, `system` |
| `doccheck` | — (tests only) |
| `extmanage` | `account`, `extmodule`, `store`, `system` |
| `extmodule` | — |
| `extmodule/host` | `account`, `alerts`, `databases`, `extmanage`, `extmodule`, `lifecycle`, `notify`, `secret`, `site`, `sitecreate`, `sitelock`, `siteops`, `siteusers`, `sqlserver`, `store`, `system` |
| `extpage` | `extmodule`, `validate` |
| `fastcgi` | — |
| `filemanager` | `system` |
| `firewall` | `store`, `system`, `validate` |
| `form` | — |
| `frontend` | — |
| `hostadmin` | `htpasswd`, `site`, `system`, `validate` |
| `hostrebuild` | `cronjobs`, `databases`, `remotebackup`, `site`, `siteredis`, `sitesecurity`, `siteusers`, `store`, `waf` |
| `htpasswd` | — |
| `httpserver` | `lifecycle` |
| `i18n` | — |
| `instance` | — |
| `leftovers` | `store` |
| `legacyname` | — |
| `lifecycle` | — |
| `logevents` | — |
| `logread` | `logevents` |
| `logview` | `logevents`, `logread`, `site`, `store`, `system` |
| `logwatch` | `alerts`, `logevents`, `logread`, `notify`, `store` |
| `loginprotection` | `auth`, `store`, `system` |
| `metrics` | `store` |
| `modtool` | `extmodule` |
| `module` | `store` |
| `modules/console` | `module`, `store` |
| `modules/git` | `module`, `modules/git/gitexec`, `modules/git/keys`, `modules/git/provider`, `sitelock`, `siteshell`, `store` |
| `modules/git/gitexec` | `module`, `siteshell` |
| `modules/git/keys` | — |
| `modules/git/provider` | — |
| `modules/mcp` | `addrkey`, `module`, `store` |
| `modules/staging` | `module`, `sitelock`, `store` |
| `monitor` | `notify`, `store` |
| `mysqladmin` | `sqlserver` |
| `notify` | `store` |
| `packaging` | — (tests only) |
| `packaging/systemd` | — |
| `pagecache` | `psl`, `rootop`, `site`, `siteops`, `store`, `system`, `validate` |
| `panel` | `account`, `acmedns`, `addrkey`, `adminer`, `alerts`, `antivirus`, `api`, `api/apikey`, `api/routes`, `appupgrade`, `appversions`, `auth`, `backup`, `certs`, `cloud`, `cronjobs`, `customdomain`, `dashboard`, `databases`, `diskquota`, `extmanage`, `extmodule`, `extmodule/host`, `extpage`, `filemanager`, `firewall`, `form`, `hostadmin`, `i18n`, `instance`, `lifecycle`, `logevents`, `loginprotection`, `logview`, `module`, `monitor`, `mysqladmin`, `notify`, `pagecache`, `pginstall`, `phpjson`, `phpversions`, `proxyconf`, `psl`, `remotebackup`, `restorefiles`, `rootop`, `secret`, `session`, `site`, `siteaction`, `sitecreate`, `sitedomain`, `sitelock`, `sitelogs`, `sitemcp`, `sitemetrics`, `sitenames`, `siteops`, `siteproxy`, `siteredis`, `sitesecurity`, `siteshell`, `sitesqlite`, `sitestaging`, `siteusers`, `sqldump`, `sqlserver`, `store`, `system`, `taskstate`, `uiskin`, `uptime`, `validate`, `versioncheck`, `vhost`, `vhostguard`, `view`, `waf`, `web`, `webaccess` |
| `pgadmin` | `sqlserver` |
| `pginstall` | `phpversions`, `site`, `sqlserver`, `store`, `system` |
| `phpfpm` | `resources` |
| `phpjson` | — |
| `phpversions` | `appupgrade`, `appversions`, `site`, `store`, `system` |
| `proxyconf` | — |
| `psl` | — |
| `qrcode` | — |
| `remotebackup` | `backupexcludes`, `notify`, `phpjson`, `restorefiles`, `rootop`, `secret`, `site`, `sitelock`, `store`, `system`, `taskstate`, `validate`, `waf`, `webaccess` |
| `repos` | — |
| `resources` | — |
| `restorefiles` | — |
| `rootop` | `appupgrade`, `extmodule`, `module`, `packaging/systemd`, `phpfpm` |
| `routes` | — |
| `secret` | — |
| `services` | `acmedns`, `backup`, `certs`, `cloud`, `config`, `cronjobs`, `customdomain`, `databases`, `firewall`, `hostadmin`, `pagecache`, `remotebackup`, `secret`, `site`, `sitecreate`, `siteops`, `sitesecurity`, `sitestaging`, `siteusers`, `store`, `system`, `waf` |
| `session` | `store` |
| `site` | `account`, `sitelock`, `store` |
| `siteaction` | `siteshell`, `store` |
| `sitecreate` | `databases`, `pagecache`, `phpfpm`, `phpversions`, `psl`, `rootop`, `secret`, `site`, `sitedomain`, `sitelock`, `siteops`, `sitesecurity`, `siteusers`, `stagingname`, `store`, `system`, `validate`, `vhost`, `waf`, `webaccess` |
| `sitedomain` | `psl` |
| `sitelock` | — |
| `sitelogs` | `system` |
| `sitemetrics` | `dashboard`, `store`, `system` |
| `sitemcp` | `httpserver`, `site`, `siteops`, `store`, `system`, `waf` |
| `sitenames` | `pagecache`, `rootop`, `site`, `siteops`, `sitesecurity`, `system`, `vhost`, `waf` |
| `siteops` | `backupexcludes`, `customdomain`, `phpfpm`, `psl`, `resources`, `rootop`, `secret`, `site`, `sitedomain`, `sitelock`, `siteredis`, `sitesqlite`, `siteusers`, `store`, `system`, `validate`, `vhost`, `webaccess` |
| `siteproxy` | `pagecache`, `proxyconf`, `resources`, `site`, `sitecreate`, `sitedomain`, `sitelogs`, `siteops`, `store`, `system`, `vhost` |
| `siteredis` | `site`, `store`, `system` |
| `sitesecurity` | `htpasswd`, `site`, `siteops`, `store`, `system`, `validate`, `vhost` |
| `siteshell` | `module` |
| `sitesqlite` | `adminer`, `filemanager`, `store`, `system` |
| `sitestaging` | `account`, `backup`, `databases`, `module`, `mysqladmin`, `site`, `sitecreate`, `sitedomain`, `sitelock`, `siteops`, `sitesecurity`, `sqlserver`, `stagingfiles`, `stagingname`, `store`, `system`, `webaccess` |
| `siteusers` | `rootop`, `site`, `sitelock`, `store`, `system`, `validate` |
| `sqldump` | — |
| `sqlserver` | — |
| `stagingfiles` | `restorefiles` |
| `stagingname` | `psl` |
| `store` | `legacyname` |
| `system` | — |
| `taskstate` | `notify`, `store` |
| `tlsconf` | — |
| `uiskin` | `store` |
| `uptime` | `notify`, `store` |
| `validate` | — |
| `versioncheck` | — |
| `vhost` | `system` |
| `vhostguard` | `rootop`, `vhost` |
| `vhosttpl` | `phpjson`, `store` |
| `view` | `form`, `frontend`, `i18n`, `qrcode`, `routes` |
| `waf` | `account`, `site`, `siteops`, `store`, `system` |
| `web` | `frontend` |
| `webaccess` | `site`, `sitelock`, `store`, `system` |

## Observed dependency rules

Only the first rule is checked by a test; the others are observed in the listing above.

1. **The core never imports a module** (`TestImportBoundaries`, `internal/module/imports_test.go`): only the
   `cmd/<binary>/modules_<name>.go` files import `internal/modules/…`. The contract `internal/module` imports
   only the standard library, `internal/store` and `internal/proxyconf`. A module imports only the contract, its own packages and
   `store`, `secret`, `sitelock`, `validate`, `taskstate`, `siteshell`, `addrkey`, `proxyconf`.
2. **Entry points are imported only by the assembly**: `panel` and `cli` are imported only by `app`;
   `api/routes` by `app` and `panel` (the panel builds an empty API server, `routes.Register(s, &routes.Deps{})`,
   to list the endpoints per scope and serve `/api/docs/`: `internal/panel/apiendpoints.go`).
3. **Configuration does not go down into the business code**: `config` is imported only by the binaries, `app`,
   `services` and `api/routes`. The use cases receive values (paths, durations) in their fields, not the
   configuration.
4. **The root side does not read the panel database**: `cmd/w3panel-root` imports `module`, `rootop`, `siteshell`;
   `rootop` imports neither `store`, nor `site`, nor `system`. It shares with the panel only rules and templates
   that must be identical on both sides: `phpfpm` (pool template, through `resources`), `appupgrade`,
   `packaging/systemd` (site units), `module` (dispatch of module operations).
5. **`w3paneld` stays minimal**: `config`, `metrics`, `store` only (`cmd/w3paneld/main.go` says so in
   its header comment).
6. **HTTP foundation without business code**: `httpserver` imports only `lifecycle`, `web` only `frontend`, `view` only `form`,
   `frontend`, `i18n`, `qrcode`, `routes`.
7. **Leaf packages** (no import from the module): `appproxy`, `appupgrade`, `auth`, `chowntree`, `clamrelay`,
   `config`, `fastcgi`, `form`, `frontend`, `htpasswd`, `i18n`, `instance`, `lifecycle`, `logevents`, `phpjson`, `proxyconf`, `psl`, `qrcode`,
   `repos`, `restorefiles`, `routes`, `secret`, `sitelock`, `sqlserver`, `store`, `system`, `tlsconf`, `validate`,
   `versioncheck`, `modules/git/keys`, `modules/git/provider`. The most exposed binaries embed only
   leaves: `w3panel-restore-files` (`restorefiles`), `w3panel-chown-tree` (`chowntree`, `rootop`).
8. **Most shared packages** (number of importing packages and binaries): `store` (61), `system` (38),
   `site` (29), `notify` (16), `sitelock` (16). Any change to their API affects the three entry points.
9. **Business dependencies between areas**: `siteops` is the pivot of site operations (imported by `sitecreate`,
   `sitesecurity`, `waf`, `pagecache`, `sitenames`, `services`, `panel`, `cli`, `api/routes`); it also imports
   `customdomain`, only for the path of the panel domain's vhost (`customdomain.DefaultVhost`, in
   `Ops.ApplyConfigModes`, `internal/siteops/configmodes.go`), and `sitesqlite`.

Finding: `acmedns` contains both the DNS server and the panel part, and imports `certs`, `site`, `store`;
the `w3panel-acmedns` binary therefore embeds these packages (and the SQLite driver) without using them for the server.

## Assembly: `internal/app` and `internal/services`

### `internal/app`

| Function | File | Called by | Role |
|---|---|---|---|
| `Serve` | `app.go` | `w3panel serve` | starts the panel (order detailed in [flows.md](flows.md#starting-w3panel-serve)) |
| `ServeAPI` | `api.go` | `w3panel-api serve` | starts the API: up-to-date panel database required, API database created if needed, job manager |
| `OpenAPIStore`, `NewAPIServer` | `api.go` | `Serve`, `ServeAPI`, `w3panel-api keys …`, `openapi` | API database (`apikey.Migrate`, `jobs.Migrate`); API server and its routes |
| `RunCtl` | `ctl.go` | `wpanelctl`, `w3panel ctl` | opens the database (migrated), reads the secret, `services.Build`, fills `cli.Env` (caller = `SUDO_USER`), `cli.Run` |
| `NewRunner` | `app.go` | the three entry points | `system.Exec` with `sudo_path`, `system.RootPrograms()`, `system.UserPrograms()`, `dry_run` |
| `DBCheck`, `DBMigrate`, `DBBackup`, `DBSnapshot`; `DBPurgeEvents`, `DBRegisterServer`; `MetricsSiteDisk` | `app.go`; `dbserver.go`; `sitemetrics.go` | commands `w3panel db …`, `metrics site-disk` | database operations ([cli.md](../api/cli.md)) |

`app` contains no business rule (package comment): it reads the configuration, opens the databases, builds
the objects and wires them together.

### `services.Build`

`services.Build(cfg, db, run, secret, log)` (`internal/services/services.go`) builds once, for a given entry
point, the shared use cases and their links:

| Field of `Services` | Type | Links set by `Build` |
|---|---|---|
| `Databases` | `*databases.Service` | nil if the application secret is unreadable |
| `Ops` | `*siteops.Ops` | `VhostDir=/etc/nginx/sites-enabled`, `PHPRoot=/etc/php`; `OnDelete` receives `ACMEDNS.SiteDeleted` and `PageCache.SiteDeleted` |
| `Sites` | `*sitecreate.Creator` | lock `site-create.lock` next to the database |
| `Certs` | `*certs.Manager` | ACME directories from the configuration; `AutoDNS = ACMEDNS` |
| `ACMEDNS` | `*acmedns.Service` | secrets encrypted with `app_secret` |
| `CustomDomain` | `*customdomain.Service` | only in native HTTPS with a configured domain certificate; panel port |
| `Backup`, `Dumps` | `*backup.Databases`, `*backup.Dumps` | |
| `RemoteBackup` | `*remotebackup.Service` | lock `remote-backup.lock`, database import and export through the root scripts |
| `Cloudflare`, `Firewall` | `*sitesecurity.Cloudflare`, `*firewall.Service` | `Cloudflare.AfterUpdate = Firewall.SyncCloudflare` |
| `SiteSecurity`, `WAF`, `PageCache`, `SiteUsers`, `CronJobs`, `Host`, `Cloud`, `CloudSpecs` | | |
| `AliasCerts` | function | renews the certificate in the background after a change of associated domains (15 min at most) |

The panel receives these objects through `useServices` (`internal/app/app.go`); `TestPanelUsesServicesBuild`
(`internal/app/assembly_test.go`) checks that they are indeed the same. The API passes them to `routes.Deps`, the CLI to
`cli.Env`. Other objects remain specific to the panel and are built in `app.serve`: sessions, accounts,
login limiter, alerts, uptime probe, API relay, Adminer gateway.

The header comment of `internal/services` mentions only the CLI and the API; since G-211, the panel uses it too
(see decisions.md).
