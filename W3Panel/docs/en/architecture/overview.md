# W3Panel overview

**English** · [Français](../../fr/architecture/doc_vue-ensemble.md)

Contents: [Goals](#goals) · [Features](#main-features) ·
[Architecture on one page](#architecture-on-one-page) · [Technologies](#technologies) ·
[Prerequisites](#prerequisites) · [Runtime environment](#runtime-environment) · [Further reading](#further-reading)

State described: version 0.63.0 (`packaging/VERSION`), Jan. 1, 2027.

## Goals

W3Panel is a web hosting panel for a single Linux server. It creates and manages sites, their databases,
their certificates, their backups and their security, from three entry points that share the same business code:

- the web **panel**, served over HTTPS by the `w3panel` program itself, with no nginx in front (port 8443);
- the **REST API** `w3panel-api` (port 8444, also relayed by the panel under `/api/v1/`);
- the **CLI** `wpanelctl`, which is the same `w3panel` binary called under another name.

Principles visible in the code:

| Principle | Where to read it |
|---|---|
| No panel service runs as root; everything goes through fixed root programs called by `sudo` | `packaging/systemd/w3panel.service` (`User=wpanel`), `packaging/sudoers/w3panel`, `internal/system` |
| The root side redoes its checks; it does not trust the panel | `cmd/w3panel-root`, `internal/rootop` |
| One Linux account per site; nginx reads the sites through POSIX ACLs | `internal/sitecreate`, `internal/webaccess` |
| A single assembly of the use cases for the panel, the API and the CLI | `services.Build` (`internal/services/services.go`), test `TestPanelUsesServicesBuild` |
| An interrupted operation is undone (undo stack) | `sitecreate.Creator.Create` (`undoStack`), `system.UndoContext`, `internal/lifecycle` |
| Missing or non-conforming database: refusal to start, never a silent initialization | `app.Serve` (`store.Pending`, `store.Check`) |
| Optional features as modules, with no dependency from the core on them | `internal/module`, test `TestImportBoundaries` |

Everything has been named W3Panel since 0.40.0 (G-430): Go module, package, binaries, systemd units `w3panel*`,
paths `/opt/w3panel`, `/etc/w3panel`, account `wpanel`.

## Main features

| Area | Features | Main packages | Document |
|---|---|---|---|
| Sites | PHP, static, Node.js, Python, reverse proxy types (`site.TypePHP`, `TypeStatic`, `TypeNodejs`, `TypePython`, `TypeReverseProxy`); WordPress installed by WP-CLI (`sitecreate.Creator.CreateWordPress`); 12 vhost templates (`resources/vhost-templates/`: WordPress, Laravel, Symfony, Drupal, Joomla, CodeIgniter 4, Jelix, generic, static, Node.js, Python, reverse proxy); several domains per site; suspension; custom actions | `sitecreate`, `siteops`, `sitedomain`, `vhost`, `vhosttpl`, `siteaction` | [sites.md](../modules/sites.md) |
| PHP and applications | one PHP-FPM per site and per version (unit `w3panel-php-fpm@<version>-<key>`), versions 5.6 to 8.5 and installable extensions, Node.js through nvm, Composer, per-site Redis, nginx FastCGI page cache | `phpfpm`, `phpversions`, `siteredis`, `pagecache`, `appproxy` | [sites.md](../modules/sites.md) |
| File access | site account over SSH/SFTP, virtual FTPS accounts (ProFTPD), file manager, cron jobs, logs | `siteusers`, `filemanager`, `cronjobs`, `sitelogs` | [sites.md](../modules/sites.md) |
| Databases | MariaDB 11.8, PostgreSQL 18 (optional), SQLite3 databases linked to a site, Adminer served by the panel over FastCGI | `databases`, `mysqladmin`, `pgadmin`, `sitesqlite`, `adminer`, `fastcgi` | [sql-databases.md](../modules/sql-databases.md) |
| Certificates | import, Let's Encrypt HTTP-01, manual DNS-01, automatic DNS-01 through the built-in ACME-DNS server; panel domain | `certs`, `acmedns`, `customdomain`, `tlsconf` | [certificates.md](../modules/certificates.md) |
| Backups | local copies of the databases, remote backup through rclone (optional `age` encryption), restore, Hetzner, Vultr, DigitalOcean, AWS, GCE and ZFS snapshots, rebuild of a server (`w3panel-rebuild`) | `backup`, `remotebackup`, `restorefiles`, `cloud`, `hostrebuild` | [backups.md](../modules/backups.md) |
| Security | ModSecurity + OWASP CRS web application firewall per site, UFW firewall, Login Protection (panel, sshd, ProFTPD), ClamAV antivirus, basic auth, "Cloudflare only", TOTP MFA | `waf`, `firewall`, `loginprotection`, `antivirus`, `clamrelay`, `sitesecurity`, `auth` | [site-security.md](../modules/site-security.md), [security.md](../security/security.md) |
| Monitoring | server and site metrics (`w3paneld`), uptime probe, disk quotas, thresholds, e-mail and webhook alerts | `metrics`, `sitemetrics`, `uptime`, `diskquota`, `monitor`, `notify`, `alerts` | [monitoring.md](../modules/monitoring.md) |
| Logs | Logs page (administrators) and "Errors" view of a site's Logs tab: logs of the server, the services and the panel in one table, read on demand by `w3panel-logread`; live view (SSE), export, notifications of serious events | `logevents`, `logread`, `logview`, `logwatch` | [logs.md](../modules/logs.md) |
| Panel accounts | Admin, Site Manager, Customer roles; server-side sessions; theme per account; 33 languages (XLIFF) | `account`, `session`, `auth`, `uiskin`, `i18n` | [panel-core.md](../modules/panel-core.md) |
| Automation | REST API (`/api/v1`: `/sites`, `/users`, `/databases`, `/jobs`, `/host`), hashed keys, asynchronous jobs; CLI `wpanelctl` | `api`, `api/apikey`, `api/jobs`, `api/routes`, `cli` | [rest-api.md](../api/rest-api.md), [cli.md](../api/cli.md) |
| Modules | Git (Git tab of a site), Console (terminal of the site account), MCP (tools for an AI assistant, entry point `/mcp`), Staging (isolated copy of a site), Advanced Proxy (API and commands of the routing, load balancing and cache of a reverse proxy); enabled and allowed site by site. Official external modules, signed, installed separately ([external-modules.md](../modules/external-modules.md)) | `module`, `modules/git`, `modules/console`, `modules/mcp`, `modules/staging`, `modules/advproxy`, `siteproxy`, `extmodule` | [optional-modules.md](../modules/optional-modules.md) |

## Architecture on one page

```mermaid
flowchart LR
    subgraph Clients
        B[Browser]
        C[API client]
        A[MCP AI assistant]
        S[Administrator over SSH]
    end
    subgraph wpanel["wpanel account (never root)"]
        P["w3panel serve<br/>:8443 HTTPS"]
        API["w3panel-api serve<br/>:8444 HTTPS"]
        D["w3paneld<br/>no network"]
        CLI["wpanelctl<br/>(w3panel binary)"]
    end
    subgraph Data
        DB[("db.sq3<br/>panel database")]
        ADB[("w3panel-api.sq3<br/>API database")]
    end
    subgraph Root["Root, through sudo"]
        R[w3panel-root]
        X["libexec/w3panel-*<br/>root scripts"]
        CT[w3panel-chown-tree]
    end
    subgraph Services["Site services"]
        N[nginx :80 :443]
        F["PHP-FPM per site"]
        M[(MariaDB / PostgreSQL)]
        FTP[ProFTPD :21]
        RE["Redis per site"]
    end
    B --> P
    C --> P
    C -.-> API
    A --> P
    S --> CLI
    P -- "relay /api/v1/" --> API
    P --> DB
    API --> DB
    API --> ADB
    CLI --> DB
    D --> DB
    P -- "sudo -n" --> R
    API -- "sudo -n" --> R
    CLI -- "sudo -n" --> R
    P -- "sudo -n" --> X
    R --> N
    R --> F
    R --> FTP
    N --> F
    F --> M
    F --> RE
```

Key points (details of the flows in [flows.md](flows.md)):

- `w3panel serve` alone serves the panel: router `internal/web`, pages `internal/panel`, templates `internal/view`.
  It also relays `/api/v1/` to `w3panel-api`, `/adminer/` to Adminer's PHP-FPM, and the public entry points
  of the modules (`/mcp`).
- `w3panel-api` is a separate service, **installed but disabled** by default (`packaging/w3panel-setup`). The
  panel does not depend on it.
- `w3paneld` writes the metrics to `db.sq3` every minute, with no network access (`PrivateNetwork=yes`).
- Every system action goes through `internal/system` (absolute program, arguments without a shell, timeout, bounded output).
  As root, only the programs of `/usr/lib/w3panel/libexec/` are allowed by the sudoers file; under a site's
  account, a closed list of programs (`system.UserPrograms`).
- One SQLite database (`db.sq3`) shared by the panel, the API, the CLI and `w3paneld`; a database specific to the API
  (`w3panel-api.sq3`). Details: [data-model.md](../data/data-model.md).

## Technologies

### Go

- Module `w3panel`, `go 1.26.0`, `toolchain go1.26.12` (`go.mod`).
- Static binaries: `CGO_ENABLED=0 go build -trimpath` (`packaging/build-deb.sh`). SQLite is the pure Go port
  `modernc.org/sqlite`, without cgo.
- Standard library for the HTTP and TLS server (`net/http`, `http.ServeMux` router with "method
  path" patterns, HTTP/2 through `ServeTLS`), logging (`log/slog`) and the reverse proxy (`net/http/httputil`). No
  web framework.
- Size: about 127,900 lines of Go excluding tests and 101,700 lines of tests (`cmd/`, `internal/`, `resources/`,
  `packaging/`), 111 packages under `internal/`.

Direct dependencies (`go.mod`) and the packages that import them:

| Module | Version | Role | Imported by |
|---|---|---|---|
| `github.com/BurntSushi/toml` | v1.6.0 | reading `config.toml` | `internal/config` |
| `modernc.org/sqlite` | v1.61.0 | SQLite driver without cgo | `internal/store` |
| `github.com/nikolalohinski/gonja/v2` | v2.9.1 | template engine (Jinja/Twig syntax) | `internal/view` |
| `github.com/go-sql-driver/mysql` | v1.10.1 | MariaDB administration | `internal/mysqladmin`, `internal/panel` |
| `github.com/jackc/pgx/v5` | v5.12.0 | PostgreSQL administration | `internal/pgadmin`, `internal/panel` |
| `golang.org/x/crypto` | v0.60.0 | `bcrypt`, `argon2` (passwords), `acme` (Let's Encrypt), `ssh` and `ssh/knownhosts` (site keys, pinned host keys) | `auth`, `certs`, `siteusers`, `rootop`, `remotebackup`, `acmedns`, `hostadmin`, `api/routes`, `modules/git/*` |
| `golang.org/x/net` | v0.64.0 | `dns/dnsmessage` (ACME-DNS server), `websocket` (console terminal) | `internal/acmedns`, `internal/modules/console` |
| `golang.org/x/sys` | v0.50.0 | `unix` calls (`openat2`, descriptors) | `chowntree`, `rootop`, `modules/console`, `modules/git`, `modules/git/gitexec` |
| `go.yaml.in/yaml/v3` | v3.0.6 | catalog of APT repositories (`internal/repos/catalog.yaml`, embedded) | `internal/repos` |

### Front end

Sources in `web/`, built by Vite **before** Go then embedded in the binary through `go:embed`
(`internal/frontend`). Versions pinned in `web/package.json`:

| Tool | Version | Role |
|---|---|---|
| Vite | 8.3.5 | build; in-house plugin `web/plugins/w3panel-templates.js` (templates, fingerprints) |
| Tailwind CSS (`@tailwindcss/vite`) | 4.3.3 | styles (`web/src/app.css`) |
| Flowbite | 4.0.2 | interface components |
| Alpine.js, CSP build (`@alpinejs/csp`) | 3.17.5 | behaviors without `eval`, compatible with the strict CSP |
| Chart.js | 4.6.1 | charts |
| xterm.js (`@xterm/xterm`, `@xterm/addon-fit`) | 6.0.0, 0.11.0 | terminal of the Console module |
| Ace (`ace-builds`) | 1.45.0 | editor (vhost, files) |
| `psl` | 1.15.0 | splitting domains in the browser |
| Inter (`@fontsource-variable/inter`) | 5.3.0 | font served by the panel |

Node.js `^20.19.0 || >=22.12.0` is needed to build, never on the server. Templates are rendered server-side
by gonja (`web/templates/`, layouts `Layout/`, components `UI/`). Details:
[frontend.md](../modules/frontend.md) and [development.md](../development/development.md).

### System services

| Service | Origin | Use |
|---|---|---|
| systemd | distribution | panel and site units, transient `systemd-run` units |
| sudo | distribution | the only privilege escalation path (`/etc/sudoers.d/w3panel`) |
| nginx 1.26.3 (Debian 13) / 1.28.3 (Ubuntu 26.04) | distribution | serves the sites (account `www-data`), never the panel |
| `libnginx-mod-http-modsecurity` + OWASP CRS 4.30.0 rules | distribution + W3Panel package (`packaging/waf/`) | web application firewall |
| `libnginx-mod-http-cache-purge` | distribution | page cache purge |
| PHP-FPM 5.6 to 8.5 | Sury repository | one service per site |
| MariaDB 11.8 | MariaDB repository | site databases |
| PostgreSQL 18 | PGDG repository, with `--with-postgresql` | site databases (optional) |
| Redis | Redis repository | one instance per site that enables it |
| ProFTPD (`proftpd-core`, `proftpd-mod-crypto`) | distribution | FTPS for the sites |
| ClamAV | installed on demand (`libexec/w3panel-clamav`) | antivirus, disabled by default |
| cron, logrotate | distribution | scheduled tasks (`/etc/cron.d/w3panel`), log rotation |
| `acl`, `quota` | distribution | nginx access through ACLs, disk quotas |
| rclone, age, ufw, curl, composer… | distribution | remote backup, encryption, firewall, tools |

The catalog of third-party repositories (addresses, suites, key fingerprints) is `internal/repos/catalog.yaml`; the sources
are written in deb822 format with `Signed-By` (`w3panel repos setup`).

## Prerequisites

### System

Supported systems (`platforms` section of `internal/repos/catalog.yaml`, check of `/etc/os-release` by
`repos.ParseOSRelease`):

| System | Code name | Architectures |
|---|---|---|
| Debian 13 | trixie | amd64, arm64 |
| Ubuntu 26.04 | resolute | amd64, arm64 |

Any other system is refused by `w3panel-install` before any change. A **fresh** machine is expected.

### Checks of `packaging/w3panel-install`

| Check | Value |
|---|---|
| Account | root (`EUID` 0) |
| Package architecture | that of `dpkg --print-architecture` |
| Free ports | 21, 80, 443, 3306, 8443 (except when resuming an interrupted installation) |
| Free disk space on `/` | at least 6,000,000 KiB (`MIN_DISK_KB`) |
| Host name | resolved by `getent hosts` (warning only) |

**Not verified**: no minimum memory or CPU count is checked by the code; the documentation does not set
any quantified hardware recommendation. The panel's memory limits are relative to the machine
(`MemoryHigh=50%`, `MemoryMax=75%` in `w3panel.service`).

Dependencies declared by the package (`packaging/debian/control`): `Depends` sudo, util-linux, ca-certificates, curl,
coreutils, findutils, gzip, tar, libarchive-tools, nginx, cron, logrotate, procps, passwd, acl, quota; `Recommends`
php-fpm, php-mysql, MariaDB client, rclone, age, ufw, proftpd-core, nginx ModSecurity and purge modules, git,
openssh-client. Step-by-step installation: [installation.md](../installation/installation.md).

### Development workstation

Go 1.26 (the `toolchain` directive downloads 1.26.12 if needed), Node.js `^20.19` or `>=22.12`, `make`. No test
requires root, nginx, PHP-FPM or MariaDB. See [development.md](../development/development.md).

## Runtime environment

### Permanent processes

| Unit | Program | Account | Listens on |
|---|---|---|---|
| `w3panel.service` | `/usr/bin/w3panel --config /etc/w3panel/config.toml serve` | `wpanel` | TCP 8443 |
| `w3panel-api.service` (disabled by default) | `/usr/bin/w3panel-api … serve` | `wpanel` | TCP 8444 |
| `w3paneld.service` | `/usr/bin/w3paneld` | `wpanel` | none (`PrivateNetwork=yes`, `IPAddressDeny=any`) |
| `w3panel-adminer.service` | Adminer's PHP-FPM | `w3panel-adminer` | `/run/w3panel-adminer/php-fpm.sock` |
| `w3panel-acmedns.service` (not enabled by default) | `/usr/lib/w3panel/libexec/w3panel-acmedns` | `w3panel-acmedns` | UDP/TCP 53, `/run/w3panel-acmedns/api.sock` |
| `w3panel-clamd.service`, `w3panel-clamav-relay.service` (antivirus enabled) | `clamd`, `w3panel clamav-relay` | `clamav` | `/run/w3panel-clamd/clamd.sock`, `/run/w3panel-clamav/clamd.sock` |

Units specific to each site (written to `/etc/systemd/system` by `w3panel-root unit write`):
`w3panel-php-fpm@<version>-<key>`, `w3panel-redis@<account>`, `w3panel-app@<account>.socket` / `.service`,
`w3panel-app-port@<account>.socket` / `.service`, `w3panel-adminer-sqlite@<account>`. Units, accounts and
groups: [installation.md](../installation/installation.md#systemd-services).

### Main files

| Path | Content |
|---|---|
| `/etc/w3panel/config.toml` | configuration ([configuration.md](../configuration/configuration.md)) |
| `/etc/w3panel/app_secret` | application secret (0640, root:wpanel) |
| `/opt/w3panel/htdocs/app/data/db.sq3` | panel database (50 migrations in `internal/store/sql/`) |
| `/opt/w3panel/htdocs/app/data/w3panel-api.sq3` | API database |
| `/opt/w3panel/services/nginx/ssl-certificates/` | certificate of the panel and of the panel domain |
| `/usr/lib/w3panel/libexec/` | root programs allowed by the sudoers file |
| `/usr/share/w3panel/` | resources (`resources/`), WAF rules, Adminer, system configuration |
| `/home/<account>/` | site: `htdocs/`, `logs/`, `tmp/` |
| `/etc/cron.d/w3panel` | scheduled tasks, under `wpanel` |

Files of the package: [installation.md](../installation/installation.md#installed-files). Files of a site:
[sites.md](../modules/sites.md), §1.2.

## Further reading

- [components.md](components.md): directories, binaries, packages and their dependencies.
- [flows.md](flows.md): communication flows and process lifecycle.
- decisions.md: reasons for the choices (G-xxx); [limits-and-findings.md](../development/limits-and-findings.md): known limitations (L…).
