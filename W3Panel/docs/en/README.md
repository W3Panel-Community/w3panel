# W3Panel technical documentation

**English** · [Français](../fr/README.md)

Reference documentation for developers and administrators who work on W3Panel: architecture, modules, installation, configuration, API, data, security, operations and development. It describes the software as it is in the source code of `W3Panel/` (version 0.39.0, `packaging/VERSION`); each document cites the files, functions and types it relies on. What could not be verified is marked "**Not verified**".

The product has been called W3Panel everywhere since 0.40.0 (G-430): Go module, Debian package, binaries, systemd services, paths (`/opt/w3panel`, `/etc/w3panel`), `w3panel_*` tables, `wpanel` system account, `wpanelctl` CLI. Distribution site: w3panel.siladel.fr. Servers installed before that: [switch to the W3Panel names](installation/installation.md#updating).

## Where to start

| You want to… | Read |
|---|---|
| understand what the software does and how it is built | [Overview](architecture/overview.md), then [Components](architecture/components.md) and [Flows](architecture/flows.md) |
| set up a workstation, build, run locally, test | [Development](development/development.md) |
| work on a functional area | the [Modules](#modules) section |
| install or update a server | [Installation and deployment](installation/installation.md), [Configuration](configuration/configuration.md) |
| call W3Panel from a program | [REST API](api/rest-api.md), [Command line](api/cli.md) |
| understand the data | [Data model](data/data-model.md) |
| assess or change the security | [Security](security/security.md) |
| operate, diagnose, troubleshoot | [Operations and troubleshooting](operations/operations.md) |

## Contents

### Architecture

- [Overview](architecture/overview.md) — goals, features, technologies, prerequisites, runtime environment.
- [Components](architecture/components.md) — repository directories, binaries, Go packages by layer, dependencies between packages.
- [Flows and lifecycle](architecture/flows.md) — communication between processes, startup and shutdown, path of a request down to the root operations.

### Modules

- [Panel core](modules/panel-core.md) — assembly, configuration, HTTPS server, routing, templates, translations, forms, pages, sessions, accounts, secrets.
- [Web front end](modules/frontend.md) — `web/`: Vite and the templates plugin, Twig templates and UI components, scripts of `web/src` (Alpine CSP, Flowbite, `data-*` behaviors, on-demand modules), themes, CSP constraints, JavaScript tests, adding a page.
- [System and root operations](modules/root-system.md) — running commands without a shell, `w3panel-root`, sudoers, safe ownership change, commands under a site's account.
- [Sites](modules/sites.md) — creation, operations, domains, nginx vhosts, PHP-FPM, web access, SSH/SFTP/FTPS accounts, cron, Node.js and Python applications, Redis, page cache, rebuild.
- [Certificates](modules/certificates.md) — site certificates, Let's Encrypt, ACME-DNS server, panel domain and certificate.
- [Site SQL databases](modules/sql-databases.md) — MariaDB, PostgreSQL, linked SQLite databases, Adminer.
- [Backups](modules/backups.md) — local and remote backups, restore, snapshots.
- [Monitoring](modules/monitoring.md) — metrics, dashboard, thresholds, notifications, external alerts, uptime probe, quotas.
- [Site and server security](modules/site-security.md) — web application firewall, firewall, Login Protection, antivirus, per-site protections, host administration.
- [Optional modules](modules/optional-modules.md) — module system, Git, Console, MCP; writing a new module.
- [Official external modules](modules/external-modules.md) and their [protocol](modules/external-modules-protocol.md) — signed, confined modules installed from the Modules page (0.60.0).
- [Staging module](modules/staging.md) — isolated copy of a site, refreshed from production; exclusions, permissions, recovery, limits.
- [Dolibarr module](modules/dolibarr.md) — create Dolibarr sites from the panel and through the API, pinned versions, troubleshooting, limits.
- [Utilities](modules/utilities.md) — APT repositories, cross-cutting packages, documentation checks.

### Implementation

- [Installation and deployment](installation/installation.md) — package, installation, installed files, accounts, services, update, rollback, uninstallation.
- [Configuration](configuration/configuration.md) — every parameter of `config.toml`, environment variables, flag files, settings in the database.

### Interfaces

- [REST API](api/rest-api.md) — keys, scopes, conventions, jobs, all endpoints with examples.
- [Command line](api/cli.md) — `wpanelctl` and the operations commands of the binaries.

### Data, security, operations, development

- [Data model](data/data-model.md) — SQLite databases, tables, indexes, migrations, transactions, locations.
- [Security](security/security.md) — security model, authentication, authorization, privilege separation, secrets, protections.
- [Operations and troubleshooting](operations/operations.md) — logs, monitoring, health, maintenance, troubleshooting procedures.
- [Development](development/development.md) — environment, conventions, build, tests, CI, contribution, release.

## Existing topic documents

These documents of `W3Panel/docs/` remain the detailed reference for their topic; the technical documentation summarizes them and points to them.

| Document | Topic |
|---|---|
| [docs/en/architecture/overview.md](architecture/overview.md) | processes, privileges, data and files (historical summary, with decision numbers) |
| [installation.md](installation/installation.md) | step-by-step installation, release, recovery of a server |
| [docs/en/api/rest-api.md](api/rest-api.md) | REST API |
| [docs/en/modules/optional-modules.md](modules/optional-modules.md) | MCP module |
| [docs/en/modules/optional-modules.md](modules/optional-modules.md) | Console module |
| [docs/en/modules/optional-modules.md](modules/optional-modules.md) | Git module |
| [docs/en/modules/site-security.md](modules/site-security.md#4-internalloginprotection-login-protection) | Login Protection |
| [docs/en/modules/sql-databases.md](modules/sql-databases.md) | SQLite databases linked to sites |
| [docs/en/modules/sites.md](modules/sites.md) | multiple domains per site |
| [docs/en/modules/sites.md](modules/sites.md) | site suspension |
| [docs/en/architecture/flows.md](architecture/flows.md) | walkthrough of a site creation |
| [docs/en/api/cli.md](api/cli.md) | `wpanelctl` call chain |
| [docs/en/development/limits-and-findings.md](development/limits-and-findings.md) | known limits and open questions (L… numbers) |
| decisions.md | decision log (G-… numbers) |

## Conventions of this documentation

- Code paths are relative to `W3Panel/` (`internal/site/site.go`); absolute paths (`/etc/w3panel/config.toml`) refer to an installed server.
- "Panel" means the web interface served by `w3panel serve`; "site account" the Linux account dedicated to a site; "administrator" (`ROLE_ADMIN`), "site manager" (`ROLE_SITE_MANAGER`) and "customer" (`ROLE_USER`) the roles of the panel accounts (details in [Security](security/security.md)).
- G-… numbers refer to decisions.md, L… numbers to [limits-and-findings.md](development/limits-and-findings.md).
- The French files, in `docs/fr/`, carry the `doc_` prefix; this English translation, in `docs/en/`, has the same content under English file names. Every change is made in both languages.
