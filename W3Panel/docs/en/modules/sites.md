# Sites: creation, operation and deletion

**English** · [Français](../../fr/modules/doc_sites.md)

This document describes the packages that create, modify, suspend and delete hosted sites, along with the
resources that serve as their templates (`resources/vhost-templates`, `resources/page-cache`, `resources/etc/skel`,
`resources/etc/php/pool.conf`) and the sites' systemd units (`packaging/systemd`). Site certificates are
described in [certificates.md](certificates.md), the web application firewall and protections in
[site-security.md](site-security.md), SQL databases in [sql-databases.md](sql-databases.md), and root
operations (`w3panel-root`, `internal/rootop`, `internal/system`) in
[root-system.md](root-system.md).

To read alongside this one: [flows.md](../architecture/flows.md) (creation of a site step by step).

Contents:

1. [Overview](#1-overview)
2. [Packages](#2-packages)
3. [Site systemd units](#3-site-systemd-units)
4. [Discrepancies found and known limits](#4-discrepancies-found-and-known-limits)

## 1. Overview

### 1.1 Site types

The type is the `site.type` column (constants `site.TypePHP`… in `internal/site/site.go`).

| Type | Value | Vhost template | What runs for the site | Settings in the database |
|---|---|---|---|---|
| PHP | `php` | user's choice ("Application": `Generic`, `WordPress`, `Laravel`, `Symfony`…) | the site's own PHP-FPM | `php_settings` |
| Static | `static` | `Static` | nothing (nginx alone) | — |
| Node.js | `nodejs` | `Nodejs` | the customer's application (started by the customer) behind a systemd gate | `nodejs_settings` |
| Python | `python` | `Python` | same | `python_settings` |
| Reverse proxy | `reverse-proxy` | `ReverseProxy` | nothing; nginx relays to `site.reverse_proxy_url` | `reverse_proxy_url` column |

A WordPress site is a PHP site created with the `WordPress` template, plus an SQL database and the installation
of WordPress by WP-CLI (`sitecreate.CreateWordPress`).

### 1.2 A site on disk

Example: domain `exemple.fr`, account `exemplefr`, PHP 8.3. `<key>` is the name of the site's files (§1.3).

| Item | Location | Owner, mode | Written by |
|---|---|---|---|
| Linux account and group of the same name | `/etc/passwd`, `/etc/group`; member of `w3panel-sites` and `w3panel-site-owners`; shell `/bin/bash`, password `!`, GECOS `umask=027` | — | `w3panel-root account add-site` (`useradd -m -k <skeleton> -U -G …`, `internal/rootop/account.go`) |
| Site folder | `/home/exemplefr/` copied from `resources/etc/skel/site-user`: `htdocs/`, `logs/php/error.log`, `tmp/`, `backups/databases/`, `.ssh/authorized_keys`, `.ssh/config`, `.bashrc`, `.profile` | site account; files 640, folders 750, `.ssh` 700 and its files 600 | `useradd`, then `chmod` under the account (`sitecreate.resetPermissions`) |
| Web root | `/home/exemplefr/htdocs/exemple.fr[/<template folder>]` (`site.root_directory`, relative to `htdocs`) | 750 | `install -d` under the account |
| nginx logs | `/var/log/w3panel/nginx/exemplefr/` (`system.SiteNginxLogDir`), link `~/logs/nginx` | root:exemplefr 0750 | `w3panel-root` |
| Log rotation | `/etc/logrotate.d/exemplefr` (template `resources/etc/logrotate/template`, `{{user}}`, `{{group}}`) | root 0644 | `w3panel-root file write` |
| Certificate | `/etc/nginx/ssl-certificates/<key>.key` and `.crt` | root, 0600 and 0644 | see [certificates.md](certificates.md) |
| nginx vhost | `/etc/nginx/sites-enabled/<key>.conf` | root:wpanel 0640 (mode set by the rule in `internal/rootop/file.go`) | `siteops.Ops.ApplyVhost` |
| PHP-FPM pool | `/etc/w3panel/php-fpm/8.3/<FPM key>.conf` | root:wpanel 0640 | `siteops.Ops.CreatePool` |
| PHP-FPM main file | `/etc/w3panel/php-fpm-main/8.3-<FPM key>.conf` | root 0644 | `w3panel-root unit write` (`phpfpm.MainConf`) |
| PHP-FPM unit | `/etc/systemd/system/w3panel-php-fpm@8.3-<FPM key>.service` | root 0644 | `w3panel-root unit write` (`rootop.PHPFPMSiteUnit`) |
| PHP-FPM socket | `/run/php/w3panel-exemplefr-8.3.sock` (`phpfpm.SocketPath`) | `www-data`, 0660 | PHP-FPM |
| Application gate | `/run/w3panel-app/exemplefr.sock`; application socket `/home/exemplefr/run/app.sock`; port-mode port in `/etc/w3panel/app-ports/exemplefr` | root:www-data 0660 | systemd (§3) |
| Site Redis (optional) | `/etc/w3panel/redis/exemplefr.conf`, socket `/run/w3panel-redis/exemplefr/redis.sock` | — | `siteredis` |
| Page cache (optional) | `~/.wpanel-cache/controller.php` and `settings.json`; zone `/var/cache/nginx/w3panel/<key>/`; `/etc/nginx/conf.d/w3panel-cache.conf` | site account 750/640; `www-data` 700; root 600 | `pagecache` |
| Cron jobs | `/etc/cron.d/exemplefr` | root:wpanel 0640 | `cronjobs` |
| Account SSH keys | `/etc/ssh/w3panel-keys/exemplefr` (`siteusers.SiteKeysFile`) | root | `siteusers` |
| Site lock | `/var/lib/w3panel/site-locks/exemplefr.lock` | folder root:wpanel 0770 | `sitelock` |

The site does not depend on the panel to serve: nginx, the PHP-FPM unit and the gates are site-specific units in
`/etc/systemd/system`, which only start programs from the distribution (except the port-mode gate, L365). The
exchanges between processes are in [flows.md](../architecture/flows.md#communication-flows).

### 1.3 File names: `FileKey` and `FPMKey`

`site.Site.FileKey()` names the vhost, the certificate, the basic auth, the web application firewall files and
the cache zone; `site.Site.FPMKey()` names the pool, the main file and the PHP-FPM unit. Each one is the site's
**account** if the corresponding flag is true (`site.names_by_account`, `site.fpm_by_account`, migration 39),
otherwise the **primary domain**. An account never contains a dot and a domain always does: the two forms cannot
be confused.

- Every site created by `sitecreate.Create` starts with both flags set to 1.
- `wpanelctl site:names:migrate` (run by `packaging/w3panel-setup` at each update) switches `FileKey` to the
  account (`sitenames.Migrator`).
- `FPMKey` switches to the account at the next PHP version change (`siteops.Ops.UpdatePHPSettings`) or at a
  change of primary domain (`siteops.Ops.MakePrimary`, which calls `fpmToAccount`).

### 1.4 Data in the database

Panel database `db.sq3` (full model: [data-model.md](../data/data-model.md)).

| Table | Contents | Writing package |
|---|---|---|
| `site` | type, primary domain, account (`user`), root, **partially rendered** vhost template (`vhost_template`), chosen template (`application`), flags `names_by_account`, `fpm_by_account`, `varnish_cache` (page cache present), `allow_traffic_from_cloudflare_only`, `reverse_proxy_url`, `certificate_id`, `suspended_at`, `suspended_by` | `sitecreate`, `siteops` |
| `php_settings`, `nodejs_settings`, `python_settings` | type settings (version, PHP limits, port, `app_socket`, `nodejs_version` of a PHP site) | `sitecreate`, `siteops` |
| `certificate` | site certificates (key included, encrypted) | `sitecreate`, `certs` |
| `user_sites` | assignment of panel accounts (Customer role) to sites | panel |
| `w3panel_site_domain` | associated domains (`name`, redirect) | `siteops` (via `sitedomain`) |
| `w3panel_site_limits` | site-specific limits (memory, CPU, tasks, disk) | `siteops` |
| `w3panel_site_login`, `w3panel_site_access`, `w3panel_ftp_account` | account login, SSH/SFTP/FTP access, additional FTPS accounts | `siteusers` |
| `cron_job` | cron jobs | `cronjobs` |
| `w3panel_site_action` | custom actions | `siteaction` |
| `w3panel_site_page_cache` | page cache settings, purge token | `pagecache` |
| `w3panel_site_redis`, `w3panel_site_redis_limit` | Redis enabled, site-specific limit | `siteredis` |
| `vhost_template` | vhost templates (system and custom) | `vhosttpl` |
| `config` | global settings: `site_limits_default_*`, `php_versions_disabled`, `page_cache_default_size_mib`, `redis_default_max_memory_mb`, `web_access_exec_repaired`, `host_rebuild_journal`, default access of sites | various |

Rows linked to a site go with it (`ON DELETE CASCADE`, checked by `TestSiteTablesCascade`).

### 1.5 Common principles

- **System first, database second.** Each operation changes the server, then writes to the database only if
  everything succeeded; if the database write fails, the previous system state is restored (`siteops.Ops.Suspend`,
  `UpdateVhostTemplate`, `applyAliases`, `pagecache.Service.switchTo`).
- **Checked vhost.** `siteops.Ops.ApplyVhost` writes the vhost, runs `nginx -t`, reloads nginx; on failure, the
  old file is put back (or the new one removed) and nginx is reloaded again if it had been.
- **Rollback outside the request context.** Rollbacks go through `system.UndoContext`: a cancelled request or a
  panel shutdown still undoes what was done (limit L370).
- **Three locks.**

  | Lock | File | Scope | Wait |
  |---|---|---|---|
  | Site creations | `<db.sq3 folder>/site-create.lock` (`sitecreate.LockFileName`) | one creation at a time, across panel, API and CLI | 15 min (`CreateLockWait`) |
  | nginx configuration | `system.NginxLockFile` (`system.LockNginx`) | one "write, `nginx -t`, reload" sequence at a time | `system.NginxLockWait` |
  | Site | `/var/lib/w3panel/site-locks/<account>.lock` (`sitelock`) | one long operation per site | 5 s (`sitelock.Wait`), then `sitelock.ErrBusy` |

- **Execution.** Every command goes through `system.Runner` (`internal/system`): as root through `w3panel-root`,
  or under the site account through `sudo -u` (`As` field of `system.Cmd`). No package in this document starts a
  shell with constructed text: the scripts are fixed and values are passed as arguments (`siteops.NvmScript`,
  `webaccess/apply.sh`).

### 1.6 Life cycle

```text
creation (sitecreate.Create) ──► in service ──► changes (siteops, pagecache, siteusers, cronjobs…)
                                     │  ▲
                        Suspend      ▼  │  Reactivate
                                  suspended (vhost 503)
                                     │
                                     ▼
                       deletion (siteops.Ops.DeleteSite)
```

**Creation** (`sitecreate.Creator.Create`, command-by-command detail in
[docs/en/architecture/flows.md](../architecture/flows.md)). Under the creations lock, the request is validated
again (`ErrTaken` if the domain or the account has just been taken), then each step pushes its rollback
(`undoStack`):

1. account (`w3panel-root account add-site`); user slice limits (`Ops.ApplyUserLimits`) and default disk
   threshold if there is one (`Ops.ApplyDiskQuota`);
2. nginx log folder and files, link `~/logs/nginx`;
3. web root, `/etc/logrotate.d/<account>`;
4. depending on the type: `index.php` or `index.html` (640); nvm copied into `~/.nvm` then `nvm install`
   (Node.js); `~/.python_version` (Python); application gate (`Ops.EnableAppProxy` in socket mode,
   `Ops.EnableAppGate` in port mode);
5. self-signed certificate (RSA 4096, 365 days, `Creator.selfSigned`) under `/etc/nginx/ssl-certificates/<account>.*`;
6. PHP site: PHP-FPM pool, unit and service (`Ops.CreatePool`); if the template has cache settings
   (`varnishCacheSettings`), page cache controller and `settings.json` written, cache disabled;
7. vhost rendered, `nginx -t`, reload (`Ops.ApplyVhost`);
8. modes 640/750 under the account, nginx ACLs (`webaccess.Service.Apply`);
9. SSH/SFTP login of the account according to the default access (`siteusers.Service.ApplyShell`, `OpenLogin`);
10. a single transaction: `site`, `php_settings` / `nodejs_settings` / `python_settings`,
    `w3panel_site_page_cache`, `certificate`, account login (`Creator.persist`, which redoes the name check
    through `sitedomain.CheckAll` within the transaction).

If a step fails, the rollback undoes everything in reverse order and the error is returned (joined with the
rollback error if that fails too). After the record is saved, three steps are done "best effort" and do not fail
the creation (just a log line): rewrite of the FTPS accounts (`SyncFTPUsers`), web application firewall according
to the new-site mode (`applyDefaultWAF`), login attempt limit for a WordPress site (`applyDefaultLoginLimit`).

**Changes.** Each setting goes through a method that takes the site lock and rereads the site (`site.Repo.Lock`),
applies the change to the system, then saves: `siteops.Ops.UpdatePHPSettings`, `UpdateRootDirectory`, `UpdateVhostTemplate`,
`UpdateReverseProxyURL`, `UpdateNodejs`, `UpdatePython`, `UpdatePHPNodejs`,
`AddAlias`/`UpdateAlias`/`DeleteAlias`/`MakePrimary`, `SetSiteLimits`; `pagecache.Service.Save`;
`siteredis.Service.Enable`/`Disable`; `cronjobs.Service.Add`; `waf.Service.Apply`; the `sitesecurity` protections;
import, reinstallation and deletion of a certificate… A site held for more than 5 s by another operation:
`sitelock.ErrBusy`, nothing is changed. Synchronizations of all sites (`php:pools:sync`, application gates, reverse
proxies, default limits) take the lock site by site. Every vhost rewrite rereads the full state of the
site from the database (`Ops.VhostSite`): associated domains, basic auth, blocked robots and addresses, web
application firewall, login limit, cache, MCP access through the domain of the site, suspension.

**Suspension** (`siteops.Ops.Suspend`, `Reactivate`). The vhost is
rewritten with `vhost.SuspendedBlock` at the start of each `server` block (`return 503`, page
`/usr/share/w3panel/suspended/index.html`, ACME challenge let through, and `/mcp` if the MCP access through
the domain of the site is enabled); the saved template is not modified. The page is also shown on a site protected by
HTTP authentication: it is lifted for the page alone (G-505).
`suspended_at` and `suspended_by` are written afterwards; the state of the site's uptime probe
(`w3panel_site_uptime`) is cleared.

**Deletion** (`siteops.Ops.DeleteSite`). Capped at 15 min (`DeleteTimeout`), detached from the request
(`context.WithoutCancel`), under the site lock. Each step can be replayed: a new attempt finishes an interrupted
deletion. The SQL databases are dropped before the Linux account: this is the only step that depends on an external
service, so an unreachable SQL server stops the deletion while the account still exists. Order:

1. FTPS accounts revoked (database, ProFTPD file, sessions);
2. PHP-FPM pools and units of every version in which the site has one, under both its names (account and domain);
   pool left in the old location `/etc/php/<v>/fpm/pool.d` removed;
3. vhost removed and nginx reloaded (under the nginx lock); certificates and basic auth; web application firewall
   files then `w3panel-nginx-modules sync`;
4. FTP, SSH and SFTP accounts predating the single account; site Redis (`siteredis.Service.Teardown`); SQLite
   Adminer (`sitesqlite.Stop`); application gates (`Ops.DisableAppProxy`);
5. user slice limits and disk threshold reset to zero;
6. SQL databases (function provided by the caller), then account processes killed, `/etc/cron.d/<account>`,
   crontab, `userdel -r`, group, key file, `/etc/logrotate.d/<account>`, nginx log folder;
7. transaction: remote backup exclusions (`backupexcludes.ForgetSite`) and `DELETE FROM site`;
8. `Ops.OnDelete` hooks (ACME-DNS accounts, page cache zones): a failure returns `*siteops.CleanupError`,
   shown as a warning, the site being deleted.

Replay after a failure that happened after `userdel` (group, files, transaction, deadline): the account no longer
exists, and `w3panel-root` then refuses the removals named after that account (vhost, certificate, basic auth, web
application firewall, disk threshold), all done on the first pass. `DeleteSite` reads `/etc/passwd` at the start
(`Ops.accountGone`); if the account is absent from it, a refusal by `w3panel-root` (code 2, nothing was launched) is
taken as "already done" and logged (`replayRunner`). Any other error stops the deletion. While the account exists,
nothing is skipped. Test: `TestContractDeleteSiteReplayAfterUserdel` (`internal/rootop/contract_delete_test.go`),
which runs `DeleteSite` against the real rules of `w3panel-root`.

Account removed by hand before the deletion: the vhost named after it is still there, whereas the deletion always
removes it before the account. `DeleteSite` then stops before any step and returns `*VhostLeftError`, which names the
file to remove as root. Otherwise the site would be deleted with this vhost left behind, and `nginx -t` would fail for
every site. Test: `TestDeleteSiteStopsWhenVhostLeftWithoutAccount`. Limit: L396.

**Rebuild after loss of the server**: `hostrebuild` and `sitecreate.Creator.RebuildSite` (§2.22).

### 1.7 Entry points

| Operation | Panel | REST API | `wpanelctl` |
|---|---|---|---|
| Creation | `GET /site/new` (choice in two tabs: **Sites** and, with `?tab=applications`, **Applications**: WordPress and the external modules), `GET/POST /site/new/{php,static,nodejs,python,reverse-proxy}`, `/site/new/wordpress` (`internal/panel/newsite.go`, `wordpress.go`; refused to the Customer role) | `POST /api/v1/sites` (job, `internal/api/routes/sites.go`) | `site:add:php`, `site:add:static`, `site:add:nodejs`, `site:add:python`, `site:add:reverse-proxy` |
| Deletion | `internal/panel/sitesettings.go` | `DELETE /api/v1/sites/{site}` (job) | `site:delete` |
| Suspension | `internal/panel/sitesuspend.go` (administrator) | `POST /api/v1/sites/{site}/suspend`, `/reactivate` | `site:suspend`, `site:reactivate` |
| Associated domains | `internal/panel/sitedomains.go` | `/api/v1/sites/{site}/domains` | `site:domain:list|add|update|delete|primary` |
| PHP, vhost | `sitesettings.go`, `sitepages.go` | `GET`/`PATCH /api/v1/sites/{site}/php`, `GET`/`PUT /api/v1/sites/{site}/vhost` (`internal/api/routes/php.go`, `vhosts.go`) | — |
| Vhost templates | — (no page; a site's vhost editor is in `sitepages.go`) | `/api/v1/host/vhost-templates[/{name}]` | `vhost-templates:list|import`, `vhost-template:add|view|delete` |
| Limits | Settings > Resources (`/admin/settings/resources`, `adminresources.go`) | — | `site:limits` |

All three entry points call the same code: `services.Build` (`internal/services/services.go`) assembles
`siteops.Ops` and `sitecreate.Creator` for the API and the CLI; the panel assembles them in
`internal/panel/newsite.go` and `sitesettings.go`. The API routes and the commands are detailed in
[rest-api.md](../api/rest-api.md) and [cli.md](../api/cli.md).

### 1.8 Background jobs and updates

Jobs in `packaging/cron/w3panel` that concern sites (all under `wpanel`):

| Time | Command | Package |
|---|---|---|
| 04:25 | `wpanelctl site:web-access:apply` | `webaccess.Service.ApplyAll` |
| 04:35 | `wpanelctl ftps:users:sync` | `siteusers` |
| 04:40 | `wpanelctl cron:files:sync` | `cronjobs.Service.Sync` |
| 06:15 | `wpanelctl vhost-templates:import --delay=true` | `vhosttpl.Import` |
| 07:05 | `wpanelctl tasks:check` (inventory of leftovers) | `leftovers.Scan` |

`packaging/w3panel-setup` runs at each update, among others: `site:names:migrate`, `php:pools:sync`,
`site:app:socket:sync`, `site:reverse-proxy:sync`, `site:redis:sync`, `cache:zones:sync`,
`cache:controllers:update`, `cron:files:sync`, `config:permissions:apply`, `site:web-access:apply`.

## 2. Packages

### 2.1 `internal/site`: reading sites

**Role.** Read-only access to the `site` table and the attached tables, access control, lock on an existing site.
Writes are done by the other packages.

**Types and functions.**

| Item | Description |
|---|---|
| `Site` | row of `site`; methods `FileKey()`, `FPMKey()` (§1.3) |
| `Repo{DB}` | `ByDomain`, `ByID`, `ByName` (primary domain **or** associated domain: designates a site by an old name after "Make primary"), `Summaries(u)`, `Certificates`, `CronJobs`, `FtpUsers`/`SshUsers`/`SftpUsers` (accounts predating the single account), `Databases`, `PHPSettingsOf`, `NodejsSettingsOf`, `PythonSettingsOf`, `PHPVersionOf`, `CreatedAt`, `HasClient` |
| `Repo.CanAccess(u, s)` | administrator and site manager (`account.User.SeesAllSites`): all sites; Customer: those in `user_sites` |
| `Repo.Lock(ctx, s)` | takes `sitelock.LockCtx` on the account, then reloads `*s` from the database (`sitelock.ErrGone` if the site no longer exists); returns a context that carries the lock; nested call: lock not taken again, `*s` left as is |
| `Certificate.Domains()` | DNS names and IP addresses of the PEM certificate |
| `AppSettings{Version, Port, Socket}` | Node.js or Python settings |
| `AppRunDir`, `AppSocketPath`, `AppProxySocketPath`, `AppProxyUnit`, `AppProxyServiceUnit`, `AppPortProxyUnit`, `AppPortFile` | paths and units of an application (§2.19, §3) |
| `PHPVersions(dir)`, `PythonVersions(dir)`, `NodejsVersions` | versions present on the machine (`versions.go`) |

**Errors.** A missing site returns `nil, nil`, never an error.

### 2.2 `internal/sitecreate`: creation and rebuild

**Role.** Validation and creation of sites of all types, WordPress creation, rebuild of a site on a fresh
machine.

**`Creator` type.**

| Field | Role |
|---|---|
| `Ops *siteops.Ops` | system and database operations |
| `ResourcesDir` | `app.resources_dir` (skeletons, logrotate template, redirect blocks `nginx/vhost_template/redirect` and `redirect-http3`, cache controllers) |
| `BinDir` | `/usr/bin` (Python interpreters offered) |
| `HTTP3` | `app.http3`: `redirect-http3` redirect block |
| `KeyBits` | RSA key size of the initial certificate (4096 by default) |
| `LookupUser`, `SystemFileDirs` | replaceable in tests |
| `LockFile` | creations lock; empty: no lock and no revalidation |

**Validation (`Creator.Validate`).** Returns `Violations` (messages per form field):

- domain: lowercase, `^(?:[-a-z0-9]+\.)+[a-z]{2,14}$`, at most 128 characters, registrable domain known to
  `psl`, then no conflict for the domain and its redirected form (`sitedomain.CheckAll(sitedomain.Implicit(…))`);
  a Unicode name must be entered in punycode (L35);
- account: `^[a-z][-a-z0-9_]+$`, 6 to 12 characters (`MinAccountName`, `MaxAccountName`), no reserved name
  (`reservedSiteUsers`, `rootop.PrivilegedName`, or a file already present in `/etc/cron.d` or
  `/etc/logrotate.d`: `MsgReserved`), no existing Linux account, site or SQL user with the same name;
- PHP: template among `Applications` (except `AnyTemplate`, used by `wpanelctl site:add:php`), version among
  `phpversions.Offered` (except `TemplatePHPVersion`, WordPress case, L180);
- Node.js/Python: offered version; in port mode, port from 1024 to 65535, free (`Ops.ValidateAppPort`);
- reverse proxy: `siteops.ValidateReverseProxyURL`;
- login: `siteusers.Service.ValidateLogin` according to the default access.

`AppListen(listen, portGiven)` chooses the listening mode: empty → socket, unless a port is given.

**Creation.** `Creator.Create(ctx, *Request) (int64, error)` (§1.6). `Request` carries the type, the domain, the
account, the template, the versions, the port or the socket, the proxy URL, `RootIsDomain` (root without the
template folder) and `Login` (keys and passwords). The text saved in `site.vhost_template` is the template with only
`{{server_name}}`, `{{redirect_server_name}}` and `{{redirect_domain}}` rendered (`vhost.RenderNames`). For a bare
or `www.` domain, the redirect block is placed before the template.

**WordPress (`wordpress.go`).** `CreateWordPress` calls `Create`, takes the site lock, then `installWordPress`:
SQL database and user (`Databases.UniqueNames`, 20-character password), download of
`https://wordpress.org/latest.tar.gz` under the account, `wp config create` (password through standard input),
`wp core install` or `multisite-install`, `wpDefaults` constants (including `FS_CHMOD_FILE`/`FS_CHMOD_DIR` at
640/750 and `WP_DEBUG_LOG` to `~/logs/php/wordpress-debug.log`), modes 640/750, `wp-config.php` at 600, nginx ACLs.
A failure after creation deletes the whole site, databases included (`Ops.DeleteSite`). `Credentials` is shown only
once.

**Rebuild (`rebuild.go`).** `RebuildSite(ctx, s, resume)` redoes the system part from the database, without
rollback: account (unless resuming), limits, logs, root, logrotate, certificate from the database
(`Ops.WriteCertificateFiles`), pool and page cache or application gate, vhost, permissions, ACLs, login. The site
switches directly to the account names. Errors: `ErrAccountExists` (account present without resume),
`ErrAccountMissing` (resume without account); otherwise the error names the step ("vhost : …"). A certificate key that
`app_secret` can no longer decrypt stops the "certificat" step: import a certificate for the site, then run it again.

**Exported errors.** `ErrTaken`, `ErrTemplateNotFound`, `ErrAccountExists`, `ErrAccountMissing`;
`MsgReserved`.

**Dependencies.** `siteops`, `sitedomain`, `psl`, `phpfpm`, `phpversions`, `vhost`, `pagecache`, `webaccess`,
`siteusers`, `waf`, `sitesecurity`, `databases`, `system`, `rootop`.

### 2.3 `internal/siteops`: system operations on sites

**Role.** All operations that modify an existing site, writing of vhosts and pools, deletion.

**`Ops` type.**

| Field | Role |
|---|---|
| `DB`, `Run`, `Now` | database, command runner, clock |
| `VhostDir` | `/etc/nginx/sites-enabled` |
| `PHPRoot` | `/etc/php` |
| `FPMDir` | pool folder (`phpfpm.SiteDir` if empty) |
| `OnDelete []DeleteHook` | module cleanups after a deletion |
| `PortInUse`, `Resolvers`, `GroupFile` | replaceable in tests |

**Files and functions.**

| File | Functions | Role |
|---|---|---|
| `siteops.go` | `VhostSite`, `ApplyVhost`, `RenameVhost`, `CreatePool`, `RemovePool`, `PoolPath`, `WriteCertificateFiles`, `PHPFPMUnit` | rendering data, checked application of the vhost, PHP-FPM pool and service |
| `settings.go` | `NormalizeRootDirectory`, `UpdateRootDirectory`, `UpdatePHPSettings`, `UpdateVhostTemplate`, `ValidAdditionalConfiguration`, lists `MemoryLimitChoices`, `DurationChoices`, `InputVarsChoices`, `SizeChoices` | site settings |
| `more.go` | `ValidateReverseProxyURL`, `ValidateReverseProxyURLForClient`, `UpdateReverseProxyURL`, `ValidateAppPort`, `PortInUse`, `UpdateNodejs`, `UpdatePython`, `NvmScript` | reverse proxy and applications |
| `phpnodejs.go` | `UpdatePHPNodejs`, `PHPNvmScript` | Node.js installed by nvm for the tools of a PHP site |
| `appsocket.go` | `AppUpstream`, `EnableAppGate`, `EnableAppProxy`, `DisableAppProxy`, `EnsureAppRunDir`, `SyncAppSockets` | application gates |
| `domains.go` | `Aliases`, `AddAlias`, `UpdateAlias`, `DeleteAlias`, `MakePrimary`, `RedirectedForm`, `WildcardsAllowed` | associated domains |
| `suspend.go` | `Suspend`, `Reactivate` | suspension |
| `delete.go` | `DeleteSite`, `DeleteHook`, `CleanupError` | deletion |
| `limits.go` | `DefaultLimits`, `SiteLimits`, `SetSiteLimits`, `ResetSiteLimits`, `SetDefaultLimits`, `SiteLimitsList`, `ApplyUserLimits`, `ClearUserLimits`, `ApplyDiskQuota`, `ApplyDiskQuotas` | per-site resources |
| `poolsync.go` | `SyncPools` | `php:pools:sync`: each pool reset to the template, under the lock of its site; orphan pools reported; busy site: pool left as is and error at the end |
| `resolvers.go` | `ParseResolvers`, `NameServers`, `SyncReverseProxies` | DNS servers for a reverse proxy to a host name |
| `permissions.go` | `ResetPermissions`, `ValidMode`, `Within` | `system:permissions:reset` (CLI) and the `reset-permissions` action of `POST /sites/{site}/actions` (API), under the site lock; missing mode: rule of the site creation (`system.SiteModes`, executables kept); `.ssh` and `.gnupg` keep their modes |
| `configmodes.go` | `ApplyConfigModes` | `config:permissions:apply`: vhosts, pools and cron jobs reset to 0640 root:wpanel |

**Vhost.** `ApplyVhost` renders the template (`vhost.Render`) then refuses before any write:
`ErrWAFNeedsSettings` (firewall active but `{{settings}}` missing), `ErrLoginLimitNeedsSettings` (same for the
login limit), `ErrMCPNeedsSettings` (same for the MCP access through the domain of the
site), `ErrAppNeedsSocket` (application that does not target `{{app_socket}}`). It takes the nginx lock,
writes through `w3panel-root file write`, runs `nginx -t` then `systemctl reload nginx`.
`UpdateVhostTemplate` refuses a template that is empty, larger than 256 KiB (`MaxVhostTemplate`) or contains
`disable_symlinks` (`ErrVhostRejected`); a refusal from `nginx -t` or `w3panel-root` becomes `ErrInvalidVhost`
with the nginx message; `ErrMCPLocation` is added when the vhost already has its own `location = /mcp` rule.

**PHP-FPM.** `CreatePool` renders the pool (`phpfpm.Build`, number of processes computed by `phpfpm.MaxChildrenFor`
from the site's memory), writes it, then `w3panel-root unit write`, `service enable-now`, `service reload`
(which runs `php-fpm -t` before the signal) and `service limits` (`MemoryMax`, `CPUQuota`, `TasksMax`). If the
reload fails, the old pool is put back (`pool refusé, ancien pool remis`).

**PHP version change** (`UpdatePHPSettings`). The new pool (under the account name) and the old one run together,
on two sockets; the vhost switches to the new socket; the database is written at once, in one transaction
(`site.fpm_by_account` and `php_settings`); the old pool is removed afterwards. As soon as the vhost is applied, the
rest runs under `system.UndoContext`: it completes even if the request is cancelled (browser closed while the old
pool is being removed). An old pool that was not removed returns `*OldPoolNotRemovedError` (warning:
`OnlyOldPoolLeft(err)` is true, the settings are saved). If creating the new pool fails or is cut, or
if the vhost fails, the new pool is removed; if the database fails, the previous vhost is put back, then the new pool
is removed.

**Additional PHP configuration.** `NormalizeAdditionalConfiguration` (empty lines removed, `"` → `'`, final `;`)
then `ValidAdditionalConfiguration`: one `key=value;` directive per line, with no backslash, brace, `;` or `$` in
the value; `open_basedir`, `upload_tmp_dir`, `sys_temp_dir`, `user_ini.filename`, `disable_functions`,
`disable_classes` refused (`ErrAdditionalConfiguration`). These lines go into `fastcgi_param PHP_VALUE` of the
vhost.

**Reverse proxy.** `ValidateReverseProxyURL`: `http(s)://host[:port][/path]` with no space, `;` or brace; refuses
link-local addresses (169.254.0.0/16, fe80::/10), multicast, unspecified, and ports 80, 443, 8080, 6081, 8443, 8444
on the loopback address. For a Customer (`ValidateReverseProxyURLForClient`), any private or loopback address,
`localhost` and any host name are refused.

A reverse proxy configured in its Routing, Load Balancing or Cache tabs ([reverse-proxy.md](reverse-proxy.md)) has a generated vhost: under the lock of the site, `UpdateVhostTemplate` refuses it (`MsgVhostManaged`) and `UpdateReverseProxyURL` returns `ErrProxyManaged`. Its address is changed in Settings through `siteproxy.SetAddress`, as long as it has a single backend.

A reverse proxy has no files and no application of its own (G-478). Its pages are reduced to what is useful:

| Item | Rule | Code |
|---|---|---|
| File Manager tab | hidden | `hiddenSiteTabs`, `internal/panel/reverseproxy.go` |
| Databases tab | hidden, unless it has a database, a kept SQL user or a linked SQLite file | same |
| Cron Jobs tab | hidden, unless it has a job | same |
| SSH / FTP tab | hidden, unless it has a key, a password or an account | same |
| Redis card | hidden, unless Redis is enabled | `settingsForms`, `internal/panel/sitesettings.go` |
| Custom actions card | hidden, unless it has an action | same |
| logs | nginx only, in "Log files" and "Advanced logs" | `sitelogs.ServicesOf`, `logview.readers` |
| Antivirus section of the Protection tab (G-479) | hidden, unless it has a detection or an exclusion | `antivirusUnused`, `internal/panel/reverseproxy.go` |
| Git, Console and Staging modules | no tab for this type | `Tab.Types` |

Only the display changes. The pages still answer at their address, and their tab is then shown; the API and
`wpanelctl` refuse neither a database nor a cron job, as for a static site. The SSH / FTP page of a proxy without a
login opens from Settings > SSH / FTP (link on the domain). The scheduled scans of the antivirus still go through
the directory of the proxy: a detection brings the section back.

At creation, FTP is closed whatever the default access of new sites (`siteusers.NewSiteAccess`): the form has no
FTPS password, and the API refuses `ftpPassword` (422). SSH and SFTP are a single access (G-245) and follow the
default access; without a key or a password, nobody can connect. Existing proxies keep their access.

**Limits.** `Limits{MemoryMiB, CPUPercent, Tasks, DiskMiB}`. Default: 1024 MiB, 100 %, 200 tasks, unlimited disk
(`DefaultSiteLimits`), replaceable in Settings > Resources (keys `site_limits_default_memory_mb`,
`site_limits_default_cpu_percent`, `site_limits_default_tasks`, `site_limits_default_disk_mb`). Bounds: memory
128 MiB to 1 TiB, CPU 10 to 6400 %, tasks 32 to 100,000 (`ErrLimits`). The limits apply to the site's PHP-FPM
service **and** to the account's user slice (`w3panel-root account site-limits`), which covers SSH sessions and
cron jobs.

**Example.**

```sh
wpanelctl site:limits --domainName=www.exemple.fr --memory=2048 --cpu=200 --tasks=300
```

**Interactions.** `sitelock` (lock), `sitedomain` (names), `vhost`, `phpfpm`, `siteusers` (FTPS revocation on
deletion), `siteredis`, `sitesqlite`, `webaccess` (reapplied after a root change), `backupexcludes`, `system`.

### 2.4 `internal/sitelock`: site lock

**Role.** Lock shared by the panel, the API and `wpanelctl` for long operations on the same site (deletion,
restore, certificates, conversion to the single account, settings that rewrite the vhost or the PHP pool, limits,
permissions, cron jobs, databases, WordPress installation).

**How it works.** One `<account>.lock` file per site in `Dir` (`/var/lib/w3panel/site-locks`), opened read-only
with `O_NOFOLLOW`, locked by `flock(LOCK_EX|LOCK_NB)` every 50 ms until the deadline. Folder missing: no lock
(installation not yet updated, tests).

| Item | Description |
|---|---|
| `Lock(ctx, name, wait)` | takes the lock; `ErrBusy` at the deadline, `ctx.Err()` if the context ends |
| `LockCtx(ctx, name, wait)` | same, and returns a context that carries it: a nested call does not take it again |
| `Held(ctx, name)` | marks a new context as carrying a lock already held (job started in the background) |
| `Wait` | 5 s |
| `ErrBusy`, `ErrGone` | operation in progress; site deleted during the wait (returned by `site.Repo.Lock`) |

The accepted name is an account or a domain (`domainRe`); anything else returns an error.

### 2.5 `internal/sitedomain`: served names

**Role.** Single check of the names a site can serve (creation, associated domain, panel domain). Leaf package:
it reads the `custom_domain` key from `config` without importing `customdomain`.

**Rules.** A site serves its primary domain, its redirected form (`Implicit`: `www.<d>` for a bare domain, the
bare domain for `www.<d>`), and its aliases (`w3panel_site_domain`, `MaxAliases` = 10), `*.<base>` wildcards
included. A name belongs to only one site and never to the panel domain. A wildcard is refused if its base or a
name under it belongs to another site; an exact name is refused if another site's wildcard covers it.

**Change of primary domain.** The vhost keeps its original redirect block, so the other form (with or without `www`)
of the new domain is not in it. `MakePrimary` adds it as a redirected associated domain, unless the vhost already
serves it. It appears in the list, can be removed then added back, and does not count among the ten (`Count`).

| Item | Description |
|---|---|
| `Normalize`, `Valid(name, wildcard)`, `IsWildcard` | shape of the name (same pattern as creation; wildcard only if allowed) |
| `Check(ctx, q, name, Scope)`, `CheckAll` | `*Conflict{Name, Panel, SiteID, Site}` or `nil`; `Scope{SiteID, IgnorePanel, OwnForm}` (`OwnForm`: accept the other form of the site's primary domain) |
| `Count(domain, list)` | number of aliases counted in the limit, without the other form of the primary domain |
| `Aliases(ctx, q, siteID)` | `[]Alias{Name, Redirect}` |
| `Querier` | `*sql.DB`, `*store.DB` or `*sql.Tx`: the check is redone within the write transaction |

Wildcards are only allowed if ACME-DNS is active (`siteops.Ops.WildcardsAllowed`).

### 2.6 `internal/sitenames`: switching files to the account name

**Role.** Migration of a site from its domain name to its account name (`wpanelctl site:names:migrate`).

**How it works (`Migrator.Migrate`).** No effect if `names_by_account` is already 1. Replayable steps: copies under
the new name (certificate, basic auth, web application firewall; firewall audit log renamed), cache zone declared
under the new name next to the old one, vhost switch (`Ops.RenameVhost`: new file, old one removed, `nginx -t`,
reload, rollback included), `names_by_account = 1`, cache zones from the database, old files removed. PHP-FPM does
not switch here (§1.3).

| Item | Description |
|---|---|
| `Pending(ctx)` | sites still under the domain name |
| `Check(s)` | `*ManualVhostError` if the saved vhost hard-codes an old name: the site stays as it is |
| `PrimaryChanged(ctx, cache, s)` | after "Make primary": cache controller settings and purge token table rewritten |

### 2.7 `internal/vhost`: rendering nginx vhosts

**Role.** Pure function: template + `vhost.Site` → vhost text. No disk or database read. Rendering pinned by
420 vectors (`internal/vhost/testdata/vectors.json`).

**Algorithm (`Render`).** Compatibility fixes (`phpSocketCompat`: `127.0.0.1:{{php_fpm_port}}` → socket;
`serverNameCompat`: the saved `server_name <domain>;` line becomes the list of names when the site has aliases),
redirect block for redirected aliases appended at the end (`aliasRedirectBlock`), token replacement (each token
collected once, in order of appearance; those without a processor are removed), login limit preamble, then
`Suspend` if the site is suspended. No value is escaped: validation is done on input.

**Tokens.**

| Token | Types | Value |
|---|---|---|
| `{{root}}` | all | `root /home/<account>/htdocs/<root>;` |
| `{{server_name}}`, `{{redirect_server_name}}`, `{{redirect_domain}}` | all | primary domain then served aliases; redirected form; redirect target |
| `{{nginx_access_log}}`, `{{nginx_error_log}}` | all | logs under `/var/log/w3panel/nginx/<account>/` (`w3panel` format) |
| `{{ssl_certificate}}`, `{{ssl_certificate_key}}` | all | `/etc/nginx/ssl-certificates/<key>.crt|.key` |
| `{{settings}}` | all | basic auth, Cloudflare filter (`CloudflareOnlyRule`), blocked robots and addresses, login limit (`LoginLimitDirective`), web application firewall include (`WAFInclude`), MCP access through the domain of the site (`SiteMCPBlock`) |
| `{{php_fpm_socket}}`, `{{php_fpm_port}}` | PHP | pool socket; port (0 since the switch to sockets) |
| `{{php_settings}}` | PHP | `error_log`, PHP limits, `auto_prepend_file` of the cache controller if active, safe additional configuration (`SafeAdditionalConfiguration`) |
| `{{php_error_log}}` | PHP | `/home/<account>/logs/php/error.log` |
| `{{page_cache}}`, `{{page_cache_purge}}` | PHP | `fastcgi_cache` directives of the `CacheZoneName(<key>)` zone and local token-protected purge location; empty without an active cache |
| `{{varnish_proxy_pass}}` | PHP | old templates only (sites predating the nginx page cache) |
| `{{app_socket}}`, `{{app_port}}` | Node.js, Python | gate `/run/w3panel-app/<account>.sock`; port |
| `{{reverse_proxy_url}}` | reverse proxy | URL; for a host name with known DNS servers, `proxy_pass` switches to a form resolved on each request (`dynamicProxyPass`) |
| `{{proxy_access_log}}`, `{{proxy_resolver}}` | configured reverse proxy (generated vhost) | access log in the `w3panel_proxy` format; `resolver` directive of the known DNS servers, empty otherwise ([reverse-proxy.md](reverse-proxy.md)) |

**Other functions.** `RenderNames` (partial rendering saved at creation), `ServerNameToken`, `HasServerName`,
`ValidLoginPath`, `LoginLimitActive`, `LoginLimitZone`, `LockedPHPSetting`, `ValidPHPDirective`,
`ValidVarnishServer`, `CacheZoneName` (`w3site_<account>` or `w3cache_<domain>`), constants `SuspendedPage` and
`SuspendedBlock`.

### 2.8 `internal/vhosttpl` and `resources/vhost-templates`: vhost templates

**Role.** `vhost_template` table: import of the system templates, addition and deletion of custom templates.

**Format of a template file** (`Parse`): optional first line `#{json}` with `phpVersion`, `rootDirectory` and
`varnishCacheSettings` (initial page cache settings), then the template.

```text
#{"phpVersion":"8.4","rootDirectory":"public"}
server {
  listen 80;
  ...
```

**Shipped templates** (`resources/vhost-templates/<application>/<Name>`): `Codeigniter4`, `Drupal`, `Generic`,
`Jelix`, `Joomla`, `Laravel`, `Symfony`, `WordPress` (PHP); `Nodejs`, `Python`, `ReverseProxy`, `Static` (reserved
for their type, excluded from the "Application" choice by `sitecreate.ignoredTemplates`, except `Generic`, placed
first). `Generic` and `WordPress` carry page cache settings (`generic` and `wordpress` controllers).

| Function | Role |
|---|---|
| `Read(dir)`, `Import(ctx, db, dir, now)` | `vhost-templates:import`: replaces the system templates in one transaction; stops if a shipped template has the name of a custom template (`ErrCustomExists`) |
| `Add(ctx, db, name, content, now)` | `vhost-template:add`; `{{server_name}}` and `{{root}}` required (`RequiredPlaceholders`, `ErrInvalid`), `ErrExists` |
| `List`, `Get`, `Delete` | `vhost-templates:list`, `vhost-template:view`, `vhost-template:delete` |

Folder read: `app.vhost_templates_dir`, otherwise `<app.resources_dir>/vhost-templates` (`config.App.TemplatesDir`).
A site keeps the template **saved at its creation** (`site.vhost_template`): reimporting the templates does not
change existing sites; only the vhost editor modifies it.

### 2.9 `internal/phpfpm`: PHP-FPM pools

**Role.** Rendering of a site's pool from `resources/etc/php/pool.conf`, embedded in the binary
(`resources.PHPPool`) and shared with `w3panel-root`, which renders the pool again and compares it byte by byte
before writing it.

**Template.** Variables `{{name}}` (FPM key), `{{socket}}`, `{{web_user}}`, `{{user}}`, `{{group}}`,
`{{memory_limit}}`, `{{max_execution_time}}`, `{{max_input_time}}`, `{{max_input_vars}}`, `{{max_children}}`,
`{{request_terminate_timeout}}`. Notable fixed settings: `pm = ondemand`, `listen.backlog = 511`,
`listen.mode = 0660` for `www-data` only, `open_basedir` limited to the site's `htdocs`, `tmp`, `logs/php`,
`.wpanel-cache`, sessions in `~/tmp`.

| Item | Description |
|---|---|
| `Pool`, `Limits` | rendering data; `DefaultLimits` = 512M, 60 s, 60 s, 10,000 variables, 4 processes |
| `Build(Pool)` | rendered pool (without a final newline) |
| `MaxChildrenFor(memoryMiB, memoryLimit)` | `2 × site memory / memory_limit`, bounded from 4 to 80 (1024 MiB and 512M → 4) |
| `ParseLimits` | rereading of a written pool (check by `w3panel-root`) |
| `SocketPath(user, v)` | `/run/php/w3panel-<account>-<v>.sock` (the account rather than the domain: at most 107 bytes for a socket path) |
| `SiteDir`, `PoolDir`, `PoolFile`, `LegacyPoolFile` | `/etc/w3panel/php-fpm/<v>/<key>.conf`; old location `/etc/php/<v>/fpm/pool.d` |
| `Unit`, `Instance`, `MainDir`, `MainFile`, `MainConf`, `RunDir`, `Binary` | unit `w3panel-php-fpm@<v>-<key>.service`, `[global]` main file that includes the pool, `/usr/sbin/php-fpm<v>` |

`request_terminate_timeout` equals `max_execution_time` + 30 s (300 s if unlimited).

### 2.10 `internal/phpversions`: PHP versions and extensions

**Role.** Installed PHP-FPM versions, offered at creation, installed or removed from Settings > PHP; extensions per
version. The root work is done by `packaging/libexec/w3panel-php` in a transient unit.

| Item | Description |
|---|---|
| `Supported` | 8.5 to 7.0 and 5.6 |
| `Service.Versions`, `Start(action, version)`, `Status` | state, start of `install`/`remove` (refused: version used by a site, last one installed or offered, operation in progress → `ErrBusy`) |
| `Offered(ctx, db, phpRoot)`, `SetOffered` | versions offered at creation (`config.php_versions_disabled`); existing sites keep theirs (L180) |
| `ExtensionCatalog`, `StartExtension` (`catalog.go`) | catalog read without root (`apt-cache`, `dpkg-query`, `mods-available`); `ext-install`/`ext-remove` through `w3panel-php` |
| `ForbidExtension`, `AllowExtension`, `SetModuleDisabled` (`extensions.go`) | list `/etc/w3panel/php-forbidden-extensions` applied to PHP-FPM; `ProtectedExtensions` never disabled |

### 2.11 `internal/psl`: Public Suffix List

`Resolve(domain) (Result{Suffix, RegistrableDomain, Subdomain}, error)`. List embedded in the binary
(`public_suffix_list.dat`, `Version` = 2025-07-16), ICANN and private sections, implicit `*` rule. ASCII only
(L24). Used for the redirected form (`Subdomain` empty or `www`), the initial certificate and name validation.

### 2.12 `internal/webaccess`: nginx access through ACLs

**Role.** nginx (`www-data`) is a member of no site group and "others" have no rights; through POSIX ACLs it is
granted traversal of the site folder and read access to the web root, and nothing else. No state in the database:
a site is "by ACL" when nginx is not in its group (`/etc/group`).

**How it works.** Fixed embedded scripts (`apply.sh`, `remove.sh`, `repair-exec.sh`) run by `bash -c` under the
site account, values as arguments. `apply.sh` first tries an ACL on a test file (code 3: `CodeACLUnsupported`,
file system without ACLs, nothing is changed), then, for a strict site, caps the modes (files 640, folders 750,
owner execution kept in `~/.nvm`, `node_modules`, `bin`, `.bin`; `.ssh` and `.gnupg` at 700/600), sets the ACLs
(`setfacl -n`) and a default ACL. Items with another owner are counted (`foreign=N`) and left alone.

| Item | Description |
|---|---|
| `Service{DB, Run, HTTP, GroupFile, ProcDir, Log}` | dependencies |
| `Apply(ctx, s)` | sets (replayable) |
| `Reapply(ctx, s)` | sets only if the site is by ACL and its group exists |
| `Enable(ctx, s, dryRun)` | switch of an old site to the ACL model: set, nginx removed from the group (`w3panel-root account web-ungroup`), reload, check of the home page status code (`LocalStatus`, 127.0.0.1:443 with SNI), rollback if the code changes |
| `Disable(ctx, s)` | back to the group model |
| `ApplyAll(ctx)` | nightly pass over all sites by ACL |
| `Paths(ctx, s)` | web root and targets of the symbolic links internal to the site (at most 50, `MaxExtraPaths`) |
| `Strict(ctx, s)` | site with no earlier SSH/SFTP/FTP account in its group |
| `RepairExecOnce(ctx)` | one-time repair of the execute bits (key `web_access_exec_repaired`) |
| `ACLUnsupported(err)` | only error that makes a site be created in the group model (`sitecreate.Creator.webAccess`) |

Commands: `site:web-access:status|apply|acl|group`. Script timeout: 30 min (`Timeout`).

### 2.13 `internal/siteusers`: account login, SSH, SFTP, FTPS

**Role.** The site account is the site's only Linux account; it is the one that logs in over SSH or SFTP. FTPS
goes through virtual ProFTPD accounts attached to its UID.

| File | Contents |
|---|---|
| `sitelogin.go` | `SiteLogin`, `LoginInput` (keys, SSH/SFTP password, separate FTPS password), `ValidateLogin`, `OpenLogin`, `ApplyShell`, `ApplySiteLogin`, `RecordLogin` (table `w3panel_site_login`), `SaveSiteLogin`, `SaveFTPPassword`, `SyncFTPUsers` (file `/etc/proftpd/w3panel-ftp.passwd` rewritten from the database), `SyncSiteLogins`, `SiteKeysFile`, `FTPUserName` (`<account>.ftp`); bcrypt hashes, cost 12 |
| `access.go` | `Access{SSH, SFTP, FTP}`, default access of new sites (`DefaultSiteAccess`, `SaveDefaultSiteAccess`, `NewSiteAccess` by type), access of a site (`SiteAccess`, `SetAccess`, table `w3panel_site_access`), FTP modes `ftps`, `plain`, `off` |
| `ftpaccounts.go` | additional FTPS accounts `<account>.<name>` (`MaxFTPAccounts`), folder limited to the site, `RevokeSiteFTP` (called first by deletion) |
| `passwordlimit.go` | 5 password changes per minute and per site (`PasswordChecksPerMinute`), one bcrypt comparison at a time per process |
| `sshkeys.go`, `sshdpassword.go` | check of the keys entered; reading of `PasswordAuthentication` in the sshd configuration |
| `siteusers.go`, `legacy.go` | FTP, SSH and SFTP accounts predating the single account (read, update, deletion); conversion `ConvertSingleAccount` (`site:single-account:convert`), folder `w3panel-legacy/` |

A site with no row in `w3panel_site_login` keeps its account refused by sshd. Root operations go through
`w3panel-root account site-login|site-shell|site-password`, `proftpd users`, `sshd`: see
[root-system.md](root-system.md) and [security.md](../security/security.md).

### 2.14 `internal/cronjobs`: a site's cron jobs

**Role.** Jobs in `cron_job`, copied into `/etc/cron.d/<account>` (root:wpanel 0640: a site does not read
the commands of the others, which often carry a key; the customer sees their own in the panel).

**How it works.** `Service.Add`, `Update`, `Delete` validate (`Validate`: five schedule fields and command), then
`change`: under the site lock, database transaction, **then** rewrite of the file from the database after the
transaction is committed. If the write fails, the job stays saved and `ErrFileNotWritten` says so; `Sync` (nightly
pass `cron:files:sync`) brings each file back in line with the database, without touching an identical file.
Contents (`Content`):

```text
MAILTO=""
*/5 * * * * exemplefr /usr/bin/php8.3 /home/exemplefr/htdocs/exemple.fr/script.php
```

`Templates` offers the common schedules; `DefaultCommand` the example command (the site's PHP or
`/bin/bash …/script.sh`).

### 2.15 `internal/siteaction`: custom actions

**Role.** Buttons written by the administrator or the site manager (label, relative folder, commands), run by
everyone who has access to the site. Table `w3panel_site_action` (migration 41).

**How it works.** `Check` validates (label of 40 characters, relative folder without `..`, at most 4096 characters
and 50 lines, no control character); at most 20 actions per site. `Store.Claim` prevents two runs of the same
button; `Execute` sends a JSON `siteshell.Request` to `w3panel-root shell run` (run under the site account,
confined, 10 min at most); `Store.Finish` keeps the state (`running`, `success`, `failure`, computed
`interrupted`) and the output. Execution details: `internal/siteshell` in [root-system.md](root-system.md).

### 2.16 `internal/sitelogs`: a site's logs

`Files(ctx, run, user, service)` and `Read(ctx, run, user, service, name, lines)` list and read the logs **under
the site account** (`ls`, reading of the last lines; a compressed log that is too large once decompressed returns
`ErrTooLarge`). Services: `nginx` (`/var/log/w3panel/nginx/<account>`) and `php` (`/home/<account>/logs/php`).
Allowed line counts: `LineChoices` (10 to 10,000). `ParseAccess`, `ParseNginxError`, `ParsePHPFPM` split the
formats for display. Any other value returns `ErrInvalid`.

This package serves the "Log files" view of the Logs tab (`/site/{domainName}/logs`). The "Advanced logs" view
(`/site/{domainName}/logs/events`) goes through `internal/logview`: [logs.md](logs.md).

### 2.17 `internal/filemanager`: file manager

**Role.** Backend of the panel's and the API's file manager (Webix FileManager).

**Rules.** No operation as root: each command runs under the site account (`Jail{User, Home}`, `NewJail` refuses
`root`, `wpanel`, an empty or dubious name). `..` refused; every path is resolved by `realpath -e` under the
account and must stay under `/home/<account>` component by component (`IsWithin`). An operation on an entry
(deletion, rename, copy, archive) acts on the link itself; an operation on contents resolves it.

| Item | Description |
|---|---|
| `Manager{Run, MaxTransfer, Log, Scanner}` | `MaxTransfer`: 512 MiB by default (`DefaultMaxTransfer`); `Scanner`: antivirus for uploads |
| `Folders`, `Files`, `Dirs`, `Directories`, `Read`, `Write`, `Upload`, `MakeFile`, `MakeDir`, `Rename`, `Delete`, `Copy`, `Move`, `Permissions`, `ChmodEntry`, `Extract`, `Compress`, `Stat`, `List`, `Inspect` | operations |
| Bounds | 16 MiB in the editor, 1,000 search results, 100,000 files per archive, 500 folders per listing |
| `InfectedError` | upload refused by the antivirus, nothing is written |

### 2.18 `internal/siteredis`: a site's own Redis

**Role.** Instance `w3panel-redis@<account>` under the site account, with no TCP port and no persistence.

| Item | Description |
|---|---|
| `Unit`, `UnitFile`, `Socket`, `ConfFile` | `w3panel-redis@<account>`, `/run/w3panel-redis/<account>/redis.sock`, `/etc/w3panel/redis/<account>.conf` |
| `Service.Enable`, `Disable`, `Teardown` | activation (`MAXMEMORY` file, site-specific unit, `enable --now`), stop, removal on deletion |
| `DefaultLimit`, `SetDefaultLimit`, `Limit`, `SetSiteLimit` | default limit (`redis_default_max_memory_mb`, 64 MB) or site-specific limit, 16 to 1024 MB (`ErrMaxMemory`); set by the administrator only |
| `SyncUnits`, `StopShared` | `site:redis:sync`; stop of the distribution's shared Redis |

### 2.19 `internal/appproxy`: port-mode relay

**Role.** Relay started by `w3panel-app-port@<account>.service` (`/usr/bin/w3panel app-port-relay --port N`,
`cmd/w3panel/main.go`). It accepts nginx connections on the gate and forwards them to `127.0.0.1:<port>`,
**only** if the connection is accepted by a process of the site account: `ProcOwner` reads `/proc/net/tcp` and
`tcp6` (`ProcFiles`) and compares the UID. Otherwise the connection is closed (nginx returns 502). Exits after
5 min without a connection (`IdleExit`).

On the panel side, gates are managed by `siteops.Ops.EnableAppGate` (port mode: port file, then gate restarted)
and `EnableAppProxy` (socket mode); only one of the two is active (`Conflicts=` in the units).

### 2.20 `internal/pagecache` and `resources/page-cache`: nginx page cache

**Role.** nginx FastCGI cache for PHP sites whose template provides a controller (`Generic`, `WordPress`). Table
`w3panel_site_page_cache` (reference); copies: `~/.wpanel-cache/settings.json` and `controller.php` (written under
the site account), zones and tokens in `/etc/nginx/conf.d/w3panel-cache.conf` (written by
`w3panel-root cache zones`), directives in the vhost.

| Item | Description |
|---|---|
| `Settings{Controller, Enabled, Token, Lifetime, Excludes, ExcludedParams, SizeMiB}` | settings; default lifetime 604,800 s, at most 31,536,000 s |
| `FromTemplate(meta)`, `Insert` | initial settings taken from the template's `varnishCacheSettings` |
| `Service.Save(ctx, s, Input)` | `switchTo`: database, files, then zone **before** the vhost on activation, vhost **before** the zone on deactivation; everything restored on failure |
| `WriteFiles`, `SyncZones`, `Zones` | copies on disk and zones |
| `PurgeAll`, `PurgeURLs` | `w3panel-root cache purge` (no HTTP request); `ErrNoCache`, `ErrDisabled` |
| `DefaultSize`, `SetDefaultSize`, `ValidSize` | zone size (`page_cache_default_size_mib`, 256 MiB by default) |
| `UpdateControllers` | `cache:controllers:update` (at each update) |
| `SiteDeleted` | `OnDelete` hook: zone removed |

The PHP controller (`resources/page-cache/controller/{generic,wordpress}/controller.php`) is loaded by
`auto_prepend_file` when the cache is active. It decides what can be kept (`X-Accel-Expires` header) and purges the
whole site through `http://127.0.0.1/.wpanel-cache-purge/*` with the `X-Wpanel-Purge-Token` header, compared by
nginx with `$wpanel_purge_token`.

### 2.21 `internal/appversions` and `internal/appupgrade`: server applications

These packages do not concern a site but the server software that serves the sites (Settings > Applications tab).

- `appversions.Service.List` collects, without root, the tracked applications (`dpkg-query -W`,
  `apt-cache policy`): installed version, candidate, repositories; nothing in the database, the panel never runs
  `apt-get update` (`ListsRefresh`, warning beyond 48 h, `StaleAfter`).
- `Simulate` runs `apt-get -s` under `wpanel`; `Upgrade` simulates then passes to `w3panel-root apps start` the
  reference package and the fingerprint of the plan (`Fingerprint`, SHA-256); root redoes the simulation and refuses
  if the plan has changed or if a package would be added or removed.
- `appupgrade` holds what the panel and `w3panel-root` must see the same way: `Tracked` (nginx, ModSecurity, PHP,
  MariaDB, PostgreSQL, Redis, ProFTPD, UFW, rclone; `Upgradable` true for PHP, Redis, ProFTPD, UFW, rclone),
  `ParseSimulation`, `Fingerprint`, `Operation` (state written by root in `/var/lib/w3panel/apps/ops/<id>.json`).

### 2.22 `internal/hostrebuild`: rebuilding the sites

**Role.** `wpanelctl host:rebuild` (called by `w3panel-rebuild`) recreates all the sites described by a database
restored from the system archive on a fresh machine, then restores the latest remote archive of each one.

**How it works (`Rebuilder.Run(ctx, Options{Restore, Identity})`).** Journal in the database (key
`host_rebuild_journal`, tied to `/etc/machine-id`): per site, started, recreated, restored; a rerun resumes where it
stopped. Before any recreation (except with `--no-restore`), the rclone configuration is rewritten and the remote
catalog read (unreadable: stop). Each site goes through `SiteRebuilder.RebuildSite` (`sitecreate.Creator`), then
`Restorer.Restore`; a failed restore falls back to the previous archive, 3 at most (`MaxArchives`). The remote
backup cron job is only rewritten at the end, if everything succeeded. Returns
`Report{Sites, Schedule, ScheduleNote}`.

Full procedure: [installation.md](../installation/installation.md) and [backups.md](backups.md).

### 2.23 `internal/leftovers`: leftovers of interrupted operations

`Scan(ctx, db, Paths, now)` compares with the sites in the database, read-only: members of `w3panel-sites`, vhosts
`<key>.conf` of the `wpanel` group in `/etc/nginx/sites-enabled` (excluding the panel's vhosts), files
`/etc/cron.d/<account>` whose first line is `MAILTO=""`. An item modified less than an hour ago (`MinAge`) is
ignored. Called by `wpanelctl tasks:check` (07:05), which creates a notification "Leftovers of interrupted site
operations". Nothing is deleted: the repair is manual.

## 3. Site systemd units

The package ships **templates** in `/lib/systemd/system` (`packaging/systemd/*@.service|.socket`), also embedded
in `w3panel-root` by `packaging/systemd/units.go` (package `systemdunits`). `w3panel-root unit write <unit>`
(`internal/rootop/siteunit.go`) derives from them a **site-specific unit** in `/etc/systemd/system`, computed from
the unit name alone; systemd prefers it to the template and dpkg never removes it. For PHP-FPM, the `ExecStart`
and `ExecReload` lines of the template (script `w3panel-php-fpm`) are replaced by `php-fpm<v>` on the main file:

```ini
ExecStart=/usr/sbin/php-fpm8.3 --nodaemonize --fpm-config /etc/w3panel/php-fpm-main/8.3-exemplefr.conf
ExecReload=/usr/sbin/php-fpm8.3 -t --fpm-config /etc/w3panel/php-fpm-main/8.3-exemplefr.conf
ExecReload=/bin/kill -USR2 $MAINPID
```

| Unit | Instance | Account | Key points |
|---|---|---|---|
| `w3panel-php-fpm@.service` | `<version>-<FPM key>` | root master, site processes | `Type=notify`, `OOMPolicy=continue`, `MemoryMax=1G`, `CPUQuota=100%`, `TasksMax=200` by default (replaced by `set-property`), `NoNewPrivileges`, reduced `CapabilityBoundingSet`, `IPAddressDeny=169.254.0.0/16 fd00:ec2::254/128` (metadata service) |
| `w3panel-redis@.service` | account | site account | `redis-server --port 0 --unixsocket … --save "" --appendonly no --maxmemory ${MAXMEMORY}`; `ConditionPathExists=/etc/w3panel/redis/%i.conf`; `RestrictAddressFamilies=AF_UNIX` |
| `w3panel-app@.socket` / `.service` | account | gate root:www-data 0660; relay under the account | `systemd-socket-proxyd --exit-idle-time=5min /home/%i/run/app.sock`; `Conflicts=w3panel-app-port@%i.socket` |
| `w3panel-app-port@.socket` / `.service` | account | same | `/usr/bin/w3panel app-port-relay --port ${APP_PORT}` (`EnvironmentFile=/etc/w3panel/app-ports/%i`); no site-specific unit: depends on the `w3panel` program (L365) |
| `w3panel-adminer-sqlite@.service` | account | site account | Adminer for linked SQLite databases; see [sql-databases.md](sql-databases.md) |

## 4. Discrepancies found and known limits

**Code comments at odds with the code** (to be fixed in the code, not here):

- `internal/cronjobs/cronjobs.go`: the package comment says the cron file is rewritten "within the transaction";
  `Service.change` writes it after the transaction is committed (and its own comment says so).
- `internal/sitecreate/wordpress.go`: the comment of `installWordPress` cites names `wp1/wu1`;
  `databases.UniqueNames` produces `wpdb01`… .
- `internal/site/site.go`: the comment of `AppRunDir` announces a folder at 770 that nginx reaches through the
  site group; creation makes it 750 (`sitecreate.Create`, `RebuildSite`) whereas `siteops.Ops.EnsureAppRunDir`
  makes it 770, and nginx goes through root's gate, not through this folder. **Not verified**: practical effect
  (the relay runs under the site account, owner of the folder).

**Known limits** (details in [limits-and-findings.md](../development/limits-and-findings.md)): L24 and L35 (ASCII names, punycode to be entered), L40 and
L370 (abrupt stop or panel shutdown during a creation), L180 (PHP versions offered only at creation), L365 (sites
after removal of the package).

**Not verified**: the details of the panel pages (templates, messages shown) and of the API responses for each
operation; the actual behavior on a server (no test run for this document).
