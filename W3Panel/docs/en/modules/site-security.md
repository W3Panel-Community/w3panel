# Site and server security: internal packages

**English** · [Français](../../fr/modules/doc_securite-sites.md)

This document describes the Go packages that protect the sites and the server: application firewall (`internal/waf`), UFW network firewall (`internal/firewall`), login protection (`internal/loginprotection`), antivirus (`internal/antivirus`, `internal/clamrelay`), per-site protections in the vhost (`internal/sitesecurity`, `internal/htpasswd`) and machine administration (`internal/hostadmin`).

The cross-cutting security model (accounts, sudo, `w3panel-root`, confinement) is in [security.md](../security/security.md). The root commands cited here (`system.Ufw…`, `system.ClamAV…`, `system.NginxModules…`) are described in [root-system.md](root-system.md). The API routes are in [rest-api.md](../api/rest-api.md).

## Contents

1. [Common principles](#1-common-principles)
2. [internal/waf: application firewall](#2-internalwaf-application-firewall-modsecurity-and-owasp-crs)
3. [internal/firewall: UFW network firewall](#3-internalfirewall-ufw-network-firewall)
4. [internal/loginprotection: login protection](#4-internalloginprotection-login-protection)
5. [internal/antivirus: ClamAV](#5-internalantivirus-clamav-antivirus)
6. [internal/clamrelay: relay to the ClamAV daemon](#6-internalclamrelay-relay-to-the-clamav-daemon)
7. [internal/sitesecurity: protections in the vhost](#7-internalsitesecurity-per-site-protections-in-the-vhost)
8. [internal/htpasswd: nginx password hashing](#8-internalhtpasswd-nginx-password-hashing)
9. [internal/hostadmin: machine and panel HTTP authentication](#9-internalhostadmin-machine-administration-and-panel-http-authentication)
10. [Points to check](#10-points-to-check)

## 1. Common principles

These packages follow the same rules:

- **Apply first, record afterwards.** The database is modified only after a successful application on the server (`nginx -t`, `sshd -t`, `ufw`). On refusal, the previous state is restored from the database. Examples: `waf.Service.Apply`, `firewall.Service.transition`, `sitesecurity.Service.SaveBasicAuth`.
- **No free-form value in a configuration.** Every value written into nginx, UFW, sshd or ProFTPD is checked against a closed list or a regular expression: addresses parsed by `net/netip`, bounded rule numbers, paths limited to a whitelist of characters.
- **The panel does not write as root itself.** It goes through `system.Runner` and commands built by `internal/system` (the `w3panel-root` program or a script from `packaging/libexec/`), which validate the arguments again.
- **nginx lock.** Every "write, `nginx -t`, reload" sequence takes `system.LockNginx` (file `/var/lib/w3panel/nginx.lock`), shared with `w3panel-nginx-modules`.
- **Error messages in English**, translated by the panel catalog (`internal/i18n`).

The services are created in `internal/services/services.go` (`services.New`):

```go
s.Cloudflare = &sitesecurity.Cloudflare{Run: run}
s.SiteSecurity = &sitesecurity.Service{Ops: s.Ops, Now: time.Now, Cloudflare: s.Cloudflare}
s.WAF = &waf.Service{DB: db, Run: run, Ops: s.Ops, Now: time.Now}
s.Firewall = &firewall.Service{DB: db, Run: run, Now: time.Now, PanelPort: ListenPort(cfg.Server.Listen), CloudflareRanges: s.Cloudflare.Ranges}
s.Cloudflare.AfterUpdate = s.Firewall.SyncCloudflare
s.Host = &hostadmin.Service{Run: run, PHPDir: "/etc/php", PostgreSQLDir: "/etc/postgresql", BasicAuthFile: cfg.App.BasicAuthFile}
```

## 2. internal/waf: application firewall (ModSecurity and OWASP CRS)

### Role

Keep the application firewall settings of each site, write its ModSecurity configuration, have the vhost include that configuration, read the events. The nginx ModSecurity module and the library come from the distribution (packages `libnginx-mod-http-modsecurity` and `libmodsecurity3t64`). The OWASP CRS rules are shipped by the W3Panel package.

### Files

| File | Content |
|---|---|
| `internal/waf/waf.go` | types `Mode`, `Profile`, `Exclusion`, `Settings`, `Status`; `Validate`, `ParseRuleID`, `Render`; `Service` (`Get`, `ServerStatus`, `Apply`) |
| `internal/waf/global.go` | server settings: `Global`, `GetGlobal`, `SaveGlobal`, `SetDefaultMode`, `RenderSettings`, `ApplyDefault`, `RecordProfile`, `RecordDefaultMode`, `LastDefaultModeError` |
| `internal/waf/events.go` | JSON audit log: `Event`, `RuleHit`, `ParseEvents`, `Service.Events` |
| `internal/waf/access.go` | `CanManage`: roles that can configure the firewall of a site |
| `packaging/waf/` | shipped rules: `conf/` (configuration files), `sources/` (CRS 4.30.0 archives and the WordPress, Nextcloud, Drupal plugins), `versions` (versions and SHA-256 checksums), `stage-rules.sh` (copy into the package), `check-rules.sh` |
| `packaging/libexec/w3panel-nginx-modules` | root script: `sync`, `disable`, `status`, `audit <domain>` |

### Types and values

| Type | Values |
|---|---|
| `Mode` | `ModeOff` (`off`), `ModeDetection` (`detection`, `SecRuleEngine DetectionOnly`), `ModeBlocking` (`blocking`, `SecRuleEngine On`) |
| `Profile` | `ProfileNone`, `ProfileWordPress`, `ProfileNextcloud`, `ProfileDrupal`: CRS exclusion plugin enabled for the site |
| `Exclusion` | `RuleID` (rule removed), `Path` (empty: the whole site; otherwise a URL prefix), `Note` |

Bounds (`waf.go`): `MaxExclusions = 200`, `MaxPathLength = 255`, `MaxNoteLength = 255`. An excludable rule is a CRS rule (900000 to 999999) or a rule of the base configuration (200000 to 200007): `validRuleID`. W3Panel's own rules (10000 to 10099, `packaging/waf/conf`) and the score evaluation rules cannot be excluded. The rules written for a site start at number `firstRuleID = 11000`; rule 10999 (`mcpRuleID`) is the one of the MCP access.

### Configuration written for a site

`waf.Render(key, settings)` produces the file `/etc/nginx/modsecurity/sites/<key>.conf` (`system.WAFSiteFile`). The key is `site.FileKey()`: the site account, or the domain for a site that has not been migrated. Example for a WordPress site in blocking mode with one exclusion:

```nginx
# Écrit par W3Panel : pare-feu applicatif de exemple (mode blocking). Ne pas modifier :
# réécrit à chaque changement de ses réglages dans le panneau.
modsecurity on;
modsecurity_rules '
  SecRuleEngine On
  SecAuditLog /var/log/w3panel/modsecurity/exemple.log
  SecAction "id:11000,phase:1,pass,nolog,t:none,setvar:tx.wordpress-rule-exclusions-plugin_enabled=1"
  SecRule REQUEST_FILENAME "@beginsWith /wp-admin/" "id:11001,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=942100"
';
```

The vhost does not include this file directly. It includes its copy `/etc/nginx/modsecurity/active/<key>.conf`, kept up to date by `w3panel-nginx-modules sync`: a copy of the site file if the module and the rules are loaded, otherwise a comment (the site is then served without inspection, and nginx always starts). The `vhost.Site.WAF` flag (`internal/vhost/vhost.go`) adds the include.

**MCP access through the domain of the site** (`Settings.MCPDomain`, read from `w3panel_site_mcp_domain`): one more rule turns the inspection off for the exact address `/mcp`, where an assistant sends PHP and SQL. It is not a firewall setting: `Apply` keeps it, `SetMCPDomain` writes or removes it ([optional-modules.md](optional-modules.md) §7). `w3panel-root file write` accepts this exact line only (`wafRuleRes`, `internal/rootop/filecheck.go`).

```nginx
  SecRule REQUEST_FILENAME "@streq /mcp" "id:10999,phase:1,pass,nolog,t:none,ctl:ruleEngine=Off,ctl:requestBodyAccess=Off"
```

### Loading the rules

`w3panel-nginx-modules sync` writes `/etc/nginx/conf.d/w3panel-modsecurity.conf` (http context). This file loads `/usr/share/w3panel/waf/main.conf` with `modsecurity off`, only if the module is loaded **and** at least one site is inspected. With no inspected site, the rules are not loaded (about 35 MB of memory saved for nginx). `main.conf` includes, in order:

```nginx
Include /usr/share/w3panel/waf/modsecurity.conf
Include /usr/share/w3panel/waf/crs-setup.conf
Include /etc/nginx/modsecurity/settings.conf
Include /usr/share/w3panel/waf/plugins.conf
Include /usr/share/w3panel/waf/crs/plugins/*-config.conf
Include /usr/share/w3panel/waf/crs/plugins/*-before.conf
Include /usr/share/w3panel/waf/crs/rules/*.conf
Include /usr/share/w3panel/waf/crs/plugins/*-after.conf
```

If `nginx -t` rejects the rules, the script removes them: nginx then runs without the application firewall. The script is run again after every dpkg run (`/etc/apt/apt.conf.d/90w3panel-nginx-modules`).

### Applying: `Service.Apply`

`Apply(ctx, site, next)`:

1. `Validate(next)`, then reading of the current settings (`Get`).
2. **Enabling or change** (`enable`): `Render`, module status (`ServerStatus`, otherwise `ErrUnavailable`), writing of the site file (root, 0644), `NginxModulesSync`, check that the rules are loaded. When enabling, the vhost is then rewritten with `WAF = true` (`siteops.Ops.VhostSite` then `ApplyVhost`).
3. **Disabling** (`disable`): vhost rewritten without the include, site file removed, `NginxModulesSync`.
4. Any error calls `restore`: the previous file is rendered again from the recorded settings (or removed if the site was disabled), then `sync` is run again.
5. `save` records in a single transaction. A disabled site with no profile and no exclusion no longer has a row; otherwise the row is kept in `off` mode to preserve the profile and exclusions.

`ServerStatus` reads the line printed by `w3panel-nginx-modules status`: `Loaded` if it starts with `loaded `, `Rules` if it contains ` crs=`.

### Server settings (`global.go`)

Keys of the `config` table:

| Key | Allowed values | Default |
|---|---|---|
| `waf_paranoia_level` | `ParanoiaChoices`: 1 to 4 | 1 |
| `waf_inbound_threshold` | `InboundChoices`: 5, 7, 10, 15, 20, 25, 50, 100 | 5 |
| `waf_outbound_threshold` | `OutboundChoices`: 4, 5, 7, 10, 15, 20, 25, 50, 100 | 4 |
| `waf_default_mode` | `off` or `detection` (never `blocking` by default) | `off` |
| `waf_default_mode_last_error` | JSON `DefaultModeError` `{site, error, time}`: last failure of the new-site mode | absent |

A missing or invalid value means the default value (`GetGlobal`). `SaveGlobal` rewrites `/etc/nginx/modsecurity/settings.conf` (`RenderSettings`: CRS rules 900000 and 900110) under the nginx lock, runs `nginx -t`, reloads nginx, and puts the old file back on refusal.

When a site is created (`internal/sitecreate`):

- `ApplyDefault` applies the new-site mode, with the profile deduced from the application (`ProfileFor`: `wordpress` and `woocommerce` → WordPress, `nextcloud`, `drupal`). A failure does not make the creation fail: `RecordDefaultMode` keeps the error, shown in Protection › New Sites.
- `RecordProfile` records only the profile (mode `off`) for a known application.

### Events (`events.go`)

`Service.Events(ctx, key)` runs `w3panel-nginx-modules audit <key>`, which returns the tail of the JSON log `/var/log/w3panel/modsecurity/<key>.log` (1 MB at most, including the previous day's rotated log; the directory is closed to the site accounts). `ParseEvents` keeps the last `MaxEvents = 100` transactions, most recent first, and cuts each text to 500 bytes (`clip`). The evaluation rules (949110, 959100, 980130, 980140, 980170) are not listed: 949110 gives the score (`Event.Score`).

`Event.VisitorIP(ranges)` returns the visitor address. If the address in the log belongs to a Cloudflare range, the `CF-Connecting-IP` header is used, and only in that case.

### Permissions

`CanManage(ctx, db, role)` allows configuring a site to the administrator, site manager and customer roles, on the sites they have access to (`site.Repo.CanAccess`, checked separately). The server settings remain reserved to the administrator (`internal/panel/wafadmin.go`).

### Entry points

| Entry | File |
|---|---|
| Panel, site tab: `GET/POST /site/{domainName}/firewall`, `POST …/firewall/exclusion/delete`, `POST …/firewall/block-ip` | `internal/panel/sitewaf.go` |
| Panel, site Protection pages: `/site/{domainName}/protection/modsecurity`, `…/events` | `internal/panel/protection.go` |
| Panel, server: `/application-firewall`, `/protection`, `/protection/{modsecurity,new-sites,sites}` | `internal/panel/wafadmin.go` |
| API: `GET/PATCH /sites/{site}/security/firewall` | `internal/api/routes/siteprotect.go` |
| wpanelctl: `waf:status`, `waf:mode --domainName --mode [--profile]` | `internal/cli/waf.go` |

Tables: `w3panel_site_waf` and `w3panel_site_waf_exclusion` (migration `internal/store/sql/0012_site_waf.sql`), detailed in [data-model.md](../data/data-model.md). Known limits: L229 to L232, L259, L260, L275 of [limits-and-findings.md](../development/limits-and-findings.md).

## 3. internal/firewall: UFW network firewall

### Role

Manage the UFW rules from Security > Network Firewall. The `firewall_rule` table is the source of truth. Each change is applied to UFW **as a difference**, without `ufw reset`.

### Types

| Type or value | Role |
|---|---|
| `Rule` | `ID`, `PortRange` ("22" or "49152-65534"), `Source` (literal address or network), `Description` |
| `Types` | form presets: 22 SSH/SFTP, 20-21 FTP, 49152-65534 ProFTPD passive ports, 9200, 3306, 80, 443, 8443 W3Panel, 53 DNS (ACME-DNS), 2121 plain FTP, Custom |
| `Service` | `DB`, `Run`, `Now`, `PanelPort` (0: 8443), `SSHConfig` ("": `/etc/ssh/sshd_config`), `CloudflareRanges`, internal lock `mu` |
| `LockoutError` | change refused by the safeguard (`guard.go`) |
| `FTPPorts` | FTP ports that are not open, for the panel warnings (`ftpports.go`) |

At installation, the database holds eight rules: 22, 80, 443 and 8443, in IPv4 and IPv6 (`internal/store/sql/0001_base_seed.sql`). UFW is installed but not enabled; the first change from the panel enables it with these rules (L150, L171).

### Input checks

- `NormalizePortRange` removes spaces and leading zeros. `ValidPortRange` requires 1 to 65535, in ascending order.
- `NormalizeSource` accepts a literal address or network (canonical form, masked network). Rejected: IPv6 zone, IPv4-in-IPv6, host name.
- `Validate(*Rule)` returns `Violations` per field.
- `system.UfwAllow` validates protocol, source and ports again before building `w3panel-root firewall allow|check|delete|status|enable|disable`.

### Applying (`firewall.go`)

```text
Add / Update / Delete
  └─ dryRun (ufw --dry-run allow), duplicate refused (ErrDuplicate)
  └─ change: current list → planned list
       └─ transition
            ├─ guard: SSH or panel port closed? → LockoutError, nothing is run
            ├─ apply(before, after): add all planned rules, UDP 443,
            │    then remove the rules that disappeared, then "ufw enable" if inactive;
            │    empty list: "ufw disable" first, then removals
            ├─ database write (DB.InTx)
            └─ failure of UFW or of the database: apply(after, before) to go back
```

Once past the safeguard, applying, the database write and the rollback no longer depend on the request (`system.UndoContext`, 5 minutes each for the change and the way back): closing the browser midway no longer leaves UFW between two rule lists. A failed rollback is stated in the error.

Adding before removing guarantees that no intermediate state is more closed than the starting or final state. A rule added by hand in UFW is never deleted by the panel (L219).

Special cases:

- A rule whose range starts with `20-` (FTP) also adds the passive ports `49152-65534` with the same source. `Delete` removes them if no other FTP rule for that source remains.
- A port 53 rule (`DNSPort`) is set in both TCP and UDP.
- As long as Cloudflare filtering is off, UDP 443 (HTTP/3) is open to everyone.

### Safeguard (`guard.go`)

`guard(current, planned, from)` refuses a change that:

- closes, to every address, the panel port or an SSH port that was open. The SSH ports are read by `SSHPorts` from the `Port` lines of `sshd_config` and `sshd_config.d/*.conf`; 22 by default;
- closes the panel port to the address of the administrator making the change (`from`, except loopback).

An empty list means "everything open" (UFW disabled).

### "HTTP and HTTPS from Cloudflare only" filtering

Server-wide option, `config` key `firewall_cloudflare_only` ("1"). When it is active, `Effective(rules, ranges)` replaces each rule for 80 or 443 open to everyone (`Rule.Restricted`) with one rule per Cloudflare range of the same family, and closes UDP 443. The database keeps the rules as entered. `SetCloudflareOnly` refuses activation without known ranges (`ErrCloudflareRangesMissing`). `SyncCloudflare(previous)` is called by `sitesecurity.Cloudflare.AfterUpdate` when the ranges change. Audit event: `FIREWALL_CLOUDFLARE_ONLY_UPDATE`.

### FTP ports (`ftpports.go`)

`FTPPortsNeeded(plain)` returns `21` and `49152-65534` (FTPS), or `2121` and `49152-65534` (plain FTP). `MissingPorts` lists the ports that no rule open to everyone covers. `FTPPorts.Blocked` feeds the warnings of Settings > SSH / FTP and Security > Network Firewall (L303).

### Entry points

- Panel: `GET /admin/firewall`, `POST /admin/firewall/cloudflare`, `GET/POST /admin/firewall/rule/add`, `…/rule/edit/{id}`, `POST …/rule/delete/{id}` (`internal/panel/adminsecurity.go`).
- Audit events: `FIREWALL_RULE_CREATE`, `FIREWALL_RULE_UPDATE`, `FIREWALL_RULE_DELETE`.

## 4. internal/loginprotection: login protection

The panel's login limiter and its settings (Security > Login Protection) are described in [docs/en/security/security.md](../security/security.md). This section gives the organization of the package.

### Files and types

| File | Elements |
|---|---|
| `loginprotection.go` | `Panel` (`Attempts`, `WindowMinutes`, `BlockMinutes`, default `DefaultPanel` = 5 in 15 min, 60 min block), `LoadPanel`, `SavePanel`, `Panel.Apply(*auth.Limiter)`; exceptions: `Exception`, `ParseAddress`, `ParseNote`, `LoadExceptions`, `SaveExceptions`, `AddException`, `RemoveException`, `UpdateExceptions`, `Covers`; `Set` (the panel's in-memory exceptions); `Load` (startup) |
| `ssh.go` | `SSH` (`Enabled`, `MaxAuthTries`, `PenaltyMinutes`, `MaxMinutes`, default `DefaultSSH` = 4, 5, 60), `LoadSSH`, `SaveSSH`, `ApplySSH`, `ClearSSHPenalties`, `ReadSSHEffective`, `SSH.Matches`, `ReadSSHBlocks`, `ParseSSHPenalties` |
| `ftp.go` | `FTP` (`Enabled`, `Attempts`, `WindowMinutes`, `BlockMinutes`, default `DefaultFTP` = 5, 10, 60), `LoadFTP`, `SaveFTP`, `ApplyFTP`, `ReadFTPBans`, `ParseFTPBans`, `PermitFTP` |

### Storage

`config` table, JSON values, no migration: `loginprotection.panel`, `loginprotection.ssh`, `loginprotection.ftp`, `loginprotection.exceptions`. A missing key means the default values. So does an unreadable or out-of-bounds value, with an error that the caller logs: the panel is never left without a limit.

### Interactions

- **Panel startup** (`internal/app/app.go`): `auth.NewLimiter()` and a `loginprotection.Set` are created, then `loginprotection.Load` applies the settings to the limiter and loads the exceptions. `account.Service.Exempt` queries the `Set` on every login attempt. The cap of 50 failures per account is fixed (`loginUserMax` in `internal/account/account.go`).
- **SSH and FTP**: the commands come from `system.SSHDLimits`, `system.SSHDClearPenalties` and the ProFTPD commands of `internal/system`, run by `w3panel-root sshd …` and `w3panel-root proftpd …`.
- **Loopback**: it is never an exception, because all the sites of the server share `127.0.0.1`. `AddException` repeats the check of `ParseAddress` (`CheckException`), and "Unblock and add to the exceptions" is refused before anything is unblocked; `w3panel-root` refuses these addresses too (`ParseExemptList`).
- **Writing the exceptions**: `UpdateExceptions` serializes read, change and write with an in-process lock (`editMu`).
- **Panel**: `internal/panel/loginprotection.go`, pages under `/admin/security/login-protection`.
- **wpanelctl**: `login-protection:apply` (`internal/cli/loginprotection.go`), run by `w3panel-setup`.

## 5. internal/antivirus: ClamAV antivirus

### Role

Antivirus for the sites, **disabled by default**: nothing is installed until the administrator enables it in Security > ClamAV. The root work is done by `packaging/libexec/w3panel-clamav`, which only accepts a closed list of actions. The mode is stored on the root side in `/var/lib/w3panel/clamav/mode` and read back by `w3panel-clamav info`.

### Files

| File | Role | Main elements |
|---|---|---|
| `antivirus.go` | state, enabling, mode, web signatures | `Info`, `ParseInfo`, `Service` (`Info`, `Status`, `Enable`, `Disable`, `Remove`, `SetLMD`, `UpdateLMD`), `Memory`, `ReadMemory`, `Refusal` |
| `scan.go` | site scans | `Scanner` (`Queue`, `Scan`), `Options`, `Summary`, `SiteDirs`, `ParseExclusions`, `Exclusions`, `SetExclusions` |
| `wordpress.go` | WordPress core compared with the official checksums | `WPSignature = "WordPress.ModifiedCoreFile"`, `checkWordPress` (`wp core verify-checksums` under the site account) |
| `quarantine.go` | manual actions on a detection | `Quarantine.Handle` (`quarantine`, `restore`, `delete`, `ignore`), `Quarantine.Purge` (copies older than 30 days) |
| `report.go` | reading for the pages | `ScanRow`, `Finding`, `SiteLast`, `SiteScans`, `SiteFindings`, `LastScans`, `OpenFindings`, `Scanner.RecoverInterrupted` |
| `upload.go` | file manager uploads | `UploadScanner.Scan`, `ScanUpload`; socket `DaemonSocket = "/run/w3panel-clamav/clamd.sock"` |

### Modes

| Mode | Effect |
|---|---|
| `off` (`ModeOff`) | daemon and signature updates stopped; packages kept after `Disable` |
| `on-demand` (`ModeOnDemand`) | signatures kept up to date; daemon loaded only during scheduled scans (`w3panel-clamav daemon start|stop`) |
| `permanent` (`ModePermanent`) | daemon always loaded; FTP uploads are also scanned by ProFTPD's `mod_clamav` |

`Enable` refuses permanent mode below `PermanentMinMemory` (3 GiB) without confirmation (`ErrLowMemory`), and refuses any action while an operation is in progress (`ErrBusy`). If ClamAV is missing, the installation is started in a transient systemd unit, followed by `Status`. `Job` is the `phpversions.Job` type: same state format as the installation of PHP versions.

### Scans (`scan.go`)

The scans are started by `wpanelctl antivirus:scan` (`internal/cli/antivirus.go`), under the `wpanel` account, from `packaging/cron/w3panel`:

```text
30 1 * * 1-6 wpanel /usr/bin/wpanelctl antivirus:scan            # incremental
30 1 * * 0   wpanel /usr/bin/wpanelctl antivirus:scan --full     # full on Sunday
*/5 * * * *  wpanel /usr/bin/wpanelctl antivirus:scan --queued   # requests from the panel
10 1 * * *   wpanel /usr/bin/wpanelctl antivirus:signatures:update
50 3 * * *   wpanel /usr/bin/wpanelctl antivirus:quarantine:purge
```

For each site, `Scanner.scanSite`:

1. lists the files of `htdocs` and `tmp` (`SiteDirs`) under the site identity (`system.ClamAVListFiles`, `find -P -xdev`), without the site's exclusions. In incremental mode, only files whose mtime or ctime is later than the last successful scan are kept. Files larger than `DefaultMaxFileSize` (25 MiB) are counted as not scanned;
2. has the daemon scan these files, under the site identity (`clamdscan --fdpass`). The daemon receives no rights on `/home`;
3. for a PHP site, compares the WordPress core with its checksums;
4. records the detections, updating an open detection with the same file and same signature, then sends a critical notification (`internal/notify`).

Nothing is deleted or moved automatically: quarantine is a manual action. In `on-demand` mode, below 1.2 GiB of available memory (`DaemonMemory`), the scans are postponed (`ErrPostponed`).

Scan states: `queued`, `running`, `clean`, `infected`, `error`, `postponed`. Detection states: `detected`, `quarantined`, `restored`, `deleted`, `ignored`. Exclusions of a site: 20 at most, relative paths starting with `htdocs/` or `tmp/` (`exclusionRe`).

### File manager uploads (`upload.go`)

The content is scanned before writing, by `clamdscan` run under the site identity, as a stream (INSTREAM). The scan only takes place if the daemon is running. Daemon stopped, file larger than `UploadMaxScan` (25 MiB) or scan error: the upload is accepted, not scanned, and noted in the panel log (`SkipDaemon`, `SkipTooLarge`, `SkipError`). A detected file is refused and logged (`ANTIVIRUS_UPLOAD_BLOCKED`).

### Data and events

Tables `antivirus_scan`, `antivirus_finding`, `antivirus_site` (migrations `0024_antivirus.sql` and `0025_antivirus_quarantine.sql`: columns `quarantine_id` and `sha256`), all with `ON DELETE CASCADE` on `site`. Audit events: `ANTIVIRUS_ENABLE`, `ANTIVIRUS_MODE`, `ANTIVIRUS_DISABLE`, `ANTIVIRUS_REMOVE`, `ANTIVIRUS_LMD`, `ANTIVIRUS_SCAN_REQUEST`, `ANTIVIRUS_EXCLUSIONS`, `ANTIVIRUS_UPLOAD_BLOCKED`, and those of `ActionEvents` for the quarantine.

### Entry points

- Panel, administrator: `GET /admin/security/clamav`, `GET …/status`, `POST …/enable|disable|remove|lmd` (`internal/panel/antivirus.go`).
- Panel, site: `GET /site/{domainName}/protection/antivirus`, `POST …/scan`, `POST …/exclusions`, `POST …/findings/{id}/{action}` (`internal/panel/antivirus_site.go`).
- wpanelctl: `antivirus:scan [--domainName] [--full] [--queued]`, `antivirus:status`, `antivirus:quarantine:purge`, `antivirus:signatures:update`.

Known limits: L295 to L298, L300, L350.

## 6. internal/clamrelay: relay to the ClamAV daemon

### Role

The scans run under the account of each site. The daemon socket would therefore have to be open to all sites, but clamd cannot refuse a command: a site could send `SHUTDOWN` or `RELOAD`. So the daemon listens on a socket reserved to its own account (`/run/w3panel-clamd/clamd.sock`). This relay, run under the same account, listens on the socket open to the `w3panel-sites` group and only forwards the scan commands.

### Startup

Subcommand `w3panel clamav-relay` (`clamavRelay` in `cmd/w3panel/main.go`), unit `packaging/systemd/w3panel-clamav-relay.service` (`User=clamav`, `Group=w3panel-sites`):

```sh
/usr/bin/w3panel clamav-relay --listen /run/w3panel-clamav/clamd.sock --group w3panel-sites --upstream /run/w3panel-clamd/clamd.sock
```

The daemon itself is the `w3panel-clamd.service` unit (`/usr/sbin/clamd --config-file=/etc/w3panel/clamav/clamd.conf`).

### How it works

| Element | Value |
|---|---|
| Forwarded commands (`Allowed`) | `PING`, `VERSION`, `VERSIONCOMMANDS`, `INSTREAM`, `FILDES`, `IDSESSION`, `END` |
| Other commands | reply `COMMAND NOT ALLOWED` (`Refused`), connection closed, nothing is sent to the daemon |
| Daemon unreachable | reply `DAEMON UNAVAILABLE` (`Unavailable`) |
| Simultaneous connections | `Relay.MaxConns` (0: 32); the next ones wait |
| Connections per account | `Relay.MaxPerUID` (0: 4), account read through `SO_PEERCRED` (`peerUID`); beyond that: `TOO MANY CONNECTIONS` |
| Timeouts | 5 min waiting for the next command (`idleTimeout`), 2 min to finish a started command (`commandTimeout`) |
| Sizes | command of 64 bytes at most, INSTREAM chunk of 32 MiB at most; a single pending `FILDES` descriptor (`maxPendingFDs`) |

The relay speaks the clamd protocol: commands prefixed with `z` (terminated by a null byte) or `n` (terminated by a newline), INSTREAM chunks as "4-byte length, data", descriptor passed with `SCM_RIGHTS` for `FILDES`. The daemon replies are copied as is.

Exported functions: `Listen(path, group)` (socket in 0660, old socket removed, error if the path exists and is not a socket) and `Relay.Serve(ctx, listener)`.

## 7. internal/sitesecurity: per-site protections in the vhost

### Role

Write into a site's vhost the protections configured site by site: HTTP authentication (basic auth), "Cloudflare only", blocked addresses and bots, login attempt limit. The package also keeps the list of Cloudflare ranges known to nginx.

All operations follow the same order: input check, vhost application by `siteops.Ops.ApplyVhost` (`nginx -t`, rollback), then database.

### Files and functions

| File | Elements |
|---|---|
| `sitesecurity.go` | `Service` (`Ops`, `Now`, `Cloudflare`); basic auth: `GetBasicAuth`, `SaveBasicAuth`, `CheckBasicAuth`, `RewriteBasicAuth`; `SetCloudflareOnly`; lists: `List`, `Add`, `Delete` with `BlockedIPs` (table `blocked_ip`, column `ip`) and `BlockedBots` (table `blocked_bot`, column `name`); checks `NormalizeAddress`, `NormalizeAllowList`, `ValidBotName` |
| `loginlimit.go` | `LoginLimit` (`Enabled`, `Path`, `Attempts`), `GetLoginLimit`, `SaveLoginLimit`, `CheckLoginLimit`, `NormalizeLoginPath`; `DefaultLoginAttempts = 5`, `WordPressLoginPath = "/wp-login.php"` |
| `cloudflare.go` | `Cloudflare` (`Update`, `Ranges`, `Ready`, `UpdatedAt`), `RangesCache`, `RealIPContent`, `GeoContent` |

### Checks

- **Blocked address**: a single address, no range (`NormalizeAddress`). The vhost compares strings: a range would block nothing there.
- **Basic auth list of allowed addresses**: addresses or networks (`NormalizeAllowList`), written as `allow` directives.
- **Bot name**: `^[A-Za-z0-9][A-Za-z0-9 ._-]*$`, because it is inserted into the `$http_user_agent ~* (…)` expression of the vhost.
- **Basic auth**: name without `:` or space, 125 characters at most; password without control characters. The password is hashed (`htpasswd.Hash`) in `/etc/nginx/basic-auth/<site key>` and in the `basic_auth` table. An empty password keeps the old one; an old plain-text password is hashed along the way.
- **Login limit**: nginx counts, per address, the POST requests to the login URL and answers 429 beyond the number allowed per minute (bounds `vhost.MinLoginAttempts` and `vhost.MaxLoginAttempts`). Table `w3panel_site_login_limit` (migration `0015_site_login_limit.sql`). The key is read in the `server` block (`set $wpanel_login_key …`, `vhost.LoginLimitDirective`), before the rewrites of the locations: a submission to a URL that a location rewrites is counted like the others (G-481, `TestLoginLimitRendering`). This limit does not take the Login Protection exceptions into account.

### Cloudflare ranges (`cloudflare.go`)

`Cloudflare.Update` downloads `https://www.cloudflare.com/ips-v4` and `…/ips-v6` (verified TLS, 10 s timeout). Any response that is not 200, is empty or contains an invalid line makes the whole update fail. Ranges wider than /8 (IPv4) or /16 (IPv6) are refused. Three files are written in `/etc/nginx/cloudflare/`:

| File | Content | Use |
|---|---|---|
| `ips` (`CloudflareFile`) | `allow <range>;` then `deny all;` | source of the ranges for the panel (`Ranges`, `Ready`) |
| `realip.conf` | `set_real_ip_from <range>;` then `real_ip_header CF-Connecting-IP;` | included at http level: the visitor address becomes `$remote_addr` for all sites |
| `geo-ranges` | `<range> 1;` | `geo` block of `$wpanel_cloudflare` for "Cloudflare only" sites |

After a change, nginx is reloaded, then `AfterUpdate` is called: it is `firewall.Service.SyncCloudflare`. The command is `wpanelctl cloudflare:update:ips` (`internal/cli/cloudflare.go`). `SetCloudflareOnly` refuses activation if the list is empty and cannot be downloaded (`ErrCloudflareIPsMissing`). `RangesCache` keeps the ranges in memory for a while (one minute in `internal/app/app.go`).

### Entry points

- Panel: `/site/{domainName}/security` and `…/security/blocked/{ip,bot}/{new,delete/{id}}` (`internal/panel/security.go`), `/site/{domainName}/protection/login` (`internal/panel/protection.go`).
- API: `GET/PATCH /sites/{site}/security` (`internal/api/routes/siteprotect.go`, event `SITE_LOGIN_LIMIT_UPDATE` among others).

Known limits: L57, L58, L237.

## 8. internal/htpasswd: nginx password hashing

Small package with no internal dependency. It produces the password files of the sites' nginx basic auth (`/etc/nginx/basic-auth/<key>`).

| Function | Role |
|---|---|
| `Hash(password)` | SHA-512 crypt (`$6$`, 5000 rounds), random 16-character salt |
| `Crypt(password, setting)` | crypt(3) SHA-512 for a `$6$[rounds=N$]salt` setting (N clamped between 1000 and 999999999) |
| `IsHash(s)` | the value is already a `$6$` hash |
| `Line(user, hash)` | `user:hash` line |

SHA-512 crypt is preferred to bcrypt because nginx recomputes the hash on every authenticated request, without a cache. With SHA-512 crypt, the cost is about 1 ms per request; bcrypt would cost tens of milliseconds. Users: `internal/sitesecurity` (writing) and `internal/hostadmin` (`VerifyLine`).

## 9. internal/hostadmin: machine administration and panel HTTP authentication

### Role

Two topics brought together in one package:

1. machine administration: services, systemd logs, ProFTPD address, time zone, reboot;
2. HTTP authentication (basic auth) in front of the whole panel.

### Service and machine services

`hostadmin.Service`: `Run`, `PHPDir` (`/etc/php`), `PostgreSQLDir` (`/etc/postgresql`), `BasicAuthFile`, `BcryptCost` (0: 12), `After` (scheduling, replaced in tests), `LocaltimeFile`, `TimezoneFile`.

| Method | Role |
|---|---|
| `Units()` | NGINX, MariaDB, ProFTPD, Redis Server, PHP-FPM of each installed version (`site.PHPVersions`), PostgreSQL if `/etc/postgresql` exists; sorted by name |
| `Status(ctx)` | `systemctl is-active` of each service |
| `Actions(name)` | `restart` for all; `reload` for nginx and `phpX.Y-fpm` (`reloadableRe`) |
| `RestartService`, `ReloadService` | `false` if the name is not in `Units`; `ErrReloadUnsupported` for a service that cannot be reloaded |
| `UnitStatus(ctx, name)` | state of a single service |
| `LogUnits()`, `Journal(ctx, unit, lines)` | logs of `w3panel`, `w3panel-api`, `w3paneld`, `w3panel-adminer` and of the `Units` services; output cut at `system.JournalMaxBytes` |
| `SetMasquerade(ctx, ipv4)` | `MasqueradeAddress` in `proftpd.conf` through `w3panel-root`, then ProFTPD restart; IPv4 only (`ValidMasquerade`, L89) |
| `SystemTimezone()`, `SetTimezone(ctx, tz)` | time zone read from `/etc/localtime` then `/etc/timezone` (UTC aliases normalized to `UTC`); written by `timedatectl` |
| `Reboot(log)` | reboot scheduled in `RebootDelay` (5 s): the HTTP response goes out first |

Audit events: `SERVICE_RESTART`, `MASQUERADE_ADDRESS_UPDATE`, `INSTANCE_TIMEZONE_UPDATE`, `INSTANCE_REBOOT`. Callers: `internal/panel/admininstance.go`, `internal/api/routes/host.go` (services and `GET /system/logs`), `internal/cli/maintenance.go`.

### Panel HTTP authentication

- File: `DefaultBasicAuthFile = "/opt/w3panel/services/nginx/basic-auth/credentials"`, or `app.basic_auth_file` from `config.toml` (see [configuration.md](../configuration/configuration.md)).
- `EnableBasicAuth(ctx, user, password)` writes `user:<bcrypt>` (cost 12) in 0640, under the panel identity (`system.AsPanel`). `DisableBasicAuth` deletes the file. `BasicAuthEnabled` tests its presence. `ValidateBasicAuth` checks the input.
- `VerifyLine(line, user, password)` accepts bcrypt (`$2y$`, `$2a$`, `$2b$`) and SHA-512 crypt (`$6$`); the user name is compared in constant time. `HeaderDigest` is used as the key of the cache of already verified headers.
- Each request is checked by `BasicAuthGuard` (`internal/panel/basicauth.go`). File absent: free access. File present: credentials required. File unreadable: access denied. `/.well-known/` and `/healthz` remain free (L88), and too many failures from one address give 429.
- Page: Settings > General, "Basic Auth" sub-tab (G-476): `GET/POST /admin/settings/basic-auth`, `POST /admin/settings/basic-auth/disable`; `GET /admin/basic-auth` redirects to it. The `wpanel:enable:basic-auth` command receives the password as an argument (L99).

## 10. Points to check

- **Frequency of requested scans**: `internal/antivirus/scan.go` (package comment) and the comment of `Scanner.Queue` speak of a `--queued` pass "every minute" or "within a minute at most". The cron (`packaging/cron/w3panel`) runs it every five minutes, which L296 confirms.
- **Permanent mode threshold**: `packaging/libexec/w3panel-clamav` says "servers with 4 GB or more", but `antivirus.PermanentMinMemory` is 3 GiB (and the `ErrLowMemory` message says 3 GB).
- **Obsolete exception in `internal/doccheck`**: `vendorNameExceptions` cites `packaging/waf/sources/coreruleset-4.25.2-minimal.tar.gz`, whereas the shipped archive is `coreruleset-4.30.0-minimal.tar.gz` (see [utilities.md](utilities.md)).
- **Comment in `internal/repos`**: `Package.PinVersions` mentions a ModSecurity module "shipped by W3Panel" (G-099). Since G-135, the module comes from the distribution (`packaging/waf/versions`).
- **Not verified**: the exact shape of ModSecurity's JSON audit logs on a real machine. `ParseEvents` is only covered by `internal/waf/events_test.go`.
