# W3Panel security model

**English** · [Français](../../fr/securite/doc_securite.md)

This document describes the **cross-cutting** security model of W3Panel as it is coded: who trusts whom, how
users authenticate, who is allowed to do what, how privileges are separated, and which precise mechanism
addresses each class of vulnerability. Each mechanism points to the file or function that implements it
(paths relative to `W3Panel/`). The recommendations are grouped separately (§12); they do not describe what
exists.

The protections specific to the sites' security modules (ModSecurity web application firewall, UFW firewall,
ClamAV antivirus, Login Protection, basic auth and the sites' Cloudflare rules) are in
[`../modules/site-security.md`](../modules/site-security.md). The details of the privileges of
`w3panel-root` are in [`../modules/root-system.md`](../modules/root-system.md), those of the API in
[`../api/rest-api.md`](../api/rest-api.md), those of the MCP module in [`../modules/optional-modules.md`](../modules/optional-modules.md).

Contents:

1. [Trust boundaries](#1-trust-boundaries)
2. [Authentication](#2-authentication)
3. [Authorization](#3-authorization)
4. [Privilege separation](#4-privilege-separation)
5. [Protection of the HTTP interfaces](#5-protection-of-the-http-interfaces)
6. [Secrets management](#6-secrets-management)
7. [Input validation](#7-input-validation)
8. [Common vulnerabilities and the mechanism that addresses them](#8-common-vulnerabilities-and-the-mechanism-that-addresses-them)
9. [Internal and external communications](#9-internal-and-external-communications)
10. [Logging of sensitive operations](#10-logging-of-sensitive-operations)
11. [Limits and findings](#11-limits-and-findings)
12. [Recommendations](#12-recommendations)

## 1. Trust boundaries

```
 browser / API client / MCP client                (untrusted)
        │ HTTPS :8443 (panel, /api/v1 relay, /mcp) ; :8444 (direct API, disabled by default)
        │ HTTPS :443 of a site, /mcp only, through nginx (off by default)
        ▼
 w3panel serve, w3panel-api serve           wpanel account, never root
        │ sudo -n, closed list (/etc/sudoers.d/w3panel)
        ├──────────────► programs in /usr/lib/w3panel/libexec/ as root
        │                (w3panel-root redoes the checks on the root side)
        └──────────────► programs in W3PANEL_USER_COMMANDS under a site account
                         (member of w3panel-sites ; never root or wpanel)
 site accounts (one Linux account per site)       isolated from each other: 750/640, hidepid, per-site systemd units
 nginx (www-data)                                  reads the sites through POSIX ACLs, not through their groups
```

| Zone | What it can do | What bounds it | Code |
|---|---|---|---|
| Browser, API client, MCP client | send HTTP requests | authentication (§2), CSRF, CSP, size and rate limits (§5) | `internal/web`, `internal/panel`, `internal/api`, `internal/modules/mcp` |
| Panel and API (`wpanel`) | read and write their SQLite databases, run commands from the closed lists | `system.Exec.validate` (absolute program from a list, checked identity, no shell); sudoers; hardened units | `internal/system/system.go`, `packaging/sudoers/w3panel`, `packaging/systemd/w3panel.service` |
| `w3panel-root` (root, through sudo) | accounts, services, system files, nginx, firewall, time zone, quarantine | checks redone on the root side, without reading the panel database: reserved names, closed table of files, vhost analysis, only accounts that are members of `w3panel-sites` | `cmd/w3panel-root`, `internal/rootop` |
| A site's account | its files, its PHP-FPM, its Redis, its console, its SSH/SFTP | 750/640 permissions of the folder, `hidepid`, site-specific systemd units (resource limits, hardening), `open_basedir` | `internal/webaccess`, `internal/rootop/siteunit.go`, `packaging/systemd/w3panel-php-fpm@.service` |
| nginx (`www-data`) | read the sites' files, reach the PHP-FPM and application sockets | ACLs set by the site's account itself, vhosts checked by `w3panel-root` | `internal/webaccess`, `internal/rootop/vhost.go` |
| Auxiliary services | Adminer, ACME-DNS, metrics, ClamAV relay | dedicated accounts, Unix sockets with a dedicated group, full hardening | `packaging/systemd/*.service` |

Accepted starting assumption: a compromised `wpanel` account can do everything the panel can (restart a
service, write a checked vhost, open a port, act under the identity of a site account), but cannot become
root through a generic program (L243, L245 of [limits-and-findings.md](../development/limits-and-findings.md)).

## 2. Authentication

### 2.1 Panel account passwords

Implemented in `internal/auth/password.go`:

- `auth.HashPassword` produces an **Argon2id** hash in PHC format (`m=64 Mio`, `t=4`, `p=1`, 16-byte salt,
  32-byte key); an empty password or one longer than 4,096 bytes is refused.
- `auth.VerifyPassword` accepts Argon2id and bcrypt (`$2…`); a bcrypt password longer than 72 bytes or
  containing NUL is first replaced by `base64(sha512(password))`. Any other format is refused
  (`ErrUnsupportedHash`), never compared in plain text. The Argon2id comparison is constant-time
  (`subtle.ConstantTimeCompare`).
- Rehash on login: if the hash is not Argon2id with the current parameters, `account.Service.Login`
  replaces it (`needsRehash`).
- `hashSlots` caps concurrent hash computations at `max(2, NumCPU)`: 64 MiB per Argon2id computation, so parallel
  logins cannot exhaust memory.
- Unknown or disabled account: `Login` still compares against a dummy hash (`dummyHash`) and returns the
  same error `ErrBadCredentials` (identical time and message, `TestLoginFailuresAreIndistinguishable`).

### 2.2 Attempt limiting

`auth.Limiter` (`internal/auth/ratelimit.go`): N failures within a window block a key for a duration
(default 5 failures, 15 min, 15 min; adjustable live in Security > Login Protection, `SetPolicy`). The attempt
is **reserved before** verification (`Reserve`): parallel requests do not exceed the threshold. State held in
the memory of the panel process only, reset when it restarts.

Keys used by `account.loginKeys` (`internal/account/account.go`):

| Key | Threshold | Role |
|---|---|---|
| `login-user-ip:<hashed account>\|<ip or /64>` | setting (5) | an attacker on one account from one address |
| `login-ip:<ip or /64>` | setting (5) | an address trying several accounts; absent for loopback (all the machine's accounts share `127.0.0.1`) |
| `login-user:<hashed account>` | 50 (`loginUserMax`) | an account attacked from many addresses, without letting just anyone lock out an administrator in 5 attempts |

The account name is hashed (SHA-256) before going into a key: its length is not bounded. An address on the
exception list (Login Protection) has only its own capped key (`limitedKeys`, `exemptMax`). The same keys
limit two-factor authentication (`VerifyMFA`) and the check of the current password before a sensitive
action (`VerifyCurrentPassword`).

In a key, an IPv6 address counts for its **/64** (`addrkey.Of`, `internal/addrkey`): a client usually has a whole one,
and rotating its addresses bypassed the limit. An IPv4 address is unchanged. The same function serves the limiters of
basic auth (§2.7), of the API (§2.8) and of `/mcp` (§2.9). Only the key is reduced: the audit log, the service logs,
the detection of loopback and the Login Protection exceptions keep the real address. An exception for a single IPv6
address therefore does not exempt its neighbours, and stays valid while its /64 is blocked. The Blocked Addresses page
shows the /64; "Unblock and add to the exceptions" adds that /64.

Each limiter table is capped: 50,000 keys for `auth.Limiter` and `/mcp`, 100,000 for the API. When full, the one of `auth.Limiter`
drops a tenth of its keys: expired ones, then those with the fewest failures, oldest first, and blocked keys last.
Filling it therefore does not clear current blocks as long as other keys remain.

### 2.3 Two-factor authentication (TOTP)

`internal/auth/totp.go`: HMAC-SHA1, 30 s step, 6 digits, 16-character base32 secret, ±2 step tolerance.
`VerifyTOTP` goes through the whole window (constant time) and refuses a step already accepted for this account
(anti-replay, last step remembered). After the password, the session carries `MFAPending`: the `panel.firewall` guard
sends every request to `/login/mfa` (except `/logout`) until the code is validated. The enrollment QR code
is generated server-side as SVG (`internal/qrcode`), with no external service.

The secret is encrypted in the database with `app_secret` and decrypted only when a code is checked
(`Service.VerifyMFA`), after the limiter. If it cannot be read (`app_secret` changed or missing), the login is refused,
never accepted without a code: `wpanelctl user:disable:mfa --userName=…`, as root, gives access back.

### 2.4 Sessions and cookies

`internal/session`:

- 256-bit identifier (`randomToken`), stored **hashed** (SHA-256) in `w3panel_session`; idle expiry
  24 h (`DefaultIdle`) and absolute expiry 7 days (`DefaultAbsolute`).
- Identifier rotation at login and at MFA validation (`session.Rotate` in `panel.openSession`):
  no session fixation.
- Anonymous session (before login): nothing in the database; content sealed in the cookie (AES-256-GCM, key derived from
  `app_secret` by `Store.SetSecret`).
- Cookie `HttpOnly`, `SameSite=Lax`, `Secure` outside `dev` mode. Over HTTPS, name `__Host-w3panel_session` (prefix
  `__Host-`: no `Domain`, no path other than `/`, `Secure` required); the old name without the prefix is never read over
  HTTPS, only cleared (`session.Middleware`).
- The `panel.firewall` guard rereads the account on every request: if the account is deleted or disabled, the session is
  destroyed.
- Password change by the user: their other sessions are closed (`Store.DestroyOthers`,
  `internal/panel/userpages.go`); `wpanelctl user:reset:password` and the API close all their sessions
  (`Store.DestroyAll`, `internal/cli/commands.go`, `internal/api/routes/users.go`).

### 2.5 First administrator

As long as the `user` table is empty, `panel.firewall` redirects everything to `/admin/user/creation`. This form requires the
setup token written by `w3panel-setup` (`app.setup_token_file`), compared in constant time; file
missing, unreadable or token shorter than 16 characters: refusal (`Panel.validSetupToken`,
`internal/panel/admincreation.go`). The file is deleted after creation, and by `w3panel db migrate` as soon as
an account exists (`app.DBMigrate`).

### 2.6 Automatic login by token

`GET /autologin?token=…` (`Panel.autologin`, `internal/panel/auth.go`): token `[A-Za-z0-9]{16,128}`, file
`<app.autologin_token_dir>/.token_<token>` read without following links (`os.Lstat`, regular file required), **deleted
on every attempt**, JSON `{userName, expiration}`; expired token, missing or inactive account: 401 JSON. A successful
login goes through `openSession` (rotation, MFA required if enabled) and records `LOGIN` in the audit log. No
W3Panel component produces these files (C12 and Q3 of [limits-and-findings.md](../development/limits-and-findings.md)).

### 2.7 Panel basic auth

`panel.BasicAuthGuard` (`internal/panel/basicauth.go`), first interceptor of the panel: file
`app.basic_auth_file` absent, open access; present, credentials required (lines checked by
`hostadmin.VerifyLine`); unreadable, **503** (fail closed). Failures limited per address, an IPv6
address counting for its /64 (its own `auth.Limiter`, key `basic-auth-ip:<ip or /64>`, §2.2).
`/.well-known/` and `/healthz` stay open. Accepted headers are cached as long as the file does not change
(date and size). The API relay, the modules' entry points (`/mcp`) and `/api/docs/` come before
this guard (`Panel.Handler`): they have their own authentication.

### 2.8 API keys

`internal/api/apikey`: key `lpk_<identifier>_<secret>`, random 256-bit secret of which only the SHA-256
digest is kept (a slow hash adds nothing on 256 random bits); constant-time comparison
(`Store.Verify`). Each key has **mandatory allowed addresses** (`AllowsIP`), an end date (one year by
default), scopes (§3.3), and is attached to a panel account whose rights it takes. Revoking a key
**erases** it (`Store.Revoke`, `DELETE`); deleting an account erases its keys (`RevokeUser`). Keys revoked
before this rule keep their `revoked_at` row and remain refused (G-428).

Per-request checks in `api.Server.wrap` (`internal/api/api.go`), in this order: limit on authentication
failures (20 per minute per address, or per targeted key for loopback, `failKey`), header
`Authorization: Bearer`, valid and unexpired key, allowed address, per-key rate (`api.rate_limit_per_minute`),
route scope, rights of the attached account (`Authorize`), confirmation through `?confirm=` for destructive
routes. Details: [`../api/rest-api.md`](../api/rest-api.md) and [`../api/rest-api.md`](../api/rest-api.md).

### 2.9 MCP tokens

`internal/modules/mcp/token.go`: token `lpmcp_<public identifier>_<secret>` (256-bit secret, only the SHA-256
digest kept, constant-time comparison), valid for **one site and one owner**, lifetime of 7,
30, 90 or 365 days, never unlimited; access fixed at creation (`Access`: read only by default,
read and write, full; other tools refused, `TestReadOnlyToken`, `TestReadWriteToken`). Accepted only in the `Authorization` header of `/mcp`; it does not open the API.
Through the domain of a site (access off by default, `internal/sitemcp`), only a token of that site passes, and only
that of its customer: the customer controls this domain, so the token of an administrator or of a site manager is
refused there (`TestSiteDomainCustomerOnly`). Refused
tokens are counted per address and per site: the users of a chat all come from the same addresses.
Revoking erases the row; an expired token stays displayed then is erased 90 days later (`Store.purge`). The token
never has more rights than its owner in the panel, reread on every call. 20 refused tokens within
10 minutes from one address block it for 15 minutes; an IPv6 address counts for its /64 (`limits.go`, §2.2). Details:
[`../modules/optional-modules.md`](../modules/optional-modules.md) §7.

## 3. Authorization

### 3.1 Roles

Three roles in `internal/account/account.go`:

| Role (value in the database) | Label | Rights |
|---|---|---|
| `ROLE_ADMIN` | Admin | everything, including the `/admin` area |
| `ROLE_SITE_MANAGER` | Site Manager | all sites (`SeesAllSites`), creation and deletion (`CanDeleteSites`), vhost; from `/admin`, only the pages listed in `siteManagerPages` (read access to `/admin/site-usage`) |
| `ROLE_USER` | Customer | only the sites linked through `user_sites`; neither creation nor deletion of sites; vhost read-only in the panel, changeable by an MCP token within the limits of a closed list (G-506) |

A site has only one customer (administrators and managers not counted): assigning a site that is already taken
returns `account.ErrSiteTaken` (`internal/account/manage.go`).

### 3.2 Panel access control

- `panel.firewall` (`internal/panel/panel.go`): login required outside `publicPaths`
  (`/login`, `/login/mfa`, `/autologin`, `/admin/user/creation`, `/locale/change`, `/pma/logout`, `/logout`);
  pending MFA; `/admin` area reserved for the Admin role (except `siteManagerAllowed`).
- `site.Repo.CanAccess` (`internal/site/site.go`): access to a site, called by `loadSite` for each page of a
  site; refusal = redirection, no information on whether the site exists.
- `canEditVhost`: free vhost directives for administrators and managers only; their content is still
  checked on the root side (§8).
- Per-site modules: a module with a site tab can only be used on the checked sites (table
  `w3panel_module_site`), verified in the pages, the API and the CLI; a disabled module responds 404.
- Matrix pinned by tests: `TestAdminRoutesRefuseNonAdmins`, `TestSiteRoutesRefuseUnassignedUser`
  (`internal/panel/accessmatrix_test.go`).

### 3.3 API key scopes

Scopes in `internal/api/apikey/apikey.go`: `admin` (all), `sites:read|write`, `users:read|write`,
`databases:read|write`, `jobs:read|write`, `host:read|write`, and **sensitive scopes never included in the
others** (except `admin`): `vhosts:write` (equivalent to writing nginx directives), `databases:credentials`,
`backups:download`, `backups:restore`, `events:read`, `snapshots:write`. Modules add their scopes
`<module>:…` (`apikey.AllScopes`). A key only acts at the intersection of its scopes and the rights of the attached
account (no account: administrator rights).

### 3.4 `wpanelctl` CLI

The profile is derived from `SUDO_USER`, set by sudo in the chain `wpanelctl → sudo wpanelctlWrapper → runuser
wpanel` (`cli.ProfileFor`, `internal/cli/cli.go`): `root` (administration), `wpanel` (cron and panel), any other
account (commands of a site user). A command outside the profile does not exist for the caller. Attack
surface: [`../api/cli.md`](../api/cli.md).

## 4. Privilege separation

### 4.1 System accounts

Created by `w3panel-setup`; full list and roles in
[`../installation/installation.md`](../installation/installation.md#system-accounts-and-groups). Structuring points:

- The panel, the API and `w3paneld` run as `wpanel`, never as root.
- **One Linux account per site**, chosen with 6 to 12 characters, in the groups `w3panel-sites` (managed accounts) and
  `w3panel-site-owners`; sshd refuses those for which the panel has not opened login.
- `w3panel-root` refuses to create or target a reserved or privileged name (`rootop.reserved`,
  `rootop.privilegedNames`, prefixes `debian-`, `systemd-`, `_`) and any account that is a member of a group granting root
  (`rootop.rootGroups`: `root`, `sudo`, `admin`, `wheel`, `docker`, `lxd`, `incus-admin`, `libvirt`, `disk`,
  `shadow`). The panel performs the same check beforehand (`rootop.PrivilegedName`, `sitecreate.reservedSiteUser`),
  but the refusal that counts is root's.

### 4.2 sudo

`packaging/sudoers/w3panel` (`/etc/sudoers.d/w3panel`, 0440):

| Rule | Contents |
|---|---|
| `wpanel ALL=(root) NOPASSWD: W3PANEL_ROOT_COMMANDS` | 14 fixed programs in `/usr/lib/w3panel/libexec/`, which check their arguments; no generic program |
| `wpanel ALL=(%w3panel-sites, !root, !wpanel) NOPASSWD: W3PANEL_USER_COMMANDS` | file tools, `curl`, `tar`, `wp`, `bash`, `du`, `clamdscan`, `w3panel-restore-files`, `w3panel-logread`, under a managed account only |
| `ALL ALL=(root) NOPASSWD: /usr/bin/wpanelctlWrapper` | entry point of `wpanelctl` |

The root list must be identical to `system.RootPrograms()` (`TestSudoersMatchesAllowlist`,
`internal/system/system_test.go`). On the Go side, `system.Exec.validate` refuses any program not on the list, a
non-absolute or non-canonical path, an argument containing NUL, `bash` as root or as `wpanel`, and a site identity
that is reserved (`root`, `wpanel`, `www-data`…), malformed or with UID < 1000. `system.Exec.Argv` runs
`sudo -n -- <program>` or `sudo -n -H -u <account> -- <program>`.

### 4.3 `w3panel-root`

Go program run as root through sudo (`cmd/w3panel-root`, checks in `internal/rootop`). It does not read the
panel database: it rereads `/etc/passwd` and `/etc/group`, only acts on members of `w3panel-sites`,
only writes the paths of its closed table (`rootop` `fileRules`, mode and owner fixed on the root side, written
to a temporary file in the same folder then renamed), and checks the **content** of what root reads back:
PHP-FPM pools and logrotate rendered again and compared, vhosts analyzed the way nginx does (`internal/rootop/vhost.go`,
`nginxlex.go`), cron jobs, web application firewall rules, Cloudflare ranges checked line by line. The
site-specific systemd units are computed from the name alone, never received from the panel
(`internal/rootop/siteunit.go`). Details: [`../modules/root-system.md`](../modules/root-system.md).

### 4.4 systemd hardening

| Unit | Hardening | File |
|---|---|---|
| `w3panel`, `w3panel-api` | only options compatible with sudo (`PrivateTmp`, `ProtectKernel*`, `ProtectControlGroups`, `LockPersonality`, `ProtectHostname`, `ProtectClock`, `RestrictRealtime`, `RestrictNamespaces`, `SystemCallArchitectures=native`), `UMask=0027`, `MemoryHigh=50%`, `MemoryMax=75%`; without `NoNewPrivileges` or `ProtectSystem` (L162) | `packaging/systemd/w3panel.service`, `w3panel-api.service` |
| `w3paneld` | full: `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome=read-only`, `PrivateNetwork`, `IPAddressDeny=any`, `RestrictAddressFamilies=AF_UNIX`, `MemoryDenyWriteExecute`, `SystemCallFilter=@system-service ~@privileged @resources`, empty `CapabilityBoundingSet=` | `packaging/systemd/w3paneld.service` |
| A site's PHP-FPM | `NoNewPrivileges`, `ProtectSystem=full`, `PrivateTmp`, `PrivateDevices`, `RestrictSUIDSGID`, limited capabilities, `IPAddressDeny=169.254.0.0/16 fd00:ec2::254/128` (cloud metadata), limits `MemoryMax`, `CPUQuota`, `TasksMax` | `packaging/systemd/w3panel-php-fpm@.service`, copied per site by `w3panel-root unit write` |
| A site's shell commands (custom actions, Git commands), console | `systemd-run` under the site's UID: `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome=tmpfs` with only the site's folder, `ProtectProc=invisible`, `PrivateIPC`, empty `CapabilityBoundingSet=`, `IPAddressDeny` for metadata, `RuntimeMaxSec` | `internal/siteshell/siteshell.go`, `internal/modules/console` |

The test `TestPanelUnitsHardenedButSudoCompatible` (`packaging/packaging_test.go`) pins these choices.

### 4.5 Site account isolation

- **Permissions**: sites created with 640 (files) and 750 (folders), cap reapplied on every pass, execution reserved
  for the owner in `~/.nvm`, `node_modules`, `bin` and `.bin`; nginx reads through ACLs set by the site's account
  itself (`setfacl -n`), it is not in the site's group (`internal/webaccess`).
- **hidepid**: `/proc` mounted with `hidepid=invisible,gid=w3proc` (`w3panel-root proc hidepid`,
  `internal/rootop/proc.go`); a site account only sees its own processes; `wpanel` sees everything through the group
  `w3proc`. Can be disabled with `/etc/w3panel/hidepid.disabled`.
- **cgroups**: one PHP-FPM service per site with `MemoryMax`, `CPUQuota`, `TasksMax` adjustable per site or by
  default (Settings > Resources, `internal/panel/adminresources.go`); the site's Redis and applications in
  units named after it.
- **PHP**: `open_basedir` restricted to the site's folder in the pool template `resources/etc/php/pool.conf`.
- **Links**: `fs.protected_symlinks = 1` and `fs.protected_hardlinks = 1` set by
  `packaging/sysctl/60-w3panel.conf` (`TestSysctlProtectedLinks`).

## 5. Protection of the HTTP interfaces

### 5.1 Interceptor chain

`web.New` (`internal/web/web.go`), from the outside in: `recoverPanics`, `clientIP`, `accessLog`,
`securityHeaders`, then `Panel.Handler` (`internal/panel/panel.go`): API relay, modules' entry points
and API documentation taken out first; otherwise basic auth, `limitBody`, language, session, `firewall`, router.
Any method not declared on a route returns 405 (`http.ServeMux` with `GET …`/`POST …` patterns).

### 5.2 Headers

| Header | Value | Where |
|---|---|---|
| `X-Content-Type-Options` | `nosniff` | all responses (`web.securityHeaders`) |
| `X-Frame-Options` | `SAMEORIGIN` | all responses |
| `Referrer-Policy` | `same-origin` | all responses |
| `Strict-Transport-Security` | `max-age=31536000` | in native HTTPS only |
| `Content-Security-Policy` | `panel.ModernCSP` | panel pages (`Panel.renderPage`) |
| `Cache-Control` | `no-store` | panel pages, `/healthz` |

`ModernCSP`: `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self';
connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'`. No
`unsafe-inline` or `unsafe-eval`: the frontend uses the CSP build of Alpine. The only exception, the console page:
`CSPWithStyleNonce` adds `'nonce-<128 bits>'` to `style-src` for the `<style>` elements of xterm.js (never to scripts).
The test `TestModernPagesCSP` (`internal/panel/modern_test.go`) checks the header and the absence of inline scripts,
`on*` attributes and `style` attributes in the templates. Special responses: content served by the file
manager with `default-src 'none'; sandbox` (`internal/panel/filemanager.go`), relayed API responses with
`default-src 'none'; frame-ancestors 'none'; sandbox` and no `Set-Cookie` (`internal/panel/apirelay.go`), Swagger
UI page of `/api/docs/` with its own policy (`internal/api/openapi.go`).

### 5.3 CSRF

- Forms: `form.New` adds the field `<name>[_token]`, HMAC-SHA256 of the form identifier under the
  session's CSRF key (`Session.CSRFToken`); `Form.Submit` refuses a missing or wrong token
  (`internal/form/form.go`), comparison with `hmac.Equal` (`Session.ValidCSRF`, `TestCSRF`).
- Login: token `authenticate` checked **before** any other read (`Panel.loginSubmit`).
- Module pages: `PanelHost.ValidCSRF` (`internal/module/module.go`), used by every POST of the Git module.
- File manager, permission conversion, deletion of an FTPS account: dedicated token passed to the
  page's JavaScript (`internal/panel/filemanager.go`, `siteconversion.go`, `ftpaccounts.go`).
- `SameSite=Lax` cookies on top of that; the API and `/mcp` read no cookie (`Authorization` header only).

### 5.4 Size limits and timeouts

| Limit | Value | Code |
|---|---|---|
| Body of a panel request | 4 MiB (`maxBody`), except file manager, Adminer and import of a dump (1 GiB, `maxDumpUpload`) | `panel.limitBody` (`TestBodyLimit`) |
| Login form | urlencoded only, bounded (`maxLoginForm`), name kept truncated | `Panel.loginSubmit` |
| File manager files | `app.file_manager_max_mb` (512 MiB by default, 1 to 4,096), one transfer at a time per account | `internal/panel/filemanager.go` |
| Headers | `server.max_header_bytes` (64 KiB by default, ≥ 4,096) | `internal/httpserver/server.go` |
| Timeouts | `read_header_timeout_secs` 10, `request_timeout_secs` 90 (read and write), `idle_timeout_secs` 120 | `config.Server`, `httpserver.Serve` |
| System commands | mandatory timeout (`Cmd.Timeout`), output capped at 16 MiB (`MaxOutput`) | `system.Exec.Run` |
| Return address after login | local path only, bounded length (`maxTargetPath`) | `panel.safeTarget`, `panel.firewall` |

### 5.5 TLS

The panel serves HTTPS itself (`server.plain_http = ""`): `tlsconf.Manager.ServerConfig` sets TLS 1.2 minimum,
HTTP/2 then HTTP/1.1, Go's default cipher suites; certificate hot-reloaded, panel domain certificate
presented through SNI (`internal/tlsconf`). `"dev"` mode: plain HTTP restricted to loopback (refused by
`config.Validate` otherwise). `"proxy"` mode: plain HTTP behind a proxy, `server.trusted_proxies` required.

### 5.6 Client address

`web.resolveClientIP` only trusts `X-Forwarded-For` if the connection comes from a proxy in `trusted_proxies`, and
takes the first untrusted address starting from the right; a malformed header falls back to the direct peer.
`web.CloudflareClientIP` only trusts `CF-Connecting-IP` for a connection coming from a Cloudflare range and
if it carries a single valid address. This address is used by the limiter, the audit log and Login Protection.

## 6. Secrets management

| Secret | Storage | Protection | Code |
|---|---|---|---|
| `app_secret` | `/etc/w3panel/app_secret`, root:wpanel 0640, created by `w3panel-setup` | refused at startup if world-readable or empty; never logged | `config.Config.LoadSecret` |
| Passwords of the SQL servers, the sites' SQL users, SMTP, webhook, ACME-DNS accounts, remote backup secrets, Git SSH keys, accounts' TOTP secret, private keys of the sites' certificates, ACME account key, hosting providers' credentials | panel database | encrypted with `app_secret` in defuse v2 format: PBKDF2-SHA256 (100,000 iterations), HKDF, AES-256-CTR, HMAC-SHA256 | `internal/secret/defuse.go`, `seal.go` |
| Panel passwords | table `user` | Argon2id (§2.1) | `internal/auth/password.go` |
| Session identifiers | table `w3panel_session` | SHA-256 of the identifier | `internal/session` |
| API keys, MCP tokens | API database, table `w3panel_mcp_token` | SHA-256 of the 256-bit secret, shown only once | `internal/api/apikey`, `internal/modules/mcp/token.go` |
| API relay token | not stored | HMAC-SHA256 of `app_secret` (`api.RelayToken`) | `internal/api/api.go` |
| Anonymous session cookies | cookie | AES-256-GCM, key derived from `app_secret` | `session.Store.SetSecret` |
| Sites' basic auth | `/etc/nginx/basic-auth/<domain>` | SHA-512 crypt, random salt | `internal/htpasswd` |
| FTPS accounts | `/etc/proftpd/w3panel-ftp.passwd` | bcrypt, written by `w3panel-root proftpd users` | `internal/rootop/ftpusers.go` |
| Setup token | `app.setup_token_file` | deleted after the first account is created | `internal/panel/admincreation.go` |

Transmission: secrets go through the commands' **standard input** (`system.Cmd.Stdin`), never as an argument
nor in error messages (`system.Error` contains neither the arguments nor the input; the `dry_run`
simulation logs the arguments but never the input). The SQL credentials and the `age` private key of a
restore follow this path down to the `libexec` scripts ([`../modules/root-system.md`](../modules/root-system.md) §8.2). Secrets displayed
only once (API key, MCP token) can no longer be read afterwards; `secret.Hint` and `secret.Tail` only show
a hint of them.

## 7. Input validation

- **Form constraints**: `internal/validate` provides the reusable rules (`NotBlank`, `MinLength`,
  `MaxLength`, `MaxBytes`, `Matches`, `Email`) and their messages; they are applied by the use cases, not by
  the package itself.
- **Names**: domain `sitecreate.domainRe` (ASCII, Public Suffix List built into `internal/psl` for the registrable
  domain); site account `sitecreate.siteUserRe` with 6 to 12 characters, reserved names refused; SQL databases and
  users `mysqladmin.nameRe` and `pgadmin.nameRe` (`^[a-z][-a-z0-9]+$`); system accounts
  `rootop.accountRe` and `system.userNameRe` (`^[a-z_][a-z0-9_-]{0,31}$`); PHP version `^\d+\.\d+$` and closed
  list 5.6 to 8.5.
- **Paths**: `system.CheckPath` refuses a relative or non-canonical path, one with `..`, the root or a top-level
  folder. The file manager resolves each path with `realpath -e -z` **under the site's account**
  then checks `IsWithin(home, path)` (`filemanager.Manager.resolve`); a targeted entry (deletion, rename)
  has its parent resolved and its last component not followed (`entryPath`).
- **Paths without links**: `chowntree.Chown` opens the path once with `openat2(RESOLVE_BENEATH |
  RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV)` then works through descriptors and `*at` calls,
  ignores files with several hard links (`TestChownRejectsEscapes`); same method for the antivirus
  quarantine (`internal/rootop/antivirus.go`) and the root part of the Git module (`internal/modules/git/gitexec`);
  `os.Root` for the page cache purge (`internal/rootop/cache.go`).
- **Commands**: no command through a shell (§8, command injection).
- **Language**: `locale` parameter accepted only if it is in the list of 33 languages (`i18n.Known`).
- **Configuration**: `config.Validate` refuses any unknown TOML key and checks each value (absolute paths,
  HTTPS URLs, numeric bounds).

## 8. Common vulnerabilities and the mechanism that addresses them

| Vulnerability | Exact mechanism | Code |
|---|---|---|
| Command injection | no `sh -c`: absolute program from a closed list, separate arguments, cleared environment (fixed `PATH`, `LC_ALL=C.UTF-8`), folder `/`, NUL refused; `bash` only under a site account, with a fixed script | `system.Exec.validate`, `system.Exec.Run` |
| Path traversal | `realpath` under the site's account + `IsWithin`; in root code, `openat2` `RESOLVE_BENEATH`; account and file names through anchored regular expressions | `internal/filemanager`, `internal/chowntree`, `internal/rootop/file.go` |
| Escalation through a symbolic link | opening without following links on the root side (`openat2`, `os.Root`, `os.Lstat`); target folders owned by root; `fs.protected_symlinks`; files with multiple hard links ignored; autologin token read with `Lstat` | `internal/chowntree`, `internal/rootop`, `packaging/sysctl/60-w3panel.conf`, `Panel.autologin` |
| SQL injection | parameterized SQLite queries (`?`); table and column names interpolated only from internal lists; MariaDB identifiers in doubled `` ` `` (`quoteIdent`) and `GRANT` wildcards escaped (`TestGrantEscapesWildcards`); SQL names constrained by `nameRe` | `internal/store`, `internal/mysqladmin`, `internal/pgadmin`, `internal/sitesecurity/sitesecurity.go` |
| XSS | gonja templates with auto-escaping (`cfg.AutoEscape = true`, `internal/view/view.go`), translation parameters escaped (`TestTransParamsEscaped`); forms rendered with `form.escapeHTML`; CSP without inline scripts (§5.2); sites' files served with `sandbox` | `internal/view`, `internal/form`, `internal/panel` |
| CSRF | HMAC token per form and per session, `SameSite=Lax` (§5.3) | `internal/session`, `internal/form` |
| Session fixation and theft | rotation at login and at MFA, `__Host-` `HttpOnly` cookie, identifier hashed in the database, expiry | `internal/session` |
| Open redirect | `safeTarget` (local path only); return to the `Referer` only if it is on the same host | `internal/panel/auth.go`, `Panel.denied` |
| SSRF | alert webhook: HTTPS only, address **checked at connection time after DNS resolution** (`dialGuard`), private, loopback, link-local, CGNAT, reserved and tunnel addresses refused (`blockedPrefixes`), no proxy and no redirect; remote Git repositories checked the same way (`gitexec.PublicAddr`); PHP-FPM, console and the sites' commands deprived of `169.254.0.0/16` and `fd00:ec2::254` through `IPAddressDeny` | `internal/alerts/webhook.go`, `internal/modules/git/gitexec/url.go`, `module.MetadataDeny` |
| Clickjacking | `X-Frame-Options: SAMEORIGIN`, `frame-ancestors 'self'` | `web.securityHeaders`, `panel.ModernCSP` |
| Brute force | limiter with prior reservation (§2.2), limited basic auth, API limited per address and per key | `internal/auth/ratelimit.go`, `internal/api/limit.go` |
| Account enumeration | same error and same cost for an unknown account, a disabled account or a wrong password | `account.Service.Login` |
| Memory denial of service | concurrent hashes capped, bodies and headers capped, command outputs capped, anonymous sessions with no database write | `auth.hashSlots`, `panel.limitBody`, `system.MaxOutput`, `internal/session` |
| Dangerous nginx directives (free vhost) | lexical analysis the way nginx does it, list of refused directives (logs outside the site's log folder, `include` not on the list, another site's certificates, temporary paths, scripting modules); `nginx -t` under lock before reload | `internal/rootop/vhost.go`, `internal/rootop/nginxlex.go` |
| Vhost changed by an MCP token, customer included | closed check before that of `w3panel-root`: `{{…}}` placeholders unchanged and in place, read with the pattern of the renderer; `listen` and `server_name` unchanged; new directives taken from a closed list, paths inside the site, no new target; nothing `{{settings}}` imposes is lifted ([`optional-modules.md`](../modules/optional-modules.md)) | `internal/vhostguard`, `rootop.Placement`, `TestRefusedChanges`, `TestUpdateVhost` |
| Information leak | `/healthz` without version or error details; internal API errors only in the service log; `system.Error` without arguments | `web.healthHandler`, `internal/api`, `internal/system` |

## 9. Internal and external communications

| Link | Transport | Authentication |
|---|---|---|
| Panel → `w3panel-api` (`/api/v1/` relay) | HTTPS on loopback | the panel only accepts the peer that presents the public key of the panel certificate (`relayPeerKey`), strips cookies and client address headers, sets `X-Forwarded-For` and the token `api.RelayToken`; no relay over plain HTTP (`internal/panel/apirelay.go`) |
| Panel → Adminer | FastCGI over Unix socket `/run/w3panel-adminer/php-fpm.sock` | group `w3panel-adminer`; automatic login prepared by the panel (`internal/adminer`, `internal/fastcgi`) |
| Panel → ACME-DNS | API over Unix socket `/run/w3panel-acmedns/api.sock` (0660) | group `w3panel-acmedns` |
| External modules → panel | HTTP over Unix socket `/run/w3panel/modcore.sock` (0666) | account of the process (`SO_PEERCRED`): only `w3panel-mod-*` accounts pass, before anything is read; approved permissions reread on each call (`internal/extmodule/host`) |
| `w3panel-api` → panel (routes of external modules) | HTTP over Unix socket `/run/w3panel/extapi.sock` (0600) | `wpanel` account only (`SO_PEERCRED`); the API has already checked the key, the scope, the role, the site and the body, the panel rereads the account and the state of the module (`internal/extmodule/host/relay.go`) |
| nginx → panel (MCP access through the domain of a site) | HTTP over Unix socket `/run/w3panel/site-mcp.sock` (0666) | `www-data` account only (`SO_PEERCRED`), before anything is read; exact path `/mcp`, then token of the customer of the site. nginx sets the address of the client and the identifier of the site, and empties `Cookie` (`internal/sitemcp`, `vhost.SiteMCPBlock`) |
| Sites → ClamAV relay | socket `/run/w3panel-clamav/clamd.sock` (group `w3panel-sites`) | only scan commands are passed on (`internal/clamrelay`) |
| nginx → PHP-FPM, Redis, applications | per-site Unix sockets | socket permissions and group; application gateway held by root (`w3panel-app@.socket`) |
| Panel → SQL servers | TCP or socket; certificate authority checked for a remote server | panel account (MariaDB) or role `w3panel` (PostgreSQL, `scram-sha-256`) |
| Alerts | SMTP (TLS 1.2 minimum, `internal/alerts/smtp.go`, authentication PLAIN, LOGIN, XOAUTH2, OAUTHBEARER), signed HTTPS webhook | secrets encrypted with `app_secret` |
| Let's Encrypt | HTTPS to `app.acme_directory_url` (HTTPS enforced by `config.Validate`) | ACME account |
| Version check | HTTPS to `app.version_check_url` (empty: no call) | none |
| APT repositories | deb822 sources with `Signed-By` (`internal/repos`) | fingerprints of the primary keys compared with the catalog (`repos.PrimaryFingerprints`); signatures verified by APT |

`w3paneld` has no network access (`PrivateNetwork=yes`, `IPAddressDeny=any`).

## 10. Logging of sensitive operations

- **Panel audit log**: table `event` (date, account, role, event name, JSON data, address, agent),
  written by `account.RecordEvent`; the write does not follow the cancellation of the request (bounded to 10 s). Event
  names are constants in the code (`LOGIN`, `USER_PASSWORD_CHANGE`, `USER_MFA_ENABLE`, `ADMIN_USER_UPDATE`,
  `SITE_DELETE`, `MODULE_ENABLE`, `MCP_TOKEN_REVOKED`…). Viewing: events page of the administration area,
  API with the `events:read` scope. Purge: `w3panel db purge-events` (365 days by the cron job).
- **API request log**: table `api_audit` of the API database (key, method, path, status, address,
  duration, request identifier), retention `api.audit_retention_days` (90 days).
- **Logs page**: exports are written to the audit log (`LOGS_EXPORT`); rights, masking and reading without a path in
  [logs.md](../modules/logs.md#10-security).
- **MCP module**: history of each token's calls and `MCP_TOKEN_*` events (`internal/modules/mcp/journal.go`).
- **Service log**: `slog` to the systemd journal; one line per request (`web.accessLog`: address,
  method, path, status, size, duration, request identifier); system commands at `debug` level (name, identity, code, duration, never the
  arguments outside simulation).

## 11. Limits and findings

Findings made while checking the code for this document:

- Encrypting the secrets in the database protects a copy of the database that leaves the server **alone**. It does not
  protect against a compromised `wpanel` or root account, nor a full image of the server: `app_secret` is there too.
  Database copies made before the conversion keep their secrets in plain text (L398).
- Panel login **failures** are not recorded in the `event` table (only a successful `LOGIN` is); they
  only leave an access line `POST /login` and the limiter's in-memory state, lost on restart.
- The Swagger UI page of `/api/docs/` allows `style-src 'unsafe-inline'` (`internal/api/openapi.go`); the rest of the
  panel does not.
- `Strict-Transport-Security` has neither `includeSubDomains` nor `preload` (choice made in the code, `web.securityHeaders`).

Known limits already recorded in [limits-and-findings.md](../development/limits-and-findings.md):
L160 (`vhosts:write` scope), L162 (partial hardening of the panel and API units), L243 and L245 (what a
compromised `wpanel` account can do), L322 (shell of the site account), L356 (`NoNewPrivileges` of the sites' PHP-FPM), C12 and
Q3 (producer of the autologin tokens), L417 (what the signature of the versions does not protect).

Signed versions: `SHA256SUMS` is signed in Ed25519 with a key that stays with the publisher; `w3panel-update` and the
`install` script refuse a version without a valid signature ([updating](../installation/installation.md#updating)).

## 12. Recommendations

These points are not implemented; they are proposed in light of the findings in §11.

- **Recommendation**: record login failures and limiter blocks in the audit log, for
  after-the-fact analysis.
