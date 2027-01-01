# Web panel core

**English** · [Français](../../fr/modules/doc_noyau-panneau.md)

This document describes the packages that run the W3Panel web panel (`w3panel serve`): assembly and startup, HTTP server, page rendering, translations, sessions, authentication, accounts, and the organization of the large `internal/panel` package. The business use cases (sites, certificates, databases…) are described in the other documents of `modules/`; the execution of system commands in [root-system.md](root-system.md).

Contents:

1. [Overview](#1-overview)
2. [internal/app: assembly](#2-internalapp-assembly)
3. [internal/services: shared use cases](#3-internalservices-shared-use-cases)
4. [internal/config: configuration](#4-internalconfig-configuration)
5. [internal/httpserver and internal/lifecycle: serving and shutdown](#5-internalhttpserver-and-internallifecycle-serving-and-shutdown)
6. [internal/web: router and common middleware](#6-internalweb-router-and-common-middleware)
7. [internal/frontend: embedded frontend](#7-internalfrontend-embedded-frontend)
8. [internal/view: template rendering](#8-internalview-template-rendering)
9. [internal/i18n: translations](#9-internali18n-translations)
10. [internal/routes: named route table](#10-internalroutes-named-route-table)
11. [internal/form and internal/validate: forms](#11-internalform-and-internalvalidate-forms)
12. [internal/session: sessions and CSRF tokens](#12-internalsession-sessions-and-csrf-tokens)
13. [internal/auth: passwords, TOTP, limiter](#13-internalauth-passwords-totp-limiter)
14. [internal/account: accounts, roles, audit log](#14-internalaccount-accounts-roles-audit-log)
15. [internal/panel: the pages](#15-internalpanel-the-pages)
16. [Small packages: uiskin, qrcode, secret](#16-small-packages-uiskin-qrcode-secret)
17. [Discrepancies found](#17-discrepancies-found)

## 1. Overview

The `w3panel` binary (`cmd/w3panel/main.go`) runs `app.Serve` for the `serve` command, with a context canceled by `SIGINT` or `SIGTERM` (`signal.NotifyContext`). The panel serves HTTPS itself (port `:8443` by default), with no nginx in front.

A request goes through, from the outside in:

```text
web.recoverPanics → web.clientIP → web.accessLog → web.securityHeaders
  → panel.Handler (routing) ────┬─ /api/v1/…            → panel.APIRelay (to w3panel-api)
                                ├─ module entry point   → module (e.g. /mcp), activation guard
                                ├─ /api/docs/…          → API documentation
                                └─ rest: BasicAuthGuard (if configured) → limitBody (4 MiB)
                                     → localeMiddleware → session.Middleware → panel.firewall
                                     → http.ServeMux (routes from web.New and panel.Register)
```

Shutdown is handled by `httpserver.Serve` and `lifecycle.Tasks` (§ 5).

## 2. internal/app: assembly

`internal/app` assembles the components for each command of the binary; it contains no business rule.

| Function | File | Command or use |
|---|---|---|
| `Serve(ctx, cfg, version, logw)` | `app.go` | `w3panel serve` |
| `DBCheck`, `DBMigrate`, `DBBackup`, `DBSnapshot` | `app.go` | `w3panel db check`, `db migrate [--create]`, `db backup`, `db snapshot` |
| `DBRegisterServer`, `DBPurgeEvents` | `dbserver.go` | `w3panel db register-server`, `db purge-events` |
| `DBEncryptSecrets` | `encryptsecrets.go` | `w3panel db encrypt-secrets` |
| `MetricsSiteDisk` | `sitemetrics.go` | `w3panel metrics site-disk` (daily cron) |
| `ServeAPI`, `NewAPIServer`, `OpenAPIStore` | `api.go` | `w3panel-api serve`; the API's own database |
| `RunCtl` | `ctl.go` | `wpanelctl` (see [cli.md](../api/cli.md)) |
| `NewRunner(cfg, log)` | `app.go` | shared `system.Exec` (sudo, closed lists, dry run) |
| `NewLogger(cfg.Log, w)` | `app.go` | `slog` logger (text or JSON) on standard error, picked up by journald |

### 2.1 Panel startup (`app.serve`)

Any error stops startup before the first connection is accepted. In order:

1. `slog` logger set as default (`slog.SetDefault`).
2. Application secret read by `cfg.LoadSecret()` (rejected if world-readable or empty), then `secret.New`.
3. Panel database opened (`store.Open`); refused if migrations are pending ("w3panel db migrate") or if `store.Check` finds a schema discrepancy (each discrepancy logged at Error level).
4. API database opened by `OpenAPIStore`: the only optional dependency; on failure, Warn "base de l'API indisponible" (API database unavailable) and the API keys page is disabled.
5. `httpserver.Settings` built from `[server]`, with a `lifecycle.Tasks` and an `UndoTimeout` of 30 s (`panelUndoTimeout`).
6. TLS: `tlsconf.NewManager` (main certificate), custom domain certificate added if present (failure: Warn, not fatal), reload watched (`mgr.Watch`). In plain HTTP: Warn.
7. Templates: `view.New(version)`, then `engine.CheckAll()` compiles all templates (an invalid template prevents startup).
8. `services.Build` (§ 3); Login Protection loaded (`loginprotection.Load`) into an `auth.Limiter`; session store (`session.NewStore`, `SetSecret`).
9. Construction of `panel.Panel` (§ 15.1) then `useServices` (shared services).
10. Background tasks of the process: sending alerts (`alerts.Service.Run`), tracking application updates (`WatchAppOperations`), site uptime probe (`uptime.Checker.Run`, every minute).
11. Adminer relay (`adminer.Gateway`, FastCGI on `app.adminer_socket`) if configured.
12. `web.New` (§ 6), `httpserver.Listen` then `httpserver.Serve`.

Event: a failed database copy (`DBBackup`) adds a critical notification (`notify.Add`, subject `PanelDBBackupFailedSubject`); a success is recorded by `taskstate.Succeeded`. `DBMigrate` also applies the migrations of enabled modules (`module.Manager.MigrateEnabled`) and removes the setup token as soon as an account exists.

## 3. internal/services: shared use cases

`services.Build(cfg, db, run, secretValue, log)` builds, only once, the use cases shared by the panel, the API and `wpanelctl`, so that the three paths produce the same effects. The `Services` struct exposes: `Databases` (nil without a secret), `Ops` (`siteops.Ops`), `Sites` (`sitecreate.Creator`, lock next to the database), `Certs`, `ACMEDNS`, `CustomDomain` (only in HTTPS with a custom domain certificate), `Backup`, `RemoteBackup`, `Cloudflare`, `Firewall`, `Host`, `Dumps`, `PageCache`, `SiteUsers`, `CronJobs`, `SiteSecurity`, `WAF`, `Cloud`, `CloudSpecs`, `AliasCerts`.

Links set up by `Build`:

- `Ops.OnDelete` receives `ACMEDNS.SiteDeleted` and `PageCache.SiteDeleted` (cleanup when a site is deleted);
- `Cloudflare.AfterUpdate = Firewall.SyncCloudflare` (firewall reset to the new ranges);
- `AliasCerts` runs `Certs.AliasesChanged` in the background (15 min at most); failure logged at Warn level.

`services.RemoteBackup` builds the remote backup (lock `remote-backup.lock` next to the database); `services.ListenPort` reads the port of a listen address.

## 4. internal/config: configuration

`config.Load(path, env)` applies, in order: default values (`config.Default`), TOML file (`--config`, otherwise `W3PANEL_CONFIG`, otherwise `/etc/w3panel/config.toml`, which may be missing if it was not designated), then `W3PANEL_*` variables. The file is strict: an unknown key is an error. `Config.Validate` checks consistency (listen addresses, `plain_http` limited to `""`, `dev` on loopback, or `proxy` with `trusted_proxies`, mandatory paths, log levels). Sections: `[server]` (and `[server.tls]`), `[database]`, `[log]`, `[app]`, `[system]`, `[api]`.

Useful methods: `Server.TLSEnabled()`, `Server.TrustedProxyPrefixes()`, `Server.ReadHeaderTimeout()` and following, `Database.BusyTimeout()`, `Config.LoadSecret()`, `App.TemplatesDir()`, `Log.Logger(w)`.

Each setting is described in [configuration.md](../configuration/configuration.md).

## 5. internal/httpserver and internal/lifecycle: serving and shutdown

`httpserver.Listen(ctx, addr)` opens the port first (a busy port is reported at startup). `httpserver.Serve(ctx, ln, handler, settings, log)` creates an `http.Server` with `ReadHeaderTimeout`, `ReadTimeout` and `WriteTimeout` equal to `RequestTimeout` (slow reading of a body is bounded), `IdleTimeout`, `MaxHeaderBytes`, and serves over TLS if `Settings.TLS` is not nil (HTTP/2 enabled). Logs: Info "panneau à l'écoute" (panel listening; address, protocol), Info "arrêt demandé" (shutdown requested).

`lifecycle.Tasks` tracks the work that must finish or be undone before exit: `Track()` counts a request, `Go(f)` starts a background task, `Context()` is the base context of requests. This context is **not** canceled on the signal. On shutdown (`drain` in `httpserver`):

1. no more new connections;
2. requests and tasks have `server.shutdown_timeout_secs` (20 s by default) to finish;
3. the shared context is canceled: the running system command receives `SIGTERM`, the operation's undo stack undoes what was done;
4. the process waits for these rollbacks for at most `UndoTimeout` (30 s) (`Tasks.Drain`), then closes the remaining connections.

`TimeoutStopSec=70` in `w3panel.service` covers these delays. Without `Tasks` (API), requests are never canceled and the process exits at the end of the delay.

## 6. internal/web: router and common middleware

`web.New(web.Options)` builds the complete HTTP handler on a standard library `http.ServeMux` (patterns with method: an undeclared method on a known path answers 405).

| Element | Behavior |
|---|---|
| `GET /healthz` | state of each `web.Probe` (the panel passes `store.Probe`) within 3 s: `{"status":"ok","checks":{"database":"ok"}}` or 503 `"error"`; neither version nor error detail (logged at Warn level) |
| `GET /assets/…` | files of the embedded frontend (`frontend.Assets`); non-canonical paths and hidden files refused; one-year cache and `immutable` for `build/` (fingerprinted names), otherwise 30 days; 404 for everything if the frontend is not built |
| `GET /robots.txt` | `Disallow: /` |
| `securityHeaders` | `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: same-origin`, `Strict-Transport-Security` in HTTPS |
| `accessLog` | one Info line "requête" (request) per request (`méthode`, `chemin` without the query string, `statut`, `octets`, `durée_ms`); the request logger carries the `ip` |
| `clientIP` | `ResolveClientIP`: `X-Forwarded-For` read only from `server.trusted_proxies`, first untrusted address starting from the right; then `CloudflareClientIP`: `CF-Connecting-IP` trusted only if the connection comes from a Cloudflare range |
| `recoverPanics` | a panic becomes a 500 without detail; Error "panique dans un gestionnaire HTTP" (panic in an HTTP handler) with the stack |

Access from a handler: `web.ClientIP(ctx)`, `web.LoggerFrom(ctx)` (the request logger, to be used for any request-related message).

## 7. internal/frontend: embedded frontend

The frontend is built by Vite from `web/` (`npm run build`, or `make front`) into `internal/frontend/dist`, then embedded in the binary with `embed`: `frontend.Templates()` (templates, root `Admin/`, `Frontend/`, `Layout/`, `UI/`…) and `frontend.Assets()` (resources served under `/assets/`). Without a build, the folders contain only `.keep` and both functions return `frontend.ErrNotBuilt`: the panel then refuses to start (`view.New`). `dist/build.json` (`frontend.Stamp`, read by `ReadStamp`) holds the source fingerprint (`SourceDigest`, SHA-256 of the files in `web/` excluding `node_modules`), the number of templates and the entry points; tests use it to detect a frontend that was not rebuilt.

## 8. internal/view: template rendering

Templates (Twig syntax) are rendered by gonja v2. `view.New(version)` prepares a `view.Engine`: translation catalog, HTML auto-escaping, filters `date`, `json_encode`, `json_attr`, `trans`, test `empty`. Compiled templates are cached (`Engine.template`). `Engine.CheckAll()` compiles them all at startup. `Engine.IsModern(name)` tells whether a template extends `Layout/base.html.twig` (the page then gets the strict CSP, § 15.5).

`Engine.Render(w, name, req, data)` renders a template with the request's global variables (`view.Request`) and the page data. `view.Request` carries: `Locale`, `CSRFToken`, `Role`, `User`, `Cookies`, `Flashes`, `DarkMode`, `Skin`, `Instance`, `AdminArea`, `Controller` (sub-renders), `WAFAllowed`, `WAFGlobalAllowed`, `ModuleTabs`, `SiteActions`.

Functions and variables available in templates (`Engine.globals`):

| Name | Role |
|---|---|
| `t(message, params)` | translation from the `messages` domain; translated text not escaped, parameters escaped |
| `path(route, params)` | URL of a named route (`routes.Path`) |
| `asset(p)` | `p?v=<version>` |
| `csrf_token(id)` | session CSRF token for the identifier `id` |
| `is_granted(role)` | exact role comparison (no hierarchy) |
| `constant(name)` | value from `view.Constants` (certificate types, roles, severities…); unknown name: rendering error |
| `qr_code_data_uri(text)` | SVG QR code as a `data:` URI (`internal/qrcode`) |
| `form_start`, `form_end`, `form_widget`, `form_errors`, `form_label` | rendering of `internal/form` forms; `form_end` adds the CSRF token |
| `render_controller(name)` | sub-render (footer, announcement, unread notifications) provided by `panel.subRequest` |
| `zfsAvailable`, `wafAllowed`, `wafGlobalAllowed`, `moduleSiteTabs`, `siteActions`, `isMGT`, `iif`, `formatEventData` | display helpers |
| `app`, `app_version`, `instance`, `isDarkMode`, `uiSkin` | user, locale, cookies, flash messages; version; server information; theme |

Rules for data passed to templates (comment in `view.go`): no nested nil value (gonja fails on the attribute of a missing value) and exact types for values compared with constants.

## 9. internal/i18n: translations

Translations are embedded XLIFF 1.2 files (`internal/i18n/translations/<domain>.<locale>.xlf`): domains `messages` (33 languages), `validators` (33) and `security` (login messages). The key is the English source text.

- `i18n.Locales`: allowlist and order of the language selector (33 locales); `i18n.Known(code)`, `i18n.RTL(code)` (`ar`, `fa`, `he`); `i18n.DefaultLocale = "en"`.
- `i18n.Default()` loads the catalog once; `Catalog.Trans(id, domain, locale, params)` looks in the locale, its parents (`pt_BR` then `pt`), then `en`, picks the plural form if `%count%` is given, then replaces the parameters (exact keys, longest first). A missing text is rendered as is.
- `Catalog.TransValidation(msg, locale)`: `messages`, then `validators`, then the length messages of `internal/validate` recognized by their shape.

Adding labels follows the project rule: a new sentence must be present in the XLIFF files (tests `phrases_test.go` and `extract_test.go`).

## 10. internal/routes: named route table

`routes.table` (`internal/routes/table.go`, maintained by hand) maps a name (`wpanel_site`, `wpanel_site_settings`…) to a pattern (`/site/{domainName}/settings`). It is used by `path()` in templates: `routes.Path(name, params)` fills in the path parameters (empty value or value containing `/` refused) and puts the others in the query string, sorted. `routes.All()` and `routes.Get(name)` are used by tests. The table does **not** drive handler registration: the panel declares its routes itself (§ 15.2), and not all recent pages are in it. `TestEveryRouteIsServed` (`internal/panel/coverage_test.go`) checks that every route in the table is served.

## 11. internal/form and internal/validate: forms

`internal/form` produces the forms' HTML and reads posted values:

- `form.New(name, action)` creates a `*form.Form`; `Add(&form.Field{…})` adds a field (`Text`, `Password`, `Email`, `Integer`, `Number`, `URL`, `Textarea`, `Checkbox`, `Choice`, `Hidden`, `Submit`, `Button`);
- field names `<form>[<field>]`, identifiers `<form>_<field>` (the pages' JavaScript depends on them);
- `Submitted(r)`: the request carries this form; `Bind(r, valid)` reads the values (text stripped of leading and trailing Unicode spaces and control characters; passwords left intact) and checks the CSRF token `<form>[_token]` if `CSRFID` is set (otherwise global error "The CSRF token is invalid…");
- `Valid()`, `ErrorMessages(tr)`, rendering through `Start`, `End`, `Widget`, `LabelHTML`, `ErrorsHTML`.

`internal/validate` provides the constraints: `validate.Check(validate.Of(s), rules…)` with `NotBlank`, `NotNull`, `MinLength(n)`, `MaxLength(n)`, `MaxBytes(n)`, `Matches(re)`, `Email`. Messages are the English texts (`MsgNotBlank`…), translated at render time by `TransValidation`.

## 12. internal/session: sessions and CSRF tokens

| Element | Value |
|---|---|
| Cookie | `__Host-w3panel_session` in HTTPS (`HostCookieName`: `Secure`, no `Domain`, path `/`), `w3panel_session` in development HTTP; `HttpOnly`, `SameSite=Lax` |
| Identifier | 256 random bits, stored only hashed (SHA-256) in the `w3panel_session` table (`id_hash`, `data` JSON, `created_at`, `last_seen_at`) |
| Expiration | 24 h of inactivity (`DefaultIdle`), 7 days absolute (`DefaultAbsolute`); `last_seen_at` updated at most once per minute |
| Anonymous session | nothing in the database: content sealed in the cookie (AES-256-GCM, key derived from the application secret by `Store.SetSecret`, prefix `a.`, 3,800 bytes at most); moves to the database under a new identifier as soon as a user is attached to it |
| Contents (`session.Data`) | `UserID`, `MFAPending`, `CSRFKey`, `Locale`, `Flashes`, `Values` (return address, login error…) |

`session.Middleware(store, secure, log)` loads the session from the cookie (or creates one) and saves it just before the headers are sent (`commitWriter`); an old cookie without the `__Host-` prefix is erased in HTTPS, never read. In a handler: `session.From(ctx)`, `session.Rotate(ctx)` (new identifier at login and at MFA validation), `session.Destroy(ctx)`. `Store.DestroyOthers`, `DestroyAll` (password change, account deletion) and `CleanUp` (purge, run by the CLI with 48 h) complete the set.

CSRF tokens: `Session.CSRFToken(id)` = HMAC-SHA256 of the form identifier under the session's CSRF key; `Session.ValidCSRF(id, token)` compares in constant time. There is no global CSRF middleware: each POST handler checks the token, through `form.Form.Bind` (field `<form>[_token]`) or directly (`s.ValidCSRF(…, r.PostFormValue("_token"))`; `_csrf_token` with the identifier `authenticate` for login).

Flash messages: `Session.AddFlash(type, message)` (`success`, `danger`, `warning`, `info`), read once by `TakeFlashes` at the next render.

## 13. internal/auth: passwords, TOTP, limiter

- **Passwords** (`password.go`): `HashPassword` produces an Argon2id in PHC format (m = 64 MiB, t = 4, p = 1, 16-byte salt); `VerifyPassword(hash, plain)` accepts Argon2id and bcrypt (`$2…`, password longer than 72 bytes or containing NUL replaced by `base64(sha512(…))`) and returns `needsRehash` when the hash is not an Argon2id with the current parameters (rewritten on successful login). Empty password or password longer than 4,096 bytes refused; unknown format: `ErrUnsupportedHash`. Concurrent computations are limited (`hashSlots`, at least 2, otherwise the number of processors).
- **TOTP** (`totp.go`): HMAC-SHA1, 30 s step, 6 digits, 16-character base32 secret (`NewTOTPSecret`), ±2 steps tolerance; `VerifyTOTP(secret, code, now, lastStep)` refuses a step already used; `TOTPURI` builds the `otpauth://` URI.
- **Limiter** (`ratelimit.go`): in-memory `auth.Limiter` (a restart resets the counters), 5 failures in 15 min block for 15 min by default (`NewLimiter`), thresholds changed live by `SetPolicy` (Security > Login Protection). `Reserve(now, keys…)` counts the attempt **before** verification and refuses if a key is blocked; `Succeed` clears; `Blocks`, `Clear` are used by the blocks page.

## 14. internal/account: accounts, roles, audit log

Roles (only one per account, column `user.role`):

| Constant | Value | Label | Access |
|---|---|---|---|
| `RoleAdmin` | `ROLE_ADMIN` | Admin | everything, `/admin` area included |
| `RoleSiteManager` | `ROLE_SITE_MANAGER` | Site Manager | all sites (`SeesAllSites`), creation and deletion (`CanDeleteSites`); in `/admin`, only `GET /admin/site-usage` |
| `RoleUser` | `ROLE_USER` | Customer | only their own sites (table `user_sites`); cannot delete a site |

Main functions:

- `account.Service.Login(ctx, name, password, client)`: limiter consulted first (keys `login-user-ip:<hashed name>|<ip>`, `login-ip:<ip>` except loopback, an IPv6 address counting for its /64, `login-user:<hashed name>` with a threshold of 50), dummy hash compared for a missing or disabled account (same duration), `ErrBadCredentials` without distinguishing the cases, `ErrThrottled` if blocked, hash rewritten if needed, event `LOGIN`. Addresses exempted in Login Protection (`Service.Exempt`) only have an account-specific key, capped at 50.
- `Service.VerifyMFA`: TOTP code, replay protection through the `w3panel_mfa_state` table (conditional update), limited like login (`ErrBadMFACode`). The secret, encrypted in the database (`Service.Cipher`), is only decrypted here; unreadable: error, login refused.
- `Service.VerifyCurrentPassword` (reauthentication), `BlockedAddresses`, `UnblockAddress`, `ThrottleMinutes`.
- `Repo`: `ByUserName`, `ByID`, `Count`, `List`, `AdminList`, `SitesOf`, `SetMFA`, `SetPasswordHash`, `DeleteUser` (refuses the last active administrator, `ErrLastAdmin`; closes the account's sessions in the same transaction; then erases its active API keys through `KeyRevoker.RevokeUser`).
- Creation: `NewUser` (`Normalize`, `Validate`, `ValidateFor`), `CreateFirstAdmin` (`BEGIN IMMEDIATE` transaction, `ErrNotFirstUser` for a second submission), `CreateUser`, `UpdateUser`, `ResolveSites` (a customer must keep at least one existing site; a site has only one customer: `ErrSiteTaken`), `SaveSettings`, `Service.EnableMFA` (encrypts the secret).

**Audit log**: `account.RecordEvent(ctx, db, account.Event{…})` writes a row in the `event` table (`created_at`, `user_name`, `user_role`, `event_name`, `event_data` as JSON, `source_ip_address`, `user_agent`). The write does not follow context cancellation (10 s bound). Event names of the package: `LOGIN`, `USER_PASSWORD_CHANGE`, `USER_EMAIL_CHANGE`, `USER_MFA_ENABLE`, `USER_MFA_DISABLE`, `ADMIN_USER_UPDATE`; the other packages and `internal/panel` define their own (§ 15.6). `account.Events(ctx, db, filter)` reads them back for the `/admin/events` page.

## 15. internal/panel: the pages

`internal/panel` (about 18,000 lines excluding tests, about a hundred files) contains the panel's HTTP handlers. Business rules stay in the use case packages; a handler reads the request, checks access and the CSRF token, calls the use case, logs and renders the page.

### 15.1 The `Panel` struct

`panel.Panel` (`panel.go`) groups the dependencies, filled in by `app.serve`: `DB`, `Sessions`, `Accounts`, `View`, `Log`, `System` (`system.Runner`), `Tasks`, `Secure` (HTTPS cookies), `TokenDir` (autologin), `SetupTokenFile` (setup token), paths (`PHPDir`, `BinDir`, `VhostDir`, `ResourcesDir`), shared services (`Databases`, `Certs`, `ACMEDNS`, `CustomDomain`, `RemoteBackup`, `Cloud`, `CloudSpecs`, `Cloudflare`, `Firewall`, `Host`), `Adminer`, `BasicAuth`, `LoginExceptions`, `APIKeys`, `APIRelay`, `Alerts`, `VersionCheck`, `Instance`, `Modules`, `Now`. Several nil fields are created on demand (`PHPVersions`, `PGInstall`, `Antivirus`, `Applications`…); others are used only in tests (`DiskTotal`, `LookupUser`, `SSHConfig`, private fields).

### 15.2 Route registration

`Panel.Register(mux)` (`auth.go`) declares the login routes (`/login`, `/login/mfa`, `/logout`, `/autologin`, `/locale/change`, `GET /{$}`, `/admin/user/creation`), then calls one `register…Pages(mux)` function per domain, and registers the modules last (`registerModulePages`). Each route carries its method (`"GET /site/{domainName}/vhost"`): another method answers 405. The panel serves about 250 patterns.

| Group | Prefixes | Files |
|---|---|---|
| login, first administrator | `/login`, `/login/mfa`, `/logout`, `/autologin`, `/locale/change`, `/admin/user/creation` | `auth.go`, `admincreation.go`, `loginlimit.go` |
| logged-in account | `/dashboard`, `/settings`, `/settings/theme`, `/security…`, `/user/security/disable/mfa`, `/announcement/read` | `userpages.go`, `usertheme.go`, `dashboard.go` |
| site list and creation | `/`, `/site/new…`, `/site/installed/wordpress` | `auth.go` (`sites`), `newsite.go`, `wordpress.go` |
| site page | `/site/{domainName}`, `…/settings`, `…/vhost`, `…/domains`, `…/users`, `…/actions…`, `/admin/site/{domainName}/suspend\|reactivate` | `sitepages.go`, `sitesettings.go`, `sitedomains.go`, `siteredis.go`, `sitelogin.go`, `ftpaccounts.go`, `accountreveal.go`, `siteactions.go`, `sitesuspend.go`, `diskquotabanner.go` |
| site databases | `/site/{domainName}/database…`, `…/databases/sqlite…`, `/pma…`, `/adminer/` | `databasepages.go`, `sitesqlite.go`, `adminer.go` |
| certificates | `/site/{domainName}/certificate…`, `…/lets-encrypt-…` | `certificates.go`, `letsencryptdns.go`, `letsencryptacmedns.go` |
| site security and protection | `/site/{domainName}/security…`, `…/protection…`, `…/firewall…` | `security.go`, `protection.go`, `sitewaf.go`, `antivirus_site.go` |
| accounts and cron jobs | `/site/{domainName}/user/`, `…/cron-job…` | `siteusers.go` |
| cache, logs, files | `/site/{domainName}/cache…`, `…/logs`, `…/file-manager…` | `pagecache.go`, `logs.go`, `filemanager.go`, `siteconversion.go` |
| administration: accounts, log | `/admin/users`, `/admin/user/…`, `/admin/events`, `/admin/notification…` | `adminusers.go`, `adminevents.go` |
| structured logs | `/admin/logs…`, `/site/{domainName}/logs/{events,query,counts,stream,export}` | `adminlogs.go` |
| administration: instance and settings | `/admin/services`, `/admin/instance/…`, `/admin/settings/basic-auth`, `/admin/settings…` (Redis, SSH, Applications, Resources, Nginx, ACME-DNS, alerts, SMTP) | `admininstance.go`, `adminserver.go`, `adminssh.go`, `adminapplications.go`, `adminappupgrade.go`, `adminresources.go`, `adminnginx.go`, `adminacmedns.go`, `adminsettings.go`, `adminalerts.go`, `version.go` |
| administration: security | `/admin/firewall…`, `/admin/database-server…`, `/admin/security/clamav…`, `/admin/security/login-protection…` | `adminsecurity.go`, `antivirus.go`, `loginprotection.go` |
| administration: software | `/admin/php-versions…`, `/admin/postgresql/…` | `phpversions.go`, `postgresql.go` |
| administration: backups, snapshots, metrics | `/admin/remote-backup…`, `/admin/cloud-snapshots…`, `/admin/<provider>/…`, `/admin/site-usage` | `remotebackup.go`, `remoterestore.go`, `cloudsnapshots.go`, `cloud.go`, `sitemetrics.go` |
| API keys | `/admin/api-keys…` | `adminapikeys.go`, `apiendpoints.go` |
| server protection | `/application-firewall`, `/protection…` | `wafadmin.go` |
| modules | `/admin/modules`, pages and tabs declared by each module, public entry points | `modules.go`, `modulesite.go`, `modulefiles.go`, `modulesettings.go`, `moduleendpoint.go` |
| API relay and documentation | `/api/v1/…`, `/api/docs/…` | `apirelay.go`, `apiendpoints.go` |

Modules declare their pages through `module.PanelModule.RegisterPanel(host)`; `moduleHost.HandleFunc` checks the pattern (`module.CheckPagePattern`, the module's own prefix) and puts each page behind the activation guard: module disabled, or not allowed for the site, 404. See [optional-modules.md](optional-modules.md).

### 15.3 Panel middleware

`Panel.Handler(mux)` assembles, from the outside in:

1. **Routing**: `/api/v1/…` to `APIRelay` (if configured), exact address of a module entry point (`moduleEndpoints`), `/api/docs/…` to the documentation; these paths are handled **before** HTTP authentication, the session and the panel login, because they authenticate each request themselves.
2. **`BasicAuthGuard`** (if `app.basic_auth_file` is set): file missing, open access; present, credentials required (limited by an `auth.Limiter`); unreadable, access denied.
3. **`limitBody`**: body limited to 4 MiB (`maxBody`), except for the file manager and Adminer (bodies relayed as is; **Not verified**: the limit applied downstream to these two paths) and the import of a dump (`isDumpImport`: 1 GiB, limit set by `databaseDumpImport`).
4. **`localeMiddleware`**: `locale` parameter (query, or urlencoded form), otherwise `locale` cookie, otherwise `en`; cookie rewritten except for public resources; `panel.Locale(ctx)`.
5. **`session.Middleware`** (§ 12).
6. **`firewall`**: general access control (§ 15.4).

### 15.4 Access control

`Panel.firewall` (`panel.go`):

- public resources (`/assets/`, `/healthz`, `/robots.txt`): pass;
- empty `user` table: redirect to `/admin/user/creation` (creation of the first administrator, setup token required);
- session of a deleted or disabled account: destroyed;
- MFA pending: everything is sent to `/login/mfa` (except `/logout`);
- public paths (`publicPaths`: `/login`, `/login/mfa`, `/autologin`, `/admin/user/creation`, `/locale/change`, `/pma/logout`, `/logout`): pass;
- not logged in: requested address kept in the session (`target_path`, GET only, bounded length), redirect to `/login`;
- `/admin` and `/admin/…`: `ROLE_ADMIN` only, except `GET /admin/site-usage` for the site manager (`siteManagerAllowed`); refusal: `denied` sends back to the previous panel page, otherwise `/`.

The logged-in user is read by `panel.CurrentUser(ctx)`. Finer checks, done by the handlers:

- **site**: `Panel.loadSite(w, r)` reads `{domainName}`, applies `site.Repo.CanAccess(ctx, user, site)` (all sites for administrator and manager, those in `user_sites` for a customer) and redirects to `/` if the site is unknown or forbidden, without distinguishing the two cases; a former primary domain redirects (301) to the current primary domain;
- **per feature**: `wafGlobalAllowed` (server protection, administrator only), `canManageWAF`, `apiKeysAllowed`, `alertsAllowed`, `sitePasswordAllowed`, `User.CanDeleteSites()`…;
- the tests `TestAdminRoutesRefuseNonAdmins` and `TestSiteRoutesRefuseUnassignedUser` (`accessmatrix_test.go`) go through all served routes and check the refusals without any system command being run.

### 15.5 Rendering and responses

- `Panel.render(w, r, template, data)`, `renderWithStatus`, `renderPage`: rendering into a buffer (a rendering error gives a clean 500), `Content-Type: text/html; charset=UTF-8`, `Cache-Control: no-store`, and for templates of the new interface the `ModernCSP` CSP (`default-src 'self'`, no inline script or style; `CSPWithStyleNonce` additionally allows `<style>` elements carrying a nonce, for the Console module page: `moduleHost.RenderSiteWithStyleNonce`). The disk quota banner is added to site pages (`addDiskQuotaBanner`).
- `Panel.request(r)` builds the `view.Request` (user, locale, flash, account theme via `uiskin.Get`, CSRF token, module tabs, site actions).
- `Panel.subRequest` provides the sub-renders `W3Panel\UI::footer`, `W3Panel\UI::announcement` and the unread notifications.
- `Panel.renderInternalError`: Error "erreur interne" (internal error) in the request logger, then 500 without detail.
- `Panel.actionFailed(r, err)`: Error "action sur un site" (site action) and translated `danger` flash message ("An error has occurred, error message: …").
- `Panel.translator(r)`: translation function for forms in the request's language.

### 15.6 Events and background tasks

- **Audit log**: `Panel.audit(r, name, data)` (`sitesettings.go`) calls `account.RecordEvent` on behalf of the logged-in user, with their address and user agent; a failed write is logged at Error level without making the action fail. Names are constants (`EventSiteAccess`, `EventPageCachePurge`, `EventLoginProtectionSSH`, `EventAppUpgradeStart`…) or strings such as `SITE_ROOT_DIRECTORY_UPDATE`.
- **Notifications**: a failed application update adds a notification at its end (`adminappupgrade.go`, `notify.Add`); external alerts are sent by `alerts.Service` (started by `app.serve`).
- **Background tasks**: `Panel.goBackground(parent, f)` starts work after the response within `Tasks` (canceled then waited for on shutdown, § 5), keeping the request's values (logger, user). Long operations (site actions, permissions conversion, backups) publish their state, which the page rereads (e.g. `GET /site/{domainName}/actions/{id}/status`).
- **Logs**: always through `web.LoggerFrom(r.Context())`, messages in French, named attributes (`"site"`, `"erreur"`, `"module"`).

### 15.7 Adding a page

Following the package conventions:

1. Create or extend the domain's file, and its `register…Pages(mux)` function (called from `Register`, or from the group's registration function, like `registerAdminInstancePages` which calls `registerNginxPages`).
2. Declare the method in the pattern; for a site page, start with `loadSite`.
3. For a POST: check the CSRF token (`form.Form.Bind` or `session.ValidCSRF`), call the use case, `audit`, flash message, redirect.
4. Template in `web/templates/…`, labels in the XLIFF files; rebuild the frontend.
5. If the page must be reachable through `path()`, add the named route to `internal/routes/table.go`.
6. Tests: access (the tests in `accessmatrix_test.go` automatically cover new routes), CSRF, refusals.

## 16. Small packages: uiskin, qrcode, secret

- **`internal/uiskin`**: interface theme chosen by each account, closed list of 8 themes (`uiskin.Skins`: `nordique`, `ocean`, `forest`, `amethyst`, `graphite`, `ruby`, `lagoon`, `midnight`; default `nordique`), defined in `web/src/app.css` (`[data-skin="…"]`). `Get(ctx, db, userID)` (default theme if no row or on error), `Set` (table `w3panel_user_skin`), `Valid`, `ErrUnknown`. Page: `usertheme.go`.
- **`internal/qrcode`**: QR code encoder (ISO/IEC 18004) in byte mode, error correction level M, versions 1 to 20 (666 bytes at most, `ErrTooLong`), SVG rendering. `qrcode.DataURI(text)` returns `data:image/svg+xml;base64,…`, used by `qr_code_data_uri` for two-factor authentication enrollment.
- **`internal/secret`**: encryption of secrets stored in the database (passwords of SQL servers and users, secrets of the remote backup, of ACME-DNS, of alerts…), with the application secret as password. `secret.New(appSecret)` then `Cipher.Encrypt(text)` (hexadecimal) and `Cipher.Decrypt(hex)` (`ErrInvalid` if tampered with or different secret). "Defuse v2" format in password mode: `DE F5 02 00 | salt (32) | IV (16) | AES-256-CTR | HMAC-SHA256 (32)`, keys derived by PBKDF2-SHA256 (100,000 iterations) then HKDF-SHA256. `secret.Hint(v)` and `secret.Tail(v)` give the reminder of a stored secret (eight dots and the last 3 characters, from 8 characters on), used by `panel/secrethint.go`. `secret.Seal(c, text)` and `secret.Open(c, value)` (`seal.go`) add the `enc:` prefix and also read an earlier plain-text value; `ErrUnavailable` (application secret missing: replace nothing) is distinct from `ErrInvalid` (secret changed: enter again or redo). One decryption costs about 70 ms: only open a value when it is about to be used. A new secret in the database goes through `Seal`, is added to `secretColumns` (`internal/app/encryptsecrets.go`) if it ever existed in plain text, and to the test `TestNoClearSecretInDatabase` (`internal/api/routes`).

## 17. Discrepancies found

- The package comment of `internal/routes/routes.go` announces 118 routes; `table.go` contains 116. The one in `internal/web/web.go` mentions "~120 routes"; the panel declares about 250 to the `ServeMux`.
- **Not verified**: the exact list of locales of the `security` domain (58 files, more than the 33 offered locales) has not been compared with `i18n.Locales`.
