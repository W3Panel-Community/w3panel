# REST API (`w3panel-api`)

**English** · [Français](../../fr/api/doc_api-rest.md)

State checked in the code on Dec. 8, 2026 (version 0.40.2).

This document describes the internals of the W3Panel REST API and each of its routes. The usage guide (setup, security advice, explanations per resource) remains `rest-api.md`; the full specification (schemas, examples) is served by `/api/docs/`. The `w3panel-api` commands are described in `cli.md`.

## Contents

1. [Components](#components)
2. [Request processing chain](#request-processing-chain)
3. [Addresses, configuration, relay and documentation](#addresses-configuration-relay-and-documentation)
4. [Authentication and keys](#authentication-and-keys)
5. [Scopes and roles](#scopes-and-roles)
6. [Rate limits](#rate-limits)
7. [Request and response format](#request-and-response-format)
8. [Idempotency](#idempotency)
9. [Asynchronous jobs](#asynchronous-jobs)
10. [Audit](#audit)
11. [Error codes](#error-codes)
12. [Route summary table](#route-summary-table)
13. [Details by resource](#details-by-resource)
14. [curl examples](#curl-examples)
15. [Adding or changing a route](#adding-or-changing-a-route)
16. [Known limitations](#known-limitations)

## Components

| Item | Role |
|---|---|
| `cmd/w3panel-api/main.go` | binary: `serve`, `keys …`, `jobs active`, `openapi`, `version` (see `cli.md`) |
| `cmd/w3panel-api/modules_git.go` | compiles the Git module into the API (the only module that declares API routes) |
| `internal/app/api.go` | `ServeAPI` (startup), `NewAPIServer` (assembly), `OpenAPIStore` (API database and its schema) |
| `internal/api/api.go` | HTTP framework: `Route` type, `Server`, `Ctx`, envelope, pagination, filters, sorting, authentication, addresses, audit |
| `internal/api/errcodes.go` | `errorStatus` table: one HTTP status per error code; `RegisterErrorCode` for modules |
| `internal/api/idempotency.go` | `Idempotency-Key` header (`api_idempotency` table) |
| `internal/api/limit.go` | fixed one-minute window limiters |
| `internal/api/openapi.go` | OpenAPI 3.1 specification generated from the route table; embedded Swagger UI 5.34.0 (`internal/api/openapi/swaggerui`) |
| `internal/api/apikey/` | keys: creation, verification, renewal, allowed addresses (domain names included, `hosts.go`), revocation |
| `internal/api/jobs/` | asynchronous job manager (`api_job`, `api_job_log` tables) |
| `internal/api/routes/` | the routes, grouped by resource (`sites.go`, `users.go`, `databases.go`, `host.go`…), role checks (`common.go`), module routes (`modules.go`) |
| `internal/panel/apirelay.go`, `internal/panel/apiendpoints.go` | relay of `/api/v1/…` and `/api/docs/` documentation on the panel port |
| `packaging/systemd/w3panel-api.service` | systemd unit, `wpanel` account, `--config /etc/w3panel/config.toml serve` |

The API contains only the transport. Each route calls the use cases shared with the panel and `wpanelctl` (`internal/services`, built by `services.Build`); it never runs `wpanelctl`. System operations go through the same sudoers and through `w3panel-root` (see `../modules/root-system.md`).

Databases used:

- panel database (`database.path`): read and written by the use cases; `serve` refuses to start if migrations are still pending (`store.Pending`);
- API database (`api.database_path`, default `/opt/w3panel/htdocs/app/data/w3panel-api.sq3`): tables `api_key`, `api_idempotency`, `api_audit` (`apikey.Schema`), `api_job`, `api_job_log` (`jobs.Schema`). It is created on first use and its schema is applied by `OpenAPIStore` (`apikey.Migrate`, `jobs.Migrate`, columns added if missing). Table details: `../data/data-model.md`.

At startup (`app.serveAPI`): check of `api.listen` (`Config.CheckAPIListen`: loopback only in `dev` mode), opening of both databases, reading of the application secret (unreadable: warning, operations on SQL databases answer `SECRET_UNAVAILABLE`; site creation, certificate import and issuance fail before anything is changed on the server), opening of the port **before** starting the jobs (a second `serve` fails without touching the jobs of the running instance), start of the job manager, purge of the audit log and of finished jobs older than `api.audit_retention_days`, then every day. On shutdown (SIGTERM), the HTTP server finishes its requests, then jobs get 20 s (`jobsStopGrace`) before being interrupted; the unit allows 360 s (`TimeoutStopSec`) for rollbacks.

## Request processing chain

`Server.Handler` builds an `http.ServeMux` with one `METHOD /api/v1/path` pattern per route, plus `GET /api/v1/openapi.json`, `GET /api/docs/` and a fallback route (405 `METHOD_NOT_ALLOWED` with the `Allow` header if the path exists for another method, otherwise 404 `NOT_FOUND`).

```
request
  └─ Server.base (all requests)
       headers X-Request-Id, X-Content-Type-Options, Referrer-Policy, X-Frame-Options, HSTS (HTTPS)
       client address (clientIP); plain HTTP: local peer or declared proxy, otherwise 403 PROXY_REQUIRED
       api.allowed_ips not empty and address missing from it: 403 IP_NOT_ALLOWED
       panic recovery (500 INTERNAL_ERROR), log of 401/403/429 refusals, api_audit row
  └─ Server.wrap (each route)
       1. address blocked after 20 authentication failures in 1 min: 429 TOO_MANY_FAILED_AUTH
       2. Authorization: Bearer missing: 401 UNAUTHENTICATED
       3. apikey.Store.Verify: 401 API_KEY_EXPIRED or INVALID_API_KEY
       4. Key.AllowsIP: 403 IP_NOT_ALLOWED_FOR_KEY (counted as a failure)
       5. MarkUsed, then key rate limit: 429 RATE_LIMITED
       6. route scope: 403 INSUFFICIENT_SCOPE
       7. Server.Authorize (routes.Deps.authorize): 403 KEY_USER_DISABLED or INSUFFICIENT_ROLE
       8. Route.Confirm: ?confirm= different from the path parameter: 428 CONFIRMATION_REQUIRED
       9. Idempotency-Key (POST): replay, 409 or 422
      10. pagination (?page, ?perPage) checked before the handler: 422 INVALID_PAGINATION
      11. Route.Handle(c); *api.Error rendered as is; sitelock.ErrBusy: 409 SITE_BUSY;
          sitelock.ErrGone: 404 SITE_NOT_FOUND; any other error: 500 INTERNAL_ERROR
      12. successful write without its own event: AfterWrite (API_WRITE event)
      13. {data, meta} envelope, or 204 without a body
```

The success status is `Route.Status` (200 by default), or `Ctx.Status` when the handler chooses it (for example 202 when a variant starts a job). A `Raw` route (archive download) writes its response itself; an error after the first byte is only logged.

## Addresses, configuration, relay and documentation

| Endpoint | Served by | Authentication |
|---|---|---|
| `https://<server>:8444/api/v1/…` | `w3panel-api` (`api.listen`, native HTTPS, panel certificate `[server.tls]`) | API key |
| `https://<server>:8443/api/v1/…` | panel relay (`panel.APIRelay`) to `w3panel-api` | API key (the relay runs before the panel's session and HTTP authentication) |
| `GET /api/v1/openapi.json` (API port) | `w3panel-api`, computed once | public, 60 requests per minute and per address |
| `GET /api/docs/` (API port) | embedded Swagger UI, `api.DocsHandler` | public; trying requests requires a key |
| `GET /api/docs/`, `GET /api/docs/openapi.json` (panel port) | `Panel.apiDocsHandler`, specification from the route table (`loadAPISpec`), without the API running | public |

`[api]` section of `config.toml` (`internal/config/config.go`, `API` type): `listen` (`:8444`), `database_path`, `rate_limit_per_minute` (120), `allowed_ips` (empty: all; global list, applied before any key), `audit_retention_days` (90). The HTTPS mode and trusted proxies come from `[server]` (`plain_http`, `trusted_proxies`, timeouts). Details: `../configuration/configuration.md`.

**Panel relay** (`internal/panel/apirelay.go`): `NewAPIRelay` exists only over HTTPS (`api.listen`, token and certificate public key known). It connects to `https://127.0.0.1:<port of api.listen>`, accepts only a peer that presents the public key of the panel certificate (`verifyPeer`, otherwise 503 `API_UNAVAILABLE`), removes `Cookie`, the client address headers and any `Authorization` that is not `Bearer`, sets `X-Forwarded-For` (address seen by the panel, or `CF-Connecting-IP` if the peer is a Cloudflare address) and the `X-W3Panel-Relay` header equal to `api.RelayToken(application secret)` (HMAC-SHA256 of `w3panel-api-relay`). The API trusts `X-Forwarded-For` only from a loopback request that carries this token (`Server.relayedIP`). Relayed responses lose `Set-Cookie` and receive a `sandbox` CSP. A relayed response is bounded by the panel's `server.request_timeout_secs` (90 s by default): a large download goes through port 8444.

**Client address** (`Server.clientIP`): request relayed by the panel, the forwarded address; behind a proxy listed in `server.trusted_proxies`, the first untrusted address starting from the right of all `X-Forwarded-For` lines (`web.ResolveClientIP`); loopback request carrying `X-Forwarded-For` without the relay token: `0.0.0.0` (`ProxiedLoopbackIP`), neither local nor allowed by any key.

**Swagger UI**: the `/api/docs/` page loads `init.js` (no inline script, CSP `script-src 'self'`). Without an accepted key, there is no try-out button. The **Authorize** button checks the `lpk_<12 hex>_<43 characters>` format, verifies the key with `GET /api/v1/users/me`, then rebuilds the page with try-outs allowed; the key stays in the page's memory (`persistAuthorization: false`).

## Authentication and keys

Header: `Authorization: Bearer lpk_<identifier>_<secret>`.

| Item | Value (code) |
|---|---|
| Format | `^lpk_([0-9a-f]{12})_([A-Za-z0-9_-]{43})$` (`apikey.tokenRe`): 6-byte identifier in hexadecimal, 32 random bytes of secret in base64url |
| Storage | `api_key.secret_hash` = hexadecimal SHA-256 of the secret; `secret_tail` = last 3 characters (masked form `lpk_<id>_…xyz`); the full token is shown only once |
| Verification | `Store.Verify`: constant-time comparison; unknown or revoked key, or wrong secret: `ErrInvalid` (401 `INVALID_API_KEY`, no distinction); correct secret of an expired key: `ErrExpired` (401 `API_KEY_EXPIRED`) |
| Name | `^[a-z0-9][a-z0-9._-]{0,63}$`, unique |
| Description | 255 characters at most, one line |
| Scopes | at least one, from `apikey.AllScopes()` (core + compiled modules) |
| Expiration | `expires_at`; `w3panel-api keys create`: 365 days by default, `--expires-in 90d`, `12h`, `never`; the date must be in the future |
| Renewal | `Store.Renew`: new secret for the same key (name, identifier, scopes, addresses kept), new expiry date; the old token stops working immediately; an expired key can be renewed |
| Revocation | `Store.Revoke` **deletes** the row (`DELETE FROM api_key`, G-428): the name becomes available again, the trace remains in the panel audit log and in `api_audit`. Keys revoked before G-428 keep their row with `revoked_at` (refused by `Verify`) |
| Deleted account | `Store.RevokeUser` deletes all active keys of the account (called when a user is deleted, from the panel, the API or `wpanelctl user:delete`) |
| Last use | `MarkUsed`: `last_used_at` written at most once per minute, only after the address check |

**Allowed addresses of a key** (mandatory, otherwise `ErrNoAllowedIP`): addresses or CIDR networks (`ParseAllowedIPs`: 32 at most, network of at least /8 in IPv4 and at least /16 in IPv6, single address as /32 or /128) and domain names (`ResolveAllowed`, `ResolveAllowedInput`: 8 names at most, resolved as A and AAAA at registration, refused if they point to a local, private, link-local or Cloudflare address). Only the addresses (`allowed_ips`) are compared on each request: DNS is involved only at registration. A key without an address is refused everywhere. Outside the list: 403 `IP_NOT_ALLOWED_FOR_KEY`, with `details` `address` (address seen) and `suggestedNetwork` (the address itself in IPv4, its /64 in IPv6, `SuggestedNetwork`); this refusal counts as an authentication failure and writes neither an audit row nor a last-use date. `LoopbackOnly` flags in the panel a key restricted to the machine (any local account, including the sites' PHP, reaches it from 127.0.0.1).

**Key user**: `api_key.user_id` and `user_name`. A key without a user (created by `w3panel-api keys create` without `--user`) has the rights of an administrator. Otherwise `routes.Deps.authorize` reloads the account by its identifier on each request: missing or disabled, 403 `KEY_USER_DISABLED`; a key created before the identifier existed is bound to the account bearing its name on first use (`Store.BindUser`), and the displayed name follows renames.

Key management: the panel's **API Keys** page (`/admin/api-keys`, `internal/panel/adminapikeys.go`, administrators only) or `w3panel-api keys …` under the `wpanel` account (`cli.md`).

## Scopes and roles

Scopes (`internal/api/apikey/apikey.go`); `admin` grants all the others:

| Scope | What it opens |
|---|---|
| `admin` | all routes that require a scope; with an administrator account (or no account): all jobs of all keys; actions on administrator and site manager accounts (`/users`) |
| `sites:read`, `sites:write` | everything that belongs to a site, except writing the vhost and the sensitive scopes below; `sites:write` also sets SSH keys, passwords and cron jobs that run under the site account |
| `users:read`, `users:write` | panel users; `users:write` alone only manages `user` accounts (otherwise 403 `INSUFFICIENT_SCOPE`, `requireAdminScopeFor`) |
| `databases:read`, `databases:write` | the sites' SQL databases and their users |
| `jobs:read`, `jobs:write` | follow and cancel one's own jobs (a key that starts jobs needs `jobs:read` to follow them) |
| `host:read`, `host:write` | the server: information, health, metrics, services, logs, security, alerts, snapshots, backups of all sites, reading vhost templates |
| `vhosts:write` | free-form nginx directives (`PUT /sites/{site}/vhost`, writing templates): equivalent to root rights (L160) |
| `databases:credentials` | master credentials of an SQL server |
| `backups:download` | full archive of a site |
| `backups:restore` | restoring and deleting an archive |
| `events:read` | panel audit log and API request log |
| `snapshots:write` | deleting a snapshot; also required to reduce the retention of automatic snapshots |
| `git:read`, `git:write` | Git module routes (module scopes, valid even when the module is disabled: the routes then answer 404 `MODULE_DISABLED`) |
| `<module>:read`, `<module>:write` | routes of an installed external module (`Store.ExtraScopes`); kept without effect if the module is removed |

The scopes from before the redesign (`ssl:*`, `php:*`, `cache:write`, `system:*`, `security:*`, `vhosts:read`, `backups:read`, `backups:write`) no longer exist; a key that still carries one keeps it with no effect.

**Minimum role**: each route carries `Route.Access` (`AccessAdmin` by default, `AccessManager`, `AccessUser`), published in the specification as `x-required-role` (`admin`, `site-manager`, `user`). `authorize` compares the rank of the account's role (`account.RoleUser` 1, `RoleSiteManager` 2, `RoleAdmin` 3) with the route's rank: 403 `INSUFFICIENT_ROLE` below it. The routes open to site managers and customers are pinned by `TestRouteAccessLevels`.

**Site visibility**: a customer (role `user`) only sees the sites attached to them (`site.Repo.CanAccess`) and their databases. Another customer's site answers exactly like a non-existent site: 404 `SITE_NOT_FOUND` (`Deps.loadSite`), `DATABASE_NOT_FOUND`, `CERTIFICATE_NOT_FOUND`, etc.; lists are filtered (`visibleDomains`). A site is designated by its primary domain or by an associated domain (`site.Repo.ByName`); deletion requires the primary domain.

## Rate limits

| Limiter | Counting key | Threshold | Response |
|---|---|---|---|
| `Server.limiter` | key identifier | `api.rate_limit_per_minute` (120 if zero) per minute | 429 `RATE_LIMITED`, `Retry-After: 60` |
| `Server.authBad` | address (`addrkey.Of`: an IPv6 address counts for its /64); loopback: per targeted key (`failKey`, `loopback:<id>`) or separately for a missing or malformed token | 20 authentication failures per minute (missing, invalid, expired, address refused) | 429 `TOO_MANY_FAILED_AUTH` until the end of the window |
| `Server.anon` | address | 60 requests per minute on `/api/v1/openapi.json` | 429 `RATE_LIMITED` |
| `Server.refusals`, `Server.blocked` | address | 5 refusal log lines per minute; 1 blocking warning per minute | (log only) |

Fixed one-minute windows (`limiter.current`); the table is purged beyond 10,000 keys and capped at 100,000 (blocked keys are kept). Jobs have their own caps (see [Asynchronous jobs](#asynchronous-jobs)); archive downloads, two at the same time (429 `TOO_MANY_DOWNLOADS`).

## Request and response format

**Request** (`Ctx.Decode`): JSON, `Content-Type` `application/json` or absent (otherwise 415 `UNSUPPORTED_MEDIA_TYPE`), 1 MiB at most (413 `BODY_TOO_LARGE`), a single object, unknown fields refused (400 `INVALID_JSON`; a field of the wrong type gives the field and the expected type in `details`). Fields in camelCase, RFC 3339 dates.

**Success**: `{"data": …, "meta": {…}}` (`api.Envelope`). `meta.message` carries a remark (job started, cancellation requested, warning); `meta.pagination` (`page`, `perPage`, `total`, `totalPages`) a paginated list. A null `data` becomes `{}`. 204: no body. An immediate creation sets `Location` (cron, vhost template, imported certificate, database, SQL user, ZFS snapshot, associated domain, panel user). Every response carries `Cache-Control: no-store` and `X-Request-Id`.

**Error**: `{"error": {"code", "message", "details", "requestId"}}`. `details` is always a list of `{field?, message}`; `requestId` repeats `X-Request-Id` (16 hexadecimal characters, `newRequestID`).

```json
{"error": {"code": "INSUFFICIENT_SCOPE", "message": "portée requise : sites:write", "details": [], "requestId": "9f3c2a1b4d5e6f70"}}
```

**Pagination** (`Route.Paginated`): the handler returns the whole list, the framework slices it (`pageOf`). `?page=` from 1 to 2³⁰ (1 by default), `?perPage=` from 1 to 100 (20 by default); out of bounds: 422 `INVALID_PAGINATION`, before any work. Paginated lists are pinned by `TestPaginatedLists`.

**Filters and sorting**: `api.FilterValues` reads `?name=a,b` (value outside the list: 422 `INVALID_FILTER`); `api.SortParam` reads `?sort=field` or `?sort=-field` (422 `INVALID_SORT`). Any other query parameter is refused: 422 `INVALID_PARAMETER` (`api.InvalidParam`).

**Destructive operations**: `Route.Confirm` names the path parameter to copy into `?confirm=` (otherwise 428 `CONFIRMATION_REQUIRED`). `POST /sites/{site}/actions` checks it itself, for the `reset-permissions` action only. Deleting a certificate, a cron job, an associated domain, a Git SSH key and disconnecting Git do not require it.

**Actions**: an operation that is neither a creation, a read nor an update goes through `POST …/actions` with `{"action": "<name>"}` (types `JobActionInput`, `CertificateActionInput`, `ServiceActionInput`, `CloudflareIPsActionInput`, `SiteActionInput`, which enumerate the values); unknown action: 422 `UNKNOWN_ACTION` with the allowed list; parameter of another action: 422 `VALIDATION_FAILED`.

**Timeouts**: `server.read_header_timeout_secs`, `request_timeout_secs` (90 s), `idle_timeout_secs`, `shutdown_timeout_secs` also apply to the API (`httpserver.Settings`). Routes that read the backup storage extend the write timeout to `system.RcloneCatalogTimeout` (5 min) + 30 s; downloading an archive to `system.RcloneDownloadTimeout` (6 h).

## Idempotency

Optional `Idempotency-Key` header on any authenticated POST request (`Server.idempotent`), 1 to 128 characters from `A-Za-z0-9._:-` (otherwise 400 `INVALID_IDEMPOTENCY_KEY`). The key is valid for one API key, for 24 h (`IdempotencyTTL`). The fingerprint is the SHA-256 of `method + path with query string + body`.

| Situation | Response |
|---|---|
| first request | processed; response stored in `api_idempotency` |
| same key, same fingerprint, response stored | response replayed as is, header `Idempotent-Replayed: true`, operation not redone |
| same key, other fingerprint | 422 `IDEMPOTENCY_KEY_REUSED` |
| first request still in progress | 409 `IDEMPOTENCY_IN_PROGRESS`, `Retry-After: 5` |
| 5xx, 429, 428 or 409 `JOB_ALREADY_RUNNING` response (`transientRefusal`) | nothing is stored: the same key redoes the operation |

A request left "in progress" for more than 10 minutes (`idempotencyStale`, process killed abruptly) is forgotten on the next request.

## Asynchronous jobs

A long operation answers **202** with a job (`routes.Job`) and `meta.message` = `tâche lancée : suivre GET /api/v1/jobs/<id>` (`Deps.submitLocked`). The manager is `jobs.Manager` (`internal/api/jobs/jobs.go`), persisted in the API database.

| `Job` field | Meaning |
|---|---|
| `id` | 16 hexadecimal characters |
| `kind`, `target` | operation and target (domain, database…) |
| `status` | `pending`, `running`, `completed`, `failed`, `cancelled` |
| `keyName` | key that started it |
| `createdAt`, `startedAt`, `finishedAt` | dates |
| `step`, `progress` | step and progress (0 to 100) reported by `jobs.Report`; 100 on success |
| `result` | operation-specific result (free-form JSON) |
| `error` | `{code, message}` of a failed job |

Kinds (`kind`) started by the core: `site.create`, `site.delete`, `site.reset-permissions`, `certificate.issue`, `certificate.renew`, `backup.site`, `backup.restore`, `backup.remote`, `database.export`, `database.import`, `snapshot.create`, `host.domain`. The Git module adds `git.connect`, `git.branch`, `git.update`, `git.rollback` (`<module>.<operation>`, exclusive site lock).

Manager rules:

- same `kind` on the same `target` already running: 409 `JOB_ALREADY_RUNNING` (`details.jobId`);
- resource locks (`jobs.Lock`, `routes.siteLock`): `site:<domain>` exclusive for creating, deleting and restoring a site, shared for its other jobs; `db:<name>` exclusive for an import, shared for an export; resource taken: 409 `JOB_ALREADY_RUNNING` with `details.resource`;
- 4 jobs at the same time (`Max`), 2 per key (`PerKey`), 200 pending or running at most (`MaxQueued`, otherwise 429 `TOO_MANY_JOBS`, `Retry-After: 60`);
- service stopping: 503 `SERVICE_STOPPING`; jobs still running after the grace period: `failed`, code `INTERRUPTED`; on the next startup, jobs left `pending` or `running` also become `failed`/`INTERRUPTED` (`Manager.Start`);
- cancellation (`POST /jobs/{id}/actions` `cancel`): `cancelled`, code `CANCELLED`; the job remains readable;
- non-business error: `failed`, code `JOB_FAILED`, generic message with the identifier (`jobs.FailedMessage`); the details are in the service log;
- possible business failure codes (`jobErrorCodes`): `BACKUP_BUSY`, `CERTIFICATE_RATE_LIMITED`, `DOMAIN_DNS_FAILED`, `DOMAIN_NOT_THIS_SERVER`, `FILE_NOT_FOUND`, `LETSENCRYPT_UNAVAILABLE`, `LETSENCRYPT_VALIDATION_FAILED`, `NGINX_REJECTED`, `NOT_LETS_ENCRYPT`, `PATH_NOT_FOUND`, `PATH_OUTSIDE_HOME`, `RESTORE_FAILED`, `SITE_BUSY` (site held by another operation: try again), `SITE_EXISTS`, plus the codes of the module that started the job;
- visibility: a key only sees and cancels its own jobs (otherwise 404 `JOB_NOT_FOUND`); all of them with the `admin` scope and an administrator account or no account (`seesAllJobs`); `GET /jobs` returns at most the 1000 most recent;
- jobs of external modules (`j_…`, `internal/api/routes/extmodules.go`): same addresses, but kept in the panel database; `kind` is `<module>.<operation>`, the log is empty, cancelling answers 409 `JOB_NOT_CANCELLABLE`. The secrets of the result are returned on the first read (`GET`, not `HEAD`) by the key that started the job, within 24 h; afterwards, in the list, and for another key, they are `null`;
- finished jobs are purged with the audit retention (`jobs.PurgeFinished`); `w3panel-api jobs active` counts those pending or running (used by the update).

Every job started writes the `API_JOB_SUBMIT` event (`kind`, `target`, `job`) to the panel audit log.

## Audit

- **API request log** (`api_audit`, `Server.audit`): one row per authenticated request under `/api/v1/` (except `openapi.json`): date, key, method, path without query string, status, address, duration, request identifier; never a body. Written after the response is sent. Read by `GET /host/events?source=api`.
- **Panel audit log** (`event` table, `routes.Deps.audit`): author `api:<key>` or `api:<key>@<user>`, agent `w3panel-api`. A handler that writes its own event calls `Ctx.MarkAudited`; otherwise any successful write produces `API_WRITE` (method, route, path parameters). Specific events: `API_JOB_SUBMIT`, `API_DATABASE_CREDENTIALS_READ` (without the password), and those of the use cases (`SITE_PAGE_CACHE_PURGE`, `ANTIVIRUS_*`, `SITE_FTP_ACCOUNT_*`…).
- **Service log** (journald, `w3panel-api` unit): internal errors with the request identifier, 401/403/429 access refusals (5 per minute and per address), panics with their stack.

## Error codes

Each code has a single status (`errorStatus` table in `internal/api/errcodes.go`, checked by `TestDeclaredErrorCodesKnown`). In the specification, each route has a `default` response that lists the possible codes per status: common codes (`routeErrorCodes`: authentication, rate limiting, body, idempotency, pagination, confirmation, site lock, jobs) then `Route.Errors`.

| Status | Codes |
|---|---|
| 400 | `INVALID_JSON`, `INVALID_IDEMPOTENCY_KEY` |
| 401 | `UNAUTHENTICATED`, `INVALID_API_KEY`, `API_KEY_EXPIRED` (header `WWW-Authenticate: Bearer realm="w3panel-api"…`) |
| 403 | `INSUFFICIENT_SCOPE`, `INSUFFICIENT_ROLE`, `IP_NOT_ALLOWED`, `IP_NOT_ALLOWED_FOR_KEY`, `KEY_USER_DISABLED`, `PROXY_REQUIRED` |
| 404 | `NOT_FOUND`, `ACCOUNT_NOT_FOUND`, `BACKUP_NOT_FOUND`, `CERTIFICATE_NOT_FOUND`, `CRON_JOB_NOT_FOUND`, `DATABASE_NOT_FOUND`, `DATABASE_SERVER_NOT_FOUND`, `DATABASE_USER_NOT_FOUND`, `DOMAIN_NOT_FOUND`, `FINDING_NOT_FOUND`, `FTP_ACCOUNT_NOT_FOUND`, `JOB_NOT_FOUND`, `LOG_FILE_NOT_FOUND`, `MODULE_DISABLED`, `NOTE_NOT_FOUND`, `NOTIFICATION_NOT_FOUND`, `PATH_NOT_FOUND`, `SERVICE_NOT_FOUND`, `SITE_NOT_FOUND`, `SITE_TYPE_NOT_FOUND`, `SNAPSHOT_NOT_FOUND`, `USER_NOT_FOUND`, `VHOST_TEMPLATE_NOT_FOUND`, and for Git `GIT_NOT_CONNECTED`, `GIT_KEY_NOT_FOUND` |
| 405 | `METHOD_NOT_ALLOWED` |
| 409 | `ACCOUNT_TYPE_DISABLED`, `ANTIVIRUS_DISABLED`, `ANTIVIRUS_FILE_CHANGED`, `ANTIVIRUS_FILE_MISSING`, `ANTIVIRUS_RESTORE_IMPOSSIBLE`, `ANTIVIRUS_RESTORE_TARGET_EXISTS`, `ANTIVIRUS_SCAN_PENDING`, `BACKUP_BUSY`, `BACKUP_DISABLED`, `BACKUP_NOT_CONFIGURED`, `CERTIFICATE_ACTIVE`, `CERTIFICATE_NOT_ACTIVE`, `CLOUDFLARE_IPS_UNAVAILABLE`, `DOMAIN_IN_USE`, `DOMAIN_LIMIT`, `DOMAIN_REDIRECTED`, `DOMAIN_SERVER_NAME_MISSING`, `DOMAIN_SITE_NOT_MIGRATED`, `DOMAIN_WILDCARD_PRIMARY`, `DOMAIN_WILDCARD_UNAVAILABLE`, `FINDING_ALREADY_HANDLED`, `FIREWALL_UNAVAILABLE`, `FTP_ACCOUNT_LIMIT`, `FTP_ACCOUNT_MAIN`, `FTP_CLOSED`, `HTTPS_REQUIRED`, `IDEMPOTENCY_IN_PROGRESS`, `JOB_ALREADY_RUNNING`, `JOB_FINISHED`, `JOB_NOT_CANCELLABLE`, `LAST_ADMIN`, `NGINX_REJECTED`, `NO_ACTIVE_DATABASE_SERVER`, `PROVIDER_CREDENTIAL_INVALID`, `PROVIDER_UNSUPPORTED`, `RESTORE_PENDING`, `SFTP_PASSWORD_DISABLED`, `SITE_BUSY`, `SITE_EXCLUDED`, `SNAPSHOT_PROTECTED`, `SNAPSHOTS_UNAVAILABLE`, `VHOST_NEEDS_SETTINGS`, `VHOST_TEMPLATE_EXISTS`, `VHOST_TEMPLATES_UNAVAILABLE`, and for Git `GIT_ALREADY_CONNECTED`, `GIT_BUSY`, `GIT_HOST_KEY_UNKNOWN`, `GIT_KEY_IN_USE` |
| 413 | `BODY_TOO_LARGE` |
| 415 | `UNSUPPORTED_MEDIA_TYPE` |
| 422 | `ACTION_NOT_SUPPORTED`, `DNS_VALIDATION_REQUIRED`, `IDEMPOTENCY_KEY_REUSED`, `IDENTITY_INVALID`, `IDENTITY_REQUIRED`, `INVALID_BACKUP`, `INVALID_FILTER`, `INVALID_PAGINATION`, `INVALID_PARAMETER`, `INVALID_SORT`, `INVALID_VHOST`, `NOT_A_PHP_SITE`, `NOT_LETS_ENCRYPT`, `PAGE_CACHE_DISABLED`, `SSH_KEYS_NOT_SUPPORTED`, `UNKNOWN_ACTION`, `UNKNOWN_VHOST_TEMPLATE`, `VALIDATION_FAILED`, `VARNISH_NOT_CONFIGURED`, and for Git `GIT_INVALID`, `GIT_FAILED`, `GIT_REFUSED` |
| 428 | `CONFIRMATION_REQUIRED` |
| 429 | `RATE_LIMITED`, `TOO_MANY_DOWNLOADS`, `TOO_MANY_FAILED_AUTH`, `TOO_MANY_JOBS` |
| 500 | `INTERNAL_ERROR` (message with the request identifier; details in the log) |
| 502 | `MODULE_ERROR`, `PROVIDER_ERROR` |
| 503 | `MODULE_UNAVAILABLE`, `SECRET_UNAVAILABLE`, `SERVICE_STOPPING`; panel relay: `API_UNAVAILABLE` (outside the table, produced by `writeRelayError`) |

The codes `NOTE_NOT_FOUND`, `ACCOUNT_TYPE_DISABLED` and `VARNISH_NOT_CONFIGURED` are in the table but declared by no route (**Not verified**: whether a handler still returns them).

## Route summary table

134 routes, read from the specification generated by `w3panel-api openapi` (`NewAPIServer`, `routes.Register`, Git module compiled in). Paths relative to `/api/v1`. Minimum role: `admin` (`admin`), `site manager` (`site-manager`), `customer` (`user`, restricted to their own sites). In addition: `GET /api/v1/openapi.json` and `GET /api/docs/` (public, no key).

| # | Method | Path (under `/api/v1`) | Scope | Minimum role | Success | Resource |
|---|---|---|---|---|---|---|
| 1 | GET | `/jobs` | `jobs:read` | customer | 200 | Jobs |
| 2 | GET | `/jobs/{job}` | `jobs:read` | customer | 200 | Jobs |
| 3 | POST | `/jobs/{job}/actions` | `jobs:write` | customer | 200 | Jobs |
| 4 | GET | `/jobs/{job}/logs` | `jobs:read` | customer | 200 | Jobs |
| 5 | GET | `/sites` | `sites:read` | customer | 200 | Sites |
| 6 | POST | `/sites` | `sites:write` | site manager | 202 | Sites |
| 7 | GET | `/sites/{site}` | `sites:read` | customer | 200 | Sites |
| 8 | DELETE | `/sites/{site}` (`?confirm=`) | `sites:write` | site manager | 202 | Sites |
| 9 | POST | `/sites/{site}/actions` | `sites:write` | customer | 200, 202 | Sites |
| 10 | GET | `/sites/{site}/logs` | `sites:read` | customer | 200 | Sites |
| 11 | GET | `/sites/{site}/metrics` | `sites:read` | customer | 200 | Sites |
| 12 | GET | `/sites/{site}/permissions` | `sites:read` | customer | 200 | Sites |
| 13 | POST | `/sites/{site}/reactivate` | `sites:write` | admin | 200 | Sites |
| 14 | POST | `/sites/{site}/suspend` | `sites:write` | admin | 200 | Sites |
| 15 | GET | `/sites/{site}/accounts` | `sites:read` | customer | 200 | SSH, SFTP, FTP accounts |
| 16 | GET | `/sites/{site}/accounts/{account}` | `sites:read` | customer | 200 | SSH, SFTP, FTP accounts |
| 17 | PATCH | `/sites/{site}/accounts/{account}` | `sites:write` | customer | 200 | SSH, SFTP, FTP accounts |
| 18 | DELETE | `/sites/{site}/accounts/{account}` (`?confirm=`) | `sites:write` | customer | 204 | SSH, SFTP, FTP accounts |
| 19 | PUT | `/sites/{site}/accounts/{account}/password` | `sites:write` | customer | 204 | SSH, SFTP, FTP accounts |
| 20 | GET | `/sites/{site}/accounts/{account}/ssh-keys` | `sites:read` | customer | 200 | SSH, SFTP, FTP accounts |
| 21 | PUT | `/sites/{site}/accounts/{account}/ssh-keys` | `sites:write` | customer | 200 | SSH, SFTP, FTP accounts |
| 22 | GET | `/sites/{site}/ftp-accounts` | `sites:read` | customer | 200 | SSH, SFTP, FTP accounts |
| 23 | POST | `/sites/{site}/ftp-accounts` | `sites:write` | customer | 201 | SSH, SFTP, FTP accounts |
| 24 | GET | `/sites/{site}/ftp-accounts/{name}` | `sites:read` | customer | 200 | SSH, SFTP, FTP accounts |
| 25 | PATCH | `/sites/{site}/ftp-accounts/{name}` | `sites:write` | customer | 200 | SSH, SFTP, FTP accounts |
| 26 | DELETE | `/sites/{site}/ftp-accounts/{name}` (`?confirm=`) | `sites:write` | customer | 204 | SSH, SFTP, FTP accounts |
| 27 | GET | `/sites/{site}/login` | `sites:read` | customer | 200 | SSH, SFTP, FTP accounts |
| 28 | PUT | `/sites/{site}/login` | `sites:write` | customer | 200 | SSH, SFTP, FTP accounts |
| 29 | GET | `/sites/{site}/cron-jobs` | `sites:read` | customer | 200 | Cron jobs |
| 30 | POST | `/sites/{site}/cron-jobs` | `sites:write` | customer | 201 | Cron jobs |
| 31 | GET | `/sites/{site}/cron-jobs/{cronJob}` | `sites:read` | customer | 200 | Cron jobs |
| 32 | PATCH | `/sites/{site}/cron-jobs/{cronJob}` | `sites:write` | customer | 200 | Cron jobs |
| 33 | DELETE | `/sites/{site}/cron-jobs/{cronJob}` | `sites:write` | customer | 204 | Cron jobs |
| 34 | GET | `/sites/{site}/domains` | `sites:read` | customer | 200 | Associated domains |
| 35 | POST | `/sites/{site}/domains` | `sites:write` | customer | 201 | Associated domains |
| 36 | GET | `/sites/{site}/domains/{name}` | `sites:read` | customer | 200 | Associated domains |
| 37 | PATCH | `/sites/{site}/domains/{name}` | `sites:write` | customer | 200 | Associated domains |
| 38 | DELETE | `/sites/{site}/domains/{name}` | `sites:write` | customer | 204 | Associated domains |
| 39 | POST | `/sites/{site}/domains/{name}/primary` | `sites:write` | customer | 200 | Associated domains |
| 40 | GET | `/sites/{site}/certificates` | `sites:read` | customer | 200 | Certificates |
| 41 | POST | `/sites/{site}/certificates` | `sites:write` | customer | 201, 202 | Certificates |
| 42 | GET | `/sites/{site}/certificates/{cert}` | `sites:read` | customer | 200 | Certificates |
| 43 | PATCH | `/sites/{site}/certificates/{cert}` | `sites:write` | customer | 200 | Certificates |
| 44 | DELETE | `/sites/{site}/certificates/{cert}` | `sites:write` | customer | 204 | Certificates |
| 45 | POST | `/sites/{site}/certificates/{cert}/actions` | `sites:write` | customer | 202 | Certificates |
| 46 | GET | `/host/php` | `host:read` | customer | 200 | PHP |
| 47 | GET | `/sites/{site}/php` | `sites:read` | customer | 200 | PHP |
| 48 | PATCH | `/sites/{site}/php` | `sites:write` | customer | 200 | PHP |
| 49 | GET | `/sites/{site}/vhost` | `sites:read` | customer | 200 | nginx |
| 50 | PUT | `/sites/{site}/vhost` | `vhosts:write` | site manager | 200 | nginx |
| 51 | GET | `/sites/{site}/security` | `sites:read` | customer | 200 | Site protection |
| 52 | PATCH | `/sites/{site}/security` | `sites:write` | customer | 200 | Site protection |
| 53 | GET | `/sites/{site}/security/firewall` | `sites:read` | customer | 200 | Site protection |
| 54 | PATCH | `/sites/{site}/security/firewall` | `sites:write` | customer | 200 | Site protection |
| 55 | GET | `/sites/{site}/antivirus` | `sites:read` | customer | 200 | Site antivirus |
| 56 | PATCH | `/sites/{site}/antivirus` | `sites:write` | site manager | 200 | Site antivirus |
| 57 | POST | `/sites/{site}/antivirus/findings/{finding}/ignore` | `sites:write` | site manager | 200 | Site antivirus |
| 58 | POST | `/sites/{site}/antivirus/findings/{finding}/quarantine` | `sites:write` | site manager | 200 | Site antivirus |
| 59 | DELETE | `/sites/{site}/antivirus/findings/{finding}/quarantine` (`?confirm=`) | `sites:write` | site manager | 200 | Site antivirus |
| 60 | POST | `/sites/{site}/antivirus/findings/{finding}/restore` | `sites:write` | admin | 200 | Site antivirus |
| 61 | POST | `/sites/{site}/antivirus/scans` | `sites:write` | customer | 201 | Site antivirus |
| 62 | GET | `/host/backups` | `host:read` | admin | 200 | Backups |
| 63 | POST | `/host/backups` | `host:write` | admin | 202 | Backups |
| 64 | GET | `/sites/{site}/backups` | `sites:read` | admin | 200 | Backups |
| 65 | POST | `/sites/{site}/backups` | `sites:write` | admin | 202 | Backups |
| 66 | GET | `/sites/{site}/backups/{backup}` | `sites:read` | admin | 200 | Backups |
| 67 | DELETE | `/sites/{site}/backups/{backup}` (`?confirm=`) | `backups:restore` | admin | 200 | Backups |
| 68 | GET | `/sites/{site}/backups/{backup}/archive` | `backups:download` | admin | 200 | Backups |
| 69 | POST | `/sites/{site}/restores` (`?confirm=`) | `backups:restore` | admin | 202 | Backups |
| 70 | GET | `/users` | `users:read` | admin | 200 | Users |
| 71 | POST | `/users` | `users:write` | admin | 201 | Users |
| 72 | GET | `/users/me` | `—` | customer | 200 | Users |
| 73 | GET | `/users/{user}` | `users:read` | admin | 200 | Users |
| 74 | PATCH | `/users/{user}` | `users:write` | admin | 200 | Users |
| 75 | DELETE | `/users/{user}` (`?confirm=`) | `users:write` | admin | 204 | Users |
| 76 | DELETE | `/users/{user}/mfa` (`?confirm=`) | `users:write` | admin | 204 | Users |
| 77 | PUT | `/users/{user}/password` | `users:write` | admin | 204 | Users |
| 78 | GET | `/databases` | `databases:read` | customer | 200 | Databases |
| 79 | POST | `/databases` | `databases:write` | customer | 201 | Databases |
| 80 | GET | `/databases/{database}` | `databases:read` | customer | 200 | Databases |
| 81 | DELETE | `/databases/{database}` (`?confirm=`) | `databases:write` | customer | 204 | Databases |
| 82 | POST | `/databases/{database}/exports` | `databases:write` | customer | 202 | Databases |
| 83 | POST | `/databases/{database}/imports` (`?confirm=`) | `databases:write` | customer | 202 | Databases |
| 84 | GET | `/databases/{database}/users` | `databases:read` | customer | 200 | Databases |
| 85 | POST | `/databases/{database}/users` | `databases:write` | customer | 201 | Databases |
| 86 | PUT | `/databases/{database}/users/{user}` | `databases:write` | customer | 200 | Databases |
| 87 | DELETE | `/databases/{database}/users/{user}` (`?confirm=`) | `databases:write` | customer | 204 | Databases |
| 88 | GET | `/host/database-servers` | `host:read` | admin | 200 | Server |
| 89 | GET | `/host/database-servers/{server}/credentials` | `databases:credentials` | admin | 200 | Server |
| 90 | GET | `/host/domain` | `host:read` | admin | 200 | Server |
| 91 | PUT | `/host/domain` | `host:write` | admin | 200, 202 | Server |
| 92 | GET | `/host/events` | `events:read` | admin | 200 | Server |
| 93 | GET | `/host/health` | `host:read` | admin | 200, 503 | Server |
| 94 | GET | `/host/info` | `host:read` | admin | 200 | Server |
| 95 | GET | `/host/logs` | `host:read` | admin | 200 | Server |
| 96 | GET | `/host/logs/{unit}` | `host:read` | admin | 200 | Server |
| 97 | GET | `/host/metrics` | `host:read` | admin | 200 | Server |
| 98 | GET | `/host/notifications` | `host:read` | admin | 200 | Server |
| 99 | PATCH | `/host/notifications/{notification}` | `host:write` | admin | 200 | Server |
| 100 | GET | `/host/security` | `host:read` | admin | 200 | Server |
| 101 | PATCH | `/host/security` | `host:write` | admin | 200 | Server |
| 102 | GET | `/host/security/cloudflare-ips` | `host:read` | admin | 200 | Server |
| 103 | POST | `/host/security/cloudflare-ips/actions` | `host:write` | admin | 200 | Server |
| 104 | GET | `/host/services` | `host:read` | admin | 200 | Server |
| 105 | GET | `/host/services/{service}` | `host:read` | admin | 200 | Server |
| 106 | POST | `/host/services/{service}/actions` | `host:write` | admin | 200 | Server |
| 107 | GET | `/host/site-types` | `sites:read` | site manager | 200 | Server |
| 108 | GET | `/host/site-types/{type}` | `sites:read` | site manager | 200 | Server |
| 109 | GET | `/host/backup-types` | `host:read` | admin | 200 | Server snapshots and backups |
| 110 | GET | `/host/snapshot-schedule` | `host:read` | admin | 200 | Server snapshots and backups |
| 111 | PUT | `/host/snapshot-schedule` | `host:write` | admin | 200 | Server snapshots and backups |
| 112 | GET | `/host/snapshots` | `host:read` | admin | 200 | Server snapshots and backups |
| 113 | POST | `/host/snapshots` | `host:write` | admin | 201, 202 | Server snapshots and backups |
| 114 | GET | `/host/snapshots/{snapshot}` | `host:read` | admin | 200 | Server snapshots and backups |
| 115 | DELETE | `/host/snapshots/{snapshot}` (`?confirm=`) | `snapshots:write` | admin | 204 | Server snapshots and backups |
| 116 | GET | `/host/vhost-templates` | `host:read` | site manager | 200 | Vhost templates |
| 117 | POST | `/host/vhost-templates` | `vhosts:write` | admin | 200, 201 | Vhost templates |
| 118 | GET | `/host/vhost-templates/{name}` | `host:read` | site manager | 200 | Vhost templates |
| 119 | DELETE | `/host/vhost-templates/{name}` (`?confirm=`) | `vhosts:write` | admin | 204 | Vhost templates |
| 120 | GET | `/sites/{site}/git` | `git:read` | customer | 200 | Git |
| 121 | DELETE | `/sites/{site}/git` | `git:write` | customer | 200 | Git |
| 122 | PUT | `/sites/{site}/git/branch` | `git:write` | customer | 202 | Git |
| 123 | POST | `/sites/{site}/git/branches` | `git:read` | customer | 200 | Git |
| 124 | POST | `/sites/{site}/git/check` | `git:read` | customer | 200 | Git |
| 125 | PUT | `/sites/{site}/git/commands` | `git:write` | site manager | 200 | Git |
| 126 | POST | `/sites/{site}/git/connect` | `git:write` | customer | 202 | Git |
| 127 | GET | `/sites/{site}/git/keys` | `git:read` | customer | 200 | Git |
| 128 | POST | `/sites/{site}/git/keys` | `git:write` | customer | 201 | Git |
| 129 | DELETE | `/sites/{site}/git/keys/{id}` | `git:write` | customer | 200 | Git |
| 130 | GET | `/sites/{site}/git/operations` | `git:read` | customer | 200 | Git |
| 131 | GET | `/sites/{site}/git/rollback` | `git:read` | customer | 200 | Git |
| 132 | POST | `/sites/{site}/git/rollback` | `git:write` | customer | 202 | Git |
| 133 | POST | `/sites/{site}/git/test` | `git:write` | customer | 200 | Git |
| 134 | POST | `/sites/{site}/git/update` | `git:write` | customer | 202 | Git |

## Details by resource

Table conventions: "Input" lists the query parameters (`?name`), `?confirm={param}` (value of the path parameter to copy), "paginated" (`?page`, `?perPage`) and the type of the JSON body; "Success" gives the status and the type of `data`; "Specific codes" does not repeat the common codes ([Error codes](#error-codes)). In the schemas, `?` marks an optional field (absent from the response when empty, or optional in input); allowed values are in parentheses.

### Jobs (`/jobs`)

File: `internal/api/routes/jobs.go`. Filters of `GET /jobs`: `status` (values of `Job.status`), `kind` (free-form).

| Method and path | Scope | Minimum role | Input | Success (`data`) | Specific codes |
|---|---|---|---|---|---|
| `GET /jobs` | `jobs:read` | customer | `?status`, `?kind`, paginated | 200 `[Job]` | — |
| `GET /jobs/{job}` | `jobs:read` | customer | — | 200 `Job` | `JOB_NOT_FOUND`, `SECRET_UNAVAILABLE` |
| `POST /jobs/{job}/actions` | `jobs:write` | customer | body `JobActionInput` | 200 `Job` | `JOB_NOT_FOUND`, `JOB_FINISHED`, `JOB_NOT_CANCELLABLE`, `UNKNOWN_ACTION` |
| `GET /jobs/{job}/logs` | `jobs:read` | customer | paginated | 200 `[JobLogLine]` | `JOB_NOT_FOUND` |

- **Job**: `createdAt`, `error`? (JobError), `finishedAt`?, `id`, `keyName`, `kind`, `progress`? (integer), `result`? (JSON value), `startedAt`?, `status` (pending|running|completed|failed|cancelled), `step`?, `target`.
- **JobActionInput**: `action` (cancel).
- **JobError**: `code`, `message`.
- **JobLogLine**: `line`, `time`.

### Sites (`/sites`)

Files: `sites.go`, `siteactions.go`, `sitedata.go`. CLI equivalents: `site:add:<type>`, `site:delete --force`, `cache:purge`, `system:permissions:reset`, `site:suspend`, `site:reactivate`.

- `GET /sites`: filters `type` (`php`, `nodejs`, `python`, `static`, `reverse-proxy`) and `user` (site account); sort by `domainName` (default) or `createdAt`.
- `POST /sites`: immediate validation (422), then a `site.create` job (exclusive `site:<domain>` lock). `siteUser` is mandatory (6 to 12 characters, lowercase letters, digits, `-`, `_`, starts with a letter). Depending on `type`: `phpVersion` and `vhostTemplate` (php); `version`, `appListen` (`socket` by default, or `port`; `appPort` alone implies `port`) and `appPort` (nodejs, python); `reverseProxyUrl` (reverse-proxy). `sshKeys`, `password` (SSH/SFTP) and `ftpPassword` (FTPS, name `<siteUser>.ftp`) open the site account's login; `password` and `ftpPassword` are refused (422) if the settings for new sites do not allow them, and must differ. `siteUserPassword` is accepted and ignored. What each type accepts on the server: `GET /host/site-types`.
- `DELETE /sites/{site}`: `site.delete` job (vhost, site account and its files, databases); primary domain required; site manager role.
- `POST /sites/{site}/actions`: `purge-cache` (200, `purge`: `all` by default or site URLs separated by commas, `PageCache.PurgeURLs`; cache disabled: 422 `PAGE_CACHE_DISABLED`); `reset-permissions` (202, job, `?confirm={site}`, `path` relative to the account folder, `directories` and `files`: octal modes; missing: those of the site creation, folders 750, files 640, executable files 750; recursive chown and chmod under `/home/<account>`, `.ssh` and `.gnupg` keeping their modes; busy site: job `failed`, code `SITE_BUSY`).
- `GET /sites/{site}/permissions?path=`: owner, group, mode and type of a path read under the identity of the site account, links not followed, 1000 entries at most for a folder.
- `GET /sites/{site}/logs`: `type` `access` (default), `error` (nginx) or `php`; `lines` 1 to 10000 (100); `file` among `files` (rotated logs included, decompressed).
- `GET /sites/{site}/metrics?timeRange=`: 1 (30 min, default) to 5 (12 h); CPU and memory measured by `w3paneld`, disk once a day.
- `POST /sites/{site}/suspend` and `…/reactivate`: administrators only; the vhost answers 503 (maintenance page) on all domains, except the ACME challenge; nothing else is stopped. See `../modules/sites.md`.

| Method and path | Scope | Minimum role | Input | Success (`data`) | Specific codes |
|---|---|---|---|---|---|
| `GET /sites` | `sites:read` | customer | `?type`, `?user`, `?sort`, paginated | 200 `[SiteSummary]` | — |
| `POST /sites` | `sites:write` | site manager | body `NewSite` | 202 `Job` | `JOB_ALREADY_RUNNING`, `VALIDATION_FAILED`, `UNKNOWN_VHOST_TEMPLATE` |
| `GET /sites/{site}` | `sites:read` | customer | — | 200 `SiteDetail` | `SITE_NOT_FOUND` |
| `DELETE /sites/{site}` | `sites:write` | site manager | `?confirm={site}` | 202 `Job` | `SECRET_UNAVAILABLE`, `SITE_NOT_FOUND`, `JOB_ALREADY_RUNNING` |
| `POST /sites/{site}/actions` | `sites:write` | customer | body `SiteActionInput` | 200 `SiteActionDone`, 202 `Job` | `SITE_NOT_FOUND`, `UNKNOWN_ACTION`, `VALIDATION_FAILED`, `PAGE_CACHE_DISABLED`, `JOB_ALREADY_RUNNING` |
| `GET /sites/{site}/logs` | `sites:read` | customer | `?type`, `?lines`, `?file` | 200 `SiteLog` | `SITE_NOT_FOUND`, `INVALID_PARAMETER`, `LOG_FILE_NOT_FOUND` |
| `GET /sites/{site}/metrics` | `sites:read` | customer | `?timeRange` | 200 `SiteMetrics` | `SITE_NOT_FOUND` |
| `GET /sites/{site}/permissions` | `sites:read` | customer | `?path` | 200 `SitePermissions` | `SITE_NOT_FOUND`, `PATH_NOT_FOUND`, `VALIDATION_FAILED` |
| `POST /sites/{site}/reactivate` | `sites:write` | admin | — | 200 `SiteDetail` | `SITE_NOT_FOUND` |
| `POST /sites/{site}/suspend` | `sites:write` | admin | — | 200 `SiteDetail` | `SITE_NOT_FOUND` |

- **NewSite**: `appListen`? (socket|port), `appPort`? (integer), `domainName`, `ftpPassword`?, `password`?, `phpVersion`?, `reverseProxyUrl`?, `siteUser`, `siteUserPassword`?, `sshKeys`? (list of strings), `type` (php|nodejs|python|static|reverse-proxy), `version`?, `vhostTemplate`?.
- **PermissionEntry**: `group`, `mode`, `name`, `owner`, `type` (directory|file|symlink|other).
- **SiteActionDone**: `action`, `done` (boolean).
- **SiteActionInput**: `action` (purge-cache|reset-permissions), `directories`?, `files`?, `path`?, `purge`?.
- **SiteCertificate**: `domains` (list of strings), `expiresAt`, `type` (self-signed|letsencrypt|custom), `uid`.
- **SiteDetail**: `appListen`? (socket|port), `appPort`? (integer), `appSocket`?, `appVersion`?, `application`?, `certificate`? (SiteCertificate), `cloudflareOnly` (boolean), `createdAt`, `databases` (list of strings), `domainName`, `domains` ([SiteDomain]), `phpVersion`?, `reverseProxyUrl`?, `rootDirectory`, `suspended` (boolean), `type` (php|static|nodejs|python|reverse-proxy), `user`, `varnishCache` (boolean).
- **SiteDomain**: `name`, `redirect` (boolean), `wildcard` (boolean).
- **SiteLog**: `file`, `files` (list of strings), `lines` (list of strings), `type` (access|error|php).
- **SiteMetrics**: `diskBytes`? (integer), `diskMeasuredAt`?, `series` (SiteMetricsSeries).
- **SiteMetricsSeries**: `categories` (list of strings), `cpu` ([number]), `diskGib` ([number]), `memoryMib` ([number]).
- **SitePermissions**: `entries` ([PermissionEntry]), `group`, `mode`, `owner`, `path`, `truncated` (boolean), `type` (directory|file|symlink|other).
- **SiteSummary**: `application`?, `createdAt`, `domainName`, `type` (php|static|nodejs|python|reverse-proxy), `user`.

### Site account and login accounts

Files: `sitelogin.go`, `ftpaccounts.go`, `accounts.go`.

- `/sites/{site}/login`: the site's Linux account, the only one that logs in over SSH or SFTP. `PUT` replaces all keys (checked again on the root side) and sets `password` (SSH/SFTP, if the site allows it) and `ftpPassword` (FTPS, if FTP is open to the site), which must differ from each other.
- `/sites/{site}/ftp-accounts`: main FTPS account `<account>.ftp` (name `ftp`, on the whole account folder) and up to 19 others `<account>.<name>`, each jailed in an existing folder of the web root. The main account cannot be deleted and cannot change folder (409 `FTP_ACCOUNT_MAIN`); 20 accounts at most (409 `FTP_ACCOUNT_LIMIT`); FTP closed for the site: 409 `FTP_CLOSED`. A change cuts the account's open sessions.
- `/sites/{site}/accounts`: SSH, SFTP and FTP accounts created before the single account per site, kept until the site is converted (`wpanelctl site:single-account:convert`). None can be created (`POST` answers 405). `{account}` is the account name, unique on the server.

| Method and path | Scope | Minimum role | Input | Success (`data`) | Specific codes |
|---|---|---|---|---|---|
| `GET /sites/{site}/accounts` | `sites:read` | customer | `?type`, `?sort`, paginated | 200 `[Account]` | `SITE_NOT_FOUND` |
| `GET /sites/{site}/accounts/{account}` | `sites:read` | customer | — | 200 `Account` | `SITE_NOT_FOUND`, `ACCOUNT_NOT_FOUND` |
| `PATCH /sites/{site}/accounts/{account}` | `sites:write` | customer | body `AccountPatch` | 200 `Account` | `VALIDATION_FAILED`, `SITE_NOT_FOUND`, `ACCOUNT_NOT_FOUND` |
| `DELETE /sites/{site}/accounts/{account}` | `sites:write` | customer | `?confirm={account}` | 204 | `SITE_NOT_FOUND`, `ACCOUNT_NOT_FOUND` |
| `PUT /sites/{site}/accounts/{account}/password` | `sites:write` | customer | body `AccountPassword` | 204 | `VALIDATION_FAILED`, `SFTP_PASSWORD_DISABLED`, `SITE_NOT_FOUND`, `ACCOUNT_NOT_FOUND` |
| `GET /sites/{site}/accounts/{account}/ssh-keys` | `sites:read` | customer | paginated | 200 `[SSHKey]` | `SSH_KEYS_NOT_SUPPORTED`, `SITE_NOT_FOUND`, `ACCOUNT_NOT_FOUND` |
| `PUT /sites/{site}/accounts/{account}/ssh-keys` | `sites:write` | customer | body `SSHKeysInput` | 200 `[SSHKey]` | `VALIDATION_FAILED`, `SSH_KEYS_NOT_SUPPORTED`, `SITE_NOT_FOUND`, `ACCOUNT_NOT_FOUND` |
| `GET /sites/{site}/ftp-accounts` | `sites:read` | customer | — | 200 `[FTPAccount]` | `SITE_NOT_FOUND` |
| `POST /sites/{site}/ftp-accounts` | `sites:write` | customer | body `NewFTPAccount` | 201 `FTPAccount` | `SITE_NOT_FOUND`, `VALIDATION_FAILED`, `FTP_CLOSED`, `FTP_ACCOUNT_LIMIT` |
| `GET /sites/{site}/ftp-accounts/{name}` | `sites:read` | customer | — | 200 `FTPAccount` | `SITE_NOT_FOUND`, `FTP_ACCOUNT_NOT_FOUND` |
| `PATCH /sites/{site}/ftp-accounts/{name}` | `sites:write` | customer | body `FTPAccountPatch` | 200 `FTPAccount` | `VALIDATION_FAILED`, `FTP_CLOSED`, `FTP_ACCOUNT_MAIN`, `SITE_NOT_FOUND`, `FTP_ACCOUNT_NOT_FOUND` |
| `DELETE /sites/{site}/ftp-accounts/{name}` | `sites:write` | customer | `?confirm={name}` | 204 | `FTP_ACCOUNT_MAIN`, `SITE_NOT_FOUND`, `FTP_ACCOUNT_NOT_FOUND` |
| `GET /sites/{site}/login` | `sites:read` | customer | — | 200 `SiteLogin` | `SITE_NOT_FOUND` |
| `PUT /sites/{site}/login` | `sites:write` | customer | body `SiteLoginInput` | 200 `SiteLogin` | `VALIDATION_FAILED`, `SITE_NOT_FOUND` |

- **Account**: `createdAt`, `homeDirectory`?, `passwordSet` (boolean), `site`, `sshKeyCount`? (integer), `type` (ssh|sftp|ftp), `userName`.
- **AccountPassword**: `password`.
- **AccountPatch**: `homeDirectory`?, `sshKeys`? (list of strings).
- **FTPAccount**: `createdAt`, `directory`, `login`, `main` (boolean), `name`, `path`, `unavailable`?.
- **FTPAccountPatch**: `directory`?, `password`?.
- **NewFTPAccount**: `directory`?, `name`, `password`.
- **SSHKey**: `fingerprint`?, `key`.
- **SSHKeysInput**: `sshKeys` (list of strings).
- **SiteLogin**: `ftp` (ftps|ftp|off), `ftpPasswordSet` (boolean), `ftpUser`?, `mode` (shell|sftp|off), `opened` (boolean), `passwordPermitted` (boolean), `passwordSet` (boolean), `sshKeys` ([SSHKey]), `user`.
- **SiteLoginInput**: `ftpPassword`?, `password`?, `sshKeys` (list of strings).

### Site cron jobs

File: `sitedata.go`. `schedule` holds the five cron fields (`0 3 * * *`), `command` a line run under the site account; the `/etc/cron.d/<account>` file is rewritten on every change. `{cronJob}` is the numeric identifier.

| Method and path | Scope | Minimum role | Input | Success (`data`) | Specific codes |
|---|---|---|---|---|---|
| `GET /sites/{site}/cron-jobs` | `sites:read` | customer | paginated | 200 `[CronJob]` | `SITE_NOT_FOUND` |
| `POST /sites/{site}/cron-jobs` | `sites:write` | customer | body `NewCronJob` | 201 `CronJob` | `SITE_NOT_FOUND`, `VALIDATION_FAILED` |
| `GET /sites/{site}/cron-jobs/{cronJob}` | `sites:read` | customer | — | 200 `CronJob` | `SITE_NOT_FOUND`, `CRON_JOB_NOT_FOUND` |
| `PATCH /sites/{site}/cron-jobs/{cronJob}` | `sites:write` | customer | body `CronJobPatch` | 200 `CronJob` | `VALIDATION_FAILED`, `SITE_NOT_FOUND`, `CRON_JOB_NOT_FOUND` |
| `DELETE /sites/{site}/cron-jobs/{cronJob}` | `sites:write` | customer | — | 204 | `SITE_NOT_FOUND`, `CRON_JOB_NOT_FOUND` |

- **CronJob**: `command`, `id` (integer), `schedule`.
- **CronJobPatch**: `command`?, `schedule`?.
- **NewCronJob**: `command`, `schedule`.

### Associated domains

File: `sitedomains.go`; how it works: `../modules/sites.md`. 10 associated domains at most; a `*.<domain>` wildcard requires ACME-DNS; each change rewrites the vhost (`nginx -t`, rollback) and the certificate follows in the background. `POST …/primary` makes an associated domain the primary domain and returns the site record.

| Method and path | Scope | Minimum role | Input | Success (`data`) | Specific codes |
|---|---|---|---|---|---|
| `GET /sites/{site}/domains` | `sites:read` | customer | — | 200 `[SiteDomain]` | `SITE_NOT_FOUND` |
| `POST /sites/{site}/domains` | `sites:write` | customer | body `NewSiteDomain` | 201 `SiteDomain` | `SITE_NOT_FOUND`, `VALIDATION_FAILED`, `DOMAIN_IN_USE`, `DOMAIN_LIMIT`, `DOMAIN_SERVER_NAME_MISSING`, `DOMAIN_WILDCARD_UNAVAILABLE` |
| `GET /sites/{site}/domains/{name}` | `sites:read` | customer | — | 200 `SiteDomain` | `SITE_NOT_FOUND`, `DOMAIN_NOT_FOUND` |
| `PATCH /sites/{site}/domains/{name}` | `sites:write` | customer | body `SiteDomainPatch` | 200 `SiteDomain` | `SITE_NOT_FOUND`, `DOMAIN_NOT_FOUND`, `VALIDATION_FAILED`, `DOMAIN_IN_USE`, `DOMAIN_SERVER_NAME_MISSING`, `DOMAIN_WILDCARD_UNAVAILABLE` |
| `DELETE /sites/{site}/domains/{name}` | `sites:write` | customer | — | 204 | `SITE_NOT_FOUND`, `DOMAIN_NOT_FOUND` |
| `POST /sites/{site}/domains/{name}/primary` | `sites:write` | customer | — | 200 `SiteDetail` | `SITE_NOT_FOUND`, `DOMAIN_NOT_FOUND`, `DOMAIN_IN_USE`, `DOMAIN_LIMIT`, `DOMAIN_SERVER_NAME_MISSING`, `DOMAIN_SITE_NOT_MIGRATED`, `DOMAIN_REDIRECTED`, `DOMAIN_WILDCARD_PRIMARY` |

- **NewSiteDomain**: `name`, `redirect`? (boolean).
- **SiteDomainPatch**: `name`?, `redirect`? (boolean).

### Certificates

File: `certificates.go`. `{cert}` is the certificate's `uid` in the site's history.

- `POST` with `type` `letsencrypt`: `certificate.issue` job, HTTP-01 challenge only, `domains` optional (site's default domains); with `type` `custom`: `certificate`, `privateKey`, `chain` in PEM, checked and installed (`nginx -t`), 201 response.
- `PATCH` `{"active": true}` installs a certificate from the history; the active or default certificate cannot be deleted (409 `CERTIFICATE_ACTIVE`).
- `renew` action: active Let's Encrypt certificate only (409 `CERTIFICATE_NOT_ACTIVE`, 422 `NOT_LETS_ENCRYPT`); a wildcard validated by manual DNS-01 is renewed in the panel (422 `DNS_VALIDATION_REQUIRED`); an ACME-DNS certificate is renewed by ACME-DNS.
- 5 orders per site per 3 hours, panel and API combined: beyond that, the job fails with `CERTIFICATE_RATE_LIMITED`.

| Method and path | Scope | Minimum role | Input | Success (`data`) | Specific codes |
|---|---|---|---|---|---|
| `GET /sites/{site}/certificates` | `sites:read` | customer | paginated | 200 `[Certificate]` | `SITE_NOT_FOUND` |
| `POST /sites/{site}/certificates` | `sites:write` | customer | body `NewCertificate` | 201 `Certificate`, 202 `Job` | `SITE_NOT_FOUND`, `VALIDATION_FAILED`, `JOB_ALREADY_RUNNING` |
| `GET /sites/{site}/certificates/{cert}` | `sites:read` | customer | — | 200 `Certificate` | `SITE_NOT_FOUND`, `CERTIFICATE_NOT_FOUND` |
| `PATCH /sites/{site}/certificates/{cert}` | `sites:write` | customer | body `CertificatePatch` | 200 `Certificate` | `SITE_NOT_FOUND`, `CERTIFICATE_NOT_FOUND`, `CERTIFICATE_ACTIVE`, `VALIDATION_FAILED` |
| `DELETE /sites/{site}/certificates/{cert}` | `sites:write` | customer | — | 204 | `SITE_NOT_FOUND`, `CERTIFICATE_NOT_FOUND`, `CERTIFICATE_ACTIVE` |
| `POST /sites/{site}/certificates/{cert}/actions` | `sites:write` | customer | body `CertificateActionInput` | 202 `Job` | `SITE_NOT_FOUND`, `CERTIFICATE_NOT_FOUND`, `CERTIFICATE_NOT_ACTIVE`, `NOT_LETS_ENCRYPT`, `DNS_VALIDATION_REQUIRED`, `UNKNOWN_ACTION`, `JOB_ALREADY_RUNNING` |

- **Certificate**: `active` (boolean), `daysToExpire` (integer), `domains` (list of strings), `expiresAt`, `type` (self-signed|letsencrypt|custom), `uid`, `validation`? (http-01|dns-01|dns-01-acmedns).
- **CertificateActionInput**: `action` (renew).
- **CertificatePatch**: `active`? (boolean).
- **NewCertificate**: `certificate`?, `chain`?, `domains`? (list of strings), `privateKey`?, `type` (letsencrypt|custom).

### Site PHP and vhost

Files: `php.go`, `vhosts.go`. `PATCH /sites/{site}/php` only accepts the values of `GET /host/php`; a version change creates the new PHP-FPM pool before switching the vhost. `PUT /sites/{site}/vhost` requires `vhosts:write` and the site manager role: `disable_symlinks` refused, check on the root side (`w3panel-root`), `nginx -t` then reload; refusal: 422 `INVALID_VHOST`, old vhost kept.

| Method and path | Scope | Minimum role | Input | Success (`data`) | Specific codes |
|---|---|---|---|---|---|
| `GET /host/php` | `host:read` | customer | — | 200 `PHPVersions` | — |
| `GET /sites/{site}/php` | `sites:read` | customer | — | 200 `SitePHP` | `SITE_NOT_FOUND`, `NOT_A_PHP_SITE`, `VALIDATION_FAILED` |
| `PATCH /sites/{site}/php` | `sites:write` | customer | body `SitePHPPatch` | 200 `SitePHP` | `SITE_NOT_FOUND`, `NOT_A_PHP_SITE`, `VALIDATION_FAILED` |

| Method and path | Scope | Minimum role | Input | Success (`data`) | Specific codes |
|---|---|---|---|---|---|
| `GET /sites/{site}/vhost` | `sites:read` | customer | — | 200 `SiteVhost` | `SITE_NOT_FOUND` |
| `PUT /sites/{site}/vhost` | `vhosts:write` | site manager | body `SiteVhostInput` | 200 `SiteVhost` | `SITE_NOT_FOUND`, `INVALID_VHOST` |

- **PHPVersions**: `maxExecutionTime` ([integer]), `maxInputTime` ([integer]), `maxInputVars` ([integer]), `memoryLimit` (list of strings), `postMaxSize` (list of strings), `uploadMaxFilesize` (list of strings), `versions` (list of strings).
- **SitePHP**: `additionalConfiguration`, `maxExecutionTime` (integer), `maxInputTime` (integer), `maxInputVars` (integer), `memoryLimit`, `phpVersion`, `postMaxSize`, `uploadMaxFilesize`.
- **SitePHPPatch**: `additionalConfiguration`?, `maxExecutionTime`? (integer), `maxInputTime`? (integer), `maxInputVars`? (integer), `memoryLimit`?, `phpVersion`?, `postMaxSize`?, `uploadMaxFilesize`?.

- **SiteVhost**: `rendered`, `template`.
- **SiteVhostInput**: `template`.

### Site protection

File: `siteprotect.go`. `PATCH /sites/{site}/security` checks all the given sections before applying the first one, then applies them in the order `basicAuth`, `loginLimit`, `cloudflareOnly` (vhost rewritten and checked by `nginx -t` each time). `basicAuth.password` absent: password kept. The web application firewall (`…/security/firewall`) configures ModSecurity and the OWASP Core Rule Set for the site; `exclusions` replaces the whole list; module or rules missing: 409 `FIREWALL_UNAVAILABLE`.

| Method and path | Scope | Minimum role | Input | Success (`data`) | Specific codes |
|---|---|---|---|---|---|
| `GET /sites/{site}/security` | `sites:read` | customer | — | 200 `SiteSecurity` | `SITE_NOT_FOUND` |
| `PATCH /sites/{site}/security` | `sites:write` | customer | body `SiteSecurityPatch` | 200 `SiteSecurity` | `SITE_NOT_FOUND`, `VALIDATION_FAILED`, `VHOST_NEEDS_SETTINGS`, `NGINX_REJECTED`, `CLOUDFLARE_IPS_UNAVAILABLE` |
| `GET /sites/{site}/security/firewall` | `sites:read` | customer | — | 200 `SiteFirewall` | `SITE_NOT_FOUND` |
| `PATCH /sites/{site}/security/firewall` | `sites:write` | customer | body `SiteFirewallPatch` | 200 `SiteFirewall` | `SITE_NOT_FOUND`, `VALIDATION_FAILED`, `FIREWALL_UNAVAILABLE`, `NGINX_REJECTED`, `VHOST_NEEDS_SETTINGS`, `NGINX_REJECTED` |

- **FirewallExclusion**: `note`, `path`, `ruleId` (integer).
- **SiteBasicAuth**: `allowedIps` (list of strings), `enabled` (boolean), `passwordSet` (boolean), `userName`.
- **SiteBasicAuthPatch**: `allowedIps`? (list of strings), `enabled`? (boolean), `password`?, `userName`?.
- **SiteFirewall**: `exclusions` ([FirewallExclusion]), `mode` (off|detection|blocking), `profile` (none|wordpress|nextcloud|drupal).
- **SiteFirewallPatch**: `exclusions`? ([FirewallExclusion]), `mode`?, `profile`?.
- **SiteLoginLimit**: `enabled` (boolean), `path`, `perMinute` (integer).
- **SiteLoginLimitPatch**: `enabled`? (boolean), `path`?, `perMinute`? (integer).
- **SiteSecurity**: `basicAuth` (SiteBasicAuth), `cloudflareOnly` (boolean), `loginLimit` (SiteLoginLimit).
- **SiteSecurityPatch**: `basicAuth`? (SiteBasicAuthPatch), `cloudflareOnly`? (boolean), `loginLimit`? (SiteLoginLimitPatch).

### Site antivirus

File: `antivirus.go`; see `../modules/site-security.md`. A requested scan is queued (`queued`) and run by `wpanelctl antivirus:scan --queued` (cron, every 5 minutes). Actions on a finding (`{finding}`: its `id`) return the finding; restoring is reserved for administrators.

| Method and path | Scope | Minimum role | Input | Success (`data`) | Specific codes |
|---|---|---|---|---|---|
| `GET /sites/{site}/antivirus` | `sites:read` | customer | — | 200 `SiteAntivirus` | `SITE_NOT_FOUND` |
| `PATCH /sites/{site}/antivirus` | `sites:write` | site manager | body `SiteAntivirusPatch` | 200 `SiteAntivirus` | `SITE_NOT_FOUND`, `VALIDATION_FAILED` |
| `POST /sites/{site}/antivirus/findings/{finding}/ignore` | `sites:write` | site manager | — | 200 `AntivirusFinding` | `SITE_NOT_FOUND`, `FINDING_NOT_FOUND`, `FINDING_ALREADY_HANDLED` |
| `POST /sites/{site}/antivirus/findings/{finding}/quarantine` | `sites:write` | site manager | — | 200 `AntivirusFinding` | `SITE_NOT_FOUND`, `FINDING_NOT_FOUND`, `FINDING_ALREADY_HANDLED`, `ANTIVIRUS_FILE_MISSING`, `ANTIVIRUS_FILE_CHANGED` |
| `DELETE /sites/{site}/antivirus/findings/{finding}/quarantine` | `sites:write` | site manager | `?confirm={finding}` | 200 `AntivirusFinding` | `SITE_NOT_FOUND`, `FINDING_NOT_FOUND`, `FINDING_ALREADY_HANDLED` |
| `POST /sites/{site}/antivirus/findings/{finding}/restore` | `sites:write` | admin | — | 200 `AntivirusFinding` | `SITE_NOT_FOUND`, `FINDING_NOT_FOUND`, `FINDING_ALREADY_HANDLED`, `ANTIVIRUS_RESTORE_IMPOSSIBLE`, `ANTIVIRUS_RESTORE_TARGET_EXISTS` |
| `POST /sites/{site}/antivirus/scans` | `sites:write` | customer | — | 201 `AntivirusScan` | `SITE_NOT_FOUND`, `ANTIVIRUS_DISABLED`, `ANTIVIRUS_SCAN_PENDING` |

- **AntivirusFinding**: `firstSeenAt`, `id` (integer), `lastSeenAt`, `path`, `sha256`?, `signature`, `status` (detected|quarantined|restored|deleted|ignored).
- **AntivirusScan**: `createdAt`, `files` (integer), `finishedAt`?, `found` (integer), `id` (integer), `kind` (full|incremental), `message`?, `requestedBy`?, `signatures`?, `skipped` (integer), `startedAt`?, `status` (queued|running|clean|infected|error|postponed).
- **SiteAntivirus**: `enabled` (boolean), `exclusions` (list of strings), `findings` ([AntivirusFinding]), `scans` ([AntivirusScan]).
- **SiteAntivirusPatch**: `exclusions`? (list of strings).

### Backups

File: `backups.go`; see `../modules/backups.md`. `{backup}` is `YYYY-MM-DDTHH.MM` (folder of the remote backup, server time). All these routes are reserved for administrators. Backup, restore and deletion share the remote backup lock (409 `BACKUP_BUSY`). Dropbox storage: 409 `PROVIDER_UNSUPPORTED`.

- `GET …/archive` (`backups:download`): tar archive sent as stored (`application/octet-stream`, `.tar.age` if it is encrypted), two downloads at a time at most.
- `POST /sites/{site}/restores?confirm={site}` (`backups:restore`): `backup.restore` job; site files replaced, databases reloaded from their dump; archived vhost and settings never applied; `identity` (age private key) for an encrypted archive, never stored. A restore left unsettled blocks the next one (409 `RESTORE_PENDING`) until `wpanelctl site:restore:rollback` or `site:restore:discard`.
- `DELETE …/backups/{backup}?confirm={backup}` (`backups:restore`): deletes this site's archive in this backup (plain and encrypted forms), returns what was deleted (200).
- `POST /host/backups`: remote backup of all sites (`backup.remote` job, rotation set in the panel); `POST /sites/{site}/backups`: a single site (`backup.site` job, no rotation).

| Method and path | Scope | Minimum role | Input | Success (`data`) | Specific codes |
|---|---|---|---|---|---|
| `GET /host/backups` | `host:read` | admin | paginated | 200 `[BackupSet]` | `BACKUP_NOT_CONFIGURED`, `PROVIDER_UNSUPPORTED` |
| `POST /host/backups` | `host:write` | admin | — | 202 `Job` | `JOB_ALREADY_RUNNING` |
| `GET /sites/{site}/backups` | `sites:read` | admin | paginated | 200 `[BackupArchive]` | `BACKUP_NOT_CONFIGURED`, `PROVIDER_UNSUPPORTED`, `SITE_NOT_FOUND` |
| `POST /sites/{site}/backups` | `sites:write` | admin | — | 202 `Job` | `SITE_NOT_FOUND`, `BACKUP_NOT_CONFIGURED`, `BACKUP_DISABLED`, `PROVIDER_UNSUPPORTED`, `SITE_EXCLUDED`, `BACKUP_BUSY`, `JOB_ALREADY_RUNNING` |
| `GET /sites/{site}/backups/{backup}` | `sites:read` | admin | — | 200 `BackupArchive` | `INVALID_BACKUP`, `SITE_NOT_FOUND`, `BACKUP_NOT_FOUND`, `BACKUP_NOT_CONFIGURED`, `PROVIDER_UNSUPPORTED` |
| `DELETE /sites/{site}/backups/{backup}` | `backups:restore` | admin | `?confirm={backup}` | 200 `BackupDeleted` | `INVALID_BACKUP`, `SITE_NOT_FOUND`, `BACKUP_NOT_FOUND`, `BACKUP_NOT_CONFIGURED`, `PROVIDER_UNSUPPORTED`, `BACKUP_BUSY` |
| `GET /sites/{site}/backups/{backup}/archive` | `backups:download` | admin | — | 200 `application/octet-stream` | `INVALID_BACKUP`, `SITE_NOT_FOUND`, `BACKUP_NOT_FOUND`, `BACKUP_NOT_CONFIGURED`, `PROVIDER_UNSUPPORTED`, `TOO_MANY_DOWNLOADS` |
| `POST /sites/{site}/restores` | `backups:restore` | admin | `?confirm={site}`, body `RestoreInput` | 202 `Job` | `INVALID_BACKUP`, `SITE_NOT_FOUND`, `BACKUP_NOT_FOUND`, `BACKUP_NOT_CONFIGURED`, `PROVIDER_UNSUPPORTED`, `IDENTITY_REQUIRED`, `IDENTITY_INVALID`, `BACKUP_BUSY`, `RESTORE_PENDING`, `JOB_ALREADY_RUNNING`, `RESTORE_FAILED` |

- **BackupArchive**: `backup`, `encrypted` (boolean), `site`, `size` (integer), `user`.
- **BackupDeleted**: `archives` (list of strings), `backup`, `site`.
- **BackupSet**: `archives` ([BackupArchive]), `backup`.
- **RestoreInput**: `backup`, `identity`?.

### Panel users (`/users`)

File: `users.go`. `{user}` is the account's numeric identifier (`id`), never its name (a name in the path answers 404 `USER_NOT_FOUND`); the confirmation repeats this identifier (`DELETE /users/7?confirm=7`). Roles in input: `admin`, `site-manager`, `user` (the forms `ROLE_ADMIN`, `ROLE_SITE_MANAGER`, `ROLE_USER` are accepted); `sites` is mandatory for `user`. An action on an administrator or site manager account requires the `admin` scope. Deleting or demoting the last active administrator: 409 `LAST_ADMIN`. Deleting an account deletes its API keys; changing its password or disabling it closes its sessions. `GET /users/me`, with no scope, returns the key's user (`null` for a key without a user) and the key itself, never its secret.

| Method and path | Scope | Minimum role | Input | Success (`data`) | Specific codes |
|---|---|---|---|---|---|
| `GET /users` | `users:read` | admin | `?role`, paginated | 200 `[User]` | — |
| `POST /users` | `users:write` | admin | body `NewUserInput` | 201 `User` | `VALIDATION_FAILED` |
| `GET /users/me` | `(none)` | customer | — | 200 `Me` | — |
| `GET /users/{user}` | `users:read` | admin | — | 200 `User` | `USER_NOT_FOUND` |
| `PATCH /users/{user}` | `users:write` | admin | body `UserPatch` | 200 `User` | `USER_NOT_FOUND`, `VALIDATION_FAILED`, `LAST_ADMIN` |
| `DELETE /users/{user}` | `users:write` | admin | `?confirm={user}` | 204 | `USER_NOT_FOUND`, `LAST_ADMIN` |
| `DELETE /users/{user}/mfa` | `users:write` | admin | `?confirm={user}` | 204 | `USER_NOT_FOUND` |
| `PUT /users/{user}/password` | `users:write` | admin | body `PasswordInput` | 204 | `USER_NOT_FOUND`, `VALIDATION_FAILED` |

- **Me**: `key` (MeKey), `user`? (MeUser|null).
- **MeKey**: `allowedIps` (list of strings), `createdAt`, `expiresAt`?, `id`, `lastUsedAt`?, `name`, `scopes` (list of strings).
- **MeUser**: `allSites` (boolean), `id` (integer), `role` (admin|site-manager|user), `sites` (list of strings), `userName`.
- **NewUserInput**: `active`? (boolean), `email`, `firstName`, `lastName`, `password`, `role`?, `sites`? (list of strings), `timezone`?, `userName`.
- **PasswordInput**: `password`.
- **User**: `active` (boolean), `email`, `firstName`, `id` (integer), `lastName`, `mfa` (boolean), `role` (admin|site-manager|user), `sites` (list of strings), `timezone`, `userName`.
- **UserPatch**: `active`? (boolean), `email`?, `firstName`?, `lastName`?, `role`?, `sites`? (list of strings), `timezone`?, `userName`?.

### Databases (`/databases`)

File: `databases.go`; see `../modules/sql-databases.md`. `{database}` is the database name, unique on the server. `POST /databases` creates the database and a read-write user on the active server of the requested engine (`engine` `mysql` by default, or `postgresql`). Database and user names: 6 to 12 characters. SQL passwords: at least 12 characters, user different from the database. Exports and imports: `file` is a path relative to the site account folder, without `..`, read or written under the identity of that account; the import requires `?confirm={database}`. Operations that touch an SQL server require the application secret (503 `SECRET_UNAVAILABLE`).

| Method and path | Scope | Minimum role | Input | Success (`data`) | Specific codes |
|---|---|---|---|---|---|
| `GET /databases` | `databases:read` | customer | `?site`, paginated | 200 `[Database]` | — |
| `POST /databases` | `databases:write` | customer | body `NewDatabase` | 201 `Database` | `SECRET_UNAVAILABLE`, `SITE_NOT_FOUND`, `VALIDATION_FAILED`, `NO_ACTIVE_DATABASE_SERVER` |
| `GET /databases/{database}` | `databases:read` | customer | — | 200 `Database` | `DATABASE_NOT_FOUND` |
| `DELETE /databases/{database}` | `databases:write` | customer | `?confirm={database}` | 204 | `SECRET_UNAVAILABLE`, `DATABASE_NOT_FOUND` |
| `POST /databases/{database}/exports` | `databases:write` | customer | body `DumpFile` | 202 `Job` | `SECRET_UNAVAILABLE`, `DATABASE_NOT_FOUND`, `VALIDATION_FAILED`, `JOB_ALREADY_RUNNING` |
| `POST /databases/{database}/imports` | `databases:write` | customer | `?confirm={database}`, body `DumpFile` | 202 `Job` | `SECRET_UNAVAILABLE`, `DATABASE_NOT_FOUND`, `VALIDATION_FAILED`, `JOB_ALREADY_RUNNING` |
| `GET /databases/{database}/users` | `databases:read` | customer | paginated | 200 `[DatabaseUser]` | `DATABASE_NOT_FOUND` |
| `POST /databases/{database}/users` | `databases:write` | customer | body `NewDatabaseUser` | 201 `DatabaseUser` | `SECRET_UNAVAILABLE`, `DATABASE_NOT_FOUND`, `VALIDATION_FAILED` |
| `PUT /databases/{database}/users/{user}` | `databases:write` | customer | body `DatabaseUserUpdate` | 200 `DatabaseUser` | `SECRET_UNAVAILABLE`, `DATABASE_NOT_FOUND`, `DATABASE_USER_NOT_FOUND`, `VALIDATION_FAILED` |
| `DELETE /databases/{database}/users/{user}` | `databases:write` | customer | `?confirm={user}` | 204 | `SECRET_UNAVAILABLE`, `DATABASE_NOT_FOUND`, `DATABASE_USER_NOT_FOUND` |

- **Database**: `engine` (mariadb|mysql|postgresql), `name`, `server`, `site`, `users` (list of strings).
- **DatabaseUser**: `permissions` (read-write|read-only), `userName`.
- **DatabaseUserUpdate**: `password`, `permissions` (read-write|read-only).
- **DumpFile**: `file`.
- **NewDatabase**: `engine`? (mysql|postgresql), `name`, `site`, `userName`, `userPassword`.
- **NewDatabaseUser**: `password`, `permissions` (read-write|read-only), `userName`.

### Server (`/host`)

Files: `host.go`, `hostextra.go`, `hostsettings.go`. `/host` designates the server that runs the API, without an identifier. Notable points:

- `GET /host/health`: `checks.database` and `checks.nginx`; 503 and `status: degraded` if either one fails (for monitoring);
- `GET /host/info`: version, system, state of the database and schema, active features, known scopes (`apiScopes`);
- services: closed list (nginx, MariaDB, ProFTPD, Redis, installed PHP-FPM versions, PostgreSQL if installed); `restart` action for all, `reload` for nginx and PHP-FPM (otherwise 422 `ACTION_NOT_SUPPORTED`);
- logs: `GET /host/logs/{unit}` reads `journalctl` through `w3panel-journal`, 1 to 1000 lines, closed list from `GET /host/logs`;
- `GET /host/events` (`events:read`): `source` `panel` (default), `api` or `all`, period `from`/`to` in RFC 3339 (last 12 hours by default), 1000 lines at most per source;
- `PUT /host/domain`: publishes the panel under a domain (`letsencrypt` as a `host.domain` job, `self-signed` or `custom` immediate); an empty `domainName` removes it; panel without native HTTPS: 409 `HTTPS_REQUIRED`;
- `GET /host/database-servers/{server}/credentials` (`databases:credentials`): `{server}` is the server's `id`; each read writes `API_DATABASE_CREDENTIALS_READ`;
- `GET /host/php` is open to all roles, `GET /host/site-types` to site managers.

| Method and path | Scope | Minimum role | Input | Success (`data`) | Specific codes |
|---|---|---|---|---|---|
| `GET /host/database-servers` | `host:read` | admin | paginated | 200 `[DatabaseServer]` | — |
| `GET /host/database-servers/{server}/credentials` | `databases:credentials` | admin | — | 200 `MasterCredentials` | `DATABASE_SERVER_NOT_FOUND` |
| `GET /host/domain` | `host:read` | admin | — | 200 `HostDomain` | `HTTPS_REQUIRED` |
| `PUT /host/domain` | `host:write` | admin | body `HostDomainInput` | 200 `HostDomain`, 202 `Job` | `HTTPS_REQUIRED`, `VALIDATION_FAILED`, `JOB_ALREADY_RUNNING` |
| `GET /host/events` | `events:read` | admin | `?from`, `?to`, `?source`, `?user`, `?name`, paginated | 200 `[Event]` | `INVALID_PARAMETER` |
| `GET /host/health` | `host:read` | admin | — | 200 `Health`, 503 `Health` | — |
| `GET /host/info` | `host:read` | admin | — | 200 `HostInfo` | — |
| `GET /host/logs` | `host:read` | admin | paginated | 200 `[string]` | — |
| `GET /host/logs/{unit}` | `host:read` | admin | `?lines` | 200 `SystemLog` | `SERVICE_NOT_FOUND`, `INVALID_PARAMETER` |
| `GET /host/metrics` | `host:read` | admin | `?timeRange` | 200 `Metrics` | — |
| `GET /host/notifications` | `host:read` | admin | `?read`, `?severity`, paginated | 200 `[Notification]` | `INVALID_FILTER` |
| `PATCH /host/notifications/{notification}` | `host:write` | admin | body `NotificationPatch` | 200 `Notification` | `NOTIFICATION_NOT_FOUND`, `VALIDATION_FAILED` |
| `GET /host/security` | `host:read` | admin | — | 200 `HostSecurity` | — |
| `PATCH /host/security` | `host:write` | admin | body `HostSecurityPatch` | 200 `HostSecurity` | `VALIDATION_FAILED` |
| `GET /host/security/cloudflare-ips` | `host:read` | admin | — | 200 `CloudflareIPs` | — |
| `POST /host/security/cloudflare-ips/actions` | `host:write` | admin | body `CloudflareIPsActionInput` | 200 `CloudflareIPs` | `UNKNOWN_ACTION` |
| `GET /host/services` | `host:read` | admin | paginated | 200 `[Service]` | — |
| `GET /host/services/{service}` | `host:read` | admin | — | 200 `Service` | `SERVICE_NOT_FOUND` |
| `POST /host/services/{service}/actions` | `host:write` | admin | body `ServiceActionInput` | 200 `ServiceActionDone` | `SERVICE_NOT_FOUND`, `UNKNOWN_ACTION`, `ACTION_NOT_SUPPORTED` |
| `GET /host/site-types` | `sites:read` | site manager | paginated | 200 `[SiteType]` | — |
| `GET /host/site-types/{type}` | `sites:read` | site manager | — | 200 `SiteType` | `SITE_TYPE_NOT_FOUND` |

- **BasicAuthPatch**: `enabled` (boolean), `password`?, `userName`?.
- **CloudflareIPs**: `changed`? (boolean), `ipv4` (integer), `ipv6` (integer), `ranges` (list of strings), `updatedAt`?.
- **CloudflareIPsActionInput**: `action` (refresh).
- **DatabaseServer**: `active` (boolean), `default` (boolean), `engine`, `host`, `id` (integer), `port` (integer), `userName`, `version`.
- **Event**: `createdAt`, `data`? (JSON value), `durationMs`? (integer), `id` (integer), `ip`?, `keyName`?, `method`?, `name`?, `path`?, `requestId`?, `source` (panel|api), `status`? (integer), `userAgent`?, `userName`?.
- **Health**: `checks` (object), `status` (ok|degraded).
- **HostDomain**: `certificate`? (HostDomainCertificate|null), `domainName`.
- **HostDomainCertInput**: `certificate`?, `chain`?, `privateKey`?, `type`? (letsencrypt|self-signed|custom), `validation`? (http-01|dns-01-acmedns).
- **HostDomainCertificate**: `domains` (list of strings), `expiresAt`?, `type` (self-signed|letsencrypt|custom), `validation`? (http-01|dns-01-acmedns).
- **HostDomainInput**: `certificate`? (HostDomainCertInput), `domainName`.
- **HostFeatures**: `adminer` (boolean), `http3` (boolean), `remoteBackup` (boolean), `versionCheck` (boolean).
- **HostInfo**: `apiScopes` (list of strings), `cloudProvider`, `cores` (integer), `database` (ok|error), `features` (HostFeatures), `hostname`, `ipv4`, `w3panelVersion`, `memoryBytes` (integer), `osName`, `osVersion`, `schema` (ok|pending|error).
- **HostSecurity**: `apiAllowedIps` (list of strings), `basicAuth` (boolean), `firewallRules` (integer), `users` (integer), `usersWithMfa` (integer).
- **HostSecurityPatch**: `basicAuth`? (BasicAuthPatch).
- **MasterCredentials**: `host`, `password`, `port` (integer), `userName`.
- **Metrics**: `cpu`? (integer), `disks` (object), `load` (object), `measuredAt`?, `memory`? (integer), `series` (MetricsSeries).
- **MetricsSeries**: `categories` (list of strings), `cpu` ([integer]), `disk` (object), `load` (object), `memory` ([integer]).
- **Notification**: `createdAt`, `id` (integer), `message`, `read` (boolean), `severity` (info|warning|critical), `subject`, `url`?.
- **NotificationPatch**: `read`? (boolean|null).
- **PortRange**: `max` (integer), `min` (integer).
- **Service**: `actions` (list of strings), `label`, `name`, `running` (boolean), `unit`.
- **ServiceActionDone**: `action`, `name`, `running` (boolean).
- **ServiceActionInput**: `action` (restart|reload).
- **SiteType**: `appListen`? (list of strings), `appPort`? (PortRange), `fields` (object), `phpVersions`? (list of strings), `reverseProxyUrl`?, `type` (php|nodejs|python|static|reverse-proxy), `versions`? (list of strings), `vhostTemplates`?.
- **SystemLog**: `lines` (list of strings), `truncated` (boolean), `unit`.

### Snapshots and backup types

File: `hostsnapshots.go`. A snapshot is designated by `<provider>:<identifier>` (`zfs:w3panel-…`, `hetzner:12345`). Providers: `zfs` (dataset of `/home`), `hetzner`, `vultr`, `do`, `aws`, `gce`. `POST /host/snapshots`: ZFS immediate (201), hosting provider as a `snapshot.create` job (202); `provider` optional when only one is configured. `DELETE` requires `snapshots:write` and refuses (409 `SNAPSHOT_PROTECTED`) a snapshot that W3Panel did not create or that the hosting provider protects. No provider: 409 `SNAPSHOTS_UNAVAILABLE`; credentials refused by the hosting provider: 409 `PROVIDER_CREDENTIAL_INVALID`; other hosting provider error: 502 `PROVIDER_ERROR`.

| Method and path | Scope | Minimum role | Input | Success (`data`) | Specific codes |
|---|---|---|---|---|---|
| `GET /host/backup-types` | `host:read` | admin | paginated | 200 `[BackupType]` | — |
| `GET /host/snapshot-schedule` | `host:read` | admin | — | 200 `[SnapshotSchedule]` | `SNAPSHOTS_UNAVAILABLE` |
| `PUT /host/snapshot-schedule` | `host:write` | admin | body `SnapshotScheduleInput` | 200 `[SnapshotSchedule]` | `SNAPSHOTS_UNAVAILABLE`, `VALIDATION_FAILED` |
| `GET /host/snapshots` | `host:read` | admin | `?provider`, paginated | 200 `[Snapshot]` | `SNAPSHOTS_UNAVAILABLE`, `PROVIDER_CREDENTIAL_INVALID`, `PROVIDER_ERROR` |
| `POST /host/snapshots` | `host:write` | admin | body `NewSnapshot` | 201 `Snapshot`, 202 `Job` | `SNAPSHOTS_UNAVAILABLE`, `VALIDATION_FAILED`, `PROVIDER_CREDENTIAL_INVALID`, `PROVIDER_ERROR`, `JOB_ALREADY_RUNNING` |
| `GET /host/snapshots/{snapshot}` | `host:read` | admin | — | 200 `Snapshot` | `SNAPSHOT_NOT_FOUND`, `PROVIDER_CREDENTIAL_INVALID`, `PROVIDER_ERROR` |
| `DELETE /host/snapshots/{snapshot}` | `snapshots:write` | admin | `?confirm={snapshot}` | 204 | `SNAPSHOT_NOT_FOUND`, `SNAPSHOT_PROTECTED`, `PROVIDER_CREDENTIAL_INVALID`, `PROVIDER_ERROR` |

- **BackupType**: `available` (boolean), `destination`?, `enabled` (boolean), `encrypted`? (boolean), `frequencyHours`? (integer), `keep`? (integer), `resource`?, `retentionDays`? (integer), `schedule`?, `type` (remote|databases|panel|zfs|cloud).
- **NewSnapshot**: `name`?, `provider`?.
- **Snapshot**: `automatic`? (boolean), `createdAt`, `deletable` (boolean), `id`, `name`, `provider` (zfs|hetzner|vultr|do|aws|gce), `size`?, `status`?.
- **SnapshotSchedule**: `automatic` (boolean), `frequencies` ([integer]), `frequencyHours` (integer), `provider`, `retentionDays` (integer), `retentions` ([integer]).
- **SnapshotScheduleInput**: `automatic`? (boolean|null), `frequencyHours`? (integer|null), `provider`?, `retentionDays`? (integer|null).

### Vhost templates

File: `vhosts.go`. Reading open to site managers (`host:read`); writing reserved for administrators (`vhosts:write`). `POST` with `name` and `content` adds a template (201); with `{"source": "system"}` replaces the system templates with those of the package (200, `imported`), refused entirely (409) if a custom template bears the name of a shipped template.

| Method and path | Scope | Minimum role | Input | Success (`data`) | Specific codes |
|---|---|---|---|---|---|
| `GET /host/vhost-templates` | `host:read` | site manager | paginated | 200 `[VhostTemplate]` | — |
| `POST /host/vhost-templates` | `vhosts:write` | admin | body `NewVhostTemplate` | 200 `ImportResult`, 201 `VhostTemplateDetail` | `VHOST_TEMPLATE_EXISTS`, `VHOST_TEMPLATES_UNAVAILABLE`, `VALIDATION_FAILED` |
| `GET /host/vhost-templates/{name}` | `host:read` | site manager | — | 200 `VhostTemplateDetail` | `VHOST_TEMPLATE_NOT_FOUND` |
| `DELETE /host/vhost-templates/{name}` | `vhosts:write` | admin | `?confirm={name}` | 204 | `VHOST_TEMPLATE_NOT_FOUND` |

- **ImportResult**: `imported` (integer).
- **NewVhostTemplate**: `content`?, `name`?, `source`? (system).
- **VhostTemplate**: `name`, `phpVersion`?, `rootDirectory`?, `type` (system|custom).
- **VhostTemplateDetail**: `name`, `phpVersion`?, `rootDirectory`?, `template`, `type` (system|custom), `varnishSettings`?.

### External modules (`/modules/{module}/…`, `/sites/{site}/{module}/…`)

File: `internal/api/routes/extmodules.go`. These routes are not in the fixed table: `Server.Dynamic` rereads them from the installed manifests on each request that no fixed route serves, and the specification is rebuilt when the modules change. The API checks the key, the scope, the role, the site and the body, then hands the call to the panel through `/run/w3panel/extapi.sock` (`host.Relay`). Codes: 404 `MODULE_DISABLED`, 502 `MODULE_ERROR` (invalid response from the module), 503 `MODULE_UNAVAILABLE` (panel or module stopped). Details: `../modules/external-modules.md` §11; full example: [`../modules/dolibarr.md`](../modules/dolibarr.md) §5.

### Git module (`/sites/{site}/git`)

Routes declared by `internal/modules/git/api.go` (`Module.APIRoutes`) and registered by `routes.registerModules`: each route is confined to `/sites/{site}/git` or `/modules/git`, to a `git:…` scope and to `GIT_…` codes registered at startup (`api.RegisterErrorCode`); any deviation is a panic at startup. The common handler (`Deps.moduleHandler`) answers 404 `MODULE_DISABLED` if the module is disabled or not allowed for this site (`module.Enabled`, `module.SiteAllowed`). The specification descriptions for these routes are in English. How the module works: `../modules/optional-modules.md` and `../modules/optional-modules.md`.

Module codes (all routes declare them): 422 `GIT_INVALID` (input refused, wrong passphrase), `GIT_FAILED` (git failure), `GIT_REFUSED` (refused by `w3panel-root`); 409 `GIT_HOST_KEY_UNKNOWN`, `GIT_BUSY`, `GIT_ALREADY_CONNECTED`, `GIT_KEY_IN_USE`; 404 `GIT_NOT_CONNECTED`, `GIT_KEY_NOT_FOUND`; 404 `MODULE_DISABLED`. The passphrase of an SSH key is sent in the body of every request that contacts the repository and is never stored. `GET …/git/operations` accepts `?limit=` (50 by default, 200 at most) and `GET …/git/rollback` accepts `?commit=`, not declared in the specification.

The 202 routes return a job (`Job`, kinds `git.connect`, `git.branch`, `git.update`, `git.rollback`), whose `result` is the `Change` or `APIConnected` object that the specification wrongly announces as the `data` of the 202 response.

| Method and path | Scope | Minimum role | Input | Success (`data`) | Specific codes |
|---|---|---|---|---|---|
| `GET /sites/{site}/git` | `git:read` | customer | — | 200 `APIStatus` | module codes |
| `DELETE /sites/{site}/git` | `git:write` | customer | — | 200 `APIStatus` | module codes |
| `PUT /sites/{site}/git/branch` | `git:write` | customer | body `APIBranch` | 202 `Job` | module codes |
| `POST /sites/{site}/git/branches` | `git:read` | customer | body `APIPassphrase` | 200 `APIRemote` | module codes |
| `POST /sites/{site}/git/check` | `git:read` | customer | body `APIConnect` | 200 `APICheck` | module codes |
| `PUT /sites/{site}/git/commands` | `git:write` | site manager | body `APICommands` | 200 `APICommands` | module codes |
| `POST /sites/{site}/git/connect` | `git:write` | customer | body `APIConnect` | 202 `Job` | module codes |
| `GET /sites/{site}/git/keys` | `git:read` | customer | — | 200 `[APIKey]` | module codes |
| `POST /sites/{site}/git/keys` | `git:write` | customer | body `APIKeyCreate` | 201 `APIKey` | module codes |
| `DELETE /sites/{site}/git/keys/{id}` | `git:write` | customer | — | 200 `APIKey` | module codes |
| `GET /sites/{site}/git/operations` | `git:read` | customer | — | 200 `[APIOperation]` | module codes |
| `GET /sites/{site}/git/rollback` | `git:read` | customer | — | 200 `Change` | module codes |
| `POST /sites/{site}/git/rollback` | `git:write` | customer | body `APIRollback` | 202 `Job` | module codes |
| `POST /sites/{site}/git/test` | `git:write` | customer | body `APITest` | 200 `APIRemote` | module codes |
| `POST /sites/{site}/git/update` | `git:write` | customer | body `APIPassphrase` | 202 `Job` | module codes |

- **APIBranch**: `branch`, `passphrase`?.
- **APICheck**: `branches` (list of strings), `defaultBranch`?, `operation`, `originMismatch`?, `working`? (Inspection|null).
- **APICommands**: `commands`.
- **APIConnect**: `branch`?, `confirmInit`? (boolean), `directory`, `hostKeyFingerprint`?, `keyId`? (integer), `passphrase`?, `private` (boolean), `provider`, `replaceOrigin`? (boolean), `url`.
- **APIConnected**: `operation`, `working`? (Inspection|null).
- **APIKey**: `createdAt`, `createdBy`, `fingerprint`, `id` (integer), `inUse` (boolean), `name`, `passphrase` (boolean), `publicKey`.
- **APIKeyCreate**: `name`, `passphrase`?.
- **APIOperation**: `branch`?, `commitAfter`?, `commitBefore`?, `date`, `durationMs` (integer), `kind`, `message`?, `provider`?, `result`, `url`?, `user`.
- **APIPassphrase**: `passphrase`?.
- **APIRemote**: `branches` (list of strings), `defaultBranch`?.
- **APIRepository**: `branch`, `commands`, `directory`, `keyId`? (integer), `lastUpdateAt`?, `lastUpdateCommit`?, `path`, `private` (boolean), `provider`, `state`, `url`.
- **APIRollback**: `commit`?.
- **APIStatus**: `connected` (boolean), `repository`? (APIRepository), `stateError`?, `working`? (Inspection).
- **APITest**: `keyId`? (integer), `passphrase`?.
- **Change**: `added` (integer), `after`, `before`, `commands`? (Result), `commandsRunning`? (boolean), `commits`? ([Commit]), `current` (Commit), `files`? (list of strings), `filesCount` (integer), `preview`? (boolean), `rebased`? (integer), `removed` (integer), `revert`? (boolean), `target` (Commit), `upToDate`? (boolean).
- **Commit**: `date`?, `hash`, `subject`?.
- **CommitFile**: `added` (integer), `binary`? (boolean), `deleted` (integer), `path`.
- **Inspection**: `ahead`? (integer), `author`?, `behind`? (integer), `body`?, `branch`?, `changes`? (list of strings), `date`?, `deletions`? (integer), `dir`, `dirty` (boolean), `empty` (boolean), `exists` (boolean), `files`? ([CommitFile]), `filesCount`? (integer), `filesMore`? (boolean), `gitFile`? (boolean), `head`?, `insertions`? (integer), `origin`?, `repo` (boolean), `subject`?, `tracking`?.
- **Result**: `clipped`? (boolean), `code` (integer), `durationMs` (integer), `output`?, `timedOut`? (boolean).

## curl examples

Variables used (the panel relay on 8443; port 8444 answers the same way):

```sh
API=https://panel.example.com:8443/api/v1
TOKEN='lpk_3f9a0c1b2d4e_…'        # token shown only once, at creation
AUTH="Authorization: Bearer $TOKEN"
# self-signed panel certificate: add --cacert /path/to/certificate.crt
```

User and key of the request (no scope required):

```sh
curl -sS -H "$AUTH" "$API/users/me"
```

```json
{"data":{"user":{"id":3,"userName":"alice","role":"site-manager","allSites":true,"sites":[]},"key":{"id":"3f9a0c1b2d4e","name":"deploy","scopes":["jobs:read","sites:read","sites:write"],"allowedIps":["203.0.113.10"],"createdAt":"2026-12-01T10:00:00Z","lastUsedAt":"2026-12-08T09:29:12Z","expiresAt":"2027-12-01T10:00:00Z"}},"meta":{}}
```

Create a PHP site (job), with an idempotency key, then follow the job:

```sh
curl -sS -X POST "$API/sites" -H "$AUTH" -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: create-www.example.com-1' \
  -d '{"type":"php","domainName":"www.example.com","siteUser":"exshop","phpVersion":"8.3","vhostTemplate":"Generic","sshKeys":["ssh-ed25519 AAAAC3Nza… admin@workstation"]}'
```

```json
{"data":{"id":"4be1c0d29a7f3e15","kind":"site.create","target":"www.example.com","status":"pending","keyName":"deploy","createdAt":"2026-12-08T09:30:00Z"},"meta":{"message":"tâche lancée : suivre GET /api/v1/jobs/4be1c0d29a7f3e15"}}
```

```sh
curl -sS -H "$AUTH" "$API/jobs/4be1c0d29a7f3e15"
curl -sS -H "$AUTH" "$API/jobs/4be1c0d29a7f3e15/logs?perPage=100"
```

List, filter, sort, paginate:

```sh
curl -sS -H "$AUTH" "$API/sites?type=php,nodejs&sort=-createdAt&page=2&perPage=50"
```

Purge a site's page cache (immediate, 200) and reset its permissions (job, confirmation):

```sh
curl -sS -X POST "$API/sites/www.example.com/actions" -H "$AUTH" -H 'Content-Type: application/json' \
  -d '{"action":"purge-cache","purge":"all"}'
curl -sS -X POST "$API/sites/www.example.com/actions?confirm=www.example.com" -H "$AUTH" \
  -H 'Content-Type: application/json' -d '{"action":"reset-permissions","path":"htdocs/www.example.com"}'
```

Create a database and its user, export a dump:

```sh
curl -sS -X POST "$API/databases" -H "$AUTH" -H 'Content-Type: application/json' \
  -d '{"site":"www.example.com","name":"exshopdb","userName":"exshopus","userPassword":"a-long-password"}'
curl -sS -X POST "$API/databases/exshopdb/exports" -H "$AUTH" -H 'Content-Type: application/json' \
  -d '{"file":"backups/exshopdb.sql.gz"}'
```

Delete a site (confirmation mandatory, primary domain):

```sh
curl -sS -X DELETE "$API/sites/www.example.com?confirm=www.example.com" -H "$AUTH"
```

Download then restore a backup (scopes `backups:download` and `backups:restore`); for a large archive, call port 8444 rather than the relay:

```sh
curl -sS -o site.tar.age -H "$AUTH" "https://panel.example.com:8444/api/v1/sites/www.example.com/backups/2026-12-07T02.00/archive"
curl -sS -X POST "$API/sites/www.example.com/restores?confirm=www.example.com" -H "$AUTH" \
  -H 'Content-Type: application/json' -d '{"backup":"2026-12-07T02.00"}'
```

Update a site connected to a Git repository, for example at the end of a continuous integration run. The `{}` body is required:

```sh
curl -sS -X POST "$API/sites/www.example.com/git/update" -H "$AUTH" \
  -H 'Content-Type: application/json' -d '{}'
```

```json
{"data":{"id":"4c97ed80dea96946","kind":"git.update","target":"www.example.com","status":"pending","keyName":"deploy-ci","createdAt":"2026-12-26T20:35:26Z"},"meta":{"message":"tâche lancée : suivre GET /api/v1/jobs/4c97ed80dea96946"}}
```

- Recommended key: a customer account that has only this site, and the `git:write` scope alone. Add `jobs:read` to follow the job. A 202 response means that the job was started, not that it succeeded.
- A key requires allowed addresses: the call suits a server with a fixed address, not the runners hosted by GitHub, whose addresses change.
- The Git module must be enabled and allowed for the site. An SSH key protected by a passphrase does not suit an automatic call: the passphrase would have to be written in the body.

Monitoring (code 200 or 503):

```sh
curl -sS -o /dev/null -w '%{http_code}\n' -H "$AUTH" "$API/host/health"
```

Specification without the service running:

```sh
w3panel-api openapi > openapi.json
```

## Adding or changing a route

1. Declare an `api.Route` in the `register…` function of the resource's file (`internal/api/routes/*.go`): `Method`, `Path` (relative to `/api/v1`, `{name}` parameters), `Tag`, `Summary`, `Description`, `Scope` (existing `apikey` scope; empty only for `/users/me`), `Access` (empty = administrators), `Request` and `Response` (sample values of Go types: the specification is derived from them by reflection, `json`, `doc`, `enum` tags), `Status`, `Alt` (other successes, for example 202), `Query`, `Confirm`, `Errors`, `Paginated`, `Raw`/`RawType`, `Handle`.
2. In `Handle`, load the site with `Deps.loadSite` (visibility check), return business errors as `*api.Error` (codes present in `errorStatus`), start a long operation with `Deps.submitLocked` with its locks, write an event with `Deps.audit` if the generic `API_WRITE` event is not enough.
3. A new route open to site managers or customers is added to `TestRouteAccessLevels`; a paginated list to `TestPaginatedLists`. Tests covering all routes: `TestRoutesCoverage`, `TestEveryRouteChecksItsScope`, `TestEveryRouteRefusesOtherSite`, `TestDeclaredErrorCodesKnown`; job shape: `TestJobContract`; framework: `internal/api/api_test.go`.
4. A module route is declared in the module (`module.APIRoute`, module prefixes and scopes); see `../modules/optional-modules.md`.

The panel's keys page and Swagger UI read the same route table (`loadAPIRoutes`, `loadAPISpec`): nothing to copy elsewhere.

## Known limitations

See [limits-and-findings.md](../development/limits-and-findings.md):

- L137: no generic `POST /jobs`; each operation starts its own job;
- L139: a client never designates a file on the server; certificates in PEM inside the JSON, dumps in the site account folder;
- L160: `vhosts:write` grants almost free-form nginx directives;
- L171: the UFW firewall, once active, blocks port 8444 until a rule opens it;
- L202: a deleted site cannot be restored;
- L220: per-site Redis, not exposed by the API.

Other settings remain outside the API (resource limits, quotas, per-site SSH/FTP access, page cache settings, server applications, UFW firewall, ACME-DNS): list in `rest-api.md`.
