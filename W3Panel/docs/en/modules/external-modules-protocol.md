# External modules: protocol

**English** · [Français](../../fr/modules/doc_modules-externes-protocole.md)

> **Specification being implemented.** The three `/w3p/v1/*` requests of §3 are in the code (`internal/extmanage`). Pages, actions, the capabilities socket, jobs and API routes are still to do.

The overall design, the manifest, the permissions and the life cycle are described in [docs/en/modules/external-modules.md](external-modules.md).

## Contents

1. [Transport](#1-transport)
2. [Common rules](#2-common-rules)
3. [From the panel to the module](#3-from-the-panel-to-the-module)
4. [Pages described in JSON](#4-pages-described-in-json)
5. [From the module to the panel: the capabilities socket](#5-from-the-module-to-the-panel-the-capabilities-socket)
6. [Jobs](#6-jobs)
7. [API routes](#7-api-routes)
8. [Errors and limits](#8-errors-and-limits)

## 1. Transport

HTTP/1.1 over a Unix socket, JSON bodies in both directions.

| Direction | Socket | Who listens | Who may connect |
|---|---|---|---|
| panel → module | `/run/w3panel-mod-<id>/api.sock` | the module (descriptor 3, opened by systemd) | `wpanel` only (0600): the panel and `w3panel-api` |
| module → panel | `/run/w3panel/modcore.sock` | the panel | the `w3panel-mod-*` accounts, recognized by `SO_PEERCRED` |

The module receives its socket already open (socket activation): in Go, `net.FileListener(os.NewFile(3, "api.sock"))`. The SDK of the modules repository does this for it.

The panel deduces the module from the peer UID of `modcore.sock`. There is no token and no secret to distribute.

## 2. Common rules

- Each request carries `W3P-Protocol: 1`. A version the other side does not understand gets `PROTOCOL_UNSUPPORTED`.
- Both sides **ignore unknown JSON fields and unknown headers**, so additions do not break anything. A breaking change moves the protocol to version 2; the panel keeps version 1 for an announced period.
- Bodies in `application/json; charset=utf-8`, valid UTF-8, with no control character other than `\n` and `\t` in texts.
- The panel never passes to the module: a cookie, an API key, the account name or e-mail address (except through `clients.read`), a panel secret.

**Context** passed by the panel on each request tied to a user:

| Header | Content |
|---|---|
| `W3P-Request-Id` | request identifier, to give back to the capabilities socket to act on its behalf |
| `W3P-User-Id` | numeric account identifier |
| `W3P-User-Role` | `admin`, `site_manager` or `client` |
| `W3P-Locale` | the user's language (`fr`, `en`, `pt_BR`…) |
| `W3P-Source` | `panel` or `api` |
| `W3P-Api-Key-Id` | API key identifier (`api` source only) |

## 3. From the panel to the module

| Request | Role |
|---|---|
| `GET /w3p/v1/hello` | handshake. Response: `{"protocol":1,"id":"dolibarr","version":"1.0.0"}`, which must match the manifest |
| `GET /w3p/v1/health` | status, asked when the Modules page is shown. Response: `{"status":"ok"}` or `{"status":"degraded","text":"…"}` |
| `POST /w3p/v1/lifecycle` | `{"event":"installed"}`, `{"event":"upgraded","from":"1.0.0"}`, `{"event":"uninstalling","purge":false}`: the module prepares or migrates its own data in its folder, under its account |
| `GET /ui/<page>` | page described in JSON (§4) |
| `POST /ui/<page>` | action of a form or a button (§4.3) |
| `<METHOD> /api/<path>` | API route declared in the manifest (§7) |

Timeouts: connection within 2 s, response within 30 s. Beyond that, the panel shows "Module unavailable" and records the failure in the log.

## 4. Pages described in JSON

### 4.1 Response

```json
{
  "ui": 1,
  "title": "Create a Dolibarr Site",
  "blocks": [
    {"type": "alert", "level": "warning", "text": "No PostgreSQL server: MariaDB only."},
    {"type": "form", "id": "create", "submit": "Create", "fields": [
      {"type": "text", "name": "domainName", "label": "Domain Name", "required": true, "max": 253},
      {"type": "select", "name": "version", "label": "Version", "options": [{"value": "24.0.4", "label": "24.0.4"}], "value": "24.0.4"},
      {"type": "password", "name": "adminPassword", "label": "Admin Password", "help": "Leave empty to generate one."},
      {"type": "toggle", "name": "sendCredentials", "label": "Send the credentials to the client", "shows": ["client"]},
      {"type": "select", "name": "client", "label": "Client", "options": []}
    ]}
  ]
}
```

- Texts are plain text. The panel escapes them; there is no HTML.
- Labels are already in the language of `W3P-Locale`: the module translates them itself, with its `lang/` files.
- An unknown block or field is ignored and reported in the module's log.

### 4.2 Blocks

| Block | Fields |
|---|---|
| `heading` | `text`, `level` (2 or 3) |
| `text` | `text` |
| `alert` | `level` (`info`, `success`, `warning`, `danger`), `text` |
| `badge` | `text`, `level` |
| `code` | `text` |
| `keyvalue` | `items`: `[{"label":…, "value":…}]` |
| `table` | `columns`, `rows`, and optional per-row `actions` (button) |
| `form` | `id`, `fields`, `submit` |
| `button` | `action`, `label`, `confirm` (optional) |
| `link` | `page`, `label`: a page of the same module only |
| `progress` | `job`: identifier of a job (§6); the panel follows it and shows its result |
| `secret` | `job`, `name`: a secret of the job's result, shown once |

Form fields: `text`, `email`, `password`, `number`, `textarea`, `select`, `checkbox`, `toggle`. Each has `name`, `label`, and depending on the type `value`, `required`, `max`, `min`, `options`, `help`, `shows` (for `toggle`: names of the fields shown when the box is checked).

### 4.3 Actions

1. The panel draws the form with its CSRF token and a hidden field that holds the **signed definition** of the form: page, identifier, names, types and lengths of the fields, user, lifetime. The signature is an HMAC derived from the application secret.
2. On submission, the panel checks the token, the signature, the user's rights, then converts each value according to its type. An undeclared field is refused.
3. It sends `POST /ui/<page>` to the module:

   ```json
   {"action": "create", "values": {"domainName": "erp.example.com", "version": "24.0.4", "sendCredentials": true}}
   ```

4. The module answers with a page (for instance the form with its errors) or with a redirection:

   ```json
   {"redirect": "installed", "flash": {"level": "success", "text": "The site is being created."}}
   ```

   Per-field errors: `{"ui":1, …, "errors": {"domainName": ["This domain is already used."]}}`.

## 5. From the module to the panel: the capabilities socket

Each call is checked (module enabled, permission approved, module's site, running job) and recorded in the audit log.

| Request | Permission |
|---|---|
| `GET /v1/server` | `server.read` |
| `GET /v1/php` | `server.php.read`: `[{"version":"8.4","extensions":["curl","gd",…]}]` |
| `GET /v1/databases/servers` | `databases.servers.read`: `[{"engine":"mysql","version":"11.8"}]` |
| `GET /v1/clients` | `clients.read` (request from an administrator, with `W3P-Request-Id`) |
| `POST /v1/fetch` | `net.fetch`: `{"url":"https://api.github.com/repos/Dolibarr/dolibarr/releases"}` |
| `POST /v1/jobs` | opens a job (§6), with `W3P-Request-Id` |
| `POST /v1/sites` | `sites.create`: `{"domainName":…, "siteUser":…, "phpVersion":…, "vhostTemplate":"Dolibarr", "login":{…}}` |
| `POST /v1/sites/{id}/databases` | `site.databases.create`: `{"engine":"mysql","dbPrefix":"dolidb","userPrefix":"dolius"}` |
| `POST /v1/sites/{id}/databases/{name}/execute` | `site.databases.execute`: `{"sql":"…"}` |
| `POST /v1/sites/{id}/archive` | `site.archive.deploy`: `{"url":…, "sha256":…, "dir":"", "strip":1}`; without `sha256`, returns the computed checksum so the module can record it |
| `GET`, `PUT`, `DELETE /v1/sites/{id}/files/{path}` | `site.files.read`, `site.files.write`; `PUT` with `{"content":"<base64>","mode":"640"}` |
| `POST /v1/sites/{id}/chmod` | `site.files.write`: `{"path":…, "recursive":true, "dirs":"750", "files":"640"}` |
| `POST /v1/sites/{id}/php` | `site.php.run`: `{"phpVersion":"8.4", "dir":"htdocs/install", "script":"step1.php", "args":[…], "timeout":120}` |
| `POST /v1/sites/{id}/client` | `sites.assign`: `{"clientId":12}` |
| `POST /v1/sites/{id}/mail` | `mail.send`: `{"subject":…, "text":…}`, to the attached client |
| `POST /v1/audit` | `audit.write`: `{"name":"SITE_CREATE","data":{…}}` |

`{path}` and `dir` are relative to the site folder; the core refuses `..`, absolute paths and links that leave the folder.

Every call marked "job" in §8 of [external-modules.md](external-modules.md#8-permissions) carries `W3P-Job-Id`.

## 6. Jobs

| Request | Role |
|---|---|
| `POST /v1/jobs` (with `W3P-Request-Id`) | opens a job: `{"name":"site.create","label":"erp.example.com"}` → `{"id":"j_…"}` |
| `POST /v1/jobs/{id}/progress` | `{"step":3,"steps":11,"text":"Downloading Dolibarr 24.0.4"}` |
| `POST /v1/jobs/{id}/finish` | `{"result":{…},"secrets":{"password":"…"}}` or `{"error":{"code":"…","text":"…"}}` |

- A job lasts at most 1 h. Past that delay, or if the module stops, the core marks it as failed.
- **A failed job has its sites removed by the core** (sites created through `POST /v1/sites` during this job, with their databases and their account).
- `secrets` are encrypted as soon as they are received. They are returned once, then erased: to the `secret` block of the page that follows the job, or to `GET /api/v1/jobs/{id}` for the API key that started it. They are erased after 24 h if they are never read.
- The result without the secrets is kept like the other API jobs.

## 7. API routes

A route declared in the manifest:

```json
{"method": "POST", "path": "sites", "scope": "write", "min_role": "site_manager", "schema": {"type": "object", "…": "…"}}
```

becomes `POST /api/v1/modules/<id>/sites`. `w3panel-api`:

1. checks the key, the `<id>:write` scope, the minimum role and the module's state;
2. checks the body against `schema` (reduced JSON Schema: `type`, `properties`, `required`, `enum`, `maxLength`, `minLength`);
3. sends `POST /api/sites` to the module, with the context from §2;
4. returns the module's response: `200` (`{"data":…}`), `202` (`{"job":"j_…"}`), `422` (`{"errors":{"field":["…"]}}`), with the API's error format.

## 8. Errors and limits

Error format in both directions: `{"error":{"code":"PERMISSION_DENIED","message":"…"}}`, with the HTTP status.

| Code | Meaning |
|---|---|
| `PROTOCOL_UNSUPPORTED` | protocol version not understood |
| `PERMISSION_DENIED` | permission missing, not approved, or insufficient role |
| `NOT_MODULE_SITE` | the site was not created by this module |
| `JOB_REQUIRED` | call marked "job" without a running job |
| `HOST_NOT_ALLOWED` | host missing from the manifest |
| `NOT_FOUND`, `INVALID`, `TOO_LARGE`, `RATE_LIMITED`, `UNAVAILABLE`, `INTERNAL` | usual meaning |

| Limit | Value |
|---|---|
| JSON page | 1 MiB, 1,000 table rows |
| request body | 1 MiB (8 MiB for a file) |
| connection, response | 2 s, 30 s |
| job | 1 h |
| calls to the capabilities socket | 60 per second and per module |
| `net.fetch` | 1 MiB, 10 s |
| archive | 200 MiB |
| `site.php.run` | 10 min |
