# External modules: protocol

**English** · [Français](../../fr/modules/doc_modules-externes-protocole.md)

> **Available from 0.60.0.** Where the code is: `/w3p/v1/*` requests of §3 in `internal/extmanage`, pages and actions of §4 in `internal/extpage` and `internal/panel/extpages.go`, §5 and §6 in `internal/extmodule/host`, API routes of §7 in `internal/api/routes/extmodules.go`.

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
| `W3P-Api-Key-Id` | API key identifier (`api` source only); `W3P-User-Id` is then `0` if the key has no user (`admin` role) |
| `W3P-Site-Id`, `W3P-Site-Domain` | site of a site API route (§7) |

**Log**: what the module writes to its output goes to journald and to the panel's Logs page, service `module-<id>`. A JSON line with `level` and `msg` keeps its level and its other fields; any other line becomes the message ([logs.md](logs.md)). Never write a secret there.

## 3. From the panel to the module

| Request | Role |
|---|---|
| `GET /w3p/v1/hello` | handshake. Response: `{"protocol":1,"id":"dolibarr","version":"1.0.0"}`, which must match the manifest |
| `GET /w3p/v1/health` | status, asked when the Modules page is shown. Response: `{"status":"ok"}` or `{"status":"degraded","text":"…"}` |
| `POST /w3p/v1/lifecycle` | `{"event":"installed"}`, `{"event":"upgraded","from":"1.0.0"}`, `{"event":"uninstalling","purge":false}`: the module prepares or migrates its own data in its folder, under its account |
| `GET /ui/<page>` | page described in JSON (§4); `?job=j_…` if a redirection named a job (§4.3) |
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
- An unknown block or field type is ignored and reported in the panel's log (the panel cannot write to the module's). A known but malformed block makes the panel refuse the page.
- The response has status 200. Any other status, an invalid page or a timeout gives the "Module unavailable" page (503), with the details in the panel's log.
- A module has two pages: the one named by its card (`route` in the manifest), at `/site/new/<id>`, and `installed`, at `/site/installed/<id>`. Links and redirections only lead to these.

### 4.2 Blocks

| Block | Fields |
|---|---|
| `heading` | `text`, `level` (2 or 3) |
| `text` | `text` |
| `alert` | `level` (`info`, `success`, `warning`, `danger`; `info` by default), `text` |
| `badge` | `text`, `level` |
| `code` | `text` |
| `keyvalue` | `items`: `[{"label":…, "value":…}]` |
| `table` | `columns`, `rows`: `[{"cells":["…"], "actions":[button, …]}]`; one cell per column, `actions` optional (5 buttons at most) |
| `form` | `id`, `fields`, `submit` |
| `button` | `action`, `label`, `value` and `confirm` (optional); `value` is signed by the panel and comes back unchanged to the module, in `values.value` |
| `link` | `page`, `label`: a page of the same module only |
| `progress` | `job`: identifier of a job (§6); the panel follows it, then reads the page again at the end. The module then shows the result there |
| `secret` | `job`, `name`, `label` (optional): a secret of the job's result, shown once, to the account that started it |

Form fields: `text`, `email`, `password`, `number`, `textarea`, `select`, `checkbox`, `toggle`. Each has `name`, `label`, and depending on the type `value`, `required`, `max`, `min`, `options`, `help`, `shows` (for `toggle`: names of the fields shown when the box is checked).

- `number`: an integer, bounded by `min` and `max`. For a text, these are lengths (1,000 characters by default, 20,000 for `textarea`).
- A field shown by an unchecked `toggle` is neither required, checked nor forwarded. A `toggle` cannot show another `toggle`, and a field is shown by one only.
- The value of a `password` field given by the module is ignored, and this field is never shown again.

### 4.3 Actions

1. The panel draws the form with its CSRF token and a hidden field that holds the **signed definition** of the form: module and version, page, identifier, names, types, bounds and options of the fields, user, lifetime (12 h). The signature is an HMAC derived from the application secret.
2. On submission, the panel checks the token, the signature, the user's rights, then converts each value according to its type. An undeclared field is refused. A refused value (required, too long, not an option…) shows the form again with what was typed, except passwords: the module only receives valid values.
3. It sends `POST /ui/<page>` to the module:

   ```json
   {"action": "create", "values": {"domainName": "erp.example.com", "version": "24.0.4", "sendCredentials": true}}
   ```

4. The module answers with a page (for instance the form with its errors) or with a redirection:

   ```json
   {"redirect": "installed", "job": "j_…", "flash": {"level": "success", "text": "The site is being created."}}
   ```

   `job` is optional: the target page receives it in `?job=`.

   Per-field errors: `{"ui":1, …, "errors": {"domainName": ["This domain is already used."]}}`. The panel then puts back what was typed, except passwords.

## 5. From the module to the panel: the capabilities socket

HTTP over `/run/w3panel/modcore.sock`, in JSON, with the `W3P-Protocol: 1` header. The module is recognized by the account of its process (`SO_PEERCRED`); any other account is cut off before anything is read. Each call is checked (module enabled, permission approved, module's site, running job). The audit log records: a job opened or finished, a site created or removed, a database created, SQL run (without its text), an archive deployed, a PHP script run (its name, without its arguments), a client attached, an e-mail sent (its subject) and `audit.write`. Reads and file writes are not recorded.

| Request | Permission |
|---|---|
| `GET /v1/server` | `server.read` |
| `GET /v1/php` | `server.php.read`: `[{"version":"8.4","extensions":["curl","gd",…]}]` |
| `GET /v1/databases/servers` | `databases.servers.read`: `[{"engine":"mysql","version":"11.8"}]` |
| `GET /v1/clients` | `clients.read` (request from an administrator, with `W3P-Request-Id`) |
| `POST /v1/fetch` | `net.fetch`: `{"url":"https://api.github.com/repos/Dolibarr/dolibarr/releases"}` → `{"status":200,"contentType":"application/json","body":"…"}`; port 443, text or JSON, 1 MiB and 10 s at most, redirects not followed, private addresses refused |
| `POST /v1/jobs` | opens a job (§6), with `W3P-Request-Id` |
| `POST /v1/sites` | `sites.create`: `{"domainName":…, "siteUser":…, "phpVersion":…, "vhostTemplate":"Dolibarr", "login":{"sshKeys":…, "password":…, "ftpPassword":…}}` → `{"id":12, "domainName":…, "siteUser":…, "phpVersion":…, "home":…, "directory":…, "rootDirectory":…}`; the template must be in `vhost_templates` |
| `POST /v1/sites/check` | `sites.create`, without a job but with `W3P-Request-Id`, during an action: same body as `POST /v1/sites`, same checks, nothing is created → `{"fields":{"domainName":["…"]}}`, empty if the site can be created. To be called before opening the job, to show refusals under the fields; the creation checks again |
| `POST /v1/sites/{id}/databases` | `site.databases.create`: `{"engine":"mysql","dbPrefix":"dolidb","userPrefix":"dolius"}` (prefixes of 4 to 8 letters) → `{"engine":…, "name":"dolidb01", "host":…, "port":3306, "user":"dolius01", "password":…}` |
| `POST /v1/sites/{id}/databases/{name}/execute` | `site.databases.execute`: `{"sql":"…"}` → `{"rows":3}` |
| `POST /v1/sites/{id}/archive` | `site.archive.deploy`: `{"url":…, "sha256":…, "dir":"", "strip":1}` → `{"sha256":…}`, the computed checksum; without `sha256`, the module must record it; if different: 422 `CHECKSUM_MISMATCH`, nothing is extracted |
| `GET`, `PUT`, `DELETE /v1/sites/{id}/files/{path}` | `site.files.read`, `site.files.write`; `GET` returns `{"content":"<base64>"}`; `PUT` with `{"content":"<base64>","mode":"640"}` creates the missing folders; `DELETE …?recursive=true` for a folder |
| `POST /v1/sites/{id}/chmod` | `site.files.write`: `{"path":…, "mode":"400"}`, or `{"path":…, "recursive":true, "dirs":"750", "files":"640"}` |
| `POST /v1/sites/{id}/php` | `site.php.run`: `{"dir":"htdocs/install", "script":"step1.php", "args":[…], "timeout":120}`, with the PHP of the site → `{"exitCode":0, "output":"…"}` (the last 64 KiB); a code other than 0 is not an error of the call |
| `POST /v1/sites/{id}/client` | `sites.assign`: `{"clientId":12}` |
| `POST /v1/sites/{id}/mail` | `mail.send`: `{"subject":…, "text":…}`, to the attached client; `mailReady` of `GET /v1/server` tells whether the panel can send |
| `POST /v1/audit` | `audit.write`: `{"name":"SITE_CREATE","data":{…}}`, recorded as `EXT_<ID>_SITE_CREATE` (4 KiB at most) |

`{id}` is a site created by the running job; any other gives 404 `NOT_MODULE_SITE`. One request at a time per job (409 otherwise). `{path}`, `path` and `dir` are relative to `directory`, the site folder; the core refuses `..`, absolute paths and links that leave the folder.

The arguments of a PHP script can be read in the process list and in the `sudo` log: a password goes through a file in `600`, removed afterwards.

Every call marked "job" in §8 of [external-modules.md](external-modules.md#8-permissions) carries `W3P-Job-Id`.

Errors: `{"error":{"code":"INVALID","message":"…","fields":{"domainName":["…"]}}}`. `fields` is only given for a refused site (422): messages translated into the user's language, to put back as they are in `errors`. `POST /v1/sites` may answer this 422 even after a `POST /v1/sites/check` without error: the domain or the account has just been taken by another creation. Beyond 60 calls per second, the module gets 429.

## 6. Jobs

| Request | Role |
|---|---|
| `POST /v1/jobs` (with `W3P-Request-Id`) | opens a job: `{"name":"site.create","label":"erp.example.com"}` → `{"id":"j_…"}` |
| `POST /v1/jobs/{id}/progress` | `{"step":3,"steps":11,"text":"Downloading Dolibarr 24.0.4"}` |
| `POST /v1/jobs/{id}/finish` | `{"result":{…},"secrets":{"password":"…"}}` or `{"error":{"code":"…","text":"…"}}` |

- A job is only opened during an **action** (form, button, or API request other than `GET`) of an administrator or a site manager, never while a page is displayed. A module has at most 4 running.
- It lasts at most 1 h. Past that delay, if the process that opened it stops, or if the panel restarts, the core marks it as failed.
- The user's rights are reread on each call: a disabled or demoted account can no longer do anything through a job already open, except declare it failed. For a job started through the API, the key must also still be valid.
- **A failed job has its sites removed by the core** (sites created through `POST /v1/sites` during this job, with their databases and their account).
- `secrets` are encrypted as soon as they are received. They are returned once, then erased: to the `secret` block of the page that follows the job, or to `GET /api/v1/jobs/{id}` for the API key that started it. They are erased after 24 h if they are never read. At most 10, of 1024 characters.
- The job, without the secrets, is kept for 30 days after it ends.

## 7. API routes

A route declared in the manifest:

```json
{"method": "POST", "path": "sites", "scope": "write", "min_role": "site_manager", "summary": {"en": "Create a site"}, "schema": {"type": "object", "…": "…"}}
```

becomes `POST /api/v1/modules/<id>/sites`; with `"site": true`, `/api/v1/sites/{site}/<id>/sites`. `w3panel-api`:

1. checks the key, the `<id>:write` scope, the minimum role and the module's state;
2. checks the body against `schema` (reduced JSON Schema: `type` (`object`, `string`, `integer`, `number`, `boolean`), `description`, `properties`, `required`, `enum`, `maxLength`, `minLength`; 5 levels). A field outside the schema is refused. A route without `schema`, hence every `GET`, takes no body;
3. sends `POST /api/sites` to the module, through the panel, with the context from §2;
4. returns the module's response: `200` (`{"data":…}`), `202` (`{"job":"j_…"}`), `404`, `422` (`{"errors":{"field":["…"]}}`), in the API's format. The job of a `202` must have been opened by this key. Any other response gives 502 `MODULE_ERROR`.

A manifest is refused if a schema has an unknown keyword, or if two routes cannot be told apart (`a/{x}` and `{y}/b`). `summary` (optional, English required) is the title of the route in Swagger.

## 8. Errors and limits

Error format in both directions: `{"error":{"code":"PERMISSION_DENIED","message":"…"}}`, with the HTTP status.

| Code | Meaning |
|---|---|
| `PROTOCOL_UNSUPPORTED` | protocol version not understood |
| `PERMISSION_DENIED` | permission missing, not approved, or insufficient role |
| `NOT_MODULE_SITE` | the site was not created by the running job |
| `CHECKSUM_MISMATCH` | the archive does not have the expected checksum |
| `JOB_REQUIRED` | call marked "job" without a running job |
| `HOST_NOT_ALLOWED` | host missing from the manifest |
| `NOT_FOUND`, `INVALID`, `TOO_LARGE`, `RATE_LIMITED`, `UNAVAILABLE`, `INTERNAL` | usual meaning |

| Limit | Value |
|---|---|
| JSON page | 1 MiB, 200 blocks, 1,000 table rows, 100 fields per form, 500 options per list |
| request body | 1 MiB (8 MiB for a file) |
| connection, response | 2 s, 30 s |
| job | 1 h |
| calls to the capabilities socket | 60 per second and per module |
| `net.fetch` | 1 MiB, 10 s |
| archive | 200 MiB |
| `site.php.run` | 10 min |
