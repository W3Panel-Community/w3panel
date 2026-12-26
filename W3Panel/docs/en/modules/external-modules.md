# Official external modules

**English** · [Français](../../fr/modules/doc_modules-externes.md)

> **Specification being implemented.** Already in the code: reading packages and the signed index (`internal/extmodule`), the root operations with their development `wpanelctl` commands (`w3panel-root extmodule`, `internal/rootop/extmodule.go`), the publisher's tool `w3panel-modtool` (`cmd/w3panel-modtool`, `internal/modtool`), and the "External modules" tab of the Modules page (`internal/extmanage`, `internal/panel/extmodules.go`), the card and pages of modules (`internal/extpage`, `internal/panel/extpages.go`). The capabilities socket (`internal/extmodule/host`) has jobs, secrets, the rollback, and all the permissions of §8. The API routes of modules (§11) are served by `w3panel-api` (`internal/api/routes/extmodules.go`). The settings page of modules is still to do; no module is published in the official catalog yet. The public signing key is compiled in (`extmodule.TrustedKeys`). The planned names for these parts may change, and this document will be updated at the same time.

The protocol between the panel and a module is described in [docs/en/modules/external-modules-protocol.md](external-modules-protocol.md). The modules compiled into W3Panel (Git, Console, MCP) are described in [docs/en/modules/optional-modules.md](optional-modules.md).

## Contents

1. [Two families of modules](#1-two-families-of-modules)
2. [Security principles](#2-security-principles)
3. [Architecture](#3-architecture)
4. [Names and locations](#4-names-and-locations)
5. [The package and the manifest](#5-the-package-and-the-manifest)
6. [The signed catalog](#6-the-signed-catalog)
7. [Process confinement](#7-process-confinement)
8. [Permissions](#8-permissions)
9. [Jobs and secrets](#9-jobs-and-secrets)
10. [Interface: Modules page, cards, pages described in JSON](#10-interface-modules-page-cards-pages-described-in-json)
11. [Module API](#11-module-api)
12. [Life cycle](#12-life-cycle)
13. [First module: Dolibarr](#13-first-module-dolibarr)
14. [Outside the first version](#14-outside-the-first-version)

## 1. Two families of modules

| | Built-in modules | Official external modules |
|---|---|---|
| Examples | Git, Console, MCP | Dolibarr |
| Form | Go packages compiled into the W3Panel binaries | Go programs compiled separately, one process per module |
| Delivery | in the W3Panel `.deb` package | downloaded from the W3Panel distribution site |
| Signature | that of the W3Panel package | ed25519-signed catalog, public key compiled into W3Panel |
| Rights | those of the panel, plus their own root operations | no rights of their own: everything goes through the panel, permission by permission |
| Modules page | "Built-in modules" tab | "External modules" tab |

Only **official** modules are accepted: those of the W3Panel repository, signed with its key. There is no third-party repository, and no way to add one. An unsigned package can only be installed from the command line, by root, for development (§12).

An external module cannot use the name of a built-in module (`git`, `console`, `mcp`). Both families therefore share the same addresses (§11).

## 2. Security principles

The signature rules out a malicious author. Two risks remain: **a flaw in the module**, and **theft of the signing key**, which would make a trapped package look official. An external module is therefore treated as a program that is not allowed to do everything:

- it runs under its own system account, without root rights, without `sudo`, with the network cut off (§7);
- it reads neither the panel database, nor its settings, nor its secrets;
- it acts on the server only through the panel's **capabilities socket**, and only through the permissions the administrator approved at installation (§8);
- permissions that touch sites only apply to **the sites the module created**, and only **during a job opened by a user** (§9);
- **no module code reaches the browser**: the module describes its pages in JSON and the panel draws them with its own templates (§10);
- root checks the signature and the checksum of each package again before installing it; a compromised panel therefore cannot install an unsigned package.

A confined official module is less exposed than a built-in module, which runs inside the panel with all its powers.

## 3. Architecture

```
private repository "w3panel-modules" (one folder per module, Go SDK, validator, packager)
        │ publication: packages + signed catalog (private key on the publisher's workstation)
        ▼
distribution site: /modules/index.json, /modules/index.json.sig,
                   /modules/<id>/w3panel-mod-<id>_<version>_<arch>.tar.gz
        │ download by the panel
        ▼
w3panel (wpanel) ── Modules > "External modules" ──> sudo w3panel-root extmodule …
        │                                              (signature, checksum, account, units)
        │ pages, actions, life cycle: HTTP + JSON
        ▼
/run/w3panel-mod-<id>/api.sock ──> w3panel-mod-<id>.service (account w3panel-mod-<id>, confined)
                                         │ capability calls, according to its permissions
                                         ▼
                             /run/w3panel/modcore.sock (panel; identity by SO_PEERCRED)

w3panel-api ── /api/v1/modules/<id>/… ──> /run/w3panel/extapi.sock (panel) ──> module
```

- The **module decides**: form, validation of the values, order of the steps, result.
- The **core acts**: it creates the site and the database, downloads, writes the files, runs PHP. It checks each call, records in the audit log those that change something and keeps the rollback.
- The **panel never contacts a module at startup**. A stopped, failed or silent module prevents no panel page from showing: its area shows "Module unavailable".

Planned code in W3Panel:

| Location | Role |
|---|---|
| `internal/extmodule` | manifest, package, signed catalog, versions (pure functions) |
| `internal/extmanage` | catalog download and verification, operations on modules, state in the database, handshake and events; shared by the panel and `wpanelctl` |
| `internal/extpage` | pages described in JSON: strict reading, signed form definitions, conversion of values |
| `internal/extmodule/host` | capabilities socket, permissions, jobs, secrets; private socket through which `w3panel-api` hands the calls of module routes to the panel |
| `internal/panel` (external module pages) | "External modules" tab, cards, rendering of JSON pages, actions |
| `internal/api`, `internal/api/routes/extmodules.go` | API routes declared by modules: checks, Swagger, jobs |
| `w3panel-root extmodule` | install, update, rollback, removal, start, stop, logs |
| `cmd/w3panel-modtool`, `internal/modtool` | publisher's tool: key, package, publication (§6), not in the package |

## 4. Names and locations

One single name per module, `w3panel-mod-<id>`, after `w3panel-acmedns` (account, unit and folders with the same name).

| Item | Example for Dolibarr |
|---|---|
| Identifier | `dolibarr`: `^[a-z][a-z0-9]{1,19}$`, at most 20 characters (a Linux account name has at most 32) |
| System account | `w3panel-mod-dolibarr`: no group, no sudoers entry. It cannot overlap a site account, limited to 12 characters |
| systemd units | `w3panel-mod-dolibarr.socket`, `w3panel-mod-dolibarr.service` |
| Module socket | `/run/w3panel-mod-dolibarr/api.sock` (owned by `wpanel`, 0600) |
| Code | `/usr/lib/w3panel/modules/dolibarr/<version>/` (root, read-only), `current` link to the active version, `previous` link to the previous one (only one is kept) |
| Module data | `/var/lib/w3panel-mod-dolibarr/` (`StateDirectory`, module account, 0700) |
| Backup before an update | `/var/backups/w3panel-mod-dolibarr/data-<version>.tar.gz` (root, 0700): only one, that of the previous version |
| Package | `w3panel-mod-dolibarr_1.0.0_amd64.tar.gz` |
| Capabilities socket | `/run/w3panel/modcore.sock`; `/run/w3panel` is created by `w3panel.service` (`RuntimeDirectory=`) and visible to modules without any setting in their unit, even after a restart of the panel |
| API route socket | `/run/w3panel/extapi.sock` (`wpanel`, 0600; any other account is cut off before anything is read): from `w3panel-api` to the panel |

## 5. The package and the manifest

The package is an ordinary tar.gz archive. It contains:

- `module.json`: the manifest;
- the entry program (`bin/<id>`), statically compiled;
- `lang/<language>.json`: the module's labels, English required;
- `icon.png` (optional): at most 64 KiB and 256 × 256, decoded and checked by the panel, served by it. SVG is not allowed, because it can contain script.

Root refuses an archive that contains a link, an absolute path, a `..`, a special file or a file larger than the limit.

The manifest is read strictly: **an unknown field makes the package refused**. Any new field makes `manifest_version` move to 2.

```json
{
  "manifest_version": 1,
  "id": "dolibarr",
  "name": "Dolibarr",
  "description": {"en": "Dolibarr ERP/CRM sites, installed in one click.", "fr": "Sites Dolibarr ERP/CRM, installés en un clic."},
  "version": "1.0.0",
  "min_w3panel_version": "0.60.0",
  "architecture": ["amd64", "arm64"],
  "protocol": {"min": 1, "max": 1},
  "ui": {"min": 1, "max": 1},
  "entrypoint": "bin/dolibarr",
  "permissions": ["server.php.read", "databases.servers.read", "clients.read", "net.fetch", "sites.create",
                  "site.databases.create", "site.databases.execute", "site.archive.deploy", "site.files.read",
                  "site.files.write", "site.php.run", "sites.assign", "mail.send", "audit.write"],
  "hosts": {"fetch": ["api.github.com"], "archives": ["github.com", "codeload.github.com"]},
  "vhost_templates": ["Dolibarr"],
  "resources": {"memory_mb": 128, "cpu_percent": 50, "tasks": 64},
  "hooks": [{"type": "new_site_card", "label": {"en": "Create a Dolibarr Site"}, "badge": "ERP", "route": "new",
             "roles": ["admin", "site_manager"]}],
  "api": [{"method": "GET", "path": "options", "scope": "read", "min_role": "site_manager"},
          {"method": "POST", "path": "sites", "scope": "write", "min_role": "site_manager"}]
}
```

| Field | Rule |
|---|---|
| `id` | §4; neither `git`, nor `console`, nor `mcp`, nor another reserved name |
| `version` | `MAJOR.MINOR.PATCH` |
| `min_w3panel_version` | oldest accepted W3Panel version |
| `architecture` | `amd64`, `arm64` |
| `protocol`, `ui` | protocol and page versions the module understands |
| `permissions` | names from §8; an unknown name makes the package refused |
| `hosts.fetch`, `hosts.archives` | exact host names, HTTPS only; required by `net.fetch` and `site.archive.deploy` |
| `vhost_templates` | vhost templates `sites.create` may use; they must exist in the panel |
| `resources` | bounded by the panel (by default 128 MB, 50 % of a processor, 64 tasks) |
| `hooks` | `new_site_card` (creation card) and `settings_page` (settings page: only `type` and `route`), at most one of each, on two different pages |
| `links` | information links shown to the administrator (`label` per language, HTTPS `url` without a port), 10 at most |
| `api` | API routes (§11) |

Everything the module can do is declared in the manifest, shown to the administrator before installation, and does not change while the module runs. The module cannot widen its surface along the way.

## 6. The signed catalog

On the distribution site, next to `/release/`:

- `/modules/index.json`: for each module, its name, its description, and the history of its versions. For each version: date, notes, minimum W3Panel version, permissions, hosts, and per architecture the SHA-256 checksum and the size of the package. The package address is not in it: it is derived from the identifier, the version and the architecture, under `/modules/`, which prevents a catalog from sending the panel elsewhere. The index carries its own date.
- `/modules/index.json.sig`: the ed25519 signature of the index.
- `/modules/<id>/w3panel-mod-<id>_<version>_<arch>.tar.gz` and `icon.png`.

Rules:

- The public key is **compiled into W3Panel**, as a list, so the key can be changed. The private key stays on the publisher's workstation, never on a server.
- The panel refuses an index with a wrong signature, and an index older than the last one it accepted.
- Root checks the index signature and the package checksum again before any installation. It keeps the date of the last accepted index itself (`/var/lib/w3panel-extmodules/index-date`, root, 0700): the panel cannot make it accept an older index.
- The panel reads the catalog when the "External modules" tab is opened and keeps a copy for one hour; the "Refresh" button reads it again. It contacts nothing in the background and never installs an update by itself. As long as nothing has been published (404), the tab says that no module is available; a catalog that disappears later is reported as an error.
- **Test catalog**: a server reads it instead of the official one only if root created `/etc/w3panel/extmodule-test-catalog` (`touch` as root; a file neither the group nor others can change). The date of the last accepted index is kept separately for each of the two (`index-date-test`), otherwise a recent test would make the official one refused. The tab says so.

### Building and publishing

The sources of the official modules and their Go SDK (`w3pmod`: socket received from systemd, `/w3p/v1/*` endpoints, `W3P-*` headers, errors, translations) live in a separate private repository, `w3panel-modules`. The publisher's tool is `w3panel-modtool`, in the W3Panel repository; it is **never shipped in the package**. It reuses the checks of `internal/extmodule`, the same ones root applies at installation.

| Command | Effect |
|---|---|
| `keygen [--out]` | creates the signing key and prints the public key to compile in; refuses to overwrite a key |
| `pubkey [--key]` | prints the public key again |
| `check <package>` | installation checks, plus: static program, declared architecture, labels missing compared with `en` |
| `pack --arch <arch> [--bin <program>] [--out <dir>] <dir>` | **reproducible** package (fixed dates, owners and order) |
| `publish --dir <catalog> --notes-en <text> [--notes-fr] [--key] [--dry-run] <packages…>` | adds the versions to the catalog and signs it |
| `verify [--key \| --public-key] <dir or https://…>` | checks an online catalog again: signature, then each package |

The private key is in `~/.config/w3panel-modules/signing.key` (0600, directory 0700), encrypted with a passphrase of at least 12 characters: argon2id (3 passes, 256 MiB, 4 threads) then AES-256-GCM, with the public key as associated data. The publisher keeps a copy off their workstation. The passphrase is never passed as an argument: it is read from the terminal, without echo.

`publish`:

- checks the signature of the online catalog before touching it;
- refuses to change a version already published (checksum, minimum version, permissions, hosts); publishing it again unchanged does nothing;
- requires English notes for a new version;
- reads the catalog it produced back with `extmodule.ParseIndex`, then writes the packages, the icon, the index and its signature, each through a temporary file that is renamed;
- gives the index a date strictly later than the previous one.

Old versions stay online: rollback and panels running behind need them.

The distribution site serves two catalogs signed with the same key: `/modules/`, the **official catalog**, and `/modules-test/`, the **test catalog**, which contains only the `demo` module. The panel reads `/modules/`, except on a server where root asked for the test catalog.

## 7. Process confinement

The module's unit is written by root from a **fixed template**. The manifest only provides bounded values (resources), never a directive.

- `User=w3panel-mod-<id>`, `NoNewPrivileges=yes`, `CapabilityBoundingSet=`;
- `ProtectSystem=strict`, `ProtectHome=yes`, `InaccessiblePaths=/opt/w3panel /etc/w3panel /var/lib/w3panel /var/backups /etc/ssl/private`;
- `PrivateTmp`, `PrivateDevices`, `ProtectProc=invisible`, `ProtectKernelTunables`, `ProtectKernelModules`, `ProtectKernelLogs`, `ProtectControlGroups`, `RestrictNamespaces`, `RestrictSUIDSGID`, `LockPersonality`, `SystemCallFilter=@system-service`, `SystemCallArchitectures=native`, `UMask=0077`;
- **network cut off**: `PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`, `IPAddressDeny=any`. The module reaches the Internet only through the core (`net.fetch`, `site.archive.deploy`), towards the hosts in its manifest;
- a single place it can write: `StateDirectory=w3panel-mod-<id>` (0700);
- `MemoryMax`, `CPUQuota`, `TasksMax` taken from the manifest and bounded;
- `Restart=on-failure`, `StartLimitBurst=5`, `TimeoutStopSec=10`, capped log rate;
- socket activation: systemd creates `api.sock` and starts the module on the first request.

The code is installed by root, read-only: the module cannot modify itself.

The templates are `packaging/systemd/w3panel-mod.socket.in` and `w3panel-mod.service.in`, built into `w3panel-root` at compile time and never shipped as they are. The service has no `[Install]` section: it only starts through its socket.

## 8. Permissions

The panel checks on each call of the capabilities socket:

1. that the module is installed and enabled;
2. that the permission is in its manifest **and** was approved by the administrator (table `w3panel_extmodule`);
3. for a permission on a site: that the site was **created by the running job**. The rollback does not repair a site already in service: a module no longer touches it once the job is over, even if it created it;
4. for a permission marked "job": that a job opened by a user is running (§9), and that this user's rights still hold.

An update that asks for one more permission waits for a new approval.

| Permission | What the core does | Bounds |
|---|---|---|
| `server.read` | host name, system, W3Panel version | read |
| `server.php.read` | installed PHP versions, extensions loaded per version | read |
| `databases.servers.read` | available SQL engines (family, version) | no admin host, no password |
| `clients.read` | clients: identifier, name, e-mail address | request from an administrator only |
| `net.fetch` | HTTPS GET made by the core towards a host in `hosts.fetch` | 1 MiB, 10 s, no header supplied by the module |
| `sites.create` | creates a site from a template in `vhost_templates`: domain, account, PHP version, account login | job; checks of the ordinary creation (quotas, a single client); site removed by the core if the job fails |
| `site.databases.create` | database and SQL user on the site of the job; returns the name, host, port, user and password | job; names of 6 to 12 characters |
| `site.databases.execute` | data SQL through a temporary account limited to data | job; databases of the site of the job; 1 MiB |
| `site.archive.deploy` | downloads a .tar.gz archive from a host in `hosts.archives`, compares its SHA-256 with the one the module gives, extracts it under the site account | job; 200 MiB; redirects to approved hosts only; private addresses refused |
| `site.files.read`, `site.files.write` | read, write, delete, permissions, under the site account | job; site folder, links leading out refused; modes from 400 to 750, never rights for others; 8 MiB |
| `site.php.run` | runs the PHP of the site under its account, on a script of its folder, with arguments | job; 10 min; minimal environment; no command chosen by the module |
| `sites.assign` | attaches the site of the job to a client | job of an administrator; a single client per site |
| `mail.send` | plain-text e-mail through the panel's SMTP | job; only to the client attached to the job's site; 3 per job |
| `audit.write` | event `EXT_<ID>_<NAME>` in the name of the request's user | 4 KiB |

**Never**, even for an official module: root, the panel database, its settings, its secrets, sites the module did not create, direct network access.

**Accepted risk**: with `site.php.run`, a module runs PHP of its choice on its own sites. That is what the site owner can do themselves; never on another site, never as root. This PHP has the network access of an ordinary site, while the module has none: an official module must not use it to get around `net.fetch`.

## 9. Jobs and secrets

A long operation (creating a Dolibarr site takes about 35 s) runs in a **job**:

1. During a user's request (panel page or API call), the module opens a job on the capabilities socket. The core records it in the name of the user or of the API key.
2. The module works in the background, calling its permissions with the job identifier.
3. It reports progress (a step and a text), then the end (result and secrets).
4. **Rollback by the core**: if the job fails, exceeds 1 h, or if the module stops (update or disabling included), the core deletes the sites created during the job, with their databases and their account, through the ordinary deletion. A restart of the panel also fails the job; its sites are removed at startup. A site that cannot be removed is kept and reported by a notification; the panel tries once more, at its next startup.
   The site is **locked** from its creation to the end of the job (removal included): no other long or settings operation applies to it in the middle of an installation.
5. **Secrets shown once**: passwords in the result are kept encrypted, shown only once to the browser or API key that started the job, then erased. If they are never read, they are erased after 24 h. They appear neither in the job list nor in the log.

## 10. Interface: Modules page, cards, pages described in JSON

**Modules page** (administrators):

- **"Built-in modules"** tab: the current page (Git, Console, MCP, per-site access);
- **"External modules"** tab: the signed catalog. For each module: description, available version, installed version, permissions and hosts. Actions: Install (permission approval window), Update, Disable, Enable, Uninstall, Logs.

**Creation card** (`new_site_card`): a card in `/site/new`, for administrators and site managers, that opens `/site/new/<id>`. The Client role is refused, as for the core's creation pages.

**Configuration page** ("Configuration" button of each installed module, administrators only): `/admin/modules/<id>`, with four tabs:

- **Settings**, if the manifest declares a `settings_page`: the module page of that name, with the same blocks, the same token and the same signed definition as the others. It is the only tab that contacts the module. The module keeps its settings in its data directory;
- **API**, if it has routes: method, address, summary, scope and minimum role, a link to Swagger, and a warning when `w3panel-api` is stopped;
- **Permissions**: what the administrator approved;
- **Information**: versions, dates, system account, data directory, limits, vhost templates, manifest links (`links`) and log.

**Pages described in JSON**: the module answers with a list of blocks, which the panel draws with its templates. All text is escaped; links only lead to pages of the same module; the panel's CSP does not change.

| Block | Use |
|---|---|
| `heading`, `text`, `alert`, `badge`, `code` | plain text |
| `keyvalue` | list of labels and values |
| `table` | table, with buttons per row |
| `form` | fields `text`, `email`, `password`, `number`, `textarea`, `select`, `checkbox`, `toggle` (a checkbox that shows or hides other fields), with help (`help`) per field |
| `button`, `link` | action or link to a page of the module |
| `progress` | follows a job, then shows its result |
| `secret` | a credential shown once, with a copy button |

**Actions**: a form or a button sends its request to the panel, with the CSRF token. The form definition (module version, page, names, types, lengths, options, user) is signed by the panel in a hidden field. On submission, the panel checks this definition, checks the rights again, converts the values according to their type and only forwards the declared fields to the module.

**Languages**: the module supplies its labels (`lang/<language>.json`); the panel passes the user's language to it.

## 11. Module API

The addresses are the same as for built-in modules:

| Use | Address |
|---|---|
| API routes | `/api/v1/modules/<id>/…` and `/api/v1/sites/{site}/<id>/…`, scopes `<id>:read` and `<id>:write` |
| Configuration page | `/admin/modules/<id>` |
| Site creation | `/site/new/<id>`, then `/site/installed/<id>` |

An API client does not know, and does not need to know, whether a module is built-in or external.

- `w3panel-api` checks the key, the scope, the route's minimum role and the body (at most 1 MiB, `schema` of the manifest), then hands the call to the **panel**, which forwards it to the module: only the panel holds the jobs. Panel or module stopped: 503 `MODULE_UNAVAILABLE`.
- The module receives the context: key identifier, role, user identifier, language (first one of `Accept-Language`, otherwise English). It never sees the key. The query string is not forwarded.
- A **key without a user** has administrator rights, as on the other routes. On each call of a job started through the API, the panel checks that the key is still valid: once it is revoked or expired, the job can only declare itself failed.
- **Site routes** (`"site": true`): only for sites created by this module and allowed for the key; any other site answers 404 `SITE_NOT_FOUND`, as does a site still being created. The module receives the site's identifier and domain; its permissions on sites remain those of a running job (§8).
- 200, 202, 404 and 422 responses are returned in the API's format; any other response gives 502 `MODULE_ERROR`.
- A job returns 202 and its identifier; `GET /api/v1/jobs/{id}` gives its state, then its result, secrets shown once (§9). It cannot be cancelled (409 `JOB_NOT_CANCELLABLE`) and has no log. A job started through the API is only shown by the API.
- The `<id>:read` and `<id>:write` scopes can be given to keys as soon as the module is installed and has routes. They stay on the key, without effect, if the module is removed.
- Routes are read from the installed manifest, without restarting `w3panel-api`; Swagger describes them too. Disabled module: 404 `MODULE_DISABLED`. Removed module: 404 `NOT_FOUND`, and its routes disappear from Swagger.

## 12. Life cycle

| Step | Effect |
|---|---|
| Catalog | index downloaded, signature checked, compatible versions shown |
| Installation | compatibility; download; signature and checksum checked again by root; account `w3panel-mod-<id>`; read-only code; units; `installed` event (the module prepares its data under its account); approved permissions recorded; activation. **Any error triggers a rollback**: units, code and account removed |
| Startup | on the first request (socket activation); a failed module restarts by itself, at most 5 times |
| Disable, enable | stop, card and routes removed; **data kept** |
| Update | signature and checksum; **backup of the data folder**; new approval if permissions grow; new version placed alongside; `current` switched; `upgraded` event; handshake within 10 s. On failure: back to the old code and the backed-up data |
| Rollback | one version back only: previous version and the data saved before the update (Modules page or `wpanelctl module:external:rollback`) |
| Uninstall | `uninstalling` event; stop; units, code, permissions, `module.<id>.*` settings and account removed; data kept unless "Delete data" is checked (`--purge`); kept data is given to root, so that a future account reusing the UID cannot reach it, and systemd gives it back to the module account if the module is reinstalled. **Sites created by the module are never touched**: they are ordinary sites |
| Logs | `journalctl -u w3panel-mod-<id>.service`, read by root, 200 lines by default, 5,000 at most (Modules page or `wpanelctl module:external:logs`) |
| Development | `wpanelctl module:external:install --file=… --allow-unsigned`, by root only: unsigned local package. Root only accepts it if `/etc/w3panel/extmodule-allow-unsigned` exists, a root file created by hand (`touch` as root): a compromised panel cannot grant itself this right |

### Root operations and wpanelctl commands

| `w3panel-root extmodule …` | `wpanelctl …` | Effect |
|---|---|---|
| `install <id> <version>` | `module:external:install --file=<package> [--index=<index.json> --signature=<index.json.sig>] [--allow-unsigned]` | checks, account, code, units, socket enabled |
| `update <id> <version>` | `module:external:update` (same options) | newer version only; data backup, switch, restart |
| `rollback <id>` | `module:external:rollback --name=<id>` | back to the previous version and its data |
| `remove <id> [--purge]` | `module:external:remove --name=<id> [--purge]` | units, code and account removed; data kept without `--purge` |
| `start <id>`, `stop <id>` | `module:external:start`, `module:external:stop` | socket enabled and started (the service follows on the first request), or both disabled and stopped, also after a server reboot |
| `logs <id> [lines]` | `module:external:logs --name=<id> [--lines=200]` | last lines of the service log |

The input of `install` and `update` is a `W3PMOD1 <index size> <signature size>` header, a newline, the index, its signature, then the package (`extmodule.EncodeFrame`); without an index, both sizes are zero. Exit code 2: refused, nothing was kept. Only one module operation at a time (lock in `/var/lib/w3panel-extmodules`).

These commands are for development and troubleshooting. They use the same code as the Modules page (`internal/extmanage`): handshake, events and state in the database are the same.

### Modules page, "External modules" tab

- **Install** shows the requested permissions and hosts. The form carries the fingerprint of what is shown: if the catalog changed in the meantime, approval is asked again.
- **Update** asks for a new approval only if the new version requests one more permission or host. A disabled module must be enabled first.
- **Failure**: if the module does not answer the handshake or refuses the event, the installation is removed, or the previous version and its data are put back. Data kept from an earlier installation is never erased by a failure. After an undone update, there is no previous version left to go back to.
- **Uninstall** keeps the data, unless the "Delete the data of the module" box is checked.
- **Audit**: `EXTMODULE_INSTALL`, `EXTMODULE_UPDATE`, `EXTMODULE_ROLLBACK`, `EXTMODULE_ENABLE`, `EXTMODULE_DISABLE`, `EXTMODULE_REMOVE`.

## 13. First module: Dolibarr

The `dolibarr` module creates Dolibarr ERP/CRM sites through the panel and through the API. Dolibarr is never in the package: the archive of the chosen version is downloaded from GitHub when the site is created.

Steps of a creation:

1. Form: versions published on GitHub (from 22.0.0, list kept 1 h, through `net.fetch`), engine (MariaDB or PostgreSQL, if available), language, administrator, company, client and sending of the credentials (administrators only, if the panel's SMTP is set up).
2. Validation by the module, then check of the required PHP extensions (`server.php.read`).
3. Job opened.
4. Site created with the panel's "Dolibarr" vhost template (root `htdocs/`, `/install/` and `/conf/` refused).
5. Database and SQL user.
6. Archive downloaded, checksum compared with the one the module recorded on the first download of this version, extraction.
7. Non-interactive Dolibarr installation (steps `step1`, `step2`, `step5` through `site.php.run`), with an answers file removed whatever happens.
8. Permissions: folders 750, files 640, `conf.php` 400 and in production mode, `install.lock` 440.
9. Settings in the database (company, language, sender address).
10. Attachment to the client and sending of the credentials, if requested.
11. End of the job: address, login and password of the administrator.

**Pinned versions**: the Settings tab of the module lists the published versions. The ticked ones are then the only ones offered, by the page and by the API, even once they leave GitHub's list; with no box ticked, all are. The choice is written in the audit log (`EXT_DOLIBARR_VERSIONS_PIN`).

Result of a job started through the API (`POST /api/v1/modules/dolibarr/sites`):

```json
{
  "url": "https://erp.example.com/",
  "login": "admin",
  "password": "…",
  "version": "24.0.4",
  "siteUser": "erpexample",
  "database": {"engine": "mysql", "name": "dolidb01"},
  "client": "dupont",
  "credentialsSent": true
}
```

`password` is `null` after the first read. The SQL password is never returned: it is in `conf.php`.

Dolibarr sites keep working if the module is disabled or uninstalled.

## 14. Outside the first version

- third-party modules, repositories added by the administrator;
- editions and licensing;
- site life-cycle events, scheduled tasks, dependencies between modules;
- `main_menu` and `site_tab` hooks;
- `wpanelctl` commands specific to a module;
- SDKs in languages other than Go.
