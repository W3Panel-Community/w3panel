# Dolibarr module

**English** · [Français](../../fr/modules/doc_dolibarr.md)

The `dolibarr` module creates [Dolibarr ERP & CRM](https://www.dolibarr.org/) sites from the panel and through the API. It is an [official external module](external-modules.md): it is installed from the Modules page, runs apart from the panel under its own account, and has only the permissions approved by the administrator. Its sources are in the private `w3panel-modules` repository (`modules/dolibarr`).

Dolibarr is shipped neither in W3Panel nor in the module: the archive of the chosen version is downloaded from GitHub when the site is created.

## Contents

1. [Requirements](#1-requirements)
2. [Install the module](#2-install-the-module)
3. [Create a site from the panel](#3-create-a-site-from-the-panel)
4. [Pin versions](#4-pin-versions)
5. [Create a site through the API](#5-create-a-site-through-the-api)
6. [What a created site contains](#6-what-a-created-site-contains)
7. [Update, disable, uninstall the module](#7-update-disable-uninstall-the-module)
8. [Failures and troubleshooting](#8-failures-and-troubleshooting)
9. [Limits](#9-limits)

## 1. Requirements

| Item | Requirement |
|---|---|
| W3Panel | 0.60.0 or later (`min_w3panel_version` of module 1.2.0) |
| Database | a MariaDB, MySQL or PostgreSQL server active in the panel |
| PHP | 8.4, allowed for new sites, with `curl`, `gd`, `intl`, `mbstring`, `xml`, `zip`, `calendar`, and `mysqli` or `pgsql` depending on the engine |
| Network | outgoing access from the server to `api.github.com`, `github.com` and `codeload.github.com` |
| Credentials e-mail | optional: SMTP of the panel set up |

If PHP 8.4 or an extension is missing, the form and the API say so and create nothing. They are added in Settings > PHP.

## 2. Install the module

Administrators only:

1. Open **Modules > External modules**, then **Install** on the Dolibarr row.
2. Read the requested permissions and hosts, then **Approve and install**.

The "Create a Dolibarr Site" card then appears on the **New Site** page, **Applications** tab, for administrators and site managers. What each permission allows is described in [`external-modules.md`](external-modules.md#8-permissions).

## 3. Create a site from the panel

**New Site > Applications > Create a Dolibarr Site** (`/site/new/dolibarr`).

| Field | Rule |
|---|---|
| Domain Name | required; same checks as for an ordinary site |
| Site User | required, 6 to 12 characters |
| Dolibarr Version | versions published on GitHub from 22.0.0 (no drafts or pre-releases), or only the pinned versions (§4); the latest one by default |
| Database Engine | MariaDB / MySQL or PostgreSQL, depending on the active servers |
| Language | English, French, German, Spanish, Italian, Dutch, Portuguese (Portugal or Brazil) |
| Admin User Name | `admin` by default; 3 to 50 characters |
| Admin Password | 8 to 128 characters; empty: the module generates one |
| Admin E-Mail | required |
| Company Name | optional, can be changed later in Dolibarr |
| Client | administrators only, if a client exists: the site is assigned to it |
| Send the credentials to the client | administrators only, if the SMTP of the panel is set up |

Refusals show under the fields, before anything is created. A creation takes about 30 seconds on a small machine; the page shows its progress.

At the end, the page shows the address, the login and the password of the administrator. **The password is shown only once**: copy it right away. The e-mail to the client contains the address, the login and the password in clear text, never the access to the database; it asks for the password to be changed after the first login.

The certificate of the domain remains to be created, as for any site (SSL/TLS tab).

The SSH and FTP access of the account is set afterwards in the SSH / FTP tab of the site.

## 4. Pin versions

**Modules > External modules > Configuration**, **Settings** tab (administrators).

- With no box ticked, all published versions are offered, new ones included.
- With one or more boxes ticked, only those versions are offered, by the page and by the API. The latest one is selected by default. A pinned version stays offered even once it leaves GitHub's list.
- Existing sites do not change.

The choice is written in the audit log (`EXT_DOLIBARR_VERSIONS_PIN`).

## 5. Create a site through the API

The API must be running (`w3panel-api` service, port 8444) and the key must have the scopes of the table. A site manager or an administrator is required. General conventions, keys and allowed addresses: [`rest-api.md`](../api/rest-api.md).

| Route | Scope | Effect |
|---|---|---|
| `GET /api/v1/modules/dolibarr/options` | `dolibarr:read` | available versions, engines (with the missing PHP packages) and languages |
| `POST /api/v1/modules/dolibarr/sites` | `dolibarr:write` | starts the creation; answers 202 with a job |
| `GET /api/v1/jobs/{id}` | `jobs:read` | state of the job, then its result |

```sh
curl -X POST https://panel.example.com:8444/api/v1/modules/dolibarr/sites \
  -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -H "Idempotency-Key: 5f0c1b52-7c1e-4a57-9d58-0a7f2f4f7b11" \
  -d '{"domainName": "erp.example.com", "siteUser": "erpexample", "adminEmail": "admin@example.com",
       "engine": "postgresql", "language": "en_US", "company": "Example Ltd"}'
```

Body fields:

| Field | Required | Default |
|---|---|---|
| `domainName`, `siteUser`, `adminEmail` | yes | |
| `version` | no | the latest of the offered versions |
| `engine` (`mysql`, `postgresql`) | no | the first active engine, MariaDB / MySQL first |
| `language` (`en_US`, `fr_FR`, `de_DE`, `es_ES`, `it_IT`, `nl_NL`, `pt_PT`, `pt_BR`) | no | `en_US` |
| `adminUserName` | no | `admin` |
| `adminPassword` | no | generated |
| `company` | no | |
| `client`, `sendCredentials` | no, administrators only | no client, no e-mail |

The same checks as on the page apply: a refused value gives 422 with the detail per field, and nothing is created. Repeating the request with the same `Idempotency-Key` returns the same job.

Result of the finished job:

```json
{
  "url": "https://erp.example.com/",
  "login": "admin",
  "password": "…",
  "version": "24.0.4",
  "siteUser": "erpexample",
  "database": {"engine": "postgresql", "name": "dolidb01"},
  "credentialsSent": false
}
```

`client` is added if the site was assigned, and `warnings` if the assignment or the e-mail failed. **`password` is returned only on the first read**; it is `null` afterwards. The SQL password is never returned: it is in `conf.php`.

## 6. What a created site contains

An ordinary PHP 8.4 site, with the "Dolibarr" vhost template and its own database. Steps:

1. creation of the site, then of the database and its SQL user (`dolidb…`, `dolius…`);
2. download of the archive under the account of the site, check of its checksum, extraction;
3. installation through Dolibarr's command line scripts (`step1`, `step2`, `step5`), with an answers file in 600, deleted whatever happens;
4. permissions and settings;
5. assignment to the client and e-mail, if requested.

| Location, under `~/htdocs/<domain>/` | Role |
|---|---|
| `htdocs/` | web root |
| `htdocs/conf/conf.php` | configuration, SQL password included; permissions 400, production mode |
| `documents/` | documents and `install.lock` (440), outside the web root |
| `scripts/` | Dolibarr scripts, outside the web root |

- Files in 640, folders in 750; Dolibarr creates its own files in 640 (`MAIN_UMASK`).
- nginx refuses `/install/` and `/conf/`, hidden files and copies (`.old`, `.bak`, `.sql`…).
- E-mail sender: `noreply@<domain>`. Sending itself is set up in Dolibarr.
- No Dolibarr module is enabled by default: the administrator chooses them at the first login.

**Checksum of the archive.** Dolibarr does not publish the checksum of its archives. The module knows the one of 24.0.4. For another version, it records the checksum on the first download on this server, then refuses any different archive under the same number. The first download therefore relies on HTTPS and GitHub.

## 7. Update, disable, uninstall the module

Everything is done in **Modules > External modules**; the common rules are in [`external-modules.md`](external-modules.md#12-life-cycle).

**Dolibarr sites do not depend on the module.** They keep working if it is stopped, disabled or uninstalled.

- **Update** or **Roll back** changes the module, not the Dolibarr version of the sites.
- **Uninstall** keeps the data of the module (pinned versions, checksums, job results), unless the "Delete the data of the module" box is ticked.

## 8. Failures and troubleshooting

A creation that fails leaves nothing behind: the site, its account and its database are removed, and the job says why. If the removal itself fails, the panel notifies the administrator.

| Code | Cause | What to do |
|---|---|---|
| `SITE_NOT_CREATED` | domain or account taken between the check and the creation | change the name |
| `INSTALL_FAILED` | database, download or Dolibarr scripts | read the log of the module |
| `ARCHIVE_CHANGED` | archive different from the one already installed under this number | do not force it; check the version with Dolibarr |
| `MODULE_STOPPED` | the module stopped during the job | start the creation again |
| `PANEL_RESTARTED` | the panel restarted during the job | start the creation again |
| `JOB_EXPIRED` | the job took more than one hour | read the log of the module, then start again |

Log of the module: **Logs** button of the Modules page, or:

```sh
sudo wpanelctl module:external:logs --name=dolibarr --lines=200
```

- **Only one version offered (24.0.4)**: GitHub's list could not be read. The module tries again after ten minutes; a list that was read is kept for one hour.
- **Lost password**: it is not kept anywhere. Use Dolibarr's own password reset if its e-mail sending is set up, or have another Dolibarr administrator change it.

## 9. Limits

- **Dolibarr versions**: the module does not update Dolibarr on an existing site. That is done following Dolibarr's documentation, under the account of the site; `/install/` is refused by nginx.
- **Scheduled jobs**: none is created. Dolibarr's scheduled jobs are set up in the Cron Jobs tab of the site.
- **Client**: the panel only accepts a client that has at least one site. The very first site of a new client therefore cannot be assigned to it at creation: create the site, then the client.
- **Last seconds**: the page may announce the site as created while the job is still in progress; the password only shows at the end.
- **arm64**: the package is published, but was never tried on a real arm64 machine.
