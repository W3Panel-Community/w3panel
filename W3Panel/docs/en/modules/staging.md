# Staging module

**English** · [Français](../../fr/modules/doc_staging.md)

The `staging` module creates a copy of a site, isolated from it, to test changes; it then brings that copy up to date from production on demand. It is an [optional module](optional-modules.md) compiled into W3Panel and disabled by default. It does not depend on the Git module and runs no `git` command.

The copy always goes from production to staging. Production is only read.

## Contents

1. [Enable the module](#1-enable-the-module)
2. [Create a staging site](#2-create-a-staging-site)
3. [After the creation](#3-after-the-creation)
4. [Refresh from production](#4-refresh-from-production)
5. [What is not copied](#5-what-is-not-copied)
6. [Permissions](#6-permissions)
7. [Failure, interruption and deletion](#7-failure-interruption-and-deletion)
8. [How it works](#8-how-it-works)
9. [Limits](#9-limits)

## 1. Enable the module

An administrator enables the module on the **Modules** page, then ticks the sites concerned. From the command line:

```sh
wpanelctl module:enable --name=staging
wpanelctl module:site:enable --name=staging --domainName=www.example.com
```

The **Staging** tab then appears on the production site. Supported types: PHP, WordPress, static HTML, Node.js and Python. A reverse proxy has nothing to copy.

When the module is disabled or the site unticked, the tab disappears and existing staging sites stay online.

## 2. Create a staging site

The tab shows what will be done before doing it:

- the **names**, set by the `staging` prefix:

  | | Production | Staging |
  |---|---|---|
  | Domain (subdomain) | `blog.example.com` | `staging-blog.example.com` |
  | Bare or `www.` domain | `example.com` or `www.example.com` | `staging.example.com` |
  | Linux account | `shop` | `staging-shop` |
  | Database, SQL user | `shopdb`, `shopus` | `staging-shopdb`, `staging-shopus` |

  A bare domain keeps a dot: `staging-example.com` would be another domain name, bought separately;

- the list of **`.env` files** found, which will not be copied;
- the **directories to exclude**, on two levels, and a field for a deeper directory (50 at most). Nothing is ticked at first;
- the **user name and password** that the browser will ask for to open the staging site. This password is not shown again: note it down. It can be changed in the Protection tab of the staging site.

The creation runs in the background; the page follows its progress and can be left. The staging site gets the same PHP, Node.js or Python version as production, its own database, SQL user and password, and the same customer.

## 3. After the creation

| Type | Left to do |
|---|---|
| Static HTML | nothing |
| WordPress | nothing: `wp-config.php` is created and the site address is replaced in the database |
| PHP | create the `.env` or configuration file, if the application has one |
| Node.js | create the `.env`, start the application |
| Python | create the `.env` and the virtual environment, install the dependencies, start the application |

W3Panel does not start Node.js and Python applications, in production either. Until they are started, the staging site answers 502. The tab shows the port or socket to use: they differ from those of production.

**Show the settings** displays the SQL settings of the staging site, ready to paste (Laravel variable names):

```
DB_HOST=127.0.0.1
DB_PORT=3306
DB_DATABASE=staging-shopdb
DB_USERNAME=staging-shopus
DB_PASSWORD=…
```

If the application encrypts data in its database (Laravel's `APP_KEY`), reuse that key only. Use test keys for payments and e-mails.

Finally, point the DNS of the staging site (`staging-blog.example.com` for example) to the server, then request its Let's Encrypt certificate in the SSL/TLS tab of the staging site. Until then, the certificate is self-signed.

## 4. Refresh from production

The button replaces the files and databases of the staging site with those of production. **Changes made on the staging site are lost**, except in the files that are not copied (§5) and in the excluded directories, which are left as they are.

The directories excluded last time stay ticked and can be changed. The domain, certificate, HTTP authentication, SQL credentials, site settings and cron jobs of the staging site are kept.

A database added to production since the creation is created on the staging site and listed in the report.

## 5. What is not copied

| Item | Reason |
|---|---|
| `.env`, `.env.*` (except `.env.example`, `.env.sample`, `.env.dist`) | production credentials: with them, the staging site would write to the real database and send real e-mails |
| `.git`, `.claude` | history and settings that belong to production |
| `wp-config.php` | the staging site has its own |
| any file that contains a SQL password of production | same reason; the tab lists them |
| Python virtual environment | it holds the paths of production |
| links that lead outside the site, files the site account cannot read | listed in the report |
| excluded directories | your choice |

Without `vendor` or `node_modules`, the application does not start until its dependencies are installed.

## 6. Permissions

| Action | Administrator, site manager | Customer |
|---|---|---|
| Create a staging site | yes | no |
| Refresh, view the SQL settings | yes | with access to both sites |
| Remove an interrupted creation | yes | no |
| Restore the state before an interrupted refresh | yes | with access to both sites |

Permissions are checked again on every request. Audit events: `STAGING_CREATE`, `STAGING_REFRESH`, `STAGING_RECOVER`, `STAGING_FINISHED`, `STAGING_CREDENTIALS_VIEW`, without any password.

## 7. Failure, interruption and deletion

- **A creation fails**: everything that was created is removed.
- **A refresh fails**: the files and databases of the staging site are put back as they were.
- **Normal restart of the panel**: it gives the copy time to finish, then cancels it and restores the previous state.
- **Abrupt stop** (crash, power cut): the tab says so and offers to undo the operation. The next operation would also do it by itself.
- **Deleting a staging site**: it is an ordinary site, deleted from its settings. The tab of the production site then offers to create another one.
- **Deleting production**: the staging site remains, as an ordinary site.

| Message | What to do |
|---|---|
| "Not enough disk space" | free some space: a copy needs the size of the files, three times that of the databases, and 1 GB of margin |
| "Another operation is running on one of the two sites" | wait for the running backup or deployment to finish |
| error 502 | the Node.js or Python application of the staging site is not started, or listens elsewhere |
| error 401 | HTTP user name and password of the staging site, in its Protection tab |

## 8. How it works

| Part | Role |
|---|---|
| `internal/modules/staging` | tab, permissions, link between the two sites, progress, audit |
| `internal/module/staging.go` | `StagingHost` contract: operations lent by the core to the `staging` module only (closed list `stagingModules`); a refusal or a warning (`StagingMessage`) keeps its values apart, so that its text can be translated |
| `internal/sitestaging` | creation, copy, refresh, rollback, recovery |
| `internal/stagingfiles` | files, run by `w3panel-restore-files staging-*` under the account of each site |
| `internal/stagingname` | names and reserved prefix: `staging-` is refused for ordinary accounts, databases and SQL users |

The module is in the `w3panel` binary only: no API route, no root operation, no `wpanelctl` command of its own. Exclusion tag: `w3panel_nostaging`.

**A copy, in order:**

1. locks on both sites (`sitelock`); production stays online;
2. export of the production databases, written on the staging side;
3. archive read under the production account and extracted aside under the staging account, connected by a pipe. Neither account reads the other's files, and a file that contains a SQL password never leaves production;
4. for a refresh: staging databases exported, operation recorded in the `config` table (`staging_pending.<account>`) before any change;
5. files swapped, databases emptied then imported under the staging SQL user, with the `DEFINER` clause removed;
6. WordPress: table prefix reused, `wp-config.php` created if missing (`WP_ENVIRONMENT_TYPE` set to `staging`, Redis off), address replaced by `wp search-replace`.

`databases.EmptyDatabase` refuses any database whose name does not start with `staging-`.

Module tables: `w3panel_staging` and `w3panel_staging_operation` ([data model](../data/data-model.md)). No password is written there.

## 9. Limits

- A SQLite database is copied as a file: if production writes to it at the same moment, the copy may be incomplete. A few seconds may also separate the files from the databases.
- The address is replaced for WordPress only. A WordPress network with subdomains is not adapted.
- The SQL password is searched for in clear text only. Payment or e-mail keys written in the code are not recognized.
- E-mails sent by the staging site are not blocked.
- A hand-edited vhost, the PHP settings and the cron jobs of production are not carried over, nor are MariaDB procedures and events.
- If the customer of production changes after the creation, change it on the staging site too.
- A staging site doubles the space used by the site.
- One copy per site; no publishing from staging to production.
