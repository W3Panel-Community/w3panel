# Structured logs (Logs page)

**English** · [Français](../../fr/modules/doc_journaux.md)

Code: `internal/logevents`, `internal/logread`, `cmd/w3panel-logread`, `internal/logview`,
`internal/logwatch`, `internal/panel/adminlogs.go`, `web/src/logviewer.js`.

The **Admin Area > Logs** page (`/admin/logs`) gathers the logs of the server, the services and the panel in a
single table: search, filters, number of events per level, details, live view, export. The **Logs** tab of a site
has the same view, limited to the nginx and PHP errors of that site; the previous view of the files, access logs
included, stays next to it ("Log files").

## Contents

1. [Principle](#1-principle)
2. [Sources](#2-sources)
3. [Event and levels](#3-event-and-levels)
4. [The w3panel-logread program](#4-the-w3panel-logread-program)
5. [The internal/logview service](#5-the-internallogview-service)
6. [Pages and routes](#6-pages-and-routes)
7. [Live view](#7-live-view)
8. [Notifications of serious events](#8-notifications-of-serious-events)
9. [Following a request](#9-following-a-request)
10. [Security](#10-security)
11. [Adding a source](#11-adding-a-source)
12. [Limits](#12-limits)

## 1. Principle

Logs are read **when they are asked for**, where they are. Nothing is copied to the database: no permanent
collection, no retention to manage. Logs are kept for as long as journald and logrotate keep them.

```text
browser ──► panel (wpanel) ── logview: rights, merge by date, positions
                │
    ┌───────────┴─────────────────┐
    ▼                             ▼
sudo w3panel-logread       sudo -u <account> w3panel-logread
(root: journald, system    (site account: its own nginx
 files, nginx errors)       and PHP errors)
```

The request is one JSON line on standard input: as an argument, `sudo` would write the searched words to the
authentication log.

## 2. Sources

Closed registry: `registry` in `internal/logevents/sources.go`.

| Identifier | Service shown | Category | Read from |
|---|---|---|---|
| `panel` | `w3panel` | panel | journald: `w3panel`, `w3panel-api`, `w3paneld` |
| `panel-cron` | `w3panel-cron` | panel | journald: `cron.service`, identifier `w3panel-cron` |
| `panel-services` | program name | panel | journald: other `w3panel-*` units |
| `module` | `module-<id>` | module | journald: `w3panel-mod-<id>.service` |
| `php-fpm`, `php-fpm-log` | `php-fpm` | runtime | journald; `/var/log/phpX.Y-fpm.log` |
| `nginx`, `nginx-log` | `nginx` | web | journald; `/var/log/nginx/error.log` |
| `mariadb` | `mariadb` | database | journald |
| `postgresql-log` | `postgresql` | database | `/var/log/postgresql/` |
| `ssh` | `ssh` | auth | journald |
| `proftpd`, `proftpd-log` | `proftpd` | auth | journald; `/var/log/proftpd/proftpd.log` |
| `firewall` | `firewall` | firewall | journald: `[UFW …]` lines of the kernel |
| `linux` | program name | system | the rest of journald |
| `site-nginx-error` | `nginx` | web | `/var/log/w3panel/nginx/<account>/error.log` |
| `site-php-error` | `php` | runtime | `/home/<account>/logs/php/error.log` |

A journald entry is attributed to its **systemd unit**, never to the name written by the program alone:
`logger -t nginx -p crit` is open to any account of the server.

Rotated files that are not compressed (`.1`) are read; `.gz` archives are not, and the page says so when the
requested period reaches them.

## 3. Event and levels

`logevents.Event`: `timestamp`, `level`, `service`, `category`, `message`, `source`, and depending on the case `site`,
`line` (line of code quoted by PHP), `request_id`, `pid`, `process`, `metadata`, `stack`, `truncated`.
Bounds: message 8 KiB, stack 32 KiB, 32 metadata entries of 1 KiB.

Levels: `DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`. For nginx, MariaDB, PHP-FPM and W3Panel the level is read from
the text: journald almost always records them as "info". Three deliberate corrections:

- robot attempts that sshd reports as `fatal` or `error` become WARNING;
- packets refused by the firewall are INFO: that is its normal work;
- nginx failing to reopen the site logs during rotation, written as `emerg` without any loss, becomes INFO.

The text is cleaned (terminal sequences, control and text direction characters) then masked by `logevents.Mask`:
passwords, tokens, `Authorization` and `Cookie` headers, private keys, credentials in an address, `IDENTIFIED BY`.

## 4. The w3panel-logread program

`/usr/lib/w3panel/libexec/w3panel-logread <mode>`, run through `sudo`, as root or as the account of a site. It never
receives a path, only source identifiers.

| Mode | Role | Time and bytes read at most |
|---|---|---|
| `query` | one page, newest first (500 events at most) | 6 s, 128 MiB per stream |
| `count` | number of events per level | 10 s, 256 MiB |
| `export` | like `query`, 50,000 events at most | 60 s, 1 GiB |
| `since` | oldest first from a position (monitoring) | 30 s, 256 MiB |
| `follow` | new events, until standard input is closed; 200 per second at most, the rest is counted | — |

A period covers 7 days at most. When the time is reached, the answer says so (`partial`): the page adds "+" to the
numbers and says so; loading older events resumes where the reading stopped. All the streams advance together, by date:
a stream without any match does not hold back the others. Output: one JSON line per event, then an `end` line with the positions.

- **root** reads journald, the system files and the nginx errors of the sites, whose folder belongs to root. It never
  opens a file in the home folder of a site.
- **A site account** reads only its own nginx and PHP errors; the path comes from its own account.
- Files are opened without following symbolic links.

## 5. The internal/logview service

`logview.Service` picks the reads from `Scope` (`System`, `Site`), merges the results by date and keeps one position per
stream. The cursor given to the browser is opaque.

| Request | Reads |
|---|---|
| administrator, whole server | root |
| administrator, one chosen site | root (filtered on that site) and the site account |
| tab of a site | the site account only |

Simultaneous reads: 4 for the server, 3 for the site tabs, counted separately. Beyond that, a wait of 10 s then
"try again". Counters are kept for 10 s.

## 6. Pages and routes

| Route | Role |
|---|---|
| `GET /admin/logs`, `GET /site/{domainName}/logs/events` | page |
| `POST …/logs/query` | one page of events (JSON) |
| `GET …/logs/counts` | number of events per level (JSON) |
| `GET …/logs/stream` | live view (SSE) |
| `POST …/logs/export` | CSV or NDJSON, 50,000 events and 50 MiB at most |

`/admin/logs` is for administrators only. The routes of a site require access to that site; the `site` parameter is
ignored there. The filters are in the address of the page: it can be kept or shared. DEBUG and the routine entries of
the system (sudo, cron, sessions) are left out unless asked for. An export is written to the audit log (`LOGS_EXPORT`,
with the site and the filters). In a CSV, a cell that starts like a formula is neutralised.

On the command line: `wpanelctl logs:query` ([cli.md](../api/cli.md)). The REST API and the MCP module give no access to
this page.

## 7. Live view

SSE stream (`EventSource`), events `log`, `dropped` (number of omitted events) and `end` (reason of the end).

- 10 streams in total, 2 per account; 2 places are kept for administrators.
- Session, account and access to the site are read again every 30 s; on any refusal, the stream is closed.
- A keep-alive line every 15 s, for proxies.
- After a cut, the browser resumes 5 s before the last event it received and drops those it already has.
- The reading program stops with the browser, and with the panel.

## 8. Notifications of serious events

`wpanelctl logs:watch` (cron, every 5 minutes; `internal/logwatch`) reads the system logs written since the previous run.
Setting: **Settings > Alerts**, "Log events" (`logEvents`).

| Setting | Notification |
|---|---|
| `off` | none |
| `critical` (default) | a CRITICAL event: `Critical log events: <service>`, critical severity |
| `error` | in addition, 10 errors of the same service within 5 minutes: `Repeated log errors: <service>`, warning |

One notification per service, never one per line: number, times, masked excerpt, and a link to the Logs page already
filtered. E-mail and webhook delivery, the minimum severity and the reminder interval are those of the Alerts tab
([monitoring.md](monitoring.md)).

Never reported (`logwatch.Ignored`): SSH, queries refused by PostgreSQL, whatever an ordinary account writes (otherwise a
site could send alerts to the administrator), and the messages of the alert delivery itself. Positions are in the
`w3panel_log_watch` key; after a long stop, reading goes back one hour at most.

## 9. Following a request

The panel and the API give an identifier to each request: `X-Request-Id` response header, `request_id` attribute in
their log. Searching for it in the Logs page shows every line of the request, including those of the API when the panel
relays it. nginx does not write this identifier.

The W3Panel services also pass their level to journald: `journalctl -u w3panel -p err` gives the errors.

## 10. Security

- A customer never sees a system log, even filtered on their site: these logs mix all the sites.
- The site deduced from the text of a log serves the administrator's filter, never the rights.
- Events arrive as JSON and are displayed with `textContent`: no HTML from a log is interpreted.
- Their text is always written left to right, even when the page is in Arabic, Hebrew or Persian (`app.css`).
- The searched words go neither through a shell, nor an argument, nor a regular expression.
- Masking reduces leaks, it does not prevent them all: a secret without a known name or shape stays visible.

## 11. Adding a source

1. Add an entry to `registry` (`sources.go`): identifier, service, category, units or file, parser.
2. For a file, add its path in `internal/logread/files.go`.
3. Put anonymous sample lines in `internal/logevents/testdata/` and run the tests of the package.

The page, the counters, the export and the live view need no change.

An **external module** has nothing to declare. A JSON line with `level`, `msg` and other fields is taken as it is; any
other line becomes the message. The service shown is always `module-<id>`.

## 12. Limits

See L403 to L406 in [limits-and-findings.md](../development/limits-and-findings.md).
