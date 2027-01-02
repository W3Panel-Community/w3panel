# Command lines: `wpanelctl`, `w3panel`, `w3panel-api`, `w3panel-acmedns`, `w3paneld`

**English** · [Français](../../fr/api/doc_cli.md)

List of the commands compared with the code on Jan. 2, 2027 (version 0.65.0).

This document describes the commands of the W3Panel binaries, as the code declares them. The subcommands of `w3panel-root` (root operations called through `sudo`) are in `../modules/root-system.md`. The REST API is in `rest-api.md`.

## Contents

1. [Overview](#overview)
2. [wpanelctl: call path](#wpanelctl-call-path)
3. [wpanelctl: profiles](#wpanelctl-profiles)
4. [wpanelctl: syntax](#wpanelctl-syntax)
5. [wpanelctl: command list](#wpanelctl-command-list)
6. [w3panel: operations commands](#w3panel-operations-commands)
7. [w3panel-api](#w3panel-api)
8. [w3paneld](#w3paneld)
9. [w3panel-acmedns](#w3panel-acmedns)
10. [Adding a wpanelctl command](#adding-a-wpanelctl-command)

## Overview

| Binary (installed) | Source | Role |
|---|---|---|
| `/usr/bin/w3panel` | `cmd/w3panel` | panel server (`serve`) and operations commands; under the name `wpanelctl`, the CLI |
| `/usr/lib/w3panel/wpanelctl` | link to `/usr/bin/w3panel` | `wpanelctl` CLI (`filepath.Base(os.Args[0]) == "wpanelctl"`) |
| `/usr/bin/wpanelctl`, `/usr/bin/wpanelctlWrapper` | `packaging/bin/` | launcher and `sudo` wrapper of the CLI |
| `/usr/bin/w3panel-api` | `cmd/w3panel-api` | REST API and key management |
| `/usr/bin/w3paneld` | `cmd/w3paneld` | metrics daemon |
| `/usr/lib/w3panel/libexec/w3panel-acmedns` | `cmd/w3panel-acmedns` | ACME-DNS server |
| old name of `wpanelctl` in `/usr/bin` | link created by `packaging/build-deb.sh` | kept for the scripts of servers installed before 0.40.0, until the end of compatibility ([switch to the W3Panel names](../installation/installation.md#updating)): same `sudo` chain (the link points to the `/usr/bin/wpanelctl` launcher, so the binary always sees the name `wpanelctl`) |

Each binary receives its version at build time (`-ldflags "-X main.version=…"`, `dev` otherwise). Those that read the configuration take `--config FILE`, otherwise the `W3PANEL_CONFIG` variable, otherwise `/etc/w3panel/config.toml` (`config.DefaultPath`, `config.Load`).

## wpanelctl: call path

```
wpanelctl ARGS
  → /usr/bin/wpanelctl            exec /usr/bin/sudo -n /usr/bin/wpanelctlWrapper "$@"
  → /usr/bin/wpanelctlWrapper     (root) pwd -P ; cd / ; runuser -u wpanel -- env WPANELCTL_PWD=<folder> /usr/lib/w3panel/wpanelctl "$@"
  → /usr/lib/w3panel/wpanelctl (wpanel account) app.RunCtl → cli.Run
```

- The sudo rule (`packaging/sudoers/w3panel`) lets any account run the wrapper without a password; `sudo` sets `SUDO_USER`, which the caller cannot choose, and `runuser` keeps it.
- The wrapper reads the caller's current folder as root (the `wpanel` account cannot read a site's folder) and passes it through `WPANELCTL_PWD`, the base for relative paths (`--file`, `--path`); `cli.workingDirectory` only takes it if it is absolute.
- `app.RunCtl` (`internal/app/ctl.go`) loads the configuration (`config.Load("")`: `--config` is never read on this path), opens the panel database (refusal if migrations are pending: "base non migrée (w3panel db migrate)"), reads the application secret if it is readable, builds the services (`services.Build`) and calls `cli.Run` with `Caller = $SUDO_USER`. Ctrl-C, SIGTERM or SIGHUP cancel the context: the current operation undoes what it has done; a second signal kills the command (`ctlContext`).
- `w3panel ctl ARGS` is equivalent, but without the wrapper: `SUDO_USER` is the one from the environment.
- The package scripts (`w3panel-setup`, `w3panel-install`, `/etc/cron.d/w3panel`) always go through `/usr/bin/wpanelctl`.

Details, security of the chain and open findings (W1 to W6): `cli.md`.

## wpanelctl: profiles

`cli.ProfileFor(SUDO_USER)`:

| `SUDO_USER` | Profile | Who |
|---|---|---|
| `root` | `root` | administrator, `w3panel-setup` at install and at every update |
| `wpanel` | `wpanel` | jobs of `/etc/cron.d/w3panel` and the panel |
| any other value (empty included) | `user` | a site account (SSH session, crontab), or an SSH account from before the single account |

A command missing from the profile does not exist for the caller: `Command "x" is not defined.` on standard error, code 1. Commands of the `user` profile then check that the database, the path or the site belongs to the caller.

## wpanelctl: syntax

```sh
wpanelctl [-n|--no-interaction] <command> [--option=value] [--flag] [argument…]
```

- Without a command: `app:list` (commands of the profile, grouped by prefix).
- `--option=value`; the form `--option value` is only accepted for a **required** option (an optional option without `=` is an empty string).
- Flag (`--force`, `--dry-run`…): no value (`The "--x" option does not accept a value.` otherwise).
- Unknown option, extra or missing argument: message on standard error, code 1. Required option empty after trimming spaces: `The "--x" option requires a value.`, code 1.
- `-n` disables the questions: `user:delete`, `db:delete` and `site:delete` without `--force` then refuse instead of asking "yes/no".
- Exit codes: 0 success, 1 error; messages are in English, without color (tags removed by `stripTags`).
- Secrets: prefer `--password-stdin` (read from standard input) when the command offers it; `db:add`, `wpanel:enable:basic-auth` and `--password` pass the secret as an argument (see W1 of `cli.md`).

## wpanelctl: command list

133 commands registered by `cli.Registry()` (`internal/cli/commands.go` and the files of `internal/cli/`), including 12 from the Git module added by `moduleCommands(module.Default)`. Notation: `(req.)` required option, `[=default]` default value. The commands of `w3panel-setup` are those listed by `cli.md` (section "Who calls").

### Application, configuration, panel users

| Command | Profiles | Options and arguments | Effect |
|---|---|---|---|
| `app:list` | all | — | list of the profile's commands |
| `app:get:config-value` | wpanel | argument `key` | raw value of a key of the panel's configuration table (empty if missing) |
| `app:set:config-value` | wpanel | arguments `key`, `value` | writes a key from the closed list `settableKeys`: `cloud`, `app_version`, `release_channel`, `timezone`, `public_ipv4`, `public_ipv6`, `dns_resolver` |
| `app:clean-up:sessions` | wpanel | — | deletes sessions inactive for more than 2 days |
| `announcement:check` | wpanel | — | no effect, code 0 (announcement service disabled) |
| `test:test` | wpanel | — | no effect, code 0 |
| `wpanel:set:release-channel` | root | `--channel` (req.) | release channel: `stable` or `test` |
| `wpanel:enable:basic-auth` | root | `--userName`, `--password` (req.) | HTTP authentication in front of the panel |
| `wpanel:disable:basic-auth` | root | — | removes it |
| `user:add` | root | `--userName`, `--email`, `--firstName`, `--lastName` (req.), `--password` or `--password-stdin`, `--role` [=User], `--sites`, `--timezone` [=UTC], `--status` [=1] | creates a panel user |
| `user:list` | root | — | table of the users |
| `user:reset:password` | root | `--userName` (req.), `--password` or `--password-stdin` | changes the password |
| `user:disable:mfa` | root | `--userName` (req.) | removes two-factor authentication |
| `user:delete` | root | `--userName` (req.), `--force` | deletes the user and erases their API keys (API database opened for this, `Env.APIDatabase`) |

### Sites

| Command | Profiles | Options | Effect |
|---|---|---|---|
| `site:add:php` | root | `--domainName`, `--siteUser`, `--phpVersion`, `--vhostTemplate` (req.), `--sshKey`, `--siteUserPassword` | creates a PHP site (`sitecreate.Creator`) |
| `site:add:nodejs` | root | `--domainName`, `--siteUser`, `--nodejsVersion` (req.), `--appListen` (`socket` or `port`), `--appPort`, `--sshKey`, `--siteUserPassword` | Node.js site |
| `site:add:python` | root | `--domainName`, `--siteUser`, `--pythonVersion` (req.), `--appListen`, `--appPort`, `--sshKey`, `--siteUserPassword` | Python site |
| `site:add:static` | root | `--domainName`, `--siteUser` (req.), `--sshKey`, `--siteUserPassword` | static site |
| `site:add:reverse-proxy` | root | `--domainName`, `--siteUser`, `--reverseProxyUrl` (req.), `--sshKey`, `--siteUserPassword` | reverse proxy |
| `site:delete` | root, wpanel | `--domainName` (req.), `--force` | deletes the site (vhost, account, files, databases) |
| `wpanel:delete:sites` | wpanel | — | deletes all sites without confirmation; a failure does not stop the next ones (code 1) |
| `site:suspend`, `site:reactivate` | root | `--domainName` (req.) | suspension (vhost returning 503) and return; see `../modules/sites.md` |
| `site:limits` | root | `--domainName` (req.), `--memory`, `--cpu`, `--tasks`, `--disk`, `--reset` | shows or changes the site's resource limits (pool, PHP-FPM service, systemd slice); `--disk` in MiB, 0 = unlimited; `--reset`: default limits |
| `site:names:migrate` | root | `--domainName`, `--dry-run` | site files renamed after the account (run by `w3panel-setup`) |
| `site:restore:rollback` | root | `--domainName` (req.) | undoes a remote restore left unsettled |
| `site:restore:discard` | root | `--domainName` (req.) | keeps the site as it is and forgets the state from before the restore |
| `site:domain:list` | root | `--domainName` (req.) | the site's associated domains |
| `site:domain:add` | root | `--domainName`, `--name` (req.), `--redirect`, `--no-certificate` | adds an associated domain |
| `site:domain:update` | root | `--domainName`, `--name` (req.), `--newName`, `--redirect` or `--no-redirect`, `--no-certificate` | modifies it |
| `site:domain:delete` | root | `--domainName`, `--name` (req.), `--no-certificate` | removes it |
| `site:domain:primary` | root | `--domainName`, `--name` (req.), `--no-certificate` | makes it the primary domain |
| `host:rebuild` | root | `--no-restore` | recreates the database's sites on a new machine then restores each one's latest archive; age private key read from standard input; resumes an interrupted run |

Example:

```sh
wpanelctl site:add:php --domainName=www.example.com --siteUser=exshop --phpVersion=8.3 --vhostTemplate='Generic' \
  --sshKey='ssh-ed25519 AAAAC3Nza… admin@poste'
```

### Site account, SSH, SFTP, FTPS

| Command | Profiles | Options | Effect |
|---|---|---|---|
| `site:ftp-account:list` | root | `--domainName` (req.) | the site's FTPS accounts |
| `site:ftp-account:add` | root | `--domainName`, `--name` (req.), `--directory`, `--password` or `--password-stdin` | adds an FTPS account jailed in a folder of the web root |
| `site:ftp-account:password` | root | `--domainName`, `--name` (req.), `--password` or `--password-stdin` | changes its password (`--name=ftp`: main account) |
| `site:ftp-account:directory` | root | `--domainName`, `--name`, `--directory` (req.) | changes its folder |
| `site:ftp-account:delete` | root | `--domainName`, `--name` (req.) | deletes it |
| `site:single-account:status` | root | — | sites that still have accounts from before the single account |
| `site:single-account:convert` | root | `--domainName` (req.), `--dry-run`, `--keep-sftp-keys` | moves a site to the single account |
| `site:ssh:deny` | root | — | puts the SSH/SFTP login of each site account back in the state described by the database (checked with `sshd -T`) |
| `sftp:config:apply` | root | — | writes the sshd configuration of the SFTP accounts (`sshd -t`, removed if refused, reload) |
| `ftps:config:apply` | root | — | ProFTPD TLS configuration (`proftpd -t`, old files put back if refused) |
| `ftps:certificate:refresh` | wpanel | — | copies the panel certificate again for ProFTPD if it has changed |
| `ftps:users:sync` | root, wpanel | — | rewrites the FTPS accounts file from the database |
| `login-protection:apply` | root | — | applies Login Protection (SSH and FTP) from the database; see `../modules/site-security.md` |

### Databases

| Command | Profiles | Options | Effect |
|---|---|---|---|
| `db:add` | root | `--domainName`, `--databaseName` (req.), `--databaseUserName`, `--databaseUserPassword`, `--engine` [=mysql] | a site's database and user; without a user only to create again a deleted database of the site, which gets its own back |
| `db:delete` | root | `--databaseName` (req.), `--force` | deletes the database; its users are kept, blocked until they have a database |
| `db:show:master-credentials` | root | — | master credentials of the SQL server |
| `db:export` | root, user | `--databaseName`, `--file` (req.) | dump written under the identity of the site account (`user` profile: only the database of its own site) |
| `db:import` | root, user | `--databaseName`, `--file` (req.) | import of a dump read under that identity |
| `db:backup` | wpanel | `--ignoreDatabases`, `--retentionPeriod` [=7] | local exports of all databases (cron 03:15); one failed database: code 1 |
| `database:users:connections` | root, wpanel | `--set` | connection cap of the sites' SQL users, reapplied to all of them (`--set` changes it first, 0 = no cap) |

```sh
cd /home/exshop && wpanelctl db:export --databaseName=exshopdb --file=backups/exshopdb.sql.gz
```

### Certificates, Cloudflare, nginx, page cache

| Command | Profiles | Options | Effect |
|---|---|---|---|
| `lets-encrypt:install:certificate` | root | `--domainName` (req.), `--subjectAlternativeName` | Let's Encrypt certificate (the site's default domains, then the given ones) |
| `lets-encrypt:renew:certificates` | wpanel | `--delay` | daily renewal (cron 05:15); `--delay` non-empty and other than `0`: random wait; a site failure becomes a notification |
| `lets-encrypt:install:custom-domain:certificate` | root | `--domainName` (req.) | custom domain of the panel with Let's Encrypt |
| `site:install:certificate` | root | `--domainName`, `--privateKey`, `--certificate` (req.), `--certificateChain` | imports a certificate (files read as `wpanel`, L51) |
| `cloudflare:update:ips` | root, wpanel | `--delay` | Cloudflare ranges downloaded, nginx checked and reloaded |
| `nginx:config:check` | root, wpanel | — | `nginx -t`; refusal: critical notification, code 1 |
| `site:security:apply` | root | — | rewrites the vhost of basic-auth sites that have blocked IPs or bots |
| `site:reverse-proxy:sync` | root | — | vhosts of reverse proxies to a host name put back into the form resolved on each request |
| `site:reverse-proxy:show` | root | `--domainName` (req.) | writes the document of a reverse proxy (routing, load balancing, cache), as indented JSON; site never set: the one given by its address ([reverse-proxy.md](../modules/reverse-proxy.md)) |
| `site:reverse-proxy:apply` | root | `--domainName` (req.) | reads a document on standard input and applies it (checks, `nginx -t`, reload; code 1 and nothing changed if it is refused) |
| `site:reverse-proxy:reset` | root | `--domainName` (req.), `--force` | goes back to the simple vhost and erases the configuration and the cache; asks for confirmation, or `--force` |
| `site:reverse-proxy:cache:purge` | root | `--domainName` (req.), `--address` | empties the cache, or removes one address from it (path, or full address of the site) |
| `site:app:socket:sync` | root | — | Node.js and Python sites switched to the Unix socket |
| `site:redis:sync` | root | — | dedicated systemd unit for each site's Redis |
| `php:pools:sync` | root | — | sites' PHP-FPM pools rewritten, moved, orphans removed |
| `config:permissions:apply` | root | — | vhosts, pools and cron jobs of the sites at 0640 `root:wpanel` |
| `cache:zones:sync` | root | — | page cache zones and purge tokens rewritten from the database |
| `cache:controllers:update` (old name `varnish-cache:controllers:update`) | root | — | the sites' page cache controllers replaced by those of the package |
| `cache:purge` (old name `varnish-cache:purge`) | user | `--purge` (req.) | purge of the cache of the caller's PHP site: `all` or addresses of the site |
| `vhost-templates:import` | root, wpanel | `--delay` (no effect) | system templates reread from the local folder (`app.vhost_templates_dir`) |
| `vhost-templates:list` | root, wpanel | — | list of templates |
| `vhost-template:add` | root | `--name`, `--file` (req.) | adds a template from a local file |
| `vhost-template:view`, `vhost-template:delete` | root | `--name` (req.) | shows or deletes a template |
| `waf:status` | root, wpanel | — | state of the ModSecurity module and rules, configured sites |
| `waf:mode` | root | `--domainName`, `--mode` (req.), `--profile` | mode `off`, `detection` or `blocking` (profile `none`, `wordpress`, `nextcloud`, `drupal`) |
| `site:web-access:status` | root | — | nginx access to each site (ACL or group) |
| `site:web-access:acl` | root | `--domainName` (req.), `--dry-run` | moves a site to ACL access |
| `site:web-access:group` | root | `--domainName` (req.) | brings it back to group access |
| `site:web-access:apply` | root, wpanel | `--domainName` | sets the nginx ACLs again (one site, or all those served through ACLs; cron 04:25) |

### Antivirus, monitoring, backups, snapshots, quotas

| Command | Profiles | Options | Effect |
|---|---|---|---|
| `antivirus:scan` | root, wpanel | `--domainName`, `--full`, `--queued` | one round of scans (incremental; `--full` full; `--queued`: scans requested by the panel or the API) |
| `antivirus:status` | root, wpanel | — | antivirus state and latest scans |
| `antivirus:quarantine:purge` | root, wpanel | — | quarantine copies older than 30 days deleted |
| `antivirus:signatures:update` | root, wpanel | — | Linux Malware Detect web signatures |
| `monitor:check` | wpanel | — | server thresholds (disk, inodes, memory) and services, every 5 min |
| `logs:query` | root | `--since=1h` (168h at most), `--level`, `--service`, `--domainName`, `--search`, `--limit=100` (500 at most), `--all`, `--count`, `--json` | latest log events, oldest first; `--level`: this level and the more serious ones; `--all`: routine entries as well ([logs.md](../modules/logs.md)) |
| `logs:watch` | wpanel | — | notifications of serious events, every 5 min ("Log events" setting of Settings > Alerts) |
| `tasks:check` | wpanel | — | alert if an important scheduled task has not succeeded for 2 days |
| `monitoring:data:clean` | wpanel | — | metrics older than 24 h deleted (except each site's last disk measurement) |
| `quota:status`, `quota:enable`, `quota:disable` | root | — | disk quotas of the `/home` partition |
| `quota:check` | root, wpanel | — | quota reading, every 5 min |
| `cron:files:sync` | root, wpanel | — | `/etc/cron.d/<account>` brought back in line with the database |
| `remote-backup:create` | wpanel | `--delay` (no effect) | remote backup of all sites; code 1 if a site, the rotation or the databases fail |
| `remote-backup:key-file` | root | `--path` (req.) | key file of the SFTP backup, under `/root/.config/rclone/keys` |
| `hetzner:snapshot:create`, `vultr:snapshot:create`, `do:snapshot:create`, `aws:image:create`, `gce:snapshot:create`, `zfs:snapshot:create` | wpanel | `--frequency` (req.) | scheduled snapshot of a provider (`cloud.Specs`), started by the cron for each frequency in hours |

### Modules

| Command | Profiles | Options | Effect |
|---|---|---|---|
| `module:list` | root | — | compiled modules and their state |
| `module:enable`, `module:disable` | root | `--name` (req.) | enables or disables a module (data kept) |
| `module:site:list` | root | `--name` (req.) | sites allowed for the module |
| `module:site:enable`, `module:site:disable` | root | `--name`, `--domainName` (req.) | allows or removes the module for a site |
| `module:external:install`, `module:external:update` | root | `--file` (req.), `--index`, `--signature`, `--allow-unsigned` | installs or updates an external module from a local package; without a signed index, `--allow-unsigned` and the root file `/etc/w3panel/extmodule-allow-unsigned` are required (development) |
| `module:external:rollback`, `module:external:start`, `module:external:stop` | root | `--name` (req.) | back to the previous version, start, stop of an external module |
| `module:external:remove` | root | `--name` (req.), `--purge` | removes an external module; data kept without `--purge`, sites never touched |
| `module:external:logs` | root | `--name` (req.), `--lines` (200) | log of the external module |
| `site:git:status` | root | `--domainName` (req.) | state of the linked repository |
| `site:git:key:create` | root | `--domainName`, `--name` (req.), `--passphrase` | Ed25519 SSH key (passphrase read from standard input) |
| `site:git:key:show` | root | `--domainName` (req.), `--name` | public key |
| `site:git:key:delete` | root | `--domainName`, `--name` (req.) | deletes a key |
| `site:git:connect` | root | `--domainName`, `--provider`, `--url`, `--directory` (req.), `--private`, `--branch`, `--key`, `--hostKey`, `--replaceOrigin`, `--confirmInit` | links a repository |
| `site:git:branches` | root | `--domainName` (req.) | branches of the remote repository |
| `site:git:branch` | root | `--domainName`, `--branch` (req.) | changes the tracked branch |
| `site:git:pull` | root | `--domainName` (req.) | fast-forward update, then post-update commands (code 1 if they fail) |
| `site:git:rollback` | root | `--domainName` (req.), `--commit`, `--yes` | goes back to a version (preview then confirmation) |
| `site:git:commands` | root | `--domainName` (req.), `--set`, `--clear` | post-update commands (`--set`: read from standard input) |
| `site:git:log` | root | `--domainName` (req.) | operation history |
| `site:git:disconnect` | root | `--domainName` (req.), `--yes` | disconnects the repository (files kept) |

A module command answers `Module "git" is disabled.` (code 1) as long as the module is disabled, and refuses a site for which it is not allowed (`cli.moduleRun`). How it works: `../modules/optional-modules.md`.

### Permissions (`user` profile)

| Command | Profiles | Options | Effect |
|---|---|---|---|
| `system:permissions:reset` | root, user | `--directories`, `--files`, `--path` (req.) | recursive chown and chmod of a path within the caller's folders, without following links |

```sh
cd /home/exshop && wpanelctl system:permissions:reset --directories=750 --files=640 --path=htdocs/www.example.com
```

## w3panel: operations commands

```sh
w3panel [--config FILE] <command>
```

| Command | Effect | Codes |
|---|---|---|
| `serve` | panel (native HTTPS on `server.listen`, `app.Serve`); unit `w3panel.service` | 0, 1 |
| `config check` | shows listen address, protocol, certificate, database, secret; checks the secret and the TLS pair, without showing any secret | 0 valid, 1 |
| `tls check` | subject, names, validity of the configured certificate; warns about a key that is too readable | 0, 1 (HTTPS disabled or invalid pair), 3 (outside validity) |
| `tls selfsigned --cert F --key F [--host H]… [--days N] [--force]` | writes a self-signed certificate (3650 days by default, key at 0640); refuses to overwrite without `--force`; does not read the configuration | 0, 1, 2 |
| `db check` | compares the database schema to the expected schema (read-only) | 0 compliant, 1 error, 2 drift or pending migrations |
| `db migrate [--create]` | applies the migrations; `--create` creates a missing database | 0, 1, 2 (partial schema) |
| `db encrypt-secrets` | encrypts the secrets written in plain text by an earlier version, then cleans the database file; run by the update, can be run again | 0, 1 |
| `db backup [--dir D] [--keep N]` | consistent copy of the panel database (and of the API database in `D/api`); default `/opt/w3panel/backups`, 3 copies; failure notified | 0, 1, 2 (usage) |
| `db snapshot --dir D` | copy of the panel and API databases without stopping the services (update with rollback) | 0, 1, 2 |
| `db register-server --user U [--engine mysql\|postgresql] [--host H] [--port P] [--check] [--update] < password` | registers a SQL server (test connection, encrypted password, read from standard input); `--check`: 0 if it is already registered; `--update`: replaces the password | 0, 1, 2 |
| `db purge-events [--keep-days N]` | deletes events older than N days (365) | 0, 1 |
| `metrics site-disk` | space used by each site's folder (`du` under the site's identity) | 0, 1 |
| `app-port-relay --port N` | relay for the port of an application in port mode, under the site account; socket passed by systemd (`LISTEN_FDS=1`), unit `w3panel-app-port@.service`; port 1024 to 65535 | 0, 1, 2 |
| `clamav-relay [--listen S] [--group G] [--upstream S]` | relay between the sites and `clamd` (only scan commands go through); defaults `/run/w3panel-clamav/clamd.sock`, `w3panel-sites`, `/run/w3panel-clamd/clamd.sock` | 0, 1, 2 |
| `ctl <wpanelctl command>` | `wpanelctl` CLI without the wrapper (see above) | — |
| `repos check\|setup\|packages\|platform [--with-postgresql] [--all] [--dry-run] [--root D]` | third-party APT repositories (PHP, MariaDB, Redis, PostgreSQL): check without writing, signed install (`setup`, root), planned packages, detected system; does not read the configuration (`cmd/w3panel/repos.go`, `internal/repos`) | 0, 1, 2 |
| `version` | version | 0 |

`tls selfsigned`, `repos`, `clamav-relay`, `app-port-relay`, `ctl` and `version` are handled before the configuration is loaded; the others fail (code 1) if `config.toml` is invalid.

Actual calls from the package (`/etc/cron.d/w3panel`, as `wpanel`):

```sh
/usr/bin/w3panel --config /etc/w3panel/config.toml db backup --dir /opt/w3panel/backups --keep 3
/usr/bin/w3panel --config /etc/w3panel/config.toml db purge-events --keep-days 365
/usr/bin/w3panel --config /etc/w3panel/config.toml metrics site-disk
```

Manual diagnosis:

```sh
sudo -u wpanel w3panel config check
sudo -u wpanel w3panel db check
w3panel repos check
```

## w3panel-api

```sh
w3panel-api [--config FILE] <command>
```

| Command | Effect |
|---|---|
| `serve` | starts the API (native HTTPS on `api.listen`); unit `w3panel-api.service`, account `wpanel`, disabled by default |
| `keys create --name N --scopes a,b --allowed-ips A[,B…] [--user U] [--description D] [--expires-in DURATION]` | creates a key; the token is displayed only once on standard output, the summary on standard error; `--allowed-ips` accepts addresses, CIDR networks and domain names (resolved, refused if they are proxied by Cloudflare); `--user`: active panel account whose rights the key takes (without it: administrator rights); `DURATION`: `90d`, `12h`, `never`, `365d` by default |
| `keys renew --name N [--expires-in DURATION]` | new token for the same key; the old one stops working immediately |
| `keys set-ips --name N --allowed-ips A[,B…]` | replaces the allowed addresses |
| `keys list` | name, identifier, user, scopes, addresses, creation, last use, expiration, state (`active`, `expirée`, or `révoquée` for a key revoked before revocation started deleting) |
| `keys revoke --name N` | revokes the key by deleting it ("clé … révoquée et effacée") |
| `jobs active` | number of pending or running jobs, database opened read-only (0 if it does not exist); used by the update |
| `openapi` | OpenAPI 3.1 specification as indented JSON, without starting the service or opening a database |
| `version` | version, without reading the configuration |

Code 2 for invalid usage, 1 for an error. The `keys` subcommands open (or create) the API database (`app.OpenAPIStore`): run them as `wpanel`, owner of this database. The accepted scopes are displayed by the help (`apikey.AllScopes()`) and described in `rest-api.md`.

```sh
sudo -u wpanel w3panel-api keys create --name deploy --scopes sites:read,sites:write,jobs:read \
  --allowed-ips 203.0.113.10,ci.example.net --user alice --expires-in 90d
sudo -u wpanel w3panel-api keys list
sudo -u wpanel w3panel-api keys revoke --name deploy
w3panel-api openapi > openapi.json
```

## w3paneld

```sh
w3paneld [--config FILE] [--once] [--version]
```

Metrics daemon (`cmd/w3paneld`, `internal/metrics`): every minute, server metrics (CPU, memory, load, usage of `/` and `/home`) in the `instance_*` tables, CPU and memory of each site account in the `w3panel_site_*` tables of the panel database. `--once` writes a single measurement (CPU over one second) then stops. Unit `w3paneld.service` (`ExecStart=/usr/bin/w3paneld --config /etc/w3panel/config.toml`). It sends nothing outside. See `../modules/monitoring.md`.

## w3panel-acmedns

```sh
w3panel-acmedns [--state FILE] [--socket PATH] [--dns-port PORT]
```

ACME-DNS server (`cmd/w3panel-acmedns`, `internal/acmedns`): answers DNS queries (UDP and TCP) for the configured zone and publishes the TXT records received from the panel through a Unix socket. Defaults: `--state /var/lib/w3panel-acmedns/state.json`, `--socket /run/w3panel-acmedns/api.sock` (`acmedns.SocketPath`), `--dns-port 53`. Started by `w3panel-acmedns.service` under its own account, with only the right to open port 53. See `../modules/certificates.md`.

## Adding a wpanelctl command

1. Declare a `cli.Command` in the `…Commands()` function of the relevant file of `internal/cli/` (or in `Registry()`): `Name` (`group:action`), `Description` (example shown by `app:list`), optional `Comment`, `Profiles` (`root`, `wpanel`, `all`, `rootAndWpanel`…), `Options` (`Required`, `Flag`, `Default`), `Args`, `Run`.
2. `Run` receives `*cli.Env` (database, secret, services, `Caller`, `Out`, `Err`, `In`) and `*cli.Input` (`Opt`, `Has`, `Args`, `Interactive`); it returns the exit code, `e.Error(msg)` for an error.
3. A command of the `user` profile checks by itself that the object belongs to the caller (`Env.Caller`).
4. A module command is declared in the module (`module.Command`, name `<module>:…` or `site:<module>:…`, checked by `module.CheckCommandName`).
5. The tests of `internal/cli` pin the list of commands and their profiles; the package scripts never call the binary directly (`TestScriptsCallWpanelctlThroughSudo`).
