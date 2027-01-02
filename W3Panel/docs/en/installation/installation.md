# Installing, updating and uninstalling W3Panel

**English** · [Français](../../fr/installation/doc_installation.md)

This document describes, based on the scripts in `packaging/`, how the package is built, installed, updated and
removed, what it puts on the machine and under which identity. The French original is shipped in
`/usr/share/doc/w3panel/` and is authoritative for the list of files, accounts, units and tasks.

Contents:

1. [Prerequisites](#prerequisites)
2. [Building the package](#building-the-package)
3. [Installing](#installing)
4. [Package scripts](#package-scripts)
5. [w3panel-setup](#w3panel-setup)
6. [Initial setup: first administrator](#initial-setup-first-administrator)
7. [Installed files](#installed-files)
8. [System accounts and groups](#system-accounts-and-groups)
9. [systemd services](#systemd-services)
10. [Scheduled tasks, logrotate, sudoers, apt hooks, sysctl](#scheduled-tasks-logrotate-sudoers-apt-hooks-sysctl)
11. [Starting and stopping](#starting-and-stopping)
12. [Updating](#updating)
13. [Rolling back to a previous version](#rolling-back-to-a-previous-version)
14. [Uninstalling](#uninstalling)
15. [Recovering a lost server](#recovering-a-lost-server)
16. [Checking that everything works](#checking-that-everything-works)

## Prerequisites

| Item | Requirement | Where it is checked |
|---|---|---|
| System | Debian 13 or Ubuntu 26.04 | `w3panel repos platform` (catalog built into the binary, `internal/repos`), called by `w3panel-install` before any change |
| Architecture | amd64 or arm64 | `packaging/build-deb.sh` (`--arch`), bootstrap script `packaging/release-site/install`, `w3panel-install` (package architecture = `dpkg --print-architecture`) |
| Machine | fresh: ports 21, 80, 443, 3306 and 8443 free | `w3panel-install` (`ss -Hltn`), unless `/etc/w3panel/config.toml` or the marker `/var/lib/w3panel-install/started` exists |
| Disk | 6,000,000 KiB free on `/` (`MIN_DISK_KB`) | `w3panel-install` |
| Host name | resolved by `getent hosts` | `w3panel-install` (warning only) |
| Privileges | root | `w3panel-install`, `w3panel-setup`, `w3panel-rebuild`, bootstrap script |
| systemd | present to start the services | `w3panel-setup` exits without starting the services if `/run/systemd/system` is missing |

Build machine (no root privileges): Go, Node.js `^20.19` or `>= 22.12` with `npm`, `dpkg-deb`. The Go and module
versions are in `go.mod`; see `../development/development.md`.

Package dependencies (`packaging/debian/control`):

- `Depends`: `sudo`, `util-linux`, `ca-certificates`, `curl`, `coreutils`, `findutils`, `gzip`, `tar`,
  `libarchive-tools`, `nginx`, `cron | cron-daemon`, `logrotate`, `procps`, `passwd`, `acl`, `quota`;
- `Recommends`: `php-fpm`, `php-mysql`, `mariadb-client | default-mysql-client`, `rclone`, `age`, `ufw`,
  `proftpd-core`, `libnginx-mod-http-modsecurity`, `libnginx-mod-http-cache-purge`, `git`, `openssh-client`.

`w3panel-install` installs the package with `--no-install-recommends`: the recommended packages are installed by the
script itself (see below), not by apt.

## Building the package

```sh
cd W3Panel
packaging/build-deb.sh               # Go architecture of the machine (go env GOARCH)
packaging/build-deb.sh --arch arm64  # cross-compilation
```

Output: `build/deb/w3panel_<version>_<arch>.deb` and `build/deb/w3panel-install` (copied alongside, it runs
before the package). The version comes from `packaging/VERSION` (0.64.3). The file carries the display name W3Panel; the
Debian package is called `w3panel` (`Package: w3panel` in `packaging/debian/control`). `SHA256SUMS` is not produced
by `build-deb.sh` but at publication time (`packaging/release-site/publish-release.sh`, described in
[../development/development.md](../development/development.md#10-releasing-a-version)).

Order of operations in `build-deb.sh`:

1. frontend: `npm ci --ignore-scripts` then `npm run build` in `web/` (Vite); the result is embedded in the binary by Go;
2. static binaries (`CGO_ENABLED=0`, `-trimpath`, `-ldflags "-s -w"`): `w3panel`, `w3paneld`,
   `w3panel-api` (with `-X main.version=<version>`) in `/usr/bin`; `w3panel-chown-tree`, `w3panel-root`,
   `w3panel-restore-files`, `w3panel-logread`, `w3panel-acmedns` in `/usr/lib/w3panel/libexec`;
3. scripts: `wpanelctl` and `wpanelctlWrapper` (`/usr/bin`), link `/usr/lib/w3panel/wpanelctl` → `../../bin/w3panel`;
   link from the old name of `wpanelctl` to it in `/usr/bin` (servers from before 0.40.0, see "Updating"), `w3panel-setup` and `w3panel-rebuild` (`/usr/lib/w3panel`), the
   twelve scripts of `packaging/libexec/` (`/usr/lib/w3panel/libexec`);
4. apt hooks, web application firewall rules (`packaging/waf/stage-rules.sh`, which refuses a modified archive),
   Adminer, system configurations, resources (`resources/` without the `*.go`),
   systemd units, configuration, sudoers, cron template, logrotate, documentation and licenses;
5. `dpkg-deb --root-owner-group --build`: every file in the package belongs to `root:root`.

## Installing

### Bootstrap script (published installation)

`packaging/release-site/install`, served on the distribution site, downloads `SHA256SUMS` and its signature
`SHA256SUMS.sig`, and refuses the version if none of the keys written in the script (`RELEASE_KEYS`) signed it. It then
downloads the package for the machine's architecture and `w3panel-install`, checks that each is listed in `SHA256SUMS`
with the right checksum, and runs `w3panel-install`.

```sh
curl -fsSL https://w3panel.siladel.fr/release/install | sudo bash
curl -fsSL https://w3panel.siladel.fr/release/install | sudo bash -s -- --with-postgresql --php "8.3 8.4"
```

`curl … | sudo bash` trusts the script served that day: this is the only link that the signature does not protect.
To check it before running it, with the public key read from GitHub and not from the distribution site:

```sh
v=$(curl -fsSL https://w3panel.siladel.fr/release/LATEST)
for f in install SHA256SUMS SHA256SUMS.sig; do curl -fsSLO "https://w3panel.siladel.fr/release/$v/$f"; done
curl -fsSLO https://raw.githubusercontent.com/W3Panel-Community/w3panel/main/W3Panel/packaging/keys/w3panel-release-1.pub
openssl pkeyutl -verify -pubin -inkey w3panel-release-1.pub -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig &&
  grep '  install$' SHA256SUMS | sha256sum -c && sudo bash install --version "$v"
```

Options specific to the bootstrap script: `--version X.Y.Z` (default: contents of `release/LATEST`), `--update`,
`--no-rollback`, `--no-wait`, `--wait-timeout=SECONDS` (the last three only with `--update`). Any other
option is passed on to `w3panel-install`; with `--update`, any option other than `--version` is refused.

### w3panel-install

`packaging/w3panel-install --package <file.deb> [options]`, as root:

| Option | Effect | Default |
|---|---|---|
| `--package FILE` | package to install (required) | — |
| `--php "8.3 8.4"` | PHP-FPM versions installed; each value must match `^[5-9]\.[0-9]$` | variable `PHP_VERSIONS`, otherwise `8.1 8.2 8.3 8.4 8.5` |
| `--with-postgresql` | also runs `w3panel-postgresql run install` (taken from the extracted package) | no |
| `--domain NAME` | panel domain, Let's Encrypt HTTP-01 certificate after installation; plain DNS name (≤ 253 characters, neither wildcard nor IP) | none |
| `--no-hidepid` | creates `/etc/w3panel/hidepid.disabled` before the package: `/proc` stays without `hidepid` | `hidepid` set |
| `-h`, `--help` | help | — |

Steps, in script order:

| Step | What is done |
|---|---|
| Checks | root; package readable and matching the machine's architecture; ports; disk; host name; package extracted to a temporary folder (`dpkg-deb -x`); `w3panel repos platform`; marker `/var/lib/w3panel-install/started` created (folder 0700) |
| APT repositories | `apt-get update`, `ca-certificates`, `w3panel repos setup` (PHP, MariaDB, Redis repositories checked and written in deb822 with `Signed-By`; a repository that refuses the server over IPv6 is requested again over IPv4, and APT is then set to IPv4 by `/etc/apt/apt.conf.d/99w3panel-ipv4`), `apt-get update` |
| Packages | `mariadb-server`, `mariadb-client`, `mariadb-client-compat`, `redis-server`, `python3`, `python3-venv`; for each PHP version: `php<v>-{fpm,cli,mysql,sqlite3,curl,gd,intl,mbstring,xml,zip,bcmath,soap,imagick,redis,readline}` and `php<v>-opcache` if it exists; the catalog groups (`w3panel repos packages`); `modsecurity-crs-` (explicit refusal) if it was not installed |
| Locale, WP-CLI | `en_US.UTF-8` generated if missing; WP-CLI 2.12.0 in `/usr/bin/wp`, SHA-256 checksum verified |
| nginx | folders `/etc/nginx/sites-enabled`, `/etc/nginx/cloudflare` (empty files `ips`, `realip.conf`, `geo-ranges`), `/etc/nginx/ssl-certificates` (0750), `/etc/nginx/basic-auth` (0750 `root:www-data`); link `sites-enabled/default` removed; `/etc/nginx/conf.d/w3panel.conf` installed; `nginx -t`, service enabled and restarted |
| ProFTPD | `/etc/proftpd/w3panel-ftp.passwd` and `w3panel-ftp.group` (0600) if missing; `/etc/proftpd/conf.d/w3panel.conf`; `proftpd -t` (refused: file removed, warning) |
| MariaDB, Redis | `mariadb` enabled and started; `redis-server` stopped and removed from startup if it was not installed before the script |
| Package | `apt-get install -y --no-install-recommends <deb>`; the `postinst` runs `w3panel-setup` |
| MariaDB account | if `w3panel db register-server --user w3panel --check` fails: account `w3panel` on `localhost`, `127.0.0.1` and `::1`, `ALL PRIVILEGES … WITH GRANT OPTION`, random password passed through standard input, then registered in the panel |
| PostgreSQL | with `--with-postgresql` only; log `/var/lib/w3panel/postgresql/log`; a failure stops the script |
| Cloudflare | `wpanelctl cloudflare:update:ips`; a failure only produces a warning |
| Domain | with `--domain`: `wpanelctl lets-encrypt:install:custom-domain:certificate --domainName=<name>`; a failure only produces a warning |
| End | marker removed (`rm -rf /var/lib/w3panel-install`), panel address, administrator creation links (`w3panel-setup --setup-links`) |

Every `apt-get` command waits up to 1800 s for another apt operation to finish (`DPkg::Lock::Timeout`, and
for `update` a new attempt every 10 s). The script can be re-run: each step checks the state before
acting, and the marker allows an interrupted installation to resume even though its own services already hold the
ports. No firewall is enabled (`ufw` installed, inactive).

Display (G-434): in a UTF-8 terminal (no `NO_COLOR`, no `TERM=dumb`), each step has a coloured title and ends with a
check mark and its duration; during `apt-get install`, installed packages scroll by with their version, above a line
for the package in progress (unpacking, configuring) and a progress bar (percentage, packages done out of packages
planned, elapsed time). The state comes from apt (`APT::Status-Fd`), the planned list from a simulation
(`apt-get -s`). The output of apt, `locale-gen` and `nginx -t` goes to `/var/log/w3panel-install.log` (0600); on
failure, its last 30 lines are shown. The messages of the W3Panel package (its postinst) stay on screen, dimmed.
Outside a terminal (redirection, log), the former raw output is kept, without a log file.

### Package only

On an already equipped machine, `apt install ./w3panel_<version>_<arch>.deb` is enough: the `postinst` runs
`w3panel-setup`. None of what `w3panel-install` does before the package (repositories, PHP, MariaDB, nginx,
nginx and ProFTPD configuration, MariaDB account) is done in that case.

## Package scripts

Files from `packaging/debian/`, copied into `DEBIAN/` by `build-deb.sh`:

| Script | When | What it does |
|---|---|---|
| `preinst` | `upgrade` | refuses the update (code 1) if `/etc/apt/sources.list.d/w3panel-nginx.sources` exists (server installed with the nginx.org nginx, 0.4.23 or earlier); creates the link `/opt/w3panel` → `/home/wpanel` if the data are still in `/home/wpanel` |
| `postinst` | `configure` | runs `/usr/lib/w3panel/w3panel-setup`; its exit code is the postinst's |
| `prerm` | `remove` | `systemctl disable --now` of `w3panel-api`, `w3panel`, `w3paneld`, `w3panel-adminer`, `w3panel-acmedns`, `w3panel-clamd`, `w3panel-clamav-relay`; stop (without disabling) of `w3panel-app-port@*` and `w3panel-adminer-sqlite@*`; `w3panel-nginx-modules disable`; removal of `/etc/proftpd/conf.d/w3panel-limits.conf` then `systemctl try-restart proftpd` |
| `postrm` | `remove`, `purge` | removes `/etc/cron.d/w3panel`; `daemon-reload` |
| `postrm` | `purge` | removes `/etc/w3panel/app_secret` only if no panel database or copy (`/opt/w3panel/htdocs/app/data/db.sq3`, `/opt/w3panel/backups/db-*.sq3`, same paths under `/home/wpanel`) exists; `rmdir /etc/w3panel` (succeeds only if the folder is empty) |

The `prerm` only acts on removal: during an update, the services are stopped by `w3panel-setup` (see
below). The sites' services (PHP-FPM, Redis, application gateway in socket mode) are never stopped by the
package.

Package configuration files (`packaging/debian/conffiles`, kept by dpkg if they were modified):

```text
/etc/w3panel/config.toml
/etc/sudoers.d/w3panel
/etc/w3panel/adminer-fpm.conf
/etc/w3panel/adminer-sqlite-fpm.conf
/etc/logrotate.d/w3panel
/etc/bashrc/bashrc
/etc/apt/apt.conf.d/90w3panel-nginx-modules
/etc/apt/apt.conf.d/15w3panel-update-stamp
/etc/apt/apt.conf.d/91w3panel-php-fpm
```

`/etc/cron.d/w3panel` is not one of them: it is rewritten by `w3panel-setup` on every run (see "Scheduled
tasks").

## w3panel-setup

`/usr/lib/w3panel/w3panel-setup` (source `packaging/w3panel-setup`), as root. Run by the `postinst` at
installation and on every update; can be re-run by hand. A single option: `--setup-links [host…]`, which
displays the first administrator's creation links again without changing anything.

Order of the steps (steps marked "non-blocking" only produce a warning on failure):

| # | Step | Detail |
|---|---|---|
| 1 | Accounts and groups | see [System accounts and groups](#system-accounts-and-groups); folder `/etc/ssh/w3panel-keys` (0755) if `/etc/ssh` exists |
| 2 | Data move | `/home/wpanel` → `/opt/w3panel` only once (copy, comparison by `tree_sum`, switch-over, `config.toml` rewritten with copy `config.toml.avant-opt`, old folder kept in `/home/.wpanel-avant-opt` until the next update, marker `/var/lib/w3panel/data-dir-moved`); postponed if `/opt` lacks space or if `wpanel` processes are still running after 60 s |
| 3 | Folders | `/opt/w3panel` (0750 `wpanel:wpanel`) and its subfolders, created under the `wpanel` identity (function `mkd`); `/var/log/w3panel/nginx`, `/var/lib/w3panel/acme` and its `.well-known` (0755, mode set again on every run: nginx must be able to traverse them); locks `nginx.lock` and `ftp-users.lock` (0660 `root:wpanel`), folder `site-locks` (0770 `root:wpanel`); sites' nginx logs handed back to the site's group |
| 4 | Configuration | `/etc/w3panel` (0751 `root:wpanel`), `/etc/w3panel/redis` (0755), `php-forbidden-extensions` (0644, empty, never overwritten); `config.toml` 0640 `root:wpanel`; `version_check_url = ""` replaced only once (marker `/var/lib/w3panel/version-check-enabled`); `app_secret` generated if empty (32 random bytes in hexadecimal), 0640 `root:wpanel` |
| 5 | Certificate | if `cert.crt` or `private.key` is missing: `w3panel tls selfsigned` for `localhost`, `127.0.0.1`, `hostname -f` and `hostname -I` (valid 3650 days, key 0640, certificate 0644) |
| 6 | Adminer's PHP-FPM | link `/usr/lib/w3panel/php-fpm` to the most recent `php-fpmX.Y` that has `mysqli`; warning if `sqlite3` is missing |
| 7 | Database | existing database: `w3panel` and `w3panel-api` stopped, then `w3panel db migrate` and `w3panel db encrypt-secrets` (failure: warning); missing database: `w3panel db migrate --create` and setup token (48 hexadecimal characters, 0600, written as `wpanel`) |
| 8 | PostgreSQL role | only once (marker `/var/lib/w3panel/pg-password-g368`): password of the `w3panel` role replaced if PostgreSQL is registered |
| 9 | sudoers | `visudo -cf /etc/sudoers.d/w3panel`; refused or missing: reference copy `/usr/share/w3panel/sudoers/w3panel` put back (old file kept in `/var/lib/w3panel/sudoers-w3panel.refuse`); if the reference is refused too, the script stops |
| 10 | cron | `/etc/cron.d/w3panel` replaced by `/usr/share/w3panel/cron/w3panel` (modified version copied to `/var/lib/w3panel/cron.d-w3panel.old`); old line of `/etc/cron.d/wpanel-rclone` rewritten |
| 11 | Checks | old sudoers (without `w3panel-root`, or still allowing a generic program) reported; sites' vhosts submitted to `w3panel-root file check`, refusals reported |
| 12 | Synchronizations (non-blocking) | `wpanelctl vhost-templates:import`; if W3Panel's Redis repository is declared and its keyring lacks the key of 16 Dec. 2026 (the old one is revoked): `w3panel repos setup` (`--with-postgresql` if the PostgreSQL repository is declared), network required (G-435); `cache:zones:sync`, `site:names:migrate` |
| 13 | ProFTPD AppArmor | W3Panel block in `/etc/apparmor.d/local/proftpd` if the profile exists; refused by `apparmor_parser`: block removed |
| 14 | nginx, ProFTPD | conversion of the vhosts for the visitor address behind Cloudflare; nginx and ProFTPD `conf.d/w3panel.conf` replaced if they differ from the package (`refresh_conf`, `-t` check, old one put back if refused); nginx connections set only once (`w3panel-root nginx limits`, if `conf.d/w3panel-limits.conf` is missing) |
| 15 | Varnish | systemd drop-in and VCL from versions before 0.10 removed, service disabled |
| 16 | Synchronizations (non-blocking) | `wpanelctl site:security:apply`, `cache:controllers:update`, `site:web-access:apply`; if sshd exists: `sftp:config:apply`, `site:ssh:deny`; if ProFTPD exists: `ftps:config:apply`; then `login-protection:apply`, `database:users:connections`, `php:pools:sync`, `config:permissions:apply`, `site:app:socket:sync`, `site:redis:sync` |
| 17 | Auxiliary services (non-blocking) | `w3panel-postgresql hba` if `/etc/postgresql` exists; `w3panel-clamav config`; SFTP key of the remote backup copied to `/root/.config/rclone/keys` if it is elsewhere; `wpanelctl site:reverse-proxy:sync`; `w3panel-php default-pool`; `w3panel-nginx-modules sync` |
| 18 | Old panel vhost | `/etc/nginx/sites-enabled/custom-domain.conf` removed |
| 19 | hidepid | `w3panel-root proc hidepid`, or `proc nohidepid` if `/etc/w3panel/hidepid.disabled` exists; `systemctl try-restart polkit` |
| 20 | sysctl | `sysctl -p /usr/lib/sysctl.d/60-w3panel.conf` |
| 21 | Services | see [Starting and stopping](#starting-and-stopping); wait for `/healthz` |

The `wpanelctl` commands are always called through `/usr/bin/wpanelctl` (sudo then `wpanelctlWrapper`), never through
`/usr/lib/w3panel/wpanelctl` directly: the allowed commands depend on `SUDO_USER` (see
`../api/cli.md` and `../api/cli.md`).

Exit code: 0 if the panel answers on `https://127.0.0.1:<port>/healthz`; 1 otherwise, after 30 attempts (variable
`W3PANEL_HEALTH_TRIES`) one second apart. In that case dpkg leaves the package "not configured"; once the
cause is fixed, run `dpkg --configure -a` again. If the script stops after step 7, `w3panel` and
`w3panel-api` stay stopped (deliberate choice: the new code does not start on a badly migrated database).

## Initial setup: first administrator

When the database is created, `w3panel-setup` writes the setup token to
`/opt/w3panel/htdocs/app/data/setup_token` (setting `app.setup_token_file`). The page `/admin/user/creation` requires this
token; when the account is created, `internal/panel/admincreation.go` deletes the file.

At the end of `w3panel-install` and `w3panel-setup`, one link per machine address is displayed, with the token after
`#` (never sent to the server):

```text
https://203.0.113.10:8443/admin/user/creation#setup=<token>
```

The token is displayed only if it has the expected form (`^[0-9a-f]{48}$`) and is a regular file, read under
the `wpanel` identity. To display the links again (for example for a public address behind NAT):

```sh
sudo /usr/lib/w3panel/w3panel-setup --setup-links panel.example.com
```

Alternative, as root: `wpanelctl user:add` creates the administrator without the token; `w3panel db migrate` (hence the next
update) then deletes the token as soon as an account exists (`internal/app/app.go`, `DBMigrate`).

## Installed files

Files shipped by the package (owner `root:root`, `dpkg-deb --root-owner-group`):

| Path | Contents | Mode |
|---|---|---|
| `/usr/bin/w3panel`, `/usr/bin/w3paneld`, `/usr/bin/w3panel-api` | binaries of the panel, the metrics daemon and the API | 0755 |
| `/usr/sbin/w3panel-update` | W3Panel update, signature verified | 0755 |
| `/usr/share/w3panel/keys/*.pub` | public keys that sign the versions (current and backup) | 0644 |
| `/usr/bin/wpanelctl`, `/usr/bin/wpanelctlWrapper` | CLI entry point (sudo) and wrapper (runuser `wpanel`) | 0755 |
| `/usr/lib/w3panel/wpanelctl` | link to `/usr/bin/w3panel` | link |
| old name of `wpanelctl` in `/usr/bin` | link to `wpanelctl`, kept until the end of compatibility (see "Updating") | link |
| `/usr/lib/w3panel/w3panel-setup`, `w3panel-rebuild` | installation and recovery scripts | 0755 |
| `/usr/lib/w3panel/libexec/w3panel-root`, `w3panel-chown-tree`, `w3panel-restore-files`, `w3panel-logread`, `w3panel-acmedns` | root or service binaries | 0755 |
| `/usr/lib/w3panel/libexec/w3panel-{db-export,db-import,pg-export,pg-import,rclone,journal,zfs,php,postgresql,nginx-modules,clamav,php-fpm}` | root scripts allowed by the sudoers | 0755 |
| `/lib/systemd/system/*.service`, `*.socket` | 14 units (see [systemd services](#systemd-services)) | 0644 |
| `/lib/systemd/system/proftpd.service.d/w3panel.conf` | drop-in for `proftpd.service` (`RuntimeDirectory=proftpd`, restart on failure) | 0644 |
| `/etc/w3panel/config.toml` | configuration (see `../configuration/configuration.md`) | 0640 in the package, `root:wpanel` after `w3panel-setup` |
| `/etc/w3panel/adminer-fpm.conf`, `adminer-sqlite-fpm.conf` | PHP-FPM pools of Adminer and of the sites' SQLite Adminer | 0644 |
| `/etc/sudoers.d/w3panel` | sudo rights | 0440 |
| `/usr/share/w3panel/sudoers/w3panel` | reference copy of the sudoers | 0440 |
| `/usr/share/w3panel/cron/w3panel` | template of `/etc/cron.d/w3panel` | 0644 |
| `/etc/logrotate.d/w3panel` | rotation of the top-level nginx logs and of the ModSecurity logs | 0644 |
| `/etc/apt/apt.conf.d/15w3panel-update-stamp`, `90w3panel-nginx-modules`, `91w3panel-php-fpm` | apt hooks | 0644 |
| `/etc/bashrc/bashrc` | interactive shell of the site accounts (nvm, locale) | 0644 |
| `/usr/lib/sysctl.d/60-w3panel.conf` | `fs.protected_hardlinks = 1`, `fs.protected_symlinks = 1` | 0644 |
| `/usr/share/w3panel/adminer/` | `adminer.php` (pinned version), `index.php` (extension), `LICENSE` | 0644 |
| `/usr/share/w3panel/waf/` | OWASP CRS rules and exclusion plugins, base configuration | installed by `stage-rules.sh` |
| `/usr/share/w3panel/system/nginx-w3panel.conf`, `proftpd-w3panel.conf` | configurations installed by `w3panel-install` and put back by `w3panel-setup` | 0644 |
| `/usr/share/w3panel/console/bashrc` | bash startup in a site's console | 0644 |
| `/usr/share/w3panel/suspended/index.html` | page served to visitors of a suspended site | 0644 |
| `/usr/share/w3panel/resources/` | skeletons, vhost templates, nginx blocks, page cache controllers (`resources/` of the repository) | world-readable |
| `/usr/share/doc/w3panel/` | `README.md`, `doc_installation.md`, `docs/fr/api/doc_api-rest.md`, `copyright`, `licenses/xterm*.LICENSE` | 0644 |

Files and folders created on the machine (by `w3panel-install`, `w3panel-setup` or the panel):

| Path | Contents | Owner, mode |
|---|---|---|
| `/etc/w3panel/` | configuration | `root:wpanel` 0751 |
| `/etc/w3panel/app_secret` | application secret (encrypts the secrets stored in the database) | `root:wpanel` 0640 |
| `/etc/w3panel/redis/`, `php-forbidden-extensions` | settings of the sites' Redis instances, forbidden PHP extensions | `root` 0755, 0644 |
| `/etc/w3panel/php-fpm/<version>/…`, `php-fpm-main/`, `app-ports/`, `clamav/` | sites' pools, per-site PHP-FPM master settings, application ports, ClamAV configuration (written by `w3panel-root` and the root scripts) | **Not verified**: exact modes of each file |
| `/opt/w3panel/` | `wpanel` folder (panel data) | `wpanel:wpanel` 0750 |
| `/opt/w3panel/htdocs/app/data/` | `db.sq3` (panel database), `w3panel-api.sq3` (API database), `setup_token` | folder 0750; token 0600; **Not verified**: mode of the databases when created |
| `/opt/w3panel/htdocs`, `htdocs/app`, `htdocs/app/files`, `htdocs/app/files/public` | panel folders | `wpanel` 0755 |
| `/opt/w3panel/htdocs/app/files/var` | autologin tokens (`app.autologin_token_dir`) | `wpanel` 0750 |
| `/opt/w3panel/services/nginx/ssl-certificates/` | `cert.crt` (0644), `private.key` (0640), `custom-domain.crt/.key` | `wpanel` 0750 |
| `/opt/w3panel/services/nginx/basic-auth/` | `credentials` (HTTP authentication of the panel) | `wpanel` 0750 |
| `/opt/w3panel/backups/` | daily copies `db-YYYYMMDD-HHMMSS.sq3` (and `api/`) | `wpanel` 0750 |
| `/opt/w3panel/.config` | configuration specific to `wpanel` | `wpanel` 0700 |
| `/home/wpanel` | link to `/opt/w3panel` (servers installed before 0.8.0) | link `root:root` |
| `/var/lib/w3panel/` | root state: `acme/` (HTTP-01 challenges for the panel domain), `nginx.lock`, `ftp-users.lock` (`root:wpanel` 0660), `site-locks/` (`root:wpanel` 0770), `pre-update/` (copy before update, 0700), markers | `root` 0755 |
| `/var/lib/w3panel-acmedns/` | state of the ACME-DNS server (`state.json`) | unit's `StateDirectory`, 0700 |
| `/var/lib/w3panel-adminer/` | Adminer sessions and temporary files | unit's `StateDirectory`, 0700 |
| `/var/log/w3panel/nginx/` | nginx logs (one `root:<site>` 0750 subfolder per site) | `root` 0755 |
| `/var/log/w3panel/modsecurity/` | audit logs of the web application firewall | **Not verified**: created by `w3panel-nginx-modules` |
| `/var/log/w3panel-update.log` | output of the critical phase of updates | `root` 0600 |
| `/etc/nginx/conf.d/w3panel.conf` | W3Panel nginx settings, cache `map`, default server | `root` 0644 |
| `/etc/nginx/ssl-certificates/`, `basic-auth/`, `cloudflare/` | sites' certificates, sites' credentials, Cloudflare ranges | 0750 `root`, 0750 `root:www-data`, 0755 |
| `/etc/proftpd/conf.d/w3panel.conf`, `w3panel-ftp.passwd`, `w3panel-ftp.group` | FTP configuration, FTPS accounts | 0644, 0600 |
| `/etc/ssh/w3panel-keys/` | SSH keys of the site accounts | `root` 0755 |
| `/etc/cron.d/w3panel` | scheduled tasks | `root` 0644 |

## System accounts and groups

Created by `w3panel-setup` (`useradd --system`, `groupadd --system`), never deleted by the package:

| Account or group | Type | Role |
|---|---|---|
| `wpanel` | account, own group, shell `/usr/sbin/nologin`, home `/opt/w3panel` | identity of the panel, the API, `w3paneld` and the CLI; member of `w3panel-adminer`, `w3panel-acmedns`, `w3proc` |
| `w3panel-adminer` | account, own group, home `/nonexistent` | Adminer's PHP-FPM; its group grants access to the socket |
| `w3panel-acmedns` | account, own group, home `/nonexistent` | ACME-DNS server |
| `w3panel-sites` | group | accounts managed by the panel; filled by `w3panel-root` only; bounds the sudo rights of `wpanel` |
| `w3panel-site-owners` | group | site accounts |
| `w3panel-site-shell`, `w3panel-site-sftp`, `w3panel-site-password` | groups | SSH login, SFTP and password allowed (sshd `Match` blocks) |
| `w3panel-ftps`, `w3panel-ftps-plain` | groups | sites' FTPS accounts, plain FTP |
| `ftp-user`, `w3panel-ftp-plain`, `w3panel-sftp` | groups | FTP and SFTP accounts created by older versions |
| `w3proc` | group | sees all processes despite `hidepid`; `wpanel` and `polkitd` (if it exists) are members |

Accounts used without being created by the package: `www-data` (distribution nginx; group of the application
sockets), `clamav` (antivirus), `root`. Each site has its own Linux account, created by `w3panel-root` (see
`../modules/sites.md`).

## systemd services

Units shipped in `/lib/systemd/system` (`packaging/systemd/`):

| Unit | Identity | Role | Activation |
|---|---|---|---|
| `w3panel.service` | `wpanel` | panel, `w3panel --config /etc/w3panel/config.toml serve`, HTTPS on `:8443`; `TimeoutStopSec=70`, `MemoryHigh=50%`, `MemoryMax=75%` | enabled and restarted by `w3panel-setup` |
| `w3paneld.service` | `wpanel` | metrics daemon; no network (`PrivateNetwork=yes`), writes only to `htdocs/app/data` | enabled and restarted by `w3panel-setup` |
| `w3panel-adminer.service` | `w3panel-adminer` | Adminer's PHP-FPM (`/usr/lib/w3panel/php-fpm`), socket `/run/w3panel-adminer/php-fpm.sock`, `ProtectHome=yes` | enabled by `w3panel-setup`, restarted if a PHP-FPM with `mysqli` exists |
| `w3panel-api.service` | `wpanel` | REST API, `w3panel-api … serve`, `:8444`; `TimeoutStopSec=360` | never enabled by default (see `../api/rest-api.md`); restarted if it is enabled or was running |
| `w3panel-acmedns.service` | `w3panel-acmedns` | ACME-DNS server, `CAP_NET_BIND_SERVICE` (port 53), socket `/run/w3panel-acmedns/api.sock` | enabled from Settings > ACME-DNS; `try-restart` by `w3panel-setup` |
| `w3panel-clamd.service`, `w3panel-clamav-relay.service` | `clamav` | ClamAV daemon (`/etc/w3panel/clamav/clamd.conf`) and relay to `/run/w3panel-clamav/clamd.sock` | driven by `w3panel-clamav` according to the antivirus mode |
| `w3panel-php-fpm@.service` | root master (`w3panel-php-fpm`), processes under the site's account | a site's PHP-FPM, instance `<version>-<key>`, pool `/etc/w3panel/php-fpm/<version>/<key>.conf`; `MemoryMax=1G`, `CPUQuota=100%`, `TasksMax=200` by default | template; each site's own unit is written to `/etc/systemd/system` |
| `w3panel-redis@.service` | site account | a site's Redis, socket `/run/w3panel-redis/<account>/redis.sock`, `ConditionPathExists=/etc/w3panel/redis/%i.conf` | same |
| `w3panel-app@.socket`, `w3panel-app@.service` | socket `root:www-data`, relay under the site's account | gateway of a Node.js or Python application in socket mode (`/run/w3panel-app/<account>.sock` → `/home/<account>/run/app.sock`) | same |
| `w3panel-app-port@.socket`, `w3panel-app-port@.service` | site account | same gateway in port mode, relay `w3panel app-port-relay --port ${APP_PORT}` (file `/etc/w3panel/app-ports/<account>`) | enabled per site; stopped when the package is removed |
| `w3panel-adminer-sqlite@.service` | site account | a site's SQLite Adminer (`/etc/w3panel/adminer-sqlite-fpm.conf`), no IP network | enabled per site |

The templates of the site units are also built into `w3panel-root` (`packaging/systemd/units.go`): each site's own
unit, in `/etc/systemd/system`, does not belong to the package, which lets the sites keep running
once W3Panel is removed. Hardening of each unit: see `../security/security.md`.

On a systemd that enforces `NoNewPrivileges` with the hardening options (observed with the systemd 252 of Debian 12: sudo then refuses everything),
`w3panel-setup` installs `/etc/systemd/system/w3panel.service.d/w3panel-systemd-compat.conf` (and likewise for
`w3panel-api`), which turns these options off, then restarts the panel.

## Scheduled tasks, logrotate, sudoers, apt hooks, sysctl

### cron

`/etc/cron.d/w3panel` (template `packaging/cron/w3panel`), tasks run as `wpanel`, output sent to the journal
(`journalctl -t w3panel-cron`):

| Schedule | Command |
|---|---|
| `*/5 * * * *` | `wpanelctl monitor:check`, `logs:watch`, `quota:check`, `antivirus:scan --queued` |
| `0 */8 * * *` | `wpanelctl announcement:check` |
| `30 1 * * 1-6` / `30 1 * * 0` | `wpanelctl antivirus:scan` / `antivirus:scan --full` |
| `10 1 * * *` | `wpanelctl antivirus:signatures:update` |
| `10 3 * * *` | `wpanelctl monitoring:data:clean` |
| `15 3 * * *` | `wpanelctl db:backup --retentionPeriod=7` (dumps of the sites' databases) |
| `40 3 * * *` | `w3panel … metrics site-disk` |
| `50 3 * * *` | `wpanelctl antivirus:quarantine:purge` |
| `15 4 * * *` | `w3panel … db backup --dir /opt/w3panel/backups --keep 3` |
| `25 4 * * *` | `wpanelctl site:web-access:apply` |
| `30 4 * * *` | `w3panel … db purge-events --keep-days 365` |
| `35 4 * * *` | `wpanelctl ftps:users:sync` |
| `40 4 * * *` | `wpanelctl cron:files:sync` |
| `5 5 * * *` | `wpanelctl nginx:config:check` |
| `15 5 * * *` | `wpanelctl lets-encrypt:renew:certificates --delay=true` |
| `45 5 * * *` | `wpanelctl ftps:certificate:refresh` |
| `15 6 * * *` | `wpanelctl vhost-templates:import --delay=true` |
| `20 6 * * *` | `wpanelctl cloudflare:update:ips --delay=true` |
| `25 6 * * *` | `wpanelctl app:clean-up:sessions` |
| `5 7 * * *` | `wpanelctl tasks:check` |
| 1, 3, 6, 12, 24 h | `hetzner:snapshot:create`, `vultr:snapshot:create` (no 1 h), `do:snapshot:create`, `aws:image:create`, `gce:snapshot:create`, `zfs:snapshot:create --frequency=N`; no effect outside the configured provider |

Heavy tasks go through `nice -n 10 ionice -c2 -n7`. The administrator's own tasks go in
`/etc/cron.d/w3panel-local`, which nothing touches. The remote backup has its own file,
`/etc/cron.d/wpanel-rclone`, written by the panel (Admin > Backups). The sites' cron files are described in
`../modules/sites.md`.

### logrotate

`/etc/logrotate.d/w3panel`: `/var/log/w3panel/nginx/*.log` (daily, 7 rotations, compression, nginx
reload) and `/var/log/w3panel/modsecurity/*.log` (daily, 7 rotations, `copytruncate`). Each site has its own
file `/etc/logrotate.d/<account>`, generated from `resources/etc/logrotate/template`.

### sudoers

`/etc/sudoers.d/w3panel` (`packaging/sudoers/w3panel`):

- `wpanel` can run as root, without a password, the closed list `W3PANEL_ROOT_COMMANDS` (`w3panel-chown-tree`,
  `w3panel-root` and the scripts of `/usr/lib/w3panel/libexec`); it must stay identical to
  `system.RootPrograms()` (`TestSudoersMatchesAllowlist`);
- `wpanel` can run `W3PANEL_USER_COMMANDS` (including `bash`) under the identity of a member of `w3panel-sites`
  only, never `root` or `wpanel`;
- any local account can run `/usr/bin/wpanelctlWrapper` as root; the CLI then filters the commands according to
  `SUDO_USER`.

The security model of these rules is described in `../security/security.md` and `../modules/root-system.md`.

### apt hooks

| File | Trigger | Action |
|---|---|---|
| `15w3panel-update-stamp` | successful `apt-get update` | `touch /var/lib/apt/periodic/update-success-stamp` (age of the lists shown by Settings > Applications) |
| `90w3panel-nginx-modules` | after each dpkg run | `w3panel-nginx-modules sync` (web application firewall rules checked again) |
| `91w3panel-php-fpm` | after each dpkg run | `w3panel-php-fpm restart-updated` (PHP-FPM of the sites whose program changed) |

None of them makes apt fail (`|| true`).

## Starting and stopping

`w3panel-setup` starts the services in this order: `daemon-reload`, `try-restart w3panel-acmedns`,
`enable w3paneld w3panel-adminer w3panel`, `restart w3paneld`, `restart w3panel-adminer` and
`try-restart w3panel-adminer-sqlite@*` (if an Adminer PHP-FPM exists), `restart w3panel`, then
`restart w3panel-api` if it is enabled or was running before the migrations.

By hand:

```sh
systemctl restart w3panel w3paneld          # after a change to config.toml
systemctl restart w3panel-api                  # if the API is enabled
systemctl stop w3panel w3panel-api w3paneld
systemctl enable --now w3panel-api             # putting the API into service (api/rest-api.md)
```

`w3panel.service` has `KillMode=mixed` and `TimeoutStopSec=70`: on stop, requests and background tasks are
cancelled after `server.shutdown_timeout_secs`, then their rollbacks are awaited (`internal/lifecycle`).
Stopping the panel stops no site: nginx, the sites' PHP-FPM, Redis and applications keep running.

## Updating

### Through `w3panel-update` (normal way)

```sh
sudo w3panel-update
sudo w3panel-update --version X.Y.Z
```

`/usr/sbin/w3panel-update` (`packaging/bin/w3panel-update`) is installed by the package. Nothing downloaded is run before
being verified: it reads `LATEST` (or `--version`), refuses a version older than the installed one, checks the signature of
`SHA256SUMS` with the keys **already installed** (`/usr/share/w3panel/keys/*.pub`), checks that these checksums are those
of the requested version, then the checksum of the `install` script of that version, and runs it with `--update`. It
passes `--no-rollback`, `--no-wait` and `--wait-timeout=` to the script. `W3PANEL_RELEASE_URL` names a mirror: the same
keys are still required.

### Through the bootstrap script (versions without `w3panel-update`)

```sh
curl -fsSL https://w3panel.siladel.fr/release/install | sudo bash -s -- --update
```

The script checks the signature too, but with the keys it carries: nothing proves where it comes from. To be used only
on a server whose package does not have the command yet.

Servers on 0.39.0: the same command switches them once to the W3Panel names (new package, accounts, paths,
services and tables renamed, with no automatic rollback), through `w3panel migrate-name`, run first by
`w3panel-setup` (`internal/legacyname`). It only runs if the server still has a configuration or data directory under the former
name, a system account (UID below 1000) of the former product or an unfinished state: a site account whose name looks like a former name
does not trigger it. Safety copy in `/var/backups/w3panel-avant-0.40.0`; steps recorded in
`/var/lib/w3panel-migrate-name/etat`: after a failure, fix the cause then run `/usr/lib/w3panel/w3panel-setup` again
(or `dpkg --configure -a`), and the migration resumes at the interrupted step. The sites' files are never rewritten:
if a site has its Redis, the old socket path remains valid through a link (`/etc/tmpfiles.d/w3panel-legacy-redis.conf`),
for applications that copied it.
`w3panel-setup` then replaces the old default address of `version_check_url`.

### Sequence of an update

Refusals: package `w3panel` missing or not configured; requested version older than the installed one
(`dpkg --compare-versions`); same version: exit without doing anything. `w3panel-install` is not re-run: PHP
versions and nginx and ProFTPD configuration outside the package are not reinstalled.

Sequence (`update_with_rollback` in `packaging/release-site/install`):

1. **Old package**: the package of the installed version is downloaded from the same site and verified against `SHA256SUMS` and
   its signature; not found or not signed: refusal (unless `--no-rollback`, which drops the copy and the rollback).
2. **Starting state** (`healthy`): package configured at the expected version; `w3panel`, `w3paneld` and `nginx`
   active, `w3panel-api` too if it is enabled; `nginx -t`; `/healthz` returns 200 (15 attempts). On failure: refusal.
3. **Waiting for tasks**: lock `remote-backup.lock` next to the database (remote backup or restore),
   `w3panel-api jobs active` (if the API is running; unreadable count = busy), transient units `w3panel-php`,
   `w3panel-postgresql`, `w3panel-clamav` active. 1800 s at most (`--wait-timeout`), `--no-wait` does not wait.
   Exceeded: abort without changing anything.
4. **Copy**: `rm -rf /var/lib/w3panel/pre-update`, then old package and consistent copies of the panel and
   API databases (`w3panel db snapshot` from the **new** package, as `wpanel`, `VACUUM INTO`, services running), with the
   original owner and mode of each database (`<database>.owner`) and the version (`VERSION`).
5. **Critical phase**: `INT`, `TERM`, `HUP` and `PIPE` ignored, output duplicated to `/var/log/w3panel-update.log`.
   `apt-get install --no-install-recommends -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold` of the
   package, with if needed `proftpd-mod-crypto`, `libnginx-mod-http-cache-purge`, `php<v>-sqlite3` (Adminer's PHP) and
   `varnish-` (uninstallation). The `postinst` runs `w3panel-setup` again (migrations, encryption of the secrets, synchronizations, services). Then
   `healthy` for the new version.
6. **Success**: the distribution's Composer installed if missing (outside the transaction, a failure is only a warning).
7. **Failure**: `systemctl stop w3panel w3panel-api w3paneld`, databases put back (`-journal`, `-wal`,
   `-shm` files removed, written as `wpanel`), old package reinstalled with `--allow-downgrades`, `healthy` for
   the old version. Exit with code 1 in every case: "update cancelled: W3Panel X restored" or "incomplete
   rollback" (copies left in `/var/lib/w3panel/pre-update`, services restarted). Any unexpected
   exit during the critical phase restarts the panel's services.

The rollback does not restore what the new version's `w3panel-setup` wrote outside the package (vhosts, pools,
nginx, sshd and ProFTPD configuration), nor the added packages, nor the database writes made between the copy and
the rollback (L239, [limits-and-findings.md](../development/limits-and-findings.md)).

### Migrations

`w3panel db migrate` applies the migrations of `internal/store/sql/` not yet applied (additions only; 0049
is the latest to date) then those of the enabled modules. The panel refuses to start if a migration is still
pending or if the schema differs in a blocking way (`internal/app/app.go`, `store.Pending`, `store.Check`). Details:
`../data/data-model.md`.

### Other ways

- By hand: `apt install ./w3panel_<version>_<arch>.deb`; dpkg asks what to do with modified configuration
  files; no copy and no rollback; Varnish stays installed (stopped).
- From the development workstation: `packaging/deploy-ssh.sh user@server --update` (`apt install --reinstall`,
  same version accepted, configuration files kept).
- Do not re-run `w3panel-install` to update: it would reinstall the default PHP versions and
  rewrite the nginx and ProFTPD configuration.

## Rolling back to a previous version

The bootstrap script refuses any older version ("rollback refused"): the only planned rollback
is the automatic one of an update that fails. After a successful update, `/var/lib/w3panel/pre-update`
still contains the old package and the copy of the databases (until the next update).

A manual rollback would consist of stopping the services, putting back the databases from `pre-update` with their owner and
mode, then `apt-get install --allow-downgrades ./<old package>`, as step 7 does. Putting these databases back is
essential to go back to a version from before the secrets were encrypted: the old version cannot read the `enc:…` values
(two-factor authentication refused, certificates no longer renewed, hosting providers unreachable). **Not verified**: no
procedure for or test of this manual rollback exists in the repository. An old binary starts on a newer database
as long as the differences are only extra tables, columns or indexes (`store.Check` classifies them as "info"), but the
data written by the new version are not guaranteed.

## Uninstalling

| Command | Effect |
|---|---|
| `apt remove w3panel` | `prerm` then `postrm remove` (see [Package scripts](#package-scripts)): panel services stopped and disabled, web application firewall rules removed from nginx, `/etc/cron.d/w3panel` removed; the package files go away, the configuration files stay |
| `apt purge w3panel` | additionally: package configuration files removed by dpkg; `app_secret` removed only if no database or database copy exists any more; `/etc/w3panel` removed if it is empty |

Left in place after a `purge`: `/opt/w3panel` (databases, certificates, copies), `/var/lib/w3panel`,
`/var/lib/w3panel-acmedns`, `/var/log/w3panel`, the system accounts and groups, the sites' accounts and
files, their units in `/etc/systemd/system` (the sites keep running), nginx and its vhosts, MariaDB, the
sshd configuration (`/etc/ssh/sshd_config.d/w3panel-sftp.conf`, `/etc/ssh/w3panel-keys`) and the ProFTPD configuration
(`/etc/proftpd/conf.d/w3panel.conf`, `w3panel-tls.conf`, FTPS account files), `/etc/cron.d/wpanel-rclone`,
the added APT repositories. Stopped along with the panel: certificate renewal, backups and other scheduled
tasks, web application firewall, applications in port mode, PHP-FPM restart after a PHP update.

To erase everything: delete `/opt/w3panel` then `/etc/w3panel` (the secret is only useful with the database).

## Recovering a lost server

On a fresh machine, with the package of the same version, the system archive of the remote backup
(`<date>/<time>/system/w3panel-system.tar.age`) and the `age` private key:

```sh
systemctl stop w3panel w3panel-api
rclone cat remote:<path>/system/w3panel-system.tar.age | age -d -i key.txt > system.tar
tar -C / -xpf system.tar etc var          # /etc/w3panel, certificates, ACME-DNS, list of PHP packages
# databases/db.sq3 and databases/w3panel-api.sq3 to /opt/w3panel/htdocs/app/data/ (wpanel, 0600)
/usr/lib/w3panel/w3panel-setup
/usr/lib/w3panel/w3panel-rebuild < key.txt      # --no-restore: sites recreated empty
```

`w3panel-rebuild` (`packaging/w3panel-rebuild`, root): new password for the MariaDB account `w3panel` (and
for the PostgreSQL role if it is registered), PHP versions and extensions of the old server installed according to
`/var/lib/w3panel/php-packages.list`, then `wpanelctl host:rebuild` (`internal/hostrebuild`), which recreates and restores
each site and can be re-run to resume an interrupted pass (journal `host_rebuild_journal` in the
`config` table). Exit code 1 if a PHP package failed. The system archive and the restore are detailed
in [../modules/backups.md](../modules/backups.md) (limits L362, L380).

## Checking that everything works

| Check | Command |
|---|---|
| Package state | `dpkg-query -W -f='${Status} ${Version}\n' w3panel` (expected: `install ok installed 0.64.3`) |
| Services | `systemctl is-active w3panel w3paneld w3panel-adminer nginx` |
| Panel | `curl -sk -o /dev/null -w '%{http_code}\n' https://127.0.0.1:8443/healthz` (expected: `200`; without session or HTTP authentication) |
| Configuration | `sudo -u wpanel w3panel --config /etc/w3panel/config.toml config check` (reads the secret and the certificate) |
| Certificate | `sudo -u wpanel w3panel --config /etc/w3panel/config.toml tls check` (code 3: expired certificate) |
| Database | `sudo -u wpanel w3panel --config /etc/w3panel/config.toml db check` |
| nginx | `nginx -t`; `/usr/lib/w3panel/libexec/w3panel-nginx-modules status` (`crs=<version>`, `rules=unused`, `rules=unavailable`) |
| sudo | `visudo -cf /etc/sudoers.d/w3panel` |
| hidepid | `/usr/lib/w3panel/libexec/w3panel-root proc status` |
| Repositories | `w3panel repos check` (`--all`: every system in the catalog) |
| Logs | `journalctl -u w3panel`, `-u w3paneld`, `-u w3panel-api`, `-u w3panel-adminer`, `-t w3panel-cron`; update: `/var/log/w3panel-update.log` |

Automated tests that do not touch the machine: `go test ./packaging/` runs `w3panel-install`, `w3panel-setup`,
`w3panel-rebuild`, the bootstrap script and the package scripts on a fake file system
(`W3PANEL_TEST_ROOT`, `W3PANEL_TEST_BIN`); see `../development/development.md`.
