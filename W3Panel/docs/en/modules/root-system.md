# System commands and root operations

**English** · [Français](../../fr/modules/doc_systeme-root.md)

This document describes how W3Panel acts on the system: the command executor `internal/system`, the `w3panel-root` program and its checks (`internal/rootop`), the custom actions of sites (`internal/siteshell`), the ownership change that does not follow links (`internal/chowntree`, `w3panel-chown-tree`), and how the package sets them up (sudoers, scripts in `/usr/lib/w3panel/libexec/`, `wpanelctl`).

Contents:

1. [Principle](#1-principle)
2. [internal/system: the executor and the closed lists](#2-internalsystem-the-executor-and-the-closed-lists)
3. [w3panel-root: the binary](#3-w3panel-root-the-binary)
4. [w3panel-root subcommands](#4-w3panel-root-subcommands)
5. [internal/rootop: root-side checks](#5-internalrootop-root-side-checks)
6. [internal/siteshell: site commands](#6-internalsiteshell-site-commands)
7. [internal/chowntree and w3panel-chown-tree](#7-internalchowntree-and-w3panel-chown-tree)
8. [Implementation by the package](#8-implementation-by-the-package)
9. [Adding a root operation](#9-adding-a-root-operation)
10. [Limits and points of attention](#10-limits-and-points-of-attention)

## 1. Principle

The panel (`w3panel serve`), the API (`w3panel-api`) and the CLI (`wpanelctl`) run under the `wpanel` account, never as root. Every system command goes through `system.Runner` (`internal/system`), which only accepts programs from a closed list, started without a shell, with a mandatory timeout. Three identities exist:

| Identity (`Cmd.As`) | Line executed (`Exec.Argv`) | Allowed programs |
|---|---|---|
| `system.AsPanel` (`""`) | `<program> <args…>` | `UserPrograms`, `RootPrograms` and `PanelPrograms` (read-only) |
| `system.AsRoot` (`"root"`) | `sudo -n -- <program> <args…>` | `RootPrograms` only |
| a site account (e.g. `n4wpd`) | `sudo -n -H -u <account> -- <program> <args…>` | `UserPrograms` and `RootPrograms` |

As root, `RootPrograms` only contains fixed programs from `/usr/lib/w3panel/libexec/`. The main one is `w3panel-root`, which replaces all the generic programs (`useradd`, `usermod`, `systemctl`, `nginx`, `ufw`, `install`, `mv`, `rm`…) and performs all the checks again itself: what `wpanel` sends is never taken at face value (package comment of `internal/rootop/account.go`).

```text
panel / API / wpanelctl (wpanel)
  │  system.Exec.Run(ctx, Cmd{Program: system.ProgRoot, Args: ["account","site-login","n4wpd","shell"], As: AsRoot})
  │    validate: program in RootPrograms, name and timeout present, no NUL
  ▼
sudo -n -- /usr/lib/w3panel/libexec/w3panel-root account site-login n4wpd shell
  │  /etc/sudoers.d/w3panel: W3PANEL_ROOT_COMMANDS
  ▼
w3panel-root (euid 0) → rootop.Host.Account(...)
  │    managed account? site account? mode in the list?   (refusal: code 2, nothing run)
  ▼
/usr/bin/gpasswd -a n4wpd w3panel-site-shell   (no shell, fixed PATH and LC_ALL, directory /)
```

## 2. internal/system: the executor and the closed lists

Files: `internal/system/system.go` (executor), `commands.go` (command builders and lists), `lock.go` (inter-process locks), `fake.go` (test executor).

### 2.1 Types

| Type | Role |
|---|---|
| `Cmd` | command to run: `Name` (label for the log and errors, never the arguments), `Program` (absolute path), `Args`, `As`, `Stdin` (secrets, file contents), `Timeout` (mandatory), `OKCodes` (success codes, default `0`), `MaxOutput`, `Output` (streamed output, download of an archive by the API) |
| `Result` | `Stdout`, `Stderr`, `Code`, `Truncated` |
| `Error` | failure: `Name`, `Code`, `Stderr` (first useful line, 300 bytes at most), `TimedOut`, `Err`; the message contains neither the arguments nor the input |
| `Runner` | interface `Run(ctx, Cmd) (Result, error)`, implemented by `Exec` and `Fake` |
| `Exec` | real executor: `Sudo` (path of sudo; empty: `AsPanel` only), `RootPrograms`, `UserPrograms`, `DryRun`, `Log` |
| `Commander` | `Command(Cmd) (*exec.Cmd, error)`: command prepared without being started, same checks (terminal of the Console module); only `Exec` implements it |
| `Fake` | records the commands (`Calls`) and returns planned answers (`Responses`, by `Cmd.Name`); `OnRun` is called before each command |
| `File` | file to be written by `WriteFile` |

`app.NewRunner` (`internal/app/app.go`) builds the `Exec` of the panel, the API and `wpanelctl` from `system.sudo_path` and `system.dry_run` in the configuration (see [configuration.md](../configuration/configuration.md)).

### 2.2 Checks and execution (`Exec.validate`, `Exec.Run`)

`validate` refuses (error `system.ErrNotAllowed`):

- a command without `Name` or without `Timeout`;
- a program that is not a canonical absolute path;
- an argument containing the null byte;
- `/usr/bin/bash` as root or under `wpanel` (allowed only under a site account);
- as root, a program missing from `RootPrograms`; under `wpanel`, a program missing from all three lists;
- under a site account: a name that does not match `^[a-z_][a-z0-9_-]{0,31}$`, a reserved account (`root`, `wpanel`, `nobody`, `www-data`, `mysql`, `proftpd`, `varnish`, `nginx`, `redis`, `postgres`), a UID lower than 1000 or equal to 65534;
- an identity change without sudo configured.

`Run` then starts the program through `exec.CommandContext` with the `Cmd.Timeout` timeout, the directory `/`, the environment `PATH=/usr/sbin:/usr/bin:/sbin:/bin` and `LC_ALL=C.UTF-8`, and a separate process group (`Setpgid`). On expiry or cancellation, the command receives `SIGTERM` (relayed by sudo), then `SIGKILL` 10 s later (`WaitDelay`). Outputs are kept up to 16 MiB (`system.MaxOutput`, or `Cmd.MaxOutput`). Success is judged on the exit code (`OKCodes`), never on the error output. On failure, `summarize` keeps the first non-empty line of the error output, skipping nginx warnings (`nginx: [warn] …`, dated form, `[notice]`) as long as another line follows.

In simulation (`DryRun`), nothing is run: the log receives, at Info level, "simulation : commande non exécutée" with the label, the identity, the program and the arguments (never the standard input). Otherwise each command produces a Debug line "commande" (`commande`, `identité`, `code`, `durée_ms`).

`UndoContext(ctx)` gives the context of a rollback: detached from the cancellation of the operation, bounded by `UndoTimeout` (5 min).

Predefined timeouts: `DefaultTimeout` (30 s), `LongTimeout` (90 s), `DeleteHomeTimeout` (14 min, `userdel -r` of a large site).

### 2.3 Closed lists of programs

| List | Function | Content |
|---|---|---|
| root | `system.RootPrograms()` | `w3panel-chown-tree`, `w3panel-root`, `w3panel-db-export`, `w3panel-db-import`, `w3panel-pg-export`, `w3panel-pg-import`, `w3panel-rclone`, `w3panel-journal`, `w3panel-logread`, `w3panel-zfs`, `w3panel-php`, `w3panel-postgresql`, `w3panel-nginx-modules`, `w3panel-clamav` (all in `/usr/lib/w3panel/libexec/`) |
| site account | `system.UserPrograms()` | `install`, `mv`, `rm`, `chmod`, `ln`, `cat`, `bash`, `cp`, `curl`, `tar`, `wp`, `realpath`, `ls`, `tail`, `find`, `base64`, `dd`, `mkdir`, `touch`, `test`, `bsdtar`, `gunzip`, `du`, `w3panel-restore-files`, `clamdscan`, `sha256sum`, `w3panel-logread` |
| `wpanel`, without sudo | `system.PanelPrograms()` | `systemctl` (state reading), `dpkg-query`, `apt-cache`, `apt-get` (simulation `-s` only), `apt-config`, `/usr/bin/phpX.Y` from 5.6 to 8.5 (list of built-in extensions) |

The first two lists must match the sudoers aliases exactly: the test `TestSudoersMatchesAllowlist` (`internal/system/system_test.go`) compares `RootPrograms()` with `W3PANEL_ROOT_COMMANDS`, `UserPrograms()` with `W3PANEL_USER_COMMANDS`, and checks the rule `wpanel ALL=(%w3panel-sites, !root, !wpanel)`.

### 2.4 Command builders

The rest of the code never builds a `Cmd` for `w3panel-root` by hand: it calls a builder from `commands.go`, which checks the arguments early (for a clear message) before `w3panel-root` performs the check that matters. Three internal helpers: `rootCmd(name, timeout, args…)` (`w3panel-root <domain> …` as root), `accountCmd(name, timeout, stdin, args…)` (`w3panel-root account …`), `rootFileCmd(name, timeout, stdin, op, paths…)` (`w3panel-root file …`, paths checked by `CheckPath`).

| Family | Builders |
|---|---|
| accounts | `UserAdd`, `UserDel`, `GroupDel`, `KillUserProcesses`, `RemoveCrontab`, `ChangePassword` (password on standard input), `SetHome`, `AccountLock`, `AccountFTPPlain`, `AccountSSHDeny`, `AccountSiteShell`, `AccountSitePassword`, `AccountSiteFTP`, `AccountSiteUmask`, `AccountSiteLogin`, `AccountSiteLogout`, `AccountSiteLimits`, `AccountSiteLimitsClear`, `AddWebServerToGroup`, `RemoveWebServerFromGroup` |
| services | `ServiceReload`, `ServiceRestart`, `ServiceEnableNow`, `ServiceDisableNow`, `ServiceLimits`, `SiteUnitWrite`, `SiteUnitRemove`, `Reboot`, `SetTimezone`, `ServiceIsActive` (read, without sudo) |
| nginx and cache | `NginxTest`, `NginxLimits`, `CacheZones`, `CachePurge`, `CachePurgePage`, `NginxModulesSync`, `NginxModulesStatus`, `NginxModulesAudit` |
| sshd and ProFTPD | `SSHDTest`, `SSHDCheck`, `SSHDCheckSite`, `SSHDCheckDeny`, `SSHDConfig`, `SSHDReload`, `SSHDLimits`, `SSHDEffective`, `SSHDPenalties`, `SSHDClearPenalties`, `ProftpdTLS`, `ProftpdTLSEnsure`, `ProftpdLimits`, `ProftpdBans`, `ProftpdPermit`, `ProftpdMasquerade`, `FTPUsers`, `FTPKick` |
| firewall | `UfwStatus`, `Ufw`, `UfwAllow`, `UfwDeleteAllow` |
| files | `WriteFile`, `FilePerm`, `Mkdir`, `Chmod`, `ChmodTree`, `Remove`, `Symlink`, `Move`, `CopyTree`, `ChownTree`, `RealPath`, `Readable`, `PruneOlderThan`, `Download`, `ExtractTarGz`, `SiteNginxLogDirCreate`, `SiteNginxLogFileCreate` |
| antivirus | `ClamAVInstallStart`, `ClamAVRemoveStart`, `ClamAVMode`, `ClamAVStatus`, `ClamAVInfo`, `ClamAVDaemon`, `ClamAVLMD`, `ClamAVListFiles`, `ClamdScan`, `ClamdScanStream`, `WPVerifyChecksums`, `AntivirusQuarantine`, `AntivirusRestore`, `AntivirusDelete`, `AntivirusPurge` |
| quotas, applications | `QuotaStatus`, `QuotaEnable`, `QuotaDisable`, `QuotaSet`, `QuotaReport`, `InstalledPackages`, `PackagePolicy`, `SimulateUpgrade`, `AppsUpgradeStart`, `AppsUpgradeStatus`, `AppsUpgradeLog`, `AptDailyTimer`, `AptPeriodicConfig` |
| PHP, PostgreSQL | `PHPVersionStart`, `PHPVersionStatus`, `PHPExtensionStart`, `PHPExtensionsApply`, `PHPPackageNames`, `PHPBuiltinModules`, `PostgreSQLInstallStart`, `PostgreSQLInstallStatus` |
| databases and backups | `DBExport`, `DBImport`, `PGExport`, `PGImport`, `RclonePath`, `RcloneObscure`, `RcloneTest`, `RcloneList`, `RclonePurge`, `RcloneSite`, `RcloneSystem`, `RcloneCatalog`, `RcloneDownload`, `RcloneDelete`, `RcloneFetch`, `RcloneHostKey`, `RestoreFilesSwap`, `RestoreFilesRollback`, `Journal`, `ZFS`, `SiteDiskUsage` |

`AddAccount` (SSH, FTP and SFTP accounts created before G-240) still exists, but `w3panel-root` refuses `add-ssh`, `add-ftp` and `add-sftp` (`TestAccountLegacyAddRemoved`): according to its comment, it is now only used by the tests of `internal/siteusers`.

### 2.5 Writing a file (`system.WriteFile`)

`WriteFile(ctx, runner, File{Path, Content, Mode, Owner, Group, As})` writes atomically:

- **as root**: a single command, `w3panel-root file write <path>`, content on standard input; `w3panel-root` chooses the mode and owner itself (`Mode`, `Owner`, `Group` are then only indicative);
- **under `wpanel`**: `install -T -m <mode> /dev/stdin <temporary file>` then `mv -f -T`;
- **under a site account**: `install` of an empty file, filled by `dd of=<temporary>` (the `wpanel` pipe cannot be reopened under another account), then `mv -f -T`; the temporary file is removed on failure.

`EchoContent(s)` adds the final newline that all generated files carry.

### 2.6 Inter-process locks (`lock.go`)

| Function | File | Use |
|---|---|---|
| `LockNginx(ctx)` | `/var/lib/w3panel/nginx.lock` (2 min wait) | every "write the nginx configuration, `nginx -t`, reload, undo" sequence; also taken by `w3panel-nginx-modules` |
| `LockFTPUsers(ctx)` | `/var/lib/w3panel/ftp-users.lock` (1 min wait) | synchronization of the FTPS accounts (database read then `proftpd users`) |
| `LockFile(ctx, path, create, wait)` | any | generic file lock |

The files are created by `w3panel-setup` (`root:wpanel 0660`). If they are absent (tests, incomplete installation): no lock. The lock is carried by the returned context: a nested call does not take it again. On timeout: `system.ErrLockBusy`.

## 3. w3panel-root: the binary

Source: `cmd/w3panel-root/main.go`, installed as `/usr/lib/w3panel/libexec/w3panel-root` (0755, `packaging/build-deb.sh`). Entry point: `run(args, stdin, stderr, euid)`.

1. Refusal (code 2) if the effective UID is not 0, or without an argument (`usage` message).
2. Construction of a `rootop.Host` reading `/etc/passwd` and `/etc/group`.
3. Choice of the domain by the first argument, then call of the `rootop` method (or of `siteshell.Main`, `module.RootDispatch`, `Apps.Main`).
4. An error is written to the error output (`w3panel-root : <error>`); if the code was 0, it becomes 1.

### 3.1 Launchers

| Launcher | Variable | Behavior | Domains |
|---|---|---|---|
| `takeOver` | `replace` | replaces `w3panel-root` with the program (`execve`): output and code returned as is, stop signal received directly | `service`, `nginx test`, `firewall`, `timezone`, `proftpd`, `file`, `antivirus` (default of `Host.Run`) |
| `launch` | `fork` | starts, waits, returns the code; error output inherited | `account`, `unit`, `nginx limits`, `cache`, `sshd`, `quota`, `proc` |
| `output` | `capture` | returns the standard output (1 MiB at most) and the code | `Host.Capture` (`sshd -T`, `crontab -l`, `detect-virt`…) |
| `outputAll` | `combined` | standard and error outputs mixed | `Host.Combined` (`quota`, `proc`) |
| `appsCommand` | `apps.Run` | output returned and copied into the operation log | `apps` |

All of them start the program without a shell, in `/`, with the fixed environment `fixedEnv` (`PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `LC_ALL=C.UTF-8`), never the one received. The domains that undo a refused file (`sshd config`, `sshd limits`, `nginx limits`, `cache zones`) use `launch`: with `takeOver`, the check (`sshd -t`, `nginx -t`) would take the place of `w3panel-root` and the rollback would never happen.

### 3.2 Exit codes

| Code | Constant | Meaning |
|---|---|---|
| 0 | | success |
| 1 | `rootop.CodeNothing` | nothing to do (account absent for `kill`, `crontab-remove`, `site-limits-clear`; file absent for `file perm`); otherwise generic error |
| 2 | `rootop.CodeRefused`, `system.RootRefusedCode`, `module.RootRefused` | operation refused, nothing was run |
| 3 | `rootop.CodeBusy` | `apps`: a package operation is already running |
| other | | code of the program run |

### 3.3 Compiled modules

`cmd/w3panel-root/modules.go` documents the assembly; `modules_git.go` and `modules_console.go` import `internal/modules/git` and `internal/modules/console` (build tags `w3panel_nogit` and `w3panel_noconsole` to exclude them). Their root operations go through `w3panel-root module <name> <op> …` (see [optional-modules.md](optional-modules.md)).

## 4. w3panel-root subcommands

List read from the dispatch code (`cmd/w3panel-root/main.go` and the methods of `rootop.Host`). The comment at the top of `main.go` lags behind this list (see § 10). Almost all domains reject outright an argument containing a null byte or a newline (`rootop.cleanArgs`); `antivirus`, `timezone`, `proc`, `shell` and `module` validate their arguments with their own closed forms.

### 4.1 `account` (`rootop/account.go`)

The arguments are counted exactly (`want(n)`). The operations target a **managed account** or a **site account** (§ 5.1).

| Subcommand | Role | Root-side checks |
|---|---|---|
| `add-site <account>` | creates a site account: `useradd -m -k <skeleton> -s /bin/bash -d /home/<account> -c umask=027 -p ! -U -G w3panel-sites,w3panel-site-owners` | free name (`free`: not reserved, not privileged, absent); group absent; no existing `/etc/cron.d/<account>` or `/etc/logrotate.d/<account>` file; fixed skeleton `SiteSkel` |
| `password <account>` | `chpasswd`, input `<account>:<password>\n` | managed account; input of 4,096 bytes at most, a single line targeting this account, without control characters |
| `delete <account>`, `delete-home <account>` | `userdel -f` or `-rf` | managed account; absent = success; `delete-home` only if the directory is `/home/<account>` |
| `group-delete <group>` | `groupdel` | ordinary GID; primary group of no account; remaining members: `www-data`, `nginx` or managed accounts |
| `kill <account>` | sessions closed (`pkill sshd`, `loginctl terminate-user`), `pkill -9 -u`, `systemctl reset-failed user@<uid>.service` | managed account; absent: code 1 |
| `crontab-remove <account>` | `crontab -r -u`, saved copy removed | managed account; absent: code 1 |
| `ftp-home <account> <directory>` | `usermod -d` | FTP account from before G-240 (shell `/bin/false`, group `ftp-user`); canonical directory inside `/home/<site>` |
| `lock`, `unlock <account>` | `usermod --expiredate 1` or empty | SSH, SFTP or FTP account of a site, never the site account |
| `ssh-deny <account>` | same effect as `site-login <account> off` | site account |
| `site-shell <account> bash\|nologin` | `usermod -s` | site account; nothing run if already in place |
| `site-password <account> yes\|no` | group `w3panel-site-password`; `no` also locks the password (`usermod -L`) | site account or SFTP account from before |
| `site-ftp <account> off\|ftps\|ftp` | removes the account from `ftp-user` and `w3panel-ftp-plain`; `off` cuts its ProFTPD sessions | site account |
| `site-umask <account>` | `usermod -c umask=027` | site account |
| `site-login <account> off\|shell\|sftp` | groups `w3panel-site-owners`, `w3panel-site-shell`, `w3panel-site-sftp` (removals first); `off` locks the password; loss of a right: sessions cut and personal crontab removed (copy in `/var/lib/w3panel/crontabs/<account>.crontab`, 0600) | site account; the three groups must exist |
| `site-limits <account> <MiB> <%> <processes>` | `systemctl set-property -- user-<uid>.slice MemoryMax=… CPUQuota=… TasksMax=…` | site account; bounds 128 to 1,048,576 MiB, 10 to 6,400 %, 32 to 100,000 processes |
| `site-limits-clear <account>` | `systemctl revert -- user-<uid>.slice` | site account; absent: code 1 |
| `site-logout <account>` | sessions cut without changing the login mode | site account |
| `ftp-plain <account> yes\|no` | group `w3panel-ftp-plain` | FTP account from before G-240 |
| `web-group <account>` | `usermod -a -G <account> www-data` | site account |
| `web-ungroup <account>` | `gpasswd -d www-data <account>` (and `nginx`) | site account; nothing if already out of the group |

### 4.2 Services, nginx, firewall, time zone (`rootop/service.go`, `siteunit.go`, `nginxlimits.go`, `cache.go`)

| Subcommand | Role | Root-side checks |
|---|---|---|
| `service reload\|restart\|enable-now\|disable-now\|try-reload <unit>` | `systemctl reload`, `restart`, `enable --now`, `disable --now`, `try-reload-or-restart` | unit of `fixedUnits` with the allowed operation, `phpX.Y-fpm` (reload, restart), PHP-FPM of a site (`w3panel-php-fpm@<version>-<key>.service`: pool present and belonging to a site account), Redis or Adminer SQLite of a site (`w3panel-redis@<account>`, `w3panel-adminer-sqlite@<account>`: enable-now, restart, disable-now), application gateway (`w3panel-app@<account>.socket`, `w3panel-app-port@<account>.socket`: enable-now, disable-now; stopping also stops the `.service`); stopping can be replayed if the account no longer exists |
| `service limits <unit> <MiB> <%> <processes>` | `systemctl set-property` on the PHP-FPM of a site | PHP-FPM unit of a site only; same bounds as `site-limits` |
| `service reboot` | `systemctl reboot` | no argument |
| `unit write\|remove <unit>` | writes or removes in `/etc/systemd/system` the site-specific unit (and, for PHP-FPM, its main file; removal also deletes the limits set by `service limits`), `daemon-reload` if a file changes, `systemctl reenable` if the activation link still points to the template | name recognized by `parseSiteUnit` (PHP-FPM, Redis, application gateway and relay); content computed by root from the `packaging/systemd` templates built into the binary, never received; writing: existing site |
| `nginx test` | `nginx -t` | no other option |
| `nginx limits <connections> <per visitor> <per site>` | `worker_connections` of `/etc/nginx/nginx.conf`, `conf.d/w3panel-limits.conf`, `modules-enabled/99-w3panel-limits.conf`, then `nginx -t`; refusal: everything is restored | 256 to 65,536; 0 or 10 to 100,000; 0 or 50 to 1,000,000 |
| `cache zones` | rewrites `/etc/nginx/conf.d/w3panel-cache.conf` (`fastcgi_cache_path` zones and purge tokens), creates or removes `/var/cache/nginx/w3panel/<key>/` (`www-data`, 0700), then `nginx -t` | input: one line `<key> <domain\|-> <size MiB> <token>` per site, 2 MiB at most, sizes 16 to 102,400 MiB; parent directories owned by root, never links |
| `cache purge <key> [<host> <path>]` | empties a site's zone, or removes a page (key `https<host><path>`) | key, host and path of closed form |
| `firewall status\|enable\|disable` | `ufw status`, `ufw --force enable\|disable` | nothing else (neither `reset` nor `default`) |
| `firewall allow\|check\|delete <tcp\|udp> <source> <ports>` | `ufw [--dry-run\|delete] allow proto … from … to any port …` | literal IPv4 or IPv6 source (address or network, without zone, never a name); port or range `a:b` from 1 to 65,535 |
| `timezone set <zone>` | `timedatectl set-timezone` | name of closed form, regular file in `/usr/share/zoneinfo` |

`fixedUnits`: `nginx` (reload, restart), `mariadb`, `postgresql`, `proftpd` (restart), `redis-server` (restart, disable-now), `ssh` (try-reload only), `w3panel-acmedns` (enable-now, disable-now, restart). W3Panel's own services, `cron` and the rest of the system are not in it.

### 4.3 sshd and ProFTPD (`rootop/sftp.go`, `sshlimits.go`, `ftps.go`, `ftpusers.go`, `ftplimits.go`)

| Subcommand | Role | Root-side checks |
|---|---|---|
| `sshd test` | `sshd -t` | |
| `sshd config` | renders `/etc/ssh/sshd_config.d/w3panel-sftp.conf` from the package template, `sshd -t`, old file put back on refusal | the panel provides no text; nothing written if up to date |
| `sshd check <account>` | `sshd -T -C user=…`: chroot and `internal-sftp` applied to an SFTP account from before G-240 | managed SFTP account |
| `sshd check-site <account> off\|shell\|sftp`, `sshd check-deny <account>` | `sshd -T -C`: refusal (`DenyGroups`), keys read from `/etc/ssh/w3panel-keys/%u`, no tunnel, authentication method, chroot depending on the mode | site account; groups consistent with the mode |
| `sshd limits on\|off <attempts> <penalty s> <maximum s> [exemptions]` | `/etc/ssh/sshd_config.d/w3panel-limits.conf` (`MaxAuthTries`, `PerSourcePenalties`, exemptions), `sshd -t` | 3 to 10; 1 to 3,600; 60 to 86,400; 100 addresses at most |
| `sshd effective`, `sshd penalties`, `sshd clear-penalties` | values in effect (`sshd -T`), lines of the `ssh.service` log over 25 h, sshd reload | |
| `proftpd tls on\|off\|ensure` | FTPS configuration (port 21 required; `off`: plain FTP in addition on port 2121), certificate copied again if it changed; idempotent | module `mod_tls` present (otherwise refusal, or nothing for `ensure`) |
| `proftpd users` | rewrites `/etc/proftpd/w3panel-ftp.passwd` and `.group` (0600) from the list received on standard input; skipped accounts listed on the output | every line checked; UID and GID read from `/etc/passwd`; directory checked on disk (absent, link or other owner: account not written) |
| `proftpd kick <account>.<name>` | cuts the sessions of a single FTPS account (read by `ftpwho`), writes their number | site account; name of closed form (`ValidFTPAccountName`); each process must be a `proftpd` under the site UID before the `SIGTERM` |
| `proftpd limits on\|off <failures> <window s> <duration s> [exemptions]`, `proftpd bans`, `proftpd permit <address>` | `mod_ban` (ProFTPD restarted, never reloaded); current bans (`ftpdctl`); lifting of a ban | 3 to 20; 60 to 86,400; 60 to 86,400 |

### 4.4 Files (`rootop/file.go`, `filecheck.go`, `vhost.go`)

| Subcommand | Role |
|---|---|
| `file write <path>` | writes the content received on standard input (2 MiB at most) after checking |
| `file check <path>` | same check, without writing anything |
| `file remove <path>` | deletes (directory: recursively) if the rule allows it |
| `file mkdir <path>` | creates a managed directory (including parents if the rule says so) |
| `file perm <path>` | sets the rule's mode and group again on an existing file, content unchanged; opened with `O_NOFOLLOW` |
| `file rename <source> <target>` | puts `<file>.new` in place (certificate, key) or renames the application firewall audit log of a site, without overwriting |
| `file proftpd-masquerade <IPv4 address>` | sets `MasqueradeAddress` in `/etc/proftpd/proftpd.conf` |

The principle of the rules is described in § 5.2.

### 4.5 Other domains

| Subcommand | Role | Root-side checks |
|---|---|---|
| `apps start <reference package> <fingerprint>` | starts the update of an application in the transient unit `w3panel-apps` (`systemd-run`), writes the identifier on the output | application known to `internal/appupgrade`, marked `Upgradable`; root reads the installed packages again, runs `apt-get -s` again, refuses an addition, a removal, an older version or a different fingerprint; no concurrent operation (`w3panel-apps`, `w3panel-php`, `w3panel-postgresql`, `w3panel-clamav`), otherwise code 3 |
| `apps run <operation>` | execution (started by `start`) | |
| `apps status`, `apps log <operation>` | last ten operations in JSON; tail of the log | state in `/var/lib/w3panel/apps` (0700) |
| `antivirus quarantine <account> <relative path>` | copies the file into `/var/lib/w3panel/quarantine/<account>/<id>/` with its metadata, then removes it from the site | site account; path under `htdocs` or `tmp`; opened by `openat2` without following links; regular file with a single link, owned by the site |
| `antivirus restore\|delete <account> <identifier>` | puts the file back in place (without overwriting, without setuid or setgid) or deletes the entry | metadata read again by root |
| `antivirus purge` | removes the entries older than 30 days, writes `<account> <identifier>` per entry | |
| `quota status\|enable\|disable\|report` | state (`key=value`), enabling (option in `/etc/fstab`, remount, quotas turned on), disabling, usage per account | `/home` partition read by root; ext4 only, never in a container |
| `quota set <account> <MiB>` | threshold of a site (0: unlimited), hard limit above | site account |
| `proc status\|hidepid\|nohidepid` | `/proc` mounted with `hidepid=invisible,gid=w3proc` (option in `/etc/fstab`, copy `/etc/fstab.w3panel-proc`) | refused if `SUDO_USER` is `wpanel`: reserved to `w3panel-setup` (`TestRunProcRootOnly`); nothing in a container |
| `shell run` | custom actions of a site, JSON request on the input (§ 6) | account and directory read again by root |
| `module <name> <op> [args…]` | root operation of a compiled module (`module.RootDispatch`) | module present in the binary and operation declared by `RootOps()`, otherwise code 2 |
| `extmodule install\|update <id> <version>`, `rollback\|start\|stop <id>`, `remove <id> [--purge]`, `logs <id> [lines]` | official external modules (`rootop/extmodule.go`): `w3panel-mod-<id>` account, code in `/usr/lib/w3panel/modules/<id>/<version>`, units taken from the fixed templates `packaging/systemd/w3panel-mod.*.in`; index, signature and package on the input | valid, non-reserved identifier; index signature checked with the compiled keys, index not older than the last accepted one (date kept by root), package checksum and size, package content (`internal/extmodule`); package without an index only if `/etc/w3panel/extmodule-allow-unsigned` is a root file; an account with the same name is refused unless it has the shape of a module account; any failed installation or update is undone ([external-modules.md](external-modules.md)) |

The panel runs `shell run` from `internal/panel/siteactions.go`, `module …` from `internal/cli/modules.go` and `internal/api/routes/modules.go`, and `extmodule …` from `internal/cli/extmodules.go`.

## 5. internal/rootop: root-side checks

### 5.1 Managed accounts and site accounts

Everything starts from `Host.load()`, which reads `/etc/passwd` and `/etc/group` directly (no NSS) into an `accounts` structure (`users`, `groups`, `byGID`). Then:

- `checkName`: name matching `^[a-z_][a-z0-9_-]{0,31}$` and absent from `reserved` (`root`, `wpanel`, `www-data`, `mysql`, `postgres`, W3Panel groups, `wpanel-rclone`…);
- `accounts.managed(name)`: the only way in to an existing account. Account present, ordinary UID and GID (≥ 1000, ≠ 65534), member of `w3panel-sites` (`SitesGroup`), member of no group in `rootGroups` (`root`, `sudo`, `admin`, `wheel`, `docker`, `lxd`, `incus-admin`, `libvirt`, `disk`, `shadow`);
- `accounts.site(name)`: managed account whose primary group has the same name and whose directory is `/home/<name>`;
- `accounts.subAccount(name)`: managed account that is not a site account (accounts from before G-240); `accounts.sftp(name)`: member of `w3panel-sftp`;
- `accounts.free(name)` and `PrivilegedName(name)`: a new account never takes the name of a system or service group (`privilegedNames`, prefixes `debian-`, `systemd-`, `_`). The panel calls `PrivilegedName` to answer "reserved name" before anything is run.

The `w3panel-sites` group is filled only by `w3panel-root account add-site` and by `w3panel-setup`; the sudoers only allows `wpanel` to change identity to its members.

| Constant | Group | Role |
|---|---|---|
| `SitesGroup` | `w3panel-sites` | managed accounts |
| `SiteOwnersGroup` | `w3panel-site-owners` | site accounts; refused by sshd as long as their login is not open |
| `SiteShellGroup`, `SiteSFTPGroup` | `w3panel-site-shell`, `w3panel-site-sftp` | login open as shell, or as SFTP only |
| `SitePasswordGroup` | `w3panel-site-password` | password allowed in SSH and SFTP |
| `FTPGroup`, `FTPPlainGroup` | `ftp-user`, `w3panel-ftp-plain` | FTP accounts from before G-240 |
| `SFTPGroup` | `w3panel-sftp` | SFTP accounts from before G-240 |
| `ProcGroup` | `w3proc` | `hidepid` exception |
| `PanelGroup` | `wpanel` | group of the vhosts and pools (0640) |

### 5.2 Managed files (`fileRules`)

`w3panel-root file` only touches paths recognized by the `fileRules` table (`rootop/file.go`), walked in order by `resolve`. Each rule builds a `target`: mode, group (the owner is always root), directory or not, parents, and two optional functions: `check` (content check; when absent, writing is refused) and `removable` (when absent, deletion is refused). The panel never provides the mode or the owner.

| Path | Mode | Content check |
|---|---|---|
| `/etc/nginx/sites-enabled/<key>.conf`, `w3panel-panel-domain.conf` | 0640 `root:wpanel` | `checkVhost` (`vhost.go`): at file level only `server`, `map`, `upstream`, `limit_req_zone`; logs to `off`, `/dev/null` or `/var/log/w3panel/nginx/<site account>/`; `include` limited to `*_params` and to the site's application firewall file; the site's certificate and key only; the site's cache zones only |
| `/etc/w3panel/php-fpm/<version>/<key>.conf` | 0640 `root:wpanel` | `checkPool`: the pool is rendered again by `phpfpm.Build` from the named account and its settings, then compared byte for byte |
| `/etc/cron.d/<account>` | 0644 | `checkSiteCron`: each line runs under the file's account, the only variable is `MAILTO=""` |
| `/etc/cron.d/wpanel-rclone` | 0644 | `checkBackupCron`: fixed line |
| `/etc/logrotate.d/<account>` | 0644 | `checkLogrotate`: package template filled in for the account |
| `/etc/nginx/ssl-certificates/<key>.key[.new]`, `.crt[.new]` | 0600, 0644 | `checkPEM`: PEM blocks of the expected type only |
| `/etc/nginx/modsecurity/settings.conf`, `sites/<key>.conf` | 0644 | `checkWAFSettings`, `checkWAFSite` |
| `/etc/nginx/basic-auth/<key>` | 0640 `root:www-data` | `checkHtpasswd` |
| `/etc/nginx/cloudflare/ips`, `realip.conf`, `geo-ranges` | 0644 | `checkRanges`: ranges of fixed form; IPv4 or IPv6 address or range in its canonical form, without a zone (`%…`) |
| `/etc/w3panel/redis/<account>.conf` | 0644 | one line `MAXMEMORY=<n>mb` |
| `/etc/w3panel/php-forbidden-extensions`, `/etc/.wpanel_custom_domain` | 0644 | list of extensions; domain name |
| `/root/.config/rclone/rclone.conf`, `known_hosts[.candidate]` | 0600 | `CheckRcloneConf` (including `key_file` limited to `/root/.config/rclone/keys`), `checkKnownHosts` |
| `/var/lib/w3panel/acme/.well-known/acme-challenge/<token>` | 0644 | challenge token |
| `/etc/ssh/w3panel-keys/<account>` | 0644 | `CheckAuthorizedKeys`; SFTP account from before or site account |
| `/etc/w3panel/app-ports/<account>` | 0644 | `checkAppPort`: `APP_PORT=<1024..65535>` |
| `/var/log/w3panel/nginx/<account>/`, `access.log`, `error.log` | 0750, 0640 `root:<account>` | a log is created empty |

Files named after a site key (`<key>`: its account, or its domain as long as it has not been migrated, `site.Site.FileKey`) can only be removed if the key is a domain or a site account (`siteKey`); orphan pools of a deleted account can also be removed (`orphanKey`). Writing goes through a temporary file in the same directory, renamed afterwards; these directories belong to root, and no account can place a link in them.

### 5.3 Structures and errors

`rootop.Host` carries all system access and is replaced in tests: `PasswdFile`, `GroupFile`, `ZoneinfoDir`, `Run`, `Capture`, `Combined`, `FSRoot` (path prefix), `Chown`, `Fchown`, `QuarantineDir`, `Now`, `Owner`, `Kill`. `rootop.Apps` does the same for `apps` (`StateDir`, `Self`, `FSRoot`, `Run`, `Now`, `Sleep`, `Wait`).

A refusal error wraps `rootop.ErrRefused` (function `refuse`) and comes with code 2: nothing was run or modified. The messages remain in French and are read back by the panel (first line of the error output, `system.Error.Stderr`).

`Host.SiteAccount(name)` exposes a site account to the modules (`module.RootHost`) and to `siteshell`, after the same checks (`module.SiteAccount{Name, UID, GID, Home}`). `Host.TreeOwners` is used by `w3panel-chown-tree` (§ 7).

### 5.4 Contract tests

`internal/rootop/contract_test.go` checks that what the panel code produces today passes the root checks: vhost templates (`TestContractVhostTemplates`), site files (`TestContractSiteFiles`), application firewall (`TestContractWAF`), Cloudflare, remote backup, SFTP, SSH closing, application gateway, cache, SSH and FTP Login Protection. A rendering change refused by root therefore fails in the test suite and not on a server. `cmd/w3panel-root/main_test.go` covers the dispatch (`TestRunRefusals`, `TestRunDomains`, `TestRunApps`) and the launchers (`TestTakeOverReplacesProcess`, `TestOutputCapture`).

## 6. internal/siteshell: site commands

Files: `internal/siteshell/siteshell.go`, `serve.go`. The package runs shell commands entered in the panel (custom actions of a site, commands after updating a Git repository) under a site account, never as root.

Chain: `internal/panel/siteactions.go` runs `w3panel-root shell run` with a JSON `siteshell.Request` on standard input:

```json
{"account": "n4wpd", "dir": "htdocs/example.com", "commands": "php artisan migrate --force", "php": "8.3", "timeoutSec": 300}
```

`siteshell.Main`:

1. `ReadRequest`: 16 KiB at most, `CheckDir` (clean relative path, 16 elements at most, neither `..` nor a disguised option), normalized commands (`NormalizeScript`: 4,096 bytes and 50 lines at most, without control characters), valid PHP version (`ValidPHP`).
2. `h.SiteAccount(req.Account)`: site account read again by root.
3. `WorkDir`: real directory (links resolved) inside the account's home directory.
4. `PHPLink`: `php` link to the site's version in `/run/w3panel-siteshell` (put first in `PATH`).
5. `Run`: `systemd-run --wait --pipe --collect` under the site UID and GID, in `user-<uid>.slice`, with `sh -e -c` and `--expand-environment=no` (systemd 254 and later: the commands reach the shell unchanged, systemd replaces neither `${VAR}` nor `$$` in them); confinement properties (`NoNewPrivileges`, `ProtectSystem=strict`, `ReadWritePaths` and `BindPaths` of the site directory only, `ProtectHome=tmpfs`, `PrivateTmp`, `PrivateDevices`, `ProtectProc=invisible`, `RestrictNamespaces`, empty `CapabilityBoundingSet=`, `IPAddressDeny` of the hosting provider's metadata service, `UMask=0027`, `RuntimeMaxSec` equal to the timeout, 10 s to 30 min).
6. The result (`siteshell.Result`, tail of the output: 8 KiB, `TailBuffer`) is output as JSON. A non-zero code from the commands is a normal answer.

`CleanOutput` removes escape sequences for display. `Spec.Argv` gives the complete `systemd-run` line (tests).

## 7. internal/chowntree and w3panel-chown-tree

`chowntree.Chown(base, rel, uid, gid)` changes the owner of `base/rel` and of all its contents without ever following a link: `base` is opened with `O_PATH|O_NOFOLLOW`, `rel` by `openat2` with `RESOLVE_BENEATH`, `RESOLVE_NO_SYMLINKS`, `RESOLVE_NO_MAGICLINKS`, `RESOLVE_NO_XDEV`, then everything is done through descriptors and `*at` calls. Files with several hard links and other file systems are skipped (`Result.Skipped`). Absolute or empty `rel`, or containing a null byte: `ErrOutside`.

`cmd/w3panel-chown-tree/main.go`:

```sh
w3panel-chown-tree <owner> <group> <directory account> <relative path>
```

Checks: three account names that are valid and not reserved; the directory account is the owner or the group; `rootop.Host.TreeOwners` requires a managed owner, a group that is that of a site account, and a `/home/<account>` directory belonging to one of the two. Codes: 2 (refusal), 3 (path absent), 1 (other error). Panel side: `system.ChownTree`.

## 8. Implementation by the package

### 8.1 Sudoers (`packaging/sudoers/w3panel`)

Installed as `/etc/sudoers.d/w3panel` (0440) by `packaging/build-deb.sh`, with a reference copy in `/usr/share/w3panel/sudoers/w3panel`. Three rules:

```text
Defaults:wpanel env_reset
wpanel ALL=(root) NOPASSWD: W3PANEL_ROOT_COMMANDS
wpanel ALL=(%w3panel-sites, !root, !wpanel) NOPASSWD: W3PANEL_USER_COMMANDS
ALL ALL=(root) NOPASSWD: /usr/bin/wpanelctlWrapper
```

`W3PANEL_ROOT_COMMANDS` and `W3PANEL_USER_COMMANDS` reproduce exactly `system.RootPrograms()` and `system.UserPrograms()` (§ 2.3). The file avoids settings unknown to sudo-rs (Ubuntu 25.10 and later), which would refuse the whole file.

`packaging/w3panel-setup` checks the file at every installation and update: `visudo -cf`; if it is absent or refused, the reference copy replaces it (the old one is kept in `/var/lib/w3panel/sudoers-w3panel.refuse`); if the reference is also refused, the installation stops. A file modified on the server and kept by dpkg triggers a warning if it does not allow `w3panel-root` or if it still allows a generic program as root.

### 8.2 Programs in `/usr/lib/w3panel/libexec/`

| Program | Source | Subcommands | Notable checks |
|---|---|---|---|
| `w3panel-root` | `cmd/w3panel-root` | § 4 | § 5 |
| `w3panel-chown-tree` | `cmd/w3panel-chown-tree` | § 7 | § 7 |
| `w3panel-db-export`, `w3panel-db-import` | `packaging/libexec/` (bash) | `<database> <file> <user> <gz\|plain>`, then `strict` (import only, optional) | SQL credentials on standard input; file read or written under the site account (`runuser`); import through `mariadb --sandbox` with a temporary account |
| `w3panel-pg-export`, `w3panel-pg-import` | `packaging/libexec/` | same arguments | connection on standard input, password through `PGPASSWORD` only |
| `w3panel-rclone` | `packaging/libexec/` | `obscure`, `test`, `ls`, `purge`, `site`, `system`, `catalog`, `fetch`, `download`, `delete`, `hostkey` | archives limited to the targeted site; `age` key on standard input |
| `w3panel-journal` | `packaging/libexec/` | `<unit> <lines>` | units `w3panel`, `w3panel-api`, `w3paneld`, `w3panel-adminer`, `nginx`, `mariadb`, `postgresql`, `redis-server`, `proftpd`, `phpX.Y-fpm`; 1 to 1,000 lines |
| `w3panel-logread` | `cmd/w3panel-logread` | `query`, `count`, `export`, `since`, `follow`; request as JSON on standard input | never receives a path; root: journald, system files and nginx errors of the sites; site account: its own nginx and PHP errors; files opened without following links ([logs.md](logs.md)) |
| `w3panel-zfs` | `packaging/libexec/` | `list`, `create <name>`, `destroy <name>` | dataset read by the script (`findmnt` on `/home`); names `w3panel-…` only |
| `w3panel-php` | `packaging/libexec/` | `status`, `start\|run install\|remove X.Y`, `start\|run ext-install\|ext-remove X.Y <name>`, `extensions`, `default-pool` | versions 5.6 to 8.5; transient unit `w3panel-php`; apt simulation before an extension |
| `w3panel-postgresql` | `packaging/libexec/` | `status`, `start\|run install\|client`, `hba` | no variable argument |
| `w3panel-nginx-modules` | `packaging/libexec/` | `sync`, `disable`, `status`, `audit <domain>` | nginx lock; rules removed if `nginx -t` rejects them |
| `w3panel-clamav` | `packaging/libexec/` | `status`, `info`, `start install <mode>`, `start remove`, `mode`, `daemon`, `lmd`, `config` | modes and actions in a closed list; code 3 if an operation is running |
| `w3panel-php-fpm` | `packaging/libexec/` | `<version>-<key>`, `check <version>-<key>` | **not** in the sudoers: program of the template unit `w3panel-php-fpm@.service`; the site-specific units (`w3panel-root unit write`) start `php-fpm` directly |
| `w3panel-restore-files`, `w3panel-acmedns` | `cmd/` | | see [backups.md](backups.md) and [certificates.md](certificates.md) |


### 8.3 wpanelctl

`/usr/bin/wpanelctl` (`packaging/bin/wpanelctl`) runs `sudo -n /usr/bin/wpanelctlWrapper "$@"`. The wrapper (`packaging/bin/wpanelctlWrapper`), as root, reads the caller's directory (`pwd -P`), moves to `/` and runs `runuser -u wpanel -- /usr/bin/env WPANELCTL_PWD=<directory> /usr/lib/w3panel/wpanelctl "$@"`. The CLI (`app.RunCtl`) reads the caller from `SUDO_USER` and deduces its allowed commands from it. Everything that requires root then goes through `sudo` and `w3panel-root`, as for the panel. Roles, profiles and open findings (W1 to W6): [docs/en/api/cli.md](../api/cli.md); commands: [cli.md](../api/cli.md).

## 9. Adding a root operation

Steps followed by the existing code:

1. In `internal/rootop`, add the method (or the case in the `switch` of the domain's method): exact number of arguments, `cleanArgs`, values in a closed list or bounded, accounts checked by `managed` or `site`, program designated by a `prog…` constant with an absolute path, return `CodeRefused` with `refuse(…)` on any refusal.
2. For a new domain, add the `case` in `run` (`cmd/w3panel-root/main.go`) and choose the launcher (`fork` if a check must be waited for in order to undo).
3. In `internal/system/commands.go`, add the builder that checks the arguments early and calls `rootCmd`, `accountCmd` or `rootFileCmd`.
4. A new file written as root: a rule in `fileRules` with its `check`, and a case in `contract_test.go` that runs the panel's real rendering through it.
5. A new root program: add it to `RootPrograms()` **and** to `W3PANEL_ROOT_COMMANDS` in the sudoers (otherwise `TestSudoersMatchesAllowlist` fails), then to `packaging/build-deb.sh`.
6. Write the refusal tests (unmanaged account, argument outside the list) in `internal/rootop/*_test.go` and `cmd/w3panel-root/main_test.go`.

## 10. Limits and points of attention

- What `w3panel-root` and the `libexec` programs accept remains within reach of a compromised `wpanel` account (writing a checked vhost, restarting a service from the list, opening a port), and `bash` under the identity of a site account gives it that account: L243 and L245 of [limits-and-findings.md](../development/limits-and-findings.md).
- The comment at the top of `cmd/w3panel-root/main.go` still cites `account add-ssh`, `add-ftp`, `add-sftp` (refused) and `sshd config yes|no` (the code expects `sshd config` without an argument), and does not cite `unit`, `cache`, `nginx limits`, `service limits`, `module` or most of the `account site-*` operations. The list in § 4 follows the code.
- The comment of `internal/rootop/cache.go` describes the `cache zones` input with three fields; `parseCacheZones` requires four (`<key> <domain|-> <size MiB> <token>`), like `system.CacheZones` and `rootop.CacheZoneLine`.
- `docs/en/architecture/overview.md` says that the creation of SSH, SFTP and FTP accounts from before G-240 is "still known" to `w3panel-root`; the code refuses it (`TestAccountLegacyAddRemoved`).
