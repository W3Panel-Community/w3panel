# Backups, restore and snapshots

**English** · [Français](../../fr/modules/doc_sauvegardes.md)

This document describes the backup mechanisms for **sites**: local database dumps, on-demand export and import
of a database, remote backup through rclone (site archives and system archive), catalog and restore of a site,
machine snapshots at the hosting provider and ZFS snapshots. Copies of the panel's internal SQLite database
(`w3panel db backup`, `w3panel db snapshot`) are described in
[data-model.md](../data/data-model.md); the complete rebuild of a server
(`w3panel-rebuild`, `internal/hostrebuild`) in [sites.md](sites.md) and
[installation.md](../installation/installation.md).

## Contents

- [Overview](#overview)
- [internal/backup: local dumps, export and import](#internalbackup-local-dumps-export-and-import)
- [internal/remotebackup: remote backup](#internalremotebackup-remote-backup)
- [Restoring a site](#restoring-a-site)
- [The w3panel-rclone script](#the-w3panel-rclone-script)
- [internal/restorefiles and w3panel-restore-files](#internalrestorefiles-and-w3panel-restore-files)
- [internal/backupexcludes](#internalbackupexcludes)
- [internal/cloud: machine snapshots and ZFS](#internalcloud-machine-snapshots-and-zfs)
- [Entry points](#entry-points)
- [Settings](#settings)
- [Notifications, freshness and audit](#notifications-freshness-and-audit)
- [Known limitations](#known-limitations)

## Overview

| Mechanism | Package / program | Trigger | Destination |
|---|---|---|---|
| Local dumps of all site databases | `backup.Databases.Backup` | cron 03:15 (`wpanelctl db:backup --retentionPeriod=7`), and before each remote backup | `/home/<account>/backups/databases/<database>/<YYYY-MM-DD>/` |
| Dump of a database before a write by the MCP module | `backup.Databases.BackupDatabase` | MCP module ([docs/en/modules/optional-modules.md](optional-modules.md)) | same folder, name suffixed with `_mcp` |
| On-demand export / import of a database | `backup.Dumps` | `wpanelctl db:export`, `db:import`, API `POST /databases/{database}/exports|imports` | file under `/home/<account>/` |
| Remote backup of all sites | `remotebackup.Service.Run` | `/etc/cron.d/wpanel-rclone` (`wpanelctl remote-backup:create`), "Create Backup" button, API `POST /host/backups` | rclone storage `remote:` |
| System archive (secret, configuration, panel databases) | `remotebackup` (`backupSystem`) | at the start of each remote pass, if an age public key is set | same storage, `system/` folder |
| Backup of a single site | `remotebackup.Service.BackupSite` | API `POST /sites/{site}/backups` | same storage, without rotation |
| Restore of an existing site | `remotebackup` + `restorefiles` | page `/admin/remote-backup/restore`, API `POST /sites/{site}/restores`, `wpanelctl host:rebuild` | site folder and its databases |
| Machine snapshots (Hetzner, Vultr, DigitalOcean, AWS, GCE) | `cloud` | pages `/admin/<provider>/…`, cron `<provider>:snapshot:create`, API `/host/snapshots` | at the hosting provider |
| ZFS snapshots of the `/home` dataset | `cloud.ZFS` + `w3panel-zfs` | pages `/admin/zfs/…`, cron `zfs:snapshot:create`, API `/host/snapshots` | local ZFS pool |

Common principle: no backup command receives a free-form path or option. Everything that runs as
root goes through a fixed script in `/usr/lib/w3panel/libexec/` allowed by `/etc/sudoers.d/w3panel`
(`w3panel-db-export`, `w3panel-db-import`, `w3panel-pg-export`, `w3panel-pg-import`,
`w3panel-rclone`, `w3panel-zfs`); site files are read or written under the identity of the site
account. Commands are built by `internal/system/commands.go` (`system.DBExport`, `system.RcloneSite`,
`system.ZFS`…), which checks each argument before the call; see [root-system.md](root-system.md).

Flow of a remote backup pass (`remotebackup.Service.run`):

```text
wpanelctl remote-backup:create (cron) or "Create Backup" button
  └─ lock remote-backup.lock (exclusive flock, no waiting; otherwise ErrBusy)
      ├─ remote_backup_* settings (config table); missing: stop; schedule disabled: stop for the cron
      ├─ server time (config key timezone) → folder <YYYY-MM-DD>/<HH.MM>
      ├─ system archive: w3panel-rclone system (age key required, otherwise notification)
      ├─ local dumps of all databases (backup.Databases.BackupAll)
      ├─ for each non-excluded site: w3panel-rclone site → <date>/<time>/home/<account>/backup.tar[.age]
      └─ rotation (w3panel-rclone ls + purge) only if no failure occurred in the pass and the schedule is enabled
```

"Create Backup" runs the pass even if "Enable Remote Backup" is unticked: the box controls the schedule, not the button. In that case there is no rotation: a backup made by hand deletes no archive. The cron command and `POST /host/backups` do nothing when the box is unticked.

## internal/backup: local dumps, export and import

Files: `internal/backup/databases.go`, `internal/backup/dump.go`. Dependencies: `internal/databases`
(SQL server of a database, `databases.ConnInput`, temporary import account), `internal/sqlserver` (engine
family), `internal/system` (commands), `internal/store`.

### Local dumps (`backup.Databases`)

Type `Databases{DB, Databases, Run, Now, Log}`. The list of databases comes from the query
`SELECT d.name, s.user, COALESCE(d.database_server_id, 0) FROM "database" d JOIN site s …` (type `SiteDatabase`).

For each database, `dumpTo`:

1. reads the database's server (`databases.Service.ServerByID`); database without a server: error "aucun serveur SQL
   rattaché" (no SQL server attached);
2. creates the folder `/home/<account>/backups/databases/<database>/<YYYY-MM-DD>` (UTC date, mode 750) under the
   site account (`system.Mkdir`);
3. runs `system.DBExport` (MariaDB/MySQL) or `system.PGExport` (PostgreSQL) into
   `<database>_<Unix timestamp>.sql.gz`; for the MCP module, timestamp in milliseconds and `_mcp` suffix;
4. resets the permissions of the `backups/databases` folder (folders 750, files 640, `system.ChmodTree`);
5. deletes the subfolders (database and day levels) whose modification date exceeds the retention
   (`system.PruneOlderThan`: `find -mindepth 1 -maxdepth 2 -type d -mtime +N … rm -rf`), under the site account.

| Method | Use | Errors |
|---|---|---|
| `Backup(ctx, ignored, retention)` | `db:backup`: all databases except `ignored` | a failed database is recorded in `Result.Failed` and does not stop the following ones; only an error reading the list is returned |
| `BackupAll(ctx)` | before a remote pass (`Service.DBBackup`) | a single error listing the failed databases |
| `BackupSite(ctx, user)` | before the backup of a single site (`Service.SiteDBBackup`) | same, limited to the account |
| `BackupDatabase(ctx, d)` | MCP module, before modification or deletion (`internal/panel/modulesite.go`) | returns the file written |
| `backupBefore(ctx, d, suffix)` | shared by `BackupDatabase` (suffix `_mcp`) and by the import from the databases page (suffix `_import`) | returns the file written |

Constant: `backup.DefaultRetentionDays = 7` (also used for keeping the vhost copies of the MCP
module, `vhostBackupDays`).

### On-demand export and import (`backup.Dumps`)

Type `Dumps{DB, Databases, Run}`, used by `wpanelctl db:export|db:import` (`internal/cli/maintenance.go`,
`dbDump`), by the API (`internal/api/routes/databases.go`) and by restore (`ImportDump`, `ExportDump` of
`remotebackup.Service`, wired in `services.RemoteBackup`).

- `Resolve(ctx, caller, name)`: finds the database and its site account; the caller (`SUDO_USER` for the CLI) must
  be `root`, the site account, or an SSH account of this site created before G-240 (table `ssh_user`). Otherwise
  `ErrDenied` (the CLI then exits with code 1 without a message). Unknown database: `ErrDatabaseNotFound`.
- `AbsFile(file, cwd)`: a relative path starts from the caller's folder (`WPANELCTL_PWD`, see
  [docs/en/api/cli.md](../api/cli.md)).
- `Export(ctx, t, file)`: the file must be under `/home/<account>/`; compressed if the name ends with `.gz`
  (`system.dumpMode`).
- `Import(ctx, t, file)`: read check under the site account (`system.Readable`, otherwise
  `ErrFileNotFound`), temporary SQL account limited to the database (`databases.Service.ImportAccount`, deleted at
  the end), then `system.DBImport` or `system.PGImport`. Exit code 3 from the scripts (skipped statements):
  `ErrPartialImport` with the beginning of the SQL client's messages.

### Dumps from the databases page (`page.go`)

`Dumps.Download` and `Dumps.Upload` serve the two icons of the "Dump" column of the databases page (G-464; routes in
[sql-databases.md](sql-databases.md)). Both work in `/home/<account>/tmp/w3panel-dump-<hexadecimal>` (mode 700), under the
site account, and remove this folder at the end. Nothing is kept in memory: everything is streamed.

`Upload(ctx, siteID, t, format, body, received)`:

1. receives the file (`.sql`, `.gz`, or `.zip` containing a single `.sql`), decompresses it (20 GiB of SQL at most, `MaxDumpSQL`),
   removes the `DEFINER` clauses (MySQL, MariaDB) and analyzes it with `sqldump.Scan`;
2. refuses a dump that creates neither a table nor a view (`ErrDumpEmpty`) or that contains a forbidden statement
   (`sqldump.ForbiddenError`);
3. takes the lock of the site, reads the content of the database and refuses the **whole** dump if a single named object already
   exists (`ErrDumpExists`);
4. backs up the database, unless it is empty (`ErrDumpBackup`: nothing is imported);
5. imports with the SQL user of the site, in strict mode. This user, and not a temporary account: MariaDB ties views and triggers to
   the account that creates them, and they stop working if it is deleted. A temporary account is only used if the database has no
   usable user;
6. on failure, drops what the import created (`databases.Service.DropAdded`) and returns `ErrDumpFailed`, with the path of the backup
   and the possible error of this removal.

`wpanelctl db:import` and the API keep the previous behavior: no table is checked and a failed statement does not stop the import.

### Export and import scripts

The details of the scripts belong to [sql-databases.md](sql-databases.md); what matters for backups:

| Script | Role | Key points |
|---|---|---|
| `w3panel-db-export <database> <file> <account> <gz\|plain>` | `mysqldump --force --opt --single-transaction --quick` | `[client]` options on standard input (4 exact keys: host, port, user, password), optional CA certificate; file written as `<file>.part` under the site account then renamed only if the whole chain succeeded; a broken view (error 1356) keeps the file but exits with an error |
| `w3panel-pg-export` | `pg_dump --no-owner --no-privileges --clean --if-exists --format=plain` | same `.part` writing; the dump reloads into the existing database |
| `w3panel-db-import` | `mariadb --sandbox --force` under the site account | code 3 if an `ERROR` line is output; 5th argument `strict` (databases page): without `--force`, stops at the first error, and `--default-character-set=utf8mb4` |
| `w3panel-pg-import` | `psql -v ON_ERROR_STOP=0` under the site account | code 3 if an `ERROR:` line is output; 5th argument `strict`: `ON_ERROR_STOP=1 --single-transaction` |

Timeout for dumps and imports: `system.DumpTimeout` (2 h).

## internal/remotebackup: remote backup

Files: `remotebackup.go` (settings, validation, rclone configuration, cron), `run.go` (backup pass,
rotation), `siteapi.go` (operations on a site for the API), `restore.go` (catalog, restore),
`hostkey.go` (SFTP server keys), `obscure.go` (reading a password obscured by rclone).

Central type: `remotebackup.Service`, built only once by `services.RemoteBackup`
(`internal/services/services.go`) and shared by the panel, the CLI and the API:

| Field | Value in production |
|---|---|
| `DB`, `System`, `Now`, `Log` | panel database, `system.Runner` executor, clock, logger |
| `DBBackup`, `SiteDBBackup` | `backup.Databases.BackupAll`, `backup.Databases.BackupSite` |
| `LockFile` | `remote-backup.lock` next to the panel database (by default `/opt/w3panel/htdocs/app/data/remote-backup.lock`) |
| `ImportDump`, `ExportDump` | `backup.Dumps.Import`, `backup.Dumps.Export` |
| `Cipher` | secret encryption (`secret.Cipher` of the SQL passwords); `nil` if the application secret is unreadable |
| `Spawn` | panel: `lifecycle.Tasks.Go` (tracked task, canceled then waited for on shutdown, `internal/app/app.go`); elsewhere: plain goroutine |
| `AgePath` | empty: `/usr/bin/age` (`AgeProgram`) |

### Providers

`remotebackup.Providers`: `amazon-s3`, `wasabi`, `digital-ocean-spaces`, `dropbox`, `google-drive`, `sftp`,
`custom-rclone`. `RenderConfig` writes a single `[remote]` section in `/root/.config/rclone/rclone.conf`
(0600, root):

| Provider | rclone keys written | Check when saving |
|---|---|---|
| Amazon S3 | `type = s3`, `provider = AWS`, `env_auth`, `acl = bucket-owner-full-control`, `storage_class`, `region`, `access_key_id`, `secret_access_key` | reading the bucket |
| Wasabi | `provider = Wasabi`, `endpoint = s3.<region>.wasabisys.com`, `acl = private` | reading the bucket |
| DigitalOcean Spaces | `provider = DigitalOcean`, `endpoint` as entered | reading the space |
| Google Drive | `type = drive`, `scope = drive`, `service_account_credentials` (service account JSON on one line); the account entered is passed to `--drive-impersonate` | reading the root |
| SFTP | `type = sftp`, `shell_type = unix`, `disable_hashcheck`, `host`, `user`, `pass` (obscured by `rclone obscure`) or `key_file`, `port`, `known_hosts_file` | reading the root |
| Custom Rclone Config | nothing: `rclone.conf` is written by hand by the administrator | `w3panel-rclone ls` on the existing configuration |
| Dropbox | nothing | refused at creation (`ErrDropboxRelay`): it would require an OAuth authorization relay, which is missing (L102) |

After the read, `w3panel-rclone test` writes then erases a test file `.w3panel-write-test` in the
storage folder; a write refusal (code `system.RcloneTestWriteRefused` = 3) gives the message
`MsgStorageNotWritable` on the `storageDirectory` field (SFTP case of L184).

SFTP:

- the server's public key is mandatory: the form button calls `POST /admin/remote-backup/host-key`
  → `Service.FetchHostKeys` → `w3panel-rclone hostkey` (`ssh-keyscan -t ed25519,ecdsa,rsa`). The keys
  validated by `ParseHostKeys` are pinned in `/root/.config/rclone/known_hosts` (`KnownHostsContent`,
  `[host]:port` form for ports other than 22); a candidate copy `known_hosts.candidate` is used during the test;
- key authentication: the file must be directly in `/root/.config/rclone/keys/`
  (`ValidKeyFile`, same rule as `w3panel-root`). `wpanelctl remote-backup:key-file --path=…` changes this
  path without going through the form again.

### Saving the settings (`Service.Save`)

1. common checks (`validateCommon`): frequency (`Frequencies`: `daily`, `3`, `6`, `12`), hour 0–23,
   retention (`RetentionPeriods`: 3, 7, 14, 21, 30 days or `0`), storage folder not empty and without
   control characters (`system.RclonePath`), age public key (`system.AgeRecipientRe`, `age` program
   present), exclusions (`validateExcludes`: each line is `/home/<a site account>` or a path below it,
   without `..`);
2. provider checks (`validateProvider`); when editing, a secret left empty keeps the stored
   value;
3. check against the storage (`checkRemote`);
4. writing `rclone.conf` and `known_hosts` (`writeConfigFiles`), then `/etc/cron.d/wpanel-rclone`
   (`writeSchedule`, `RenderCron`), as root through `system.WriteFile`;
5. saving: all `remote_backup_*` keys are deleted then rewritten in a transaction
   (`store`). The four secrets (`secret_access_key`, `service_account`, `password`, `refresh_token`) are
   encrypted with the `enc:` prefix; a plaintext value found on read (`Load`) is re-encrypted immediately
   (already done by `w3panel db encrypt-secrets` at the update).

Rendering of violations: `Violations` (messages per field, `""` for a global error); nothing is written as long
as any remain.

Cron job written by `RenderCron` (example for `daily` at 2 a.m.):

```sh
MAILTO=""
0 2 * * * wpanel /usr/bin/nice -n 10 /usr/bin/ionice -c2 -n7 /usr/bin/wpanelctl remote-backup:create --delay=true 2>&1 | /usr/bin/systemd-cat -t w3panel-cron
```

For a frequency of N hours: `0 */N * * *`. `w3panel-root` accepts only this exact form
(`rootop.backupCronRe`, `internal/rootop/filecheck.go`) and, for `rclone.conf`, only the keys listed in
`rootop.rcloneKeys`. `--delay` is accepted and has no effect (L107).

`Service.Delete` (delete button) removes the cron job, `known_hosts`, its candidate copy, the old
file `/opt/w3panel/.config/rclone/credentials`, `rclone.conf` (except "Custom Rclone Config") and the
`remote_backup_*` keys.

### Backup pass (`Service.Run`, `Service.Start`)

- `Run` (CLI) and `Start` (panel button, background task with a `RunTimeout` of 24 h) take the
  same non-blocking `flock` lock; if taken: `ErrBusy`. `remote-backup:create` then notifies "Remote Backup
  skipped" (warning).
- Site archive (`backupSite` → `system.RcloneSite` → `w3panel-rclone site`): destination
  `Destination(st, when, account)` = `<bucket>/<folder>/<YYYY-MM-DD>/<HH.MM>/home/<account>/` (without a leading `/`
  for Dropbox). Before the upload, `siteSettingsJSON` builds `site-settings.json` (type, domain, root,
  account, PHP, Node.js, Python or proxy settings, including the document of a configured reverse proxy, and application firewall settings if any); it is sent with
  the site's vhost template (`site-vhost`) on the script's standard input, never in the customer's folder.
  These two files are never applied on restore.
- Rotation (`clean`): only if the pass had **no** failure (system archive, dumps, sites). It lists
  the storage folders (`w3panel-rclone ls`), keeps only `YYYY-MM-DD` names and purges those dated
  no later than "today − N days" at midnight UTC. Retention `0` or empty folder: nothing deleted.
- Each failure creates a critical notification (`notifyFailure`); `Run` returns an error summarizing the number
  of failures. Success: `taskstate.Succeeded(…, taskstate.RemoteBackup)`.
- Dry-run mode (`[system] dry_run = true` in `config.toml`): rclone outputs nothing, rotation and the
  catalog see an empty list.

### System archive

`backupSystem` sends the archive only if `remote_backup_age_recipient` is set; otherwise notification
"Remote Backup: system backup not made" (warning), without counting a failure. `w3panel-rclone system`
sends `<date>/<time>/system/w3panel-system.tar.age` containing `etc/w3panel`,
`etc/nginx/ssl-certificates`, `var/lib/w3panel-acmedns` (if they exist), `databases/` (consistent copy of the
panel and API databases through `w3panel db snapshot`, under the `wpanel` account) and
`var/lib/w3panel/php-packages.list`. Its use is described in
[installation.md](../installation/installation.md).

### Operations on a single site (API)

`siteapi.go`, used by `internal/api/routes/backups.go` (route details in
[docs/en/api/rest-api.md](../api/rest-api.md)):

| Method | Behavior |
|---|---|
| `BackupSite(ctx, domain)` | site dumps then archive, same lock, **without rotation**; announced steps `databases`, `upload` (`WithSteps`); errors `ErrNotConfigured`, `ErrDisabled`, `ErrDropboxRelay`, `ErrSiteNotFound`, `ErrSiteExcluded`, `ErrBusy` |
| `SiteArchives(ctx, domain)` | archives of the site account, taken from the catalog |
| `FindArchive(ctx, domain, date, hour)` | archive of a backup; `ErrArchiveNotFound` otherwise |
| `Download(ctx, si, a, w)` | `w3panel-rclone download`: archive as stored (encrypted if it is), without a lock |
| `DeleteArchives(ctx, domain, date, hour)` | `w3panel-rclone delete` of both forms (`backup.tar`, `backup.tar.age`) under the shared lock (`ErrRestoreBusy` if it is taken) |

### Catalog (`Service.Catalogue`)

`w3panel-rclone catalog` lists recursively (5 levels) the `backup.tar` and `backup.tar.age` files of the
storage folder. Each path must match `archivePathRe`
(`<YYYY-MM-DD>/<HH.MM>/home/<account>/backup.tar[.age]`); the result is a list of `BackupSet{Date, Time,
Archives}` from most recent to oldest, each `Archive` carrying the account, the current domain of the account
(empty if the site no longer exists), `Encrypted`, `Size` and `Path`. Timeout: `system.RcloneCatalogTimeout` (5 min).

## Restoring a site

Code: `internal/remotebackup/restore.go`, `internal/restorefiles`, `cmd/w3panel-restore-files`. Decisions:
G-067 (restore), G-374 (safety copy and rollback).

### Start

`StartRestore(ctx, req, onEnd)` (panel, background task) and `Restore(ctx, req)` (API and `host:rebuild`,
synchronous) go through `prepareRestore`:

1. settings present (`ErrNotConfigured`), archive found in the reread catalog;
2. no unresolved restore for this account (config key `remote_restore_leftovers`, otherwise
   `ErrRestorePending`);
3. encrypted archive: age private key extracted from the pasted text (`ParseIdentity`, pattern
   `AGE-SECRET-KEY-1…`; `ErrIdentityRequired`, `ErrIdentityInvalid`). The pasted text is wiped from memory
   (`zero`);
4. remote backup lock (`ErrRestoreBusy`), then site lock (`sitelock.Lock`, waiting) held
   until the end;
5. initial state saved in the config key `remote_restore_job` (type `RestoreJob`).

The panel additionally requires the administrator to retype the domain (`confirmDomain`, `MsgRestoreConfirm`).

### Steps (`runRestore`)

| Step (`RestoreJob.Step`) | Action | Failure |
|---|---|---|
| `download` | `w3panel-rclone fetch`: `rclone cat`, `age -d` if encrypted (key through a pipe), extraction under the site account by `w3panel-restore-files extract` into `~/.w3panel-restore/files`; the JSON report (`restorefiles.Report`) gives the dumps, the vhost and the archived settings | ends in failure, site intact |
| `safety-copy` | each current database that has a dump in the archive is copied to `~/.w3panel-restore/pre-db/<database>.sql.gz` by `ExportDump`; then the restore is recorded in `remote_restore_leftovers` | ends in failure, "nothing was changed" |
| `files` | `w3panel-restore-files swap <account> [exclusions]` replaces the top-level entries of the folder; paths excluded from the backup are put back from the old tree; then `webaccess.Service.Reapply` restores nginx access | rollback |
| `databases` | each current database of the site is reloaded from its most recent dump (`LatestDumps`: folder date then timestamp in the name) by `ImportDump`; a database without a dump is not touched; a dump of a vanished database is reported | rollback |
| `cleanup` | `~/.w3panel-restore` deleted under the site account (1 h timeout) | — |

Automatic rollback (`rollback` step): `w3panel-restore-files rollback` puts the files back, then the
databases already reloaded are reloaded from their `pre-db` copy. If it fails, or if the process is killed,
the restore stays "unresolved": `~/.w3panel-restore/previous` and `pre-db` are kept, the next restore
of the site is refused, and the administrator chooses:

```sh
wpanelctl site:restore:rollback --domainName=www.example.com   # puts the site back as it was before the restore
wpanelctl site:restore:discard --domainName=www.example.com    # keeps the site as it is, discards the old state
```

(`Service.RollbackLeftover`, `Service.DiscardLeftover`; `ErrNoLeftover` if there is nothing to resolve.)

End: `RestoreJob.Status` is `success` or `failed`; notification "Restore completed: <domain>"
(information) or "Restore failed: <domain>" (critical). `RestoreStatus` returns `interrupted` for a
`running` state when no process holds the lock any more (`lockHeldElsewhere`). The page
`GET /admin/remote-backup/restore/status` serves this state as JSON for the page's progress tracking.

## The w3panel-rclone script

`packaging/libexec/w3panel-rclone`, installed in `/usr/lib/w3panel/libexec/` (root, 0755). It is the panel's only
access to rclone. It forces `HOME=/nonexistent` and removes the AWS and XDG variables (no root
configuration read), always passes `--config /root/.config/rclone/rclone.conf` and targets only the
`remote:` remote. Common checks: path without `..` or control characters (`check_path`), Google account
in address format (`impersonate`), existing site account, UID ≥ 1000 and member of `w3panel-sites`
(`check_user`).

| Operation | Called by | Effect |
|---|---|---|
| `obscure` | `system.RcloneObscure` | `rclone obscure -` (SFTP password on standard input) |
| `test <path> <account\|-> [<folder>]` | `system.RcloneTest` | candidate configuration on standard input, checked by `w3panel-root file check`, read then test write (code 3 if the write is refused) |
| `ls <path> <account\|->` | `system.RcloneList` | `lsjson --dirs-only` (rotation) |
| `purge <path> <account\|->` | `system.RclonePurge` | `rclone purge`, refused with fewer than two path components |
| `site <account> <domain> <destination> <account\|-> <age key\|-> [exclusion…]` | `system.RcloneSite` | `tar` of the site folder and its vhost, encrypted by `age -r` if a key is given, sent by `rclone rcat`; no archive on disk |
| `system <destination> <account\|-> <age key>` | `system.RcloneSystem` | system archive, age key required |
| `catalog <path> <account\|->` | `system.RcloneCatalog` | `lsjson -R --files-only --max-depth 5` of the archives |
| `fetch <account> <source> <account\|-> <plain\|age>` | `system.RcloneFetch` | read, decryption, extraction under the site account |
| `download <account> <archive> <account\|->` | `system.RcloneDownload` | archive on standard output, as is |
| `delete <account> <archive> <account\|->` | `system.RcloneDelete` | `deletefile` then `rmdirs` of the empty folders under the date |
| `hostkey <host> <port>` | `system.RcloneHostKey` | `ssh-keyscan -T 10` |

Contents of a site archive (`site`):

- `home/<account>/…`, except `.ssh`, `tmp`, `logs`, `.w3panel-restore`, the configured exclusions and the customer's
  `site-settings.json` and `site-vhost` files;
- for each database in `backups/databases/`, only the most recent day that contains a dump;
- `home/<account>/site-settings.json` and `home/<account>/site-vhost` (received on standard input:
  `<size of site-settings.json>\n<site-settings.json><site-vhost>`, 1 MiB at most each);
- `etc/nginx/sites-enabled/<domain>.conf` or `<account>.conf` if it exists.

Codes: `tar` 1 (file changed while being read) is accepted; any other failure of `tar`, `age` or `rclone`
deletes the incomplete archive from the storage (`deletefile`) and exits with code 1. Timeouts (Go side):
`system.RcloneLongTimeout` (6 h) for `site`, `system`, `purge`, `fetch`; `RcloneListTimeout` (60 s) for
`test` and `ls`; `RcloneDownloadTimeout` (6 h).

## internal/restorefiles and w3panel-restore-files

`cmd/w3panel-restore-files/main.go` is installed in `/usr/lib/w3panel/libexec/w3panel-restore-files`
and **never runs as root**: `checkIdentity` requires the current user to be the named account and
owner of `/home/<account>`; reserved accounts refused (`root`, `wpanel`, `www-data`…). Codes: 2
(arguments or identity refused), 1 (failure), 0 (JSON report on standard output).

```sh
w3panel-restore-files extract <account>              # tar archive on standard input (run by w3panel-rclone fetch, runuser)
w3panel-restore-files swap <account> [exclusion...]  # run by the panel (sudo -u <account>)
w3panel-restore-files rollback <account>             # run by the panel (sudo -u <account>)
```

The `staging-*` subcommands of the same program copy the files of a staging site: [staging.md](staging.md).

| Function | Role |
|---|---|
| `restorefiles.Extract(r, home, user)` | extracts the `home/<user>/…` members into `~/.w3panel-restore/files` (recreated empty). Refuses the whole archive (`ErrUnsafe`) for an absolute path, `..`, a member under a link or an outgoing hard link; does not create symbolic links pointing outside the folder nor special files (`Refused`); ignores members outside the site (`Ignored`); reads `site-settings.json` and `site-vhost` without extracting them; strips setuid, setgid and sticky. `ErrTruncated` without an end marker, `ErrEmpty` without any site file. Lists limited to 200 names (`Omitted`) |
| `restorefiles.Swap(home, excludes...)` | moves each current top-level entry aside into `previous`, puts the extracted entry in place; journal `swap.json` written before each rename; `Protected` entries never replaced (`.ssh`, `logs`, `tmp`, `backups`, `.varnish-cache`, `.wpanel-cache`, `.w3panel-restore`); `ErrPending` if a `previous` already exists |
| `restorefiles.Rollback(home)` | undoes `Swap` according to the journal; can be replayed after an interruption |
| `restorefiles.StagingDir(home)` | `<home>/.w3panel-restore` |

JSON structures: `Report`, `SwapReport` (`replaced`, `kept`, `excluded`), `RollbackReport` (`put_back`,
`removed`).

## internal/backupexcludes

A separate package to break a circular dependency (`siteops` cannot import `remotebackup`).

- `backupexcludes.Key` = `remote_backup_excludes` (key of the config table, JSON array).
- `Encode(excludes)`: JSON encoding of the exclusions (empty if none).
- `ForgetSite(ctx, tx, user)`: called by `siteops.DeleteSite` in the site deletion transaction;
  removes `/home/<account>` and any path below it. Without this, the next save of the settings would be
  refused (an exclusion that no longer targets a site) and a site recreated under the same account would never be
  backed up. The migration `internal/store/sql/0021_remote_backup_orphan_excludes.sql` cleaned up the existing
  orphan exclusions.

## internal/cloud: machine snapshots and ZFS

Files: `cloud.go` (service, `API` client, settings), `specs.go` (shipped providers), `hetzner.go`,
`vultr.go`, `digitalocean.go`, `aws.go` + `sigv4.go`, `gce.go`, `zfs.go`.

### Interface and provider description

```go
type Provider interface {
	Check(ctx context.Context) error
	DefaultName(ctx context.Context) (string, error)
	Snapshots(ctx context.Context) ([]Snapshot, error)
	Create(ctx context.Context, name string, automatic bool) (string, error)
	Delete(ctx context.Context, id string) (*Snapshot, error)
	Clean(ctx context.Context, before time.Time) error
}
```

`cloud.Spec` describes each provider (config keys, interface wording, CLI command, factory
`New` or `NewLocal`); `cloud.Specs(now)` returns the shipped list, `cloud.SpecFor` picks one. The panel
registers the same routes for each of them (`internal/panel/cloud.go`).

| `Cloud` | Scheduled command | Credentials (config key) | Scheduled task keys | What is captured |
|---|---|---|---|---|
| `hetzner` | `hetzner:snapshot:create` | `hetzner_api_token` | `hetzner_automatic_snapshots`, `hetzner_snapshots_frequency`, `hetzner_snapshots_retention_period` | `snapshot` image of the server (`servers/{id}/actions/create_image`) |
| `vultr` | `vultr:snapshot:create` | `vultr_api_key` | `vultr_automatic_snapshots`, `vultr_snapshots_frequency`, `vultr_snapshots_retention_period` | snapshot of the instance (description containing its identifier); no hourly frequency |
| `do` | `do:snapshot:create` | `do_access_token` | `do_automatic_snapshots`, `do_snapshots_frequency`, `do_snapshots_retention_period` | droplet and its volumes, names suffixed with `-wpanel` |
| `aws` | `aws:image:create` | `aws_access_key`, `aws_secret_access_key` | `aws_automatic_images`, `aws_images_frequency`, `aws_images_retention_period` | AMI without reboot (`CreateImage`, SigV4), tags `InstanceUid`, `Type`, `CreatedBy=wpanel` |
| `gce` | `gce:snapshot:create` | `gce_service_account_keys` (JSON) | `gce_automatic_snapshots`, `gce_snapshots_frequency`, `gce_snapshots_retention_period` | one snapshot per VM disk, labels `created_by`, `instance_uid`, `type` |
| `zfs` | `zfs:snapshot:create` | none | `zfs_automatic_snapshots`, `zfs_snapshots_frequency`, `zfs_snapshots_retention_period` | dataset that contains `/home`, recursive |

Other config keys: `cloud` (hosting provider of the machine, set in Settings > General or through
`POST /admin/cloud-snapshots/provider`, `Service.SetCloud`) and `instance_uid` (16 hexadecimal characters created
when first needed by `Service.InstanceUID`, which mark this panel's images). The hosting providers' credentials
are encrypted with the application secret in the `config` table (`CredField.Secret`, `enc:` prefix), except
`aws_access_key`, which is not secret; they are masked on display (`Mask`, `MaskServiceAccount`) and in the audit log
(`AuditMask`). If they cannot be read (`app_secret` changed), they must be entered again: the settings page says so
(`Settings.Unreadable`), and automatic snapshots fail with a notification (`ErrCredentialsUnreadable`).

Default settings (`Service.Load`): frequency 12 h, retention 7 days. Values offered: `Frequencies`
(1, 3, 6, 12, 24 h) and `Retentions` (1, 3, 7, 14, 21, 30 days).

### API calls

`cloud.API.Do`: JSON, Bearer token, `DefaultTimeout` (30 s), one retry after 3 s on a network failure,
5xx or 429; any non-2xx response is an `*APIError` (`Unauthorized` for 401/403). The current instance is
identified through the metadata service (`cloud.Metadata`: `169.254.169.254` for Hetzner, Vultr, DigitalOcean
and AWS with IMDSv2, `metadata.google.internal` with `Metadata-Flavor: Google`). `Delete` only accepts a
snapshot of this instance (returns `nil, nil` otherwise).

### Scheduled task (`Service.RunAutomatic`)

Run by each `<provider>:snapshot:create --frequency=N` cron line (`internal/cli/maintenance.go`,
`cloudSnapshotCreate`). It does nothing if the provider is not the machine's (ZFS: dataset
missing), if automatic creation is disabled, without credentials, or if N is not the configured frequency.
Otherwise: `Create(ctx, "", true)`, `taskstate.Succeeded(…, taskstate.CloudSnapshots)`, then
`Clean(now − retention)`. Failure: critical notification (subjects `CreateFailed` / `CleanFailed`, or "Creating a
Snapshot failed" / "Cleaning Snapshots failed") and `cloud.ErrFailed` (code 1). Rotation also deletes
snapshots made by hand from the panel (L110), except for ZFS, where only `w3panel-auto-…` names
are purged.

### ZFS

`cloud.ZFS` goes through `system.ZFS` → `packaging/libexec/w3panel-zfs`:

```sh
w3panel-zfs list              # zfs list -H -p -t snapshot -d 1 -o name,creation,used <dataset>
w3panel-zfs create <name>      # zfs snapshot -r <dataset>@<name>
w3panel-zfs destroy <name>     # zfs destroy -r <dataset>@<name>
```

The dataset is never passed as an argument: the script reads it through `findmnt --target /home` (code 3 if `/home`
is not on ZFS). Only names `w3panel-[A-Za-z0-9._:-]{1,100}` are accepted
(`system.ZFSSnapshotNameRe`); other snapshots are listed with `DeleteProtected`. Default name
`w3panel-YYYYMMDD-HHMMSS` (UTC), automatic `w3panel-auto-YYYYMMDD-HHMMSS`. Availability on the Go side:
`cloud.HomeDataset("/proc/self/mounts", "/home")`. Never tried on a real machine (L164).

## Entry points

### wpanelctl commands

Definitions in `internal/cli/commands.go`, `internal/cli/maintenance.go` and `internal/cli/hostrebuild.go`;
profiles described in [cli.md](../api/cli.md).

| Command | Profile | Action |
|---|---|---|
| `db:backup [--ignoreDatabases='db1,db2'] [--retentionPeriod=7]` | wpanel | `backup.Databases.Backup`; code 1 and notification "Local database dumps failed" if a database fails (L94) |
| `db:export --databaseName=… --file=…` | root, site account | `backup.Dumps.Export` |
| `db:import --databaseName=… --file=…` | root, site account | `backup.Dumps.Import`, event `SITE_DATABASE_IMPORT` |
| `remote-backup:create [--delay]` | wpanel | `remotebackup.Service.Run` |
| `remote-backup:key-file --path=/root/.config/rclone/keys/<name>` | root | changes `remote_backup_key_file` (SFTP with key only), event `REMOTE_BACKUP_KEY_FILE` |
| `site:restore:rollback --domainName=…`, `site:restore:discard --domainName=…` | root | resolve a restore left pending |
| `hetzner:snapshot:create`, `vultr:snapshot:create`, `do:snapshot:create`, `aws:image:create`, `gce:snapshot:create`, `zfs:snapshot:create` (`--frequency=N`) | wpanel | `cloud.Service.RunAutomatic` |
| `host:rebuild [--no-restore]` | root | rebuild, restore of the archives ([sites.md](sites.md)) |

### Panel pages (administration)

| Route | Handler (`internal/panel/`) |
|---|---|
| `GET/POST /admin/remote-backup` | `remoteBackupIndex`: provider choice or redirect to its page |
| `GET/POST /admin/remote-backup/new/{provider}`, `…/edit/{provider}` | `remoteBackupForm` → `Service.Save` |
| `POST /admin/remote-backup/delete`, `POST /admin/remote-backup/create` | `Service.Delete`, `Service.Start` |
| `POST /admin/remote-backup/host-key` | `Service.FetchHostKeys` |
| `GET /admin/remote-backup/backups`, `…/backups/load` | catalog (`Service.Catalogue`) and state of the last restore |
| `GET/POST /admin/remote-backup/restore`, `GET …/restore/status` | `remoteBackupRestore` → `Service.StartRestore`; JSON state |
| `GET /admin/cloud-snapshots`, `POST /admin/cloud-snapshots/provider` | snapshots home page, choice of hosting provider (`cloudsnapshots.go`) |
| `GET/POST /admin/<provider>/settings`, `GET /admin/<provider>/snapshots[/load]`, `GET/POST …/snapshot/create`, `POST …/snapshot/delete/{id}` | `cloud.go`; AWS: `images`, `image/…` |

A hosting provider's pages redirect to `/admin/cloud-snapshots` if the `cloud` key does not designate it
(`cloudGuard`); ZFS requires the dataset.

### REST API

Routes `/host/backups`, `/sites/{site}/backups…`, `/sites/{site}/restores`, `/host/backup-types`,
`/host/snapshots…`, `/host/snapshot-schedule` (`internal/api/routes/backups.go`,
`internal/api/routes/hostsnapshots.go`); sensitive scopes `backups:download`, `backups:restore`,
`snapshots:write`. Complete description: [docs/en/api/rest-api.md](../api/rest-api.md) and
[rest-api.md](../api/rest-api.md).

### Cron jobs (`packaging/cron/w3panel`, `/etc/cron.d/w3panel`)

| Schedule | Command |
|---|---|
| 03:15 every day | `nice -n 10 ionice -c2 -n7 wpanelctl db:backup --retentionPeriod=7` |
| 04:15 every day | `w3panel db backup --dir /opt/w3panel/backups --keep 3` (panel database, see [data-model.md](../data/data-model.md)) |
| 07:05 every day | `wpanelctl tasks:check` (freshness, see [monitoring.md](monitoring.md)) |
| 1, 3, 6, 12 h and 02:xx | one line per provider and per frequency (`hetzner` at :05, `vultr` :10, `do` :15, `aws` :20, `gce` :25, `zfs` :30) |
| set in the panel | `/etc/cron.d/wpanel-rclone` (`remote-backup:create`), written by `RenderCron` |

All output goes to the journal (`journalctl -t w3panel-cron`).

## Settings

No backup-specific setting in `config.toml`, apart from `[database] path` (location of
`remote-backup.lock`) and `[system] dry_run` (dry run). Everything else is in the `config` table, set through
the administration pages:

| Key | Values | Set by |
|---|---|---|
| `remote_backup_storage_provider` | slug from `Providers` | Admin > Backups |
| `remote_backup_enabled` | `1` / `0` | same |
| `remote_backup_frequency`, `remote_backup_execution_time` | `daily`, `3`, `6`, `12`; hour 0–23 | same |
| `remote_backup_retention_period` | `3`, `7`, `14`, `21`, `30`, `0` (never deleted by the panel) | same |
| `remote_backup_storage_directory`, `remote_backup_excludes` | text; JSON array | same |
| `remote_backup_age_recipient` | `age1…` (missing: plaintext archives, no system archive) | same |
| `remote_backup_bucket`, `_region`, `_access_key`, `_secret_access_key`, `_space`, `_space_endpoint`, `_email`, `_service_account`, `_authentication_method`, `_host`, `_user`, `_port`, `_host_key`, `_password`, `_key_file`, `_refresh_token` | depending on the provider; secrets prefixed with `enc:` | same; `_key_file` also through `remote-backup:key-file` |
| `remote_restore_job` | JSON `RestoreJob` | restore |
| `remote_restore_leftovers` | JSON account → `Leftover` | restore |
| `cloud`, `instance_uid`, hosting provider keys | see the providers table | Settings > General, hosting provider pages |
| `timezone` | server time zone | page `/admin/instance/settings` (also `wpanelctl app:set:config-value`); determines the `<date>/<time>` folders of the archives |

The details of each key are also given in [configuration.md](../configuration/configuration.md).

## Notifications, freshness and audit

Notifications created by `notify.Add` (sending: [monitoring.md](monitoring.md)):

| Subject | Severity | Origin |
|---|---|---|
| `Remote Backup failed: <domain>` | critical | site archive |
| `Remote Backup: database backup failed` (`: <domain>` for a single site) | critical | dumps before upload |
| `Remote Backup: system backup failed` / `… not made` | critical / warning | system archive |
| `Remote Backup cleanup skipped.` / `Remote Backup cleanup failed.` | critical | rotation |
| `Remote Backup skipped` | warning | lock taken (`remote-backup:create`) |
| `Refreshing Dropbox Access Token Failed` | critical | Dropbox provider saved |
| `Restore completed: <domain>` / `Restore failed: <domain>` | information / critical | restore |
| `Local database dumps failed` (`cli.DBBackupFailedSubject`) | critical | `db:backup` |
| `CreateFailed` / `CleanFailed` subjects of the providers | critical | automatic snapshots |

Freshness (`internal/taskstate`, alert after 48 h without success): `remote_backup` and `system_backup` (if
remote backup is enabled), `database_dumps`, `cloud_snapshots` (forgotten when automatic creation is
disabled). `tasks:check` also reports "No backup outside this server" when neither remote backup nor any
automatic snapshot at a provider is enabled (`taskstate.CheckOffServer`).

Audit events: `REMOTE_BACKUP_CREATE`, `REMOTE_BACKUP_EDIT`, `REMOTE_BACKUP_DELETE` (data from
`EventData`, without secrets, with `encrypted`), `REMOTE_BACKUP_RESTORE`, `REMOTE_BACKUP_KEY_FILE`,
`REMOTE_BACKUP_RUN` ("Create Backup" button), `SITE_DATABASE_IMPORT`, `ADMIN_CLOUD_PROVIDER_UPDATE`, and for the hosting providers (`internal/panel/cloud.go`)
`CredEvent` (`HETZNER_API_TOKEN_UPDATE`, `AWS_ACCESS_KEYS_UPDATE`…),
`<EventPrefix>_<SNAPSHOTS|IMAGES>_SETTINGS_UPDATE`, `<EventPrefix>_<SNAPSHOT|IMAGE>_CREATE` and
`<EventPrefix>_<SNAPSHOT|IMAGE>_DELETE` (for example `ZFS_SNAPSHOT_CREATE`, `AWS_IMAGE_DELETE`).

## Known limitations

See [limits-and-findings.md](../development/limits-and-findings.md):

- L102: Dropbox cannot be configured;
- L103, L204: backup and restore started from the panel run in its process; an abrupt
  shutdown leaves an unresolved restore;
- L106, L184: exclusions limited to site folders; SFTP path taken from the server root;
- L110, L111, L119, L120, L121: snapshot rotation, DigitalOcean volumes, GCE names, `token_uri` of the
  GCE key;
- L164, L209, L108: ZFS, several storage providers and hosting provider APIs never tried for real;
- L202: a deleted site cannot be restored (its archives remain listed);
- L203: SFTP key read by `ssh-keyscan`, fingerprint to be compared by the administrator;
- L372, L380: database rollback (added tables are kept), ACLs set by hand are not backed up.

Rationale: G-067 (encryption, pinning, restore), G-154 (per-site API), G-205 (encrypted secrets),
G-267 (system archive, freshness), G-372 (takeover), G-373 (incomplete archives and dumps removed), G-374
(rollback) in decisions.md.
