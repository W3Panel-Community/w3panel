# Sauvegardes, restauration et instantanés

[English](../../en/modules/backups.md) · **Français**

Ce document décrit les mécanismes de sauvegarde des **sites** : dumps locaux des bases, export et import
d'une base à la demande, sauvegarde distante par rclone (archives des sites et archive système), catalogue et
restauration d'un site, instantanés de la machine chez l'hébergeur et instantanés ZFS. Les copies de la base
SQLite interne du panneau (`w3panel db backup`, `w3panel db snapshot`) sont décrites dans
[doc_modele-donnees.md](../donnees/doc_modele-donnees.md) ; la reconstruction complète d'un serveur
(`w3panel-rebuild`, `internal/hostrebuild`) dans [doc_sites.md](doc_sites.md) et
[doc_installation.md](../installation/doc_installation.md).

## Sommaire

- [Vue d'ensemble](#vue-densemble)
- [internal/backup : dumps locaux, export et import](#internalbackup--dumps-locaux-export-et-import)
- [internal/remotebackup : sauvegarde distante](#internalremotebackup--sauvegarde-distante)
- [Restauration d'un site](#restauration-dun-site)
- [Script w3panel-rclone](#script-w3panel-rclone)
- [internal/restorefiles et w3panel-restore-files](#internalrestorefiles-et-w3panel-restore-files)
- [internal/backupexcludes](#internalbackupexcludes)
- [internal/cloud : instantanés de la machine et ZFS](#internalcloud--instantanés-de-la-machine-et-zfs)
- [Points d'entrée](#points-dentrée)
- [Paramètres](#paramètres)
- [Notifications, fraîcheur et audit](#notifications-fraîcheur-et-audit)
- [Limites connues](#limites-connues)

## Vue d'ensemble

| Mécanisme | Paquet / programme | Déclenchement | Destination |
|---|---|---|---|
| Dumps locaux de toutes les bases des sites | `backup.Databases.Backup` | cron 03:15 (`wpanelctl db:backup --retentionPeriod=7`), et avant chaque sauvegarde distante | `/home/<compte>/backups/databases/<base>/<AAAA-MM-JJ>/` |
| Dump d'une base avant une écriture par le module MCP | `backup.Databases.BackupDatabase` | module MCP ([docs/fr/modules/doc_modules-optionnels.md](doc_modules-optionnels.md)) | même dossier, nom suffixé `_mcp` |
| Export / import d'une base à la demande | `backup.Dumps` | `wpanelctl db:export`, `db:import`, API `POST /databases/{database}/exports|imports` | fichier sous `/home/<compte>/` |
| Sauvegarde distante de tous les sites | `remotebackup.Service.Run` | `/etc/cron.d/wpanel-rclone` (`wpanelctl remote-backup:create`), bouton « Create Backup », API `POST /host/backups` | stockage rclone `remote:` |
| Archive système (secret, configuration, bases du panneau) | `remotebackup` (`backupSystem`) | au début de chaque passe distante, si une clé publique age est réglée | même stockage, dossier `system/` |
| Sauvegarde d'un seul site | `remotebackup.Service.BackupSite` | API `POST /sites/{site}/backups` | même stockage, sans rotation |
| Restauration d'un site existant | `remotebackup` + `restorefiles` | page `/admin/remote-backup/restore`, API `POST /sites/{site}/restores`, `wpanelctl host:rebuild` | dossier du site et ses bases |
| Instantanés de la machine (Hetzner, Vultr, DigitalOcean, AWS, GCE) | `cloud` | pages `/admin/<fournisseur>/…`, cron `<fournisseur>:snapshot:create`, API `/host/snapshots` | chez l'hébergeur |
| Instantanés ZFS du dataset de `/home` | `cloud.ZFS` + `w3panel-zfs` | pages `/admin/zfs/…`, cron `zfs:snapshot:create`, API `/host/snapshots` | pool ZFS local |

Principe commun : aucune commande de sauvegarde ne reçoit de chemin ni d'option libre. Tout ce qui tourne en
root passe par un script fixe de `/usr/lib/w3panel/libexec/` autorisé par `/etc/sudoers.d/w3panel`
(`w3panel-db-export`, `w3panel-db-import`, `w3panel-pg-export`, `w3panel-pg-import`,
`w3panel-rclone`, `w3panel-zfs`) ; les fichiers des sites sont lus ou écrits sous l'identité du compte du
site. Les commandes sont construites par `internal/system/commands.go` (`system.DBExport`, `system.RcloneSite`,
`system.ZFS`…), qui contrôle chaque argument avant l'appel ; voir [doc_systeme-root.md](doc_systeme-root.md).

Déroulé d'une passe de sauvegarde distante (`remotebackup.Service.run`) :

```text
wpanelctl remote-backup:create (cron) ou bouton « Create Backup »
  └─ verrou remote-backup.lock (flock exclusif, sans attente ; sinon ErrBusy)
      ├─ réglages remote_backup_* (table config) ; absent : fin ; planification désactivée : fin pour le cron
      ├─ heure du serveur (clé config timezone) → dossier <AAAA-MM-JJ>/<HH.MM>
      ├─ archive système : w3panel-rclone system (clé age exigée, sinon notification)
      ├─ dumps locaux de toutes les bases (backup.Databases.BackupAll)
      ├─ pour chaque site non exclu : w3panel-rclone site → <date>/<heure>/home/<compte>/backup.tar[.age]
      └─ rotation (w3panel-rclone ls + purge) seulement si aucun échec dans la passe et planification active
```

« Create Backup » lance la passe même si « Enable Remote Backup » est décoché : la case commande la planification, pas le bouton. Dans ce cas la rotation n'a pas lieu : une sauvegarde faite à la main n'efface aucune archive. La commande du cron et `POST /host/backups` ne font rien quand la case est décochée.

## internal/backup : dumps locaux, export et import

Fichiers : `internal/backup/databases.go`, `internal/backup/dump.go`. Dépendances : `internal/databases`
(serveur SQL d'une base, `databases.ConnInput`, compte d'import temporaire), `internal/sqlserver` (famille du
moteur), `internal/system` (commandes), `internal/store`.

### Dumps locaux (`backup.Databases`)

Type `Databases{DB, Databases, Run, Now, Log}`. La liste des bases vient de la requête
`SELECT d.name, s.user, COALESCE(d.database_server_id, 0) FROM "database" d JOIN site s …` (type `SiteDatabase`).

Pour chaque base, `dumpTo` :

1. lit le serveur de la base (`databases.Service.ServerByID`) ; base sans serveur : erreur « aucun serveur SQL
   rattaché » ;
2. crée le dossier `/home/<compte>/backups/databases/<base>/<AAAA-MM-JJ>` (date UTC, mode 750) sous le compte du
   site (`system.Mkdir`) ;
3. lance `system.DBExport` (MariaDB/MySQL) ou `system.PGExport` (PostgreSQL) vers
   `<base>_<horodatage Unix>.sql.gz` ; pour le module MCP, horodatage en millisecondes et suffixe `_mcp` ;
4. remet les droits du dossier `backups/databases` (dossiers 750, fichiers 640, `system.ChmodTree`) ;
5. supprime les sous-dossiers (niveaux base et jour) dont la date de modification dépasse la rétention
   (`system.PruneOlderThan` : `find -mindepth 1 -maxdepth 2 -type d -mtime +N … rm -rf`), sous le compte du site.

| Méthode | Usage | Erreurs |
|---|---|---|
| `Backup(ctx, ignored, retention)` | `db:backup` : toutes les bases sauf `ignored` | une base en échec est notée dans `Result.Failed` et n'arrête pas les suivantes ; seule une erreur de lecture de la liste est rendue |
| `BackupAll(ctx)` | avant une passe distante (`Service.DBBackup`) | erreur unique listant les bases en échec |
| `BackupSite(ctx, user)` | avant la sauvegarde d'un seul site (`Service.SiteDBBackup`) | idem, limité au compte |
| `BackupDatabase(ctx, d)` | module MCP, avant modification ou suppression (`internal/panel/modulesite.go`) | rend le fichier écrit |
| `backupBefore(ctx, d, suffix)` | commun à `BackupDatabase` (suffixe `_mcp`) et à l'import depuis la page des bases (suffixe `_import`) | rend le fichier écrit |

Constante : `backup.DefaultRetentionDays = 7` (aussi utilisée pour la conservation des copies de vhost du module
MCP, `vhostBackupDays`).

### Export et import à la demande (`backup.Dumps`)

Type `Dumps{DB, Databases, Run}`, utilisé par `wpanelctl db:export|db:import` (`internal/cli/maintenance.go`,
`dbDump`), par l'API (`internal/api/routes/databases.go`) et par la restauration (`ImportDump`, `ExportDump` de
`remotebackup.Service`, câblés dans `services.RemoteBackup`).

- `Resolve(ctx, caller, name)` : trouve la base et son compte de site ; l'appelant (`SUDO_USER` pour la CLI) doit
  être `root`, le compte du site, ou un compte SSH de ce site créé avant G-240 (table `ssh_user`). Sinon
  `ErrDenied` (la CLI sort alors en code 1 sans message). Base inconnue : `ErrDatabaseNotFound`.
- `AbsFile(file, cwd)` : un chemin relatif part du dossier de l'appelant (`WPANELCTL_PWD`, voir
  [docs/fr/api/doc_cli.md](../api/doc_cli.md)).
- `Export(ctx, t, file)` : le fichier doit être sous `/home/<compte>/` ; compressé si le nom finit par `.gz`
  (`system.dumpMode`).
- `Import(ctx, t, file)` : contrôle de lecture sous le compte du site (`system.Readable`, sinon
  `ErrFileNotFound`), compte SQL temporaire limité à la base (`databases.Service.ImportAccount`, supprimé à la
  fin), puis `system.DBImport` ou `system.PGImport`. Code de sortie 3 des scripts (instructions sautées) :
  `ErrPartialImport` avec le début des messages du client SQL.

### Dumps depuis la page des bases (`page.go`)

`Dumps.Download` et `Dumps.Upload` servent les deux icônes de la colonne « Dump » de la page des bases (G-464 ; routes dans
[doc_bases-sql.md](doc_bases-sql.md)). Les deux travaillent dans `/home/<compte>/tmp/w3panel-dump-<hexadécimal>` (mode 700), sous le
compte du site, et retirent ce dossier à la fin. Rien n'est gardé en mémoire : tout passe en flux.

`Upload(ctx, siteID, t, format, body, received)` :

1. reçoit le fichier (`.sql`, `.gz`, ou `.zip` contenant un seul `.sql`), le décompresse (20 Gio de SQL au plus, `MaxDumpSQL`), retire
   les clauses `DEFINER` (MySQL, MariaDB) et l'analyse avec `sqldump.Scan` ;
2. refuse un dump qui ne crée ni table ni vue (`ErrDumpEmpty`) ou qui contient une instruction interdite
   (`sqldump.ForbiddenError`) ;
3. prend le verrou du site, lit le contenu de la base et refuse **tout** le dump si un seul objet nommé existe déjà
   (`ErrDumpExists`) ;
4. sauvegarde la base, sauf si elle est vide (`ErrDumpBackup` : rien n'est importé) ;
5. importe avec l'utilisateur SQL du site, en mode strict. Cet utilisateur, et non un compte temporaire : MariaDB rattache les vues et
   les déclencheurs au compte qui les crée, et ils cessent de marcher s'il est supprimé. Un compte temporaire ne sert que si la base
   n'a pas d'utilisateur utilisable ;
6. en cas d'échec, supprime ce que l'import a créé (`databases.Service.DropAdded`) et rend `ErrDumpFailed`, avec le chemin de la
   sauvegarde et l'erreur éventuelle de ce retrait.

`wpanelctl db:import` et l'API gardent l'ancien comportement : aucune table n'est contrôlée et une instruction en erreur n'arrête pas
l'import.

### Scripts d'export et d'import

Le détail des scripts relève de [doc_bases-sql.md](doc_bases-sql.md) ; ce qui compte pour les sauvegardes :

| Script | Rôle | Points clés |
|---|---|---|
| `w3panel-db-export <base> <fichier> <compte> <gz\|plain>` | `mysqldump --force --opt --single-transaction --quick` | options `[client]` sur l'entrée standard (4 clés exactes : host, port, user, password), certificat d'autorité facultatif ; fichier écrit en `<fichier>.part` sous le compte du site puis renommé seulement si toute la chaîne a réussi ; une vue cassée (erreur 1356) garde le fichier mais sort en erreur |
| `w3panel-pg-export` | `pg_dump --no-owner --no-privileges --clean --if-exists --format=plain` | même écriture en `.part` ; le dump se recharge dans la base existante |
| `w3panel-db-import` | `mariadb --sandbox --force` sous le compte du site | code 3 si une ligne `ERROR` est sortie ; 5e argument `strict` (page des bases) : sans `--force`, arrêt à la première erreur, et `--default-character-set=utf8mb4` |
| `w3panel-pg-import` | `psql -v ON_ERROR_STOP=0` sous le compte du site | code 3 si une ligne `ERROR:` est sortie ; 5e argument `strict` : `ON_ERROR_STOP=1 --single-transaction` |

Délai des dumps et imports : `system.DumpTimeout` (2 h).

## internal/remotebackup : sauvegarde distante

Fichiers : `remotebackup.go` (réglages, validation, configuration rclone, cron), `run.go` (passe de sauvegarde,
rotation), `siteapi.go` (opérations sur un site pour l'API), `restore.go` (catalogue, restauration),
`hostkey.go` (clés du serveur SFTP), `obscure.go` (lecture d'un mot de passe obscurci par rclone).

Type central : `remotebackup.Service`, construit une seule fois par `services.RemoteBackup`
(`internal/services/services.go`) et partagé par le panneau, la CLI et l'API :

| Champ | Valeur en production |
|---|---|
| `DB`, `System`, `Now`, `Log` | base du panneau, exécuteur `system.Runner`, horloge, journal |
| `DBBackup`, `SiteDBBackup` | `backup.Databases.BackupAll`, `backup.Databases.BackupSite` |
| `LockFile` | `remote-backup.lock` à côté de la base du panneau (par défaut `/opt/w3panel/htdocs/app/data/remote-backup.lock`) |
| `ImportDump`, `ExportDump` | `backup.Dumps.Import`, `backup.Dumps.Export` |
| `Cipher` | chiffrement des secrets (`secret.Cipher` des mots de passe SQL) ; `nil` si le secret applicatif est illisible |
| `Spawn` | panneau : `lifecycle.Tasks.Go` (tâche suivie, annulée puis attendue à l'arrêt, `internal/app/app.go`) ; ailleurs : goroutine simple |
| `AgePath` | vide : `/usr/bin/age` (`AgeProgram`) |

### Fournisseurs

`remotebackup.Providers` : `amazon-s3`, `wasabi`, `digital-ocean-spaces`, `dropbox`, `google-drive`, `sftp`,
`custom-rclone`. `RenderConfig` écrit une section `[remote]` unique dans `/root/.config/rclone/rclone.conf`
(0600, root) :

| Fournisseur | Clés rclone écrites | Vérification à l'enregistrement |
|---|---|---|
| Amazon S3 | `type = s3`, `provider = AWS`, `env_auth`, `acl = bucket-owner-full-control`, `storage_class`, `region`, `access_key_id`, `secret_access_key` | lecture du seau |
| Wasabi | `provider = Wasabi`, `endpoint = s3.<région>.wasabisys.com`, `acl = private` | lecture du seau |
| DigitalOcean Spaces | `provider = DigitalOcean`, `endpoint` saisi | lecture de l'espace |
| Google Drive | `type = drive`, `scope = drive`, `service_account_credentials` (JSON du compte de service sur une ligne) ; le compte saisi passe à `--drive-impersonate` | lecture de la racine |
| SFTP | `type = sftp`, `shell_type = unix`, `disable_hashcheck`, `host`, `user`, `pass` (obscurci par `rclone obscure`) ou `key_file`, `port`, `known_hosts_file` | lecture de la racine |
| Custom Rclone Config | rien : `rclone.conf` est écrit à la main par l'administrateur | `w3panel-rclone ls` sur la configuration existante |
| Dropbox | rien | refusé à la création (`ErrDropboxRelay`) : il faudrait un relais d'autorisation OAuth, absent (L102) |

Après la lecture, `w3panel-rclone test` écrit puis efface un fichier témoin `.w3panel-write-test` dans le
dossier de stockage ; un refus d'écriture (code `system.RcloneTestWriteRefused` = 3) donne le message
`MsgStorageNotWritable` sur le champ `storageDirectory` (cas SFTP de L184).

SFTP :

- la clé publique du serveur est obligatoire : le bouton du formulaire appelle `POST /admin/remote-backup/host-key`
  → `Service.FetchHostKeys` → `w3panel-rclone hostkey` (`ssh-keyscan -t ed25519,ecdsa,rsa`). Les clés
  validées par `ParseHostKeys` sont épinglées dans `/root/.config/rclone/known_hosts` (`KnownHostsContent`,
  forme `[hôte]:port` hors du port 22) ; une copie candidate `known_hosts.candidate` sert pendant le test ;
- authentification par clé : le fichier doit être directement dans `/root/.config/rclone/keys/`
  (`ValidKeyFile`, même règle que `w3panel-root`). `wpanelctl remote-backup:key-file --path=…` change ce
  chemin sans repasser par le formulaire.

### Enregistrement des réglages (`Service.Save`)

1. contrôles communs (`validateCommon`) : fréquence (`Frequencies` : `daily`, `3`, `6`, `12`), heure 0–23,
   rétention (`RetentionPeriods` : 3, 7, 14, 21, 30 jours ou `0`), dossier de stockage non vide et sans
   caractère de contrôle (`system.RclonePath`), clé publique age (`system.AgeRecipientRe`, programme `age`
   présent), exclusions (`validateExcludes` : chaque ligne est `/home/<compte d'un site>` ou un chemin dessous,
   sans `..`) ;
2. contrôles du fournisseur (`validateProvider`) ; en modification, un secret laissé vide garde la valeur
   enregistrée ;
3. vérification auprès du stockage (`checkRemote`) ;
4. écriture de `rclone.conf` et `known_hosts` (`writeConfigFiles`), puis de `/etc/cron.d/wpanel-rclone`
   (`writeSchedule`, `RenderCron`), en root par `system.WriteFile` ;
5. enregistrement : toutes les clés `remote_backup_*` sont supprimées puis réécrites dans une transaction
   (`store`). Les quatre secrets (`secret_access_key`, `service_account`, `password`, `refresh_token`) sont
   chiffrés avec le préfixe `enc:` ; une valeur en clair trouvée à la lecture (`Load`) est rechiffrée aussitôt
   (déjà fait par `w3panel db encrypt-secrets` à la mise à jour).

Rendu des violations : `Violations` (messages par champ, `""` pour une erreur globale) ; rien n'est écrit tant
qu'il en reste.

Tâche cron écrite par `RenderCron` (exemple pour `daily` à 2 h) :

```sh
MAILTO=""
0 2 * * * wpanel /usr/bin/nice -n 10 /usr/bin/ionice -c2 -n7 /usr/bin/wpanelctl remote-backup:create --delay=true 2>&1 | /usr/bin/systemd-cat -t w3panel-cron
```

Pour une fréquence de N heures : `0 */N * * *`. `w3panel-root` n'accepte que cette forme exacte
(`rootop.backupCronRe`, `internal/rootop/filecheck.go`) et, pour `rclone.conf`, que les clés listées dans
`rootop.rcloneKeys`. `--delay` est accepté et sans effet (L107).

`Service.Delete` (bouton de suppression) retire la tâche cron, `known_hosts`, sa copie candidate, l'ancien
fichier `/opt/w3panel/.config/rclone/credentials`, `rclone.conf` (sauf « Custom Rclone Config ») et les clés
`remote_backup_*`.

### Passe de sauvegarde (`Service.Run`, `Service.Start`)

- `Run` (CLI) et `Start` (bouton du panneau, tâche de fond avec un délai de `RunTimeout` = 24 h) prennent le
  même verrou `flock` non bloquant ; pris : `ErrBusy`. `remote-backup:create` notifie alors « Remote Backup
  skipped » (avertissement).
- Archive d'un site (`backupSite` → `system.RcloneSite` → `w3panel-rclone site`) : destination
  `Destination(st, when, compte)` = `<seau>/<dossier>/<AAAA-MM-JJ>/<HH.MM>/home/<compte>/` (sans `/` initial
  pour Dropbox). Avant l'envoi, `siteSettingsJSON` construit `site-settings.json` (type, domaine, racine,
  compte, réglages PHP, Node.js, Python ou proxy, dont le document d'un proxy inverse configuré, et réglages du pare-feu applicatif s'il en a) ; il part avec
  le modèle de vhost du site (`site-vhost`) sur l'entrée standard du script, jamais dans le dossier du client.
  Ces deux fichiers ne sont jamais appliqués à la restauration.
- Rotation (`clean`) : seulement si la passe n'a eu **aucun** échec (archive système, dumps, sites). Elle liste
  les dossiers du stockage (`w3panel-rclone ls`), ne retient que les noms `AAAA-MM-JJ` et purge ceux datés
  au plus tard de « aujourd'hui − N jours » à minuit UTC. Rétention `0` ou dossier vide : aucune suppression.
- Chaque échec crée une notification critique (`notifyFailure`) ; `Run` rend une erreur résumant le nombre
  d'échecs. Réussite : `taskstate.Succeeded(…, taskstate.RemoteBackup)`.
- Mode simulation (`[system] dry_run = true` de `config.toml`) : rclone ne sort rien, la rotation et le
  catalogue voient une liste vide.

### Archive système

`backupSystem` n'envoie l'archive que si `remote_backup_age_recipient` est réglé ; sinon notification
« Remote Backup: system backup not made » (avertissement), sans compter d'échec. `w3panel-rclone system`
envoie `<date>/<heure>/system/w3panel-system.tar.age` contenant `etc/w3panel`,
`etc/nginx/ssl-certificates`, `var/lib/w3panel-acmedns` (s'ils existent), `databases/` (copie cohérente des
bases du panneau et de l'API par `w3panel db snapshot`, sous le compte `wpanel`) et
`var/lib/w3panel/php-packages.list`. Son usage est décrit dans
[doc_installation.md](../installation/doc_installation.md).

### Opérations sur un seul site (API)

`siteapi.go`, utilisées par `internal/api/routes/backups.go` (détail des routes dans
[docs/fr/api/doc_api-rest.md](../api/doc_api-rest.md)) :

| Méthode | Comportement |
|---|---|
| `BackupSite(ctx, domain)` | dumps du site puis archive, même verrou, **sans rotation** ; étapes annoncées `databases`, `upload` (`WithSteps`) ; erreurs `ErrNotConfigured`, `ErrDisabled`, `ErrDropboxRelay`, `ErrSiteNotFound`, `ErrSiteExcluded`, `ErrBusy` |
| `SiteArchives(ctx, domain)` | archives du compte du site, extraites du catalogue |
| `FindArchive(ctx, domain, date, hour)` | archive d'une sauvegarde ; `ErrArchiveNotFound` sinon |
| `Download(ctx, si, a, w)` | `w3panel-rclone download` : archive telle qu'elle est stockée (chiffrée si elle l'est), sans verrou |
| `DeleteArchives(ctx, domain, date, hour)` | `w3panel-rclone delete` des deux formes (`backup.tar`, `backup.tar.age`) sous le verrou commun (`ErrRestoreBusy` s'il est pris) |

### Catalogue (`Service.Catalogue`)

`w3panel-rclone catalog` liste récursivement (5 niveaux) les fichiers `backup.tar` et `backup.tar.age` du
dossier de stockage. Chaque chemin doit correspondre à `archivePathRe`
(`<AAAA-MM-JJ>/<HH.MM>/home/<compte>/backup.tar[.age]`) ; le résultat est une liste de `BackupSet{Date, Time,
Archives}` de la plus récente à la plus ancienne, chaque `Archive` portant le compte, le domaine actuel du compte
(vide si le site n'existe plus), `Encrypted`, `Size` et `Path`. Délai : `system.RcloneCatalogTimeout` (5 min).

## Restauration d'un site

Code : `internal/remotebackup/restore.go`, `internal/restorefiles`, `cmd/w3panel-restore-files`. Décisions :
G-067 (restauration), G-374 (copie de sûreté et retour arrière).

### Démarrage

`StartRestore(ctx, req, onEnd)` (panneau, tâche de fond) et `Restore(ctx, req)` (API et `host:rebuild`,
synchrone) passent par `prepareRestore` :

1. réglages présents (`ErrNotConfigured`), archive trouvée dans le catalogue relu ;
2. aucune restauration non réglée pour ce compte (clé config `remote_restore_leftovers`, sinon
   `ErrRestorePending`) ;
3. archive chiffrée : clé privée age extraite du texte collé (`ParseIdentity`, motif
   `AGE-SECRET-KEY-1…` ; `ErrIdentityRequired`, `ErrIdentityInvalid`). Le texte collé est effacé en mémoire
   (`zero`) ;
4. verrou de la sauvegarde distante (`ErrRestoreBusy`), puis verrou du site (`sitelock.Lock`, attente) tenu
   jusqu'à la fin ;
5. état initial enregistré dans la clé config `remote_restore_job` (type `RestoreJob`).

Le panneau exige en plus que l'administrateur retape le domaine (`confirmDomain`, `MsgRestoreConfirm`).

### Étapes (`runRestore`)

| Étape (`RestoreJob.Step`) | Action | Échec |
|---|---|---|
| `download` | `w3panel-rclone fetch` : `rclone cat`, `age -d` si chiffrée (clé par un tube), extraction sous le compte du site par `w3panel-restore-files extract` dans `~/.w3panel-restore/files` ; le compte rendu JSON (`restorefiles.Report`) donne les dumps, le vhost et les réglages archivés | fin en échec, site intact |
| `safety-copy` | chaque base actuelle qui a un dump dans l'archive est copiée dans `~/.w3panel-restore/pre-db/<base>.sql.gz` par `ExportDump` ; puis la restauration est notée dans `remote_restore_leftovers` | fin en échec, « nothing was changed » |
| `files` | `w3panel-restore-files swap <compte> [exclusions]` remplace les entrées de premier niveau du dossier ; les chemins exclus de la sauvegarde sont remis depuis l'ancien arbre ; puis `webaccess.Service.Reapply` repose l'accès de nginx | retour arrière |
| `databases` | chaque base actuelle du site est rechargée depuis son dump le plus récent (`LatestDumps` : date du dossier puis horodatage du nom) par `ImportDump` ; une base sans dump n'est pas touchée ; un dump d'une base disparue est signalé | retour arrière |
| `cleanup` | `~/.w3panel-restore` supprimé sous le compte du site (délai 1 h) | — |

Retour arrière automatique (étape `rollback`) : `w3panel-restore-files rollback` remet les fichiers, puis les
bases déjà rechargées sont rechargées depuis leur copie de `pre-db`. S'il échoue, ou si le processus est tué,
la restauration reste « non réglée » : `~/.w3panel-restore/previous` et `pre-db` sont gardés, la restauration
suivante du site est refusée, et l'administrateur choisit :

```sh
wpanelctl site:restore:rollback --domainName=www.example.com   # remet le site comme avant la restauration
wpanelctl site:restore:discard --domainName=www.example.com    # garde le site tel quel, jette l'ancien état
```

(`Service.RollbackLeftover`, `Service.DiscardLeftover` ; `ErrNoLeftover` s'il n'y a rien à régler.)

Fin : `RestoreJob.Status` vaut `success` ou `failed` ; notification « Restore completed: <domaine> »
(information) ou « Restore failed: <domaine> » (critique). `RestoreStatus` rend `interrupted` pour un état
`running` alors qu'aucun processus ne tient plus le verrou (`lockHeldElsewhere`). La page
`GET /admin/remote-backup/restore/status` sert cet état en JSON au suivi de la page.

## Script w3panel-rclone

`packaging/libexec/w3panel-rclone`, installé en `/usr/lib/w3panel/libexec/` (root, 0755). C'est le seul
accès du panneau à rclone. Il force `HOME=/nonexistent` et retire les variables AWS et XDG (aucune
configuration de root lue), passe toujours `--config /root/.config/rclone/rclone.conf` et ne vise que le
distant `remote:`. Contrôles communs : chemin sans `..` ni caractère de contrôle (`check_path`), compte Google
au format adresse (`impersonate`), compte de site existant, UID ≥ 1000 et membre de `w3panel-sites`
(`check_user`).

| Opération | Appelée par | Effet |
|---|---|---|
| `obscure` | `system.RcloneObscure` | `rclone obscure -` (mot de passe SFTP sur l'entrée standard) |
| `test <chemin> <compte\|-> [<dossier>]` | `system.RcloneTest` | configuration candidate sur l'entrée standard, contrôlée par `w3panel-root file check`, lecture puis écriture témoin (code 3 si l'écriture est refusée) |
| `ls <chemin> <compte\|->` | `system.RcloneList` | `lsjson --dirs-only` (rotation) |
| `purge <chemin> <compte\|->` | `system.RclonePurge` | `rclone purge`, refusé à moins de deux composants de chemin |
| `site <compte> <domaine> <destination> <compte\|-> <clé age\|-> [exclusion…]` | `system.RcloneSite` | `tar` du dossier du site et de son vhost, chiffré par `age -r` si une clé est donnée, envoyé par `rclone rcat` ; aucune archive sur disque |
| `system <destination> <compte\|-> <clé age>` | `system.RcloneSystem` | archive système, clé age exigée |
| `catalog <chemin> <compte\|->` | `system.RcloneCatalog` | `lsjson -R --files-only --max-depth 5` des archives |
| `fetch <compte> <source> <compte\|-> <plain\|age>` | `system.RcloneFetch` | lecture, déchiffrement, extraction sous le compte du site |
| `download <compte> <archive> <compte\|->` | `system.RcloneDownload` | archive sur la sortie standard, telle quelle |
| `delete <compte> <archive> <compte\|->` | `system.RcloneDelete` | `deletefile` puis `rmdirs` des dossiers vides sous la date |
| `hostkey <hôte> <port>` | `system.RcloneHostKey` | `ssh-keyscan -T 10` |

Contenu d'une archive de site (`site`) :

- `home/<compte>/…`, sauf `.ssh`, `tmp`, `logs`, `.w3panel-restore`, les exclusions réglées et les fichiers
  `site-settings.json` et `site-vhost` du client ;
- pour chaque base dans `backups/databases/`, seul le jour le plus récent qui contient un dump ;
- `home/<compte>/site-settings.json` et `home/<compte>/site-vhost` (reçus sur l'entrée standard :
  `<taille de site-settings.json>\n<site-settings.json><site-vhost>`, 1 Mio au plus chacun) ;
- `etc/nginx/sites-enabled/<domaine>.conf` ou `<compte>.conf` s'il existe.

Codes : `tar` 1 (fichier modifié pendant la lecture) est accepté ; tout autre échec de `tar`, `age` ou `rclone`
fait supprimer l'archive incomplète du stockage (`deletefile`) et sortir en code 1. Délais (côté Go) :
`system.RcloneLongTimeout` (6 h) pour `site`, `system`, `purge`, `fetch` ; `RcloneListTimeout` (60 s) pour
`test` et `ls` ; `RcloneDownloadTimeout` (6 h).

## internal/restorefiles et w3panel-restore-files

`cmd/w3panel-restore-files/main.go` est installé en `/usr/lib/w3panel/libexec/w3panel-restore-files`
et ne s'exécute **jamais en root** : `checkIdentity` exige que l'utilisateur courant soit le compte nommé et
propriétaire de `/home/<compte>` ; comptes réservés refusés (`root`, `wpanel`, `www-data`…). Codes : 2
(arguments ou identité refusés), 1 (échec), 0 (compte rendu JSON sur la sortie standard).

```sh
w3panel-restore-files extract <compte>              # archive tar sur l'entrée standard (lancé par w3panel-rclone fetch, runuser)
w3panel-restore-files swap <compte> [exclusion...]  # lancé par le panneau (sudo -u <compte>)
w3panel-restore-files rollback <compte>             # lancé par le panneau (sudo -u <compte>)
```

Les sous-commandes `staging-*` du même programme copient les fichiers d'un Staging : [doc_staging.md](doc_staging.md).

| Fonction | Rôle |
|---|---|
| `restorefiles.Extract(r, home, user)` | extrait les membres `home/<user>/…` dans `~/.w3panel-restore/files` (recréé vide). Refuse toute l'archive (`ErrUnsafe`) pour un chemin absolu, `..`, un membre sous un lien ou un lien physique sortant ; ne crée pas les liens symboliques sortant du dossier ni les fichiers spéciaux (`Refused`) ; ignore les membres hors du site (`Ignored`) ; lit `site-settings.json` et `site-vhost` sans les extraire ; retire setuid, setgid et sticky. `ErrTruncated` sans marque de fin, `ErrEmpty` sans fichier du site. Listes limitées à 200 noms (`Omitted`) |
| `restorefiles.Swap(home, excludes...)` | met chaque entrée de premier niveau actuelle de côté dans `previous`, place l'entrée extraite ; journal `swap.json` écrit avant chaque renommage ; entrées de `Protected` jamais remplacées (`.ssh`, `logs`, `tmp`, `backups`, `.varnish-cache`, `.wpanel-cache`, `.w3panel-restore`) ; `ErrPending` si un `previous` existe déjà |
| `restorefiles.Rollback(home)` | défait `Swap` d'après le journal ; rejouable après une coupure |
| `restorefiles.StagingDir(home)` | `<home>/.w3panel-restore` |

Structures JSON : `Report`, `SwapReport` (`replaced`, `kept`, `excluded`), `RollbackReport` (`put_back`,
`removed`).

## internal/backupexcludes

Paquet séparé pour casser une dépendance circulaire (`siteops` ne peut pas importer `remotebackup`).

- `backupexcludes.Key` = `remote_backup_excludes` (clé de la table config, tableau JSON).
- `Encode(excludes)` : encodage JSON des exclusions (vide si aucune).
- `ForgetSite(ctx, tx, user)` : appelé par `siteops.DeleteSite` dans la transaction de suppression du site ;
  retire `/home/<compte>` et tout chemin dessous. Sans cela, l'enregistrement suivant des réglages serait
  refusé (exclusion qui ne vise plus un site) et un site recréé sous le même compte ne serait jamais
  sauvegardé. La migration `internal/store/sql/0021_remote_backup_orphan_excludes.sql` a nettoyé les exclusions
  orphelines existantes.

## internal/cloud : instantanés de la machine et ZFS

Fichiers : `cloud.go` (service, client `API`, réglages), `specs.go` (fournisseurs livrés), `hetzner.go`,
`vultr.go`, `digitalocean.go`, `aws.go` + `sigv4.go`, `gce.go`, `zfs.go`.

### Interface et description des fournisseurs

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

`cloud.Spec` décrit chaque fournisseur (clés config, vocabulaire de l'interface, commande CLI, fabrique
`New` ou `NewLocal`) ; `cloud.Specs(now)` rend la liste livrée, `cloud.SpecFor` en choisit un. Le panneau
enregistre les mêmes routes pour chacun (`internal/panel/cloud.go`).

| `Cloud` | Commande planifiée | Identifiant (clé config) | Clés de la tâche planifiée | Ce qui est photographié |
|---|---|---|---|---|
| `hetzner` | `hetzner:snapshot:create` | `hetzner_api_token` | `hetzner_automatic_snapshots`, `hetzner_snapshots_frequency`, `hetzner_snapshots_retention_period` | image `snapshot` du serveur (`servers/{id}/actions/create_image`) |
| `vultr` | `vultr:snapshot:create` | `vultr_api_key` | `vultr_automatic_snapshots`, `vultr_snapshots_frequency`, `vultr_snapshots_retention_period` | instantané de l'instance (description contenant son identifiant) ; pas de fréquence horaire |
| `do` | `do:snapshot:create` | `do_access_token` | `do_automatic_snapshots`, `do_snapshots_frequency`, `do_snapshots_retention_period` | droplet et ses volumes, noms suffixés `-wpanel` |
| `aws` | `aws:image:create` | `aws_access_key`, `aws_secret_access_key` | `aws_automatic_images`, `aws_images_frequency`, `aws_images_retention_period` | AMI sans redémarrage (`CreateImage`, SigV4), étiquettes `InstanceUid`, `Type`, `CreatedBy=wpanel` |
| `gce` | `gce:snapshot:create` | `gce_service_account_keys` (JSON) | `gce_automatic_snapshots`, `gce_snapshots_frequency`, `gce_snapshots_retention_period` | un instantané par disque de la VM, étiquettes `created_by`, `instance_uid`, `type` |
| `zfs` | `zfs:snapshot:create` | aucun | `zfs_automatic_snapshots`, `zfs_snapshots_frequency`, `zfs_snapshots_retention_period` | dataset qui contient `/home`, récursif |

Autres clés config : `cloud` (hébergeur de la machine, réglé dans Paramètres > Général ou par
`POST /admin/cloud-snapshots/provider`, `Service.SetCloud`) et `instance_uid` (16 caractères hexadécimaux créés
au premier besoin par `Service.InstanceUID`, qui marquent les images de ce panneau). Les identifiants des
hébergeurs sont chiffrés par le secret applicatif dans la table `config` (`CredField.Secret`, préfixe `enc:`), sauf
`aws_access_key`, qui n'est pas secret ; ils sont masqués à l'affichage (`Mask`, `MaskServiceAccount`) et dans le journal
d'audit (`AuditMask`). Illisibles (`app_secret` changé), ils sont à ressaisir : la page des réglages le dit
(`Settings.Unreadable`), les instantanés automatiques échouent avec une notification (`ErrCredentialsUnreadable`).

Réglages par défaut (`Service.Load`) : fréquence 12 h, rétention 7 jours. Valeurs proposées : `Frequencies`
(1, 3, 6, 12, 24 h) et `Retentions` (1, 3, 7, 14, 21, 30 jours).

### Appels aux API

`cloud.API.Do` : JSON, jeton Bearer, délai `DefaultTimeout` (30 s), une reprise après 3 s sur panne réseau,
5xx ou 429 ; toute réponse hors 2xx est une `*APIError` (`Unauthorized` pour 401/403). L'instance courante est
identifiée par le service de métadonnées (`cloud.Metadata` : `169.254.169.254` pour Hetzner, Vultr, DigitalOcean
et AWS en IMDSv2, `metadata.google.internal` avec `Metadata-Flavor: Google`). `Delete` n'accepte qu'un
instantané de cette instance (rend `nil, nil` sinon).

### Tâche planifiée (`Service.RunAutomatic`)

Lancée par chaque ligne `<fournisseur>:snapshot:create --frequency=N` du cron (`internal/cli/maintenance.go`,
`cloudSnapshotCreate`). Elle ne fait rien si le fournisseur n'est pas celui de la machine (ZFS : dataset
absent), si la création automatique est désactivée, sans identifiant, ou si N n'est pas la fréquence réglée.
Sinon : `Create(ctx, "", true)`, `taskstate.Succeeded(…, taskstate.CloudSnapshots)`, puis
`Clean(now − rétention)`. Échec : notification critique (sujets `CreateFailed` / `CleanFailed`, ou « Creating a
Snapshot failed » / « Cleaning Snapshots failed ») et `cloud.ErrFailed` (code 1). La rotation supprime aussi
les instantanés faits à la main par le panneau (L110), sauf pour ZFS, où seuls les noms `w3panel-auto-…`
sont purgés.

### ZFS

`cloud.ZFS` passe par `system.ZFS` → `packaging/libexec/w3panel-zfs` :

```sh
w3panel-zfs list              # zfs list -H -p -t snapshot -d 1 -o name,creation,used <dataset>
w3panel-zfs create <nom>      # zfs snapshot -r <dataset>@<nom>
w3panel-zfs destroy <nom>     # zfs destroy -r <dataset>@<nom>
```

Le dataset n'est jamais passé en argument : le script le lit par `findmnt --target /home` (code 3 si `/home`
n'est pas en ZFS). Seuls les noms `w3panel-[A-Za-z0-9._:-]{1,100}` sont acceptés
(`system.ZFSSnapshotNameRe`) ; les autres instantanés sont listés avec `DeleteProtected`. Nom par défaut
`w3panel-AAAAMMJJ-HHMMSS` (UTC), automatique `w3panel-auto-AAAAMMJJ-HHMMSS`. Disponibilité côté Go :
`cloud.HomeDataset("/proc/self/mounts", "/home")`. Jamais essayé sur une vraie machine (L164).

## Points d'entrée

### Commandes wpanelctl

Définitions dans `internal/cli/commands.go`, `internal/cli/maintenance.go` et `internal/cli/hostrebuild.go` ;
profils décrits dans [doc_cli.md](../api/doc_cli.md).

| Commande | Profil | Action |
|---|---|---|
| `db:backup [--ignoreDatabases='db1,db2'] [--retentionPeriod=7]` | wpanel | `backup.Databases.Backup` ; code 1 et notification « Local database dumps failed » si une base échoue (L94) |
| `db:export --databaseName=… --file=…` | root, compte du site | `backup.Dumps.Export` |
| `db:import --databaseName=… --file=…` | root, compte du site | `backup.Dumps.Import`, événement `SITE_DATABASE_IMPORT` |
| `remote-backup:create [--delay]` | wpanel | `remotebackup.Service.Run` |
| `remote-backup:key-file --path=/root/.config/rclone/keys/<nom>` | root | change `remote_backup_key_file` (SFTP par clé seulement), événement `REMOTE_BACKUP_KEY_FILE` |
| `site:restore:rollback --domainName=…`, `site:restore:discard --domainName=…` | root | règlent une restauration laissée en suspens |
| `hetzner:snapshot:create`, `vultr:snapshot:create`, `do:snapshot:create`, `aws:image:create`, `gce:snapshot:create`, `zfs:snapshot:create` (`--frequency=N`) | wpanel | `cloud.Service.RunAutomatic` |
| `host:rebuild [--no-restore]` | root | reconstruction, restauration des archives ([doc_sites.md](doc_sites.md)) |

### Pages du panneau (administration)

| Route | Gestionnaire (`internal/panel/`) |
|---|---|
| `GET/POST /admin/remote-backup` | `remoteBackupIndex` : choix du fournisseur ou redirection vers sa page |
| `GET/POST /admin/remote-backup/new/{provider}`, `…/edit/{provider}` | `remoteBackupForm` → `Service.Save` |
| `POST /admin/remote-backup/delete`, `POST /admin/remote-backup/create` | `Service.Delete`, `Service.Start` |
| `POST /admin/remote-backup/host-key` | `Service.FetchHostKeys` |
| `GET /admin/remote-backup/backups`, `…/backups/load` | catalogue (`Service.Catalogue`) et état de la dernière restauration |
| `GET/POST /admin/remote-backup/restore`, `GET …/restore/status` | `remoteBackupRestore` → `Service.StartRestore` ; état JSON |
| `GET /admin/cloud-snapshots`, `POST /admin/cloud-snapshots/provider` | accueil des instantanés, choix de l'hébergeur (`cloudsnapshots.go`) |
| `GET/POST /admin/<fournisseur>/settings`, `GET /admin/<fournisseur>/snapshots[/load]`, `GET/POST …/snapshot/create`, `POST …/snapshot/delete/{id}` | `cloud.go` ; AWS : `images`, `image/…` |

Les pages d'un hébergeur redirigent vers `/admin/cloud-snapshots` si la clé `cloud` ne le désigne pas
(`cloudGuard`) ; ZFS exige le dataset.

### API REST

Routes `/host/backups`, `/sites/{site}/backups…`, `/sites/{site}/restores`, `/host/backup-types`,
`/host/snapshots…`, `/host/snapshot-schedule` (`internal/api/routes/backups.go`,
`internal/api/routes/hostsnapshots.go`) ; portées sensibles `backups:download`, `backups:restore`,
`snapshots:write`. Description complète : [docs/fr/api/doc_api-rest.md](../api/doc_api-rest.md) et
[doc_api-rest.md](../api/doc_api-rest.md).

### Tâches cron (`packaging/cron/w3panel`, `/etc/cron.d/w3panel`)

| Horaire | Commande |
|---|---|
| 03:15 chaque jour | `nice -n 10 ionice -c2 -n7 wpanelctl db:backup --retentionPeriod=7` |
| 04:15 chaque jour | `w3panel db backup --dir /opt/w3panel/backups --keep 3` (base du panneau, voir [doc_modele-donnees.md](../donnees/doc_modele-donnees.md)) |
| 07:05 chaque jour | `wpanelctl tasks:check` (fraîcheur, voir [doc_supervision.md](doc_supervision.md)) |
| 1, 3, 6, 12 h et 02:xx | une ligne par fournisseur et par fréquence (`hetzner` à :05, `vultr` :10, `do` :15, `aws` :20, `gce` :25, `zfs` :30) |
| réglé dans le panneau | `/etc/cron.d/wpanel-rclone` (`remote-backup:create`), écrit par `RenderCron` |

Toutes les sorties partent au journal (`journalctl -t w3panel-cron`).

## Paramètres

Aucun paramètre propre aux sauvegardes dans `config.toml`, hormis `[database] path` (emplacement de
`remote-backup.lock`) et `[system] dry_run` (simulation). Tout le reste est dans la table `config`, réglé par
les pages d'administration :

| Clé | Valeurs | Réglée par |
|---|---|---|
| `remote_backup_storage_provider` | slug de `Providers` | Admin > Backups |
| `remote_backup_enabled` | `1` / `0` | idem |
| `remote_backup_frequency`, `remote_backup_execution_time` | `daily`, `3`, `6`, `12` ; heure 0–23 | idem |
| `remote_backup_retention_period` | `3`, `7`, `14`, `21`, `30`, `0` (jamais supprimé par le panneau) | idem |
| `remote_backup_storage_directory`, `remote_backup_excludes` | texte ; tableau JSON | idem |
| `remote_backup_age_recipient` | `age1…` (absent : archives en clair, pas d'archive système) | idem |
| `remote_backup_bucket`, `_region`, `_access_key`, `_secret_access_key`, `_space`, `_space_endpoint`, `_email`, `_service_account`, `_authentication_method`, `_host`, `_user`, `_port`, `_host_key`, `_password`, `_key_file`, `_refresh_token` | selon le fournisseur ; secrets préfixés `enc:` | idem ; `_key_file` aussi par `remote-backup:key-file` |
| `remote_restore_job` | JSON `RestoreJob` | restauration |
| `remote_restore_leftovers` | JSON compte → `Leftover` | restauration |
| `cloud`, `instance_uid`, clés des hébergeurs | voir le tableau des fournisseurs | Paramètres > Général, pages des hébergeurs |
| `timezone` | fuseau du serveur | page `/admin/instance/settings` (aussi `wpanelctl app:set:config-value`) ; fixe les dossiers `<date>/<heure>` des archives |

Le détail de chaque clé figure aussi dans [doc_configuration.md](../configuration/doc_configuration.md).

## Notifications, fraîcheur et audit

Notifications créées par `notify.Add` (envoi : [doc_supervision.md](doc_supervision.md)) :

| Sujet | Gravité | Origine |
|---|---|---|
| `Remote Backup failed: <domaine>` | critique | archive d'un site |
| `Remote Backup: database backup failed` (`: <domaine>` pour un site seul) | critique | dumps avant l'envoi |
| `Remote Backup: system backup failed` / `… not made` | critique / avertissement | archive système |
| `Remote Backup cleanup skipped.` / `Remote Backup cleanup failed.` | critique | rotation |
| `Remote Backup skipped` | avertissement | verrou pris (`remote-backup:create`) |
| `Refreshing Dropbox Access Token Failed` | critique | fournisseur Dropbox enregistré |
| `Restore completed: <domaine>` / `Restore failed: <domaine>` | information / critique | restauration |
| `Local database dumps failed` (`cli.DBBackupFailedSubject`) | critique | `db:backup` |
| sujets `CreateFailed` / `CleanFailed` des fournisseurs | critique | instantanés automatiques |

Fraîcheur (`internal/taskstate`, alerte après 48 h sans réussite) : `remote_backup` et `system_backup` (si la
sauvegarde distante est activée), `database_dumps`, `cloud_snapshots` (oublié quand la création automatique est
désactivée). `tasks:check` signale aussi « No backup outside this server » quand ni la sauvegarde distante ni aucun
instantané automatique chez un fournisseur n'est activé (`taskstate.CheckOffServer`).

Événements d'audit : `REMOTE_BACKUP_CREATE`, `REMOTE_BACKUP_EDIT`, `REMOTE_BACKUP_DELETE` (données de
`EventData`, sans secret, avec `encrypted`), `REMOTE_BACKUP_RESTORE`, `REMOTE_BACKUP_KEY_FILE`,
`REMOTE_BACKUP_RUN` (bouton « Create Backup »), `SITE_DATABASE_IMPORT`, `ADMIN_CLOUD_PROVIDER_UPDATE`, et pour les hébergeurs (`internal/panel/cloud.go`)
`CredEvent` (`HETZNER_API_TOKEN_UPDATE`, `AWS_ACCESS_KEYS_UPDATE`…),
`<EventPrefix>_<SNAPSHOTS|IMAGES>_SETTINGS_UPDATE`, `<EventPrefix>_<SNAPSHOT|IMAGE>_CREATE` et
`<EventPrefix>_<SNAPSHOT|IMAGE>_DELETE` (par exemple `ZFS_SNAPSHOT_CREATE`, `AWS_IMAGE_DELETE`).

## Limites connues

Voir [doc_limites-et-constats.md](../developpement/doc_limites-et-constats.md) :

- L102 : Dropbox ne peut pas être configuré ;
- L103, L204 : sauvegarde et restauration lancées depuis le panneau tournent dans son processus ; un arrêt
  brutal laisse une restauration non réglée ;
- L106, L184 : exclusions limitées aux dossiers des sites ; chemin SFTP pris depuis la racine du serveur ;
- L110, L111, L119, L120, L121 : rotation des instantanés, volumes DigitalOcean, noms GCE, `token_uri` de la clé
  GCE ;
- L164, L209, L108 : ZFS, plusieurs fournisseurs de stockage et API d'hébergeurs jamais essayés en réel ;
- L202 : un site supprimé ne se restaure pas (ses archives restent listées) ;
- L203 : clé SFTP lue par `ssh-keyscan`, empreinte à comparer par l'administrateur ;
- L372, L380 : retour arrière des bases (tables ajoutées gardées), ACL posées à la main non sauvegardées.

Justifications : G-067 (chiffrement, épinglage, restauration), G-154 (API par site), G-205 (secrets chiffrés),
G-267 (archive système, fraîcheur), G-372 (reprise), G-373 (archives et dumps incomplets retirés), G-374
(retour arrière) dans decisions.md.
