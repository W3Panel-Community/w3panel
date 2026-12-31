# Commandes système et opérations root

[English](../../en/modules/root-system.md) · **Français**

Ce document décrit comment W3Panel agit sur le système : l'exécuteur de commandes `internal/system`, le programme `w3panel-root` et ses contrôles (`internal/rootop`), les actions personnalisées des sites (`internal/siteshell`), le changement de propriétaire sans suivre les liens (`internal/chowntree`, `w3panel-chown-tree`), et leur mise en place par le paquet (sudoers, scripts de `/usr/lib/w3panel/libexec/`, `wpanelctl`).

Sommaire :

1. [Principe](#1-principe)
2. [internal/system : l'exécuteur et les listes fermées](#2-internalsystem--lexécuteur-et-les-listes-fermées)
3. [w3panel-root : le binaire](#3-w3panel-root--le-binaire)
4. [Sous-commandes de w3panel-root](#4-sous-commandes-de-w3panel-root)
5. [internal/rootop : les contrôles du côté root](#5-internalrootop--les-contrôles-du-côté-root)
6. [internal/siteshell : commandes d'un site](#6-internalsiteshell--commandes-dun-site)
7. [internal/chowntree et w3panel-chown-tree](#7-internalchowntree-et-w3panel-chown-tree)
8. [Mise en œuvre par le paquet](#8-mise-en-œuvre-par-le-paquet)
9. [Ajouter une opération root](#9-ajouter-une-opération-root)
10. [Limites et points d'attention](#10-limites-et-points-dattention)

## 1. Principe

Le panneau (`w3panel serve`), l'API (`w3panel-api`) et la CLI (`wpanelctl`) tournent sous le compte `wpanel`, jamais en root. Toute commande système passe par `system.Runner` (`internal/system`), qui n'accepte que des programmes d'une liste fermée, lancés sans shell, avec un délai obligatoire. Trois identités existent :

| Identité (`Cmd.As`) | Ligne exécutée (`Exec.Argv`) | Programmes permis |
|---|---|---|
| `system.AsPanel` (`""`) | `<programme> <args…>` | `UserPrograms`, `RootPrograms` et `PanelPrograms` (lecture seule) |
| `system.AsRoot` (`"root"`) | `sudo -n -- <programme> <args…>` | `RootPrograms` seulement |
| compte d'un site (ex. `n4wpd`) | `sudo -n -H -u <compte> -- <programme> <args…>` | `UserPrograms` et `RootPrograms` |

En root, `RootPrograms` ne contient que des programmes fixes de `/usr/lib/w3panel/libexec/`. Le principal est `w3panel-root`, qui remplace tous les programmes génériques (`useradd`, `usermod`, `systemctl`, `nginx`, `ufw`, `install`, `mv`, `rm`…) et refait lui-même tous les contrôles : ce que `wpanel` envoie n'est jamais cru sur parole (commentaire de paquet de `internal/rootop/account.go`).

```text
panneau / API / wpanelctl (wpanel)
  │  system.Exec.Run(ctx, Cmd{Program: system.ProgRoot, Args: ["account","site-login","n4wpd","shell"], As: AsRoot})
  │    validate : programme dans RootPrograms, nom et délai présents, pas de NUL
  ▼
sudo -n -- /usr/lib/w3panel/libexec/w3panel-root account site-login n4wpd shell
  │  /etc/sudoers.d/w3panel : W3PANEL_ROOT_COMMANDS
  ▼
w3panel-root (euid 0) → rootop.Host.Account(...)
  │    compte géré ? compte d'un site ? mode dans la liste ?   (refus : code 2, rien lancé)
  ▼
/usr/bin/gpasswd -a n4wpd w3panel-site-shell   (sans shell, PATH et LC_ALL fixes, dossier /)
```

## 2. internal/system : l'exécuteur et les listes fermées

Fichiers : `internal/system/system.go` (exécuteur), `commands.go` (constructeurs de commandes et listes), `lock.go` (verrous entre processus), `fake.go` (exécuteur des tests).

### 2.1 Types

| Type | Rôle |
|---|---|
| `Cmd` | commande à lancer : `Name` (libellé pour le journal et les erreurs, jamais les arguments), `Program` (chemin absolu), `Args`, `As`, `Stdin` (secrets, contenus de fichiers), `Timeout` (obligatoire), `OKCodes` (codes de succès, défaut `0`), `MaxOutput`, `Output` (sortie en flux, téléchargement d'une archive par l'API) |
| `Result` | `Stdout`, `Stderr`, `Code`, `Truncated` |
| `Error` | échec : `Name`, `Code`, `Stderr` (première ligne utile, 300 octets au plus), `TimedOut`, `Err` ; le message ne contient ni les arguments ni l'entrée |
| `Runner` | interface `Run(ctx, Cmd) (Result, error)`, implémentée par `Exec` et `Fake` |
| `Exec` | exécuteur réel : `Sudo` (chemin de sudo ; vide : `AsPanel` seulement), `RootPrograms`, `UserPrograms`, `DryRun`, `Log` |
| `Commander` | `Command(Cmd) (*exec.Cmd, error)` : commande préparée sans être lancée, mêmes contrôles (terminal du module Console) ; seul `Exec` l'implémente |
| `Fake` | enregistre les commandes (`Calls`) et rend des réponses prévues (`Responses`, par `Cmd.Name`) ; `OnRun` est appelé avant chaque commande |
| `File` | fichier à écrire par `WriteFile` |

`app.NewRunner` (`internal/app/app.go`) construit l'`Exec` du panneau, de l'API et de `wpanelctl` à partir de `system.sudo_path` et `system.dry_run` de la configuration (voir [doc_configuration.md](../configuration/doc_configuration.md)).

### 2.2 Contrôles et exécution (`Exec.validate`, `Exec.Run`)

`validate` refuse (erreur `system.ErrNotAllowed`) :

- une commande sans `Name` ou sans `Timeout` ;
- un programme qui n'est pas un chemin absolu canonique ;
- un argument contenant l'octet nul ;
- `/usr/bin/bash` en root ou sous `wpanel` (permis seulement sous le compte d'un site) ;
- en root, un programme absent de `RootPrograms` ; sous `wpanel`, un programme absent des trois listes ;
- sous un compte de site : un nom qui ne suit pas `^[a-z_][a-z0-9_-]{0,31}$`, un compte réservé (`root`, `wpanel`, `nobody`, `www-data`, `mysql`, `proftpd`, `varnish`, `nginx`, `redis`, `postgres`), un UID inférieur à 1000 ou égal à 65534 ;
- un changement d'identité sans sudo configuré.

`Run` lance ensuite le programme par `exec.CommandContext` avec le délai de `Cmd.Timeout`, le dossier `/`, l'environnement `PATH=/usr/sbin:/usr/bin:/sbin:/bin` et `LC_ALL=C.UTF-8`, et un groupe de processus à part (`Setpgid`). À l'expiration ou à l'annulation, la commande reçoit `SIGTERM` (sudo le relaie), puis `SIGKILL` 10 s après (`WaitDelay`). Les sorties sont gardées jusqu'à 16 Mio (`system.MaxOutput`, ou `Cmd.MaxOutput`). Le succès se juge sur le code de sortie (`OKCodes`), jamais sur la sortie d'erreur. En cas d'échec, `summarize` garde la première ligne non vide de la sortie d'erreur, en sautant les avertissements de nginx (`nginx: [warn] …`, forme datée, `[notice]`) tant qu'une autre ligne suit.

En simulation (`DryRun`), rien n'est lancé : le journal reçoit au niveau Info « simulation : commande non exécutée » avec le libellé, l'identité, le programme et les arguments (jamais l'entrée standard). Sinon chaque commande produit une ligne Debug « commande » (`commande`, `identité`, `code`, `durée_ms`).

`UndoContext(ctx)` donne le contexte d'un retour arrière : détaché de l'annulation de l'opération, borné à `UndoTimeout` (5 min).

Délais prédéfinis : `DefaultTimeout` (30 s), `LongTimeout` (90 s), `DeleteHomeTimeout` (14 min, `userdel -r` d'un gros site).

### 2.3 Listes fermées de programmes

| Liste | Fonction | Contenu |
|---|---|---|
| root | `system.RootPrograms()` | `w3panel-chown-tree`, `w3panel-root`, `w3panel-db-export`, `w3panel-db-import`, `w3panel-pg-export`, `w3panel-pg-import`, `w3panel-rclone`, `w3panel-journal`, `w3panel-logread`, `w3panel-zfs`, `w3panel-php`, `w3panel-postgresql`, `w3panel-nginx-modules`, `w3panel-clamav` (tous dans `/usr/lib/w3panel/libexec/`) |
| compte d'un site | `system.UserPrograms()` | `install`, `mv`, `rm`, `chmod`, `ln`, `cat`, `bash`, `cp`, `curl`, `tar`, `wp`, `realpath`, `ls`, `tail`, `find`, `base64`, `dd`, `mkdir`, `touch`, `test`, `bsdtar`, `gunzip`, `du`, `w3panel-restore-files`, `clamdscan`, `sha256sum`, `w3panel-logread` |
| `wpanel`, sans sudo | `system.PanelPrograms()` | `systemctl` (lecture d'état), `dpkg-query`, `apt-cache`, `apt-get` (simulation `-s` seulement), `apt-config`, `/usr/bin/phpX.Y` de 5.6 à 8.5 (liste des extensions intégrées) |

Les deux premières listes doivent correspondre exactement aux alias du sudoers : le test `TestSudoersMatchesAllowlist` (`internal/system/system_test.go`) compare `RootPrograms()` à `W3PANEL_ROOT_COMMANDS`, `UserPrograms()` à `W3PANEL_USER_COMMANDS`, et vérifie la règle `wpanel ALL=(%w3panel-sites, !root, !wpanel)`.

### 2.4 Constructeurs de commandes

Le reste du code ne construit jamais un `Cmd` vers `w3panel-root` à la main : il appelle un constructeur de `commands.go`, qui contrôle tôt les arguments (pour un message clair) avant que `w3panel-root` ne refasse le contrôle qui compte. Trois aides internes : `rootCmd(name, timeout, args…)` (`w3panel-root <domaine> …` en root), `accountCmd(name, timeout, stdin, args…)` (`w3panel-root account …`), `rootFileCmd(name, timeout, stdin, op, paths…)` (`w3panel-root file …`, chemins contrôlés par `CheckPath`).

| Famille | Constructeurs |
|---|---|
| comptes | `UserAdd`, `UserDel`, `GroupDel`, `KillUserProcesses`, `RemoveCrontab`, `ChangePassword` (mot de passe sur l'entrée standard), `SetHome`, `AccountLock`, `AccountFTPPlain`, `AccountSSHDeny`, `AccountSiteShell`, `AccountSitePassword`, `AccountSiteFTP`, `AccountSiteUmask`, `AccountSiteLogin`, `AccountSiteLogout`, `AccountSiteLimits`, `AccountSiteLimitsClear`, `AddWebServerToGroup`, `RemoveWebServerFromGroup` |
| services | `ServiceReload`, `ServiceRestart`, `ServiceEnableNow`, `ServiceDisableNow`, `ServiceLimits`, `SiteUnitWrite`, `SiteUnitRemove`, `Reboot`, `SetTimezone`, `ServiceIsActive` (lecture, sans sudo) |
| nginx et cache | `NginxTest`, `NginxLimits`, `CacheZones`, `CachePurge`, `CachePurgePage`, `NginxModulesSync`, `NginxModulesStatus`, `NginxModulesAudit` |
| sshd et ProFTPD | `SSHDTest`, `SSHDCheck`, `SSHDCheckSite`, `SSHDCheckDeny`, `SSHDConfig`, `SSHDReload`, `SSHDLimits`, `SSHDEffective`, `SSHDPenalties`, `SSHDClearPenalties`, `ProftpdTLS`, `ProftpdTLSEnsure`, `ProftpdLimits`, `ProftpdBans`, `ProftpdPermit`, `ProftpdMasquerade`, `FTPUsers`, `FTPKick` |
| pare-feu | `UfwStatus`, `Ufw`, `UfwAllow`, `UfwDeleteAllow` |
| fichiers | `WriteFile`, `FilePerm`, `Mkdir`, `Chmod`, `ChmodTree`, `Remove`, `Symlink`, `Move`, `CopyTree`, `ChownTree`, `RealPath`, `Readable`, `PruneOlderThan`, `Download`, `ExtractTarGz`, `SiteNginxLogDirCreate`, `SiteNginxLogFileCreate` |
| antivirus | `ClamAVInstallStart`, `ClamAVRemoveStart`, `ClamAVMode`, `ClamAVStatus`, `ClamAVInfo`, `ClamAVDaemon`, `ClamAVLMD`, `ClamAVListFiles`, `ClamdScan`, `ClamdScanStream`, `WPVerifyChecksums`, `AntivirusQuarantine`, `AntivirusRestore`, `AntivirusDelete`, `AntivirusPurge` |
| quotas, applications | `QuotaStatus`, `QuotaEnable`, `QuotaDisable`, `QuotaSet`, `QuotaReport`, `InstalledPackages`, `PackagePolicy`, `SimulateUpgrade`, `AppsUpgradeStart`, `AppsUpgradeStatus`, `AppsUpgradeLog`, `AptDailyTimer`, `AptPeriodicConfig` |
| PHP, PostgreSQL | `PHPVersionStart`, `PHPVersionStatus`, `PHPExtensionStart`, `PHPExtensionsApply`, `PHPPackageNames`, `PHPBuiltinModules`, `PostgreSQLInstallStart`, `PostgreSQLInstallStatus` |
| bases et sauvegardes | `DBExport`, `DBImport`, `PGExport`, `PGImport`, `RclonePath`, `RcloneObscure`, `RcloneTest`, `RcloneList`, `RclonePurge`, `RcloneSite`, `RcloneSystem`, `RcloneCatalog`, `RcloneDownload`, `RcloneDelete`, `RcloneFetch`, `RcloneHostKey`, `RestoreFilesSwap`, `RestoreFilesRollback`, `Journal`, `ZFS`, `SiteDiskUsage` |

`AddAccount` (comptes SSH, FTP et SFTP créés avant G-240) existe encore, mais `w3panel-root` refuse `add-ssh`, `add-ftp` et `add-sftp` (`TestAccountLegacyAddRemoved`) : selon son commentaire, elle ne sert plus qu'aux essais de `internal/siteusers`.

### 2.5 Écriture d'un fichier (`system.WriteFile`)

`WriteFile(ctx, runner, File{Path, Content, Mode, Owner, Group, As})` écrit de façon atomique :

- **en root** : une seule commande, `w3panel-root file write <chemin>`, contenu sur l'entrée standard ; `w3panel-root` choisit lui-même le mode et le propriétaire (`Mode`, `Owner`, `Group` ne sont alors qu'indicatifs) ;
- **sous `wpanel`** : `install -T -m <mode> /dev/stdin <fichier temporaire>` puis `mv -f -T` ;
- **sous un compte de site** : `install` d'un fichier vide, remplissage par `dd of=<temporaire>` (le tube de `wpanel` ne se rouvre pas sous un autre compte), puis `mv -f -T` ; le temporaire est retiré en cas d'échec.

`EchoContent(s)` ajoute le saut de ligne final que portent tous les fichiers générés.

### 2.6 Verrous entre processus (`lock.go`)

| Fonction | Fichier | Usage |
|---|---|---|
| `LockNginx(ctx)` | `/var/lib/w3panel/nginx.lock` (attente 2 min) | toute séquence « écrire la configuration de nginx, `nginx -t`, recharger, défaire » ; aussi pris par `w3panel-nginx-modules` |
| `LockFTPUsers(ctx)` | `/var/lib/w3panel/ftp-users.lock` (attente 1 min) | synchronisation des comptes FTPS (lecture de la base puis `proftpd users`) |
| `LockFile(ctx, path, create, wait)` | quelconque | verrou de fichier générique |

Les fichiers sont créés par `w3panel-setup` (`root:wpanel 0660`). Absents (tests, installation incomplète) : pas de verrou. Le verrou est porté par le contexte rendu : un appel imbriqué ne le reprend pas. À l'échéance : `system.ErrLockBusy`.

## 3. w3panel-root : le binaire

Source : `cmd/w3panel-root/main.go`, installé en `/usr/lib/w3panel/libexec/w3panel-root` (0755, `packaging/build-deb.sh`). Point d'entrée : `run(args, stdin, stderr, euid)`.

1. Refus (code 2) si l'UID effectif n'est pas 0, ou sans argument (message `usage`).
2. Construction d'un `rootop.Host` lisant `/etc/passwd` et `/etc/group`.
3. Choix du domaine par le premier argument, puis appel de la méthode de `rootop` (ou de `siteshell.Main`, `module.RootDispatch`, `Apps.Main`).
4. Une erreur est écrite sur la sortie d'erreur (`w3panel-root : <erreur>`) ; si le code était 0, il devient 1.

### 3.1 Lanceurs

| Lanceur | Variable | Comportement | Domaines |
|---|---|---|---|
| `takeOver` | `replace` | remplace `w3panel-root` par le programme (`execve`) : sortie et code rendus tels quels, signal d'arrêt reçu directement | `service`, `nginx test`, `firewall`, `timezone`, `proftpd`, `file`, `antivirus` (défaut de `Host.Run`) |
| `launch` | `fork` | lance, attend, rend le code ; sortie d'erreur héritée | `account`, `unit`, `nginx limits`, `cache`, `sshd`, `quota`, `proc` |
| `output` | `capture` | rend la sortie standard (1 Mio au plus) et le code | `Host.Capture` (`sshd -T`, `crontab -l`, `detect-virt`…) |
| `outputAll` | `combined` | sorties standard et d'erreur mêlées | `Host.Combined` (`quota`, `proc`) |
| `appsCommand` | `apps.Run` | sortie rendue et recopiée dans le journal de l'opération | `apps` |

Tous lancent le programme sans shell, dans `/`, avec l'environnement fixe `fixedEnv` (`PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `LC_ALL=C.UTF-8`), jamais celui reçu. Les domaines qui défont un fichier refusé (`sshd config`, `sshd limits`, `nginx limits`, `cache zones`) utilisent `launch` : avec `takeOver`, le contrôle (`sshd -t`, `nginx -t`) prendrait la place de `w3panel-root` et le retour arrière ne se ferait jamais.

### 3.2 Codes de sortie

| Code | Constante | Sens |
|---|---|---|
| 0 | | succès |
| 1 | `rootop.CodeNothing` | rien à faire (compte absent pour `kill`, `crontab-remove`, `site-limits-clear` ; fichier absent pour `file perm`) ; sinon erreur générique |
| 2 | `rootop.CodeRefused`, `system.RootRefusedCode`, `module.RootRefused` | opération refusée, rien n'a été lancé |
| 3 | `rootop.CodeBusy` | `apps` : une opération sur les paquets tourne déjà |
| autre | | code du programme lancé |

### 3.3 Modules compilés

`cmd/w3panel-root/modules.go` documente l'assemblage ; `modules_git.go` et `modules_console.go` importent `internal/modules/git` et `internal/modules/console` (étiquettes de construction `w3panel_nogit` et `w3panel_noconsole` pour les exclure). Leurs opérations root passent par `w3panel-root module <nom> <op> …` (voir [doc_modules-optionnels.md](doc_modules-optionnels.md)).

## 4. Sous-commandes de w3panel-root

Liste lue dans le code de dispatch (`cmd/w3panel-root/main.go` et les méthodes de `rootop.Host`). Le commentaire en tête de `main.go` est en retard sur cette liste (voir § 10). Presque tous les domaines refusent d'emblée un argument contenant un octet nul ou un saut de ligne (`rootop.cleanArgs`) ; `antivirus`, `timezone`, `proc`, `shell` et `module` valident leurs arguments par leurs propres formes fermées.

### 4.1 `account` (`rootop/account.go`)

Les arguments sont comptés exactement (`want(n)`). Les opérations visent un **compte géré** ou un **compte de site** (§ 5.1).

| Sous-commande | Rôle | Contrôles côté root |
|---|---|---|
| `add-site <compte>` | crée le compte d'un site : `useradd -m -k <squelette> -s /bin/bash -d /home/<compte> -c umask=027 -p ! -U -G w3panel-sites,w3panel-site-owners` | nom libre (`free` : pas réservé, pas privilégié, absent) ; groupe absent ; aucun fichier `/etc/cron.d/<compte>` ni `/etc/logrotate.d/<compte>` existant ; squelette fixe `SiteSkel` |
| `password <compte>` | `chpasswd`, entrée `<compte>:<mot de passe>\n` | compte géré ; entrée de 4 096 octets au plus, une seule ligne visant ce compte, sans caractère de contrôle |
| `delete <compte>`, `delete-home <compte>` | `userdel -f` ou `-rf` | compte géré ; absent = succès ; `delete-home` seulement si le dossier est `/home/<compte>` |
| `group-delete <groupe>` | `groupdel` | GID ordinaire ; groupe principal d'aucun compte ; membres restants : `www-data`, `nginx` ou comptes gérés |
| `kill <compte>` | sessions fermées (`pkill sshd`, `loginctl terminate-user`), `pkill -9 -u`, `systemctl reset-failed user@<uid>.service` | compte géré ; absent : code 1 |
| `crontab-remove <compte>` | `crontab -r -u`, copie gardée retirée | compte géré ; absent : code 1 |
| `ftp-home <compte> <dossier>` | `usermod -d` | compte FTP d'avant G-240 (shell `/bin/false`, groupe `ftp-user`) ; dossier canonique dans `/home/<site>` |
| `lock`, `unlock <compte>` | `usermod --expiredate 1` ou vide | compte SSH, SFTP ou FTP d'un site, jamais le compte du site |
| `ssh-deny <compte>` | même effet que `site-login <compte> off` | compte de site |
| `site-shell <compte> bash\|nologin` | `usermod -s` | compte de site ; rien lancé si déjà en place |
| `site-password <compte> yes\|no` | groupe `w3panel-site-password` ; `no` verrouille aussi le mot de passe (`usermod -L`) | compte de site ou compte SFTP d'avant |
| `site-ftp <compte> off\|ftps\|ftp` | retire le compte de `ftp-user` et `w3panel-ftp-plain` ; `off` coupe ses sessions ProFTPD | compte de site |
| `site-umask <compte>` | `usermod -c umask=027` | compte de site |
| `site-login <compte> off\|shell\|sftp` | groupes `w3panel-site-owners`, `w3panel-site-shell`, `w3panel-site-sftp` (retraits d'abord) ; `off` verrouille le mot de passe ; perte d'un droit : sessions coupées et crontab personnelle retirée (copie dans `/var/lib/w3panel/crontabs/<compte>.crontab`, 0600) | compte de site ; les trois groupes doivent exister |
| `site-limits <compte> <Mio> <%> <processus>` | `systemctl set-property -- user-<uid>.slice MemoryMax=… CPUQuota=… TasksMax=…` | compte de site ; bornes 128 à 1 048 576 Mio, 10 à 6 400 %, 32 à 100 000 processus |
| `site-limits-clear <compte>` | `systemctl revert -- user-<uid>.slice` | compte de site ; absent : code 1 |
| `site-logout <compte>` | sessions coupées sans changer la connexion | compte de site |
| `ftp-plain <compte> yes\|no` | groupe `w3panel-ftp-plain` | compte FTP d'avant G-240 |
| `web-group <compte>` | `usermod -a -G <compte> www-data` | compte de site |
| `web-ungroup <compte>` | `gpasswd -d www-data <compte>` (et `nginx`) | compte de site ; rien si déjà hors du groupe |

### 4.2 Services, nginx, pare-feu, fuseau (`rootop/service.go`, `siteunit.go`, `nginxlimits.go`, `cache.go`)

| Sous-commande | Rôle | Contrôles côté root |
|---|---|---|
| `service reload\|restart\|enable-now\|disable-now\|try-reload <unité>` | `systemctl reload`, `restart`, `enable --now`, `disable --now`, `try-reload-or-restart` | unité de `fixedUnits` avec l'opération permise, `phpX.Y-fpm` (reload, restart), PHP-FPM d'un site (`w3panel-php-fpm@<version>-<clé>.service` : pool présent et appartenant au compte d'un site), Redis ou Adminer SQLite d'un site (`w3panel-redis@<compte>`, `w3panel-adminer-sqlite@<compte>` : enable-now, restart, disable-now), porte d'application (`w3panel-app@<compte>.socket`, `w3panel-app-port@<compte>.socket` : enable-now, disable-now ; l'arrêt arrête aussi le `.service`) ; arrêt rejouable si le compte n'existe plus |
| `service limits <unité> <Mio> <%> <processus>` | `systemctl set-property` sur le PHP-FPM d'un site | unité PHP-FPM d'un site seulement ; mêmes bornes que `site-limits` |
| `service reboot` | `systemctl reboot` | aucun argument |
| `unit write\|remove <unité>` | écrit ou retire dans `/etc/systemd/system` l'unité propre à un site (et, pour PHP-FPM, son fichier principal ; le retrait efface aussi les limites posées par `service limits`), `daemon-reload` si un fichier change, `systemctl reenable` si le lien d'activation vise encore le modèle | nom reconnu par `parseSiteUnit` (PHP-FPM, Redis, porte et relais d'application) ; contenu calculé par root à partir des modèles de `packaging/systemd` intégrés au binaire, jamais reçu ; écriture : site existant |
| `nginx test` | `nginx -t` | aucune autre option |
| `nginx limits <connexions> <par visiteur> <par site>` | `worker_connections` de `/etc/nginx/nginx.conf`, `conf.d/w3panel-limits.conf`, `modules-enabled/99-w3panel-limits.conf`, puis `nginx -t` ; refus : tout est remis | 256 à 65 536 ; 0 ou 10 à 100 000 ; 0 ou 50 à 1 000 000 |
| `cache zones` | réécrit `/etc/nginx/conf.d/w3panel-cache.conf` (zones `fastcgi_cache_path` et jetons de purge), crée ou retire `/var/cache/nginx/w3panel/<clé>/` (`www-data`, 0700), puis `nginx -t` | entrée : une ligne `<clé> <domaine\|-> <taille Mio> <jeton>` par site, 2 Mio au plus, tailles 16 à 102 400 Mio ; dossiers parents à root, jamais des liens |
| `cache purge <clé> [<hôte> <chemin>]` | vide la zone d'un site, ou retire une page (clé `https<hôte><chemin>`) | clé, hôte et chemin de forme fermée |
| `firewall status\|enable\|disable` | `ufw status`, `ufw --force enable\|disable` | rien d'autre (ni `reset`, ni `default`) |
| `firewall allow\|check\|delete <tcp\|udp> <source> <ports>` | `ufw [--dry-run\|delete] allow proto … from … to any port …` | source littérale IPv4 ou IPv6 (adresse ou réseau, sans zone, jamais un nom) ; port ou plage `a:b` de 1 à 65 535 |
| `timezone set <fuseau>` | `timedatectl set-timezone` | nom de forme fermée, fichier ordinaire dans `/usr/share/zoneinfo` |

`fixedUnits` : `nginx` (reload, restart), `mariadb`, `postgresql`, `proftpd` (restart), `redis-server` (restart, disable-now), `ssh` (try-reload seulement), `w3panel-acmedns` (enable-now, disable-now, restart). Les services de W3Panel lui-même, `cron` et le reste du système n'y sont pas.

### 4.3 sshd et ProFTPD (`rootop/sftp.go`, `sshlimits.go`, `ftps.go`, `ftpusers.go`, `ftplimits.go`)

| Sous-commande | Rôle | Contrôles côté root |
|---|---|---|
| `sshd test` | `sshd -t` | |
| `sshd config` | rend `/etc/ssh/sshd_config.d/w3panel-sftp.conf` depuis le modèle du paquet, `sshd -t`, ancien fichier remis si refus | le panneau ne donne aucun texte ; rien écrit si à jour |
| `sshd check <compte>` | `sshd -T -C user=…` : enfermement et `internal-sftp` appliqués à un compte SFTP d'avant G-240 | compte SFTP géré |
| `sshd check-site <compte> off\|shell\|sftp`, `sshd check-deny <compte>` | `sshd -T -C` : refus (`DenyGroups`), clés lues dans `/etc/ssh/w3panel-keys/%u`, pas de tunnel, méthode d'authentification, enfermement selon le mode | compte de site ; groupes cohérents avec le mode |
| `sshd limits on\|off <essais> <pénalité s> <maximum s> [exemptions]` | `/etc/ssh/sshd_config.d/w3panel-limits.conf` (`MaxAuthTries`, `PerSourcePenalties`, exemptions), `sshd -t` | 3 à 10 ; 1 à 3 600 ; 60 à 86 400 ; 100 adresses au plus |
| `sshd effective`, `sshd penalties`, `sshd clear-penalties` | valeurs en vigueur (`sshd -T`), lignes du journal de `ssh.service` sur 25 h, relecture de sshd | |
| `proftpd tls on\|off\|ensure` | configuration FTPS (port 21 exigé ; `off` : FTP en clair en plus sur le port 2121), certificat recopié s'il a changé ; idempotent | module `mod_tls` présent (sinon refus, ou rien pour `ensure`) |
| `proftpd users` | réécrit `/etc/proftpd/w3panel-ftp.passwd` et `.group` (0600) depuis la liste reçue sur l'entrée standard ; comptes ignorés listés sur la sortie | chaque ligne contrôlée ; UID et GID lus dans `/etc/passwd` ; dossier vérifié sur le disque (absent, lien ou autre propriétaire : compte non écrit) |
| `proftpd kick <compte>.<nom>` | coupe les sessions d'un seul compte FTPS (lues par `ftpwho`), écrit leur nombre | compte de site ; nom de forme fermée (`ValidFTPAccountName`) ; chaque processus doit être un `proftpd` sous l'UID du site avant le `SIGTERM` |
| `proftpd limits on\|off <échecs> <fenêtre s> <durée s> [exemptions]`, `proftpd bans`, `proftpd permit <adresse>` | `mod_ban` (ProFTPD redémarré, jamais rechargé) ; bannissements en cours (`ftpdctl`) ; levée d'un bannissement | 3 à 20 ; 60 à 86 400 ; 60 à 86 400 |

### 4.4 Fichiers (`rootop/file.go`, `filecheck.go`, `vhost.go`)

| Sous-commande | Rôle |
|---|---|
| `file write <chemin>` | écrit le contenu reçu sur l'entrée standard (2 Mio au plus) après contrôle |
| `file check <chemin>` | même contrôle, sans rien écrire |
| `file remove <chemin>` | supprime (dossier : récursif) si la règle le permet |
| `file mkdir <chemin>` | crée un dossier géré (parents compris si la règle le dit) |
| `file perm <chemin>` | repose le mode et le groupe de la règle sur un fichier existant, contenu inchangé ; ouvert avec `O_NOFOLLOW` |
| `file rename <source> <cible>` | met en place `<fichier>.new` (certificat, clé) ou renomme le journal d'audit du pare-feu applicatif d'un site, sans écraser |
| `file proftpd-masquerade <adresse IPv4>` | pose `MasqueradeAddress` dans `/etc/proftpd/proftpd.conf` |

Le principe des règles est décrit au § 5.2.

### 4.5 Autres domaines

| Sous-commande | Rôle | Contrôles côté root |
|---|---|---|
| `apps start <paquet de référence> <empreinte>` | lance la mise à jour d'une application dans l'unité transitoire `w3panel-apps` (`systemd-run`), écrit l'identifiant sur la sortie | application connue d'`internal/appupgrade`, marquée `Upgradable` ; root relit les paquets installés, refait `apt-get -s`, refuse un ajout, un retrait, une version plus ancienne ou une empreinte différente ; aucune opération concurrente (`w3panel-apps`, `w3panel-php`, `w3panel-postgresql`, `w3panel-clamav`), sinon code 3 |
| `apps run <opération>` | exécution (lancée par `start`) | |
| `apps status`, `apps log <opération>` | dix dernières opérations en JSON ; fin du journal | état dans `/var/lib/w3panel/apps` (0700) |
| `antivirus quarantine <compte> <chemin relatif>` | copie le fichier dans `/var/lib/w3panel/quarantine/<compte>/<id>/` avec ses métadonnées, puis le retire du site | compte de site ; chemin sous `htdocs` ou `tmp` ; ouverture par `openat2` sans suivre de lien ; fichier ordinaire à un seul lien, appartenant au site |
| `antivirus restore\|delete <compte> <identifiant>` | remet le fichier à sa place (sans écraser, sans setuid ni setgid) ou supprime l'entrée | métadonnées relues par root |
| `antivirus purge` | retire les entrées de plus de 30 jours, écrit `<compte> <identifiant>` par entrée | |
| `quota status\|enable\|disable\|report` | état (`clé=valeur`), activation (option dans `/etc/fstab`, remontage, quotas allumés), désactivation, usage par compte | partition de `/home` lue par root ; ext4 seulement, jamais dans un conteneur |
| `quota set <compte> <Mio>` | seuil d'un site (0 : illimité), limite dure au-dessus | compte de site |
| `proc status\|hidepid\|nohidepid` | `/proc` monté avec `hidepid=invisible,gid=w3proc` (option dans `/etc/fstab`, copie `/etc/fstab.w3panel-proc`) | refusé si `SUDO_USER` vaut `wpanel` : réservé à `w3panel-setup` (`TestRunProcRootOnly`) ; rien dans un conteneur |
| `shell run` | actions personnalisées d'un site, demande JSON sur l'entrée (§ 6) | compte et dossier relus par root |
| `module <nom> <op> [args…]` | opération root d'un module compilé (`module.RootDispatch`) | module présent dans le binaire et opération déclarée par `RootOps()`, sinon code 2 |
| `extmodule install\|update <id> <version>`, `rollback\|start\|stop <id>`, `remove <id> [--purge]`, `logs <id> [lignes]` | modules externes officiels (`rootop/extmodule.go`) : compte `w3panel-mod-<id>`, code dans `/usr/lib/w3panel/modules/<id>/<version>`, unités tirées des modèles figés `packaging/systemd/w3panel-mod.*.in` ; index, signature et paquet sur l'entrée | identifiant valide et non réservé ; signature de l'index par les clés compilées, index pas plus ancien que le dernier accepté (date gardée par root), empreinte et taille du paquet, contenu du paquet (`internal/extmodule`) ; paquet sans index seulement si `/etc/w3panel/extmodule-allow-unsigned` est un fichier de root ; compte du même nom refusé s'il n'a pas la forme d'un compte de module ; retour arrière de toute installation ou mise à jour ratée ([doc_modules-externes.md](doc_modules-externes.md)) |

Le panneau lance `shell run` depuis `internal/panel/siteactions.go`, `module …` depuis `internal/cli/modules.go` et `internal/api/routes/modules.go`, et `extmodule …` depuis `internal/cli/extmodules.go`.

## 5. internal/rootop : les contrôles du côté root

### 5.1 Comptes gérés et comptes de site

Tout part de `Host.load()`, qui lit directement `/etc/passwd` et `/etc/group` (pas de NSS) dans une structure `accounts` (`users`, `groups`, `byGID`). Puis :

- `checkName` : nom conforme à `^[a-z_][a-z0-9_-]{0,31}$` et absent de `reserved` (`root`, `wpanel`, `www-data`, `mysql`, `postgres`, groupes de W3Panel, `wpanel-rclone`…) ;
- `accounts.managed(name)` : seule porte d'entrée sur un compte existant. Compte présent, UID et GID ordinaires (≥ 1000, ≠ 65534), membre de `w3panel-sites` (`SitesGroup`), membre d'aucun groupe de `rootGroups` (`root`, `sudo`, `admin`, `wheel`, `docker`, `lxd`, `incus-admin`, `libvirt`, `disk`, `shadow`) ;
- `accounts.site(name)` : compte géré dont le groupe principal porte le nom et dont le dossier est `/home/<nom>` ;
- `accounts.subAccount(name)` : compte géré qui n'est pas un compte de site (comptes d'avant G-240) ; `accounts.sftp(name)` : membre de `w3panel-sftp` ;
- `accounts.free(name)` et `PrivilegedName(name)` : un nouveau compte ne prend jamais le nom d'un groupe du système ou d'un service (`privilegedNames`, préfixes `debian-`, `systemd-`, `_`). Le panneau appelle `PrivilegedName` pour répondre « nom réservé » avant tout lancement.

Le groupe `w3panel-sites` n'est rempli que par `w3panel-root account add-site` et par `w3panel-setup` ; le sudoers n'autorise `wpanel` à changer d'identité que vers ses membres.

| Constante | Groupe | Rôle |
|---|---|---|
| `SitesGroup` | `w3panel-sites` | comptes gérés |
| `SiteOwnersGroup` | `w3panel-site-owners` | comptes de site ; refusés par sshd tant que leur connexion n'est pas ouverte |
| `SiteShellGroup`, `SiteSFTPGroup` | `w3panel-site-shell`, `w3panel-site-sftp` | connexion ouverte en shell, ou en SFTP seul |
| `SitePasswordGroup` | `w3panel-site-password` | mot de passe permis en SSH et SFTP |
| `FTPGroup`, `FTPPlainGroup` | `ftp-user`, `w3panel-ftp-plain` | comptes FTP d'avant G-240 |
| `SFTPGroup` | `w3panel-sftp` | comptes SFTP d'avant G-240 |
| `ProcGroup` | `w3proc` | exception de `hidepid` |
| `PanelGroup` | `wpanel` | groupe des vhosts et pools (0640) |

### 5.2 Fichiers gérés (`fileRules`)

`w3panel-root file` ne touche qu'aux chemins reconnus par la table `fileRules` (`rootop/file.go`), parcourue dans l'ordre par `resolve`. Chaque règle construit un `target` : mode, groupe (le propriétaire est toujours root), dossier ou non, parents, et deux fonctions facultatives : `check` (contrôle du contenu ; absente, l'écriture est refusée) et `removable` (absente, la suppression est refusée). Le panneau ne donne jamais le mode ni le propriétaire.

| Chemin | Mode | Contrôle du contenu |
|---|---|---|
| `/etc/nginx/sites-enabled/<clé>.conf`, `w3panel-panel-domain.conf` | 0640 `root:wpanel` | `checkVhost` (`vhost.go`) : au niveau du fichier seulement `server`, `map`, `upstream`, `limit_req_zone` ; journaux vers `off`, `/dev/null` ou `/var/log/w3panel/nginx/<compte d'un site>/` ; `include` limité aux `*_params` et au fichier du pare-feu applicatif du site ; certificat et clé du site seulement ; zones de cache du site seulement |
| `/etc/w3panel/php-fpm/<version>/<clé>.conf` | 0640 `root:wpanel` | `checkPool` : le pool est rendu de nouveau par `phpfpm.Build` à partir du compte nommé et de ses réglages, puis comparé à l'octet près |
| `/etc/cron.d/<compte>` | 0644 | `checkSiteCron` : chaque ligne lance sous le compte du fichier, seule variable `MAILTO=""` |
| `/etc/cron.d/wpanel-rclone` | 0644 | `checkBackupCron` : ligne fixe |
| `/etc/logrotate.d/<compte>` | 0644 | `checkLogrotate` : modèle du paquet rempli pour le compte |
| `/etc/nginx/ssl-certificates/<clé>.key[.new]`, `.crt[.new]` | 0600, 0644 | `checkPEM` : blocs PEM du type attendu seulement |
| `/etc/nginx/modsecurity/settings.conf`, `sites/<clé>.conf` | 0644 | `checkWAFSettings`, `checkWAFSite` |
| `/etc/nginx/basic-auth/<clé>` | 0640 `root:www-data` | `checkHtpasswd` |
| `/etc/nginx/cloudflare/ips`, `realip.conf`, `geo-ranges` | 0644 | `checkRanges` : plages de forme fixe ; adresse ou plage IPv4 ou IPv6 sous sa forme canonique, sans zone (`%…`) |
| `/etc/w3panel/redis/<compte>.conf` | 0644 | une ligne `MAXMEMORY=<n>mb` |
| `/etc/w3panel/php-forbidden-extensions`, `/etc/.wpanel_custom_domain` | 0644 | liste d'extensions ; nom de domaine |
| `/root/.config/rclone/rclone.conf`, `known_hosts[.candidate]` | 0600 | `CheckRcloneConf` (dont `key_file` limité à `/root/.config/rclone/keys`), `checkKnownHosts` |
| `/var/lib/w3panel/acme/.well-known/acme-challenge/<jeton>` | 0644 | jeton de défi |
| `/etc/ssh/w3panel-keys/<compte>` | 0644 | `CheckAuthorizedKeys` ; compte SFTP d'avant ou compte de site |
| `/etc/w3panel/app-ports/<compte>` | 0644 | `checkAppPort` : `APP_PORT=<1024..65535>` |
| `/var/log/w3panel/nginx/<compte>/`, `access.log`, `error.log` | 0750, 0640 `root:<compte>` | un journal se crée vide |

Les fichiers nommés par la clé d'un site (`<clé>` : son compte, ou son domaine tant qu'il n'est pas migré, `site.Site.FileKey`) ne se retirent que si la clé est un domaine ou le compte d'un site (`siteKey`) ; les pools orphelins d'un compte disparu peuvent aussi être retirés (`orphanKey`). L'écriture passe par un fichier temporaire du même dossier, renommé ensuite ; ces dossiers appartiennent à root, aucun compte ne peut y poser de lien.

### 5.3 Structures et erreurs

`rootop.Host` porte tout l'accès au système et se remplace dans les tests : `PasswdFile`, `GroupFile`, `ZoneinfoDir`, `Run`, `Capture`, `Combined`, `FSRoot` (préfixe des chemins), `Chown`, `Fchown`, `QuarantineDir`, `Now`, `Owner`, `Kill`. `rootop.Apps` fait de même pour `apps` (`StateDir`, `Self`, `FSRoot`, `Run`, `Now`, `Sleep`, `Wait`).

Une erreur de refus enveloppe `rootop.ErrRefused` (fonction `refuse`) et s'accompagne du code 2 : rien n'a été lancé ni modifié. Les messages restent en français et sont relus par le panneau (première ligne de la sortie d'erreur, `system.Error.Stderr`).

`Host.SiteAccount(name)` expose aux modules (`module.RootHost`) et à `siteshell` le compte d'un site, après les mêmes contrôles (`module.SiteAccount{Name, UID, GID, Home}`). `Host.TreeOwners` sert à `w3panel-chown-tree` (§ 7).

### 5.4 Tests de contrat

`internal/rootop/contract_test.go` vérifie que ce que le code du panneau produit aujourd'hui passe les contrôles de root : modèles de vhost (`TestContractVhostTemplates`), fichiers d'un site (`TestContractSiteFiles`), pare-feu applicatif (`TestContractWAF`), Cloudflare, sauvegarde distante, SFTP, fermeture SSH, porte d'application, cache, Login Protection SSH et FTP. Un changement de rendu refusé par root échoue donc dans la suite de tests et non sur un serveur. `cmd/w3panel-root/main_test.go` couvre le dispatch (`TestRunRefusals`, `TestRunDomains`, `TestRunApps`) et les lanceurs (`TestTakeOverReplacesProcess`, `TestOutputCapture`).

## 6. internal/siteshell : commandes d'un site

Fichiers : `internal/siteshell/siteshell.go`, `serve.go`. Le paquet lance des commandes shell saisies dans le panneau (actions personnalisées d'un site, commandes après la mise à jour d'un dépôt Git) sous le compte d'un site, jamais en root.

Chaîne : `internal/panel/siteactions.go` lance `w3panel-root shell run` avec une `siteshell.Request` JSON sur l'entrée standard :

```json
{"account": "n4wpd", "dir": "htdocs/example.com", "commands": "php artisan migrate --force", "php": "8.3", "timeoutSec": 300}
```

`siteshell.Main` :

1. `ReadRequest` : 16 Kio au plus, `CheckDir` (chemin relatif propre, 16 éléments au plus, ni `..` ni option déguisée), commandes normalisées (`NormalizeScript` : 4 096 octets et 50 lignes au plus, sans caractère de contrôle), version de PHP valide (`ValidPHP`).
2. `h.SiteAccount(req.Account)` : compte de site relu par root.
3. `WorkDir` : dossier réel (liens résolus) dans le dossier personnel du compte.
4. `PHPLink` : lien `php` vers la version du site dans `/run/w3panel-siteshell` (mis en tête du `PATH`).
5. `Run` : `systemd-run --wait --pipe --collect` sous l'UID et le GID du site, dans `user-<uid>.slice`, avec `sh -e -c` et `--expand-environment=no` (systemd 254 et plus : les commandes arrivent telles quelles au shell, systemd n'y remplace ni `${VAR}` ni `$$`) ; propriétés de confinement (`NoNewPrivileges`, `ProtectSystem=strict`, `ReadWritePaths` et `BindPaths` du seul dossier du site, `ProtectHome=tmpfs`, `PrivateTmp`, `PrivateDevices`, `ProtectProc=invisible`, `RestrictNamespaces`, `CapabilityBoundingSet=` vide, `IPAddressDeny` du service de métadonnées de l'hébergeur, `UMask=0027`, `RuntimeMaxSec` égal au délai, 10 s à 30 min).
6. Le résultat (`siteshell.Result`, fin de la sortie : 8 Kio, `TailBuffer`) sort en JSON. Un code non nul des commandes est une réponse normale.

`CleanOutput` retire les séquences d'échappement pour l'affichage. `Spec.Argv` donne la ligne complète de `systemd-run` (essais).

## 7. internal/chowntree et w3panel-chown-tree

`chowntree.Chown(base, rel, uid, gid)` change le propriétaire de `base/rel` et de tout son contenu sans jamais suivre un lien : `base` est ouvert avec `O_PATH|O_NOFOLLOW`, `rel` par `openat2` avec `RESOLVE_BENEATH`, `RESOLVE_NO_SYMLINKS`, `RESOLVE_NO_MAGICLINKS`, `RESOLVE_NO_XDEV`, puis tout se fait par descripteurs et appels `*at`. Les fichiers à plusieurs liens physiques et les autres systèmes de fichiers sont ignorés (`Result.Skipped`). `rel` absolu, vide ou contenant un octet nul : `ErrOutside`.

`cmd/w3panel-chown-tree/main.go` :

```sh
w3panel-chown-tree <propriétaire> <groupe> <compte du dossier> <chemin relatif>
```

Contrôles : trois noms de compte conformes et non réservés ; le compte du dossier est le propriétaire ou le groupe ; `rootop.Host.TreeOwners` exige un propriétaire géré, un groupe qui est celui d'un compte de site, et un dossier `/home/<compte>` appartenant à l'un des deux. Codes : 2 (refus), 3 (chemin absent), 1 (autre erreur). Côté panneau : `system.ChownTree`.

## 8. Mise en œuvre par le paquet

### 8.1 Sudoers (`packaging/sudoers/w3panel`)

Installé en `/etc/sudoers.d/w3panel` (0440) par `packaging/build-deb.sh`, avec une copie de référence dans `/usr/share/w3panel/sudoers/w3panel`. Trois règles :

```text
Defaults:wpanel env_reset
wpanel ALL=(root) NOPASSWD: W3PANEL_ROOT_COMMANDS
wpanel ALL=(%w3panel-sites, !root, !wpanel) NOPASSWD: W3PANEL_USER_COMMANDS
ALL ALL=(root) NOPASSWD: /usr/bin/wpanelctlWrapper
```

`W3PANEL_ROOT_COMMANDS` et `W3PANEL_USER_COMMANDS` reprennent exactement `system.RootPrograms()` et `system.UserPrograms()` (§ 2.3). Le fichier évite les réglages inconnus de sudo-rs (Ubuntu 25.10 et suivantes), qui refuserait tout le fichier.

`packaging/w3panel-setup` contrôle le fichier à chaque installation et mise à jour : `visudo -cf` ; s'il est absent ou refusé, la copie de référence le remplace (l'ancien est gardé dans `/var/lib/w3panel/sudoers-w3panel.refuse`) ; si la référence est aussi refusée, l'installation s'arrête. Un fichier modifié sur le serveur et gardé par dpkg déclenche un avertissement s'il n'autorise pas `w3panel-root` ou s'il autorise encore un programme générique en root.

### 8.2 Programmes de `/usr/lib/w3panel/libexec/`

| Programme | Source | Sous-commandes | Contrôles notables |
|---|---|---|---|
| `w3panel-root` | `cmd/w3panel-root` | § 4 | § 5 |
| `w3panel-chown-tree` | `cmd/w3panel-chown-tree` | § 7 | § 7 |
| `w3panel-db-export`, `w3panel-db-import` | `packaging/libexec/` (bash) | `<base> <fichier> <utilisateur> <gz\|plain>`, puis `strict` (import seulement, facultatif) | identifiants SQL sur l'entrée standard ; fichier lu ou écrit sous le compte du site (`runuser`) ; import par `mariadb --sandbox` avec un compte temporaire |
| `w3panel-pg-export`, `w3panel-pg-import` | `packaging/libexec/` | mêmes arguments | connexion sur l'entrée standard, mot de passe par `PGPASSWORD` seulement |
| `w3panel-rclone` | `packaging/libexec/` | `obscure`, `test`, `ls`, `purge`, `site`, `system`, `catalog`, `fetch`, `download`, `delete`, `hostkey` | archives limitées au site visé ; clé `age` sur l'entrée standard |
| `w3panel-journal` | `packaging/libexec/` | `<unité> <lignes>` | unités `w3panel`, `w3panel-api`, `w3paneld`, `w3panel-adminer`, `nginx`, `mariadb`, `postgresql`, `redis-server`, `proftpd`, `phpX.Y-fpm` ; 1 à 1 000 lignes |
| `w3panel-logread` | `cmd/w3panel-logread` | `query`, `count`, `export`, `since`, `follow` ; demande en JSON sur l'entrée standard | jamais de chemin reçu ; root : journald, fichiers du système et erreurs nginx des sites ; compte d'un site : ses erreurs nginx et PHP ; fichiers ouverts sans suivre de lien ([doc_journaux.md](doc_journaux.md)) |
| `w3panel-zfs` | `packaging/libexec/` | `list`, `create <nom>`, `destroy <nom>` | dataset lu par le script (`findmnt` sur `/home`) ; noms `w3panel-…` seulement |
| `w3panel-php` | `packaging/libexec/` | `status`, `start\|run install\|remove X.Y`, `start\|run ext-install\|ext-remove X.Y <nom>`, `extensions`, `default-pool` | versions 5.6 à 8.5 ; unité transitoire `w3panel-php` ; simulation d'apt avant une extension |
| `w3panel-postgresql` | `packaging/libexec/` | `status`, `start\|run install\|client`, `hba` | aucun argument variable |
| `w3panel-nginx-modules` | `packaging/libexec/` | `sync`, `disable`, `status`, `audit <domaine>` | verrou de nginx ; règles retirées si `nginx -t` les refuse |
| `w3panel-clamav` | `packaging/libexec/` | `status`, `info`, `start install <mode>`, `start remove`, `mode`, `daemon`, `lmd`, `config` | modes et actions en liste fermée ; code 3 si une opération tourne |
| `w3panel-php-fpm` | `packaging/libexec/` | `<version>-<clé>`, `check <version>-<clé>` | **pas** dans le sudoers : programme de l'unité modèle `w3panel-php-fpm@.service` ; les unités propres aux sites (`w3panel-root unit write`) lancent `php-fpm` directement |
| `w3panel-restore-files`, `w3panel-acmedns` | `cmd/` | | voir [doc_sauvegardes.md](doc_sauvegardes.md) et [doc_certificats.md](doc_certificats.md) |


### 8.3 wpanelctl

`/usr/bin/wpanelctl` (`packaging/bin/wpanelctl`) lance `sudo -n /usr/bin/wpanelctlWrapper "$@"`. Le wrapper (`packaging/bin/wpanelctlWrapper`), en root, lit le dossier de l'appelant (`pwd -P`), passe dans `/` et lance `runuser -u wpanel -- /usr/bin/env WPANELCTL_PWD=<dossier> /usr/lib/w3panel/wpanelctl "$@"`. La CLI (`app.RunCtl`) lit l'appelant dans `SUDO_USER` et en déduit ses commandes permises. Tout ce qui demande root passe ensuite par `sudo` et `w3panel-root`, comme pour le panneau. Rôles, profils et constats ouverts (W1 à W6) : [docs/fr/api/doc_cli.md](../api/doc_cli.md) ; commandes : [doc_cli.md](../api/doc_cli.md).

## 9. Ajouter une opération root

Étapes suivies par le code existant :

1. Dans `internal/rootop`, ajouter la méthode (ou le cas dans le `switch` de la méthode du domaine) : nombre d'arguments exact, `cleanArgs`, valeurs en liste fermée ou bornées, comptes contrôlés par `managed` ou `site`, programme désigné par une constante `prog…` à chemin absolu, retour `CodeRefused` avec `refuse(…)` sur tout refus.
2. Pour un nouveau domaine, ajouter le `case` dans `run` (`cmd/w3panel-root/main.go`) et choisir le lanceur (`fork` si un contrôle doit être attendu pour défaire).
3. Dans `internal/system/commands.go`, ajouter le constructeur qui contrôle tôt les arguments et appelle `rootCmd`, `accountCmd` ou `rootFileCmd`.
4. Un nouveau fichier écrit en root : une règle dans `fileRules` avec son `check`, et un cas dans `contract_test.go` qui fait passer le rendu réel du panneau.
5. Un nouveau programme root : l'ajouter à `RootPrograms()` **et** à `W3PANEL_ROOT_COMMANDS` du sudoers (sinon `TestSudoersMatchesAllowlist` échoue), puis à `packaging/build-deb.sh`.
6. Écrire les essais de refus (compte non géré, argument hors liste) dans `internal/rootop/*_test.go` et `cmd/w3panel-root/main_test.go`.

## 10. Limites et points d'attention

- Ce que `w3panel-root` et les programmes de `libexec` acceptent reste à la portée d'un compte `wpanel` compromis (écrire un vhost contrôlé, redémarrer un service de la liste, ouvrir un port), et `bash` sous l'identité d'un compte de site lui donne ce compte : L243 et L245 de [doc_limites-et-constats.md](../developpement/doc_limites-et-constats.md).
- Le commentaire en tête de `cmd/w3panel-root/main.go` cite encore `account add-ssh`, `add-ftp`, `add-sftp` (refusés) et `sshd config yes|no` (le code attend `sshd config` sans argument), et ne cite pas `unit`, `cache`, `nginx limits`, `service limits`, `module` ni la plupart des opérations `account site-*`. La liste du § 4 suit le code.
- Le commentaire de `internal/rootop/cache.go` décrit l'entrée de `cache zones` sur trois champs ; `parseCacheZones` en exige quatre (`<clé> <domaine|-> <taille Mio> <jeton>`), comme `system.CacheZones` et `rootop.CacheZoneLine`.
- `docs/fr/architecture/doc_vue-ensemble.md` dit la création des comptes SSH, SFTP et FTP d'avant G-240 « encore connue » de `w3panel-root` ; le code la refuse (`TestAccountLegacyAddRemoved`).
