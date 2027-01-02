# Sites : création, exploitation et suppression

[English](../../en/modules/sites.md) · **Français**

Ce document décrit les paquets qui créent, modifient, suspendent et suppriment les sites hébergés, ainsi que les
ressources qui leur servent de modèles (`resources/vhost-templates`, `resources/page-cache`, `resources/etc/skel`,
`resources/etc/php/pool.conf`) et les unités systemd des sites (`packaging/systemd`). Les certificats des sites
sont décrits dans [doc_certificats.md](doc_certificats.md), le pare-feu applicatif et les protections dans
[doc_securite-sites.md](doc_securite-sites.md), les bases SQL dans [doc_bases-sql.md](doc_bases-sql.md), les
opérations root (`w3panel-root`, `internal/rootop`, `internal/system`) dans
[doc_systeme-root.md](doc_systeme-root.md).

À lire en complément : [doc_flux.md](../architecture/doc_flux.md) (création d'un site pas à pas).

Sommaire :

1. [Vue d'ensemble](#1-vue-densemble)
2. [Paquets](#2-paquets)
3. [Unités systemd des sites](#3-unités-systemd-des-sites)
4. [Écarts relevés et limites connues](#4-écarts-relevés-et-limites-connues)

## 1. Vue d'ensemble

### 1.1 Types de sites

Le type est la colonne `site.type` (constantes `site.TypePHP`… de `internal/site/site.go`).

| Type | Valeur | Modèle de vhost | Ce qui tourne pour le site | Réglages en base |
|---|---|---|---|---|
| PHP | `php` | au choix (« Application » : `Generic`, `WordPress`, `Laravel`, `Symfony`…) | PHP-FPM propre au site | `php_settings` |
| Statique | `static` | `Static` | rien (nginx seul) | — |
| Node.js | `nodejs` | `Nodejs` | l'application du client (lancée par lui) derrière une porte systemd | `nodejs_settings` |
| Python | `python` | `Python` | idem | `python_settings` |
| Proxy inverse | `reverse-proxy` | `ReverseProxy` | rien ; nginx relaie vers `site.reverse_proxy_url` | colonne `reverse_proxy_url` |

Un site WordPress est un site PHP créé avec le modèle `WordPress`, plus une base SQL et l'installation de
WordPress par WP-CLI (`sitecreate.CreateWordPress`).

### 1.2 Un site sur le disque

Exemple : domaine `exemple.fr`, compte `exemplefr`, PHP 8.3. `<clé>` est le nom des fichiers du site (§1.3).

| Élément | Emplacement | Propriétaire, mode | Écrit par |
|---|---|---|---|
| Compte Linux et groupe du même nom | `/etc/passwd`, `/etc/group` ; membre de `w3panel-sites` et `w3panel-site-owners` ; shell `/bin/bash`, mot de passe `!`, GECOS `umask=027` | — | `w3panel-root account add-site` (`useradd -m -k <squelette> -U -G …`, `internal/rootop/account.go`) |
| Dossier du site | `/home/exemplefr/` copié depuis `resources/etc/skel/site-user` : `htdocs/`, `logs/php/error.log`, `tmp/`, `backups/databases/`, `.ssh/authorized_keys`, `.ssh/config`, `.bashrc`, `.profile` | compte du site ; fichiers 640, dossiers 750, `.ssh` 700 et ses fichiers 600 | `useradd`, puis `chmod` sous le compte (`sitecreate.resetPermissions`) |
| Racine web | `/home/exemplefr/htdocs/exemple.fr[/<dossier du modèle>]` (`site.root_directory`, relatif à `htdocs`) | 750 | `install -d` sous le compte |
| Journaux nginx | `/var/log/w3panel/nginx/exemplefr/` (`system.SiteNginxLogDir`), lien `~/logs/nginx` | root:exemplefr 0750 | `w3panel-root` |
| Rotation des journaux | `/etc/logrotate.d/exemplefr` (gabarit `resources/etc/logrotate/template`, `{{user}}`, `{{group}}`) | root 0644 | `w3panel-root file write` |
| Certificat | `/etc/nginx/ssl-certificates/<clé>.key` et `.crt` | root, 0600 et 0644 | voir [doc_certificats.md](doc_certificats.md) |
| Vhost nginx | `/etc/nginx/sites-enabled/<clé>.conf` | root:wpanel 0640 (mode fixé par la règle de `internal/rootop/file.go`) | `siteops.Ops.ApplyVhost` |
| Pool PHP-FPM | `/etc/w3panel/php-fpm/8.3/<clé FPM>.conf` | root:wpanel 0640 | `siteops.Ops.CreatePool` |
| Fichier principal PHP-FPM | `/etc/w3panel/php-fpm-main/8.3-<clé FPM>.conf` | root 0644 | `w3panel-root unit write` (`phpfpm.MainConf`) |
| Unité PHP-FPM | `/etc/systemd/system/w3panel-php-fpm@8.3-<clé FPM>.service` | root 0644 | `w3panel-root unit write` (`rootop.PHPFPMSiteUnit`) |
| Socket PHP-FPM | `/run/php/w3panel-exemplefr-8.3.sock` (`phpfpm.SocketPath`) | `www-data`, 0660 | PHP-FPM |
| Porte d'une application | `/run/w3panel-app/exemplefr.sock` ; socket de l'application `/home/exemplefr/run/app.sock` ; port du mode port dans `/etc/w3panel/app-ports/exemplefr` | root:www-data 0660 | systemd (§3) |
| Redis du site (option) | `/etc/w3panel/redis/exemplefr.conf`, socket `/run/w3panel-redis/exemplefr/redis.sock` | — | `siteredis` |
| Cache de pages (option) | `~/.wpanel-cache/controller.php` et `settings.json` ; zone `/var/cache/nginx/w3panel/<clé>/` ; `/etc/nginx/conf.d/w3panel-cache.conf` | compte du site 750/640 ; `www-data` 700 ; root 600 | `pagecache` |
| Tâches cron | `/etc/cron.d/exemplefr` | root:wpanel 0640 | `cronjobs` |
| Clés SSH du compte | `/etc/ssh/w3panel-keys/exemplefr` (`siteusers.SiteKeysFile`) | root | `siteusers` |
| Verrou du site | `/var/lib/w3panel/site-locks/exemplefr.lock` | dossier root:wpanel 0770 | `sitelock` |

Le site ne dépend pas du panneau pour servir : nginx, l'unité PHP-FPM et les portes sont des unités propres au
site dans `/etc/systemd/system`, qui ne lancent que des programmes de la distribution (sauf la porte du mode port,
L365). Les échanges entre processus sont dans [doc_flux.md](../architecture/doc_flux.md#flux-de-communication).

### 1.3 Nom des fichiers : `FileKey` et `FPMKey`

`site.Site.FileKey()` nomme le vhost, le certificat, le basic auth, les fichiers du pare-feu applicatif et la zone
du cache ; `site.Site.FPMKey()` nomme le pool, le fichier principal et l'unité PHP-FPM. Chacun vaut le **compte**
du site si l'indicateur correspondant est vrai (`site.names_by_account`, `site.fpm_by_account`, migration 39), sinon
le **domaine principal**. Un compte n'a jamais de point, un domaine toujours : les deux formes ne se confondent pas.

- Tout site créé par `sitecreate.Create` naît avec les deux indicateurs à 1.
- `wpanelctl site:names:migrate` (lancé par `packaging/w3panel-setup` à chaque mise à jour) fait passer
  `FileKey` au compte (`sitenames.Migrator`).
- `FPMKey` passe au compte au prochain changement de version de PHP (`siteops.Ops.UpdatePHPSettings`) ou au
  changement de domaine principal (`siteops.Ops.MakePrimary`, qui appelle `fpmToAccount`).

### 1.4 Données en base

Base du panneau `db.sq3` (modèle complet : [doc_modele-donnees.md](../donnees/doc_modele-donnees.md)).

| Table | Contenu | Paquet qui écrit |
|---|---|---|
| `site` | type, domaine principal, compte (`user`), racine, modèle de vhost **rendu partiellement** (`vhost_template`), modèle choisi (`application`), indicateurs `names_by_account`, `fpm_by_account`, `varnish_cache` (cache de pages présent), `allow_traffic_from_cloudflare_only`, `reverse_proxy_url`, `certificate_id`, `suspended_at`, `suspended_by` | `sitecreate`, `siteops` |
| `php_settings`, `nodejs_settings`, `python_settings` | réglages du type (version, limites PHP, port, `app_socket`, `nodejs_version` d'un site PHP) | `sitecreate`, `siteops` |
| `certificate` | certificats du site (clé comprise, chiffrée) | `sitecreate`, `certs` |
| `user_sites` | rattachement des comptes du panneau (rôle Client) aux sites | panneau |
| `w3panel_site_domain` | domaines associés (`name`, redirection) | `siteops` (via `sitedomain`) |
| `w3panel_site_limits` | limites propres (mémoire, processeur, tâches, disque) | `siteops` |
| `w3panel_site_login`, `w3panel_site_access`, `w3panel_ftp_account` | connexion du compte, accès SSH/SFTP/FTP, comptes FTPS supplémentaires | `siteusers` |
| `cron_job` | tâches cron | `cronjobs` |
| `w3panel_site_action` | actions personnalisées | `siteaction` |
| `w3panel_site_page_cache` | réglages du cache de pages, jeton de purge | `pagecache` |
| `w3panel_site_redis`, `w3panel_site_redis_limit` | Redis activé, limite propre | `siteredis` |
| `vhost_template` | modèles de vhost (système et personnalisés) | `vhosttpl` |
| `config` | réglages globaux : `site_limits_default_*`, `php_versions_disabled`, `page_cache_default_size_mib`, `redis_default_max_memory_mb`, `web_access_exec_repaired`, `host_rebuild_journal`, accès par défaut des sites | divers |

Les lignes liées à un site partent avec lui (`ON DELETE CASCADE`, vérifié par `TestSiteTablesCascade`).

### 1.5 Principes communs

- **Système d'abord, base ensuite.** Chaque opération change le serveur, puis écrit en base seulement si tout a
  réussi ; si l'écriture en base échoue, l'état système précédent est remis (`siteops.Ops.Suspend`,
  `UpdateVhostTemplate`, `applyAliases`, `pagecache.Service.switchTo`).
- **Vhost contrôlé.** `siteops.Ops.ApplyVhost` écrit le vhost, lance `nginx -t`, recharge nginx ; en cas d'échec,
  l'ancien fichier est remis (ou le nouveau retiré) et nginx rechargé de nouveau s'il l'avait été.
- **Annulation hors du contexte de la requête.** Les retours arrière passent par `system.UndoContext` : une requête
  annulée ou un arrêt du panneau défait quand même ce qui a été fait (limite L370).
- **Trois verrous.**

  | Verrou | Fichier | Portée | Attente |
  |---|---|---|---|
  | Créations de site | `<dossier de db.sq3>/site-create.lock` (`sitecreate.LockFileName`) | une création à la fois, panneau, API et CLI confondus | 15 min (`CreateLockWait`) |
  | Configuration nginx | `system.NginxLockFile` (`system.LockNginx`) | une séquence « écrire, `nginx -t`, recharger » à la fois | `system.NginxLockWait` |
  | Site | `/var/lib/w3panel/site-locks/<compte>.lock` (`sitelock`) | une opération longue par site | 5 s (`sitelock.Wait`), puis `sitelock.ErrBusy` |

- **Exécution.** Toute commande passe par `system.Runner` (`internal/system`) : en root par `w3panel-root`, ou
  sous le compte du site par `sudo -u` (champ `As` de `system.Cmd`). Aucun paquet de ce document ne lance de shell
  avec un texte construit : les scripts sont fixes et les valeurs passent en arguments (`siteops.NvmScript`,
  `webaccess/apply.sh`).

### 1.6 Cycle de vie

```text
création (sitecreate.Create) ──► en service ──► modifications (siteops, pagecache, siteusers, cronjobs…)
                                     │  ▲
                        Suspend      ▼  │  Reactivate
                                  suspendu (vhost 503)
                                     │
                                     ▼
                       suppression (siteops.Ops.DeleteSite)
```

**Création** (`sitecreate.Creator.Create`, détail commande par commande dans
[docs/fr/architecture/doc_flux.md](../architecture/doc_flux.md)). Sous le verrou des créations, la demande est validée
de nouveau (`ErrTaken` si le domaine ou le compte vient d'être pris), puis chaque étape empile son annulation
(`undoStack`) :

1. compte (`w3panel-root account add-site`) ; limites de la tranche utilisateur (`Ops.ApplyUserLimits`) et seuil
   de disque par défaut s'il y en a un (`Ops.ApplyDiskQuota`) ;
2. dossier et fichiers des journaux nginx, lien `~/logs/nginx` ;
3. racine web, `/etc/logrotate.d/<compte>` ;
4. selon le type : `index.php` ou `index.html` (640) ; nvm copié dans `~/.nvm` puis `nvm install` (Node.js) ;
   `~/.python_version` (Python) ; porte de l'application (`Ops.EnableAppProxy` en mode socket, `Ops.EnableAppGate`
   en mode port) ;
5. certificat auto-signé (RSA 4096, 365 jours, `Creator.selfSigned`) sous `/etc/nginx/ssl-certificates/<compte>.*` ;
6. site PHP : pool, unité et service PHP-FPM (`Ops.CreatePool`) ; si le modèle a des réglages de cache
   (`varnishCacheSettings`), contrôleur et `settings.json` du cache de pages écrits, cache désactivé ;
7. vhost rendu, `nginx -t`, rechargement (`Ops.ApplyVhost`) ;
8. modes 640/750 sous le compte, ACL de nginx (`webaccess.Service.Apply`) ;
9. connexion SSH/SFTP du compte selon les accès par défaut (`siteusers.Service.ApplyShell`, `OpenLogin`) ;
10. une seule transaction : `site`, `php_settings` / `nodejs_settings` / `python_settings`,
    `w3panel_site_page_cache`, `certificate`, connexion du compte (`Creator.persist`, qui refait le contrôle des
    noms par `sitedomain.CheckAll` dans la transaction).

Si une étape échoue, l'annulation défait tout dans l'ordre inverse et l'erreur est rendue (jointe à celle de
l'annulation si elle échoue aussi). Après l'enregistrement, trois étapes sont faites « au mieux » et n'échouent
pas la création (simple ligne au journal) : réécriture des comptes FTPS (`SyncFTPUsers`), pare-feu applicatif selon
le mode des nouveaux sites (`applyDefaultWAF`), limite des tentatives de connexion pour un site WordPress
(`applyDefaultLoginLimit`).

**Modification.** Chaque réglage passe par une méthode qui prend le verrou du site et relit son état
(`site.Repo.Lock`), applique le changement au système, puis enregistre : `siteops.Ops.UpdatePHPSettings`, `UpdateRootDirectory`,
`UpdateVhostTemplate`, `UpdateReverseProxyURL`, `UpdateNodejs`, `UpdatePython`, `UpdatePHPNodejs`,
`AddAlias`/`UpdateAlias`/`DeleteAlias`/`MakePrimary`, `SetSiteLimits` ; `pagecache.Service.Save` ;
`siteredis.Service.Enable`/`Disable` ; `cronjobs.Service.Add` ; `waf.Service.Apply` ; protections de
`sitesecurity` ; import, réinstallation et suppression d'un certificat… Un site tenu plus de 5 s par une autre
opération : `sitelock.ErrBusy`, rien n'est changé. Les synchronisations de tous les sites (`php:pools:sync`, portes des
applications, proxys inverses, limites par défaut) prennent le verrou site par site. Toute réécriture du vhost relit en base l'état
complet du site (`Ops.VhostSite`) : domaines associés, basic auth, robots et adresses bloqués, pare-feu applicatif,
limite de connexion, cache, accès MCP par le domaine du site, suspension.

**Suspension** (`siteops.Ops.Suspend`, `Reactivate`). Le
vhost est réécrit avec `vhost.SuspendedBlock` au début de chaque bloc `server` (`return 503`, page
`/usr/share/w3panel/suspended/index.html`, défi ACME laissé passer, et `/mcp` si l'accès MCP
par le domaine du site est activé) ; le modèle enregistré n'est pas modifié. La page s'affiche aussi sur un site
protégé par l'authentification HTTP : elle est levée pour la page seule (G-505).
`suspended_at` et `suspended_by` sont écrits ensuite ; l'état de la sonde de disponibilité du site
(`w3panel_site_uptime`) est effacé.

**Suppression** (`siteops.Ops.DeleteSite`). Bornée à 15 min (`DeleteTimeout`), détachée de la requête
(`context.WithoutCancel`), sous le verrou du site. Chaque étape est rejouable : un nouvel essai termine une
suppression interrompue. Les bases SQL sont supprimées avant le compte Linux : c'est la seule étape qui dépend d'un
service extérieur, et un serveur SQL injoignable arrête ainsi la suppression tant que le compte existe. Ordre :

1. comptes FTPS révoqués (base, fichier de ProFTPD, sessions) ;
2. pools et unités PHP-FPM de toutes les versions où le site en a un, sous ses deux noms (compte et domaine) ;
   pool resté à l'ancien emplacement `/etc/php/<v>/fpm/pool.d` retiré ;
3. vhost retiré et nginx rechargé (sous le verrou de nginx) ; certificats et basic auth ; fichiers du pare-feu
   applicatif puis `w3panel-nginx-modules sync` ;
4. comptes FTP, SSH et SFTP antérieurs au compte unique ; Redis du site (`siteredis.Service.Teardown`) ; Adminer
   SQLite (`sitesqlite.Stop`) ; portes de l'application (`Ops.DisableAppProxy`) ;
5. limites de la tranche utilisateur et seuil de disque remis à zéro ;
6. bases SQL (fonction fournie par l'appelant), puis processus du compte tués, `/etc/cron.d/<compte>`, crontab,
   `userdel -r`, groupe, fichier de clés, `/etc/logrotate.d/<compte>`, dossier des journaux nginx ;
7. transaction : exclusions de la sauvegarde distante (`backupexcludes.ForgetSite`) et `DELETE FROM site` ;
8. crochets `Ops.OnDelete` (comptes ACME-DNS, zones du cache de pages) : un échec rend `*siteops.CleanupError`,
   affiché comme avertissement, le site étant supprimé.

Rejeu après un échec survenu après `userdel` (groupe, fichiers, transaction, échéance) : le compte n'existe plus, et
`w3panel-root` refuse alors les retraits nommés par ce compte (vhost, certificat, basic auth, pare-feu applicatif,
seuil de disque), tous faits au premier passage. `DeleteSite` lit `/etc/passwd` au début (`Ops.accountGone`) ; si le
compte en est absent, un refus de `w3panel-root` (code 2, rien n'a été lancé) est tenu pour « déjà fait » et noté
au journal (`replayRunner`). Toute autre erreur arrête la suppression. Tant que le compte existe, rien n'est
passé outre. Essai : `TestContractDeleteSiteReplayAfterUserdel` (`internal/rootop/contract_delete_test.go`), qui joue
`DeleteSite` contre les vraies règles de `w3panel-root`.

Compte retiré à la main avant la suppression : le vhost à son nom est encore là, alors que la suppression l'efface
toujours avant le compte. `DeleteSite` s'arrête alors avant toute étape et rend `*VhostLeftError`, qui nomme le fichier
à retirer en root. Le site serait sinon supprimé en laissant ce vhost, et `nginx -t` échouerait pour tous les sites.
Essai : `TestDeleteSiteStopsWhenVhostLeftWithoutAccount`. Limite : L396.

**Reconstruction après perte du serveur** : `hostrebuild` et `sitecreate.Creator.RebuildSite` (§2.22).

### 1.7 Points d'entrée

| Opération | Panneau | API REST | `wpanelctl` |
|---|---|---|---|
| Création | `GET /site/new` (choix en deux onglets : **Sites** et, avec `?tab=applications`, **Applications** : WordPress et les modules externes), `GET/POST /site/new/{php,static,nodejs,python,reverse-proxy}`, `/site/new/wordpress` (`internal/panel/newsite.go`, `wordpress.go` ; refusé au rôle Client) | `POST /api/v1/sites` (tâche, `internal/api/routes/sites.go`) | `site:add:php`, `site:add:static`, `site:add:nodejs`, `site:add:python`, `site:add:reverse-proxy` |
| Suppression | `internal/panel/sitesettings.go` | `DELETE /api/v1/sites/{site}` (tâche) | `site:delete` |
| Suspension | `internal/panel/sitesuspend.go` (administrateur) | `POST /api/v1/sites/{site}/suspend`, `/reactivate` | `site:suspend`, `site:reactivate` |
| Domaines associés | `internal/panel/sitedomains.go` | `/api/v1/sites/{site}/domains` | `site:domain:list|add|update|delete|primary` |
| PHP, vhost | `sitesettings.go`, `sitepages.go` | `GET`/`PATCH /api/v1/sites/{site}/php`, `GET`/`PUT /api/v1/sites/{site}/vhost` (`internal/api/routes/php.go`, `vhosts.go`) | — |
| Modèles de vhost | — (aucune page ; l'éditeur de vhost d'un site est dans `sitepages.go`) | `/api/v1/host/vhost-templates[/{name}]` | `vhost-templates:list|import`, `vhost-template:add|view|delete` |
| Limites | Paramètres > Resources (`/admin/settings/resources`, `adminresources.go`) | — | `site:limits` |

Les trois entrées appellent le même code : `services.Build` (`internal/services/services.go`) assemble
`siteops.Ops` et `sitecreate.Creator` pour l'API et la CLI ; le panneau les assemble dans
`internal/panel/newsite.go` et `sitesettings.go`. Les routes de l'API et les commandes sont détaillées dans
[doc_api-rest.md](../api/doc_api-rest.md) et [doc_cli.md](../api/doc_cli.md).

### 1.8 Tâches de fond et mise à jour

Tâches de `packaging/cron/w3panel` qui concernent les sites (toutes sous `wpanel`) :

| Heure | Commande | Paquet |
|---|---|---|
| 04:25 | `wpanelctl site:web-access:apply` | `webaccess.Service.ApplyAll` |
| 04:35 | `wpanelctl ftps:users:sync` | `siteusers` |
| 04:40 | `wpanelctl cron:files:sync` | `cronjobs.Service.Sync` |
| 06:15 | `wpanelctl vhost-templates:import --delay=true` | `vhosttpl.Import` |
| 07:05 | `wpanelctl tasks:check` (inventaire des restes) | `leftovers.Scan` |

`packaging/w3panel-setup` lance à chaque mise à jour, entre autres : `site:names:migrate`, `php:pools:sync`,
`site:app:socket:sync`, `site:reverse-proxy:sync`, `site:redis:sync`, `cache:zones:sync`,
`cache:controllers:update`, `cron:files:sync`, `config:permissions:apply`, `site:web-access:apply`.

## 2. Paquets

### 2.1 `internal/site` : lecture des sites

**Rôle.** Lecture seule de la table `site` et des tables rattachées, contrôle d'accès, verrou d'un site existant.
Les écritures sont faites par les autres paquets.

**Types et fonctions.**

| Élément | Description |
|---|---|
| `Site` | ligne de `site` ; méthodes `FileKey()`, `FPMKey()` (§1.3) |
| `Repo{DB}` | `ByDomain`, `ByID`, `ByName` (domaine principal **ou** domaine associé : désigne un site par un ancien nom après « Make primary »), `Summaries(u)`, `Certificates`, `CronJobs`, `FtpUsers`/`SshUsers`/`SftpUsers` (comptes antérieurs au compte unique), `Databases`, `PHPSettingsOf`, `NodejsSettingsOf`, `PythonSettingsOf`, `PHPVersionOf`, `CreatedAt`, `HasClient` |
| `Repo.CanAccess(u, s)` | administrateur et gestionnaire de sites (`account.User.SeesAllSites`) : tous les sites ; Client : ceux de `user_sites` |
| `Repo.Lock(ctx, s)` | prend `sitelock.LockCtx` sur le compte, puis recharge `*s` depuis la base (`sitelock.ErrGone` si le site n'existe plus) ; rend un contexte qui porte le verrou ; appel imbriqué : verrou non repris, `*s` laissé tel quel |
| `Certificate.Domains()` | noms DNS et adresses IP du certificat PEM |
| `AppSettings{Version, Port, Socket}` | réglages Node.js ou Python |
| `AppRunDir`, `AppSocketPath`, `AppProxySocketPath`, `AppProxyUnit`, `AppProxyServiceUnit`, `AppPortProxyUnit`, `AppPortFile` | chemins et unités d'une application (§2.19, §3) |
| `PHPVersions(dir)`, `PythonVersions(dir)`, `NodejsVersions` | versions présentes sur la machine (`versions.go`) |

**Erreurs.** Un site absent rend `nil, nil`, jamais une erreur.

### 2.2 `internal/sitecreate` : création et reconstruction

**Rôle.** Validation et création des sites de tous types, création WordPress, reconstruction d'un site sur une
machine neuve.

**Type `Creator`.**

| Champ | Rôle |
|---|---|
| `Ops *siteops.Ops` | opérations système et base |
| `ResourcesDir` | `app.resources_dir` (squelettes, gabarit logrotate, blocs de redirection `nginx/vhost_template/redirect` et `redirect-http3`, contrôleurs du cache) |
| `BinDir` | `/usr/bin` (interpréteurs Python proposés) |
| `HTTP3` | `app.http3` : bloc de redirection `redirect-http3` |
| `KeyBits` | taille de la clé RSA du certificat initial (4096 par défaut) |
| `LookupUser`, `SystemFileDirs` | remplaçables dans les essais |
| `LockFile` | verrou des créations ; vide : pas de verrou ni de revalidation |

**Validation (`Creator.Validate`).** Rend `Violations` (messages par champ du formulaire) :

- domaine : minuscules, `^(?:[-a-z0-9]+\.)+[a-z]{2,14}$`, 128 caractères au plus, domaine enregistrable connu de
  `psl`, puis aucun conflit pour le domaine et sa forme redirigée (`sitedomain.CheckAll(sitedomain.Implicit(…))`) ;
  un nom en Unicode doit être saisi en punycode (L35) ;
- compte : `^[a-z][-a-z0-9_]+$`, 6 à 12 caractères (`MinAccountName`, `MaxAccountName`), ni nom réservé
  (`reservedSiteUsers`, `rootop.PrivilegedName`, ou fichier déjà présent dans `/etc/cron.d` ou
  `/etc/logrotate.d` : `MsgReserved`), ni compte Linux existant, ni site, ni utilisateur SQL du même nom ;
- PHP : modèle parmi `Applications` (sauf `AnyTemplate`, utilisé par `wpanelctl site:add:php`), version parmi
  `phpversions.Offered` (sauf `TemplatePHPVersion`, cas WordPress, L180) ;
- Node.js/Python : version proposée ; en mode port, port de 1024 à 65535, libre (`Ops.ValidateAppPort`) ;
- proxy inverse : `siteops.ValidateReverseProxyURL` ;
- connexion : `siteusers.Service.ValidateLogin` selon les accès par défaut.

`AppListen(listen, portGiven)` choisit le mode d'écoute : vide → socket, sauf si un port est donné.

**Création.** `Creator.Create(ctx, *Request) (int64, error)` (§1.6). `Request` porte le type, le domaine, le compte,
le modèle, les versions, le port ou le socket, l'URL du proxy, `RootIsDomain` (racine sans dossier du modèle) et
`Login` (clés et mots de passe). Le texte enregistré dans `site.vhost_template` est le modèle avec seulement
`{{server_name}}`, `{{redirect_server_name}}` et `{{redirect_domain}}` rendus (`vhost.RenderNames`). Pour un domaine
nu ou en `www.`, le bloc de redirection est placé avant le modèle.

**WordPress (`wordpress.go`).** `CreateWordPress` appelle `Create`, prend le verrou du site, puis `installWordPress` :
base et utilisateur SQL (`Databases.UniqueNames`, mot de passe de 20 caractères), téléchargement de
`https://wordpress.org/latest.tar.gz` sous le compte, `wp config create` (mot de passe par l'entrée standard),
`wp core install` ou `multisite-install`, constantes `wpDefaults` (dont `FS_CHMOD_FILE`/`FS_CHMOD_DIR` en 640/750 et
`WP_DEBUG_LOG` vers `~/logs/php/wordpress-debug.log`), modes 640/750, `wp-config.php` en 600, ACL de nginx. Un échec
après la création supprime tout le site, bases comprises (`Ops.DeleteSite`). `Credentials` est affiché une seule fois.

**Reconstruction (`rebuild.go`).** `RebuildSite(ctx, s, resume)` refait la partie système depuis la base, sans
annulation : compte (sauf reprise), limites, journaux, racine, logrotate, certificat depuis la base
(`Ops.WriteCertificateFiles`), pool et cache de pages ou porte de l'application, vhost, droits, ACL, connexion. Le
site passe directement aux noms du compte. Erreurs : `ErrAccountExists` (compte présent sans reprise),
`ErrAccountMissing` (reprise sans compte) ; sinon l'erreur nomme l'étape (« vhost : … »). Une clé de certificat que
`app_secret` ne déchiffre plus arrête l'étape « certificat » : importer un certificat pour le site, puis relancer.

**Erreurs exportées.** `ErrTaken`, `ErrTemplateNotFound`, `ErrAccountExists`, `ErrAccountMissing` ;
`MsgReserved`.

**Dépendances.** `siteops`, `sitedomain`, `psl`, `phpfpm`, `phpversions`, `vhost`, `pagecache`, `webaccess`,
`siteusers`, `waf`, `sitesecurity`, `databases`, `system`, `rootop`.

### 2.3 `internal/siteops` : opérations système sur les sites

**Rôle.** Toutes les opérations qui modifient un site existant, l'écriture des vhosts et des pools, la suppression.

**Type `Ops`.**

| Champ | Rôle |
|---|---|
| `DB`, `Run`, `Now` | base, exécuteur de commandes, horloge |
| `VhostDir` | `/etc/nginx/sites-enabled` |
| `PHPRoot` | `/etc/php` |
| `FPMDir` | dossier des pools (`phpfpm.SiteDir` si vide) |
| `OnDelete []DeleteHook` | nettoyages des modules après une suppression |
| `PortInUse`, `Resolvers`, `GroupFile` | remplaçables dans les essais |

**Fichiers et fonctions.**

| Fichier | Fonctions | Rôle |
|---|---|---|
| `siteops.go` | `VhostSite`, `ApplyVhost`, `RenameVhost`, `CreatePool`, `RemovePool`, `PoolPath`, `WriteCertificateFiles`, `PHPFPMUnit` | données de rendu, application contrôlée du vhost, pool et service PHP-FPM |
| `settings.go` | `NormalizeRootDirectory`, `UpdateRootDirectory`, `UpdatePHPSettings`, `UpdateVhostTemplate`, `ValidAdditionalConfiguration`, listes `MemoryLimitChoices`, `DurationChoices`, `InputVarsChoices`, `SizeChoices` | réglages du site |
| `more.go` | `ValidateReverseProxyURL`, `ValidateReverseProxyURLForClient`, `UpdateReverseProxyURL`, `ValidateAppPort`, `PortInUse`, `UpdateNodejs`, `UpdatePython`, `NvmScript` | proxy inverse et applications |
| `phpnodejs.go` | `UpdatePHPNodejs`, `PHPNvmScript` | Node.js installé par nvm pour les outils d'un site PHP |
| `appsocket.go` | `AppUpstream`, `EnableAppGate`, `EnableAppProxy`, `DisableAppProxy`, `EnsureAppRunDir`, `SyncAppSockets` | portes des applications |
| `domains.go` | `Aliases`, `AddAlias`, `UpdateAlias`, `DeleteAlias`, `MakePrimary`, `RedirectedForm`, `WildcardsAllowed` | domaines associés |
| `suspend.go` | `Suspend`, `Reactivate` | suspension |
| `delete.go` | `DeleteSite`, `DeleteHook`, `CleanupError` | suppression |
| `limits.go` | `DefaultLimits`, `SiteLimits`, `SetSiteLimits`, `ResetSiteLimits`, `SetDefaultLimits`, `SiteLimitsList`, `ApplyUserLimits`, `ClearUserLimits`, `ApplyDiskQuota`, `ApplyDiskQuotas` | ressources par site |
| `poolsync.go` | `SyncPools` | `php:pools:sync` : chaque pool remis au modèle, sous le verrou de son site ; pools orphelins signalés ; site occupé : pool laissé tel quel et erreur à la fin |
| `resolvers.go` | `ParseResolvers`, `NameServers`, `SyncReverseProxies` | serveurs DNS pour un proxy inverse vers un nom d'hôte |
| `permissions.go` | `ResetPermissions`, `ValidMode`, `Within` | `system:permissions:reset` (CLI) et action `reset-permissions` de `POST /sites/{site}/actions` (API), sous le verrou du site ; mode absent : règle de la création (`system.SiteModes`, exécutables gardés) ; `.ssh` et `.gnupg` gardent leurs modes |
| `configmodes.go` | `ApplyConfigModes` | `config:permissions:apply` : vhosts, pools et tâches cron remis en 0640 root:wpanel |

**Vhost.** `ApplyVhost` rend le modèle (`vhost.Render`) puis refuse avant toute écriture :
`ErrWAFNeedsSettings` (pare-feu actif mais `{{settings}}` absent), `ErrLoginLimitNeedsSettings` (même chose pour la
limite de connexion), `ErrMCPNeedsSettings` (même chose pour l'accès MCP par le domaine du site),
`ErrAppNeedsSocket` (application qui ne vise pas `{{app_socket}}`). Il prend le verrou de
nginx, écrit par `w3panel-root file write`, lance `nginx -t` puis `systemctl reload nginx`.
`UpdateVhostTemplate` refuse un modèle vide, de plus de 256 Kio (`MaxVhostTemplate`) ou contenant
`disable_symlinks` (`ErrVhostRejected`) ; un refus de `nginx -t` ou de `w3panel-root` devient `ErrInvalidVhost`
avec le message de nginx ; `ErrMCPLocation` s'y ajoute quand le vhost a déjà sa propre règle `location = /mcp`.

**PHP-FPM.** `CreatePool` rend le pool (`phpfpm.Build`, nombre de processus calculé par `phpfpm.MaxChildrenFor`
d'après la mémoire du site), l'écrit, puis `w3panel-root unit write`, `service enable-now`, `service reload`
(qui lance `php-fpm -t` avant le signal) et `service limits` (`MemoryMax`, `CPUQuota`, `TasksMax`). Si le
rechargement échoue, l'ancien pool est remis (`pool refusé, ancien pool remis`).

**Changement de version de PHP** (`UpdatePHPSettings`). Nouveau pool (sous le nom du compte) et ancien tournent
ensemble, sur deux sockets ; le vhost passe au nouveau socket ; la base est écrite aussitôt, en une transaction
(`site.fpm_by_account` et `php_settings`) ; l'ancien pool est retiré ensuite. Dès que le vhost est appliqué, la suite
passe sous `system.UndoContext` : elle va au bout même si la requête est annulée (navigateur fermé pendant le retrait
de l'ancien pool). Un ancien pool non retiré rend `*OldPoolNotRemovedError` (avertissement : `OnlyOldPoolLeft(err)`
est vrai, les réglages sont enregistrés). Si la création du nouveau pool échoue ou est coupée, ou si le vhost échoue,
le nouveau pool est retiré ; si la base échoue, le vhost d'avant est remis, puis le nouveau pool retiré.

**Configuration PHP additionnelle.** `NormalizeAdditionalConfiguration` (lignes vides retirées, `"` → `'`, `;`
final) puis `ValidAdditionalConfiguration` : une directive `clé=valeur;` par ligne, sans antislash, accolade, `;`
ni `$` dans la valeur ; `open_basedir`, `upload_tmp_dir`, `sys_temp_dir`, `user_ini.filename`,
`disable_functions`, `disable_classes` refusés (`ErrAdditionalConfiguration`). Ces lignes vont dans
`fastcgi_param PHP_VALUE` du vhost.

**Proxy inverse.** `ValidateReverseProxyURL` : `http(s)://hôte[:port][/chemin]` sans espace, `;` ni accolade ;
refuse les adresses lien-local (169.254.0.0/16, fe80::/10), multidiffusion, non spécifiées, et les ports
80, 443, 8080, 6081, 8443, 8444 sur l'adresse de bouclage. Pour un Client
(`ValidateReverseProxyURLForClient`), toute adresse privée, de bouclage, `localhost` et tout nom d'hôte sont refusés.

Un proxy inverse configuré dans ses onglets Routing, Load Balancing ou Cache ([doc_reverse-proxy.md](doc_reverse-proxy.md)) a un vhost généré : sous le verrou du site, `UpdateVhostTemplate` le refuse (`MsgVhostManaged`) et `UpdateReverseProxyURL` rend `ErrProxyManaged`. Son adresse se change dans Paramètres par `siteproxy.SetAddress`, tant qu'il a un seul backend.

Un proxy inverse n'a ni fichiers ni application à lui (G-478). Ses pages sont réduites à ce qui sert :

| Élément | Règle | Code |
|---|---|---|
| onglet File Manager | caché | `hiddenSiteTabs`, `internal/panel/reverseproxy.go` |
| onglet Databases | caché, sauf s'il a une base, un utilisateur SQL gardé ou un fichier SQLite lié | idem |
| onglet Cron Jobs | caché, sauf s'il a une tâche | idem |
| onglet SSH / FTP | caché, sauf s'il a une clé, un mot de passe ou un compte | idem |
| carte Redis | cachée, sauf si Redis est activé | `settingsForms`, `internal/panel/sitesettings.go` |
| carte Custom actions | cachée, sauf s'il a une action | idem |
| journaux | nginx seulement, dans « Log files » et « Advanced logs » | `sitelogs.ServicesOf`, `logview.readers` |
| rubrique Antivirus de l'onglet Protection (G-479) | cachée, sauf s'il a une détection ou une exclusion | `antivirusUnused`, `internal/panel/reverseproxy.go` |
| modules Git, Console et Staging | pas d'onglet pour ce type | `Tab.Types` |

Seul l'affichage change. Les pages répondent toujours à leur adresse, et leur onglet est alors affiché ; l'API et
`wpanelctl` ne refusent ni base ni tâche cron, comme pour un site statique. La page SSH / FTP d'un proxy sans
connexion s'ouvre depuis Paramètres > SSH / FTP (lien sur le domaine). Les analyses planifiées de l'antivirus passent
toujours sur le dossier du proxy : une détection fait revenir la rubrique.

À sa création, le FTP est fermé quel que soit l'accès par défaut des nouveaux sites (`siteusers.NewSiteAccess`) :
le formulaire n'a pas de mot de passe FTPS, et l'API refuse `ftpPassword` (422). SSH et SFTP ne font qu'un accès
(G-245) et suivent l'accès par défaut ; sans clé ni mot de passe, personne ne peut se connecter. Les proxys
existants gardent leurs accès.

**Limites.** `Limits{MemoryMiB, CPUPercent, Tasks, DiskMiB}`. Défaut : 1024 Mio, 100 %, 200 tâches, disque
illimité (`DefaultSiteLimits`), remplaçable dans Paramètres > Resources (clés `site_limits_default_memory_mb`,
`site_limits_default_cpu_percent`, `site_limits_default_tasks`, `site_limits_default_disk_mb`). Bornes : mémoire
128 Mio à 1 Tio, processeur 10 à 6400 %, tâches 32 à 100 000 (`ErrLimits`). Les limites s'appliquent au service
PHP-FPM du site **et** à la tranche utilisateur du compte (`w3panel-root account site-limits`), qui couvre
sessions SSH et tâches cron.

**Exemple.**

```sh
wpanelctl site:limits --domainName=www.exemple.fr --memory=2048 --cpu=200 --tasks=300
```

**Interactions.** `sitelock` (verrou), `sitedomain` (noms), `vhost`, `phpfpm`, `siteusers` (révocation FTPS à la
suppression), `siteredis`, `sitesqlite`, `webaccess` (réapplication après changement de racine), `backupexcludes`,
`system`.

### 2.4 `internal/sitelock` : verrou d'un site

**Rôle.** Verrou commun au panneau, à l'API et à `wpanelctl` pour les opérations longues d'un même site
(suppression, restauration, certificats, conversion au compte unique, réglages qui réécrivent le vhost ou le pool PHP,
limites, permissions, tâches cron, bases, installation WordPress).

**Fonctionnement.** Un fichier `<compte>.lock` par site dans `Dir` (`/var/lib/w3panel/site-locks`), ouvert en
lecture seule avec `O_NOFOLLOW`, verrouillé par `flock(LOCK_EX|LOCK_NB)` toutes les 50 ms jusqu'à l'échéance. Dossier
absent : pas de verrou (installation pas encore mise à jour, essais).

| Élément | Description |
|---|---|
| `Lock(ctx, nom, wait)` | prend le verrou ; `ErrBusy` à l'échéance, `ctx.Err()` si le contexte finit |
| `LockCtx(ctx, nom, wait)` | idem, et rend un contexte qui le porte : un appel imbriqué ne le reprend pas |
| `Held(ctx, nom)` | marque un contexte neuf comme porteur d'un verrou déjà tenu (tâche lancée en arrière-plan) |
| `Wait` | 5 s |
| `ErrBusy`, `ErrGone` | opération en cours ; site supprimé pendant l'attente (rendu par `site.Repo.Lock`) |

Le nom accepté est un compte ou un domaine (`domainRe`) ; tout autre rend une erreur.

### 2.5 `internal/sitedomain` : noms servis

**Rôle.** Contrôle unique des noms qu'un site peut servir (création, domaine associé, domaine du panneau). Paquet
feuille : il lit la clé `custom_domain` de `config` sans importer `customdomain`.

**Règles.** Un site sert son domaine principal, sa forme redirigée (`Implicit` : `www.<d>` pour un domaine nu, le
domaine nu pour `www.<d>`), et ses alias (`w3panel_site_domain`, `MaxAliases` = 10), jokers `*.<base>` compris.
Un nom n'appartient qu'à un site et jamais au domaine du panneau. Un joker est refusé si sa base ou un nom sous elle
appartient à un autre site ; un nom exact est refusé si le joker d'un autre site le couvre.

**Changement de domaine principal.** Le vhost garde son bloc de redirection d'origine : l'autre forme (avec ou sans
`www`) du nouveau domaine n'y est donc pas. `MakePrimary` l'ajoute comme domaine associé redirigé, sauf si le vhost
la sert déjà. Elle apparaît dans la liste, peut être retirée puis remise, et ne compte pas parmi les dix (`Count`).

| Élément | Description |
|---|---|
| `Normalize`, `Valid(name, wildcard)`, `IsWildcard` | forme du nom (même motif que la création ; joker seulement si permis) |
| `Check(ctx, q, name, Scope)`, `CheckAll` | `*Conflict{Name, Panel, SiteID, Site}` ou `nil` ; `Scope{SiteID, IgnorePanel, OwnForm}` (`OwnForm` : accepter l'autre forme du domaine principal du site) |
| `Count(domain, list)` | nombre d'alias comptés dans la limite, sans l'autre forme du domaine principal |
| `Aliases(ctx, q, siteID)` | `[]Alias{Name, Redirect}` |
| `Querier` | `*sql.DB`, `*store.DB` ou `*sql.Tx` : le contrôle est refait dans la transaction d'écriture |

Les jokers ne sont permis que si ACME-DNS est actif (`siteops.Ops.WildcardsAllowed`).

### 2.6 `internal/sitenames` : passage des fichiers au nom du compte

**Rôle.** Migration d'un site du nom de son domaine vers celui de son compte (`wpanelctl site:names:migrate`).

**Fonctionnement (`Migrator.Migrate`).** Sans effet si `names_by_account` vaut déjà 1. Étapes rejouables :
copies sous le nouveau nom (certificat, basic auth, pare-feu applicatif ; journal d'audit du pare-feu renommé),
zone du cache déclarée sous le nouveau nom à côté de l'ancienne, bascule du vhost (`Ops.RenameVhost` : nouveau
fichier, ancien retiré, `nginx -t`, rechargement, retour arrière inclus), `names_by_account = 1`, zones du cache
depuis la base, anciens fichiers retirés. PHP-FPM ne passe pas ici (§1.3).

| Élément | Description |
|---|---|
| `Pending(ctx)` | sites encore sous le nom du domaine |
| `Check(s)` | `*ManualVhostError` si le vhost enregistré cite un ancien nom en dur : le site reste tel quel |
| `PrimaryChanged(ctx, cache, s)` | après « Make primary » : réglages du contrôleur du cache et table des jetons de purge réécrits |

### 2.7 `internal/vhost` : rendu des vhosts nginx

**Rôle.** Fonction pure : modèle + `vhost.Site` → texte du vhost. Aucune lecture disque ni base. Rendu figé par
420 vecteurs (`internal/vhost/testdata/vectors.json`).

**Algorithme (`Render`).** Compatibilités (`phpSocketCompat` : `127.0.0.1:{{php_fpm_port}}` → socket ;
`serverNameCompat` : la ligne `server_name <domaine>;` enregistrée devient la liste des noms quand le site a des
alias), bloc de redirection des alias redirigés ajouté à la fin (`aliasRedirectBlock`), remplacement des jetons
(chaque jeton relevé une fois, dans l'ordre d'apparition ; ceux sans processeur sont supprimés), préambule de la
limite de connexion, puis `Suspend` si le site est suspendu. Aucune valeur n'est échappée : la validation est faite
à la saisie.

**Jetons.**

| Jeton | Types | Valeur |
|---|---|---|
| `{{root}}` | tous | `root /home/<compte>/htdocs/<racine>;` |
| `{{server_name}}`, `{{redirect_server_name}}`, `{{redirect_domain}}` | tous | domaine principal puis alias servis ; forme redirigée ; cible de la redirection |
| `{{nginx_access_log}}`, `{{nginx_error_log}}` | tous | journaux sous `/var/log/w3panel/nginx/<compte>/` (format `w3panel`) |
| `{{ssl_certificate}}`, `{{ssl_certificate_key}}` | tous | `/etc/nginx/ssl-certificates/<clé>.crt|.key` |
| `{{settings}}` | tous | basic auth, filtre Cloudflare (`CloudflareOnlyRule`), robots et adresses bloqués, limite de connexion (`LoginLimitDirective`), inclusion du pare-feu applicatif (`WAFInclude`), accès MCP par le domaine du site (`SiteMCPBlock`) |
| `{{php_fpm_socket}}`, `{{php_fpm_port}}` | PHP | socket du pool ; port (0 depuis le passage aux sockets) |
| `{{php_settings}}` | PHP | `error_log`, limites PHP, `auto_prepend_file` du contrôleur du cache s'il est actif, configuration additionnelle sûre (`SafeAdditionalConfiguration`) |
| `{{php_error_log}}` | PHP | `/home/<compte>/logs/php/error.log` |
| `{{page_cache}}`, `{{page_cache_purge}}` | PHP | directives `fastcgi_cache` de la zone `CacheZoneName(<clé>)` et location de purge locale à jeton ; vides sans cache actif |
| `{{varnish_proxy_pass}}` | PHP | anciens modèles seulement (sites antérieurs au cache de pages de nginx) |
| `{{app_socket}}`, `{{app_port}}` | Node.js, Python | porte `/run/w3panel-app/<compte>.sock` ; port |
| `{{reverse_proxy_url}}` | proxy inverse | URL ; pour un nom d'hôte avec serveurs DNS connus, `proxy_pass` passe en forme résolue à chaque requête (`dynamicProxyPass`) |
| `{{proxy_access_log}}`, `{{proxy_resolver}}` | proxy inverse configuré (vhost généré) | journal d'accès au format `w3panel_proxy` ; directive `resolver` des serveurs DNS connus, vide sinon ([doc_reverse-proxy.md](doc_reverse-proxy.md)) |

**Autres fonctions.** `RenderNames` (rendu partiel enregistré à la création), `ServerNameToken`, `HasServerName`,
`ValidLoginPath`, `LoginLimitActive`, `LoginLimitZone`, `LockedPHPSetting`, `ValidPHPDirective`,
`ValidVarnishServer`, `CacheZoneName` (`w3site_<compte>` ou `w3cache_<domaine>`), constantes `SuspendedPage` et
`SuspendedBlock`.

### 2.8 `internal/vhosttpl` et `resources/vhost-templates` : modèles de vhost

**Rôle.** Table `vhost_template` : import des modèles système, ajout et suppression de modèles personnalisés.

**Format d'un fichier modèle** (`Parse`) : première ligne `#{json}` facultative avec `phpVersion`,
`rootDirectory` et `varnishCacheSettings` (réglages initiaux du cache de pages), puis le modèle.

```text
#{"phpVersion":"8.4","rootDirectory":"public"}
server {
  listen 80;
  ...
```

**Modèles livrés** (`resources/vhost-templates/<application>/<Nom>`) : `Codeigniter4`, `Drupal`, `Generic`, `Jelix`,
`Joomla`, `Laravel`, `Symfony`, `WordPress` (PHP) ; `Nodejs`, `Python`, `ReverseProxy`, `Static` (réservés à leur
type, exclus du choix « Application » par `sitecreate.ignoredTemplates`, sauf `Generic` placé en tête). `Generic`
et `WordPress` portent des réglages de cache de pages (contrôleurs `generic` et `wordpress`).

| Fonction | Rôle |
|---|---|
| `Read(dir)`, `Import(ctx, db, dir, now)` | `vhost-templates:import` : remplace les modèles système en une transaction ; s'arrête si un modèle livré porte le nom d'un modèle personnalisé (`ErrCustomExists`) |
| `Add(ctx, db, name, content, now)` | `vhost-template:add` ; `{{server_name}}` et `{{root}}` obligatoires (`RequiredPlaceholders`, `ErrInvalid`), `ErrExists` |
| `List`, `Get`, `Delete` | `vhost-templates:list`, `vhost-template:view`, `vhost-template:delete` |

Dossier lu : `app.vhost_templates_dir`, sinon `<app.resources_dir>/vhost-templates` (`config.App.TemplatesDir`).
Un site garde le modèle **enregistré à sa création** (`site.vhost_template`) : réimporter les modèles ne change pas
les sites existants ; seul l'éditeur de vhost le modifie.

### 2.9 `internal/phpfpm` : pools PHP-FPM

**Rôle.** Rendu du pool d'un site depuis `resources/etc/php/pool.conf`, intégré au binaire (`resources.PHPPool`) et
partagé avec `w3panel-root`, qui rend de nouveau le pool et le compare octet par octet avant de l'écrire.

**Modèle.** Variables `{{name}}` (clé FPM), `{{socket}}`, `{{web_user}}`, `{{user}}`, `{{group}}`, `{{memory_limit}}`,
`{{max_execution_time}}`, `{{max_input_time}}`, `{{max_input_vars}}`, `{{max_children}}`,
`{{request_terminate_timeout}}`. Réglages fixes notables : `pm = ondemand`, `listen.backlog = 511`,
`listen.mode = 0660` pour `www-data` seul, `open_basedir` limité à `htdocs`, `tmp`, `logs/php`, `.wpanel-cache` du
site, sessions dans `~/tmp`.

| Élément | Description |
|---|---|
| `Pool`, `Limits` | données du rendu ; `DefaultLimits` = 512M, 60 s, 60 s, 10 000 variables, 4 processus |
| `Build(Pool)` | pool rendu (sans saut de ligne final) |
| `MaxChildrenFor(memoryMiB, memoryLimit)` | `2 × mémoire du site / memory_limit`, borné de 4 à 80 (1024 Mio et 512M → 4) |
| `ParseLimits` | relecture d'un pool écrit (contrôle de `w3panel-root`) |
| `SocketPath(user, v)` | `/run/php/w3panel-<compte>-<v>.sock` (le compte plutôt que le domaine : 107 octets au plus pour un chemin de socket) |
| `SiteDir`, `PoolDir`, `PoolFile`, `LegacyPoolFile` | `/etc/w3panel/php-fpm/<v>/<clé>.conf` ; ancien emplacement `/etc/php/<v>/fpm/pool.d` |
| `Unit`, `Instance`, `MainDir`, `MainFile`, `MainConf`, `RunDir`, `Binary` | unité `w3panel-php-fpm@<v>-<clé>.service`, fichier principal `[global]` qui inclut le pool, `/usr/sbin/php-fpm<v>` |

`request_terminate_timeout` vaut `max_execution_time` + 30 s (300 s si illimité).

### 2.10 `internal/phpversions` : versions et extensions de PHP

**Rôle.** Versions de PHP-FPM installées, proposées à la création, installées ou retirées depuis Paramètres > PHP ;
extensions par version. Le travail root est fait par `packaging/libexec/w3panel-php` dans une unité transitoire.

| Élément | Description |
|---|---|
| `Supported` | 8.5 à 7.0 et 5.6 |
| `Service.Versions`, `Start(action, version)`, `Status` | état, lancement de `install`/`remove` (refus : version utilisée par un site, dernière installée ou proposée, opération en cours → `ErrBusy`) |
| `Offered(ctx, db, phpRoot)`, `SetOffered` | versions proposées à la création (`config.php_versions_disabled`) ; les sites existants gardent la leur (L180) |
| `ExtensionCatalog`, `StartExtension` (`catalog.go`) | catalogue lu sans root (`apt-cache`, `dpkg-query`, `mods-available`) ; `ext-install`/`ext-remove` par `w3panel-php` |
| `ForbidExtension`, `AllowExtension`, `SetModuleDisabled` (`extensions.go`) | liste `/etc/w3panel/php-forbidden-extensions` appliquée à PHP-FPM ; `ProtectedExtensions` jamais désactivées |

### 2.11 `internal/psl` : Public Suffix List

`Resolve(domain) (Result{Suffix, RegistrableDomain, Subdomain}, error)`. Liste intégrée au binaire
(`public_suffix_list.dat`, `Version` = 2025-07-16), sections ICANN et privée, règle implicite `*`. ASCII seulement
(L24). Utilisé pour la forme redirigée (`Subdomain` vide ou `www`), le certificat initial et la validation des noms.

### 2.12 `internal/webaccess` : accès de nginx par ACL

**Rôle.** nginx (`www-data`) n'est membre d'aucun groupe de site et « autres » n'a aucun droit ; il reçoit par ACL
POSIX la traversée du dossier du site et la lecture de la racine web, et rien ailleurs. Aucun état en base : un site
est « par ACL » quand nginx n'est pas dans son groupe (`/etc/group`).

**Fonctionnement.** Scripts fixes intégrés (`apply.sh`, `remove.sh`, `repair-exec.sh`) lancés par `bash -c` sous le
compte du site, valeurs en arguments. `apply.sh` essaie d'abord une ACL sur un fichier témoin (code 3 :
`CodeACLUnsupported`, système de fichiers sans ACL, rien n'est changé), puis, pour un site strict, plafonne les
modes (fichiers 640, dossiers 750, exécution du propriétaire gardée dans `~/.nvm`, `node_modules`, `bin`, `.bin` ;
`.ssh` et `.gnupg` en 700/600), pose les ACL (`setfacl -n`) et une ACL par défaut. Les éléments d'un autre
propriétaire sont comptés (`foreign=N`) et laissés.

| Élément | Description |
|---|---|
| `Service{DB, Run, HTTP, GroupFile, ProcDir, Log}` | dépendances |
| `Apply(ctx, s)` | pose (rejouable) |
| `Reapply(ctx, s)` | pose seulement si le site est par ACL et que son groupe existe |
| `Enable(ctx, s, dryRun)` | passage d'un ancien site au modèle par ACL : pose, sortie de nginx du groupe (`w3panel-root account web-ungroup`), rechargement, contrôle du code de la page d'accueil (`LocalStatus`, 127.0.0.1:443 avec SNI), retour arrière si le code change |
| `Disable(ctx, s)` | retour au modèle par groupe |
| `ApplyAll(ctx)` | passe de nuit sur tous les sites par ACL |
| `Paths(ctx, s)` | racine web et cibles des liens symboliques internes au site (50 au plus, `MaxExtraPaths`) |
| `Strict(ctx, s)` | site sans compte SSH/SFTP/FTP antérieur dans son groupe |
| `RepairExecOnce(ctx)` | remise en état unique des bits d'exécution (clé `web_access_exec_repaired`) |
| `ACLUnsupported(err)` | seule erreur qui fait créer un site dans le modèle par groupe (`sitecreate.Creator.webAccess`) |

Commandes : `site:web-access:status|apply|acl|group`. Délai des scripts : 30 min (`Timeout`).

### 2.13 `internal/siteusers` : connexion du compte, SSH, SFTP, FTPS

**Rôle.** Le compte du site est le seul compte Linux du site ; c'est lui qui se connecte en SSH ou SFTP. FTPS passe
par des comptes virtuels de ProFTPD rattachés à son UID.

| Fichier | Contenu |
|---|---|
| `sitelogin.go` | `SiteLogin`, `LoginInput` (clés, mot de passe SSH/SFTP, mot de passe FTPS distincts), `ValidateLogin`, `OpenLogin`, `ApplyShell`, `ApplySiteLogin`, `RecordLogin` (table `w3panel_site_login`), `SaveSiteLogin`, `SaveFTPPassword`, `SyncFTPUsers` (fichier `/etc/proftpd/w3panel-ftp.passwd` réécrit depuis la base), `SyncSiteLogins`, `SiteKeysFile`, `FTPUserName` (`<compte>.ftp`) ; hachages bcrypt coût 12 |
| `access.go` | `Access{SSH, SFTP, FTP}`, accès par défaut des nouveaux sites (`DefaultSiteAccess`, `SaveDefaultSiteAccess`, `NewSiteAccess` selon le type), accès d'un site (`SiteAccess`, `SetAccess`, table `w3panel_site_access`), modes FTP `ftps`, `plain`, `off` |
| `ftpaccounts.go` | comptes FTPS supplémentaires `<compte>.<nom>` (`MaxFTPAccounts`), dossier limité au site, `RevokeSiteFTP` (appelé en premier par la suppression) |
| `passwordlimit.go` | 5 changements de mot de passe par minute et par site (`PasswordChecksPerMinute`), une comparaison bcrypt à la fois par processus |
| `sshkeys.go`, `sshdpassword.go` | contrôle des clés saisies ; lecture de `PasswordAuthentication` dans la configuration de sshd |
| `siteusers.go`, `legacy.go` | comptes FTP, SSH et SFTP antérieurs au compte unique (lecture, mise à jour, suppression) ; conversion `ConvertSingleAccount` (`site:single-account:convert`), dossier `w3panel-legacy/` |

Un site sans ligne dans `w3panel_site_login` garde son compte refusé par sshd. Les opérations root passent par
`w3panel-root account site-login|site-shell|site-password`, `proftpd users`, `sshd` : voir
[doc_systeme-root.md](doc_systeme-root.md) et [doc_securite.md](../securite/doc_securite.md).

### 2.14 `internal/cronjobs` : tâches cron d'un site

**Rôle.** Tâches de `cron_job`, recopiées dans `/etc/cron.d/<compte>` (root:wpanel 0640 : un site ne lit pas
les commandes des autres, souvent porteuses d'une clé ; le client voit les siennes dans le panneau).

**Fonctionnement.** `Service.Add`, `Update`, `Delete` valident (`Validate` : cinq champs de planification et
commande), puis `change` : sous le verrou du site, transaction en base, **puis** réécriture du fichier depuis la base
après validation de la transaction. Si l'écriture échoue, la tâche reste enregistrée et `ErrFileNotWritten` le dit ;
`Sync` (passe de nuit `cron:files:sync`) remet chaque fichier d'accord avec la base, sans toucher un fichier
identique. Contenu (`Content`) :

```text
MAILTO=""
*/5 * * * * exemplefr /usr/bin/php8.3 /home/exemplefr/htdocs/exemple.fr/script.php
```

`Templates` propose les planifications courantes ; `DefaultCommand` la commande d'exemple (PHP du site ou
`/bin/bash …/script.sh`).

### 2.15 `internal/siteaction` : actions personnalisées

**Rôle.** Boutons écrits par l'administrateur ou le gestionnaire de sites (libellé, dossier relatif, commandes),
lancés par tous ceux qui ont accès au site. Table `w3panel_site_action` (migration 41).

**Fonctionnement.** `Check` valide (libellé 40 caractères, dossier relatif sans `..`, 4096 caractères et 50 lignes
au plus, pas de caractère de contrôle) ; 20 actions au plus par site. `Store.Claim` empêche deux exécutions du même
bouton ; `Execute` envoie une demande JSON `siteshell.Request` à `w3panel-root shell run` (exécution sous le
compte du site, confinée, 10 min au plus) ; `Store.Finish` garde l'état (`running`, `success`, `failure`,
`interrupted` calculé) et la sortie. Détail de l'exécution : `internal/siteshell` dans
[doc_systeme-root.md](doc_systeme-root.md).

### 2.16 `internal/sitelogs` : journaux d'un site

`Files(ctx, run, user, service)` et `Read(ctx, run, user, service, name, lines)` listent et lisent les journaux
**sous le compte du site** (`ls`, lecture des dernières lignes ; un journal compressé trop grand une fois
décompressé rend `ErrTooLarge`). Services : `nginx` (`/var/log/w3panel/nginx/<compte>`) et `php`
(`/home/<compte>/logs/php`). Nombres de lignes admis : `LineChoices` (10 à 10 000). `ParseAccess`,
`ParseNginxError`, `ParsePHPFPM` découpent les formats pour l'affichage. Toute autre valeur rend `ErrInvalid`.

Ce paquet sert la vue « Log files » de l'onglet Logs (`/site/{domainName}/logs`). La vue « Advanced logs »
(`/site/{domainName}/logs/events`) passe par `internal/logview` : [doc_journaux.md](doc_journaux.md).

### 2.17 `internal/filemanager` : gestionnaire de fichiers

**Rôle.** Dorsal du gestionnaire de fichiers (Webix FileManager) du panneau et de l'API.

**Règles.** Aucune opération en root : chaque commande est lancée sous le compte du site (`Jail{User, Home}`,
`NewJail` refuse `root`, `wpanel`, un nom vide ou douteux). `..` refusé ; tout chemin est résolu par `realpath -e`
sous le compte et doit rester sous `/home/<compte>` composant par composant (`IsWithin`). Une opération sur une
entrée (suppression, renommage, copie, archive) agit sur le lien lui-même ; une opération sur un contenu le résout.

| Élément | Description |
|---|---|
| `Manager{Run, MaxTransfer, Log, Scanner}` | `MaxTransfer` : 512 Mio par défaut (`DefaultMaxTransfer`) ; `Scanner` : antivirus des envois |
| `Folders`, `Files`, `Dirs`, `Directories`, `Read`, `Write`, `Upload`, `MakeFile`, `MakeDir`, `Rename`, `Delete`, `Copy`, `Move`, `Permissions`, `ChmodEntry`, `Extract`, `Compress`, `Stat`, `List`, `Inspect` | opérations |
| Bornes | 16 Mio dans l'éditeur, 1 000 résultats de recherche, 100 000 fichiers par archive, 500 dossiers par liste |
| `InfectedError` | envoi refusé par l'antivirus, rien n'est écrit |

### 2.18 `internal/siteredis` : Redis propre à un site

**Rôle.** Instance `w3panel-redis@<compte>` sous le compte du site, sans port TCP, sans persistance.

| Élément | Description |
|---|---|
| `Unit`, `UnitFile`, `Socket`, `ConfFile` | `w3panel-redis@<compte>`, `/run/w3panel-redis/<compte>/redis.sock`, `/etc/w3panel/redis/<compte>.conf` |
| `Service.Enable`, `Disable`, `Teardown` | activation (fichier `MAXMEMORY`, unité propre au site, `enable --now`), arrêt, retrait à la suppression |
| `DefaultLimit`, `SetDefaultLimit`, `Limit`, `SetSiteLimit` | limite par défaut (`redis_default_max_memory_mb`, 64 Mo) ou propre au site, 16 à 1024 Mo (`ErrMaxMemory`) ; fixée par l'administrateur seul |
| `SyncUnits`, `StopShared` | `site:redis:sync` ; arrêt du Redis commun de la distribution |

### 2.19 `internal/appproxy` : relais du mode port

**Rôle.** Relais lancé par `w3panel-app-port@<compte>.service` (`/usr/bin/w3panel app-port-relay --port N`,
`cmd/w3panel/main.go`). Il accepte les connexions de nginx sur la porte et les transmet vers
`127.0.0.1:<port>`, **seulement** si la connexion est acceptée par un processus du compte du site :
`ProcOwner` lit `/proc/net/tcp` et `tcp6` (`ProcFiles`) et compare l'UID. Sinon la connexion est fermée (nginx rend
502). Arrêt après 5 min sans connexion (`IdleExit`).

Côté panneau, les portes se gèrent par `siteops.Ops.EnableAppGate` (mode port : fichier du port, puis porte relancée)
et `EnableAppProxy` (mode socket) ; une seule des deux est active (`Conflicts=` dans les unités).

### 2.20 `internal/pagecache` et `resources/page-cache` : cache de pages de nginx

**Rôle.** Cache FastCGI de nginx pour les sites PHP dont le modèle prévoit un contrôleur (`Generic`, `WordPress`).
Table `w3panel_site_page_cache` (référence) ; copies : `~/.wpanel-cache/settings.json` et `controller.php`
(écrits sous le compte du site), zones et jetons dans `/etc/nginx/conf.d/w3panel-cache.conf` (écrits par
`w3panel-root cache zones`), directives dans le vhost.

| Élément | Description |
|---|---|
| `Settings{Controller, Enabled, Token, Lifetime, Excludes, ExcludedParams, SizeMiB}` | réglages ; durée par défaut 604 800 s, au plus 31 536 000 s |
| `FromTemplate(meta)`, `Insert` | réglages initiaux tirés de `varnishCacheSettings` du modèle |
| `Service.Save(ctx, s, Input)` | `switchTo` : base, fichiers, puis zone **avant** le vhost à l'activation, vhost **avant** la zone à la désactivation ; tout remis en cas d'échec |
| `WriteFiles`, `SyncZones`, `Zones` | copies sur disque et zones |
| `PurgeAll`, `PurgeURLs` | `w3panel-root cache purge` (sans requête HTTP) ; `ErrNoCache`, `ErrDisabled` |
| `DefaultSize`, `SetDefaultSize`, `ValidSize` | taille de zone (`page_cache_default_size_mib`, 256 Mio par défaut) |
| `UpdateControllers` | `cache:controllers:update` (à chaque mise à jour) |
| `SiteDeleted` | crochet `OnDelete` : zone retirée |

Le contrôleur PHP (`resources/page-cache/controller/{generic,wordpress}/controller.php`) est chargé par
`auto_prepend_file` quand le cache est actif. Il décide de ce qui peut être gardé (en-tête `X-Accel-Expires`) et
purge le site entier par `http://127.0.0.1/.wpanel-cache-purge/*` avec l'en-tête `X-Wpanel-Purge-Token`, comparé par
nginx à `$wpanel_purge_token`.

### 2.21 `internal/appversions` et `internal/appupgrade` : applications du serveur

Ces paquets ne concernent pas un site mais les logiciels du serveur qui servent les sites (onglet Paramètres >
Applications).

- `appversions.Service.List` relève, sans root, les applications suivies (`dpkg-query -W`, `apt-cache policy`) :
  version installée, candidate, dépôts ; rien en base, le panneau ne lance jamais `apt-get update`
  (`ListsRefresh`, avertissement au-delà de 48 h, `StaleAfter`).
- `Simulate` lance `apt-get -s` sous `wpanel` ; `Upgrade` simule puis transmet à `w3panel-root apps start` le
  paquet de référence et l'empreinte du plan (`Fingerprint`, SHA-256) ; root refait la simulation et refuse si le
  plan a changé ou si un paquet serait ajouté ou retiré.
- `appupgrade` porte ce que le panneau et `w3panel-root` doivent voir de la même façon : `Tracked` (nginx,
  ModSecurity, PHP, MariaDB, PostgreSQL, Redis, ProFTPD, UFW, rclone ; `Upgradable` vrai pour PHP, Redis, ProFTPD,
  UFW, rclone), `ParseSimulation`, `Fingerprint`, `Operation` (état écrit par root dans
  `/var/lib/w3panel/apps/ops/<id>.json`).

### 2.22 `internal/hostrebuild` : reconstruction des sites

**Rôle.** `wpanelctl host:rebuild` (appelé par `w3panel-rebuild`) recrée tous les sites décrits par une base
remise depuis l'archive système sur une machine neuve, puis restaure la dernière archive distante de chacun.

**Fonctionnement (`Rebuilder.Run(ctx, Options{Restore, Identity})`).** Journal en base (clé `host_rebuild_journal`,
lié à `/etc/machine-id`) : par site, commencé, recréé, restauré ; une relance reprend là où elle s'est arrêtée. Avant
toute recréation (sauf `--no-restore`), configuration rclone réécrite et catalogue distant lu (illisible : arrêt).
Chaque site passe par `SiteRebuilder.RebuildSite` (`sitecreate.Creator`), puis `Restorer.Restore` ; une restauration
en échec se replie sur l'archive précédente, 3 au plus (`MaxArchives`). La tâche cron de la sauvegarde distante
n'est réécrite qu'à la fin, si tout a réussi. Rend `Report{Sites, Schedule, ScheduleNote}`.

Procédure complète : [doc_installation.md](../installation/doc_installation.md) et
[doc_sauvegardes.md](doc_sauvegardes.md).

### 2.23 `internal/leftovers` : restes d'opérations interrompues

`Scan(ctx, db, Paths, now)` compare aux sites de la base, en lecture seule : membres de `w3panel-sites`, vhosts
`<clé>.conf` du groupe `wpanel` dans `/etc/nginx/sites-enabled` (hors vhosts du panneau), fichiers
`/etc/cron.d/<compte>` dont la première ligne est `MAILTO=""`. Un élément modifié depuis moins d'une heure
(`MinAge`) est ignoré. Appelé par `wpanelctl tasks:check` (07:05), qui crée une notification « Leftovers of
interrupted site operations ». Rien n'est supprimé : la réparation est manuelle.

## 3. Unités systemd des sites

Le paquet livre des **modèles** dans `/lib/systemd/system` (`packaging/systemd/*@.service|.socket`), intégrés aussi à
`w3panel-root` par `packaging/systemd/units.go` (paquet `systemdunits`). `w3panel-root unit write <unité>`
(`internal/rootop/siteunit.go`) en tire une **unité propre au site** dans `/etc/systemd/system`, calculée à partir
du seul nom de l'unité ; systemd la préfère au modèle et dpkg ne la retire jamais. Pour PHP-FPM, les lignes
`ExecStart` et `ExecReload` du modèle (script `w3panel-php-fpm`) sont remplacées par `php-fpm<v>` sur le fichier
principal :

```ini
ExecStart=/usr/sbin/php-fpm8.3 --nodaemonize --fpm-config /etc/w3panel/php-fpm-main/8.3-exemplefr.conf
ExecReload=/usr/sbin/php-fpm8.3 -t --fpm-config /etc/w3panel/php-fpm-main/8.3-exemplefr.conf
ExecReload=/bin/kill -USR2 $MAINPID
```

| Unité | Instance | Compte | Points clés |
|---|---|---|---|
| `w3panel-php-fpm@.service` | `<version>-<clé FPM>` | maître root, processus du site | `Type=notify`, `OOMPolicy=continue`, `MemoryMax=1G`, `CPUQuota=100%`, `TasksMax=200` par défaut (remplacés par `set-property`), `NoNewPrivileges`, `CapabilityBoundingSet` réduit, `IPAddressDeny=169.254.0.0/16 fd00:ec2::254/128` (service de métadonnées) |
| `w3panel-redis@.service` | compte | compte du site | `redis-server --port 0 --unixsocket … --save "" --appendonly no --maxmemory ${MAXMEMORY}` ; `ConditionPathExists=/etc/w3panel/redis/%i.conf` ; `RestrictAddressFamilies=AF_UNIX` |
| `w3panel-app@.socket` / `.service` | compte | porte root:www-data 0660 ; relais sous le compte | `systemd-socket-proxyd --exit-idle-time=5min /home/%i/run/app.sock` ; `Conflicts=w3panel-app-port@%i.socket` |
| `w3panel-app-port@.socket` / `.service` | compte | idem | `/usr/bin/w3panel app-port-relay --port ${APP_PORT}` (`EnvironmentFile=/etc/w3panel/app-ports/%i`) ; pas d'unité propre au site : dépend du programme `w3panel` (L365) |
| `w3panel-adminer-sqlite@.service` | compte | compte du site | Adminer des bases SQLite liées ; voir [doc_bases-sql.md](doc_bases-sql.md) |

## 4. Écarts relevés et limites connues

**Commentaires du code en écart avec le code** (à corriger dans le code, pas ici) :

- `internal/cronjobs/cronjobs.go` : le commentaire du paquet dit que le fichier cron est réécrit « dans la
  transaction » ; `Service.change` l'écrit après la validation de la transaction (et son propre commentaire le dit).
- `internal/sitecreate/wordpress.go` : le commentaire de `installWordPress` cite des noms `wp1/wu1` ;
  `databases.UniqueNames` produit `wpdb01`… .
- `internal/site/site.go` : le commentaire d'`AppRunDir` annonce un dossier en 770 que nginx joint par le groupe du
  site ; la création le fait en 750 (`sitecreate.Create`, `RebuildSite`) alors que `siteops.Ops.EnsureAppRunDir`
  le fait en 770, et nginx passe par la porte de root, pas par ce dossier. **Non vérifié** : effet pratique
  (le relais tourne sous le compte du site, propriétaire du dossier).

**Limites connues** (détail dans [doc_limites-et-constats.md](../developpement/doc_limites-et-constats.md)) : L24 et L35
(noms ASCII, punycode à saisir), L40 et L370 (arrêt brutal ou arrêt du panneau pendant une création), L180
(versions de PHP proposées seulement à la création), L365 (sites après retrait du paquet).

**Non vérifié** : le détail des pages du panneau (gabarits, messages affichés) et des réponses de l'API pour chaque
opération ; le comportement réel sur un serveur (aucun essai lancé pour ce document).
