# Composants de W3Panel

[English](../../en/architecture/components.md) · **Français**

Sommaire : [Répertoires](#répertoires-du-dépôt) · [Binaires](#binaires) · [Paquets par couche](#paquets-internal-par-couche) ·
[Dépendances](#dépendances-entre-paquets) · [Règles observées](#règles-de-dépendance-observées) ·
[Assemblage](#assemblage--internalapp-et-internalservices)

Ce document décrit l'organisation du code de `W3Panel/` (module Go `w3panel` depuis G-429 ; le dossier garde son nom). Les chemins sont relatifs à
`W3Panel/`. Le fonctionnement à l'exécution est dans [doc_flux.md](doc_flux.md), la présentation générale dans
[doc_vue-ensemble.md](doc_vue-ensemble.md).

## Répertoires du dépôt

| Répertoire | Contenu | Livré sur le serveur |
|---|---|---|
| `cmd/` | un dossier par binaire (`main.go`) et, pour les binaires à modules, `modules.go` et `modules_<nom>.go` | binaires dans `/usr/bin` et `/usr/lib/w3panel/libexec` |
| `internal/` | 118 paquets Go : tout le code métier, le serveur HTTP, la CLI, l'API, les modules | dans les binaires |
| `internal/store/sql/` | migrations SQLite du panneau (`0001_base_schema.sql` à `0051_site_mcp_domain.sql`) | intégrées au binaire (`go:embed`) |
| `internal/i18n/translations/` | XLIFF : `messages` et `validators` en 33 langues, `security` | intégrées au binaire |
| `internal/frontend/dist/` | front compilé par Vite (non versionné, sauf les `.keep`) | intégré au binaire |
| `web/` | sources du front : `templates/` (gabarits gonja : `Admin/`, `Frontend/`, `Layout/`, `Module/`, `UI/`), `src/` (JS, CSS), `plugins/` (plugin Vite `w3panel-templates.js`), `public/` (images), `package.json` | non (compilé dans le binaire) |
| `resources/` | squelettes de compte (`etc/skel`), modèles sshd, ProFTPD, logrotate, pool PHP-FPM (`etc/`), blocs de vhost (`nginx/vhost_template/`), 12 modèles de vhost (`vhost-templates/`), contrôleur du cache de pages (`page-cache/`) ; paquet Go `w3panel/resources` (`resources.go`, modèles intégrés par `go:embed`) | `/usr/share/w3panel/resources/` (sans `resources.go`) |
| `packaging/` | paquet Debian : `build-deb.sh`, `VERSION`, `config.toml`, `debian/` (control, scripts du mainteneur), `systemd/` (unités et paquet Go `w3panel/packaging/systemd`), `sudoers/`, `cron/`, `logrotate/`, `bin/` (`wpanelctl`, `wpanelctlWrapper`), `libexec/` (scripts root), `system/` (nginx, ProFTPD), `apt/` (crochets), `waf/` (règles CRS 4.30.0 et extensions), `adminer/`, `release-site/`, `w3panel-install`, `w3panel-setup`, `w3panel-rebuild` ; tests du paquet (`*_test.go`) | selon `build-deb.sh` |
| `docs/` | documentation ; seuls les `doc_*` sont versionnés | `doc_installation.md`, `docs/fr/api/doc_api-rest.md`, `README.md` dans `/usr/share/doc/w3panel/` |
| `build/` | sorties de compilation et candidats (ignoré par `.gitignore`) | non |

`Makefile` : cibles `front`, `build`, `test`, `deb`, `clean` (détail dans
[doc_developpement.md](../developpement/doc_developpement.md)).

## Binaires

Tous, sauf `w3panel-modtool`, sont compilés en statique (`CGO_ENABLED=0 go build -trimpath`) par `packaging/build-deb.sh` ; seuls
`w3panel`, `w3paneld` et `w3panel-api` reçoivent la version (`-X main.version=<version>`).

| Binaire (`cmd/…`) | Installé en | Lancé par, sous | Rôle | Paquets internes importés directement |
|---|---|---|---|---|
| `w3panel` | `/usr/bin/w3panel` ; lien `/usr/lib/w3panel/wpanelctl` | `w3panel.service` (`wpanel`) ; cron, `w3panel-setup` ; unités `w3panel-clamav-relay` (`clamav`) et `w3panel-app-port@` (compte du site) | `serve` (panneau), commandes d'exploitation (`config check`, `tls check`, `tls selfsigned`, `db check`, `db migrate`, `db encrypt-secrets`, `db backup`, `db snapshot`, `db register-server`, `db purge-events`, `metrics site-disk`, `repos …`, `version`), relais `clamav-relay` et `app-port-relay` ; sous le nom `wpanelctl` ou par `w3panel ctl`, la CLI (`app.RunCtl`) | `app`, `appproxy`, `clamrelay`, `config`, `repos`, `tlsconf` ; modules `git`, `console`, `mcp`, `staging` |
| `w3panel-api` | `/usr/bin/w3panel-api` | `w3panel-api.service` (`wpanel`, désactivée par défaut) | `serve` (API REST), `keys` (`create`, `renew`, `list`, `set-ips`, `revoke`), `jobs active`, `openapi`, `version` | `app`, `account`, `api/apikey`, `api/jobs`, `config`, `sitesecurity`, `store` ; module `git` |
| `w3paneld` | `/usr/bin/w3paneld` | `w3paneld.service` (`wpanel`) | mesures du serveur et des sites chaque minute (`--once` : une mesure) | `config`, `metrics`, `store` |
| `w3panel-root` | `/usr/lib/w3panel/libexec/w3panel-root` | `sudo -n` depuis `wpanel` (root) | opérations root contrôlées : domaines `account`, `service`, `unit`, `nginx`, `cache`, `sshd`, `proftpd`, `firewall`, `timezone`, `file`, `apps`, `antivirus`, `quota`, `proc`, `shell`, `module`, `extmodule` ; code 2 = refus | `extmodule`, `module`, `rootop`, `siteshell` ; modules `git`, `console` |
| `w3panel-chown-tree` | `/usr/lib/w3panel/libexec/` | `sudo -n` (root) | change le propriétaire d'un arbre sous `/home/<compte>` sans suivre les liens | `chowntree`, `rootop` |
| `w3panel-logread` | `/usr/lib/w3panel/libexec/` | `sudo -n` (root) ou `sudo -u <site>` | lecture des journaux : `query`, `count`, `export`, `since`, `follow` | `logevents`, `logread` |
| `w3panel-restore-files` | `/usr/lib/w3panel/libexec/` | `sudo -u <site>` (panneau) ou `runuser` (`w3panel-rclone fetch`) ; refuse root | `extract`, `swap`, `rollback` des fichiers restaurés ; `staging-*` : fichiers d'un Staging | `restorefiles`, `stagingfiles` |
| `w3panel-modtool` | poste de l'éditeur, hors du paquet | à la main | clé, paquets et catalogue signé des modules externes ([doc_modules-externes.md](../modules/doc_modules-externes.md)) | `modtool` |
| `w3panel-acmedns` | `/usr/lib/w3panel/libexec/` | `w3panel-acmedns.service` (`w3panel-acmedns`) | serveur DNS de la zone déléguée et API sur `/run/w3panel-acmedns/api.sock` | `acmedns` |

Les scripts shell de `packaging/libexec/` (`w3panel-db-export`, `-db-import`, `-pg-export`, `-pg-import`,
`-rclone`, `-journal`, `-zfs`, `-php`, `-postgresql`, `-nginx-modules`, `-clamav`, `-php-fpm`) sont décrits dans
[doc_systeme-root.md](../modules/doc_systeme-root.md) (§8.2).

### Modules assemblés par binaire

Chaque module s'enregistre dans son `init()` (`module.Register`). Un binaire l'inclut par un import anonyme dans
`cmd/<binaire>/modules_<nom>.go`, fichier gardé par une étiquette de construction :

| Module | Étiquette d'exclusion | `w3panel` (panneau et CLI) | `w3panel-api` | `w3panel-root` |
|---|---|---|---|---|
| `git` | `w3panel_nogit` | oui | oui | oui |
| `console` | `w3panel_noconsole` | oui | non | oui |
| `mcp` | `w3panel_nomcp` | oui | non | non |
| `staging` | `w3panel_nostaging` | oui | non | non |

```sh
go build -tags w3panel_nomcp,w3panel_noconsole ./cmd/w3panel   # panneau sans MCP ni Console
```

## Paquets `internal/` par couche

Une ligne par paquet. La colonne « Document » renvoie au document de `modules/` (ou d'un autre dossier) qui le
détaille. Le classement par couche est une lecture des imports réels (section suivante), pas une règle imposée par
un outil, sauf pour les modules (`TestImportBoundaries`).

### Assemblage

| Paquet | Rôle | Document |
|---|---|---|
| `app` | assemble configuration, journal, bases, TLS, services et serveur pour chaque commande (`Serve`, `ServeAPI`, `RunCtl`, `DBMigrate`…) ; aucune règle métier | [doc_noyau-panneau.md](../modules/doc_noyau-panneau.md) |
| `services` | `services.Build` : un seul assemblage des cas d'usage pour le panneau, l'API et `wpanelctl` | [doc_noyau-panneau.md](../modules/doc_noyau-panneau.md) |

### Entrées (panneau, API, CLI)

| Paquet | Rôle | Document |
|---|---|---|
| `panel` | gestionnaires HTTP du panneau : contrôle d'accès, pages, formulaires, relais de l'API, Adminer, points d'entrée des modules | [doc_noyau-panneau.md](../modules/doc_noyau-panneau.md) |
| `api` | serveur de l'API REST : authentification par clé, adresses, débit, audit, relais du panneau | [doc_api-rest.md](../api/doc_api-rest.md) |
| `api/apikey` | clés de l'API (base propre à l'API), portées | [doc_api-rest.md](../api/doc_api-rest.md) |
| `api/jobs` | tâches asynchrones de l'API, verrous par site et par base | [doc_api-rest.md](../api/doc_api-rest.md) |
| `api/routes` | routes de l'API par ressource (`/sites`, `/users`, `/databases`, `/jobs`, `/host`, modules) | [doc_api-rest.md](../api/doc_api-rest.md) |
| `cli` | `wpanelctl` : commandes, options, profils selon `SUDO_USER` | [doc_cli.md](../api/doc_cli.md) |

### Socle du panneau (HTTP, rendu, comptes)

| Paquet | Rôle | Document |
|---|---|---|
| `config` | configuration TOML typée et validée, variables `W3PANEL_*` | [doc_configuration.md](../configuration/doc_configuration.md) |
| `httpserver` | serveur HTTP(S), délais, arrêt gracieux avec suivi | [doc_noyau-panneau.md](../modules/doc_noyau-panneau.md) |
| `lifecycle` | suivi des requêtes et tâches de fond, annulation puis attente à l'arrêt | [doc_noyau-panneau.md](../modules/doc_noyau-panneau.md) |
| `web` | routeur (`http.ServeMux`), intercepteurs communs, `/healthz`, `/assets/`, `/robots.txt` | [doc_noyau-panneau.md](../modules/doc_noyau-panneau.md) |
| `frontend` | front compilé intégré (`go:embed`), contrôle de fraîcheur | [doc_noyau-panneau.md](../modules/doc_noyau-panneau.md) |
| `view` | rendu gonja, fonctions des gabarits, `CheckAll` au démarrage | [doc_noyau-panneau.md](../modules/doc_noyau-panneau.md) |
| `i18n` | traductions XLIFF, replis de langue, pluriels | [doc_noyau-panneau.md](../modules/doc_noyau-panneau.md) |
| `routes` | table des 116 routes nommées du panneau, `path()` | [doc_noyau-panneau.md](../modules/doc_noyau-panneau.md) |
| `form` | formulaires : noms, rendu, CSRF | [doc_noyau-panneau.md](../modules/doc_noyau-panneau.md) |
| `validate` | contraintes de validation et messages | [doc_noyau-panneau.md](../modules/doc_noyau-panneau.md) |
| `uiskin` | thème choisi par chaque compte | [doc_noyau-panneau.md](../modules/doc_noyau-panneau.md) |
| `session` | sessions serveur (SQLite), cookie, CSRF | [doc_noyau-panneau.md](../modules/doc_noyau-panneau.md) |
| `addrkey` | adresse d'un client dans la clé d'un limiteur (IPv6 par /64) | [doc_securite.md](../securite/doc_securite.md) |
| `auth` | mots de passe, TOTP, limitation des tentatives | [doc_noyau-panneau.md](../modules/doc_noyau-panneau.md) |
| `account` | comptes du panneau, connexion, MFA, journal d'audit | [doc_noyau-panneau.md](../modules/doc_noyau-panneau.md) |
| `qrcode` | QR code SVG (MFA) | [doc_noyau-panneau.md](../modules/doc_noyau-panneau.md) |
| `secret` | chiffrement des secrets de la base avec `app_secret` | [doc_noyau-panneau.md](../modules/doc_noyau-panneau.md) |

### Données

| Paquet | Rôle | Document |
|---|---|---|
| `store` | ouverture SQLite, migrations, contrôle du schéma, copies | [doc_modele-donnees.md](../donnees/doc_modele-donnees.md) |

### Exécution système et côté root

| Paquet | Rôle | Document |
|---|---|---|
| `system` | commandes sans shell, listes fermées, `sudo`, écriture atomique, verrous, faux exécuteur (`system.Fake`) | [doc_systeme-root.md](../modules/doc_systeme-root.md) |
| `rootop` | contrôles de `w3panel-root`, refaits côté root | [doc_systeme-root.md](../modules/doc_systeme-root.md) |
| `chowntree` | changement de propriétaire par descripteurs (`openat2`) | [doc_systeme-root.md](../modules/doc_systeme-root.md) |
| `siteshell` | commandes sous le compte d'un site, confinées par `systemd-run` | [doc_systeme-root.md](../modules/doc_systeme-root.md) |

### Sites

| Paquet | Rôle | Document |
|---|---|---|
| `site` | sites (lecture), accès par compte | [doc_sites.md](../modules/doc_sites.md) |
| `sitecreate` | création des sites, WordPress, reconstruction, pile d'annulation | [doc_sites.md](../modules/doc_sites.md) |
| `siteops` | opérations des sites : vhost, pools, réglages, suppression, suspension, portes des applications | [doc_sites.md](../modules/doc_sites.md) |
| `sitelock` | verrou par site commun aux trois entrées | [doc_sites.md](../modules/doc_sites.md) |
| `sitedomain` | domaines servis, jokers, conflits | [doc_sites.md](../modules/doc_sites.md) |
| `sitenames` | migration des fichiers d'un site vers le nom de son compte | [doc_sites.md](../modules/doc_sites.md) |
| `vhost` | rendu des vhosts nginx | [doc_sites.md](../modules/doc_sites.md) |
| `vhostguard` | contrôle fermé du vhost modifié par un jeton MCP | [doc_modules-optionnels.md](../modules/doc_modules-optionnels.md) |
| `vhosttpl` | modèles de vhost (table `vhost_template`) | [doc_sites.md](../modules/doc_sites.md) |
| `phpfpm` | pools PHP-FPM (modèle partagé avec `w3panel-root`) | [doc_sites.md](../modules/doc_sites.md) |
| `phpversions` | versions de PHP-FPM et extensions interdites | [doc_sites.md](../modules/doc_sites.md) |
| `psl` | Public Suffix List intégrée | [doc_sites.md](../modules/doc_sites.md) |
| `webaccess` | accès de nginx par ACL, plafond 640/750 | [doc_sites.md](../modules/doc_sites.md) |
| `siteusers` | connexion SSH/SFTP du compte du site, comptes FTPS | [doc_sites.md](../modules/doc_sites.md) |
| `cronjobs` | tâches cron des sites | [doc_sites.md](../modules/doc_sites.md) |
| `siteaction` | actions personnalisées des sites | [doc_sites.md](../modules/doc_sites.md) |
| `sitelogs` | journaux des sites | [doc_sites.md](../modules/doc_sites.md) |
| `filemanager` | gestionnaire de fichiers (sous le compte du site) | [doc_sites.md](../modules/doc_sites.md) |
| `siteredis` | Redis propre au site | [doc_sites.md](../modules/doc_sites.md) |
| `appproxy` | relais du mode port des applications Node.js et Python | [doc_sites.md](../modules/doc_sites.md) |
| `appversions` | onglet Paramètres > Applications | [doc_sites.md](../modules/doc_sites.md) |
| `appupgrade` | règles de mise à jour communes au panneau et à `w3panel-root` | [doc_sites.md](../modules/doc_sites.md) |
| `pagecache` | cache de pages de nginx | [doc_sites.md](../modules/doc_sites.md) |
| `hostrebuild` | reconstruction des sites après la perte du serveur | [doc_sites.md](../modules/doc_sites.md) |
| `leftovers` | inventaire des restes sans site (`tasks:check`) | [doc_sites.md](../modules/doc_sites.md) |

### Certificats

| Paquet | Rôle | Document |
|---|---|---|
| `certs` | certificats des sites : import, Let's Encrypt HTTP-01 et DNS-01, renouvellement | [doc_certificats.md](../modules/doc_certificats.md) |
| `acmedns` | serveur ACME-DNS (DNS, API, état) et sa partie panneau | [doc_certificats.md](../modules/doc_certificats.md) |
| `customdomain` | domaine du panneau : certificat, vhost des défis et redirections | [doc_certificats.md](../modules/doc_certificats.md) |
| `tlsconf` | certificat du panneau : validation, rechargement, SNI, auto-signé | [doc_certificats.md](../modules/doc_certificats.md) |

### Bases de données

| Paquet | Rôle | Document |
|---|---|---|
| `sqlserver` | serveur SQL des sites, quel que soit le moteur | [doc_bases-sql.md](../modules/doc_bases-sql.md) |
| `sqldump` | analyse d'un dump sans l'exécuter : objets créés ou touchés | [doc_bases-sql.md](../modules/doc_bases-sql.md) |
| `mysqladmin` | administration MariaDB | [doc_bases-sql.md](../modules/doc_bases-sql.md) |
| `pgadmin` | administration PostgreSQL | [doc_bases-sql.md](../modules/doc_bases-sql.md) |
| `pginstall` | installation de PostgreSQL depuis l'administration | [doc_bases-sql.md](../modules/doc_bases-sql.md) |
| `databases` | bases et utilisateurs SQL des sites (cas d'usage) | [doc_bases-sql.md](../modules/doc_bases-sql.md) |
| `adminer` | relais `/adminer/`, connexion automatique | [doc_bases-sql.md](../modules/doc_bases-sql.md) |
| `fastcgi` | client FastCGI minimal | [doc_bases-sql.md](../modules/doc_bases-sql.md) |
| `sitesqlite` | bases SQLite3 liées à un site | [doc_bases-sql.md](../modules/doc_bases-sql.md) |

### Sauvegardes

| Paquet | Rôle | Document |
|---|---|---|
| `backup` | copies locales des bases, dumps et imports | [doc_sauvegardes.md](../modules/doc_sauvegardes.md) |
| `remotebackup` | sauvegarde distante (rclone), catalogue, restauration | [doc_sauvegardes.md](../modules/doc_sauvegardes.md) |
| `backupexcludes` | exclusions de la sauvegarde distante | [doc_sauvegardes.md](../modules/doc_sauvegardes.md) |
| `restorefiles` | extraction sûre et échange des fichiers restaurés | [doc_sauvegardes.md](../modules/doc_sauvegardes.md) |
| `cloud` | instantanés des hébergeurs et ZFS | [doc_sauvegardes.md](../modules/doc_sauvegardes.md) |

### Supervision

| Paquet | Rôle | Document |
|---|---|---|
| `metrics` | mesures écrites par `w3paneld` | [doc_supervision.md](../modules/doc_supervision.md) |
| `sitemetrics` | mesures par site, disque | [doc_supervision.md](../modules/doc_supervision.md) |
| `dashboard` | séries du tableau de bord | [doc_supervision.md](../modules/doc_supervision.md) |
| `instance` | informations du serveur | [doc_supervision.md](../modules/doc_supervision.md) |
| `monitor` | seuils et état des services (`monitor:check`) | [doc_supervision.md](../modules/doc_supervision.md) |
| `notify` | notifications (table `notification`), réveil de l'envoi | [doc_supervision.md](../modules/doc_supervision.md) |
| `alerts` | envoi SMTP et webhook | [doc_supervision.md](../modules/doc_supervision.md) |
| `logevents` | journaux structurés : modèle, masquage, registre des sources | [doc_journaux.md](../modules/doc_journaux.md) |
| `logread` | lecture des journaux de la machine (`w3panel-logread`) | [doc_journaux.md](../modules/doc_journaux.md) |
| `logview` | page Logs : portées, fusion, positions, temps réel | [doc_journaux.md](../modules/doc_journaux.md) |
| `logwatch` | notification des événements graves (`logs:watch`) | [doc_journaux.md](../modules/doc_journaux.md) |
| `uptime` | sonde de disponibilité des sites | [doc_supervision.md](../modules/doc_supervision.md) |
| `diskquota` | quotas de disque des sites | [doc_supervision.md](../modules/doc_supervision.md) |
| `taskstate` | dernière réussite des tâches planifiées | [doc_supervision.md](../modules/doc_supervision.md) |
| `versioncheck` | contrôle de la dernière version publiée | [doc_supervision.md](../modules/doc_supervision.md) |

### Sécurité des sites et du serveur

| Paquet | Rôle | Document |
|---|---|---|
| `waf` | pare-feu applicatif ModSecurity + CRS | [doc_securite-sites.md](../modules/doc_securite-sites.md) |
| `firewall` | pare-feu UFW | [doc_securite-sites.md](../modules/doc_securite-sites.md) |
| `loginprotection` | Login Protection (panneau, sshd, ProFTPD) | [doc_securite-sites.md](../modules/doc_securite-sites.md) |
| `antivirus` | antivirus ClamAV | [doc_securite-sites.md](../modules/doc_securite-sites.md) |
| `clamrelay` | relais filtrant vers `clamd` | [doc_securite-sites.md](../modules/doc_securite-sites.md) |
| `sitemcp` | accès MCP par le domaine d'un site : réglage, socket confié à nginx | [doc_modules-optionnels.md](../modules/doc_modules-optionnels.md) |
| `sitesecurity` | basic auth, Cloudflare seulement, IP et robots bloqués | [doc_securite-sites.md](../modules/doc_securite-sites.md) |
| `htpasswd` | fichiers de basic auth (SHA-512 crypt) | [doc_securite-sites.md](../modules/doc_securite-sites.md) |
| `hostadmin` | services, journaux, fuseau, redémarrage, basic auth du panneau | [doc_securite-sites.md](../modules/doc_securite-sites.md) |

### Modules

| Paquet | Rôle | Document |
|---|---|---|
| `module` | contrat, registre, activation, accès par site, migrations des modules | [doc_modules-optionnels.md](../modules/doc_modules-optionnels.md) |
| `modules/git` | module Git | [doc_modules-optionnels.md](../modules/doc_modules-optionnels.md) |
| `modules/git/gitexec` | partie root du module Git | [doc_modules-optionnels.md](../modules/doc_modules-optionnels.md) |
| `modules/git/keys` | clés SSH Ed25519 d'un site | [doc_modules-optionnels.md](../modules/doc_modules-optionnels.md) |
| `modules/git/provider` | fournisseurs Git, clés d'hôte épinglées | [doc_modules-optionnels.md](../modules/doc_modules-optionnels.md) |
| `modules/console` | module Console (terminal) | [doc_modules-optionnels.md](../modules/doc_modules-optionnels.md) |
| `modules/mcp` | module MCP | [doc_modules-optionnels.md](../modules/doc_modules-optionnels.md) |
| `modules/staging` | module Staging : onglet, droits, lien entre les deux sites, suivi des copies | [doc_staging.md](../modules/doc_staging.md) |
| `sitestaging` | cœur du Staging : création du site isolé, copie des fichiers et de la base | [doc_staging.md](../modules/doc_staging.md) |
| `stagingfiles` | copie des fichiers d'un Staging, sous le compte des sites | [doc_staging.md](../modules/doc_staging.md) |
| `stagingname` | noms d'un Staging, préfixe réservé | [doc_staging.md](../modules/doc_staging.md) |
| `proxyconf` | configuration d'un proxy inverse : document et contrôle, rendu du vhost, état des backends et du cache lu dans le journal d'accès | [doc_reverse-proxy.md](../modules/doc_reverse-proxy.md) |
| `siteproxy` | proxys inverses : les trois états, enregistrement du document, mise en service du vhost et retour arrière, zone de cache et purge | [doc_reverse-proxy.md](../modules/doc_reverse-proxy.md) |
| `extmodule` | modules externes : manifeste, paquet, catalogue signé, versions | [doc_modules-externes.md](../modules/doc_modules-externes.md) |
| `extmanage` | modules externes côté panneau et `wpanelctl` : installation, mise à jour, retrait, état en base | [doc_modules-externes.md](../modules/doc_modules-externes.md) |
| `extmodule/host` | socket des capacités : permissions, tâches, retour arrière | [doc_modules-externes.md](../modules/doc_modules-externes.md) |
| `extpage` | pages décrites en JSON par les modules externes | [doc_modules-externes.md](../modules/doc_modules-externes.md) |
| `modtool` | outils de publication de `w3panel-modtool`, hors du paquet | [doc_modules-externes.md](../modules/doc_modules-externes.md) |

### Utilitaires

| Paquet | Rôle | Document |
|---|---|---|
| `repos` | dépôts APT tiers, plateformes prises en charge | [doc_utilitaires.md](../modules/doc_utilitaires.md) |
| `phpjson` | équivalent de `json_encode` de PHP (ordre des clés) | [doc_utilitaires.md](../modules/doc_utilitaires.md) |
| `legacyname` | noms d'avant la 0.40.0 et migration d'un serveur installé sous ces noms (`w3panel migrate-name`) | [doc_installation.md](../installation/doc_installation.md) |
| `doccheck` | tests seuls : cohérence de la documentation, mots interdits | [doc_utilitaires.md](../modules/doc_utilitaires.md) |

Hors de `internal/` : `w3panel/resources` (`resources/resources.go` : modèle du pool, blocs de redirection) et
`w3panel/packaging/systemd` (`packaging/systemd/units.go` : unités des sites intégrées à `w3panel-root`).

## Dépendances entre paquets

Relevé le 30 déc. 2026 avec la commande suivante (imports de production, sans les fichiers `_test.go`), filtré sur
le module :

```sh
cd W3Panel
go list -f '{{.ImportPath}}: {{join .Imports " "}}' ./... | grep '^w3panel/'
```

Dans le tableau, le préfixe `w3panel/internal/` est retiré ; `resources` et `packaging/systemd` désignent
`w3panel/resources` et `w3panel/packaging/systemd`. « — » : aucun import du module (bibliothèque standard ou
dépendances externes seulement). `go list` voit aussi un paquet `build/essai-g269` (essai local dans `build/`,
ignoré par Git), omis ici.

| Paquet | Imports internes |
|---|---|
| `account` | `addrkey`, `auth`, `secret`, `store`, `validate` |
| `acmedns` | `certs`, `secret`, `site`, `store` |
| `addrkey` | — |
| `adminer` | `fastcgi`, `sqlserver` |
| `alerts` | `notify`, `secret`, `store` |
| `antivirus` | `notify`, `phpversions`, `rootop`, `site`, `store`, `system` |
| `api` | `addrkey`, `api/apikey`, `sitelock`, `store`, `web` |
| `api/apikey` | `module`, `store` |
| `api/jobs` | `sitelock`, `store` |
| `api/routes` | `account`, `antivirus`, `api`, `api/apikey`, `api/jobs`, `auth`, `backup`, `certs`, `cloud`, `config`, `cronjobs`, `customdomain`, `dashboard`, `databases`, `extmanage`, `extmodule`, `extmodule/host`, `filemanager`, `hostadmin`, `instance`, `module`, `notify`, `pagecache`, `phpversions`, `remotebackup`, `rootop`, `services`, `session`, `site`, `sitecreate`, `sitedomain`, `sitelogs`, `sitemetrics`, `sitenames`, `siteops`, `siteproxy`, `sitesecurity`, `siteusers`, `sqlserver`, `store`, `system`, `validate`, `vhost`, `vhosttpl`, `waf` |
| `app` | `account`, `adminer`, `alerts`, `api`, `api/apikey`, `api/jobs`, `api/routes`, `auth`, `certs`, `cli`, `cloud`, `config`, `databases`, `diskquota`, `extmanage`, `extmodule`, `extmodule/host`, `extpage`, `fastcgi`, `httpserver`, `instance`, `lifecycle`, `loginprotection`, `module`, `notify`, `panel`, `remotebackup`, `secret`, `services`, `session`, `sitecreate`, `sitemcp`, `sitemetrics`, `sitesecurity`, `siteusers`, `sqlserver`, `store`, `system`, `taskstate`, `tlsconf`, `uptime`, `versioncheck`, `view`, `web` |
| `appproxy` | — |
| `appupgrade` | — |
| `appversions` | `appupgrade`, `repos`, `system` |
| `auth` | — |
| `backup` | `databases`, `site`, `sqldump`, `sqlserver`, `stagingfiles`, `store`, `system` |
| `backupexcludes` | `phpjson` |
| `certs` | `notify`, `psl`, `secret`, `site`, `sitedomain`, `sitelock`, `store`, `system` |
| `chowntree` | — |
| `clamrelay` | — |
| `cli` | `account`, `acmedns`, `alerts`, `antivirus`, `api/apikey`, `auth`, `backup`, `certs`, `cloud`, `cronjobs`, `customdomain`, `databases`, `diskquota`, `extmanage`, `extmodule`, `hostadmin`, `hostrebuild`, `i18n`, `leftovers`, `logevents`, `loginprotection`, `logview`, `logwatch`, `module`, `monitor`, `notify`, `pagecache`, `remotebackup`, `secret`, `session`, `site`, `sitecreate`, `sitedomain`, `sitemetrics`, `sitenames`, `siteops`, `siteproxy`, `siteredis`, `sitesecurity`, `siteusers`, `sqlserver`, `store`, `system`, `taskstate`, `validate`, `vhosttpl`, `waf`, `webaccess` |
| `cloud` | `instance`, `notify`, `secret`, `store`, `system`, `taskstate` |
| `cmd/w3panel` | `app`, `appproxy`, `clamrelay`, `config`, `legacyname`, `modules/console`, `modules/git`, `modules/mcp`, `modules/staging`, `repos`, `tlsconf` |
| `cmd/w3panel-acmedns` | `acmedns` |
| `cmd/w3panel-api` | `account`, `api/apikey`, `api/jobs`, `app`, `config`, `modules/git`, `sitesecurity`, `store` |
| `cmd/w3panel-chown-tree` | `chowntree`, `rootop` |
| `cmd/w3panel-logread` | `logread` |
| `cmd/w3panel-modtool` | `modtool` |
| `cmd/w3panel-restore-files` | `restorefiles`, `stagingfiles` |
| `cmd/w3panel-root` | `extmodule`, `module`, `modules/console`, `modules/git`, `rootop`, `siteshell` |
| `cmd/w3paneld` | `config`, `metrics`, `store` |
| `config` | — |
| `cronjobs` | `site`, `sitelock`, `store`, `system`, `validate` |
| `customdomain` | `acmedns`, `certs`, `notify`, `psl`, `sitedomain`, `store`, `system`, `tlsconf`, `validate` |
| `dashboard` | `store` |
| `databases` | `mysqladmin`, `pgadmin`, `secret`, `site`, `sitelock`, `sqldump`, `sqlserver`, `stagingname`, `store`, `validate` |
| `diskquota` | `notify`, `sitemetrics`, `store`, `system` |
| `doccheck` | — (tests seuls) |
| `extmanage` | `account`, `extmodule`, `store`, `system` |
| `extmodule` | — |
| `extmodule/host` | `account`, `alerts`, `databases`, `extmanage`, `extmodule`, `lifecycle`, `notify`, `secret`, `site`, `sitecreate`, `sitelock`, `siteops`, `siteusers`, `sqlserver`, `store`, `system` |
| `extpage` | `extmodule`, `validate` |
| `fastcgi` | — |
| `filemanager` | `system` |
| `firewall` | `store`, `system`, `validate` |
| `form` | — |
| `frontend` | — |
| `hostadmin` | `htpasswd`, `site`, `system`, `validate` |
| `hostrebuild` | `cronjobs`, `databases`, `remotebackup`, `site`, `siteredis`, `sitesecurity`, `siteusers`, `store`, `waf` |
| `htpasswd` | — |
| `httpserver` | `lifecycle` |
| `i18n` | — |
| `instance` | — |
| `leftovers` | `store` |
| `legacyname` | — |
| `lifecycle` | — |
| `logevents` | — |
| `logread` | `logevents` |
| `logview` | `logevents`, `logread`, `site`, `store`, `system` |
| `logwatch` | `alerts`, `logevents`, `logread`, `notify`, `store` |
| `loginprotection` | `auth`, `store`, `system` |
| `metrics` | `store` |
| `modtool` | `extmodule` |
| `module` | `store` |
| `modules/console` | `module`, `store` |
| `modules/git` | `module`, `modules/git/gitexec`, `modules/git/keys`, `modules/git/provider`, `sitelock`, `siteshell`, `store` |
| `modules/git/gitexec` | `module`, `siteshell` |
| `modules/git/keys` | — |
| `modules/git/provider` | — |
| `modules/mcp` | `addrkey`, `module`, `store` |
| `modules/staging` | `module`, `sitelock`, `store` |
| `monitor` | `notify`, `store` |
| `mysqladmin` | `sqlserver` |
| `notify` | `store` |
| `packaging` | — (tests seuls) |
| `packaging/systemd` | — |
| `pagecache` | `psl`, `rootop`, `site`, `siteops`, `store`, `system`, `validate` |
| `panel` | `account`, `acmedns`, `addrkey`, `adminer`, `alerts`, `antivirus`, `api`, `api/apikey`, `api/routes`, `appupgrade`, `appversions`, `auth`, `backup`, `certs`, `cloud`, `cronjobs`, `customdomain`, `dashboard`, `databases`, `diskquota`, `extmanage`, `extmodule`, `extmodule/host`, `extpage`, `filemanager`, `firewall`, `form`, `hostadmin`, `i18n`, `instance`, `lifecycle`, `logevents`, `loginprotection`, `logview`, `module`, `monitor`, `mysqladmin`, `notify`, `pagecache`, `pginstall`, `phpjson`, `phpversions`, `proxyconf`, `psl`, `remotebackup`, `restorefiles`, `rootop`, `secret`, `session`, `site`, `siteaction`, `sitecreate`, `sitedomain`, `sitelock`, `sitelogs`, `sitemcp`, `sitemetrics`, `sitenames`, `siteops`, `siteproxy`, `siteredis`, `sitesecurity`, `siteshell`, `sitesqlite`, `sitestaging`, `siteusers`, `sqldump`, `sqlserver`, `store`, `system`, `taskstate`, `uiskin`, `uptime`, `validate`, `versioncheck`, `vhost`, `vhostguard`, `view`, `waf`, `web`, `webaccess` |
| `pgadmin` | `sqlserver` |
| `pginstall` | `phpversions`, `site`, `sqlserver`, `store`, `system` |
| `phpfpm` | `resources` |
| `phpjson` | — |
| `phpversions` | `appupgrade`, `appversions`, `site`, `store`, `system` |
| `proxyconf` | — |
| `psl` | — |
| `qrcode` | — |
| `remotebackup` | `backupexcludes`, `notify`, `phpjson`, `restorefiles`, `rootop`, `secret`, `site`, `sitelock`, `store`, `system`, `taskstate`, `validate`, `waf`, `webaccess` |
| `repos` | — |
| `resources` | — |
| `restorefiles` | — |
| `rootop` | `appupgrade`, `extmodule`, `module`, `packaging/systemd`, `phpfpm` |
| `routes` | — |
| `secret` | — |
| `services` | `acmedns`, `backup`, `certs`, `cloud`, `config`, `cronjobs`, `customdomain`, `databases`, `firewall`, `hostadmin`, `pagecache`, `remotebackup`, `secret`, `site`, `sitecreate`, `siteops`, `sitesecurity`, `sitestaging`, `siteusers`, `store`, `system`, `waf` |
| `session` | `store` |
| `site` | `account`, `sitelock`, `store` |
| `siteaction` | `siteshell`, `store` |
| `sitecreate` | `databases`, `pagecache`, `phpfpm`, `phpversions`, `psl`, `rootop`, `secret`, `site`, `sitedomain`, `sitelock`, `siteops`, `sitesecurity`, `siteusers`, `stagingname`, `store`, `system`, `validate`, `vhost`, `waf`, `webaccess` |
| `sitedomain` | `psl` |
| `sitelock` | — |
| `sitelogs` | `system` |
| `sitemetrics` | `dashboard`, `store`, `system` |
| `sitemcp` | `httpserver`, `site`, `siteops`, `store`, `system`, `waf` |
| `sitenames` | `pagecache`, `rootop`, `site`, `siteops`, `sitesecurity`, `system`, `vhost`, `waf` |
| `siteops` | `backupexcludes`, `customdomain`, `phpfpm`, `psl`, `resources`, `rootop`, `secret`, `site`, `sitedomain`, `sitelock`, `siteredis`, `sitesqlite`, `siteusers`, `store`, `system`, `validate`, `vhost`, `webaccess` |
| `siteproxy` | `pagecache`, `proxyconf`, `resources`, `site`, `sitecreate`, `sitedomain`, `sitelogs`, `siteops`, `store`, `system`, `vhost` |
| `siteredis` | `site`, `store`, `system` |
| `sitesecurity` | `htpasswd`, `site`, `siteops`, `store`, `system`, `validate`, `vhost` |
| `siteshell` | `module` |
| `sitesqlite` | `adminer`, `filemanager`, `store`, `system` |
| `sitestaging` | `account`, `backup`, `databases`, `module`, `mysqladmin`, `site`, `sitecreate`, `sitedomain`, `sitelock`, `siteops`, `sitesecurity`, `sqlserver`, `stagingfiles`, `stagingname`, `store`, `system`, `webaccess` |
| `siteusers` | `rootop`, `site`, `sitelock`, `store`, `system`, `validate` |
| `sqldump` | — |
| `sqlserver` | — |
| `stagingfiles` | `restorefiles` |
| `stagingname` | `psl` |
| `store` | `legacyname` |
| `system` | — |
| `taskstate` | `notify`, `store` |
| `tlsconf` | — |
| `uiskin` | `store` |
| `uptime` | `notify`, `store` |
| `validate` | — |
| `versioncheck` | — |
| `vhost` | `system` |
| `vhostguard` | `rootop`, `vhost` |
| `vhosttpl` | `phpjson`, `store` |
| `view` | `form`, `frontend`, `i18n`, `qrcode`, `routes` |
| `waf` | `account`, `site`, `siteops`, `store`, `system` |
| `web` | `frontend` |
| `webaccess` | `site`, `sitelock`, `store`, `system` |

## Règles de dépendance observées

Seule la première règle est vérifiée par un test ; les autres sont constatées dans le relevé ci-dessus.

1. **Le cœur n'importe jamais un module** (`TestImportBoundaries`, `internal/module/imports_test.go`) : seuls les
   fichiers `cmd/<binaire>/modules_<nom>.go` importent `internal/modules/…`. Le contrat `internal/module` n'importe
   que la bibliothèque standard, `internal/store` et `internal/proxyconf`. Un module n'importe que le contrat, ses propres paquets et
   `store`, `secret`, `sitelock`, `validate`, `taskstate`, `siteshell`, `addrkey`, `proxyconf`.
2. **Les entrées ne sont importées que par l'assemblage** : `panel` et `cli` ne sont importés que par `app` ;
   `api/routes` par `app` et `panel` (le panneau construit un serveur d'API vide, `routes.Register(s, &routes.Deps{})`,
   pour lister les points d'accès par portée et servir `/api/docs/` : `internal/panel/apiendpoints.go`).
3. **La configuration ne descend pas dans le métier** : `config` n'est importé que par les binaires, `app`,
   `services` et `api/routes`. Les cas d'usage reçoivent des valeurs (chemins, durées) dans leurs champs, pas la
   configuration.
4. **Le côté root ne lit pas la base du panneau** : `cmd/w3panel-root` importe `module`, `rootop`, `siteshell` ;
   `rootop` n'importe ni `store`, ni `site`, ni `system`. Il ne partage avec le panneau que des règles et modèles
   qui doivent être identiques des deux côtés : `phpfpm` (modèle du pool, via `resources`), `appupgrade`,
   `packaging/systemd` (unités des sites), `module` (répartition des opérations des modules).
5. **`w3paneld` reste minimal** : `config`, `metrics`, `store` seulement (`cmd/w3paneld/main.go` le dit dans
   son commentaire de tête).
6. **Socle HTTP sans métier** : `httpserver` n'importe que `lifecycle`, `web` que `frontend`, `view` que `form`,
   `frontend`, `i18n`, `qrcode`, `routes`.
7. **Paquets feuilles** (aucun import du module) : `appproxy`, `appupgrade`, `auth`, `chowntree`, `clamrelay`,
   `config`, `fastcgi`, `form`, `frontend`, `htpasswd`, `i18n`, `instance`, `lifecycle`, `logevents`, `phpjson`, `proxyconf`, `psl`, `qrcode`,
   `repos`, `restorefiles`, `routes`, `secret`, `sitelock`, `sqlserver`, `store`, `system`, `tlsconf`, `validate`,
   `versioncheck`, `modules/git/keys`, `modules/git/provider`. Les binaires les plus exposés n'embarquent que des
   feuilles : `w3panel-restore-files` (`restorefiles`), `w3panel-chown-tree` (`chowntree`, `rootop`).
8. **Paquets les plus partagés** (nombre de paquets et binaires importateurs) : `store` (61), `system` (38),
   `site` (29), `notify` (16), `sitelock` (16). Toute modification de leur API touche les trois entrées.
9. **Dépendances métier entre domaines** : `siteops` est le pivot des opérations de site (importé par `sitecreate`,
   `sitesecurity`, `waf`, `pagecache`, `sitenames`, `services`, `panel`, `cli`, `api/routes`) ; il importe aussi
   `customdomain`, seulement pour le chemin du vhost du domaine du panneau (`customdomain.DefaultVhost`, dans
   `Ops.ApplyConfigModes`, `internal/siteops/configmodes.go`), et `sitesqlite`.

Constat : `acmedns` contient à la fois le serveur DNS et la partie panneau, et importe `certs`, `site`, `store` ;
le binaire `w3panel-acmedns` embarque donc ces paquets (et le pilote SQLite) sans s'en servir pour le serveur.

## Assemblage : `internal/app` et `internal/services`

### `internal/app`

| Fonction | Fichier | Appelée par | Rôle |
|---|---|---|---|
| `Serve` | `app.go` | `w3panel serve` | démarre le panneau (ordre détaillé dans [doc_flux.md](doc_flux.md#démarrage-de-w3panel-serve)) |
| `ServeAPI` | `api.go` | `w3panel-api serve` | démarre l'API : base du panneau à jour exigée, base de l'API créée au besoin, gestionnaire de tâches |
| `OpenAPIStore`, `NewAPIServer` | `api.go` | `Serve`, `ServeAPI`, `w3panel-api keys …`, `openapi` | base de l'API (`apikey.Migrate`, `jobs.Migrate`) ; serveur de l'API et ses routes |
| `RunCtl` | `ctl.go` | `wpanelctl`, `w3panel ctl` | ouvre la base (migrée), lit le secret, `services.Build`, remplit `cli.Env` (appelant = `SUDO_USER`), `cli.Run` |
| `NewRunner` | `app.go` | les trois entrées | `system.Exec` avec `sudo_path`, `system.RootPrograms()`, `system.UserPrograms()`, `dry_run` |
| `DBCheck`, `DBMigrate`, `DBBackup`, `DBSnapshot` ; `DBPurgeEvents`, `DBRegisterServer` ; `MetricsSiteDisk` | `app.go` ; `dbserver.go` ; `sitemetrics.go` | commandes `w3panel db …`, `metrics site-disk` | exploitation de la base ([doc_cli.md](../api/doc_cli.md)) |

`app` ne contient pas de règle métier (commentaire du paquet) : il lit la configuration, ouvre les bases, construit
les objets et les relie.

### `services.Build`

`services.Build(cfg, db, run, secret, log)` (`internal/services/services.go`) construit une fois, pour une entrée
donnée, les cas d'usage partagés et leurs liens :

| Champ de `Services` | Type | Liens posés par `Build` |
|---|---|---|
| `Databases` | `*databases.Service` | nil si le secret applicatif est illisible |
| `Ops` | `*siteops.Ops` | `VhostDir=/etc/nginx/sites-enabled`, `PHPRoot=/etc/php` ; `OnDelete` reçoit `ACMEDNS.SiteDeleted` et `PageCache.SiteDeleted` |
| `Sites` | `*sitecreate.Creator` | verrou `site-create.lock` à côté de la base |
| `Certs` | `*certs.Manager` | annuaires ACME de la configuration ; `AutoDNS = ACMEDNS` |
| `ACMEDNS` | `*acmedns.Service` | secrets chiffrés par `app_secret` |
| `CustomDomain` | `*customdomain.Service` | seulement en HTTPS natif avec un certificat de domaine configuré ; port du panneau |
| `Backup`, `Dumps` | `*backup.Databases`, `*backup.Dumps` | |
| `RemoteBackup` | `*remotebackup.Service` | verrou `remote-backup.lock`, import et export des bases par les scripts root |
| `Cloudflare`, `Firewall` | `*sitesecurity.Cloudflare`, `*firewall.Service` | `Cloudflare.AfterUpdate = Firewall.SyncCloudflare` |
| `SiteSecurity`, `WAF`, `PageCache`, `SiteUsers`, `CronJobs`, `Host`, `Cloud`, `CloudSpecs` | | |
| `AliasCerts` | fonction | renouvelle en arrière-plan le certificat après un changement de domaines associés (15 min au plus) |

Le panneau reçoit ces objets par `useServices` (`internal/app/app.go`) ; `TestPanelUsesServicesBuild`
(`internal/app/assembly_test.go`) vérifie qu'il s'agit bien des mêmes. L'API les passe à `routes.Deps`, la CLI à
`cli.Env`. D'autres objets restent propres au panneau et sont construits dans `app.serve` : sessions, comptes,
limiteur de connexion, alertes, sonde de disponibilité, relais de l'API, passerelle Adminer.

Le commentaire de tête de `internal/services` ne cite que la CLI et l'API ; depuis G-211, le panneau l'utilise aussi
(voir decisions.md).
