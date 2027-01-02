# Lignes de commande : `wpanelctl`, `w3panel`, `w3panel-api`, `w3panel-acmedns`, `w3paneld`

[English](../../en/api/cli.md) · **Français**

Liste des commandes comparée au code le 2 janv. 2027 (version 0.65.0).

Ce document décrit les commandes des binaires de W3Panel, telles que le code les déclare. Les sous-commandes de `w3panel-root` (opérations root appelées par `sudo`) sont dans `../modules/doc_systeme-root.md`. L'API REST est dans `doc_api-rest.md`.

## Sommaire

1. [Vue d'ensemble](#vue-densemble)
2. [wpanelctl : chemin d'appel](#wpanelctl--chemin-dappel)
3. [wpanelctl : profils](#wpanelctl--profils)
4. [wpanelctl : syntaxe](#wpanelctl--syntaxe)
5. [wpanelctl : liste des commandes](#wpanelctl--liste-des-commandes)
6. [w3panel : commandes d'exploitation](#w3panel--commandes-dexploitation)
7. [w3panel-api](#w3panel-api)
8. [w3paneld](#w3paneld)
9. [w3panel-acmedns](#w3panel-acmedns)
10. [Ajouter une commande wpanelctl](#ajouter-une-commande-wpanelctl)

## Vue d'ensemble

| Binaire (installé) | Source | Rôle |
|---|---|---|
| `/usr/bin/w3panel` | `cmd/w3panel` | serveur du panneau (`serve`) et commandes d'exploitation ; sous le nom `wpanelctl`, la CLI |
| `/usr/lib/w3panel/wpanelctl` | lien vers `/usr/bin/w3panel` | CLI `wpanelctl` (`filepath.Base(os.Args[0]) == "wpanelctl"`) |
| `/usr/bin/wpanelctl`, `/usr/bin/wpanelctlWrapper` | `packaging/bin/` | lanceur et wrapper `sudo` de la CLI |
| `/usr/bin/w3panel-api` | `cmd/w3panel-api` | API REST et gestion des clés |
| `/usr/bin/w3paneld` | `cmd/w3paneld` | démon des mesures |
| `/usr/lib/w3panel/libexec/w3panel-acmedns` | `cmd/w3panel-acmedns` | serveur ACME-DNS |
| ancien nom de `wpanelctl` dans `/usr/bin` | lien posé par `packaging/build-deb.sh` | gardé pour les scripts des serveurs installés avant la 0.40.0, jusqu'à la fin de la compatibilité ([passage aux noms W3Panel](../installation/doc_installation.md#mettre-à-jour)) : même chaîne `sudo` (le lien vise le lanceur `/usr/bin/wpanelctl`, le binaire voit donc toujours le nom `wpanelctl`) |

Chaque binaire reçoit sa version à la compilation (`-ldflags "-X main.version=…"`, `dev` sinon). Ceux qui lisent la configuration prennent `--config FICHIER`, sinon la variable `W3PANEL_CONFIG`, sinon `/etc/w3panel/config.toml` (`config.DefaultPath`, `config.Load`).

## wpanelctl : chemin d'appel

```
wpanelctl ARGS
  → /usr/bin/wpanelctl            exec /usr/bin/sudo -n /usr/bin/wpanelctlWrapper "$@"
  → /usr/bin/wpanelctlWrapper     (root) pwd -P ; cd / ; runuser -u wpanel -- env WPANELCTL_PWD=<dossier> /usr/lib/w3panel/wpanelctl "$@"
  → /usr/lib/w3panel/wpanelctl (compte wpanel) app.RunCtl → cli.Run
```

- La règle sudo (`packaging/sudoers/w3panel`) permet à tout compte de lancer le wrapper sans mot de passe ; `sudo` pose `SUDO_USER`, que l'appelant ne peut pas choisir, et `runuser` le garde.
- Le wrapper lit le dossier courant de l'appelant en root (le compte `wpanel` ne peut pas lire le dossier d'un site) et le transmet par `WPANELCTL_PWD`, base des chemins relatifs (`--file`, `--path`) ; `cli.workingDirectory` ne le prend que s'il est absolu.
- `app.RunCtl` (`internal/app/ctl.go`) charge la configuration (`config.Load("")` : `--config` n'est jamais lu sur ce chemin), ouvre la base du panneau (refus si des migrations sont en attente : « base non migrée (w3panel db migrate) »), lit le secret applicatif s'il est lisible, construit les services (`services.Build`) et appelle `cli.Run` avec `Caller = $SUDO_USER`. Ctrl-C, SIGTERM ou SIGHUP annulent le contexte : l'opération en cours défait ce qu'elle a fait ; un second signal tue la commande (`ctlContext`).
- `w3panel ctl ARGS` est équivalent, mais sans le wrapper : `SUDO_USER` est celui de l'environnement.
- Les scripts du paquet (`w3panel-setup`, `w3panel-install`, `/etc/cron.d/w3panel`) passent toujours par `/usr/bin/wpanelctl`.

Détail, sécurité de la chaîne et constats ouverts (W1 à W6) : `doc_cli.md`.

## wpanelctl : profils

`cli.ProfileFor(SUDO_USER)` :

| `SUDO_USER` | Profil | Qui |
|---|---|---|
| `root` | `root` | administrateur, `w3panel-setup` à l'installation et à chaque mise à jour |
| `wpanel` | `wpanel` | tâches de `/etc/cron.d/w3panel` et panneau |
| toute autre valeur (vide comprise) | `user` | compte d'un site (session SSH, crontab), ou compte SSH d'avant le compte unique |

Une commande absente du profil n'existe pas pour l'appelant : `Command "x" is not defined.` sur la sortie d'erreur, code 1. Les commandes du profil `user` contrôlent ensuite que la base, le chemin ou le site appartiennent à l'appelant.

## wpanelctl : syntaxe

```sh
wpanelctl [-n|--no-interaction] <commande> [--option=valeur] [--drapeau] [argument…]
```

- Sans commande : `app:list` (commandes du profil, groupées par préfixe).
- `--option=valeur` ; la forme `--option valeur` n'est acceptée que pour une option **obligatoire** (une option facultative sans `=` vaut une chaîne vide).
- Drapeau (`--force`, `--dry-run`…) : sans valeur (`The "--x" option does not accept a value.` sinon).
- Option inconnue, argument en trop ou manquant : message sur la sortie d'erreur, code 1. Option obligatoire vide après suppression des espaces : `The "--x" option requires a value.`, code 1.
- `-n` désactive les questions : `user:delete`, `db:delete` et `site:delete` sans `--force` refusent alors au lieu de demander « yes/no ».
- Codes de sortie : 0 succès, 1 erreur ; les messages sont en anglais, sans couleur (balises retirées par `stripTags`).
- Secrets : préférer `--password-stdin` (lecture sur l'entrée standard) quand la commande le propose ; `db:add`, `wpanel:enable:basic-auth` et `--password` passent le secret en argument (voir W1 de `doc_cli.md`).

## wpanelctl : liste des commandes

133 commandes enregistrées par `cli.Registry()` (`internal/cli/commands.go` et les fichiers de `internal/cli/`), dont 12 du module Git ajoutées par `moduleCommands(module.Default)`. Notation : `(obl.)` option obligatoire, `[=défaut]` valeur par défaut. Les commandes de `w3panel-setup` sont celles que `doc_cli.md` liste (section « Qui appelle »).

### Application, configuration, utilisateurs du panneau

| Commande | Profils | Options et arguments | Effet |
|---|---|---|---|
| `app:list` | tous | — | liste des commandes du profil |
| `app:get:config-value` | wpanel | argument `key` | valeur brute d'une clé de la table de configuration du panneau (vide si absente) |
| `app:set:config-value` | wpanel | arguments `key`, `value` | écrit une clé de la liste fermée `settableKeys` : `cloud`, `app_version`, `release_channel`, `timezone`, `public_ipv4`, `public_ipv6`, `dns_resolver` |
| `app:clean-up:sessions` | wpanel | — | supprime les sessions inactives depuis plus de 2 jours |
| `announcement:check` | wpanel | — | sans effet, code 0 (service d'annonces désactivé) |
| `test:test` | wpanel | — | sans effet, code 0 |
| `wpanel:set:release-channel` | root | `--channel` (obl.) | canal des versions : `stable` ou `test` |
| `wpanel:enable:basic-auth` | root | `--userName`, `--password` (obl.) | authentification HTTP devant le panneau |
| `wpanel:disable:basic-auth` | root | — | la retire |
| `user:add` | root | `--userName`, `--email`, `--firstName`, `--lastName` (obl.), `--password` ou `--password-stdin`, `--role` [=User], `--sites`, `--timezone` [=UTC], `--status` [=1] | crée un utilisateur du panneau |
| `user:list` | root | — | tableau des utilisateurs |
| `user:reset:password` | root | `--userName` (obl.), `--password` ou `--password-stdin` | change le mot de passe |
| `user:disable:mfa` | root | `--userName` (obl.) | retire la double authentification |
| `user:delete` | root | `--userName` (obl.), `--force` | supprime l'utilisateur et efface ses clés d'API (base de l'API ouverte pour cela, `Env.APIDatabase`) |

### Sites

| Commande | Profils | Options | Effet |
|---|---|---|---|
| `site:add:php` | root | `--domainName`, `--siteUser`, `--phpVersion`, `--vhostTemplate` (obl.), `--sshKey`, `--siteUserPassword` | crée un site PHP (`sitecreate.Creator`) |
| `site:add:nodejs` | root | `--domainName`, `--siteUser`, `--nodejsVersion` (obl.), `--appListen` (`socket` ou `port`), `--appPort`, `--sshKey`, `--siteUserPassword` | site Node.js |
| `site:add:python` | root | `--domainName`, `--siteUser`, `--pythonVersion` (obl.), `--appListen`, `--appPort`, `--sshKey`, `--siteUserPassword` | site Python |
| `site:add:static` | root | `--domainName`, `--siteUser` (obl.), `--sshKey`, `--siteUserPassword` | site statique |
| `site:add:reverse-proxy` | root | `--domainName`, `--siteUser`, `--reverseProxyUrl` (obl.), `--sshKey`, `--siteUserPassword` | proxy inverse |
| `site:delete` | root, wpanel | `--domainName` (obl.), `--force` | supprime le site (vhost, compte, fichiers, bases) |
| `wpanel:delete:sites` | wpanel | — | supprime tous les sites sans confirmation ; un échec n'arrête pas les suivants (code 1) |
| `site:suspend`, `site:reactivate` | root | `--domainName` (obl.) | suspension (vhost en 503) et retour ; voir `../modules/doc_sites.md` |
| `site:limits` | root | `--domainName` (obl.), `--memory`, `--cpu`, `--tasks`, `--disk`, `--reset` | affiche ou change les limites de ressources du site (pool, service PHP-FPM, tranche systemd) ; `--disk` en Mio, 0 = illimité ; `--reset` : limites par défaut |
| `site:names:migrate` | root | `--domainName`, `--dry-run` | fichiers des sites renommés au nom du compte (lancée par `w3panel-setup`) |
| `site:restore:rollback` | root | `--domainName` (obl.) | défait une restauration distante restée non réglée |
| `site:restore:discard` | root | `--domainName` (obl.) | garde le site tel quel et oublie l'état d'avant la restauration |
| `site:domain:list` | root | `--domainName` (obl.) | domaines associés du site |
| `site:domain:add` | root | `--domainName`, `--name` (obl.), `--redirect`, `--no-certificate` | ajoute un domaine associé |
| `site:domain:update` | root | `--domainName`, `--name` (obl.), `--newName`, `--redirect` ou `--no-redirect`, `--no-certificate` | le modifie |
| `site:domain:delete` | root | `--domainName`, `--name` (obl.), `--no-certificate` | le retire |
| `site:domain:primary` | root | `--domainName`, `--name` (obl.), `--no-certificate` | en fait le domaine principal |
| `host:rebuild` | root | `--no-restore` | recrée les sites de la base sur une machine neuve puis restaure la dernière archive de chacun ; clé privée age lue sur l'entrée standard ; reprend un passage interrompu |

Exemple :

```sh
wpanelctl site:add:php --domainName=www.example.com --siteUser=exshop --phpVersion=8.3 --vhostTemplate='Generic' \
  --sshKey='ssh-ed25519 AAAAC3Nza… admin@poste'
```

### Compte du site, SSH, SFTP, FTPS

| Commande | Profils | Options | Effet |
|---|---|---|---|
| `site:ftp-account:list` | root | `--domainName` (obl.) | comptes FTPS du site |
| `site:ftp-account:add` | root | `--domainName`, `--name` (obl.), `--directory`, `--password` ou `--password-stdin` | ajoute un compte FTPS enfermé dans un dossier de la racine web |
| `site:ftp-account:password` | root | `--domainName`, `--name` (obl.), `--password` ou `--password-stdin` | change son mot de passe (`--name=ftp` : compte principal) |
| `site:ftp-account:directory` | root | `--domainName`, `--name`, `--directory` (obl.) | change son dossier |
| `site:ftp-account:delete` | root | `--domainName`, `--name` (obl.) | le supprime |
| `site:single-account:status` | root | — | sites qui ont encore des comptes d'avant le compte unique |
| `site:single-account:convert` | root | `--domainName` (obl.), `--dry-run`, `--keep-sftp-keys` | fait passer un site au compte unique |
| `site:ssh:deny` | root | — | remet la connexion SSH/SFTP de chaque compte de site dans l'état décrit par la base (contrôle par `sshd -T`) |
| `sftp:config:apply` | root | — | écrit la configuration sshd des comptes SFTP (`sshd -t`, retrait si refus, rechargement) |
| `ftps:config:apply` | root | — | configuration TLS de ProFTPD (`proftpd -t`, anciens fichiers remis si refus) |
| `ftps:certificate:refresh` | wpanel | — | recopie pour ProFTPD le certificat du panneau s'il a changé |
| `ftps:users:sync` | root, wpanel | — | réécrit le fichier des comptes FTPS depuis la base |
| `login-protection:apply` | root | — | applique Login Protection (SSH et FTP) depuis la base ; voir `../modules/doc_securite-sites.md` |

### Bases de données

| Commande | Profils | Options | Effet |
|---|---|---|---|
| `db:add` | root | `--domainName`, `--databaseName` (obl.), `--databaseUserName`, `--databaseUserPassword`, `--engine` [=mysql] | base et utilisateur d'un site ; sans utilisateur seulement pour recréer une base supprimée du site, qui retrouve les siens |
| `db:delete` | root | `--databaseName` (obl.), `--force` | supprime la base ; ses utilisateurs sont gardés, bloqués tant qu'ils n'ont pas de base |
| `db:show:master-credentials` | root | — | identifiants maîtres du serveur SQL |
| `db:export` | root, user | `--databaseName`, `--file` (obl.) | dump écrit sous l'identité du compte du site (profil `user` : base de son site seulement) |
| `db:import` | root, user | `--databaseName`, `--file` (obl.) | import d'un dump lu sous cette identité |
| `db:backup` | wpanel | `--ignoreDatabases`, `--retentionPeriod` [=7] | exports locaux de toutes les bases (cron 03:15) ; une base en échec : code 1 |
| `database:users:connections` | root, wpanel | `--set` | plafond de connexions des utilisateurs SQL des sites, réappliqué à tous (`--set` le change d'abord, 0 = sans plafond) |

```sh
cd /home/exshop && wpanelctl db:export --databaseName=exshopdb --file=backups/exshopdb.sql.gz
```

### Certificats, Cloudflare, nginx, cache de pages

| Commande | Profils | Options | Effet |
|---|---|---|---|
| `lets-encrypt:install:certificate` | root | `--domainName` (obl.), `--subjectAlternativeName` | certificat Let's Encrypt (domaines par défaut du site, puis ceux donnés) |
| `lets-encrypt:renew:certificates` | wpanel | `--delay` | renouvellement quotidien (cron 05:15) ; `--delay` non vide et différent de `0` : attente aléatoire ; un échec de site devient une notification |
| `lets-encrypt:install:custom-domain:certificate` | root | `--domainName` (obl.) | domaine personnalisé du panneau avec Let's Encrypt |
| `site:install:certificate` | root | `--domainName`, `--privateKey`, `--certificate` (obl.), `--certificateChain` | importe un certificat (fichiers lus sous `wpanel`, L51) |
| `cloudflare:update:ips` | root, wpanel | `--delay` | plages de Cloudflare téléchargées, nginx contrôlé et rechargé |
| `nginx:config:check` | root, wpanel | — | `nginx -t` ; refus : notification critique, code 1 |
| `site:security:apply` | root | — | réécrit le vhost des sites à basic auth qui ont des IP ou robots bloqués |
| `site:reverse-proxy:sync` | root | — | vhosts des proxys inverses vers un nom d'hôte remis à la forme résolue à chaque requête |
| `site:reverse-proxy:show` | root | `--domainName` (obl.) | écrit le document d'un proxy inverse (routage, répartition, cache), en JSON indenté ; site jamais réglé : celui que donne son adresse ([doc_reverse-proxy.md](../modules/doc_reverse-proxy.md)) |
| `site:reverse-proxy:apply` | root | `--domainName` (obl.) | lit un document sur l'entrée standard et l'applique (contrôle, `nginx -t`, rechargement ; code 1 et rien de changé s'il est refusé) |
| `site:reverse-proxy:reset` | root | `--domainName` (obl.), `--force` | ramène au vhost simple et efface la configuration et le cache ; demande confirmation, ou `--force` |
| `site:reverse-proxy:cache:purge` | root | `--domainName` (obl.), `--address` | vide le cache, ou en retire une adresse (chemin, ou adresse complète du site) |
| `site:app:socket:sync` | root | — | sites Node.js et Python basculés vers le socket Unix |
| `site:redis:sync` | root | — | unité systemd propre à chaque Redis de site |
| `php:pools:sync` | root | — | pools PHP-FPM des sites réécrits, déplacés, orphelins retirés |
| `config:permissions:apply` | root | — | vhosts, pools et tâches cron des sites en 0640 `root:wpanel` |
| `cache:zones:sync` | root | — | zones du cache de pages et jetons de purge réécrits depuis la base |
| `cache:controllers:update` (ancien nom `varnish-cache:controllers:update`) | root | — | contrôleurs du cache de pages des sites remplacés par ceux du paquet |
| `cache:purge` (ancien nom `varnish-cache:purge`) | user | `--purge` (obl.) | purge du cache du site PHP de l'appelant : `all` ou adresses du site |
| `vhost-templates:import` | root, wpanel | `--delay` (sans effet) | modèles système relus depuis le dossier local (`app.vhost_templates_dir`) |
| `vhost-templates:list` | root, wpanel | — | liste des modèles |
| `vhost-template:add` | root | `--name`, `--file` (obl.) | ajoute un modèle depuis un fichier local |
| `vhost-template:view`, `vhost-template:delete` | root | `--name` (obl.) | affiche ou supprime un modèle |
| `waf:status` | root, wpanel | — | état du module ModSecurity et des règles, sites réglés |
| `waf:mode` | root | `--domainName`, `--mode` (obl.), `--profile` | mode `off`, `detection` ou `blocking` (profil `none`, `wordpress`, `nextcloud`, `drupal`) |
| `site:web-access:status` | root | — | accès de nginx à chaque site (ACL ou groupe) |
| `site:web-access:acl` | root | `--domainName` (obl.), `--dry-run` | passe un site à l'accès par ACL |
| `site:web-access:group` | root | `--domainName` (obl.) | le ramène à l'accès par le groupe |
| `site:web-access:apply` | root, wpanel | `--domainName` | repose les ACL de nginx (un site, ou tous ceux servis par ACL ; cron 04:25) |

### Antivirus, supervision, sauvegardes, instantanés, quotas

| Commande | Profils | Options | Effet |
|---|---|---|---|
| `antivirus:scan` | root, wpanel | `--domainName`, `--full`, `--queued` | une passe d'analyses (incrémentale ; `--full` complète ; `--queued` : analyses demandées par le panneau ou l'API) |
| `antivirus:status` | root, wpanel | — | état de l'antivirus et dernières analyses |
| `antivirus:quarantine:purge` | root, wpanel | — | copies de quarantaine de plus de 30 jours supprimées |
| `antivirus:signatures:update` | root, wpanel | — | signatures web de Linux Malware Detect |
| `monitor:check` | wpanel | — | seuils du serveur (disque, inodes, mémoire) et services, toutes les 5 min |
| `logs:query` | root | `--since=1h` (168h au plus), `--level`, `--service`, `--domainName`, `--search`, `--limit=100` (500 au plus), `--all`, `--count`, `--json` | derniers événements des journaux, du plus ancien au plus récent ; `--level` : ce niveau et les plus graves ; `--all` : aussi les entrées de routine ([doc_journaux.md](../modules/doc_journaux.md)) |
| `logs:watch` | wpanel | — | notifications des événements graves, toutes les 5 min (réglage « Log events » de Paramètres > Alerts) |
| `tasks:check` | wpanel | — | alerte si une tâche planifiée importante n'a pas réussi depuis 2 jours |
| `monitoring:data:clean` | wpanel | — | mesures de plus de 24 h supprimées (sauf la dernière mesure du disque de chaque site) |
| `quota:status`, `quota:enable`, `quota:disable` | root | — | quotas de disque de la partition de `/home` |
| `quota:check` | root, wpanel | — | relevé des quotas, toutes les 5 min |
| `cron:files:sync` | root, wpanel | — | `/etc/cron.d/<compte>` remis d'accord avec la base |
| `remote-backup:create` | wpanel | `--delay` (sans effet) | sauvegarde distante de tous les sites ; code 1 si un site, la rotation ou les bases échouent |
| `remote-backup:key-file` | root | `--path` (obl.) | fichier de clé de la sauvegarde SFTP, sous `/root/.config/rclone/keys` |
| `hetzner:snapshot:create`, `vultr:snapshot:create`, `do:snapshot:create`, `aws:image:create`, `gce:snapshot:create`, `zfs:snapshot:create` | wpanel | `--frequency` (obl.) | instantané planifié d'un fournisseur (`cloud.Specs`), lancé par le cron pour chaque fréquence en heures |

### Modules

| Commande | Profils | Options | Effet |
|---|---|---|---|
| `module:list` | root | — | modules compilés et leur état |
| `module:enable`, `module:disable` | root | `--name` (obl.) | active ou désactive un module (données gardées) |
| `module:site:list` | root | `--name` (obl.) | sites permis au module |
| `module:site:enable`, `module:site:disable` | root | `--name`, `--domainName` (obl.) | permet ou retire le module à un site |
| `module:external:install`, `module:external:update` | root | `--file` (obl.), `--index`, `--signature`, `--allow-unsigned` | installe ou met à jour un module externe depuis un paquet local ; sans index signé, `--allow-unsigned` et le fichier de root `/etc/w3panel/extmodule-allow-unsigned` sont exigés (développement) |
| `module:external:rollback`, `module:external:start`, `module:external:stop` | root | `--name` (obl.) | retour à la version précédente, démarrage, arrêt d'un module externe |
| `module:external:remove` | root | `--name` (obl.), `--purge` | retire un module externe ; données gardées sans `--purge`, sites jamais touchés |
| `module:external:logs` | root | `--name` (obl.), `--lines` (200) | journal du module externe |
| `site:git:status` | root | `--domainName` (obl.) | état du dépôt relié |
| `site:git:key:create` | root | `--domainName`, `--name` (obl.), `--passphrase` | clé SSH Ed25519 (passphrase lue sur l'entrée standard) |
| `site:git:key:show` | root | `--domainName` (obl.), `--name` | clé publique |
| `site:git:key:delete` | root | `--domainName`, `--name` (obl.) | supprime une clé |
| `site:git:connect` | root | `--domainName`, `--provider`, `--url`, `--directory` (obl.), `--private`, `--branch`, `--key`, `--hostKey`, `--replaceOrigin`, `--confirmInit` | relie un dépôt |
| `site:git:branches` | root | `--domainName` (obl.) | branches du dépôt distant |
| `site:git:branch` | root | `--domainName`, `--branch` (obl.) | change la branche suivie |
| `site:git:pull` | root | `--domainName` (obl.) | mise à jour en avance rapide, puis commandes après mise à jour (code 1 si elles échouent) |
| `site:git:rollback` | root | `--domainName` (obl.), `--commit`, `--yes` | retour à une version (aperçu puis confirmation) |
| `site:git:commands` | root | `--domainName` (obl.), `--set`, `--clear` | commandes après mise à jour (`--set` : lues sur l'entrée standard) |
| `site:git:log` | root | `--domainName` (obl.) | historique des opérations |
| `site:git:disconnect` | root | `--domainName` (obl.), `--yes` | déconnecte le dépôt (fichiers gardés) |

Une commande de module répond `Module "git" is disabled.` (code 1) tant que le module est désactivé, et refuse un site auquel il n'est pas permis (`cli.moduleRun`). Fonctionnement : `../modules/doc_modules-optionnels.md`.

### Permissions (profil `user`)

| Commande | Profils | Options | Effet |
|---|---|---|---|
| `system:permissions:reset` | root, user | `--directories`, `--files`, `--path` (obl.) | chown et chmod récursifs d'un chemin des dossiers de l'appelant, sans suivre les liens |

```sh
cd /home/exshop && wpanelctl system:permissions:reset --directories=750 --files=640 --path=htdocs/www.example.com
```

## w3panel : commandes d'exploitation

```sh
w3panel [--config FICHIER] <commande>
```

| Commande | Effet | Codes |
|---|---|---|
| `serve` | panneau (HTTPS natif sur `server.listen`, `app.Serve`) ; unité `w3panel.service` | 0, 1 |
| `config check` | affiche écoute, protocole, certificat, base, secret ; contrôle le secret et la paire TLS, sans afficher de secret | 0 valide, 1 |
| `tls check` | sujet, noms, validité du certificat configuré ; avertit d'une clé trop lisible | 0, 1 (HTTPS désactivé ou paire invalide), 3 (hors validité) |
| `tls selfsigned --cert F --key F [--host H]… [--days N] [--force]` | écrit un certificat auto-signé (3650 jours par défaut, clé en 0640) ; refuse d'écraser sans `--force` ; ne lit pas la configuration | 0, 1, 2 |
| `db check` | compare le schéma de la base au schéma attendu (lecture seule) | 0 conforme, 1 erreur, 2 écarts ou migrations en attente |
| `db migrate [--create]` | applique les migrations ; `--create` crée une base absente | 0, 1, 2 (schéma partiel) |
| `db encrypt-secrets` | chiffre les secrets écrits en clair par une version d'avant, puis nettoie le fichier de la base ; lancée par la mise à jour, rejouable | 0, 1 |
| `db backup [--dir D] [--keep N]` | copie cohérente de la base du panneau (et de celle de l'API dans `D/api`) ; défaut `/opt/w3panel/backups`, 3 copies ; échec notifié | 0, 1, 2 (usage) |
| `db snapshot --dir D` | copie des bases du panneau et de l'API sans arrêter les services (mise à jour avec retour arrière) | 0, 1, 2 |
| `db register-server --user U [--engine mysql\|postgresql] [--host H] [--port P] [--check] [--update] < mot de passe` | enregistre un serveur SQL (connexion d'essai, mot de passe chiffré, lu sur l'entrée standard) ; `--check` : 0 s'il est déjà enregistré ; `--update` : remplace le mot de passe | 0, 1, 2 |
| `db purge-events [--keep-days N]` | supprime les événements de plus de N jours (365) | 0, 1 |
| `metrics site-disk` | place occupée par le dossier de chaque site (`du` sous l'identité du site) | 0, 1 |
| `app-port-relay --port N` | relais de la porte d'une application en mode port, sous le compte du site ; socket transmis par systemd (`LISTEN_FDS=1`), unité `w3panel-app-port@.service` ; port 1024 à 65535 | 0, 1, 2 |
| `clamav-relay [--listen S] [--group G] [--upstream S]` | relais entre les sites et `clamd` (seules les commandes d'analyse passent) ; défauts `/run/w3panel-clamav/clamd.sock`, `w3panel-sites`, `/run/w3panel-clamd/clamd.sock` | 0, 1, 2 |
| `ctl <commande wpanelctl>` | CLI `wpanelctl` sans le wrapper (voir plus haut) | — |
| `repos check\|setup\|packages\|platform [--with-postgresql] [--all] [--dry-run] [--root D]` | dépôts APT tiers (PHP, MariaDB, Redis, PostgreSQL) : vérification sans écriture, installation signée (`setup`, root), paquets prévus, système détecté ; ne lit pas la configuration (`cmd/w3panel/repos.go`, `internal/repos`) | 0, 1, 2 |
| `version` | version | 0 |

`tls selfsigned`, `repos`, `clamav-relay`, `app-port-relay`, `ctl` et `version` sont traités avant le chargement de la configuration ; les autres échouent (code 1) si `config.toml` est invalide.

Appels réels du paquet (`/etc/cron.d/w3panel`, sous `wpanel`) :

```sh
/usr/bin/w3panel --config /etc/w3panel/config.toml db backup --dir /opt/w3panel/backups --keep 3
/usr/bin/w3panel --config /etc/w3panel/config.toml db purge-events --keep-days 365
/usr/bin/w3panel --config /etc/w3panel/config.toml metrics site-disk
```

Diagnostic à la main :

```sh
sudo -u wpanel w3panel config check
sudo -u wpanel w3panel db check
w3panel repos check
```

## w3panel-api

```sh
w3panel-api [--config FICHIER] <commande>
```

| Commande | Effet |
|---|---|
| `serve` | lance l'API (HTTPS natif sur `api.listen`) ; unité `w3panel-api.service`, compte `wpanel`, désactivée par défaut |
| `keys create --name N --scopes a,b --allowed-ips A[,B…] [--user U] [--description D] [--expires-in DURÉE]` | crée une clé ; le jeton s'affiche une seule fois sur la sortie standard, le résumé sur la sortie d'erreur ; `--allowed-ips` accepte adresses, réseaux CIDR et noms de domaine (résolus, refusés s'ils sont relayés par Cloudflare) ; `--user` : compte actif du panneau dont la clé prend les droits (sans : droits d'administrateur) ; `DURÉE` : `90d`, `12h`, `never`, `365d` par défaut |
| `keys renew --name N [--expires-in DURÉE]` | nouveau jeton pour la même clé ; l'ancien cesse aussitôt de fonctionner |
| `keys set-ips --name N --allowed-ips A[,B…]` | remplace les adresses autorisées |
| `keys list` | nom, identifiant, utilisateur, portées, adresses, création, dernière utilisation, expiration, état (`active`, `expirée`, ou `révoquée` pour une clé révoquée avant que la révocation efface) |
| `keys revoke --name N` | révoque la clé en l'effaçant (« clé … révoquée et effacée ») |
| `jobs active` | nombre de tâches en attente ou en cours, base ouverte en lecture seule (0 si elle n'existe pas) ; utilisé par la mise à jour |
| `openapi` | spécification OpenAPI 3.1 en JSON indenté, sans démarrer le service ni ouvrir de base |
| `version` | version, sans lire la configuration |

Code 2 pour un usage invalide, 1 pour une erreur. Les sous-commandes `keys` ouvrent (ou créent) la base de l'API (`app.OpenAPIStore`) : à lancer sous `wpanel`, propriétaire de cette base. Les portées acceptées sont affichées par l'aide (`apikey.AllScopes()`) et décrites dans `doc_api-rest.md`.

```sh
sudo -u wpanel w3panel-api keys create --name deploy --scopes sites:read,sites:write,jobs:read \
  --allowed-ips 203.0.113.10,ci.example.net --user alice --expires-in 90d
sudo -u wpanel w3panel-api keys list
sudo -u wpanel w3panel-api keys revoke --name deploy
w3panel-api openapi > openapi.json
```

## w3paneld

```sh
w3paneld [--config FICHIER] [--once] [--version]
```

Démon des mesures (`cmd/w3paneld`, `internal/metrics`) : chaque minute, mesures du serveur (CPU, mémoire, charge, occupation de `/` et `/home`) dans les tables `instance_*`, processeur et mémoire de chaque compte de site dans les tables `w3panel_site_*` de la base du panneau. `--once` écrit une seule mesure (CPU sur une seconde) puis s'arrête. Unité `w3paneld.service` (`ExecStart=/usr/bin/w3paneld --config /etc/w3panel/config.toml`). Il n'envoie rien à l'extérieur. Voir `../modules/doc_supervision.md`.

## w3panel-acmedns

```sh
w3panel-acmedns [--state FICHIER] [--socket CHEMIN] [--dns-port PORT]
```

Serveur ACME-DNS (`cmd/w3panel-acmedns`, `internal/acmedns`) : répond en DNS (UDP et TCP) aux questions de la zone configurée et publie les TXT reçus du panneau par un socket Unix. Défauts : `--state /var/lib/w3panel-acmedns/state.json`, `--socket /run/w3panel-acmedns/api.sock` (`acmedns.SocketPath`), `--dns-port 53`. Lancé par `w3panel-acmedns.service` sous son propre compte, avec le seul droit d'ouvrir le port 53. Voir `../modules/doc_certificats.md`.

## Ajouter une commande wpanelctl

1. Déclarer un `cli.Command` dans la fonction `…Commands()` du fichier concerné de `internal/cli/` (ou dans `Registry()`) : `Name` (`groupe:action`), `Description` (exemple affiché par `app:list`), `Comment` facultatif, `Profiles` (`root`, `wpanel`, `all`, `rootAndWpanel`…), `Options` (`Required`, `Flag`, `Default`), `Args`, `Run`.
2. `Run` reçoit `*cli.Env` (base, secret, services, `Caller`, `Out`, `Err`, `In`) et `*cli.Input` (`Opt`, `Has`, `Args`, `Interactive`) ; il rend le code de sortie, `e.Error(msg)` pour une erreur.
3. Une commande du profil `user` contrôle elle-même que l'objet appartient à l'appelant (`Env.Caller`).
4. Une commande de module se déclare dans le module (`module.Command`, nom `<module>:…` ou `site:<module>:…`, contrôlé par `module.CheckCommandName`).
5. Les tests de `internal/cli` fixent la liste des commandes et leurs profils ; les scripts du paquet n'appellent jamais le binaire directement (`TestScriptsCallWpanelctlThroughSudo`).
