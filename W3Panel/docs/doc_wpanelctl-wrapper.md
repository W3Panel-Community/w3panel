# `wpanelctlWrapper`

État au 4 déc. 2026 : version 0.31.0.

## Rôle

Lancer la CLI `wpanelctl` sous `wpanel` pour n'importe quel compte local, en sachant qui appelle. La CLI filtre ensuite les commandes selon l'appelant.

```
wpanelctl  →  sudo -n wpanelctlWrapper  →  (root) runuser -u wpanel  →  /usr/lib/w3panel/wpanelctl
```

- **sudo** : règle `ALL ALL=(root) NOPASSWD: /usr/bin/wpanelctlWrapper`. Pose `SUDO_USER`, que l'appelant ne peut pas choisir, et vide l'environnement (`env_reset`, actif par défaut ; le sudoers ne le pose explicitement que pour `wpanel`).
- **wrapper** (en root) : `pwd -P` (dossier de l'appelant, illisible pour `wpanel`), `cd /`, puis `runuser -u wpanel` avec `WPANELCTL_PWD`. Arguments transmis tels quels, sans shell.
- **CLI** (sous `wpanel`) : profil d'après `SUDO_USER` (`cli.ProfileFor`) : `root`, `wpanel` (cron, panneau) ou `user` (tout autre compte).

Sur un serveur installé avant la 0.40.0, l'ancien nom de la commande est un lien vers `/usr/bin/wpanelctl` jusqu'à la fin de la compatibilité ([`doc_passage-w3panel.md`](doc_passage-w3panel.md)) : même chaîne, mêmes droits, le binaire voit toujours le nom `wpanelctl`.

Sources : `packaging/bin/wpanelctl`, `packaging/bin/wpanelctlWrapper`, `packaging/sudoers/w3panel`, `internal/app/ctl.go`, `internal/cli/`.

## Qui appelle

- **root** : l'administrateur, et `w3panel-setup` à chaque installation et mise à jour (`vhost-templates:import`, `site:names:migrate`, `cache:zones:sync`, `cache:controllers:update`, `site:security:apply`, `site:web-access:apply`, `sftp:config:apply`, `site:ssh:deny`, `ftps:config:apply`, `database:users:connections`, `php:pools:sync`, `config:permissions:apply`, `site:app:socket:sync`, `site:redis:sync`, `site:reverse-proxy:sync`, `remote-backup:key-file`). La commande s'exécute quand même sous `wpanel` ; ce qui demande root passe ensuite par `sudo` et `w3panel-root`, comme pour le panneau.
- **wpanel** : les tâches de `/etc/cron.d/w3panel` (nettoyage des mesures, sauvegarde des bases, contrôle de la configuration de nginx par `nginx:config:check`, droits des sites servis par ACL par `site:web-access:apply`, comptes FTPS réécrits depuis la base par `ftps:users:sync`, analyses et signatures de l'antivirus, renouvellement des certificats, copie du certificat FTPS, modèles de vhost, plages de Cloudflare, instantanés…).
- **user** : tout autre compte, en pratique le compte d'un site, par sa session SSH (G-241) ou sa crontab, ou un compte SSH créé avant G-240 sur un site pas encore converti.

La CLI compte 105 commandes (`TestCommandsAndProfilesMatchPHP`), plus celles des modules activés (`<module>:…`, `site:<module>:…`, refusées tant que le module est désactivé ; module Git, root seulement, G-337 : `site:git:status`, `site:git:key:create` (`--passphrase` : passphrase lue sur l'entrée standard), `site:git:key:show`, `site:git:key:delete`, `site:git:connect`, `site:git:branches`, `site:git:branch`, `site:git:pull`, `site:git:rollback` (aperçu, puis confirmation ou `--yes`), `site:git:log`, `site:git:disconnect`, `site:git:commands` (commandes après la mise à jour : affichées, `--set` lues sur l'entrée standard, `--clear` retirées, G-403 ; `site:git:pull` les attend et rend 1 si elles échouent) ; la passphrase d'une clé n'est jamais une option : elle est lue sur l'entrée standard, sans écho sur un terminal). Les dernières, toutes pour root sauf mention : `module:list`, `module:enable --name=…` et `module:disable --name=…` (modules compilés, mêmes actions que Modules ; la désactivation garde les données, G-332) ; `quota:status`, `quota:enable` et `quota:disable` (quotas de disque de la partition de `/home`, comme la carte de Paramètres > Resources, G-299) ; `quota:check` (root et `wpanel` ; relevé toutes les 5 minutes, bandeaux et notifications, G-303) ; `site:limits` (limites de ressources d'un site, G-268 ; `--reset` : retour aux limites par défaut, réglées dans Paramètres > Resources, G-286 ; `--disk` : seuil de disque en Mio, 0 = illimité, G-301) ; `tasks:check` et `monitor:check` (`wpanel` ; fraîcheur des tâches importantes, seuils du serveur et services arrêtés, G-267) ; `remote-backup:key-file` (clé de la sauvegarde SFTP copiée dans `/root/.config/rclone/keys` par `w3panel-setup`, G-265) ; `ftps:users:sync` (root et `wpanel` ; fichier des comptes FTPS de ProFTPD réécrit depuis la base, passe de nuit, G-255) ; `cron:files:sync` (root et `wpanel` ; fichiers `/etc/cron.d/<compte>` réécrits depuis la base s'ils en diffèrent, passe de nuit, G-394) ; `site:web-access:status`, `site:web-access:acl`, `site:web-access:group` et `site:web-access:apply` (root et `wpanel` ; accès de nginx aux sites par ACL, G-239) ; `site:single-account:status` et `site:single-account:convert` (passage d'un site au compte unique, G-242) ; `site:ftp-account:list`, `add`, `password`, `directory` et `delete` (comptes FTPS d'un site, chacun dans un dossier de la racine web ; `--name=ftp` désigne le compte principal, dont seul le mot de passe change, G-247 ; mot de passe de préférence par `--password-stdin`, lu sur l'entrée standard, G-263). `site:single-account:convert --keep-sftp-keys` reprend aussi les clés des anciens comptes SFTP enfermés (G-263). `cache:zones:sync` (zones du cache de pages de nginx et jetons de purge réécrits depuis la base, G-328) et `cache:controllers:update` (contrôleurs PHP du cache de pages des sites remplacés par ceux du paquet, G-327 ; ancien nom `varnish-cache:controllers:update` gardé une version), lancés par `w3panel-setup` à chaque mise à jour ; `host:rebuild` (reconstruction des sites après la perte du serveur, G-323) ; `site:restore:rollback` et `site:restore:discard` (`--domainName` ; restauration distante d'un site restée non réglée après un retour arrière en échec ou un arrêt brutal : site remis comme avant la restauration, ou gardé tel quel ; G-374) ; `site:domain:list`, `add`, `update`, `delete` et `primary` (domaines associés et domaine principal, G-347, G-361, `doc_domaines-multiples.md`) ; `module:site:list`, `enable` et `disable` (sites permis à un module, G-350) ; `site:names:migrate` (fichiers des sites au nom du compte, lancée à chaque mise à jour, G-359) ; `database:users:connections` (root et `wpanel` ; plafond de connexions des utilisateurs MariaDB des sites, G-364) ; `config:permissions:apply` (vhosts et pools en 0640 root:wpanel, G-364) ; `cache:purge`, pour le compte d'un site (tableau ci-dessous).

## Commandes d'un compte de site (profil `user`)

| Commande | Contrôle |
|---|---|
| `app:list` | aucun |
| `db:export`, `db:import` | base du site de l'appelant (compte du site, ou l'un de ses comptes SSH créés avant G-240) ; fichier lu ou écrit sous l'identité de l'utilisateur du site |
| `system:permissions:reset` | chemin confiné aux dossiers de l'appelant ; chown sans suivre les liens |
| `cache:purge` (ancien nom `varnish-cache:purge` gardé une version, G-329) | site PHP de l'appelant seulement (compte du site) ; `all` ou adresses du site ; rien pour un site sans cache de pages ou au cache coupé |

Les autres comptes (`www-data`, `nobody`…) n'obtiennent rien. Ne lancent pas `wpanelctl` : les comptes FTPS, qui ne sont pas des comptes Linux (G-244) ; le compte d'un site dont SSH/SFTP est fermé (`/usr/sbin/nologin`, G-245) ; les comptes SFTP (`/usr/sbin/nologin`, `ForceCommand internal-sftp`) et FTP (`/bin/false`) créés avant G-240. Un compte SSH d'avant bloqué par la fermeture de l'accès SSH de son site (G-188) ne se connecte plus.

## Pourquoi ce n'est pas « root pour tous »

- Root sert à lancer **ce seul script**, qui ne fait en root que `pwd`, `cd` et `runuser`.
- `SUDO_USER` est fiable : lancer la CLI directement avec un faux `SUDO_USER` ne donne pas accès à la configuration, au secret ni à la base (`root:wpanel 0640`).
- `wpanel` ne lit ni n'écrit jamais un fichier pour le compte d'un utilisateur de site : il passe par `sudo` sous l'identité du site, limité aux comptes du groupe `w3panel-sites` (AM-19).
- Confirmé sur la VM de test le 15 nov. 2026 (test d'intrusion) : `sudo` et `wpanelctl` sans effet pour un compte de site.
- Revu le 24 nov. 2026 sur la VM Debian depuis le compte SSH `goldron` (essai VM du 24 nov. 2026) : aucune élévation vers root ni vers un autre site ; variables d'environnement imposées filtrées ; sudo 1.9.16p2-3+deb13u5 corrigé pour CVE-2025-32463 (`-R` refusé) ; W6 relevé.

## Constats ouverts

| # | Gravité | Constat | Correction |
|---|---|---|---|
| W1 | moyenne | Mots de passe en argument (`db:add` ; `user:add` et `user:reset:password` avec `--password`, alors que `--password-stdin` existe, G-380 ; `--siteUserPassword` de `site:add:*` est accepté et ignoré, G-216 ; `--sshKey`, clé publique du compte du site, n'est pas un secret, G-241) : visibles dans `ps` par root et le groupe `w3proc` seulement (`hidepid`, G-308), et écrits par sudo dans son journal. Ces commandes sont réservées à root | lire le secret sur l'entrée standard |
| W2 | moyenne, si `env_reset` désactivé | Le wrapper ne vide pas l'environnement (`env` sans `-i`). Sans `env_reset`, un compte peut imposer `W3PANEL_DATABASE_PATH` (fausse base) et toucher aux fichiers d'un autre site ; `env_reset` est actif par défaut (non exploitable sur la VM le 16 nov. 2026) | `env -i` dans le wrapper + `Defaults!/usr/bin/wpanelctlWrapper env_reset` |
| W3 | faible | `db:export` et `db:import` disent « Database does not exist » avant de vérifier l'appelant (`backup.Dumps.Resolve`) : tout compte peut tester des noms de bases (confirmé sur la VM Debian 13 le 16 nov. 2026) | même réponse que pour un refus |
| W4 | faible, à vérifier | Appels simultanés sans limite (processus `wpanel`, base SQLite) | `flock` par appelant dans le wrapper |
| W5 | info | `ALL ALL` inclut les comptes de service, sans effet ; journal de sudo bavard | limiter à root, `wpanel` et un groupe des sites |
| W6 | faible (dans le site) | `system:permissions:reset` lancé par un **compte SSH créé avant G-240** (site pas encore converti) : `homes` comprend `/home/<compte du site>`, et le `chown` en root donne tout l'arbre demandé au compte SSH (`goldron:n4wpd`), y compris les fichiers privés du compte du site (`0600`), `~/.ssh`, `backups`. Les modes acceptent 4 chiffres : setuid et setgid posés (`4770` essayé), sous l'identité du compte SSH. Démontré sur la VM Debian le 24 nov. 2026 (fichier `0600` de `n4wpd` devenu lisible par `goldron`). Pas de sortie du site ni de root | propriétaire = compte du site pour un compte SSH ; modes à 3 chiffres seulement ; disparaît avec la conversion du site (G-242) |

## Piste : supprimer le root

Le root ne sert qu'à lire le dossier courant. `os.Getwd` échoue (`stat .`), mais `syscall.Getwd` réussit sans droits (vérifié le 16 nov. 2026 dans un dossier en `chmod 000`). La chaîne peut donc devenir :

```
ALL ALL=(wpanel) NOPASSWD: /usr/lib/w3panel/wpanelctl
exec /usr/bin/sudo -n -u wpanel /usr/lib/w3panel/wpanelctl "$@"
```

Plus aucun code exécuté en root, plus de wrapper. Pas commencé ; à vérifier sur une VM avec sudo et sudo-rs.

## Tests

- `TestUnitsAndCLIChain` : lanceur, règle sudo, lien de la CLI.
- `TestWrapperPassesCallerDirectory` : CLI lancée dans `/`, dossier de l'appelant dans `WPANELCTL_PWD`.
- `TestWorkingDirectoryFromWrapper` : `WPANELCTL_PWD` pris seulement s'il est absolu, sinon dossier courant.
- `TestScriptsCallWpanelctlThroughSudo` : `w3panel-setup`, `w3panel-install` et la crontab n'appellent jamais le binaire directement (sans `SUDO_USER`, aucune commande permise).
- `TestCommandsAndProfilesMatchPHP` : liste des commandes et profils permis.
- Pas de test pour W2 ni W3.
