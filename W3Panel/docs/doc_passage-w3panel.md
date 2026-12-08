# Passage aux noms W3Panel (0.40.0)

Jusqu'à la 0.39.0, le paquet, les programmes, les services, les chemins, les comptes et les tables
portaient l'ancien nom du projet, `lightpanel` (compte `lpanel`, commande `lpanelctl`). Depuis la
0.40.0, tout s'appelle W3Panel (G-430). Un serveur installé avant passe **une seule fois** sous les
nouveaux noms, par la commande de mise à jour habituelle. Ce document est le seul de la
documentation qui cite les anciens noms (`TestNoLegacyNames`) ; dans le code, ils ne figurent que
dans `internal/legacyname`, le script d'amorçage (`packaging/release-site/`), `debian/control`
(`Conflicts`, `Replaces`) et le lien de l'ancienne commande.

## Correspondance des noms

| Avant 0.40.0 | Depuis 0.40.0 |
|---|---|
| paquet Debian `lightpanel` | `w3panel` (`Conflicts`, `Replaces: lightpanel`) |
| programmes `lightpanel`, `lightpaneld`, `lightpanel-api`, `lightpanel-*` | `w3panel`, `w3paneld`, `w3panel-api`, `w3panel-*` |
| `/etc/lightpanel`, `/opt/lightpanel`, `/usr/lib/lightpanel`, `/var/lib/lightpanel`, `/var/log/lightpanel` | mêmes chemins en `w3panel` |
| compte `lpanel`, comptes `lightpanel-adminer`, `lightpanel-acmedns` | `wpanel`, `w3panel-adminer`, `w3panel-acmedns` (UID gardés) |
| groupes `lpanel`, `lightpanel-*`, `lpproc` | `wpanel`, `w3panel-*`, `w3proc` (GID gardés) |
| commande `lpanelctl`, `lpanelctlWrapper` | `wpanelctl`, `wpanelctlWrapper` ; `/usr/bin/lpanelctl` reste un lien vers `wpanelctl` jusqu'à la fin de la compatibilité |
| unités `lightpanel*.service`, `lightpanel-php-fpm@…`, `lightpanel-redis@…`, `lightpanel-app@…` | `w3panel*` |
| tables `lightpanel_*`, table de suivi `lightpanel_schema_migrations` | `w3panel_*`, `w3panel_schema_migrations` |
| compte MariaDB `lightpanel`, rôle PostgreSQL `lightpanel` | `w3panel` |
| `~/.lpanel-cache` de chaque site, `~/.lightpanel-restore` | `~/.wpanel-cache`, `~/.w3panel-restore` |
| zones nginx `lpcache_*`, `lpsite_*`, jeton `$lpanel_purge_token`, en-tête `X-Lpanel-Purge-Token` | `w3cache_*`, `w3site_*`, `$wpanel_purge_token`, `X-Wpanel-Purge-Token` |
| variables `LIGHTPANEL_*` | `W3PANEL_*` |
| en-tête du webhook `X-LightPanel-Signature` (et `X-W3Panel-Signature` depuis G-429) | `X-W3Panel-Signature` seul : **régler les récepteurs** qui lisaient l'ancien en-tête |
| champ `lightpanelVersion` de l'API | `w3panelVersion` : **adapter les clients de l'API** qui le lisent |
| tags `lightpanel-v<version>`, dossier `LightPanel/` du dépôt | `w3panel-v<version>`, `W3Panel/` |
| site de distribution `lightpanel.siladel.fr` | `w3panel.siladel.fr` (l'ancienne adresse redirige, voir plus bas) |

## Commande

```sh
curl -fsSL https://w3panel.siladel.fr/release/install | sudo bash -s -- --update
```

Le panneau d'un serveur d'avant G-429 affiche encore `https://lightpanel.siladel.fr/release/install` :
cette adresse redirige vers la nouvelle et donne le même script. Conditions :

- **0.39.0 au moins** installée. Une version plus ancienne est refusée : le script ne sait plus
  mettre à jour l'ancien paquet, et la migration des noms est écrite pour l'arborescence de la
  0.39.0. Les clients connus étaient tous en 0.39.0 (décision du 8 déc. 2026 : pas d'autre chemin).
- vers la **0.40.0 au moins** ;
- `--no-rollback` refusé : le passage n'a jamais de retour arrière automatique (décision D2) ;
  `--no-wait` et `--wait-timeout=` restent valables.

**Faire un instantané de la machine avant** (chez l'hébergeur) : c'est le retour arrière le plus sûr.

## Déroulement

1. **Contrôles de l'installation actuelle**, sous les anciens noms : paquet `lightpanel` configuré,
   services `lightpanel`, `lightpaneld` et nginx actifs (l'API si elle est activée), `nginx -t`,
   `/healthz` du panneau. Un échec : refus, rien n'est changé.
2. **`w3panel migrate-name --prepare`**, programme du nouveau paquet extrait à part, en root,
   avant qu'apt ne touche à l'ancien paquet. Il refuse si un nouveau nom est déjà pris (un site
   dont le compte s'appelle `wpanel`, par exemple) et relève les services du panneau activés ou
   en marche (API, ACME-DNS, ClamAV, portes des applications, Adminer SQLite). Rien n'est modifié.
   Ces contrôles ne peuvent pas être dans le `preinst` du nouveau paquet : dpkg lance le `prerm`
   de l'ancien (arrêt et désactivation de ses services) **avant** le `preinst` du nouveau (Debian
   Policy §6.6).
3. Attente des tâches en cours (sauvegarde distante, tâches de l'API, installations), comme pour
   une mise à jour.
4. **apt installe `w3panel`** et retire `lightpanel` dans la même opération. Le `prerm` de l'ancien
   paquet arrête le panneau, l'API, ACME-DNS, ClamAV, les portes des applications et l'Adminer
   SQLite des sites, retire le pare-feu applicatif de nginx et le fichier des bannissements de
   ProFTPD ; son `postrm` retire `/etc/cron.d/lightpanel`. **Les sites continuent de tourner.**
5. Le `postinst` lance `w3panel-setup`, qui lance d'abord **`w3panel migrate-name`** (étapes
   notées dans `/var/lib/w3panel-migrate-name/etat`, chacune faite une seule fois) :
   - `copie` : copie de sécurité (plus bas) ;
   - `arret` : unités des sites sous l'ancien nom (PHP-FPM, Redis, applications) arrêtées, celles
     qui tournaient notées ;
   - `comptes` : `usermod -l`, `groupmod -n` (UID et GID gardés : propriétaires et ACL des
     fichiers inchangés) ; un compte encore occupé par un processus : processus arrêtés puis
     nouvel essai ;
   - `chemins` : dossiers et fichiers d'avant renommés (`/etc`, `/opt`, `/var/lib`, `/var/log`,
     apt, cron, logrotate, sudoers, sysctl, nginx, PHP, ProFTPD, sshd, systemd, PostgreSQL, Redis,
     ClamAV, AppArmor), liens refaits vers les nouveaux noms ; dans le dossier de chaque site,
     seuls `~/.lpanel-cache` et `~/.lightpanel-restore` ;
   - `contenus` : fichiers écrits par le panneau réécrits avec la table complète (configuration,
     unités, nginx, PHP, ProFTPD, sshd, apt, sudoers, AppArmor, logrotate, `/etc/fstab`,
     contrôleurs du cache des sites) ; vhosts des sites (modifiables à la main) : seulement les
     chemins et noms du panneau. Jamais réécrits : données de `/opt/w3panel`, journaux,
     sauvegardes, secrets, clés, certificats, fichiers des sites ;
   - `sql` : `RENAME USER` (MariaDB, chaque hôte), `ALTER ROLE … RENAME` (PostgreSQL ; un rôle en
     MD5 perd son mot de passe au renommage : il est reposé par `w3panel-setup`) ;
   - `base` : tables, index et déclencheurs renommés dans une transaction, noms des migrations,
     clé du curseur des alertes, compte du serveur SQL local ; les données de l'utilisateur (URL
     Git, noms, historique, sujets des notifications) restent telles quelles ;
   - `relance` : systemd relu ; unités des sites et services du panneau relevés à l'étape 2
     réactivés et relancés sous le nouveau nom ; `nginx -t` puis rechargement ; sshd contrôlé
     (`sshd -t`) et rechargé ; ProFTPD redémarré ; profils AppArmor modifiés relus.

   Puis le reste de `w3panel-setup`, comme une mise à jour ordinaire : base, pools PHP-FPM et
   unités des sites réécrits, pare-feu applicatif remis, tâches planifiées, services du panneau.
   **Chaque site redémarre une fois** (PHP-FPM, Redis, applications : quelques secondes).
6. Contrôles sous les nouveaux noms (paquet `w3panel`, services, `nginx -t`, `/healthz`).
7. **Purge de l'état « rc »** de l'ancien paquet (`dpkg --purge lightpanel`) : son `postrm` ne
   trouve plus rien. Les fichiers de configuration livrés par les deux paquets au même chemin
   (`/etc/bashrc/bashrc`) sont mis de côté avant et remis s'ils ont disparu.

## Copie de sécurité

`/var/backups/w3panel-avant-0.40.0` (root, 0700), faite avant tout changement : `/etc/lightpanel`,
`/etc/passwd`, `/etc/group`, `/etc/shadow`, `/etc/gshadow`, `/etc/fstab`, bases du panneau
(`/opt/lightpanel/htdocs/app/data/*.sq3*`), unités `/etc/systemd/system/*lightpanel*`, vhosts
`/etc/nginx/sites-enabled`. Une relance ne la remplace pas. La liste des chemins renommés est dans
`/var/lib/w3panel-migrate-name/renommes`, les unités relevées dans `unites-actives` et
`unites-paquet`.

## Coupure et reprise

Une étape qui échoue arrête `w3panel-setup` avec un message qui nomme l'étape ; le paquet reste
installé mais non configuré. Corriger la cause (par exemple un vhost que `nginx -t` refuse), puis :

```sh
sudo /usr/lib/w3panel/w3panel-setup
```

La migration reprend à l'étape interrompue ; les étapes déjà faites ne sont pas refaites. Une fois
finie (`fin` dans le fichier d'état), `w3panel migrate-name` ne fait plus rien.

## Retour arrière

Pas de retour arrière automatique (D2). Par ordre de préférence :

1. **Reprise** (ci-dessus) : la plupart des échecs se corrigent en avant.
2. **Instantané de la machine** fait avant le passage.
3. **À la main** : défaire chaque étape (comptes et groupes avec `usermod -l` et `groupmod -n` vers
   les anciens noms, chemins de `renommes` remis, bases remises depuis la copie de sécurité,
   comptes SQL renommés dans l'autre sens), retirer `w3panel`, réinstaller le paquet 0.39.0
   (`/release/0.39.0/` du site de distribution). Long et jamais essayé : à réserver au cas où ni la
   reprise ni un instantané ne sont possibles.

## Mise à jour sans le script

`apt install ./w3panel_0.40.0_<arch>.deb` ou `dpkg -i` à la main font aussi le passage (la
migration est lancée par `w3panel-setup`), mais sans l'étape 2 : un nom déjà pris n'est vu
qu'après le retrait de l'ancien paquet, et l'API, ACME-DNS et ClamAV, désactivés par l'ancien
`prerm`, restent à réactiver (`systemctl enable --now w3panel-api` …). L'état « rc » de
`lightpanel` reste à purger (`dpkg --purge lightpanel`, en vérifiant ensuite `/etc/bashrc/bashrc`).

## Ce qui ne passe pas

- **Sauvegardes d'avant 0.40.0** (D9) : une base du panneau d'avant est refusée (`store.ErrLegacySchema`,
  message clair) ; la reprise d'un serveur (`wpanelctl host:rebuild`) depuis une archive d'avant
  n'est pas prise en charge. Les sauvegardes de sites n'ont d'ancien nom que `~/.lpanel-cache`,
  que la restauration saute.
- Webhook et champ de l'API : voir la table (D4, D5).

## Ancienne adresse du site de distribution

`lightpanel.siladel.fr` ne sert plus que des redirections 301 vers `w3panel.siladel.fr` (chemin et
requête gardés) et la validation Let's Encrypt de son propre certificat
(`packaging/release-site/lightpanel.siladel.fr.nginx`, installé par `setup-vhost.sh` si ce
certificat existe ; les versions déjà publiées y ont été recopiées une fois dans le nouveau
dossier). **La garder en ligne, certificat renouvelé** : c'est l'adresse qu'affiche le panneau des
serveurs d'avant G-429.

## Fin de la compatibilité (D8)

Quand les clients connus sont en 0.40.0 ou plus : retrait du lien `/usr/bin/lpanelctl`, de
`internal/legacyname` et de la commande `migrate-name`, du mode passage du script d'amorçage et de
`Conflicts`/`Replaces`. La redirection de l'ancienne adresse reste.

## Essais

`TestMigrateLegacyServer` (arborescence d'un serveur 0.39.0 : schéma identique à une base neuve,
données du client intactes, second passage sans effet), `TestMigrateResumes`,
`TestMigrateRefusesTakenNames`, `TestPrepareRecordsPanelUnits`, `TestMigrateNothingOnNewServer`,
`TestMigrateRefusesLegacySchema`, `TestSetupMigratesNamesFirst`, `TestBootstrapCrossOver`,
`TestControlReplacesLegacyPackage`, `TestNoLegacyNames`.
