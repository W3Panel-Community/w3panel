# Flux de création d'un site PHP

État au 4 déc. 2026 : version 0.32.0. Ce document suit la création d'un site PHP, depuis l'interface ou par l'API, jusqu'à sa mise en service : ports TCP, sockets Unix, bases SQLite et passages en root. La vue d'ensemble des composants est dans `doc_architecture.md`.

Exemple utilisé partout : site `exemple.fr`, compte Linux `exemplefr`, PHP 8.3. Les mêmes flux en quatre schémas détaillés : `doc_flux-creation-site.html` (à ouvrir dans un navigateur).

## 1. Qui écoute où

| Élément | Compte | Réseau ou socket |
|---|---|---|
| `w3panel` | `wpanel` | TCP 8443 (HTTPS natif, seul port réseau du panneau) |
| `w3panel-api` | `wpanel` | TCP 8444 (HTTPS) ; installé mais désactivé par défaut |
| `w3paneld` | `wpanel` | aucun réseau (`PrivateNetwork`, `IPAddressDeny=any`) |
| `w3panel-root` | root, par `sudo` | aucun ; lancé à la demande, puis s'arrête |
| nginx | `www-data` (maître root) | TCP 80 et 443 |
| `w3panel-php-fpm@8.3-exemplefr` | maître root, processus `exemplefr` | socket Unix `/run/php/w3panel-exemplefr-8.3.sock` |

Bases SQLite, dans `/opt/w3panel/htdocs/app/data/` :

- `db.sq3` : base du panneau (sites, comptes, réglages, mesures). Partagée par le panneau, l'API, la CLI et `w3paneld`.
- `w3panel-api.sq3` : base de l'API (clés hachées, tâches, journal des requêtes, clés d'idempotence). Créée par le panneau à son démarrage, même quand l'API est désactivée, pour la page Admin > Clés d'API.

`w3paneld` ne prend aucune part à la création d'un site. Il lit `/proc` chaque minute et écrit les mesures du serveur et de chaque compte de site dans `db.sq3`. Le nouveau compte apparaît dans ses mesures à la minute suivante.

Le socket porte le nom du compte, pas celui du domaine : un chemin de socket Unix est limité à 107 octets.

## 2. Création depuis l'interface

L'interface n'appelle pas l'API. Le navigateur envoie un formulaire HTML à `w3panel`, qui fait toute la création pendant la requête, puis redirige.

```mermaid
sequenceDiagram
    participant N as Navigateur
    participant L as w3panel (wpanel, :8443)
    participant D as db.sq3
    participant R as w3panel-root (root)
    participant S as compte exemplefr
    participant Y as systemd / nginx
    N->>L: POST /site/new/php (HTTPS :8443)
    L->>D: lecture : domaine et compte libres ?
    L->>L: verrou site-create.lock
    L->>R: account add-site exemplefr
    L->>S: htdocs, index.php
    L->>R: file write logrotate, certificat, pool
    L->>R: service enable-now, reload, limits
    R->>Y: w3panel-php-fpm@8.3-exemplefr (crée le socket)
    L->>R: file write vhost, nginx test, reload
    R->>Y: nginx -t, reload
    L->>S: chmod 640/750, ACL pour www-data
    L->>R: connexion SSH/SFTP du compte
    L->>D: INSERT site, php_settings, certificate (1 transaction)
    L->>R: proftpd users, pare-feu applicatif
    L-->>N: 302 « Site has been created. »
```

Les commandes, dans l'ordre (`w3panel-root` = `sudo -n -- /usr/lib/w3panel/libexec/w3panel-root`) :

| # | Commande ou requête | Effet |
|---|---|---|
| 1 | `POST https://serveur:8443/site/new/php` | formulaire, session et jeton CSRF contrôlés |
| 2 | `SELECT … FROM site, database_user, config, vhost_template` | domaine et compte libres ? modèle et version de PHP proposés ? |
| 3 | verrou exclusif `data/site-create.lock` | une création à la fois (panneau, API, CLI) ; contrôle refait sous le verrou |
| 4 | `w3panel-root account add-site exemplefr` | compte créé verrouillé, groupes `w3panel-sites` et `w3panel-site-owners` |
| 5 | `w3panel-root file mkdir /var/log/w3panel/nginx/exemplefr` | journaux nginx hors du site (root:exemplefr 0750) |
| 6 | `sudo -u exemplefr -- install -d -m 750 /home/exemplefr/htdocs/exemple.fr` | racine web et `index.php` (640), créés par le compte du site |
| 7 | `w3panel-root file write /etc/logrotate.d/exemplefr` | contenu sur l'entrée standard |
| 8 | `w3panel-root file write /etc/nginx/ssl-certificates/exemplefr.key` (puis `.crt`) | certificat auto-signé, clé en 0600 |
| 9 | `w3panel-root file write /etc/w3panel/php-fpm/8.3/exemplefr.conf` | pool refait côté root et comparé octet par octet |
| 10 | `w3panel-root service enable-now w3panel-php-fpm@8.3-exemplefr.service` | PHP-FPM du site démarré, socket créé (`www-data`, 0660) |
| 11 | `w3panel-root service reload …` puis `service limits … 1024 100 200` | `php-fpm -t` puis USR2 ; `MemoryMax`, `CPUQuota`, `TasksMax` |
| 12 | `w3panel-root file write /etc/nginx/sites-enabled/exemplefr.conf` | vhost analysé côté root (sous le verrou `nginx.lock`) |
| 13 | `w3panel-root nginx test` puis `service reload nginx.service` | `nginx -t` refusé : ancien vhost remis, rien n'est rechargé |
| 14 | `sudo -u exemplefr -- chmod -R u=rwX,g=rX,o= /home/exemplefr` | fichiers en 640, dossiers en 750 |
| 15 | `sudo -u exemplefr -- bash -c <apply.sh> …` | ACL posées par le compte du site : lecture de `htdocs` pour `www-data` |
| 16 | `w3panel-root account site-login`, `site-shell`, `site-password` | connexion SSH/SFTP selon les accès par défaut |
| 17 | `BEGIN IMMEDIATE; INSERT site, php_settings, certificate; COMMIT` | seule écriture en base |
| 18 | `w3panel-root proftpd users` | comptes FTPS réécrits depuis la base (au mieux) |
| 19 | pare-feu applicatif ModSecurity du site | selon le mode des nouveaux sites (au mieux) |
| 20 | `HTTP 302` | message « Site has been created. », événement d'audit écrit |

Chaque étape de 4 à 16 enregistre son annulation : si l'une échoue, tout ce qui précède est défait, dans l'ordre inverse, et rien n'est écrit en base. L'arrêt du panneau ou de l'API, ou Ctrl-C dans `wpanelctl`, pendant ces étapes a le même effet (G-371, limite L370). Les étapes 18 et 19 ne font pas échouer la création : un échec est inscrit au journal.

## 3. Création par l'API

La création tourne en tâche dans `w3panel-api`. Le client reçoit 202 tout de suite, puis suit la tâche.

```mermaid
sequenceDiagram
    participant C as Client de l'API
    participant L as w3panel (relais, :8443)
    participant A as w3panel-api (:8444)
    participant K as w3panel-api.sq3
    participant D as db.sq3
    participant R as w3panel-root (root)
    C->>L: POST /api/v1/sites, Authorization: Bearer <clé>
    L->>A: relais TLS 127.0.0.1:8444 + jeton
    A->>K: clé, adresses, portées
    A->>D: contrôle de la demande (422 si invalide)
    A->>K: tâche site.create (pending)
    A-->>L: 202 + id de tâche
    L-->>C: 202 + id de tâche
    Note over A: même code de création que l'interface
    A->>R: mêmes appels sudo (étapes 4 à 16)
    A->>D: INSERT site… (1 transaction)
    A->>K: tâche completed (ou failed)
    C->>L: GET /api/v1/jobs/{id}
    L->>A: relais
    A->>K: état de la tâche
    A-->>C: 200 + état (par le relais)
```

- **Relais** : `w3panel` transmet `/api/v1/…` à `https://127.0.0.1:8444`. Il ne parle qu'à un service qui présente la clé publique du certificat du panneau. Il retire les cookies et les adresses fournies par le client, puis ajoute l'adresse réelle du client avec un jeton tiré du secret applicatif. API arrêtée : 503.
- **Accès direct** : un client peut aussi appeler `https://serveur:8444/api/v1/…`, si ce port est ouvert.
- **Contrôles** : clé hachée, adresses autorisées, portées et débit (401, 403 ou 429), puis la demande elle-même (422 `VALIDATION_FAILED`).
- **Tâches** : quatre en même temps au plus, deux par clé, 200 en file ; un verrou par site. États : `pending`, `running`, `completed`, `failed`, `cancelled`.
- **Même code** : la tâche appelle le même code de création que l'interface et que `wpanelctl site:add:php`. Mêmes verrous, mêmes appels à `w3panel-root`, même écriture unique dans `db.sq3`.

## 4. SQLite pendant la création

| Moment | Base | Accès |
|---|---|---|
| contrôle (étape 2, refait sous le verrou) | `db.sq3` | lecture : `site`, `database_user`, `config`, `vhost_template` |
| enregistrement (étape 17) | `db.sq3` | écriture, une transaction : `site`, `php_settings`, `certificate`, connexion du compte |
| après (étapes 18 à 20) | `db.sq3` | réglages du pare-feu applicatif, événement d'audit |
| API seulement | `w3panel-api.sq3` | clé, tâche et son état |

L'écriture n'arrive qu'une fois tout en place sur le serveur : la base ne décrit jamais un site qui n'existe pas. Plusieurs processus écrivent dans `db.sq3` (panneau, API, CLI, `w3paneld`). Ils cohabitent grâce à `busy_timeout` et au verrou d'écriture pris dès le début de chaque transaction (`BEGIN IMMEDIATE`).

## 5. Élévation de privilèges

Les services du panneau tournent sous `wpanel`, jamais en root. Toute action système est une commande typée : programme en chemin absolu, arguments sans shell, délai, sortie bornée. Elle passe par l'une de deux voies, fixées par `/etc/sudoers.d/w3panel` :

- **En root** : `sudo -n -- <programme>`, réservé à une liste fermée de programmes de `/usr/lib/w3panel/libexec/`. Pour les comptes, les services, nginx, sshd, ProFTPD, le pare-feu et les fichiers du système, ce programme est `w3panel-root`.
- **Sous le compte d'un site** : `sudo -n -H -u <compte> -- <programme>`, réservé aux membres du groupe `w3panel-sites` (jamais root ni `wpanel`) et à une liste fermée de programmes (`install`, `chmod`, `ln`, `bash` avec un script fixe…).

`w3panel-root` ne croit pas le panneau sur parole :

- les comptes doivent être membres de `w3panel-sites` ;
- les unités et les opérations font partie d'une liste fermée ;
- les chemins font partie d'une table fermée, et c'est lui qui fixe le mode et le propriétaire ;
- un vhost est analysé comme le ferait nginx ;
- un pool est refait depuis son propre modèle et comparé octet par octet.

## 6. Passage des paramètres à `w3panel-root`

Deux canaux seulement :

- **Arguments** : les noms (opération, compte, unité, chemin, limites), passés en tableau, sans shell : rien n'est interprété.
- **Entrée standard** : tout contenu (fichier, mot de passe, liste des comptes FTPS). Les secrets n'apparaissent ni dans `ps` ni dans les journaux. Plafond : 2 Mo par fichier.

L'environnement est fixe (`PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `LC_ALL=C.UTF-8`), et `sudo` fait en plus `env_reset`.

### Exemple : écriture du pool (étape 9)

Ligne lancée par le panneau :

```
/usr/bin/sudo -n -- /usr/lib/w3panel/libexec/w3panel-root file write /etc/w3panel/php-fpm/8.3/exemplefr.conf
```

Entrée standard (extrait) :

```ini
[exemple.fr]
listen = /run/php/w3panel-exemplefr-8.3.sock
listen.owner = www-data
listen.group = www-data
listen.mode = 0660
user = exemplefr
group = exemplefr
pm = ondemand
pm.max_children = 4
request_terminate_timeout = 90s
php_admin_value[memory_limit] = 512M
php_admin_value[open_basedir] = /home/exemplefr/htdocs/:/home/exemplefr/tmp/:…
```

Contrôles faits par `w3panel-root` :

1. il tourne bien en root, et `file` fait partie de ses domaines connus ;
2. le chemin correspond à la règle `/etc/w3panel/php-fpm/<version>/<clé>.conf` de sa table (`<clé>` : le compte du site, ou le domaine d'un site pas encore migré, G-358) ;
3. `user = exemplefr` désigne un membre de `w3panel-sites` ;
4. les réglages PHP relus ont une forme acceptée, et le pool est refait depuis son propre modèle ;
5. le pool refait est comparé octet par octet à l'entrée : une ligne de plus (`user = root`, un autre socket…) entraîne un refus ;
6. l'écriture est atomique, en root:root 0644.

Code de sortie : 0, le fichier est écrit ; 2, refus, rien n'a été fait, et le message part sur la sortie d'erreur.

Le panneau enchaîne de la même façon :

```
w3panel-root service enable-now w3panel-php-fpm@8.3-exemplefr.service
w3panel-root service limits w3panel-php-fpm@8.3-exemplefr.service 1024 100 200
```

`w3panel-root` lance alors `systemctl enable --now …`, puis `systemctl set-property … MemoryMax=1024M CPUQuota=100% TasksMax=200`, sans shell et avec un environnement fixe.

## 7. Le site en service

```
visiteur ──TCP 80/443──▶ nginx (www-data, vhost exemplefr.conf)
            └──socket Unix /run/php/w3panel-exemplefr-8.3.sock──▶
               PHP-FPM du site (maître root, processus exemplefr, cgroup du site)
                  └──▶ /home/exemplefr/htdocs/exemple.fr (640 / 750, lecture de www-data par ACL)
```

- Le socket n'est ouvert qu'à `www-data` (mode 0660).
- Le PHP du site ne voit que `htdocs`, `tmp`, ses journaux et le dossier du contrôleur du cache de pages, `~/.wpanel-cache` (`open_basedir`).
- Quand le cache de pages est activé, nginx sert d'abord la page depuis la zone du site, sans passer par PHP-FPM (G-324 à G-330).
- Un site qui dépasse sa mémoire n'arrête que ses propres processus (`OOMPolicy=continue`, limites du cgroup).
- Le panneau n'est pas sur ce chemin : le site tourne même quand le panneau est arrêté.

## 8. Ce que la création ne touche pas

- **Cache de pages de nginx** : aucune zone ni service. Si le modèle le prévoit (WordPress, Generic), seuls le contrôleur PHP et ses réglages sont écrits dans `~/.wpanel-cache/`, sous le compte du site, avec le cache désactivé ; la ligne de réglages entre en base avec le site (G-328). La zone n'est écrite qu'à l'activation, dans l'onglet « Page Cache » du site.
- **Base de données** : aucune n'est créée avec le site. Cela se fait à part, dans l'onglet Bases de données.
- **Pare-feu réseau** : inchangé, les ports 80 et 443 sont déjà ouverts. Seul le pare-feu applicatif ModSecurity est appliqué au nouveau site.
