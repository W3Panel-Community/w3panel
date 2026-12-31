# Journaux structurés (page Logs)

[English](../../en/modules/logs.md) · **Français**

Code : `internal/logevents`, `internal/logread`, `cmd/w3panel-logread`, `internal/logview`,
`internal/logwatch`, `internal/panel/adminlogs.go`, `web/src/logviewer.js`.

La page **Admin Area > Logs** (`/admin/logs`) rassemble les journaux du serveur, des services et du panneau dans
un seul tableau : recherche, filtres, nombre d'événements par niveau, détail, temps réel, export. L'onglet **Logs**
d'un site a la même vue, limitée aux erreurs de nginx et de PHP de ce site ; l'ancienne vue des fichiers, avec
les accès, reste à côté (« Log files »).

## Sommaire

1. [Principe](#1-principe)
2. [Sources](#2-sources)
3. [Événement et niveaux](#3-événement-et-niveaux)
4. [Le programme w3panel-logread](#4-le-programme-w3panel-logread)
5. [Le service internal/logview](#5-le-service-internallogview)
6. [Pages et routes](#6-pages-et-routes)
7. [Temps réel](#7-temps-réel)
8. [Notifications des événements graves](#8-notifications-des-événements-graves)
9. [Suivre une requête](#9-suivre-une-requête)
10. [Sécurité](#10-sécurité)
11. [Ajouter une source](#11-ajouter-une-source)
12. [Limites](#12-limites)

## 1. Principe

Les journaux sont lus **au moment de la demande**, là où ils sont. Rien n'est recopié en base : pas de collecte
permanente, pas de rétention à gérer. La durée de conservation est celle de journald et de logrotate.

```text
navigateur ──► panneau (wpanel) ── logview : droits, fusion par date, positions
                   │
       ┌───────────┴─────────────────┐
       ▼                             ▼
sudo w3panel-logread          sudo -u <compte> w3panel-logread
(root : journald, fichiers    (compte du site : ses erreurs
 du système, erreurs nginx)    nginx et PHP)
```

La demande passe en une ligne JSON sur l'entrée standard : en argument, `sudo` écrirait les mots recherchés
dans le journal d'authentification.

## 2. Sources

Registre fermé : `registry` dans `internal/logevents/sources.go`.

| Identifiant | Service affiché | Catégorie | Lu dans |
|---|---|---|---|
| `panel` | `w3panel` | panel | journald : `w3panel`, `w3panel-api`, `w3paneld` |
| `panel-cron` | `w3panel-cron` | panel | journald : `cron.service`, identifiant `w3panel-cron` |
| `panel-services` | nom du programme | panel | journald : autres unités `w3panel-*` |
| `module` | `module-<id>` | module | journald : `w3panel-mod-<id>.service` |
| `php-fpm`, `php-fpm-log` | `php-fpm` | runtime | journald ; `/var/log/phpX.Y-fpm.log` |
| `nginx`, `nginx-log` | `nginx` | web | journald ; `/var/log/nginx/error.log` |
| `mariadb` | `mariadb` | database | journald |
| `postgresql-log` | `postgresql` | database | `/var/log/postgresql/` |
| `ssh` | `ssh` | auth | journald |
| `proftpd`, `proftpd-log` | `proftpd` | auth | journald ; `/var/log/proftpd/proftpd.log` |
| `firewall` | `firewall` | firewall | journald : lignes `[UFW …]` du noyau |
| `linux` | nom du programme | system | reste de journald |
| `site-nginx-error` | `nginx` | web | `/var/log/w3panel/nginx/<compte>/error.log` |
| `site-php-error` | `php` | runtime | `/home/<compte>/logs/php/error.log` |

Une entrée de journald est attribuée à son **unité systemd**, jamais au seul nom écrit par le programme :
`logger -t nginx -p crit` est permis à n'importe quel compte du serveur.

Les fichiers tournés non compressés (`.1`) sont lus ; les archives `.gz` ne le sont pas, et la page le dit quand
la période demandée les touche.

## 3. Événement et niveaux

`logevents.Event` : `timestamp`, `level`, `service`, `category`, `message`, `source`, et selon les cas `site`,
`line` (ligne du code citée par PHP), `request_id`, `pid`, `process`, `metadata`, `stack`, `truncated`.
Bornes : message 8 Kio, pile 32 Kio, 32 métadonnées de 1 Kio.

Niveaux : `DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`. nginx, MariaDB, PHP-FPM et W3Panel sont lus dans leur
texte : journald les note presque toujours « info ». Trois corrections voulues :

- les essais de robots que sshd classe en `fatal` ou `error` deviennent WARNING ;
- les paquets refusés par le pare-feu sont INFO : c'est son travail normal ;
- l'échec de nginx à rouvrir les journaux des sites pendant la rotation, écrit en `emerg` sans perte, devient INFO.

Le texte est nettoyé (séquences de terminal, caractères de contrôle et de sens d'écriture) puis masqué par
`logevents.Mask` : mots de passe, jetons, en-têtes `Authorization` et `Cookie`, clés privées, identifiants dans une
adresse, `IDENTIFIED BY`.

## 4. Le programme w3panel-logread

`/usr/lib/w3panel/libexec/w3panel-logread <mode>`, lancé par `sudo`, en root ou sous le compte d'un site. Il ne
reçoit jamais de chemin, seulement des identifiants de sources.

| Mode | Rôle | Durée et octets lus au plus |
|---|---|---|
| `query` | une page, du plus récent au plus ancien (500 événements au plus) | 6 s, 128 Mio par flux |
| `count` | nombre d'événements par niveau | 10 s, 256 Mio |
| `export` | comme `query`, 50 000 événements au plus | 60 s, 1 Gio |
| `since` | du plus ancien au plus récent depuis une position (surveillance) | 30 s, 256 Mio |
| `follow` | nouveaux événements, jusqu'à la fermeture de l'entrée standard ; 200 par seconde au plus, le reste est compté | — |

Une période couvre 7 jours au plus. Quand la durée est atteinte, la réponse le dit (`partial`) : la page ajoute
« + » aux nombres et prévient au-dessus du tableau ; « événements plus anciens » reprend là où la lecture s'est arrêtée.
Tous les flux avancent ensemble, par date : un flux où rien ne correspond ne retient pas les autres. Sortie : une ligne JSON par événement, puis une ligne `end` avec les positions.

- **root** lit journald, les fichiers du système et les erreurs nginx des sites, dont le dossier appartient à root.
  Il n'ouvre jamais un fichier du dossier personnel d'un site.
- **Un compte de site** ne lit que ses propres erreurs nginx et PHP ; le chemin vient de son propre compte.
- Les fichiers sont ouverts sans suivre les liens symboliques.

## 5. Le service internal/logview

`logview.Service` choisit les lectures selon `Scope` (`System`, `Site`), fusionne les résultats par date et garde une
position par flux. Le curseur rendu au navigateur est opaque.

| Demande | Lectures |
|---|---|
| administrateur, tout le serveur | root |
| administrateur, un site choisi | root (filtré sur ce site) et compte du site |
| onglet d'un site | compte du site seulement |

Lectures en même temps : 4 pour le serveur, 3 pour les onglets des sites, comptées à part. Au-delà, attente de 10 s
puis « try again ». Les compteurs sont gardés 10 s.

## 6. Pages et routes

| Route | Rôle |
|---|---|
| `GET /admin/logs`, `GET /site/{domainName}/logs/events` | page |
| `POST …/logs/query` | une page d'événements (JSON) |
| `GET …/logs/counts` | nombre d'événements par niveau (JSON) |
| `GET …/logs/stream` | temps réel (SSE) |
| `POST …/logs/export` | CSV ou NDJSON, 50 000 événements et 50 Mio au plus |

`/admin/logs` est réservée aux administrateurs. Les routes d'un site demandent l'accès à ce site ; le paramètre
`site` y est ignoré. Les filtres sont dans l'adresse de la page : elle peut être gardée ou partagée. DEBUG et les
entrées de routine du système (sudo, cron, sessions) sont écartés tant qu'on ne les demande pas. Un export est
inscrit au journal d'audit (`LOGS_EXPORT`, avec le site et les filtres). Dans un CSV, une cellule qui commence comme
une formule est neutralisée.

En ligne de commande : `wpanelctl logs:query` ([doc_cli.md](../api/doc_cli.md)). L'API REST et le module MCP ne
donnent pas accès à cette page.

## 7. Temps réel

Flux SSE (`EventSource`), événements `log`, `dropped` (nombre d'événements omis) et `end` (raison de la fin).

- 10 flux en tout, 2 par compte ; 2 places sont gardées aux administrateurs.
- Session, compte et accès au site sont relus toutes les 30 s ; au moindre refus, le flux se ferme.
- Une ligne de maintien toutes les 15 s, pour les proxys.
- Après une coupure, le navigateur reprend 5 s avant le dernier événement reçu ; il écarte ceux qu'il a déjà.
- Le programme de lecture s'arrête avec le navigateur, et avec le panneau.

## 8. Notifications des événements graves

`wpanelctl logs:watch` (cron, toutes les 5 minutes ; `internal/logwatch`) lit les journaux du système arrivés depuis
le passage précédent. Réglage : **Paramètres > Alerts**, « Log events » (`logEvents`).

| Réglage | Notification |
|---|---|
| `off` | aucune |
| `critical` (par défaut) | un événement CRITICAL : `Critical log events: <service>`, gravité critique |
| `error` | en plus, 10 erreurs d'un même service en 5 minutes : `Repeated log errors: <service>`, avertissement |

Une notification par service, jamais une par ligne : nombre, heures, extrait masqué, et un lien vers la page Logs
déjà filtrée. L'envoi par e-mail et webhook, la gravité minimale et l'intervalle de rappel sont ceux de l'onglet Alerts
([doc_supervision.md](doc_supervision.md)).

Ne préviennent jamais (`logwatch.Ignored`) : SSH, les requêtes refusées par PostgreSQL, ce qui est écrit par un compte
ordinaire (sinon un site pourrait envoyer des alertes à l'administrateur), et les messages de l'envoi des alertes.
Les positions sont dans la clé `w3panel_log_watch` ; après un long arrêt, la lecture ne remonte pas à plus d'une heure.

## 9. Suivre une requête

Le panneau et l'API donnent un identifiant à chaque requête : en-tête de réponse `X-Request-Id`, attribut `request_id`
dans leur journal. Rechercher cet identifiant dans la page Logs montre toutes les lignes de la requête, y compris
celles de l'API quand le panneau la relaie. nginx n'écrit pas cet identifiant.

Les services de W3Panel transmettent aussi leur niveau à journald : `journalctl -u w3panel -p err` donne les erreurs.

## 10. Sécurité

- Un client ne voit jamais un journal du système, même filtré sur son site : ces journaux mêlent tous les sites.
- Le site déduit du texte d'un journal sert au filtre de l'administrateur, jamais aux droits.
- Les événements arrivent en JSON et sont affichés par `textContent` : aucun HTML d'un journal n'est interprété.
- Leur texte est toujours écrit de gauche à droite, même quand la page est en arabe, en hébreu ou en persan (`app.css`).
- Les mots recherchés ne passent ni par un shell, ni par un argument, ni par une expression régulière.
- Le masquage réduit les fuites, il ne les empêche pas toutes : un secret sans nom ni forme connue reste visible.

## 11. Ajouter une source

1. Ajouter une entrée à `registry` (`sources.go`) : identifiant, service, catégorie, unités ou fichier, analyseur.
2. Pour un fichier, ajouter son chemin dans `internal/logread/files.go`.
3. Mettre des lignes d'exemple anonymes dans `internal/logevents/testdata/` et lancer les tests du paquet.

La page, les compteurs, l'export et le temps réel n'ont rien à changer.

Un **module externe** n'a rien à déclarer. Une ligne JSON avec `level`, `msg` et d'autres champs est reprise telle
quelle ; toute autre ligne devient le message. Le service affiché est toujours `module-<id>`.

## 12. Limites

Voir L403 à L406 dans [doc_limites-et-constats.md](../developpement/doc_limites-et-constats.md).
