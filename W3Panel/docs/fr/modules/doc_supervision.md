# Supervision : mesures, notifications et alertes

[English](../../en/modules/monitoring.md) · **Français**

Ce document décrit la chaîne de supervision de W3Panel : relevé des mesures (serveur et
sites), affichage (tableau de bord, classement des sites, API), contrôles périodiques (seuils,
services, tâches en retard, quotas, disponibilité des sites), notifications de
l'administration et leur envoi vers l'extérieur (e-mail, webhook, signal de vie).

Paquets couverts : `internal/metrics`, `cmd/w3paneld`, `internal/sitemetrics`,
`internal/dashboard`, `internal/instance`, `internal/monitor`, `internal/notify`,
`internal/alerts`, `internal/uptime`, `internal/diskquota`, `internal/taskstate`,
`internal/versioncheck`. Chemins relatifs à `W3Panel/`.

## Sommaire

1. [Vue d'ensemble](#1-vue-densemble)
2. [w3paneld et internal/metrics](#2-w3paneld-et-internalmetrics)
3. [internal/sitemetrics](#3-internalsitemetrics)
4. [internal/dashboard](#4-internaldashboard)
5. [internal/instance](#5-internalinstance)
6. [internal/notify](#6-internalnotify)
7. [internal/alerts](#7-internalalerts)
8. [internal/monitor](#8-internalmonitor)
9. [internal/uptime](#9-internaluptime)
10. [internal/diskquota](#10-internaldiskquota)
11. [internal/taskstate](#11-internaltaskstate)
12. [internal/versioncheck](#12-internalversioncheck)
13. [Tâches planifiées](#13-tâches-planifiées)
14. [Tables utilisées](#14-tables-utilisées)
15. [Réglages](#15-réglages)
16. [Limites connues et points d'attention](#16-limites-connues-et-points-dattention)

## 1. Vue d'ensemble

Trois familles de processus participent à la supervision, toutes sous le compte `wpanel` :

| Processus | Rôle dans la supervision | Réseau |
|---|---|---|
| `w3paneld` (service systemd) | relève chaque minute CPU, mémoire, charge, disques du serveur et CPU/mémoire de chaque site | aucun (`PrivateNetwork=yes`) |
| `w3panel` (service du panneau, `w3panel serve`) | affiche les mesures ; envoie les alertes (`alerts.Service.Run`) ; sonde les sites chaque minute (`uptime.Checker.Run`) | oui |
| `wpanelctl` / `w3panel` lancés par cron | contrôles périodiques (`monitor:check`, `tasks:check`, `quota:check`), mesure du disque des sites, purge des mesures | oui (`monitor:check` peut envoyer les alertes) |

Toutes les données passent par la base SQLite du panneau (tables `instance_*`,
`w3panel_site_*`, `notification`, `alert_delivery`, `alert_condition`, `config`). Aucun
processus n'appelle un autre directement : un contrôle écrit une notification, le panneau la
relit et l'envoie.

```text
w3paneld ──(chaque minute)──► instance_*, w3panel_site_cpu/memory
cron : metrics site-disk ──────► w3panel_site_disk_usage
cron : quota:check ────────────► w3panel_site_disk_quota, w3panel_site_disk_usage ─┐
cron : monitor:check, tasks:check ──► alert_condition ──┐                                 │
panneau : uptime.Checker ──────► w3panel_site_uptime │                                 │
                                         notify.Add / AddTransition / AddResolved / Sync ◄┘
                                                        ▼
                                                  notification
                                                        ▼  (curseur w3panel_alerts_cursor)
                                    alerts.Service.Dispatch ──► alert_delivery ──► SMTP / webhook
```

## 2. w3paneld et internal/metrics

### Rôle

`cmd/w3paneld/main.go` est le démon de mesures. Il n'importe que `internal/config`,
`internal/store` et `internal/metrics` ; il n'envoie rien à l'extérieur. L'absence d'import
réseau dans `internal/metrics` est vérifiée par le test `TestNoNetworkImports`
(`internal/metrics/metrics_test.go`).

### Ligne de commande

```sh
w3paneld [--config FICHIER] [--once] [--version]
```

| Option | Effet |
|---|---|
| `--config` | fichier de configuration (défaut : `$W3PANEL_CONFIG` ou `config.DefaultPath`) |
| `--once` | `Daemon.Prime`, attente d'une seconde, un seul `Daemon.Tick`, puis affichage d'un résumé (`minute … UTC : cpu N %, mémoire N %, charge …, / N %, /home N %, K site(s)`) et sortie |
| `--version` | version injectée à la compilation (`-ldflags "-X main.version=…"`) |

Codes de sortie : 0 succès, 1 configuration invalide, base illisible ou tables absentes, 2
arguments invalides.

### Démarrage

1. `config.Load`, journal `cfg.Log.Logger`.
2. `store.Open` avec `database.path` et `database.busy_timeout` de `config.toml`.
3. `metrics.CheckTables` : les tables `instance_cpu`, `instance_memory`,
   `instance_load_average`, `instance_disk_usage` doivent exister ; sinon sortie en erreur
   (« w3panel db migrate »).
4. `metrics.SiteTablesPresent` : si les tables de la migration 0008 existent, un
   `metrics.SiteCollector` est branché ; sinon les mesures par site sont désactivées avec un
   avertissement.
5. `Daemon.Run(ctx)` jusqu'à SIGINT ou SIGTERM.

### Types et fonctions

| Élément | Rôle |
|---|---|
| `metrics.Source` (interface) | `CPU()`, `Memory()`, `Load()`, `Disk(path)` ; implémentée par `metrics.Proc` (lit `/proc` et `statfs`), remplacée par un faux dans les tests |
| `metrics.ProcessSource` | liste des processus (`Proc.Processes`, lecture de `/proc/<pid>/stat` et `/proc/<pid>/status`, sans suivre de lien) |
| `metrics.Collector` | relevé du serveur ; garde le relevé CPU précédent pour mesurer la minute écoulée (`Prime`, `Collect`) |
| `metrics.SiteCollector` | relevé par compte de site (`Accounts`, `Prime`, `Collect`) |
| `metrics.Sample` | mesures d'une minute (`At`, `CPU`, `Memory`, `Load`, `Disks`, `Sites`) ; une mesure illisible est `nil` et n'est pas écrite |
| `metrics.SiteSample` | `SiteID`, `CPU *float64` (% de toute la machine, deux décimales), `Memory int64` (octets) |
| `metrics.Daemon` | boucle : `Prime`, `Tick`, `Run` |
| `metrics.Write` | écrit un `Sample` dans une seule transaction (`db.InTx`) |
| `CPUPercent`, `MemoryPercent`, `DiskPercent`, `Minute` | calculs (voir ci-dessous) |
| `ParseStat`, `ParseMeminfo`, `ParseLoadavg`, `ParseProcessStat`, `ParseProcessStatus` | analyse des fichiers de `/proc` |
| `metrics.Disks` | `["/", "/home"]` |
| `metrics.LoadPeriods` | `[1, 5, 15]` |
| `metrics.MinSiteUID` | 1000 : un compte de site d'UID inférieur n'est pas mesuré |

### Calculs

- **CPU du serveur** : écart des compteurs de la ligne `cpu` de `/proc/stat` entre deux
  relevés (`CPUPercent`) ; faux si l'intervalle est vide ou si les compteurs reculent.
  `guest` et `guest_nice` sont exclus du total (`CPUTimes.Total`).
- **Mémoire** : `MemTotal − MemAvailable` en pourcentage (`MemoryPercent`).
- **Disques** : `(Blocks − Bfree) / Blocks` par `statfs` sur `/` et `/home`, réserve de root
  comptée comme libre (`DiskPercent`).
- **Charge** : trois premières valeurs de `/proc/loadavg`, écrites en texte `%0.2f`.
- **Par site** : `SiteCollector.Accounts` lit `id` et `user` de la table `site` et résout
  l'UID (`LookupUID`, défaut `os/user`). `Collect` additionne, par UID, l'écart de temps
  processeur (`utime + stime`) de chaque processus depuis le relevé précédent, rapporté au
  temps écoulé de tous les cœurs, borné à 100 % ; la mémoire est la somme des `VmRSS`. Un
  processus apparu pendant la minute compte en entier ; un processus terminé pendant la
  minute est perdu (L193).

### Boucle et écriture

`Daemon.Run` attend le début de chaque minute pleine (`Minute(now).Add(time.Minute)`), puis
appelle `Tick`. `Tick` ignore une minute déjà écrite par le processus (réveil en avance,
horloge reculée). Une erreur d'écriture est journalisée (`écriture des mesures`) et la minute
suivante est tentée. Les lignes des sites sont insérées avec
`… WHERE EXISTS (SELECT 1 FROM site WHERE id = ?)` : un site supprimé entre la lecture des
comptes et l'écriture n'annule pas toute la minute.

### Unité systemd

`packaging/systemd/w3paneld.service` : `User=wpanel`, `Restart=on-failure`,
`PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`, `IPAddressDeny=any`,
`ProtectSystem=strict`, `ProtectHome=read-only`, écriture limitée à
`ReadWritePaths=-/opt/w3panel/htdocs/app/data -/home/wpanel/htdocs/app/data` (fichiers
`-journal` et `-wal` de SQLite), `CapabilityBoundingSet=` vide. Le commentaire de l'unité
précise qu'il ne faut ajouter ni `ProtectProc=invisible` ni `ProcSubset=pid` : ils cacheraient
les processus des sites. `/proc` est monté avec `hidepid=invisible,gid=w3proc` ; `wpanel` est
membre de `w3proc` et voit donc tous les processus (voir
[../securite/doc_securite.md](../securite/doc_securite.md), §4.1).

**Point d'attention** : si `database.path` change dans `config.toml`, `ReadWritePaths` doit
être adapté à la main, sinon `w3paneld` ne peut plus écrire.

## 3. internal/sitemetrics

### Rôle

Lecture et entretien des mesures par site : séries des graphiques, classement des sites,
mesure quotidienne du disque, purge.

| Fonction ou type | Rôle |
|---|---|
| `DiskCollector` (`disk.go`) | mesure la place du dossier de chaque site ; utilisé par `w3panel metrics site-disk` |
| `DiskCollector.Collect` | sites un par un (lecture `SELECT id, user FROM site`) ; l'échec d'un site est journalisé et n'arrête pas les autres ; rend `DiskReport{Measured, Failed}` |
| `ParseDu` | lit la sortie `<octets>\t<dossier>` de `du` ; refuse plusieurs lignes ou un dossier différent de `/home/<compte>` |
| `Load(ctx, db, siteID, w)` | séries d'un site sur une `dashboard.Window` : CPU moyen (%), mémoire moyenne (Mio), disque (Gio, dernière valeur connue à la fin de la tranche), `LastDisk` |
| `LoadTotal(ctx, db, siteIDs, w)` | somme tranche par tranche des séries de plusieurs sites (tableau de bord du client) |
| `Ranking(ctx, db, from, to, sortBy)` | classement de tous les sites : CPU moyen, pointe CPU, mémoire moyenne, dernier disque |
| `ParseSort` | clé `cpu` (défaut), `memory` ou `disk` |
| `Clean(ctx, db, before)` | supprime les mesures antérieures à `before` par lots (`db.DeleteInBatches`), en gardant la dernière mesure du disque de chaque site |
| `HumanBytes` | affichage en unités binaires (« 512 KB », « 1.5 MB », « 1.50 GB ») |

### Mesure du disque

`app.MetricsSiteDisk` (`internal/app/sitemetrics.go`) :

1. refuse une base non migrée (`store.Pending`) ;
2. lit l'état des quotas (`diskquota.Read`) : s'ils sont actifs, affiche
   « quotas de disque actifs : mesure par wpanelctl quota:check » et sort en 0 ;
3. sinon lance `DiskCollector.Collect`. Chaque mesure passe par `system.SiteDiskUsage(user)` :
   `du -s -x -P -B1 -- /home/<compte>` sous l'identité du compte du site (champ `As`), délai
   `SiteDiskUsageTimeout`, codes 0 et 1 acceptés, sortie limitée à 4096 octets. Le compte est
   contrôlé (`userNameRe`, `reservedUsers`).

Sortie : `N site(s) mesuré(s)` ; code 1 et `échec pour : …` si au moins un site a échoué.

### Consommateurs

| Point d'entrée | Fichier | Usage |
|---|---|---|
| `GET /admin/site-usage` (page « Site Usage », administrateurs) | `internal/panel/sitemetrics.go` | `Ranking`, paramètres `timeRange` et `sort` |
| `GET /dashboard` pour un client | `internal/panel/dashboard.go` (`clientDashboard`) | `LoadTotal` sur ses sites, avec les limites allouées |
| `GET /api/v1/sites/{site}/metrics` | `internal/api/routes/sitedata.go` | `Load` ; paramètre `timeRange` |
| `monitoring:data:clean` | `internal/cli/commands.go` | `Clean` |

L'onglet « Monitoring » de la page d'un site n'existe plus (G-340) : les mesures d'un site
sont visibles dans le tableau de bord du client et par l'API.

## 4. internal/dashboard

Calcule les séries du tableau de bord du serveur à partir des tables `instance_*`.

| Élément | Rôle |
|---|---|
| `LastThirtyMinutes` … `LastTwelveHours` | valeurs 1 à 5 du paramètre `timeRange` |
| `ParseRange(v)` | seuls les chiffres exacts `1` à `5` sont acceptés ; sinon 1 |
| `Window{Start, End, Step}` et `NewWindow(timeRange, now)` | fin arrondie aux 5 minutes les plus proches ; pas et durée : 5 min / 30 min, 10 min / 1 h, 30 min / 3 h, 1 h / 6 h, 2 h / 12 h |
| `Window.Points`, `Window.Categories(loc)` | fins de tranche et étiquettes `15:04` dans le fuseau de l'utilisateur |
| `Load(ctx, db, w)` | `Series{CPU, Memory, Disk["/"|"/home"], Load[1|5|15]}` : moyenne (`AVG`) de chaque tranche `BETWEEN t-pas AND t`, une requête par point et par série ; CPU, mémoire et disques tronqués à l'entier, charge arrondie à deux décimales |
| `Series.GreatestLoad` | maximum de l'axe Y du graphique de charge |
| `LoadLatest(ctx, db)` | dernière minute mesurée (minute la plus récente de `instance_memory`) ; `nil` si aucune mesure |

Consommateurs : `GET /dashboard` (administrateur et gestionnaire de sites ; `p.dashboard` dans
`internal/panel/dashboard.go`), `GET /api/v1/host/metrics` (`Deps.metrics`,
`internal/api/routes/host.go`, portée `host:read`, renvoie la dernière mesure et les séries
en UTC), et `sitemetrics` (mêmes fenêtres).

## 5. internal/instance

Décrit le serveur pour les gabarits (objet `instance`) et l'API, sans sudo ni requête
réseau.

| Élément | Rôle |
|---|---|
| `Info` | `Hostname`, `OSName`, `OSVersion`, `Cores`, `MemoryBytes`, `IPv4`, `CloudProvider` |
| `Prober{Root, Config, Route}` et `Probe` | lit `/etc/lsb-release` (présent : Ubuntu, version `VERSION_ID` de `/etc/os-release` ; absent : Debian, version de `/etc/debian_version`), lignes `processor` de `/proc/cpuinfo` (sinon `runtime.NumCPU`), `MemTotal` de `/proc/meminfo` ; clés `public_ipv4` et `cloud` de la table `config` |
| `DefaultRouteAddr` | adresse source de la route par défaut, par un `connect()` UDP vers `192.0.2.1:9` (aucun paquet émis) |
| `IsPublicIPv4` | refuse les adresses privées, CGNAT, réservées, de documentation |
| `Cache{Prober, TTL, Now}` et `Get` | instantané gardé une minute par défaut ; un échec n'est pas mis en cache |
| `Info.Template` | valeur `instance` des gabarits (`instance.memory('GB')`, `environment.cloudProvider` qui pilote le menu des instantanés) |
| `DiskTotal`, `HumanSize` | taille d'un système de fichiers ; affichage |

L'IPv4 publique vient de la clé `public_ipv4` ; à défaut, de la route par défaut si elle est
publique. Le panneau branche `instance.Cache.Get` dans `internal/app/app.go` ; l'API appelle
`instance.Prober.Probe` pour `GET /api/v1/host/info`.

## 6. internal/notify

Enregistre les notifications de l'administration (table `notification`). C'est le seul point
d'entrée des alertes : aucun contrôle n'envoie lui-même un e-mail ou un webhook.

### Gravités et dédoublonnage

`SeverityInfo = 1`, `SeverityWarning = 2`, `SeverityCritical = 3`. `Hash(subject)` (md5 du
sujet) sert de clé de dédoublonnage (colonne `hash`, index `notification_hash_created`).

L'intervalle de rappel est lu par `RepeatHours` dans la clé `w3panel_alerts_repeat_hours`
de la table `config` (défaut `DefaultRepeat = 6`, bornes 1 à 168 h ; `SetRepeatHours`
refuse hors bornes). Il est réglé dans Paramètres > Alerts.

### Quatre façons de créer une notification

| Fonction | Usage | Dédoublonnage |
|---|---|---|
| `Add` | événement ponctuel (sauvegarde ratée, certificat non renouvelé, restes d'opération…) | refusée si une notification de même sujet existe depuis moins que l'intervalle de rappel, lue ou non |
| `AddLocal` | comme `Add`, mais `local_only = 1` : jamais envoyée à l'extérieur (abandon d'un envoi d'alerte) | idem |
| `AddTransition` | changement d'état gardé par l'appelant (`uptime`, `diskquota`) | aucun |
| `AddResolved` | message de retour (`SeverityInfo`) lié par `resolves` à la dernière notification envoyable du sujet de l'alerte | aucun |
| `Sync` (`conditions.go`) | états relus à chaque passage d'un contrôle (`monitor`, `taskstate`) | par la table `alert_condition` |

`Sync(ctx, db, source, found []Condition, closeAfter, now)` travaille dans une transaction :

- problème nouveau, ou dont le sujet a changé (même `Condition.Key`, par exemple disque
  « low » puis « critical ») : notification immédiate ;
- problème toujours présent : rappel si la dernière notification date de plus que
  l'intervalle de rappel ;
- problème absent `closeAfter` passages de suite : ligne `alert_condition` supprimée et
  notification `Resolved: <sujet>` (préfixe `ResolvedPrefix`) liée à l'alerte ;
- un passage ne ferme que les problèmes de sa `source`.

Rend un `SyncReport{Opened, Reminded, Resolved}`.

### Réveil de l'envoi

Toute insertion réussie appelle `signalAdded`, qui écrit sans bloquer dans un canal à une
place (`Wakeup()`). Seul le processus du panneau lit ce canal (`alerts.Service.Run`) ; les
notifications écrites par `wpanelctl`, le cron ou l'API sont prises au passage périodique
suivant (30 s).

### Lecture

`List` rend les `MaxListed = 1000` plus récentes ; `SetRead` marque lue ou non lue.
Consommateurs : pages `GET /admin/notifications`, `POST /admin/notification/mark/read/{id}`,
`POST /admin/notification/mark/unread/{id}`, `POST /admin/notification/delete/{id}`
(`internal/panel/adminevents.go`) ; API `GET /api/v1/host/notifications` et
`PATCH /api/v1/host/notifications/{notification}` (`internal/api/routes/hostextra.go`).

### Rétention

`w3panel db purge-events --keep-days N` (`app.DBPurgeEvents`, cron 04:30, `N = 365`)
supprime aussi les notifications lues depuis plus de `NotificationReadDays = 90` jours et
toutes celles de plus de `N` jours. Les lignes de `alert_delivery` suivent par
`ON DELETE CASCADE`.

## 7. internal/alerts

### Rôle

Envoie les notifications vers l'extérieur : e-mail (SMTP avec STARTTLS ou TLS) et webhook
générique (POST JSON signé HMAC-SHA256), plus un signal de vie (GET) facultatif. Réglages
dans la table `config`, secrets chiffrés par la clé de l'application (`internal/secret`).

### Instances

- **Panneau** (`internal/app/app.go`) : `alerts.Service{DB, Cipher, Mailer, Host, Now, Log}`
  et `go pnl.Alerts.Run(ctx, notify.Wakeup(), alerts.PollInterval)`.
- **wpanelctl** (`internal/app/ctl.go`, `ctlAlerts`) : même service, sans réveil ; utilisé par
  `monitor:check` (envoi de secours et signal de vie). Secret applicatif illisible : `nil`,
  rien n'est envoyé.

### Constantes

| Constante | Valeur | Sens |
|---|---|---|
| `BatchSize` | 20 | notifications prises et envois tentés au plus par passage |
| `MaxAge` | 1 h | une notification plus vieille à sa prise n'est pas envoyée |
| `RetryFor` | 24 h | durée des reprises d'un envoi en échec |
| `ClaimLease` | 5 min | réservation d'une ligne pendant son envoi |
| `PollInterval` | 30 s | passage sans réveil |
| `MaxRecipients` | 20 | destinataires e-mail au plus |
| `MinSecretLength` | 16 | longueur minimale du secret du webhook (maximum 256) |
| `SMTPTimeout` | 20 s | délai total d'un envoi SMTP |
| `WebhookTimeout` | 10 s | délai total d'un envoi webhook |
| `MaxWebhookURL` | 2048 | longueur maximale de l'adresse |
| `StatusDays` | 7 | fenêtre des abandons montrés dans l'état des canaux |

### Chemin d'envoi

`Service.Dispatch` = `intake` puis `deliver` :

1. **Prise** (`intake`) : lit le curseur `w3panel_alerts_cursor` (table `config`). Au
   premier passage, ou sans canal réglé, le curseur est placé sur la dernière notification
   sans rien prendre (l'historique n'est jamais envoyé). Sinon, les notifications
   `id > curseur` (20 au plus) deviennent une ligne `alert_delivery` par canal actif
   (`email`, `webhook`), dans la même transaction que l'avance du curseur. Sont écartées :
   les notifications `local_only`, celles de plus de `MaxAge`, celles sous la gravité
   minimale. Un message de retour (`resolves` non nul) ne part que sur les canaux où l'alerte initiale
   est partie, quel que soit le seuil. Si un autre processus a déjà avancé le
   curseur, le passage ne prend rien (`errCursorMoved`).
2. **Envoi** (`deliver`) : abandonne les lignes trop anciennes, puis envoie les lignes échues
   (`state = 'pending'` et `next_try` passé). Chaque ligne est réservée (avance de `next_try`
   de `ClaimLease`) avant l'envoi : un seul processus l'envoie ; un processus tué pendant
   l'envoi la laisse reprendre à la fin de la réservation (au moins une fois). Après un échec
   sur un canal, ses autres lignes attendent le passage suivant.
3. **Reprises** : délais `retryDelays` de 1, 5, 15 puis 60 minutes, puis toutes les heures,
   pendant `RetryFor`. Au-delà, état `failed` et notification locale critique
   « Alert delivery failed (<canal>) » (`notify.AddLocal`, jamais envoyée : pas de boucle).

États d'une ligne : `pending`, `sent`, `failed` (abandonnée), `cancelled` (canal retiré
des réglages entre la prise et l'envoi). `Service.Run` enchaîne les
passages tant que le lot est plein, puis attend le réveil ou le minuteur ; une erreur est
journalisée (`envoi des alertes`) sans arrêter la boucle.

`Service.Status` rend un `ChannelStatus{LastSent, Pending, Failed, LastError}` par canal,
affiché dans Paramètres > Alerts.

### E-mail (`smtp.go`, `oauth.go`)

- `Mailer.Send` : connexion TCP, puis `SecurityTLS` (TLS dès la connexion, port 465) ou
  `SecurityStartTLS` (STARTTLS exigé, port 587). Certificat du serveur toujours vérifié ;
  aucun envoi en clair.
- Authentification (`SMTPSettings.Auth`) : `auto` (PLAIN si annoncé, sinon LOGIN, sinon
  PLAIN), `plain`, `login`, `xoauth2`, `oauthbearer`. LOGIN, XOAUTH2 et OAUTHBEARER sont
  écrits dans le paquet (`loginAuth`, `xoauth2Auth`, `oauthBearerAuth`) ; tous exigent TLS et
  le bon nom de serveur (`checkServer`).
- OAuth 2.0 : avant chaque envoi, `Service.accessToken` échange le jeton de rafraîchissement
  enregistré contre un jeton d'accès (`OAuthClient.Refresh`, `grant_type=refresh_token`) ; un
  nouveau jeton de rafraîchissement rendu par le fournisseur remplace l'ancien. Le jeton
  d'accès n'est jamais enregistré. Adresses proposées : `GoogleTokenURL`, `MicrosoftTokenURL`.
  Le client OAuth est celui du webhook (mêmes protections, voir ci-dessous).
- `BuildMessage` : sujet encodé RFC 2047, corps quoted-printable, fins de ligne CRLF ;
  adresses relues par `net/mail`, en-têtes nettoyés (`cleanHeader`) : aucune injection.
- Aucune erreur ne contient le mot de passe.

### Webhook (`webhook.go`)

Requête `POST` vers l'adresse réglée, en-têtes `Content-Type: application/json`,
`User-Agent: W3Panel-Alerts`, `X-W3Panel-Signature: sha256=<hex>` (HMAC-SHA256 du
corps exact avec le secret). Corps (`alerts.Body`) :

```json
{"severity":"critical","subject":"Site down: example.com","message":"…","time":"2026-12-08T10:15:00Z","host":"serveur1"}
```

`severity` vaut `info`, `warning` ou `critical` ; `time` est en RFC 3339 UTC. Toute réponse
hors 2xx est un échec, redirections comprises. Vérification côté récepteur, par exemple :

```sh
printf '%s' "$CORPS" | openssl dgst -sha256 -hmac "$SECRET" | sed 's/^.* /sha256=/'
```

### Protection contre la SSRF

Appliquée au webhook, au signal de vie et au client OAuth (`WebhookSender.client`) :

- `ValidateWebhookURL` : HTTPS obligatoire, hôte présent, ni identifiants ni fragment,
  longueur ≤ 2048 ; une adresse IP littérale non publique et `localhost` sont refusés ;
- `dialGuard` contrôle l'adresse réellement composée, après la résolution DNS : un nom qui
  se résout vers une adresse privée est refusé à la connexion (`ErrForbiddenAddress`) ;
- `PublicAddr` refuse non spécifiée, bouclage, privée, lien local (dont `169.254.0.0/16`,
  métadonnées des fournisseurs), multidiffusion, et les plages de `blockedPrefixes`
  (`0.0.0.0/8`, `100.64.0.0/10`, documentation, bancs d'essai, `240.0.0.0/4`, NAT64, 6to4,
  Teredo, `fec0::/10`…) ; une IPv4 dans IPv6 est jugée comme l'IPv4 ;
- aucun mandataire (`Proxy: nil`), aucune redirection suivie, pas de connexion persistante,
  délais bornés ;
- l'adresse complète n'est jamais recopiée dans une erreur (elle peut porter un jeton).

`AllowInsecureLocalhost` n'existe que pour les essais : le panneau appelle toujours
`Service.Save(ctx, in, false)`. Le serveur SMTP, réglé par l'administrateur, ne passe pas par
ce contrôle d'adresse.

### Signal de vie

`Service.Heartbeat` fait un `GET` de `HeartbeatURL` (`User-Agent: W3Panel heartbeat`) avec
le même client protégé ; réponse hors 2xx : erreur. Appelé par `wpanelctl monitor:check`
toutes les 5 minutes : un service extérieur alerte quand les appels cessent (serveur ou cron
arrêté). Sans adresse : rien.

### Réglages (Paramètres > Alerts et Paramètres > SMTP)

Clé `w3panel_alerts_settings` de la table `config`, JSON du type `Settings` :

| Champ JSON | Champ du formulaire | Contrôle (`Service.Save`) |
|---|---|---|
| `minSeverity` | `min_severity` | 1 à 3 (défaut 2, avertissement) |
| `alertRecipients` | `alert_recipients` | séparés par virgule, point-virgule, espace ou retour à la ligne ; 20 au plus ; adresses simples |
| `webhook.url` | `webhook_url` | `ValidateWebhookURL` |
| `webhook.secretEncrypted` | `webhook_secret` | 16 à 256 caractères ; vide : valeur enregistrée gardée |
| `heartbeatUrl` | `heartbeat_url` | `ValidateWebhookURL` |
| `logEvents` | `log_events` | `off`, `critical` (défaut), `error` ; autre valeur : valeur gardée ([doc_journaux.md](doc_journaux.md)) |
| `smtp.host`, `smtp.port`, `smtp.security`, `smtp.user`, `smtp.passwordEncrypted`, `smtp.from` | `smtp_host`, `smtp_port`, `smtp_security`, `smtp_user`, `smtp_password`, `smtp_from` | défauts port 587 et `starttls` ; mot de passe vide : valeur gardée |
| `smtp.auth`, `smtp.oauthTokenUrl`, `smtp.oauthClientId`, `smtp.oauthClientSecretEncrypted`, `smtp.oauthRefreshTokenEncrypted`, `smtp.oauthScope` | `smtp_auth`, `smtp_oauth_*` | `ValidAuth` ; champs OAuth retirés pour les autres mécanismes |
| (clé à part `w3panel_alerts_repeat_hours`) | `repeat_hours` | 1 à 168 ; vide : valeur gardée |

Un réglage refusé n'enregistre rien et réaffiche l'onglet avec les messages. Les secrets
enregistrés ne sont jamais réaffichés : seul un rappel (`Hints`, `OAuthHints`, trois derniers
caractères) l'est. Le canal e-mail n'est actif qu'avec un serveur SMTP **et** au moins un
destinataire (`Settings.EmailEnabled`).

Routes du panneau (`internal/panel/adminalerts.go`, administrateurs seulement,
`alertsAllowed`) :

| Route | Rôle |
|---|---|
| `GET /admin/settings/alerts`, `POST /admin/settings/alerts` | onglet Alerts |
| `GET /admin/settings/smtp`, `POST /admin/settings/smtp` | onglet SMTP |
| `POST /admin/settings/alerts/test/{channel}` | `Service.SendTest` (`email` ou `webhook`), synchrone |
| `POST /admin/settings/smtp/test` | `Service.SendSMTPTest` vers l'adresse du compte connecté |

## 8. internal/monitor

### Rôle

`monitor.Checker.Check`, lancé par `wpanelctl monitor:check` toutes les 5 minutes, contrôle
les seuils du serveur et l'état des services, puis notifie.

| Contrôle | Seuil | Gravité | Sujet |
|---|---|---|---|
| Disque de `/`, `/home`, `/var`, `/opt` (une partition déjà vue n'est comptée qu'une fois) | ≥ `DiskWarning` (90 %) / ≥ `DiskCritical` (95 %) | avertissement / critique | `Disk space low on <p>` / `Disk space critical on <p>` |
| Inodes des mêmes partitions | mêmes seuils | idem | `Inodes low on <p>` / `Inodes critical on <p>` |
| Mémoire vive disponible (`MemAvailable/MemTotal`, sans l'échange) | < `MemoryMinFree` (5 %) | avertissement | `Memory almost full` |
| Charge sur 15 minutes | > `LoadPerCPU` (2) × nombre de cœurs | avertissement | `Load high` |
| Compteur `oom_kill` de `/proc/vmstat` | augmentation depuis le passage précédent (clé `monitor_oom_kill_last`) | avertissement, événement (`notify.Add`) | `Processes killed for lack of memory` |
| Services | non `active`, `activating` ou `reloading` | critique | `Service not running: <unité>` |

Le disque est mesuré avec `Bavail` (blocs disponibles hors réserve de root), alors que
`w3paneld` utilise `Bfree` : le pourcentage d'alerte est un peu plus élevé que celui du
tableau de bord.

Services surveillés : `FixedUnits` (`nginx`, `mariadb`, `proftpd`, `ssh`) s'ils sont
installés ; `php<version>-fpm` de chaque version de `/etc/php/*/fpm` ;
`w3panel-php-fpm@<version>-<clé>` de chaque site (clé : compte ou domaine selon
`fpm_by_account`) ; `EnabledUnits` (`w3panel`, `w3paneld`, `w3panel-api`,
`w3panel-acmedns`, `cron`, `w3panel-clamd`, `w3panel-clamav-relay`) seulement s'ils
sont activés. Une unité non chargée (`not-found`) est ignorée ; `ssh` inactif avec
`ssh.socket` actif est jugé sain. Au plus 1000 unités.

Lecteurs remplaçables dans les tests (champs du `Checker`) : `Statfs`, `Meminfo`, `UnitState`
(`systemctl show`), `PHPVersions`, `UnitEnabled` (`systemctl is-enabled`), `SocketActive`
(`systemctl is-active --quiet <nom>.socket`), `LoadAvg`, `OOMKills`, `CPUs`.

Les points d'état passent par `notify.Sync` avec la source `ConditionSource = "monitor"` et
`CloseAfter = 2` : un problème absent deux passages de suite (10 minutes) est fermé par
« Resolved ». La clé `Key` du disque (`Disk space on /home`) garde l'identité du problème
entre « low » et « critical ».

### Commande `monitor:check`

`monitorCheck` (`internal/cli/maintenance.go`) :

1. verrou `monitor-check.lock` à côté de la base (`periodicLock`) ; s'il est pris :
   « The previous run is still in progress: skipped. », code 0 ; sous root, pas de verrou ;
2. `Checker.Check` ; chaque sujet est affiché ;
3. si `w3panel` lui-même est arrêté, `e.Alerts.Dispatch` envoie depuis `wpanelctl` les
   alertes en attente (le curseur et la réservation empêchent un double envoi) ;
4. `e.Alerts.Heartbeat`.

## 9. internal/uptime

### Rôle

Sonde de disponibilité des sites, dans le processus du panneau
(`go (&uptime.Checker{…}).Run(ctx, uptime.Interval)` dans `internal/app/app.go`).

| Constante | Valeur |
|---|---|
| `Interval` | 1 min (premier passage après une minute) |
| `Timeout` | 10 s par sonde (connexion : 5 s) |
| `FailThreshold` | 5 échecs de suite |
| `Workers` | 8 sites sondés en même temps |
| `UserAgent` | `W3Panel-Uptime/1` |

`LocalProbe` demande `/` à nginx sur `127.0.0.1:443`, nom du site en SNI et en `Host`, sans
contrôle du certificat ni suivi de redirection. `Result.Down` : pas de réponse ou code ≥ 500 ;
2xx, 3xx, 401, 403, 404 comptent comme en ligne.

`Checker.Check` lit `SELECT id, domain_name FROM site WHERE suspended_at IS NULL` (un site
suspendu répond 503 exprès et n'est pas sondé ; `siteops` efface son état à la suspension et
à la réactivation), lit tous les états en une requête, écrit tout le passage dans une
transaction (`w3panel_site_uptime`, upsert protégé par `WHERE EXISTS`), puis notifie :

- au 5ᵉ échec de suite : `notify.AddTransition`, critique, sujet `Site down: <domaine>` ;
- au premier succès qui suit une alerte : `notify.AddResolved`, sujet
  `Site back up: <domaine>`, lié à l'alerte.

Affichage : badge rouge dans la liste des sites une fois la panne notifiée (`p.sites`,
`internal/panel/auth.go`). Son texte (`uptime.Label`) est le message HTTP du code reçu, non
traduit : « Service Unavailable » pour 503, « Bad Gateway » pour 502, « HTTP 520 » pour un code
sans message connu ; « Down » (traduit) si le site ne répond pas. L'info-bulle donne
`uptime.Describe(lastCode, lastError)` et la date. Aucun historique n'est gardé ; aucun réglage
n'existe (voir L352).

## 10. internal/diskquota

### Rôle

Côté panneau des quotas de disque par site. L'activation et la lecture de l'état passent par
`w3panel-root quota` (voir [doc_systeme-root.md](doc_systeme-root.md)).

| Élément | Rôle |
|---|---|
| `Status` et `Parse` | état `active`, `inactive`, `partial`, `unsupported` (raisons `container`, `fstype`, `tools`, `fstab`, `mount`), partition, options |
| `Read`, `Enable`, `Disable` | lancent `system.QuotaStatus`, `QuotaEnable` (délai 12 min), `QuotaDisable` par le `system.Runner` |
| `Usage`, `ParseReport` | sortie de `w3panel-root quota report` (`<compte> used soft hard grace`, en Kio) ; `inactive` si les quotas sont arrêtés |
| `Level` | `LevelOK` (< 90 % du seuil ou illimité), `LevelNear` (≥ 90 %), `LevelOver` (seuil dépassé, marge en cours), `LevelFull` (limite dure atteinte ou marge écoulée) |
| `Checker.Check` | relevé périodique |
| `SiteStates` | état gardé des sites, pour le bandeau |

`Checker.Check` : quotas inactifs, la table `w3panel_site_disk_quota` est vidée et rien
d'autre n'est fait. Actifs : pour chaque compte de site du rapport, upsert dans
`w3panel_site_disk_quota` et insertion dans `w3panel_site_disk_usage` (octets), le tout
dans une transaction ; les sites absents du rapport perdent leur état. Notification
(`notify.AddTransition`) quand le niveau monte au-dessus du dernier niveau notifié
(`alerted_level`) : `Disk space of <d> at 90 % of its limit` (avertissement),
`Disk limit exceeded by <d>` (avertissement), `Disk full for <d>` (critique). Le niveau
enregistré redescend avec l'usage : une nouvelle montée notifie de nouveau.

Points d'entrée : `wpanelctl quota:status`, `quota:enable`, `quota:disable` (profil root ;
`quota:enable` pose ensuite les seuils enregistrés par `siteops.Ops.ApplyDiskQuotas`),
`quota:check` (root ou `wpanel`, verrou `quota-check.lock`), carte des quotas de
Paramètres > Resources (`POST /admin/settings/resources/quota`,
`internal/panel/adminresources.go`), bandeau du site plein
(`internal/panel/diskquotabanner.go`).

## 11. internal/taskstate

### Rôle

Fraîcheur des tâches planifiées importantes. Chaque tâche suivie enregistre sa dernière
réussite (`Succeeded`, clé `w3panel_task_last_<nom>` de la table `config`) ;
`wpanelctl tasks:check` (07:05) alerte pour celles qui n'ont pas réussi depuis 48 h.

| Nom (`Task.Name`) | Écrit par | S'applique |
|---|---|---|
| `remote_backup` | `remotebackup` (passe des sites) | sauvegarde distante réglée et activée |
| `system_backup` | `remotebackup` (archive système) | idem |
| `cloud_snapshots` | `cloud` (instantanés automatiques ou ZFS) | dès la première réussite ; `Forget` quand la création automatique est désactivée |
| `database_dumps` | `wpanelctl db:backup` | toujours |
| `panel_db_backup` | `w3panel db backup` (`internal/app/app.go`) | toujours |
| `certificates_renew` | `wpanelctl lets-encrypt:renew:certificates` | toujours |
| `web_access_pass` | `wpanelctl site:web-access:apply` | toujours |
| `ftps_users_sync` | `wpanelctl ftps:users:sync` | toujours |

Une tâche jamais vue est suivie à partir du premier contrôle (clé
`w3panel_task_watch_<nom>`) : pas d'alerte au lendemain d'une mise à jour.

`Check` produit des `notify.Condition` (sujet `Scheduled task late: <libellé>`) passées à
`notify.Sync` avec la source `tasks` et `closeAfter = 1`. `CheckOffServer` ajoute l'état
`No backup outside this server` (source `offserver`) quand ni la sauvegarde distante ni
aucun instantané automatique (clés `AutoKey` de `cloud.Specs`) ne sont activés.

`tasksCheck` (`internal/cli/maintenance.go`) appelle ensuite `leftovers.Scan` et crée, par
`notify.Add`, l'avertissement `Leftovers of interrupted site operations` s'il trouve des
comptes, vhosts ou fichiers cron sans site en base.

## 12. internal/versioncheck

Bouton « Update available » et carte de version de Paramètres > General.

| Élément | Rôle |
|---|---|
| `Checker{URL, HTTP, Now}` | interroge `URL` (texte brut : la dernière version) ; `-test` ajouté sur le canal `test` |
| `Enabled` | vrai si `URL` n'est pas vide |
| `Latest(ctx, channel)` | une seule requête à la fois par adresse ; résultat (échec compris) gardé `TTL = 1 h` ; délai `Timeout = 10 s` ; réponse acceptée seulement en 200 et si elle correspond à `^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$` |
| `UpdateAvailable`, `Compare` | comparaison de versions (même ordre que `version_compare` de PHP, vérifié par test) |

Adresse : `app.version_check_url` de `config.toml` (`packaging/config.toml` :
`https://w3panel.siladel.fr/release/LATEST`) ; vide : aucune requête. Canal : clé
`release_channel` de la table `config`. Consommateurs : `GET /admin/app/version/check`
(`internal/panel/version.go`, JSON `{enabled, current, latest, updateAvailable}`) et page
Applications (`panelUpdate`, attente bornée à 2 s, `internal/panel/adminapplications.go`).
`updateCommand` donne la commande de mise à jour affichée : `sudo w3panel-update` pour le site officiel, sinon le script
du site configuré (`…/release/LATEST` → `curl -fsSL …/release/install | sudo bash -s -- --update`).

## 13. Tâches planifiées

Extraits de `packaging/cron/w3panel` (installé dans `/etc/cron.d/w3panel`, compte
`wpanel`, sorties vers `journalctl -t w3panel-cron`) :

| Horaire | Commande | Paquet |
|---|---|---|
| `10 3 * * *` | `wpanelctl monitoring:data:clean` | purge à 24 h des tables `instance_*` (`DeleteInBatches`) et des mesures des sites (`sitemetrics.Clean`) |
| `40 3 * * *` | `nice … ionice … w3panel --config /etc/w3panel/config.toml metrics site-disk` | `sitemetrics.DiskCollector` (sans effet si quotas actifs) |
| `30 4 * * *` | `w3panel … db purge-events --keep-days 365` | purge des événements et des notifications |
| `5 7 * * *` | `wpanelctl tasks:check` | `taskstate`, `leftovers` |
| `*/5 * * * *` | `wpanelctl monitor:check` | `monitor`, `alerts` (secours, signal de vie) |
| `*/5 * * * *` | `wpanelctl logs:watch` | `logwatch` : événements graves des journaux |
| `*/5 * * * *` | `wpanelctl quota:check` | `diskquota.Checker` |
| `0 */8 * * *` | `wpanelctl announcement:check` | sans effet : `announcementCheck` rend 0 sans rien faire |

Exemple de contrôle à la main :

```sh
sudo -u wpanel wpanelctl monitor:check
sudo -u wpanel w3paneld --config /etc/w3panel/config.toml --once
journalctl -t w3panel-cron --since today
```

## 14. Tables utilisées

Le détail des colonnes et migrations est dans
[../donnees/doc_modele-donnees.md](../donnees/doc_modele-donnees.md).

| Table | Migration | Écrite par | Lue par |
|---|---|---|---|
| `instance_cpu`, `instance_memory`, `instance_load_average`, `instance_disk_usage` | `0001_base_schema.sql` | `metrics.Write` | `dashboard` |
| `w3panel_site_cpu`, `w3panel_site_memory`, `w3panel_site_disk_usage` | `0008_site_metrics.sql` | `metrics.Write`, `sitemetrics.DiskCollector`, `diskquota.Checker` | `sitemetrics` |
| `w3panel_site_disk_quota` | `0033_site_disk_quota.sql` | `diskquota.Checker` | `diskquota.SiteStates` |
| `w3panel_site_uptime` | `0034_site_uptime.sql` | `uptime.Checker`, `siteops` (suspension) | liste des sites |
| `notification` (+ `local_only`, `resolves`) | `0001`, `0043_alert_delivery.sql` | `notify` | panneau, API, `alerts` |
| `alert_delivery` | `0043_alert_delivery.sql` | `alerts` | `alerts.Status` |
| `alert_condition` | `0043_alert_delivery.sql` | `notify.Sync` | `notify.Sync` |

## 15. Réglages

| Réglage | Emplacement | Effet |
|---|---|---|
| `database.path`, `database.busy_timeout` | `config.toml` | base lue et écrite par `w3paneld` et les commandes |
| `log.level`, `log.format` | `config.toml` | journal de `w3paneld` |
| `app.version_check_url` | `config.toml` | contrôle de version ; vide : désactivé |
| `w3panel_alerts_settings` | table `config` (Paramètres > Alerts, Paramètres > SMTP) | canaux, destinataires, seuil, signal de vie |
| `w3panel_alerts_repeat_hours` | table `config` (Paramètres > Alerts) | intervalle de rappel (1 à 168 h, défaut 6) |
| `w3panel_alerts_cursor` | table `config` (interne) | dernière notification prise |
| `monitor_oom_kill_last` | table `config` (interne) | dernier compteur `oom_kill` |
| `w3panel_log_watch` | table `config` (interne) | positions du dernier passage de `logs:watch` |
| `w3panel_task_last_<nom>`, `w3panel_task_watch_<nom>` | table `config` (interne) | fraîcheur des tâches |
| `public_ipv4`, `cloud` | table `config` | IPv4 et fournisseur affichés (`instance`) |
| `release_channel` | table `config` | canal du contrôle de version |
| `remote_backup_enabled`, `remote_backup_storage_provider` | table `config` (sauvegarde distante) | lus par `taskstate` |
| quotas actifs ou non | partition de `/home`, Paramètres > Resources | `quota:check`, `metrics site-disk` |

Les seuils de `monitor` (90 %, 95 %, 5 %, 2 par cœur) et de `uptime` (1 min, 5 échecs) sont
des constantes du code, sans réglage.

## 16. Limites connues et points d'attention

- Limites ouvertes dans [doc_limites-et-constats.md](../developpement/doc_limites-et-constats.md) :
  L193 (processus courts non comptés dans le CPU par site), L352 (portée de la sonde de
  disponibilité).
- Les alertes ne partent que si le panneau tourne, ou au passage suivant de
  `monitor:check` quand le panneau est arrêté ; si cron est aussi arrêté, seul le signal de
  vie (son absence) le révèle.
- Le dashboard (`Bfree`) et `monitor` (`Bavail`) ne calculent pas l'occupation du disque de
  la même façon.
- `wpanelctl announcement:check` est planifié toutes les 8 heures mais ne fait rien.
- **Non vérifié** : envoi réel par XOAUTH2 et OAUTHBEARER auprès de Google et Microsoft, et
  comportement de la sonde de disponibilité sur une machine réelle (L352 indique qu'elle n'a
  pas été essayée sur VM).
