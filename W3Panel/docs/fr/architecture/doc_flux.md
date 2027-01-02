# Flux et cycle de vie des processus

[English](../../en/architecture/flows.md) · **Français**

Sommaire : [Flux de communication](#flux-de-communication) · [Traitement d'une requête du panneau](#traitement-dune-requête-du-panneau) ·
[Élévation de privilèges](#élévation-de-privilèges) · [Démarrage](#démarrage-de-w3panel-serve) ·
[Autres processus](#démarrage-des-autres-processus) · [Arrêt gracieux](#arrêt-gracieux) ·
[Tâches de fond](#tâches-de-fond-et-tâches-planifiées) · [Unités transitoires](#unités-transitoires-systemd-run) ·
[Requête type : création d'un site](#requête-type--création-dun-site-php)

Les composants cités sont présentés dans [doc_composants.md](doc_composants.md). Les comptes, unités et chemins du
serveur sont listés dans [doc_installation.md](../installation/doc_installation.md#fichiers-installés).

## Flux de communication

```mermaid
flowchart TB
    V[Visiteur d'un site] -->|"TCP 80/443"| NG[nginx, www-data]
    B[Navigateur] -->|"HTTPS :8443"| P[w3panel serve]
    AC[Client de l'API] -->|"HTTPS :8443 /api/v1/"| P
    AC -.->|"HTTPS :8444, si le port est ouvert"| A[w3panel-api]
    IA[Assistant MCP] -->|"HTTPS :8443 /mcp"| P
    IA -->|"HTTPS :443 /mcp, domaine du site"| NG
    NG -->|"socket /run/w3panel/site-mcp.sock"| P
    P -->|"HTTPS 127.0.0.1:8444, clé publique épinglée"| A
    P -->|"FastCGI, socket Unix"| AD[PHP-FPM d'Adminer]
    P -->|"HTTP sur socket Unix"| DNS[w3panel-acmedns]
    LE[Let's Encrypt] -->|"UDP/TCP 53"| DNS
    P -->|"sudo -n"| R[w3panel-root et libexec]
    A -->|"sudo -n"| R
    CRON[cron, compte wpanel] --> CTL[wpanelctl]
    CTL -->|"sudo -n"| R
    P --> DB[(db.sq3)]
    A --> DB
    A --> ADB[(w3panel-api.sq3)]
    P --> ADB
    CTL --> DB
    D[w3paneld] --> DB
    NG -->|"socket /run/php/…"| FPM[PHP-FPM du site]
    NG -->|"socket /run/w3panel-app/…"| APP[porte de l'application]
    FPM -->|"socket"| RED[Redis du site]
    FPM --> SQL[(MariaDB / PostgreSQL)]
    FPM -->|"socket /run/w3panel-clamav/…"| CR[relais ClamAV] --> CLAMD[clamd]
    P -->|"SMTP, HTTPS"| EXT[Alertes externes]
```

| Flux | Transport | Contrôle | Code |
|---|---|---|---|
| Navigateur → panneau | HTTPS natif sur `:8443` (TLS 1.2 minimum, HTTP/2 : `tlsconf.Manager.ServerConfig`) ; HTTP clair seulement en mode `dev` ou `proxy` (`server.plain_http`) | session, CSRF, rôles (`panel.firewall`) | `internal/web`, `internal/panel` |
| Client de l'API → panneau → API | le panneau relaie `/api/v1/…` vers `https://127.0.0.1:8444` (port de `api.listen`) ; il retire `Cookie`, `X-Forwarded-*`, `Forwarded`, ajoute l'adresse réelle et l'en-tête `X-W3Panel-Relay` (jeton dérivé de `app_secret` : `api.RelayToken`) ; le certificat de l'API doit présenter la clé publique du panneau | clé d'API, adresses autorisées, portées, débit (dans l'API) ; API arrêtée : 503 `API_UNAVAILABLE` | `panel.NewAPIRelay` (`internal/panel/apirelay.go`), `api.Server` |
| Client de l'API → API directe | HTTPS `:8444` | mêmes contrôles ; en HTTP clair, clients hors machine et proxys déclarés refusés | `internal/api` |
| Assistant IA → module MCP | HTTPS `:8443`, adresse exacte `/mcp`, hors session et authentification HTTP du panneau | jeton du module | `module.EndpointModule`, `internal/modules/mcp` |
| Assistant IA → nginx → module MCP | HTTPS `:443` du domaine d'un site, adresse exacte `/mcp`, puis socket Unix `/run/w3panel/site-mcp.sock` ; coupé par défaut, réglé site par site | compte `www-data` (`SO_PEERCRED`), puis jeton du client de ce site | `internal/sitemcp`, `vhost.SiteMCPBlock`, `panel.SiteMCPHandler` |
| Panneau → base | SQLite `db.sq3` en local, `busy_timeout` 5000 ms | — | `internal/store` |
| Panneau → base de l'API | `w3panel-api.sq3` (page des clés d'API) ; base indisponible : page désactivée, le panneau démarre | — | `app.OpenAPIStore` |
| API → bases | `db.sq3` (migrations à jour exigées) et `w3panel-api.sq3` (créée au besoin) | — | `app.serveAPI` |
| `w3paneld` → base | `db.sq3`, une transaction par minute ; lecture de `/proc` ; aucun réseau (`PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`) | — | `metrics.Daemon` |
| `wpanelctl` → base | `db.sq3` sous le compte `wpanel` (chaîne `sudo` décrite plus bas) | profils selon `SUDO_USER` | `app.RunCtl`, `internal/cli` |
| Panneau, API, CLI → root | `sudo -n -- /usr/lib/w3panel/libexec/<programme>` ; arguments sans shell, contenu et secrets sur l'entrée standard | sudoers + contrôles de `rootop` | `system.Exec`, `cmd/w3panel-root` |
| Panneau, API, CLI → compte d'un site | `sudo -n -H -u <compte> -- <programme>` (liste `system.UserPrograms`) | sudoers : membres de `%w3panel-sites`, jamais root ni `wpanel` | `system.Exec.Argv` |
| Panneau → Adminer | FastCGI sur `/run/w3panel-adminer/php-fpm.sock` ; Adminer SQLite d'un site sur `/run/w3panel-adminer-sqlite/<compte>/php-fpm.sock` | connexion au panneau (route `/adminer/` derrière la session) | `adminer.Gateway`, `fastcgi.Client`, `adminer.SQLiteSocket` |
| Panneau → ACME-DNS | HTTP sur le socket Unix `/run/w3panel-acmedns/api.sock` (0660, groupe `w3panel-acmedns`, dont `wpanel` est membre) | droits du socket | `acmedns.SocketPath`, `cmd/w3panel-acmedns` |
| Internet → ACME-DNS | DNS UDP et TCP 53 sur les adresses configurées, zone déléguée seulement | — | `acmedns` (`ServeDNS`) |
| Visiteur → site | nginx (80, 443) → PHP-FPM du site sur `/run/php/w3panel-<compte>-<version>.sock` (`phpfpm.SocketPath`) ; Node.js et Python : porte `/run/w3panel-app/<compte>.sock` (`site.AppProxySocketPath`), relais vers `/home/<compte>/run/app.sock` (mode socket) ou `127.0.0.1:<port>` (mode port, `w3panel app-port-relay`) | vhost, pare-feu applicatif | `internal/vhost`, `internal/appproxy` |
| Site → Redis | `/run/w3panel-redis/<compte>/redis.sock` | compte et groupe du site | `internal/siteredis` |
| Site → ClamAV | `/run/w3panel-clamav/clamd.sock` (groupe `w3panel-sites`) → relais `w3panel clamav-relay` → `/run/w3panel-clamd/clamd.sock` ; seules les commandes d'analyse passent | `clamrelay.Relay` | `internal/clamrelay` |
| Panneau → sonde des sites | chaque minute, `GET /` de chaque site sur `127.0.0.1:443` (SNI = domaine du site) | — | `uptime.LocalProbe` |
| Panneau → extérieur | alertes SMTP (20 s) et webhook HTTPS (10 s, adresses privées refusées) ; Let's Encrypt (`golang.org/x/crypto/acme`) ; contrôle de version (`app.version_check_url`) | — | `internal/alerts`, `internal/certs`, `internal/versioncheck` |
| nginx → panneau | domaine du panneau avec certificat Let's Encrypt : ports 80 et 443 de ce domaine redirigés vers `https://<domaine>:8443` ; défis HTTP-01 servis par nginx depuis `/var/lib/w3panel/acme/` | — | `internal/customdomain` |

Notifications et alertes : `notify.Add` écrit une ligne dans la table `notification` et réveille l'envoi
(`notify.Wakeup`). Le processus `w3panel serve` envoie (`alerts.Service.Run`, réveil ou toutes les 30 s :
`alerts.PollInterval`), y compris les notifications écrites par `wpanelctl`, le cron et l'API. `wpanelctl
monitor:check` envoie aussi lui-même quand le panneau est arrêté (`app.ctlAlerts`). Détail :
[doc_supervision.md](../modules/doc_supervision.md).

## Traitement d'une requête du panneau

Ordre des intercepteurs, de l'extérieur vers l'intérieur (`httpserver.Serve`, `web.New`, `panel.Panel.Handler`) :

| # | Intercepteur | Rôle |
|---|---|---|
| 1 | `lifecycle.Tasks.Track` (dans `httpserver.Serve`) | compte la requête ; contexte de base = `Tasks.Context()`, annulé seulement à la fin du délai d'arrêt |
| 2 | `recoverPanics` (`internal/web`) | panique → 500 sans détail, détail au journal |
| 3 | `clientIP` | adresse du client ; `X-Forwarded-For` cru seulement depuis `server.trusted_proxies`, `CF-Connecting-IP` seulement depuis les plages de Cloudflare |
| 4 | `accessLog` | journal d'accès (sans chaîne de requête) |
| 5 | `securityHeaders` | `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, HSTS en HTTPS |
| 6 | aiguillage de `panel.Handler` | `/api/v1/…` → relais de l'API ; adresse exacte d'un module (`/mcp`) → module ; `/api/docs…` → documentation ; sinon la suite |
| 7 | `BasicAuthGuard.Wrap` | authentification HTTP du panneau, si `app.basic_auth_file` existe |
| 8 | `limitBody` | corps limité à 4 Mio (hors gestionnaire de fichiers, `/adminer/` et import d'un dump) |
| 9 | `localeMiddleware` | langue : `?locale=`, cookie `locale`, sinon `en` |
| 10 | `session.Middleware` | session serveur, cookie `__Host-w3panel_session` en HTTPS |
| 11 | `panel.firewall` | connexion obligatoire hors chemins publics, MFA, zone `/admin` réservée aux administrateurs, premier administrateur |
| 12 | `http.ServeMux` | route (`GET /healthz`, `GET /assets/`, `GET /robots.txt` dans `web.New` ; pages dans `panel.Register`) ; méthode non déclarée : 405, chemin inconnu : 404 |

Le gestionnaire de la page contrôle ensuite l'accès au site (`loadSite`, `site.Repo.CanAccess`) et le jeton CSRF
du formulaire. Pour l'API, le pipeline est celui de `api.Server.Handler` (clé, adresses, portées, débit, audit) :
[doc_api-rest.md](../api/doc_api-rest.md).

## Élévation de privilèges

Les trois entrées tournent sous `wpanel`. Une commande système est un `system.Cmd` (nom, programme absolu,
arguments, identité, entrée standard, délai obligatoire) exécuté par `system.Exec.Run`, qui :

1. refuse un programme hors de `RootPrograms` (root) ou `UserPrograms` (compte d'un site), ou une identité refusée ;
2. construit la ligne (`Exec.Argv`) :

   ```sh
   /usr/bin/sudo -n -- /usr/lib/w3panel/libexec/w3panel-root nginx test        # As = AsRoot
   /usr/bin/sudo -n -H -u exemplefr -- /usr/bin/install -d -m 750 /home/exemplefr/…  # As = compte du site
   ```

3. lance sans shell, dans `/`, avec l'environnement `PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `LC_ALL=C.UTF-8`, dans
   son propre groupe de processus ; à l'annulation, `SIGTERM` (relayé par sudo), puis `SIGKILL` 10 s après
   (`cmd.WaitDelay`) ;
4. garde au plus `MaxOutput` octets de sortie et juge le succès sur le code de retour (`OKCodes`).

Avec `system.dry_run = true`, rien n'est lancé : la commande est seulement journalisée (sans l'entrée standard).

`wpanelctl` suit une chaîne propre (`packaging/bin/`) :

```text
/usr/bin/wpanelctl ─ exec sudo -n ─▶ /usr/bin/wpanelctlWrapper (root)
   ─ runuser -u wpanel ─▶ /usr/lib/w3panel/wpanelctl (lien vers /usr/bin/w3panel)
   ─▶ app.RunCtl : appelant = SUDO_USER (root, wpanel ou compte de site) → commandes permises
```

Contrôles du côté root et règles du sudoers : [doc_systeme-root.md](../modules/doc_systeme-root.md) et
[doc_securite.md](../securite/doc_securite.md).

## Démarrage de `w3panel serve`

`cmd/w3panel/main.go` : `config.Load` (fichier `--config`, sinon `W3PANEL_CONFIG`, sinon
`/etc/w3panel/config.toml`, puis variables `W3PANEL_*`), contexte annulé par `SIGINT` ou `SIGTERM`, puis
`app.Serve`. Ordre dans `app.serve` (`internal/app/app.go`) ; toute erreur arrête le démarrage avant d'ouvrir le
port :

| # | Étape | Échec |
|---|---|---|
| 1 | `siteusers.EnablePasswordLimit` ; journal `slog` (`log.level`, `log.format`) | — |
| 2 | secret applicatif (`cfg.LoadSecret` : fichier refusé s'il est lisible par tous) et chiffreur (`secret.New`) | fatal |
| 3 | ouverture de `db.sq3` (`store.Open`) ; migrations en attente (`store.Pending`) | fatal : « migration(s) en attente (w3panel db migrate) » |
| 4 | contrôle du schéma (`store.Check`) | fatal : « schéma non conforme » |
| 5 | base de l'API (`OpenAPIStore`) | non fatal : page des clés d'API désactivée |
| 6 | réglages HTTP (`httpserver.Settings`) avec `lifecycle.New()` et `UndoTimeout` = 30 s | — |
| 7 | TLS (si `plain_http` vide) : `tlsconf.NewManager` (certificat et clé), certificat du domaine du panneau (`SetExtra`, non fatal), surveillance (`Watch`, toutes les `reload_interval_secs`) | fatal pour le certificat principal |
| 8 | gabarits : `view.New`, `engine.CheckAll()` (front non compilé ou gabarit invalide) | fatal |
| 9 | exécuteur (`NewRunner`) et services partagés (`services.Build`) | — |
| 10 | Login Protection (`loginprotection.Load`), sessions, comptes, `panel.Panel`, relais de l'API, `useServices` | non fatal (valeurs par défaut) |
| 11 | tâches de fond : alertes, suivi des mises à jour d'applications, sonde de disponibilité | — |
| 12 | Adminer (si `app.adminer_socket` non vide) | — |
| 13 | gestionnaire HTTP (`web.New`) ; port ouvert (`httpserver.Listen`) puis service (`httpserver.Serve`) | fatal si le port est pris |

Les migrations ne sont jamais appliquées par `serve` : `w3panel-setup` (postinst du paquet) arrête le panneau et
l'API, lance `w3panel db migrate` (`--create` à la première installation), `w3panel db encrypt-secrets` à une mise à jour,
puis redémarre les services et attend
`/healthz` (`packaging/w3panel-setup`). Voir [doc_installation.md](../installation/doc_installation.md).

## Démarrage des autres processus

| Processus | Démarrage (fonction) | Particularités |
|---|---|---|
| `w3panel-api serve` | `app.serveAPI` | vérifie `api.listen` (`cfg.CheckAPIListen`) ; `db.sq3` sans migration en attente ; base de l'API créée et migrée ; secret illisible : opérations sur les bases indisponibles (non fatal) ; `services.Build` ; port ouvert **avant** de toucher aux tâches ; `jobs.Manager.Start` passe les tâches restées `pending` ou `running` en `failed`/`INTERRUPTED` ; purge de l'audit et des tâches finies au démarrage puis toutes les 24 h |
| `w3paneld` | `cmd/w3paneld/main.go` | `metrics.CheckTables` ; mesures par site seulement si les tables existent (`metrics.SiteTablesPresent`) ; `Daemon.Run` jusqu'au signal ; `--once` : une mesure puis sortie |
| `wpanelctl` | `app.RunCtl` | configuration par défaut ; base migrée exigée (« base non migrée ») ; contexte annulé au premier `SIGINT`, `SIGTERM` ou `SIGHUP` (`ctlContext`) : l'opération se défait ; un second signal tue la commande |
| `w3panel-acmedns` | `cmd/w3panel-acmedns/main.go` | lit l'état (`/var/lib/w3panel-acmedns/state.json`) ; écoute DNS relancée à chaque changement de configuration ; socket de l'API recréé en 0660 ; arrêt : `Shutdown` en 5 s |
| `w3panel clamav-relay`, `w3panel app-port-relay` | `cmd/w3panel/main.go` | sans configuration du panneau ; `app-port-relay` exige le socket transmis par systemd (`LISTEN_FDS=1`, descripteur 3) |

## Arrêt gracieux

Le panneau (`httpserver.Serve` avec `Settings.Tasks`) suit `drain` (`internal/httpserver/server.go`) et
`lifecycle.Tasks.Drain` (`internal/lifecycle/lifecycle.go`) :

```mermaid
sequenceDiagram
    participant S as systemd
    participant M as main (signal)
    participant H as httpserver
    participant T as lifecycle.Tasks
    participant O as opération en cours
    S->>M: SIGTERM (KillMode=mixed : processus principal)
    M->>H: contexte annulé
    H->>H: Shutdown : plus de nouvelles connexions
    H->>T: Drain(reste de shutdown_timeout, 30 s)
    alt tout fini dans le délai de grâce
        T-->>H: fini
    else délai de grâce (20 s) écoulé
        T->>O: contexte commun annulé
        O->>O: SIGTERM à la commande (sudo), pile d'annulation (system.UndoContext)
        T-->>H: fini ou non après 30 s
    end
    H->>H: Close (WebSocket fermés)
    H-->>S: sortie 0, ou erreur « opérations non terminées »
    Note over S: TimeoutStopSec=70 puis SIGKILL
```

| Service | Délais | Unité |
|---|---|---|
| `w3panel` | `server.shutdown_timeout_secs` (20 s) pour finir, puis annulation et 30 s de retours arrière (`panelUndoTimeout`) | `TimeoutStopSec=70`, `KillMode=mixed` |
| `w3panel-api` | 20 s pour les requêtes (`Shutdown`), puis `jobs.Manager.Shutdown(20 s)` : tâches annulées (`ErrShutdown`) et retours arrière jusqu'à `system.UndoTimeout` (5 min) | `TimeoutStopSec=360` |
| `w3panel-acmedns` | `http.Server.Shutdown` en 5 s | défaut |

Les requêtes ne sont **pas** annulées au signal : leur contexte de base (`Tasks.Context()`) ne l'est qu'à la fin du
délai de grâce, pour ne pas couper une commande système en cours. Un retour arrière s'exécute sur
`system.UndoContext` (non annulé, borné à 5 min). Si des opérations restent en cours après l'annulation, le journal
le signale et `wpanelctl tasks:check` relève les restes (`internal/leftovers`). Les tâches de fond qui ne sont pas
suivies (alertes, sonde, surveillance du certificat) utilisent le contexte du signal et s'arrêtent aussitôt.

## Tâches de fond et tâches planifiées

Goroutines lancées par `app.serve` (contexte du signal) :

| Tâche | Fréquence | Code |
|---|---|---|
| rechargement du certificat du panneau | `server.tls.reload_interval_secs` (60 s) | `tlsconf.Manager.Watch` |
| envoi des alertes | réveil par `notify.Add`, sinon 30 s | `alerts.Service.Run` |
| fin des mises à jour d'applications | continue | `panel.Panel.WatchAppOperations` |
| sonde de disponibilité | 1 min (`uptime.Interval`), notification après 5 échecs | `uptime.Checker.Run` |
| sauvegarde distante lancée par bouton, restauration | à la demande, **suivie** par `lifecycle` | `RemoteBackup.Spawn = Tasks.Go` |
| certificat après un changement de domaines associés | à la demande, 15 min au plus | `Services.AliasCerts` |

L'API a ses propres tâches (`api/jobs`) : 202 puis exécution dans `w3panel-api` ([doc_api-rest.md](../api/doc_api-rest.md)).

Tâches planifiées : `/etc/cron.d/w3panel` (`packaging/cron/w3panel`), toutes sous le compte `wpanel`, sorties
vers `systemd-cat -t w3panel-cron`. Exemples exacts :

```text
*/5 * * * * wpanel /usr/bin/wpanelctl monitor:check 2>&1 | /usr/bin/systemd-cat -t w3panel-cron
*/5 * * * * wpanel /usr/bin/wpanelctl logs:watch 2>&1 | /usr/bin/systemd-cat -t w3panel-cron
15 4 * * * wpanel /usr/bin/w3panel --config /etc/w3panel/config.toml db backup --dir /opt/w3panel/backups --keep 3 2>&1 | /usr/bin/systemd-cat -t w3panel-cron
15 5 * * * wpanel /usr/bin/wpanelctl lets-encrypt:renew:certificates --delay=true 2>&1 | /usr/bin/systemd-cat -t w3panel-cron
```

La sauvegarde distante a son propre fichier, `/etc/cron.d/wpanel-rclone`, écrit selon ses réglages
(`remotebackup.CronFile`). Les tâches cron des sites sont dans `/etc/cron.d/<compte>` (`internal/cronjobs`). Liste
commentée des tâches : [doc_exploitation.md](../exploitation/doc_exploitation.md), §5.1.

## Unités transitoires (`systemd-run`)

Les opérations longues ou confinées tournent dans des unités transitoires, lancées en root, qui survivent à un
redémarrage du panneau :

| Unité | Lancée par | Rôle | État et journal |
|---|---|---|---|
| `w3panel-php` | `libexec/w3panel-php` | installation, retrait d'une version de PHP, extensions | `/var/lib/w3panel/php-versions` |
| `w3panel-postgresql` | `libexec/w3panel-postgresql` | installation de PostgreSQL ou de ses outils | `/var/lib/w3panel/postgresql` |
| `w3panel-clamav` | `libexec/w3panel-clamav` | installation et retrait de ClamAV | état du script (`status`, `info`) |
| `w3panel-apps` | `w3panel-root apps start` (`rootop.AppsUnit`) | mise à jour d'une application (Paramètres > Applications) | `/var/lib/w3panel/apps/` |
| unité anonyme `--wait --pipe --collect` | `w3panel-root shell run` (`siteshell.Spec.Argv`) | actions personnalisées et commandes Git d'un site, sous l'UID du site, dans sa tranche `user-<uid>.slice`, `ProtectSystem=strict`, `NoNewPrivileges` | sortie rendue à l'appelant |
| `w3panel-console-<compte>-<session>` | `w3panel-root module console open` (`systemd-run --pty`) | terminal Bash du compte du site | arrêtée par `module console stop` |

Le module Git lance aussi ses commandes `git` par `systemd-run` sous le compte du site (`modules/git/gitexec`). Ces deux lancements passent `--expand-environment=no` : systemd ne développe pas les arguments. Détail
du confinement : [doc_modules-optionnels.md](../modules/doc_modules-optionnels.md) et
[doc_systeme-root.md](../modules/doc_systeme-root.md).

## Requête type : création d'un site PHP

Le chemin dans le code, étape par étape. Détail des opérations : [doc_sites.md](../modules/doc_sites.md), §2.2 et §2.3.

| # | Étape | Code |
|---|---|---|
| 1 | `POST /site/new/php` traverse les intercepteurs (section précédente) | `panel.registerNewSitePages` (`internal/panel/newsite.go`) |
| 2 | rôle Client refusé ; formulaire lié, CSRF contrôlé ; domaine et compte en minuscules | `Panel.newSite`, `canCreateSites` |
| 3 | demande construite (`sitecreate.Request` : type, domaine, compte, modèle, version de PHP, connexion SSH/SFTP) | `Panel.newSite` |
| 4 | validation : domaine, compte (6 à 12 caractères, noms réservés, compte existant), modèle, version | `sitecreate.Creator.Validate` |
| 5 | délai d'écriture porté à 15 min | `extendForLongOperation` |
| 6 | verrou exclusif `site-create.lock` à côté de la base, contrôles refaits sous le verrou | `Creator.Create`, `system.LockFile` |
| 7 | compte du site, limites de la tranche, dossier des journaux nginx | `w3panel-root account add-site`, `file mkdir` |
| 8 | racine web et `index.php` sous le compte du site | `sudo -u <compte> install …` |
| 9 | logrotate, certificat auto-signé | `w3panel-root file write` |
| 10 | pool PHP-FPM puis service du site | `siteops.Ops.CreatePool` : `file write` du pool, puis `runPool` : `unit write`, `service enable-now`, `service reload`, `service limits` |
| 11 | vhost, `nginx -t`, rechargement (sous le verrou `nginx.lock`) | `w3panel-root file write`, `nginx test`, `service reload nginx.service` |
| 12 | droits 640/750 et ACL de nginx, posés par le compte du site | `Creator.resetPermissions`, `Creator.webAccess` (`internal/webaccess`) |
| 13 | connexion SSH/SFTP du compte | `siteusers` → `w3panel-root account site-login`… |
| 14 | enregistrement en une transaction | `Creator.persist` |
| 15 | au mieux : comptes FTPS, pare-feu applicatif, limite de connexion WordPress | `w3panel-root proftpd users`, `applyDefaultWAF`, `applyDefaultLoginLimit` |
| 16 | redirection 302, message, événement d'audit | `Panel.createSite` |

Chaque étape de 7 à 13 empile son annulation (`undoStack.push`) avant ou juste après son effet ; un échec, une
annulation du contexte (arrêt du service, Ctrl-C de `wpanelctl`) ou une erreur d'enregistrement déroule la pile en
ordre inverse sur `system.UndoContext`, et rien n'est écrit en base. L'API (`POST /api/v1/sites`,
`internal/api/routes/sites.go`) et `wpanelctl site:add:php` (`internal/cli/site.go`) appellent le même
`sitecreate.Creator` construit par `services.Build`.

Exemple d'appel root produit à l'étape 10 :

```sh
/usr/bin/sudo -n -- /usr/lib/w3panel/libexec/w3panel-root unit write w3panel-php-fpm@8.3-exemplefr.service
/usr/bin/sudo -n -- /usr/lib/w3panel/libexec/w3panel-root service enable-now w3panel-php-fpm@8.3-exemplefr.service
```
