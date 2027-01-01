# Vue d'ensemble de W3Panel

[English](../../en/architecture/overview.md) · **Français**

Sommaire : [Objectifs](#objectifs) · [Fonctionnalités](#fonctionnalités-principales) ·
[Architecture en une page](#architecture-en-une-page) · [Technologies](#technologies) ·
[Prérequis](#prérequis) · [Environnement d'exécution](#environnement-dexécution) · [Pour aller plus loin](#pour-aller-plus-loin)

État décrit : version 0.63.0 (`packaging/VERSION`), 1er janv. 2027.

## Objectifs

W3Panel est un panneau d'hébergement web pour un serveur Linux seul. Il crée et administre des sites, leurs bases,
leurs certificats, leurs sauvegardes et leur sécurité, depuis trois entrées qui partagent le même code métier :

- le **panneau** web, servi en HTTPS par le programme `w3panel` lui-même, sans nginx devant (port 8443) ;
- l'**API REST** `w3panel-api` (port 8444, relayée aussi par le panneau sous `/api/v1/`) ;
- la **CLI** `wpanelctl`, qui est le même binaire `w3panel` appelé sous un autre nom.

Principes visibles dans le code :

| Principe | Où il se lit |
|---|---|
| Aucun service du panneau ne tourne en root ; tout passe par des programmes root fixes appelés par `sudo` | `packaging/systemd/w3panel.service` (`User=wpanel`), `packaging/sudoers/w3panel`, `internal/system` |
| Le côté root refait ses contrôles, il ne croit pas le panneau | `cmd/w3panel-root`, `internal/rootop` |
| Un compte Linux par site ; nginx lit les sites par ACL POSIX | `internal/sitecreate`, `internal/webaccess` |
| Un seul assemblage des cas d'usage pour le panneau, l'API et la CLI | `services.Build` (`internal/services/services.go`), test `TestPanelUsesServicesBuild` |
| Une opération interrompue se défait (pile d'annulation) | `sitecreate.Creator.Create` (`undoStack`), `system.UndoContext`, `internal/lifecycle` |
| Base absente ou non conforme : refus de démarrer, jamais d'initialisation silencieuse | `app.Serve` (`store.Pending`, `store.Check`) |
| Fonctions facultatives en modules, sans dépendance du cœur vers eux | `internal/module`, test `TestImportBoundaries` |

Tout s'appelle W3Panel depuis la 0.40.0 (G-430) : module Go, paquet, binaires, unités systemd `w3panel*`,
chemins `/opt/w3panel`, `/etc/w3panel`, compte `wpanel`.

## Fonctionnalités principales

| Domaine | Fonctions | Paquets principaux | Document |
|---|---|---|---|
| Sites | types PHP, statique, Node.js, Python, proxy inverse (`site.TypePHP`, `TypeStatic`, `TypeNodejs`, `TypePython`, `TypeReverseProxy`) ; WordPress installé par WP-CLI (`sitecreate.Creator.CreateWordPress`) ; 12 modèles de vhost (`resources/vhost-templates/` : WordPress, Laravel, Symfony, Drupal, Joomla, CodeIgniter 4, Jelix, générique, statique, Node.js, Python, proxy inverse) ; plusieurs domaines par site ; suspension ; actions personnalisées | `sitecreate`, `siteops`, `sitedomain`, `vhost`, `vhosttpl`, `siteaction` | [doc_sites.md](../modules/doc_sites.md) |
| PHP et applications | un PHP-FPM par site et par version (unité `w3panel-php-fpm@<version>-<clé>`), versions 5.6 à 8.5 et extensions installables, Node.js par nvm, Composer, Redis propre au site, cache de pages FastCGI de nginx | `phpfpm`, `phpversions`, `siteredis`, `pagecache`, `appproxy` | [doc_sites.md](../modules/doc_sites.md) |
| Accès aux fichiers | compte du site en SSH/SFTP, comptes FTPS virtuels (ProFTPD), gestionnaire de fichiers, tâches cron, journaux | `siteusers`, `filemanager`, `cronjobs`, `sitelogs` | [doc_sites.md](../modules/doc_sites.md) |
| Bases de données | MariaDB 11.8, PostgreSQL 18 (facultatif), bases SQLite3 liées à un site, Adminer servi par le panneau en FastCGI | `databases`, `mysqladmin`, `pgadmin`, `sitesqlite`, `adminer`, `fastcgi` | [doc_bases-sql.md](../modules/doc_bases-sql.md) |
| Certificats | import, Let's Encrypt HTTP-01, DNS-01 manuel, DNS-01 automatique par le serveur ACME-DNS intégré ; domaine du panneau | `certs`, `acmedns`, `customdomain`, `tlsconf` | [doc_certificats.md](../modules/doc_certificats.md) |
| Sauvegardes | copies locales des bases, sauvegarde distante par rclone (chiffrement `age` facultatif), restauration, instantanés Hetzner, Vultr, DigitalOcean, AWS, GCE et ZFS, reconstruction d'un serveur (`w3panel-rebuild`) | `backup`, `remotebackup`, `restorefiles`, `cloud`, `hostrebuild` | [doc_sauvegardes.md](../modules/doc_sauvegardes.md) |
| Sécurité | pare-feu applicatif ModSecurity + OWASP CRS par site, pare-feu UFW, Login Protection (panneau, sshd, ProFTPD), antivirus ClamAV, basic auth, « Cloudflare seulement », MFA TOTP | `waf`, `firewall`, `loginprotection`, `antivirus`, `clamrelay`, `sitesecurity`, `auth` | [doc_securite-sites.md](../modules/doc_securite-sites.md), [doc_securite.md](../securite/doc_securite.md) |
| Supervision | mesures du serveur et des sites (`w3paneld`), sonde de disponibilité, quotas de disque, seuils, alertes e-mail et webhook | `metrics`, `sitemetrics`, `uptime`, `diskquota`, `monitor`, `notify`, `alerts` | [doc_supervision.md](../modules/doc_supervision.md) |
| Journaux | page Logs (administrateurs) et vue « Errors » de l'onglet Logs d'un site : journaux du serveur, des services et du panneau dans un seul tableau, lus à la demande par `w3panel-logread` ; temps réel (SSE), export, notifications des événements graves | `logevents`, `logread`, `logview`, `logwatch` | [doc_journaux.md](../modules/doc_journaux.md) |
| Comptes du panneau | rôles Administrateur, Gestionnaire de sites, Client ; sessions serveur ; thème par compte ; 33 langues (XLIFF) | `account`, `session`, `auth`, `uiskin`, `i18n` | [doc_noyau-panneau.md](../modules/doc_noyau-panneau.md) |
| Automatisation | API REST (`/api/v1` : `/sites`, `/users`, `/databases`, `/jobs`, `/host`), clés hachées, tâches asynchrones ; CLI `wpanelctl` | `api`, `api/apikey`, `api/jobs`, `api/routes`, `cli` | [doc_api-rest.md](../api/doc_api-rest.md), [doc_cli.md](../api/doc_cli.md) |
| Modules | Git (onglet Git d'un site), Console (terminal du compte du site), MCP (outils pour un assistant IA, point d'entrée `/mcp`), Staging (copie isolée d'un site), Advanced Proxy (API et commandes du routage, de la répartition et du cache d'un proxy inverse) ; activés et permis site par site. Modules externes officiels, signés, installés à part ([doc_modules-externes.md](../modules/doc_modules-externes.md)) | `module`, `modules/git`, `modules/console`, `modules/mcp`, `modules/staging`, `modules/advproxy`, `siteproxy`, `extmodule` | [doc_modules-optionnels.md](../modules/doc_modules-optionnels.md) |

## Architecture en une page

```mermaid
flowchart LR
    subgraph Clients
        B[Navigateur]
        C[Client de l'API]
        A[Assistant IA MCP]
        S[Administrateur en SSH]
    end
    subgraph wpanel["Compte wpanel (jamais root)"]
        P["w3panel serve<br/>:8443 HTTPS"]
        API["w3panel-api serve<br/>:8444 HTTPS"]
        D["w3paneld<br/>sans réseau"]
        CLI["wpanelctl<br/>(binaire w3panel)"]
    end
    subgraph Données
        DB[("db.sq3<br/>base du panneau")]
        ADB[("w3panel-api.sq3<br/>base de l'API")]
    end
    subgraph Root["Root, par sudo"]
        R[w3panel-root]
        X["libexec/w3panel-*<br/>scripts root"]
        CT[w3panel-chown-tree]
    end
    subgraph Services["Services des sites"]
        N[nginx :80 :443]
        F["PHP-FPM par site"]
        M[(MariaDB / PostgreSQL)]
        FTP[ProFTPD :21]
        RE["Redis par site"]
    end
    B --> P
    C --> P
    C -.-> API
    A --> P
    S --> CLI
    P -- "relais /api/v1/" --> API
    P --> DB
    API --> DB
    API --> ADB
    CLI --> DB
    D --> DB
    P -- "sudo -n" --> R
    API -- "sudo -n" --> R
    CLI -- "sudo -n" --> R
    P -- "sudo -n" --> X
    R --> N
    R --> F
    R --> FTP
    N --> F
    F --> M
    F --> RE
```

Points clés (détail des flux dans [doc_flux.md](doc_flux.md)) :

- `w3panel serve` sert seul le panneau : routeur `internal/web`, pages `internal/panel`, gabarits `internal/view`.
  Il relaie aussi `/api/v1/` vers `w3panel-api`, `/adminer/` vers le PHP-FPM d'Adminer, et les points d'entrée
  publics des modules (`/mcp`).
- `w3panel-api` est un service séparé, **installé mais désactivé** par défaut (`packaging/w3panel-setup`). Le
  panneau ne dépend pas de lui.
- `w3paneld` écrit chaque minute les mesures dans `db.sq3`, sans accès réseau (`PrivateNetwork=yes`).
- Toute action système passe par `internal/system` (programme absolu, arguments sans shell, délai, sortie bornée).
  En root, seuls les programmes de `/usr/lib/w3panel/libexec/` sont permis par le sudoers ; sous le compte d'un
  site, une liste fermée de programmes (`system.UserPrograms`).
- Une base SQLite partagée (`db.sq3`) entre le panneau, l'API, la CLI et `w3paneld` ; une base propre à l'API
  (`w3panel-api.sq3`). Détail : [doc_modele-donnees.md](../donnees/doc_modele-donnees.md).

## Technologies

### Go

- Module `w3panel`, `go 1.26.0`, `toolchain go1.26.12` (`go.mod`).
- Binaires statiques : `CGO_ENABLED=0 go build -trimpath` (`packaging/build-deb.sh`). SQLite est le portage Go pur
  `modernc.org/sqlite`, sans cgo.
- Bibliothèque standard pour le serveur HTTP et TLS (`net/http`, routeur `http.ServeMux` avec motifs « méthode
  chemin », HTTP/2 par `ServeTLS`), le journal (`log/slog`) et le relais inverse (`net/http/httputil`). Aucun
  framework web.
- Taille : environ 127 900 lignes de Go hors tests et 101 700 lignes de tests (`cmd/`, `internal/`, `resources/`,
  `packaging/`), 111 paquets sous `internal/`.

Dépendances directes (`go.mod`) et paquets qui les importent :

| Module | Version | Rôle | Importé par |
|---|---|---|---|
| `github.com/BurntSushi/toml` | v1.6.0 | lecture de `config.toml` | `internal/config` |
| `modernc.org/sqlite` | v1.61.0 | pilote SQLite sans cgo | `internal/store` |
| `github.com/nikolalohinski/gonja/v2` | v2.9.1 | moteur de gabarits (syntaxe Jinja/Twig) | `internal/view` |
| `github.com/go-sql-driver/mysql` | v1.10.1 | administration MariaDB | `internal/mysqladmin`, `internal/panel` |
| `github.com/jackc/pgx/v5` | v5.12.0 | administration PostgreSQL | `internal/pgadmin`, `internal/panel` |
| `golang.org/x/crypto` | v0.60.0 | `bcrypt`, `argon2` (mots de passe), `acme` (Let's Encrypt), `ssh` et `ssh/knownhosts` (clés des sites, clés d'hôte épinglées) | `auth`, `certs`, `siteusers`, `rootop`, `remotebackup`, `acmedns`, `hostadmin`, `api/routes`, `modules/git/*` |
| `golang.org/x/net` | v0.64.0 | `dns/dnsmessage` (serveur ACME-DNS), `websocket` (terminal de la console) | `internal/acmedns`, `internal/modules/console` |
| `golang.org/x/sys` | v0.50.0 | appels `unix` (`openat2`, descripteurs) | `chowntree`, `rootop`, `modules/console`, `modules/git`, `modules/git/gitexec` |
| `go.yaml.in/yaml/v3` | v3.0.6 | catalogue des dépôts APT (`internal/repos/catalog.yaml`, intégré) | `internal/repos` |

### Front

Sources dans `web/`, compilées par Vite **avant** Go puis intégrées au binaire par `go:embed`
(`internal/frontend`). Versions figées dans `web/package.json` :

| Outil | Version | Rôle |
|---|---|---|
| Vite | 8.3.5 | compilation ; plugin maison `web/plugins/w3panel-templates.js` (gabarits, empreintes) |
| Tailwind CSS (`@tailwindcss/vite`) | 4.3.3 | styles (`web/src/app.css`) |
| Flowbite | 4.0.2 | composants d'interface |
| Alpine.js, version CSP (`@alpinejs/csp`) | 3.17.5 | comportements sans `eval`, compatible avec la CSP stricte |
| Chart.js | 4.6.1 | graphiques |
| xterm.js (`@xterm/xterm`, `@xterm/addon-fit`) | 6.0.0, 0.11.0 | terminal du module Console |
| Ace (`ace-builds`) | 1.45.0 | éditeur (vhost, fichiers) |
| `psl` | 1.15.0 | découpage des domaines dans le navigateur |
| Inter (`@fontsource-variable/inter`) | 5.3.0 | police servie par le panneau |

Node.js `^20.19.0 || >=22.12.0` est nécessaire pour compiler, jamais sur le serveur. Les gabarits sont rendus côté
serveur par gonja (`web/templates/`, mises en page `Layout/`, composants `UI/`). Détail :
[doc_front.md](../modules/doc_front.md) et [doc_developpement.md](../developpement/doc_developpement.md).

### Services du système

| Service | Origine | Usage |
|---|---|---|
| systemd | distribution | unités du panneau et des sites, unités transitoires `systemd-run` |
| sudo | distribution | seule voie d'élévation (`/etc/sudoers.d/w3panel`) |
| nginx 1.26.3 (Debian 13) / 1.28.3 (Ubuntu 26.04) | distribution | sert les sites (compte `www-data`), jamais le panneau |
| `libnginx-mod-http-modsecurity` + règles OWASP CRS 4.30.0 | distribution + paquet W3Panel (`packaging/waf/`) | pare-feu applicatif |
| `libnginx-mod-http-cache-purge` | distribution | purge du cache de pages |
| PHP-FPM 5.6 à 8.5 | dépôt Sury | un service par site |
| MariaDB 11.8 | dépôt MariaDB | bases des sites |
| PostgreSQL 18 | dépôt PGDG, avec `--with-postgresql` | bases des sites (facultatif) |
| Redis | dépôt Redis | une instance par site qui l'active |
| ProFTPD (`proftpd-core`, `proftpd-mod-crypto`) | distribution | FTPS des sites |
| ClamAV | installé à la demande (`libexec/w3panel-clamav`) | antivirus, désactivé par défaut |
| cron, logrotate | distribution | tâches planifiées (`/etc/cron.d/w3panel`), rotation des journaux |
| `acl`, `quota` | distribution | accès de nginx par ACL, quotas de disque |
| rclone, age, ufw, curl, composer… | distribution | sauvegarde distante, chiffrement, pare-feu, outils |

Le catalogue des dépôts tiers (adresses, suites, empreintes des clés) est `internal/repos/catalog.yaml` ; les sources
sont écrites au format deb822 avec `Signed-By` (`w3panel repos setup`).

## Prérequis

### Système

Systèmes pris en charge (section `platforms` de `internal/repos/catalog.yaml`, contrôle de `/etc/os-release` par
`repos.ParseOSRelease`) :

| Système | Nom de code | Architectures |
|---|---|---|
| Debian 13 | trixie | amd64, arm64 |
| Ubuntu 26.04 | resolute | amd64, arm64 |

Tout autre système est refusé par `w3panel-install` avant toute modification. Une machine **neuve** est attendue.

### Contrôles de `packaging/w3panel-install`

| Contrôle | Valeur |
|---|---|
| Compte | root (`EUID` 0) |
| Architecture du paquet | celle de `dpkg --print-architecture` |
| Ports libres | 21, 80, 443, 3306, 8443 (sauf reprise d'une installation interrompue) |
| Disque libre sur `/` | 6 000 000 Kio au moins (`MIN_DISK_KB`) |
| Nom de la machine | résolu par `getent hosts` (avertissement seulement) |

**Non vérifié** : aucun minimum de mémoire ni de processeurs n'est contrôlé par le code ; la documentation ne fixe
pas de recommandation matérielle chiffrée. Les limites de mémoire du panneau sont relatives à la machine
(`MemoryHigh=50%`, `MemoryMax=75%` dans `w3panel.service`).

Dépendances déclarées par le paquet (`packaging/debian/control`) : `Depends` sudo, util-linux, ca-certificates, curl,
coreutils, findutils, gzip, tar, libarchive-tools, nginx, cron, logrotate, procps, passwd, acl, quota ; `Recommends`
php-fpm, php-mysql, client MariaDB, rclone, age, ufw, proftpd-core, modules ModSecurity et de purge de nginx, git,
openssh-client. Installation pas à pas : [doc_installation.md](../installation/doc_installation.md).

### Poste de développement

Go 1.26 (la directive `toolchain` télécharge 1.26.12 si besoin), Node.js `^20.19` ou `>=22.12`, `make`. Aucun test
n'exige root, nginx, PHP-FPM ni MariaDB. Voir [doc_developpement.md](../developpement/doc_developpement.md).

## Environnement d'exécution

### Processus permanents

| Unité | Programme | Compte | Écoute |
|---|---|---|---|
| `w3panel.service` | `/usr/bin/w3panel --config /etc/w3panel/config.toml serve` | `wpanel` | TCP 8443 |
| `w3panel-api.service` (désactivée par défaut) | `/usr/bin/w3panel-api … serve` | `wpanel` | TCP 8444 |
| `w3paneld.service` | `/usr/bin/w3paneld` | `wpanel` | aucune (`PrivateNetwork=yes`, `IPAddressDeny=any`) |
| `w3panel-adminer.service` | PHP-FPM d'Adminer | `w3panel-adminer` | `/run/w3panel-adminer/php-fpm.sock` |
| `w3panel-acmedns.service` (non activée par défaut) | `/usr/lib/w3panel/libexec/w3panel-acmedns` | `w3panel-acmedns` | UDP/TCP 53, `/run/w3panel-acmedns/api.sock` |
| `w3panel-clamd.service`, `w3panel-clamav-relay.service` (antivirus activé) | `clamd`, `w3panel clamav-relay` | `clamav` | `/run/w3panel-clamd/clamd.sock`, `/run/w3panel-clamav/clamd.sock` |

Unités propres à chaque site (écrites dans `/etc/systemd/system` par `w3panel-root unit write`) :
`w3panel-php-fpm@<version>-<clé>`, `w3panel-redis@<compte>`, `w3panel-app@<compte>.socket` / `.service`,
`w3panel-app-port@<compte>.socket` / `.service`, `w3panel-adminer-sqlite@<compte>`. Unités, comptes et
groupes : [doc_installation.md](../installation/doc_installation.md#services-systemd).

### Fichiers principaux

| Chemin | Contenu |
|---|---|
| `/etc/w3panel/config.toml` | configuration ([doc_configuration.md](../configuration/doc_configuration.md)) |
| `/etc/w3panel/app_secret` | secret applicatif (0640, root:wpanel) |
| `/opt/w3panel/htdocs/app/data/db.sq3` | base du panneau (50 migrations dans `internal/store/sql/`) |
| `/opt/w3panel/htdocs/app/data/w3panel-api.sq3` | base de l'API |
| `/opt/w3panel/services/nginx/ssl-certificates/` | certificat du panneau et du domaine du panneau |
| `/usr/lib/w3panel/libexec/` | programmes root permis par le sudoers |
| `/usr/share/w3panel/` | ressources (`resources/`), règles WAF, Adminer, configuration système |
| `/home/<compte>/` | site : `htdocs/`, `logs/`, `tmp/` |
| `/etc/cron.d/w3panel` | tâches planifiées, sous `wpanel` |

Fichiers du paquet : [doc_installation.md](../installation/doc_installation.md#fichiers-installés). Fichiers d'un site :
[doc_sites.md](../modules/doc_sites.md), §1.2.

## Pour aller plus loin

- [doc_composants.md](doc_composants.md) : répertoires, binaires, paquets et leurs dépendances.
- [doc_flux.md](doc_flux.md) : flux de communication et cycle de vie des processus.
- decisions.md : raisons des choix (G-xxx) ; [doc_limites-et-constats.md](../developpement/doc_limites-et-constats.md) : limites connues (L…).
