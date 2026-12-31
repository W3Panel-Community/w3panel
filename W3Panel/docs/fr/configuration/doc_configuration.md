# Configuration de W3Panel

[English](../../en/configuration/configuration.md) · **Français**

Ce document recense tous les réglages de W3Panel tels que le code les lit : le fichier `config.toml`, les variables
d'environnement, les fichiers de contrôle et les réglages enregistrés dans la table `config` de la base du panneau.
L'emplacement et les droits des fichiers sont décrits dans `../installation/doc_installation.md` ; le schéma de la base
dans `../donnees/doc_modele-donnees.md`.

Sommaire :

1. [Sources et priorité](#sources-et-priorité)
2. [Fichier config.toml](#fichier-configtoml)
3. [Variables d'environnement](#variables-denvironnement)
4. [Fichiers de contrôle et marqueurs](#fichiers-de-contrôle-et-marqueurs)
5. [Réglages enregistrés en base (table config)](#réglages-enregistrés-en-base-table-config)
6. [Réglages tenus ailleurs](#réglages-tenus-ailleurs)

## Sources et priorité

`config.Load` (`internal/config/config.go`) construit la configuration dans cet ordre, chaque source remplaçant la
précédente :

1. valeurs par défaut (`config.Default`) ;
2. fichier TOML : chemin passé par `--config`, sinon variable `W3PANEL_CONFIG`, sinon `/etc/w3panel/config.toml`
   (`config.DefaultPath`). Un fichier désigné explicitement (option ou variable) doit exister ; le fichier par défaut
   peut manquer ;
3. variables d'environnement `W3PANEL_*` (liste fermée, voir plus bas) ;
4. `Validate` : toutes les erreurs sont réunies et le programme refuse de démarrer.

Le décodage est strict : une clé inconnue fait échouer le chargement (`clé(s) inconnue(s) : …`).

Programmes qui lisent `config.toml` : `w3panel` (panneau et sous-commandes), `w3paneld`, `w3panel-api` et la
CLI `wpanelctl` (`internal/app/ctl.go`, `config.Load("", …)` : variable `W3PANEL_CONFIG` ou chemin par défaut). Les
scripts shell en lisent quelques valeurs sans passer par Go : le script d'amorçage (`[server] listen`,
`[database] path`, `[api] database_path`) et `w3panel-setup` (`[server] listen`). `w3panel-root`,
`w3panel-acmedns`, `w3panel-chown-tree` et `w3panel-restore-files` ne le lisent pas.

Une modification du fichier n'est prise en compte qu'au redémarrage des services, sauf le certificat (rechargé à chaud) :

```sh
sudo -u wpanel w3panel --config /etc/w3panel/config.toml config check
systemctl restart w3panel w3paneld
systemctl restart w3panel-api        # si l'API est activée
```

`config.toml` est un fichier de configuration du paquet (`packaging/debian/conffiles`) : modifié sur le serveur, il est
gardé à la mise à jour, et les nouvelles clés gardent leur valeur par défaut tant qu'elles n'y sont pas écrites.

## Fichier config.toml

Fichier livré : `packaging/config.toml` (0640 `root:wpanel` après `w3panel-setup`). Toutes les clés sont
facultatives. « Obligatoire » ci-dessous signifie que `Validate` refuse une valeur vide.

### [server]

| Clé | Type | Défaut | Valeurs, validation | Effet |
|---|---|---|---|---|
| `listen` | chaîne | `":8443"` | `hôte:port` ou `:port`, port 1 à 65535 ; obligatoire | adresse d'écoute du panneau (`httpserver`). Son port est aussi celui de `/healthz` pour `w3panel-setup` et le script de mise à jour, et celui des liens de création de l'administrateur |
| `plain_http` | chaîne | `""` | `""` (HTTPS natif), `"dev"`, `"proxy"` | `dev` : HTTP clair, écoute limitée à la boucle locale (`127.0.0.1`, `::1`, `localhost`), et `api.listen` aussi (`CheckAPIListen`) ; `proxy` : HTTP clair derrière un proxy inverse, exige `trusted_proxies`. Hors `""`, aucun certificat n'est chargé et le domaine du panneau est désactivé |
| `trusted_proxies` | liste de chaînes | vide | adresses IP ou réseaux CIDR ; refusée hors du mode `proxy` | proxys dont `X-Forwarded-For` est cru (adresse du visiteur) |
| `read_header_timeout_secs` | entier | `10` | ≥ 1 | délai de lecture des en-têtes |
| `request_timeout_secs` | entier | `90` | ≥ 1 | durée maximale d'une requête |
| `idle_timeout_secs` | entier | `120` | ≥ 1 | inactivité d'une connexion gardée ouverte |
| `shutdown_timeout_secs` | entier | `20` | ≥ 1 | délai d'arrêt gracieux ; les tâches de fond sont ensuite annulées puis attendues (`TimeoutStopSec=70` dans `w3panel.service`) |
| `max_header_bytes` | entier | `65536` | ≥ 4096 | taille maximale des en-têtes |

### [server.tls]

Ignorée hors du mode HTTPS (`plain_http = ""`).

| Clé | Type | Défaut | Validation | Effet |
|---|---|---|---|---|
| `cert_file` | chemin | `/opt/w3panel/services/nginx/ssl-certificates/cert.crt` | absolu ; obligatoire en HTTPS | certificat du panneau, auto-signé à l'installation ; aussi présenté par l'API |
| `key_file` | chemin | `/opt/w3panel/services/nginx/ssl-certificates/private.key` | absolu ; obligatoire en HTTPS | clé privée correspondante (`tls check` avertit si ses droits sont trop larges) |
| `reload_interval_secs` | entier | `60` | ≥ 1 | intervalle de contrôle des fichiers pour recharger un certificat renouvelé (`tlsconf.Manager.Watch`) |
| `custom_domain_cert_file` | chemin | `/opt/w3panel/services/nginx/ssl-certificates/custom-domain.crt` | absolu ; va avec `custom_domain_key_file` | certificat du domaine du panneau, présenté selon le nom demandé (SNI) ; écrit par le panneau (`internal/customdomain`) ; vide : réglage du domaine du panneau désactivé |
| `custom_domain_key_file` | chemin | `/opt/w3panel/services/nginx/ssl-certificates/custom-domain.key` | absolu ; va avec `custom_domain_cert_file` | clé correspondante |

### [database]

| Clé | Type | Défaut | Validation | Effet |
|---|---|---|---|---|
| `path` | chemin | `/opt/w3panel/htdocs/app/data/db.sq3` | absolu ; obligatoire | base SQLite du panneau, ouverte par le panneau, `w3paneld`, l'API (lecture et écriture), la CLI. Le dossier de ce fichier porte aussi le verrou de création des sites et `remote-backup.lock` |
| `busy_timeout_ms` | entier | `5000` | ≥ 0 | attente d'un verrou SQLite (`PRAGMA busy_timeout`), pour la base du panneau et celle de l'API |

### [log]

| Clé | Type | Défaut | Valeurs | Effet |
|---|---|---|---|---|
| `level` | chaîne | `"info"` | `debug`, `info`, `warn`, `error` | niveau du journal (`log/slog`) |
| `format` | chaîne | `"text"` | `text`, `json` | format ; le journal va sur la sortie d'erreur, reprise par journald |

### [app]

| Clé | Type | Défaut | Validation | Effet |
|---|---|---|---|---|
| `secret_file` | chemin | `/etc/w3panel/app_secret` | absolu ; obligatoire | secret applicatif : chiffre les secrets en base (`internal/secret`) et sert de clé au jeton du relais de l'API. `LoadSecret` refuse un fichier lisible par tous ou vide |
| `autologin_token_dir` | chemin | `/opt/w3panel/htdocs/app/files/var` | absolu si non vide | dossier lu par `GET /autologin?token=…` (fichiers `.token_<jeton>`, JSON `userName`, `expiration`, supprimés à la lecture). Aucun code du dépôt n'écrit ces fichiers |
| `setup_token_file` | chemin | `/opt/w3panel/htdocs/app/data/setup_token` | absolu si non vide | jeton exigé par la création du premier administrateur (`validSetupToken`, comparaison en temps constant) ; vide, fichier absent ou jeton de moins de 16 caractères : création refusée depuis le web (reste `wpanelctl user:add`) ; retiré par `db migrate` dès qu'un compte existe |
| `resources_dir` | chemin | `/usr/share/w3panel/resources` | absolu si non vide | ressources lues à la création et à la reconstruction des sites (blocs de redirection nginx, modèle logrotate, squelettes, contrôleurs du cache de pages) |
| `vhost_templates_dir` | chemin | vide | absolu si non vide | modèles de vhost système importés par `vhost-templates:import` ; vide : `<resources_dir>/vhost-templates` (`App.TemplatesDir`). Absent de `packaging/config.toml` |
| `http3` | booléen | `false` | — | bloc de redirection `redirect-http3` au lieu de `redirect` dans le vhost des nouveaux sites (`sitecreate`) ; rendu aussi par `/api/v1/host` (`features.http3`) |
| `acme_directory_url` | URL | `https://acme-v02.api.letsencrypt.org/directory` | `https://…` ; obligatoire | annuaire ACME des certificats des sites (`certs.Directories`). Absent de `packaging/config.toml` |
| `acme_staging_directory_url` | URL | `https://acme-staging-v02.api.letsencrypt.org/directory` | `https://…` si non vide | annuaire de l'essai à blanc fait avant chaque émission ; vide : pas d'essai à blanc. Absent de `packaging/config.toml` |
| `file_manager_max_mb` | entier | `512` | 1 à 4096 | taille maximale d'un fichier chargé, lu ou téléchargé par le gestionnaire de fichiers (le fichier passe en mémoire) |
| `basic_auth_file` | chemin | `/opt/w3panel/services/nginx/basic-auth/credentials` | absolu ; obligatoire | identifiants de l'authentification HTTP du panneau (`utilisateur:hachage`) ; fichier absent : pas d'authentification HTTP. Écrit depuis Admin > Basic Auth (`hostadmin`) |
| `version_check_url` | URL | `https://w3panel.siladel.fr/release/LATEST` | `https://…` si non vide | dernière version publiée, lue par la carte de version (Paramètres > General) ; `-test` est ajouté pour le canal `test` (clé `release_channel`) ; vide : aucune requête sortante. À chaque passage de `w3panel-setup`, l'ancienne valeur par défaut (adresse d'avant G-429) est remplacée par celle-ci ; une autre adresse ne change pas |
| `adminer_socket` | chemin | `/run/w3panel-adminer/php-fpm.sock` | absolu si non vide | socket FastCGI du PHP-FPM d'Adminer ; vide : `/adminer/` et `/pma` désactivés |
| `adminer_script` | chemin | `/usr/share/w3panel/adminer/index.php` | absolu si `adminer_socket` est non vide | script passé à PHP-FPM (`SCRIPT_FILENAME`) |

### [system]

| Clé | Type | Défaut | Validation | Effet |
|---|---|---|---|---|
| `sudo_path` | chemin | `/usr/bin/sudo` | absolu ; obligatoire | programme sudo utilisé par `system.Exec` pour toutes les commandes root et sous l'identité des sites |
| `dry_run` | booléen | `false` | — | aucune commande système n'est exécutée (essai de l'interface) ; avertissement au démarrage (`app.NewRunner`) |

### [api]

| Clé | Type | Défaut | Validation | Effet |
|---|---|---|---|---|
| `listen` | chaîne | `":8444"` | `hôte:port`, port 1 à 65535 ; boucle locale en mode `dev` | écoute de `w3panel-api` ; aussi la cible du relais `/api/v1/` du panneau |
| `database_path` | chemin | `/opt/w3panel/htdocs/app/data/w3panel-api.sq3` | absolu ; obligatoire | base de l'API (clés, tâches, audit), créée à l'ouverture si absente ; aussi ouverte par le panneau pour la page des clés d'API |
| `rate_limit_per_minute` | entier | `120` | ≥ 1 | requêtes permises par clé et par minute |
| `allowed_ips` | liste de chaînes | vide (toutes) | adresses IP ou réseaux CIDR | adresses autorisées à appeler l'API |
| `audit_retention_days` | entier | `90` | ≥ 1 | durée de conservation du journal d'audit de l'API |

Fonctionnement de l'API : `../api/doc_api-rest.md` et `../api/doc_api-rest.md`.

### Exemple

Panneau de développement en HTTP clair sur la boucle locale, sans commande système :

```toml
[server]
listen = "127.0.0.1:8080"
plain_http = "dev"

[database]
path = "/tmp/w3panel/db.sq3"

[app]
secret_file = "/tmp/w3panel/app_secret"

[system]
dry_run = true

[api]
listen = "127.0.0.1:8081"
database_path = "/tmp/w3panel/w3panel-api.sq3"
```

Mise en place d'un environnement de développement : `../developpement/doc_developpement.md`.

## Variables d'environnement

### Lues par les binaires Go

| Variable | Lue par | Effet |
|---|---|---|
| `W3PANEL_CONFIG` | `config.Load` | chemin du fichier de configuration quand `--config` n'est pas donné |
| `W3PANEL_LISTEN` | `config.applyEnv` | remplace `server.listen` |
| `W3PANEL_PLAIN_HTTP` | idem | remplace `server.plain_http` |
| `W3PANEL_TRUSTED_PROXIES` | idem | remplace `server.trusted_proxies` (liste séparée par des virgules) |
| `W3PANEL_TLS_CERT_FILE`, `W3PANEL_TLS_KEY_FILE` | idem | remplacent `server.tls.cert_file`, `key_file` |
| `W3PANEL_DATABASE_PATH` | idem | remplace `database.path` |
| `W3PANEL_DATABASE_BUSY_TIMEOUT_MS` | idem | remplace `database.busy_timeout_ms` (entier, sinon erreur) |
| `W3PANEL_LOG_LEVEL`, `W3PANEL_LOG_FORMAT` | idem | remplacent `log.level`, `log.format` |
| `W3PANEL_APP_SECRET_FILE` | idem | remplace `app.secret_file` |
| `W3PANEL_SETUP_TOKEN_FILE` | idem | remplace `app.setup_token_file` |
| `W3PANEL_RESOURCES_DIR` | idem | remplace `app.resources_dir` |
| `W3PANEL_VHOST_TEMPLATES_DIR` | idem | remplace `app.vhost_templates_dir` |
| `W3PANEL_SYSTEM_DRY_RUN` | idem | `1` ou `true` (casse ignorée) : `system.dry_run` vrai ; toute autre valeur : faux |
| `SUDO_USER` | CLI (`internal/app/ctl.go`), `w3panel-root` | compte qui a appelé `wpanelctl` : il détermine les commandes permises (voir `../api/doc_cli.md`) ; pour `w3panel-root`, l'appelant |
| `WPANELCTL_PWD` | CLI (`internal/cli/maintenance.go`) | dossier de l'appelant, posé par `wpanelctlWrapper` ; base des chemins relatifs (`--file`, `--path`) ; ignoré s'il n'est pas absolu |
| `LISTEN_PID`, `LISTEN_FDS` | `w3panel app-port-relay` | socket transmis par systemd (`w3panel-app-port@.service`) ; refus si absents |

Les autres clés de `config.toml` n'ont pas de variable. Aucune variable n'est posée par les unités systemd du panneau :
en service, seul le fichier compte.

### Lues par les scripts

| Variable | Script | Effet |
|---|---|---|
| `PHP_VERSIONS` | `w3panel-install` | versions de PHP par défaut si `--php` n'est pas donné (défaut `8.1 8.2 8.3 8.4 8.5`) |
| `W3PANEL_HEALTH_TRIES` | `w3panel-setup` | nombre d'essais de `/healthz` (défaut 30) |
| `W3PANEL_RELEASE_URL` | script d'amorçage | adresse des versions (défaut `https://w3panel.siladel.fr/release`) ; lue aussi en root |
| `W3PANEL_TEST_ROOT`, `W3PANEL_TEST_BIN` | tous les scripts de `packaging/` | essais seulement : préfixe des chemins et commandes simulées ; le script d'amorçage n'honore ses autres variables d'essai (`W3PANEL_CONFIG`, `W3PANEL_STATE_DIR`, `W3PANEL_PANEL_URL`, `W3PANEL_UPDATE_LOG`, `W3PANEL_WAIT_POLL`, `W3PANEL_JOBS_CMD`, `W3PANEL_SNAPSHOT_CMD`, `W3PANEL_ADMINER_FPM`) que hors root avec `W3PANEL_TEST_ROOT` (`test_var`) |

### Transmises à Adminer

Le panneau passe à PHP-FPM, en paramètres FastCGI, `W3PANEL_ADMINER_SERVER`, `W3PANEL_ADMINER_DRIVER` et, en
connexion automatique, `W3PANEL_ADMINER_USER`, `W3PANEL_ADMINER_PASSWORD`, `W3PANEL_ADMINER_DB`
(`internal/adminer/adminer.go`), lus par `packaging/adminer/index.php`. Le pool de l'Adminer SQLite d'un site pose
`W3PANEL_ADMINER_SQLITE=1` ; son unité pose `LP_ACCOUNT=<compte>`, utilisé par
`/etc/w3panel/adminer-sqlite-fpm.conf`. Ce ne sont pas des réglages : voir `../modules/doc_bases-sql.md`.

## Fichiers de contrôle et marqueurs

Fichiers dont la seule présence (ou le contenu court) change le comportement :

| Fichier | Lu par | Effet |
|---|---|---|
| `/etc/w3panel/hidepid.disabled` | `w3panel-setup` | présent : `w3panel-root proc nohidepid` (`/proc` sans `hidepid`) ; absent : `proc hidepid`. Créé par `w3panel-install --no-hidepid` ; prise en compte au prochain `w3panel-setup` |
| `/etc/w3panel/php-forbidden-extensions` | `w3panel-php` | extensions PHP interdites aux pools des sites ; créé vide, écrit depuis Paramètres > PHP (« Manage PHP restrictions »), jamais écrasé par `w3panel-setup` |
| `/etc/cron.d/w3panel-local` | cron | tâches propres à l'administrateur ; jamais touché par le paquet |
| `/var/lib/w3panel/clamav/mode` | `w3panel-clamav`, `internal/antivirus` | mode de l'antivirus : `off` (absent), `on-demand`, `permanent` ; écrit depuis Sécurité > ClamAV |
| `/var/lib/w3panel-install/started` | `w3panel-install` | installation interrompue : la relance accepte les ports déjà pris ; retiré à la fin |
| `/var/lib/w3panel/version-check-enabled` | `w3panel-setup` | `version_check_url = ""` n'est remplacé qu'une fois ; une valeur vide remise ensuite est respectée |
| `/var/lib/w3panel/data-dir-moved` | `w3panel-setup` | déplacement vers `/opt/w3panel` fait : la copie `/home/.wpanel-avant-opt` est retirée à la mise à jour suivante |
| `/var/lib/w3panel/pg-password-g368` | `w3panel-setup` | le mot de passe du rôle PostgreSQL `w3panel` a été remplacé une fois |
| `/etc/nginx/conf.d/w3panel-limits.conf` | `w3panel-setup` | présent : les connexions de nginx ne sont plus réglées à l'installation (elles se règlent dans Paramètres > Nginx) |
| `/etc/systemd/system/w3panel.service.d/w3panel-systemd-compat.conf` (et `w3panel-api`) | systemd | posé par `w3panel-setup` quand systemd impose `NoNewPrivileges` avec les options de durcissement (systemd 252 de Debian 12) ; à retirer à la main après une mise à niveau de systemd |
| `/etc/sysctl.d/60-w3panel.conf` | systemd-sysctl | un fichier de ce nom dans `/etc` l'emporte sur celui du paquet (`/usr/lib/sysctl.d/`) |
| `/opt/w3panel/services/nginx/basic-auth/credentials` | panneau | présent : authentification HTTP devant le panneau (sauf `/healthz` et `/.well-known/`) |

## Réglages enregistrés en base (table config)

Table `config` de la base du panneau : colonnes `"key"` (unique) et `value` (texte). Elle est vide à la création ; une
clé absente vaut sa valeur par défaut. Lecture générique : `store.ConfigValue` (`internal/store/store.go`) ; chaque
paquet a aussi ses propres requêtes. Les valeurs marquées « chiffré » sont chiffrées par le secret applicatif
(`internal/secret`) : une base remise sans son `app_secret` ne les relit plus.

Lecture et écriture en ligne de commande : `wpanelctl app:get:config-value '<clé>'` (toute clé) et
`wpanelctl app:set:config-value '<clé>' '<valeur>'`, limitée aux clés `cloud`, `app_version`, `release_channel`,
`timezone`, `public_ipv4`, `public_ipv6`, `dns_resolver` (`settableKeys`, `internal/cli/commands.go`).

### Réglages de l'administrateur

| Clé | Format, défaut | Rôle | Réglé dans |
|---|---|---|---|
| `custom_domain` | nom de domaine ; vide | domaine du panneau | Paramètres > General (`/admin/settings`), `wpanelctl lets-encrypt:install:custom-domain:certificate` |
| `custom_domain_certificate` | `self-signed`, `imported`, `letsencrypt`, `letsencrypt-dns` | origine du certificat du domaine du panneau ; un certificat `self-signed` n'est pas proposé aux clients des modules (URL de l'endpoint MCP) | idem |
| `acmedns_enabled`, `acmedns_zone`, `acmedns_ns`, `acmedns_addresses` | `1`/vide ; zone déléguée ; serveur de noms (défaut `ns.<zone>`) ; adresses publiques | serveur ACME-DNS intégré | Paramètres > ACME-DNS (`/admin/settings/acme-dns`) |
| `site_access_default_ssh`, `site_access_default_sftp` | `1`/`0` ; `1` | accès SSH et SFTP des nouveaux sites | Paramètres > SSH / FTP (`/admin/settings/ssh`) |
| `site_access_default_ftp` | `ftps`, `ftp`, `off` ; `off` | FTP des nouveaux sites | idem |
| `site_access_default_password` | `1`/`0` ; `0` (repris de `sftp_password_auth` par la migration 27) | mot de passe SSH/SFTP permis pour les nouveaux sites | idem |
| `site_users_min_password_length` | entier 12 à 32 ; 12 | longueur minimale des mots de passe des comptes des sites | idem |
| `site_limits_default_memory_mb`, `site_limits_default_cpu_percent`, `site_limits_default_tasks`, `site_limits_default_disk_mb` | entiers ; 1024 Mio, 100 %, 200, 0 (illimité) ; bornes : 128 Mio à 1 Tio, 10 à 6400 %, 32 à 100 000 | limites des sites qui n'en ont pas de propres (cgroups, quota de disque) | Paramètres > Resources (`/admin/settings/resources`) |
| `database_max_user_connections` | entier 0 à 10 000 ; 30 ; 0 : sans plafond | plafond de connexions de chaque utilisateur SQL des sites (MySQL/MariaDB), réappliqué à tous à chaque changement et à chaque mise à jour | Paramètres > Resources (`/admin/settings/resources/database-connections`) |
| `redis_default_max_memory_mb` | entier 16 à 1024 ; 64 | mémoire maximale par défaut du Redis d'un site | Paramètres > Redis (`/admin/settings/redis`) |
| `page_cache_default_size_mib` | entier 16 à 102 400 ; 256 | taille par défaut de la zone du cache de pages d'un site | Paramètres > Nginx (`/admin/settings/nginx/page-cache`) |
| `php_versions_disabled` | liste séparée par des virgules (ex. `7.4,8.0`) ; vide | versions installées non proposées à la création des sites | Paramètres > PHP (`/admin/php-versions`, case « Disponible ») |
| `waf_paranoia_level` | 1 à 4 ; 1 | niveau de paranoïa de CRS (écrit dans `/etc/nginx/modsecurity/settings.conf`) | Protection (`/protection`, formulaire posté sur `/application-firewall`) |
| `waf_inbound_threshold` | 5, 7, 10, 15, 20, 25, 50, 100 ; 5 | seuil d'anomalie entrant | idem |
| `waf_outbound_threshold` | 4, 5, 7, 10, 15, 20, 25, 50, 100 ; 4 | seuil d'anomalie sortant | idem |
| `waf_default_mode` | `off` ou `detection` ; `off` | mode du pare-feu applicatif des nouveaux sites (jamais blocage d'office) | idem |
| `firewall_cloudflare_only` | `1`/vide | règles des ports 80 et 443 ouvertes à tous posées seulement sur les plages de Cloudflare dans UFW | Admin > Firewall (`POST /admin/firewall/cloudflare`) |
| `loginprotection.panel` | JSON `attempts`, `windowMinutes`, `blockMinutes` ; 5 échecs en 15 min bloquent 60 min | limiteur de connexion du panneau | Sécurité > Login Protection (`/admin/security/login-protection`) ; détail : `../modules/doc_securite-sites.md` |
| `loginprotection.ssh` | JSON `enabled`, `maxAuthTries`, `penaltyMinutes`, `maxMinutes` | réglages écrits dans `sshd_config.d/w3panel-limits.conf` | idem |
| `loginprotection.ftp` | JSON `enabled`, `attempts`, `windowMinutes`, `blockMinutes` | bannissements de ProFTPD (`mod_ban`) | idem |
| `loginprotection.exceptions` | JSON, liste de `address`, `note` | adresses jamais bloquées | idem |
| `w3panel_alerts_settings` | JSON : `minSeverity`, `smtp` (hôte, port, sécurité, utilisateur, mode d'authentification, mot de passe et jetons OAuth chiffrés), `webhook`, `alertRecipients`, `heartbeatUrl`, `logEvents` (`off`, `critical`, `error` ; absent : `critical`) | envoi des alertes, serveur SMTP général, signal de vie | Paramètres > Alerts (`/admin/settings/alerts`) et SMTP (`/admin/settings/smtp`) |
| `w3panel_alerts_repeat_hours` | entier 1 à 168 ; 6 | intervalle de rappel d'un problème qui dure | Paramètres > Alerts |
| `remote_backup_*` | voir ci-dessous | sauvegarde distante | Admin > Backups (`/admin/remote-backup`) |
| `cloud` | `hetzner`, `vultr`, `do`, `aws`, `gce` ou vide | hébergeur de la machine (pages et tâches d'instantanés) | Instantanés (`/admin/cloud-snapshots`), `wpanelctl app:set:config-value` |
| `hetzner_api_token`, `vultr_api_key`, `do_access_token`, `aws_access_key`, `aws_secret_access_key`, `gce_service_account_keys` | texte, chiffré (préfixe `enc:`) sauf `aws_access_key` | identifiants des fournisseurs | `/admin/<fournisseur>/settings` |
| `<f>_automatic_snapshots` (`aws_automatic_images`), `<f>_snapshots_frequency` (`aws_images_frequency`), `<f>_snapshots_retention_period` (`aws_images_retention_period`), pour `hetzner`, `vultr`, `do`, `gce`, `zfs` | `1`/vide ; 1, 3, 6, 12, 24 (heures) ; 1, 3, 7, 14, 21, 30 (jours) | instantanés automatiques | idem ; ZFS : `/admin/cloud-snapshots` |
| `timezone` | nom IANA | fuseau de la machine (appliqué par `hostadmin.SetTimezone`), aussi utilisé par la sauvegarde distante | Admin > Instance > Settings (`/admin/instance/settings`) |
| `masquerade_address` | adresse IP ou nom | `MasqueradeAddress` de ProFTPD (`hostadmin.SetMasquerade`) | idem |
| `public_ipv4` | adresse IPv4 | adresse publique affichée (sinon adresse source de la route par défaut si elle est publique) ; rendue par `/api/v1/host` | `wpanelctl app:set:config-value` |
| `release_channel` | `stable` ou `test` ; vide = `stable` | canal du contrôle de version (`-test` ajouté à `version_check_url`) | `wpanelctl wpanel:set:release-channel --channel=test` (root) |
| `module.<nom>.enabled` | `1`/`0` ; `0` | module activé (`git`, `console`, `mcp`, `staging`) | Modules (`/admin/modules`), `wpanelctl module:enable` |
| `module.console.sessions_per_site`, `sessions_per_user`, `sessions_total`, `idle_minutes`, `max_hours` | entiers ; 2, 4, 20, 30, 8 ; bornes 1-10, 1-20, 1-200, 1-1440, 1-24 | limites des sessions de la console | Modules > Console (`/admin/modules/console`) ; voir `../modules/doc_modules-optionnels.md` |
| `module.git.allowedHosts` | un nom d'hôte par ligne | hôtes Git permis sur un réseau privé | Modules > Git (`/admin/modules/git`) ; voir `../modules/doc_modules-optionnels.md` |

Clés de la sauvegarde distante (`internal/remotebackup`, préfixe `remote_backup_`, toutes réécrites ensemble dans une
transaction à chaque enregistrement) : `storage_provider` (absent : sauvegarde non configurée), `enabled`, `frequency`,
`execution_time`, `retention_period`, `storage_directory`, `excludes` (JSON ; aussi tenu par `internal/backupexcludes`
à la suppression d'un site), `bucket`, `region`, `access_key`, `secret_access_key` (chiffré), `space`,
`space_endpoint`, `email`, `service_account` (chiffré), `authentication_method`, `host`, `user`, `port`, `password`
(chiffré), `key_file`, `refresh_token` (chiffré), `age_recipient`, `host_key`. Les valeurs chiffrées portent le préfixe
`enc:` ; une valeur en clair d'une ancienne version est chiffrée à la mise à jour (`w3panel db encrypt-secrets`). `wpanelctl
remote-backup:key-file --path=…` réécrit `remote_backup_key_file`.

### État interne (jamais réglé à la main)

| Clé | Écrit par | Rôle |
|---|---|---|
| `le_private_key` | `internal/certs` | clé du compte ACME (PEM, chiffré), créée à la première émission |
| `secrets_cleaned_at` | `internal/app` | dernier nettoyage du fichier de la base par `w3panel db encrypt-secrets` ; effacée : nettoyage refait à la mise à jour suivante |
| `instance_uid` | `internal/cloud` | 16 caractères hexadécimaux, étiquette des images et instantanés |
| `w3panel_alerts_cursor` | `internal/alerts` | dernière notification traitée par l'envoi des alertes |
| `w3panel_log_watch` | `internal/logwatch` | date et positions du dernier passage de `logs:watch` (JSON) ; effacée quand le réglage est `off` |
| `monitor_oom_kill_last` | `internal/monitor` | dernier compteur `oom_kill` vu par `monitor:check` |
| `w3panel_task_last_<tâche>`, `w3panel_task_watch_<tâche>` | `internal/taskstate` | dernière réussite et suivi des tâches `remote_backup`, `system_backup`, `cloud_snapshots`, `database_dumps`, `panel_db_backup`, `certificates_renew`, `web_access_pass`, `ftps_users_sync` (alerte de `tasks:check` au-delà de 48 h) |
| `waf_default_mode_last_error` | `internal/waf` | dernière erreur d'application du mode des nouveaux sites (JSON `site`, `error`, `time`) |
| `web_access_exec_repaired` | `internal/webaccess` | remise en état des bits d'exécution faite une fois |
| `remote_restore_job` | `internal/remotebackup` | état de la dernière restauration |
| `remote_restore_leftovers` | idem | restaurations commencées et non réglées, par compte |
| `host_rebuild_journal` | `internal/hostrebuild` | journal de `w3panel-rebuild`, lié à `/etc/machine-id`, retiré quand tous les sites sont restaurés |

### Clés sans effet

- `public_ipv6`, `dns_resolver`, `app_version` : acceptées par `app:set:config-value` mais lues par aucun code.
- `sftp_password_auth` : lue seulement par la migration 27 (reprise dans `site_access_default_password`).
- `site_users_min_name_length` : plus lue (commentaire de `internal/siteusers/siteusers.go`).

## Réglages tenus ailleurs

Certains réglages de l'interface ne sont pas dans la table `config` :

| Réglage | Emplacement | Page |
|---|---|---|
| connexions de nginx (`worker_connections`, par visiteur, par site) | `/etc/nginx/nginx.conf` et `/etc/nginx/conf.d/w3panel-limits.conf`, écrits par `w3panel-root nginx limits` | Paramètres > Nginx |
| quotas de disque actifs ou non | état du système de fichiers (`internal/diskquota`) | Paramètres > Resources |
| mode de l'antivirus | `/var/lib/w3panel/clamav/mode` | Sécurité > ClamAV |
| extensions PHP interdites | `/etc/w3panel/php-forbidden-extensions` | Paramètres > PHP |
| règles du pare-feu | table `firewall_rule`, appliquées à UFW | Admin > Firewall |
| serveurs SQL | table `database_server` (mot de passe chiffré) | Admin > Database Servers |
| authentification HTTP du panneau | table `basic_auth` et fichier `app.basic_auth_file` | Admin > Basic Auth |
| réglages propres à un site (PHP, accès, limites, Redis, cache, pare-feu applicatif…) | tables `site`, `php_settings`, `w3panel_site_*` | pages du site |
| clés d'API, tâches et audit de l'API | base de l'API (`api.database_path`) | Admin > API Keys |
| modules (jetons MCP, dépôts Git…) | tables des modules | pages des modules ; `../modules/doc_modules-optionnels.md` |

Le détail de ces tables est dans `../donnees/doc_modele-donnees.md`.
