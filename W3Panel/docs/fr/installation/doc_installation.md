# Installation, mise à jour et désinstallation de W3Panel

[English](../../en/installation/installation.md) · **Français**

Ce document décrit, d'après les scripts de `packaging/`, comment le paquet est construit, installé, mis à jour et
retiré, ce qu'il pose sur la machine et sous quelle identité. Il est livré dans `/usr/share/doc/w3panel/` et fait foi
pour la liste des fichiers, comptes, unités et tâches.

Sommaire :

1. [Prérequis](#prérequis)
2. [Construire le paquet](#construire-le-paquet)
3. [Installer](#installer)
4. [Scripts du paquet](#scripts-du-paquet)
5. [w3panel-setup](#w3panel-setup)
6. [Configuration initiale : premier administrateur](#configuration-initiale--premier-administrateur)
7. [Fichiers installés](#fichiers-installés)
8. [Comptes et groupes système](#comptes-et-groupes-système)
9. [Services systemd](#services-systemd)
10. [Tâches planifiées, logrotate, sudoers, crochets d'apt, sysctl](#tâches-planifiées-logrotate-sudoers-crochets-dapt-sysctl)
11. [Démarrer et arrêter](#démarrer-et-arrêter)
12. [Mettre à jour](#mettre-à-jour)
13. [Revenir à une version précédente](#revenir-à-une-version-précédente)
14. [Désinstaller](#désinstaller)
15. [Reprendre un serveur perdu](#reprendre-un-serveur-perdu)
16. [Vérifier le bon fonctionnement](#vérifier-le-bon-fonctionnement)

## Prérequis

| Élément | Exigence | Où c'est contrôlé |
|---|---|---|
| Système | Debian 13 ou Ubuntu 26.04 | `w3panel repos platform` (catalogue intégré au binaire, `internal/repos`), appelé par `w3panel-install` avant toute modification |
| Architecture | amd64 ou arm64 | `packaging/build-deb.sh` (`--arch`), script d'amorçage `packaging/release-site/install`, `w3panel-install` (architecture du paquet = `dpkg --print-architecture`) |
| Machine | neuve : ports 21, 80, 443, 3306 et 8443 libres | `w3panel-install` (`ss -Hltn`), sauf si `/etc/w3panel/config.toml` ou le marqueur `/var/lib/w3panel-install/started` existe |
| Disque | 6 000 000 Kio libres sur `/` (`MIN_DISK_KB`) | `w3panel-install` |
| Nom de la machine | résolu par `getent hosts` | `w3panel-install` (avertissement seulement) |
| Droits | root | `w3panel-install`, `w3panel-setup`, `w3panel-rebuild`, script d'amorçage |
| systemd | présent pour démarrer les services | `w3panel-setup` sort sans démarrer les services si `/run/systemd/system` est absent |

Machine de construction (aucun droit root) : Go, Node.js `^20.19` ou `>= 22.12` avec `npm`, `dpkg-deb`. Les versions de
Go et des modules sont dans `go.mod` ; voir `../developpement/doc_developpement.md`.

Dépendances du paquet (`packaging/debian/control`) :

- `Depends` : `sudo`, `util-linux`, `ca-certificates`, `curl`, `coreutils`, `findutils`, `gzip`, `tar`,
  `libarchive-tools`, `nginx`, `cron | cron-daemon`, `logrotate`, `procps`, `passwd`, `acl`, `quota` ;
- `Recommends` : `php-fpm`, `php-mysql`, `mariadb-client | default-mysql-client`, `rclone`, `age`, `ufw`,
  `proftpd-core`, `libnginx-mod-http-modsecurity`, `libnginx-mod-http-cache-purge`, `git`, `openssh-client`.

`w3panel-install` installe le paquet avec `--no-install-recommends` : les recommandations sont installées par le
script lui-même (voir plus bas), pas par apt.

## Construire le paquet

```sh
cd W3Panel
packaging/build-deb.sh               # architecture de Go sur la machine (go env GOARCH)
packaging/build-deb.sh --arch arm64  # compilation croisée
```

Résultat : `build/deb/w3panel_<version>_<arch>.deb` et `build/deb/w3panel-install` (copié à côté, il s'exécute
avant le paquet). La version vient de `packaging/VERSION` (0.65.0). Le fichier porte le nom affiché W3Panel ; le paquet
Debian s'appelle `w3panel` (`Package: w3panel` dans `packaging/debian/control`). `SHA256SUMS` n'est pas produit
par `build-deb.sh` mais à la publication (`packaging/release-site/publish-release.sh`, décrit dans
[../developpement/doc_developpement.md](../developpement/doc_developpement.md#10-publier-une-version)).

Ordre des opérations de `build-deb.sh` :

1. front : `npm ci --ignore-scripts` puis `npm run build` dans `web/` (Vite) ; le résultat est intégré au binaire par Go ;
2. binaires statiques (`CGO_ENABLED=0`, `-trimpath`, `-ldflags "-s -w"`) : `w3panel`, `w3paneld`,
   `w3panel-api` (avec `-X main.version=<version>`) dans `/usr/bin` ; `w3panel-chown-tree`, `w3panel-root`,
   `w3panel-restore-files`, `w3panel-logread`, `w3panel-acmedns` dans `/usr/lib/w3panel/libexec` ;
3. scripts : `wpanelctl` et `wpanelctlWrapper` (`/usr/bin`), lien `/usr/lib/w3panel/wpanelctl` → `../../bin/w3panel` ;
   lien de l'ancien nom de `wpanelctl` vers lui dans `/usr/bin` (serveurs d'avant la 0.40.0, voir « Mettre à jour »), `w3panel-setup` et `w3panel-rebuild` (`/usr/lib/w3panel`), les
   douze scripts de `packaging/libexec/` (`/usr/lib/w3panel/libexec`) ;
4. crochets d'apt, règles du pare-feu applicatif (`packaging/waf/stage-rules.sh`, qui refuse une archive modifiée),
   Adminer, configurations système, ressources (`resources/` sans les `*.go`),
   unités systemd, configuration, sudoers, modèle du cron, logrotate, documentation et licences ;
5. `dpkg-deb --root-owner-group --build` : tous les fichiers du paquet appartiennent à `root:root`.

## Installer

### Script d'amorçage (installation publiée)

`packaging/release-site/install`, servi sur le site de distribution, télécharge `SHA256SUMS` et sa signature
`SHA256SUMS.sig`, et refuse la version si aucune des clés écrites dans le script (`RELEASE_KEYS`) ne l'a signée. Il
télécharge ensuite le paquet de l'architecture de la machine et `w3panel-install`, vérifie que chacun figure dans
`SHA256SUMS` avec la bonne empreinte, puis lance `w3panel-install`.

```sh
curl -fsSL https://w3panel.siladel.fr/release/install | sudo bash
curl -fsSL https://w3panel.siladel.fr/release/install | sudo bash -s -- --with-postgresql --php "8.3 8.4"
```

`curl … | sudo bash` fait confiance au script servi ce jour-là : c'est le seul maillon que la signature ne protège pas.
Pour le contrôler avant de le lancer, avec la clé publique lue sur GitHub et non sur le site de distribution :

```sh
v=$(curl -fsSL https://w3panel.siladel.fr/release/LATEST)
for f in install SHA256SUMS SHA256SUMS.sig; do curl -fsSLO "https://w3panel.siladel.fr/release/$v/$f"; done
curl -fsSLO https://raw.githubusercontent.com/W3Panel-Community/w3panel/main/W3Panel/packaging/keys/w3panel-release-1.pub
openssl pkeyutl -verify -pubin -inkey w3panel-release-1.pub -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig &&
  grep '  install$' SHA256SUMS | sha256sum -c && sudo bash install --version "$v"
```

Options propres au script d'amorçage : `--version X.Y.Z` (défaut : contenu de `release/LATEST`), `--update`,
`--no-rollback`, `--no-wait`, `--wait-timeout=SECONDES` (ces trois dernières seulement avec `--update`). Toute autre
option est transmise à `w3panel-install` ; avec `--update`, toute option autre que `--version` est refusée.

### w3panel-install

`packaging/w3panel-install --package <fichier.deb> [options]`, en root :

| Option | Effet | Défaut |
|---|---|---|
| `--package FICHIER` | paquet à installer (obligatoire) | — |
| `--php "8.3 8.4"` | versions de PHP-FPM installées ; chaque valeur doit correspondre à `^[5-9]\.[0-9]$` | variable `PHP_VERSIONS`, sinon `8.1 8.2 8.3 8.4 8.5` |
| `--with-postgresql` | lance aussi `w3panel-postgresql run install` (pris dans le paquet extrait) | non |
| `--domain NOM` | domaine du panneau, certificat Let's Encrypt HTTP-01 après l'installation ; nom DNS simple (≤ 253 caractères, ni joker ni IP) | aucun |
| `--no-hidepid` | crée `/etc/w3panel/hidepid.disabled` avant le paquet : `/proc` reste sans `hidepid` | `hidepid` posé |
| `-h`, `--help` | aide | — |

Étapes, dans l'ordre du script :

| Étape | Ce qui est fait |
|---|---|
| Contrôles | root ; paquet lisible et de l'architecture de la machine ; ports ; disque ; nom de machine ; extraction du paquet dans un dossier temporaire (`dpkg-deb -x`) ; `w3panel repos platform` ; pose du marqueur `/var/lib/w3panel-install/started` (dossier 0700) |
| Dépôts APT | `apt-get update`, `ca-certificates`, `w3panel repos setup` (dépôts PHP, MariaDB, Redis vérifiés et écrits en deb822 avec `Signed-By` ; un dépôt qui refuse le serveur en IPv6 est redemandé en IPv4, et APT est alors réglé sur IPv4 par `/etc/apt/apt.conf.d/99w3panel-ipv4`), `apt-get update` |
| Paquets | `mariadb-server`, `mariadb-client`, `mariadb-client-compat`, `redis-server`, `python3`, `python3-venv` ; pour chaque version de PHP : `php<v>-{fpm,cli,mysql,sqlite3,curl,gd,intl,mbstring,xml,zip,bcmath,soap,imagick,redis,readline}` et `php<v>-opcache` s'il existe ; les groupes du catalogue (`w3panel repos packages`) ; `modsecurity-crs-` (refus explicite) s'il n'était pas installé |
| Locale, WP-CLI | `en_US.UTF-8` générée si absente ; WP-CLI 2.12.0 dans `/usr/bin/wp`, empreinte SHA-256 vérifiée |
| nginx | dossiers `/etc/nginx/sites-enabled`, `/etc/nginx/cloudflare` (fichiers vides `ips`, `realip.conf`, `geo-ranges`), `/etc/nginx/ssl-certificates` (0750), `/etc/nginx/basic-auth` (0750 `root:www-data`) ; lien `sites-enabled/default` retiré ; `/etc/nginx/conf.d/w3panel.conf` posé ; `nginx -t`, service activé et redémarré |
| ProFTPD | `/etc/proftpd/w3panel-ftp.passwd` et `w3panel-ftp.group` (0600) s'ils manquent ; `/etc/proftpd/conf.d/w3panel.conf` ; `proftpd -t` (refusé : fichier retiré, avertissement) |
| MariaDB, Redis | `mariadb` activé et démarré ; `redis-server` arrêté et retiré du démarrage s'il n'était pas installé avant le script |
| Paquet | `apt-get install -y --no-install-recommends <deb>` ; le `postinst` lance `w3panel-setup` |
| Compte MariaDB | si `w3panel db register-server --user w3panel --check` échoue : compte `w3panel` sur `localhost`, `127.0.0.1` et `::1`, `ALL PRIVILEGES … WITH GRANT OPTION`, mot de passe aléatoire passé par l'entrée standard, puis enregistré dans le panneau |
| PostgreSQL | avec `--with-postgresql` seulement ; journal `/var/lib/w3panel/postgresql/log` ; un échec arrête le script |
| Cloudflare | `wpanelctl cloudflare:update:ips` ; un échec ne fait qu'avertir |
| Domaine | avec `--domain` : `wpanelctl lets-encrypt:install:custom-domain:certificate --domainName=<nom>` ; un échec ne fait qu'avertir |
| Fin | marqueur retiré (`rm -rf /var/lib/w3panel-install`), adresse du panneau, liens de création de l'administrateur (`w3panel-setup --setup-links`) |

Toutes les commandes `apt-get` attendent la fin d'une autre opération d'apt 1800 s au plus (`DPkg::Lock::Timeout`, et
pour `update` une nouvelle tentative toutes les 10 s). Le script est relançable : chaque étape vérifie l'état avant
d'agir, et le marqueur permet de reprendre une installation interrompue malgré les ports déjà pris par ses propres
services. Aucun pare-feu n'est activé (`ufw` installé, inactif).

Affichage (G-434) : dans un terminal UTF-8 (ni `NO_COLOR` ni `TERM=dumb`), chaque étape a un titre en couleur et se
termine par une coche et sa durée ; pendant `apt-get install`, les paquets installés défilent avec leur version, sous
une ligne du paquet en cours (dépaquetage, paramétrage) et une barre de progression (pourcentage, paquets faits sur
paquets prévus, temps écoulé). L'état vient d'apt (`APT::Status-Fd`), la liste prévue d'une simulation
(`apt-get -s`). La sortie d'apt, de `locale-gen` et de `nginx -t` va dans `/var/log/w3panel-install.log` (0600) ; en
cas d'échec, ses 30 dernières lignes sont affichées. Les messages du paquet W3Panel (son postinst) restent à l'écran,
estompés. Hors terminal (redirection, journal), la sortie brute d'avant est gardée, sans journal.

### Paquet seul

Sur une machine déjà équipée, `apt install ./w3panel_<version>_<arch>.deb` suffit : le `postinst` lance
`w3panel-setup`. Rien de ce que fait `w3panel-install` avant le paquet (dépôts, PHP, MariaDB, nginx,
configuration de nginx et ProFTPD, compte MariaDB) n'est alors fait.

## Scripts du paquet

Fichiers de `packaging/debian/`, copiés dans `DEBIAN/` par `build-deb.sh` :

| Script | Quand | Ce qu'il fait |
|---|---|---|
| `preinst` | `upgrade` | refuse la mise à jour (code 1) si `/etc/apt/sources.list.d/w3panel-nginx.sources` existe (serveur installé avec le nginx de nginx.org, 0.4.23 ou avant) ; pose le lien `/opt/w3panel` → `/home/wpanel` si les données sont encore dans `/home/wpanel` |
| `postinst` | `configure` | lance `/usr/lib/w3panel/w3panel-setup` ; son code de sortie est celui du postinst |
| `prerm` | `remove` | `systemctl disable --now` de `w3panel-api`, `w3panel`, `w3paneld`, `w3panel-adminer`, `w3panel-acmedns`, `w3panel-clamd`, `w3panel-clamav-relay` ; arrêt (sans désactivation) de `w3panel-app-port@*` et `w3panel-adminer-sqlite@*` ; `w3panel-nginx-modules disable` ; retrait de `/etc/proftpd/conf.d/w3panel-limits.conf` puis `systemctl try-restart proftpd` |
| `postrm` | `remove`, `purge` | retire `/etc/cron.d/w3panel` ; `daemon-reload` |
| `postrm` | `purge` | retire `/etc/w3panel/app_secret` seulement si aucune base du panneau ni copie (`/opt/w3panel/htdocs/app/data/db.sq3`, `/opt/w3panel/backups/db-*.sq3`, mêmes chemins sous `/home/wpanel`) n'existe ; `rmdir /etc/w3panel` (ne réussit que si le dossier est vide) |

Le `prerm` n'agit qu'au retrait : lors d'une mise à jour, les services sont arrêtés par `w3panel-setup` (voir plus
bas). Les services des sites (PHP-FPM, Redis, porte des applications en mode socket) ne sont jamais arrêtés par le
paquet.

Fichiers de configuration du paquet (`packaging/debian/conffiles`, gardés par dpkg s'ils ont été modifiés) :

```text
/etc/w3panel/config.toml
/etc/sudoers.d/w3panel
/etc/w3panel/adminer-fpm.conf
/etc/w3panel/adminer-sqlite-fpm.conf
/etc/logrotate.d/w3panel
/etc/bashrc/bashrc
/etc/apt/apt.conf.d/90w3panel-nginx-modules
/etc/apt/apt.conf.d/15w3panel-update-stamp
/etc/apt/apt.conf.d/91w3panel-php-fpm
```

`/etc/cron.d/w3panel` n'en fait pas partie : il est réécrit par `w3panel-setup` à chaque passage (voir « Tâches
planifiées »).

## w3panel-setup

`/usr/lib/w3panel/w3panel-setup` (source `packaging/w3panel-setup`), en root. Lancé par le `postinst` à
l'installation et à chaque mise à jour ; relançable à la main. Une seule option : `--setup-links [hôte…]`, qui
réaffiche les liens de création du premier administrateur sans rien modifier.

Ordre des étapes (les étapes marquées « non bloquant » ne font qu'avertir en cas d'échec) :

| # | Étape | Détail |
|---|---|---|
| 1 | Comptes et groupes | voir [Comptes et groupes système](#comptes-et-groupes-système) ; dossier `/etc/ssh/w3panel-keys` (0755) si `/etc/ssh` existe |
| 2 | Déplacement des données | `/home/wpanel` → `/opt/w3panel` une seule fois (copie, comparaison par `tree_sum`, bascule, `config.toml` réécrit avec copie `config.toml.avant-opt`, ancien dossier gardé dans `/home/.wpanel-avant-opt` jusqu'à la mise à jour suivante, marqueur `/var/lib/w3panel/data-dir-moved`) ; reporté si `/opt` manque de place ou si des processus de `wpanel` tournent encore après 60 s |
| 3 | Dossiers | `/opt/w3panel` (0750 `wpanel:wpanel`) et ses sous-dossiers, créés sous l'identité de `wpanel` (fonction `mkd`) ; `/var/log/w3panel/nginx`, `/var/lib/w3panel/acme` et son `.well-known` (0755, mode remis à chaque passage : nginx doit les traverser) ; verrous `nginx.lock` et `ftp-users.lock` (0660 `root:wpanel`), dossier `site-locks` (0770 `root:wpanel`) ; journaux nginx des sites rendus au groupe du site |
| 4 | Configuration | `/etc/w3panel` (0751 `root:wpanel`), `/etc/w3panel/redis` (0755), `php-forbidden-extensions` (0644, vide, jamais écrasé) ; `config.toml` 0640 `root:wpanel` ; `version_check_url = ""` remplacé une seule fois (marqueur `/var/lib/w3panel/version-check-enabled`) ; `app_secret` généré s'il est vide (32 octets aléatoires en hexadécimal), 0640 `root:wpanel` |
| 5 | Certificat | si `cert.crt` ou `private.key` manque : `w3panel tls selfsigned` pour `localhost`, `127.0.0.1`, `hostname -f` et `hostname -I` (validité 3650 jours, clé 0640, certificat 0644) |
| 6 | PHP-FPM d'Adminer | lien `/usr/lib/w3panel/php-fpm` vers le `php-fpmX.Y` le plus récent qui a `mysqli` ; avertissement si `sqlite3` manque |
| 7 | Base | base existante : `w3panel` et `w3panel-api` arrêtés, puis `w3panel db migrate` et `w3panel db encrypt-secrets` (échec : avertissement) ; base absente : `w3panel db migrate --create` et jeton d'installation (48 caractères hexadécimaux, 0600, écrit sous `wpanel`) |
| 8 | Rôle PostgreSQL | une seule fois (marqueur `/var/lib/w3panel/pg-password-g368`) : mot de passe du rôle `w3panel` remplacé si PostgreSQL est enregistré |
| 9 | sudoers | `visudo -cf /etc/sudoers.d/w3panel` ; refusé ou absent : copie de référence `/usr/share/w3panel/sudoers/w3panel` remise (ancien fichier gardé dans `/var/lib/w3panel/sudoers-w3panel.refuse`) ; si la référence est elle aussi refusée, arrêt du script |
| 10 | cron | `/etc/cron.d/w3panel` remplacé par `/usr/share/w3panel/cron/w3panel` (version modifiée copiée dans `/var/lib/w3panel/cron.d-w3panel.old`) ; ligne ancienne de `/etc/cron.d/wpanel-rclone` réécrite |
| 11 | Contrôles | sudoers ancien (sans `w3panel-root`, ou autorisant encore un programme générique) signalé ; vhosts des sites soumis à `w3panel-root file check`, refus signalés |
| 12 | Synchronisations (non bloquant) | `wpanelctl vhost-templates:import` ; si le dépôt Redis de W3Panel est déclaré et que son trousseau n'a pas la clé du 16 déc. 2026 (l'ancienne est révoquée) : `w3panel repos setup` (`--with-postgresql` si le dépôt PostgreSQL est déclaré), réseau nécessaire (G-435) ; `cache:zones:sync`, `site:names:migrate` |
| 13 | AppArmor de ProFTPD | bloc W3Panel dans `/etc/apparmor.d/local/proftpd` si le profil existe ; refusé par `apparmor_parser` : bloc retiré |
| 14 | nginx, ProFTPD | conversion des vhosts pour l'adresse du visiteur derrière Cloudflare ; `conf.d/w3panel.conf` de nginx et de ProFTPD remplacés s'ils diffèrent du paquet (`refresh_conf`, contrôle `-t`, ancien remis si refusé) ; connexions de nginx réglées une seule fois (`w3panel-root nginx limits`, si `conf.d/w3panel-limits.conf` manque) |
| 15 | Varnish | complément systemd et VCL des versions avant 0.10 retirés, service désactivé |
| 16 | Synchronisations (non bloquant) | `wpanelctl site:security:apply`, `cache:controllers:update`, `site:web-access:apply` ; si sshd existe : `sftp:config:apply`, `site:ssh:deny` ; si ProFTPD existe : `ftps:config:apply` ; puis `login-protection:apply`, `database:users:connections`, `php:pools:sync`, `config:permissions:apply`, `site:app:socket:sync`, `site:redis:sync` |
| 17 | Services annexes (non bloquant) | `w3panel-postgresql hba` si `/etc/postgresql` existe ; `w3panel-clamav config` ; clé SFTP de la sauvegarde distante copiée dans `/root/.config/rclone/keys` si elle est ailleurs ; `wpanelctl site:reverse-proxy:sync` ; `w3panel-php default-pool` ; `w3panel-nginx-modules sync` |
| 18 | Ancien vhost du panneau | `/etc/nginx/sites-enabled/custom-domain.conf` retiré |
| 19 | hidepid | `w3panel-root proc hidepid`, ou `proc nohidepid` si `/etc/w3panel/hidepid.disabled` existe ; `systemctl try-restart polkit` |
| 20 | sysctl | `sysctl -p /usr/lib/sysctl.d/60-w3panel.conf` |
| 21 | Services | voir [Démarrer et arrêter](#démarrer-et-arrêter) ; attente de `/healthz` |

Les commandes `wpanelctl` sont toujours appelées par `/usr/bin/wpanelctl` (sudo puis `wpanelctlWrapper`), jamais par
`/usr/lib/w3panel/wpanelctl` directement : les commandes permises dépendent de `SUDO_USER` (voir
`../api/doc_cli.md` et `../api/doc_cli.md`).

Code de sortie : 0 si le panneau répond sur `https://127.0.0.1:<port>/healthz` ; 1 sinon, après 30 essais (variable
`W3PANEL_HEALTH_TRIES`) espacés d'une seconde. Dans ce cas dpkg laisse le paquet « non configuré » ; une fois la
cause corrigée, relancer `dpkg --configure -a`. Si le script s'arrête après l'étape 7, `w3panel` et
`w3panel-api` restent arrêtés (choix voulu : le nouveau code ne démarre pas sur une base mal migrée).

## Configuration initiale : premier administrateur

À la création de la base, `w3panel-setup` écrit le jeton d'installation dans
`/opt/w3panel/htdocs/app/data/setup_token` (réglage `app.setup_token_file`). La page `/admin/user/creation` exige ce
jeton ; à la création du compte, `internal/panel/admincreation.go` supprime le fichier.

À la fin de `w3panel-install` et de `w3panel-setup`, un lien par adresse de la machine est affiché, jeton après
`#` (jamais envoyé au serveur) :

```text
https://203.0.113.10:8443/admin/user/creation#setup=<jeton>
```

Le jeton n'est affiché que s'il a la forme attendue (`^[0-9a-f]{48}$`) et qu'il est un fichier ordinaire, lu sous
l'identité de `wpanel`. Réafficher les liens (par exemple pour une adresse publique derrière un NAT) :

```sh
sudo /usr/lib/w3panel/w3panel-setup --setup-links panel.example.com
```

Autre voie, en root : `wpanelctl user:add` crée l'administrateur sans le jeton ; `w3panel db migrate` (donc la mise à
jour suivante) supprime alors le jeton dès qu'un compte existe (`internal/app/app.go`, `DBMigrate`).

## Fichiers installés

Fichiers livrés par le paquet (propriétaire `root:root`, `dpkg-deb --root-owner-group`) :

| Chemin | Contenu | Mode |
|---|---|---|
| `/usr/bin/w3panel`, `/usr/bin/w3paneld`, `/usr/bin/w3panel-api` | binaires du panneau, du démon de mesures et de l'API | 0755 |
| `/usr/sbin/w3panel-update` | mise à jour de W3Panel, signature vérifiée | 0755 |
| `/usr/share/w3panel/keys/*.pub` | clés publiques qui signent les versions (courante et secours) | 0644 |
| `/usr/bin/wpanelctl`, `/usr/bin/wpanelctlWrapper` | point d'entrée de la CLI (sudo) et enveloppe (runuser `wpanel`) | 0755 |
| `/usr/lib/w3panel/wpanelctl` | lien vers `/usr/bin/w3panel` | lien |
| ancien nom de `wpanelctl` dans `/usr/bin` | lien vers `wpanelctl`, gardé jusqu'à la fin de la compatibilité (voir « Mettre à jour ») | lien |
| `/usr/lib/w3panel/w3panel-setup`, `w3panel-rebuild` | scripts d'installation et de reprise | 0755 |
| `/usr/lib/w3panel/libexec/w3panel-root`, `w3panel-chown-tree`, `w3panel-restore-files`, `w3panel-logread`, `w3panel-acmedns` | binaires root ou de service | 0755 |
| `/usr/lib/w3panel/libexec/w3panel-{db-export,db-import,pg-export,pg-import,rclone,journal,zfs,php,postgresql,nginx-modules,clamav,php-fpm}` | scripts root autorisés par le sudoers | 0755 |
| `/lib/systemd/system/*.service`, `*.socket` | 14 unités (voir [Services systemd](#services-systemd)) | 0644 |
| `/lib/systemd/system/proftpd.service.d/w3panel.conf` | complément de `proftpd.service` (`RuntimeDirectory=proftpd`, relance sur échec) | 0644 |
| `/etc/w3panel/config.toml` | configuration (voir `../configuration/doc_configuration.md`) | 0640 dans le paquet, `root:wpanel` après `w3panel-setup` |
| `/etc/w3panel/adminer-fpm.conf`, `adminer-sqlite-fpm.conf` | pools PHP-FPM d'Adminer et de l'Adminer SQLite des sites | 0644 |
| `/etc/sudoers.d/w3panel` | droits sudo | 0440 |
| `/usr/share/w3panel/sudoers/w3panel` | copie de référence du sudoers | 0440 |
| `/usr/share/w3panel/cron/w3panel` | modèle de `/etc/cron.d/w3panel` | 0644 |
| `/etc/logrotate.d/w3panel` | rotation des journaux nginx de premier niveau et de ModSecurity | 0644 |
| `/etc/apt/apt.conf.d/15w3panel-update-stamp`, `90w3panel-nginx-modules`, `91w3panel-php-fpm` | crochets d'apt | 0644 |
| `/etc/bashrc/bashrc` | shell interactif des comptes des sites (nvm, locale) | 0644 |
| `/usr/lib/sysctl.d/60-w3panel.conf` | `fs.protected_hardlinks = 1`, `fs.protected_symlinks = 1` | 0644 |
| `/usr/share/w3panel/adminer/` | `adminer.php` (version figée), `index.php` (extension), `LICENSE` | 0644 |
| `/usr/share/w3panel/waf/` | règles OWASP CRS et extensions d'exclusion, configuration de base | posé par `stage-rules.sh` |
| `/usr/share/w3panel/system/nginx-w3panel.conf`, `proftpd-w3panel.conf` | configurations posées par `w3panel-install` et remises par `w3panel-setup` | 0644 |
| `/usr/share/w3panel/console/bashrc` | démarrage de bash dans la console d'un site | 0644 |
| `/usr/share/w3panel/suspended/index.html` | page servie aux visiteurs d'un site suspendu | 0644 |
| `/usr/share/w3panel/resources/` | squelettes, modèles de vhost, blocs nginx, contrôleurs du cache de pages (`resources/` du dépôt) | lecture pour tous |
| `/usr/share/doc/w3panel/` | `README.md`, `doc_installation.md`, `docs/fr/api/doc_api-rest.md`, `copyright`, `licenses/xterm*.LICENSE` | 0644 |

Fichiers et dossiers créés sur la machine (par `w3panel-install`, `w3panel-setup` ou le panneau) :

| Chemin | Contenu | Propriétaire, mode |
|---|---|---|
| `/etc/w3panel/` | configuration | `root:wpanel` 0751 |
| `/etc/w3panel/app_secret` | secret applicatif (chiffre les secrets en base) | `root:wpanel` 0640 |
| `/etc/w3panel/redis/`, `php-forbidden-extensions` | réglages des Redis des sites, extensions PHP interdites | `root` 0755, 0644 |
| `/etc/w3panel/php-fpm/<version>/…`, `php-fpm-main/`, `app-ports/`, `clamav/` | pools des sites, réglages du maître PHP-FPM par site, ports des applications, configuration de ClamAV (écrits par `w3panel-root` et les scripts root) | **Non vérifié** : modes exacts de chaque fichier |
| `/opt/w3panel/` | dossier de `wpanel` (données du panneau) | `wpanel:wpanel` 0750 |
| `/opt/w3panel/htdocs/app/data/` | `db.sq3` (base du panneau), `w3panel-api.sq3` (base de l'API), `setup_token` | dossier 0750 ; jeton 0600 ; **Non vérifié** : mode des bases à leur création |
| `/opt/w3panel/htdocs`, `htdocs/app`, `htdocs/app/files`, `htdocs/app/files/public` | dossiers du panneau | `wpanel` 0755 |
| `/opt/w3panel/htdocs/app/files/var` | jetons d'autologin (`app.autologin_token_dir`) | `wpanel` 0750 |
| `/opt/w3panel/services/nginx/ssl-certificates/` | `cert.crt` (0644), `private.key` (0640), `custom-domain.crt/.key` | `wpanel` 0750 |
| `/opt/w3panel/services/nginx/basic-auth/` | `credentials` (authentification HTTP du panneau) | `wpanel` 0750 |
| `/opt/w3panel/backups/` | copies quotidiennes `db-AAAAMMJJ-HHMMSS.sq3` (et `api/`) | `wpanel` 0750 |
| `/opt/w3panel/.config` | configuration propre à `wpanel` | `wpanel` 0700 |
| `/home/wpanel` | lien vers `/opt/w3panel` (serveurs installés avant la 0.8.0) | lien `root:root` |
| `/var/lib/w3panel/` | état root : `acme/` (défis HTTP-01 du domaine du panneau), `nginx.lock`, `ftp-users.lock` (`root:wpanel` 0660), `site-locks/` (`root:wpanel` 0770), `pre-update/` (copie avant mise à jour, 0700), marqueurs | `root` 0755 |
| `/var/lib/w3panel-acmedns/` | état du serveur ACME-DNS (`state.json`) | `StateDirectory` de l'unité, 0700 |
| `/var/lib/w3panel-adminer/` | sessions et fichiers temporaires d'Adminer | `StateDirectory` de l'unité, 0700 |
| `/var/log/w3panel/nginx/` | journaux nginx (un sous-dossier `root:<site>` 0750 par site) | `root` 0755 |
| `/var/log/w3panel/modsecurity/` | journaux d'audit du pare-feu applicatif | **Non vérifié** : créé par `w3panel-nginx-modules` |
| `/var/log/w3panel-update.log` | sortie de la phase critique des mises à jour | `root` 0600 |
| `/etc/nginx/conf.d/w3panel.conf` | réglages nginx de W3Panel, `map` du cache, serveur par défaut | `root` 0644 |
| `/etc/nginx/ssl-certificates/`, `basic-auth/`, `cloudflare/` | certificats des sites, identifiants des sites, plages de Cloudflare | 0750 `root`, 0750 `root:www-data`, 0755 |
| `/etc/proftpd/conf.d/w3panel.conf`, `w3panel-ftp.passwd`, `w3panel-ftp.group` | configuration FTP, comptes FTPS | 0644, 0600 |
| `/etc/ssh/w3panel-keys/` | clés SSH des comptes des sites | `root` 0755 |
| `/etc/cron.d/w3panel` | tâches planifiées | `root` 0644 |

## Comptes et groupes système

Créés par `w3panel-setup` (`useradd --system`, `groupadd --system`), jamais supprimés par le paquet :

| Compte ou groupe | Type | Rôle |
|---|---|---|
| `wpanel` | compte, groupe propre, shell `/usr/sbin/nologin`, dossier `/opt/w3panel` | identité du panneau, de l'API, de `w3paneld` et de la CLI ; membre de `w3panel-adminer`, `w3panel-acmedns`, `w3proc` |
| `w3panel-adminer` | compte, groupe propre, dossier `/nonexistent` | PHP-FPM d'Adminer ; son groupe donne accès au socket |
| `w3panel-acmedns` | compte, groupe propre, dossier `/nonexistent` | serveur ACME-DNS |
| `w3panel-sites` | groupe | comptes gérés par le panneau ; rempli par `w3panel-root` seul ; borne les droits sudo de `wpanel` |
| `w3panel-site-owners` | groupe | comptes des sites |
| `w3panel-site-shell`, `w3panel-site-sftp`, `w3panel-site-password` | groupes | connexion SSH, SFTP et mot de passe permis (blocs `Match` de sshd) |
| `w3panel-ftps`, `w3panel-ftps-plain` | groupes | comptes FTPS des sites, FTP en clair |
| `ftp-user`, `w3panel-ftp-plain`, `w3panel-sftp` | groupes | comptes FTP et SFTP créés par les anciennes versions |
| `w3proc` | groupe | voit tous les processus malgré `hidepid` ; `wpanel` et `polkitd` (s'il existe) en sont membres |

Comptes utilisés sans être créés par le paquet : `www-data` (nginx de la distribution ; groupe des sockets des
applications), `clamav` (antivirus), `root`. Chaque site a son propre compte Linux, créé par `w3panel-root` (voir
`../modules/doc_sites.md`).

## Services systemd

Unités livrées dans `/lib/systemd/system` (`packaging/systemd/`) :

| Unité | Identité | Rôle | Activation |
|---|---|---|---|
| `w3panel.service` | `wpanel` | panneau, `w3panel --config /etc/w3panel/config.toml serve`, HTTPS sur `:8443` ; `TimeoutStopSec=70`, `MemoryHigh=50%`, `MemoryMax=75%` | activé et redémarré par `w3panel-setup` |
| `w3paneld.service` | `wpanel` | démon de mesures ; sans réseau (`PrivateNetwork=yes`), écrit seulement dans `htdocs/app/data` | activé et redémarré par `w3panel-setup` |
| `w3panel-adminer.service` | `w3panel-adminer` | PHP-FPM d'Adminer (`/usr/lib/w3panel/php-fpm`), socket `/run/w3panel-adminer/php-fpm.sock`, `ProtectHome=yes` | activé par `w3panel-setup`, redémarré si un PHP-FPM avec `mysqli` existe |
| `w3panel-api.service` | `wpanel` | API REST, `w3panel-api … serve`, `:8444` ; `TimeoutStopSec=360` | jamais activé d'office (voir `../api/doc_api-rest.md`) ; redémarré s'il est activé ou s'il tournait |
| `w3panel-acmedns.service` | `w3panel-acmedns` | serveur ACME-DNS, `CAP_NET_BIND_SERVICE` (port 53), socket `/run/w3panel-acmedns/api.sock` | activé depuis Paramètres > ACME-DNS ; `try-restart` par `w3panel-setup` |
| `w3panel-clamd.service`, `w3panel-clamav-relay.service` | `clamav` | démon ClamAV (`/etc/w3panel/clamav/clamd.conf`) et relais vers `/run/w3panel-clamav/clamd.sock` | piloté par `w3panel-clamav` selon le mode de l'antivirus |
| `w3panel-php-fpm@.service` | maître root (`w3panel-php-fpm`), processus sous le compte du site | PHP-FPM d'un site, instance `<version>-<clé>`, pool `/etc/w3panel/php-fpm/<version>/<clé>.conf` ; `MemoryMax=1G`, `CPUQuota=100%`, `TasksMax=200` par défaut | modèle ; l'unité propre à chaque site est écrite dans `/etc/systemd/system` |
| `w3panel-redis@.service` | compte du site | Redis d'un site, socket `/run/w3panel-redis/<compte>/redis.sock`, `ConditionPathExists=/etc/w3panel/redis/%i.conf` | idem |
| `w3panel-app@.socket`, `w3panel-app@.service` | socket `root:www-data`, relais sous le compte du site | porte d'une application Node.js ou Python en mode socket (`/run/w3panel-app/<compte>.sock` → `/home/<compte>/run/app.sock`) | idem |
| `w3panel-app-port@.socket`, `w3panel-app-port@.service` | compte du site | même porte en mode port, relais `w3panel app-port-relay --port ${APP_PORT}` (fichier `/etc/w3panel/app-ports/<compte>`) | activé par site ; arrêté au retrait du paquet |
| `w3panel-adminer-sqlite@.service` | compte du site | Adminer SQLite d'un site (`/etc/w3panel/adminer-sqlite-fpm.conf`), sans réseau IP | activé par site |

Les modèles des unités des sites sont aussi intégrés à `w3panel-root` (`packaging/systemd/units.go`) : l'unité propre
de chaque site, dans `/etc/systemd/system`, n'appartient pas au paquet, ce qui permet aux sites de continuer à tourner
une fois W3Panel retiré. Durcissement de chaque unité : voir `../securite/doc_securite.md`.

Sur un systemd qui impose `NoNewPrivileges` avec les options de durcissement (constaté avec le systemd 252 de Debian 12 : sudo refuse alors tout),
`w3panel-setup` pose `/etc/systemd/system/w3panel.service.d/w3panel-systemd-compat.conf` (et de même pour
`w3panel-api`), qui coupe ces options, puis redémarre le panneau.

## Tâches planifiées, logrotate, sudoers, crochets d'apt, sysctl

### cron

`/etc/cron.d/w3panel` (modèle `packaging/cron/w3panel`), tâches sous `wpanel`, sortie envoyée au journal
(`journalctl -t w3panel-cron`) :

| Horaire | Commande |
|---|---|
| `*/5 * * * *` | `wpanelctl monitor:check`, `logs:watch`, `quota:check`, `antivirus:scan --queued` |
| `0 */8 * * *` | `wpanelctl announcement:check` |
| `30 1 * * 1-6` / `30 1 * * 0` | `wpanelctl antivirus:scan` / `antivirus:scan --full` |
| `10 1 * * *` | `wpanelctl antivirus:signatures:update` |
| `10 3 * * *` | `wpanelctl monitoring:data:clean` |
| `15 3 * * *` | `wpanelctl db:backup --retentionPeriod=7` (dumps des bases des sites) |
| `40 3 * * *` | `w3panel … metrics site-disk` |
| `50 3 * * *` | `wpanelctl antivirus:quarantine:purge` |
| `15 4 * * *` | `w3panel … db backup --dir /opt/w3panel/backups --keep 3` |
| `25 4 * * *` | `wpanelctl site:web-access:apply` |
| `30 4 * * *` | `w3panel … db purge-events --keep-days 365` |
| `35 4 * * *` | `wpanelctl ftps:users:sync` |
| `40 4 * * *` | `wpanelctl cron:files:sync` |
| `5 5 * * *` | `wpanelctl nginx:config:check` |
| `15 5 * * *` | `wpanelctl lets-encrypt:renew:certificates --delay=true` |
| `45 5 * * *` | `wpanelctl ftps:certificate:refresh` |
| `15 6 * * *` | `wpanelctl vhost-templates:import --delay=true` |
| `20 6 * * *` | `wpanelctl cloudflare:update:ips --delay=true` |
| `25 6 * * *` | `wpanelctl app:clean-up:sessions` |
| `5 7 * * *` | `wpanelctl tasks:check` |
| 1, 3, 6, 12, 24 h | `hetzner:snapshot:create`, `vultr:snapshot:create` (sans 1 h), `do:snapshot:create`, `aws:image:create`, `gce:snapshot:create`, `zfs:snapshot:create --frequency=N` ; sans effet hors du fournisseur configuré |

Les tâches lourdes passent par `nice -n 10 ionice -c2 -n7`. Les tâches propres à l'administrateur vont dans
`/etc/cron.d/w3panel-local`, que rien ne touche. La sauvegarde distante a son propre fichier,
`/etc/cron.d/wpanel-rclone`, écrit par le panneau (Admin > Backups). Les fichiers cron des sites sont décrits dans
`../modules/doc_sites.md`.

### logrotate

`/etc/logrotate.d/w3panel` : `/var/log/w3panel/nginx/*.log` (quotidien, 7 rotations, compression, rechargement
de nginx) et `/var/log/w3panel/modsecurity/*.log` (quotidien, 7 rotations, `copytruncate`). Chaque site a son propre
fichier `/etc/logrotate.d/<compte>`, tiré de `resources/etc/logrotate/template`.

### sudoers

`/etc/sudoers.d/w3panel` (`packaging/sudoers/w3panel`) :

- `wpanel` peut lancer en root, sans mot de passe, la liste fermée `W3PANEL_ROOT_COMMANDS` (`w3panel-chown-tree`,
  `w3panel-root` et les scripts de `/usr/lib/w3panel/libexec`) ; elle doit rester identique à
  `system.RootPrograms()` (`TestSudoersMatchesAllowlist`) ;
- `wpanel` peut lancer `W3PANEL_USER_COMMANDS` (dont `bash`) sous l'identité d'un membre de `w3panel-sites`
  seulement, jamais `root` ni `wpanel` ;
- tout compte local peut lancer `/usr/bin/wpanelctlWrapper` en root ; la CLI filtre ensuite les commandes d'après
  `SUDO_USER`.

Le modèle de sécurité de ces règles est décrit dans `../securite/doc_securite.md` et `../modules/doc_systeme-root.md`.

### Crochets d'apt

| Fichier | Déclencheur | Action |
|---|---|---|
| `15w3panel-update-stamp` | `apt-get update` réussi | `touch /var/lib/apt/periodic/update-success-stamp` (âge des listes affiché par Paramètres > Applications) |
| `90w3panel-nginx-modules` | après chaque passage de dpkg | `w3panel-nginx-modules sync` (règles du pare-feu applicatif recontrôlées) |
| `91w3panel-php-fpm` | après chaque passage de dpkg | `w3panel-php-fpm restart-updated` (PHP-FPM des sites dont le programme a changé) |

Aucun ne fait échouer apt (`|| true`).

## Démarrer et arrêter

`w3panel-setup` démarre les services dans cet ordre : `daemon-reload`, `try-restart w3panel-acmedns`,
`enable w3paneld w3panel-adminer w3panel`, `restart w3paneld`, `restart w3panel-adminer` et
`try-restart w3panel-adminer-sqlite@*` (si un PHP-FPM d'Adminer existe), `restart w3panel`, puis
`restart w3panel-api` s'il est activé ou s'il tournait avant les migrations.

À la main :

```sh
systemctl restart w3panel w3paneld          # après une modification de config.toml
systemctl restart w3panel-api                  # si l'API est activée
systemctl stop w3panel w3panel-api w3paneld
systemctl enable --now w3panel-api             # mise en service de l'API (api/doc_api-rest.md)
```

`w3panel.service` a `KillMode=mixed` et `TimeoutStopSec=70` : à l'arrêt, les requêtes et tâches de fond sont
annulées au bout de `server.shutdown_timeout_secs`, puis leurs retours arrière sont attendus (`internal/lifecycle`).
Arrêter le panneau n'arrête aucun site : nginx, les PHP-FPM, les Redis et les applications des sites continuent.

## Mettre à jour

### Par `w3panel-update` (voie normale)

```sh
sudo w3panel-update
sudo w3panel-update --version X.Y.Z
```

`/usr/sbin/w3panel-update` (`packaging/bin/w3panel-update`) est posée par le paquet. Rien de téléchargé n'est lancé avant
d'être vérifié : elle lit `LATEST` (ou `--version`), refuse une version plus ancienne que celle installée, contrôle la
signature de `SHA256SUMS` avec les clés **déjà installées** (`/usr/share/w3panel/keys/*.pub`), vérifie que ces empreintes
sont bien celles de la version demandée, puis l'empreinte du script `install` de cette version, et le lance avec
`--update`. Elle passe `--no-rollback`, `--no-wait` et `--wait-timeout=` au script. `W3PANEL_RELEASE_URL` désigne un
miroir : les mêmes clés restent exigées.

### Par le script d'amorçage (versions sans `w3panel-update`)

```sh
curl -fsSL https://w3panel.siladel.fr/release/install | sudo bash -s -- --update
```

Le script vérifie lui aussi la signature, mais avec les clés qu'il porte : rien ne prouve d'où il vient. À n'utiliser
que sur un serveur dont le paquet n'a pas encore la commande.

Serveurs en 0.39.0 : la même commande les passe une fois sous les noms W3Panel (nouveau paquet, comptes, chemins,
services et tables renommés, sans retour arrière automatique), par `w3panel migrate-name`, lancé en premier par
`w3panel-setup` (`internal/legacyname`). Elle ne se lance que si le serveur porte encore un dossier de configuration ou de données
sous l'ancien nom, un compte système (UID inférieur à 1000) de l'ancien produit ou un état inachevé : le compte d'un site dont le nom
ressemble à un ancien nom ne la déclenche pas. Copie de sécurité dans `/var/backups/w3panel-avant-0.40.0` ; étapes notées dans
`/var/lib/w3panel-migrate-name/etat` : après un échec, corriger la cause puis relancer `/usr/lib/w3panel/w3panel-setup`
(ou `dpkg --configure -a`), la migration reprend à l'étape interrompue. Les fichiers des sites ne sont jamais réécrits :
si un site a son Redis, l'ancien chemin des sockets reste valable par un lien (`/etc/tmpfiles.d/w3panel-legacy-redis.conf`),
pour les applications qui l'ont recopié.
`w3panel-setup` remplace ensuite l'ancienne adresse par défaut de `version_check_url`.

### Déroulement d'une mise à jour

Refus : paquet `w3panel` absent ou non configuré ; version demandée plus ancienne que celle installée
(`dpkg --compare-versions`) ; même version : sortie sans rien faire. `w3panel-install` n'est pas relancé : versions
de PHP, configuration de nginx et de ProFTPD hors du paquet ne sont pas réinstallées.

Déroulement (`update_with_rollback` dans `packaging/release-site/install`) :

1. **Ancien paquet** : celui de la version installée est téléchargé depuis le même site et vérifié par `SHA256SUMS` et
   sa signature ; introuvable ou non signé : refus (sauf `--no-rollback`, qui supprime copie et retour arrière).
2. **État de départ** (`healthy`) : paquet configuré à la version attendue ; `w3panel`, `w3paneld` et `nginx`
   actifs, `w3panel-api` aussi s'il est activé ; `nginx -t` ; `/healthz` en 200 (15 essais). En échec : refus.
3. **Attente des tâches** : verrou `remote-backup.lock` à côté de la base (sauvegarde ou restauration distante),
   `w3panel-api jobs active` (si l'API tourne ; nombre illisible = occupé), unités transitoires `w3panel-php`,
   `w3panel-postgresql`, `w3panel-clamav` actives. 1800 s au plus (`--wait-timeout`), `--no-wait` n'attend pas.
   Dépassé : abandon sans rien changer.
4. **Copie** : `rm -rf /var/lib/w3panel/pre-update`, puis ancien paquet et copies cohérentes des bases du panneau et
   de l'API (`w3panel db snapshot` du **nouveau** paquet, sous `wpanel`, `VACUUM INTO`, services en marche), avec le
   propriétaire et le mode d'origine de chaque base (`<base>.owner`) et la version (`VERSION`).
5. **Phase critique** : `INT`, `TERM`, `HUP` et `PIPE` ignorés, sortie doublée dans `/var/log/w3panel-update.log`.
   `apt-get install --no-install-recommends -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold` du
   paquet, avec au besoin `proftpd-mod-crypto`, `libnginx-mod-http-cache-purge`, `php<v>-sqlite3` (PHP d'Adminer) et
   `varnish-` (désinstallation). Le `postinst` relance `w3panel-setup` (migrations, chiffrement des secrets, synchronisations, services). Puis
   `healthy` pour la nouvelle version.
6. **Succès** : Composer de la distribution installé s'il manque (hors transaction, un échec n'est qu'un avertissement).
7. **Échec** : `systemctl stop w3panel w3panel-api w3paneld`, bases remises (fichiers `-journal`, `-wal`,
   `-shm` retirés, écriture sous `wpanel`), ancien paquet réinstallé avec `--allow-downgrades`, `healthy` pour
   l'ancienne version. Sortie en code 1 dans tous les cas : « mise à jour annulée : W3Panel X rétabli » ou « retour
   arrière incomplet » (copies laissées dans `/var/lib/w3panel/pre-update`, services relancés). Toute sortie
   imprévue pendant la phase critique relance les services du panneau.

Le retour arrière ne remet pas ce que `w3panel-setup` de la nouvelle version a écrit hors du paquet (vhosts, pools,
configuration de nginx, de sshd, de ProFTPD), ni les paquets ajoutés, ni les écritures faites en base entre la copie et
le retour arrière (L239, [doc_limites-et-constats.md](../developpement/doc_limites-et-constats.md)).

### Migrations

`w3panel db migrate` applique les migrations de `internal/store/sql/` non encore appliquées (ajouts seulement ; 0049
est la dernière à ce jour) puis celles des modules activés. Le panneau refuse de démarrer s'il reste une migration en
attente ou si le schéma diffère de façon bloquante (`internal/app/app.go`, `store.Pending`, `store.Check`). Détail :
`../donnees/doc_modele-donnees.md`.

### Autres voies

- À la main : `apt install ./w3panel_<version>_<arch>.deb` ; dpkg demande quoi faire des fichiers de configuration
  modifiés ; aucune copie ni retour arrière ; Varnish reste installé (arrêté).
- Depuis le poste de développement : `packaging/deploy-ssh.sh utilisateur@serveur --update` (`apt install --reinstall`,
  même version acceptée, fichiers de configuration gardés).
- Ne pas relancer `w3panel-install` pour mettre à jour : il réinstallerait les versions de PHP par défaut et
  réécrirait la configuration de nginx et de ProFTPD.

## Revenir à une version précédente

Le script d'amorçage refuse toute version plus ancienne (« retour en arrière refusé ») : le seul retour arrière prévu
est celui, automatique, d'une mise à jour qui échoue. Après une mise à jour réussie, `/var/lib/w3panel/pre-update`
contient encore l'ancien paquet et la copie des bases (jusqu'à la mise à jour suivante).

Un retour manuel consisterait à arrêter les services, remettre les bases de `pre-update` avec leur propriétaire et leur
mode, puis `apt-get install --allow-downgrades ./<ancien paquet>`, comme le fait l'étape 7. Remettre ces bases est
indispensable pour revenir avant le chiffrement des secrets : l'ancienne version ne sait pas lire les valeurs `enc:…`
(double authentification refusée, plus de renouvellement des certificats, hébergeurs injoignables). **Non vérifié** : aucune
procédure ni aucun essai de ce retour manuel n'existe dans le dépôt. Un ancien binaire démarre sur une base plus récente
tant que les écarts ne sont que des tables, colonnes ou index en plus (`store.Check` les classe en « info »), mais les
données écrites par la nouvelle version ne sont pas garanties.

## Désinstaller

| Commande | Effet |
|---|---|
| `apt remove w3panel` | `prerm` puis `postrm remove` (voir [Scripts du paquet](#scripts-du-paquet)) : services du panneau arrêtés et désactivés, règles du pare-feu applicatif retirées de nginx, `/etc/cron.d/w3panel` retiré ; les fichiers du paquet partent, les fichiers de configuration restent |
| `apt purge w3panel` | en plus : fichiers de configuration du paquet retirés par dpkg ; `app_secret` retiré seulement s'il n'existe plus aucune base ni copie de base ; `/etc/w3panel` retiré s'il est vide |

Restent en place après un `purge` : `/opt/w3panel` (bases, certificats, copies), `/var/lib/w3panel`,
`/var/lib/w3panel-acmedns`, `/var/log/w3panel`, les comptes et groupes système, les comptes et fichiers des
sites, leurs unités dans `/etc/systemd/system` (les sites continuent de tourner), nginx et ses vhosts, MariaDB, la
configuration de sshd (`/etc/ssh/sshd_config.d/w3panel-sftp.conf`, `/etc/ssh/w3panel-keys`) et de ProFTPD
(`/etc/proftpd/conf.d/w3panel.conf`, `w3panel-tls.conf`, fichiers des comptes FTPS), `/etc/cron.d/wpanel-rclone`,
les dépôts APT ajoutés. S'arrêtent avec le panneau : renouvellement des certificats, sauvegardes et autres tâches
planifiées, pare-feu applicatif, applications en mode port, relance des PHP-FPM après une mise à jour de PHP.

Pour tout effacer : supprimer `/opt/w3panel` puis `/etc/w3panel` (le secret ne sert qu'avec la base).

## Reprendre un serveur perdu

Sur une machine neuve, avec le paquet de la même version, l'archive système de la sauvegarde distante
(`<date>/<heure>/system/w3panel-system.tar.age`) et la clé privée `age` :

```sh
systemctl stop w3panel w3panel-api
rclone cat remote:<chemin>/system/w3panel-system.tar.age | age -d -i cle.txt > system.tar
tar -C / -xpf system.tar etc var          # /etc/w3panel, certificats, ACME-DNS, liste des paquets PHP
# databases/db.sq3 et databases/w3panel-api.sq3 vers /opt/w3panel/htdocs/app/data/ (wpanel, 0600)
/usr/lib/w3panel/w3panel-setup
/usr/lib/w3panel/w3panel-rebuild < cle.txt      # --no-restore : sites recréés vides
```

`w3panel-rebuild` (`packaging/w3panel-rebuild`, root) : nouveau mot de passe du compte MariaDB `w3panel` (et
du rôle PostgreSQL s'il est enregistré), versions et extensions de PHP de l'ancien serveur installées d'après
`/var/lib/w3panel/php-packages.list`, puis `wpanelctl host:rebuild` (`internal/hostrebuild`), qui recrée et restaure
chaque site et peut être relancé pour reprendre un passage interrompu (journal `host_rebuild_journal` dans la table
`config`). Code de sortie 1 si un paquet PHP a échoué. Le détail de l'archive système et de la
restauration est dans [../modules/doc_sauvegardes.md](../modules/doc_sauvegardes.md) (limites L362, L380).

## Vérifier le bon fonctionnement

| Contrôle | Commande |
|---|---|
| État du paquet | `dpkg-query -W -f='${Status} ${Version}\n' w3panel` (attendu : `install ok installed 0.65.0`) |
| Services | `systemctl is-active w3panel w3paneld w3panel-adminer nginx` |
| Panneau | `curl -sk -o /dev/null -w '%{http_code}\n' https://127.0.0.1:8443/healthz` (attendu : `200` ; sans session ni authentification HTTP) |
| Configuration | `sudo -u wpanel w3panel --config /etc/w3panel/config.toml config check` (lit le secret et le certificat) |
| Certificat | `sudo -u wpanel w3panel --config /etc/w3panel/config.toml tls check` (code 3 : certificat expiré) |
| Base | `sudo -u wpanel w3panel --config /etc/w3panel/config.toml db check` |
| nginx | `nginx -t` ; `/usr/lib/w3panel/libexec/w3panel-nginx-modules status` (`crs=<version>`, `rules=unused`, `rules=unavailable`) |
| sudo | `visudo -cf /etc/sudoers.d/w3panel` |
| hidepid | `/usr/lib/w3panel/libexec/w3panel-root proc status` |
| Dépôts | `w3panel repos check` (`--all` : tous les systèmes du catalogue) |
| Journaux | `journalctl -u w3panel`, `-u w3paneld`, `-u w3panel-api`, `-u w3panel-adminer`, `-t w3panel-cron` ; mise à jour : `/var/log/w3panel-update.log` |

Essais automatisés sans toucher la machine : `go test ./packaging/` lance `w3panel-install`, `w3panel-setup`,
`w3panel-rebuild`, le script d'amorçage et les scripts du paquet sur un faux système de fichiers
(`W3PANEL_TEST_ROOT`, `W3PANEL_TEST_BIN`) ; voir `../developpement/doc_developpement.md`.
