<div align="center">

# W3Panel

**Panneau d'hébergement web pour serveurs Debian 13 et Ubuntu 26.04, écrit en Go.**

[![CI](https://github.com/Goldron/w3panel/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Goldron/w3panel/actions/workflows/ci.yml)
[![Version](https://img.shields.io/badge/version-0.39.0-blue)](https://github.com/Goldron/w3panel/releases/tag/w3panel-v0.39.0)
[![Go](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)](W3Panel/go.mod)
![Licence](https://img.shields.io/badge/licence-non_publiée-lightgrey)

[![Debian](https://img.shields.io/badge/Debian-13-A81D33?logo=debian&logoColor=white)](#systèmes-pris-en-charge)
[![Ubuntu](https://img.shields.io/badge/Ubuntu-26.04_LTS-E95420?logo=ubuntu&logoColor=white)](#systèmes-pris-en-charge)
![Architectures](https://img.shields.io/badge/arch-amd64_%7C_arm64-555)
![nginx](https://img.shields.io/badge/nginx-HTTP%2F3-009639?logo=nginx&logoColor=white)
![PHP](https://img.shields.io/badge/PHP-5.6--8.5-777BB4?logo=php&logoColor=white)
![MariaDB](https://img.shields.io/badge/MariaDB-11.8-003545?logo=mariadb&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-18-4169E1?logo=postgresql&logoColor=white)

![OWASP CRS](https://img.shields.io/badge/OWASP_CRS-4.30.0-000000?logo=owasp&logoColor=white)
![ClamAV](https://img.shields.io/badge/antivirus-ClamAV-5C2D91)
![Let's Encrypt](https://img.shields.io/badge/Let's_Encrypt-HTTP--01_%7C_DNS--01-003A70?logo=letsencrypt&logoColor=white)
[![OpenAPI](https://img.shields.io/badge/API-OpenAPI_3.1-6BA539?logo=openapiinitiative&logoColor=white)](W3Panel/docs/doc_api.md)
![Langues](https://img.shields.io/badge/langues-33-informational)

Sites PHP, WordPress, Node.js, Python, statiques et proxy inverse · MariaDB et PostgreSQL · Let's Encrypt · cache de pages nginx · pare-feu applicatif · antivirus · API REST · CLI

[Installation](#installation) · [Fonctionnalités](#fonctionnalités) · [Sécurité](#sécurité) · [Architecture](#architecture) · [Documentation](#documentation) · [Développement](#développement)

</div>

---

## Présentation

W3Panel administre un serveur d'hébergement depuis un navigateur, une API REST ou la ligne de commande. Il crée les sites de bout en bout : compte Linux, vhost nginx, pool PHP-FPM, base de données, certificat, cache.

Il propose aussi :
- une API REST ;
- une CLI ;
- un démon de mesures ;
- MariaDB et PostgreSQL ;
- l'installation des versions de PHP et de leurs extensions depuis le panneau ;
- la mise à jour des applications du serveur depuis le panneau ;
- un Redis propre à chaque site ;
- des limites de mémoire, de processeur et de processus par site ;
- des alertes sur l'état du serveur (disque, mémoire, services) et une sonde de disponibilité des sites ;
- un antivirus ClamAV facultatif ;
- un modèle de privilèges resserré.

Depuis la 0.40.0, tout porte le nom W3Panel : paquet Debian et programmes `w3panel`, services, chemins (`/opt/w3panel`, `/etc/w3panel`), compte `wpanel`, commande `wpanelctl`, module Go `w3panel`, dossier `W3Panel/` du dépôt. Un serveur installé avant (projet sous son ancien nom) passe une fois sous ces noms par la commande de mise à jour habituelle : voir [`W3Panel/docs/doc_passage-w3panel.md`](W3Panel/docs/doc_passage-w3panel.md).

Le panneau est **un seul binaire qui sert lui-même HTTPS** sur le port 8443, sans nginx devant. Toutes ses ressources (gabarits, CSS, JavaScript, traductions) sont intégrées au binaire.

> **État** : version **0.40.0** (8 déc. 2026, non publiée) : tout sous le nom W3Panel (paquet, programmes, services, chemins, compte `wpanel`, commande `wpanelctl`), passage depuis la 0.39.0 par la commande de mise à jour ; 0.39.0, publiée le 7 déc. 2026 : module MCP : jeton en lecture seule (case cochée d'office), interface traduite dans toutes les langues ; 0.38.0 : module MCP : bases de données du site (avec sauvegarde avant toute modification), journaux, vhost (gestionnaires), informations du site, version de Node.js et Redis ; module Git : dépôt local du site envoyé vers le dépôt du client (push, pull, retour arrière), onglet Git en deux zones ; 0.37.0 : module MCP : l'assistant ne peut plus supprimer le site et ne fait que baisser les droits ; 0.36.1 : accordéon « Sites » par module dans la page Modules ; 0.36.0 : module MCP (fichiers d'un site ouverts à un assistant IA comme Claude Code, par jeton propre au site), alertes fiables (envois repris, problèmes suivis), suspension des sites ; 0.35.0 : suivi automatique des actions des sites, adresse du visiteur lue derrière le proxy de Cloudflare ; 0.34.0 : bases SQLite3 existantes liées à un site et ouvertes dans Adminer ; 0.33.1 : choix du dossier des actions des sites dans une liste ; 0.33.0 : Login Protection (protections natives des connexions au lieu de Fail2ban), commandes après la mise à jour Git, actions personnalisées des sites, Paramètres avec la navigation des sites. Historique des versions : [`doc_avancement.md`](W3Panel/docs/doc_avancement.md).
> Les constats élevés du dernier audit global (3 déc. 2026 au soir) sont corrigés depuis la 0.30.0, sauf l'absence d'essai de bout en bout.
> Le projet a été essayé sur de vraies machines, sous Debian 13 et Ubuntu 26.04 (amd64), y compris la reprise complète d'un serveur depuis sa sauvegarde distante (4 déc. 2026).
> Les sites créés avant la 0.6.8 gardent leurs droits (770 et 660) et leurs anciens comptes SSH, SFTP et FTP tant qu'un administrateur ne les convertit pas en un seul compte par site.
> Il est encore jeune : gardez des sauvegardes. Les limites connues sont listées dans [`doc_limites-et-constats.md`](W3Panel/docs/doc_limites-et-constats.md).

---

## Fonctionnalités

**Sites**
- Types : PHP, statique, Node.js (nvm), Python et proxy inverse.
- Douze modèles de vhost : WordPress, Laravel, Symfony, Drupal, Joomla, CodeIgniter 4, Jelix…
- Installation de WordPress par WP-CLI, multisite compris.
- Création avec retour arrière : si une étape échoue, les étapes déjà faites sont défaites, et le site n'est enregistré en base qu'à la fin, en une seule transaction.
- Réglages PHP par site, éditeur de vhost validé par `nginx -t`, journaux, tâches cron.
- Un compte Linux par site, propriétaire des fichiers : c'est le seul qui se connecte en SSH ou SFTP (clé SSH, mot de passe en option par site). nginx lit les sites par des ACL ; fichiers en 640 et dossiers en 750 au plus (le propriétaire garde l'exécution dans `~/.nvm`, `node_modules` et les dossiers `bin`), `.ssh` en 700.
- FTPS par des comptes propres au site (`<compte>.ftp` et jusqu'à 19 autres), chacun enfermé dans un dossier de la racine web, avec des mots de passe tous différents. Informations de connexion affichées après l'enregistrement, mot de passe visible une seule fois.
- Compte Linux du site, bases et utilisateurs SQL nommés librement (6 à 12 caractères) ; les fichiers du site (vhost, pool, journaux) portent le nom du compte, qui ne change pas avec le domaine.
- Plusieurs domaines pour un même site : jusqu'à 10 domaines associés, servis par le site ou redirigés en 301 vers le domaine principal, couverts par le même certificat ; un domaine associé peut devenir le domaine principal (« Make primary »). Aussi par l'API et `wpanelctl`.
- Accès de chaque site réglé par l'administrateur : SSH/SFTP activé ou non, mot de passe permis ou non, FTP en FTPS, en clair ou fermé. Le panneau prévient quand le pare-feu ferme les ports du FTP.
- Redis propre au site, à la demande : instance lancée sous le compte du site, joignable seulement par un socket Unix ; limite mémoire fixée par l'administrateur.
- Gestionnaire de fichiers, dont chaque opération s'exécute sous le compte du site.
- Module Git, à activer dans la page Modules, site par site : dépôt GitHub, GitLab, Bitbucket ou serveur personnel, public (HTTPS) ou privé (clé SSH Ed25519 propre au site, passphrase facultative) ; clone ou reprise d'un dépôt présent, branche par défaut lue sur le dépôt, mise à jour en avance rapide seulement, retour arrière avec aperçu, historique ; git toujours lancé sous le compte du site, jamais en root ; aussi par l'API et `wpanelctl`.
- Module Console, désactivé par défaut et permis site par site : terminal Bash du site dans le navigateur, sous le compte du site (jamais root), dans une unité systemd confinée ; durée et nombre de sessions limités, rien n'est enregistré par le panneau.
- Outils de construction : Composer installé sur le serveur ; Node.js et npm sur un site PHP, à choisir dans ses réglages (installés par nvm sous le compte du site), pour `npm install` ou `npx vite build` dans la console et en SSH.

**PHP et bases de données**
- PHP 5.6 à 8.5, installé et retiré depuis le panneau. L'administrateur choisit les versions proposées à la création des sites. Pour chaque version, il installe ou désinstalle les extensions du dépôt et peut en désactiver pour PHP-FPM ; il peut aussi interdire une extension dans toutes les versions.
- Un PHP-FPM par site (son propre service), avec `open_basedir` limité aux dossiers du site et des fichiers temporaires propres au site, et des limites de mémoire, de processeur et de processus posées par systemd, réglables dans Paramètres > Resources ; quotas de disque par site, à activer serveur par serveur (seuil, limite dure à 10 % au-dessus, marge de 7 jours).
- MariaDB 11.8, et PostgreSQL 18 installable depuis le panneau, ou seulement ses outils pour un serveur distant.
- Bases et utilisateurs par site, lecture seule comprise ; export et import ; Adminer intégré, avec connexion automatique.

**Certificats et cache**
- Let's Encrypt avec renouvellement automatique (défi HTTP-01, ou DNS-01 manuel pour les certificats génériques) ; import de certificats personnalisés.
- DNS-01 automatique, jokers compris, par délégation CNAME vers un serveur ACME-DNS intégré ; renouvellement sans intervention.
- Domaine du panneau avec un certificat Let's Encrypt, réglable dès l'installation (`--domain`) : `https://<domaine>:8443`, et `https://<IP>:8443` toujours disponible.
- Cache de pages par site, servi directement par nginx (cache FastCGI) : un visiteur connecté n'est jamais servi depuis le cache ; le site entier est purgé à chaque modification (article publié, commentaire validé) ; purge d'une adresse ou de tout le site depuis le panneau, l'API ou la CLI ; taille réglable (256 Mio par défaut).

**Sécurité des sites**
- Protection d'un site : basic auth, blocage d'adresses IP et de robots, trafic limité à Cloudflare, limite des tentatives de connexion sur l'adresse du formulaire.
- Pare-feu applicatif ModSecurity avec les règles OWASP CRS 4.30.0 : par site, mode Detection ou Blocking, profils WordPress, Nextcloud et Drupal, exclusions de règles, derniers événements avec exclusion ou blocage de l'adresse en un clic. Module et bibliothèque de la distribution, règles livrées par le paquet.
- Antivirus ClamAV, désactivé par défaut et installé à la demande : analyses des sites chaque nuit, envois du gestionnaire de fichiers et du FTP analysés, quarantaine manuelle et restauration, cœur de WordPress comparé à ses empreintes officielles, signatures web de Linux Malware Detect.
- Pare-feu UFW géré depuis le panneau.

**Exploitation**
- Tableau de bord : processeur, mémoire, charge et disques ; processeur, mémoire et disque de chaque site.
- Applications du serveur : versions installées et mises à jour disponibles ; mise à jour de PHP, Redis, ProFTPD, UFW et rclone depuis le panneau, avec retour arrière si un contrôle échoue.
- Alertes par e-mail et webhook signé : disque et inodes, mémoire, services arrêtés (dont le PHP-FPM de chaque site), tâches importantes en retard, quotas de disque, sites qui ne répondent plus (sonde de chaque site chaque minute, alerte après 5 échecs). Serveur SMTP général (PLAIN, LOGIN, XOAUTH2 ou OAUTHBEARER), destinataires des alertes réglés à part.
- Sauvegarde quotidienne des bases ; sauvegarde distante par rclone (S3, Wasabi, DigitalOcean Spaces, Google Drive, SFTP), chiffrement `age` facultatif, sauvegarde chiffrée du serveur lui-même et restauration d'un site depuis le panneau, défaite si elle échoue ; échecs notifiés.
- Reprise d'un serveur perdu : `w3panel-rebuild` recrée chaque site depuis la sauvegarde distante (compte, PHP et ses extensions, vhost, bases, certificat, fichiers), se relance après une coupure et se replie sur l'archive précédente.
- Instantanés cloud (Hetzner, Vultr, DigitalOcean, AWS, GCE) et ZFS.
- Services du serveur, fuseau horaire, journal des événements, notifications.

**Automatisation**
- **API REST** : cinq ressources (`/sites`, `/users`, `/databases`, `/jobs`, `/host`), 17 portées (plus 2 pour le module Git), clés rattachées à un compte du panneau et limitées à des adresses IP ou des noms de domaine, tâches asynchrones suivies avec leur avancement, contrat OpenAPI 3.1 avec Swagger UI. L'API et sa documentation sont aussi servies sur le port du panneau.
- **CLI `wpanelctl`** : plus de 100 commandes, filtrées selon le compte qui les lance.

**Interface**
- Thème clair et sombre, 8 thèmes au choix de chaque compte (chacun avec son fond, son menu, ses cartes et ses boutons), 33 langues.
- Affichage adapté au téléphone et à la tablette pour le tableau de bord, la liste des sites et la navigation d'un site.
- Trois rôles : administrateur, gestionnaire de sites, utilisateur limité à ses sites.

---

## Systèmes pris en charge

| Système | amd64 | arm64 |
|---|---|---|
| Debian 13 | ✅ essayé sur machine réelle | prévu, non essayé |
| Ubuntu 26.04 LTS (sudo-rs) | ✅ essayé sur machine réelle | prévu, non essayé |

Tout autre système est refusé avant toute modification. nginx (avec HTTP/3) et le module ModSecurity viennent de la distribution.

Il faut une machine neuve, au moins 6 Go libres sur `/`, et un accès root pour l'installation. Un serveur installé avec la 0.4.23 ou une version plus ancienne ne se met pas à jour vers la 0.5.0 et les suivantes.

---

## Installation

Sur un serveur neuf, en root :

```bash
curl -fsSL https://w3panel.siladel.fr/release/install | sudo bash
```

Options :

```bash
# Avec PostgreSQL, et seulement certaines versions de PHP
curl -fsSL https://w3panel.siladel.fr/release/install | sudo bash -s -- --with-postgresql --php "8.3 8.4"

# Avec le domaine du panneau et un certificat Let's Encrypt (le domaine doit pointer vers le serveur)
curl -fsSL https://w3panel.siladel.fr/release/install | sudo bash -s -- --domain panel.example.com
```

Le script vérifie l'empreinte du paquet avant de l'installer. Il configure ensuite les dépôts officiels signés (PHP, MariaDB, Redis, et PostgreSQL si demandé), installe les services des sites (nginx, ModSecurity, le module de purge du cache de nginx et ProFTPD depuis la distribution), puis le paquet `w3panel`. Il attend la fin des mises à jour automatiques d'apt si elles sont en cours, et une installation interrompue se reprend en relançant la même commande.

À la fin, il affiche un **lien à usage unique** pour créer le premier administrateur :

```
https://<serveur>:8443/admin/user/creation#setup=<jeton>
```

**Mise à jour** (le paquet seul ; la configuration modifiée est gardée) :

```bash
curl -fsSL https://w3panel.siladel.fr/release/install | sudo bash -s -- --update
```

Les bases du panneau et l'ancien paquet sont copiés avant. Si l'installation ou un contrôle échoue, les bases sont remises et l'ancien paquet réinstallé.

L'installation détaillée, la mise à jour, la désinstallation et le pare-feu sont décrits dans [`doc_installation.md`](W3Panel/docs/doc_installation.md).

---

## Sécurité

**Principes**
- **Aucun service en root.** Le panneau, l'API et le démon de mesures tournent sous un compte dédié. Les actions système passent par `sudo`, limité à une **liste fermée** de programmes, et un test vérifie que cette liste correspond à celle du code.
- **Aucun programme générique en root.** Les comptes, les services, nginx, le pare-feu, le fuseau et les fichiers du système passent par `w3panel-root`, qui refait tous les contrôles du côté root.
- **Aucun shell pour exécuter les commandes.** Les commandes prennent un chemin absolu et des arguments séparés, dans un environnement vidé, avec un délai imposé. Les secrets passent par l'entrée standard, jamais par les arguments.
- **Cloisonnement des sites** :
  - un compte Linux par site, propriétaire de ses fichiers ; nginx les lit par des ACL, sans entrer dans le groupe du site ; fichiers en 640 et dossiers en 750 au plus sur un site neuf ou converti ;
  - un pool PHP-FPM par site, sur un socket Unix réservé à nginx, avec `open_basedir` ;
  - un Redis par site, sous le compte du site, sans port réseau ;
  - SSH et SFTP par le seul compte du site, avec des clés tenues par le panneau ; accès fermé : interpréteur `/usr/sbin/nologin` ;
  - comptes FTPS sans compte Linux, chacun enfermé dans un dossier du site ;
  - journaux nginx hors des dossiers des sites ;
  - bases et utilisateurs SQL propres à chaque site.

**Interface et accès**
- CSP stricte, sans `unsafe-inline`, plus HSTS ; CSRF sur toutes les actions.
- Sessions gardées côté serveur.
- Mots de passe hachés en Argon2id ; double authentification TOTP, protégée contre le rejeu.
- Connexions limitées en nombre ; TLS 1.2 et 1.3 seulement.

**API**
- Désactivée par défaut.
- Chaque clé est limitée à des adresses IP (ou à des noms de domaine, résolus à l'enregistrement) ; ses portées, et les droits du compte du panneau auquel elle est rattachée, sont vérifiés à chaque appel.
- Les suppressions exigent une confirmation explicite.

**Audit**
- Les limites connues sont dans [`doc_limites-et-constats.md`](W3Panel/docs/doc_limites-et-constats.md) ; le reste à faire et les lots de correction sont suivis hors du dépôt.

Pour signaler une vulnérabilité, ne pas ouvrir d'issue publique : contacter directement le mainteneur du dépôt.

---

## Architecture

```
            Navigateur / client API / wpanelctl
                        │
        ┌───────────────┼──────────────────┐
        ▼               ▼                  ▼
  w3panel       w3panel-api      wpanelctl ──► sudo ──► w3panel (CLI)
  HTTPS :8443  ──► HTTPS :8444         (filtrée selon le compte appelant)
  (compte wpanel;  (désactivée par défaut ;
  relaie /api/v1)   aussi jointe par :8443)
        │               │
        └──────┬────────┘
               ▼
   SQLite (base du panneau)          w3paneld : mesures du serveur,
               │                     sans réseau, très isolé
               ▼
   sudo ──► w3panel-root et liste fermée de scripts root
               │
               ▼
   nginx · PHP-FPM · MariaDB / PostgreSQL · Redis · ProFTPD · sshd · UFW
```

| Composant | Rôle |
|---|---|
| `w3panel` | panneau web en HTTPS natif, relais de l'API et de sa documentation, commandes d'exploitation (`db`, `tls`, `repos`) et CLI `wpanelctl` |
| `w3panel-api` | API REST, avec sa propre base pour les clés, les tâches et l'audit |
| `w3paneld` | relevé des mesures chaque minute, sans accès réseau |
| `w3panel-root` | opérations root contrôlées du côté root : comptes, services, `nginx -t`, pare-feu, fuseau, fichiers du système, mise à jour des applications |
| `w3panel-adminer` | PHP-FPM dédié à Adminer, relié au panneau en FastCGI |
| `w3panel-redis@<compte>` | Redis d'un site, sous le compte du site, sur un socket Unix |
| `w3panel-acmedns` | serveur ACME-DNS de la zone déléguée, sous son propre compte, non activé d'office |
| `w3panel-clamd` | démon ClamAV propre au panneau, sous le compte `clamav`, installé et lancé seulement si l'antivirus est activé |
| `libexec/` | scripts root à arguments contrôlés : dumps et imports SQL, rclone, versions et extensions de PHP, PostgreSQL, ClamAV, ZFS, journaux |

**Technologies**
- Go 1.26, avec 9 dépendances directes (dont `golang.org/x/net` pour le serveur ACME-DNS) ; SQLite en pur Go.
- Gabarits gonja ; front compilé par Vite (Tailwind, Flowbite, Alpine en version CSP).
- Paquet Debian pour amd64 et arm64.

Le détail est dans [`doc_architecture.md`](W3Panel/docs/doc_architecture.md).

---

## Documentation

| Document | Contenu |
|---|---|
| [`doc_installation.md`](W3Panel/docs/doc_installation.md) | installer, mettre à jour, désinstaller, pare-feu |
| [`doc_architecture.md`](W3Panel/docs/doc_architecture.md) | processus, privilèges, données, code, front, tests |
| [`doc_flux-creation-site.md`](W3Panel/docs/doc_flux-creation-site.md) | création d'un site PHP pas à pas : ports, sockets, bases, passages en root |
| [`doc_api.md`](W3Panel/docs/doc_api.md) | API REST : clés, portées, tâches, routes |
| [`doc_wpanelctl-wrapper.md`](W3Panel/docs/doc_wpanelctl-wrapper.md) | chaîne d'appel de `wpanelctl` et ses constats |
| [`doc_module-git.md`](W3Panel/docs/doc_module-git.md) | module Git : utilisation, sécurité, limites, essais |
| [`doc_console.md`](W3Panel/docs/doc_console.md) | module Console : confinement, outils (Composer, Node.js), limites |
| [`doc_domaines-multiples.md`](W3Panel/docs/doc_domaines-multiples.md) | plusieurs domaines par site, domaine principal |
| [`doc_compatibilite.md`](W3Panel/docs/doc_compatibilite.md) | comportements garantis et choix de conception |
| [`doc_decisions.md`](W3Panel/docs/doc_decisions.md) | décisions d'architecture |
| [`doc_glossaire.md`](W3Panel/docs/doc_glossaire.md) | termes de l'interface, en anglais et en français |
| [`doc_limites-et-constats.md`](W3Panel/docs/doc_limites-et-constats.md) | limites connues et questions ouvertes |
| [`doc_avancement.md`](W3Panel/docs/doc_avancement.md) | lots livrés et historique des versions |

---

## Développement

Il faut Go 1.26 (la directive `toolchain` de `go.mod` télécharge la bonne version) et Node.js 20.19 ou 22.12 et plus, seulement pour compiler le front.

```bash
cd W3Panel
make test     # front, go vet, gofmt, tests Go et JavaScript
make build    # binaires dans build/bin/
make deb      # paquet Debian dans build/deb/
```

**Qualité**
- Plus de 1 600 tests Go et des tests JavaScript.
- CI sur Debian 13 et Ubuntu 26.04, avec de vrais MariaDB et PostgreSQL ; une version ne se publie qu'avec une CI verte.
- Une matrice d'accès qui couvre toutes les routes.
- Des contrôles de cohérence entre la documentation et les tests, et du contenu du paquet.
- Aucun test n'exige root, nginx ni PHP-FPM.

**Méthode**
- Chaque correction est fixée par un test anti-régression, vérifié par mutation : le code est volontairement cassé pour s'assurer que le test échoue.
- Chaque fonction est commentée en français.

Les conventions et l'arborescence du code sont décrites dans [`W3Panel/README.md`](W3Panel/README.md).

---

## Structure du dépôt

```
W3Panel/
├── cmd/          binaires : w3panel, w3panel-api, w3paneld, w3panel-root, w3panel-chown-tree,
│                 w3panel-restore-files, w3panel-acmedns
├── internal/     code Go (panneau, API, CLI, opérations système, sites, bases…)
├── web/          sources du front (gabarits, Vite, Tailwind, Alpine)
├── resources/    modèles de vhost, de pools PHP-FPM, de sshd et de ProFTPD (FTPS), squelettes, configurations installées sur le serveur
├── packaging/    paquet Debian, installeur, systemd, sudoers, cron, scripts root, règles CRS
└── docs/         documentation, audit, feuille de route
```

---

## Licence

W3Panel est publié sous la licence publique générale GNU, **version 3 seulement** (SPDX : `GPL-3.0-only`) : texte complet dans [`LICENSE`](LICENSE), copié dans [`W3Panel/LICENSE`](W3Panel/LICENSE). Les composants tiers livrés avec lui gardent leur propre licence (Adminer, xterm.js, Chart.js, règles OWASP CRS…).
