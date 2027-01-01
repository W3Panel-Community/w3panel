# Documentation technique de W3Panel

[English](../en/README.md) · **Français**

Documentation de référence pour les développeurs et les administrateurs qui interviennent sur W3Panel : architecture, modules, installation, configuration, API, données, sécurité, exploitation et développement. Elle décrit le logiciel tel qu'il est dans le code source de `W3Panel/` (version 0.63.0, `packaging/VERSION`) ; chaque document cite les fichiers, fonctions et types sur lesquels il s'appuie. Ce qui n'a pas pu être vérifié est marqué « **Non vérifié** ».

Le produit s'appelle W3Panel partout depuis la 0.40.0 (G-430) : module Go, paquet Debian, binaires, services systemd, chemins (`/opt/w3panel`, `/etc/w3panel`), tables `w3panel_*`, compte système `wpanel`, CLI `wpanelctl`. Site de distribution : w3panel.siladel.fr. Serveurs installés avant : [passage aux noms W3Panel](installation/doc_installation.md#mettre-à-jour).

## Par où commencer

| Vous voulez… | Lisez |
|---|---|
| comprendre ce que fait le logiciel et comment il est bâti | [Vue d'ensemble](architecture/doc_vue-ensemble.md), puis [Composants](architecture/doc_composants.md) et [Flux](architecture/doc_flux.md) |
| préparer un poste, compiler, lancer en local, tester | [Développement](developpement/doc_developpement.md) |
| intervenir sur un domaine fonctionnel | la section [Modules](#modules) |
| installer ou mettre à jour un serveur | [Installation et déploiement](installation/doc_installation.md), [Configuration](configuration/doc_configuration.md) |
| appeler W3Panel depuis un programme | [API REST](api/doc_api-rest.md), [Ligne de commande](api/doc_cli.md) |
| comprendre les données | [Modèle de données](donnees/doc_modele-donnees.md) |
| évaluer ou modifier la sécurité | [Sécurité](securite/doc_securite.md) |
| exploiter, diagnostiquer, dépanner | [Exploitation et dépannage](exploitation/doc_exploitation.md) |

## Sommaire

### Architecture

- [Vue d'ensemble](architecture/doc_vue-ensemble.md) — objectifs, fonctionnalités, technologies, prérequis, environnement d'exécution.
- [Composants](architecture/doc_composants.md) — répertoires du dépôt, binaires, paquets Go par couche, dépendances entre paquets.
- [Flux et cycle de vie](architecture/doc_flux.md) — communications entre processus, démarrage et arrêt, déroulé d'une requête jusqu'aux opérations root.

### Modules

- [Noyau du panneau](modules/doc_noyau-panneau.md) — assemblage, configuration, serveur HTTPS, routage, gabarits, traductions, formulaires, pages, sessions, comptes, secrets.
- [Front web](modules/doc_front.md) — `web/` : Vite et plugin des gabarits, gabarits Twig et composants UI, scripts de `web/src` (Alpine CSP, Flowbite, comportements `data-*`, modules à la demande), thèmes, contraintes CSP, tests JavaScript, ajout d'une page.
- [Système et opérations root](modules/doc_systeme-root.md) — exécution de commandes sans shell, `w3panel-root`, sudoers, changement de propriétaire sûr, commandes sous le compte d'un site.
- [Sites](modules/doc_sites.md) — création, opérations, domaines, vhosts nginx, PHP-FPM, accès web, comptes SSH/SFTP/FTPS, cron, applications Node.js et Python, Redis, cache de pages, reconstruction.
- [Certificats](modules/doc_certificats.md) — certificats des sites, Let's Encrypt, serveur ACME-DNS, domaine et certificat du panneau.
- [Bases SQL des sites](modules/doc_bases-sql.md) — MariaDB, PostgreSQL, bases SQLite liées, Adminer.
- [Sauvegardes](modules/doc_sauvegardes.md) — sauvegardes locales et distantes, restauration, instantanés.
- [Supervision](modules/doc_supervision.md) — mesures, tableau de bord, seuils, notifications, alertes externes, sonde de disponibilité, quotas.
- [Journaux structurés](modules/doc_journaux.md) — page Logs : sources, programme de lecture, temps réel, notifications des événements graves, limites.
- [Sécurité des sites et du serveur](modules/doc_securite-sites.md) — pare-feu applicatif, pare-feu, Login Protection, antivirus, protections par site, administration de l'hôte.
- [Modules optionnels](modules/doc_modules-optionnels.md) — système de modules, Git, Console, MCP (outils, accès des jetons) ; écrire un nouveau module.
- [Modules externes officiels](modules/doc_modules-externes.md) et leur [protocole](modules/doc_modules-externes-protocole.md) — modules signés, confinés, installés depuis la page Modules (0.60.0).
- [Module Staging](modules/doc_staging.md) — copie isolée d'un site, actualisée depuis la production ; exclusions, droits, reprise, limites.
- [Proxy inverse : routage, répartition, cache](modules/doc_advanced-proxy.md) — les trois états d'un proxy inverse (simple, configuré, manuel), passage au vhost généré et retour, règles par domaine et par chemin, groupes de plusieurs backends (méthode, poids, secours, état observé), cache (règles, exclusions, purge, états), droits, API et commandes, limites.
- [Module Dolibarr](modules/doc_dolibarr.md) — créer des sites Dolibarr depuis le panneau et par l'API, versions épinglées, dépannage, limites.
- [Utilitaires](modules/doc_utilitaires.md) — dépôts APT, paquets transverses, contrôles de la documentation.

### Mise en œuvre

- [Installation et déploiement](installation/doc_installation.md) — paquet, installation, fichiers installés, comptes, services, mise à jour, retour arrière, désinstallation.
- [Configuration](configuration/doc_configuration.md) — chaque paramètre de `config.toml`, variables d'environnement, fichiers-drapeaux, réglages en base.

### Interfaces

- [API REST](api/doc_api-rest.md) — clés, portées, conventions, tâches, tous les endpoints avec exemples.
- [Ligne de commande](api/doc_cli.md) — `wpanelctl` et les commandes d'exploitation des binaires.

### Données, sécurité, exploitation, développement

- [Modèle de données](donnees/doc_modele-donnees.md) — bases SQLite, tables, index, migrations, transactions, emplacements.
- [Sécurité](securite/doc_securite.md) — modèle de sécurité, authentification, autorisations, séparation des privilèges, secrets, protections.
- [Exploitation et dépannage](exploitation/doc_exploitation.md) — journaux, surveillance, santé, maintenance, procédures de dépannage.
- [Développement](developpement/doc_developpement.md) — environnement, conventions, compilation, tests, CI, contribution, publication.

## Trouver un sujet précis

| Sujet | Où |
|---|---|
| Module MCP : outils, accès des jetons, connexion d'un client | [Modules optionnels, §7](modules/doc_modules-optionnels.md#7-module-mcp) |
| Module Console | [Modules optionnels, §6](modules/doc_modules-optionnels.md#6-module-console) |
| Module Git | [Modules optionnels, §5](modules/doc_modules-optionnels.md#5-module-git) |
| Login Protection | [Sécurité des sites](modules/doc_securite-sites.md#4-internalloginprotection--protection-des-connexions) |
| Bases SQLite liées aux sites | [Bases SQL](modules/doc_bases-sql.md) |
| Secrets chiffrés en base | [Modèle de données, §9](donnees/doc_modele-donnees.md#9-données-sensibles) |
| Création d'un site, pas à pas | [Flux](architecture/doc_flux.md#requête-type--création-dun-site-php) |
| Reprise d'un serveur perdu | [Installation](installation/doc_installation.md#reprendre-un-serveur-perdu) |
| Limites connues et questions ouvertes (numéros L…) | [Limites et constats](developpement/doc_limites-et-constats.md) |

Le guide utilisateur, pour qui se sert du panneau, est un autre document : [w3panel.io](https://w3panel.io/guide/fr/discover/introduction).

## Conventions de cette documentation

- Les chemins de code sont relatifs à `W3Panel/` (`internal/site/site.go`) ; les chemins absolus (`/etc/w3panel/config.toml`) désignent un serveur installé.
- « Panneau » désigne l'interface web servie par `w3panel serve` ; « compte du site » le compte Linux propre à un site ; « administrateur » (`ROLE_ADMIN`), « gestionnaire de sites » (`ROLE_SITE_MANAGER`) et « client » (`ROLE_USER`) les rôles des comptes du panneau (détail dans [Sécurité](securite/doc_securite.md)).
- Les numéros G-… renvoient à decisions.md, les numéros L… à [doc_limites-et-constats.md](developpement/doc_limites-et-constats.md).
- Les fichiers français, dans `docs/fr/`, portent le préfixe `doc_` ; la traduction anglaise, dans `docs/en/`, a le même contenu sous des noms anglais. Toute modification se fait dans les deux langues.
