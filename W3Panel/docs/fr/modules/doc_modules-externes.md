# Modules externes officiels

[English](../../en/modules/external-modules.md) · **Français**

> **Spécification en cours de réalisation.** Sont dans le code : la lecture des paquets et du catalogue signé (`internal/extmodule`), les opérations root avec leurs commandes `wpanelctl` de développement (`w3panel-root extmodule`, `internal/rootop/extmodule.go`), l'outil de l'éditeur `w3panel-modtool` (`cmd/w3panel-modtool`, `internal/modtool`), et l'onglet « Modules externes » de la page Modules (`internal/extmanage`, `internal/panel/extmodules.go`), la carte et les pages des modules (`internal/extpage`, `internal/panel/extpages.go`). Le socket des capacités (`internal/extmodule/host`) a les tâches, les secrets, le retour arrière, et toutes les permissions du §8. Les routes d'API des modules (§11) sont servies par `w3panel-api` (`internal/api/routes/extmodules.go`). La page de réglages des modules reste à faire ; aucun module n'est encore publié dans le catalogue officiel. La clé publique de signature est compilée (`extmodule.TrustedKeys`). Les noms prévus pour ces parties peuvent changer, et ce document sera mis à jour en même temps.

Le protocole entre le panneau et un module est décrit dans [docs/fr/modules/doc_modules-externes-protocole.md](doc_modules-externes-protocole.md). Les modules compilés dans W3Panel (Git, Console, MCP) sont décrits dans [docs/fr/modules/doc_modules-optionnels.md](doc_modules-optionnels.md).

## Sommaire

1. [Deux familles de modules](#1-deux-familles-de-modules)
2. [Principes de sécurité](#2-principes-de-sécurité)
3. [Architecture](#3-architecture)
4. [Noms et emplacements](#4-noms-et-emplacements)
5. [Le paquet et le manifeste](#5-le-paquet-et-le-manifeste)
6. [Le catalogue signé](#6-le-catalogue-signé)
7. [Confinement du processus](#7-confinement-du-processus)
8. [Permissions](#8-permissions)
9. [Tâches et secrets](#9-tâches-et-secrets)
10. [Interface : page Modules, cartes, pages décrites en JSON](#10-interface--page-modules-cartes-pages-décrites-en-json)
11. [API des modules](#11-api-des-modules)
12. [Cycle de vie](#12-cycle-de-vie)
13. [Premier module : Dolibarr](#13-premier-module--dolibarr)
14. [Hors de la première version](#14-hors-de-la-première-version)

## 1. Deux familles de modules

| | Modules intégrés | Modules externes officiels |
|---|---|---|
| Exemples | Git, Console, MCP | Dolibarr |
| Forme | paquets Go compilés dans les binaires de W3Panel | programmes Go compilés à part, un processus par module |
| Livraison | dans le paquet `.deb` de W3Panel | téléchargés depuis le site de distribution de W3Panel |
| Signature | celle du paquet de W3Panel | catalogue signé ed25519, clé publique compilée dans W3Panel |
| Droits | ceux du panneau, et des opérations root à eux | aucun droit propre : tout passe par le panneau, permission par permission |
| Page Modules | onglet « Modules intégrés » | onglet « Modules externes » |

Seuls les modules **officiels** sont acceptés : ceux du dépôt de W3Panel, signés par sa clé. Il n'y a pas de dépôt tiers, et aucun moyen d'en ajouter un. Un paquet non signé ne s'installe qu'en ligne de commande, par root, pour le développement (§12).

Un module externe ne peut pas porter le nom d'un module intégré (`git`, `console`, `mcp`). Les deux familles partagent donc les mêmes adresses (§11).

## 2. Principes de sécurité

La signature écarte un auteur malveillant. Il reste deux risques : **une faille dans le module**, et **le vol de la clé de signature**, qui ferait passer un paquet piégé pour officiel. Un module externe est donc traité comme un programme qu'on ne laisse pas tout faire :

- il tourne sous un compte système à lui, sans droit root, sans `sudo`, le réseau coupé (§7) ;
- il ne lit ni la base du panneau, ni ses réglages, ni ses secrets ;
- il n'agit sur le serveur que par le **socket des capacités** du panneau, et seulement par les permissions que l'administrateur a approuvées à l'installation (§8) ;
- les permissions qui touchent aux sites ne valent que sur **les sites que le module a créés**, et seulement **pendant une tâche ouverte par un utilisateur** (§9) ;
- **aucun code du module n'arrive dans le navigateur** : il décrit ses pages en JSON et le panneau les dessine avec ses propres gabarits (§10) ;
- root revérifie la signature et l'empreinte de chaque paquet avant de l'installer ; un panneau compromis ne peut donc pas installer un paquet non signé.

Un module officiel confiné est moins exposé qu'un module intégré, qui tourne dans le panneau avec tous ses pouvoirs.

## 3. Architecture

```
dépôt privé « w3panel-modules » (un dossier par module, SDK Go, validateur, empaqueteur)
        │ publication : paquets + catalogue signé (clé privée sur le poste de l'éditeur)
        ▼
site de distribution : /modules/index.json, /modules/index.json.sig,
                       /modules/<id>/w3panel-mod-<id>_<version>_<arch>.tar.gz
        │ téléchargement par le panneau
        ▼
w3panel (wpanel) ── Modules > « Modules externes » ──> sudo w3panel-root extmodule …
        │                                                (signature, empreinte, compte, unités)
        │ pages, actions, cycle de vie : HTTP + JSON
        ▼
/run/w3panel-mod-<id>/api.sock ──> w3panel-mod-<id>.service (compte w3panel-mod-<id>, confiné)
                                         │ appels de capacités, selon ses permissions
                                         ▼
                             /run/w3panel/modcore.sock (panneau ; identité par SO_PEERCRED)

w3panel-api ── /api/v1/modules/<id>/… ──> /run/w3panel/extapi.sock (panneau) ──> module
```

- Le **module décide** : formulaire, validation des valeurs, ordre des étapes, résultat.
- Le **cœur agit** : il crée le site et la base, télécharge, écrit les fichiers, lance PHP. Il vérifie chaque appel, inscrit au journal d'audit ceux qui changent quelque chose et garde le retour arrière.
- Le **panneau ne contacte jamais un module au démarrage**. Un module arrêté, en panne ou muet n'empêche aucune page du panneau de s'afficher : sa zone montre « Module unavailable ».

Code prévu dans W3Panel :

| Emplacement | Rôle |
|---|---|
| `internal/extmodule` | manifeste, paquet, catalogue signé, versions (fonctions pures) |
| `internal/extmanage` | catalogue téléchargé et vérifié, opérations sur les modules, état en base, poignée de main et événements ; commun au panneau et à `wpanelctl` |
| `internal/extpage` | pages décrites en JSON : lecture stricte, définition signée des formulaires, conversion des valeurs |
| `internal/extmodule/host` | socket des capacités, permissions, tâches, secrets ; socket privé par lequel `w3panel-api` confie au panneau les appels des routes de modules |
| `internal/panel` (pages des modules externes) | onglet « Modules externes », cartes, rendu des pages JSON, actions |
| `internal/api`, `internal/api/routes/extmodules.go` | routes d'API déclarées par les modules : contrôles, Swagger, tâches |
| `w3panel-root extmodule` | installation, mise à jour, retour arrière, retrait, démarrage, arrêt, journaux |
| `cmd/w3panel-modtool`, `internal/modtool` | outil de l'éditeur : clé, paquet, publication (§6), hors du paquet |

## 4. Noms et emplacements

Un seul nom par module, `w3panel-mod-<id>`, sur le modèle de `w3panel-acmedns` (compte, unité et dossiers du même nom).

| Élément | Exemple pour Dolibarr |
|---|---|
| Identifiant | `dolibarr` : `^[a-z][a-z0-9]{1,19}$`, 20 caractères au plus (un nom de compte Linux en compte 32) |
| Compte système | `w3panel-mod-dolibarr` : aucun groupe, aucune entrée dans sudoers. Il ne peut pas recouvrir un compte de site, limité à 12 caractères |
| Unités systemd | `w3panel-mod-dolibarr.socket`, `w3panel-mod-dolibarr.service` |
| Socket du module | `/run/w3panel-mod-dolibarr/api.sock` (propriété de `wpanel`, 0600) |
| Code | `/usr/lib/w3panel/modules/dolibarr/<version>/` (root, lecture seule), lien `current` vers la version active, lien `previous` vers la précédente (une seule est gardée) |
| Données du module | `/var/lib/w3panel-mod-dolibarr/` (`StateDirectory`, compte du module, 0700) |
| Sauvegarde d'avant mise à jour | `/var/backups/w3panel-mod-dolibarr/data-<version>.tar.gz` (root, 0700) : une seule, celle de la version précédente |
| Paquet | `w3panel-mod-dolibarr_1.0.0_amd64.tar.gz` |
| Socket des capacités | `/run/w3panel/modcore.sock` ; `/run/w3panel` est créé par `w3panel.service` (`RuntimeDirectory=`) et visible des modules sans réglage de leur unité, même après un redémarrage du panneau |
| Socket des routes d'API | `/run/w3panel/extapi.sock` (`wpanel`, 0600 ; tout autre compte est coupé avant la lecture) : de `w3panel-api` au panneau |

## 5. Le paquet et le manifeste

Le paquet est une archive tar.gz ordinaire. Elle contient :

- `module.json` : le manifeste ;
- le programme d'entrée (`bin/<id>`), compilé statiquement ;
- `lang/<langue>.json` : les libellés du module, l'anglais obligatoire ;
- `icon.png` (facultatif) : 64 Kio et 256 × 256 au plus, décodé et vérifié par le panneau, servi par lui. Le SVG n'est pas permis, car il peut contenir du script.

Root refuse une archive qui contient un lien, un chemin absolu, un `..`, un fichier spécial ou un fichier plus grand que la limite.

Le manifeste est lu strictement : **un champ inconnu fait refuser le paquet**. Tout ajout de champ fait passer `manifest_version` à 2.

```json
{
  "manifest_version": 1,
  "id": "dolibarr",
  "name": "Dolibarr",
  "description": {"en": "Dolibarr ERP/CRM sites, installed in one click.", "fr": "Sites Dolibarr ERP/CRM, installés en un clic."},
  "version": "1.0.0",
  "min_w3panel_version": "0.60.0",
  "architecture": ["amd64", "arm64"],
  "protocol": {"min": 1, "max": 1},
  "ui": {"min": 1, "max": 1},
  "entrypoint": "bin/dolibarr",
  "permissions": ["server.php.read", "databases.servers.read", "clients.read", "net.fetch", "sites.create",
                  "site.databases.create", "site.databases.execute", "site.archive.deploy", "site.files.read",
                  "site.files.write", "site.php.run", "sites.assign", "mail.send", "audit.write"],
  "hosts": {"fetch": ["api.github.com"], "archives": ["github.com", "codeload.github.com"]},
  "vhost_templates": ["Dolibarr"],
  "resources": {"memory_mb": 128, "cpu_percent": 50, "tasks": 64},
  "hooks": [{"type": "new_site_card", "label": {"en": "Create a Dolibarr Site"}, "badge": "ERP", "route": "new",
             "roles": ["admin", "site_manager"]}],
  "api": [{"method": "GET", "path": "options", "scope": "read", "min_role": "site_manager"},
          {"method": "POST", "path": "sites", "scope": "write", "min_role": "site_manager"}]
}
```

| Champ | Règle |
|---|---|
| `id` | §4 ; ni `git`, ni `console`, ni `mcp`, ni un autre nom réservé |
| `version` | `MAJEUR.MINEUR.CORRECTIF` |
| `min_w3panel_version` | version de W3Panel la plus ancienne acceptée |
| `architecture` | `amd64`, `arm64` |
| `protocol`, `ui` | versions du protocole et des pages que le module comprend |
| `permissions` | noms du §8 ; un nom inconnu fait refuser le paquet |
| `hosts.fetch`, `hosts.archives` | noms d'hôtes exacts, HTTPS seulement ; exigés par `net.fetch` et `site.archive.deploy` |
| `vhost_templates` | modèles de vhost que `sites.create` peut utiliser ; ils doivent exister dans le panneau |
| `resources` | bornées par le panneau (par défaut 128 Mo, 50 % d'un processeur, 64 tâches) |
| `hooks` | `new_site_card` (carte de création) et `settings_page` (page de réglages : `type` et `route` seulement), un de chaque au plus, sur deux pages différentes |
| `links` | liens d'information montrés à l'administrateur (`label` par langue, `url` en HTTPS sans port), 10 au plus |
| `api` | routes d'API (§11) |

Tout ce que le module peut faire est déclaré dans le manifeste, montré à l'administrateur avant l'installation, et ne change pas tant que le module tourne. Le module ne peut pas élargir sa surface en cours de route.

## 6. Le catalogue signé

Sur le site de distribution, à côté de `/release/` :

- `/modules/index.json` : pour chaque module, son nom, sa description, et l'historique de ses versions. Pour chaque version : date, notes, version minimale de W3Panel, permissions, hôtes, et par architecture l'empreinte SHA-256 et la taille du paquet. L'adresse du paquet n'y figure pas : elle se déduit de l'identifiant, de la version et de l'architecture, sous `/modules/`, ce qui empêche un catalogue d'envoyer le panneau ailleurs. L'index porte sa propre date.
- `/modules/index.json.sig` : la signature ed25519 de l'index.
- `/modules/<id>/w3panel-mod-<id>_<version>_<arch>.tar.gz` et `icon.png`.

Règles :

- La clé publique est **compilée dans W3Panel**, sous forme de liste, pour pouvoir changer de clé. La clé privée reste sur le poste de l'éditeur, jamais sur un serveur.
- Le panneau refuse un index dont la signature est fausse, et un index plus ancien que le dernier qu'il a accepté.
- Root revérifie la signature de l'index et l'empreinte du paquet avant toute installation. Il garde lui-même la date du dernier index accepté (`/var/lib/w3panel-extmodules/index-date`, root, 0700) : le panneau ne peut pas lui faire accepter un index plus ancien.
- Le panneau lit le catalogue à l'ouverture de l'onglet « Modules externes » et en garde une copie une heure ; le bouton « Actualiser » le relit. Il ne contacte rien en arrière-plan et n'installe aucune mise à jour de lui-même. Tant que rien n'a été publié (404), l'onglet dit qu'aucun module n'est disponible ; un catalogue qui disparaît ensuite est signalé comme une erreur.
- **Catalogue d'essai** : un serveur le lit à la place de l'officiel seulement si root a créé `/etc/w3panel/extmodule-test-catalog` (`touch` en root ; fichier que ni le groupe ni les autres ne peuvent modifier). La date du dernier index accepté est gardée à part pour chacun des deux (`index-date-test`), sinon un essai récent ferait refuser l'officiel. L'onglet le signale.

### Fabrication et publication

Les sources des modules officiels et leur SDK Go (`w3pmod` : socket reçu de systemd, adresses `/w3p/v1/*`, en-têtes `W3P-*`, erreurs, traductions) sont dans un dépôt privé à part, `w3panel-modules`. L'outil de l'éditeur est `w3panel-modtool`, dans le dépôt W3Panel ; il n'est **jamais livré dans le paquet**. Il réutilise les contrôles de `internal/extmodule`, ceux-là mêmes que root applique à l'installation.

| Commande | Effet |
|---|---|
| `keygen [--out]` | crée la clé de signature et affiche la clé publique à compiler ; refuse d'écraser une clé |
| `pubkey [--key]` | réaffiche la clé publique |
| `check <paquet>` | contrôles de l'installation, plus : programme statique, architecture déclarée, libellés manquants par rapport à `en` |
| `pack --arch <arch> [--bin <programme>] [--out <dossier>] <dossier>` | paquet **reproductible** (dates, propriétaires et ordre fixes) |
| `publish --dir <catalogue> --notes-en <texte> [--notes-fr] [--key] [--dry-run] <paquets…>` | ajoute les versions au catalogue et le signe |
| `verify [--key \| --public-key] <dossier ou https://…>` | revérifie un catalogue en ligne : signature puis chaque paquet |

La clé privée est dans `~/.config/w3panel-modules/signing.key` (0600, dossier 0700), chiffrée par une phrase secrète d'au moins 12 caractères : argon2id (3 passes, 256 Mio, 4 fils) puis AES-256-GCM, la clé publique servant de données associées. L'éditeur en garde une copie hors de son poste. La phrase secrète n'est jamais passée en argument : elle est lue sur le terminal, sans écho.

`publish` :

- vérifie la signature du catalogue en ligne avant d'y toucher ;
- refuse de changer une version déjà publiée (empreinte, version minimale, permissions, hôtes) ; la republier à l'identique ne fait rien ;
- exige des notes en anglais pour une nouvelle version ;
- relit le catalogue produit avec `extmodule.ParseIndex`, puis écrit les paquets, l'icône, l'index et sa signature, chacun par un fichier temporaire renommé ;
- donne à l'index une date strictement plus récente que la précédente.

Les anciennes versions restent en ligne : le retour arrière et les panneaux en retard en ont besoin.

Le site de distribution sert deux catalogues signés par la même clé : `/modules/`, le **catalogue officiel**, et `/modules-test/`, le **catalogue d'essai**, qui ne contient que le module `demo`. Le panneau lit `/modules/`, sauf sur un serveur où root a demandé le catalogue d'essai.

## 7. Confinement du processus

L'unité du module est écrite par root depuis un **modèle figé**. Le manifeste ne fournit que des valeurs bornées (ressources), jamais une directive.

- `User=w3panel-mod-<id>`, `NoNewPrivileges=yes`, `CapabilityBoundingSet=` ;
- `ProtectSystem=strict`, `ProtectHome=yes`, `InaccessiblePaths=/opt/w3panel /etc/w3panel /var/lib/w3panel /var/backups /etc/ssl/private` ;
- `PrivateTmp`, `PrivateDevices`, `ProtectProc=invisible`, `ProtectKernelTunables`, `ProtectKernelModules`, `ProtectKernelLogs`, `ProtectControlGroups`, `RestrictNamespaces`, `RestrictSUIDSGID`, `LockPersonality`, `SystemCallFilter=@system-service`, `SystemCallArchitectures=native`, `UMask=0077` ;
- **réseau coupé** : `PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`, `IPAddressDeny=any`. Le module ne joint Internet que par le cœur (`net.fetch`, `site.archive.deploy`), vers les hôtes de son manifeste ;
- une seule écriture possible : `StateDirectory=w3panel-mod-<id>` (0700) ;
- `MemoryMax`, `CPUQuota`, `TasksMax` tirés du manifeste et bornés ;
- `Restart=on-failure`, `StartLimitBurst=5`, `TimeoutStopSec=10`, débit de journaux plafonné ;
- activation par socket : systemd crée `api.sock` et lance le module à la première requête.

Le code est installé par root en lecture seule : le module ne peut pas se modifier.

Les modèles sont `packaging/systemd/w3panel-mod.socket.in` et `w3panel-mod.service.in`, intégrés à `w3panel-root` à la compilation et jamais livrés tels quels. Le service n'a pas de section `[Install]` : il ne démarre que par son socket.

## 8. Permissions

Le panneau vérifie à chaque appel du socket des capacités :

1. que le module est installé et activé ;
2. que la permission est dans son manifeste **et** a été approuvée par l'administrateur (table `w3panel_extmodule`) ;
3. pour une permission sur un site : que le site a été **créé par la tâche en cours**. Le retour arrière ne répare pas un site déjà en service : un module n'y touche plus une fois la tâche finie, même s'il l'a créé ;
4. pour une permission marquée « tâche » : qu'une tâche ouverte par un utilisateur est en cours (§9), et que les droits de cet utilisateur valent toujours.

Une mise à jour qui demande une permission de plus attend une nouvelle approbation.

| Permission | Ce que fait le cœur | Bornes |
|---|---|---|
| `server.read` | nom d'hôte, système, version de W3Panel | lecture |
| `server.php.read` | versions de PHP installées, extensions chargées par version | lecture |
| `databases.servers.read` | moteurs SQL disponibles (famille, version) | ni hôte d'administration, ni mot de passe |
| `clients.read` | clients : identifiant, nom, adresse e-mail | requête d'un administrateur seulement |
| `net.fetch` | GET HTTPS fait par le cœur vers un hôte de `hosts.fetch` | 1 Mio, 10 s, aucun en-tête fourni par le module |
| `sites.create` | crée un site depuis un modèle de `vhost_templates` : domaine, compte, version de PHP, connexion du compte | tâche ; contrôles de la création ordinaire (quotas, un seul client) ; site retiré par le cœur si la tâche échoue |
| `site.databases.create` | base et utilisateur SQL sur le site de la tâche ; rend le nom, l'hôte, le port, l'utilisateur et le mot de passe | tâche ; noms de 6 à 12 caractères |
| `site.databases.execute` | SQL de données par un compte temporaire limité aux données | tâche ; bases du site de la tâche ; 1 Mio |
| `site.archive.deploy` | télécharge une archive .tar.gz depuis un hôte de `hosts.archives`, compare son SHA-256 à celui que donne le module, l'extrait sous le compte du site | tâche ; 200 Mio ; redirections vers les seuls hôtes approuvés ; adresses privées refusées |
| `site.files.read`, `site.files.write` | lecture, écriture, suppression, droits, sous le compte du site | tâche ; dossier du site, liens sortants refusés ; modes de 400 à 750, jamais de droits pour les autres ; 8 Mio |
| `site.php.run` | lance le PHP du site sous son compte, sur un script de son dossier, avec des arguments | tâche ; 10 min ; environnement minimal ; aucune commande choisie par le module |
| `sites.assign` | rattache le site de la tâche à un client | tâche d'un administrateur ; un seul client par site |
| `mail.send` | e-mail en texte brut par le SMTP du panneau | tâche ; seulement au client rattaché au site de la tâche ; 3 par tâche |
| `audit.write` | événement `EXT_<ID>_<NOM>` au nom de l'utilisateur de la requête | 4 Kio |

**Jamais**, même pour un module officiel : root, la base du panneau, ses réglages, ses secrets, les sites que le module n'a pas créés, le réseau en direct.

**Risque accepté** : avec `site.php.run`, un module exécute du PHP de son choix sur ses propres sites. C'est ce que le propriétaire du site peut faire lui-même ; jamais sur un autre site, jamais en root. Ce PHP a le réseau d'un site ordinaire, alors que le module n'en a pas : un module officiel ne doit pas s'en servir pour contourner `net.fetch`.

## 9. Tâches et secrets

Une longue opération (la création d'un site Dolibarr prend environ 35 s) se fait dans une **tâche** :

1. Pendant une requête d'un utilisateur (page du panneau ou appel d'API), le module ouvre une tâche sur le socket des capacités. Le cœur l'enregistre au nom de l'utilisateur ou de la clé d'API.
2. Le module travaille en arrière-plan, en appelant ses permissions avec l'identifiant de la tâche.
3. Il signale l'avancement (une étape et un texte), puis la fin (résultat et secrets).
4. **Retour arrière par le cœur** : si la tâche échoue, dépasse 1 h, ou si le module s'arrête (mise à jour ou désactivation comprises), le cœur supprime les sites créés pendant la tâche, avec leurs bases et leur compte, par la suppression ordinaire. Un redémarrage du panneau met aussi la tâche en échec ; ses sites sont retirés au démarrage. Un site qui ne peut pas être retiré est gardé et signalé par une notification ; le panneau réessaie une fois, à son démarrage suivant.
   Le site est **verrouillé** de sa création à la fin de la tâche (retrait compris) : aucune autre opération longue ou de réglage ne s'y applique au milieu d'une installation.
5. **Secrets montrés une fois** : les mots de passe du résultat sont gardés chiffrés, montrés une seule fois au navigateur ou à la clé d'API qui a lancé la tâche, puis effacés. S'ils ne sont jamais lus, ils sont effacés au bout de 24 h. Ils ne figurent ni dans la liste des tâches, ni dans le journal.

## 10. Interface : page Modules, cartes, pages décrites en JSON

**Page Modules** (administrateurs) :

- onglet **« Modules intégrés »** : la page actuelle (Git, Console, MCP, accès par site) ;
- onglet **« Modules externes »** : le catalogue signé. Pour chaque module : description, version disponible, version installée, permissions et hôtes. Actions : Install (fenêtre d'approbation des permissions), Update, Disable, Enable, Uninstall, Logs.

**Carte de création** (`new_site_card`) : une carte dans `/site/new`, pour les administrateurs et les gestionnaires de sites, qui ouvre `/site/new/<id>`. Le rôle Client est refusé, comme pour les pages de création du cœur.

**Page de configuration** (bouton « Configuration » de chaque module installé, administrateurs seulement) : `/admin/modules/<id>`, avec quatre onglets :

- **Réglages**, si le manifeste déclare un `settings_page` : la page du module de ce nom, avec les mêmes blocs, le même jeton et la même définition signée que les autres. C'est le seul onglet qui contacte le module. Le module garde ses réglages dans son dossier de données ;
- **API**, s'il a des routes : méthode, adresse, résumé, portée et rôle minimal, lien vers Swagger, et un avertissement si `w3panel-api` est arrêté ;
- **Permissions** : ce que l'administrateur a approuvé ;
- **Informations** : versions, dates, compte système, dossier de données, limites, modèles de vhost, liens du manifeste (`links`) et journal.

**Pages décrites en JSON** : le module répond par une liste de blocs, que le panneau dessine avec ses gabarits. Tout texte est échappé ; les liens ne mènent qu'aux pages du même module ; la CSP du panneau ne change pas.

| Bloc | Usage |
|---|---|
| `heading`, `text`, `alert`, `badge`, `code` | texte brut |
| `keyvalue` | liste de libellés et de valeurs |
| `table` | tableau, avec des boutons par ligne |
| `form` | champs `text`, `email`, `password`, `number`, `textarea`, `select`, `checkbox`, `toggle` (case qui montre ou cache d'autres champs), avec une aide (`help`) par champ |
| `button`, `link` | action ou lien vers une page du module |
| `progress` | suit une tâche, puis montre son résultat |
| `secret` | un identifiant montré une fois, avec un bouton de copie |

**Actions** : un formulaire ou un bouton envoie sa requête au panneau, avec le jeton CSRF. La définition du formulaire (version du module, page, noms, types, longueurs, choix, utilisateur) est signée par le panneau dans un champ caché. À l'envoi, le panneau vérifie cette définition, revérifie les droits, convertit les valeurs selon leur type et ne transmet au module que les champs déclarés.

**Langues** : le module fournit ses libellés (`lang/<langue>.json`) ; le panneau lui transmet la langue de l'utilisateur.

## 11. API des modules

Les adresses sont les mêmes que pour les modules intégrés :

| Usage | Adresse |
|---|---|
| Routes d'API | `/api/v1/modules/<id>/…` et `/api/v1/sites/{site}/<id>/…`, portées `<id>:read` et `<id>:write` |
| Page de configuration | `/admin/modules/<id>` |
| Création d'un site | `/site/new/<id>`, puis `/site/installed/<id>` |

Un client de l'API ne sait pas, et n'a pas à savoir, si un module est intégré ou externe.

- `w3panel-api` vérifie la clé, la portée, le rôle minimal de la route et le corps (1 Mio au plus, `schema` du manifeste), puis confie l'appel au **panneau**, qui le transmet au module : seul le panneau tient les tâches. Panneau ou module arrêté : 503 `MODULE_UNAVAILABLE`.
- Le module reçoit le contexte : identifiant de la clé, rôle, identifiant de l'utilisateur, langue (première d'`Accept-Language`, anglais sinon). Il ne voit jamais la clé. La chaîne de requête n'est pas transmise.
- Une **clé sans utilisateur** a les droits d'un administrateur, comme sur les autres routes. À chaque appel d'une tâche lancée par l'API, le panneau vérifie que la clé est toujours valable : révoquée ou expirée, la tâche ne peut plus que se déclarer en échec.
- **Routes d'un site** (`"site": true`) : pour les seuls sites créés par ce module et permis à la clé ; tout autre site répond 404 `SITE_NOT_FOUND`, comme un site encore en création. Le module reçoit l'identifiant et le domaine du site ; ses permissions sur les sites restent celles d'une tâche en cours (§8).
- Les réponses 200, 202, 404 et 422 sont rendues avec la forme de l'API ; toute autre réponse donne 502 `MODULE_ERROR`.
- Une tâche rend 202 et son identifiant ; `GET /api/v1/jobs/{id}` donne son état, puis son résultat, secrets montrés une fois (§9). Elle ne s'annule pas (409 `JOB_NOT_CANCELLABLE`) et n'a pas de journal. Une tâche lancée par l'API n'est montrée que par l'API.
- Les portées `<id>:read` et `<id>:write` se donnent aux clés dès que le module est installé et a des routes. Elles restent sur la clé, sans effet, si le module est retiré.
- Les routes sont lues dans le manifeste installé, sans redémarrer `w3panel-api` ; Swagger les décrit aussi. Module désactivé : 404 `MODULE_DISABLED`. Module retiré : 404 `NOT_FOUND`, et ses routes disparaissent de Swagger.

## 12. Cycle de vie

| Étape | Effet |
|---|---|
| Catalogue | index téléchargé, signature vérifiée, versions compatibles montrées |
| Installation | compatibilité ; téléchargement ; signature et empreinte revérifiées par root ; compte `w3panel-mod-<id>` ; code en lecture seule ; unités ; événement `installed` (le module prépare ses données sous son compte) ; enregistrement des permissions approuvées ; activation. **Toute erreur entraîne un retour arrière** : unités, code et compte retirés |
| Démarrage | à la première requête (activation par socket) ; un module en panne redémarre seul, 5 fois au plus |
| Désactivation, réactivation | arrêt, carte et routes retirées ; **données gardées** |
| Mise à jour | signature et empreinte ; **sauvegarde du dossier de données** ; nouvelle approbation si les permissions grandissent ; nouvelle version posée à côté ; bascule de `current` ; événement `upgraded` ; poignée de main en 10 s. En cas d'échec : retour à l'ancien code et aux données sauvegardées |
| Retour arrière | une version en arrière seulement : version précédente et données sauvegardées avant la mise à jour (page Modules ou `wpanelctl module:external:rollback`) |
| Désinstallation | événement `uninstalling` ; arrêt ; unités, code, permissions, réglages `module.<id>.*` et compte retirés ; données gardées sauf case « Delete data » (`--purge`) ; gardées, elles sont rendues à root, pour qu'un futur compte qui reprendrait l'UID n'y ait pas accès, et systemd les rend au compte du module s'il est réinstallé. **Les sites créés par le module ne sont jamais touchés** : ce sont des sites ordinaires |
| Journaux | `journalctl -u w3panel-mod-<id>.service`, lu par root, 200 lignes par défaut, 5 000 au plus (page Modules ou `wpanelctl module:external:logs`) |
| Développement | `wpanelctl module:external:install --file=… --allow-unsigned`, par root seulement : paquet local non signé. Root ne l'accepte que si `/etc/w3panel/extmodule-allow-unsigned` existe, fichier de root posé à la main (`touch` en root) : un panneau compromis ne peut pas s'en donner le droit |

### Opérations root et commandes de wpanelctl

| `w3panel-root extmodule …` | `wpanelctl …` | Effet |
|---|---|---|
| `install <id> <version>` | `module:external:install --file=<paquet> [--index=<index.json> --signature=<index.json.sig>] [--allow-unsigned]` | contrôles, compte, code, unités, socket activé |
| `update <id> <version>` | `module:external:update` (mêmes options) | version plus récente seulement ; sauvegarde des données, bascule, relance |
| `rollback <id>` | `module:external:rollback --name=<id>` | retour à la version précédente et à ses données |
| `remove <id> [--purge]` | `module:external:remove --name=<id> [--purge]` | unités, code et compte retirés ; données gardées sans `--purge` |
| `start <id>`, `stop <id>` | `module:external:start`, `module:external:stop` | socket activé et démarré (le service suit à la première requête), ou les deux désactivés et arrêtés, y compris après un redémarrage du serveur |
| `logs <id> [lignes]` | `module:external:logs --name=<id> [--lines=200]` | dernières lignes du journal du service |

L'entrée de `install` et `update` est un en-tête `W3PMOD1 <taille de l'index> <taille de la signature>`, une fin de ligne, l'index, sa signature, puis le paquet (`extmodule.EncodeFrame`) ; sans index, les deux tailles sont nulles. Code 2 : refus, rien n'a été gardé. Une seule opération de module à la fois (verrou dans `/var/lib/w3panel-extmodules`).

Ces commandes servent au développement et au dépannage. Elles passent par le même code que la page Modules (`internal/extmanage`) : poignée de main, événements et état en base sont les mêmes.

### Page Modules, onglet « Modules externes »

- **Installer** montre les permissions et les hôtes demandés. Le formulaire porte l'empreinte de ce qui est montré : si le catalogue a changé entre-temps, il faut approuver de nouveau.
- **Mettre à jour** ne redemande une approbation que si la nouvelle version demande une permission ou un hôte de plus. Un module désactivé doit d'abord être activé.
- **Échec** : si le module ne répond pas à la poignée de main ou refuse l'événement, l'installation est retirée, ou la version précédente et ses données sont remises. Des données gardées d'une installation d'avant ne sont jamais effacées par un échec. Après une mise à jour défaite, il n'y a plus de version précédente à rétablir.
- **Désinstaller** garde les données, sauf si la case « Supprimer les données du module » est cochée.
- **Audit** : `EXTMODULE_INSTALL`, `EXTMODULE_UPDATE`, `EXTMODULE_ROLLBACK`, `EXTMODULE_ENABLE`, `EXTMODULE_DISABLE`, `EXTMODULE_REMOVE`.

## 13. Premier module : Dolibarr

Le module `dolibarr` crée des sites Dolibarr ERP/CRM par le panneau et par l'API. Dolibarr n'est jamais dans le paquet : l'archive de la version choisie est téléchargée depuis GitHub à la création du site.

Déroulé d'une création :

1. Formulaire : versions publiées sur GitHub (à partir de 22.0.0, liste gardée 1 h, par `net.fetch`), moteur (MariaDB ou PostgreSQL, si disponible), langue, administrateur, société, client et envoi des identifiants (administrateurs seulement, si le SMTP du panneau est réglé).
2. Validation par le module, puis contrôle des extensions PHP exigées (`server.php.read`).
3. Ouverture de la tâche.
4. Site créé avec le modèle de vhost « Dolibarr » du panneau (racine `htdocs/`, `/install/` et `/conf/` refusés).
5. Base et utilisateur SQL.
6. Archive téléchargée, empreinte comparée à celle que le module a mémorisée au premier téléchargement de cette version, extraction.
7. Installation non interactive de Dolibarr (étapes `step1`, `step2`, `step5` par `site.php.run`), avec un fichier de réponses retiré quoi qu'il arrive.
8. Droits : dossiers en 750, fichiers en 640, `conf.php` en 400 et en mode production, `install.lock` en 440.
9. Réglages dans la base (société, langue, adresse d'expédition).
10. Rattachement au client et envoi des identifiants, si c'est demandé.
11. Fin de la tâche : adresse, identifiant et mot de passe de l'administrateur.

**Versions épinglées** : l'onglet Réglages du module liste les versions publiées. Celles qui sont cochées sont alors les seules proposées, par la page et par l'API, même si elles sortent de la liste de GitHub ; sans aucune case cochée, toutes le sont. Le choix est noté dans l'audit (`EXT_DOLIBARR_VERSIONS_PIN`).

Résultat d'une tâche lancée par l'API (`POST /api/v1/modules/dolibarr/sites`) :

```json
{
  "url": "https://erp.exemple.fr/",
  "login": "admin",
  "password": "…",
  "version": "24.0.4",
  "siteUser": "erpexemple",
  "database": {"engine": "mysql", "name": "dolidb01"},
  "client": "dupont",
  "credentialsSent": true
}
```

`password` vaut `null` après la première lecture. Le mot de passe SQL n'est jamais rendu : il est dans `conf.php`.

Les sites Dolibarr continuent de fonctionner si le module est désactivé ou désinstallé.

## 14. Hors de la première version

- modules de tiers, dépôts ajoutés par l'administrateur ;
- éditions et licence ;
- événements du cycle de vie des sites, tâches planifiées, dépendances entre modules ;
- points d'accroche `main_menu` et `site_tab` ;
- commandes `wpanelctl` propres à un module ;
- SDK dans d'autres langages que Go.
