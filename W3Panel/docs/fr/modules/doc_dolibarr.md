# Module Dolibarr

[English](../../en/modules/dolibarr.md) · **Français**

Le module `dolibarr` crée des sites [Dolibarr ERP & CRM](https://www.dolibarr.org/) depuis le panneau et par l'API. C'est un [module externe officiel](doc_modules-externes.md) : il s'installe depuis la page Modules, tourne à part du panneau sous son propre compte, et n'a que les permissions approuvées par l'administrateur. Ses sources sont dans le dépôt privé `w3panel-modules` (`modules/dolibarr`).

Dolibarr n'est livré ni dans W3Panel ni dans le module : l'archive de la version choisie est téléchargée depuis GitHub à la création du site.

## Sommaire

1. [Prérequis](#1-prérequis)
2. [Installer le module](#2-installer-le-module)
3. [Créer un site depuis le panneau](#3-créer-un-site-depuis-le-panneau)
4. [Épingler des versions](#4-épingler-des-versions)
5. [Créer un site par l'API](#5-créer-un-site-par-lapi)
6. [Ce que contient un site créé](#6-ce-que-contient-un-site-créé)
7. [Mettre à jour, désactiver, désinstaller le module](#7-mettre-à-jour-désactiver-désinstaller-le-module)
8. [Échecs et dépannage](#8-échecs-et-dépannage)
9. [Limites](#9-limites)

## 1. Prérequis

| Élément | Exigence |
|---|---|
| W3Panel | 0.60.0 au moins (`min_w3panel_version` du module 1.2.0) |
| Base de données | un serveur MariaDB, MySQL ou PostgreSQL actif dans le panneau |
| PHP | 8.4, permis pour les nouveaux sites, avec `curl`, `gd`, `intl`, `mbstring`, `xml`, `zip`, `calendar`, et `mysqli` ou `pgsql` selon le moteur |
| Réseau | accès sortant du serveur à `api.github.com`, `github.com` et `codeload.github.com` |
| E-mail des identifiants | facultatif : SMTP du panneau réglé |

S'il manque PHP 8.4 ou une extension, le formulaire et l'API le disent et ne créent rien. L'ajout se fait dans Paramètres > PHP.

## 2. Installer le module

Administrateurs seulement :

1. Ouvrir **Modules > Modules externes**, puis **Installer** sur la ligne Dolibarr.
2. Lire les permissions et les hôtes demandés, puis **Approuver et installer**.

La carte « Créer un site Dolibarr » apparaît alors sur la page **Nouveau site**, onglet **Applications**, pour les administrateurs et les gestionnaires de sites. Ce que permet chaque permission est décrit dans [`doc_modules-externes.md`](doc_modules-externes.md#8-permissions).

## 3. Créer un site depuis le panneau

**Nouveau site > Applications > Créer un site Dolibarr** (`/site/new/dolibarr`).

| Champ | Règle |
|---|---|
| Nom de domaine | obligatoire ; mêmes contrôles que pour un site ordinaire |
| Compte UNIX | obligatoire, 6 à 12 caractères |
| Version de Dolibarr | versions publiées sur GitHub à partir de la 22.0.0 (ni brouillon ni préversion), ou seulement les versions épinglées (§4) ; la plus récente par défaut |
| Moteur de base de données | MariaDB / MySQL ou PostgreSQL, selon les serveurs actifs |
| Langue | anglais, français, allemand, espagnol, italien, néerlandais, portugais du Portugal ou du Brésil |
| Identifiant de l'administrateur | `admin` par défaut ; 3 à 50 caractères |
| Mot de passe de l'administrateur | 8 à 128 caractères ; vide : le module en génère un |
| E-mail de l'administrateur | obligatoire |
| Nom de la société | facultatif, modifiable ensuite dans Dolibarr |
| Client | administrateurs seulement, si un client existe : le site lui est rattaché |
| Envoyer les identifiants au client | administrateurs seulement, si le SMTP du panneau est réglé |

Les refus s'affichent sous les champs, avant toute création. La création dure environ 30 secondes sur une petite machine ; la page en montre l'avancement.

À la fin, la page affiche l'adresse, l'identifiant et le mot de passe de l'administrateur. **Le mot de passe n'est montré qu'une fois** : le copier tout de suite. L'e-mail au client contient l'adresse, l'identifiant et le mot de passe en clair, jamais l'accès à la base ; il demande de changer le mot de passe après la première connexion.

Il reste à créer le certificat du domaine, comme pour tout site (onglet SSL/TLS).

Les accès SSH et FTP du compte se règlent ensuite dans l'onglet SSH / FTP du site.

## 4. Épingler des versions

**Modules > Modules externes > Configuration**, onglet **Paramètres** (administrateurs).

- Sans aucune case cochée, toutes les versions publiées sont proposées, les nouvelles comprises.
- Avec une ou plusieurs cases cochées, seules ces versions sont proposées, par la page et par l'API. La plus récente est choisie par défaut. Une version épinglée reste proposée même quand elle sort de la liste de GitHub.
- Les sites existants ne changent pas.

Le choix est inscrit au journal d'audit (`EXT_DOLIBARR_VERSIONS_PIN`).

## 5. Créer un site par l'API

L'API doit être démarrée (service `w3panel-api`, port 8444) et la clé avoir les portées du tableau. Un gestionnaire de sites ou un administrateur est exigé. Conventions générales, clés et adresses autorisées : [`doc_api-rest.md`](../api/doc_api-rest.md).

| Route | Portée | Effet |
|---|---|---|
| `GET /api/v1/modules/dolibarr/options` | `dolibarr:read` | versions, moteurs (avec les paquets PHP manquants) et langues disponibles |
| `POST /api/v1/modules/dolibarr/sites` | `dolibarr:write` | ouvre la création ; répond 202 avec une tâche |
| `GET /api/v1/jobs/{id}` | `jobs:read` | état de la tâche, puis son résultat |

```sh
curl -X POST https://panneau.exemple.fr:8444/api/v1/modules/dolibarr/sites \
  -H "Authorization: Bearer $CLE" -H "Content-Type: application/json" \
  -H "Idempotency-Key: 5f0c1b52-7c1e-4a57-9d58-0a7f2f4f7b11" \
  -d '{"domainName": "erp.exemple.fr", "siteUser": "erpexemple", "adminEmail": "admin@exemple.fr",
       "engine": "postgresql", "language": "fr_FR", "company": "Exemple SARL"}'
```

Champs du corps :

| Champ | Obligatoire | Valeur par défaut |
|---|---|---|
| `domainName`, `siteUser`, `adminEmail` | oui | |
| `version` | non | la plus récente des versions proposées |
| `engine` (`mysql`, `postgresql`) | non | le premier moteur actif, MariaDB / MySQL d'abord |
| `language` (`en_US`, `fr_FR`, `de_DE`, `es_ES`, `it_IT`, `nl_NL`, `pt_PT`, `pt_BR`) | non | `en_US` |
| `adminUserName` | non | `admin` |
| `adminPassword` | non | généré |
| `company` | non | |
| `client`, `sendCredentials` | non, administrateurs seulement | aucun client, pas d'e-mail |

Les mêmes contrôles que ceux de la page s'appliquent : une valeur refusée donne 422 avec le détail par champ, et rien n'est créé. Répéter la requête avec le même `Idempotency-Key` rend la même tâche.

Résultat de la tâche terminée :

```json
{
  "url": "https://erp.exemple.fr/",
  "login": "admin",
  "password": "…",
  "version": "24.0.4",
  "siteUser": "erpexemple",
  "database": {"engine": "postgresql", "name": "dolidb01"},
  "credentialsSent": false
}
```

`client` s'y ajoute si le site a été rattaché, et `warnings` si le rattachement ou l'e-mail a échoué. **`password` n'est rendu qu'à la première lecture** ; il vaut `null` ensuite. Le mot de passe SQL n'est jamais rendu : il est dans `conf.php`.

## 6. Ce que contient un site créé

Un site PHP 8.4 ordinaire, avec le modèle de vhost « Dolibarr » et sa propre base. Déroulé :

1. création du site, puis de la base et de son utilisateur SQL (`dolidb…`, `dolius…`) ;
2. téléchargement de l'archive sous le compte du site, contrôle de son empreinte, extraction ;
3. installation par les scripts en ligne de commande de Dolibarr (`step1`, `step2`, `step5`), avec un fichier de réponses en 600, effacé quoi qu'il arrive ;
4. droits et réglages ;
5. rattachement au client et e-mail, si demandés.

| Emplacement, sous `~/htdocs/<domaine>/` | Rôle |
|---|---|
| `htdocs/` | racine web |
| `htdocs/conf/conf.php` | configuration, mot de passe SQL compris ; droits 400, mode production |
| `documents/` | documents et `install.lock` (440), hors de la racine web |
| `scripts/` | scripts de Dolibarr, hors de la racine web |

- Fichiers en 640, dossiers en 750 ; Dolibarr crée les siens en 640 (`MAIN_UMASK`).
- nginx refuse `/install/` et `/conf/`, les fichiers cachés et les copies (`.old`, `.bak`, `.sql`…).
- Expéditeur des e-mails : `noreply@<domaine>`. L'envoi lui-même se règle dans Dolibarr.
- Aucun module de Dolibarr n'est activé d'office : l'administrateur les choisit à la première connexion.

**Empreinte de l'archive.** Dolibarr ne publie pas l'empreinte de ses archives. Le module connaît celle de la 24.0.4. Pour une autre version, il note l'empreinte au premier téléchargement sur ce serveur, puis refuse toute archive différente sous le même numéro. Le premier téléchargement repose donc sur HTTPS et GitHub.

## 7. Mettre à jour, désactiver, désinstaller le module

Tout se fait dans **Modules > Modules externes** ; les règles communes sont dans [`doc_modules-externes.md`](doc_modules-externes.md#12-cycle-de-vie).

**Les sites Dolibarr ne dépendent pas du module.** Ils continuent de fonctionner s'il est arrêté, désactivé ou désinstallé.

- **Mettre à jour** ou **revenir en arrière** change le module, pas la version de Dolibarr des sites.
- **Désinstaller** garde les données du module (versions épinglées, empreintes, résultats des tâches), sauf si la case « Supprimer les données du module » est cochée.

## 8. Échecs et dépannage

Une création qui échoue ne laisse rien : le site, son compte et sa base sont retirés, et la tâche dit pourquoi. Si le retrait lui-même échoue, le panneau le signale à l'administrateur.

| Code | Cause | Que faire |
|---|---|---|
| `SITE_NOT_CREATED` | domaine ou compte pris entre le contrôle et la création | changer de nom |
| `INSTALL_FAILED` | base, téléchargement ou scripts de Dolibarr | lire le journal du module |
| `ARCHIVE_CHANGED` | archive différente de celle déjà installée sous ce numéro | ne pas forcer ; vérifier la version auprès de Dolibarr |
| `MODULE_STOPPED` | le module s'est arrêté pendant la tâche | relancer la création |
| `PANEL_RESTARTED` | le panneau a redémarré pendant la tâche | relancer la création |
| `JOB_EXPIRED` | la tâche a duré plus d'une heure | lire le journal du module, puis relancer |

Journal du module : bouton **Journaux** de la page Modules, ou :

```sh
sudo wpanelctl module:external:logs --name=dolibarr --lines=200
```

- **Une seule version proposée (24.0.4)** : la liste de GitHub n'a pas pu être lue. Le module réessaie au bout de dix minutes ; la liste lue est gardée une heure.
- **Mot de passe perdu** : il n'est gardé nulle part. Se servir de la réinitialisation de Dolibarr si son envoi d'e-mails est réglé, ou le faire changer par un autre administrateur de Dolibarr.

## 9. Limites

- **Versions de Dolibarr** : le module n'en fait pas la mise à jour sur un site existant. Elle se fait selon la documentation de Dolibarr, sous le compte du site ; `/install/` est refusé par nginx.
- **Tâches planifiées** : aucune n'est créée. Les travaux planifiés de Dolibarr se règlent dans l'onglet Tâches cron du site.
- **Client** : le panneau n'accepte un client qu'avec au moins un site. Le tout premier site d'un nouveau client ne peut donc pas lui être attribué à la création : créer le site, puis le client.
- **Dernières secondes** : la page peut annoncer le site créé alors que la tâche est encore en cours ; le mot de passe n'apparaît qu'à la fin.
- **arm64** : le paquet est publié, mais n'a jamais été essayé sur une vraie machine arm64.
