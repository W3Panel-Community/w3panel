# Module Staging

[English](../../en/modules/staging.md) · **Français**

Le module `staging` crée une copie d'un site, isolée de lui, pour essayer des changements ; il la remet ensuite à jour depuis la production, à la demande. C'est un [module optionnel](doc_modules-optionnels.md) compilé dans W3Panel, désactivé par défaut. Il ne dépend pas du module Git et ne lance aucune commande `git`.

La copie va toujours de la production vers le Staging. La production est seulement lue.

## Sommaire

1. [Activer le module](#1-activer-le-module)
2. [Créer un Staging](#2-créer-un-staging)
3. [Après la création](#3-après-la-création)
4. [Actualiser depuis la production](#4-actualiser-depuis-la-production)
5. [Ce qui n'est pas copié](#5-ce-qui-nest-pas-copié)
6. [Droits](#6-droits)
7. [Échec, arrêt et suppression](#7-échec-arrêt-et-suppression)
8. [Fonctionnement interne](#8-fonctionnement-interne)
9. [Limites](#9-limites)

## 1. Activer le module

Un administrateur active le module dans la page **Modules**, puis coche les sites concernés. En ligne de commande :

```sh
wpanelctl module:enable --name=staging
wpanelctl module:site:enable --name=staging --domainName=www.example.com
```

L'onglet **Staging** apparaît alors sur le site de production. Types pris en charge : PHP, WordPress, HTML statique, Node.js et Python. Un proxy inverse n'a rien à copier.

Module désactivé ou site décoché : l'onglet disparaît, les Staging existants restent en ligne.

## 2. Créer un Staging

L'onglet montre ce qui sera fait avant de le faire :

- les **noms**, imposés par le préfixe `staging` :

  | | Production | Staging |
  |---|---|---|
  | Domaine (sous-domaine) | `blog.example.com` | `staging-blog.example.com` |
  | Domaine nu ou en `www.` | `example.com` ou `www.example.com` | `staging.example.com` |
  | Compte Linux | `shop` | `staging-shop` |
  | Base, utilisateur SQL | `shopdb`, `shopus` | `staging-shopdb`, `staging-shopus` |

  Un domaine nu garde un point : `staging-example.com` serait un autre nom de domaine, à acheter à part ;

- la liste des **fichiers `.env`** trouvés, qui ne seront pas copiés ;
- les **dossiers à exclure**, sur deux niveaux, et un champ pour un dossier plus profond (50 au plus). Rien n'est coché au départ ;
- le **nom et le mot de passe** que le navigateur demandera pour ouvrir le Staging. Ce mot de passe n'est plus montré ensuite : notez-le. Il se change dans l'onglet Protection du Staging.

La création se fait en arrière-plan ; la page suit son avancement et peut être quittée. Le Staging reçoit la même version de PHP, de Node.js ou de Python que la production, ses propres base, utilisateur et mot de passe SQL, et le même client.

## 3. Après la création

| Type | Reste à faire |
|---|---|
| HTML statique | rien |
| WordPress | rien : `wp-config.php` est créé, l'adresse du site est remplacée dans la base |
| PHP | créer le `.env` ou le fichier de configuration, si l'application en a un |
| Node.js | créer le `.env`, démarrer l'application |
| Python | créer le `.env` et l'environnement virtuel, installer les dépendances, démarrer l'application |

W3Panel ne démarre pas les applications Node.js et Python, en production non plus. Avant leur démarrage, le Staging répond 502. L'onglet indique le port ou la socket à utiliser : ils sont différents de ceux de la production.

**Afficher les réglages** affiche les réglages SQL du Staging, prêts à coller (noms de variables de Laravel) :

```
DB_HOST=127.0.0.1
DB_PORT=3306
DB_DATABASE=staging-shopdb
DB_USERNAME=staging-shopus
DB_PASSWORD=…
```

Si l'application chiffre des données en base (`APP_KEY` de Laravel), reprenez cette seule clé de la production. Utilisez des clés de test pour les paiements et les e-mails.

Faites enfin pointer le DNS du Staging (`staging-blog.example.com` par exemple) vers le serveur, puis demandez son certificat Let's Encrypt dans l'onglet SSL/TLS du Staging. En attendant, le certificat est autosigné.

## 4. Actualiser depuis la production

Le bouton remplace les fichiers et les bases du Staging par ceux de la production. **Les modifications faites sur le Staging sont perdues**, sauf dans les fichiers non copiés (§5) et les dossiers exclus, laissés tels quels.

Les dossiers exclus la fois précédente restent cochés, et peuvent être changés. Sont gardés : le domaine, le certificat, l'authentification HTTP, les identifiants SQL, les réglages du site et ses tâches planifiées.

Une base ajoutée à la production depuis la création est créée sur le Staging et signalée dans le compte rendu.

## 5. Ce qui n'est pas copié

| Élément | Raison |
|---|---|
| `.env`, `.env.*` (sauf `.env.example`, `.env.sample`, `.env.dist`) | accès de la production : avec eux, le Staging écrirait dans la vraie base et enverrait de vrais e-mails |
| `.git`, `.claude` | historique et réglages propres à la production |
| `wp-config.php` | le Staging a le sien |
| tout fichier qui contient un mot de passe SQL de la production | même raison ; l'onglet en donne la liste |
| environnement virtuel Python | il garde les chemins de la production |
| liens qui sortent du site, fichiers illisibles par le compte du site | listés dans le compte rendu |
| dossiers exclus | votre choix |

Sans `vendor` ou `node_modules`, l'application ne démarre pas tant que ses dépendances ne sont pas installées.

## 6. Droits

| Action | Administrateur, gestionnaire | Client |
|---|---|---|
| Créer un Staging | oui | non |
| Actualiser, voir les réglages SQL | oui | s'il a accès aux deux sites |
| Retirer une création coupée | oui | non |
| Remettre l'état d'avant une actualisation coupée | oui | s'il a accès aux deux sites |

Les droits sont revérifiés à chaque demande. Événements d'audit : `STAGING_CREATE`, `STAGING_REFRESH`, `STAGING_RECOVER`, `STAGING_FINISHED`, `STAGING_CREDENTIALS_VIEW`, sans aucun mot de passe.

## 7. Échec, arrêt et suppression

- **Échec d'une création** : tout ce qui a été créé est supprimé.
- **Échec d'une actualisation** : fichiers et bases du Staging sont remis comme avant.
- **Redémarrage normal du panneau** : il laisse à la copie un délai pour finir, puis l'annule et remet l'état d'avant.
- **Arrêt brutal** (panne, coupure) : l'onglet le signale et propose de défaire l'opération. L'opération suivante le ferait aussi d'elle-même.
- **Supprimer un Staging** : c'est un site ordinaire, il se supprime depuis ses réglages. L'onglet de la production propose alors d'en créer un autre.
- **Supprimer la production** : le Staging reste, comme site ordinaire.

| Message | Que faire |
|---|---|
| « Espace disque insuffisant » | libérer de la place : une copie demande la taille des fichiers, trois fois celle des bases et 1 Go de marge |
| « Une autre opération est en cours sur l'un des deux sites » | attendre la fin de la sauvegarde ou du déploiement en cours |
| erreur 502 | l'application Node.js ou Python du Staging n'est pas démarrée, ou écoute ailleurs |
| erreur 401 | nom et mot de passe HTTP du Staging, dans son onglet Protection |

## 8. Fonctionnement interne

| Partie | Rôle |
|---|---|
| `internal/modules/staging` | onglet, droits, lien entre les deux sites, suivi, audit |
| `internal/module/staging.go` | contrat `StagingHost` : opérations prêtées par le cœur au seul module `staging` (liste fermée `stagingModules`) ; un refus ou un avertissement (`StagingMessage`) garde ses valeurs à part, pour que son texte se traduise |
| `internal/sitestaging` | création, copie, actualisation, retour arrière, reprise |
| `internal/stagingfiles` | fichiers, exécuté par `w3panel-restore-files staging-*` sous le compte de chaque site |
| `internal/stagingname` | noms et préfixe réservé : `staging-` est refusé pour un compte, une base ou un utilisateur SQL ordinaires |

Le module est dans le binaire `w3panel` seulement : ni route d'API, ni opération root, ni commande `wpanelctl` propre. Étiquette d'exclusion : `w3panel_nostaging`.

**Une copie, dans l'ordre :**

1. verrous des deux sites (`sitelock`) ; la production reste en ligne ;
2. export des bases de la production, écrit chez le Staging ;
3. archive lue sous le compte de la production et extraite à part sous celui du Staging, reliées par un tube. Aucun compte ne lit les fichiers de l'autre, et un fichier contenant un mot de passe SQL ne quitte pas la production ;
4. pour une actualisation : bases du Staging exportées, opération notée dans la table `config` (`staging_pending.<compte>`) avant tout changement ;
5. fichiers échangés, bases vidées puis importées sous l'utilisateur SQL du Staging, clause `DEFINER` retirée ;
6. WordPress : préfixe des tables repris, `wp-config.php` créé s'il manque (`WP_ENVIRONMENT_TYPE` à `staging`, Redis coupé), adresse remplacée par `wp search-replace`.

`databases.EmptyDatabase` refuse toute base dont le nom ne commence pas par `staging-`.

Tables du module : `w3panel_staging` et `w3panel_staging_operation` ([modèle de données](../donnees/doc_modele-donnees.md)). Aucun mot de passe n'y est écrit.

## 9. Limites

- Une base SQLite est copiée comme un fichier : si la production y écrit au même moment, la copie peut être incomplète. Quelques secondes peuvent aussi séparer les fichiers des bases.
- L'adresse n'est remplacée que pour WordPress. Un réseau WordPress en sous-domaines n'est pas adapté.
- Le mot de passe SQL est cherché en clair seulement. Les clés de paiement ou d'e-mail écrites dans le code ne sont pas reconnues.
- Les e-mails envoyés par le Staging ne sont pas bloqués.
- Vhost modifié à la main, réglages PHP et tâches planifiées de la production ne sont pas repris. Les procédures et événements MariaDB non plus.
- Un client changé sur la production après la création est à changer aussi sur le Staging.
- Un Staging double la place prise par le site.
- Une seule copie par site ; pas de publication du Staging vers la production.
