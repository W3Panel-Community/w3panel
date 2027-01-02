# Bases de données des sites

[English](../../en/modules/sql-databases.md) · **Français**

Ce document décrit les bases de données **des sites** : serveurs MySQL, MariaDB et PostgreSQL enregistrés dans le panneau, bases et utilisateurs SQL de chaque site, relais vers Adminer, installation de PostgreSQL et bases SQLite3 liées. La base SQLite interne du panneau (`db.sq3`) est décrite dans [doc_modele-donnees.md](../donnees/doc_modele-donnees.md). Les dumps, exports, imports et sauvegardes des bases sont dans [doc_sauvegardes.md](doc_sauvegardes.md).

Paquets couverts : `internal/sqlserver`, `internal/mysqladmin`, `internal/pgadmin`, `internal/databases`, `internal/pginstall`, `internal/adminer`, `internal/fastcgi`, `internal/sitesqlite`.

## Sommaire

1. [Vue d'ensemble](#1-vue-densemble)
2. [Données enregistrées](#2-données-enregistrées)
3. [internal/sqlserver](#3-internalsqlserver)
4. [internal/mysqladmin](#4-internalmysqladmin)
5. [internal/pgadmin](#5-internalpgadmin)
6. [internal/databases](#6-internaldatabases)
7. [internal/pginstall et w3panel-postgresql](#7-internalpginstall-et-w3panel-postgresql)
8. [Adminer : internal/adminer et internal/fastcgi](#8-adminer--internaladminer-et-internalfastcgi)
9. [internal/sitesqlite](#9-internalsitesqlite)
10. [Points d'entrée](#10-points-dentrée)
11. [Paramètres](#11-paramètres)
12. [Événements d'audit](#12-événements-daudit)
13. [Tests](#13-tests)
14. [Limites connues](#14-limites-connues)

## 1. Vue d'ensemble

Deux familles de moteurs sont gérées (G-052) : MySQL/MariaDB et PostgreSQL. Chaque famille a son pilote Go et **un seul serveur actif** : celui où sont créées les nouvelles bases de cette famille. Une base reste rattachée au serveur sur lequel elle a été créée, même si un autre serveur devient actif ensuite.

```text
 panneau (internal/panel)   API (internal/api/routes)   wpanelctl (internal/cli)   module MCP
            \                       |                          /                    /
             +-------------- internal/databases.Service ------+--------------------+
                              |                 |
                 internal/mysqladmin     internal/pgadmin        (pilotes go-sql-driver/mysql, pgx v5)
                              \                 /
                            internal/sqlserver (moteurs, familles, droits, Server)

 /adminer/  : internal/panel/adminer.go -> internal/adminer.Gateway -> internal/fastcgi.Client
              -> PHP-FPM w3panel-adminer (MySQL, MariaDB, PostgreSQL)
              -> PHP-FPM w3panel-adminer-sqlite@<compte> (bases SQLite liées, internal/sitesqlite)
```

Le service `databases.Service` est construit une fois par `services.Build` (`internal/services/services.go`), commun au panneau, à l'API et à `wpanelctl`. Il n'existe que si le secret applicatif (`/etc/w3panel/app_secret`) est lisible : les mots de passe des serveurs et des utilisateurs SQL sont chiffrés avec lui (`internal/secret`).

Règles transverses :

- Les noms de bases et d'utilisateurs sont contrôlés par liste blanche avant tout envoi au serveur (`checkName` dans `mysqladmin` et `pgadmin`, `nameRe` dans `databases`).
- Les identifiants SQL ne passent jamais en argument de commande : entrée standard des scripts (`databases.ConnInput`) ou paramètres FastCGI pour Adminer.
- Chaque opération qui crée sur le serveur SQL puis enregistre dans le panneau défait la création si l'enregistrement échoue (compensation par `context.WithoutCancel`).
- Une base peut avoir plusieurs utilisateurs SQL ; un utilisateur n'appartient qu'à une base. Supprimer la base garde ses utilisateurs (voir [Utilisateurs sans base](#utilisateurs-sans-base-freeusersgo)). Un site n'a qu'un client (règle « un seul client par site ») ; l'accès aux bases suit l'accès au site (`site.Repo.CanAccess`).

## 2. Données enregistrées

Tables de la base du panneau (`internal/store/sql/0001_base_schema.sql`, `0005_database_server_port_unique.sql`, `0042_site_sqlite.sql`, `0048_database_free_user.sql`) :

| Table | Colonnes utiles | Contraintes |
|---|---|---|
| `database_server` | `engine` (`MySQL`, `MariaDB`, `PostgreSQL`), `version`, `host`, `port`, `user_name`, `password` (chiffré), `certificate` (PEM facultatif), `is_active`, `is_default` | index unique `host_port_user_name_idx (host, port, user_name)` |
| `"database"` | `site_id`, `database_server_id`, `name` | `name` unique sur tout le panneau ; `site_id` et `database_server_id` en `ON DELETE CASCADE` |
| `database_user` | `database_id`, `user_name`, `password` (chiffré), `permissions` (`rw`, `ro`) | `user_name` unique sur tout le panneau ; `database_id` en `ON DELETE CASCADE` |
| `w3panel_database_free_user` | `site_id`, `database_server_id`, `database_name` (base supprimée), `user_name`, `password` (chiffré), `permissions` | utilisateurs sans base ; `user_name` unique, jamais présent aussi dans `database_user` (contrôlé par `userNameFree`) ; `site_id` en `ON DELETE CASCADE` |
| `w3panel_site_sqlite` | `site_id`, `path` (chemin réel relatif au dossier du site), `created_at`, `created_by` | index unique `(site_id, path)` ; `site_id` en `ON DELETE CASCADE` |
| `config` | clé `database_max_user_connections` | voir [Paramètres](#11-paramètres) |

La famille d'un serveur se déduit de `engine` (`sqlserver.Family`) : `PostgreSQL` donne la famille `postgresql`, toute autre valeur (y compris vide) la famille `mysql`. En SQL, la condition est construite par `databases.familyCondition` (`engine = 'PostgreSQL'` ou `engine <> 'PostgreSQL'`).

Supprimer un serveur de `database_server` effacerait en cascade les fiches de ses bases : `Service.DeleteServer` le refuse donc tant qu'une base ou un utilisateur sans base y est rattaché (`ErrServerInUse`).

## 3. internal/sqlserver

Fichier unique `internal/sqlserver/sqlserver.go`, sans dépendance au reste du projet. Il porte le vocabulaire commun aux deux moteurs.

| Élément | Rôle |
|---|---|
| `EngineMySQL`, `EngineMariaDB`, `EnginePostgreSQL` | valeurs de `database_server.engine` |
| `FamilyMySQL` (`mysql`), `FamilyPostgreSQL` (`postgresql`) | familles ; valeurs acceptées par les formulaires, l'API (`engine`) et `wpanelctl db:add --engine` |
| `Family`, `ValidFamily`, `DefaultPort` (3306 ou 5432), `Label` | conversions |
| `PermReadWrite` (`rw`), `PermReadOnly` (`ro`), `PermData` (`data`), `PermTables` (`tables`) | droits d'un utilisateur ; `data` et `tables` sont réservés aux comptes temporaires du module MCP, jamais proposés aux sites |
| `Server` | paramètres de connexion : `Engine`, `Host`, `Port`, `User`, `Password` (déchiffré), `CA` (PEM) |
| `QueryResult`, `AddRow`, `TextValue` | résultat d'une lecture SQL en texte, borné en lignes et en octets (`Truncated`) ; octets non UTF-8 rendus en `\x…`, dates en RFC 3339 |

## 4. internal/mysqladmin

Administration d'un serveur MySQL ou MariaDB avec `github.com/go-sql-driver/mysql`.

### Connexion

`mysqladmin.Open(ctx, Server)` ouvre la connexion d'administration (`openDB`) :

- serveur de la machine (voir « Serveur de la machine ») : socket Unix ; les autres : TCP vers `host:port` ; délai de connexion 10 s, lecture et écriture 60 s, deux connexions au plus (`SetMaxOpenConns(2)`) ;
- `InterpolateParams = true` : les paramètres sont échappés par le pilote, car `CREATE USER` et `GRANT` ne se préparent pas partout ;
- avec `Server.CA` : TLS 1.2 minimum, certificat du serveur vérifié contre ce PEM et contre le nom `Host`. La configuration TLS est enregistrée globalement par le pilote sous un nom `w3panel-<n>` et retirée à la fermeture (`Admin.Close`) ;
- détection : `SHOW VARIABLES LIKE 'version'` (présence de « maria » → `MariaDB`) et `innodb_version`, réduite à « majeur.mineur » (`Admin.Version`).

### Serveur de la machine

`sqlserver.Server.Local()` (`internal/sqlserver/local.go`, G-508) reconnaît le serveur SQL de la machine : adresse de bouclage (`127.0.0.1`, `::1`, `localhost`), port par défaut du moteur, pas de certificat d'autorité, et serveur installé (`/usr/sbin/mariadbd` ou `mysqld`, `/usr/lib/postgresql/*/bin/postgres`). Il n'est joint que par son socket Unix :

| Moteur | Socket | Chemins concernés |
|---|---|---|
| MariaDB, MySQL | `/run/mysqld/mysqld.sock` | `mysqladmin.openDB`, `ClientOptions` (`socket=` à la place de `port=`), Adminer (`W3PANEL_ADMINER_CONNECT`) |
| PostgreSQL | `/run/postgresql` | `pgadmin.config`, `PGConnInput`, Adminer |

Raison : pendant un redémarrage, un compte de site peut ouvrir le port 3306 ou 5432 à la place du serveur ; il recevait le mot de passe d'administration, donc les bases de tous les sites. Les dossiers des sockets appartiennent à `mysql` et à `postgres`. **Socket absent : erreur, jamais de retour au port.** MariaDB voit donc le panneau comme `w3panel@localhost`, compte créé par l'installation. L'adresse enregistrée, affichée et donnée aux sites ne change pas. Limites : L421.

### Opérations (`*Admin`)

| Méthode | SQL envoyé |
|---|---|
| `Databases`, `HasDatabase` | `SHOW DATABASES` |
| `CreateDatabase` | `CREATE DATABASE IF NOT EXISTS \`nom\`` |
| `CreateDatabaseCollate` | idem avec `CHARACTER SET <jeu> COLLATE <interclassement>` ; interclassement pris dans la liste fermée `mysqladmin.Collations` (jeu = partie avant le premier `_`) |
| `DropDatabase` | `DROP DATABASE IF EXISTS` |
| `CreateUser` | voir ci-dessous |
| `DropUser` | `DROP USER IF EXISTS ?@'%'` puis `FLUSH PRIVILEGES` (la base passée est ignorée) |
| `ReplaceUser` | `DropUser` puis `CreateUser` (changement de mot de passe ou de droits) |
| `SuspendUser` | si le compte existe : `REVOKE ALL PRIVILEGES, GRANT OPTION`, puis `ALTER USER … ACCOUNT LOCK` (MariaDB 10.4.2, MySQL 5.7.6 ; ignoré sur un serveur plus ancien), puis `KILL CONNECTION` de ses connexions, au mieux |
| `LimitUserConnections` | `ALTER USER ?@'%' WITH MAX_USER_CONNECTIONS n` si le compte existe dans `mysql.user` |

`CreateUser(user, password, perm, database)` crée toujours le compte en `'<user>'@'%'` :

1. `CREATE USER ?@'%' IDENTIFIED BY ?` ; sur MySQL antérieur à 8.4 seulement, `IDENTIFIED WITH mysql_native_password BY ?` (`nativePassword`) ;
2. `GRANT USAGE ON *.*` ;
3. droits sur la base, le nom passé par `grantDB` (« _ », « % » et « \ » échappés, car ce sont des jokers dans un `GRANT`) :
   - `rw` : `SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, REFERENCES, INDEX, ALTER, CREATE TEMPORARY TABLES, LOCK TABLES, EXECUTE, CREATE VIEW, SHOW VIEW, CREATE ROUTINE, ALTER ROUTINE, EVENT, TRIGGER` (`readWritePrivileges`), puis `MAX_USER_CONNECTIONS` réglé ;
   - `ro` : `SELECT`, puis `MAX_USER_CONNECTIONS` réglé ;
   - `data` : `SELECT, INSERT, UPDATE, DELETE`, puis `MAX_USER_CONNECTIONS 1` ;
4. `FLUSH PRIVILEGES`.

Si une étape après la création échoue, le compte est supprimé (`DROP USER IF EXISTS`) avant de rendre l'erreur.

Le plafond de connexions vient de `Admin.MaxUserConnections`, posé par `databases.Service` (`SetMaxUserConnections`). Constantes : `DefaultMaxUserConnections = 30`, `MaxUserConnectionsLimit = 10000` ; 0 signifie sans plafond.

Noms : `^[a-z][-a-z0-9]+$` (casse ignorée), 64 caractères au plus. Un nom refusé donne `ErrInvalidName` et n'est jamais envoyé.

### Accès aux données (`data.go`)

`OpenData(ctx, Server, database, multi)` ouvre une connexion (une seule, délai `DataTimeout` = 30 s) dans la base, avec le compte temporaire fourni par `databases` :

- `DataConn.Query` lit le résultat d'une seule instruction par l'interface brute du pilote, borné par `maxRows` et `maxBytes` ;
- `DataConn.Execute` passe `START TRANSACTION`, les instructions (`multi = true` : `MultiStatements`), puis `COMMIT` ; `ROLLBACK` en cas d'erreur. Le total des lignes touchées vient de `mysql.Result.AllRowsAffected`.

Un délai dépassé est rendu comme `context.DeadlineExceeded` (`timeoutErr`) et non comme la connexion coupée que rend le pilote.

## 5. internal/pgadmin

Administration d'un serveur PostgreSQL 16 ou plus (`MinMajor`) avec `github.com/jackc/pgx/v5`, mêmes méthodes que `mysqladmin.Admin`.

### Connexion

`pgadmin.Open` se connecte à la base `postgres` (`config`) : aucune variable `PG*` ni `.pgpass` n'est lue, `sslmode=disable` sans certificat d'autorité, TLS 1.2 vérifié (chaîne et nom) avec `Server.CA`. `application_name` vaut `w3panel`. La version vient de `SHOW server_version_num` ; un serveur plus ancien que 16 donne `ErrTooOld`.

### Modèle de droits

Pour une base `b` :

- un rôle propriétaire `b_owner` sans connexion (`OwnerRole`), propriétaire de la base. Le compte du panneau en devient membre (`GRANT … TO CURRENT_USER WITH INHERIT TRUE, SET TRUE`, `selfGrant`), car PostgreSQL 16 ne donne au créateur d'un rôle que son administration ;
- `REVOKE ALL ON DATABASE b FROM PUBLIC` : seuls les utilisateurs de la base s'y connectent ;
- utilisateur `rw` : rôle `LOGIN`, `GRANT CONNECT`, membre de `b_owner`, et `ALTER ROLE … IN DATABASE b SET role TO 'b_owner'`. Ses objets appartiennent ainsi à `b_owner` et restent accessibles aux autres utilisateurs de la base ;
- utilisateur `ro` : `GRANT CONNECT`, puis dans la base (sous `SET ROLE b_owner`) `USAGE` sur le schéma `public`, `SELECT` sur les tables et séquences existantes, et `ALTER DEFAULT PRIVILEGES` pour celles que `b_owner` créera ;
- compte `data` (module MCP) : `USAGE` sur `public`, `SELECT, INSERT, UPDATE, DELETE` sur les tables existantes, `USAGE, SELECT, UPDATE` sur les séquences, sans appartenance à `b_owner` ni droits par défaut.
- compte `tables` (module MCP) : mêmes droits que `rw` (membre de `b_owner`, rôle pris d'office), car PostgreSQL réserve `ALTER TABLE` et `DROP TABLE` au propriétaire. Vues, fonctions et extensions de confiance sont donc permises aussi, comme pour l'utilisateur du site. MySQL et MariaDB : `SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, REFERENCES, INDEX, ALTER` sur la base, une connexion au plus ; ni vues, ni procédures, ni déclencheurs, qui garderaient pour auteur un compte supprimé.

Les noms suivent le même motif que MySQL, sans `_` : le suffixe `_owner` ne peut donc pas être pris par un utilisateur. Longueur : nom + `_owner` ≤ 63 octets.

### Opérations

- `CreateDatabase` : refuse si `b_owner` existe déjà (`ErrRoleExists`), crée le rôle, puis la base, puis retire l'accès de `PUBLIC`. Un échec ne retire que ce que l'appel a créé : une base du même nom qui existait déjà n'est jamais supprimée.
- `DropDatabase` : `DROP DATABASE IF EXISTS … WITH (FORCE)` (connexions coupées), puis `DROP ROLE IF EXISTS b_owner`.
- `CreateUser` : refuse un rôle existant (`ErrRoleExists`), ce qui protège les comptes du serveur, celui du panneau compris. Le mot de passe est envoyé déjà haché en SCRAM-SHA-256 (`scramVerifier` : PBKDF2-SHA-256, 4096 itérations, sel aléatoire de 16 octets) : il n'apparaît jamais en clair dans une requête ni dans les journaux du serveur. En cas d'échec, `DropUser` est appelé.
- `DropUser(user, database)` : dans la base, `REASSIGN OWNED BY user TO b_owner` puis `DROP OWNED BY user` ; ensuite `DROP OWNED BY` (droits partagés) et `DROP ROLE`. Rôle absent : rien.
- `ReplaceUser` : `DropUser` puis `CreateUser` ; les objets de l'utilisateur restent à la base.
- `SuspendUser` : `ALTER ROLE user NOLOGIN` ; les droits et l'appartenance à `b_owner` sont partis avec la base.

### Accès aux données (`data.go`)

`pgadmin.OpenData` ouvre la base avec `statement_timeout` = 30 s (`DataTimeout`). `Query` utilise le protocole étendu (`QueryExecModeDescribeExec`) : une seconde instruction est refusée par le serveur. `Execute` envoie toutes les instructions en une requête simple : PostgreSQL les exécute dans une seule transaction implicite.

## 6. internal/databases

Cas d'usage partagés par le panneau, l'API, `wpanelctl` et le module MCP.

### Type `Service`

```go
type Service struct {
	DB       *store.DB
	Cipher   *secret.Cipher
	Open     func(ctx context.Context, s mysqladmin.Server) (Admin, error)            // nil : OpenReal
	Probe    Probe                                                                    // nil : ProbeReal
	OpenData func(ctx context.Context, s sqlserver.Server, database string, multi bool) (DataConn, error) // nil : OpenDataReal
	Now      func() time.Time
}
```

`Admin` est l'interface commune (`HasDatabase`, `CreateDatabase`, `DropDatabase`, `CreateUser`, `DropUser`, `ReplaceUser`, `SuspendUser`, `Close`), réalisée par `mysqladmin.Admin` et `pgadmin.Admin`. `OpenReal` choisit le pilote selon `Server.Family()`. Les champs `Open`, `Probe` et `OpenData` sont remplacés par des faux dans les tests.

À chaque ouverture (`Service.admin`), un serveur qui sait plafonner les connexions (interface `connectionLimiter`, MySQL/MariaDB seulement) reçoit le plafond réglé.

### Règles de saisie

| Règle | Où |
|---|---|
| Nom de base et d'utilisateur : 6 à 12 caractères (`MinNameLength`, `MaxNameLength`), `^[a-z][-a-z0-9]+$` casse ignorée | `ValidateDatabaseName`, `ValidateUserName` |
| Nom de base unique dans le panneau et absent du serveur actif | `ValidateDatabaseName` |
| Nom d'utilisateur unique sur tous les sites, différent du compte Linux d'un site (`site.user`, casse ignorée), non réservé | `ValidateUserName`, `ReservedUserName` |
| Noms réservés : `root`, `mysql`, `mariadb`, `debian-sys-maint`, `postgres`, `public`, `w3panel`, préfixe `lpimport-`, et tout `user_name` d'un serveur enregistré | `reservedUserNames`, `ReservedUserName` |
| Nom d'utilisateur différent du nom de la base à la création d'une base (`ErrSameName`) | `AddDatabaseCollate` |
| Mot de passe : 12 à 40 caractères, sans caractère de contrôle ASCII | `ValidatePassword` |
| Droits : `rw` ou `ro` seulement depuis les formulaires et l'API | `AddUser`, `EditUser` |

Les erreurs de saisie sont rendues dans `Violations` (`map[string][]string`, clé = champ du formulaire : `name`, `userName`, `userPassword`, `password`, `permissions`, `database`, `engine`, `collation`, `host`, `port`, `certificate`). Les messages sont en anglais et traduits par le catalogue : `MsgExists`, `MsgReservedUser`, `MsgCredentials`, `ErrSameName`, `validate.MsgChoice`…

### Bases

`AddDatabaseCollate(ctx, family, siteID, name, user, password, collation)` (et ses raccourcis `AddDatabase`, `AddDatabaseOn`) :

1. famille et interclassement contrôlés (interclassement : famille MySQL et liste `mysqladmin.Collations` seulement) ;
2. verrou du site (`lockSite` → `site.Repo.Lock`, fichier `/var/lib/w3panel/site-locks/<compte>.lock`), site relu sous le verrou (`sitelock.ErrGone` s'il a disparu) ;
3. serveur actif de la famille (`ActiveServerFor`, `ErrNoServer` sinon), connexion d'administration ;
4. validations ci-dessus ;
5. création de la base, puis de l'utilisateur `rw`, puis retour des utilisateurs sans base (voir plus bas) ; si l'un échoue, tout est défait ;
6. dans une transaction SQLite : insertion dans `"database"` puis dans `database_user` (mot de passe chiffré) ; si elle échoue, utilisateur et base sont supprimés du serveur, et les utilisateurs rendus sont bloqués de nouveau.

`DeleteDatabase(siteID, name)` prend le verrou du site, supprime la base sur **son** serveur, passe `SuspendUser` sur chacun de ses utilisateurs, puis les déplace dans `w3panel_database_free_user`. Un échec laisse la base enregistrée ; l'appel est rejouable. Exception : les utilisateurs d'une base de Staging (préfixe réservé) sont supprimés, car la copie les recrée. `DeleteSiteDatabases` supprime toutes les bases d'un site et tous ses utilisateurs, avec ou sans base ; il est passé en rappel à `siteops.Ops.DeleteSite` par le panneau, l'API, `wpanelctl` et l'annulation d'une création WordPress (`internal/sitecreate/wordpress.go`).

`UniqueNames` donne les premiers noms libres `wpdb01`… et `wpus01`… pour la création d'un site WordPress.

`RecreateSiteDatabases(siteID)` recrée sur leurs serveurs les bases absentes (vides) et chaque utilisateur avec son mot de passe enregistré (`ReplaceUser`). Une base en échec n'arrête pas les autres. Appelé par la reconstruction d'un serveur (`internal/hostrebuild`) ; les données reviennent ensuite par la restauration de l'archive du site.

### Utilisateurs sans base (`freeusers.go`)

Supprimer une base garde ses utilisateurs, avec leur mot de passe et leurs droits enregistrés (G-465). Sur le serveur, ils n'ont plus aucun droit et ne peuvent plus se connecter :

- MySQL et MariaDB laissent, après `DROP DATABASE`, les droits attachés au **nom** de la base. Sans `REVOKE`, l'ancien utilisateur lirait la base qu'un autre site créerait ensuite sous ce nom ;
- une connexion déjà ouverte sur la base garde ses droits après `REVOKE` et `ACCOUNT LOCK` : elle est coupée.

Un utilisateur sans base en retrouve une de trois façons, toujours sur le même site et le même serveur SQL :

| Cas | Fonction | Mot de passe et droits |
|---|---|---|
| une base est créée sous le nom de la base supprimée | `AddDatabaseCollate`, d'office pour tous ses anciens utilisateurs ; `user` et `password` peuvent rester vides | gardés |
| une base est créée avec le nom de l'utilisateur dans `user` | `AddDatabaseCollate` | droits gardés ; mot de passe gardé si `password` est vide, sinon remplacé |
| l'utilisateur est rattaché à une base existante | `AddUser` | droits demandés ; mot de passe gardé si `password` est vide, sinon remplacé |

`ReplaceUser` supprime alors le compte bloqué et le recrée : il est débloqué et n'a de droits que sur cette base. `FreeUsers(ctx, db, siteID)` et `FreeUser(siteID, userName)` lisent ces utilisateurs. Leur nom reste pris pour tous les sites, et pour les comptes Linux des nouveaux sites (`internal/sitecreate`).

### Utilisateurs SQL

| Méthode | Comportement |
|---|---|
| `AddUser(siteID, databaseID, user, password, perm)` | verrou du site, validations, base du site contrôlée, création sur le serveur de la base (ou retour d'un utilisateur sans base du site) puis insertion ; échec de l'insertion : création défaite |
| `EditUser(siteID, userName, password, perm)` | verrou du site, puis `ReplaceUser` sur le serveur de la base (suppression puis recréation), puis mise à jour de la ligne |
| `DeleteUser(siteID, userName)` | verrou du site, `DropUser` sur le serveur, puis suppression de la ligne ; avec ou sans base |
| `SiteUser`, `SiteDatabase`, `SiteDatabases` | lectures limitées au site : un objet d'un autre site donne `ErrNotFound` |
| `UserCredentials(userID)` | nom, mot de passe déchiffré, base, domaine du site et serveur **de la base** ; sert à la connexion automatique d'Adminer ; le contrôle d'accès au site reste à l'appelant |
| `PasswordHint(table, id)` | rappel `secret.Hint` (points et trois derniers caractères) pour `database_user` ou `database_server` |

Création, modification et suppression d'une base ou d'un utilisateur prennent toutes le verrou du site ; site occupé au-delà de 5 s : `sitelock.ErrBusy`, rien n'est changé.

### Serveurs SQL (`servers.go`)

| Méthode | Comportement |
|---|---|
| `ListServers`, `GetServer` | lignes `ServerRow`, sans mot de passe |
| `ServerByID`, `ActiveServer` (famille MySQL), `ActiveServerFor` | `Server` avec mot de passe déchiffré ; `ErrNoServer` si absent |
| `SaveServer(id, ServerInput)` | `id = 0` : ajout, sinon modification. Hôte : adresse IP (sans zone `%`) ou nom DNS ; port 1 à 65535 ; mot de passe toujours ressaisi ; certificat PEM lisible. Triplet (hôte, port, utilisateur) unique. Connexion d'essai (`Probe`) qui donne moteur et version ; refus : violation `MsgCredentials` sur `host`. Mot de passe chiffré. Une modification garde `is_active` et `is_default`. |
| `SetActiveServer(id)` | connexion d'essai (`ErrCredentials` si refus), puis, dans une transaction, `is_active` passé au serveur `id` et retiré au seul serveur actif de la même famille. Rend l'ancien et le nouveau. |
| `DeleteServer(id)` | retire la ligne seulement (rien sur le serveur distant). Serveur actif ou par défaut : ignoré (résultat `nil`). Serveur portant des bases : `ErrServerInUse`. |

Entrée standard des scripts d'export et d'import (utilisée par `internal/backup`) :

- `ClientOptions` : fichier d'options `[client]` (`host`, `port`, `user`, `password` entre guillemets, `\` et `"` échappés), suivi du certificat d'autorité réencodé (`normalizeCA` ne garde que des blocs `CERTIFICATE` lisibles) ;
- `PGConnInput` : hôte, port, utilisateur, mot de passe, une ligne chacun, puis le certificat ;
- `ConnInput` choisit selon la famille. Une valeur contenant un caractère de contrôle est refusée.

### Comptes temporaires

Quelques usages créent un compte SQL pour une seule opération, sur la seule base visée, puis le suppriment (`tempAccount`, suppression bornée à une minute et faite même après annulation du contexte) :

| Usage | Préfixe | Droits | Fonction |
|---|---|---|---|
| Import d'un dump (`wpanelctl db:import`, API, restauration) | `lpimport-` + 16 hexadécimaux | `rw` | `ImportAccount(serverID, database)` rend l'entrée de connexion et la fonction de suppression |
| Import d'un dump depuis la page des bases (G-464) : lecture du contenu, et retrait de ce qu'un import en échec a créé | `lpimport-` + 16 hexadécimaux | `rw` | `Contents(siteID, name)`, `DropAdded(siteID, name, before)` (`objects.go`) |
| Lecture SQL du module MCP | `lpmcp-` + 16 hexadécimaux | `ro` | `QueryData(siteID, name, q, maxRows, maxBytes)` |
| Modification SQL du module MCP | `lpmcp-` + 16 hexadécimaux | `data` | `ExecuteData(siteID, name, statements)` : une transaction ; la copie de la base avant l'appel est faite par l'appelant (`internal/panel/modulesite.go`, `backup.Databases.BackupDatabase`) |
| Modification des tables par le module MCP | `lpmcp-` + 16 hexadécimaux | `tables` | `ExecuteTables(siteID, name, statements)` : même copie préalable ; PostgreSQL : une transaction ; MySQL et MariaDB : ce qui précède une instruction en échec reste fait. Si le SQL supprime la base elle-même (`DROP DATABASE`, permis par le droit `DROP`), elle est recréée vide et l'appel rend `ErrDatabaseDropped` |

Le mot de passe est tiré au hasard (24 octets en hexadécimal). Le SQL du module MCP est limité à 1 Mio (`MaxStatements`, sinon `ErrTooLarge`). Les droits sont tenus par le serveur SQL, sans analyse du SQL. Le comportement vu de l'assistant est décrit dans [docs/fr/modules/doc_modules-optionnels.md](doc_modules-optionnels.md), § 4.2.

### Contenu d'une base (`objects.go`)

`Contents` lit la liste des objets d'une base (tables, vues, séquences, procédures, fonctions, déclencheurs, événements), 200 000 au plus. `DropAdded` relit cette liste après un import en échec et supprime ce qui n'y était pas avant : les vues d'abord, puis les tables et le reste, par lots de 500 instructions. MySQL et MariaDB : `foreign_key_checks = 0` ; PostgreSQL : `CASCADE`. Les déclencheurs partent avec leur table.

### Analyse d'un dump (`internal/sqldump`)

`sqldump.Scan(r, Options{PostgreSQL, Database})` lit un dump en flux, sans rien exécuter, et rend les objets qu'il crée, remplit, modifie ou supprime (`Summary.Created`, `Summary.Objects`). `Summary.Existing(present, pg)` donne ceux qui sont déjà dans la base. L'analyse suit les chaînes, les commentaires conditionnels de MySQL (`/*!40101 … */`), `DELIMITER`, les chaînes `$étiquette$` et les données de `COPY … FROM stdin`.

Instructions refusées (`ForbiddenError`) : `USE`, `CREATE DATABASE` ou nom qualifié visant une autre base (MySQL, MariaDB), `DROP DATABASE`, `DROP SCHEMA`, `DROP OWNED`, `DROP … CASCADE` d'autre chose qu'une table ou une vue (PostgreSQL), et les commandes `\` de `psql` sauf `\restrict` et `\unrestrict`, écrites par `pg_dump`.

C'est un garde-fou contre l'écrasement de données, pas une frontière de sécurité : du SQL construit à l'exécution n'est pas vu. La frontière reste le compte SQL, limité à la base. L'import lui-même est décrit dans [doc_sauvegardes.md](doc_sauvegardes.md).

### Plafond de connexions (`connlimit.go`)

Les sites partagent le `max_connections` du serveur MySQL/MariaDB. Chaque utilisateur `rw` ou `ro` est créé avec `MAX_USER_CONNECTIONS` réglé :

- `MaxUserConnections(ctx)` lit la clé `database_max_user_connections` de la table `config` ; absente ou hors bornes : 30 ;
- `SetMaxUserConnections(ctx, n)` enregistre `n` (0 à 10 000, 0 = sans plafond) puis appelle `ApplyMaxUserConnections` ;
- `ApplyMaxUserConnections(ctx)` pose le plafond sur chaque utilisateur des serveurs de la famille MySQL, serveur par serveur ; un serveur injoignable n'arrête pas les autres, la première erreur est rendue à la fin.

PostgreSQL n'est pas concerné.

### Lectures sans le secret applicatif

`SiteDatabaseNames(ctx, db, siteID)` et `Entries(ctx, db, name)` sont des fonctions du paquet, et non du service : elles lisent la base du panneau sans déchiffrer. `Entries` sert à l'API (`Entry`, `EntryUser` : jamais de mot de passe).

### Erreurs

| Erreur | Sens |
|---|---|
| `ErrNoServer` | aucun serveur actif pour la famille, ou serveur introuvable |
| `ErrNotFound` | base ou utilisateur inconnu, ou d'un autre site |
| `ErrCredentials` | connexion d'essai refusée à l'activation |
| `ErrServerInUse` | serveur portant des bases |
| `ErrTooLarge` | SQL du module MCP trop grand |
| `ErrDatabaseDropped` | base supprimée par le SQL de `ExecuteTables`, recréée vide |
| `sitelock.ErrGone` | site supprimé pendant l'attente du verrou |
| `mysqladmin.ErrInvalidName`, `pgadmin.ErrInvalidName`, `pgadmin.ErrRoleExists`, `pgadmin.ErrTooOld` | refus du pilote |

Sans secret applicatif, `ImportAccount` et `withData` rendent `APP_SECRET unreadable: database passwords cannot be decrypted.`

## 7. internal/pginstall et w3panel-postgresql

Installation de PostgreSQL depuis Paramètres, page des serveurs de bases (G-064, G-065). Le travail est fait par le script root `packaging/libexec/w3panel-postgresql` (installé dans `/usr/lib/w3panel/libexec/`), lancé par sudo dans une unité systemd transitoire `w3panel-postgresql` : l'opération survit à un redémarrage du panneau.

Type `pginstall.Service` (`Run system.Runner`, `DB`, `PHPDir`, `BinDir`) :

| Méthode | Rôle |
|---|---|
| `Registered` | un serveur `PostgreSQL` est-il enregistré ? |
| `ClientMissing` | outils absents : `psql`, `pg_dump` dans `/usr/bin`, et `php<v>-pgsql` pour chaque version de PHP qui a PHP-FPM |
| `Start` | action `install` (serveur local) ; refus si un serveur est déjà enregistré (`ErrInstalled`) |
| `StartClient` | action `client` (outils seuls, pour un serveur distant) ; exige un serveur enregistré (`ErrNoServer`) et des outils absents (`ErrClientInstalled`) |
| `Status` | dernière opération, au format `phpversions.Job` (`system.PostgreSQLInstallStatus`) |
| `Refusal(err)` | vrai pour les refus attendus (409 côté page), faux pour une panne |

Codes du script : 3 → `ErrBusy` (opération en cours), 4 → déjà installé. Aucun retrait n'est proposé : il supprimerait les bases des sites.

Étapes de l'action `install` (en-tête du script) : dépôt PGDG, paquets `postgresql-18`, `postgresql-client-18` et `php<v>-pgsql`, service démarré, authentification `peer` du socket local gardée pour `postgres` seulement (SCRAM pour les autres), rôle `w3panel` (`CREATEDB CREATEROLE NOSUPERUSER`, mot de passe aléatoire), `CONNECT` retiré à `PUBLIC` sur `postgres` et `template1`, enregistrement par `w3panel db register-server --engine postgresql`, rechargement des PHP-FPM. État et journal : `/var/lib/w3panel/postgresql/`. L'action `hba` est relancée par `w3panel-setup` à chaque mise à jour. Le même script sert à `w3panel-install --with-postgresql` ([doc_installation.md](../installation/doc_installation.md)).

## 8. Adminer : internal/adminer et internal/fastcgi

Adminer 6.3.0 est livré figé dans le paquet (`packaging/adminer/adminer.php`, empreinte contrôlée par `TestAdminerPinned` dans `packaging/packaging_test.go`) et installé dans `/usr/share/w3panel/adminer/`. Il est servi **par le panneau**, sur son port, derrière sa connexion, en FastCGI vers un PHP-FPM dédié. Aucun nginx n'intervient.

### Services PHP-FPM

| Unité | Compte | Pool | Socket | Particularités |
|---|---|---|---|---|
| `w3panel-adminer.service` | `w3panel-adminer` | `/etc/w3panel/adminer-fpm.conf` (`packaging/adminer/php-fpm.conf`) | `/run/w3panel-adminer/php-fpm.sock` (0660) | sans accès à `/home` (`ProtectHome=yes`), réseau IP permis (serveurs SQL), `open_basedir` limité à Adminer et `/var/lib/w3panel-adminer`, 64 Mo d'envoi, 1 h par requête |
| `w3panel-adminer-sqlite@<compte>.service` | compte du site | `/etc/w3panel/adminer-sqlite-fpm.conf` (`packaging/adminer/sqlite-fpm.conf`) | `/run/w3panel-adminer-sqlite/<compte>/php-fpm.sock` (0600, ACL pour `wpanel`) | `/home` masqué sauf `/home/<compte>`, aucun réseau (`AF_UNIX`, `IPAddressDeny=any`), `MemoryMax=256M`, `CPUQuota=50%`, 10 min par requête, `env[W3PANEL_ADMINER_SQLITE] = 1` |

Les deux lancent `/usr/lib/w3panel/php-fpm`, lien posé par `w3panel-setup` vers le PHP-FPM choisi. `wpanel` est membre du groupe `w3panel-adminer` pour joindre la socket de l'Adminer des serveurs SQL. Celle de l'Adminer SQLite d'un site n'est ouverte qu'au compte du site, qui la crée, et à `wpanel` par une ACL (`listen.acl_users` du pool) : aucun groupe n'est commun aux sites, sinon l'Adminer SQLite d'un site joindrait celui des autres.

### Relais (`adminer.Gateway`)

La fonction `serve` de `internal/app/app.go` crée la passerelle si `app.adminer_socket` n'est pas vide : `fastcgi.Client{Network: "unix", Addr: <socket>, DialTimeout: 5 s}`, `Script` = `app.adminer_script`. Sans passerelle, les routes d'Adminer renvoient à l'accueil ou répondent 404.

`Gateway.Serve(w, r, Request)` :

- n'accepte que le chemin exact `/adminer/` (`Prefix`) ; les ressources d'Adminer passent par `?file=` ;
- refuse un corps de plus de 64 Mio (413) et un corps de longueur inconnue (411) ; délai d'une requête : 1 h (`Timeout`, `MaxBody`) ;
- construit les paramètres CGI (`Params`) : en-têtes HTTP en `HTTP_*`, sauf ceux de `dropped` (en-têtes de proxy, `X-Forwarded-*`, `Authorization`, `Cookie`…) ; seuls les cookies `adminer_*` sont transmis, jamais celui de la session du panneau ;
- ajoute toujours `W3PANEL_ADMINER_SERVER` (hôte:port autorisé) et `W3PANEL_ADMINER_DRIVER` (`server` pour MySQL/MariaDB, `pgsql` pour PostgreSQL, `sqlite` pour l'Adminer d'un site : `DriverFor`) ;
- en connexion automatique (`Request.Target`), ajoute `W3PANEL_ADMINER_USER`, `W3PANEL_ADMINER_PASSWORD` et `W3PANEL_ADMINER_DB` : le mot de passe ne passe ni par le navigateur ni par la session PHP ;
- `Request.Connect` non vide : ajoute `W3PANEL_ADMINER_CONNECT`, le socket du serveur de la machine, qu'Adminer joint à la place de l'adresse affichée (G-508) ;
- `Request.Socket` non vide : la requête part vers ce socket (Adminer SQLite d'un site) au lieu du client par défaut ;
- relaie la réponse en flux, sans `Connection`, `Transfer-Encoding`, `Keep-Alive` ni `X-Powered-By` ; PHP-FPM injoignable : 502 et message en clair ; sortie d'erreur de PHP écrite au journal (2 000 octets au plus).

Le point d'entrée PHP `packaging/adminer/index.php` lit et efface ces paramètres, répond 403 à un appel sans serveur autorisé (appel direct de PHP-FPM) ou avec une autre clé de pilote dans l'adresse, réécrit le pilote d'un formulaire envoyé, désactive la connexion permanente, le contrôle de version et le lien de don. Dans l'Adminer SQLite, il n'admet que la base liée transmise (`db`) et refuse la création, le renommage et la suppression de fichiers (`database`).

`internal/panel` exclut `/adminer/` de la lecture anticipée du corps (`limitBody`, `formLocaleAllowed`) : le corps est relayé tel quel.

### Routes du panneau (`internal/panel/adminer.go`)

| Route | Rôle |
|---|---|
| `GET /pma` | formulaire de connexion d'Adminer sur le serveur MySQL/MariaDB actif ; administrateurs seulement |
| `GET /pma/{domainName}/{databaseUserName}` | bouton **Manage** : contrôle d'accès au site (`loadSite`), utilisateur SQL du site, identifiant mémorisé en session (`adminer_user`, jamais le mot de passe), redirection vers `AutoLoginURL` |
| `GET /pma/logout` | oubli de l'utilisateur mémorisé, cookies `adminer_*` effacés (`Cookies`) |
| `GET /adminer` | redirection 301 vers `/adminer/` |
| `/adminer/` | relais (`adminerProxy`) |

À **chaque** requête relayée, `adminerProxy` relit l'utilisateur mémorisé : `UserCredentials` puis `site.Repo.CanAccess`. Un utilisateur SQL supprimé ou un site devenu inaccessible fait oublier la connexion automatique ; seul un administrateur garde alors le formulaire libre. Une base SQLite mémorisée en session (`valAdminerSQLite`) a priorité : rien d'autre n'est servi pendant ce temps (voir § 9).

### internal/fastcgi

Client FastCGI minimal (rôle « responder »), car la bibliothèque standard n'a que le côté serveur (`net/http/fcgi`, utilisé par les tests). `Client{Network, Addr, DialTimeout}`, une connexion par requête. `Client.Do(ctx, params, body)` envoie `BEGIN_REQUEST`, les paramètres, le corps en records `STDIN` de 65 535 octets au plus, puis lit les en-têtes de la réponse. Statut : en-tête `Status`, sinon 302 si `Location`, sinon 200 ; un statut illisible est une erreur. Le corps (`Response.Body`) est lu en flux et ferme la connexion ; `Response.Stderr()` rend la sortie d'erreur (64 Kio au plus). L'annulation du contexte ferme la connexion. Seul `internal/adminer` l'utilise.

## 9. internal/sitesqlite

Bases SQLite3 **existantes** liées à un site (G-407, G-408). Le panneau ne crée, ne copie, ne déplace ni ne supprime jamais le fichier.

| Élément | Rôle |
|---|---|
| `MaxPerSite = 20`, `Extensions` (`.sqlite`, `.sqlite3`, `.db`) | bornes |
| `Store{DB}` : `List`, `Get`, `Count`, `Create`, `Delete` | table `w3panel_site_sqlite`. `Create` compte et insère dans la même requête (`INSERT … SELECT … WHERE count < 20`) : deux liaisons simultanées ne dépassent pas la borne ; `ErrDuplicate`, `ErrTooMany` |
| `Inspect(ctx, run, user, rels)` | contrôle de plusieurs fichiers en **une** commande `bash` sous le compte du site (`inspectScript`, `system.Cmd{As: compte}`) : `realpath -e`, chemin réel sous `/home/<compte>`, fichier ordinaire, lisible, en-tête `SQLite format 3` (15 premiers octets), modifiable. Réponse : `état\ttaille\tchemin réel`, terminée par NUL |
| États `StateOK`, `StateReadOnly`, `StateMissing`, `StateOutside`, `StateNotFile`, `StateUnreadable`, `StateNotSQLite` | `Status.Usable()` : `ok` ou `readonly` ; `Status.Message()` : motif de refus de la liaison (un fichier `readonly` ne peut pas être lié, mais une base liée devenue `readonly` s'ouvre encore) |
| `RelFromID`, `AllowedName` | identifiant du gestionnaire de fichiers (`filemanager.ParseTarget`) vers chemin relatif, extension contrôlée |
| `Start`, `Stop`, `Running`, `Unit` | unité `w3panel-adminer-sqlite@<compte>` : `enable-now` et `disable-now` par `w3panel-root service`, qui n'accepte pour ces unités que `enable-now`, `restart` et `disable-now`, et seulement pour le compte d'un site (`internal/rootop/service.go`) ; `Running` lit `systemctl is-active` |
| `MissingExtension()` | paquet `php<v>-sqlite3` manquant au PHP d'Adminer (lien `/usr/lib/w3panel/php-fpm`, fichier `/etc/php/<v>/mods-available/sqlite3.ini`) |

Routes (`internal/panel/sitesqlite.go`) :

- `POST /site/{domainName}/databases/sqlite` avec `action=link` (champ `file`) ou `action=unlink` (champ `id`) ; jeton CSRF propre. La liaison enregistre le **chemin réel** rendu par `Inspect` (un lien symbolique vers une base du site lie la base elle-même), puis lance l'Adminer SQLite si l'extension est présente. La dernière déliaison l'arrête.
- `GET /site/{domainName}/databases/sqlite/{id}/adminer` : extension présente, fichier contrôlé de nouveau, service lancé, couple `site:base` mémorisé en session, cookies d'Adminer effacés, redirection en connexion automatique (pilote `sqlite`, serveur vide, utilisateur = compte du site, base = chemin absolu). Réservée au **client du site** (`canOpenSiteSQLite`) : un compte qui voit tous les sites (administrateur, gestionnaire) est renvoyé à l'onglet avec un message, et le rôle est revérifié à chaque requête relayée (`adminerSQLiteRequest`). Raison : cet Adminer tourne sous le compte Linux du site, dans un dossier que ce compte possède, et sa réponse est servie sur l'origine du panneau, dans la session de celui qui l'ouvre ; elle vaut ce que vaut le site, et n'est donc pas servie à une session qui a plus de droits que lui (L395).

L'onglet Databases (`renderSiteDatabases`, `internal/panel/sitepages.go`) recalcule l'état de toutes les bases liées à chaque affichage ; il n'affiche le lien d'ouverture qu'au client du site (`sqliteAdminer`), et une note aux autres rôles, qui peuvent toujours lier et délier. La suppression d'un site arrête l'Adminer SQLite avant de supprimer le compte (`internal/siteops/delete.go`) ; les liaisons partent par cascade. Il n'existe ni API ni commande `wpanelctl` pour ces bases.

## 10. Points d'entrée

### Panneau

| Route | Gestionnaire | Appel |
|---|---|---|
| `GET /site/{domainName}/databases` | `siteDatabases` (`sitepages.go`) | `site.Repo.Databases`, `databases.FreeUsers`, bases SQLite liées |
| `GET`, `POST /site/{domainName}/database/new` | `databaseNew` (`databasepages.go`) | `AddDatabaseCollate` ; choix du moteur affiché seulement si un serveur PostgreSQL est actif ; choix d'un utilisateur sans base (`existingUser`) seulement si le site en a ; liste d'interclassements pour MySQL/MariaDB |
| `POST /site/{domainName}/database/delete/{databaseName}` | `databaseDelete` | `DeleteDatabase` (jeton `database-delete`) |
| `POST /site/{domainName}/database/dump/{databaseName}/download` | `databaseDumpDownload` (`databasedump.go`) | `backup.Dumps.Download` (jeton `database-dump`) ; fichier `<base>_<AAAA-MM-JJ>.sql.gz` |
| `POST /site/{domainName}/database/dump/{databaseName}/import` | `databaseDumpImport` (`databasedump.go`) | `backup.Dumps.Upload` ; formulaire multipart lu en flux : le jeton `database-dump` d'abord, puis le champ `dump` (`.sql`, `.gz`, `.zip`) |
| `GET`, `POST /site/{domainName}/database/user/new` | `databaseUserNew` | `AddUser` |
| `GET`, `POST /site/{domainName}/database/user/edit/{databaseUserName}` | `databaseUserEdit` | `EditUser` ; utilisateur sans base : `databaseUserAttach`, `AddUser` |
| `POST /site/{domainName}/database/user/delete/{databaseUserName}` | `databaseUserDelete` | `DeleteUser` |
| `GET /admin/database-servers` | `adminDatabaseServers` (`adminsecurity.go`) | `ListServers`, état de PostgreSQL |
| `GET`, `POST /admin/database-server/add`, `…/edit/{id}` | `adminDatabaseServer` | `SaveServer` |
| `POST /admin/database-server/delete/{id}` | `adminDatabaseServerDelete` | `DeleteServer` |
| `POST /admin/database-server/set-active/{id}` | `adminDatabaseServerSetActive` | `SetActiveServer` |
| `GET /admin/postgresql/status` | `adminPostgreSQLStatus` (`postgresql.go`) | `pginstall.Service.Status`, en JSON |
| `POST /admin/postgresql/install`, `/admin/postgresql/client` | `adminPostgreSQLInstall` | `Start`, `StartClient` (jeton `postgresql-install`) ; JSON si `X-Requested-With`, sinon message et retour à la page |
| `POST /admin/settings/resources/database-connections` | `adminResourcesDatabaseConnections` (`adminresources.go`) | `SetMaxUserConnections` |

Les routes `/admin/*` sont réservées aux administrateurs (`panel.firewall`) ; les routes `/site/*` passent par `loadSite`.

### wpanelctl

| Commande | Profil | Rôle |
|---|---|---|
| `db:add --domainName= --databaseName= [--databaseUserName=] [--databaseUserPassword=] [--engine=mysql\|postgresql]` | root | `AddDatabaseOn` ; utilisateur facultatif seulement si la base reprend le nom d'une base supprimée du site |
| `db:delete --databaseName= [--force]` | root | `DeleteDatabase` ; confirmation demandée sans `--force`, refus sans terminal |
| `db:show:master-credentials` | root | hôte, utilisateur, mot de passe et port du premier serveur actif (plus petit identifiant, sans filtre de famille), et une commande `mysql` prête à copier |
| `database:users:connections [--set=N]` | root et `wpanel` | sans option : `ApplyMaxUserConnections` ; avec `--set` : `SetMaxUserConnections` ; lancée par `w3panel-setup` à chaque mise à jour |
| `db:export`, `db:import --databaseName= --file=` | root et compte du site | export et import par `backup.Dumps` (voir [doc_sauvegardes.md](doc_sauvegardes.md)) ; l'import passe par `ImportAccount` |

Définitions : `internal/cli/commands.go`, `internal/cli/maintenance.go`. Référence complète : [doc_cli.md](../api/doc_cli.md).

### w3panel db register-server

`w3panel db register-server [--engine mysql|postgresql] [--host H] [--port P] --user U [--check|--update] < mot de passe` (`internal/app/dbserver.go`, `DBRegisterServer`) enregistre un serveur avec `SaveServer` (même validation, même connexion d'essai). Le mot de passe est lu sur la première ligne de l'entrée standard. Le serveur devient actif s'il n'y a pas de serveur actif dans sa famille, et « par défaut » s'il n'y en a aucun. `--check` : code 0 si le triplet est enregistré, 1 sinon, sans rien écrire. `--update` : remplace le mot de passe d'un serveur déjà enregistré (reconstruction). Code 2 : usage incorrect. `w3panel-install` l'appelle après avoir créé le compte MariaDB `w3panel` (tous les droits avec `GRANT OPTION`, pour `localhost`, `127.0.0.1` et `::1`), et `w3panel-postgresql` pour le rôle PostgreSQL.

### API REST

Ressources `/databases` et `/sites/{site}/database-users` (utilisateurs sans base) (`internal/api/routes/databases.go`, portées `databases:read` et `databases:write`) et `/host/database-servers` (`internal/api/routes/hostsettings.go`, portée `databases:credentials` pour les identifiants maîtres). Contrat dans [docs/fr/api/doc_api-rest.md](../api/doc_api-rest.md) et [doc_api-rest.md](../api/doc_api-rest.md). L'API ne permet ni d'ajouter, ni de modifier, ni d'activer un serveur.

### Module MCP

Outils de bases du module MCP (`internal/modules/mcp/sitetools.go`, servis par le type `siteDatabases` de `internal/panel/modulesite.go`) : création de base et d'utilisateur, lecture (`QueryData`), modification (`ExecuteData`, après copie de la base), modification des tables (`ExecuteTables`, après copie) et suppression (après copie). Accès de jeton exigé par chaque outil : [doc_modules-optionnels.md](doc_modules-optionnels.md), §7.

## 11. Paramètres

| Paramètre | Emplacement | Défaut | Effet |
|---|---|---|---|
| `app.adminer_socket` | `config.toml` | `/run/w3panel-adminer/php-fpm.sock` | socket du PHP-FPM d'Adminer ; vide : Adminer désactivé |
| `app.adminer_script` | `config.toml` | `/usr/share/w3panel/adminer/index.php` | point d'entrée PHP (chemin absolu exigé si le socket est réglé) |
| `database_max_user_connections` | table `config` ; Paramètres > Resources ; `wpanelctl database:users:connections --set` | 30 | `MAX_USER_CONNECTIONS` des utilisateurs SQL des sites (MySQL/MariaDB), 0 à 10 000 |
| Serveurs SQL | table `database_server` ; page `/admin/database-servers` ; `w3panel db register-server` | MariaDB local `127.0.0.1:3306`, compte `w3panel` | serveur actif par famille, certificat d'autorité facultatif |
| `/etc/w3panel/app_secret` | fichier | créé par `w3panel-setup` | chiffre les mots de passe de `database_server` et `database_user` |

Valeurs fixées dans le code : délais `mysqladmin` (10 s connexion, 60 s requêtes), `DataTimeout` 30 s, `MaxStatements` 1 Mio, `Gateway` 1 h et 64 Mio, `sitesqlite.MaxPerSite` 20, longueurs de noms 6 à 12, mot de passe 12 à 40 ; dumps de la page des bases (`databasedump.go`, `backup/page.go`) : 1 Gio envoyé, 20 Gio de SQL décompressé, 1 h de travail, un transfert par compte du panneau et 4 sur le serveur.

## 12. Événements d'audit

| Événement | Émetteur |
|---|---|
| `SITE_DATABASE_ADD`, `SITE_DATABASE_DELETE` | panneau, API, `wpanelctl`, module MCP |
| `SITE_DATABASE_USER_ADD` | panneau, API, module MCP |
| `SITE_DATABASE_USER_EDIT`, `SITE_DATABASE_USER_DELETE` | panneau, API |
| `SITE_DATABASE_IMPORT` | API, `wpanelctl db:import` |
| `SITE_DATABASE_DUMP_DOWNLOAD`, `SITE_DATABASE_DUMP_IMPORT` | panneau, page des bases (`internal/panel/databasedump.go`) |
| `SITE_DATABASE_SQL` | module MCP (`internal/modules/mcp/sitetools.go`) |
| `DATABASE_SERVER_ADD`, `DATABASE_SERVER_EDIT`, `DATABASE_SERVER_DELETE`, `DATABASE_SERVER_CHANGE` | panneau (`databases.EventServer*`) |
| `DATABASE_MAX_USER_CONNECTIONS` | panneau, `wpanelctl database:users:connections --set` |
| `POSTGRESQL_INSTALL`, `POSTGRESQL_CLIENT_INSTALL` | panneau (`pginstall.EventInstall`, `EventClientInstall`) |
| `SITE_SQLITE_LINK`, `SITE_SQLITE_UNLINK` | panneau (`internal/panel/sitesqlite.go`) |
| `API_DATABASE_CREDENTIALS_READ`, `API_WRITE` | API (voir [docs/fr/api/doc_api-rest.md](../api/doc_api-rest.md)) |

Les mots de passe ne figurent jamais dans les données d'un événement.

## 13. Tests

- Pilotes : `internal/mysqladmin/mysqladmin_test.go` et `internal/pgadmin/*_test.go` vérifient le SQL produit avec des faux. Essais contre de vrais serveurs, seulement sur demande : `W3PANEL_TEST_MYSQL` et `W3PANEL_TEST_PG` au format `hôte:port:utilisateur:mot de passe` (serveur jetable ; pour PostgreSQL, un compte `CREATEDB CREATEROLE` non superutilisateur), `W3PANEL_TEST_PG_BIN` (dossier de `pg_dump` et `psql`). La CI fournit MariaDB 11.8 et PostgreSQL 18.
- `internal/databases/*_test.go` : faux `Admin`, `Probe` et `OpenData` ; règles de nommage, compensations, plafond de connexions, entrées des scripts ; `TestRealFreeUsers`, à la demande contre de vrais serveurs : un utilisateur gardé ne lit pas la base du même nom d'un autre site.
- `internal/sqldump/sqldump_test.go` : dumps de `mysqldump` et de `pg_dump`, instructions refusées, dumps tronqués ; `internal/panel/databasedump_test.go` : les deux routes et leurs messages ; `internal/backup/page_test.go` : réception et import simulés, et `TestRealDumps` contre de vrais serveurs, à la demande (`W3PANEL_TEST_MYSQL`, `W3PANEL_TEST_PG`, `W3PANEL_TEST_PG_BIN`, et `W3PANEL_TEST_BSDTAR` pour un `bsdtar` hors du chemin habituel).
- `internal/adminer/integration_test.go` : `TestAdminerWithRealPHPFPM` et `TestAdminerSQLiteWithRealPHPFPM`, lancés si un `/usr/sbin/php-fpm<v>` est présent, avec les pools du paquet.
- `internal/fastcgi/client_test.go` : contre `net/http/fcgi`.
- `internal/sitesqlite/sitesqlite_test.go`, `internal/panel/sitesqlite_test.go`, `internal/panel/databasepages_test.go`, `internal/panel/postgresql_test.go`, `packaging/pgscript_test.go` (script `w3panel-postgresql` simulé).

Lancer un paquet : `go test ./internal/databases/`.

## 14. Limites connues

Détail et état dans [doc_limites-et-constats.md](../developpement/doc_limites-et-constats.md) :

- L93 : certificat d'autorité passé aux clients SQL par un tube ;
- L132 : tant que la session garde l'utilisateur SQL choisi, une déconnexion depuis Adminer est suivie d'une nouvelle connexion automatique ;
- L153 : compte MariaDB `w3panel` avec tous les droits, affiché par `db:show:master-credentials` ;
- L173, L174, L175, L176 : PostgreSQL (lecture seule limitée au schéma `public`, formulaire libre d'Adminer et identifiants maîtres limités au serveur MySQL/MariaDB, version 16 ou plus, `RESET ROLE`) ;
- L355 : noms de 6 à 12 caractères dans un espace commun au serveur ;
- L375 : chaque requête relayée en connexion automatique redéchiffre le mot de passe SQL ;
- L378 : essai réel `pg_dump` puis `psql` à la demande seulement ;
- L386 : bases SQLite liées (en-tête sur 15 octets, taille sans `-wal` ni `-journal`) ;
- L395 : Adminer SQLite d'un site ouvert au client du site seulement ;
- L401 : dumps importés depuis la page des bases (ce que l'analyse ne voit pas, dumps d'autres outils refusés par le serveur SQL) ;
- L402 : utilisateurs gardés après la suppression de leur base (connexions ouvertes, serveur SQL distant).

**Non vérifié** : le comportement réel des certificats d'autorité (TLS vers un serveur SQL distant) et de l'installation du client PostgreSQL seul contre un serveur distant ; ils ne sont couverts que par des faux ou des scripts simulés dans les tests lus.
