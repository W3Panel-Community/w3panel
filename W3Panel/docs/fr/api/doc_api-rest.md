# API REST (`w3panel-api`)

[English](../../en/api/rest-api.md) · **Français**

Liste des routes comparée à la spécification générée par le code le 1er janv. 2027 (version 0.63.0).

Ce document décrit le fonctionnement interne de l'API REST de W3Panel et chacune de ses routes. Le guide d'emploi (mise en service, conseils de sécurité, explications par ressource) reste `doc_api-rest.md` ; la spécification complète (schémas, exemples) est servie par `/api/docs/`. Les commandes `w3panel-api` sont décrites dans `doc_cli.md`.

## Sommaire

1. [Composants](#composants)
2. [Chaîne de traitement d'une requête](#chaîne-de-traitement-dune-requête)
3. [Adresses, configuration, relais et documentation](#adresses-configuration-relais-et-documentation)
4. [Authentification et clés](#authentification-et-clés)
5. [Portées et rôles](#portées-et-rôles)
6. [Limites de débit](#limites-de-débit)
7. [Format des requêtes et des réponses](#format-des-requêtes-et-des-réponses)
8. [Idempotence](#idempotence)
9. [Tâches asynchrones](#tâches-asynchrones)
10. [Audit](#audit)
11. [Codes d'erreur](#codes-derreur)
12. [Tableau récapitulatif des routes](#tableau-récapitulatif-des-routes)
13. [Détail par ressource](#détail-par-ressource)
14. [Exemples avec curl](#exemples-avec-curl)
15. [Ajouter ou modifier une route](#ajouter-ou-modifier-une-route)
16. [Limites connues](#limites-connues)

## Composants

| Élément | Rôle |
|---|---|
| `cmd/w3panel-api/main.go` | binaire : `serve`, `keys …`, `jobs active`, `openapi`, `version` (voir `doc_cli.md`) |
| `cmd/w3panel-api/modules_git.go` | compile le module Git dans l'API (le seul module qui déclare des routes d'API ; `TestModulesWithAPIRoutesAreLinked`) |
| `internal/app/api.go` | `ServeAPI` (démarrage), `NewAPIServer` (assemblage), `OpenAPIStore` (base de l'API et son schéma) |
| `internal/api/api.go` | cadre HTTP : type `Route`, `Server`, `Ctx`, enveloppe, pagination, filtres, tri, authentification, adresses, audit |
| `internal/api/errcodes.go` | table `errorStatus` : un statut HTTP par code d'erreur ; `RegisterErrorCode` pour les modules |
| `internal/api/idempotency.go` | en-tête `Idempotency-Key` (table `api_idempotency`) |
| `internal/api/limit.go` | limiteurs à fenêtre fixe d'une minute |
| `internal/api/openapi.go` | spécification OpenAPI 3.1 générée depuis la table des routes ; Swagger UI 5.34.0 embarqué (`internal/api/openapi/swaggerui`) |
| `internal/api/apikey/` | clés : création, vérification, renouvellement, adresses autorisées (noms de domaine compris, `hosts.go`), révocation |
| `internal/api/jobs/` | gestionnaire des tâches asynchrones (tables `api_job`, `api_job_log`) |
| `internal/api/routes/` | les routes, regroupées par ressource (`sites.go`, `users.go`, `databases.go`, `host.go`…), contrôle des rôles (`common.go`), routes des modules (`modules.go`) |
| `internal/panel/apirelay.go`, `internal/panel/apiendpoints.go` | relais de `/api/v1/…` et documentation `/api/docs/` sur le port du panneau |
| `packaging/systemd/w3panel-api.service` | unité systemd, compte `wpanel`, `--config /etc/w3panel/config.toml serve` |

L'API ne contient que le transport. Chaque route appelle les cas d'usage partagés avec le panneau et `wpanelctl` (`internal/services`, construits par `services.Build`) ; elle ne lance jamais `wpanelctl`. Les opérations système passent par le même sudoers et par `w3panel-root` (voir `../modules/doc_systeme-root.md`).

Bases utilisées :

- base du panneau (`database.path`) : lue et écrite par les cas d'usage ; `serve` refuse de démarrer s'il reste des migrations en attente (`store.Pending`) ;
- base de l'API (`api.database_path`, défaut `/opt/w3panel/htdocs/app/data/w3panel-api.sq3`) : tables `api_key`, `api_idempotency`, `api_audit` (`apikey.Schema`), `api_job`, `api_job_log` (`jobs.Schema`). Elle est créée au premier usage et son schéma est appliqué par `OpenAPIStore` (`apikey.Migrate`, `jobs.Migrate`, colonnes ajoutées si elles manquent). Détail des tables : `../donnees/doc_modele-donnees.md`.

Au démarrage (`app.serveAPI`) : contrôle de `api.listen` (`Config.CheckAPIListen` : boucle locale seulement en mode `dev`), ouverture des deux bases, lecture du secret applicatif (illisible : avertissement, les opérations sur les bases SQL répondent `SECRET_UNAVAILABLE` ; création de site, import et émission de certificat échouent avant toute modification du serveur), ouverture du port **avant** de démarrer les tâches (un second `serve` échoue sans toucher aux tâches de l'instance en place), démarrage du gestionnaire de tâches, purge du journal d'audit et des tâches terminées plus vieilles que `api.audit_retention_days`, puis chaque jour. À l'arrêt (SIGTERM), le serveur HTTP finit ses requêtes, puis les tâches ont 20 s (`jobsStopGrace`) avant d'être interrompues ; l'unité laisse 360 s (`TimeoutStopSec`) pour les retours arrière.

## Chaîne de traitement d'une requête

`Server.Handler` construit un `http.ServeMux` avec un motif `MÉTHODE /api/v1/chemin` par route, plus `GET /api/v1/openapi.json`, `GET /api/docs/` et une route de repli (405 `METHOD_NOT_ALLOWED` avec l'en-tête `Allow` si le chemin existe pour une autre méthode, sinon 404 `NOT_FOUND`).

```
requête
  └─ Server.base (toutes les requêtes)
       en-têtes X-Request-Id, X-Content-Type-Options, Referrer-Policy, X-Frame-Options, HSTS (HTTPS)
       adresse du client (clientIP) ; HTTP clair : pair local ou proxy déclaré, sinon 403 PROXY_REQUIRED
       api.allowed_ips non vide et adresse absente : 403 IP_NOT_ALLOWED
       reprise après panique (500 INTERNAL_ERROR), journal des refus 401/403/429, ligne api_audit
  └─ Server.wrap (chaque route)
       1. adresse bloquée après 20 échecs d'authentification en 1 min : 429 TOO_MANY_FAILED_AUTH
       2. Authorization: Bearer absent : 401 UNAUTHENTICATED
       3. apikey.Store.Verify : 401 API_KEY_EXPIRED ou INVALID_API_KEY
       4. Key.AllowsIP : 403 IP_NOT_ALLOWED_FOR_KEY (compté comme échec)
       5. MarkUsed, puis débit de la clé : 429 RATE_LIMITED
       6. portée de la route : 403 INSUFFICIENT_SCOPE
       7. Server.Authorize (routes.Deps.authorize) : 403 KEY_USER_DISABLED ou INSUFFICIENT_ROLE
       8. Route.Confirm : ?confirm= différent du paramètre de chemin : 428 CONFIRMATION_REQUIRED
       9. Idempotency-Key (POST) : rejeu, 409 ou 422
      10. pagination (?page, ?perPage) contrôlée avant le gestionnaire : 422 INVALID_PAGINATION
      11. Route.Handle(c) ; *api.Error rendue telle quelle ; sitelock.ErrBusy : 409 SITE_BUSY ;
          sitelock.ErrGone : 404 SITE_NOT_FOUND ; toute autre erreur : 500 INTERNAL_ERROR
      12. écriture réussie sans événement propre : AfterWrite (événement API_WRITE)
      13. enveloppe {data, meta}, ou 204 sans corps
```

Le statut de succès est `Route.Status` (200 par défaut), ou `Ctx.Status` quand le gestionnaire le choisit (par exemple 202 quand une variante lance une tâche). Une route `Raw` (téléchargement d'archive) écrit elle-même sa réponse ; une erreur après le premier octet est seulement journalisée.

## Adresses, configuration, relais et documentation

| Point d'accès | Servi par | Authentification |
|---|---|---|
| `https://<serveur>:8444/api/v1/…` | `w3panel-api` (`api.listen`, HTTPS natif, certificat du panneau `[server.tls]`) | clé d'API |
| `https://<serveur>:8443/api/v1/…` | relais du panneau (`panel.APIRelay`) vers `w3panel-api` | clé d'API (le relais passe avant la session et l'authentification HTTP du panneau) |
| `GET /api/v1/openapi.json` (port de l'API) | `w3panel-api`, calculée une fois | publique, 60 requêtes par minute et par adresse |
| `GET /api/docs/` (port de l'API) | Swagger UI embarqué, `api.DocsHandler` | publique ; les essais demandent une clé |
| `GET /api/docs/`, `GET /api/docs/openapi.json` (port du panneau) | `Panel.apiDocsHandler`, spécification de la table des routes (`loadAPISpec`), sans que l'API tourne | publique |

Section `[api]` de `config.toml` (`internal/config/config.go`, type `API`) : `listen` (`:8444`), `database_path`, `rate_limit_per_minute` (120), `allowed_ips` (vide : toutes ; liste globale, appliquée avant toute clé), `audit_retention_days` (90). Le mode HTTPS et les proxys de confiance viennent de `[server]` (`plain_http`, `trusted_proxies`, délais). Détail : `../configuration/doc_configuration.md`.

**Relais du panneau** (`internal/panel/apirelay.go`) : `NewAPIRelay` n'existe qu'en HTTPS (`api.listen`, jeton et clé publique du certificat connus). Il joint `https://127.0.0.1:<port de api.listen>`, n'accepte qu'un pair qui présente la clé publique du certificat du panneau (`verifyPeer`, sinon 503 `API_UNAVAILABLE`), retire `Cookie`, les en-têtes d'adresse du client et tout `Authorization` qui n'est pas `Bearer`, pose `X-Forwarded-For` (adresse vue par le panneau, ou `CF-Connecting-IP` si le pair est une adresse de Cloudflare) et l'en-tête `X-W3Panel-Relay` égal à `api.RelayToken(secret applicatif)` (HMAC-SHA256 de `w3panel-api-relay`). L'API ne croit `X-Forwarded-For` que d'une requête de la boucle locale qui porte ce jeton (`Server.relayedIP`). Les réponses relayées perdent `Set-Cookie` et reçoivent une CSP `sandbox`. Une réponse relayée est bornée par `server.request_timeout_secs` du panneau (90 s par défaut) : un gros téléchargement passe par le port 8444.

**Adresse d'un client** (`Server.clientIP`) : requête relayée par le panneau, l'adresse transmise ; derrière un proxy de `server.trusted_proxies`, la première adresse non fiable en partant de la droite de toutes les lignes `X-Forwarded-For` (`web.ResolveClientIP`) ; requête de la boucle locale qui porte `X-Forwarded-For` sans le jeton du relais : `0.0.0.0` (`ProxiedLoopbackIP`), ni locale ni autorisée par une clé.

**Swagger UI** : la page `/api/docs/` charge `init.js` (aucun script en ligne, CSP `script-src 'self'`). Sans clé acceptée, aucun bouton d'essai. Le bouton **Authorize** contrôle la forme `lpk_<12 hex>_<43 caractères>`, vérifie la clé par `GET /api/v1/users/me`, puis reconstruit la page avec les essais permis ; la clé reste en mémoire dans la page (`persistAuthorization: false`).

## Authentification et clés

En-tête : `Authorization: Bearer lpk_<identifiant>_<secret>`.

| Élément | Valeur (code) |
|---|---|
| Format | `^lpk_([0-9a-f]{12})_([A-Za-z0-9_-]{43})$` (`apikey.tokenRe`) : identifiant de 6 octets en hexadécimal, secret de 32 octets aléatoires en base64url |
| Stockage | `api_key.secret_hash` = SHA-256 hexadécimal du secret ; `secret_tail` = 3 derniers caractères (forme masquée `lpk_<id>_…xyz`) ; le jeton complet n'est rendu qu'une fois |
| Vérification | `Store.Verify` : comparaison en temps constant ; clé inconnue, révoquée ou secret faux : `ErrInvalid` (401 `INVALID_API_KEY`, sans distinction) ; secret juste d'une clé expirée : `ErrExpired` (401 `API_KEY_EXPIRED`) |
| Nom | `^[a-z0-9][a-z0-9._-]{0,63}$`, unique |
| Description | 255 caractères au plus, une ligne |
| Portées | au moins une, parmi `apikey.AllScopes()` (cœur + modules compilés) |
| Expiration | `expires_at` ; `w3panel-api keys create` : 365 jours par défaut, `--expires-in 90d`, `12h`, `never` ; la date doit être future |
| Renouvellement | `Store.Renew` : nouveau secret pour la même clé (nom, identifiant, portées, adresses gardés), nouvelle fin de validité ; l'ancien jeton cesse aussitôt de fonctionner ; une clé expirée se renouvelle |
| Révocation | `Store.Revoke` **efface** la ligne (`DELETE FROM api_key`, G-428) : le nom redevient libre, la trace reste dans le journal d'audit du panneau et dans `api_audit`. Les clés révoquées avant G-428 gardent leur ligne avec `revoked_at` (refusées par `Verify`) |
| Compte supprimé | `Store.RevokeUser` efface toutes les clés actives du compte (appelé par la suppression d'un utilisateur, panneau, API ou `wpanelctl user:delete`) |
| Dernière utilisation | `MarkUsed` : `last_used_at` écrit au plus une fois par minute, seulement après le contrôle des adresses |

**Adresses autorisées d'une clé** (obligatoires, `ErrNoAllowedIP` sinon) : adresses ou réseaux CIDR (`ParseAllowedIPs` : 32 au plus, réseau de /8 au moins en IPv4 et /16 au moins en IPv6, adresse seule en /32 ou /128) et noms de domaine (`ResolveAllowed`, `ResolveAllowedInput` : 8 noms au plus, résolus en A et AAAA à l'enregistrement, refusés s'ils désignent une adresse locale, privée, de lien ou de Cloudflare). Seules les adresses (`allowed_ips`) sont comparées à chaque requête : le DNS n'intervient qu'à l'enregistrement. Une clé sans adresse est refusée partout. Hors liste : 403 `IP_NOT_ALLOWED_FOR_KEY`, avec `details` `address` (adresse vue) et `suggestedNetwork` (elle-même en IPv4, son /64 en IPv6, `SuggestedNetwork`) ; ce refus compte comme un échec d'authentification et n'écrit ni ligne d'audit ni date d'utilisation. `LoopbackOnly` signale dans le panneau une clé limitée à la machine (tout compte local, PHP des sites compris, l'atteint depuis 127.0.0.1).

**Utilisateur de la clé** : `api_key.user_id` et `user_name`. Une clé sans utilisateur (créée par `w3panel-api keys create` sans `--user`) a les droits d'un administrateur. Sinon `routes.Deps.authorize` relit le compte par son identifiant à chaque requête : absent ou désactivé, 403 `KEY_USER_DISABLED` ; une clé d'avant l'identifiant est rattachée au compte qui porte son nom à sa première utilisation (`Store.BindUser`), et le nom affiché suit les renommages.

Gestion des clés : page **Clés d'API** du panneau (`/admin/api-keys`, `internal/panel/adminapikeys.go`, administrateurs seulement) ou `w3panel-api keys …` sous le compte `wpanel` (`doc_cli.md`).

## Portées et rôles

Portées (`internal/api/apikey/apikey.go`) ; `admin` donne toutes les autres :

| Portée | Ce qu'elle ouvre |
|---|---|
| `admin` | toutes les routes à portée ; avec un compte administrateur (ou sans compte) : toutes les tâches de toutes les clés ; actions sur les comptes administrateur et gestionnaire (`/users`) |
| `sites:read`, `sites:write` | tout ce qui appartient à un site, sauf le vhost en écriture et les portées sensibles ci-dessous ; `sites:write` pose aussi des clés SSH, des mots de passe et des tâches cron qui s'exécutent sous le compte du site |
| `users:read`, `users:write` | utilisateurs du panneau ; `users:write` seule ne gère que les comptes `user` (sinon 403 `INSUFFICIENT_SCOPE`, `requireAdminScopeFor`) |
| `databases:read`, `databases:write` | bases SQL des sites et leurs utilisateurs |
| `jobs:read`, `jobs:write` | suivre et annuler ses tâches (une clé qui lance des tâches a besoin de `jobs:read` pour les suivre) |
| `host:read`, `host:write` | le serveur : informations, santé, mesures, services, journaux, sécurité, alertes, instantanés, sauvegardes de tous les sites, lecture des modèles de vhost |
| `vhosts:write` | directives nginx libres (`PUT /sites/{site}/vhost`, écriture des modèles) : équivaut aux droits de root (L160) |
| `databases:credentials` | identifiants maîtres d'un serveur SQL |
| `backups:download` | archive complète d'un site |
| `backups:restore` | restauration et suppression d'une archive |
| `events:read` | journal d'audit du panneau et journal des requêtes de l'API |
| `snapshots:write` | suppression d'un instantané ; aussi exigée pour réduire la conservation des instantanés automatiques |
| `git:read`, `git:write` | routes du module Git (portées du module, valables même module désactivé : les routes répondent alors 404 `MODULE_DISABLED`) |
| `reverse-proxy:read`, `reverse-proxy:write` | routage, répartition et cache des proxys inverses : lire le document d'un site ; le remplacer et vider son cache |
| `<module>:read`, `<module>:write` | routes d'un module externe installé (`Store.ExtraScopes`) ; gardées sans effet si le module est retiré |

Les portées d'avant la refonte (`ssl:*`, `php:*`, `cache:write`, `system:*`, `security:*`, `vhosts:read`, `backups:read`, `backups:write`) n'existent plus ; une clé qui en porte encore une la garde sans effet.

**Rôle minimal** : chaque route porte `Route.Access` (`AccessAdmin` par défaut, `AccessManager`, `AccessUser`), publié dans la spécification sous `x-required-role` (`admin`, `site-manager`, `user`). `authorize` compare le rang du rôle du compte (`account.RoleUser` 1, `RoleSiteManager` 2, `RoleAdmin` 3) au rang de la route : 403 `INSUFFICIENT_ROLE` en dessous. Les routes ouvertes aux gestionnaires et aux clients sont fixées par `TestRouteAccessLevels`.

**Visibilité des sites** : un client (rôle `user`) ne voit que les sites qui lui sont rattachés (`site.Repo.CanAccess`) et leurs bases. Un site d'un autre client répond exactement comme un site inexistant : 404 `SITE_NOT_FOUND` (`Deps.loadSite`), `DATABASE_NOT_FOUND`, `CERTIFICATE_NOT_FOUND`, etc. ; les listes sont filtrées (`visibleDomains`). Un site est désigné par son domaine principal ou par un domaine associé (`site.Repo.ByName`) ; la suppression exige le domaine principal.

## Limites de débit

| Limiteur | Clé de comptage | Seuil | Réponse |
|---|---|---|---|
| `Server.limiter` | identifiant de la clé | `api.rate_limit_per_minute` (120 si nul) par minute | 429 `RATE_LIMITED`, `Retry-After: 60` |
| `Server.authBad` | adresse (`addrkey.Of` : une IPv6 compte pour son /64) ; boucle locale : par clé visée (`failKey`, `loopback:<id>`) ou à part pour un jeton absent ou mal formé | 20 échecs d'authentification par minute (absent, invalide, expiré, adresse refusée) | 429 `TOO_MANY_FAILED_AUTH` jusqu'à la fin de la fenêtre |
| `Server.anon` | adresse | 60 requêtes par minute sur `/api/v1/openapi.json` | 429 `RATE_LIMITED` |
| `Server.refusals`, `Server.blocked` | adresse | 5 lignes de journal de refus par minute ; 1 avertissement de blocage par minute | (journal seulement) |

Fenêtres fixes d'une minute (`limiter.current`) ; la table est purgée au-delà de 10 000 clés et plafonnée à 100 000 (les clés bloquées sont gardées). Les tâches ont leurs propres plafonds (voir [Tâches asynchrones](#tâches-asynchrones)) ; le téléchargement d'archives, deux en même temps (429 `TOO_MANY_DOWNLOADS`).

## Format des requêtes et des réponses

**Requête** (`Ctx.Decode`) : JSON, `Content-Type` `application/json` ou absent (sinon 415 `UNSUPPORTED_MEDIA_TYPE`), 1 Mio au plus (413 `BODY_TOO_LARGE`), un seul objet, champs inconnus refusés (400 `INVALID_JSON` ; un champ de mauvais type donne le champ et le type attendu dans `details`). Champs en camelCase, dates RFC 3339.

**Succès** : `{"data": …, "meta": {…}}` (`api.Envelope`). `meta.message` porte une remarque (tâche lancée, annulation demandée, avertissement) ; `meta.pagination` (`page`, `perPage`, `total`, `totalPages`) une liste paginée. Un `data` nul devient `{}`. 204 : aucun corps. Une création immédiate pose `Location` (cron, modèle de vhost, certificat importé, base, utilisateur SQL, instantané ZFS, domaine associé, utilisateur du panneau). Toute réponse porte `Cache-Control: no-store` et `X-Request-Id`.

**Erreur** : `{"error": {"code", "message", "details", "requestId"}}`. `details` est toujours une liste de `{field?, message}` ; `requestId` reprend `X-Request-Id` (16 caractères hexadécimaux, `web.NewRequestID`) ; celui qu’un client envoie est ignoré, sauf par le relais du panneau, qui transmet le sien.

```json
{"error": {"code": "INSUFFICIENT_SCOPE", "message": "portée requise : sites:write", "details": [], "requestId": "9f3c2a1b4d5e6f70"}}
```

**Pagination** (`Route.Paginated`) : le gestionnaire rend la liste entière, le cadre la découpe (`pageOf`). `?page=` de 1 à 2³⁰ (1 par défaut), `?perPage=` de 1 à 100 (20 par défaut) ; hors bornes : 422 `INVALID_PAGINATION`, avant tout travail. Les listes paginées sont fixées par `TestPaginatedLists`.

**Filtres et tri** : `api.FilterValues` lit `?nom=a,b` (valeur hors liste : 422 `INVALID_FILTER`) ; `api.SortParam` lit `?sort=champ` ou `?sort=-champ` (422 `INVALID_SORT`). Autre paramètre de requête refusé : 422 `INVALID_PARAMETER` (`api.InvalidParam`).

**Opérations destructives** : `Route.Confirm` nomme le paramètre de chemin à recopier dans `?confirm=` (sinon 428 `CONFIRMATION_REQUIRED`). `POST /sites/{site}/actions` le contrôle lui-même pour l'action `reset-permissions` seulement. La suppression d'un certificat, d'une tâche cron, d'un domaine associé, d'une clé SSH Git et la déconnexion Git n'en demandent pas.

**Actions** : une opération qui n'est ni création, ni lecture, ni modification passe par `POST …/actions` avec `{"action": "<nom>"}` (types `JobActionInput`, `CertificateActionInput`, `ServiceActionInput`, `CloudflareIPsActionInput`, `SiteActionInput`, qui énumèrent les valeurs) ; action inconnue : 422 `UNKNOWN_ACTION` avec la liste permise ; paramètre d'une autre action : 422 `VALIDATION_FAILED`.

**Délais** : `server.read_header_timeout_secs`, `request_timeout_secs` (90 s), `idle_timeout_secs`, `shutdown_timeout_secs` s'appliquent aussi à l'API (`httpserver.Settings`). Les routes qui lisent le stockage des sauvegardes prolongent l'écriture à `system.RcloneCatalogTimeout` (5 min) + 30 s ; le téléchargement d'une archive à `system.RcloneDownloadTimeout` (6 h).

## Idempotence

En-tête facultatif `Idempotency-Key` sur toute requête POST authentifiée (`Server.idempotent`), 1 à 128 caractères parmi `A-Za-z0-9._:-` (sinon 400 `INVALID_IDEMPOTENCY_KEY`). La clé vaut pour une clé d'API, pendant 24 h (`IdempotencyTTL`). L'empreinte est le SHA-256 de `méthode + chemin avec chaîne de requête + corps`.

| Situation | Réponse |
|---|---|
| première requête | traitée ; réponse gardée dans `api_idempotency` |
| même clé, même empreinte, réponse gardée | réponse rejouée telle quelle, en-tête `Idempotent-Replayed: true`, opération non refaite |
| même clé, autre empreinte | 422 `IDEMPOTENCY_KEY_REUSED` |
| première requête encore en cours | 409 `IDEMPOTENCY_IN_PROGRESS`, `Retry-After: 5` |
| réponse 5xx, 429, 428 ou 409 `JOB_ALREADY_RUNNING` (`transientRefusal`) | rien n'est gardé : la même clé refait l'opération |

Une requête restée « en cours » plus de 10 minutes (`idempotencyStale`, processus arrêté net) est oubliée à la requête suivante.

## Tâches asynchrones

Une opération longue répond **202** avec une tâche (`routes.Job`) et `meta.message` = `tâche lancée : suivre GET /api/v1/jobs/<id>` (`Deps.submitLocked`). Le gestionnaire est `jobs.Manager` (`internal/api/jobs/jobs.go`), persistant dans la base de l'API.

| Champ de `Job` | Sens |
|---|---|
| `id` | 16 caractères hexadécimaux |
| `kind`, `target` | opération et cible (domaine, base…) |
| `status` | `pending`, `running`, `completed`, `failed`, `cancelled` |
| `keyName` | clé qui l'a lancée |
| `createdAt`, `startedAt`, `finishedAt` | dates |
| `step`, `progress` | étape et avancement (0 à 100) annoncés par `jobs.Report` ; 100 à la réussite |
| `result` | résultat propre à l'opération (JSON libre) |
| `error` | `{code, message}` d'une tâche en échec |

Types (`kind`) lancés par le cœur : `site.create`, `site.delete`, `site.reset-permissions`, `certificate.issue`, `certificate.renew`, `backup.site`, `backup.restore`, `backup.remote`, `database.export`, `database.import`, `snapshot.create`, `host.domain`. Le module Git ajoute `git.connect`, `git.branch`, `git.update`, `git.rollback` (`<module>.<opération>`, verrou exclusif du site).

Règles du gestionnaire :

- même `kind` sur la même `target` déjà en cours : 409 `JOB_ALREADY_RUNNING` (`details.jobId`) ;
- verrous de ressources (`jobs.Lock`, `routes.siteLock`) : `site:<domaine>` exclusif pour la création, la suppression et la restauration d'un site, partagé pour ses autres tâches ; `db:<nom>` exclusif pour un import, partagé pour un export ; ressource prise : 409 `JOB_ALREADY_RUNNING` avec `details.resource` ;
- 4 tâches en même temps (`Max`), 2 par clé (`PerKey`), 200 en attente ou en cours au plus (`MaxQueued`, sinon 429 `TOO_MANY_JOBS`, `Retry-After: 60`) ;
- service qui s'arrête : 503 `SERVICE_STOPPING` ; tâches en cours après le délai de grâce : `failed`, code `INTERRUPTED` ; au démarrage suivant, les tâches restées `pending` ou `running` passent aussi `failed`/`INTERRUPTED` (`Manager.Start`) ;
- annulation (`POST /jobs/{id}/actions` `cancel`) : `cancelled`, code `CANCELLED` ; la tâche reste lisible ;
- erreur non métier : `failed`, code `JOB_FAILED`, message générique avec l'identifiant (`jobs.FailedMessage`) ; le détail est dans le journal du service ;
- codes d'échec métier possibles (`jobErrorCodes`) : `BACKUP_BUSY`, `CERTIFICATE_RATE_LIMITED`, `DOMAIN_DNS_FAILED`, `DOMAIN_NOT_THIS_SERVER`, `FILE_NOT_FOUND`, `LETSENCRYPT_UNAVAILABLE`, `LETSENCRYPT_VALIDATION_FAILED`, `NGINX_REJECTED`, `NOT_LETS_ENCRYPT`, `PATH_NOT_FOUND`, `PATH_OUTSIDE_HOME`, `RESTORE_FAILED`, `SITE_BUSY` (site tenu par une autre opération : relancer), `SITE_EXISTS`, plus les codes du module qui a lancé la tâche ;
- visibilité : une clé ne voit et n'annule que ses tâches (sinon 404 `JOB_NOT_FOUND`) ; toutes, avec la portée `admin` et un compte administrateur ou sans compte (`seesAllJobs`) ; `GET /jobs` rend au plus les 1000 plus récentes ;
- tâches des modules externes (`j_…`, `internal/api/routes/extmodules.go`) : mêmes adresses, mais gardées dans la base du panneau ; `kind` vaut `<module>.<opération>`, le journal est vide, l'annulation répond 409 `JOB_NOT_CANCELLABLE`. Les secrets du résultat sont rendus à la première lecture (`GET`, pas `HEAD`) par la clé qui a lancé la tâche, dans les 24 h ; ensuite, dans la liste, et pour une autre clé, ils valent `null` ;
- les tâches terminées sont purgées avec la rétention de l'audit (`jobs.PurgeFinished`) ; `w3panel-api jobs active` compte celles en attente ou en cours (utilisé par la mise à jour).

Toute tâche lancée écrit l'événement `API_JOB_SUBMIT` (`kind`, `target`, `job`) dans le journal d'audit du panneau.

## Audit

- **Journal des requêtes de l'API** (`api_audit`, `Server.audit`) : une ligne par requête authentifiée sous `/api/v1/` (sauf `openapi.json`) : date, clé, méthode, chemin sans chaîne de requête, statut, adresse, durée, identifiant de requête ; jamais de corps. Écrite après l'envoi de la réponse. Lue par `GET /host/events?source=api`.
- **Journal d'audit du panneau** (table `event`, `routes.Deps.audit`) : auteur `api:<clé>` ou `api:<clé>@<utilisateur>`, agent `w3panel-api`. Un gestionnaire qui écrit son propre événement appelle `Ctx.MarkAudited` ; sinon toute écriture réussie produit `API_WRITE` (méthode, route, paramètres de chemin). Événements particuliers : `API_JOB_SUBMIT`, `API_DATABASE_CREDENTIALS_READ` (sans le mot de passe), et ceux des cas d'usage (`SITE_PAGE_CACHE_PURGE`, `ANTIVIRUS_*`, `SITE_FTP_ACCOUNT_*`…).
- **Journal du service** (journald, unité `w3panel-api`) : erreurs internes avec l'identifiant de requête, refus d'accès 401/403/429 (5 par minute et par adresse), paniques avec leur pile.

## Codes d'erreur

Chaque code a un seul statut (table `errorStatus` de `internal/api/errcodes.go`, vérifiée par `TestDeclaredErrorCodesKnown`). Dans la spécification, chaque route a une réponse `default` qui liste les codes possibles par statut : codes communs (`routeErrorCodes` : authentification, débit, corps, idempotence, pagination, confirmation, verrou du site, tâches) puis `Route.Errors`.

| Statut | Codes |
|---|---|
| 400 | `INVALID_JSON`, `INVALID_IDEMPOTENCY_KEY` |
| 401 | `UNAUTHENTICATED`, `INVALID_API_KEY`, `API_KEY_EXPIRED` (en-tête `WWW-Authenticate: Bearer realm="w3panel-api"…`) |
| 403 | `INSUFFICIENT_SCOPE`, `INSUFFICIENT_ROLE`, `IP_NOT_ALLOWED`, `IP_NOT_ALLOWED_FOR_KEY`, `KEY_USER_DISABLED`, `PROXY_REQUIRED` |
| 404 | `NOT_FOUND`, `ACCOUNT_NOT_FOUND`, `BACKUP_NOT_FOUND`, `CERTIFICATE_NOT_FOUND`, `CRON_JOB_NOT_FOUND`, `DATABASE_NOT_FOUND`, `DATABASE_SERVER_NOT_FOUND`, `DATABASE_USER_NOT_FOUND`, `DOMAIN_NOT_FOUND`, `FINDING_NOT_FOUND`, `FTP_ACCOUNT_NOT_FOUND`, `JOB_NOT_FOUND`, `LOG_FILE_NOT_FOUND`, `MODULE_DISABLED`, `NOTE_NOT_FOUND`, `NOTIFICATION_NOT_FOUND`, `PATH_NOT_FOUND`, `SERVICE_NOT_FOUND`, `SITE_NOT_FOUND`, `SITE_TYPE_NOT_FOUND`, `SNAPSHOT_NOT_FOUND`, `USER_NOT_FOUND`, `VHOST_TEMPLATE_NOT_FOUND`, et pour Git `GIT_NOT_CONNECTED`, `GIT_KEY_NOT_FOUND` |
| 405 | `METHOD_NOT_ALLOWED` |
| 409 | `ACCOUNT_TYPE_DISABLED`, `ANTIVIRUS_DISABLED`, `ANTIVIRUS_FILE_CHANGED`, `ANTIVIRUS_FILE_MISSING`, `ANTIVIRUS_RESTORE_IMPOSSIBLE`, `ANTIVIRUS_RESTORE_TARGET_EXISTS`, `ANTIVIRUS_SCAN_PENDING`, `BACKUP_BUSY`, `BACKUP_DISABLED`, `BACKUP_NOT_CONFIGURED`, `CERTIFICATE_ACTIVE`, `CERTIFICATE_NOT_ACTIVE`, `CLOUDFLARE_IPS_UNAVAILABLE`, `DOMAIN_IN_USE`, `DOMAIN_LIMIT`, `DOMAIN_REDIRECTED`, `DOMAIN_SERVER_NAME_MISSING`, `DOMAIN_SITE_NOT_MIGRATED`, `DOMAIN_WILDCARD_PRIMARY`, `DOMAIN_WILDCARD_UNAVAILABLE`, `FINDING_ALREADY_HANDLED`, `FIREWALL_UNAVAILABLE`, `FTP_ACCOUNT_LIMIT`, `FTP_ACCOUNT_MAIN`, `FTP_CLOSED`, `HTTPS_REQUIRED`, `IDEMPOTENCY_IN_PROGRESS`, `JOB_ALREADY_RUNNING`, `JOB_FINISHED`, `JOB_NOT_CANCELLABLE`, `LAST_ADMIN`, `NGINX_REJECTED`, `NO_ACTIVE_DATABASE_SERVER`, `PROVIDER_CREDENTIAL_INVALID`, `PROVIDER_UNSUPPORTED`, `RESTORE_PENDING`, `REVERSE_PROXY_CACHE_DISABLED`, `REVERSE_PROXY_MANUAL_VHOST`, `SFTP_PASSWORD_DISABLED`, `SITE_BUSY`, `SITE_EXCLUDED`, `SNAPSHOT_PROTECTED`, `SNAPSHOTS_UNAVAILABLE`, `VHOST_NEEDS_SETTINGS`, `VHOST_TEMPLATE_EXISTS`, `VHOST_TEMPLATES_UNAVAILABLE`, et pour Git `GIT_ALREADY_CONNECTED`, `GIT_BUSY`, `GIT_HOST_KEY_UNKNOWN`, `GIT_KEY_IN_USE` |
| 413 | `BODY_TOO_LARGE` |
| 415 | `UNSUPPORTED_MEDIA_TYPE` |
| 422 | `ACTION_NOT_SUPPORTED`, `DNS_VALIDATION_REQUIRED`, `IDEMPOTENCY_KEY_REUSED`, `IDENTITY_INVALID`, `IDENTITY_REQUIRED`, `INVALID_BACKUP`, `INVALID_FILTER`, `INVALID_PAGINATION`, `INVALID_PARAMETER`, `INVALID_SORT`, `INVALID_VHOST`, `NOT_A_PHP_SITE`, `NOT_LETS_ENCRYPT`, `NOT_A_REVERSE_PROXY`, `PAGE_CACHE_DISABLED`, `REVERSE_PROXY_INVALID`, `SSH_KEYS_NOT_SUPPORTED`, `UNKNOWN_ACTION`, `UNKNOWN_VHOST_TEMPLATE`, `VALIDATION_FAILED`, `VARNISH_NOT_CONFIGURED`, et pour Git `GIT_INVALID`, `GIT_FAILED`, `GIT_REFUSED` |
| 428 | `CONFIRMATION_REQUIRED` |
| 429 | `RATE_LIMITED`, `TOO_MANY_DOWNLOADS`, `TOO_MANY_FAILED_AUTH`, `TOO_MANY_JOBS` |
| 500 | `INTERNAL_ERROR` (message avec l'identifiant de requête ; détail dans le journal) |
| 502 | `MODULE_ERROR`, `PROVIDER_ERROR` |
| 503 | `MODULE_UNAVAILABLE`, `SECRET_UNAVAILABLE`, `SERVICE_STOPPING` ; relais du panneau : `API_UNAVAILABLE` (hors table, produit par `writeRelayError`) |

Les codes `NOTE_NOT_FOUND`, `ACCOUNT_TYPE_DISABLED` et `VARNISH_NOT_CONFIGURED` sont dans la table mais déclarés par aucune route (**Non vérifié** : s'ils sont encore rendus par un gestionnaire).

## Tableau récapitulatif des routes

139 routes, lues dans la spécification générée par `w3panel-api openapi` (`NewAPIServer`, `routes.Register`, module Git compilé). Chemins relatifs à `/api/v1`. Rôle minimal : `administrateur` (`admin`), `gestionnaire` (`site-manager`), `client` (`user`, limité à ses sites). En plus : `GET /api/v1/openapi.json` et `GET /api/docs/` (publics, sans clé).

| # | Méthode | Chemin (sous `/api/v1`) | Portée | Rôle minimal | Succès | Ressource |
|---|---|---|---|---|---|---|
| 1 | GET | `/jobs` | `jobs:read` | client | 200 | Tâches |
| 2 | GET | `/jobs/{job}` | `jobs:read` | client | 200 | Tâches |
| 3 | POST | `/jobs/{job}/actions` | `jobs:write` | client | 200 | Tâches |
| 4 | GET | `/jobs/{job}/logs` | `jobs:read` | client | 200 | Tâches |
| 5 | GET | `/sites` | `sites:read` | client | 200 | Sites |
| 6 | POST | `/sites` | `sites:write` | gestionnaire | 202 | Sites |
| 7 | GET | `/sites/{site}` | `sites:read` | client | 200 | Sites |
| 8 | DELETE | `/sites/{site}` (`?confirm=`) | `sites:write` | gestionnaire | 202 | Sites |
| 9 | POST | `/sites/{site}/actions` | `sites:write` | client | 200, 202 | Sites |
| 10 | GET | `/sites/{site}/logs` | `sites:read` | client | 200 | Sites |
| 11 | GET | `/sites/{site}/metrics` | `sites:read` | client | 200 | Sites |
| 12 | GET | `/sites/{site}/permissions` | `sites:read` | client | 200 | Sites |
| 13 | POST | `/sites/{site}/reactivate` | `sites:write` | administrateur | 200 | Sites |
| 14 | POST | `/sites/{site}/suspend` | `sites:write` | administrateur | 200 | Sites |
| 15 | GET | `/sites/{site}/accounts` | `sites:read` | client | 200 | Comptes SSH, SFTP, FTP |
| 16 | GET | `/sites/{site}/accounts/{account}` | `sites:read` | client | 200 | Comptes SSH, SFTP, FTP |
| 17 | PATCH | `/sites/{site}/accounts/{account}` | `sites:write` | client | 200 | Comptes SSH, SFTP, FTP |
| 18 | DELETE | `/sites/{site}/accounts/{account}` (`?confirm=`) | `sites:write` | client | 204 | Comptes SSH, SFTP, FTP |
| 19 | PUT | `/sites/{site}/accounts/{account}/password` | `sites:write` | client | 204 | Comptes SSH, SFTP, FTP |
| 20 | GET | `/sites/{site}/accounts/{account}/ssh-keys` | `sites:read` | client | 200 | Comptes SSH, SFTP, FTP |
| 21 | PUT | `/sites/{site}/accounts/{account}/ssh-keys` | `sites:write` | client | 200 | Comptes SSH, SFTP, FTP |
| 22 | GET | `/sites/{site}/ftp-accounts` | `sites:read` | client | 200 | Comptes SSH, SFTP, FTP |
| 23 | POST | `/sites/{site}/ftp-accounts` | `sites:write` | client | 201 | Comptes SSH, SFTP, FTP |
| 24 | GET | `/sites/{site}/ftp-accounts/{name}` | `sites:read` | client | 200 | Comptes SSH, SFTP, FTP |
| 25 | PATCH | `/sites/{site}/ftp-accounts/{name}` | `sites:write` | client | 200 | Comptes SSH, SFTP, FTP |
| 26 | DELETE | `/sites/{site}/ftp-accounts/{name}` (`?confirm=`) | `sites:write` | client | 204 | Comptes SSH, SFTP, FTP |
| 27 | GET | `/sites/{site}/login` | `sites:read` | client | 200 | Comptes SSH, SFTP, FTP |
| 28 | PUT | `/sites/{site}/login` | `sites:write` | client | 200 | Comptes SSH, SFTP, FTP |
| 29 | GET | `/sites/{site}/cron-jobs` | `sites:read` | client | 200 | Tâches cron |
| 30 | POST | `/sites/{site}/cron-jobs` | `sites:write` | client | 201 | Tâches cron |
| 31 | GET | `/sites/{site}/cron-jobs/{cronJob}` | `sites:read` | client | 200 | Tâches cron |
| 32 | PATCH | `/sites/{site}/cron-jobs/{cronJob}` | `sites:write` | client | 200 | Tâches cron |
| 33 | DELETE | `/sites/{site}/cron-jobs/{cronJob}` | `sites:write` | client | 204 | Tâches cron |
| 34 | GET | `/sites/{site}/domains` | `sites:read` | client | 200 | Domaines associés |
| 35 | POST | `/sites/{site}/domains` | `sites:write` | client | 201 | Domaines associés |
| 36 | GET | `/sites/{site}/domains/{name}` | `sites:read` | client | 200 | Domaines associés |
| 37 | PATCH | `/sites/{site}/domains/{name}` | `sites:write` | client | 200 | Domaines associés |
| 38 | DELETE | `/sites/{site}/domains/{name}` | `sites:write` | client | 204 | Domaines associés |
| 39 | POST | `/sites/{site}/domains/{name}/primary` | `sites:write` | client | 200 | Domaines associés |
| 40 | GET | `/sites/{site}/certificates` | `sites:read` | client | 200 | Certificats |
| 41 | POST | `/sites/{site}/certificates` | `sites:write` | client | 201, 202 | Certificats |
| 42 | GET | `/sites/{site}/certificates/{cert}` | `sites:read` | client | 200 | Certificats |
| 43 | PATCH | `/sites/{site}/certificates/{cert}` | `sites:write` | client | 200 | Certificats |
| 44 | DELETE | `/sites/{site}/certificates/{cert}` | `sites:write` | client | 204 | Certificats |
| 45 | POST | `/sites/{site}/certificates/{cert}/actions` | `sites:write` | client | 202 | Certificats |
| 46 | GET | `/host/php` | `host:read` | client | 200 | PHP |
| 47 | GET | `/sites/{site}/php` | `sites:read` | client | 200 | PHP |
| 48 | PATCH | `/sites/{site}/php` | `sites:write` | client | 200 | PHP |
| 49 | GET | `/sites/{site}/vhost` | `sites:read` | client | 200 | nginx |
| 50 | PUT | `/sites/{site}/vhost` | `vhosts:write` | gestionnaire | 200 | nginx |
| 51 | GET | `/sites/{site}/security` | `sites:read` | client | 200 | Protection d'un site |
| 52 | PATCH | `/sites/{site}/security` | `sites:write` | client | 200 | Protection d'un site |
| 53 | GET | `/sites/{site}/security/firewall` | `sites:read` | client | 200 | Protection d'un site |
| 54 | PATCH | `/sites/{site}/security/firewall` | `sites:write` | client | 200 | Protection d'un site |
| 55 | GET | `/sites/{site}/antivirus` | `sites:read` | client | 200 | Antivirus d'un site |
| 56 | PATCH | `/sites/{site}/antivirus` | `sites:write` | gestionnaire | 200 | Antivirus d'un site |
| 57 | POST | `/sites/{site}/antivirus/findings/{finding}/ignore` | `sites:write` | gestionnaire | 200 | Antivirus d'un site |
| 58 | POST | `/sites/{site}/antivirus/findings/{finding}/quarantine` | `sites:write` | gestionnaire | 200 | Antivirus d'un site |
| 59 | DELETE | `/sites/{site}/antivirus/findings/{finding}/quarantine` (`?confirm=`) | `sites:write` | gestionnaire | 200 | Antivirus d'un site |
| 60 | POST | `/sites/{site}/antivirus/findings/{finding}/restore` | `sites:write` | administrateur | 200 | Antivirus d'un site |
| 61 | POST | `/sites/{site}/antivirus/scans` | `sites:write` | client | 201 | Antivirus d'un site |
| 62 | GET | `/host/backups` | `host:read` | administrateur | 200 | Sauvegardes |
| 63 | POST | `/host/backups` | `host:write` | administrateur | 202 | Sauvegardes |
| 64 | GET | `/sites/{site}/backups` | `sites:read` | administrateur | 200 | Sauvegardes |
| 65 | POST | `/sites/{site}/backups` | `sites:write` | administrateur | 202 | Sauvegardes |
| 66 | GET | `/sites/{site}/backups/{backup}` | `sites:read` | administrateur | 200 | Sauvegardes |
| 67 | DELETE | `/sites/{site}/backups/{backup}` (`?confirm=`) | `backups:restore` | administrateur | 200 | Sauvegardes |
| 68 | GET | `/sites/{site}/backups/{backup}/archive` | `backups:download` | administrateur | 200 | Sauvegardes |
| 69 | POST | `/sites/{site}/restores` (`?confirm=`) | `backups:restore` | administrateur | 202 | Sauvegardes |
| 70 | GET | `/users` | `users:read` | administrateur | 200 | Utilisateurs |
| 71 | POST | `/users` | `users:write` | administrateur | 201 | Utilisateurs |
| 72 | GET | `/users/me` | `—` | client | 200 | Utilisateurs |
| 73 | GET | `/users/{user}` | `users:read` | administrateur | 200 | Utilisateurs |
| 74 | PATCH | `/users/{user}` | `users:write` | administrateur | 200 | Utilisateurs |
| 75 | DELETE | `/users/{user}` (`?confirm=`) | `users:write` | administrateur | 204 | Utilisateurs |
| 76 | DELETE | `/users/{user}/mfa` (`?confirm=`) | `users:write` | administrateur | 204 | Utilisateurs |
| 77 | PUT | `/users/{user}/password` | `users:write` | administrateur | 204 | Utilisateurs |
| 78 | GET | `/databases` | `databases:read` | client | 200 | Bases de données |
| 79 | POST | `/databases` | `databases:write` | client | 201 | Bases de données |
| 80 | GET | `/databases/{database}` | `databases:read` | client | 200 | Bases de données |
| 81 | DELETE | `/databases/{database}` (`?confirm=`) | `databases:write` | client | 204 | Bases de données |
| 82 | POST | `/databases/{database}/exports` | `databases:write` | client | 202 | Bases de données |
| 83 | POST | `/databases/{database}/imports` (`?confirm=`) | `databases:write` | client | 202 | Bases de données |
| 84 | GET | `/databases/{database}/users` | `databases:read` | client | 200 | Bases de données |
| 85 | POST | `/databases/{database}/users` | `databases:write` | client | 201 | Bases de données |
| 86 | PUT | `/databases/{database}/users/{user}` | `databases:write` | client | 200 | Bases de données |
| 87 | DELETE | `/databases/{database}/users/{user}` (`?confirm=`) | `databases:write` | client | 204 | Bases de données |
| 88 | GET | `/sites/{site}/database-users` | `databases:read` | client | 200 | Bases de données |
| 89 | DELETE | `/sites/{site}/database-users/{user}` (`?confirm=`) | `databases:write` | client | 204 | Bases de données |
| 90 | GET | `/host/database-servers` | `host:read` | administrateur | 200 | Serveur |
| 91 | GET | `/host/database-servers/{server}/credentials` | `databases:credentials` | administrateur | 200 | Serveur |
| 92 | GET | `/host/domain` | `host:read` | administrateur | 200 | Serveur |
| 93 | PUT | `/host/domain` | `host:write` | administrateur | 200, 202 | Serveur |
| 94 | GET | `/host/events` | `events:read` | administrateur | 200 | Serveur |
| 95 | GET | `/host/health` | `host:read` | administrateur | 200, 503 | Serveur |
| 96 | GET | `/host/info` | `host:read` | administrateur | 200 | Serveur |
| 97 | GET | `/host/logs` | `host:read` | administrateur | 200 | Serveur |
| 98 | GET | `/host/logs/{unit}` | `host:read` | administrateur | 200 | Serveur |
| 99 | GET | `/host/metrics` | `host:read` | administrateur | 200 | Serveur |
| 100 | GET | `/host/notifications` | `host:read` | administrateur | 200 | Serveur |
| 101 | PATCH | `/host/notifications/{notification}` | `host:write` | administrateur | 200 | Serveur |
| 102 | GET | `/host/security` | `host:read` | administrateur | 200 | Serveur |
| 103 | PATCH | `/host/security` | `host:write` | administrateur | 200 | Serveur |
| 104 | GET | `/host/security/cloudflare-ips` | `host:read` | administrateur | 200 | Serveur |
| 105 | POST | `/host/security/cloudflare-ips/actions` | `host:write` | administrateur | 200 | Serveur |
| 106 | GET | `/host/services` | `host:read` | administrateur | 200 | Serveur |
| 107 | GET | `/host/services/{service}` | `host:read` | administrateur | 200 | Serveur |
| 108 | POST | `/host/services/{service}/actions` | `host:write` | administrateur | 200 | Serveur |
| 109 | GET | `/host/site-types` | `sites:read` | gestionnaire | 200 | Serveur |
| 110 | GET | `/host/site-types/{type}` | `sites:read` | gestionnaire | 200 | Serveur |
| 111 | GET | `/host/backup-types` | `host:read` | administrateur | 200 | Instantanés et sauvegardes du serveur |
| 112 | GET | `/host/snapshot-schedule` | `host:read` | administrateur | 200 | Instantanés et sauvegardes du serveur |
| 113 | PUT | `/host/snapshot-schedule` | `host:write` | administrateur | 200 | Instantanés et sauvegardes du serveur |
| 114 | GET | `/host/snapshots` | `host:read` | administrateur | 200 | Instantanés et sauvegardes du serveur |
| 115 | POST | `/host/snapshots` | `host:write` | administrateur | 201, 202 | Instantanés et sauvegardes du serveur |
| 116 | GET | `/host/snapshots/{snapshot}` | `host:read` | administrateur | 200 | Instantanés et sauvegardes du serveur |
| 117 | DELETE | `/host/snapshots/{snapshot}` (`?confirm=`) | `snapshots:write` | administrateur | 204 | Instantanés et sauvegardes du serveur |
| 118 | GET | `/host/vhost-templates` | `host:read` | gestionnaire | 200 | Modèles de vhost |
| 119 | POST | `/host/vhost-templates` | `vhosts:write` | administrateur | 200, 201 | Modèles de vhost |
| 120 | GET | `/host/vhost-templates/{name}` | `host:read` | gestionnaire | 200 | Modèles de vhost |
| 121 | DELETE | `/host/vhost-templates/{name}` (`?confirm=`) | `vhosts:write` | administrateur | 204 | Modèles de vhost |
| 122 | GET | `/sites/{site}/git` | `git:read` | client | 200 | Git |
| 123 | DELETE | `/sites/{site}/git` | `git:write` | client | 200 | Git |
| 124 | PUT | `/sites/{site}/git/branch` | `git:write` | client | 202 | Git |
| 125 | POST | `/sites/{site}/git/branches` | `git:read` | client | 200 | Git |
| 126 | POST | `/sites/{site}/git/check` | `git:read` | client | 200 | Git |
| 127 | PUT | `/sites/{site}/git/commands` | `git:write` | gestionnaire | 200 | Git |
| 128 | POST | `/sites/{site}/git/connect` | `git:write` | client | 202 | Git |
| 129 | GET | `/sites/{site}/git/keys` | `git:read` | client | 200 | Git |
| 130 | POST | `/sites/{site}/git/keys` | `git:write` | client | 201 | Git |
| 131 | DELETE | `/sites/{site}/git/keys/{id}` | `git:write` | client | 200 | Git |
| 132 | GET | `/sites/{site}/git/operations` | `git:read` | client | 200 | Git |
| 133 | GET | `/sites/{site}/git/rollback` | `git:read` | client | 200 | Git |
| 134 | POST | `/sites/{site}/git/rollback` | `git:write` | client | 202 | Git |
| 135 | POST | `/sites/{site}/git/test` | `git:write` | client | 200 | Git |
| 136 | POST | `/sites/{site}/git/update` | `git:write` | client | 202 | Git |
| 137 | GET | `/sites/{site}/reverse-proxy` | `reverse-proxy:read` | client | 200 | Reverse proxy |
| 138 | PUT | `/sites/{site}/reverse-proxy` | `reverse-proxy:write` | gestionnaire | 200 | Reverse proxy |
| 139 | POST | `/sites/{site}/reverse-proxy/cache/purge` | `reverse-proxy:write` | gestionnaire | 200 | Reverse proxy |

## Détail par ressource

Conventions des tableaux : « Entrée » liste les paramètres de requête (`?nom`), `?confirm={param}` (valeur du paramètre de chemin à recopier), « paginée » (`?page`, `?perPage`) et le type du corps JSON ; « Succès » donne le statut et le type de `data` ; « Codes propres » ne reprend pas les codes communs ([Codes d'erreur](#codes-derreur)). Dans les schémas, `?` marque un champ facultatif (absent de la réponse quand il est vide, ou facultatif en entrée) ; les valeurs permises sont entre parenthèses.

### Tâches (`/jobs`)

Fichier : `internal/api/routes/jobs.go`. Filtres de `GET /jobs` : `status` (valeurs de `Job.status`), `kind` (libre).

| Méthode et chemin | Portée | Rôle minimal | Entrée | Succès (`data`) | Codes propres |
|---|---|---|---|---|---|
| `GET /jobs` | `jobs:read` | client | `?status`, `?kind`, paginée | 200 `[Job]` | — |
| `GET /jobs/{job}` | `jobs:read` | client | — | 200 `Job` | `JOB_NOT_FOUND`, `SECRET_UNAVAILABLE` |
| `POST /jobs/{job}/actions` | `jobs:write` | client | corps `JobActionInput` | 200 `Job` | `JOB_NOT_FOUND`, `JOB_FINISHED`, `JOB_NOT_CANCELLABLE`, `UNKNOWN_ACTION` |
| `GET /jobs/{job}/logs` | `jobs:read` | client | paginée | 200 `[JobLogLine]` | `JOB_NOT_FOUND` |

- **Job** : `createdAt`, `error`? (JobError), `finishedAt`?, `id`, `keyName`, `kind`, `progress`? (entier), `result`? (valeur JSON), `startedAt`?, `status` (pending|running|completed|failed|cancelled), `step`?, `target`.
- **JobActionInput** : `action` (cancel).
- **JobError** : `code`, `message`.
- **JobLogLine** : `line`, `time`.

### Sites (`/sites`)

Fichiers : `sites.go`, `siteactions.go`, `sitedata.go`. Équivalents CLI : `site:add:<type>`, `site:delete --force`, `cache:purge`, `system:permissions:reset`, `site:suspend`, `site:reactivate`.

- `GET /sites` : filtres `type` (`php`, `nodejs`, `python`, `static`, `reverse-proxy`) et `user` (compte du site) ; tri `domainName` (défaut) ou `createdAt`.
- `POST /sites` : validation immédiate (422), puis tâche `site.create` (verrou exclusif `site:<domaine>`). `siteUser` est obligatoire (6 à 12 caractères, minuscules, chiffres, `-`, `_`, commence par une lettre). Selon `type` : `phpVersion` et `vhostTemplate` (php) ; `version`, `appListen` (`socket` par défaut, ou `port` ; `appPort` seul implique `port`) et `appPort` (nodejs, python) ; `reverseProxyUrl` (reverse-proxy). `sshKeys`, `password` (SSH/SFTP) et `ftpPassword` (FTPS, nom `<siteUser>.ftp`) ouvrent la connexion du compte du site ; `password` et `ftpPassword` sont refusés (422) si les réglages des nouveaux sites ne les permettent pas, et doivent différer ; `ftpPassword` est toujours refusé pour un `reverse-proxy`, dont le FTP naît fermé. `siteUserPassword` est accepté et ignoré. Ce que chaque type accepte sur le serveur : `GET /host/site-types`.
- `DELETE /sites/{site}` : tâche `site.delete` (vhost, compte du site et ses fichiers, bases) ; domaine principal exigé ; rôle gestionnaire.
- `POST /sites/{site}/actions` : `purge-cache` (200, `purge` : `all` par défaut ou adresses du site séparées par des virgules, `PageCache.PurgeURLs` ; cache coupé : 422 `PAGE_CACHE_DISABLED`) ; `reset-permissions` (202, tâche, `?confirm={site}`, `path` relatif au dossier du compte, `directories` et `files` : modes octaux ; absents : ceux de la création du site, dossiers 750, fichiers 640, fichiers exécutables 750 ; chown et chmod récursifs sous `/home/<compte>`, `.ssh` et `.gnupg` gardant leurs modes ; site occupé : tâche `failed`, code `SITE_BUSY`).
- `GET /sites/{site}/permissions?path=` : propriétaire, groupe, mode et type d'un chemin lu sous l'identité du compte du site, liens non suivis, 1000 entrées au plus pour un dossier.
- `GET /sites/{site}/logs` : `type` `access` (défaut), `error` (nginx) ou `php` ; `lines` 1 à 10000 (100) ; `file` parmi `files` (journaux tournés compris, décompressés).
- `GET /sites/{site}/metrics?timeRange=` : 1 (30 min, défaut) à 5 (12 h) ; processeur et mémoire mesurés par `w3paneld`, disque une fois par jour.
- `POST /sites/{site}/suspend` et `…/reactivate` : administrateurs seulement ; le vhost répond 503 (page de maintenance) sur tous les domaines, sauf le défi ACME ; rien d'autre n'est arrêté. Voir `../modules/doc_sites.md`.

| Méthode et chemin | Portée | Rôle minimal | Entrée | Succès (`data`) | Codes propres |
|---|---|---|---|---|---|
| `GET /sites` | `sites:read` | client | `?type`, `?user`, `?sort`, paginée | 200 `[SiteSummary]` | — |
| `POST /sites` | `sites:write` | gestionnaire | corps `NewSite` | 202 `Job` | `JOB_ALREADY_RUNNING`, `VALIDATION_FAILED`, `UNKNOWN_VHOST_TEMPLATE` |
| `GET /sites/{site}` | `sites:read` | client | — | 200 `SiteDetail` | `SITE_NOT_FOUND` |
| `DELETE /sites/{site}` | `sites:write` | gestionnaire | `?confirm={site}` | 202 `Job` | `SECRET_UNAVAILABLE`, `SITE_NOT_FOUND`, `JOB_ALREADY_RUNNING` |
| `POST /sites/{site}/actions` | `sites:write` | client | corps `SiteActionInput` | 200 `SiteActionDone`, 202 `Job` | `SITE_NOT_FOUND`, `UNKNOWN_ACTION`, `VALIDATION_FAILED`, `PAGE_CACHE_DISABLED`, `JOB_ALREADY_RUNNING` |
| `GET /sites/{site}/logs` | `sites:read` | client | `?type`, `?lines`, `?file` | 200 `SiteLog` | `SITE_NOT_FOUND`, `INVALID_PARAMETER`, `LOG_FILE_NOT_FOUND` |
| `GET /sites/{site}/metrics` | `sites:read` | client | `?timeRange` | 200 `SiteMetrics` | `SITE_NOT_FOUND` |
| `GET /sites/{site}/permissions` | `sites:read` | client | `?path` | 200 `SitePermissions` | `SITE_NOT_FOUND`, `PATH_NOT_FOUND`, `VALIDATION_FAILED` |
| `POST /sites/{site}/reactivate` | `sites:write` | administrateur | — | 200 `SiteDetail` | `SITE_NOT_FOUND` |
| `POST /sites/{site}/suspend` | `sites:write` | administrateur | — | 200 `SiteDetail` | `SITE_NOT_FOUND` |

- **NewSite** : `appListen`? (socket|port), `appPort`? (entier), `domainName`, `ftpPassword`?, `password`?, `phpVersion`?, `reverseProxyUrl`?, `siteUser`, `siteUserPassword`?, `sshKeys`? (liste de chaînes), `type` (php|nodejs|python|static|reverse-proxy), `version`?, `vhostTemplate`?.
- **PermissionEntry** : `group`, `mode`, `name`, `owner`, `type` (directory|file|symlink|other).
- **SiteActionDone** : `action`, `done` (booléen).
- **SiteActionInput** : `action` (purge-cache|reset-permissions), `directories`?, `files`?, `path`?, `purge`?.
- **SiteCertificate** : `domains` (liste de chaînes), `expiresAt`, `type` (self-signed|letsencrypt|custom), `uid`.
- **SiteDetail** : `appListen`? (socket|port), `appPort`? (entier), `appSocket`?, `appVersion`?, `application`?, `certificate`? (SiteCertificate), `cloudflareOnly` (booléen), `createdAt`, `databases` (liste de chaînes), `domainName`, `domains` ([SiteDomain]), `phpVersion`?, `reverseProxyUrl`?, `rootDirectory`, `suspended` (booléen), `type` (php|static|nodejs|python|reverse-proxy), `user`, `varnishCache` (booléen).
- **SiteDomain** : `name`, `redirect` (booléen), `wildcard` (booléen).
- **SiteLog** : `file`, `files` (liste de chaînes), `lines` (liste de chaînes), `type` (access|error|php).
- **SiteMetrics** : `diskBytes`? (entier), `diskMeasuredAt`?, `series` (SiteMetricsSeries).
- **SiteMetricsSeries** : `categories` (liste de chaînes), `cpu` ([nombre]), `diskGib` ([nombre]), `memoryMib` ([nombre]).
- **SitePermissions** : `entries` ([PermissionEntry]), `group`, `mode`, `owner`, `path`, `truncated` (booléen), `type` (directory|file|symlink|other).
- **SiteSummary** : `application`?, `createdAt`, `domainName`, `type` (php|static|nodejs|python|reverse-proxy), `user`.

### Compte du site et comptes de connexion

Fichiers : `sitelogin.go`, `ftpaccounts.go`, `accounts.go`.

- `/sites/{site}/login` : le compte Linux du site, seul à se connecter en SSH ou SFTP. `PUT` remplace toutes les clés (contrôlées de nouveau du côté root) et pose `password` (SSH/SFTP, si le site le permet) et `ftpPassword` (FTPS, si le FTP est ouvert au site), différents l'un de l'autre.
- `/sites/{site}/ftp-accounts` : compte FTPS principal `<compte>.ftp` (nom `ftp`, sur tout le dossier du compte) et jusqu'à 19 autres `<compte>.<name>`, chacun enfermé dans un dossier existant de la racine web. Le principal ne se supprime pas et ne change pas de dossier (409 `FTP_ACCOUNT_MAIN`) ; 20 comptes au plus (409 `FTP_ACCOUNT_LIMIT`) ; FTP fermé au site : 409 `FTP_CLOSED`. Une modification coupe les sessions ouvertes du compte.
- `/sites/{site}/accounts` : comptes SSH, SFTP et FTP créés avant le compte unique par site, gardés jusqu'à la conversion du site (`wpanelctl site:single-account:convert`). Aucun ne se crée (`POST` répond 405). `{account}` est le nom du compte, unique sur le serveur.

| Méthode et chemin | Portée | Rôle minimal | Entrée | Succès (`data`) | Codes propres |
|---|---|---|---|---|---|
| `GET /sites/{site}/accounts` | `sites:read` | client | `?type`, `?sort`, paginée | 200 `[Account]` | `SITE_NOT_FOUND` |
| `GET /sites/{site}/accounts/{account}` | `sites:read` | client | — | 200 `Account` | `SITE_NOT_FOUND`, `ACCOUNT_NOT_FOUND` |
| `PATCH /sites/{site}/accounts/{account}` | `sites:write` | client | corps `AccountPatch` | 200 `Account` | `VALIDATION_FAILED`, `SITE_NOT_FOUND`, `ACCOUNT_NOT_FOUND` |
| `DELETE /sites/{site}/accounts/{account}` | `sites:write` | client | `?confirm={account}` | 204 | `SITE_NOT_FOUND`, `ACCOUNT_NOT_FOUND` |
| `PUT /sites/{site}/accounts/{account}/password` | `sites:write` | client | corps `AccountPassword` | 204 | `VALIDATION_FAILED`, `SFTP_PASSWORD_DISABLED`, `SITE_NOT_FOUND`, `ACCOUNT_NOT_FOUND` |
| `GET /sites/{site}/accounts/{account}/ssh-keys` | `sites:read` | client | paginée | 200 `[SSHKey]` | `SSH_KEYS_NOT_SUPPORTED`, `SITE_NOT_FOUND`, `ACCOUNT_NOT_FOUND` |
| `PUT /sites/{site}/accounts/{account}/ssh-keys` | `sites:write` | client | corps `SSHKeysInput` | 200 `[SSHKey]` | `VALIDATION_FAILED`, `SSH_KEYS_NOT_SUPPORTED`, `SITE_NOT_FOUND`, `ACCOUNT_NOT_FOUND` |
| `GET /sites/{site}/ftp-accounts` | `sites:read` | client | — | 200 `[FTPAccount]` | `SITE_NOT_FOUND` |
| `POST /sites/{site}/ftp-accounts` | `sites:write` | client | corps `NewFTPAccount` | 201 `FTPAccount` | `SITE_NOT_FOUND`, `VALIDATION_FAILED`, `FTP_CLOSED`, `FTP_ACCOUNT_LIMIT` |
| `GET /sites/{site}/ftp-accounts/{name}` | `sites:read` | client | — | 200 `FTPAccount` | `SITE_NOT_FOUND`, `FTP_ACCOUNT_NOT_FOUND` |
| `PATCH /sites/{site}/ftp-accounts/{name}` | `sites:write` | client | corps `FTPAccountPatch` | 200 `FTPAccount` | `VALIDATION_FAILED`, `FTP_CLOSED`, `FTP_ACCOUNT_MAIN`, `SITE_NOT_FOUND`, `FTP_ACCOUNT_NOT_FOUND` |
| `DELETE /sites/{site}/ftp-accounts/{name}` | `sites:write` | client | `?confirm={name}` | 204 | `FTP_ACCOUNT_MAIN`, `SITE_NOT_FOUND`, `FTP_ACCOUNT_NOT_FOUND` |
| `GET /sites/{site}/login` | `sites:read` | client | — | 200 `SiteLogin` | `SITE_NOT_FOUND` |
| `PUT /sites/{site}/login` | `sites:write` | client | corps `SiteLoginInput` | 200 `SiteLogin` | `VALIDATION_FAILED`, `SITE_NOT_FOUND` |

- **Account** : `createdAt`, `homeDirectory`?, `passwordSet` (booléen), `site`, `sshKeyCount`? (entier), `type` (ssh|sftp|ftp), `userName`.
- **AccountPassword** : `password`.
- **AccountPatch** : `homeDirectory`?, `sshKeys`? (liste de chaînes).
- **FTPAccount** : `createdAt`, `directory`, `login`, `main` (booléen), `name`, `path`, `unavailable`?.
- **FTPAccountPatch** : `directory`?, `password`?.
- **NewFTPAccount** : `directory`?, `name`, `password`.
- **SSHKey** : `fingerprint`?, `key`.
- **SSHKeysInput** : `sshKeys` (liste de chaînes).
- **SiteLogin** : `ftp` (ftps|ftp|off), `ftpPasswordSet` (booléen), `ftpUser`?, `mode` (shell|sftp|off), `opened` (booléen), `passwordPermitted` (booléen), `passwordSet` (booléen), `sshKeys` ([SSHKey]), `user`.
- **SiteLoginInput** : `ftpPassword`?, `password`?, `sshKeys` (liste de chaînes).

### Tâches cron d'un site

Fichier : `sitedata.go`. `schedule` porte les cinq champs de cron (`0 3 * * *`), `command` une ligne lancée sous le compte du site ; le fichier `/etc/cron.d/<compte>` est réécrit à chaque changement. `{cronJob}` est l'identifiant numérique.

| Méthode et chemin | Portée | Rôle minimal | Entrée | Succès (`data`) | Codes propres |
|---|---|---|---|---|---|
| `GET /sites/{site}/cron-jobs` | `sites:read` | client | paginée | 200 `[CronJob]` | `SITE_NOT_FOUND` |
| `POST /sites/{site}/cron-jobs` | `sites:write` | client | corps `NewCronJob` | 201 `CronJob` | `SITE_NOT_FOUND`, `VALIDATION_FAILED` |
| `GET /sites/{site}/cron-jobs/{cronJob}` | `sites:read` | client | — | 200 `CronJob` | `SITE_NOT_FOUND`, `CRON_JOB_NOT_FOUND` |
| `PATCH /sites/{site}/cron-jobs/{cronJob}` | `sites:write` | client | corps `CronJobPatch` | 200 `CronJob` | `VALIDATION_FAILED`, `SITE_NOT_FOUND`, `CRON_JOB_NOT_FOUND` |
| `DELETE /sites/{site}/cron-jobs/{cronJob}` | `sites:write` | client | — | 204 | `SITE_NOT_FOUND`, `CRON_JOB_NOT_FOUND` |

- **CronJob** : `command`, `id` (entier), `schedule`.
- **CronJobPatch** : `command`?, `schedule`?.
- **NewCronJob** : `command`, `schedule`.

### Domaines associés

Fichier : `sitedomains.go` ; fonctionnement : `../modules/doc_sites.md`. 10 domaines associés au plus ; un joker `*.<domaine>` demande ACME-DNS ; chaque changement réécrit le vhost (`nginx -t`, retour arrière) et le certificat suit en arrière-plan. `POST …/primary` fait d'un domaine associé le domaine principal et rend la fiche du site.

| Méthode et chemin | Portée | Rôle minimal | Entrée | Succès (`data`) | Codes propres |
|---|---|---|---|---|---|
| `GET /sites/{site}/domains` | `sites:read` | client | — | 200 `[SiteDomain]` | `SITE_NOT_FOUND` |
| `POST /sites/{site}/domains` | `sites:write` | client | corps `NewSiteDomain` | 201 `SiteDomain` | `SITE_NOT_FOUND`, `VALIDATION_FAILED`, `DOMAIN_IN_USE`, `DOMAIN_LIMIT`, `DOMAIN_SERVER_NAME_MISSING`, `DOMAIN_WILDCARD_UNAVAILABLE` |
| `GET /sites/{site}/domains/{name}` | `sites:read` | client | — | 200 `SiteDomain` | `SITE_NOT_FOUND`, `DOMAIN_NOT_FOUND` |
| `PATCH /sites/{site}/domains/{name}` | `sites:write` | client | corps `SiteDomainPatch` | 200 `SiteDomain` | `SITE_NOT_FOUND`, `DOMAIN_NOT_FOUND`, `VALIDATION_FAILED`, `DOMAIN_IN_USE`, `DOMAIN_SERVER_NAME_MISSING`, `DOMAIN_WILDCARD_UNAVAILABLE` |
| `DELETE /sites/{site}/domains/{name}` | `sites:write` | client | — | 204 | `SITE_NOT_FOUND`, `DOMAIN_NOT_FOUND` |
| `POST /sites/{site}/domains/{name}/primary` | `sites:write` | client | — | 200 `SiteDetail` | `SITE_NOT_FOUND`, `DOMAIN_NOT_FOUND`, `DOMAIN_IN_USE`, `DOMAIN_LIMIT`, `DOMAIN_SERVER_NAME_MISSING`, `DOMAIN_SITE_NOT_MIGRATED`, `DOMAIN_REDIRECTED`, `DOMAIN_WILDCARD_PRIMARY` |

- **NewSiteDomain** : `name`, `redirect`? (booléen).
- **SiteDomainPatch** : `name`?, `redirect`? (booléen).

### Certificats

Fichier : `certificates.go`. `{cert}` est l'`uid` du certificat dans l'historique du site.

- `POST` avec `type` `letsencrypt` : tâche `certificate.issue`, défi HTTP-01 seulement, `domains` facultatif (domaines par défaut du site) ; avec `type` `custom` : `certificate`, `privateKey`, `chain` en PEM, contrôlés et installés (`nginx -t`), réponse 201.
- `PATCH` `{"active": true}` installe un certificat de l'historique ; le certificat actif ou par défaut ne se supprime pas (409 `CERTIFICATE_ACTIVE`).
- Action `renew` : certificat Let's Encrypt actif seulement (409 `CERTIFICATE_NOT_ACTIVE`, 422 `NOT_LETS_ENCRYPT`) ; un joker validé par DNS-01 manuel se renouvelle dans le panneau (422 `DNS_VALIDATION_REQUIRED`) ; un certificat ACME-DNS se renouvelle par ACME-DNS.
- 5 commandes par site et par 3 heures, panneau et API confondus : au-delà, la tâche échoue avec `CERTIFICATE_RATE_LIMITED`.

| Méthode et chemin | Portée | Rôle minimal | Entrée | Succès (`data`) | Codes propres |
|---|---|---|---|---|---|
| `GET /sites/{site}/certificates` | `sites:read` | client | paginée | 200 `[Certificate]` | `SITE_NOT_FOUND` |
| `POST /sites/{site}/certificates` | `sites:write` | client | corps `NewCertificate` | 201 `Certificate`, 202 `Job` | `SITE_NOT_FOUND`, `VALIDATION_FAILED`, `JOB_ALREADY_RUNNING` |
| `GET /sites/{site}/certificates/{cert}` | `sites:read` | client | — | 200 `Certificate` | `SITE_NOT_FOUND`, `CERTIFICATE_NOT_FOUND` |
| `PATCH /sites/{site}/certificates/{cert}` | `sites:write` | client | corps `CertificatePatch` | 200 `Certificate` | `SITE_NOT_FOUND`, `CERTIFICATE_NOT_FOUND`, `CERTIFICATE_ACTIVE`, `VALIDATION_FAILED` |
| `DELETE /sites/{site}/certificates/{cert}` | `sites:write` | client | — | 204 | `SITE_NOT_FOUND`, `CERTIFICATE_NOT_FOUND`, `CERTIFICATE_ACTIVE` |
| `POST /sites/{site}/certificates/{cert}/actions` | `sites:write` | client | corps `CertificateActionInput` | 202 `Job` | `SITE_NOT_FOUND`, `CERTIFICATE_NOT_FOUND`, `CERTIFICATE_NOT_ACTIVE`, `NOT_LETS_ENCRYPT`, `DNS_VALIDATION_REQUIRED`, `UNKNOWN_ACTION`, `JOB_ALREADY_RUNNING` |

- **Certificate** : `active` (booléen), `daysToExpire` (entier), `domains` (liste de chaînes), `expiresAt`, `type` (self-signed|letsencrypt|custom), `uid`, `validation`? (http-01|dns-01|dns-01-acmedns).
- **CertificateActionInput** : `action` (renew).
- **CertificatePatch** : `active`? (booléen).
- **NewCertificate** : `certificate`?, `chain`?, `domains`? (liste de chaînes), `privateKey`?, `type` (letsencrypt|custom).

### PHP et vhost d'un site

Fichiers : `php.go`, `vhosts.go`. `PATCH /sites/{site}/php` n'accepte que les valeurs de `GET /host/php` ; un changement de version crée le nouveau pool PHP-FPM avant la bascule du vhost. `PUT /sites/{site}/vhost` exige `vhosts:write` et le rôle gestionnaire : `disable_symlinks` refusé, contrôle du côté root (`w3panel-root`), `nginx -t` puis rechargement ; refus : 422 `INVALID_VHOST`, ancien vhost gardé.

| Méthode et chemin | Portée | Rôle minimal | Entrée | Succès (`data`) | Codes propres |
|---|---|---|---|---|---|
| `GET /host/php` | `host:read` | client | — | 200 `PHPVersions` | — |
| `GET /sites/{site}/php` | `sites:read` | client | — | 200 `SitePHP` | `SITE_NOT_FOUND`, `NOT_A_PHP_SITE`, `VALIDATION_FAILED` |
| `PATCH /sites/{site}/php` | `sites:write` | client | corps `SitePHPPatch` | 200 `SitePHP` | `SITE_NOT_FOUND`, `NOT_A_PHP_SITE`, `VALIDATION_FAILED` |

| Méthode et chemin | Portée | Rôle minimal | Entrée | Succès (`data`) | Codes propres |
|---|---|---|---|---|---|
| `GET /sites/{site}/vhost` | `sites:read` | client | — | 200 `SiteVhost` | `SITE_NOT_FOUND` |
| `PUT /sites/{site}/vhost` | `vhosts:write` | gestionnaire | corps `SiteVhostInput` | 200 `SiteVhost` | `SITE_NOT_FOUND`, `INVALID_VHOST` |

- **PHPVersions** : `maxExecutionTime` ([entier]), `maxInputTime` ([entier]), `maxInputVars` ([entier]), `memoryLimit` (liste de chaînes), `postMaxSize` (liste de chaînes), `uploadMaxFilesize` (liste de chaînes), `versions` (liste de chaînes).
- **SitePHP** : `additionalConfiguration`, `maxExecutionTime` (entier), `maxInputTime` (entier), `maxInputVars` (entier), `memoryLimit`, `phpVersion`, `postMaxSize`, `uploadMaxFilesize`.
- **SitePHPPatch** : `additionalConfiguration`?, `maxExecutionTime`? (entier), `maxInputTime`? (entier), `maxInputVars`? (entier), `memoryLimit`?, `phpVersion`?, `postMaxSize`?, `uploadMaxFilesize`?.

- **SiteVhost** : `rendered`, `template`.
- **SiteVhostInput** : `template`.

### Protection d'un site

Fichier : `siteprotect.go`. `PATCH /sites/{site}/security` contrôle toutes les rubriques données avant d'appliquer la première, puis les applique dans l'ordre `basicAuth`, `loginLimit`, `cloudflareOnly` (vhost réécrit et contrôlé par `nginx -t` à chaque fois). `basicAuth.password` absent : mot de passe gardé. Le pare-feu applicatif (`…/security/firewall`) règle ModSecurity et l'OWASP Core Rule Set du site ; `exclusions` remplace toute la liste ; module ou règles absents : 409 `FIREWALL_UNAVAILABLE`.

| Méthode et chemin | Portée | Rôle minimal | Entrée | Succès (`data`) | Codes propres |
|---|---|---|---|---|---|
| `GET /sites/{site}/security` | `sites:read` | client | — | 200 `SiteSecurity` | `SITE_NOT_FOUND` |
| `PATCH /sites/{site}/security` | `sites:write` | client | corps `SiteSecurityPatch` | 200 `SiteSecurity` | `SITE_NOT_FOUND`, `VALIDATION_FAILED`, `VHOST_NEEDS_SETTINGS`, `NGINX_REJECTED`, `CLOUDFLARE_IPS_UNAVAILABLE` |
| `GET /sites/{site}/security/firewall` | `sites:read` | client | — | 200 `SiteFirewall` | `SITE_NOT_FOUND` |
| `PATCH /sites/{site}/security/firewall` | `sites:write` | client | corps `SiteFirewallPatch` | 200 `SiteFirewall` | `SITE_NOT_FOUND`, `VALIDATION_FAILED`, `FIREWALL_UNAVAILABLE`, `NGINX_REJECTED`, `VHOST_NEEDS_SETTINGS`, `NGINX_REJECTED` |

- **FirewallExclusion** : `note`, `path`, `ruleId` (entier).
- **SiteBasicAuth** : `allowedIps` (liste de chaînes), `enabled` (booléen), `passwordSet` (booléen), `userName`.
- **SiteBasicAuthPatch** : `allowedIps`? (liste de chaînes), `enabled`? (booléen), `password`?, `userName`?.
- **SiteFirewall** : `exclusions` ([FirewallExclusion]), `mode` (off|detection|blocking), `profile` (none|wordpress|nextcloud|drupal).
- **SiteFirewallPatch** : `exclusions`? ([FirewallExclusion]), `mode`?, `profile`?.
- **SiteLoginLimit** : `enabled` (booléen), `path`, `perMinute` (entier).
- **SiteLoginLimitPatch** : `enabled`? (booléen), `path`?, `perMinute`? (entier).
- **SiteSecurity** : `basicAuth` (SiteBasicAuth), `cloudflareOnly` (booléen), `loginLimit` (SiteLoginLimit).
- **SiteSecurityPatch** : `basicAuth`? (SiteBasicAuthPatch), `cloudflareOnly`? (booléen), `loginLimit`? (SiteLoginLimitPatch).

### Antivirus d'un site

Fichier : `antivirus.go` ; voir `../modules/doc_securite-sites.md`. Une analyse demandée est mise en file (`queued`) et lancée par `wpanelctl antivirus:scan --queued` (cron, toutes les 5 minutes). Les actions sur une détection (`{finding}` : son `id`) rendent la détection ; la restauration est réservée aux administrateurs.

| Méthode et chemin | Portée | Rôle minimal | Entrée | Succès (`data`) | Codes propres |
|---|---|---|---|---|---|
| `GET /sites/{site}/antivirus` | `sites:read` | client | — | 200 `SiteAntivirus` | `SITE_NOT_FOUND` |
| `PATCH /sites/{site}/antivirus` | `sites:write` | gestionnaire | corps `SiteAntivirusPatch` | 200 `SiteAntivirus` | `SITE_NOT_FOUND`, `VALIDATION_FAILED` |
| `POST /sites/{site}/antivirus/findings/{finding}/ignore` | `sites:write` | gestionnaire | — | 200 `AntivirusFinding` | `SITE_NOT_FOUND`, `FINDING_NOT_FOUND`, `FINDING_ALREADY_HANDLED` |
| `POST /sites/{site}/antivirus/findings/{finding}/quarantine` | `sites:write` | gestionnaire | — | 200 `AntivirusFinding` | `SITE_NOT_FOUND`, `FINDING_NOT_FOUND`, `FINDING_ALREADY_HANDLED`, `ANTIVIRUS_FILE_MISSING`, `ANTIVIRUS_FILE_CHANGED` |
| `DELETE /sites/{site}/antivirus/findings/{finding}/quarantine` | `sites:write` | gestionnaire | `?confirm={finding}` | 200 `AntivirusFinding` | `SITE_NOT_FOUND`, `FINDING_NOT_FOUND`, `FINDING_ALREADY_HANDLED` |
| `POST /sites/{site}/antivirus/findings/{finding}/restore` | `sites:write` | administrateur | — | 200 `AntivirusFinding` | `SITE_NOT_FOUND`, `FINDING_NOT_FOUND`, `FINDING_ALREADY_HANDLED`, `ANTIVIRUS_RESTORE_IMPOSSIBLE`, `ANTIVIRUS_RESTORE_TARGET_EXISTS` |
| `POST /sites/{site}/antivirus/scans` | `sites:write` | client | — | 201 `AntivirusScan` | `SITE_NOT_FOUND`, `ANTIVIRUS_DISABLED`, `ANTIVIRUS_SCAN_PENDING` |

- **AntivirusFinding** : `firstSeenAt`, `id` (entier), `lastSeenAt`, `path`, `sha256`?, `signature`, `status` (detected|quarantined|restored|deleted|ignored).
- **AntivirusScan** : `createdAt`, `files` (entier), `finishedAt`?, `found` (entier), `id` (entier), `kind` (full|incremental), `message`?, `requestedBy`?, `signatures`?, `skipped` (entier), `startedAt`?, `status` (queued|running|clean|infected|error|postponed).
- **SiteAntivirus** : `enabled` (booléen), `exclusions` (liste de chaînes), `findings` ([AntivirusFinding]), `scans` ([AntivirusScan]).
- **SiteAntivirusPatch** : `exclusions`? (liste de chaînes).

### Sauvegardes

Fichier : `backups.go` ; voir `../modules/doc_sauvegardes.md`. `{backup}` vaut `AAAA-MM-JJTHH.MM` (dossier de la sauvegarde distante, heure du serveur). Toutes ces routes sont réservées aux administrateurs. Sauvegarde, restauration et suppression partagent le verrou de la sauvegarde distante (409 `BACKUP_BUSY`). Stockage Dropbox : 409 `PROVIDER_UNSUPPORTED`.

- `GET …/archive` (`backups:download`) : archive tar envoyée telle qu'elle est stockée (`application/octet-stream`, `.tar.age` si elle est chiffrée), deux téléchargements à la fois au plus.
- `POST /sites/{site}/restores?confirm={site}` (`backups:restore`) : tâche `backup.restore` ; fichiers du site remplacés, bases rechargées depuis leur dump ; vhost et réglages archivés jamais appliqués ; `identity` (clé privée age) pour une archive chiffrée, jamais enregistrée. Une restauration restée non réglée bloque la suivante (409 `RESTORE_PENDING`) jusqu'à `wpanelctl site:restore:rollback` ou `site:restore:discard`.
- `DELETE …/backups/{backup}?confirm={backup}` (`backups:restore`) : supprime l'archive de ce site dans cette sauvegarde (formes claire et chiffrée), rend ce qui a été supprimé (200).
- `POST /host/backups` : sauvegarde distante de tous les sites (tâche `backup.remote`, rotation réglée dans le panneau) ; `POST /sites/{site}/backups` : un seul site (tâche `backup.site`, sans rotation).

| Méthode et chemin | Portée | Rôle minimal | Entrée | Succès (`data`) | Codes propres |
|---|---|---|---|---|---|
| `GET /host/backups` | `host:read` | administrateur | paginée | 200 `[BackupSet]` | `BACKUP_NOT_CONFIGURED`, `PROVIDER_UNSUPPORTED` |
| `POST /host/backups` | `host:write` | administrateur | — | 202 `Job` | `JOB_ALREADY_RUNNING` |
| `GET /sites/{site}/backups` | `sites:read` | administrateur | paginée | 200 `[BackupArchive]` | `BACKUP_NOT_CONFIGURED`, `PROVIDER_UNSUPPORTED`, `SITE_NOT_FOUND` |
| `POST /sites/{site}/backups` | `sites:write` | administrateur | — | 202 `Job` | `SITE_NOT_FOUND`, `BACKUP_NOT_CONFIGURED`, `BACKUP_DISABLED`, `PROVIDER_UNSUPPORTED`, `SITE_EXCLUDED`, `BACKUP_BUSY`, `JOB_ALREADY_RUNNING` |
| `GET /sites/{site}/backups/{backup}` | `sites:read` | administrateur | — | 200 `BackupArchive` | `INVALID_BACKUP`, `SITE_NOT_FOUND`, `BACKUP_NOT_FOUND`, `BACKUP_NOT_CONFIGURED`, `PROVIDER_UNSUPPORTED` |
| `DELETE /sites/{site}/backups/{backup}` | `backups:restore` | administrateur | `?confirm={backup}` | 200 `BackupDeleted` | `INVALID_BACKUP`, `SITE_NOT_FOUND`, `BACKUP_NOT_FOUND`, `BACKUP_NOT_CONFIGURED`, `PROVIDER_UNSUPPORTED`, `BACKUP_BUSY` |
| `GET /sites/{site}/backups/{backup}/archive` | `backups:download` | administrateur | — | 200 `application/octet-stream` | `INVALID_BACKUP`, `SITE_NOT_FOUND`, `BACKUP_NOT_FOUND`, `BACKUP_NOT_CONFIGURED`, `PROVIDER_UNSUPPORTED`, `TOO_MANY_DOWNLOADS` |
| `POST /sites/{site}/restores` | `backups:restore` | administrateur | `?confirm={site}`, corps `RestoreInput` | 202 `Job` | `INVALID_BACKUP`, `SITE_NOT_FOUND`, `BACKUP_NOT_FOUND`, `BACKUP_NOT_CONFIGURED`, `PROVIDER_UNSUPPORTED`, `IDENTITY_REQUIRED`, `IDENTITY_INVALID`, `BACKUP_BUSY`, `RESTORE_PENDING`, `JOB_ALREADY_RUNNING`, `RESTORE_FAILED` |

- **BackupArchive** : `backup`, `encrypted` (booléen), `site`, `size` (entier), `user`.
- **BackupDeleted** : `archives` (liste de chaînes), `backup`, `site`.
- **BackupSet** : `archives` ([BackupArchive]), `backup`.
- **RestoreInput** : `backup`, `identity`?.

### Utilisateurs du panneau (`/users`)

Fichier : `users.go`. `{user}` est l'identifiant numérique du compte (`id`), jamais son nom (un nom dans le chemin répond 404 `USER_NOT_FOUND`) ; la confirmation reprend cet identifiant (`DELETE /users/7?confirm=7`). Rôles en entrée : `admin`, `site-manager`, `user` (les formes `ROLE_ADMIN`, `ROLE_SITE_MANAGER`, `ROLE_USER` sont acceptées) ; `sites` est obligatoire pour `user`. Une action sur un compte administrateur ou gestionnaire exige la portée `admin`. Supprimer ou rétrograder le dernier administrateur actif : 409 `LAST_ADMIN`. Supprimer un compte efface ses clés d'API ; changer son mot de passe ou le désactiver ferme ses sessions. `GET /users/me`, sans portée, rend l'utilisateur de la clé (`null` pour une clé sans utilisateur) et la clé elle-même, jamais son secret.

| Méthode et chemin | Portée | Rôle minimal | Entrée | Succès (`data`) | Codes propres |
|---|---|---|---|---|---|
| `GET /users` | `users:read` | administrateur | `?role`, paginée | 200 `[User]` | — |
| `POST /users` | `users:write` | administrateur | corps `NewUserInput` | 201 `User` | `VALIDATION_FAILED` |
| `GET /users/me` | `(aucune)` | client | — | 200 `Me` | — |
| `GET /users/{user}` | `users:read` | administrateur | — | 200 `User` | `USER_NOT_FOUND` |
| `PATCH /users/{user}` | `users:write` | administrateur | corps `UserPatch` | 200 `User` | `USER_NOT_FOUND`, `VALIDATION_FAILED`, `LAST_ADMIN` |
| `DELETE /users/{user}` | `users:write` | administrateur | `?confirm={user}` | 204 | `USER_NOT_FOUND`, `LAST_ADMIN` |
| `DELETE /users/{user}/mfa` | `users:write` | administrateur | `?confirm={user}` | 204 | `USER_NOT_FOUND` |
| `PUT /users/{user}/password` | `users:write` | administrateur | corps `PasswordInput` | 204 | `USER_NOT_FOUND`, `VALIDATION_FAILED` |

- **Me** : `key` (MeKey), `user`? (MeUser|null).
- **MeKey** : `allowedIps` (liste de chaînes), `createdAt`, `expiresAt`?, `id`, `lastUsedAt`?, `name`, `scopes` (liste de chaînes).
- **MeUser** : `allSites` (booléen), `id` (entier), `role` (admin|site-manager|user), `sites` (liste de chaînes), `userName`.
- **NewUserInput** : `active`? (booléen), `email`, `firstName`, `lastName`, `password`, `role`?, `sites`? (liste de chaînes), `timezone`?, `userName`.
- **PasswordInput** : `password`.
- **User** : `active` (booléen), `email`, `firstName`, `id` (entier), `lastName`, `mfa` (booléen), `role` (admin|site-manager|user), `sites` (liste de chaînes), `timezone`, `userName`.
- **UserPatch** : `active`? (booléen), `email`?, `firstName`?, `lastName`?, `role`?, `sites`? (liste de chaînes), `timezone`?, `userName`?.

### Bases de données (`/databases`)

Fichier : `databases.go` ; voir `../modules/doc_bases-sql.md`. `{database}` est le nom de la base, unique sur le serveur. `POST /databases` crée la base et un utilisateur en lecture-écriture sur le serveur actif du moteur demandé (`engine` `mysql` par défaut, ou `postgresql`). Une base peut avoir plusieurs utilisateurs ; un utilisateur n'a qu'une base. Supprimer une base garde ses utilisateurs, sans droits et bloqués (`GET /sites/{site}/database-users`). Recréée sous le même nom pour le même site, elle les retrouve, et `userName` devient facultatif ; `POST /databases` et `POST /databases/{database}/users` acceptent aussi le nom d'un utilisateur sans base, qui garde son mot de passe si aucun n'est donné. Noms de bases et d'utilisateurs : 6 à 12 caractères. Mots de passe SQL : 12 caractères au moins, utilisateur différent de la base. Exports et imports : `file` est un chemin relatif au dossier du compte du site, sans `..`, lu ou écrit sous l'identité de ce compte ; l'import exige `?confirm={database}`. Les opérations qui touchent un serveur SQL demandent le secret applicatif (503 `SECRET_UNAVAILABLE`).

| Méthode et chemin | Portée | Rôle minimal | Entrée | Succès (`data`) | Codes propres |
|---|---|---|---|---|---|
| `GET /databases` | `databases:read` | client | `?site`, paginée | 200 `[Database]` | — |
| `POST /databases` | `databases:write` | client | corps `NewDatabase` | 201 `Database` | `SECRET_UNAVAILABLE`, `SITE_NOT_FOUND`, `VALIDATION_FAILED`, `NO_ACTIVE_DATABASE_SERVER` |
| `GET /databases/{database}` | `databases:read` | client | — | 200 `Database` | `DATABASE_NOT_FOUND` |
| `DELETE /databases/{database}` | `databases:write` | client | `?confirm={database}` | 204 | `SECRET_UNAVAILABLE`, `DATABASE_NOT_FOUND` |
| `POST /databases/{database}/exports` | `databases:write` | client | corps `DumpFile` | 202 `Job` | `SECRET_UNAVAILABLE`, `DATABASE_NOT_FOUND`, `VALIDATION_FAILED`, `JOB_ALREADY_RUNNING` |
| `POST /databases/{database}/imports` | `databases:write` | client | `?confirm={database}`, corps `DumpFile` | 202 `Job` | `SECRET_UNAVAILABLE`, `DATABASE_NOT_FOUND`, `VALIDATION_FAILED`, `JOB_ALREADY_RUNNING` |
| `GET /databases/{database}/users` | `databases:read` | client | paginée | 200 `[DatabaseUser]` | `DATABASE_NOT_FOUND` |
| `POST /databases/{database}/users` | `databases:write` | client | corps `NewDatabaseUser` | 201 `DatabaseUser` | `SECRET_UNAVAILABLE`, `DATABASE_NOT_FOUND`, `VALIDATION_FAILED` |
| `PUT /databases/{database}/users/{user}` | `databases:write` | client | corps `DatabaseUserUpdate` | 200 `DatabaseUser` | `SECRET_UNAVAILABLE`, `DATABASE_NOT_FOUND`, `DATABASE_USER_NOT_FOUND`, `VALIDATION_FAILED` |
| `DELETE /databases/{database}/users/{user}` | `databases:write` | client | `?confirm={user}` | 204 | `SECRET_UNAVAILABLE`, `DATABASE_NOT_FOUND`, `DATABASE_USER_NOT_FOUND` |
| `GET /sites/{site}/database-users` | `databases:read` | client | — | 200 `[FreeDatabaseUser]` | `SITE_NOT_FOUND` |
| `DELETE /sites/{site}/database-users/{user}` | `databases:write` | client | `?confirm={user}` | 204 | `SECRET_UNAVAILABLE`, `SITE_NOT_FOUND`, `DATABASE_USER_NOT_FOUND` |

- **Database** : `engine` (mariadb|mysql|postgresql), `name`, `server`, `site`, `users` (liste de chaînes).
- **DatabaseUser** : `permissions` (read-write|read-only), `userName`.
- **DatabaseUserUpdate** : `password`, `permissions` (read-write|read-only).
- **DumpFile** : `file`.
- **FreeDatabaseUser** : `engine` (mariadb|mysql|postgresql), `lastDatabase`, `permissions` (read-write|read-only), `userName`.
- **NewDatabase** : `engine`? (mysql|postgresql), `name`, `site`, `userName`?, `userPassword`?.
- **NewDatabaseUser** : `password`?, `permissions` (read-write|read-only), `userName`.

### Serveur (`/host`)

Fichiers : `host.go`, `hostextra.go`, `hostsettings.go`. `/host` désigne le serveur qui porte l'API, sans identifiant. Points notables :

- `GET /host/health` : `checks.database` et `checks.nginx` ; 503 et `status: degraded` si l'un manque (pour la surveillance) ;
- `GET /host/info` : version, système, état de la base et du schéma, fonctions actives, portées connues (`apiScopes`) ;
- services : liste fermée (nginx, MariaDB, ProFTPD, Redis, PHP-FPM installés, PostgreSQL s'il est installé) ; action `restart` pour tous, `reload` pour nginx et PHP-FPM (sinon 422 `ACTION_NOT_SUPPORTED`) ;
- journaux : `GET /host/logs/{unit}` lit `journalctl` par `w3panel-journal`, 1 à 1000 lignes, liste fermée de `GET /host/logs` ;
- `GET /host/events` (`events:read`) : `source` `panel` (défaut), `api` ou `all`, période `from`/`to` RFC 3339 (12 dernières heures par défaut), 1000 lignes au plus par source ;
- `PUT /host/domain` : publie le panneau sous un domaine (`letsencrypt` en tâche `host.domain`, `self-signed` ou `custom` immédiats) ; `domainName` vide le retire ; panneau sans HTTPS natif : 409 `HTTPS_REQUIRED` ;
- `GET /host/database-servers/{server}/credentials` (`databases:credentials`) : `{server}` est l'`id` du serveur ; chaque lecture écrit `API_DATABASE_CREDENTIALS_READ` ;
- `GET /host/php` est ouvert à tous les rôles, `GET /host/site-types` aux gestionnaires.

| Méthode et chemin | Portée | Rôle minimal | Entrée | Succès (`data`) | Codes propres |
|---|---|---|---|---|---|
| `GET /host/database-servers` | `host:read` | administrateur | paginée | 200 `[DatabaseServer]` | — |
| `GET /host/database-servers/{server}/credentials` | `databases:credentials` | administrateur | — | 200 `MasterCredentials` | `DATABASE_SERVER_NOT_FOUND` |
| `GET /host/domain` | `host:read` | administrateur | — | 200 `HostDomain` | `HTTPS_REQUIRED` |
| `PUT /host/domain` | `host:write` | administrateur | corps `HostDomainInput` | 200 `HostDomain`, 202 `Job` | `HTTPS_REQUIRED`, `VALIDATION_FAILED`, `JOB_ALREADY_RUNNING` |
| `GET /host/events` | `events:read` | administrateur | `?from`, `?to`, `?source`, `?user`, `?name`, paginée | 200 `[Event]` | `INVALID_PARAMETER` |
| `GET /host/health` | `host:read` | administrateur | — | 200 `Health`, 503 `Health` | — |
| `GET /host/info` | `host:read` | administrateur | — | 200 `HostInfo` | — |
| `GET /host/logs` | `host:read` | administrateur | paginée | 200 `[string]` | — |
| `GET /host/logs/{unit}` | `host:read` | administrateur | `?lines` | 200 `SystemLog` | `SERVICE_NOT_FOUND`, `INVALID_PARAMETER` |
| `GET /host/metrics` | `host:read` | administrateur | `?timeRange` | 200 `Metrics` | — |
| `GET /host/notifications` | `host:read` | administrateur | `?read`, `?severity`, paginée | 200 `[Notification]` | `INVALID_FILTER` |
| `PATCH /host/notifications/{notification}` | `host:write` | administrateur | corps `NotificationPatch` | 200 `Notification` | `NOTIFICATION_NOT_FOUND`, `VALIDATION_FAILED` |
| `GET /host/security` | `host:read` | administrateur | — | 200 `HostSecurity` | — |
| `PATCH /host/security` | `host:write` | administrateur | corps `HostSecurityPatch` | 200 `HostSecurity` | `VALIDATION_FAILED` |
| `GET /host/security/cloudflare-ips` | `host:read` | administrateur | — | 200 `CloudflareIPs` | — |
| `POST /host/security/cloudflare-ips/actions` | `host:write` | administrateur | corps `CloudflareIPsActionInput` | 200 `CloudflareIPs` | `UNKNOWN_ACTION` |
| `GET /host/services` | `host:read` | administrateur | paginée | 200 `[Service]` | — |
| `GET /host/services/{service}` | `host:read` | administrateur | — | 200 `Service` | `SERVICE_NOT_FOUND` |
| `POST /host/services/{service}/actions` | `host:write` | administrateur | corps `ServiceActionInput` | 200 `ServiceActionDone` | `SERVICE_NOT_FOUND`, `UNKNOWN_ACTION`, `ACTION_NOT_SUPPORTED` |
| `GET /host/site-types` | `sites:read` | gestionnaire | paginée | 200 `[SiteType]` | — |
| `GET /host/site-types/{type}` | `sites:read` | gestionnaire | — | 200 `SiteType` | `SITE_TYPE_NOT_FOUND` |

- **BasicAuthPatch** : `enabled` (booléen), `password`?, `userName`?.
- **CloudflareIPs** : `changed`? (booléen), `ipv4` (entier), `ipv6` (entier), `ranges` (liste de chaînes), `updatedAt`?.
- **CloudflareIPsActionInput** : `action` (refresh).
- **DatabaseServer** : `active` (booléen), `default` (booléen), `engine`, `host`, `id` (entier), `port` (entier), `userName`, `version`.
- **Event** : `createdAt`, `data`? (valeur JSON), `durationMs`? (entier), `id` (entier), `ip`?, `keyName`?, `method`?, `name`?, `path`?, `requestId`?, `source` (panel|api), `status`? (entier), `userAgent`?, `userName`?.
- **Health** : `checks` (objet), `status` (ok|degraded).
- **HostDomain** : `certificate`? (HostDomainCertificate|null), `domainName`.
- **HostDomainCertInput** : `certificate`?, `chain`?, `privateKey`?, `type`? (letsencrypt|self-signed|custom), `validation`? (http-01|dns-01-acmedns).
- **HostDomainCertificate** : `domains` (liste de chaînes), `expiresAt`?, `type` (self-signed|letsencrypt|custom), `validation`? (http-01|dns-01-acmedns).
- **HostDomainInput** : `certificate`? (HostDomainCertInput), `domainName`.
- **HostFeatures** : `adminer` (booléen), `http3` (booléen), `remoteBackup` (booléen), `versionCheck` (booléen).
- **HostInfo** : `apiScopes` (liste de chaînes), `cloudProvider`, `cores` (entier), `database` (ok|error), `features` (HostFeatures), `hostname`, `ipv4`, `w3panelVersion`, `memoryBytes` (entier), `osName`, `osVersion`, `schema` (ok|pending|error).
- **HostSecurity** : `apiAllowedIps` (liste de chaînes), `basicAuth` (booléen), `firewallRules` (entier), `users` (entier), `usersWithMfa` (entier).
- **HostSecurityPatch** : `basicAuth`? (BasicAuthPatch).
- **MasterCredentials** : `host`, `password`, `port` (entier), `userName`.
- **Metrics** : `cpu`? (entier), `disks` (objet), `load` (objet), `measuredAt`?, `memory`? (entier), `series` (MetricsSeries).
- **MetricsSeries** : `categories` (liste de chaînes), `cpu` ([entier]), `disk` (objet), `load` (objet), `memory` ([entier]).
- **Notification** : `createdAt`, `id` (entier), `message`, `read` (booléen), `severity` (info|warning|critical), `subject`, `url`?.
- **NotificationPatch** : `read`? (booléen|null).
- **PortRange** : `max` (entier), `min` (entier).
- **Service** : `actions` (liste de chaînes), `label`, `name`, `running` (booléen), `unit`.
- **ServiceActionDone** : `action`, `name`, `running` (booléen).
- **ServiceActionInput** : `action` (restart|reload).
- **SiteType** : `appListen`? (liste de chaînes), `appPort`? (PortRange), `fields` (objet), `phpVersions`? (liste de chaînes), `reverseProxyUrl`?, `type` (php|nodejs|python|static|reverse-proxy), `versions`? (liste de chaînes), `vhostTemplates`?.
- **SystemLog** : `lines` (liste de chaînes), `truncated` (booléen), `unit`.

### Instantanés et types de sauvegarde

Fichier : `hostsnapshots.go`. Un instantané est désigné par `<fournisseur>:<identifiant>` (`zfs:w3panel-…`, `hetzner:12345`). Fournisseurs : `zfs` (dataset de `/home`), `hetzner`, `vultr`, `do`, `aws`, `gce`. `POST /host/snapshots` : ZFS immédiat (201), hébergeur en tâche `snapshot.create` (202) ; `provider` facultatif quand un seul est configuré. `DELETE` exige `snapshots:write` et refuse (409 `SNAPSHOT_PROTECTED`) un instantané que W3Panel n'a pas créé ou que l'hébergeur protège. Aucun fournisseur : 409 `SNAPSHOTS_UNAVAILABLE` ; identifiants refusés par l'hébergeur : 409 `PROVIDER_CREDENTIAL_INVALID` ; autre erreur de l'hébergeur : 502 `PROVIDER_ERROR`.

| Méthode et chemin | Portée | Rôle minimal | Entrée | Succès (`data`) | Codes propres |
|---|---|---|---|---|---|
| `GET /host/backup-types` | `host:read` | administrateur | paginée | 200 `[BackupType]` | — |
| `GET /host/snapshot-schedule` | `host:read` | administrateur | — | 200 `[SnapshotSchedule]` | `SNAPSHOTS_UNAVAILABLE` |
| `PUT /host/snapshot-schedule` | `host:write` | administrateur | corps `SnapshotScheduleInput` | 200 `[SnapshotSchedule]` | `SNAPSHOTS_UNAVAILABLE`, `VALIDATION_FAILED` |
| `GET /host/snapshots` | `host:read` | administrateur | `?provider`, paginée | 200 `[Snapshot]` | `SNAPSHOTS_UNAVAILABLE`, `PROVIDER_CREDENTIAL_INVALID`, `PROVIDER_ERROR` |
| `POST /host/snapshots` | `host:write` | administrateur | corps `NewSnapshot` | 201 `Snapshot`, 202 `Job` | `SNAPSHOTS_UNAVAILABLE`, `VALIDATION_FAILED`, `PROVIDER_CREDENTIAL_INVALID`, `PROVIDER_ERROR`, `JOB_ALREADY_RUNNING` |
| `GET /host/snapshots/{snapshot}` | `host:read` | administrateur | — | 200 `Snapshot` | `SNAPSHOT_NOT_FOUND`, `PROVIDER_CREDENTIAL_INVALID`, `PROVIDER_ERROR` |
| `DELETE /host/snapshots/{snapshot}` | `snapshots:write` | administrateur | `?confirm={snapshot}` | 204 | `SNAPSHOT_NOT_FOUND`, `SNAPSHOT_PROTECTED`, `PROVIDER_CREDENTIAL_INVALID`, `PROVIDER_ERROR` |

- **BackupType** : `available` (booléen), `destination`?, `enabled` (booléen), `encrypted`? (booléen), `frequencyHours`? (entier), `keep`? (entier), `resource`?, `retentionDays`? (entier), `schedule`?, `type` (remote|databases|panel|zfs|cloud).
- **NewSnapshot** : `name`?, `provider`?.
- **Snapshot** : `automatic`? (booléen), `createdAt`, `deletable` (booléen), `id`, `name`, `provider` (zfs|hetzner|vultr|do|aws|gce), `size`?, `status`?.
- **SnapshotSchedule** : `automatic` (booléen), `frequencies` ([entier]), `frequencyHours` (entier), `provider`, `retentionDays` (entier), `retentions` ([entier]).
- **SnapshotScheduleInput** : `automatic`? (booléen|null), `frequencyHours`? (entier|null), `provider`?, `retentionDays`? (entier|null).

### Modèles de vhost

Fichier : `vhosts.go`. Lecture ouverte aux gestionnaires (`host:read`) ; écriture réservée aux administrateurs (`vhosts:write`). `POST` avec `name` et `content` ajoute un modèle (201) ; avec `{"source": "system"}` remplace les modèles système par ceux du paquet (200, `imported`), refusé en entier (409) si un modèle personnalisé porte le nom d'un modèle livré.

| Méthode et chemin | Portée | Rôle minimal | Entrée | Succès (`data`) | Codes propres |
|---|---|---|---|---|---|
| `GET /host/vhost-templates` | `host:read` | gestionnaire | paginée | 200 `[VhostTemplate]` | — |
| `POST /host/vhost-templates` | `vhosts:write` | administrateur | corps `NewVhostTemplate` | 200 `ImportResult`, 201 `VhostTemplateDetail` | `VHOST_TEMPLATE_EXISTS`, `VHOST_TEMPLATES_UNAVAILABLE`, `VALIDATION_FAILED` |
| `GET /host/vhost-templates/{name}` | `host:read` | gestionnaire | — | 200 `VhostTemplateDetail` | `VHOST_TEMPLATE_NOT_FOUND` |
| `DELETE /host/vhost-templates/{name}` | `vhosts:write` | administrateur | `?confirm={name}` | 204 | `VHOST_TEMPLATE_NOT_FOUND` |

- **ImportResult** : `imported` (entier).
- **NewVhostTemplate** : `content`?, `name`?, `source`? (system).
- **VhostTemplate** : `name`, `phpVersion`?, `rootDirectory`?, `type` (system|custom).
- **VhostTemplateDetail** : `name`, `phpVersion`?, `rootDirectory`?, `template`, `type` (system|custom), `varnishSettings`?.

### Modules externes (`/modules/{module}/…`, `/sites/{site}/{module}/…`)

Fichier : `internal/api/routes/extmodules.go`. Ces routes ne sont pas dans la table fixe : `Server.Dynamic` les relit dans les manifestes installés à chaque requête qu'aucune route fixe ne sert, et la spécification est refaite quand les modules changent. L'API contrôle la clé, la portée, le rôle, le site et le corps, puis confie l'appel au panneau par `/run/w3panel/extapi.sock` (`host.Relay`). Codes : 404 `MODULE_DISABLED`, 502 `MODULE_ERROR` (réponse invalide du module), 503 `MODULE_UNAVAILABLE` (panneau ou module arrêté). Détail : `../modules/doc_modules-externes.md` §11 ; exemple complet : [`../modules/doc_dolibarr.md`](../modules/doc_dolibarr.md) §5.

### Module Git (`/sites/{site}/git`)

Routes déclarées par `internal/modules/git/api.go` (`Module.APIRoutes`) et enregistrées par `routes.registerModules` : chaque route est confinée à `/sites/{site}/git` ou `/modules/git`, à une portée `git:…` et à des codes `GIT_…` enregistrés au démarrage (`api.RegisterErrorCode`) ; un écart est une panique au démarrage. Le gestionnaire commun (`Deps.moduleHandler`) répond 404 `MODULE_DISABLED` si le module est désactivé ou non permis pour ce site (`module.Enabled`, `module.SiteAllowed`). Les descriptions de la spécification sont en anglais pour ces routes. Fonctionnement du module : `../modules/doc_modules-optionnels.md` et `../modules/doc_modules-optionnels.md`.

Codes du module (toutes les routes les déclarent) : 422 `GIT_INVALID` (saisie refusée, passphrase fausse), `GIT_FAILED` (échec de git), `GIT_REFUSED` (refus de `w3panel-root`) ; 409 `GIT_HOST_KEY_UNKNOWN`, `GIT_BUSY`, `GIT_ALREADY_CONNECTED`, `GIT_KEY_IN_USE` ; 404 `GIT_NOT_CONNECTED`, `GIT_KEY_NOT_FOUND` ; 404 `MODULE_DISABLED`. La passphrase d'une clé SSH passe dans le corps de chaque requête qui joint le dépôt et n'est jamais gardée. `GET …/git/operations` accepte `?limit=` (50 par défaut, 200 au plus) et `GET …/git/rollback` `?commit=`, non déclarés dans la spécification.

Les routes en 202 rendent une tâche (`Job`, kinds `git.connect`, `git.branch`, `git.update`, `git.rollback`), dont le `result` est l'objet `Change` ou `APIConnected` que la spécification annonce, à tort, comme `data` de la réponse 202.

| Méthode et chemin | Portée | Rôle minimal | Entrée | Succès (`data`) | Codes propres |
|---|---|---|---|---|---|
| `GET /sites/{site}/git` | `git:read` | client | — | 200 `APIStatus` | codes du module |
| `DELETE /sites/{site}/git` | `git:write` | client | — | 200 `APIStatus` | codes du module |
| `PUT /sites/{site}/git/branch` | `git:write` | client | corps `APIBranch` | 202 `Job` | codes du module |
| `POST /sites/{site}/git/branches` | `git:read` | client | corps `APIPassphrase` | 200 `APIRemote` | codes du module |
| `POST /sites/{site}/git/check` | `git:read` | client | corps `APIConnect` | 200 `APICheck` | codes du module |
| `PUT /sites/{site}/git/commands` | `git:write` | gestionnaire | corps `APICommands` | 200 `APICommands` | codes du module |
| `POST /sites/{site}/git/connect` | `git:write` | client | corps `APIConnect` | 202 `Job` | codes du module |
| `GET /sites/{site}/git/keys` | `git:read` | client | — | 200 `[APIKey]` | codes du module |
| `POST /sites/{site}/git/keys` | `git:write` | client | corps `APIKeyCreate` | 201 `APIKey` | codes du module |
| `DELETE /sites/{site}/git/keys/{id}` | `git:write` | client | — | 200 `APIKey` | codes du module |
| `GET /sites/{site}/git/operations` | `git:read` | client | — | 200 `[APIOperation]` | codes du module |
| `GET /sites/{site}/git/rollback` | `git:read` | client | — | 200 `Change` | codes du module |
| `POST /sites/{site}/git/rollback` | `git:write` | client | corps `APIRollback` | 202 `Job` | codes du module |
| `POST /sites/{site}/git/test` | `git:write` | client | corps `APITest` | 200 `APIRemote` | codes du module |
| `POST /sites/{site}/git/update` | `git:write` | client | corps `APIPassphrase` | 202 `Job` | codes du module |

- **APIBranch** : `branch`, `passphrase`?.
- **APICheck** : `branches` (liste de chaînes), `defaultBranch`?, `operation`, `originMismatch`?, `working`? (Inspection|null).
- **APICommands** : `commands`.
- **APIConnect** : `branch`?, `confirmInit`? (booléen), `directory`, `hostKeyFingerprint`?, `keyId`? (entier), `passphrase`?, `private` (booléen), `provider`, `replaceOrigin`? (booléen), `url`.
- **APIConnected** : `operation`, `working`? (Inspection|null).
- **APIKey** : `createdAt`, `createdBy`, `fingerprint`, `id` (entier), `inUse` (booléen), `name`, `passphrase` (booléen), `publicKey`.
- **APIKeyCreate** : `name`, `passphrase`?.
- **APIOperation** : `branch`?, `commitAfter`?, `commitBefore`?, `date`, `durationMs` (entier), `kind`, `message`?, `provider`?, `result`, `url`?, `user`.
- **APIPassphrase** : `passphrase`?.
- **APIRemote** : `branches` (liste de chaînes), `defaultBranch`?.
- **APIRepository** : `branch`, `commands`, `directory`, `keyId`? (entier), `lastUpdateAt`?, `lastUpdateCommit`?, `path`, `private` (booléen), `provider`, `state`, `url`.
- **APIRollback** : `commit`?.
- **APIStatus** : `connected` (booléen), `repository`? (APIRepository), `stateError`?, `working`? (Inspection).
- **APITest** : `keyId`? (entier), `passphrase`?.
- **Change** : `added` (entier), `after`, `before`, `commands`? (Result), `commandsRunning`? (booléen), `commits`? ([Commit]), `current` (Commit), `files`? (liste de chaînes), `filesCount` (entier), `preview`? (booléen), `rebased`? (entier), `removed` (entier), `revert`? (booléen), `target` (Commit), `upToDate`? (booléen).
- **Commit** : `date`?, `hash`, `subject`?.
- **CommitFile** : `added` (entier), `binary`? (booléen), `deleted` (entier), `path`.
- **Inspection** : `ahead`? (entier), `author`?, `behind`? (entier), `body`?, `branch`?, `changes`? (liste de chaînes), `date`?, `deletions`? (entier), `dir`, `dirty` (booléen), `empty` (booléen), `exists` (booléen), `files`? ([CommitFile]), `filesCount`? (entier), `filesMore`? (booléen), `gitFile`? (booléen), `head`?, `insertions`? (entier), `origin`?, `repo` (booléen), `subject`?, `tracking`?.
- **Result** : `clipped`? (booléen), `code` (entier), `durationMs` (entier), `output`?, `timedOut`? (booléen).

### Proxys inverses (`/sites/{site}/reverse-proxy`)

Fichier : `siteproxy.go`. Le document d'un proxy inverse se lit et se remplace en entier, par le service des onglets du panneau (`siteproxy.Service`). Un site jamais réglé rend le document que donne son adresse, sans rien écrire ; le premier `PUT` le fait passer au vhost généré. Les messages de refus sont en anglais. Le document, ses champs et des exemples : `../modules/doc_advanced-proxy.md` (sections 10 et 10.1).

Codes : 422 `REVERSE_PROXY_INVALID` (document ou adresse refusés ; le message désigne la valeur en cause), `INVALID_VHOST` (refus de `nginx -t`, avec son message), `NOT_A_REVERSE_PROXY` (site d'un autre type) ; 409 `REVERSE_PROXY_MANUAL_VHOST` (vhost manuel : pas de document), `REVERSE_PROXY_CACHE_DISABLED`. Les trois routes sont synchrones.

| Méthode et chemin | Portée | Rôle minimal | Entrée | Succès (`data`) | Codes propres |
|---|---|---|---|---|---|
| `GET /sites/{site}/reverse-proxy` | `reverse-proxy:read` | client | — | 200 `Config` | `SITE_NOT_FOUND`, `NOT_A_REVERSE_PROXY`, `REVERSE_PROXY_MANUAL_VHOST` |
| `PUT /sites/{site}/reverse-proxy` | `reverse-proxy:write` | gestionnaire | corps `Config` | 200 `Config` | `SITE_NOT_FOUND`, `NOT_A_REVERSE_PROXY`, `REVERSE_PROXY_INVALID`, `INVALID_VHOST`, `REVERSE_PROXY_MANUAL_VHOST` |
| `POST /sites/{site}/reverse-proxy/cache/purge` | `reverse-proxy:write` | gestionnaire | corps `ReverseProxyPurge`, facultatif | 200 `ReverseProxyPurged` | `SITE_NOT_FOUND`, `NOT_A_REVERSE_PROXY`, `REVERSE_PROXY_INVALID`, `REVERSE_PROXY_CACHE_DISABLED` |

- **Config** : `version` (entier), `groups` ([Group]), `rules` ([Rule]), `cache`? (Cache).
- **Group** : `id`, `name`, `scheme`, `method`, `backends` ([Backend]).
- **Backend** : `host`, `port` (entier), `weight` (entier), `role`, `max_conns`? (entier).
- **Rule** : `domain`, `path`, `group`, `preset`, `rewrite` (Rewrite), `host`?, `headers`? ([Header]).
- **Rewrite** : `mode`, `to`?.
- **Header** : `action`, `name`, `value`?.
- **Cache** : `enabled` (booléen), `rules` ([CacheRule]), `exclude` (liste de chaînes), `cookies` (liste de chaînes), `stale` (booléen), `size_mib`? (entier).
- **CacheRule** : `path`, `duration` (entier), `force`? (booléen).
- **ReverseProxyPurge** : `address`?.
- **ReverseProxyPurged** : `all` (booléen), `hosts`? (liste de chaînes), `path`?.

## Exemples avec curl

Variables utilisées (le relais du panneau sur 8443 ; le port 8444 répond de la même façon) :

```sh
API=https://panel.example.com:8443/api/v1
TOKEN='lpk_3f9a0c1b2d4e_…'        # jeton affiché une seule fois à la création
AUTH="Authorization: Bearer $TOKEN"
# certificat auto-signé du panneau : ajouter --cacert /chemin/du/certificat.crt
```

Utilisateur et clé de la requête (aucune portée requise) :

```sh
curl -sS -H "$AUTH" "$API/users/me"
```

```json
{"data":{"user":{"id":3,"userName":"alice","role":"site-manager","allSites":true,"sites":[]},"key":{"id":"3f9a0c1b2d4e","name":"deploy","scopes":["jobs:read","sites:read","sites:write"],"allowedIps":["203.0.113.10"],"createdAt":"2026-12-01T10:00:00Z","lastUsedAt":"2026-12-08T09:29:12Z","expiresAt":"2027-12-01T10:00:00Z"}},"meta":{}}
```

Créer un site PHP (tâche), avec une clé d'idempotence, puis suivre la tâche :

```sh
curl -sS -X POST "$API/sites" -H "$AUTH" -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: create-www.example.com-1' \
  -d '{"type":"php","domainName":"www.example.com","siteUser":"exshop","phpVersion":"8.3","vhostTemplate":"Generic","sshKeys":["ssh-ed25519 AAAAC3Nza… admin@poste"]}'
```

```json
{"data":{"id":"4be1c0d29a7f3e15","kind":"site.create","target":"www.example.com","status":"pending","keyName":"deploy","createdAt":"2026-12-08T09:30:00Z"},"meta":{"message":"tâche lancée : suivre GET /api/v1/jobs/4be1c0d29a7f3e15"}}
```

```sh
curl -sS -H "$AUTH" "$API/jobs/4be1c0d29a7f3e15"
curl -sS -H "$AUTH" "$API/jobs/4be1c0d29a7f3e15/logs?perPage=100"
```

Lister, filtrer, trier, paginer :

```sh
curl -sS -H "$AUTH" "$API/sites?type=php,nodejs&sort=-createdAt&page=2&perPage=50"
```

Purger le cache de pages d'un site (immédiat, 200) et remettre ses permissions (tâche, confirmation) :

```sh
curl -sS -X POST "$API/sites/www.example.com/actions" -H "$AUTH" -H 'Content-Type: application/json' \
  -d '{"action":"purge-cache","purge":"all"}'
curl -sS -X POST "$API/sites/www.example.com/actions?confirm=www.example.com" -H "$AUTH" \
  -H 'Content-Type: application/json' -d '{"action":"reset-permissions","path":"htdocs/www.example.com"}'
```

Créer une base et son utilisateur, exporter un dump :

```sh
curl -sS -X POST "$API/databases" -H "$AUTH" -H 'Content-Type: application/json' \
  -d '{"site":"www.example.com","name":"exshopdb","userName":"exshopus","userPassword":"un-mot-de-passe-long"}'
curl -sS -X POST "$API/databases/exshopdb/exports" -H "$AUTH" -H 'Content-Type: application/json' \
  -d '{"file":"backups/exshopdb.sql.gz"}'
```

Supprimer un site (confirmation obligatoire, domaine principal) :

```sh
curl -sS -X DELETE "$API/sites/www.example.com?confirm=www.example.com" -H "$AUTH"
```

Télécharger puis restaurer une sauvegarde (portées `backups:download` et `backups:restore`) ; pour une grosse archive, appeler le port 8444 plutôt que le relais :

```sh
curl -sS -o site.tar.age -H "$AUTH" "https://panel.example.com:8444/api/v1/sites/www.example.com/backups/2026-12-07T02.00/archive"
curl -sS -X POST "$API/sites/www.example.com/restores?confirm=www.example.com" -H "$AUTH" \
  -H 'Content-Type: application/json' -d '{"backup":"2026-12-07T02.00"}'
```

Mettre à jour un site relié à un dépôt Git, par exemple à la fin d'une intégration continue. Le corps `{}` est obligatoire :

```sh
curl -sS -X POST "$API/sites/www.example.com/git/update" -H "$AUTH" \
  -H 'Content-Type: application/json' -d '{}'
```

```json
{"data":{"id":"4c97ed80dea96946","kind":"git.update","target":"www.example.com","status":"pending","keyName":"deploy-ci","createdAt":"2026-12-26T20:35:26Z"},"meta":{"message":"tâche lancée : suivre GET /api/v1/jobs/4c97ed80dea96946"}}
```

- Clé conseillée : un compte client qui n'a que ce site, et la seule portée `git:write`. Ajouter `jobs:read` pour suivre la tâche. Une réponse 202 dit que la tâche est lancée, pas qu'elle a réussi.
- Une clé exige des adresses autorisées : l'appel convient à un serveur d'adresse fixe, mal aux exécuteurs hébergés de GitHub, dont les adresses changent.
- Le module Git doit être activé et permis pour le site. Une clé SSH protégée par une passphrase ne convient pas à un appel automatique : il faudrait écrire la passphrase dans le corps.

Surveillance (code 200 ou 503) :

```sh
curl -sS -o /dev/null -w '%{http_code}\n' -H "$AUTH" "$API/host/health"
```

Spécification hors service :

```sh
w3panel-api openapi > openapi.json
```

## Ajouter ou modifier une route

1. Déclarer un `api.Route` dans le `register…` du fichier de la ressource (`internal/api/routes/*.go`) : `Method`, `Path` (relatif à `/api/v1`, paramètres `{nom}`), `Tag`, `Summary`, `Description`, `Scope` (portée existante de `apikey` ; vide seulement pour `/users/me`), `Access` (vide = administrateurs), `Request` et `Response` (valeurs d'exemple de types Go : la spécification en est déduite par réflexion, balises `json`, `doc`, `enum`), `Status`, `Alt` (autres succès, par exemple 202), `Query`, `Confirm`, `Errors`, `Paginated`, `Raw`/`RawType`, `Handle`.
2. Dans `Handle`, charger le site par `Deps.loadSite` (contrôle de visibilité), rendre les erreurs métier en `*api.Error` (codes présents dans `errorStatus`), lancer une opération longue par `Deps.submitLocked` avec ses verrous, écrire un événement par `Deps.audit` si l'événement générique `API_WRITE` ne suffit pas.
3. Une nouvelle route ouverte aux gestionnaires ou aux clients s'ajoute à `TestRouteAccessLevels` ; une liste paginée à `TestPaginatedLists`. Tests qui couvrent toutes les routes : `TestRoutesCoverage`, `TestEveryRouteChecksItsScope`, `TestEveryRouteRefusesOtherSite`, `TestDeclaredErrorCodesKnown` ; forme des tâches : `TestJobContract` ; cadre : `internal/api/api_test.go`.
4. Une route de module se déclare dans le module (`module.APIRoute`, préfixes et portées du module) ; voir `../modules/doc_modules-optionnels.md`.

La page des clés du panneau et Swagger UI lisent la même table de routes (`loadAPIRoutes`, `loadAPISpec`) : rien à recopier ailleurs.

## Limites connues

Voir [doc_limites-et-constats.md](../developpement/doc_limites-et-constats.md) :

- L137 : pas de `POST /jobs` générique ; chaque opération lance sa tâche ;
- L139 : un client ne désigne jamais un fichier du serveur ; certificats en PEM dans le JSON, dumps dans le dossier du compte du site ;
- L160 : `vhosts:write` donne des directives nginx presque libres ;
- L171 : le pare-feu UFW, une fois actif, bloque le port 8444 tant qu'une règle ne l'ouvre pas ;
- L202 : un site supprimé ne se restaure pas ;
- L220 : Redis propre à un site, non exposé par l'API.

D'autres réglages restent hors de l'API (limites de ressources, quotas, accès SSH/FTP par site, réglages du cache de pages, applications du serveur, pare-feu UFW, ACME-DNS) : liste dans `doc_api-rest.md`.
