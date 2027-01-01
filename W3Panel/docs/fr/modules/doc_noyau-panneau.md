# Noyau du panneau web

[English](../../en/modules/panel-core.md) · **Français**

Ce document décrit les paquets qui font tourner le panneau web de W3Panel (`w3panel serve`) : assemblage et démarrage, serveur HTTP, rendu des pages, traductions, sessions, authentification, comptes, et l'organisation du gros paquet `internal/panel`. Les cas d'usage métier (sites, certificats, bases…) sont décrits dans les autres documents de `modules/` ; l'exécution des commandes système dans [doc_systeme-root.md](doc_systeme-root.md).

Sommaire :

1. [Vue d'ensemble](#1-vue-densemble)
2. [internal/app : assemblage](#2-internalapp--assemblage)
3. [internal/services : cas d'usage partagés](#3-internalservices--cas-dusage-partagés)
4. [internal/config : configuration](#4-internalconfig--configuration)
5. [internal/httpserver et internal/lifecycle : service et arrêt](#5-internalhttpserver-et-internallifecycle--service-et-arrêt)
6. [internal/web : routeur et intercepteurs communs](#6-internalweb--routeur-et-intercepteurs-communs)
7. [internal/frontend : front intégré](#7-internalfrontend--front-intégré)
8. [internal/view : rendu des gabarits](#8-internalview--rendu-des-gabarits)
9. [internal/i18n : traductions](#9-internali18n--traductions)
10. [internal/routes : table des routes nommées](#10-internalroutes--table-des-routes-nommées)
11. [internal/form et internal/validate : formulaires](#11-internalform-et-internalvalidate--formulaires)
12. [internal/session : sessions et jetons CSRF](#12-internalsession--sessions-et-jetons-csrf)
13. [internal/auth : mots de passe, TOTP, limiteur](#13-internalauth--mots-de-passe-totp-limiteur)
14. [internal/account : comptes, rôles, journal d'audit](#14-internalaccount--comptes-rôles-journal-daudit)
15. [internal/panel : les pages](#15-internalpanel--les-pages)
16. [Petits paquets : uiskin, qrcode, secret](#16-petits-paquets--uiskin-qrcode-secret)
17. [Écarts relevés](#17-écarts-relevés)

## 1. Vue d'ensemble

Le binaire `w3panel` (`cmd/w3panel/main.go`) lance `app.Serve` pour la commande `serve`, avec un contexte annulé par `SIGINT` ou `SIGTERM` (`signal.NotifyContext`). Le panneau sert lui-même HTTPS (port `:8443` par défaut), sans nginx devant.

Une requête traverse, de l'extérieur vers l'intérieur :

```text
web.recoverPanics → web.clientIP → web.accessLog → web.securityHeaders
  → panel.Handler (aiguillage) ─┬─ /api/v1/…            → panel.APIRelay (vers w3panel-api)
                                ├─ point d'entrée module → module (ex. /mcp), garde d'activation
                                ├─ /api/docs/…          → documentation de l'API
                                └─ reste : BasicAuthGuard (si configurée) → limitBody (4 Mio)
                                     → localeMiddleware → session.Middleware → panel.firewall
                                     → http.ServeMux (routes de web.New et de panel.Register)
```

L'arrêt est géré par `httpserver.Serve` et `lifecycle.Tasks` (§ 5).

## 2. internal/app : assemblage

`internal/app` assemble les composants pour chaque commande du binaire ; il ne contient pas de règle métier.

| Fonction | Fichier | Commande ou usage |
|---|---|---|
| `Serve(ctx, cfg, version, logw)` | `app.go` | `w3panel serve` |
| `DBCheck`, `DBMigrate`, `DBBackup`, `DBSnapshot` | `app.go` | `w3panel db check`, `db migrate [--create]`, `db backup`, `db snapshot` |
| `DBRegisterServer`, `DBPurgeEvents` | `dbserver.go` | `w3panel db register-server`, `db purge-events` |
| `DBEncryptSecrets` | `encryptsecrets.go` | `w3panel db encrypt-secrets` |
| `MetricsSiteDisk` | `sitemetrics.go` | `w3panel metrics site-disk` (cron quotidien) |
| `ServeAPI`, `NewAPIServer`, `OpenAPIStore` | `api.go` | `w3panel-api serve` ; base propre à l'API |
| `RunCtl` | `ctl.go` | `wpanelctl` (voir [doc_cli.md](../api/doc_cli.md)) |
| `NewRunner(cfg, log)` | `app.go` | `system.Exec` commun (sudo, listes fermées, simulation) |
| `NewLogger(cfg.Log, w)` | `app.go` | journal `slog` (texte ou JSON) sur la sortie d'erreur, repris par journald |

### 2.1 Démarrage du panneau (`app.serve`)

Toute erreur arrête le démarrage avant la première connexion acceptée. Dans l'ordre :

1. Journal `slog` posé par défaut (`slog.SetDefault`).
2. Secret applicatif lu par `cfg.LoadSecret()` (refusé s'il est lisible par tous ou vide), puis `secret.New`.
3. Base du panneau ouverte (`store.Open`) ; refus si des migrations sont en attente (« w3panel db migrate ») ou si `store.Check` relève un écart de schéma (chaque écart journalisé en Error).
4. Base de l'API ouverte par `OpenAPIStore` : seule dépendance facultative ; en cas d'échec, Warn « base de l'API indisponible » et la page des clés d'API est désactivée.
5. `httpserver.Settings` à partir de `[server]`, avec un `lifecycle.Tasks` et `UndoTimeout` de 30 s (`panelUndoTimeout`).
6. TLS : `tlsconf.NewManager` (certificat principal), certificat du domaine personnalisé ajouté si présent (échec : Warn, non fatal), rechargement surveillé (`mgr.Watch`). En HTTP clair : Warn.
7. Gabarits : `view.New(version)`, puis `engine.CheckAll()` compile tous les gabarits (un gabarit invalide empêche le démarrage).
8. `services.Build` (§ 3) ; Login Protection chargée (`loginprotection.Load`) dans un `auth.Limiter` ; magasin de sessions (`session.NewStore`, `SetSecret`).
9. Construction de `panel.Panel` (§ 15.1) puis `useServices` (services partagés).
10. Tâches de fond du processus : envoi des alertes (`alerts.Service.Run`), suivi des mises à jour d'applications (`WatchAppOperations`), sonde de disponibilité des sites (`uptime.Checker.Run`, chaque minute).
11. Relais d'Adminer (`adminer.Gateway`, FastCGI sur `app.adminer_socket`) si configuré.
12. `web.New` (§ 6), `httpserver.Listen` puis `httpserver.Serve`.

Événement : une copie de base en échec (`DBBackup`) ajoute une notification critique (`notify.Add`, sujet `PanelDBBackupFailedSubject`) ; une réussite est notée par `taskstate.Succeeded`. `DBMigrate` applique aussi les migrations des modules activés (`module.Manager.MigrateEnabled`) et retire le jeton d'installation dès qu'un compte existe.

## 3. internal/services : cas d'usage partagés

`services.Build(cfg, db, run, secretValue, log)` construit une seule fois les cas d'usage communs au panneau, à l'API et à `wpanelctl`, pour que les trois chemins produisent les mêmes effets. La structure `Services` expose : `Databases` (nil sans secret), `Ops` (`siteops.Ops`), `Sites` (`sitecreate.Creator`, verrou à côté de la base), `Certs`, `ACMEDNS`, `CustomDomain` (seulement en HTTPS avec un certificat de domaine personnalisé), `Backup`, `RemoteBackup`, `Cloudflare`, `Firewall`, `Host`, `Dumps`, `PageCache`, `SiteUsers`, `CronJobs`, `SiteSecurity`, `WAF`, `Cloud`, `CloudSpecs`, `AliasCerts`.

Liens posés par `Build` :

- `Ops.OnDelete` reçoit `ACMEDNS.SiteDeleted` et `PageCache.SiteDeleted` (nettoyage à la suppression d'un site) ;
- `Cloudflare.AfterUpdate = Firewall.SyncCloudflare` (pare-feu remis sur les nouvelles plages) ;
- `AliasCerts` lance `Certs.AliasesChanged` en arrière-plan (15 min au plus) ; échec journalisé en Warn.

`services.RemoteBackup` construit la sauvegarde distante (verrou `remote-backup.lock` à côté de la base) ; `services.ListenPort` lit le port d'une adresse d'écoute.

## 4. internal/config : configuration

`config.Load(path, env)` applique, dans l'ordre : valeurs par défaut (`config.Default`), fichier TOML (`--config`, sinon `W3PANEL_CONFIG`, sinon `/etc/w3panel/config.toml`, qui peut manquer s'il n'est pas désigné), puis variables `W3PANEL_*`. Le fichier est strict : une clé inconnue est une erreur. `Config.Validate` contrôle la cohérence (adresses d'écoute, `plain_http` limité à `""`, `dev` sur la boucle locale, ou `proxy` avec `trusted_proxies`, chemins obligatoires, niveaux de journal). Sections : `[server]` (et `[server.tls]`), `[database]`, `[log]`, `[app]`, `[system]`, `[api]`.

Méthodes utiles : `Server.TLSEnabled()`, `Server.TrustedProxyPrefixes()`, `Server.ReadHeaderTimeout()` et suivantes, `Database.BusyTimeout()`, `Config.LoadSecret()`, `App.TemplatesDir()`, `Log.Logger(w)`.

Chaque paramètre est décrit dans [doc_configuration.md](../configuration/doc_configuration.md).

## 5. internal/httpserver et internal/lifecycle : service et arrêt

`httpserver.Listen(ctx, addr)` ouvre le port avant tout (port occupé signalé au démarrage). `httpserver.Serve(ctx, ln, handler, settings, log)` crée un `http.Server` avec `ReadHeaderTimeout`, `ReadTimeout` et `WriteTimeout` égaux à `RequestTimeout` (lecture lente d'un corps bornée), `IdleTimeout`, `MaxHeaderBytes`, et sert en TLS si `Settings.TLS` n'est pas nil (HTTP/2 activé). Journaux : Info « panneau à l'écoute » (adresse, protocole), Info « arrêt demandé ».

`lifecycle.Tasks` suit le travail qui doit finir ou se défaire avant la sortie : `Track()` compte une requête, `Go(f)` lance une tâche de fond, `Context()` est le contexte de base des requêtes. Ce contexte n'est **pas** annulé au signal. À l'arrêt (`drain` dans `httpserver`) :

1. plus de nouvelles connexions ;
2. requêtes et tâches ont `server.shutdown_timeout_secs` (20 s par défaut) pour finir ;
3. le contexte commun est annulé : la commande système en cours reçoit `SIGTERM`, la pile d'annulation de l'opération défait ce qui a été fait ;
4. le processus attend encore ces retours arrière `UndoTimeout` (30 s) au plus (`Tasks.Drain`), puis ferme les connexions restantes.

`TimeoutStopSec=70` de `w3panel.service` couvre ces délais. Sans `Tasks` (API), les requêtes ne sont jamais annulées et le processus rend la main à la fin du délai.

## 6. internal/web : routeur et intercepteurs communs

`web.New(web.Options)` construit le gestionnaire HTTP complet sur un `http.ServeMux` de la bibliothèque standard (motifs avec méthode : une méthode non déclarée sur un chemin connu répond 405).

| Élément | Comportement |
|---|---|
| `GET /healthz` | état de chaque `web.Probe` (le panneau passe `store.Probe`) en 3 s : `{"status":"ok","checks":{"database":"ok"}}` ou 503 `"error"` ; ni version ni détail d'erreur (journalisé en Warn) |
| `GET /assets/…` | fichiers du front intégré (`frontend.Assets`) ; chemins non canoniques et fichiers cachés refusés ; cache d'un an et `immutable` pour `build/` (noms à empreinte), sinon 30 jours ; 404 pour tout si le front n'est pas compilé |
| `GET /robots.txt` | `Disallow: /` |
| `securityHeaders` | `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: same-origin`, `Strict-Transport-Security` en HTTPS |
| `accessLog` | une ligne Info « requête » par requête (`méthode`, `chemin` sans la chaîne de requête, `statut`, `octets`, `durée_ms`) ; le journal de la requête porte l'`ip` |
| `clientIP` | `ResolveClientIP` : `X-Forwarded-For` lu seulement depuis `server.trusted_proxies`, première adresse non fiable en partant de la droite ; puis `CloudflareClientIP` : `CF-Connecting-IP` cru seulement si la connexion vient d'une plage de Cloudflare |
| `recoverPanics` | une panique devient une 500 sans détail ; Error « panique dans un gestionnaire HTTP » avec la pile |

Accès depuis un gestionnaire : `web.ClientIP(ctx)`, `web.LoggerFrom(ctx)` (journal de la requête, à utiliser pour tout message lié à une requête).

## 7. internal/frontend : front intégré

Le front est construit par Vite depuis `web/` (`npm run build`, ou `make front`) dans `internal/frontend/dist`, puis intégré au binaire par `embed` : `frontend.Templates()` (gabarits, racine `Admin/`, `Frontend/`, `Layout/`, `UI/`…) et `frontend.Assets()` (ressources servies sous `/assets/`). Sans build, les dossiers ne contiennent que `.keep` et les deux fonctions rendent `frontend.ErrNotBuilt` : le panneau refuse alors de démarrer (`view.New`). `dist/build.json` (`frontend.Stamp`, lu par `ReadStamp`) porte l'empreinte des sources (`SourceDigest`, SHA-256 des fichiers de `web/` hors `node_modules`), le nombre de gabarits et les points d'entrée ; les tests s'en servent pour détecter un front non reconstruit.

## 8. internal/view : rendu des gabarits

Les gabarits (syntaxe Twig) sont rendus par gonja v2. `view.New(version)` prépare un `view.Engine` : catalogue de traductions, auto-échappement HTML, filtres `date`, `json_encode`, `json_attr`, `trans`, test `empty`. Les gabarits compilés sont gardés en cache (`Engine.template`). `Engine.CheckAll()` les compile tous au démarrage. `Engine.IsModern(name)` dit si un gabarit étend `Layout/base.html.twig` (la page reçoit alors la CSP stricte, § 15.5).

`Engine.Render(w, name, req, data)` rend un gabarit avec les variables globales de la requête (`view.Request`) et les données de la page. `view.Request` porte : `Locale`, `CSRFToken`, `Role`, `User`, `Cookies`, `Flashes`, `DarkMode`, `Skin`, `Instance`, `AdminArea`, `Controller` (sous-rendus), `WAFAllowed`, `WAFGlobalAllowed`, `ModuleTabs`, `SiteActions`.

Fonctions et variables disponibles dans les gabarits (`Engine.globals`) :

| Nom | Rôle |
|---|---|
| `t(message, params)` | traduction du domaine `messages` ; texte traduit non échappé, paramètres échappés |
| `path(route, params)` | URL d'une route nommée (`routes.Path`) |
| `asset(p)` | `p?v=<version>` |
| `csrf_token(id)` | jeton CSRF de la session pour l'identifiant `id` |
| `is_granted(rôle)` | comparaison exacte du rôle (pas de hiérarchie) |
| `constant(nom)` | valeur de `view.Constants` (types de certificat, rôles, sévérités…) ; nom inconnu : erreur de rendu |
| `qr_code_data_uri(texte)` | QR code SVG en URI `data:` (`internal/qrcode`) |
| `form_start`, `form_end`, `form_widget`, `form_errors`, `form_label` | rendu des formulaires `internal/form` ; `form_end` pose le jeton CSRF |
| `render_controller(nom)` | sous-rendu (pied de page, annonce, notifications non lues) fourni par `panel.subRequest` |
| `zfsAvailable`, `wafAllowed`, `wafGlobalAllowed`, `moduleSiteTabs`, `siteActions`, `isMGT`, `iif`, `formatEventData` | aides d'affichage |
| `app`, `app_version`, `instance`, `isDarkMode`, `uiSkin` | utilisateur, locale, cookies, messages flash ; version ; informations du serveur ; thème |

Règles pour les données passées aux gabarits (commentaire de `view.go`) : pas de valeur nil imbriquée (gonja échoue sur l'attribut d'une valeur absente) et types exacts pour les valeurs comparées aux constantes.

## 9. internal/i18n : traductions

Les traductions sont des fichiers XLIFF 1.2 intégrés (`internal/i18n/translations/<domaine>.<locale>.xlf`) : domaines `messages` (33 langues), `validators` (33) et `security` (messages de connexion). La clé est le texte source anglais.

- `i18n.Locales` : liste blanche et ordre du sélecteur de langue (33 locales) ; `i18n.Known(code)`, `i18n.RTL(code)` (`ar`, `fa`, `he`) ; `i18n.DefaultLocale = "en"`.
- `i18n.Default()` charge le catalogue une fois ; `Catalog.Trans(id, domaine, locale, params)` cherche dans la locale, ses parents (`pt_BR` puis `pt`), puis `en`, choisit la forme plurielle si `%count%` est donné, puis remplace les paramètres (clés exactes, les plus longues d'abord). Un texte absent est rendu tel quel.
- `Catalog.TransValidation(msg, locale)` : `messages`, puis `validators`, puis messages de longueur de `internal/validate` reconnus par leur forme.

L'ajout de libellés suit la règle du projet : une phrase nouvelle doit figurer dans les XLIFF (tests `phrases_test.go` et `extract_test.go`).

## 10. internal/routes : table des routes nommées

`routes.table` (`internal/routes/table.go`, tenue à la main) associe un nom (`wpanel_site`, `wpanel_site_settings`…) à un motif (`/site/{domainName}/settings`). Elle sert à `path()` dans les gabarits : `routes.Path(nom, params)` remplit les paramètres du chemin (valeur vide ou contenant `/` refusée) et met les autres en chaîne de requête, triés. `routes.All()` et `routes.Get(nom)` servent aux tests. La table ne pilote **pas** l'enregistrement des gestionnaires : le panneau déclare ses routes lui-même (§ 15.2), et les pages récentes n'y figurent pas toutes. `TestEveryRouteIsServed` (`internal/panel/coverage_test.go`) vérifie que chaque route de la table est servie.

## 11. internal/form et internal/validate : formulaires

`internal/form` produit le HTML des formulaires et lit les valeurs postées :

- `form.New(nom, action)` crée un `*form.Form` ; `Add(&form.Field{…})` ajoute un champ (`Text`, `Password`, `Email`, `Integer`, `Number`, `URL`, `Textarea`, `Checkbox`, `Choice`, `Hidden`, `Submit`, `Button`) ;
- noms des champs `<formulaire>[<champ>]`, identifiants `<formulaire>_<champ>` (le JavaScript des pages en dépend) ;
- `Submitted(r)` : la requête porte ce formulaire ; `Bind(r, valid)` lit les valeurs (texte nettoyé des espaces Unicode et caractères de contrôle en tête et en fin ; mots de passe intacts) et vérifie le jeton CSRF `<formulaire>[_token]` si `CSRFID` est posé (sinon erreur globale « The CSRF token is invalid… ») ;
- `Valid()`, `ErrorMessages(tr)`, rendu par `Start`, `End`, `Widget`, `LabelHTML`, `ErrorsHTML`.

`internal/validate` donne les contraintes : `validate.Check(validate.Of(s), règles…)` avec `NotBlank`, `NotNull`, `MinLength(n)`, `MaxLength(n)`, `MaxBytes(n)`, `Matches(re)`, `Email`. Les messages sont les textes anglais (`MsgNotBlank`…), traduits au rendu par `TransValidation`.

## 12. internal/session : sessions et jetons CSRF

| Élément | Valeur |
|---|---|
| Cookie | `__Host-w3panel_session` en HTTPS (`HostCookieName` : `Secure`, sans `Domain`, chemin `/`), `w3panel_session` en HTTP de développement ; `HttpOnly`, `SameSite=Lax` |
| Identifiant | 256 bits aléatoires, stocké seulement haché (SHA-256) dans la table `w3panel_session` (`id_hash`, `data` JSON, `created_at`, `last_seen_at`) |
| Expiration | inactivité 24 h (`DefaultIdle`), absolue 7 jours (`DefaultAbsolute`) ; `last_seen_at` mis à jour au plus une fois par minute |
| Session anonyme | rien en base : contenu scellé dans le cookie (AES-256-GCM, clé dérivée du secret applicatif par `Store.SetSecret`, préfixe `a.`, 3 800 octets au plus) ; passe en base sous un nouvel identifiant dès qu'un utilisateur s'y rattache |
| Contenu (`session.Data`) | `UserID`, `MFAPending`, `CSRFKey`, `Locale`, `Flashes`, `Values` (adresse de retour, erreur de connexion…) |

`session.Middleware(store, secure, log)` charge la session du cookie (ou en crée une) et l'enregistre juste avant l'envoi des en-têtes (`commitWriter`) ; un ancien cookie sans préfixe `__Host-` est effacé en HTTPS, jamais lu. Dans un gestionnaire : `session.From(ctx)`, `session.Rotate(ctx)` (nouvel identifiant à la connexion et à la validation MFA), `session.Destroy(ctx)`. `Store.DestroyOthers`, `DestroyAll` (changement de mot de passe, suppression d'un compte) et `CleanUp` (purge, lancée par la CLI avec 48 h) complètent.

Jetons CSRF : `Session.CSRFToken(id)` = HMAC-SHA256 de l'identifiant de formulaire sous la clé CSRF de la session ; `Session.ValidCSRF(id, jeton)` compare en temps constant. Il n'y a pas d'intercepteur CSRF global : chaque gestionnaire POST vérifie le jeton, par `form.Form.Bind` (champ `<formulaire>[_token]`) ou directement (`s.ValidCSRF(…, r.PostFormValue("_token"))` ; `_csrf_token` avec l'identifiant `authenticate` pour la connexion).

Messages flash : `Session.AddFlash(type, message)` (`success`, `danger`, `warning`, `info`), lus une fois par `TakeFlashes` lors du rendu suivant.

## 13. internal/auth : mots de passe, TOTP, limiteur

- **Mots de passe** (`password.go`) : `HashPassword` produit un Argon2id au format PHC (m = 64 Mio, t = 4, p = 1, sel de 16 octets) ; `VerifyPassword(hash, plain)` accepte Argon2id et bcrypt (`$2…`, mot de passe de plus de 72 octets ou contenant NUL remplacé par `base64(sha512(…))`) et rend `needsRehash` quand le hachage n'est pas un Argon2id aux paramètres courants (réécrit à la connexion réussie). Mot de passe vide ou de plus de 4 096 octets refusé ; format inconnu : `ErrUnsupportedHash`. Les calculs simultanés sont limités (`hashSlots`, au moins 2, sinon le nombre de processeurs).
- **TOTP** (`totp.go`) : HMAC-SHA1, pas de 30 s, 6 chiffres, secret base32 de 16 caractères (`NewTOTPSecret`), tolérance de ±2 pas ; `VerifyTOTP(secret, code, now, dernierPas)` refuse un pas déjà utilisé ; `TOTPURI` construit l'URI `otpauth://`.
- **Limiteur** (`ratelimit.go`) : `auth.Limiter` en mémoire (un redémarrage remet les compteurs à zéro), 5 échecs en 15 min bloquent 15 min par défaut (`NewLimiter`), seuils changés à chaud par `SetPolicy` (Sécurité > Login Protection). `Reserve(now, clés…)` compte la tentative **avant** la vérification et refuse si une clé est bloquée ; `Succeed` efface ; `Blocks`, `Clear` servent à la page des blocages.

## 14. internal/account : comptes, rôles, journal d'audit

Rôles (un seul par compte, colonne `user.role`) :

| Constante | Valeur | Libellé | Accès |
|---|---|---|---|
| `RoleAdmin` | `ROLE_ADMIN` | Admin | tout, zone `/admin` comprise |
| `RoleSiteManager` | `ROLE_SITE_MANAGER` | Site Manager | tous les sites (`SeesAllSites`), création et suppression (`CanDeleteSites`) ; dans `/admin`, seulement `GET /admin/site-usage` |
| `RoleUser` | `ROLE_USER` | Customer (client) | seulement ses sites (table `user_sites`) ; ne supprime pas de site |

Fonctions principales :

- `account.Service.Login(ctx, nom, mot de passe, client)` : limiteur consulté d'abord (clés `login-user-ip:<nom haché>|<ip>`, `login-ip:<ip>` sauf boucle locale, une IPv6 comptant pour son /64, `login-user:<nom haché>` avec un seuil de 50), empreinte factice comparée pour un compte absent ou désactivé (même durée), `ErrBadCredentials` sans distinguer les cas, `ErrThrottled` si bloqué, réécriture du hachage si besoin, événement `LOGIN`. Les adresses en exception de Login Protection (`Service.Exempt`) n'ont qu'une clé propre au compte, plafonnée à 50.
- `Service.VerifyMFA` : code TOTP, anti-rejeu par la table `w3panel_mfa_state` (mise à jour conditionnelle), limité comme la connexion (`ErrBadMFACode`). Le secret, chiffré en base (`Service.Cipher`), n'est déchiffré qu'ici ; illisible : erreur, connexion refusée.
- `Service.VerifyCurrentPassword` (réauthentification), `BlockedAddresses`, `UnblockAddress`, `ThrottleMinutes`.
- `Repo` : `ByUserName`, `ByID`, `Count`, `List`, `AdminList`, `SitesOf`, `SetMFA`, `SetPasswordHash`, `DeleteUser` (refuse le dernier administrateur actif, `ErrLastAdmin` ; ferme les sessions du compte dans la même transaction ; puis efface ses clés d'API actives par `KeyRevoker.RevokeUser`).
- Création : `NewUser` (`Normalize`, `Validate`, `ValidateFor`), `CreateFirstAdmin` (transaction `BEGIN IMMEDIATE`, `ErrNotFirstUser` pour un second envoi), `CreateUser`, `UpdateUser`, `ResolveSites` (un client doit garder au moins un site existant ; un site n'a qu'un client : `ErrSiteTaken`), `SaveSettings`, `Service.EnableMFA` (chiffre le secret).

**Journal d'audit** : `account.RecordEvent(ctx, db, account.Event{…})` écrit une ligne dans la table `event` (`created_at`, `user_name`, `user_role`, `event_name`, `event_data` en JSON, `source_ip_address`, `user_agent`). L'écriture ne suit pas l'annulation du contexte (borne de 10 s). Noms d'événements du paquet : `LOGIN`, `USER_PASSWORD_CHANGE`, `USER_EMAIL_CHANGE`, `USER_MFA_ENABLE`, `USER_MFA_DISABLE`, `ADMIN_USER_UPDATE` ; les autres paquets et `internal/panel` définissent les leurs (§ 15.6). `account.Events(ctx, db, filtre)` les relit pour la page `/admin/events`.

## 15. internal/panel : les pages

`internal/panel` (environ 18 000 lignes hors tests, une centaine de fichiers) contient les gestionnaires HTTP du panneau. Les règles métier restent dans les paquets de cas d'usage ; un gestionnaire lit la requête, contrôle l'accès et le jeton CSRF, appelle le cas d'usage, journalise et rend la page.

### 15.1 La structure `Panel`

`panel.Panel` (`panel.go`) regroupe les dépendances, remplies par `app.serve` : `DB`, `Sessions`, `Accounts`, `View`, `Log`, `System` (`system.Runner`), `Tasks`, `Secure` (cookies HTTPS), `TokenDir` (autologin), `SetupTokenFile` (jeton d'installation), chemins (`PHPDir`, `BinDir`, `VhostDir`, `ResourcesDir`), services partagés (`Databases`, `Certs`, `ACMEDNS`, `CustomDomain`, `RemoteBackup`, `Cloud`, `CloudSpecs`, `Cloudflare`, `Firewall`, `Host`), `Adminer`, `BasicAuth`, `LoginExceptions`, `APIKeys`, `APIRelay`, `Alerts`, `VersionCheck`, `Instance`, `Modules`, `Now`. Plusieurs champs nil sont créés à la demande (`PHPVersions`, `PGInstall`, `Antivirus`, `Applications`…) ; d'autres ne servent qu'aux essais (`DiskTotal`, `LookupUser`, `SSHConfig`, champs privés).

### 15.2 Enregistrement des routes

`Panel.Register(mux)` (`auth.go`) déclare les routes de connexion (`/login`, `/login/mfa`, `/logout`, `/autologin`, `/locale/change`, `GET /{$}`, `/admin/user/creation`), puis appelle une fonction `register…Pages(mux)` par domaine, et enregistre les modules en dernier (`registerModulePages`). Chaque route porte sa méthode (`"GET /site/{domainName}/vhost"`) : une autre méthode répond 405. Le panneau sert environ 250 motifs.

| Groupe | Préfixes | Fichiers |
|---|---|---|
| connexion, premier administrateur | `/login`, `/login/mfa`, `/logout`, `/autologin`, `/locale/change`, `/admin/user/creation` | `auth.go`, `admincreation.go`, `loginlimit.go` |
| compte connecté | `/dashboard`, `/settings`, `/settings/theme`, `/security…`, `/user/security/disable/mfa`, `/announcement/read` | `userpages.go`, `usertheme.go`, `dashboard.go` |
| liste et création des sites | `/`, `/site/new…`, `/site/installed/wordpress` | `auth.go` (`sites`), `newsite.go`, `wordpress.go` |
| page d'un site | `/site/{domainName}`, `…/settings`, `…/vhost`, `…/domains`, `…/users`, `…/actions…`, `/admin/site/{domainName}/suspend\|reactivate` | `sitepages.go`, `sitesettings.go`, `sitedomains.go`, `siteredis.go`, `sitelogin.go`, `ftpaccounts.go`, `accountreveal.go`, `siteactions.go`, `sitesuspend.go`, `diskquotabanner.go` |
| bases d'un site | `/site/{domainName}/database…`, `…/databases/sqlite…`, `/pma…`, `/adminer/` | `databasepages.go`, `sitesqlite.go`, `adminer.go` |
| certificats | `/site/{domainName}/certificate…`, `…/lets-encrypt-…` | `certificates.go`, `letsencryptdns.go`, `letsencryptacmedns.go` |
| sécurité et protection d'un site | `/site/{domainName}/security…`, `…/protection…`, `…/firewall…` | `security.go`, `protection.go`, `sitewaf.go`, `antivirus_site.go` |
| comptes et tâches cron | `/site/{domainName}/user/`, `…/cron-job…` | `siteusers.go` |
| cache, journaux, fichiers | `/site/{domainName}/cache…`, `…/logs`, `…/file-manager…` | `pagecache.go`, `logs.go`, `filemanager.go`, `siteconversion.go` |
| administration : comptes, journal | `/admin/users`, `/admin/user/…`, `/admin/events`, `/admin/notification…` | `adminusers.go`, `adminevents.go` |
| journaux structurés | `/admin/logs…`, `/site/{domainName}/logs/{events,query,counts,stream,export}` | `adminlogs.go` |
| administration : instance et réglages | `/admin/services`, `/admin/instance/…`, `/admin/settings/basic-auth`, `/admin/settings…` (Redis, SSH, Applications, Resources, Nginx, ACME-DNS, alertes, SMTP) | `admininstance.go`, `adminserver.go`, `adminssh.go`, `adminapplications.go`, `adminappupgrade.go`, `adminresources.go`, `adminnginx.go`, `adminacmedns.go`, `adminsettings.go`, `adminalerts.go`, `version.go` |
| administration : sécurité | `/admin/firewall…`, `/admin/database-server…`, `/admin/security/clamav…`, `/admin/security/login-protection…` | `adminsecurity.go`, `antivirus.go`, `loginprotection.go` |
| administration : logiciels | `/admin/php-versions…`, `/admin/postgresql/…` | `phpversions.go`, `postgresql.go` |
| administration : sauvegardes, instantanés, mesures | `/admin/remote-backup…`, `/admin/cloud-snapshots…`, `/admin/<fournisseur>/…`, `/admin/site-usage` | `remotebackup.go`, `remoterestore.go`, `cloudsnapshots.go`, `cloud.go`, `sitemetrics.go` |
| clés d'API | `/admin/api-keys…` | `adminapikeys.go`, `apiendpoints.go` |
| protection du serveur | `/application-firewall`, `/protection…` | `wafadmin.go` |
| modules | `/admin/modules`, pages et onglets déclarés par chaque module, points d'entrée publics | `modules.go`, `modulesite.go`, `modulefiles.go`, `modulesettings.go`, `moduleendpoint.go` |
| relais et documentation de l'API | `/api/v1/…`, `/api/docs/…` | `apirelay.go`, `apiendpoints.go` |

Les modules déclarent leurs pages par `module.PanelModule.RegisterPanel(host)` ; `moduleHost.HandleFunc` contrôle le motif (`module.CheckPagePattern`, préfixe propre au module) et place chaque page derrière le garde d'activation : module désactivé, ou non permis pour le site, 404. Voir [doc_modules-optionnels.md](doc_modules-optionnels.md).

### 15.3 Intercepteurs du panneau

`Panel.Handler(mux)` assemble, de l'extérieur vers l'intérieur :

1. **Aiguillage** : `/api/v1/…` vers `APIRelay` (si configuré), adresse exacte d'un point d'entrée de module (`moduleEndpoints`), `/api/docs/…` vers la documentation ; ces chemins passent **avant** l'authentification HTTP, la session et la connexion du panneau, car ils authentifient eux-mêmes chaque requête.
2. **`BasicAuthGuard`** (si `app.basic_auth_file` est réglé) : fichier absent, accès libre ; présent, identifiants exigés (limités par un `auth.Limiter`) ; illisible, accès refusé.
3. **`limitBody`** : corps limité à 4 Mio (`maxBody`), sauf gestionnaire de fichiers et Adminer (corps relayés tels quels ; **Non vérifié** : la borne appliquée en aval à ces deux chemins) et import d'un dump (`isDumpImport` : 1 Gio, borne posée par `databaseDumpImport`).
4. **`localeMiddleware`** : paramètre `locale` (requête, ou formulaire urlencodé), sinon cookie `locale`, sinon `en` ; cookie réécrit sauf pour les ressources publiques ; `panel.Locale(ctx)`.
5. **`session.Middleware`** (§ 12).
6. **`firewall`** : contrôle d'accès général (§ 15.4).

### 15.4 Contrôle d'accès

`Panel.firewall` (`panel.go`) :

- ressources publiques (`/assets/`, `/healthz`, `/robots.txt`) : passent ;
- table `user` vide : redirection vers `/admin/user/creation` (création du premier administrateur, jeton d'installation exigé) ;
- session d'un compte supprimé ou désactivé : détruite ;
- MFA en attente : tout renvoie vers `/login/mfa` (sauf `/logout`) ;
- chemins publics (`publicPaths` : `/login`, `/login/mfa`, `/autologin`, `/admin/user/creation`, `/locale/change`, `/pma/logout`, `/logout`) : passent ;
- non connecté : adresse demandée gardée en session (`target_path`, GET seulement, longueur bornée), redirection vers `/login` ;
- `/admin` et `/admin/…` : `ROLE_ADMIN` seulement, sauf `GET /admin/site-usage` pour le gestionnaire de sites (`siteManagerAllowed`) ; refus : `denied` renvoie vers la page précédente du panneau, sinon `/`.

L'utilisateur connecté est lu par `panel.CurrentUser(ctx)`. Contrôles plus fins, faits par les gestionnaires :

- **site** : `Panel.loadSite(w, r)` lit `{domainName}`, applique `site.Repo.CanAccess(ctx, utilisateur, site)` (tous les sites pour administrateur et gestionnaire, ceux de `user_sites` pour un client) et redirige vers `/` si le site est inconnu ou interdit, sans distinguer les deux cas ; un ancien domaine principal redirige (301) vers le domaine principal actuel ;
- **par fonction** : `wafGlobalAllowed` (protection du serveur, administrateur seulement), `canManageWAF`, `apiKeysAllowed`, `alertsAllowed`, `sitePasswordAllowed`, `User.CanDeleteSites()`… ;
- les tests `TestAdminRoutesRefuseNonAdmins` et `TestSiteRoutesRefuseUnassignedUser` (`accessmatrix_test.go`) parcourent toutes les routes servies et vérifient les refus sans qu'aucune commande système ne soit lancée.

### 15.5 Rendu et réponses

- `Panel.render(w, r, gabarit, données)`, `renderWithStatus`, `renderPage` : rendu dans un tampon (une erreur de rendu donne une 500 propre), `Content-Type: text/html; charset=UTF-8`, `Cache-Control: no-store`, et pour les gabarits de la nouvelle interface la CSP `ModernCSP` (`default-src 'self'`, ni script ni style en ligne ; `CSPWithStyleNonce` permet en plus les éléments `<style>` portant un nonce, pour la page du module Console : `moduleHost.RenderSiteWithStyleNonce`). Le bandeau de quota de disque est ajouté aux pages d'un site (`addDiskQuotaBanner`).
- `Panel.request(r)` construit le `view.Request` (utilisateur, locale, flash, thème du compte via `uiskin.Get`, jeton CSRF, onglets de modules, actions du site).
- `Panel.subRequest` fournit les sous-rendus `W3Panel\UI::footer`, `W3Panel\UI::announcement` et les notifications non lues.
- `Panel.renderInternalError` : Error « erreur interne » dans le journal de la requête, puis 500 sans détail.
- `Panel.actionFailed(r, err)` : Error « action sur un site » et message flash `danger` traduit (« An error has occurred, error message: … »).
- `Panel.translator(r)` : fonction de traduction des formulaires dans la langue de la requête.

### 15.6 Événements et tâches de fond

- **Journal d'audit** : `Panel.audit(r, nom, données)` (`sitesettings.go`) appelle `account.RecordEvent` au nom de l'utilisateur connecté, avec son adresse et son agent ; une écriture en échec est journalisée en Error sans faire échouer l'action. Les noms sont des constantes (`EventSiteAccess`, `EventPageCachePurge`, `EventLoginProtectionSSH`, `EventAppUpgradeStart`…) ou des chaînes comme `SITE_ROOT_DIRECTORY_UPDATE`.
- **Notifications** : la fin d'une mise à jour d'application en échec ajoute une notification (`adminappupgrade.go`, `notify.Add`) ; les alertes externes sont envoyées par `alerts.Service` (lancé par `app.serve`).
- **Tâches de fond** : `Panel.goBackground(parent, f)` lance un travail après la réponse dans `Tasks` (annulé puis attendu à l'arrêt, § 5), en gardant les valeurs de la requête (journal, utilisateur). Les opérations longues (actions d'un site, conversion des droits, sauvegardes) publient leur état, que la page relit (ex. `GET /site/{domainName}/actions/{id}/status`).
- **Journaux** : toujours par `web.LoggerFrom(r.Context())`, messages en français, attributs nommés (`"site"`, `"erreur"`, `"module"`).

### 15.7 Ajouter une page

Selon les conventions du paquet :

1. Créer ou compléter le fichier du domaine, et sa fonction `register…Pages(mux)` (appelée depuis `Register`, ou depuis la fonction d'enregistrement du groupe, comme `registerAdminInstancePages` qui appelle `registerNginxPages`).
2. Déclarer la méthode dans le motif ; pour une page d'un site, commencer par `loadSite`.
3. Pour un POST : vérifier le jeton CSRF (`form.Form.Bind` ou `session.ValidCSRF`), appeler le cas d'usage, `audit`, message flash, redirection.
4. Gabarit dans `web/templates/…`, libellés dans les XLIFF ; reconstruire le front.
5. Si la page doit être appelée par `path()`, ajouter la route nommée à `internal/routes/table.go`.
6. Tests : accès (les tests de `accessmatrix_test.go` couvrent automatiquement les nouvelles routes), CSRF, refus.

## 16. Petits paquets : uiskin, qrcode, secret

- **`internal/uiskin`** : thème de l'interface choisi par chaque compte, liste fermée de 8 thèmes (`uiskin.Skins` : `nordique`, `ocean`, `forest`, `amethyst`, `graphite`, `ruby`, `lagoon`, `midnight` ; défaut `nordique`), définis dans `web/src/app.css` (`[data-skin="…"]`). `Get(ctx, db, userID)` (thème par défaut si aucune ligne ou erreur), `Set` (table `w3panel_user_skin`), `Valid`, `ErrUnknown`. Page : `usertheme.go`.
- **`internal/qrcode`** : encodeur QR code (ISO/IEC 18004) en mode octet, niveau de correction M, versions 1 à 20 (666 octets au plus, `ErrTooLong`), rendu SVG. `qrcode.DataURI(texte)` rend `data:image/svg+xml;base64,…`, utilisé par `qr_code_data_uri` pour l'enrôlement de la double authentification.
- **`internal/secret`** : chiffrement des secrets enregistrés en base (mots de passe des serveurs et utilisateurs SQL, secrets de la sauvegarde distante, d'ACME-DNS, des alertes…), avec le secret applicatif comme mot de passe. `secret.New(appSecret)` puis `Cipher.Encrypt(texte)` (hexadécimal) et `Cipher.Decrypt(hex)` (`ErrInvalid` si altéré ou secret différent). Format « Defuse v2 » en mode mot de passe : `DE F5 02 00 | sel (32) | IV (16) | AES-256-CTR | HMAC-SHA256 (32)`, clés dérivées par PBKDF2-SHA256 (100 000 itérations) puis HKDF-SHA256. `secret.Hint(v)` et `secret.Tail(v)` donnent le rappel d'un secret enregistré (huit points et les 3 derniers caractères, à partir de 8 caractères), utilisé par `panel/secrethint.go`. `secret.Seal(c, texte)` et `secret.Open(c, valeur)` (`seal.go`) ajoutent le préfixe `enc:` et lisent aussi une valeur en clair d'avant ; `ErrUnavailable` (secret applicatif absent : ne rien remplacer) se distingue de `ErrInvalid` (secret changé : à ressaisir ou à refaire). Un déchiffrement coûte environ 70 ms : n'ouvrir une valeur qu'au moment de s'en servir. Un nouveau secret en base passe par `Seal`, s'ajoute à `secretColumns` (`internal/app/encryptsecrets.go`) s'il a existé en clair, et à l'essai `TestNoClearSecretInDatabase` (`internal/api/routes`).

## 17. Écarts relevés

- Le commentaire de paquet de `internal/routes/routes.go` annonce 118 routes ; `table.go` en contient 116. Celui de `internal/web/web.go` parle de « ~120 routes » ; le panneau en déclare environ 250 au `ServeMux`.
- **Non vérifié** : la liste exacte des locales du domaine `security` (58 fichiers, plus que les 33 locales proposées) n'a pas été comparée à `i18n.Locales`.
