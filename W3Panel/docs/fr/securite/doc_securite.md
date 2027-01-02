# Modèle de sécurité de W3Panel

[English](../../en/security/security.md) · **Français**

Ce document décrit le modèle de sécurité **transverse** de W3Panel tel qu'il est codé : qui a confiance en qui, comment
on s'authentifie, qui a le droit de faire quoi, comment les privilèges sont séparés, et quel mécanisme précis
répond à chaque classe de vulnérabilité. Chaque mécanisme renvoie au fichier ou à la fonction qui l'implémente
(chemins relatifs à `W3Panel/`). Les recommandations sont regroupées à part (§12), elles ne décrivent pas
l'existant.

Les protections propres aux modules de sécurité des sites (pare-feu applicatif ModSecurity, pare-feu UFW,
antivirus ClamAV, Login Protection, basic auth et règles Cloudflare des sites) sont dans
[`../modules/doc_securite-sites.md`](../modules/doc_securite-sites.md). Le détail des privilèges de
`w3panel-root` est dans [`../modules/doc_systeme-root.md`](../modules/doc_systeme-root.md), celui de l'API dans
[`../api/doc_api-rest.md`](../api/doc_api-rest.md), celui du module MCP dans [`../modules/doc_modules-optionnels.md`](../modules/doc_modules-optionnels.md).

Sommaire :

1. [Frontières de confiance](#1-frontières-de-confiance)
2. [Authentification](#2-authentification)
3. [Autorisations](#3-autorisations)
4. [Séparation des privilèges](#4-séparation-des-privilèges)
5. [Protection des interfaces HTTP](#5-protection-des-interfaces-http)
6. [Gestion des secrets](#6-gestion-des-secrets)
7. [Validation des entrées](#7-validation-des-entrées)
8. [Vulnérabilités courantes et mécanisme qui y répond](#8-vulnérabilités-courantes-et-mécanisme-qui-y-répond)
9. [Communications internes et externes](#9-communications-internes-et-externes)
10. [Journalisation des opérations sensibles](#10-journalisation-des-opérations-sensibles)
11. [Limites et constats](#11-limites-et-constats)
12. [Recommandations](#12-recommandations)

## 1. Frontières de confiance

```
 navigateur / client API / client MCP            (non fiable)
        │ HTTPS :8443 (panneau, relais /api/v1, /mcp) ; :8444 (API directe, désactivée par défaut)
        │ HTTPS :443 d'un site, /mcp seulement, par nginx (coupé par défaut)
        ▼
 w3panel serve, w3panel-api serve           compte wpanel, jamais root
        │ sudo -n, liste fermée (/etc/sudoers.d/w3panel)
        ├──────────────► programmes de /usr/lib/w3panel/libexec/ en root
        │                (w3panel-root refait les contrôles du côté root)
        └──────────────► programmes de W3PANEL_USER_COMMANDS sous un compte de site
                         (membre de w3panel-sites ; jamais root ni wpanel)
 comptes des sites (un compte Linux par site)     isolés entre eux : 750/640, hidepid, unités systemd par site
 nginx (www-data)                                  lit les sites par ACL POSIX, pas par leurs groupes
```

| Zone | Ce qu'elle peut faire | Ce qui la borne | Code |
|---|---|---|---|
| Navigateur, client de l'API, client MCP | envoyer des requêtes HTTP | authentification (§2), CSRF, CSP, limites de taille et de débit (§5) | `internal/web`, `internal/panel`, `internal/api`, `internal/modules/mcp` |
| Panneau et API (`wpanel`) | lire et écrire leurs bases SQLite, lancer des commandes des listes fermées | `system.Exec.validate` (programme absolu d'une liste, identité contrôlée, sans shell) ; sudoers ; unités durcies | `internal/system/system.go`, `packaging/sudoers/w3panel`, `packaging/systemd/w3panel.service` |
| `w3panel-root` (root, par sudo) | comptes, services, fichiers du système, nginx, pare-feu, fuseau, quarantaine | contrôles refaits du côté root, sans lire la base du panneau : noms réservés, table fermée des fichiers, analyse des vhosts, comptes membres de `w3panel-sites` seulement | `cmd/w3panel-root`, `internal/rootop` |
| Compte d'un site | ses fichiers, son PHP-FPM, son Redis, sa console, son SSH/SFTP | droits 750/640 du dossier, `hidepid`, unités systemd propres au site (limites de ressources, durcissement), `open_basedir` | `internal/webaccess`, `internal/rootop/siteunit.go`, `packaging/systemd/w3panel-php-fpm@.service` |
| nginx (`www-data`) | lire les fichiers des sites, joindre les sockets PHP-FPM et des applications | ACL posées par le compte du site lui-même, vhosts contrôlés par `w3panel-root` | `internal/webaccess`, `internal/rootop/vhost.go` |
| Services auxiliaires | Adminer, ACME-DNS, mesures, relais ClamAV | comptes dédiés, sockets Unix à groupe dédié, durcissement complet | `packaging/systemd/*.service` |

Hypothèse de départ assumée : un compte `wpanel` compromis peut tout ce que le panneau peut (redémarrer un
service, écrire un vhost contrôlé, ouvrir un port, agir sous l'identité d'un compte de site), mais pas devenir
root par un programme générique (L243, L245 de [doc_limites-et-constats.md](../developpement/doc_limites-et-constats.md)).

## 2. Authentification

### 2.1 Mots de passe des comptes du panneau

Implémenté dans `internal/auth/password.go` :

- `auth.HashPassword` produit un hachage **Argon2id** au format PHC (`m=64 Mio`, `t=4`, `p=1`, sel de 16 octets,
  clé de 32 octets) ; mot de passe vide ou de plus de 4 096 octets refusé.
- `auth.VerifyPassword` accepte Argon2id et bcrypt (`$2…`) ; un mot de passe bcrypt de plus de 72 octets ou
  contenant NUL est d'abord remplacé par `base64(sha512(mot de passe))`. Tout autre format est refusé
  (`ErrUnsupportedHash`), jamais comparé en clair. La comparaison Argon2id est en temps constant
  (`subtle.ConstantTimeCompare`).
- Réécriture à la connexion : si le hachage n'est pas un Argon2id aux paramètres courants, `account.Service.Login`
  le remplace (`needsRehash`).
- `hashSlots` borne les calculs de hachage simultanés à `max(2, NumCPU)` : 64 Mio par calcul Argon2id, des
  connexions parallèles ne peuvent pas épuiser la mémoire.
- Compte inconnu ou désactivé : `Login` compare quand même contre un hachage factice (`dummyHash`) et renvoie la
  même erreur `ErrBadCredentials` (temps et message identiques, `TestLoginFailuresAreIndistinguishable`).

### 2.2 Limitation des tentatives

`auth.Limiter` (`internal/auth/ratelimit.go`) : N échecs dans une fenêtre bloquent une clé pendant une durée
(défaut 5 échecs, 15 min, 15 min ; réglables à chaud dans Sécurité > Login Protection, `SetPolicy`). La tentative
est **réservée avant** la vérification (`Reserve`) : des requêtes parallèles ne dépassent pas le seuil. État en
mémoire du seul processus du panneau, remis à zéro à son redémarrage.

Clés utilisées par `account.loginKeys` (`internal/account/account.go`) :

| Clé | Seuil | Rôle |
|---|---|---|
| `login-user-ip:<compte haché>\|<ip ou /64>` | réglage (5) | un attaquant sur un compte depuis une adresse |
| `login-ip:<ip ou /64>` | réglage (5) | une adresse qui essaie plusieurs comptes ; absente pour la boucle locale (tous les comptes de la machine partagent `127.0.0.1`) |
| `login-user:<compte haché>` | 50 (`loginUserMax`) | un compte attaqué depuis beaucoup d'adresses, sans laisser n'importe qui bloquer un administrateur en 5 essais |

Le nom du compte est haché (SHA-256) avant d'entrer dans une clé : sa longueur n'est pas bornée. Une adresse en
exception (Login Protection) n'a qu'une clé propre, plafonnée (`limitedKeys`, `exemptMax`). Les mêmes clés
limitent la double authentification (`VerifyMFA`) et la vérification du mot de passe actuel avant une action
sensible (`VerifyCurrentPassword`).

Dans une clé, une adresse IPv6 compte pour son **/64** (`addrkey.Of`, `internal/addrkey`) : un client en a d'ordinaire
un entier, et faire tourner ses adresses contournait la limite. Une adresse IPv4 est inchangée. La même fonction sert
aux limiteurs de la basic auth (§2.7), de l'API (§2.8) et de `/mcp` (§2.9). Seule la clé est réduite : le journal
d'audit, les journaux du service, la reconnaissance de la boucle locale et les exceptions de Login Protection gardent
l'adresse réelle. Une exception pour une seule adresse IPv6 n'exempte donc pas ses voisines, et reste valable quand
son /64 est bloqué. La page Adresses bloquées montre le /64 ; « Débloquer et ajouter aux exceptions » y ajoute ce /64.

Chaque table de limiteur est plafonnée : 50 000 clés pour `auth.Limiter` et `/mcp`, 100 000 pour l'API. Pleine, celle de `auth.Limiter`
retire un dixième de ses clés : les expirées, puis celles qui ont le moins d'échecs, les plus anciennes avant, et les
clés bloquées en dernier. La remplir n'efface donc pas les blocages en cours tant qu'il reste d'autres clés.

### 2.3 Double authentification (TOTP)

`internal/auth/totp.go` : HMAC-SHA1, pas de 30 s, 6 chiffres, secret base32 de 16 caractères, tolérance ±2 pas.
`VerifyTOTP` parcourt toute la fenêtre (durée constante) et refuse un pas déjà accepté pour ce compte
(anti-rejeu, dernier pas mémorisé). Après le mot de passe, la session porte `MFAPending` : le garde `panel.firewall`
renvoie toute requête vers `/login/mfa` (sauf `/logout`) tant que le code n'est pas validé. Le QR code d'enrôlement
est produit côté serveur en SVG (`internal/qrcode`), sans service externe.

Le secret est chiffré en base par `app_secret` et déchiffré seulement au contrôle d'un code (`Service.VerifyMFA`),
après le limiteur. S'il est illisible (`app_secret` changé ou absent), la connexion est refusée, jamais admise sans
code : `wpanelctl user:disable:mfa --userName=…`, en root, rend l'accès.

### 2.4 Sessions et cookies

`internal/session` :

- Identifiant de 256 bits (`randomToken`), stocké **haché** (SHA-256) dans `w3panel_session` ; expiration
  d'inactivité 24 h (`DefaultIdle`) et absolue 7 jours (`DefaultAbsolute`).
- Rotation de l'identifiant à la connexion et à la validation MFA (`session.Rotate` dans `panel.openSession`) :
  pas de fixation de session.
- Session anonyme (avant connexion) : rien en base ; contenu scellé dans le cookie (AES-256-GCM, clé dérivée de
  `app_secret` par `Store.SetSecret`).
- Cookie `HttpOnly`, `SameSite=Lax`, `Secure` hors mode `dev`. En HTTPS, nom `__Host-w3panel_session` (préfixe
  `__Host-` : ni `Domain`, ni chemin autre que `/`, `Secure` exigé) ; l'ancien nom sans préfixe n'est jamais lu en
  HTTPS, seulement effacé (`session.Middleware`).
- Le garde `panel.firewall` relit le compte à chaque requête : compte supprimé ou désactivé, la session est
  détruite.
- Changement du mot de passe par l'utilisateur : ses autres sessions sont fermées (`Store.DestroyOthers`,
  `internal/panel/userpages.go`) ; `wpanelctl user:reset:password` et l'API ferment toutes ses sessions
  (`Store.DestroyAll`, `internal/cli/commands.go`, `internal/api/routes/users.go`).

### 2.5 Premier administrateur

Tant que la table `user` est vide, `panel.firewall` redirige tout vers `/admin/user/creation`. Ce formulaire exige le
jeton d'installation écrit par `w3panel-setup` (`app.setup_token_file`), comparé en temps constant ; fichier
absent, illisible ou jeton de moins de 16 caractères : refus (`Panel.validSetupToken`,
`internal/panel/admincreation.go`). Le fichier est supprimé après la création, et par `w3panel db migrate` dès
qu'un compte existe (`app.DBMigrate`).

### 2.6 Connexion automatique par jeton

`GET /autologin?token=…` (`Panel.autologin`, `internal/panel/auth.go`) : jeton `[A-Za-z0-9]{16,128}`, fichier
`<app.autologin_token_dir>/.token_<jeton>` lu sans suivre de lien (`os.Lstat`, fichier ordinaire exigé), **supprimé
à chaque essai**, JSON `{userName, expiration}` ; jeton expiré, compte absent ou inactif : 401 JSON. Une connexion
réussie passe par `openSession` (rotation, MFA exigée si activée) et inscrit `LOGIN` au journal d'audit. Aucun
composant de W3Panel ne produit ces fichiers (C12 et Q3 de [doc_limites-et-constats.md](../developpement/doc_limites-et-constats.md)).

### 2.7 Basic auth du panneau

`panel.BasicAuthGuard` (`internal/panel/basicauth.go`), premier intercepteur du panneau : fichier
`app.basic_auth_file` absent, accès libre ; présent, identifiants exigés (lignes vérifiées par
`hostadmin.VerifyLine`) ; illisible, **503** (échec fermé). Échecs limités par adresse, une IPv6
comptant pour son /64 (`auth.Limiter` propre, clé `basic-auth-ip:<ip ou /64>`, §2.2).
`/.well-known/` et `/healthz` restent libres. Les en-têtes acceptés sont mis en cache tant que le fichier ne change
pas (date et taille). Le relais de l'API, les points d'entrée des modules (`/mcp`) et `/api/docs/` passent avant
cette garde (`Panel.Handler`) : ils ont leur propre authentification.

### 2.8 Clés d'API

`internal/api/apikey` : clé `lpk_<identifiant>_<secret>`, secret aléatoire de 256 bits dont seule l'empreinte
SHA-256 est gardée (un hachage lent n'apporte rien sur 256 bits aléatoires) ; comparaison en temps constant
(`Store.Verify`). Chaque clé a des **adresses autorisées obligatoires** (`AllowsIP`), une date de fin (un an par
défaut), des portées (§3.3), et est rattachée à un compte du panneau dont elle prend les droits. Révoquer une clé
l'**efface** (`Store.Revoke`, `DELETE`) ; supprimer un compte efface ses clés (`RevokeUser`). Les clés révoquées
avant cette règle gardent leur ligne `revoked_at` et restent refusées (G-428).

Contrôles par requête dans `api.Server.wrap` (`internal/api/api.go`), dans cet ordre : limite des échecs
d'authentification (20 par minute par adresse, ou par clé visée pour la boucle locale, `failKey`), en-tête
`Authorization: Bearer`, clé valide et non expirée, adresse autorisée, débit par clé (`api.rate_limit_per_minute`),
portée de la route, droits du compte rattaché (`Authorize`), confirmation par `?confirm=` pour les routes
destructrices. Détails : [`../api/doc_api-rest.md`](../api/doc_api-rest.md) et [`../api/doc_api-rest.md`](../api/doc_api-rest.md).

### 2.9 Jetons MCP

`internal/modules/mcp/token.go` : jeton `lpmcp_<identifiant public>_<secret>` (secret de 256 bits, empreinte
SHA-256 seule gardée, comparaison en temps constant), valable pour **un site et un propriétaire**, durée de 7,
30, 90 ou 365 jours, jamais illimitée ; accès fixé à la création (`Access` : lecture seule d'office,
lecture et écriture, complet ; outils refusés sinon, `TestReadOnlyToken`, `TestReadWriteToken`). Accepté seulement dans l'en-tête `Authorization` de `/mcp` ; il n'ouvre pas l'API.
Par le domaine d'un site (accès coupé par défaut, `internal/sitemcp`), seul un jeton de ce site passe, et seulement
celui de son client : le client a la main sur ce domaine, le jeton d'un administrateur ou d'un gestionnaire de sites
y est donc refusé (`TestSiteDomainCustomerOnly`). Les jetons
refusés se comptent par adresse et par site : les utilisateurs d'un chat arrivent tous des mêmes adresses.
Révoquer efface la ligne ; un jeton expiré reste affiché puis est effacé 90 jours après (`Store.purge`). Le jeton
n'a jamais plus de droits que son propriétaire dans le panneau, relus à chaque appel. 20 jetons refusés en
10 minutes depuis une adresse la bloquent 15 minutes ; une IPv6 compte pour son /64 (`limits.go`, §2.2). Détails :
[`../modules/doc_modules-optionnels.md`](../modules/doc_modules-optionnels.md) §7.

## 3. Autorisations

### 3.1 Rôles

Trois rôles dans `internal/account/account.go` :

| Rôle (valeur en base) | Libellé | Droits |
|---|---|---|
| `ROLE_ADMIN` | Administrateur | tout, dont la zone `/admin` |
| `ROLE_SITE_MANAGER` | Gestionnaire de sites | tous les sites (`SeesAllSites`), création et suppression (`CanDeleteSites`), vhost ; de `/admin`, seulement les pages listées dans `siteManagerPages` (lecture de `/admin/site-usage`) |
| `ROLE_USER` | Client | seulement les sites liés par `user_sites` ; ni création ni suppression de site ; vhost en lecture dans le panneau, modifiable par un jeton MCP dans les limites d'une liste fermée (G-506) |

Un site n'a qu'un seul client (administrateurs et gestionnaires non comptés) : l'attribution d'un site déjà pris
renvoie `account.ErrSiteTaken` (`internal/account/manage.go`).

### 3.2 Contrôle d'accès du panneau

- `panel.firewall` (`internal/panel/panel.go`) : connexion obligatoire hors `publicPaths`
  (`/login`, `/login/mfa`, `/autologin`, `/admin/user/creation`, `/locale/change`, `/pma/logout`, `/logout`) ;
  MFA en attente ; zone `/admin` réservée au rôle Administrateur (sauf `siteManagerAllowed`).
- `site.Repo.CanAccess` (`internal/site/site.go`) : accès à un site, appelé par `loadSite` pour chaque page d'un
  site ; refus = redirection, pas d'information sur l'existence du site.
- `canEditVhost` : directives libres du vhost pour administrateur et gestionnaire seulement ; leur contenu reste
  contrôlé du côté root (§8).
- Modules par site : un module à onglet de site n'est utilisable que sur les sites cochés (table
  `w3panel_module_site`), vérifié dans les pages, l'API et la CLI ; un module désactivé répond 404.
- Matrice fixée par des tests : `TestAdminRoutesRefuseNonAdmins`, `TestSiteRoutesRefuseUnassignedUser`
  (`internal/panel/accessmatrix_test.go`).

### 3.3 Portées des clés d'API

Portées dans `internal/api/apikey/apikey.go` : `admin` (toutes), `sites:read|write`, `users:read|write`,
`databases:read|write`, `jobs:read|write`, `host:read|write`, et des portées **sensibles jamais comprises dans les
autres** (sauf `admin`) : `vhosts:write` (équivaut à écrire des directives nginx), `databases:credentials`,
`backups:download`, `backups:restore`, `events:read`, `snapshots:write`. Les modules ajoutent leurs portées
`<module>:…` (`apikey.AllScopes`). Une clé n'agit qu'à l'intersection de ses portées et des droits du compte
rattaché (sans compte : droits d'administrateur).

### 3.4 CLI `wpanelctl`

Le profil est déduit de `SUDO_USER`, posé par sudo dans la chaîne `wpanelctl → sudo wpanelctlWrapper → runuser
wpanel` (`cli.ProfileFor`, `internal/cli/cli.go`) : `root` (administration), `wpanel` (cron et panneau), tout autre
compte (commandes d'un utilisateur de site). Une commande hors profil n'existe pas pour l'appelant. Surface
d'attaque : [`../api/doc_cli.md`](../api/doc_cli.md).

## 4. Séparation des privilèges

### 4.1 Comptes système

Créés par `w3panel-setup` ; liste complète et rôles dans
[`../installation/doc_installation.md`](../installation/doc_installation.md#comptes-et-groupes-système). Points structurants :

- Le panneau, l'API et `w3paneld` tournent sous `wpanel`, jamais en root.
- Un **compte Linux par site**, choisi de 6 à 12 caractères, dans les groupes `w3panel-sites` (comptes gérés) et
  `w3panel-site-owners` ; sshd refuse ceux dont le panneau n'a pas ouvert la connexion.
- `w3panel-root` refuse de créer ou de viser un nom réservé ou privilégié (`rootop.reserved`,
  `rootop.privilegedNames`, préfixes `debian-`, `systemd-`, `_`) et tout compte membre d'un groupe qui donne root
  (`rootop.rootGroups` : `root`, `sudo`, `admin`, `wheel`, `docker`, `lxd`, `incus-admin`, `libvirt`, `disk`,
  `shadow`). Le panneau fait le même contrôle avant (`rootop.PrivilegedName`, `sitecreate.reservedSiteUser`),
  mais le refus qui compte est celui de root.

### 4.2 sudo

`packaging/sudoers/w3panel` (`/etc/sudoers.d/w3panel`, 0440) :

| Règle | Contenu |
|---|---|
| `wpanel ALL=(root) NOPASSWD: W3PANEL_ROOT_COMMANDS` | 14 programmes fixes de `/usr/lib/w3panel/libexec/`, qui contrôlent leurs arguments ; aucun programme générique |
| `wpanel ALL=(%w3panel-sites, !root, !wpanel) NOPASSWD: W3PANEL_USER_COMMANDS` | outils de fichiers, `curl`, `tar`, `wp`, `bash`, `du`, `clamdscan`, `w3panel-restore-files`, `w3panel-logread`, sous un compte géré seulement |
| `ALL ALL=(root) NOPASSWD: /usr/bin/wpanelctlWrapper` | point d'entrée de `wpanelctl` |

La liste root doit être identique à `system.RootPrograms()` (`TestSudoersMatchesAllowlist`,
`internal/system/system_test.go`). Côté Go, `system.Exec.validate` refuse tout programme hors liste, un chemin
non absolu ou non canonique, un argument contenant NUL, `bash` en root ou sous `wpanel`, et une identité de site
réservée (`root`, `wpanel`, `www-data`…), mal formée ou d'UID < 1000. `system.Exec.Argv` lance
`sudo -n -- <programme>` ou `sudo -n -H -u <compte> -- <programme>`.

### 4.3 `w3panel-root`

Programme Go lancé en root par sudo (`cmd/w3panel-root`, contrôles dans `internal/rootop`). Il ne lit pas la
base du panneau : il relit `/etc/passwd` et `/etc/group`, n'agit que sur les membres de `w3panel-sites`,
n'écrit que les chemins de sa table fermée (`rootop` `fileRules`, mode et propriétaire fixés du côté root, écriture
dans un fichier temporaire du même dossier puis renommage), et contrôle le **contenu** de ce que root relit :
pools PHP-FPM et logrotate rendus de nouveau et comparés, vhosts analysés comme nginx (`internal/rootop/vhost.go`,
`nginxlex.go`), tâches cron, règles du pare-feu applicatif, plages de Cloudflare vérifiées ligne à ligne. Les
unités systemd propres à un site sont calculées à partir du seul nom, jamais reçues du panneau
(`internal/rootop/siteunit.go`). Détails : [`../modules/doc_systeme-root.md`](../modules/doc_systeme-root.md).

### 4.4 Durcissement systemd

| Unité | Durcissement | Fichier |
|---|---|---|
| `w3panel`, `w3panel-api` | options compatibles avec sudo seulement (`PrivateTmp`, `ProtectKernel*`, `ProtectControlGroups`, `LockPersonality`, `ProtectHostname`, `ProtectClock`, `RestrictRealtime`, `RestrictNamespaces`, `SystemCallArchitectures=native`), `UMask=0027`, `MemoryHigh=50%`, `MemoryMax=75%` ; sans `NoNewPrivileges` ni `ProtectSystem` (L162) | `packaging/systemd/w3panel.service`, `w3panel-api.service` |
| `w3paneld` | complet : `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome=read-only`, `PrivateNetwork`, `IPAddressDeny=any`, `RestrictAddressFamilies=AF_UNIX`, `MemoryDenyWriteExecute`, `SystemCallFilter=@system-service ~@privileged @resources`, `CapabilityBoundingSet=` vide | `packaging/systemd/w3paneld.service` |
| PHP-FPM d'un site | `NoNewPrivileges`, `ProtectSystem=full`, `PrivateTmp`, `PrivateDevices`, `RestrictSUIDSGID`, capacités limitées, `IPAddressDeny=169.254.0.0/16 fd00:ec2::254/128` (métadonnées cloud), limites `MemoryMax`, `CPUQuota`, `TasksMax` | `packaging/systemd/w3panel-php-fpm@.service`, recopié par site par `w3panel-root unit write` |
| Commandes shell d'un site (actions personnalisées, commandes Git), console | `systemd-run` sous l'UID du site : `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome=tmpfs` avec le seul dossier du site, `ProtectProc=invisible`, `PrivateIPC`, `CapabilityBoundingSet=` vide, `IPAddressDeny` des métadonnées, `RuntimeMaxSec` | `internal/siteshell/siteshell.go`, `internal/modules/console` |

Le test `TestPanelUnitsHardenedButSudoCompatible` (`packaging/packaging_test.go`) fixe ces choix.

### 4.5 Isolation des comptes des sites

- **Droits** : sites nés en 640 (fichiers) et 750 (dossiers), plafond reposé à chaque passage, exécution réservée
  au propriétaire dans `~/.nvm`, `node_modules`, `bin` et `.bin` ; nginx lit par ACL posées par le compte du site
  lui-même (`setfacl -n`), il n'est pas dans le groupe du site (`internal/webaccess`).
- **hidepid** : `/proc` monté en `hidepid=invisible,gid=w3proc` (`w3panel-root proc hidepid`,
  `internal/rootop/proc.go`) ; un compte de site ne voit que ses processus ; `wpanel` voit tout par le groupe
  `w3proc`. Désactivable par `/etc/w3panel/hidepid.disabled`.
- **cgroups** : un service PHP-FPM par site avec `MemoryMax`, `CPUQuota`, `TasksMax` réglables par site ou par
  défaut (Paramètres > Resources, `internal/panel/adminresources.go`) ; Redis et applications du site dans des
  unités à son nom.
- **PHP** : `open_basedir` limité au dossier du site dans le modèle de pool `resources/etc/php/pool.conf`.
- **Liens** : `fs.protected_symlinks = 1` et `fs.protected_hardlinks = 1` posés par
  `packaging/sysctl/60-w3panel.conf` (`TestSysctlProtectedLinks`).

## 5. Protection des interfaces HTTP

### 5.1 Chaîne des intercepteurs

`web.New` (`internal/web/web.go`), de l'extérieur vers l'intérieur : `recoverPanics`, `clientIP`, `accessLog`,
`securityHeaders`, puis `Panel.Handler` (`internal/panel/panel.go`) : relais de l'API, points d'entrée des modules
et documentation de l'API sortis en premier ; sinon basic auth, `limitBody`, langue, session, `firewall`, routeur.
Toute méthode non déclarée sur une route renvoie 405 (`http.ServeMux` avec motifs `GET …`/`POST …`).

### 5.2 En-têtes

| En-tête | Valeur | Où |
|---|---|---|
| `X-Content-Type-Options` | `nosniff` | toutes les réponses (`web.securityHeaders`) |
| `X-Frame-Options` | `SAMEORIGIN` | toutes les réponses |
| `Referrer-Policy` | `same-origin` | toutes les réponses |
| `Strict-Transport-Security` | `max-age=31536000` | en HTTPS natif seulement |
| `Content-Security-Policy` | `panel.ModernCSP` | pages du panneau (`Panel.renderPage`) |
| `Cache-Control` | `no-store` | pages du panneau, `/healthz` |

`ModernCSP` : `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self';
connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'`. Aucun
`unsafe-inline` ni `unsafe-eval` : le front utilise Alpine en version CSP. Seule exception, la page de la console :
`CSPWithStyleNonce` ajoute `'nonce-<128 bits>'` à `style-src` pour les `<style>` de xterm.js (jamais aux scripts).
Le test `TestModernPagesCSP` (`internal/panel/modern_test.go`) vérifie l'en-tête et l'absence de script en ligne,
d'attribut `on*` et d'attribut `style` dans les gabarits. Réponses particulières : contenu servi par le gestionnaire
de fichiers en `default-src 'none'; sandbox` (`internal/panel/filemanager.go`), réponses relayées de l'API en
`default-src 'none'; frame-ancestors 'none'; sandbox` sans `Set-Cookie` (`internal/panel/apirelay.go`), page Swagger
UI de `/api/docs/` avec sa propre politique (`internal/api/openapi.go`).

### 5.3 CSRF

- Formulaires : `form.New` ajoute le champ `<nom>[_token]`, HMAC-SHA256 de l'identifiant du formulaire sous la
  clé CSRF de la session (`Session.CSRFToken`) ; `Form.Submit` refuse un jeton absent ou faux
  (`internal/form/form.go`), comparaison `hmac.Equal` (`Session.ValidCSRF`, `TestCSRF`).
- Connexion : jeton `authenticate` contrôlé **avant** toute autre lecture (`Panel.loginSubmit`).
- Pages des modules : `PanelHost.ValidCSRF` (`internal/module/module.go`), utilisé par chaque POST du module Git.
- Gestionnaire de fichiers, conversion des droits, suppression d'un compte FTPS : jeton propre passé au
  JavaScript de la page (`internal/panel/filemanager.go`, `siteconversion.go`, `ftpaccounts.go`).
- Cookies `SameSite=Lax` en plus ; l'API et `/mcp` ne lisent aucun cookie (en-tête `Authorization` seul).

### 5.4 Limites de taille et délais

| Limite | Valeur | Code |
|---|---|---|
| Corps d'une requête du panneau | 4 Mio (`maxBody`), hors gestionnaire de fichiers, Adminer et import d'un dump (1 Gio, `maxDumpUpload`) | `panel.limitBody` (`TestBodyLimit`) |
| Formulaire de connexion | urlencodé seulement, borné (`maxLoginForm`), nom gardé tronqué | `Panel.loginSubmit` |
| Fichiers du gestionnaire | `app.file_manager_max_mb` (512 Mio par défaut, 1 à 4 096), un transfert à la fois par compte | `internal/panel/filemanager.go` |
| En-têtes | `server.max_header_bytes` (64 Kio par défaut, ≥ 4 096) | `internal/httpserver/server.go` |
| Délais | `read_header_timeout_secs` 10, `request_timeout_secs` 90 (lecture et écriture), `idle_timeout_secs` 120 | `config.Server`, `httpserver.Serve` |
| Commandes système | délai obligatoire (`Cmd.Timeout`), sortie bornée à 16 Mio (`MaxOutput`) | `system.Exec.Run` |
| Adresse de retour après connexion | chemin local seulement, longueur bornée (`maxTargetPath`) | `panel.safeTarget`, `panel.firewall` |

### 5.5 TLS

Le panneau sert lui-même HTTPS (`server.plain_http = ""`) : `tlsconf.Manager.ServerConfig` fixe TLS 1.2 minimum,
HTTP/2 puis HTTP/1.1, suites par défaut de Go ; certificat rechargé à chaud, certificat du domaine du panneau
présenté par SNI (`internal/tlsconf`). Mode `"dev"` : HTTP clair limité à la boucle locale (refus de
`config.Validate` sinon). Mode `"proxy"` : HTTP clair derrière un proxy, `server.trusted_proxies` obligatoire.

### 5.6 Adresse du client

`web.resolveClientIP` ne croit `X-Forwarded-For` que si la connexion vient d'un proxy de `trusted_proxies`, et
prend la première adresse non fiable en partant de la droite ; un en-tête mal formé ramène au pair direct.
`web.CloudflareClientIP` ne croit `CF-Connecting-IP` que pour une connexion venue d'une plage de Cloudflare et
s'il porte une seule adresse valide. Cette adresse sert au limiteur, au journal d'audit et à Login Protection.

## 6. Gestion des secrets

| Secret | Stockage | Protection | Code |
|---|---|---|---|
| `app_secret` | `/etc/w3panel/app_secret`, root:wpanel 0640, créé par `w3panel-setup` | refusé au démarrage s'il est lisible par tous ou vide ; jamais journalisé | `config.Config.LoadSecret` |
| Mots de passe des serveurs SQL, utilisateurs SQL des sites, SMTP, webhook, comptes ACME-DNS, secrets de la sauvegarde distante, clés SSH Git, secret TOTP des comptes, clés privées des certificats des sites, clé du compte ACME, identifiants des hébergeurs | base du panneau | chiffrés avec `app_secret` au format defuse v2 : PBKDF2-SHA256 (100 000 itérations), HKDF, AES-256-CTR, HMAC-SHA256 | `internal/secret/defuse.go`, `seal.go` |
| Mots de passe du panneau | table `user` | Argon2id (§2.1) | `internal/auth/password.go` |
| Identifiants de session | table `w3panel_session` | SHA-256 de l'identifiant | `internal/session` |
| Clés d'API, jetons MCP | base de l'API, table `w3panel_mcp_token` | SHA-256 du secret de 256 bits, montré une seule fois | `internal/api/apikey`, `internal/modules/mcp/token.go` |
| Jeton du relais de l'API | non stocké | HMAC-SHA256 de `app_secret` (`api.RelayToken`) | `internal/api/api.go` |
| Cookies des sessions anonymes | cookie | AES-256-GCM, clé dérivée de `app_secret` | `session.Store.SetSecret` |
| Basic auth des sites | `/etc/nginx/basic-auth/<domaine>` | SHA-512 crypt, sel aléatoire | `internal/htpasswd` |
| Comptes FTPS | `/etc/proftpd/w3panel-ftp.passwd` | bcrypt, écrit par `w3panel-root proftpd users` | `internal/rootop/ftpusers.go` |
| Jeton d'installation | `app.setup_token_file` | supprimé après la création du premier compte | `internal/panel/admincreation.go` |

Transmission : les secrets passent par **l'entrée standard** des commandes (`system.Cmd.Stdin`), jamais en argument
ni dans les messages d'erreur (`system.Error` ne contient ni les arguments ni l'entrée ; la simulation
`dry_run` journalise les arguments mais jamais l'entrée). Les identifiants SQL et la clé privée `age` d'une
restauration suivent ce chemin jusqu'aux scripts de `libexec` ([`../modules/doc_systeme-root.md`](../modules/doc_systeme-root.md) §8.2). Les secrets affichés une
seule fois (clé d'API, jeton MCP) ne sont plus lisibles ensuite ; `secret.Hint` et `secret.Tail` n'en montrent
qu'un indice.

## 7. Validation des entrées

- **Contraintes de formulaire** : `internal/validate` fournit les règles réutilisables (`NotBlank`, `MinLength`,
  `MaxLength`, `MaxBytes`, `Matches`, `Email`) et leurs messages ; elles sont appliquées par les cas d'usage, pas par
  le paquet lui-même.
- **Noms** : domaine `sitecreate.domainRe` (ASCII, Public Suffix List intégrée dans `internal/psl` pour le domaine
  enregistrable) ; compte de site `sitecreate.siteUserRe` de 6 à 12 caractères, noms réservés refusés ; bases et
  utilisateurs SQL `mysqladmin.nameRe` et `pgadmin.nameRe` (`^[a-z][-a-z0-9]+$`) ; comptes système
  `rootop.accountRe` et `system.userNameRe` (`^[a-z_][a-z0-9_-]{0,31}$`) ; version de PHP `^\d+\.\d+$` et liste
  fermée 5.6 à 8.5.
- **Chemins** : `system.CheckPath` refuse un chemin relatif, non canonique, avec `..`, la racine ou un dossier de
  premier niveau. Le gestionnaire de fichiers résout chaque chemin par `realpath -e -z` **sous le compte du site**
  puis vérifie `IsWithin(home, chemin)` (`filemanager.Manager.resolve`) ; une entrée visée (suppression, renommage)
  a son parent résolu et son dernier composant non suivi (`entryPath`).
- **Chemins sans liens** : `chowntree.Chown` ouvre le chemin une fois avec `openat2(RESOLVE_BENEATH |
  RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV)` puis travaille par descripteurs et appels `*at`,
  ignore les fichiers à plusieurs liens physiques (`TestChownRejectsEscapes`) ; même méthode pour la quarantaine de
  l'antivirus (`internal/rootop/antivirus.go`) et la partie root du module Git (`internal/modules/git/gitexec`) ;
  `os.Root` pour la purge du cache de pages (`internal/rootop/cache.go`).
- **Commandes** : aucune commande par un shell (§8, injection de commandes).
- **Langue** : paramètre `locale` accepté seulement s'il est dans la liste des 33 langues (`i18n.Known`).
- **Configuration** : `config.Validate` refuse toute clé TOML inconnue et contrôle chaque valeur (chemins absolus,
  URL HTTPS, bornes numériques).

## 8. Vulnérabilités courantes et mécanisme qui y répond

| Vulnérabilité | Mécanisme exact | Code |
|---|---|---|
| Injection de commandes | aucun `sh -c` : programme absolu d'une liste fermée, arguments séparés, environnement vidé (`PATH` fixe, `LC_ALL=C.UTF-8`), dossier `/`, NUL refusé ; `bash` seulement sous un compte de site, avec un script fixe | `system.Exec.validate`, `system.Exec.Run` |
| Traversée de chemin | `realpath` sous le compte du site + `IsWithin` ; dans le code root, `openat2` `RESOLVE_BENEATH` ; noms de comptes et de fichiers par expressions régulières ancrées | `internal/filemanager`, `internal/chowntree`, `internal/rootop/file.go` |
| Élévation par lien symbolique | ouverture sans suivre de lien côté root (`openat2`, `os.Root`, `os.Lstat`) ; dossiers cibles appartenant à root ; `fs.protected_symlinks` ; fichiers à liens physiques multiples ignorés ; jeton d'autologin lu par `Lstat` | `internal/chowntree`, `internal/rootop`, `packaging/sysctl/60-w3panel.conf`, `Panel.autologin` |
| Injection SQL | requêtes SQLite paramétrées (`?`) ; noms de tables et de colonnes interpolés seulement depuis des listes internes ; identifiants MariaDB entre `` ` `` doublés (`quoteIdent`) et jokers de `GRANT` échappés (`TestGrantEscapesWildcards`) ; noms SQL contraints par `nameRe` | `internal/store`, `internal/mysqladmin`, `internal/pgadmin`, `internal/sitesecurity/sitesecurity.go` |
| XSS | gabarits gonja avec échappement automatique (`cfg.AutoEscape = true`, `internal/view/view.go`), paramètres de traduction échappés (`TestTransParamsEscaped`) ; formulaires rendus avec `form.escapeHTML` ; CSP sans script en ligne (§5.2) ; fichiers des sites servis en `sandbox` | `internal/view`, `internal/form`, `internal/panel` |
| CSRF | jeton HMAC par formulaire et par session, `SameSite=Lax` (§5.3) | `internal/session`, `internal/form` |
| Fixation et vol de session | rotation à la connexion et à la MFA, cookie `__Host-` `HttpOnly`, identifiant haché en base, expiration | `internal/session` |
| Redirection ouverte | `safeTarget` (chemin local seulement) ; retour au `Referer` seulement s'il est sur le même hôte | `internal/panel/auth.go`, `Panel.denied` |
| SSRF | webhook des alertes : HTTPS seul, adresse **contrôlée à la connexion après résolution DNS** (`dialGuard`), privées, bouclage, lien local, CGNAT, réservées et tunnels refusés (`blockedPrefixes`), sans mandataire ni redirection ; dépôts Git distants contrôlés de même (`gitexec.PublicAddr`) ; PHP-FPM, console et commandes des sites privés de `169.254.0.0/16` et `fd00:ec2::254` par `IPAddressDeny` | `internal/alerts/webhook.go`, `internal/modules/git/gitexec/url.go`, `module.MetadataDeny` |
| Clickjacking | `X-Frame-Options: SAMEORIGIN`, `frame-ancestors 'self'` | `web.securityHeaders`, `panel.ModernCSP` |
| Force brute | limiteur à réservation préalable (§2.2), basic auth limitée, API limitée par adresse et par clé | `internal/auth/ratelimit.go`, `internal/api/limit.go` |
| Énumération de comptes | même erreur et même coût pour compte inconnu, désactivé ou mauvais mot de passe | `account.Service.Login` |
| Déni de service mémoire | hachages simultanés bornés, corps et en-têtes bornés, sorties de commandes bornées, sessions anonymes sans écriture en base | `auth.hashSlots`, `panel.limitBody`, `system.MaxOutput`, `internal/session` |
| Directives nginx dangereuses (vhost libre) | analyse lexicale comme nginx, liste de directives refusées (journaux hors du dossier de journaux du site, `include` hors liste, certificats d'un autre site, chemins temporaires, modules de script) ; `nginx -t` sous verrou avant rechargement | `internal/rootop/vhost.go`, `internal/rootop/nginxlex.go` |
| Vhost modifié par un jeton MCP, client compris | contrôle fermé avant celui de `w3panel-root` : jetons `{{…}}` inchangés et à leur place, lus avec le motif du rendu ; `listen` et `server_name` inchangés ; directives nouvelles prises dans une liste fermée, chemins dans le site, aucune nouvelle cible ; rien de ce que `{{settings}}` impose n'est levé ([`doc_modules-optionnels.md`](../modules/doc_modules-optionnels.md)) | `internal/vhostguard`, `rootop.Placement`, `TestRefusedChanges`, `TestUpdateVhost` |
| Fuite d'information | `/healthz` sans version ni détail d'erreur ; erreurs internes de l'API seulement au journal du service ; `system.Error` sans arguments | `web.healthHandler`, `internal/api`, `internal/system` |

## 9. Communications internes et externes

| Lien | Transport | Authentification |
|---|---|---|
| Panneau → `w3panel-api` (relais `/api/v1/`) | HTTPS sur la boucle locale | le panneau n'accepte que le pair qui présente la clé publique du certificat du panneau (`relayPeerKey`), retire cookies et en-têtes d'adresse du client, pose `X-Forwarded-For` et le jeton `api.RelayToken` ; pas de relais en HTTP clair (`internal/panel/apirelay.go`) |
| Panneau → Adminer | FastCGI sur socket Unix `/run/w3panel-adminer/php-fpm.sock` | groupe `w3panel-adminer` ; connexion automatique préparée par le panneau (`internal/adminer`, `internal/fastcgi`) |
| Panneau → ACME-DNS | API sur socket Unix `/run/w3panel-acmedns/api.sock` (0660) | groupe `w3panel-acmedns` |
| Modules externes → panneau | HTTP sur socket Unix `/run/w3panel/modcore.sock` (0666) | compte du processus (`SO_PEERCRED`) : seuls les comptes `w3panel-mod-*` passent, avant toute lecture ; permissions approuvées relues à chaque appel (`internal/extmodule/host`) |
| `w3panel-api` → panneau (routes des modules externes) | HTTP sur socket Unix `/run/w3panel/extapi.sock` (0600) | compte `wpanel` seulement (`SO_PEERCRED`) ; l'API a déjà vérifié la clé, la portée, le rôle, le site et le corps, le panneau relit le compte et l'état du module (`internal/extmodule/host/relay.go`) |
| nginx → panneau (accès MCP par le domaine d'un site) | HTTP sur socket Unix `/run/w3panel/site-mcp.sock` (0666) | compte `www-data` seulement (`SO_PEERCRED`), avant toute lecture ; adresse exacte `/mcp`, puis jeton du client du site. nginx pose l'adresse du client et l'identifiant du site, et vide `Cookie` (`internal/sitemcp`, `vhost.SiteMCPBlock`) |
| Sites → relais ClamAV | socket `/run/w3panel-clamav/clamd.sock` (groupe `w3panel-sites`) | seules les commandes d'analyse sont transmises (`internal/clamrelay`) |
| nginx → PHP-FPM, Redis, applications | sockets Unix par site | droits et groupe des sockets ; porte des applications tenue par root (`w3panel-app@.socket`) |
| Panneau → serveurs SQL | TCP ou socket ; certificat d'autorité suivi pour un serveur distant | compte du panneau (MariaDB) ou rôle `w3panel` (PostgreSQL, `scram-sha-256`) |
| Alertes | SMTP (TLS 1.2 minimum, `internal/alerts/smtp.go`, authentification PLAIN, LOGIN, XOAUTH2, OAUTHBEARER), webhook HTTPS signé | secrets chiffrés par `app_secret` |
| Let's Encrypt | HTTPS vers `app.acme_directory_url` (HTTPS imposé par `config.Validate`) | compte ACME |
| Contrôle de version | HTTPS vers `app.version_check_url` (vide : aucun appel) | aucune |
| Dépôts APT | sources deb822 avec `Signed-By` (`internal/repos`) | empreintes des clés principales comparées au catalogue (`repos.PrimaryFingerprints`) ; signatures vérifiées par APT |

`w3paneld` n'a aucun accès réseau (`PrivateNetwork=yes`, `IPAddressDeny=any`).

## 10. Journalisation des opérations sensibles

- **Journal d'audit du panneau** : table `event` (date, compte, rôle, nom d'événement, données JSON, adresse, agent),
  écrite par `account.RecordEvent` ; l'écriture ne suit pas l'annulation de la requête (bornée à 10 s). Noms
  d'événements constants dans le code (`LOGIN`, `USER_PASSWORD_CHANGE`, `USER_MFA_ENABLE`, `ADMIN_USER_UPDATE`,
  `SITE_DELETE`, `MODULE_ENABLE`, `MCP_TOKEN_REVOKED`…). Consultation : page des événements de l'administration,
  API avec la portée `events:read`. Purge : `w3panel db purge-events` (365 jours par la tâche cron).
- **Journal des requêtes de l'API** : table `api_audit` de la base de l'API (clé, méthode, chemin, statut, adresse,
  durée, identifiant de requête), rétention `api.audit_retention_days` (90 jours).
- **Page Logs** : export inscrit au journal d'audit (`LOGS_EXPORT`) ; droits, masquage et lecture sans chemin dans
  [doc_journaux.md](../modules/doc_journaux.md#10-sécurité).
- **Module MCP** : historique des appels de chaque jeton et événements `MCP_TOKEN_*` (`internal/modules/mcp/journal.go`).
- **Journal du service** : `slog` vers le journal systemd ; une ligne par requête (`web.accessLog` : adresse,
  méthode, chemin, statut, taille, durée, identifiant de requête) ; commandes système en niveau `debug` (nom, identité, code, durée, jamais les
  arguments hors simulation).

## 11. Limites et constats

Constats faits en vérifiant le code pour ce document :

- Le chiffrement des secrets en base protège une copie de la base sortie **seule** du serveur. Il ne protège ni d'un
  compte `wpanel` ou root compromis, ni d'une image complète du serveur : `app_secret` y est aussi. Les copies de la
  base faites avant la conversion gardent leurs secrets en clair (L398).
- Les **échecs** de connexion au panneau ne sont pas inscrits dans la table `event` (seul `LOGIN` réussi l'est) ; ils
  ne laissent qu'une ligne d'accès `POST /login` et l'état en mémoire du limiteur, perdu au redémarrage.
- La page Swagger UI de `/api/docs/` permet `style-src 'unsafe-inline'` (`internal/api/openapi.go`) ; le reste du
  panneau ne le permet pas.
- `Strict-Transport-Security` n'a ni `includeSubDomains` ni `preload` (choix du code, `web.securityHeaders`).

Limites connues déjà consignées dans [doc_limites-et-constats.md](../developpement/doc_limites-et-constats.md) :
L160 (portée `vhosts:write`), L162 (durcissement partiel des unités du panneau et de l'API), L243 et L245 (ce que peut
un compte `wpanel` compromis), L322 (shell du compte du site), L356 (`NoNewPrivileges` du PHP-FPM des sites), C12 et
Q3 (producteur des jetons d'autologin), L417 (ce que la signature des versions ne protège pas).

Versions signées : `SHA256SUMS` est signé en Ed25519 par une clé qui reste chez l'éditeur ; `w3panel-update` et le script
`install` refusent une version sans signature valable ([mise à jour](../installation/doc_installation.md#mettre-à-jour)).

## 12. Recommandations

Ces points ne sont pas implémentés ; ils sont proposés au vu des constats du §11.

- **Recommandation** : inscrire les échecs de connexion et les blocages du limiteur au journal d'audit, pour
  l'analyse après coup.
