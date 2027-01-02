# Modules externes : protocole

[English](../../en/modules/external-modules-protocol.md) · **Français**

> **Disponible à partir de la 0.60.0.** Où trouver le code : requêtes `/w3p/v1/*` du §3 dans `internal/extmanage`, pages et actions du §4 dans `internal/extpage` et `internal/panel/extpages.go`, §5 et §6 dans `internal/extmodule/host`, routes d'API du §7 dans `internal/api/routes/extmodules.go`.

Le fonctionnement d'ensemble, le manifeste, les permissions et le cycle de vie sont décrits dans [docs/fr/modules/doc_modules-externes.md](doc_modules-externes.md).

## Sommaire

1. [Transport](#1-transport)
2. [Règles communes](#2-règles-communes)
3. [Du panneau vers le module](#3-du-panneau-vers-le-module)
4. [Pages décrites en JSON](#4-pages-décrites-en-json)
5. [Du module vers le panneau : le socket des capacités](#5-du-module-vers-le-panneau--le-socket-des-capacités)
6. [Tâches](#6-tâches)
7. [Routes d'API](#7-routes-dapi)
8. [Erreurs et bornes](#8-erreurs-et-bornes)

## 1. Transport

HTTP/1.1 sur socket Unix, corps JSON dans les deux sens.

| Sens | Socket | Qui écoute | Qui peut s'y connecter |
|---|---|---|---|
| panneau → module | `/run/w3panel-mod-<id>/api.sock` | le module (descripteur 3, ouvert par systemd) | `wpanel` seul (0600) : le panneau et `w3panel-api` |
| module → panneau | `/run/w3panel/modcore.sock` | le panneau | les comptes `w3panel-mod-*`, reconnus par `SO_PEERCRED` |

Le module reçoit son socket déjà ouvert (activation par socket) : en Go, `net.FileListener(os.NewFile(3, "api.sock"))`. Le SDK du dépôt des modules le fait pour lui.

Le panneau déduit le module de l'UID du pair de `modcore.sock`. Il n'y a ni jeton ni secret à distribuer.

## 2. Règles communes

- Chaque requête porte `W3P-Protocol: 1`. Une version que l'autre côté ne comprend pas reçoit `PROTOCOL_UNSUPPORTED`.
- Les deux côtés **ignorent les champs JSON et les en-têtes inconnus**, ce qui permet d'ajouter sans rompre. Une rupture fait passer le protocole à la version 2 ; le panneau garde la version 1 pendant une période annoncée.
- Corps en `application/json; charset=utf-8`, UTF-8 valide, sans caractère de contrôle hors `\n` et `\t` dans les textes.
- Le panneau ne transmet jamais au module : un cookie, une clé d'API, le nom ou l'adresse e-mail du compte (sauf par `clients.read`), un secret du panneau.

**Contexte** transmis par le panneau sur chaque requête liée à un utilisateur :

| En-tête | Contenu |
|---|---|
| `W3P-Request-Id` | identifiant de la requête, à rendre au socket des capacités pour agir en son nom |
| `W3P-User-Id` | identifiant numérique du compte |
| `W3P-User-Role` | `admin`, `site_manager` ou `client` |
| `W3P-Locale` | langue de l'utilisateur (`fr`, `en`, `pt_BR`…) |
| `W3P-Source` | `panel` ou `api` |
| `W3P-Api-Key-Id` | identifiant de la clé d'API (source `api` seulement) ; `W3P-User-Id` vaut alors `0` si la clé n'a pas d'utilisateur (rôle `admin`) |
| `W3P-Site-Id`, `W3P-Site-Domain` | site d'une route d'API de site (§7) |

**Journal** : ce que le module écrit sur sa sortie va dans journald et dans la page Logs du panneau, service `module-<id>`. Une ligne JSON avec `level` et `msg` garde son niveau et ses autres champs ; toute autre ligne devient le message ([doc_journaux.md](doc_journaux.md)). Ne jamais y écrire de secret.

## 3. Du panneau vers le module

| Requête | Rôle |
|---|---|
| `GET /w3p/v1/hello` | poignée de main. Réponse : `{"protocol":1,"id":"dolibarr","version":"1.0.0"}`, qui doit correspondre au manifeste |
| `GET /w3p/v1/health` | état, demandé à l'affichage de la page Modules. Réponse : `{"status":"ok"}` ou `{"status":"degraded","text":"…"}` |
| `POST /w3p/v1/lifecycle` | `{"event":"installed"}`, `{"event":"upgraded","from":"1.0.0"}`, `{"event":"uninstalling","purge":false}` : le module prépare ou migre ses propres données dans son dossier, sous son compte |
| `GET /ui/<page>` | page décrite en JSON (§4) ; `?job=j_…` si une redirection a nommé une tâche (§4.3) |
| `POST /ui/<page>` | action d'un formulaire ou d'un bouton (§4.3) |
| `<MÉTHODE> /api/<chemin>` | route d'API déclarée dans le manifeste (§7) |

Délais : connexion en 2 s, réponse en 30 s. Au-delà, le panneau affiche « Module unavailable » et inscrit l'échec dans le journal.

## 4. Pages décrites en JSON

### 4.1 Réponse

```json
{
  "ui": 1,
  "title": "Create a Dolibarr Site",
  "blocks": [
    {"type": "alert", "level": "warning", "text": "No PostgreSQL server: MariaDB only."},
    {"type": "form", "id": "create", "submit": "Create", "fields": [
      {"type": "text", "name": "domainName", "label": "Domain Name", "required": true, "max": 253},
      {"type": "select", "name": "version", "label": "Version", "options": [{"value": "24.0.4", "label": "24.0.4"}], "value": "24.0.4"},
      {"type": "password", "name": "adminPassword", "label": "Admin Password", "help": "Leave empty to generate one."},
      {"type": "toggle", "name": "sendCredentials", "label": "Send the credentials to the client", "shows": ["client"]},
      {"type": "select", "name": "client", "label": "Client", "options": []}
    ]}
  ]
}
```

- Les textes sont du texte brut. Le panneau les échappe ; il n'y a pas de HTML.
- Les libellés sont déjà dans la langue de `W3P-Locale` : le module traduit lui-même, avec ses fichiers `lang/`.
- Un type de bloc ou de champ inconnu est ignoré et signalé dans le journal du panneau (il ne peut pas écrire dans celui du module). Un bloc connu mais mal formé fait refuser la page.
- La réponse a le statut 200. Tout autre statut, une page invalide ou un délai dépassé donne la page « Module unavailable » (503), et le détail va dans le journal du panneau.
- Un module a deux pages : celle que nomme sa carte (`route` du manifeste), à `/site/new/<id>`, et `installed`, à `/site/installed/<id>`. Les liens et les redirections ne mènent qu'à elles.

### 4.2 Blocs

| Bloc | Champs |
|---|---|
| `heading` | `text`, `level` (2 ou 3) |
| `text` | `text` |
| `alert` | `level` (`info`, `success`, `warning`, `danger` ; `info` par défaut), `text` |
| `badge` | `text`, `level` |
| `code` | `text` |
| `keyvalue` | `items` : `[{"label":…, "value":…}]` |
| `table` | `columns`, `rows` : `[{"cells":["…"], "actions":[bouton, …]}]` ; une cellule par colonne, `actions` facultatif (5 boutons au plus) |
| `form` | `id`, `fields`, `submit` |
| `button` | `action`, `label`, `value` et `confirm` (facultatifs) ; `value` est signée par le panneau et revient telle quelle au module, dans `values.value` |
| `link` | `page`, `label` : une page du même module seulement |
| `progress` | `job` : identifiant d'une tâche (§6) ; le panneau la suit, puis relit la page à la fin. Le module y montre alors le résultat |
| `secret` | `job`, `name`, `label` (facultatif) : un secret du résultat de la tâche, montré une fois, au compte qui l'a lancée |

Champs de formulaire : `text`, `email`, `password`, `number`, `textarea`, `select`, `checkbox`, `toggle`. Chacun a `name`, `label`, et selon le type `value`, `required`, `max`, `min`, `options`, `help`, `shows` (pour `toggle` : noms des champs montrés quand la case est cochée).

- `number` : un entier ; `min` et `max` le bornent. Pour un texte, ce sont des longueurs (1 000 caractères par défaut, 20 000 pour `textarea`).
- Un champ montré par un `toggle` décoché n'est ni exigé, ni contrôlé, ni transmis. Un `toggle` ne montre pas un autre `toggle`, et un champ n'est montré que par un seul.
- La valeur d'un champ `password` donnée par le module est ignorée, et ce champ n'est jamais remontré.

### 4.3 Actions

1. Le panneau dessine le formulaire avec son jeton CSRF et un champ caché qui contient la **définition signée** du formulaire : module et version, page, identifiant, noms, types, bornes et choix des champs, utilisateur, durée (12 h). La signature est un HMAC tiré du secret de l'application.
2. À l'envoi, le panneau vérifie le jeton, la signature, les droits de l'utilisateur, puis convertit chaque valeur selon son type. Un champ non déclaré est refusé. Une valeur refusée (obligatoire, trop longue, hors choix…) remontre le formulaire avec la saisie, sauf les mots de passe : le module ne reçoit que des valeurs valides.
3. Il transmet au module `POST /ui/<page>` :

   ```json
   {"action": "create", "values": {"domainName": "erp.exemple.fr", "version": "24.0.4", "sendCredentials": true}}
   ```

4. Le module répond par une page (par exemple le formulaire avec ses erreurs) ou par une redirection :

   ```json
   {"redirect": "installed", "job": "j_…", "flash": {"level": "success", "text": "The site is being created."}}
   ```

   `job` est facultatif : la page visée le reçoit dans `?job=`.

   Erreurs par champ : `{"ui":1, …, "errors": {"domainName": ["This domain is already used."]}}`. Le panneau remet alors la saisie, sauf les mots de passe.

## 5. Du module vers le panneau : le socket des capacités

HTTP sur `/run/w3panel/modcore.sock`, en JSON, avec l'en-tête `W3P-Protocol: 1`. Le module est reconnu par le compte de son processus (`SO_PEERCRED`) ; tout autre compte est coupé avant la lecture. Chaque appel est vérifié (module activé, permission approuvée, site du module, tâche en cours). Vont au journal d'audit : une tâche ouverte ou finie, un site créé ou retiré, une base créée, du SQL lancé (sans son texte), une archive déposée, un script PHP lancé (son nom, sans ses arguments), un client rattaché, un e-mail envoyé (son sujet) et `audit.write`. Les lectures et les écritures de fichiers n'y vont pas.

| Requête | Permission |
|---|---|
| `GET /v1/server` | `server.read` |
| `GET /v1/php` | `server.php.read` : `[{"version":"8.4","extensions":["curl","gd",…]}]` |
| `GET /v1/databases/servers` | `databases.servers.read` : `[{"engine":"mysql","version":"11.8"}]` |
| `GET /v1/clients` | `clients.read` (requête d'un administrateur, avec `W3P-Request-Id`) |
| `POST /v1/fetch` | `net.fetch` : `{"url":"https://api.github.com/repos/Dolibarr/dolibarr/releases"}` → `{"status":200,"contentType":"application/json","body":"…"}` ; port 443, texte ou JSON, 1 Mio et 10 s au plus, redirections non suivies, adresses privées refusées |
| `POST /v1/jobs` | ouvre une tâche (§6), avec `W3P-Request-Id` |
| `POST /v1/sites` | `sites.create` : `{"domainName":…, "siteUser":…, "phpVersion":…, "vhostTemplate":"Dolibarr", "login":{"sshKeys":…, "password":…, "ftpPassword":…}}` → `{"id":12, "domainName":…, "siteUser":…, "phpVersion":…, "home":…, "directory":…, "rootDirectory":…}` ; le modèle doit être dans `vhost_templates` |
| `POST /v1/sites/check` | `sites.create`, sans tâche mais avec `W3P-Request-Id`, pendant une action : même corps que `POST /v1/sites`, mêmes contrôles, rien n'est créé → `{"fields":{"domainName":["…"]}}`, vide si le site peut être créé. À appeler avant d'ouvrir la tâche, pour montrer les refus sous les champs ; la création refait les contrôles |
| `POST /v1/sites/{id}/databases` | `site.databases.create` : `{"engine":"mysql","dbPrefix":"dolidb","userPrefix":"dolius"}` (préfixes de 4 à 8 lettres) → `{"engine":…, "name":"dolidb01", "host":…, "port":3306, "user":"dolius01", "password":…}` |
| `POST /v1/sites/{id}/databases/{name}/execute` | `site.databases.execute` : `{"sql":"…"}` → `{"rows":3}` |
| `POST /v1/sites/{id}/archive` | `site.archive.deploy` : `{"url":…, "sha256":…, "dir":"", "strip":1}` → `{"sha256":…}`, l'empreinte calculée ; sans `sha256`, elle est à mémoriser par le module ; différente : 422 `CHECKSUM_MISMATCH`, rien n'est extrait |
| `GET`, `PUT`, `DELETE /v1/sites/{id}/files/{chemin}` | `site.files.read`, `site.files.write` ; `GET` rend `{"content":"<base64>"}` ; `PUT` avec `{"content":"<base64>","mode":"640"}` crée les dossiers manquants ; `DELETE …?recursive=true` pour un dossier |
| `POST /v1/sites/{id}/chmod` | `site.files.write` : `{"path":…, "mode":"400"}`, ou `{"path":…, "recursive":true, "dirs":"750", "files":"640"}` |
| `POST /v1/sites/{id}/php` | `site.php.run` : `{"dir":"htdocs/install", "script":"step1.php", "args":[…], "timeout":120}`, avec le PHP du site → `{"exitCode":0, "output":"…"}` (les 64 derniers Kio) ; un code autre que 0 n'est pas une erreur de l'appel |
| `POST /v1/sites/{id}/client` | `sites.assign` : `{"clientId":12}` |
| `POST /v1/sites/{id}/mail` | `mail.send` : `{"subject":…, "text":…}`, au client rattaché ; `mailReady` de `GET /v1/server` dit si le panneau peut envoyer |
| `POST /v1/audit` | `audit.write` : `{"name":"SITE_CREATE","data":{…}}`, inscrit sous le nom `EXT_<ID>_SITE_CREATE` (4 Kio au plus) |

`{id}` est un site créé par la tâche en cours ; tout autre donne 404 `NOT_MODULE_SITE`. Une seule requête à la fois par tâche (409 sinon). Les chemins `{chemin}`, `path` et `dir` sont relatifs à `directory`, le dossier du site ; le cœur refuse `..`, les chemins absolus et les liens qui sortent du dossier.

Les arguments d'un script PHP se lisent dans la liste des processus et dans le journal de `sudo` : un mot de passe passe par un fichier en `600`, supprimé ensuite.

Tout appel marqué « tâche » au §8 de [doc_modules-externes.md](doc_modules-externes.md#8-permissions) porte `W3P-Job-Id`.

Erreurs : `{"error":{"code":"INVALID","message":"…","fields":{"domainName":["…"]}}}`. `fields` n'est donné que pour un site refusé (422) : messages traduits dans la langue de l'utilisateur, à remettre tels quels dans `errors`. `POST /v1/sites` peut répondre ce 422 même après un `POST /v1/sites/check` sans erreur : le domaine ou le compte vient d'être pris par une autre création. Au-delà de 60 appels par seconde, le module reçoit 429.

## 6. Tâches

| Requête | Rôle |
|---|---|
| `POST /v1/jobs` (avec `W3P-Request-Id`) | ouvre une tâche : `{"name":"site.create","label":"erp.exemple.fr"}` → `{"id":"j_…"}` |
| `POST /v1/jobs/{id}/progress` | `{"step":3,"steps":11,"text":"Downloading Dolibarr 24.0.4"}` |
| `POST /v1/jobs/{id}/finish` | `{"result":{…},"secrets":{"password":"…"}}` ou `{"error":{"code":"…","text":"…"}}` |

- Une tâche ne s'ouvre que pendant une **action** (formulaire, bouton, ou requête d'API autre que `GET`) d'un administrateur ou d'un gestionnaire, jamais à l'affichage d'une page. Un module en a 4 en cours au plus.
- Elle dure 1 h au plus. Passé ce délai, si le processus qui l'a ouverte s'arrête ou si le panneau redémarre, le cœur la marque en échec.
- Les droits de l'utilisateur sont relus à chaque appel : un compte désactivé ou rétrogradé ne peut plus rien faire par une tâche déjà ouverte, sauf la déclarer en échec. Pour une tâche lancée par l'API, la clé doit aussi être toujours valable.
- **Une tâche en échec voit ses sites retirés par le cœur** (sites créés par `POST /v1/sites` pendant cette tâche, avec leurs bases et leur compte).
- Les `secrets` sont chiffrés dès leur réception. Ils sont rendus une fois, puis effacés : au bloc `secret` de la page qui suit la tâche, ou à `GET /api/v1/jobs/{id}` pour la clé d'API qui l'a lancée. Ils sont effacés au bout de 24 h s'ils ne sont jamais lus. 10 au plus, de 1024 caractères.
- La tâche, sans les secrets, est gardée 30 jours après sa fin.

## 7. Routes d'API

Une route déclarée dans le manifeste :

```json
{"method": "POST", "path": "sites", "scope": "write", "min_role": "site_manager", "summary": {"en": "Create a site"}, "schema": {"type": "object", "…": "…"}}
```

devient `POST /api/v1/modules/<id>/sites` ; avec `"site": true`, `/api/v1/sites/{site}/<id>/sites`. `w3panel-api` :

1. vérifie la clé, la portée `<id>:write`, le rôle minimal et l'état du module ;
2. vérifie le corps contre `schema` (JSON Schema réduit : `type` (`object`, `string`, `integer`, `number`, `boolean`), `description`, `properties`, `required`, `enum`, `maxLength`, `minLength` ; 5 niveaux). Un champ hors du schéma est refusé. Une route sans `schema`, donc tout `GET`, ne prend pas de corps ;
3. transmet `POST /api/sites` au module, par le panneau, avec le contexte du §2 ;
4. rend la réponse du module : `200` (`{"data":…}`), `202` (`{"job":"j_…"}`), `404`, `422` (`{"errors":{"champ":["…"]}}`), avec la forme de l'API. La tâche d'un `202` doit avoir été ouverte par cette clé. Toute autre réponse donne 502 `MODULE_ERROR`.

Un manifeste est refusé si un schéma a un mot-clé inconnu, ou si deux routes ne se départagent pas (`a/{x}` et `{y}/b`). `summary` (facultatif, anglais obligatoire) est le titre de la route dans Swagger.

## 8. Erreurs et bornes

Forme des erreurs dans les deux sens : `{"error":{"code":"PERMISSION_DENIED","message":"…"}}`, avec le statut HTTP.

| Code | Sens |
|---|---|
| `PROTOCOL_UNSUPPORTED` | version de protocole non comprise |
| `PERMISSION_DENIED` | permission absente, non approuvée, ou rôle insuffisant |
| `NOT_MODULE_SITE` | le site n'a pas été créé par la tâche en cours |
| `CHECKSUM_MISMATCH` | l'archive n'a pas l'empreinte attendue |
| `JOB_REQUIRED` | appel marqué « tâche » sans tâche en cours |
| `HOST_NOT_ALLOWED` | hôte absent du manifeste |
| `NOT_FOUND`, `INVALID`, `TOO_LARGE`, `RATE_LIMITED`, `UNAVAILABLE`, `INTERNAL` | sens habituel |

| Borne | Valeur |
|---|---|
| page JSON | 1 Mio, 200 blocs, 1 000 lignes de tableau, 100 champs par formulaire, 500 choix par liste |
| corps d'une requête | 1 Mio (8 Mio pour un fichier) |
| connexion, réponse | 2 s, 30 s |
| tâche | 1 h |
| appels au socket des capacités | 60 par seconde et par module |
| `net.fetch` | 1 Mio, 10 s |
| archive | 200 Mio |
| `site.php.run` | 10 min |
