# Module Advanced Proxy

[English](../../en/modules/advanced-proxy.md) · **Français**

Le module `advproxy` fait d'un proxy inverse un **proxy avancé** : son vhost n'est plus écrit à la main, il est rendu par le module à partir d'un document JSON contrôlé. C'est un [module optionnel](doc_modules-optionnels.md) compilé dans W3Panel, désactivé par défaut.

Cette version règle le **routage** : règles par domaine et par chemin, réécriture du chemin, en-têtes, nom annoncé au backend, préréglages HTTP, WebSocket, SSE et gRPC. Un groupe a encore un seul backend, et le cache est coupé (voir [Limites](#12-limites)).

## Sommaire

1. [Activer le module](#1-activer-le-module)
2. [Créer un proxy avancé](#2-créer-un-proxy-avancé)
3. [Convertir un proxy inverse existant](#3-convertir-un-proxy-inverse-existant)
4. [Ce qui change sur le site](#4-ce-qui-change-sur-le-site)
5. [Règles (onglet Routing)](#5-règles-onglet-routing)
6. [Groupes (onglet Load Balancing)](#6-groupes-onglet-load-balancing)
7. [Rendre le site au cœur](#7-rendre-le-site-au-cœur)
8. [Droits](#8-droits)
9. [Le document](#9-le-document)
10. [Le vhost et le journal d'accès](#10-le-vhost-et-le-journal-daccès)
11. [Fonctionnement interne](#11-fonctionnement-interne)
12. [Limites](#12-limites)

## 1. Activer le module

Un administrateur active le module dans la page **Modules**. En ligne de commande :

```sh
wpanelctl module:enable --name=advproxy
```

Le module ne demande aucun programme de plus : il utilise le nginx de la distribution.

Une fois activé, il ajoute une carte à la page **Créer un site** et une liste de sites à cocher dans la page Modules. Il n'a pas d'interrupteur « Enable on new sites » : aucun site ne lui est confié d'office.

Le module ne se désactive pas tant qu'il tient le vhost d'un site : décochez d'abord ses sites.

## 2. Créer un proxy avancé

La carte **Create an Advanced Proxy** ouvre le formulaire de création d'un proxy inverse, à l'adresse `/site/new/advproxy`. Le champ de l'adresse s'appelle « First Backend Url ».

Le site est créé par le cœur, comme un proxy inverse simple, puis confié au module. Si le module ne peut pas le prendre, le site reste un proxy inverse simple et un avertissement le dit ; le motif est au journal d'audit (`moduleError`).

## 3. Convertir un proxy inverse existant

Dans la page Modules, cochez le site dans la liste du module. Seuls les proxys inverses ont une case. En ligne de commande :

```sh
wpanelctl module:site:enable --name=advproxy --domainName=app.example.com
```

Cocher un site fait trois choses, ensemble ou pas du tout :

1. un document est tiré de l'adresse du site : un groupe, un backend, la règle du chemin `/` ;
2. le vhost rendu par le module remplace celui du site, passe le contrôle de root et `nginx -t`, puis nginx est rechargé ;
3. le modèle du site, la case du site et le document sont enregistrés dans une seule transaction.

Un refus de nginx, un rechargement en échec ou une erreur de la base remettent le vhost d'avant : le site reste un proxy inverse simple, et la page le dit, site par site. Un site refusé n'empêche pas les autres.

Le site converti sert la même chose qu'avant : mêmes directives, dans le même ordre. Seuls changent le format du journal d'accès et l'écriture du port par défaut.

Ne sont pas convertis :

| Cas | Message |
|---|---|
| le vhost en service n'est plus celui d'un proxy inverse simple (modifié à la main, issu d'une ancienne version ou d'un modèle `ReverseProxy` personnalisé) | « The vhost of this site is not the default vhost of a reverse proxy… » |
| l'adresse porte des arguments (`?`), un identifiant ou un chemin hors de `[A-Za-z0-9._~/-]` | « The address of this reverse proxy carries arguments, credentials or unusual characters… » |
| le backend est désigné par un nom et le serveur n'a aucun serveur DNS dans `/etc/resolv.conf` | « No DNS server is known on this server… » |

Un commentaire ou un retrait ajouté à la main ne compte pas : la comparaison porte sur les directives.

## 4. Ce qui change sur le site

| Élément | Proxy inverse simple | Proxy avancé |
|---|---|---|
| onglet **Vhost** | éditeur | lecture seule, pour tous ; l'enregistrement est refusé par le panneau, l'API et le point d'entrée MCP |
| **Paramètres**, adresse du proxy | champ modifiable | une carte renvoie à l'onglet Routing |
| onglet **Routing** | absent | les règles : tableau et formulaire |
| onglet **Load Balancing** | absent | les groupes et leur backend : cartes et formulaire |
| onglet **Cache** | absent | dit que le cache est coupé |
| journal d'accès | format `w3panel` | format `w3panel_proxy` |

Le reste est inchangé et reste géré par le cœur : domaines associés, certificats, protection (basic auth, adresses et robots bloqués, pare-feu applicatif, limite des connexions), suspension, journaux. Ces protections sont écrites au niveau du bloc `server` : elles valent pour toutes les règles.

## 5. Règles (onglet Routing)

Une règle dit : pour ce domaine et ce chemin, envoyer les requêtes vers ce groupe. L'onglet montre le tableau des règles (domaine, chemin, groupe, préréglage) et, pour un administrateur ou un gestionnaire de sites, le formulaire d'une règle.

Un proxy a de 1 à 20 règles. Deux règles n'ont jamais le même domaine et le même chemin.

### 5.1 Les quatre champs

| Champ | Valeur |
|---|---|
| **Domain** | « All domains », ou un des domaines servis par le site : le domaine principal et les domaines associés qui servent le site. Un domaine associé qui redirige n'est pas proposé. Les domaines s'ajoutent dans la carte Domains de l'onglet Paramètres |
| **Path** | préfixe de chemin : `/` suivi de lettres, chiffres, `.`, `-`, `_`, `~` et `/`, 200 caractères au plus ; ni `//` ni `..`. Une barre finale saisie est retirée |
| **Group** | un des groupes de l'onglet Load Balancing |
| **Preset** | HTTP, WebSocket, SSE ou gRPC (voir 5.4) |

Le chemin vaut **par segments** : `/api` vaut pour `/api`, `/api/` et `/api/users`, pas pour `/apitest`. La casse compte.

### 5.2 La règle qui sert une requête

1. Parmi les règles **du domaine demandé** dont le chemin vaut pour la requête, celle au chemin le plus long.
2. Sinon, parmi les règles **de tous les domaines**, celle au chemin le plus long.

Une règle propre à un domaine passe donc avant une règle commune, même de chemin plus long. La **règle par défaut** (tous les domaines, chemin `/`) répond quand aucune autre ne vaut : elle ne se supprime pas, et son domaine et son chemin ne changent pas.

Exemple, avec les règles `/` → Application, `/api` → API et `api.example.com` + `/` → Service :

| Requête | Règle |
|---|---|
| `www.example.com/page` | `/` |
| `www.example.com/api/users` | `/api` |
| `api.example.com/page` | `api.example.com` + `/` |
| `api.example.com/api/users` | `api.example.com` + `/` : la règle du domaine passe avant `/api` |

`Config.Match` est cette règle, et le vhost rendu la suit (`TestRenderFollowsMatch`).

### 5.3 Sous « Advanced »

**Path sent to the backend.** Pour la règle `/api` et la requête `/api/users?x=1` :

| Choix | Le backend reçoit |
|---|---|
| Keep the path | `/api/users?x=1` |
| Remove the path of the rule | `/users?x=1` |
| Replace the path of the rule, par `/v2` | `/v2/users?x=1` |

Le chemin de remplacement d'une règle autre que `/` ne finit pas par une barre. La règle du chemin `/` n'a pas de préfixe à retirer ; son remplacement prend la place de la barre de tête (`/app/` : `/page` devient `/app/page`), comme un proxy inverse simple dont l'adresse porte un chemin ; le formulaire ajoute la barre finale qui manque.

**Name given to the backend.** Vide : le backend reçoit le nom demandé par le visiteur. Rempli (un nom d'hôte) : ce nom part dans l'en-tête `Host` et, vers un groupe en HTTPS, comme nom TLS. `X-Forwarded-Host` garde le nom demandé par le visiteur.

**Headers.** Dix lignes au plus ; une ligne vide est ignorée.

| Action | Effet |
|---|---|
| Send to the backend | l'en-tête part vers le backend avec cette valeur, à la place de celle du visiteur |
| Remove from the response | l'en-tête du backend n'est pas rendu au visiteur |
| Add to the response | l'en-tête et sa valeur sont ajoutés à la réponse, quel que soit son code |

- Nom : 1 à 64 lettres, chiffres et tirets.
- Valeur : 1 à 256 caractères imprimables de l'ASCII, sans `"`, `\`, `$`, `;`, `{` ni `}`.
- Refusés, parce que W3Panel les écrit lui-même ou qu'ils fixent le découpage des messages : `Host`, `Connection`, `Upgrade`, `X-Real-IP`, `Content-Length`, `Transfer-Encoding` et toute la famille `X-Forwarded-*`.
- Deux lignes ne font pas la même chose au même en-tête.
- Une règle qui ajoute un en-tête à la réponse garde les trois en-têtes de sécurité du site (`X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options`), sauf celui qu'elle fixe elle-même.

### 5.4 Préréglages

| Préréglage | Délais d'envoi et de réponse | Particularité |
|---|---|---|
| HTTP | 60 s | pages et appels d'API |
| WebSocket | 3600 s | connexions longues |
| SSE | 3600 s | mise en tampon coupée : chaque événement part dès qu'il arrive |
| gRPC | 3600 s | `grpc_pass`, sur HTTP/2 ; le chemin n'est jamais réécrit |

Le délai de connexion au backend est de 60 s dans les quatre cas. Un site converti reçoit le préréglage WebSocket : il garde les délais de 3600 s du proxy inverse simple.

### 5.5 Enregistrer

Chaque envoi du formulaire passe par le même chemin que la conversion : le document entier est contrôlé, le vhost rendu, passé au contrôle de root et à `nginx -t`, puis nginx est rechargé. Un refus ne change rien : la page revient avec le formulaire tel qu'il a été envoyé et le motif (réponse 422).

**Domaine retiré du site.** Une règle dont le domaine n'est plus servi par le site reste écrite, sans effet ; le tableau la signale (« No longer a domain of this site »). Tant qu'elle est là, tout enregistrement est refusé : changez son domaine ou supprimez-la.

## 6. Groupes (onglet Load Balancing)

Un groupe rassemble les backends qui rendent le même service ; les règles envoient vers un groupe. Un proxy a de 1 à 10 groupes, et un groupe a aujourd'hui **un seul backend**.

| Champ | Valeur |
|---|---|
| **Name** | libellé montré dans les règles : 1 à 40 lettres, chiffres, espaces, `.`, `-` et `_` |
| **Protocol** | HTTP ou HTTPS, parlé au backend. Une règle gRPC parle gRPC par-dessus, chiffré avec HTTPS |
| **Backend address** | adresse IPv4 ou IPv6, ou nom d'hôte. Un nom est résolu à chaque requête : nginx se charge même si le nom est introuvable |
| **Port** | 1 à 65535 |

L'adresse passe le même contrôle que celle d'un proxy inverse simple (`siteops.ValidateReverseProxyURL` : adresses de lien local et ports du panneau refusés). Un groupe cité par une règle ne se supprime pas : changez ou supprimez la règle d'abord.

## 7. Rendre le site au cœur

Décocher le site (page Modules, ou `wpanelctl module:site:disable`) en refait un proxy inverse simple :

- son vhost est celui du modèle `ReverseProxy` de la table des modèles, comme pour un site créé aujourd'hui ;
- son adresse est celle du backend du groupe de la règle par défaut, suivie de son chemin de remplacement. Les autres règles ne sont plus servies ;
- son bloc de redirection `www` est gardé ;
- le document reste en base. La page Modules signale le site par la pastille « Data ».

Recocher le site repart de son adresse : le document gardé passe en document précédent.

## 8. Droits

| Rôle | Lire les onglets | Modifier |
|---|---|---|
| Administrateur | oui | oui |
| Gestionnaire de sites | oui | oui |
| Client (rôle Utilisateur) du site | oui, avec une mention de lecture seule | non |

La règle est appliquée dans le module (`Module.Save` refuse tout autre rôle, code `read_only`), pas seulement dans les pages : un Client ne reçoit aucun formulaire, et un envoi fait à la main est refusé sans rien changer. Sur un proxy avancé, un Client ne change plus l'adresse du proxy dans Paramètres.

Confier un site au module ou le lui reprendre est réservé aux administrateurs (page Modules) et à root (`wpanelctl`).

## 9. Le document

Un document JSON par site, table `w3panel_advproxy_site` (colonnes `document`, `previous`, `updated_by`). Exemple :

```json
{"version":1,
 "groups":[{"id":"g1","name":"Application","scheme":"http","method":"round_robin",
            "backends":[{"host":"10.0.0.5","port":8080,"weight":1,"role":"active"}]},
           {"id":"g2","name":"API","scheme":"https","method":"round_robin",
            "backends":[{"host":"backend.example.com","port":8443,"weight":1,"role":"active"}]}],
 "rules":[{"domain":"","path":"/","group":"g1","preset":"websocket","rewrite":{"mode":"keep"}},
          {"domain":"","path":"/api","group":"g2","preset":"http","rewrite":{"mode":"strip"},
           "host":"backend.example.com",
           "headers":[{"action":"send","name":"X-Site","value":"main"},
                      {"action":"remove","name":"Server"}]}]}
```

| Champ | Valeurs acceptées |
|---|---|
| `version` | `1` |
| `groups` | 1 à 10 groupes |
| `groups[].id` | `g1` à `g999` ; jamais saisi |
| `groups[].name` | libellé de 40 caractères au plus ; il n'entre pas dans le vhost |
| `groups[].scheme` | `http`, `https` |
| `groups[].method` | `round_robin` |
| `groups[].backends` | un seul backend |
| `backends[].host` | adresse IPv4 ou IPv6, ou nom d'hôte en minuscules |
| `backends[].port` | 1 à 65535 |
| `backends[].weight`, `role` | `1`, `active` |
| `rules` | 1 à 20 règles, dont la règle par défaut (`domain` vide, `path` `/`) ; pas deux règles de même domaine et de même chemin |
| `rules[].domain` | vide, ou nom de domaine en minuscules, avec au moins un point ; à l'enregistrement, un des domaines servis par le site |
| `rules[].path` | `/` suivi de `[A-Za-z0-9._~/-]`, 200 caractères au plus, sans `//` ni `..`, sans barre finale (sauf `/`) |
| `rules[].group` | identifiant d'un groupe du document |
| `rules[].preset` | `http`, `websocket`, `sse`, `grpc` |
| `rules[].rewrite` | `keep` ; `strip` (pas sur `/`) ; `replace` avec `to`, un chemin de même forme, sans barre finale hors de la règle `/`. Une règle `grpc` garde `keep` |
| `rules[].host` | absent, ou nom d'hôte en minuscules |
| `rules[].headers` | 10 lignes au plus : `action` (`send`, `remove`, `add`), `name`, `value` (absente pour `remove`) |

Un champ inconnu, un texte après le document ou un document de plus de 64 Kio sont refusés. Chaque refus désigne la valeur en cause (`rules[1].headers[0].value`).

Rien de ce qui entre dans le vhost ne vient tel quel d'une saisie : adresses, ports, chemins, noms et valeurs d'en-têtes sont contrôlés par une expression stricte, le reste est pris dans des listes fermées. Une valeur d'en-tête ne peut ni fermer la chaîne où elle est écrite, ni nommer une variable de nginx.

`Config.Sort` range les règles à l'enregistrement (règles communes d'abord, puis par domaine, puis par chemin) : le même ensemble de règles donne le même document. Les champs `host` et `headers` sont absents quand ils sont vides : un document d'avant ces champs garde son sens et son vhost, à l'octet près.

## 10. Le vhost et le journal d'accès

Le module rend les blocs `server` du site avec les jetons du cœur (`{{server_name}}`, `{{root}}`, certificat, `{{nginx_error_log}}`, `{{settings}}`) et deux jetons réservés aux proxys inverses :

| Jeton | Rendu |
|---|---|
| `{{proxy_access_log}}` | `access_log /var/log/w3panel/nginx/<compte>/access.log w3panel_proxy;` |
| `{{proxy_resolver}}` | `resolver <serveurs DNS> valid=30s;` ; vide sans serveur DNS |

Dans le modèle enregistré du site, le rendu du module est précédé du bloc de redirection `www` du site, s'il en a un, et d'une ligne de commentaire (`module.ProxyMarker`) :

```nginx
# W3Panel module advproxy: this vhost is generated. Changes made by hand are not kept.
```

### 10.1 Deux formes

**Aucune règle propre à un domaine** : une location par règle. La règle par défaut est `location /`, comme dans un proxy inverse simple ; une autre règle est une location par expression ancrée, écrite du chemin le plus long au plus court, ordre dans lequel nginx les essaie :

```nginx
  # Rule /api: group g2.
  location ~ ^/api(/|$) {
    rewrite ^/api/?(.*)$ /$1 break;
    proxy_pass http://10.0.0.6:9000;
    …
  }
```

**Au moins une règle propre à un domaine** : le nom demandé compte. Le site garde un seul bloc `server` : les protections du cœur, écrites à ce niveau, restent communes à tous les domaines. Pour chaque chemin où la règle dépend du domaine, une table `map` du niveau du fichier donne la règle de chaque domaine ; la location du chemin y renvoie, et chaque règle est écrite une fois, dans une location nommée :

```nginx
# Advanced Proxy: rule of each domain for the path /.
map $host $advproxy_7_1 {
  default r1;
  api.example.com r2;
}

server {
  …
  # Path /: to the rule of the domain.
  location / {
    recursive_error_pages on;
    error_page 418 = @advproxy_$advproxy_7_1;
    return 418;
  }

  # Rule /: group g1.
  location @advproxy_r1 { proxy_pass http://10.0.0.5:8080; … }

  # Rule api.example.com/: group g2.
  location @advproxy_r2 { proxy_pass http://10.0.0.6:9000; … }
}
```

`return 418` suivi de `error_page 418 = @…` est le renvoi de nginx vers une location nommée : méthode, corps et adresse de la requête sont gardés, et le code 418 ne sort jamais. Le nom de la variable porte l'identifiant du site (`$advproxy_<site>_<n>`) : il est unique sur le serveur. `rN` est le rang de la règle dans le document.

### 10.2 Cible et réécriture

| Règle | Backend | Forme |
|---|---|---|
| `/`, sans remplacement | adresse IP, ou `localhost` | `proxy_pass http://10.0.0.5:8080;` |
| `/`, remplacement `/app/` | adresse IP | `proxy_pass http://10.0.0.5:8080/app/;` ; dans une location nommée : `rewrite ^/(.*)$ /app/$1 break;` puis `proxy_pass` sans chemin |
| `/`, remplacement `/base/` | nom d'hôte | `{{proxy_resolver}}` puis `proxy_pass https://backend.example.com:8443/base$request_uri;` |
| autre chemin, « retirer » | adresse IP | `rewrite ^/api/?(.*)$ /$1 break;` puis `proxy_pass http://10.0.0.6:9000;` |
| autre chemin, « remplacer » par `/v2` | adresse IP | `rewrite ^/api(/.*)?$ /v2$1 break;` puis `proxy_pass` sans chemin |
| autre chemin | nom d'hôte | `{{proxy_resolver}}`, `set $advproxy_backend "backend.example.com:8443";`, puis `proxy_pass https://$advproxy_backend;` |

Un nom d'hôte est toujours résolu à la requête, jamais au chargement de nginx, où un nom introuvable bloquerait tous les sites du serveur. Le chemin d'une règle est protégé (`regexp.QuoteMeta`) avant d'entrer dans une expression.

Une règle qui garde le chemin l'envoie tel qu'il a été reçu. Une règle qui le réécrit envoie le chemin décodé puis recodé par nginx : `%20` reste `%20`, `%2F` devient `/`.

### 10.3 Préréglages, nom et en-têtes

- **HTTP, WebSocket, SSE** : directives du proxy inverse simple, avec `proxy_send_timeout` et `proxy_read_timeout` du préréglage ; SSE ajoute `proxy_buffering off;`.
- **gRPC** : `grpc_pass grpc://…` (`grpcs://` pour un groupe en HTTPS), `grpc_ssl_server_name on;`, `grpc_set_header` pour `Host`, `X-Real-IP` et `X-Forwarded-*`, délais `grpc_*_timeout`. Aucune directive `proxy_*`.
- **Nom annoncé** : `proxy_set_header Host <nom>;` et, pour un groupe en HTTPS, `proxy_ssl_name <nom>;` (`grpc_ssl_name` en gRPC).
- **En-têtes** : `proxy_set_header Nom "valeur";`, `proxy_hide_header Nom;`, `add_header Nom "valeur" always;` (`grpc_set_header`, `grpc_hide_header` en gRPC). Un `add_header` dans une location annule ceux du bloc `server` : les en-têtes de sécurité du site y sont répétés.

Le même document rend le même texte, à l'octet près : `internal/modules/advproxy/testdata` porte treize vecteurs (document et vhost attendu) pour les combinaisons de domaine, de chemin, de réécriture, de préréglage et d'en-têtes ; ils sont relus par `TestRenderVectors` et passés au contrôle de root par `TestContractAdvancedProxyVectors`.

### 10.4 Limite des connexions et réécriture

La limite des connexions du cœur compte les `POST` vers l'adresse de connexion du site. Sa clé est lue au niveau du bloc `server` (`set $wpanel_login_key …`, `vhost.LoginLimitDirective`), avant les réécritures des locations : un envoi vers une adresse qu'une règle réécrit est compté comme les autres (`TestLoginLimitRendering`).

### 10.5 Journal d'accès

Le format `w3panel_proxy` (`/etc/nginx/conf.d/w3panel.conf`) est le format `w3panel` suivi de quatre champs :

```
up="10.0.0.5:8080" ust="200" urt="0.012" cache="-"
```

`up` : backend qui a répondu ; `ust` : son code ; `urt` : son temps de réponse ; `cache` : état du cache. Une requête rejouée vers un autre backend porte plusieurs valeurs, séparées par des virgules. Une connexion refusée par le backend s'écrit `ust="502"`. Le début de la ligne ne change pas : la page Logs et l'onglet Journaux la lisent comme avant. `advproxy.ParseAccessLog` lit ces champs (`TestParseRealAccessLog` : lignes écrites par nginx 1.28.3) ; rien ne les affiche encore.

## 11. Fonctionnement interne

| Fichier | Rôle |
|---|---|
| `internal/module/proxy.go` | contrat : `ProxyModule` (`RegisterProxy`, `NewSiteCard`, `TakeSite`, `ReleaseSite`), `ProxyHost`, `ProxySite` (dont `Names`, les domaines servis), `ProxyChange`, `ProxyError` et ses codes, `VhostOwner`, `ProxyMarker` ; liste fermée `proxyModules` (`advproxy` seul) |
| `internal/siteproxy` | mise en œuvre de `ProxyHost` par le cœur : `Site`, `Take`, `Update`, `Release` |
| `internal/modules/advproxy/config.go` | document : `Parse`, `Validate`, `CheckDomains`, `Match`, `Sort`, `Encode`, `FromSimpleURL`, `SimpleURL` |
| `internal/modules/advproxy/render.go` | `Render` : du document au texte du vhost |
| `internal/modules/advproxy/store.go` | `TakeSite`, `ReleaseSite`, `Save`, `Load`, `CanEdit` |
| `internal/modules/advproxy/panel.go` | les trois onglets et leurs formulaires |
| `internal/modules/advproxy/accesslog.go` | lecteur du journal d'accès |
| `internal/panel/proxymodule.go` | carte et page de création, cases de la page Modules |
| `web/templates/Module/Advproxy/` | gabarits `routing`, `balancing`, `cache` |

**Qui tient le vhost.** Un site est tenu par le module quand il est coché pour lui dans `w3panel_module_site`. `module.VhostOwner` ne lit que la base : module désactivé ou absent du binaire, le vhost reste en lecture seule tant que le site n'est pas rendu. `siteops.UpdateVhostTemplate` et `siteops.UpdateReverseProxyURL` refusent un site tenu, sous le verrou du site.

**Un changement** (`siteproxy.Service`), sous le verrou du site :

1. le site est relu ; il doit être un proxy inverse, libre pour `Take`, tenu par ce module pour `Update` et `Release` ;
2. pour `Take` d'un site existant, le vhost en service est comparé à celui que donne le modèle livré (`resources.ReverseProxyVhost`), directive par directive ;
3. le modèle est assemblé : bloc de redirection, ligne du module, rendu du module ;
4. `siteops.ApplyVhost` l'écrit par `w3panel-root`, lance `nginx -t`, recharge nginx, et remet l'ancien fichier en cas d'échec ;
5. une transaction enregistre le modèle, l'adresse, la case du site et les écritures du module (`ProxyChange.Save`). Si elle échoue, le vhost d'avant est remis en service.

Le module ne touche à nginx que par ce chemin. Il n'importe que le contrat et `internal/store`.

**Un formulaire** (`panel.go`) modifie une copie du document enregistré et la rend à `Module.Save`, qui contrôle le rôle (`CanEdit`), range les règles (`Sort`), contrôle et rend le document (`Validate`, `Render`), contrôle les domaines (`CheckDomains`, avec `ProxySite.Names`), puis passe par `ProxyHost.Update`. Le navigateur n'envoie que des valeurs de formulaire ; le module ne fait que des mises en forme sans risque (barre finale, casse d'un nom, écriture canonique d'une adresse IP) et laisse tout jugement à `Validate`.

| Route | Champs |
|---|---|
| `GET /site/<domaine>/advproxy/routing` | `?edit=<domaine>\|<chemin>` ouvre la règle dans le formulaire |
| `POST /site/<domaine>/advproxy/routing` | `key` (règle modifiée, vide pour un ajout), `domain`, `path`, `group`, `preset`, `rewrite`, `rewrite_to`, `host`, `header_action_N`, `header_name_N`, `header_value_N` (N de 0 à 9) |
| `POST /site/<domaine>/advproxy/routing/delete` | `key` |
| `GET /site/<domaine>/advproxy/balancing` | `?edit=<identifiant>` ouvre le groupe dans le formulaire |
| `POST /site/<domaine>/advproxy/balancing` | `id` (vide pour un ajout), `name`, `scheme`, `host`, `port` |
| `POST /site/<domaine>/advproxy/balancing/delete` | `id` |
| `GET /site/<domaine>/advproxy/cache` | — |

Chaque `POST` porte le jeton `_token` (identifiant `advproxy`) : sans lui, réponse 403. Réussite : retour à l'onglet (302). Refus : l'onglet, avec le motif (422).

**Codes de refus** (`module.ProxyError`) : `not_reverse_proxy`, `already_held`, `not_held`, `custom_vhost`, `invalid_vhost` (refus de nginx, avec son message), `invalid_configuration`, `read_only`.

**Journal d'audit.**

| Événement | Contenu |
|---|---|
| `MODULE_SITE_ACCESS`, `MODULE_SITE_ACCESS_FAILED` | sites confiés et repris ; site et motif d'un refus |
| `SITE_REVERSE_PROXY_CREATE` avec `module` | création par la carte |
| `ADVPROXY_RULE` | `site`, `domain`, `path`, `group`, `preset`, `rewrite`, `headers` (nombre de lignes), `new` |
| `ADVPROXY_RULE_DELETE` | `site`, `domain`, `path`, `group` |
| `ADVPROXY_GROUP` | `site`, `group`, `name`, `backend`, `new` |
| `ADVPROXY_GROUP_DELETE` | `site`, `group`, `name` |

La valeur d'un en-tête n'est jamais écrite au journal d'audit.

Le module est dans le binaire `w3panel` seulement : ni route d'API, ni opération root, ni commande `wpanelctl` propre. Étiquette d'exclusion : `w3panel_noadvproxy`.

**Essais.** `module_test.go` et `routing_test.go` montent le module dans le vrai panneau, avec les vraies opérations du cœur ; seules les commandes du système sont simulées, et les vhosts sont vraiment écrits dans un dossier temporaire.

| Garantie | Test |
|---|---|
| un site converti sert la même chose ; un site non coché n'est jamais touché | `TestTakeFromModulesPage`, `TestConvertedVhostIsEquivalent` |
| refus de nginx, rechargement en échec, base en échec : tout revient à l'état d'avant | `TestRefusalRestoresEverything` |
| chaque valeur interdite est refusée, dont les caractères spéciaux d'un en-tête | `TestValidateRefuses`, `TestValidateAccepts` |
| la règle servie par le vhost est celle de `Config.Match`, pour chaque domaine et chaque chemin | `TestMatch`, `TestRenderFollowsMatch` |
| réécritures, forme du vhost, en-têtes, délais | `TestRenderRewrites`, `TestRenderShape`, `TestRenderHeaders`, `TestPresetTimeouts` |
| formulaires des règles et des groupes ; un refus ne change rien | `TestRoutingForms`, `TestRoutingFormRefusals`, `TestGroupForms` |
| domaines du site ; règle d'un domaine retiré | `TestCheckDomains`, `TestRuleOfARemovedDomain` |
| un Client ne modifie rien | `TestClientOnlyReads`, `TestRoutingRights` |
| vhost tenu en lecture seule pour tous | `TestHeldVhostIsReadOnlyForAdmins`, `TestHeldVhostIsNotEditedByHand` |
| vhost modifié à la main non converti | `TestCustomVhostIsNotConverted` |
| site rendu identique au proxy inverse simple d'avant, même après des règles | `TestReleaseGivesTheSiteBack`, `TestRoutedSiteIsGivenBack` |
| module non désactivé tant qu'il tient un site | `TestModuleStaysEnabledWhileItHoldsSites`, `TestProxyModuleKeepsRunningWhileItHoldsSites` |
| création par la carte, et site laissé simple si le module échoue | `TestCreateByTheCard` |
| `wpanelctl` | `TestCommandLine` |

**Essai sur un vrai nginx** (1.28.3, Ubuntu 26.04, lancé sans privilège dans un dossier temporaire, hors de toute installation de W3Panel). Les vhosts rendus par W3Panel pour les treize vecteurs et pour un document d'essai, chacun en service et suspendu, avec bloc de redirection, limite des connexions, robots et adresses bloqués : les 28 sont acceptés par `nginx -t`. Sur le document d'essai, servi : routage par domaine et par chemin, règle du domaine avant la règle commune, retrait et remplacement du préfixe, backend désigné par un nom, WebSocket (101 puis écho) par une location par expression et par une location nommée, événements SSE reçus un par un, règle gRPC jusqu'à `grpc_pass`, en-têtes ajoutés, retirés et remplacés, corps d'un `POST` gardé, `/.env` refusé, site suspendu, limite des connexions tenue sur une règle qui réécrit. Avec le pare-feu applicatif (ModSecurity-nginx 1.0.3) au niveau du bloc `server` : une attaque dans les arguments, le corps, l'adresse ou un en-tête est refusée (403) et journalisée une fois, avec le renvoi par domaine comme sans lui, sur une règle qui réécrit comme sur une autre.

## 12. Limites

- **Un backend par groupe.** Répartition, poids, secours et bascule ne sont pas réglables.
- **Pas de cache.** L'onglet Cache dit seulement qu'il est coupé.
- **Pas d'API ni de commande propre.** Le document ne se lit ni ne s'écrit par l'API ou `wpanelctl`.
- **Libellés en anglais.** Les textes du module ne sont pas traduits.
- **Règle d'un domaine retiré du site.** Elle bloque tout enregistrement tant qu'elle n'est pas changée ou supprimée (voir 5.5).
- **Chemin réécrit.** `%2F` devient `/` dans le chemin envoyé par une règle qui retire ou remplace son préfixe. Gardez le chemin si le backend distingue les deux.
- **Certificat du backend.** Le certificat d'un backend en HTTPS n'est pas vérifié, avec ou sans nom annoncé, comme pour un proxy inverse simple.
- **Vhost modifié à la main.** Il n'est pas converti. Remettez le modèle `ReverseProxy` dans l'onglet Vhost du site, ou créez le site par la carte.
- **Backend désigné par un nom.** Il faut un serveur DNS dans `/etc/resolv.conf`. Si ces serveurs disparaissent après la conversion, le vhost suivant est écrit sans `resolver` et le backend répond 502 : donnez une adresse IP.
- **Retour à une version sans le module.** Rendez d'abord les sites au cœur : une version antérieure ne connaît ni les jetons ni le format de journal `w3panel_proxy` des vhosts tenus. Pas essayé.
- **Essais.** Le rendu a été essayé sur un vrai nginx, hors du panneau (voir 11). N'ont pas été essayés : le module installé sur un serveur, les formulaires dans un navigateur, un WebSocket ou un flux SSE tenu plus de 60 s, un vrai backend gRPC, Debian 13.

Ces limites sont aussi dans [doc_limites-et-constats.md](../developpement/doc_limites-et-constats.md) (L407 à L412).
