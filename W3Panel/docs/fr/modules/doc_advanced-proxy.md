# Module Advanced Proxy

[English](../../en/modules/advanced-proxy.md) · **Français**

Le module `advproxy` fait d'un proxy inverse un **proxy avancé** : son vhost n'est plus écrit à la main, il est rendu par le module à partir d'un document JSON contrôlé. C'est un [module optionnel](doc_modules-optionnels.md) compilé dans W3Panel, désactivé par défaut.

Cette version pose le socle : création, conversion dans les deux sens, document, rendu, retour arrière, trois onglets qui montrent la configuration en service. Un proxy avancé a aujourd'hui un groupe d'un seul backend et une règle, pour tous les chemins : il sert exactement ce que servait le proxy inverse simple. Les formulaires de réglage ne sont pas encore là (voir [Limites](#10-limites)).

## Sommaire

1. [Activer le module](#1-activer-le-module)
2. [Créer un proxy avancé](#2-créer-un-proxy-avancé)
3. [Convertir un proxy inverse existant](#3-convertir-un-proxy-inverse-existant)
4. [Ce qui change sur le site](#4-ce-qui-change-sur-le-site)
5. [Rendre le site au cœur](#5-rendre-le-site-au-cœur)
6. [Droits](#6-droits)
7. [Le document](#7-le-document)
8. [Le vhost et le journal d'accès](#8-le-vhost-et-le-journal-daccès)
9. [Fonctionnement interne](#9-fonctionnement-interne)
10. [Limites](#10-limites)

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
| onglets **Routing**, **Load Balancing**, **Cache** | absents | présents ; ils montrent la règle, le groupe et son backend, et le cache, qui est coupé |
| journal d'accès | format `w3panel` | format `w3panel_proxy` |

Le reste est inchangé et reste géré par le cœur : domaines associés, certificats, protection (basic auth, adresses et robots bloqués, pare-feu applicatif, limite des connexions), suspension, journaux.

## 5. Rendre le site au cœur

Décocher le site (page Modules, ou `wpanelctl module:site:disable`) en refait un proxy inverse simple :

- son vhost est celui du modèle `ReverseProxy` de la table des modèles, comme pour un site créé aujourd'hui ;
- son adresse est celle du premier backend du groupe de la règle `/` ;
- son bloc de redirection `www` est gardé ;
- le document reste en base. La page Modules signale le site par la pastille « Data ».

Recocher le site repart de son adresse : le document gardé passe en document précédent.

## 6. Droits

| Rôle | Lire les onglets | Modifier |
|---|---|---|
| Administrateur | oui | oui |
| Gestionnaire de sites | oui | oui |
| Client (rôle Utilisateur) du site | oui, avec une mention de lecture seule | non |

La règle est appliquée dans le module (`Module.Save` refuse tout autre rôle, code `read_only`), pas seulement dans les pages. Sur un proxy avancé, un Client ne change plus l'adresse du proxy dans Paramètres.

Confier un site au module ou le lui reprendre est réservé aux administrateurs (page Modules) et à root (`wpanelctl`).

## 7. Le document

Un document JSON par site, table `w3panel_advproxy_site` (colonnes `document`, `previous`, `updated_by`). Exemple, pour l'adresse `http://10.0.0.5:8080/app/` :

```json
{"version":1,
 "groups":[{"id":"g1","name":"Default","scheme":"http","method":"round_robin",
            "backends":[{"host":"10.0.0.5","port":8080,"weight":1,"role":"active"}]}],
 "rules":[{"domain":"","path":"/","group":"g1","preset":"websocket",
           "rewrite":{"mode":"replace","to":"/app/"}}]}
```

| Champ | Valeurs acceptées aujourd'hui |
|---|---|
| `version` | `1` |
| `groups[].id` | `g1` à `g999` ; jamais saisi |
| `groups[].name` | libellé de 40 caractères au plus ; il n'entre pas dans le vhost |
| `groups[].scheme` | `http`, `https` |
| `groups[].method` | `round_robin` |
| `groups[].backends` | un seul backend |
| `backends[].host` | adresse IPv4 ou IPv6, ou nom d'hôte en minuscules |
| `backends[].port` | 1 à 65535 |
| `backends[].weight`, `role` | `1`, `active` |
| `rules` | une seule règle : `domain` vide, `path` `/` |
| `rules[].preset` | `http` (60 s d'envoi et de réponse) ou `websocket` (3600 s) |
| `rules[].rewrite` | `keep` (chemin du visiteur), ou `replace` avec `to` (`/` suivi de `[A-Za-z0-9._~/-]`, 200 caractères au plus) |

Un champ inconnu, un texte après le document ou un document de plus de 64 Kio sont refusés. Chaque refus désigne la valeur en cause (`groups[0].backends[0].port`). L'adresse d'un backend passe le même contrôle que celle d'un proxy inverse simple (`siteops.ValidateReverseProxyURL` : adresses de lien local et ports du panneau refusés).

Rien de ce qui entre dans le vhost ne vient tel quel d'une saisie : adresses, ports et chemins sont contrôlés par une expression stricte, le reste est pris dans des listes fermées.

Un site converti reçoit le préréglage `websocket` : il garde les délais de 3600 s du proxy inverse simple.

## 8. Le vhost et le journal d'accès

Le module rend les blocs `server` du site avec les jetons du cœur (`{{server_name}}`, `{{root}}`, certificat, `{{nginx_error_log}}`, `{{settings}}`) et deux jetons réservés aux proxys inverses :

| Jeton | Rendu |
|---|---|
| `{{proxy_access_log}}` | `access_log /var/log/w3panel/nginx/<compte>/access.log w3panel_proxy;` |
| `{{proxy_resolver}}` | `resolver <serveurs DNS> valid=30s;` ; vide sans serveur DNS |

Cible de la règle :

| Backend | Forme |
|---|---|
| adresse IP, ou `localhost` | `proxy_pass http://10.0.0.5:8080;` ou, avec remplacement, `proxy_pass http://10.0.0.5:8080/app/;` |
| nom d'hôte | `{{proxy_resolver}}` puis `proxy_pass https://backend.example.com/app$request_uri;` : le nom est résolu à chaque requête, jamais au chargement de nginx |

Dans le modèle enregistré du site, le rendu du module est précédé du bloc de redirection `www` du site, s'il en a un, et d'une ligne de commentaire (`module.ProxyMarker`) :

```nginx
# W3Panel module advproxy: this vhost is generated. Changes made by hand are not kept.
```

Le même document rend le même texte, à l'octet près : `internal/modules/advproxy/testdata` porte des vecteurs (document et vhost attendu), relus par `TestRenderVectors` et passés au contrôle de root par `TestContractAdvancedProxyVectors`.

**Journal d'accès.** Le format `w3panel_proxy` (`/etc/nginx/conf.d/w3panel.conf`) est le format `w3panel` suivi de quatre champs :

```
up="10.0.0.5:8080" ust="200" urt="0.012" cache="-"
```

`up` : backend qui a répondu ; `ust` : son code ; `urt` : son temps de réponse ; `cache` : état du cache. Une requête rejouée vers un autre backend porte plusieurs valeurs, séparées par des virgules. Le début de la ligne ne change pas : la page Logs et l'onglet Journaux la lisent comme avant. `advproxy.ParseAccessLog` lit ces champs ; rien ne les affiche encore.

## 9. Fonctionnement interne

| Fichier | Rôle |
|---|---|
| `internal/module/proxy.go` | contrat : `ProxyModule` (`RegisterProxy`, `NewSiteCard`, `TakeSite`, `ReleaseSite`), `ProxyHost`, `ProxyChange`, `ProxyError` et ses codes, `VhostOwner`, `ProxyMarker` ; liste fermée `proxyModules` (`advproxy` seul) |
| `internal/siteproxy` | mise en œuvre de `ProxyHost` par le cœur : `Take`, `Update`, `Release` |
| `internal/modules/advproxy/config.go` | document : `Parse`, `Validate`, `Encode`, `FromSimpleURL`, `SimpleURL` |
| `internal/modules/advproxy/render.go` | `Render` : du document au texte du vhost |
| `internal/modules/advproxy/store.go` | `TakeSite`, `ReleaseSite`, `Save`, `Load` |
| `internal/modules/advproxy/panel.go` | les trois onglets |
| `internal/modules/advproxy/accesslog.go` | lecteur du journal d'accès |
| `internal/panel/proxymodule.go` | carte et page de création, cases de la page Modules |

**Qui tient le vhost.** Un site est tenu par le module quand il est coché pour lui dans `w3panel_module_site`. `module.VhostOwner` ne lit que la base : module désactivé ou absent du binaire, le vhost reste en lecture seule tant que le site n'est pas rendu. `siteops.UpdateVhostTemplate` et `siteops.UpdateReverseProxyURL` refusent un site tenu, sous le verrou du site.

**Un changement** (`siteproxy.Service`), sous le verrou du site :

1. le site est relu ; il doit être un proxy inverse, libre pour `Take`, tenu par ce module pour `Update` et `Release` ;
2. pour `Take` d'un site existant, le vhost en service est comparé à celui que donne le modèle livré (`resources.ReverseProxyVhost`), directive par directive ;
3. le modèle est assemblé : bloc de redirection, ligne du module, rendu du module ;
4. `siteops.ApplyVhost` l'écrit par `w3panel-root`, lance `nginx -t`, recharge nginx, et remet l'ancien fichier en cas d'échec ;
5. une transaction enregistre le modèle, l'adresse, la case du site et les écritures du module (`ProxyChange.Save`). Si elle échoue, le vhost d'avant est remis en service.

Le module ne touche à nginx que par ce chemin. Il n'importe que le contrat et `internal/store`.

**Codes de refus** (`module.ProxyError`) : `not_reverse_proxy`, `already_held`, `not_held`, `custom_vhost`, `invalid_vhost` (refus de nginx, avec son message), `invalid_configuration`, `read_only`.

**Journal d'audit.** `MODULE_SITE_ACCESS` (sites confiés et repris), `MODULE_SITE_ACCESS_FAILED` (site et motif), `SITE_REVERSE_PROXY_CREATE` avec `module` pour une création par la carte.

Le module est dans le binaire `w3panel` seulement : ni route d'API, ni opération root, ni commande `wpanelctl` propre. Étiquette d'exclusion : `w3panel_noadvproxy`.

**Essais.** `internal/modules/advproxy/module_test.go` monte le module dans le vrai panneau, avec les vraies opérations du cœur ; seules les commandes du système sont simulées, et les vhosts sont vraiment écrits dans un dossier temporaire.

| Garantie | Test |
|---|---|
| un site converti sert la même chose ; un site non coché n'est jamais touché | `TestTakeFromModulesPage`, `TestConvertedVhostIsEquivalent` |
| refus de nginx, rechargement en échec, base en échec : tout revient à l'état d'avant | `TestRefusalRestoresEverything` |
| un Client ne modifie rien | `TestClientOnlyReads` |
| vhost tenu en lecture seule pour tous | `TestHeldVhostIsReadOnlyForAdmins`, `TestHeldVhostIsNotEditedByHand` |
| vhost modifié à la main non converti | `TestCustomVhostIsNotConverted` |
| site rendu identique au proxy inverse simple d'avant | `TestReleaseGivesTheSiteBack` |
| module non désactivé tant qu'il tient un site | `TestModuleStaysEnabledWhileItHoldsSites`, `TestProxyModuleKeepsRunningWhileItHoldsSites` |
| création par la carte, et site laissé simple si le module échoue | `TestCreateByTheCard` |
| `wpanelctl` | `TestCommandLine` |

## 10. Limites

- **Pas de formulaire.** Les onglets montrent la configuration ; ils ne la changent pas. Règles par domaine et par chemin, plusieurs backends par groupe et cache ne sont pas réglables. `Module.Save` existe et n'est appelé par aucune page.
- **Pas d'API ni de commande propre.** Le document ne se lit ni ne s'écrit par l'API ou `wpanelctl`.
- **Libellés en anglais.** Les textes du module ne sont pas traduits.
- **Vhost modifié à la main.** Il n'est pas converti. Remettez le modèle `ReverseProxy` dans l'onglet Vhost du site, ou créez le site par la carte.
- **Backend désigné par un nom.** Il faut un serveur DNS dans `/etc/resolv.conf`. Si ces serveurs disparaissent après la conversion, le vhost suivant est écrit sans `resolver` et le backend répond 502 : donnez une adresse IP.
- **Retour à une version sans le module.** Rendez d'abord les sites au cœur : une version antérieure ne connaît ni les jetons ni le format de journal `w3panel_proxy` des vhosts tenus. Pas essayé.
- **Essais.** Rendu et conversion sont éprouvés par les tests, avec des commandes simulées. Le module n'a pas été essayé sur un serveur, ni sous Debian 13.

Ces limites sont aussi dans [doc_limites-et-constats.md](../developpement/doc_limites-et-constats.md) (L407 à L410).
