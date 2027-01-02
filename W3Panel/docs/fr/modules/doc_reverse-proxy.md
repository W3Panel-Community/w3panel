# Proxy inverse : routage, répartition, cache

[English](../../en/modules/reverse-proxy.md) · **Français**

Tout site de type proxy inverse a trois onglets : **Routing**, **Load Balancing** et **Cache**. Tant que rien n'y est réglé, le site garde son vhost simple, modifiable à la main. Au premier réglage enregistré, W3Panel écrit son vhost à partir d'un document JSON contrôlé.

Ces onglets règlent le **routage** (règles par domaine et par chemin, réécriture du chemin, en-têtes, nom annoncé au backend, préréglages HTTP, WebSocket, SSE et gRPC), la **répartition** (plusieurs backends par groupe, méthode, poids, secours, limite de connexions, état observé de chaque backend) et le **cache** (réponses des backends gardées par nginx, par règle de chemin ; coupé par défaut). Leurs limites sont en [section 13](#13-limites).

Tout est au cœur de W3Panel : aucun module à activer. Le même document se lit et se remplace aussi par l'API, par `wpanelctl` et par MCP (voir 10.1).

## Sommaire

1. [Les trois états d'un proxy inverse](#1-les-trois-états-dun-proxy-inverse)
2. [Créer un proxy inverse](#2-créer-un-proxy-inverse)
3. [Passer au vhost généré](#3-passer-au-vhost-généré)
4. [Ce qui change sur le site](#4-ce-qui-change-sur-le-site)
5. [Règles (onglet Routing)](#5-règles-onglet-routing)
6. [Groupes (onglet Load Balancing)](#6-groupes-onglet-load-balancing)
7. [Cache (onglet Cache)](#7-cache-onglet-cache)
8. [Revenir au vhost simple](#8-revenir-au-vhost-simple)
9. [Droits](#9-droits)
10. [Le document](#10-le-document)
11. [Le vhost et le journal d'accès](#11-le-vhost-et-le-journal-daccès)
12. [Fonctionnement interne](#12-fonctionnement-interne)
13. [Limites](#13-limites)

## 1. Les trois états d'un proxy inverse

| État | Ce que montrent les trois onglets |
|---|---|
| **simple** : rien n'est réglé, le vhost est celui du modèle livré | les réglages tirés de l'adresse du site (un groupe, un backend, la règle `/`), les formulaires, et une mention : le premier réglage enregistré fait écrire le vhost par W3Panel |
| **configuré** : un document est enregistré | les réglages du document |
| **manuel** : le vhost a été modifié à la main, vient d'une ancienne version ou d'un modèle `ReverseProxy` personnalisé, ou l'adresse n'est pas reprenable | la raison et, si l'adresse est reprenable, le bouton « Use the generated vhost » |

L'état n'est enregistré nulle part : il est lu à chaque affichage (voir la section 12). Un commentaire ou un retrait ajouté à la main ne compte pas : la comparaison porte sur les directives. Aucun site ne change d'état pendant une mise à jour de W3Panel.

## 2. Créer un proxy inverse

La page **Créer un site** a une seule carte pour ce type, **Proxy Management**. Une phrase sous ce nom dit ses trois usages : proxy inverse, répartition de charge, cache. Un seul formulaire couvre les trois. Il demande le nom de domaine, le compte du site et l'adresse de l'application ; le reste est facultatif. Les clés SSH et les mots de passe sont repliés sous « Advanced », parce qu'un proxy inverse n'a pas de fichiers à déposer.

| Besoin | À la création | Plus tard |
|---|---|---|
| un proxy inverse simple | **Application address** | rien de plus |
| un répartiteur de charge | **Other addresses of the application**, une par ligne | onglet Load Balancing, **Add a backend**, pour chaque autre adresse. Un seul groupe suffit |
| un cache | **Enable the cache** : un chemin, une durée, les chemins à exclure | onglet Cache : les mêmes champs |

Une seule adresse et pas de cache : le site créé est à l'état **simple**, vers cette adresse, et son vhost se modifie à la main. Avec plusieurs adresses ou le cache, il est créé **configuré** : un groupe `Default`, à tour de rôle, avec un backend par adresse ; la règle par défaut, en préréglage WebSocket ; la première règle de cache. C'est ce que donneraient les mêmes réglages dans les onglets, et le retour au vhost simple reste possible (section 8).

Règles des autres adresses :

- même protocole et même chemin que la première : un groupe n'a qu'un protocole, et le chemin est celui de la règle ;
- des adresses IP seulement, la première comprise, dès qu'il y en a plusieurs (voir 6) ;
- 20 adresses en tout ; une adresse répétée ne compte qu'une fois ;
- les adresses refusées à un proxy inverse simple le sont aussi (liens locaux, ports des services du serveur).

Tout est contrôlé avant la création : un refus est montré sous le champ en cause et ne crée rien. Les adresses et le cache sont contrôlés séparément : tous les refus arrivent au premier envoi, et un même message nomme toutes les adresses ou tous les chemins exclus qu'il refuse. Si la configuration est refusée après la création (par exemple par nginx), le site reste en service, à l'état simple, vers la première adresse ; un message le dit, avec la raison, sur l'onglet où finir le réglage.

L'API et `wpanelctl` créent un site avec une seule adresse ; la configuration complète se donne ensuite par le document (voir 10.1).

**Application address** commence par `http://` ou `https://`. Une adresse écrite sans protocole (`10.0.0.5:3000`) est refusée, ici comme dans Paramètres, par l'API et par `wpanelctl` : « Give the full address, starting with http:// or https://, for example http://10.0.0.5:3000. »

L'onglet SSH / FTP du site reste caché tant que son compte n'a ni clé ni mot de passe ; l'onglet Paramètres donne alors un lien vers cette page.

## 3. Passer au vhost généré

**Site simple.** Il suffit d'enregistrer un réglage dans un des trois onglets. Le document est tiré de l'adresse du site, le réglage y est appliqué, puis le vhost généré remplace celui du site. Ce vhost sert la même chose qu'avant, au réglage près : mêmes directives, dans le même ordre. Seuls changent le format du journal d'accès et l'écriture du port par défaut.

**Vhost manuel.** Les onglets ne l'écrasent jamais d'eux-mêmes : un formulaire envoyé à un site manuel ne change rien. Le bouton **Use the generated vhost** le remplace par le vhost généré, après confirmation : les modifications faites à la main sont perdues. L'ancien vhost reste lisible au journal d'audit (`SITE_REVERSE_PROXY_GENERATE`, champ `oldVhost`).

Dans les deux cas, le vhost passe le contrôle de root et `nginx -t`, puis nginx est rechargé. Un refus de nginx, un rechargement en échec ou une erreur de la base remettent le vhost d'avant, et la page le dit.

Refus :

| Cas | Message |
|---|---|
| l'adresse porte des arguments (`?`), un identifiant ou un chemin hors de `[A-Za-z0-9._~/-]` : pas de bouton, l'adresse se change d'abord dans Paramètres | « The address of this reverse proxy carries arguments, credentials or unusual characters… » |
| le backend est désigné par un nom et le serveur n'a aucun serveur DNS dans `/etc/resolv.conf` | « No DNS server is known on this server… » |

## 4. Ce qui change sur le site

| Élément | Simple ou manuel | Configuré |
|---|---|---|
| onglet **Vhost** | éditeur (administrateur et gestionnaire de sites) | lecture seule, pour tous ; l'enregistrement est refusé par le panneau, l'API et le point d'entrée MCP ; un bouton ramène au vhost simple (section 8) |
| **Paramètres**, « Application address » | champ modifiable | champ modifiable tant que le site a un seul backend : seuls l'adresse du backend, son protocole et le chemin changent, le reste de la configuration est gardé. Plusieurs backends : un lien vers Load Balancing |
| journal d'accès | format `w3panel` | format `w3panel_proxy` |

Le reste est inchangé : domaines associés, certificats, protection (basic auth, adresses et robots bloqués, pare-feu applicatif, limite des connexions), suspension, journaux. Ces protections sont écrites au niveau du bloc `server` : elles valent pour toutes les règles.

## 5. Règles (onglet Routing)

Une règle dit : pour ce domaine et ce chemin, envoyer les requêtes vers ce groupe. L'onglet montre le tableau des règles (domaine, chemin, groupe, préréglage) et, pour un administrateur ou un gestionnaire de sites, les boutons **Add a rule** et **Edit** : chacun ouvre le formulaire de la règle dans une fenêtre.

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
| WebSocket | 3600 s | pages et connexions longues ; ses pages peuvent être gardées en cache (voir 7.2) |
| SSE | 3600 s | mise en tampon coupée : chaque événement part dès qu'il arrive |
| gRPC | 3600 s | `grpc_pass`, sur HTTP/2 ; le chemin n'est jamais réécrit |

Le délai de connexion au backend est de 60 s dans les quatre cas. Un site converti reçoit le préréglage WebSocket : il garde les délais de 3600 s du proxy inverse simple.

### 5.5 Enregistrer

Chaque envoi du formulaire passe par le même chemin que la conversion : le document entier est contrôlé, le vhost rendu, passé au contrôle de root et à `nginx -t`, puis nginx est rechargé. Un refus ne change rien : la page revient avec le formulaire tel qu'il a été envoyé et le motif (réponse 422).

**Domaine retiré du site.** Une règle dont le domaine n'est plus servi par le site reste écrite, sans effet ; le tableau la signale (« No longer a domain of this site »). Tant qu'elle est là, tout enregistrement est refusé : changez son domaine ou supprimez-la.

## 6. Groupes (onglet Load Balancing)

Un groupe rassemble les backends qui rendent le même service ; les règles envoient vers un groupe. Un proxy a de 1 à 10 groupes, un groupe de 1 à 20 backends.

L'onglet montre une carte par groupe : protocole, méthode, nombre de règles, puis le tableau de ses backends (adresse, poids, rôle, état observé). Un administrateur ou un gestionnaire de sites y trouve aussi les boutons **Add a backend**, un par groupe, et **Add a group** : chacun ouvre son formulaire dans une fenêtre, comme les boutons de modification. Le titre d'une carte est « Group » suivi du nom du groupe. Le groupe d'un site converti s'appelle `Default` dans le document ; sa carte porte le titre « Default group », traduit.

### 6.1 Le groupe

| Champ | Valeur |
|---|---|
| **Name** | libellé montré dans les règles : 1 à 40 lettres, chiffres, espaces, `.`, `-` et `_` |
| **Protocol** | HTTP ou HTTPS, parlé aux backends. Une règle gRPC parle gRPC par-dessus, chiffré avec HTTPS |
| **Method** | répartition entre les backends actifs (tableau suivant) |
| **Address of the first backend**, **Port** | à l'ajout seulement : un groupe naît avec un backend. Les suivants s'ajoutent par le formulaire d'un backend |

| Méthode | Répartition |
|---|---|
| **Round robin** (par défaut) | chaque backend à son tour, selon son poids |
| **Least connections** | le backend qui a le moins de requêtes en cours, poids compris : pour des requêtes de durée inégale |
| **IP hash** | un visiteur joint toujours le même backend tant qu'il répond : pour une application qui garde ses sessions en mémoire. nginx retient les trois premiers octets d'une adresse IPv4 (les visiteurs d'un même /24 vont au même backend) et l'adresse IPv6 entière. Pas de backend de secours avec cette méthode |

Modifier un groupe change son nom, son protocole et sa méthode ; ses backends ne bougent pas. Un groupe cité par une règle ne se supprime pas : changez ou supprimez la règle d'abord.

### 6.2 Les backends

| Champ | Valeur |
|---|---|
| **Backend address** | adresse IPv4 ou IPv6. Un nom d'hôte n'est permis que dans un groupe d'un seul backend sans limite de connexions : il est alors résolu à chaque requête, et nginx se charge même si le nom est introuvable |
| **Port** | 1 à 65535 |
| **Weight** | 1 à 100, 1 par défaut. Un backend de poids 3 reçoit trois fois les requêtes d'un backend de poids 1 |
| **Role** | **Active** : reçoit des requêtes. **Backup** : n'en reçoit que si aucun backend actif ne répond. **Disabled** : n'en reçoit aucune, le temps d'une maintenance, et garde sa ligne |
| **Connection limit** (sous « Advanced ») | connexions simultanées permises vers ce backend, de 1 à 100000 ; vide : sans limite |

L'adresse passe le même contrôle que celle d'un proxy inverse simple (`siteops.ValidateReverseProxyURL` : adresses de lien local et ports du panneau refusés).

Sont refusés, sans rien changer :

| Cas | Message |
|---|---|
| un nom d'hôte, ou `localhost`, dans un groupe de plusieurs backends ou avec une limite de connexions | « A host name is allowed only in a group of a single backend without connection limit: give an IP address. » |
| une adresse IP ajoutée à côté d'un backend donné par un nom d'hôte | « The backend already in this group is given by a host name… Change that backend first. » Sur la carte d'un tel groupe, un bouton ouvre ce backend à la place de l'ajout |
| deux backends de même adresse et de même port dans un groupe | « Two backends of the group have the same address. » |
| un groupe sans backend actif | « A group has at least one active backend. » |
| un secours dans un groupe en IP hash (nginx refuse cette configuration) | « IP hash has no backup backend: choose another method, or another role for this backend. » |
| le retrait du dernier backend d'un groupe | « A group keeps at least one backend: remove the group instead. » |
| un vingt et unième backend | « A group has at most 20 backends. » |

Un nom d'hôte est refusé parmi plusieurs backends parce que nginx résout au chargement les noms écrits dans un groupe : un nom introuvable bloquerait tous les sites du serveur.

### 6.3 Pannes : ce que fait nginx

Ces réglages sont fixes, et écrits d'office pour un groupe de plusieurs backends :

- **Backend écarté.** Après 3 requêtes échouées en 30 secondes, nginx écarte le backend pendant 30 secondes, puis le réessaie. C'est la détection passive de nginx, faite sur les requêtes des visiteurs : nginx n'envoie aucune requête de contrôle.
- **Requête rejouée.** Sur une erreur de connexion, un délai dépassé ou une réponse 502, 503 ou 504, la requête repart une fois vers un autre backend. Une requête qui modifie des données (`POST`, `LOCK`, `PATCH`) n'est pas rejouée une fois envoyée à un backend ; elle l'est si la connexion a été refusée.
- **Secours.** Un backend de secours reçoit les requêtes quand aucun backend actif n'est disponible.
- **Limite de connexions.** Un backend à sa limite est sauté. Quand tous les backends du groupe sont à leur limite, le visiteur reçoit une erreur 502 : nginx ne met pas la requête en attente.

Le compte des échecs et des connexions est commun à tous les processus de nginx (zone de mémoire partagée du groupe).

Un backend seul, sans limite de connexions, n'est jamais écarté : il garde la forme d'un proxy inverse simple (voir 11.3).

### 6.4 État observé

nginx écarte les backends en panne, mais ne dit pas lesquels. W3Panel tire donc l'état de chaque backend du journal d'accès du site : à l'ouverture de l'onglet, il en lit les 2000 dernières lignes, sous le compte du site. C'est une **observation des requêtes réelles** : W3Panel n'envoie aucune requête aux backends, et ce n'est pas lui qui les écarte. La page le dit en toutes lettres.

| État | Sens |
|---|---|
| **Online** | le dernier essai du backend, dans le dernier quart d'heure, a reçu une réponse |
| **Failing** | son dernier essai, dans le dernier quart d'heure, a échoué : connexion refusée ou coupée, délai dépassé, réponse 502, 503 ou 504 |
| **No traffic** | aucun essai dans le dernier quart d'heure : ni en ligne, ni en panne |
| **Disabled** | rôle Disabled |
| **Not observed** | backend désigné par un nom : le journal porte l'adresse jointe, pas le nom |

Sous l'état : l'ancienneté de la dernière réponse, le temps de réponse moyen des essais réussis (temps mis par le backend pour commencer à répondre : la durée d'un WebSocket, d'un flux SSE ou d'un long téléchargement n'y entre pas), et le nombre d'échecs sur le nombre d'essais lus. Un essai sans code (visiteur parti avant la réponse) ne compte ni comme une réponse, ni comme un échec.

La carte d'un groupe signale les requêtes récentes pour lesquelles nginx n'a trouvé **aucun backend disponible** (tous écartés, ou tous à leur limite de connexions) : ces visiteurs ont reçu une erreur 502.

Si le journal ne peut pas être lu, la page s'affiche sans état et le dit.

## 7. Cache (onglet Cache)

nginx garde des réponses des backends et les sert de nouveau sans joindre un backend. Le cache est **coupé par défaut**. Activé, il ne garde que ce qu'une **règle de cache** désigne : sans règle, rien n'est gardé.

### 7.1 Activer, couper

Le premier enregistrement crée aussi la première règle : le chemin à garder, sa durée et, si besoin, les chemins à exclure sont demandés avec l'activation. Le chemin n'est pas proposé d'avance : garder tout le site (`/`) sans rien exclure peut servir la page d'un visiteur à un autre, quand l'application ne la dit pas privée et que son cookie de session n'est pas connu (voir 7.7). L'état du cache, sa purge et les préfixes exclus ne s'affichent qu'une fois une règle en place.

**Enable the cache** déclare la zone de cache du site (un dossier de `/var/cache/nginx/w3panel/`, voir 12), puis écrit les règles dans le vhost. **Disable the cache** retire les directives du vhost, puis la zone **et tout ce qu'elle garde**. Les règles, les préfixes exclus et les réglages restent dans le document : ils attendent la prochaine activation.

### 7.2 Règles de cache

Une fois le cache activé, les boutons **Add a cache rule** et **Edit** ouvrent le formulaire de la règle dans une fenêtre, comme ceux du routage.

| Champ | Contenu |
|---|---|
| **Path** | préfixe de chemin : `/static` vaut pour `/static` et `/static/…`, pas pour `/statics` ; `/` vaut pour tout le site. Dix règles au plus |
| **Cache duration** | 1 minute, 5 minutes, 1 heure (proposée), 1 jour ou 7 jours |
| **Impose this duration**, sous « Advanced » | voir ci-dessous |

Quand deux règles valent pour une adresse, celle au chemin le plus long l'emporte.

**La durée vaut quand le backend ne dit rien.** Elle s'applique aux réponses 200, 301 et 308. Quand le backend envoie `Cache-Control` ou `Expires`, ses en-têtes sont suivis : `max-age=600` garde dix minutes ; `no-store`, `no-cache` et `private` ne gardent rien.

**Durée imposée.** Les en-têtes `Cache-Control`, `Expires` et `X-Accel-Expires` du backend sont ignorés : une réponse 200, 301 ou 308 est gardée pour la durée de la règle, même si le backend la dit privée. À réserver à un backend dont les en-têtes ne peuvent pas être changés, sur des adresses identiques pour tous les visiteurs.

**Préréglage WebSocket.** La règle par défaut d'un site converti est en WebSocket (voir 3) : ses pages sont gardées comme celles d'une règle en HTTP. L'ouverture d'un WebSocket, elle, ne passe jamais par le cache (voir 7.3), même à une adresse dont la page est gardée.

**Règle sans effet.** Le cache ne traite jamais ce que sert une règle de routage en préréglage SSE ou gRPC. L'onglet marque « No effect » une règle de cache dont toutes les adresses sont servies ainsi, et nomme les règles de routage en cause. Changez leur préréglage dans l'onglet Routing.

### 7.3 Ce qui n'est jamais gardé

D'office, sans réglage :

- une requête autre que `GET` et `HEAD` ;
- une requête qui porte un en-tête `Authorization` ;
- une requête qui porte un cookie de session (voir 7.7) ;
- une demande de WebSocket (en-tête `Upgrade`) ;
- une réponse qui pose un cookie (`Set-Cookie`), même avec une durée imposée ;
- une erreur du backend (codes 500 à 599), même s'il la dit gardable par ses en-têtes ;
- ce que sert une règle de routage en préréglage SSE ou gRPC.

Une requête qui porte `Authorization`, un cookie de session ou `Upgrade` ne lit pas non plus le cache : elle va toujours au backend.

### 7.4 Préfixes exclus

Rien n'est gardé sous un préfixe exclu, même à l'intérieur d'une règle : `/admin`, `/panier`, `/compte`. Dix au plus. `/` ne s'exclut pas : coupez le cache. Un préfixe qui couvrirait une règle de cache est refusé, comme une règle placée sous un préfixe exclu : l'une des deux serait sans effet.

### 7.5 État du cache

Chaque réponse traitée par le cache porte l'en-tête `X-Cache-Status` :

| État | Sens |
|---|---|
| `HIT` | servie du cache, sans joindre un backend |
| `MISS` | absente du cache : demandée à un backend, puis gardée si la réponse le permet |
| `BYPASS` | cache non utilisé : cookie de session, en-tête `Authorization` ou demande de WebSocket |
| `EXPIRED` | réponse gardée trop ancienne : redemandée à un backend |
| `STALE` | réponse périmée servie parce que le backend était en erreur |

Une adresse sans cet en-tête est hors du cache : aucune règle, préfixe exclu, `POST`, règle de routage en SSE ou gRPC. Une règle de routage qui ajoute elle-même un en-tête `X-Cache-Status` garde le sien.

L'onglet montre la part de chaque état sur les 2000 dernières lignes du journal d'accès du site, lues à l'ouverture sous le compte du site, comme l'état des backends (voir 6.4). Les requêtes hors du cache ne comptent pas dans les parts. Si le journal ne peut pas être lu, la page s'affiche sans répartition et le dit.

### 7.6 Vider le cache

- **Empty the whole cache** : tout ce que la zone du site garde.
- **Remove this address** : un chemin (`/static/app.css`) est retiré pour chaque domaine servi par le site ; une adresse complète (`https://www.example.com/static/app.css`) pour son domaine seul, qui doit être un domaine du site. L'adresse est celle qui a été demandée, arguments compris.

La purge passe par la commande de root du cache de pages (`w3panel-root cache purge`). Elle ne réécrit ni le vhost ni la zone, et nginx n'est pas rechargé. La carte n'est montrée que cache activé.

### 7.7 Sous « Advanced »

| Réglage | Contenu |
|---|---|
| **Session cookies** | un nom par ligne, vingt au plus. Une requête qui porte un cookie dont le nom **commence** par l'un d'eux contourne le cache, sans égard à la casse. Liste préremplie : `JSESSIONID`, `PHPSESSID`, `connect.sid`, `laravel_session`, `sessionid`, `wordpress_logged_in_`. Les autres cookies (mesure d'audience) n'empêchent pas le cache. Liste vide : aucun cookie ne contourne le cache |
| **Serve an expired response when the backend fails** | activé par défaut : quand le backend ne répond pas, ou répond 500, 502, 503 ou 504, le visiteur reçoit la dernière réponse gardée, même périmée, au lieu de l'erreur |
| **Cache size (MiB)** | espace disque de la zone du site, de 16 à 102400 Mio. Vide : la taille par défaut du serveur, celle du cache de pages (256 Mio à l'installation) |

## 8. Revenir au vhost simple

Dans l'onglet **Vhost** d'un site configuré, le bouton **Go back to the simple vhost** efface la configuration, après confirmation. Il est aux administrateurs et aux gestionnaires de sites. Le site redevient simple :

- son vhost est celui du modèle `ReverseProxy` de la table des modèles, comme pour un site créé aujourd'hui, et se modifie de nouveau à la main ;
- son adresse est celle du premier backend actif du groupe de la règle par défaut, suivie de son chemin de remplacement ; la page la montre avant le clic. Les autres règles et les autres backends ne sont plus servis ;
- son bloc de redirection `www` est gardé ;
- sa zone de cache est retirée, avec tout ce qu'elle garde : un vhost simple n'a pas de cache ;
- son document est effacé. Pour le garder, lisez-le avant (`wpanelctl site:reverse-proxy:show`).

## 9. Droits

| Rôle | Lire les onglets | Régler, passer au vhost généré, revenir au simple | Changer l'adresse dans Paramètres |
|---|---|---|---|
| Administrateur | oui | oui | oui |
| Gestionnaire de sites | oui | oui | oui |
| Client (rôle Utilisateur) du site | oui, avec une mention de lecture seule | non | oui, vers une adresse IP publique seulement, tant que le site a un seul backend |

Chaque envoi contrôle le rôle avant de lire le formulaire (`Panel.proxyAllowed`) : un Client ne reçoit aucun formulaire des trois onglets, et un envoi fait à la main est refusé sans rien changer.

Par l'API, la même règle vaut : lire demande la portée `reverse-proxy:read` et l'accès au site ; écrire le document ou vider le cache demande la portée `reverse-proxy:write` et un administrateur ou un gestionnaire de sites. Par MCP, lire et écrire sont réservés aux administrateurs et aux gestionnaires de sites. Les commandes `wpanelctl` sont réservées à root (voir 10.1).

## 10. Le document

Un document JSON par site, table `w3panel_site_proxy` du cœur (colonnes `document`, `previous`, `updated_by`). Exemple :

```json
{"version":1,
 "groups":[{"id":"g1","name":"Application","scheme":"http","method":"least_conn",
            "backends":[{"host":"10.0.0.5","port":8080,"weight":3,"role":"active"},
                        {"host":"10.0.0.6","port":8080,"weight":1,"role":"active","max_conns":100},
                        {"host":"10.0.0.7","port":8080,"weight":1,"role":"backup"}]},
           {"id":"g2","name":"API","scheme":"https","method":"round_robin",
            "backends":[{"host":"backend.example.com","port":8443,"weight":1,"role":"active"}]}],
 "rules":[{"domain":"","path":"/","group":"g1","preset":"websocket","rewrite":{"mode":"keep"}},
          {"domain":"","path":"/api","group":"g2","preset":"http","rewrite":{"mode":"strip"},
           "host":"backend.example.com",
           "headers":[{"action":"send","name":"X-Site","value":"main"},
                      {"action":"remove","name":"Server"}]}],
 "cache":{"enabled":true,
          "rules":[{"path":"/static","duration":86400},
                   {"path":"/api/public","duration":60,"force":true}],
          "exclude":["/static/private"],
          "cookies":["PHPSESSID","wordpress_logged_in_"],
          "stale":true,"size_mib":512}}
```

| Champ | Valeurs acceptées |
|---|---|
| `version` | `1` |
| `groups` | 1 à 10 groupes |
| `groups[].id` | `g1` à `g999` ; jamais saisi |
| `groups[].name` | libellé de 40 caractères au plus ; il n'entre pas dans le vhost |
| `groups[].scheme` | `http`, `https` |
| `groups[].method` | `round_robin`, `least_conn`, `ip_hash` |
| `groups[].backends` | 1 à 20 backends, dont au moins un `active` ; pas deux de même adresse et de même port ; pas de `backup` avec `ip_hash` |
| `backends[].host` | adresse IPv4 ou IPv6, ou nom d'hôte en minuscules. Une adresse IP seulement dès que le groupe a plusieurs backends ou que le backend a une limite de connexions |
| `backends[].port` | 1 à 65535 |
| `backends[].weight` | 1 à 100 |
| `backends[].role` | `active`, `backup`, `disabled` |
| `backends[].max_conns` | absent (sans limite), ou 1 à 100000 |
| `rules` | 1 à 20 règles, dont la règle par défaut (`domain` vide, `path` `/`) ; pas deux règles de même domaine et de même chemin |
| `rules[].domain` | vide, ou nom de domaine en minuscules, avec au moins un point ; à l'enregistrement, un des domaines servis par le site |
| `rules[].path` | `/` suivi de `[A-Za-z0-9._~/-]`, 200 caractères au plus, sans `//` ni `..`, sans barre finale (sauf `/`) |
| `rules[].group` | identifiant d'un groupe du document |
| `rules[].preset` | `http`, `websocket`, `sse`, `grpc` |
| `rules[].rewrite` | `keep` ; `strip` (pas sur `/`) ; `replace` avec `to`, un chemin de même forme, sans barre finale hors de la règle `/`. Une règle `grpc` garde `keep` |
| `rules[].host` | absent, ou nom d'hôte en minuscules |
| `rules[].headers` | 10 lignes au plus : `action` (`send`, `remove`, `add`), `name`, `value` (absente pour `remove`) |
| `cache` | absent : cache coupé, réglages par défaut |
| `cache.enabled` | `true`, `false` |
| `cache.rules` | 10 règles au plus ; pas deux de même chemin ; aucune sous un préfixe exclu |
| `cache.rules[].path` | même forme que `rules[].path` |
| `cache.rules[].duration` | `60`, `300`, `3600`, `86400` ou `604800` secondes |
| `cache.rules[].force` | absent, ou `true` (durée imposée) |
| `cache.exclude` | 10 chemins au plus, de même forme ; jamais `/` ; sans doublon |
| `cache.cookies` | 20 noms au plus : une lettre, un chiffre ou `_`, puis `[A-Za-z0-9._-]`, 64 caractères au plus ; sans doublon, casse ignorée |
| `cache.stale` | `true`, `false` |
| `cache.size_mib` | absent (taille par défaut du serveur), ou 16 à 102400 |

Un champ inconnu, un texte après le document ou un document de plus de 64 Kio sont refusés. Chaque refus désigne la valeur en cause (`rules[1].headers[0].value`).

Rien de ce qui entre dans le vhost ne vient tel quel d'une saisie : adresses, ports, chemins, noms et valeurs d'en-têtes sont contrôlés par une expression stricte, le reste est pris dans des listes fermées. Une valeur d'en-tête ne peut ni fermer la chaîne où elle est écrite, ni nommer une variable de nginx.

`Config.Sort` range les règles à l'enregistrement (règles communes d'abord, puis par domaine, puis par chemin) : le même ensemble de règles donne le même document. Les champs `host`, `headers` et `max_conns` sont absents quand ils sont vides, et `cache` tant que le cache n'a jamais été réglé : un document d'avant ces champs garde son sens et son vhost, à l'octet près. Les listes du cache sont rangées elles aussi (règles et préfixes par chemin, cookies par nom).

### 10.1 Lire et écrire le document : API, `wpanelctl` et MCP

Un site jamais réglé rend le document que donne son adresse, comme ses onglets ; rien n'est écrit. Le premier document enregistré le fait passer au vhost généré. Un vhost manuel n'a pas de document : il n'est ni lu ni remplacé, son remplacement se demande dans le panneau (section 3).

Le document se lit et se remplace en entier. Il passe par le chemin des formulaires : mêmes contrôles, même rendu, vhost contrôlé par root et par `nginx -t`, retour à l'état d'avant au moindre refus. Rien d'autre n'écrit le vhost.

| Route (sous `/api/v1`) | Portée | Rôle minimal | Effet |
|---|---|---|---|
| `GET /sites/{site}/reverse-proxy` | `reverse-proxy:read` | Client du site | rend le document : celui qui est enregistré, ou celui que donne l'adresse d'un site jamais réglé |
| `PUT /sites/{site}/reverse-proxy` | `reverse-proxy:write` | gestionnaire de sites | remplace le document ; rend le document enregistré, règles rangées |
| `POST /sites/{site}/reverse-proxy/cache/purge` | `reverse-proxy:write` | gestionnaire de sites | sans corps, ou `{"address":""}` : tout le cache du site ; `{"address":"/chemin"}` : ce chemin pour chaque domaine servi ; `{"address":"https://nom/chemin"}` : cette adresse seule |

| Code | Statut | Cas |
|---|---|---|
| `REVERSE_PROXY_INVALID` | 422 | document refusé (le message désigne la valeur en cause), ou adresse à retirer du cache refusée |
| `INVALID_VHOST` | 422 | nginx a refusé la configuration : son message est rendu, rien n'a changé |
| `REVERSE_PROXY_CACHE_DISABLED` | 409 | purge demandée alors que le cache est coupé |
| `REVERSE_PROXY_MANUAL_VHOST` | 409 | le vhost est manuel : il n'a pas de document |
| `NOT_A_REVERSE_PROXY` | 422 | le site est d'un autre type |
| `INVALID_JSON` | 400 | corps illisible, ou champ inconnu |

Le document rendu par `GET` peut être renvoyé tel quel par `PUT` : le document enregistré et le vhost d'un site configuré restent les mêmes, à l'octet près (le vhost repasse par `nginx -t` et nginx est rechargé) ; un site simple passe au vhost généré et sert la même chose. Activer le cache par `PUT` déclare sa zone, le couper la vide, comme par l'onglet. La réponse vient quand nginx est rechargé : il n'y a pas de tâche à suivre.

```bash
curl -sS "$API/sites/app.example.com/reverse-proxy" -H "$AUTH" | jq .data > proxy.json
# modifier proxy.json, puis :
curl -sS -X PUT "$API/sites/app.example.com/reverse-proxy" -H "$AUTH" -H 'Content-Type: application/json' --data @proxy.json
curl -sS -X POST "$API/sites/app.example.com/reverse-proxy/cache/purge" -H "$AUTH" -H 'Content-Type: application/json' -d '{"address":"/catalogue"}'
```

Commandes, réservées à root :

| Commande | Effet |
|---|---|
| `wpanelctl site:reverse-proxy:show --domainName=app.example.com` | écrit le document, indenté |
| `wpanelctl site:reverse-proxy:apply --domainName=app.example.com < proxy.json` | lit un document sur l'entrée standard et l'applique |
| `wpanelctl site:reverse-proxy:reset --domainName=app.example.com [--force]` | ramène au vhost simple et efface la configuration, comme le bouton de l'onglet Vhost (section 8) ; demande confirmation, ou `--force` |
| `wpanelctl site:reverse-proxy:cache:purge --domainName=app.example.com [--address=/chemin]` | vide le cache du site, ou en retire une adresse |

Un refus est écrit et la commande rend le code 1 : rien n'a changé. Le document écrit par `show` se relit par `apply`.

**Par MCP** ([module MCP](doc_modules-optionnels.md)), deux outils : `read_reverse_proxy` rend le document, `update_reverse_proxy` le remplace (accès complet). Chaque backend du nouveau document (protocole, adresse et port) doit déjà être dans la configuration du site : une adresse nouvelle ne se donne que dans le panneau, comme pour `update_vhost`. Groupes, règles, poids, rôles, méthode et cache se changent librement.

**Dans la sauvegarde distante**, le document est gardé avec les réglages du site (`site-settings.json`, clé `reverseProxySettings.configuration`), seulement pour un site configuré. Une restauration montre ces réglages et ne les applique pas ; pour remettre la configuration, enregistrez la valeur de cette clé dans un fichier et donnez-le à `site:reverse-proxy:apply`.

Un document remplacé est écrit au journal d'audit (`SITE_REVERSE_PROXY_DOCUMENT`), une purge (`SITE_REVERSE_PROXY_CACHE_PURGE`) et un retour au vhost simple (`SITE_REVERSE_PROXY_RESET`) aussi, au nom de la clé d'API, de l'appelant de `wpanelctl` ou du propriétaire du jeton MCP. La colonne `updated_by` du document porte `api:<clé>@<utilisateur>`, `wpanelctl:<appelant>` ou `mcp:<utilisateur>`.

L'API n'a pas de route pour revenir au vhost simple : panneau ou `site:reverse-proxy:reset`.

## 11. Le vhost et le journal d'accès

`proxyconf.Render` rend les blocs `upstream` des groupes de plusieurs backends (voir 11.3) et les blocs `server` du site, avec les jetons du cœur (`{{server_name}}`, `{{root}}`, certificat, `{{nginx_error_log}}`, `{{settings}}`) et trois jetons réservés aux proxys inverses :

| Jeton | Rendu |
|---|---|
| `{{proxy_access_log}}` | `access_log /var/log/w3panel/nginx/<compte>/access.log w3panel_proxy;` |
| `{{proxy_resolver}}` | `resolver <serveurs DNS> valid=30s;` ; vide sans serveur DNS |
| `{{proxy_cache_zone}}` | nom de la zone de cache du site (`w3site_<compte>`) : le rendu ne nomme jamais une zone lui-même |

Dans le modèle enregistré du site, ce rendu est précédé du bloc de redirection `www` du site, s'il en a un, et d'une ligne de commentaire (`proxyconf.Marker`) :

```nginx
# Generated by W3Panel from the reverse proxy settings. Changes made by hand are not kept.
```

### 11.1 Deux formes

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
# Reverse proxy: rule of each domain for the path /.
map $host $rproxy_7_1 {
  default r1;
  api.example.com r2;
}

server {
  …
  # Path /: to the rule of the domain.
  location / {
    recursive_error_pages on;
    error_page 418 = @rproxy_$rproxy_7_1;
    return 418;
  }

  # Rule /: group g1.
  location @rproxy_r1 { proxy_pass http://10.0.0.5:8080; … }

  # Rule api.example.com/: group g2.
  location @rproxy_r2 { proxy_pass http://10.0.0.6:9000; … }
}
```

`return 418` suivi de `error_page 418 = @…` est le renvoi de nginx vers une location nommée : méthode, corps et adresse de la requête sont gardés, et le code 418 ne sort jamais. Le nom de la variable porte l'identifiant du site (`$rproxy_<site>_<n>`) : il est unique sur le serveur. `rN` est le rang de la règle dans le document.

### 11.2 Cible et réécriture

| Règle | Backend | Forme |
|---|---|---|
| `/`, sans remplacement | adresse IP, ou `localhost` | `proxy_pass http://10.0.0.5:8080;` |
| `/`, remplacement `/app/` | adresse IP | `proxy_pass http://10.0.0.5:8080/app/;` ; dans une location nommée : `rewrite ^/(.*)$ /app/$1 break;` puis `proxy_pass` sans chemin |
| `/`, remplacement `/base/` | nom d'hôte | `{{proxy_resolver}}` puis `proxy_pass https://backend.example.com:8443/base$request_uri;` |
| autre chemin, « retirer » | adresse IP | `rewrite ^/api/?(.*)$ /$1 break;` puis `proxy_pass http://10.0.0.6:9000;` |
| autre chemin, « remplacer » par `/v2` | adresse IP | `rewrite ^/api(/.*)?$ /v2$1 break;` puis `proxy_pass` sans chemin |
| autre chemin | nom d'hôte | `{{proxy_resolver}}`, `set $rproxy_backend "backend.example.com:8443";`, puis `proxy_pass https://$rproxy_backend;` |

Un nom d'hôte est toujours résolu à la requête, jamais au chargement de nginx, où un nom introuvable bloquerait tous les sites du serveur. Le chemin d'une règle est protégé (`regexp.QuoteMeta`) avant d'entrer dans une expression.

Une règle qui garde le chemin l'envoie tel qu'il a été reçu. Une règle qui le réécrit envoie le chemin décodé puis recodé par nginx : `%20` reste `%20`, `%2F` devient `/`.

### 11.3 Groupes de plusieurs backends

Un groupe est écrit dans un bloc `upstream` dès qu'il a plusieurs backends, ou un seul avec une limite de connexions (`Group.Balanced`). Les blocs sont en tête du rendu, un par groupe cité par une règle, dans l'ordre du document :

```nginx
# Reverse proxy: backends of the group g1.
upstream rproxy_7_g1 {
  zone rproxy_7_g1 128k;
  least_conn;
  server 10.0.0.5:8080 weight=3 max_fails=3 fail_timeout=30s;
  server 10.0.0.6:8080 max_fails=3 fail_timeout=30s max_conns=100;
  server 10.0.0.7:8080 max_fails=3 fail_timeout=30s backup;
  server 10.0.0.8:8080 down;
}
```

- Le nom du bloc porte l'identifiant du site et celui du groupe (`rproxy_<site>_<groupe>`, `UpstreamName`) : il est unique sur le serveur.
- `zone` : mémoire partagée du groupe. Sans elle, chaque processus de nginx compterait seul les échecs et les connexions. 128 Kio tiennent vingt backends.
- `least_conn;` ou `ip_hash;` selon la méthode ; rien pour Round robin.
- `max_fails=3 fail_timeout=30s` : valeurs fixes (voir 6.3). `weight` n'est écrit que s'il diffère de 1.
- Un backend désactivé est écrit `down` : il ne reçoit rien, et garde sa place dans la répartition par adresse.

Les règles du groupe visent le bloc (`proxy_pass http://rproxy_7_g1;`, `grpc_pass grpc://rproxy_7_g1;`), avec les réécritures de 10.2, et portent la requête rejouée :

```nginx
    proxy_next_upstream error timeout http_502 http_503 http_504;
    proxy_next_upstream_tries 2;
```

Une règle gRPC porte `grpc_next_upstream` et `grpc_next_upstream_tries`. Un groupe qu'aucune règle ne cite n'écrit rien. Un backend seul sans limite de connexions garde la forme directe de 10.2, sans ces deux lignes : le vhost d'un site converti ne change pas.

**Nom TLS.** Vers un bloc `upstream`, `proxy_ssl_server_name on;` ferait envoyer à nginx le nom du bloc comme nom TLS (constaté sur nginx 1.28.3). Pour un groupe réparti en HTTPS, cette directive n'est donc écrite qu'avec un nom annoncé dans la règle, suivie de `proxy_ssl_name <nom>;`. Sans nom annoncé, aucun nom TLS n'est envoyé, comme vers un backend seul désigné par son adresse IP.

### 11.4 Préréglages, nom et en-têtes

- **HTTP, WebSocket, SSE** : directives du proxy inverse simple, avec `proxy_send_timeout` et `proxy_read_timeout` du préréglage ; SSE ajoute `proxy_buffering off;`.
- **gRPC** : `grpc_pass grpc://…` (`grpcs://` pour un groupe en HTTPS), `grpc_ssl_server_name on;` (backend seul ; voir 11.3 pour un groupe réparti), `grpc_set_header` pour `Host`, `X-Real-IP` et `X-Forwarded-*`, délais `grpc_*_timeout`. Aucune directive `proxy_*`.
- **Nom annoncé** : `proxy_set_header Host <nom>;` et, pour un groupe en HTTPS, `proxy_ssl_name <nom>;` (`grpc_ssl_name` en gRPC).
- **En-têtes** : `proxy_set_header Nom "valeur";`, `proxy_hide_header Nom;`, `add_header Nom "valeur" always;` (`grpc_set_header`, `grpc_hide_header` en gRPC). Un `add_header` dans une location annule ceux du bloc `server` : les en-têtes de sécurité du site y sont répétés.

Le même document rend le même texte, à l'octet près : `internal/proxyconf/testdata` porte vingt-neuf vecteurs (document et vhost attendu) pour les combinaisons de domaine, de chemin, de réécriture, de préréglage, d'en-têtes, de méthode, de poids, de rôle, de limite de connexions et de cache ; ils sont relus par `TestRenderVectors` et passés au contrôle de root par `TestContractReverseProxyVectors`. `TestVectorsPassNginxCheck` les passe au nginx de la machine (`nginx -t`), rendus par le cœur pour un site nu et pour un site protégé ; la CI le lance avec le nginx de Debian 13 et avec celui d'Ubuntu 26.04.

### 11.5 Limite des connexions et réécriture

La limite des connexions du cœur compte les `POST` vers l'adresse de connexion du site. Sa clé est lue au niveau du bloc `server` (`set $wpanel_login_key …`, `vhost.LoginLimitDirective`), avant les réécritures des locations : un envoi vers une adresse qu'une règle réécrit est compté comme les autres (`TestLoginLimitRendering`).

### 11.6 Journal d'accès

Le format `w3panel_proxy` (`/etc/nginx/conf.d/w3panel.conf`) est le format `w3panel` suivi de quatre champs :

```
up="10.0.0.5:8080" ust="200" urt="0.012" cache="-"
```

`up` : backend essayé ; `ust` : son code ; `urt` : son temps de réponse, jusqu'à l'en-tête (`$upstream_header_time`), pas la durée de la réponse entière ; `cache` : état du cache. Une requête rejouée vers un autre backend porte plusieurs valeurs, séparées par des virgules (`up="10.0.0.5:8080, 10.0.0.6:8080" ust="502, 200"`). Une connexion refusée par le backend s'écrit `ust="502"`. Quand nginx n'a trouvé aucun backend disponible dans un groupe, `up` porte le nom de son bloc (`up="rproxy_7_g1" ust="502"`). Un visiteur parti avant la réponse laisse `ust="-"`, avec le code 499. Le début de la ligne ne change pas : la page Logs et l'onglet Journaux la lisent comme avant. `proxyconf.ParseAccessLog` lit ces champs (`TestParseRealAccessLog` : lignes écrites par nginx 1.28.3) ; `proxyconf.Observe` en tire l'état des backends montré dans l'onglet Load Balancing (voir 6.4).

### 11.7 Cache

Cache coupé, ou activé sans règle qui garde quelque chose : le texte est celui du même document sans cache, à l'octet près. Sinon :

**Une location par chemin distinct**, règles de routage, règles de cache et préfixes exclus confondus. Chaque location sert la règle de routage au préfixe le plus long, et reçoit la règle de cache au préfixe le plus long (`Config.CacheRuleFor`) ; un préfixe exclu l'emporte sur toute règle. Le commentaire de la location le dit :

```nginx
  # Path /static: rule /, group g1, cached 1d.
  location ~ ^/static(/|$) {
    proxy_pass http://10.0.0.5:8080;
    …
    add_header X-Cache-Status $upstream_cache_status always;
    proxy_cache w3site_exwww01;
    proxy_cache_key "$scheme$host$request_uri";
    proxy_cache_valid 200 301 308 1d;
    proxy_cache_bypass $wpanel_cache_skip_request $http_upgrade $rproxy_7_session;
    proxy_no_cache $wpanel_cache_skip_request $http_upgrade $rproxy_7_session $wpanel_proxy_cache_bad_status;
    proxy_cache_use_stale error timeout http_500 http_502 http_503 http_504;
    proxy_cache_lock on;
  }

  # Path /static/private: rule /, group g1, not cached.
  location ~ ^/static/private(/|$) {
    proxy_pass http://10.0.0.5:8080;
    …
  }
```

Avec des règles propres à un domaine, une location nommée porte chaque couple de règle de routage et de règle de cache (`@rproxy_r1c2`).

| Directive | Rôle |
|---|---|
| `proxy_cache` | la zone du site, écrite par le cœur à la place de `{{proxy_cache_zone}}` |
| `proxy_cache_key` | `$scheme$host$request_uri` : une réponse par domaine et par adresse exacte. C'est la forme de la clé du cache de pages, que la purge de root sait calculer |
| `proxy_cache_valid 200 301 308` | la durée de la règle, quand le backend ne dit rien |
| `proxy_ignore_headers X-Accel-Expires Expires Cache-Control` | durée imposée seulement. `Set-Cookie` n'est jamais ignoré |
| `proxy_cache_bypass`, `proxy_no_cache` | `$wpanel_cache_skip_request` (méthode autre que `GET` et `HEAD`, en-tête `Authorization`), `$http_upgrade`, et la variable des cookies de session du site |
| `proxy_no_cache … $wpanel_proxy_cache_bad_status` | une erreur 5xx du backend n'est jamais écrite au cache. La variable n'est lue qu'à l'écriture : à la lecture, aucun backend n'a encore répondu |
| `proxy_cache_use_stale` | réponse périmée servie ; absent si le réglage est coupé |
| `proxy_cache_lock on` | un seul appel au backend par réponse absente |
| `add_header X-Cache-Status` | l'état du cache, avec les en-têtes de sécurité du site répétés (voir 11.4) |

Les cookies de session sont une table du niveau du fichier, propre au site ; elle n'est écrite que si la liste n'est pas vide :

```nginx
map $http_cookie $rproxy_7_session {
  default 0;
  "~*(^|[; ])(PHPSESSID|wordpress_logged_in_)" 1;
}
```

`$wpanel_cache_skip_request` et `$wpanel_proxy_cache_bad_status` sont déclarées dans `/etc/nginx/conf.d/w3panel.conf`, livré par le paquet (`TestRenderedVariablesAreDeclared`).

**La zone** est déclarée hors du vhost, dans `/etc/nginx/conf.d/w3panel-cache.conf`, écrit par `w3panel-root cache zones` avec les zones du cache de pages :

```nginx
proxy_cache_path /var/cache/nginx/w3panel/exwww01 levels=1:2 keys_zone=w3site_exwww01:2m max_size=256m inactive=7d use_temp_path=off;
```

Le contrôle des vhosts par root n'accepte `proxy_cache` que suivi de `off` ou de la zone du site, écrite en toutes lettres ; il refuse la zone d'un autre site, une variable, `proxy_cache_path` et `proxy_cache_purge` (`TestVhostCacheZone`, `TestContractReverseProxyCacheZone`).

## 12. Fonctionnement interne

| Fichier | Rôle |
|---|---|
| `internal/proxyconf/proxy.go` | `Proxy` (site, domaines servis, état, configuration), les trois états (`Mode`), `Error` et ses codes, `Marker`, `PurgeTarget` |
| `internal/siteproxy` | service du cœur, commun au panneau, à l'API, à `wpanelctl` et à MCP : `Read`, `Document`, `Save`, `SetAddress`, `Generate`, `Reset`, `Purge`, `AccessLog`, `CacheDefaultMiB` ; événements et données d'audit partagés (`DocumentAudit`, `PurgeAudit`) |
| `internal/store/sql/0050_site_proxy.sql` | table `w3panel_site_proxy` |
| `internal/pagecache/proxyzone.go` | zone de cache d'un proxy inverse : table `w3panel_site_proxy_cache`, `ProxyZoneOf`, `SetProxyZone`, `ProxyCacheZone` ; les zones sont écrites avec celles du cache de pages (`Zones`, `SyncZones`, `SyncZonesWith`, `SyncZonesWithout`) |
| `internal/rootop/cache.go`, `vhost.go` | `w3panel-root cache zones` (ligne `<clé> - <taille> - proxy`), `cache purge` ; contrôle de `proxy_cache` dans un vhost |
| `internal/proxyconf/config.go` | document : `Parse`, `Validate`, `CheckDomains`, `Match`, `Sort`, `Encode`, `FromSimpleURL`, `SimpleURL`, `SingleBackend`, `WithAddress` |
| `internal/proxyconf/render.go` | `Render` : du document au texte du vhost ; `UpstreamName` |
| `internal/api/routes/siteproxy.go` | routes de l'API, codes d'erreur (`proxyCodes`) |
| `internal/cli/siteproxy.go` | commandes `site:reverse-proxy:show`, `apply`, `reset`, `cache:purge` |
| `internal/panel/moduleproxy.go`, `internal/modules/mcp/proxytools.go` | configuration prêtée à MCP (`EndpointHost.ReverseProxy`), sans adresse de backend nouvelle ; outils |
| `internal/proxyconf/cache.go` | cache du document : `Cache`, `CacheRule`, contrôles, `CacheRuleFor`, `CacheStatsOf` |
| `internal/panel/siteproxypages.go` | routes des onglets, droits, vue, « Use the generated vhost », « Go back to the simple vhost » |
| `internal/panel/siteproxyforms.go`, `siteproxycache.go` | formulaires des règles, des groupes et des backends ; du cache |
| `internal/panel/siteproxynew.go` | champs de la création (autres adresses, cache) : `proxyNewConfig` en tire le document et le contrôle avant la création, `proxyNewApply` l'enregistre ensuite par `siteproxy.Save` |
| `internal/proxyconf/accesslog.go` | lecteur du journal d'accès |
| `internal/proxyconf/status.go` | `Observe` : état des backends tiré du journal d'accès |
| `web/templates/Frontend/Site/ReverseProxy/` | gabarits `routing`, `balancing`, `cache`, `manual` (vhost manuel), `notice` (mentions), `failure` (refus) |

**Vhost généré.** `siteops.UpdateVhostTemplate` et `siteops.UpdateReverseProxyURL` refusent un site qui a un document (`site.Repo.ProxyConfigured`), sous le verrou du site. Pour changer l'adresse, le panneau passe par `siteproxy.SetAddress` : document récrit (`WithAddress`) pour un site configuré à un seul backend, `UpdateReverseProxyURL` pour les autres états, refus (`MsgSeveral`) pour plusieurs backends. La même adresse renvoyée ne change rien.

**Les trois états** (`siteproxy.Service.Read`). L'état d'un proxy inverse se lit, il n'est pas enregistré :

| État | Condition | Configuration rendue |
|---|---|---|
| `configured` | une ligne dans `w3panel_site_proxy` | le document enregistré ; illisible, c'est une erreur |
| `simple` | pas de ligne ; vhost aux mêmes directives que le modèle livré (`resources.ReverseProxyVhost`) ; adresse qu'un document sait dire | tirée de l'adresse (`FromSimpleURL`), jamais enregistrée par la lecture |
| `manual` | le reste : vhost modifié à la main ou d'une autre version, adresse avec des arguments ou un compte | aucune, avec la raison |

`Save` convertit un site `simple` ; il refuse un site `manual`. Le panneau, l'API, `wpanelctl` et MCP passent tous par lui.

**Un changement** (`Save`, `Generate`, `Reset`), sous le verrou du site :

1. le site est relu et son état est établi de nouveau. `Save` accepte un site simple ou configuré. `Generate` prend un site simple, ou un vhost manuel si l'appelant le demande (bouton « Use the generated vhost »). `Reset` demande un site configuré ;
2. le document est rangé, contrôlé et rendu (`Sort`, `Validate`, `CheckDomains`, `Render`) ; pour `Reset`, le modèle `ReverseProxy` de la table des modèles est repris, sans lire le document ;
3. le modèle est assemblé : bloc de redirection, ligne `Marker`, rendu ;
4. `siteops.ApplyVhost` l'écrit par `w3panel-root`, lance `nginx -t`, recharge nginx, et remet l'ancien fichier en cas d'échec ;
5. une transaction enregistre le modèle, l'adresse, le document (celui en place passe dans `previous`, colonne que rien ne relit encore). Si elle échoue, le vhost d'avant est remis en service.

**La zone de cache** suit le même chemin. Le document dit la zone que le nouveau vhost cite ; la table `w3panel_site_proxy_cache` (une ligne par site, taille vide pour celle du serveur) dit celle que nginx connaît. nginx refuse un vhost qui cite une zone inconnue (`"proxy_cache" zone … is unknown`), d'où l'ordre :

- cache activé, ou taille changée : la zone est écrite **avant** le vhost (`SyncZonesWith`, puis l'étape 4) ;
- cache coupé, ou retour au vhost simple : le vhost est écrit d'abord, puis la zone est retirée avec son dossier (`SyncZonesWithout`) ;
- la ligne de la table est écrite dans la transaction de l'étape 5.

Un échec à n'importe quelle étape remet les zones de la base et le vhost d'avant, dans l'ordre que nginx accepte. La purge (`siteproxy.Purge`) ne vaut que pour un site qui a une zone ; le nom demandé doit être un domaine servi par le site (`PurgeTarget`), et le chemin est contrôlé par le cœur puis par root. Un site supprimé perd sa ligne par la clé étrangère, et sa zone à la réécriture que lance la suppression.

Ni les pages, ni l'API, ni les commandes, ni MCP ne touchent à nginx par un autre chemin.

**Un formulaire** modifie une copie de la configuration lue et la rend à `siteproxy.Save`, où elle est rangée, contrôlée et rendue. Le rôle et le jeton sont contrôlés avant (`proxyPosted`). Le navigateur n'envoie que des valeurs de formulaire ; la page ne fait que des mises en forme sans risque (barre finale, casse d'un nom, écriture canonique d'une adresse IP) et laisse tout jugement à `Validate`.

**État observé** (`status.go`). À l'affichage de l'onglet Load Balancing, et de lui seul, `siteproxy.AccessLog` rend les 2000 dernières lignes du journal d'accès du site, lues sous son compte (`sitelogs.Read`). `Observe` rattache chaque essai à un backend par la valeur de son adresse (nginx et le document n'abrègent pas une adresse IPv6 de la même façon), garde l'état du dernier essai de moins de 15 minutes, et compte à part les requêtes dont `up` porte le nom du bloc du groupe. Le journal d'un site simple n'a pas ce champ : ses backends sont « Not observed » jusqu'au premier réglage enregistré. Un journal illisible ne coûte pas la page.

| Route | Champs |
|---|---|
| `GET /site/<domaine>/reverse-proxy/routing` | `?edit=<domaine>\|<chemin>` ouvre la règle dans le formulaire |
| `POST /site/<domaine>/reverse-proxy/routing` | `key` (règle modifiée, vide pour un ajout), `domain`, `path`, `group`, `preset`, `rewrite`, `rewrite_to`, `host`, `header_action_N`, `header_name_N`, `header_value_N` (N de 0 à 9) |
| `POST /site/<domaine>/reverse-proxy/routing/delete` | `key` |
| `GET /site/<domaine>/reverse-proxy/balancing` | `?edit=<groupe>` ouvre le groupe dans son formulaire ; `?backend=<groupe>\|<adresse:port>` ouvre un backend ; `?group=<groupe>` prépare l'ajout d'un backend au groupe |
| `POST /site/<domaine>/reverse-proxy/balancing` | `id` (vide pour un ajout), `name`, `scheme`, `method` ; `host` et `port` du premier backend, à l'ajout seulement |
| `POST /site/<domaine>/reverse-proxy/balancing/delete` | `id` |
| `POST /site/<domaine>/reverse-proxy/balancing/backend` | `group`, `key` (`adresse:port` du backend modifié, vide pour un ajout), `host`, `port`, `weight`, `role`, `max_conns` |
| `POST /site/<domaine>/reverse-proxy/balancing/backend/delete` | `group`, `key` |
| `GET /site/<domaine>/reverse-proxy/cache` | `?rule=<chemin>` ouvre la règle de cache dans son formulaire |
| `POST /site/<domaine>/reverse-proxy/cache` | `enabled` (`1` active, autre valeur coupe) |
| `POST /site/<domaine>/reverse-proxy/cache/rule` | `key` (chemin de la règle modifiée, vide pour un ajout), `path`, `duration`, `force` |
| `POST /site/<domaine>/reverse-proxy/cache/rule/delete` | `key` |
| `POST /site/<domaine>/reverse-proxy/cache/exclude` | `path` |
| `POST /site/<domaine>/reverse-proxy/cache/exclude/delete` | `path` |
| `POST /site/<domaine>/reverse-proxy/cache/settings` | `cookies` (un nom par ligne), `stale`, `size` |
| `POST /site/<domaine>/reverse-proxy/cache/purge` | `address` (vide : tout le cache du site) |
| `POST /site/<domaine>/reverse-proxy/generate` | aucun : vhost généré à la place du vhost manuel |
| `POST /site/<domaine>/reverse-proxy/reset` | aucun : retour au vhost simple, puis à l'onglet Vhost |

Chaque `POST` porte le jeton `_token` (identifiant `site-reverse-proxy`) : sans lui, réponse 403. Réussite : retour à l'onglet (302). Refus : l'onglet, avec le motif (422).

**Codes de refus** (`proxyconf.Error`) : `not_reverse_proxy`, `not_held` (aucun document), `custom_vhost`, `invalid_vhost` (refus de nginx, avec son message), `invalid_configuration`, `read_only`, `no_cache` (purge d'un site sans zone).

**Journal d'audit.**

| Événement | Contenu |
|---|---|
| `SITE_REVERSE_PROXY_CREATE` | création du site ; avec plusieurs adresses ou le cache : nombre de backends, règle de cache, et `configured` (faux si la configuration a été refusée après la création) |
| `SITE_REVERSE_PROXY_SETTINGS_UPDATE` | adresse changée dans Paramètres |
| `SITE_REVERSE_PROXY_GENERATE` | vhost manuel remplacé : `site`, `oldVhost` (l'ancien modèle) |
| `SITE_REVERSE_PROXY_RESET` | retour au vhost simple : `site` et l'adresse gardée |
| `SITE_REVERSE_PROXY_RULE` | `site`, `domain`, `path`, `group`, `preset`, `rewrite`, `headers` (nombre de lignes), `new` |
| `SITE_REVERSE_PROXY_RULE_DELETE` | `site`, `domain`, `path`, `group` |
| `SITE_REVERSE_PROXY_GROUP` | `site`, `group`, `name`, `scheme`, `method`, `new` ; `backend` à l'ajout |
| `SITE_REVERSE_PROXY_GROUP_DELETE` | `site`, `group`, `name` |
| `SITE_REVERSE_PROXY_BACKEND` | `site`, `group`, `backend`, `weight`, `role`, `maxConns`, `new` |
| `SITE_REVERSE_PROXY_BACKEND_DELETE` | `site`, `group`, `backend` |
| `SITE_REVERSE_PROXY_CACHE` | `site`, et `enabled` (interrupteur) ou `cookies` (nombre), `stale`, `sizeMiB` (réglages) |
| `SITE_REVERSE_PROXY_CACHE_RULE` | `site`, `path`, `duration`, `force`, `new` |
| `SITE_REVERSE_PROXY_CACHE_RULE_DELETE` | `site`, `path` |
| `SITE_REVERSE_PROXY_CACHE_EXCLUDE`, `SITE_REVERSE_PROXY_CACHE_EXCLUDE_DELETE` | `site`, `path` |
| `SITE_REVERSE_PROXY_CACHE_PURGE` | `site`, `all` ; pour une adresse : `path` (sans ses arguments) et `hosts` (nombre de domaines) |
| `SITE_REVERSE_PROXY_DOCUMENT` | document remplacé par l'API, `wpanelctl` ou MCP : `site`, `groups` et `rules` (nombres), `cache` (activé ou non) |

La valeur d'un en-tête, les noms des cookies de session et les arguments d'une adresse purgée ne sont jamais écrits au journal d'audit.

Le cache passe par les opérations root du cache de pages (`cache zones`, `cache purge`).

**Essais.** `internal/panel/siteproxy_test.go`, `siteproxy_routing_test.go`, `siteproxy_balancing_test.go` et `siteproxy_cache_test.go` éprouvent les onglets dans le vrai panneau, avec les vraies opérations du cœur ; `internal/siteproxy/siteproxy_test.go` éprouve le service seul, `internal/proxyconf` le document, le rendu et la lecture du journal; l'API, les commandes, MCP et la sauvegarde ont leurs essais dans leurs paquets. Seules les commandes du système sont simulées, et les vhosts sont vraiment écrits dans un dossier temporaire.

| Garantie | Test |
|---|---|
| le premier réglage convertit le site, qui sert la même chose ; un autre site n'est jamais touché | `TestFirstSettingConvertsTheSite`, `TestConvertedVhostIsEquivalent` |
| refus de nginx, rechargement en échec, base en échec : tout revient à l'état d'avant | `TestFailureKeepsEverything`, `TestFirstSettingConvertsTheSite` |
| chaque valeur interdite est refusée, dont les caractères spéciaux d'un en-tête | `TestValidateRefuses`, `TestValidateAccepts` |
| la règle servie par le vhost est celle de `Config.Match`, pour chaque domaine et chaque chemin | `TestMatch`, `TestRenderFollowsMatch` |
| réécritures, forme du vhost, en-têtes, délais | `TestRenderRewrites`, `TestRenderShape`, `TestRenderHeaders`, `TestPresetTimeouts` |
| formulaires des règles et des groupes ; un refus ne change rien | `TestRoutingForms`, `TestRoutingFormRefusals`, `TestGroupForms` |
| domaines du site ; règle d'un domaine retiré | `TestCheckDomains`, `TestRuleOfARemovedDomain` |
| blocs `upstream` : méthode, poids, rôles, limite ; un backend seul reste écrit en direct | `TestRenderUpstreams`, `TestBalanced`, `TestRenderSingleBackendsStayDirect` |
| requête rejouée et nom TLS d'un groupe réparti | `TestRenderRetry`, `TestRenderTLSNameOfBalancedGroups` |
| formulaires des backends ; vingt backends au plus | `TestBackendForms`, `TestBackendLimit`, `TestBackendHeldByName` |
| état observé : chaque état, journal réel de nginx, page | `TestObserve`, `TestObserveWithoutRecentTraffic`, `TestObserveRealAccessLog`, `TestObservedStateInThePage` |
| cache : valeurs refusées, bornes de root, règle qui vaut pour un chemin | `TestCacheDefaults`, `TestCacheValidateRefuses`, `TestCacheBoundsAreThoseOfRoot`, `TestCacheRuleFor` |
| les trois états ; premier enregistrement d'un site simple ; vhost manuel jamais remplacé sans demande ; échec sans trace | `TestThreeModes`, `TestFirstSaveConverts`, `TestManualVhostNeedsAnExplicitRequest`, `TestFailureKeepsEverything` |
| le cache écrit dans le vhost est celui de `Config.CacheRuleFor` ; sans règle qui garde, le vhost est celui du document sans cache | `TestRenderCacheFollowsCacheRuleFor`, `TestRenderCacheShape`, `TestRenderCacheWithoutRuleKeepsNothing`, `TestCacheRuleKeeps` |
| cookies de session ; variables de nginx déclarées par le paquet ; une erreur du backend jamais gardée | `TestSessionPattern`, `TestRenderedVariablesAreDeclared`, `TestNginxProxyCacheBadStatusMap` |
| formulaires du cache : la zone avant le vhost à l'activation, après lui à la coupure ; un refus ne change rien | `TestCacheForms`, `TestCacheFormRefusals`, `TestCacheOnANewSite` |
| préréglages que le cache peut servir ; règle sans effet signalée | `TestCacheablePresets`, `TestCacheRuleOnAStream` |
| purge du site et d'une adresse, noms du site seulement, arguments hors du journal d'audit | `TestCachePurge`, `TestPurgeTarget` |
| échec en cours de route (nginx, root, base) : zones et vhost d'avant | `TestCacheFailuresRestoreEverything` |
| la zone part avec le site rendu ou supprimé ; celle d'un autre site reste | `TestCacheLeavesWithTheSite`, `TestProxyZones`, `TestProxyZoneNeverDoublesAKey`, `TestRebuildReverseProxyWithCache` |
| un vhost ne cite que la zone de son site | `TestVhostCacheZone`, `TestContractReverseProxyCacheZone`, `TestCacheZonesProxy`, `TestCacheZonesRefused`, `TestProxyCacheZoneToken` |
| répartition des états : calcul, journal réel de nginx, page | `TestCacheStatsOf`, `TestCacheStatsOfRealAccessLog`, `TestCacheStatusInThePage` |
| onglets d'un site simple pour les trois rôles ; un Client n'y modifie rien | `TestReverseProxyTabsOfASimpleSite`, `TestRoutingRights`, `TestCacheRights` |
| onglet Vhost : lecture seule pour tous une fois le site configuré, retour au vhost simple | `TestVhostTabOfAReverseProxy`, `TestHeldVhostIsNotEditedByHand` |
| adresse dans Paramètres : un seul backend, droits d'un Client, lien quand il y en a plusieurs | `TestAddressInSettings` |
| vhost manuel jamais remplacé sans le bouton, ancien vhost au journal d'audit ; adresse non reprenable | `TestManualVhostTabs`, `TestAddressThatCannotBeConfigured` |
| vhost simple retrouvé à l'identique, même après des règles ; vers le premier backend actif | `TestVhostTabOfAReverseProxy`, `TestRoutedSiteIsGivenBack`, `TestSimpleURLUsesTheFirstActiveBackend` |
| création par l'unique carte, à l'état simple ; adresse sans protocole refusée avec la forme attendue | `TestCreateAReverseProxy`, `TestReverseProxyAddressWithoutProtocol`, `TestNewReverseProxyStaysSimple` |
| création avec plusieurs adresses ou le cache : document, vhost et zone ; refus sous le champ en cause, tous au premier envoi, sans rien créer ; configuration refusée après la création | `TestNewReverseProxyWithAddressesAndCache`, `TestNewReverseProxyRefusals`, `TestNewReverseProxyShowsEveryRefusal`, `TestNewReverseProxyFallsBackToSimple` |
| une panne de la base ne montre aucun détail | `TestReverseProxyBreakdownHidesDetails` |
| API : le document lu se renvoie sans rien changer ; un document refusé, ou refusé par nginx, ne change rien ; un vhost manuel n'est ni lu ni remplacé ; purge | `TestReverseProxyReadThenWrite`, `TestReverseProxyRefusals`, `TestReverseProxyCachePurge` |
| API : clé, portée, rôle, accès au site ; un Client lit, un gestionnaire écrit ; schémas de la spécification | `TestReverseProxyRights`, `TestReverseProxySpecification` |
| tout texte montré par les onglets est traduit dans chaque langue, sauf la liste `pendingLabels` | `TestReverseProxyLabelsAreTranslated`, `TestReverseProxyTemplatesTranslateLiteralsOnly`, `TestCacheLabelsAreComplete` |
| chaque vecteur est accepté par `nginx -t` | `TestVectorsPassNginxCheck` |
| commandes : `show` relu par `apply`, retour au vhost simple confirmé, refus sans effet, réservées à root | `TestSiteReverseProxyCommands` |
| MCP : rôles, aucune adresse de backend nouvelle, même document sans effet | `TestReverseProxyTools` |
| la sauvegarde garde le document tel qu'il est enregistré | `TestSettingsCarryTheReverseProxyConfiguration` |

**Essai sur un vrai nginx** (1.28.3, Ubuntu 26.04, lancé sans privilège dans un dossier temporaire, hors de toute installation de W3Panel).

*Routage.* Les vhosts rendus par W3Panel pour les treize vecteurs du routage et pour un document d'essai, chacun en service et suspendu, avec bloc de redirection, limite des connexions, robots et adresses bloqués : les 28 sont acceptés par `nginx -t`. Sur le document d'essai, servi : routage par domaine et par chemin, règle du domaine avant la règle commune, retrait et remplacement du préfixe, backend désigné par un nom, WebSocket (101 puis écho) par une location par expression et par une location nommée, événements SSE reçus un par un, règle gRPC jusqu'à `grpc_pass`, en-têtes ajoutés, retirés et remplacés, corps d'un `POST` gardé, `/.env` refusé, site suspendu, limite des connexions tenue sur une règle qui réécrit. Avec le pare-feu applicatif (ModSecurity-nginx 1.0.3) au niveau du bloc `server` : une attaque dans les arguments, le corps, l'adresse ou un en-tête est refusée (403) et journalisée une fois, avec le renvoi par domaine comme sans lui, sur une règle qui réécrit comme sur une autre.

*Répartition.* Les vhosts rendus pour les vingt et un vecteurs, chacun en service et suspendu : les 42 sont acceptés par `nginx -t`. Sur le vecteur `lb-trial`, servi avec de vrais backends :

- un actif arrêté est essayé trois fois ; chaque fois la requête repart vers l'autre actif et le visiteur reçoit 200 ; ensuite nginx ne l'essaie plus ;
- un `GET` auquel le backend répond 503 est rejoué ; un `POST` ne l'est pas ;
- le second actif arrêté à son tour, le secours répond : aucun visiteur n'a vu d'erreur ;
- deux actifs arrêtés sans secours : 502, puis `up="rproxy_7_g3"` une fois les deux écartés ;
- limite d'une connexion : la seconde requête simultanée reçoit 502, avec `up="rproxy_7_g2"` ;
- IP hash : six requêtes sur le même backend, le backend désactivé jamais joint ; poids 3 et 1 : neuf requêtes contre trois ; Least connections : le backend occupé est évité ;
- groupe en HTTPS : aucun nom TLS sans nom annoncé, le nom annoncé sinon ;
- règle d'un domaine vers un groupe réparti, protections du cœur tenues, site suspendu (503).

Les 64 lignes du journal d'accès de cet essai sont dans `testdata/access-balancing.log` ; `TestObserveRealAccessLog` en tire l'état constaté pendant l'essai.

*Cache.* Les vhosts rendus pour les vingt-neuf vecteurs, chacun en service et suspendu, avec la zone déclarée telle que root l'écrit : les 58 sont acceptés par `nginx -t`. Sans la zone, un vhost du cache est refusé (`zone "w3site_example" is unknown`) et un vhost au cache coupé est accepté. Sur les vecteurs `cache-trial` et `cache-trial-domains`, servis en HTTPS avec de vrais backends :

- `MISS` puis `HIT` sans joindre le backend ; `HEAD` servi du cache ; un `POST` va toujours au backend ;
- adresse sans règle, préfixe exclu, préfixe voisin (`/staticfoo`), règle de routage en SSE malgré sa règle de cache : aucun en-tête `X-Cache-Status`, toujours le backend ;
- règle de routage en WebSocket : ses pages donnent `MISS` puis `HIT` ; à la même adresse, un WebSocket s'ouvre (101, `BYPASS`), avant comme après la mise en cache, pendant une page lente, et tient 66 secondes sans échange, avec un ou deux backends ;
- cookie de session (par début de nom, sans égard à la casse), `Authorization`, demande de WebSocket : `BYPASS`, et rien n'est gardé de la réponse ; un autre cookie, ou un nom qui contient celui d'un cookie de session sans commencer par lui : `HIT` ;
- `max-age` du backend suivi ; `no-store`, `private` et `Set-Cookie` jamais gardés ; durée imposée : `no-store` gardé, `Set-Cookie` toujours pas ;
- 301 gardé, 404 non gardé ; une erreur 500 que le backend dit gardable dix minutes n'est pas gardée, et la réponse 200 suivante l'est ;
- règle de cache sous une règle de routage qui retire son préfixe, règle avec un en-tête ajouté (en-têtes de sécurité répétés), groupe de deux backends ;
- arguments : une réponse par adresse exacte ;
- purge d'une adresse (le fichier que retire `w3panel-root cache purge`) : `MISS` puis `HIT`, les adresses voisines restent `HIT` ; purge du site : tout redevient `MISS` ;
- réponse périmée : backend qui répond 500, puis arrêté : `STALE`, code 200 ; une entrée encore valable reste `HIT` ; une adresse absente reçoit 502 ; backend revenu : `EXPIRED` puis `HIT`. Réglage coupé : le visiteur reçoit 500 puis 502, et l'erreur n'est pas gardée ;
- règles propres à un domaine : une entrée par domaine, chacune de son backend ; la purge d'une adresse pour un domaine laisse celle de l'autre ;
- site suspendu : 503, sans cache.

Les 71 lignes du journal d'accès de cet essai sont dans `testdata/access-cache.log` ; `TestCacheStatsOfRealAccessLog` en tire la répartition constatée.

## 13. Limites

- **État observé, pas surveillé.** W3Panel n'interroge pas les backends : l'état vient des requêtes des visiteurs, dans les 2000 dernières lignes du journal et le dernier quart d'heure. Un backend sans trafic récent est « No traffic », même en panne. Un backend désigné par un nom n'est pas observé. Un backend écarté par nginx n'est réessayé que toutes les 30 secondes : son état ne change qu'à ces essais. La même adresse dans deux groupes porte le même état dans les deux.
- **Réglages de panne fixes.** 3 échecs, 30 secondes, une requête rejouée : pas réglables. nginx libre n'a pas de contrôle actif des backends.
- **Plusieurs actifs arrêtés ensemble.** La requête n'est rejouée qu'une fois : tant que nginx n'a pas écarté les backends arrêtés (3 échecs chacun), une requête qui en essaie deux reçoit 502, même avec un secours. Avec un seul actif arrêté, aucun visiteur ne voit d'erreur.
- **Réponse 502, 503 ou 504 d'un backend.** Elle compte comme un échec : un backend qui répond 503 à dessein (maintenance) est écarté comme un backend en panne. Passez-le plutôt en rôle Disabled. Un `POST` n'est pas rejoué : le visiteur reçoit l'erreur du backend.
- **Limite de connexions.** Pas de file d'attente : 502 quand tous les backends du groupe sont à leur limite.
- **IP hash.** Pas de secours. Les visiteurs d'un même /24 IPv4 vont au même backend. La répartition change quand un backend est ajouté ou retiré ; un backend désactivé garde sa place.
- **Nom d'hôte.** Seulement dans un groupe d'un backend sans limite de connexions.
- **Nom TLS d'un groupe réparti en HTTPS.** Aucun nom n'est envoyé sans nom annoncé dans la règle ; le nom annoncé vaut pour tous les backends du groupe.
- **Cache et préréglage WebSocket.** En 0.64.0, une règle de cache ne gardait rien de ce que sert une règle de routage en WebSocket, dont la règle par défaut d'un site converti. Un site configuré avec cette version garde son vhost pendant la mise à jour : sa règle ne prend effet qu'au prochain réglage enregistré. Si une partie de ces adresses ne doit pas être gardée, excluez-la d'abord.
- **Cache essayé avec WebSocket.** Sur nginx 1.28.3 (Ubuntu 26.04) seulement : l'ouverture d'un WebSocket à une adresse gardée en cache n'a pas été essayée sur la version de Debian 13.
- **Une réponse par domaine.** La clé du cache porte le nom demandé : deux domaines du site ne partagent pas leurs réponses, même servis par la même règle.
- **Purge d'une adresse.** Elle retire l'adresse exacte, arguments compris, dans leur ordre. Une réponse gardée en plusieurs variantes (en-tête `Vary`) n'en perd qu'une : videz tout le cache. Pas de purge par préfixe ni par motif.
- **Durée imposée.** Elle garde une réponse que le backend dit privée ou à ne pas garder. Seuls `Set-Cookie`, les cookies de session, `Authorization` et les préfixes exclus protègent alors une page propre à un visiteur.
- **Cookies de session.** La liste est celle du site ; un cookie de session d'un autre nom ne contourne pas le cache. La comparaison se fait sur le début du nom.
- **Taille du cache.** C'est une limite souple : nginx la dépasse jusqu'au passage de son gestionnaire de cache. La mémoire des clés est fixe (2 Mio, de l'ordre de 16 000 réponses) ; une réponse non demandée pendant 7 jours est retirée. Couper le cache le vide.
- **Répartition des états.** Elle porte sur les 2000 dernières lignes du journal, toutes règles confondues, sans durée ni détail par règle.
- **API, commandes et MCP.** Le document se remplace en entier : pas de route par règle, par groupe ou par backend, et le document d'avant n'est pas rendu : lisez-le d'abord. L'état observé des backends et la répartition du cache ne s'y lisent pas. Un vhost manuel ne s'y remplace pas. Le retour au vhost simple se fait dans le panneau ou par `wpanelctl`, pas par l'API. MCP ne donne aucune adresse de backend nouvelle et ne vide pas le cache.
- **Textes en anglais.** Les écrans sont traduits dans toutes les langues du panneau. Restent en anglais les messages de l'API et de `wpanelctl`, et la raison donnée par nginx quand il refuse un vhost.
- **Règle d'un domaine retiré du site.** Elle bloque tout enregistrement tant qu'elle n'est pas changée ou supprimée (voir 5.5).
- **Chemin réécrit.** `%2F` devient `/` dans le chemin envoyé par une règle qui retire ou remplace son préfixe. Gardez le chemin si le backend distingue les deux.
- **Certificat du backend.** Le certificat d'un backend en HTTPS n'est pas vérifié, avec ou sans nom annoncé, comme pour un proxy inverse simple.
- **Vhost modifié à la main.** Routage, répartition et cache ne s'y ajoutent pas : il faut passer au vhost généré, et les modifications faites à la main sont perdues. Un site configuré ne se modifie plus à la main.
- **Backend désigné par un nom.** Il faut un serveur DNS dans `/etc/resolv.conf`. Si ces serveurs disparaissent après la conversion, le vhost suivant est écrit sans `resolver` et le backend répond 502 : donnez une adresse IP.
- **Retour à une version antérieure.** Ramenez d'abord les sites configurés au vhost simple : une version antérieure ne connaît ni les jetons ni le format de journal `w3panel_proxy` de leurs vhosts. Pas essayé.
- **Requête partielle (`Range`).** Une réponse gardée n'est servie par morceaux (206) que si le backend l'annonce par `Accept-Ranges`. Sans cet en-tête, la réponse entière est rendue (200), comme nginx le fait de lui-même.
- **Nouvelle configuration.** nginx la prend dans la seconde qui suit l'enregistrement : des requêtes reçues à cet instant peuvent encore suivre l'ancienne. Une connexion déjà ouverte (WebSocket, SSE) garde l'ancienne jusqu'à sa fin.
- **Essais.** L'ensemble a été essayé sur un serveur Ubuntu 26.04 (nginx 1.28.3) : trois états et trois rôles dans un navigateur, routage, répartition, cache, état observé, API, commandes, MCP, suspension, passage au vhost généré et retour au vhost simple. Sur Debian 13 (nginx 1.26.3), seuls les vhosts rendus sont contrôlés, par `nginx -t`. N'ont pas été essayés : un cache plein, l'effet d'un rechargement de nginx sur le compte des échecs, une vraie sauvegarde distante d'un site configuré, une vraie application gRPC (un écho gRPC l'a été).

Ces limites sont aussi dans [doc_limites-et-constats.md](../developpement/doc_limites-et-constats.md) (L407, L408, L410 à L416).
