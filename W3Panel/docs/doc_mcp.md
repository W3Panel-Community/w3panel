# Accès MCP d'un site

Le module MCP donne à un assistant IA compatible MCP (Claude Code, Cursor, VS Code…) l'accès à **un seul site**, avec un jeton propre à ce site : ses fichiers, ses bases de données, ses journaux et, pour un administrateur ou un gestionnaire de sites, son vhost. L'assistant lit et modifie les fichiers comme le gestionnaire de fichiers, sous le **compte Linux du site**, jamais en root. Il n'a aucune commande, aucun autre site, aucun réglage du panneau, et jamais plus de droits que le propriétaire du jeton dans le panneau. W3Panel n'appelle aucun fournisseur d'IA et ne voit pas les conversations : c'est le client de l'utilisateur qui se connecte au panneau et appelle les outils.

C'est un module compilé dans le panneau, désactivé par défaut. Décisions : G-413 à G-416, G-420 et G-425 dans `doc_decisions.md` ; plan : `todo_module-mcp.md`.

Pour un accès complet (commandes, base de données, Git…), le compte SSH du site reste la voie prévue : un assistant qui sait lancer des commandes (Claude Code) peut s'en servir par `ssh`. Il voit alors tout ce que le compte du site peut faire.

## 1. Mise en service

1. **Domaine du panneau avec un vrai certificat** (Paramètres, domaine du panneau, Let's Encrypt) : les clients MCP refusent un certificat autosigné. Sans domaine de panneau réglé, l'onglet affiche un bandeau rouge, même derrière un proxy (Cloudflare) qui présente déjà un certificat valide : dans ce cas le client marche malgré le bandeau.
2. **Modules** : activer « MCP » (aucun programme exigé).
3. Même page, dans la carte du module MCP : ouvrir l'accordéon **« Sites: 0 of N »**, cocher chaque site concerné, puis **Save**. Aucun site n'est coché par défaut.
4. L'onglet **MCP Access** paraît alors sur ces sites, pour quiconque a accès au site : administrateur, gestionnaire de sites et client.

En ligne de commande (root) : `wpanelctl module:enable --name=mcp`, puis `wpanelctl module:site:enable --name=mcp --domainName=…`. Les jetons ne se gèrent que dans l'onglet (ni API ni `wpanelctl`).

## 2. Créer un jeton

Dans l'onglet **MCP Access** du site, carte **Tokens** : un nom (pour s'y retrouver : « claude-code-portable »), une durée (7, 30, 90 ou 365 jours ; 30 par défaut ; jamais illimitée) et la case **Read only**, puis **Create a token**.

**Read only** (G-427) est cochée d'office : le jeton n'a que les outils de lecture (§4.4). Décochée, il a l'accès complet. L'accès d'un jeton est fixé à sa création : pour en changer, le révoquer et en créer un autre. Les jetons créés avant G-427 ont l'accès complet.

Le jeton (`lpmcp_…`) s'affiche **une seule fois**, avec la commande prête pour Claude Code. Il appartient au compte qui l'a créé et ne vaut que pour ce site. Quiconque le détient peut lire (lecture seule) ou modifier (accès complet) les fichiers et les bases du site : il se garde comme un mot de passe.

## 3. Configurer le client

Adresse du serveur : celle qu'affiche l'onglet, `https://<domaine du panneau>:<port>/mcp`. Authentification : en-tête `Authorization: Bearer <jeton>` (le jeton dans l'adresse est refusé).

**Claude Code** (la commande de l'onglet) :

```
claude mcp add --transport http w3panel-www-exemple-com https://panel.exemple.com:8443/mcp --header "Authorization: Bearer lpmcp_…"
```

Puis `claude mcp list` pour vérifier, et `/mcp` dans une session.

**Cursor** (`~/.cursor/mcp.json`) et **VS Code** (`.vscode/mcp.json`, clé `servers` au lieu de `mcpServers`) :

```json
{
  "mcpServers": {
    "w3panel-www-exemple-com": {
      "url": "https://panel.exemple.com:8443/mcp",
      "headers": { "Authorization": "Bearer lpmcp_…" }
    }
  }
}
```

Un client qui n'accepte qu'OAuth (certains clients web) ne peut pas se connecter : le panneau n'offre pas OAuth.

## 4. Outils

Chemins relatifs au dossier `htdocs` du site : `/` en est la racine. Le dossier servi par le site est en général `/<domaine>` (par exemple `/www.exemple.com/index.php`).

| Outil | Rôle |
|---|---|
| `list_files` | contenu d'un dossier (1 000 entrées au plus, dossiers d'abord) |
| `get_file_info` | type (fichier, dossier, lien), taille, date, droits |
| `read_file` | fichier texte UTF-8 ; un binaire est renvoyé vers `download_file` |
| `download_file` | fichier quelconque, en base64 |
| `write_file` | crée ou remplace un fichier texte ; dossiers manquants créés |
| `upload_file` | crée ou remplace un fichier quelconque, depuis du base64 |
| `create_directory` | dossier (le parent doit exister) |
| `rename_file`, `rename_directory` | renomme ou déplace ; rien n'est écrasé ; jamais un dossier protégé (§4.1) |
| `delete_file`, `delete_directory` | supprime ; un dossier non vide seulement avec `recursive: true` ; jamais un dossier protégé (§4.1) |
| `change_permissions` | droits en octal (640, 600…) d'une seule entrée, **seulement à la baisse** (§4.1) |

Fichiers de 8 Mio au plus, lus ou écrits en entier. L'antivirus du serveur, s'il est actif, analyse tout ce qui est écrit.

Bases, journaux et vhost (G-425) :

| Outil | Rôle |
|---|---|
| `list_databases` | bases du site, moteur (`mysql`, `postgresql`), utilisateurs et leurs droits ; jamais un mot de passe |
| `create_database` | base et premier utilisateur en lecture-écriture, comme le panneau (noms de 6 à 12 caractères, règles des mots de passe) ; moteur et interclassement au choix |
| `create_database_user` | utilisateur d'une base du site, lecture-écriture ou lecture seule (`read_only`) |
| `query_database` | une instruction de lecture ; 500 lignes et 1 Mio au plus, en JSON |
| `execute_sql` | modifie les **données** (INSERT, UPDATE, DELETE), en une transaction ; **sauvegarde de la base d'abord** |
| `delete_database` | supprime une base et ses utilisateurs ; **sauvegarde de la base d'abord** |
| `read_logs` | journaux nginx (`access.log`, `error.log`…) ou PHP-FPM du site : liste des fichiers, puis les 10 à 2 000 dernières lignes |
| `read_vhost`, `update_vhost` | modèle du vhost ; **administrateur et gestionnaire de sites seulement** (comme la page Vhost) ; copie de l'ancien d'abord |

Informations, Node.js et Redis (G-426), avec les droits de l'onglet Paramètres du site (tout compte qui a accès au site) :

| Outil | Rôle |
|---|---|
| `get_site_info` | type du site, domaine principal et domaines associés, dossier servi, suspension ; version PHP et versions installées (site PHP) ; version Node.js et versions proposées (sites PHP et Node.js) ; version Python et versions installées (site Python) ; Redis (actif, en marche, limite, socket) |
| `set_nodejs_version` | installe une version de la liste (12 à 26) par nvm, sous le compte du site, et la met par défaut ; sites PHP et Node.js seulement ; jusqu'à 3 minutes ; un site Node.js relance son application ; les versions déjà installées restent |
| `set_redis` | active ou désactive le Redis du site ; la limite reste celle de l'administrateur ; désactiver vide le cache |

Les versions de PHP et de Python se lisent seulement : changer de version PHP relance le pool, et les extensions installées varient d'une version à l'autre. Retirer Node.js d'un site PHP (« No Node.js ») reste dans le panneau.

### 4.2 Bases de données

- **Sauvegarde obligatoire** : avant `execute_sql` et `delete_database`, la base est copiée dans `/home/<compte>/backups/databases/<base>/<date>/<base>_<horodatage>_mcp.sql.gz`, comme la sauvegarde de nuit et avec la même durée de garde (7 jours). Si la copie échoue (disque plein, quota), rien n'est exécuté ni supprimé (journal : `backup_failed`). La réponse donne le fichier ; il se restaure par `wpanelctl db:import` ou le panneau.
- **Données seulement, tenu par le serveur SQL** : chaque lecture et chaque modification passe par un compte SQL temporaire créé pour l'appel, limité à cette seule base, puis supprimé. Lecture : `SELECT` seul. Modification : `SELECT`, `INSERT`, `UPDATE`, `DELETE` seuls (PostgreSQL : sur les tables et séquences existantes du schéma `public`). Créer, modifier ou supprimer une table, une procédure, un compte ou une autre base est donc refusé par MariaDB ou PostgreSQL eux-mêmes ; le panneau n'analyse pas le SQL. Lire un fichier du serveur (`LOAD_FILE`, `INTO OUTFILE`, `COPY … PROGRAM`) demande des droits que ce compte n'a pas.
- **Une transaction** : toutes les instructions d'un `execute_sql` passent ou aucune (sauf un `COMMIT` écrit dans le SQL lui-même). 30 secondes et 1 Mio de SQL au plus.
- **Seulement les bases du site** : une base d'un autre site est introuvable (`not_found`).
- **Mots de passe** : jamais au journal MCP ni dans le journal d'audit, jamais renvoyés.

### 4.3 Vhost

- **Balises inchangées** : la suite des balises `{{…}}` du nouveau modèle doit être exactement celle de l'ancien (mêmes noms, même nombre, même ordre) ; sinon refus (`placeholders_changed`), rien n'est copié ni écrit.
- **Rien hors du site** : chaque directive nouvelle (absente de l'ancien modèle avec les mêmes arguments) est contrôlée. `root` et `alias` restent dans `/home/<compte>/htdocs`, sans variable ni `..` ; `auth_basic_user_file` dans `/home/<compte>` ; `access_log` et `error_log` dans les journaux du site, `/dev/null` ou `off`. Aucune nouvelle cible `fastcgi_pass`, `proxy_pass`, `uwsgi_pass`, `scgi_pass`, `grpc_pass`, `memcached_pass`, sauf une balise du site (`unix:{{php_fpm_socket}}`). Aucune écoute sur un socket Unix. Refus : `invalid_vhost`. Sans cette règle, l'assistant aurait pu servir les fichiers d'un autre site ou faire exécuter du PHP par le pool d'un autre compte. L'administrateur garde ces libertés dans la page Vhost du panneau.
- Ensuite, les contrôles du panneau : `disable_symlinks` refusé, règles de w3panel-root, `nginx -t`, ancien vhost remis en cas d'échec.
- **Copie** de l'ancien modèle avant tout changement : `/home/<compte>/backups/vhost/vhost_<horodatage>.conf` (7 jours).

### 4.4 Jeton en lecture seule (G-427)

Outils permis : `list_files`, `get_file_info`, `read_file`, `download_file`, `list_databases`, `query_database` (compte temporaire qui ne peut que lire), `read_logs`, `get_site_info`, et `read_vhost` pour un administrateur ou un gestionnaire de sites. Les autres ne sont pas listés au client, et le serveur refuse leur appel comme celui d'un outil inconnu (`unknown_tool` dans l'historique). Les outils de lecture portent l'annotation MCP `readOnlyHint`, quel que soit le jeton.

### 4.1 Ce que l'assistant ne peut pas faire (G-420)

L'assistant ne peut pas supprimer le site, seulement les fichiers et dossiers qu'il contient.

- **Dossiers protégés** : la racine `/`, le dossier servi par le site (réglage « Root Directory » : `/www.exemple.com` ou `/www.exemple.com/public`) et chacun de ses parents sous `htdocs`. Ni supprimés (même avec `recursive`), ni renommés ou déplacés, ni changés de droits (même à la baisse). Refus : « This is the root directory of the website: it cannot be deleted, renamed or have its permissions changed. » (journal : `protected`). Un chemin qui y mène par un lien est reconnu. Ces dossiers sont relus à chaque appel : changer le dossier servi déplace la protection.
- **Droits seulement à la baisse** : le mode demandé ne peut ajouter aucun droit absent (bits spéciaux compris : setuid, setgid, sticky). Un fichier en 640 passe en 600 ou 640, jamais en 644 ou 660. Refus : « Permissions can only be lowered: current mode 0640. » (journal : `permissions_raise`). Pour remonter des droits : le gestionnaire de fichiers du panneau ou le compte SSH du site. Attention : nginx lit les fichiers par une ACL (`www-data`) que borne le masque, c'est-à-dire les droits du groupe. Un fichier passé en 600 ou un dossier en 700 n'est donc plus servi (masque `---`, vu à l'essai). L'assistant peut ainsi rendre une page illisible pour le site sans pouvoir la réparer.
- **Sans récursion** : `change_permissions` ne touche que l'entrée nommée, jamais le contenu d'un dossier. Sur un lien, c'est la cible qui change (si elle est sous `htdocs`). Le gestionnaire de fichiers du panneau reste récursif.
- Tout le reste du contenu du site se lit, s'écrit, se renomme et se supprime librement.

## 5. Suivi et révocation

- **Liste des jetons** : nom, propriétaire, accès (**Read only** ou **Full access**), création, expiration, dernière utilisation, état (actif, expiré, inactif). Tous ceux qui ont accès au site voient tous ses jetons.
- **Revoke** : le jeton est effacé (G-428), il disparaît de la liste ; effet immédiat, la requête suivante du client est refusée. La trace reste dans le journal d'audit et dans l'historique des appels. Un client ne révoque que ses jetons ; un administrateur ou un gestionnaire de sites, tous ceux du site.
- **Inactif** : le propriétaire n'a plus accès au site ou son compte est désactivé ; le jeton est refusé tant que cela dure. Décocher le site ou désactiver le module refuse aussi tous les jetons.
- **Operation history** : chaque appel d'outil (date, jeton, propriétaire, outil, chemin ou nom de base ou de journal, résultat, adresse), gardé 90 jours. Jamais le jeton, le contenu des fichiers, le SQL ni un mot de passe. Un client ne voit l'adresse d'un appel que pour ses propres jetons.
- **Journal d'audit** : `MCP_TOKEN_CREATED` (avec `read_only`), `MCP_TOKEN_REVOKED` ; et, marqués `"mcp": true` avec l'identifiant du jeton : `SITE_DATABASE_ADD`, `SITE_DATABASE_USER_ADD`, `SITE_DATABASE_SQL` (base, sauvegarde, lignes touchées, 4 Kio du SQL), `SITE_DATABASE_DELETE`, `SITE_VHOST_UPDATE`, `SITE_PHP_NODEJS_UPDATE` ou `SITE_NODEJS_SETTINGS_UPDATE` (version demandée et version d'avant), `SITE_REDIS_SETTINGS_UPDATE`.
- Site supprimé, compte supprimé : leurs jetons sont effacés. Jetons expirés : effacés 90 jours après leur expiration.

## 6. Sécurité

- **Un jeton, un site, un dossier, un compte Linux.** Le site et le dossier viennent du jeton, jamais de la requête. Le dossier est fixé par le panneau : `/home/<compte>/htdocs`. `~/.ssh`, les journaux et le reste du dossier personnel sont hors d'atteinte.
- **Sous le compte du site** : chaque opération est une commande lancée sous ce compte ; le noyau refuse les autres sites et le système, quoi qu'il arrive.
- **Le site lui-même** : jamais supprimé ni renommé par le MCP, droits jamais relevés (§4.1).
- **Chemins** : `..`, caractères de contrôle et noms trop longs refusés ; chemin réel vérifié sous `htdocs`, liens symboliques compris (un lien vers `~/.ssh`, `/etc` ou un autre site est refusé, à la lecture comme à l'écriture ; un lien cassé n'est jamais suivi pour écrire).
- **À chaque requête** : jeton (empreinte SHA-256 seule gardée, comparaison en temps constant), expiration, révocation, compte actif, accès au site, module activé et coché. Tout refus : 401, sans dire pourquoi.
- **Limites** : 120 appels par minute et par jeton ; 20 jetons refusés depuis une adresse en 10 minutes bloquent cette adresse 15 minutes. Corps de 12 Mio au plus. En-tête `Origin` d'un autre site refusé.
- **Hors session** : `/mcp` est la seule adresse servie hors de la connexion du panneau (et hors de son authentification HTTP, que le client ne peut pas envoyer avec son jeton).

## 7. À savoir

- Le jeton créé est gardé 5 minutes en mémoire pour être montré : un redémarrage du panneau dans cet intervalle le perd (le révoquer, en créer un autre).
- Les limites d'appels et les blocages d'adresses sont en mémoire : un redémarrage les remet à zéro.
- Sans flux SSE ni session MCP : les clients actuels s'en passent (transport « Streamable HTTP » en réponses JSON).
- Limites détaillées : L387 dans `doc_limites-et-constats.md`.
