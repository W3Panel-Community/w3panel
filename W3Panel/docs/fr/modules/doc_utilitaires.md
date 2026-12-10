# Paquets utilitaires : repos, phpjson, doccheck

[English](../../en/modules/utilities.md) · **Français**

Ce document couvre les paquets de `internal/` qui ne relèvent d'aucun domaine fonctionnel : `internal/repos`, `internal/phpjson` et `internal/doccheck`.

La liste a été établie en comparant `ls internal/` et `go list ./internal/...` à la carte des documents techniques. Tous les autres paquets sont décrits ailleurs, y compris les sous-paquets : `internal/api/apikey`, `api/jobs` et `api/routes` dans [doc_api-rest.md](../api/doc_api-rest.md) ; `internal/modules/git/keys`, `git/provider` et `git/gitexec` dans [doc_modules-optionnels.md](doc_modules-optionnels.md) ; `internal/store` dans [doc_modele-donnees.md](../donnees/doc_modele-donnees.md).

## 1. internal/repos : dépôts APT tiers

### Rôle

Décrire et installer les dépôts APT tiers de W3Panel : PHP (Sury), MariaDB 11.8, Redis et, sur demande, PostgreSQL. Le paquet vérifie chaque dépôt avant d'écrire quoi que ce soit dans `/etc/apt`. nginx, son module ModSecurity, ProFTPD et les outils viennent de la distribution : le catalogue les liste seulement.

### Le catalogue

`internal/repos/catalog.yaml` est intégré au binaire (`//go:embed`) et lu par `LoadCatalog` ou `ParseCatalog`. Type Go : `Catalog`.

| Section | Contenu |
|---|---|
| `platforms` | systèmes pris en charge : Debian 13 (`trixie`) et Ubuntu 26.04 (`resolute`), architectures `amd64` et `arm64` |
| `packages` | `php`, `mariadb`, `redis`, `postgresql` (type `apt`, avec `repository` ou `repositories` par système, `signing_key`, `key_fingerprints`, `suites`, `architectures`, `components`, `install_by_default`) ; `nodejs` (type `binary_archive` : installé par nvm, pas de dépôt APT) |
| `distribution_packages` | paquets de la distribution par groupe : `web` (nginx), `waf` (`libnginx-mod-http-modsecurity`), `ftp` (`proftpd-core`, `proftpd-mod-crypto`), `cache` (`libnginx-mod-http-cache-purge`), `tools` (`rclone`, `age`, `ufw`, `curl`, `composer`…) |
| `pins` | épinglages de base (nginx et `proftpd-core` par système, priorité 950). Lus et contrôlés par les tests ; **pas encore écrits** dans les préférences d'APT |
| `implementation` | détection du système (`/etc/os-release`), de l'architecture (`dpkg --print-architecture`), dossiers d'APT (`/etc/apt/keyrings`, `/etc/apt/sources.list.d`, `/etc/apt/preferences.d`, `/etc/apt/apt.conf.d`) |

PostgreSQL a `install_by_default: false` : il n'est ajouté qu'avec `--with-postgresql`.

### Fonctions et types

| Élément | Fichier | Rôle |
|---|---|---|
| `Catalog.Resolve(osRelease, arch)`, `ParseOSRelease`, `AllPlatforms`, `DistributionGroups` | `repos.go` | système et architecture confrontés au catalogue (`Platform`) |
| `Catalog.Sources(platform, withPostgreSQL)` | `repos.go` | dépôts à installer (`Source`), triés par nom ; erreur si la suite ou l'architecture manque au catalogue |
| `Package.RepositoryURI(osID)` | `repos.go` | adresse d'un dépôt ; sert aussi à `internal/appversions` pour retrouver le dépôt d'un paquet installé |
| `Installer{Catalog, Client, IPv4Client, Root, Arch}` | `setup.go` | vérification et écriture ; `Root` préfixe tous les chemins (essais) ; `IPv4Client` sert au second essai en IPv4 |
| `Installer.DetectPlatform` | `setup.go` | lit `/etc/os-release` et l'architecture |
| `Installer.Check(ctx, sources)` | `setup.go` | pour chaque dépôt, rend un `Report` : en-tête `dists/<suite>/InRelease` lu (suite, architecture, composants), clé téléchargée, empreintes des clés principales contrôlées, conflits avec des sources hors W3Panel ; `IPv4Only` quand le dépôt n'a répondu qu'au second essai, en IPv4 |
| `Installer.Write(reports)` | `setup.go` | écrit clés, sources deb822 et préférences, chaque fichier de façon atomique ; **rien** si un dépôt a échoué ou est déjà déclaré ailleurs ; écrit le réglage d'APT `99w3panel-ipv4` si un dépôt n'a répondu qu'en IPv4, le retire sinon |
| `RenderSources`, `RenderPreferences` | `setup.go` | contenu des fichiers |
| `PrimaryFingerprints`, `Dearmor`, `IsArmored` | `openpgp.go`, `setup.go` | empreintes v4 des clés principales d'une clé OpenPGP, binaire ou en armure ASCII |

### Règles de sécurité

- **HTTPS seulement** : `Installer.get` refuse une adresse en clair, ne suit que des redirections HTTPS (`httpsOnlyRedirect`, 10 au plus), exige une réponse 200. Délai de 60 s ; User-Agent `w3panel-repos`.
- **Second essai en IPv4** (`Installer.fetch`) : quand la réponse n'est pas 200, la demande est refaite une fois, connexions en IPv4 seulement (`ipv4Transport`). Le dépôt de MariaDB redirige vers un stockage qui refuse certaines adresses IPv6 (« 403, not available in your location ») et répond à la même machine en IPv4 ; la connexion IPv6 ayant abouti, rien d'autre ne ramène la demande vers IPv4. Le dépôt est alors affiché « ok, en IPv4 seulement », et `Write` écrit `/etc/apt/apt.conf.d/99w3panel-ipv4` (`Acquire::ForceIPv4 "true";`), sans quoi `apt-get update` serait refusé à son tour. Refusé aux deux essais, le dépôt est en échec ; le message porte les deux réponses et nomme le serveur qui a refusé après une redirection, sans son chemin ni ses paramètres.
- **Tailles bornées** : clé de 1 Mio au plus (`maxKeyBytes`), en-tête d'InRelease lu sur 1 Mio au plus.
- **Clé contrôlée** : chaque clé principale de la clé téléchargée doit figurer dans `key_fingerprints`. Sinon l'opération s'arrête. La vérification des signatures reste le travail d'APT (`Signed-By`).
- **Fichiers propres à W3Panel** : préfixe `FilePrefix = "w3panel-"`, et le réglage `99w3panel-ipv4` quand il est nécessaire. Rien d'autre dans `/etc/apt` n'est modifié, et `apt-key` n'est jamais utilisé.

Exemple de fichier écrit (`/etc/apt/sources.list.d/w3panel-php.sources`) :

```text
# Écrit par « w3panel repos setup » : ne pas modifier, relancer la commande.
Types: deb
URIs: https://packages.sury.org/php/
Suites: trixie
Components: main
Architectures: amd64
Signed-By: /etc/apt/keyrings/w3panel-php.gpg
```

Un fichier `.pref` n'est écrit que pour un dépôt qui a `pin_origin`. Aucun dépôt du catalogue actuel n'en a.

### Points d'entrée

Sous-commande `w3panel repos` (`cmd/w3panel/repos.go`), utilisable sans configuration du panneau :

```sh
w3panel repos platform              # « debian 13 trixie amd64 » ; code 1 si le système n'est pas pris en charge
w3panel repos check [--all] [--with-postgresql]
w3panel repos setup [--dry-run] [--root DOSSIER] [--with-postgresql]   # root requis sans --dry-run ni --root
w3panel repos packages              # paquets de la distribution prévus par le catalogue
```

`packaging/w3panel-install` appelle `repos platform` (arrêt si le système n'est pas pris en charge), puis `repos setup`, puis installe la liste de `repos packages`. Voir [doc_installation.md](../installation/doc_installation.md).

Dépendance externe : `go.yaml.in/yaml/v3`.

## 2. internal/phpjson : JSON à clés ordonnées et print_r

### Rôle

Produire et relire du JSON dont l'ordre des clés compte, au format de `json_encode` de PHP. Les fichiers concernés sont lus ou écrits par d'autres outils : métadonnées des modèles de vhost, réglages de site dans une sauvegarde. Le paquet affiche aussi des données au format de `print_r` de PHP.

Format produit : barres obliques et caractères non ASCII échappés, `<`, `>` et `&` laissés tels quels, 4 espaces d'indentation en mode lisible, objet vide écrit `[]`.

### Fonctions et types

| Élément | Fichier | Rôle |
|---|---|---|
| `Object` | `phpjson.go` | objet JSON de premier niveau qui garde l'ordre des clés : `Keys`, `Get`, `Set` (une clé remplacée garde sa place), `SetValue`, `UnmarshalJSON`, `Encode(pretty)` |
| `Reencode(raw, pretty)` | `phpjson.go` | réécrit une valeur JSON brute au format de PHP |
| `String(s)` | `phpjson.go` | une chaîne encodée comme par `json_encode` |
| `Ordered`, `NewOrdered`, `DecodeOrdered` | `printr.go` | tableau associatif à clés ordonnées décodé d'un JSON (valeurs : chaînes, `json.Number`, booléens, `nil`, `*Ordered`, `[]any`) |
| `PrintR(v)` | `printr.go` | texte au format de `print_r($v, true)` |

### Utilisateurs

| Paquet | Usage |
|---|---|
| `internal/vhosttpl` | ligne de métadonnées JSON en tête d'un modèle de vhost (`rootDirectory`, `phpVersion`…), lue par `Object` et `Reencode` |
| `internal/remotebackup` | `siteSettingsJSON` : fichier de réglages du site joint à une sauvegarde distante |
| `internal/backupexcludes` | encodage des exclusions de sauvegarde (`String`) |
| `internal/panel/adminevents.go` | texte des données d'un événement du journal d'audit (`DecodeOrdered`, `PrintR`) |

Tests : `internal/phpjson/phpjson_test.go`, `printr_test.go`.

## 3. internal/doccheck : contrôles de la documentation et des noms

### Rôle

Paquet sans code de production : trois fichiers de tests qui parcourent les sources et la documentation de `W3Panel/`. Ils échouent dans `go test ./internal/doccheck/` et donc dans `make test`.

| Test | Fichier | Contrôle |
|---|---|---|
| `TestDocumentedTestsExist` | `doccheck_test.go` | tout nom de test écrit entre accents graves dans un document de `docs/` (sous-dossiers compris) existe dans un fichier `_test.go` |
| `TestReadmeListsEveryPackage` | `doccheck_test.go` | l'arborescence de `README.md` cite chaque dossier de premier niveau de `internal/` (`internal/<nom>/`) |
| `TestNoOriginalAppReferences` | `originalapp_test.go` | aucun fichier texte (`.go`, `.md`, `.twig`, `.js`, `.css`, `.sh`, `.json`, `.xlf`, `.yml`, `.yaml`, `.toml`, `.sql`, `.conf`, `.txt`) ne contient la tournure interdite définie par l'expression `originalAppRe` (casse ignorée) |
| `TestNoVendorNames` | `vendornames_test.go` | aucun nom de fichier ni contenu ne contient l'un des mots de `forbiddenVendorNames`, reconstitués octet par octet dans le test pour que le test ne les contienne pas lui-même |

Les deux derniers tests sautent `node_modules`, `dist`, `build` et `.git` (`skippedDirectories`). `TestNoVendorNames` admet quelques fichiers de données tierces exactes, listés avec leur raison dans `vendorNameExceptions` : liste publique des suffixes, `web/package-lock.json`, Adminer figé, archive de CRS.

### Usage

```sh
cd W3Panel && go test ./internal/doccheck/
```

À lancer après toute modification de la documentation, des gabarits ou des traductions. Un nouveau dossier de premier niveau dans `internal/` doit être ajouté à l'arborescence du `README.md`.

### Points à vérifier

- **Exception périmée** : `vendorNameExceptions` cite `packaging/waf/sources/coreruleset-4.25.2-minimal.tar.gz`. Ce fichier n'existe plus : l'archive livrée est `coreruleset-4.30.0-minimal.tar.gz`. Le test passe aujourd'hui, ce qui indique que la nouvelle archive ne contient pas les lettres interdites. L'exception est donc inutile.
- **Portée de `TestReadmeListsEveryPackage`** : seul le premier niveau est contrôlé. `internal/modules/mcp/` manque à l'arborescence du `README.md` sans que le test le signale.
