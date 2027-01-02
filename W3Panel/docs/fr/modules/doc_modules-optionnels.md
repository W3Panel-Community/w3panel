# Modules optionnels : système de modules, Git, Console, MCP

[English](../../en/modules/optional-modules.md) · **Français**

Un module est un paquet Go compilé dans les binaires de W3Panel. Il est désactivé par défaut et ne parle au cœur que par un contrat (`internal/module`). Quatre modules existent : Git (`internal/modules/git`), Console (`internal/modules/console`), MCP (`internal/modules/mcp`) et Staging (`internal/modules/staging`, décrit dans [doc_staging.md](doc_staging.md)).

Ce document décrit le contrat, la façon dont le cœur le met en œuvre, la façon d'écrire un nouveau module, puis l'architecture interne des modules Git, Console et MCP. L'usage, écran par écran, est dans le guide utilisateur ([w3panel.io](https://w3panel.io/guide/fr/discover/introduction)).

## Sommaire

1. [Principes](#1-principes)
2. [Le contrat : internal/module](#2-le-contrat--internalmodule)
3. [Mise en œuvre par le cœur](#3-mise-en-œuvre-par-le-cœur)
4. [Écrire un nouveau module](#4-écrire-un-nouveau-module)
5. [Module Git](#5-module-git)
6. [Module Console](#6-module-console)
7. [Module MCP](#7-module-mcp)
8. [Écarts constatés](#8-écarts-constatés)

## 1. Principes

Ces règles sont écrites en tête de `internal/module/module.go` et vérifiées par `internal/module/imports_test.go` (`TestImportBoundaries`) :

- **Le cœur n'importe jamais un module.** Chaque binaire assemble ses modules par un import anonyme dans `cmd/<binaire>/modules_<nom>.go`. Le module s'enregistre dans son `init()` par `module.Register`.
- **Le contrat n'importe que la bibliothèque standard et `internal/store`** : tout le cœur peut l'importer sans cycle.
- **Un module n'importe que le contrat, ses propres paquets et quelques paquets feuilles** : `internal/store`, `internal/secret`, `internal/sitelock`, `internal/validate`, `internal/taskstate`, `internal/siteshell`, `internal/addrkey` (liste `moduleAllowed` du test).
- **Un module compilé est toujours enregistré, mais n'agit que s'il est activé.** L'état est la clé `module.<nom>.enabled` de la table `config` (`"1"` : activé ; absente : désactivé). Chaque page, route d'API et commande passe par une garde qui relit cet état à chaque appel, sans redémarrage. Désactivé, le module ne lance rien et ne touche à aucune table ; ses données restent.
- **Un module à onglet de site est permis site par site.** Il n'est utilisable sur un site que s'il est activé **et** coché pour ce site (table `w3panel_module_site`). Sans case, il répond comme désactivé (404) pour tout le monde, administrateur compris. Aucun site existant n'est coché par défaut.
- **Un module peut être permis d'office sur les nouveaux sites** (G-477, interrupteur « Enable on new sites », coupé par défaut, clé `module.<nom>.new_sites`). Il est alors coché à la création d'un site, par le panneau, `wpanelctl`, l'API ou un module externe, s'il est activé et s'il a un onglet pour ce type. Jamais sur un reverse proxy ni sur une copie de Staging. Les sites existants ne changent pas. Au mieux : un échec laisse la case vide et s'inscrit au journal.

## 2. Le contrat : internal/module

### Fichiers

| Fichier | Contenu |
|---|---|
| `module.go` | interfaces du contrat, types d'échange, registre (`Registry`, `Default`, `Register`), contrôles de nommage (`Check…`) |
| `state.go` | activation et migrations : `Manager`, `Enabled`, `EnabledKey`, `Migrate`, `MissingError`, `Info`, `Applied` |
| `siteaccess.go` | modules permis par site : `PerSite`, `SiteAllowed`, `SiteUsable`, `SiteUsableByDomain`, `SitesAllowed`, `SetSiteAllowed`, `ReplaceSiteAccess`, `SiteDataModule` ; nouveaux sites : `NewSites`, `SetNewSites`, `AllowNewSite` (appelé par `sitecreate.Creator.Create`), `AppliesTo`, `NewSitesWarner` |
| `root.go` | `RootDispatch` (aiguillage de `w3panel-root module <nom> <op>`) et `RootRefused = 2` |

### Interface de base

```go
type Module interface {
	Name() string               // ^[a-z][a-z0-9]{1,30}$ ; préfixe adresses, commandes, portées, réglages
	Title() string              // libellé de la page Modules (anglais)
	Description() string        // une phrase pour la même page
	Requirements() []Requirement // programmes exigés, vérifiés à l'activation
	Migrations() []Migration     // migrations propres, numérotées à partir de 1, ajouts seulement
}
```

`Requirement{Program, Package}` : chemin absolu d'un programme et paquet Debian qui le fournit. `Migration{Version, Name, SQL}` : une migration du module.

### Capacités facultatives

Le cœur détecte chaque capacité par une assertion de type.

| Interface | Méthodes | Effet dans le cœur |
|---|---|---|
| `PanelModule` | `RegisterPanel(h PanelHost)` | pages du panneau |
| `SiteTabsModule` | `SiteTabs() []Tab` | onglets des sites ; rend le module **permis site par site** (`PerSite`) |
| `SettingsModule` | `HasSettings() bool` | lien vers `/admin/modules/<nom>` depuis la page Modules |
| `SiteDataModule` | `SitesWithData(ctx, db) (map[int64]bool, error)` | la page Modules signale les sites qui ont déjà des données du module |
| `NewSitesWarner` | `NewSitesWarning() string` | avertissement affiché à côté de « Enable on new sites » (Console) |
| `APIModule` | `Scopes() []string`, `APIRoutes() []APIRoute` | routes de l'API REST sous `/api/v1` |
| `CLIModule` | `Commands() []Command` | commandes `wpanelctl` |
| `RootModule` | `RootOps() map[string]RootOp` | opérations de `w3panel-root module <nom> <op>` |
| `EndpointModule` | `Endpoint(h EndpointHost) http.Handler` | adresse publique `/<nom>` hors session ; réservée aux noms de la liste fermée `endpointModules` (aujourd'hui `mcp` seul). Le même gestionnaire sert `/mcp` sur le domaine d'un site (§7) |
| `StagingModule` | `RegisterStaging(h StagingHost)` | reçoit les opérations de Staging du cœur, avant `RegisterPanel` ; réservée aux noms de la liste fermée `stagingModules` (`staging` seul) |

### Ce que le cœur prête au module

| Type | Contexte | Services fournis |
|---|---|---|
| `PanelHost` | pages du panneau | `HandleFunc`, `Site`, `User`, `RenderSite`, `RenderSiteWithStyleNonce`, `Render`, `ValidCSRF`, `Flash`, `Translate`, `Audit`, `DB`, `Encrypt`/`Decrypt` (secret de l'application, `internal/secret`), `Root`, `RootCommand`, `Recheck` (connexion longue), `SiteEndpoint`/`SetSiteEndpoint` (accès MCP par le domaine du site, §7) |
| `APIRequest` | route d'API | `R`, `Actor`, `RequestID`, `Site`, `Decode` (champs inconnus refusés), `Audit`, `DB`, `Param`, `Root`, `Encrypt`, `Decrypt`, `Submit` (tâche de l'API, réponse 202) |
| `CLIRequest` | commande wpanelctl | `Out`, `Err`, `In`, `Caller` (SUDO_USER), `DB`, `Now`, `Opt`, `Has`, `IsTTY`, `Site`, `Audit`, `Root`, `Encrypt`, `Decrypt` |
| `RootHost` | opération root | `SiteAccount(nom)` : compte d'un site relu par root dans `/etc/passwd` et `/etc/group` (groupe `w3panel-sites`, jamais un compte du système) ; mis en œuvre par `rootop.Host.SiteAccount` (`internal/rootop/account.go`) |
| `EndpointHost` | point d'entrée public | `DB`, `Access` (compte, site, accès, activation relus à chaque appel), `Audit`, `ClientIP`, `SiteOf` (site dont le domaine a reçu la requête), `Logger`, `URL`, `Files`, `Databases`, `Logs`, `Vhost`, `ReverseProxy`, `Settings` |
| `StagingHost` | module Staging (`internal/module/staging.go`, mis en œuvre par `internal/sitestaging`) | `Plan`, `Create`, `Refresh`, `Interrupted`, `Recover`, `Access`, `Go`, `Connections`, `NewPassword` |

Types d'échange : `SiteRef` (`ID`, `Domain`, `Type`, `User`, `RootDirectory`, `PHPVersion`, `HasClient`), `UserRef` (`ID`, `Name`, `Role`), `Tab` (`Key`, `Label`, `Icon`, `Page`, `Types`). Erreurs typées : `Error` (API : `Status`, `Code`, `Message`), `ActionError` et `FileError` (point d'entrée, codes `Action…` et `File…`). Les interfaces `SiteFiles`, `SiteDatabases`, `SiteLogs`, `SiteVhost` et `SiteSettings` sont mises en œuvre par le panneau dans `internal/panel/modulefiles.go`, `modulesite.go` et `modulesettings.go` ; `SiteVhost.Update` passe par `internal/vhostguard` (G-506). Constante utile : `MetadataDeny = "169.254.0.0/16 fd00:ec2::254/128"`, valeur de `IPAddressDeny=` pour les unités lancées sous un compte de site.

### Contrôles de nommage

Ils sont appliqués au démarrage. Une violation est une erreur de programmation : le binaire panique, ce que les tests voient.

| Fonction | Règle |
|---|---|
| `ValidName` | `^[a-z][a-z0-9]{1,30}$` |
| `CheckPagePattern` | `MÉTHODE /site/{domainName}/<nom>[/…]` ou `MÉTHODE /admin/modules/<nom>[/…]`, sans `..` |
| `CheckAPIPath` | `/sites/{site}/<nom>[/…]` ou `/modules/<nom>[/…]` |
| `CheckCommandName` | `<nom>:…` ou `site:<nom>:…` |
| `CheckScope` | `<nom>:…` |
| `CheckErrorCode` | `<NOM>_…` en majuscules, chiffres et `_` |

`Registry.Add` refuse aussi un nom déjà pris, une migration sans numéro positif, sans nom ou sans SQL, et un `EndpointModule` ou un `StagingModule` dont le nom n'est pas dans sa liste fermée (`endpointModules`, `stagingModules`).

### Activation et migrations (`state.go`)

`Manager{DB, Registry, Now, Executable}` :

- `List` rend l'état de chaque module compilé (`Info` : activé, programmes requis, programmes manquants). Les programmes ne sont vérifiés que sur cette demande.
- `Enable(nom)` : programmes vérifiés (sinon `MissingError`, dont `Packages()` donne les paquets à installer), migrations manquantes appliquées, puis `module.<nom>.enabled = 1`.
- `Disable(nom)` : réglage à `0`. Rien n'est supprimé.
- `MigrateEnabled` applique les migrations manquantes des seuls modules activés. Elle est appelée par `app.DBMigrate` (`w3panel db migrate`, lancée par `w3panel-setup` à chaque mise à jour).
- `Migrate(ctx, db, mod, now)` applique chaque migration manquante dans sa propre transaction et l'inscrit dans `w3panel_module_migration` (`module`, `version`, `name`, `applied_at` ; migration 36 du cœur).

Les tables des modules vivent dans la base du panneau, à côté de celles du cœur.

## 3. Mise en œuvre par le cœur

### Où chaque garde est appliquée

| Surface | Fichier | Garde |
|---|---|---|
| Pages | `internal/panel/modules.go`, `moduleHost.HandleFunc` | `CheckPagePattern` à l'enregistrement ; à chaque requête : `module.Enabled`, puis pour une page de site d'un module `PerSite`, `SiteUsableByDomain` ; sinon `http.NotFound` |
| Site d'une page | `moduleHost.Site` | `loadSite` du panneau (accès de l'utilisateur), puis `SiteUsable` |
| Onglets | `Panel.moduleSiteTabs` | onglet affiché seulement si `SiteUsableByDomain` et si le type du site est dans `Tab.Types` |
| API | `internal/api/routes/modules.go`, `registerModules` et `moduleHandler` | `CheckScope`, `CheckAPIPath`, `CheckErrorCode` à l'enregistrement ; à chaque requête : `Enabled` (sinon 404 `MODULE_DISABLED`), `SiteAllowed` pour une route de site |
| wpanelctl | `internal/cli/modules.go`, `moduleCommands` et `moduleRun` | `CheckCommandName` ; `Enabled` ; `SiteUsableByDomain` si `--domainName` est donné |
| Root | `cmd/w3panel-root/main.go`, cas `module` → `module.RootDispatch` | module présent dans le binaire et opération connue, sinon code 2. **`w3panel-root` ne lit pas la base** : l'activation est contrôlée par l'appelant |
| Point d'entrée public | `internal/panel/moduleendpoint.go`, `Panel.moduleEndpoints` | servi avant l'authentification HTTP, la session et le CSRF ; `Enabled` à chaque requête ; `endpointHost.Access` relit compte, site, accès et case |

### Opérations root d'un module

`PanelHost.Root(ctx, op, args, stdin, timeout)` lance `w3panel-root module <nom> <op> [args…]` par sudo (`system.ProgRoot`, `system.AsRoot`). La demande passe sur l'entrée standard, jamais en argument. `RootCommand` prépare la même commande sans la lancer, pour un module qui branche lui-même un terminal (Console). Les équivalents côté API et wpanelctl sont `Deps.moduleRoot` et `Env.moduleRoot`.

### Page Modules et commandes

- **Page** `/admin/modules` (administrateurs, `internal/panel/modules.go`) : liste, activation, désactivation, accordéon « Sites » et interrupteur « Enable on new sites » des modules `PerSite`. L'ancienne adresse `/admin/settings/modules` redirige en 301. Événements d'audit : `MODULE_ENABLE`, `MODULE_DISABLE`, `MODULE_SITE_ACCESS`, `MODULE_NEW_SITES`. `module:site:enable` refuse un site dont le type n'a pas l'onglet du module.
- **wpanelctl** (root, `internal/cli/modules.go`) :

```sh
wpanelctl module:list
wpanelctl module:enable --name=git
wpanelctl module:disable --name=git
wpanelctl module:site:list --name=console
wpanelctl module:site:enable --name=console --domainName=www.example.com
wpanelctl module:site:disable --name=console --domainName=www.example.com
```

### Assemblage dans les binaires

| Binaire | Fichiers | Modules |
|---|---|---|
| `cmd/w3panel` (panneau et wpanelctl) | `modules_git.go`, `modules_console.go`, `modules_mcp.go`, `modules_staging.go` | git, console, mcp, staging |
| `cmd/w3panel-api` | `modules_git.go` | git : le seul module qui déclare des routes d'API (`TestModulesWithAPIRoutesAreLinked`) |
| `cmd/w3panel-root` | `modules_git.go`, `modules_console.go` | git, console |

Chaque fichier porte une étiquette de construction qui permet d'exclure le module :

```go
//go:build !w3panel_nogit

package main

import _ "w3panel/internal/modules/git"
```

Étiquettes : `w3panel_nogit`, `w3panel_noconsole`, `w3panel_nomcp`, `w3panel_nostaging`. Exemple : `go build -tags w3panel_noconsole ./cmd/w3panel`.

## 4. Écrire un nouveau module

Les étapes ci-dessous reprennent ce que font les trois modules existants. Les extraits sont des exemples : le module `exemple` n'existe pas.

### 4.1 Le paquet et l'enregistrement

Créer `internal/modules/<nom>/module.go` :

```go
package exemple

import (
	_ "embed"

	"w3panel/internal/module"
)

const Name = "exemple"

//go:embed migrations/0001_exemple.sql
var migration0001 string

type Module struct{}

func init() { module.Register(&Module{}) }

func (m *Module) Name() string        { return Name }
func (m *Module) Title() string       { return "Example" }
func (m *Module) Description() string { return "One sentence shown on the Modules page." }
func (m *Module) Requirements() []module.Requirement {
	return []module.Requirement{{Program: "/usr/bin/exemple", Package: "exemple"}}
}
func (m *Module) Migrations() []module.Migration {
	return []module.Migration{{Version: 1, Name: "exemple", SQL: migration0001}}
}
```

Modèles : `internal/modules/git/module.go`, `internal/modules/console/module.go`, `internal/modules/mcp/module.go`. Un module sans programme requis rend `nil` (MCP) ; un module sans table rend `nil` dans `Migrations` (Console).

### 4.2 Les migrations

- Fichiers SQL dans `internal/modules/<nom>/migrations/000N_<nom>.sql`, intégrés par `//go:embed`, numérotés à partir de 1.
- **Ajouts seulement** (`CREATE TABLE`, `ALTER TABLE … ADD COLUMN`) : une migration déjà appliquée n'est jamais rejouée.
- Préfixer les tables par `w3panel_<nom>_` ou `w3panel_site_<nom>`, comme `w3panel_git_key` et `w3panel_mcp_token`.
- Rattacher toute donnée d'un site par `REFERENCES site (id) ON DELETE CASCADE` : la suppression du site efface ses données, même si le module est désactivé ou absent du binaire (voir `internal/modules/git/migrations/0001_git.sql`).
- Réglages simples : clés `module.<nom>.*` de la table `config` (exemples : `module.git.allowedHosts`, `module.console.sessions_per_site`).

Les migrations s'appliquent à l'activation (`Manager.Enable`), puis par `w3panel db migrate` tant que le module est activé.

### 4.3 L'assemblage

Ajouter `cmd/<binaire>/modules_<nom>.go` dans chaque binaire concerné (voir §3) :

- **`cmd/w3panel`** dès que le module a des pages, des onglets, un point d'entrée ou des commandes wpanelctl (le registre de `wpanelctl` est celui de ce binaire) ;
- **`cmd/w3panel-api`** s'il a des routes d'API ;
- **`cmd/w3panel-root`** s'il a des opérations root.

Mettre à jour la liste du commentaire de `cmd/<binaire>/modules.go` et l'arborescence du `README.md`, qui cite `internal/modules/git/` et `internal/modules/console/`. Le test `TestReadmeListsEveryPackage` (`internal/doccheck`) ne contrôle que le premier niveau de `internal/` : il ne signale pas un module oublié.

### 4.4 Pages et onglets

```go
func (m *Module) SiteTabs() []module.Tab {
	return []module.Tab{{Key: "exemple", Label: "Example", Icon: "link", Page: "exemple"}}
}

func (m *Module) RegisterPanel(h module.PanelHost) {
	h.HandleFunc("GET /site/{domainName}/exemple", func(w http.ResponseWriter, r *http.Request) {
		s, ok := h.Site(w, r) // accès de l'utilisateur et case du site contrôlés
		if !ok {
			return
		}
		h.RenderSite(w, r, "Module/Exemple/site.html.twig", s, map[string]any{})
	})
	h.HandleFunc("POST /site/{domainName}/exemple", func(w http.ResponseWriter, r *http.Request) {
		s, ok := h.Site(w, r)
		if !ok {
			return
		}
		if !h.ValidCSRF(r, "exemple", r.PostFormValue("_token")) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		h.Audit(r, "EXEMPLE_UPDATE", map[string]any{"site": s.Domain})
		h.Flash(r, "success", "Saved.")
		http.Redirect(w, r, "/site/"+s.Domain+"/exemple", http.StatusFound)
	})
}
```

Règles :

- Toute page d'un site appelle `h.Site` d'abord. La garde de `HandleFunc` contrôle l'activation et la case, mais pas l'accès de l'utilisateur au site.
- Les gabarits sont dans `web/templates/Module/<Nom>/`. `RenderSite` utilise la mise en page des sites et fournit `site`. Le JavaScript propre au module se charge à la demande depuis `web/src/main.js` (exemple : `import('./console.js')` pour la Console).
- Les libellés (`Title`, `Description`, `Tab.Label`, messages) sont en anglais et passent par le catalogue du panneau (`internal/i18n/translations/messages.*.xlf`). Les traductions se font sur demande.
- Une page de réglages réservée aux administrateurs se déclare sous `/admin/modules/<nom>` avec `HasSettings() bool { return true }`.
- Une connexion longue (WebSocket) appelle `h.Recheck(r, s)` à intervalle régulier : la Console le fait toutes les 60 s.

### 4.5 API, wpanelctl, root

- **API** : déclarer des portées `<nom>:read` et `<nom>:write` (`Scopes`), puis des `APIRoute` avec `Scope`, `Access` (`module.AccessUser`, `AccessManager`, `AccessAdmin` ; vide : administrateur) et les codes d'erreur `<NOM>_…` dans `Errors`. Un code d'erreur non déclaré est rendu en erreur interne. Une opération longue passe par `c.Submit(kind, site, fn)` : tâche exclusive sur le site, suivie par `GET /api/v1/jobs/{id}`. Exemple complet : `internal/modules/git/api.go`. Les portées des modules sont ajoutées à celles du cœur par `apikey.AllScopes` (`internal/api/apikey/apikey.go`).
- **wpanelctl** : `Command{Name, Description, Profiles, Options, Run}`. Profils : `module.ProfileRoot` (défaut si vide), `ProfileWpanel`, `ProfileUser`. Une commande de site prend l'option `domainName` et résout le site par `c.Site(domaine)`. Exemple : `internal/modules/git/cli.go`.
- **Root** : `RootOps()` rend `map[op]RootOp`. Une opération lit sa demande sur stdin, relit le compte par `h.SiteAccount(nom)` et ne fait jamais confiance au panneau pour un chemin ou un compte. Elle rend `module.RootRefused` (2) pour une demande refusée. Exemples : `gitexec.Serve` (Git), `console.Module.rootOpen` (Console).

### 4.6 Tests

- Les tests du contrat (`internal/module/module_test.go`) et de l'assemblage (`imports_test.go`) doivent rester verts.
- Chaque module a ses tests à côté de son code. Les essais d'intégration peuvent monter le panneau (`internal/modules/mcp/mcp_test.go`, `internal/modules/console/panel_test.go`). Le registre et les exécuteurs se remplacent par les champs du `Module` (`Runner`, `Resolver`, `Shell`, `Exec`, `Now`).
- Lancer `make test` avant de commiter (voir [doc_developpement.md](../developpement/doc_developpement.md)).

## 5. Module Git

### Rôle

Relier un dossier d'un site à un dépôt Git distant (GitHub, GitLab, Bitbucket ou serveur personnel), le cloner ou le reprendre, mettre le site à jour en avance rapide, revenir en arrière, changer de branche, lancer des commandes après une mise à jour. Il gère aussi un dépôt local du dossier du site (add, commit, retour arrière local) et la publication de ses commits vers le dépôt du client (push, pull). Programmes requis : `/usr/bin/git` (paquet `git`) et `/usr/bin/ssh` (`openssh-client`). Onglet : `Tab{Key: "git", Page: "git"}`. Présent dans les trois binaires.

### Organisation

| Partie | Fichiers | Rôle |
|---|---|---|
| Enregistrement | `module.go`, `sitedata.go`, `settings.go` | `Module`, migrations 1 à 4, `SiteTabs`, `RootOps` (`run`), `SitesWithData`, page `/admin/modules/git` (hôtes permis sur un réseau privé, clé `module.git.allowedHosts`) |
| Opérations communes | `service.go`, `commands.go`, `identity.go` | type `host` : `Update`, `Rollback`, `Branches`, `ChangeBranch`, `Test`, `Disconnect`, `CreateKey`, `RemoveKey`, `SaveIdentity`. Toute opération qui écrit prend le verrou du site (`internal/sitelock`), s'inscrit dans l'historique et dans le journal d'audit. Commandes après mise à jour : `CommandsRunning` (état en mémoire du panneau) |
| Base | `store.go`, `keystore.go` | `Link`, `LinkOf`, `SaveLink`, `Operation`, `RecordOperation` (200 dernières par site, `KeepOperations`), `StoredKey`, `SaveKey`, `DeleteKey` (5 clés par site, `MaxKeys`) |
| Panneau | `panel.go`, `connect.go`, `manage.go`, `local.go`, `remote.go` | pages sous `/site/{domainName}/git` (voir ci-dessous) |
| API | `api.go` | portées `git:read`, `git:write` ; routes sous `/sites/{site}/git` |
| wpanelctl | `cli.go` | `site:git:status`, `key:create`, `key:show`, `key:delete`, `connect`, `branches`, `branch`, `pull`, `rollback`, `commands`, `log`, `disconnect` (root seulement) |
| Clés | `keys/` | Ed25519 générées en Go au format OpenSSH (`keys.Generate`, `keys.Unlock`), jamais par `ssh-keygen` ; passphrase facultative jamais gardée |
| Fournisseurs | `provider/` | hôtes et clés d'hôte épinglées de GitHub, GitLab, Bitbucket (`provider/known_hosts`, `provider.KnownHosts`) |
| Partie root | `gitexec/` | voir ci-dessous |

Pages du panneau :

| Groupe | Routes |
|---|---|
| Onglet, clés, connexion | `GET /site/{domainName}/git`, `POST …/git/keys`, `POST …/git/keys/{id}/delete`, `GET …/git/connect`, `POST …/git/connect/check`, `POST …/git/connect` |
| Site relié | `POST …/git/update`, `GET/POST …/git/rollback`, `GET …/git/branch`, `POST …/git/branch/list`, `POST …/git/branch`, `POST …/git/test`, `POST …/git/disconnect`, `POST …/git/commands` |
| Dépôt local | `GET …/git/local`, `POST …/git/local/preview`, `POST …/git/local`, `POST …/git/add`, `POST …/git/unstage`, `POST …/git/commit`, `POST …/git/identity`, `GET/POST …/git/local/rollback` |
| Dépôt distant du client | `GET …/git/remote`, `POST …/git/remote/check`, `POST …/git/remote`, `POST …/git/push`, `POST …/git/push/stop` |

Le dépôt local et la publication n'existent que dans le panneau : l'API et wpanelctl n'ont pas de route ni de commande pour eux.

### Chemin d'une opération

```text
page, API ou wpanelctl
  └─ host (service.go) : verrou du site, clé déchiffrée (Decrypt + passphrase), gitexec.Request en JSON
       └─ Root("run", nil, demande) → sudo w3panel-root module git run
            └─ gitexec.Serve : ReadRequest (opération connue, CheckDir, CheckBranch, ParseURL)
                 └─ RootHost.SiteAccount : compte relu par root
                 └─ Ops.Serve : dossier ouvert sans suivre de lien, hôte résolu et épinglé,
                    git lancé par systemd-run sous l'uid du site (SystemdRunner)
            └─ gitexec.Response en JSON sur stdout (Failure pour un échec git ou réseau, code 0)
  └─ historique (w3panel_git_operation), journal d'audit, réponse
```

### Partie root (`gitexec/`)

| Fichier | Rôle |
|---|---|
| `request.go` | `Request` (JSON, 64 Kio au plus, champs inconnus refusés), `Response`, opérations `OpInspect`, `OpRemote`, `OpClone`, `OpAttach`, `OpInit`, `OpUpdate`, `OpRollback`, `OpBranch`, `OpCommands`, `OpLocalPreview`, `OpLocalInit`, `OpStatus`, `OpAdd`, `OpUnstage`, `OpCommit`, `OpLocalRollback`, `OpRemoteCheck`, `OpLink`, `OpPush`, `OpPull` ; `CheckDir` (relatif au dossier du site, ni caché ni `logs`, `tmp`, `backups`), `CheckBranch` |
| `serve.go`, `ops.go` | `Serve`, `Ops` (dispatch, connexion au dépôt) |
| `exec.go` | `hardening` (options `-c` imposées à chaque appel : hooks, fsmonitor, aides aux identifiants neutralisés ; protocoles `file` et `ext` refusés ; sous-modules non suivis ; `core.fileMode=false`), `Env`, `SystemdRunner.Argv`, `limitedBuffer` (garde au plus 1 Mio de la sortie de git, `MaxOutput` ; 64 Mio pour une liste de fichiers, `MaxList`, et l'opération est refusée au-delà) |
| `write.go` | étape commune à tout ce qui change les fichiers du site, voir « Écriture des fichiers » |
| `network.go`, `url.go` | `ParseURL` (https, ssh, `user@hôte:chemin` ; ni identifiant, ni `file://`, `ext::`, `git://`, ni adresse IP écrite), `Network` (adresse épinglée, clé et clés d'hôte confiées par `LoadCredential`), `ScanHostKeys` |
| `inspect.go` | `StatDir` : dossier ouvert sans suivre aucun lien |
| `update.go` | mise à jour (avance rapide seule), retour arrière (`reset --keep`), changement de branche (`checkout` sans `-f`) |
| `local.go`, `localrules.go`, `localrollback.go` | dépôt local, permis seulement dans `htdocs/<nom>` (`CheckSiteDir`) ; retour arrière local par `reset --keep`, ou par `revert` si un commit retiré a déjà été envoyé |
| `sync.go` | `remote-check`, `link`, `push` (`pushArgs` : seule fonction qui écrit la commande, jamais forcée), `pull` (avance rapide ou rebase, tout annulé en cas de conflit) |
| `commands.go` | commandes après mise à jour, confinées par `internal/siteshell` |

#### Écriture des fichiers

Mise à jour, retour arrière, changement de branche, réception (`pull`) et connexion d'un dossier passent par `startWrite` puis `run` ou `apply` (`write.go`) :

1. **Avant d'écrire**, la liste des fichiers qui vont changer est comparée au dossier. Un fichier du site que git ne suit pas et qui serait remplacé fait refuser l'opération (`FailOverwrite`, 20 noms au plus), **même s'il est cité dans `.gitignore`** : git, seul, l'écraserait sans prévenir. C'est le cas d'un `.env` ajouté au dépôt par erreur. Une modification non commitée d'un fichier concerné (`FailDirty`) ou un `index.lock` présent (`FailInProgress`) font aussi refuser. `--no-overwrite-ignore` est passé en plus aux fusions.
2. **Pendant**, git a 5 minutes (`TimeoutWrite`). L'opération continue si le navigateur est fermé ou si l'appel de l'API est coupé (`movesFiles`, `context.WithoutCancel`).
3. **Après un arrêt en route** (délai dépassé, processus tué), `putBack` remet les seuls fichiers touchés par l'opération à leur version de départ et retire l'`index.lock` laissé par notre git : `FailInterrupted`. Si tout n'a pas pu être remis, `FailPartial` le dit.

Limite : un arrêt du serveur lui-même pendant l'écriture n'est pas rattrapé ; l'onglet Git montre alors les fichiers modifiés.

Le test `TestNoDestructiveGit` (`gitexec/update_test.go`) parcourt le code et refuse `--hard`, `clean`, `-f`, `--force`, `stash`, `gc`, `--mirror`, `--delete`… Il refuse aussi `push`, sauf dans `pushArgs` et la constante `OpPush`.

### Tables

`w3panel_git_key` (clé privée chiffrée par le secret de l'application, en plus par la passphrase ; `write_access` pour une clé d'envoi), `w3panel_site_git` (un dépôt par site : `provider`, `private`, `url`, `key_id`, `directory`, `branch`, `known_hosts`, `commands`, `owner`, `public`…), `w3panel_git_operation` (historique), `w3panel_git_identity` (auteur des commits faits depuis le panneau ; défaut `W3Panel <noreply@domaine du site>`). Migrations : `internal/modules/git/migrations/0001_git.sql` à `0004_publication.sql`.

## 6. Module Console

### Rôle

Ouvrir un terminal Bash dans le navigateur, sous le compte du site, dans une unité systemd transitoire confinée. Programmes requis : `systemd-run` (paquet `systemd`) et `bash`. Aucune migration : les sessions sont en mémoire du panneau. Présent dans `w3panel` et `w3panel-root`.

### Organisation

| Fichier | Rôle |
|---|---|
| `module.go` | `Module` (champs `Exec` et `Run` remplaçables dans les tests, registre `sessions`), `RootOps` : `open`, `stop` |
| `root.go` | côté root : `ParseOpen` (compte relu par `SiteAccount`), `OpenRequest.Argv` (`systemd-run --pty --collect --unit=w3panel-console-<compte>-<session> --uid --gid --slice=user-<uid>.slice` et les propriétés de confinement : `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome=tmpfs` avec `BindPaths` du dossier du site, `PrivateDevices`, `RestrictNamespaces`, `CapabilityBoundingSet=`, `IPAddressDeny=` `module.MetadataDeny`, `RuntimeMaxSec`…), `UnitName`, `WorkDir`, `rootStop` |
| `pty.go` | terminal ouvert par le panneau : maître gardé, esclave branché sur `sudo -n w3panel-root module console open …` (`PanelHost.RootCommand`) |
| `terminal.go` | pont WebSocket (`golang.org/x/net/websocket`) entre la page et le terminal ; contrôle des droits toutes les 60 s (`recheckEvery`, `PanelHost.Recheck`) ; événements `CONSOLE_OPEN`, `CONSOLE_CLOSE`, `CONSOLE_KILL` |
| `session.go` | `Manager` (sessions ouvertes), `Limits`, `DefaultLimits` (2 par site, 4 par utilisateur, 20 au total, 30 min d'inactivité, 8 h au plus, 1 Mio/s, trame de 64 Kio), `ReadLimits` |
| `panel.go` | `GET /site/{domainName}/console`, `GET …/console/ws`, `POST …/console/sessions/{id}/close` ; page rendue par `RenderSiteWithStyleNonce` (xterm.js insère ses styles) |
| `settings.go` | `/admin/modules/console` : clés `module.console.sessions_per_site`, `sessions_per_user`, `sessions_total`, `idle_minutes`, `max_hours` ; événement `CONSOLE_SETTINGS` |

Le JavaScript du terminal est `web/src/console.js`, chargé à la demande par `web/src/main.js` quand la page contient `[data-console]`, avec `web/src/xterm.js`.

## 7. Module MCP

### Rôle

Donner à un client MCP (Claude Code, Cursor, VS Code…) l'accès à un seul site par un jeton propre à ce site. Le point d'entrée est `/mcp`, seul `EndpointModule` permis : sur l'adresse du panneau, et sur le domaine du site quand cet accès est activé. Aucun programme requis. Présent dans `w3panel` seulement : pas d'API REST, pas d'opération root, pas de commande wpanelctl propre. Le travail sur les fichiers, les bases, les journaux et le vhost passe par l'`EndpointHost` du panneau, sous le compte du site.

### Organisation

| Fichier | Rôle |
|---|---|
| `module.go` | `Module` (`Now`, `host`, `reveals`, `limits`, `tools`), migrations 1 à 4, onglet `Tab{Key: "mcp", Label: "MCP Access", Page: "mcp"}` |
| `token.go` | `Store` : `Create`, `List`, `Get`, `Revoke` (supprime la ligne), `Verify`, `MarkUsed`, `purge`. Jeton `lpmcp_<12 hex>_<43 car.>`, seule l'empreinte SHA-256 du secret est gardée. Durées `Durations = 7, 30, 90, 365` jours (défaut 30). Accès `Access`, fixé à la création : `read` (défaut), `write`, `full`. Jetons expirés effacés 90 jours après leur expiration |
| `endpoint.go` | `Endpoint(h)` : jeton `Bearer` seulement (`bearer`), `Authenticate` (jeton, expiration, jeton du bon site si la requête vient du domaine d'un site, `EndpointHost.Access`), corps de 12 Mio au plus (`maxBody`), en-tête `Origin` d'un autre site refusé (`sameOrigin`) |
| `protocol.go` | JSON-RPC : `initialize` (versions `2025-11-25`, `2025-06-18`, `2025-03-26`), `ping`, `tools/list`, `tools/call` ; `Tool` (`Name`, `InputSchema`, `Handle`, `Managers`, `ReadOnly`, `Write`) ; `Tool.allowed` : un jeton `read` ne voit et n'appelle que les outils `ReadOnly`, un jeton `write` aussi les outils `Write` (fichiers, `execute_sql`), un jeton `full` tous. Un outil sans marque est réservé à `full` |
| `tools.go` | outils de fichiers, par `EndpointHost.Files` |
| `sitetools.go` | bases, journaux, vhost (`Databases`, `Logs`, `Vhost`). `execute_sql` : lignes seulement, tout ou rien ; `change_tables` : créer, modifier, vider, supprimer des tables et des index, outil séparé pour qu'un client MCP puisse demander un accord pour lui seul. Tous deux après copie de la base ; `execute_sql` demande l'accès `write`, `change_tables` et le reste des changements l'accès `full` |
| `settingstools.go` | `get_site_info`, `set_nodejs_version`, `set_redis` (`Settings`) |
| `proxytools.go` | `read_reverse_proxy`, `update_reverse_proxy` (`ReverseProxy`) |
| `limits.go` | 120 appels par minute et par jeton ; 20 refus depuis une adresse (IPv6 : son /64) en 10 min la bloquent 15 min ; par le domaine d'un site, ces refus se comptent par adresse et par site ; 50 000 adresses suivies au plus ; état en mémoire |
| `journal.go` | `Journal` : historique des appels (`w3panel_mcp_log`) |
| `panel.go` | `GET /site/{domainName}/mcp`, `POST …/mcp/tokens`, `POST …/mcp/tokens/{id}/revoke`, `POST …/mcp/domain` (accès par le domaine du site) |
| `sitedata.go` | `SitesWithData` : sites qui ont des jetons non révoqués |

Tables : `w3panel_mcp_token` (colonne `read_only` ajoutée par la migration 3, `access` par la migration 4 ; `read_only` reste à 1 pour tout jeton qui n'est pas `full`, afin qu'une version d'avant ne lui donne jamais plus) et `w3panel_mcp_log`. Migrations : `internal/modules/mcp/migrations/0001_tokens.sql`, `0002_log.sql`, `0003_read_only.sql`, `0004_access.sql`.

### Accès des jetons et outils

L'accès est choisi à la création du jeton et ne change plus. `Tool.allowed` l'applique deux fois : un outil interdit est absent de `tools/list`, et refusé comme inconnu par `tools/call`.

| Accès | Libellé | Permet |
|---|---|---|
| `read` (défaut) | Lecture seule | lire les fichiers, les bases, les journaux et les réglages du site |
| `write` | Lecture et écriture | en plus, modifier les fichiers du site et les lignes de ses bases |
| `full` | Accès complet | en plus, gérer les tables, les bases, les utilisateurs SQL et les réglages du site |

Un jeton créé avant la migration 4 garde son accès : `read` s'il était en lecture seule, `full` sinon.

| Outil | Accès minimal | Rôle et bornes |
|---|---|---|
| `list_files`, `get_file_info` | `read` | contenu direct d'un dossier (1 000 entrées au plus) ; type, taille, date, droits |
| `read_file`, `download_file` | `read` | fichier texte UTF-8, ou tout fichier en base64 ; 8 Mio au plus |
| `list_databases` | `read` | bases, moteur, utilisateurs, et utilisateurs sans base ; jamais les mots de passe |
| `query_database` | `read` | une instruction de lecture, compte temporaire en lecture ; 500 lignes et 1 Mio au plus |
| `read_logs` | `read` | dernières lignes des journaux nginx ou PHP-FPM (100 par défaut) |
| `get_site_info` | `read` | type, domaines, versions de PHP, Node.js et Python, Redis |
| `read_vhost` | `read` | modèle de vhost ; tous les rôles |
| `read_reverse_proxy` | `read` | routage, répartition et cache d'un proxy inverse, en JSON ; administrateur et gestionnaire de sites seulement |
| `write_file`, `upload_file` | `write` | crée ou remplace un fichier, 8 Mio au plus, contrôlé par l'antivirus s'il est activé |
| `create_directory`, `rename_file`, `rename_directory`, `delete_file`, `delete_directory` | `write` | jamais la racine du site, le dossier servi ni ses parents ; un renommage n'écrase rien ; un dossier non vide n'est supprimé qu'avec `recursive` |
| `change_permissions` | `write` | droits d'une seule entrée, à la baisse seulement |
| `execute_sql` | `write` | `INSERT`, `UPDATE`, `DELETE` ; tout ou rien |
| `change_tables` | `full` | tables et index (`CREATE`, `ALTER`, `TRUNCATE`, `DROP`…) ; tout ou rien avec PostgreSQL seulement (L399) |
| `create_database`, `create_database_user` | `full` | règles de nommage du panneau ; rendent aussi une base à un utilisateur qui n'en a plus |
| `delete_database` | `full` | supprime la base ; ses utilisateurs sont gardés, bloqués tant qu'ils n'ont pas de base |
| `set_nodejs_version`, `set_redis` | `full` | version proposée par `get_site_info` ; Redis du site activé ou désactivé |
| `update_vhost` | `full` | tous les rôles ; remplace le modèle de vhost après un contrôle fermé (voir plus bas) et une copie de l'ancien |
| `update_reverse_proxy` | `full` | administrateur et gestionnaire seulement ; remplace le document d'un proxy inverse, sans adresse de backend nouvelle ([doc_reverse-proxy.md](doc_reverse-proxy.md)) |

`execute_sql`, `change_tables` et `delete_database` copient d'abord la base ; si la copie échoue, rien n'est exécuté.

**Modifier le vhost par MCP** (G-506, décision du 2 janv. 2027). Tout jeton à accès complet du site, celui du client comme celui du gestionnaire de sites ou de l'administrateur, peut remplacer le modèle de vhost de ce site. Ce qu'il y écrit ne doit atteindre ni un autre site ni le serveur, ni lever ce que le panneau impose au site. `internal/vhostguard` (`Check`) le garantit avant toute copie, puis viennent les contrôles de `w3panel-root` et `nginx -t`, inchangés. L'édition libre reste celle de la page Vhost du panneau, pour l'administrateur et le gestionnaire de sites.

| Contrôle | Règle |
|---|---|
| jetons `{{…}}` | lus avec le motif du rendu (`vhost.RawPlaceholders`) : mêmes jetons, même ordre, tous écrits `{{nom}}` sans espace. L'ancien contrôle (G-425) avait son propre motif, et le rendu efface un jeton inconnu : `al{{ }}ias` devenait `alias` (audit, SEC2-01) |
| place des jetons | un jeton seul sur sa ligne (`{{settings}}`, `{{root}}`…) garde son bloc exact : `{{settings}}` porte les protections du site, le déplacer dans un bloc `location` jamais servi les lèverait. Un jeton écrit dans une directive (`fastcgi_pass unix:{{php_fpm_socket}};`) garde cette directive telle quelle, dans le même bloc `server` |
| vhost rendu | comparé à celui d'avant, bloc par bloc (`rootop.Placement`) : `listen` et `server_name` identiques, ni ajoutés ni retirés ; rien de nouveau hors d'un bloc `server` (ni `server`, ni `upstream`, ni `map`) |
| directives nouvelles | liste fermée (`allowed`) : tout nom absent est refusé. Permis : `location`, `deny`, `internal`, en-têtes (`add_header`, `expires`), compression, `error_page`, `index`, `autoindex`, tailles et délais, réglages `fastcgi_*` et `proxy_*` sans effet hors du site |
| réécriture | `if`, `rewrite`, `return`, `set`, `break` dans un bloc `location` seulement : au niveau du bloc `server` ils passeraient avant les adresses et les robots bloqués. `set` ne touche pas une variable dont le panneau se sert |
| chemins | `root` et `alias` dans `/home/<compte>/htdocs`, sans variable ni `..`. `try_files`, `rewrite` interne, `error_page` et `index` : des segments ordinaires (`pathRe`), aucun fait seulement de points, et au plus une variable, `$uri` ou `$document_uri`. nginx ne normalise pas ces chemins : `/$arg_f` sortirait du site, et `$uri.$uri.` aussi après un `rewrite ^ /.`. `TestPathsNeverLeave` essaie toutes les compositions courtes. Les captures `$1` à `$9` non plus : `a(\.\.)b` capture `..` dans une adresse ordinaire. Elles servent après `?` (`/index.php?path=$1`) et dans une redirection (`redirect`, `permanent`). `if` ne teste l'existence que de `$request_filename` |
| cibles | `fastcgi_pass`, `proxy_pass`… : celles que le modèle du site écrit déjà, à l'identique ; `proxy_pass` accepte un chemin en plus vers le même hôte et le même port. Les cibles que `{{settings}}` écrit (socket de l'accès MCP) ne se reprennent pas |
| ordre | au niveau du bloc `server`, les directives de réécriture et les jetons gardent leur ordre : un `rewrite … last` du modèle remonté au-dessus de `{{settings}}` ferait sauter les robots et les adresses bloqués (`checkOrder`) |
| bloc sans `{{settings}}` | le bloc du port 80 reste tel quel, redirection comprise : aucune protection du site n'y est écrite |
| suspension | la page de suspension et l'adresse exacte `/mcp` ne se reprennent pas dans une `location` : nginx refuse deux fois la même, et la suspension échouerait. `checkSuspend` exige que le vhost suspendu soit celui-ci, plus les lignes de `vhost.Suspend` en tête de chaque bloc `server` et nulle part ailleurs ; l'outil refuse tout changement tant que le site est suspendu |
| expressions régulières | pas de capture nommée : nginx en fait une variable de tout le serveur, et `(?<wpanel_cloudflare>x)` viderait celle que tous les sites lisent |
| `error_page` | une location nommée (`@nom`) pour le code 404 seulement : un refus 403 y serait servi sans repasser par les adresses bloquées |
| ressources communes | tailles et tampons plafonnés (`sizes`) ; `access_log off` et `proxy_*` dans un bloc `location` seulement |
| réglages PHP | `fastcgi_param PHP_VALUE` et `PHP_ADMIN_VALUE` refusés : ils se règlent dans le panneau |

Refusés parce qu'absents de la liste : `allow`, `satisfy`, `auth_basic`, `set_real_ip_from`, `limit_req`, `modsecurity`, les certificats, `stub_status`, `proxy_store`, `limit_except`, `types`. Une ligne que l'administrateur a écrite librement dans la page Vhost reste acceptée à sa place ; seules les lignes nouvelles sont jugées, et son `alias` hors du site ne se déplace pas. Essais : `internal/vhostguard/vhostguard_test.go` (plus de 60 refus, dont chaque contournement de l'audit), `review_test.go` (contournements trouvés par une relecture faite pour en chercher, sur le vrai modèle WordPress ; chaque modèle livré passe le contrôle) et `TestUpdateVhost`, à travers le vrai outil, pour un client et un administrateur. Limites : L420.

**Limite de l'accès `write`** : il évite les erreurs, il n'enferme pas. Un assistant qui écrit des fichiers PHP peut leur faire modifier les tables avec le mot de passe du site (L400).

Un nouvel outil sans marque `ReadOnly` ni `Write` est réservé à `full` : un oubli ne donne jamais trop de droits. `TestToolAllowed` fixe cette règle.

### Connecter un client

L'onglet « Accès MCP » du site montre l'adresse du serveur, puis, à la création du jeton et une seule fois, le jeton et la commande de Claude Code :

```sh
claude mcp add --transport http <nom> https://panel.example.com:8443/mcp --header "Authorization: Bearer <jeton>"
```

Quand l'accès par le domaine du site est activé, la commande donne `https://<domaine du site>/mcp`. Il faut un certificat valide sur l'adresse choisie : les clients refusent un certificat auto-signé, et l'onglet le signale pour le domaine du site. Un client doit savoir envoyer l'en-tête `Authorization` ; `/mcp` n'a pas d'OAuth.

Le chat de claude.ai n'accepte pas l'adresse du panneau à cause de son port 8443 : il lui faut l'accès par le domaine du site. Dans claude.ai, ajouter un connecteur personnalisé avec cette adresse, choisir la clé d'API comme méthode de connexion et l'envoyer dans `Authorization: Bearer`. L'onglet rappelle ces choix avec le jeton.


Appel direct, pour un diagnostic :

```sh
curl -sS https://panel.example.com:8443/mcp \
  -H "Authorization: Bearer $JETON" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

### Accès par le domaine du site

Réglage de chaque site, coupé par défaut : carte « Accès par le domaine du site » de l'onglet « Accès MCP » (G-504). Une fois activé, `https://<domaine du site>/mcp` mène au module, sur le port 443. Le reste du site ne change pas ; une page du site qui aurait exactement l'adresse `/mcp` n'est plus servie.

```
client MCP ──HTTPS 443──► nginx (vhost du site, location = /mcp)
                            │ X-Real-IP, X-W3Panel-Site posés ; Cookie vidé
                            ▼
                /run/w3panel/site-mcp.sock (SO_PEERCRED : www-data seul)
                            ▼
                panneau : web.NewSiteMCP → panel.SiteMCPHandler → module mcp
```

| Élément | Rôle |
|---|---|
| `internal/vhost` : `SiteMCPBlock` | bloc `location = /mcp` ajouté à `{{settings}}` : `proxy_pass` vers le socket, corps de 13 Mio au plus, lecture de 300 s, authentification HTTP du site levée pour cette seule adresse (elle se sert du même en-tête que le jeton) |
| `internal/sitemcp` : `Service.Set` | sous le verrou du site : vhost, puis exception du pare-feu applicatif, puis table `w3panel_site_mcp_domain` ; ordre inverse pour couper ; un échec remet l'état d'avant |
| `internal/sitemcp` : `Listen`, `Serve` | socket `/run/w3panel/site-mcp.sock` (0666), connexions du seul compte `www-data` ; un échec à l'ouverture est journalisé et n'arrête pas le panneau |
| `internal/web` : `NewSiteMCP` | adresse du client prise dans `X-Real-IP` ; 400 si elle manque ou n'est pas valide |
| `internal/panel` : `SiteMCPHandler` | adresse exacte `/mcp` et en-tête `X-W3Panel-Site` exigés ; rien d'autre du panneau n'est joignable par ce socket |
| `internal/waf` : règle 10999 | `/mcp` exact n'est pas jugé par ModSecurity : un assistant y envoie du PHP et du SQL ([doc_securite-sites.md](doc_securite-sites.md)) |

Ce qui reste vrai sur cette adresse : les adresses et les robots bloqués du site, « Cloudflare seulement », et tous les contrôles du module. Un jeton d'un autre site y est refusé (401). Pendant la suspension du site, `/mcp` continue, comme par l'adresse du panneau.

`POST /site/{domainName}/mcp/domain` est refusé, sans rien changer, si le vhost n'a pas `{{settings}}` (`siteops.ErrMCPNeedsSettings`) ou s'il a déjà sa propre règle `location = /mcp` (`siteops.ErrMCPLocation`). Le réglage n'est ni copié vers un Staging, ni repris par la restauration d'un site. L'adresse du panneau marche toujours, que cet accès soit activé ou non.

**Jetons du client du site seulement** (G-506). Le domaine d'un site est entre les mains de son client : il en règle le DNS et peut placer un service devant le site. Un jeton envoyé à cette adresse peut donc être lu par lui. `Authenticate` y refuse (401) le jeton d'un administrateur ou d'un gestionnaire de sites, même pour ce site ; ces jetons passent par l'adresse du panneau seulement. L'onglet suit cette règle : pour un administrateur ou un gestionnaire, le champ « Adresse du serveur » et la commande gardent l'adresse du panneau, et une phrase dit pourquoi ; pour le client, l'adresse du site passe devant (`TestSiteDomainCustomerOnly`). Le chat de Claude (claude.ai) demande donc un jeton créé par le compte du client (L419).

### Réponses HTTP

| Code | Cause |
|---|---|
| 200 | réponse JSON-RPC, y compris un refus d'outil (`isError` vrai, avec un message pour l'assistant) |
| 202 | notification, sans corps |
| 400 | paramètre dans l'adresse, version du protocole inconnue, JSON illisible |
| 401 | jeton absent, faux, expiré ou d'un autre site que celui du domaine ; compte inactif, sans accès au site ; module désactivé ou site non coché. La cause n'est pas dite |
| 403 | en-tête `Origin` d'un autre site |
| 405 | méthode autre que `POST` (ni flux SSE, ni session) |
| 413 | corps de plus de 12 Mio |
| 415 | type autre que `application/json` |
| 429 | plus de 120 appels par minute, ou adresse bloquée après 20 refus ; en-tête `Retry-After` |
| 502 | par le domaine du site : panneau arrêté, ou revenu à une version d'avant cet accès |

### Suivi

- **Historique de l'onglet** : 100 derniers appels du site (`logShown`), gardés 90 jours. Le chemin entier est dans une info-bulle. La colonne de l'adresse n'est montrée que si un appel affiché vient d'une adresse qui n'est pas locale.
- **Journal d'audit du panneau** : `MCP_TOKEN_CREATED`, `MCP_TOKEN_REVOKED`, `MCP_DOMAIN_ENABLED`, `MCP_DOMAIN_DISABLED`, `SITE_DATABASE_ADD`, `SITE_DATABASE_USER_ADD`, `SITE_DATABASE_SQL` (4 096 premiers octets du SQL), `SITE_DATABASE_DELETE`, et les événements des réglages du site. Les données portent `mcp` et l'identifiant public du jeton.
- **Révoquer** : un client ne révoque que ses jetons ; un administrateur ou un gestionnaire, tous ceux du site.

## 8. Écarts constatés

- **Commentaires d'en-tête anciens** : `internal/modules/git/module.go` ne décrit que le lot G1, `internal/modules/console/module.go` annonce sessions et WebSocket « avec les lots C2 et C3 », `internal/modules/mcp/module.go` présente le module comme un accès « aux fichiers » seulement. Le code va plus loin dans les trois cas.
- **Commentaires des modules** : plusieurs parlent de « Paramètres > Modules ». La page est `/admin/modules`, dans le menu principal, depuis G-355 (`internal/panel/modules.go`).
