# Optional modules: module system, Git, Console, MCP

**English** · [Français](../../fr/modules/doc_modules-optionnels.md)

A module is a Go package compiled into the W3Panel binaries. It is disabled by default and talks to the core only through a contract (`internal/module`). Four modules exist: Git (`internal/modules/git`), Console (`internal/modules/console`), MCP (`internal/modules/mcp`) and Staging (`internal/modules/staging`, described in [staging.md](staging.md)).

This document describes the contract, how the core implements it, how to write a new module, then the internal architecture of the Git, Console and MCP modules. Usage, screen by screen, is in the user guide ([w3panel.io](https://w3panel.io/guide/en/discover/introduction)).

## Contents

1. [Principles](#1-principles)
2. [The contract: internal/module](#2-the-contract-internalmodule)
3. [Implementation in the core](#3-implementation-in-the-core)
4. [Writing a new module](#4-writing-a-new-module)
5. [Git module](#5-git-module)
6. [Console module](#6-console-module)
7. [MCP module](#7-mcp-module)
8. [Discrepancies found](#8-discrepancies-found)

## 1. Principles

These rules are written at the top of `internal/module/module.go` and checked by `internal/module/imports_test.go` (`TestImportBoundaries`):

- **The core never imports a module.** Each binary assembles its modules through a blank import in `cmd/<binary>/modules_<name>.go`. The module registers itself in its `init()` through `module.Register`.
- **The contract imports only the standard library and `internal/store`**: the whole core can import it without a cycle.
- **A module imports only the contract, its own packages and a few leaf packages**: `internal/store`, `internal/secret`, `internal/sitelock`, `internal/validate`, `internal/taskstate`, `internal/siteshell`, `internal/addrkey` (the test's `moduleAllowed` list).
- **A compiled module is always registered, but acts only when enabled.** The state is the `module.<name>.enabled` key of the `config` table (`"1"`: enabled; missing: disabled). Every page, API route and command goes through a guard that rereads this state on each call, without a restart. When disabled, the module starts nothing and touches no table; its data stays.
- **A module with a site tab is allowed site by site.** It can be used on a site only if it is enabled **and** checked for that site (table `w3panel_module_site`). Without the checkbox, it answers as if disabled (404) for everyone, administrators included. No existing site is checked by default.
- **A module can be allowed automatically on new sites** (G-477, "Enable on new sites" switch, off by default, key `module.<name>.new_sites`). It is then checked when a site is created, by the panel, `wpanelctl`, the API or an external module, if it is enabled and has a tab for that type. Never on a reverse proxy nor on a Staging copy. Existing sites do not change. Best effort: a failure leaves the box empty and is written to the log.

## 2. The contract: internal/module

### Files

| File | Contents |
|---|---|
| `module.go` | contract interfaces, exchange types, registry (`Registry`, `Default`, `Register`), naming checks (`Check…`) |
| `state.go` | activation and migrations: `Manager`, `Enabled`, `EnabledKey`, `Migrate`, `MissingError`, `Info`, `Applied` |
| `siteaccess.go` | modules allowed per site: `PerSite`, `SiteAllowed`, `SiteUsable`, `SiteUsableByDomain`, `SitesAllowed`, `SetSiteAllowed`, `ReplaceSiteAccess`, `SiteDataModule`; new sites: `NewSites`, `SetNewSites`, `AllowNewSite` (called by `sitecreate.Creator.Create`), `AppliesTo`, `NewSitesWarner` |
| `root.go` | `RootDispatch` (routing of `w3panel-root module <name> <op>`) and `RootRefused = 2` |

### Base interface

```go
type Module interface {
	Name() string               // ^[a-z][a-z0-9]{1,30}$ ; prefix for addresses, commands, scopes, settings
	Title() string              // label on the Modules page (English)
	Description() string        // one sentence for the same page
	Requirements() []Requirement // required programs, checked on activation
	Migrations() []Migration     // own migrations, numbered from 1, additions only
}
```

`Requirement{Program, Package}`: absolute path of a program and the Debian package that provides it. `Migration{Version, Name, SQL}`: one migration of the module.

### Optional capabilities

The core detects each capability with a type assertion.

| Interface | Methods | Effect in the core |
|---|---|---|
| `PanelModule` | `RegisterPanel(h PanelHost)` | panel pages |
| `SiteTabsModule` | `SiteTabs() []Tab` | site tabs; makes the module **allowed site by site** (`PerSite`) |
| `SettingsModule` | `HasSettings() bool` | link to `/admin/modules/<name>` from the Modules page |
| `SiteDataModule` | `SitesWithData(ctx, db) (map[int64]bool, error)` | the Modules page flags the sites that already have data from the module |
| `NewSitesWarner` | `NewSitesWarning() string` | warning shown next to "Enable on new sites" (Console) |
| `APIModule` | `Scopes() []string`, `APIRoutes() []APIRoute` | REST API routes under `/api/v1` |
| `CLIModule` | `Commands() []Command` | `wpanelctl` commands |
| `RootModule` | `RootOps() map[string]RootOp` | operations of `w3panel-root module <name> <op>` |
| `EndpointModule` | `Endpoint(h EndpointHost) http.Handler` | public address `/<name>` outside the session; reserved for names in the closed list `endpointModules` (today `mcp` only). The same handler serves `/mcp` on the domain of a site (§7) |
| `StagingModule` | `RegisterStaging(h StagingHost)` | receives the staging operations of the core, before `RegisterPanel`; reserved for names in the closed list `stagingModules` (`staging` only) |

### What the core lends to the module

| Type | Context | Services provided |
|---|---|---|
| `PanelHost` | panel pages | `HandleFunc`, `Site`, `User`, `RenderSite`, `RenderSiteWithStyleNonce`, `Render`, `ValidCSRF`, `Flash`, `Translate`, `Audit`, `DB`, `Encrypt`/`Decrypt` (application secret, `internal/secret`), `Root`, `RootCommand`, `Recheck` (long-lived connection), `SiteEndpoint`/`SetSiteEndpoint` (MCP access through the domain of the site, §7) |
| `APIRequest` | API route | `R`, `Actor`, `RequestID`, `Site`, `Decode` (unknown fields rejected), `Audit`, `DB`, `Param`, `Root`, `Encrypt`, `Decrypt`, `Submit` (API job, 202 response) |
| `CLIRequest` | wpanelctl command | `Out`, `Err`, `In`, `Caller` (SUDO_USER), `DB`, `Now`, `Opt`, `Has`, `IsTTY`, `Site`, `Audit`, `Root`, `Encrypt`, `Decrypt` |
| `RootHost` | root operation | `SiteAccount(name)`: a site's account reread by root from `/etc/passwd` and `/etc/group` (group `w3panel-sites`, never a system account); implemented by `rootop.Host.SiteAccount` (`internal/rootop/account.go`) |
| `EndpointHost` | public entry point | `DB`, `Access` (account, site, access, activation reread on each call), `Audit`, `ClientIP`, `SiteOf` (site whose domain received the request), `Logger`, `URL`, `Files`, `Databases`, `Logs`, `Vhost`, `ReverseProxy`, `Settings` |
| `StagingHost` | Staging module (`internal/module/staging.go`, implemented by `internal/sitestaging`) | `Plan`, `Create`, `Refresh`, `Interrupted`, `Recover`, `Access`, `Go`, `Connections`, `NewPassword` |

Exchange types: `SiteRef` (`ID`, `Domain`, `Type`, `User`, `RootDirectory`, `PHPVersion`, `HasClient`), `UserRef` (`ID`, `Name`, `Role`), `Tab` (`Key`, `Label`, `Icon`, `Page`, `Types`). Typed errors: `Error` (API: `Status`, `Code`, `Message`), `ActionError` and `FileError` (entry point, `Action…` and `File…` codes). The interfaces `SiteFiles`, `SiteDatabases`, `SiteLogs`, `SiteVhost` and `SiteSettings` are implemented by the panel in `internal/panel/modulefiles.go`, `modulesite.go` and `modulesettings.go`; `SiteVhost.Update` goes through `internal/vhostguard` (G-506). Useful constant: `MetadataDeny = "169.254.0.0/16 fd00:ec2::254/128"`, the `IPAddressDeny=` value for units started under a site account.

### Naming checks

They are applied at startup. A violation is a programming error: the binary panics, which the tests catch.

| Function | Rule |
|---|---|
| `ValidName` | `^[a-z][a-z0-9]{1,30}$` |
| `CheckPagePattern` | `METHOD /site/{domainName}/<name>[/…]` or `METHOD /admin/modules/<name>[/…]`, without `..` |
| `CheckAPIPath` | `/sites/{site}/<name>[/…]` or `/modules/<name>[/…]` |
| `CheckCommandName` | `<name>:…` or `site:<name>:…` |
| `CheckScope` | `<name>:…` |
| `CheckErrorCode` | `<NAME>_…` in uppercase letters, digits and `_` |

`Registry.Add` also rejects a name already taken, a migration without a positive number, without a name or without SQL, and an `EndpointModule` or a `StagingModule` whose name is not in its closed list (`endpointModules`, `stagingModules`).

### Activation and migrations (`state.go`)

`Manager{DB, Registry, Now, Executable}`:

- `List` returns the state of each compiled module (`Info`: enabled, required programs, missing programs). Programs are checked only on this request.
- `Enable(name)`: programs checked (otherwise `MissingError`, whose `Packages()` gives the packages to install), missing migrations applied, then `module.<name>.enabled = 1`.
- `Disable(name)`: setting set to `0`. Nothing is deleted.
- `MigrateEnabled` applies the missing migrations of enabled modules only. It is called by `app.DBMigrate` (`w3panel db migrate`, run by `w3panel-setup` on every update).
- `Migrate(ctx, db, mod, now)` applies each missing migration in its own transaction and records it in `w3panel_module_migration` (`module`, `version`, `name`, `applied_at`; core migration 36).

Module tables live in the panel database, next to the core's.

## 3. Implementation in the core

### Where each guard is applied

| Surface | File | Guard |
|---|---|---|
| Pages | `internal/panel/modules.go`, `moduleHost.HandleFunc` | `CheckPagePattern` at registration; on each request: `module.Enabled`, then for a site page of a `PerSite` module, `SiteUsableByDomain`; otherwise `http.NotFound` |
| Site of a page | `moduleHost.Site` | the panel's `loadSite` (user access), then `SiteUsable` |
| Tabs | `Panel.moduleSiteTabs` | tab shown only if `SiteUsableByDomain` and if the site type is in `Tab.Types` |
| API | `internal/api/routes/modules.go`, `registerModules` and `moduleHandler` | `CheckScope`, `CheckAPIPath`, `CheckErrorCode` at registration; on each request: `Enabled` (otherwise 404 `MODULE_DISABLED`), `SiteAllowed` for a site route |
| wpanelctl | `internal/cli/modules.go`, `moduleCommands` and `moduleRun` | `CheckCommandName`; `Enabled`; `SiteUsableByDomain` if `--domainName` is given |
| Root | `cmd/w3panel-root/main.go`, case `module` → `module.RootDispatch` | module present in the binary and known operation, otherwise code 2. **`w3panel-root` does not read the database**: activation is checked by the caller |
| Public entry point | `internal/panel/moduleendpoint.go`, `Panel.moduleEndpoints` | served before HTTP authentication, the session and CSRF; `Enabled` on each request; `endpointHost.Access` rereads account, site, access and checkbox |

### Root operations of a module

`PanelHost.Root(ctx, op, args, stdin, timeout)` runs `w3panel-root module <name> <op> [args…]` through sudo (`system.ProgRoot`, `system.AsRoot`). The request goes over standard input, never as an argument. `RootCommand` prepares the same command without running it, for a module that wires up a terminal itself (Console). The API and wpanelctl equivalents are `Deps.moduleRoot` and `Env.moduleRoot`.

### Modules page and commands

- **Page** `/admin/modules` (administrators, `internal/panel/modules.go`): list, enable, disable, "Sites" accordion and "Enable on new sites" switch for `PerSite` modules. The old address `/admin/settings/modules` redirects with a 301. Audit events: `MODULE_ENABLE`, `MODULE_DISABLE`, `MODULE_SITE_ACCESS`, `MODULE_NEW_SITES`. `module:site:enable` refuses a site whose type does not have the module's tab.
- **wpanelctl** (root, `internal/cli/modules.go`):

```sh
wpanelctl module:list
wpanelctl module:enable --name=git
wpanelctl module:disable --name=git
wpanelctl module:site:list --name=console
wpanelctl module:site:enable --name=console --domainName=www.example.com
wpanelctl module:site:disable --name=console --domainName=www.example.com
```

### Assembly in the binaries

| Binary | Files | Modules |
|---|---|---|
| `cmd/w3panel` (panel and wpanelctl) | `modules_git.go`, `modules_console.go`, `modules_mcp.go`, `modules_staging.go` | git, console, mcp, staging |
| `cmd/w3panel-api` | `modules_git.go` | git: the only module that declares API routes (`TestModulesWithAPIRoutesAreLinked`) |
| `cmd/w3panel-root` | `modules_git.go`, `modules_console.go` | git, console |

Each file carries a build tag that allows excluding the module:

```go
//go:build !w3panel_nogit

package main

import _ "w3panel/internal/modules/git"
```

Tags: `w3panel_nogit`, `w3panel_noconsole`, `w3panel_nomcp`, `w3panel_nostaging`. Example: `go build -tags w3panel_noconsole ./cmd/w3panel`.

## 4. Writing a new module

The steps below follow what the three existing modules do. The snippets are examples: the `exemple` module does not exist.

### 4.1 The package and registration

Create `internal/modules/<name>/module.go`:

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

Models: `internal/modules/git/module.go`, `internal/modules/console/module.go`, `internal/modules/mcp/module.go`. A module with no required program returns `nil` (MCP); a module with no table returns `nil` from `Migrations` (Console).

### 4.2 Migrations

- SQL files in `internal/modules/<name>/migrations/000N_<name>.sql`, embedded with `//go:embed`, numbered from 1.
- **Additions only** (`CREATE TABLE`, `ALTER TABLE … ADD COLUMN`): a migration already applied is never replayed.
- Prefix tables with `w3panel_<name>_` or `w3panel_site_<name>`, like `w3panel_git_key` and `w3panel_mcp_token`.
- Attach any site data with `REFERENCES site (id) ON DELETE CASCADE`: deleting the site erases its data, even if the module is disabled or missing from the binary (see `internal/modules/git/migrations/0001_git.sql`).
- Simple settings: `module.<name>.*` keys of the `config` table (examples: `module.git.allowedHosts`, `module.console.sessions_per_site`).

Migrations are applied on activation (`Manager.Enable`), then by `w3panel db migrate` as long as the module is enabled.

### 4.3 Assembly

Add `cmd/<binary>/modules_<name>.go` in each binary concerned (see §3):

- **`cmd/w3panel`** as soon as the module has pages, tabs, an entry point or wpanelctl commands (the `wpanelctl` registry is this binary's);
- **`cmd/w3panel-api`** if it has API routes;
- **`cmd/w3panel-root`** if it has root operations.

Update the list in the comment of `cmd/<binary>/modules.go` and the tree in `README.md`, which cites `internal/modules/git/` and `internal/modules/console/`. The `TestReadmeListsEveryPackage` test (`internal/doccheck`) only checks the first level of `internal/`: it does not flag a forgotten module.

### 4.4 Pages and tabs

```go
func (m *Module) SiteTabs() []module.Tab {
	return []module.Tab{{Key: "exemple", Label: "Example", Icon: "link", Page: "exemple"}}
}

func (m *Module) RegisterPanel(h module.PanelHost) {
	h.HandleFunc("GET /site/{domainName}/exemple", func(w http.ResponseWriter, r *http.Request) {
		s, ok := h.Site(w, r) // user access and site checkbox checked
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

Rules:

- Every site page calls `h.Site` first. The `HandleFunc` guard checks activation and the checkbox, but not the user's access to the site.
- Templates are in `web/templates/Module/<Name>/`. `RenderSite` uses the site layout and provides `site`. The module's own JavaScript is loaded on demand from `web/src/main.js` (example: `import('./console.js')` for the Console).
- Labels (`Title`, `Description`, `Tab.Label`, messages) are in English and go through the panel catalog (`internal/i18n/translations/messages.*.xlf`). Translations are done on request.
- A settings page reserved for administrators is declared under `/admin/modules/<name>` with `HasSettings() bool { return true }`.
- A long-lived connection (WebSocket) calls `h.Recheck(r, s)` at regular intervals: the Console does so every 60 s.

### 4.5 API, wpanelctl, root

- **API**: declare `<name>:read` and `<name>:write` scopes (`Scopes`), then `APIRoute`s with `Scope`, `Access` (`module.AccessUser`, `AccessManager`, `AccessAdmin`; empty: administrator) and the `<NAME>_…` error codes in `Errors`. An undeclared error code is returned as an internal error. A long operation goes through `c.Submit(kind, site, fn)`: an exclusive job on the site, tracked through `GET /api/v1/jobs/{id}`. Complete example: `internal/modules/git/api.go`. Module scopes are added to the core's by `apikey.AllScopes` (`internal/api/apikey/apikey.go`).
- **wpanelctl**: `Command{Name, Description, Profiles, Options, Run}`. Profiles: `module.ProfileRoot` (default if empty), `ProfileWpanel`, `ProfileUser`. A site command takes the `domainName` option and resolves the site through `c.Site(domain)`. Example: `internal/modules/git/cli.go`.
- **Root**: `RootOps()` returns `map[op]RootOp`. An operation reads its request from stdin, rereads the account through `h.SiteAccount(name)` and never trusts the panel for a path or an account. It returns `module.RootRefused` (2) for a refused request. Examples: `gitexec.Serve` (Git), `console.Module.rootOpen` (Console).

### 4.6 Tests

- The contract tests (`internal/module/module_test.go`) and assembly tests (`imports_test.go`) must stay green.
- Each module has its tests next to its code. Integration tests can mount the panel (`internal/modules/mcp/mcp_test.go`, `internal/modules/console/panel_test.go`). The registry and executors are replaced through the `Module` fields (`Runner`, `Resolver`, `Shell`, `Exec`, `Now`).
- Run `make test` before committing (see [development.md](../development/development.md)).

## 5. Git module

### Role

Link a folder of a site to a remote Git repository (GitHub, GitLab, Bitbucket or a self-hosted server), clone it or take it over, update the site by fast-forward, roll back, switch branches, run commands after an update. It also manages a local repository of the site folder (add, commit, local rollback) and publishing its commits to the customer's repository (push, pull). Required programs: `/usr/bin/git` (package `git`) and `/usr/bin/ssh` (`openssh-client`). Tab: `Tab{Key: "git", Page: "git"}`. Present in all three binaries.

### Organization

| Part | Files | Role |
|---|---|---|
| Registration | `module.go`, `sitedata.go`, `settings.go` | `Module`, migrations 1 to 4, `SiteTabs`, `RootOps` (`run`), `SitesWithData`, page `/admin/modules/git` (hosts allowed on a private network, key `module.git.allowedHosts`) |
| Shared operations | `service.go`, `commands.go`, `identity.go` | type `host`: `Update`, `Rollback`, `Branches`, `ChangeBranch`, `Test`, `Disconnect`, `CreateKey`, `RemoveKey`, `SaveIdentity`. Every operation that writes takes the site lock (`internal/sitelock`), is recorded in the history and in the audit log. Post-update commands: `CommandsRunning` (in-memory state of the panel) |
| Database | `store.go`, `keystore.go` | `Link`, `LinkOf`, `SaveLink`, `Operation`, `RecordOperation` (last 200 per site, `KeepOperations`), `StoredKey`, `SaveKey`, `DeleteKey` (5 keys per site, `MaxKeys`) |
| Panel | `panel.go`, `connect.go`, `manage.go`, `local.go`, `remote.go` | pages under `/site/{domainName}/git` (see below) |
| API | `api.go` | scopes `git:read`, `git:write`; routes under `/sites/{site}/git` |
| wpanelctl | `cli.go` | `site:git:status`, `key:create`, `key:show`, `key:delete`, `connect`, `branches`, `branch`, `pull`, `rollback`, `commands`, `log`, `disconnect` (root only) |
| Keys | `keys/` | Ed25519 generated in Go in OpenSSH format (`keys.Generate`, `keys.Unlock`), never by `ssh-keygen`; optional passphrase never stored |
| Providers | `provider/` | hosts and pinned host keys of GitHub, GitLab, Bitbucket (`provider/known_hosts`, `provider.KnownHosts`) |
| Root part | `gitexec/` | see below |

Panel pages:

| Group | Routes |
|---|---|
| Tab, keys, connection | `GET /site/{domainName}/git`, `POST …/git/keys`, `POST …/git/keys/{id}/delete`, `GET …/git/connect`, `POST …/git/connect/check`, `POST …/git/connect` |
| Linked site | `POST …/git/update`, `GET/POST …/git/rollback`, `GET …/git/branch`, `POST …/git/branch/list`, `POST …/git/branch`, `POST …/git/test`, `POST …/git/disconnect`, `POST …/git/commands` |
| Local repository | `GET …/git/local`, `POST …/git/local/preview`, `POST …/git/local`, `POST …/git/add`, `POST …/git/unstage`, `POST …/git/commit`, `POST …/git/identity`, `GET/POST …/git/local/rollback` |
| Customer's remote repository | `GET …/git/remote`, `POST …/git/remote/check`, `POST …/git/remote`, `POST …/git/push`, `POST …/git/push/stop` |

The local repository and publishing exist only in the panel: the API and wpanelctl have no route or command for them.

### Path of an operation

```text
page, API or wpanelctl
  └─ host (service.go): site lock, decrypted key (Decrypt + passphrase), gitexec.Request as JSON
       └─ Root("run", nil, request) → sudo w3panel-root module git run
            └─ gitexec.Serve: ReadRequest (known operation, CheckDir, CheckBranch, ParseURL)
                 └─ RootHost.SiteAccount: account reread by root
                 └─ Ops.Serve: folder opened without following links, host resolved and pinned,
                    git run by systemd-run under the site's uid (SystemdRunner)
            └─ gitexec.Response as JSON on stdout (Failure for a git or network failure, code 0)
  └─ history (w3panel_git_operation), audit log, response
```

### Root part (`gitexec/`)

| File | Role |
|---|---|
| `request.go` | `Request` (JSON, 64 KiB at most, unknown fields rejected), `Response`, operations `OpInspect`, `OpRemote`, `OpClone`, `OpAttach`, `OpInit`, `OpUpdate`, `OpRollback`, `OpBranch`, `OpCommands`, `OpLocalPreview`, `OpLocalInit`, `OpStatus`, `OpAdd`, `OpUnstage`, `OpCommit`, `OpLocalRollback`, `OpRemoteCheck`, `OpLink`, `OpPush`, `OpPull`; `CheckDir` (relative to the site folder, neither hidden nor `logs`, `tmp`, `backups`), `CheckBranch` |
| `serve.go`, `ops.go` | `Serve`, `Ops` (dispatch, connection to the repository) |
| `exec.go` | `hardening` (`-c` options forced on every call: hooks, fsmonitor, credential helpers neutralized; `file` and `ext` protocols refused; submodules not followed; `core.fileMode=false`), `Env`, `SystemdRunner.Argv`, `limitedBuffer` (keeps at most 1 MiB of the output of git, `MaxOutput`; 64 MiB for a list of files, `MaxList`, and the operation is refused beyond) |
| `write.go` | common step of everything that changes the files of the site, see "Writing the files" |
| `network.go`, `url.go` | `ParseURL` (https, ssh, `user@host:path`; no credentials, no `file://`, `ext::`, `git://`, no literal IP address), `Network` (pinned address, key and host keys handed over through `LoadCredential`), `ScanHostKeys` |
| `inspect.go` | `StatDir`: folder opened without following any link |
| `update.go` | update (fast-forward only), rollback (`reset --keep`), branch switch (`checkout` without `-f`) |
| `local.go`, `localrules.go`, `localrollback.go` | local repository, allowed only in `htdocs/<name>` (`CheckSiteDir`); local rollback through `reset --keep`, or through `revert` if a removed commit has already been pushed |
| `sync.go` | `remote-check`, `link`, `push` (`pushArgs`: the only function that writes the command, never forced), `pull` (fast-forward or rebase, everything aborted on conflict) |
| `commands.go` | post-update commands, confined by `internal/siteshell` |

#### Writing the files

Update, rollback, branch switch, `pull` and connecting a folder go through `startWrite`, then `run` or `apply` (`write.go`):

1. **Before writing**, the list of the files that will change is compared with the folder. A file of the site that git does not track and that would be replaced makes the operation refused (`FailOverwrite`, 20 names at most), **even if it is listed in `.gitignore`**: git alone would overwrite it without a word. This is the case of a `.env` added to the repository by mistake. An uncommitted change of one of these files (`FailDirty`) or an existing `index.lock` (`FailInProgress`) also make it refused. `--no-overwrite-ignore` is passed to merges as well.
2. **While writing**, git has 5 minutes (`TimeoutWrite`). The operation goes on if the browser is closed or the API call is cut (`movesFiles`, `context.WithoutCancel`).
3. **After a stop on the way** (timeout, killed process), `putBack` puts back only the files touched by the operation to their starting version and removes the `index.lock` left by our git: `FailInterrupted`. If not everything could be put back, `FailPartial` says so.

Limit: a stop of the server itself while writing is not recovered; the Git tab then shows the changed files.

The `TestNoDestructiveGit` test (`gitexec/update_test.go`) scans the code and refuses `--hard`, `clean`, `-f`, `--force`, `stash`, `gc`, `--mirror`, `--delete`… It also refuses `push`, except in `pushArgs` and the `OpPush` constant.

### Tables

`w3panel_git_key` (private key encrypted with the application secret, and additionally with the passphrase; `write_access` for a push key), `w3panel_site_git` (one repository per site: `provider`, `private`, `url`, `key_id`, `directory`, `branch`, `known_hosts`, `commands`, `owner`, `public`…), `w3panel_git_operation` (history), `w3panel_git_identity` (author of commits made from the panel; default `W3Panel <noreply@site domain>`). Migrations: `internal/modules/git/migrations/0001_git.sql` to `0004_publication.sql`.

## 6. Console module

### Role

Open a Bash terminal in the browser, under the site account, in a confined transient systemd unit. Required programs: `systemd-run` (package `systemd`) and `bash`. No migration: sessions are held in the panel's memory. Present in `w3panel` and `w3panel-root`.

### Organization

| File | Role |
|---|---|
| `module.go` | `Module` (`Exec` and `Run` fields replaceable in tests, `sessions` registry), `RootOps`: `open`, `stop` |
| `root.go` | root side: `ParseOpen` (account reread through `SiteAccount`), `OpenRequest.Argv` (`systemd-run --pty --collect --unit=w3panel-console-<account>-<session> --uid --gid --slice=user-<uid>.slice` and the confinement properties: `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome=tmpfs` with `BindPaths` of the site folder, `PrivateDevices`, `RestrictNamespaces`, `CapabilityBoundingSet=`, `IPAddressDeny=` `module.MetadataDeny`, `RuntimeMaxSec`…), `UnitName`, `WorkDir`, `rootStop` |
| `pty.go` | terminal opened by the panel: master kept, slave wired to `sudo -n w3panel-root module console open …` (`PanelHost.RootCommand`) |
| `terminal.go` | WebSocket bridge (`golang.org/x/net/websocket`) between the page and the terminal; rights checked every 60 s (`recheckEvery`, `PanelHost.Recheck`); events `CONSOLE_OPEN`, `CONSOLE_CLOSE`, `CONSOLE_KILL` |
| `session.go` | `Manager` (open sessions), `Limits`, `DefaultLimits` (2 per site, 4 per user, 20 in total, 30 min of inactivity, 8 h at most, 1 MiB/s, 64 KiB frame), `ReadLimits` |
| `panel.go` | `GET /site/{domainName}/console`, `GET …/console/ws`, `POST …/console/sessions/{id}/close`; page rendered by `RenderSiteWithStyleNonce` (xterm.js inserts its styles) |
| `settings.go` | `/admin/modules/console`: keys `module.console.sessions_per_site`, `sessions_per_user`, `sessions_total`, `idle_minutes`, `max_hours`; event `CONSOLE_SETTINGS` |

The terminal JavaScript is `web/src/console.js`, loaded on demand by `web/src/main.js` when the page contains `[data-console]`, along with `web/src/xterm.js`.

## 7. MCP module

### Role

Give an MCP client (Claude Code, Cursor, VS Code…) access to a single site through a token specific to that site. The entry point is `/mcp`, the only `EndpointModule` allowed: on the address of the panel, and on the domain of the site when that access is enabled. No required program. Present in `w3panel` only: no REST API, no root operation, no wpanelctl command of its own. Work on files, databases, logs and the vhost goes through the panel's `EndpointHost`, under the site account.

### Organization

| File | Role |
|---|---|
| `module.go` | `Module` (`Now`, `host`, `reveals`, `limits`, `tools`), migrations 1 to 4, tab `Tab{Key: "mcp", Label: "MCP Access", Page: "mcp"}` |
| `token.go` | `Store`: `Create`, `List`, `Get`, `Revoke` (deletes the row), `Verify`, `MarkUsed`, `purge`. Token `lpmcp_<12 hex>_<43 chars>`, only the SHA-256 hash of the secret is kept. Lifetimes `Durations = 7, 30, 90, 365` days (default 30). Access `Access`, fixed at creation: `read` (default), `write`, `full`. Expired tokens erased 90 days after they expire |
| `endpoint.go` | `Endpoint(h)`: `Bearer` token only (`bearer`), `Authenticate` (token, expiration, token of the right site if the request comes through the domain of a site, `EndpointHost.Access`), body of 12 MiB at most (`maxBody`), `Origin` header from another site refused (`sameOrigin`) |
| `protocol.go` | JSON-RPC: `initialize` (versions `2025-11-25`, `2025-06-18`, `2025-03-26`), `ping`, `tools/list`, `tools/call`; `Tool` (`Name`, `InputSchema`, `Handle`, `Managers`, `ReadOnly`, `Write`); `Tool.allowed`: a `read` token only sees and calls `ReadOnly` tools, a `write` token also `Write` tools (files, `execute_sql`), a `full` token all of them. An unmarked tool is reserved for `full` |
| `tools.go` | file tools, through `EndpointHost.Files` |
| `sitetools.go` | databases, logs, vhost (`Databases`, `Logs`, `Vhost`). `execute_sql`: rows only, all or nothing; `change_tables`: create, alter, empty and drop tables and indexes, a separate tool so that an MCP client can ask for approval for it alone. Both after a copy of the database; `execute_sql` needs `write` access, `change_tables` and the other changes `full` access |
| `settingstools.go` | `get_site_info`, `set_nodejs_version`, `set_redis` (`Settings`) |
| `proxytools.go` | `read_reverse_proxy`, `update_reverse_proxy` (`ReverseProxy`) |
| `limits.go` | 120 calls per minute per token; 20 refusals from one address (IPv6: its /64) within 10 min block it for 15 min; through the domain of a site, these refusals are counted per address and per site; at most 50,000 tracked addresses; in-memory state |
| `journal.go` | `Journal`: call history (`w3panel_mcp_log`) |
| `panel.go` | `GET /site/{domainName}/mcp`, `POST …/mcp/tokens`, `POST …/mcp/tokens/{id}/revoke`, `POST …/mcp/domain` (access through the domain of the site) |
| `sitedata.go` | `SitesWithData`: sites that have non-revoked tokens |

Tables: `w3panel_mcp_token` (column `read_only` added by migration 3, `access` by migration 4; `read_only` stays at 1 for every token that is not `full`, so that an earlier version never gives it more) and `w3panel_mcp_log`. Migrations: `internal/modules/mcp/migrations/0001_tokens.sql`, `0002_log.sql`, `0003_read_only.sql`, `0004_access.sql`.

### Token access and tools

The access is chosen when the token is created and never changes. `Tool.allowed` applies it twice: a forbidden tool is missing from `tools/list`, and refused as unknown by `tools/call`.

| Access | Label | Allows |
|---|---|---|
| `read` (default) | Read only | reading the files, databases, logs and settings of the site |
| `write` | Read and Write | in addition, changing the files of the site and the rows of its databases |
| `full` | Full access | in addition, managing the tables, databases, SQL users and settings of the site |

A token created before migration 4 keeps its access: `read` if it was read-only, `full` otherwise.

| Tool | Minimum access | Role and bounds |
|---|---|---|
| `list_files`, `get_file_info` | `read` | direct content of a directory (1,000 entries at most); type, size, date, permissions |
| `read_file`, `download_file` | `read` | UTF-8 text file, or any file as base64; 8 MiB at most |
| `list_databases` | `read` | databases, engine, users, and users without a database; never the passwords |
| `query_database` | `read` | one read statement, temporary read-only account; 500 rows and 1 MiB at most |
| `read_logs` | `read` | last lines of the nginx or PHP-FPM logs (100 by default) |
| `get_site_info` | `read` | type, domains, PHP, Node.js and Python versions, Redis |
| `read_vhost` | `read` | vhost template; every role |
| `read_reverse_proxy` | `read` | routing, load balancing and cache of a reverse proxy, as JSON; administrator and site manager only |
| `write_file`, `upload_file` | `write` | creates or replaces a file, 8 MiB at most, checked by the antivirus when it is enabled |
| `create_directory`, `rename_file`, `rename_directory`, `delete_file`, `delete_directory` | `write` | never the root of the site, the served directory or its parents; a rename overwrites nothing; a non-empty directory is deleted only with `recursive` |
| `change_permissions` | `write` | permissions of a single entry, only downward |
| `execute_sql` | `write` | `INSERT`, `UPDATE`, `DELETE`; all or nothing |
| `change_tables` | `full` | tables and indexes (`CREATE`, `ALTER`, `TRUNCATE`, `DROP`…); all or nothing with PostgreSQL only (L399) |
| `create_database`, `create_database_user` | `full` | naming rules of the panel; also give a database to a user who no longer has one |
| `delete_database` | `full` | deletes the database; its users are kept, blocked until they have a database |
| `set_nodejs_version`, `set_redis` | `full` | version offered by `get_site_info`; Redis of the site enabled or disabled |
| `update_vhost` | `full` | every role; replaces the vhost template after a closed check (see below) and a copy of the previous one |
| `update_reverse_proxy` | `full` | administrator and site manager only; replaces the document of a reverse proxy, without any new backend address ([reverse-proxy.md](reverse-proxy.md)) |

`execute_sql`, `change_tables` and `delete_database` copy the database first; if the copy fails, nothing runs.

**Changing the vhost through MCP** (G-506, decision of Jan. 2, 2027). Any full-access token of the site, that of the customer as well as that of the site manager or the administrator, can replace the vhost template of this site. What it writes there must reach neither another site nor the server, nor lift what the panel imposes on the site. `internal/vhostguard` (`Check`) guarantees it before any copy; then come the checks of `w3panel-root` and `nginx -t`, unchanged. Free editing remains that of the Vhost page of the panel, for the administrator and the site manager.

| Check | Rule |
|---|---|
| `{{…}}` placeholders | read with the pattern of the renderer (`vhost.RawPlaceholders`): same placeholders, same order, all written `{{name}}` without space. The former check (G-425) had its own pattern, and the renderer erases an unknown placeholder: `al{{ }}ias` became `alias` (audit, SEC2-01) |
| place of the placeholders | a placeholder alone on its line (`{{settings}}`, `{{root}}`…) keeps its exact block: `{{settings}}` carries the protections of the site, and moving it into a `location` block that is never served would lift them. A placeholder written inside a directive (`fastcgi_pass unix:{{php_fpm_socket}};`) keeps that directive as it is, in the same `server` block |
| rendered vhost | compared with the previous one, block by block (`rootop.Placement`): `listen` and `server_name` identical, neither added nor removed; nothing new outside a `server` block (no `server`, `upstream` or `map`) |
| new directives | closed list (`allowed`): any name that is not in it is refused. Allowed: `location`, `deny`, `internal`, headers (`add_header`, `expires`), compression, `error_page`, `index`, `autoindex`, sizes and timeouts, `fastcgi_*` and `proxy_*` settings with no effect outside the site |
| rewriting | `if`, `rewrite`, `return`, `set`, `break` inside a `location` block only: at the level of the `server` block they would run before the blocked addresses and bots. `set` does not touch a variable the panel uses |
| paths | `root` and `alias` inside `/home/<account>/htdocs`, without variable nor `..`. `try_files`, internal `rewrite`, `error_page` and `index`: ordinary segments (`pathRe`), none made only of dots, and at most one variable, `$uri` or `$document_uri`. nginx does not normalise these paths: `/$arg_f` would leave the site, and so would `$uri.$uri.` after a `rewrite ^ /.`. `TestPathsNeverLeave` tries every short composition. Nor the captures `$1` to `$9`: `a(\.\.)b` captures `..` in an ordinary address. They can be used after `?` (`/index.php?path=$1`) and in a redirect (`redirect`, `permanent`). `if` only tests the existence of `$request_filename` |
| targets | `fastcgi_pass`, `proxy_pass`…: those the template of the site already writes, unchanged; `proxy_pass` accepts an extra path to the same host and port. The targets written by `{{settings}}` (socket of the MCP access) cannot be reused |
| order | at the level of the `server` block, rewrite directives and placeholders keep their order: a `rewrite … last` of the template moved above `{{settings}}` would skip the blocked bots and addresses (`checkOrder`) |
| block without `{{settings}}` | the port 80 block stays as it is, redirect included: none of the protections of the site is written there |
| suspension | the suspension page and the exact address `/mcp` cannot be taken by a `location`: nginx refuses the same one twice, and the suspension would fail. `checkSuspend` requires the suspended vhost to be this one, plus the lines of `vhost.Suspend` at the top of each `server` block and nowhere else; the tool refuses any change while the site is suspended |
| regular expressions | no named capture: nginx makes it a variable of the whole server, and `(?<wpanel_cloudflare>x)` would empty the one every site reads |
| `error_page` | a named location (`@name`) for code 404 only: a 403 refusal would be served there without going through the blocked addresses again |
| shared resources | sizes and buffers are capped (`sizes`); `access_log off` and `proxy_*` inside a `location` block only |
| PHP settings | `fastcgi_param PHP_VALUE` and `PHP_ADMIN_VALUE` refused: they are set in the panel |

Refused because they are not in the list: `allow`, `satisfy`, `auth_basic`, `set_real_ip_from`, `limit_req`, `modsecurity`, certificates, `stub_status`, `proxy_store`, `limit_except`, `types`. A line the administrator wrote freely in the Vhost page stays accepted where it is; only new lines are judged, and their `alias` outside the site cannot be moved. Tests: `internal/vhostguard/vhostguard_test.go` (more than 60 refusals, including every bypass of the audit), `review_test.go` (bypasses found by a review made to look for some, on the real WordPress template; every shipped template passes the check) and `TestUpdateVhost`, through the real tool, for a customer and an administrator. Limits: L420.

**Limit of `write` access**: it avoids mistakes, it does not confine. An assistant that writes PHP files can make them change the tables with the password of the site (L400).

A new tool marked neither `ReadOnly` nor `Write` is reserved for `full`: an oversight never gives too many rights. `TestToolAllowed` fixes this rule.

### Connecting a client

The "MCP Access" tab of the site shows the server address, then, when the token is created and only once, the token and the Claude Code command:

```sh
claude mcp add --transport http <name> https://panel.example.com:8443/mcp --header "Authorization: Bearer <token>"
```

When the access through the domain of the site is enabled, the command gives `https://<domain of the site>/mcp`. The chosen address needs a valid certificate: clients refuse a self-signed one, and the tab says so for the domain of the site. A client must be able to send the `Authorization` header; `/mcp` has no OAuth.

The claude.ai chat does not accept the address of the panel because of its port 8443: it needs the access through the domain of the site. In claude.ai, add a custom connector with that address, choose the API key as the sign-in method and send it in `Authorization: Bearer`. The tab recalls these choices next to the token.


Direct call, for a diagnosis:

```sh
curl -sS https://panel.example.com:8443/mcp \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

### Access through the domain of the site

A setting of each site, off by default: card "Access through the domain of the site" of the "MCP Access" tab (G-504). Once enabled, `https://<domain of the site>/mcp` leads to the module, on port 443. The rest of the site does not change; a page of the site with exactly the address `/mcp` is no longer served.

```
MCP client ──HTTPS 443──► nginx (vhost of the site, location = /mcp)
                            │ X-Real-IP, X-W3Panel-Site set; Cookie emptied
                            ▼
                /run/w3panel/site-mcp.sock (SO_PEERCRED: www-data only)
                            ▼
                panel: web.NewSiteMCP → panel.SiteMCPHandler → mcp module
```

| Element | Role |
|---|---|
| `internal/vhost`: `SiteMCPBlock` | block `location = /mcp` added to `{{settings}}`: `proxy_pass` to the socket, body of 13 MiB at most, 300 s read timeout, HTTP authentication of the site lifted for this address only (it uses the same header as the token) |
| `internal/sitemcp`: `Service.Set` | under the site lock: vhost, then exception of the web application firewall, then table `w3panel_site_mcp_domain`; the other way round to disable; a failure restores the previous state |
| `internal/sitemcp`: `Listen`, `Serve` | socket `/run/w3panel/site-mcp.sock` (0666), connections of the `www-data` account only; a failure to open it is logged and does not stop the panel |
| `internal/web`: `NewSiteMCP` | client address taken from `X-Real-IP`; 400 if it is missing or not valid |
| `internal/panel`: `SiteMCPHandler` | exact address `/mcp` and header `X-W3Panel-Site` required; nothing else of the panel can be reached through this socket |
| `internal/waf`: rule 10999 | the exact `/mcp` is not judged by ModSecurity: an assistant sends PHP and SQL there ([site-security.md](site-security.md)) |

What still applies on this address: the blocked addresses and bots of the site, "Cloudflare only", and every check of the module. A token of another site is refused there (401). While the site is suspended, `/mcp` keeps working, as it does through the address of the panel.

`POST /site/{domainName}/mcp/domain` is refused, with nothing changed, if the vhost does not have `{{settings}}` (`siteops.ErrMCPNeedsSettings`) or if it already has its own `location = /mcp` rule (`siteops.ErrMCPLocation`). The setting is neither copied to a Staging nor brought back by the restoration of a site. The address of the panel always works, whether this access is enabled or not.

**Tokens of the customer of the site only** (G-506). The domain of a site is in the hands of its customer, who sets its DNS and can put a service in front of the site. A token sent to that address can therefore be read by them. There, `Authenticate` refuses (401) the token of an administrator or of a site manager, even for this site; those tokens go through the address of the panel only. The tab follows the rule: for an administrator or a site manager, the "Server address" field and the command keep the address of the panel, and a sentence says why; for the customer, the address of the site comes first (`TestSiteDomainCustomerOnly`). The chat of Claude (claude.ai) therefore needs a token created by the account of the customer (L419).

### HTTP responses

| Code | Cause |
|---|---|
| 200 | JSON-RPC response, including a refusal by a tool (`isError` true, with a message for the assistant) |
| 202 | notification, no body |
| 400 | parameter in the address, unknown protocol version, unreadable JSON |
| 401 | token missing, wrong, expired or of another site than the one of the domain; inactive account, or without access to the site; module disabled or site not checked. The cause is not given |
| 403 | `Origin` header of another site |
| 405 | method other than `POST` (no SSE stream, no session) |
| 413 | body over 12 MiB |
| 415 | type other than `application/json` |
| 429 | more than 120 calls per minute, or address blocked after 20 refusals; `Retry-After` header |
| 502 | through the domain of the site: panel stopped, or back to a version before this access |

### Monitoring

- **History in the tab**: last 100 calls of the site (`logShown`), kept 90 days. The whole path is in a tooltip. The address column is shown only if a displayed call comes from an address that is not local.
- **Audit log of the panel**: `MCP_TOKEN_CREATED`, `MCP_TOKEN_REVOKED`, `MCP_DOMAIN_ENABLED`, `MCP_DOMAIN_DISABLED`, `SITE_DATABASE_ADD`, `SITE_DATABASE_USER_ADD`, `SITE_DATABASE_SQL` (first 4,096 bytes of the SQL), `SITE_DATABASE_DELETE`, and the events of the site settings. The data carries `mcp` and the public identifier of the token.
- **Revoking**: a customer revokes only their own tokens; an administrator or a site manager, all those of the site.

## 8. Discrepancies found

- **Outdated header comments**: `internal/modules/git/module.go` only describes lot G1, `internal/modules/console/module.go` announces sessions and WebSocket "with lots C2 and C3", `internal/modules/mcp/module.go` presents the module as access "to files" only. The code goes further in all three cases.
- **Module comments**: several mention "Settings > Modules". The page is `/admin/modules`, in the main menu, since G-355 (`internal/panel/modules.go`).
