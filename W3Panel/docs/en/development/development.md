# W3Panel development

**English** · [Français](../../fr/developpement/doc_developpement.md)

This document explains how to prepare a workstation, build, run the panel locally without touching the system,
test, follow the project's conventions, contribute and release a version. All paths are relative to
`W3Panel/` (root of the Go module), unless stated otherwise.

Contents:

1. [Preparing the environment](#1-preparing-the-environment)
2. [Code organization](#2-code-organization)
3. [Conventions](#3-conventions)
4. [Building](#4-building)
5. [Running the panel locally](#5-running-the-panel-locally)
6. [Tests](#6-tests)
7. [Quality and security checks](#7-quality-and-security-checks)
8. [Continuous integration](#8-continuous-integration)
9. [Contributing](#9-contributing)
10. [Releasing a version](#10-releasing-a-version)

## 1. Preparing the environment

| Tool | Version | Source of truth |
|---|---|---|
| Go | `go 1.26.0`, toolchain `go1.26.12` (downloaded by Go itself if needed, `toolchain` directive) | `go.mod` |
| Node.js and npm | `^20.19.0 \|\| >=22.12.0`; only to build the front end, never on the server | `web/package.json` (`engines`), `Makefile` |
| GNU make | any recent version | `Makefile` |
| `dpkg-deb` | only to build the package | `packaging/build-deb.sh` |

Optional, for more complete trials (otherwise the corresponding tests are skipped): `nginx` and
`libnginx-mod-http-cache-purge` (real check of the vhost templates by `nginx -t`), a PHP-FPM
(`/usr/sbin/php-fpm<version>`, Adminer trial), a throwaway MariaDB and PostgreSQL (§6.4).

Dependencies:

```sh
cd W3Panel
go mod download                                          # Go modules (go.sum)
(cd web && npm ci --ignore-scripts --no-audit --no-fund) # front-end dependencies, exactly the lock file
```

`npm ci --ignore-scripts` reinstalls exactly `web/package-lock.json` without running any package install
script; this is what the `make front` target does when the lock file has changed.

## 2. Code organization

The map of directories, binaries and packages is in
[`../architecture/components.md`](../architecture/components.md); the reference list of the packages of
`internal/` is the tree in `README.md` (enforced by `TestReadmeListsEveryPackage`). In short: binaries in
`cmd/` (`w3panel`, `w3panel-api`, `w3paneld`, `w3panel-root`, `w3panel-chown-tree`,
`w3panel-restore-files`, `w3panel-logread`, `w3panel-acmedns`, `w3panel-modtool`), 127 Go packages in total (`go list ./...`, excluding the `build/` folders), front end in `web/`,
Debian package in `packaging/`, installed resources in `resources/`, SQLite migrations in
`internal/store/sql/`, documentation in `docs/`.

## 3. Conventions

Project rules (`README.md`, "Conventions du code", tests of
`internal/doccheck`):

- **Comment in French** above each function, method and type; explicit names, without obscure
  abbreviations.
- **gofmt**: no unformatted file (`make test` fails otherwise).
- **staticcheck** with `staticcheck.conf`: all default checks except `ST1005`, because the
  error messages meant for the interface and the CLI are sentences (capital letter, final period) that the translation
  catalog finds from their exact text.
- **No command through a shell**: every system command goes through `internal/system` (`system.Cmd`: absolute
  program from a closed list, separate arguments, mandatory timeout, secrets through standard input). A new
  root program must be added **both** to `system.RootPrograms()` and to `packaging/sudoers/w3panel`
  (`TestSudoersMatchesAllowlist`). See [`../security/security.md`](../security/security.md) §4.
- **Root operations**: never a generic program as root; a new operation goes through
  `w3panel-root` and its checks are redone in `internal/rootop`
  ([`../modules/root-system.md`](../modules/root-system.md)).
- **Modules**: the core never imports `internal/modules/…`; a module imports only the contract
  `internal/module`, its own packages and a few leaf packages (`TestImportBoundaries`). Each module
  can be excluded by a build tag (`w3panel_nogit`, `w3panel_noconsole`, `w3panel_nomcp`, `w3panel_nostaging`,
  files `cmd/<binary>/modules_<name>.go`). See [`../modules/optional-modules.md`](../modules/optional-modules.md).
- **Migrations**: numbered files `internal/store/sql/NNNN_name.sql`, additions only, never a rewrite
  of a released migration ([`../data/data-model.md`](../data/data-model.md)).
- **Templates**: no inline script, `on*` attribute or `style` attribute (strict CSP, `TestModernPagesCSP`);
  behaviors through `data-*` attributes in `web/src/behaviors.js`.
- **Forbidden names**: a list of names and phrasings is refused in every text file of the project (code,
  templates, translations, packaging, documentation); tests `TestNoVendorNames` and `TestNoOriginalAppReferences`
  (`internal/doccheck`), to run after any documentation writing.
- **Displayed name**: W3Panel, also in the code (Go module `w3panel`, comments, messages, G-429); the
  technical identifiers keep `w3panel` (Debian package, binaries, services, accounts, paths, tables,
  `W3PANEL_*` variables, account `wpanel`). Never change a text written on a server and then read back or compared
  (headers of pools, site units, vhosts, markers "Écrit par W3Panel", `/etc/fstab` line,
  AppArmor blocks): the update would rewrite every site's files or would no longer recognize its own.
- **Anti-regression tests**: each fix or contract is pinned by a test, cited in the decision that
  introduces it (§9).

## 4. Building

The front end is built by Vite **before** Go, which embeds it in the binary through `go:embed`
(`internal/frontend/frontend.go`: `//go:embed all:dist/templates` and `all:dist/assets`):

```
web/ ──make front (npm ci if the lock file changed, vite build)──▶ internal/frontend/dist/ ──go build──▶ w3panel
```

`Makefile` targets:

| Target | Effect |
|---|---|
| `make front` | `npm ci --ignore-scripts --no-audit --no-fund` if `web/package-lock.json` is newer than `web/node_modules/.package-lock.json`, then `npm run build` (`vite build`) |
| `make build` | `front`, then `CGO_ENABLED=0 go build -trimpath -o build/bin/<binary>` for `w3panel`, `w3paneld`, `w3panel-api` |
| `make test` | `front`, `npm test`, `go vet ./...`, `gofmt -l .` (fails if a file is listed), `go test -timeout 30m ./...` |
| `make deb` | `packaging/build-deb.sh` |
| `make clean` | removes `build/`, `web/node_modules`, the built front end and `build.json` (keeps the `.keep` files) |

Things to know:

- **Static binaries**: `CGO_ENABLED=0` everywhere (SQLite through `modernc.org/sqlite`, in pure Go); amd64/arm64
  cross-compilation is straightforward.
- **Version**: each main binary has `var version = "dev"`, replaced by
  `-ldflags "-X main.version=<version>"`. `make build` does not set it ("dev" binaries); `build-deb.sh` sets
  `-s -w -X main.version=$(cat packaging/VERSION)`. Example without `make`:

  ```sh
  (cd web && npm ci --ignore-scripts && npm run build)
  CGO_ENABLED=0 go build -trimpath -ldflags "-X main.version=$(git describe --always)" -o w3panel ./cmd/w3panel
  ```

- **Front end not built**: `internal/frontend/dist/` is not versioned (only the `.keep` files are, so that
  `go:embed` compiles); a `w3panel serve` built without the front end refuses to start ("front non compilé").
  `w3panel-api` and `w3paneld` do not use the templates.
- **Vite plugin `w3panel-templates`** (`web/plugins/w3panel-templates.js`): copies the templates, replaces
  `{{ vite('src/main.js') }}` with the tags of the fingerprinted files, fails if an entry point or an
  `asset('…')` is missing, and writes `internal/frontend/dist/build.json` with the fingerprint of the sources.
  `TestBuildIsFresh` (`internal/frontend/frontend_test.go`) fails if this front end no longer matches the sources:
  run `make front` again before `go test` after any change to `web/`.
- **Front-end loop**: `cd web && npm run dev` runs `vite build --watch`; since the Go binary embeds the front end,
  it must be rebuilt after each rebuild of the front end.
- **Without a module**: `go build -tags w3panel_nogit ./...` (likewise `w3panel_noconsole`, `w3panel_nomcp`, `w3panel_nostaging`).

## 5. Running the panel locally

Procedure checked on Dec. 8, 2026 on this repository (`dev` binary, empty database): the panel serves its pages on the
loopback, over plain HTTP, without root and **without running any system command**.

The three settings that make this safe:

- `server.plain_http = "dev"`: plain HTTP, accepted only if `server.listen` is a loopback address
  (`config.Validate`); `w3panel-api serve` likewise requires a loopback `api.listen` (`Config.CheckAPIListen`);
  cookies without `Secure` or the `__Host-` prefix.
- `system.dry_run = true`: `system.Exec.Run` logs each command ("simulation : commande non exécutée",
  program and arguments, never the standard input) and returns an empty success; `system.Exec.Command` (console)
  returns `ErrDryRun`. Also through `W3PANEL_SYSTEM_DRY_RUN=1`.
- All data paths in a working folder, including `app.basic_auth_file`: if this file exists
  but is unreadable (for example under `/opt/w3panel`, in 0750, on a machine where W3Panel is installed), the
  panel answers 503 to everything (`panel.BasicAuthGuard`, fail closed).

### 5.1 Sample configuration

Working folder `~/w3panel-dev`, file `~/w3panel-dev/config.toml` (replace `/home/moi` with yours; the
paths must be absolute, `config.Validate` checks it):

```toml
[server]
listen = "127.0.0.1:8080"
plain_http = "dev"

[database]
path = "/home/moi/w3panel-dev/data/db.sq3"

[log]
level = "debug"

[app]
secret_file = "/home/moi/w3panel-dev/app_secret"
setup_token_file = "/home/moi/w3panel-dev/data/setup_token"
autologin_token_dir = "/home/moi/w3panel-dev/data/var"
resources_dir = "/home/moi/planetservice/W3Panel/resources"
basic_auth_file = "/home/moi/w3panel-dev/data/basic-auth"   # absent: no basic auth
adminer_socket = ""                                          # empty: Adminer disabled
version_check_url = ""                                       # empty: no network call

[system]
dry_run = true

[api]
listen = "127.0.0.1:8081"
database_path = "/home/moi/w3panel-dev/data/w3panel-api.sq3"
```

An unknown key makes the reading fail (`decodeFile`: "clé(s) inconnue(s)"). All keys and their default
values: [`../configuration/configuration.md`](../configuration/configuration.md).

### 5.2 Startup

```sh
cd ~/planetservice/W3Panel
make front                                                     # or make build
CGO_ENABLED=0 go build -trimpath -ldflags "-X main.version=dev-local" -o ~/w3panel-dev/w3panel ./cmd/w3panel

cd ~/w3panel-dev
mkdir -p data
head -c 48 /dev/urandom | base64 -w0 > app_secret && chmod 600 app_secret   # refused if world-readable
./w3panel --config config.toml config check                  # "configuration valide"
./w3panel --config config.toml db migrate --create           # creates the database, applies the 50 migrations
./w3panel --config config.toml serve                         # http://127.0.0.1:8080
```

At startup, the log shows in particular "HTTP clair : réservé au développement local…", "gabarits vérifiés"
(`view.Engine.CheckAll`), "system.dry_run : aucune commande système ne sera exécutée" and "panneau à l'écoute".
`serve` refuses to start if migrations are pending or if the schema differs (`w3panel db check`).

### 5.3 First account

Empty database: every address redirects to `/admin/user/creation`, which asks for a setup token of at least 16
characters read from `app.setup_token_file`:

```sh
head -c 24 /dev/urandom | base64 -w0 | tr -dc 'A-Za-z0-9' > ~/w3panel-dev/data/setup_token
cat ~/w3panel-dev/data/setup_token     # to paste into the form
```

Or through the CLI: `w3panel ctl` reads the configuration from `W3PANEL_CONFIG` (no `--config` option) and the
profile from `SUDO_USER` (`cli.ProfileFor`); locally, setting `SUDO_USER=root` by hand gives the
administration profile:

```sh
printf '%s\n' 'Mot-de-passe-local-1!' | SUDO_USER=root W3PANEL_CONFIG=~/w3panel-dev/config.toml \
  ./w3panel ctl user:add --userName=admin --email=admin@example.test --firstName=Admin --lastName=Local \
  --role=admin --password-stdin
SUDO_USER=root W3PANEL_CONFIG=~/w3panel-dev/config.toml ./w3panel ctl user:list
```

### 5.4 What works and what does not

- Pages, forms, sessions, MFA, account management, settings in the database: real.
- Every system action (site creation, nginx, PHP-FPM, Linux accounts…) is simulated: the command is logged,
  its result is empty. A page that reads the output of a command (state of a service, listing of a folder) therefore
  shows an empty or default state.
- The panel does, however, read system files live (for example `/etc/php`, `/etc/nginx/sites-enabled`,
  `/proc`), without modifying them.
- Background tasks started by `serve`: sending alerts (nothing without a configured recipient) and the site uptime
  probe (`127.0.0.1:443` every minute, nothing without a site).
- API relay (`/api/v1/`): absent over plain HTTP; run `w3panel-api serve` separately if needed.
- Console: refused in simulation (`ErrDryRun`).

## 6. Tests

### 6.1 Organization

- Go tests next to the code (`*_test.go`), in the same package; no test requires root, nginx, PHP-FPM or MariaDB,
  and none modifies the system (`README.md`). Those that need a real tool look for it and are skipped
  otherwise (`t.Skip`).
- **Fake runner** `system.Fake` (`internal/system/fake.go`): records each `system.Cmd` instead of running it,
  answers according to `Responses` (key = `Cmd.Name`); `Snapshot`, `Names`, `RootFile`, `WrittenFiles` and `Written`
  make it possible to check what would have been run or written as root.
- **Frozen vectors** in the packages' `testdata/` (`auth`, `secret`, `form`, `vhost`, `waf`, `qrcode`, `repos`,
  `appversions`, `store`): passwords, encryption, vhost renderings, forms; `internal/store/testdata`
  contains databases of released versions (`db-0.5.0.sql`, `db-0.10.0.sql`, `db-0.11.0.sql`) to try the
  migrations.
- **Cross-cutting tests**: route coverage (`TestServedRouteCount`), access matrix
  (`TestAdminRoutesRefuseNonAdmins`, `TestSiteRoutesRefuseUnassignedUser`), sudo list
  (`TestSudoersMatchesAllowlist`), common assembly of the services (`TestPanelUsesServicesBuild`), module
  boundaries (`TestImportBoundaries`), CSP (`TestModernPagesCSP`), translations (`internal/i18n`).
- **Package and scripts**: `packaging/*_test.go` runs the package scripts (`w3panel-setup`,
  `w3panel-install`, `libexec` scripts, bootstrap script) against a fake root
  (`W3PANEL_TEST_ROOT`) and fake programs (`W3PANEL_TEST_BIN`), and checks the package content
  (`TestBuildDebShipsEveryFile`), the hardening of the units (`TestPanelUnitsHardenedButSudoCompatible`), the
  license, the pinned Adminer (`TestAdminerPinned`).
- **Front end**: `npm test` runs `node --test plugins/*.test.js src/*.test.js` (Vite plugin and behaviors).
- **Documentation**: `internal/doccheck` checks that each test cited in `docs/` (French and English) exists
  (`TestDocumentedTestsExist`), that `README.md` cites each package of `internal/` (`TestReadmeListsEveryPackage`) and
  the two naming rules of §3.

### 6.2 Running the tests

```sh
make test                                    # everything: front end, npm test, go vet, gofmt, go test (≈ 30 min at most)
go test ./internal/auth/ ./internal/session/ # one or more packages
go test -run TestCSRF ./internal/session/    # one test
go test -count=1 ./internal/doccheck/        # documentation (a few seconds)
go test -race ./...                          # race detector (run every night by the CI)
```

The `internal/panel` package alone takes about 9 minutes: the default 10-minute limit of `go test` was
reached under the load of the whole suite, hence `-timeout 30m` in the `Makefile`.

### 6.3 System-sensitive trials

`internal/vhosttpl`, `internal/webaccess`, `internal/rootop` and `packaging` run more real trials when `nginx`,
`setfacl` or `sshd` are present; the CI runs them in `debian:13` and `ubuntu:26.04` under an ordinary account (§8).

### 6.4 Trials against real SQL servers

Enabled only if the variables are set (**throwaway** servers):

| Variable | Format | Tests |
|---|---|---|
| `W3PANEL_TEST_MYSQL` | `host:port:user:password` | `internal/mysqladmin` (`TestAgainstRealServerOptIn`) |
| `W3PANEL_TEST_PG` | `host:port:user:password` | `internal/pgadmin` |
| `W3PANEL_TEST_PG_BIN` | folder of `pg_dump` and `psql` | `TestRealDumpRestore` |

Example identical to the CI: `W3PANEL_TEST_MYSQL=127.0.0.1:3306:root:w3panel-ci`,
`W3PANEL_TEST_PG=127.0.0.1:5432:lpci:w3panel-ci` (role `CREATEDB CREATEROLE`, not superuser).

## 7. Quality and security checks

| Tool | Command | Where |
|---|---|---|
| `go vet` | `go vet ./...` (and `go vet -tags w3panel_nogit ./...`) | `make test`, CI |
| `gofmt` | `gofmt -l .` must be empty | `make test` |
| staticcheck 0.8.2 | `go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...` | CI (every push) |
| govulncheck 1.9.0 | `go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...` | nightly CI |
| Race detector | `go test -race -timeout 40m ./...` | nightly CI |
| Web application firewall rules | `packaging/waf/check-rules.sh` (in a Debian 13 or Ubuntu 26.04 container) | CI |

No other analyzer (JavaScript lint, npm audit) is run: `npm ci` is called with `--no-audit`.

## 8. Continuous integration

File `.github/workflows/ci.yml` **at the root of the repository** (not in `W3Panel/`), jobs run in
`W3Panel/` (`defaults.run.working-directory`), permissions `contents: read`, pinned tool versions,
official GitHub actions only.

| Job | When | Content |
|---|---|---|
| `tests` | push to `main`, pull request | Ubuntu 24.04, throwaway MariaDB 11.8 and PostgreSQL 18 services, Go according to `go.mod`, Node.js 22, `nginx` and `libnginx-mod-http-cache-purge` installed; `make test` with `W3PANEL_TEST_MYSQL` and `W3PANEL_TEST_PG`; `go build` and `go vet` with `-tags w3panel_nogit`; staticcheck |
| `systems` | push, pull request | in `debian:13` and `ubuntu:26.04`: `nginx`, `acl`, `openssh-server`, `sudo`; `go test -count=1 ./internal/vhosttpl/ ./internal/webaccess/ ./internal/rootop/ ./packaging/` under an ordinary account `ci`, then the reference vhosts of a configured reverse proxy (`TestVectorsPassNginxCheck`) |
| `waf-rules` | always | `packaging/waf/check-rules.sh` in `debian:13` and `ubuntu:26.04`, on amd64 and arm64 |
| `nightly` | every night at 3:17 (UTC) and on demand, if `waf-rules` succeeds | `make front`, `go test -race`, govulncheck, `packaging/build-deb.sh --arch amd64` and `--arch arm64`, `go test ./packaging/`, packages and `w3panel-install` kept 14 days as artifacts |

## 9. Contributing

- **Documentation**: documents of `docs/fr/` named `doc_*.md`, translated in `docs/en/` (English names); every change
  is made in both languages. The `todo_*` plans, `lot_*` batches, audits and comparisons stay local. Three
  documents are shipped in the package (`README.md`, `docs/fr/installation/doc_installation.md`, `docs/fr/api/doc_api-rest.md`, copied by
  `build-deb.sh` to `/usr/share/doc/w3panel/`).
- **Decisions**: every architecture decision is added to `decisions.md` (local journal, not published) under a new number
  `## G-xxx — Title` (latest at the time of writing: G-428), with context, decision, consequences and the tests
  that pin it (names in backticks: `TestDocumentedTestsExist` checks that they exist). A replaced decision
  keeps its text and receives a **Status** line.
- **Limitations and findings**: every limitation, finding or open question goes into
  [limits-and-findings.md](limits-and-findings.md) (numbers `L…`, `C…`, `Q…`, never reused), with its status. A resolved
  limitation is removed, its trace stays in `decisions.md`; no list of fixed problems is kept.
- **Translations**: XLIFF catalogs in `internal/i18n/translations/` (`messages.<language>.xlf`,
  `security.<language>.xlf`, `validators.<language>.xlf`, 33 languages), embedded in the binary. The key is the English text;
  a new label stays in English as long as it is not translated, and a translation is added only on request.
  `%name%` parameters identical between source and target (`TestCatalogFilesConsistent`), template literals passed
  through `t("…")` (`TestTemplatesTranslateLiterals`), plural forms "a|b|c" chosen by `%count%`.
- **Before proposing a change**: `make test` (at least `gofmt -l .`, `go vet ./...` and the tests of the packages
  touched, plus `go test ./internal/doccheck/` if the documentation changes).
- **Commit messages**: form observed in the history, "W3Panel : <subject>" or, for a version,
  "W3Panel X.Y.Z : <content>".

## 10. Releasing a version

Technical process as the repository's scripts perform it:

1. **Number**: `packaging/VERSION` (one line, `0.64.3` today); it is read by `build-deb.sh`,
   `deploy-ssh.sh` and `publish-release.sh`. The state of the version is also described in `README.md` (version
   history) and in the version badge of the root `README.md` and `README.fr.md`.
2. **Packages**: `packaging/build-deb.sh --arch amd64` then `--arch arm64` (without root, `dpkg-deb
   --root-owner-group`): builds the front end, the binaries with `CGO_ENABLED=0` and `-s -w -X main.version=<version>`,
   assembles the tree and writes `build/deb/w3panel_<version>_<arch>.deb` and `build/deb/w3panel-install`. The
   Debian package is still called `w3panel`.
3. **Checksums and signature**: `packaging/release-site/sign-release.sh`, in a terminal (it asks for the passphrase of the
   key). It copies `release-site/install` into `build/deb`, writes `SHA256SUMS` (both packages, `w3panel-install`,
   `install`), signs it (`SHA256SUMS.sig`, Ed25519 through `openssl`) and checks the signature with `packaging/keys/`.
4. **Tag**: `w3panel-v<version>`, on the commit published on GitHub; it must carry a `W3Panel/` folder
   identical to that of `HEAD`, and the CI of that commit must have succeeded.
5. **Distribution site** w3panel.siladel.fr: `packaging/release-site/publish-release.sh` (without root; folder
   `/var/www/w3panel.siladel.fr/htdocs/release`, GitHub repository `W3Panel-Community/w3panel` for checking the tag and the CI;
   prepared once by `packaging/release-site/setup-vhost.sh`, as root, which also installs the 301 redirect of
   the old address, and copies the already released versions there once, G-429):
   - refuses if `W3Panel/` has uncommitted changes, if the tag is missing from GitHub, if its
     `W3Panel/` tree differs from `HEAD:W3Panel` or if no successful CI run exists for this commit
     (`gh api`, `gh` logged in); `--force-without-ci` skips this check;
   - checks `SHA256SUMS` and its signature, and that `install` has not changed since; copies the six files into `release/<version>/` (copy under a temporary name then
     rename), refuses to replace an already released version with other files without `--force`;
   - updates the bootstrap script `release/install` and, unless `--no-latest`, `release/LATEST`.
6. **Keys**: `packaging/release-site/signing-key.sh` creates a current key and a backup key, private, encrypted with a
   passphrase, in `~/.config/w3panel-signing/` (the backup key must be moved off the machine). It writes the public keys in
   `packaging/keys/` and in `release-site/install`; `TestInstallHasReleaseKeys` checks that they are the same. Changing
   keys: `--name w3panel-release-2`, release a version signed by the old key or the backup one (this is how the servers
   receive the new keys), then `sign-release.sh --published --key …` if the old one is removed from `packaging/keys/`.
   A package built without a key is a trial package: it cannot be published.
7. **GitHub release**: **Not verified**: no script of the repository creates it; it is done outside the scripts.

Installation and update from the distribution site (`packaging/release-site/install`, `w3panel-install`,
automatic rollback): [`../installation/installation.md`](../installation/installation.md).
Direct deployment of a built package to a test server: `packaging/deploy-ssh.sh user@server
[--update] [--build]` (copy to `~/w3panel-deploy`, checksums verified, then installation).
