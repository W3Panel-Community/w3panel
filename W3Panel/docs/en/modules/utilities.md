# Utility packages: repos, phpjson, doccheck

**English** · [Français](../../fr/modules/doc_utilitaires.md)

This document covers the packages of `internal/` that belong to no functional domain: `internal/repos`, `internal/phpjson` and `internal/doccheck`.

The list was drawn up by comparing `ls internal/` and `go list ./internal/...` with the map of the technical documents. All the other packages are described elsewhere, including the sub-packages: `internal/api/apikey`, `api/jobs` and `api/routes` in [rest-api.md](../api/rest-api.md); `internal/modules/git/keys`, `git/provider` and `git/gitexec` in [optional-modules.md](optional-modules.md); `internal/store` in [data-model.md](../data/data-model.md).

## 1. internal/repos: third-party APT repositories

### Role

Describe and install W3Panel's third-party APT repositories: PHP (Sury), MariaDB 11.8, Redis and, on request, PostgreSQL. The package checks each repository before writing anything into `/etc/apt`. nginx, its ModSecurity module, ProFTPD and the tools come from the distribution: the catalog only lists them.

### The catalog

`internal/repos/catalog.yaml` is embedded in the binary (`//go:embed`) and read by `LoadCatalog` or `ParseCatalog`. Go type: `Catalog`.

| Section | Content |
|---|---|
| `platforms` | supported systems: Debian 13 (`trixie`) and Ubuntu 26.04 (`resolute`), architectures `amd64` and `arm64` |
| `packages` | `php`, `mariadb`, `redis`, `postgresql` (type `apt`, with `repository` or `repositories` per system, `signing_key`, `key_fingerprints`, `suites`, `architectures`, `components`, `install_by_default`); `nodejs` (type `binary_archive`: installed by nvm, no APT repository) |
| `distribution_packages` | distribution packages by group: `web` (nginx), `waf` (`libnginx-mod-http-modsecurity`), `ftp` (`proftpd-core`, `proftpd-mod-crypto`), `cache` (`libnginx-mod-http-cache-purge`), `tools` (`rclone`, `age`, `ufw`, `curl`, `composer`…) |
| `pins` | base pins (nginx and `proftpd-core` per system, priority 950). Read and checked by the tests; **not yet written** into the APT preferences |
| `implementation` | detection of the system (`/etc/os-release`), of the architecture (`dpkg --print-architecture`), APT directories (`/etc/apt/keyrings`, `/etc/apt/sources.list.d`, `/etc/apt/preferences.d`, `/etc/apt/apt.conf.d`) |

PostgreSQL has `install_by_default: false`: it is only added with `--with-postgresql`.

### Functions and types

| Element | File | Role |
|---|---|---|
| `Catalog.Resolve(osRelease, arch)`, `ParseOSRelease`, `AllPlatforms`, `DistributionGroups` | `repos.go` | system and architecture matched against the catalog (`Platform`) |
| `Catalog.Sources(platform, withPostgreSQL)` | `repos.go` | repositories to install (`Source`), sorted by name; error if the suite or the architecture is missing from the catalog |
| `Package.RepositoryURI(osID)` | `repos.go` | address of a repository; also used by `internal/appversions` to find the repository of an installed package |
| `Installer{Catalog, Client, IPv4Client, Root, Arch}` | `setup.go` | checking and writing; `Root` prefixes all paths (tests); `IPv4Client` serves the second attempt over IPv4 |
| `Installer.DetectPlatform` | `setup.go` | reads `/etc/os-release` and the architecture |
| `Installer.Check(ctx, sources)` | `setup.go` | for each repository, returns a `Report`: `dists/<suite>/InRelease` header read (suite, architecture, components), key downloaded, fingerprints of the primary keys checked, conflicts with sources outside W3Panel; `IPv4Only` when the repository only answered the second attempt, over IPv4 |
| `Installer.Write(reports)` | `setup.go` | writes keys, deb822 sources and preferences, each file atomically; **nothing** if a repository failed or is already declared elsewhere; writes the APT setting `99w3panel-ipv4` if a repository only answered over IPv4, removes it otherwise |
| `RenderSources`, `RenderPreferences` | `setup.go` | content of the files |
| `PrimaryFingerprints`, `Dearmor`, `IsArmored` | `openpgp.go`, `setup.go` | v4 fingerprints of the primary keys of an OpenPGP key, binary or ASCII-armored |

### Security rules

- **HTTPS only**: `Installer.get` refuses a plain-text address, only follows HTTPS redirects (`httpsOnlyRedirect`, 10 at most), requires a 200 response. Timeout of 60 s; User-Agent `w3panel-repos`.
- **Second attempt over IPv4** (`Installer.fetch`): when the response is not 200, the request is made once more, with IPv4 connections only (`ipv4Transport`). The MariaDB repository redirects to a storage service that refuses some IPv6 addresses ("403, not available in your location") and answers the same machine over IPv4; since the IPv6 connection succeeded, nothing else brings the request back to IPv4. The repository is then shown as "ok, en IPv4 seulement", and `Write` writes `/etc/apt/apt.conf.d/99w3panel-ipv4` (`Acquire::ForceIPv4 "true";`), without which `apt-get update` would be refused in turn. Refused on both attempts, the repository fails; the message carries both responses and names the server that refused after a redirect, without its path or its parameters.
- **Bounded sizes**: key of 1 MiB at most (`maxKeyBytes`), InRelease header read over 1 MiB at most.
- **Checked key**: each primary key of the downloaded key must appear in `key_fingerprints`. Otherwise the operation stops. Verifying signatures remains APT's job (`Signed-By`).
- **W3Panel's own files**: prefix `FilePrefix = "w3panel-"`, and the `99w3panel-ipv4` setting when it is needed. Nothing else in `/etc/apt` is modified, and `apt-key` is never used.

Example of a written file (`/etc/apt/sources.list.d/w3panel-php.sources`):

```text
# Écrit par « w3panel repos setup » : ne pas modifier, relancer la commande.
Types: deb
URIs: https://packages.sury.org/php/
Suites: trixie
Components: main
Architectures: amd64
Signed-By: /etc/apt/keyrings/w3panel-php.gpg
```

A `.pref` file is only written for a repository that has `pin_origin`. No repository of the current catalog has one.

### Entry points

Subcommand `w3panel repos` (`cmd/w3panel/repos.go`), usable without the panel configuration:

```sh
w3panel repos platform              # "debian 13 trixie amd64"; code 1 if the system is not supported
w3panel repos check [--all] [--with-postgresql]
w3panel repos setup [--dry-run] [--root DIR] [--with-postgresql]   # root required without --dry-run or --root
w3panel repos packages              # distribution packages planned by the catalog
```

`packaging/w3panel-install` calls `repos platform` (stops if the system is not supported), then `repos setup`, then installs the list from `repos packages`. See [installation.md](../installation/installation.md).

External dependency: `go.yaml.in/yaml/v3`.

## 2. internal/phpjson: ordered-key JSON and print_r

### Role

Produce and read back JSON in which key order matters, in the format of PHP's `json_encode`. The files concerned are read or written by other tools: metadata of the vhost templates, site settings in a backup. The package also displays data in the format of PHP's `print_r`.

Format produced: slashes and non-ASCII characters escaped, `<`, `>` and `&` left as is, 4-space indentation in pretty mode, empty object written as `[]`.

### Functions and types

| Element | File | Role |
|---|---|---|
| `Object` | `phpjson.go` | top-level JSON object that keeps key order: `Keys`, `Get`, `Set` (a replaced key keeps its place), `SetValue`, `UnmarshalJSON`, `Encode(pretty)` |
| `Reencode(raw, pretty)` | `phpjson.go` | rewrites a raw JSON value in PHP's format |
| `String(s)` | `phpjson.go` | a string encoded as by `json_encode` |
| `Ordered`, `NewOrdered`, `DecodeOrdered` | `printr.go` | associative array with ordered keys decoded from JSON (values: strings, `json.Number`, booleans, `nil`, `*Ordered`, `[]any`) |
| `PrintR(v)` | `printr.go` | text in the format of `print_r($v, true)` |

### Users

| Package | Use |
|---|---|
| `internal/vhosttpl` | JSON metadata line at the top of a vhost template (`rootDirectory`, `phpVersion`…), read by `Object` and `Reencode` |
| `internal/remotebackup` | `siteSettingsJSON`: site settings file attached to a remote backup |
| `internal/backupexcludes` | encoding of backup exclusions (`String`) |
| `internal/panel/adminevents.go` | text of the data of an audit log event (`DecodeOrdered`, `PrintR`) |

Tests: `internal/phpjson/phpjson_test.go`, `printr_test.go`.

## 3. internal/doccheck: documentation and name checks

### Role

Package with no production code: three test files that walk through the sources and documentation of `W3Panel/`. They fail in `go test ./internal/doccheck/` and therefore in `make test`.

| Test | File | Check |
|---|---|---|
| `TestDocumentedTestsExist` | `doccheck_test.go` | every test name written between backticks in a document of `docs/` (including sub-folders) exists in a `_test.go` file |
| `TestReadmeListsEveryPackage` | `doccheck_test.go` | the tree of `README.md` cites each top-level directory of `internal/` (`internal/<name>/`) |
| `TestNoOriginalAppReferences` | `originalapp_test.go` | no text file (`.go`, `.md`, `.twig`, `.js`, `.css`, `.sh`, `.json`, `.xlf`, `.yml`, `.yaml`, `.toml`, `.sql`, `.conf`, `.txt`) contains the forbidden phrasing defined by the expression `originalAppRe` (case ignored) |
| `TestNoVendorNames` | `vendornames_test.go` | no file name or content contains one of the words of `forbiddenVendorNames`, rebuilt byte by byte in the test so that the test does not contain them itself |

The last two tests skip `node_modules`, `dist`, `build` and `.git` (`skippedDirectories`). `TestNoVendorNames` allows a few exact third-party data files, listed with their reason in `vendorNameExceptions`: public suffix list, `web/package-lock.json`, frozen Adminer, CRS archive.

### Usage

```sh
cd W3Panel && go test ./internal/doccheck/
```

To be run after any change to the documentation, the templates or the translations. A new top-level directory in `internal/` must be added to the tree of `README.md`.

### Points to check

- **Outdated exception**: `vendorNameExceptions` cites `packaging/waf/sources/coreruleset-4.25.2-minimal.tar.gz`. This file no longer exists: the shipped archive is `coreruleset-4.30.0-minimal.tar.gz`. The test passes today, which shows that the new archive does not contain the forbidden letters. The exception is therefore useless.
- **Scope of `TestReadmeListsEveryPackage`**: only the top level is checked. `internal/modules/mcp/` is missing from the tree of `README.md` without the test reporting it.
