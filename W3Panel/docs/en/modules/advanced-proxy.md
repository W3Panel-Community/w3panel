# Advanced Proxy module

**English** · [Français](../../fr/modules/doc_advanced-proxy.md)

The `advproxy` module turns a reverse proxy into an **advanced proxy**: its vhost is no longer written by hand, it is rendered by the module from a checked JSON document. It is an [optional module](optional-modules.md) compiled into W3Panel, disabled by default.

This version lays the base: creation, conversion both ways, document, rendering, rollback, three tabs that show the configuration in service. An advanced proxy has one group of a single backend and one rule, for all paths: it serves exactly what the simple reverse proxy served. The settings forms are not there yet (see [Limits](#10-limits)).

## Contents

1. [Enabling the module](#1-enabling-the-module)
2. [Creating an advanced proxy](#2-creating-an-advanced-proxy)
3. [Converting an existing reverse proxy](#3-converting-an-existing-reverse-proxy)
4. [What changes on the site](#4-what-changes-on-the-site)
5. [Giving the site back to the core](#5-giving-the-site-back-to-the-core)
6. [Permissions](#6-permissions)
7. [The document](#7-the-document)
8. [The vhost and the access log](#8-the-vhost-and-the-access-log)
9. [Internals](#9-internals)
10. [Limits](#10-limits)

## 1. Enabling the module

An administrator enables the module in the **Modules** page. On the command line:

```sh
wpanelctl module:enable --name=advproxy
```

The module needs no extra program: it uses the nginx of the distribution.

Once enabled, it adds a card to the **Create a site** page and a list of sites to check in the Modules page. It has no "Enable on new sites" switch: no site is handed to it automatically.

The module cannot be disabled while it holds the vhost of a site: uncheck its sites first.

## 2. Creating an advanced proxy

The **Create an Advanced Proxy** card opens the creation form of a reverse proxy, at `/site/new/advproxy`. The address field is named "First Backend Url".

The site is created by the core, as a simple reverse proxy, then handed to the module. If the module cannot take it, the site stays a simple reverse proxy and a warning says so; the reason goes to the audit log (`moduleError`).

## 3. Converting an existing reverse proxy

In the Modules page, check the site in the list of the module. Only reverse proxies have a checkbox. On the command line:

```sh
wpanelctl module:site:enable --name=advproxy --domainName=app.example.com
```

Checking a site does three things, all of them or none:

1. a document is built from the address of the site: one group, one backend, the rule of the path `/`;
2. the vhost rendered by the module replaces that of the site, passes the check of root and `nginx -t`, then nginx is reloaded;
3. the template of the site, the checkbox of the site and the document are saved in a single transaction.

A refusal by nginx, a failed reload or a database error put the previous vhost back: the site stays a simple reverse proxy, and the page says so, site by site. A refused site does not block the others.

The converted site serves the same thing as before: same directives, in the same order. Only the format of the access log and the writing of the default port change.

The following are not converted:

| Case | Message |
|---|---|
| the vhost in service is no longer that of a simple reverse proxy (changed by hand, coming from an older version or from a customised `ReverseProxy` template) | "The vhost of this site is not the default vhost of a reverse proxy…" |
| the address carries arguments (`?`), credentials or a path outside `[A-Za-z0-9._~/-]` | "The address of this reverse proxy carries arguments, credentials or unusual characters…" |
| the backend is given by a name and the server has no DNS server in `/etc/resolv.conf` | "No DNS server is known on this server…" |

A comment or an indentation added by hand does not count: the comparison is made on the directives.

## 4. What changes on the site

| Item | Simple reverse proxy | Advanced proxy |
|---|---|---|
| **Vhost** tab | editor | read-only, for everyone; saving is refused by the panel, the API and the MCP entry point |
| **Settings**, address of the proxy | editable field | a card points to the Routing tab |
| **Routing**, **Load Balancing**, **Cache** tabs | absent | present; they show the rule, the group and its backend, and the cache, which is off |
| access log | `w3panel` format | `w3panel_proxy` format |

Everything else is unchanged and stays managed by the core: associated domains, certificates, protection (basic auth, blocked addresses and bots, web application firewall, login limit), suspension, logs.

## 5. Giving the site back to the core

Unchecking the site (Modules page, or `wpanelctl module:site:disable`) makes it a simple reverse proxy again:

- its vhost is that of the `ReverseProxy` template of the templates table, as for a site created today;
- its address is that of the first backend of the group of the rule `/`;
- its `www` redirect block is kept;
- the document stays in the database. The Modules page flags the site with the "Data" badge.

Checking the site again starts from its address: the kept document becomes the previous document.

## 6. Permissions

| Role | Read the tabs | Change |
|---|---|---|
| Administrator | yes | yes |
| Site manager | yes | yes |
| Client (User role) of the site | yes, with a read-only notice | no |

The rule is enforced in the module (`Module.Save` refuses any other role, code `read_only`), not only in the pages. On an advanced proxy, a Client no longer changes the address of the proxy in Settings.

Handing a site to the module or taking it back is reserved to administrators (Modules page) and to root (`wpanelctl`).

## 7. The document

One JSON document per site, table `w3panel_advproxy_site` (columns `document`, `previous`, `updated_by`). Example, for the address `http://10.0.0.5:8080/app/`:

```json
{"version":1,
 "groups":[{"id":"g1","name":"Default","scheme":"http","method":"round_robin",
            "backends":[{"host":"10.0.0.5","port":8080,"weight":1,"role":"active"}]}],
 "rules":[{"domain":"","path":"/","group":"g1","preset":"websocket",
           "rewrite":{"mode":"replace","to":"/app/"}}]}
```

| Field | Values accepted today |
|---|---|
| `version` | `1` |
| `groups[].id` | `g1` to `g999`; never typed |
| `groups[].name` | label of at most 40 characters; it does not enter the vhost |
| `groups[].scheme` | `http`, `https` |
| `groups[].method` | `round_robin` |
| `groups[].backends` | a single backend |
| `backends[].host` | IPv4 or IPv6 address, or lowercase host name |
| `backends[].port` | 1 to 65535 |
| `backends[].weight`, `role` | `1`, `active` |
| `rules` | a single rule: empty `domain`, `path` `/` |
| `rules[].preset` | `http` (60 s to send and to answer) or `websocket` (3600 s) |
| `rules[].rewrite` | `keep` (path of the visitor), or `replace` with `to` (`/` followed by `[A-Za-z0-9._~/-]`, at most 200 characters) |

An unknown field, text after the document or a document over 64 KiB are refused. Each refusal names the value at fault (`groups[0].backends[0].port`). The address of a backend passes the same check as that of a simple reverse proxy (`siteops.ValidateReverseProxyURL`: link-local addresses and the ports of the panel are refused).

Nothing that enters the vhost comes as typed: addresses, ports and paths are checked by a strict expression, the rest is taken from closed lists.

A converted site gets the `websocket` preset: it keeps the 3600 s timeouts of the simple reverse proxy.

## 8. The vhost and the access log

The module renders the `server` blocks of the site with the tokens of the core (`{{server_name}}`, `{{root}}`, certificate, `{{nginx_error_log}}`, `{{settings}}`) and two tokens reserved to reverse proxies:

| Token | Rendering |
|---|---|
| `{{proxy_access_log}}` | `access_log /var/log/w3panel/nginx/<account>/access.log w3panel_proxy;` |
| `{{proxy_resolver}}` | `resolver <DNS servers> valid=30s;`; empty without a DNS server |

Target of the rule:

| Backend | Form |
|---|---|
| IP address, or `localhost` | `proxy_pass http://10.0.0.5:8080;` or, with a replacement, `proxy_pass http://10.0.0.5:8080/app/;` |
| host name | `{{proxy_resolver}}` then `proxy_pass https://backend.example.com/app$request_uri;`: the name is resolved at each request, never when nginx loads |

In the stored template of the site, the rendering of the module is preceded by the `www` redirect block of the site, if it has one, and by a comment line (`module.ProxyMarker`):

```nginx
# W3Panel module advproxy: this vhost is generated. Changes made by hand are not kept.
```

The same document renders the same text, byte for byte: `internal/modules/advproxy/testdata` holds vectors (document and expected vhost), read back by `TestRenderVectors` and passed to the check of root by `TestContractAdvancedProxyVectors`.

**Access log.** The `w3panel_proxy` format (`/etc/nginx/conf.d/w3panel.conf`) is the `w3panel` format followed by four fields:

```
up="10.0.0.5:8080" ust="200" urt="0.012" cache="-"
```

`up`: backend that answered; `ust`: its status; `urt`: its response time; `cache`: state of the cache. A request replayed to another backend carries several values, separated by commas. The start of the line does not change: the Logs page and the Logs tab read it as before. `advproxy.ParseAccessLog` reads these fields; nothing displays them yet.

## 9. Internals

| File | Role |
|---|---|
| `internal/module/proxy.go` | contract: `ProxyModule` (`RegisterProxy`, `NewSiteCard`, `TakeSite`, `ReleaseSite`), `ProxyHost`, `ProxyChange`, `ProxyError` and its codes, `VhostOwner`, `ProxyMarker`; closed list `proxyModules` (`advproxy` only) |
| `internal/siteproxy` | implementation of `ProxyHost` by the core: `Take`, `Update`, `Release` |
| `internal/modules/advproxy/config.go` | document: `Parse`, `Validate`, `Encode`, `FromSimpleURL`, `SimpleURL` |
| `internal/modules/advproxy/render.go` | `Render`: from the document to the text of the vhost |
| `internal/modules/advproxy/store.go` | `TakeSite`, `ReleaseSite`, `Save`, `Load` |
| `internal/modules/advproxy/panel.go` | the three tabs |
| `internal/modules/advproxy/accesslog.go` | reader of the access log |
| `internal/panel/proxymodule.go` | card and creation page, checkboxes of the Modules page |

**Who holds the vhost.** A site is held by the module when it is checked for it in `w3panel_module_site`. `module.VhostOwner` reads the database only: with the module disabled or absent from the binary, the vhost stays read-only until the site is given back. `siteops.UpdateVhostTemplate` and `siteops.UpdateReverseProxyURL` refuse a held site, under the lock of the site.

**A change** (`siteproxy.Service`), under the lock of the site:

1. the site is read again; it must be a reverse proxy, free for `Take`, held by this module for `Update` and `Release`;
2. for `Take` of an existing site, the vhost in service is compared with the one given by the packaged template (`resources.ReverseProxyVhost`), directive by directive;
3. the template is assembled: redirect block, line of the module, rendering of the module;
4. `siteops.ApplyVhost` writes it through `w3panel-root`, runs `nginx -t`, reloads nginx, and puts the old file back on failure;
5. one transaction saves the template, the address, the checkbox of the site and the writes of the module (`ProxyChange.Save`). If it fails, the previous vhost is put back in service.

The module touches nginx only through this path. It imports only the contract and `internal/store`.

**Refusal codes** (`module.ProxyError`): `not_reverse_proxy`, `already_held`, `not_held`, `custom_vhost`, `invalid_vhost` (refusal by nginx, with its message), `invalid_configuration`, `read_only`.

**Audit log.** `MODULE_SITE_ACCESS` (sites handed over and taken back), `MODULE_SITE_ACCESS_FAILED` (site and reason), `SITE_REVERSE_PROXY_CREATE` with `module` for a creation by the card.

The module is in the `w3panel` binary only: no API route, no root operation, no `wpanelctl` command of its own. Exclusion tag: `w3panel_noadvproxy`.

**Tests.** `internal/modules/advproxy/module_test.go` mounts the module in the real panel, with the real operations of the core; only the system commands are simulated, and the vhosts are really written to a temporary directory.

| Guarantee | Test |
|---|---|
| a converted site serves the same thing; an unchecked site is never touched | `TestTakeFromModulesPage`, `TestConvertedVhostIsEquivalent` |
| refusal by nginx, failed reload, failed database: everything goes back to the previous state | `TestRefusalRestoresEverything` |
| a Client changes nothing | `TestClientOnlyReads` |
| held vhost read-only for everyone | `TestHeldVhostIsReadOnlyForAdmins`, `TestHeldVhostIsNotEditedByHand` |
| vhost changed by hand not converted | `TestCustomVhostIsNotConverted` |
| site given back identical to the simple reverse proxy of before | `TestReleaseGivesTheSiteBack` |
| module not disabled while it holds a site | `TestModuleStaysEnabledWhileItHoldsSites`, `TestProxyModuleKeepsRunningWhileItHoldsSites` |
| creation by the card, and site left simple if the module fails | `TestCreateByTheCard` |
| `wpanelctl` | `TestCommandLine` |

## 10. Limits

- **No form.** The tabs show the configuration; they do not change it. Rules by domain and by path, several backends per group and the cache cannot be set. `Module.Save` exists and is called by no page.
- **No API and no command of its own.** The document is neither read nor written through the API or `wpanelctl`.
- **Labels in English.** The texts of the module are not translated.
- **Vhost changed by hand.** It is not converted. Put the `ReverseProxy` template back in the Vhost tab of the site, or create the site with the card.
- **Backend given by a name.** A DNS server is needed in `/etc/resolv.conf`. If these servers disappear after the conversion, the next vhost is written without `resolver` and the backend answers 502: give an IP address.
- **Going back to a version without the module.** Give the sites back to the core first: an older version knows neither the tokens nor the `w3panel_proxy` log format of the held vhosts. Not tried.
- **Tests.** Rendering and conversion are proven by the tests, with simulated commands. The module has not been tried on a server, nor under Debian 13.

These limits are also in [limits-and-findings.md](../development/limits-and-findings.md) (L407 to L410).
