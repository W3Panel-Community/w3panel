# Reverse proxy: routing, load balancing, cache

**English** · [Français](../../fr/modules/doc_reverse-proxy.md)

Every reverse proxy site has three tabs: **Routing**, **Load Balancing** and **Cache**. As long as nothing is set there, the site keeps its simple vhost, which can be edited by hand. From the first saved setting, W3Panel writes its vhost from a checked JSON document.

These tabs set the **routing** (rules by domain and by path, path rewriting, headers, name given to the backend, HTTP, WebSocket, SSE and gRPC presets), the **load balancing** (several backends per group, method, weights, backup, connection limit, observed state of each backend) and the **cache** (responses of the backends kept by nginx, by path rule; off by default). Their limits are in [section 13](#13-limits).

Everything is in the core of W3Panel: there is no module to enable. The same document can also be read and replaced through the API, `wpanelctl` and MCP (see 10.1).

## Contents

1. [The three states of a reverse proxy](#1-the-three-states-of-a-reverse-proxy)
2. [Creating a reverse proxy](#2-creating-a-reverse-proxy)
3. [Moving to the generated vhost](#3-moving-to-the-generated-vhost)
4. [What changes on the site](#4-what-changes-on-the-site)
5. [Rules (Routing tab)](#5-rules-routing-tab)
6. [Groups (Load Balancing tab)](#6-groups-load-balancing-tab)
7. [Cache (Cache tab)](#7-cache-cache-tab)
8. [Going back to the simple vhost](#8-going-back-to-the-simple-vhost)
9. [Permissions](#9-permissions)
10. [The document](#10-the-document)
11. [The vhost and the access log](#11-the-vhost-and-the-access-log)
12. [Internals](#12-internals)
13. [Limits](#13-limits)

## 1. The three states of a reverse proxy

| State | What the three tabs show |
|---|---|
| **simple**: nothing is set, the vhost is that of the packaged template | the settings taken from the address of the site (one group, one backend, the rule `/`), the forms, and a notice: the first saved setting makes W3Panel write the vhost |
| **configured**: a document is stored | the settings of the document |
| **manual**: the vhost was changed by hand, comes from an older version or from a customised `ReverseProxy` template, or the address cannot be taken over | the reason and, if the address can be taken over, the "Use the generated vhost" button |

The state is stored nowhere: it is read each time a page is shown (see section 12). A comment or an indentation added by hand does not count: the comparison is made on the directives. No site changes state during an update of W3Panel.

## 2. Creating a reverse proxy

The **Create a site** page has a single card for this type, **Proxy Management**. A line under this name gives its three uses: reverse proxy, load balancing, cache. A single form covers all three. It asks for the domain name, the account of the site and the address of the application; the rest is optional. The SSH keys and the passwords are folded under "Advanced", because a reverse proxy has no files to upload.

| Need | At creation | Later |
|---|---|---|
| a simple reverse proxy | **Application address** | nothing more |
| a load balancer | **Other addresses of the application**, one per line | Load Balancing tab, **Add a backend**, for each other address. One group is enough |
| a cache | **Enable the cache**: a path, a duration, the paths to exclude | Cache tab: the same fields |

A single address and no cache: the created site is in the **simple** state, to this address, and its vhost can be edited by hand. With several addresses or the cache, it is created **configured**: one group `Default`, round robin, with one backend per address; the default rule, in WebSocket preset; the first cache rule. The same settings made in the tabs would give the same result, and going back to the simple vhost stays possible (section 8).

Rules of the other addresses:

- same protocol and same path as the first one: a group has a single protocol, and the path is that of the rule;
- IP addresses only, the first one included, as soon as there are several (see 6);
- 20 addresses in all; a repeated address counts once;
- the addresses refused to a simple reverse proxy are refused here too (link-local addresses, ports of the services of the server).

Everything is checked before the creation: a refusal is shown under the field at fault and creates nothing. The addresses and the cache are checked separately: all the refusals come with the first submission, and one message names all the addresses or all the excluded paths it refuses. If the configuration is refused after the creation (by nginx, for example), the site stays in service, in the simple state, to the first address; a message says so, with the reason, on the tab where to finish the setting.

The API and `wpanelctl` create a site with a single address; the full configuration is then given by the document (see 10.1).

**Application address** starts with `http://` or `https://`. An address written without a protocol (`10.0.0.5:3000`) is refused, here as in Settings, through the API and with `wpanelctl`: "Give the full address, starting with http:// or https://, for example http://10.0.0.5:3000."

The SSH / FTP tab of the site stays hidden as long as its account has no key and no password; the Settings tab then gives a link to this page.

## 3. Moving to the generated vhost

**Simple site.** Saving a setting in one of the three tabs is enough. The document is taken from the address of the site, the setting is applied to it, then the generated vhost replaces that of the site. This vhost serves the same thing as before, apart from the setting: same directives, in the same order. Only the format of the access log and the writing of the default port change.

**Manual vhost.** The tabs never overwrite it by themselves: a form sent to a manual site changes nothing. The **Use the generated vhost** button replaces it with the generated vhost, after a confirmation: the changes made by hand are lost. The old vhost stays readable in the audit log (`SITE_REVERSE_PROXY_GENERATE`, field `oldVhost`).

In both cases, the vhost passes the check of root and `nginx -t`, then nginx is reloaded. A refusal by nginx, a failed reload or a database error put the previous vhost back, and the page says so.

Refusals:

| Case | Message |
|---|---|
| the address carries arguments (`?`), credentials or a path outside `[A-Za-z0-9._~/-]`: no button, the address is changed first in Settings | "The address of this reverse proxy carries arguments, credentials or unusual characters…" |
| the backend is given by a name and the server has no DNS server in `/etc/resolv.conf` | "No DNS server is known on this server…" |

## 4. What changes on the site

| Item | Simple or manual | Configured |
|---|---|---|
| **Vhost** tab | editor (administrator and site manager) | read-only, for everyone; saving is refused by the panel, the API and the MCP entry point; a button goes back to the simple vhost (section 8) |
| **Settings**, "Application address" | editable field | editable field while the site has a single backend: only the address of the backend, its protocol and the path change, the rest of the configuration is kept. Several backends: a link to Load Balancing |
| access log | `w3panel` format | `w3panel_proxy` format |

Everything else is unchanged: associated domains, certificates, protection (basic auth, blocked addresses and bots, web application firewall, login limit), suspension, logs. These protections are written at the level of the `server` block: they apply to every rule.

## 5. Rules (Routing tab)

A rule says: for this domain and this path, send the requests to this group. The tab shows the table of the rules (domain, path, group, preset) and, for an administrator or a site manager, the buttons **Add a rule** and **Edit**: each opens the form of the rule in a dialog.

A proxy has 1 to 20 rules. Two rules never have the same domain and the same path.

### 5.1 The four fields

| Field | Value |
|---|---|
| **Domain** | "All domains", or one of the domains served by the site: the primary domain and the associated domains that serve the site. An associated domain that redirects is not offered. Domains are added in the Domains card of the Settings tab |
| **Path** | path prefix: `/` followed by letters, digits, `.`, `-`, `_`, `~` and `/`, at most 200 characters; neither `//` nor `..`. A typed trailing slash is removed |
| **Group** | one of the groups of the Load Balancing tab |
| **Preset** | HTTP, WebSocket, SSE or gRPC (see 5.4) |

The path applies **by segments**: `/api` applies to `/api`, `/api/` and `/api/users`, not to `/apitest`. Case matters.

### 5.2 The rule that serves a request

1. Among the rules **of the requested domain** whose path applies to the request, the one with the longest path.
2. Otherwise, among the rules **for all domains**, the one with the longest path.

A rule of a domain therefore passes before a common rule, even one with a longer path. The **default rule** (all domains, path `/`) answers when no other rule applies: it cannot be removed, and its domain and its path do not change.

Example, with the rules `/` → Application, `/api` → API and `api.example.com` + `/` → Service:

| Request | Rule |
|---|---|
| `www.example.com/page` | `/` |
| `www.example.com/api/users` | `/api` |
| `api.example.com/page` | `api.example.com` + `/` |
| `api.example.com/api/users` | `api.example.com` + `/`: the rule of the domain passes before `/api` |

`Config.Match` is this rule, and the rendered vhost follows it (`TestRenderFollowsMatch`).

### 5.3 Under "Advanced"

**Path sent to the backend.** For the rule `/api` and the request `/api/users?x=1`:

| Choice | The backend receives |
|---|---|
| Keep the path | `/api/users?x=1` |
| Remove the path of the rule | `/users?x=1` |
| Replace the path of the rule, by `/v2` | `/v2/users?x=1` |

The replacement path of a rule other than `/` does not end with a slash. The rule of the path `/` has no prefix to remove; its replacement takes the place of the leading slash (`/app/`: `/page` becomes `/app/page`), like a simple reverse proxy whose address carries a path; the form adds the missing trailing slash.

**Name given to the backend.** Empty: the backend receives the name asked by the visitor. Filled (a host name): this name is sent in the `Host` header and, to an HTTPS group, as the TLS name. `X-Forwarded-Host` keeps the name asked by the visitor.

**Headers.** At most ten lines; an empty line is ignored.

| Action | Effect |
|---|---|
| Send to the backend | the header goes to the backend with this value, in place of that of the visitor |
| Remove from the response | the header of the backend is not given to the visitor |
| Add to the response | the header and its value are added to the response, whatever its status |

- Name: 1 to 64 letters, digits and dashes.
- Value: 1 to 256 printable ASCII characters, without `"`, `\`, `$`, `;`, `{` or `}`.
- Refused, because W3Panel writes them itself or because they set the framing of the messages: `Host`, `Connection`, `Upgrade`, `X-Real-IP`, `Content-Length`, `Transfer-Encoding` and the whole `X-Forwarded-*` family.
- Two lines do not do the same thing to the same header.
- A rule that adds a header to the response keeps the three security headers of the site (`X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options`), except the one it sets itself.

### 5.4 Presets

| Preset | Send and response timeouts | Particularity |
|---|---|---|
| HTTP | 60 s | pages and API calls |
| WebSocket | 3600 s | pages and long connections; its pages can be kept in the cache (see 7.2) |
| SSE | 3600 s | buffering off: each event is sent as soon as it arrives |
| gRPC | 3600 s | `grpc_pass`, over HTTP/2; the path is never rewritten |

The connection timeout to the backend is 60 s in the four cases. A converted site gets the WebSocket preset: it keeps the 3600 s timeouts of the simple reverse proxy.

### 5.5 Saving

Each submission of the form goes through the same path as the conversion: the whole document is checked, the vhost rendered, passed to the check of root and to `nginx -t`, then nginx is reloaded. A refusal changes nothing: the page comes back with the form as it was sent and the reason (response 422).

**Domain removed from the site.** A rule whose domain is no longer served by the site stays written, without effect; the table flags it ("No longer a domain of this site"). While it is there, every save is refused: change its domain or remove it.

## 6. Groups (Load Balancing tab)

A group gathers the backends that provide the same service; the rules send to a group. A proxy has 1 to 10 groups, a group 1 to 20 backends.

The tab shows one card per group: protocol, method, number of rules, then the table of its backends (address, weight, role, observed state). An administrator or a site manager also finds there the buttons **Add a backend**, one per group, and **Add a group**: each opens its form in a dialog, like the edit buttons. The title of a card is "Group" followed by the name of the group. The group of a converted site is named `Default` in the document; its card has the title "Default group", translated.

### 6.1 The group

| Field | Value |
|---|---|
| **Name** | label shown in the rules: 1 to 40 letters, digits, spaces, `.`, `-` and `_` |
| **Protocol** | HTTP or HTTPS, spoken to the backends. A gRPC rule speaks gRPC over it, encrypted with HTTPS |
| **Method** | balancing between the active backends (next table) |
| **Address of the first backend**, **Port** | on addition only: a group is born with one backend. The next ones are added with the form of a backend |

| Method | Balancing |
|---|---|
| **Round robin** (default) | each backend in turn, according to its weight |
| **Least connections** | the backend with the fewest requests in progress, weights included: for requests of unequal length |
| **IP hash** | a visitor always reaches the same backend while it answers: for an application that keeps its sessions in memory. nginx keeps the first three octets of an IPv4 address (the visitors of one /24 go to the same backend) and the whole IPv6 address. No backup backend with this method |

Changing a group changes its name, its protocol and its method; its backends do not move. A group named by a rule cannot be removed: change or remove the rule first.

### 6.2 The backends

| Field | Value |
|---|---|
| **Backend address** | IPv4 or IPv6 address. A host name is allowed only in a group of a single backend without connection limit: it is then resolved at each request, and nginx loads even when the name cannot be found |
| **Port** | 1 to 65535 |
| **Weight** | 1 to 100, 1 by default. A backend of weight 3 receives three times the requests of a backend of weight 1 |
| **Role** | **Active**: receives requests. **Backup**: receives requests only when no active backend answers. **Disabled**: receives nothing, for a maintenance, and keeps its line |
| **Connection limit** (under "Advanced") | simultaneous connections allowed to this backend, from 1 to 100000; empty: no limit |

The address passes the same check as that of a simple reverse proxy (`siteops.ValidateReverseProxyURL`: link-local addresses and the ports of the panel are refused).

Refused, with nothing changed:

| Case | Message |
|---|---|
| a host name, or `localhost`, in a group of several backends or with a connection limit | "A host name is allowed only in a group of a single backend without connection limit: give an IP address." |
| an IP address added next to a backend given by a host name | "The backend already in this group is given by a host name… Change that backend first." On the card of such a group, a button opens this backend instead of the addition |
| two backends with the same address and the same port in a group | "Two backends of the group have the same address." |
| a group without an active backend | "A group has at least one active backend." |
| a backup in a group with IP hash (nginx refuses this configuration) | "IP hash has no backup backend: choose another method, or another role for this backend." |
| removing the last backend of a group | "A group keeps at least one backend: remove the group instead." |
| a twenty-first backend | "A group has at most 20 backends." |

A host name is refused among several backends because nginx resolves at load time the names written in a group: a name that cannot be found would block every site of the server.

### 6.3 Failures: what nginx does

These settings are fixed, and always written for a group of several backends:

- **Backend set aside.** After 3 failed requests within 30 seconds, nginx sets the backend aside for 30 seconds, then tries it again. This is the passive detection of nginx, done on the requests of the visitors: nginx sends no check request.
- **Replayed request.** On a connection error, a timeout or a 502, 503 or 504 response, the request goes once to another backend. A request that changes data (`POST`, `LOCK`, `PATCH`) is not replayed once it has been sent to a backend; it is replayed when the connection was refused.
- **Backup.** A backup backend receives the requests when no active backend is available.
- **Connection limit.** A backend at its limit is skipped. When every backend of the group is at its limit, the visitor receives an error 502: nginx does not queue the request.

The count of failures and of connections is common to all the nginx processes (shared memory zone of the group).

A single backend, without connection limit, is never set aside: it keeps the form of a simple reverse proxy (see 11.3).

### 6.4 Observed state

nginx sets failing backends aside, but does not say which ones. W3Panel therefore takes the state of each backend from the access log of the site: when the tab opens, it reads its last 2000 lines, under the account of the site. This is an **observation of the real requests**: W3Panel sends no request to the backends, and it is not W3Panel that sets them aside. The page says so in full.

| State | Meaning |
|---|---|
| **Online** | the last attempt on the backend, within the last quarter of an hour, received a response |
| **Failing** | its last attempt, within the last quarter of an hour, failed: connection refused or cut, timeout, 502, 503 or 504 response |
| **No traffic** | no attempt within the last quarter of an hour: neither online nor failing |
| **Disabled** | Disabled role |
| **Not observed** | backend given by a name: the log holds the address reached, not the name |

Under the state: the age of the last response, the average response time of the successful attempts (the time the backend took to start answering: the duration of a WebSocket, of an SSE stream or of a long download is not counted), and the number of failures out of the number of attempts read. An attempt without a status (visitor gone before the response) counts neither as a response nor as a failure.

The card of a group flags the recent requests for which nginx found **no available backend** (all set aside, or all at their connection limit): these visitors received an error 502.

If the log cannot be read, the page is shown without state and says so.

## 7. Cache (Cache tab)

nginx keeps responses of the backends and serves them again without reaching a backend. The cache is **off by default**. Once enabled, it keeps only what a **cache rule** names: without a rule, nothing is kept.

### 7.1 Enabling, disabling

The first save also creates the first rule: the path to keep, its duration and, if needed, the paths to exclude are asked for when the cache is enabled. The path is not filled in beforehand: keeping the whole site (`/`) without excluding anything can serve the page of one visitor to another, when the application does not mark it as private and its session cookie is not known (see 7.7). The state of the cache, its purge and the excluded prefixes are shown only once a rule exists.

**Enable the cache** declares the cache zone of the site (a directory of `/var/cache/nginx/w3panel/`, see 12), then writes the rules in the vhost. **Disable the cache** removes the directives from the vhost, then the zone **and everything it keeps**. The rules, the excluded prefixes and the settings stay in the document: they wait for the next time the cache is enabled.

### 7.2 Cache rules

Once the cache is enabled, the **Add a cache rule** and **Edit** buttons open the form of the rule in a dialog, like those of routing.

| Field | Content |
|---|---|
| **Path** | path prefix: `/static` applies to `/static` and `/static/…`, not to `/statics`; `/` applies to the whole site. Ten rules at most |
| **Cache duration** | 1 minute, 5 minutes, 1 hour (proposed), 1 day or 7 days |
| **Impose this duration**, under "Advanced" | see below |

When two rules apply to an address, the one with the longest path wins.

**The duration applies when the backend says nothing.** It is used for 200, 301 and 308 responses. When the backend sends `Cache-Control` or `Expires`, its headers are followed: `max-age=600` keeps ten minutes; `no-store`, `no-cache` and `private` keep nothing.

**Imposed duration.** The `Cache-Control`, `Expires` and `X-Accel-Expires` headers of the backend are ignored: a 200, 301 or 308 response is kept for the duration of the rule, even when the backend marks it as private. Reserve it for a backend whose headers cannot be changed, on addresses that are the same for every visitor.

**WebSocket preset.** The default rule of a converted site is in WebSocket (see 3): its pages are kept like those of a rule in HTTP. The opening of a WebSocket, on the other hand, never goes through the cache (see 7.3), even at an address whose page is kept.

**Rule without effect.** The cache never handles what a routing rule in SSE or gRPC preset serves. The tab marks "No effect" a cache rule whose addresses are all served that way, and names the routing rules involved. Change their preset in the Routing tab.

### 7.3 What is never kept

Always, without any setting:

- a request other than `GET` and `HEAD`;
- a request that carries an `Authorization` header;
- a request that carries a session cookie (see 7.7);
- a WebSocket request (`Upgrade` header);
- a response that sets a cookie (`Set-Cookie`), even with an imposed duration;
- an error of the backend (codes 500 to 599), even when its headers mark it as cacheable;
- what a routing rule in SSE or gRPC preset serves.

A request that carries `Authorization`, a session cookie or `Upgrade` does not read the cache either: it always goes to the backend.

### 7.4 Excluded prefixes

Nothing is kept under an excluded prefix, even inside a rule: `/admin`, `/cart`, `/account`. Ten at most. `/` cannot be excluded: disable the cache. A prefix that would cover a cache rule is refused, like a rule placed under an excluded prefix: one of the two would have no effect.

### 7.5 Cache status

Each response handled by the cache carries the `X-Cache-Status` header:

| State | Meaning |
|---|---|
| `HIT` | served from the cache, without reaching a backend |
| `MISS` | not in the cache: asked to a backend, then kept if the response allows it |
| `BYPASS` | cache not used: session cookie, `Authorization` header or WebSocket request |
| `EXPIRED` | kept response too old: asked again to a backend |
| `STALE` | expired response served because the backend was failing |

An address without this header is outside the cache: no rule, excluded prefix, `POST`, routing rule in SSE or gRPC. A routing rule that adds an `X-Cache-Status` header itself keeps its own.

The tab shows the share of each state over the last 2000 lines of the access log of the site, read on opening under the account of the site, like the state of the backends (see 6.4). The requests outside the cache do not count in the shares. If the log cannot be read, the page is shown without shares and says so.

### 7.6 Emptying the cache

- **Empty the whole cache**: everything the zone of the site keeps.
- **Remove this address**: a path (`/static/app.css`) is removed for every domain served by the site; a full address (`https://www.example.com/static/app.css`) for its domain only, which must be a domain of the site. The address is the one that was requested, arguments included.

The purge goes through the root command of the page cache (`w3panel-root cache purge`). It rewrites neither the vhost nor the zone, and nginx is not reloaded. The card is shown only while the cache is enabled.

### 7.7 Under "Advanced"

| Setting | Content |
|---|---|
| **Session cookies** | one name per line, twenty at most. A request that carries a cookie whose name **starts** with one of them bypasses the cache, whatever the case. Prefilled list: `JSESSIONID`, `PHPSESSID`, `connect.sid`, `laravel_session`, `sessionid`, `wordpress_logged_in_`. The other cookies (audience measurement) do not prevent the cache. Empty list: no cookie bypasses the cache |
| **Serve an expired response when the backend fails** | enabled by default: when the backend does not answer, or answers 500, 502, 503 or 504, the visitor receives the last kept response, even expired, instead of the error |
| **Cache size (MiB)** | disk space of the zone of the site, from 16 to 102400 MiB. Empty: the default size of the server, that of the page cache (256 MiB at installation) |

## 8. Going back to the simple vhost

In the **Vhost** tab of a configured site, the **Go back to the simple vhost** button erases the configuration, after a confirmation. It belongs to administrators and site managers. The site is simple again:

- its vhost is that of the `ReverseProxy` template of the templates table, as for a site created today, and can be edited by hand again;
- its address is that of the first active backend of the group of the default rule, followed by its replacement path; the page shows it before the click. The other rules and the other backends are no longer served;
- its `www` redirect block is kept;
- its cache zone is removed, with everything it keeps: a simple vhost has no cache;
- its document is erased. To keep it, read it first (`wpanelctl site:reverse-proxy:show`).

## 9. Permissions

| Role | Read the tabs | Set, move to the generated vhost, go back to the simple one | Change the address in Settings |
|---|---|---|---|
| Administrator | yes | yes | yes |
| Site manager | yes | yes | yes |
| Client (User role) of the site | yes, with a read-only notice | no | yes, to a public IP address only, while the site has a single backend |

Each submission checks the role before reading the form (`Panel.proxyAllowed`): a Client receives no form of the three tabs, and a submission made by hand is refused without changing anything.

Through the API, the same rule holds: reading needs the `reverse-proxy:read` scope and access to the site; writing the document or emptying the cache needs the `reverse-proxy:write` scope and an administrator or a site manager. Through MCP, reading and writing are reserved to administrators and site managers. The `wpanelctl` commands are reserved to root (see 10.1).

## 10. The document

One JSON document per site, table `w3panel_site_proxy` of the core (columns `document`, `previous`, `updated_by`). Example:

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

| Field | Accepted values |
|---|---|
| `version` | `1` |
| `groups` | 1 to 10 groups |
| `groups[].id` | `g1` to `g999`; never typed |
| `groups[].name` | label of at most 40 characters; it does not enter the vhost |
| `groups[].scheme` | `http`, `https` |
| `groups[].method` | `round_robin`, `least_conn`, `ip_hash` |
| `groups[].backends` | 1 to 20 backends, at least one of them `active`; no two with the same address and the same port; no `backup` with `ip_hash` |
| `backends[].host` | IPv4 or IPv6 address, or lowercase host name. An IP address only as soon as the group has several backends or the backend has a connection limit |
| `backends[].port` | 1 to 65535 |
| `backends[].weight` | 1 to 100 |
| `backends[].role` | `active`, `backup`, `disabled` |
| `backends[].max_conns` | absent (no limit), or 1 to 100000 |
| `rules` | 1 to 20 rules, among them the default rule (empty `domain`, `path` `/`); no two rules with the same domain and the same path |
| `rules[].domain` | empty, or lowercase domain name, with at least one dot; on saving, one of the domains served by the site |
| `rules[].path` | `/` followed by `[A-Za-z0-9._~/-]`, at most 200 characters, without `//` or `..`, without trailing slash (except `/`) |
| `rules[].group` | identifier of a group of the document |
| `rules[].preset` | `http`, `websocket`, `sse`, `grpc` |
| `rules[].rewrite` | `keep`; `strip` (not on `/`); `replace` with `to`, a path of the same form, without trailing slash outside the rule `/`. A `grpc` rule keeps `keep` |
| `rules[].host` | absent, or lowercase host name |
| `rules[].headers` | at most 10 lines: `action` (`send`, `remove`, `add`), `name`, `value` (absent for `remove`) |
| `cache` | absent: cache off, default settings |
| `cache.enabled` | `true`, `false` |
| `cache.rules` | at most 10 rules; no two with the same path; none under an excluded prefix |
| `cache.rules[].path` | same form as `rules[].path` |
| `cache.rules[].duration` | `60`, `300`, `3600`, `86400` or `604800` seconds |
| `cache.rules[].force` | absent, or `true` (imposed duration) |
| `cache.exclude` | at most 10 paths, of the same form; never `/`; no duplicate |
| `cache.cookies` | at most 20 names: a letter, a digit or `_`, then `[A-Za-z0-9._-]`, at most 64 characters; no duplicate, case ignored |
| `cache.stale` | `true`, `false` |
| `cache.size_mib` | absent (default size of the server), or 16 to 102400 |

An unknown field, text after the document or a document over 64 KiB are refused. Each refusal names the value at fault (`rules[1].headers[0].value`).

Nothing that enters the vhost comes as typed: addresses, ports, paths, header names and values are checked by a strict expression, the rest is taken from closed lists. A header value can neither close the string in which it is written, nor name an nginx variable.

`Config.Sort` orders the rules on saving (common rules first, then by domain, then by path): the same set of rules gives the same document. The `host`, `headers` and `max_conns` fields are absent when empty, and `cache` as long as the cache was never set: a document from before these fields keeps its meaning and its vhost, byte for byte. The lists of the cache are ordered too (rules and prefixes by path, cookies by name).

### 10.1 Reading and writing the document: API, `wpanelctl` and MCP

A site that was never set returns the document given by its address, like its tabs; nothing is written. The first saved document moves it to the generated vhost. A manual vhost has no document: it is neither read nor replaced, its replacement is asked for in the panel (section 3).

The document is read and replaced as a whole. It goes through the path of the forms: same checks, same rendering, vhost checked by root and by `nginx -t`, return to the previous state at the slightest refusal. Nothing else writes the vhost.

| Route (under `/api/v1`) | Scope | Minimum role | Effect |
|---|---|---|---|
| `GET /sites/{site}/reverse-proxy` | `reverse-proxy:read` | Client of the site | returns the document: the stored one, or the one given by the address of a site that was never set |
| `PUT /sites/{site}/reverse-proxy` | `reverse-proxy:write` | site manager | replaces the document; returns the stored document, rules sorted |
| `POST /sites/{site}/reverse-proxy/cache/purge` | `reverse-proxy:write` | site manager | no body, or `{"address":""}`: the whole cache of the site; `{"address":"/path"}`: this path for every served domain; `{"address":"https://name/path"}`: this address only |

| Code | Status | Case |
|---|---|---|
| `REVERSE_PROXY_INVALID` | 422 | document refused (the message names the value at fault), or address to remove from the cache refused |
| `INVALID_VHOST` | 422 | nginx refused the configuration: its message is returned, nothing changed |
| `REVERSE_PROXY_CACHE_DISABLED` | 409 | purge asked while the cache is disabled |
| `REVERSE_PROXY_MANUAL_VHOST` | 409 | the vhost is manual: it has no document |
| `NOT_A_REVERSE_PROXY` | 422 | the site is of another type |
| `INVALID_JSON` | 400 | unreadable body, or unknown field |

The document returned by `GET` can be sent back as is by `PUT`: the stored document and the vhost of a configured site stay the same, byte for byte (the vhost goes through `nginx -t` again and nginx is reloaded); a simple site moves to the generated vhost and serves the same thing. Enabling the cache through `PUT` declares its zone, disabling it empties it, as in the tab. The answer comes once nginx is reloaded: there is no job to follow.

```bash
curl -sS "$API/sites/app.example.com/reverse-proxy" -H "$AUTH" | jq .data > proxy.json
# edit proxy.json, then:
curl -sS -X PUT "$API/sites/app.example.com/reverse-proxy" -H "$AUTH" -H 'Content-Type: application/json' --data @proxy.json
curl -sS -X POST "$API/sites/app.example.com/reverse-proxy/cache/purge" -H "$AUTH" -H 'Content-Type: application/json' -d '{"address":"/catalog"}'
```

Commands, reserved to root:

| Command | Effect |
|---|---|
| `wpanelctl site:reverse-proxy:show --domainName=app.example.com` | writes the document, indented |
| `wpanelctl site:reverse-proxy:apply --domainName=app.example.com < proxy.json` | reads a document on standard input and applies it |
| `wpanelctl site:reverse-proxy:reset --domainName=app.example.com [--force]` | goes back to the simple vhost and erases the configuration, like the button of the Vhost tab (section 8); asks for confirmation, or `--force` |
| `wpanelctl site:reverse-proxy:cache:purge --domainName=app.example.com [--address=/path]` | empties the cache of the site, or removes one address from it |

A refusal is written and the command returns code 1: nothing changed. The document written by `show` is read back by `apply`.

**Through MCP** ([MCP module](optional-modules.md)), two tools: `read_reverse_proxy` returns the document, `update_reverse_proxy` replaces it (full access). Every backend of the new document (protocol, address and port) must already be in the configuration of the site: a new address can only be given in the panel, as for `update_vhost`. Groups, rules, weights, roles, method and cache can be changed freely.

**In the remote backup**, the document is kept with the settings of the site (`site-settings.json`, key `reverseProxySettings.configuration`), only for a configured site. A restore shows these settings and does not apply them; to put the configuration back, save the value of this key to a file and give it to `site:reverse-proxy:apply`.

A replaced document is written to the audit log (`SITE_REVERSE_PROXY_DOCUMENT`), and so are a purge (`SITE_REVERSE_PROXY_CACHE_PURGE`) and a return to the simple vhost (`SITE_REVERSE_PROXY_RESET`), in the name of the API key, of the caller of `wpanelctl` or of the owner of the MCP token. The `updated_by` column of the document holds `api:<key>@<user>`, `wpanelctl:<caller>` or `mcp:<user>`.

The API has no route to go back to the simple vhost: panel or `site:reverse-proxy:reset`.

## 11. The vhost and the access log

`proxyconf.Render` renders the `upstream` blocks of the groups of several backends (see 11.3) and the `server` blocks of the site, with the tokens of the core (`{{server_name}}`, `{{root}}`, certificate, `{{nginx_error_log}}`, `{{settings}}`) and three tokens reserved to reverse proxies:

| Token | Rendering |
|---|---|
| `{{proxy_access_log}}` | `access_log /var/log/w3panel/nginx/<account>/access.log w3panel_proxy;` |
| `{{proxy_resolver}}` | `resolver <DNS servers> valid=30s;`; empty without a DNS server |
| `{{proxy_cache_zone}}` | name of the cache zone of the site (`w3site_<account>`): the rendering never names a zone itself |

In the stored template of the site, this rendering is preceded by the `www` redirect block of the site, if it has one, and by a comment line (`proxyconf.Marker`):

```nginx
# Generated by W3Panel from the reverse proxy settings. Changes made by hand are not kept.
```

### 11.1 Two shapes

**No rule of a domain**: one location per rule. The default rule is `location /`, as in a simple reverse proxy; another rule is a location by anchored expression, written from the longest path to the shortest, the order in which nginx tries them:

```nginx
  # Rule /api: group g2.
  location ~ ^/api(/|$) {
    rewrite ^/api/?(.*)$ /$1 break;
    proxy_pass http://10.0.0.6:9000;
    …
  }
```

**At least one rule of a domain**: the requested name counts. The site keeps a single `server` block: the protections of the core, written at this level, stay common to all the domains. For each path where the rule depends on the domain, a `map` table at file level gives the rule of each domain; the location of the path sends to it, and each rule is written once, in a named location:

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

`return 418` followed by `error_page 418 = @…` is the way nginx jumps to a named location: method, body and URI of the request are kept, and the status 418 never goes out. The name of the variable carries the identifier of the site (`$rproxy_<site>_<n>`): it is unique on the server. `rN` is the rank of the rule in the document.

### 11.2 Target and rewriting

| Rule | Backend | Form |
|---|---|---|
| `/`, without replacement | IP address, or `localhost` | `proxy_pass http://10.0.0.5:8080;` |
| `/`, replacement `/app/` | IP address | `proxy_pass http://10.0.0.5:8080/app/;`; in a named location: `rewrite ^/(.*)$ /app/$1 break;` then `proxy_pass` without a path |
| `/`, replacement `/base/` | host name | `{{proxy_resolver}}` then `proxy_pass https://backend.example.com:8443/base$request_uri;` |
| other path, "remove" | IP address | `rewrite ^/api/?(.*)$ /$1 break;` then `proxy_pass http://10.0.0.6:9000;` |
| other path, "replace" by `/v2` | IP address | `rewrite ^/api(/.*)?$ /v2$1 break;` then `proxy_pass` without a path |
| other path | host name | `{{proxy_resolver}}`, `set $rproxy_backend "backend.example.com:8443";`, then `proxy_pass https://$rproxy_backend;` |

A host name is always resolved at the request, never when nginx loads, where a name that cannot be found would block every site of the server. The path of a rule is escaped (`regexp.QuoteMeta`) before it enters an expression.

A rule that keeps the path sends it as it was received. A rule that rewrites it sends the path decoded then encoded again by nginx: `%20` stays `%20`, `%2F` becomes `/`.

### 11.3 Groups of several backends

A group is written in an `upstream` block as soon as it has several backends, or a single one with a connection limit (`Group.Balanced`). The blocks are at the top of the rendering, one per group named by a rule, in the order of the document:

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

- The name of the block holds the identifier of the site and that of the group (`rproxy_<site>_<group>`, `UpstreamName`): it is unique on the server.
- `zone`: shared memory of the group. Without it, each nginx process would count the failures and the connections alone. 128 KiB hold twenty backends.
- `least_conn;` or `ip_hash;` according to the method; nothing for Round robin.
- `max_fails=3 fail_timeout=30s`: fixed values (see 6.3). `weight` is written only when it differs from 1.
- A disabled backend is written `down`: it receives nothing, and keeps its place in the balancing by address.

The rules of the group target the block (`proxy_pass http://rproxy_7_g1;`, `grpc_pass grpc://rproxy_7_g1;`), with the rewrites of 10.2, and carry the replayed request:

```nginx
    proxy_next_upstream error timeout http_502 http_503 http_504;
    proxy_next_upstream_tries 2;
```

A gRPC rule carries `grpc_next_upstream` and `grpc_next_upstream_tries`. A group that no rule names writes nothing. A single backend without connection limit keeps the direct form of 10.2, without these two lines: the vhost of a converted site does not change.

**TLS name.** Towards an `upstream` block, `proxy_ssl_server_name on;` would make nginx send the name of the block as the TLS name (observed on nginx 1.28.3). For a balanced HTTPS group, this directive is therefore written only with a name given in the rule, followed by `proxy_ssl_name <name>;`. Without a given name, no TLS name is sent, as towards a single backend given by its IP address.

### 11.4 Presets, name and headers

- **HTTP, WebSocket, SSE**: directives of the simple reverse proxy, with the `proxy_send_timeout` and `proxy_read_timeout` of the preset; SSE adds `proxy_buffering off;`.
- **gRPC**: `grpc_pass grpc://…` (`grpcs://` for an HTTPS group), `grpc_ssl_server_name on;` (single backend; see 11.3 for a balanced group), `grpc_set_header` for `Host`, `X-Real-IP` and `X-Forwarded-*`, `grpc_*_timeout` timeouts. No `proxy_*` directive.
- **Given name**: `proxy_set_header Host <name>;` and, for an HTTPS group, `proxy_ssl_name <name>;` (`grpc_ssl_name` with gRPC).
- **Headers**: `proxy_set_header Name "value";`, `proxy_hide_header Name;`, `add_header Name "value" always;` (`grpc_set_header`, `grpc_hide_header` with gRPC). An `add_header` in a location cancels those of the `server` block: the security headers of the site are repeated there.

The same document renders the same text, byte for byte: `internal/proxyconf/testdata` holds twenty-nine vectors (document and expected vhost) for the combinations of domain, path, rewriting, preset, headers, method, weight, role, connection limit and cache; they are read back by `TestRenderVectors` and passed to the check of root by `TestContractReverseProxyVectors`. `TestVectorsPassNginxCheck` passes them to the nginx of the machine (`nginx -t`), rendered by the core for a bare site and for a protected site; the CI runs it with the nginx of Debian 13 and with that of Ubuntu 26.04.

### 11.5 Login limit and rewriting

The login limit of the core counts the `POST` requests to the login URL of the site. Its key is read at the level of the `server` block (`set $wpanel_login_key …`, `vhost.LoginLimitDirective`), before the rewrites of the locations: a submission to a URL that a rule rewrites is counted like the others (`TestLoginLimitRendering`).

### 11.6 Access log

The `w3panel_proxy` format (`/etc/nginx/conf.d/w3panel.conf`) is the `w3panel` format followed by four fields:

```
up="10.0.0.5:8080" ust="200" urt="0.012" cache="-"
```

`up`: backend tried; `ust`: its status; `urt`: its response time, up to the header (`$upstream_header_time`), not the duration of the whole response; `cache`: state of the cache. A request replayed to another backend carries several values, separated by commas (`up="10.0.0.5:8080, 10.0.0.6:8080" ust="502, 200"`). A connection refused by the backend is written `ust="502"`. When nginx found no available backend in a group, `up` holds the name of its block (`up="rproxy_7_g1" ust="502"`). A visitor gone before the response leaves `ust="-"`, with the status 499. The start of the line does not change: the Logs page and the Logs tab read it as before. `proxyconf.ParseAccessLog` reads these fields (`TestParseRealAccessLog`: lines written by nginx 1.28.3); `proxyconf.Observe` takes from them the state of the backends shown in the Load Balancing tab (see 6.4).

### 11.7 Cache

Cache off, or enabled without a rule that keeps anything: the text is that of the same document without cache, byte for byte. Otherwise:

**One location per distinct path**, routing rules, cache rules and excluded prefixes together. Each location serves the routing rule with the longest prefix, and receives the cache rule with the longest prefix (`Config.CacheRuleFor`); an excluded prefix wins over any rule. The comment of the location says it:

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

With rules of their own for a domain, a named location holds each pair of routing rule and cache rule (`@rproxy_r1c2`).

| Directive | Role |
|---|---|
| `proxy_cache` | the zone of the site, written by the core in place of `{{proxy_cache_zone}}` |
| `proxy_cache_key` | `$scheme$host$request_uri`: one response per domain and per exact address. It is the form of the key of the page cache, which the purge of root knows how to compute |
| `proxy_cache_valid 200 301 308` | the duration of the rule, when the backend says nothing |
| `proxy_ignore_headers X-Accel-Expires Expires Cache-Control` | imposed duration only. `Set-Cookie` is never ignored |
| `proxy_cache_bypass`, `proxy_no_cache` | `$wpanel_cache_skip_request` (method other than `GET` and `HEAD`, `Authorization` header), `$http_upgrade`, and the variable of the session cookies of the site |
| `proxy_no_cache … $wpanel_proxy_cache_bad_status` | a 5xx error of the backend is never written to the cache. The variable is read on writing only: on reading, no backend has answered yet |
| `proxy_cache_use_stale` | expired response served; absent when the setting is off |
| `proxy_cache_lock on` | a single call to the backend per missing response |
| `add_header X-Cache-Status` | the state of the cache, with the security headers of the site repeated (see 11.4) |

The session cookies are a table at file level, specific to the site; it is written only when the list is not empty:

```nginx
map $http_cookie $rproxy_7_session {
  default 0;
  "~*(^|[; ])(PHPSESSID|wordpress_logged_in_)" 1;
}
```

`$wpanel_cache_skip_request` and `$wpanel_proxy_cache_bad_status` are declared in `/etc/nginx/conf.d/w3panel.conf`, shipped by the package (`TestRenderedVariablesAreDeclared`).

**The zone** is declared outside the vhost, in `/etc/nginx/conf.d/w3panel-cache.conf`, written by `w3panel-root cache zones` with the zones of the page cache:

```nginx
proxy_cache_path /var/cache/nginx/w3panel/exwww01 levels=1:2 keys_zone=w3site_exwww01:2m max_size=256m inactive=7d use_temp_path=off;
```

The check of the vhosts by root accepts `proxy_cache` only when followed by `off` or by the zone of the site, written literally; it refuses the zone of another site, a variable, `proxy_cache_path` and `proxy_cache_purge` (`TestVhostCacheZone`, `TestContractReverseProxyCacheZone`).

## 12. Internals

| File | Role |
|---|---|
| `internal/proxyconf/proxy.go` | `Proxy` (site, served domains, state, configuration), the three states (`Mode`), `Error` and its codes, `Marker`, `PurgeTarget` |
| `internal/siteproxy` | service of the core, shared by the panel, the API, `wpanelctl` and MCP: `Read`, `Document`, `Save`, `SetAddress`, `Generate`, `Reset`, `Purge`, `AccessLog`, `CacheDefaultMiB`; shared audit events and data (`DocumentAudit`, `PurgeAudit`) |
| `internal/store/sql/0050_site_proxy.sql` | table `w3panel_site_proxy` |
| `internal/pagecache/proxyzone.go` | cache zone of a reverse proxy: table `w3panel_site_proxy_cache`, `ProxyZoneOf`, `SetProxyZone`, `ProxyCacheZone`; the zones are written with those of the page cache (`Zones`, `SyncZones`, `SyncZonesWith`, `SyncZonesWithout`) |
| `internal/rootop/cache.go`, `vhost.go` | `w3panel-root cache zones` (line `<key> - <size> - proxy`), `cache purge`; check of `proxy_cache` in a vhost |
| `internal/proxyconf/config.go` | document: `Parse`, `Validate`, `CheckDomains`, `Match`, `Sort`, `Encode`, `FromSimpleURL`, `SimpleURL`, `SingleBackend`, `WithAddress` |
| `internal/proxyconf/render.go` | `Render`: from the document to the text of the vhost; `UpstreamName` |
| `internal/api/routes/siteproxy.go` | API routes, error codes (`proxyCodes`) |
| `internal/cli/siteproxy.go` | `site:reverse-proxy:show`, `apply`, `reset`, `cache:purge` commands |
| `internal/panel/moduleproxy.go`, `internal/modules/mcp/proxytools.go` | configuration lent to MCP (`EndpointHost.ReverseProxy`), without any new backend address; tools |
| `internal/proxyconf/cache.go` | cache of the document: `Cache`, `CacheRule`, checks, `CacheRuleFor`, `CacheStatsOf` |
| `internal/panel/siteproxypages.go` | routes of the tabs, permissions, view, "Use the generated vhost", "Go back to the simple vhost" |
| `internal/panel/siteproxyforms.go`, `siteproxycache.go` | forms of the rules, of the groups and of the backends; of the cache |
| `internal/panel/siteproxynew.go` | fields of the creation (other addresses, cache): `proxyNewConfig` builds the document from them and checks it before the creation, `proxyNewApply` then saves it through `siteproxy.Save` |
| `internal/proxyconf/accesslog.go` | reader of the access log |
| `internal/proxyconf/status.go` | `Observe`: state of the backends taken from the access log |
| `web/templates/Frontend/Site/ReverseProxy/` | `routing`, `balancing`, `cache`, `manual` (manual vhost), `notice` (notices), `failure` (refusal) templates |

**Generated vhost.** `siteops.UpdateVhostTemplate` and `siteops.UpdateReverseProxyURL` refuse a site that has a document (`site.Repo.ProxyConfigured`), under the lock of the site. To change the address, the panel goes through `siteproxy.SetAddress`: document rewritten (`WithAddress`) for a configured site with a single backend, `UpdateReverseProxyURL` for the other states, refusal (`MsgSeveral`) for several backends. Sending the same address again changes nothing.

**The three states** (`siteproxy.Service.Read`). The state of a reverse proxy is read, it is not stored:

| State | Condition | Configuration returned |
|---|---|---|
| `configured` | a row in `w3panel_site_proxy` | the stored document; if it cannot be read, that is an error |
| `simple` | no row; vhost with the same directives as the packaged template (`resources.ReverseProxyVhost`); address that a document can express | taken from the address (`FromSimpleURL`), never stored by reading |
| `manual` | the rest: vhost changed by hand or from another version, address with arguments or an account | none, with the reason |

`Save` converts a `simple` site; it refuses a `manual` one. The panel, the API, `wpanelctl` and MCP all go through it.

**A change** (`Save`, `Generate`, `Reset`), under the lock of the site:

1. the site is read again and its state is worked out again. `Save` accepts a simple or configured site. `Generate` takes a simple site, or a manual vhost if the caller asks for it ("Use the generated vhost" button). `Reset` requires a configured site;
2. the document is ordered, checked and rendered (`Sort`, `Validate`, `CheckDomains`, `Render`); for `Reset`, the `ReverseProxy` template of the templates table is taken, without reading the document;
3. the template is assembled: redirect block, `Marker` line, rendering;
4. `siteops.ApplyVhost` writes it through `w3panel-root`, runs `nginx -t`, reloads nginx, and puts the old file back on failure;
5. one transaction saves the template, the address, the document (the one in place goes to `previous`, a column nothing reads yet). If it fails, the previous vhost is put back in service.

**The cache zone** follows the same path. The document tells the zone that the new vhost names; the table `w3panel_site_proxy_cache` (one row per site, empty size for that of the server) tells the one nginx knows. nginx refuses a vhost that names an unknown zone (`"proxy_cache" zone … is unknown`), hence the order:

- cache enabled, or size changed: the zone is written **before** the vhost (`SyncZonesWith`, then step 4);
- cache disabled, or return to the simple vhost: the vhost is written first, then the zone is removed with its directory (`SyncZonesWithout`);
- the row of the table is written in the transaction of step 5.

A failure at any step puts back the zones of the database and the previous vhost, in the order nginx accepts. The purge (`siteproxy.Purge`) applies only to a site that has a zone; the requested name must be a domain served by the site (`PurgeTarget`), and the path is checked by the core then by root. A deleted site loses its row through the foreign key, and its zone at the rewriting started by the deletion.

Neither the pages, nor the API, nor the commands, nor MCP touch nginx through any other path.

**A form** changes a copy of the configuration that was read and hands it to `siteproxy.Save`, where it is ordered, checked and rendered. The role and the token are checked before (`proxyPosted`). The browser sends form values only; the page does nothing but harmless formatting (trailing slash, case of a name, canonical writing of an IP address) and leaves every judgement to `Validate`.

**Observed state** (`status.go`). When the Load Balancing tab is shown, and only then, `siteproxy.AccessLog` returns the last 2000 lines of the access log of the site, read under its account (`sitelogs.Read`). `Observe` ties each attempt to a backend by the value of its address (nginx and the document do not shorten an IPv6 address the same way), keeps the state of the last attempt of less than 15 minutes, and counts apart the requests whose `up` holds the name of the block of the group. The log of a simple site does not have this field: its backends are "Not observed" until the first saved setting. An unreadable log does not cost the page.

| Route | Fields |
|---|---|
| `GET /site/<domain>/reverse-proxy/routing` | `?edit=<domain>\|<path>` opens the rule in the form |
| `POST /site/<domain>/reverse-proxy/routing` | `key` (changed rule, empty for an addition), `domain`, `path`, `group`, `preset`, `rewrite`, `rewrite_to`, `host`, `header_action_N`, `header_name_N`, `header_value_N` (N from 0 to 9) |
| `POST /site/<domain>/reverse-proxy/routing/delete` | `key` |
| `GET /site/<domain>/reverse-proxy/balancing` | `?edit=<group>` opens the group in its form; `?backend=<group>\|<address:port>` opens a backend; `?group=<group>` prepares the addition of a backend to the group |
| `POST /site/<domain>/reverse-proxy/balancing` | `id` (empty for an addition), `name`, `scheme`, `method`; `host` and `port` of the first backend, on addition only |
| `POST /site/<domain>/reverse-proxy/balancing/delete` | `id` |
| `POST /site/<domain>/reverse-proxy/balancing/backend` | `group`, `key` (`address:port` of the changed backend, empty for an addition), `host`, `port`, `weight`, `role`, `max_conns` |
| `POST /site/<domain>/reverse-proxy/balancing/backend/delete` | `group`, `key` |
| `GET /site/<domain>/reverse-proxy/cache` | `?rule=<path>` opens the cache rule in its form |
| `POST /site/<domain>/reverse-proxy/cache` | `enabled` (`1` enables, any other value disables) |
| `POST /site/<domain>/reverse-proxy/cache/rule` | `key` (path of the changed rule, empty for an addition), `path`, `duration`, `force` |
| `POST /site/<domain>/reverse-proxy/cache/rule/delete` | `key` |
| `POST /site/<domain>/reverse-proxy/cache/exclude` | `path` |
| `POST /site/<domain>/reverse-proxy/cache/exclude/delete` | `path` |
| `POST /site/<domain>/reverse-proxy/cache/settings` | `cookies` (one name per line), `stale`, `size` |
| `POST /site/<domain>/reverse-proxy/cache/purge` | `address` (empty: the whole cache of the site) |
| `POST /site/<domain>/reverse-proxy/generate` | none: generated vhost in place of the manual one |
| `POST /site/<domain>/reverse-proxy/reset` | none: back to the simple vhost, then to the Vhost tab |

Each `POST` carries the `_token` token (identifier `site-reverse-proxy`): without it, response 403. Success: back to the tab (302). Refusal: the tab, with the reason (422).

**Refusal codes** (`proxyconf.Error`): `not_reverse_proxy`, `not_held` (no document), `custom_vhost`, `invalid_vhost` (refusal by nginx, with its message), `invalid_configuration`, `read_only`, `no_cache` (purge of a site without a zone).

**Audit log.**

| Event | Content |
|---|---|
| `SITE_REVERSE_PROXY_CREATE` | creation of the site; with several addresses or the cache: number of backends, cache rule, and `configured` (false if the configuration was refused after the creation) |
| `SITE_REVERSE_PROXY_SETTINGS_UPDATE` | address changed in Settings |
| `SITE_REVERSE_PROXY_GENERATE` | manual vhost replaced: `site`, `oldVhost` (the old template) |
| `SITE_REVERSE_PROXY_RESET` | return to the simple vhost: `site` and the address kept |
| `SITE_REVERSE_PROXY_RULE` | `site`, `domain`, `path`, `group`, `preset`, `rewrite`, `headers` (number of lines), `new` |
| `SITE_REVERSE_PROXY_RULE_DELETE` | `site`, `domain`, `path`, `group` |
| `SITE_REVERSE_PROXY_GROUP` | `site`, `group`, `name`, `scheme`, `method`, `new`; `backend` on addition |
| `SITE_REVERSE_PROXY_GROUP_DELETE` | `site`, `group`, `name` |
| `SITE_REVERSE_PROXY_BACKEND` | `site`, `group`, `backend`, `weight`, `role`, `maxConns`, `new` |
| `SITE_REVERSE_PROXY_BACKEND_DELETE` | `site`, `group`, `backend` |
| `SITE_REVERSE_PROXY_CACHE` | `site`, and `enabled` (switch) or `cookies` (count), `stale`, `sizeMiB` (settings) |
| `SITE_REVERSE_PROXY_CACHE_RULE` | `site`, `path`, `duration`, `force`, `new` |
| `SITE_REVERSE_PROXY_CACHE_RULE_DELETE` | `site`, `path` |
| `SITE_REVERSE_PROXY_CACHE_EXCLUDE`, `SITE_REVERSE_PROXY_CACHE_EXCLUDE_DELETE` | `site`, `path` |
| `SITE_REVERSE_PROXY_CACHE_PURGE` | `site`, `all`; for an address: `path` (without its arguments) and `hosts` (number of domains) |
| `SITE_REVERSE_PROXY_DOCUMENT` | document replaced through the API, `wpanelctl` or MCP: `site`, `groups` and `rules` (counts), `cache` (enabled or not) |

The value of a header, the names of the session cookies and the arguments of a purged address are never written to the audit log.

The cache goes through the root operations of the page cache (`cache zones`, `cache purge`).

**Tests.** `internal/panel/siteproxy_test.go`, `siteproxy_routing_test.go`, `siteproxy_balancing_test.go` and `siteproxy_cache_test.go` try the tabs in the real panel, with the real operations of the core; `internal/siteproxy/siteproxy_test.go` tries the service alone, `internal/proxyconf` the document, the rendering and the reading of the log; the API, the commands, MCP and the backup have their tests in their packages. Only the system commands are simulated, and the vhosts are really written to a temporary directory.

| Guarantee | Test |
|---|---|
| the first setting converts the site, which serves the same thing; another site is never touched | `TestFirstSettingConvertsTheSite`, `TestConvertedVhostIsEquivalent` |
| refusal by nginx, failed reload, failed database: everything goes back to the previous state | `TestFailureKeepsEverything`, `TestFirstSettingConvertsTheSite` |
| every forbidden value is refused, including the special characters of a header | `TestValidateRefuses`, `TestValidateAccepts` |
| the rule served by the vhost is that of `Config.Match`, for each domain and each path | `TestMatch`, `TestRenderFollowsMatch` |
| rewrites, shape of the vhost, headers, timeouts | `TestRenderRewrites`, `TestRenderShape`, `TestRenderHeaders`, `TestPresetTimeouts` |
| forms of the rules and of the groups; a refusal changes nothing | `TestRoutingForms`, `TestRoutingFormRefusals`, `TestGroupForms` |
| domains of the site; rule of a removed domain | `TestCheckDomains`, `TestRuleOfARemovedDomain` |
| `upstream` blocks: method, weights, roles, limit; a single backend stays written directly | `TestRenderUpstreams`, `TestBalanced`, `TestRenderSingleBackendsStayDirect` |
| replayed request and TLS name of a balanced group | `TestRenderRetry`, `TestRenderTLSNameOfBalancedGroups` |
| forms of the backends; twenty backends at most | `TestBackendForms`, `TestBackendLimit`, `TestBackendHeldByName` |
| observed state: each state, real nginx log, page | `TestObserve`, `TestObserveWithoutRecentTraffic`, `TestObserveRealAccessLog`, `TestObservedStateInThePage` |
| cache: refused values, bounds of root, rule that applies to a path | `TestCacheDefaults`, `TestCacheValidateRefuses`, `TestCacheBoundsAreThoseOfRoot`, `TestCacheRuleFor` |
| the three states; first saving of a simple site; manual vhost never replaced without a request; failure without a trace | `TestThreeModes`, `TestFirstSaveConverts`, `TestManualVhostNeedsAnExplicitRequest`, `TestFailureKeepsEverything` |
| the cache written in the vhost is that of `Config.CacheRuleFor`; without a rule that keeps, the vhost is that of the document without cache | `TestRenderCacheFollowsCacheRuleFor`, `TestRenderCacheShape`, `TestRenderCacheWithoutRuleKeepsNothing`, `TestCacheRuleKeeps` |
| session cookies; nginx variables declared by the package; an error of the backend never kept | `TestSessionPattern`, `TestRenderedVariablesAreDeclared`, `TestNginxProxyCacheBadStatusMap` |
| forms of the cache: the zone before the vhost on enabling, after it on disabling; a refusal changes nothing | `TestCacheForms`, `TestCacheFormRefusals`, `TestCacheOnANewSite` |
| presets the cache can serve; rule without effect flagged | `TestCacheablePresets`, `TestCacheRuleOnAStream` |
| purge of the site and of an address, names of the site only, arguments kept out of the audit log | `TestCachePurge`, `TestPurgeTarget` |
| failure along the way (nginx, root, database): previous zones and vhost | `TestCacheFailuresRestoreEverything` |
| the zone leaves with the site given back or deleted; that of another site stays | `TestCacheLeavesWithTheSite`, `TestProxyZones`, `TestProxyZoneNeverDoublesAKey`, `TestRebuildReverseProxyWithCache` |
| a vhost names only the zone of its site | `TestVhostCacheZone`, `TestContractReverseProxyCacheZone`, `TestCacheZonesProxy`, `TestCacheZonesRefused`, `TestProxyCacheZoneToken` |
| share of each state: computation, real nginx log, page | `TestCacheStatsOf`, `TestCacheStatsOfRealAccessLog`, `TestCacheStatusInThePage` |
| tabs of a simple site for the three roles; a Client changes nothing there | `TestReverseProxyTabsOfASimpleSite`, `TestRoutingRights`, `TestCacheRights` |
| Vhost tab: read-only for everyone once the site is configured, return to the simple vhost | `TestVhostTabOfAReverseProxy`, `TestHeldVhostIsNotEditedByHand` |
| address in Settings: a single backend, rights of a Client, link when there are several | `TestAddressInSettings` |
| manual vhost never replaced without the button, old vhost in the audit log; address that cannot be taken over | `TestManualVhostTabs`, `TestAddressThatCannotBeConfigured` |
| simple vhost found again unchanged, even after rules; to the first active backend | `TestVhostTabOfAReverseProxy`, `TestRoutedSiteIsGivenBack`, `TestSimpleURLUsesTheFirstActiveBackend` |
| creation by the single card, in the simple state; address without a protocol refused with the expected form | `TestCreateAReverseProxy`, `TestReverseProxyAddressWithoutProtocol`, `TestNewReverseProxyStaysSimple` |
| creation with several addresses or the cache: document, vhost and zone; refusals under the field at fault, all with the first submission, without creating anything; configuration refused after the creation | `TestNewReverseProxyWithAddressesAndCache`, `TestNewReverseProxyRefusals`, `TestNewReverseProxyShowsEveryRefusal`, `TestNewReverseProxyFallsBackToSimple` |
| a database breakdown shows no detail | `TestReverseProxyBreakdownHidesDetails` |
| API: the document read is sent back without changing anything; a document refused, or refused by nginx, changes nothing; a manual vhost is neither read nor replaced; purge | `TestReverseProxyReadThenWrite`, `TestReverseProxyRefusals`, `TestReverseProxyCachePurge` |
| API: key, scope, role, access to the site; a Client reads, a manager writes; schemas of the specification | `TestReverseProxyRights`, `TestReverseProxySpecification` |
| every text shown by the tabs is translated into each language, except the `pendingLabels` list | `TestReverseProxyLabelsAreTranslated`, `TestReverseProxyTemplatesTranslateLiteralsOnly`, `TestCacheLabelsAreComplete` |
| each vector is accepted by `nginx -t` | `TestVectorsPassNginxCheck` |
| commands: `show` read back by `apply`, confirmed return to the simple vhost, refusals without effect, reserved to root | `TestSiteReverseProxyCommands` |
| MCP: roles, no new backend address, same document without effect | `TestReverseProxyTools` |
| the backup keeps the document as it is stored | `TestSettingsCarryTheReverseProxyConfiguration` |

**Trial on a real nginx** (1.28.3, Ubuntu 26.04, started without privilege in a temporary directory, outside any installation of W3Panel).

*Routing.* The vhosts rendered by W3Panel for the thirteen vectors of the routing and for a trial document, each in service and suspended, with redirect block, login limit, blocked bots and addresses: all 28 are accepted by `nginx -t`. On the trial document, served: routing by domain and by path, rule of the domain before the common rule, removal and replacement of the prefix, backend given by a name, WebSocket (101 then echo) through a location by expression and through a named location, SSE events received one by one, gRPC rule up to `grpc_pass`, headers added, removed and replaced, body of a `POST` kept, `/.env` refused, suspended site, login limit holding on a rule that rewrites. With the web application firewall (ModSecurity-nginx 1.0.3) at the level of the `server` block: an attack in the arguments, the body, the URI or a header is refused (403) and logged once, with the jump by domain as without it, on a rule that rewrites as on another.

*Load balancing.* The vhosts rendered for the twenty-one vectors, each in service and suspended: all 42 are accepted by `nginx -t`. On the `lb-trial` vector, served with real backends:

- a stopped active backend is tried three times; each time the request goes to the other active backend and the visitor receives 200; after that nginx no longer tries it;
- a `GET` that the backend answers with 503 is replayed; a `POST` is not;
- once the second active backend is stopped too, the backup answers: no visitor saw an error;
- two stopped active backends without backup: 502, then `up="rproxy_7_g3"` once both are set aside;
- limit of one connection: the second simultaneous request receives 502, with `up="rproxy_7_g2"`;
- IP hash: six requests on the same backend, the disabled backend never reached; weights 3 and 1: nine requests against three; Least connections: the busy backend is avoided;
- HTTPS group: no TLS name without a given name, the given name otherwise;
- rule of a domain to a balanced group, protections of the core holding, suspended site (503).

The 64 lines of the access log of this trial are in `testdata/access-balancing.log`; `TestObserveRealAccessLog` takes from them the state observed during the trial.

*Cache.* The vhosts rendered for the twenty-nine vectors, each in service and suspended, with the zone declared as root writes it: all 58 are accepted by `nginx -t`. Without the zone, a vhost of the cache is refused (`zone "w3site_example" is unknown`) and a vhost with the cache off is accepted. On the `cache-trial` and `cache-trial-domains` vectors, served over HTTPS with real backends:

- `MISS` then `HIT` without reaching the backend; `HEAD` served from the cache; a `POST` always goes to the backend;
- address without a rule, excluded prefix, neighbouring prefix (`/staticfoo`), routing rule in SSE despite its cache rule: no `X-Cache-Status` header, always the backend;
- routing rule in WebSocket: its pages give `MISS` then `HIT`; at the same address, a WebSocket opens (101, `BYPASS`), before and after the page is cached, during a slow page, and holds 66 seconds without any exchange, with one or two backends;
- session cookie (by start of name, whatever the case), `Authorization`, WebSocket request: `BYPASS`, and nothing is kept of the response; another cookie, or a name that contains that of a session cookie without starting with it: `HIT`;
- `max-age` of the backend followed; `no-store`, `private` and `Set-Cookie` never kept; imposed duration: `no-store` kept, `Set-Cookie` still not;
- 301 kept, 404 not kept; a 500 error that the backend marks as cacheable for ten minutes is not kept, and the 200 response that follows is;
- cache rule under a routing rule that removes its prefix, rule with an added header (security headers repeated), group of two backends;
- arguments: one response per exact address;
- purge of an address (the file that `w3panel-root cache purge` removes): `MISS` then `HIT`, the neighbouring addresses stay `HIT`; purge of the site: everything is `MISS` again;
- expired response: backend that answers 500, then stopped: `STALE`, code 200; an entry still valid stays `HIT`; a missing address receives 502; backend back: `EXPIRED` then `HIT`. Setting off: the visitor receives 500 then 502, and the error is not kept;
- rules of their own for a domain: one entry per domain, each from its backend; the purge of an address for one domain leaves that of the other;
- suspended site: 503, without cache.

The 71 lines of the access log of this trial are in `testdata/access-cache.log`; `TestCacheStatsOfRealAccessLog` takes from them the observed shares.

## 13. Limits

- **Observed state, not monitored.** W3Panel does not query the backends: the state comes from the requests of the visitors, in the last 2000 lines of the log and the last quarter of an hour. A backend without recent traffic is "No traffic", even when it is down. A backend given by a name is not observed. A backend set aside by nginx is tried again only every 30 seconds: its state changes only at these attempts. The same address in two groups carries the same state in both.
- **Fixed failure settings.** 3 failures, 30 seconds, one replayed request: not adjustable. Open source nginx has no active check of the backends.
- **Several active backends stopped together.** The request is replayed only once: until nginx has set the stopped backends aside (3 failures each), a request that tries two of them receives 502, even with a backup. With a single stopped active backend, no visitor sees an error.
- **502, 503 or 504 response of a backend.** It counts as a failure: a backend that answers 503 on purpose (maintenance) is set aside like a failing backend. Give it the Disabled role instead. A `POST` is not replayed: the visitor receives the error of the backend.
- **Connection limit.** No queue: 502 when every backend of the group is at its limit.
- **IP hash.** No backup. The visitors of one IPv4 /24 go to the same backend. The balancing changes when a backend is added or removed; a disabled backend keeps its place.
- **Host name.** Only in a group of a single backend without connection limit.
- **TLS name of a balanced HTTPS group.** No name is sent without a name given in the rule; the given name applies to every backend of the group.
- **Cache and WebSocket preset.** In 0.64.0, a cache rule kept nothing of what a routing rule in WebSocket serves, including the default rule of a converted site. A site configured with that version keeps its vhost during the update: its rule takes effect only at the next saved setting. If some of these addresses must not be kept, exclude them first.
- **Cache tried with WebSocket.** On nginx 1.28.3 (Ubuntu 26.04) only: opening a WebSocket at a cached address was not tried on the version of Debian 13.
- **One response per domain.** The key of the cache holds the requested name: two domains of the site do not share their responses, even when served by the same rule.
- **Purge of an address.** It removes the exact address, arguments included, in their order. A response kept in several variants (`Vary` header) loses only one of them: empty the whole cache. No purge by prefix or by pattern.
- **Imposed duration.** It keeps a response that the backend marks as private or not to be kept. Only `Set-Cookie`, the session cookies, `Authorization` and the excluded prefixes then protect a page that belongs to one visitor.
- **Session cookies.** The list is that of the site; a session cookie with another name does not bypass the cache. The comparison is made on the start of the name.
- **Cache size.** It is a soft limit: nginx exceeds it until its cache manager runs. The memory of the keys is fixed (2 MiB, about 16,000 responses); a response not requested for 7 days is removed. Disabling the cache empties it.
- **Share of each state.** It covers the last 2000 lines of the log, all rules together, without a duration or a detail per rule.
- **API, commands and MCP.** The document is replaced as a whole: no route per rule, per group or per backend, and the previous document is not returned: read it first. The observed state of the backends and the cache shares are not read there. A manual vhost is not replaced there. The return to the simple vhost is made in the panel or with `wpanelctl`, not through the API. MCP gives no new backend address and does not empty the cache.
- **Texts in English.** The screens are translated into every language of the panel. The messages of the API and of `wpanelctl`, and the reason nginx gives when it refuses a vhost, stay in English.
- **Rule of a domain removed from the site.** It blocks every save until it is changed or removed (see 5.5).
- **Rewritten path.** `%2F` becomes `/` in the path sent by a rule that removes or replaces its prefix. Keep the path if the backend tells the two apart.
- **Certificate of the backend.** The certificate of an HTTPS backend is not verified, with or without a given name, as for a simple reverse proxy.
- **Vhost changed by hand.** Routing, load balancing and cache are not added to it: the site must move to the generated vhost, and the changes made by hand are lost. A configured site can no longer be edited by hand.
- **Backend given by a name.** A DNS server is needed in `/etc/resolv.conf`. If these servers disappear after the conversion, the next vhost is written without `resolver` and the backend answers 502: give an IP address.
- **Going back to an older version.** Bring the configured sites back to the simple vhost first: an older version knows neither the tokens nor the `w3panel_proxy` log format of their vhosts. Not tried.
- **Partial request (`Range`).** A kept response is served in parts (206) only when the backend announces it with `Accept-Ranges`. Without that header, the whole response is returned (200), as nginx does by itself.
- **New configuration.** nginx takes it within the second that follows the save: requests received at that moment may still follow the old one. A connection already open (WebSocket, SSE) keeps the old one until it ends.
- **Tests.** The whole was tried on an Ubuntu 26.04 server (nginx 1.28.3): three states and three roles in a browser, routing, load balancing, cache, observed state, API, commands, MCP, suspension, switch to the generated vhost and return to the simple vhost. On Debian 13 (nginx 1.26.3), only the rendered vhosts are checked, by `nginx -t`. Not tried: a full cache, the effect of an nginx reload on the count of failures, a real remote backup of a configured site, a real gRPC application (a gRPC echo was).

These limits are also in [limits-and-findings.md](../development/limits-and-findings.md) (L407, L408, L410 to L416).
