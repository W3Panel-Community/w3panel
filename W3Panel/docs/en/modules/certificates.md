# TLS certificates: sites, ACME-DNS, panel domain and panel certificate

**English** · [Français](../../fr/modules/doc_certificats.md)

This document describes the packages that produce, install, renew and serve TLS certificates:
`internal/certs` (site certificates), `internal/acmedns` and `cmd/w3panel-acmedns` (ACME-DNS server
for automatic DNS-01), `internal/customdomain` (custom domain of the panel) and `internal/tlsconf`
(certificate served by the panel itself). The nginx vhosts that reference the site certificates are described
in [sites.md](sites.md).

Contents:

1. [Overview](#1-overview)
2. [internal/certs: site certificates](#2-internalcerts-site-certificates)
3. [internal/acmedns and cmd/w3panel-acmedns: ACME-DNS server](#3-internalacmedns-and-cmdw3panel-acmedns-acme-dns-server)
4. [internal/customdomain: custom domain of the panel](#4-internalcustomdomain-custom-domain-of-the-panel)
5. [internal/tlsconf: HTTPS certificate of the panel](#5-internaltlsconf-https-certificate-of-the-panel)
6. [Configuration and scheduled tasks](#6-configuration-and-scheduled-tasks)
7. [Known limitations](#7-known-limitations)

## 1. Overview

### Two families of certificates

| Family | Served by | Files | Written by | Loaded by |
|---|---|---|---|---|
| Certificate of a site | nginx (ports 80/443 of the sites) | `/etc/nginx/ssl-certificates/<key>.key` (0600 root) and `<key>.crt` (0644 root, certificate then chain) | `w3panel-root file write` then `file rename` (`system.WriteFile` with `As: system.AsRoot`) | nginx, after `nginx -t` then `systemctl reload nginx` |
| Certificate of the panel (IP address, machine name) | the Go panel itself (port 8443) and `w3panel-api` (8444) | `server.tls.cert_file` / `key_file` (by default `/opt/w3panel/services/nginx/ssl-certificates/cert.crt` and `private.key`) | `w3panel tls selfsigned` run by `w3panel-setup` at installation, or the administrator | `tlsconf.Manager`, hot-reloaded |
| Certificate of the panel's custom domain | the Go panel, through SNI | `server.tls.custom_domain_cert_file` / `custom_domain_key_file` (by default `custom-domain.crt` and `custom-domain.key` in the same directory) | `customdomain.Service.publish`, under the `wpanel` account (`system.AsPanel`) | `tlsconf.Manager.SetExtra`, hot-reloaded |

`<key>` is `site.Site.FileKey()`: the site account, or its primary domain for a site not yet migrated
(`internal/site/site.go`, G-358). The root-side check (`internal/rootop/file.go`) only accepts in
`/etc/nginx/ssl-certificates` `<site account>.key|.crt` and their `.new` copy, enforces the mode (0600 for the
key, 0644 for the certificate) and checks that the content is PEM of the right type. Renaming `.new` → final name
is the only form of `file rename` allowed in this directory.

The full content (key, certificate, chain, CSR) is also kept in the database, table `certificate`, which allows
history and reinstallation.

### Sources of a site certificate

The type is the `certificate.type` column (constants of `internal/site/site.go`):

| Value | Constant | Origin |
|---|---|---|
| `1` | `site.CertSelfSigned` | self-signed, set up when the site is created (`sitecreate`, `default_certificate = 1`) or redone by `certs.SelfSignedCert` after a change of domains |
| `2` | `site.CertLetsEncrypt` | Let's Encrypt; the challenge is in `certificate.challenge_type`: `NULL` (HTTP-01), `dns-01` (manual DNS-01), `dns-01-acmedns` (automatic DNS-01) |
| `3` | `site.CertImported` | imported by the user (panel, API, `wpanelctl site:install:certificate`) |

The active certificate of a site is `site.certificate_id`.

### Who does what

```text
panel (/site/{domainName}/certificates…)   ─┐
API (/sites/{site}/certificates…)          ─┼─> certs.Manager ──> w3panel-root (file write/rename, nginx test, service reload)
wpanelctl lets-encrypt:* / site:install:*  ─┘        │
                                                      ├─> Let's Encrypt (golang.org/x/crypto/acme)
                                                      └─> acmedns.Service ──Unix socket──> w3panel-acmedns (DNS :53)
cron 05:15 wpanelctl lets-encrypt:renew:certificates ─> certs.Manager.RenewAll + customdomain.Service.Renew
```

Renewal is done neither by `w3paneld` nor by the panel: it is the cron task
`packaging/cron/w3panel` (`15 5 * * * wpanel /usr/bin/wpanelctl lets-encrypt:renew:certificates --delay=true`).

A single instance of `certs.Manager` is built by `services.Build` (`internal/services/services.go`) and
shared by the panel (`internal/app/app.go`), the API and `wpanelctl` (`internal/app/ctl.go`).

## 2. internal/certs: site certificates

### Role

Validation of an import, installation of the nginx files with checking and rollback, history in the database,
Let's Encrypt issuance (HTTP-01, manual DNS-01, automatic DNS-01), renewal, expiry alerts for
imported certificates, update of the certificate after a change of the associated domains.

### Files

| File | Content |
|---|---|
| `certs.go` | `Cert` type, `Validate`, PEM parsing (`ParseCertificate`, `ParsePrivateKey`, `KeyMatches`), `ExpiresAt`, `Domains`, `NewKeyAndCSR`, `SplitChain`, `CleanDomains`, `CleanDomainsDNS` |
| `manager.go` | `Manager`: installation, import, history, HTTP-01 issuance, `RenewAll`, `RenewSite`, `CheckImportedExpiry`, ACME account key |
| `acme.go` | `Issuer` interface and its `ACME` implementation (RFC 8555, HTTP-01 challenge), `Directories` |
| `dnsacme.go` | `DNSIssuer` interface, DNS-01 challenge of `ACME` (`OrderDNS`, `ValidateDNS`, `FinalizeOrder`) |
| `dnsorder.go` | manual DNS-01: pending order (`w3panel_dns_order`), validation, `renewDNS` |
| `dnscheck.go` | check of TXT propagation on the authoritative servers |
| `autodns.go` | automatic DNS-01 (`AutoDNS` interface, `IssueAutoDNS`, `ObtainAutoDNS`, `renewAutoDNS`) |
| `orderlimit.go` | limit of 5 orders per site per 3 hours |
| `sitenames.go` | names of a certificate from the site's domains, dropping of failing aliases, `AliasesChanged`, `SelfSignedCert`, `Covers`, `Uncovered` |

### `Manager` type

```go
type Manager struct {
	DB        *store.DB
	Run       system.Runner
	Now       func() time.Time
	KeyBits   int                                        // 0: 4096 (RSA keys of the certificates and of the account)
	NewIssuer func(staging bool, accountKey crypto.Signer) Issuer // nil: Let's Encrypt
	DNS       DNSLookup                                  // nil fields: real DNS
	AutoDNS   AutoDNS                                    // nil: ACME-DNS not configured
	Cipher    *secret.Cipher                             // keys encrypted in the database; nil: no order, nothing added
}
```

In service, `services.Build` sets `NewIssuer: certs.Directories(cfg.App.ACMEDirectoryURL, cfg.App.ACMEStagingDirectoryURL)`
as well as `Cipher` and `AutoDNS: acmedns.NewService(db, cipher)` (if the application secret is readable). `KeyBits` stays at 0, hence
RSA 4096.

### Installing the files (`install`, `writeFiles`)

1. The key must match the certificate (`KeyMatches`).
2. Global nginx lock (`system.LockNginx`): only one "write, `nginx -t`, reload" sequence at a time,
   across all processes.
3. `writeFiles` writes `<key>.key.new` then `<key>.crt.new` (through `w3panel-root`), then two renames with a
   non-cancellable context (`system.UndoContext`). A failure before the renames removes the `.new` files and leaves the
   pair in place untouched.
4. `nginx -t` (`system.NginxTest`). On failure (write, check or reload), the previous certificate
   (`prev`, read from the database) is written back before the error is returned, unless its key cannot be read (see below).
5. `systemctl reload nginx`, run even if the HTTP client has gone.

An installation failure is wrapped in the internal `installError` type. For a Let's Encrypt certificate
already issued, `keepIssued` then adds it to the history as **inactive** (the authority's quota has been used) and
returns "the certificate has been issued and added to the list, but could not be installed".

### History in the database

| Function | Effect |
|---|---|
| `Import(ctx, s, c, replaceHistory)` | installs an imported certificate (type 3) and makes it active; `replaceHistory` (used by `site:install:certificate`) first deletes from the history any certificate that is not self-signed |
| `Reinstall(ctx, s, uid)` | reinstalls a certificate from the history (other than the active one) and makes it active |
| `Delete(ctx, s, uid)` | deletes a certificate from the history; refused (`ErrRefused`) for the active one and for the default certificate |
| `insert` | adds a row (`uid` = hexadecimal SHA-1 of a random value, `NewUID`) and, if requested, updates `site.certificate_id` in the same transaction |
| `replaceInPlace` | renewal: same row, same `uid`; updates `csr`, `private_key`, `certificate`, `certificate_chain`, `expires_at`, `challenge_type` |

A certificate designated under another site, or unknown, gives `ErrNotFound`.

### Private keys in the database

`certificate.private_key` is encrypted with the application secret (`secret.Seal`, `enc:` prefix); a plain-text key from an
earlier version can still be read. The key is encrypted **before** nginx is touched: nginx never serves a certificate the
database did not keep. `byUID` does not decrypt it (`Stored.Cert.KeyPEM` is empty): `Manager.open` does so to reinstall
or to prepare the rollback, `siteops.WriteCertificateFiles` to rebuild a site. An empty or encrypted key is never written
to `/etc/nginx/ssl-certificates`.

| `app_secret` | Still possible | Refused |
|---|---|---|
| changed (`secret.ErrInvalid`) | renewal, import, deletion; without rollback if nginx refuses (warning in the log) | reinstalling an old certificate, rebuilding the site: renew or import first |
| unavailable (`secret.ErrUnavailable`) | deletion | site creation, import, Let's Encrypt order, before anything is changed on the server |

### ACME account key

`AccountKey` reads the encrypted PEM key from the `config` table, key `le_private_key` (`ConfigAccountKey`). When missing, it is
generated (RSA, `KeyBits`) on the first request and stored by an `INSERT … ON CONFLICT … WHERE TRIM(value) = ''`
then read back: if two processes create it at the same time, the value stored first wins. All the
orders of all the sites go through this single account. A key that `app_secret` can no longer decrypt is replaced by that
of a new account (warning in the log), so that renewals continue.

### Let's Encrypt through HTTP-01

`IssueLetsEncrypt(ctx, s, domains)` (panel `POST /site/{domainName}/lets-encrypt-certificate/new`, API
`POST /sites/{site}/certificates` type `letsencrypt`, CLI `lets-encrypt:install:certificate`):

1. site lock, site reread under the lock (`site.Repo.Lock`); import, reinstallation, deletion, DNS-01 validation and
   cancellation take it too;
2. `reserveOrder` (order limit, see below);
3. `Obtain` with `dryRun = true`: in-memory lock per name (`lockSite`), then a **dry run** against the staging
   directory (`acme_staging_directory_url`; empty: no dry run), then the same sequence in production:
   - `ACME.Order`: account registration (`acme.AcceptTOS`), `AuthorizeOrder`, one `http-01` challenge per
     authorization not yet valid;
   - `writeChallenges`: directory `/home/<account>/htdocs/<root>/.well-known/acme-challenge` emptied then recreated as
     0755, one file per token (0644), written **under the site account** (`ChallengeTarget.As = s.User`); a
     token containing `/`, `\` or `.` is refused;
   - `ACME.Validate`: `Accept` then `WaitAuthorization`, at most 90 s per challenge (`ValidationTimeout`); the
     failures come back as `ValidationError` (name → message);
   - `NewKeyAndCSR`: new RSA key, SHA-256 CSR, CN = first name, SAN = all;
   - `ACME.Finalize`: `WaitOrder` then `CreateCertFromOrder` (90 s, `FinalizeTimeout`); `SplitChain` separates the
     leaf certificate and the chain;
   - the challenge directory is always deleted at the end, even on error;
4. `add`: installation and active row of type 2.

The challenge is served by the site's vhost, which points to the web root. A suspended site lets
`/.well-known/acme-challenge/` through (see [sites.md](sites.md)).

Accepted names: `CleanDomains` lowercases, removes empty entries and duplicates (order kept), requires at least one name,
at most 100 (`MaxDomains`), valid ASCII DNS names and no wildcard. `DefaultDomains(domain)` proposes
`[apex, www.apex]` for a bare or `www.` domain, otherwise the domain alone (`psl` is used to find the apex).

### Let's Encrypt through manual DNS-01

The user publishes the TXT records themselves at their DNS provider (no provider API). Panel pages
(`internal/panel/letsencryptdns.go`): `GET|POST /site/{domainName}/lets-encrypt-dns/new`,
`GET /site/{domainName}/lets-encrypt-dns`, `POST …/lets-encrypt-dns/check`, `…/validate`, `…/cancel`.

| Step | Function | Detail |
|---|---|---|
| Request | `StartDNSOrder` | site lock, `reserveOrder`, `ACME.OrderDNS` on the **production** directory only; names cleaned by `CleanDomainsDNS` (wildcard allowed as the leftmost label); the order replaces the site's pending one in `w3panel_dns_order` (at most one per site, unique index on `site_id`) |
| Display | `DNSOrder` | challenges as JSON in `challenges`: displayed name (`*.exemple.fr`), record `_acme-challenge.<name without *.>` (`DNSRecordName`), TXT value |
| Check | `CheckDNS` | finds the authoritative servers by walking up the labels (`AuthoritativeServers`, never the TLD alone) and queries each one directly on port 53 (`LookupTXTAt`, no cache, 10 s per query); nothing is sent to the authority |
| Validation | `ValidateDNSOrder` | refuses if the order is missing, `invalid` or expired; refuses (`ErrDNSNotVisible`) if a TXT is not seen on all the authoritative servers; otherwise `ValidateDNS`, issuance and installation (in place if `renew_certificate_id`), then deletion of the order. A refusal from the authority sets the order to `invalid` with `last_error` |
| Abandon | `CancelDNSOrder` | deletes the pending order |

The certificate carries `challenge_type = 'dns-01'`.

### Let's Encrypt through automatic DNS-01 (ACME-DNS)

Each name delegates once and for all `_acme-challenge.<name>` by CNAME to an account of the machine's ACME-DNS
server (section 3). Site page (`internal/panel/letsencryptacmedns.go`,
`GET|POST /site/{domainName}/lets-encrypt-acmedns`) with three actions: `prepare` (`acmedns.Service.Ensure`:
accounts created and CNAME records to set displayed), `check` (`CheckCNAME` on each account), `issue`
(`Manager.IssueAutoDNS`, at most 5 minutes).

`obtainAutoDNS` chains in the same call, without an order kept in the database: DNS-01 order, publication of each
value through `AutoDNS.Publish` (two values for the same name for `exemple.fr` + `*.exemple.fr`), wait until the ACME-DNS
server serves them (`AutoDNS.Visible`, every 500 ms, at most 10 s: `AutoDNSVisibleWait`), validation,
new key, issuance. The certificate carries `challenge_type = 'dns-01-acmedns'`. Without ACME-DNS configured:
`ErrNoAutoDNS`.

`ObtainAutoDNS(ctx, lockKey, owner, domains)` issues without installing: used for the panel domain with
`owner = acmedns.PanelOwner` (0).

### Order limit (`orderlimit.go`)

`reserveOrder` counts an order in `w3panel_certificate_order` and refuses beyond `OrderLimit = 5`
orders per site over `OrderWindow = 3 h`, in a transaction (rows older than 24 h are deleted along the
way). The refusal is an `*OrderLimitError` that gives the UTC time of the next possibility; the API returns it as
job code `CERTIFICATE_RATE_LIMITED`. Counted: `IssueLetsEncrypt`, `StartDNSOrder`, `IssueAutoDNS`,
`RenewSite` and re-issuance after a change of domains (`AliasesChanged`). The renewal by the daily
task is not counted.

### Renewal (`RenewAll`)

Called by `wpanelctl lets-encrypt:renew:certificates` (`internal/cli/certificate.go`). For each site whose
**active** certificate is of Let's Encrypt type:

| Challenge | Threshold | Behavior |
|---|---|---|
| HTTP-01 (`challenge_type` NULL) | 30 days or less (`HTTPRenewDaysBeforeExpiration`) | `renew`: new order for the certificate's names plus the site's current names (`renewNames`), without a dry run, installation in place; failure: critical notification "Let's Encrypt Certificate renew failed" |
| Manual DNS-01 | 30 days or less (`DNSRenewDaysBeforeExpiration`) | `renewDNS`: without a wildcard, HTTP-01 is tried first; otherwise (wildcard or failure) a renewal DNS-01 order is prepared if no valid order exists, and a notification asks to publish the TXT records (warning, critical at 7 days: `RenewDaysBeforeExpiration`); the result carries `Pending` |
| ACME-DNS | 30 days or less | `renewAutoDNS`: full re-issuance without intervention (wildcards included); failure: warning, critical at 7 days, retried the next day |

Each site is processed under its lock (`sitelock`); a busy site is skipped and picked up again the next day. A database
or notification error on a site does not stop the following ones: they are all joined at the end. Only
cancelling the context stops the pass.

`RenewSite(ctx, s)` (API `POST /sites/{site}/certificates/{cert}/actions`, action `renew`) renews the active certificate
right away, through the same path; it counts toward the order limit.

`CheckImportedExpiry` notifies about the expiry of active imported certificates (warning at 30 days, critical at 7
days and once expired). W3Panel never renews them.

### Site names and associated domains (`sitenames.go`)

- `SiteDomains(ctx, q, s, httpOnly)`: `DefaultDomains` of the primary domain, then the site's associated domains
  (`internal/sitedomain`), without duplicates; `httpOnly` removes the wildcards.
- `obtainKeeping`: if validation only fails for names other than the primary domain, new attempt without them;
  the dropped names are reported in a warning notification (`notifyDropped`) and requested again at the next
  renewal or at the next change of domains. The form with or without `www` is dropped like any other name: it no
  longer prevents the renewal. A failure of the primary domain makes the issuance fail (`mandatoryNames`), except
  when renewing a certificate that already did not cover it. In manual DNS-01, `renewDNS` also keeps the other form
  if the certificate contains it: a TXT record validates it even if it does not point to the server.
- `AliasesChanged(ctx, s)`: called in the background by the panel (`internal/panel/sitedomains.go`), the API
  (`services.AliasCerts`) and `wpanelctl site:domain:*` after a change of associated domains. Self-signed: redone
  by `SelfSignedCert` (RSA, 365 days). Let's Encrypt HTTP-01: re-issued (dry run included) if the names have
  changed. Let's Encrypt ACME-DNS, or wildcard among the names: re-issued through ACME-DNS. Imported or manual DNS-01: left
  as is. A failure gives a critical notification and leaves the certificate in place.
- `Covers` / `Uncovered`: site names not covered by the active certificate (TLS rule: a wildcard covers only one
  level).

The user-side behavior is described in [sites.md](sites.md) (§4).

### Errors

| Error | Meaning |
|---|---|
| `ErrNotFound` | unknown certificate or one belonging to another site (API: 404 `CERTIFICATE_NOT_FOUND`) |
| `ErrRefused` | active or default certificate (API: 409 `CERTIFICATE_ACTIVE`) |
| `ValidationError` | validation failure per name (API: job `LETSENCRYPT_VALIDATION_FAILED`) |
| `*OrderLimitError` | order limit reached |
| `ErrNotLetsEncrypt` | `RenewSite` on a non-Let's Encrypt certificate |
| `ErrNoDNSOrder`, `ErrDNSOrderInvalid`, `ErrDNSOrderExpired`, `ErrDNSNotVisible`, `ErrNoDNSIssuer` | manual DNS-01 |
| `ErrNoAutoDNS`, `ErrAutoDNSNotSet` | automatic DNS-01 |

Messages intended for the user are in English; internal technical errors are in French.

### SQLite tables

| Table | Migration | Role |
|---|---|---|
| `certificate` | `0001_base_schema.sql`, column `challenge_type` in `0006_certificate_challenge.sql` | history of a site's certificates (private key encrypted) |
| `w3panel_dns_order` | `0009_dns_order.sql` | pending manual DNS-01 order, one per site |
| `w3panel_certificate_order` | `0022_certificate_order.sql` | timestamps of the counted orders per site |
| `config` (`le_private_key`) | — | ACME account key (encrypted) |

Column details are in [../data/data-model.md](../data/data-model.md).

### Dependencies

`internal/system` (root commands, nginx lock), `internal/store`, `internal/site`, `internal/sitelock`,
`internal/sitedomain`, `internal/psl`, `internal/notify`, `golang.org/x/crypto/acme`. The tests replace
the authority (`fakeacme_test.go`, `testca_test.go`) and DNS (`Manager.DNS`); they never reach Let's
Encrypt.

## 3. internal/acmedns and cmd/w3panel-acmedns: ACME-DNS server

### Role

Authoritative DNS server for **a single** delegated **zone** (for example `auth.exemple.fr`), which serves the TXT records
of the DNS-01 challenges published by the panel. Each `_acme-challenge.<name>` record of a site is delegated by
CNAME to `<random subdomain>.<zone>`. The API is compatible with acme-dns (`/register`, `/update`, headers
`X-Api-User` and `X-Api-Key`) and only listens on a Unix socket.

### Program and systemd unit

`cmd/w3panel-acmedns/main.go`, installed in `/usr/lib/w3panel/libexec/w3panel-acmedns`:

```sh
w3panel-acmedns [--state /var/lib/w3panel-acmedns/state.json] [--socket /run/w3panel-acmedns/api.sock] [--dns-port 53]
```

At startup: reading of the state, DNS listening if a zone is configured, creation of the socket (old socket
removed, mode 0660), HTTP server on that socket. DNS listening is stopped then reopened on every configuration
change received through the API. Clean shutdown on SIGTERM/SIGINT.

`packaging/systemd/w3panel-acmedns.service`:

| Setting | Value |
|---|---|
| Account | `User=w3panel-acmedns`, `Group=w3panel-acmedns` (`wpanel` is a member of the group to reach the socket) |
| Directories | `RuntimeDirectory=w3panel-acmedns` (0750), `StateDirectory=w3panel-acmedns` (0700), `UMask=0007` |
| Privileges | `AmbientCapabilities=CAP_NET_BIND_SERVICE` only, `NoNewPrivileges=yes` |
| Confinement | `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp`, `PrivateDevices`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, `MemoryDenyWriteExecute`, `SystemCallFilter=@system-service ~@privileged` |
| Bounds | `MemoryMax=64M`, `TasksMax=64` |

The unit is installed but not enabled: the panel enables or stops it (`systemctl enable --now` /
`disable --now` through `w3panel-root service`).

### State (`store.go`)

`Store` keeps everything in a 0600 JSON file rewritten in full on every change (temporary file then
rename):

```json
{
  "config": {"zone": "auth.exemple.fr", "ns": "ns.auth.exemple.fr", "addresses": ["203.0.113.10"]},
  "accounts": {"<uuid>": {"username": "<uuid>", "passwordHash": "<bcrypt>", "subdomain": "<uuid>", "txt": [{"value": "…", "updated": "…"}], "created": "…"}},
  "serial": 2026120801
}
```

- `Register`: random UUID identifier and subdomain, 40-character password (30 bytes in base64url)
  returned only once, kept hashed (bcrypt); at most 10,000 accounts (`MaxAccounts`).
- `Update`: 43-character base64url TXT value required; password checked (an unknown account costs the same
  bcrypt time); subdomain of the account required; the 2 most recent values are kept (`MaxTXT`); the
  zone serial number increases.
- `NormalizeConfig`: lowercase, addresses sorted and deduplicated; empty zone = DNS stopped.
- Zone serial number: `YYYYMMDDnn` form (`bumpSerial`).

### DNS responses (`dns.go`)

- Question outside the zone: REFUSED; never any recursion.
- Zone apex: SOA and NS; name server name: A and AAAA of the configured addresses.
- `<subdomain>.<zone>` of an account: its TXT records, TTL 1 s; other name in the zone: NXDOMAIN with the SOA.
- ANY: empty response; operation other than QUERY: NOTIMP; more than one question: FORMERR.
- UDP bounded to 512 bytes or to the announced EDNS size (at most 1232), otherwise truncated response (TC).
- UDP limiter per source (IPv4 address or IPv6 /64): 20 questions/s, burst 50, at most 100,000 tracked sources;
  TCP: 64 simultaneous connections, 10 s of inactivity.

`ServeDNS` listens on UDP and TCP on each configured address; an address that cannot be opened is logged and
skipped, error only if none opens.

### API on the socket (`api.go`)

| Method and path | Effect |
|---|---|
| `GET /health` | `{"status":"ok"}` |
| `POST /register` | creates an account (201) |
| `POST /update` | publishes a TXT (`{"subdomain","txt"}`, headers `X-Api-User`, `X-Api-Key`) |
| `GET /w3panel/config` | configuration |
| `PUT /w3panel/config` | replaces the configuration and reopens DNS listening if it changes |
| `GET /w3panel/accounts` | accounts without secret |
| `DELETE /w3panel/accounts/{user}` | removes an account (204) |

Body limited to 4,096 bytes. `Client` (same file) is the panel's client; an unreachable socket gives
`ErrUnavailable`.

### Use by the panel (`panel.go`)

`Service` (`DB`, `Cipher`, `Client`, replaceable resolvers) implements `certs.AutoDNS`.

| Element | Detail |
|---|---|
| Settings | `config` table, keys `acmedns_enabled`, `acmedns_zone`, `acmedns_ns`, `acmedns_addresses` (`LoadSettings`, `SaveSettings`) |
| Site accounts | `w3panel_acmedns_account` table (migration `0019`), one per `(site_id, record_name)`; password encrypted with the application secret (`internal/secret`) |
| Panel domain accounts | `w3panel_acmedns_panel_account` table (migration `0020`), owner `PanelOwner = 0` |
| `Ensure` | creates the missing accounts for the names of a certificate; cap of 100 accounts per site (`MaxSiteAccounts`); first removes the site's accounts never confirmed for 30 days (`ForgetUnconfirmed`) |
| `Publish`, `Visible` | publication of a TXT through the API; direct check on a configured address of the server |
| `CheckCNAME` | the CNAME to the target must be seen on each authoritative server of the domain; result stored (`cname_ok`, `cname_checked_at`) |
| `CheckDelegation` | NS of the zone, addresses of the name server, authoritative SOA response on each address |
| `SiteDeleted` | hook of `siteops.Ops.OnDelete`: the site's accounts removed |
| `Prune` | removes from the server the accounts missing from the database, at least 10 minutes old (`PruneGrace`) |

The administration page `GET|POST /admin/settings/acme-dns` (+ `/check`, `internal/panel/adminacmedns.go`)
saves the settings, enables or stops the unit, waits for the socket (20 attempts of 250 ms), sends the
configuration (`PUT /w3panel/config`), opens or closes port 53 TCP and UDP in the W3Panel firewall
(rule with description "ACME-DNS", only if UFW has rules) and runs `Prune`. Disabling while some
sites have accounts requires an explicit confirmation.

The daily task `lets-encrypt:renew:certificates` also calls `ForgetUnconfirmed(ctx, 0)` and `Prune` when
the server is enabled.

## 4. internal/customdomain: custom domain of the panel

### Role

Publish the panel under a name (`https://<domain>:8443`) with a certificate presented by the panel itself
(SNI, section 5). nginx never serves the panel. Page: Admin > Settings (`GET|POST /admin/settings`,
`internal/panel/adminsettings.go`); API: `PUT /host/domain` (`internal/api/routes/hostsettings.go`); CLI:
`wpanelctl lets-encrypt:install:custom-domain:certificate --domainName=…` (also run by
`w3panel-install --domain`).

### Service

`Service` is built by `services.Build` only if the panel serves HTTPS and
`server.tls.custom_domain_cert_file` is set. Otherwise every action returns `ErrHTTPSRequired`. In the panel,
`Reload` is wired to `tlsconf.Manager.Reload` (`internal/app/app.go`); from `wpanelctl`, `Reload` is nil
and the verification waits for the periodic reload (at most 75 s, `ServedWait`).

### Sources

The source is in `config.custom_domain_certificate`, the name in `config.custom_domain`.

| Source | Function | Effect |
|---|---|---|
| `self-signed` | `EnableSelfSigned` | 10-year ECDSA P-256 certificate (`tlsconf.SelfSigned`) |
| `imported` | `Import` | `certs.Validate`, name covered (`VerifyHostname`, wildcard allowed), certificate not expired |
| `letsencrypt` | `EnableLetsEncrypt` | HTTP-01 through nginx on port 80 |
| `letsencrypt-dns` | `EnableLetsEncryptDNS` | automatic DNS-01 through ACME-DNS (`PanelOwner` account and CNAME prepared and checked by the caller) |

`Validate`: valid DNS name under a public suffix (`psl.Resolve`) and served by no site, alias or wildcard
(`sitedomain.Check`).

`publish` writes the key (0600) then the full certificate (0644) under the `wpanel` account, removes the old vhost
`/etc/nginx/sites-enabled/custom-domain.conf` if it exists, removes the redirect vhost for a non-Let's Encrypt
source, writes the login message `/etc/.wpanel_custom_domain` (root) and stores name and source.
`Disable` removes the pair, the vhosts, this message and the two `config` keys.

### HTTP-01 for the panel domain

`issue`:

1. DNS resolution of the name (10 s), otherwise `ErrDNS`;
2. `writeVhost`: vhost `/etc/nginx/sites-enabled/w3panel-panel-domain.conf` (`VhostConfig`) that serves
   `/.well-known/acme-challenge/` from `/var/lib/w3panel/acme` and redirects the rest with a 301 to
   `https://<domain>:<port>`; with a certificate in place, also a 443 block that redirects the same way. Under the nginx
   lock, `nginx -t` (a "conflicting server name" is refused), reload; the returned function restores the
   previous state;
3. `selfCheck`: a token `w3panel-check-<hex>` is dropped (root, 0644), expected first locally
   (`http://127.0.0.1` with the `Host` header, at most 10 s), then requested from the Internet up to 4 times; a
   wrong response gives `ErrNotThisServer` without using up a Let's Encrypt attempt; a network error (machine that
   cannot reach its own public address) still lets Let's Encrypt be tried;
4. `certs.Manager.Obtain` with the lock key `custom-domain:<domain>`, the target `/var/lib/w3panel/acme/.well-known/acme-challenge`
   written as root, without a dry run.

Then `publish`, `enableRedirect` (443 block added; a refusal from nginx is only logged) and
`verifyServed`: the panel must present the new certificate on `127.0.0.1:<port>` for this name, otherwise
`ErrNotServedYet` (the certificate is installed but will be loaded at the next periodic check).

### Renewal and expiry

`Renew` (daily task): source `letsencrypt` or `letsencrypt-dns` and 30 days or less (`RenewDays`) →
new issuance through the same path, `publish`, redirect, reload. Failure: notification (warning,
critical at 7 days or less). `CheckExpiry`: for an imported certificate, warning at 30 days, critical at 7
days and once expired.

The panel domain certificate (or else the panel certificate) is also used for FTPS: `w3panel-root proftpd tls`
copies it for ProFTPD (`internal/rootop/ftps.go`).

## 5. internal/tlsconf: HTTPS certificate of the panel

### Role

Load, validate and hot-reload the certificate/key pair that the panel (`w3panel serve`) and the API
(`w3panel-api`) present themselves. No nginx in front.

### Functions and types

| Element | Role |
|---|---|
| `Load(certFile, keyFile)` | regular files required, `tls.LoadX509KeyPair`, leaf parsed; returns `*tls.Certificate` and `Info` (subject, names, dates); explicit error messages, without key content |
| `KeyPermissionWarning` | warns if the key is world-readable |
| `NewManager` | loads the initial pair; any error prevents startup; an expired certificate is only reported |
| `Manager.SetExtra` | declares the custom domain pair (missing files: none) |
| `Manager.GetCertificate` | wired to `tls.Config`: the domain pair if the requested SNI name is in it (`VerifyHostname`), otherwise the main pair |
| `Manager.Reload` | reloads the pairs whose modification date or size has changed; on error, the old one keeps being served; a domain pair that has disappeared is removed |
| `Manager.Watch` | calls `Reload` every `server.tls.reload_interval_secs` seconds (60 by default) |
| `Manager.PublicKey` | public key of the main certificate, used by the panel relay to recognize `w3panel-api` |
| `Manager.ServerConfig` | TLS 1.2 minimum, ALPN `h2` then `http/1.1`, Go's default suites |
| `SelfSigned(hosts, validFor, now)` | self-signed ECDSA P-256 certificate; DNS names and IP addresses separated; CN = first host |

`w3panel-api` creates its own `tlsconf.Manager` on the same main pair, without `SetExtra`: the API does not
present the custom domain certificate.

### Commands

```sh
w3panel tls selfsigned --cert FILE --key FILE [--days 3650] [--force] --host NAME_OR_IP [--host …]
w3panel tls check        # code 1: HTTPS disabled or invalid pair; 3: certificate outside its validity period
```

`w3panel-setup` runs `tls selfsigned` at installation if `cert.crt` or `private.key` is missing, with
`localhost`, `127.0.0.1`, the machine name and its addresses (`hostname -I`). The key is written as 0640, the
certificate as 0644, through a temporary file then a rename (`cmd/w3panel/main.go`).

## 6. Configuration and scheduled tasks

`config.toml` keys (checked in `internal/config/config.go`):

| Key | Default | Role |
|---|---|---|
| `server.tls.cert_file` | `/opt/w3panel/services/nginx/ssl-certificates/cert.crt` | certificate of the panel and of the API |
| `server.tls.key_file` | `/opt/w3panel/services/nginx/ssl-certificates/private.key` | matching key |
| `server.tls.reload_interval_secs` | `60` | file check interval (≥ 1) |
| `server.tls.custom_domain_cert_file` | `…/ssl-certificates/custom-domain.crt` | panel domain pair (both keys go together, absolute paths) |
| `server.tls.custom_domain_key_file` | `…/ssl-certificates/custom-domain.key` | same |
| `app.acme_directory_url` | `https://acme-v02.api.letsencrypt.org/directory` | production ACME directory (HTTPS required) |
| `app.acme_staging_directory_url` | `https://acme-staging-v02.api.letsencrypt.org/directory` | dry-run directory; empty: no dry run |

The `server.tls.*` keys are only checked if `server.plain_http` is empty (native HTTPS, the default). The details of each
parameter are in [../configuration/configuration.md](../configuration/configuration.md).

Settings in the database (`config` table): `le_private_key`, `custom_domain`, `custom_domain_certificate`,
`acmedns_enabled`, `acmedns_zone`, `acmedns_ns`, `acmedns_addresses`.

Daily task `wpanelctl lets-encrypt:renew:certificates --delay=true` (cron 05:15, `wpanel` account), in
this order: random wait of 0 to 60 minutes (`--delay`), `RenewAll`, ACME-DNS cleanup, `customdomain.Renew` and
`CheckExpiry`, `CheckImportedExpiry`. A failure for a site becomes a notification and does not change the exit
code; a database or notification error gives code 1. A successful pass is recorded by
`taskstate.Succeeded(…, taskstate.Certificates, …)`.

Other `wpanelctl` commands (details in [../api/cli.md](../api/cli.md)):

```sh
wpanelctl lets-encrypt:install:certificate --domainName=www.domain.com --subjectAlternativeName=domain1.com,www.domain1.com
wpanelctl site:install:certificate --domainName=www.domain.com --privateKey=/path/to/private.key --certificate=/path/to/certificate.crt --certificateChain=/path/to/chain.crt
wpanelctl lets-encrypt:install:custom-domain:certificate --domainName=panel.domain.com
```

API routes: `GET|POST /sites/{site}/certificates`, `GET|PATCH|DELETE /sites/{site}/certificates/{cert}`,
`POST /sites/{site}/certificates/{cert}/actions` (`renew`); see [../api/rest-api.md](../api/rest-api.md).
The API does not issue certificates through DNS-01 (it renews a certificate issued through ACME-DNS).

## 7. Known limitations

Open or accepted limitations are kept in [limits-and-findings.md](../development/limits-and-findings.md):
L48 (real renewal never observed), L49 (supported challenges), L51 (`site:install:certificate` reads the
files as `wpanel`), L90 (panel domain on port 8443), L129 (self-signed certificate at installation),
L211 (manual DNS-01 renewal of a wildcard), L216 (imported panel domain certificate never renewed),
L223 (HTTP-01 for the panel domain), L289 and L290 (ACME-DNS not yet tested with a real delegation).

Points noted in the code:

- `customdomain.publish` writes the key then the certificate in two separate writes; if the periodic check of
  `tlsconf` falls between the two, the pair is refused and the old one keeps being served until the next check.
- `acmedns.Service.CheckCNAME` ignores a database write error for the check result.
