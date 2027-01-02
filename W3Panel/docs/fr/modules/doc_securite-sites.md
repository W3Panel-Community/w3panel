# Sécurité des sites et du serveur : paquets internes

[English](../../en/modules/site-security.md) · **Français**

Ce document décrit les paquets Go qui protègent les sites et le serveur : pare-feu applicatif (`internal/waf`), pare-feu réseau UFW (`internal/firewall`), protection des connexions (`internal/loginprotection`), antivirus (`internal/antivirus`, `internal/clamrelay`), protections d'un site dans son vhost (`internal/sitesecurity`, `internal/htpasswd`) et administration de la machine (`internal/hostadmin`).

Le modèle de sécurité transverse (comptes, sudo, `w3panel-root`, confinement) est dans [doc_securite.md](../securite/doc_securite.md). Les commandes root citées ici (`system.Ufw…`, `system.ClamAV…`, `system.NginxModules…`) sont décrites dans [doc_systeme-root.md](doc_systeme-root.md). Les routes d'API sont dans [doc_api-rest.md](../api/doc_api-rest.md).

## Sommaire

1. [Principes communs](#1-principes-communs)
2. [internal/waf : pare-feu applicatif](#2-internalwaf--pare-feu-applicatif-modsecurity-et-owasp-crs)
3. [internal/firewall : pare-feu réseau UFW](#3-internalfirewall--pare-feu-réseau-ufw)
4. [internal/loginprotection : protection des connexions](#4-internalloginprotection--protection-des-connexions)
5. [internal/antivirus : ClamAV](#5-internalantivirus--antivirus-clamav)
6. [internal/clamrelay : relais vers le démon ClamAV](#6-internalclamrelay--relais-vers-le-démon-clamav)
7. [internal/sitesecurity : protections dans le vhost](#7-internalsitesecurity--protections-dun-site-dans-son-vhost)
8. [internal/htpasswd : hachage des mots de passe nginx](#8-internalhtpasswd--hachage-des-mots-de-passe-nginx)
9. [internal/hostadmin : machine et authentification HTTP du panneau](#9-internalhostadmin--administration-de-la-machine-et-authentification-http-du-panneau)
10. [Points à vérifier](#10-points-à-vérifier)

## 1. Principes communs

Ces paquets suivent les mêmes règles :

- **Appliquer d'abord, enregistrer ensuite.** La base n'est modifiée qu'après une application réussie sur le serveur (`nginx -t`, `sshd -t`, `ufw`). En cas de refus, l'état précédent est remis à partir de la base. Exemples : `waf.Service.Apply`, `firewall.Service.transition`, `sitesecurity.Service.SaveBasicAuth`.
- **Aucune valeur libre dans une configuration.** Toute valeur écrite dans nginx, UFW, sshd ou ProFTPD est contrôlée par une liste fermée ou une expression régulière : adresses lues par `net/netip`, numéros de règles bornés, chemins en liste blanche de caractères.
- **Le panneau n'écrit pas en root lui-même.** Il passe par `system.Runner` et des commandes construites par `internal/system` (programme `w3panel-root` ou script de `packaging/libexec/`), qui revalident les arguments.
- **Verrou nginx.** Toute séquence « écrire, `nginx -t`, recharger » prend `system.LockNginx` (fichier `/var/lib/w3panel/nginx.lock`), partagé avec `w3panel-nginx-modules`.
- **Messages d'erreur en anglais**, traduits par le catalogue du panneau (`internal/i18n`).

Les services sont créés dans `internal/services/services.go` (`services.New`) :

```go
s.Cloudflare = &sitesecurity.Cloudflare{Run: run}
s.SiteSecurity = &sitesecurity.Service{Ops: s.Ops, Now: time.Now, Cloudflare: s.Cloudflare}
s.WAF = &waf.Service{DB: db, Run: run, Ops: s.Ops, Now: time.Now}
s.Firewall = &firewall.Service{DB: db, Run: run, Now: time.Now, PanelPort: ListenPort(cfg.Server.Listen), CloudflareRanges: s.Cloudflare.Ranges}
s.Cloudflare.AfterUpdate = s.Firewall.SyncCloudflare
s.Host = &hostadmin.Service{Run: run, PHPDir: "/etc/php", PostgreSQLDir: "/etc/postgresql", BasicAuthFile: cfg.App.BasicAuthFile}
```

## 2. internal/waf : pare-feu applicatif (ModSecurity et OWASP CRS)

### Rôle

Tenir les réglages du pare-feu applicatif de chaque site, écrire sa configuration ModSecurity, faire inclure cette configuration par le vhost, lire les événements. Le module ModSecurity de nginx et la bibliothèque viennent de la distribution (paquets `libnginx-mod-http-modsecurity` et `libmodsecurity3t64`). Les règles OWASP CRS sont livrées par le paquet W3Panel.

### Fichiers

| Fichier | Contenu |
|---|---|
| `internal/waf/waf.go` | types `Mode`, `Profile`, `Exclusion`, `Settings`, `Status` ; `Validate`, `ParseRuleID`, `Render` ; `Service` (`Get`, `ServerStatus`, `Apply`) |
| `internal/waf/global.go` | réglages du serveur : `Global`, `GetGlobal`, `SaveGlobal`, `SetDefaultMode`, `RenderSettings`, `ApplyDefault`, `RecordProfile`, `RecordDefaultMode`, `LastDefaultModeError` |
| `internal/waf/events.go` | journal d'audit JSON : `Event`, `RuleHit`, `ParseEvents`, `Service.Events` |
| `internal/waf/access.go` | `CanManage` : rôles qui peuvent régler le pare-feu d'un site |
| `packaging/waf/` | règles livrées : `conf/` (fichiers de configuration), `sources/` (archives CRS 4.30.0 et extensions WordPress, Nextcloud, Drupal), `versions` (versions et empreintes SHA-256), `stage-rules.sh` (copie dans le paquet), `check-rules.sh` |
| `packaging/libexec/w3panel-nginx-modules` | script root : `sync`, `disable`, `status`, `audit <domaine>` |

### Types et valeurs

| Type | Valeurs |
|---|---|
| `Mode` | `ModeOff` (`off`), `ModeDetection` (`detection`, `SecRuleEngine DetectionOnly`), `ModeBlocking` (`blocking`, `SecRuleEngine On`) |
| `Profile` | `ProfileNone`, `ProfileWordPress`, `ProfileNextcloud`, `ProfileDrupal` : extension d'exclusion de CRS activée pour le site |
| `Exclusion` | `RuleID` (règle retirée), `Path` (vide : tout le site ; sinon préfixe d'URL), `Note` |

Bornes (`waf.go`) : `MaxExclusions = 200`, `MaxPathLength = 255`, `MaxNoteLength = 255`. Une règle excluable est une règle de CRS (900000 à 999999) ou de la configuration de base (200000 à 200007) : `validRuleID`. Les règles de W3Panel (10000 à 10099, `packaging/waf/conf`) et les règles d'évaluation des scores ne s'excluent pas. Les règles écrites pour un site commencent au numéro `firstRuleID = 11000` ; la règle 10999 (`mcpRuleID`) est celle de l'accès MCP.

### Configuration écrite pour un site

`waf.Render(clé, réglages)` produit le fichier `/etc/nginx/modsecurity/sites/<clé>.conf` (`system.WAFSiteFile`). La clé est `site.FileKey()` : le compte du site, ou le domaine pour un site non migré. Exemple pour un site WordPress en blocage avec une exclusion :

```nginx
# Écrit par W3Panel : pare-feu applicatif de exemple (mode blocking). Ne pas modifier :
# réécrit à chaque changement de ses réglages dans le panneau.
modsecurity on;
modsecurity_rules '
  SecRuleEngine On
  SecAuditLog /var/log/w3panel/modsecurity/exemple.log
  SecAction "id:11000,phase:1,pass,nolog,t:none,setvar:tx.wordpress-rule-exclusions-plugin_enabled=1"
  SecRule REQUEST_FILENAME "@beginsWith /wp-admin/" "id:11001,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=942100"
';
```

Le vhost n'inclut pas ce fichier directement. Il inclut sa copie `/etc/nginx/modsecurity/active/<clé>.conf`, tenue à jour par `w3panel-nginx-modules sync` : copie du fichier du site si le module et les règles sont chargés, sinon un commentaire (le site est alors servi sans analyse et nginx démarre toujours). Le drapeau `vhost.Site.WAF` (`internal/vhost/vhost.go`) ajoute l'inclusion.

**Accès MCP par le domaine du site** (`Settings.MCPDomain`, lu dans `w3panel_site_mcp_domain`) : une règle de plus coupe l'analyse de l'adresse exacte `/mcp`, où un assistant envoie du PHP et du SQL. Ce n'est pas un réglage du pare-feu : `Apply` la garde, `SetMCPDomain` l'écrit ou la retire ([doc_modules-optionnels.md](doc_modules-optionnels.md) §7). `w3panel-root file write` n'admet que cette ligne exacte (`wafRuleRes`, `internal/rootop/filecheck.go`).

```nginx
  SecRule REQUEST_FILENAME "@streq /mcp" "id:10999,phase:1,pass,nolog,t:none,ctl:ruleEngine=Off,ctl:requestBodyAccess=Off"
```

### Chargement des règles

`w3panel-nginx-modules sync` écrit `/etc/nginx/conf.d/w3panel-modsecurity.conf` (contexte http). Ce fichier charge `/usr/share/w3panel/waf/main.conf` avec `modsecurity off`, seulement si le module est chargé **et** qu'au moins un site est analysé. Sans site analysé, les règles ne sont pas chargées (environ 35 Mo de mémoire épargnés pour nginx). `main.conf` inclut dans l'ordre :

```nginx
Include /usr/share/w3panel/waf/modsecurity.conf
Include /usr/share/w3panel/waf/crs-setup.conf
Include /etc/nginx/modsecurity/settings.conf
Include /usr/share/w3panel/waf/plugins.conf
Include /usr/share/w3panel/waf/crs/plugins/*-config.conf
Include /usr/share/w3panel/waf/crs/plugins/*-before.conf
Include /usr/share/w3panel/waf/crs/rules/*.conf
Include /usr/share/w3panel/waf/crs/plugins/*-after.conf
```

Si `nginx -t` refuse les règles, le script les retire : nginx tourne alors sans pare-feu applicatif. Il est relancé après chaque passage de dpkg (`/etc/apt/apt.conf.d/90w3panel-nginx-modules`).

### Application : `Service.Apply`

`Apply(ctx, site, next)` :

1. `Validate(next)`, puis lecture des réglages actuels (`Get`).
2. **Activation ou changement** (`enable`) : `Render`, statut du module (`ServerStatus`, sinon `ErrUnavailable`), écriture du fichier du site (root, 0644), `NginxModulesSync`, contrôle que les règles sont chargées. Pour une activation, le vhost est ensuite réécrit avec `WAF = true` (`siteops.Ops.VhostSite` puis `ApplyVhost`).
3. **Coupure** (`disable`) : vhost réécrit sans l'inclusion, fichier du site retiré, `NginxModulesSync`.
4. Toute erreur appelle `restore` : le fichier d'avant est rendu depuis les réglages enregistrés (ou retiré si le site était coupé), puis `sync` est relancé.
5. `save` enregistre en une transaction. Un site coupé sans profil ni exclusion n'a plus de ligne ; sinon la ligne est gardée en mode `off` pour conserver profil et exclusions.

`ServerStatus` lit la ligne de `w3panel-nginx-modules status` : `Loaded` si elle commence par `loaded `, `Rules` si elle contient ` crs=`.

### Réglages du serveur (`global.go`)

Clés de la table `config` :

| Clé | Valeurs permises | Défaut |
|---|---|---|
| `waf_paranoia_level` | `ParanoiaChoices` : 1 à 4 | 1 |
| `waf_inbound_threshold` | `InboundChoices` : 5, 7, 10, 15, 20, 25, 50, 100 | 5 |
| `waf_outbound_threshold` | `OutboundChoices` : 4, 5, 7, 10, 15, 20, 25, 50, 100 | 4 |
| `waf_default_mode` | `off` ou `detection` (jamais `blocking` d'office) | `off` |
| `waf_default_mode_last_error` | JSON `DefaultModeError` `{site, error, time}` : dernier échec du mode des nouveaux sites | absente |

Une valeur absente ou invalide vaut la valeur par défaut (`GetGlobal`). `SaveGlobal` réécrit `/etc/nginx/modsecurity/settings.conf` (`RenderSettings` : règles 900000 et 900110 de CRS) sous le verrou nginx, lance `nginx -t`, recharge nginx, et remet l'ancien fichier en cas de refus.

À la création d'un site (`internal/sitecreate`) :

- `ApplyDefault` applique le mode des nouveaux sites, avec le profil déduit de l'application (`ProfileFor` : `wordpress` et `woocommerce` → WordPress, `nextcloud`, `drupal`). Un échec ne fait pas échouer la création : `RecordDefaultMode` garde l'erreur, affichée dans Protection › New Sites.
- `RecordProfile` enregistre seulement le profil (mode `off`) pour une application connue.

### Événements (`events.go`)

`Service.Events(ctx, clé)` lance `w3panel-nginx-modules audit <clé>`, qui rend la fin du journal JSON `/var/log/w3panel/modsecurity/<clé>.log` (1 Mo au plus, journal tourné de la veille compris ; dossier fermé aux comptes des sites). `ParseEvents` garde les `MaxEvents = 100` dernières transactions, la plus récente d'abord, et coupe chaque texte à 500 octets (`clip`). Les règles d'évaluation (949110, 959100, 980130, 980140, 980170) ne sont pas listées : 949110 donne le score (`Event.Score`).

`Event.VisitorIP(plages)` rend l'adresse du visiteur. Si l'adresse du journal est celle d'une plage Cloudflare, l'en-tête `CF-Connecting-IP` est utilisé, et seulement dans ce cas.

### Droits

`CanManage(ctx, db, rôle)` permet le réglage d'un site aux rôles administrateur, gestionnaire de sites et client, sur les sites auxquels ils ont accès (`site.Repo.CanAccess`, contrôlé à part). Les réglages du serveur restent réservés à l'administrateur (`internal/panel/wafadmin.go`).

### Points d'entrée

| Entrée | Fichier |
|---|---|
| Panneau, onglet du site : `GET/POST /site/{domainName}/firewall`, `POST …/firewall/exclusion/delete`, `POST …/firewall/block-ip` | `internal/panel/sitewaf.go` |
| Panneau, pages Protection du site : `/site/{domainName}/protection/modsecurity`, `…/events` | `internal/panel/protection.go` |
| Panneau, serveur : `/application-firewall`, `/protection`, `/protection/{modsecurity,new-sites,sites}` | `internal/panel/wafadmin.go` |
| API : `GET/PATCH /sites/{site}/security/firewall` | `internal/api/routes/siteprotect.go` |
| wpanelctl : `waf:status`, `waf:mode --domainName --mode [--profile]` | `internal/cli/waf.go` |

Tables : `w3panel_site_waf` et `w3panel_site_waf_exclusion` (migration `internal/store/sql/0012_site_waf.sql`), détaillées dans [doc_modele-donnees.md](../donnees/doc_modele-donnees.md). Limites connues : L229 à L232, L259, L260, L275 de [doc_limites-et-constats.md](../developpement/doc_limites-et-constats.md).

## 3. internal/firewall : pare-feu réseau UFW

### Rôle

Gérer les règles UFW depuis Sécurité > Pare-feu réseau. La table `firewall_rule` est la source de vérité. Chaque modification est appliquée à UFW **par différence**, sans `ufw reset`.

### Types

| Type ou valeur | Rôle |
|---|---|
| `Rule` | `ID`, `PortRange` (« 22 » ou « 49152-65534 »), `Source` (adresse ou réseau littéral), `Description` |
| `Types` | préréglages du formulaire : 22 SSH/SFTP, 20-21 FTP, 49152-65534 ports passifs de ProFTPD, 9200, 3306, 80, 443, 8443 W3Panel, 53 DNS (ACME-DNS), 2121 FTP en clair, Custom |
| `Service` | `DB`, `Run`, `Now`, `PanelPort` (0 : 8443), `SSHConfig` ("" : `/etc/ssh/sshd_config`), `CloudflareRanges`, verrou interne `mu` |
| `LockoutError` | modification refusée par le garde-fou (`guard.go`) |
| `FTPPorts` | ports du FTP non ouverts, pour les avertissements du panneau (`ftpports.go`) |

À l'installation, la base contient huit règles : 22, 80, 443 et 8443, en IPv4 et en IPv6 (`internal/store/sql/0001_base_seed.sql`). UFW est installé mais pas activé ; la première modification depuis le panneau l'active avec ces règles (L150, L171).

### Contrôles de saisie

- `NormalizePortRange` retire les espaces et les zéros de tête. `ValidPortRange` exige 1 à 65535, en ordre croissant.
- `NormalizeSource` accepte une adresse ou un réseau littéral (forme canonique, réseau masqué). Sont refusés : zone IPv6, IPv4 dans IPv6, nom d'hôte.
- `Validate(*Rule)` rend des `Violations` par champ.
- `system.UfwAllow` revalide protocole, source et ports avant de construire `w3panel-root firewall allow|check|delete|status|enable|disable`.

### Application (`firewall.go`)

```text
Add / Update / Delete
  └─ dryRun (ufw --dry-run allow), refus d'un doublon (ErrDuplicate)
  └─ change : liste actuelle → liste prévue
       └─ transition
            ├─ guard : port SSH ou du panneau fermé ? → LockoutError, rien n'est lancé
            ├─ apply(avant, après) : ajout de toutes les règles prévues, UDP 443,
            │    puis retrait des règles disparues, puis « ufw enable » si inactif ;
            │    liste vide : « ufw disable » d'abord, puis retraits
            ├─ écriture de la base (DB.InTx)
            └─ échec d'UFW ou de la base : apply(après, avant) pour revenir
```

Passé le garde-fou, l'application, l'écriture de la base et le retour arrière ne dépendent plus de la requête (`system.UndoContext`, 5 minutes chacun pour l'aller et le retour) : fermer le navigateur en cours de route ne laisse plus UFW entre deux listes de règles. Un retour arrière manqué est dit dans l'erreur.

Ajouter avant de retirer garantit qu'aucun état intermédiaire n'est plus fermé que l'état de départ ou d'arrivée. Une règle ajoutée à la main dans UFW n'est jamais effacée par le panneau (L219).

Cas particuliers :

- Une règle dont la plage commence par `20-` (FTP) ajoute aussi les ports passifs `49152-65534` avec la même source. `Delete` les retire si aucune autre règle FTP de cette source ne reste.
- Une règle du port 53 (`DNSPort`) est posée en TCP et en UDP.
- Tant que le filtrage Cloudflare est coupé, UDP 443 (HTTP/3) est ouvert à tous.

### Garde-fou (`guard.go`)

`guard(actuelles, prévues, from)` refuse une modification qui :

- ferme à toute adresse le port du panneau ou un port SSH qui était ouvert. Les ports SSH sont lus par `SSHPorts` dans les lignes `Port` de `sshd_config` et de `sshd_config.d/*.conf` ; 22 par défaut ;
- ferme le port du panneau à l'adresse de l'administrateur qui fait la modification (`from`, sauf boucle locale).

Une liste vide vaut « tout ouvert » (UFW désactivé).

### Filtrage « HTTP et HTTPS depuis Cloudflare seulement »

Option du serveur entier, clé `config` `firewall_cloudflare_only` (« 1 »). Quand elle est active, `Effective(règles, plages)` remplace chaque règle 80 ou 443 ouverte à tous (`Rule.Restricted`) par une règle par plage Cloudflare de la même famille, et ferme UDP 443. La base garde les règles saisies. `SetCloudflareOnly` refuse l'activation sans plages connues (`ErrCloudflareRangesMissing`). `SyncCloudflare(précédentes)` est appelé par `sitesecurity.Cloudflare.AfterUpdate` quand les plages changent. Événement d'audit : `FIREWALL_CLOUDFLARE_ONLY_UPDATE`.

### Ports du FTP (`ftpports.go`)

`FTPPortsNeeded(plain)` rend `21` et `49152-65534` (FTPS), ou `2121` et `49152-65534` (FTP en clair). `MissingPorts` liste les ports qu'aucune règle ouverte à tous ne couvre. `FTPPorts.Blocked` alimente les avertissements de Paramètres > SSH / FTP et de Sécurité > Pare-feu réseau (L303).

### Points d'entrée

- Panneau : `GET /admin/firewall`, `POST /admin/firewall/cloudflare`, `GET/POST /admin/firewall/rule/add`, `…/rule/edit/{id}`, `POST …/rule/delete/{id}` (`internal/panel/adminsecurity.go`).
- Événements d'audit : `FIREWALL_RULE_CREATE`, `FIREWALL_RULE_UPDATE`, `FIREWALL_RULE_DELETE`.

## 4. internal/loginprotection : protection des connexions

Le limiteur de connexion du panneau et ses réglages (Sécurité > Login Protection) sont décrits dans [docs/fr/securite/doc_securite.md](../securite/doc_securite.md). Cette section donne l'organisation du paquet.

### Fichiers et types

| Fichier | Éléments |
|---|---|
| `loginprotection.go` | `Panel` (`Attempts`, `WindowMinutes`, `BlockMinutes`, défaut `DefaultPanel` = 5 en 15 min, blocage 60 min), `LoadPanel`, `SavePanel`, `Panel.Apply(*auth.Limiter)` ; exceptions : `Exception`, `ParseAddress`, `ParseNote`, `LoadExceptions`, `SaveExceptions`, `AddException`, `RemoveException`, `UpdateExceptions`, `Covers` ; `Set` (exceptions en mémoire du panneau) ; `Load` (démarrage) |
| `ssh.go` | `SSH` (`Enabled`, `MaxAuthTries`, `PenaltyMinutes`, `MaxMinutes`, défaut `DefaultSSH` = 4, 5, 60), `LoadSSH`, `SaveSSH`, `ApplySSH`, `ClearSSHPenalties`, `ReadSSHEffective`, `SSH.Matches`, `ReadSSHBlocks`, `ParseSSHPenalties` |
| `ftp.go` | `FTP` (`Enabled`, `Attempts`, `WindowMinutes`, `BlockMinutes`, défaut `DefaultFTP` = 5, 10, 60), `LoadFTP`, `SaveFTP`, `ApplyFTP`, `ReadFTPBans`, `ParseFTPBans`, `PermitFTP` |

### Stockage

Table `config`, valeurs JSON, sans migration : `loginprotection.panel`, `loginprotection.ssh`, `loginprotection.ftp`, `loginprotection.exceptions`. Une clé absente vaut les valeurs par défaut. Une valeur illisible ou hors bornes aussi, avec une erreur que l'appelant journalise : le panneau n'est jamais laissé sans limite.

### Interactions

- **Démarrage du panneau** (`internal/app/app.go`) : `auth.NewLimiter()` et un `loginprotection.Set` sont créés, puis `loginprotection.Load` applique les réglages au limiteur et charge les exceptions. `account.Service.Exempt` interroge le `Set` à chaque tentative de connexion. Le plafond de 50 échecs par compte est fixe (`loginUserMax` dans `internal/account/account.go`).
- **SSH et FTP** : les commandes viennent de `system.SSHDLimits`, `system.SSHDClearPenalties` et des commandes ProFTPD de `internal/system`, exécutées par `w3panel-root sshd …` et `w3panel-root proftpd …`.
- **Boucle locale** : elle n'est jamais une exception, car tous les sites du serveur partagent `127.0.0.1`. `AddException` refait le contrôle de `ParseAddress` (`CheckException`), et « Débloquer et ajouter aux exceptions » est refusé avant de débloquer quoi que ce soit ; `w3panel-root` refuse aussi ces adresses (`ParseExemptList`).
- **Écriture des exceptions** : `UpdateExceptions` sérialise lecture, changement et écriture par un verrou du processus (`editMu`).
- **Panneau** : `internal/panel/loginprotection.go`, pages sous `/admin/security/login-protection`.
- **wpanelctl** : `login-protection:apply` (`internal/cli/loginprotection.go`), lancé par `w3panel-setup`.

## 5. internal/antivirus : antivirus ClamAV

### Rôle

Antivirus des sites, **désactivé par défaut** : rien n'est installé tant que l'administrateur ne l'active pas dans Sécurité > ClamAV. Le travail root est fait par `packaging/libexec/w3panel-clamav`, qui n'accepte qu'une liste fermée d'actions. Le mode est mémorisé côté root dans `/var/lib/w3panel/clamav/mode` et relu par `w3panel-clamav info`.

### Fichiers

| Fichier | Rôle | Éléments principaux |
|---|---|---|
| `antivirus.go` | état, activation, mode, signatures web | `Info`, `ParseInfo`, `Service` (`Info`, `Status`, `Enable`, `Disable`, `Remove`, `SetLMD`, `UpdateLMD`), `Memory`, `ReadMemory`, `Refusal` |
| `scan.go` | analyses des sites | `Scanner` (`Queue`, `Scan`), `Options`, `Summary`, `SiteDirs`, `ParseExclusions`, `Exclusions`, `SetExclusions` |
| `wordpress.go` | cœur de WordPress comparé aux empreintes officielles | `WPSignature = "WordPress.ModifiedCoreFile"`, `checkWordPress` (`wp core verify-checksums` sous le compte du site) |
| `quarantine.go` | actions manuelles sur une détection | `Quarantine.Handle` (`quarantine`, `restore`, `delete`, `ignore`), `Quarantine.Purge` (copies de plus de 30 jours) |
| `report.go` | lecture pour les pages | `ScanRow`, `Finding`, `SiteLast`, `SiteScans`, `SiteFindings`, `LastScans`, `OpenFindings`, `Scanner.RecoverInterrupted` |
| `upload.go` | envois du gestionnaire de fichiers | `UploadScanner.Scan`, `ScanUpload` ; socket `DaemonSocket = "/run/w3panel-clamav/clamd.sock"` |

### Modes

| Mode | Effet |
|---|---|
| `off` (`ModeOff`) | démon et mise à jour des signatures arrêtés ; paquets gardés après `Disable` |
| `on-demand` (`ModeOnDemand`) | signatures tenues à jour ; démon chargé seulement pendant les analyses programmées (`w3panel-clamav daemon start|stop`) |
| `permanent` (`ModePermanent`) | démon toujours chargé ; les envois FTP sont aussi analysés par `mod_clamav` de ProFTPD |

`Enable` refuse le mode permanent sous `PermanentMinMemory` (3 Gio) sans confirmation (`ErrLowMemory`), et refuse toute action pendant une opération en cours (`ErrBusy`). ClamAV absent : l'installation est lancée dans une unité systemd transitoire, suivie par `Status`. `Job` est le type `phpversions.Job` : même format d'état que l'installation des versions de PHP.

### Analyses (`scan.go`)

Les analyses sont lancées par `wpanelctl antivirus:scan` (`internal/cli/antivirus.go`), sous le compte `wpanel`, depuis `packaging/cron/w3panel` :

```text
30 1 * * 1-6 wpanel /usr/bin/wpanelctl antivirus:scan            # incrémentale
30 1 * * 0   wpanel /usr/bin/wpanelctl antivirus:scan --full     # complète le dimanche
*/5 * * * *  wpanel /usr/bin/wpanelctl antivirus:scan --queued   # demandes du panneau
10 1 * * *   wpanel /usr/bin/wpanelctl antivirus:signatures:update
50 3 * * *   wpanel /usr/bin/wpanelctl antivirus:quarantine:purge
```

Pour chaque site, `Scanner.scanSite` :

1. liste les fichiers de `htdocs` et `tmp` (`SiteDirs`) sous l'identité du site (`system.ClamAVListFiles`, `find -P -xdev`), sans les exclusions du site. En incrémental, seuls les fichiers dont mtime ou ctime suit la dernière analyse réussie sont gardés. Les fichiers de plus de `DefaultMaxFileSize` (25 Mio) sont comptés comme non analysés ;
2. fait analyser ces fichiers par le démon, sous l'identité du site (`clamdscan --fdpass`). Le démon ne reçoit aucun droit sur `/home` ;
3. pour un site PHP, compare le cœur de WordPress à ses empreintes ;
4. enregistre les détections, en mettant à jour une détection ouverte de même fichier et même signature, puis envoie une notification critique (`internal/notify`).

Rien n'est supprimé ni déplacé automatiquement : la quarantaine est une action manuelle. En mode `on-demand`, sous 1,2 Gio de mémoire disponible (`DaemonMemory`), les analyses sont reportées (`ErrPostponed`).

États d'une analyse : `queued`, `running`, `clean`, `infected`, `error`, `postponed`. États d'une détection : `detected`, `quarantined`, `restored`, `deleted`, `ignored`. Exclusions d'un site : 20 au plus, chemins relatifs commençant par `htdocs/` ou `tmp/` (`exclusionRe`).

### Envois du gestionnaire de fichiers (`upload.go`)

Le contenu est analysé avant écriture, par `clamdscan` lancé sous l'identité du site, en flux (INSTREAM). L'analyse n'a lieu que si le démon tourne. Démon arrêté, fichier de plus de `UploadMaxScan` (25 Mio) ou erreur d'analyse : l'envoi est accepté, non analysé, et noté dans le journal du panneau (`SkipDaemon`, `SkipTooLarge`, `SkipError`). Un fichier détecté est refusé et journalisé (`ANTIVIRUS_UPLOAD_BLOCKED`).

### Données et événements

Tables `antivirus_scan`, `antivirus_finding`, `antivirus_site` (migrations `0024_antivirus.sql` et `0025_antivirus_quarantine.sql` : colonnes `quarantine_id` et `sha256`), toutes en `ON DELETE CASCADE` sur `site`. Événements d'audit : `ANTIVIRUS_ENABLE`, `ANTIVIRUS_MODE`, `ANTIVIRUS_DISABLE`, `ANTIVIRUS_REMOVE`, `ANTIVIRUS_LMD`, `ANTIVIRUS_SCAN_REQUEST`, `ANTIVIRUS_EXCLUSIONS`, `ANTIVIRUS_UPLOAD_BLOCKED`, et ceux de `ActionEvents` pour la quarantaine.

### Points d'entrée

- Panneau, administrateur : `GET /admin/security/clamav`, `GET …/status`, `POST …/enable|disable|remove|lmd` (`internal/panel/antivirus.go`).
- Panneau, site : `GET /site/{domainName}/protection/antivirus`, `POST …/scan`, `POST …/exclusions`, `POST …/findings/{id}/{action}` (`internal/panel/antivirus_site.go`).
- wpanelctl : `antivirus:scan [--domainName] [--full] [--queued]`, `antivirus:status`, `antivirus:quarantine:purge`, `antivirus:signatures:update`.

Limites connues : L295 à L298, L300, L350.

## 6. internal/clamrelay : relais vers le démon ClamAV

### Rôle

Les analyses tournent sous le compte de chaque site. Le socket du démon devrait donc être ouvert à tous les sites, mais clamd ne sait pas refuser une commande : un site pourrait envoyer `SHUTDOWN` ou `RELOAD`. Le démon écoute donc sur un socket réservé à son compte (`/run/w3panel-clamd/clamd.sock`). Ce relais, lancé sous le même compte, écoute sur le socket ouvert au groupe `w3panel-sites` et ne transmet que les commandes d'analyse.

### Lancement

Sous-commande `w3panel clamav-relay` (`clamavRelay` dans `cmd/w3panel/main.go`), unité `packaging/systemd/w3panel-clamav-relay.service` (`User=clamav`, `Group=w3panel-sites`) :

```sh
/usr/bin/w3panel clamav-relay --listen /run/w3panel-clamav/clamd.sock --group w3panel-sites --upstream /run/w3panel-clamd/clamd.sock
```

Le démon lui-même est l'unité `w3panel-clamd.service` (`/usr/sbin/clamd --config-file=/etc/w3panel/clamav/clamd.conf`).

### Fonctionnement

| Élément | Valeur |
|---|---|
| Commandes transmises (`Allowed`) | `PING`, `VERSION`, `VERSIONCOMMANDS`, `INSTREAM`, `FILDES`, `IDSESSION`, `END` |
| Autres commandes | réponse `COMMAND NOT ALLOWED` (`Refused`), connexion fermée, rien n'est envoyé au démon |
| Démon injoignable | réponse `DAEMON UNAVAILABLE` (`Unavailable`) |
| Connexions simultanées | `Relay.MaxConns` (0 : 32) ; les suivantes attendent |
| Connexions par compte | `Relay.MaxPerUID` (0 : 4), compte lu par `SO_PEERCRED` (`peerUID`) ; au-delà : `TOO MANY CONNECTIONS` |
| Délais | 5 min d'attente de la commande suivante (`idleTimeout`), 2 min pour finir une commande commencée (`commandTimeout`) |
| Tailles | commande de 64 octets au plus, bloc INSTREAM de 32 Mio au plus ; un seul descripteur `FILDES` en attente (`maxPendingFDs`) |

Le relais parle le protocole de clamd : commandes préfixées par `z` (fin par un octet nul) ou `n` (fin de ligne), blocs INSTREAM « longueur sur 4 octets, données », descripteur passé par `SCM_RIGHTS` pour `FILDES`. Les réponses du démon sont recopiées telles quelles.

Fonctions exportées : `Listen(chemin, groupe)` (socket en 0660, ancien socket retiré, erreur si le chemin existe et n'est pas un socket) et `Relay.Serve(ctx, écouteur)`.

## 7. internal/sitesecurity : protections d'un site dans son vhost

### Rôle

Écrire dans le vhost d'un site les protections réglées site par site : authentification HTTP (basic auth), « Cloudflare seulement », adresses et robots bloqués, limite des tentatives de connexion. Le paquet tient aussi la liste des plages Cloudflare connues de nginx.

Toutes les opérations suivent le même ordre : contrôle de la saisie, application du vhost par `siteops.Ops.ApplyVhost` (`nginx -t`, retour arrière), puis base.

### Fichiers et fonctions

| Fichier | Éléments |
|---|---|
| `sitesecurity.go` | `Service` (`Ops`, `Now`, `Cloudflare`) ; basic auth : `GetBasicAuth`, `SaveBasicAuth`, `CheckBasicAuth`, `RewriteBasicAuth` ; `SetCloudflareOnly` ; listes : `List`, `Add`, `Delete` avec `BlockedIPs` (table `blocked_ip`, colonne `ip`) et `BlockedBots` (table `blocked_bot`, colonne `name`) ; contrôles `NormalizeAddress`, `NormalizeAllowList`, `ValidBotName` |
| `loginlimit.go` | `LoginLimit` (`Enabled`, `Path`, `Attempts`), `GetLoginLimit`, `SaveLoginLimit`, `CheckLoginLimit`, `NormalizeLoginPath` ; `DefaultLoginAttempts = 5`, `WordPressLoginPath = "/wp-login.php"` |
| `cloudflare.go` | `Cloudflare` (`Update`, `Ranges`, `Ready`, `UpdatedAt`), `RangesCache`, `RealIPContent`, `GeoContent` |

### Contrôles

- **Adresse bloquée** : adresse seule, sans plage (`NormalizeAddress`). Le vhost compare des chaînes : une plage n'y bloquerait rien.
- **Liste d'adresses permises de la basic auth** : adresses ou réseaux (`NormalizeAllowList`), écrits en directives `allow`.
- **Nom de robot** : `^[A-Za-z0-9][A-Za-z0-9 ._-]*$`, car il est inséré dans l'expression `$http_user_agent ~* (…)` du vhost.
- **Basic auth** : nom sans `:` ni espace, 125 caractères au plus ; mot de passe sans caractère de contrôle. Le mot de passe est haché (`htpasswd.Hash`) dans `/etc/nginx/basic-auth/<clé du site>` et dans la table `basic_auth`. Un mot de passe vide garde l'ancien ; un ancien mot de passe en clair est haché au passage.
- **Limite de connexion** : nginx compte par adresse les POST vers l'adresse de connexion et répond 429 au-delà du nombre permis par minute (bornes `vhost.MinLoginAttempts` et `vhost.MaxLoginAttempts`). Table `w3panel_site_login_limit` (migration `0015_site_login_limit.sql`). La clé est lue dès le bloc `server` (`set $wpanel_login_key …`, `vhost.LoginLimitDirective`), avant les réécritures des locations : un envoi vers une adresse qu'une location réécrit est compté comme les autres (G-481, `TestLoginLimitRendering`). Cette limite ne tient pas compte des exceptions de Login Protection.

### Plages Cloudflare (`cloudflare.go`)

`Cloudflare.Update` télécharge `https://www.cloudflare.com/ips-v4` et `…/ips-v6` (TLS vérifié, délai de 10 s). Toute réponse non 200, vide ou contenant une ligne invalide fait échouer la mise à jour entière. Les plages plus larges que /8 (IPv4) ou /16 (IPv6) sont refusées. Trois fichiers sont écrits dans `/etc/nginx/cloudflare/` :

| Fichier | Contenu | Usage |
|---|---|---|
| `ips` (`CloudflareFile`) | `allow <plage>;` puis `deny all;` | source des plages pour le panneau (`Ranges`, `Ready`) |
| `realip.conf` | `set_real_ip_from <plage>;` puis `real_ip_header CF-Connecting-IP;` | inclus au niveau http : l'adresse du visiteur devient `$remote_addr` pour tous les sites |
| `geo-ranges` | `<plage> 1;` | bloc `geo` de `$wpanel_cloudflare` des sites « Cloudflare seulement » |

Après un changement, nginx est rechargé, puis `AfterUpdate` est appelé : c'est `firewall.Service.SyncCloudflare`. La commande est `wpanelctl cloudflare:update:ips` (`internal/cli/cloudflare.go`). `SetCloudflareOnly` refuse l'activation si la liste est vide et ne peut pas être téléchargée (`ErrCloudflareIPsMissing`). `RangesCache` garde les plages en mémoire pendant un délai (une minute dans `internal/app/app.go`).

### Points d'entrée

- Panneau : `/site/{domainName}/security` et `…/security/blocked/{ip,bot}/{new,delete/{id}}` (`internal/panel/security.go`), `/site/{domainName}/protection/login` (`internal/panel/protection.go`).
- API : `GET/PATCH /sites/{site}/security` (`internal/api/routes/siteprotect.go`, événement `SITE_LOGIN_LIMIT_UPDATE` notamment).

Limites connues : L57, L58, L237.

## 8. internal/htpasswd : hachage des mots de passe nginx

Petit paquet sans dépendance interne. Il produit les fichiers de mots de passe de la basic auth nginx des sites (`/etc/nginx/basic-auth/<clé>`).

| Fonction | Rôle |
|---|---|
| `Hash(motDePasse)` | SHA-512 crypt (`$6$`, 5000 tours), sel aléatoire de 16 caractères |
| `Crypt(motDePasse, réglage)` | crypt(3) SHA-512 pour un réglage `$6$[rounds=N$]sel` (N ramené entre 1000 et 999999999) |
| `IsHash(s)` | la valeur est déjà un hachage `$6$` |
| `Line(utilisateur, hachage)` | ligne `utilisateur:hachage` |

SHA-512 crypt est préféré à bcrypt parce que nginx recalcule le hachage à chaque requête authentifiée, sans cache. Avec SHA-512 crypt, le coût est d'environ 1 ms par requête ; bcrypt coûterait des dizaines de millisecondes. Utilisateurs : `internal/sitesecurity` (écriture) et `internal/hostadmin` (`VerifyLine`).

## 9. internal/hostadmin : administration de la machine et authentification HTTP du panneau

### Rôle

Deux sujets réunis dans un paquet :

1. l'administration de la machine : services, journaux systemd, adresse de ProFTPD, fuseau horaire, redémarrage ;
2. l'authentification HTTP (basic auth) devant tout le panneau.

### Service et services de la machine

`hostadmin.Service` : `Run`, `PHPDir` (`/etc/php`), `PostgreSQLDir` (`/etc/postgresql`), `BasicAuthFile`, `BcryptCost` (0 : 12), `After` (planification, remplacé dans les tests), `LocaltimeFile`, `TimezoneFile`.

| Méthode | Rôle |
|---|---|
| `Units()` | NGINX, MariaDB, ProFTPD, Redis Server, PHP-FPM de chaque version installée (`site.PHPVersions`), PostgreSQL si `/etc/postgresql` existe ; triés par nom |
| `Status(ctx)` | `systemctl is-active` de chaque service |
| `Actions(nom)` | `restart` pour tous ; `reload` pour nginx et `phpX.Y-fpm` (`reloadableRe`) |
| `RestartService`, `ReloadService` | `false` si le nom n'est pas dans `Units` ; `ErrReloadUnsupported` pour un service qui ne se recharge pas |
| `UnitStatus(ctx, nom)` | état d'un seul service |
| `LogUnits()`, `Journal(ctx, unité, lignes)` | journaux de `w3panel`, `w3panel-api`, `w3paneld`, `w3panel-adminer` et des services de `Units` ; sortie coupée à `system.JournalMaxBytes` |
| `SetMasquerade(ctx, ipv4)` | `MasqueradeAddress` dans `proftpd.conf` par `w3panel-root`, puis redémarrage de ProFTPD ; IPv4 seulement (`ValidMasquerade`, L89) |
| `SystemTimezone()`, `SetTimezone(ctx, tz)` | fuseau lu sur `/etc/localtime` puis `/etc/timezone` (alias de UTC ramenés à `UTC`) ; écrit par `timedatectl` |
| `Reboot(log)` | redémarrage planifié dans `RebootDelay` (5 s) : la réponse HTTP part avant |

Événements d'audit : `SERVICE_RESTART`, `MASQUERADE_ADDRESS_UPDATE`, `INSTANCE_TIMEZONE_UPDATE`, `INSTANCE_REBOOT`. Appelants : `internal/panel/admininstance.go`, `internal/api/routes/host.go` (services et `GET /system/logs`), `internal/cli/maintenance.go`.

### Authentification HTTP du panneau

- Fichier : `DefaultBasicAuthFile = "/opt/w3panel/services/nginx/basic-auth/credentials"`, ou `app.basic_auth_file` de `config.toml` (voir [doc_configuration.md](../configuration/doc_configuration.md)).
- `EnableBasicAuth(ctx, utilisateur, motDePasse)` écrit `utilisateur:<bcrypt>` (coût 12) en 0640, sous l'identité du panneau (`system.AsPanel`). `DisableBasicAuth` supprime le fichier. `BasicAuthEnabled` teste sa présence. `ValidateBasicAuth` contrôle la saisie.
- `VerifyLine(ligne, utilisateur, motDePasse)` accepte bcrypt (`$2y$`, `$2a$`, `$2b$`) et SHA-512 crypt (`$6$`) ; l'identifiant est comparé en temps constant. `HeaderDigest` sert de clé au cache des en-têtes déjà vérifiés.
- Le contrôle de chaque requête est fait par `BasicAuthGuard` (`internal/panel/basicauth.go`). Fichier absent : accès libre. Fichier présent : identifiants exigés. Fichier illisible : accès refusé. `/.well-known/` et `/healthz` restent libres (L88), et trop d'échecs depuis une adresse donnent 429.
- Page : Paramètres > Général, sous-onglet « Basic Auth » (G-476) : `GET/POST /admin/settings/basic-auth`, `POST /admin/settings/basic-auth/disable` ; `GET /admin/basic-auth` y redirige. La commande `wpanel:enable:basic-auth` reçoit le mot de passe en argument (L99).

## 10. Points à vérifier

- **Fréquence des analyses demandées** : `internal/antivirus/scan.go` (commentaire du paquet) et le commentaire de `Scanner.Queue` parlent d'une passe `--queued` « chaque minute » ou « au plus une minute ». Le cron (`packaging/cron/w3panel`) la lance toutes les cinq minutes, ce que confirme L296.
- **Seuil du mode permanent** : `packaging/libexec/w3panel-clamav` dit « serveurs de 4 Go et plus », mais `antivirus.PermanentMinMemory` vaut 3 Gio (et le message `ErrLowMemory` dit 3 GB).
- **Exception obsolète de `internal/doccheck`** : `vendorNameExceptions` cite `packaging/waf/sources/coreruleset-4.25.2-minimal.tar.gz`, alors que l'archive livrée est `coreruleset-4.30.0-minimal.tar.gz` (voir [doc_utilitaires.md](doc_utilitaires.md)).
- **Commentaire de `internal/repos`** : `Package.PinVersions` évoque un module ModSecurity « livré par W3Panel » (G-099). Depuis G-135, le module vient de la distribution (`packaging/waf/versions`).
- **Non vérifié** : la forme exacte des journaux d'audit JSON de ModSecurity sur une machine réelle. `ParseEvents` n'est couvert que par `internal/waf/events_test.go`.
