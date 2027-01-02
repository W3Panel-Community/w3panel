# Certificats TLS : sites, ACME-DNS, domaine et certificat du panneau

[English](../../en/modules/certificates.md) · **Français**

Ce document décrit les paquets qui produisent, installent, renouvellent et servent les certificats TLS :
`internal/certs` (certificats des sites), `internal/acmedns` et `cmd/w3panel-acmedns` (serveur ACME-DNS
pour le DNS-01 automatique), `internal/customdomain` (domaine personnalisé du panneau) et `internal/tlsconf`
(certificat servi par le panneau lui-même). Les vhosts nginx qui citent les certificats des sites sont décrits
dans [doc_sites.md](doc_sites.md).

Sommaire :

1. [Vue d'ensemble](#1-vue-densemble)
2. [internal/certs : certificats des sites](#2-internalcerts--certificats-des-sites)
3. [internal/acmedns et cmd/w3panel-acmedns : serveur ACME-DNS](#3-internalacmedns-et-cmdw3panel-acmedns--serveur-acme-dns)
4. [internal/customdomain : domaine personnalisé du panneau](#4-internalcustomdomain--domaine-personnalisé-du-panneau)
5. [internal/tlsconf : certificat HTTPS du panneau](#5-internaltlsconf--certificat-https-du-panneau)
6. [Configuration et tâches planifiées](#6-configuration-et-tâches-planifiées)
7. [Limites connues](#7-limites-connues)

## 1. Vue d'ensemble

### Deux familles de certificats

| Famille | Servi par | Fichiers | Écrits par | Chargés par |
|---|---|---|---|---|
| Certificat d'un site | nginx (ports 80/443 des sites) | `/etc/nginx/ssl-certificates/<clé>.key` (0600 root) et `<clé>.crt` (0644 root, certificat puis chaîne) | `w3panel-root file write` puis `file rename` (`system.WriteFile` avec `As: system.AsRoot`) | nginx, après `nginx -t` puis `systemctl reload nginx` |
| Certificat du panneau (adresse IP, nom de la machine) | le panneau Go lui-même (port 8443) et `w3panel-api` (8444) | `server.tls.cert_file` / `key_file` (par défaut `/opt/w3panel/services/nginx/ssl-certificates/cert.crt` et `private.key`) | `w3panel tls selfsigned` lancé par `w3panel-setup` à l'installation, ou l'administrateur | `tlsconf.Manager`, rechargé à chaud |
| Certificat du domaine personnalisé du panneau | le panneau Go, par SNI | `server.tls.custom_domain_cert_file` / `custom_domain_key_file` (par défaut `custom-domain.crt` et `custom-domain.key` dans le même dossier) | `customdomain.Service.publish`, sous le compte `wpanel` (`system.AsPanel`) | `tlsconf.Manager.SetExtra`, rechargé à chaud |

`<clé>` est `site.Site.FileKey()` : le compte du site, ou son domaine principal pour un site pas encore migré
(`internal/site/site.go`, G-358). Le contrôle du côté root (`internal/rootop/file.go`) n'accepte dans
`/etc/nginx/ssl-certificates` que `<compte de site>.key|.crt` et leur copie `.new`, impose le mode (0600 pour la
clé, 0644 pour le certificat) et vérifie que le contenu est du PEM du bon type. Le renommage `.new` → nom final
est la seule forme de `file rename` admise dans ce dossier.

Le contenu complet (clé, certificat, chaîne, CSR) est aussi gardé en base, table `certificate`, ce qui permet
l'historique et la réinstallation.

### Sources d'un certificat de site

Le type est la colonne `certificate.type` (constantes de `internal/site/site.go`) :

| Valeur | Constante | Origine |
|---|---|---|
| `1` | `site.CertSelfSigned` | auto-signé posé à la création du site (`sitecreate`, `default_certificate = 1`) ou refait par `certs.SelfSignedCert` après un changement de domaines |
| `2` | `site.CertLetsEncrypt` | Let's Encrypt ; le défi est dans `certificate.challenge_type` : `NULL` (HTTP-01), `dns-01` (DNS-01 manuel), `dns-01-acmedns` (DNS-01 automatique) |
| `3` | `site.CertImported` | importé par l'utilisateur (panneau, API, `wpanelctl site:install:certificate`) |

Le certificat actif d'un site est `site.certificate_id`.

### Qui fait quoi

```text
panneau (/site/{domainName}/certificates…) ─┐
API (/sites/{site}/certificates…)          ─┼─> certs.Manager ──> w3panel-root (file write/rename, nginx test, service reload)
wpanelctl lets-encrypt:* / site:install:*  ─┘        │
                                                      ├─> Let's Encrypt (golang.org/x/crypto/acme)
                                                      └─> acmedns.Service ──socket Unix──> w3panel-acmedns (DNS :53)
cron 05:15 wpanelctl lets-encrypt:renew:certificates ─> certs.Manager.RenewAll + customdomain.Service.Renew
```

Le renouvellement n'est fait ni par `w3paneld` ni par le panneau : c'est la tâche cron
`packaging/cron/w3panel` (`15 5 * * * wpanel /usr/bin/wpanelctl lets-encrypt:renew:certificates --delay=true`).

Une seule instance de `certs.Manager` est construite par `services.Build` (`internal/services/services.go`) et
partagée par le panneau (`internal/app/app.go`), l'API et `wpanelctl` (`internal/app/ctl.go`).

## 2. internal/certs : certificats des sites

### Rôle

Validation d'un import, installation des fichiers nginx avec contrôle et retour arrière, historique en base,
émission Let's Encrypt (HTTP-01, DNS-01 manuel, DNS-01 automatique), renouvellement, alertes d'échéance des
certificats importés, mise à jour du certificat après un changement des domaines associés.

### Fichiers

| Fichier | Contenu |
|---|---|
| `certs.go` | type `Cert`, `Validate`, analyse PEM (`ParseCertificate`, `ParsePrivateKey`, `KeyMatches`), `ExpiresAt`, `Domains`, `NewKeyAndCSR`, `SplitChain`, `CleanDomains`, `CleanDomainsDNS` |
| `manager.go` | `Manager` : installation, import, historique, émission HTTP-01, `RenewAll`, `RenewSite`, `CheckImportedExpiry`, clé du compte ACME |
| `acme.go` | interface `Issuer` et son implémentation `ACME` (RFC 8555, défi HTTP-01), `Directories` |
| `dnsacme.go` | interface `DNSIssuer`, défi DNS-01 de `ACME` (`OrderDNS`, `ValidateDNS`, `FinalizeOrder`) |
| `dnsorder.go` | DNS-01 manuel : commande en attente (`w3panel_dns_order`), validation, `renewDNS` |
| `dnscheck.go` | vérification de propagation des TXT sur les serveurs faisant autorité |
| `autodns.go` | DNS-01 automatique (interface `AutoDNS`, `IssueAutoDNS`, `ObtainAutoDNS`, `renewAutoDNS`) |
| `orderlimit.go` | limite de 5 commandes par site et par 3 heures |
| `sitenames.go` | noms d'un certificat à partir des domaines du site, écart des alias en échec, `AliasesChanged`, `SelfSignedCert`, `Covers`, `Uncovered` |

### Type `Manager`

```go
type Manager struct {
	DB        *store.DB
	Run       system.Runner
	Now       func() time.Time
	KeyBits   int                                        // 0 : 4096 (clés RSA des certificats et du compte)
	NewIssuer func(staging bool, accountKey crypto.Signer) Issuer // nil : Let's Encrypt
	DNS       DNSLookup                                  // champs nil : DNS réel
	AutoDNS   AutoDNS                                    // nil : ACME-DNS non configuré
	Cipher    *secret.Cipher                             // clés chiffrées en base ; nil : ni commande ni ajout
}
```

En service, `services.Build` pose `NewIssuer: certs.Directories(cfg.App.ACMEDirectoryURL, cfg.App.ACMEStagingDirectoryURL)`
ainsi que `Cipher` et `AutoDNS: acmedns.NewService(db, cipher)` (si le secret applicatif est lisible). `KeyBits` reste à 0, donc
RSA 4096.

### Installation des fichiers (`install`, `writeFiles`)

1. La clé doit correspondre au certificat (`KeyMatches`).
2. Verrou nginx global (`system.LockNginx`) : une seule séquence « écrire, `nginx -t`, recharger » à la fois,
   tous processus confondus.
3. `writeFiles` écrit `<clé>.key.new` puis `<clé>.crt.new` (par `w3panel-root`), puis deux renommages avec un
   contexte non annulable (`system.UndoContext`). Un échec avant les renommages retire les `.new` et laisse la
   paire en place intacte.
4. `nginx -t` (`system.NginxTest`). En cas d'échec (écriture, contrôle ou rechargement), l'ancien certificat
   (`prev`, lu en base) est réécrit avant de rendre l'erreur, sauf si sa clé est illisible (voir plus bas).
5. `systemctl reload nginx`, lancé même si le client HTTP est parti.

Un échec d'installation est enveloppé dans le type interne `installError`. Pour un certificat Let's Encrypt
déjà émis, `keepIssued` l'ajoute alors à l'historique **inactif** (le quota de l'autorité est consommé) et
renvoie « the certificate has been issued and added to the list, but could not be installed ».

### Historique en base

| Fonction | Effet |
|---|---|
| `Import(ctx, s, c, replaceHistory)` | installe un certificat importé (type 3) et le rend actif ; `replaceHistory` (utilisé par `site:install:certificate`) supprime d'abord de l'historique tout certificat non auto-signé |
| `Reinstall(ctx, s, uid)` | réinstalle un certificat de l'historique (autre que l'actif) et le rend actif |
| `Delete(ctx, s, uid)` | supprime un certificat de l'historique ; refus (`ErrRefused`) pour l'actif et pour le certificat par défaut |
| `insert` | ajoute une ligne (`uid` = SHA-1 hexadécimal d'un aléa, `NewUID`) et, si demandé, met à jour `site.certificate_id` dans la même transaction |
| `replaceInPlace` | renouvellement : même ligne, même `uid` ; met à jour `csr`, `private_key`, `certificate`, `certificate_chain`, `expires_at`, `challenge_type` |

Un certificat désigné sous un autre site, ou inconnu, donne `ErrNotFound`.

### Clés privées en base

`certificate.private_key` est chiffrée par le secret applicatif (`secret.Seal`, préfixe `enc:`) ; une clé en clair d'une
version d'avant se lit encore. La clé est chiffrée **avant** de toucher à nginx : il ne sert jamais un certificat que la
base n'a pas gardé. `byUID` ne la déchiffre pas (`Stored.Cert.KeyPEM` est vide) : `Manager.open` le fait pour réinstaller
ou préparer le retour arrière, `siteops.WriteCertificateFiles` pour reconstruire un site. Une clé vide ou chiffrée n'est
jamais écrite dans `/etc/nginx/ssl-certificates`.

| `app_secret` | Reste possible | Refusé |
|---|---|---|
| changé (`secret.ErrInvalid`) | renouvellement, import, suppression ; sans retour arrière si nginx refuse (avertissement au journal) | réinstallation d'un ancien certificat, reconstruction du site : renouveler ou importer d'abord |
| indisponible (`secret.ErrUnavailable`) | suppression | création de site, import, commande chez Let's Encrypt, avant toute modification du serveur |

### Clé du compte ACME

`AccountKey` lit la clé PEM, chiffrée, dans la table `config`, clé `le_private_key` (`ConfigAccountKey`). Absente, elle est
générée (RSA, `KeyBits`) à la première demande et enregistrée par un `INSERT … ON CONFLICT … WHERE TRIM(value) = ''`
puis relue : si deux processus la créent en même temps, la valeur enregistrée en premier gagne. Toutes les
commandes de tous les sites passent par ce compte unique. Une clé que `app_secret` ne déchiffre plus est remplacée par
celle d'un nouveau compte (avertissement au journal), pour que les renouvellements continuent.

### Let's Encrypt par HTTP-01

`IssueLetsEncrypt(ctx, s, domains)` (panneau `POST /site/{domainName}/lets-encrypt-certificate/new`, API
`POST /sites/{site}/certificates` type `letsencrypt`, CLI `lets-encrypt:install:certificate`) :

1. verrou du site, relu sous le verrou (`site.Repo.Lock`) ; import, réinstallation, suppression, validation et abandon
   DNS-01 le prennent aussi ;
2. `reserveOrder` (limite des commandes, voir plus bas) ;
3. `Obtain` avec `dryRun = true` : verrou en mémoire par nom (`lockSite`), puis **essai à blanc** sur l'annuaire
   de test (`acme_staging_directory_url` ; vide : pas d'essai), puis la même séquence en production :
   - `ACME.Order` : enregistrement du compte (`acme.AcceptTOS`), `AuthorizeOrder`, un défi `http-01` par
     autorisation encore non valide ;
   - `writeChallenges` : dossier `/home/<compte>/htdocs/<racine>/.well-known/acme-challenge` vidé puis recréé en
     0755, un fichier par jeton (0644), écrits **sous le compte du site** (`ChallengeTarget.As = s.User`) ; un
     jeton contenant `/`, `\` ou `.` est refusé ;
   - `ACME.Validate` : `Accept` puis `WaitAuthorization`, 90 s au plus par défi (`ValidationTimeout`) ; les
     échecs reviennent en `ValidationError` (nom → message) ;
   - `NewKeyAndCSR` : nouvelle clé RSA, CSR SHA-256, CN = premier nom, SAN = tous ;
   - `ACME.Finalize` : `WaitOrder` puis `CreateCertFromOrder` (90 s, `FinalizeTimeout`) ; `SplitChain` sépare le
     certificat feuille et la chaîne ;
   - le dossier de défis est toujours supprimé à la fin, même en erreur ;
4. `add` : installation et ligne active de type 2.

Le défi est servi par le vhost du site, qui pointe sur la racine web. Un site suspendu laisse passer
`/.well-known/acme-challenge/` (voir [doc_sites.md](doc_sites.md)).

Noms acceptés : `CleanDomains` met en minuscules, retire vides et doublons (ordre gardé), exige au moins un nom,
au plus 100 (`MaxDomains`), des noms DNS ASCII valides et aucun joker. `DefaultDomains(domain)` propose
`[apex, www.apex]` pour un domaine nu ou en `www.`, sinon le domaine seul (`psl` sert à trouver l'apex).

### Let's Encrypt par DNS-01 manuel

L'utilisateur publie lui-même les TXT chez son fournisseur DNS (aucune API de fournisseur). Pages du panneau
(`internal/panel/letsencryptdns.go`) : `GET|POST /site/{domainName}/lets-encrypt-dns/new`,
`GET /site/{domainName}/lets-encrypt-dns`, `POST …/lets-encrypt-dns/check`, `…/validate`, `…/cancel`.

| Étape | Fonction | Détail |
|---|---|---|
| Demande | `StartDNSOrder` | verrou du site, `reserveOrder`, `ACME.OrderDNS` sur l'annuaire de **production** seulement ; noms nettoyés par `CleanDomainsDNS` (joker admis en étiquette la plus à gauche) ; la commande remplace celle en attente du site dans `w3panel_dns_order` (une au plus par site, index unique sur `site_id`) |
| Affichage | `DNSOrder` | défis en JSON dans `challenges` : nom affiché (`*.exemple.fr`), enregistrement `_acme-challenge.<nom sans *.>` (`DNSRecordName`), valeur TXT |
| Contrôle | `CheckDNS` | trouve les serveurs faisant autorité en remontant les étiquettes (`AuthoritativeServers`, jamais le TLD seul) et interroge chacun directement sur le port 53 (`LookupTXTAt`, sans cache, 10 s par requête) ; rien n'est envoyé à l'autorité |
| Validation | `ValidateDNSOrder` | refuse si la commande est absente, `invalid` ou expirée ; refuse (`ErrDNSNotVisible`) si un TXT n'est pas vu sur tous les serveurs faisant autorité ; sinon `ValidateDNS`, émission et installation (en place si `renew_certificate_id`), puis suppression de la commande. Un refus de l'autorité passe la commande à `invalid` avec `last_error` |
| Abandon | `CancelDNSOrder` | supprime la commande en attente |

Le certificat porte `challenge_type = 'dns-01'`.

### Let's Encrypt par DNS-01 automatique (ACME-DNS)

Chaque nom délègue une fois pour toutes `_acme-challenge.<nom>` par CNAME vers un compte du serveur ACME-DNS de
la machine (section 3). Page du site (`internal/panel/letsencryptacmedns.go`,
`GET|POST /site/{domainName}/lets-encrypt-acmedns`) avec trois actions : `prepare` (`acmedns.Service.Ensure` :
comptes créés et CNAME à poser affichés), `check` (`CheckCNAME` sur chaque compte), `issue`
(`Manager.IssueAutoDNS`, 5 minutes au plus).

`obtainAutoDNS` enchaîne dans le même appel, sans commande gardée en base : commande DNS-01, publication de chaque
valeur par `AutoDNS.Publish` (deux valeurs au même nom pour `exemple.fr` + `*.exemple.fr`), attente que le serveur
ACME-DNS les serve (`AutoDNS.Visible`, toutes les 500 ms, 10 s au plus : `AutoDNSVisibleWait`), validation,
nouvelle clé, émission. Le certificat porte `challenge_type = 'dns-01-acmedns'`. Sans ACME-DNS configuré :
`ErrNoAutoDNS`.

`ObtainAutoDNS(ctx, lockKey, owner, domains)` émet sans installer : utilisé pour le domaine du panneau avec
`owner = acmedns.PanelOwner` (0).

### Limite des commandes (`orderlimit.go`)

`reserveOrder` compte une commande dans `w3panel_certificate_order` et refuse au-delà de `OrderLimit = 5`
commandes par site sur `OrderWindow = 3 h`, dans une transaction (les lignes de plus de 24 h sont supprimées au
passage). Le refus est un `*OrderLimitError` qui donne l'heure UTC de la prochaine possibilité ; l'API le rend en
code de tâche `CERTIFICATE_RATE_LIMITED`. Sont comptées : `IssueLetsEncrypt`, `StartDNSOrder`, `IssueAutoDNS`,
`RenewSite` et la réémission après changement de domaines (`AliasesChanged`). Le renouvellement de la tâche
quotidienne n'est pas compté.

### Renouvellement (`RenewAll`)

Appelé par `wpanelctl lets-encrypt:renew:certificates` (`internal/cli/certificate.go`). Pour chaque site dont le
certificat **actif** est de type Let's Encrypt :

| Défi | Seuil | Comportement |
|---|---|---|
| HTTP-01 (`challenge_type` NULL) | 30 jours ou moins (`HTTPRenewDaysBeforeExpiration`) | `renew` : nouvelle commande pour les noms du certificat plus les noms actuels du site (`renewNames`), sans essai à blanc, installation en place ; échec : notification critique « Let's Encrypt Certificate renew failed » |
| DNS-01 manuel | 30 jours ou moins (`DNSRenewDaysBeforeExpiration`) | `renewDNS` : sans joker, HTTP-01 est tenté d'abord ; sinon (joker ou échec) une commande DNS-01 de renouvellement est préparée si aucune commande valable n'existe, et une notification demande de publier les TXT (avertissement, critique à 7 jours : `RenewDaysBeforeExpiration`) ; le résultat porte `Pending` |
| ACME-DNS | 30 jours ou moins | `renewAutoDNS` : réémission complète sans intervention (jokers compris) ; échec : avertissement, critique à 7 jours, retenté le lendemain |

Chaque site est traité sous son verrou (`sitelock`) ; un site occupé est sauté et repris le lendemain. Une erreur
de base ou de notification sur un site n'arrête pas les suivants : elles sont toutes jointes à la fin. Seule
l'annulation du contexte arrête la passe.

`RenewSite(ctx, s)` (API `POST /sites/{site}/certificates/{cert}/actions`, action `renew`) renouvelle tout de suite
le certificat actif, par le même chemin ; il est compté dans la limite des commandes.

`CheckImportedExpiry` notifie l'échéance des certificats importés actifs (avertissement à 30 jours, critique à 7
jours et une fois expiré). W3Panel ne les renouvelle jamais.

### Noms du site et domaines associés (`sitenames.go`)

- `SiteDomains(ctx, q, s, httpOnly)` : `DefaultDomains` du domaine principal, puis les domaines associés du site
  (`internal/sitedomain`), sans doublon ; `httpOnly` retire les jokers.
- `obtainKeeping` : si la validation n'échoue que pour des noms autres que le domaine principal, nouvel essai
  sans eux ; les noms écartés font l'objet d'une notification d'avertissement (`notifyDropped`) et sont redemandés
  au renouvellement suivant ou au prochain changement de domaines. La forme avec ou sans `www` est écartée comme
  un autre nom : elle n'empêche plus le renouvellement. Un échec du domaine principal fait échouer l'émission
  (`mandatoryNames`), sauf au renouvellement d'un certificat qui ne le couvrait déjà pas. En DNS-01 manuel,
  `renewDNS` garde aussi l'autre forme si le certificat la contient : un enregistrement TXT la valide même si elle
  ne pointe pas vers le serveur.
- `AliasesChanged(ctx, s)` : appelé en arrière-plan par le panneau (`internal/panel/sitedomains.go`), l'API
  (`services.AliasCerts`) et `wpanelctl site:domain:*` après un changement de domaines associés. Auto-signé : refait
  par `SelfSignedCert` (RSA, 365 jours). Let's Encrypt HTTP-01 : réémis (essai à blanc compris) si les noms ont
  changé. Let's Encrypt ACME-DNS, ou joker parmi les noms : réémis par ACME-DNS. Importé ou DNS-01 manuel : laissé
  tel quel. Un échec donne une notification critique et laisse le certificat en place.
- `Covers` / `Uncovered` : noms du site non couverts par le certificat actif (règle TLS : un joker couvre un seul
  niveau).

Le comportement côté utilisateur est décrit dans [doc_sites.md](doc_sites.md) (§4).

### Erreurs

| Erreur | Sens |
|---|---|
| `ErrNotFound` | certificat inconnu ou d'un autre site (API : 404 `CERTIFICATE_NOT_FOUND`) |
| `ErrRefused` | certificat actif ou par défaut (API : 409 `CERTIFICATE_ACTIVE`) |
| `ValidationError` | échec de validation par nom (API : tâche `LETSENCRYPT_VALIDATION_FAILED`) |
| `*OrderLimitError` | limite des commandes atteinte |
| `ErrNotLetsEncrypt` | `RenewSite` sur un certificat non Let's Encrypt |
| `ErrNoDNSOrder`, `ErrDNSOrderInvalid`, `ErrDNSOrderExpired`, `ErrDNSNotVisible`, `ErrNoDNSIssuer` | DNS-01 manuel |
| `ErrNoAutoDNS`, `ErrAutoDNSNotSet` | DNS-01 automatique |

Les messages destinés à l'utilisateur sont en anglais ; les erreurs techniques internes sont en français.

### Tables SQLite

| Table | Migration | Rôle |
|---|---|---|
| `certificate` | `0001_base_schema.sql`, colonne `challenge_type` en `0006_certificate_challenge.sql` | historique des certificats d'un site (clé privée chiffrée) |
| `w3panel_dns_order` | `0009_dns_order.sql` | commande DNS-01 manuel en attente, une par site |
| `w3panel_certificate_order` | `0022_certificate_order.sql` | horodatage des commandes comptées par site |
| `config` (`le_private_key`) | — | clé du compte ACME (chiffrée) |

Le détail des colonnes est dans [../donnees/doc_modele-donnees.md](../donnees/doc_modele-donnees.md).

### Dépendances

`internal/system` (commandes root, verrou nginx), `internal/store`, `internal/site`, `internal/sitelock`,
`internal/sitedomain`, `internal/psl`, `internal/notify`, `golang.org/x/crypto/acme`. Les tests remplacent
l'autorité (`fakeacme_test.go`, `testca_test.go`) et le DNS (`Manager.DNS`) ; ils ne joignent jamais Let's
Encrypt.

## 3. internal/acmedns et cmd/w3panel-acmedns : serveur ACME-DNS

### Rôle

Serveur DNS faisant autorité pour **une seule zone** déléguée (par exemple `auth.exemple.fr`), qui sert les TXT
des défis DNS-01 publiés par le panneau. Chaque enregistrement `_acme-challenge.<nom>` d'un site est délégué par
CNAME vers `<sous-domaine aléatoire>.<zone>`. L'API est compatible avec acme-dns (`/register`, `/update`, en-têtes
`X-Api-User` et `X-Api-Key`) et n'écoute que sur un socket Unix.

### Programme et unité systemd

`cmd/w3panel-acmedns/main.go`, installé dans `/usr/lib/w3panel/libexec/w3panel-acmedns` :

```sh
w3panel-acmedns [--state /var/lib/w3panel-acmedns/state.json] [--socket /run/w3panel-acmedns/api.sock] [--dns-port 53]
```

Au démarrage : lecture de l'état, écoute DNS si une zone est configurée, création du socket (ancien socket
retiré, mode 0660), serveur HTTP sur ce socket. L'écoute DNS est arrêtée puis rouverte à chaque changement de
configuration reçu par l'API. Arrêt propre sur SIGTERM/SIGINT.

`packaging/systemd/w3panel-acmedns.service` :

| Réglage | Valeur |
|---|---|
| Compte | `User=w3panel-acmedns`, `Group=w3panel-acmedns` (`wpanel` est membre du groupe pour joindre le socket) |
| Dossiers | `RuntimeDirectory=w3panel-acmedns` (0750), `StateDirectory=w3panel-acmedns` (0700), `UMask=0007` |
| Droits | `AmbientCapabilities=CAP_NET_BIND_SERVICE` seulement, `NoNewPrivileges=yes` |
| Confinement | `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp`, `PrivateDevices`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, `MemoryDenyWriteExecute`, `SystemCallFilter=@system-service ~@privileged` |
| Bornes | `MemoryMax=64M`, `TasksMax=64` |

L'unité est installée mais pas activée : le panneau l'active ou l'arrête (`systemctl enable --now` /
`disable --now` par `w3panel-root service`).

### État (`store.go`)

`Store` garde tout dans un fichier JSON 0600 réécrit en entier à chaque changement (fichier temporaire puis
renommage) :

```json
{
  "config": {"zone": "auth.exemple.fr", "ns": "ns.auth.exemple.fr", "addresses": ["203.0.113.10"]},
  "accounts": {"<uuid>": {"username": "<uuid>", "passwordHash": "<bcrypt>", "subdomain": "<uuid>", "txt": [{"value": "…", "updated": "…"}], "created": "…"}},
  "serial": 2026120801
}
```

- `Register` : identifiant et sous-domaine UUID aléatoires, mot de passe de 40 caractères (30 octets en base64url)
  rendu une seule fois, gardé haché (bcrypt) ; 10 000 comptes au plus (`MaxAccounts`).
- `Update` : valeur TXT de 43 caractères base64url exigée ; mot de passe vérifié (un compte inconnu coûte le même
  temps de bcrypt) ; sous-domaine du compte exigé ; les 2 valeurs les plus récentes sont gardées (`MaxTXT`) ; le
  numéro de série de la zone augmente.
- `NormalizeConfig` : minuscules, adresses triées et dédoublonnées ; zone vide = DNS arrêté.
- Numéro de série de la zone : forme `AAAAMMJJnn` (`bumpSerial`).

### Réponses DNS (`dns.go`)

- Question hors de la zone : REFUSED ; jamais de récursion.
- Sommet de la zone : SOA et NS ; nom du serveur de noms : A et AAAA des adresses configurées.
- `<sous-domaine>.<zone>` d'un compte : ses TXT, TTL 1 s ; autre nom de la zone : NXDOMAIN avec le SOA.
- ANY : réponse vide ; opération autre que QUERY : NOTIMP ; plus d'une question : FORMERR.
- UDP borné à 512 octets ou à la taille EDNS annoncée (1232 au plus), sinon réponse tronquée (TC).
- Limiteur UDP par source (adresse IPv4 ou /64 IPv6) : 20 questions/s, rafale 50, 100 000 sources suivies au plus ;
  TCP : 64 connexions simultanées, 10 s d'inactivité.

`ServeDNS` écoute en UDP et TCP sur chaque adresse configurée ; une adresse qui ne s'ouvre pas est journalisée et
sautée, erreur seulement si aucune ne s'ouvre.

### API sur le socket (`api.go`)

| Méthode et chemin | Effet |
|---|---|
| `GET /health` | `{"status":"ok"}` |
| `POST /register` | crée un compte (201) |
| `POST /update` | publie un TXT (`{"subdomain","txt"}`, en-têtes `X-Api-User`, `X-Api-Key`) |
| `GET /w3panel/config` | configuration |
| `PUT /w3panel/config` | remplace la configuration et rouvre l'écoute DNS si elle change |
| `GET /w3panel/accounts` | comptes sans secret |
| `DELETE /w3panel/accounts/{user}` | retire un compte (204) |

Corps limité à 4 096 octets. `Client` (même fichier) est le client du panneau ; un socket injoignable donne
`ErrUnavailable`.

### Usage par le panneau (`panel.go`)

`Service` (`DB`, `Cipher`, `Client`, résolveurs remplaçables) implémente `certs.AutoDNS`.

| Élément | Détail |
|---|---|
| Réglages | table `config`, clés `acmedns_enabled`, `acmedns_zone`, `acmedns_ns`, `acmedns_addresses` (`LoadSettings`, `SaveSettings`) |
| Comptes des sites | table `w3panel_acmedns_account` (migration `0019`), un par `(site_id, record_name)` ; mot de passe chiffré par le secret applicatif (`internal/secret`) |
| Comptes du domaine du panneau | table `w3panel_acmedns_panel_account` (migration `0020`), propriétaire `PanelOwner = 0` |
| `Ensure` | crée les comptes manquants pour les noms d'un certificat ; plafond de 100 comptes par site (`MaxSiteAccounts`) ; retire d'abord les comptes du site jamais confirmés depuis 30 jours (`ForgetUnconfirmed`) |
| `Publish`, `Visible` | publication d'un TXT par l'API ; contrôle direct sur une adresse configurée du serveur |
| `CheckCNAME` | le CNAME vers la cible doit être vu sur chaque serveur faisant autorité du domaine ; résultat enregistré (`cname_ok`, `cname_checked_at`) |
| `CheckDelegation` | NS de la zone, adresses du serveur de noms, réponse SOA faisant autorité sur chaque adresse |
| `SiteDeleted` | crochet de `siteops.Ops.OnDelete` : comptes du site retirés |
| `Prune` | retire du serveur les comptes absents de la base, âgés d'au moins 10 minutes (`PruneGrace`) |

La page d'administration `GET|POST /admin/settings/acme-dns` (+ `/check`, `internal/panel/adminacmedns.go`)
enregistre les réglages, active ou arrête l'unité, attend le socket (20 essais de 250 ms), envoie la
configuration (`PUT /w3panel/config`), ouvre ou ferme le port 53 TCP et UDP dans le pare-feu de W3Panel
(règle de description « ACME-DNS », seulement si UFW a des règles) et lance `Prune`. Désactiver alors que des
sites ont des comptes demande une confirmation explicite.

La tâche quotidienne `lets-encrypt:renew:certificates` appelle aussi `ForgetUnconfirmed(ctx, 0)` et `Prune` quand
le serveur est activé.

## 4. internal/customdomain : domaine personnalisé du panneau

### Rôle

Publier le panneau sous un nom (`https://<domaine>:8443`) avec un certificat présenté par le panneau lui-même
(SNI, section 5). nginx ne sert jamais le panneau. Page : Admin > Réglages (`GET|POST /admin/settings`,
`internal/panel/adminsettings.go`) ; API : `PUT /host/domain` (`internal/api/routes/hostsettings.go`) ; CLI :
`wpanelctl lets-encrypt:install:custom-domain:certificate --domainName=…` (aussi lancée par
`w3panel-install --domain`).

### Service

`Service` est construit par `services.Build` seulement si le panneau sert HTTPS et que
`server.tls.custom_domain_cert_file` est renseigné. Sinon toute action rend `ErrHTTPSRequired`. Dans le panneau,
`Reload` est branché sur `tlsconf.Manager.Reload` (`internal/app/app.go`) ; depuis `wpanelctl`, `Reload` est nil
et la vérification attend le rechargement périodique (75 s au plus, `ServedWait`).

### Sources

La source est dans `config.custom_domain_certificate`, le nom dans `config.custom_domain`.

| Source | Fonction | Effet |
|---|---|---|
| `self-signed` | `EnableSelfSigned` | certificat ECDSA P-256 de 10 ans (`tlsconf.SelfSigned`) |
| `imported` | `Import` | `certs.Validate`, nom couvert (`VerifyHostname`, joker admis), certificat non expiré |
| `letsencrypt` | `EnableLetsEncrypt` | HTTP-01 par nginx sur le port 80 |
| `letsencrypt-dns` | `EnableLetsEncryptDNS` | DNS-01 automatique par ACME-DNS (compte `PanelOwner` et CNAME préparés et contrôlés par l'appelant) |

`Validate` : nom DNS valide sous un suffixe public (`psl.Resolve`) et servi par aucun site, alias ou joker
(`sitedomain.Check`).

`publish` écrit la clé (0600) puis le certificat complet (0644) sous le compte `wpanel`, retire l'ancien vhost
`/etc/nginx/sites-enabled/custom-domain.conf` s'il existe, retire le vhost de redirection pour une source non
Let's Encrypt, écrit le message de connexion `/etc/.wpanel_custom_domain` (root) et enregistre nom et source.
`Disable` retire la paire, les vhosts, ce message et les deux clés de `config`.

### HTTP-01 du domaine du panneau

`issue` :

1. résolution DNS du nom (10 s), sinon `ErrDNS` ;
2. `writeVhost` : vhost `/etc/nginx/sites-enabled/w3panel-panel-domain.conf` (`VhostConfig`) qui sert
   `/.well-known/acme-challenge/` depuis `/var/lib/w3panel/acme` et redirige le reste en 301 vers
   `https://<domaine>:<port>` ; avec un certificat en place, aussi un bloc 443 qui redirige de même. Sous verrou
   nginx, `nginx -t` (un « conflicting server name » est refusé), rechargement ; la fonction rendue remet l'état
   précédent ;
3. `selfCheck` : un jeton `w3panel-check-<hex>` est déposé (root, 0644), attendu d'abord en local
   (`http://127.0.0.1` avec l'en-tête `Host`, 10 s au plus), puis demandé depuis Internet jusqu'à 4 fois ; une
   mauvaise réponse donne `ErrNotThisServer` sans consommer d'essai Let's Encrypt ; une erreur réseau (machine qui
   ne joint pas sa propre adresse publique) laisse tenter Let's Encrypt quand même ;
4. `certs.Manager.Obtain` avec la clé de verrou `custom-domain:<domaine>`, la cible `/var/lib/w3panel/acme/.well-known/acme-challenge`
   écrite en root, sans essai à blanc.

Puis `publish`, `enableRedirect` (bloc 443 ajouté ; un refus de nginx est seulement journalisé) et
`verifyServed` : le panneau doit présenter le nouveau certificat sur `127.0.0.1:<port>` pour ce nom, sinon
`ErrNotServedYet` (le certificat est installé mais sera chargé au prochain contrôle périodique).

### Renouvellement et échéance

`Renew` (tâche quotidienne) : source `letsencrypt` ou `letsencrypt-dns` et 30 jours ou moins (`RenewDays`) →
nouvelle émission par la même voie, `publish`, redirection, rechargement. Échec : notification (avertissement,
critique à 7 jours ou moins). `CheckExpiry` : pour un certificat importé, avertissement à 30 jours, critique à 7
jours et une fois expiré.

Le certificat du domaine du panneau (à défaut celui du panneau) sert aussi au FTPS : `w3panel-root proftpd tls`
le recopie pour ProFTPD (`internal/rootop/ftps.go`).

## 5. internal/tlsconf : certificat HTTPS du panneau

### Rôle

Charger, valider et recharger à chaud la paire certificat/clé que le panneau (`w3panel serve`) et l'API
(`w3panel-api`) présentent eux-mêmes. Aucun nginx devant.

### Fonctions et types

| Élément | Rôle |
|---|---|
| `Load(certFile, keyFile)` | fichiers ordinaires exigés, `tls.LoadX509KeyPair`, feuille analysée ; rend `*tls.Certificate` et `Info` (sujet, noms, dates) ; messages d'erreur explicites, sans contenu de clé |
| `KeyPermissionWarning` | avertit si la clé est lisible par tous |
| `NewManager` | charge la paire initiale ; toute erreur empêche le démarrage ; un certificat expiré est seulement signalé |
| `Manager.SetExtra` | déclare la paire du domaine personnalisé (fichiers absents : aucune) |
| `Manager.GetCertificate` | branché sur `tls.Config` : la paire du domaine si le nom SNI demandé y figure (`VerifyHostname`), sinon la paire principale |
| `Manager.Reload` | recharge les paires dont la date de modification ou la taille a changé ; en cas d'erreur, l'ancienne reste servie ; une paire du domaine disparue est retirée |
| `Manager.Watch` | appelle `Reload` toutes les `server.tls.reload_interval_secs` secondes (60 par défaut) |
| `Manager.PublicKey` | clé publique du certificat principal, utilisée par le relais du panneau pour reconnaître `w3panel-api` |
| `Manager.ServerConfig` | TLS 1.2 minimum, ALPN `h2` puis `http/1.1`, suites par défaut de Go |
| `SelfSigned(hosts, validFor, now)` | certificat ECDSA P-256 auto-signé ; noms DNS et adresses IP séparés ; CN = premier hôte |

`w3panel-api` crée son propre `tlsconf.Manager` sur la même paire principale, sans `SetExtra` : l'API ne
présente pas le certificat du domaine personnalisé.

### Commandes

```sh
w3panel tls selfsigned --cert FICHIER --key FICHIER [--days 3650] [--force] --host NOM_OU_IP [--host …]
w3panel tls check        # code 1 : HTTPS désactivé ou paire invalide ; 3 : certificat hors de sa période de validité
```

`w3panel-setup` lance `tls selfsigned` à l'installation si `cert.crt` ou `private.key` manque, avec
`localhost`, `127.0.0.1`, le nom de la machine et ses adresses (`hostname -I`). La clé est écrite en 0640, le
certificat en 0644, par fichier temporaire puis renommage (`cmd/w3panel/main.go`).

## 6. Configuration et tâches planifiées

Clés de `config.toml` (vérifiées dans `internal/config/config.go`) :

| Clé | Défaut | Rôle |
|---|---|---|
| `server.tls.cert_file` | `/opt/w3panel/services/nginx/ssl-certificates/cert.crt` | certificat du panneau et de l'API |
| `server.tls.key_file` | `/opt/w3panel/services/nginx/ssl-certificates/private.key` | clé correspondante |
| `server.tls.reload_interval_secs` | `60` | intervalle de contrôle des fichiers (≥ 1) |
| `server.tls.custom_domain_cert_file` | `…/ssl-certificates/custom-domain.crt` | paire du domaine du panneau (les deux clés vont ensemble, chemins absolus) |
| `server.tls.custom_domain_key_file` | `…/ssl-certificates/custom-domain.key` | idem |
| `app.acme_directory_url` | `https://acme-v02.api.letsencrypt.org/directory` | annuaire ACME de production (HTTPS exigé) |
| `app.acme_staging_directory_url` | `https://acme-staging-v02.api.letsencrypt.org/directory` | annuaire de l'essai à blanc ; vide : pas d'essai |

Les clés `server.tls.*` ne sont contrôlées que si `server.plain_http` est vide (HTTPS natif, valeur par défaut). Le détail de chaque
paramètre est dans [../configuration/doc_configuration.md](../configuration/doc_configuration.md).

Réglages en base (table `config`) : `le_private_key`, `custom_domain`, `custom_domain_certificate`,
`acmedns_enabled`, `acmedns_zone`, `acmedns_ns`, `acmedns_addresses`.

Tâche quotidienne `wpanelctl lets-encrypt:renew:certificates --delay=true` (cron 05:15, compte `wpanel`), dans
cet ordre : attente aléatoire de 0 à 60 minutes (`--delay`), `RenewAll`, ménage ACME-DNS, `customdomain.Renew` et
`CheckExpiry`, `CheckImportedExpiry`. Un échec par site devient une notification et ne change pas le code de
sortie ; une erreur de base ou de notification donne le code 1. Une passe réussie est enregistrée par
`taskstate.Succeeded(…, taskstate.Certificates, …)`.

Autres commandes `wpanelctl` (détail dans [../api/doc_cli.md](../api/doc_cli.md)) :

```sh
wpanelctl lets-encrypt:install:certificate --domainName=www.domain.com --subjectAlternativeName=domain1.com,www.domain1.com
wpanelctl site:install:certificate --domainName=www.domain.com --privateKey=/path/to/private.key --certificate=/path/to/certificate.crt --certificateChain=/path/to/chain.crt
wpanelctl lets-encrypt:install:custom-domain:certificate --domainName=panel.domain.com
```

Routes de l'API : `GET|POST /sites/{site}/certificates`, `GET|PATCH|DELETE /sites/{site}/certificates/{cert}`,
`POST /sites/{site}/certificates/{cert}/actions` (`renew`) ; voir [../api/doc_api-rest.md](../api/doc_api-rest.md).
L'API n'émet pas de certificat par DNS-01 (elle renouvelle un certificat émis par ACME-DNS).

## 7. Limites connues

Les limites ouvertes ou acceptées sont tenues dans [doc_limites-et-constats.md](../developpement/doc_limites-et-constats.md) :
L48 (renouvellement réel jamais observé), L49 (défis pris en charge), L51 (`site:install:certificate` lit les
fichiers sous `wpanel`), L90 (domaine du panneau sur le port 8443), L129 (certificat auto-signé à l'installation),
L211 (renouvellement DNS-01 manuel d'un joker), L216 (certificat importé du domaine du panneau jamais renouvelé),
L223 (HTTP-01 du domaine du panneau), L289 et L290 (ACME-DNS pas encore essayé avec une vraie délégation).

Points relevés dans le code :

- `customdomain.publish` écrit la clé puis le certificat en deux écritures séparées ; si le contrôle périodique de
  `tlsconf` tombe entre les deux, la paire est refusée et l'ancienne reste servie jusqu'au contrôle suivant.
- `acmedns.Service.CheckCNAME` ignore une erreur d'écriture en base du résultat du contrôle.
