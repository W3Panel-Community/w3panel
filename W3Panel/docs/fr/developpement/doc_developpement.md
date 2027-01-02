# Développement de W3Panel

[English](../../en/development/development.md) · **Français**

Ce document explique comment préparer un poste, compiler, lancer le panneau en local sans toucher au système,
tester, respecter les conventions du projet, contribuer et publier une version. Tous les chemins sont relatifs à
`W3Panel/` (racine du module Go), sauf mention contraire.

Sommaire :

1. [Préparer l'environnement](#1-préparer-lenvironnement)
2. [Organisation du code](#2-organisation-du-code)
3. [Conventions](#3-conventions)
4. [Compiler](#4-compiler)
5. [Lancer le panneau en local](#5-lancer-le-panneau-en-local)
6. [Tests](#6-tests)
7. [Vérifications de qualité et de sécurité](#7-vérifications-de-qualité-et-de-sécurité)
8. [Intégration continue](#8-intégration-continue)
9. [Contribuer](#9-contribuer)
10. [Publier une version](#10-publier-une-version)

## 1. Préparer l'environnement

| Outil | Version | Source de vérité |
|---|---|---|
| Go | `go 1.26.0`, chaîne `go1.26.12` (téléchargée par Go lui-même si besoin, directive `toolchain`) | `go.mod` |
| Node.js et npm | `^20.19.0 \|\| >=22.12.0` ; seulement pour compiler le front, jamais sur le serveur | `web/package.json` (`engines`), `Makefile` |
| GNU make | toute version récente | `Makefile` |
| `dpkg-deb` | pour construire le paquet seulement | `packaging/build-deb.sh` |

Facultatif, pour des essais plus complets (sinon les tests correspondants sont sautés) : `nginx` et
`libnginx-mod-http-cache-purge` (contrôle réel des modèles de vhost par `nginx -t`), un PHP-FPM
(`/usr/sbin/php-fpm<version>`, essai d'Adminer), un MariaDB et un PostgreSQL jetables (§6.4).

Dépendances :

```sh
cd W3Panel
go mod download                                          # modules Go (go.sum)
(cd web && npm ci --ignore-scripts --no-audit --no-fund) # dépendances du front, exactement le verrou
```

`npm ci --ignore-scripts` réinstalle exactement `web/package-lock.json` sans lancer de script d'installation de
paquet ; c'est ce que fait la cible `make front` quand le verrou a changé.

## 2. Organisation du code

La carte des répertoires, des binaires et des paquets est dans
[`../architecture/doc_composants.md`](../architecture/doc_composants.md) ; la liste de référence des paquets de
`internal/` est l'arborescence de `README.md` (fixée par `TestReadmeListsEveryPackage`). En bref : binaires dans
`cmd/` (`w3panel`, `w3panel-api`, `w3paneld`, `w3panel-root`, `w3panel-chown-tree`,
`w3panel-restore-files`, `w3panel-logread`, `w3panel-acmedns`, `w3panel-modtool`), 127 paquets Go au total (`go list ./...`, hors dossiers de `build/`), front dans `web/`,
paquet Debian dans `packaging/`, ressources installées dans `resources/`, migrations SQLite dans
`internal/store/sql/`, documentation dans `docs/`.

## 3. Conventions

Règles du projet (`README.md`, « Conventions du code », tests de
`internal/doccheck`) :

- **Commentaire en français** au-dessus de chaque fonction, méthode et type ; noms explicites, sans abréviation
  obscure.
- **gofmt** : aucun fichier non formaté (`make test` échoue sinon).
- **staticcheck** avec `staticcheck.conf` : toutes les vérifications par défaut sauf `ST1005`, parce que les
  messages d'erreur destinés à l'interface et à la CLI sont des phrases (majuscule, point final) que le catalogue de
  traductions retrouve à partir de leur texte exact.
- **Aucune commande par un shell** : toute commande système passe par `internal/system` (`system.Cmd` : programme
  absolu d'une liste fermée, arguments séparés, délai obligatoire, secrets par l'entrée standard). Un nouveau
  programme root doit être ajouté **à la fois** à `system.RootPrograms()` et à `packaging/sudoers/w3panel`
  (`TestSudoersMatchesAllowlist`). Voir [`../securite/doc_securite.md`](../securite/doc_securite.md) §4.
- **Opérations root** : jamais un programme générique en root ; une opération nouvelle passe par
  `w3panel-root` et ses contrôles sont refaits dans `internal/rootop`
  ([`../modules/doc_systeme-root.md`](../modules/doc_systeme-root.md)).
- **Modules** : le cœur n'importe jamais `internal/modules/…` ; un module n'importe que le contrat
  `internal/module`, ses propres paquets et quelques paquets feuilles (`TestImportBoundaries`). Chaque module
  s'exclut par une étiquette de construction (`w3panel_nogit`, `w3panel_noconsole`, `w3panel_nomcp`, `w3panel_nostaging`,
  fichiers `cmd/<binaire>/modules_<nom>.go`). Voir [`../modules/doc_modules-optionnels.md`](../modules/doc_modules-optionnels.md).
- **Migrations** : fichiers numérotés `internal/store/sql/NNNN_nom.sql`, ajouts seulement, jamais de réécriture
  d'une migration publiée ([`../donnees/doc_modele-donnees.md`](../donnees/doc_modele-donnees.md)).
- **Gabarits** : aucun script en ligne, attribut `on*` ou attribut `style` (CSP stricte, `TestModernPagesCSP`) ;
  comportements par attributs `data-*` dans `web/src/behaviors.js`.
- **Noms interdits** : une liste de noms et de tournures est refusée dans tout fichier texte du projet (code,
  gabarits, traductions, packaging, documentation) ; tests `TestNoVendorNames` et `TestNoOriginalAppReferences`
  (`internal/doccheck`), à lancer après toute écriture de documentation.
- **Nom affiché** : W3Panel, aussi dans le code (module Go `w3panel`, commentaires, messages, G-429) ; les
  identifiants techniques gardent `w3panel` (paquet Debian, binaires, services, comptes, chemins, tables,
  variables `W3PANEL_*`, compte `wpanel`). Ne jamais changer un texte écrit sur un serveur puis relu ou comparé
  (en-têtes des pools, des unités des sites, des vhosts, marqueurs « Écrit par W3Panel », ligne de `/etc/fstab`,
  blocs AppArmor) : la mise à jour réécrirait les fichiers de chaque site ou ne reconnaîtrait plus les siens.
- **Tests anti-régression** : chaque correction ou contrat est fixé par un test, cité dans la décision qui
  l'introduit (§9).

## 4. Compiler

Le front est compilé par Vite **avant** Go, qui l'intègre au binaire par `go:embed`
(`internal/frontend/frontend.go` : `//go:embed all:dist/templates` et `all:dist/assets`) :

```
web/ ──make front (npm ci si le verrou a changé, vite build)──▶ internal/frontend/dist/ ──go build──▶ w3panel
```

Cibles du `Makefile` :

| Cible | Effet |
|---|---|
| `make front` | `npm ci --ignore-scripts --no-audit --no-fund` si `web/package-lock.json` est plus récent que `web/node_modules/.package-lock.json`, puis `npm run build` (`vite build`) |
| `make build` | `front`, puis `CGO_ENABLED=0 go build -trimpath -o build/bin/<binaire>` pour `w3panel`, `w3paneld`, `w3panel-api` |
| `make test` | `front`, `npm test`, `go vet ./...`, `gofmt -l .` (échec si un fichier sort), `go test -timeout 30m ./...` |
| `make deb` | `packaging/build-deb.sh` |
| `make clean` | supprime `build/`, `web/node_modules`, le front compilé et `build.json` (garde les `.keep`) |

Points à connaître :

- **Binaires statiques** : `CGO_ENABLED=0` partout (SQLite par `modernc.org/sqlite`, en Go pur) ; la compilation
  croisée amd64/arm64 est directe.
- **Version** : chaque binaire principal a `var version = "dev"`, remplacée par
  `-ldflags "-X main.version=<version>"`. `make build` ne la pose pas (binaires « dev ») ; `build-deb.sh` pose
  `-s -w -X main.version=$(cat packaging/VERSION)`. Exemple sans `make` :

  ```sh
  (cd web && npm ci --ignore-scripts && npm run build)
  CGO_ENABLED=0 go build -trimpath -ldflags "-X main.version=$(git describe --always)" -o w3panel ./cmd/w3panel
  ```

- **Front non compilé** : `internal/frontend/dist/` n'est pas versionné (seuls les `.keep` le sont, pour que
  `go:embed` compile) ; un `w3panel serve` compilé sans le front refuse de démarrer (« front non compilé »).
  `w3panel-api` et `w3paneld` n'utilisent pas les gabarits.
- **Plugin Vite `w3panel-templates`** (`web/plugins/w3panel-templates.js`) : recopie les gabarits, remplace
  `{{ vite('src/main.js') }}` par les balises des fichiers à empreinte, échoue si un point d'entrée ou un
  `asset('…')` manque, et écrit `internal/frontend/dist/build.json` avec l'empreinte des sources.
  `TestBuildIsFresh` (`internal/frontend/frontend_test.go`) échoue si ce front ne correspond plus aux sources :
  relancer `make front` avant `go test` après toute modification de `web/`.
- **Boucle sur le front** : `cd web && npm run dev` lance `vite build --watch` ; le binaire Go embarquant le front,
  il faut le recompiler après chaque reconstruction.
- **Sans un module** : `go build -tags w3panel_nogit ./...` (de même `w3panel_noconsole`, `w3panel_nomcp`, `w3panel_nostaging`).

## 5. Lancer le panneau en local

Procédure vérifiée le 8 déc. 2026 sur ce dépôt (binaire `dev`, base vide) : le panneau sert ses pages sur la boucle
locale, en HTTP clair, sans root et **sans lancer aucune commande système**.

Les trois réglages qui rendent cela sûr :

- `server.plain_http = "dev"` : HTTP clair, accepté seulement si `server.listen` est une adresse de bouclage
  (`config.Validate`) ; `w3panel-api serve` exige de même un `api.listen` de bouclage (`Config.CheckAPIListen`) ;
  cookies sans `Secure` ni préfixe `__Host-`.
- `system.dry_run = true` : `system.Exec.Run` journalise chaque commande (« simulation : commande non exécutée »,
  programme et arguments, jamais l'entrée standard) et renvoie un succès vide ; `system.Exec.Command` (console)
  renvoie `ErrDryRun`. Aussi par `W3PANEL_SYSTEM_DRY_RUN=1`.
- Tous les chemins de données dans un dossier de travail, y compris `app.basic_auth_file` : si ce fichier existe
  mais est illisible (par exemple sous `/opt/w3panel`, en 0750, sur une machine où W3Panel est installé), le
  panneau répond 503 à tout (`panel.BasicAuthGuard`, échec fermé).

### 5.1 Configuration d'exemple

Dossier de travail `~/w3panel-dev`, fichier `~/w3panel-dev/config.toml` (remplacer `/home/moi` par le vôtre ; les
chemins doivent être absolus, `config.Validate` le contrôle) :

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
basic_auth_file = "/home/moi/w3panel-dev/data/basic-auth"   # absent : pas de basic auth
adminer_socket = ""                                          # vide : Adminer désactivé
version_check_url = ""                                       # vide : aucun appel réseau

[system]
dry_run = true

[api]
listen = "127.0.0.1:8081"
database_path = "/home/moi/w3panel-dev/data/w3panel-api.sq3"
```

Une clé inconnue fait échouer la lecture (`decodeFile` : « clé(s) inconnue(s) »). Toutes les clés et leurs valeurs par
défaut : [`../configuration/doc_configuration.md`](../configuration/doc_configuration.md).

### 5.2 Démarrage

```sh
cd ~/planetservice/W3Panel
make front                                                     # ou make build
CGO_ENABLED=0 go build -trimpath -ldflags "-X main.version=dev-local" -o ~/w3panel-dev/w3panel ./cmd/w3panel

cd ~/w3panel-dev
mkdir -p data
head -c 48 /dev/urandom | base64 -w0 > app_secret && chmod 600 app_secret   # refusé s'il est lisible par tous
./w3panel --config config.toml config check                  # « configuration valide »
./w3panel --config config.toml db migrate --create           # crée la base, applique les 50 migrations
./w3panel --config config.toml serve                         # http://127.0.0.1:8080
```

Au démarrage, le journal affiche notamment « HTTP clair : réservé au développement local… », « gabarits vérifiés »
(`view.Engine.CheckAll`), « system.dry_run : aucune commande système ne sera exécutée » et « panneau à l'écoute ».
`serve` refuse de démarrer si des migrations sont en attente ou si le schéma diffère (`w3panel db check`).

### 5.3 Premier compte

Base vide : toute adresse redirige vers `/admin/user/creation`, qui demande un jeton d'installation d'au moins 16
caractères lu dans `app.setup_token_file` :

```sh
head -c 24 /dev/urandom | base64 -w0 | tr -dc 'A-Za-z0-9' > ~/w3panel-dev/data/setup_token
cat ~/w3panel-dev/data/setup_token     # à coller dans le formulaire
```

Ou par la CLI : `w3panel ctl` lit la configuration dans `W3PANEL_CONFIG` (pas d'option `--config`) et le
profil dans `SUDO_USER` (`cli.ProfileFor`) ; en local, poser `SUDO_USER=root` à la main donne le profil
d'administration :

```sh
printf '%s\n' 'Mot-de-passe-local-1!' | SUDO_USER=root W3PANEL_CONFIG=~/w3panel-dev/config.toml \
  ./w3panel ctl user:add --userName=admin --email=admin@example.test --firstName=Admin --lastName=Local \
  --role=admin --password-stdin
SUDO_USER=root W3PANEL_CONFIG=~/w3panel-dev/config.toml ./w3panel ctl user:list
```

### 5.4 Ce qui marche et ce qui ne marche pas

- Pages, formulaires, sessions, MFA, gestion des comptes, réglages en base : réels.
- Toute action système (création de site, nginx, PHP-FPM, comptes Linux…) est simulée : la commande est journalisée,
  son résultat est vide. Une page qui lit la sortie d'une commande (état d'un service, liste d'un dossier) affiche
  donc un état vide ou par défaut.
- Le panneau lit en revanche des fichiers du système en direct (par exemple `/etc/php`, `/etc/nginx/sites-enabled`,
  `/proc`), sans les modifier.
- Tâches de fond lancées par `serve` : envoi des alertes (rien sans destinataire réglé) et sonde de disponibilité des
  sites (`127.0.0.1:443` chaque minute, rien sans site).
- Relais de l'API (`/api/v1/`) : absent en HTTP clair ; lancer `w3panel-api serve` à part si besoin.
- Console : refusée en simulation (`ErrDryRun`).

## 6. Tests

### 6.1 Organisation

- Tests Go à côté du code (`*_test.go`), dans le même paquet ; aucun test n'exige root, nginx, PHP-FPM ni MariaDB,
  et aucun ne modifie le système (`README.md`). Ceux qui ont besoin d'un outil réel le cherchent et sont sautés
  sinon (`t.Skip`).
- **Faux exécuteur** `system.Fake` (`internal/system/fake.go`) : enregistre chaque `system.Cmd` au lieu de la lancer,
  répond selon `Responses` (clé = `Cmd.Name`) ; `Snapshot`, `Names`, `RootFile`, `WrittenFiles` et `Written`
  permettent de vérifier ce qui aurait été lancé ou écrit en root.
- **Vecteurs figés** dans les `testdata/` des paquets (`auth`, `secret`, `form`, `vhost`, `waf`, `qrcode`, `repos`,
  `appversions`, `store`) : mots de passe, chiffrement, rendus de vhosts, formulaires ; `internal/store/testdata`
  contient des bases de versions publiées (`db-0.5.0.sql`, `db-0.10.0.sql`, `db-0.11.0.sql`) pour essayer les
  migrations.
- **Tests transversaux** : couverture des routes (`TestServedRouteCount`), matrice d'accès
  (`TestAdminRoutesRefuseNonAdmins`, `TestSiteRoutesRefuseUnassignedUser`), liste sudo
  (`TestSudoersMatchesAllowlist`), assemblage commun des services (`TestPanelUsesServicesBuild`), frontières des
  modules (`TestImportBoundaries`), CSP (`TestModernPagesCSP`), traductions (`internal/i18n`).
- **Paquet et scripts** : `packaging/*_test.go` lance les scripts du paquet (`w3panel-setup`,
  `w3panel-install`, scripts de `libexec`, script d'amorçage) contre une fausse racine
  (`W3PANEL_TEST_ROOT`) et de faux programmes (`W3PANEL_TEST_BIN`), et contrôle le contenu du paquet
  (`TestBuildDebShipsEveryFile`), le durcissement des unités (`TestPanelUnitsHardenedButSudoCompatible`), la
  licence, Adminer figé (`TestAdminerPinned`).
- **Front** : `npm test` lance `node --test plugins/*.test.js src/*.test.js` (plugin Vite et comportements).
- **Documentation** : `internal/doccheck` vérifie que chaque test cité dans `docs/` (français et anglais) existe
  (`TestDocumentedTestsExist`), que `README.md` cite chaque paquet de `internal/` (`TestReadmeListsEveryPackage`) et
  les deux règles de noms du §3.

### 6.2 Lancer les tests

```sh
make test                                    # tout : front, npm test, go vet, gofmt, go test (≈ 30 min au plus)
go test ./internal/auth/ ./internal/session/ # un ou plusieurs paquets
go test -run TestCSRF ./internal/session/    # un test
go test -count=1 ./internal/doccheck/        # documentation (quelques secondes)
go test -race ./...                          # détecteur de concurrence (fait chaque nuit par la CI)
```

Le paquet `internal/panel` dure à lui seul environ 9 minutes : la limite par défaut de 10 minutes de `go test` était
atteinte sous la charge de toute la suite, d'où `-timeout 30m` dans le `Makefile`.

### 6.3 Essais sensibles au système

`internal/vhosttpl`, `internal/webaccess`, `internal/rootop` et `packaging` font plus d'essais réels quand `nginx`,
`setfacl` ou `sshd` sont présents ; la CI les lance dans `debian:13` et `ubuntu:26.04` sous un compte ordinaire (§8).

### 6.4 Essais contre de vrais serveurs SQL

Activés seulement si les variables sont posées (serveurs **jetables**) :

| Variable | Format | Tests |
|---|---|---|
| `W3PANEL_TEST_MYSQL` | `hôte:port:utilisateur:mot de passe` | `internal/mysqladmin` (`TestAgainstRealServerOptIn`) |
| `W3PANEL_TEST_PG` | `hôte:port:utilisateur:mot de passe` | `internal/pgadmin` |
| `W3PANEL_TEST_PG_BIN` | dossier de `pg_dump` et `psql` | `TestRealDumpRestore` |

Exemple identique à la CI : `W3PANEL_TEST_MYSQL=127.0.0.1:3306:root:w3panel-ci`,
`W3PANEL_TEST_PG=127.0.0.1:5432:lpci:w3panel-ci` (rôle `CREATEDB CREATEROLE`, pas superutilisateur).

## 7. Vérifications de qualité et de sécurité

| Outil | Commande | Où |
|---|---|---|
| `go vet` | `go vet ./...` (et `go vet -tags w3panel_nogit ./...`) | `make test`, CI |
| `gofmt` | `gofmt -l .` doit être vide | `make test` |
| staticcheck 0.8.2 | `go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...` | CI (chaque poussée) |
| govulncheck 1.9.0 | `go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...` | CI de nuit |
| Détecteur de concurrence | `go test -race -timeout 40m ./...` | CI de nuit |
| Règles du pare-feu applicatif | `packaging/waf/check-rules.sh` (dans un conteneur Debian 13 ou Ubuntu 26.04) | CI |

Aucun autre analyseur (lint JavaScript, audit npm) n'est lancé : `npm ci` est appelé avec `--no-audit`.

## 8. Intégration continue

Fichier `.github/workflows/ci.yml` **à la racine du dépôt** (pas dans `W3Panel/`), tâches lancées dans
`W3Panel/` (`defaults.run.working-directory`), permissions `contents: read`, versions des outils figées,
actions officielles de GitHub seulement.

| Tâche | Quand | Contenu |
|---|---|---|
| `tests` | poussée sur `main`, pull request | Ubuntu 24.04, services MariaDB 11.8 et PostgreSQL 18 jetables, Go selon `go.mod`, Node.js 22, `nginx` et `libnginx-mod-http-cache-purge` installés ; `make test` avec `W3PANEL_TEST_MYSQL` et `W3PANEL_TEST_PG` ; `go build` et `go vet` avec `-tags w3panel_nogit` ; staticcheck |
| `systems` | poussée, pull request | dans `debian:13` et `ubuntu:26.04` : `nginx`, `acl`, `openssh-server`, `sudo` ; `go test -count=1 ./internal/vhosttpl/ ./internal/webaccess/ ./internal/rootop/ ./packaging/` sous un compte ordinaire `ci`, puis les vhosts de référence d'un proxy inverse configuré (`TestVectorsPassNginxCheck`) |
| `waf-rules` | toujours | `packaging/waf/check-rules.sh` dans `debian:13` et `ubuntu:26.04`, en amd64 et arm64 |
| `nightly` | chaque nuit à 3 h 17 (UTC) et à la demande, si `waf-rules` réussit | `make front`, `go test -race`, govulncheck, `packaging/build-deb.sh --arch amd64` et `--arch arm64`, `go test ./packaging/`, paquets et `w3panel-install` gardés 14 jours comme artefacts |

## 9. Contribuer

- **Documentation** : documents de `docs/fr/` nommés `doc_*.md`, traduits dans `docs/en/` (noms anglais) ; toute
  modification se fait dans les deux langues. Les plans `todo_*`, lots `lot_*`, audits et comparaisons restent locaux. Trois
  documents sont livrés dans le paquet (`README.md`, `docs/fr/installation/doc_installation.md`, `docs/fr/api/doc_api-rest.md`, copiés par
  `build-deb.sh` dans `/usr/share/doc/w3panel/`).
- **Décisions** : toute décision d'architecture s'ajoute à `decisions.md` (journal local, non publié) sous un nouveau numéro
  `## G-xxx — Titre` (dernier au moment de l'écriture : G-428), avec contexte, décision, conséquences et les tests
  qui la fixent (noms entre accents graves : `TestDocumentedTestsExist` vérifie qu'ils existent). Une décision
  remplacée garde son texte et reçoit une ligne **Statut**.
- **Limites et constats** : toute limite, tout constat ou toute question ouverte va dans
  [doc_limites-et-constats.md](doc_limites-et-constats.md) (numéros `L…`, `C…`, `Q…`, jamais réutilisés), avec son état. Une limite
  réglée est retirée, sa trace reste dans `decisions.md` ; on ne garde pas de liste de problèmes corrigés.
- **Traductions** : catalogues XLIFF dans `internal/i18n/translations/` (`messages.<langue>.xlf`,
  `security.<langue>.xlf`, `validators.<langue>.xlf`, 33 langues), intégrés au binaire. La clé est le texte anglais ;
  un libellé nouveau reste en anglais tant qu'il n'est pas traduit, et une traduction ne s'ajoute que sur demande.
  Paramètres `%nom%` identiques entre source et cible (`TestCatalogFilesConsistent`), littéraux des gabarits passés
  par `t("…")` (`TestTemplatesTranslateLiterals`), formes plurielles « a|b|c » choisies par `%count%`.
- **Avant de proposer un changement** : `make test` (au minimum `gofmt -l .`, `go vet ./...` et les tests des paquets
  touchés, plus `go test ./internal/doccheck/` si la documentation change).
- **Messages de commit** : forme observée dans l'historique, « W3Panel : <objet> » ou, pour une version,
  « W3Panel X.Y.Z : <contenu> ».

## 10. Publier une version

Processus technique tel que les scripts du dépôt le font :

1. **Numéro** : `packaging/VERSION` (une ligne, `0.65.1` aujourd'hui) ; il est lu par `build-deb.sh`,
   `deploy-ssh.sh` et `publish-release.sh`. L'état de la version est aussi décrit dans `README.md` (historique des
   versions) et dans le badge de version de `README.md` et `README.fr.md` à la racine.
2. **Paquets** : `packaging/build-deb.sh --arch amd64` puis `--arch arm64` (sans root, `dpkg-deb
   --root-owner-group`) : compile le front, les binaires en `CGO_ENABLED=0` avec `-s -w -X main.version=<version>`,
   assemble l'arborescence et écrit `build/deb/w3panel_<version>_<arch>.deb` et `build/deb/w3panel-install`. Le
   paquet Debian s'appelle toujours `w3panel`.
3. **Empreintes et signature** : `packaging/release-site/sign-release.sh`, dans un terminal (il demande la phrase de passe
   de la clé). Il copie `release-site/install` dans `build/deb`, écrit `SHA256SUMS` (les deux paquets, `w3panel-install`,
   `install`), le signe (`SHA256SUMS.sig`, Ed25519 par `openssl`) et contrôle la signature avec `packaging/keys/`.
4. **Tag** : `w3panel-v<version>`, sur le commit publié sur GitHub ; il doit porter un dossier `W3Panel/`
   identique à celui de `HEAD`, et la CI de ce commit doit avoir réussi.
5. **Site de distribution** w3panel.siladel.fr : `packaging/release-site/publish-release.sh` (sans root ; dossier
   `/var/www/w3panel.siladel.fr/htdocs/release`, dépôt GitHub `W3Panel-Community/w3panel` pour le contrôle du tag et de la CI ;
   préparé une fois par `packaging/release-site/setup-vhost.sh`, en root, qui installe aussi la redirection 301 de
   l'ancienne adresse, et y recopie une fois les versions déjà publiées, G-429) :
   - refuse si `W3Panel/` a des modifications non commitées, si le tag est absent de GitHub, si son arbre
     `W3Panel/` diffère de `HEAD:W3Panel` ou si aucune exécution réussie de la CI n'existe pour ce commit
     (`gh api`, `gh` connecté) ; `--force-without-ci` saute ce contrôle ;
   - vérifie `SHA256SUMS` et sa signature, et que `install` n'a pas changé depuis ; copie les six fichiers dans `release/<version>/` (copie sous un nom temporaire puis
     renommage), refuse de remplacer une version déjà publiée avec d'autres fichiers sans `--force` ;
   - met à jour le script d'amorçage `release/install` et, sauf `--no-latest`, `release/LATEST`.
6. **Clés** : `packaging/release-site/signing-key.sh` crée une clé courante et une clé de secours, privées, chiffrées par une
   phrase de passe, dans `~/.config/w3panel-signing/` (la clé de secours est à sortir du poste). Il écrit les clés publiques
   dans `packaging/keys/` et dans `release-site/install` ; `TestInstallHasReleaseKeys` contrôle qu'elles sont les mêmes.
   Changer de clé : `--name w3panel-release-2`, publier une version signée par l'ancienne clé ou celle de secours (les
   serveurs reçoivent ainsi les nouvelles clés), puis `sign-release.sh --published --key …` si l'ancienne est retirée de
   `packaging/keys/`. Un paquet construit sans clé est un paquet d'essai : il ne peut pas être publié.
7. **Release GitHub** : **Non vérifié** : aucun script du dépôt ne la crée ; elle se fait hors scripts.

Installation et mise à jour depuis le site de distribution (`packaging/release-site/install`, `w3panel-install`,
retour arrière automatique) : [`../installation/doc_installation.md`](../installation/doc_installation.md).
Déploiement direct d'un paquet construit sur un serveur d'essai : `packaging/deploy-ssh.sh utilisateur@serveur
[--update] [--build]` (copie dans `~/w3panel-deploy`, empreintes vérifiées, puis installation).
