# Front web du panneau

[English](../../en/modules/frontend.md) · **Français**

Ce document décrit le front du panneau, dans `web/` : outillage (Vite, Tailwind), gabarits, scripts de `web/src`, règles de sécurité appliquées côté navigateur, tests JavaScript, et la marche à suivre pour ajouter une page ou un composant. Le rendu côté serveur (moteur `internal/view`, fonctions des gabarits, intégration par `internal/frontend`, CSP posée par `internal/panel`) est décrit dans [doc_noyau-panneau.md](doc_noyau-panneau.md) § 7, 8 et 15.5. La compilation (`make front`, `make build`) et le lancement des tests sont dans [doc_developpement.md](../developpement/doc_developpement.md) § 4 et 6.

Sommaire :

1. [Organisation de web/](#1-organisation-de-web)
2. [Chaîne de compilation](#2-chaîne-de-compilation)
3. [Gabarits](#3-gabarits)
4. [Amorçage : src/main.js](#4-amorçage--srcmainjs)
5. [Comportements communs : src/behaviors.js](#5-comportements-communs--srcbehaviorsjs)
6. [Modules chargés à la demande](#6-modules-chargés-à-la-demande)
7. [Styles et thèmes : src/app.css](#7-styles-et-thèmes--srcappcss)
8. [Sécurité côté navigateur](#8-sécurité-côté-navigateur)
9. [Tests](#9-tests)
10. [Ajouter une page ou un composant](#10-ajouter-une-page-ou-un-composant)
11. [Écarts relevés](#11-écarts-relevés)

## 1. Organisation de web/

| Chemin | Contenu |
|---|---|
| `web/package.json` | paquet `w3panel-web` (privé, `"type": "module"`), Node.js `^20.19.0 \|\| >=22.12.0` (`engines`), dépendances et scripts |
| `web/package-lock.json` | versions verrouillées ; `make front` lance `npm ci` quand ce fichier est plus récent que `node_modules/.package-lock.json` |
| `web/vite.config.js` | configuration de Vite (§ 2) |
| `web/plugins/w3panel-templates.js` | plugin Vite qui recopie les gabarits (§ 2.2) ; test : `w3panel-templates.test.js` |
| `web/templates/` | 210 gabarits Twig rendus par gonja (§ 3) |
| `web/src/` | `main.js` (point d'entrée unique), `behaviors.js`, modules chargés à la demande, `app.css`, tests `*.test.js` |
| `web/public/assets/images/` | logos, favicons (recopiés tels quels dans `dist/assets/images/`) |
| `web/node_modules/` | dépendances installées, ignorées par Git (`web/.gitignore`) |

Toutes les dépendances sont des `devDependencies` à version exacte (`package.json`) : elles ne servent qu'à la compilation, rien n'est chargé depuis un CDN.

| Paquet | Version | Usage |
|---|---|---|
| `vite` | 8.3.5 | compilation, découpage en morceaux chargés à la demande |
| `tailwindcss`, `@tailwindcss/vite` | 4.3.3 | feuille de style (`src/app.css`) |
| `flowbite` | 4.0.2 | menus déroulants, tiroir de navigation, info-bulles ; thème et plugin Tailwind |
| `@alpinejs/csp` | 3.17.5 | Alpine en version CSP (composant `fileManager`) |
| `@fontsource-variable/inter` | 5.3.0 | police Inter servie par le panneau |
| `chart.js` | 4.6.1 | graphiques des tableaux de bord (`src/charts.js`) |
| `ace-builds` | 1.45.0 | éditeur de code (`src/editor.js`) |
| `@xterm/xterm`, `@xterm/addon-fit` | 6.0.0, 0.11.0 | terminal du module Console (`src/xterm.js`) |
| `psl` | 1.15.0 | liste des suffixes publics (`src/domain.js`) |

Scripts (`package.json`) :

| Script | Commande | Usage |
|---|---|---|
| `npm run build` | `vite build` | compilation unique (appelée par `make front` et `packaging/build-deb.sh`) |
| `npm run dev` | `vite build --watch` | recompilation à chaque modification ; il n'y a pas de serveur de développement Vite (le plugin des gabarits ne s'applique qu'au build) |
| `npm test` | `node --test plugins/*.test.js src/*.test.js` | tests du plugin et des modules (§ 9) |

## 2. Chaîne de compilation

### 2.1 vite.config.js

| Option | Valeur | Raison (commentaires du fichier) |
|---|---|---|
| `root` | `web/` | |
| `base` | `/` | les balises produites pointent vers `/assets/build/…` |
| `publicDir` | `public` | `public/assets/…` recopié dans `dist/assets/…` |
| `plugins` | `tailwindcss()`, `w3panelTemplates({ outDir, sourceRoot: root })` | |
| `build.outDir` | `../internal/frontend/dist` | intégré ensuite au binaire par `go:embed` (`internal/frontend/frontend.go`) |
| `build.emptyOutDir` | `false` | dossier hors de `web/` ; le plugin vide lui-même la sortie en gardant les `.keep` |
| `build.assetsDir` | `assets/build` | fichiers à empreinte, servis avec un cache d'un an (`internal/web`) |
| `build.manifest` | `false` | le plugin écrit les balises directement dans les gabarits : Go n'a aucun manifeste à lire |
| `build.assetsInlineLimit` | `0` | aucune ressource en `data:` (polices notamment) |
| `build.sourcemap` | `false` | |
| `rollupOptions.input` | `{ main: src/main.js }` | un seul point d'entrée ; les autres modules sont des `import()` dynamiques |

Résultat dans `internal/frontend/dist/` :

```text
dist/templates/…                     gabarits recopiés, vite() remplacé
dist/assets/build/main-<hash>.js     point d'entrée (+ main-<hash>.css)
dist/assets/build/<module>-<hash>.js morceaux chargés à la demande (charts, console, editor, logs…)
dist/assets/build/*.woff2, *.png…    polices Inter, images d'Ace, de Flowbite
dist/assets/images/…                 copie de web/public/assets/images
dist/build.json                      empreinte des sources, nombre de gabarits, points d'entrée
```

Exemple de `dist/build.json` :

```json
{
  "sources": "d0b0d494f2b88156d50d75c8ba5c05eb5cdaa202906a9ae069f82535aa2708ab",
  "templates": 210,
  "entries": {
    "src/main.js": {
      "file": "assets/build/main-Bm8eQWxK.js",
      "css": ["assets/build/main-DeYv9mrZ.css"]
    }
  }
}
```

### 2.2 Plugin w3panel-templates

`web/plugins/w3panel-templates.js` (plugin `w3panel-templates`, `apply: 'build'`) traite les gabarits comme du texte : le moteur HTML de Vite ne comprend pas la syntaxe `{% %}`.

| Étape (crochet Vite) | Effet |
|---|---|
| `buildStart` | vide `dist/templates` et `dist/assets` sauf les fichiers `.keep`, supprime `dist/build.json` |
| `generateBundle` | `collectEntries(bundle, root)` : pour chaque morceau d'entrée, fichier produit et CSS importées (`viteMetadata.importedCss`) |
| `closeBundle` | pour chaque fichier de `templates/` (ordre des octets) : `renderTemplate` puis écriture dans `dist/templates/` ; erreur `gabarits invalides : …` si au moins un gabarit est fautif ; écriture de `build.json` |

`renderTemplate(source, name, { entries, base, publicDir })` :

- remplace `{{ vite('src/main.js') }}` (guillemets simples ou doubles, `{{-`/`-}}` acceptés, expression `VITE_TAG`) par les balises du build, feuilles de style d'abord :

  ```html
  <link rel="stylesheet" href="/assets/build/main-DeYv9mrZ.css"><script type="module" src="/assets/build/main-Bm8eQWxK.js"></script>
  ```

- signale une erreur si le point d'entrée nommé n'existe pas ;
- contrôle chaque `asset('…')` **littéral** (expression `ASSET_CALL`) : le fichier doit exister dans `public/` (avec ou sans `/` initial, chaîne de requête ignorée). Un `asset()` construit par concaténation (`~`) n'est pas contrôlé ;
- laisse le reste du gabarit intact.

`sourceDigest(root)` : SHA-256 de `chemin\0sha256(contenu)\n` pour chaque fichier de `web/` hors `node_modules`, triés par octets. Le même calcul existe en Go (`internal/frontend/digest.go`) ; `TestSourceDigestMatchesJS` (Go) et le test « empreinte de référence partagée avec Go » (JS) fixent la même valeur de référence. `TestBuildIsFresh` compare l'empreinte de `build.json` aux sources : un front non reconstruit après une modification de `web/` fait échouer `go test ./internal/frontend/`.

Tests du plugin (`plugins/w3panel-templates.test.js`, 7 cas) : remplacement de `vite()`, point d'entrée inconnu, `asset()` présent ou absent, `asset()` dynamique non contrôlé, gabarit inchangé par ailleurs, stabilité et sensibilité de l'empreinte, empreinte de référence.

### 2.3 Contrôles côté Go

| Contrôle | Où | Effet |
|---|---|---|
| front absent | `frontend.Templates`, `frontend.Assets` | `ErrNotBuilt` si `dist/templates` ou `dist/assets` ne contient que `.keep` ; `view.New` échoue, le panneau ne démarre pas |
| tous les gabarits compilent | `view.Engine.CheckAll`, appelé par `internal/app/app.go` au démarrage de `serve` | une erreur de syntaxe, d'héritage ou d'inclusion arrête le panneau (« gabarits : … ») |
| même nombre de gabarits | `TestAllTemplatesParse` (`internal/view/parse_test.go`) | gabarits intégrés = fichiers de `web/templates` |
| aucun `vite(` restant, entrée présente | `TestEmbeddedBuild` (`internal/frontend/frontend_test.go`) | |

## 3. Gabarits

### 3.1 Arborescence

| Dossier | Fichiers | Contenu |
|---|---|---|
| `Layout/` | 4 | mises en page (§ 3.2) |
| `UI/` | 13 | composants communs (§ 3.3) |
| `Admin/` | 110 | administration : `ApiKey`, `Aws`, `CloudSnapshots`, `Do`, `Event`, `Gce`, `Hetzner`, `Instance`, `Modules`, `Notification`, `Protection`, `RemoteBackup`, `Security`, `Settings`, `SiteUsage`, `User`, `Vultr`, `Zfs` |
| `Frontend/` | 70 | `Dashboard`, `Login`, `Site` (onglets d'un site, `New/` pour la création, `Logs/`, `Protection/`), `User` (compte) |
| `Module/` | 13 | gabarits des modules optionnels : `Console/`, `Git/`, `Mcp/` (voir [doc_modules-optionnels.md](doc_modules-optionnels.md)) |

Les noms sont résolus depuis la racine de `templates/` quel que soit le gabarit appelant (`view.rootLoader`), noms contenant `..` refusés. Les sous-dossiers `Partial/` regroupent les fragments inclus. Certains fragments sont rendus seuls pour être renvoyés en JSON : lignes des journaux (`Frontend/Site/Logs/*-log-messages.html.twig`, clé `logMessagesHtml` de `internal/panel/logs.go`), listes d'instantanés et de sauvegardes (`Admin/*/Snapshots/snapshots-list.html.twig`, `Admin/RemoteBackup/backups-list.html.twig`).

Les gabarits des modules sont intégrés au binaire même quand le module est exclu par une étiquette de construction : `internal/frontend/frontend.go` n'a pas d'étiquette, et `CheckAll` les compile tous.

### 3.2 Mises en page

Toute page étend `Layout/base.html.twig`, directement ou non (132 pages : 89 par `Layout/app`, 40 par `Layout/site`, 3 par `Layout/auth`) ; les 74 autres fichiers sont des fragments sans `extends`. `TestNoLegacyPages` (`internal/view/parse_test.go`) refuse une page (doctype ou `extends`) qui n'arriverait pas à `Layout/base.html.twig`.

| Gabarit | Étend | Rôle | Blocs |
|---|---|---|---|
| `Layout/base.html.twig` | — | document HTML : `lang` (et `dir="rtl"` pour `ar`, `fa`, `he`), classe `dark` si `isDarkMode`, `data-skin` si le thème n'est pas `nordique`, favicons par `asset()`, `<meta property="csp-nonce">` si `styleNonce` est fourni, `{{ vite('src/main.js') }}`, fenêtre `UI/confirm-dialog.html.twig` en fin de `<body>` | `title`, `pageTitle`, `nav` (posé sur `<body data-nav>`), `page` |
| `Layout/app.html.twig` | base | pages connectées : `UI/sidebar.html.twig`, annonce (`render_controller('W3Panel\\UI::announcement')`), barre du haut (cloche des notifications pour `ROLE_ADMIN`, bascule de thème, menu du compte Flowbite), `<main>`, pied de page (`render_controller('W3Panel\\UI::footer')`) | `breadcrumb`, `body` ; `nav` choisit l'entrée active du menu |
| `Layout/auth.html.twig` | base | pages sans session (connexion, double authentification, premier administrateur) : logo, bascule de thème, pied de page | `authWidth` (`max-w-sm` par défaut), `body` |
| `Layout/site.html.twig` | app | pages d'un site : fil d'Ariane, bandeau de suspension (`site.suspended`), bandeau de quota (`diskQuota`), en-tête (domaine, type, compte du site et IP copiables), onglets du cœur puis `moduleSiteTabs(...)`, actions personnalisées (`siteActions(...)`, une fenêtre `UI/site-action-dialog.html.twig` par action), messages flash | `siteTab` (onglet actif), `siteBody` |

Exemple réel d'onglet de site (`web/templates/Module/Console/site.html.twig`) :

```twig
{% extends 'Layout/site.html.twig' %}
{% block pageTitle %}Console{% endblock %}
{% block siteTab %}console{% endblock %}
{% block siteBody %}
{% from 'UI/ui.html.twig' import icon %}
<section class="card" data-console …>
```

### 3.3 Composants UI

| Fichier | Rôle | Variables attendues |
|---|---|---|
| `UI/ui.html.twig` | macros : `icon(name, cls='size-5')` (tracés Heroicons 2 en SVG en ligne), `field(f)`, `fieldHelp(f, help)`, `password(f, id, autofill=true, length=20)` (bouton `data-generate-password`), `toggle(f, help='')` (case en interrupteur `.switch`), `info(label, value, copy=false)` (`data-copy`) | import : `{% from 'UI/ui.html.twig' import icon, field %}` |
| `UI/confirm-dialog.html.twig` | fenêtre `#confirm-dialog` utilisée par `data-confirm` | — |
| `UI/flash.html.twig` | messages flash par type (`success`, `danger`, `warning`, `info`) | `flashBagMessages` |
| `UI/form-errors.html.twig` | erreurs globales d'un formulaire | `formErrors` |
| `UI/page-header.html.twig` | titre et sous-titre de page | `title`, `subtitle` |
| `UI/sidebar.html.twig` | menu latéral ; tiroir Flowbite (`data-drawer-*`) sous 1024 px | `nav` |
| `UI/tab-nav.html.twig`, `UI/tab-nav-toggle.html.twig` | onglets d'un site et de Paramètres, en liste ou en tuiles (cookie `site_nav`), menu burger | `navTabs`, `navActive`, `navActions` |
| `UI/site-action-dialog.html.twig` | fenêtre d'une action personnalisée du site | `a` (entrée de `siteActions()`) |
| `UI/protection-nav.html.twig` | sous-navigation des pages Protection | `protectionNav`, `protectionSection`, `protectionCurrent` |
| `UI/announcement.html.twig` | annonce non lue, fermée par `data-announcement-close` | `announcement` |
| `UI/footer.html.twig` | pied de page : version si connecté, sélecteur de langue (`data-auto-submit`) | — |
| `UI/disk-quota-banner.html.twig` | bandeau de quota de disque | `diskQuota`, `domain` (facultatif) |

### 3.4 Conventions d'écriture

- **Syntaxe** : Twig, interprétée par gonja v2 (`internal/view`). Fonctions et filtres disponibles : voir [doc_noyau-panneau.md](doc_noyau-panneau.md) § 8. Les données manquantes doivent être absentes et non `nil` imbriquées, et les types comparés aux constantes `constant(…)` doivent être exacts (commentaire de paquet de `internal/view/view.go`).
- **Traductions** : `t("Texte anglais", {'%param%': valeur})` pour les libellés (texte traduit non échappé, paramètres échappés, `TestTransParamsEscaped`) ; le filtre `|trans` sert aux valeurs venues des données (noms des langues du pied de page, messages d'erreur de connexion) et son résultat est échappé. Le texte anglais est la clé des fichiers XLIFF (`internal/i18n`).
- **Jetons CSRF** : soit le formulaire est produit par `form_start(…)`/`form_end(…)` (`internal/form`, `form_end` pose le jeton), soit le gabarit pose le champ à la main, avec l'identifiant que le gestionnaire vérifie :

  ```twig
  <form method="post" action="{{ path('wpanel_admin_service_restart', {'name': service.serviceName}) }}" class="contents">
    <input type="hidden" name="_token" value="{{ csrf_token('service-restart') }}">
  ```

  Pour les appels en JavaScript, le jeton passe par un attribut (`data-token="{{ csrf_token('php-version') }}"`, `data-csrf` pour le gestionnaire de fichiers, `data-console-token` pour le WebSocket).
- **Aucun formulaire imbriqué** : un bouton qui doit envoyer un autre formulaire s'y relie par `form="…"` (`TestTemplatesNoNestedForms`, `internal/view/nestedforms_test.go`).
- **Classes de formulaire** : les champs ne sont stylés que dans un conteneur `.form-modern` (ou par la classe `.input`) ; un gabarit qui pose `form-control`, `form-label`, `form-select` ou `form-check-input` sans `form-modern` est refusé par `TestLegacyFormClassesInsideFormModern`.
- **Aucun script ni style dans le HTML** : pas de `<script>` hors build, pas d'attribut `on*`, pas d'attribut `style`, pas de `<style>` (§ 8). Les comportements passent par des attributs `data-*` (§ 5) ou par Alpine (§ 4).
- **Nonce de style** : seule la page Console en reçoit un (variable `styleNonce`, posée par `moduleHost.RenderSiteWithStyleNonce` dans `internal/panel/modules.go`, même nonce que l'en-tête CSP de la réponse) ; `Layout/base.html.twig` le place dans `<meta property="csp-nonce" nonce="…">`, d'où `src/console.js` et le chargeur de Vite le lisent. Aucun gabarit n'écrit de balise `<style nonce>`.
- **Données JSON dans un attribut** : filtre `json_attr` (échappé), jamais `json_encode` dans un attribut (`TestJSONAttrEscaped`). Exemple : `data-series="{{ c[1]|json_attr }}"` (`Frontend/Dashboard/index.html.twig`).
- **Libellés pour le JavaScript** : passés en attributs traduits côté serveur (`data-t-new-folder="{{ t("New Folder") }}"` dans `Frontend/Site/file-manager.html.twig`, `data-console-labels` en JSON, éléments `[data-l]` de la fenêtre des extensions PHP) ; les scripts n'ont pas de catalogue de traductions.

## 4. Amorçage : src/main.js

`main.js` est le seul point d'entrée (`{{ vite('src/main.js') }}` dans `Layout/base.html.twig`). Dans l'ordre :

1. `import './app.css'` : feuille de style (extraite par Vite en `main-<hash>.css`).
2. `import 'flowbite'` : Flowbite s'initialise au chargement de la page (événement `load`, `flowbite/lib/esm/index.js`) sur ses attributs `data-dropdown-toggle`, `data-drawer-*`, `data-tooltip-target`. Un élément est piloté par Flowbite ou par Alpine, jamais par les deux (commentaire de `main.js`).
3. `installBehaviors(document)` : comportements communs (§ 5).
4. Chargements conditionnels : chaque module n'est importé (`import()`, morceau séparé) que si la page contient son attribut déclencheur :

| Sélecteur présent dans la page | Module | Fonction appelée |
|---|---|---|
| `[data-domain-helper]` | `domain.js` | `installDomainHelpers(document)` |
| `[data-code-editor]` | `editor.js` | `installEditors(document)` |
| `[data-logs]` | `logs.js` | `installLogs(document)` |
| `[data-log-viewer]` | `logviewer.js` | `installLogViewer(document)` |
| `[data-service-restart]` | `services.js` | `installServices(document)` |
| `[data-php-versions]` | `phpversions.js` | `installPHPVersions(document)` |
| `[data-app-operations][data-job-running]` | `applications.js` | `installApplications(document)` |
| `[data-pg-install]` | `postgresql.js` | `installPostgreSQL(document)` |
| `[data-host-key], [data-restore-job]` | `remotebackup.js` | `installRemoteBackup(document)` |
| `dialog[data-site-action-dialog] [data-site-action-state="running"]` | `siteaction.js` | `installSiteActions(document)` |
| `[data-sqlite-picker]` | `sqlitepicker.js` | `installSQLitePicker(document)` |
| `[data-console]` | `console.js` (puis `xterm.js` à l'ouverture) | `installConsole(document)` |
| `[data-chart]` | `charts.js` | `renderCharts(document)` |

5. Alpine : `Alpine.data('fileManager', fileManager)` (seul composant enregistré ; `filemanager.js` est importé statiquement), `window.Alpine = Alpine`, `Alpine.start()`.

Alpine est la version CSP (`@alpinejs/csp`) : aucune expression n'est évaluée. Les directives des gabarits ne nomment que des propriétés, des accesseurs ou des méthodes du composant (`x-show="hasSelection"`, `@click="renameItem"`, `:class="rowClass"`, `x-model="dialog.value"`) ; dans une boucle `x-for="item in items"`, les méthodes lisent l'élément par `this.item`. La règle `[x-cloak] { display: none !important; }` est dans `app.css`.

## 5. Comportements communs : src/behaviors.js

`installBehaviors(doc)` pose des écouteurs délégués sur le document (`click`, `input`, `change`, `submit`, `close`) et sur la fenêtre (`submit`, `pageshow`, `pagehide`), puis traite au chargement les éléments qui en ont besoin. Aucun gabarit n'a besoin de code pour ces comportements : il suffit de l'attribut.

| Attribut | Effet |
|---|---|
| `data-confirm="Message"` (+ `data-confirm-tone="neutral"`, `data-confirm-label`) | fenêtre `#confirm-dialog` avant de suivre le lien ou d'envoyer le formulaire ; focus sur « Cancel » ; repli sur `window.confirm` sans la fenêtre |
| `data-confirm-event` | après confirmation, l'élément reçoit l'événement `lp:confirmed` (bouillonnant) au lieu d'être suivi : c'est ainsi que `services.js`, `phpversions.js`, `postgresql.js` prennent la main |
| `data-copy` / `data-copy="valeur"` | copie dans le presse-papiers, `data-copied` posé 1,5 s |
| `data-theme-toggle` | bascule la classe `dark` de `<html>` et écrit le cookie `theme=dark` (180 jours, `SameSite=Lax`, `Secure` en HTTPS, `themeCookie`) ; le serveur le lit (`isDarkMode`) |
| `data-auto-submit` (sur `<select>` ou une case à cocher) | envoie le formulaire au changement (sélecteur de langue, « Enable on new sites » des modules) |
| `data-generate-password="id"` (+ `data-password-length`, `data-autofill`) | mot de passe aléatoire (`generatePassword` : `crypto.getRandomValues`, tirage par rejet sur un alphabet sans caractères ambigus, longueur bornée à 20..128) |
| `data-announcement-close` | `POST` vers `data-url` (`/announcement/read`) avec `announcementId` et `_token` (`data-token`, jeton `announcement-read`), puis retire l'annonce |
| `data-append-to="id"` + `data-append-value` | ajoute une valeur à une liste « a,b » sans doublon (« ajouter mon IP ») |
| `data-php-version-from` / `data-php-version-target` | le select de version PHP suit le modèle choisi |
| `data-cron-template-from` / `data-cron-prefix` | un modèle cron remplit minute, heure, jour, mois, jour de semaine |
| `data-list-add="id"` / `data-list-remove` / `data-list-item` | listes répétables depuis un `<template>` |
| `input[name=passphrase][data-passphrase]` (+ `data-passphrase-if-field`, `data-passphrase-if-values`) | à l'envoi, demande la passphrase de la clé SSH dans `#passphrase-dialog` (module Git), champ vidé à `pagehide` |
| `data-dialog-open="id"`, `data-dialog-close`, `dialog[data-dialog-show]` | ouverture et fermeture des `<dialog>` ; ouverture au chargement (saisie refusée réaffichée) |
| `a[data-dialog-load="id"]` | `loadDialog` : lit la page du lien, y prend la fenêtre `<dialog id>` et l'ouvre sans quitter la page (formulaires d'un reverse proxy). Page sans cette fenêtre, en erreur, ou clic avec Ctrl, Maj, Alt ou Cmd : le lien est suivi |
| `input[data-domain-name]` | le bouton d'envoi n'est actif que si la saisie égale le domaine (suppression d'un site) ; saisie effacée à la fermeture de la fenêtre |
| `data-mirror="id"` | affiche en direct la valeur d'un champ |
| `data-show-when="id"` (+ `data-show-values`, `data-clear-when-hidden`) | section visible selon un select, une case ou un groupe radio ; champs masqués rendus non obligatoires |
| `data-collect-into="id"` | cases cochées réunies dans un champ « a,b » |
| `data-copy-select`, `data-copy-target`, `data-copy-empty` | recopie le choix d'un select dans un champ |
| `data-disable-unless="id"` | case désactivée et décochée tant que la case `#id` ne l'est pas |
| `input[type=file][data-max-bytes="n"]` (+ `data-max-message`) | fichier plus grand que `n` octets refusé par la validation du navigateur, avant l'envoi (`fileTooLarge`) ; le serveur contrôle aussi |
| `data-fetch-html="url"` (+ `data-fetch-key`, `data-fetch-error`) | conteneur rempli au chargement par le HTML renvoyé en JSON (`GET`, en-têtes `Accept: application/json` et `X-Requested-With: XMLHttpRequest`, exigé par le serveur : `internal/panel/cloud.go`) ; listes des instantanés AWS, DigitalOcean, GCE, Hetzner, Vultr, ZFS et des sauvegardes distantes |
| `input[data-post-on-uncheck="url"][data-token]` | décochée, envoie un `POST` avec `_token` (désactivation de la Basic auth, `/admin/settings/basic-auth/disable`, jeton `basic-auth-disable`) |
| `data-version-check="url"` | `GET /admin/app/version/check` (JSON `latest`, `updateAvailable`), affiche l'état `update`, `current` ou `error` (Paramètres > General) |
| `data-submit-progress="Libellé"` (+ `data-submit-message`) | formulaire long : indicateur, temps écoulé, second envoi bloqué |
| tout bouton d'envoi (sauf `data-no-busy`) | indicateur qui tourne dans le bouton pendant l'envoi, second envoi bloqué (`busyButton`, `markBusy`, `clearBusy`) ; réinitialisé au retour par « Précédent » (`pageshow`) |
| `input[data-fill-from-hash="nom"]` | rempli par `#nom=valeur` de l'adresse puis effacé de la barre d'adresse (`history.replaceState`) ; posé par `internal/panel/admincreation.go` (jeton d'installation) |
| `[data-site-nav]`, `[data-site-nav-view]`, `[data-site-nav-row]` | navigation d'un site en onglets ou tuiles (cookie `site_nav`), onglets en trop dans le menu burger (`siteNavFit`) |
| `input[data-rows-filter="sélecteur"]`, `[data-check-column]` + `data-check-value` | filtre de lignes et cochage d'une colonne (page Modules, `Admin/Modules/index.html.twig`) |

## 6. Modules chargés à la demande

Conventions communes aux modules qui appellent le panneau : `fetch` avec `credentials: 'same-origin'` ; `Accept: application/json` ; `X-Requested-With: XMLHttpRequest` quand le gestionnaire choisit entre réponse JSON et redirection (`internal/panel/admininstance.go`, `phpversions.go`, `postgresql.go`, `antivirus.go`) ; jeton CSRF dans le corps (`_token`) sauf pour le gestionnaire de fichiers (en-tête `X-CSRF-Token`) et la console (paramètre `token`). Les tâches de fond sont suivies par lecture de l'état toutes les deux secondes, puis rechargement de la page quand l'opération est finie ou que l'état n'est plus lisible (session expirée, jeton refusé : la page rechargée dit pourquoi) ; une erreur réseau relance la lecture (redémarrage du panneau).

### 6.1 Tableau récapitulatif

| Module | Page(s) | Données lues dans le DOM | Appels HTTP |
|---|---|---|---|
| `domain.js` | création d'un site (`Frontend/Site/New/{php,static,wordpress,nodejs,python,reverse-proxy}.html.twig`) | `[data-domain-helper]` : `data-domain` (id du champ domaine), `data-admin-email` | aucun |
| `editor.js` | onglet Vhost (`Frontend/Site/vhost.html.twig`) ; éditeur du gestionnaire de fichiers | `[data-code-editor="idTextarea"]`, `data-mode` | aucun |
| `logs.js` | onglet Logs (`Frontend/Site/logs.html.twig`) | `[data-logs]` : `data-content-url`, `data-files-url`, `data-form`, `data-output` | `GET /site/{domainName}/log-file-content?service&logFile&numberOfLines` → `logMessagesHtml` ; `GET /site/{domainName}/load-logfiles?service` → `logfiles` |
| `logviewer.js` | page Logs et onglet Logs d'un site, vue « Advanced logs » (`UI/log-viewer.html.twig`) | `[data-log-viewer]` : `data-query-url` et autres adresses, `data-single-site` | `POST …/logs/query`, `GET …/logs/counts`, `GET …/logs/stream` (SSE) ; [doc_journaux.md](doc_journaux.md) |
| `services.js` | Instance > Services (`Admin/Instance/services.html.twig`) | `[data-service-restart]` (bouton), `[data-service-row]`, `[data-service-state]`, `[data-spinner]`, `[data-service-error]` | `POST /admin/service/restart/{name}` (formulaire, `_token` `service-restart`) → `{ok, running}` ou `{ok:false, message}` |
| `phpversions.js` | Paramètres > PHP (`Admin/Settings/php-versions.html.twig`) | `[data-php-versions]` : `data-status-url`, `data-token`, `data-job-running` ; `[data-php-version-action]`, `[data-php-offer]`, `[data-php-job]`, `[data-php-error]` ; fenêtre `[data-php-extensions-dialog]` | `POST /admin/php-versions/{install\|remove}/{version}` ; `POST /admin/php-versions/offer/{version}` (`offered`, `_token`) ; `GET /admin/php-versions/status` ; `GET /admin/php-versions/{version}/extensions` ; `POST /admin/php-versions/{version}/extensions/{action}` (`name`, `_token`) |
| `applications.js` | Paramètres > Applications (`Admin/Settings/applications.html.twig`) | `[data-app-operations][data-job-running]`, `data-status-url` | `GET /admin/settings/applications/status` → `{ok, running}` |
| `postgresql.js` | Serveurs de bases (`Admin/Settings/Database-Servers/index.html.twig`) et Sécurité > ClamAV (`Admin/Security/ClamAV/index.html.twig`) | `[data-pg-install]` : `data-status-url`, `data-job-running` ; `[data-pg-install-action]`, `data-pg-label`, `[data-pg-job]`, `[data-pg-error]` | `POST` du formulaire du bouton (`/admin/postgresql/install`, `/admin/postgresql/client`, `/admin/security/clamav/enable`…) ; `GET /admin/postgresql/status` ou `/admin/security/clamav/status` |
| `remotebackup.js` | sauvegarde distante SFTP (`Admin/RemoteBackup/Partial/host-key.html.twig`, inclus par `sftp.html.twig` et `sftp-edit.html.twig`) ; restauration (`Admin/RemoteBackup/backups.html.twig`) | `[data-host-key]` : `data-url`, `data-token`, `data-host-input`, `data-port-input`, `data-target` ; `[data-restore-job]` : `data-status-url`, `data-job-running` | `POST /admin/remote-backup/host-key` (`_token` `remote-backup-host-key`, `host`, `port`) → `{ok, keys, fingerprints}` ; `GET /admin/remote-backup/restore/status` |
| `siteaction.js` | toute page d'un site ayant une action personnalisée (`UI/site-action-dialog.html.twig`) | `dialog[data-site-action-dialog]` : `data-status-url`, `data-page-url` ; `[data-site-action-state]`, `[data-site-action-wait]`, `[data-site-action-refresh]`, `[data-site-action]` | `GET /site/{domainName}/actions/{id}/status` → `{ok, running}` ; `GET` de la page (`data-page-url`) pour redessiner la fenêtre |
| `sqlitepicker.js` | onglet Databases (`Frontend/Site/databases.html.twig`), fenêtre « Link SQLite3 database » | `[data-sqlite-picker]` : `data-backend`, `data-extensions` ; `[data-sqlite-crumbs]`, `[data-sqlite-list]`, `[data-sqlite-status]` (`data-label-*`), `[data-sqlite-selected]`, `[data-sqlite-submit]`, `input[name=file]` | `GET /site/{domainName}/file-manager/backend/files?id=…` |
| `filemanager.js` | onglet File Manager (`Frontend/Site/file-manager.html.twig`) | `x-data="fileManager"` : `data-backend`, `data-csrf`, `data-max-bytes`, libellés `data-t-*` | `GET` et `POST /site/{domainName}/file-manager/backend/{action}` (§ 6.3) |
| `console.js`, `xterm.js` | onglet Console du module Console (`Module/Console/site.html.twig`) | `[data-console]` : `data-console-socket`, `data-console-token`, `data-console-cwd`, `data-console-labels` ; `<meta property="csp-nonce">` | WebSocket `GET /site/{domainName}/console/ws?token=…&cols=…&rows=…` ; `GET` de la page pour relire `[data-console-sessions]` |
| `charts.js` | tableaux de bord (`Frontend/Dashboard/index.html.twig`, `client.html.twig`) | `[data-chart]` : `data-series`, `data-categories`, `data-max`, `data-unit` | aucun |

### 6.2 Détail par module

- **`domain.js`** : à la saisie du domaine, remplit l'adresse de l'administrateur avec `admin@<domaine enregistrable>` (`adminEmailFromDomain`, `psl.parse`). Le compte du site n'est pas déduit du domaine.
- **`editor.js`** : `installEditors` remplace chaque `<textarea>` désigné par un éditeur Ace (`useWorker: false`, `ace.config.set('useStrictCSP', true)`, thème `github_dark` ou `github_light_default` selon `.dark`) ; la zone de texte reste la source du formulaire, mise à jour à chaque modification, et reste utilisable sans JavaScript. `createEditor(el, value, mode)` sert au gestionnaire de fichiers. Modes importés : nginx, php, javascript, typescript, json, css, scss, html, twig, xml, yaml, sh, python, markdown, sql, ini, apache_conf, text.
- **`logs.js`** : le formulaire (service, fichier, nombre de lignes) n'est pas envoyé : il déclenche `GET` du contenu ; le changement de service relit la liste des fichiers. Le HTML reçu (rendu et échappé par le serveur) remplace le conteneur ; un clic sur `[data-log-message]` bascule `is-open`.
- **`services.js`** : écoute `lp:confirmed` ; envoie le formulaire du bouton en arrière-plan (`restartOutcome`), affiche l'état relu (`running`, `stopped`) ou le message d'erreur ; sans message, recharge la page.
- **`phpversions.js`** : installation et retrait d'une version (`startOutcome`, `jobDone`, suivi par `data-status-url`), case « proposée à la création des sites » enregistrée aussitôt (`offerOutcome`, case remise en cas de refus), fenêtre « Extensions » : catalogue construit par `textContent` (aucun HTML venu du serveur), tri `sortPackages`, recherche `packageMatches`, actions `packageAction`/`moduleAction` confirmées par `data-confirm-event`, info-bulles Flowbite (`Tooltip`) ; fermée après un changement, la fenêtre recharge la page. `startOutcome` et `jobDone` sont réutilisées par `postgresql.js` et `remotebackup.js`.
- **`applications.js`** : seulement si une mise à jour d'application est en cours au rendu ; relit l'état puis recharge la page (`operationDone`).
- **`postgresql.js`** : même schéma que les versions PHP ; le libellé du bandeau vient de `data-pg-label`. La page ClamAV réutilise ces attributs pour l'activation et le retrait de l'antivirus.
- **`remotebackup.js`** : « Fetch Host Key » lit les clés du serveur SFTP et leurs empreintes SHA256 (`hostKeyOutcome`) ; l'administrateur les compare puis enregistre le formulaire. Suivi d'une restauration en cours.
- **`siteaction.js`** : tant que la fenêtre d'une action en cours est ouverte, lit l'état toutes les 2 s, puis toutes les 5 s après une minute, abandon après 11 minutes (`nextDelay`) ; à la fin, la fenêtre et les boutons de l'action sont remplacés par ceux de la page relue (`DOMParser`), sinon la page est chargée. Le suivi s'arrête à la fermeture de la fenêtre (`MutationObserver` sur `open`).
- **`sqlitepicker.js`** : explorateur des dossiers du site par l'API du gestionnaire de fichiers, à la première ouverture de la fenêtre ; seuls les fichiers `.sqlite`, `.sqlite3`, `.db` (liste de `data-extensions`) sont sélectionnables (`selectable`, `visible`). Le panneau revérifie le fichier à l'envoi : le filtre n'est qu'une aide.
- **`charts.js`** : graphiques en ligne Chart.js (modules enregistrés un à un), palette `PALETTE` claire ou sombre, séries `dashed` en pointillés, nombre de libellés de l'axe X selon la largeur (`tickLimit`, 3 sous 640 px, sinon 6), sans animation. Chart.js dessine dans un `<canvas>` et ne règle les styles que par le CSSOM, permis par `style-src 'self'`.

### 6.3 Gestionnaire de fichiers (filemanager.js)

Composant Alpine `fileManager()` sur l'API `/site/{domainName}/file-manager/backend/{action}` (`internal/panel/filemanager.go`). Le jeton est celui de l'identifiant `file-manager`, envoyé dans l'en-tête `X-CSRF-Token` de chaque `POST` (`validFileManagerToken`) ; les opérations s'exécutent sous le compte du site côté serveur.

| Méthode | Action | Paramètres envoyés |
|---|---|---|
| `GET` | `files` | `id` (dossier), `search` |
| `GET` | `text` | `id` (contenu pour l'éditeur) |
| `GET` | `direct` | `id`, `download` (lien de téléchargement) |
| `POST` | `makedir`, `makefile` | `id` (dossier), `name` |
| `POST` | `rename` | `id`, `name` |
| `POST` | `permissions` | `id`, `permissions` (mode octal, un appel par élément) |
| `POST` | `copy`, `move` | `id`, `to` |
| `POST` | `compress` | `files` (JSON des identifiants), `target` |
| `POST` | `extract` | `id`, `destinationDirectoryName` |
| `POST` | `delete` | `id` (un appel par élément) |
| `POST` | `text` | `id`, `content` |
| `POST` | `upload?id=<dossier>` | multipart `upload`, `upload_fullpath` ; par `XMLHttpRequest` pour la progression ; taille refusée côté navigateur au-delà de `data-max-bytes` |

Les noms et identifiants arrivent échappés pour HTML : ils sont décodés pour l'affichage (`decode`, par un `<textarea>` détaché, affichés par `x-text`, jamais `innerHTML`) et renvoyés tels quels. Un fichier n'est éditable que s'il n'est ni image ni archive et fait au plus 2 Mio (`EDITABLE_MAX`) ; le mode Ace vient de l'extension (`MODES`). La fenêtre des droits décrit le mode saisi (`describeMode`) et passe en alerte rouge pour une écriture par tous ou un bit spécial (`modeIsRisky`). Une réponse refusée affiche le message JSON `error` du serveur (`errorText`).

### 6.4 Console (console.js, xterm.js)

- Au clic sur « Open the console », `xterm.js` (et sa feuille de style) est importé, le terminal est créé (`FitAddon`, police `--font-mono`, couleurs lues dans le thème actif et relues quand `class` ou `data-skin` change).
- WebSocket vers `data-console-socket` (`wss:` en HTTPS) avec le jeton `data-console-token` en paramètre ; le serveur vérifie l'origine et ce jeton (`sameOrigin`, `ValidCSRF` dans `internal/modules/console/panel.go`). Flux binaire pour le terminal ; messages texte JSON : reçus `ready`, `refused`, `closed` ; envoyés `resize`, `signal` (`INT` pour Ctrl+C), `ping` toutes les 30 s.
- Saisie découpée en trames de 16 Kio (`INPUT_CHUNK`, `chunks`) : le panneau ferme la session au-delà de 64 Kio par trame (commentaire de `console.js`).
- Répertoire courant suivi par la séquence OSC 7 (`parseOSC7`) ; rangée de touches pour mobile (`keySequences`, `ctrlChar`) ; plein écran ; copie de la sélection ou de tout le tampon.
- Cale CSP (`installStyleShim`) : xterm.js crée des éléments `<style>` ; la cale leur pose le nonce lu dans `<meta property="csp-nonce">` (`styleNonce`), et transforme tout `setAttribute('style', …)` en écriture CSSOM (`style.cssText`), que la CSP ne bloque pas. Le détail du module (protocole, confinement) est dans [docs/fr/modules/doc_modules-optionnels.md](doc_modules-optionnels.md).

## 7. Styles et thèmes : src/app.css

- **Tailwind 4** : `@import "tailwindcss"`, thème et plugin Flowbite (`@plugin "flowbite/plugin" { charts: false; }`), police `@fontsource-variable/inter`.
- **Fichiers analysés** (`@source`) : `../templates`, `../src`, `../node_modules/flowbite`. Une classe utilitaire écrite seulement dans du code Go (par exemple un attribut `class` posé par `internal/panel`) n'est pas vue par Tailwind et n'est produite que si elle figure aussi dans un gabarit ou un script.
- **Mode sombre** : `@custom-variant dark (&:where(.dark, .dark *))` ; la classe `dark` est posée sur `<html>` par le serveur (`isDarkMode`) et basculée par `data-theme-toggle`.
- **Thème par défaut** (« Nordique ») dans `@theme` : couleurs `primary-*` (rouge `#ff0900`) et `gray-*`, angles droits (`--radius-*: 0px`), ombres nulles sauf `--shadow-modal` et `--shadow-dropdown`.
- **Thèmes du compte** : variables `--lp-*` (fond de page, menu latéral, cartes, boutons, champs, en-têtes de tableau, police des titres) sur `:root, [data-skin]`, puis un bloc de couleurs et un bloc de style par thème `[data-skin="nordique|ocean|forest|amethyst|graphite|ruby|lagoon|midnight"]`, avec variantes `.dark[data-skin=…]`. La liste fermée et l'enregistrement sont dans `internal/uiskin` ([doc_noyau-panneau.md](doc_noyau-panneau.md) § 16) ; `Layout/base.html.twig` pose `data-skin` sur `<html>`.
- **Composants** (`@layer components`) : `.btn` et variantes (`-primary`, `-secondary`, `-danger`, `-ghost`, `-action`, `-sm`, `-lg`), `.icon-btn`, `.card` (`-header`, `-title`, `-body`), `.table-modern`, `.link`, `.badge-*`, `.alert-*`, `.form-modern` (style des champs produits par `internal/form`), `.switch`, `.nav-item`, `.app-sidebar`, `.app-header`, `.tab`, `.site-nav-card`, `.skin-preview*` (aperçus de la page Theme), `.console-terminal`, `.console-fullscreen`.

## 8. Sécurité côté navigateur

Les pages qui étendent `Layout/base.html.twig` (toutes) reçoivent la CSP `ModernCSP` (`internal/panel/panel.go`) :

```text
default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'
```

Le front s'y conforme ainsi :

| Contrainte | Application dans le code |
|---|---|
| aucun script en ligne | un seul `<script type="module" src="/assets/build/…">` produit par le plugin ; comportements par `data-*` (`behaviors.js`) |
| aucun `eval`, aucun `new Function` | Alpine en version CSP (`@alpinejs/csp`) ; directives limitées à des noms de propriétés et méthodes |
| aucun attribut `on*` ni `style` | écouteurs posés en JavaScript ; styles dynamiques par classes ou par le CSSOM (`el.style.position` dans `charts.js`) |
| aucune feuille injectée | Ace en `useStrictCSP` avec ses CSS importées par Vite ; worker Ace désactivé (`useWorker: false`, sinon worker `blob:` bloqué) ; Chart.js sans feuille injectée |
| ressources locales seulement | polices et images servies par le panneau (`assetsInlineLimit: 0`), aucun CDN |
| exception unique | page Console : `style-src 'self' 'nonce-…'` (`CSPWithStyleNonce`), nonce de 128 bits par réponse ; rien de plus pour les scripts |

Autres règles appliquées par les scripts :

- HTML venu du serveur inséré par `innerHTML` seulement quand le serveur l'a rendu et échappé (`data-fetch-html`, `logMessagesHtml`, fenêtre d'action relue) ; toutes les autres données (noms de fichiers, catalogue d'extensions, empreintes de clés, messages d'erreur) passent par `textContent` ou `x-text`.
- Jeton CSRF joint à tout `POST` (corps `_token`, en-tête `X-CSRF-Token` ou paramètre du WebSocket) ; les cookies sont envoyés en `same-origin` seulement.
- Passphrase d'une clé SSH jamais conservée : champ de la fenêtre vidé dès qu'elle est recopiée, champ caché vidé à `pagehide`.
- Jeton d'installation lu dans le fragment `#setup=…` (jamais envoyé au serveur par le navigateur) puis effacé de l'historique (`data-fill-from-hash`, `hashValue` n'accepte que `[A-Za-z0-9_-]{1,256}`).

Contrôles automatiques : `TestModernPagesCSP` et `checkModernHTML` (`internal/panel/modern_test.go`) rendent `/login`, `/`, une page de site et `/admin/users` et refusent tout `<script>` hors `/assets/build/`, attribut `on*`, attribut `style`, balise `<style>`, `javascript:`, Bootstrap ou jQuery ; `TestNoLegacyPages` applique la même règle à tous les gabarits sources. Le modèle d'ensemble (en-têtes, CSRF, sessions) est dans [doc_securite.md](../securite/doc_securite.md) § 5.

## 9. Tests

`npm test` (dans `web/`, lancé aussi par `make test` et la CI) exécute le lanceur intégré de Node.js : `node --test plugins/*.test.js src/*.test.js`. Les tests utilisent `node:test` et `node:assert/strict`, sans navigateur ni bibliothèque de DOM : chaque module exporte ses fonctions pures (calculs, décisions sur une réponse HTTP) et les tests les appellent ; quelques-uns passent de faux objets `document`/`window` (`fetchHtmlInto`, `installPostgreSQL`, `installRemoteBackup`).

| Fichier | Cas | Fonctions couvertes |
|---|---|---|
| `plugins/w3panel-templates.test.js` | 7 | `renderTemplate`, `sourceDigest` |
| `src/behaviors.test.js` | 18 | `generatePassword`, `passwordLength`, `appendToList`, `hashValue`, `themeCookie`, `siteNavCookie`, `siteNavShown`, `siteNavFit`, `fetchHtmlInto`, `applyDisableUnless`, `fileTooLarge`, `showWhenVisible`, `needsPassphrase`, `filterRows`, `checkColumn`, `busyButton`, `markBusy`, `clearBusy`, `progressLabel` |
| `src/charts.test.js` | 11 | `chartConfig`, `chartData`, `formatValue`, `tickLimit`, `withAlpha`, `PALETTE` |
| `src/console.test.js` | 5 | `socketURL`, `parseOSC7`, `ctrlChar`, `chunks`, `endMessage`, `keySequences` |
| `src/logviewer.test.js` | 7 | `filterParams`, `timeText`, `levelBadge`, `insertPlan`, `appendPlan`, `streamError` |
| `src/filemanager.test.js` | 10 | `describeMode`, `modeIsRisky`, `errorText`, `extOf`, `humanSize`, `parentOf` ; session expirée (`leftBackend`, `request`, `saveEdit`, `edit`, `uploadError`) |
| `src/phpversions.test.js` | 4 | `startOutcome`, `jobDone`, `offerOutcome` |
| `src/sqlitepicker.test.js` | 4 | `decodeEntities`, `selectable`, `crumbs`, `visible` |
| `src/remotebackup.test.js` | 3 | `hostKeyOutcome`, `installRemoteBackup` |
| `src/postgresql.test.js` | 2 | `installPostgreSQL` |
| `src/modulejob.test.js` | 2 | `nextDelay`, `outcome` |
| `src/services.test.js` | 2 | `restartOutcome` |
| `src/siteaction.test.js` | 2 | `nextDelay`, `outcome` |
| `src/applications.test.js` | 1 | `operationDone` |
| `src/domain.test.js` | 1 | `adminEmailFromDomain` |

Total : 79 cas, tous réussis le 31 déc. 2026 (Node.js 20.20.2). `main.js`, `editor.js`, `logs.js` et `xterm.js` n'ont pas de test ; les parties qui manipulent le DOM réel (Alpine, xterm.js, Ace, Chart.js) ne sont essayées que dans un navigateur. Côté Go, les tests des gabarits et du build sont listés aux § 2.3, 3.4 et 8.

## 10. Ajouter une page ou un composant

Étapes réelles, dans l'ordre :

1. **Gestionnaire Go** : route, contrôle d'accès, jeton CSRF, rendu par `Panel.render(w, r, "Admin/Exemple/index.html.twig", données)` : voir [doc_noyau-panneau.md](doc_noyau-panneau.md) § 15.7 (et § 10 pour une route nommée utilisable par `path()`). Pour un onglet de module : `RenderSite` ([doc_modules-optionnels.md](doc_modules-optionnels.md)).
2. **Gabarit** dans `web/templates/…` : étendre `Layout/app.html.twig` (remplir `pageTitle`, `nav`, `breadcrumb`, `body`), `Layout/site.html.twig` (`siteTab`, `siteBody`) ou `Layout/auth.html.twig`. Importer les macros de `UI/ui.html.twig`, inclure `UI/flash.html.twig` et `UI/form-errors.html.twig` au besoin. Libellés par `t("…")`, ajoutés aux XLIFF ([doc_noyau-panneau.md](doc_noyau-panneau.md) § 9). Formulaires dans un conteneur `form-modern`, jeton par `form_end` ou `csrf_token('<identifiant vérifié par le gestionnaire>')`, jamais imbriqués.
3. **Comportement** : d'abord chercher un attribut de `behaviors.js` (§ 5) qui convient. Un comportement transverse nouveau s'ajoute dans `installBehaviors` (et dans le commentaire d'en-tête qui les liste), avec sa logique dans une fonction exportée.
4. **Module propre à une page** : créer `web/src/exemple.js` qui exporte `installExemple(doc)` et lit ses paramètres dans des attributs `data-*` (adresses produites par `path()` côté gabarit, jeton par `csrf_token()`, libellés traduits) ; l'importer dans `main.js` sous condition :

   ```js
   if (document.querySelector('[data-exemple]')) {
     import('./exemple.js').then(({ installExemple }) => installExemple(document));
   }
   ```

   Pour un composant Alpine : `Alpine.data('nom', fabrique)` dans `main.js`, avant `Alpine.start()`, et dans le gabarit des directives qui ne nomment que des propriétés ou méthodes.
5. **Ressource statique** : la placer dans `web/public/assets/…` et la référencer par `asset('/assets/…')` littéral (le build échoue si elle manque).
6. **Tests JS** : `web/src/exemple.test.js` (`node:test`) sur les fonctions exportées ; pris automatiquement par le motif `src/*.test.js`.
7. **Compiler** : `make front` (ou `cd web && npm run build`), puis `go build`/`make build`. Sans reconstruction, `TestBuildIsFresh` échoue et le binaire garde l'ancien front.
8. **Vérifier** : `cd web && npm test` ; `go test ./internal/view/ ./internal/frontend/` (compilation de tous les gabarits, pages modernes, formulaires) ; `go test -run 'TestModernPagesCSP|TestAdminRoutesRefuseNonAdmins|TestSiteRoutesRefuseUnassignedUser' ./internal/panel/`. Au démarrage, `CheckAll` refuse de lancer le panneau si un gabarit ne compile pas.

## 11. Écarts relevés

- Le commentaire d'en-tête de `web/src/behaviors.js` ne liste pas `data-rows-filter`, `data-check-column` ni `data-fetch-error`, pourtant traités par `installBehaviors`.
- `behaviors.js` synchronise encore le thème des cadres `iframe[data-sync-theme]` ; aucun gabarit n'en contient (le commentaire du code le dit).
- La fenêtre des extensions de `phpversions.js` écrit en dur les adresses `/admin/php-versions/{version}/extensions…` au lieu de les lire dans le DOM, contrairement aux autres modules.
- Les attributs `data-pg-*` de `postgresql.js` servent aussi à la page ClamAV : le nom ne reflète plus l'usage.
- Le commentaire de `vite.config.js` dit « CSP : img-src/font-src 'self' » ; `ModernCSP` autorise en fait `data:` pour `img-src` (QR code de la double authentification).
- **Non vérifié** : le comportement réel dans un navigateur (Alpine, Flowbite, Ace, xterm.js) n'a pas été essayé pour ce document ; seuls le code et les tests ont été lus.
