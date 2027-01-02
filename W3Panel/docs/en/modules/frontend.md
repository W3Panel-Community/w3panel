# Panel web front end

**English** · [Français](../../fr/modules/doc_front.md)

This document describes the panel's front end, in `web/`: tooling (Vite, Tailwind), templates, scripts in `web/src`, security rules applied on the browser side, JavaScript tests, and the procedure for adding a page or a component. Server-side rendering (the `internal/view` engine, template functions, embedding through `internal/frontend`, CSP set by `internal/panel`) is described in [panel-core.md](panel-core.md) § 7, 8 and 15.5. Building (`make front`, `make build`) and running the tests are in [development.md](../development/development.md) § 4 and 6.

Contents:

1. [Layout of web/](#1-layout-of-web)
2. [Build chain](#2-build-chain)
3. [Templates](#3-templates)
4. [Bootstrap: src/main.js](#4-bootstrap-srcmainjs)
5. [Common behaviors: src/behaviors.js](#5-common-behaviors-srcbehaviorsjs)
6. [Modules loaded on demand](#6-modules-loaded-on-demand)
7. [Styles and themes: src/app.css](#7-styles-and-themes-srcappcss)
8. [Browser-side security](#8-browser-side-security)
9. [Tests](#9-tests)
10. [Adding a page or a component](#10-adding-a-page-or-a-component)
11. [Discrepancies found](#11-discrepancies-found)

## 1. Layout of web/

| Path | Content |
|---|---|
| `web/package.json` | package `w3panel-web` (private, `"type": "module"`), Node.js `^20.19.0 \|\| >=22.12.0` (`engines`), dependencies and scripts |
| `web/package-lock.json` | locked versions; `make front` runs `npm ci` when this file is newer than `node_modules/.package-lock.json` |
| `web/vite.config.js` | Vite configuration (§ 2) |
| `web/plugins/w3panel-templates.js` | Vite plugin that copies the templates (§ 2.2); test: `w3panel-templates.test.js` |
| `web/templates/` | 210 Twig templates rendered by gonja (§ 3) |
| `web/src/` | `main.js` (single entry point), `behaviors.js`, modules loaded on demand, `app.css`, `*.test.js` tests |
| `web/public/assets/images/` | logos, favicons (copied as is into `dist/assets/images/`) |
| `web/node_modules/` | installed dependencies, ignored by Git (`web/.gitignore`) |

All dependencies are `devDependencies` with exact versions (`package.json`): they are only used for the build, nothing is loaded from a CDN.

| Package | Version | Use |
|---|---|---|
| `vite` | 8.3.5 | build, splitting into chunks loaded on demand |
| `tailwindcss`, `@tailwindcss/vite` | 4.3.3 | style sheet (`src/app.css`) |
| `flowbite` | 4.0.2 | dropdown menus, navigation drawer, tooltips; Tailwind theme and plugin |
| `@alpinejs/csp` | 3.17.5 | Alpine in its CSP build (`fileManager` component) |
| `@fontsource-variable/inter` | 5.3.0 | Inter font served by the panel |
| `chart.js` | 4.6.1 | dashboard charts (`src/charts.js`) |
| `ace-builds` | 1.45.0 | code editor (`src/editor.js`) |
| `@xterm/xterm`, `@xterm/addon-fit` | 6.0.0, 0.11.0 | terminal of the Console module (`src/xterm.js`) |
| `psl` | 1.15.0 | public suffix list (`src/domain.js`) |

Scripts (`package.json`):

| Script | Command | Use |
|---|---|---|
| `npm run build` | `vite build` | one-off build (called by `make front` and `packaging/build-deb.sh`) |
| `npm run dev` | `vite build --watch` | rebuild on every change; there is no Vite development server (the templates plugin only applies to the build) |
| `npm test` | `node --test plugins/*.test.js src/*.test.js` | tests of the plugin and of the modules (§ 9) |

## 2. Build chain

### 2.1 vite.config.js

| Option | Value | Reason (comments in the file) |
|---|---|---|
| `root` | `web/` | |
| `base` | `/` | the generated tags point to `/assets/build/…` |
| `publicDir` | `public` | `public/assets/…` copied into `dist/assets/…` |
| `plugins` | `tailwindcss()`, `w3panelTemplates({ outDir, sourceRoot: root })` | |
| `build.outDir` | `../internal/frontend/dist` | then embedded in the binary through `go:embed` (`internal/frontend/frontend.go`) |
| `build.emptyOutDir` | `false` | directory outside `web/`; the plugin empties the output itself, keeping the `.keep` files |
| `build.assetsDir` | `assets/build` | fingerprinted files, served with a one-year cache (`internal/web`) |
| `build.manifest` | `false` | the plugin writes the tags directly into the templates: Go has no manifest to read |
| `build.assetsInlineLimit` | `0` | no resource as `data:` (fonts in particular) |
| `build.sourcemap` | `false` | |
| `rollupOptions.input` | `{ main: src/main.js }` | a single entry point; the other modules are dynamic `import()` calls |

Result in `internal/frontend/dist/`:

```text
dist/templates/…                     copied templates, vite() replaced
dist/assets/build/main-<hash>.js     entry point (+ main-<hash>.css)
dist/assets/build/<module>-<hash>.js chunks loaded on demand (charts, console, editor, logs…)
dist/assets/build/*.woff2, *.png…    Inter fonts, Ace and Flowbite images
dist/assets/images/…                 copy of web/public/assets/images
dist/build.json                      digest of the sources, number of templates, entry points
```

Example of `dist/build.json`:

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

### 2.2 w3panel-templates plugin

`web/plugins/w3panel-templates.js` (plugin `w3panel-templates`, `apply: 'build'`) treats the templates as text: Vite's HTML engine does not understand the `{% %}` syntax.

| Step (Vite hook) | Effect |
|---|---|
| `buildStart` | empties `dist/templates` and `dist/assets` except the `.keep` files, deletes `dist/build.json` |
| `generateBundle` | `collectEntries(bundle, root)`: for each entry chunk, produced file and imported CSS (`viteMetadata.importedCss`) |
| `closeBundle` | for each file of `templates/` (byte order): `renderTemplate` then write into `dist/templates/`; error `gabarits invalides : …` if at least one template is faulty; writes `build.json` |

`renderTemplate(source, name, { entries, base, publicDir })`:

- replaces `{{ vite('src/main.js') }}` (single or double quotes, `{{-`/`-}}` accepted, `VITE_TAG` expression) with the build tags, style sheets first:

  ```html
  <link rel="stylesheet" href="/assets/build/main-DeYv9mrZ.css"><script type="module" src="/assets/build/main-Bm8eQWxK.js"></script>
  ```

- reports an error if the named entry point does not exist;
- checks each **literal** `asset('…')` (`ASSET_CALL` expression): the file must exist in `public/` (with or without a leading `/`, query string ignored). An `asset()` built by concatenation (`~`) is not checked;
- leaves the rest of the template untouched.

`sourceDigest(root)`: SHA-256 of `path\0sha256(content)\n` for each file of `web/` outside `node_modules`, sorted by bytes. The same computation exists in Go (`internal/frontend/digest.go`); `TestSourceDigestMatchesJS` (Go) and the test "empreinte de référence partagée avec Go" (JS) pin the same reference value. `TestBuildIsFresh` compares the digest in `build.json` with the sources: a front end not rebuilt after a change in `web/` makes `go test ./internal/frontend/` fail.

Plugin tests (`plugins/w3panel-templates.test.js`, 7 cases): replacement of `vite()`, unknown entry point, `asset()` present or missing, dynamic `asset()` not checked, template otherwise unchanged, stability and sensitivity of the digest, reference digest.

### 2.3 Go-side checks

| Check | Where | Effect |
|---|---|---|
| front end missing | `frontend.Templates`, `frontend.Assets` | `ErrNotBuilt` if `dist/templates` or `dist/assets` only contains `.keep`; `view.New` fails, the panel does not start |
| all templates compile | `view.Engine.CheckAll`, called by `internal/app/app.go` when `serve` starts | a syntax, inheritance or inclusion error stops the panel ("gabarits : …") |
| same number of templates | `TestAllTemplatesParse` (`internal/view/parse_test.go`) | embedded templates = files of `web/templates` |
| no `vite(` left, entry present | `TestEmbeddedBuild` (`internal/frontend/frontend_test.go`) | |

## 3. Templates

### 3.1 Tree

| Directory | Files | Content |
|---|---|---|
| `Layout/` | 4 | layouts (§ 3.2) |
| `UI/` | 13 | common components (§ 3.3) |
| `Admin/` | 110 | administration: `ApiKey`, `Aws`, `CloudSnapshots`, `Do`, `Event`, `Gce`, `Hetzner`, `Instance`, `Modules`, `Notification`, `Protection`, `RemoteBackup`, `Security`, `Settings`, `SiteUsage`, `User`, `Vultr`, `Zfs` |
| `Frontend/` | 70 | `Dashboard`, `Login`, `Site` (tabs of a site, `New/` for creation, `Logs/`, `Protection/`), `User` (account) |
| `Module/` | 13 | templates of the optional modules: `Console/`, `Git/`, `Mcp/` (see [optional-modules.md](optional-modules.md)) |

Names are resolved from the root of `templates/` whatever the calling template (`view.rootLoader`); names containing `..` are refused. The `Partial/` subdirectories group the included fragments. Some fragments are rendered alone to be returned as JSON: log lines (`Frontend/Site/Logs/*-log-messages.html.twig`, key `logMessagesHtml` of `internal/panel/logs.go`), lists of snapshots and backups (`Admin/*/Snapshots/snapshots-list.html.twig`, `Admin/RemoteBackup/backups-list.html.twig`).

The module templates are embedded in the binary even when the module is excluded by a build tag: `internal/frontend/frontend.go` has no tag, and `CheckAll` compiles them all.

### 3.2 Layouts

Every page extends `Layout/base.html.twig`, directly or not (132 pages: 89 through `Layout/app`, 40 through `Layout/site`, 3 through `Layout/auth`); the other 74 files are fragments without `extends`. `TestNoLegacyPages` (`internal/view/parse_test.go`) refuses a page (doctype or `extends`) that would not lead to `Layout/base.html.twig`.

| Template | Extends | Role | Blocks |
|---|---|---|---|
| `Layout/base.html.twig` | — | HTML document: `lang` (and `dir="rtl"` for `ar`, `fa`, `he`), `dark` class if `isDarkMode`, `data-skin` if the theme is not `nordique`, favicons through `asset()`, `<meta property="csp-nonce">` if `styleNonce` is provided, `{{ vite('src/main.js') }}`, `UI/confirm-dialog.html.twig` dialog at the end of `<body>` | `title`, `pageTitle`, `nav` (set on `<body data-nav>`), `page` |
| `Layout/app.html.twig` | base | logged-in pages: `UI/sidebar.html.twig`, announcement (`render_controller('W3Panel\\UI::announcement')`), top bar (notification bell for `ROLE_ADMIN`, theme toggle, Flowbite account menu), `<main>`, footer (`render_controller('W3Panel\\UI::footer')`) | `breadcrumb`, `body`; `nav` selects the active menu entry |
| `Layout/auth.html.twig` | base | pages without a session (login, two-factor authentication, first administrator): logo, theme toggle, footer | `authWidth` (`max-w-sm` by default), `body` |
| `Layout/site.html.twig` | app | pages of a site: breadcrumb, suspension banner (`site.suspended`), quota banner (`diskQuota`), header (domain, type, copyable site account and IP), core tabs then `moduleSiteTabs(...)`, custom actions (`siteActions(...)`, one `UI/site-action-dialog.html.twig` dialog per action), flash messages | `siteTab` (active tab), `siteBody` |

Real example of a site tab (`web/templates/Module/Console/site.html.twig`):

```twig
{% extends 'Layout/site.html.twig' %}
{% block pageTitle %}Console{% endblock %}
{% block siteTab %}console{% endblock %}
{% block siteBody %}
{% from 'UI/ui.html.twig' import icon %}
<section class="card" data-console …>
```

### 3.3 UI components

| File | Role | Expected variables |
|---|---|---|
| `UI/ui.html.twig` | macros: `icon(name, cls='size-5')` (Heroicons 2 paths as inline SVG), `field(f)`, `fieldHelp(f, help)`, `password(f, id, autofill=true, length=20)` (`data-generate-password` button), `toggle(f, help='')` (checkbox as a `.switch`), `info(label, value, copy=false)` (`data-copy`) | import: `{% from 'UI/ui.html.twig' import icon, field %}` |
| `UI/confirm-dialog.html.twig` | `#confirm-dialog` dialog used by `data-confirm` | — |
| `UI/flash.html.twig` | flash messages by type (`success`, `danger`, `warning`, `info`) | `flashBagMessages` |
| `UI/form-errors.html.twig` | global errors of a form | `formErrors` |
| `UI/page-header.html.twig` | page title and subtitle | `title`, `subtitle` |
| `UI/sidebar.html.twig` | side menu; Flowbite drawer (`data-drawer-*`) below 1024 px | `nav` |
| `UI/tab-nav.html.twig`, `UI/tab-nav-toggle.html.twig` | tabs of a site and of Settings, as a list or as tiles (`site_nav` cookie), burger menu | `navTabs`, `navActive`, `navActions` |
| `UI/site-action-dialog.html.twig` | dialog of a custom site action | `a` (entry of `siteActions()`) |
| `UI/protection-nav.html.twig` | sub-navigation of the Protection pages | `protectionNav`, `protectionSection`, `protectionCurrent` |
| `UI/announcement.html.twig` | unread announcement, closed by `data-announcement-close` | `announcement` |
| `UI/footer.html.twig` | footer: version if logged in, language selector (`data-auto-submit`) | — |
| `UI/disk-quota-banner.html.twig` | disk quota banner | `diskQuota`, `domain` (optional) |

### 3.4 Writing conventions

- **Syntax**: Twig, interpreted by gonja v2 (`internal/view`). Available functions and filters: see [panel-core.md](panel-core.md) § 8. Missing data must be absent rather than nested `nil`, and the types compared with `constant(…)` constants must be exact (package comment of `internal/view/view.go`).
- **Translations**: `t("English text", {'%param%': value})` for labels (translated text not escaped, parameters escaped, `TestTransParamsEscaped`); the `|trans` filter is used for values coming from data (language names in the footer, login error messages) and its result is escaped. The English text is the key of the XLIFF files (`internal/i18n`).
- **CSRF tokens**: either the form is produced by `form_start(…)`/`form_end(…)` (`internal/form`, `form_end` sets the token), or the template sets the field by hand, with the identifier the handler checks:

  ```twig
  <form method="post" action="{{ path('wpanel_admin_service_restart', {'name': service.serviceName}) }}" class="contents">
    <input type="hidden" name="_token" value="{{ csrf_token('service-restart') }}">
  ```

  For JavaScript calls, the token goes through an attribute (`data-token="{{ csrf_token('php-version') }}"`, `data-csrf` for the file manager, `data-console-token` for the WebSocket).
- **No nested form**: a button that must submit another form links to it through `form="…"` (`TestTemplatesNoNestedForms`, `internal/view/nestedforms_test.go`).
- **Form classes**: fields are only styled inside a `.form-modern` container (or through the `.input` class); a template that uses `form-control`, `form-label`, `form-select` or `form-check-input` without `form-modern` is refused by `TestLegacyFormClassesInsideFormModern`.
- **No script or style in the HTML**: no `<script>` outside the build, no `on*` attribute, no `style` attribute, no `<style>` (§ 8). Behaviors go through `data-*` attributes (§ 5) or through Alpine (§ 4).
- **Style nonce**: only the Console page receives one (`styleNonce` variable, set by `moduleHost.RenderSiteWithStyleNonce` in `internal/panel/modules.go`, same nonce as the CSP header of the response); `Layout/base.html.twig` places it in `<meta property="csp-nonce" nonce="…">`, from which `src/console.js` and Vite's loader read it. No template writes a `<style nonce>` tag.
- **JSON data in an attribute**: `json_attr` filter (escaped), never `json_encode` in an attribute (`TestJSONAttrEscaped`). Example: `data-series="{{ c[1]|json_attr }}"` (`Frontend/Dashboard/index.html.twig`).
- **Labels for JavaScript**: passed as attributes translated on the server side (`data-t-new-folder="{{ t("New Folder") }}"` in `Frontend/Site/file-manager.html.twig`, `data-console-labels` as JSON, `[data-l]` elements of the PHP extensions dialog); the scripts have no translation catalog.

## 4. Bootstrap: src/main.js

`main.js` is the only entry point (`{{ vite('src/main.js') }}` in `Layout/base.html.twig`). In order:

1. `import './app.css'`: style sheet (extracted by Vite as `main-<hash>.css`).
2. `import 'flowbite'`: Flowbite initializes itself when the page loads (`load` event, `flowbite/lib/esm/index.js`) on its attributes `data-dropdown-toggle`, `data-drawer-*`, `data-tooltip-target`. An element is driven by Flowbite or by Alpine, never by both (comment in `main.js`).
3. `installBehaviors(document)`: common behaviors (§ 5).
4. Conditional loading: each module is only imported (`import()`, separate chunk) if the page contains its trigger attribute:

| Selector present in the page | Module | Function called |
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
| `[data-console]` | `console.js` (then `xterm.js` on opening) | `installConsole(document)` |
| `[data-chart]` | `charts.js` | `renderCharts(document)` |

5. Alpine: `Alpine.data('fileManager', fileManager)` (the only registered component; `filemanager.js` is imported statically), `window.Alpine = Alpine`, `Alpine.start()`.

Alpine is the CSP build (`@alpinejs/csp`): no expression is evaluated. Template directives only name properties, getters or methods of the component (`x-show="hasSelection"`, `@click="renameItem"`, `:class="rowClass"`, `x-model="dialog.value"`); in an `x-for="item in items"` loop, the methods read the element through `this.item`. The `[x-cloak] { display: none !important; }` rule is in `app.css`.

## 5. Common behaviors: src/behaviors.js

`installBehaviors(doc)` sets delegated listeners on the document (`click`, `input`, `change`, `submit`, `close`) and on the window (`submit`, `pageshow`, `pagehide`), then processes on load the elements that need it. No template needs code for these behaviors: the attribute is enough.

| Attribute | Effect |
|---|---|
| `data-confirm="Message"` (+ `data-confirm-tone="neutral"`, `data-confirm-label`) | `#confirm-dialog` dialog before following the link or submitting the form; focus on "Cancel"; falls back to `window.confirm` without the dialog |
| `data-confirm-event` | after confirmation, the element receives the `lp:confirmed` event (bubbling) instead of being followed: this is how `services.js`, `phpversions.js`, `postgresql.js` take over |
| `data-copy` / `data-copy="value"` | copy to the clipboard, `data-copied` set for 1.5 s |
| `data-theme-toggle` | toggles the `dark` class of `<html>` and writes the `theme=dark` cookie (180 days, `SameSite=Lax`, `Secure` over HTTPS, `themeCookie`); the server reads it (`isDarkMode`) |
| `data-auto-submit` (on `<select>` or a checkbox) | submits the form on change (language selector, "Enable on new sites" of the modules) |
| `data-generate-password="id"` (+ `data-password-length`, `data-autofill`) | random password (`generatePassword`: `crypto.getRandomValues`, rejection sampling over an alphabet without ambiguous characters, length bounded to 20..128) |
| `data-announcement-close` | `POST` to `data-url` (`/announcement/read`) with `announcementId` and `_token` (`data-token`, token `announcement-read`), then removes the announcement |
| `data-append-to="id"` + `data-append-value` | adds a value to an "a,b" list without duplicates ("add my IP") |
| `data-php-version-from` / `data-php-version-target` | the PHP version select follows the chosen template |
| `data-cron-template-from` / `data-cron-prefix` | a cron template fills minute, hour, day, month, day of week |
| `data-list-add="id"` / `data-list-remove` / `data-list-item` | repeatable lists from a `<template>` |
| `input[name=passphrase][data-passphrase]` (+ `data-passphrase-if-field`, `data-passphrase-if-values`) | on submit, asks for the SSH key passphrase in `#passphrase-dialog` (Git module), field cleared on `pagehide` |
| `data-dialog-open="id"`, `data-dialog-close`, `dialog[data-dialog-show]` | opening and closing of `<dialog>` elements; opening on load (rejected input shown again) |
| `a[data-dialog-load="id"]` | `loadDialog`: reads the page of the link, takes its `<dialog id>` and opens it without leaving the page (forms of a reverse proxy). Page without this dialog, in error, or click with Ctrl, Shift, Alt or Cmd: the link is followed |
| `input[data-domain-name]` | the submit button is only enabled if the input equals the domain (deletion of a site); input cleared when the dialog closes |
| `data-mirror="id"` | displays the value of a field live |
| `data-show-when="id"` (+ `data-show-values`, `data-clear-when-hidden`) | section visible depending on a select, a checkbox or a radio group; hidden fields made non-required |
| `data-collect-into="id"` | checked boxes gathered into an "a,b" field |
| `data-copy-select`, `data-copy-target`, `data-copy-empty` | copies the choice of a select into a field |
| `data-disable-unless="id"` | checkbox disabled and unchecked as long as the `#id` checkbox is not checked |
| `input[type=file][data-max-bytes="n"]` (+ `data-max-message`) | file larger than `n` bytes refused by the validation of the browser, before it is sent (`fileTooLarge`); the server checks too |
| `data-fetch-html="url"` (+ `data-fetch-key`, `data-fetch-error`) | container filled on load with the HTML returned as JSON (`GET`, headers `Accept: application/json` and `X-Requested-With: XMLHttpRequest`, required by the server: `internal/panel/cloud.go`); lists of AWS, DigitalOcean, GCE, Hetzner, Vultr, ZFS snapshots and of remote backups |
| `input[data-post-on-uncheck="url"][data-token]` | when unchecked, sends a `POST` with `_token` (disabling Basic auth, `/admin/settings/basic-auth/disable`, token `basic-auth-disable`) |
| `data-version-check="url"` | `GET /admin/app/version/check` (JSON `latest`, `updateAvailable`), shows the `update`, `current` or `error` state (Settings > General) |
| `data-submit-progress="Label"` (+ `data-submit-message`) | long form: indicator, elapsed time, second submission blocked |
| any submit button (except `data-no-busy`) | spinning indicator in the button during submission, second submission blocked (`busyButton`, `markBusy`, `clearBusy`); reset when coming back with "Back" (`pageshow`) |
| `input[data-fill-from-hash="name"]` | filled from `#name=value` in the URL then cleared from the address bar (`history.replaceState`); set by `internal/panel/admincreation.go` (setup token) |
| `[data-site-nav]`, `[data-site-nav-view]`, `[data-site-nav-row]` | navigation of a site as tabs or tiles (`site_nav` cookie), overflowing tabs in the burger menu (`siteNavFit`) |
| `input[data-rows-filter="selector"]`, `[data-check-column]` + `data-check-value` | row filter and checking of a column (Modules page, `Admin/Modules/index.html.twig`) |

## 6. Modules loaded on demand

Conventions shared by the modules that call the panel: `fetch` with `credentials: 'same-origin'`; `Accept: application/json`; `X-Requested-With: XMLHttpRequest` when the handler chooses between a JSON response and a redirect (`internal/panel/admininstance.go`, `phpversions.go`, `postgresql.go`, `antivirus.go`); CSRF token in the body (`_token`) except for the file manager (`X-CSRF-Token` header) and the console (`token` parameter). Background jobs are followed by reading the state every two seconds, then reloading the page when the operation is over or when the state can no longer be read (session expired, token refused: the reloaded page says why); a network error retries the read (panel restart).

### 6.1 Summary table

| Module | Page(s) | Data read from the DOM | HTTP calls |
|---|---|---|---|
| `domain.js` | site creation (`Frontend/Site/New/{php,static,wordpress,nodejs,python,reverse-proxy}.html.twig`) | `[data-domain-helper]`: `data-domain` (id of the domain field), `data-admin-email` | none |
| `editor.js` | Vhost tab (`Frontend/Site/vhost.html.twig`); file manager editor | `[data-code-editor="idTextarea"]`, `data-mode` | none |
| `logs.js` | Logs tab (`Frontend/Site/logs.html.twig`) | `[data-logs]`: `data-content-url`, `data-files-url`, `data-form`, `data-output` | `GET /site/{domainName}/log-file-content?service&logFile&numberOfLines` → `logMessagesHtml`; `GET /site/{domainName}/load-logfiles?service` → `logfiles` |
| `logviewer.js` | Logs page and Logs tab of a site, "Advanced logs" view (`UI/log-viewer.html.twig`) | `[data-log-viewer]`: `data-query-url` and other addresses, `data-single-site` | `POST …/logs/query`, `GET …/logs/counts`, `GET …/logs/stream` (SSE); [logs.md](logs.md) |
| `services.js` | Instance > Services (`Admin/Instance/services.html.twig`) | `[data-service-restart]` (button), `[data-service-row]`, `[data-service-state]`, `[data-spinner]`, `[data-service-error]` | `POST /admin/service/restart/{name}` (form, `_token` `service-restart`) → `{ok, running}` or `{ok:false, message}` |
| `phpversions.js` | Settings > PHP (`Admin/Settings/php-versions.html.twig`) | `[data-php-versions]`: `data-status-url`, `data-token`, `data-job-running`; `[data-php-version-action]`, `[data-php-offer]`, `[data-php-job]`, `[data-php-error]`; `[data-php-extensions-dialog]` dialog | `POST /admin/php-versions/{install\|remove}/{version}`; `POST /admin/php-versions/offer/{version}` (`offered`, `_token`); `GET /admin/php-versions/status`; `GET /admin/php-versions/{version}/extensions`; `POST /admin/php-versions/{version}/extensions/{action}` (`name`, `_token`) |
| `applications.js` | Settings > Applications (`Admin/Settings/applications.html.twig`) | `[data-app-operations][data-job-running]`, `data-status-url` | `GET /admin/settings/applications/status` → `{ok, running}` |
| `postgresql.js` | Database Servers (`Admin/Settings/Database-Servers/index.html.twig`) and Security > ClamAV (`Admin/Security/ClamAV/index.html.twig`) | `[data-pg-install]`: `data-status-url`, `data-job-running`; `[data-pg-install-action]`, `data-pg-label`, `[data-pg-job]`, `[data-pg-error]` | `POST` of the button's form (`/admin/postgresql/install`, `/admin/postgresql/client`, `/admin/security/clamav/enable`…); `GET /admin/postgresql/status` or `/admin/security/clamav/status` |
| `remotebackup.js` | SFTP remote backup (`Admin/RemoteBackup/Partial/host-key.html.twig`, included by `sftp.html.twig` and `sftp-edit.html.twig`); restoration (`Admin/RemoteBackup/backups.html.twig`) | `[data-host-key]`: `data-url`, `data-token`, `data-host-input`, `data-port-input`, `data-target`; `[data-restore-job]`: `data-status-url`, `data-job-running` | `POST /admin/remote-backup/host-key` (`_token` `remote-backup-host-key`, `host`, `port`) → `{ok, keys, fingerprints}`; `GET /admin/remote-backup/restore/status` |
| `siteaction.js` | any page of a site that has a custom action (`UI/site-action-dialog.html.twig`) | `dialog[data-site-action-dialog]`: `data-status-url`, `data-page-url`; `[data-site-action-state]`, `[data-site-action-wait]`, `[data-site-action-refresh]`, `[data-site-action]` | `GET /site/{domainName}/actions/{id}/status` → `{ok, running}`; `GET` of the page (`data-page-url`) to redraw the dialog |
| `sqlitepicker.js` | Databases tab (`Frontend/Site/databases.html.twig`), "Link SQLite3 database" dialog | `[data-sqlite-picker]`: `data-backend`, `data-extensions`; `[data-sqlite-crumbs]`, `[data-sqlite-list]`, `[data-sqlite-status]` (`data-label-*`), `[data-sqlite-selected]`, `[data-sqlite-submit]`, `input[name=file]` | `GET /site/{domainName}/file-manager/backend/files?id=…` |
| `filemanager.js` | File Manager tab (`Frontend/Site/file-manager.html.twig`) | `x-data="fileManager"`: `data-backend`, `data-csrf`, `data-max-bytes`, `data-t-*` labels | `GET` and `POST /site/{domainName}/file-manager/backend/{action}` (§ 6.3) |
| `console.js`, `xterm.js` | Console tab of the Console module (`Module/Console/site.html.twig`) | `[data-console]`: `data-console-socket`, `data-console-token`, `data-console-cwd`, `data-console-labels`; `<meta property="csp-nonce">` | WebSocket `GET /site/{domainName}/console/ws?token=…&cols=…&rows=…`; `GET` of the page to read `[data-console-sessions]` again |
| `charts.js` | dashboards (`Frontend/Dashboard/index.html.twig`, `client.html.twig`) | `[data-chart]`: `data-series`, `data-categories`, `data-max`, `data-unit` | none |

### 6.2 Details per module

- **`domain.js`**: as the domain is typed, fills the administrator address with `admin@<registrable domain>` (`adminEmailFromDomain`, `psl.parse`). The site account is not derived from the domain.
- **`editor.js`**: `installEditors` replaces each designated `<textarea>` with an Ace editor (`useWorker: false`, `ace.config.set('useStrictCSP', true)`, theme `github_dark` or `github_light_default` depending on `.dark`); the text area remains the source of the form, updated on every change, and remains usable without JavaScript. `createEditor(el, value, mode)` is used by the file manager. Imported modes: nginx, php, javascript, typescript, json, css, scss, html, twig, xml, yaml, sh, python, markdown, sql, ini, apache_conf, text.
- **`logs.js`**: the form (service, file, number of lines) is not submitted: it triggers a `GET` of the content; changing the service reads the file list again. The HTML received (rendered and escaped by the server) replaces the container; a click on `[data-log-message]` toggles `is-open`.
- **`services.js`**: listens for `lp:confirmed`; submits the button's form in the background (`restartOutcome`), shows the state read back (`running`, `stopped`) or the error message; without a message, reloads the page.
- **`phpversions.js`**: installation and removal of a version (`startOutcome`, `jobDone`, followed through `data-status-url`), "Available" checkbox (offered when creating sites) saved immediately (`offerOutcome`, checkbox restored on refusal), "Extensions" dialog: catalog built through `textContent` (no HTML coming from the server), sorting `sortPackages`, search `packageMatches`, actions `packageAction`/`moduleAction` confirmed through `data-confirm-event`, Flowbite tooltips (`Tooltip`); closed after a change, the dialog reloads the page. `startOutcome` and `jobDone` are reused by `postgresql.js` and `remotebackup.js`.
- **`applications.js`**: only if an application update is in progress at render time; reads the state then reloads the page (`operationDone`).
- **`postgresql.js`**: same pattern as the PHP versions; the banner label comes from `data-pg-label`. The ClamAV page reuses these attributes for enabling and removing the antivirus.
- **`remotebackup.js`**: "Fetch Host Key" reads the SFTP server's keys and their SHA256 fingerprints (`hostKeyOutcome`); the administrator compares them then saves the form. Follow-up of a restoration in progress.
- **`siteaction.js`**: as long as the dialog of a running action is open, reads the state every 2 s, then every 5 s after one minute, gives up after 11 minutes (`nextDelay`); at the end, the dialog and the buttons of the action are replaced by those of the page read again (`DOMParser`), otherwise the page is loaded. Follow-up stops when the dialog closes (`MutationObserver` on `open`).
- **`sqlitepicker.js`**: browser of the site's directories through the file manager API, on the first opening of the dialog; only `.sqlite`, `.sqlite3`, `.db` files (list from `data-extensions`) are selectable (`selectable`, `visible`). The panel checks the file again on submission: the filter is only a help.
- **`charts.js`**: Chart.js line charts (modules registered one by one), light or dark `PALETTE`, `dashed` series as dotted lines, number of X-axis labels depending on the width (`tickLimit`, 3 below 640 px, otherwise 6), no animation. Chart.js draws in a `<canvas>` and only sets styles through the CSSOM, allowed by `style-src 'self'`.

### 6.3 File manager (filemanager.js)

Alpine component `fileManager()` on the `/site/{domainName}/file-manager/backend/{action}` API (`internal/panel/filemanager.go`). The token is the one of the `file-manager` identifier, sent in the `X-CSRF-Token` header of each `POST` (`validFileManagerToken`); operations run under the site account on the server side.

| Method | Action | Parameters sent |
|---|---|---|
| `GET` | `files` | `id` (directory), `search` |
| `GET` | `text` | `id` (content for the editor) |
| `GET` | `direct` | `id`, `download` (download link) |
| `POST` | `makedir`, `makefile` | `id` (directory), `name` |
| `POST` | `rename` | `id`, `name` |
| `POST` | `permissions` | `id`, `permissions` (octal mode, one call per item) |
| `POST` | `copy`, `move` | `id`, `to` |
| `POST` | `compress` | `files` (JSON of the identifiers), `target` |
| `POST` | `extract` | `id`, `destinationDirectoryName` |
| `POST` | `delete` | `id` (one call per item) |
| `POST` | `text` | `id`, `content` |
| `POST` | `upload?id=<directory>` | multipart `upload`, `upload_fullpath`; through `XMLHttpRequest` for progress; size refused in the browser beyond `data-max-bytes` |

Names and identifiers arrive HTML-escaped: they are decoded for display (`decode`, through a detached `<textarea>`, displayed by `x-text`, never `innerHTML`) and sent back as is. A file is only editable if it is neither an image nor an archive and is at most 2 MiB (`EDITABLE_MAX`); the Ace mode comes from the extension (`MODES`). The permissions dialog describes the mode entered (`describeMode`) and turns into a red alert for world-writable or a special bit (`modeIsRisky`). A refused response shows the server's JSON `error` message (`errorText`).

### 6.4 Console (console.js, xterm.js)

- On a click on "Open the console", `xterm.js` (and its style sheet) is imported, the terminal is created (`FitAddon`, `--font-mono` font, colors read from the active theme and read again when `class` or `data-skin` changes).
- WebSocket to `data-console-socket` (`wss:` over HTTPS) with the `data-console-token` token as a parameter; the server checks the origin and this token (`sameOrigin`, `ValidCSRF` in `internal/modules/console/panel.go`). Binary stream for the terminal; JSON text messages: received `ready`, `refused`, `closed`; sent `resize`, `signal` (`INT` for Ctrl+C), `ping` every 30 s.
- Input split into 16 KiB frames (`INPUT_CHUNK`, `chunks`): the panel closes the session beyond 64 KiB per frame (comment in `console.js`).
- Current directory tracked through the OSC 7 sequence (`parseOSC7`); row of keys for mobile (`keySequences`, `ctrlChar`); full screen; copy of the selection or of the whole buffer.
- CSP shim (`installStyleShim`): xterm.js creates `<style>` elements; the shim sets on them the nonce read from `<meta property="csp-nonce">` (`styleNonce`), and turns any `setAttribute('style', …)` into a CSSOM write (`style.cssText`), which the CSP does not block. The details of the module (protocol, confinement) are in [docs/en/modules/optional-modules.md](optional-modules.md).

## 7. Styles and themes: src/app.css

- **Tailwind 4**: `@import "tailwindcss"`, Flowbite theme and plugin (`@plugin "flowbite/plugin" { charts: false; }`), `@fontsource-variable/inter` font.
- **Scanned files** (`@source`): `../templates`, `../src`, `../node_modules/flowbite`. A utility class written only in Go code (for example a `class` attribute set by `internal/panel`) is not seen by Tailwind and is only generated if it also appears in a template or a script.
- **Dark mode**: `@custom-variant dark (&:where(.dark, .dark *))`; the `dark` class is set on `<html>` by the server (`isDarkMode`) and toggled by `data-theme-toggle`.
- **Default theme** ("Nordique") in `@theme`: `primary-*` colors (red `#ff0900`) and `gray-*`, square corners (`--radius-*: 0px`), no shadows except `--shadow-modal` and `--shadow-dropdown`.
- **Account themes**: `--lp-*` variables (page background, side menu, cards, buttons, fields, table headers, heading font) on `:root, [data-skin]`, then a color block and a style block per theme `[data-skin="nordique|ocean|forest|amethyst|graphite|ruby|lagoon|midnight"]`, with `.dark[data-skin=…]` variants. The closed list and the saving are in `internal/uiskin` ([panel-core.md](panel-core.md) § 16); `Layout/base.html.twig` sets `data-skin` on `<html>`.
- **Components** (`@layer components`): `.btn` and variants (`-primary`, `-secondary`, `-danger`, `-ghost`, `-action`, `-sm`, `-lg`), `.icon-btn`, `.card` (`-header`, `-title`, `-body`), `.table-modern`, `.link`, `.badge-*`, `.alert-*`, `.form-modern` (style of the fields produced by `internal/form`), `.switch`, `.nav-item`, `.app-sidebar`, `.app-header`, `.tab`, `.site-nav-card`, `.skin-preview*` (previews on the Theme page), `.console-terminal`, `.console-fullscreen`.

## 8. Browser-side security

Pages that extend `Layout/base.html.twig` (all of them) receive the `ModernCSP` CSP (`internal/panel/panel.go`):

```text
default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'
```

The front end complies with it as follows:

| Constraint | Implementation in the code |
|---|---|
| no inline script | a single `<script type="module" src="/assets/build/…">` produced by the plugin; behaviors through `data-*` (`behaviors.js`) |
| no `eval`, no `new Function` | Alpine in its CSP build (`@alpinejs/csp`); directives limited to property and method names |
| no `on*` or `style` attribute | listeners set in JavaScript; dynamic styles through classes or through the CSSOM (`el.style.position` in `charts.js`) |
| no injected style sheet | Ace in `useStrictCSP` with its CSS imported by Vite; Ace worker disabled (`useWorker: false`, otherwise a `blob:` worker is blocked); Chart.js without an injected style sheet |
| local resources only | fonts and images served by the panel (`assetsInlineLimit: 0`), no CDN |
| single exception | Console page: `style-src 'self' 'nonce-…'` (`CSPWithStyleNonce`), 128-bit nonce per response; nothing more for scripts |

Other rules applied by the scripts:

- HTML coming from the server is inserted through `innerHTML` only when the server rendered and escaped it (`data-fetch-html`, `logMessagesHtml`, action dialog read again); all other data (file names, extension catalog, key fingerprints, error messages) goes through `textContent` or `x-text`.
- CSRF token attached to every `POST` (`_token` in the body, `X-CSRF-Token` header or WebSocket parameter); cookies are only sent `same-origin`.
- SSH key passphrase never kept: the dialog's field is cleared as soon as it has been copied, the hidden field is cleared on `pagehide`.
- Setup token read from the `#setup=…` fragment (never sent to the server by the browser) then cleared from the history (`data-fill-from-hash`, `hashValue` only accepts `[A-Za-z0-9_-]{1,256}`).

Automatic checks: `TestModernPagesCSP` and `checkModernHTML` (`internal/panel/modern_test.go`) render `/login`, `/`, a site page and `/admin/users` and refuse any `<script>` outside `/assets/build/`, `on*` attribute, `style` attribute, `<style>` tag, `javascript:`, Bootstrap or jQuery; `TestNoLegacyPages` applies the same rule to all source templates. The overall model (headers, CSRF, sessions) is in [security.md](../security/security.md) § 5.

## 9. Tests

`npm test` (in `web/`, also run by `make test` and the CI) runs Node.js's built-in runner: `node --test plugins/*.test.js src/*.test.js`. The tests use `node:test` and `node:assert/strict`, without a browser or a DOM library: each module exports its pure functions (computations, decisions on an HTTP response) and the tests call them; a few pass fake `document`/`window` objects (`fetchHtmlInto`, `installPostgreSQL`, `installRemoteBackup`).

| File | Cases | Functions covered |
|---|---|---|
| `plugins/w3panel-templates.test.js` | 7 | `renderTemplate`, `sourceDigest` |
| `src/behaviors.test.js` | 18 | `generatePassword`, `passwordLength`, `appendToList`, `hashValue`, `themeCookie`, `siteNavCookie`, `siteNavShown`, `siteNavFit`, `fetchHtmlInto`, `applyDisableUnless`, `fileTooLarge`, `showWhenVisible`, `needsPassphrase`, `filterRows`, `checkColumn`, `busyButton`, `markBusy`, `clearBusy`, `progressLabel` |
| `src/charts.test.js` | 11 | `chartConfig`, `chartData`, `formatValue`, `tickLimit`, `withAlpha`, `PALETTE` |
| `src/console.test.js` | 5 | `socketURL`, `parseOSC7`, `ctrlChar`, `chunks`, `endMessage`, `keySequences` |
| `src/logviewer.test.js` | 7 | `filterParams`, `timeText`, `levelBadge`, `insertPlan`, `appendPlan`, `streamError` |
| `src/filemanager.test.js` | 10 | `describeMode`, `modeIsRisky`, `errorText`, `extOf`, `humanSize`, `parentOf`; expired session (`leftBackend`, `request`, `saveEdit`, `edit`, `uploadError`) |
| `src/phpversions.test.js` | 4 | `startOutcome`, `jobDone`, `offerOutcome` |
| `src/sqlitepicker.test.js` | 4 | `decodeEntities`, `selectable`, `crumbs`, `visible` |
| `src/remotebackup.test.js` | 3 | `hostKeyOutcome`, `installRemoteBackup` |
| `src/postgresql.test.js` | 2 | `installPostgreSQL` |
| `src/modulejob.test.js` | 2 | `nextDelay`, `outcome` |
| `src/services.test.js` | 2 | `restartOutcome` |
| `src/siteaction.test.js` | 2 | `nextDelay`, `outcome` |
| `src/applications.test.js` | 1 | `operationDone` |
| `src/domain.test.js` | 1 | `adminEmailFromDomain` |

Total: 79 cases, all passing on Dec. 31, 2026 (Node.js 20.20.2). `main.js`, `editor.js`, `logs.js` and `xterm.js` have no test; the parts that manipulate the real DOM (Alpine, xterm.js, Ace, Chart.js) are only tried in a browser. On the Go side, the template and build tests are listed in § 2.3, 3.4 and 8.

## 10. Adding a page or a component

Actual steps, in order:

1. **Go handler**: route, access control, CSRF token, rendering through `Panel.render(w, r, "Admin/Example/index.html.twig", data)`: see [panel-core.md](panel-core.md) § 15.7 (and § 10 for a named route usable by `path()`). For a module tab: `RenderSite` ([optional-modules.md](optional-modules.md)).
2. **Template** in `web/templates/…`: extend `Layout/app.html.twig` (fill `pageTitle`, `nav`, `breadcrumb`, `body`), `Layout/site.html.twig` (`siteTab`, `siteBody`) or `Layout/auth.html.twig`. Import the macros of `UI/ui.html.twig`, include `UI/flash.html.twig` and `UI/form-errors.html.twig` as needed. Labels through `t("…")`, added to the XLIFF files ([panel-core.md](panel-core.md) § 9). Forms inside a `form-modern` container, token through `form_end` or `csrf_token('<identifier checked by the handler>')`, never nested.
3. **Behavior**: first look for a suitable attribute in `behaviors.js` (§ 5). A new cross-cutting behavior is added to `installBehaviors` (and to the header comment that lists them), with its logic in an exported function.
4. **Page-specific module**: create `web/src/example.js` that exports `installExample(doc)` and reads its parameters from `data-*` attributes (URLs produced by `path()` in the template, token through `csrf_token()`, translated labels); import it in `main.js` conditionally:

   ```js
   if (document.querySelector('[data-example]')) {
     import('./example.js').then(({ installExample }) => installExample(document));
   }
   ```

   For an Alpine component: `Alpine.data('name', factory)` in `main.js`, before `Alpine.start()`, and in the template, directives that only name properties or methods.
5. **Static resource**: put it in `web/public/assets/…` and reference it through a literal `asset('/assets/…')` (the build fails if it is missing).
6. **JS tests**: `web/src/example.test.js` (`node:test`) on the exported functions; picked up automatically by the `src/*.test.js` pattern.
7. **Build**: `make front` (or `cd web && npm run build`), then `go build`/`make build`. Without a rebuild, `TestBuildIsFresh` fails and the binary keeps the old front end.
8. **Check**: `cd web && npm test`; `go test ./internal/view/ ./internal/frontend/` (compilation of all templates, modern pages, forms); `go test -run 'TestModernPagesCSP|TestAdminRoutesRefuseNonAdmins|TestSiteRoutesRefuseUnassignedUser' ./internal/panel/`. At startup, `CheckAll` refuses to start the panel if a template does not compile.

## 11. Discrepancies found

- The header comment of `web/src/behaviors.js` does not list `data-rows-filter`, `data-check-column` or `data-fetch-error`, although they are handled by `installBehaviors`.
- `behaviors.js` still synchronizes the theme of `iframe[data-sync-theme]` frames; no template contains any (the code comment says so).
- The extensions dialog of `phpversions.js` hard-codes the URLs `/admin/php-versions/{version}/extensions…` instead of reading them from the DOM, unlike the other modules.
- The `data-pg-*` attributes of `postgresql.js` are also used by the ClamAV page: the name no longer reflects the use.
- The comment in `vite.config.js` says "CSP : img-src/font-src 'self'"; `ModernCSP` actually allows `data:` for `img-src` (QR code of two-factor authentication).
- **Not verified**: the real behavior in a browser (Alpine, Flowbite, Ace, xterm.js) was not tried for this document; only the code and the tests were read.
