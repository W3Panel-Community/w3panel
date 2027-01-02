// Comportements transverses des pages, par attributs data-* (écouteurs délégués) :
//
//   data-confirm="Message"            lien ou bouton : confirmation dans la fenêtre
//                                     #confirm-dialog avant de suivre le lien / d'envoyer ;
//                                     avec data-confirm-event, l'élément reçoit l'événement
//                                     « lp:confirmed » au lieu d'être suivi (action en JavaScript)
//   data-copy                         clic : copie le texte (ou data-copy="valeur")
//   data-theme-toggle                 bascule clair/sombre (cookie theme=dark, lu par le serveur)
//   data-auto-submit                  <select> ou case à cocher : envoie son formulaire au
//                                     changement
//   data-generate-password="id"       remplit le champ #id d'un mot de passe aléatoire
//   data-announcement-close           ferme l'annonce et la marque lue (POST, jeton CSRF)
//   data-generate-password + data-autofill : remplit le champ au chargement s'il est vide
//   data-append-to="id" data-append-value="v" : ajoute v à la liste « a,b » du champ #id, sauf
//                                     si elle y est déjà (bouton « ajouter mon IP »)
//   data-php-version-from="id" data-php-version-target="id2" : le select #id2 (version
//                                     PHP) suit l'option choisie du select #id (attribut
//                                     data-php-version de l'option)
//   data-cron-template-from="id" data-cron-prefix="p" : le modèle choisi dans #id remplit
//                                     #p_minute, #p_hour, #p_day, #p_month, #p_weekday
//   data-list-add="id" / data-list-remove : ajout (depuis le <template> du conteneur #id)
//                                     et retrait d'éléments [data-list-item]
//   input[name=passphrase][data-passphrase] : champ caché ; à l'envoi du formulaire, si la clé
//                                     SSH utilisée a une passphrase, la fenêtre #passphrase-dialog
//                                     la demande puis l'envoi reprend (G-339) ; data-passphrase :
//                                     « 1 », « 0 », ou « key » (option choisie ou champ caché
//                                     [name=keyId], attribut data-passphrase) ; data-passphrase-if-field
//                                     et data-passphrase-if-values : seulement si le bouton radio
//                                     coché de ce nom a une de ces valeurs
//   data-dialog-open="id"             ouvre la fenêtre <dialog id> (un lien n'est alors pas suivi :
//                                     sans JavaScript, il mène à la page équivalente) ; dans une
//                                     fenêtre, [data-dialog-close] ou [data-bs-dismiss="modal"] la ferme
//   dialog[data-dialog-show]          fenêtre ouverte au chargement (saisie refusée réaffichée)
//   a[data-dialog-load="id"]          fenêtre <dialog id> prise dans la page du lien et ouverte ici,
//                                     sans quitter la page (G-498) ; page sans cette fenêtre,
//                                     illisible, ou clic vers un autre onglet : le lien est suivi
//   input[data-domain-name]           saisie de confirmation : le bouton d'envoi du formulaire
//                                     n'est actif que si la valeur est exactement le domaine
//   data-mirror="id"                  affiche en direct la valeur du champ #id
//   data-show-when="id" [data-show-values="a,b"] : section visible si le select #id vaut
//                                     une des valeurs (case à cocher : si cochée ; sans #id,
//                                     bouton radio coché du groupe name="id") ; champs
//                                     masqués non obligatoires, [data-clear-when-hidden] : vidés
//   data-collect-into="id"            valeurs des cases cochées du conteneur → champ #id (« a,b »)
//   data-copy-select="id" data-copy-target="id2" [data-copy-empty="v"] : le choix du select
//                                     #id est recopié dans #id2 (v → vide)
//   data-fetch-html="url" [data-fetch-key="champ"] : conteneur rempli au chargement par le
//                                     JSON de url (errorMessage, sinon le champ, « html » par
//                                     défaut ; HTML rendu par le serveur)
//   input[data-post-on-uncheck="url"][data-token] : décochée, envoie un POST (_token) à url
//   data-version-check="url"          carte de version (G-116) : JSON de url → dernière version dans
//                                     [data-version-latest], data-version-state (update, current,
//                                     error) et [data-version-show="état"] affiché pour cet état
//   data-submit-progress="Libellé"    conteneur d'un formulaire : pendant l'envoi, indicateur qui
//                                     tourne et temps écoulé sur le bouton, second envoi bloqué
//                                     (création des sites, certificat Let's Encrypt, réglages) ;
//                                     data-submit-message="Texte" : avertissement affiché au-dessus
//                                     du bouton (« site en cours de création… », G-131)
//   (tout bouton d'envoi, G-393)      pendant l'envoi, indicateur qui tourne dans le bouton (à la
//                                     place de son icône), second envoi bloqué ; data-no-busy sur
//                                     le formulaire ou le bouton pour s'en passer
//   input[data-fill-from-hash="nom"]  au chargement, champ vide rempli par « #nom=valeur » de
//                                     l'adresse, que l'on retire ensuite de la barre d'adresse
//                                     (jeton d'installation, G-048 : jamais envoyé au serveur)
//   [data-site-nav="auto|list|cards"] navigation d'un site (onglets ou cartes) ; boutons
//                                     data-site-nav-view="list|cards" : bascule sans
//                                     rechargement, choix gardé dans le cookie site_nav (lu par
//                                     le serveur) ; « auto » : cartes sous 1024 px (lg)
//   [data-site-nav-row]               barre d'onglets d'un site : les onglets qui ne tiennent pas
//                                     dans la largeur passent dans le menu burger
//                                     ([data-site-nav-more], #site-nav-more, G-098); avec
//                                     data-site-nav-actions, le bouton du menu reste affiché
//                                     (actions personnalisées du site, G-404)
//   input[type=file][data-max-bytes="n"] : fichier plus grand refusé avant l'envoi, avec le
//                                     message data-max-message (le serveur contrôle aussi)
//   input[data-disable-unless="id"]   case désactivée et décochée tant que la case #id n'est pas
//                                     cochée (mot de passe d'un site sans SSH/SFTP)
//
// installBehaviors installe ces écouteurs ; generatePassword, hashValue, themeCookie,
// siteNavCookie, siteNavShown et siteNavFit sont exportées pour les tests (node --test).

const PASSWORD_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';

// generatePassword : tirage uniforme (rejet des octets qui biaiseraient le modulo).
// progressLabel : libellé du bouton pendant un envoi long (G-131) : « Création… », puis le
// temps écoulé en secondes.
export function progressLabel(label, seconds) {
  return seconds > 0 ? `${label}… ${seconds} s` : `${label}…`;
}

// passwordLength : longueur du mot de passe généré, lue sur data-password-length (réglage des
// comptes des sites, G-130), 20 par défaut, bornée à 20..128.
// autoSubmits : liste ou case à cocher marquée data-auto-submit, dans un formulaire (G-477 pour
// les cases).
export function autoSubmits(el) {
  const kind = el?.tagName === 'SELECT' || (el?.tagName === 'INPUT' && el.type === 'checkbox');
  return Boolean(kind && el.hasAttribute('data-auto-submit') && el.form);
}

// busyButton : bouton à marquer « en cours » pour cet envoi (G-393), ou null : envoi arrêté par
// un autre comportement (confirmation, passphrase, envoi en JavaScript), formulaire de fenêtre
// (method="dialog"), envoi vers un autre onglet, envoi sans bouton (data-auto-submit), formulaire
// à indicateur propre (data-submit-progress) ou marqué data-no-busy.
export function busyButton(ev) {
  const form = ev.target;
  const button = ev.submitter;
  if (ev.defaultPrevented || !form || !button || button.tagName !== 'BUTTON') return null;
  const attr = (el, name) => (el.getAttribute(name) || '').toLowerCase();
  if ((attr(button, 'formmethod') || attr(form, 'method')) === 'dialog') return null;
  const target = attr(button, 'formtarget') || attr(form, 'target');
  if (target !== '' && target !== '_self') return null;
  if (form.closest?.('[data-submit-progress]') || form.hasAttribute('data-no-busy') || button.hasAttribute('data-no-busy')) return null;
  return button;
}

// markBusy / clearBusy : indicateur qui tourne dans le bouton, à la place de son icône (G-393).
// Le bouton n'est pas désactivé : il part avec le formulaire (nom et valeur).
export function markBusy(button, doc) {
  if (button.dataset.busy === '1') return;
  button.dataset.busy = '1';
  button.setAttribute('aria-busy', 'true');
  button.setAttribute('aria-disabled', 'true');
  button.classList.add('pointer-events-none', 'opacity-75');
  for (const svg of button.querySelectorAll('svg')) {
    svg.classList.add('hidden');
    svg.dataset.busyHidden = '';
  }
  const spinner = doc.createElement('span');
  spinner.dataset.busySpinner = '';
  spinner.className = 'inline-block size-3.5 shrink-0 animate-spin rounded-full border-2 border-current border-t-transparent align-middle';
  spinner.setAttribute('aria-hidden', 'true');
  button.prepend(spinner);
}

export function clearBusy(button) {
  delete button.dataset.busy;
  button.removeAttribute('aria-busy');
  button.removeAttribute('aria-disabled');
  button.classList.remove('pointer-events-none', 'opacity-75');
  for (const el of button.querySelectorAll('[data-busy-spinner]')) el.remove();
  for (const svg of button.querySelectorAll('svg[data-busy-hidden]')) {
    svg.classList.remove('hidden');
    delete svg.dataset.busyHidden;
  }
}

// fileTooLarge : un des fichiers choisis dépasse max octets (max absent ou nul : jamais).
export function fileTooLarge(files, max) {
  const limit = Number(max);
  return limit > 0 && Array.from(files || []).some((f) => f.size > limit);
}

export function passwordLength(el) {
  const n = Number.parseInt(el?.dataset?.passwordLength ?? '', 10);
  return Number.isInteger(n) ? Math.min(128, Math.max(20, n)) : 20;
}

export function generatePassword(length = 20, random = (n) => crypto.getRandomValues(new Uint8Array(n))) {
  const max = 256 - (256 % PASSWORD_ALPHABET.length);
  let out = '';
  while (out.length < length) {
    for (const b of random(length * 2)) {
      if (b < max && out.length < length) out += PASSWORD_ALPHABET[b % PASSWORD_ALPHABET.length];
    }
  }
  return out;
}

// appendToList : ajoute item à une liste « a,b » (espaces et éléments vides retirés), sauf s'il
// y est déjà.
export function appendToList(list, item) {
  const items = list.split(',').map((x) => x.trim()).filter((x) => x !== '');
  item = item.trim();
  if (item !== '' && !items.includes(item)) items.push(item);
  return items.join(',');
}

// hashValue : valeur de « #nom=valeur » (lettres, chiffres, « _ » et « - » seulement), sinon null.
export function hashValue(hash, name) {
  const prefix = `#${name}=`;
  if (typeof hash !== 'string' || !hash.startsWith(prefix)) return null;
  const value = hash.slice(prefix.length);
  return /^[A-Za-z0-9_-]{1,256}$/.test(value) ? value : null;
}

// themeCookie : valeur de document.cookie pour le thème (sombre : 180 jours ; clair : effacé).
export function themeCookie(dark, secure) {
  const attrs = `; path=/; SameSite=Lax${secure ? '; Secure' : ''}`;
  return dark ? `theme=dark; max-age=15552000${attrs}` : `theme=; max-age=0${attrs}`;
}

// siteNavCookie : valeur de document.cookie pour la présentation de la navigation d'un site
// (180 jours) ; toute autre valeur que « list » ou « cards » efface le cookie (retour à auto).
export function siteNavCookie(view, secure) {
  const attrs = `; path=/; SameSite=Lax${secure ? '; Secure' : ''}`;
  return view === 'list' || view === 'cards' ? `site_nav=${view}; max-age=15552000${attrs}` : `site_nav=; max-age=0${attrs}`;
}

// siteNavShown : présentation affichée (« list » ou « cards ») pour un réglage et une largeur ;
// auto suit le point de rupture lg de Tailwind (onglets en grand écran, cartes en dessous).
export function siteNavShown(setting, wide) {
  if (setting === 'list' || setting === 'cards') return setting;
  return wide ? 'list' : 'cards';
}

// siteNavFit : nombre d'onglets affichés dans la largeur disponible : tous s'ils tiennent, sinon
// les premiers qui tiennent avec, après eux, l'écart et le bouton du menu (largeur more) ; les
// suivants vont dans le menu. Une demi-unité de tolérance pour les largeurs fractionnaires.
export function siteNavFit(available, widths, gap, more) {
  const span = (k) => widths.slice(0, k).reduce((a, w) => a + w, 0) + gap * Math.max(k - 1, 0);
  if (span(widths.length) <= available + 0.5) return widths.length;
  let k = widths.length - 1;
  while (k > 0 && span(k) + gap + more > available + 0.5) k -= 1;
  return k;
}

// fitSiteNav : applique siteNavFit à la barre d'onglets (onglets masqués, entrées du menu
// affichées, bouton du menu marqué si l'onglet actif y est). Barre masquée (cartes) : rien.
function fitSiteNav(doc, row) {
  const win = doc.defaultView;
  const tabs = [...row.querySelectorAll('nav .tab')];
  const more = row.querySelector('[data-site-nav-more]');
  const menu = doc.getElementById('site-nav-more');
  const items = menu ? [...menu.querySelectorAll('[data-site-nav-more-item]')] : [];
  if (!more || items.length !== tabs.length) return;
  const style = win.getComputedStyle(row);
  const available = row.clientWidth - parseFloat(style.paddingLeft || '0') - parseFloat(style.paddingRight || '0');
  if (available <= 0) return;
  for (const t of tabs) t.hidden = false;
  more.hidden = false;
  const gap = parseFloat(win.getComputedStyle(tabs[0]?.parentElement ?? row).columnGap) || 0;
  const k = siteNavFit(available, tabs.map((t) => t.getBoundingClientRect().width), gap, more.getBoundingClientRect().width);
  tabs.forEach((t, i) => { t.hidden = i >= k; });
  items.forEach((it, i) => { it.hidden = i < k; });
  // Actions personnalisées du site (G-404) dans le menu : bouton toujours affiché.
  more.hidden = k === tabs.length && !more.hasAttribute('data-site-nav-actions');
  const sep = menu.querySelector('[data-site-nav-actions-separator]');
  if (sep) sep.hidden = k === tabs.length;
  more.toggleAttribute('data-active', tabs.slice(k).some((t) => t.getAttribute('aria-current') === 'page'));
  if (more.hidden) menu.classList.add('hidden');
}

// syncSiteNavButtons : état aria-pressed des boutons de bascule d'après la présentation affichée.
function syncSiteNavButtons(doc, wide) {
  const nav = doc.querySelector('[data-site-nav]');
  if (!nav) return;
  const shown = siteNavShown(nav.dataset.siteNav, wide);
  for (const btn of doc.querySelectorAll('[data-site-nav-view]')) {
    btn.setAttribute('aria-pressed', String(btn.dataset.siteNavView === shown));
  }
}

function confirmDialog(doc) {
  const dialog = doc.getElementById('confirm-dialog');
  if (!dialog || typeof dialog.showModal !== 'function') return null;
  return {
    // opts.tone : « neutral » (installation, redémarrage d'un service…) ou rouge par défaut ;
    // opts.label : libellé de l'action sur le bouton (G-209, AG-46). Focus sur « Cancel » :
    // Entrée ne confirme jamais une suppression.
    ask(message, onConfirm, opts = {}) {
      dialog.querySelector('[data-confirm-message]').textContent = message;
      const ok = dialog.querySelector('[data-confirm-ok]');
      const neutral = opts.tone === 'neutral';
      ok.classList.toggle('btn-danger', !neutral);
      ok.classList.toggle('btn-primary', neutral);
      ok.textContent = opts.label || ok.dataset.defaultLabel || ok.textContent;
      const icon = dialog.querySelector('[data-confirm-icon]');
      if (icon) {
        for (const c of ['bg-red-100', 'text-red-600', 'dark:bg-red-500/15', 'dark:text-red-400']) icon.classList.toggle(c, !neutral);
        for (const c of ['bg-primary-50', 'text-primary-600', 'dark:bg-primary-500/10', 'dark:text-primary-400']) icon.classList.toggle(c, neutral);
      }
      const run = () => {
        dialog.close();
        onConfirm();
      };
      ok.addEventListener('click', run, { once: true });
      dialog.addEventListener('close', () => ok.removeEventListener('click', run), { once: true });
      dialog.showModal();
      (dialog.querySelector('[data-confirm-cancel]') || ok).focus();
    },
  };
}

// loadDialog : ouvre la fenêtre data-dialog-load du lien, telle que le serveur la rend dans la page
// du lien (G-498). Une fenêtre par groupe, par backend et par règle serait trop lourde à écrire dans
// la liste. Elle remplace celle du même nom : la saisie abandonnée ne revient pas. Sans fenêtre dans
// la réponse (session finie, élément retiré depuis, limite atteinte, panne) : le lien est suivi, et
// la page dit ce qu'il en est.
export async function loadDialog(link, doc) {
  if (link.dataset.busy === '1') return;
  const win = doc.defaultView;
  const id = link.dataset.dialogLoad;
  markBusy(link, doc);
  let found = null;
  try {
    const resp = await win.fetch(link.href, { headers: { Accept: 'text/html' }, credentials: 'same-origin' });
    if (resp.ok) found = new win.DOMParser().parseFromString(await resp.text(), 'text/html').getElementById(id);
  } catch {
    found = null;
  }
  clearBusy(link);
  if (!found) {
    win.location.assign(link.href);
    return;
  }
  const dialog = doc.importNode(found, true);
  doc.getElementById(id)?.remove();
  doc.body.append(dialog);
  dialog.showModal();
}

// fetchHtmlInto : remplit box avec le fragment HTML du JSON de data-fetch-html (errorMessage,
// sinon le champ data-fetch-key, « html » par défaut). X-Requested-With est exigé par le serveur
// (sans lui, il répond [] : le catalogue des sauvegardes et les instantanés restaient en
// chargement, 24 nov. 2026). Réponse sans fragment ou en échec : chargement arrêté, message de
// data-fetch-error.
export function fetchHtmlInto(box, win) {
  const fail = () => {
    box.removeAttribute('aria-busy');
    box.textContent = box.dataset.fetchError || 'The list could not be loaded.';
  };
  return win.fetch(box.dataset.fetchHtml, { credentials: 'same-origin', headers: { Accept: 'application/json', 'X-Requested-With': 'XMLHttpRequest' } })
    .then((r) => r.json())
    .then((data) => {
      const html = data && (data.errorMessage || data[box.dataset.fetchKey || 'html']);
      if (typeof html === 'string') {
        box.innerHTML = html;
        box.removeAttribute('aria-busy');
      } else {
        fail();
      }
    })
    .catch(fail);
}

// applyDisableUnless : la case suit la case dont elle dépend (data-disable-unless) : désactivée
// et décochée si celle-ci n'est pas cochée, réactivée sinon (sans se recocher).
export function applyDisableUnless(input, doc) {
  const src = doc.getElementById(input.dataset.disableUnless);
  if (!src) return;
  input.disabled = !src.checked;
  if (!src.checked) input.checked = false;
}

// showWhenVisible : la section [data-show-when] doit-elle être visible ? Source : l'élément
// d'identifiant data-show-when (select, case à cocher), sinon le groupe de boutons radio de ce
// nom (G-339). null si la source n'existe pas.
export function showWhenVisible(box, doc) {
  const key = box.dataset.showWhen;
  const values = (box.dataset.showValues || '').split(',');
  const src = doc.getElementById(key);
  if (src) return src.type === 'checkbox' ? src.checked : values.includes(src.value);
  const radios = [...doc.querySelectorAll(`input[type="radio"][name="${key}"]`)];
  if (radios.length === 0) return null;
  const checked = radios.find((r) => r.checked);
  return checked ? values.includes(checked.value) : false;
}

// filterRows : affiche les lignes dont data-filter-text contient la recherche (sans casse ;
// recherche vide : toutes). Rend le nombre de lignes visibles (G-350, accès aux modules par site).
export function filterRows(rows, query) {
  const q = (query || '').trim().toLowerCase();
  let shown = 0;
  for (const row of rows) {
    row.hidden = q !== '' && !(row.dataset.filterText || '').includes(q);
    if (!row.hidden) shown += 1;
  }
  return shown;
}

// checkColumn : coche ou décoche les cases d'une colonne, parmi les lignes visibles et les
// cases actives (case grisée : laissée telle quelle). Rend le nombre de cases changées.
export function checkColumn(boxes, value) {
  let changed = 0;
  for (const box of boxes) {
    if (box.disabled || box.closest('tr')?.hidden) continue;
    if (box.checked !== value) changed += 1;
    box.checked = value;
  }
  return changed;
}

// needsPassphrase : le formulaire doit-il demander la passphrase de la clé SSH avant l'envoi ?
// (voir input[data-passphrase] en tête de fichier)
export function needsPassphrase(form) {
  const input = form.querySelector('input[name="passphrase"][data-passphrase]');
  if (!input || input.value !== '') return false;
  const field = input.dataset.passphraseIfField;
  if (field) {
    const checked = form.querySelector(`input[type="radio"][name="${field}"]:checked`);
    if (!checked || !(input.dataset.passphraseIfValues || '').split(',').includes(checked.value)) return false;
  }
  if (input.dataset.passphrase !== 'key') return input.dataset.passphrase === '1';
  const key = form.querySelector('[name="keyId"]');
  if (!key) return false;
  const source = key.tagName === 'SELECT' ? key.selectedOptions?.[0] : key;
  return source?.dataset?.passphrase === '1';
}

export function installBehaviors(doc) {
  const win = doc.defaultView;
  // Point de rupture lg (1024 px) : présentation « auto » de la navigation d'un site.
  const wideQuery = doc.querySelector('[data-site-nav]') && win.matchMedia ? win.matchMedia('(min-width: 1024px)') : null;
  if (wideQuery) {
    syncSiteNavButtons(doc, wideQuery.matches);
    wideQuery.addEventListener('change', (q) => syncSiteNavButtons(doc, q.matches));
  }
  // Barre d'onglets d'un site : recalculée à chaque changement de taille (fenêtre, bascule
  // onglets/cartes qui l'affiche) et une fois les polices chargées.
  for (const row of doc.querySelectorAll('[data-site-nav-row]')) {
    const fit = () => fitSiteNav(doc, row);
    fit();
    if (win.ResizeObserver) new win.ResizeObserver(fit).observe(row);
    doc.fonts?.ready?.then(fit);
  }

  // Fenêtre à rouvrir au chargement (formulaire refusé, réaffiché avec ses erreurs).
  for (const dialog of doc.querySelectorAll('dialog[data-dialog-show]')) {
    if (typeof dialog.showModal === 'function' && !dialog.open) dialog.showModal();
  }

  doc.addEventListener('click', (ev) => {
    const el = ev.target instanceof win.Element ? ev.target : null;
    if (!el) return;

    const confirmEl = el.closest('[data-confirm]');
    if (confirmEl && !confirmEl.dataset.confirmed) {
      const dlg = confirmDialog(doc);
      ev.preventDefault();
      const proceed = () => {
        if (confirmEl.hasAttribute('data-confirm-event')) {
          confirmEl.dispatchEvent(new win.CustomEvent('lp:confirmed', { bubbles: true }));
        } else if (confirmEl.tagName === 'A') {
          win.location.assign(confirmEl.href);
        } else if (confirmEl.form) {
          confirmEl.dataset.confirmed = '1';
          confirmEl.form.requestSubmit(confirmEl);
        }
      };
      if (dlg) dlg.ask(confirmEl.dataset.confirm, proceed, { tone: confirmEl.dataset.confirmTone, label: confirmEl.dataset.confirmLabel });
      else if (win.confirm(confirmEl.dataset.confirm)) proceed();
      return;
    }

    const copyEl = el.closest('[data-copy]');
    if (copyEl) {
      ev.preventDefault();
      const text = copyEl.dataset.copy || copyEl.textContent.trim();
      win.navigator.clipboard?.writeText(text).then(() => {
        copyEl.dataset.copied = '1';
        win.setTimeout(() => delete copyEl.dataset.copied, 1500);
      });
      return;
    }

    const navView = el.closest('[data-site-nav-view]');
    if (navView) {
      const view = navView.dataset.siteNavView;
      for (const nav of doc.querySelectorAll('[data-site-nav]')) nav.dataset.siteNav = view;
      doc.cookie = siteNavCookie(view, win.location.protocol === 'https:');
      syncSiteNavButtons(doc, wideQuery?.matches ?? true);
      return;
    }

    if (el.closest('[data-theme-toggle]')) {
      const dark = doc.documentElement.classList.toggle('dark');
      doc.cookie = themeCookie(dark, win.location.protocol === 'https:');
      // Cadres du même site marqués data-sync-theme : même thème sans rechargement (aucune
      // page n'en a plus depuis que le gestionnaire de fichiers n'est plus un cadre, F7).
      for (const frame of doc.querySelectorAll('iframe[data-sync-theme]')) {
        try {
          frame.contentDocument?.documentElement.classList.toggle('dark', dark);
        } catch {
          /* cadre d'une autre origine : ignoré */
        }
      }
      return;
    }

    const app = el.closest('[data-append-to]');
    if (app) {
      ev.preventDefault();
      const input = doc.getElementById(app.dataset.appendTo);
      if (input && app.dataset.appendValue) {
        input.value = appendToList(input.value, app.dataset.appendValue);
        input.dispatchEvent(new win.Event('input', { bubbles: true }));
        input.focus();
      }
      return;
    }

    const gen = el.closest('[data-generate-password]');
    if (gen) {
      ev.preventDefault();
      const input = doc.getElementById(gen.dataset.generatePassword);
      if (input) {
        input.value = generatePassword(passwordLength(gen));
        input.type = 'text';
        input.dispatchEvent(new win.Event('input', { bubbles: true }));
      }
      return;
    }

    // Listes répétables : data-list-add="idDuConteneur" insère une copie du premier élément du
    // <template> du conteneur ; data-list-remove retire l'élément [data-list-item] qui le contient.
    const add = el.closest('[data-list-add]');
    if (add) {
      const box = doc.getElementById(add.dataset.listAdd);
      const tpl = box?.querySelector('template');
      if (tpl) {
        const node = tpl.content.firstElementChild.cloneNode(true);
        box.insertBefore(node, tpl);
        node.querySelector('input')?.focus();
      }
      return;
    }
    const remove = el.closest('[data-list-remove]');
    if (remove) {
      ev.preventDefault();
      remove.closest('[data-list-item]')?.remove();
      return;
    }

    const opener = el.closest('[data-dialog-open]');
    if (opener) {
      const dialog = doc.getElementById(opener.dataset.dialogOpen);
      if (dialog && typeof dialog.showModal === 'function') {
        ev.preventDefault();
        dialog.showModal();
      }
      return;
    }
    const loader = el.closest('a[data-dialog-load]');
    if (loader) {
      if (ev.ctrlKey || ev.metaKey || ev.shiftKey || ev.altKey) return;
      ev.preventDefault();
      loadDialog(loader, doc);
      return;
    }
    const closer = el.closest('dialog [data-dialog-close], dialog [data-bs-dismiss="modal"]');
    if (closer) {
      ev.preventDefault();
      closer.closest('dialog').close();
      return;
    }

    const ann = el.closest('[data-announcement-close]');
    if (ann) {
      const body = new win.URLSearchParams({ announcementId: ann.dataset.announcementId, _token: ann.dataset.token });
      win.fetch(ann.dataset.url, { method: 'POST', body, credentials: 'same-origin' });
      ann.closest('[data-announcement]')?.remove();
    }
  });

  doc.addEventListener('input', (ev) => {
    const el = ev.target;
    if (!(el instanceof win.HTMLInputElement)) return;
    if (el.dataset.domainName !== undefined && el.form) {
      for (const b of el.form.querySelectorAll('button[type="submit"]')) b.disabled = el.value.trim() !== el.dataset.domainName;
    }
    for (const m of doc.querySelectorAll(`[data-mirror="${el.id}"]`)) m.textContent = el.value;
  });

  // Fenêtre fermée : la saisie de confirmation est effacée et l'envoi désactivé.
  doc.addEventListener('close', (ev) => {
    const dialog = ev.target;
    if (!(dialog instanceof win.HTMLDialogElement)) return;
    for (const input of dialog.querySelectorAll('input[data-domain-name]')) {
      input.value = '';
      for (const b of input.form?.querySelectorAll('button[type="submit"]') ?? []) b.disabled = true;
    }
  }, true);

  doc.addEventListener('change', (ev) => {
    const el = ev.target;
    if (autoSubmits(el)) el.form.requestSubmit();
    if (el instanceof win.HTMLSelectElement) {
      // Modèle de tâche cron (« */5 * * * * ») : remplit minute, heure, jour, mois, jour de semaine.
      for (const box of doc.querySelectorAll(`[data-cron-template-from="${el.id}"]`)) {
        const values = el.value ? el.value.split(' ') : [];
        if (values.length) {
          ['minute', 'hour', 'day', 'month', 'weekday'].forEach((f, i) => {
            const input = doc.getElementById(`${box.dataset.cronPrefix}_${f}`);
            if (input && values[i] !== undefined) input.value = values[i];
          });
        }
      }
      for (const box of doc.querySelectorAll(`[data-php-version-from="${el.id}"]`)) {
        const target = doc.getElementById(box.dataset.phpVersionTarget);
        if (!target) continue;
        const version = el.selectedOptions[0]?.dataset.phpVersion;
        // Version du modèle seulement si elle est proposée (Réglages > PHP, G-059).
        if (version && [...target.options].some((o) => o.value === version)) target.value = version;
        else target.selectedIndex = 0;
      }
    }
  });

  // Passphrase de la clé SSH demandée dans une fenêtre au moment de l'envoi (G-339) : jamais
  // gardée, effacée du champ de la fenêtre dès qu'elle est recopiée.
  const passDialog = doc.getElementById('passphrase-dialog');
  doc.addEventListener('submit', (ev) => {
    const form = ev.target;
    if (!(form instanceof win.HTMLFormElement) || ev.defaultPrevented || !needsPassphrase(form)) return;
    if (!passDialog || typeof passDialog.showModal !== 'function') return;
    ev.preventDefault();
    const submitter = ev.submitter;
    const field = passDialog.querySelector('input[type="password"]');
    field.value = '';
    passDialog.returnValue = '';
    passDialog.addEventListener('close', () => {
      const value = field.value;
      field.value = '';
      if (passDialog.returnValue !== 'ok' || value === '') return;
      form.querySelector('input[name="passphrase"][data-passphrase]').value = value;
      if (submitter) submitter.dataset.confirmed = '1';
      form.requestSubmit(submitter && submitter.form === form ? submitter : undefined);
    }, { once: true });
    passDialog.showModal();
    field.focus();
  });
  win.addEventListener?.('pagehide', () => {
    for (const input of doc.querySelectorAll('input[name="passphrase"][data-passphrase]')) input.value = '';
  });

  // Envoi long (data-submit-progress, G-131) : le bouton garde son nom et sa valeur (il n'est
  // pas désactivé, le formulaire part avec lui), mais un second envoi est bloqué ; indicateur
  // qui tourne, temps écoulé et avertissement facultatif.
  doc.addEventListener('submit', (ev) => {
    const form = ev.target;
    const box = form.closest?.('[data-submit-progress]');
    if (!box || ev.defaultPrevented) return;
    if (form.dataset.submitting === '1') {
      ev.preventDefault();
      return;
    }
    const button = form.querySelector('button[type="submit"]');
    if (!button) return;
    form.dataset.submitting = '1';
    form.setAttribute('aria-busy', 'true');
    button.setAttribute('aria-disabled', 'true');
    button.classList.add('pointer-events-none', 'opacity-75');
    const label = box.dataset.submitProgress;
    const spinner = doc.createElement('span');
    spinner.className = 'size-3.5 shrink-0 animate-spin rounded-full border-2 border-white/40 border-t-white';
    spinner.setAttribute('aria-hidden', 'true');
    const text = doc.createElement('span');
    text.textContent = progressLabel(label, 0);
    button.replaceChildren(spinner, text);
    if (box.dataset.submitMessage) {
      const note = doc.createElement('div');
      note.className = 'alert alert-info mx-5 mb-4';
      note.setAttribute('role', 'status');
      note.dataset.submitNotice = '';
      const inner = doc.createElement('div');
      inner.textContent = box.dataset.submitMessage;
      note.append(inner);
      const bar = button.parentElement;
      if (bar?.parentElement) bar.parentElement.insertBefore(note, bar);
      else form.prepend(note);
    }
    const start = Date.now();
    win.setInterval(() => {
      text.textContent = progressLabel(label, Math.floor((Date.now() - start) / 1000));
    }, 1000);
  });

  // Fichier trop grand (data-max-bytes) : refusé par la validation du navigateur.
  doc.addEventListener('change', (ev) => {
    const input = ev.target;
    if (input?.type !== 'file' || !input.dataset.maxBytes) return;
    input.setCustomValidity(fileTooLarge(input.files, input.dataset.maxBytes) ? input.dataset.maxMessage || ' ' : '');
    input.reportValidity();
  });

  // Tout bouton d'envoi (G-393) : indicateur dans le bouton pendant l'envoi. Écouté sur la
  // fenêtre, après les comportements du document et des formulaires : un envoi qu'ils arrêtent
  // (defaultPrevented) n'est pas marqué. Un second envoi du même formulaire est bloqué avant
  // eux (phase de capture), fenêtre de confirmation comprise.
  win.addEventListener('submit', (ev) => {
    if (ev.target?.dataset?.busy === '1') {
      ev.preventDefault();
      ev.stopImmediatePropagation();
    }
  }, true);
  win.addEventListener('submit', (ev) => {
    const button = busyButton(ev);
    if (!button) return;
    ev.target.dataset.busy = '1';
    markBusy(button, doc);
  });

  // Page rendue par le bouton « Précédent » depuis le cache du navigateur pendant un envoi :
  // rechargée (envoi long), sinon le bouton resterait bloqué ; indicateurs des autres boutons
  // retirés.
  win.addEventListener('pageshow', (ev) => {
    if (!ev.persisted) return;
    if (doc.querySelector('form[data-submitting="1"]')) {
      win.location.reload();
      return;
    }
    for (const form of doc.querySelectorAll('form[data-busy="1"]')) delete form.dataset.busy;
    for (const button of doc.querySelectorAll('button[data-busy="1"]')) clearBusy(button);
  });

  // Sections conditionnelles (data-show-when).
  const applyShowWhen = (box) => {
    const visible = showWhenVisible(box, doc);
    if (visible === null) return;
    box.hidden = !visible;
    for (const input of box.querySelectorAll('input, select, textarea')) {
      if (input.dataset.wasRequired === undefined) input.dataset.wasRequired = input.required ? '1' : '';
      input.required = visible && input.dataset.wasRequired === '1';
      if (!visible && box.hasAttribute('data-clear-when-hidden')) {
        if (input.type === 'checkbox') input.checked = false;
        else if (input.type !== 'hidden') input.value = '';
      }
    }
    if (!visible && box.hasAttribute('data-clear-when-hidden')) {
      for (const c of box.querySelectorAll('[data-collect-into]')) collect(c);
    }
  };
  const collect = (box) => {
    const target = doc.getElementById(box.dataset.collectInto);
    if (target) target.value = [...box.querySelectorAll('input[type="checkbox"]:checked')].map((c) => c.value).join(',');
  };
  const refresh = (id) => {
    for (const box of doc.querySelectorAll(`[data-show-when="${id}"]`)) applyShowWhen(box);
  };
  doc.addEventListener('change', (ev) => {
    const el = ev.target;
    if (el.id) refresh(el.id);
    if (el.type === 'radio' && el.name) refresh(el.name);
    if (el.id) for (const dep of doc.querySelectorAll(`[data-disable-unless="${el.id}"]`)) applyDisableUnless(dep, doc);
    if (el instanceof win.HTMLInputElement && el.dataset.postOnUncheck && !el.checked) {
      win.fetch(el.dataset.postOnUncheck, { method: 'POST', credentials: 'same-origin', body: new win.URLSearchParams({ _token: el.dataset.token || '' }) });
    }
    const box = el.closest?.('[data-collect-into]');
    if (box) collect(box);
    if (el instanceof win.HTMLSelectElement) {
      for (const c of doc.querySelectorAll(`[data-copy-select="${el.id}"]`)) {
        const target = doc.getElementById(c.dataset.copyTarget);
        if (target) target.value = el.value.trim() === (c.dataset.copyEmpty ?? null) ? '' : el.value.trim();
      }
    }
  });
  for (const box of doc.querySelectorAll('[data-show-when]')) applyShowWhen(box);
  for (const dep of doc.querySelectorAll('[data-disable-unless]')) applyDisableUnless(dep, doc);

  // Filtre de lignes (data-rows-filter : sélecteur des lignes) et cases d'une colonne
  // (data-check-column : nom de la colonne, data-check-value : 1 ou 0), G-350.
  for (const input of doc.querySelectorAll('input[data-rows-filter]')) {
    input.addEventListener('input', () => filterRows(doc.querySelectorAll(input.dataset.rowsFilter), input.value));
  }
  for (const btn of doc.querySelectorAll('[data-check-column]')) {
    btn.addEventListener('click', () => {
      const table = btn.closest('table') || doc;
      checkColumn(table.querySelectorAll(`input[type="checkbox"][data-column="${btn.dataset.checkColumn}"]`), btn.dataset.checkValue === '1');
    });
  }

  // Contenus chargés après la page (instantanés des fournisseurs cloud, sauvegardes distantes).
  for (const box of doc.querySelectorAll('[data-fetch-html]')) fetchHtmlInto(box, win);

  // Contrôle de version (pied de page de l'administration) : badge affiché si une mise à jour existe.
  for (const el of doc.querySelectorAll('[data-version-check]')) {
    if (el.dataset.versionState === 'disabled') continue;
    const show = (state, latest) => {
      el.dataset.versionState = state;
      const out = el.querySelector('[data-version-latest]');
      if (out) out.textContent = latest || '—';
      for (const part of el.querySelectorAll('[data-version-show]')) part.hidden = part.dataset.versionShow !== state;
    };
    win.fetch(el.dataset.versionCheck, { credentials: 'same-origin', headers: { Accept: 'application/json' } })
      .then((r) => r.json())
      .then((data) => {
        if (!data || !data.latest) show('error', '');
        else show(data.updateAvailable ? 'update' : 'current', String(data.latest));
      })
      .catch(() => show('error', ''));
  }

  // Jeton venu de l'adresse : rempli puis effacé de la barre d'adresse et de l'entrée
  // d'historique (replaceState), pour qu'il ne reste ni à l'écran ni dans l'historique.
  for (const input of doc.querySelectorAll('input[data-fill-from-hash]')) {
    const value = hashValue(win.location.hash, input.dataset.fillFromHash);
    if (value === null) continue;
    if (input.value === '') input.value = value;
    win.history.replaceState(win.history.state, '', win.location.pathname + win.location.search);
  }

  for (const gen of doc.querySelectorAll('[data-generate-password][data-autofill]')) {
    const input = doc.getElementById(gen.dataset.generatePassword);
    if (input && input.value === '') input.value = generatePassword(passwordLength(gen));
  }
}
