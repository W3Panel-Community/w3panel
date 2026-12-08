// Réglages > PHP (G-056) : installation et retrait d'une version de PHP en tâche de fond ;
// extensions de chaque version (G-292, fenêtre « Extensions », plus bas).
//
// Le bouton ([data-php-version-action], confirmé par data-confirm et data-confirm-event)
// envoie son formulaire en arrière-plan (X-Requested-With) ; pendant l'opération, un spinner
// tourne dans le bouton et dans le bandeau [data-php-job], et l'état est relu toutes les deux
// secondes (data-status-url) ; à la fin, la page est rechargée (nouvel état, journal en cas
// d'échec). Sans JavaScript, le formulaire est envoyé normalement.

const POLL_MS = 2000;

// startOutcome : suite à donner à la réponse du lancement (statut HTTP, corps JSON).
export function startOutcome(status, body) {
  if (status === 200 && body && body.ok === true) return { next: 'poll', message: null };
  const message = body && typeof body.message === 'string' && body.message !== '' ? body.message : null;
  return message ? { next: 'error', message } : { next: 'reload', message: null };
}

// jobDone : l'opération suivie est terminée (ou l'état n'est plus lisible : rechargement).
export function jobDone(status, body) {
  return !(status === 200 && body && body.ok === true && body.job && body.job.running === true);
}

async function readJSON(resp) {
  try {
    return await resp.json();
  } catch {
    return null;
  }
}

function poll(doc, root) {
  const win = doc.defaultView;
  const tick = async () => {
    let done = true;
    try {
      const resp = await win.fetch(root.dataset.statusUrl, { headers: { 'X-Requested-With': 'XMLHttpRequest', Accept: 'application/json' }, credentials: 'same-origin' });
      done = jobDone(resp.status, await readJSON(resp));
    } catch {
      done = false; // coupure passagère (redémarrage du panneau…) : nouvel essai
    }
    if (done) win.location.reload();
    else win.setTimeout(tick, POLL_MS);
  };
  win.setTimeout(tick, POLL_MS);
}

function setBusy(root, busy) {
  for (const b of root.querySelectorAll('[data-php-version-action]')) b.disabled = busy;
}

async function start(doc, root, button) {
  const win = doc.defaultView;
  const form = button.form;
  if (!form || button.disabled) return;
  const banner = root.querySelector('[data-php-job]');
  const errorBox = root.querySelector('[data-php-error]');
  const spinner = button.querySelector('[data-spinner]');
  setBusy(root, true);
  if (spinner) spinner.hidden = false;
  if (errorBox) errorBox.hidden = true;
  let outcome;
  try {
    const resp = await win.fetch(form.action, { method: 'POST', body: new win.FormData(form), headers: { 'X-Requested-With': 'XMLHttpRequest', Accept: 'application/json' }, credentials: 'same-origin' });
    outcome = startOutcome(resp.status, await readJSON(resp));
  } catch {
    outcome = { next: 'reload', message: null };
  }
  if (outcome.next === 'poll') {
    if (banner) {
      const version = form.action.split('/').pop();
      banner.querySelector('[data-php-job-version]').textContent = version;
      banner.querySelector('[data-php-job-action]').textContent = button.textContent.trim();
      banner.hidden = false;
    }
    poll(doc, root);
    return;
  }
  if (outcome.next === 'reload' || !errorBox) {
    win.location.reload();
    return;
  }
  if (spinner) spinner.hidden = true;
  setBusy(root, false);
  errorBox.querySelector('[data-message]').textContent = outcome.message;
  errorBox.hidden = false;
}

// Case « Disponible » : version proposée (ou non) à la création des sites (G-059), enregistrée
// aussitôt ; refus (dernière version proposée…) : case remise et message affiché.
async function offer(doc, root, box) {
  const win = doc.defaultView;
  const form = box.form;
  const errorBox = root.querySelector('[data-php-error]');
  const spinner = form?.querySelector('[data-spinner]');
  if (!form) return;
  const wanted = box.checked;
  const body = new win.FormData();
  body.set('_token', root.dataset.token || '');
  body.set('offered', wanted ? '1' : '0');
  box.disabled = true;
  if (spinner) spinner.hidden = false;
  if (errorBox) errorBox.hidden = true;
  let outcome;
  try {
    const resp = await win.fetch(form.action, { method: 'POST', body, headers: { 'X-Requested-With': 'XMLHttpRequest', Accept: 'application/json' }, credentials: 'same-origin' });
    outcome = offerOutcome(resp.status, await readJSON(resp));
  } catch {
    outcome = { ok: false, message: null };
  }
  box.disabled = false;
  if (spinner) spinner.hidden = true;
  if (outcome.ok) {
    form.querySelector('input[name="offered"]').value = wanted ? '0' : '1';
    return;
  }
  if (!outcome.message || !errorBox) {
    win.location.reload();
    return;
  }
  box.checked = !wanted;
  errorBox.querySelector('[data-message]').textContent = outcome.message;
  errorBox.hidden = false;
}

// offerOutcome : enregistrement accepté, ou message de refus (null : rechargement).
export function offerOutcome(status, body) {
  if (status === 200 && body && body.ok === true) return { ok: true, message: null };
  const message = body && typeof body.message === 'string' && body.message !== '' ? body.message : null;
  return { ok: false, message };
}

// --- Fenêtre « Extensions » d'une version (G-292) ---
//
// Le bouton [data-php-extensions="X.Y"] ouvre la fenêtre [data-php-extensions-dialog] et charge
// le catalogue (GET /admin/php-versions/X.Y/extensions). Installer ou retirer un paquet lance
// une tâche de fond, suivie comme les versions (data-status-url) ; désactiver ou réactiver un
// module est immédiat. Les éléments sont construits avec textContent (aucun HTML venu du
// serveur). Fermée après un changement, la fenêtre recharge la page (bandeau de la dernière
// opération).

// sortPackages : paquets installés d'abord, puis disponibles, par nom ; modules sans paquet
// connu (nom vide) à la fin.
export function sortPackages(packages) {
  const rank = (p) => (p.name === '' ? 2 : p.installed ? 0 : 1);
  return [...packages].sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name));
}

// packageMatches : la recherche (minuscules) vise le nom du paquet ou celui d'un module.
export function packageMatches(pkg, query) {
  const q = query.trim().toLowerCase();
  if (q === '') return true;
  return pkg.package.toLowerCase().includes(q) || pkg.modules.some((m) => m.name.includes(q));
}

// packageAction : action proposée pour un paquet (null : aucune).
export function packageAction(pkg) {
  if (pkg.name === '') return null;
  if (pkg.installed) return pkg.locked ? null : 'remove';
  return pkg.candidate ? 'install' : null;
}

// moduleAction : action proposée pour un module (null : protégé, ou interdit partout).
export function moduleAction(mod) {
  if (mod.protected || mod.state === 'forbidden') return null;
  return mod.state === 'disabled' ? 'enable' : 'disable';
}

const STATE_BADGE = { disabled: 'badge-red', forbidden: 'badge-red', off: 'badge-gray' };

function el(doc, tag, cls, text) {
  const e = doc.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

function extensionsDialog(doc, root, dialog) {
  const win = doc.defaultView;
  const labels = {};
  for (const l of dialog.querySelectorAll('[data-l]')) labels[l.dataset.l] = l.textContent;
  const L = (k) => labels[k] || k;
  const q = (sel) => dialog.querySelector(sel);
  const list = q('[data-ext-list]');
  const search = q('[data-ext-search]');
  const state = { version: '', catalog: null, busy: false, changed: false };
  const headers = { 'X-Requested-With': 'XMLHttpRequest', Accept: 'application/json' };

  const box = (sel, message, log) => {
    const b = q(sel);
    if (!b) return;
    b.hidden = message === null;
    if (message !== null) b.querySelector('[data-message]').textContent = message;
    const pre = b.querySelector('[data-log]');
    if (pre) {
      pre.hidden = !log;
      pre.textContent = log || '';
    }
  };
  const clearBoxes = () => {
    box('[data-ext-error]', null);
    box('[data-ext-success]', null);
  };

  const tips = q('[data-ext-tips]');
  let tipSeq = 0;
  const icon = (name) => {
    const t = dialog.querySelector(`template[data-icon="${name}"]`);
    return t ? t.content.cloneNode(true) : doc.createTextNode('');
  };

  // tipIcon : icône dont l'info-bulle (Flowbite, comme le reste du panneau) donne le sens,
  // ouverte au survol et au focus ; lue par les lecteurs d'écran (role="img").
  const tipIcon = (name, text, cls) => {
    const id = `php-ext-tip-${++tipSeq}`;
    const trigger = el(doc, 'span', `inline-flex size-6 items-center justify-center rounded focus:outline-none focus-visible:ring-2 focus-visible:ring-primary-500 ${cls}`);
    trigger.tabIndex = 0;
    trigger.setAttribute('role', 'img');
    trigger.setAttribute('aria-label', text);
    trigger.setAttribute('aria-describedby', id);
    trigger.append(icon(name));
    const tip = el(doc, 'div', 'tooltip invisible absolute z-10 inline-block rounded-lg bg-gray-900 px-3 py-2 text-xs text-white opacity-0 shadow-xs transition-opacity duration-300 dark:bg-gray-700', text);
    tip.id = id;
    tip.setAttribute('role', 'tooltip');
    const arrow = el(doc, 'div', 'tooltip-arrow');
    arrow.setAttribute('data-popper-arrow', '');
    tip.append(arrow);
    if (tips) tips.append(tip);
    import('flowbite').then(({ Tooltip }) => new Tooltip(tip, trigger, { placement: 'left' }, { id, override: true })).catch(() => {});
    return trigger;
  };
  const locked = () => tipIcon('locked', L('locked'), 'text-amber-600 dark:text-amber-400');

  const button = (action, name, primary) => {
    // Désinstaller un paquet, désactiver et réactiver un module : icône seule, libellé en
    // info-bulle native et pour les lecteurs d'écran.
    const iconOnly = action === 'remove' || action === 'disable' || action === 'enable';
    const b = iconOnly ? el(doc, 'button', `icon-btn size-7 ${action === 'enable' ? 'hover:text-green-600 dark:hover:text-green-400' : 'hover:text-red-600 dark:hover:text-red-400'}`) : el(doc, 'button', `btn btn-sm ${primary ? 'btn-primary' : 'btn-secondary'}`, L(action));
    if (iconOnly) {
      b.append(icon(action));
      b.title = `${L(action)} : ${action === 'remove' ? `php${state.version}-${name}` : name}`;
      b.setAttribute('aria-label', b.title);
    }
    b.type = 'button';
    b.dataset.extAction = action;
    b.dataset.extName = name;
    if (action === 'install' || action === 'remove') b.disabled = state.busy;
    if (action !== 'enable') {
      const target = action === 'disable' ? `${name} (PHP ${state.version})` : `php${state.version}-${name}`;
      b.dataset.confirm = `${L('confirm-' + action)}: ${target}`;
      b.setAttribute('data-confirm-event', '');
      if (action === 'install') {
        b.dataset.confirmTone = 'neutral';
        b.dataset.confirmLabel = L('install');
      }
    }
    return b;
  };

  const render = () => {
    const cat = state.catalog;
    list.replaceChildren();
    if (tips) tips.replaceChildren();
    if (!cat) return;
    const shown = sortPackages(cat.packages).filter((p) => packageMatches(p, search.value));
    for (const pkg of shown) {
      const li = el(doc, 'li', 'px-4 py-3');
      const head = el(doc, 'div', 'flex flex-wrap items-center justify-between gap-2');
      const info = el(doc, 'div', 'flex min-w-0 flex-wrap items-center gap-2');
      info.append(el(doc, 'span', 'font-mono text-sm font-semibold', pkg.name || L('other')));
      if (pkg.name !== '') {
        info.append(tipIcon('info', `${pkg.package} ${pkg.installed || pkg.candidate}`, 'text-gray-400 dark:text-gray-500'));
        if (pkg.installed) info.append(tipIcon('installed', L('installed'), 'text-green-600 dark:text-green-400'));
        else info.append(el(doc, 'span', 'badge badge-gray', L('available')));
      }
      if (pkg.locked) info.append(locked());
      if (pkg.dev) info.append(el(doc, 'span', 'badge badge-amber', L('dev')));
      if (pkg.wordpress) info.append(el(doc, 'span', 'badge badge-primary', L('wordpress')));
      head.append(info);
      const action = packageAction(pkg);
      if (action) head.append(button(action, pkg.name, action === 'install'));
      li.append(head);
      if (pkg.modules.length > 0) {
        const ul = el(doc, 'ul', 'mt-2 space-y-1 border-s border-gray-200 ps-4 dark:border-gray-800');
        for (const mod of pkg.modules) {
          const row = el(doc, 'li', 'flex flex-wrap items-center justify-between gap-2 text-sm');
          row.append(el(doc, 'span', 'font-mono', mod.name));
          const right = el(doc, 'div', 'flex flex-wrap items-center gap-2');
          if (mod.state === 'enabled') right.append(tipIcon('enabled', L('enabled'), 'text-green-600 dark:text-green-400'));
          else right.append(el(doc, 'span', `badge ${STATE_BADGE[mod.state] || 'badge-gray'}`, L(mod.state)));
          if (mod.protected) right.append(locked());
          const ma = moduleAction(mod);
          if (ma) right.append(button(ma, mod.name, false));
          row.append(right);
          ul.append(row);
        }
        li.append(ul);
      }
      list.append(li);
    }
    if (shown.length === 0) list.append(el(doc, 'li', 'px-4 py-3 text-sm text-gray-500 dark:text-gray-400', L('empty')));
  };

  const jobLabel = (job) => `${job.package || 'PHP ' + job.version} : ${L(job.action === 'ext-remove' ? 'remove' : 'install')}`;

  const follow = () => {
    const tick = async () => {
      let body = null;
      let done = false;
      try {
        const resp = await win.fetch(root.dataset.statusUrl, { headers, credentials: 'same-origin' });
        body = await readJSON(resp);
        done = jobDone(resp.status, body);
      } catch {
        done = false;
      }
      if (!done) {
        win.setTimeout(tick, POLL_MS);
        return;
      }
      state.busy = false;
      box('[data-ext-job]', null);
      const job = body && body.job;
      if (!job) {
        win.location.reload();
        return;
      }
      if (job.status === 'success') box('[data-ext-success]', `${jobLabel(job)} — ${L('done')}`);
      else box('[data-ext-error]', `${jobLabel(job)} — ${L('failed')}${job.message ? ' : ' + job.message : ''}`, job.log);
      load(false);
    };
    win.setTimeout(tick, POLL_MS);
  };

  const showJob = (job) => {
    state.busy = true;
    box('[data-ext-job]', `${jobLabel(job)}…`);
  };

  async function load(clear = true) {
    if (clear) clearBoxes();
    q('[data-ext-loading]').hidden = state.catalog !== null;
    let resp;
    let body;
    try {
      resp = await win.fetch(`/admin/php-versions/${state.version}/extensions`, { headers, credentials: 'same-origin' });
      body = await readJSON(resp);
    } catch {
      body = null;
    }
    q('[data-ext-loading]').hidden = true;
    if (!resp || resp.status !== 200 || !body || body.ok !== true) {
      const message = body && typeof body.message === 'string' ? body.message : null;
      if (message === null && resp && resp.status !== 500) {
        win.location.reload(); // session expirée : page de connexion
        return;
      }
      box('[data-ext-error]', message || L('failed'));
      return;
    }
    state.catalog = body.catalog;
    q('[data-ext-sites]').textContent = String(body.catalog.sites);
    const builtin = body.catalog.builtin || [];
    q('[data-ext-builtin-wrap]').hidden = builtin.length === 0;
    q('[data-ext-builtin]').textContent = builtin.join(', ');
    if (body.job && body.job.running && !state.busy) {
      showJob(body.job);
      follow();
    }
    render();
  }

  async function act(action, name) {
    clearBoxes();
    const form = new win.FormData();
    form.set('_token', root.dataset.token || '');
    form.set('name', name);
    let outcome;
    try {
      const resp = await win.fetch(`/admin/php-versions/${state.version}/extensions/${action}`, { method: 'POST', body: form, headers, credentials: 'same-origin' });
      outcome = startOutcome(resp.status, await readJSON(resp));
    } catch {
      outcome = { next: 'reload', message: null };
    }
    if (outcome.next === 'reload') {
      win.location.reload();
      return;
    }
    if (outcome.next === 'error') {
      box('[data-ext-error]', outcome.message);
      return;
    }
    state.changed = true;
    if (action === 'install' || action === 'remove') {
      showJob({ action: 'ext-' + action, version: state.version, package: `php${state.version}-${name}` });
      render();
      follow();
      return;
    }
    load(false);
  }

  doc.addEventListener('click', (ev) => {
    const opener = ev.target.closest?.('[data-php-extensions]');
    if (opener) {
      state.version = opener.dataset.phpExtensions;
      state.catalog = null;
      search.value = '';
      list.replaceChildren();
      q('[data-ext-version]').textContent = state.version;
      q('[data-ext-sites]').textContent = '—';
      if (typeof dialog.showModal === 'function') dialog.showModal();
      load();
      return;
    }
    const b = ev.target.closest?.('[data-ext-action]');
    if (b && !b.hasAttribute('data-confirm') && dialog.contains(b)) act(b.dataset.extAction, b.dataset.extName);
  });
  doc.addEventListener('lp:confirmed', (ev) => {
    const b = ev.target.closest?.('[data-ext-action]');
    if (b && dialog.contains(b)) act(b.dataset.extAction, b.dataset.extName);
  });
  search.addEventListener('input', render);
  dialog.addEventListener('close', () => {
    if (state.changed) win.location.reload();
  });
}

export function installPHPVersions(doc) {
  const root = doc.querySelector('[data-php-versions]');
  if (!root) return;
  doc.addEventListener('change', (ev) => {
    const box = ev.target.closest?.('[data-php-offer]');
    if (box) offer(doc, root, box);
  });
  doc.addEventListener('lp:confirmed', (ev) => {
    const button = ev.target.closest?.('[data-php-version-action]');
    if (button) start(doc, root, button);
  });
  const dialog = doc.querySelector('[data-php-extensions-dialog]');
  if (dialog) extensionsDialog(doc, root, dialog);
  if (root.hasAttribute('data-job-running')) poll(doc, root);
}
