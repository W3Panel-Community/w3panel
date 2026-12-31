// Journaux du serveur (administration) et d'un site : [data-log-viewer], gabarit
// UI/log-viewer.html.twig.
//
// Les événements viennent du serveur en JSON et sont écrits par textContent : le texte d'un journal
// est choisi par n'importe quel visiteur du serveur, il n'est jamais lu comme du HTML. Les filtres
// sont dans l'adresse de la page (lien partageable, bouton Précédent).
//
// Temps réel : EventSource, qui se reconnecte seul et reprend à l'heure du dernier événement reçu.
// Le serveur renvoie alors quelques événements déjà vus : ils sont écartés par leur identifiant.

export const MAX_ROWS = 2000;
export const DEFAULTS = { period: '1h' };
const FIELDS = ['q', 'level', 'period', 'from', 'to', 'service', 'category', 'site', 'request_id', 'routine'];
const RETRY = [2000, 5000, 10_000, 20_000, 30_000];

// filterParams : filtres utiles d'un formulaire ([nom, valeur]…) : ni vides, ni par défaut, ni les
// dates d'une période qui ne s'en sert pas.
export function filterParams(entries) {
  const all = Object.fromEntries([...entries].map(([k, v]) => [k, String(v).trim()]));
  const out = new URLSearchParams();
  for (const k of FIELDS) {
    if (!all[k] || all[k] === DEFAULTS[k]) continue;
    if ((k === 'from' || k === 'to') && all.period !== 'custom') continue;
    out.set(k, all[k]);
  }
  return out;
}

// timeText : heure d'un événement dans le fuseau de l'utilisateur ; full : avec les millisecondes et
// le fuseau.
export function timeText(iso, timeZone, full = false) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const p = Object.fromEntries(
    new Intl.DateTimeFormat('en-GB', { timeZone, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' })
      .formatToParts(d)
      .map((x) => [x.type, x.value]),
  );
  const ms = d.getUTCMilliseconds();
  return `${p.year}-${p.month}-${p.day} ${p.hour}:${p.minute}:${p.second}${full ? `.${String(ms).padStart(3, '0')} ${timeZone}` : ''}`;
}

// levelBadge : classe du badge d'un niveau.
export function levelBadge(level) {
  return { CRITICAL: 'badge-critical', ERROR: 'badge-red', WARNING: 'badge-amber', INFO: 'badge-sky' }[level] ?? 'badge-gray';
}

// insertPlan : place des nouveaux événements dans une liste du plus récent au plus ancien. Rend
// [{ event, at }] à insérer dans l'ordre (at : rang au moment de l'insertion) ; les identifiants
// déjà connus (known) sont écartés et ajoutés à known sinon.
export function insertPlan(times, incoming, known) {
  const list = [...times];
  const plan = [];
  for (const event of incoming) {
    if (known.has(event.id)) continue;
    known.add(event.id);
    const t = Date.parse(event.timestamp);
    let at = 0;
    while (at < list.length && list[at] > t) at++;
    list.splice(at, 0, t);
    plan.push({ event, at });
  }
  return plan;
}

// appendPlan : comme insertPlan, pour une page déjà triée par le serveur, ajoutée à la fin.
export function appendPlan(length, incoming, known) {
  const fresh = incoming.filter((e) => !known.has(e.id) && known.add(e.id));
  return fresh.map((event, i) => ({ event, at: length + i }));
}

// streamError : suite à donner à une erreur du flux. L'EventSource se reconnecte seul, sauf fermé
// (réponse refusée) : nouvel essai de plus en plus tard, puis abandon.
export function streamError(closed, tries) {
  if (!closed) return { state: 'retry' };
  return tries < RETRY.length ? { state: 'retry', delay: RETRY[tries] } : { state: 'lost' };
}

export function installLogViewer(doc) {
  const win = doc.defaultView;
  const root = doc.querySelector('[data-log-viewer]');
  const $ = (name) => root.querySelector(`[data-log-${name}]`);
  const text = root.dataset;
  const form = $('filters');
  const tbody = $('rows');
  const zone = text.timezone || 'UTC';
  const count = (msg, n) => msg.replace('%count%', n.toLocaleString());
  const show = (el, on) => {
    el.hidden = !on;
  };

  let rows = []; // { time, id, tr, detail }
  let known = new Set();
  let cursor = '';
  let until = Date.now();
  let load = null; // AbortController de la lecture en cours

  const params = () => filterParams(new win.FormData(form));

  // --- lignes -------------------------------------------------------------------------------

  const el = (tag, cls, value) => {
    const n = doc.createElement(tag);
    if (cls) n.className = cls;
    if (value !== undefined) n.textContent = value;
    return n;
  };

  function detail(e) {
    const tr = el('tr');
    const td = el('td', 'py-4');
    td.colSpan = 6;
    td.append(root.querySelector('template[data-log-detail]').content.cloneNode(true));
    const values = { ...e, timestamp: timeText(e.timestamp, zone, true) };
    for (const box of td.querySelectorAll('[data-field]')) {
      const v = values[box.dataset.field];
      if (v === undefined || v === '' || v === 0) box.remove();
      else box.querySelector('dd').textContent = v;
    }
    const list = td.querySelector('dl');
    for (const [k, v] of Object.entries(e.metadata ?? {})) {
      const box = el('div');
      box.append(el('dt', '', k), el('dd', '', v));
      list.append(box);
    }
    if (!e.truncated) td.querySelector('[data-field-truncated]').remove();
    const stack = td.querySelector('[data-field-stack]');
    if (e.stack) stack.textContent = e.stack;
    else stack.remove();
    const copy = td.querySelector('[data-log-copy]');
    copy.addEventListener('click', async () => {
      const label = copy.querySelector('span');
      const before = label.textContent;
      try {
        await win.navigator.clipboard.writeText(JSON.stringify(e, null, 2));
        label.textContent = text.textCopied;
        win.setTimeout(() => {
          label.textContent = before;
        }, 1500);
      } catch {
        // Presse-papiers refusé par le navigateur : le texte reste sélectionnable.
      }
    });
    tr.append(td);
    return tr;
  }

  function row(e) {
    const tr = el('tr', 'log-row');
    const time = el('button', 'text-start tabular-nums');
    const [day, hour] = timeText(e.timestamp, zone).split(' ');
    time.append(el('span', 'max-md:hidden', `${day} `), hour ?? '');
    time.type = 'button';
    time.setAttribute('aria-expanded', 'false');
    const cell = (cls, child) => {
      const td = el('td', cls);
      td.append(child);
      tr.append(td);
      return td;
    };
    cell('', time);
    cell('', el('span', `badge ${levelBadge(e.level)}`, e.level));
    cell('log-wide', e.service).title = e.service;
    cell('log-wide', e.category);
    cell('log-message', e.site && !('singleSite' in text) ? `[${e.site}] ${e.message}` : e.message);
    cell('log-wide', e.source).title = e.source;
    const item = { time: Date.parse(e.timestamp), id: e.id, tr, detail: null };
    tr.addEventListener('click', () => {
      if (String(win.getSelection?.() ?? '') !== '') return; // texte en cours de sélection
      if (item.detail) {
        item.detail.remove();
        item.detail = null;
      } else {
        item.detail = detail(e);
        tr.after(item.detail);
      }
      time.setAttribute('aria-expanded', String(item.detail !== null));
    });
    return item;
  }

  function drop(item) {
    item.tr.remove();
    item.detail?.remove();
    known.delete(item.id);
  }

  // add ajoute des événements. fromTop : temps réel, chacun à sa place, les plus anciens sont
  // retirés au-delà de MAX_ROWS ; sinon, page lue : à la fin, dans l'ordre du serveur, et ce sont les
  // plus récents qui sont retirés.
  function add(events, fromTop) {
    const plan = fromTop ? insertPlan(rows.map((r) => r.time), events, known) : appendPlan(rows.length, events, known);
    for (const { event, at } of plan) {
      const item = row(event);
      if (at === 0) tbody.prepend(item.tr);
      else (rows[at - 1].detail ?? rows[at - 1].tr).after(item.tr);
      rows.splice(at, 0, item);
    }
    if (rows.length > MAX_ROWS) {
      const extra = rows.length - MAX_ROWS;
      (fromTop ? rows.splice(MAX_ROWS) : rows.splice(0, extra)).forEach(drop);
      if (fromTop) {
        cursor = ''; // la suite partirait après les lignes retirées
        show($('more'), false);
      }
      notice(text.textTrimmed);
    }
    show($('empty'), rows.length === 0);
  }

  function clear() {
    tbody.replaceChildren();
    rows = [];
    known = new Set();
  }

  // --- lecture --------------------------------------------------------------------------------

  function notice(msg) {
    $('notice').textContent = msg ?? '';
    show($('notice'), !!msg);
  }

  function fail(msg) {
    $('error').textContent = msg ?? '';
    show($('error'), !!msg);
  }

  // json lit une réponse ; une page de connexion à la place du JSON : session finie.
  async function json(resp) {
    if (resp.redirected || !(resp.headers.get('Content-Type') ?? '').startsWith('application/json')) {
      throw new Error(resp.status < 500 ? text.textSession : text.textError);
    }
    const data = await resp.json();
    if (!data.ok) throw new Error(data.message || text.textError);
    return data;
  }

  async function read(older) {
    load?.abort();
    const mine = new win.AbortController();
    load = mine;
    $('box').setAttribute('aria-busy', 'true');
    show($('loading'), true);
    show($('empty'), false);
    show($('more'), false);
    fail();
    if (!older) {
      clear();
      notice();
      for (const n of ['partial', 'archives', 'failed']) show($(n), false);
      counts(mine.signal);
    }
    const body = params();
    if (older) body.set('cursor', cursor);
    try {
      const data = await json(await win.fetch(text.queryUrl, { method: 'POST', body, credentials: 'same-origin', signal: mine.signal, headers: { Accept: 'application/json', 'X-CSRF-Token': text.token } }));
      cursor = data.cursor;
      if (!older) until = Date.parse(data.until);
      add(data.events, false);
      show($('more'), cursor !== '');
      if (data.partial) show($('partial'), true);
      if (data.archives) show($('archives'), true);
      if (data.failed) show($('failed'), true);
    } catch (err) {
      if (mine.signal.aborted) return false;
      fail(err instanceof TypeError ? text.textError : err.message);
      show($('more'), older);
    }
    show($('loading'), false);
    $('box').removeAttribute('aria-busy');
    return load === mine;
  }

  const tiles = [...root.querySelectorAll('[data-log-count]')];
  let numbers = null; // compteurs connus, augmentés en temps réel

  function paint(more) {
    for (const t of tiles) {
      const n = numbers?.[t.dataset.logCount.toUpperCase()] ?? 0;
      t.querySelector('[data-log-number]').textContent = numbers ? n.toLocaleString() + (more ? '+' : '') : '–';
      t.setAttribute('aria-pressed', String(form.elements.level.value === t.dataset.logCount));
    }
  }

  async function counts(signal) {
    numbers = null;
    paint();
    try {
      const data = await json(await win.fetch(`${text.countsUrl}?${params()}`, { credentials: 'same-origin', signal, headers: { Accept: 'application/json' } }));
      numbers = data.counts;
      paint(data.partial);
    } catch {
      // Le tableau dit déjà ce qui ne va pas ; les tuiles gardent « – ».
    }
  }

  // --- temps réel --------------------------------------------------------------------------------

  let source = null;
  let retry = null;
  let tries = 0;
  let paused = false;
  let waiting = [];
  let timer = null;
  let live = false;

  function state(kind) {
    const badge = $('state');
    badge.className = `badge ${{ live: 'badge-green', connecting: 'badge-amber', retry: 'badge-amber', paused: 'badge-gray', off: 'badge-gray' }[kind]}`;
    badge.textContent = text[`text${kind[0].toUpperCase()}${kind.slice(1)}`];
  }

  // held : événements gardés de côté tant que l'utilisateur a mis en pause ou lit plus bas.
  const held = () => paused || $('box').getBoundingClientRect().top < 0;

  function flush(force) {
    timer = null;
    if (waiting.length === 0 || (held() && !force)) {
      $('new').textContent = count(text.textNew, waiting.length);
      show($('new'), waiting.length > 0);
      return;
    }
    const events = waiting;
    waiting = [];
    show($('new'), false);
    add(events, true);
  }

  function receive(e) {
    if (known.has(e.id) || waiting.some((w) => w.id === e.id)) return;
    until = Math.max(until, Date.parse(e.timestamp));
    if (numbers) {
      numbers[e.level] = (numbers[e.level] ?? 0) + 1;
      paint();
    }
    waiting.push(e);
    if (waiting.length > MAX_ROWS) waiting.shift();
    timer ??= win.setTimeout(flush, 250); // par paquets : un tableau redessiné 4 fois par seconde au plus
  }

  function close() {
    source?.close();
    source = null;
    win.clearTimeout(retry);
    win.clearTimeout(timer);
    timer = null;
  }

  function stop(msg) {
    close();
    live = false;
    paused = false;
    flush(true);
    $('live').setAttribute('aria-pressed', 'false');
    show($('pause'), false);
    state('off');
    if (msg) fail(msg);
  }

  function open() {
    close();
    state(tries === 0 ? 'connecting' : 'retry');
    const q = params();
    q.set('since', until);
    source = new win.EventSource(`${text.streamUrl}?${q}`);
    source.addEventListener('open', () => {
      tries = 0;
      state(paused ? 'paused' : 'live');
    });
    source.addEventListener('log', (ev) => receive(JSON.parse(ev.data)));
    source.addEventListener('dropped', (ev) => notice(count(text.textDropped, Number(ev.data))));
    source.addEventListener('end', (ev) => stop({ busy: text.textBusy, access: text.textSession }[ev.data] ?? text.textLost));
    source.addEventListener('error', () => {
      const next = streamError(source?.readyState === win.EventSource.CLOSED, tries);
      if (next.state === 'lost') {
        stop(text.textLost);
        return;
      }
      state('retry');
      if (next.delay) {
        tries++;
        retry = win.setTimeout(open, next.delay);
      }
    });
  }

  function start() {
    live = true;
    tries = 0;
    $('live').setAttribute('aria-pressed', 'true');
    show($('pause'), true);
    pause(false);
    open();
  }

  function pause(on) {
    paused = on;
    const b = $('pause');
    b.setAttribute('aria-pressed', String(on));
    b.textContent = on ? b.dataset.textResume : b.dataset.textPause;
    if (live) state(on ? 'paused' : 'live');
    if (!on) flush(true);
  }

  // --- commandes -------------------------------------------------------------------------------

  // reload relit tout ; le temps réel reprend ensuite, à la fin de la période lue.
  async function reload() {
    const custom = form.elements.period.value === 'custom';
    show($('custom'), custom);
    $('live').disabled = custom;
    const again = live && !custom;
    close();
    waiting = [];
    show($('new'), false);
    if (live && custom) stop();
    if ((await read(false)) && again) start();
  }

  function apply() {
    const q = String(params());
    win.history.pushState(null, '', q ? `?${q}` : win.location.pathname);
    reload();
  }

  function fill(search) {
    const q = new win.URLSearchParams(search);
    for (const k of FIELDS) {
      const f = form.elements[k];
      if (!f) continue; // filtre absent de la vue d'un site
      if (f.type === 'checkbox') f.checked = q.get(k) === '1';
      else if (q.has(k) || (k !== 'from' && k !== 'to')) f.value = q.get(k) ?? DEFAULTS[k] ?? '';
    }
  }

  form.addEventListener('submit', (ev) => {
    ev.preventDefault();
    apply();
  });
  form.addEventListener('change', (ev) => {
    if (ev.target.name === 'period' && ev.target.value === 'custom') {
      show($('custom'), true); // les dates sont à choisir avant de lire
      return;
    }
    if (ev.target.matches('select, [type="checkbox"]')) apply();
  });
  $('reset').addEventListener('click', () => {
    fill('');
    apply();
  });
  for (const t of tiles) {
    t.addEventListener('click', () => {
      const level = form.elements.level;
      level.value = level.value === t.dataset.logCount ? '' : t.dataset.logCount;
      apply();
    });
  }
  $('refresh').addEventListener('click', reload);
  $('older').addEventListener('click', () => read(true));
  $('live').addEventListener('click', () => (live ? stop() : start()));
  $('pause').addEventListener('click', () => pause(!paused));
  $('new').addEventListener('click', () => {
    if (paused) pause(false);
    else flush(true);
    $('box').scrollIntoView({ block: 'start' });
  });
  win.addEventListener('scroll', () => waiting.length > 0 && !held() && flush(), { passive: true });
  win.addEventListener('popstate', () => {
    fill(win.location.search);
    reload();
  });
  $('export').addEventListener('submit', () => {
    for (const old of $('export').querySelectorAll('[data-copied]')) old.remove();
    for (const [k, v] of params()) {
      const input = el('input');
      Object.assign(input, { type: 'hidden', name: k, value: v });
      input.dataset.copied = '';
      $('export').append(input);
    }
  });
  reload();
}
