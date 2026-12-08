// Actions personnalisées d'un site (G-409) : suivi automatique d'un lancement. Tant que la
// fenêtre d'une action en cours est ouverte, l'état est relu (data-status-url : GET
// …/actions/{id}/status) toutes les 2 secondes, puis toutes les 5 secondes après une minute ;
// à la fin, la fenêtre et les boutons du menu et des tuiles sont redessinés depuis la page du
// serveur (data-page-url), sans rechargement. Suivi arrêté à la fermeture de la fenêtre (repris
// à sa réouverture) et après 11 minutes ; en cas d'erreur, le lien Refresh revient. Sans
// JavaScript, la fenêtre garde le lien Refresh.
//
// dialog[data-site-action-dialog]           fenêtre (data-status-url, data-page-url)
//   [data-site-action-state="running"]      action en cours : suivi
//   [data-site-action-wait="manual"|"auto"] phrase sans suivi / avec suivi
//   [data-site-action-refresh]              lien de rechargement (sans suivi)
// [data-site-action="<id>"]                 bouton du menu burger et tuile de l'action

const FAST_MS = 2000;
const SLOW_MS = 5000;
const SLOW_AFTER_MS = 60 * 1000;
const MAX_MS = 11 * 60 * 1000; // durée maximale d'une action (10 minutes) et une marge

// nextDelay : attente avant la prochaine lecture, selon le temps écoulé depuis le début du
// suivi ; null : suivi abandonné.
export function nextDelay(elapsedMs) {
  if (elapsedMs >= MAX_MS) return null;
  return elapsedMs < SLOW_AFTER_MS ? FAST_MS : SLOW_MS;
}

// outcome : suite à donner à une lecture de l'état (statut HTTP, corps JSON) : « poll » (toujours
// en cours), « done » (terminée : fenêtre redessinée) ou « stop » (état illisible : lien Refresh).
export function outcome(status, body) {
  if (status !== 200 || !body || body.ok !== true || typeof body.running !== 'boolean') return 'stop';
  return body.running ? 'poll' : 'done';
}

async function readJSON(resp) {
  try {
    return await resp.json();
  } catch {
    return null;
  }
}

// setAuto : phrase et lien selon que le suivi tourne ou non.
function setAuto(dialog, auto) {
  for (const p of dialog.querySelectorAll('[data-site-action-wait]')) p.hidden = (p.dataset.siteActionWait === 'auto') !== auto;
  for (const a of dialog.querySelectorAll('[data-site-action-refresh]')) a.hidden = auto;
}

// redraw : fenêtre et boutons de l'action repris de la page du serveur. Faux si la page n'a pu
// être lue.
async function redraw(doc, dialog) {
  const win = doc.defaultView;
  let fresh;
  try {
    const resp = await win.fetch(dialog.dataset.pageUrl, { headers: { Accept: 'text/html' }, credentials: 'same-origin' });
    if (!resp.ok) return false;
    fresh = new win.DOMParser().parseFromString(await resp.text(), 'text/html');
  } catch {
    return false;
  }
  const next = fresh.getElementById(dialog.id);
  if (!next) return false;
  dialog.replaceChildren(...Array.from(next.childNodes, (n) => doc.importNode(n, true)));
  const id = dialog.dataset.siteActionDialog;
  const sel = '[data-site-action="' + id + '"]';
  const olds = doc.querySelectorAll(sel);
  const news = fresh.querySelectorAll(sel);
  if (olds.length === news.length) olds.forEach((el, i) => el.replaceWith(doc.importNode(news[i], true)));
  return true;
}

function follow(doc, dialog) {
  const win = doc.defaultView;
  const started = Date.now();
  let timer = null;
  let busy = false;
  let over = false;

  const stop = (auto) => {
    over = true;
    if (timer) win.clearTimeout(timer);
    timer = null;
    observer.disconnect();
    setAuto(dialog, auto);
  };
  const schedule = () => {
    if (over || timer || busy || !dialog.open) return;
    const delay = nextDelay(Date.now() - started);
    if (delay === null) {
      stop(false);
      return;
    }
    timer = win.setTimeout(tick, delay);
  };
  const tick = async () => {
    timer = null;
    if (over || !dialog.open) return;
    busy = true;
    let next;
    try {
      const resp = await win.fetch(dialog.dataset.statusUrl, { headers: { Accept: 'application/json' }, credentials: 'same-origin' });
      next = outcome(resp.status, await readJSON(resp));
    } catch {
      next = 'poll'; // coupure passagère (redémarrage du panneau…) : nouvel essai
    }
    busy = false;
    if (next === 'poll') {
      schedule();
      return;
    }
    if (next === 'stop') {
      stop(false);
      return;
    }
    over = true;
    observer.disconnect();
    if (!(await redraw(doc, dialog))) {
      win.location.assign(dialog.dataset.pageUrl);
      return;
    }
    // Relancée entre-temps par quelqu'un d'autre : suivi repris.
    if (dialog.querySelector('[data-site-action-state="running"]')) follow(doc, dialog);
  };
  // Fenêtre fermée : plus de lecture ; rouverte : suivi repris.
  const observer = new win.MutationObserver(() => {
    if (dialog.open) schedule();
    else if (timer) {
      win.clearTimeout(timer);
      timer = null;
    }
  });
  observer.observe(dialog, { attributes: true, attributeFilter: ['open'] });
  setAuto(dialog, true);
  schedule();
}

export function installSiteActions(doc) {
  for (const dialog of doc.querySelectorAll('dialog[data-site-action-dialog][data-status-url][data-page-url]')) {
    if (dialog.querySelector('[data-site-action-state="running"]')) follow(doc, dialog);
  }
}
