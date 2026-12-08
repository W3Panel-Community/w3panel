// Admin > Serveurs de bases de données (G-064, G-065) : installation de PostgreSQL (serveur local,
// ou outils seuls pour un serveur distant) en tâche de fond.
//
// Le bouton ([data-pg-install-action], confirmé par data-confirm et data-confirm-event) envoie
// son formulaire en arrière-plan (X-Requested-With) ; pendant l'installation, un spinner tourne
// dans le bouton et dans le bandeau [data-pg-job], et l'état est relu toutes les deux secondes
// (data-status-url) ; à la fin, la page est rechargée (serveur ajouté à la liste, ou journal en
// cas d'échec). Sans JavaScript, le formulaire est envoyé normalement. Mêmes règles de suivi
// que les versions de PHP (startOutcome, jobDone).

import { jobDone, startOutcome } from './phpversions.js';

const POLL_MS = 2000;
const JSON_HEADERS = { 'X-Requested-With': 'XMLHttpRequest', Accept: 'application/json' };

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
      const resp = await win.fetch(root.dataset.statusUrl, { headers: JSON_HEADERS, credentials: 'same-origin' });
      done = jobDone(resp.status, await readJSON(resp));
    } catch {
      done = false; // coupure passagère (redémarrage du panneau…) : nouvel essai
    }
    if (done) win.location.reload();
    else win.setTimeout(tick, POLL_MS);
  };
  win.setTimeout(tick, POLL_MS);
}

async function start(doc, root, button) {
  const win = doc.defaultView;
  const form = button.form;
  if (!form || button.disabled) return;
  const banner = root.querySelector('[data-pg-job]');
  const errorBox = root.querySelector('[data-pg-error]');
  const spinner = button.querySelector('[data-spinner]');
  button.disabled = true;
  if (spinner) spinner.hidden = false;
  if (errorBox) errorBox.hidden = true;
  let outcome;
  try {
    const resp = await win.fetch(form.action, { method: 'POST', body: new win.FormData(form), headers: JSON_HEADERS, credentials: 'same-origin' });
    outcome = startOutcome(resp.status, await readJSON(resp));
  } catch {
    outcome = { next: 'reload', message: null };
  }
  if (outcome.next === 'poll') {
    if (banner) {
      const label = banner.querySelector('[data-pg-job-label]');
      if (label && button.dataset.pgLabel) label.textContent = button.dataset.pgLabel; // serveur ou outils seuls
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
  button.disabled = false;
  errorBox.querySelector('[data-message]').textContent = outcome.message;
  errorBox.hidden = false;
}

// installPostgreSQL : branche le bouton et reprend le suivi d'une installation en cours.
// Renvoie false si la page n'a pas d'encadré PostgreSQL.
export function installPostgreSQL(doc) {
  const root = doc.querySelector('[data-pg-install]');
  if (!root) return false;
  doc.addEventListener('lp:confirmed', (ev) => {
    const button = ev.target.closest?.('[data-pg-install-action]');
    if (button) start(doc, root, button);
  });
  if (root.hasAttribute('data-job-running')) poll(doc, root);
  return true;
}
