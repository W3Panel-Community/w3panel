// Sauvegarde distante (G-067) : clé du serveur SFTP et suivi d'une restauration.
//
// [data-host-key] : le bouton [data-host-key-fetch] demande au panneau les clés présentées par
// le serveur (hôte et port lus dans le formulaire), les place dans le champ « Host Key » et
// affiche leurs empreintes SHA256 ; l'administrateur les compare à celles du serveur, puis
// confirme en enregistrant le formulaire.
//
// [data-restore-job][data-job-running] : l'état de la restauration est relu toutes les deux
// secondes (data-status-url) ; à la fin, la page est rechargée (compte rendu). Mêmes règles de
// suivi que les versions de PHP (jobDone).

import { jobDone } from './phpversions.js';

const POLL_MS = 2000;
const JSON_HEADERS = { 'X-Requested-With': 'XMLHttpRequest', Accept: 'application/json' };

async function readJSON(resp) {
  try {
    return await resp.json();
  } catch {
    return null;
  }
}

// hostKeyOutcome : clés et empreintes reçues, ou message d'erreur.
export function hostKeyOutcome(status, body) {
  if (status === 200 && body && body.ok === true && typeof body.keys === 'string' && body.keys !== '') {
    return { ok: true, keys: body.keys, fingerprints: Array.isArray(body.fingerprints) ? body.fingerprints.map(String) : [], message: null };
  }
  const message = body && typeof body.message === 'string' && body.message !== '' ? body.message : 'The host key could not be read.';
  return { ok: false, keys: null, fingerprints: [], message };
}

async function fetchHostKey(doc, box, button) {
  const win = doc.defaultView;
  const host = doc.getElementById(box.dataset.hostInput);
  const port = doc.getElementById(box.dataset.portInput);
  const target = doc.getElementById(box.dataset.target);
  const list = box.querySelector('[data-host-key-fingerprints]');
  const errorBox = box.querySelector('[data-host-key-error]');
  const spinner = button.querySelector('[data-spinner]');
  if (!host || !port || !target) return;
  const body = new win.FormData();
  body.set('_token', box.dataset.token || '');
  body.set('host', host.value.trim());
  body.set('port', port.value.trim());
  button.disabled = true;
  if (spinner) spinner.hidden = false;
  if (errorBox) errorBox.hidden = true;
  let outcome;
  try {
    const resp = await win.fetch(box.dataset.url, { method: 'POST', body, headers: JSON_HEADERS, credentials: 'same-origin' });
    outcome = hostKeyOutcome(resp.status, await readJSON(resp));
  } catch {
    outcome = hostKeyOutcome(0, null);
  }
  button.disabled = false;
  if (spinner) spinner.hidden = true;
  if (!outcome.ok) {
    if (errorBox) {
      errorBox.textContent = outcome.message;
      errorBox.hidden = false;
    }
    return;
  }
  target.value = outcome.keys;
  if (list) {
    list.replaceChildren(
      ...outcome.fingerprints.map((fp) => {
        const li = doc.createElement('li');
        li.textContent = fp;
        return li;
      }),
    );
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

// installRemoteBackup branche le bouton de la clé SFTP et le suivi de la restauration ; renvoie
// vrai si la page en a.
export function installRemoteBackup(doc) {
  const box = doc.querySelector('[data-host-key]');
  const job = doc.querySelector('[data-restore-job]');
  if (!box && !job) return false;
  if (box) {
    doc.addEventListener('click', (ev) => {
      const button = ev.target.closest?.('[data-host-key-fetch]');
      if (button && !button.disabled) {
        ev.preventDefault();
        fetchHostKey(doc, box, button);
      }
    });
  }
  if (job && job.hasAttribute('data-job-running')) poll(doc, job);
  return true;
}
