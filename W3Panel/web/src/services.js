// Page des services de l'instance (G-055) : redémarrage sans rechargement de la page.
//
// Le bouton « Restart » ([data-service-restart], confirmé par data-confirm et data-confirm-event)
// envoie son formulaire POST (jeton compris, G-198) en arrière-plan (X-Requested-With) : pendant
// l'appel, un spinner tourne dans le bouton et dans la colonne d'état ; la réponse JSON donne
// l'état relu après le redémarrage. Sans JavaScript, le formulaire est envoyé normalement
// (message et retour à la liste).

// restartOutcome : état à afficher d'après la réponse du serveur (statut HTTP, corps JSON).
// running/stopped : état relu ; error : message à afficher (null : rechargement de la page).
export function restartOutcome(status, body) {
  if (status === 200 && body && body.ok === true) {
    return { state: body.running === true ? 'running' : 'stopped', message: null };
  }
  const message = body && typeof body.message === 'string' && body.message !== '' ? body.message : null;
  return { state: 'error', message };
}

function showState(row, state) {
  for (const el of row.querySelectorAll('[data-service-state]')) {
    el.hidden = el.dataset.serviceState !== state;
  }
}

async function restart(doc, link) {
  const win = doc.defaultView;
  const row = link.closest('[data-service-row]');
  const spinner = link.querySelector('[data-spinner]');
  const errorBox = doc.querySelector('[data-service-error]');
  if (!row || link.getAttribute('aria-disabled') === 'true') return;
  const previous = [...row.querySelectorAll('[data-service-state]')].find((el) => !el.hidden)?.dataset.serviceState ?? 'stopped';
  link.setAttribute('aria-disabled', 'true');
  link.classList.add('pointer-events-none', 'opacity-60');
  if (spinner) spinner.hidden = false;
  if (errorBox) errorBox.hidden = true;
  showState(row, 'busy');
  let outcome;
  try {
    const form = link.form;
    const resp = await win.fetch(form.action, {
      method: 'POST',
      body: new win.URLSearchParams(new win.FormData(form)),
      headers: { 'X-Requested-With': 'XMLHttpRequest', Accept: 'application/json' },
      credentials: 'same-origin',
    });
    let body = null;
    try {
      body = await resp.json();
    } catch {
      body = null;
    }
    outcome = restartOutcome(resp.status, body);
  } catch {
    outcome = { state: 'error', message: null };
  }
  link.removeAttribute('aria-disabled');
  link.classList.remove('pointer-events-none', 'opacity-60');
  if (spinner) spinner.hidden = true;
  if (outcome.state !== 'error') {
    showState(row, outcome.state);
    return;
  }
  if (!outcome.message || !errorBox) {
    win.location.reload(); // session expirée, jeton refusé… : la page dit pourquoi
    return;
  }
  showState(row, previous);
  errorBox.querySelector('[data-message]').textContent = outcome.message;
  errorBox.hidden = false;
}

export function installServices(doc) {
  doc.addEventListener('lp:confirmed', (ev) => {
    const link = ev.target.closest?.('[data-service-restart]');
    if (link) restart(doc, link);
  });
}
