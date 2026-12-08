// Paramètres > Applications (lot M3) : suivi d'une mise à jour lancée par le panneau.
//
// Pendant l'opération ([data-app-operations][data-job-running]), l'état est relu toutes les
// deux secondes (data-status-url) ; à la fin, la page est rechargée (résultat, historique).
// Sans JavaScript, l'administrateur recharge la page lui-même.

const POLL_MS = 2000;

// operationDone : la mise à jour suivie est terminée (ou l'état n'est plus lisible :
// rechargement, la page dira ce qu'il en est).
export function operationDone(status, body) {
  return !(status === 200 && body && body.ok === true && body.running === true);
}

export function installApplications(doc) {
  const root = doc.querySelector('[data-app-operations]');
  if (!root || !root.hasAttribute('data-job-running')) return;
  const win = doc.defaultView;
  const tick = async () => {
    let done;
    try {
      const resp = await win.fetch(root.dataset.statusUrl, { headers: { 'X-Requested-With': 'XMLHttpRequest', Accept: 'application/json' }, credentials: 'same-origin' });
      let body = null;
      try {
        body = await resp.json();
      } catch {
        body = null;
      }
      done = operationDone(resp.status, body);
    } catch {
      done = false; // coupure passagère : nouvel essai
    }
    if (done) win.location.reload();
    else win.setTimeout(tick, POLL_MS);
  };
  win.setTimeout(tick, POLL_MS);
}
