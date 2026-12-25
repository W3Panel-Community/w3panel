// Bloc « progress » d'un module externe (lot O4) : l'avancement de la tâche est relu
// (data-status-url : GET /module-jobs/<module>/<tâche>) toutes les 2 secondes, puis toutes les
// 5 secondes après une minute ; à la fin, la page est relue (data-page-url), et le module y
// montre le résultat. Sans JavaScript, ou suivi arrêté, le lien Refresh reste affiché.

const MAX_MS = 65 * 60 * 1000; // une tâche dure 1 h au plus, et une marge

// nextDelay : attente avant la prochaine lecture ; null : suivi abandonné.
export function nextDelay(elapsedMs) {
  if (elapsedMs >= MAX_MS) return null;
  return elapsedMs < 60 * 1000 ? 2000 : 5000;
}

// outcome : « poll » (en cours, ou panne passagère du panneau), « reload » (finie) ou « stop »
// (tâche inconnue, session expirée).
export function outcome(status, body) {
  if (status >= 500) return 'poll';
  if (status !== 200 || !body) return 'stop';
  if (body.state === 'running') return 'poll';
  return body.state === 'done' || body.state === 'failed' ? 'reload' : 'stop';
}

function draw(box, body) {
  const text = box.querySelector('[data-module-job-text]');
  if (text) text.textContent = body.text || '';
  const bar = box.querySelector('[data-module-job-bar]');
  if (bar && body.steps > 0) {
    bar.max = body.steps;
    bar.value = body.step;
  }
}

export function installModuleJobs(doc) {
  const win = doc.defaultView;
  for (const box of doc.querySelectorAll('[data-module-job="running"]')) {
    const refresh = box.querySelector('[data-module-job-refresh]');
    const started = Date.now();
    const schedule = () => {
      const delay = nextDelay(Date.now() - started);
      if (delay === null) refresh.hidden = false;
      else win.setTimeout(tick, delay);
    };
    const tick = async () => {
      let next = 'poll'; // coupure passagère (redémarrage du panneau…) : nouvel essai
      try {
        const resp = await win.fetch(box.dataset.statusUrl, { headers: { Accept: 'application/json' }, credentials: 'same-origin' });
        const body = await resp.json().catch(() => null);
        next = outcome(resp.status, body);
        if (next === 'poll' && body && body.state) draw(box, body);
      } catch {
        // réseau coupé
      }
      if (next === 'reload') win.location.assign(box.dataset.pageUrl);
      else if (next === 'stop') refresh.hidden = false;
      else schedule();
    };
    refresh.hidden = true;
    schedule();
  }
}
