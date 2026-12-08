// Journaux d'un site, chargés à la demande : <div data-logs data-content-url data-files-url
// data-form="idDuFormulaire" data-output="idDuConteneur">. Le formulaire (service, fichier,
// nombre de lignes) est envoyé en GET au point JSON ; le HTML renvoyé (rendu par le
// serveur, échappé) remplace le contenu du conteneur.
export function installLogs(doc) {
  const win = doc.defaultView;
  for (const box of doc.querySelectorAll('[data-logs]')) {
    const form = doc.getElementById(box.dataset.form);
    const out = doc.getElementById(box.dataset.output);
    if (!form || !out) continue;
    const field = (name) => form.querySelector(`[name$="[${name}]"]`);
    const getJSON = async (url, params) => {
      const r = await win.fetch(`${url}?${new win.URLSearchParams(params)}`, { credentials: 'same-origin', headers: { Accept: 'application/json' } });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      return r.json();
    };
    const load = async () => {
      out.setAttribute('aria-busy', 'true');
      try {
        const data = await getJSON(box.dataset.contentUrl, { service: field('service').value, logFile: field('logFile').value, numberOfLines: field('numberOfLines').value });
        if (typeof data.logMessagesHtml === 'string') {
          out.innerHTML = data.logMessagesHtml;
          out.scrollTop = out.scrollHeight;
        }
      } finally {
        out.removeAttribute('aria-busy');
      }
    };
    const loadFiles = async () => {
      const data = await getJSON(box.dataset.filesUrl, { service: field('service').value });
      if (Array.isArray(data.logfiles)) {
        const select = field('logFile');
        select.replaceChildren(...data.logfiles.map((f) => new win.Option(f, f)));
      }
    };
    form.addEventListener('submit', (ev) => {
      ev.preventDefault();
      load();
    });
    form.querySelector('[name$="[update]"]')?.addEventListener('click', (ev) => {
      ev.preventDefault();
      load();
    });
    field('service')?.addEventListener('change', () => loadFiles().then(load));
    out.addEventListener('click', (ev) => ev.target.closest?.('[data-log-message]')?.classList.toggle('is-open'));
    load();
    loadFiles();
  }
}
