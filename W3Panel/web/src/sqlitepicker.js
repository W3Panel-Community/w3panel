// Onglet Databases d'un site : explorateur de la fenêtre « Link SQLite3 database ». Il lit les
// dossiers du site par l'API du gestionnaire de fichiers (GET …/file-manager/backend/files,
// mêmes droits que lui, sous le compte du site) ; seuls les fichiers .sqlite, .sqlite3 et .db
// se choisissent. Le panneau contrôle ensuite le fichier (chemin réel dans le site, en-tête
// SQLite) : ce filtre n'est qu'une aide.
//
// [data-sqlite-picker]          racine (data-backend : adresse de « files », data-extensions)
//   [data-sqlite-crumbs]        chemin du dossier ouvert (boutons)
//   [data-sqlite-list]          contenu du dossier
//   [data-sqlite-status]        chargement, dossier vide ou erreur (data-label-*)
//   [data-sqlite-selected]      fichier choisi ; input[name=file] : son identifiant
//   [data-sqlite-submit]        bouton d'envoi, actif une fois un fichier choisi

const ENTITIES = { '&amp;': '&', '&lt;': '<', '&gt;': '>', '&quot;': '"', '&#039;': "'", '&#39;': "'" };

// decodeEntities : noms et identifiants arrivent échappés pour HTML (contrat du gestionnaire).
export function decodeEntities(s) {
  return String(s).replace(/&(amp|lt|gt|quot|#039|#39);/g, (m) => ENTITIES[m]);
}

// selectable : fichier d'extension acceptée (casse ignorée, nom non réduit à l'extension).
export function selectable(name, extensions) {
  const lower = String(name).toLowerCase();
  return extensions.some((e) => lower.endsWith(e) && lower.length > e.length);
}

// crumbs : étapes du chemin d'un dossier (« / » d'abord), identifiants décodés.
export function crumbs(id) {
  const parts = String(id).split('/').filter((p) => p !== '');
  const out = [{ name: '/', id: '/' }];
  let cur = '';
  for (const p of parts) {
    cur += '/' + p;
    out.push({ name: p, id: cur });
  }
  return out;
}

// visible : dossiers puis fichiers acceptés, dans l'ordre reçu ; les autres fichiers sont tus.
export function visible(entries, extensions) {
  if (!Array.isArray(entries)) return [];
  return entries.filter((e) => e && (e.type === 'folder' || selectable(decodeEntities(e.value), extensions)));
}

function setStatus(root, key) {
  const box = root.querySelector('[data-sqlite-status]');
  if (!box) return;
  const text = key ? box.dataset['label' + key] || '' : '';
  box.textContent = text;
  box.hidden = !text;
}

function choose(root, entry) {
  const input = root.querySelector('input[name="file"]');
  const shown = root.querySelector('[data-sqlite-selected]');
  const submit = root.querySelector('[data-sqlite-submit]');
  if (input) input.value = entry ? entry.id : '';
  if (shown) shown.textContent = entry ? decodeEntities(entry.id) : '';
  if (submit) submit.disabled = !entry;
  for (const b of root.querySelectorAll('[data-sqlite-file]')) {
    b.setAttribute('aria-pressed', entry && b.dataset.sqliteFile === entry.id ? 'true' : 'false');
  }
}

function render(doc, root, id, entries, extensions) {
  const crumbBox = root.querySelector('[data-sqlite-crumbs]');
  if (crumbBox) {
    crumbBox.replaceChildren();
    for (const c of crumbs(decodeEntities(id))) {
      const b = doc.createElement('button');
      b.type = 'button';
      b.className = 'link font-mono text-xs';
      b.textContent = c.name;
      b.addEventListener('click', () => open(doc, root, c.id));
      if (crumbBox.childNodes.length > 1) crumbBox.append(doc.createTextNode(' / '));
      crumbBox.append(b);
    }
  }
  const list = root.querySelector('[data-sqlite-list]');
  list.replaceChildren();
  const shown = visible(entries, extensions);
  for (const e of shown) {
    const li = doc.createElement('li');
    const b = doc.createElement('button');
    b.type = 'button';
    const folder = e.type === 'folder';
    b.className = 'flex w-full items-center gap-2 rounded-lg px-3 py-2 text-start text-sm hover:bg-gray-100 aria-pressed:bg-primary-50 aria-pressed:text-primary-700 dark:hover:bg-gray-800 dark:aria-pressed:bg-primary-500/10 dark:aria-pressed:text-primary-300';
    const icon = root.querySelector(folder ? '[data-sqlite-icon-folder]' : '[data-sqlite-icon-file]');
    if (icon) b.append(icon.content.cloneNode(true));
    const name = doc.createElement('span');
    name.className = 'truncate' + (folder ? ' font-medium' : ' font-mono text-xs');
    name.textContent = decodeEntities(e.value);
    b.append(name);
    if (folder) {
      b.addEventListener('click', () => open(doc, root, e.id));
    } else {
      b.dataset.sqliteFile = e.id;
      b.setAttribute('aria-pressed', 'false');
      b.addEventListener('click', () => choose(root, e));
    }
    li.append(b);
    list.append(li);
  }
  setStatus(root, shown.length ? '' : 'Empty');
}

async function open(doc, root, id) {
  const win = doc.defaultView;
  const extensions = (root.dataset.extensions || '').split(',').filter((e) => e !== '');
  choose(root, null);
  setStatus(root, 'Loading');
  try {
    const url = root.dataset.backend + '?id=' + encodeURIComponent(id);
    const resp = await win.fetch(url, { headers: { Accept: 'application/json' }, credentials: 'same-origin' });
    if (!resp.ok) throw new Error(String(resp.status));
    render(doc, root, id, await resp.json(), extensions);
  } catch {
    root.querySelector('[data-sqlite-list]')?.replaceChildren();
    setStatus(root, 'Error');
  }
}

export function installSQLitePicker(doc) {
  for (const root of doc.querySelectorAll('[data-sqlite-picker]')) {
    let loaded = false;
    const dialog = root.closest('dialog');
    const load = () => {
      if (!loaded) {
        loaded = true;
        open(doc, root, '/');
      }
    };
    // Dossier du site lu à la première ouverture de la fenêtre.
    if (dialog && !dialog.open) {
      for (const opener of doc.querySelectorAll('[data-dialog-open="' + dialog.id + '"]')) opener.addEventListener('click', load);
    } else {
      load();
    }
  }
}
