// Gestionnaire de fichiers d'un site (F7, remplace Webix) : composant Alpine « fileManager »
// sur l'API /site/<domaine>/file-manager/backend/* (contrat JSON inchangé, jeton X-CSRF-Token, opérations
// sous l'utilisateur du site côté serveur).
//
// Identifiants et noms reçus échappés en HTML (contrat d'origine) : décodés pour l'affichage
// (x-text, jamais innerHTML), renvoyés tels quels au serveur, qui les décode.
//
// Alpine en version CSP : les gabarits n'appellent que des propriétés et des méthodes ; dans
// une boucle, les méthodes lisent l'élément courant par this.item.

const ARCHIVES = ['zip', 'tar', 'gz', 'tgz', 'bz2', 'xz', '7z', 'rar'];
const EDITABLE_MAX = 2 * 1024 * 1024;
const IMAGE = ['png', 'jpg', 'jpeg', 'gif', 'svg', 'webp', 'ico', 'bmp', 'avif'];
const MODES = {
  php: 'php', js: 'javascript', mjs: 'javascript', ts: 'typescript', json: 'json', css: 'css', scss: 'scss',
  html: 'html', htm: 'html', twig: 'twig', xml: 'xml', yml: 'yaml', yaml: 'yaml', sh: 'sh', py: 'python',
  md: 'markdown', sql: 'sql', ini: 'ini', conf: 'nginx', env: 'sh', txt: 'text', log: 'text', htaccess: 'apache_conf',
};

// decode : entités HTML → texte (sans exécuter de HTML : textarea).
let textarea;
export function decode(s) {
  textarea ??= document.createElement('textarea');
  textarea.innerHTML = s ?? '';
  return textarea.value;
}

export function humanSize(n) {
  if (!Number.isFinite(n) || n < 0) return '';
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) {
    n /= 1024;
    i++;
  }
  return `${i === 0 ? n : n.toFixed(1)} ${u[i]}`;
}

// extOf : extension en minuscules (« .htaccess » → « htaccess », sans extension : « »).
export function extOf(name) {
  const n = name.toLowerCase();
  if (n.startsWith('.') && !n.slice(1).includes('.')) return n.slice(1);
  const i = n.lastIndexOf('.');
  return i > 0 ? n.slice(i + 1) : '';
}

// parentOf : dossier parent d'un identifiant (« /a/b » → « /a », « /a » → « / »).
export function parentOf(id) {
  const i = id.lastIndexOf('/');
  return i <= 0 ? '/' : id.slice(0, i);
}

// crumbs : fil d'Ariane d'un dossier (identifiants échappés conservés).
export function crumbs(id) {
  const parts = id.split('/').filter(Boolean);
  const out = [{ id: '/', name: '/' }];
  let acc = '';
  for (const p of parts) {
    acc += `/${p}`;
    out.push({ id: acc, name: decode(p) });
  }
  return out;
}

const ICONS = {
  folder: 'M2.25 12.75V12A2.25 2.25 0 0 1 4.5 9.75h15A2.25 2.25 0 0 1 21.75 12v.75m-8.69-6.44-2.12-2.12a1.5 1.5 0 0 0-1.061-.44H4.5A2.25 2.25 0 0 0 2.25 6v12a2.25 2.25 0 0 0 2.25 2.25h15A2.25 2.25 0 0 0 21.75 18V9a2.25 2.25 0 0 0-2.25-2.25h-5.379a1.5 1.5 0 0 1-1.06-.44Z',
  file: 'M19.5 14.25v-2.625a3.375 3.375 0 0 0-3.375-3.375h-1.5A1.125 1.125 0 0 1 13.5 7.125v-1.5a3.375 3.375 0 0 0-3.375-3.375H8.25m2.25 0H5.625c-.621 0-1.125.504-1.125 1.125v17.25c0 .621.504 1.125 1.125 1.125h12.75c.621 0 1.125-.504 1.125-1.125V11.25a9 9 0 0 0-9-9Z',
  code: 'M17.25 6.75 22.5 12l-5.25 5.25m-10.5 0L1.5 12l5.25-5.25m7.5-3-4.5 16.5',
  image: 'm2.25 15.75 5.159-5.159a2.25 2.25 0 0 1 3.182 0l5.159 5.159m-1.5-1.5 1.409-1.409a2.25 2.25 0 0 1 3.182 0l2.909 2.909m-18 3.75h16.5a1.5 1.5 0 0 0 1.5-1.5V6a1.5 1.5 0 0 0-1.5-1.5H3.75A1.5 1.5 0 0 0 2.25 6v12a1.5 1.5 0 0 0 1.5 1.5Zm10.5-11.25h.008v.008h-.008V8.25Zm.375 0a.375.375 0 1 1-.75 0 .375.375 0 0 1 .75 0Z',
  archive: 'm20.25 7.5-.625 10.632a2.25 2.25 0 0 1-2.247 2.118H6.622a2.25 2.25 0 0 1-2.247-2.118L3.75 7.5m8.25 3v6.75m0 0-3-3m3 3 3-3M3.375 7.5h17.25c.621 0 1.125-.504 1.125-1.125v-1.5c0-.621-.504-1.125-1.125-1.125H3.375c-.621 0-1.125.504-1.125 1.125v1.5c0 .621.504 1.125 1.125 1.125Z',
};

// describeMode : mode octal de 3 ou 4 chiffres (règle de ValidateMode côté serveur) en clair :
// « owner rwx · group r-x · others r-x », bits spéciaux ajoutés ; '' si la saisie n'en est pas un.
export function describeMode(mode) {
  const m = String(mode).trim();
  if (!/^[0-7]{3,4}$/.test(m)) return '';
  const digits = m.padStart(4, '0').split('').map(Number);
  const rwx = (d) => (d & 4 ? 'r' : '-') + (d & 2 ? 'w' : '-') + (d & 1 ? 'x' : '-');
  const parts = [`owner ${rwx(digits[1])}`, `group ${rwx(digits[2])}`, `others ${rwx(digits[3])}`];
  if (digits[0] & 4) parts.push('setuid');
  if (digits[0] & 2) parts.push('setgid');
  if (digits[0] & 1) parts.push('sticky');
  return parts.join(' · ');
}

// modeIsRisky : écriture pour tous ou bit spécial (avertissement renforcé dans la fenêtre).
export function modeIsRisky(mode) {
  const m = String(mode).trim();
  if (!/^[0-7]{3,4}$/.test(m)) return false;
  const digits = m.padStart(4, '0').split('').map(Number);
  return digits[0] !== 0 || (digits[3] & 2) !== 0;
}

// errorText renvoie le message d'erreur JSON d'une réponse refusée, sinon « HTTP <code> ».
export async function errorText(r) {
  try {
    const data = await r.json();
    if (data && typeof data.error === 'string' && data.error) return data.error;
  } catch {
    // corps qui n'est pas du JSON
  }
  return `HTTP ${r.status}`;
}

// leftBackend : la réponse vient d'une autre adresse que l'API demandée. Sans session, le panneau
// renvoie vers /login et le navigateur suit : la page de connexion (200) passait pour une réussite
// et « Saved » s'affichait sans que rien soit enregistré (ARC2-068).
export function leftBackend(url, backend) {
  if (!url) return false;
  return !new URL(url).pathname.startsWith(new URL(backend, url).pathname);
}

// uploadError : message d'échec d'un envoi (XMLHttpRequest terminé), '' s'il a réussi. Une réponse
// qui n'est pas du JSON n'est jamais une réussite.
export function uploadError(xhr, backend, expired) {
  if (leftBackend(xhr.responseURL, backend)) return expired;
  let data;
  try {
    data = JSON.parse(xhr.responseText);
  } catch {
    // réponse non JSON
  }
  if (xhr.status >= 200 && xhr.status < 300 && data !== undefined && !data?.invalid && !data?.error) return '';
  return data?.error || `HTTP ${xhr.status}`;
}

export function fileManager() {
  return {
    backend: '',
    token: '',
    maxBytes: 0,
    expired: '',
    path: '/',
    items: [],
    selected: [],
    search: '',
    loading: false,
    error: '',
    notice: '',
    uploads: [],
    uploadSeq: 0,
    dialog: { kind: '', title: '', label: '', value: '', action: '', target: null },
    editing: { id: '', name: '', saving: false },
    editor: null,

    init() {
      const d = this.$el.dataset;
      this.backend = d.backend;
      this.token = d.csrf;
      this.maxBytes = Number(d.maxBytes || 0);
      this.expired = d.tExpired;
      this.open('/');
    },

    // --- Affichage -------------------------------------------------------------
    get crumbs() {
      return crumbs(this.path);
    },
    get isRoot() {
      return this.path === '/';
    },
    get hasSelection() {
      return this.selected.length > 0;
    },
    get selectionCount() {
      return this.selected.length;
    },
    get allSelected() {
      return this.items.length > 0 && this.selected.length === this.items.length;
    },
    get isEmpty() {
      return !this.loading && this.items.length === 0;
    },
    get uploading() {
      return this.uploads.length > 0;
    },
    get dialogOpen() {
      return this.dialog.kind !== '';
    },
    get dialogIsPrompt() {
      return this.dialog.kind === 'prompt';
    },
    get dialogIsPermissions() {
      return this.dialog.action === 'permissions';
    },
    get modeSummary() {
      return describeMode(this.dialog.value);
    },
    get modeAlertClass() {
      return modeIsRisky(this.dialog.value) ? 'alert-danger' : 'alert-warning';
    },
    get dialogIsConfirm() {
      return this.dialog.kind === 'confirm';
    },
    get editorOpen() {
      return this.editing.id !== '';
    },

    // Méthodes appelées dans la boucle x-for (élément courant : this.item).
    itemName() {
      return decode(this.item.value);
    },
    itemSize() {
      return this.item.type === 'folder' ? '—' : humanSize(this.item.size);
    },
    itemDate() {
      return this.item.date ? new Date(this.item.date * 1000).toLocaleString() : '';
    },
    itemIsFolder() {
      return this.item.type === 'folder';
    },
    itemIsFile() {
      return this.item.type !== 'folder';
    },
    itemIsArchive() {
      return this.item.type !== 'folder' && ARCHIVES.includes(extOf(decode(this.item.value)));
    },
    itemIsEditable() {
      const e = extOf(decode(this.item.value));
      return this.item.type !== 'folder' && !IMAGE.includes(e) && !ARCHIVES.includes(e) && this.item.size <= EDITABLE_MAX;
    },
    itemIcon() {
      if (this.item.type === 'folder') return 'folder';
      const e = extOf(decode(this.item.value));
      if (IMAGE.includes(e)) return 'image';
      if (ARCHIVES.includes(e)) return 'archive';
      return MODES[e] && MODES[e] !== 'text' ? 'code' : 'file';
    },
    itemIconPath() {
      return ICONS[this.itemIcon()];
    },
    itemIconClass() {
      return { folder: 'text-primary-500', image: 'text-gray-500', archive: 'text-gray-700', code: 'text-gray-600', file: 'text-gray-400' }[this.itemIcon()];
    },
    rowClass() {
      return this.selected.includes(this.item.id) ? 'bg-primary-50/60 dark:bg-primary-500/10' : '';
    },
    itemSelected() {
      return this.selected.includes(this.item.id);
    },
    itemDownload() {
      return `${this.backend}direct?id=${encodeURIComponent(this.item.id)}&download`;
    },
    crumbName() {
      return this.crumb.name;
    },

    // --- Requêtes -------------------------------------------------------------
    async request(method, action, params = {}, body = null) {
      const url = new URL(this.backend + action, window.location.origin);
      if (method === 'GET') for (const [k, v] of Object.entries(params)) url.searchParams.set(k, v);
      const init = { method, credentials: 'same-origin', headers: { Accept: 'application/json' } };
      if (method === 'POST') {
        init.headers['X-CSRF-Token'] = this.token;
        init.body = body ?? new URLSearchParams(params);
      }
      const r = await fetch(url, init);
      if (leftBackend(r.url, this.backend)) throw new Error(this.expired);
      // Toutes les réponses de l'API sont en JSON : autre chose n'est jamais une réussite.
      const ct = r.headers.get('Content-Type') || '';
      const data = ct.includes('application/json') ? await r.json() : undefined;
      if (!r.ok || data === undefined || data?.invalid || data?.error) {
        throw new Error(data?.error || `HTTP ${r.status}`);
      }
      return data;
    },
    async run(fn, notice = '') {
      this.error = '';
      this.notice = '';
      try {
        await fn();
        if (notice) this.notice = notice;
      } catch (e) {
        this.error = e.message;
      }
    },

    // --- Navigation -----------------------------------------------------------
    async open(id) {
      this.loading = true;
      this.selected = [];
      await this.run(async () => {
        const params = { id };
        if (this.search) params.search = this.search;
        this.items = await this.request('GET', 'files', params);
        this.path = id;
      });
      this.loading = false;
    },
    refresh() {
      return this.open(this.path);
    },
    up() {
      return this.open(parentOf(this.path));
    },
    goCrumb() {
      this.search = '';
      return this.open(this.crumb.id);
    },
    doSearch() {
      return this.open(this.path);
    },
    clearSearch() {
      this.search = '';
      return this.open(this.path);
    },
    activate() {
      if (this.item.type === 'folder') {
        this.search = '';
        return this.open(this.item.id);
      }
      if (this.itemIsEditable()) return this.edit();
      window.location.assign(this.itemDownload());
    },

    // --- Sélection ------------------------------------------------------------
    toggleItem() {
      const id = this.item.id;
      this.selected = this.selected.includes(id) ? this.selected.filter((x) => x !== id) : [...this.selected, id];
    },
    toggleAll() {
      this.selected = this.allSelected ? [] : this.items.map((i) => i.id);
    },

    // --- Fenêtre de saisie ----------------------------------------------------
    ask(kind, action, title, label = '', value = '', target = null) {
      this.dialog = { kind, action, title, label, value, target };
      this.$nextTick(() => {
        this.$refs.dialog.showModal();
        this.$refs.dialogInput?.focus();
        this.$refs.dialogInput?.select();
      });
    },
    closeDialog() {
      this.$refs.dialog.close();
      this.dialog = { kind: '', title: '', label: '', value: '', action: '', target: null };
    },
    async submitDialog() {
      const { action, value, target } = this.dialog;
      const v = value.trim();
      this.closeDialog();
      const targets = target ?? this.selected;
      switch (action) {
        case 'makedir':
        case 'makefile':
          return this.run(async () => {
            await this.request('POST', action, { id: this.path, name: v });
            await this.refresh();
          });
        case 'rename':
          return this.run(async () => {
            await this.request('POST', 'rename', { id: targets[0], name: v });
            await this.refresh();
          });
        case 'permissions':
          return this.run(async () => {
            for (const id of targets) await this.request('POST', 'permissions', { id, permissions: v });
            await this.refresh();
          });
        case 'copy':
        case 'move':
          return this.run(async () => {
            for (const id of targets) await this.request('POST', action, { id, to: v.startsWith('/') ? v : `/${v}` });
            await this.refresh();
          });
        case 'compress':
          return this.run(async () => {
            await this.request('POST', 'compress', { files: JSON.stringify(targets), target: v });
            await this.refresh();
          });
        case 'extract':
          return this.run(async () => {
            await this.request('POST', 'extract', { id: targets[0], destinationDirectoryName: v });
            await this.refresh();
          });
        case 'delete':
          return this.run(async () => {
            for (const id of targets) await this.request('POST', 'delete', { id });
            await this.refresh();
          });
      }
    },
    newFolder() {
      this.ask('prompt', 'makedir', this.$el.dataset.tNewFolder, this.$el.dataset.tName);
    },
    newFile() {
      this.ask('prompt', 'makefile', this.$el.dataset.tNewFile, this.$el.dataset.tName);
    },
    renameItem() {
      this.ask('prompt', 'rename', this.$el.dataset.tRename, this.$el.dataset.tName, decode(this.item.value), [this.item.id]);
    },
    chmodItem() {
      this.ask('prompt', 'permissions', this.$el.dataset.tPermissions, this.$el.dataset.tMode, this.item.permissions, [this.item.id]);
    },
    extractItem() {
      const name = decode(this.item.value).replace(/\.(tar\.gz|tar\.bz2|tar\.xz|tgz|zip|tar|gz|bz2|xz|7z|rar)$/i, '');
      this.ask('prompt', 'extract', this.$el.dataset.tExtract, this.$el.dataset.tFolder, name, [this.item.id]);
    },
    deleteItem() {
      this.ask('confirm', 'delete', this.$el.dataset.tDelete, decode(this.item.value), '', [this.item.id]);
    },
    deleteSelected() {
      this.ask('confirm', 'delete', this.$el.dataset.tDelete, `${this.selected.length} ×`);
    },
    copySelected() {
      this.ask('prompt', 'copy', this.$el.dataset.tCopy, this.$el.dataset.tDestination, decode(this.path));
    },
    moveSelected() {
      this.ask('prompt', 'move', this.$el.dataset.tMove, this.$el.dataset.tDestination, decode(this.path));
    },
    compressSelected() {
      this.ask('prompt', 'compress', this.$el.dataset.tCompress, this.$el.dataset.tName, 'archive.zip');
    },

    // --- Envoi de fichiers ----------------------------------------------------
    pickFiles() {
      this.$refs.upload.click();
    },
    uploadPicked() {
      const files = [...this.$refs.upload.files];
      this.$refs.upload.value = '';
      return this.uploadFiles(files);
    },
    dropFiles(ev) {
      return this.uploadFiles([...(ev.dataTransfer?.files || [])]);
    },
    async uploadFiles(files) {
      this.error = '';
      const dir = this.path;
      for (const file of files) {
        if (this.maxBytes && file.size > this.maxBytes) {
          this.error = `${file.name} : ${humanSize(this.maxBytes)} max.`;
          continue;
        }
        const job = { key: ++this.uploadSeq, name: file.name, progress: 0 };
        this.uploads.push(job);
        try {
          await new Promise((resolve, reject) => {
            const xhr = new XMLHttpRequest();
            xhr.open('POST', `${this.backend}upload?id=${encodeURIComponent(dir)}`);
            xhr.setRequestHeader('X-CSRF-Token', this.token);
            xhr.upload.onprogress = (e) => {
              if (e.lengthComputable) job.progress = Math.round((e.loaded / e.total) * 100);
            };
            xhr.onload = () => {
              const message = uploadError(xhr, this.backend, this.expired);
              if (message) reject(new Error(message));
              else resolve();
            };
            xhr.onerror = () => reject(new Error('network'));
            const fd = new FormData();
            fd.append('upload', file, file.name);
            fd.append('upload_fullpath', file.webkitRelativePath || file.name);
            xhr.send(fd);
          });
        } catch (e) {
          this.error = `${file.name} : ${e.message}`;
        } finally {
          this.uploads = this.uploads.filter((j) => j !== job);
        }
      }
      if (dir === this.path) await this.refresh();
    },
    uploadName() {
      return this.job.name;
    },
    uploadProgress() {
      return `${this.job.progress}%`;
    },

    // --- Édition ----------------------------------------------------------------
    async edit() {
      const id = this.item.id;
      const name = decode(this.item.value);
      await this.run(async () => {
        const url = new URL(`${this.backend}text`, window.location.origin);
        url.searchParams.set('id', id);
        const r = await fetch(url, { credentials: 'same-origin' });
        if (leftBackend(r.url, this.backend)) throw new Error(this.expired);
        // Refus du serveur (fichier trop grand pour l'éditeur, G-369) : son message, pas le code.
        if (!r.ok) throw new Error(await errorText(r));
        const content = await r.text();
        this.editing = { id, name, saving: false };
        this.$nextTick(async () => {
          this.$refs.editorDialog.showModal();
          const { createEditor } = await import('./editor.js');
          this.editor = createEditor(this.$refs.editorHost, content, MODES[extOf(name)] || 'text');
        });
      });
    },
    async saveEdit() {
      if (!this.editor) return;
      this.editing.saving = true;
      await this.run(async () => {
        await this.request('POST', 'text', { id: this.editing.id, content: this.editor.getValue() });
        this.closeEditor();
        await this.refresh();
      }, this.$el.dataset.tSaved);
      this.editing.saving = false;
    },
    closeEditor() {
      this.editor?.destroy();
      this.editor = null;
      this.$refs.editorHost.replaceChildren();
      this.$refs.editorDialog.close();
      this.editing = { id: '', name: '', saving: false };
    },
  };
}
