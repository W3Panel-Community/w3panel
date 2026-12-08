// Console d'un site (module Console, docs/todo_console.md, lot C3, G-353) : terminal xterm.js
// relié au WebSocket de la page (protocole : §5 du plan). Chargé par main.js seulement si la
// page a un [data-console] ; xterm.js est chargé à l'ouverture de la console.
//
// CSP : xterm.js insère des éléments <style> ; la page Console permet un nonce de style propre à
// la réponse (<meta property="csp-nonce">), que la cale pose sur chaque <style> créé. Les
// couleurs 24 bits passent par setAttribute('style'), qu'aucun nonce ne couvre : la cale les
// pose par le CSSOM (style.cssText), que le CSP ne bloque pas. Rien d'autre n'est assoupli.

// styleNonce : nonce de la réponse (propriété nonce : l'attribut est masqué par le navigateur).
export function styleNonce(doc) {
  const meta = doc.querySelector('meta[property="csp-nonce"]');
  return meta ? meta.nonce || meta.getAttribute('nonce') || '' : '';
}

// installStyleShim : nonce sur les <style> créés, attribut style posé par le CSSOM.
export function installStyleShim(doc, nonce) {
  if (doc.w3panelStyleShim) return;
  doc.w3panelStyleShim = true;
  const create = doc.createElement.bind(doc);
  doc.createElement = (tag, options) => {
    const el = create(tag, options);
    if (nonce && String(tag).toLowerCase() === 'style') el.nonce = nonce;
    return el;
  };
  const proto = doc.defaultView.Element.prototype;
  const setAttribute = proto.setAttribute;
  proto.setAttribute = function (name, value) {
    if (String(name).toLowerCase() === 'style' && this.style) {
      this.style.cssText = String(value);
      return;
    }
    setAttribute.call(this, name, value);
  };
}

// socketURL : adresse du WebSocket (même hôte, ws ou wss selon la page).
export function socketURL(loc, path, token, cols, rows) {
  const scheme = loc.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${scheme}//${loc.host}${path}?token=${encodeURIComponent(token)}&cols=${cols}&rows=${rows}`;
}

// parseOSC7 : chemin d'une séquence OSC 7 (« file://hôte/chemin », encodé) ; null sinon.
export function parseOSC7(data) {
  const m = /^file:\/\/[^/]*(\/.*)$/.exec(data);
  if (!m) return null;
  try {
    return decodeURIComponent(m[1]);
  } catch {
    return null;
  }
}

// ctrlChar : caractère de contrôle de Ctrl+<touche> (touche Ctrl de la rangée mobile) ; null
// pour une touche sans équivalent.
export function ctrlChar(data) {
  if (data.length !== 1) return null;
  const c = data.toUpperCase().charCodeAt(0);
  return c >= 0x40 && c <= 0x5f ? String.fromCharCode(c & 0x1f) : null;
}

// INPUT_CHUNK : taille des trames de saisie.
export const INPUT_CHUNK = 16 * 1024;

// chunks : morceaux de bytes d'au plus size octets.
export function chunks(bytes, size) {
  const out = [];
  for (let i = 0; i < bytes.length; i += size) out.push(bytes.subarray(i, i + size));
  return out;
}

// Touches de la rangée mobile.
export const keySequences = { esc: '\x1b', tab: '\t', up: '\x1b[A', down: '\x1b[B', right: '\x1b[C', left: '\x1b[D' };

// endMessage : texte affiché à la fin ou au refus d'une session.
export function endMessage(labels, msg) {
  if (msg.type === 'refused') {
    if (msg.reason === 'site') {
      const who = (msg.sessions || []).map((s) => `${s.user} (${new Date(s.since).toLocaleString()})`).join(', ');
      return (labels.refusedSite || '').replace('%count%', msg.perSite ?? '').replace('%sessions%', who);
    }
    return labels[`refused_${msg.reason}`] || labels.refused_error || '';
  }
  return labels[`ended_${msg.reason}`] || labels.ended_error || '';
}

// terminalTheme : couleurs du terminal prises dans le thème actif (G-297), par le style
// calculé du conteneur (.console-terminal dans app.css).
function terminalTheme(win, box) {
  const css = win.getComputedStyle(box);
  const root = win.getComputedStyle(box.ownerDocument.documentElement);
  const accent = root.getPropertyValue('--color-primary-500').trim() || css.color;
  return { background: css.backgroundColor, foreground: css.color, cursor: accent, cursorAccent: css.backgroundColor, selectionBackground: 'rgba(127, 127, 127, 0.4)' };
}

// bufferText : tout le tampon du terminal.
function bufferText(term) {
  const buf = term.buffer.active;
  const lines = [];
  for (let i = 0; i < buf.length; i++) lines.push(buf.getLine(i)?.translateToString(true) ?? '');
  while (lines.length && lines[lines.length - 1] === '') lines.pop();
  return lines.join('\n');
}

export async function installConsole(doc) {
  const win = doc.defaultView;
  const root = doc.querySelector('[data-console]');
  if (!root) return;
  const q = (sel) => root.querySelector(sel);
  const box = q('[data-console-terminal]');
  const status = q('[data-console-status]');
  const location = q('[data-console-location]');
  const errorBox = q('[data-console-error]');
  const keys = q('[data-console-keys]');
  const openBtn = q('[data-console-open]');
  const tools = ['[data-console-ctrlc]', '[data-console-clear]', '[data-console-copy]', '[data-console-fullscreen]'].map(q);
  let labels = {};
  try {
    labels = JSON.parse(root.dataset.consoleLabels || '{}');
  } catch {
    labels = {};
  }
  installStyleShim(doc, styleNonce(doc));

  let term = null;
  let fit = null;
  let ws = null;
  let ctrl = false;
  let ping = null;
  let ending = null;
  const encoder = new win.TextEncoder();

  const setStatus = (state) => {
    status.dataset.consoleStatus = state;
    status.textContent = labels[`status_${state}`] || state;
    status.classList.toggle('badge-green', state === 'connected');
    status.classList.toggle('badge-gray', state !== 'connected');
    const on = state === 'connected';
    for (const b of tools) if (b) b.disabled = !on;
    keys?.classList.toggle('hidden', !on);
    keys?.classList.toggle('flex', on);
    openBtn.disabled = state === 'connecting' || on;
    if (!on && state !== 'connecting' && labels.reconnect && term) openBtn.lastChild.textContent = labels.reconnect;
  };
  const showError = (text) => {
    errorBox.textContent = text;
    errorBox.classList.toggle('hidden', !text);
  };
  const send = (data) => {
    if (ws && ws.readyState === win.WebSocket.OPEN) ws.send(data);
  };
  const control = (msg) => send(JSON.stringify(msg));
  // Saisie découpée en trames de 16 Kio : un gros collage ne dépasse pas la taille de trame
  // permise par le panneau (64 Kio, au-delà la session est fermée).
  const sendInput = (text) => {
    for (const chunk of chunks(encoder.encode(text), INPUT_CHUNK)) send(chunk);
  };

  // Tableau des sessions ouvertes relu (page rendue par le serveur, sans effet de bord) : à
  // l'ouverture et à la fin d'une session, il compte celle de cet onglet (G-354).
  const refreshSessions = async () => {
    const card = doc.querySelector('[data-console-sessions]');
    if (!card) return;
    try {
      const r = await win.fetch(win.location.href, { credentials: 'same-origin', headers: { Accept: 'text/html' } });
      if (!r.ok) return;
      const fresh = new win.DOMParser().parseFromString(await r.text(), 'text/html').querySelector('[data-console-sessions]');
      if (fresh) card.replaceWith(doc.importNode(fresh, true));
    } catch {
      // Tableau laissé tel quel.
    }
  };

  const ensureTerminal = async () => {
    if (term) return;
    const { Terminal, FitAddon } = await import('./xterm.js');
    const fontFamily = win.getComputedStyle(doc.documentElement).getPropertyValue('--font-mono').trim() || 'monospace';
    term = new Terminal({ cursorBlink: true, fontFamily, fontSize: 14, scrollback: 5000, theme: terminalTheme(win, box), allowProposedApi: false });
    fit = new FitAddon();
    term.loadAddon(fit);
    term.open(box);
    fit.fit();
    // Répertoire courant envoyé par le fichier de démarrage de bash (OSC 7).
    term.parser.registerOscHandler(7, (data) => {
      const path = parseOSC7(data);
      if (path) location.textContent = path;
      return true;
    });
    term.onData((data) => {
      if (ctrl) {
        ctrl = false;
        keys?.querySelector('[data-console-key="ctrl"]')?.classList.remove('btn-primary');
        const c = ctrlChar(data);
        if (c) data = c;
      }
      sendInput(data);
    });
    term.onBinary((data) => send(Uint8Array.from(data, (ch) => ch.charCodeAt(0))));
    term.onResize(({ cols, rows }) => control({ type: 'resize', cols, rows }));
    new win.ResizeObserver(() => fit.fit()).observe(box);
    // Changement de thème (clair, sombre, habillage) : couleurs relues.
    new win.MutationObserver(() => (term.options.theme = terminalTheme(win, box))).observe(doc.documentElement, { attributes: true, attributeFilter: ['class', 'data-skin'] });
  };

  const open = async () => {
    showError('');
    setStatus('connecting');
    await ensureTerminal();
    term.reset();
    ending = null;
    location.textContent = root.dataset.consoleCwd;
    ws = new win.WebSocket(socketURL(win.location, root.dataset.consoleSocket, root.dataset.consoleToken, term.cols, term.rows));
    ws.binaryType = 'arraybuffer';
    ws.onmessage = (ev) => {
      if (typeof ev.data !== 'string') {
        term.write(new Uint8Array(ev.data));
        return;
      }
      let msg;
      try {
        msg = JSON.parse(ev.data);
      } catch {
        return;
      }
      if (msg.type === 'ready') {
        setStatus('connected');
        if (msg.cwd) location.textContent = msg.cwd;
        term.focus();
        ping = win.setInterval(() => control({ type: 'ping' }), 30000);
        refreshSessions();
      } else if (msg.type === 'refused' || msg.type === 'closed') {
        ending = msg;
      }
    };
    ws.onclose = () => {
      win.clearInterval(ping);
      ws = null;
      setStatus('closed');
      showError(ending ? endMessage(labels, ending) : labels.ended_closed || '');
      // Le panneau retire la session après l'arrêt de l'unité (quelques secondes au plus).
      win.setTimeout(refreshSessions, 2000);
    };
  };

  openBtn.addEventListener('click', open);
  q('[data-console-ctrlc]')?.addEventListener('click', () => {
    control({ type: 'signal', name: 'INT' });
    term?.focus();
  });
  q('[data-console-clear]')?.addEventListener('click', () => {
    term?.clear();
    term?.focus();
  });
  const copyBtn = q('[data-console-copy]');
  copyBtn?.addEventListener('click', async () => {
    if (!term) return;
    const text = term.hasSelection() ? term.getSelection() : bufferText(term);
    try {
      await win.navigator.clipboard.writeText(text);
      copyBtn.dataset.copied = '';
      win.setTimeout(() => delete copyBtn.dataset.copied, 1500);
    } catch {
      showError(labels.copyFailed || '');
    }
    term.focus();
  });
  q('[data-console-fullscreen]')?.addEventListener('click', () => {
    if (doc.fullscreenElement) doc.exitFullscreen();
    else root.requestFullscreen?.();
  });
  doc.addEventListener('fullscreenchange', () => {
    root.classList.toggle('console-fullscreen', doc.fullscreenElement === root);
    fit?.fit();
    term?.focus();
  });
  for (const k of keys?.querySelectorAll('[data-console-key]') ?? []) {
    k.addEventListener('click', () => {
      const name = k.dataset.consoleKey;
      if (name === 'ctrl') {
        ctrl = !ctrl;
        k.classList.toggle('btn-primary', ctrl);
      } else if (keySequences[name]) {
        sendInput(keySequences[name]);
      }
      term?.focus();
    });
  }
  setStatus('idle');
}
