// Tests des comportements transverses (npm test).
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { appendToList, autoSubmits, fetchHtmlInto, generatePassword, hashValue, passwordLength, progressLabel, siteNavCookie, siteNavFit, siteNavShown, themeCookie, applyDisableUnless, showWhenVisible, needsPassphrase, filterRows, checkColumn, busyButton, markBusy, clearBusy, fileTooLarge, loadDialog } from './behaviors.js';

test('mot de passe : longueur, alphabet sans caractères ambigus', () => {
  for (const n of [1, 20, 64]) {
    const p = generatePassword(n);
    assert.equal(p.length, n);
    assert.match(p, /^[A-HJ-NP-Za-km-z2-9]+$/);
  }
  assert.notEqual(generatePassword(20), generatePassword(20));
});

test('fichier trop grand refusé avant l\'envoi (data-max-bytes)', () => {
  assert.equal(fileTooLarge([{ size: 11 }], '10'), true);
  assert.equal(fileTooLarge([{ size: 10 }], '10'), false);
  assert.equal(fileTooLarge([], '10'), false);
  assert.equal(fileTooLarge([{ size: 11 }], undefined), false);
});

test('mot de passe : longueur lue sur data-password-length (G-130), bornée à 20..128', () => {
  const el = (v) => ({ dataset: v === undefined ? {} : { passwordLength: v } });
  assert.equal(passwordLength(el(undefined)), 20);
  assert.equal(passwordLength(el('32')), 32);
  assert.equal(passwordLength(el('12')), 20);
  assert.equal(passwordLength(el('500')), 128);
  assert.equal(passwordLength(el('x')), 20);
  assert.equal(passwordLength(null), 20);
});

test('envoi long : libellé du bouton avec le temps écoulé (G-131)', () => {
  assert.equal(progressLabel('Création', 0), 'Création…');
  assert.equal(progressLabel('Création', 12), 'Création… 12 s');
});

test('mot de passe : octets biaisés rejetés (tirage uniforme)', () => {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
  const max = 256 - (256 % alphabet.length); // 57 signes : octets ≥ 228 rejetés
  const seq = [255, max, max - 1, 0, 1];
  let i = 0;
  const random = (n) => Uint8Array.from({ length: n }, () => seq[i++ % seq.length]);
  assert.equal(generatePassword(3, random), alphabet[(max - 1) % alphabet.length] + 'AB');
});

test('cookie de thème : sombre 180 jours, clair effacé, Secure en HTTPS', () => {
  assert.equal(themeCookie(true, true), 'theme=dark; max-age=15552000; path=/; SameSite=Lax; Secure');
  assert.equal(themeCookie(false, false), 'theme=; max-age=0; path=/; SameSite=Lax');
});

test('navigation d\'un site : cookie site_nav (list, cards, sinon effacé), Secure en HTTPS', () => {
  assert.equal(siteNavCookie('cards', true), 'site_nav=cards; max-age=15552000; path=/; SameSite=Lax; Secure');
  assert.equal(siteNavCookie('list', false), 'site_nav=list; max-age=15552000; path=/; SameSite=Lax');
  assert.equal(siteNavCookie('auto', false), 'site_nav=; max-age=0; path=/; SameSite=Lax');
  assert.equal(siteNavCookie('x;path=/admin', false), 'site_nav=; max-age=0; path=/; SameSite=Lax');
});

test('navigation d\'un site : auto = onglets en grand écran, cartes en dessous ; choix gardé partout', () => {
  assert.equal(siteNavShown('auto', true), 'list');
  assert.equal(siteNavShown('auto', false), 'cards');
  assert.equal(siteNavShown('', false), 'cards');
  assert.equal(siteNavShown('list', false), 'list');
  assert.equal(siteNavShown('cards', true), 'cards');
});

test('jeton d\'installation lu après « # » (G-048)', () => {
  const token = '0123456789abcdef0123456789abcdef0123456789abcdef';
  assert.equal(hashValue(`#setup=${token}`, 'setup'), token);
  assert.equal(hashValue('#setup=', 'setup'), null);
  assert.equal(hashValue(`#other=${token}`, 'setup'), null);
  assert.equal(hashValue(`setup=${token}`, 'setup'), null);
  assert.equal(hashValue('#setup=a b', 'setup'), null);
  assert.equal(hashValue('#setup=<script>', 'setup'), null);
  assert.equal(hashValue(`#setup=${token}&x=1`, 'setup'), null);
  assert.equal(hashValue(`#setup=${'a'.repeat(257)}`, 'setup'), null);
  assert.equal(hashValue(undefined, 'setup'), null);
});

test('appendToList : ajout sans doublon, espaces et vides retirés', () => {
  assert.equal(appendToList('', '203.0.113.5'), '203.0.113.5');
  assert.equal(appendToList('1.1.1.1, 2.2.2.2', '203.0.113.5'), '1.1.1.1,2.2.2.2,203.0.113.5');
  assert.equal(appendToList('1.1.1.1,203.0.113.5', '203.0.113.5'), '1.1.1.1,203.0.113.5');
  assert.equal(appendToList(' ,1.1.1.1,, ', ' 203.0.113.5 '), '1.1.1.1,203.0.113.5');
  assert.equal(appendToList('1.1.1.1', '  '), '1.1.1.1');
});

test("onglets d'un site : ceux qui ne tiennent pas passent dans le menu burger (G-098)", () => {
  const widths = [80, 50, 100, 90];
  // Tous tiennent (80+50+100+90 + 3 écarts de 24 = 392) : pas de menu.
  assert.equal(siteNavFit(392, widths, 24, 40), 4);
  assert.equal(siteNavFit(1000, widths, 24, 40), 4);
  // Un pixel de moins : menu ; il faut la place de l'écart et du bouton après le dernier onglet.
  assert.equal(siteNavFit(391, widths, 24, 40), 3); // 278 + 24 + 40 = 342
  assert.equal(siteNavFit(341, widths, 24, 40), 2); // 154 + 24 + 40 = 218
  assert.equal(siteNavFit(217, widths, 24, 40), 1);
  assert.equal(siteNavFit(100, widths, 24, 40), 0);
  // Largeurs fractionnaires : demi-pixel de tolérance.
  assert.equal(siteNavFit(392.8, [80.3, 50.3, 100.3, 90.3], 24, 40), 4); // 393,2
  assert.equal(siteNavFit(392.6, [80.3, 50.3, 100.3, 90.3], 24, 40), 3);
  assert.equal(siteNavFit(0, [], 24, 40), 0);
});

// data-fetch-html (24 nov. 2026) : X-Requested-With envoyé (exigé par le serveur), fragment
// inséré ; réponse sans fragment ([] d'une requête refusée) ou en échec : chargement arrêté et
// message, au lieu d'un indicateur sans fin.
test('data-fetch-html : en-tête, fragment, réponse vide ou en échec', async () => {
  const box = (key) => {
    const attrs = { 'aria-busy': 'true' };
    return { dataset: { fetchHtml: '/admin/remote-backup/backups/load', fetchKey: key, fetchError: 'Échec' }, innerHTML: '', textContent: '',
      removeAttribute: (n) => { delete attrs[n]; }, busy: () => 'aria-busy' in attrs };
  };
  let headers;
  const win = (body, ok = true) => ({ fetch: async (url, opts) => { headers = opts.headers; if (!ok) throw new Error('réseau'); return { json: async () => body }; } });
  const b1 = box('backupsHtml');
  await fetchHtmlInto(b1, win({ backupsHtml: '<table></table>' }));
  assert.equal(headers['X-Requested-With'], 'XMLHttpRequest');
  assert.equal(b1.innerHTML, '<table></table>');
  assert.equal(b1.busy(), false);
  const b2 = box('backupsHtml');
  await fetchHtmlInto(b2, win({ errorMessage: '<div>erreur</div>' }));
  assert.equal(b2.innerHTML, '<div>erreur</div>');
  for (const [body, ok] of [[[], true], [{}, true], [null, true], [{}, false]]) {
    const b = box('backupsHtml');
    await fetchHtmlInto(b, win(body, ok));
    assert.equal(b.busy(), false);
    assert.equal(b.textContent, 'Échec');
  }
});


test("data-disable-unless : case mot de passe grisée et décochée sans SSH/SFTP, réactivée sans se recocher", () => {
  const src = { checked: false };
  const pw = { dataset: { disableUnless: 'sshsftp_1' }, disabled: false, checked: true };
  const doc = { getElementById: (id) => (id === 'sshsftp_1' ? src : null) };
  applyDisableUnless(pw, doc);
  assert.equal(pw.disabled, true);
  assert.equal(pw.checked, false);
  src.checked = true;
  applyDisableUnless(pw, doc);
  assert.equal(pw.disabled, false);
  assert.equal(pw.checked, false);
  const other = { dataset: { disableUnless: 'absent' }, disabled: false, checked: true };
  applyDisableUnless(other, doc);
  assert.equal(other.disabled, false);
});


test('data-show-when : select, case à cocher, ou groupe de boutons radio (G-339)', () => {
  const box = (key, values) => ({ dataset: { showWhen: key, showValues: values } });
  const radios = [{ type: 'radio', name: 'choice', value: 'github-public', checked: true }, { type: 'radio', name: 'choice', value: 'github-private', checked: false }];
  const doc = {
    getElementById: (id) => ({ sel: { type: 'select-one', value: 'b' }, cb: { type: 'checkbox', checked: true } })[id] || null,
    querySelectorAll: (q) => radios.filter((r) => q.includes(`name="${r.name}"`)),
  };
  assert.equal(showWhenVisible(box('sel', 'a,b'), doc), true);
  assert.equal(showWhenVisible(box('sel', 'a'), doc), false);
  assert.equal(showWhenVisible(box('cb', ''), doc), true);
  assert.equal(showWhenVisible(box('choice', 'github-private,custom'), doc), false);
  radios[0].checked = false;
  radios[1].checked = true;
  assert.equal(showWhenVisible(box('choice', 'github-private,custom'), doc), true);
  radios[1].checked = false;
  assert.equal(showWhenVisible(box('choice', 'github-private,custom'), doc), false);
  assert.equal(showWhenVisible(box('absent', 'x'), doc), null);
});

test('passphrase de la clé SSH demandée à l\'envoi selon la clé et le choix (G-339)', () => {
  const form = (pass, extra = {}) => {
    const input = { value: pass.value ?? '', dataset: pass.dataset };
    return {
      querySelector: (q) => {
        if (q.startsWith('input[name="passphrase"]')) return input;
        if (q === '[name="keyId"]') return extra.key || null;
        if (q.includes('[type="radio"]')) return extra.checked || null;
        return null;
      },
    };
  };
  assert.equal(needsPassphrase(form({ dataset: { passphrase: '1' } })), true);
  assert.equal(needsPassphrase(form({ dataset: { passphrase: '0' } })), false);
  assert.equal(needsPassphrase(form({ value: 'déjà', dataset: { passphrase: '1' } })), false);
  const select = (p) => ({ tagName: 'SELECT', selectedOptions: [{ dataset: { passphrase: p } }] });
  assert.equal(needsPassphrase(form({ dataset: { passphrase: 'key' } }, { key: select('1') })), true);
  assert.equal(needsPassphrase(form({ dataset: { passphrase: 'key' } }, { key: select('0') })), false);
  const hidden = { tagName: 'INPUT', dataset: { passphrase: '1' } };
  const ifPrivate = { passphrase: 'key', passphraseIfField: 'choice', passphraseIfValues: 'github-private,custom' };
  assert.equal(needsPassphrase(form({ dataset: ifPrivate }, { key: hidden, checked: { value: 'github-private' } })), true);
  assert.equal(needsPassphrase(form({ dataset: ifPrivate }, { key: hidden, checked: { value: 'github-public' } })), false);
  assert.equal(needsPassphrase({ querySelector: () => null }), false);
});

test('accès par site (G-350) : filtre des lignes et cases d\'une colonne', () => {
  const row = (text) => ({ hidden: false, dataset: { filterText: text } });
  const rows = [row('shop.example.com shop php'), row('blog.example.org blog static'), row('api.test api nodejs')];
  assert.equal(filterRows(rows, ' EXAMPLE '), 2);
  assert.deepEqual(rows.map((r) => r.hidden), [false, false, true]);
  assert.equal(filterRows(rows, ''), 3);
  filterRows(rows, 'blog');
  const box = (r, disabled = false, checked = false) => ({ disabled, checked, closest: () => r });
  const boxes = [box(rows[0]), box(rows[1]), box(rows[2], true), box(rows[1], false, true)];
  assert.equal(checkColumn(boxes, true), 1); // ligne masquée et case grisée ignorées
  assert.deepEqual(boxes.map((b) => b.checked), [false, true, false, true]);
  assert.equal(checkColumn(boxes, false), 2);
});

// Élément factice : attributs, dataset, classes, enfants (G-393).
const fakeEl = (tagName, attrs = {}, children = []) => {
  const el = {
    tagName, attrs: { ...attrs }, dataset: {}, children,
    classes: new Set(),
    getAttribute: (n) => (n in el.attrs ? el.attrs[n] : null),
    hasAttribute: (n) => n in el.attrs,
    setAttribute: (n, v) => { el.attrs[n] = v; },
    removeAttribute: (n) => { delete el.attrs[n]; },
    prepend: (c) => { el.children.unshift(c); c.parent = el; },
    remove: () => { el.parent.children.splice(el.parent.children.indexOf(el), 1); },
    closest: () => null,
    querySelectorAll: (sel) => el.children.filter((c) => (sel === 'svg' ? c.tagName === 'svg'
      : sel === '[data-busy-spinner]' ? 'busySpinner' in c.dataset : 'busyHidden' in c.dataset)),
  };
  el.classList = { add: (...c) => c.forEach((x) => el.classes.add(x)), remove: (...c) => c.forEach((x) => el.classes.delete(x)) };
  for (const c of children) c.parent = el;
  return el;
};

test('envoi au changement (G-477) : liste et case à cocher marquées, dans un formulaire', () => {
  const el = (tagName, type, attrs, form = {}) => ({ tagName, type, form, hasAttribute: (n) => attrs.includes(n) });
  assert.equal(autoSubmits(el('SELECT', 'select-one', ['data-auto-submit'])), true);
  assert.equal(autoSubmits(el('INPUT', 'checkbox', ['data-auto-submit'])), true);
  assert.equal(autoSubmits(el('INPUT', 'checkbox', [])), false);
  assert.equal(autoSubmits(el('INPUT', 'text', ['data-auto-submit'])), false);
  assert.equal(autoSubmits(el('SELECT', 'select-one', ['data-auto-submit'], null)), false);
  assert.equal(autoSubmits(null), false);
});

test('envoi (G-393) : bouton marqué seulement pour un vrai envoi de page', () => {
  const ev = (form, submitter, defaultPrevented = false) => ({ target: form, submitter, defaultPrevented });
  const button = fakeEl('BUTTON', { type: 'submit' });
  const post = fakeEl('FORM', { method: 'post' });
  assert.equal(busyButton(ev(post, button)), button);
  assert.equal(busyButton(ev(fakeEl('FORM', {}), button)), button); // GET sans méthode écrite
  assert.equal(busyButton(ev(post, button, true)), null); // confirmation, passphrase, envoi en JS
  assert.equal(busyButton(ev(post, null)), null); // requestSubmit() sans bouton (data-auto-submit)
  assert.equal(busyButton(ev(post, fakeEl('INPUT', { type: 'submit' }))), null);
  assert.equal(busyButton(ev(fakeEl('FORM', { method: 'DIALOG' }), button)), null);
  assert.equal(busyButton(ev(post, fakeEl('BUTTON', { formmethod: 'dialog' }))), null);
  assert.equal(busyButton(ev(fakeEl('FORM', { method: 'post', target: '_blank' }), button)), null);
  assert.equal(busyButton(ev(fakeEl('FORM', { method: 'post', target: '_self' }), button)), button);
  assert.equal(busyButton(ev(post, fakeEl('BUTTON', { formtarget: '_blank' }))), null);
  assert.equal(busyButton(ev(fakeEl('FORM', { 'data-no-busy': '' }), button)), null);
  assert.equal(busyButton(ev(post, fakeEl('BUTTON', { 'data-no-busy': '' }))), null);
  const progress = fakeEl('FORM', { method: 'post' });
  progress.closest = (sel) => (sel === '[data-submit-progress]' ? {} : null);
  assert.equal(busyButton(ev(progress, button)), null); // indicateur propre (G-131)
});

test('envoi (G-393) : indicateur à la place de l\'icône, retiré au retour arrière', () => {
  const icon = fakeEl('svg', { class: 'size-4' });
  const button = fakeEl('BUTTON', { type: 'submit' }, [icon, { tagName: '#text', dataset: {} }]);
  const doc = { createElement: (t) => fakeEl(t) };
  markBusy(button, doc);
  assert.equal(button.dataset.busy, '1');
  assert.equal(button.attrs['aria-busy'], 'true');
  assert.equal(button.attrs['aria-disabled'], 'true');
  assert.equal(button.attrs.disabled, undefined); // le bouton part avec le formulaire
  assert.ok(button.classes.has('pointer-events-none'));
  assert.ok(icon.classes.has('hidden'));
  const spinner = button.children[0];
  assert.ok('busySpinner' in spinner.dataset);
  assert.match(spinner.className, /animate-spin/);
  assert.match(spinner.className, /border-current/); // couleur du texte du bouton, quel que soit le thème
  markBusy(button, doc); // un seul indicateur
  assert.equal(button.children.filter((c) => 'busySpinner' in c.dataset).length, 1);
  clearBusy(button);
  assert.equal(button.dataset.busy, undefined);
  assert.equal(button.attrs['aria-busy'], undefined);
  assert.ok(!button.classes.has('pointer-events-none'));
  assert.ok(!icon.classes.has('hidden'));
  assert.equal(button.children.length, 2);
});

// G-498 : fenêtre prise dans la page du lien. Le DOM est factice : la page lue est l'objet rendu par
// DOMParser.
function dialogBench({ status = 200, found = true, network = true } = {}) {
  const log = [];
  const link = fakeEl('A', { href: '/p?add=rule' }, [fakeEl('svg')]);
  link.href = '/p?add=rule';
  link.dataset.dialogLoad = 'rule-form';
  const old = { remove: () => log.push('ancienne retirée') };
  const fresh = { id: 'rule-form', showModal: () => log.push('ouverte') };
  const win = {
    fetch: async (url, opts) => {
      log.push(`lu ${url} ${opts.credentials}`);
      if (!network) throw new Error('réseau');
      return { ok: status === 200, text: async () => '<html>' };
    },
    DOMParser: class { parseFromString() { return { getElementById: (id) => (found && id === 'rule-form' ? fresh : null) }; } },
    location: { assign: (url) => log.push(`suivi ${url}`) },
  };
  const doc = {
    defaultView: win, createElement: (t) => fakeEl(t), importNode: (n) => n,
    getElementById: (id) => (id === 'rule-form' ? old : null),
    body: { append: (d) => log.push(`ajoutée ${d.id}`) },
  };
  return { link, doc, log };
}

test('fenêtre chargée (G-498) : prise dans la page du lien, remplace l\'ancienne, ouverte', async () => {
  const { link, doc, log } = dialogBench();
  const wait = loadDialog(link, doc);
  assert.equal(link.attrs['aria-busy'], 'true');
  await loadDialog(link, doc); // second clic pendant la lecture : ignoré
  await wait;
  assert.deepEqual(log, ['lu /p?add=rule same-origin', 'ancienne retirée', 'ajoutée rule-form', 'ouverte']);
  assert.equal(link.attrs['aria-busy'], undefined);
});

test('fenêtre chargée (G-498) : page sans la fenêtre, en erreur ou illisible, le lien est suivi', async () => {
  for (const bench of [dialogBench({ found: false }), dialogBench({ status: 500 }), dialogBench({ network: false })]) {
    await loadDialog(bench.link, bench.doc);
    assert.deepEqual(bench.log, ['lu /p?add=rule same-origin', 'suivi /p?add=rule']);
    assert.equal(bench.link.attrs['aria-busy'], undefined);
  }
});
