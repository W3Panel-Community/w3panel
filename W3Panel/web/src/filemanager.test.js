import assert from 'node:assert/strict';
import { test } from 'node:test';
import { describeMode, errorText, extOf, fileManager, humanSize, leftBackend, modeIsRisky, parentOf, uploadError } from './filemanager.js';

test('taille lisible', () => {
  assert.equal(humanSize(0), '0 B');
  assert.equal(humanSize(1536), '1.5 KB');
  assert.equal(humanSize(5 * 1024 * 1024), '5.0 MB');
});

test('extension et dossier parent', () => {
  assert.equal(extOf('index.PHP'), 'php');
  assert.equal(extOf('.htaccess'), 'htaccess');
  assert.equal(extOf('archive.tar.gz'), 'gz');
  assert.equal(extOf('Makefile'), '');
  assert.equal(parentOf('/htdocs/a/b.txt'), '/htdocs/a');
  assert.equal(parentOf('/htdocs'), '/');
  assert.equal(parentOf('/'), '/');
});

test('describeMode : mode octal en clair, bits spéciaux, saisie invalide', () => {
  assert.equal(describeMode('755'), 'owner rwx · group r-x · others r-x');
  assert.equal(describeMode(' 0640 '), 'owner rw- · group r-- · others ---');
  assert.equal(describeMode('4755'), 'owner rwx · group r-x · others r-x · setuid');
  assert.equal(describeMode('3770'), 'owner rwx · group rwx · others --- · setgid · sticky');
  for (const bad of ['', '75', '75a', '0x755', '88888', '12345']) assert.equal(describeMode(bad), '');
});

test('modeIsRisky : écriture pour tous ou bit spécial', () => {
  for (const m of ['777', '666', '0002', '4755', '2775', '1777']) assert.equal(modeIsRisky(m), true, m);
  for (const m of ['644', '755', '0750', '770', '600', 'abc']) assert.equal(modeIsRisky(m), false, m);
});

// G-369 : l'ouverture refusée par le serveur (fichier trop grand pour l'éditeur) montre son
// message, pas seulement le code HTTP.
test('errorText', async () => {
  const res = (status, body) => new Response(body, { status, headers: { 'Content-Type': 'application/json' } });
  assert.equal(await errorText(res(413, '{"error":"This file is too large for the text editor: download it instead."}')), 'This file is too large for the text editor: download it instead.');
  assert.equal(await errorText(res(500, 'panne')), 'HTTP 500');
  assert.equal(await errorText(res(404, '{"error":""}')), 'HTTP 404');
});

// ARC2-068 : session expirée, la page de connexion (200) n'est jamais prise pour une réussite.
const BACKEND = '/site/www.example.test/file-manager/backend/';
const LOGIN = 'https://panel.test:8443/login';
const reply = (body, { status = 200, type = 'application/json', url = `https://panel.test:8443${BACKEND}text` } = {}) => {
  const r = new Response(body, { status, headers: { 'Content-Type': type } });
  Object.defineProperty(r, 'url', { value: url });
  return r;
};

// manager : composant hors navigateur ; fetch répond next().
function manager(next) {
  globalThis.window = { location: { origin: 'https://panel.test:8443' } };
  globalThis.fetch = async () => next();
  const m = fileManager();
  Object.assign(m, { backend: BACKEND, token: 'x', expired: 'EXPIRED', $el: { dataset: { tSaved: 'Saved' } } });
  return m;
}

test('leftBackend', () => {
  assert.equal(leftBackend(`https://panel.test:8443${BACKEND}text?id=/a`, BACKEND), false);
  assert.equal(leftBackend(LOGIN, BACKEND), true);
  assert.equal(leftBackend('', BACKEND), false);
});

test('request : page de connexion, réponse non JSON, refus et réussite', async () => {
  await assert.rejects(manager(() => reply('<html>', { type: 'text/html', url: LOGIN })).request('POST', 'text'), /^Error: EXPIRED$/);
  await assert.rejects(manager(() => reply('<html>', { type: 'text/html' })).request('POST', 'text'), /HTTP 200/);
  await assert.rejects(manager(() => reply('{"invalid":true,"error":"refus"}')).request('POST', 'text'), /refus/);
  await assert.rejects(manager(() => reply('{"error":"trop grand"}', { status: 413 })).request('POST', 'text'), /trop grand/);
  assert.deepEqual(await manager(() => reply('[]')).request('GET', 'files'), []);
  assert.deepEqual(await manager(() => reply('{}')).request('POST', 'text'), {});
  assert.equal(await manager(() => reply('null')).request('GET', 'files'), null);
});

test('saveEdit : session expirée, éditeur gardé ouvert, erreur affichée, pas de « Saved »', async () => {
  const m = manager(() => reply('<html>', { type: 'text/html', url: LOGIN }));
  let closed = 0;
  Object.assign(m, { editing: { id: '/a.php', name: 'a.php', saving: false }, editor: { getValue: () => 'x' }, closeEditor: () => closed++, refresh: async () => {} });
  await m.saveEdit();
  assert.deepEqual([closed, m.error, m.notice, m.editing.saving], [0, 'EXPIRED', '', false]);
  globalThis.fetch = async () => reply('{}');
  await m.saveEdit();
  assert.deepEqual([closed, m.error, m.notice], [1, '', 'Saved']);
});

test('edit : session expirée, rien ne s\'ouvre', async () => {
  const m = manager(() => reply('<html>', { type: 'text/html', url: LOGIN }));
  globalThis.document = { createElement: () => ({}) };
  m.item = { id: '/a.php', value: 'a.php' };
  await m.edit();
  assert.deepEqual([m.editing.id, m.error], ['', 'EXPIRED']);
});

test('uploadError', () => {
  const xhr = (status, responseText, responseURL = `https://panel.test:8443${BACKEND}upload`) => ({ status, responseText, responseURL });
  assert.equal(uploadError(xhr(200, '{"id":"/a"}'), BACKEND, 'EXPIRED'), '');
  assert.equal(uploadError(xhr(200, '<html>', LOGIN), BACKEND, 'EXPIRED'), 'EXPIRED');
  assert.equal(uploadError(xhr(200, '<html>'), BACKEND, 'EXPIRED'), 'HTTP 200');
  assert.equal(uploadError(xhr(413, '{"invalid":true,"error":"trop grand"}'), BACKEND, 'EXPIRED'), 'trop grand');
  assert.equal(uploadError(xhr(500, 'panne'), BACKEND, 'EXPIRED'), 'HTTP 500');
});
