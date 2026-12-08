// Tests de Réglages > PHP (npm test).
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { jobDone, offerOutcome, startOutcome } from './phpversions.js';

test('lancement : suivi, refus affiché, sinon rechargement', () => {
  assert.deepEqual(startOutcome(200, { ok: true }), { next: 'poll', message: null });
  assert.deepEqual(startOutcome(409, { ok: false, message: 'Déjà en cours' }), { next: 'error', message: 'Déjà en cours' });
  assert.deepEqual(startOutcome(403, null), { next: 'reload', message: null });
  assert.deepEqual(startOutcome(200, null), { next: 'reload', message: null });
});

test('suivi : terminé dès que l\'opération ne tourne plus', () => {
  assert.equal(jobDone(200, { ok: true, job: { running: true } }), false);
  assert.equal(jobDone(200, { ok: true, job: { running: false, status: 'success' } }), true);
  assert.equal(jobDone(200, { ok: true, job: { running: false, status: 'failed' } }), true);
  assert.equal(jobDone(500, { ok: false }), true);
  assert.equal(jobDone(200, null), true); // session expirée : page de connexion
});

test('case « Disponible » : accepté, refus affiché, sinon rechargement', () => {
  assert.deepEqual(offerOutcome(200, { ok: true, offered: false }), { ok: true, message: null });
  assert.deepEqual(offerOutcome(409, { ok: false, message: 'Au moins une version' }), { ok: false, message: 'Au moins une version' });
  assert.deepEqual(offerOutcome(403, null), { ok: false, message: null });
});

// G-292 : fenêtre « Extensions ».
import { moduleAction, packageAction, packageMatches, sortPackages } from './phpversions.js';

test('extensions : ordre, recherche, actions proposées', () => {
  const pkgs = [
    { name: 'xdebug', package: 'php8.4-xdebug', installed: '', candidate: '3.4', modules: [] },
    { name: '', package: '', installed: '', candidate: '', modules: [{ name: 'manuel' }] },
    { name: 'xml', package: 'php8.4-xml', installed: '8.4.1', candidate: '8.4.2', modules: [{ name: 'dom' }, { name: 'xml' }] },
    { name: 'apcu', package: 'php8.4-apcu', installed: '', candidate: '5.1', modules: [] },
    { name: 'common', package: 'php8.4-common', installed: '8.4.1', candidate: '8.4.1', locked: true, modules: [{ name: 'ftp' }] },
  ];
  assert.deepEqual(sortPackages(pkgs).map((p) => p.name), ['common', 'xml', 'apcu', 'xdebug', '']);
  assert.deepEqual(pkgs.filter((p) => packageMatches(p, ' DOM ')).map((p) => p.name), ['xml']);
  assert.deepEqual(pkgs.filter((p) => packageMatches(p, 'xde')).map((p) => p.name), ['xdebug']);
  assert.equal(pkgs.filter((p) => packageMatches(p, '')).length, 5);
  assert.deepEqual(pkgs.map(packageAction), ['install', null, 'remove', 'install', null]);
  assert.equal(packageAction({ name: 'gone', installed: '', candidate: '' }), null);
  assert.equal(moduleAction({ state: 'enabled' }), 'disable');
  assert.equal(moduleAction({ state: 'off' }), 'disable');
  assert.equal(moduleAction({ state: 'disabled' }), 'enable');
  assert.equal(moduleAction({ state: 'forbidden' }), null);
  assert.equal(moduleAction({ state: 'enabled', protected: true }), null);
});
