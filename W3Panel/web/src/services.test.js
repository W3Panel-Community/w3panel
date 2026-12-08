// Tests de la page des services (npm test).
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { restartOutcome } from './services.js';

test('redémarrage réussi : état relu par le serveur', () => {
  assert.deepEqual(restartOutcome(200, { ok: true, running: true }), { state: 'running', message: null });
  assert.deepEqual(restartOutcome(200, { ok: true, running: false }), { state: 'stopped', message: null });
  assert.deepEqual(restartOutcome(200, { ok: true }), { state: 'stopped', message: null });
});

test('échec : message du serveur, sinon rechargement', () => {
  assert.deepEqual(restartOutcome(500, { ok: false, message: 'Erreur' }), { state: 'error', message: 'Erreur' });
  assert.deepEqual(restartOutcome(404, { ok: false }), { state: 'error', message: null });
  assert.deepEqual(restartOutcome(403, null), { state: 'error', message: null });
  assert.deepEqual(restartOutcome(200, null), { state: 'error', message: null }); // page HTML (session expirée)
  assert.deepEqual(restartOutcome(200, { ok: false, message: '' }), { state: 'error', message: null });
});
