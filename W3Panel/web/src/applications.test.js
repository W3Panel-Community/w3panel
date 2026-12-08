// Tests de Paramètres > Applications (npm test).
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { operationDone } from './applications.js';

test('suivi : terminé dès que la mise à jour ne tourne plus', () => {
  assert.equal(operationDone(200, { ok: true, running: true }), false);
  assert.equal(operationDone(200, { ok: true, running: false }), true);
  assert.equal(operationDone(500, { ok: false }), true);
  assert.equal(operationDone(200, null), true); // session expirée : page de connexion
});
