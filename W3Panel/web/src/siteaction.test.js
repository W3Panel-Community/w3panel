// Tests du suivi des actions personnalisées (G-409, npm test).
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { nextDelay, outcome } from './siteaction.js';

test('rythme : 2 s la première minute, puis 5 s, abandon après 11 minutes', () => {
  assert.equal(nextDelay(0), 2000);
  assert.equal(nextDelay(59_999), 2000);
  assert.equal(nextDelay(60_000), 5000);
  assert.equal(nextDelay(10 * 60_000), 5000);
  assert.equal(nextDelay(11 * 60_000), null);
});

test('lecture de l\'état : en cours, terminée, illisible', () => {
  assert.equal(outcome(200, { ok: true, state: 'running', running: true }), 'poll');
  for (const state of ['success', 'failure', 'interrupted']) assert.equal(outcome(200, { ok: true, state, running: false }), 'done');
  // Bouton supprimé, site retiré, session expirée (page de connexion), erreur du serveur.
  assert.equal(outcome(404, null), 'stop');
  assert.equal(outcome(200, null), 'stop');
  assert.equal(outcome(500, { ok: false }), 'stop');
  assert.equal(outcome(200, { ok: true }), 'stop');
});
