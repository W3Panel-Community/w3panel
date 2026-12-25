// Tests du suivi des tâches des modules externes (lot O4, npm test).
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { nextDelay, outcome } from './modulejob.js';

test('rythme : 2 s la première minute, puis 5 s, abandon après 65 minutes', () => {
  assert.equal(nextDelay(0), 2000);
  assert.equal(nextDelay(60_000), 5000);
  assert.equal(nextDelay(65 * 60_000), null);
});

test('lecture de l\'avancement : en cours, finie, inconnue, panne passagère', () => {
  assert.equal(outcome(200, { state: 'running' }), 'poll');
  assert.equal(outcome(503, null), 'poll');
  for (const state of ['done', 'failed']) assert.equal(outcome(200, { state }), 'reload');
  assert.equal(outcome(404, null), 'stop');
  assert.equal(outcome(200, null), 'stop');
});
