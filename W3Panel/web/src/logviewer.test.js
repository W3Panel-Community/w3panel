// Tests de la page Logs (npm test).
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { appendPlan, filterParams, insertPlan, levelBadge, streamError, timeText } from './logviewer.js';

test('filtres : ni vides, ni par défaut, ni dates inutiles, champs inconnus ignorés', () => {
  assert.equal(String(filterParams([['q', '  '], ['level', ''], ['period', '1h'], ['from', '2026-01-01T00:00'], ['to', '2026-01-02T00:00'], ['x', '1']])), '');
  assert.equal(String(filterParams([['q', 'a b&c'], ['period', 'custom'], ['from', '2026-01-01T00:00'], ['to', '2026-01-02T00:00'], ['routine', '1']])),
    'q=a+b%26c&period=custom&from=2026-01-01T00%3A00&to=2026-01-02T00%3A00&routine=1');
});

test('heure dans le fuseau de l\'utilisateur', () => {
  assert.equal(timeText('2026-12-31T23:30:00Z', 'Europe/Paris'), '2027-01-01 00:30:00');
  assert.equal(timeText('2026-07-01T10:00:00.045Z', 'UTC'), '2026-07-01 10:00:00');
  assert.equal(timeText('2026-07-01T10:00:00.045Z', 'UTC', true), '2026-07-01 10:00:00.045 UTC');
  assert.equal(timeText('pas une date', 'UTC'), 'pas une date');
});

test('nouveaux événements : à leur place, une seule fois', () => {
  const at = (s) => `2026-12-31T12:00:${s}Z`;
  const known = new Set(['a']);
  const times = [Date.parse(at('10')), Date.parse(at('05'))];
  const plan = insertPlan(times, [{ id: 'b', timestamp: at('07') }, { id: 'a', timestamp: at('10') }, { id: 'c', timestamp: at('12') }, { id: 'd', timestamp: at('01') }, { id: 'c', timestamp: at('12') }], known);
  assert.deepEqual(plan.map((p) => [p.event.id, p.at]), [['b', 1], ['c', 0], ['d', 4]]);
  assert.deepEqual([...known], ['a', 'b', 'c', 'd']);
  assert.equal(times.length, 2); // la liste donnée n'est pas modifiée
});

test('même seconde : le dernier arrivé en tête', () => {
  const t = '2026-12-31T12:00:00Z';
  assert.deepEqual(insertPlan([Date.parse(t)], [{ id: 'x', timestamp: t }], new Set()).map((p) => p.at), [0]);
});

test('page lue : ordre du serveur gardé, même à la même seconde', () => {
  const t = '2026-12-31T12:00:00Z';
  const known = new Set(['a']);
  assert.deepEqual(appendPlan(3, [{ id: 'b', timestamp: t }, { id: 'a', timestamp: t }, { id: 'c', timestamp: t }], known).map((p) => [p.event.id, p.at]), [['b', 3], ['c', 4]]);
});

test('erreur du flux : reconnexion du navigateur, puis essais espacés, puis abandon', () => {
  assert.deepEqual(streamError(false, 0), { state: 'retry' });
  assert.deepEqual(streamError(true, 0), { state: 'retry', delay: 2000 });
  assert.deepEqual(streamError(true, 4), { state: 'retry', delay: 30_000 });
  assert.deepEqual(streamError(true, 5), { state: 'lost' });
});

test('badge de chaque niveau', () => {
  assert.deepEqual(['CRITICAL', 'ERROR', 'WARNING', 'INFO', 'DEBUG'].map(levelBadge), ['badge-critical', 'badge-red', 'badge-amber', 'badge-sky', 'badge-gray']);
});
