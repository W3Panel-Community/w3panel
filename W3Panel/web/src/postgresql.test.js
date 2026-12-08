// Tests de l'installation de PostgreSQL depuis l'administration (npm test).
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { installPostgreSQL } from './postgresql.js';

// fakeDoc : document minimal (encadré présent ou non, minuteries notées).
function fakeDoc({ root = null } = {}) {
  const listeners = {};
  const timers = [];
  return {
    listeners,
    timers,
    defaultView: { setTimeout: (fn, ms) => timers.push(ms) },
    querySelector: (sel) => (sel === '[data-pg-install]' ? root : null),
    addEventListener: (name, fn) => {
      listeners[name] = fn;
    },
  };
}

test('sans encadré PostgreSQL : rien de branché', () => {
  const doc = fakeDoc();
  assert.equal(installPostgreSQL(doc), false);
  assert.deepEqual(Object.keys(doc.listeners), []);
});

test('encadré : bouton branché, suivi repris si une installation tourne', () => {
  const idle = fakeDoc({ root: { hasAttribute: () => false } });
  assert.equal(installPostgreSQL(idle), true);
  assert.ok(idle.listeners['lp:confirmed']);
  assert.deepEqual(idle.timers, []);

  const running = fakeDoc({ root: { hasAttribute: (a) => a === 'data-job-running', dataset: {} } });
  installPostgreSQL(running);
  assert.deepEqual(running.timers, [2000]);
});
