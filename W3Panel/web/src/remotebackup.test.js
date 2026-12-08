// Tests de la sauvegarde distante : clé du serveur SFTP, suivi de la restauration (npm test).
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { hostKeyOutcome, installRemoteBackup } from './remotebackup.js';

test('clé du serveur : clés et empreintes, sinon message', () => {
  assert.deepEqual(hostKeyOutcome(200, { ok: true, keys: 'ssh-ed25519 AAAA', fingerprints: ['ssh-ed25519 SHA256:x'] }), {
    ok: true,
    keys: 'ssh-ed25519 AAAA',
    fingerprints: ['ssh-ed25519 SHA256:x'],
    message: null,
  });
  assert.deepEqual(hostKeyOutcome(502, { ok: false, message: 'The server did not present any SSH host key.' }).message, 'The server did not present any SSH host key.');
  assert.equal(hostKeyOutcome(200, { ok: true, keys: '' }).ok, false);
  assert.equal(hostKeyOutcome(403, null).message, 'The host key could not be read.');
});

// fakeDoc : document minimal (éléments présents ou non, minuteries notées).
function fakeDoc({ box = null, job = null } = {}) {
  const listeners = {};
  const timers = [];
  return {
    listeners,
    timers,
    defaultView: { setTimeout: (fn, ms) => timers.push(ms) },
    querySelector: (sel) => (sel === '[data-host-key]' ? box : sel === '[data-restore-job]' ? job : null),
    addEventListener: (name, fn) => {
      listeners[name] = fn;
    },
  };
}

test('sans encadré : rien de branché', () => {
  const doc = fakeDoc();
  assert.equal(installRemoteBackup(doc), false);
  assert.deepEqual(Object.keys(doc.listeners), []);
});

test('bouton de la clé branché ; suivi seulement si une restauration tourne', () => {
  const form = fakeDoc({ box: {} });
  assert.equal(installRemoteBackup(form), true);
  assert.ok(form.listeners.click);
  assert.deepEqual(form.timers, []);

  const idle = fakeDoc({ job: { hasAttribute: () => false } });
  installRemoteBackup(idle);
  assert.deepEqual(idle.timers, []);

  const running = fakeDoc({ job: { hasAttribute: (a) => a === 'data-job-running', dataset: {} } });
  installRemoteBackup(running);
  assert.deepEqual(running.timers, [2000]);
});
