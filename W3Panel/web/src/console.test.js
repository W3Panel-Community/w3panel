import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chunks, ctrlChar, endMessage, INPUT_CHUNK, keySequences, parseOSC7, socketURL } from './console.js';

// G-353 : adresse du WebSocket (même hôte, wss en HTTPS), jeton encodé.
test('socketURL', () => {
  assert.equal(socketURL({ protocol: 'https:', host: 'srv:8443' }, '/site/a.test/console/ws', 'a+b/c=', 80, 24), 'wss://srv:8443/site/a.test/console/ws?token=a%2Bb%2Fc%3D&cols=80&rows=24');
  assert.equal(socketURL({ protocol: 'http:', host: 'localhost' }, '/x', 't', 1, 2), 'ws://localhost/x?token=t&cols=1&rows=2');
});

// G-353 : répertoire courant de la séquence OSC 7 (espaces et % encodés par le bashrc).
test('parseOSC7', () => {
  assert.equal(parseOSC7('file://srv/home/shop/htdocs/a%20b%25c'), '/home/shop/htdocs/a b%c');
  assert.equal(parseOSC7('file:///tmp'), '/tmp');
  assert.equal(parseOSC7('http://x/y'), null);
  assert.equal(parseOSC7('file://srv/%E0%A4%A'), null);
});

// G-353 : touche Ctrl de la rangée mobile.
test('ctrlChar', () => {
  assert.equal(ctrlChar('c'), '\x03');
  assert.equal(ctrlChar('D'), '\x04');
  assert.equal(ctrlChar('['), '\x1b');
  assert.equal(ctrlChar('1'), null);
  assert.equal(ctrlChar('ab'), null);
  assert.equal(keySequences.up, '\x1b[A');
});

// G-353 : messages de refus et de fin.
test('endMessage', () => {
  const labels = { refusedSite: '%count% consoles: %sessions%', refused_user: 'user', refused_error: 'err', ended_idle: 'idle', ended_error: 'end-err' };
  const m = endMessage(labels, { type: 'refused', reason: 'site', perSite: 2, sessions: [{ user: 'admin', since: '2026-12-02T10:00:00Z' }] });
  assert.match(m, /^2 consoles: admin \(/);
  assert.equal(endMessage(labels, { type: 'refused', reason: 'user' }), 'user');
  assert.equal(endMessage(labels, { type: 'refused', reason: 'other' }), 'err');
  assert.equal(endMessage(labels, { type: 'closed', reason: 'idle' }), 'idle');
  assert.equal(endMessage(labels, { type: 'closed', reason: 'x' }), 'end-err');
});

// G-354 : un gros collage part en trames de 16 Kio (le panneau ferme au-delà de 64 Kio).
test('chunks', () => {
  const big = new Uint8Array(40000);
  const parts = chunks(big, INPUT_CHUNK);
  assert.deepEqual(parts.map((p) => p.length), [16384, 16384, 7232]);
  assert.equal(chunks(new Uint8Array(0), INPUT_CHUNK).length, 0);
});
