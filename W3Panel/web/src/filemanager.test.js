import assert from 'node:assert/strict';
import { test } from 'node:test';
import { describeMode, errorText, extOf, humanSize, modeIsRisky, parentOf } from './filemanager.js';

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
