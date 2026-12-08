// Tests du plugin w3panel-templates (npm test, lancé par `make test`).
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { renderTemplate, sourceDigest } from './w3panel-templates.js';

function publicDir() {
  const dir = mkdtempSync(join(tmpdir(), 'w3panel-public-'));
  mkdirSync(join(dir, 'assets/images'), { recursive: true });
  writeFileSync(join(dir, 'assets/images/logo.svg'), '<svg/>');
  return dir;
}

const entries = new Map([['src/main.js', { file: 'assets/build/main-abc.js', css: ['assets/build/main-def.css'] }]]);

test('vite() remplacé par les balises du build, CSS avant le module', () => {
  const { out, errors } = renderTemplate(`<head>{{ vite('src/main.js') }}{{vite("src/main.js")}}</head>`, 'a.twig', {
    entries,
    base: '/',
    publicDir: publicDir(),
  });
  assert.deepEqual(errors, []);
  const tag = '<link rel="stylesheet" href="/assets/build/main-def.css"><script type="module" src="/assets/build/main-abc.js"></script>';
  assert.equal(out, `<head>${tag}${tag}</head>`);
});

test('point d\'entrée inconnu : erreur', () => {
  const { errors } = renderTemplate(`{{ vite('src/autre.js') }}`, 'b.twig', { entries, base: '/', publicDir: publicDir() });
  assert.equal(errors.length, 1);
  assert.match(errors[0], /b\.twig : vite\('src\/autre\.js'\)/);
});

test('asset() vers un fichier absent : erreur ; présent, avec ou sans « / » : accepté', () => {
  const opts = { entries, base: '/', publicDir: publicDir() };
  assert.deepEqual(renderTemplate(`{{ asset('/assets/images/logo.svg') }}{{ asset('assets/images/logo.svg') }}`, 'c', opts).errors, []);
  const { errors } = renderTemplate(`{{ asset('/assets/images/absent.svg') }}`, 'c', opts);
  assert.equal(errors.length, 1);
  assert.match(errors[0], /absent\.svg/);
});

test('asset() construit dynamiquement : non contrôlé', () => {
  const { errors } = renderTemplate(`{{ asset('/assets/images/' ~ name ~ '.svg') }}`, 'd', { entries, base: '/', publicDir: publicDir() });
  assert.deepEqual(errors, []);
});

test('reste du gabarit inchangé (syntaxe gonja comprise)', () => {
  const src = `{% extends 'x.twig' %}{% block a %}{{ t("Log In") }}{% endblock %}\n<pre>  a  </pre>`;
  assert.equal(renderTemplate(src, 'e', { entries, base: '/', publicDir: publicDir() }).out, src);
});

test('empreinte des sources : stable, sensible au contenu et aux noms, sans node_modules', () => {
  const root = mkdtempSync(join(tmpdir(), 'w3panel-src-'));
  mkdirSync(join(root, 'templates'));
  mkdirSync(join(root, 'node_modules'));
  writeFileSync(join(root, 'templates/a.twig'), 'A');
  writeFileSync(join(root, 'b.js'), 'B');
  const d1 = sourceDigest(root);
  writeFileSync(join(root, 'node_modules/x.js'), 'ignoré');
  assert.equal(sourceDigest(root), d1);
  writeFileSync(join(root, 'templates/a.twig'), 'A2');
  const d2 = sourceDigest(root);
  assert.notEqual(d2, d1);
  writeFileSync(join(root, 'templates/c.twig'), '');
  assert.notEqual(sourceDigest(root), d2);
});

// Valeur fixée aussi dans internal/frontend (TestSourceDigestMatchesJS) : les deux
// implémentations doivent donner le même résultat.
test('empreinte de référence partagée avec Go', () => {
  const root = mkdtempSync(join(tmpdir(), 'w3panel-ref-'));
  mkdirSync(join(root, 'templates/Admin'), { recursive: true });
  writeFileSync(join(root, 'templates/Admin/layout.html.twig'), '<html>é</html>\n');
  writeFileSync(join(root, 'templates/B.twig'), 'b');
  writeFileSync(join(root, 'package.json'), '{}');
  assert.equal(sourceDigest(root), REFERENCE_DIGEST);
});

const REFERENCE_DIGEST = '9196246e02c6cba2d4c8e4762ae97005a51e7f65559b544ea9b6474657c01325';
