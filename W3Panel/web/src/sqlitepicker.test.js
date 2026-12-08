import { test } from 'node:test';
import assert from 'node:assert/strict';
import { decodeEntities, selectable, crumbs, visible } from './sqlitepicker.js';

const EXT = ['.sqlite', '.sqlite3', '.db'];

test('noms échappés pour HTML décodés', () => {
  assert.equal(decodeEntities('a &amp; b &lt;c&gt; &quot;d&quot; &#039;e&#039;'), 'a & b <c> "d" \'e\'');
  assert.equal(decodeEntities('&amp;lt;'), '&lt;');
});

test('extensions acceptées, casse ignorée', () => {
  for (const n of ['data.sqlite', 'DATA.SQLITE3', 'app.db', 'a.b.db']) assert.ok(selectable(n, EXT), n);
  for (const n of ['.db', 'data.sql', 'db', 'app.db.bak', 'x.sqlite-wal']) assert.ok(!selectable(n, EXT), n);
});

test('chemin du dossier ouvert', () => {
  assert.deepEqual(crumbs('/'), [{ name: '/', id: '/' }]);
  assert.deepEqual(crumbs('/htdocs/app'), [
    { name: '/', id: '/' },
    { name: 'htdocs', id: '/htdocs' },
    { name: 'app', id: '/htdocs/app' },
  ]);
});

test('dossiers et fichiers acceptés seulement', () => {
  const entries = [
    { value: 'htdocs', id: '/htdocs', type: 'folder' },
    { value: 'a &amp; b.db', id: '/a &amp; b.db', type: 'code' },
    { value: 'index.php', id: '/index.php', type: 'code' },
    null,
  ];
  assert.deepEqual(visible(entries, EXT).map((e) => e.id), ['/htdocs', '/a &amp; b.db']);
  assert.deepEqual(visible({ error: 'x' }, EXT), []);
});
