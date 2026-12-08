import assert from 'node:assert/strict';
import { test } from 'node:test';
import { adminEmailFromDomain } from './domain.js';

test('e-mail de l\'administrateur WordPress', () => {
  assert.equal(adminEmailFromDomain('www.example.com'), 'admin@example.com');
  assert.equal(adminEmailFromDomain('x'), null);
});
