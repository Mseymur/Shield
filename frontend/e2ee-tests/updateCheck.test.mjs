// A long-open page learns a newer Shield is deployed: build ids are commits, so any difference means "newer".
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { webUpdate } from '../src/updateCheck.js';

const policy = (build, reloadRequired = false) => ({ web: { build, reload_required: reloadRequired } });

test('a different deployed build offers a reload; a security fix requires it', () => {
  assert.equal(webUpdate('abc', policy('def')), 'available');
  assert.equal(webUpdate('abc', policy('def', true)), 'required');
  assert.equal(webUpdate('abc', policy('abc', true)), null); // already running it
});

test('nothing to say without a build id of our own or a usable policy', () => {
  assert.equal(webUpdate('', policy('def', true)), null); // local runs and the desktop app's bundled client
  for (const bad of [null, undefined, {}, { web: null }, policy(''), policy(null), policy(42)]) {
    assert.equal(webUpdate('abc', bad), null, JSON.stringify(bad));
  }
  assert.equal(webUpdate('abc', policy('def', 'yes')), 'available'); // only a real true requires it
});
