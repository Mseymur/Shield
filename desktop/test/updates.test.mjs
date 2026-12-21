// Update notices: the server only says which versions are current and which are still safe; this app decides what to
// show, and Download always goes to the one fixed releases page.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const updates = createRequire(import.meta.url)('../updates.js');
const policy = (latest, minimum) => ({ desktop: { latest, minimum } });

test('versions are strict major.minor.patch; anything else is not a version', () => {
  assert.deepEqual(updates.parseVersion('1.0.2'), [1, 0, 2]);
  assert.deepEqual(updates.parseVersion('10.20.30'), [10, 20, 30]);
  for (const bad of ['', '1.0', '1.0.2.3', 'v1.0.2', '01.0.2', '1.0.2-beta', ' 1.0.2', '1.0.2\n', '1e3.0.0', 1, null,
    undefined, {}, '9999999.0.0']) {
    assert.equal(updates.parseVersion(bad), null, JSON.stringify(bad));
  }
});

test('versions compare part by part, as numbers', () => {
  assert.equal(updates.compareVersions([1, 0, 10], [1, 0, 9]), 1);
  assert.equal(updates.compareVersions([1, 2, 0], [1, 10, 0]), -1);
  assert.equal(updates.compareVersions([2, 0, 0], [2, 0, 0]), 0);
});

test('below the minimum must update; below the latest may; otherwise nothing to say', () => {
  assert.equal(updates.updateState('1.0.2', policy('1.0.3', '1.0.3')), 'required');
  assert.equal(updates.updateState('1.0.2', policy('1.1.0', '1.0.0')), 'available');
  assert.equal(updates.updateState('1.0.2', policy('1.0.2', '1.0.2')), 'current');
  assert.equal(updates.updateState('1.1.0', policy('1.0.2', '1.0.2')), 'current'); // newer than the server knows
});

test('a policy that is missing or malformed never blocks anyone and never offers a version', () => {
  for (const bad of [null, undefined, 'x', {}, { desktop: null }, policy('latest', 'oops'), policy(7, ['1.0.3'])]) {
    assert.equal(updates.updateState('1.0.2', bad), 'current', JSON.stringify(bad));
  }
  assert.equal(updates.updateState('1.0.2', policy('<script>', '1.0.0')), 'current');
});

test('the prompts name only a validated version, and Download always means the fixed releases page', () => {
  assert.equal(updates.RELEASES_URL, 'https://github.com/Mseymur/shield-releases/releases/latest');
  const available = updates.availablePrompt(policy('1.1.0', '1.0.0'));
  assert.equal(available.message, 'A new version of Shield is available');
  assert.match(available.detail, /Version 1\.1\.0/);
  assert.deepEqual(available.buttons, ['Later', 'Download']);
  assert.equal(available.cancelId, 0);
  const required = updates.REQUIRED_PROMPT;
  assert.equal(required.message, 'This version of Shield is no longer safe to use. Update to continue.');
  assert.deepEqual(required.buttons, ['Quit', 'Download']);
  assert.equal(required.defaultId, 1);
});
