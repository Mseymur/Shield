// Screen security fails closed: only an explicit, well-formed "off" turns it off.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const settings = createRequire(import.meta.url)('../settings.js');

test('screen security is on unless the settings file explicitly says false', () => {
  assert.equal(settings.parse(undefined).screenSecurity, true); // first launch: no file
  assert.equal(settings.parse('{"screenSecurity":false}').screenSecurity, false);
  for (const raw of ['', 'not json', '[]', 'null', '{"screenSecurity":"false"}', '{"screenSecurity":0}',
    '{"screenSecurity":null}', '{}', '{"screenSecurity":true}']) {
    assert.equal(settings.parse(raw).screenSecurity, true, raw);
  }
});

test('only known settings are written, as plain JSON', () => {
  assert.equal(settings.serialize({ screenSecurity: false, injected: 'x' }), '{"screenSecurity":false}\n');
  assert.equal(settings.serialize({ screenSecurity: 'no' }), '{"screenSecurity":true}\n');
});

test('turning screen security off asks first, with Cancel as the default', () => {
  const prompt = settings.TURN_OFF_PROMPT;
  assert.deepEqual(prompt.buttons, ['Cancel', 'Turn Off']);
  assert.equal(prompt.defaultId, 0);
  assert.equal(prompt.cancelId, 0);
});
