// Chat names are end-to-end encrypted: the server stores ciphertext; the key travels in the join code after a dot.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { decryptName, encryptName, joinCodeWithKey, newNameKey, splitJoinCode } from '../src/e2ee/chatName.js';

test('a name round-trips under its key and nothing else', async () => {
  const key = newNameKey();
  const blob = await encryptName(key, 'Family \u{1F3E0}');
  assert.equal(await decryptName(key, blob), 'Family \u{1F3E0}');
  assert.equal(await decryptName(newNameKey(), blob), null); // another chat's key
  assert.equal(await decryptName(key, blob.slice(0, -2) + 'AA'), null); // tampered
  assert.equal(await decryptName(key, 'garbage!'), null);
  assert.notEqual(await encryptName(key, 'same'), await encryptName(key, 'same')); // fresh nonce each time
  assert.ok(!blob.includes('Family'));
});

test('join codes carry the name key after a dot; the server part is everything before it', () => {
  const key = newNameKey();
  assert.equal(key.length, 43);
  const code = joinCodeWithKey('12-Ab_c-dEf', key);
  assert.deepEqual(splitJoinCode(`  ${code} `), { serverCode: '12-Ab_c-dEf', nameKey: key });
  assert.deepEqual(splitJoinCode('12-Ab_c-dEf'), { serverCode: '12-Ab_c-dEf', nameKey: null }); // older codes
  assert.deepEqual(splitJoinCode(`12-Ab_c-dEf\n.${key}\n`), { serverCode: '12-Ab_c-dEf', nameKey: key }); // copied across lines
  assert.deepEqual(splitJoinCode('12-abc.not-a-key'), { serverCode: '12-abc', nameKey: null });
  assert.equal(joinCodeWithKey('12-abc', null), '12-abc');
});
