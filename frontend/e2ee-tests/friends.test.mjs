// Friend codes: made on the issuer's device, never sent anywhere but as a hash, and the proof that only the two
// people holding the code can make. Run: node --test frontend/e2ee-tests/
import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import { test } from 'node:test';

import {
  CODE_LENGTH, codeHash, directGroupId, formatCode, friendProof, newFriendCode, normalizeCode, verifyFriendProof,
} from '../src/e2ee/friends.js';

const CROCKFORD = /^[0-9A-HJKMNP-TV-Z]{16}$/;

test('a code is 16 Crockford base32 characters (80 random bits) and never repeats', () => {
  const codes = new Set(Array.from({ length: 2000 }, newFriendCode));
  assert.equal(codes.size, 2000);
  for (const code of codes) assert.match(code, CROCKFORD);
  assert.equal(CODE_LENGTH, 16);
  // every symbol shows up, so all 5 bits of each character are used
  assert.equal(new Set([...codes].join('')).size, 32);
});

test('codes are shown in groups of four and typed back in any reasonable way', () => {
  assert.equal(formatCode('ABCD1234EFGH5678'), 'ABCD-1234-EFGH-5678');
  for (const typed of ['abcd-1234-efgh-5678', ' ABCD 1234 EFGH 5678 ', 'ABCD1234EFGH5678']) {
    assert.equal(normalizeCode(typed), 'ABCD1234EFGH5678', typed);
  }
  // Crockford: O reads as 0, I and L as 1
  assert.equal(normalizeCode('oooo-iiii-llll-0000'), '0000111111110000');
  for (const bad of ['', 'ABCD-1234', 'ABCD1234EFGH56789', 'ABCD1234EFGH567U', 'ABCD1234EFGH567!', null, 7]) {
    assert.equal(normalizeCode(bad), null, String(bad));
  }
});

test('the server gets only a domain-separated SHA-256 of the code', async () => {
  const expected = createHash('sha256').update('shield-friend-code-v1|ABCD1234EFGH5678').digest('hex');
  assert.equal(await codeHash('abcd-1234-efgh-5678'), expected);
  assert.equal(await codeHash('not a code'), null);
});

test('the proof binds the code to this exact chat and both people', async () => {
  const groupId = directGroupId(7, 21, 42);
  assert.equal(groupId, 'shield-chat-7-owner-21-direct-42');
  const proof = await friendProof('ABCD1234EFGH5678', groupId, 21, 42);
  const expected = createHmac('sha256', 'ABCD1234EFGH5678')
    .update('shield-friend-v1|shield-chat-7-owner-21-direct-42|21|42').digest('base64');
  assert.equal(proof, expected);

  assert.equal(await verifyFriendProof('ABCD1234EFGH5678', groupId, 21, 42, proof), true);
  // Any other code, chat, redeemer or issuer fails: a server holding only the hash can't produce one
  assert.equal(await verifyFriendProof('ABCD1234EFGH5679', groupId, 21, 42, proof), false);
  assert.equal(await verifyFriendProof('ABCD1234EFGH5678', directGroupId(8, 21, 42), 21, 42, proof), false);
  assert.equal(await verifyFriendProof('ABCD1234EFGH5678', groupId, 99, 42, proof), false);
  assert.equal(await verifyFriendProof('ABCD1234EFGH5678', groupId, 21, 99, proof), false);
  for (const junk of [null, '', 'not base64!', proof.slice(0, -4)]) {
    assert.equal(await verifyFriendProof('ABCD1234EFGH5678', groupId, 21, 42, junk), false);
  }
});
