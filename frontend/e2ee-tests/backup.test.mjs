// History backup: sealed on the device with a key derived from a recovery key only the person holds. The server
// stores the sealed blob and can't open it; a stolen backup without the recovery key is useless.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  backupKeyFrom, backupPayload, newRecoveryKey, normalizeRecoveryKey, openBackup, sealBackup,
} from '../src/e2ee/backup.js';

const USER = 7;
const NOW = Date.parse('2026-10-26T20:00:00Z');
const chats = [{
  chatId: 3, ownerId: 1,
  messages: [
    { id: 10, body: 'kept', at: '2026-10-26T19:00:00Z', own: false, sender: { userId: 1, username: 'ana', deviceId: 5 } },
    { id: 11, body: 'disappears', at: '2026-10-26T19:01:00Z', own: true, expiresAt: NOW + 1000, sender: null },
    { id: 12, body: '', deleted: true, deletedBy: 'author', at: '2026-10-26T19:02:00Z', own: false, sender: null },
    { id: 13, system: true, body: 'ana joined', at: '2026-10-26T19:03:00Z', own: false, sender: null, subjects: [1] },
  ],
}, { chatId: 4, ownerId: 7, keepOnDevice: false, messages: [{ id: 20, body: 'not kept', at: 'x', own: true }] }];

test('a recovery key has 120 random bits and survives being retyped sloppily', () => {
  const key = newRecoveryKey();
  assert.match(key, /^([0-9A-HJKMNP-TV-Z]{4}-){5}[0-9A-HJKMNP-TV-Z]{4}$/);
  assert.notEqual(key, newRecoveryKey());
  const sloppy = key.toLowerCase().replace(/-/g, ' ').replace(/0/g, 'o').replace(/1/g, 'l');
  assert.equal(normalizeRecoveryKey(sloppy), key.replace(/-/g, ''));
  assert.equal(normalizeRecoveryKey('too short'), null);
  assert.equal(normalizeRecoveryKey(`${key}X`), null);
});

test('only what you chose to keep goes into a backup: no disappearing, deleted or not-kept messages', () => {
  const payload = backupPayload(chats, NOW);
  assert.deepEqual(payload.chats.map((c) => c.chatId), [3]);
  assert.deepEqual(payload.chats[0].messages.map((m) => m.id), [10, 13]);
});

test('a backup opens only with the right recovery key and the same account, and tampering is detected', async () => {
  const recovery = newRecoveryKey();
  const key = await backupKeyFrom(recovery);
  const sealed = await sealBackup(key, USER, backupPayload(chats, NOW));
  assert.ok(!sealed.includes('kept'));
  assert.deepEqual((await openBackup(await backupKeyFrom(recovery.toLowerCase()), USER, sealed)).chats[0].messages[0].body, 'kept');

  assert.equal(await openBackup(await backupKeyFrom(newRecoveryKey()), USER, sealed), null);
  assert.equal(await openBackup(key, USER + 1, sealed), null); // moved to another account
  const flipped = sealed.slice(0, -5) + (sealed.at(-5) === 'A' ? 'B' : 'A') + sealed.slice(-4);
  assert.equal(await openBackup(key, USER, flipped), null);
  assert.equal(await openBackup(key, USER, 'not a backup'), null);
});

test('each backup is sealed with a fresh nonce', async () => {
  const key = await backupKeyFrom(newRecoveryKey());
  const payload = backupPayload(chats, NOW);
  assert.notEqual(await sealBackup(key, USER, payload), await sealBackup(key, USER, payload));
});

test('a large history seals and opens (no stack overflow)', async () => {
  const key = await backupKeyFrom(newRecoveryKey());
  const messages = Array.from({ length: 20000 }, (_, i) => ({ id: i, body: 'x'.repeat(200), at: 'now', own: true }));
  const sealed = await sealBackup(key, USER, backupPayload([{ chatId: 1, ownerId: 1, messages }], NOW));
  assert.equal((await openBackup(key, USER, sealed)).chats[0].messages.length, 20000);
});
