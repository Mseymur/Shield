// Chat settings and history backup end to end: real clients, real server, real Postgres.
import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';

import { DB, browser, logIn, psql, secretOf, startServer, user } from './live.mjs';

let stop;
before(async () => { if (DB) stop = await startServer(); });
after(() => stop?.());

const texts = (history) => history.messages.filter((m) => !m.system).map((m) => m.body);

async function newDevice(account) {
  psql(`UPDATE users SET last_totp_step = NULL WHERE username = '${account.username}'`);
  const b = browser({ accountSecret: secretOf(account) });
  await logIn(b, account);
  await b.e2ee.init();
  return { ...b, username: account.username, userId: account.userId };
}

async function chatWith(owner, other) {
  const { chat } = await owner.form('/api/chats/create', { name_ct: 'c3RhbmRz' + 'A'.repeat(40), is_group: '1', e2ee: '1' });
  await owner.e2ee.createGroup(chat.id);
  await other.form('/api/chats/join', { chat_code: chat.join_code });
  await owner.e2ee.approveJoinRequests(chat.id);
  await other.e2ee.sync(chat.id);
  return chat;
}

test('per-chat settings: keep on device and clear history', { skip: !DB }, async () => {
  const alice = await user('alice_s');
  const bob = await user('bob_s');
  const chat = await chatWith(alice, bob);
  await bob.e2ee.send(chat.id, 'hello');
  await alice.e2ee.sync(chat.id);

  assert.deepEqual(await alice.e2ee.chatSettings(chat.id), { timer: 0, keepOnDevice: true });
  await alice.e2ee.clearHistory(chat.id);
  assert.deepEqual(texts(await alice.e2ee.sync(chat.id)), []);
  assert.deepEqual(texts(await bob.e2ee.sync(chat.id)), ['hello']); // only this device forgets

  await alice.e2ee.setKeepOnDevice(chat.id, false);
  await bob.e2ee.send(chat.id, 'again');
  assert.deepEqual(texts(await alice.e2ee.sync(chat.id)), ['again']); // readable while open
  await alice.e2ee.forgetIfNotKept(chat.id); // leaving the chat
  assert.deepEqual(texts({ messages: await alice.e2ee.storedMessages(chat.id) }), []);
});

test('history backup: sealed with a recovery key, restored on a new device, nothing the person excluded', { skip: !DB }, async () => {
  const alice = await user('alice_b');
  const bob = await user('bob_b');
  const kept = await chatWith(alice, bob);
  const notKept = await chatWith(alice, bob);
  await bob.e2ee.send(kept.id, 'remember this');
  await bob.e2ee.send(notKept.id, 'forget this');
  await alice.e2ee.sync(kept.id);
  await alice.e2ee.sync(notKept.id);
  await alice.e2ee.setKeepOnDevice(notKept.id, false);

  const recoveryKey = await alice.e2ee.enableBackup();
  assert.match(recoveryKey, /^([0-9A-Z]{4}-){5}[0-9A-Z]{4}$/);
  const stored = psql(`SELECT backup FROM history_backups b JOIN users u ON u.id = b.user_id WHERE u.username = '${alice.username}'`);
  assert.ok(stored.length > 0 && !stored.includes('remember'));
  const { enabled, updatedAt } = await alice.e2ee.backupStatus();
  assert.ok(enabled && updatedAt);

  const phone = await newDevice(alice); // signs the laptop out
  assert.deepEqual(await phone.e2ee.backupStatus(), { enabled: false, updatedAt, canRestore: true, needsNewKey: false });
  await assert.rejects(phone.e2ee.restoreBackup('0000-0000-0000-0000-0000-0000'), (error) => error.code === 'WRONG_KEY');
  const { restored } = await phone.e2ee.restoreBackup(recoveryKey.toLowerCase().replace(/-/g, ' '));
  assert.equal(restored, 1);

  // The phone joins its chats by itself; the restored history is there, the not-kept chat's isn't
  assert.ok(texts(await phone.e2ee.sync(kept.id)).includes('remember this'));
  assert.ok(!texts(await phone.e2ee.sync(notKept.id)).includes('forget this'));
  assert.equal((await phone.e2ee.backupStatus()).enabled, true);

  await phone.e2ee.disableBackup();
  assert.equal((await phone.e2ee.backupStatus()).canRestore, false);
});
