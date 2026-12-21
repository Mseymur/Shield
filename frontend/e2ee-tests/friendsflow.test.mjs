// Friends end to end: real clients, real server, real Postgres.
// TEST_DATABASE_URL=postgresql://... SHIELD_PYTHON=/path/to/venv/python node --test frontend/e2ee-tests/
import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';

import { rowSummary } from '../src/components/chatPreview.js';
import { formatCode } from '../src/e2ee/friends.js';
import { DB, psql, startServer, user } from './live.mjs';

let stop;
before(async () => { if (DB) stop = await startServer(); });
after(() => stop?.());

const texts = (history) => history.messages.filter((m) => !m.system).map((m) => m.body);

test('a friend code makes two people friends in an end-to-end encrypted chat of their own', { skip: !DB }, async () => {
  const alice = await user('alice');
  const bob = await user('bob');

  const { code } = await alice.e2ee.issueFriendCode();
  assert.equal(psql(`SELECT count(*) FROM friend_codes WHERE code_hash LIKE '%${code}%'`), '0'); // only the hash

  assert.equal((await bob.e2ee.previewFriend(formatCode(code).toLowerCase())).username, alice.username);
  const { chat, peer } = await bob.e2ee.addFriend(code);
  assert.equal(peer.user_id, alice.userId);
  assert.equal(chat.kind, 'direct');
  assert.equal((await bob.e2ee.sync(chat.id)).status, 'joined');

  // Alice's device checks Bob's proof against the code it kept, then joins
  const aliceView = await alice.e2ee.sync(chat.id);
  assert.equal(aliceView.status, 'joined');
  // Both sides open with the same friendly line, never "You added bob (approved by you)"
  const firstLine = (view) => view.messages.find((m) => m.system);
  assert.equal(firstLine(aliceView).body, `You and ${bob.username} are friends now`);
  // Each side knows from the signed group itself who the chat is with, and a group is nobody's direct chat
  assert.equal(await alice.e2ee.directPeer(chat.id), bob.userId);
  assert.equal(await bob.e2ee.directPeer(chat.id), alice.userId);
  const { chat: group } = await alice.form('/api/chats/create', { name_ct: 'c3RhbmRz' + 'A'.repeat(40), is_group: '1', e2ee: '1' });
  await alice.e2ee.createGroup(group.id);
  assert.equal(await alice.e2ee.directPeer(group.id), null);
  assert.deepEqual(firstLine(aliceView).events, [{ kind: 'friend', userId: bob.userId }]);
  const bobLine = firstLine(await bob.e2ee.sync(chat.id));
  assert.equal(bobLine.body, `You and ${alice.username} are friends now`);
  assert.deepEqual(bobLine.events, [{ kind: 'friend', userId: alice.userId }]);
  assert.equal(await alice.e2ee.friendCode(), null); // used up

  await bob.e2ee.send(chat.id, 'hi alice');
  // The chat list fetches only chats with something new, and its preview and badge come from this device
  const listed = async () => (await (await alice.http('/api/chats')).json()).chats.find((c) => c.id === chat.id);
  assert.equal(await alice.e2ee.hasNew(chat.id, (await listed()).last_message_id), true);
  assert.deepEqual(texts(await alice.e2ee.sync(chat.id)), ['hi alice']);
  assert.equal(await alice.e2ee.hasNew(chat.id, (await listed()).last_message_id), false);
  const row = async () => rowSummary(await alice.e2ee.storedMessages(chat.id),
    { me: alice.userId, lastSeenId: await alice.e2ee.lastSeen(chat.id) });
  assert.deepEqual([(await row()).prefix, (await row()).text, (await row()).unread], ['', 'hi alice', 1]);
  await alice.e2ee.markSeen(chat.id, (await alice.e2ee.storedMessages(chat.id)).at(-1).id);
  assert.equal((await row()).unread, 0);
  await alice.e2ee.send(chat.id, 'hi bob');
  assert.deepEqual(texts(await bob.e2ee.sync(chat.id)), ['hi alice', 'hi bob']);
  for (const plain of ['hi alice', 'hi bob']) { // the server holds only ciphertext
    assert.equal(psql(`SELECT count(*) FROM mls_messages WHERE chat_id = ${chat.id}
      AND position(convert_to('${plain}', 'UTF8') IN decode(data, 'base64')) > 0`), '0');
  }
});

test('a friendship the server invents is refused by the device it targets', { skip: !DB }, async () => {
  const alice = await user('alice2');
  const mallory = await user('mallory');
  // A malicious server pairs Mallory with Alice without any code: a direct chat, contacts, Alice's device queued
  const chatId = psql(`INSERT INTO chats (user1_id, is_group, is_e2ee, kind) VALUES (${mallory.userId}, FALSE, TRUE, 'direct') RETURNING chat_id`).split('\n')[0];
  psql(`INSERT INTO chat_members (chat_id, user_id, joined_at) VALUES (${chatId}, ${alice.userId}, now()::text)`);
  psql(`INSERT INTO contacts (user_id, peer_id, chat_id, proof) VALUES (${mallory.userId}, ${alice.userId}, ${chatId}, '${'A'.repeat(43)}='), (${alice.userId}, ${mallory.userId}, ${chatId}, '${'A'.repeat(43)}=')`);
  psql(`INSERT INTO join_requests (chat_id, device_id) SELECT ${chatId}, id FROM devices WHERE user_id = ${alice.userId}`);

  await mallory.e2ee.createGroup(Number(chatId), 'direct', alice.userId);
  await mallory.e2ee.sync(Number(chatId)); // her device adds the friend's device, as for a real friendship
  assert.equal((await alice.e2ee.sync(Number(chatId))).status, 'unconfirmed');
});
