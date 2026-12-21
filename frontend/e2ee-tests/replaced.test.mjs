// Re-audit N1: a device can only be replaced legitimately after its owner signed in somewhere else, which signs this
// device out first. A replacement seen while this device's own sign-in never ended means someone else (or the
// server) put a device in as this person: the chat says so and does not rejoin by itself.
import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';

import { createApi } from '../src/e2ee/api.js';
import { createE2EEClient } from '../src/e2ee/client.js';
import { createMemoryStore } from '../src/e2ee/store.js';
import { DB, secretOf, startServer, user } from './live.mjs';

let stop;
before(async () => { if (DB) stop = await startServer(); });
after(() => stop?.());

// A device of `account` that remembers which sign-in it belongs to (the app stamps one at every real sign-in), signed by
// the account key as a password sign-in would (an unsigned one couldn't get into a chat at all now: mls.js)
const deviceOf = (account, mark) => createE2EEClient({
  api: createApi(account.http), store: createMemoryStore(), signInMark: () => mark, accountSecret: secretOf(account),
});
const events = (history) => history.messages.filter((m) => m.system).map((m) => m.body);
const texts = (history) => history.messages.filter((m) => !m.system).map((m) => m.body);

test('a device slipped in as you while you stayed signed in is flagged, and yours does not rejoin by itself', { skip: !DB }, async () => {
  const alice = await user('alice_r');
  const bob = await user('bob_r');
  await alice.e2ee.revokeThisDevice(); // the harness's own device: the laptop below is Alice's only one
  const laptop = deviceOf(alice, 'sign-in-1');
  await laptop.init();
  const { chat } = await bob.form('/api/chats/create', { name_ct: 'c3RhbmRz' + 'A'.repeat(40), is_group: '1', e2ee: '1' });
  await bob.e2ee.createGroup(chat.id);
  await alice.form('/api/chats/join', { chat_code: chat.join_code });
  await bob.e2ee.approveJoinRequests(chat.id);
  assert.equal((await laptop.sync(chat.id)).status, 'joined');

  // Someone holding Alice's session and password mints a device for her and self-joins with it
  const ghost = deviceOf(alice, 'ghost');
  await ghost.init();
  assert.equal((await ghost.sync(chat.id)).status, 'joined');

  const seen = await laptop.sync(chat.id);
  assert.equal(seen.status, 'replaced');
  assert.ok(events(seen).some((line) => /^This device was replaced in this chat by device #\d+/.test(line)));
  assert.equal((await laptop.sync(chat.id)).status, 'replaced'); // never rejoins from the poll loop

  await laptop.rejoin(chat.id); // "This was me": rejoin, which takes the ghost's place
  assert.equal((await laptop.sync(chat.id)).status, 'joined');
  await bob.e2ee.send(chat.id, 'after');
  assert.ok(texts(await laptop.sync(chat.id)).includes('after'));
});

test('a device replaced after you signed in elsewhere rejoins by itself, and keeps a line saying so', { skip: !DB }, async () => {
  const alice = await user('alice_l');
  const bob = await user('bob_l');
  let mark = 'sign-in-1';
  await alice.e2ee.revokeThisDevice();
  const laptop = createE2EEClient({ api: createApi(alice.http), store: createMemoryStore(), signInMark: () => mark,
    accountSecret: secretOf(alice) });
  await laptop.init();
  const { chat } = await bob.form('/api/chats/create', { name_ct: 'c3RhbmRz' + 'A'.repeat(40), is_group: '1', e2ee: '1' });
  await bob.e2ee.createGroup(chat.id);
  await alice.form('/api/chats/join', { chat_code: chat.join_code });
  await bob.e2ee.approveJoinRequests(chat.id);
  await laptop.sync(chat.id);

  const phone = deviceOf(alice, 'phone-sign-in');
  await phone.init();
  assert.equal((await phone.sync(chat.id)).status, 'joined');

  mark = 'sign-in-2'; // Alice signed back in on the laptop
  await laptop.init();
  const back = await laptop.sync(chat.id);
  assert.equal(back.status, 'joined');
  assert.ok(events(back).some((line) => /^This device was replaced in this chat by device #\d+/.test(line)));
});
