// The device side of friend codes: what each device keeps, sends and checks. Fake api and store; the real server
// is exercised in tests/test_contacts.py and the two-device flow in flow.test.mjs.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { codeHash, directGroupId, friendProof } from '../src/e2ee/friends.js';
import { NOT_WORKING, OWN_CODE, createFriendship } from '../src/e2ee/friendship.js';
import { createMemoryStore } from '../src/e2ee/store.js';

const DAY = 86_400_000;
const isoIn = (ms) => new Date(Date.now() + ms).toISOString();

function fakeServer() {
  const calls = [];
  const state = { codeInfo: null, contacts: [], redeemed: null };
  const api = {
    issueFriendCode: async (hash) => {
      calls.push(['issue', hash]);
      state.codeInfo = { created_at: isoIn(0), expires_at: isoIn(DAY) };
      return { code: state.codeInfo };
    },
    friendCode: async () => ({ code: state.codeInfo }),
    revokeFriendCode: async () => { calls.push(['revoke']); state.codeInfo = null; return {}; },
    redeemFriendCode: async (hash) => {
      calls.push(['redeem', hash]);
      if (!state.redeemed) throw Object.assign(new Error(NOT_WORKING), { status: 400 });
      return state.redeemed;
    },
    setFriendProof: async (peerId, proof) => { calls.push(['proof', peerId, proof]); return {}; },
    previewFriendCode: async (hash) => { calls.push(['preview', hash]); return { peer: { user_id: 9, username: 'alice' } }; },
    contacts: async () => ({ contacts: state.contacts }),
  };
  return { api, calls, state };
}

test('issuing sends only the hash and keeps the code on this device', async () => {
  const { api, calls } = fakeServer();
  const store = createMemoryStore();
  const friends = createFriendship({ api, store, me: () => 7 });
  const { code, expiresAt } = await friends.issue();
  assert.deepEqual(calls, [['issue', await codeHash(code)]]);
  assert.ok(!JSON.stringify(calls).includes(code));
  assert.deepEqual(await friends.current(), { code, expiresAt });
});

test('a code made on another device shows as active but unreadable here', async () => {
  const { api, state } = fakeServer();
  state.codeInfo = { created_at: isoIn(0), expires_at: isoIn(DAY) };
  const friends = createFriendship({ api, store: createMemoryStore(), me: () => 7 });
  assert.deepEqual(await friends.current(), { code: null, expiresAt: state.codeInfo.expires_at });
});

test('no active code means nothing to show, even if this device still keeps one for confirming', async () => {
  const { api } = fakeServer();
  const friends = createFriendship({ api, store: createMemoryStore(), me: () => 7 });
  await friends.issue();
  await friends.revoke();
  assert.equal(await friends.current(), null);
});

test('redeeming sends the hash, then a proof for this exact chat and both people', async () => {
  const { api, calls, state } = fakeServer();
  state.redeemed = { chat: { id: 5, kind: 'direct' }, peer: { user_id: 9, username: 'alice' } };
  const friends = createFriendship({ api, store: createMemoryStore(), me: () => 3 });
  const result = await friends.redeem('abcd-1234-efgh-5678');
  assert.equal(result.chat.id, 5);
  const expected = await friendProof('ABCD1234EFGH5678', directGroupId(5, 3, 9), 3, 9);
  assert.deepEqual(calls, [['redeem', await codeHash('ABCD1234EFGH5678')], ['proof', 9, expected]]);
});

test('previewing sends only the hash and returns whose code it is', async () => {
  const { api, calls } = fakeServer();
  const friends = createFriendship({ api, store: createMemoryStore(), me: () => 3 });
  assert.deepEqual(await friends.preview('abcd 1234 efgh 5678'), { user_id: 9, username: 'alice' });
  assert.deepEqual(calls, [['preview', await codeHash('ABCD1234EFGH5678')]]);
  await assert.rejects(friends.preview('nope'), { message: NOT_WORKING });
});

test('something that is not a code is refused before anything is sent', async () => {
  const { api, calls } = fakeServer();
  const friends = createFriendship({ api, store: createMemoryStore(), me: () => 3 });
  await assert.rejects(friends.redeem('hello'), { message: NOT_WORKING });
  assert.deepEqual(calls, []);
});

test('the issuer confirms a friend only with a matching proof, once, from any code it still keeps', async () => {
  const { api, state } = fakeServer();
  const store = createMemoryStore();
  const issuer = createFriendship({ api, store, me: () => 9 });
  const first = (await issuer.issue()).code;
  await issuer.issue(); // a newer code while the first redemption is still in flight: the first stays confirmable
  state.contacts = [{ user_id: 3, chat_id: 5, proof: await friendProof(first, directGroupId(5, 3, 9), 3, 9) }];
  assert.equal(await issuer.confirm(5, 3), true);
  assert.equal(await issuer.confirm(5, 3), false); // that code is spent on this device now

  state.contacts = [{ user_id: 4, chat_id: 6, proof: await friendProof('WRONGWRONGWRONG1', directGroupId(6, 4, 9), 4, 9) }];
  assert.equal(await issuer.confirm(6, 4), false); // a proof from a code this device never made
  state.contacts = [{ user_id: 3, chat_id: 5, proof: null }];
  assert.equal(await issuer.confirm(5, 3), false); // no proof yet
  assert.equal(await issuer.confirm(77, 3), false); // no such contact
});

test('codes long past their expiry are forgotten', async () => {
  const { api, state } = fakeServer();
  const store = createMemoryStore();
  const issuer = createFriendship({ api, store, me: () => 9 });
  await store.put('friend-codes', [{ code: 'OLDOLDOLDOLDOLD1', expiresAt: new Date(Date.now() - 40 * DAY).toISOString() }]);
  state.contacts = [{ user_id: 3, chat_id: 5, proof: await friendProof('OLDOLDOLDOLDOLD1', directGroupId(5, 3, 9), 3, 9) }];
  assert.equal(await issuer.confirm(5, 3), false);
});

test('your own code is recognised on this device, before anything is sent', async () => {
  const { api, calls } = fakeServer();
  const friends = createFriendship({ api, store: createMemoryStore(), me: () => 7 });
  const { code } = await friends.issue();
  calls.length = 0;
  for (const attempt of [() => friends.preview(code.toLowerCase()), () => friends.redeem(code)]) {
    await assert.rejects(attempt(), { message: OWN_CODE });
  }
  assert.deepEqual(calls, []);
});
