// Chats saved by Shield while it ran on ts-mls 1.6.4 must open in this version. ts-mls-1-states.json was written by
// that code (commit 8563d5e) for two made-up people: the keys in it protect nothing.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import { createE2EEClient } from '../src/e2ee/client.js';
import {
  deserializeState, encryptPayload, epochOf, fromB64, makeClientConfig, processIncoming, selfUpdate, serializeState, upgradeState,
} from '../src/e2ee/mls.js';
import { createMemoryStore } from '../src/e2ee/store.js';

const old = JSON.parse(readFileSync(new URL('./ts-mls-1-states.json', import.meta.url)));
const config = makeClientConfig(fromB64(old.serverKey));
const opened = async (state) => deserializeState(await upgradeState(fromB64(state)), config);
const A_YEAR_MS = 366 * 86400_000;

test('a saved 1.6.4 chat converts and carries on: waiting messages, the previous epoch, new messages, new keys', async (t) => {
  assert.throws(() => deserializeState(fromB64(old.aliceState), config)); // why it needs converting at all
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() + A_YEAR_MS }); // someone who comes back much later
  let alice = await opened(old.aliceState);
  let bob = await opened(old.bobState);
  const late = await processIncoming(alice, fromB64(old.late));
  assert.equal(late.payload.body, 'sent just before the key change');
  const waiting = await processIncoming(late.state, fromB64(old.waiting));
  assert.equal(waiting.payload.body, 'waiting for the new version');
  assert.equal(waiting.sender.username, 'bob');
  alice = waiting.state;

  const hello = await encryptPayload(alice, { t: 'text', body: 'hello' });
  bob = (await processIncoming(bob, hello.bytes)).state;
  const fresh = await selfUpdate(bob);
  alice = (await processIncoming(hello.state, fresh.commitBytes)).state;
  assert.equal(epochOf(alice), epochOf(fresh.state));
  const reply = await encryptPayload(fresh.state, { t: 'text', body: 'back' });
  assert.equal((await processIncoming(alice, reply.bytes)).payload.body, 'back');
});

test('a state this version wrote is left exactly as it is, and an unreadable one is refused', async () => {
  const current = serializeState(await opened(old.aliceState));
  assert.equal(await upgradeState(current), current);
  await assert.rejects(upgradeState(fromB64(old.aliceState).slice(0, -1)));
});

// The store as the old version left it, opened by this version's client; the server is a stub
async function startWith(group) {
  const store = createMemoryStore();
  const { sigPub, sigPriv, deviceId, ...rest } = old.alice;
  await store.put('serverKey', old.serverKey);
  await store.put('device', { ...rest, id: deviceId, sigPub: fromB64(sigPub), sigPriv: fromB64(sigPriv) });
  await store.saveSync(old.chatId, group);
  const api = { serverKey: async () => ({ public_key: old.serverKey }), keyPackageCount: async () => ({ count: 1000 }) };
  const client = createE2EEClient({ api, store });
  await client.init();
  return store;
}
const savedGroup = () => ({ state: fromB64(old.aliceState), lastId: 5, skipIds: [], ownerId: 1, lastSelfUpdate: Date.now() });

test('starting the app converts what it saved, with a commit still under way, and asks for fresh keys', async () => {
  const store = await startWith({ ...savedGroup(), pendingCommit: { fromEpoch: 2, commit: old.pendingCommit, state: fromB64(old.pendingState) } });
  const group = await store.getGroup(old.chatId);
  const before = epochOf(deserializeState(group.state, config));
  assert.equal(epochOf(deserializeState(group.pendingCommit.state, config)), before + 1);
  assert.equal(group.lastSelfUpdate, null); // that commit republishes the group info in this version's format
  assert.equal(group.lastId, 5);
});

test('one unreadable chat is left alone and doesn’t stop the app from starting', async () => {
  const store = await startWith({ ...savedGroup(), state: Uint8Array.of(1, 2, 3) });
  assert.deepEqual([...(await store.getGroup(old.chatId)).state], [1, 2, 3]);
});

test('a pending commit nothing reads is dropped, and the chat itself still converts', async () => {
  const store = await startWith({ ...savedGroup(), pendingCommit: { fromEpoch: 2, commit: 'AA==', state: Uint8Array.of(1, 2, 3) } });
  const group = await store.getGroup(old.chatId);
  assert.ok(epochOf(deserializeState(group.state, config)) > 0);
  assert.equal(group.pendingCommit, null);
});

test('a converted chat never sends a commit with a key 1.6.4 may have used', async () => {
  const generation = (state) => {
    const own = state.secretTree.leafNodes[state.privatePath.leafIndex * 2] ?? state.secretTree.leafNodes[state.privatePath.leafIndex];
    return own?.handshake.generation ?? 0;
  };
  const plain = deserializeState(await upgradeState(fromB64(old.aliceState)), config);
  const moved = deserializeState(await upgradeState(fromB64(old.aliceState), config), config);
  assert.equal(epochOf(moved), epochOf(plain));
  assert.equal(generation(moved), generation(plain) + 1);
});
