// "Never lose a chat": what the review of the ts-mls 2 move found (2026-12-23). A real client over a stub server.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { createE2EEClient } from '../src/e2ee/client.js';
import {
  addMembers, deserializeState, epochOf, newRemovalVote, processIncoming, removeByVote, serializeState, signRemovalVote, toB64,
} from '../src/e2ee/mls.js';
import { createMemoryStore } from '../src/e2ee/store.js';
import { CHAT, groupOfThree, makeDevice, OWNER, wire } from './fixtures.mjs';

const DAY_MS = 86400_000;

function stubServer(server, epoch) {
  const messages = [];
  const stub = {
    epoch, messages, postCommit: null,
    land: (commit) => {
      messages.push({ id: messages.length + 1, kind: 'commit', data: commit, created_at: new Date().toISOString() });
      stub.epoch += 1;
      return { id: messages.length };
    },
  };
  stub.api = {
    serverKey: async () => ({ public_key: toB64(server.publicKey) }), keyPackageCount: async () => ({ count: 1000 }),
    welcomes: async () => ({ welcomes: [] }), messages: async (_, after) => ({ messages: messages.filter((m) => m.id > after) }),
    postCommit: async (_, { epoch: from, commit }) => {
      if (stub.postCommit) return stub.postCommit(commit);
      if (from !== stub.epoch) throw Object.assign(new Error('stale'), { status: 409 });
      return stub.land(commit);
    },
    publishGroupInfo: async () => {}, groupInfo: async () => { throw Object.assign(new Error('none'), { status: 404 }); },
    departures: async () => ({ departures: [], member_ids: null }), joinRequests: async () => ({ requests: [] }),
  };
  return stub;
}

async function open(stub, device, state, extra = {}) {
  const store = createMemoryStore();
  const { deviceId, ...identity } = device.identity;
  await store.put('serverKey', (await stub.api.serverKey()).public_key);
  await store.put('device', { ...identity, id: deviceId, sigPub: device.sig.publicKey, sigPriv: device.sig.signKey });
  await store.saveSync(CHAT, { state: serializeState(state), lastId: 0, skipIds: [], ownerId: OWNER, lastSelfUpdate: Date.now(), ...extra });
  const client = createE2EEClient({ api: stub.api, store });
  await client.init();
  return { client, group: () => store.getGroup(CHAT), makeDue: async () => store.saveSync(CHAT, { ...await store.getGroup(CHAT), lastSelfUpdate: null }) };
}

test('a device away for weeks reads an add made in time, though that person’s key package has expired since', async (t) => {
  const { server, bob, aliceState, bobState } = await groupOfThree('community');
  const dave = await makeDevice(server, 4, 'dave', 44);
  const keyPackage = (await dave.keyPackage()).publicPackage;
  const start = Date.now();
  t.mock.timers.enable({ apis: ['Date'], now: start + 40 * DAY_MS });
  const add = await addMembers(aliceState, [keyPackage]); // the server hands packages out for 50 days
  t.mock.timers.setTime(start + 62 * DAY_MS); // and they last 60
  const read = await processIncoming(deserializeState(serializeState(bobState), bob.config), wire(add.commitBytes));
  assert.equal(epochOf(read.state), epochOf(add.state));
  await assert.rejects(addMembers(aliceState, [keyPackage]), /Lifetime/i, 'adding someone with an expired one is still refused');
});

test('refusing a removal vote used before leaves this device’s keys untouched', async () => {
  const { server, alice, bob, aliceState, bobState } = await groupOfThree();
  const vote = newRemovalVote(bobState, 3, Date.now() + DAY_MS);
  const signatures = await Promise.all([[alice, aliceState], [bob, bobState]].map(async ([device, state]) => (
    { userId: device.identity.userId, deviceId: device.identity.deviceId, sig: await signRemovalVote(state, vote, device.sig.signKey) })));
  const replay = await removeByVote(deserializeState(serializeState(bobState), bob.config), { vote, signatures });
  const stub = stubServer(server, epochOf(aliceState));
  stub.land(toB64(replay.commitBytes));
  const me = await open(stub, alice, aliceState, { usedVotes: [vote.id] });
  await me.client.sync(CHAT);
  const group = await me.group();
  assert.match(group.broken, /already used/);
  const kept = deserializeState(group.state, alice.config);
  const isZero = (bytes) => bytes.every((byte) => byte === 0);
  assert.equal(isZero(kept.keySchedule.initSecret), false);
  const secrets = Object.values(kept.secretTree.intermediateNodes);
  assert.ok(secrets.length > 0 && !secrets.some(isZero), 'the tree every message key comes from');
});

test('a commit that lands after its connection dropped is recognised, even once a later one was sent and refused', async () => {
  const { server, alice, aliceState } = await groupOfThree();
  const stub = stubServer(server, epochOf(aliceState));
  const me = await open(stub, alice, aliceState);
  await me.makeDue();
  let first;
  stub.postCommit = async (commit) => { first = commit; throw new Error('connection dropped'); };
  await me.client.sync(CHAT);
  assert.equal((await me.group()).pendingCommit.commit, first);

  stub.postCommit = async () => { // the first arrives while the second is on its way
    stub.postCommit = null;
    stub.land(first);
    throw Object.assign(new Error('stale'), { status: 409 });
  };
  await me.client.sync(CHAT);
  await me.client.sync(CHAT);
  const group = await me.group();
  assert.equal(group.broken ?? null, null);
  assert.equal(epochOf(deserializeState(group.state, alice.config)), stub.epoch);
});

test('a server that never answers doesn’t make the saved chat grow without end', async () => {
  const { server, alice, aliceState } = await groupOfThree();
  const stub = stubServer(server, epochOf(aliceState));
  const me = await open(stub, alice, aliceState);
  stub.postCommit = async () => { throw new Error('connection dropped'); };
  for (let i = 0; i < 5; i += 1) {
    await me.makeDue();
    await me.client.sync(CHAT);
  }
  const { pendingCommit } = await me.group();
  assert.equal(pendingCommit.earlier.length, 2);
  assert.ok(pendingCommit.earlier.every((own) => !own.earlier));
});
