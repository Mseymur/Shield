// "Not found" can come from anything between this device and Shield (a proxy, a bad deploy, a missing route). Only
// Shield's own code for "I don't know this device / chat" may change what the device keeps, and even then never erases
// chats the server hasn't confirmed as gone.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { createE2EEClient } from '../src/e2ee/client.js';
import { NO_BACKUP, NO_CHAT, UNKNOWN_DEVICE } from '../src/e2ee/codes.js';
import { serializeState, toB64 } from '../src/e2ee/mls.js';
import { createMemoryStore } from '../src/e2ee/store.js';
import { CHAT, groupOfThree, OWNER } from './fixtures.mjs';

const notFound = (data) => Object.assign(new Error('Not found'), { status: 404, data });
// What apiFetch and api.js make of an HTML page and of Shield's own answer to an unknown route
const WRONG_404S = [{}, { error: 'Not found' }];

async function deviceWithHistory(apiOverrides = {}) {
  const { server, bob, bobState } = await groupOfThree();
  const store = createMemoryStore();
  const { deviceId, ...identity } = bob.identity;
  await store.put('serverKey', toB64(server.publicKey));
  await store.put('device', { ...identity, id: deviceId, sigPub: bob.sig.publicKey, sigPriv: bob.sig.signKey });
  await store.putKeyPackageSecrets([{ id: 1, secret: { pub: '', priv: '' } }]);
  await store.saveSync(CHAT, { state: serializeState(bobState), lastId: 5, skipIds: [], ownerId: OWNER, createdAt: 1 },
    [{ id: 5, body: 'years of chat', at: new Date().toISOString() }]);
  const registered = [];
  const api = {
    serverKey: async () => ({ public_key: toB64(server.publicKey) }),
    keyPackageCount: async () => ({ count: 1000 }), uploadKeyPackages: async (_, packages) => ({ ids: packages.map((p, i) => 100 + i) }),
    registerDevice: async (key) => {
      registered.push(key);
      return { device_id: 99, user_id: identity.userId, username: identity.username, certificate: 'c' };
    },
    ...apiOverrides,
  };
  const client = createE2EEClient({ api, store });
  return { client, store, registered, history: async () => (await store.getMessages(CHAT)).map((m) => m.body) };
}

test('a 404 that isn’t Shield’s own word about the device changes nothing here', async () => {
  for (const data of WRONG_404S) {
    const me = await deviceWithHistory({ keyPackageCount: async () => { throw notFound(data); } });
    const before = await me.store.get('device');
    await assert.rejects(me.client.init(), /Not found/);
    assert.deepEqual(await me.history(), ['years of chat']);
    assert.equal(await me.store.get('device'), before);
    assert.deepEqual(me.registered, []);
  }
});

test('a device the server really forgot enrols again and keeps its messages, waiting to rejoin', async () => {
  const me = await deviceWithHistory({
    keyPackageCount: async (id) => { if (id !== 99) throw notFound({ code: UNKNOWN_DEVICE }); return { count: 1000 }; },
  });
  await me.client.init();
  assert.equal(me.registered.length, 1);
  assert.equal((await me.store.get('device')).id, 99);
  assert.deepEqual(await me.history(), ['years of chat']);
  const group = await me.store.getGroup(CHAT);
  assert.equal(group.removed, true, 'the old device’s keys are out of use');
  assert.equal(await me.store.getKeyPackageSecret(1), undefined, 'and so are its key packages');
});

test('a chat missing from the list goes only when Shield itself says it’s gone', async () => {
  let answer = {};
  const me = await deviceWithHistory({ messages: async () => { throw notFound(answer); } });
  await me.client.init();
  for (const data of WRONG_404S) {
    answer = data;
    await me.client.forgetChatsNotIn([], Date.now());
    assert.deepEqual(await me.history(), ['years of chat']);
  }
  answer = { code: NO_CHAT };
  await me.client.forgetChatsNotIn([], Date.now());
  assert.deepEqual(await me.history(), []);
});

test('a wrong 404 never reads as "you have no backup"', async () => {
  let answer = {};
  const me = await deviceWithHistory({ backupInfo: async () => { throw notFound(answer); } });
  await me.client.init();
  await assert.rejects(me.client.backupStatus(), /Not found/);
  answer = { code: NO_BACKUP };
  assert.equal((await me.client.backupStatus()).updatedAt, null);
});

test('asking only for new messages still looks after the group now and then', async (t) => {
  let looked = 0;
  const me = await deviceWithHistory({
    welcomes: async () => { looked += 1; return { welcomes: [] }; }, messages: async () => ({ messages: [], erased_user_ids: [] }),
    departures: async () => ({ departed: [], member_ids: null }), joinRequests: async () => ({ requests: [] }),
  });
  await me.client.init();
  const start = Date.now();
  t.mock.timers.enable({ apis: ['Date'], now: start });
  for (const minutes of [0, 1, 4, 6, 7]) {
    t.mock.timers.setTime(start + minutes * 60_000);
    await me.client.sync(CHAT, { messagesOnly: true }).catch((error) => assert.fail(error));
  }
  assert.equal(looked, 2);
});
