// Shield's local store is encrypted at rest (docs/security/local-store.md): every record sealed with a data key that
// the Mac's Keychain or the person's password keeps, bound to its place in the store.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { LOCAL_KEY_UNAVAILABLE, LOCAL_KEY_WRONG, changeLocalKeyMode, localKeyMode, openLocalKey } from '../src/e2ee/localKey.js';
import { importDataKey, newDataKeyBytes, open, seal } from '../src/e2ee/sealing.js';
import { LOCAL_KEY_CHANGED, createMemoryStore, createSealedStore } from '../src/e2ee/store.js';

const SECRET = 'meet at the old bridge';
const visible = async (inner) => JSON.stringify(await inner.dump(), (k, v) => (v instanceof Uint8Array ? new TextDecoder().decode(v) : v));
const newKey = () => importDataKey(newDataKeyBytes());

test('a sealed record opens only with its key, at its own place, untouched', async () => {
  const key = await newKey();
  const box = await seal(key, 'kv', 'device', { sigPriv: new Uint8Array([1, 2, 3]), name: 'alice' });
  assert.deepEqual(await open(key, 'kv', 'device', box), { sigPriv: new Uint8Array([1, 2, 3]), name: 'alice' });
  await assert.rejects(open(key, 'kv', 'serverKey', box), /doesn’t open/); // moved to another key
  await assert.rejects(open(key, 'groups', 'device', box), /doesn’t open/); // moved to another store
  await assert.rejects(open(await newKey(), 'kv', 'device', box), /doesn’t open/);
  box.ct[0] ^= 1;
  await assert.rejects(open(key, 'kv', 'device', box), /doesn’t open/);
  await assert.rejects(seal(key, 'kv', 'x', { key: new Map() }), /Can’t keep a Map/);
  // Data that looks like the codec's own tags stays data
  const tricky = { body: { $u8: 'AAAA' }, nested: [{ $esc: 1, $u8: 'x' }], gone: undefined };
  assert.deepEqual(await open(key, 'kv', 't', await seal(key, 'kv', 't', tricky)), { body: { $u8: 'AAAA' }, nested: [{ $esc: 1, $u8: 'x' }] });
  assert.equal(await open(key, 'kv', 'u', await seal(key, 'kv', 'u', undefined)), null);
});

test('nothing readable reaches the store underneath: messages, group state, keys', async () => {
  const inner = createMemoryStore();
  const store = createSealedStore(inner, newKey());
  await store.put('device', { sigPriv: new Uint8Array(32).fill(7), username: 'alice' });
  await store.saveSync(5, { lastId: 9, state: new Uint8Array([4, 5]) }, [{ id: 9, body: SECRET, sender: 'bob' }]);
  assert.deepEqual(await store.getMessages(5), [{ id: 9, body: SECRET, sender: 'bob', chatId: 5 }]);
  assert.deepEqual((await store.getGroup(5)).state, new Uint8Array([4, 5]));
  assert.equal((await store.get('device')).username, 'alice');
  const raw = await visible(inner);
  for (const leak of [SECRET, 'alice', 'bob']) assert.ok(!raw.includes(leak), leak);
});

test('a store from before sealing is sealed in place on first open, history kept', async () => {
  const inner = createMemoryStore();
  await inner.put('device', { username: 'alice', sigPriv: new Uint8Array([9]) });
  await inner.put('backup-key', await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt']));
  await inner.saveSync(3, { lastId: 4 }, [{ id: 4, body: SECRET }]);
  const { key, mode } = await openLocalKey(inner, { userId: 1 });
  assert.equal(mode, 'plain'); // no Keychain in a plain browser (or here)
  const store = createSealedStore(inner, key);
  assert.deepEqual((await store.getMessages(3)).map((m) => m.body), [SECRET]);
  assert.equal((await store.get('device')).username, 'alice');
  assert.equal(await store.get('backup-key'), null); // an old-style backup key can't be sealed: it asks for a new one
  assert.equal(await store.get('backup-rekey'), true);
  assert.ok(!(await visible(inner)).includes(SECRET));
  assert.equal((await openLocalKey(inner, { userId: 1 })).mode, 'plain'); // and the next open finds the same key
});

test('on the Mac the key sits in the Keychain; if the Keychain won’t open it, nothing is replaced', async () => {
  const vault = new Map();
  let broken = false;
  globalThis.shieldKeychain = {
    seal: async (b64) => { const id = `kc${vault.size}`; vault.set(id, b64); return id; },
    open: async (id) => (broken ? null : vault.get(id) ?? null),
  };
  try {
    const inner = createMemoryStore();
    const first = await openLocalKey(inner, { userId: 1 });
    assert.equal(first.mode, 'keychain');
    await createSealedStore(inner, first.key).put('device', { username: 'alice' });
    assert.ok(!(await visible(inner)).includes(Buffer.from(vault.values().next().value, 'base64').toString('latin1')));
    broken = true;
    await assert.rejects(openLocalKey(inner, { userId: 1 }), (error) => error.code === LOCAL_KEY_UNAVAILABLE);
    broken = false;
    assert.equal((await createSealedStore(inner, (await openLocalKey(inner, { userId: 1 })).key).get('device')).username, 'alice');
  } finally {
    delete globalThis.shieldKeychain;
  }
});

test('with the password chosen, Shield stays locked until it is typed, and the old key opens nothing new', async () => {
  const inner = createMemoryStore();
  const accountSecret = crypto.getRandomValues(new Uint8Array(32));
  const before = (await openLocalKey(inner, { userId: 1 })).key;
  await createSealedStore(inner, before).saveSync(2, { lastId: 1 }, [{ id: 1, body: SECRET }]);

  const switched = await changeLocalKeyMode(inner, { mode: 'password', userId: 1, accountSecret });
  assert.equal(switched.mode, 'password');
  assert.equal(await localKeyMode(inner), 'password');
  assert.deepEqual(await openLocalKey(inner, { userId: 1 }), { locked: true, mode: 'password' });
  await assert.rejects(openLocalKey(inner, { userId: 1, accountSecret: new Uint8Array(32) }), (error) => error.code === LOCAL_KEY_WRONG);
  await assert.rejects(openLocalKey(inner, { userId: 2, accountSecret }), (error) => error.code === LOCAL_KEY_WRONG); // another account
  const { key } = await openLocalKey(inner, { userId: 1, accountSecret });
  assert.deepEqual((await createSealedStore(inner, key).getMessages(2)).map((m) => m.body), [SECRET]);
  await assert.rejects(createSealedStore(inner, before).getMessages(2), /doesn’t open/);
  assert.ok(!JSON.stringify(await inner.get('local-key')).includes('plain'));
});

test('a switch cut short by the app quitting finishes on the next open', async () => {
  const inner = createMemoryStore();
  const accountSecret = crypto.getRandomValues(new Uint8Array(32));
  await createSealedStore(inner, (await openLocalKey(inner, { userId: 1 })).key).saveSync(2, { lastId: 1 }, [{ id: 1, body: SECRET }]);
  const load = inner.load;
  inner.load = async () => { throw new Error('quit'); };
  await assert.rejects(changeLocalKeyMode(inner, { mode: 'password', userId: 1, accountSecret }), /quit/);
  inner.load = load;
  assert.deepEqual(await openLocalKey(inner, { userId: 1 }), { locked: true, mode: 'password' });
  const { key } = await openLocalKey(inner, { userId: 1, accountSecret });
  assert.deepEqual((await createSealedStore(inner, key).getMessages(2)).map((m) => m.body), [SECRET]);
});

test('two tabs opening a new store at once end up with one key, not two', async () => {
  const inner = createMemoryStore();
  const [a, b] = await Promise.all([openLocalKey(inner, { userId: 1 }), openLocalKey(inner, { userId: 1 })]);
  await createSealedStore(inner, a.key, { gen: a.gen }).put('device', { username: 'alice' });
  assert.equal((await createSealedStore(inner, b.key, { gen: b.gen }).get('device')).username, 'alice');
});

test('a tab still holding the old key after a switch refuses to write, and one bad record doesn’t block a switch', async () => {
  const inner = createMemoryStore();
  const accountSecret = crypto.getRandomValues(new Uint8Array(32));
  const old = await openLocalKey(inner, { userId: 1 });
  const otherTab = createSealedStore(inner, old.key, { gen: old.gen });
  await otherTab.saveSync(2, { lastId: 1 }, [{ id: 1, body: SECRET }]);
  await inner.put('junk', { sealed: 1, iv: new Uint8Array(12), ct: new Uint8Array(40) }); // opens under no key
  const next = await changeLocalKeyMode(inner, { mode: 'password', userId: 1, accountSecret });
  await assert.rejects(otherTab.put('device', { username: 'stale' }), (error) => error.code === LOCAL_KEY_CHANGED);
  const store = createSealedStore(inner, next.key, { gen: next.gen });
  assert.deepEqual((await store.getMessages(2)).map((m) => m.body), [SECRET]);
  assert.equal(await inner.get('junk'), undefined);
});

test('signed in with the password, a new store is locked with it from the start', async () => {
  const inner = createMemoryStore();
  const accountSecret = crypto.getRandomValues(new Uint8Array(32));
  assert.equal((await openLocalKey(inner, { userId: 1, accountSecret })).mode, 'password');
  assert.deepEqual(await openLocalKey(inner, { userId: 1 }), { locked: true, mode: 'password' });
});
