// A server whose database was put back from a backup gives out numbers it already gave out: messages a device kept
// must not be written over by new ones. (The whole path, with a real restore, was run by hand.)
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { createEffects } from '../src/e2ee/effects.js';
import { createMemoryStore } from '../src/e2ee/store.js';

const CHAT = 7;
const texts = async (store) => (await store.getMessages(CHAT)).map((m) => m.body);
const say = (id, body) => ({ id, body });

async function comeBackAt(store, at) {
  const { movedAside } = createEffects({ store, device: () => ({ userId: 1 }) });
  const { records, left } = await movedAside(CHAT, at, [say(at, `back at ${at}`)]);
  await store.saveSync(CHAT, {}, records, left);
}

test('kept messages stay, in order, when the server’s numbers start again below them, twice over', async () => {
  const store = createMemoryStore();
  await store.saveSync(CHAT, {}, [say(5, 'a'), say(8, 'b'), say(9, 'c'), say(10, 'd')]);
  await comeBackAt(store, 7);
  await store.saveSync(CHAT, {}, [say(8, 'new 1'), say(9, 'new 2')]);
  assert.deepEqual(await texts(store), ['a', 'b', 'c', 'd', 'back at 7', 'new 1', 'new 2']);
  await comeBackAt(store, 7);
  await store.saveSync(CHAT, {}, [say(8, 'newer')]);
  assert.deepEqual(await texts(store), ['a', 'b', 'c', 'd', 'back at 7', 'new 1', 'new 2', 'back at 7', 'newer']);
});

test('nothing moves on a server that only counts up', async () => {
  const store = createMemoryStore();
  await store.saveSync(CHAT, {}, [say(5, 'a'), say(8, 'b')]);
  await comeBackAt(store, 12);
  assert.deepEqual((await store.getMessages(CHAT)).map((m) => m.id), [5, 8, 12]);
});

test('a device the restored server still knows: what it sends next writes over nothing', async () => {
  const store = createMemoryStore();
  await store.saveSync(CHAT, { lastId: 6, skipIds: [8] }, [say(5, 'a'), say(6, 'b'), say(8, 'c')]);
  const { makeRoom } = createEffects({ store, device: () => ({ userId: 1 }) });
  const group = await makeRoom(CHAT, 5);
  assert.deepEqual([group.lastId, group.skipIds], [5, []]);
  await store.saveSync(CHAT, group, [say(5, 'new')]);
  assert.deepEqual(await texts(store), ['a', 'b', 'c', 'new']);
  assert.equal(await makeRoom(CHAT, 9).then((g) => g.lastId), 5, 'numbers that go up change nothing');
});
