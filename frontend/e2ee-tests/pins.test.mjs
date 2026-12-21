// Account keys phase 2 (docs/security/account-keys.md): members pin each person's account key and refuse any device of
// theirs it didn't sign, however that device arrives (added, joined by itself, or in a Welcome). Safety numbers follow
// account keys, so they don't change when someone switches devices.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { newAccountKey } from '../src/e2ee/accountKey.js';
import {
  accountKeysIn, addMembers, assertAccountKeys, createChatGroup, decodeKeyPackage, deserializeState, groupInfoFor, joinExternal, members,
  processIncoming, safetyNumber, serializeState, toB64,
} from '../src/e2ee/mls.js';
import { CHAT, join, makeDevice, makeServer, wire } from './fixtures.mjs';

const fresh = (state, device) => deserializeState(serializeState(state), device.config);
const kpOf = async (device) => decodeKeyPackage(wire((await device.keyPackage()).bytes));

async function signedPair() {
  const server = await makeServer();
  const aliceKey = newAccountKey();
  const bobKey = newAccountKey();
  const alice = await makeDevice(server, 1, 'alice', 11, { account: aliceKey });
  const bob = await makeDevice(server, 2, 'bob', 22, { account: bobKey });
  let aliceState = await createChatGroup(CHAT, 1, await alice.keyPackage(), alice.config);
  const bobKp = await bob.keyPackage();
  const add = await addMembers(aliceState, [decodeKeyPackage(wire(bobKp.bytes))]);
  aliceState = add.state;
  const bobState = await join(bob, bobKp, add.welcomeBytes);
  const pins = accountKeysIn(aliceState);
  return { server, alice, bob, aliceKey, bobKey, aliceState, bobState, pins };
}

test('the account keys in a group are read from its signed tree', async () => {
  const { pins, aliceKey, bobKey } = await signedPair();
  assert.deepEqual(pins, { 1: toB64(aliceKey.publicKey), 2: toB64(bobKey.publicKey) });
});

test('a device the server made up for a pinned person is refused, signed by another key or not at all', async () => {
  const { server, alice, bob, aliceState, bobState, pins } = await signedPair();
  for (const options of [{ account: null }, { account: newAccountKey() }]) { // unsigned, or signed by another key
    const fake = await makeDevice(server, 2, 'bob', 23, options);
    const swap = await joinExternal(wire(await groupInfoFor(aliceState)), await fake.keyPackage(), fake.config, CHAT, 2);
    await assert.rejects(processIncoming(fresh(aliceState, alice), wire(swap.commitBytes), pins));
    await assert.rejects(async () => {
      const added = await addMembers(fresh(bobState, bob), [await kpOf(fake)]); // an honest adder won't even build it
      await processIncoming(fresh(aliceState, alice), wire(added.commitBytes), pins);
    });
  }
});

test('the real person’s new device, signed by their account key, is accepted', async () => {
  const { server, alice, aliceState, bobKey, pins } = await signedPair();
  const phone = await makeDevice(server, 2, 'bob', 23, { account: bobKey });
  const swap = await joinExternal(wire(await groupInfoFor(aliceState)), await phone.keyPackage(), phone.config, CHAT, 2, pins);
  const seen = await processIncoming(fresh(aliceState, alice), wire(swap.commitBytes), pins);
  assert.deepEqual(members(seen.state).filter((m) => m.userId === 2).map((m) => m.deviceId), [23]);
});

test('joining a group whose tree disagrees with what this device already pinned is refused', async () => {
  const { server, aliceState, pins } = await signedPair();
  const otherBob = { ...pins, 2: toB64(newAccountKey().publicKey) };
  const phone = await makeDevice(server, 1, 'alice', 12, { account: newAccountKey() });
  await assert.rejects(joinExternal(wire(await groupInfoFor(aliceState)), await phone.keyPackage(), phone.config, CHAT, 1, otherBob),
    /account key/);
});

test('safety numbers follow account keys: the same before and after someone switches devices', async () => {
  const { server, alice, aliceState, bobKey, pins } = await signedPair();
  const before = await safetyNumber(aliceState, 1, 2);
  const phone = await makeDevice(server, 2, 'bob', 23, { account: bobKey });
  const swap = await joinExternal(wire(await groupInfoFor(aliceState)), await phone.keyPackage(), phone.config, CHAT, 2, pins);
  const after = (await processIncoming(fresh(aliceState, alice), wire(swap.commitBytes), pins)).state;
  assert.equal(await safetyNumber(after, 1, 2), before);
});

test('a key is pinned without asking only from a tree joined whole, a newcomer, or the same device re-entering', async () => {
  const { pinnableKeys } = await import('../src/e2ee/mls.js');
  const server = await makeServer();
  const aliceKey = newAccountKey();
  const alice = await makeDevice(server, 1, 'alice', 11, { account: aliceKey });
  const bobKey = newAccountKey();
  const oldBob = await makeDevice(server, 2, 'bob', 22, { account: bobKey }); // Alice's device hasn't pinned Bob
  let state = await createChatGroup(CHAT, 1, await alice.keyPackage(), alice.config);
  state = (await addMembers(state, [await kpOf(oldBob)])).state;

  // The server makes a "Bob" with a key of its own and swaps it in: not pinned, only held back for a person's decision
  const fakeKey = newAccountKey();
  const fake = await makeDevice(server, 2, 'bob', 23, { account: fakeKey });
  const swap = await joinExternal(wire(await groupInfoFor(state)), await fake.keyPackage(), fake.config, CHAT, 2);
  const swapped = (await processIncoming(fresh(state, alice), wire(swap.commitBytes))).state;
  assert.deepEqual(pinnableKeys(swapped, state), { pin: { 1: toB64(aliceKey.publicKey) }, defer: { 2: toB64(fakeKey.publicKey) } });

  // A tree joined whole, and someone new: pinned
  assert.deepEqual(pinnableKeys(swapped, null).pin, { 1: toB64(aliceKey.publicKey), 2: toB64(fakeKey.publicKey) });
  const carolKey = newAccountKey();
  const carol = await makeDevice(server, 3, 'carol', 33, { account: carolKey });
  const withCarol = (await addMembers(fresh(state, alice), [await kpOf(carol)])).state;
  assert.equal(pinnableKeys(withCarol, state).pin[3], toB64(carolKey.publicKey));

  // Bob's own device re-entering (same device, same key, e.g. after it was replaced): pinned
  const reentry = await joinExternal(wire(await groupInfoFor(state)), await oldBob.keyPackage(), oldBob.config, CHAT, 2);
  const reentered = (await processIncoming(fresh(state, alice), wire(reentry.commitBytes))).state;
  assert.equal(pinnableKeys(reentered, state).pin[2], toB64(bobKey.publicKey));
});
