// A member's new device joins their chats by itself (MLS external commit), replacing their previous device, with no
// other device online. Nobody else can use this door: not a newcomer, not a forged device, not to remove someone else.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  decode, defaultKeyPackageEqualityConfig, defaultProposalTypes, encode, joinGroupExternal, mlsMessageDecoder, mlsMessageEncoder,
} from 'ts-mls';

import {
  addMembers, commitPolicy, createChatGroup, decodeIdentity, decodeKeyPackage, deserializeState, encodeIdentity, encryptPayload,
  getSuite, groupInfoFor,
  joinExternal, members, processIncoming, replaceDevices, serializeState,
} from '../src/e2ee/mls.js';
import { CHAT, groupOfThree, makeDevice, makeServer, wire } from './fixtures.mjs';

const fresh = (state, device) => deserializeState(serializeState(state), device.config);

// What a modified client could send: an external commit removing whichever leaf `pick` chooses (or none)
async function rawExternalCommit(groupInfoBytes, device, pick) {
  const { groupInfo } = decode(mlsMessageDecoder, wire(groupInfoBytes));
  const kp = await device.keyPackage();
  const config = { ...device.config, keyPackageEqualityConfig: { ...defaultKeyPackageEqualityConfig, compareKeyPackageToLeafNode: (_, leaf) => !!pick?.(leaf) } };
  // resync false for "remove nobody": ts-mls refuses a resync that matches no leaf
  const { commit } = await joinGroupExternal({
    context: { cipherSuite: await getSuite(), authService: config.authService, clientConfig: config }, groupInfo,
    keyPackage: kp.publicPackage, privateKeys: kp.privatePackage, resync: pick !== null,
  });
  return encode(mlsMessageEncoder, commit);
}
const userOf = (leaf) => decodeIdentity(leaf.credential.identity).userId;

test('a member’s new device joins by itself and replaces their previous one', async () => {
  const { server, alice, bob, carol, aliceState, bobState, carolState } = await groupOfThree();
  const phone = await makeDevice(server, 3, 'carol', 34);
  const joined = await joinExternal(wire(await groupInfoFor(aliceState)), await phone.keyPackage(), phone.config, CHAT, 3);

  const seenByAlice = await processIncoming(fresh(aliceState, alice), wire(joined.commitBytes));
  const seenByBob = await processIncoming(fresh(bobState, bob), wire(joined.commitBytes));
  assert.deepEqual(members(seenByAlice.state).filter((m) => m.userId === 3).map((m) => m.deviceId), [34]);
  assert.equal(seenByAlice.committer.deviceId, 34);
  assert.equal((await processIncoming(fresh(carolState, carol), wire(joined.commitBytes))).removedSelf, true);

  const hello = await encryptPayload(joined.state, { t: 'text', body: 'from my phone' });
  const read = await processIncoming(seenByBob.state, wire(hello.bytes));
  assert.equal(read.payload.body, 'from my phone');
  assert.equal(read.sender.deviceId, 34);
});

test('someone not in the chat can’t join by themselves', async () => {
  const { server, alice, aliceState } = await groupOfThree();
  const dave = await makeDevice(server, 4, 'dave', 44);
  const info = await groupInfoFor(aliceState);
  await assert.rejects(joinExternal(wire(info), await dave.keyPackage(), dave.config, CHAT, 4), /no prior leaf/);
  const sneaky = await rawExternalCommit(info, dave, null);
  await assert.rejects(processIncoming(fresh(aliceState, alice), wire(sneaky)), /policy/);
});

test('a self-join can’t remove someone else’s device', async () => {
  const { server, alice, aliceState } = await groupOfThree();
  const phone = await makeDevice(server, 3, 'carol', 34);
  const grab = await rawExternalCommit(await groupInfoFor(aliceState), phone, (leaf) => userOf(leaf) === 2);
  await assert.rejects(processIncoming(fresh(aliceState, alice), wire(grab)), /same person/);
  // Shield's own policy refuses it too, without ts-mls's check in front of it
  const { external_init: externalInit, remove } = defaultProposalTypes;
  const ask = (removed) => commitPolicy(aliceState, 1)({
    kind: 'commit', senderLeafIndex: undefined, newMemberLeafNode: { credential: { identity: encodeIdentity(phone.identity) } },
    proposals: [{ proposal: { proposalType: externalInit } }, { proposal: { proposalType: remove, remove: { removed } } }],
  });
  const leafOf = (userId) => members(aliceState).find((m) => m.userId === userId).leafIndex;
  assert.equal(ask(leafOf(2)), 'reject');
  assert.equal(ask(leafOf(3)), 'accept');
});

test('a device without a certificate from Shield’s server can’t self-join', async () => {
  const { server, alice, aliceState } = await groupOfThree();
  const fake = await makeDevice(server, 3, 'carol', 34, { forgeCert: true });
  const forged = await rawExternalCommit(await groupInfoFor(aliceState), fake, (leaf) => userOf(leaf) === 3);
  await assert.rejects(processIncoming(fresh(aliceState, alice), wire(forged)));
});

test('a group info from another chat is refused', async () => {
  const { server, aliceState } = await groupOfThree();
  const phone = await makeDevice(server, 3, 'carol', 34);
  await assert.rejects(joinExternal(wire(await groupInfoFor(aliceState)), await phone.keyPackage(), phone.config, CHAT + 1, 3),
    /different chat/);
});

test('re-audit N3: in a community only the owner or that same person adds a member’s new device', async () => {
  const { server, alice, bob, carol, aliceState, bobState, carolState } = await groupOfThree('community');
  const carolPhone = await makeDevice(server, 3, 'carol', 34);
  const kpOf = async () => decodeKeyPackage(wire((await carolPhone.keyPackage()).bytes));
  const carolLeaf = members(aliceState).find((m) => m.deviceId === 33).leafIndex;

  const byBob = await replaceDevices(fresh(bobState, bob), [await kpOf()], [carolLeaf]);
  await assert.rejects(processIncoming(fresh(aliceState, alice), wire(byBob.commitBytes)), /policy/);

  const byOwner = await replaceDevices(fresh(aliceState, alice), [await kpOf()], [carolLeaf]);
  assert.ok(await processIncoming(fresh(bobState, bob), wire(byOwner.commitBytes)));
  const byCarol = await addMembers(fresh(carolState, carol), [await kpOf()]);
  assert.ok(await processIncoming(fresh(bobState, bob), wire(byCarol.commitBytes)));
});

test('re-audit N4: a self-join into a "direct" chat holding a third person is refused', async () => {
  const server = await makeServer();
  const ana = await makeDevice(server, 1, 'ana', 11);
  const ben = await makeDevice(server, 2, 'ben', 22);
  const eve = await makeDevice(server, 5, 'eve', 55);
  let state = await createChatGroup(CHAT, 1, await ana.keyPackage(), ana.config, 'direct', 2);
  const kp = async (d) => decodeKeyPackage(wire((await d.keyPackage()).bytes));
  state = (await addMembers(state, [await kp(ben), await kp(eve)])).state; // honest devices would refuse this add
  const bensPhone = await makeDevice(server, 2, 'ben', 23);
  await assert.rejects(joinExternal(wire(await groupInfoFor(state)), await bensPhone.keyPackage(), bensPhone.config, CHAT, 2),
    /only the two friends/);
});
