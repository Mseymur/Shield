// A direct chat between two friends: its MLS group id names both people, and every device refuses anyone else.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  DIRECT, addMembers, createChatGroup, decodeKeyPackage, groupIdFor, joinFromWelcome, members, parseGroupId,
  processIncoming, removeLeaves,
} from '../src/e2ee/mls.js';
import { directGroupId } from '../src/e2ee/friends.js';

import { CHAT, makeDevice, makeServer, wire } from './fixtures.mjs';

const OWNER = 21; // redeemed the code
const PEER = 42; // issued it
const utf8 = new TextDecoder();

async function pair() {
  const server = await makeServer();
  const owner = await makeDevice(server, OWNER, 'owen', 1);
  const peer = await makeDevice(server, PEER, 'pia', 2);
  const carol = await makeDevice(server, 3, 'carol', 3);
  let ownerState = await createChatGroup(CHAT, OWNER, await owner.keyPackage(), owner.config, DIRECT, PEER);
  const peerKp = await peer.keyPackage();
  const added = await addMembers(ownerState, [decodeKeyPackage(wire(peerKp.bytes))]);
  ownerState = added.state;
  const joined = await joinFromWelcome(wire(added.welcomeBytes), peerKp.publicPackage, peerKp.privatePackage,
    peer.config, CHAT);
  return { server, owner, peer, carol, ownerState, peerState: joined.state, joined };
}

test('the group id names both people, in the same text the server and friend proofs use', () => {
  const id = groupIdFor(CHAT, OWNER, DIRECT, PEER);
  assert.equal(utf8.decode(id), directGroupId(CHAT, OWNER, PEER));
  assert.deepEqual(parseGroupId(id), { chatId: CHAT, ownerId: OWNER, kind: DIRECT, peerId: PEER });
  assert.equal(parseGroupId(groupIdFor(CHAT, OWNER, DIRECT, OWNER)), null); // nobody is their own friend
  assert.equal(parseGroupId(new TextEncoder().encode(`shield-chat-${CHAT}-owner-${OWNER}-direct-`)), null);
  assert.deepEqual(parseGroupId(groupIdFor(CHAT, OWNER)), { chatId: CHAT, ownerId: OWNER, kind: 'group', peerId: null });
});

test('the friend joins and both devices see a direct chat of exactly the two of them', async () => {
  const { joined, ownerState, peerState } = await pair();
  assert.equal(joined.kind, DIRECT);
  assert.equal(joined.peerId, PEER);
  for (const state of [ownerState, peerState]) {
    assert.deepEqual(members(state).map((m) => m.userId).sort((a, b) => a - b), [OWNER, PEER]);
  }
});

test('nobody else can be added: the friend refuses such a commit', async () => {
  const { carol, ownerState, peerState } = await pair();
  const carolKp = await carol.keyPackage();
  const sneaky = await addMembers(ownerState, [decodeKeyPackage(wire(carolKp.bytes))]);
  await assert.rejects(processIncoming(peerState, wire(sneaky.commitBytes)), /rejected by policy/);
});

test('a Welcome into a "direct" chat that already holds someone else is refused', async () => {
  const server = await makeServer();
  const owner = await makeDevice(server, OWNER, 'owen', 1);
  const peer = await makeDevice(server, PEER, 'pia', 2);
  const carol = await makeDevice(server, 3, 'carol', 3);
  const state = await createChatGroup(CHAT, OWNER, await owner.keyPackage(), owner.config, DIRECT, PEER);
  const peerKp = await peer.keyPackage();
  const carolKp = await carol.keyPackage();
  // A malicious owner device (or server-built Welcome) slips a third person in alongside the friend
  const added = await addMembers(state, [decodeKeyPackage(wire(peerKp.bytes)), decodeKeyPackage(wire(carolKp.bytes))]);
  await assert.rejects(joinFromWelcome(wire(added.welcomeBytes), peerKp.publicPackage, peerKp.privatePackage,
    peer.config, CHAT), /only the two friends/);
});

test('the friend cannot remove the owner; the owner removes a friend who left (MLS has no self-removal)', async () => {
  const { ownerState, peerState } = await pair();
  const ownerLeaf = members(peerState).find((m) => m.userId === OWNER).leafIndex;
  const kick = await removeLeaves(peerState, [ownerLeaf]);
  await assert.rejects(processIncoming(ownerState, wire(kick.commitBytes)), /rejected by policy/);

  const peerLeaf = members(ownerState).find((m) => m.userId === PEER).leafIndex;
  const gone = await removeLeaves(ownerState, [peerLeaf]);
  const seen = await processIncoming(peerState, wire(gone.commitBytes));
  assert.equal(seen.removedSelf, true);
});

test("a friend's new device may still be added (it's the same person)", async () => {
  const { server, ownerState, peerState } = await pair();
  const peerPhone = await makeDevice(server, PEER, 'pia', 5);
  const phoneKp = await peerPhone.keyPackage();
  const added = await addMembers(ownerState, [decodeKeyPackage(wire(phoneKp.bytes))]);
  const seen = await processIncoming(peerState, wire(added.commitBytes));
  assert.equal(members(seen.state).filter((m) => m.userId === PEER).length, 2);
});
