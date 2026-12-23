// Regressions for the independent ts-mls review (2026-10-26): Shield-side findings H1, H2, H3, M1, L1-L3.
// The library-side findings stay out of this repository until the maintainer has the private report.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { defaultCredentialTypes, defaultProposalTypes } from 'ts-mls';

import { signKeyPackage, signLeafNodeKeyPackage } from './internals.mjs';

import {
  addMembers, approvedByEveryone, decodeKeyPackage, deserializeState, encodeApprovals, encodeIdentity, encryptPayload,
  epochOf, getSuite, members, membershipChanges, processIncoming, removeLeaves, replaceDevices, selfUpdate,
  serializeState, signApproval, toB64, commitPolicy,
} from '../src/e2ee/mls.js';
import { groupOfThree, join, makeDevice, wire } from './fixtures.mjs';

const fresh = (state, device) => deserializeState(serializeState(state), device.config);

async function approvalsFor(kp, signers) {
  return Promise.all(signers.map(async ({ device, state }) => ({
    initKey: toB64(kp.initKey), userId: device.identity.userId, deviceId: device.identity.deviceId,
    epoch: Number(epochOf(state)), sig: await signApproval(state, kp, device.sig.signKey),
  })));
}

test('H1: no ratchet secret is kept for skipped messages (forward secrecy)', async () => {
  const { aliceState, bobState } = await groupOfThree();
  let a = aliceState;
  const skipped = await encryptPayload(a, { t: 'text', body: 'never delivered' }); a = skipped.state;
  const later = await encryptPayload(a, { t: 'text', body: 'read' });
  const got = await processIncoming(bobState, wire(later.bytes));
  assert.equal(got.payload.body, 'read');
  assert.deepEqual(got.state.secretTree.leafNodes[0].application.unusedGenerations, {});
});

test('L2: only the previous epoch’s receive keys are kept', async () => {
  let { aliceState } = await groupOfThree();
  for (let i = 0; i < 5; i += 1) aliceState = (await selfUpdate(aliceState)).state;
  assert.ok(aliceState.historicalReceiverData.size <= 1);
});

test('H2: building a commit never damages the state it was built from', async () => {
  const { aliceState, bobState, bob } = await groupOfThree();
  const loaded = fresh(bobState, bob);
  await selfUpdate(loaded); // the server then refuses it (409, 4xx, or a lost response)
  assert.ok(!loaded.keySchedule.initSecret.every((b) => b === 0), 'init_secret must survive');
  const winner = await selfUpdate(aliceState);
  const followed = await processIncoming(fresh(loaded, bob), wire(winner.commitBytes));
  assert.equal(epochOf(followed.state), epochOf(winner.state));
});

test('a refused commit’s encryption key is never used again: the next one is sent from the state after it', async () => {
  const { alice, bob, aliceState, bobState } = await groupOfThree();
  const mine = (state) => state.secretTree.leafNodes[state.privatePath.leafIndex * 2]?.handshake.generation ?? 0;
  const refused = await selfUpdate(bobState);
  const kept = fresh(refused.stateIfRefused, bob);
  assert.equal(epochOf(kept), epochOf(bobState));
  assert.equal(mine(kept), mine(bobState) + 1);
  const retried = await selfUpdate(kept);
  assert.equal(epochOf((await processIncoming(fresh(aliceState, alice), wire(retried.commitBytes))).state), epochOf(retried.state));
  // Someone else's commit for that epoch is still followed from it
  const winner = await selfUpdate(aliceState);
  assert.equal(epochOf((await processIncoming(fresh(refused.stateIfRefused, bob), wire(winner.commitBytes))).state), epochOf(winner.state));
});

test('H3: a second leaf with an existing device id is refused, and every new device shows up', async () => {
  const { server, alice, bob, aliceState, bobState } = await groupOfThree();
  const clone = await makeDevice(server, 3, 'carol', 33); // same person and device id as Carol's real device
  // The honest adder refuses to build it; a modified one's commit would be refused by every receiver the same way
  await assert.rejects(addMembers(fresh(bobState, bob), [decodeKeyPackage(wire((await clone.keyPackage()).bytes))]),
    /appears twice/);

  const laptop = await makeDevice(server, 3, 'carol', 34);
  const add = await addMembers(fresh(bobState, bob), [decodeKeyPackage(wire((await laptop.keyPackage()).bytes))]);
  const view = await processIncoming(fresh(aliceState, alice), wire(add.commitBytes));
  assert.deepEqual(membershipChanges(aliceState, view.state).added.map((m) => m.deviceId), [34]);
});

test('H3: a device can remove itself, but not its owner’s other devices (only the chat owner can)', async () => {
  const { server, aliceState, bobState } = await groupOfThree();
  const laptop = await makeDevice(server, 3, 'carol', 34);
  const kp = await laptop.keyPackage();
  const add = await addMembers(bobState, [decodeKeyPackage(wire(kp.bytes))]);
  const aliceView = await processIncoming(aliceState, wire(add.commitBytes));
  const laptopState = await join(laptop, kp, add.welcomeBytes);
  const realCarol = members(laptopState).find((m) => m.deviceId === 33).leafIndex;
  const kick = await removeLeaves(laptopState, [realCarol]);
  await assert.rejects(processIncoming(aliceView.state, wire(kick.commitBytes)), /policy/);
});

test('M1: approvals given before someone was added and removed can’t bring them back', async () => {
  const { server, alice, bob, carol, aliceState, bobState, carolState } = await groupOfThree();
  const dave = await makeDevice(server, 4, 'dave', 44);
  const kp = decodeKeyPackage(wire((await dave.keyPackage()).bytes));
  const approvals = await approvalsFor(kp, [
    { device: alice, state: aliceState }, { device: bob, state: bobState }, { device: carol, state: carolState }]);
  const add = await addMembers(fresh(bobState, bob), [kp], encodeApprovals(approvals));
  let a = (await processIncoming(fresh(aliceState, alice), wire(add.commitBytes))).state;
  let b = add.state;
  const removal = await removeLeaves(fresh(a, alice), [members(a).find((m) => m.userId === 4).leafIndex]);
  a = removal.state;
  b = (await processIncoming(fresh(b, bob), wire(removal.commitBytes))).state;

  const replay = await addMembers(fresh(b, bob), [kp], encodeApprovals(approvals));
  await assert.rejects(processIncoming(fresh(a, alice), wire(replay.commitBytes)), /policy/);
});

test('M1: an approval from the previous epoch still counts, so one commit in between doesn’t undo everyone’s yes', async () => {
  const { server, alice, bob, carol, aliceState, bobState, carolState } = await groupOfThree();
  const dave = await makeDevice(server, 4, 'dave', 44);
  const kp = decodeKeyPackage(wire((await dave.keyPackage()).bytes));
  const approvals = await approvalsFor(kp, [
    { device: alice, state: aliceState }, { device: bob, state: bobState }, { device: carol, state: carolState }]);
  const update = await selfUpdate(fresh(aliceState, alice)); // someone's weekly key refresh lands meanwhile
  const bobNext = (await processIncoming(fresh(bobState, bob), wire(update.commitBytes))).state;
  assert.ok(approvedByEveryone(bobNext, kp, approvals));
  const twoLater = (await selfUpdate(fresh(update.state, alice))).state;
  assert.ok(!approvedByEveryone(twoLater, kp, approvals)); // stale: each device re-signs
});

test('L1: an approval covers the identity, so the same keys under another name aren’t approved', async () => {
  const { server, alice, bob, carol, aliceState, bobState, carolState } = await groupOfThree();
  const dave = await makeDevice(server, 4, 'dave', 44);
  const daveKp = await dave.keyPackage();
  const approvals = await approvalsFor(daveKp.publicPackage, [
    { device: alice, state: aliceState }, { device: bob, state: bobState }, { device: carol, state: carolState }]);
  const eve = await makeDevice(server, 5, 'eve', 55, { sig: dave.sig });
  const suite = await getSuite();
  const { signature: _leafSig, ...leafTbs } = daveKp.publicPackage.leafNode;
  const leafNode = await signLeafNodeKeyPackage(
    { ...leafTbs, credential: { credentialType: defaultCredentialTypes.basic, identity: encodeIdentity(eve.identity) } }, dave.sig.signKey, suite.signature);
  const { signature: _kpSig, ...kpTbs } = daveKp.publicPackage;
  const swapped = await signKeyPackage({ ...kpTbs, leafNode }, dave.sig.signKey, suite.signature);
  assert.equal(approvedByEveryone(aliceState, swapped, approvals), false);
});

test('L3: a key package valid for longer than 90 days is refused', async () => {
  const { server, alice, aliceState, bobState } = await groupOfThree('community');
  const dave = await makeDevice(server, 4, 'dave', 44);
  const suite = await getSuite();
  const daveKp = await dave.keyPackage();
  const now = BigInt(Math.floor(Date.now() / 1000));
  const { signature: _leafSig, ...leafTbs } = daveKp.publicPackage.leafNode;
  const leafNode = await signLeafNodeKeyPackage(
    { ...leafTbs, lifetime: { notBefore: now - 10n, notAfter: now + 100n * 365n * 86400n } }, dave.sig.signKey, suite.signature);
  const { signature: _kpSig, ...kpTbs } = daveKp.publicPackage;
  const longLived = await signKeyPackage({ ...kpTbs, leafNode }, dave.sig.signKey, suite.signature);
  await assert.rejects(addMembers(aliceState, [longLived]), /maximum total lifetime/);
  // A modified client that commits it anyway is refused by everyone else
  const lax = { ...alice.config, lifetimeConfig: { ...alice.config.lifetimeConfig, maximumTotalLifetime: 2n ** 62n } };
  const add = await addMembers({ ...aliceState, clientConfig: lax }, [longLived]);
  await assert.rejects(processIncoming(bobState, wire(add.commitBytes)), /maximum total lifetime/);
  // Shield's own policy refuses it too, without ts-mls's check in front of it
  const ask = (keyPackage) => commitPolicy(bobState, 1, 'community')({
    kind: 'commit', senderLeafIndex: 0, proposals: [{ proposal: { proposalType: defaultProposalTypes.add, add: { keyPackage } } }],
  });
  assert.equal(ask(longLived), 'reject');
  assert.equal(ask(daveKp.publicPackage), 'accept');
});

test('one device per person: a member adding Carol’s new device may remove her old one in the same commit, and nothing else', async () => {
  const { server, alice, bob, aliceState, bobState } = await groupOfThree();
  const phone = await makeDevice(server, 3, 'carol', 34);
  const kp = decodeKeyPackage(wire((await phone.keyPackage()).bytes));
  const oldLeaf = members(bobState).find((m) => m.deviceId === 33).leafIndex;
  const swap = await replaceDevices(fresh(bobState, bob), [kp], [oldLeaf]);
  const view = await processIncoming(fresh(aliceState, alice), wire(swap.commitBytes));
  assert.deepEqual(members(view.state).filter((m) => m.userId === 3).map((m) => m.deviceId), [34]);

  // Removing someone else's device without adding a replacement for that same person is still refused
  const aliceLeaf = members(bobState).find((m) => m.userId === 1).leafIndex;
  const grab = await replaceDevices(fresh(bobState, bob), [decodeKeyPackage(wire((await phone.keyPackage()).bytes))], [aliceLeaf]);
  await assert.rejects(processIncoming(fresh(aliceState, alice), wire(grab.commitBytes)), /policy/);
});

test('the device being replaced learns it was removed, even when the new device takes its old place', async () => {
  const { server, alice, bob, carol, aliceState, bobState, carolState } = await groupOfThree();
  const phone = await makeDevice(server, 3, 'carol', 34);
  const kp = decodeKeyPackage(wire((await phone.keyPackage()).bytes));
  const oldLeaf = members(aliceState).find((m) => m.deviceId === 33).leafIndex;
  const swap = await replaceDevices(fresh(aliceState, alice), [kp], [oldLeaf]);
  const seenByOld = await processIncoming(fresh(carolState, carol), wire(swap.commitBytes));
  assert.equal(seenByOld.removedSelf, true);
  assert.equal((await processIncoming(fresh(bobState, bob), wire(swap.commitBytes))).removedSelf, false);
});
