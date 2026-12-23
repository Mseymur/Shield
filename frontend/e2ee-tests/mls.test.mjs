// Run: node --test frontend/e2ee-tests/   (plain Node: CRA's Jest cannot load ESM-only ts-mls)
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { createCommit, defaultCredentialTypes, encode, mlsMessageEncoder, nodeTypes } from 'ts-mls';

import { signKeyPackage, signLeafNodeKeyPackage, validateRatchetTree } from './internals.mjs';

import {
  addMembers, approvedByEveryone, certificateMessage, createChatGroup, decodeKeyPackage, encodeApprovals, signApproval, deserializeState, encryptPayload, epochOf,
  encodeIdentity, getSuite, joinFromWelcome, makeClientConfig, members, newKeyPackage, newSignatureKeyPair, processIncoming,
  removeLeaves, selfUpdate, serializeState, toB64, fromB64,
} from '../src/e2ee/mls.js';

import { OWNER, groupOfThree, makeDevice, makeServer, wire } from './fixtures.mjs';

test('members decrypt with an authenticated sender; the sender cannot decrypt its own message', async () => {
  const { aliceState, bobState } = await groupOfThree();
  const sent = await encryptPayload(aliceState, { t: 'text', body: 'meet at 6', mid: 'm1' });
  const got = await processIncoming(bobState, wire(sent.bytes));
  assert.equal(got.kind, 'application');
  assert.deepEqual(got.payload, { t: 'text', body: 'meet at 6', mid: 'm1' });
  assert.equal(got.sender.username, 'alice');
  assert.equal(got.sender.deviceId, 11);
  await assert.rejects(processIncoming(sent.state, wire(sent.bytes)));
});

test('group state survives serialization and keeps working', async () => {
  const { aliceState, bobState, bob } = await groupOfThree();
  const restored = deserializeState(wire(serializeState(bobState)), bob.config);
  const sent = await encryptPayload(aliceState, { t: 'text', body: 'still here', mid: 'm2' });
  assert.equal((await processIncoming(restored, wire(sent.bytes))).payload.body, 'still here');
});

test('a key package with a forged device certificate cannot be added', async () => {
  const { server, aliceState } = await groupOfThree();
  const mallory = await makeDevice(server, 9, 'mallory', 99, { forgeCert: true });
  const kp = await mallory.keyPackage();
  await assert.rejects(addMembers(aliceState, [decodeKeyPackage(wire(kp.bytes))]));
});

test('only the owner may remove others; members reject a rogue removal', async () => {
  const { aliceState, bobState, carolState } = await groupOfThree();
  const carolLeaf = members(bobState).find((m) => m.username === 'carol').leafIndex;
  const rogue = await removeLeaves(bobState, [carolLeaf]);
  await assert.rejects(processIncoming(aliceState, wire(rogue.commitBytes)), /policy/);
  await assert.rejects(processIncoming(carolState, wire(rogue.commitBytes)), /policy/);
});

test('a removed member cannot read anything sent afterwards', async () => {
  const { aliceState, bobState, carolState } = await groupOfThree();
  const bobLeaf = members(aliceState).find((m) => m.username === 'bob').leafIndex;
  const removal = await removeLeaves(aliceState, [bobLeaf]);

  const bobView = await processIncoming(bobState, wire(removal.commitBytes));
  assert.equal(bobView.removedSelf, true);
  const carolView = await processIncoming(carolState, wire(removal.commitBytes));
  assert.equal(epochOf(carolView.state), epochOf(removal.state));

  const secret = await encryptPayload(removal.state, { t: 'text', body: 'bob is gone', mid: 'm3' });
  assert.equal((await processIncoming(carolView.state, wire(secret.bytes))).payload.body, 'bob is gone');
  await assert.rejects(processIncoming(bobView.state, wire(secret.bytes)));
});

test('a message from the previous epoch still decrypts after a commit', async () => {
  const { aliceState, carolState } = await groupOfThree();
  const late = await encryptPayload(carolState, { t: 'text', body: 'sent before the commit', mid: 'm4' });
  const bobLeaf = members(aliceState).find((m) => m.username === 'bob').leafIndex;
  const removal = await removeLeaves(aliceState, [bobLeaf]);
  const got = await processIncoming(removal.state, wire(late.bytes));
  assert.equal(got.payload.body, 'sent before the commit');
  assert.equal(got.sender.username, 'carol');
});


// ---- regressions from the ts-mls 1.6.4 review (docs/security/ts-mls-review.md) ----

async function join(device, kp, welcomeBytes, chatId = 7) {
  return (await joinFromWelcome(wire(welcomeBytes), kp.publicPackage, kp.privatePackage, device.config, chatId)).state;
}

test('#1 a new member can join after a removal in a five-device group (unmerged leaves)', async () => {
  const server = await makeServer();
  const owner = await makeDevice(server, OWNER, 'alice', 11);
  const others = await Promise.all(['b', 'c', 'd', 'e', 'f', 'g'].map((n, i) => makeDevice(server, 20 + i, n, 20 + i)));
  const kps = await Promise.all(others.map((d) => d.keyPackage()));
  let state = await createChatGroup(7, OWNER, await owner.keyPackage(), owner.config);
  state = (await addMembers(state, kps.slice(0, 4).map((k) => k.publicPackage))).state;
  state = (await removeLeaves(state, [3])).state;
  const addF = await addMembers(state, [kps[4].publicPackage]);
  await join(others[4], kps[4], addF.welcomeBytes);
  const addG = await addMembers(addF.state, [kps[5].publicPackage]);
  const grace = await join(others[5], kps[5], addG.welcomeBytes);
  const sent = await encryptPayload(addG.state, { t: 'text', body: 'welcome grace' });
  assert.equal((await processIncoming(grace, wire(sent.bytes))).payload.body, 'welcome grace');
});

test('#1 a tree listing an unmerged leaf that is blank, or not below that node, is refused', async () => {
  const { alice, aliceState } = await groupOfThree();
  const { ratchetTree, groupContext } = (await removeLeaves(aliceState, [1])).state; // leaf 1 (node 2) is now blank
  const suite = await getSuite();
  const check = async (unmergedLeaves) => {
    const parent = { hpkePublicKey: new Uint8Array(32).fill(7), parentHash: new Uint8Array(), unmergedLeaves };
    const tree = ratchetTree.with(1, { nodeType: nodeTypes.parent, parent }); // node 1 sits above leaves 0 and 1
    const { lifetimeConfig, authService } = alice.config;
    return (await validateRatchetTree(tree, groupContext, lifetimeConfig, authService, groupContext.treeHash, suite))?.message;
  };
  assert.match(await check([1]), /non-blank descendant/);
  assert.match(await check([2]), /non-blank descendant/);
  assert.doesNotMatch(await check([0]), /descendant/); // a real leaf below it passes this check (the tree hash still differs)
});

test('#2 a key package that reuses a member key is refused by the adder and by receivers', async () => {
  const { server, aliceState, bobState } = await groupOfThree();
  const mallory = await makeDevice(server, 9, 'mallory', 99);
  const suite = await getSuite();
  const honest = (await mallory.keyPackage()).publicPackage;
  const leafTbs = { ...honest.leafNode, hpkePublicKey: bobState.ratchetTree[2].leaf.hpkePublicKey };
  delete leafTbs.signature;
  const leafNode = await signLeafNodeKeyPackage(leafTbs, mallory.sig.signKey, suite.signature);
  const kpTbs = { ...honest, leafNode };
  delete kpTbs.signature;
  const evil = await signKeyPackage(kpTbs, mallory.sig.signKey, suite.signature);
  await assert.rejects(addMembers(aliceState, [evil]), /not unique/);
  // Shield's own check, for a group that already holds a repeated key (ts-mls compares only what a commit adds)
  const [carolLeaf, bobLeaf] = [aliceState.ratchetTree[4], aliceState.ratchetTree[2].leaf];
  const repeated = { ...carolLeaf, leaf: { ...carolLeaf.leaf, signaturePublicKey: bobLeaf.signaturePublicKey } };
  const tampered = { ...aliceState, ratchetTree: aliceState.ratchetTree.with(4, repeated) };
  await assert.rejects(addMembers(tampered, [honest]), /Group keys are not unique/);
});

test('#4 a key refresh can’t turn a member’s leaf into someone else, or another device of theirs', async () => {
  const { server, bob, aliceState, bobState } = await groupOfThree();
  // What a modified client could send: its own commit, its leaf now carrying another (genuine) certificate
  const refreshAs = async (device) => {
    const { commit } = await createCommit({
      context: { cipherSuite: await getSuite(), authService: bob.config.authService, clientConfig: bob.config },
      state: bobState,
      leafNodePatch: {
        credential: { credentialType: defaultCredentialTypes.basic, identity: encodeIdentity(device.identity) },
        signatureKeyPair: device.sig,
      },
    });
    return wire(encode(mlsMessageEncoder, commit));
  };
  const mallory = await makeDevice(server, 9, 'mallory', 99);
  const secondBob = await makeDevice(server, 2, 'bob', 23);
  await assert.rejects(refreshAs(mallory).then((bytes) => processIncoming(aliceState, bytes)), /same person/);
  await assert.rejects(processIncoming(aliceState, await refreshAs(secondBob)), /changed the sender identity/);
  assert.equal((await processIncoming(aliceState, await refreshAs(bob))).committer.deviceId, 22);
});

test('a message under another MLS version is refused', async () => {
  const { aliceState, bobState } = await groupOfThree();
  const { bytes } = await encryptPayload(aliceState, { t: 'text', body: 'hi' });
  const other = Uint8Array.from(wire(bytes));
  other.set([0xbe, 0xef]); // the version comes first and isn't signed, so a server could change it
  await assert.rejects(processIncoming(bobState, other), /Unexpected/);
  assert.equal((await processIncoming(bobState, wire(bytes))).payload.body, 'hi');
});

test('#5 #6 the owner and chat are bound into the signed group id', async () => {
  const server = await makeServer();
  const owner = await makeDevice(server, OWNER, 'alice', 11);
  const bob = await makeDevice(server, 2, 'bob', 22);
  const state = await createChatGroup(7, OWNER, await owner.keyPackage(), owner.config);
  const kp = await bob.keyPackage();
  const added = await addMembers(state, [kp.publicPackage]);
  // A Welcome for chat 7 delivered as chat 8 is refused
  await assert.rejects(joinFromWelcome(wire(added.welcomeBytes), kp.publicPackage, kp.privatePackage, bob.config, 8), /chat/);
  const { state: bobState, ownerId } = await joinFromWelcome(wire(added.welcomeBytes), kp.publicPackage, kp.privatePackage, bob.config, 7);
  assert.equal(ownerId, OWNER);
  // Traffic from another group is refused even if this client somehow holds its keys
  const other = await createChatGroup(8, OWNER, await owner.keyPackage(), owner.config);
  const foreign = await encryptPayload(other, { t: 'text', body: 'from chat 8' });
  await assert.rejects(processIncoming(bobState, wire(foreign.bytes)), /group/);
});

test('#7 a rejected commit does not damage the state that is kept', async () => {
  const { server, aliceState, bobState, bob } = await groupOfThree();
  const bobSaved = serializeState(bobState); // clients always reload state from storage, never reuse it in memory
  const carolLeaf = members(bobState).find((m) => m.username === 'carol').leafIndex;
  const rogue = await removeLeaves(bobState, [carolLeaf]);
  await assert.rejects(processIncoming(aliceState, wire(rogue.commitBytes)), /policy/);
  // Bob's next, legitimate handshake in the same epoch needs Alice's copy of his handshake secret intact
  const bobLaptop = await makeDevice(server, 2, 'bob', 23); // his own new device: no approvals needed
  const legit = await addMembers(deserializeState(bobSaved, bob.config), [(await bobLaptop.keyPackage()).publicPackage]);
  const view = await processIncoming(aliceState, wire(legit.commitBytes));
  assert.equal(epochOf(view.state), epochOf(legit.state));
});

test('#8 application messages older than the previous epoch are refused', async () => {
  const { aliceState, bobState, carolState } = await groupOfThree();
  const old = await encryptPayload(carolState, { t: 'text', body: 'stale' });
  const carolLeaf = members(aliceState).find((m) => m.username === 'carol').leafIndex;
  const bobLeaf = members(aliceState).find((m) => m.username === 'bob').leafIndex;
  const first = await removeLeaves(aliceState, [carolLeaf]);
  const second = await removeLeaves(first.state, [bobLeaf]);
  void bobState;
  await assert.rejects(processIncoming(second.state, wire(old.bytes)), /epoch/);
});

test('#10 #11 key packages expire and message sizes are bucketed', async () => {
  const { alice, aliceState } = await groupOfThree();
  const kp = await alice.keyPackage();
  const notAfter = Number(kp.publicPackage.leafNode.lifetime.notAfter);
  assert.ok(notAfter < Date.now() / 1000 + 61 * 86400, 'key package lifetime must be finite');
  const short = await encryptPayload(aliceState, { t: 'text', body: 'hi' });
  const longer = await encryptPayload(short.state, { t: 'text', body: 'x'.repeat(180) });
  assert.equal(short.bytes.length, longer.bytes.length);
});


test('M6 after 60 quiet days, newcomers can join, whether or not members refreshed their keys', async () => {
  const realNow = Date.now;
  const DAY = 86400 * 1000;
  try {
    for (const refresh of [false, true]) {
      const server = await makeServer();
      const alice = await makeDevice(server, OWNER, 'alice', 11);
      let state = await createChatGroup(7, OWNER, await alice.keyPackage(), alice.config); // leaf = 60-day KeyPackage
      if (refresh) state = (await selfUpdate(state)).state; // leaf now comes from a commit: no expiry
      const dave = await makeDevice(server, 4, 'dave', 44);
      Date.now = () => realNow() + 61 * DAY; // 61 quiet days later, dave is invited
      const daveKp = await dave.keyPackage();
      const added = await addMembers(state, [daveKp.publicPackage]); // add-only: alice's leaf is not refreshed
      const join = joinFromWelcome(wire(added.welcomeBytes), daveKp.publicPackage, daveKp.privatePackage, dave.config, 7);
      assert.equal((await join).ownerId, OWNER);
      Date.now = realNow;
    }
  } finally {
    Date.now = realNow;
  }
});

async function communityOfThree() {
  const server = await makeServer();
  const alice = await makeDevice(server, OWNER, 'alice', 11);
  const bob = await makeDevice(server, 2, 'bob', 22);
  const carol = await makeDevice(server, 3, 'carol', 33);
  const dave = await makeDevice(server, 4, 'dave', 44);
  const bobLaptop = await makeDevice(server, 2, 'bob', 23);
  const aliceState0 = await createChatGroup(9, OWNER, await alice.keyPackage(), alice.config, 'community');
  const bobKp = await bob.keyPackage();
  const carolKp = await carol.keyPackage();
  const added = await addMembers(aliceState0, [decodeKeyPackage(wire(bobKp.bytes)), decodeKeyPackage(wire(carolKp.bytes))]);
  const bobJoin = await joinFromWelcome(wire(added.welcomeBytes), bobKp.publicPackage, bobKp.privatePackage, bob.config, 9);
  const carolJoin = await joinFromWelcome(wire(added.welcomeBytes), carolKp.publicPackage, carolKp.privatePackage, carol.config, 9);
  const kp = async (device) => decodeKeyPackage(wire((await device.keyPackage()).bytes));
  return { aliceState: added.state, bobJoin, carolState: carolJoin.state, dave, bobLaptop, kp };
}

test('in a community members reject an add by anyone but the owner', async () => {
  const { aliceState, bobJoin, carolState, dave, kp } = await communityOfThree();
  assert.equal(bobJoin.kind, 'community');
  const rogue = await addMembers(bobJoin.state, [await kp(dave)]);
  await assert.rejects(processIncoming(aliceState, wire(rogue.commitBytes)), /policy/);
  await assert.rejects(processIncoming(carolState, wire(rogue.commitBytes)), /policy/);
});

test('in a community a member may add their own new device, and the owner may add anyone', async () => {
  const { aliceState, bobJoin, carolState, dave, bobLaptop, kp } = await communityOfThree();
  const ownDevice = await addMembers(bobJoin.state, [await kp(bobLaptop)]);
  assert.equal((await processIncoming(carolState, wire(ownDevice.commitBytes))).kind, 'commit');
  const fresh = await communityOfThree();
  const byOwner = await addMembers(fresh.aliceState, [await fresh.kp(fresh.dave)]);
  assert.equal((await processIncoming(fresh.carolState, wire(byOwner.commitBytes))).kind, 'commit');
  assert.ok(aliceState && dave);
});


test('in a group someone new is accepted only with every current member’s signed approval in the commit', async () => {
  const { aliceState, bobState, carolState, alice, bob, carol, server } = await groupOfThree();
  const dave = await makeDevice(server, 4, 'dave', 44);
  const daveKp = decodeKeyPackage(wire((await dave.keyPackage()).bytes));
  const sign = async (state, device) => ({
    initKey: toB64(daveKp.initKey), userId: device.identity.userId, deviceId: device.identity.deviceId,
    epoch: Number(epochOf(state)), sig: await signApproval(state, daveKp, device.sig.signKey),
  });
  const everyone = [await sign(aliceState, alice), await sign(bobState, bob), await sign(carolState, carol)];
  // Clients reload state from storage for every message; never reuse an in-memory state across commits
  const saved = [aliceState, bobState, carolState].map(serializeState);
  const fresh = (i) => deserializeState(saved[i], [alice, bob, carol][i].config);
  const commitByCarol = (approvals) => addMembers(fresh(2), [daveKp], encodeApprovals(approvals));

  // Carol alone (with a colluding server that let her through) can't add dave
  const alone = await commitByCarol([everyone[2]]);
  await assert.rejects(processIncoming(fresh(0), wire(alone.commitBytes)), /policy/);
  await assert.rejects(processIncoming(fresh(1), wire(alone.commitBytes)), /policy/);

  // A forged signature (alice's reused under bob's name) doesn't count
  const forged = { ...everyone[1], sig: everyone[0].sig };
  const fakeBob = await commitByCarol([everyone[0], forged, everyone[2]]);
  await assert.rejects(processIncoming(fresh(0), wire(fakeBob.commitBytes)), /policy/);

  const agreed = await commitByCarol(everyone);
  assert.equal((await processIncoming(fresh(0), wire(agreed.commitBytes))).kind, 'commit');
  assert.equal((await processIncoming(fresh(1), wire(agreed.commitBytes))).kind, 'commit');
  assert.ok(approvedByEveryone(carolState, daveKp, everyone));
  assert.ok(!approvedByEveryone(carolState, daveKp, everyone.slice(1)));
});

test('a member’s own new device needs no approvals, even in a group', async () => {
  const { aliceState, bobState, server } = await groupOfThree();
  const bobLaptop = await makeDevice(server, 2, 'bob', 23);
  const add = await addMembers(bobState, [decodeKeyPackage(wire((await bobLaptop.keyPackage()).bytes))]);
  assert.equal((await processIncoming(aliceState, wire(add.commitBytes))).kind, 'commit');
});

test('loading stored state twice gives two working copies (wiping secrets never touches the stored bytes)', async () => {
  const { aliceState, bobState, bob, alice, server } = await groupOfThree();
  const stored = serializeState(bobState);
  const laptop = await makeDevice(server, 2, 'bob', 23);
  const first = await addMembers(deserializeState(stored, bob.config), [(await laptop.keyPackage()).publicPackage]);
  const second = await addMembers(deserializeState(stored, bob.config), [(await laptop.keyPackage()).publicPackage]);
  const aliceStored = serializeState(aliceState);
  assert.equal((await processIncoming(deserializeState(aliceStored, alice.config), wire(first.commitBytes))).kind, 'commit');
  assert.equal((await processIncoming(deserializeState(aliceStored, alice.config), wire(second.commitBytes))).kind, 'commit');
});
