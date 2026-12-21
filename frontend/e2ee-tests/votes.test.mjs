// Removal by vote in a group: everyone but the person concerned signs a yes, for exactly this group of people; any
// member's device then commits the removal, and every device checks the votes before accepting it.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  deserializeState, members, newRemovalVote, processIncoming, removalVotePasses, removeByVote, removeLeaves, serializeState,
  signRemovalVote,
} from '../src/e2ee/mls.js';
import { groupOfThree, wire } from './fixtures.mjs';

const WEEK_MS = 7 * 24 * 60 * 60 * 1000;
const fresh = (state, device) => deserializeState(serializeState(state), device.config);
const sign = async (state, device, vote) => ({ userId: device.identity.userId, deviceId: device.identity.deviceId,
  sig: await signRemovalVote(state, vote, device.sig.signKey) });

test('a member removes someone once everyone else voted yes; every device accepts it', async () => {
  const { alice, bob, carol, aliceState, bobState, carolState } = await groupOfThree();
  const vote = newRemovalVote(bobState, 3, Date.now() + WEEK_MS);
  const signatures = [await sign(bobState, bob, vote), await sign(aliceState, alice, vote)];
  const removal = await removeByVote(fresh(bobState, bob), { vote, signatures });
  const seen = await processIncoming(fresh(aliceState, alice), wire(removal.commitBytes));
  assert.deepEqual(members(seen.state).map((m) => m.userId).sort(), [1, 2]);
  assert.equal(seen.vote, vote.id);
  assert.equal((await processIncoming(fresh(carolState, carol), wire(removal.commitBytes))).removedSelf, true);
});

test('without everyone’s yes, for another group of people, or with anything else in it, the removal is refused', async () => {
  const { alice, bob, aliceState, bobState } = await groupOfThree();
  const vote = newRemovalVote(bobState, 3, Date.now() + WEEK_MS);
  const bobYes = await sign(bobState, bob, vote);
  const aliceYes = await sign(aliceState, alice, vote);
  const refused = async (removal) => assert.rejects(
    processIncoming(fresh(aliceState, alice), wire((await removeByVote(fresh(bobState, bob), removal)).commitBytes)));
  await refused({ vote, signatures: [bobYes] }); // the owner didn't agree
  await refused({ vote: { ...vote, memberSet: [1, 2, 3, 4] }, signatures: [bobYes, aliceYes] }); // not this group
  await refused({ vote: { ...vote, targetId: 1 }, signatures: [bobYes, aliceYes] }); // signatures for someone else
  // A plain removal by a member, with no vote at all, is still refused
  const carolLeaf = members(bobState).find((m) => m.userId === 3).leafIndex;
  await assert.rejects(processIncoming(fresh(aliceState, alice), wire((await removeLeaves(fresh(bobState, bob), [carolLeaf])).commitBytes)));
});

test('communities don’t vote: only the owner removes there', async () => {
  const { alice, bob, aliceState, bobState } = await groupOfThree('community');
  const vote = newRemovalVote(bobState, 3, Date.now() + WEEK_MS);
  const removal = await removeByVote(fresh(bobState, bob), { vote, signatures: [await sign(bobState, bob, vote), await sign(aliceState, alice, vote)] });
  await assert.rejects(processIncoming(fresh(aliceState, alice), wire(removal.commitBytes)));
});

test('a vote can’t be used again once the person is back with a new device', async () => {
  const { makeDevice, makeServer } = await import('./fixtures.mjs');
  const { addMembers, decodeKeyPackage } = await import('../src/e2ee/mls.js');
  const { alice, bob, server, aliceState, bobState } = await groupOfThree();
  const vote = newRemovalVote(bobState, 3, Date.now() + WEEK_MS);
  const signatures = [await sign(bobState, bob, vote), await sign(aliceState, alice, vote)];
  const removal = await removeByVote(fresh(bobState, bob), { vote, signatures });
  const afterRemoval = (await processIncoming(fresh(aliceState, alice), wire(removal.commitBytes))).state;
  // Carol comes back on a new device: the same three people, but the old yes votes were for her old device
  const carolAgain = await makeDevice(server ?? await makeServer(), 3, 'carol', 34);
  const back = await addMembers(afterRemoval, [decodeKeyPackage(wire((await carolAgain.keyPackage()).bytes))]);
  assert.equal(removalVotePasses(back.state, { vote, signatures }), false);
});
