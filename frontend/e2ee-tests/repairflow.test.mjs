// A member can post a "commit" nobody can apply: the server can't read commits, so it can't refuse one. Every device
// stops at the epoch before it. The owner takes it back and the chat goes on, with everyone's history.
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { after, before, test } from 'node:test';

import { browser, DB, logIn, psql, secretOf, startServer, user } from './live.mjs';
import { createApi } from '../src/e2ee/api.js';
import { createE2EEClient } from '../src/e2ee/client.js';
import * as mls from '../src/e2ee/mls.js';

const NAME_CT = 'c3RhbmRzIGluIGZvciBhbiBlbmNyeXB0ZWQgbmFtZQ' + 'A'.repeat(20);
let stop;
before(async () => { if (DB) stop = await startServer(); });
after(() => stop?.());

const post = (b, path, json) => b.http(path, {
  method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(json),
});
const status = async (b, chat) => (await b.e2ee.sync(chat)).status;
const texts = async (b, chat) => (await b.e2ee.sync(chat)).messages.filter((m) => !m.system).map((m) => m.body);

async function join(newcomer, chat, voters) {
  await newcomer.form('/api/chats/join', { chat_code: chat.join_code });
  for (const voter of [...voters, voters[0]]) {
    await voter.e2ee.sync(chat.id);
    await voter.e2ee.approveJoinRequests(chat.id).catch(() => {}); // in a community only the owner may
  }
  assert.equal(await status(newcomer, chat.id), 'joined');
}

async function chatOfThree(kind, prefix) {
  const [alice, bob, mallory] = await Promise.all(['alice', 'bob', 'mal'].map((name) => user(`${prefix}_${name}`)));
  const { chat } = await alice.form('/api/chats/create', { name_ct: NAME_CT, is_group: '1', e2ee: '1', kind });
  await alice.e2ee.createGroup(chat.id, kind);
  await join(bob, chat, [alice]);
  await join(mallory, chat, [alice, bob]);
  for (const b of [alice, bob, mallory]) assert.equal(await status(b, chat.id), 'joined');
  await alice.e2ee.send(chat.id, 'before');
  await bob.e2ee.sync(chat.id);
  return { alice, bob, mallory, id: chat.id, chat };
}

const [APPLICATION, COMMIT] = [1, 3];
const epochNow = (chatId) => Number(psql(`SELECT mls_epoch FROM chats WHERE chat_id = ${chatId}`));

// 200 random bytes behind a valid public header, as any member can send
function junkBytes(chatId, contentType) {
  const real = Buffer.from(psql(`SELECT data FROM mls_messages WHERE chat_id = ${chatId} AND kind = 'commit' ORDER BY id LIMIT 1`), 'base64');
  const epoch = Buffer.alloc(8);
  epoch.writeBigUInt64BE(BigInt(epochNow(chatId)));
  return Buffer.concat([Buffer.from([0, 1, 0, 2]), real.subarray(4, 5 + real[4]), epoch, Buffer.from([contentType]), randomBytes(200)]).toString('base64');
}
const postJunk = (b, chatId, extra = {}) => post(b, `/api/e2ee/chats/${chatId}/commits`,
  { epoch: epochNow(chatId), commit: junkBytes(chatId, COMMIT), ...extra });

for (const kind of ['group', 'community']) {
  test(`a junk commit in a ${kind}: the owner repairs it, removes who sent it, and nobody loses anything`, { skip: !DB }, async () => {
    const { alice, bob, mallory, id } = await chatOfThree(kind, `rep_${kind[0]}`);
    const other = await chatOfThree(kind, `oth_${kind[0]}`);
    for (let i = 0; i < 3; i += 1) assert.equal((await postJunk(mallory, id)).status, 200);
    assert.deepEqual([await status(alice, id), await status(bob, id)], ['broken', 'broken']);
    assert.deepEqual(await texts(bob, id), ['before']); // still readable while it's broken
    await assert.rejects(bob.e2ee.repair(id), /Only the chat’s owner/);

    assert.equal(await alice.e2ee.repair(id), mallory.userId);
    assert.equal((await postJunk(mallory, id)).status, 409); // not again before the owner has decided
    await alice.e2ee.removeUser(id, mallory.userId);
    assert.deepEqual([await status(alice, id), await status(bob, id)], ['joined', 'joined']);
    assert.equal((await postJunk(mallory, id)).status, 404);

    await alice.e2ee.send(id, 'we are back');
    assert.deepEqual(await texts(bob, id), ['before', 'we are back']);
    psql(`UPDATE chats SET owner_commits_until = NULL WHERE chat_id = ${id}`);
    await bob.e2ee.send(id, 'so am I');
    assert.deepEqual(await texts(alice, id), ['before', 'we are back', 'so am I']);
    assert.deepEqual((await bob.e2ee.groupMembers(id)).map((m) => m.userId).sort(), [alice.userId, bob.userId].sort());
    assert.deepEqual([await status(other.alice, other.id), await texts(other.bob, other.id)], ['joined', ['before']]);
  });
}

test('someone who sends junk and leaves in the same request is still removed from the encryption', { skip: !DB }, async () => {
  const { alice, bob, mallory, id } = await chatOfThree('group', 'selfout');
  assert.equal((await postJunk(mallory, id, { remove_user_ids: [mallory.userId] })).status, 200);
  assert.equal(await status(alice, id), 'broken');
  await alice.e2ee.repair(id);
  await alice.e2ee.sync(id);
  assert.equal(await status(bob, id), 'joined');
  assert.ok(!(await alice.e2ee.groupMembers(id)).some((m) => m.userId === mallory.userId));
});

test('a repair whose answer got lost can be done again, even after more junk', { skip: !DB }, async () => {
  const { alice, bob, mallory, id } = await chatOfThree('group', 'lost');
  await postJunk(mallory, id);
  assert.equal(await status(alice, id), 'broken');
  const undo = () => post(alice, `/api/e2ee/chats/${id}/undo`, { epoch: epochNow(id) - 1 });
  assert.equal((await undo()).status, 200); // she never heard
  psql(`UPDATE chats SET owner_commits_until = NULL WHERE chat_id = ${id}`); // the five minutes passed
  assert.equal((await postJunk(mallory, id)).status, 200);
  assert.equal(await alice.e2ee.repair(id), mallory.userId);
  assert.deepEqual([await status(alice, id), await status(bob, id)], ['joined', 'joined']);
});

test('a copy that stopped under an older app version, with messages after it, comes back too', { skip: !DB }, async () => {
  const { alice, bob, mallory, id } = await chatOfThree('group', 'older');
  await postJunk(mallory, id);
  await alice.e2ee.sync(id);
  assert.equal((await post(mallory, `/api/e2ee/chats/${id}/messages`, { epoch: epochNow(id), data: junkBytes(id, APPLICATION) })).status, 200);
  await alice.e2ee.sync(id);
  assert.equal(await alice.e2ee.repair(id), mallory.userId);
  assert.deepEqual([await status(alice, id), await status(bob, id)], ['joined', 'joined']);
});

test('a device that alone fell behind catches up by itself, keeps its history and says so', { skip: !DB }, async () => {
  const { alice, bob, mallory, id } = await chatOfThree('group', 'alone');
  const old = await bob.e2eeStore.getGroup(id);
  await mallory.e2ee.sync(id);
  const phone = browser({ accountSecret: secretOf(mallory) });
  await logIn(phone, mallory);
  await phone.e2ee.init();
  assert.equal(await status(phone, id), 'joined');
  await bob.e2eeStore.saveSync(id, { ...old, broken: 'could not apply', lastId: 10 ** 9, usedVotes: ['vote'], timer: 3600 });
  const { status: now, messages } = await bob.e2ee.sync(id);
  assert.equal(now, 'joined');
  assert.ok(messages.some((m) => m.body === 'before'));
  const { usedVotes, timer } = await bob.e2eeStore.getGroup(id); // a vote already used stays used
  assert.deepEqual([usedVotes, timer], [['vote'], 3600]);
  assert.match(messages.at(-1).body, /signed in on a new device · This chat was on hold and works again/);
  assert.equal(await status(alice, id), 'joined');
});

test('repairing when only the owner fell behind undoes nothing', { skip: !DB }, async () => {
  const { alice, bob, id } = await chatOfThree('group', 'behind');
  const old = await alice.e2eeStore.getGroup(id);
  const phone = browser({ accountSecret: secretOf(bob) });
  await logIn(phone, bob);
  await phone.e2ee.init();
  assert.equal(await status(phone, id), 'joined');
  // ...and back to the first device, whose number is lower: people switch between theirs
  await bob.e2eeStore.saveSync(id, { ...(await bob.e2eeStore.getGroup(id)), removed: true });
  await logIn(bob, bob, 0);
  assert.equal(await status(bob, id), 'joined');
  await bob.e2ee.send(id, 'sent meanwhile');
  const held = psql(`SELECT count(*) FROM mls_messages WHERE chat_id = ${id}`);
  await alice.e2eeStore.saveSync(id, { ...old, broken: 'could not apply', lastId: 10 ** 9 });
  assert.equal(await alice.e2ee.repair(id), null);
  assert.deepEqual([await status(alice, id), await status(bob, id)], ['joined', 'joined']);
  assert.ok(Number(psql(`SELECT count(*) FROM mls_messages WHERE chat_id = ${id}`)) > Number(held));
});

test('the chat list still looks for news in a chat on hold', { skip: !DB }, async () => {
  const { bob, id } = await chatOfThree('group', 'news');
  await bob.e2eeStore.saveSync(id, { ...(await bob.e2eeStore.getGroup(id)), broken: 'could not apply' });
  assert.equal(await bob.e2ee.hasNew(id, 10 ** 9), true);
});

// What a dishonest server (alone, or with a member) could offer a device it made stop. Each one read a message, or
// took a chat over, before assertSameGroup existed
const configOf = async (b) => mls.makeClientConfig(mls.fromB64(await b.e2eeStore.get('serverKey')));
// Who is in the copy this device holds, also while it's on hold
const heldPeople = async (b, id) => mls.members(mls.deserializeState((await b.e2eeStore.getGroup(id)).state, await configOf(b)));
const serverJunk = (id) => psql(`INSERT INTO mls_messages (chat_id, epoch, kind, data) VALUES (${id}, ${epochNow(id)}, 'commit', 'AAAA')`);

async function forgedGroup(kind, ownerId, id, maker, others) {
  const d = await maker.e2eeStore.get('device');
  const keyPackage = await mls.newKeyPackage({ userId: d.userId, username: d.username, deviceId: d.id, certificate: d.certificate,
    accountKey: d.accountKey, accountSig: d.accountSig }, { publicKey: d.sigPub, signKey: d.sigPriv });
  const state = await mls.createChatGroup(id, ownerId, keyPackage, await configOf(maker), kind);
  const taken = [];
  for (const other of others) {
    const { id: deviceId } = await other.e2eeStore.get('device');
    const [keyPackageId, data] = psql(`SELECT id || '|' || data FROM key_packages WHERE device_id = ${deviceId} ORDER BY id LIMIT 1`).split('|');
    taken.push({ keyPackageId, deviceId, keyPackage: mls.decodeKeyPackage(mls.fromB64(data)) });
  }
  return { ...(await mls.addMembers(state, taken.map((t) => t.keyPackage))), taken };
}

test('a stopped device never goes back to an older group, where a replaced device could read', { skip: !DB }, async () => {
  const { bob, mallory: carol, id } = await chatOfThree('group', 'old');
  await carol.e2ee.sync(id);
  const [oldEpoch, oldInfo] = psql(`SELECT group_info_epoch || '|' || group_info FROM chats WHERE chat_id = ${id}`).split('|');
  const phone = browser({ accountSecret: secretOf(bob) });
  await logIn(phone, bob);
  await phone.e2ee.init();
  await phone.e2ee.sync(id);
  assert.equal(await status(carol, id), 'joined');
  const deviceOfBob = async () => (await heldPeople(carol, id)).find((m) => m.userId === bob.userId).deviceId;
  const before = await deviceOfBob();
  serverJunk(id);
  psql(`DELETE FROM mls_messages WHERE chat_id = ${id} AND kind = 'commit' AND epoch >= ${oldEpoch} AND data <> 'AAAA';
        UPDATE mls_messages SET epoch = 9999 WHERE data = 'AAAA';
        UPDATE chats SET mls_epoch = ${oldEpoch}, group_info = '${oldInfo}', group_info_epoch = ${oldEpoch} WHERE chat_id = ${id}`);
  assert.equal(await status(carol, id), 'broken');
  assert.equal(await deviceOfBob(), before);
});

test('a stopped device takes no invitation into a group with a stranger in it', { skip: !DB }, async () => {
  const { alice, bob, mallory, id } = await chatOfThree('group', 'ghost');
  const ghost = await user('ghost_ghost');
  const forged = await forgedGroup('group', alice.userId, id, ghost, [bob, alice, mallory]);
  serverJunk(id);
  psql(`UPDATE chats SET group_info = NULL, group_info_epoch = NULL, mls_epoch = ${mls.epochOf(forged.state)} WHERE chat_id = ${id}`);
  assert.equal(await status(bob, id), 'broken');
  const last = psql(`SELECT max(id) FROM mls_messages WHERE chat_id = ${id}`);
  psql(`INSERT INTO welcomes (chat_id, device_id, key_package_id, commit_id, data)
        VALUES (${id}, ${forged.taken[0].deviceId}, ${forged.taken[0].keyPackageId}, ${last}, '${mls.toB64(forged.welcomeBytes)}')`);
  assert.equal(await status(bob, id), 'broken');
  assert.ok(!(await heldPeople(bob, id)).some((m) => m.userId === ghost.userId));
});

// Taken further than the real group, so it doesn't look like an old one
async function ahead(id, { state, ...rest }) {
  let further = state;
  while (mls.epochOf(further) <= epochNow(id)) further = (await mls.selfUpdate(further)).state;
  return { ...rest, state: further };
}

test('a stopped device joins no group that leaves out someone still in the chat', { skip: !DB }, async () => {
  const { alice, bob, mallory, id } = await chatOfThree('group', 'without');
  const forged = await ahead(id, await forgedGroup('group', alice.userId, id, mallory, [bob]));
  serverJunk(id);
  psql(`UPDATE mls_messages SET epoch = 9999 WHERE data = 'AAAA';
        UPDATE chats SET group_info = '${mls.toB64(await mls.groupInfoFor(forged.state))}',
          group_info_epoch = ${mls.epochOf(forged.state)}, mls_epoch = ${mls.epochOf(forged.state)} WHERE chat_id = ${id}`);
  assert.equal(await status(bob, id), 'broken');
  assert.ok((await heldPeople(bob, id)).some((m) => m.userId === alice.userId));
});

test('a stopped device never joins the same people under another owner', { skip: !DB }, async () => {
  const { alice, bob, mallory, id } = await chatOfThree('group', 'owner');
  const forged = await ahead(id, await forgedGroup('community', mallory.userId, id, mallory, [bob, alice]));
  serverJunk(id);
  psql(`DELETE FROM mls_messages WHERE chat_id = ${id} AND kind = 'commit' AND data <> 'AAAA';
        UPDATE mls_messages SET epoch = 9999 WHERE data = 'AAAA';
        UPDATE chats SET user1_id = ${mallory.userId}, kind = 'community', group_info = '${mls.toB64(await mls.groupInfoFor(forged.state))}',
          group_info_epoch = ${mls.epochOf(forged.state)}, mls_epoch = ${mls.epochOf(forged.state)} WHERE chat_id = ${id};
        DELETE FROM chat_members WHERE chat_id = ${id} AND user_id = ${mallory.userId};
        INSERT INTO chat_members (chat_id, user_id, joined_at) VALUES (${id}, ${alice.userId}, 'x')`);
  assert.equal(await status(bob, id), 'broken');
  assert.equal((await bob.e2eeStore.getGroup(id)).ownerId, alice.userId);
  assert.deepEqual(await texts(bob, id), ['before']);
});

test('someone new joined while a device was on hold: it stays out until its person leaves and is invited again', { skip: !DB }, async () => {
  const { alice, bob, mallory, id, chat } = await chatOfThree('group', 'newer');
  const old = await bob.e2eeStore.getGroup(id);
  const dave = await user('newer_dave');
  await join(dave, chat, [alice, bob, mallory]);
  await bob.e2eeStore.saveSync(id, { ...old, broken: 'could not apply', lastId: 10 ** 9 });
  assert.equal(await status(bob, id), 'broken');
  await bob.e2ee.leave(id);
  assert.deepEqual([await bob.e2eeStore.getGroup(id) ?? null, await bob.e2ee.storedMessages(id)], [null, []]); // as the app says
  await alice.e2ee.sync(id);
  const now = await alice.http(`/api/chats/${id}`).then((r) => r.json()); // removing someone made a new join code
  await join(bob, now.chat, [alice, mallory, dave]);
  assert.equal(await status(bob, id), 'joined');
});

test('a saved chat this version can’t open stays readable and untouched, and works again once a version can', { skip: !DB }, async () => {
  const { alice, bob, id } = await chatOfThree('group', 'unread');
  const saved = await bob.e2eeStore.getGroup(id);
  const unknown = { ...saved, state: Uint8Array.of(9, 9, 9) }; // as another version of the app would leave it
  await bob.e2eeStore.saveSync(id, unknown);
  await alice.e2ee.send(id, 'sent meanwhile');
  const { status: now, messages } = await bob.e2ee.sync(id);
  assert.equal(now, 'unreadable');
  assert.ok(messages.some((m) => m.body === 'before'));
  await assert.rejects(bob.e2ee.send(id, 'no'));
  await assert.rejects(bob.e2ee.repair(id));
  assert.deepEqual(await bob.e2eeStore.getGroup(id), unknown);
  await bob.e2eeStore.saveSync(id, saved);
  assert.equal(await status(bob, id), 'joined');
  assert.deepEqual((await texts(bob, id)).slice(-1), ['sent meanwhile']);
});

test('the server naming a chat this device already has erases nothing', { skip: !DB }, async () => {
  const { alice, id } = await chatOfThree('group', 'again');
  const saved = await alice.e2eeStore.getGroup(id);
  await assert.rejects(alice.e2ee.createGroup(id));
  assert.deepEqual(await alice.e2eeStore.getGroup(id), saved);
  assert.ok((await alice.e2ee.storedMessages(id)).length);
});

test('one unreadable chat doesn’t stop the app from starting, pins or not', { skip: !DB }, async () => {
  const { bob, id } = await chatOfThree('group', 'start');
  await bob.e2eeStore.saveSync(id, { ...(await bob.e2eeStore.getGroup(id)), state: Uint8Array.of(9, 9, 9) });
  await bob.e2eeStore.put('account-pins', null);
  await bob.e2ee.init();
  assert.equal(await status(bob, id), 'unreadable');
});

test('leaving while fresh keys are on their way leaves nothing behind', { skip: !DB }, async () => {
  const { bob, id } = await chatOfThree('group', 'race');
  let sent;
  let answer;
  const isSent = new Promise((resolve) => { sent = resolve; });
  const answered = new Promise((resolve) => { answer = resolve; });
  const slow = async (path, options) => {
    const response = await bob.http(path, options);
    if (String(path).endsWith('/commits')) { sent(); await answered; }
    return response;
  };
  const e2ee = createE2EEClient({ api: createApi(slow), store: bob.e2eeStore, accountSecret: () => null });
  await e2ee.init();
  await bob.e2eeStore.saveSync(id, { ...(await bob.e2eeStore.getGroup(id)), lastSelfUpdate: null }); // due, as after joining
  const syncing = e2ee.sync(id);
  await isSent;
  const leaving = e2ee.leave(id);
  await new Promise((resolve) => { setTimeout(resolve, 200); });
  answer();
  await Promise.all([syncing.catch(() => {}), leaving]);
  assert.equal(await bob.e2eeStore.getGroup(id) ?? null, null);
});

test('a replaced device that comes back names whoever is new in the chat', { skip: !DB }, async () => {
  const { alice, bob, mallory, id } = await chatOfThree('group', 'named');
  await bob.e2eeStore.saveSync(id, { ...(await bob.e2eeStore.getGroup(id)), removed: true });
  const stranger = await user('named_stranger');
  const forged = await forgedGroup('group', alice.userId, id, stranger, [bob, alice, mallory]);
  const last = psql('SELECT max(id) FROM mls_messages');
  psql(`INSERT INTO welcomes (chat_id, device_id, key_package_id, commit_id, data)
        VALUES (${id}, ${forged.taken[0].deviceId}, ${forged.taken[0].keyPackageId}, ${last}, '${mls.toB64(forged.welcomeBytes)}')`);
  const { messages } = await bob.e2ee.sync(id);
  assert.ok(messages.some((m) => m.system && /added named_stranger/.test(m.body)), JSON.stringify(messages.map((m) => m.body)));
});
