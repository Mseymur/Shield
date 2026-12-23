// End to end: real E2EE client (memory store) against the real Flask server and Postgres.
// TEST_DATABASE_URL=postgresql://... SHIELD_PYTHON=/path/to/venv/python node --test frontend/e2ee-tests/
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { createHmac, randomBytes, randomInt } from 'node:crypto';
import { dirname, resolve } from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { createApi } from '../src/e2ee/api.js';
import { decryptName, encryptName, joinCodeWithKey, newNameKey, splitJoinCode } from '../src/e2ee/chatName.js';
import { createE2EEClient } from '../src/e2ee/client.js';
import { deserializeState } from '../src/e2ee/mls.js';
import { TERMS_VERSION } from '../src/pages/legal/version.js';
import { createMemoryStore } from '../src/e2ee/store.js';
import { freePort, logIn, secretOf, signUp } from './live.mjs';

const DB = process.env.TEST_DATABASE_URL;
const NAME_CT = 'c3RhbmRzIGluIGZvciBhbiBlbmNyeXB0ZWQgbmFtZQ' + 'A'.repeat(20); // the server never reads names
const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const PORT = await freePort();
const BASE = `http://127.0.0.1:${PORT}`;
const RUN = randomBytes(3).toString('hex'); // unique usernames so reruns don't need a DB reset
let server;

function totp(secretBase32, offsetSteps = 0) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const bits = [...secretBase32.replace(/=+$/, '')].map((c) => alphabet.indexOf(c).toString(2).padStart(5, '0')).join('');
  const key = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000) + offsetSteps));
  const mac = createHmac('sha1', key).update(counter).digest();
  const offset = mac[mac.length - 1] & 0xf;
  return String((mac.readUInt32BE(offset) & 0x7fffffff) % 1e6).padStart(6, '0');
}

// A browser: one cookie jar, its own IP (per-IP rate limits), its own E2EE store
function browser({ accountSecret = () => null } = {}) {
  let cookie = '';
  const ip = `10.${randomInt(255)}.${randomInt(255)}.${randomInt(255)}`;
  const faults = { dropNextCommitResponse: false, refuseCommits: 0 };
  const store = createMemoryStore();
  const http = async (path, options = {}) => {
    if (faults.refuseCommits && path.endsWith('/commits') && options.method === 'POST') {
      faults.refuseCommits -= 1;
      return new Response(JSON.stringify({ error: 'stale epoch' }), { status: 409, headers: { 'content-type': 'application/json' } });
    }
    const response = await fetch(BASE + path, { ...options, headers: { ...options.headers, cookie, 'X-Real-IP': ip } });
    const session = response.headers.getSetCookie().find((c) => c.startsWith('session='));
    if (session) cookie = session.split(';')[0];
    if (faults.tamper && path.includes('/messages') && options.method === 'GET') { // a lying server rewrites what it serves
      const body = faults.tamper(path, await response.json());
      return new Response(JSON.stringify(body), { status: response.status, headers: { 'content-type': 'application/json' } });
    }
    if (faults.dropNextCommitResponse && path.endsWith('/commits') && options.method === 'POST') {
      faults.dropNextCommitResponse = false;
      throw new TypeError('network connection lost'); // the server already stored the commit
    }
    return response;
  };
  const form = (path, fields) => http(path, { method: 'POST', body: new URLSearchParams(fields) }).then((r) => r.json());
  return { http, form, faults, store, e2ee: createE2EEClient({ api: createApi(http), store, accountSecret }) };
}

// One signed-in device at a time: signing in elsewhere signed this browser out. Sign it back in (same cookie jar,
// same keys); a real user would wait for the next authenticator code, the test forgets the last one used instead.
const signBackIn = (b) => logIn(b, b);

// A new device for this account, signed in with the password (so it signs itself with the account key)
async function signIn(account) {
  const b = browser({ accountSecret: secretOf(account) });
  await logIn(b, account);
  await b.e2ee.init();
  return { ...b, username: account.username, userId: account.userId };
}

// Signed up the way the app does (live.mjs signUp): the device carries its account's signature
async function user(name) {
  const account = {};
  const b = browser({ accountSecret: () => secretOf(account)() });
  Object.assign(account, await signUp(b, `${name}_${RUN}`));
  await b.e2ee.init();
  return { ...b, ...account };
}

const texts = (history) => history.messages.filter((m) => !m.system)
  .map((m) => `${m.sender.username.split('_')[0]}: ${m.body}`);
const events = (history) => history.messages.filter((m) => m.system).map((m) => m.body.replace(/_[0-9a-f]{6}/g, ''));

before(async () => {
  if (!DB) return;
  const fernetKey = `${randomBytes(32).toString('base64url')}=`;
  server = spawn(process.env.SHIELD_PYTHON || 'python3',
    ['-c', `import Chat; Chat.app.run(host='127.0.0.1', port=${PORT})`],
    { cwd: REPO, env: { ...process.env, DATABASE_URL: DB, SECRET_KEY: 'e2ee-test', MASTER_KEY: fernetKey, FLASK_ENV: 'development',
      TRUST_X_REAL_IP: '1' }, stdio: 'ignore' });
  for (let i = 0; i < 100; i += 1) {
    try {
      if ((await fetch(`${BASE}/api/e2ee/server-key`)).ok) return;
    } catch { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error('Flask did not start');
});

after(() => server?.kill());

test('three people, invites, approval, removal and delete, with no plaintext on the server', { skip: !DB }, async () => {
  const alice = await user('alice');
  const bob = await user('bob');
  const carol = await user('carol');

  const created = await alice.form('/api/chats/create', { name_ct: NAME_CT, is_group: '1', e2ee: '1' });
  const chat = created.chat;
  await alice.e2ee.createGroup(chat.id);

  // Bob uses the invite: that only queues his device. A member's device must add him.
  assert.equal((await bob.form('/api/chats/join', { chat_code: chat.join_code })).pending, true);
  assert.equal((await bob.e2ee.sync(chat.id)).status, 'pending');
  assert.equal(await alice.e2ee.approveJoinRequests(chat.id), 1);
  assert.equal((await bob.e2ee.sync(chat.id)).status, 'joined');

  const hiBobId = await alice.e2ee.send(chat.id, 'hi bob');
  await bob.e2ee.send(chat.id, 'hi alice');
  assert.deepEqual(texts(await bob.e2ee.sync(chat.id)), ['alice: hi bob', 'bob: hi alice']);
  assert.deepEqual(texts(await alice.e2ee.sync(chat.id)), ['alice: hi bob', 'bob: hi alice']);

  // A member can't overwrite someone else's message by reusing its id, and garbage payloads are ignored
  await bob.e2ee.sendPayload(chat.id, { t: 'text', body: 'tampered', id: hiBobId, mid: hiBobId });
  await bob.e2ee.sendPayload(chat.id, 'not even an object');
  await bob.e2ee.send(chat.id, 'still in sync');
  assert.deepEqual(texts(await alice.e2ee.sync(chat.id)),
    ['alice: hi bob', 'bob: hi alice', 'bob: tampered', 'bob: still in sync']);

  // Carol joins later: in a group she comes in only once every member approved, and sees nothing from before
  await carol.form('/api/chats/join', { chat_code: chat.join_code });
  assert.equal(await bob.e2ee.approveJoinRequests(chat.id), 0); // bob's yes alone isn't enough
  assert.equal((await carol.e2ee.sync(chat.id)).status, 'pending');
  assert.equal(await alice.e2ee.approveJoinRequests(chat.id), 1); // the last yes adds her
  assert.deepEqual(texts(await carol.e2ee.sync(chat.id)), []);
  // Membership changes are visible in the conversation itself, with who approved
  assert.ok(events(await bob.e2ee.sync(chat.id)).includes('alice added carol (approved by you, alice)'),
    events(await bob.e2ee.sync(chat.id)).join(' | '));
  assert.ok(events(await alice.e2ee.sync(chat.id)).includes('You added carol (approved by bob, you)'));

  // A non-owner cannot remove anyone (server refuses; other clients would reject it too)
  await assert.rejects(bob.e2ee.removeUser(chat.id, carol.userId), (e) => e.status === 403);

  // Racing a removal against a message: both land, in some order, and Alice reads Carol's message
  await Promise.all([alice.e2ee.removeUser(chat.id, bob.userId), carol.e2ee.send(chat.id, 'racing the commit')]);
  await carol.e2ee.send(chat.id, 'bob is gone');
  const aliceView = texts(await alice.e2ee.sync(chat.id));
  assert.ok(aliceView.includes('carol: racing the commit') && aliceView.includes('carol: bob is gone'), aliceView);

  const bobView = await bob.e2ee.sync(chat.id).catch((e) => ({ status: e.status === 404 ? 'removed' : e.message, messages: [] }));
  assert.equal(bobView.status, 'removed');
  assert.ok(!texts(bobView).includes('carol: bob is gone'));
  assert.equal((await bob.http(`/api/e2ee/chats/${chat.id}/messages`)).status, 404);

  // Delete-for-everyone is itself an encrypted instruction
  const target = (await carol.e2ee.sync(chat.id)).messages.find((m) => m.body === 'bob is gone');
  await carol.e2ee.deleteMessage(chat.id, target.id);
  assert.ok(!texts(await alice.e2ee.sync(chat.id)).includes('carol: bob is gone'));

  const stored = execFileSync('psql', [DB, '-Atc', `SELECT data FROM mls_messages WHERE chat_id = ${chat.id}`], { encoding: 'utf8' })
    .trim().split('\n').map((b64) => Buffer.from(b64, 'base64').toString('latin1')).join('\n');
  for (const secret of ['hi bob', 'hi alice', 'racing the commit', 'bob is gone']) {
    assert.ok(!stored.includes(secret), `plaintext "${secret}" found in database`);
  }
});

test('leave, decline, pending joins and matching safety numbers', { skip: !DB }, async () => {
  const alice = await user('alice2');
  const bob = await user('bob2');
  const dave = await user('dave2');
  const { chat } = await alice.form('/api/chats/create', { name_ct: NAME_CT, is_group: '1', e2ee: '1' });
  await alice.e2ee.createGroup(chat.id);
  // The UI takes chat ids from the URL, i.e. as strings: the client must treat "7" and 7 as the same chat
  assert.equal((await alice.e2ee.sync(String(chat.id))).status, 'joined');
  // A stray request from a device that is already in the group is declined, never added twice
  await alice.e2ee.requestDeviceJoin(String(chat.id));
  assert.equal(await alice.e2ee.approveJoinRequests(String(chat.id)), 0);
  assert.deepEqual(await alice.e2ee.joinRequests(chat.id), []);

  await bob.form('/api/chats/join', { chat_code: chat.join_code });
  await dave.form('/api/chats/join', { chat_code: chat.join_code });
  assert.deepEqual((await dave.e2ee.pendingJoins()).map((c) => c.chat_id), [chat.id]);
  const requests = await alice.e2ee.joinRequests(chat.id);
  const daveRequest = requests.find((r) => r.username === dave.username);
  await alice.e2ee.declineJoinRequest(chat.id, daveRequest.id);
  assert.equal(await alice.e2ee.approveJoinRequests(chat.id), 1);
  assert.deepEqual(await dave.e2ee.pendingJoins(), []);
  assert.equal((await bob.e2ee.sync(chat.id)).status, 'joined');

  const fromAlice = await alice.e2ee.safetyNumber(chat.id, bob.userId);
  assert.match(fromAlice, /^(\d{5} ){11}\d{5}$/);
  assert.equal(await bob.e2ee.safetyNumber(chat.id, alice.userId), fromAlice);

  // Verification pins Bob's device keys; a new device for Bob makes it loud
  assert.equal(await alice.e2ee.verificationStatus(chat.id, bob.userId), 'unverified');
  const bobKeys = async () => (await alice.e2ee.groupMembers(chat.id))
    .filter((m) => m.userId === bob.userId).map((m) => Buffer.from(m.signatureKey).toString('hex'));
  const laptopKeys = await bobKeys();
  assert.deepEqual(await alice.e2ee.keyChanges(chat.id), []); // first sight: accepted without asking
  await alice.e2ee.verifyContact(chat.id, bob.userId);
  assert.equal(await alice.e2ee.verificationStatus(chat.id, bob.userId), 'verified');
  const bobPhone = await signIn(bob);
  await bobPhone.e2ee.sync(chat.id);
  await bobPhone.e2ee.requestDeviceJoin(chat.id);
  await alice.e2ee.approveJoinRequests(chat.id);
  await alice.e2ee.sync(chat.id);
  // Bob's account vouches for his phone (account keys): he stays verified, and there's nothing to ask about
  assert.equal(await alice.e2ee.verificationStatus(chat.id, bob.userId), 'verified');
  assert.deepEqual(await alice.e2ee.keyChanges(chat.id), []);

  await signBackIn(bob); // the phone signed in, so this browser was signed out
  // Back on the laptop, whose key takes the phone's place again: a key already accepted is never asked about twice
  await bob.e2ee.sync(chat.id);
  await bob.e2ee.requestDeviceJoin(chat.id);
  await alice.e2ee.approveJoinRequests(chat.id);
  await alice.e2ee.sync(chat.id);
  assert.equal((await bob.e2ee.sync(chat.id)).status, 'joined');
  assert.deepEqual(await bobKeys(), laptopKeys);
  assert.deepEqual(await alice.e2ee.keyChanges(chat.id), []);
  await bob.e2ee.leave(chat.id);
  assert.deepEqual(await bob.e2ee.sync(chat.id), { status: 'pending', messages: [], replaced: null }); // nothing kept here
  await alice.e2ee.sync(chat.id); // owner's device removes Bob's keys from the group
  assert.deepEqual((await alice.e2ee.groupMembers(chat.id)).map((m) => m.userId), [alice.userId]);
  await alice.e2ee.send(chat.id, 'after bob left');
  assert.deepEqual(texts(await alice.e2ee.sync(chat.id)), ['alice2: after bob left']);
});


test('review fixes: lost commit response, delete rights, revoked devices, no downgrade', { skip: !DB }, async () => {
  const alice = await user('alice3');
  const bob = await user('bob3');
  const carol = await user('carol3');
  const { chat } = await alice.form('/api/chats/create', { name_ct: NAME_CT, is_group: '1', e2ee: '1' });
  await alice.e2ee.createGroup(chat.id);
  for (const member of [bob, carol]) await member.form('/api/chats/join', { chat_code: chat.join_code });
  await alice.e2ee.approveJoinRequests(chat.id);
  await bob.e2ee.sync(chat.id);
  await carol.e2ee.sync(chat.id);

  // Only the author (or the owner) can delete a message for everyone
  const bobMessage = await bob.e2ee.send(chat.id, 'bob wrote this');
  await carol.e2ee.sendPayload(chat.id, { t: 'delete', id: bobMessage });
  assert.ok(texts(await alice.e2ee.sync(chat.id)).includes('bob3: bob wrote this'), 'a non-owner deleted someone else\'s message');
  await alice.e2ee.deleteMessage(chat.id, bobMessage); // the owner may moderate
  assert.ok(!texts(await bob.e2ee.sync(chat.id)).includes('bob3: bob wrote this'));

  // A second browser for Bob joins, then Bob revokes it: the owner's device removes its keys from the group
  const bobLaptop = await signIn(bob);
  assert.equal((await bobLaptop.e2ee.sync(chat.id)).status, 'joined'); // joins by itself, replacing Bob's browser
  assert.ok(events(await carol.e2ee.sync(chat.id)).includes('bob3 signed in on a new device'));
  await signBackIn(bob); // the laptop signed in, so this browser was signed out
  const laptop = (await bob.e2ee.listDevices()).find((d) => !d.current);
  await bob.e2ee.revokeDevice(laptop.id);

  // ...and the commit that removes it loses its response on the way back: the chat must not break
  alice.faults.dropNextCommitResponse = true;
  await alice.e2ee.sync(chat.id).catch(() => {});
  const view = await alice.e2ee.sync(chat.id);
  assert.equal(view.status, 'joined');
  assert.ok(!(await alice.e2ee.groupMembers(chat.id)).some((m) => m.deviceId === laptop.id), 'revoked device still in group');
  await alice.e2ee.send(chat.id, 'after the lost response');
  assert.ok(texts(await carol.e2ee.sync(chat.id)).includes('alice3: after the lost response'));

  // The client, not the server, decides whether a chat is end-to-end encrypted
  assert.equal(await carol.e2ee.isKnownE2EE(String(chat.id)), true);
});

test('commits the server refuses each use up their encryption key, and the chat carries on', { skip: !DB }, async () => {
  const alice = await user('refusedowner');
  const bob = await user('refusedjoiner');
  const { chat } = await alice.form('/api/chats/create', { name_ct: NAME_CT, is_group: '1', e2ee: '1' });
  await alice.e2ee.createGroup(chat.id);
  await bob.form('/api/chats/join', { chat_code: chat.join_code });
  const handshakes = async () => {
    const state = deserializeState((await alice.store.getGroup(chat.id)).state);
    return state.secretTree.leafNodes[state.privatePath.leafIndex * 2]?.handshake.generation ?? 0;
  };
  const before = await handshakes();
  alice.faults.refuseCommits = 2; // both tries
  await assert.rejects(alice.e2ee.approveJoinRequests(chat.id));
  assert.equal(await handshakes(), before + 2);
  assert.equal((await alice.store.getGroup(chat.id)).pendingCommit, null);
  await alice.e2ee.approveJoinRequests(chat.id);
  await alice.e2ee.send(chat.id, 'after two refusals');
  assert.ok(texts(await bob.e2ee.sync(chat.id)).includes('refusedowner: after two refusals'));
});

test('a new group neither shows nor erases an earlier chat with the same id', { skip: !DB }, async () => {
  const alice = await user('alice4');
  const { chat } = await alice.form('/api/chats/create', { name_ct: NAME_CT, is_group: '1', e2ee: '1' });
  await alice.e2ee.createGroup(chat.id);
  await alice.e2ee.send(chat.id, 'from the old chat');
  // The same id again on this browser (a server database restored, or a server that wants it gone): refused
  await assert.rejects(alice.e2ee.createGroup(chat.id), /already has a chat/);
  assert.deepEqual((await alice.e2ee.sync(chat.id)).messages.filter((m) => !m.system).map((m) => m.body), ['from the old chat']);
});

const DAY_SECONDS = 86400;
const visible = (history) => history.messages.filter((m) => !m.system && !m.deleted);
const psql = (sql) => execFileSync('psql', [DB, '-Atc', sql], { encoding: 'utf8' }).trim();

async function groupOf(owner, others, name) {
  const { chat } = await owner.form('/api/chats/create', { name_ct: NAME_CT, is_group: '1', e2ee: '1' });
  await owner.e2ee.createGroup(chat.id);
  const inside = [];
  for (const other of others) {
    await other.form('/api/chats/join', { chat_code: chat.join_code });
    for (const member of inside) await member.e2ee.approveJoinRequests(chat.id); // everyone already in says yes
    await owner.e2ee.approveJoinRequests(chat.id);
    assert.equal((await other.e2ee.sync(chat.id)).status, 'joined');
    inside.push(other);
  }
  return chat;
}

test('a deleted account disappears from every chat, as if it had never been there', { skip: !DB }, async () => {
  const alice = await user('alice5');
  const bob = await user('bob5');
  const carol = await user('carol5');
  const chat = await groupOf(alice, [bob, carol], 'erasure');
  await bob.e2ee.send(chat.id, 'bob was here');
  await carol.e2ee.send(chat.id, 'carol stays');
  assert.ok(texts(await carol.e2ee.sync(chat.id)).includes('bob5: bob was here'));
  assert.ok(texts(await alice.e2ee.sync(chat.id)).includes('bob5: bob was here'));

  const deleted = await bob.form('/api/delete-account', { auth: bob.auth, totp_code: totp(bob.secret, 1) });
  assert.ok(deleted.success, JSON.stringify(deleted));

  for (const member of [alice, carol, alice]) { // alice twice: her device removes bob's keys, then purges that event
    const view = await member.e2ee.sync(chat.id);
    assert.deepEqual(texts(view), ['carol5: carol stays'], member.username);
    assert.ok(!events(view).some((line) => line.includes('bob5')), events(view).join(' | '));
  }
  assert.ok(!(await alice.e2ee.groupMembers(chat.id)).some((m) => m.userId === bob.userId), 'bob still holds keys');
});

test('a chat its owner deleted is erased from members’ devices', { skip: !DB }, async () => {
  const alice = await user('alice6');
  const bob = await user('bob6');
  const chat = await groupOf(alice, [bob], 'short-lived');
  await alice.e2ee.send(chat.id, 'soon gone');
  await bob.e2ee.sync(chat.id);
  const listedAt = Date.now();
  assert.ok((await alice.form(`/api/chats/${chat.id}/delete`, {})).success);
  await bob.e2ee.forgetChatsNotIn([], listedAt);
  assert.equal(await bob.e2ee.isKnownE2EE(chat.id), false);
  // A group created after the list was fetched is never swept away by that stale list
  const fresh = await groupOf(bob, [], 'brand new');
  await bob.e2ee.forgetChatsNotIn([], listedAt);
  assert.equal(await bob.e2ee.isKnownE2EE(fresh.id), true);
});

test('delete for everyone leaves a placeholder; delete for me stays local', { skip: !DB }, async () => {
  const alice = await user('alice7');
  const bob = await user('bob7');
  const carol = await user('carol7');
  const chat = await groupOf(alice, [bob, carol], 'deletes');
  const bobs = await bob.e2ee.send(chat.id, 'oops');
  const carols = await carol.e2ee.send(chat.id, 'spam');
  const alices = await alice.e2ee.send(chat.id, 'note to self');
  await alice.e2ee.sync(chat.id);

  await bob.e2ee.deleteMessage(chat.id, bobs);
  await alice.e2ee.deleteMessage(chat.id, carols); // the owner moderates
  await assert.rejects(carol.e2ee.deleteMessage(chat.id, alices), /only/i); // members can't delete others' messages
  const seen = (await carol.e2ee.sync(chat.id)).messages;
  assert.deepEqual(seen.filter((m) => m.deleted).map((m) => [m.id, m.deletedBy, m.body]),
    [[bobs, 'author', ''], [carols, 'owner', '']]);
  assert.equal(psql(`SELECT count(*) FROM mls_messages WHERE id = ${bobs}`), '0'); // the author's server copy goes too

  await alice.e2ee.deleteForMe(chat.id, alices);
  assert.ok(!(await alice.e2ee.sync(chat.id)).messages.some((m) => m.id === alices));
  assert.ok(texts(await bob.e2ee.sync(chat.id)).includes('alice7: note to self'));
});

test('clearing a chat for everyone: one instruction, the same rights as a single delete', { skip: !DB }, async () => {
  const alice = await user('alice40');
  const bob = await user('bob40');
  const carol = await user('carol40');
  const chat = await groupOf(alice, [bob, carol], 'clears');
  await bob.e2ee.send(chat.id, 'bob one');
  await carol.e2ee.send(chat.id, 'carol one');
  await bob.e2ee.sync(chat.id);
  await bob.e2ee.send(chat.id, 'bob two');

  // A member clears: only their own messages go from everyone's devices; their own device clears everything
  await bob.e2ee.clearForEveryone(chat.id);
  assert.deepEqual(texts(await bob.e2ee.sync(chat.id)), []);
  const carolSees = await carol.e2ee.sync(chat.id);
  assert.deepEqual(texts(carolSees), ['carol40: carol one']);
  assert.ok(events(carolSees).includes('bob40 deleted their messages'), events(carolSees).join(' | '));

  // The owner clears: everyone's messages go, and a message sent after the clear stays
  await carol.e2ee.send(chat.id, 'carol two');
  await alice.e2ee.sync(chat.id);
  await alice.e2ee.clearForEveryone(chat.id);
  await carol.e2ee.send(chat.id, 'after the clear');
  const carolAfter = await carol.e2ee.sync(chat.id);
  assert.deepEqual(texts(carolAfter), ['carol40: after the clear']);
  assert.ok(events(carolAfter).includes('alice40 cleared the chat'));
  assert.ok(!(await carol.e2ee.storedMessages(chat.id)).some((m) => m.deleted)); // gone, not 400 placeholders
});

test('a group removes someone by vote: everyone else agrees, the person never sees the vote', { skip: !DB }, async () => {
  const alice = await user('alice41');
  const bob = await user('bob41');
  const carol = await user('carol41');
  const dave = await user('dave41');
  const chat = await groupOf(alice, [bob, carol, dave], 'votes');
  for (const who of [bob, carol, dave]) await who.e2ee.sync(chat.id);

  const voteId = await bob.e2ee.startRemovalVote(chat.id, dave.userId);
  assert.deepEqual(await dave.e2ee.removalVotes(chat.id), []); // the person concerned isn't shown it
  const [seen] = await carol.e2ee.removalVotes(chat.id);
  assert.deepEqual([seen.id, seen.targetId, seen.agreed, seen.needed, seen.myVote], [voteId, dave.userId, 1, 3, null]);
  assert.deepEqual(await carol.e2ee.castRemovalVote(chat.id, voteId, true), { removed: false });
  assert.deepEqual(await alice.e2ee.castRemovalVote(chat.id, voteId, true), { removed: true }); // the last yes commits

  const daveView = await dave.e2ee.sync(chat.id).catch((e) => ({ status: e.status === 404 ? 'removed' : e.message }));
  assert.equal(daveView.status, 'removed');
  assert.ok(events(await carol.e2ee.sync(chat.id)).some((line) => line.includes('dave41 was removed by a vote')));
  await bob.e2ee.sync(chat.id);
  assert.deepEqual((await bob.e2ee.groupMembers(chat.id)).map((m) => m.userId).sort((a, b) => a - b),
    [alice.userId, bob.userId, carol.userId].sort((a, b) => a - b));

  // A no ends a vote at once, and a member can't just remove someone without one
  const second = await bob.e2ee.startRemovalVote(chat.id, carol.userId);
  await alice.e2ee.castRemovalVote(chat.id, second, false);
  assert.deepEqual(await bob.e2ee.removalVotes(chat.id), []);
  await assert.rejects(bob.e2ee.removeUser(chat.id, carol.userId));
});

test('disappearing messages: agreed through the group, enforced by every device', { skip: !DB }, async () => {
  const alice = await user('alice8');
  const bob = await user('bob8');
  const carol = await user('carol8');
  const chat = await groupOf(alice, [bob], 'ephemeral');
  await alice.e2ee.setTimer(chat.id, DAY_SECONDS);
  await assert.rejects(alice.e2ee.setTimer(chat.id, 12345), /disappearing/i);
  const bobView = await bob.e2ee.sync(chat.id);
  assert.equal(await bob.e2ee.timer(chat.id), DAY_SECONDS);
  assert.ok(events(bobView).includes('alice8 set messages to disappear after 24 hours'), events(bobView).join(' | '));

  const sentAt = Date.now();
  const id = await bob.e2ee.send(chat.id, 'burn after reading');
  assert.equal(psql(`SELECT expires_at IS NOT NULL FROM mls_messages WHERE id = ${id}`), 't');
  // A server that post-dates the message can't make it live longer on members' devices
  psql(`UPDATE mls_messages SET created_at = now() + interval '30 days' WHERE id = ${id}`);
  const received = (await alice.e2ee.sync(chat.id)).messages.find((m) => m.id === id);
  assert.ok(received.expiresAt <= Date.now() + DAY_SECONDS * 1000 + 1000, String(received.expiresAt));
  assert.ok((await bob.e2ee.sync(chat.id)).messages.find((m) => m.id === id).expiresAt >= sentAt + DAY_SECONDS * 1000);

  await alice.e2ee.purgeExpired(chat.id, Date.now() + 2 * DAY_SECONDS * 1000);
  assert.ok(!(await alice.e2ee.sync(chat.id)).messages.some((m) => m.id === id));

  // Someone added later learns the setting even though they can't read the earlier announcement
  await carol.form('/api/chats/join', { chat_code: chat.join_code });
  await bob.e2ee.approveJoinRequests(chat.id);
  await alice.e2ee.approveJoinRequests(chat.id);
  await carol.e2ee.sync(chat.id);
  assert.equal(await carol.e2ee.timer(chat.id), DAY_SECONDS);
  assert.ok(!events(await bob.e2ee.sync(chat.id)).slice(1).some((line) => line.includes('disappearing')),
    're-announcing an unchanged timer must not spam existing members');

  await bob.e2ee.setTimer(chat.id, 0);
  await alice.e2ee.sync(chat.id);
  assert.equal(await alice.e2ee.timer(chat.id), 0);
  const plain = await alice.e2ee.send(chat.id, 'kept');
  assert.equal(psql(`SELECT expires_at IS NULL FROM mls_messages WHERE id = ${plain}`), 't');
  assert.equal(visible(await bob.e2ee.sync(chat.id)).at(-1).expiresAt, undefined);
});

test('review fixes: a lying server cannot erase people still in the chat, own history, or verification', { skip: !DB }, async () => {
  const alice = await user('alice9');
  const bob = await user('bob9');
  const carol = await user('carol9');
  const chat = await groupOf(alice, [bob, carol], 'liars');
  const other = await groupOf(alice, [], 'unrelated');
  await bob.e2ee.send(chat.id, 'still here');
  await alice.e2ee.sync(chat.id);
  await alice.e2ee.verifyContact(chat.id, bob.userId);
  await carol.e2ee.sync(chat.id);
  const before = { texts: texts(await carol.e2ee.sync(chat.id)), events: events(await carol.e2ee.sync(chat.id)) };

  alice.faults.tamper = (path, body) => ({ ...body, erased_user_ids: [bob.userId, alice.userId] });
  await alice.e2ee.sync(other.id);
  await alice.e2ee.sync(chat.id);
  alice.faults.tamper = null;
  assert.equal(await alice.e2ee.verificationStatus(chat.id, bob.userId), 'verified'); // pins never follow server data
  assert.ok(texts(await alice.e2ee.sync(chat.id)).includes('bob9: still here')); // bob still holds keys here

  carol.faults.tamper = (path, body) => ({ ...body, erased_user_ids: [alice.userId, bob.userId, carol.userId] });
  const view = await carol.e2ee.sync(chat.id);
  carol.faults.tamper = null;
  assert.deepEqual({ texts: texts(view), events: events(view) }, before);
});

test('review fixes: concurrent timer changes converge on every device', { skip: !DB }, async () => {
  const alice = await user('alice10');
  const bob = await user('bob10');
  const chat = await groupOf(alice, [bob], 'race');
  await alice.e2ee.setTimer(chat.id, DAY_SECONDS);
  await bob.e2ee.sync(chat.id);
  await Promise.all([alice.e2ee.setTimer(chat.id, 7 * DAY_SECONDS), bob.e2ee.setTimer(chat.id, 0)]);
  for (const member of [alice, bob, alice, bob]) await member.e2ee.sync(chat.id);
  assert.equal(await alice.e2ee.timer(chat.id), await bob.e2ee.timer(chat.id));
});

test('review fixes: a long gap of erased messages does not cut a sender off', { skip: !DB }, async () => {
  const alice = await user('alice11');
  const bob = await user('bob11');
  const chat = await groupOf(alice, [bob], 'gap');
  for (let i = 0; i < 205; i += 1) {
    if (i % 100 === 0) psql('DELETE FROM rate_limits');
    await bob.e2ee.send(chat.id, `m${i}`);
  }
  psql(`DELETE FROM mls_messages WHERE chat_id = ${chat.id} AND kind = 'application'`); // expired while alice was away
  psql('DELETE FROM rate_limits');
  await bob.e2ee.send(chat.id, 'after the gap');
  assert.ok(texts(await alice.e2ee.sync(chat.id)).includes('bob11: after the gap'));
});

test('review fixes: local chats are only forgotten when the server confirms, and expiry reaches unopened chats', { skip: !DB }, async () => {
  const alice = await user('alice12');
  const bob = await user('bob12');
  const chat = await groupOf(alice, [bob], 'keep');
  await alice.e2ee.send(chat.id, 'precious');
  await bob.e2ee.forgetChatsNotIn([], Date.now()); // a list missing the chat isn't enough on its own
  assert.equal(await bob.e2ee.isKnownE2EE(chat.id), true);

  await alice.e2ee.setTimer(chat.id, DAY_SECONDS);
  const id = await alice.e2ee.send(chat.id, 'short-lived');
  await bob.e2ee.sync(chat.id);
  await bob.e2ee.purgeAllExpired(Date.now() + 2 * DAY_SECONDS * 1000);
  assert.ok(!(await bob.e2ee.sync(chat.id)).messages.some((m) => m.id === id));
});

test('a community: only its owner lets people in, and members’ devices hold to that', { skip: !DB }, async () => {
  const alice = await user('alice13');
  const bob = await user('bob13');
  const carol = await user('carol13');
  const { chat } = await alice.form('/api/chats/create', { name_ct: NAME_CT, is_group: '1', e2ee: '1', kind: 'community' });
  assert.equal(chat.kind, 'community');
  await alice.e2ee.createGroup(chat.id, 'community');
  await bob.form('/api/chats/join', { chat_code: chat.join_code });
  assert.equal(await alice.e2ee.approveJoinRequests(chat.id), 1); // no vote: the owner decides
  assert.equal((await bob.e2ee.sync(chat.id)).status, 'joined');
  await carol.form('/api/chats/join', { chat_code: chat.join_code });
  assert.equal(await bob.e2ee.approveJoinRequests(chat.id), 0); // bob doesn't even see the request
  assert.equal(await alice.e2ee.approveJoinRequests(chat.id), 1);
  assert.equal((await carol.e2ee.sync(chat.id)).status, 'joined');
  await alice.e2ee.send(chat.id, 'welcome both');
  assert.deepEqual(texts(await carol.e2ee.sync(chat.id)), ['alice13: welcome both']);
});

test('chat names are end-to-end encrypted: the key travels in the join code and to members’ new devices', { skip: !DB }, async () => {
  const alice = await user('alice14');
  const bob = await user('bob14');
  const key = newNameKey();
  const { chat } = await alice.form('/api/chats/create', { name_ct: await encryptName(key, 'Book club'), is_group: '1', e2ee: '1' });
  await alice.e2ee.rememberNameKey(chat.id, key);
  await alice.e2ee.createGroup(chat.id);
  assert.equal(psql(`SELECT coalesce(chat_name, '') FROM chats WHERE chat_id = ${chat.id}`), '');
  assert.ok(!psql(`SELECT name_ct FROM chats WHERE chat_id = ${chat.id}`).includes('Book'));

  // Bob is given the full code; only the part before the dot reaches the server
  const { serverCode, nameKey } = splitJoinCode(joinCodeWithKey(chat.join_code, key));
  const preview = await bob.form('/api/chats/preview', { chat_code: serverCode });
  assert.equal(await decryptName(nameKey, preview.chat.name_ct), 'Book club');
  await bob.form('/api/chats/join', { chat_code: serverCode });
  await bob.e2ee.rememberNameKey(chat.id, nameKey);
  await alice.e2ee.approveJoinRequests(chat.id);
  await bob.e2ee.sync(chat.id);
  assert.deepEqual(await bob.e2ee.chatName(chat.id, preview.chat), { text: 'Book club', warning: null });

  // Bob's new browser never saw the code: it gets the name key through the encrypted group
  const laptop = await signIn(bob);
  await laptop.e2ee.requestDeviceJoin(chat.id);
  await alice.e2ee.approveJoinRequests(chat.id);
  await laptop.e2ee.sync(chat.id);
  assert.equal((await laptop.e2ee.chatName(chat.id, preview.chat)).text, 'Book club');
  assert.equal((await laptop.e2ee.chatName(chat.id, { name_ct: preview.chat.name_ct.slice(0, -4) + 'AAAA' })).text, null);
});

test('one device per person in every chat: a new device replaces the old one, and switching back rejoins with history', { skip: !DB }, async () => {
  const alice = await user('alice15');
  const bob = await user('bob15');
  const chat = await groupOf(alice, [bob], 'switching');
  await alice.e2ee.send(chat.id, 'before the switch');
  await bob.e2ee.sync(chat.id);
  const bobDevices = async () => (await alice.e2ee.groupMembers(chat.id)).filter((m) => m.userId === bob.userId).map((m) => m.deviceId);
  const [laptopDevice] = await bobDevices();

  // Alice stays offline from here on: Bob's new device joins by itself (external commit), nobody adds it
  const phone = await signIn(bob); // signs the laptop out
  assert.equal((await phone.e2ee.sync(chat.id)).status, 'joined');
  await phone.e2ee.send(chat.id, 'from the phone');

  await signBackIn(bob); // back to the laptop: it was replaced, and it rejoins by itself too
  const back = await bob.e2ee.sync(chat.id);
  assert.equal(back.status, 'joined');
  assert.ok(!texts(back).includes('bob15: from the phone')); // sent before it rejoined: never readable here
  assert.ok(texts(back).includes('alice15: before the switch')); // its own history is still there
  await bob.e2ee.send(chat.id, 'back on the laptop');
  const seen = await alice.e2ee.sync(chat.id); // Alice comes back online and catches up
  assert.ok(texts(seen).includes('bob15: from the phone') && texts(seen).includes('bob15: back on the laptop'));
  assert.ok(events(seen).includes('bob15 signed in on a new device'));
  assert.deepEqual(await bobDevices(), [laptopDevice]);
});
