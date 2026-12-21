// Account keys end to end (docs/security/account-keys.md): real server, real Postgres. A new account signs up without
// the password ever reaching the server; an old account upgrades by proving its old hash; each device's MLS credential
// carries the account key's signature, which other members' devices check.
import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';

import { createApi } from '../src/e2ee/api.js';
import {
  KDF_FLOOR, accountKeyToB64, deriveKeys, newAccountKey, newSalt, openAccountKey, sealAccountKey,
} from '../src/e2ee/accountKey.js';
import { createE2EEClient } from '../src/e2ee/client.js';
import { createMemoryStore } from '../src/e2ee/store.js';
import { TERMS_VERSION } from '../src/pages/legal/version.js';
import { DB, RUN, browser, logIn, psql, secretOf, startServer, totp, user } from './live.mjs';

let stop;
before(async () => { if (DB) stop = await startServer(); });
after(() => stop?.());

const PASSWORD = 'correct horse battery staple';
const TERMS = { accept_terms: '1', terms_version: TERMS_VERSION };
const json = (b, path, method, body) => b.http(path, { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
  .then(async (r) => ({ status: r.status, data: await r.json().catch(() => null) }));

// What the sign-up page does now: derive on the device, send only `auth`, then make and seal the account key
async function signUpWithAccountKey(name) {
  const b = browser();
  const username = `${name}_${RUN}`;
  const salt = newSalt();
  const { auth, wrap } = await deriveKeys(PASSWORD, salt, KDF_FLOOR, username);
  const signup = await b.form('/signup', { ...TERMS, username, auth, salt });
  assert.ok(signup.totp_secret, JSON.stringify(signup));
  const verified = await b.form('/api/verify-2fa', { totp_code: totp(signup.totp_secret) });
  assert.ok(verified.success, JSON.stringify(verified));
  const key = newAccountKey();
  const put = await json(b, '/api/account/key', 'PUT', { public_key: accountKeyToB64(key.publicKey), sealed: await sealAccountKey(wrap, verified.user_id, key.secretKey) });
  assert.equal(put.status, 200);
  const e2ee = createE2EEClient({ api: createApi(b.http), store: createMemoryStore(), accountSecret: () => key.secretKey.slice() });
  await e2ee.init();
  return { ...b, e2ee, key, username, userId: verified.user_id, secret: signup.totp_secret, publicKey: accountKeyToB64(key.publicKey) };
}

test('the password never reaches the server, and devices carry their account signature to other members', { skip: !DB }, async () => {
  const alice = await signUpWithAccountKey('ak_alice');
  const stored = psql(`SELECT password, kdf_version FROM users WHERE username = '${alice.username}'`);
  assert.ok(stored.endsWith('|2') && !stored.includes(PASSWORD));

  const bob = await user('ak_bob');
  const { chat } = await alice.form('/api/chats/create', { name_ct: 'c3RhbmRz' + 'A'.repeat(40), is_group: '1', e2ee: '1' });
  await alice.e2ee.createGroup(chat.id);
  await bob.form('/api/chats/join', { chat_code: chat.join_code });
  await alice.e2ee.approveJoinRequests(chat.id);
  assert.equal((await bob.e2ee.sync(chat.id)).status, 'joined'); // Bob's device verified Alice's signed credential
  const aliceSeenByBob = (await bob.e2ee.groupMembers(chat.id)).find((m) => m.userId === alice.userId);
  assert.equal(aliceSeenByBob.accountKey, alice.publicKey);

  // A sign-in that sends the password is refused; one that sends the derived key works
  psql(`UPDATE users SET last_totp_step = NULL WHERE username = '${alice.username}'`);
  const raw = await browser().form('/login', { username: alice.username, password: PASSWORD, totp_code: totp(alice.secret, 1) });
  assert.ok(!raw.success);
  const params = await json(browser(), '/api/auth/params', 'POST', { username: alice.username });
  const { auth, wrap } = await deriveKeys(PASSWORD, params.data.salt, params.data.kdf, alice.username);
  const phone = browser();
  psql(`UPDATE users SET last_totp_step = NULL WHERE username = '${alice.username}'`);
  assert.ok((await phone.form('/login', { username: alice.username, auth, totp_code: totp(alice.secret, 1) })).success);
  const key = await json(phone, '/api/account/key', 'GET');
  assert.ok(await openAccountKey(wrap, alice.userId, key.data.sealed)); // the same key opens on a new device
});

// Alice (account key) and Bob in one chat; Bob's device has pinned Alice's account key
async function pinnedPair(prefix) {
  const alice = await signUpWithAccountKey(`${prefix}_a`);
  const bob = await user(`${prefix}_b`);
  const { chat } = await alice.form('/api/chats/create', { name_ct: 'c3RhbmRz' + 'A'.repeat(40), is_group: '1', e2ee: '1' });
  await alice.e2ee.createGroup(chat.id);
  await bob.form('/api/chats/join', { chat_code: chat.join_code });
  await alice.e2ee.approveJoinRequests(chat.id);
  assert.equal((await bob.e2ee.sync(chat.id)).status, 'joined');
  return { alice, bob, chat };
}

// Another signed-in session as Alice, as a passkey sign-in (or the server itself) would have
async function aliceSession(alice, offset) {
  const params = await json(browser(), '/api/auth/params', 'POST', { username: alice.username });
  const { auth } = await deriveKeys(PASSWORD, params.data.salt, params.data.kdf, alice.username);
  const b = browser();
  psql(`UPDATE users SET last_totp_step = NULL WHERE username = '${alice.username}'`);
  assert.ok((await b.form('/login', { username: alice.username, auth, totp_code: totp(alice.secret, offset) })).success);
  return b;
}

test('after a passkey sign-in the device waits for the password before joining chats, then joins signed', { skip: !DB }, async () => {
  const { alice, bob, chat } = await pinnedPair('ak_pk');
  const tablet = await aliceSession(alice, 1);
  const e2ee = createE2EEClient({ api: createApi(tablet.http), store: createMemoryStore() });
  const { deviceId } = await e2ee.init();
  assert.equal(e2ee.needsPassword(), true);
  assert.equal((await json(tablet, `/api/e2ee/devices/${deviceId}/key-packages/count`, 'GET')).data.count, 0);
  assert.notEqual((await e2ee.sync(chat.id)).status, 'joined');
  await assert.rejects(e2ee.requestDeviceJoin(chat.id), /password/);

  await e2ee.unlock(alice.key.secretKey.slice());
  assert.equal(e2ee.needsPassword(), false);
  assert.equal((await e2ee.sync(chat.id)).status, 'joined');
  await bob.e2ee.sync(chat.id);
  const seen = (await bob.e2ee.groupMembers(chat.id)).filter((m) => m.userId === alice.userId);
  assert.deepEqual(seen.map((m) => [m.deviceId, m.accountKey]), [[deviceId, alice.publicKey]]);
});

test('a device the server slips in as a pinned person is refused by the other members', { skip: !DB }, async () => {
  const { alice, bob, chat } = await pinnedPair('ak_fake');
  const server = await aliceSession(alice, 1);
  // A device signed by an account key the server made itself (it can't open Alice's)
  const forged = newAccountKey();
  const fake = createE2EEClient({ api: createApi(server.http), store: createMemoryStore(), accountSecret: () => forged.secretKey.slice() });
  await fake.init();
  assert.equal((await fake.sync(chat.id)).status, 'joined'); // the server accepted its external commit
  const view = await bob.e2ee.sync(chat.id);
  assert.equal(view.status, 'broken'); // Bob's device refuses to follow it: the fake device never reads
  const store = await bob.e2eeStore.getGroup(chat.id);
  assert.match(store.broken, /account key/); // not Alice's account key, which Bob's device has pinned
});

test('pins travel in the history backup; one that disagrees with this device’s is reported, never merged', { skip: !DB }, async () => {
  const { alice, bob } = await pinnedPair('ak_bk');
  const recoveryKey = await bob.e2ee.enableBackup();
  const fresh = async (seed) => {
    const b = browser({ accountSecret: secretOf(bob) });
    await logIn(b, bob);
    if (seed) await b.e2eeStore.put('account-pins', seed);
    await b.e2ee.init();
    return b;
  };
  const phone = await fresh();
  assert.deepEqual((await phone.e2ee.restoreBackup(recoveryKey)).pinConflicts, []);
  assert.equal((await phone.e2eeStore.get('account-pins'))[alice.userId], alice.publicKey);

  const other = accountKeyToB64(newAccountKey().publicKey);
  const tablet = await fresh({ [alice.userId]: other });
  assert.deepEqual((await tablet.e2ee.restoreBackup(recoveryKey)).pinConflicts, [alice.userId]);
  assert.equal((await tablet.e2eeStore.get('account-pins'))[alice.userId], other);
});



test('a device its account hasn’t signed waits for the password, whatever the server says about a key', { skip: !DB }, async () => {
  const alice = await user('ak_nokey');
  psql(`UPDATE users SET account_key = NULL, account_key_sealed = NULL WHERE username = '${alice.username}'`);
  const tablet = browser();
  await logIn(tablet, alice);
  const e2ee = createE2EEClient({ api: createApi(tablet.http), store: createMemoryStore() });
  await e2ee.init();
  assert.equal(e2ee.needsPassword(), true); // whatever the server says about a key, an unsigned device joins nothing
});

test('a remembered yes is for one person’s one device, and is gone once they’re in the group', { skip: !DB }, async () => {
  const alice = await user('n5_alice');
  const bob = await user('n5_bob');
  const carol = await user('n5_carol');
  const { chat } = await alice.form('/api/chats/create', { name_ct: 'c3RhbmRz' + 'A'.repeat(40), is_group: '1', e2ee: '1' });
  await alice.e2ee.createGroup(chat.id);
  await bob.form('/api/chats/join', { chat_code: chat.join_code });
  await alice.e2ee.approveJoinRequests(chat.id);
  await bob.e2ee.sync(chat.id);

  await carol.form('/api/chats/join', { chat_code: chat.join_code });
  const [request] = await bob.e2ee.joinRequests(chat.id);
  await bob.e2ee.approveJoinRequests(chat.id, [request.id]); // Bob's yes; Alice hasn't said yet
  const remembered = await bob.e2eeStore.get(`approved:${chat.id}`);
  assert.deepEqual(remembered.map(({ id, userId, deviceId }) => [id, userId, deviceId]), [[request.id, carol.userId, request.device_id]]);

  await alice.e2ee.approveJoinRequests(chat.id); // Carol is in
  await bob.e2ee.sync(chat.id);
  assert.deepEqual(await bob.e2eeStore.get(`approved:${chat.id}`), []); // the yes went with her joining
});
