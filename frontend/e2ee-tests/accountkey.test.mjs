// Account keys (docs/security/account-keys.md): keys derived from the password on the device, the sealed account
// key, and device signatures by it.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  KDF_FLOOR, deriveKeys, deviceSignatureMessage, newAccountKey, openAccountKey, sealAccountKey, signDevice,
  verifyDevice,
} from '../src/e2ee/accountKey.js';

const SALT = 'c2hpZWxkLXRlc3Qtc2FsdA=='; // 16 bytes, base64
const USER = 7;

test('the password gives two unrelated keys, the same every time; only auth is for the server', async () => {
  const a = await deriveKeys('correct horse battery', SALT, KDF_FLOOR, 'alice');
  const b = await deriveKeys('correct horse battery', SALT, KDF_FLOOR, 'alice');
  assert.match(a.auth, /^[0-9a-f]{64}$/);
  assert.equal(a.auth, b.auth);
  assert.deepEqual([...a.wrap], [...b.wrap]);
  assert.notEqual(a.auth, Buffer.from(a.wrap).toString('hex'));
  assert.notEqual((await deriveKeys('correct horse batterz', SALT, KDF_FLOOR, 'alice')).auth, a.auth);
  assert.notEqual((await deriveKeys('correct horse battery', 'b3RoZXItc2FsdC0xMjM0NQ==', KDF_FLOOR, 'alice')).auth, a.auth);
});

test('a server can’t weaken the key derivation', async () => {
  for (const weak of [{ N: 2 ** 10, r: 8, p: 1 }, { N: 2 ** 16, r: 1, p: 1 }, { N: 2 ** 16, r: 8, p: 0 }, {}, null]) {
    await assert.rejects(deriveKeys('pw', SALT, weak), /too weak/);
  }
  await assert.rejects(deriveKeys('pw', 'c2hvcnQ=', KDF_FLOOR), /salt/); // too short
});

test('the account key opens only with the right password-derived key and for the same account', async () => {
  const { wrap } = await deriveKeys('correct horse battery', SALT, KDF_FLOOR, 'alice');
  const key = newAccountKey();
  const sealed = await sealAccountKey(wrap, USER, key.secretKey);
  assert.deepEqual([...(await openAccountKey(wrap, USER, sealed))], [...key.secretKey]);
  const other = await deriveKeys('another password', SALT, KDF_FLOOR, 'alice');
  assert.equal(await openAccountKey(other.wrap, USER, sealed), null);
  assert.equal(await openAccountKey(wrap, USER + 1, sealed), null);
  assert.equal(await openAccountKey(wrap, USER, `${sealed.slice(0, -4)}AAAA`), null);
});

test('a device signature binds the person, the device and its key', () => {
  const key = newAccountKey();
  const sig = signDevice(key.secretKey, USER, 31, 'c2lnLWtleQ==');
  assert.ok(verifyDevice(key.publicKey, sig, USER, 31, 'c2lnLWtleQ=='));
  assert.ok(!verifyDevice(key.publicKey, sig, USER, 32, 'c2lnLWtleQ=='));
  assert.ok(!verifyDevice(key.publicKey, sig, USER + 1, 31, 'c2lnLWtleQ=='));
  assert.ok(!verifyDevice(key.publicKey, sig, USER, 31, 'b3RoZXI='));
  assert.ok(!verifyDevice(newAccountKey().publicKey, sig, USER, 31, 'c2lnLWtleQ=='));
  assert.ok(!verifyDevice(key.publicKey, 'not base64!', USER, 31, 'c2lnLWtleQ=='));
  assert.equal(new TextDecoder().decode(deviceSignatureMessage(USER, 31, 'c2lnLWtleQ==')), 'shield-device-v2\n7\n31\nc2lnLWtleQ==');
});

test('the same salt gives different keys for different usernames (no attacking everyone at once)', async () => {
  const a = await deriveKeys('same password', SALT, KDF_FLOOR, 'alice');
  const b = await deriveKeys('same password', SALT, KDF_FLOOR, 'bob');
  assert.notEqual(a.auth, b.auth);
  assert.equal((await deriveKeys('same password', SALT, KDF_FLOOR, 'ALICE')).auth, a.auth);
});

test('a server can’t ask for so much work that a phone freezes', async () => {
  await assert.rejects(deriveKeys('pw', SALT, { N: 2 ** 24, r: 8, p: 1 }, 'a'), /out of range/);
});

test('credentials: only an account-signed device passes; unsigned, wrong or partial never does', async () => {
  const { defaultCredentialTypes } = await import('ts-mls');
  const { makeServer, makeDevice } = await import('./fixtures.mjs');
  const { verifyCredential, encodeIdentity, toB64 } = await import('../src/e2ee/mls.js');
  const server = await makeServer();
  const dev = await makeDevice(server, 7, 'alice', 31, { account: null });
  const credential = (extra) => ({ credentialType: defaultCredentialTypes.basic, identity: encodeIdentity({ ...dev.identity, ...extra }) });
  const key = newAccountKey();
  const sig = signDevice(key.secretKey, 7, 31, toB64(dev.sig.publicKey));
  const accountKey = toB64(key.publicKey);
  assert.equal(await verifyCredential(credential({}), dev.sig.publicKey, server.publicKey), false); // unsigned: refused
  assert.equal(await verifyCredential(credential({ accountKey, accountSig: sig }), dev.sig.publicKey, server.publicKey), true);
  const forged = signDevice(newAccountKey().secretKey, 7, 31, toB64(dev.sig.publicKey));
  assert.equal(await verifyCredential(credential({ accountKey, accountSig: forged }), dev.sig.publicKey, server.publicKey), false);
  assert.equal(await verifyCredential(credential({ accountKey }), dev.sig.publicKey, server.publicKey), false);
  assert.equal(await verifyCredential(credential({ accountSig: sig }), dev.sig.publicKey, server.publicKey), false);
});
