// Shared MLS fixtures: a fake Shield server that certifies devices, devices, and a three-person group.
import assert from 'node:assert/strict';

import { newAccountKey, signDevice } from '../src/e2ee/accountKey.js';

import {
  addMembers, certificateMessage, createChatGroup, decodeKeyPackage, getSuite, joinFromWelcome, makeClientConfig,
  newKeyPackage, newSignatureKeyPair, toB64, fromB64,
} from '../src/e2ee/mls.js';

export const OWNER = 1;
export const CHAT = 7;

export async function makeServer() {
  const suite = await getSuite();
  const keys = await suite.signature.keygen();
  const accounts = new Map(); // each person's account key, as on a real server: their devices all carry it
  return {
    publicKey: keys.publicKey,
    accountOf: (userId) => {
      if (!accounts.has(userId)) accounts.set(userId, newAccountKey());
      return accounts.get(userId);
    },
    certify: (userId, username, deviceId, sigPub) =>
      suite.signature.sign(keys.signKey, certificateMessage(userId, username, deviceId, toB64(sigPub))).then(toB64),
  };
}

/** sig: reuse an existing signature key pair (e.g. to build a second certificate for the same key).
 *  account: { secretKey, publicKey } from newAccountKey(): the device carries that account key's signature. By default
 *  the person's own account key signs it, as every device since account keys does; null makes an unsigned device (an
 *  older one, or one only a server could make). */
export async function makeDevice(server, userId, username, deviceId, { forgeCert = false, sig, account: chosen } = {}) {
  const account = chosen === undefined ? server.accountOf(userId) : chosen;
  const keys = sig ?? await newSignatureKeyPair();
  const certificate = forgeCert ? toB64(new Uint8Array(64)) : await server.certify(userId, username, deviceId, keys.publicKey);
  const signed = account ? {
    accountKey: toB64(account.publicKey), accountSig: signDevice(account.secretKey, userId, deviceId, toB64(keys.publicKey)),
  } : {};
  const identity = { userId, username, deviceId, certificate, ...signed };
  return { identity, sig: keys, config: makeClientConfig(server.publicKey), keyPackage: () => newKeyPackage(identity, keys) };
}

// Simulate the wire: everything crosses as bytes, like through the delivery service
export const wire = (bytes) => fromB64(toB64(bytes));

export async function join(device, kp, welcomeBytes, chatId = CHAT) {
  return (await joinFromWelcome(wire(welcomeBytes), kp.publicPackage, kp.privatePackage, device.config, chatId)).state;
}

export async function groupOfThree(kind = 'group') {
  const server = await makeServer();
  const alice = await makeDevice(server, OWNER, 'alice', 11);
  const bob = await makeDevice(server, 2, 'bob', 22);
  const carol = await makeDevice(server, 3, 'carol', 33);
  let aliceState = await createChatGroup(CHAT, OWNER, await alice.keyPackage(), alice.config, kind);
  const bobKp = await bob.keyPackage();
  const carolKp = await carol.keyPackage();
  const added = await addMembers(aliceState, [decodeKeyPackage(wire(bobKp.bytes)), decodeKeyPackage(wire(carolKp.bytes))]);
  aliceState = added.state;
  const bobJoin = await joinFromWelcome(wire(added.welcomeBytes), bobKp.publicPackage, bobKp.privatePackage, bob.config, CHAT);
  const carolJoin = await joinFromWelcome(wire(added.welcomeBytes), carolKp.publicPackage, carolKp.privatePackage, carol.config, CHAT);
  assert.equal(bobJoin.ownerId, OWNER);
  return { server, alice, bob, carol, aliceState, bobState: bobJoin.state, carolState: carolJoin.state };
}
