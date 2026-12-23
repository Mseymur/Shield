// MLS (RFC 9420) primitives for Shield, on ts-mls 2.0.0 (pinned exactly; public API only). Pure functions: no
// network, no storage. Group state objects are immutable; every call returns a new one. Checks marked "review #n" close
// gaps from docs/security/ts-mls-review.md.
import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import {
  clientStateDecoder, clientStateEncoder, contentTypes, createApplicationMessage, createCommit, createGroup,
  createGroupInfoWithExternalPubAndRatchetTree, decode, decodeClientStateV1, defaultCapabilities, defaultCredentialTypes,
  defaultKeyPackageEqualityConfig, defaultKeyRetentionConfig, defaultPaddingConfig, defaultProposalTypes, encode,
  generateKeyPackageWithKey, getCiphersuiteImpl, joinGroup, joinGroupExternal, mlsMessageDecoder, mlsMessageEncoder,
  nodeTypes, processPrivateMessage, processPublicMessage, protocolVersions, senderTypes, wireformats, zeroOutUint8Array,
} from 'ts-mls';
import { verifyDevice } from './accountKey.js';

export const SUITE_NAME = 'MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519';
const MLS_VERSION = protocolVersions.mls10;
const DAY_SECONDS = 86400;
const KEY_PACKAGE_LIFETIME_DAYS = 60; // review #10: a leaked unused init key must not stay valid forever
const KEY_PACKAGE_CLOCK_SKEW_SECONDS = 3600;
const MAX_TOTAL_LIFETIME_DAYS = 90;
const PADDING_BUCKETS = [256, 1024, 4096, 16384]; // review #11: hide message length beyond these buckets
const utf8 = new TextEncoder();
const fromUtf8 = new TextDecoder();

let suitePromise;
export const getSuite = () => (suitePromise ??= getCiphersuiteImpl(SUITE_NAME));

// ts-mls takes its configuration on every call; Shield's states carry theirs (makeClientConfig) as clientConfig, which
// is never serialized
const withConfig = (state, clientConfig) => ({ ...state, clientConfig });
const contextOf = async (clientConfig) => ({
  cipherSuite: await getSuite(), authService: clientConfig.authService, clientConfig,
});
// undefined for anything unreadable; ts-mls 2 also reads versions it doesn't know, and nothing signs that field
const decodeMessage = (bytes) => {
  const message = decode(mlsMessageDecoder, bytes);
  return message?.version === MLS_VERSION ? message : undefined;
};
const encodeMessage = (message) => encode(mlsMessageEncoder, message);

const B64_CHUNK = 0x8000; // spreading a whole commit into fromCharCode overflows the call stack

export function toB64(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i += B64_CHUNK) {
    binary += String.fromCharCode(...bytes.subarray(i, i + B64_CHUNK));
  }
  return btoa(binary);
}
export const fromB64 = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));

// ---- identity: server-signed device certificates are our MLS Authentication Service ----

export const certificateMessage = (userId, username, deviceId, signatureKeyB64) =>
  utf8.encode(`shield-device-v1\n${userId}\n${username}\n${deviceId}\n${signatureKeyB64}`);

// accountKey / accountSig (docs/security/account-keys.md): the person's account key and its signature over this
// device. Present on devices signed in with a password since account keys; older devices don't have them yet.
export const encodeIdentity = ({ userId, username, deviceId, certificate, accountKey, accountSig }) => utf8.encode(JSON.stringify({
  v: 1, u: userId, n: username, d: deviceId, c: certificate,
  ...(accountKey !== undefined ? { a: accountKey } : {}), ...(accountSig !== undefined ? { s: accountSig } : {}),
}));

export function decodeIdentity(bytes) {
  try {
    const { v, u, n, d, c, a, s } = JSON.parse(fromUtf8.decode(bytes));
    const valid = v === 1 && Number.isInteger(u) && typeof n === 'string' && Number.isInteger(d) && typeof c === 'string'
      && (a === undefined || typeof a === 'string') && (s === undefined || typeof s === 'string');
    if (!valid) return null;
    return { userId: u, username: n, deviceId: d, certificate: c, ...(a !== undefined || s !== undefined ? { accountKey: a, accountSig: s } : {}) };
  } catch {
    return null;
  }
}

export async function verifyCredential(credential, signaturePublicKey, serverPublicKey) {
  const id = credential.credentialType === defaultCredentialTypes.basic ? decodeIdentity(credential.identity) : null;
  if (!id) return false;
  const suite = await getSuite();
  const message = certificateMessage(id.userId, id.username, id.deviceId, toB64(signaturePublicKey));
  if (!(await suite.signature.verify(serverPublicKey, message, fromB64(id.certificate)))) return false;
  // Every device carries its account key's signature over it (account-keys.md): a device without one, or with one
  // that doesn't verify, is one only a server could make. Refused wherever it appears: an add, a self-join, a Welcome
  try {
    return typeof id.accountKey === 'string' && typeof id.accountSig === 'string'
      && verifyDevice(fromB64(id.accountKey), id.accountSig, id.userId, id.deviceId, toB64(signaturePublicKey));
  } catch {
    return false;
  }
}

// ts-mls's check of every credential entering a group. oldCredential is the leaf being replaced: by the same device (a
// key refresh) or by the same person's new device (joinExternal). So here only the person must match; a key refresh
// that changes the device is refused in processIncoming.
const CREDENTIAL_BATCH = 32;
async function verifyCredentials(items, serverPublicKey) {
  for (const { credential, signaturePublicKey, oldCredential } of items) {
    if (!(await verifyCredential(credential, signaturePublicKey, serverPublicKey))) {
      return { kind: 'error', error: 'device not certified' };
    }
    const before = oldCredential && decodeIdentity(oldCredential.credential.identity);
    if (oldCredential && decodeIdentity(credential.identity).userId !== before?.userId) {
      return { kind: 'error', error: 'a leaf can only pass to the same person' };
    }
  }
  return { kind: 'ok' };
}

const MAX_SKIPPED_MESSAGES = 10000;

export const makeClientConfig = (serverPublicKey) => ({
  // Disappearing and deleted messages leave gaps in a sender's chain; ts-mls gives up after 200 skipped steps, which
  // would silently cut a busy sender off from a member who was away. Each step is one cheap key derivation.
  // Keep no keys for skipped messages, so a stolen device state can't open them (independent review H1). A skipped
  // message in Shield is almost always one that was deleted or expired, so nothing is lost. Keep one old epoch only,
  // the one decryptApplication reads.
  keyRetentionConfig: {
    ...defaultKeyRetentionConfig, maximumForwardRatchetSteps: MAX_SKIPPED_MESSAGES, retainKeysForGenerations: 0,
    retainKeysForEpochs: 1,
  },
  // Whoever adds a device checks that its key package hasn't expired (ts-mls, sentByClient). Members don't check again on
  // receipt: a device away for weeks reads an add made in time only after that package expired, and refusing it would
  // shut the device out of the chat for good (review of the ts-mls 2 move, finding 1). RFC 9420 7.3 leaves this to us.
  lifetimeConfig: { maximumTotalLifetime: BigInt(MAX_TOTAL_LIFETIME_DAYS * DAY_SECONDS), validateLifetimeOnReceive: false },
  keyPackageEqualityConfig: defaultKeyPackageEqualityConfig,
  paddingConfig: defaultPaddingConfig,
  authService: {
    batchSize: CREDENTIAL_BATCH,
    validateCredentialBatch: (batches) => verifyCredentials(batches.flat(), serverPublicKey),
  },
});

export async function newSignatureKeyPair() {
  return (await getSuite()).signature.keygen();
}

// ---- key packages ----

function keyPackageLifetime() {
  const now = Math.floor(Date.now() / 1000);
  return {
    notBefore: BigInt(now - KEY_PACKAGE_CLOCK_SKEW_SECONDS),
    notAfter: BigInt(now + KEY_PACKAGE_LIFETIME_DAYS * DAY_SECONDS),
  };
}

export async function newKeyPackage(identity, signatureKeyPair) {
  const credential = { credentialType: defaultCredentialTypes.basic, identity: encodeIdentity(identity) };
  const { publicPackage, privatePackage } = await generateKeyPackageWithKey({
    credential, capabilities: defaultCapabilities(), lifetime: keyPackageLifetime(), signatureKeyPair,
    cipherSuite: await getSuite(),
  });
  return {
    publicPackage,
    privatePackage,
    bytes: encodeMessage({ keyPackage: publicPackage, wireformat: wireformats.mls_key_package, version: MLS_VERSION }),
  };
}

export function decodeKeyPackage(bytes) {
  const msg = decodeMessage(bytes);
  if (msg?.wireformat !== wireformats.mls_key_package) throw new Error('Not an MLS KeyPackage');
  return msg.keyPackage;
}

export const encodePrivateKeyPackage = (p) => ({
  init: toB64(p.initPrivateKey), hpke: toB64(p.hpkePrivateKey), sig: toB64(p.signaturePrivateKey),
});
export const decodePrivateKeyPackage = (p) => ({
  initPrivateKey: fromB64(p.init), hpkePrivateKey: fromB64(p.hpke), signaturePrivateKey: fromB64(p.sig),
});

// ---- groups ----

// review #5/#6: the chat and its owner live in the group id, which the GroupContext carries and every member's
// signatures and confirmation tags cover. Must match group_id_for() in e2ee.py.
// The chat, its owner and (for a community) its kind are bound into the signed group id, so every member learns
// them from the group itself, never from the server. Must match group_id_for() in e2ee.py.
// A direct chat (two friends, contacts.py) also names its other person, so devices refuse anyone else in it.
export const COMMUNITY = 'community';
export const DIRECT = 'direct';
const KIND_SUFFIX = { [COMMUNITY]: () => '-community', [DIRECT]: (peerId) => `-direct-${Number(peerId)}` };
export const groupIdFor = (chatId, ownerId, kind = 'group', peerId = null) => utf8.encode(
  `shield-chat-${Number(chatId)}-owner-${Number(ownerId)}${KIND_SUFFIX[kind]?.(peerId) ?? ''}`);
const GROUP_ID_PATTERN = /^shield-chat-(\d+)-owner-(\d+)(?:(-community)|-direct-(\d+))?$/;

export function parseGroupId(groupId) {
  const match = GROUP_ID_PATTERN.exec(fromUtf8.decode(groupId));
  if (!match || match[4] === match[2]) return null; // a direct chat needs two different people
  const kind = match[3] ? COMMUNITY : match[4] ? DIRECT : 'group';
  return { chatId: Number(match[1]), ownerId: Number(match[2]), kind, peerId: match[4] ? Number(match[4]) : null };
}

const ownerOf = (state) => parseGroupId(state.groupContext.groupId)?.ownerId;
export const kindOf = (state) => parseGroupId(state.groupContext.groupId)?.kind;
const peerOf = (state) => parseGroupId(state.groupContext.groupId)?.peerId;

const sameBytes = (a, b) => a.length === b.length && a.every((value, i) => value === b[i]);

function nodePublicKey(node) {
  if (!node) return null;
  return node.nodeType === nodeTypes.leaf ? node.leaf.hpkePublicKey : node.parent.hpkePublicKey;
}

/** review #2/#3: key checks RFC 9420 requires. ts-mls 2 makes them too; kept as a second layer, with Shield's own
 *  one-leaf-per-device rule. Throws if the tree is unsafe to keep. */
function assertTreeSane(state) {
  const seen = new Set();
  const once = (bytes) => {
    const key = toB64(bytes);
    if (seen.has(key)) throw new Error('Group keys are not unique');
    seen.add(key);
  };
  state.ratchetTree.forEach((node) => {
    if (!node) return;
    once(nodePublicKey(node));
    if (node.nodeType === nodeTypes.leaf) once(node.leaf.signaturePublicKey);
  });
  // One leaf per device: a second leaf reusing a (person, device) pair could pass as that device unnoticed
  const devices = members(state).map((m) => `${m.userId}:${m.deviceId}`);
  if (new Set(devices).size !== devices.length) throw new Error('A device appears twice in the group');
  Object.entries(state.privatePath.privateKeys).forEach(([nodeIndex, privateKey]) => {
    // ts-mls keeps unused keys for nodes a removal blanked or truncated away; only live nodes must match
    const expected = nodePublicKey(state.ratchetTree[Number(nodeIndex)]);
    if (expected && !sameBytes(x25519.getPublicKey(privateKey), expected)) {
      throw new Error('A path secret does not match the group tree');
    }
  });
}

export async function createChatGroup(chatId, ownerId, keyPackage, config, kind = 'group', peerId = null) {
  return withConfig(await createGroup({
    context: await contextOf(config), groupId: groupIdFor(chatId, ownerId, kind, peerId),
    keyPackage: keyPackage.publicPackage, privateKeyPackage: keyPackage.privatePackage,
  }), config);
}

/** Join from a Welcome addressed to chatId. Returns {state, ownerId}; refuses a Welcome for any other chat. */
export async function joinFromWelcome(welcomeBytes, publicPackage, privatePackage, config, chatId, pins = {}) {
  const msg = decodeMessage(welcomeBytes);
  if (msg?.wireformat !== wireformats.mls_welcome) throw new Error('Not an MLS Welcome');
  const state = withConfig(await joinGroup({
    context: await contextOf(config), welcome: msg.welcome, keyPackage: publicPackage, privateKeys: privatePackage,
  }), config);
  const ids = parseGroupId(state.groupContext.groupId);
  if (!ids || ids.chatId !== Number(chatId)) throw new Error('This Welcome belongs to a different chat');
  assertTreeSane(state);
  assertAccountKeys(state, pins);
  if (ids.kind === DIRECT && !members(state).every((m) => m.userId === ids.ownerId || m.userId === ids.peerId)) {
    throw new Error('A direct chat holds only the two friends');
  }
  return { state, ownerId: ids.ownerId, kind: ids.kind, peerId: ids.peerId };
}

/** This epoch's GroupInfo (public: tree, context, external key), published so a member's new device can join alone. */
export async function groupInfoFor(state) {
  const groupInfo = await createGroupInfoWithExternalPubAndRatchetTree(state, [], await getSuite());
  return encodeMessage({ version: MLS_VERSION, wireformat: wireformats.mls_group_info, groupInfo });
}

const userOfLeaf = (leafNode) => decodeIdentity(leafNode.credential.identity).userId;

/** A member's new device joins chatId by itself, replacing userId's previous device (MLS external commit with a
 *  Remove of that leaf). Receivers allow nothing else through this door (externalCommitAllowed). */
export async function joinExternal(groupInfoBytes, keyPackage, config, chatId, userId, pins = {}) {
  const msg = decodeMessage(groupInfoBytes);
  if (msg?.wireformat !== wireformats.mls_group_info) throw new Error('Not an MLS GroupInfo');
  const ids = parseGroupId(msg.groupInfo.groupContext.groupId);
  if (!ids || ids.chatId !== Number(chatId)) throw new Error('This group info belongs to a different chat');
  // The previous device is found by person, not by key: it's a different device with different keys
  const compareKeyPackageToLeafNode = (_, leaf) => userOfLeaf(leaf) === userId;
  const byUser = { ...config, keyPackageEqualityConfig: { ...defaultKeyPackageEqualityConfig, compareKeyPackageToLeafNode } };
  // ts-mls refuses ("no prior leaf") when this person has no device in the group
  const { commit: message, newState } = await joinGroupExternal({
    context: await contextOf(byUser), groupInfo: msg.groupInfo, keyPackage: keyPackage.publicPackage,
    privateKeys: keyPackage.privatePackage, resync: true,
  });
  const removed = message.publicMessage.content.commit.proposals.some(({ proposal }) => proposal.proposalType === defaultProposalTypes.remove);
  if (!removed) throw new Error('This account is not a member of that chat');
  const state = withConfig(newState, config);
  assertTreeSane(state);
  assertAccountKeys(state, pins);
  // Same check as joinFromWelcome: a direct chat holds only the two friends (re-audit N4)
  if (ids.kind === DIRECT && !members(state).every((m) => m.userId === ids.ownerId || m.userId === ids.peerId)) {
    throw new Error('A direct chat holds only the two friends');
  }
  return {
    state, ownerId: ids.ownerId, kind: ids.kind,
    commitBytes: encodeMessage(message),
  };
}

export const epochOf = (state) => Number(state.groupContext.epoch);

export function memberAt(state, leafIndex) {
  const node = state.ratchetTree[leafIndex * 2];
  return node?.nodeType === nodeTypes.leaf ? decodeIdentity(node.leaf.credential.identity) : null;
}

export function members(state) {
  const found = [];
  for (let leaf = 0; leaf * 2 < state.ratchetTree.length; leaf += 1) {
    const id = memberAt(state, leaf);
    if (id) found.push({ leafIndex: leaf, ...id, signatureKey: state.ratchetTree[leaf * 2].leaf.signaturePublicKey });
  }
  return found;
}

// ---- account keys (docs/security/account-keys.md, phase 2) ----

/** { userId: account key } for everyone whose devices here carry an account signature (each signature was checked by
 *  verifyCredential when the device came in). One person's devices never carry two different account keys. */
export function accountKeysIn(state) {
  const keys = {};
  members(state).forEach((m) => {
    if (!m.accountKey) return;
    if (keys[m.userId] && keys[m.userId] !== m.accountKey) throw new Error(`Two account keys for ${m.username}`);
    keys[m.userId] = m.accountKey;
  });
  return keys;
}

/** Which account keys in an accepted tree a device may pin by itself: { pin, defer }, each { userId: key }.
 *  before: the state a commit applied to, or null for a tree joined whole (a Welcome or GroupInfo). Pinned without
 *  asking: everyone in a tree joined whole, someone new to the group, or a person whose devices are the very ones the
 *  group already held (same device id and signature key: their own device re-entering). A person already here whose
 *  device was swapped for a different one is deferred: anyone can make an account key and sign a device with it, so
 *  the server could otherwise make its own device someone's pin (re-audit P1). The person here decides. */
export function pinnableKeys(state, before) {
  const pin = {};
  const defer = {};
  const held = before ? members(before) : null;
  const now = members(state);
  Object.entries(accountKeysIn(state)).forEach(([userId, key]) => {
    const id = Number(userId);
    const sameDevices = () => now.filter((m) => m.userId === id)
      .every((m) => held.some((old) => old.deviceId === m.deviceId && sameBytes(old.signatureKey, m.signatureKey)));
    const safe = !held || !held.some((m) => m.userId === id) || sameDevices();
    (safe ? pin : defer)[userId] = key;
  });
  return { pin, defer };
}

/** Every device of a person this device has pinned must carry that pinned account key: refuses a device the server
 *  made up for them with an account key of its own. (A device with no account signature never gets this far:
 *  verifyCredential refuses it.) */
export function assertAccountKeys(state, pins = {}) {
  accountKeysIn(state);
  members(state).forEach((m) => {
    const pin = pins[m.userId];
    if (pin && m.accountKey !== pin) throw new Error(`${m.username}’s account key doesn’t match the one this device knows`);
  });
}

const SAFETY_GROUP_DIGITS = 5;
const SAFETY_GROUP_BYTES = 5;
const SAFETY_GROUPS_PER_USER = 6;

async function safetyHalf(userId, keys) {
  const sorted = [...keys].map(toB64).sort();
  const digest = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256',
    utf8.encode(`shield-safety-v1\n${userId}\n${sorted.join('\n')}`)));
  const groups = [];
  for (let g = 0; g < SAFETY_GROUPS_PER_USER; g += 1) {
    let value = 0;
    for (let i = 0; i < SAFETY_GROUP_BYTES; i += 1) value = value * 256 + digest[g * SAFETY_GROUP_BYTES + i];
    groups.push(String(value % 10 ** SAFETY_GROUP_DIGITS).padStart(SAFETY_GROUP_DIGITS, '0'));
  }
  return groups;
}

/** Signal-style safety number over both users' device signature keys, identical on both sides. */
export async function safetyNumber(state, userA, userB) {
  // A person's account key when all their devices carry it (stable across device switches), else their device keys
  const keysOf = (userId) => {
    const devices = members(state).filter((m) => m.userId === userId);
    const account = devices.length && devices.every((m) => m.accountKey && m.accountKey === devices[0].accountKey);
    return account ? [fromB64(devices[0].accountKey)] : devices.map((m) => m.signatureKey);
  };
  if (!keysOf(userA).length || !keysOf(userB).length) return null;
  const [first, second] = [userA, userB].sort((a, b) => a - b);
  return [...(await safetyHalf(first, keysOf(first))), ...(await safetyHalf(second, keysOf(second)))].join(' ');
}

async function commit(state, proposals, authenticatedData = new Uint8Array()) {
  const result = await createCommit({
    context: await contextOf(state.clientConfig), state, extraProposals: proposals, ratchetTreeExtension: true, authenticatedData,
  });
  const newState = withConfig(result.newState, state.clientConfig); // createCommit builds a state without it
  assertTreeSane(newState); // never send a commit that honest receivers would have to reject
  // Neither result.consumed nor consumedOnReject is wiped here: until the server answers, either state may be the one
  // that's kept (review H2). The caller drops the other.
  return {
    state: newState,
    // What to carry on from if the server refuses: the same epoch, with this commit's encryption key used up. Building
    // the next commit from the state before it would encrypt a second message with that key (GHSA-w5j2-8wph-8rgw)
    stateIfRefused: withConfig(result.newStateOnReject, state.clientConfig),
    commitBytes: encodeMessage(result.commit),
    welcomeBytes: result.welcome && encodeMessage(result.welcome),
  };
}

/** One device per person: add someone's new device and remove their previous ones in the same commit. */
export const replaceDevices = (state, keyPackages, oldLeafIndexes, approvalsData) => commit(state, [
  ...keyPackages.map((keyPackage) => ({ proposalType: defaultProposalTypes.add, add: { keyPackage } })),
  ...oldLeafIndexes.map((removed) => ({ proposalType: defaultProposalTypes.remove, remove: { removed } })),
], approvalsData);

/** approvalsData: encodeApprovals(...) for anyone new in a group (see approvedByEveryone). */
export const addMembers = (state, keyPackages, approvalsData) =>
  commit(state, keyPackages.map((keyPackage) => ({ proposalType: defaultProposalTypes.add, add: { keyPackage } })), approvalsData);

export const removeLeaves = (state, leafIndexes) =>
  commit(state, leafIndexes.map((removed) => ({ proposalType: defaultProposalTypes.remove, remove: { removed } })));

/** Empty commit with an UpdatePath: fresh keys for this device (post-compromise security) and a leaf that no
 *  longer carries the KeyPackage's expiry date (review M6). */
export const selfUpdate = (state) => commit(state, []);

/** Devices added and removed between two states of the same group. */
export function membershipChanges(before, after) {
  // Keyed by device id AND signing key, so a new leaf can never hide behind an existing device's id
  const devices = (state) => new Map(members(state).map((m) => [`${m.deviceId}:${toB64(m.signatureKey)}`, m]));
  const was = devices(before);
  const now = devices(after);
  return {
    added: [...now].filter(([key]) => !was.has(key)).map(([, m]) => m),
    removed: [...was].filter(([key]) => !now.has(key)).map(([, m]) => m),
  };
}

// ---- removal by vote (groups only) ----
// Everyone but the person concerned signs a yes: for this vote, this person, exactly this group of people, until a
// date. Any member's device then commits the removal with the signatures in its authenticated data. The server holds
// the votes and never shows them to the person concerned; it can't make a yes (the signatures are by MLS leaf keys).
const VOTE_CONTEXT = 'shield-remove-vote-v1';
const MAX_VOTE_EPOCHS = 1000n; // a vote outlives other commits (key refreshes), not this many of them
const VOTE_ID_BYTES = 16;

/** The people in the group now, by user id, sorted: what a vote is for. */
export const voteMemberSet = (state) => [...new Set(members(state).map((m) => m.userId))].sort((a, b) => a - b);

export const newRemovalVote = (state, targetId, expiresAt) => ({
  id: [...globalThis.crypto.getRandomValues(new Uint8Array(VOTE_ID_BYTES))].map((b) => b.toString(16).padStart(2, '0')).join(''),
  targetId: Number(targetId),
  memberSet: voteMemberSet(state), expiresAt: Number(expiresAt), epoch: Number(state.groupContext.epoch),
});

const validVote = (vote) => !!vote && typeof vote.id === 'string' && /^[0-9a-f]{32}$/.test(vote.id) && Number.isSafeInteger(vote.targetId)
  && Array.isArray(vote.memberSet) && vote.memberSet.every(Number.isSafeInteger) && Number.isSafeInteger(vote.expiresAt)
  && Number.isSafeInteger(vote.epoch);

// The person's devices now (their signature keys, which stay the same through key refreshes): read by each device
// from its own tree, never sent. Someone re-added later has new devices, so an old vote no longer fits (re-audit V1)
const targetKeysIn = (state, targetId) => members(state).filter((m) => m.userId === targetId)
  .map((m) => toB64(m.signatureKey)).sort().join(',');

const voteMessage = (state, vote) => utf8.encode([VOTE_CONTEXT, toB64(state.groupContext.groupId), vote.id,
  String(vote.targetId), vote.memberSet.join(','), String(vote.expiresAt), String(vote.epoch),
  targetKeysIn(state, vote.targetId)].join('|'));

/** This device's yes to a vote, signed with its leaf key in this group. */
export async function signRemovalVote(state, vote, signKey) {
  return toB64(await (await getSuite()).signature.sign(signKey, voteMessage(state, vote)));
}

/** removal: { vote, signatures: [{ userId, deviceId, sig }] }. True when everyone in the group but the person
 *  concerned said yes, each with a device in the group now, and the group is still exactly who was voted on. The
 *  expiry is the committer's and the server's to check: a device catching up days later must not refuse a commit made
 *  in time. */
export function removalVotePasses(state, removal) {
  const vote = removal?.vote;
  if (!validVote(vote) || !Array.isArray(removal.signatures)) return false;
  const age = state.groupContext.epoch - BigInt(vote.epoch);
  if (age < 0n || age > MAX_VOTE_EPOCHS) return false;
  const people = voteMemberSet(state);
  if (people.join(',') !== vote.memberSet.join(',') || !people.includes(vote.targetId)) return false;
  const current = members(state);
  const message = voteMessage(state, vote);
  const missing = new Set(people.filter((userId) => userId !== vote.targetId));
  for (const yes of removal.signatures) {
    const signer = current.find((m) => m.userId === yes?.userId && m.deviceId === yes?.deviceId);
    if (signer && missing.has(yes.userId) && verifies(yes.sig, message, signer.signatureKey)) missing.delete(yes.userId);
  }
  return missing.size === 0;
}

const encodeRemoval = (removal) => utf8.encode(JSON.stringify({ v: 1, removal }));
function decodeRemoval(bytes) {
  try {
    return JSON.parse(fromUtf8.decode(bytes ?? new Uint8Array()))?.removal ?? null;
  } catch {
    return null;
  }
}

/** Commit the removal a vote decided: every device of that person, nothing else. */
export const removeByVote = (state, removal) => commit(state,
  members(state).filter((m) => m.userId === removal.vote.targetId).map((m) => ({ proposalType: defaultProposalTypes.remove, remove: { removed: m.leafIndex } })),
  encodeRemoval(removal));

// What a commit carrying a passed vote may do: remove every device of that one person and nothing else
function votedRemovalAllowed(state, proposals, sender, removal) {
  const target = removal.vote.targetId;
  const theirs = members(state).filter((m) => m.userId === target).map((m) => m.leafIndex).sort((a, b) => a - b);
  const removed = proposals.map(({ proposal }) => (proposal.proposalType === defaultProposalTypes.remove ? proposal.remove.removed : -1)).sort((a, b) => a - b);
  return sender.userId !== target && theirs.length > 0 && removed.join(',') === theirs.join(',');
}

// Clients enforce what the server cannot see inside a commit: only the owner removes others; a device may remove itself.
// In a group anyone may add (the server lets someone new in only once every member approved); in a community
// only the owner adds, except a member adding their own new device. Shield never sends Update proposals, so they
// are refused (review #4: they could swap a member's credential unnoticed).
const addedUserId = (proposal) => decodeIdentity(proposal.add.keyPackage.leafNode.credential.identity)?.userId;

// ---- approvals: in a group, every current member signs off on the exact key package of anyone new ----

// An approval names the group, the epoch it was given in, and the exact person (credential) and keys being added.
// The epoch stops replay: approvals collected before someone was added and later removed can't bring them back.
const APPROVAL_CONTEXT = 'shield-approve-v2';
const approvalMessage = (groupId, epoch, keyPackage) => utf8.encode([
  APPROVAL_CONTEXT, toB64(groupId), String(epoch), toB64(keyPackage.leafNode.credential.identity),
  toB64(keyPackage.initKey), toB64(keyPackage.leafNode.signaturePublicKey)].join('|'));
const APPROVAL_EPOCHS = 2n; // the current epoch and the one before: one commit in between doesn't undo a yes

/** This device's signed yes, in this epoch, to adding exactly this key package to this group. */
export async function signApproval(state, keyPackage, signKey) {
  const message = approvalMessage(state.groupContext.groupId, state.groupContext.epoch, keyPackage);
  return toB64(await (await getSuite()).signature.sign(signKey, message));
}

const isRecentEpoch = (state, epoch) => {
  if (!Number.isSafeInteger(epoch) || epoch < 0) return false;
  const age = state.groupContext.epoch - BigInt(epoch);
  return age >= 0n && age < APPROVAL_EPOCHS;
};

/** approvals: [{ initKey, userId, deviceId, sig }], carried in the commit's signed authenticated_data. */
export const encodeApprovals = (approvals) => utf8.encode(JSON.stringify({ v: 1, approvals }));

function decodeApprovals(bytes) {
  try {
    const parsed = JSON.parse(fromUtf8.decode(bytes ?? new Uint8Array()));
    return Array.isArray(parsed?.approvals) ? parsed.approvals : [];
  } catch {
    return [];
  }
}

const verifies = (sig, message, publicKey) => {
  try {
    return ed25519.verify(fromB64(sig), message, publicKey);
  } catch {
    return false;
  }
};

/** True if every person in the group now (by user) signed off on this key package, each with a device whose key
 * is in the group: the server and any one member can't produce that between them. */
export function approvedByEveryone(state, keyPackage, approvals) {
  const current = members(state);
  const missing = new Set(current.map((m) => m.userId));
  const initKey = toB64(keyPackage.initKey);
  for (const approval of approvals) {
    if (approval?.initKey !== initKey || !missing.has(approval.userId) || !isRecentEpoch(state, approval.epoch)) continue;
    const signer = current.find((m) => m.userId === approval.userId && m.deviceId === approval.deviceId);
    const message = approvalMessage(state.groupContext.groupId, approval.epoch, keyPackage);
    if (signer && verifies(approval.sig, message, signer.signatureKey)) missing.delete(approval.userId);
  }
  return missing.size === 0;
}

const isNewcomer = (state, proposal) => !members(state).some((m) => m.userId === addedUserId(proposal));

// Shield signs key packages for 60 days; ts-mls never reads maximumTotalLifetime (review L3), so enforce it here
const MAX_KEY_PACKAGE_SECONDS = BigInt(MAX_TOTAL_LIFETIME_DAYS * DAY_SECONDS);
export const lifetimeAllowed = (keyPackage) => {
  const lifetime = keyPackage.leafNode.lifetime;
  return !!lifetime && lifetime.notAfter - lifetime.notBefore <= MAX_KEY_PACKAGE_SECONDS;
};

// Someone new: a community's owner, or in a group everyone's signed approval. A member's new device (they signed
// in elsewhere): any member's device adds it, and every device shows "<name> signed in on a new device".
// In a direct chat the only newcomer there can ever be is the friend named in the group id, added by the owner.
function addAllowed(state, proposal, sender, ownerId, chatKind, approvals, peerId) {
  if (!lifetimeAllowed(proposal.add.keyPackage)) return false;
  if (chatKind === DIRECT && ![ownerId, peerId].includes(addedUserId(proposal))) return false;
  // Someone already here getting a new device: in a community only the owner or that same person may add it
  // (re-audit N3: any member could otherwise swap another member's device)
  if (!isNewcomer(state, proposal)) {
    return chatKind !== COMMUNITY || sender.userId === ownerId || sender.userId === addedUserId(proposal);
  }
  if (chatKind === DIRECT) return sender.userId === ownerId && addedUserId(proposal) === peerId;
  if (chatKind === COMMUNITY) return sender.userId === ownerId;
  return approvedByEveryone(state, proposal.add.keyPackage, approvals);
}

// An external commit (no member sender) is only ever a member's new device replacing their previous one: exactly one
// ExternalInit and one Remove, of a leaf belonging to the same person. Never a newcomer, never someone else's device.
function externalCommitAllowed(state, proposals, leafNode) {
  if (!leafNode) return false;
  let joiner;
  try {
    joiner = decodeIdentity(leafNode.credential.identity);
  } catch {
    return false;
  }
  if (!joiner) return false; // fail closed without a TypeError (re-audit INFO)
  const types = proposals.map(({ proposal }) => proposal.proposalType);
  const { external_init: externalInit, remove } = defaultProposalTypes;
  if (types.length !== 2 || !types.includes(externalInit) || !types.includes(remove)) return false;
  const { proposal } = proposals.find((p) => p.proposal.proposalType === remove);
  return memberAt(state, proposal.remove.removed)?.userId === joiner.userId;
}

export function commitPolicy(state, ownerId, chatKind = 'group', peerId = null) {
  return ({ kind, senderLeafIndex, proposals, authenticatedData, newMemberLeafNode }) => {
    if (kind !== 'commit') return 'reject';
    if (senderLeafIndex === undefined) {
      return externalCommitAllowed(state, proposals, newMemberLeafNode) ? 'accept' : 'reject';
    }
    const sender = memberAt(state, senderLeafIndex);
    if (!sender) return 'reject';
    const removal = chatKind === 'group' ? decodeRemoval(authenticatedData) : null;
    if (removal && sender.userId !== ownerId) {
      return removalVotePasses(state, removal) && votedRemovalAllowed(state, proposals, sender, removal) ? 'accept' : 'reject';
    }
    const approvals = decodeApprovals(authenticatedData);
    // People getting a new device in this same commit: their previous devices may be replaced (one device each)
    const replacing = new Set(proposals.filter(({ proposal }) => proposal.proposalType === defaultProposalTypes.add
      && !isNewcomer(state, proposal)).map(({ proposal }) => addedUserId(proposal)));
    const allowed = proposals.every(({ proposal }) => {
      if (proposal.proposalType === defaultProposalTypes.add) {
        return addAllowed(state, proposal, sender, ownerId, chatKind, approvals, peerId);
      }
      if (proposal.proposalType !== defaultProposalTypes.remove) return false;
      // The owner removes anyone (in a direct chat that's how a friend who left or deleted their account goes);
      // any other device removes only itself, or a person's old device in the commit that adds their new one (H3)
      return sender.userId === ownerId || proposal.remove.removed === senderLeafIndex
        || replacing.has(memberAt(state, proposal.remove.removed)?.userId);
    });
    return allowed ? 'accept' : 'reject';
  };
}

// ---- messages ----

// Pad the JSON to a fixed bucket so the server learns only a coarse size class
function padded(payload) {
  const base = utf8.encode(JSON.stringify({ ...payload, pad: '' })).length;
  const bucket = PADDING_BUCKETS.find((size) => size >= base) ?? 2 ** Math.ceil(Math.log2(base));
  return utf8.encode(JSON.stringify({ ...payload, pad: ' '.repeat(bucket - base) }));
}

export async function encryptPayload(state, payload) {
  const result = await createApplicationMessage({
    context: await contextOf(state.clientConfig), state, message: padded(payload),
  });
  result.consumed.forEach(zeroOutUint8Array);
  return {
    state: result.newState,
    bytes: encodeMessage(result.message),
  };
}

async function decryptApplication(state, pm) {
  const current = pm.epoch === state.groupContext.epoch;
  // review #8: the server only accepts current-epoch messages, so honest traffic is at most one epoch behind
  // (a committer reading messages that were ordered before its own commit). Refuse anything older.
  if (!current && pm.epoch !== state.groupContext.epoch - 1n) throw new Error('Message epoch is too old');
  const data = current ? state : state.historicalReceiverData.get(pm.epoch);
  if (!data) throw new Error('Cannot decrypt: epoch too old');
  const result = await processPrivateMessage({
    context: await contextOf(state.clientConfig), state, privateMessage: pm, callback: () => 'reject',
  });
  if (result.kind !== 'applicationMessage') throw new Error('Expected an application message');
  // From here on the ratchet has advanced: always return newState, even if the payload turns out to be junk
  const senderIdentity = memberAt(data, result.senderLeafIndex); // the tree of the epoch it was sent in
  const payload = parsePayload(result.message);
  result.consumed.forEach(zeroOutUint8Array);
  return { state: result.newState, sender: senderIdentity, payload };
}

function parsePayload(bytes) {
  try {
    const payload = JSON.parse(fromUtf8.decode(bytes));
    if (payload && typeof payload === 'object') delete payload.pad; // fresh object: padding is not content
    return payload;
  } catch {
    return null; // a member sent garbage: drop the content, keep the ratchet moving
  }
}

// Who took this device's place, when a commit removes it and brings in another device of the same person (taken from
// the signed commit itself: a removed device never applies the rest of it, so its new tree doesn't show them)
function replacementOf(state, identities) {
  const me = memberAt(state, state.privatePath.leafIndex);
  return identities.find((id) => id && me && id.userId === me.userId && id.deviceId !== me.deviceId) ?? null;
}
const identityOrNull = (leafNode) => {
  try {
    return decodeIdentity(leafNode.credential.identity);
  } catch {
    return null;
  }
};

// The only plaintext-framed message Shield accepts: a member's new device joining by itself (joinExternal).
async function processExternalCommit(state, pm, pins) {
  if (!sameBytes(pm.content.groupId, state.groupContext.groupId)) throw new Error('Message is for another group');
  if (pm.content.contentType !== contentTypes.commit || pm.content.sender.senderType !== senderTypes.new_member_commit) {
    throw new Error('Unexpected public message');
  }
  // Who is joining, for the policy: ts-mls has checked the signature over this very content before it asks
  const joinerLeaf = pm.content.commit.path?.leafNode;
  const policy = commitPolicy(state, ownerOf(state), kindOf(state), peerOf(state));
  const result = await processPublicMessage({
    context: await contextOf(state.clientConfig), state, publicMessage: pm,
    callback: (incoming) => (
      incoming.senderLeafIndex === undefined ? policy({ ...incoming, newMemberLeafNode: joinerLeaf }) : 'reject'),
  });
  // processPublicMessage returns processCommit's result directly (no kind: 'newState' wrapper)
  if (result.actionTaken !== 'accept' || !result.newState) throw new Error('Commit rejected by policy');
  const removedSelf = result.newState.groupActiveState?.kind !== 'active';
  const committer = members(result.newState).find((m) => sameBytes(m.signatureKey, joinerLeaf.signaturePublicKey)) ?? null;
  if (!removedSelf) {
    if (!committer || members(result.newState).filter((m) => m.userId === committer.userId).length !== 1) {
      throw new Error('A self-join must leave its owner with exactly one device');
    }
    assertTreeSane(result.newState);
    assertAccountKeys(result.newState, pins);
  }
  result.consumed.forEach(zeroOutUint8Array);
  const replacedBy = removedSelf ? replacementOf(state, [joinerLeaf && identityOrNull(joinerLeaf)]) : null;
  return { kind: 'commit', state: result.newState, removedSelf, committer, replacedBy };
}

/** Process one message from the delivery service. Returns {state, kind, sender?, payload?, removedSelf?}. */
export async function processIncoming(state, bytes, pins = {}, usedVotes = []) {
  const msg = decodeMessage(bytes);
  if (msg?.wireformat === wireformats.mls_public_message) return processExternalCommit(state, msg.publicMessage, pins);
  if (msg?.wireformat !== wireformats.mls_private_message) throw new Error('Unexpected wire format');
  // review #6: never let one group's traffic be read under another chat's state
  if (!sameBytes(msg.privateMessage.groupId, state.groupContext.groupId)) throw new Error('Message is for another group');
  if (msg.privateMessage.contentType === contentTypes.application) {
    return { kind: 'application', ...(await decryptApplication(state, msg.privateMessage)) };
  }
  let committer;
  let proposals = [];
  // Members' approvals or votes: ts-mls has checked the committer's signature over these bytes before it asks the policy
  const { authenticatedData } = msg.privateMessage;
  const policy = commitPolicy(state, ownerOf(state), kindOf(state), peerOf(state));
  const result = await processPrivateMessage({
    context: await contextOf(state.clientConfig), state, privateMessage: msg.privateMessage,
    callback: (incoming) => {
      committer = incoming.senderLeafIndex;
      proposals = incoming.proposals ?? [];
      return policy({ ...incoming, authenticatedData });
    },
  });
  // review #7: `consumed` aliases secrets the kept state still uses until the commit is known to be accepted
  if (result.kind !== 'newState' || result.actionTaken !== 'accept') throw new Error('Commit rejected by policy');
  const removedSelf = result.newState.groupActiveState?.kind !== 'active';
  if (!removedSelf) {
    // review #4: a commit's UpdatePath must not swap the committer's identity
    const before = memberAt(state, committer);
    const after = memberAt(result.newState, committer);
    if (!after || after.userId !== before.userId || after.deviceId !== before.deviceId) {
      throw new Error('Commit changed the sender identity');
    }
    assertTreeSane(result.newState);
    assertAccountKeys(result.newState, pins);
  }
  // A removal a vote decided (the policy already checked it). A vote decides one removal: the same signatures again (the
  // person re-added since) are refused, and before anything is wiped, since the state we then keep needs those secrets
  const removal = kindOf(state) === 'group' ? decodeRemoval(authenticatedData) : null;
  const vote = removal && removalVotePasses(state, removal) ? removal.vote.id : null; // never a made-up "by a vote"
  if (vote && usedVotes.includes(vote)) throw new Error('This removal vote was already used');
  result.consumed.forEach(zeroOutUint8Array);
  const replacedBy = removedSelf ? replacementOf(state, proposals.filter(({ proposal }) => proposal.proposalType === defaultProposalTypes.add)
    .map(({ proposal }) => identityOrNull(proposal.add.keyPackage.leafNode))) : null;
  return { kind: 'commit', state: result.newState, removedSelf, committer: memberAt(state, committer), replacedBy, vote };
}

// ---- persistence ----

export const serializeState = (state) => encode(clientStateEncoder, state);

export function deserializeState(bytes, config) {
  // Decode a copy: ts-mls decodes into views of the input, and wiping used secrets after a commit would otherwise
  // wipe them inside the stored bytes too (the in-memory store returns the same array on every read)
  const state = decode(clientStateDecoder, new Uint8Array(bytes));
  if (!state) throw new Error('Corrupt group state');
  return withConfig(state, config);
}

/** Saved bytes this version can open: the same ones, or a state ts-mls 1.6.4 saved (Shield before the move to 2.0.0,
 *  which lays it out differently), converted. Throws if neither version reads them. With a config the state also moves
 *  past its next commit key: 1.6.4 kept the state from before a commit, so a refused one had used that key already. */
export async function upgradeState(bytes, config) {
  try {
    deserializeState(bytes);
    return bytes;
  } catch {
    const state = await decodeClientStateV1({ encodedState: new Uint8Array(bytes), cipherSuite: await getSuite() });
    const converted = serializeState(state);
    if (!config || state.groupActiveState?.kind !== 'active') return converted;
    return selfUpdate(deserializeState(converted, config)).then(({ stateIfRefused }) => serializeState(stateIfRefused), (error) => {
      console.warn('Converted without moving past its next key:', error.message); // the chat matters more
      return converted;
    });
  }
}
