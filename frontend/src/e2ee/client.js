// Shield E2EE client: device setup, MLS group lifecycle and message sync against the delivery service.
import {
  COMMUNITY, DIRECT, approvedByEveryone, pinnableKeys, assertAccountKeys, createChatGroup, decodeIdentity, decodeKeyPackage,
  decodePrivateKeyPackage, deserializeState, encodeApprovals, encodePrivateKeyPackage, encryptPayload, epochOf,
  fromB64, groupInfoFor, joinExternal, joinFromWelcome, kindOf, parseGroupId, lifetimeAllowed, makeClientConfig, members, membershipChanges, newKeyPackage,
  newRemovalVote, newSignatureKeyPair, processIncoming, removalVotePasses, removeByVote, removeLeaves, signRemovalVote, voteMemberSet, replaceDevices, safetyNumber as computeSafetyNumber, selfUpdate,
  serializeState, signApproval, toB64, upgradeState,
} from './mls.js';
import { decryptName, isNameKey } from './chatName.js';
import { DEVICE_LIMIT, SERVER_KEY_CHANGED, VOTE_ENDED } from './codes.js';
import { createFriendship } from './friendship.js';
import { publicKeyOf, signDevice } from './accountKey.js';
import { createHistory } from './history.js';
import { openFile, openMedia, sealFile, sealMedia } from './mediaCrypto.js';
import { displayChatName } from './nameRules.js';
import {
  MAX_TEXT_LENGTH, fileRecord, isExpired, isTimerChoice, mediaRecord, ownFileRecord, mentionsAny, ownMediaRecord, ownTextRecord, systemRecord, textRecord,
  timerEvent, tombstone,
} from './records.js';

const KEY_PACKAGE_LOW_WATER = 10;
const KEY_PACKAGE_BATCH = 20;
const FETCH_PAGE = 500; // matches the server's page size
const SELF_UPDATE_INTERVAL_MS = 7 * 24 * 60 * 60 * 1000; // weekly fresh keys per device (post-compromise security)
const STALE_EPOCH = 409;
const CONFLICT = 409;
const SERVER_ERROR = 500;
export { DEVICE_LIMIT, SERVER_KEY_CHANGED };
const NOT_FOUND = 404;
const UPKEEP_INTERVAL_MS = 30 * 1000;
const FORBIDDEN = 403;
const VOTE_MS = 7 * 24 * 60 * 60 * 1000; // a removal vote lasts a week at most
const MAX_USED_VOTES = 50;
const MAX_UNANSWERED = 3; // commits of one epoch whose reply never came; more only if the server keeps failing
const SELF_JOIN_RETRY_MS = 30 * 1000; // a device that can't self-join (no fresh GroupInfo, or a newcomer) waits
const ACCOUNT_KEY_B64_LENGTH = 44; // an Ed25519 public key

// Web Locks serialize tabs of the same browser; the fallback serializes calls within one JS context (Node tests).
function makeLocks() {
  if (typeof navigator !== 'undefined' && navigator.locks) {
    return (name, work) => navigator.locks.request(name, work);
  }
  const tails = new Map();
  return (name, work) => {
    const run = (tails.get(name) ?? Promise.resolve()).then(work, work);
    tails.set(name, run.catch(() => {}));
    return run;
  };
}

// signInMark: an id the app writes at every real sign-in on this device (password + code, or a passkey). A device
// is only ever legitimately replaced after its owner signed in elsewhere, which signs this one out first, so a
// replacement seen under the same mark means someone else put a device in as this person (re-audit N1).
// accountSecret: the person's opened account key right after a password sign-in (accountSignIn.js), or null. This
// device signs itself with it once, so members can tell it from a device the server made up (account-keys.md).
// Our commits for this epoch that the server never answered, newest first: any of them may still land
function unanswered(group, epoch) {
  const pending = group.pendingCommit;
  if (!pending || pending.fromEpoch !== epoch) return [];
  const { earlier = [], ...last } = pending;
  return [last, ...earlier];
}

export function createE2EEClient({ api, store, locks = makeLocks(), signInMark = () => null, accountSecret = () => null }) {
  let device;
  let config;
  // A device its account key hasn't signed (a passkey sign-in, or a reload before it signed itself): members would
  // refuse it, so it joins nothing and offers no key packages until the password opens (or makes) the key here
  let locked = false;

  const identity = () => ({
    userId: device.userId, username: device.username, deviceId: device.id, certificate: device.certificate,
    ...(device.accountSig ? { accountKey: device.accountKey, accountSig: device.accountSig } : {}),
  });

  // Account keys pinned per person (account-keys.md phase 2). In the kv store next to the server-key pin, which
  // store.clear() never touches, so a server can't wipe them by answering 404. First signed sight pins; a different
  // key later is refused by every check that takes these pins.
  const PINS = 'account-pins';
  const PENDING_PINS = 'account-pins-pending'; // keys seen on a swapped device, waiting for this person's decision
  const pins = async () => (await store.get(PINS)) ?? {};
  // before: the state a commit applied to, or null for a tree joined whole (mls.js pinnableKeys says what's safe)
  async function learnPins(state, before = null) {
    const known = await pins();
    const { pin, defer } = pinnableKeys(state, before);
    const fresh = Object.entries(pin).filter(([userId]) => !known[userId]);
    if (fresh.length) await store.put(PINS, { ...known, ...Object.fromEntries(fresh) });
    const waiting = Object.entries(defer).filter(([userId]) => !known[userId]);
    if (waiting.length) await store.put(PENDING_PINS, { ...((await store.get(PENDING_PINS)) ?? {}), ...Object.fromEntries(waiting) });
  }
  // A device back in a chat it was removed from (or stopped following) compares with the tree it held then: someone
  // swapped in meanwhile is held back as after a commit, never pinned as on first sight (re-audit P1 residual)
  function heldBefore(existing) {
    if (!existing?.state || !(existing.removed || existing.broken)) return null;
    try {
      return deserializeState(existing.state, config);
    } catch {
      return null;
    }
  }

  // The person here accepted or verified someone's current keys: a key held back for them becomes their pin
  async function pinAccepted(userId, keys) {
    const pending = (await store.get(PENDING_PINS)) ?? {};
    const key = pending[userId];
    if (!key || !keys.includes(`account:${key}`)) return;
    const known = await pins();
    if (!known[userId]) await store.put(PINS, { ...known, [userId]: key });
    const { [userId]: _, ...rest } = pending;
    await store.put(PENDING_PINS, rest);
  }
  // Pins from a backup join the ones here; one that disagrees with a pin here is never merged, only reported (the
  // user ids), so the app can say that person's account key changed
  async function restorePins(restored) {
    const valid = Object.entries(restored && typeof restored === 'object' ? restored : {})
      .filter(([userId, key]) => Number.isSafeInteger(Number(userId)) && typeof key === 'string' && key.length === ACCOUNT_KEY_B64_LENGTH);
    const known = await pins();
    const added = valid.filter(([userId]) => !known[userId]);
    if (added.length) await store.put(PINS, { ...known, ...Object.fromEntries(added) });
    return valid.filter(([userId, key]) => known[userId] && known[userId] !== key).map(([userId]) => Number(userId));
  }

  // Chats saved before ts-mls 2: converted here, before anything opens them. At every start, not once: another tab still
  // running the old version can save the old format again. lastSelfUpdate: the key refresh now due also republishes the
  // group info, whose format changed too. A state nothing reads stays as it is, for sync to report.
  const converted = (bytes) => upgradeState(bytes, config);
  async function upgradeSavedStates() {
    for (const chatId of await store.listGroupIds()) {
      await withChat(chatId, async () => {
        const group = await store.getGroup(chatId);
        if (!group?.state) return;
        const state = await converted(group.state);
        if (state === group.state) return; // saved by this version, and then so was its pending commit
        // One that can't be read is no use; the chat itself still is
        const pendingState = group.pendingCommit && await upgradeState(group.pendingCommit.state).catch(() => null);
        const pending = pendingState ? { ...group.pendingCommit, state: pendingState } : null;
        await store.saveSync(chatId, { ...group, state, pendingCommit: pending, lastSelfUpdate: null });
      }).catch((error) => console.warn('Saved chat not converted:', error.message));
    }
  }

  async function pinFromLocalTrees() {
    for (const chatId of await store.listGroupIds()) {
      const group = await store.getGroup(chatId);
      if (!group || group.removed || group.broken) continue;
      try {
        await learnPins(deserializeState(group.state, config));
      } catch (error) { // one unreadable chat must not stop the app from starting
        console.warn('Pins:', error.message);
      }
    }
    if (!(await store.get(PINS))) await store.put(PINS, {});
  }

  // Once per device: the account key vouches for this device's signature key. True when it just signed.
  async function signWithAccountKey(secret = accountSecret()) {
    if (device.accountSig || !secret) return false;
    device = { ...device, accountKey: toB64(publicKeyOf(secret)), accountSig: signDevice(secret, device.userId, device.id, toB64(device.sigPub)) };
    secret.fill(0);
    await store.put('device', device);
    return true;
  }

  const signatureKeys = () => ({ publicKey: device.sigPub, signKey: device.sigPriv });
  const withChat = (chatId, work) => locks(`shield-e2ee-chat-${chatId}`, work);

  async function pinServerKey() {
    const { public_key: publicKey } = await api.serverKey();
    const pinned = await store.get('serverKey');
    // Trust on first use: a later swap would let the server mint certificates for fake devices silently
    if (pinned && pinned !== publicKey) {
      throw Object.assign(new Error('Shield server identity key changed. Refusing to continue.'), { code: SERVER_KEY_CHANGED });
    }
    if (!pinned) await store.put('serverKey', publicKey);
    config = makeClientConfig(fromB64(publicKey));
  }

  // replace: drop the ones on the server first (unsigned ones, after this device just got its account signature)
  async function replenishKeyPackages(replace = false) {
    if (locked) return;
    const { count } = await api.keyPackageCount(device.id);
    if (count >= KEY_PACKAGE_LOW_WATER && !replace) return;
    const fresh = await Promise.all(
      Array.from({ length: KEY_PACKAGE_BATCH }, () => newKeyPackage(identity(), signatureKeys())));
    const { ids } = await api.uploadKeyPackages(device.id, fresh.map((kp) => toB64(kp.bytes)), replace);
    await store.putKeyPackageSecrets(ids.map((id, i) => ({
      id, secret: { pub: toB64(fresh[i].bytes), priv: encodePrivateKeyPackage(fresh[i].privatePackage) },
    })));
  }

  async function registerDevice() {
    const keys = await newSignatureKeyPair();
    const reg = await api.registerDevice(toB64(keys.publicKey)).catch((error) => {
      if (error.status === CONFLICT) throw Object.assign(error, { code: DEVICE_LIMIT });
      throw error;
    });
    device = {
      id: reg.device_id, userId: reg.user_id, username: reg.username, certificate: reg.certificate,
      sigPub: keys.publicKey, sigPriv: keys.signKey,
    };
    await store.put('device', device);
  }

  /** Register this browser as a device (once) and keep KeyPackages stocked. Call after login. */
  async function init() {
    // Locked across tabs: two tabs opening at first login must not each register a device
    const result = await locks('shield-e2ee-init', initLocked);
    await history.forgetAllNotKept(); // chats set to "don't keep on this device" start empty each time Shield opens
    return result;
  }

  async function initLocked() {
    await pinServerKey();
    device = await store.get('device');
    if (!device) await registerDevice();
    const justSigned = await signWithAccountKey(); // before new key packages, so they carry the account signature
    locked = !device.accountSig; // members refuse a device its account didn't sign: it waits for the password
    await upgradeSavedStates();
    if (!(await store.get(PINS))) await pinFromLocalTrees(); // once: after that every accepted tree pins as it comes
    try {
      await replenishKeyPackages(justSigned);
    } catch (error) {
      // The server no longer knows this device (revoked, or its database was reset or restored): everything held
      // locally belongs to a group state the server no longer has, and chat ids may now name other chats. Start
      // clean (the server-key pin is kept) and enrol again; members must approve this browser again.
      if (error.status !== NOT_FOUND) throw error;
      await store.clear();
      await registerDevice();
      await signWithAccountKey();
      locked = !device.accountSig; // members refuse a device its account didn't sign: it waits for the password
      await replenishKeyPackages();
    }
    return { deviceId: device.id, userId: device.userId };
  }

  // Returns exactly what was stored: callers must never keep using a record whose state bytes are stale
  async function saveGroup(chatId, group, state, extra = {}, newMessages = [], deletedIds = []) {
    const record = { ...group, ...extra, state: serializeState(state) };
    await store.saveSync(chatId, record, newMessages, deletedIds);
    return record;
  }

  // Publish the public GroupInfo of the epoch this device just reached, so a member's new device can join alone.
  // Best effort: without it, a new device still gets added by any member's device that comes online.
  async function publishGroupInfo(chatId, state) {
    try {
      await api.publishGroupInfo(chatId, epochOf(state), toB64(await groupInfoFor(state)));
    } catch (error) {
      console.warn('Group info not published:', error.message);
    }
  }

  const lastSelfJoinTry = new Map();

  // A member's new device (or one a newer device replaced) joins by itself with an MLS external commit, replacing
  // that person's previous device, instead of waiting for another member's device to be online. Every member's
  // device checks it is only that (mls.js externalCommitAllowed) and shows "<name> signed in on a new device".
  async function selfJoin(chatId) {
    if (locked) return;
    if (Date.now() - (lastSelfJoinTry.get(chatId) ?? 0) < SELF_JOIN_RETRY_MS) return;
    lastSelfJoinTry.set(chatId, Date.now());
    await withChat(chatId, async () => {
      const existing = await store.getGroup(chatId);
      if (existing && !existing.removed && !existing.broken) return;
      let info;
      try {
        info = await api.groupInfo(chatId);
      } catch (error) {
        if (error.status === NOT_FOUND) return; // nothing fresh published (or not a member): wait to be added
        throw error;
      }
      const keyPackage = await newKeyPackage(identity(), signatureKeys());
      // Throws for someone who isn't in the chat's group yet: they wait for the members' approval as before
      const joined = await joinExternal(fromB64(info.group_info), keyPackage, config, chatId, device.userId, await pins());
      if (isOnHold(existing)) await assertSameGroup(chatId, heldBefore(existing), joined.state);
      const { id } = await api.postCommit(chatId, {
        epoch: info.epoch, commit: toB64(joined.commitBytes), external: true, device_id: device.id,
      });
      // Back in the group this device was replaced in: keep its own history (as joinAndSave does)
      if (!isSameChat(existing, joined.ownerId)) await store.resetChat(chatId);
      await saveGroup(chatId, { ...keptFrom(existing), lastId: id, skipIds: [], ownerId: joined.ownerId, createdAt: Date.now(), signInMark: signInMark() },
        joined.state, {}, comeBackLines(existing, joined.state, id));
      lastSelfJoinTry.delete(chatId);
      await learnPins(joined.state, heldBefore(existing));
      await publishGroupInfo(chatId, joined.state);
    });
  }

  // A device whose copy stopped at a change it couldn't apply may only come back to the same group, further on. The
  // server alone can make a device stop, and it or any member can offer it something to come back to, so what's on
  // offer must not name another owner or kind, go back in time (a device replaced since would read again) or hold anyone
  // new. Devices may differ: people switch between theirs. People missing are fine only if they're off the server's list too, and a line in the chat says so.
  async function assertSameGroup(chatId, before, after) {
    if (!before) throw new Error('Nothing to compare the group with');
    if (toB64(before.groupContext.groupId) !== toB64(after.groupContext.groupId)) throw new Error('The group on offer is a different one');
    if (epochOf(after) <= epochOf(before)) throw new Error('The group on offer is an older one');
    const held = members(before);
    const now = members(after);
    const isIn = (list, userId) => list.some((m) => m.userId === userId);
    if (now.some((m) => !isIn(held, m.userId))) throw new Error('The group on offer has someone new in it');
    const missing = held.map((m) => m.userId).filter((userId) => !isIn(now, userId));
    if (!missing.length) return;
    const { member_ids: roster } = await api.departures(chatId);
    if (!roster || missing.some((userId) => roster.includes(userId))) throw new Error('The group on offer is missing someone');
  }

  const isOnHold = (group) => !!group?.broken && !group.removed;
  const isSameChat = (group, ownerId) => !!(group?.removed || group?.broken) && group.ownerId === ownerId;

  // What a device keeps when it comes back, and the line that says what changed meanwhile
  const keptFrom = (group) => (isOnHold(group) ? { timer: group.timer, usedVotes: group.usedVotes } : {});
  const backLine = ([event], id, at) => systemRecord(id, at, [event?.body, 'This chat was on hold and works again'].filter(Boolean).join(' · '),
    event?.subjects ?? [], event?.events ?? []);
  // A device that was replaced and comes back has no check on who joined meanwhile (people may have), so the line
  // names them: nobody can be slipped in unseen
  const comeBackLines = (group, after, id) => {
    const before = heldBefore(group);
    if (!before) return [];
    const at = new Date().toISOString();
    const lines = membershipEvent(before, after, id, at, 'Someone');
    if (isOnHold(group)) return [backLine(lines, id, at)];
    const people = (state) => String([...new Set(members(state).map((m) => m.userId))].sort());
    return people(before) === people(after) ? [] : lines;
  };

  /** Owner of a new chat: create its MLS group locally. The server never sees a group key. */
  /** kind: 'group' (every member approves newcomers), 'community' (only the owner adds and removes people) or
   *  'direct' (two friends; peerId is the other one, named in the group id). */
  async function createGroup(chatId, kind = 'group', peerId = null) {
    return withChat(chatId, async () => {
      // The server picks the id: naming a chat this device already has must not erase it
      if (await store.getGroup(chatId)) throw new Error('This device already has a chat with this number');
      const keyPackage = await newKeyPackage(identity(), signatureKeys());
      const state = await createChatGroup(chatId, device.userId, keyPackage, config, kind, peerId);
      await store.resetChat(chatId);
      await saveGroup(chatId, { lastId: 0, skipIds: [], ownerId: device.userId, createdAt: Date.now(), signInMark: signInMark() }, state);
      await publishGroupInfo(chatId, state);
    });
  }

  async function joinAndSave(welcome, secret) {
    // Throws unless the Welcome's signed group id names this chat; the owner comes from that same group id
    const { state, ownerId, kind } = await joinFromWelcome(fromB64(welcome.data), decodeKeyPackage(fromB64(secret.pub)),
      decodePrivateKeyPackage(secret.priv), config, welcome.chat_id, await pins());
    const existing = await store.getGroup(welcome.chat_id);
    if (isOnHold(existing)) await assertSameGroup(welcome.chat_id, heldBefore(existing), state);
    await learnPins(state, heldBefore(existing));
    await confirmFriend(welcome.chat_id, state, ownerId, kind);
    const friendLine = friendGreeting(welcome, state, ownerId, kind);
    // Rejoining the same group (this device was replaced by a newer one, then the person came back): keep its own
    // history. Any other group under this chat id starts empty.
    const isBack = isSameChat(existing, ownerId);
    if (!isBack) await store.resetChat(welcome.chat_id);
    await saveGroup(welcome.chat_id, { ...keptFrom(existing), lastId: welcome.commit_id, skipIds: [], ownerId, createdAt: Date.now(), signInMark: signInMark() },
      state, {}, isBack ? comeBackLines(existing, state, welcome.commit_id) : friendLine);
  }

  // The friend's side of "You and <name> are friends now" (the owner's side comes from its own add commit). Only on
  // first joining as a friend, not when this person's new device comes in later.
  function friendGreeting(welcome, state, ownerId, kind) {
    if (kind !== DIRECT || ownerId === device.userId) return [];
    if (members(state).filter((m) => m.userId === device.userId).length > 1) return [];
    const owner = members(state).find((m) => m.userId === ownerId);
    if (!owner) return [];
    return [systemRecord(welcome.commit_id, welcome.created_at ?? new Date().toISOString(),
      `You and ${owner.username} are friends now`, [ownerId], [{ kind: 'friend', userId: ownerId }])];
  }

  // Joining a friend's direct chat for the first time: their device must prove it held a friend code this device
  // made (friendship.js), so a server can't pair this person with someone they never gave a code to. A person's
  // own new device joining later is already a friend: no code to check.
  const unconfirmedKey = (chatId) => `friend-unconfirmed:${Number(chatId)}`;
  async function confirmFriend(chatId, state, ownerId, kind) {
    if (kind !== DIRECT || ownerId === device.userId) return;
    if (members(state).some((m) => m.userId === device.userId && m.deviceId !== device.id)) return;
    if (await friends.confirm(Number(chatId), ownerId)) {
      await store.put(unconfirmedKey(chatId), null);
      return;
    }
    await store.put(unconfirmedKey(chatId), true);
    throw new Error('Couldn’t confirm this friend');
  }

  async function processWelcomes() {
    return locks('shield-e2ee-welcomes', async () => {
      const { welcomes } = await api.welcomes(device.id);
      for (const welcome of welcomes) {
        const secret = await store.getKeyPackageSecret(welcome.key_package_id);
        const existing = await store.getGroup(welcome.chat_id);
        // A device whose copy of the chat broke can be re-added: the fresh Welcome replaces the broken state
        if (secret && (!existing || existing.removed || existing.broken)) {
          try {
            await withChat(welcome.chat_id, () => joinAndSave(welcome, secret));
          } catch (error) {
            // A Welcome that fails validation never will; drop it instead of retrying forever
            console.warn('Discarding invalid Welcome for chat', welcome.chat_id, error.message);
          }
          await store.deleteKeyPackageSecret(welcome.key_package_id);
        }
        await api.deleteWelcome(welcome.id);
      }
      await replenishKeyPackages();
    });
  }

  // A visible line in the chat whenever devices join or leave the encryption group, so a device added
  // without anyone noticing (e.g. by a malicious server plus one member) still shows up in the conversation
  // subjects: everyone the line names, so it can be erased with them
  // approvals: who this device saw approve each newcomer (authenticated messages); the adder counts as approving
  function membershipEvent(before, after, id, at, by, byId = null, approvals = {}, byVote = false) {
    const { added, removed } = membershipChanges(before, after);
    if (!added.length && !removed.length) return [];
    const usersBefore = new Set(members(before).map((m) => m.userId));
    const usersAfter = new Set(members(after).map((m) => m.userId));
    const names = new Map(members(before).map((m) => [m.userId, m.userId === device.userId ? 'you' : m.username]));
    const approvers = (userId) => [...new Set([...(approvals[userId] ?? []), ...(byId ? [byId] : [])])];
    const approvedBy = (userId) => {
      const list = approvers(userId).map((approver) => names.get(approver)).filter(Boolean);
      return list.length ? ` (approved by ${list.join(', ')})` : '';
    };
    const direct = kindOf(after) === DIRECT; // two friends: their first line is a friendship, not an approval
    const addLine = (m) => {
      if (usersBefore.has(m.userId)) return [`${m.username} signed in on a new device`, 'new-device'];
      if (direct) return [`You and ${m.username} are friends now`, 'friend'];
      return [`${by} added ${m.username}${approvedBy(m.userId)}`, 'join'];
    };
    // A device replaced by the same person's new one needs no line of its own: "<name> signed in on a new device"
    const gone = removed.filter((m) => !added.some((a) => a.userId === m.userId));
    const entries = [
      ...added.map((m) => [...addLine(m), m.userId]),
      ...gone.map((m) => [usersAfter.has(m.userId) ? `A device of ${m.username} was removed` : `${m.username} was removed${byVote ? ' by a vote' : ''}`,
        'removed', m.userId]),
    ];
    const lines = [...new Set(entries.map(([line]) => line))];
    const events = entries.map(([, kind, userId]) => ({ kind, userId }))
      .filter((e, i, all) => all.findIndex((o) => o.kind === e.kind && o.userId === e.userId) === i);
    const named = [...added, ...removed].flatMap((m) => [m.userId, ...approvers(m.userId)]);
    const subjects = [...new Set(named.concat(byId ?? []))];
    return [systemRecord(id, at, lines.join(' · '), subjects, events)];
  }

  // Approvals of people who are now in the group have done their job
  const withoutSettledApprovals = (group, state) => {
    const inGroup = new Set(members(state).map((m) => String(m.userId)));
    return { ...group, approvals: Object.fromEntries(Object.entries(group.approvals ?? {}).filter(([id]) => !inGroup.has(id))) };
  };

  const recordApproval = (group, userId, approverId) => {
    const current = group.approvals?.[userId] ?? [];
    if (current.includes(approverId)) return group;
    return { ...group, approvals: { ...(group.approvals ?? {}), [userId]: [...current, approverId] } };
  };

  const me = () => ({ userId: device.userId, username: device.username, deviceId: device.id });

  // What a clear instruction from `by` removes here: earlier messages they may delete (as for a single delete)
  async function clearableIds(chatId, by, ownerId, upTo, pending) {
    const candidates = [...await store.getMessages(chatId), ...pending];
    return [...new Set(candidates.filter((m) => !m.system && m.id <= upTo && tombstone(m, by, ownerId)).map((m) => m.id))];
  }
  const clearedLine = (id, at, by, ownerId, name = by.username) => systemRecord(id, at,
    by.userId === ownerId ? `${name} cleared the chat` : `${name} deleted ${name === 'You' ? 'your' : 'their'} messages`, [by.userId]);

  // A decrypted application payload: a text, a delete-for-everyone (only its author or the chat owner may), or the
  // chat's disappearing-message timer. Returns the group, which a timer change updates.
  async function applyPayload(chatId, group, message, { payload, sender }, added, removed = []) {
    // Clear for everyone: one instruction for every earlier message the sender may delete (their own, or all as the
    // chat's owner), by the same rule as a single delete; the messages go entirely instead of leaving placeholders
    if (payload?.t === 'clear' && Number.isInteger(payload.upTo) && payload.upTo < message.id && sender) {
      removed.push(...await clearableIds(chatId, sender, group.ownerId, payload.upTo, added));
      added.push(clearedLine(message.id, message.created_at, sender, group.ownerId));
      return group;
    }
    if (payload?.t === 'delete' && Number.isInteger(payload.id)) {
      const target = added.findLast((m) => m.id === payload.id) ?? await store.getMessage(chatId, payload.id);
      const placeholder = tombstone(target, sender, group.ownerId);
      if (placeholder) added.push(placeholder);
      return group;
    }
    if (payload?.t === 'namekey' && isNameKey(payload.key) && sender) {
      // The chat's name key, for members' devices that didn't join with a code; the first one received is kept
      if (!(await nameKey(chatId))) await rememberNameKey(chatId, payload.key);
      return group;
    }
    if (payload?.t === 'approve' && Number.isInteger(payload.userId) && sender) {
      return recordApproval(group, payload.userId, sender.userId);
    }
    if (payload?.t === 'timer' && isTimerChoice(payload.seconds) && sender) {
      const by = payload.repeat ? null : sender.username; // a repeat for newcomers isn't anyone's change
      return applyTimer(group, payload.seconds, message, by, sender.userId, added);
    }
    const record = textRecord(message, payload, sender, Date.now(), group.timer)
      ?? mediaRecord(message, payload, sender, Date.now(), group.timer) ?? fileRecord(message, payload, sender, Date.now(), group.timer);
    if (record) added.push(record);
    return group;
  }

  // Every device applies timer changes in the server's order (its own included), so members never disagree
  function applyTimer(group, seconds, message, by, byId, added) {
    if ((group.timer ?? 0) === seconds) return group;
    added.push(timerEvent(message.id, message.created_at, by, seconds, [byId]));
    return { ...group, timer: seconds };
  }

  // Our own timer change, applied when the server's order reaches it (we can't decrypt it from the server)
  function applyOwnTimer(group, message, added) {
    const pending = group.pendingTimers ?? {};
    if (!(message.id in pending)) return group;
    const rest = Object.fromEntries(Object.entries(pending).filter(([id]) => Number(id) !== message.id));
    return applyTimer({ ...group, pendingTimers: rest }, pending[message.id], message, 'You', device.userId, added);
  }

  // Erased accounts, as the server reports them. Applied only to people with no keys left in this group (an erased
  // account's devices are removed from it) and never to ourselves, so a lying server can't make us forget anyone
  // still here. Verification pins are never touched by server data. Returns the ids now applied and the local
  // records to delete.
  async function applyErasures(chatId, group, state, reported) {
    const present = new Set(members(state).map((m) => m.userId));
    const known = new Set(group.erased ?? []);
    const fresh = new Set([...reported].filter((userId) => userId !== device.userId && !present.has(userId) && !known.has(userId)));
    const applied = new Set([...known, ...fresh]);
    if (!fresh.size) return { applied, purged: [] };
    const purged = (await store.getMessages(chatId)).filter((m) => mentionsAny(m, fresh)).map((m) => m.id);
    return { applied, purged };
  }

  // Must run inside withChat(chatId). Applies every new server message in order and persists after each page.
  // A commit this device can't apply (junk from a member, or one that breaks the rules) stops it at the epoch before:
  // it keeps that state and keeps looking, because the owner can take the commit back (repair). Only a later commit
  // that passes every check here brings it back, never the server's word.
  async function syncLocked(chatId) {
    let group = await store.getGroup(chatId);
    if (!group || group.removed) return group;
    let state;
    try {
      state = deserializeState(group.state, config);
    } catch (error) {
      // Saved by another version of Shield. On hold for now, but never saved as such: nothing here may replace what the
      // right version can still open, and the messages stay readable meanwhile
      console.error('Saved chat not readable by this version:', error);
      return { ...group, broken: 'unreadable', unreadable: true };
    }
    let { lastId } = group;
    const skip = new Set(group.skipIds);
    const stampedMark = group.signInMark; // as of the last sync: a later page in this one must not count
    let currentPins = await pins();
    for (;;) {
      const { messages, erased_user_ids: reported = [] } = await api.messages(chatId, lastId);
      const added = [];
      const removed = [];
      for (const message of messages) {
        lastId = message.id;
        if (skip.delete(message.id)) { // our own commits/messages: already applied, undecryptable by us
          group = applyOwnTimer(group, message, added);
          continue;
        }
        let result;
        try {
          result = await processIncoming(state, fromB64(message.data), currentPins, group.usedVotes);
        } catch (error) {
          const pending = message.kind === 'commit' && unanswered(group, epochOf(state)).find((own) => own.commit === message.data);
          if (pending) {
            // Our own commit, byte for byte, whose response was lost: adopt the state we built for it. Anyone
            // else's commit we can't apply is a real failure, never silently replaced by ours (review H2)
            const adopted = deserializeState(pending.state, config);
            added.push(...membershipEvent(state, adopted, message.id, message.created_at, 'You'));
            state = adopted;
            group = { ...group, pendingCommit: null, broken: null };
            continue;
          }
          // A commit we can't apply leaves us outside the next epoch; an unreadable app message is just lost
          if (message.kind === 'commit') group = { ...group, broken: group.broken ?? String(error.message) };
          continue;
        }
        if (result.kind === 'commit' && !result.removedSelf) {
          await learnPins(result.state, state);
          currentPins = await pins();
        }
        if (result.kind === 'commit') {
          const lines = membershipEvent(state, result.state, message.id, message.created_at,
            result.committer?.username ?? 'Someone', result.committer?.userId, group.approvals, !!result.vote);
          added.push(...(group.broken ? [backLine(lines, message.id, message.created_at)] : lines));
          group = withoutSettledApprovals(group, result.state);
          if (result.vote) group = { ...group, usedVotes: [...(group.usedVotes ?? []), result.vote].slice(-MAX_USED_VOTES) };
        }
        state = result.state;
        if (result.kind === 'commit' && group.broken) group = { ...group, broken: null };
        if (result.kind === 'commit' && group.pendingCommit) {
          group = { ...group, pendingCommit: null }; // someone else's commit took that epoch; ours never landed
        }
        if (result.kind === 'commit' && result.removedSelf) {
          group = replacedHere(group, stampedMark, result.replacedBy, message, added);
          break;
        }
        if (result.kind === 'application') group = await applyPayload(chatId, group, message, result, added, removed);
      }
      const { applied, purged } = await applyErasures(chatId, group, state, Array.isArray(reported) ? reported : []);
      // Stamped with this sign-in, so a later removal can tell a real device switch from a device slipped in
      group = await saveGroup(chatId, { ...group, lastId, skipIds: [...skip], erased: [...applied], signInMark: signInMark() }, state, {},
        added.filter((record) => !mentionsAny(record, applied) && !removed.includes(record.id)), [...purged, ...removed]);
      if (group.removed || messages.length < FETCH_PAGE) return group;
    }
  }

  // This device was removed from the chat. If one of this person's devices took its place while this device's own
  // sign-in never ended, nobody here switched devices: flag it, and never rejoin without the person saying so. Either
  // way a line stays in the chat saying which device replaced it.
  function replacedHere(group, stampedMark, replacer, message, added) {
    const mark = signInMark();
    if (!replacer) return { ...group, removed: true };
    const unexpected = !!mark && stampedMark === mark;
    const kept = added.filter((record) => record.id !== message.id);
    added.splice(0, added.length, ...kept, systemRecord(message.id, message.created_at,
      `This device was replaced in this chat by device #${replacer.deviceId}`
        + (unexpected ? ' while it was still signed in. If that wasn’t you, change your password and remove that device.' : ''),
      [], [{ kind: 'replaced', userId: device.userId }]));
    return { ...group, removed: true, replaced: unexpected ? { byDeviceId: replacer.deviceId, at: message.created_at } : null };
  }

  // Members who left, and devices their owners revoked, only lose server access; the chat owner's device then
  // removes their keys from the group so they can't read anything sent afterwards
  // Returns true if it removed anyone
  async function removeDepartedMembers(chatId, group) {
    if (group?.ownerId !== device.userId || group.removed || group.broken) return false;
    const { departures, revoked_devices: revoked = [], member_ids: roster } = await api.departures(chatId);
    const inGroup = new Set((await groupMembers(chatId)).map((m) => m.userId));
    // Anyone holding keys who is no longer on the roster loses them (left, removed, or deleted their account)
    const offRoster = roster ? [...inGroup].filter((userId) => userId !== device.userId && !roster.includes(userId)) : [];
    const leavers = new Set([...departures.map((d) => d.user_id), ...offRoster]);
    const removing = [...leavers].filter((userId) => inGroup.has(userId));
    for (const userId of removing) await removeUser(chatId, userId);
    const revokedLeaves = (await groupMembers(chatId)).filter((m) => revoked.includes(m.deviceId));
    if (revokedLeaves.length) await removeDevices(chatId, revokedLeaves.map((m) => m.deviceId));
    return removing.length > 0;
  }

  // Weekly, and right after creating or joining, each device commits fresh keys for itself
  async function refreshKeysIfDue(chatId, group) {
    if (!group || group.removed || group.broken) return;
    if (group.lastSelfUpdate && Date.now() - group.lastSelfUpdate < SELF_UPDATE_INTERVAL_MS) return;
    try {
      await commitWith(chatId, async (state) => ({ result: await selfUpdate(state), body: {} }));
      await withChat(chatId, async () => {
        const saved = await store.getGroup(chatId);
        if (saved) await store.saveSync(chatId, { ...saved, lastSelfUpdate: Date.now() }); // left meanwhile: nothing to keep
      });
    } catch (error) {
      console.warn('Key refresh postponed:', error.message); // retried on the next sync
    }
  }

  /** Pull welcomes and new messages. Returns {status, messages} where status is joined|pending|removed|broken|unreadable. */
  async function sync(chatId) {
    await processWelcomes();
    let group = await withChat(chatId, () => syncLocked(chatId));
    // Never self-join a friend chat this device refused: a refused add still left this person's leaf in its tree
    if ((!group || group.removed || group.broken) && !group?.replaced && !(await store.get(unconfirmedKey(chatId)))) {
      try {
        await selfJoin(chatId);
      } catch (error) {
        console.warn('Joining by itself failed; waiting to be added:', error.message);
      }
      group = await withChat(chatId, () => syncLocked(chatId));
    }
    // Someone's keys just went (e.g. a deleted account): sync again so their erasure applies now, not next poll
    if (await removeDepartedMembers(chatId, group)) group = await withChat(chatId, () => syncLocked(chatId));
    await settleIntents(chatId, group);
    await upkeep(chatId, group);
    await refreshKeysIfDue(chatId, group);
    await purgeExpired(chatId);
    if (group) await history.applyRestored(chatId);
    await history.backupIfDue();
    const waiting = (await store.get(unconfirmedKey(chatId))) ? 'unconfirmed' : 'pending';
    const removed = group?.replaced ? 'replaced' : 'removed';
    const status = !group ? waiting : group.removed ? removed : group.unreadable ? 'unreadable' : group.broken ? 'broken' : 'joined';
    return { status, messages: await store.getMessages(chatId), replaced: group?.replaced ?? null };
  }

  // Persist-before-send: an encrypted message advances the ratchet; re-encrypting from the old state after a
  // rejection would reuse an AES-GCM key/nonce on ciphertext the server has already seen.
  // payload may be a function of the freshly synced group (returning null sends nothing).
  async function sendPayload(chatId, payloadOrBuild) {
    return withChat(chatId, async () => {
      for (let attempt = 0; attempt < 2; attempt += 1) {
        const group = await syncLocked(chatId);
        if (!group || group.removed || group.broken) throw new Error('You are not an active member of this chat');
        const payload = typeof payloadOrBuild === 'function' ? payloadOrBuild(group) : payloadOrBuild;
        if (!payload) return null;
        // In a disappearing chat every text carries its lifetime; each device enforces the one its sender set
        const ttl = ['text', 'media', 'file'].includes(payload?.t) && group.timer ? group.timer : undefined;
        const sent = ttl ? { ...payload, ttl } : payload;
        const encrypted = await encryptPayload(deserializeState(group.state, config), sent);
        await saveGroup(chatId, group, encrypted.state);
        let id;
        try {
          ({ id } = await api.postMessage(chatId, epochOf(encrypted.state), toB64(encrypted.bytes), ttl));
        } catch (error) {
          if (error.status !== STALE_EPOCH || attempt === 1) throw error;
          continue;
        }
        const saved = await store.getGroup(chatId);
        const { records, changes, deletedIds = [] } = await ownEffects(chatId, saved, sent, id);
        await store.saveSync(chatId, { ...saved, ...changes, skipIds: [...saved.skipIds, id] }, records, deletedIds);
        return id;
      }
      return null;
    });
  }

  // What sending a payload does to our own history (a device can't decrypt its own messages from the server)
  async function ownEffects(chatId, group, payload, id) {
    const now = Date.now();
    if (payload?.t === 'text' && typeof payload.body === 'string') {
      return { records: [ownTextRecord(id, payload.body, me(), payload.ttl, now)], changes: {} };
    }
    if (payload?.t === 'media') return { records: [ownMediaRecord(id, payload, me(), payload.ttl, now)], changes: {} };
    if (payload?.t === 'file') return { records: [ownFileRecord(id, payload, me(), payload.ttl, now)], changes: {} };
    if (payload?.t === 'delete') {
      const placeholder = tombstone(await store.getMessage(chatId, payload.id), me(), group.ownerId);
      return { records: placeholder ? [placeholder] : [], changes: {} };
    }
    if (payload?.t === 'clear') {
      // This device clears everything up to there (the person asked for that here); others apply the rule above
      const ids = (await store.getMessages(chatId)).filter((m) => m.id <= payload.upTo).map((m) => m.id);
      return { records: [clearedLine(id, new Date().toISOString(), me(), group.ownerId, 'You')], changes: {}, deletedIds: ids };
    }
    if (payload?.t === 'timer') {
      return { records: [], changes: { pendingTimers: { ...(group.pendingTimers ?? {}), [id]: payload.seconds } } };
    }
    if (payload?.t === 'approve') return { records: [], changes: { approvals: recordApproval(group, payload.userId, device.userId).approvals } };
    return { records: [], changes: {} };
  }

  async function send(chatId, text) {
    const body = String(text).trim();
    if (!body || body.length > MAX_TEXT_LENGTH) throw new Error(`Messages must be 1-${MAX_TEXT_LENGTH} characters`);
    return sendPayload(chatId, { t: 'text', body });
  }

  /** Delete for everyone (by server message id): an encrypted instruction the server can't forge, which members'
   * devices accept only from the author or the chat owner, plus the server dropping its copy. */
  async function deleteMessage(chatId, id) {
    const group = await store.getGroup(chatId);
    if (!tombstone(await store.getMessage(chatId, id), me(), group?.ownerId)) {
      throw new Error('Only the author or the chat owner can delete this message for everyone');
    }
    const target = await store.getMessage(chatId, id);
    const sentId = await sendPayload(chatId, { t: 'delete', id });
    await api.deleteServerCopy(chatId, id).catch((error) => console.warn('Server copy not deleted yet:', error.message));
    if (target?.own) for (const blob of blobsOf(target)) await forgetMediaBlob(chatId, blob);
    return sentId;
  }

  /** Clear for everyone: the owner's clears every message, a member's only their own, from every device; this device
   *  clears all of it. One encrypted instruction, however long the chat. */
  async function clearForEveryone(chatId) {
    const stored = await store.getMessages(chatId);
    const upTo = Math.max(0, ...stored.map((m) => m.id));
    if (!upTo) return null;
    const sent = await sendPayload(chatId, { t: 'clear', upTo });
    for (const blob of stored.filter((s) => s.own).flatMap(blobsOf)) await forgetMediaBlob(chatId, blob);
    return sent;
  }

  // ---- photos (mediaCrypto.js): the server holds ciphertext until every device fetched it, 7 days at most ----
  // ponytail: a deleted or expired message leaves its file's ciphertext here, unreadable without the key that went
  // with the message; sweep these if devices' storage ever matters
  const mediaKey = (chatId, blob) => `media:${Number(chatId)}:${Number(blob)}`;

  const blobsOf = (message) => (message.media ? [message.media.blob] : message.file?.parts ?? []);

  // The server's copy (the author's to delete) and this device's
  async function forgetMediaBlob(chatId, blob) {
    await api.deleteMedia(chatId, blob).catch((error) => { if (error.status !== NOT_FOUND) console.warn('Photo not deleted yet:', error.message); });
    await store.put(mediaKey(chatId, blob), null);
  }

  /** prepared: { bytes, mime, w, h, thumb } (photo.js). Encrypts on this device, uploads only ciphertext, then sends
   *  the key inside the end-to-end encrypted message. */
  async function sendPhoto(chatId, prepared) {
    const sealed = await sealMedia(prepared.bytes);
    const { id: blob } = await api.uploadMedia(chatId, device.id, sealed.ciphertext);
    await store.put(mediaKey(chatId, blob), sealed.ciphertext); // the sender's own copy: the server's goes once fetched
    return sendPayload(chatId, {
      t: 'media', blob, key: sealed.key, iv: sealed.iv, bytes: sealed.bytes, mime: prepared.mime, w: prepared.w,
      h: prepared.h, thumb: prepared.thumb,
    });
  }

  /** A file of up to 5 MB, sent in encrypted parts; its name and type exist only inside the encrypted message. */
  async function sendFile(chatId, file) {
    const sealed = await sealFile(new Uint8Array(await file.arrayBuffer()));
    const parts = [];
    try {
      for (const ciphertext of sealed.parts) {
        const { id } = await api.uploadMedia(chatId, device.id, ciphertext);
        parts.push(id);
        await store.put(mediaKey(chatId, id), ciphertext);
      }
    } catch (error) {
      for (const id of parts) await forgetMediaBlob(chatId, id); // no half-sent file left on the server
      throw error;
    }
    return sendPayload(chatId, {
      t: 'file', parts, key: sealed.key, ivs: sealed.ivs, bytes: sealed.bytes, name: String(file.name ?? ''), mime: String(file.type ?? ''),
    });
  }

  // A file's ciphertext: this device's copy, or the server's, saved here before the server hears it may let its own
  // go (a download that broke off can be tried again). Null once the server has none.
  async function blobFor(chatId, blob) {
    const saved = await store.get(mediaKey(chatId, blob));
    if (saved) return saved;
    let ciphertext;
    try {
      ciphertext = await api.fetchMedia(chatId, device.id, blob);
    } catch (error) {
      if (error.status === NOT_FOUND) return null;
      throw error;
    }
    await store.put(mediaKey(chatId, blob), ciphertext);
    // Not worth failing over: without it the server keeps the ciphertext for its 7 days
    await api.mediaReceived(chatId, device.id, blob).catch((error) => console.warn('Photo not confirmed:', error.message));
    return ciphertext;
  }

  /** A file message's contents: { bytes, name }, or { gone: true } once the server let a part go before this device
   *  had it. Saved, never opened, by the app: see safeFileName in records.js. */
  async function fileFor(chatId, messageId) {
    const message = await store.getMessage(chatId, messageId);
    if (!message?.file || message.deleted) return null;
    const { file } = message;
    const parts = [];
    for (const blob of file.parts) {
      const ciphertext = await blobFor(chatId, blob);
      if (!ciphertext) return { gone: true };
      parts.push(ciphertext);
    }
    return { bytes: await openFile(parts, file), name: file.name };
  }

  /** A photo message's file: { bytes, mime }, or { gone: true } once the server let it go before this device had it.
   *  Kept on this device as the ciphertext; its key lives only in the (sealed) message record, so deleting the
   *  message makes the copy unreadable. */
  async function mediaFor(chatId, messageId) {
    const message = await store.getMessage(chatId, messageId);
    if (!message?.media || message.deleted) return null;
    const { media } = message;
    const ciphertext = await blobFor(chatId, media.blob);
    if (!ciphertext) return { gone: true };
    return { bytes: await openMedia(ciphertext, media), mime: media.mime };
  }

  /** Delete for me: gone from this device only. */
  const deleteForMe = (chatId, id) => withChat(chatId, async () => {
    const group = await store.getGroup(chatId);
    if (group) await store.saveSync(chatId, group, [], [id]);
  });

  /** Disappearing messages for everyone in the chat (any member may change it, as in WhatsApp). */
  async function setTimer(chatId, seconds) {
    if (!isTimerChoice(seconds)) throw new Error('Disappearing messages can be off, 24 hours, 7 days or 90 days');
    return sendPayload(chatId, { t: 'timer', seconds });
  }

  const timer = async (chatId) => (await store.getGroup(chatId))?.timer ?? 0;

  /** Erase disappearing messages whose time is up. */
  const purgeExpired = (chatId, now = Date.now()) => withChat(chatId, async () => {
    const group = await store.getGroup(chatId);
    if (!group) return;
    const expired = (await store.getMessages(chatId)).filter((m) => isExpired(m, now)).map((m) => m.id);
    if (expired.length) await store.saveSync(chatId, group, [], expired);
  });

  /** The same for every chat on this device, including ones nobody has opened lately. */
  async function purgeAllExpired(now = Date.now()) {
    for (const chatId of await store.listGroupIds()) await purgeExpired(chatId, now);
  }

  // The server confirms we've lost access (deleted chat, left, removed): a missing list entry alone isn't enough
  async function serverConfirmsGone(chatId, group) {
    try {
      await api.messages(chatId, group.lastId);
      return false;
    } catch (error) {
      return error.status === NOT_FOUND || error.status === FORBIDDEN;
    }
  }

  /** Chats the server no longer lists for us (deleted by their owner, left, or removed from): erase them here too,
   * once the server confirms it for that chat. listedAt: when the list was requested, so a group set up while it
   * was in flight is never swept away. */
  async function forgetChatsNotIn(chatIds, listedAt) {
    const keep = new Set(chatIds.map(Number));
    for (const chatId of await store.listGroupIds()) {
      if (keep.has(Number(chatId))) continue;
      await withChat(chatId, async () => {
        const group = await store.getGroup(chatId);
        if (group && (group.createdAt ?? 0) < listedAt && await serverConfirmsGone(chatId, group)) {
          await store.resetChat(chatId);
        }
      });
    }
  }

  /** The owner repairs a chat someone broke. If the others got past the change, this device only has to catch up. If
   *  nobody could apply it, the server takes it back with everything after it (sent by nobody whose app follows the
   *  rules), and this device's next commit brings everyone else's back. Returns who sent the change, or null; that is
   *  the server's record only, nothing signed says so, so the owner decides what to do about it. */
  async function repair(chatId) {
    lastSelfJoinTry.delete(chatId);
    await selfJoin(chatId).catch((error) => console.warn('Not caught up by itself; undoing the change:', error.message));
    const sender = await withChat(chatId, async () => {
      const group = await syncLocked(chatId);
      if (!group?.broken || group.removed) return null;
      if (group.ownerId !== device.userId) throw new Error('Only the chat’s owner can repair it');
      const { sender_user_id: id } = await api.undoCommit(chatId, epochOf(deserializeState(group.state, config)));
      // lastSelfUpdate: fresh keys are due now; that commit is what the others are waiting for, retried until it lands
      await store.saveSync(chatId, { ...group, broken: null, pendingCommit: null, lastSelfUpdate: null });
      return id;
    });
    await sync(chatId);
    return sender;
  }

  // Commits race other members: on a stale epoch, sync and rebuild the commit from fresh state.
  async function commitWith(chatId, buildCommit) {
    return withChat(chatId, async () => {
      for (let attempt = 0; attempt < 2; attempt += 1) {
        const group = await syncLocked(chatId);
        if (!group || group.removed || group.broken) throw new Error('You are not an active member of this chat');
        const state = deserializeState(group.state, config);
        const built = await buildCommit(state);
        if (!built) return null;
        const { result, body, vote = null } = built;
        // Never send what members' devices would refuse: a device of a pinned person their account key didn't sign
        assertAccountKeys(result.state, await pins());
        // Persist before sending: if the response is lost after the server stored the commit, the next sync
        // recognises our own commit by its exact bytes and adopts this state instead of breaking the chat. The
        // current state moves past the key this commit is encrypted with, before anything is sent: whatever happens
        // next, no other commit uses it.
        const commit = toB64(result.commitBytes);
        const kept = { ...group, state: serializeState(result.stateIfRefused) };
        const earlier = unanswered(group, epochOf(state)).slice(0, MAX_UNANSWERED - 1);
        const [last, ...older] = earlier;
        await store.saveSync(chatId, {
          ...kept, pendingCommit: { fromEpoch: epochOf(state), commit, state: serializeState(result.state), earlier },
        });
        try {
          const { id } = await api.postCommit(chatId, { epoch: epochOf(state), commit, ...body });
          const erased = new Set(group.erased ?? []);
          const used = vote ? { usedVotes: [...(group.usedVotes ?? []), vote].slice(-MAX_USED_VOTES) } : {};
          const next = withoutSettledApprovals({ ...group, ...used, pendingCommit: null, skipIds: [...group.skipIds, id] }, result.state);
          await saveGroup(chatId, next, result.state, {},
            membershipEvent(state, result.state, id, new Date().toISOString(), 'You', device.userId, group.approvals, !!vote)
              .filter((record) => !mentionsAny(record, erased)));
          await learnPins(result.state, state);
          await publishGroupInfo(chatId, result.state);
          return id;
        } catch (error) {
          const definitelyRejected = error.status && error.status < SERVER_ERROR;
          if (definitelyRejected) await store.saveSync(chatId, { ...kept, pendingCommit: last ? { ...last, earlier: older } : null });
          if (error.status !== STALE_EPOCH || attempt === 1) throw error;
        }
      }
      return null;
    });
  }

  // fetchClaim: api.claim to add the device, or api.reserveKeyPackage to look at it before approving
  async function claimVerified(chatId, request, fetchClaim = api.claim) {
    const claim = await fetchClaim(chatId, request.id);
    const keyPackage = decodeKeyPackage(fromB64(claim.key_package));
    const id = decodeIdentity(keyPackage.leafNode.credential.identity);
    // The certificate itself is checked by the MLS auth service during addMembers. Here the KeyPackage must belong
    // to exactly the person and device the approver was shown, not to whoever the claim response names
    const matches = id && id.userId === request.user_id && id.deviceId === request.device_id
      && id.username === request.username && claim.user_id === request.user_id
      && claim.device_id === request.device_id
      && toB64(keyPackage.leafNode.signaturePublicKey) === claim.signature_key;
    if (!matches) throw new Error(`Key package for ${request.username} does not match their device`);
    if (!lifetimeAllowed(keyPackage)) throw new Error(`Key package for ${request.username} is valid for too long`);
    return { keyPackage, add: { join_request_id: request.id, key_package_id: claim.key_package_id } };
  }

  // A request from a device already in the group (e.g. a stale retry) must never add it twice: decline it
  async function pendingRequests(chatId) {
    const { requests } = await api.joinRequests(chatId);
    const inGroup = new Set((await groupMembers(chatId)).map((m) => m.deviceId));
    const stale = requests.filter((r) => inGroup.has(r.device_id));
    await Promise.all(stale.map((r) => api.declineJoinRequest(chatId, r.id).catch(() => {})));
    return requests.filter((r) => !inGroup.has(r.device_id));
  }

  /** Add everyone waiting to join (invitees and members' new devices). Returns how many devices were added. */
  /** Approve, and add whoever may now come in. In a group someone new needs every member's approval: this device
   * records ours (on the server, and as an encrypted message every member's device sees), then adds the requests
   * everyone has approved. A member's new device, or anyone in a community the owner runs, is added at once.
   * Returns how many devices were added. */
  async function approveJoinRequests(chatId, requestIds) {
    const chosen = (list) => list.filter((r) => !requestIds || requestIds.includes(r.id));
    let requests = chosen(await pendingRequests(chatId));
    const votes = requests.filter((r) => !r.ready && !(r.approved_by ?? []).includes(device.userId));
    for (const request of votes) await vote(chatId, request);
    if (votes.length) requests = chosen(await pendingRequests(chatId));
    const wanted = requests.filter((r) => r.ready);
    if (!wanted.length) return 0;
    const known = await pins();
    const claimed = [];
    for (const request of wanted) {
      const claim = { ...(await claimVerified(chatId, request)), request };
      const { accountKey } = decodeIdentity(claim.keyPackage.leafNode.credential.identity);
      // A device no account key signed (a request from before it signed itself, or one a server made), or one a pinned
      // person's key didn't sign: members would refuse it, and the whole batch with it. Decline, so it can ask again
      // signed (after the password on that device)
      if (!accountKey || (known[request.user_id] && accountKey !== known[request.user_id])) {
        await api.declineJoinRequest(chatId, request.id).catch(() => {});
      } else {
        claimed.push(claim);
      }
    }
    if (!claimed.length) return 0;
    await commitWith(chatId, async (state) => {
      // Someone new in a group comes in only with every member's signed approval, which every device checks
      const signed = claimed.flatMap((c) => approvalsFor(c.request, c.keyPackage));
      const unapproved = claimed.filter((c) => needsApprovals(state, c.request)
        && !approvedByEveryone(state, c.keyPackage, approvalsFor(c.request, c.keyPackage)));
      if (unapproved.length) throw new Error('Waiting for every member’s approval');
      // One device per person: a member's new device replaces their previous ones in this same commit, so a
      // device they signed out of (perhaps a stolen one) can't keep reading
      const replaced = members(state).filter((m) => m.deviceId !== device.id
        && claimed.some((c) => !needsApprovals(state, c.request) && m.userId === c.request.user_id));
      const result = await replaceDevices(state, claimed.map((c) => c.keyPackage), replaced.map((m) => m.leafIndex),
        signed.length ? encodeApprovals(signed) : undefined);
      return { result, body: { welcome: toB64(result.welcomeBytes), adds: claimed.map((c) => c.add) } };
    });
    // Newcomers can't read the earlier timer announcement (forward secrecy): repeat it for them, read under the
    // chat lock so a change that just landed isn't overwritten with a stale value
    await sendPayload(chatId, (group) => (group.timer ? { t: 'timer', seconds: group.timer, repeat: true } : null));
    // A member's new device has no join code: pass it the chat's name key through the encrypted group
    const key = await nameKey(chatId);
    if (key) await sendPayload(chatId, { t: 'namekey', key });
    return claimed.length;
  }

  // Our yes to someone new, signed over exactly the key package that will be added, so every member's device can
  // check it: the server and any one member can't produce everyone's signatures between them
  // Signed in the group's current epoch (after syncing), so it can't be replayed later (review M1). This device
  // remembers the yes: if the group moves on before everyone agrees, it signs again by itself.
  async function vote(chatId, request) {
    const { keyPackage } = await claimVerified(chatId, request, api.reserveKeyPackage);
    const group = await withChat(chatId, () => syncLocked(chatId));
    if (!group || group.removed || group.broken) throw new Error('You are not an active member of this chat');
    const state = deserializeState(group.state, config);
    const signature = await signApproval(state, keyPackage, device.sigPriv);
    await api.approveJoinRequest(chatId, request.id, { device_id: device.id, signature, epoch: Number(epochOf(state)) });
    const kept = (await approvalIntents(chatId)).filter((i) => i.id !== request.id);
    await store.put(approvedKey(chatId), [...kept, { id: request.id, userId: request.user_id, deviceId: request.device_id, at: Date.now() }]);
    await sendPayload(chatId, { t: 'approve', userId: request.user_id });
  }

  const approvedKey = (chatId) => `approved:${Number(chatId)}`;
  // The yeses this device gave and will sign again if the group moves on before everyone agrees: each for one person's
  // one device, for a week at most, and gone once that person is in the group, so a later removal never brings an old
  // yes back for them (N5). Entries from before this shape (bare request ids) are dropped: the person is asked again
  const INTENT_MS = 7 * 24 * 60 * 60 * 1000;
  const approvalIntents = async (chatId) => ((await store.get(approvedKey(chatId))) ?? [])
    .filter((i) => i && typeof i === 'object' && Date.now() - i.at < INTENT_MS);
  // On every sync: a yes whose person is in the group now is done
  async function settleIntents(chatId, group) {
    const stored = (await store.get(approvedKey(chatId))) ?? [];
    if (!stored.length || !group || group.removed || group.broken) return;
    const inGroup = new Set(members(deserializeState(group.state, config)).map((m) => m.userId));
    const live = (await approvalIntents(chatId)).filter((i) => !inGroup.has(i.userId));
    if (live.length !== stored.length) await store.put(approvedKey(chatId), live);
  }
  const lastUpkeep = new Map();

  // In the background, every few syncs: a member who signed in on another device gets it added (no one has to
  // click; every device shows "<name> signed in on a new device"), and this user's own yeses are kept fresh
  async function upkeep(chatId, group) {
    if (!group || group.removed || group.broken) return;
    if (Date.now() - (lastUpkeep.get(chatId) ?? 0) < UPKEEP_INTERVAL_MS) return;
    lastUpkeep.set(chatId, Date.now());
    try {
      const requests = await pendingRequests(chatId);
      // Only people already in this chat's encryption group, as this device knows it: never on the server's word
      const state = deserializeState(group.state, config);
      const inGroup = new Set(members(state).map((m) => m.userId));
      // A yes still stands only for the same request, person and device, while that person isn't in the group yet
      const stands = (i) => requests.some((r) => r.id === i.id && r.user_id === i.userId && r.device_id === i.deviceId)
        && !inGroup.has(i.userId);
      const live = (await approvalIntents(chatId)).filter(stands);
      await store.put(approvedKey(chatId), live);
      const intent = new Set(live.map((i) => i.id));
      // A direct chat's friend, named in its signed group id, is added as soon as their device asks
      const { kind, peerId } = parseGroupId(state.groupContext.groupId) ?? {};
      const friend = (r) => kind === DIRECT && r.user_id === peerId && r.ready;
      const ids = requests.filter((r) => (r.is_member && r.ready && inGroup.has(r.user_id)) || friend(r) || intent.has(r.id))
        .map((r) => r.id);
      if (ids.length) await approveJoinRequests(chatId, ids);
    } catch (error) {
      console.warn('Membership upkeep postponed:', error.message); // retried on a later sync
    }
  }

  const needsApprovals = (state, request) => kindOf(state) !== COMMUNITY && kindOf(state) !== DIRECT
    && !members(state).some((m) => m.userId === request.user_id);

  // ---- friends (friend codes; contacts.py, friendship.js) ----

  const friends = createFriendship({ api, store, me: () => device.userId });
  const history = createHistory({ api, store, withChat, me: () => device.userId, timer: (chatId) => timer(chatId), pins, restorePins });

  /** Add the person whose code this is: our device opens the direct chat and adds theirs (no vote: their code was
   *  the consent). Their device may be offline or out of keys; sync's upkeep adds it as soon as it can. */
  async function addFriend(typed) {
    const { chat, peer } = await friends.redeem(typed);
    if (!(await store.getGroup(chat.id))) await createGroup(chat.id, DIRECT, peer.user_id);
    await approveJoinRequests(chat.id).catch((error) => console.warn('Friend not added yet:', error.message));
    return { chat, peer };
  }

  const approvalsFor = (request, keyPackage) => (request.approvals ?? []).map((a) => ({
    initKey: toB64(keyPackage.initKey), userId: a.user_id, deviceId: a.device_id, epoch: a.epoch, sig: a.signature,
  }));

  // ---- chat names (end-to-end encrypted; see chatName.js) ----

  const nameKeyId = (chatId) => `namekey:${Number(chatId)}`;
  const nameKey = (chatId) => store.get(nameKeyId(chatId));

  /** Keep a chat's name key (from its join code, or created here). Never sent to the server. */
  async function rememberNameKey(chatId, key) {
    if (isNameKey(key)) await store.put(nameKeyId(chatId), key);
  }

  /** { text, warning } to show for a chat: decrypted with the key this device holds and checked by its own rules
   * (a modified app could create a deceptive name). text is null when this device can't read the name. */
  async function chatName(chatId, { name, name_ct: sealed }) {
    if (!sealed) return name ? displayChatName(name) : { text: null, warning: null };
    const key = await nameKey(chatId);
    const plain = key && await decryptName(key, sealed);
    return plain ? displayChatName(plain) : { text: null, warning: null };
  }

  /** Owner removes a user (all their devices). Everyone else's clients reject this from a non-owner. */
  /** Owner removes specific devices (e.g. ones their user revoked) without removing the person. */
  function removeDevices(chatId, deviceIds) {
    return commitWith(chatId, async (state) => {
      const leaves = members(state).filter((m) => deviceIds.includes(m.deviceId) && m.deviceId !== device.id);
      if (!leaves.length) return null;
      return { result: await removeLeaves(state, leaves.map((m) => m.leafIndex)), body: {} };
    });
  }

  // ---- removal by vote (groups): everyone but the person concerned agrees (mls.js removalVotePasses) ----

  async function currentGroupState(chatId) {
    const group = await withChat(chatId, () => syncLocked(chatId));
    if (!group || group.removed || group.broken) throw new Error('You are not an active member of this chat');
    return deserializeState(group.state, config);
  }

  /** Start a vote to remove someone from a group. This device's yes is the first. Returns the vote's id. */
  async function startRemovalVote(chatId, userId) {
    const state = await currentGroupState(chatId);
    if (kindOf(state) !== 'group') throw new Error('Only groups decide removals by vote');
    if (Number(userId) === device.userId || !voteMemberSet(state).includes(Number(userId))) throw new Error('That person isn’t in this group');
    const vote = newRemovalVote(state, userId, Date.now() + VOTE_MS);
    await api.startRemovalVote(chatId, { vote, device_id: device.id, sig: await signRemovalVote(state, vote, device.sigPriv) });
    return vote.id;
  }

  /** Open votes this device may see (never one about this person: the server keeps those back). */
  async function removalVotes(chatId) {
    const [{ votes = [] }, state] = await Promise.all([api.removalVotes(chatId), currentGroupState(chatId)]);
    const names = new Map(members(state).map((m) => [m.userId, m.username]));
    const people = voteMemberSet(state).join(',');
    return votes.filter((entry) => entry?.vote && Array.isArray(entry.signatures)).map(({ vote, signatures, started_by: startedBy }) => {
      const agreed = new Set(signatures.map((s) => s.userId).filter((userId) => userId !== vote.targetId));
      return {
        id: vote.id, targetId: vote.targetId, targetName: names.get(vote.targetId) ?? 'Someone',
        startedBy: names.get(startedBy) ?? 'Someone', agreed: agreed.size, needed: vote.memberSet.length - 1,
        myVote: agreed.has(device.userId) ? 'yes' : null, expiresAt: vote.expiresAt,
        current: vote.memberSet.join(',') === people && vote.expiresAt > Date.now(), // else it ended (the group changed)
      };
    });
  }

  /** agree: sign this device's yes; the last yes commits the removal here. false ends the vote for everyone. */
  async function castRemovalVote(chatId, voteId, agree) {
    if (!agree) {
      await api.voteNo(chatId, voteId);
      return { removed: false };
    }
    const entry = (await api.removalVotes(chatId)).votes?.find((v) => v.vote?.id === voteId);
    const ended = (message) => Object.assign(new Error(message), { code: VOTE_ENDED });
    if (!entry || entry.vote.expiresAt <= Date.now()) throw ended('This vote has ended');
    const state = await currentGroupState(chatId);
    if (entry.vote.memberSet.join(',') !== voteMemberSet(state).join(',')) throw ended('The group changed, so this vote ended');
    const mine = { userId: device.userId, deviceId: device.id, sig: await signRemovalVote(state, entry.vote, device.sigPriv) };
    await api.voteYes(chatId, voteId, { device_id: device.id, sig: mine.sig });
    const removal = { vote: entry.vote, signatures: [...entry.signatures.filter((s) => s.userId !== device.userId), mine] };
    if (!removalVotePasses(state, removal)) return { removed: false }; // others still to agree
    const id = await commitWith(chatId, async (now) => (removalVotePasses(now, removal) ? {
      result: await removeByVote(now, removal), body: { remove_user_ids: [entry.vote.targetId], removal_vote_id: voteId }, vote: voteId,
    } : null));
    return { removed: !!id };
  }

  function removeUser(chatId, userId) {
    return commitWith(chatId, async (state) => {
      const leaves = members(state).filter((m) => m.userId === userId).map((m) => m.leafIndex);
      if (!leaves.length) throw new Error('That user is not in this chat');
      return { result: await removeLeaves(state, leaves), body: { remove_user_ids: [userId] } };
    });
  }

  /** A member's new browser asks the other members' devices to add it. */
  async function requestDeviceJoin(chatId) {
    if (locked) throw new Error('Enter your password on this device first');
    return api.requestDeviceJoin(chatId, device.id);
  }

  /** After a passkey sign-in: the account key opened with the password (accountSignIn.unlockDevice) signs this
   *  device, which then replaces its key packages and can join chats. */
  async function unlock(secret) {
    await locks('shield-e2ee-init', async () => {
      if (!(await signWithAccountKey(secret))) {
        secret.fill(0);
        return;
      }
      locked = false;
      await replenishKeyPackages(true);
    });
  }

  const joinRequests = (chatId) => pendingRequests(chatId);
  const declineJoinRequest = (chatId, requestId) => api.declineJoinRequest(chatId, requestId);
  const pendingJoins = () => api.pendingJoins(device.id).then((r) => r.chats);

  /** "This was me": rejoin a chat this device was flagged as replaced in (it takes that device's place again). */
  async function rejoin(chatId) {
    await withChat(chatId, async () => {
      const group = await store.getGroup(chatId);
      if (group?.replaced) await store.saveSync(chatId, { ...group, replaced: null });
    });
    lastSelfJoinTry.delete(chatId);
    await selfJoin(chatId);
  }

  /** Leave: the server stops serving us now; the owner's device removes our keys on its next sync. This device's copy
   *  goes at once, so an invitation nobody here asked for can't quietly carry the old conversation on. */
  async function leave(chatId) {
    await api.leave(chatId);
    await withChat(chatId, () => store.resetChat(chatId));
  }

  /** True if this browser holds keys for the chat: it is E2EE whatever the server claims (no silent downgrade). */
  const isKnownE2EE = async (chatId) => !!(await store.getGroup(chatId));

  /** Does the server hold something newer than this device fetched, in a chat it's in? The chat list syncs only those. */
  async function hasNew(chatId, lastMessageId) {
    const group = await store.getGroup(chatId);
    return !!group && !group.removed && !!lastMessageId && group.lastId < lastMessageId;
  }

  // The newest message read on this device, per chat: everything after it from someone else is unread
  const lastSeenKey = (chatId) => `last-seen:${chatId}`;
  const lastSeen = async (chatId) => (await store.get(lastSeenKey(chatId))) ?? 0;
  const markSeen = (chatId, messageId) => store.put(lastSeenKey(chatId), messageId);

  const listDevices = () => api.listDevices().then(({ devices }) =>
    devices.map((d) => ({ ...d, current: d.id === device.id })));

  /** Revoke another of this user's devices. Also signs out every other session of the account. */
  async function revokeDevice(deviceId) {
    if (deviceId === device.id) throw new Error('Use "reset encryption on this browser" for the current device');
    await api.revokeDevice(deviceId);
  }

  /** Revoke this browser's device; the caller then erases local data and enrols a fresh device. */
  const revokeThisDevice = () => api.revokeDevice(device.id);

  async function groupMembers(chatId) {
    const group = await store.getGroup(chatId);
    return group && !group.removed && !group.broken ? members(deserializeState(group.state, config)) : [];
  }

  async function devicesOf(chatId, userId) {
    const group = await store.getGroup(chatId);
    if (!group || group.removed || group.broken) return [];
    return members(deserializeState(group.state, config)).filter((m) => m.userId === userId);
  }

  // What verification and the send gate pin for a person: their account key once all their devices carry it (so a
  // device switch changes nothing), else their device keys
  async function contactKeys(chatId, userId) {
    const devices = await devicesOf(chatId, userId);
    if (devices.length && devices.every((m) => m.accountKey && m.accountKey === devices[0].accountKey)) {
      return [`account:${devices[0].accountKey}`];
    }
    return devices.map((m) => toB64(m.signatureKey)).sort();
  }

  // A person verified (or accepted) by device key who now signs with an account key: the trust carries over when the
  // device that was verified is the one carrying the account key's signature (account-keys.md)
  async function carriesOver(chatId, userId, trusted) {
    const devices = await devicesOf(chatId, userId);
    return devices.some((m) => m.accountKey && trusted.includes(toB64(m.signatureKey)));
  }

  /** After comparing safety numbers in person: pin this contact's current device keys, for every chat. */
  async function verifyContact(chatId, userId) {
    const keys = await contactKeys(chatId, userId);
    if (!keys.length) throw new Error('That person has no devices in this chat yet');
    await store.put(`verified:${userId}`, keys);
    await acceptKeysOf(userId, keys);
    await pinAccepted(userId, keys);
  }

  /** 'unverified' | 'verified' | 'changed' (a device key appeared that was not there when you verified). */
  async function verificationStatus(chatId, userId) {
    const pinned = await store.get(`verified:${userId}`);
    if (!pinned) return 'unverified';
    const keys = await contactKeys(chatId, userId);
    if (keys.every((key) => pinned.includes(key))) return 'verified';
    if (await carriesOver(chatId, userId, pinned)) {
      await store.put(`verified:${userId}`, [...pinned, ...keys]);
      return 'verified';
    }
    return 'changed';
  }

  // The device keys this device has accepted for someone, in any chat, newest last: the send gate asks only about a key
  // not in this list. Kept as a union, so someone switching back to a device they used before isn't asked about again.
  const seenKeys = (userId) => `seen-keys:${userId}`;
  const MAX_SEEN_KEYS = 20;
  async function acceptKeysOf(userId, keys) {
    const seen = (await store.get(seenKeys(userId))) ?? [];
    await store.put(seenKeys(userId), [...seen.filter((key) => !keys.includes(key)), ...keys].slice(-MAX_SEEN_KEYS));
  }

  /**
   * People here with a device key this device hasn't accepted: [{ userId, status }] (status from verificationStatus).
   * The send gate asks once per change. Someone's first keys are accepted silently, as on first contact; a removed
   * device never counts.
   */
  async function keyChanges(chatId) {
    const others = [...new Set((await groupMembers(chatId)).map((m) => m.userId))].filter((id) => id !== device.userId);
    const changes = await Promise.all(others.map(async (userId) => {
      const keys = await contactKeys(chatId, userId);
      const seen = (await store.get(seenKeys(userId))) ?? (await store.get(`verified:${userId}`));
      if (!seen) {
        await acceptKeysOf(userId, keys);
        return null;
      }
      if (keys.every((key) => seen.includes(key))) return null;
      if (await carriesOver(chatId, userId, seen)) {
        await acceptKeysOf(userId, keys);
        return null;
      }
      // newAccountKey: "send anyway" here also accepts a new account key for them (pinAccepted), so the prompt says so
      const pending = (await store.get(PENDING_PINS)) ?? {};
      return { userId, status: await verificationStatus(chatId, userId), newAccountKey: !!pending[userId] };
    }));
    return changes.filter(Boolean);
  }

  /** "Send anyway": accept these people's current keys. A verified person stays 'changed' until verified again. */
  async function acceptKeys(chatId, userIds) {
    await Promise.all(userIds.map(async (userId) => {
      const keys = await contactKeys(chatId, userId);
      await acceptKeysOf(userId, keys);
      await pinAccepted(userId, keys);
    }));
  }

  /** Who this chat is a direct chat with, from its signed MLS group id on this device (never the server's word):
   *  their user id, or null when it isn't a direct chat this device is in. */
  async function directPeer(chatId) {
    const group = await store.getGroup(chatId);
    if (!group || group.removed || group.broken) return null;
    const ids = parseGroupId(deserializeState(group.state, config).groupContext.groupId);
    if (ids?.kind !== DIRECT) return null;
    return ids.ownerId === device.userId ? ids.peerId : ids.ownerId;
  }

  async function safetyNumber(chatId, userId) {
    const group = await store.getGroup(chatId);
    if (!group || group.removed || group.broken) return null;
    return computeSafetyNumber(deserializeState(group.state, config), device.userId, userId);
  }

  return {
    init, needsPassword: () => locked, unlock, createGroup, sync, send, sendPhoto, mediaFor, sendFile, fileFor, sendPayload, deleteMessage, deleteForMe, clearForEveryone, setTimer, timer, purgeExpired,
    purgeAllExpired, forgetChatsNotIn, nameKey, rememberNameKey, chatName, joinRequests, approveJoinRequests, declineJoinRequest, removeUser, repair, leave, requestDeviceJoin, startRemovalVote, removalVotes, castRemovalVote,
    pendingJoins, groupMembers, safetyNumber, directPeer, isKnownE2EE, hasNew, lastSeen, markSeen, listDevices, revokeDevice, revokeThisDevice, verifyContact,
    verificationStatus, keyChanges, acceptKeys, rejoin, addFriend, previewFriend: friends.preview, friendCode: friends.current,
    issueFriendCode: friends.issue, revokeFriendCode: friends.revoke,
    chatSettings: history.chatSettings, setKeepOnDevice: history.setKeepOnDevice, clearHistory: history.clearHistory,
    forgetIfNotKept: history.forgetIfNotKept, enableBackup: history.enableBackup, disableBackup: history.disableBackup,
    backupStatus: history.backupStatus, restoreBackup: history.restoreBackup,
    storedMessages: (chatId) => store.getMessages(chatId),
  };
}
