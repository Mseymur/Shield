// Shield E2EE client: device setup, MLS group lifecycle and message sync against the delivery service.
import { DEVICE_LIMIT, NO_CHAT, SERVER_KEY_CHANGED, UNKNOWN_DEVICE } from './codes.js';
import {
  DIRECT, assertAccountKeys, createChatGroup, decodeKeyPackage, decodePrivateKeyPackage, deserializeState,
  encodePrivateKeyPackage, encryptPayload, epochOf, fromB64, groupInfoFor, joinExternal, joinFromWelcome,
  makeClientConfig, members, newKeyPackage, newSignatureKeyPair, processIncoming, removeLeaves, selfUpdate,
  serializeState, toB64, upgradeState,
} from './mls.js';
import { MAX_TEXT_LENGTH, isExpired, isTimerChoice, mentionsAny, systemRecord, tombstone } from './records.js';
import { publicKeyOf, signDevice } from './accountKey.js';
import { createAdmission } from './admission.js';
import { createAttachments } from './attachments.js';
import { createChatNames } from './chatName.js';
import { createEffects } from './effects.js';
import { createFriendship } from './friendship.js';
import { createHistory } from './history.js';
import { createRemovalVotes } from './removalVotes.js';
import { makeLocks } from './locks.js';
import { createTrust } from './trust.js';

const KEY_PACKAGE_LOW_WATER = 10;
const KEY_PACKAGE_BATCH = 20;
const FETCH_PAGE = 500; // matches the server's page size
const SELF_UPDATE_INTERVAL_MS = 7 * 24 * 60 * 60 * 1000; // weekly fresh keys per device (post-compromise security)
const STALE_EPOCH = 409;
const CONFLICT = 409;
const SERVER_ERROR = 500;
export { DEVICE_LIMIT, SERVER_KEY_CHANGED };
const NOT_FOUND = 404;
const STOCK_CHECK_MS = 60 * 60 * 1000;
const LOOK_AFTER_MS = 5 * 60 * 1000;
const MAX_USED_VOTES = 50;
const MAX_UNANSWERED = 3; // commits of one epoch whose reply never came; more only if the server keeps failing
const SELF_JOIN_RETRY_MS = 30 * 1000; // a device that can't self-join (no fresh GroupInfo, or a newcomer) waits

// Our commits for this epoch that the server never answered, newest first: any of them may still land
function unanswered(group, epoch) {
  const pending = group.pendingCommit;
  if (!pending || pending.fromEpoch !== epoch) return [];
  const { earlier = [], ...last } = pending;
  return [last, ...earlier];
}

// signInMark: an id the app writes at every real sign-in on this device (password + code, or a passkey). A device
// is only ever legitimately replaced after its owner signed in elsewhere, which signs this one out first, so a
// replacement seen under the same mark means someone else put a device in as this person (re-audit N1).
// accountSecret: the person's opened account key right after a password sign-in (accountSignIn.js), or null. This
// device signs itself with it once, so members can tell it from a device the server made up (account-keys.md).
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

  const openState = (group) => deserializeState(group.state, config);
  const signedDevice = () => device;
  const withChat = (chatId, work) => locks(`shield-e2ee-chat-${chatId}`, work);
  const {
    pins, learnPins, pinFromLocalTrees, restorePins, groupMembers, verifyContact, verificationStatus, keyChanges, acceptKeys, directPeer, safetyNumber,
  } = createTrust({ store, device: signedDevice, openState });
  const { nameKey, rememberNameKey, chatName } = createChatNames({ store });
  const {
    me, membershipEvent, heldBefore, isOnHold, backLine, comeBackLines, movedAside, makeRoom, friendGreeting,
    withoutSettledApprovals, applyPayload, applyOwnTimer, applyErasures, ownEffects,
  } = createEffects({ store, device: signedDevice, openState, nameKey, rememberNameKey });
  const { blobsOf, forgetMediaBlob, ...attachments } = createAttachments({ api, store, device: signedDevice, sendPayload });
  const { joinRequests, approveJoinRequests, settleIntents, upkeep } = createAdmission({
    api, store, device: signedDevice, openState, currentGroupState, commitWith, sendPayload, pins, groupMembers, nameKey,
  });
  const votes = createRemovalVotes({ api, device: signedDevice, currentGroupState, commitWith });
  const friends = createFriendship({ api, store, me: () => device.userId });
  const history = createHistory({ api, store, withChat, me: () => device.userId, timer: (chatId) => timer(chatId), pins, restorePins });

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

  // Once per device: the account key vouches for this device's signature key. True when it just signed.
  async function signWithAccountKey(secret = accountSecret()) {
    if (device.accountSig || !secret) return false;
    device = { ...device, accountKey: toB64(publicKeyOf(secret)), accountSig: signDevice(secret, device.userId, device.id, toB64(device.sigPub)) };
    secret.fill(0);
    await store.put('device', device);
    return true;
  }

  const signatureKeys = () => ({ publicKey: device.sigPub, signKey: device.sigPriv });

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

  // The server no longer knows this device (revoked, or its database was restored). Its keys are out of use, its
  // messages are not: each chat waits for the new device to rejoin, exactly as after a device switch
  async function leaveOldDevice() {
    for (const chatId of await store.listGroupIds()) {
      await withChat(chatId, async () => {
        const group = await store.getGroup(chatId);
        if (group) await store.saveSync(chatId, { ...group, removed: true, replaced: null, pendingCommit: null });
      });
    }
    await store.forgetDevice();
  }

  async function initLocked() {
    await pinServerKey();
    device = await store.get('device');
    if (!device) await registerDevice();
    const justSigned = await signWithAccountKey(); // before new key packages, so they carry the account signature
    locked = !device.accountSig; // members refuse a device its account didn't sign: it waits for the password
    await upgradeSavedStates();
    await pinFromLocalTrees();
    try {
      await replenishKeyPackages(justSigned);
    } catch (error) {
      // Any other 404 is not Shield speaking (a proxy, a bad deploy): nothing here may change because of it
      if (error.data?.code !== UNKNOWN_DEVICE) throw error;
      await leaveOldDevice();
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
      await saveJoined(chatId, { ...keptFrom(existing), lastId: id, ownerId: joined.ownerId }, joined.state, comeBackLines(existing, joined.state, id));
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

  const isSameChat = (group, ownerId) => !!(group?.removed || group?.broken) && group.ownerId === ownerId;

  // What a device keeps when it comes back, and the line that says what changed meanwhile
  const keptFrom = (group) => (isOnHold(group) ? { timer: group.timer, usedVotes: group.usedVotes } : {});
  /** Owner of a new chat: create its MLS group locally. The server never sees a group key.
   *  kind: 'group' (every member approves newcomers), 'community' (only the owner adds and removes people) or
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
    await saveJoined(welcome.chat_id, { ...keptFrom(existing), lastId: welcome.commit_id, ownerId }, state,
      isBack ? comeBackLines(existing, state, welcome.commit_id) : friendLine);
  }

  // Just let in, at group.lastId: messages this device kept stay, whatever numbers the server gives out from here
  async function saveJoined(chatId, group, state, lines) {
    const { records, left } = await movedAside(chatId, group.lastId, lines);
    if (await lastSeen(chatId) > group.lastId) await markSeen(chatId, group.lastId);
    await saveGroup(chatId, { ...group, skipIds: [], createdAt: Date.now(), signInMark: signInMark() }, state, {}, records, left);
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

  let stockCheckedAt = 0;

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
      if (!welcomes.length && Date.now() - stockCheckedAt < STOCK_CHECK_MS) return;
      await replenishKeyPackages();
      stockCheckedAt = Date.now();
    });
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

  const lookedAfterAt = new Map();
  /** Pull welcomes and new messages, and look after the group. messagesOnly: just the messages, one request, but the
   *  group still gets its turn every few minutes (people who left and revoked devices lose their keys). Returns
   *  {status, messages} where status is joined|pending|unconfirmed|removed|replaced|broken|unreadable. */
  async function sync(chatId, { messagesOnly = false } = {}) {
    const isLight = messagesOnly && Date.now() - (lookedAfterAt.get(Number(chatId)) ?? 0) < LOOK_AFTER_MS;
    if (!isLight) await processWelcomes();
    let group = await withChat(chatId, () => syncLocked(chatId));
    if (!isLight) {
      group = await lookAfterGroup(chatId, group);
      lookedAfterAt.set(Number(chatId), Date.now());
    }
    await settleIntents(chatId, group);
    await purgeExpired(chatId);
    if (group) await history.applyRestored(chatId);
    await history.backupIfDue();
    return statusOf(chatId, group);
  }

  async function lookAfterGroup(chatId, synced) {
    let group = synced;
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
    await upkeep(chatId, group);
    await refreshKeysIfDue(chatId, group);
    return group;
  }

  async function statusOf(chatId, group) {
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
        if (!payload) return null; // below: in a disappearing chat each text carries the lifetime its sender set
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
        const saved = await makeRoom(chatId, id);
        const { records, changes, deletedIds = [] } = await ownEffects(chatId, saved, sent, id);
        await store.saveSync(chatId, { ...saved, ...changes, skipIds: [...saved.skipIds, id] }, records, deletedIds);
        return id;
      }
      return null;
    });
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
      return error.data?.code === NO_CHAT;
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

  async function currentGroupState(chatId) {
    const group = await withChat(chatId, () => syncLocked(chatId));
    if (!group || group.removed || group.broken) throw new Error('You are not an active member of this chat');
    return openState(group);
  }

  // Commits race other members: on a stale epoch, sync and rebuild the commit from fresh state.
  async function commitWith(chatId, buildCommit) {
    return withChat(chatId, async () => {
      for (let attempt = 0; attempt < 2; attempt += 1) {
        const group = await syncLocked(chatId);
        if (!group || group.removed || group.broken) throw new Error('You are not an active member of this chat');
        const state = openState(group);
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
          const { lastId, skipIds } = await makeRoom(chatId, id);
          const next = withoutSettledApprovals({ ...group, ...used, pendingCommit: null, lastId, skipIds: [...skipIds, id] }, result.state);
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

  /** Add the person whose code this is: our device opens the direct chat and adds theirs (no vote: their code was
   *  the consent). Their device may be offline or out of keys; sync's upkeep adds it as soon as it can. */
  async function addFriend(typed) {
    const { chat, peer } = await friends.redeem(typed);
    if (!(await store.getGroup(chat.id))) await createGroup(chat.id, DIRECT, peer.user_id);
    await approveJoinRequests(chat.id).catch((error) => console.warn('Friend not added yet:', error.message));
    return { chat, peer };
  }

  /** Owner removes specific devices (e.g. ones their user revoked) without removing the person. */
  function removeDevices(chatId, deviceIds) {
    return commitWith(chatId, async (state) => {
      const leaves = members(state).filter((m) => deviceIds.includes(m.deviceId) && m.deviceId !== device.id);
      if (!leaves.length) return null;
      return { result: await removeLeaves(state, leaves.map((m) => m.leafIndex)), body: {} };
    });
  }

  /** Owner removes a user (all their devices). Everyone else's clients reject this from a non-owner. */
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

  return {
    init, deviceId: () => device?.id, needsPassword: () => locked, unlock, createGroup, sync, send, ...attachments, sendPayload, deleteMessage, deleteForMe, clearForEveryone, setTimer, timer, purgeExpired,
    purgeAllExpired, forgetChatsNotIn, nameKey, rememberNameKey, chatName, joinRequests, approveJoinRequests, declineJoinRequest, removeUser, repair, leave, requestDeviceJoin, ...votes,
    pendingJoins, groupMembers, safetyNumber, directPeer, isKnownE2EE, hasNew, lastSeen, markSeen, listDevices, revokeDevice, revokeThisDevice, verifyContact,
    verificationStatus, keyChanges, acceptKeys, rejoin, addFriend, previewFriend: friends.preview, friendCode: friends.current,
    issueFriendCode: friends.issue, revokeFriendCode: friends.revoke,
    chatSettings: history.chatSettings, setKeepOnDevice: history.setKeepOnDevice, clearHistory: history.clearHistory,
    forgetIfNotKept: history.forgetIfNotKept, enableBackup: history.enableBackup, disableBackup: history.disableBackup,
    backupStatus: history.backupStatus, restoreBackup: history.restoreBackup,
    storedMessages: (chatId) => store.getMessages(chatId),
  };
}
