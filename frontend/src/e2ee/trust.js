// Who this device believes the people in a chat are: account keys pinned per person, the keys it accepted, safety
// numbers and what was verified (docs/security/account-keys.md). Decided here, from the group's signed state, never on
// the server's word. device(): this device's record; openState(group): a saved chat's group state.
import { DIRECT, pinnableKeys, parseGroupId, members, safetyNumber as computeSafetyNumber, toB64 } from './mls.js';

const ACCOUNT_KEY_B64_LENGTH = 44; // an Ed25519 public key

export function createTrust({ store, device, openState }) {
  // Account keys pinned per person (account-keys.md phase 2). In the kv store next to the server-key pin, so losing the
  // device record never loses them. First signed sight pins; a different key later is refused by every check here.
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
  // Once, for the chats already here: after that every accepted tree pins as it comes
  async function pinFromLocalTrees() {
    if (await store.get(PINS)) return;
    for (const chatId of await store.listGroupIds()) {
      const group = await store.getGroup(chatId);
      if (!group || group.removed || group.broken) continue;
      try {
        await learnPins(openState(group));
      } catch (error) { // one unreadable chat must not stop the app from starting
        console.warn('Pins:', error.message);
      }
    }
    if (!(await store.get(PINS))) await store.put(PINS, {});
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

  async function groupMembers(chatId) {
    const group = await store.getGroup(chatId);
    return group && !group.removed && !group.broken ? members(openState(group)) : [];
  }

  async function devicesOf(chatId, userId) {
    const group = await store.getGroup(chatId);
    if (!group || group.removed || group.broken) return [];
    return members(openState(group)).filter((m) => m.userId === userId);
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
    const others = [...new Set((await groupMembers(chatId)).map((m) => m.userId))].filter((id) => id !== device().userId);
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
    const ids = parseGroupId(openState(group).groupContext.groupId);
    if (ids?.kind !== DIRECT) return null;
    return ids.ownerId === device().userId ? ids.peerId : ids.ownerId;
  }

  async function safetyNumber(chatId, userId) {
    const group = await store.getGroup(chatId);
    if (!group || group.removed || group.broken) return null;
    return computeSafetyNumber(openState(group), device().userId, userId);
  }

  return {
    pins, learnPins, pinFromLocalTrees, restorePins, groupMembers, verifyContact, verificationStatus, keyChanges, acceptKeys, directPeer, safetyNumber,
  };
}
