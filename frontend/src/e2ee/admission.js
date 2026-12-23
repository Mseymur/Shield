// Letting people and devices into a chat: requests, this person's yes (signed over the exact key package) and the add
// itself. Who may come in is in admission.py's words; every member's device checks it again (mls.js).
// device(): this device's record; the rest is the client's own (client.js, trust.js).
import {
  COMMUNITY, DIRECT, approvedByEveryone, decodeIdentity, decodeKeyPackage, encodeApprovals, epochOf, fromB64, kindOf,
  parseGroupId, lifetimeAllowed, members, replaceDevices, signApproval, toB64,
} from './mls.js';

const UPKEEP_INTERVAL_MS = 30 * 1000;

export function createAdmission({
  api, store, device, openState, currentGroupState, commitWith, sendPayload, pins, groupMembers, nameKey,
}) {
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

  /** Approve, and add whoever may now come in. In a group someone new needs every member's approval: this device
   * records ours (on the server, and as an encrypted message every member's device sees), then adds the requests
   * everyone has approved. A member's new device, or anyone in a community the owner runs, is added at once.
   * Returns how many devices were added. */
  async function approveJoinRequests(chatId, requestIds) {
    const chosen = (list) => list.filter((r) => !requestIds || requestIds.includes(r.id));
    let requests = chosen(await pendingRequests(chatId));
    const votes = requests.filter((r) => !r.ready && !(r.approved_by ?? []).includes(device().userId));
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
      const replaced = members(state).filter((m) => m.deviceId !== device().id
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
    const state = await currentGroupState(chatId);
    const signature = await signApproval(state, keyPackage, device().sigPriv);
    await api.approveJoinRequest(chatId, request.id, { device_id: device().id, signature, epoch: Number(epochOf(state)) });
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
    const inGroup = new Set(members(openState(group)).map((m) => m.userId));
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
      const state = openState(group);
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

  const approvalsFor = (request, keyPackage) => (request.approvals ?? []).map((a) => ({
    initKey: toB64(keyPackage.initKey), userId: a.user_id, deviceId: a.device_id, epoch: a.epoch, sig: a.signature,
  }));

  return {
    joinRequests: pendingRequests, approveJoinRequests, settleIntents, upkeep,
  };
}
