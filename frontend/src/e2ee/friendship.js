// What each device does with friend codes (server: contacts.py; crypto: friends.js).
// The issuer's device keeps every code it made (not just the newest), so a redemption that is still in flight when
// someone makes a new code can still be confirmed; each is forgotten once it confirms a friend or long after it
// expired. Tested in e2ee-tests/friendship.test.mjs.
import { codeHash, directGroupId, friendProof, newFriendCode, normalizeCode, verifyFriendProof } from './friends.js';

export const NOT_WORKING = "That code didn't work";
// Said only for a code this device made: the server's answer stays generic, so nobody can probe whose a code is
export const OWN_CODE = 'That\u2019s your own code. Send it to a friend; they enter it on their phone.';
const CODES_KEY = 'friend-codes';
const KEEP_AFTER_EXPIRY_MS = 30 * 86_400_000; // the friend's device may add this one days after they redeemed

export function createFriendship({ api, store, me }) {
  async function kept() {
    const codes = (await store.get(CODES_KEY)) || [];
    return codes.filter((c) => Date.parse(c.expiresAt) + KEEP_AFTER_EXPIRY_MS > Date.now());
  }

  /** A new code made here; the server gets its hash and replaces any earlier code. */
  async function issue() {
    const code = newFriendCode();
    const { code: info } = await api.issueFriendCode(await codeHash(code));
    await store.put(CODES_KEY, [...(await kept()), { code, expiresAt: info.expires_at }]);
    return { code, expiresAt: info.expires_at };
  }

  /** The active code, or null. Its characters are only known to the device that made it. */
  async function current() {
    const { code: info } = await api.friendCode();
    if (!info) return null;
    const mine = (await kept()).find((c) => c.expiresAt === info.expires_at);
    return { code: mine ? mine.code : null, expiresAt: info.expires_at };
  }

  // Codes stay kept: someone may have redeemed this one just before it was stopped, and still needs confirming
  const revoke = () => api.revokeFriendCode();

  async function codeOrThrow(typed) {
    const code = normalizeCode(typed);
    if (!code) throw Object.assign(new Error(NOT_WORKING), { status: 400 });
    if ((await kept()).some((c) => c.code === code)) throw Object.assign(new Error(OWN_CODE), { status: 400 });
    return code;
  }

  /** Whose code this is, before adding them (their user_id, username and pattern). The code stays unused. */
  async function preview(typed) {
    return (await api.previewFriendCode(await codeHash(await codeOrThrow(typed)))).peer;
  }

  /** Redeem someone's code: the server learns only its hash; the proof tells their device it was really us. */
  async function redeem(typed) {
    const code = await codeOrThrow(typed);
    const { chat, peer } = await api.redeemFriendCode(await codeHash(code));
    const proof = await friendProof(code, directGroupId(chat.id, me(), peer.user_id), me(), peer.user_id);
    await api.setFriendProof(peer.user_id, proof).catch((error) => {
      if (error.status !== 409) throw error; // already set: a retry of this same redemption
    });
    return { chat, peer };
  }

  /** On the issuer's device, before joining a direct chat as someone new: did redeemerId really hold our code? */
  async function confirm(chatId, redeemerId) {
    const { contacts } = await api.contacts();
    const contact = contacts.find((c) => c.chat_id === chatId && c.user_id === redeemerId);
    if (!contact?.proof) return false;
    const groupId = directGroupId(chatId, redeemerId, me());
    const codes = await kept();
    for (const candidate of codes) {
      if (await verifyFriendProof(candidate.code, groupId, redeemerId, me(), contact.proof)) {
        await store.put(CODES_KEY, codes.filter((c) => c !== candidate));
        return true;
      }
    }
    return false;
  }

  return { issue, current, revoke, preview, redeem, confirm };
}
